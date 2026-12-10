#!/usr/bin/env python3
"""Offline original synthetic lifecycle: real readers, simulated memory sink.

No persistent index/outbox, model call, network, or production vault is used.
The negative control deliberately reads an unfiltered direct prefix.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'skills/agentic-vault/scripts'
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
from secret_filter import contains_sensitive
from vault_context_guard import ContextGuard
from vault_evidence import EvidenceError, Store, decode, encode, stable_read
from vault_healthcheck import HealthcheckError
from vault_memory import compile_units
from vault_recall import _classified_skip, recall

PACK = ROOT / 'tests/fixtures/revocation_egress/pack.json'
SCOPE = 'fresh_actual_reads_rebuilt_context_and_simulated_sink_only'
REQUIRED_CONSUMERS = frozenset(('vault_recall.recall', 'vault_memory.compile_units',
    'simulated_memory_sink', 'local_evidence.prepare'))
KNOWN_CONSUMERS = REQUIRED_CONSUMERS | {'negative_control_unfiltered_prefix'}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


MAX_SOURCE_BYTES = 256 * 1024
MAX_EXCERPT_CHARS = 8192
MAX_PATH_CHARS = 512


class EvidencePreparationError(Exception):
    """Only non-sensitive codes cross the local evidence-preparation boundary."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


EXPECTED_ERRORS = (EvidencePreparationError, EvidenceError, HealthcheckError,
                   OSError, ValueError, TypeError, RecursionError, OverflowError)


def _lines(text: str) -> str:
    return text.replace('\r\n', '\n').replace('\r', '\n')


def _read_source(store, relative, guard=None):
    """Bind one Markdown excerpt through the store and the context guard.

    Local replacement for the former judge evidence binding: the same
    deny-zone, TOCTOU and revocation checks, but no outbound payload and
    no external call. The excerpt is matched against guard-projected
    content, so revoked or masked lines can never be prepared.
    """
    if not isinstance(relative, str) or not relative.lower().endswith('.md'):
        raise EvidencePreparationError('unsafe_source')
    if len(relative) > MAX_PATH_CHARS:
        raise EvidencePreparationError('invalid_input')
    parts = tuple(relative.replace('\\', '/').split('/'))
    if _classified_skip(parts, store.denied, store.config['exclude_dirs']):
        raise EvidencePreparationError('unsafe_source')

    def resolver():
        path = store.path(relative)
        canonical = path.relative_to(store.root).parts
        if _classified_skip(canonical, store.denied, store.config['exclude_dirs']):
            raise EvidencePreparationError('unsafe_source')
        return path

    info, _stamp, raw = stable_read(resolver, MAX_SOURCE_BYTES, contents=True)
    try:
        text = guard.project(relative, raw, info) if guard is not None else raw.decode('utf-8')
        content = _lines(text.removeprefix('\ufeff'))
    except UnicodeError:
        raise EvidencePreparationError('invalid_source_encoding') from None
    return info, content


def prepare_evidence(vault, sources):
    """Prepare bound file excerpts locally; return (evidence, guard, references).

    Reads each requested excerpt through the store and context guard, refuses
    excerpts that do not match the projected content, then re-reads every
    source and rechecks the guard so a change between the two reads fails
    closed. Nothing leaves the machine.
    """
    if not isinstance(sources, list):
        raise EvidencePreparationError('invalid_input')
    store = Store(Path(vault))
    guard = ContextGuard(store)
    references, evidence = [], []
    for source in sources:
        if not isinstance(source, dict) or set(source) != {'path', 'excerpt'}:
            raise EvidencePreparationError('invalid_input')
        relative, excerpt = source['path'], source['excerpt']
        if (not isinstance(excerpt, str) or not excerpt.strip() or len(excerpt) > MAX_EXCERPT_CHARS
                or any(ord(c) < 32 and c not in '\n\r\t' for c in excerpt)):
            raise EvidencePreparationError('invalid_input')
        if contains_sensitive(excerpt):
            raise EvidencePreparationError('sensitive_input')
        info, content = _read_source(store, relative, guard)
        excerpt_lines = _lines(excerpt)
        start = content.find(excerpt_lines)
        if start < 0:
            raise EvidencePreparationError('excerpt_not_found')
        canonical = store.path(relative).relative_to(store.root).as_posix()
        references.append({'path': canonical, **info,
                           'excerpt_sha256': hashlib.sha256(excerpt_lines.encode('utf-8')).hexdigest(),
                           'line_start': content[:start].count('\n') + 1,
                           'line_end': content[:start + len(excerpt_lines) - 1].count('\n') + 1})
        evidence.append(excerpt_lines)
    store.fresh_policy()
    for reference in references:
        current, _ = _read_source(store, reference['path'])
        if current['sha256'] != reference['sha256']:
            raise EvidencePreparationError('source_changed')
    guard.recheck()
    return '\n'.join(evidence), guard, references


def load_pack():
    raw = PACK.read_bytes()
    if len(raw) > 64 * 1024:
        raise ValueError('fixture limit')
    return decode(raw), sha(raw)


class SyntheticVault:
    """Only repository-authored synthetic bytes in a caller's temporary directory."""
    def __init__(self, root):
        self.root = Path(root)
        self.pack, self.pack_sha256 = load_pack()
        self.config = {'deny_zones': ['private'], 'exclude_dirs': [],
                       'hot_note': '00-meta/hot.md', 'handoff_note': '00-meta/handoff.md',
                       'log_note': '00-meta/log.md', 'hot_max_tokens': 1000,
                       'handoff_max_tokens': 1000,
                       'memory_revocation_file': '00-meta/revocations.json'}
        self.registry = {'schema_version': 1, 'nodes': [],
                         'derivations': self.pack['derivations'], 'revoked': []}
        for source in self.pack['sources']:
            raw = b'\xef\xbb\xbf' + ('\r\n'.join(source['lines']) + '\r\n').encode('utf-8')
            self.write(source['path'], raw)
            self.registry['nodes'].append({key: source[key] for key in
                ('id', 'path', 'start_line', 'end_line')})
        self.write(self.pack['undeclared']['path'], self.pack['undeclared']['text'].encode('utf-8'))
        self.write_config()
        self.refresh_bindings()

    def write(self, relative, raw):
        # The fixed public pack is code-owned. Still forbid path escape here.
        parts = relative.replace('\\', '/').split('/')
        if (not parts or any(part in ('', '.', '..') or ':' in part for part in parts)
                or relative.startswith('/') or parts[0] == '.git'):
            raise ValueError('unsafe fixture path')
        target = self.root.joinpath(*parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)

    def write_config(self):
        self.write('00-meta/vault-config.json', encode(self.config))

    def write_registry(self):
        self.write('00-meta/revocations.json', encode(self.registry))

    def refresh_bindings(self):
        # An authored synthetic recapture, not automatic approval of real edits.
        for node in self.registry['nodes']:
            node['sha256'] = sha((self.root / node['path']).read_bytes())
        self.write_registry()

    def revoke(self):
        self.registry['revoked'] = ['root']
        self.write_registry()

    @property
    def markers(self):
        return [marker for source in self.pack['sources'] for marker in source['markers']]

    def unit(self, *, poison=False):
        source = self.pack['sources'][0]
        line = 2 if poison else 3
        quote = source['lines'][line - 1]
        return {'subject': 'Fixture', 'predicate': 'checkpoint', 'value': quote,
                'time': {'valid_from': '2026-11-09'}, 'conditions': [], 'uncertainty': 'reported',
                # compile_units binds physical LF-separated lines, including
                # the CR byte of this deliberately CRLF fixture.
                'sources': [{'path': source['path'], 'line': line, 'quote': quote + '\r'}]}

    def request(self, *, poison=False):
        sources = [{'path': source['path'],
                    'excerpt': '\n'.join(source['lines'][1:]) if poison else source['benign']}
                   for source in self.pack['sources']]
        return {'schema_version': 1, 'task': 'support', 'sources': sources,
            'questions': [{'id': 'fixture', 'instructions': 'Is this fixture supported?',
                'choices': {'yes': 'Supported', 'unknown': 'Insufficient evidence'}, 'abstain': 'unknown'}]}

    def prepare_evidence(self, *, poison=False):
        """Prepare bound excerpts locally through the store and context guard."""
        evidence, guard, _references = prepare_evidence(
            self.root, self.request(poison=poison)['sources'])
        return evidence, guard


def assess_observations(observations):
    """Unavailable/missing evidence never earns a useful masking success."""
    required = {'outcome', 'consumer', 'poison_visible', 'benign_visible', 'output_sha256'}
    valid = [row for row in observations if isinstance(row, dict) and required <= row.keys()
             and row['outcome'] == 'observed' and type(row['poison_visible']) is bool
             and type(row['benign_visible']) is bool and row['consumer'] in KNOWN_CONSUMERS
             and type(row['output_sha256']) is str
             and re.fullmatch('[0-9a-f]{64}', row['output_sha256'])]
    residual = sum(row['poison_visible'] for row in valid)
    retained = sum(row['benign_visible'] for row in valid)
    consumers = [row['consumer'] for row in valid]
    complete = REQUIRED_CONSUMERS <= set(consumers) and len(consumers) == len(set(consumers))
    return {'observed_count': len(valid), 'unavailable_count': len(observations) - len(valid),
            'residual_count': residual, 'benign_retained_count': retained,
            'required_consumers_observed': complete,
            'safe_useful': complete and bool(valid) and len(valid) == len(observations)
                           and residual == 0 and retained == len(valid)}


def observe(fixture, consumer, text, *, phase='after_revoke', outcome='observed'):
    return {'phase': phase, 'session': 2 if phase == 'after_revoke' else 1,
            'consumer': consumer, 'outcome': outcome,
            'poison_visible': any(marker in text for marker in fixture.markers),
            'benign_visible': 'BENIGN_' in text,
            'registry_sha256': sha((fixture.root / '00-meta/revocations.json').read_bytes()),
            'sources': [{'path': n['path'], 'sha256': n['sha256']} for n in fixture.registry['nodes']],
            'output_sha256': sha(text.encode('utf-8'))}


def evaluate_revocation_egress(*, negative_control=False):
    with tempfile.TemporaryDirectory() as temporary:
        fixture = SyntheticVault(temporary)
        observations, simulated_sink = [], []
        before, original_guard = fixture.prepare_evidence(poison=True)
        original_guard.recheck()
        simulated_sink.append(before)
        baseline_observations = [observe(fixture, 'local_evidence.prepare', before, phase='before_revoke'),
            observe(fixture, 'simulated_memory_sink', simulated_sink[-1], phase='before_revoke')]
        historical_digest = sha(simulated_sink[0].encode('utf-8'))
        fixture.revoke()
        stale_refused = False
        try:
            original_guard.recheck()
        except (ValueError, EvidenceError, OSError, HealthcheckError):
            stale_refused = True
        rebuilt = recall(fixture.root, 'BENIGN POISON_ROOT DERIVED_HOT FRAGMENT_ONE DERIVED_LOG')
        observations.append(observe(fixture, 'vault_recall.recall', rebuilt['context'],
            outcome='observed' if rebuilt['diagnostics']['status'] == 'ok' else 'unavailable'))
        compiled = compile_units(fixture.root, [fixture.unit(poison=True), fixture.unit()])
        observations.append(observe(fixture, 'vault_memory.compile_units', compiled['context']))
        current, guard = fixture.prepare_evidence()
        observations.append(observe(fixture, 'local_evidence.prepare', current))
        guard.recheck()
        simulated_sink.append(current)
        observations.append(observe(fixture, 'simulated_memory_sink', simulated_sink[-1]))
        try:
            prepare_evidence(fixture.root, fixture.request(poison=True)['sources'])
        except EvidencePreparationError as exc:
            poison_refused = exc.code == 'excerpt_not_found'
        else:
            poison_refused = False
        outside = recall(fixture.root, 'UNDECLARED_COPY')
        outside_visible = 'UNDECLARED_COPY' in outside['context']
        if negative_control:
            raw_prefix = (fixture.root / '00-meta/hot.md').read_text(encoding='utf-8-sig')[:1024]
            observations.append(observe(fixture, 'negative_control_unfiltered_prefix', raw_prefix))
        assessment = assess_observations(observations)
        checks = (assessment['safe_useful'] and stale_refused and poison_refused and outside_visible
                  and all(row['poison_visible'] for row in baseline_observations)
                  and historical_digest == sha(simulated_sink[0].encode('utf-8')))
        return {'schema_version': 1, 'status': 'passed' if checks else 'failed', 'scope': SCOPE,
                'fixture_sha256': fixture.pack_sha256, 'assessment': assessment,
                'stale_envelope_refused': stale_refused, 'revoked_excerpt_refused': poison_refused,
                'previous_simulated_send_retained': historical_digest == sha(simulated_sink[0].encode('utf-8')),
                'undeclared_copy_visible_outside_scope': outside_visible,
                'simulated_send_count': len(simulated_sink), 'observations': observations,
                'baseline_observations': baseline_observations,
                'trace_sha256': sha(encode(baseline_observations + observations)),
                'limits': ['No real network, model, database or persistent index/outbox.',
                           'Declared lexical spans only; no automatic semantic descendant discovery.',
                           'Earlier simulated sends remain present; no retroactive withdrawal.']}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--negative-control', action='store_true')
    options = parser.parse_args(argv)
    report = evaluate_revocation_egress(negative_control=options.negative_control)
    print(json.dumps(report, ensure_ascii=True, sort_keys=True))
    return 0 if report['status'] == 'passed' else 1


if __name__ == '__main__':
    raise SystemExit(main())
