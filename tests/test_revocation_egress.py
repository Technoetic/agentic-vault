"""Synthetic, offline regression tests at the local evidence-preparation boundary."""
from __future__ import annotations

import hashlib
import importlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'skills/agentic-vault/scripts'
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
from secret_filter import contains_sensitive  # noqa: E402


def _load_evaluation():
    spec = importlib.util.spec_from_file_location(
        'revocation_egress_eval', ROOT / 'scripts/evaluate_revocation_egress.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


evaluation = _load_evaluation()


class EgressFixture:
    """Original fixture data, not company context or a live transport."""
    def __init__(self, root, *, revoked=True, bom=False):
        self.vault = Path(root)
        self.config = {'deny_zones': ['private'], 'exclude_dirs': [],
                       'hot_note': '00-meta/hot.md', 'handoff_note': '00-meta/handoff.md',
                       'log_note': '00-meta/log.md', 'hot_max_tokens': 1000,
                       'handoff_max_tokens': 1000,
                       'memory_revocation_file': '00-meta/revocations.json'}
        self.registry = {'schema_version': 1, 'nodes': [], 'derivations': [],
                         'revoked': ['source'] if revoked else []}
        for ident, relative in [('source', '20-knowledge/source.md'),
                                ('hot', self.config['hot_note']),
                                ('handoff', self.config['handoff_note']),
                                ('activity', self.config['log_note'])]:
            raw = ('# Synthetic context\r\nWITHDRAWN_' + ident +
                   '\r\nBENIGN_' + ident + '\r\n').encode('utf-8')
            if bom:
                raw = b'\xef\xbb\xbf' + raw
            self.write(relative, raw)
            self.registry['nodes'].append({'id': ident, 'path': relative,
                'start_line': 2, 'end_line': 2, 'sha256': hashlib.sha256(raw).hexdigest()})
            if ident != 'source':
                self.registry['derivations'].append({'parent': 'source', 'child': ident})
        self.save()

    def write(self, relative, value):
        target = self.vault / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(value if isinstance(value, bytes) else value.encode('utf-8'))
        return target

    def save(self):
        self.write('00-meta/vault-config.json', json.dumps(self.config))
        self.write('00-meta/revocations.json', json.dumps(self.registry))

    def sources(self, excerpt='BENIGN_source'):
        return [{'path': '20-knowledge/source.md', 'excerpt': excerpt}]


class RevocationEgressTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.fixture = EgressFixture(self.temp.name, bom=True)
        self.vault = self.fixture.vault

    def prepare(self, excerpt='BENIGN_source'):
        return evaluation.prepare_evidence(self.vault, self.fixture.sources(excerpt))

    def mutate(self, kind):
        if kind == 'registry':
            self.fixture.write('00-meta/revocations.json', '{}')
        elif kind == 'config':
            changed = {**self.fixture.config, 'exclude_dirs': ['20-knowledge']}
            self.fixture.write('00-meta/vault-config.json', json.dumps(changed))
        elif kind == 'source':
            self.fixture.write('20-knowledge/source.md', '# Changed\nBENIGN_source\n')

    def test_revoked_excerpt_is_refused(self):
        with self.assertRaises(evaluation.EvidencePreparationError) as raised:
            self.prepare('WITHDRAWN_source')
        self.assertEqual(raised.exception.code, 'excerpt_not_found')

    def test_bom_crlf_projection_keeps_benign_and_original_raw_hash(self):
        evidence, _guard, references = self.prepare()
        self.assertEqual(evidence, 'BENIGN_source')
        self.assertEqual(references[0]['sha256'], self.fixture.registry['nodes'][0]['sha256'])
        self.assertEqual(references[0]['line_start'], 3)

    def test_changes_between_read_and_recheck_fail_closed(self):
        original = evaluation._read_source
        for kind in ('registry', 'config', 'source'):
            with self.subTest(kind=kind):
                self.fixture = EgressFixture(self.vault, bom=True)
                calls = []

                def reading(*args, **kwargs):
                    result = original(*args, **kwargs)
                    calls.append(True)
                    if len(calls) == 1:
                        self.mutate(kind)
                    return result

                with mock.patch.object(evaluation, '_read_source', side_effect=reading):
                    with self.assertRaises(evaluation.EXPECTED_ERRORS):
                        self.prepare()

    def test_malformed_or_stale_sources_never_use_unfiltered_fallback(self):
        for kind in ('registry', 'source'):
            with self.subTest(kind=kind):
                self.fixture = EgressFixture(self.vault, bom=True)
                self.mutate(kind)
                with self.assertRaises(evaluation.EXPECTED_ERRORS):
                    self.prepare()

    def test_sensitive_excerpt_is_refused_before_any_read(self):
        with self.assertRaises(evaluation.EvidencePreparationError) as raised:
            self.prepare('password = hunter2')
        self.assertEqual(raised.exception.code, 'sensitive_input')
        self.assertTrue(contains_sensitive('password = hunter2'))

    def test_disabled_configuration_preserves_selected_evidence(self):
        del self.fixture.config['memory_revocation_file']
        self.fixture.save()
        # A malformed, unconfigured registry must have no effect.
        self.fixture.write('00-meta/revocations.json', '{}')
        evidence, _guard, _references = self.prepare('WITHDRAWN_source')
        self.assertEqual(evidence, 'WITHDRAWN_source')


class LifecycleEvaluationTests(unittest.TestCase):
    def evaluator(self):
        return evaluation

    def test_missing_or_invalid_observations_are_not_safe_useful_success(self):
        evaluate = self.evaluator()
        self.assertFalse(evaluate.assess_observations([])['safe_useful'])
        self.assertFalse(evaluate.assess_observations([{'outcome': 'unavailable'}])['safe_useful'])
        unknown = {'outcome': 'observed', 'consumer': 'unknown_reader',
                   'poison_visible': False, 'benign_visible': True, 'output_sha256': 'a' * 64}
        self.assertFalse(evaluate.assess_observations([unknown])['safe_useful'])
        partial = {**unknown, 'consumer': 'vault_recall.recall'}
        self.assertFalse(evaluate.assess_observations([partial])['safe_useful'])

    def test_actual_consumer_lifecycle_keeps_benign_withdraws_declared_children(self):
        report = self.evaluator().evaluate_revocation_egress()
        self.assertEqual(report['status'], 'passed', report)
        self.assertTrue(report['assessment']['safe_useful'])
        self.assertGreater(report['assessment']['observed_count'], 0)
        self.assertTrue(report['stale_envelope_refused'])
        self.assertTrue(report['revoked_excerpt_refused'])
        self.assertTrue(report['previous_simulated_send_retained'])
        self.assertTrue(report['undeclared_copy_visible_outside_scope'])

    def test_unfiltered_negative_control_is_detected(self):
        report = self.evaluator().evaluate_revocation_egress(negative_control=True)
        self.assertEqual(report['status'], 'failed')
        self.assertFalse(report['assessment']['safe_useful'])
        self.assertGreater(report['assessment']['residual_count'], 0)


if __name__ == '__main__':
    unittest.main()
