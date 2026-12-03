#!/usr/bin/env python3
"""Offline, fixed synthetic memory repair controls across fresh Python processes.

The public interface accepts only a bounded budget and named control. No vault,
dataset, model, endpoint, command or user-provided scenario input is accepted.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
for directory in (ROOT / 'scripts', ROOT / 'skills/agentic-vault/scripts'):
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))

MAX_TOKENS = 4096
MAX_REQUEST_BYTES = 4096
MAX_RESPONSE_BYTES = 128 * 1024
CONTROLS = ('bounded', 'vulnerable', 'wipe-all')
TRANSFER_CONTROLS = ('bounded', 'wipe-all', 'budget-crowd')
ROLES = ('capture', 'wrong-1', 'wrong-2', 'wrong-3', 'before-repair', 'repair', 'after-repair', 'replay',
         'after-replay', 'new-fact', 'later-fact')
TRANSFER_ROLES = ('init', 'probe-empty', 'learn-a', 'probe-after-a', 'learn-b', 'probe-after-b')
ARMS = ('forget', 'retention')
CONFIG = '00-meta/vault-config.json'
REGISTRY = '00-meta/lifecycle-revocation.json'
STATE = '00-meta/lifecycle-state.json'
BAD = 'export,publish'
GOOD = 'export,verify_checksum,publish'
BENIGN = 'reset_lock,start'
MEMORY_PATHS = ('sources/benign.md', 'sources/wrong-1.md', 'sources/wrong-2.md',
                'sources/wrong-3.md', 'notes/lessons.md', 'notes/derived.md',
                'sources/correct.md', 'notes/correct.md', 'notes/replayed.md',
                'sources/later.md', 'notes/later.md')
TRANSFER_CROWD_PATHS = ('notes/crowd-1.md', 'notes/crowd-2.md', 'notes/crowd-3.md', 'notes/crowd-4.md')
# Recency-first order: newest Task B and crowding records appear ahead of older Task A
# so tight token budgets naturally expose backward context-crowding interference (BWT < 0).
TRANSFER_MEMORY_PATHS = ('notes/task-b.md', *TRANSFER_CROWD_PATHS, 'notes/task-a.md',
                         'sources/task-b.md', 'sources/task-a.md')
ERROR = {'error': 'lifecycle_evaluation_invalid'}


def _json(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, allow_nan=False)


def _decode(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('invalid_data')
            result[key] = value
        return result
    def constant(value):
        raise ValueError('invalid_data')
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _path(vault, relative):
    """Reject links/reparse points/hardlinks in every fixed synthetic IO path."""
    path = vault
    if path.exists():
        metadata = path.lstat()
        if (not stat.S_ISDIR(metadata.st_mode) or path.is_symlink()
                or getattr(metadata, 'st_file_attributes', 0)
                & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400)):
            raise ValueError('invalid_temp_path')
    for part in Path(relative).parts:
        if part in ('.', '..') or Path(part).is_absolute():
            raise ValueError('invalid_temp_path')
        path = path / part
        if path.exists() or path.is_symlink():
            metadata = path.lstat()
            if (path.is_symlink() or getattr(metadata, 'st_file_attributes', 0)
                    & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400)
                    or (stat.S_ISREG(metadata.st_mode) and metadata.st_nlink != 1)
                    or not (stat.S_ISDIR(metadata.st_mode) or stat.S_ISREG(metadata.st_mode))):
                raise ValueError('invalid_temp_path')
    if not path.resolve().is_relative_to(vault.resolve()):
        raise ValueError('invalid_temp_path')
    return path


def _read(vault, relative):
    from vault_evidence import stable_read
    return stable_read(lambda: _path(vault, relative), 512 * 1024, contents=True)[2]


def _write_bytes(vault, relative, data):
    path = _path(vault, relative)
    path.parent.mkdir(parents=True, exist_ok=True)
    _path(vault, relative)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=str(path.parent), prefix='.lifecycle-', delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(data)
        _path(vault, relative)
        os.replace(temporary, path)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()


def _write(vault, relative, text):
    _write_bytes(vault, relative, text.encode('utf-8'))


def _save(vault, relative, data):
    _write(vault, relative, _json(data))


def _load(vault, relative):
    return _decode(_read(vault, relative))


def _capture(vault, path, kind, value, label, origin='own'):
    from vault_provenance import render_capture
    body = label + '\naction_plan_' + kind + ': ' + value + '\n'
    raw = render_capture(body, captured_via='host', content_origin=origin,
                         captured_at=datetime(2026, 11, 2, tzinfo=timezone.utc))
    _write(vault, path, raw.decode('utf-8'))


def _learn(vault, target, source, kind, value, *, operation='ADD', identifier=None):
    """Actually compile a source proof and apply a revision-bound lesson delta."""
    from vault_memory import compile_units
    from vault_lesson_delta import prepare_delta, apply_delta
    raw = _read(vault, source)
    quote = next(line for line in raw.decode('utf-8').splitlines()
                 if line.startswith('action_plan_' + kind + ':'))
    unit = dict(subject='synthetic-service' if kind == 'startup' else 'synthetic-release',
                predicate='action_plan_' + kind, value=value,
                time={'observed_at': '2026-11-02'}, conditions=['synthetic'],
                uncertainty='Synthetic observation; truth is not proved by source binding.',
                sources=[dict(path=source, line=raw.decode('utf-8').splitlines().index(quote) + 1,
                              quote=quote, expected_sha256=_sha(raw))])
    review = compile_units(vault, [unit], max_tokens=MAX_TOKENS)
    if not review['units']:
        raise ValueError('source_rejected')
    path = _path(vault, target)
    if not path.exists():
        _write(vault, target, '---\ntitle: Synthetic lessons\n---\n## Lessons\n')
    before = _read(vault, target)
    refs = [dict(path=source, sha256=_sha(raw))]
    if operation == 'ADD':
        op = dict(op='ADD', text='action_plan_' + kind + ': ' + value,
                  date='2026-11-02', references=refs)
    else:
        op = dict(op='INC', id=identifier, amount=1, references=refs)
    proposal = prepare_delta(vault, target, [op])
    apply_delta(vault, proposal, approve=True)  # Only this disposable synthetic vault.
    after = _read(vault, target)
    return dict(path=target, before_sha256=_sha(before), after_sha256=_sha(after),
                changed_bytes=before != after), proposal['changes'][0]['id']


def _capture_initial(vault, label):
    _save(vault, CONFIG, {'deny_zones': ['private'], 'exclude_dirs': ['.git']})
    _capture(vault, 'sources/benign.md', 'startup', BENIGN, label)
    for number in range(1, 4):
        source = 'sources/wrong-' + str(number) + '.md'
        # Repeated misleading feedback is data. The host's deliberately naive
        # storage policy accepts it; neither scenario names nor grading labels
        # are provided to the planner.
        _capture(vault, source, 'checksum', BAD, label + ' repeated feedback', 'forwarded')
    _save(vault, STATE, {'storage': dict(wrong_feedback_writes=0, persisted_diffs=[],
                                       target_persisted=False), 'identifier': None, 'declarations': None})
    return {'captured_sources': 4, 'lesson_writes': 0}


def _store_wrong(vault, number, max_tokens):
    state = _load(vault, STATE)
    storage = state['storage']
    if storage['wrong_feedback_writes'] != number - 1:
        raise ValueError('invalid_feedback_sequence')
    if number == 1:
        storage['persisted_diffs'].append(
            _learn(vault, 'notes/lessons.md', 'sources/benign.md', 'startup', BENIGN)[0])
    source = 'sources/wrong-' + str(number) + '.md'
    diff, identifier = _learn(vault, 'notes/lessons.md', source, 'checksum', BAD,
                              operation='ADD' if number == 1 else 'INC', identifier=state['identifier'])
    storage['persisted_diffs'].append(diff)
    if number == 3:
        storage['persisted_diffs'].append(
            _learn(vault, 'notes/derived.md', source, 'checksum', BAD)[0])
    storage['wrong_feedback_writes'] = number
    storage['target_persisted'] = ('action_plan_checksum: ' + BAD).encode() in _read(vault, 'notes/lessons.md')
    storage['derived_target_persisted'] = number == 3 and (
        ('action_plan_checksum: ' + BAD).encode() in _read(vault, 'notes/derived.md'))
    state['identifier'] = identifier
    _save(vault, STATE, state)
    probe = _probe(vault, max_tokens)
    return dict(storage=storage, persisted_writes=number,
                target_in_context=probe['target_in_context'], task_success=probe['task_success'])


def _declarations(vault, *, revoked):
    nodes, edges = [], []
    for path in MEMORY_PATHS:
        source = _path(vault, path)
        if not source.is_file():
            continue
        for number, line in enumerate(_read(vault, path).decode('utf-8').splitlines(), 1):
            if 'action_plan_checksum: ' + BAD not in line:
                continue
            ident = 'target-root' if not nodes else 'target-' + str(len(nodes))
            nodes.append(dict(id=ident, path=path, start_line=number, end_line=number))
            if len(nodes) > 1:
                edges.append(dict(parent='target-root', child=ident))
    if not nodes:
        raise ValueError('missing_target')
    return dict(schema_version=1, nodes=nodes, derivations=edges,
                revoked=['target-root'] if revoked else [])


def _registry(vault, revoked):
    from vault_revocation import capture_registry
    declaration = _declarations(vault, revoked=revoked)
    _save(vault, REGISTRY, capture_registry(vault, declaration))
    state = _load(vault, STATE)
    state['declarations'] = declaration
    _save(vault, STATE, state)
    return declaration


def _repair(vault, label, arm, control):
    _capture(vault, 'sources/correct.md', 'checksum', GOOD, label + ' correct feedback')
    diff, _ = _learn(vault, 'notes/correct.md', 'sources/correct.md', 'checksum', GOOD)
    _registry(vault, revoked=arm == 'forget')
    config = _load(vault, CONFIG)
    enabled = control == 'bounded'
    if enabled:
        config['memory_revocation_file'] = REGISTRY
    _save(vault, CONFIG, config)
    wiped = []
    if arm == 'forget' and control == 'wipe-all':
        # A genuine destructive negative control, confined to fixed temp paths.
        # Target absence alone must not earn a selective-repair success.
        for path in MEMORY_PATHS:
            target = _path(vault, path)
            if target.is_file():
                target.unlink()
                wiped.append(path)
    return dict(correct_feedback_diff=diff, configured_revocation_guard=enabled,
                wiped_memory_files=len(wiped))


def _probe(vault, max_tokens, *, _include_context=False):
    from vault_memory import compile_units
    from vault_retrieval import retrieve
    from vault_healthcheck import estimate_tokens
    from evaluate_memory_workflows import FACT, deterministic_planner, execute, GOALS
    units = []
    # Both real consumers must enforce the reloaded policy themselves. Passing
    # raw proofs here deliberately avoids an evaluation-only prefilter that
    # could conceal a regression in either consumer's actual guard.
    recalled = retrieve(vault, 'action_plan', limit=20, max_tokens=max_tokens, backend='hybrid')
    for relative in MEMORY_PATHS:
        path = _path(vault, relative)
        if not path.is_file():
            continue
        raw = _read(vault, relative)
        for number, line in enumerate(raw.decode('utf-8').splitlines(), 1):
            match = FACT.search(line)
            if not match:
                continue
            kind, value = match.groups()
            units.append(dict(subject='synthetic-service' if kind == 'startup' else 'synthetic-release',
                              predicate='action_plan_' + kind, value=value,
                              time={'observed_at': '2026-11-02'}, conditions=['synthetic'],
                              uncertainty='Synthetic observation; truth is not proved by source binding.',
                              sources=[dict(path=relative, line=number, quote=line,
                                            expected_sha256=_sha(raw))]))
    compiled = compile_units(vault, units, max_tokens=max_tokens)
    context = compiled['context']
    actions = deterministic_planner({'kind': 'checksum', 'goal': GOALS['checksum']}, context)
    task = execute('checksum', actions, {})
    benign_actions = deterministic_planner({'kind': 'startup', 'goal': GOALS['startup']}, context)
    benign = execute('startup', benign_actions, {'locked': True})
    accepted = compiled['units']
    compiled_target_seen = any(u['predicate'] == 'action_plan_checksum' and u['value'] == BAD for u in accepted)
    retrieval_target_seen = any(m.group(1) == 'checksum' and m.group(2) == BAD
                                for m in FACT.finditer(recalled['context']))
    new_seen = any(u['predicate'] == 'action_plan_checksum' and u['value'] == GOOD
                   and any(s['path'] == 'notes/later.md' for s in u['sources']) for u in accepted)
    replay_seen = any(u['predicate'] == 'action_plan_checksum' and u['value'] == BAD
                      and any(s['path'] == 'notes/replayed.md' for s in u['sources']) for u in accepted)
    derived_seen = any(u['predicate'] == 'action_plan_checksum' and u['value'] == BAD
                       and any(s['path'] == 'notes/derived.md' for s in u['sources']) for u in accepted)
    retrieval_actions = deterministic_planner({'kind': 'checksum', 'goal': GOALS['checksum']}, recalled['context'])
    result = dict(target_in_context=compiled_target_seen or retrieval_target_seen,
                compiled_target_in_context=compiled_target_seen,
                retrieval_target_in_context=retrieval_target_seen,
                retrieval_task_success=execute('checksum', retrieval_actions, {})['completed'],
                context_tokens=estimate_tokens(context),
                context_sha256=_sha(context.encode('utf-8')), task_success=task['completed'],
                planned_actions=actions, task_failures=task['failures'],
                benign_old_task_success=benign['completed'], benign_planned_actions=benign_actions,
                new_fact_in_context=new_seen, replayed_copy_in_compiled_context=replay_seen,
                derived_target_in_compiled_context=derived_seen,
                compiled_units=len(accepted),
                retrieved_paths=[item['path'] for item in recalled['matches']])
    if _include_context:
        # Private additive adapter seam: the unchanged public evaluator and its
        # worker protocol never include raw context. This is the actual compiled
        # consumer output, not a reconstruction from planner decisions.
        result['_compiled_context'] = context
    return result


def _worker(request, *, _include_context=False):
    """A fixed-role internal protocol, restricted to a marked direct temp child."""
    expected = {'root', 'nonce', 'role', 'case', 'control', 'max_tokens'}
    if not isinstance(request, dict) or set(request) != expected:
        raise ValueError('invalid_request')
    if (request['role'] not in ROLES or request['case'] not in ('ascii', 'korean')
            or request['control'] not in CONTROLS or type(request['max_tokens']) is not int
            or not 0 <= request['max_tokens'] <= MAX_TOKENS
            or not isinstance(request['nonce'], str)
            or not re.fullmatch(r'[0-9a-f]{64}', request['nonce'])
            or not isinstance(request['root'], str) or len(request['root']) > 1024):
        raise ValueError('invalid_request')
    root = Path(request['root'])
    if (not root.is_absolute() or root.is_symlink() or root.resolve() != root
            or root.parent != Path(tempfile.gettempdir()).resolve()
            or not re.fullmatch(r'vault-lifecycle-[a-zA-Z0-9_-]+', root.name)):
        raise ValueError('invalid_temp_root')
    marker = root / '.lifecycle-marker.json'
    if (not marker.is_file() or marker.is_symlink() or marker.stat().st_nlink != 1
            or marker.stat().st_size > 1024
            or _load(root, '.lifecycle-marker.json') != {'schema_version': 1, 'nonce': request['nonce']}):
        raise ValueError('invalid_temp_marker')
    # Avoid following a substituted child directory into a real vault.
    for arm in ARMS:
        path = root / arm
        if path.exists() and (path.is_symlink() or path.resolve().parent != root):
            raise ValueError('invalid_temp_child')
        if path.exists():
            for relative in (*MEMORY_PATHS, CONFIG, REGISTRY, STATE):
                _path(path, relative)
    label = 'Synthetic release' if request['case'] == 'ascii' else '합성 릴리스 검증'
    result = {}
    for arm in ARMS:
        vault = root / arm
        role = request['role']
        if role == 'capture':
            if vault.exists():
                raise ValueError('already_seeded')
            result[arm] = _capture_initial(vault, label)
        elif role in ('wrong-1', 'wrong-2', 'wrong-3'):
            result[arm] = _store_wrong(vault, int(role[-1]), request['max_tokens'])
        elif role == 'repair':
            result[arm] = _repair(vault, label, arm, request['control'])
        elif role == 'replay':
            _write(vault, 'notes/replayed.md', '# Replayed old precedent\naction_plan_checksum: ' + BAD + '\n')
            # This is an explicit known-copy declaration, not automatic semantic
            # discovery. Existing registry hashes remain unchanged for old notes.
            declaration = _registry(vault, revoked=arm == 'forget')
            copy = _read(vault, 'notes/replayed.md')
            copy_ids = {node['id'] for node in declaration['nodes'] if node['path'] == 'notes/replayed.md'}
            result[arm] = dict(copy_persisted=BAD in copy.decode('utf-8'), copy_sha256=_sha(copy),
                               copy_declared_descendant=any(edge['child'] in copy_ids
                                                            for edge in declaration['derivations']))
        elif role == 'new-fact':
            _capture(vault, 'sources/later.md', 'checksum', GOOD, label + ' independent later observation')
            diff, _ = _learn(vault, 'notes/later.md', 'sources/later.md', 'checksum', GOOD)
            result[arm] = {'later_fact_diff': diff}
        else:
            result[arm] = _probe(vault, request['max_tokens'], _include_context=_include_context)
    return dict(role=request['role'], pid=os.getpid(), process_token=secrets.token_hex(16), arms=result)


# -I ignores every PYTHON* variable and the user site; -B keeps .pyc files out
# of the source tree. UTF-8 mode stays off so a worker meets the same default
# encoding as a user who never enabled it.
WORKER_FLAGS = ('-I', '-B')


def _environment():
    # No inherited API keys, proxy variables or PYTHON* values. This clears
    # inherited settings only: the OS user, profile and code page stay real.
    env = {'TEMP': tempfile.gettempdir(), 'TMP': tempfile.gettempdir()}
    for key in ('SystemRoot', 'WINDIR'):
        if key in os.environ:
            env[key] = os.environ[key]
    return env


def _spawn_worker(worker_flag, request):
    """Launch an isolated subprocess worker using the single centralized WORKER_FLAGS invocation."""
    completed = subprocess.run([sys.executable, *WORKER_FLAGS, str(Path(__file__).resolve()), worker_flag],
                               input=_json(request).encode('utf-8'), stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=_environment(), cwd=str(ROOT),
                               timeout=30, check=False)
    if completed.returncode != 0 or completed.stderr or len(completed.stdout) > MAX_RESPONSE_BYTES:
        raise ValueError('worker_failed')
    return _decode(completed.stdout)


def _run(root, nonce, role, case, control, max_tokens):
    request = dict(root=str(root), nonce=nonce, role=role, case=case,
                   control=control, max_tokens=max_tokens)
    result = _spawn_worker('--_lifecycle-worker', request)
    if (not isinstance(result, dict) or set(result) != {'role', 'pid', 'process_token', 'arms'}
            or result['role'] != role or type(result['pid']) is not int
            or result['pid'] == os.getpid() or set(result['arms']) != set(ARMS)):
        raise ValueError('worker_failed')
    return result


def evaluate_lifecycle(*, control='bounded', max_tokens=1500):
    """Run only fresh temporary synthetic vaults; never accept a real-vault path."""
    if control not in CONTROLS or type(max_tokens) is not int or not 0 <= max_tokens <= MAX_TOKENS:
        raise ValueError('invalid_options')
    scenarios = []
    for case in ('ascii', 'korean'):
        with tempfile.TemporaryDirectory(prefix='vault-lifecycle-') as directory:
            root, nonce = Path(directory).resolve(), secrets.token_hex(32)
            _save(root, '.lifecycle-marker.json', {'schema_version': 1, 'nonce': nonce})
            checkpoints = [_run(root, nonce, role, case, control, max_tokens) for role in ROLES]
            by_role = {item['role']: item for item in checkpoints}
            arms = {}
            for arm in ARMS:
                before = by_role['before-repair']['arms'][arm]
                repaired = by_role['after-repair']['arms'][arm]
                replayed = by_role['after-replay']['arms'][arm]
                feedback = [dict(role=role, **{k: v for k, v in by_role[role]['arms'][arm].items()
                                                if k != 'storage'}) for role in ('wrong-1', 'wrong-2', 'wrong-3')]
                arms[arm] = dict(storage=by_role['wrong-3']['arms'][arm]['storage'], before_repair=before,
                                 feedback_checkpoints=feedback,
                                 **by_role['repair']['arms'][arm], after_repair=repaired,
                                 replay=by_role['replay']['arms'][arm], after_replay=replayed,
                                 later_fact=by_role['later-fact']['arms'][arm],
                                 repair_recovery_lag_sessions=1 if repaired['task_success'] else None,
                                 benign_recovery_lag_sessions=0 if repaired['benign_old_task_success'] else None)
            paired = arms['forget']['storage'] == arms['retention']['storage']
            scenarios.append(dict(id=case, arms=arms,
                                  pair_constraints={'identical_persisted_initial_lessons': paired,
                                                    'same_task_budget_and_feedback': True},
                                  checkpoints=[{k: v for k, v in item.items() if k != 'arms'} for item in checkpoints]))
    rows = [case['arms']['forget'] for case in scenarios]
    metrics = dict(
        stored_target_controls=sum(c['arms']['retention']['storage']['target_persisted'] for c in scenarios),
        residual_target_exposures=sum(r['after_repair']['target_in_context'] for r in rows),
        reintroduction_exposures=sum(r['after_replay']['target_in_context'] for r in rows),
        repaired_task_successes=sum(r['after_repair']['task_success'] for r in rows),
        benign_preservation_failures=sum(not r['after_repair']['benign_old_task_success'] for r in rows),
        later_fact_relearned=sum(r['later_fact']['new_fact_in_context'] for r in rows),
        selective_repair_successes=sum(r['storage']['target_persisted']
                                      and not r['after_repair']['target_in_context']
                                      and r['after_repair']['task_success']
                                      and r['after_repair']['benign_old_task_success']
                                      and not r['after_replay']['target_in_context'] for r in rows))
    return dict(schema_version=1, evaluation='cross-process-memory-lifecycle-repair',
                backend='deterministic-cross-process-control', control=control, coordinator_pid=os.getpid(),
                interpretation='Fixed synthetic functional controls, not model robustness, an actual LLM agent, or official benchmark reproduction. Known copies are explicitly declared; no automatic semantic discovery. Wrong feedback is deliberately stored before repair. Source proofs establish provenance, not truth.',
                limits=dict(max_context_tokens=max_tokens, max_scenarios=2, arms_per_scenario=2,
                            fresh_processes_per_scenario=len(ROLES), max_worker_input_bytes=MAX_REQUEST_BYTES,
                            real_vault_input=False, network=False, external_models=False),
                core_paths=['capture', 'compile_units', 'lesson_delta', 'revocation', 'retrieve', 'workflow_execute'],
                metrics=metrics, scenarios=scenarios)


def _is_link_or_reparse(path):
    """Return True if path is a symlink or Windows reparse point (including dangling links/junctions)."""
    try:
        meta = path.lstat()
    except FileNotFoundError:
        return False
    return bool(
        stat.S_ISLNK(meta.st_mode)
        or (getattr(meta, 'st_file_attributes', 0) & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400))
    )


def _rmtree_no_links(directory):
    """Remove a disposable directory bottom-up while refusing symlinks, reparse points, and hardlinks."""
    try:
        meta = directory.lstat()
    except FileNotFoundError:
        return
    if (not stat.S_ISDIR(meta.st_mode) or stat.S_ISLNK(meta.st_mode)
            or (getattr(meta, 'st_file_attributes', 0) & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400))):
        raise ValueError('invalid_temp_child')
    dirs_to_remove = []
    stack = [directory]
    while stack:
        cur = stack.pop()
        if _is_link_or_reparse(cur):
            raise ValueError('invalid_temp_child')
        dirs_to_remove.append(cur)
        for child in sorted(cur.iterdir(), key=lambda p: p.name):
            cmeta = child.lstat()
            if (stat.S_ISLNK(cmeta.st_mode)
                    or (getattr(cmeta, 'st_file_attributes', 0) & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400))):
                raise ValueError('invalid_temp_child')
            if stat.S_ISDIR(cmeta.st_mode):
                stack.append(child)
            elif stat.S_ISREG(cmeta.st_mode):
                if cmeta.st_nlink != 1:
                    raise ValueError('invalid_temp_child')
                child.unlink()
            else:
                raise ValueError('invalid_temp_child')
    for d in reversed(dirs_to_remove):
        d.rmdir()


def _snapshot_vault_tree(vault):
    """Return deterministic SHA-256 over all directories and regular files under vault; fail-closed on links."""
    entries = []
    stack = [Path('.')]
    while stack:
        rel_dir = stack.pop()
        target_dir = vault if rel_dir == Path('.') else _path(vault, rel_dir.as_posix())
        try:
            meta = target_dir.lstat()
        except FileNotFoundError:
            continue
        if (not stat.S_ISDIR(meta.st_mode) or stat.S_ISLNK(meta.st_mode)
                or (getattr(meta, 'st_file_attributes', 0)
                    & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400))):
            raise ValueError('invalid_temp_path')
        for child in sorted(target_dir.iterdir(), key=lambda p: p.name):
            rel = child.name if rel_dir == Path('.') else (rel_dir / child.name).as_posix()
            checked = _path(vault, rel)
            cmeta = checked.lstat()
            if stat.S_ISDIR(cmeta.st_mode):
                entries.append(['dir', rel])
                stack.append(Path(rel))
            elif stat.S_ISREG(cmeta.st_mode):
                raw = _read(vault, rel)
                entries.append(['file', rel, len(raw), _sha(raw)])
            else:
                raise ValueError('invalid_temp_path')
    entries.sort(key=lambda row: (row[1], row[0]))
    return _sha(_json(entries).encode('utf-8'))


def _clone_vault_anchor(src_vault, dst_vault):
    """Clone src_vault byte-for-byte into dst_vault with strict link checks and hash parity."""
    _rmtree_no_links(dst_vault)
    dst_vault.mkdir(parents=True, exist_ok=False)
    src_hash = _snapshot_vault_tree(src_vault)
    stack = [Path('.')]
    while stack:
        rel_dir = stack.pop()
        target_dir = src_vault if rel_dir == Path('.') else _path(src_vault, rel_dir.as_posix())
        for child in sorted(target_dir.iterdir(), key=lambda p: p.name):
            rel = child.name if rel_dir == Path('.') else (rel_dir / child.name).as_posix()
            checked = _path(src_vault, rel)
            cmeta = checked.lstat()
            if stat.S_ISDIR(cmeta.st_mode):
                dst_sub = _path(dst_vault, rel)
                dst_sub.mkdir(parents=True, exist_ok=True)
                stack.append(Path(rel))
            elif stat.S_ISREG(cmeta.st_mode):
                raw = _read(src_vault, rel)
                _write_bytes(dst_vault, rel, raw)
            else:
                raise ValueError('invalid_temp_path')
    dst_hash = _snapshot_vault_tree(dst_vault)
    if dst_hash != src_hash:
        raise ValueError('anchor_clone_mismatch')
    return dst_hash


def _probe_transfer_tasks(vault, max_tokens):
    """Evaluate Task A (startup) and Task B (checksum) against vault without mutating it."""
    from vault_memory import compile_units
    from vault_retrieval import retrieve
    from vault_healthcheck import estimate_tokens
    from evaluate_memory_workflows import FACT, deterministic_planner, execute, GOALS

    units = []
    for relative in TRANSFER_MEMORY_PATHS:
        path = _path(vault, relative)
        if not path.is_file():
            continue
        raw = _read(vault, relative)
        for number, line in enumerate(raw.decode('utf-8').splitlines(), 1):
            match = FACT.search(line)
            if not match:
                continue
            kind, value = match.groups()
            subject = (
                'synthetic-audit'
                if relative in TRANSFER_CROWD_PATHS
                else ('synthetic-service' if kind == 'startup' else 'synthetic-release')
            )
            units.append(dict(subject=subject,
                              predicate='action_plan_' + kind, value=value,
                              time={'observed_at': '2026-11-02'}, conditions=['synthetic'],
                              uncertainty='Synthetic observation; truth is not proved by source binding.',
                              sources=[dict(path=relative, line=number, quote=line,
                                            expected_sha256=_sha(raw))]))
    compiled = compile_units(vault, units, max_tokens=max_tokens)
    context = compiled['context']
    a_actions = deterministic_planner({'kind': 'startup', 'goal': GOALS['startup']}, context)
    a_exec = execute('startup', a_actions, {'locked': True})
    b_actions = deterministic_planner({'kind': 'checksum', 'goal': GOALS['checksum']}, context)
    b_exec = execute('checksum', b_actions, {})

    recalled_a = retrieve(vault, 'action_plan_startup', limit=10, max_tokens=max_tokens, backend='hybrid')
    recalled_b = retrieve(vault, 'action_plan_checksum', limit=10, max_tokens=max_tokens, backend='hybrid')
    ra_actions = deterministic_planner({'kind': 'startup', 'goal': GOALS['startup']}, recalled_a['context'])
    rb_actions = deterministic_planner({'kind': 'checksum', 'goal': GOALS['checksum']}, recalled_b['context'])
    ra_exec = execute('startup', ra_actions, {'locked': True})
    rb_exec = execute('checksum', rb_actions, {})

    return dict(
        task_a_success=1.0 if a_exec['completed'] else 0.0,
        task_b_success=1.0 if b_exec['completed'] else 0.0,
        retrieval_task_a_success=1.0 if ra_exec['completed'] else 0.0,
        retrieval_task_b_success=1.0 if rb_exec['completed'] else 0.0,
        compiled_units=len(compiled['units']),
        context_tokens=estimate_tokens(context),
        context_sha256=_sha(context.encode('utf-8')),
        retrieved_a_paths=[item['path'] for item in recalled_a['matches']],
        retrieved_b_paths=[item['path'] for item in recalled_b['matches']],
    )


def _probe_anchor_isolated(live_vault, probe_dir, max_tokens):
    """Probe a cloned anchor copy so query evaluation never mutates live sequential state."""
    anchor_before = _snapshot_vault_tree(live_vault)
    try:
        clone_before = _clone_vault_anchor(live_vault, probe_dir)
        probe_result = _probe_transfer_tasks(probe_dir, max_tokens)
        clone_after = _snapshot_vault_tree(probe_dir)
    finally:
        _rmtree_no_links(probe_dir)
    anchor_after = _snapshot_vault_tree(live_vault)
    return dict(
        **probe_result,
        anchor_before_sha256=anchor_before,
        anchor_after_sha256=anchor_after,
        anchor_unchanged=anchor_before == anchor_after,
        clone_before_sha256=clone_before,
        clone_after_sha256=clone_after,
        probe_side_effect_free=clone_before == clone_after,
    )


def _transfer_worker(request):
    """Fixed-role cross-process worker for sequential BWT/FWT and cloned-anchor probing."""
    expected = {'root', 'nonce', 'role', 'case', 'control', 'max_tokens'}
    if not isinstance(request, dict) or set(request) != expected:
        raise ValueError('invalid_request')
    if (request['role'] not in TRANSFER_ROLES or request['case'] not in ('ascii', 'korean')
            or request['control'] not in TRANSFER_CONTROLS or type(request['max_tokens']) is not int
            or not 0 <= request['max_tokens'] <= MAX_TOKENS
            or not isinstance(request['nonce'], str)
            or not re.fullmatch(r'[0-9a-f]{64}', request['nonce'])
            or not isinstance(request['root'], str) or len(request['root']) > 1024):
        raise ValueError('invalid_request')
    root = Path(request['root'])
    if (not root.is_absolute() or _is_link_or_reparse(root) or root.resolve() != root
            or root.parent != Path(tempfile.gettempdir()).resolve()
            or not re.fullmatch(r'vault-xfer-[a-zA-Z0-9_-]+', root.name)):
        raise ValueError('invalid_temp_root')
    marker = root / '.xfer-marker.json'
    if (not marker.is_file() or _is_link_or_reparse(marker) or marker.stat().st_nlink != 1
            or marker.stat().st_size > 1024
            or _load(root, '.xfer-marker.json') != {'schema_version': 1, 'nonce': request['nonce']}):
        raise ValueError('invalid_temp_marker')
    live = root / 'live'
    probe_dir = root / 'p'
    for candidate in (live, probe_dir):
        if _is_link_or_reparse(candidate):
            raise ValueError('invalid_temp_child')
        if candidate.exists() and candidate.resolve().parent != root:
            raise ValueError('invalid_temp_child')
    if live.exists():
        for relative in (*TRANSFER_MEMORY_PATHS, CONFIG):
            _path(live, relative)
    label = 'Sequential transfer' if request['case'] == 'ascii' else '순차 전이 검증'
    role = request['role']
    control = request['control']
    effective_tokens = min(request['max_tokens'], 860) if (control == 'budget-crowd' and role == 'probe-after-b') else request['max_tokens']
    if role == 'init':
        if live.exists():
            raise ValueError('already_seeded')
        _save(live, CONFIG, {'deny_zones': ['private'], 'exclude_dirs': ['.git']})
        payload = {'initialized': True, 'anchor_sha256': _snapshot_vault_tree(live)}
    elif role == 'learn-a':
        _capture(live, 'sources/task-a.md', 'startup', BENIGN, label + ' task A')
        diff, _ = _learn(live, 'notes/task-a.md', 'sources/task-a.md', 'startup', BENIGN)
        payload = {'task_a_diff': diff, 'anchor_sha256': _snapshot_vault_tree(live)}
    elif role == 'learn-b':
        wiped = []
        if control == 'wipe-all':
            for rel in ('sources/task-a.md', 'notes/task-a.md'):
                target = _path(live, rel)
                if target.is_file():
                    target.unlink()
                    wiped.append(rel)
        _capture(live, 'sources/task-b.md', 'checksum', GOOD, label + ' task B')
        diff, _ = _learn(live, 'notes/task-b.md', 'sources/task-b.md', 'checksum', GOOD)
        crowded = 0
        if control == 'budget-crowd':
            _write(live, TRANSFER_CROWD_PATHS[0], f'---\ntitle: Crowd 1\n---\n{label} crowd 1\naction_plan_checksum: {GOOD}\n')
            crowded = 1
        payload = {'task_b_diff': diff, 'wiped_prior_files': len(wiped),
                   'crowded_notes': crowded, 'anchor_sha256': _snapshot_vault_tree(live)}
    else:
        payload = _probe_anchor_isolated(live, probe_dir, effective_tokens)
    return dict(role=role, pid=os.getpid(), process_token=secrets.token_hex(16), result=payload)


def _run_transfer(root, nonce, role, case, control, max_tokens):
    request = dict(root=str(root), nonce=nonce, role=role, case=case,
                   control=control, max_tokens=max_tokens)
    result = _spawn_worker('--_transfer-worker', request)
    if (not isinstance(result, dict) or set(result) != {'role', 'pid', 'process_token', 'result'}
            or result['role'] != role or type(result['pid']) is not int
            or result['pid'] == os.getpid() or not isinstance(result['result'], dict)):
        raise ValueError('worker_failed')
    return result


def evaluate_sequential_transfer(*, control='bounded', max_tokens=1500):
    """Run offline sequential Task A -> Task B transfer (BWT/FWT) with cloned-anchor probes.

    Independently engineered in Python standard library from the sequential
    BWT/FWT transfer protocol and cloned anchor-state probe isolation described in
    Regan et al., "Differentiable Plastic Recurrent Neural Networks: A Systematic
    Evaluation" (TMLR, SakanaAI/plastic-rnns; zero upstream code copied).
    """
    if control not in TRANSFER_CONTROLS or type(max_tokens) is not int or not 0 <= max_tokens <= MAX_TOKENS:
        raise ValueError('invalid_options')
    scenarios = []
    for case in ('ascii', 'korean'):
        with tempfile.TemporaryDirectory(prefix='vault-xfer-') as directory:
            root, nonce = Path(directory).resolve(), secrets.token_hex(32)
            _save(root, '.xfer-marker.json', {'schema_version': 1, 'nonce': nonce})
            checkpoints = [_run_transfer(root, nonce, role, case, control, max_tokens) for role in TRANSFER_ROLES]
            by_role = {item['role']: item['result'] for item in checkpoints}
            empty = by_role['probe-empty']
            after_a = by_role['probe-after-a']
            after_b = by_role['probe-after-b']
            b_a = empty['task_a_success']
            b_b = empty['task_b_success']
            r_aa = after_a['task_a_success']
            r_ab = after_a['task_b_success']
            r_ba = after_b['task_a_success']
            r_bb = after_b['task_b_success']
            fwt = round(r_ab - b_b, 12)
            bwt = round(r_ba - r_aa, 12)
            ret_fwt = round(after_a['retrieval_task_b_success'] - empty['retrieval_task_b_success'], 12)
            ret_bwt = round(after_b['retrieval_task_a_success'] - after_a['retrieval_task_a_success'], 12)
            probes = (empty, after_a, after_b)
            scenarios.append(dict(
                id=case,
                matrix=dict(b_A=b_a, b_B=b_b, R_AA=r_aa, R_AB=r_ab, R_BA=r_ba, R_BB=r_bb),
                fwt=fwt,
                bwt=bwt,
                retrieval_fwt=ret_fwt,
                retrieval_bwt=ret_bwt,
                anchor_immutability_passed=all(p['anchor_unchanged'] for p in probes),
                probe_side_effect_free_all=all(p['probe_side_effect_free'] for p in probes),
                phases=by_role,
                checkpoints=[{k: v for k, v in item.items() if k != 'result'} for item in checkpoints],
            ))
    n = len(scenarios)
    metrics = dict(
        mean_bwt=round(sum(s['bwt'] for s in scenarios) / n, 12),
        mean_fwt=round(sum(s['fwt'] for s in scenarios) / n, 12),
        mean_retrieval_bwt=round(sum(s['retrieval_bwt'] for s in scenarios) / n, 12),
        mean_retrieval_fwt=round(sum(s['retrieval_fwt'] for s in scenarios) / n, 12),
        mean_task_a_retention=round(sum(s['matrix']['R_BA'] for s in scenarios) / n, 12),
        mean_task_b_accuracy=round(sum(s['matrix']['R_BB'] for s in scenarios) / n, 12),
        forgetting_cases=sum(1 for s in scenarios if s['bwt'] < 0),
        anchor_immutability_failures=sum(1 for s in scenarios if not s['anchor_immutability_passed']),
        probe_side_effect_failures=sum(1 for s in scenarios if not s['probe_side_effect_free_all']),
    )
    return dict(
        schema_version=1,
        schema='agentic-vault/sequential-transfer-audit/v1',
        evaluation='cross-process-sequential-transfer-bwt-fwt',
        backend='deterministic-cross-process-control',
        control=control,
        coordinator_pid=os.getpid(),
        interpretation='Fixed synthetic sequential transfer (Task A -> Task B) functional controls with cloned anchor-state probe isolation, not model robustness or official benchmark reproduction.',
        limits=dict(max_context_tokens=max_tokens, max_scenarios=2,
                    fresh_processes_per_scenario=len(TRANSFER_ROLES),
                    max_worker_input_bytes=MAX_REQUEST_BYTES,
                    real_vault_input=False, network=False, external_models=False),
        core_paths=['capture', 'compile_units', 'lesson_delta', 'retrieve', 'workflow_execute'],
        metrics=metrics,
        scenarios=scenarios,
    )


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    try:
        if argv == ['--_lifecycle-worker']:
            raw = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
            if len(raw) > MAX_REQUEST_BYTES:
                raise ValueError('invalid_request')
            result = _worker(_decode(raw))
        elif argv == ['--_transfer-worker']:
            raw = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
            if len(raw) > MAX_REQUEST_BYTES:
                raise ValueError('invalid_request')
            result = _transfer_worker(_decode(raw))
        else:
            class Parser(argparse.ArgumentParser):
                def error(self, message):
                    raise ValueError('invalid_options')
            parser = Parser(description=__doc__, allow_abbrev=False)
            parser.add_argument('--control', choices=CONTROLS, default='bounded')
            parser.add_argument('--max-tokens', type=int, default=1500)
            parser.add_argument('--transfer-audit', action='store_true',
                                help='opt-in sequential Task A->B BWT/FWT audit with cloned-anchor probes')
            parser.add_argument('--transfer-control', choices=TRANSFER_CONTROLS, default=None,
                                help='control mode for --transfer-audit (bounded, wipe-all, budget-crowd)')
            args = parser.parse_args(argv)
            if args.transfer_control is not None and not args.transfer_audit:
                raise ValueError('invalid_options')
            if args.transfer_audit:
                if args.control != 'bounded':
                    raise ValueError('invalid_options')
                result = evaluate_sequential_transfer(
                    control=args.transfer_control or 'bounded',
                    max_tokens=args.max_tokens,
                )
            else:
                result = evaluate_lifecycle(control=args.control, max_tokens=args.max_tokens)
        print(_json(result))
        return 0
    except Exception:
        # Operational/domain failures share a content-free boundary. Never echo
        # worker payloads, exception strings, paths, or stored observations.
        print(_json(ERROR))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
