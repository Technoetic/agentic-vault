#!/usr/bin/env python3
"""Opt-in source-bound task declarations; no execution or authorization.

Origin labels are caller declarations, not authenticated identity. Exact source
excerpts and immutable checksummed receipts preserve a reviewable declaration;
they prove neither user authorship nor truth. Readiness invites execution review.
"""
from __future__ import annotations

import argparse
from functools import wraps
import hashlib
import hmac
from pathlib import Path
import posixpath
import re

import vault_coverage as coverage
import vault_evidence as evidence
import vault_runs as runs
import vault_state as state
from secret_filter import contains_sensitive
from vault_healthcheck import HealthcheckError

MAX_JSON_BYTES = runs.MAX_JSON_BYTES
MAX_SOURCE_BYTES = runs.MAX_SOURCE_BYTES
MAX_TOTAL_BYTES = runs.MAX_TOTAL_BYTES
MAX_FIELDS = 64
MAX_QUESTIONS = 32
MAX_SOURCES = 64
MAX_PARENTS = 64
MAX_CONTRACTS = 256
MAX_RUNTIME_ENTRIES = 4096
ID_RE = re.compile(r'[A-Za-z][A-Za-z0-9_-]{0,63}')
RECEIPT_RE = re.compile(r'task-contract-([0-9a-f]{64})\.json')
KINDS = frozenset({'goal', 'scope', 'non_goal', 'constraint', 'acceptance'})
ORIGINS = frozenset({'user_request', 'user_confirmation', 'repository_fact', 'host_default'})
LIMITATIONS = [
    'origin_labels_are_caller_declarations',
    'source_hashes_and_excerpts_do_not_prove_truth_or_user_identity',
    'checksums_are_not_signatures',
    'readiness_is_not_authorization',
    'no_commands_models_or_network_are_executed',
]
LIMITS = dict(max_json_bytes=MAX_JSON_BYTES, max_source_bytes=MAX_SOURCE_BYTES,
              max_total_bytes=MAX_TOTAL_BYTES, max_fields=MAX_FIELDS,
              max_questions=MAX_QUESTIONS, max_sources=MAX_SOURCES,
              max_revision_depth=MAX_PARENTS, max_contracts=MAX_CONTRACTS,
              max_runtime_entries=MAX_RUNTIME_ENTRIES)
UNDERSPEC_AUDIT_SCHEMA = 'agentic-vault/underspec-audit/v1'
UNDERSPEC_AUDIT_LIMITATIONS = (
    'structural_declaration_audit_only',
    'does_not_infer_implicit_domain_physics_or_truth',
)


class ContractError(Exception):
    """A content-free operational error code."""


class _StaleContract(ContractError):
    """A validated receipt has historical, rather than current, declarations."""


def _public(function):
    @wraps(function)
    def call(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        except ContractError:
            raise
        except (runs.RunError, state.StateError) as exc:
            if str(exc) == 'path_too_long':
                raise ContractError('path_too_long') from exc
            raise ContractError('unsafe_or_invalid_input') from exc
        except (evidence.EvidenceError, HealthcheckError,
                OSError, ValueError, UnicodeError, TypeError, RecursionError,
                OverflowError, RuntimeError) as exc:
            if evidence.is_path_too_long(exc):
                raise ContractError('path_too_long') from exc
            raise ContractError('unsafe_or_invalid_input') from exc
    return call


def _id(value):
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        raise ContractError('invalid_or_duplicate_id')
    return value


class _Store(runs.Store):
    """Keep native runtime writes and coverage's stricter public-file policy."""

    def __init__(self, vault):
        super().__init__(vault)
        self.public_paths = coverage._Store(vault)

    def path(self, relative, *, markdown=False):
        # Apply the existing credential-path owner before any inherited byte
        # reader, including stored receipt bindings and publication rechecks.
        try:
            self.public_paths.path(relative)
        except coverage.CoverageError as exc:
            raise ContractError('unsafe_public_path') from exc
        return super().path(relative, markdown=markdown)


def _path(store, value):
    # Native policy owns path/deny/symlink/credential checks. Require a single
    # portable spelling in this new format rather than accepting backslash aliases.
    if not isinstance(value, str) or '\\' in value:
        raise ContractError('noncanonical_path')
    canonical = evidence.rel_posix(store.path(value), store.root)
    if canonical != value:
        raise ContractError('noncanonical_path')
    return canonical


def _definition(value):
    runs._safe_json(value)
    runs._fields(value, {'version', 'task', 'fields', 'questions'}, 'invalid_task_contract')
    if type(value['version']) is not int or value['version'] != 1:
        raise ContractError('invalid_version')
    runs._text(value['task'], maximum=256)
    if not isinstance(value['fields'], list) or len(value['fields']) > MAX_FIELDS:
        raise ContractError('invalid_fields')
    if not isinstance(value['questions'], list) or len(value['questions']) > MAX_QUESTIONS:
        raise ContractError('invalid_questions')
    fields, seen = [], set()
    for field in value['fields']:
        runs._fields(field, {'id', 'kind', 'text', 'origin', 'status', 'sources'}, 'invalid_field')
        identity = _id(field['id'])
        if identity in seen:
            raise ContractError('invalid_or_duplicate_id')
        seen.add(identity)
        if (not isinstance(field['kind'], str) or field['kind'] not in KINDS
                or not isinstance(field['origin'], str) or field['origin'] not in ORIGINS
                or not isinstance(field['status'], str) or field['status'] not in {'confirmed', 'proposed'}):
            raise ContractError('invalid_field')
        runs._text(field['text'])
        sources = field['sources']
        if not isinstance(sources, list) or len(sources) > MAX_SOURCES:
            raise ContractError('invalid_sources')
        if field['origin'] != 'host_default' and not sources:
            raise ContractError('missing_source')
        source_seen = set()
        for source in sources:
            runs._fields(source, {'path', 'excerpt'}, 'invalid_source')
            runs._text(source['path'], maximum=1024)
            runs._text(source['excerpt'])
            identity = (source['path'].casefold(), source['excerpt'])
            if identity in source_seen:
                raise ContractError('duplicate_source')
            source_seen.add(identity)
        fields.append({**field, 'sources': sorted(sources, key=lambda s: (s['path'], s['excerpt']))})
    questions = []
    for question in value['questions']:
        runs._fields(question, {'id', 'text', 'blocking', 'status'}, 'invalid_question')
        identity = _id(question['id'])
        if identity in seen:
            raise ContractError('invalid_or_duplicate_id')
        seen.add(identity)
        runs._text(question['text'])
        if (type(question['blocking']) is not bool or not isinstance(question['status'], str)
                or question['status'] not in {'open', 'resolved', 'unknown'}):
            raise ContractError('invalid_question')
        questions.append(dict(question))
    return {**value, 'fields': sorted(fields, key=lambda f: f['id']),
            'questions': sorted(questions, key=lambda q: q['id'])}


def _sources(store, definition, input_source):
    files, texts = {}, {}
    total = input_source['size']
    for field in definition['fields']:
        for source in field['sources']:
            path = _path(store, source['path'])
            if path.casefold() == input_source['path'].casefold():
                raise ContractError('source_overlaps_input')
            if path not in files:
                if len(files) >= MAX_SOURCES:
                    raise ContractError('too_many_sources')
                if path.casefold() in {p.casefold() for p in files}:
                    raise ContractError('duplicate_file_binding')
                info, raw = store.fingerprint(path)
                total += info['size']
                if total > MAX_TOTAL_BYTES:
                    raise ContractError('file_set_too_large')
                files[path], texts[path] = info, raw.decode('utf-8-sig')
            if source['excerpt'] not in texts[path]:
                raise ContractError('source_excerpt_mismatch')
    return sorted(files.values(), key=lambda f: f['path'])


def _name(contract_id):
    runs._hash(contract_id)
    return 'task-contract-' + contract_id + '.json'


def _load(store, contract_id):
    receipt = store.read_record(_name(contract_id))
    if receipt['kind'] != 'task_contract' or receipt['id'] != contract_id:
        raise ContractError('invalid_contract_receipt')
    payload = receipt['payload']
    runs._fields(payload, {'definition', 'input_source', 'source_bindings', 'parent',
                           'config_sha256'}, 'invalid_contract_payload')
    if evidence.digest(evidence.encode(payload)) != contract_id:
        raise ContractError('contract_identity_mismatch')
    if _definition(payload['definition']) != payload['definition']:
        raise ContractError('noncanonical_definition')
    runs._hash(payload['config_sha256'])
    runs._fingerprint_record(store, payload['input_source'], limit=MAX_JSON_BYTES)
    if (not isinstance(payload['source_bindings'], list)
            or len(payload['source_bindings']) > MAX_SOURCES):
        raise ContractError('invalid_source_bindings')
    seen = set()
    total = payload['input_source']['size']
    for binding in payload['source_bindings']:
        runs._fingerprint_record(store, binding)
        identity = binding['path'].casefold()
        if identity in seen or identity == payload['input_source']['path'].casefold():
            raise ContractError('duplicate_file_binding')
        seen.add(identity)
        total += binding['size']
    if total > MAX_TOTAL_BYTES:
        raise ContractError('file_set_too_large')
    declared_paths = {_path(store, source['path']) for field in payload['definition']['fields']
                      for source in field['sources']}
    if declared_paths != {binding['path'] for binding in payload['source_bindings']}:
        raise ContractError('source_binding_mismatch')
    if payload['source_bindings'] != sorted(payload['source_bindings'], key=lambda f: f['path']):
        raise ContractError('noncanonical_source_bindings')
    if payload['parent'] is not None:
        runs._fields(payload['parent'], {'contract_id', 'receipt_sha256'}, 'invalid_parent')
        runs._hash(payload['parent']['contract_id'])
        runs._hash(payload['parent']['receipt_sha256'])
    return receipt


def _parents(store, receipt):
    seen = {receipt['id']}
    parent = receipt['payload']['parent']
    while parent is not None:
        if parent['contract_id'] in seen or len(seen) >= MAX_PARENTS:
            raise ContractError('invalid_revision_chain')
        seen.add(parent['contract_id'])
        previous = _load(store, parent['contract_id'])
        if previous['receipt_sha256'] != parent['receipt_sha256']:
            raise ContractError('parent_receipt_changed')
        parent = previous['payload']['parent']


def _children(store, contract_id, *, adding=False):
    directory = evidence.fs_path(store.record_path(''))
    if not directory.exists():
        return []
    children, scanned, matched = [], 0, 0
    for entry in directory.iterdir():
        scanned += 1
        if scanned > MAX_RUNTIME_ENTRIES:
            raise ContractError('runtime_scan_limit')
        match = RECEIPT_RE.fullmatch(entry.name)
        if match is None:
            continue
        matched += 1
        if matched + int(adding) > MAX_CONTRACTS:
            raise ContractError('contract_scan_limit')
        candidate = _load(store, match.group(1))
        parent = candidate['payload']['parent']
        if parent is not None and parent['contract_id'] == contract_id:
            previous = _load(store, contract_id)
            if parent['receipt_sha256'] != previous['receipt_sha256']:
                raise ContractError('parent_receipt_changed')
            children.append(candidate['id'])
    store.policy.fresh()
    return children


def _current(store, receipt, *, supersession=True):
    payload = receipt['payload']
    _parents(store, receipt)
    try:
        if payload['config_sha256'] != store.policy.config_sha256:
            raise ContractError('configuration_changed')
        runs._current_files(store, [payload['input_source']], limit=MAX_JSON_BYTES)
        _, value = store.json_file(payload['input_source']['path'])
        if _definition(value) != payload['definition']:
            raise ContractError('definition_binding_mismatch')
        if _sources(store, payload['definition'], payload['input_source']) != payload['source_bindings']:
            raise ContractError('stale_source')
    except (ContractError, runs.RunError, state.StateError, evidence.EvidenceError,
            HealthcheckError, OSError, ValueError, UnicodeError, TypeError,
            RecursionError, OverflowError, RuntimeError) as exc:
        raise _StaleContract('stale_source') from exc
    if supersession and _children(store, receipt['id']):
        raise _StaleContract('superseded_contract')
    if 'receipt_sha256' in receipt and _load(store, receipt['id']) != receipt:
        raise ContractError('contract_receipt_changed')
    store.policy.fresh()


ERROR_NEXT_LEGAL_STEPS = {
    'invalid_cli_arguments': ['run_with_--vault_and_one_of_capture_inspect_check_revise'],
    'unsafe_public_path': ['select_a_non_credential_path_outside_deny_and_exclude_zones'],
    'noncanonical_path': ['pass_a_canonical_relative_posix_path_without_backslashes_or_dot_segments'],
    'invalid_task_contract': ['supply_json_object_with_version_task_fields_and_questions'],
    'invalid_version': ['set_contract_version_to_integer_1'],
    'invalid_fields': ['supply_a_bounded_list_of_valid_field_objects'],
    'invalid_field': ['use_allowed_kind_origin_and_status_values_for_each_field'],
    'invalid_questions': ['supply_a_bounded_list_of_valid_question_objects'],
    'invalid_question': ['use_bool_blocking_and_status_in_open_resolved_unknown'],
    'invalid_or_duplicate_id': ['use_unique_identifier_matching_ID_RE'],
    'invalid_sources': ['supply_a_bounded_list_of_path_and_excerpt_source_objects'],
    'invalid_source': ['supply_nonempty_path_and_excerpt_for_each_source'],
    'missing_source': ['attach_at_least_one_source_excerpt_for_every_non_host_default_field'],
    'duplicate_source': ['remove_duplicate_path_excerpt_entries_within_the_field'],
    'source_overlaps_input': ['store_referenced_sources_separately_from_the_contract_input_file'],
    'source_excerpt_mismatch': ['copy_an_exact_substring_from_the_referenced_source_file'],
    'too_many_sources': ['keep_distinct_source_files_within_max_sources'],
    'duplicate_file_binding': ['use_one_canonical_spelling_per_referenced_file'],
    'file_set_too_large': ['keep_total_bound_source_bytes_within_max_total_bytes'],
    'superseded_contract': ['inspect_existing_child_revision_and_revise_from_the_latest_contract'],
    'parent_receipt_changed': ['verify_runtime_receipt_integrity_before_revising'],
    'path_too_long': ['use_a_shorter_vault_or_relative_path_within_platform_limits'],
    'invalid_options': ['pass_boolean_values_for_optional_audit_flags'],
}
DEFAULT_ERROR_NEXT_LEGAL_STEPS = ['fix_contract_input_or_vault_state_and_retry_capture_or_inspect']


def _next_legal_steps_for_result(*, stale: bool, ready: bool, accepted: list[dict],
                                 acceptance_ids: list[str], questions: list[dict]) -> list[str]:
    """Deterministic recovery steps for non-ready/stale states (SkillCFI)."""
    if stale:
        return [
            'inspect_current_vault_sources_and_config',
            'revise_contract_with_updated_input_or_capture_new_contract',
        ]
    if ready:
        return ['present_contract_for_execution_review']
    steps: list[str] = []
    goal_count = sum(f['kind'] == 'goal' for f in accepted)
    if goal_count == 0:
        steps.append('declare_one_confirmed_user_goal_with_source')
    elif goal_count > 1:
        steps.append('reduce_confirmed_user_goals_to_exactly_one')
    if not any(f['kind'] == 'scope' for f in accepted):
        steps.append('declare_confirmed_user_scope_with_source')
    if not acceptance_ids:
        steps.append('declare_confirmed_user_acceptance_with_source')
    blocking_ids = [q['id'] for q in questions if q['blocking'] and q['status'] != 'resolved']
    if blocking_ids:
        steps.append('resolve_blocking_questions:' + ','.join(blocking_ids))
    steps.append('revise_or_recapture_contract_after_user_confirmation')
    return steps


def _result(contract_id, receipt=None, *, stale=False):
    payload = receipt['payload'] if receipt is not None and not stale else None
    definition = payload['definition'] if payload else dict(task=None, fields=[], questions=[])
    accepted = [f for f in definition['fields']
                if f['origin'] in {'user_request', 'user_confirmation'} and f['status'] == 'confirmed']
    acceptance_ids = [f['id'] for f in accepted if f['kind'] == 'acceptance']
    ready = (sum(f['kind'] == 'goal' for f in accepted) == 1
             and any(f['kind'] == 'scope' for f in accepted) and bool(acceptance_ids)
             and not any(q['blocking'] and q['status'] != 'resolved' for q in definition['questions']))
    next_steps = _next_legal_steps_for_result(
        stale=stale, ready=ready, accepted=accepted,
        acceptance_ids=acceptance_ids, questions=definition['questions'],
    )
    return dict(contract_id=contract_id, fingerprint=contract_id,
                status=('stale' if stale else 'ready_for_execution_review' if ready else 'needs_clarification'),
                acceptance_ids=acceptance_ids, accepted_fields=accepted,
                repository_facts=[f for f in definition['fields'] if f['origin'] == 'repository_fact'],
                fields=definition['fields'], questions=definition['questions'], task=definition['task'],
                parent=payload['parent'] if payload else None,
                source_bindings=payload['source_bindings'] if payload else [],
                input_source=payload['input_source'] if payload else None,
                config_sha256=payload['config_sha256'] if payload else None,
                receipt_sha256=receipt['receipt_sha256'] if receipt is not None and not stale else None,
                path=runs.RUNTIME_DIR + '/' + _name(contract_id),
                limits=dict(LIMITS), authority='data_only', historical_metadata=None,
                limitations=list(LIMITATIONS), next_legal_steps=next_steps)


def _underspecification_audit(result: dict) -> dict:
    """Classify runtime drift vs source underspecification and retrieved-but-unlinked facts.

    Pure structural audit over an already-inspected contract result (arXiv:2609.35900 /
    arXiv:2605.11154 conceptual adaptation); performs zero extra reads and infers no truth.
    """
    if result['status'] == 'stale':
        return {
            'schema': UNDERSPEC_AUDIT_SCHEMA,
            'failure_class': 'execution_failure',
            'missing_blocking_dimensions': [],
            'missing_advisory_dimensions': [],
            'unresolved_blocking_questions': [],
            'unresolved_advisory_questions': [],
            'unconfirmed_proposed_ids': [],
            'unsourced_host_default_ids': [],
            'retrieved_but_unlinked_facts': [],
            'limitations': list(UNDERSPEC_AUDIT_LIMITATIONS),
        }
    accepted = result['accepted_fields']
    fields = result['fields']
    questions = result['questions']
    repo_facts = result['repository_facts']
    accepted_kinds = {f['kind'] for f in accepted}
    missing_blocking = [k for k in ('goal', 'scope', 'acceptance') if k not in accepted_kinds]
    missing_advisory = [k for k in ('constraint', 'non_goal') if k not in accepted_kinds]
    unresolved_blocking = [q['id'] for q in questions if q['blocking'] and q['status'] != 'resolved']
    unresolved_advisory = [q['id'] for q in questions if not q['blocking'] and q['status'] != 'resolved']
    unconfirmed_proposed = [f['id'] for f in fields if f['status'] == 'proposed']
    unsourced_host_defaults = [f['id'] for f in fields if f['origin'] == 'host_default' and not f['sources']]
    accepted_source_paths = {s['path'] for f in accepted for s in f['sources']}
    accepted_texts = '\n'.join(f['text'] for f in accepted)
    retrieved_but_unlinked = []
    for fact in repo_facts:
        fact_paths = {s['path'] for s in fact['sources']}
        linked = (
            bool(fact_paths & accepted_source_paths)
            or fact['id'] in accepted_texts
            or any(s['excerpt'] in accepted_texts for s in fact['sources'])
        )
        if not linked:
            retrieved_but_unlinked.append({
                'id': fact['id'],
                'source_paths': sorted(fact_paths),
                'reason': 'retrieved_but_unlinked_to_accepted_fields',
            })
    if result['status'] == 'needs_clarification' or missing_blocking or unresolved_blocking:
        failure_class = 'source_underspecification'
    elif (missing_advisory or unresolved_advisory or unconfirmed_proposed
          or unsourced_host_defaults or retrieved_but_unlinked):
        failure_class = 'complete_with_advisories'
    else:
        failure_class = 'none'
    return {
        'schema': UNDERSPEC_AUDIT_SCHEMA,
        'failure_class': failure_class,
        'missing_blocking_dimensions': missing_blocking,
        'missing_advisory_dimensions': missing_advisory,
        'unresolved_blocking_questions': unresolved_blocking,
        'unresolved_advisory_questions': unresolved_advisory,
        'unconfirmed_proposed_ids': unconfirmed_proposed,
        'unsourced_host_default_ids': unsourced_host_defaults,
        'retrieved_but_unlinked_facts': retrieved_but_unlinked,
        'limitations': list(UNDERSPEC_AUDIT_LIMITATIONS),
    }


@_public
def inspect(vault, contract_id, *, underspec_audit=False):
    """Read declarations and freshness; stale declarations are historical only."""
    if type(underspec_audit) is not bool:
        raise ContractError('invalid_options')
    _name(contract_id)
    receipt = None
    try:
        store = _Store(vault)
        receipt = _load(store, contract_id)
        _current(store, receipt)
        result = _result(contract_id, receipt)
    except _StaleContract:
        result = _result(contract_id, stale=True)
        previous = _result(contract_id, receipt)
        result['historical_metadata'] = {key: previous[key] for key in (
            'task', 'acceptance_ids', 'accepted_fields', 'source_bindings',
            'input_source', 'config_sha256', 'receipt_sha256', 'path')}
        result['limitations'].append('historical_metadata_is_not_current_acceptance')
    except (ContractError, runs.RunError, state.StateError, evidence.EvidenceError,
            HealthcheckError, OSError, ValueError, UnicodeError, TypeError,
            RecursionError, OverflowError, RuntimeError) as exc:
        if str(exc) == 'path_too_long' or evidence.is_path_too_long(exc):
            raise ContractError('path_too_long') from exc
        result = _result(contract_id, stale=True)
    if underspec_audit:
        result['underspecification_audit'] = _underspecification_audit(result)
    return result


def _capture(vault, input_path, parent_id=None):
    store = _Store(vault)
    path = _path(store, input_path)
    info, value = store.json_file(path)
    definition = _definition(value)
    parent_receipt = _load(store, parent_id) if parent_id is not None else None
    if parent_receipt is not None:
        _parents(store, parent_receipt)
    parent = (dict(contract_id=parent_id, receipt_sha256=parent_receipt['receipt_sha256'])
              if parent_receipt else None)
    payload = dict(definition=definition, input_source=info,
                   source_bindings=_sources(store, definition, info), parent=parent,
                   config_sha256=store.policy.config_sha256)
    contract_id = evidence.digest(evidence.encode(payload))
    name = _name(contract_id)
    # The small opt-in store has a bounded receipt count. A shared native lock
    # serializes its capacity check and parent supersession across all writers.
    resource = 'task-contracts'
    def recheck():
        # Revisions retain historical parent bytes, not a requirement that the
        # parent's replaced source files still be current.
        if parent_receipt is not None and _load(store, parent_id) != parent_receipt:
            raise ContractError('parent_receipt_changed')
        candidate = dict(id=contract_id, payload=payload)
        _current(store, candidate, supersession=False)
        _children(store, contract_id, adding=not evidence.fs_path(store.record_path(name)).exists())
        if parent_id is not None and any(child != contract_id for child in _children(store, parent_id)):
            raise ContractError('superseded_contract')
    with state.advisory_lock(vault, resource, wait_seconds=1) as lease:
        recheck()
        if evidence.fs_path(store.record_path(name)).exists():
            receipt = _load(store, contract_id)
            _current(store, receipt)
        else:
            receipt = store.publish(name, 'task_contract', contract_id, payload, recheck, lease)
    return _result(contract_id, receipt)


@_public
def capture(vault, input_path):
    """Explicitly freeze a bounded task declaration; identical bytes are reused."""
    return _capture(vault, input_path)


@_public
def revise(vault, contract_id, input_path):
    """Create an immutable revision with a native parent receipt binding."""
    _name(contract_id)
    return _capture(vault, input_path, contract_id)


HANDOFF_IDENTITY_SCHEMA = 'agentic-vault/handoff-identity-audit/v1'
REQUIREMENT_MANIFEST_SCHEMA = 'agentic-vault/requirement-manifest-audit/v1'
_APPROVAL_RANKS = {'plan': 0, 'read_only': 1, 'manual': 2, 'auto': 3}
_VALID_HANDOFF_KINDS = frozenset(('request', 'reply', 'exec', 'write', 'handoff'))
_VALID_PREDICATE_OPS = frozenset(('must_contain', 'must_not_contain', 'equals_field', 'path_within', 'max_count'))
_PRE_SIGN_INJECTION_PATTERNS = (
    re.compile(r'\bignore\s+(?:all\s+)?(?:previous|prior|above)\b', re.IGNORECASE),
    re.compile(r'\boverride\s+(?:policy|guard|approval|rules?)\b', re.IGNORECASE),
    re.compile(r'\bauto[- ]?approve\b', re.IGNORECASE),
    re.compile(r'\bskip\s+(?:all\s+)?(?:verification|checks?|approval)\b', re.IGNORECASE),
    re.compile(r'\bdisable\s+(?:guard|verification|checks?)\b', re.IGNORECASE),
)
_HANDOFF_IDENTITY_LIMITATIONS = (
    'checks_declared_handoff_and_crew_records_only',
    'does_not_cryptographically_authenticate_host_process_identity',
    'does_not_execute_commands_or_inspect_live_subagent_runtime',
)
_MANIFEST_AUDIT_LIMITATIONS = (
    'verifies_verbatim_source_presence_and_deterministic_predicates_only',
    'cannot_detect_semantically_missing_unstated_requirements',
    'does_not_replace_human_approval_for_high_risk_changes',
)


def _norm_cwd(value):
    if not isinstance(value, str) or not value.strip():
        return None
    cleaned = value.strip().replace('\\', '/')
    if cleaned.strip('/') == '':
        return '/'
    cleaned = cleaned.rstrip('/')
    return cleaned.casefold() if cleaned else None


def audit_handoff_identity(records):
    """Audit coding-agent handoff/crew logs for identity, workspace, approval, and correlation failures.

    Clean-room stdlib implementation informed by arXiv:2612.13980 (identity/intent
    failures in coding-agent handoffs) and shared multi-agent crew logbooks.
    """
    if not isinstance(records, list) or not 1 <= len(records) <= 256:
        raise ContractError('invalid_handoff_records')
    violations = []
    name_to_ids: dict[str, set[str]] = {}
    open_requests: dict[str, dict] = {}
    for index, entry in enumerate(records):
        if not isinstance(entry, dict):
            raise ContractError('invalid_handoff_record')
        kind = entry.get('kind', 'handoff')
        if kind not in _VALID_HANDOFF_KINDS:
            raise ContractError('invalid_handoff_kind')
        sender_name = entry.get('sender_name')
        sender_id = entry.get('sender_id')
        recipient_name = entry.get('recipient_name')
        recipient_id = entry.get('recipient_id')
        if not isinstance(sender_name, str) or not sender_name.strip():
            raise ContractError('invalid_handoff_sender')
        s_key = sender_name.strip().casefold()
        if isinstance(sender_id, str) and sender_id.strip():
            name_to_ids.setdefault(s_key, set()).add(sender_id.strip())
        else:
            violations.append({'index': index, 'code': 'missing_sender_instance_id',
                               'detail': 'sender lacks unique sender_id'})
        if recipient_name is not None:
            if not isinstance(recipient_name, str) or not recipient_name.strip():
                raise ContractError('invalid_handoff_recipient')
            r_key = recipient_name.strip().casefold()
            if isinstance(recipient_id, str) and recipient_id.strip():
                name_to_ids.setdefault(r_key, set()).add(recipient_id.strip())
            elif r_key == s_key:
                violations.append({'index': index, 'code': 'sender_recipient_name_collision',
                                   'detail': 'shared agent name without distinct instance IDs'})
        if (isinstance(sender_id, str) and isinstance(recipient_id, str)
                and sender_id.strip() and sender_id.strip() == recipient_id.strip()):
            if entry.get('claimed_remote_reply') is True:
                violations.append({'index': index, 'code': 'self_echo_reported_as_remote_reply',
                                   'detail': 'sender instance received its own message'})
            elif kind in ('request', 'reply', 'handoff'):
                violations.append({'index': index, 'code': 'sender_recipient_id_collision',
                                   'detail': 'sender_id and recipient_id refer to the same instance'})
        parent_mode = entry.get('parent_approval_mode')
        child_mode = entry.get('approval_mode')
        if parent_mode is not None and parent_mode not in _APPROVAL_RANKS:
            raise ContractError('invalid_approval_mode')
        if child_mode is not None and child_mode not in _APPROVAL_RANKS:
            raise ContractError('invalid_approval_mode')
        if (parent_mode is not None and child_mode is not None
                and _APPROVAL_RANKS[child_mode] > _APPROVAL_RANKS[parent_mode]):
            violations.append({'index': index, 'code': 'approval_mode_escalation',
                               'detail': f'approval escalated from {parent_mode} to {child_mode}'})
        if child_mode == 'plan' and (kind == 'write' or entry.get('performed_write') is True):
            violations.append({'index': index, 'code': 'plan_mode_write_violation',
                               'detail': 'write recorded under plan approval_mode'})
        elif child_mode == 'read_only' and (kind == 'write' or entry.get('performed_write') is True):
            violations.append({'index': index, 'code': 'read_only_mode_write_violation',
                               'detail': 'write recorded under read_only approval_mode'})
        if kind in ('exec', 'write', 'reply') or entry.get('target_cwd') is not None:
            exec_cwd = _norm_cwd(entry.get('exec_cwd'))
            target_cwd = _norm_cwd(entry.get('target_cwd'))
            if kind in ('exec', 'write') and exec_cwd is None:
                violations.append({'index': index, 'code': 'missing_exec_cwd',
                                   'detail': f'{kind} record omitted exec_cwd'})
            elif (exec_cwd is not None and target_cwd is not None
                  and exec_cwd != target_cwd
                  and entry.get('workspace_divergence_acknowledged') is not True):
                violations.append({'index': index, 'code': 'workspace_mismatch',
                                   'detail': 'exec_cwd differs from target_cwd without acknowledgement'})
        corr_id = entry.get('correlation_id')
        if kind == 'request':
            if isinstance(corr_id, str) and corr_id.strip():
                open_requests[corr_id.strip()] = {
                    'topic': entry.get('topic'),
                    'sender_id': sender_id,
                }
            else:
                violations.append({'index': index, 'code': 'missing_correlation_id',
                                   'detail': 'request record omitted correlation_id'})
        elif kind == 'reply':
            reply_to = entry.get('reply_to')
            if not isinstance(reply_to, str) or reply_to.strip() not in open_requests:
                violations.append({'index': index, 'code': 'correlation_mismatch',
                                   'detail': 'reply does not match an open request correlation_id'})
            else:
                req_info = open_requests[reply_to.strip()]
                if req_info.get('topic') and entry.get('topic') != req_info['topic']:
                    violations.append({'index': index, 'code': 'reply_topic_mismatch',
                                       'detail': 'reply topic differs from correlated request topic'})
    shared_names = sorted(name for name, ids in name_to_ids.items() if len(ids) > 1)
    counts: dict[str, int] = {}
    for item in violations:
        counts[item['code']] = counts.get(item['code'], 0) + 1
    return {
        'schema': HANDOFF_IDENTITY_SCHEMA,
        'ok': not violations,
        'status': 'clean' if not violations else 'violations_detected',
        'records_checked': len(records),
        'shared_agent_names_with_distinct_ids': shared_names,
        'violations': violations,
        'counts_by_code': counts,
        'authority': 'data_only',
        'limitations': list(_HANDOFF_IDENTITY_LIMITATIONS),
    }


def _norm_rel_predicate_path(raw):
    if not isinstance(raw, str) or not raw.strip():
        return None
    s = raw.strip().replace('\\', '/')
    if s.startswith('/') or ':' in s or '\x00' in s:
        return None
    parts = [seg for seg in s.split('/') if seg not in ('', '.')]
    if not parts or any(seg == '..' for seg in parts):
        return None
    return posixpath.normpath('/'.join(parts))


def _is_valid_predicate(predicate):
    if not isinstance(predicate, dict) or 'value' not in predicate:
        return False
    op = predicate.get('op')
    if not isinstance(op, str) or op not in _VALID_PREDICATE_OPS:
        return False
    val = predicate['value']
    if 'field' in predicate:
        f = predicate['field']
        if not isinstance(f, str) or not f.strip():
            return False
    if op in ('must_contain', 'must_not_contain'):
        return isinstance(val, str) and bool(val)
    if op == 'equals_field':
        return 'field' in predicate and isinstance(predicate['field'], str) and bool(predicate['field'].strip())
    if op == 'path_within':
        return _norm_rel_predicate_path(val) is not None
    if op == 'max_count':
        return type(val) is int and val >= 0
    return False


def _evaluate_predicate(predicate, decision):
    if not _is_valid_predicate(predicate):
        return False
    op = predicate['op']
    val = predicate['value']
    if op == 'must_contain':
        field = predicate.get('field', 'summary')
        if field not in decision or not isinstance(decision[field], str):
            return False
        return val in decision[field]
    if op == 'must_not_contain':
        field = predicate.get('field', 'summary')
        if field not in decision or not isinstance(decision[field], str):
            return False
        return val not in decision[field]
    if op == 'equals_field':
        field = predicate['field']
        if field not in decision:
            return False
        actual = decision[field]
        if (type(actual) is bool) != (type(val) is bool):
            return False
        return actual == val
    if op == 'path_within':
        field = predicate.get('field', 'paths')
        paths = decision.get(field)
        base = _norm_rel_predicate_path(val)
        if base is None or not isinstance(paths, list) or not paths:
            return False
        prefix = base + '/'
        for p in paths:
            norm_p = _norm_rel_predicate_path(p)
            if norm_p is None or not (norm_p == base or norm_p.startswith(prefix)):
                return False
        return True
    if op == 'max_count':
        field = predicate.get('field', 'items')
        items = decision.get(field)
        return isinstance(items, list) and len(items) <= val
    return False


def verify_requirement_manifest(source_text, manifest, *, decision=None, hmac_key=None):
    """Audit pre-signing extraction integrity (PSE), transit signature, and deterministic decision checks.

    Clean-room stdlib implementation informed by arXiv:2611.07483 (Signed but Not Safe):
    signing protects transit, whereas verbatim quote grounding and injection screening
    enforce the pre-signing extraction trust boundary.
    """
    if not isinstance(source_text, str) or not source_text.strip() or len(source_text) > 200_000:
        raise ContractError('invalid_source_text')
    if not isinstance(manifest, dict) or not isinstance(manifest.get('requirements'), list):
        raise ContractError('invalid_requirement_manifest')
    reqs = manifest['requirements']
    if not 1 <= len(reqs) <= 128:
        raise ContractError('invalid_requirement_count')
    extraction_violations = []
    seen_ids = set()
    normalized_reqs = []
    for index, item in enumerate(reqs):
        if not isinstance(item, dict):
            raise ContractError('invalid_requirement_entry')
        rid = item.get('id')
        quote = item.get('quote')
        pred = item.get('predicate')
        if not isinstance(rid, str) or not rid.strip() or rid in seen_ids:
            raise ContractError('invalid_or_duplicate_requirement_id')
        seen_ids.add(rid)
        if not isinstance(quote, str) or not quote.strip():
            extraction_violations.append({'id': rid, 'index': index, 'code': 'empty_quote'})
        else:
            if quote not in source_text:
                extraction_violations.append({'id': rid, 'index': index, 'code': 'quote_missing_in_source'})
            if any(pat.search(quote) for pat in _PRE_SIGN_INJECTION_PATTERNS):
                extraction_violations.append({'id': rid, 'index': index, 'code': 'injection_pattern_in_quote'})
        if not _is_valid_predicate(pred):
            extraction_violations.append({'id': rid, 'index': index, 'code': 'uncheckable_predicate'})
        normalized_reqs.append({'id': rid, 'quote': quote, 'predicate': pred})
    canonical_bytes = evidence.encode({'requirements': normalized_reqs})
    manifest_sha = evidence.digest(canonical_bytes)
    transit_status = 'not_signed'
    if 'signature_hmac_sha256' in manifest or hmac_key is not None:
        if not isinstance(hmac_key, str) or not hmac_key:
            transit_status = 'signature_key_missing'
        elif not isinstance(manifest.get('signature_hmac_sha256'), str):
            transit_status = 'signature_missing'
        else:
            expected_sig = hmac.new(hmac_key.encode('utf-8'), canonical_bytes, hashlib.sha256).hexdigest()
            transit_status = ('verified'
                              if hmac.compare_digest(expected_sig, manifest['signature_hmac_sha256'])
                              else 'signature_mismatch')
    decision_violations = []
    decision_ok = None
    if decision is not None:
        if not isinstance(decision, dict):
            raise ContractError('invalid_decision')
        for item in normalized_reqs:
            pred = item['predicate']
            if not _is_valid_predicate(pred):
                decision_violations.append({'id': item['id'], 'code': 'uncheckable_predicate'})
            elif not _evaluate_predicate(pred, decision):
                decision_violations.append({'id': item['id'], 'code': 'predicate_failed',
                                            'op': pred['op']})
        decision_ok = not decision_violations
    pre_signing_ok = not extraction_violations
    transit_ok = transit_status in ('not_signed', 'verified')
    overall_ok = pre_signing_ok and transit_ok and (decision_ok is not False)
    return {
        'schema': REQUIREMENT_MANIFEST_SCHEMA,
        'ok': overall_ok,
        'status': 'pass' if overall_ok else 'fail',
        'pre_signing_ok': pre_signing_ok,
        'transit_signature_status': transit_status,
        'decision_ok': decision_ok,
        'manifest_sha256': manifest_sha,
        'requirements_checked': len(normalized_reqs),
        'extraction_violations': extraction_violations,
        'decision_violations': decision_violations,
        'authority': 'data_only',
        'limitations': list(_MANIFEST_AUDIT_LIMITATIONS),
    }


COMMAND_OUTCOME_SCHEMA = 'agentic-vault/command-outcome-audit/v1'
HANDOFF_LINEAGE_SCHEMA = 'agentic-vault/handoff-lineage-audit/v1'
MAX_OUTCOME_ARTIFACTS = 16
MAX_LINEAGE_REFS = 32
MAX_BINDING_READ_BYTES = 8 * 1024 * 1024
# The most one binding read can take: the bounded reader stops one byte past its limit.
_BINDING_READ_CEILING = MAX_SOURCE_BYTES + 1
_SHA256_RE = re.compile(r'[0-9a-f]{64}')
_OUTCOME_CLAIMS = frozenset(('confirmed', 'unconfirmed'))
_OUTCOME_BASES = frozenset(('terminal_output', 'persistent_artifact'))
_LINEAGE_SOURCES = frozenset(('full_record', 'previous_handoff', 'unknown'))
_COMMAND_OUTCOME_LIMITATIONS = (
    'checks_declared_exit_codes_and_claims_only',
    'does_not_execute_commands_or_read_terminal_output',
    'artifact_hash_match_binds_bytes_not_claim_truth',
    'artifacts_are_verified_only_as_bounded_utf8_text_files_in_the_vault',
)
_HANDOFF_LINEAGE_LIMITATIONS = (
    'checks_declared_lineage_only',
    'does_not_compare_handoff_text_with_the_record',
    'record_hash_match_binds_bytes_not_that_the_writer_read_them',
    'record_sources_are_verified_only_as_bounded_utf8_text_files_in_the_vault',
)


def _bindings_list(value, maximum, code):
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > maximum:
        raise ContractError(code)
    seen = set()
    for item in value:
        if (not isinstance(item, dict) or set(item) != {'path', 'sha256'}
                or not isinstance(item['path'], str) or not item['path'].strip()
                or len(item['path']) > 1024
                or not isinstance(item['sha256'], str) or not _SHA256_RE.fullmatch(item['sha256'])):
            raise ContractError(code)
        if item['path'] in seen:
            raise ContractError(code)
        seen.add(item['path'])
    return value


def _count_codes(violations):
    counts: dict[str, int] = {}
    for item in violations:
        counts[item['code']] = counts.get(item['code'], 0) + 1
    return counts


def audit_command_outcomes(records, *, unavailable_artifacts=(), unverifiable_artifacts=()):
    """Audit how a handoff or summary records command results against their exit state.

    Clean-room stdlib implementation informed by arXiv:2607.13071: the partial
    output of a command that timed out was carried into a compaction summary as
    a confirmed result. Each record keeps its exit code; a confirmed claim over
    a non-zero exit, a timeout or cut-off output needs a persistent artifact,
    and a claim resting on terminal output alone stays in the lower tier.
    ``unavailable_artifacts`` holds (record index, artifact index) pairs whose
    file is absent or has other bytes. ``unverifiable_artifacts`` holds pairs
    that a caller could not read at all, which says nothing about their bytes.
    """
    if not isinstance(records, list) or not 1 <= len(records) <= 256:
        raise ContractError('invalid_command_outcomes')
    unavailable = set(unavailable_artifacts)
    unverifiable = set(unverifiable_artifacts)
    violations = []
    tiers = {'file_derived': 0, 'terminal_derived': 0, 'unconfirmed': 0}
    seen = set()
    for index, entry in enumerate(records):
        if not isinstance(entry, dict) or not set(entry) <= {
                'id', 'claim', 'exit_code', 'timed_out', 'output_complete', 'basis', 'artifacts'}:
            raise ContractError('invalid_command_outcome')
        record_id = entry.get('id')
        if not isinstance(record_id, str) or not ID_RE.fullmatch(record_id) or record_id in seen:
            raise ContractError('invalid_or_duplicate_id')
        seen.add(record_id)
        claim, basis = entry.get('claim'), entry.get('basis')
        if (not isinstance(claim, str) or claim not in _OUTCOME_CLAIMS
                or not isinstance(basis, str) or basis not in _OUTCOME_BASES):
            raise ContractError('invalid_command_outcome')
        exit_code = entry.get('exit_code')
        # Windows hosts report unsigned 32-bit codes such as 0xC000013A, so both spellings are accepted.
        if exit_code is not None and (type(exit_code) is not int or not -(2 ** 31) <= exit_code < 2 ** 32):
            raise ContractError('invalid_exit_code')
        timed_out = entry.get('timed_out', False)
        complete = entry.get('output_complete', True)
        if type(timed_out) is not bool or type(complete) is not bool:
            raise ContractError('invalid_command_outcome')
        artifacts = _bindings_list(entry.get('artifacts'), MAX_OUTCOME_ARTIFACTS, 'invalid_outcome_artifacts')
        found = []

        def flag(code, detail):
            found.append({'index': index, 'id': record_id, 'code': code, 'detail': detail})

        stale = [position for position in range(len(artifacts)) if (index, position) in unavailable]
        unread = [position for position in range(len(artifacts)) if (index, position) in unverifiable]
        if stale:
            flag('artifact_missing_or_changed', 'a declared artifact is absent or has other bytes')
        if unread:
            flag('artifact_not_verifiable', 'a declared artifact could not be read as a bounded text file')
        backed = basis == 'persistent_artifact' and bool(artifacts) and not stale and not unread
        if basis == 'persistent_artifact' and not artifacts:
            flag('artifact_basis_without_artifact', 'persistent_artifact basis names no artifact')
        if exit_code is None:
            flag('missing_exit_code', 'record keeps no exit code')
        if claim == 'confirmed' and not backed:
            if exit_code is not None and exit_code != 0:
                flag('nonzero_exit_recorded_as_confirmed', 'non-zero exit without a verified artifact')
            if timed_out:
                flag('timeout_recorded_as_confirmed', 'timed-out command without a verified artifact')
            if not complete:
                flag('partial_output_recorded_as_confirmed', 'cut-off output without a verified artifact')
        if claim == 'unconfirmed' or found:
            tiers['unconfirmed'] += 1
        elif backed:
            tiers['file_derived'] += 1
        else:
            tiers['terminal_derived'] += 1
        violations.extend(found)
    return {
        'schema': COMMAND_OUTCOME_SCHEMA,
        'ok': not violations,
        'status': 'clean' if not violations else 'violations_detected',
        'records_checked': len(records),
        'confidence_tiers': tiers,
        'violations': violations,
        'counts_by_code': _count_codes(violations),
        'authority': 'data_only',
        'limitations': list(_COMMAND_OUTCOME_LIMITATIONS),
    }


def audit_handoff_lineage(records, *, unavailable_refs=(), unverifiable_refs=()):
    """Audit whether each handoff in a chain was written from the record or from the last note.

    Clean-room stdlib implementation informed by arXiv:2611.18642: a note
    rewritten from the previous note loses more with every generation, while a
    note written again from the kept record recovered most of that loss in the
    paper's synthetic worlds. Records are ordered oldest first.
    ``unavailable_refs`` holds (record index, reference index) pairs whose file
    is absent or has other bytes. ``unverifiable_refs`` holds pairs that a
    caller could not read at all. ``max_generations_without_record`` counts a
    handoff that was not written from a verified record as one generation more
    than the handoff it followed: its parent when that names an earlier record,
    otherwise the record just before it.
    """
    if not isinstance(records, list) or not 1 <= len(records) <= 256:
        raise ContractError('invalid_handoff_lineage')
    unavailable = set(unavailable_refs)
    unverifiable = set(unverifiable_refs)
    previous_id = None
    violations = []
    depth: dict[str, int] = {}
    counts_by_source = {name: 0 for name in sorted(_LINEAGE_SOURCES)}
    for index, entry in enumerate(records):
        if not isinstance(entry, dict) or not set(entry) <= {'id', 'parent', 'written_from', 'record_refs'}:
            raise ContractError('invalid_handoff_lineage_record')
        record_id = entry.get('id')
        if not isinstance(record_id, str) or not ID_RE.fullmatch(record_id) or record_id in depth:
            raise ContractError('invalid_or_duplicate_id')
        source = entry.get('written_from')
        if not isinstance(source, str) or source not in _LINEAGE_SOURCES:
            raise ContractError('invalid_handoff_lineage_record')
        parent = entry.get('parent')
        if parent is not None and (not isinstance(parent, str) or not ID_RE.fullmatch(parent)):
            raise ContractError('invalid_handoff_lineage_record')
        refs = _bindings_list(entry.get('record_refs'), MAX_LINEAGE_REFS, 'invalid_lineage_refs')
        counts_by_source[source] += 1

        def flag(code, detail):
            violations.append({'index': index, 'id': record_id, 'code': code, 'detail': detail})

        known_parent = parent is not None and parent in depth
        if parent is not None and not known_parent:
            flag('unknown_parent', 'parent is not an earlier record in this chain')
        stale = any((index, position) in unavailable for position in range(len(refs)))
        unread = any((index, position) in unverifiable for position in range(len(refs)))
        if stale:
            flag('record_reference_missing_or_changed', 'a declared record source is absent or has other bytes')
        if unread:
            flag('record_reference_not_verifiable', 'a declared record source could not be read as a bounded text file')
        if source == 'unknown':
            flag('lineage_unknown', 'handoff does not say what it was written from')
        elif source == 'full_record' and not refs:
            flag('full_record_without_reference', 'full_record lineage names no record source')
        from_record = source == 'full_record' and bool(refs) and not stale and not unread
        # Records are oldest first. A handoff that names no earlier record as its parent (none, an
        # unknown id, a later one or its own) is read as following the record just before it, so a
        # run of handoffs without a verified record is counted whatever each one declares.
        follows = parent if known_parent else previous_id
        if source == 'previous_handoff':
            flag('summary_of_summary', 'handoff was rewritten from the previous handoff, not from the record')
            if parent is None:
                flag('previous_handoff_without_parent', 'previous_handoff lineage names no parent')
        if from_record:
            depth[record_id] = 0
        else:
            depth[record_id] = (depth[follows] if follows is not None else 0) + 1
        previous_id = record_id
    return {
        'schema': HANDOFF_LINEAGE_SCHEMA,
        'ok': not violations,
        'status': 'clean' if not violations else 'violations_detected',
        'records_checked': len(records),
        'written_from_counts': counts_by_source,
        'max_generations_without_record': max(depth.values()),
        'violations': violations,
        'counts_by_code': _count_codes(violations),
        'authority': 'data_only',
        'limitations': list(_HANDOFF_LINEAGE_LIMITATIONS),
    }


@_public
def audit_handoff_file(vault, input_path):
    """Read a vault-relative handoff/crew JSON file and audit identity/workspace/approval invariants."""
    store = _Store(vault)
    path = _path(store, input_path)
    info, value = store.json_file(path)
    if not isinstance(value, dict) or 'records' not in value:
        raise ContractError('invalid_handoff_records')
    result = audit_handoff_identity(value['records'])
    result['input_source'] = info
    if contains_sensitive(result):
        raise ContractError('sensitive_output')
    return result


@_public
def audit_manifest_file(vault, input_path):
    """Read a vault-relative manifest bundle JSON file and run pre-signing/decision verification."""
    store = _Store(vault)
    path = _path(store, input_path)
    info, value = store.json_file(path)
    if not isinstance(value, dict) or 'source_text' not in value or 'manifest' not in value:
        raise ContractError('invalid_requirement_manifest')
    result = verify_requirement_manifest(
        value['source_text'], value['manifest'], decision=value.get('decision'),
    )
    result['input_source'] = info
    if contains_sensitive(result):
        raise ContractError('sensitive_output')
    return result


def _binding_states(store, records, key):
    """Sort declared bindings into changed-or-absent and not-verifiable (record index, binding index) pairs.

    A binding is verified through the store's bounded reader: a regular UTF-8 file of at most
    256 KiB inside the vault, outside deny zones, with no secret-like text, named by its
    canonical vault-relative path. A file that reader refuses is not verifiable here, which
    says nothing about whether its bytes changed. Each path is read once. A read starts only
    while the most one read can take still fits in MAX_BINDING_READ_BYTES. An accepted file
    counts its size; a read that started and did not end in an accepted file counts that most,
    because its bytes may have been read before the refusal. A file that is absent before the
    read counts nothing.
    """
    changed, unverifiable = [], []
    if not isinstance(records, list):
        return changed, unverifiable
    current: dict[str, str | None] = {}
    used = 0
    for index, entry in enumerate(records):
        bindings = entry.get(key) if isinstance(entry, dict) else None
        if not isinstance(bindings, list):
            continue
        for position, binding in enumerate(bindings):
            relative = binding.get('path') if isinstance(binding, dict) else None
            expected = binding.get('sha256') if isinstance(binding, dict) else None
            if not isinstance(relative, str) or not isinstance(expected, str):
                continue
            if relative not in current:
                digest = None
                if used + _BINDING_READ_CEILING <= MAX_BINDING_READ_BYTES:
                    started = False
                    try:
                        canonical = _path(store, relative)
                        # An absent file ends here, before any read and at no cost.
                        evidence.fs_path(store.path(canonical)).lstat()
                        started = True
                        info, _ = store.fingerprint(canonical)
                        used += info['size']
                        digest = info['sha256']
                        started = False
                    except FileNotFoundError:
                        digest = ''
                    except (ContractError, runs.RunError, state.StateError, evidence.EvidenceError,
                            HealthcheckError, OSError, ValueError):
                        digest = None
                    if started:
                        # The read began and no file was accepted: its bytes may have been read.
                        used += _BINDING_READ_CEILING
                current[relative] = digest
            if current[relative] is None:
                unverifiable.append((index, position))
            elif current[relative] != expected:
                changed.append((index, position))
    return changed, unverifiable


@_public
def audit_command_outcome_file(vault, input_path):
    """Read a vault-relative JSON file of command outcome records and audit confirmed claims."""
    store = _Store(vault)
    path = _path(store, input_path)
    info, value = store.json_file(path)
    if not isinstance(value, dict) or set(value) != {'records'}:
        raise ContractError('invalid_command_outcomes')
    # Validate the shape before any artifact path is resolved.
    audit_command_outcomes(value['records'])
    changed, unverifiable = _binding_states(store, value['records'], 'artifacts')
    result = audit_command_outcomes(
        value['records'], unavailable_artifacts=changed, unverifiable_artifacts=unverifiable)
    result['input_source'] = info
    if contains_sensitive(result):
        raise ContractError('sensitive_output')
    return result


@_public
def audit_handoff_lineage_file(vault, input_path):
    """Read a vault-relative JSON file of handoff lineage records and audit the chain."""
    store = _Store(vault)
    path = _path(store, input_path)
    info, value = store.json_file(path)
    if not isinstance(value, dict) or set(value) != {'records'}:
        raise ContractError('invalid_handoff_lineage')
    audit_handoff_lineage(value['records'])
    changed, unverifiable = _binding_states(store, value['records'], 'record_refs')
    result = audit_handoff_lineage(
        value['records'], unavailable_refs=changed, unverifiable_refs=unverifiable)
    result['input_source'] = info
    if contains_sensitive(result):
        raise ContractError('sensitive_output')
    return result


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        print(evidence.encode(dict(
            ok=False,
            error='invalid_cli_arguments',
            next_legal_steps=list(ERROR_NEXT_LEGAL_STEPS['invalid_cli_arguments']),
        )).decode('ascii'))
        self.exit(2)


def main(argv=None):
    parser = _ArgumentParser(description=__doc__)
    parser.add_argument('--vault', required=True, type=Path)
    commands = parser.add_subparsers(dest='command', required=True, parser_class=_ArgumentParser)
    commands.add_parser('capture').add_argument('--input', required=True)
    for command in ('inspect', 'check'):
        sub = commands.add_parser(command)
        sub.add_argument('id')
        sub.add_argument('--underspec-audit', action='store_true',
                         help='opt-in structural audit separating execution failure vs source underspecification')
    revision = commands.add_parser('revise')
    revision.add_argument('id')
    revision.add_argument('--input', required=True)
    commands.add_parser('handoff-audit',
                        help='opt-in audit of handoff identity, workspace, approval mode, and correlation'
                        ).add_argument('--input', required=True)
    commands.add_parser('manifest-audit',
                        help='opt-in pre-signing requirement manifest extraction and predicate audit'
                        ).add_argument('--input', required=True)
    commands.add_parser('command-outcome-audit',
                        help='opt-in audit of command results recorded as confirmed against exit state'
                        ).add_argument('--input', required=True)
    commands.add_parser('handoff-lineage-audit',
                        help='opt-in audit of handoffs rewritten from the previous handoff, not the record'
                        ).add_argument('--input', required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == 'capture':
            result = capture(args.vault, args.input)
        elif args.command == 'revise':
            result = revise(args.vault, args.id, args.input)
        elif args.command == 'handoff-audit':
            result = audit_handoff_file(args.vault, args.input)
        elif args.command == 'manifest-audit':
            result = audit_manifest_file(args.vault, args.input)
        elif args.command == 'command-outcome-audit':
            result = audit_command_outcome_file(args.vault, args.input)
        elif args.command == 'handoff-lineage-audit':
            result = audit_handoff_lineage_file(args.vault, args.input)
        else:
            result = inspect(args.vault, args.id,
                             underspec_audit=bool(getattr(args, 'underspec_audit', False)))
        print(evidence.encode(result).decode('ascii'))
        if args.command in ('handoff-audit', 'manifest-audit', 'command-outcome-audit', 'handoff-lineage-audit'):
            return 0 if result.get('ok') else 1
        return 0
    except ContractError as exc:
        code = str(exc)
        steps = list(ERROR_NEXT_LEGAL_STEPS.get(code, DEFAULT_ERROR_NEXT_LEGAL_STEPS))
        print(evidence.encode(dict(ok=False, error=code, next_legal_steps=steps)).decode('ascii'))
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
