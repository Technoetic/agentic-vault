#!/usr/bin/env python3
"""Read-only bounded observations over explicitly ordered staged reports.

This is an advisory observer, not an executing controller. Costs and ordering
are caller declarations; hashes do not authenticate history, execution or truth.
"""
from __future__ import annotations

import argparse
from functools import wraps
import json
import math
from pathlib import Path
import sys

import vault_coverage as coverage
import vault_evidence as evidence
import vault_runs as runs
import vault_staged_evaluation as staged
from secret_filter import contains_sensitive
from vault_healthcheck import HealthcheckError


MAX_GENERATIONS = 64
MAX_COST_MICROUSD = 2 ** 63 - 1
MAX_BINDINGS = 256
AUTHORITY = 'advisory_observer_only'
LIMITATIONS = [
    'No commands, models, retries, lesson promotion or external actions are executed.',
    'Limits are observations and advice; external runtime spending is not enforced.',
    'Generation order and costs are caller declarations, not authenticated history.',
    'Success means current staged observation data passed, not verified execution or semantic truth.',
    'Hashes bind point-in-time bytes and do not grant approval or permission.',
    'Unknown costs remain unknown; a known subtotal does not bound actual total spending.',
]


class CycleError(Exception):
    """A content-free operational error code."""


def _public(function):
    @wraps(function)
    def call(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        except CycleError:
            raise
        except (coverage.CoverageError, runs.RunError, runs.state.StateError, evidence.EvidenceError,
                staged.EvaluationError, HealthcheckError, ValueError, OSError,
                UnicodeError, RecursionError, OverflowError, TypeError, KeyError) as exc:
            raise CycleError('unsafe_or_invalid_input') from exc
    return call


class _Store(runs.Store):
    """Apply the existing opt-in public credential policy before content reads."""
    def __init__(self, vault):
        super().__init__(vault)
        self.public_paths = coverage._Store(vault)

    def path(self, relative, *, markdown=False):
        self.public_paths.path(relative)
        return super().path(relative, markdown=markdown)


def _integer(value, minimum, maximum, code):
    if type(value) is not int or not minimum <= value <= maximum:
        raise CycleError(code)
    return value


def _fields(value, required, optional=()):
    if (not isinstance(value, dict) or not set(required) <= set(value)
            or set(value) - set(required) - set(optional)):
        raise CycleError('invalid_cycle_schema')


def _definition(value):
    _fields(value, {'version', 'contract_id', 'max_generations', 'generations'},
            {'max_cost_microusd'})
    _integer(value['version'], 1, 1, 'invalid_version')
    runs._hash(value['contract_id'])
    maximum = _integer(value['max_generations'], 1, MAX_GENERATIONS, 'invalid_generation_limit')
    if 'max_cost_microusd' in value:
        _integer(value['max_cost_microusd'], 0, MAX_COST_MICROUSD, 'invalid_cost_limit')
    generations = value['generations']
    if not isinstance(generations, list) or not 1 <= len(generations) <= maximum:
        raise CycleError('invalid_generation_count')
    paths = set()
    for index, generation in enumerate(generations, 1):
        _fields(generation, {'id', 'evaluation_report', 'cost_microusd'})
        if type(generation['id']) is not int or generation['id'] != index:
            raise CycleError('invalid_generation_order')
        path = runs._text(generation['evaluation_report'], maximum=1024)
        if path.casefold() in paths:
            raise CycleError('duplicate_evaluation_report')
        paths.add(path.casefold())
        if generation['cost_microusd'] is not None:
            _integer(generation['cost_microusd'], 0, MAX_COST_MICROUSD, 'invalid_cost')
    return value


def _json(store, relative):
    info, value = store.json_file(relative)
    if Path(info['path']).suffix.casefold() != '.json':
        raise CycleError('invalid_json_path')
    return info, value


def _criteria(result, report, coverage):
    """Freeze criteria, native check mapping and declared review requirements."""
    acceptance = result['acceptance_ids']
    if (not isinstance(acceptance, list) or not acceptance
            or len(acceptance) != len(set(acceptance))):
        raise CycleError('invalid_evaluation_acceptance')
    mappings = sorted((entry['id'], tuple(sorted(entry['check_ids'])))
                      for entry in result['acceptance_results'])
    if sorted(entry[0] for entry in mappings) != sorted(acceptance):
        raise CycleError('invalid_evaluation_acceptance')
    return {'contract_id': result['contract_id'],
            'acceptance_ids': sorted(acceptance),
            'criteria_fingerprint': result['criteria_fingerprint'],
            'check_mapping': mappings, 'coverage_manifest': coverage,
            'independent_required': report['independent_required']}


def _failure_signature(result):
    # Changing output files or review prose is not acceptance progress.
    return (result['status'], tuple(sorted(
        (entry['id'], entry['status']) for entry in result['acceptance_results'])))


def _bounded_bindings(results, selected):
    bindings = {item['path'].casefold(): item for item in selected}
    for result in results:
        for item in result['source_bindings']:
            _fields(item, {'path', 'size', 'sha256'})
            runs._text(item['path'], maximum=1024)
            runs._hash(item['sha256'])
            _integer(item['size'], 0, runs.MAX_EVIDENCE_BYTES, 'invalid_binding_size')
            key = item['path'].casefold()
            if key in bindings and bindings[key] != item:
                raise CycleError('inconsistent_source_binding')
            bindings[key] = item
    if len(bindings) > MAX_BINDINGS or sum(item['size'] for item in bindings.values()) > runs.MAX_TOTAL_BYTES:
        raise CycleError('file_set_too_large')
    return sorted(bindings.values(), key=lambda item: item['path'])


@_public
def audit(vault, input_path, *, require_independent=False):
    """Recompute a bounded declared history; return advice without writing files."""
    if type(require_independent) is not bool:
        raise CycleError('invalid_override_options')
    store = _Store(vault)
    input_source, value = _json(store, input_path)
    value = _definition(value)
    results, selected, frozen, canonical_paths = [], [input_source], None, set()
    for generation in value['generations']:
        source, report = _json(store, generation['evaluation_report'])
        if source['path'].casefold() in canonical_paths or source['path'].casefold() == input_source['path'].casefold():
            raise CycleError('duplicate_evaluation_report')
        canonical_paths.add(source['path'].casefold())
        result = staged.evaluate(vault, source['path'], require_independent=require_independent)
        if result['report_source'] != source or result['contract_id'] != value['contract_id']:
            raise CycleError('evaluation_contract_or_source_mismatch')
        if any(item['path'].casefold() == input_source['path'].casefold()
               for item in result['source_bindings']):
            raise CycleError('input_source_overlap')
        coverage_source, _ = _json(store, report['coverage_manifest'])
        # Stale contracts deliberately expose no currently accepted criteria.
        # They stop as stale rather than regaining current authority by parsing
        # historical fields merely to compare this history.
        if result['status'] != 'stale':
            criteria = _criteria(result, report, coverage_source)
            if frozen is not None and frozen != criteria:
                raise CycleError('changed_evaluation_criteria')
            frozen = criteria
        selected.extend((source, coverage_source))
        results.append(result)

    bindings = _bounded_bindings(results, selected)
    status, reason, terminal = 'continue', 'observations_exhausted', None
    subtotal, unknown = 0, 0
    budget = value.get('max_cost_microusd')
    passed_before, signatures, regressed, observations = set(), [], [], []
    for generation, result in zip(value['generations'], results):
        if terminal is not None:
            raise CycleError('observations_after_terminal')
        cost = generation['cost_microusd']
        if cost is None:
            unknown += 1
        else:
            subtotal += cost
        now_failed = set(result['failed_acceptance_ids'])
        regressed = sorted(passed_before & now_failed)
        signature = _failure_signature(result)
        signatures.append(signature)
        observations.append({'id': generation['id'], 'evaluation_report': result['report_source'],
                             'status': result['status'], 'failed_acceptance_ids': sorted(now_failed),
                             'cost_microusd': cost})
        # Exceeding the declared cost limit takes priority over a passing report.
        # Equality permits the currently observed generation to succeed.
        if budget is not None and subtotal > budget:
            status, reason = 'stopped', 'cost_limit'
        elif result['status'] == 'stale':
            status, reason = 'blocked', 'stale_evaluation'
        elif result['status'] == 'blocked':
            status, reason = 'blocked', 'blocked_evaluation'
        elif regressed:
            status, reason = 'stopped', 'regression'
        elif result['status'] == 'passed':
            status, reason = 'success', 'verified_success'
        elif len(signatures) >= 2 and signatures[-1] == signatures[-2]:
            status, reason = 'stopped', 'no_progress'
        elif len(signatures) >= 4 and signatures[-4] == signatures[-2] and signatures[-3] == signatures[-1]:
            status, reason = 'stopped', 'oscillation'
        elif budget is not None and subtotal == budget:
            status, reason = 'stopped', 'cost_limit'
        elif generation['id'] == value['max_generations']:
            status, reason = 'stopped', 'max_generations'
        elif result['status'] not in ('failed', 'unverified'):
            raise CycleError('unknown_evaluation_status')
        if status != 'continue':
            terminal = generation['id']
        passed_before.update(entry['id'] for entry in result['acceptance_results']
                             if entry['status'] == 'passed')

    # Recompute the complete staged boundary, including native receipt checks
    # and contract supersession, rather than trusting an earlier saved summary.
    for generation, expected in zip(value['generations'], results):
        current = staged.evaluate(vault, generation['evaluation_report'],
                                  require_independent=require_independent)
        if evidence.encode(current) != evidence.encode(expected):
            raise CycleError('evaluation_changed_during_audit')
    for expected in selected:
        actual, _ = _json(store, expected['path'])
        if actual != expected:
            raise CycleError('input_changed_during_audit')
    store.policy.fresh()
    if frozen is None:
        frozen = {'acceptance_ids': sorted(results[0]['acceptance_ids']),
                  'criteria_fingerprint': results[0]['criteria_fingerprint']}
    budget_safe = None if unknown or budget is None else subtotal <= budget
    output = {
        'version': 1, 'status': status, 'success': status == 'success', 'reason': reason,
        'advisory': 'continue' if status == 'continue' else 'stop',
        'terminal_generation': terminal, 'contract_id': value['contract_id'],
        'acceptance_ids': frozen['acceptance_ids'],
        'criteria_fingerprint': frozen['criteria_fingerprint'],
        'observations': observations, 'regressed_acceptance_ids': regressed,
        'limits': {'max_generations': value['max_generations'], 'max_cost_microusd': budget},
        'cost': {'known_subtotal_microusd': subtotal, 'unknown_count': unknown,
                 'budget_safe': budget_safe},
        'input_source': input_source, 'source_bindings': bindings,
        'authority': AUTHORITY, 'runtime_limits_enforced': False,
        'history_authenticated': False, 'execution_verified': False,
        'semantic_fulfillment_verified': False, 'limitations': list(LIMITATIONS),
    }
    if require_independent:
        output['caller_overrides'] = {'require_independent': True}
    if contains_sensitive(output):
        raise CycleError('sensitive_output')
    return output


PREREGISTRATION_SCHEMA = 'agentic-vault/preregistration-lock/v1'
PREREGISTERED_RUN_SCHEMA = 'agentic-vault/preregistered-run-audit/v1'
_CIRCUIT_BREAKER_LIMIT = 5


def _canonical_prereg_payload(plan):
    if not isinstance(plan, dict):
        raise CycleError('invalid_preregistration')
    required = {'rule_version', 'metric_keys', 'thresholds', 'corpus_sha256', 'frozen_before_read'}
    if not required <= set(plan):
        raise CycleError('invalid_preregistration')
    if plan['frozen_before_read'] is not True:
        raise CycleError('preregistration_not_frozen_before_read')
    rule_version = plan['rule_version']
    corpus_sha = plan['corpus_sha256']
    metric_keys = plan['metric_keys']
    thresholds = plan['thresholds']
    if (not isinstance(rule_version, str) or not rule_version.strip()
            or not isinstance(corpus_sha, str) or not evidence.HASH_RE.fullmatch(corpus_sha)):
        raise CycleError('invalid_preregistration')
    if (not isinstance(metric_keys, list) or not 1 <= len(metric_keys) <= 64
            or any(not isinstance(k, str) or not k.strip() for k in metric_keys)
            or len(set(metric_keys)) != len(metric_keys)):
        raise CycleError('invalid_preregistration')
    if not isinstance(thresholds, dict) or not thresholds:
        raise CycleError('invalid_preregistration')
    for k, v in thresholds.items():
        if k not in metric_keys or isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
            raise CycleError('invalid_preregistration')
    return {
        'rule_version': rule_version.strip(),
        'metric_keys': sorted(metric_keys),
        'thresholds': {k: thresholds[k] for k in sorted(thresholds)},
        'corpus_sha256': corpus_sha,
        'frozen_before_read': True,
    }


def lock_preregistration(plan):
    """Freeze experiment rules and corpus hash before any evaluation observation is read.

    Clean-room stdlib implementation informed by AstroQ Parallax preregistration
    controls (https://astroq.us/parallax).
    """
    canonical = _canonical_prereg_payload(plan)
    digest = evidence.digest(evidence.encode(canonical))
    return {
        'schema': PREREGISTRATION_SCHEMA,
        'ok': True,
        **canonical,
        'preregistration_sha256': digest,
        'authority': AUTHORITY,
    }


def audit_preregistered_run(prereg, run_record, *, prior_ledger=()):
    """Audit one experiment run against a frozen preregistration, rolling controls, and claim ledger.

    Enforces:
    - Rule-version parity (no mixing across rule revisions)
    - Anti-reuse of already-observed measurements or exploratory variables on the same corpus
    - Rolling positive/negative control gate (halt_lane) and 5-failure circuit breaker (disable_lane)
    - Explicit NOT_RUN prior-evidence status when decision gates did not pass
    - Rejected-claim resurrection guard (same claim_key + evidence_sha256 cannot resurrect)
    """
    if not isinstance(prereg, dict) or not isinstance(prereg.get('preregistration_sha256'), str):
        raise CycleError('invalid_preregistration')
    recomputed = lock_preregistration(prereg)
    if prereg['preregistration_sha256'] != recomputed['preregistration_sha256']:
        raise CycleError('preregistration_hash_mismatch')
    if not isinstance(run_record, dict):
        raise CycleError('invalid_run_record')
    violations = []
    halt_lane = False
    disable_lane = False
    if run_record.get('rule_version') != recomputed['rule_version']:
        violations.append({'code': 'rule_version_mismatch',
                           'detail': 'run rule_version differs from preregistered rule_version'})
        halt_lane = True
    run_corpus = run_record.get('corpus_sha256')
    if not isinstance(run_corpus, str) or not evidence.HASH_RE.fullmatch(run_corpus):
        raise CycleError('invalid_run_record')
    if run_corpus != recomputed['corpus_sha256']:
        violations.append({'code': 'corpus_sha256_mismatch',
                           'detail': 'run corpus_sha256 differs from preregistered corpus_sha256'})
        halt_lane = True
    evaluated = run_record.get('evaluated_metrics', [])
    prev_raw = run_record.get('previously_observed_metrics', [])
    if (not isinstance(evaluated, list) or any(not isinstance(m, str) for m in evaluated)
            or not isinstance(prev_raw, list) or any(not isinstance(m, str) for m in prev_raw)):
        raise CycleError('invalid_run_record')
    previously_observed = set(prev_raw)
    undeclared = sorted(m for m in evaluated if m not in recomputed['metric_keys'])
    if undeclared:
        violations.append({'code': 'undeclared_metric_evaluated', 'metrics': undeclared})
    reused = sorted(m for m in evaluated if m in previously_observed and run_corpus == recomputed['corpus_sha256'])
    if reused or run_record.get('exploratory_reuse') is True:
        violations.append({'code': 'reused_observed_metric', 'metrics': reused})
    if run_record.get('control_calibration_passed') is not True:
        violations.append({'code': 'control_calibration_failed',
                           'detail': 'rolling positive/negative control gate did not pass'})
        halt_lane = True
    consec = run_record.get('consecutive_failures', 0)
    if type(consec) is not int or consec < 0:
        raise CycleError('invalid_run_record')
    if consec >= _CIRCUIT_BREAKER_LIMIT:
        violations.append({'code': 'circuit_breaker_tripped',
                           'consecutive_failures': consec, 'limit': _CIRCUIT_BREAKER_LIMIT})
        halt_lane = True
        disable_lane = True
    if not isinstance(prior_ledger, (list, tuple)):
        raise CycleError('invalid_prior_ledger')
    rejected_pairs = set()
    for row in prior_ledger:
        if not isinstance(row, dict):
            raise CycleError('invalid_prior_ledger')
        rk = row.get('claim_key')
        rs = row.get('evidence_sha256')
        if (not isinstance(rk, str) or not rk.strip()
                or not isinstance(rs, str) or not evidence.HASH_RE.fullmatch(rs)):
            raise CycleError('invalid_prior_ledger')
        if row.get('verdict') == 'rejected':
            rejected_pairs.add((rk.strip(), rs))
    claims_raw = run_record.get('claims', [])
    if not isinstance(claims_raw, list):
        raise CycleError('invalid_run_record')
    resurrected = []
    for claim in claims_raw:
        if (not isinstance(claim, dict)
                or not isinstance(claim.get('claim_key'), str) or not claim['claim_key'].strip()
                or not isinstance(claim.get('evidence_sha256'), str)
                or not evidence.HASH_RE.fullmatch(claim['evidence_sha256'])):
            raise CycleError('invalid_run_record')
        ck = claim['claim_key'].strip()
        if (ck, claim['evidence_sha256']) in rejected_pairs:
            resurrected.append(ck)
    if resurrected:
        violations.append({'code': 'rejected_claim_resurrection', 'claim_keys': sorted(set(resurrected))})
    gates_passed = (not violations) and (run_record.get('decision_gates_passed') is True)
    if gates_passed:
        prior_status = run_record.get('prior_check_status', 'completed')
        if prior_status not in ('completed', 'prior_match_found', 'no_prior_match'):
            raise CycleError('invalid_run_record')
    else:
        prior_status = 'NOT_RUN'
    return {
        'schema': PREREGISTERED_RUN_SCHEMA,
        'ok': not violations,
        'status': 'pass' if not violations else 'rejected',
        'preregistration_sha256': recomputed['preregistration_sha256'],
        'rule_version': recomputed['rule_version'],
        'halt_lane': halt_lane,
        'disable_lane': disable_lane,
        'prior_check_status': prior_status,
        'violations': violations,
        'authority': AUTHORITY,
        'limitations': [
            'evaluates_declared_preregistration_and_control_records_only',
            'does_not_execute_controls_or_cryptographically_timestamp_preregistration',
        ],
    }


@_public
def preregister_check(vault, input_path):
    """Read a vault-relative preregistration bundle JSON and audit one experiment run."""
    store = _Store(vault)
    info, value = _json(store, input_path)
    if not isinstance(value, dict) or 'preregistration' not in value or 'run' not in value:
        raise CycleError('invalid_preregistration_bundle')
    result = audit_preregistered_run(
        value['preregistration'],
        value['run'],
        prior_ledger=value.get('prior_ledger', ()),
    )
    result['input_source'] = info
    if contains_sensitive(result):
        raise CycleError('sensitive_output')
    return result


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        print(json.dumps({'ok': False, 'error': 'invalid_cli_arguments'}))
        self.exit(2)


def main(argv=None):
    parser = _ArgumentParser(description=__doc__)
    parser.add_argument('--vault', default='.')
    commands = parser.add_subparsers(dest='command', required=True, parser_class=_ArgumentParser)
    command = commands.add_parser('audit', help='observe an explicit bounded report history')
    command.add_argument('--input', required=True)
    command.add_argument('--require-independent', action='store_true',
                         help='require independent review support across every evaluated generation')
    prereg = commands.add_parser('preregister-check',
                                 help='opt-in audit of a run against a frozen preregistration, controls, and claim ledger')
    prereg.add_argument('--input', required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == 'preregister-check':
            result = preregister_check(args.vault, args.input)
        else:
            result = audit(args.vault, args.input, require_independent=args.require_independent)
    except CycleError as exc:
        print(json.dumps({'ok': False, 'error': str(exc)}))
        return 2
    print(json.dumps(result, ensure_ascii=True, sort_keys=True))
    if args.command == 'preregister-check':
        return 0 if result['ok'] else 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
