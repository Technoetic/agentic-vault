#!/usr/bin/env python3
"""Opt-in source-bound, caller-reported resource costs for native run receipts.

No commands/models execute and no provider accounts are read. Instrument-log
origin and recorder labels are caller descriptions, not authenticated metering.
Complete scope is a host declaration, not proof that every attempt was reported.
"""
from __future__ import annotations

import math
from pathlib import Path

import vault_runs as runs

RunError = runs.RunError
evidence = runs.evidence
state = runs.state
PHASES = frozenset({'generation', 'evaluation', 'selection', 'recording'})
METRICS = ('input_tokens', 'output_tokens', 'calls', 'elapsed_ms', 'cost_microusd')
# Optional caller-reported call roles & input breakdowns (HarnessTax, arXiv:2612.05657v1
# Section 6, Appendix C.1-C.3 & Appendix D.6). Absent on v1 reports so existing v1
# canonical bytes, cost IDs, and outputs remain byte-identical.
CALL_ROLES = ('main', 'subagent', 'auxiliary')
_CALL_ROLE_SET = frozenset(CALL_ROLES)
BREAKDOWN_METRICS = (
    'prefix_tokens',
    'tool_output_tokens',
    'other_input_tokens',
    'cached_read_tokens',
    'cache_write_tokens',
)
_CONTENT_CLASS_KEYS = ('prefix_tokens', 'tool_output_tokens', 'other_input_tokens')
_CACHE_TIER_KEYS = ('cached_read_tokens', 'cache_write_tokens')
PRICING_REQUIRED_KEYS = frozenset({'input_per_mtok', 'cached_read_per_mtok', 'output_per_mtok'})
PRICING_OPTIONAL_KEYS = frozenset({'cache_write_per_mtok'})
MAX_PRICING_MICROUSD_PER_MTOK = 10 ** 12
MAX_VALUE = 10 ** 15
METERING = 'caller_described_not_authenticated'
SCOPE_AUTHORITY = 'host_declaration_not_exhaustiveness_proof'
DECOMPOSITION_METHOD = 'harnesstax_appendix_d6_five_part_midpoint'


def _name(cost_id):
    return 'run-cost-' + runs._hash(cost_id) + '.json'


def _breakdown(value, input_tokens, observation):
    runs._fields(value, BREAKDOWN_METRICS, 'invalid_cost_breakdown')
    for number in value.values():
        if number is not None and (type(number) is not int or not 0 <= number <= MAX_VALUE):
            raise RunError('invalid_cost_breakdown_metric')
    if observation == 'unknown':
        if any(number is not None for number in value.values()):
            raise RunError('invalid_unknown_observation')
        return dict(value)
    if input_tokens is None:
        if any(number is not None for number in value.values()):
            raise RunError('inconsistent_cost_breakdown')
        return dict(value)
    content_vals = [value[key] for key in _CONTENT_CLASS_KEYS]
    known_content = sum(number for number in content_vals if number is not None)
    if known_content > input_tokens:
        raise RunError('inconsistent_cost_breakdown')
    if all(number is not None for number in content_vals) and known_content != input_tokens:
        raise RunError('inconsistent_cost_breakdown')
    cache_vals = [value[key] for key in _CACHE_TIER_KEYS]
    known_cache = sum(number for number in cache_vals if number is not None)
    if known_cache > input_tokens:
        raise RunError('inconsistent_cost_breakdown')
    return dict(value)


def _entries(store, value, run_id):
    runs._safe_json(value)
    runs._fields(value, {'version', 'run_id', 'scope_complete', 'entries'}, 'invalid_cost_report')
    if (type(value['version']) is not int or value['version'] != 1
            or value['run_id'] != run_id or type(value['scope_complete']) is not bool
            or not isinstance(value['entries'], list) or not 1 <= len(value['entries']) <= runs.MAX_FILES):
        raise RunError('invalid_cost_report')
    normalized, ids, refs = [], set(), set()
    for entry in value['entries']:
        fields = {'id', 'phase', 'status', 'observation', 'recorder',
                  'evidence', 'metrics', 'cost_basis'}
        if isinstance(entry, dict):
            if 'call_role' in entry:
                fields.add('call_role')
            if 'breakdown' in entry:
                fields.add('breakdown')
        runs._fields(entry, fields, 'invalid_cost_entry')
        entry_id = runs._text(entry['id'], label=True)
        runs._text(entry['recorder'], label=True)
        if (entry_id in ids or not isinstance(entry['phase'], str) or entry['phase'] not in PHASES
                or not isinstance(entry['status'], str) or entry['status'] not in ('complete', 'error', 'discarded')
                or not isinstance(entry['observation'], str)
                or entry['observation'] not in ('instrument_log', 'host_report', 'unknown')
                or not isinstance(entry['cost_basis'], str)
                or entry['cost_basis'] not in ('billed', 'estimated', 'unknown')):
            raise RunError('invalid_or_duplicate_cost_entry')
        if 'call_role' in entry:
            if not isinstance(entry['call_role'], str) or entry['call_role'] not in _CALL_ROLE_SET:
                raise RunError('invalid_call_role')
        ids.add(entry_id)
        runs._fields(entry['metrics'], METRICS, 'invalid_cost_metrics')
        metrics = entry['metrics']
        for number in metrics.values():
            if number is not None and (type(number) is not int or not 0 <= number <= MAX_VALUE):
                raise RunError('invalid_cost_metric')
        if (metrics['cost_microusd'] is None) != (entry['cost_basis'] == 'unknown'):
            raise RunError('invalid_cost_basis')
        breakdown = None
        if 'breakdown' in entry:
            breakdown = _breakdown(entry['breakdown'], metrics['input_tokens'], entry['observation'])
        paths = entry['evidence']
        if not isinstance(paths, list) or len(paths) > runs.MAX_FILES:
            raise RunError('invalid_evidence_count')
        if entry['observation'] == 'unknown':
            if paths or any(number is not None for number in metrics.values()):
                raise RunError('invalid_unknown_observation')
        elif not paths:
            raise RunError('missing_cost_evidence')
        canonical = []
        for path in paths:
            path = store.path(path).relative_to(store.root).as_posix()
            if path.casefold() in refs:
                raise RunError('duplicate_cost_evidence')
            refs.add(path.casefold())
            canonical.append(path)
        if len(refs) > runs.MAX_FILES:
            raise RunError('invalid_evidence_count')
        record_entry = {**entry, 'metrics': dict(metrics), 'evidence': sorted(canonical)}
        if breakdown is not None:
            record_entry['breakdown'] = breakdown
        normalized.append(record_entry)
    normalized.sort(key=lambda entry: entry['id'])
    return normalized, sorted(path for entry in normalized for path in entry['evidence'])


def _payload(store, prepared, report_info, report):
    entries, refs = _entries(store, report, prepared['id'])
    inputs = {item['path'].casefold() for item in runs._input_files(prepared['payload'])}
    if report_info['path'].casefold() in inputs:
        raise RunError('cost_report_overlaps_input')
    inputs.add(report_info['path'].casefold())
    if any(path.casefold() in inputs for path in refs):
        raise RunError('cost_evidence_overlaps_input')
    files = store.capture(refs, limit=runs.MAX_EVIDENCE_BYTES, used_bytes=report_info['size'])
    return dict(run_id=prepared['id'], prepared_receipt_sha256=prepared['receipt_sha256'],
                report_source=report_info, scope_complete=report['scope_complete'],
                entries=entries, evidence=files)


def _load(store, cost_id):
    receipt = store.read_record(_name(cost_id))
    if receipt['kind'] != 'run_cost' or receipt['id'] != cost_id:
        raise RunError('invalid_cost_receipt')
    payload = receipt['payload']
    runs._fields(payload, {'run_id', 'prepared_receipt_sha256', 'report_source',
                           'scope_complete', 'entries', 'evidence'}, 'invalid_cost_receipt')
    if evidence.digest(evidence.encode(payload)) != cost_id:
        raise RunError('cost_identity_mismatch')
    prepared = runs._load_prepared(store, payload['run_id'])
    if prepared['receipt_sha256'] != payload['prepared_receipt_sha256']:
        raise RunError('cost_prepared_binding_mismatch')
    runs._fingerprint_record(store, payload['report_source'], limit=runs.MAX_JSON_BYTES)
    report_info, report = store.json_file(payload['report_source']['path'])
    if report_info != payload['report_source']:
        raise RunError('stale_cost_report')
    # Reparse the bound report and recapture its actual referenced files. A
    # recomputed receipt checksum/ID cannot bless unrelated normalized entries.
    # JSON types are significant: Python's equality would accept true == 1 or
    # 100.0 == 100 in a forged normalized payload with a recomputed checksum.
    if evidence.encode(_payload(store, prepared, report_info, report)) != evidence.encode(payload):
        raise RunError('cost_report_binding_mismatch')
    store.policy.fresh()
    return receipt


def _totals(entries):
    known, unknown, totals = {}, {}, {}
    for metric in METRICS:
        values = [entry['metrics'][metric] for entry in entries]
        known[metric] = sum(number for number in values if number is not None)
        unknown[metric] = sum(number is None for number in values)
        totals[metric] = None if unknown[metric] else known[metric]
    return dict(totals=totals, known_subtotals=known, unknown_counts=unknown)


def _scope(payload):
    entries = payload['entries']
    missing = sorted(PHASES - {entry['phase'] for entry in entries})
    unknown_observations = sum(entry['observation'] == 'unknown' for entry in entries)
    unknown_metrics = sum(number is None for entry in entries for number in entry['metrics'].values())
    return dict(scope_complete=payload['scope_complete'], missing_phases=missing,
                unknown_observations=unknown_observations,
                full_cost_available=payload['scope_complete'] and not missing
                    and not unknown_observations and not unknown_metrics)


def _role_summary(entries):
    if not any('call_role' in entry for entry in entries):
        return {}
    grouped = {}
    for entry in entries:
        role = entry.get('call_role', 'unspecified')
        grouped.setdefault(role, []).append(entry)
    return {
        'by_call_role': {
            role: dict(entry_count=len(items), **_totals(items))
            for role, items in sorted(grouped.items())
        }
    }


def _breakdown_summary(entries):
    if not any('breakdown' in entry for entry in entries):
        return {}
    known, unknown, totals = {}, {}, {}
    for metric in BREAKDOWN_METRICS:
        values = [entry['breakdown'][metric] if 'breakdown' in entry else None for entry in entries]
        known[metric] = sum(number for number in values if number is not None)
        unknown[metric] = sum(number is None for number in values)
        totals[metric] = None if unknown[metric] else known[metric]
    if all(totals[key] is not None for key in _CONTENT_CLASS_KEYS):
        accumulated = totals['tool_output_tokens'] + totals['other_input_tokens']
        overtaken = accumulated > totals['prefix_tokens']
    else:
        overtaken = None
    return dict(
        breakdown_totals=totals,
        breakdown_known_subtotals=known,
        breakdown_unknown_counts=unknown,
        prefix_overtaken_by_context=overtaken,
    )


def _view(receipt):
    payload = receipt['payload']
    entries = payload['entries']
    return dict(ok=True, id=receipt['id'],
                receipt_sha256=receipt['receipt_sha256'], **payload,
                **_totals(entries), **{key: value for key, value in _scope(payload).items()
                                       if key != 'scope_complete'},
                **_role_summary(entries), **_breakdown_summary(entries),
                authority=runs.AUTHORITY, metering=METERING, scope_authority=SCOPE_AUTHORITY)


@runs._public
def record(vault, run_id, report):
    """Bind selected cost report/evidence to a current prepared native receipt."""
    store = runs.Store(vault)
    prepared = runs._load_prepared(store, run_id)
    report_info, report_value = store.json_file(report)
    payload = _payload(store, prepared, report_info, report_value)
    cost_id = evidence.digest(evidence.encode(payload))
    name = _name(cost_id)
    def recheck():
        current = runs._load_prepared(store, run_id)
        if current != prepared:
            raise RunError('prepared_receipt_changed')
        info, value = store.json_file(report_info['path'])
        if info != report_info or _payload(store, current, info, value) != payload:
            raise RunError('cost_sources_changed')
    with state.advisory_lock(vault, 'run-cost:' + cost_id, wait_seconds=1) as lease:
        if evidence.fs_path(store.record_path(name)).exists():
            raise RunError('immutable_receipt_exists')
        receipt = store.publish(name, 'run_cost', cost_id, payload, recheck, lease)
    return dict(ok=True, id=cost_id, run_id=run_id, path=runs.RUNTIME_DIR + '/' + name,
                receipt_sha256=receipt['receipt_sha256'], authority=runs.AUTHORITY,
                metering=METERING, scope_authority=SCOPE_AUTHORITY)


@runs._public
def inspect(vault, cost_id):
    """Read-only source/currentness validation with recomputed reported totals."""
    return _view(_load(runs.Store(vault), cost_id))


@runs._public
def summarize(vault, cost_ids):
    """Sum explicitly selected, unique runs/evidence; unknown totals stay null."""
    if not isinstance(cost_ids, list) or not 1 <= len(cost_ids) <= runs.MAX_FILES:
        raise RunError('invalid_cost_selection')
    selected = [runs._hash(cost_id) for cost_id in cost_ids]
    if len(set(selected)) != len(selected):
        raise RunError('duplicate_cost_selection')
    store = runs.Store(vault)
    receipts, run_ids, refs, entries, scopes = [], set(), set(), [], []
    for cost_id in sorted(selected):
        receipt = _load(store, cost_id)
        payload = receipt['payload']
        if payload['run_id'] in run_ids:
            raise RunError('duplicate_cost_run')
        run_ids.add(payload['run_id'])
        paths = {item['path'].casefold() for item in payload['evidence']}
        if paths & refs:
            raise RunError('shared_cost_evidence')
        refs.update(paths)
        entries.extend(payload['entries'])
        scopes.append(dict(id=cost_id, run_id=payload['run_id'], **_scope(payload)))
        receipts.append(receipt)
    for receipt in receipts:
        if _load(store, receipt['id']) != receipt:
            raise RunError('cost_receipt_changed')
    return dict(ok=True, cost_ids=sorted(selected), run_count=len(run_ids), entry_count=len(entries),
                scopes=scopes, scope_complete=all(scope['scope_complete'] for scope in scopes),
                full_cost_available=all(scope['full_cost_available'] for scope in scopes),
                **_totals(entries), **_role_summary(entries), **_breakdown_summary(entries),
                authority=runs.AUTHORITY, metering=METERING,
                scope_authority=SCOPE_AUTHORITY)


@runs._public
def compare(vault, baseline_cost_id, candidate_cost_id):
    """Return native performance evidence and sufficiently scoped reported deltas."""
    store = runs.Store(vault)
    before = _load(store, baseline_cost_id)
    after = _load(store, candidate_cost_id)
    baseline, candidate = _view(before), _view(after)
    # Native completion, evaluator compatibility and hard-failure veto meanings
    # are preserved, including native comparison receipt publication.
    performance = runs.compare(vault, baseline['run_id'], candidate['run_id'])
    reasons = set()
    for view in (baseline, candidate):
        if not view['scope_complete']:
            reasons.add('scope_incomplete')
        if view['missing_phases']:
            reasons.add('missing_phases')
        if view['unknown_observations']:
            reasons.add('unknown_observations')
        if any(view['unknown_counts'].values()):
            reasons.add('unknown_metrics')
    bases = {entry['cost_basis'] for view in (baseline, candidate) for entry in view['entries']}
    basis = next(iter(bases)) if len(bases) == 1 and bases <= {'billed', 'estimated'} else None
    if basis is None:
        reasons.add('mixed_or_unequal_cost_basis')
    for receipt in (before, after):
        if _load(store, receipt['id']) != receipt:
            raise RunError('cost_receipt_changed')
    deltas = {metric: candidate['totals'][metric] - baseline['totals'][metric]
              if not reasons else None for metric in METRICS}
    return dict(ok=True, baseline_cost_id=baseline_cost_id, candidate_cost_id=candidate_cost_id,
                performance=performance, baseline=baseline, candidate=candidate,
                cost_comparison_available=not reasons, cost_reasons=sorted(reasons),
                cost_basis=basis, reported_deltas=deltas, authority=runs.AUTHORITY,
                metering=METERING, scope_authority=SCOPE_AUTHORITY)


def _validate_pricing(store, pricing):
    if pricing is None:
        return None, None
    if isinstance(pricing, str):
        pricing_info, pricing_value = store.json_file(pricing)
    elif isinstance(pricing, dict):
        runs._safe_json(pricing)
        pricing_info, pricing_value = None, pricing
    else:
        raise RunError('invalid_pricing')
    if (not isinstance(pricing_value, dict)
            or not PRICING_REQUIRED_KEYS <= set(pricing_value)
            or set(pricing_value) - PRICING_REQUIRED_KEYS - PRICING_OPTIONAL_KEYS):
        raise RunError('invalid_pricing')
    parsed = {}
    for key, val in pricing_value.items():
        if type(val) not in (int, float) or not math.isfinite(val) or not 0 <= val <= MAX_PRICING_MICROUSD_PER_MTOK:
            raise RunError('invalid_pricing')
        parsed[key] = float(val)
    if 'cache_write_per_mtok' not in parsed:
        parsed['cache_write_per_mtok'] = parsed['input_per_mtok']
    return pricing_info, parsed


def _finite(value: float) -> float:
    if not math.isfinite(value):
        raise RunError('numeric_overflow')
    return value


def _arm_decomp_stats(view):
    totals = view['totals']
    b_totals = view.get('breakdown_totals')
    if not b_totals:
        return None
    if any(b_totals.get(key) is None for key in BREAKDOWN_METRICS):
        return None
    calls = totals['calls']
    input_tokens = totals['input_tokens']
    output_tokens = totals['output_tokens']
    if calls is None or input_tokens is None or output_tokens is None or calls <= 0:
        return None
    tool_out = b_totals['tool_output_tokens']
    other_in = b_totals['prefix_tokens'] + b_totals['other_input_tokens']
    cached_read = b_totals['cached_read_tokens']
    cache_write = b_totals['cache_write_tokens']
    fresh_tokens = input_tokens - cached_read - cache_write
    t_per_call = tool_out / calls
    o_per_call = other_in / calls
    read_share = (cached_read / input_tokens) if input_tokens > 0 else 0.0
    write_share = (cache_write / input_tokens) if input_tokens > 0 else 0.0
    fresh_share = (fresh_tokens / input_tokens) if input_tokens > 0 else 1.0
    return dict(
        calls=calls,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        prefix_tokens=b_totals['prefix_tokens'],
        tool_output_tokens=tool_out,
        other_input_tokens=other_in,
        cached_read_tokens=cached_read,
        cache_write_tokens=cache_write,
        tool_output_tokens_per_call=_finite(t_per_call),
        other_input_tokens_per_call=_finite(o_per_call),
        cached_read_share=_finite(read_share),
        cache_write_share=_finite(write_share),
        fresh_share=_finite(fresh_share),
    )


def _role_deltas(baseline, candidate):
    b_roles = baseline.get('by_call_role')
    c_roles = candidate.get('by_call_role')
    if not b_roles and not c_roles:
        return None
    b_roles = b_roles or {'unspecified': {'totals': baseline['totals']}}
    c_roles = c_roles or {'unspecified': {'totals': candidate['totals']}}
    out = {}
    for role in sorted(set(b_roles) | set(c_roles)):
        b_totals = b_roles[role]['totals'] if role in b_roles else {m: 0 for m in METRICS}
        c_totals = c_roles[role]['totals'] if role in c_roles else {m: 0 for m in METRICS}
        out[role] = {
            metric: (c_totals[metric] - b_totals[metric]
                     if b_totals[metric] is not None and c_totals[metric] is not None else None)
            for metric in METRICS
        }
    return out


@runs._public
def decompose(vault, baseline_cost_id, candidate_cost_id, *, pricing=None):
    """Read-only HarnessTax Appendix D.6 five-part midpoint cost-difference decomposition.

    Writes no receipt. Revalidates both bound cost receipts and their prepared runs.
    Computes the exact additive 3-part input-token decomposition (calls, tool-output
    tokens/call, other input tokens/call) and, when caller-declared pricing is given,
    the exact 5-part midpoint cost decomposition (calls, tool_output_per_call,
    other_input_per_call, cache_share, output_tokens) with zero algebraic residual.
    """
    store = runs.Store(vault)
    pricing_info, rates = _validate_pricing(store, pricing)
    before = _load(store, baseline_cost_id)
    after = _load(store, candidate_cost_id)
    baseline, candidate = _view(before), _view(after)
    b_prepared = runs._load_prepared(store, baseline['run_id'])
    c_prepared = runs._load_prepared(store, candidate['run_id'])
    contract_compatible = runs._compatibility(b_prepared['payload']) == runs._compatibility(c_prepared['payload'])

    reasons = set()
    for view in (baseline, candidate):
        if not view['scope_complete']:
            reasons.add('scope_incomplete')
        if view['missing_phases']:
            reasons.add('missing_phases')
        if view['unknown_observations']:
            reasons.add('unknown_observations')
        if any(view['unknown_counts'].values()):
            reasons.add('unknown_metrics')
        if 'breakdown_totals' not in view:
            reasons.add('missing_breakdown')
        elif any(view['breakdown_unknown_counts'].values()):
            reasons.add('incomplete_breakdown')
        if view['totals']['calls'] == 0:
            reasons.add('zero_calls')
    bases = {entry['cost_basis'] for view in (baseline, candidate) for entry in view['entries']}
    basis = next(iter(bases)) if len(bases) == 1 and bases <= {'billed', 'estimated'} else None
    if basis is None:
        reasons.add('mixed_or_unequal_cost_basis')

    for receipt in (before, after):
        if _load(store, receipt['id']) != receipt:
            raise RunError('cost_receipt_changed')
    if pricing_info is not None:
        recheck_info, _ = store.json_file(pricing_info['path'])
        if recheck_info != pricing_info:
            raise RunError('stale_pricing_source')
    store.policy.fresh()

    b_stats = _arm_decomp_stats(baseline) if not reasons else None
    c_stats = _arm_decomp_stats(candidate) if not reasons else None
    token_decomp = None
    five_part = None
    pricing_status = 'pricing_not_provided' if rates is None else 'withheld'

    if b_stats is not None and c_stats is not None:
        c_mid = 0.5 * (b_stats['calls'] + c_stats['calls'])
        t_mid = 0.5 * (b_stats['tool_output_tokens_per_call'] + c_stats['tool_output_tokens_per_call'])
        o_mid = 0.5 * (b_stats['other_input_tokens_per_call'] + c_stats['other_input_tokens_per_call'])
        dc = c_stats['calls'] - b_stats['calls']
        dt = c_stats['tool_output_tokens_per_call'] - b_stats['tool_output_tokens_per_call']
        do = c_stats['other_input_tokens_per_call'] - b_stats['other_input_tokens_per_call']
        calls_tok = _finite((t_mid + o_mid) * dc)
        tool_out_tok = _finite(c_mid * dt)
        other_in_tok = _finite(c_mid * do)
        delta_input = c_stats['input_tokens'] - b_stats['input_tokens']
        token_decomp = dict(
            delta_input_tokens=delta_input,
            calls_tokens=calls_tok,
            tool_output_per_call_tokens=tool_out_tok,
            other_input_per_call_tokens=other_in_tok,
            delta_output_tokens=c_stats['output_tokens'] - b_stats['output_tokens'],
            delta_cached_read_share=_finite(c_stats['cached_read_share'] - b_stats['cached_read_share']),
            delta_cache_write_share=_finite(c_stats['cache_write_share'] - b_stats['cache_write_share']),
            baseline_prefix_overtaken=baseline.get('prefix_overtaken_by_context'),
            candidate_prefix_overtaken=candidate.get('prefix_overtaken_by_context'),
        )
        if rates is not None:
            p_in = rates['input_per_mtok'] / 1_000_000.0
            p_read = rates['cached_read_per_mtok'] / 1_000_000.0
            p_write = rates['cache_write_per_mtok'] / 1_000_000.0
            p_out = rates['output_per_mtok'] / 1_000_000.0

            def eff_price(st):
                return _finite(st['fresh_share'] * p_in + st['cached_read_share'] * p_read
                               + st['cache_write_share'] * p_write)

            p0 = eff_price(b_stats)
            p1 = eff_price(c_stats)
            p_mid = 0.5 * (p0 + p1)
            i_mid = 0.5 * (b_stats['input_tokens'] + c_stats['input_tokens'])
            b_modeled = _finite(b_stats['input_tokens'] * p0 + b_stats['output_tokens'] * p_out)
            c_modeled = _finite(c_stats['input_tokens'] * p1 + c_stats['output_tokens'] * p_out)
            part_calls = _finite(p_mid * calls_tok)
            part_tool = _finite(p_mid * tool_out_tok)
            part_other = _finite(p_mid * other_in_tok)
            part_cache = _finite(i_mid * (p1 - p0))
            part_output = _finite(p_out * (c_stats['output_tokens'] - b_stats['output_tokens']))
            modeled_delta = _finite(c_modeled - b_modeled)
            reported_delta = candidate['totals']['cost_microusd'] - baseline['totals']['cost_microusd']
            five_part = dict(
                baseline_modeled_microusd=b_modeled,
                candidate_modeled_microusd=c_modeled,
                modeled_cost_delta_microusd=modeled_delta,
                reported_cost_delta_microusd=reported_delta,
                pricing_vs_reported_gap_microusd=_finite(modeled_delta - reported_delta),
                calls_microusd=part_calls,
                tool_output_per_call_microusd=part_tool,
                other_input_per_call_microusd=part_other,
                cache_share_microusd=part_cache,
                output_tokens_microusd=part_output,
                parts_sum_microusd=_finite(part_calls + part_tool + part_other + part_cache + part_output),
                pricing_microusd_per_mtok=dict(rates),
            )
            pricing_status = 'computed'

    result = dict(
        ok=True,
        baseline_cost_id=baseline_cost_id,
        candidate_cost_id=candidate_cost_id,
        baseline_run_id=baseline['run_id'],
        candidate_run_id=candidate['run_id'],
        contract_compatible=contract_compatible,
        decomposition_available=not reasons,
        decomposition_reasons=sorted(reasons),
        cost_basis=basis,
        method=DECOMPOSITION_METHOD,
        token_decomposition=token_decomp,
        five_part_cost_microusd=five_part,
        pricing_status=pricing_status,
        role_deltas=_role_deltas(baseline, candidate) if not reasons else None,
        authority=runs.AUTHORITY,
        metering=METERING,
        scope_authority=SCOPE_AUTHORITY,
    )
    if pricing_info is not None:
        result['pricing_source'] = pricing_info
    return result


def main(argv=None):
    parser = runs._ArgumentParser(description=__doc__)
    parser.add_argument('--vault', required=True, type=Path)
    commands = parser.add_subparsers(dest='command', required=True, parser_class=runs._ArgumentParser)
    rec = commands.add_parser('record', help='bind caller-reported costs; never execute tools/models')
    rec.add_argument('id')
    rec.add_argument('--report', required=True)
    commands.add_parser('inspect', help='read-only current source check').add_argument('id')
    commands.add_parser('summarize', help='sum explicit unique runs').add_argument('ids', nargs='+')
    comp = commands.add_parser('compare', help='native performance and reported resource evidence')
    comp.add_argument('baseline_id')
    comp.add_argument('candidate_id')
    dec = commands.add_parser('decompose', help='read-only five-part midpoint cost decomposition; writes no receipt')
    dec.add_argument('baseline_id')
    dec.add_argument('candidate_id')
    dec.add_argument('--pricing', help='optional vault-relative JSON pricing table (microUSD per 1M tokens)')
    args = parser.parse_args(argv)
    try:
        if args.command == 'record':
            result = record(args.vault, args.id, args.report)
        elif args.command == 'inspect':
            result = inspect(args.vault, args.id)
        elif args.command == 'summarize':
            result = summarize(args.vault, args.ids)
        elif args.command == 'decompose':
            result = decompose(args.vault, args.baseline_id, args.candidate_id, pricing=args.pricing)
        else:
            result = compare(args.vault, args.baseline_id, args.candidate_id)
        print(evidence.encode(result).decode('ascii'))
        return 0
    except RunError as exc:
        print(evidence.encode(dict(ok=False, error=str(exc))).decode('ascii'))
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
