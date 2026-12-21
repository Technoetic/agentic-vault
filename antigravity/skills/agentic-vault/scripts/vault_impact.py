#!/usr/bin/env python3
"""Explicit, data-only knowledge dependency inventory and change review."""
from __future__ import annotations
import argparse
import re
import sys
from pathlib import Path
from vault_evidence import EvidenceError, decode, encode, digest, stable_read
from vault_healthcheck import HealthcheckError
from vault_memory import _Policy, _bounded_input, MAX_JSON_BYTES, MAX_FILE_BYTES
from vault_paths import relative_parts

HASH = re.compile(r'[0-9a-f]{64}\Z')
MAX_CLAIMS = 128
MAX_SOURCES = 8
MAX_DECISIONS = 64
MAX_OPTIONS_PER_DECISION = 32
MAX_SELECTIONS = 64
DECISION_GUARD_SCHEMA = 'agentic-vault/decision-guard/v1'
DECISION_GUARD_REPORT_SCHEMA = 'agentic-vault/decision-guard-report/v1'
_GUARD_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z')


def unavailable(reason):
    return {'type':'knowledge_impact_review', 'authority':'data_only', 'schema_version':1,
            'status':'unavailable', 'affected_notes':[], 'claims':[], 'reason':reason}


def policy(vault):
    if not isinstance(vault, Path):
        raise EvidenceError('invalid_vault')
    return _Policy(vault, {'diagnostics':{'binding_bytes_read':0}})


def path_name(value):
    parts = relative_parts(value, 'path')
    if len(value) > 1024 or not value.endswith('.md') or '\\' in value:
        raise EvidenceError('invalid_path')
    return '/'.join(parts)


def claim_id(value):
    if not isinstance(value, str) or not value.strip() or len(value) > 128 or any(ord(c) < 32 for c in value):
        raise EvidenceError('invalid_claim_id')
    return value


def declarations(value):
    _bounded_input([value])
    if not isinstance(value, dict) or set(value) != {'schema_version','claims'} or type(value['schema_version']) is not int or value['schema_version'] != 1:
        raise EvidenceError('invalid_declarations')
    claims = value['claims']
    if not isinstance(claims, list) or not 1 <= len(claims) <= MAX_CLAIMS:
        raise EvidenceError('invalid_claims')
    seen = set()
    for claim in claims:
        if not isinstance(claim, dict) or set(claim) != {'claim_id','note','sources'}:
            raise EvidenceError('invalid_claim')
        ident = claim_id(claim['claim_id'])
        if ident in seen: raise EvidenceError('duplicate_claim')
        seen.add(ident); note = path_name(claim['note'])
        sources = claim['sources']
        if not isinstance(sources, list) or not 1 <= len(sources) <= MAX_SOURCES:
            raise EvidenceError('invalid_sources')
        paths = [path_name(p) for p in sources]
        if len({p.casefold() for p in paths}) != len(paths) or note.casefold() in {p.casefold() for p in paths}:
            raise EvidenceError('duplicate_path')
    return claims


def capture_inventory(vault: Path, declarations_data: dict) -> dict:
    try:
        claims = declarations(declarations_data); p = policy(vault)
        records = []
        for claim in sorted(claims, key=lambda c:c['claim_id']):
            note = p.source(claim['note'])[0]
            sources = [p.source(s)[0] for s in sorted(claim['sources'])]
            records.append({'claim_id':claim['claim_id'], 'note':note, 'sources':sources})
        p.recheck()
        result = {'type':'knowledge_dependency_inventory', 'schema_version':1,
                  'config_sha256':p.config_info['sha256'], 'claims':records}
        result['inventory_sha256'] = digest(encode(result))
        inventory_schema(result)
        # Reserve portable CRLF stdout bytes, including Windows translation.
        if len(encode(result)) + 2 > MAX_JSON_BYTES: raise EvidenceError('inventory_too_large')
        return result
    except (EvidenceError, HealthcheckError, OSError, ValueError, TypeError, RecursionError, OverflowError):
        return unavailable('capture_unavailable')


def inventory_schema(inv):
    _bounded_input([inv])
    if not isinstance(inv, dict) or set(inv) != {'type','schema_version','config_sha256','claims','inventory_sha256'} or inv['type'] != 'knowledge_dependency_inventory' or type(inv['schema_version']) is not int or inv['schema_version'] != 1:
        raise EvidenceError('invalid_inventory')
    for key in ('config_sha256','inventory_sha256'):
        if not isinstance(inv[key], str) or not HASH.fullmatch(inv[key]): raise EvidenceError('invalid_hash')
    if digest(encode({k:v for k,v in inv.items() if k != 'inventory_sha256'})) != inv['inventory_sha256']:
        raise EvidenceError('integrity_mismatch')
    simple = []
    fingerprints = {}
    for claim in inv['claims'] if isinstance(inv['claims'], list) else []:
        if not isinstance(claim, dict) or set(claim) != {'claim_id','note','sources'} or not isinstance(claim['sources'], list): raise EvidenceError('invalid_claim')
        for record in [claim['note'], *claim['sources']]:
            if not isinstance(record, dict) or set(record) != {'path','sha256','size'}: raise EvidenceError('invalid_binding')
            path_name(record['path'])
            if not isinstance(record['sha256'], str) or not HASH.fullmatch(record['sha256']) or type(record['size']) is not int or not 0 <= record['size'] <= MAX_FILE_BYTES: raise EvidenceError('invalid_binding')
            folded = record['path'].casefold()
            if folded in fingerprints and fingerprints[folded] != record: raise EvidenceError('conflicting_binding')
            fingerprints[folded] = record
        simple.append({'claim_id':claim['claim_id'], 'note':claim['note']['path'], 'sources':[s['path'] for s in claim['sources']]})
    declarations({'schema_version':1,'claims':simple})


def _decision_unavailable(reason: str) -> dict:
    return {
        'schema': DECISION_GUARD_REPORT_SCHEMA,
        'authority': 'data_only',
        'status': 'unavailable',
        'decision_count': 0,
        'selection_count': 0,
        'violation_count': 0,
        'violations': [],
        'reason': reason,
    }


def _detect_dependency_cycles(claims: list[dict]) -> tuple[list[list[str]], set[str]]:
    """Find all cycle-member nodes via iterative O(V+E) Tarjan SCC plus one deterministic witness ring per cyclic SCC."""
    adj: dict[str, list[str]] = {}
    display: dict[str, str] = {}
    for claim in claims:
        note_path = claim['note']['path']
        note_key = note_path.casefold()
        display.setdefault(note_key, note_path)
        targets = adj.setdefault(note_key, [])
        for src in claim['sources']:
            src_path = src['path']
            src_key = src_path.casefold()
            display.setdefault(src_key, src_path)
            if src_key not in targets:
                targets.append(src_key)
    for key in adj:
        adj[key].sort()
    all_nodes = sorted(set(adj) | {t for ts in adj.values() for t in ts})

    # Iterative Tarjan's strongly connected components algorithm.
    index_counter = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    tarjan_stack: list[str] = []
    on_stack: set[str] = set()
    sccs: list[list[str]] = []

    for root in all_nodes:
        if root in indices:
            continue
        call_stack: list[tuple[str, int]] = [(root, 0)]
        indices[root] = lowlink[root] = index_counter
        index_counter += 1
        tarjan_stack.append(root)
        on_stack.add(root)
        while call_stack:
            node, nxt_idx = call_stack[-1]
            neighbors = adj.get(node, ())
            if nxt_idx < len(neighbors):
                call_stack[-1] = (node, nxt_idx + 1)
                nxt = neighbors[nxt_idx]
                if nxt not in indices:
                    indices[nxt] = lowlink[nxt] = index_counter
                    index_counter += 1
                    tarjan_stack.append(nxt)
                    on_stack.add(nxt)
                    call_stack.append((nxt, 0))
                elif nxt in on_stack:
                    if indices[nxt] < lowlink[node]:
                        lowlink[node] = indices[nxt]
            else:
                call_stack.pop()
                if call_stack:
                    parent = call_stack[-1][0]
                    if lowlink[node] < lowlink[parent]:
                        lowlink[parent] = lowlink[node]
                if lowlink[node] == indices[node]:
                    comp: list[str] = []
                    while True:
                        member = tarjan_stack.pop()
                        on_stack.remove(member)
                        comp.append(member)
                        if member == node:
                            break
                    sccs.append(sorted(comp))

    cyclic_sccs = sorted(
        (comp for comp in sccs if len(comp) >= 2 or (len(comp) == 1 and comp[0] in adj.get(comp[0], ()))),
        key=lambda comp: comp[0],
    )
    cycle_nodes: set[str] = set()
    cycles: list[list[str]] = []
    for comp in cyclic_sccs:
        comp_set = set(comp)
        cycle_nodes.update(comp_set)
        start = comp[0]
        # Deterministic shortest witness elementary cycle inside the SCC starting at min node.
        queue: list[tuple[str, list[str]]] = [(start, [start])]
        seen_bfs: set[str] = set()
        witness: list[str] | None = None
        while queue and witness is None:
            cur, path = queue.pop(0)
            for nxt in adj.get(cur, ()):
                if nxt not in comp_set:
                    continue
                if nxt == start:
                    witness = path + [start]
                    break
                if nxt not in seen_bfs:
                    seen_bfs.add(nxt)
                    queue.append((nxt, path + [nxt]))
        if witness:
            cycles.append([display[k] for k in witness])
    return cycles, cycle_nodes


def _guard_id(value: object, code: str) -> str:
    if type(value) is not str or not _GUARD_ID_RE.fullmatch(value):
        raise EvidenceError(code)
    return value


def check_decisions(spec: dict) -> dict:
    """Validate an ASTRA-style decision/excluded-option/selection contract offline.

    Fails closed when any active selection (directly or through ``derived_from``)
    selects an excluded dead-end option, references an unknown decision/option,
    omits a declared decision, or creates a ``derived_from`` cycle.
    """
    try:
        _bounded_input([spec])
        if (type(spec) is not dict
                or set(spec) != {'schema', 'decisions', 'selections'}
                or spec['schema'] != DECISION_GUARD_SCHEMA):
            raise EvidenceError('invalid_decision_guard')
        raw_decisions = spec['decisions']
        raw_selections = spec['selections']
        if (type(raw_decisions) is not dict
                or not 1 <= len(raw_decisions) <= MAX_DECISIONS):
            raise EvidenceError('invalid_decisions')
        if (type(raw_selections) is not dict
                or not 1 <= len(raw_selections) <= MAX_SELECTIONS):
            raise EvidenceError('invalid_selections')

        decisions: dict[str, dict[str, bool]] = {}
        for dec_id, dec_obj in sorted(raw_decisions.items()):
            _guard_id(dec_id, 'invalid_decision_id')
            if (type(dec_obj) is not dict
                    or not {'options'} <= set(dec_obj) <= {'options', 'label'}):
                raise EvidenceError('invalid_decision')
            if 'label' in dec_obj and (type(dec_obj['label']) is not str or len(dec_obj['label']) > 256):
                raise EvidenceError('invalid_decision_label')
            raw_opts = dec_obj['options']
            if (type(raw_opts) is not dict
                    or not 1 <= len(raw_opts) <= MAX_OPTIONS_PER_DECISION):
                raise EvidenceError('invalid_options')
            opts: dict[str, bool] = {}
            for opt_id, opt_obj in sorted(raw_opts.items()):
                _guard_id(opt_id, 'invalid_option_id')
                if type(opt_obj) is not dict or not set(opt_obj) <= {'label', 'excluded'}:
                    raise EvidenceError('invalid_option')
                if 'label' in opt_obj and (type(opt_obj['label']) is not str or len(opt_obj['label']) > 256):
                    raise EvidenceError('invalid_option_label')
                excl = opt_obj.get('excluded', False)
                if type(excl) is bool:
                    is_excluded = excl
                elif type(excl) is str:
                    if not excl.strip() or len(excl) > 512:
                        raise EvidenceError('invalid_excluded_rationale')
                    is_excluded = True
                else:
                    raise EvidenceError('invalid_excluded_flag')
                opts[opt_id] = is_excluded
            decisions[dec_id] = opts

        selections: dict[str, tuple[str | None, dict[str, str]]] = {}
        for ctx_id, ctx_obj in sorted(raw_selections.items()):
            _guard_id(ctx_id, 'invalid_selection_id')
            if (type(ctx_obj) is not dict
                    or not {'choices'} <= set(ctx_obj) <= {'choices', 'derived_from'}):
                raise EvidenceError('invalid_selection')
            parent = ctx_obj.get('derived_from')
            if parent is not None:
                _guard_id(parent, 'invalid_derived_from')
            raw_choices = ctx_obj['choices']
            if type(raw_choices) is not dict or len(raw_choices) > MAX_DECISIONS:
                raise EvidenceError('invalid_choices')
            choices: dict[str, str] = {}
            for dec_id, opt_id in sorted(raw_choices.items()):
                _guard_id(dec_id, 'invalid_choice_decision')
                _guard_id(opt_id, 'invalid_choice_option')
                choices[dec_id] = opt_id
            selections[ctx_id] = (parent, choices)

        violations: list[dict] = []
        resolved_contexts: dict[str, dict[str, str]] = {}
        for ctx_id in sorted(selections):
            chain: list[str] = []
            cur: str | None = ctx_id
            cycle = False
            unknown_parent = False
            while cur is not None:
                if cur in chain:
                    cycle = True
                    violations.append({
                        'code': 'DERIVED_FROM_CYCLE',
                        'context_id': ctx_id,
                        'decision_id': None,
                        'option_id': None,
                    })
                    break
                if cur not in selections:
                    unknown_parent = True
                    violations.append({
                        'code': 'UNKNOWN_DERIVED_FROM',
                        'context_id': ctx_id,
                        'decision_id': None,
                        'option_id': None,
                    })
                    break
                chain.append(cur)
                cur = selections[cur][0]
            if cycle or unknown_parent:
                continue
            effective: dict[str, str] = {}
            for ancestor in reversed(chain):
                effective.update(selections[ancestor][1])
            resolved_contexts[ctx_id] = effective
            for dec_id, opt_id in sorted(effective.items()):
                if dec_id not in decisions:
                    violations.append({
                        'code': 'UNRESOLVED_DECISION',
                        'context_id': ctx_id,
                        'decision_id': dec_id,
                        'option_id': opt_id,
                    })
                elif opt_id not in decisions[dec_id]:
                    violations.append({
                        'code': 'UNKNOWN_OPTION',
                        'context_id': ctx_id,
                        'decision_id': dec_id,
                        'option_id': opt_id,
                    })
                elif decisions[dec_id][opt_id]:
                    violations.append({
                        'code': 'EXCLUDED_OPTION_SELECTED',
                        'context_id': ctx_id,
                        'decision_id': dec_id,
                        'option_id': opt_id,
                    })
            for dec_id in sorted(decisions):
                if dec_id not in effective:
                    violations.append({
                        'code': 'MISSING_DECISION',
                        'context_id': ctx_id,
                        'decision_id': dec_id,
                        'option_id': None,
                    })
        return {
            'schema': DECISION_GUARD_REPORT_SCHEMA,
            'authority': 'data_only',
            'status': 'violation' if violations else 'ok',
            'decision_count': len(decisions),
            'selection_count': len(selections),
            'violation_count': len(violations),
            'violations': violations,
        }
    except (EvidenceError, ValueError, TypeError, KeyError, RecursionError, OverflowError) as exc:
        reason = str(exc) if isinstance(exc, EvidenceError) else 'invalid_decision_guard'
        return {
            'schema': DECISION_GUARD_REPORT_SCHEMA,
            'authority': 'data_only',
            'status': 'unavailable',
            'decision_count': 0,
            'selection_count': 0,
            'violation_count': 0,
            'violations': [],
            'reason': reason,
        }


def check_inventory(vault: Path, inventory: dict, *, transitive: bool = False) -> dict:
    if type(transitive) is not bool:
        return unavailable('invalid_options')
    try:
        inventory_schema(inventory); p = policy(vault)
        if p.config_info['sha256'] != inventory['config_sha256']: raise EvidenceError('configuration_changed')
        states = {}
        bindings = {}
        def observe(reader, binding):
            try:
                observed = reader.source(binding['path'])[0]
                return ('current' if observed == binding else 'changed', observed)
            except FileNotFoundError:
                return ('missing', None)
            except EvidenceError as exc:
                if str(exc) in ('file_changed_during_read', 'source_changed', 'configuration_changed', 'input_changed'):
                    raise
                return ('blocked', None)
            except (OSError, ValueError):
                return ('blocked', None)
        def state(binding):
            path = binding['path']
            if path not in states:
                status, observed = observe(p, binding)
                states[path] = status
                bindings[path] = (binding, observed)
            return states[path]
        results = []
        for claim in sorted(inventory['claims'], key=lambda c:c['claim_id']):
            note = claim['note']['path']; note_status = state(claim['note'])
            sources = [{'path':s['path'], 'status':state(s)} for s in sorted(claim['sources'], key=lambda s:s['path'])]
            status = 'current' if note_status == 'current' and all(s['status'] == 'current' for s in sources) else 'review_required'
            results.append({'claim_id':claim['claim_id'],'note':note,'status':status,'note_status':note_status,'sources':sources})
        p.recheck()
        second = policy(vault)
        if second.config_info != p.config_info: raise EvidenceError('configuration_changed')
        for path, (binding, observed) in bindings.items():
            status2, observed2 = observe(second, binding)
            if status2 != states[path] or observed2 != observed: raise EvidenceError('source_changed')
        second.recheck()
        p.fresh()
        if not transitive:
            affected = sorted({c['note'] for c in results if c['status'] != 'current'})
            return {'type':'knowledge_impact_review','authority':'data_only','schema_version':1,
                    'status':'review_required' if affected else 'current','affected_notes':affected,'claims':results}

        cycles, cycle_nodes = _detect_dependency_cycles(inventory['claims'])
        direct_notes = {c['note'].casefold() for c in results if c['status'] != 'current'}
        stale_notes = set(direct_notes) | set(cycle_nodes)
        changed_iter = True
        while changed_iter:
            changed_iter = False
            for c in results:
                note_cf = c['note'].casefold()
                if note_cf in stale_notes:
                    continue
                if any(s['path'].casefold() in stale_notes for s in c['sources']):
                    stale_notes.add(note_cf)
                    changed_iter = True
        directly_affected = sorted({c['note'] for c in results if c['status'] != 'current'})
        transitively_affected = []
        for c in results:
            note_cf = c['note'].casefold()
            via = sorted({s['path'] for s in c['sources'] if s['path'].casefold() in stale_notes})
            if note_cf in cycle_nodes:
                c['propagation_status'] = 'cycle_detected'
                c['status'] = 'review_required'
                c['stale_via'] = via
            elif c['status'] != 'current':
                c['propagation_status'] = 'direct_changed'
                c['stale_via'] = via
            elif via:
                c['propagation_status'] = 'transitively_stale'
                c['status'] = 'review_required'
                c['stale_via'] = via
                transitively_affected.append(c['note'])
            else:
                c['propagation_status'] = 'current'
                c['stale_via'] = []
        affected = sorted({c['note'] for c in results if c['status'] != 'current'})
        transitively_affected = sorted(set(transitively_affected))
        return {
            'type': 'knowledge_impact_review',
            'authority': 'data_only',
            'schema_version': 1,
            'transitive': True,
            'status': 'review_required' if (affected or cycles) else 'current',
            'affected_notes': affected,
            'directly_affected_notes': directly_affected,
            'transitively_affected_notes': transitively_affected,
            'cycles': cycles,
            'claims': results,
        }
    except (EvidenceError, HealthcheckError, OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError):
        return unavailable('invalid_or_changed_inventory')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vault', required=True, type=Path)
    subs = parser.add_subparsers(dest='command', required=True)
    subs.add_parser('capture').add_argument('--input', required=True)
    chk = subs.add_parser('check')
    chk.add_argument('--input', required=True)
    chk.add_argument('--transitive', action='store_true',
                     help='opt-in multi-hop staleness propagation and dependency cycle detection')
    dec = subs.add_parser('check-decisions')
    dec.add_argument('--input', required=True)
    args = parser.parse_args(argv)
    try:
        p = policy(args.vault)
        info, mark, data = stable_read(lambda:p.path(args.input, '.json'), MAX_JSON_BYTES, contents=True)
        obj = decode(data)
        if args.command == 'capture':
            result = capture_inventory(args.vault, obj)
        elif args.command == 'check':
            result = check_inventory(args.vault, obj, transitive=args.transitive)
        else:
            result = check_decisions(obj)
        new_info, new_mark, _ = stable_read(lambda:p.path(args.input, '.json'), MAX_JSON_BYTES)
        p.fresh()
        if info != new_info or mark != new_mark:
            result = _decision_unavailable('input_changed') if args.command == 'check-decisions' else unavailable('input_changed')
    except (EvidenceError, HealthcheckError, OSError, ValueError, TypeError, RecursionError, OverflowError):
        result = _decision_unavailable('invalid_input') if args.command == 'check-decisions' else unavailable('invalid_input')
    print(encode(result).decode('ascii'))
    if result.get('status') == 'unavailable':
        return 2
    if result.get('status') in ('review_required', 'violation'):
        return 1
    return 0

if __name__ == '__main__': sys.exit(main())
