#!/usr/bin/env python3
"""Read-only review worklist over an explicitly declared complete claim DAG."""
from __future__ import annotations
import argparse
from datetime import datetime, timedelta, timezone
import heapq
import re
import sys
from pathlib import Path
from vault_evidence import EvidenceError, decode, encode, digest, stable_read, stamp
from vault_healthcheck import HealthcheckError
from vault_memory import _bounded_input, MAX_JSON_BYTES
from vault_impact import HASH, inventory_schema, check_inventory, policy

ERRORS = (EvidenceError, HealthcheckError, OSError, ValueError, TypeError, KeyError,
          RecursionError, OverflowError)
MAX_SINCE_DAYS = 3650
FRESHNESS_SCHEMA = 'agentic-vault/review-freshness/v1'
CHANGE_DIGEST_SCHEMA = 'agentic-vault/review-change-digest/v1'
SPLIT_KEYS = ('changed_since_capture', 'total_changed_since_capture',
              'mtime_only_since_capture', 'total_mtime_only_since_capture')


def unavailable(reason='invalid_or_changed_plan'):
    return {'type':'knowledge_review_plan','authority':'data_only','schema_version':1,
            'status':'unavailable','reason':reason,'claims':[], 'review_order':[],
            'affected_notes':[], 'actions':[]}


def snapshot(value):
    _bounded_input([value])
    data = encode(value)
    if len(data) + 2 > MAX_JSON_BYTES:
        raise EvidenceError('input_too_large')
    return data, decode(data)


def topology(graph, ids):
    if (not isinstance(graph,dict) or set(graph) != {'schema_version','dependencies'}
            or type(graph['schema_version']) is not int or graph['schema_version'] != 1
            or not isinstance(graph['dependencies'],list)
            or len(graph['dependencies']) != len(ids)):
        raise EvidenceError('invalid_graph')
    parents = {}
    for item in graph['dependencies']:
        if not isinstance(item,dict) or set(item) != {'claim_id','depends_on'}:
            raise EvidenceError('invalid_graph')
        ident, values = item['claim_id'], item['depends_on']
        if (not isinstance(ident,str) or ident not in ids or ident in parents
                or not isinstance(values,list) or len(values)>8
                or any(not isinstance(v,str) or v not in ids or v==ident for v in values)
                or len(set(values)) != len(values)):
            raise EvidenceError('invalid_graph')
        parents[ident] = sorted(values)
    children = {i:[] for i in ids}; degrees = {i:len(parents[i]) for i in ids}
    for child, values in parents.items():
        for parent in values: children[parent].append(child)
    ready = [i for i in ids if not degrees[i]]; heapq.heapify(ready); order=[]
    while ready:
        ident=heapq.heappop(ready); order.append(ident)
        for child in sorted(children[ident]):
            degrees[child]-=1
            if not degrees[child]: heapq.heappush(ready,child)
    if len(order)!=len(ids): raise EvidenceError('cyclic_graph')
    return parents, order


def blocked_mark(p, path):
    # Observe metadata only: never open bytes rejected by source policy.
    try:
        return stamp(p.path(path).lstat())
    except (EvidenceError, OSError, ValueError):
        return None


def observe(vault, inventory):
    p=policy(vault); observations={}
    if p.config_info['sha256'] != inventory['config_sha256']:
        raise EvidenceError('configuration_changed')
    paths=sorted({b['path'] for c in inventory['claims'] for b in [c['note'],*c['sources']]})
    for path in paths:
        try:
            record, mark, _ = p.source(path)
            observations[path]=('read',record,mark)
        except FileNotFoundError:
            observations[path]=('missing',)
        except EvidenceError as exc:
            if str(exc) in ('file_changed_during_read','source_changed','configuration_changed','input_changed'):
                raise
            observations[path]=('blocked',str(exc),blocked_mark(p,path))
        except (OSError,ValueError):
            observations[path]=('blocked',blocked_mark(p,path))
    p.recheck()
    return p, observations


def _parse_reference_time(reference_time):
    if reference_time is None:
        return datetime.now(timezone.utc)
    if not isinstance(reference_time, str) or len(reference_time) > 64:
        raise EvidenceError('invalid_arguments')
    raw = reference_time.strip()
    if raw.endswith('Z'):
        raw = raw[:-1] + '+00:00'
    parsed = datetime.fromisoformat(raw)
    if parsed.tzinfo is None:
        raise EvidenceError('invalid_arguments')
    return parsed.astimezone(timezone.utc)


_SOURCE_INSTANT = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)


def _source_time(value):
    if not isinstance(value, str) or not _SOURCE_INSTANT.fullmatch(value) or value.endswith("-00:00"):
        raise EvidenceError("invalid_source_time")
    # Python 3.10 accepts only 3 or 6 fractional digits.
    value = re.sub(r"\.([0-9]+)", lambda m: "." + m[1].ljust(6, "0"), value)
    return _parse_reference_time(value)


def _source_checks(spec, raw, inv, observed, now):
    """Sidecar times are caller observations, never a live check or edit authority."""
    if (not isinstance(spec, dict) or set(spec) != {"schema_version", "sources"}
            or type(spec["schema_version"]) is not int or spec["schema_version"] != 1
            or not isinstance(spec["sources"], list) or not spec["sources"]):
        raise EvidenceError("invalid_source_checks")
    allowed = {s["path"] for claim in inv["claims"] for s in claim["sources"]}
    fields = {"path", "source_at", "last_success_at", "last_attempt_at", "status", "sha256"}
    seen = set()
    rows = []
    for item in spec["sources"]:
        if not isinstance(item, dict) or set(item) != fields:
            raise EvidenceError("invalid_source_check")
        path, status = item["path"], item["status"]
        if (not isinstance(path, str) or path not in allowed or path in seen
                or status not in ("ok", "rate_limited", "timeout", "failed")):
            raise EvidenceError("invalid_source_check")
        seen.add(path)
        attempt = _source_time(item["last_attempt_at"])
        success = None if item["last_success_at"] is None else _source_time(item["last_success_at"])
        source = None if item["source_at"] is None else _source_time(item["source_at"])
        sha = item["sha256"]
        if ((status == "ok" and success != attempt)
                or (success is None and (sha is not None or source is not None))
                or (success is not None and success > attempt)
                or (sha is not None and (not isinstance(sha, str) or not HASH.fullmatch(sha)))):
            raise EvidenceError("invalid_source_check")
        entry = observed[path]
        mtime = (datetime.fromtimestamp(entry[2][3] / 1_000_000_000, tz=timezone.utc)
                 if entry[0] == "read" else None)
        matches = None if mtime is None or sha is None else sha == entry[1]["sha256"]
        reasons = []
        if status != "ok":
            reasons.append("last_attempt_failed")
        if mtime is None:
            reasons.append("file_unavailable")
        if sha is None:
            reasons.append("unbound")
        elif matches is False:
            reasons.append("file_changed")
        if source is None:
            reasons.append("source_time_unknown")
        if ((source is not None and source > success) or attempt > now
                or (mtime is not None and mtime > now)):
            reasons.append("clock_skew")
        rows.append({
            "path": path,
            "last_attempt_status": status,
            "last_attempt_at": attempt.isoformat(),
            "last_success_at": success.isoformat() if success else None,
            "source_at": source.isoformat() if source else None,
            "source_age_hours": (round((now - source).total_seconds() / 3600, 3)
                                 if source and source <= now else None),
            "file_mtime_utc": mtime.isoformat() if mtime else None,
            "file_matches_last_success": matches,
            "state": "unknown" if reasons else "matched_observation",
            "reasons": reasons,
        })
    return {
        "schema": "agentic-vault/source-checks/v1",
        "authority": "caller_supplied",
        "observed_at": now.isoformat(),
        "manifest_sha256": digest(raw),
        "unreported": sorted(allowed - seen),
        "sources": sorted(rows, key=lambda row: row["path"]),
    }


def _build_freshness(observed, now_utc):
    """Per-layer freshness metadata derived only from already-read regular files."""
    layers = []
    ages = []
    unavailable_count = 0
    for path in sorted(observed):
        entry = observed[path]
        if entry[0] == 'read':
            mtime_ns = entry[2][3]
            mtime_dt = datetime.fromtimestamp(mtime_ns / 1_000_000_000, tz=timezone.utc)
            age_hours = round(max(0.0, (now_utc - mtime_dt).total_seconds() / 3600.0), 3)
            ages.append(age_hours)
            layers.append({'path': path, 'state': 'read', 'mtime_utc': mtime_dt.isoformat(),
                           'age_hours': age_hours})
        else:
            unavailable_count += 1
            layers.append({'path': path, 'state': entry[0], 'mtime_utc': None, 'age_hours': None})
    return {
        'schema': FRESHNESS_SCHEMA,
        'observed_at': now_utc.isoformat(),
        'max_age_hours': max(ages) if ages else None,
        'unavailable_layer_count': unavailable_count,
        'layers': layers,
    }


def _build_change_digest(observed, claims_results, inv, now_utc, since_days):
    """Sliding-window change digest over readable observed layers (AstroQ /new?days=N)."""
    window_start = now_utc - timedelta(days=since_days)
    recent_paths = []
    for path in sorted(observed):
        entry = observed[path]
        if entry[0] == 'read':
            mtime_dt = datetime.fromtimestamp(entry[2][3] / 1_000_000_000, tz=timezone.utc)
            if window_start <= mtime_dt <= now_utc:
                recent_paths.append(path)
    recent_set = set(recent_paths)
    claim_paths = {
        c['claim_id']: {c['note']['path'], *(s['path'] for s in c['sources'])}
        for c in inv['claims']
    }
    recently_affected = sorted({
        c['claim_id']
        for c in claims_results
        if c['status'] == 'review_required' or bool(claim_paths[c['claim_id']] & recent_set)
    })
    # Split the listed claims by what the direct check compared, not by a guess about mtime.
    # changed: an own file was read and its path/sha256/size differs from the inventory binding.
    # mtime only: plan status current, so every own file equals its binding and no ancestor
    # requires review; the claim is listed only because an own mtime is inside the window.
    # Neither: review is required without an own changed file (missing, blocked or inherited).
    by_id = {c['claim_id']: c for c in claims_results}
    changed, mtime_only = [], []
    for ident in recently_affected:
        direct = by_id[ident]['direct']
        if 'changed' in (direct['note_status'], *(s['status'] for s in direct['sources'])):
            changed.append(ident)
        elif by_id[ident]['status'] == 'current':
            mtime_only.append(ident)
    return {
        'schema': CHANGE_DIGEST_SCHEMA,
        'window_days': since_days,
        'window_start_utc': window_start.isoformat(),
        'window_end_utc': now_utc.isoformat(),
        'recently_modified_paths': recent_paths,
        'total_recently_modified': len(recent_paths),
        'recently_affected_claims': recently_affected,
        'changed_since_capture': changed,
        'total_changed_since_capture': len(changed),
        'mtime_only_since_capture': mtime_only,
        'total_mtime_only_since_capture': len(mtime_only),
    }


def _select_checks(spec, parents, order, results, affected):
    """Replay changed roots against today's graph before recommending any subset."""
    import vault_coverage as coverage
    try:
        coverage._fields(spec, {'version', 'coverage', 'mapping', 'history'}, 'invalid_recheck')
        links, history = spec['mapping'], spec['history']
        if (type(spec['version']) is not int or spec['version'] != 1
                or not isinstance(links, dict) or not isinstance(history, list)
                or len(history) > 64 or coverage.contains_sensitive(spec)):
            raise EvidenceError('invalid_recheck')
        manifest = coverage._manifest(spec['coverage'])
        if coverage._graph(manifest):
            raise EvidenceError('invalid_coverage')
        checks = set(manifest['required_checks'])
        criteria = {item['id']: set(item['checks']) for item in manifest['acceptance']}
        links = {k: coverage._ids(v, prefix='AC-') for k, v in links.items()}
        linked = {ac for ids in links.values() for ac in ids}
        reasons = set()
        if set(links) != set(order) or linked != set(criteria) or not all(links.values()):
            reasons.add('incomplete_mapping')
        if any(c['direct']['note_status'] not in ('current', 'changed')
               or any(s['status'] not in ('current', 'changed') for s in c['direct']['sources'])
               for c in results):
            reasons.add('unavailable_source')

        def selected(claims):
            return {check for claim in claims for ac in links.get(claim, ())
                    for check in criteria.get(ac, ())}

        replay = []
        for index, item in enumerate(history):
            coverage._fields(item, {'changed_claims', 'failed_checks'}, 'invalid_history')
            failed = set(coverage._ids(item['failed_checks'], nonempty=True))
            roots = item['changed_claims']
            if roots is not None and (not isinstance(roots, list) or not roots
                                      or not all(isinstance(c, str) and c for c in roots)
                                      or len(roots) != len(set(roots))):
                raise EvidenceError('invalid_history')
            if (roots is None or not set(roots) <= parents.keys() or not failed <= checks
                    or 'incomplete_mapping' in reasons):
                replay.append({'index': index, 'status': 'unreplayed'})
                reasons.add('unreplayed_history')
                continue
            impacted = set(roots)
            for child in order:
                if impacted.intersection(parents[child]):
                    impacted.add(child)
            missed = sorted(failed - selected(impacted))
            replay.append({'index': index, 'status': 'missed' if missed else 'covered',
                           'missed_checks': missed})
            if missed:
                reasons.add('missed_failure')
        chosen = checks if reasons else selected(affected)
        return {'schema_version': 1, 'mode': 'full' if reasons else 'selected',
                'spec_sha256': digest(encode(spec)), 'executed': False,
                'reasons': sorted(reasons), 'checks': sorted(chosen),
                'by_claim': [{'claim_id': claim, 'checks': sorted(selected([claim]))}
                             for claim in affected] if not reasons else [],
                'replay': replay, 'replayed': sum(r['status'] != 'unreplayed' for r in replay)}
    except coverage.CoverageError as exc:
        raise EvidenceError('invalid_recheck') from exc


def plan_review(
    vault: Path, inventory: dict, graph: dict, *,
    include_freshness: bool = False, since_days: int | None = None, recheck=None,
    reference_time: str | None = None, source_checks: dict | None = None,
) -> dict:
    try:
        if type(include_freshness) is not bool:
            raise EvidenceError('invalid_arguments')
        if since_days is not None and (type(since_days) is not int or not 1 <= since_days <= MAX_SINCE_DAYS):
            raise EvidenceError('invalid_arguments')
        if source_checks is not None:
            source_bytes, source_spec = snapshot(source_checks)
        timed = include_freshness or since_days is not None or source_checks is not None
        now_utc = _parse_reference_time(reference_time) if timed else None
        inv_bytes, inv=snapshot(inventory); graph_bytes, dag=snapshot(graph)
        inventory_schema(inv)
        ids={c['claim_id'] for c in inv['claims']}
        parents, order=topology(dag,ids)
        first, observed=observe(vault,inv)
        direct=check_inventory(vault,inv)
        if direct['status']=='unavailable': raise EvidenceError('inventory_unavailable')
        by_id={c['claim_id']:c for c in direct['claims']}
        paths={}; results=[]; affected=[]
        # At most 128 roots * 128 nodes * 8 parent candidates; never enumerate paths.
        for ident in order:
            upstream={}
            for parent in parents[ident]:
                candidates=dict(paths[parent])
                if by_id[parent]['status']=='review_required': candidates[parent]=[parent]
                for root,path in candidates.items():
                    candidate=path+[ident]
                    if root not in upstream or (len(candidate),candidate)<(len(upstream[root]),upstream[root]):
                        upstream[root]=candidate
            paths[ident]=upstream
            status='review_required' if upstream or by_id[ident]['status']=='review_required' else 'current'
            if status=='review_required': affected.append(ident)
            results.append({'claim_id':ident,'status':status,'direct':by_id[ident],
                            'inherited_status':'review_required' if upstream else 'current',
                            'upstream':[{'root_id':r,'path':upstream[r]} for r in sorted(upstream)]})
        result={'type':'knowledge_review_plan','authority':'data_only','schema_version':1,
                'status':'review_required' if affected else 'current',
                'config_sha256':inv['config_sha256'],'inventory_sha256':inv['inventory_sha256'],
                'graph_sha256':digest(graph_bytes),'claims':results,'review_order':affected,
                'affected_notes':sorted({by_id[i]['note'] for i in affected}),
                'actions':[{'claim_id':i,'note':by_id[i]['note'],'action':'review_then_recapture'} for i in affected]}
        if recheck is not None:
            # Claim mappings may be wider than the 32-field metadata limit.
            # Validate them as bounded entries, preserving their canonical JSON.
            if not isinstance(recheck, dict) or len(recheck) != 4:
                raise EvidenceError('invalid_recheck')
            links = recheck.get('mapping')
            if not isinstance(links, dict) or len(links) > 128 or not all(isinstance(k, str) for k in links):
                raise EvidenceError('invalid_recheck')
            _bounded_input([dict(recheck, mapping=[[k, v] for k, v in links.items()])])
            spec_bytes = encode(recheck)
            if len(spec_bytes) + 2 > MAX_JSON_BYTES:
                raise EvidenceError('input_too_large')
            spec = decode(spec_bytes)
            result['recheck'] = _select_checks(spec, parents, order, results, affected)
            if result['recheck']['mode'] == 'full':
                result['status'] = 'review_required'
        if source_checks is not None:
            result['source_checks'] = _source_checks(source_spec, source_bytes, inv, observed, now_utc)
        if include_freshness:
            result['freshness'] = _build_freshness(observed, now_utc)
        if since_days is not None:
            result['change_digest'] = _build_change_digest(observed, results, inv, now_utc, since_days)
            # The split repeats identifiers the plan already holds. When it does not fit, leave
            # all four keys out, so a plan that fits without them (the v0.69.0 result) is kept.
            if len(encode(result))+2>MAX_JSON_BYTES:
                for key in SPLIT_KEYS: del result['change_digest'][key]
        if len(encode(result))+2>MAX_JSON_BYTES: raise EvidenceError('output_too_large')
        second, observed2=observe(vault,inv)
        if observed!=observed2 or first.config_info!=second.config_info or first.config_mark!=second.config_mark:
            raise EvidenceError('observations_changed')
        first.fresh(); second.fresh()
        if source_checks is not None and encode(source_checks) != source_bytes:
            raise EvidenceError('caller_input_changed')
        if recheck is not None and encode(recheck) != spec_bytes:
            raise EvidenceError('caller_input_changed')
        if encode(inventory)!=inv_bytes or encode(graph)!=graph_bytes:
            raise EvidenceError('caller_input_changed')
        return result
    except ERRORS:
        return unavailable()


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise EvidenceError('invalid_arguments')


def main(argv=None):
    try:
        parser=Parser(description=__doc__,allow_abbrev=False)
        parser.add_argument('--vault',required=True,type=Path)
        parser.add_argument('--inventory',required=True)
        parser.add_argument('--graph',required=True)
        parser.add_argument('--recheck', help='JSON with coverage, claim mapping and failure history')
        parser.add_argument('--source-checks',
                            help='vault-relative JSON of source timestamps and last fetch outcomes')
        parser.add_argument('--freshness',action='store_true',
                            help='emit opt-in per-layer mtime/age_hours freshness table')
        parser.add_argument('--since-days',type=int,default=None,
                            help='emit opt-in sliding-window change digest over the past N days (1-3650)')
        tokens=list(sys.argv[1:] if argv is None else argv)
        for flag in ('--vault','--inventory','--graph'):
            if '--help' not in tokens and '-h' not in tokens and sum(t==flag or t.startswith(flag+'=') for t in tokens)!=1:
                raise EvidenceError('invalid_arguments')
        for opt_flag in ('--freshness', '--since-days', '--recheck', '--source-checks'):
            if sum(t==opt_flag or t.startswith(opt_flag+'=') for t in tokens) > 1:
                raise EvidenceError('invalid_arguments')
        args=parser.parse_args(tokens)
        if args.since_days is not None and not 1 <= args.since_days <= MAX_SINCE_DAYS:
            raise EvidenceError('invalid_arguments')
        p=policy(args.vault)
        captures=[]; identities=set(); names=set(); objects=[]
        inputs = [args.inventory, args.graph]
        if args.recheck is not None:
            inputs.append(args.recheck)
        if args.source_checks is not None:
            inputs.append(args.source_checks)
        for name in inputs:
            path=p.path(name,'.json'); canonical=path.relative_to(p.root).as_posix().casefold()
            info,mark,data=stable_read(lambda:p.path(name,'.json'),MAX_JSON_BYTES,contents=True)
            if canonical in names or mark[:2] in identities: raise EvidenceError('input_alias')
            names.add(canonical); identities.add(mark[:2]); captures.append((name,info,mark)); objects.append(decode(data))
        if args.recheck is not None and not isinstance(objects[2], dict):
            raise EvidenceError('invalid_recheck')
        if args.source_checks is not None and not isinstance(objects[-1], dict):
            raise EvidenceError('invalid_source_checks')
        result=plan_review(
            args.vault, *objects[:2], recheck=objects[2] if args.recheck is not None else None,
            include_freshness=bool(args.freshness),
            since_days=args.since_days,
            source_checks=objects[-1] if args.source_checks is not None else None,
        )
        for name,info,mark in captures:
            latest,newmark,_=stable_read(lambda:p.path(name,'.json'),MAX_JSON_BYTES)
            if latest!=info or newmark!=mark: raise EvidenceError('input_changed')
        p.fresh()
    except ERRORS:
        result=unavailable('invalid_or_changed_input')
    print(encode(result).decode('ascii'))
    return 2 if result['status']=='unavailable' else 1 if result['status']=='review_required' else 0

if __name__=='__main__': sys.exit(main())
