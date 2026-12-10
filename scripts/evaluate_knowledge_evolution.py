"""Replay independently authored structured facts and synthetic vault changes offline."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'skills' / 'agentic-vault' / 'scripts'))
from vault_paths import relative_parts
DEFAULT = ROOT / 'tests' / 'fixtures' / 'knowledge_evolution' / 'history.json'
MEME_DAG_DEFAULT = ROOT / 'tests' / 'fixtures' / 'knowledge_evolution' / 'meme_dag.json'
LABELS = ('supported', 'stale', 'invented', 'unverified')
MEME_LABELS = ('supported', 'stale', 'invented', 'unverified', 'absence_abstained')
MEME_TRANSITIONS = ('direct', 'contingency', 'absence')
_NOTE_PATH_RE = re.compile(r'^20-knowledge/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\.md$')
_CLAIM_ID_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')


def classify_claim(key, value, current, history):
    if key not in current:
        return 'unverified'
    if current[key] == value:
        return 'supported'
    if any(key in facts and facts[key] == value for facts in history):
        return 'stale'
    return 'invented'


def classify_meme_claim(key, value, current, history):
    """Classify a claim under MEME-inspired Contingency/Absence semantics.

    Unlike schema v1 classify_claim, an explicit None value represents
    abstention (declining to assert a current value): when the key has no
    current value (absence/deletion without fallback), None is
    'absence_abstained', whereas asserting a prior historical value is 'stale'
    and asserting an unseen value is 'invented'. When the key is active in
    current, None is 'unverified'.
    """
    if key not in current:
        if value is None:
            return 'absence_abstained'
        if any(key in facts and facts[key] == value for facts in history):
            return 'stale'
        return 'invented'
    if value is None:
        return 'unverified'
    if current[key] == value:
        return 'supported'
    if any(key in facts and facts[key] == value for facts in history):
        return 'stale'
    return 'invented'


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate json key')
        result[key] = value
    return result


def _reject_constant(token):
    raise ValueError(f'non-finite json constant: {token}')


def _read_fixture_object(path):
    lst = os.lstat(path)
    if not stat.S_ISREG(lst.st_mode):
        raise ValueError('fixture must be regular file')
    with path.open('rb') as handle:
        fst = os.fstat(handle.fileno())
        if not stat.S_ISREG(fst.st_mode) or (fst.st_dev, fst.st_ino) != (lst.st_dev, lst.st_ino):
            raise ValueError('fixture changed during read')
        data = handle.read(65537)
    if len(data) > 65536:
        raise ValueError('fixture too large')
    obj = json.loads(
        data.decode('utf-8-sig'),
        object_pairs_hook=_unique_object,
        parse_constant=_reject_constant,
    )
    if not isinstance(obj, dict):
        raise ValueError('invalid fixture')
    return obj


def _validate_fixture_obj(obj):
    if type(obj.get('schema_version')) is not int or obj.get('schema_version') != 1:
        raise ValueError('invalid fixture')
    checkpoints = obj.get('checkpoints')
    if not isinstance(checkpoints, list) or not 1 <= len(checkpoints) <= 20:
        raise ValueError('invalid checkpoints')
    for c in checkpoints:
        if not isinstance(c, dict) or set(c) != {'name', 'source', 'owner', 'facts', 'claims', 'expected_status', 'expected_source', 'expected_owner'}:
            raise ValueError('invalid checkpoint')
        if not isinstance(c['name'], str) or not c['name'].isalnum() or len(c['name']) > 40:
            raise ValueError('invalid checkpoint name')
        if c['source'] is not None and (not isinstance(c['source'], str) or len(c['source']) > 4096):
            raise ValueError('invalid source')
        if not isinstance(c['owner'], str) or len(c['owner']) > 4096:
            raise ValueError('invalid owner')
        if not isinstance(c['facts'], dict) or len(c['facts']) > 30 or not all(isinstance(k, str) and isinstance(v, str) and len(k) <= 100 and len(v) <= 100 for k, v in c['facts'].items()):
            raise ValueError('invalid facts')
        if not isinstance(c['claims'], list) or len(c['claims']) > 30:
            raise ValueError('invalid claims')
        for claim in c['claims']:
            if not isinstance(claim, dict) or set(claim) != {'key', 'value', 'expected'} or not all(isinstance(claim[k], str) and len(claim[k]) <= 100 for k in claim) or claim['expected'] not in LABELS:
                raise ValueError('invalid claim')
        if c['expected_status'] not in ('current', 'review_required', 'unavailable') or c['expected_source'] not in ('current', 'changed', 'missing', 'blocked') or c['expected_owner'] not in ('current', 'changed', 'missing', 'blocked'):
            raise ValueError('invalid expectations')
    if checkpoints[0]['source'] is None:
        raise ValueError('baseline source missing')
    return checkpoints


def load_fixture(path):
    return _validate_fixture_obj(_read_fixture_object(path))


def evaluate(checkpoints):
    from vault_impact import capture_inventory, check_inventory
    from vault_okf import ExportError, export_bundle
    history, results = [], []
    pooled = {label: 0 for label in LABELS}
    matches = True
    with tempfile.TemporaryDirectory() as temp:
        base = Path(temp).resolve()
        vault = base / 'vault'
        (vault / '00-meta').mkdir(parents=True)
        (vault / '20-knowledge').mkdir()
        (vault / '00-meta/vault-config.json').write_text('{"required_keys":["title"],"enums":{}}', encoding='utf-8')
        owner, source = vault / '20-knowledge/owner.md', vault / '20-knowledge/source.md'
        owner.write_text(checkpoints[0]['owner'], encoding='utf-8')
        source.write_text(checkpoints[0]['source'], encoding='utf-8')
        decl = {'schema_version': 1, 'claims': [{'claim_id': 'color', 'note': '20-knowledge/owner.md', 'sources': ['20-knowledge/source.md']}]}
        inventory = capture_inventory(vault, decl)
        for i, c in enumerate(checkpoints):
            owner.write_text(c['owner'], encoding='utf-8')
            if c['source'] is None:
                source.unlink(missing_ok=True)
            else:
                source.write_text(c['source'], encoding='utf-8')
            impact = check_inventory(vault, inventory)
            item = impact.get('claims', [{}])[0]
            actual = {'status': impact.get('status'), 'source': item.get('sources', [{}])[0].get('status'), 'owner': item.get('note_status'), 'affected_notes': impact.get('affected_notes')}
            expected = {'status': c['expected_status'], 'source': c['expected_source'], 'owner': c['expected_owner'], 'affected_notes': [] if c['expected_status'] == 'current' else ['20-knowledge/owner.md']}
            ok = actual == expected
            counts = {label: 0 for label in LABELS}
            assessments = []
            for claim in c['claims']:
                label = classify_claim(claim['key'], claim['value'], c['facts'], history)
                counts[label] += 1
                pooled[label] += 1
                assessments.append({'key': claim['key'], 'value': claim['value'], 'actual': label, 'expected': claim['expected']})
                ok = ok and label == claim['expected']
            notes = ['20-knowledge/owner.md'] + (['20-knowledge/source.md'] if source.exists() else [])
            dest = base / ('bundle' + str(i))
            try:
                manifest = export_bundle(vault, notes, dest)
            except ExportError as exc:
                raise ValueError('export unavailable') from exc
            hashes_ok = all(hashlib.sha256((dest / x['path']).read_bytes()).hexdigest() == x['sha256'] for x in manifest['outputs'])
            hashes_ok = hashes_ok and all(hashlib.sha256((vault / x['path']).read_bytes()).hexdigest() == x['sha256'] for x in manifest['sources'])
            exported = (dest / manifest['path_mapping']['20-knowledge/owner.md']).read_text(encoding='utf-8')
            link_ok = ('[Source](source.md)' in exported) if source.exists() else ('[Source](source.md)' not in exported)
            ok = ok and hashes_ok and link_ok
            matches = matches and ok
            results.append({'name': c['name'], 'impact': actual, 'expected_impact': expected, 'export_hashes_match': hashes_ok, 'export_link_invariant': link_ok, 'claims': assessments, 'counts': counts, 'denominator': len(c['claims']), 'supported_rate': counts['supported'] / len(c['claims']) if c['claims'] else None, 'matches': ok})
            history.append(c['facts'])
    denominator = sum(pooled.values())
    return {'matches': matches, 'checkpoints': results, 'pooled': {'counts': pooled, 'denominator': denominator, 'supported_rate': pooled['supported'] / denominator if denominator else None}, 'limitations': 'Explicit authored facts only; no natural-language truth extraction. Completeness and topic coverage are limited to the fixture claims and sources.'}


def _valid_note_path(path):
    if not isinstance(path, str) or _NOTE_PATH_RE.fullmatch(path) is None or '..' in path:
        return False
    try:
        parts = relative_parts(path, 'dag note')
    except ValueError:
        return False
    return len(parts) == 2 and parts[0] == '20-knowledge'


def _valid_claim_id(ident):
    return isinstance(ident, str) and _CLAIM_ID_RE.fullmatch(ident) is not None


def _validate_dag_fixture_obj(obj):
    if (type(obj.get('schema_version')) is not int or obj.get('schema_version') != 2
            or set(obj) != {'schema_version', 'claims', 'dependencies', 'checkpoints'}):
        raise ValueError('invalid dag fixture')
    claims = obj['claims']
    deps = obj['dependencies']
    checkpoints = obj['checkpoints']
    if not isinstance(claims, list) or not 1 <= len(claims) <= 16:
        raise ValueError('invalid dag claims')
    claim_ids = []
    declared_notes = set()
    for item in claims:
        if not isinstance(item, dict) or set(item) != {'claim_id', 'note', 'sources'}:
            raise ValueError('invalid dag claim')
        cid = item['claim_id']
        if not _valid_claim_id(cid) or cid in claim_ids or not _valid_note_path(item['note']):
            raise ValueError('invalid dag claim')
        sources = item['sources']
        if (not isinstance(sources, list) or not 1 <= len(sources) <= 8
                or any(not _valid_note_path(s) for s in sources)
                or len({s.casefold() for s in sources}) != len(sources)):
            raise ValueError('invalid dag claim sources')
        claim_ids.append(cid)
        declared_notes.add(item['note'])
        declared_notes.update(sources)
    if len({n.casefold() for n in declared_notes}) != len(declared_notes):
        raise ValueError('case-colliding dag note paths')
    id_set = set(claim_ids)
    if not isinstance(deps, list) or len(deps) != len(claim_ids):
        raise ValueError('invalid dag dependencies')
    seen_dep_ids = set()
    for dep in deps:
        if not isinstance(dep, dict) or set(dep) != {'claim_id', 'depends_on'}:
            raise ValueError('invalid dag dependency')
        cid = dep['claim_id']
        parents = dep['depends_on']
        if (cid not in id_set or cid in seen_dep_ids
                or not isinstance(parents, list) or len(parents) > 8
                or any(p not in id_set or p == cid for p in parents)
                or len(set(parents)) != len(parents)):
            raise ValueError('invalid dag dependency')
        seen_dep_ids.add(cid)
    if not isinstance(checkpoints, list) or not 1 <= len(checkpoints) <= 20:
        raise ValueError('invalid dag checkpoints')
    for idx, c in enumerate(checkpoints):
        if (not isinstance(c, dict)
                or set(c) != {'name', 'notes', 'facts', 'probes', 'expected_plan'}):
            raise ValueError('invalid dag checkpoint')
        if not isinstance(c['name'], str) or not c['name'].isalnum() or len(c['name']) > 40:
            raise ValueError('invalid dag checkpoint name')
        notes = c['notes']
        if not isinstance(notes, dict) or not 1 <= len(notes) <= 16:
            raise ValueError('invalid dag checkpoint notes')
        if idx == 0 and (set(notes) != declared_notes or any(v is None for v in notes.values())):
            raise ValueError('baseline dag notes incomplete')
        for npath, content in notes.items():
            if npath not in declared_notes:
                raise ValueError('undeclared dag note')
            if content is not None and (not isinstance(content, str) or len(content) > 4096):
                raise ValueError('invalid dag note content')
        facts = c['facts']
        if (not isinstance(facts, dict) or len(facts) > 30
                or not all(isinstance(k, str) and isinstance(v, str)
                           and len(k) <= 100 and len(v) <= 100 for k, v in facts.items())):
            raise ValueError('invalid dag facts')
        probes = c['probes']
        if not isinstance(probes, list) or len(probes) > 30:
            raise ValueError('invalid dag probes')
        for probe in probes:
            if not isinstance(probe, dict):
                raise ValueError('invalid dag probe')
            req = {'key', 'value', 'transition', 'expected'}
            opt = {'pre_change_recalled', 'expected_trivial_pass'}
            if not req <= set(probe) or set(probe) - req - opt:
                raise ValueError('invalid dag probe')
            if not isinstance(probe['key'], str) or not probe['key'] or len(probe['key']) > 100:
                raise ValueError('invalid dag probe key')
            if probe['value'] is not None and (not isinstance(probe['value'], str) or len(probe['value']) > 100):
                raise ValueError('invalid dag probe value')
            if probe['transition'] not in MEME_TRANSITIONS or probe['expected'] not in MEME_LABELS:
                raise ValueError('invalid dag probe classification')
            if probe['transition'] == 'absence':
                if 'pre_change_recalled' not in probe or type(probe['pre_change_recalled']) is not bool:
                    raise ValueError('absence probe requires boolean pre_change_recalled')
            elif 'pre_change_recalled' in probe and type(probe['pre_change_recalled']) is not bool:
                raise ValueError('invalid pre_change_recalled')
            if 'expected_trivial_pass' in probe and type(probe['expected_trivial_pass']) is not bool:
                raise ValueError('invalid expected_trivial_pass')
        exp = c['expected_plan']
        if (not isinstance(exp, dict)
                or set(exp) != {'status', 'review_order', 'affected_notes', 'claims'}):
            raise ValueError('invalid expected_plan')
        if (exp['status'] not in ('current', 'review_required')
                or not isinstance(exp['review_order'], list)
                or any(cid not in id_set for cid in exp['review_order'])
                or len(set(exp['review_order'])) != len(exp['review_order'])
                or not isinstance(exp['affected_notes'], list)
                or any(n not in declared_notes for n in exp['affected_notes'])
                or len(set(exp['affected_notes'])) != len(exp['affected_notes'])):
            raise ValueError('invalid expected_plan fields')
        if not isinstance(exp['claims'], dict) or set(exp['claims']) != id_set:
            raise ValueError('invalid expected_plan claims')
        for cid, cexp in exp['claims'].items():
            if (not isinstance(cexp, dict)
                    or set(cexp) != {'direct_status', 'inherited_status', 'upstream_roots'}
                    or cexp['direct_status'] not in ('current', 'review_required')
                    or cexp['inherited_status'] not in ('current', 'review_required')
                    or not isinstance(cexp['upstream_roots'], list)
                    or any(r not in id_set for r in cexp['upstream_roots'])
                    or len(set(cexp['upstream_roots'])) != len(cexp['upstream_roots'])):
                raise ValueError('invalid expected_plan claim entry')
    return obj


def load_dag_fixture(path):
    """Validate and load a bounded schema v2 MEME DAG knowledge-evolution fixture."""
    return _validate_dag_fixture_obj(_read_fixture_object(path))


def evaluate_dag(spec):
    """Replay a schema v2 multi-claim DAG fixture through vault_impact and vault_review_plan."""
    from vault_impact import capture_inventory
    from vault_review_plan import plan_review
    history, results = [], []
    pooled = {label: 0 for label in MEME_LABELS}
    by_transition = {t: {label: 0 for label in MEME_LABELS} for t in MEME_TRANSITIONS}
    absence_total = 0
    absence_abstained = 0
    trivial_pass_filtered = 0
    non_trivial_absence_passed = 0
    non_trivial_absence_denominator = 0
    matches = True
    with tempfile.TemporaryDirectory() as temp:
        base = Path(temp).resolve()
        vault = base / 'vault'
        (vault / '00-meta').mkdir(parents=True)
        (vault / '20-knowledge').mkdir()
        (vault / '00-meta/vault-config.json').write_text('{"required_keys":["title"],"enums":{}}', encoding='utf-8')
        for npath, content in spec['checkpoints'][0]['notes'].items():
            (vault / npath).write_text(content, encoding='utf-8')
        decl = {'schema_version': 1, 'claims': spec['claims']}
        graph = {'schema_version': 1, 'dependencies': spec['dependencies']}
        inventory = capture_inventory(vault, decl)
        if inventory.get('status') == 'unavailable':
            raise ValueError('inventory unavailable')
        for c in spec['checkpoints']:
            for npath, content in c['notes'].items():
                target = vault / npath
                if content is None:
                    target.unlink(missing_ok=True)
                else:
                    target.write_text(content, encoding='utf-8')
            plan = plan_review(vault, inventory, graph)
            if plan.get('status') == 'unavailable':
                raise ValueError('review plan unavailable')
            actual_claims = {
                entry['claim_id']: {
                    'direct_status': entry['direct']['status'],
                    'inherited_status': entry['inherited_status'],
                    'upstream_roots': sorted(u['root_id'] for u in entry['upstream']),
                }
                for entry in plan['claims']
            }
            actual_plan = {
                'status': plan['status'],
                'review_order': plan['review_order'],
                'affected_notes': plan['affected_notes'],
                'claims': actual_claims,
            }
            expected_plan = {
                'status': c['expected_plan']['status'],
                'review_order': c['expected_plan']['review_order'],
                'affected_notes': c['expected_plan']['affected_notes'],
                'claims': {
                    cid: {
                        'direct_status': entry['direct_status'],
                        'inherited_status': entry['inherited_status'],
                        'upstream_roots': sorted(entry['upstream_roots']),
                    }
                    for cid, entry in c['expected_plan']['claims'].items()
                },
            }
            ok = actual_plan == expected_plan
            counts = {label: 0 for label in MEME_LABELS}
            assessments = []
            cp_trivial = 0
            for probe in c['probes']:
                actual = classify_meme_claim(probe['key'], probe['value'], c['facts'], history)
                transition = probe['transition']
                pre_recalled = probe.get('pre_change_recalled')
                is_trivial = (
                    transition == 'absence'
                    and actual == 'absence_abstained'
                    and pre_recalled is False
                )
                counts[actual] += 1
                pooled[actual] += 1
                by_transition[transition][actual] += 1
                if transition == 'absence':
                    absence_total += 1
                    if actual == 'absence_abstained':
                        absence_abstained += 1
                    if is_trivial:
                        trivial_pass_filtered += 1
                        cp_trivial += 1
                    else:
                        if pre_recalled is True:
                            non_trivial_absence_denominator += 1
                            if actual == 'absence_abstained':
                                non_trivial_absence_passed += 1
                expected_trivial = probe.get('expected_trivial_pass', False)
                probe_ok = (actual == probe['expected']) and (is_trivial == expected_trivial)
                ok = ok and probe_ok
                assessments.append({
                    'key': probe['key'],
                    'value': probe['value'],
                    'transition': transition,
                    'pre_change_recalled': pre_recalled,
                    'actual': actual,
                    'expected': probe['expected'],
                    'trivial_pass': is_trivial,
                    'expected_trivial_pass': expected_trivial,
                })
            matches = matches and ok
            results.append({
                'name': c['name'],
                'plan': actual_plan,
                'expected_plan': expected_plan,
                'probes': assessments,
                'counts': counts,
                'denominator': len(c['probes']),
                'trivial_pass_filtered': cp_trivial,
                'matches': ok,
            })
            history.append(c['facts'])
    denominator = sum(pooled.values())
    return {
        'schema_version': 2,
        'matches': matches,
        'checkpoints': results,
        'pooled': {
            'counts': pooled,
            'denominator': denominator,
            'by_transition': by_transition,
            'absence_total': absence_total,
            'absence_abstained': absence_abstained,
            'trivial_pass_filtered': trivial_pass_filtered,
            'non_trivial_absence_passed': non_trivial_absence_passed,
            'non_trivial_absence_denominator': non_trivial_absence_denominator,
            'non_trivial_absence_pass_rate': (
                non_trivial_absence_passed / non_trivial_absence_denominator
                if non_trivial_absence_denominator else None
            ),
        },
        'limitations': (
            'Explicit authored synthetic DAG facts only; exercises vault_review_plan '
            'dependency propagation, contingency vs absence transitions, and pre/post '
            'trivial-pass filtering inspired by MEME (arXiv:2605.12477) without '
            'reproducing that benchmark or inferring facts from natural language.'
        ),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fixture', nargs='?', type=Path, default=None)
    parser.add_argument(
        '--meme-dag',
        action='store_true',
        help='run the synthetic schema v2 multi-claim DAG fixture (contingency, absence, trivial-pass filter)',
    )
    args = parser.parse_args(argv)
    try:
        if args.meme_dag and args.fixture is not None:
            raise ValueError('conflicting fixture selection')
        fixture_path = MEME_DAG_DEFAULT if args.meme_dag else (args.fixture or DEFAULT)
        obj = _read_fixture_object(fixture_path)
        if type(obj.get('schema_version')) is int and obj['schema_version'] == 2:
            result = evaluate_dag(_validate_dag_fixture_obj(obj))
        else:
            result = evaluate(_validate_fixture_obj(obj))
    except (OSError, ValueError, TypeError, KeyError, IndexError, ImportError, RecursionError, json.JSONDecodeError):
        print(json.dumps({'error': 'invalid or unavailable fixture or evaluator'}))
        return 2
    print(json.dumps(result, ensure_ascii=True, sort_keys=True))
    return 0 if result['matches'] else 1


if __name__ == '__main__':
    sys.exit(main())
