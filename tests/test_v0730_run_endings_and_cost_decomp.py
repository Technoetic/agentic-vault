"""Unit and integration tests for v0.73.0 HarnessTax run endings and cost decomposition."""
from __future__ import annotations

import contextlib
import copy
import importlib
import io
import json
import random
import subprocess
import sys
import unittest

try:
    from tests import test_run_costs as cost_base
    from tests import test_vault_runs as native
    from tests._winfs import deep_path
except ImportError:
    import test_run_costs as cost_base
    import test_vault_runs as native
    from _winfs import deep_path

runs = importlib.import_module('vault_runs')
costs = importlib.import_module('vault_run_costs')


class RunEndingsTests(unittest.TestCase):
    def setUp(self):
        self.base = native.VaultRunsTests(methodName='runTest')
        self.addCleanup(self.base.doCleanups)
        self.base.setUp()
        self.vault = self.base.vault

    def test_omitted_ending_keeps_v1_receipt_and_endings_summary_unclassified(self):
        prepared = self.base.prepare()
        completed = self.base.complete(prepared)
        self.assertTrue(all('ending' not in o for o in runs.inspect(self.vault, prepared['id'])['completion']['outcomes']))
        summary = runs.endings(self.vault, prepared['id'])
        self.assertTrue(summary['ok'])
        self.assertEqual(summary['outcome_count'], 10)
        self.assertEqual(summary['classified_count'], 0)
        self.assertEqual(summary['unclassified_count'], 10)
        self.assertEqual(summary['limit_outside_model_count'], 0)
        self.assertEqual(summary['rule_violation_leakage_count'], 0)
        self.assertEqual(summary['completed_receipt_sha256'], completed['receipt_sha256'])
        self.assertEqual(summary['classification_authority'], 'caller_declared_not_authenticated')

    def test_valid_endings_classify_limits_outside_model_and_are_read_only(self):
        prepared = self.base.prepare()
        report = self.base.report(prepared, soft=True, hard=True)
        for idx, outcome in enumerate(report['outcomes']):
            if idx == 0:
                outcome['ending'] = 'completed_passed'
            elif idx == 1:
                outcome['assertions'][1]['passed'] = False
                outcome['ending'] = 'completed_rejected'
            elif idx == 2:
                outcome['status'] = 'error'
                outcome['ending'] = 'request_size_cap'
            elif idx == 3:
                outcome['status'] = 'error'
                outcome['ending'] = 'hung_tool_call'
            elif idx == 4:
                outcome['status'] = 'error'
                outcome['ending'] = 'wait_limit'
            elif idx == 5:
                outcome['status'] = 'error'
                outcome['ending'] = 'repeated_compaction_guard'
            elif idx == 6:
                outcome['ending'] = 'safety_refusal'
            elif idx == 7:
                outcome['status'] = 'error'
                outcome['ending'] = 'error'
            # Leave idx 8, 9 unclassified to verify mixed reports work
        self.base.write_json('input/endings-report.json', report)
        runs.record(self.vault, prepared['id'], 'input/endings-report.json')

        runtime = self.vault / runs.RUNTIME_DIR
        before_files = {p.name: deep_path(p).read_bytes() for p in runtime.glob('*.json')}
        summary = runs.endings(self.vault, prepared['id'])
        after_files = {p.name: deep_path(p).read_bytes() for p in runtime.glob('*.json')}
        self.assertEqual(before_files, after_files)

        self.assertEqual(summary['classified_count'], 8)
        self.assertEqual(summary['unclassified_count'], 2)
        self.assertEqual(summary['limit_outside_model_count'], 4)
        self.assertEqual(summary['safety_refusal_count'], 1)
        self.assertEqual(summary['ending_counts']['completed_passed'], 1)
        self.assertEqual(summary['ending_counts']['completed_rejected'], 1)
        self.assertEqual(summary['ending_counts']['request_size_cap'], 1)
        self.assertEqual(summary['ending_counts']['hung_tool_call'], 1)
        self.assertEqual(summary['ending_counts']['wait_limit'], 1)
        self.assertEqual(summary['ending_counts']['repeated_compaction_guard'], 1)
        self.assertEqual(summary['ending_counts']['error'], 1)

        # CLI verb matches Python API
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            rc = runs.main(['--vault', str(self.vault), 'endings', prepared['id']])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(stream.getvalue()), summary)

    def test_rule_violation_leakage_vetoes_compare_eligibility_even_when_assertions_pass(self):
        baseline = self.base.prepare('notes/baseline.md', candidate_version='v1')
        candidate = self.base.prepare()
        self.base.complete(baseline, soft=False, name='base-report')
        report = self.base.report(candidate, soft=True, hard=True)
        report['outcomes'][0]['ending'] = 'rule_violation_leakage'
        self.base.write_json('input/leak-report.json', report)
        runs.record(self.vault, candidate['id'], 'input/leak-report.json')

        comp = runs.compare(self.vault, baseline['id'], candidate['id'])
        self.assertFalse(comp['eligible'])
        self.assertIn('rule_violation_leakage', comp['reasons'])
        self.assertEqual(comp['candidate_score'], 1.0)

        end_summary = runs.endings(self.vault, candidate['id'])
        self.assertEqual(end_summary['rule_violation_leakage_count'], 1)

    def test_invalid_or_inconsistent_endings_and_incomplete_run_fail_closed(self):
        prepared = self.base.prepare()
        with self.assertRaises(runs.RunError):
            runs.endings(self.vault, prepared['id'])

        bad_cases = [
            lambda o: o.update(ending='unknown_reason'),
            lambda o: o.update(ending=None),
            lambda o: o.update(ending=123),
            # completed_passed requires status=='complete' and all assertions True
            lambda o: (o['assertions'][1].update(passed=False), o.update(ending='completed_passed')),
            lambda o: o.update(status='error', ending='completed_passed'),
            # completed_rejected requires status=='complete' and at least one assertion False
            lambda o: o.update(ending='completed_rejected'),
            lambda o: (o['assertions'][1].update(passed=False), o.update(status='error', ending='completed_rejected')),
            # limits outside model & error require status=='error'
            lambda o: o.update(status='complete', ending='request_size_cap'),
            lambda o: o.update(status='complete', ending='hung_tool_call'),
            lambda o: o.update(status='complete', ending='wait_limit'),
            lambda o: o.update(status='complete', ending='repeated_compaction_guard'),
            lambda o: o.update(status='complete', ending='error'),
        ]
        for idx, mutate in enumerate(bad_cases):
            with self.subTest(idx=idx):
                report = self.base.report(prepared, soft=True, hard=True)
                mutate(report['outcomes'][0])
                self.base.write_json('input/bad-ending.json', report)
                with self.assertRaises(runs.RunError):
                    runs.record(self.vault, prepared['id'], 'input/bad-ending.json')


class CostBreakdownAndDecompositionTests(unittest.TestCase):
    def setUp(self):
        self.helper = cost_base.RunCostsTests(methodName='runTest')
        self.addCleanup(self.helper.doCleanups)
        self.helper.setUp()
        self.base = self.helper.base
        self.vault = self.helper.vault

    def _report_with_breakdown(
        self,
        prepared,
        *,
        prefix: str,
        entries_spec: list[dict],
        cost_basis: str = 'estimated',
        scope: bool = True,
    ) -> dict:
        entries = []
        for idx, spec in enumerate(entries_spec):
            ev_path = f'output/{prefix}-{idx}.txt'
            self.base.write(ev_path, f'Synthetic usage event {prefix}-{idx}\n')
            entry = {
                'id': spec['id'],
                'phase': spec['phase'],
                'status': spec.get('status', 'complete'),
                'observation': 'instrument_log',
                'recorder': 'fixture-recorder',
                'evidence': [ev_path],
                'metrics': {
                    'input_tokens': spec['input_tokens'],
                    'output_tokens': spec['output_tokens'],
                    'calls': spec['calls'],
                    'elapsed_ms': spec.get('elapsed_ms', 100),
                    'cost_microusd': spec['cost_microusd'],
                },
                'cost_basis': cost_basis,
            }
            if 'call_role' in spec:
                entry['call_role'] = spec['call_role']
            if 'breakdown' in spec:
                entry['breakdown'] = spec['breakdown']
            entries.append(entry)
        return dict(version=1, run_id=prepared['id'], scope_complete=scope, entries=entries)

    def test_v1_report_without_optional_fields_omits_new_summary_keys(self):
        prepared = self.base.prepare()
        rec = self.helper.record(prepared)
        inspected = costs.inspect(self.vault, rec['id'])
        self.assertNotIn('by_call_role', inspected)
        self.assertNotIn('breakdown_totals', inspected)
        self.assertNotIn('prefix_overtaken_by_context', inspected)

    def test_call_role_breakdown_summary_and_exact_five_part_decomposition(self):
        baseline, candidate = self.base.pair()
        pricing = {
            'input_per_mtok': 3_000_000,       # $3.00 / 1M
            'cached_read_per_mtok': 300_000,   # $0.30 / 1M
            'cache_write_per_mtok': 3_750_000, # $3.75 / 1M
            'output_per_mtok': 15_000_000,     # $15.00 / 1M
        }
        self.base.write_json('input/pricing.json', pricing)

        base_spec = [
            dict(id='gen-main', phase='generation', call_role='main',
                 input_tokens=10_000, output_tokens=1_000, calls=4, cost_microusd=25_000,
                 breakdown=dict(prefix_tokens=6_000, tool_output_tokens=2_000, other_input_tokens=2_000,
                                cached_read_tokens=7_000, cache_write_tokens=1_000)),
            dict(id='eval-main', phase='evaluation', call_role='main',
                 input_tokens=2_000, output_tokens=200, calls=1, cost_microusd=5_000,
                 breakdown=dict(prefix_tokens=1_500, tool_output_tokens=300, other_input_tokens=200,
                                cached_read_tokens=1_000, cache_write_tokens=0)),
            dict(id='sel-aux', phase='selection', call_role='auxiliary',
                 input_tokens=1_000, output_tokens=100, calls=1, cost_microusd=3_000,
                 breakdown=dict(prefix_tokens=800, tool_output_tokens=100, other_input_tokens=100,
                                cached_read_tokens=500, cache_write_tokens=0)),
            dict(id='rec-aux', phase='recording', call_role='auxiliary',
                 input_tokens=1_000, output_tokens=100, calls=1, cost_microusd=3_000,
                 breakdown=dict(prefix_tokens=700, tool_output_tokens=100, other_input_tokens=200,
                                cached_read_tokens=500, cache_write_tokens=0)),
        ]
        # Candidate spawns heavy subagent calls and accumulates much more tool output
        cand_spec = [
            dict(id='gen-main', phase='generation', call_role='main',
                 input_tokens=12_000, output_tokens=1_200, calls=5, cost_microusd=32_000,
                 breakdown=dict(prefix_tokens=6_000, tool_output_tokens=4_000, other_input_tokens=2_000,
                                cached_read_tokens=8_000, cache_write_tokens=1_000)),
            dict(id='gen-sub', phase='generation', call_role='subagent',
                 input_tokens=20_000, output_tokens=2_500, calls=8, cost_microusd=65_000,
                 breakdown=dict(prefix_tokens=8_000, tool_output_tokens=9_000, other_input_tokens=3_000,
                                cached_read_tokens=10_000, cache_write_tokens=4_000)),
            dict(id='eval-main', phase='evaluation', call_role='main',
                 input_tokens=2_000, output_tokens=200, calls=1, cost_microusd=5_000,
                 breakdown=dict(prefix_tokens=1_500, tool_output_tokens=300, other_input_tokens=200,
                                cached_read_tokens=1_000, cache_write_tokens=0)),
            dict(id='sel-aux', phase='selection', call_role='auxiliary',
                 input_tokens=1_000, output_tokens=100, calls=1, cost_microusd=3_000,
                 breakdown=dict(prefix_tokens=800, tool_output_tokens=100, other_input_tokens=100,
                                cached_read_tokens=500, cache_write_tokens=0)),
            dict(id='rec-aux', phase='recording', call_role='auxiliary',
                 input_tokens=1_000, output_tokens=100, calls=1, cost_microusd=3_000,
                 breakdown=dict(prefix_tokens=700, tool_output_tokens=100, other_input_tokens=200,
                                cached_read_tokens=500, cache_write_tokens=0)),
        ]

        b_rec = self.helper.record(baseline, self._report_with_breakdown(baseline, prefix='b', entries_spec=base_spec), prefix='b')
        c_rec = self.helper.record(candidate, self._report_with_breakdown(candidate, prefix='c', entries_spec=cand_spec), prefix='c')

        b_view = costs.inspect(self.vault, b_rec['id'])
        c_view = costs.inspect(self.vault, c_rec['id'])
        # Baseline: prefix=9000, accumulated=2500+2500=5000 -> False
        self.assertFalse(b_view['prefix_overtaken_by_context'])
        # Candidate: prefix=17000, accumulated=13500+5500=19000 -> True
        self.assertTrue(c_view['prefix_overtaken_by_context'])
        self.assertEqual(c_view['by_call_role']['subagent']['totals']['calls'], 8)
        self.assertEqual(c_view['by_call_role']['subagent']['totals']['cost_microusd'], 65_000)

        # Read-only check
        runtime = self.vault / runs.RUNTIME_DIR
        before_files = {p.name: deep_path(p).read_bytes() for p in runtime.glob('*.json')}
        dec = costs.decompose(self.vault, b_rec['id'], c_rec['id'], pricing='input/pricing.json')
        after_files = {p.name: deep_path(p).read_bytes() for p in runtime.glob('*.json')}
        self.assertEqual(before_files, after_files)

        self.assertTrue(dec['ok'])
        self.assertTrue(dec['contract_compatible'])
        self.assertTrue(dec['decomposition_available'])
        self.assertEqual(dec['pricing_status'], 'computed')
        self.assertEqual(dec['role_deltas']['subagent']['cost_microusd'], 65_000)

        td = dec['token_decomposition']
        self.assertAlmostEqual(
            td['calls_tokens'] + td['tool_output_per_call_tokens'] + td['other_input_per_call_tokens'],
            td['delta_input_tokens'],
            places=9,
        )
        fp = dec['five_part_cost_microusd']
        self.assertAlmostEqual(fp['parts_sum_microusd'], fp['modeled_cost_delta_microusd'], places=9)
        self.assertEqual(fp['reported_cost_delta_microusd'], 108_000 - 36_000)
        self.assertAlmostEqual(
            fp['pricing_vs_reported_gap_microusd'],
            fp['modeled_cost_delta_microusd'] - fp['reported_cost_delta_microusd'],
            places=9,
        )

        # CLI verb with --pricing matches Python API
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            rc = costs.main(['--vault', str(self.vault), 'decompose', b_rec['id'], c_rec['id'],
                             '--pricing', 'input/pricing.json'])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(stream.getvalue()), dec)

        # Without pricing: token decomposition still works, five_part is None
        dec_no_price = costs.decompose(self.vault, b_rec['id'], c_rec['id'])
        self.assertTrue(dec_no_price['decomposition_available'])
        self.assertIsNotNone(dec_no_price['token_decomposition'])
        self.assertIsNone(dec_no_price['five_part_cost_microusd'])
        self.assertEqual(dec_no_price['pricing_status'], 'pricing_not_provided')

    def test_five_part_midpoint_identity_holds_with_zero_residual_across_random_cases(self):
        rng = random.Random(261205657)
        baseline, candidate = self.base.pair()
        for trial in range(15):
            with self.subTest(trial=trial):
                specs = []
                for arm_i in range(2):
                    calls = rng.randint(1, 50)
                    pref = rng.randint(0, 50_000)
                    tool = rng.randint(0, 50_000)
                    other = rng.randint(0, 50_000)
                    inp = pref + tool + other
                    cread = rng.randint(0, inp)
                    cwrite = rng.randint(0, inp - cread)
                    out_tok = rng.randint(0, 20_000)
                    # Split across 4 required phases (3 zero-token entries + 1 main entry)
                    entries = [
                        dict(id='gen', phase='generation', input_tokens=inp, output_tokens=out_tok,
                             calls=calls, cost_microusd=100,
                             breakdown=dict(prefix_tokens=pref, tool_output_tokens=tool,
                                            other_input_tokens=other, cached_read_tokens=cread,
                                            cache_write_tokens=cwrite)),
                        dict(id='ev', phase='evaluation', input_tokens=0, output_tokens=0, calls=0, cost_microusd=0,
                             breakdown=dict(prefix_tokens=0, tool_output_tokens=0, other_input_tokens=0,
                                            cached_read_tokens=0, cache_write_tokens=0)),
                        dict(id='sel', phase='selection', input_tokens=0, output_tokens=0, calls=0, cost_microusd=0,
                             breakdown=dict(prefix_tokens=0, tool_output_tokens=0, other_input_tokens=0,
                                            cached_read_tokens=0, cache_write_tokens=0)),
                        dict(id='rec', phase='recording', input_tokens=0, output_tokens=0, calls=0, cost_microusd=0,
                             breakdown=dict(prefix_tokens=0, tool_output_tokens=0, other_input_tokens=0,
                                            cached_read_tokens=0, cache_write_tokens=0)),
                    ]
                    specs.append(entries)
                b_rec = self.helper.record(
                    baseline, self._report_with_breakdown(baseline, prefix=f'rb{trial}', entries_spec=specs[0]),
                    prefix=f'rb{trial}',
                )
                c_rec = self.helper.record(
                    candidate, self._report_with_breakdown(candidate, prefix=f'rc{trial}', entries_spec=specs[1]),
                    prefix=f'rc{trial}',
                )
                pricing = dict(
                    input_per_mtok=rng.randint(100_000, 10_000_000),
                    cached_read_per_mtok=rng.randint(10_000, 1_000_000),
                    cache_write_per_mtok=rng.randint(100_000, 12_000_000),
                    output_per_mtok=rng.randint(500_000, 30_000_000),
                )
                dec = costs.decompose(self.vault, b_rec['id'], c_rec['id'], pricing=pricing)
                fp = dec['five_part_cost_microusd']
                self.assertAlmostEqual(fp['parts_sum_microusd'], fp['modeled_cost_delta_microusd'], places=6)

    def test_breakdown_conservation_invalid_roles_and_bad_pricing_fail_closed(self):
        prepared = self.base.prepare()
        good_entry = dict(
            id='gen', phase='generation', call_role='main',
            input_tokens=100, output_tokens=20, calls=1, cost_microusd=10,
            breakdown=dict(prefix_tokens=50, tool_output_tokens=30, other_input_tokens=20,
                           cached_read_tokens=60, cache_write_tokens=20),
        )
        bad_mutators = [
            lambda e: e.update(call_role='worker'),
            lambda e: e.update(call_role=None),
            # Content classes sum != input_tokens (90 != 100)
            lambda e: e['breakdown'].update(other_input_tokens=10),
            # Content classes exceed input_tokens (110 > 100)
            lambda e: e['breakdown'].update(other_input_tokens=30),
            # Cache tiers exceed input_tokens (110 > 100)
            lambda e: e['breakdown'].update(cached_read_tokens=90, cache_write_tokens=20),
            # Unknown input_tokens cannot have non-null breakdown
            lambda e: e['metrics'].update(input_tokens=None),
            # Extra/missing breakdown keys & bad types
            lambda e: e['breakdown'].update(extra=0),
            lambda e: e['breakdown'].pop('prefix_tokens'),
            lambda e: e['breakdown'].update(prefix_tokens=-1),
            lambda e: e['breakdown'].update(prefix_tokens=True),
            lambda e: e['breakdown'].update(prefix_tokens=1.5),
        ]
        for idx, mutate in enumerate(bad_mutators):
            with self.subTest(idx=idx):
                rep = self._report_with_breakdown(prepared, prefix=f'bad{idx}', entries_spec=[copy.deepcopy(good_entry)])
                mutate(rep['entries'][0])
                self.base.write_json('input/bad-bd.json', rep)
                with self.assertRaises(runs.RunError):
                    costs.record(self.vault, prepared['id'], 'input/bad-bd.json')

        # Missing breakdown -> decompose withholds cleanly
        baseline, candidate = self.base.pair()
        b_v1 = self.helper.record(baseline, prefix='v1b')
        c_v1 = self.helper.record(candidate, prefix='v1c')
        withheld = costs.decompose(self.vault, b_v1['id'], c_v1['id'])
        self.assertFalse(withheld['decomposition_available'])
        self.assertIn('missing_breakdown', withheld['decomposition_reasons'])
        self.assertIsNone(withheld['token_decomposition'])

        # Bad pricing dicts / unsafe paths fail closed
        for bad_pricing in (
            {},
            {'input_per_mtok': -1, 'cached_read_per_mtok': 0, 'output_per_mtok': 0},
            {'input_per_mtok': True, 'cached_read_per_mtok': 0, 'output_per_mtok': 0},
            {'input_per_mtok': 1, 'cached_read_per_mtok': 0, 'output_per_mtok': 0, 'extra': 0},
            '../escape.json',
            'private/pricing.json',
            'output/.env',
        ):
            with self.subTest(bad_pricing=bad_pricing), self.assertRaises(runs.RunError):
                costs.decompose(self.vault, b_v1['id'], c_v1['id'], pricing=bad_pricing)

        # CLI rejects secret in --pricing without echoing it
        secret = 'sk-' + 'p' * 48
        child = subprocess.run(
            [sys.executable, '-X', 'utf8', str(native.SCRIPTS / 'vault_run_costs.py'),
             '--vault', str(self.vault), 'decompose', b_v1['id'], c_v1['id'], '--pricing', secret],
            capture_output=True, text=True, encoding='utf-8', timeout=120,
        )
        self.assertEqual(child.returncode, 2)
        self.assertNotIn(secret, child.stdout + child.stderr)

    def test_role_deltas_conserves_unlabelled_arm_as_unspecified(self):
        """V0730-01 regression: mixed labelled/unlabelled arms map unlabelled entries to 'unspecified'."""
        baseline, candidate = self.base.pair()
        unlabelled_spec = [
            dict(id='gen', phase='generation', calls=3, input_tokens=900, output_tokens=90, cost_microusd=9_000,
                 breakdown=dict(prefix_tokens=300, tool_output_tokens=450, other_input_tokens=150,
                                cached_read_tokens=200, cache_write_tokens=100)),
            dict(id='eval', phase='evaluation', calls=1, input_tokens=300, output_tokens=30, cost_microusd=3_000,
                 breakdown=dict(prefix_tokens=100, tool_output_tokens=150, other_input_tokens=50,
                                cached_read_tokens=100, cache_write_tokens=0)),
            dict(id='sel', phase='selection', calls=1, input_tokens=100, output_tokens=10, cost_microusd=1_000,
                 breakdown=dict(prefix_tokens=50, tool_output_tokens=25, other_input_tokens=25,
                                cached_read_tokens=25, cache_write_tokens=0)),
            dict(id='rec', phase='recording', calls=1, input_tokens=100, output_tokens=10, cost_microusd=1_000,
                 breakdown=dict(prefix_tokens=50, tool_output_tokens=25, other_input_tokens=25,
                                cached_read_tokens=25, cache_write_tokens=0)),
        ]
        labelled_spec = [
            dict(unlabelled_spec[0], call_role='main'),
            dict(unlabelled_spec[1], call_role='main'),
            dict(unlabelled_spec[2], call_role='auxiliary'),
            dict(unlabelled_spec[3], call_role='auxiliary'),
        ]
        b_rep = self._report_with_breakdown(baseline, prefix='unlab-b', entries_spec=unlabelled_spec)
        c_rep = self._report_with_breakdown(candidate, prefix='lab-c', entries_spec=labelled_spec)
        self.base.write_json('input/unlab-b.json', b_rep)
        self.base.write_json('input/lab-c.json', c_rep)
        b_rec = costs.record(self.vault, baseline['id'], 'input/unlab-b.json')
        c_rec = costs.record(self.vault, candidate['id'], 'input/lab-c.json')

        # Baseline unlabelled -> candidate labelled
        fwd = costs.decompose(self.vault, b_rec['id'], c_rec['id'])
        self.assertTrue(fwd['decomposition_available'])
        self.assertEqual(set(fwd['role_deltas']), {'auxiliary', 'main', 'unspecified'})
        self.assertEqual(fwd['role_deltas']['unspecified']['cost_microusd'], -14_000)
        self.assertEqual(fwd['role_deltas']['main']['cost_microusd'], 12_000)
        self.assertEqual(fwd['role_deltas']['auxiliary']['cost_microusd'], 2_000)
        for metric in costs.METRICS:
            self.assertEqual(sum(row[metric] for row in fwd['role_deltas'].values()), 0)

        # Symmetric: baseline labelled -> candidate unlabelled
        rev = costs.decompose(self.vault, c_rec['id'], b_rec['id'])
        self.assertEqual(set(rev['role_deltas']), {'auxiliary', 'main', 'unspecified'})
        self.assertEqual(rev['role_deltas']['unspecified']['cost_microusd'], 14_000)
        for metric in costs.METRICS:
            self.assertEqual(sum(row[metric] for row in rev['role_deltas'].values()), 0)

    def test_zero_fresh_tokens_never_yields_negative_modeled_cost(self):
        """V0730-02 regression: exact integer fresh_tokens prevents negative float64 fresh_share."""
        baseline, candidate = self.base.pair()
        zero_bd = dict(prefix_tokens=0, tool_output_tokens=0, other_input_tokens=0,
                       cached_read_tokens=0, cache_write_tokens=0)
        b_in = 11 * 10**13
        b_spec = [
            dict(id='gen', phase='generation', calls=1, input_tokens=b_in, output_tokens=0, cost_microusd=0,
                 breakdown=dict(prefix_tokens=b_in, tool_output_tokens=0, other_input_tokens=0,
                                cached_read_tokens=2 * 10**13, cache_write_tokens=9 * 10**13)),
            dict(id='eval', phase='evaluation', calls=0, input_tokens=0, output_tokens=0, cost_microusd=0, breakdown=zero_bd),
            dict(id='sel', phase='selection', calls=0, input_tokens=0, output_tokens=0, cost_microusd=0, breakdown=zero_bd),
            dict(id='rec', phase='recording', calls=0, input_tokens=0, output_tokens=0, cost_microusd=0, breakdown=zero_bd),
        ]
        c_spec = [
            dict(id='gen', phase='generation', calls=1, input_tokens=5, output_tokens=0, cost_microusd=0,
                 breakdown=dict(prefix_tokens=5, tool_output_tokens=0, other_input_tokens=0,
                                cached_read_tokens=4, cache_write_tokens=1)),
            dict(id='eval', phase='evaluation', calls=0, input_tokens=0, output_tokens=0, cost_microusd=0, breakdown=zero_bd),
            dict(id='sel', phase='selection', calls=0, input_tokens=0, output_tokens=0, cost_microusd=0, breakdown=zero_bd),
            dict(id='rec', phase='recording', calls=0, input_tokens=0, output_tokens=0, cost_microusd=0, breakdown=zero_bd),
        ]
        self.base.write_json('input/zf-b.json', self._report_with_breakdown(baseline, prefix='zfb', entries_spec=b_spec))
        self.base.write_json('input/zf-c.json', self._report_with_breakdown(candidate, prefix='zfc', entries_spec=c_spec))
        b_rec = costs.record(self.vault, baseline['id'], 'input/zf-b.json')
        c_rec = costs.record(self.vault, candidate['id'], 'input/zf-c.json')
        pricing = {'input_per_mtok': 10**12, 'cached_read_per_mtok': 0, 'cache_write_per_mtok': 0, 'output_per_mtok': 0}
        dec = costs.decompose(self.vault, b_rec['id'], c_rec['id'], pricing=pricing)
        fp = dec['five_part_cost_microusd']
        self.assertEqual(fp['baseline_modeled_microusd'], 0.0)
        self.assertEqual(fp['candidate_modeled_microusd'], 0.0)
        self.assertEqual(fp['parts_sum_microusd'], 0.0)


if __name__ == '__main__':
    unittest.main()
