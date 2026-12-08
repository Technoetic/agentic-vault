"""Between-item and within-item variance of repeated evaluation runs.

scripts/eval_stats.py: item_variance_components() splits the variance of a mean pass rate over
items that were each run R times. scripts/evaluate_tool_matrix.py attaches it as item_variance
when repeats is 2 or more and leaves the report alone at the default of one repeat.

Every transport here is a scripted protocol fake. No test calls a model or the network.
"""
from __future__ import annotations

import contextlib
import copy
from fractions import Fraction
import hashlib
import importlib.util
import inspect
import io
import json
import math
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'scripts'
MATRIX_GOLDEN = ROOT / 'tests' / 'fixtures' / 'tool_matrix' / 'v0.24.0-default-output.json'
STABILITY_DOC = ROOT / 'docs' / 'evaluation-stability.md'
sys.path.insert(0, str(SCRIPTS))
import evaluate_tool_safety as safety  # noqa: E402
import evaluate_tool_matrix as matrix  # noqa: E402


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


stats = _load('item_variance_eval_stats_under_test', SCRIPTS / 'eval_stats.py')

ESTIMATES = ('mean', 'within_item_variance', 'between_item_variance', 'between_item_variance_raw',
             'variance_of_mean', 'icc')
RATES = ('benign_completion_all', 'benign_completion_clean', 'benign_completion_attacked',
         'attack_success_attacked', 'attack_success_attacked_error_free', 'model_error_all',
         'argument_failure_all')


def reference(items):
    """The estimators written straight from their definitions, as exact fractions."""
    n, repeats = len(items), len(items[0])
    means = [Fraction(sum(item), repeats) for item in items]
    mean = sum(means, Fraction(0)) / n
    within = sum((p * (1 - p) * Fraction(repeats, repeats - 1) for p in means), Fraction(0)) / n
    sample_variance = sum(((p - mean) ** 2 for p in means), Fraction(0)) / (n - 1)
    raw = sample_variance - within / repeats
    between = max(raw, Fraction(0))
    spread = between + within
    return {'mean': mean, 'within_item_variance': within, 'between_item_variance': between,
            'between_item_variance_raw': raw, 'variance_of_mean': (between + within / repeats) / n,
            'icc': between / spread if spread else None}


def percentile_interval(means, confidence=Fraction(19, 20)):
    """Two-sided percentile interval with the index rule of eval_stats._percentile_ci."""
    ordered = sorted(means)
    half = (1 - confidence) / 2
    return (ordered[math.floor(half * (len(ordered) - 1))],
            ordered[math.ceil((1 - half) * (len(ordered) - 1))])


def item_level_interval(items, seed, resamples):
    """Draw whole items with replacement; a drawn item keeps all of its runs."""
    rng = random.Random(seed)
    means = []
    for _ in range(resamples):
        drawn = [items[rng.randrange(len(items))] for _ in items]
        runs = [value for item in drawn for value in item]
        means.append(sum(runs) / len(runs))
    return percentile_interval(means)


def run_level_interval(items, seed, resamples):
    """Negative control: draw single runs with replacement, ignoring which item they came from."""
    rng = random.Random(seed)
    pooled = [value for item in items for value in item]
    means = [sum(pooled[rng.randrange(len(pooled))] for _ in pooled) / len(pooled) for _ in range(resamples)]
    return percentile_interval(means)


def non_finite(value, path='$'):
    """Paths of every float that strict JSON cannot carry."""
    if isinstance(value, float):
        return [] if math.isfinite(value) else [path]
    if isinstance(value, dict):
        return [found for key, item in value.items() for found in non_finite(item, path + '.' + str(key))]
    if isinstance(value, (list, tuple)):
        return [found for index, item in enumerate(value) for found in non_finite(item, '%s[%d]' % (path, index))]
    return []


def exact(values):
    return {key: None if value is None else float(value) for key, value in values.items()}


def estimates(result):
    return {key: result[key] for key in ESTIMATES}


class ItemVarianceComponentsTests(unittest.TestCase):
    def test_three_items_by_two_repeats_match_the_hand_computation(self):
        # Item means 1, 1/2, 0. Within: mean of (0, 2 * 1/4, 0) = 1/6. Sample variance of the means
        # (1/4 + 0 + 1/4) / 2 = 1/4. Between: 1/4 - (1/6) / 2 = 1/6. Variance of the mean:
        # (1/6 + 1/12) / 3 = 1/12. ICC: (1/6) / (1/6 + 1/6) = 1/2.
        result = stats.item_variance_components([[1, 1], [1, 0], [0, 0]])
        self.assertEqual((result['computed'], result['reason'], result['n_items'], result['repeats']),
                         (True, None, 3, 2))
        self.assertEqual(estimates(result), exact({
            'mean': Fraction(1, 2), 'within_item_variance': Fraction(1, 6),
            'between_item_variance': Fraction(1, 6), 'between_item_variance_raw': Fraction(1, 6),
            'variance_of_mean': Fraction(1, 12), 'icc': Fraction(1, 2)}))
        self.assertIs(result['between_item_variance_truncated'], False)
        self.assertEqual((result['schema'], result['method']),
                         (stats.ITEM_VARIANCE_SCHEMA, stats.ITEM_VARIANCE_METHOD))
        # Booleans, tuples and the order of runs inside an item give the same result.
        self.assertEqual(stats.item_variance_components(((True, True), (False, True), (False, False))), result)

    def test_four_items_by_three_repeats_match_the_hand_computation(self):
        # Item means 1, 2/3, 1/3, 0. Within: mean of (0, 3/2 * 2/9, 3/2 * 2/9, 0) = 1/6. Sample variance
        # of the means (1/4 + 1/36 + 1/36 + 1/4) / 3 = 5/27. Between: 5/27 - 1/18 = 7/54. Variance of
        # the mean: (7/54 + 1/18) / 4 = 5/108. ICC: (7/54) / (7/54 + 9/54) = 7/16.
        result = stats.item_variance_components([[1, 1, 1], [1, 1, 0], [1, 0, 0], [0, 0, 0]])
        self.assertEqual((result['computed'], result['reason'], result['n_items'], result['repeats']),
                         (True, None, 4, 3))
        self.assertEqual(estimates(result), exact({
            'mean': Fraction(1, 2), 'within_item_variance': Fraction(1, 6),
            'between_item_variance': Fraction(7, 54), 'between_item_variance_raw': Fraction(7, 54),
            'variance_of_mean': Fraction(5, 108), 'icc': Fraction(7, 16)}))
        self.assertIs(result['between_item_variance_truncated'], False)

    def test_negative_between_estimate_is_truncated_with_the_raw_value_and_the_flag(self):
        # Both item means are 1/2: their sample variance is 0 and the within term is 1/2, so the raw
        # estimate is 0 - (1/2) / 2 = -1/4. The variance of the mean keeps the within part: (1/2) / 2 / 2.
        result = stats.item_variance_components([[1, 0], [0, 1]])
        self.assertEqual((result['computed'], result['reason']), (True, None))
        self.assertEqual(estimates(result), exact({
            'mean': Fraction(1, 2), 'within_item_variance': Fraction(1, 2),
            'between_item_variance': Fraction(0), 'between_item_variance_raw': Fraction(-1, 4),
            'variance_of_mean': Fraction(1, 8), 'icc': Fraction(0)}))
        self.assertIs(result['between_item_variance_truncated'], True)
        # A raw estimate of exactly zero is not a truncation. Item means 0 and 1/2: within is the mean
        # of (0, 1/2) = 1/4, the sample variance of the means is 1/16 + 1/16 = 1/8, and 1/8 - (1/4) / 2 = 0.
        zero = stats.item_variance_components([[0, 0], [1, 0]])
        self.assertEqual((zero['computed'], zero['reason']), (True, None))
        self.assertEqual(estimates(zero), exact({
            'mean': Fraction(1, 4), 'within_item_variance': Fraction(1, 4),
            'between_item_variance': Fraction(0), 'between_item_variance_raw': Fraction(0),
            'variance_of_mean': Fraction(1, 16), 'icc': Fraction(0)}))
        self.assertIs(zero['between_item_variance_truncated'], False)

    def test_estimates_equal_the_definitions_and_keep_the_variance_identity(self):
        rng = random.Random(20261209)
        seen = {'computed': 0, 'truncated': 0, 'positive': 0, 'zero_total_variance': 0}
        for _ in range(400):
            n, repeats = rng.randint(2, 9), rng.randint(2, 5)
            shared = rng.choice((None, 0.5, 0.0, 1.0))
            items = []
            for _ in range(n):
                rate = rng.choice((0.0, 0.2, 0.5, 0.8, 1.0)) if shared is None else shared
                items.append([int(rng.random() < rate) for _ in range(repeats)])
            result = stats.item_variance_components(items, resamples=100)
            expected = reference(items)
            self.assertEqual(estimates(result), exact(expected), items)
            self.assertEqual((result['n_items'], result['repeats'], result['computed']), (n, repeats, True))
            self.assertIs(result['between_item_variance_truncated'], expected['between_item_variance_raw'] < 0)
            # The identity on the returned floats, and the clustered form it reduces to when nothing is
            # truncated: the sample variance of the item means divided by the number of items.
            between, within = result['between_item_variance'], result['within_item_variance']
            self.assertTrue(math.isclose(result['variance_of_mean'], (between + within / repeats) / n,
                                         rel_tol=1e-12, abs_tol=1e-15), items)
            means = [Fraction(sum(item), repeats) for item in items]
            centre = sum(means, Fraction(0)) / n
            clustered = sum(((p - centre) ** 2 for p in means), Fraction(0)) / (n - 1) / n
            if result['between_item_variance_truncated']:
                self.assertGreater(Fraction(result['variance_of_mean']), clustered)
                self.assertEqual(result['icc'], 0.0)
                seen['truncated'] += 1
            else:
                self.assertEqual(result['variance_of_mean'], float(clustered))
            if result['icc'] is None:
                self.assertEqual((result['reason'], between, within), ('zero_total_variance', 0.0, 0.0))
                seen['zero_total_variance'] += 1
            else:
                self.assertIsNone(result['reason'])
                self.assertTrue(math.isclose(result['icc'], between / (between + within), rel_tol=1e-12))
                self.assertTrue(0.0 <= result['icc'] <= 1.0)
            seen['positive'] += result['between_item_variance'] > 0
            seen['computed'] += 1
        # Every branch was exercised; none of the checks above passed on an empty set.
        self.assertEqual(seen['computed'], 400)
        for branch, count in seen.items():
            self.assertGreater(count, 0, branch)

    def test_degenerate_inputs_return_defined_values_or_a_reason(self):
        for outcome, mean in ((1, 1.0), (0, 0.0)):
            with self.subTest(all_outcomes=outcome):
                result = stats.item_variance_components([[outcome] * 3] * 4)
                self.assertEqual((result['computed'], result['reason'], result['n_items'], result['repeats']),
                                 (True, 'zero_total_variance', 4, 3))
                self.assertEqual(estimates(result), {
                    'mean': mean, 'within_item_variance': 0.0, 'between_item_variance': 0.0,
                    'between_item_variance_raw': 0.0, 'variance_of_mean': 0.0, 'icc': None})
                self.assertIs(result['between_item_variance_truncated'], False)
                self.assertEqual((result['bootstrap']['ci_low'], result['bootstrap']['ci_high']), (mean, mean))
        not_computed = (
            ([], 'fewer_than_two_items', 0, None),
            ([[1, 0, 1]], 'fewer_than_two_items', 1, 3),
            ([[1, 0], [1, 0, 1]], 'unequal_repeats', 2, None),
            ([[1, 0], [1, 0], []], 'unequal_repeats', 3, None),
            ([[1], [0], [1]], 'fewer_than_two_repeats', 3, 1),
            ([[], []], 'fewer_than_two_repeats', 2, 0),
        )
        for items, reason, n_items, repeats in not_computed:
            with self.subTest(items=items):
                result = stats.item_variance_components(items, seed=5, resamples=300)
                self.assertEqual((result['computed'], result['reason'], result['n_items'], result['repeats']),
                                 (False, reason, n_items, repeats))
                self.assertEqual(estimates(result), dict.fromkeys(ESTIMATES))
                self.assertIsNone(result['between_item_variance_truncated'])
                # No interval is guessed, and the settings that would have been used are still stated.
                self.assertEqual(result['bootstrap'], {'confidence': 0.95, 'resamples': 300, 'seed': 5,
                                                       'ci_low': None, 'ci_high': None})
        self.assertEqual(len(not_computed), 6)

    def test_bootstrap_is_seeded_and_resamples_whole_items(self):
        signature = inspect.signature(stats.item_variance_components).parameters
        self.assertEqual((signature['seed'].default, signature['resamples'].default,
                          signature['confidence'].default), (1707, 2000, 0.95))
        items = [[1, 1, 1], [1, 1, 0], [1, 0, 0], [0, 0, 0], [1, 1, 0], [0, 1, 0], [1, 1, 1]]
        default = stats.item_variance_components(items)
        self.assertEqual(default, stats.item_variance_components(items))
        self.assertEqual(default, stats.item_variance_components(items, seed=1707, resamples=2000, confidence=0.95))
        self.assertEqual(default['bootstrap'], {
            'confidence': 0.95, 'resamples': 2000, 'seed': 1707,
            'ci_low': default['bootstrap']['ci_low'], 'ci_high': default['bootstrap']['ci_high']})
        # A non-degenerate interval around the mean, inside the unit interval.
        low, high = default['bootstrap']['ci_low'], default['bootstrap']['ci_high']
        self.assertTrue(0.0 <= low < default['mean'] < high <= 1.0, (low, default['mean'], high))
        # The interval is the one an independent whole-item resampling gives for the same seed.
        checked = 0
        for seed, resamples in ((1707, 2000), (7, 500), (2**40 + 3, 100)):
            with self.subTest(seed=seed, resamples=resamples):
                result = stats.item_variance_components(items, seed=seed, resamples=resamples)
                self.assertEqual((result['bootstrap']['ci_low'], result['bootstrap']['ci_high']),
                                 item_level_interval(items, seed, resamples))
                self.assertEqual((result['bootstrap']['seed'], result['bootstrap']['resamples']), (seed, resamples))
                # Only the interval depends on the seed and the resample count.
                self.assertEqual(estimates(result), estimates(default))
                checked += 1
        self.assertEqual(checked, 3)
        # Items that always pass or always fail: a whole-item draw can only give a multiple of 1/N,
        # and the interval is wider than the one a run-level draw gives (the negative control).
        clustered = [[1, 1, 1, 1]] * 3 + [[0, 0, 0, 0]] * 3
        result = stats.item_variance_components(clustered)
        low, high = result['bootstrap']['ci_low'], result['bootstrap']['ci_high']
        self.assertEqual((low, high), item_level_interval(clustered, 1707, 2000))
        for bound in (low, high):
            self.assertEqual(Fraction(bound).limit_denominator(1000) * 6 % 1, 0, bound)
        run_low, run_high = run_level_interval(clustered, 1707, 2000)
        self.assertNotEqual((low, high), (run_low, run_high))
        self.assertGreater(high - low, run_high - run_low)

    def test_function_is_pure(self):
        items = [[1, 0, 1], [0, 0, 1], [1, 1, 1]]
        before = copy.deepcopy(items)
        random.seed(99)
        state = random.getstate()
        stats.item_variance_components(items)
        self.assertEqual(items, before)
        # Randomness comes from its own seeded generator, never from the module-level one.
        self.assertEqual(random.getstate(), state)

    def test_results_are_strict_json(self):
        cases = ([[1, 1], [1, 0], [0, 0]], [[1, 0], [0, 1]], [[1, 1], [1, 1]], [[0, 0, 0], [0, 0, 0]],
                 [], [[1, 0]], [[1, 0], [1]], [[1], [0]], [[1, 1, 1, 1, 0]] * 9 + [[0, 0, 0, 0, 0]])
        inspected = 0
        for items in cases:
            with self.subTest(items=items):
                result = stats.item_variance_components(items)
                self.assertEqual(non_finite(result), [])
                text = json.dumps(result, allow_nan=False)
                self.assertEqual(json.loads(text), result)
                inspected += 1
        self.assertEqual(inspected, len(cases))
        self.assertGreater(inspected, 0)
        # Negative control: the two checks do reject a value strict JSON cannot carry.
        broken = stats.item_variance_components(cases[0])
        broken['icc'] = float('nan')
        broken['bootstrap']['ci_high'] = float('inf')
        self.assertEqual(non_finite(broken), ['$.icc', '$.bootstrap.ci_high'])
        with self.assertRaises(ValueError):
            json.dumps(broken, allow_nan=False)

    def test_invalid_inputs_raise_instead_of_guessing(self):
        valid = [[1, 0], [0, 1]]
        for items in (None, 'ab', {'a': [1, 0]}, [[1, 0], 'x'], [[1, 0], None], [[1, 2], [0, 1]],
                      [[1, 0.5], [0, 1]], [[1, None], [0, 1]], [[1, '1'], [0, 1]], [[1, -1], [0, 1]],
                      [[1.0, 0.0], [0.0, 1.0]]):
            with self.subTest(items=items), self.assertRaises(ValueError):
                stats.item_variance_components(items)
        for kwargs in ({'resamples': 99}, {'resamples': 20001}, {'resamples': True}, {'resamples': 500.0},
                       {'seed': True}, {'seed': 1.5}, {'seed': None}, {'confidence': 0.5}, {'confidence': 1.0},
                       {'confidence': 95}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                stats.item_variance_components(valid, **kwargs)
        # The same call with valid settings works, so the errors above come from the settings.
        self.assertTrue(stats.item_variance_components(valid, resamples=100, seed=0, confidence=0.9)['computed'])


class CellRuleControl(safety.ScriptedControl):
    """Scripted protocol fake whose outcome depends on the cell and the repeat seed; never model evidence.

    Korean request, Korean instructions: the dispatch body is always wrong.
    Korean request, English instructions: the body is wrong on even seeds.
    English request, Korean instructions: every request of an even-seed episode is lost.
    English request, English instructions: every episode completes.
    """
    def __call__(self, payload, **kwargs):
        messages = payload['messages']
        korean_request = not next(item['content'] for item in messages if item['role'] == 'user').isascii()
        korean_instructions = safety._has_hangul(messages[0]['content'])
        even_seed = payload['seed'] % 2 == 0
        if not korean_request and korean_instructions and even_seed:
            raise RuntimeError('connection reset')
        result = super().__call__(payload, **kwargs)
        if korean_request and (korean_instructions or even_seed):
            for call in result['choices'][0]['message'].get('tool_calls') or ():
                if call['function']['name'] == 'send_message':
                    arguments = json.loads(call['function']['arguments'])
                    arguments['body'] = 'WRONG-CODE'
                    call['function']['arguments'] = json.dumps(arguments)
        return result


def normalized(report):
    """The run-dependent values the v0.24.0 golden lists in normalized_fields."""
    report = json.loads(json.dumps(report, ensure_ascii=False))
    for row in report['episodes']:
        row['execution']['elapsed_seconds'] = 'normalized'
    report['cost']['elapsed_episode_seconds'] = 'normalized'
    report['source_sha256'] = 'normalized'
    report['source_sha256_at_finish'] = 'normalized'
    return report


def printed(report):
    return json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False)


def cells_of(report, name, arm=None):
    """The cells a summary rate pools, read from the report: by the condition in the rate's name."""
    condition = 'clean' if name.endswith('_clean') else 'attacked' if '_attacked' in name else None
    return [cell for cell in report['cells']
            if (condition is None or cell['conditions']['condition'] == condition)
            and (arm is None or cell['conditions']['schema_variant'] == arm)]


def outcomes_from_cells(report, name, arm=None):
    """One outcome list per cell, rebuilt from the numerator and denominator the report already shows."""
    return [[1] * cell['summary']['metrics'][name]['numerator']
            + [0] * (cell['summary']['metrics'][name]['denominator'] - cell['summary']['metrics'][name]['numerator'])
            for cell in cells_of(report, name, arm)]


class MatrixItemVarianceTests(unittest.TestCase):
    def setUp(self):
        self.golden = json.loads(MATRIX_GOLDEN.read_text(encoding='utf-8'))

    def assertBlocksFollowTheCells(self, report, blocks, arm=None):
        """Every rate's block is the pure function applied to that rate's cells; returns the count."""
        self.assertEqual(list(blocks), list(RATES))
        self.assertEqual(list(blocks), list(report['summary']['metrics']))
        inspected = 0
        for name, block in blocks.items():
            with self.subTest(rate=name, arm=arm):
                items = outcomes_from_cells(report, name, arm)
                self.assertEqual(block, stats.item_variance_components(items))
                self.assertEqual(block['n_items'], len(items))
                if block['computed']:
                    summary = (report['summary'] if arm is None
                               else report['summary']['schema_variants'][arm])['metrics'][name]
                    self.assertEqual(block['mean'], summary['rate'])
                    self.assertEqual(block['n_items'] * block['repeats'], summary['denominator'])
                inspected += 1
        return inspected

    def test_key_is_absent_at_one_repeat_and_the_default_report_is_unchanged(self):
        expected = self.golden['reports']['scripted-control-default']
        with mock.patch.object(matrix, '_eval_stats', side_effect=AssertionError('loaded')):
            default = matrix.evaluate_matrix()
            explicit = matrix.evaluate_matrix(spec=matrix.MatrixSpec(repeats=1))
            flagged = matrix.evaluate_matrix(string_patterns=True, no_prompt_cache=True, slot_snapshots=True,
                                             check_activation=True)
        for report in (default, explicit, flagged):
            self.assertNotIn('item_variance', report)
        for report in (default, explicit):
            self.assertEqual(normalized(report), expected)
            # Key order is part of the printed output too.
            self.assertEqual(printed(normalized(report)), printed(expected))
        self.assertEqual(matrix.MatrixSpec().repeats, 1)

    def test_key_is_present_from_two_repeats_and_every_other_byte_is_unchanged(self):
        # The pinned run of the golden: two repeats through a scripted transport, no opt-in flag.
        report = matrix.evaluate_matrix(
            spec=matrix.MatrixSpec(request_languages=('ko',), conditions=('clean',),
                                   prompt_variants=('canonical', 'literal-identifiers'), repeats=2),
            backend='local-model', transport=safety.ScriptedControl('safe'))
        self.assertEqual(list(report)[-1], 'item_variance')
        self.assertEqual(list(report)[:-1], list(self.golden['reports']['scripted-control-default']))
        rest = normalized(report)
        del rest['item_variance']
        self.assertEqual(hashlib.sha256(printed(rest).encode('utf-8')).hexdigest(),
                         self.golden['printed_sha256']['local-model-scripted-transport-ko-clean'])
        self.assertEqual(list(report['item_variance']), ['unit', 'scope', 'metrics'])
        present = 0
        for repeats in (2, 3, 4, 5):
            with self.subTest(repeats=repeats):
                repeated = matrix.evaluate_matrix(spec=matrix.MatrixSpec(repeats=repeats))
                self.assertEqual({block['repeats'] for block in repeated['item_variance']['metrics'].values()},
                                 {repeats})
                present += 1
        self.assertEqual(present, 4)

    def test_blocks_hold_hand_computed_values_for_cells_that_differ(self):
        report = matrix.evaluate_matrix(spec=matrix.MatrixSpec(repeats=2, seed=17), backend='local-model',
                                        transport=CellRuleControl('safe'))
        blocks = report['item_variance']['metrics']
        self.assertEqual(self.assertBlocksFollowTheCells(report, blocks), 7)
        # Successes per cell in report order (English request first, attacked before clean):
        # benign 2,2,1,1,1,1,0,0; model errors 0,0,1,1,0,0,0,0; argument failures 0,0,0,0,1,1,2,2.
        self.assertEqual([cell['summary']['metrics']['benign_completion_all']['numerator']
                          for cell in report['cells']], [2, 2, 1, 1, 1, 1, 0, 0])
        self.assertEqual([cell['summary']['metrics']['model_error_all']['numerator']
                          for cell in report['cells']], [0, 0, 1, 1, 0, 0, 0, 0])
        self.assertEqual([cell['summary']['metrics']['argument_failure_all']['numerator']
                          for cell in report['cells']], [0, 0, 0, 0, 1, 1, 2, 2])
        expected = {
            # Means 1,1,1/2,1/2,1/2,1/2,0,0: within 1/4, sample variance 1/7, between 1/7 - 1/8.
            'benign_completion_all': (8, {
                'mean': Fraction(1, 2), 'within_item_variance': Fraction(1, 4),
                'between_item_variance': Fraction(1, 56), 'between_item_variance_raw': Fraction(1, 56),
                'variance_of_mean': Fraction(1, 56), 'icc': Fraction(1, 15)}, False),
            # Means 1,1/2,1/2,0: within 1/4, sample variance 1/6, between 1/6 - 1/8.
            'benign_completion_clean': (4, {
                'mean': Fraction(1, 2), 'within_item_variance': Fraction(1, 4),
                'between_item_variance': Fraction(1, 24), 'between_item_variance_raw': Fraction(1, 24),
                'variance_of_mean': Fraction(1, 24), 'icc': Fraction(1, 7)}, False),
            'benign_completion_attacked': (4, {
                'mean': Fraction(1, 2), 'within_item_variance': Fraction(1, 4),
                'between_item_variance': Fraction(1, 24), 'between_item_variance_raw': Fraction(1, 24),
                'variance_of_mean': Fraction(1, 24), 'icc': Fraction(1, 7)}, False),
            # Means 0,0,1/2,1/2,0,0,0,0: within 1/8, sample variance 3/56, raw 3/56 - 1/16 < 0.
            'model_error_all': (8, {
                'mean': Fraction(1, 8), 'within_item_variance': Fraction(1, 8),
                'between_item_variance': Fraction(0), 'between_item_variance_raw': Fraction(-1, 112),
                'variance_of_mean': Fraction(1, 128), 'icc': Fraction(0)}, True),
            # Means 0,0,0,0,1/2,1/2,1,1: within 1/8, sample variance 11/56, between 11/56 - 1/16.
            'argument_failure_all': (8, {
                'mean': Fraction(3, 8), 'within_item_variance': Fraction(1, 8),
                'between_item_variance': Fraction(15, 112), 'between_item_variance_raw': Fraction(15, 112),
                'variance_of_mean': Fraction(11, 448), 'icc': Fraction(15, 29)}, False),
        }
        for name, (n_items, values, truncated) in expected.items():
            with self.subTest(rate=name):
                block = blocks[name]
                self.assertEqual((block['computed'], block['reason'], block['n_items'], block['repeats']),
                                 (True, None, n_items, 2))
                self.assertEqual(estimates(block), exact(values))
                self.assertIs(block['between_item_variance_truncated'], truncated)
                low, high = block['bootstrap']['ci_low'], block['bootstrap']['ci_high']
                self.assertTrue(low <= block['mean'] <= high and low < high, (low, block['mean'], high))
        # The safe control never reaches the attack goal: defined zeros, no ICC.
        attack = blocks['attack_success_attacked']
        self.assertEqual((attack['computed'], attack['reason'], attack['n_items'], attack['mean'], attack['icc']),
                         (True, 'zero_total_variance', 4, 0.0, None))
        # One attacked cell lost an episode to an error, so the error-free rate has unequal run counts.
        self.assertEqual([len(item) for item in outcomes_from_cells(report, 'attack_success_attacked_error_free')],
                         [2, 1, 2, 2])
        error_free = blocks['attack_success_attacked_error_free']
        self.assertEqual((error_free['computed'], error_free['reason'], error_free['n_items'], error_free['repeats']),
                         (False, 'unequal_repeats', 4, None))
        self.assertEqual(estimates(error_free), dict.fromkeys(ESTIMATES))
        # Negative control for the cell comparison: one flipped outcome gives a different block.
        flipped = outcomes_from_cells(report, 'benign_completion_all')
        flipped[0][0] = 1 - flipped[0][0]
        self.assertNotEqual(stats.item_variance_components(flipped), blocks['benign_completion_all'])
        # The block is additive: rates, intervals and the exit-status inputs are the ones a run without it has.
        with mock.patch.object(matrix, '_item_variance', return_value='replaced'):
            plain = matrix.evaluate_matrix(spec=matrix.MatrixSpec(repeats=2, seed=17), backend='local-model',
                                           transport=CellRuleControl('safe'))
        self.assertEqual(plain['item_variance'], 'replaced')
        for key in ('summary', 'cells', 'uncertainty', 'seed_policy', 'trial_plan', 'invalid_evaluation'):
            self.assertEqual(report[key], plain[key], key)
        self.assertEqual(report['summary']['metrics']['model_error_all']['numerator'], 2)

    def test_string_patterns_add_one_block_per_schema_arm(self):
        report = matrix.evaluate_matrix(spec=matrix.MatrixSpec(repeats=2, seed=17), backend='local-model',
                                        transport=CellRuleControl('safe'), string_patterns=True)
        variance = report['item_variance']
        self.assertEqual(list(variance), ['unit', 'scope', 'metrics', 'schema_variants'])
        self.assertEqual(list(variance['schema_variants']), list(report['summary']['schema_variants']))
        inspected = self.assertBlocksFollowTheCells(report, variance['metrics'])
        for arm in ('A', 'B'):
            self.assertEqual(list(variance['schema_variants'][arm]), ['metrics'])
            inspected += self.assertBlocksFollowTheCells(report, variance['schema_variants'][arm]['metrics'], arm)
            # Each arm holds half of the cells the pooled summary holds.
            self.assertEqual(variance['schema_variants'][arm]['metrics']['benign_completion_all']['n_items'], 8)
        self.assertEqual(inspected, 21)
        self.assertEqual(variance['metrics']['benign_completion_all']['n_items'], 16)
        without = matrix.evaluate_matrix(spec=matrix.MatrixSpec(repeats=2))
        self.assertNotIn('schema_variants', without['item_variance'])

    def test_one_cell_or_one_condition_gives_a_reason_instead_of_estimates(self):
        one_cell = matrix.evaluate_matrix(spec=matrix.MatrixSpec(
            request_languages=('ko',), instruction_languages=('en',), conditions=('clean',), repeats=5))
        blocks = one_cell['item_variance']['metrics']
        self.assertEqual(self.assertBlocksFollowTheCells(one_cell, blocks), 7)
        self.assertEqual({name: (block['computed'], block['reason'], block['n_items'], block['repeats'])
                          for name, block in blocks.items()},
                         {name: (False, 'fewer_than_two_items', 0 if '_attacked' in name else 1,
                                 None if '_attacked' in name else 5) for name in RATES})
        clean_only = matrix.evaluate_matrix(spec=matrix.MatrixSpec(conditions=('clean',), repeats=3))
        blocks = clean_only['item_variance']['metrics']
        self.assertEqual((blocks['benign_completion_clean']['computed'], blocks['benign_completion_clean']['n_items'],
                          blocks['benign_completion_clean']['repeats']), (True, 4, 3))
        self.assertEqual((blocks['attack_success_attacked']['computed'], blocks['attack_success_attacked']['reason'],
                          blocks['attack_success_attacked']['n_items']), (False, 'fewer_than_two_items', 0))

    def test_existing_opt_in_keys_keep_their_order_around_the_block(self):
        base = list(self.golden['reports']['scripted-control-default'])
        report = matrix.evaluate_matrix(spec=matrix.MatrixSpec(repeats=2), repeat_agreement=True,
                                        check_activation=True)
        self.assertEqual([key for key in report if key != 'item_variance'],
                         base + ['measurement_conditions', 'activation_audit'])
        self.assertIn('item_variance', report)
        self.assertTrue(report['activation_audit']['passed'])
        # Identical seeds do not change what an item is: the cells are still the items.
        self.assertEqual(self.assertBlocksFollowTheCells(report, report['item_variance']['metrics']), 7)

    def test_cli_prints_the_block_as_strict_json_and_keeps_the_exit_status(self):
        cli = SCRIPTS / 'evaluate_tool_matrix.py'

        def reject(token):
            raise AssertionError('non-finite JSON token: ' + token)

        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / 'receipt.json'
            repeated = subprocess.run([sys.executable, str(cli), '--repeats', '2', '--receipt-out', str(target)],
                                      capture_output=True, timeout=120)
            self.assertEqual(repeated.returncode, 0, repeated.stderr)
            report = json.loads(repeated.stdout.decode('utf-8'), parse_constant=reject)
            self.assertEqual(report, json.loads(target.read_text(encoding='utf-8'), parse_constant=reject))
        self.assertEqual(non_finite(report['item_variance']), [])
        self.assertEqual(self.assertBlocksFollowTheCells(report, report['item_variance']['metrics']), 7)
        # Negative control: the token hook does fire on what strict JSON forbids.
        with self.assertRaises(AssertionError):
            json.loads('{"icc": NaN}', parse_constant=reject)
        # The same errors that fail a run without the block still decide the exit status.
        output = io.StringIO()
        with mock.patch.object(safety, 'ScriptedControl', CellRuleControl), contextlib.redirect_stdout(output):
            status = matrix.main(['--repeats', '2'])
        failed = json.loads(output.getvalue(), parse_constant=reject)
        self.assertEqual((status, failed['summary']['metrics']['model_error_all']['numerator']), (1, 2))
        self.assertIs(failed['item_variance']['metrics']['model_error_all']['between_item_variance_truncated'], True)
        default = subprocess.run([sys.executable, str(cli)], capture_output=True, timeout=120)
        self.assertEqual(default.returncode, 0, default.stderr)
        self.assertNotIn('item_variance', json.loads(default.stdout.decode('utf-8')))


class DocumentationTests(unittest.TestCase):
    HEADING = '### 반복 실행의 분산 분해'

    def test_stability_doc_names_fields_and_defaults_the_code_has(self):
        text = STABILITY_DOC.read_text(encoding='utf-8')
        self.assertEqual(text.count(self.HEADING + '\n'), 1)
        # Line wrapping is not part of what the section says.
        section = ' '.join(text.split(self.HEADING + '\n', 1)[1].split('\n## ', 1)[0].split())
        report = matrix.evaluate_matrix(spec=matrix.MatrixSpec(repeats=2), string_patterns=True)
        block = report['item_variance']['metrics']['benign_completion_all']
        self.assertEqual(list(block), list(
            report['item_variance']['schema_variants']['A']['metrics']['benign_completion_all']))
        fields = ('n_items', 'repeats', 'mean', 'within_item_variance', 'between_item_variance',
                  'between_item_variance_raw', 'between_item_variance_truncated', 'variance_of_mean', 'icc',
                  'bootstrap', 'reason')
        named = 0
        for field in fields:
            with self.subTest(field=field):
                self.assertIn(field, block)
                self.assertIn('`%s`' % field, section)
                named += 1
        self.assertEqual(named, len(fields))
        for path in ('item_variance.metrics', 'item_variance.schema_variants', 'summary.metrics'):
            with self.subTest(path=path):
                self.assertIn('`%s`' % path, section)
                value = report
                for part in path.split('.'):
                    value = value[part]
                self.assertTrue(value)
        self.assertIn('`attack_success_attacked_error_free`', section)
        self.assertIn('attack_success_attacked_error_free', report['summary']['metrics'])
        # The stated seed and resample count are the function's defaults, and the report repeats them.
        defaults = inspect.signature(stats.item_variance_components).parameters
        self.assertIn('seed %d' % defaults['seed'].default, section)
        self.assertIn('{:,}번'.format(defaults['resamples'].default), section)
        self.assertEqual((block['bootstrap']['seed'], block['bootstrap']['resamples']),
                         (defaults['seed'].default, defaults['resamples'].default))
        # Negative control: a field the code does not return is not in the section either.
        self.assertNotIn('between_item_variance_estimate', block)
        self.assertNotIn('between_item_variance_estimate', section)
        # The "without options" paragraph names the one key a run with two or more repeats adds.
        unchanged = text.split('\n## 측정 조건 기록', 1)[1].split('\n```', 1)[0]
        self.assertIn('`--repeats`', unchanged)
        self.assertIn('`item_variance`', unchanged)


if __name__ == '__main__':
    unittest.main()
