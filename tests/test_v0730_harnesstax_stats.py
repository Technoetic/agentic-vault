"""Unit tests for v0.73.0 HarnessTax statistics in scripts/eval_stats.py."""
from __future__ import annotations

import importlib.util
import math
from pathlib import Path
import unittest


REPO_ROOT = Path(__file__).resolve().parents[1]
STATS_PATH = REPO_ROOT / "scripts" / "eval_stats.py"


def _load_stats():
    spec = importlib.util.spec_from_file_location("agentic_vault_v0730_eval_stats_test", STATS_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PairedTostEquivalenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.stats = _load_stats()

    def test_equivalent_success_releases_harness_tax_and_is_deterministic(self) -> None:
        # 20 tasks: nearly identical success (+0.01 mean gap, tight variance)
        # while improved costs 2.1x baseline (HarnessTax Table 2 style).
        baseline = [1.0, 0.0, 1.0, 1.0, 0.0] * 4
        improved = [1.0, 0.0, 1.0, 1.0, 0.0] * 4
        improved[1] = 0.2  # mean delta = +0.01, well inside +-0.10
        base_costs = [1.0 + 0.1 * (i % 5) for i in range(20)]
        imp_costs = [2.1 * c for c in base_costs]

        first = self.stats.paired_tost_equivalence(
            baseline, improved, margin=0.10, alpha=0.05, resamples=1000, seed=1707,
            baseline_costs=base_costs, improved_costs=imp_costs,
        )
        second = self.stats.paired_tost_equivalence(
            baseline, improved, margin=0.10, alpha=0.05, resamples=1000, seed=1707,
            baseline_costs=base_costs, improved_costs=imp_costs,
        )
        self.assertEqual(first, second)
        self.assertEqual(first["schema"], "agentic-vault/tost-equivalence/v1")
        self.assertEqual(first["ci_level"], 0.9)
        self.assertTrue(first["equivalent"])
        self.assertEqual(first["status"], "equivalent")
        self.assertGreater(first["ci_low"], -0.10)
        self.assertLess(first["ci_high"], 0.10)
        self.assertEqual(first["caveat"], "descriptive_only_never_gate")

        cc = first["cost_comparison"]
        self.assertAlmostEqual(cc["raw_cost_ratio"], 2.1, places=12)
        self.assertAlmostEqual(cc["expensive_over_cheaper_ratio"], 2.1, places=12)
        self.assertEqual(cc["more_expensive_arm"], "improved")
        self.assertEqual(cc["harness_tax_status"], "computed")
        self.assertAlmostEqual(cc["harness_tax"], 2.1, places=12)
        self.assertEqual(cc["ratio_ci_status"], "computed")
        self.assertAlmostEqual(cc["raw_cost_ratio_ci_low"], 2.1, places=12)
        self.assertAlmostEqual(cc["raw_cost_ratio_ci_high"], 2.1, places=12)

    def test_non_equivalent_success_withholds_harness_tax(self) -> None:
        # Large uncertain gap (e.g. +0.15) crosses margin 0.10 -> not equivalent -> tax withheld.
        baseline = [0.0, 0.0, 0.0, 1.0, 1.0, 1.0, 0.0, 1.0, 0.0, 1.0]
        improved = [1.0, 1.0, 0.0, 1.0, 1.0, 1.0, 0.0, 1.0, 0.0, 1.0]
        base_costs = [1.0] * 10
        imp_costs = [3.0] * 10

        res = self.stats.paired_tost_equivalence(
            baseline, improved, margin=0.10, alpha=0.05, resamples=1000, seed=42,
            baseline_costs=base_costs, improved_costs=imp_costs,
        )
        self.assertFalse(res["equivalent"])
        self.assertEqual(res["status"], "not_equivalent")
        cc = res["cost_comparison"]
        self.assertAlmostEqual(cc["expensive_over_cheaper_ratio"], 3.0, places=12)
        self.assertIsNone(cc["harness_tax"])
        self.assertEqual(cc["harness_tax_status"], "withheld_not_equivalent")

    def test_baseline_more_expensive_reports_symmetric_expensive_over_cheaper_tax(self) -> None:
        baseline = [0.5] * 10
        improved = [0.5] * 10
        res = self.stats.paired_tost_equivalence(
            baseline, improved, margin=0.05, alpha=0.05, resamples=400, seed=7,
            baseline_costs=[4.0] * 10, improved_costs=[1.0] * 10,
        )
        self.assertTrue(res["equivalent"])
        cc = res["cost_comparison"]
        self.assertEqual(cc["more_expensive_arm"], "baseline")
        self.assertAlmostEqual(cc["raw_cost_ratio"], 0.25, places=12)
        self.assertAlmostEqual(cc["harness_tax"], 4.0, places=12)

    def test_zero_cost_withholds_tax_and_zero_denom_withholds_ratio_ci(self) -> None:
        baseline = [1.0] * 8
        improved = [1.0] * 8
        res_zero = self.stats.paired_tost_equivalence(
            baseline, improved, margin=0.10, resamples=300,
            baseline_costs=[0.0] * 8, improved_costs=[2.0] * 8,
        )
        self.assertTrue(res_zero["equivalent"])
        self.assertIsNone(res_zero["cost_comparison"]["harness_tax"])
        self.assertEqual(res_zero["cost_comparison"]["harness_tax_status"], "withheld_zero_cost")
        self.assertEqual(res_zero["cost_comparison"]["ratio_ci_status"], "zero_denominator_resample")

        # Mostly zero baseline costs trigger zero-denominator bootstrap resamples
        res_sparse = self.stats.paired_tost_equivalence(
            baseline, improved, margin=0.10, resamples=500, seed=11,
            baseline_costs=[1.0] + [0.0] * 7, improved_costs=[2.0] * 8,
        )
        self.assertEqual(res_sparse["cost_comparison"]["ratio_ci_status"], "zero_denominator_resample")
        self.assertIsNone(res_sparse["cost_comparison"]["raw_cost_ratio_ci_low"])
        self.assertIsNotNone(res_sparse["cost_comparison"]["harness_tax"])

    def test_empty_pairs_and_validation(self) -> None:
        empty = self.stats.paired_tost_equivalence([], [], baseline_costs=[], improved_costs=[])
        self.assertEqual(empty["paired_count"], 0)
        self.assertFalse(empty["equivalent"])
        self.assertEqual(empty["status"], "empty_pairs")
        self.assertEqual(empty["cost_comparison"]["harness_tax_status"], "withheld_empty")

        no_costs = self.stats.paired_tost_equivalence([1.0, 0.0], [1.0, 0.0], resamples=200)
        self.assertNotIn("cost_comparison", no_costs)

        for kwargs in (
            dict(margin=0.0),
            dict(margin=-0.1),
            dict(margin=math.nan),
            dict(margin=True),
            dict(alpha=0.0),
            dict(alpha=0.25),
            dict(alpha=0.5),
            dict(alpha=1),
            dict(resamples=50),
            dict(resamples=20001),
            dict(seed=True),
            dict(baseline_costs=[1.0, 1.0]),
            dict(improved_costs=[1.0, 1.0]),
            dict(baseline_costs=[-1.0, 1.0], improved_costs=[1.0, 1.0]),
            dict(baseline_costs=[1.0], improved_costs=[1.0, 1.0]),
            dict(baseline_costs=[True, 1.0], improved_costs=[1.0, 1.0]),
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.stats.paired_tost_equivalence([0.5, 0.5], [0.5, 0.5], **kwargs)

        with self.assertRaises(ValueError):
            self.stats.paired_tost_equivalence([1e308, 1e308], [-1e308, -1e308], resamples=100)


class ParetoFrontierStabilityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.stats = _load_stats()

    def test_strict_dominance_frontier_and_resampling_stability(self) -> None:
        # Pi is cheapest with 0.70 success; Frontier is pricier with 0.90;
        # ExpensiveDominated costs more than Pi and scores worse on every task.
        arms = {
            "pi": {"costs": [1.0] * 10, "successes": [1, 1, 1, 1, 1, 1, 1, 0, 0, 0]},
            "frontier": {"costs": [4.0] * 10, "successes": [1, 1, 1, 1, 1, 1, 1, 1, 1, 0]},
            "dominated": {"costs": [2.5] * 10, "successes": [1, 1, 1, 1, 1, 0, 0, 0, 0, 0]},
        }
        first = self.stats.pareto_frontier_stability(arms, resamples=1000, seed=1707)
        second = self.stats.pareto_frontier_stability(arms, resamples=1000, seed=1707)
        self.assertEqual(first, second)
        self.assertEqual(first["schema"], "agentic-vault/pareto-stability/v1")
        self.assertEqual(first["observed_frontier"], ["frontier", "pi"])

        by_id = {row["id"]: row for row in first["arms"]}
        self.assertTrue(by_id["pi"]["on_observed_frontier"])
        self.assertEqual(by_id["pi"]["frontier_rate"], 1.0)
        self.assertTrue(by_id["frontier"]["on_observed_frontier"])
        self.assertGreater(by_id["frontier"]["frontier_rate"], 0.8)
        self.assertFalse(by_id["dominated"]["on_observed_frontier"])
        self.assertEqual(by_id["dominated"]["dominated_by_observed"], ["pi"])
        self.assertEqual(by_id["dominated"]["frontier_rate"], 0.0)

    def test_exact_ties_both_remain_on_frontier_and_direction_flags(self) -> None:
        arms = {
            "a": {"costs": [2.0, 2.0], "successes": [0.5, 0.5]},
            "b": {"costs": [2.0, 2.0], "successes": [0.5, 0.5]},
        }
        res = self.stats.pareto_frontier_stability(arms, resamples=200, seed=1)
        self.assertEqual(res["observed_frontier"], ["a", "b"])
        self.assertTrue(all(row["frontier_rate"] == 1.0 for row in res["arms"]))

        # Lower-is-better success (e.g. error rate) with maximize_success=False
        err_arms = {
            "cheap_clean": {"costs": [1.0, 1.0], "successes": [0.1, 0.1]},
            "costly_noisy": {"costs": [3.0, 3.0], "successes": [0.4, 0.4]},
        }
        err_res = self.stats.pareto_frontier_stability(
            err_arms, resamples=200, seed=1, minimize_cost=True, maximize_success=False,
        )
        self.assertEqual(err_res["observed_frontier"], ["cheap_clean"])

    def test_validation_rejects_bad_arms_and_overflow(self) -> None:
        good = {"costs": [1.0, 2.0], "successes": [0.0, 1.0]}
        for bad in (
            {},
            {"only_one": good},
            {"": good, "b": good},
            {"a": {"costs": [1.0]}, "b": good},
            {"a": {"costs": [1.0], "successes": [0.5]}, "b": good},
            {"a": {"costs": [-1.0, 2.0], "successes": [0.0, 1.0]}, "b": good},
            {"a": {"costs": [1.0, 2.0], "successes": [True, False]}, "b": good},
            {"a": {"costs": [], "successes": []}, "b": {"costs": [], "successes": []}},
            {"a": {"costs": [1.0, math.nan], "successes": [0.0, 1.0]}, "b": good},
            {1: good, "b": good},
            {"a": {"costs": [10**400, 1.0], "successes": [0.0, 1.0]}, "b": good},
            {"a": {"costs": [1.0, 2.0], "successes": [10**400, 1.0]}, "b": good},
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.stats.pareto_frontier_stability(bad, resamples=100)

        with self.assertRaises(ValueError):
            self.stats.pareto_frontier_stability(
                {"a": {"costs": [1e308, 1e308], "successes": [1.0, 1.0]}, "b": good},
                resamples=100,
            )

        for kwargs in (
            dict(baseline=[10**400, 0.0], improved=[0.0, 0.0]),
            dict(baseline=[0.0, 0.0], improved=[10**400, 0.0]),
            dict(baseline=[0.0, 0.0], improved=[0.0, 0.0], margin=10**400),
            dict(baseline=[0.0, 0.0], improved=[0.0, 0.0], baseline_costs=[10**400, 1.0], improved_costs=[1.0, 1.0]),
            dict(baseline=[0.0, 0.0], improved=[0.0, 0.0], baseline_costs=[1.0, 1.0], improved_costs=[10**400, 1.0]),
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.stats.paired_tost_equivalence(**kwargs, resamples=100)


if __name__ == "__main__":
    unittest.main()
