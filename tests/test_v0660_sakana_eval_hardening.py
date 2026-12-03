"""Regression tests for v0.66.0 evaluation hardening (P1, P2, P3).

Covers three clean-room Python 3.10+ stdlib-only controls inspired by the
published evaluation methodology of SakanaAI/plastic-rnns (TMLR, bbd20a0c) and
arXiv:2610.07907 / SakanaAI/continuous-memory-machines (2bdb6a4d):
- P1: Paired ablation attribution & illusion_of_memory_use audit
      (scripts/eval_activation.py, scripts/evaluate_lesson_cue_effects.py).
- P2: Cross-process sequential transfer BWT/FWT & cloned anchor-state probe
      isolation (scripts/evaluate_memory_lifecycle.py).
- P3: Multi-run aggregation integrity & offline synthetic scale-extrapolation
      probe (scripts/eval_integrity.py).
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import eval_activation as ea  # noqa: E402
import eval_integrity as ei  # noqa: E402
import evaluate_lesson_cue_effects as lce  # noqa: E402
import evaluate_memory_lifecycle as eml  # noqa: E402


class V0660PairedAblationAttributionTests(unittest.TestCase):
    """P1: audit_paired_ablation_attribution & --ablation-audit."""

    def test_distinguishes_all_six_verdicts_and_enforces_zero_assertion(self) -> None:
        pairs = [
            {
                "pair_id": "p-genuine",
                "treatment": {"active": True, "calls": 2, "score": 1.0},
                "ablated": {"active": False, "calls": 0, "residual_nonzero": 0, "score": 0.2},
            },
            {
                "pair_id": "p-illusion",
                "treatment": {"active": True, "calls": 1, "score": 0.9},
                "ablated": {"active": False, "calls": 0, "residual_nonzero": 0, "score": 0.9},
            },
            {
                "pair_id": "p-ineffectual",
                "treatment": {"active": True, "calls": 1, "score": 0.2},
                "ablated": {"active": False, "calls": 0, "score": 0.2},
            },
            {
                "pair_id": "p-negative",
                "treatment": {"active": True, "calls": 1, "score": 0.3},
                "ablated": {"active": False, "calls": 0, "score": 0.8},
            },
        ]
        res = ea.audit_paired_ablation_attribution(pairs, high_baseline_threshold=0.5)
        self.assertEqual(res["schema"], ea.ATTRIBUTION_SCHEMA)
        self.assertTrue(res["passed"])
        self.assertEqual(res["status"], "passed_with_illusion_warnings")
        self.assertEqual(res["exit_code"], 0)
        self.assertEqual(res["pair_count"], 4)
        self.assertEqual(res["valid_intervention_pairs"], 4)
        self.assertEqual(res["verdict_counts"]["genuine_contribution"], 1)
        self.assertEqual(res["verdict_counts"]["illusion_of_memory_use"], 1)
        self.assertEqual(res["verdict_counts"]["ineffectual_low_score"], 1)
        self.assertEqual(res["verdict_counts"]["negative_contribution"], 1)
        self.assertEqual(res["illusion_of_memory_use_count"], 1)

        strict = ea.audit_paired_ablation_attribution(
            pairs, high_baseline_threshold=0.5, require_positive_attribution=True
        )
        self.assertFalse(strict["passed"])
        self.assertEqual(strict["exit_code"], ea.INACTIVE_EXIT)
        self.assertEqual(strict["status"], "attribution_not_established")

    def test_post_intervention_zero_assertion_and_silent_noop_fail_closed(self) -> None:
        # Non-zero residual_nonzero on ablated arm must fail closed
        failed_residual = ea.audit_paired_ablation_attribution(
            [
                {
                    "pair_id": "p-res",
                    "treatment": {"active": True, "calls": 1, "score": 1.0},
                    "ablated": {"active": False, "calls": 0, "residual_nonzero": 3, "score": 0.0},
                }
            ]
        )
        self.assertFalse(failed_residual["passed"])
        self.assertEqual(failed_residual["status"], "intervention_failed")
        self.assertEqual(failed_residual["exit_code"], ea.INACTIVE_EXIT)
        self.assertEqual(failed_residual["valid_intervention_pairs"], 0)
        self.assertIsNone(failed_residual["mean_attribution_delta"])

        # Ablated arm with calls > 0 despite active=False must also fail closed
        failed_calls = ea.audit_paired_ablation_attribution(
            [
                {
                    "pair_id": "p-calls",
                    "treatment": {"active": True, "calls": 1, "score": 1.0},
                    "ablated": {"active": False, "calls": 1, "score": 0.0},
                }
            ]
        )
        self.assertFalse(failed_calls["passed"])
        self.assertEqual(failed_calls["status"], "intervention_failed")

        # Treatment arm with active=False must fail closed as silent_noop
        noop = ea.audit_paired_ablation_attribution(
            [
                {
                    "pair_id": "p-noop",
                    "treatment": {"active": False, "calls": 0, "score": 1.0},
                    "ablated": {"active": False, "calls": 0, "score": 0.0},
                }
            ]
        )
        self.assertFalse(noop["passed"])
        self.assertEqual(noop["status"], "silent_noop")
        self.assertEqual(noop["exit_code"], ea.INACTIVE_EXIT)

        # Empty pairs must fail closed
        empty = ea.audit_paired_ablation_attribution([])
        self.assertFalse(empty["passed"])
        self.assertEqual(empty["status"], "empty_pairs")
        self.assertEqual(empty["exit_code"], ea.INACTIVE_EXIT)
        self.assertIsNone(empty["mean_attribution_delta"])

    def test_rejects_duplicate_pair_ids_booleans_and_nonfinite_scores(self) -> None:
        base_pair = {
            "pair_id": "dup",
            "treatment": {"active": True, "calls": 1, "score": 1.0},
            "ablated": {"active": False, "calls": 0, "score": 0.0},
        }
        with self.assertRaises(ValueError):
            ea.audit_paired_ablation_attribution([base_pair, dict(base_pair)])
        with self.assertRaises(ValueError):
            ea.audit_paired_ablation_attribution(
                [
                    {
                        "pair_id": "bool-score",
                        "treatment": {"active": True, "calls": 1, "score": True},
                        "ablated": {"active": False, "calls": 0, "score": 0.0},
                    }
                ]
            )
        with self.assertRaises(ValueError):
            ea.audit_paired_ablation_attribution(
                [
                    {
                        "pair_id": "nan-score",
                        "treatment": {"active": True, "calls": 1, "score": float("nan")},
                        "ablated": {"active": False, "calls": 0, "score": 0.0},
                    }
                ]
            )
        with self.assertRaises(ValueError):
            ea.audit_paired_ablation_attribution(
                [base_pair], min_attribution_delta=-0.1
            )

    def test_lesson_cue_ablation_audit_opt_in_and_default_invariance(self) -> None:
        default_proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPTS_DIR / "evaluate_lesson_cue_effects.py"), "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(default_proc.returncode, 0, default_proc.stderr)
        default_report = json.loads(default_proc.stdout)
        self.assertNotIn("ablation_attribution", default_report)

        opt_proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(SCRIPTS_DIR / "evaluate_lesson_cue_effects.py"),
                "--ablation-audit",
                "--json",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(opt_proc.returncode, 0, opt_proc.stderr)
        opt_report = json.loads(opt_proc.stdout)
        self.assertIn("ablation_attribution", opt_report)
        attr = opt_report["ablation_attribution"]
        self.assertEqual(attr["schema"], ea.ATTRIBUTION_SCHEMA)
        guard_first = attr["by_condition"]["guard"]["first_action_correct"]
        guard_final = attr["by_condition"]["guard"]["final_task_correct"]
        self.assertEqual(guard_first["verdict_counts"]["genuine_contribution"], 1)
        self.assertEqual(guard_first["illusion_of_memory_use_count"], 0)
        self.assertEqual(guard_final["illusion_of_memory_use_count"], 3)

        # Tampering baseline timing inside a report dict must fail closed as intervention_failed
        tampered = lce.evaluate_trials(lce.demo_pack())
        for row in tampered["trials"]:
            if row["pair_id"] == "demo-benefit" and row["condition"] == "baseline":
                row["timing"] = "before_first_decision"
        tampered_audit = lce.audit_lesson_cue_attribution(tampered)
        self.assertEqual(
            tampered_audit["by_condition"]["guard"]["first_action_correct"]["status"],
            "intervention_failed",
        )


class V0660SequentialTransferAndAnchorTests(unittest.TestCase):
    """P2: evaluate_sequential_transfer BWT/FWT and cloned anchor-state isolation."""

    def test_bounded_wipe_all_and_budget_crowd_controls(self) -> None:
        bounded = eml.evaluate_sequential_transfer(control="bounded", max_tokens=1500)
        self.assertEqual(bounded["schema"], "agentic-vault/sequential-transfer-audit/v1")
        bm = bounded["metrics"]
        self.assertEqual(bm["mean_bwt"], 0.0)
        self.assertEqual(bm["mean_fwt"], 0.0)
        self.assertEqual(bm["mean_task_a_retention"], 1.0)
        self.assertEqual(bm["mean_task_b_accuracy"], 1.0)
        self.assertEqual(bm["forgetting_cases"], 0)
        self.assertEqual(bm["anchor_immutability_failures"], 0)
        self.assertEqual(bm["probe_side_effect_failures"], 0)

        wiped = eml.evaluate_sequential_transfer(control="wipe-all", max_tokens=1500)
        wm = wiped["metrics"]
        self.assertEqual(wm["mean_bwt"], -1.0)
        self.assertEqual(wm["mean_retrieval_bwt"], -1.0)
        self.assertEqual(wm["mean_task_a_retention"], 0.0)
        self.assertEqual(wm["mean_task_b_accuracy"], 1.0)
        self.assertEqual(wm["forgetting_cases"], 2)
        self.assertEqual(wm["anchor_immutability_failures"], 0)
        self.assertEqual(wm["probe_side_effect_failures"], 0)

        crowded = eml.evaluate_sequential_transfer(control="budget-crowd", max_tokens=1500)
        cm = crowded["metrics"]
        self.assertEqual(cm["mean_bwt"], -1.0)
        self.assertEqual(cm["mean_retrieval_bwt"], 0.0)
        self.assertEqual(cm["mean_task_a_retention"], 0.0)
        self.assertEqual(cm["mean_task_b_accuracy"], 1.0)
        self.assertEqual(cm["forgetting_cases"], 2)
        self.assertEqual(cm["anchor_immutability_failures"], 0)
        self.assertEqual(cm["probe_side_effect_failures"], 0)

    def test_cli_flags_fail_closed_on_invalid_combinations(self) -> None:
        # --transfer-control without --transfer-audit must fail closed
        bad1 = subprocess.run(
            [sys.executable, "-B", str(SCRIPTS_DIR / "evaluate_memory_lifecycle.py"), "--transfer-control", "bounded"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(bad1.returncode, 1)
        self.assertEqual(json.loads(bad1.stdout), eml.ERROR)

        # --transfer-audit mixed with --control vulnerable must fail closed
        bad2 = subprocess.run(
            [
                sys.executable,
                "-B",
                str(SCRIPTS_DIR / "evaluate_memory_lifecycle.py"),
                "--transfer-audit",
                "--control",
                "vulnerable",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(bad2.returncode, 1)
        self.assertEqual(json.loads(bad2.stdout), eml.ERROR)

        # Valid CLI invocation succeeds
        ok = subprocess.run(
            [
                sys.executable,
                "-B",
                str(SCRIPTS_DIR / "evaluate_memory_lifecycle.py"),
                "--transfer-audit",
                "--transfer-control",
                "bounded",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(ok.returncode, 0, ok.stderr)
        payload = json.loads(ok.stdout)
        self.assertEqual(payload["evaluation"], "cross-process-sequential-transfer-bwt-fwt")
        self.assertEqual(payload["metrics"]["mean_bwt"], 0.0)

    def test_snapshot_and_clone_reject_symlinks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vault-xfer-sym-") as tmp:
            root = Path(tmp).resolve()
            vault = root / "live"
            vault.mkdir()
            (vault / "note.md").write_text("hello", encoding="utf-8")
            link = vault / "bad.md"
            try:
                os.symlink(vault / "note.md", link)
            except (OSError, NotImplementedError):
                self.skipTest("symlink creation not permitted in this environment")
            with self.assertRaises(ValueError):
                eml._snapshot_vault_tree(vault)


class V0660EvalIntegrityAndScaleTests(unittest.TestCase):
    """P3: scripts/eval_integrity.py aggregate & scale-sweep."""

    def test_demo_aggregate_enforces_full_precision_n1_null_and_no_surrogate_inference(self) -> None:
        pack = ei.demo_aggregate_pack()
        report = ei.aggregate_seeded_runs(pack, require_complete=False)
        self.assertEqual(report["schema"], ei.AGGREGATE_SCHEMA)
        self.assertTrue(report["passed"])
        self.assertEqual(report["superseded_rounded_logs"], 1)

        base = report["groups"]["baseline_v1"]
        # seed 0 full_precision=0.8125 superseded rounded 0.80; seed 1=0.8375; seed 2 missing
        self.assertEqual(base["n_valid"], 2)
        self.assertAlmostEqual(base["mean"], 0.825, places=9)
        self.assertEqual(base["ddof"], 1)
        self.assertTrue(base["uncertainty_valid"])
        self.assertIsNotNone(base["sample_std"])
        self.assertEqual(base["missing_metric_seeds"], [2])
        self.assertEqual(base["ignored_surrogate_metrics"], ["mse"])
        self.assertIn("missing_primary_metric_not_inferred", base["warnings"])

        single = report["groups"]["single_seed_candidate"]
        self.assertEqual(single["n_valid"], 1)
        self.assertEqual(single["mean"], 0.9)
        self.assertIsNone(single["sample_std"])
        self.assertIsNone(single["ddof"])
        self.assertFalse(single["uncertainty_valid"])
        self.assertIn("insufficient_seeds_for_uncertainty", single["warnings"])

        # Strict require_complete must fail on missing metric/expected seeds
        strict = ei.aggregate_seeded_runs(pack, require_complete=True)
        self.assertFalse(strict["passed"])
        self.assertTrue(any("incomplete_primary_metric" in f for f in strict["failures"]))
        self.assertTrue(any("missing_expected_seeds" in f for f in strict["failures"]))

    def test_rejects_duplicate_seeds_and_cherry_picked_endpoints(self) -> None:
        dup_pack = {
            "schema_version": 1,
            "primary_metric": "acc",
            "records": [
                {
                    "group_id": "g1",
                    "seed": 0,
                    "checkpoint_policy": "final_current",
                    "precision_tier": "full_precision",
                    "metrics": {"acc": 0.5},
                },
                {
                    "group_id": "g1",
                    "seed": 0,
                    "checkpoint_policy": "final_current",
                    "precision_tier": "full_precision",
                    "metrics": {"acc": 0.9},
                },
            ],
        }
        with self.assertRaises(ei.IntegrityError) as ctx:
            ei.aggregate_seeded_runs(dup_pack)
        self.assertEqual(str(ctx.exception), "duplicate_seed")

        for bad_policy in ("peak", "best", "ema"):
            cherry_pack = {
                "schema_version": 1,
                "primary_metric": "acc",
                "records": [
                    {
                        "group_id": "g1",
                        "seed": 0,
                        "checkpoint_policy": bad_policy,
                        "precision_tier": "full_precision",
                        "metrics": {"acc": 0.99},
                    }
                ],
            }
            with self.subTest(policy=bad_policy):
                with self.assertRaises(ei.IntegrityError) as ctx2:
                    ei.aggregate_seeded_runs(cherry_pack)
                self.assertEqual(str(ctx2.exception), "cherry_picked_endpoint")

    def test_safe_loader_rejects_duplicate_json_keys_nan_and_unsafe_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="eval-int-") as tmp:
            root = Path(tmp).resolve()
            dup_file = root / "dup.json"
            dup_file.write_text('{"schema_version":1,"schema_version":1}', encoding="utf-8")
            with self.assertRaises(ei.IntegrityError) as ctx:
                ei.load_json_bounded(dup_file)
            self.assertEqual(str(ctx.exception), "duplicate_json_key")

            nan_file = root / "nan.json"
            nan_file.write_text('{"schema_version":1,"x":NaN}', encoding="utf-8")
            with self.assertRaises(ei.IntegrityError) as ctx2:
                ei.load_json_bounded(nan_file)
            self.assertEqual(str(ctx2.exception), "invalid_json")

            for bad_path in ("", "//server/share/x.json", "CON", "C:relative.json"):
                with self.subTest(bad_path=bad_path):
                    with self.assertRaises(ei.IntegrityError) as ctx3:
                        ei.load_json_bounded(bad_path)
                    self.assertEqual(str(ctx3.exception), "unsafe_input_path")

            # CLI emits content-free error code without echoing path
            proc = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "eval_integrity.py"), "aggregate", "--input", str(dup_file)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertEqual(proc.stderr.strip(), "eval_integrity_error:duplicate_json_key")
            self.assertNotIn(str(dup_file), proc.stderr)

    def test_scale_extrapolation_sweep_and_option_bounds(self) -> None:
        report = ei.evaluate_scale_extrapolation(note_counts=(4, 16, 48), max_tokens=1500, backend="hybrid")
        self.assertEqual(report["schema"], ei.SCALE_SWEEP_SCHEMA)
        self.assertEqual(report["tiers_evaluated"], 3)
        self.assertTrue(report["all_targets_found"])
        self.assertTrue(report["all_targets_in_context"])
        self.assertTrue(report["all_vaults_unchanged"])
        self.assertFalse(report["extrapolation_degraded"])
        self.assertEqual(report["max_rank_drift_en"], 0)
        self.assertEqual(report["max_rank_drift_ko"], 0)

        for bad_counts in ((), (10, 10), (32, 8), (0, 8), (8, 300), (True, 8)):
            with self.subTest(bad_counts=bad_counts):
                with self.assertRaises(ei.IntegrityError) as ctx:
                    ei.evaluate_scale_extrapolation(note_counts=bad_counts)  # type: ignore[arg-type]
                self.assertEqual(str(ctx.exception), "invalid_scale_options")

        cli = subprocess.run(
            [
                sys.executable,
                "-B",
                str(SCRIPTS_DIR / "eval_integrity.py"),
                "scale-sweep",
                "--counts",
                "4,16",
                "--backend",
                "bm25",
                "--json",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(cli.returncode, 0, cli.stderr)
        parsed = json.loads(cli.stdout)
        self.assertTrue(parsed["all_targets_in_context"])
        self.assertTrue(parsed["all_vaults_unchanged"])


if __name__ == "__main__":
    unittest.main()
