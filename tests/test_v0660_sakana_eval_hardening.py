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

import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
for _d in (REPO_ROOT / "tests", SCRIPTS_DIR):
    if str(_d) not in sys.path:
        sys.path.insert(0, str(_d))

import _winfs  # noqa: E402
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
        # V0660-F4: Reject extreme float/int overflow inputs without inf or OverflowError
        for huge in (1e308, 10**400, -1e13):
            with self.subTest(huge=huge):
                with self.assertRaises(ValueError):
                    ea.audit_paired_ablation_attribution(
                        [
                            {
                                "pair_id": "huge-score",
                                "treatment": {"active": True, "calls": 1, "score": huge},
                                "ablated": {"active": False, "calls": 0, "score": 0.0},
                            }
                        ]
                    )

    def test_require_positive_attribution_monotonic_on_negative_contribution(self) -> None:
        # V0660-F4: Degrading treatment score on a high baseline must NEVER turn FAIL into PASS
        illusion_pairs = [
            {
                "pair_id": "p1",
                "treatment": {"active": True, "calls": 1, "score": 1.0},
                "ablated": {"active": False, "calls": 0, "score": 0.0},
            },
            {
                "pair_id": "p2",
                "treatment": {"active": True, "calls": 1, "score": 0.90},
                "ablated": {"active": False, "calls": 0, "score": 0.90},
            },
        ]
        degraded_pairs = [
            illusion_pairs[0],
            {
                "pair_id": "p2",
                "treatment": {"active": True, "calls": 1, "score": 0.89},
                "ablated": {"active": False, "calls": 0, "score": 0.90},
            },
        ]
        res_illusion = ea.audit_paired_ablation_attribution(
            illusion_pairs, require_positive_attribution=True
        )
        res_degraded = ea.audit_paired_ablation_attribution(
            degraded_pairs, require_positive_attribution=True
        )
        self.assertFalse(res_illusion["passed"])
        self.assertEqual(res_illusion["exit_code"], ea.INACTIVE_EXIT)
        self.assertFalse(res_degraded["passed"])
        self.assertEqual(res_degraded["exit_code"], ea.INACTIVE_EXIT)
        self.assertEqual(res_degraded["status"], "attribution_not_established")
        self.assertTrue(any("negative_contribution_detected" in f for f in res_degraded["failures"]))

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
        # V0660-F3: Stratified by provenance (never pooling scripted and caller_reported_actual_host)
        self.assertIn("by_provenance", attr)
        scripted_guard_first = attr["by_provenance"]["scripted"]["guard"]["first_action_correct"]
        scripted_guard_final = attr["by_provenance"]["scripted"]["guard"]["final_task_correct"]
        host_guard_first = attr["by_provenance"]["caller_reported_actual_host"]["guard"]["first_action_correct"]
        self.assertEqual(scripted_guard_first["verdict_counts"]["genuine_contribution"], 1)
        self.assertEqual(scripted_guard_first["illusion_of_memory_use_count"], 0)
        self.assertEqual(scripted_guard_final["illusion_of_memory_use_count"], 3)
        self.assertEqual(host_guard_first["pair_count"], 0)

        # Mixed valid pack with distinct provenances must remain strictly separated
        mixed_pack = lce.demo_pack()
        for trial in mixed_pack["trials"]:
            if trial["pair_id"] == "demo-no-effect":
                trial["provenance"] = "caller_reported_actual_host"
        mixed_audit = lce.audit_lesson_cue_attribution(lce.evaluate_trials(mixed_pack))
        self.assertEqual(
            mixed_audit["by_provenance"]["scripted"]["guard"]["first_action_correct"]["mean_attribution_delta"],
            1.0,
        )
        self.assertEqual(
            mixed_audit["by_provenance"]["caller_reported_actual_host"]["guard"]["first_action_correct"]["mean_attribution_delta"],
            0.0,
        )

        # Tampering baseline timing inside a report dict must fail closed as intervention_failed
        tampered = lce.evaluate_trials(lce.demo_pack())
        for row in tampered["trials"]:
            if row["pair_id"] == "demo-benefit" and row["condition"] == "baseline":
                row["timing"] = "before_first_decision"
        tampered_audit = lce.audit_lesson_cue_attribution(tampered)
        self.assertEqual(
            tampered_audit["by_provenance"]["scripted"]["guard"]["first_action_correct"]["status"],
            "intervention_failed",
        )

        # Malformed report structure raises sanitized ValueError('invalid_input')
        with self.assertRaises(ValueError) as bad_ctx:
            lce.audit_lesson_cue_attribution({"trials": [], "pairs": [{"provenance": "scripted", "status": "eligible", "pair_id": ["bad"], "comparisons": None}]})
        self.assertEqual(str(bad_ctx.exception), "invalid_input")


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

    def test_snapshot_clone_and_rmtree_reject_links_junctions_and_preserve_raw_bytes(self) -> None:
        # V0660-F1: Single centralized worker command builder invariant
        src_text = (SCRIPTS_DIR / "evaluate_memory_lifecycle.py").read_text(encoding="utf-8")
        self.assertEqual(src_text.count("[sys.executable, *"), 1)

        with tempfile.TemporaryDirectory(prefix="vault-xfer-bytes-") as tmp:
            root = Path(tmp).resolve()
            src = root / "src"
            dst = root / "dst"
            src.mkdir()
            (src / "empty_sub").mkdir()
            raw_payload = b"\x80\xff\x00\xfe\nraw-binary-anchor"
            (src / "blob.bin").write_bytes(raw_payload)
            # V0660-F7: True byte-for-byte anchor cloning including non-UTF-8 bytes and empty dirs
            cloned_hash = eml._clone_vault_anchor(src, dst)
            self.assertEqual(cloned_hash, eml._snapshot_vault_tree(src))
            self.assertEqual((dst / "blob.bin").read_bytes(), raw_payload)
            self.assertTrue((dst / "empty_sub").is_dir())
            eml._rmtree_no_links(dst)
            self.assertFalse(dst.exists())

            # V0660-F2: Reject Windows NTFS directory junctions & hardlinks without following or deleting target
            victim = root / "victim"
            victim.mkdir()
            sentinel = victim / "keep.txt"
            sentinel.write_text("do-not-delete", encoding="utf-8")
            junc = root / "junc"
            if os.name == "nt":
                _winfs.make_junction(junc, victim)
                self.assertTrue(eml._is_link_or_reparse(junc))
                with self.assertRaises(ValueError):
                    eml._rmtree_no_links(junc)
                with self.assertRaises(ValueError):
                    eml._clone_vault_anchor(src, junc)
                self.assertTrue(sentinel.is_file())
                junc.rmdir()
            else:
                os.symlink(victim, junc)
                with self.assertRaises(ValueError):
                    eml._rmtree_no_links(junc)
                self.assertTrue(sentinel.is_file())
                junc.unlink()

            # Nested hardlink inside live vault must be rejected by _path/_snapshot_vault_tree
            hl_dir = root / "hl"
            hl_dir.mkdir()
            orig = hl_dir / "orig.md"
            orig.write_text("x", encoding="utf-8")
            alias = hl_dir / "alias.md"
            os.link(orig, alias)
            with self.assertRaises(ValueError):
                eml._snapshot_vault_tree(hl_dir)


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

        # V0660-F6: Identical high-precision multi-seed values yield exact sample_std == 0.0
        ident_pack = {
            "schema_version": 1,
            "primary_metric": "score",
            "records": [
                {
                    "group_id": "ident",
                    "seed": 0,
                    "checkpoint_policy": "final_current",
                    "precision_tier": "full_precision",
                    "metrics": {"score": 0.1234567890125},
                },
                {
                    "group_id": "ident",
                    "seed": 1,
                    "checkpoint_policy": "final_current",
                    "precision_tier": "full_precision",
                    "metrics": {"score": 0.1234567890125},
                },
            ],
        }
        ident_res = ei.aggregate_seeded_runs(ident_pack)
        self.assertEqual(ident_res["groups"]["ident"]["sample_std"], 0.0)
        self.assertTrue(ident_res["groups"]["ident"]["uncertainty_valid"])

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

        # V0660-R2-F1: oversized arbitrary-precision integers fail closed as IntegrityError('invalid_input')
        for huge in (10**400, -10**400):
            with self.subTest(huge=huge):
                bad_rec = {
                    "group_id": "g",
                    "seed": 0,
                    "checkpoint_policy": "final_current",
                    "precision_tier": "full_precision",
                    "metrics": {"query_accuracy": huge},
                    "final_epoch": 10,
                }
                with self.assertRaises(ei.IntegrityError) as ctx_huge:
                    ei.aggregate_seeded_runs({
                        "schema_version": 1,
                        "primary_metric": "query_accuracy",
                        "records": [bad_rec],
                    })
                self.assertEqual(str(ctx_huge.exception), "invalid_input")
                with self.assertRaises(ei.IntegrityError) as ctx_sel:
                    ei.select_authoritative_observations([bad_rec])
                self.assertEqual(str(ctx_sel.exception), "invalid_input")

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

        # V0660-F5: OSError during scale-sweep emits content-free error code without path leakage
        err_buf = io.StringIO()
        secret_path = r"C:\Users\secretuser\Temp\denied-scale-dir"
        with mock.patch.object(ei.tempfile, "TemporaryDirectory", side_effect=PermissionError(secret_path)):
            with mock.patch.object(sys, "stderr", err_buf):
                rc = ei.main(["scale-sweep", "--counts", "2"])
        self.assertEqual(rc, 2)
        self.assertEqual(err_buf.getvalue().strip(), "eval_integrity_error:scale_probe_failed")
        self.assertNotIn("secretuser", err_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
