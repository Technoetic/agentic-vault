"""Tests for v0.85.0 config-explain provenance, doc-link/code-catalog parity, and fail-on-skip gates."""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "skills" / "agentic-vault" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
if str(REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))

import run_unittest_parallel  # noqa: E402
import vault_doctor  # noqa: E402
import vault_warning_policy  # noqa: E402
import verify_doc_code_parity  # noqa: E402

DOCTOR_SCRIPT = SCRIPTS_DIR / "vault_doctor.py"
PARITY_SCRIPT = REPO_ROOT / "scripts" / "verify_doc_code_parity.py"
RUNNER_SCRIPT = REPO_ROOT / "scripts" / "run_unittest_parallel.py"
MANIFEST_PATH = REPO_ROOT / "ci" / "test-manifest.json"
CATALOG_PATH = REPO_ROOT / "docs" / "diagnostic-codes.md"
EXPECTED_CHECKER_SHA256 = "5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f"


def _make_vault(root: Path, config: dict) -> Path:
    meta = root / "00-meta"
    meta.mkdir(parents=True, exist_ok=True)
    (meta / "vault-config.json").write_text(
        json.dumps(config, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    (meta / "hot.md").write_text("# Hot\nCurrent work.\n", encoding="utf-8")
    return root


class DoctorConfigExplainTests(unittest.TestCase):
    def test_default_output_unchanged_without_explain_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(Path(tmp), {"vault_name": "SampleVault", "hot_note": "00-meta/hot.md"})
            proc = subprocess.run(
                [sys.executable, "-B", str(DOCTOR_SCRIPT), "--vault", str(vault), "--format", "json"],
                cwd=str(REPO_ROOT),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertNotIn("config_explain", payload)

    def test_explain_config_tags_written_default_implicit_and_leaks_zero_raw_values(self) -> None:
        sentinels = [
            "SECRET_VAULT_NAME_TOKEN_9182",
            "C:/Users/secret_operator/backups/token_7741",
            "50-projects/secret_handoff_4421.md",
            "SECRET_DENY_SEGMENT_3319",
            "SECRET_SSOT_REGEX_5518",
            "SECRET_UNKNOWN_VALUE_6617",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(
                Path(tmp),
                {
                    "vault_name": sentinels[0],
                    "backup_target": sentinels[1],
                    "hot_note": "00-meta/hot.md",
                    "handoff_note": sentinels[2],
                    "hot_max_tokens": 1800,
                    "handoff_max_tokens": 3200,
                    "deny_zones": ["10-inbox/_processed", sentinels[3]],
                    "fm_exempt_zones": ["10-inbox"],
                    "ssot_facts": [{"label": sentinels[4], "pattern": sentinels[4]}],
                    "unknown_extra_key": sentinels[5],
                },
            )
            # Create the handoff note so doctor reports ok.
            handoff_path = vault / sentinels[2]
            handoff_path.parent.mkdir(parents=True, exist_ok=True)
            handoff_path.write_text("# Handoff\nDone.\n", encoding="utf-8")

            proc_json = subprocess.run(
                [
                    sys.executable, "-B", str(DOCTOR_SCRIPT),
                    "--vault", str(vault), "--format", "json", "--explain-config",
                ],
                cwd=str(REPO_ROOT),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
            )
            self.assertEqual(proc_json.returncode, 0, proc_json.stderr)
            for s in sentinels:
                self.assertNotIn(s, proc_json.stdout)

            data = json.loads(proc_json.stdout)
            exp = data["config_explain"]
            self.assertEqual(exp["schema"], vault_doctor.CONFIG_EXPLAIN_SCHEMA)
            self.assertEqual(exp["status"], "ok")
            self.assertEqual(exp["unknown_key_count"], 1)
            by_key = {row["key"]: row for row in exp["entries"]}

            self.assertEqual(by_key["hot_max_tokens"]["source"], "written")
            self.assertEqual(by_key["hot_max_tokens"]["value_summary"], "1800")
            self.assertEqual(by_key["anchor_drift_threshold"]["source"], "default")
            self.assertEqual(by_key["anchor_drift_threshold"]["value_summary"], "3")
            self.assertEqual(by_key["frontmatter_exempt_paths"]["source"], "implicit")
            self.assertEqual(by_key["frontmatter_exempt_paths"]["derived_from"], "fm_exempt_zones")
            self.assertEqual(by_key["frontmatter_exempt_paths"]["value_summary"], "count=1")
            self.assertEqual(by_key["hook.host_char_cap"]["source"], "implicit")
            self.assertEqual(by_key["hook.effective_token_budget"]["source"], "implicit")
            self.assertEqual(by_key["hook.effective_token_budget"]["value_summary"], "5000")
            self.assertEqual(by_key["warning_policy.effective_mode"]["source"], "implicit")
            self.assertEqual(by_key["warning_policy.effective_mode"]["value_summary"], "warning_only")
            self.assertEqual(
                sum(exp["counts"].values()),
                len(exp["entries"]),
            )

            # Text mode must also leak zero sentinels and align source tags in one column.
            proc_txt = subprocess.run(
                [
                    sys.executable, "-B", str(DOCTOR_SCRIPT),
                    "--vault", str(vault), "--format", "text", "--explain-config",
                ],
                cwd=str(REPO_ROOT),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
            )
            self.assertEqual(proc_txt.returncode, 0, proc_txt.stderr)
            for s in sentinels:
                self.assertNotIn(s, proc_txt.stdout)
            entry_lines = [ln for ln in proc_txt.stdout.splitlines() if ln.startswith("  ")]
            self.assertEqual(len(entry_lines), len(exp["entries"]))
            bracket_cols = {ln.index("[") for ln in entry_lines}
            self.assertEqual(len(bracket_cols), 1)

    def test_explain_config_fail_soft_on_not_vault_and_invalid_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "plain"
            empty.mkdir()
            res = vault_doctor.explain_config(empty)
            self.assertEqual(res["status"], "unavailable")
            self.assertEqual(res["reason_code"], "config_not_found")

            bad = Path(tmp) / "bad"
            (bad / "00-meta").mkdir(parents=True)
            (bad / "00-meta" / "vault-config.json").write_text("{not json", encoding="utf-8")
            res_bad = vault_doctor.explain_config(bad)
            self.assertEqual(res_bad["status"], "unavailable")
            self.assertEqual(res_bad["reason_code"], "config_json_invalid")

    def test_explain_config_flag_classified_as_cli_only_key(self) -> None:
        classified = vault_doctor._classify_unknown_config_key("explain_config", None)
        self.assertEqual(classified["code"], "cli_only_key")
        self.assertEqual(classified["cli_flag"], "--explain-config")

    def test_explain_config_bounds_dangling_symlink_and_fatal_hook_budget_consistency(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(
                Path(tmp),
                {
                    "vault_name": "BoundsVault",
                    "hot_note": "00-meta/hot.md",
                    "handoff_note": "50-projects/missing_or_unsafe.md",
                    "hot_max_tokens": 1000,
                    "handoff_max_tokens": 2000,
                    "lint_max_warnings": -5,
                    "promotion_review_sessions": 0,
                },
            )
            # Negative / non-positive optional int bounds must summarize as "invalid".
            exp = vault_doctor.explain_config(vault)
            self.assertEqual(exp["status"], "ok")
            by_key = {row["key"]: row for row in exp["entries"]}
            self.assertEqual(by_key["lint_max_warnings"]["value_summary"], "invalid")
            self.assertEqual(by_key["promotion_review_sessions"]["value_summary"], "invalid")
            self.assertEqual(
                by_key["hook.effective_token_budget"]["derived_from"],
                "handoff_note+handoff_max_tokens+hot_note+hot_max_tokens",
            )

            # Passing hook_effective_token_budget=0 (e.g., fatal section in diagnose()) must stay consistent.
            exp_fatal = vault_doctor.explain_config(vault, hook_effective_token_budget=0)
            by_fatal = {row["key"]: row for row in exp_fatal["entries"]}
            self.assertEqual(by_fatal["hook.effective_token_budget"]["value_summary"], "0")

            # Dangling/symlinked vault-config.json must report config_path_unsafe, not config_not_found.
            cfg = vault / "00-meta" / "vault-config.json"
            with mock.patch.object(vault_doctor.os.path, "lexists", return_value=True), mock.patch.object(
                vault_doctor, "resolve_note_path", side_effect=ValueError("symlink_refused")
            ):
                res_unsafe = vault_doctor.explain_config(vault)
            self.assertEqual(res_unsafe["status"], "unavailable")
            self.assertEqual(res_unsafe["reason_code"], "config_path_unsafe")

            # Real symlink test when host supports symlink creation (zero skips on any OS).
            sym_vault = Path(tmp) / "sym_vault"
            (sym_vault / "00-meta").mkdir(parents=True)
            sym_cfg = sym_vault / "00-meta" / "vault-config.json"
            try:
                os.symlink(str(Path(tmp) / "nonexistent_target.json"), str(sym_cfg))
            except OSError:
                sym_cfg = None
            if sym_cfg is not None:
                res_real = vault_doctor.explain_config(sym_vault)
                self.assertEqual(res_real["status"], "unavailable")
                self.assertEqual(res_real["reason_code"], "config_path_unsafe")
            self.assertTrue(cfg.is_file())


class DocLinksAndCodeCatalogParityTests(unittest.TestCase):
    def test_live_repo_doc_links_and_code_catalog_pass(self) -> None:
        links = verify_doc_code_parity.check_doc_links_parity(REPO_ROOT)
        self.assertTrue(links["ok"], links)
        self.assertGreater(links["docs_checked"], 60)
        self.assertGreater(links["links_checked"], 900)
        self.assertEqual(links["broken_targets"], [])
        self.assertEqual(links["broken_anchors"], [])
        self.assertEqual(links["escaped_targets"], [])

        catalog = verify_doc_code_parity.check_code_catalog_parity(REPO_ROOT)
        self.assertTrue(catalog["ok"], catalog)
        self.assertFalse(catalog["drift_detected"])
        self.assertEqual(catalog["reason"], "matched")

    def test_default_parity_gate_output_keys_unchanged(self) -> None:
        report = verify_doc_code_parity.run_parity_gate(REPO_ROOT)
        self.assertEqual(report["status"], "pass")
        self.assertNotIn("doc_links_parity", report)
        self.assertNotIn("code_catalog_parity", report)

    def test_doc_links_detects_missing_file_broken_anchor_nested_badge_and_escape(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo / "docs").mkdir(parents=True)
            (repo / "docs" / "guide.md").write_text(
                "# Guide\n\n"
                "## Compact note (`constraints_note`)\n\n"
                "## ⚠️ 한계 정직성\n\n"
                "## Duplicate\n\n"
                "## Duplicate\n",
                encoding="utf-8",
            )
            (repo / "docs" / "badge.svg").write_text("<svg/>", encoding="utf-8")
            (repo / "README.md").write_text(
                "[ok1](docs/guide.md#compact-note-constraints_note)\n"
                "[ok2](docs/guide.md#%EF%B8%8F-한계-정직성)\n"
                "[ok3](docs/guide.md#duplicate-1)\n"
                "[![badge](docs/badge.svg)](docs/guide.md#no-such-heading)\n"
                "[missing](docs/absent.md)\n"
                "[escape](../outside.md)\n"
                "```markdown\n"
                "[ignored-in-fence](docs/never-checked.md)\n"
                "```\n",
                encoding="utf-8",
            )
            res = verify_doc_code_parity.check_doc_links_parity(repo)
            self.assertFalse(res["ok"])
            self.assertEqual(len(res["broken_targets"]), 1)
            self.assertEqual(res["broken_targets"][0]["target"], "docs/absent.md")
            self.assertEqual(len(res["broken_anchors"]), 1)
            self.assertEqual(res["broken_anchors"][0]["anchor"], "no-such-heading")
            self.assertEqual(len(res["escaped_targets"]), 1)
            self.assertEqual(res["escaped_targets"][0]["target"], "../outside.md")

    def test_doc_links_commonmark_edge_cases_drive_paths_and_reparse_chains(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo / "docs" / "sub").mkdir(parents=True)
            (repo / "docs" / "my file.md").write_text("# My File\n\n## What is _this_?\n", encoding="utf-8")
            (repo / "docs" / "foo(1).md").write_text("# Paren\n", encoding="utf-8")
            (repo / "docs" / "sub" / "ok.md").write_text("# Sub\n", encoding="utf-8")
            (repo / "README.md").write_text(
                "```code```\n"
                "[single-title](docs/missing1.md 'my title')\n"
                "[angle-ok](<docs/my file.md#what-is-this>)\n"
                "[angle-bad](<docs/no such file.md>)\n"
                "[paren-ok](docs/foo(1).md?plain=1#paren)\n"
                "<a href='docs/missing2.md'>bad html</a>\n"
                "`` `[fake](docs/fake-in-double-ticks.md)` ``\n"
                "arr[0](not-a-link)\n"
                "[win-drive](C:/Windows/win.ini)\n"
                "[nul-byte](docs/ok%00.md)\n"
                "[backslash](docs\\sub\\ok.md)\n",
                encoding="utf-8",
            )
            res = verify_doc_code_parity.check_doc_links_parity(repo)
            self.assertFalse(res["ok"])
            broken_targets = sorted(r["target"] for r in res["broken_targets"])
            escaped_targets = sorted(r["target"] for r in res["escaped_targets"])
            self.assertEqual(broken_targets, ["docs/missing1.md", "docs/missing2.md", "docs/no such file.md"])
            self.assertEqual(escaped_targets, ["C:/Windows/win.ini", "docs/ok%00.md", "docs\\sub\\ok.md"])
            self.assertEqual(res["broken_anchors"], [])

            # Simulated Windows junction (FILE_ATTRIBUTE_REPARSE_POINT) on intermediate dir must be escaped.
            sub_dir = repo / "docs" / "sub"
            sub_targets = {sub_dir, sub_dir.resolve()}
            orig_lstat = os.lstat

            def _fake_lstat(p):
                if Path(p) in sub_targets:
                    return types.SimpleNamespace(st_mode=0o040755, st_file_attributes=0x400, st_size=0, st_dev=0, st_ino=0)
                return orig_lstat(p)

            (repo / "README.md").write_text("[sub](docs/sub/ok.md)\n", encoding="utf-8")
            with mock.patch.object(verify_doc_code_parity.os, "lstat", side_effect=_fake_lstat):
                res_junc = verify_doc_code_parity.check_doc_links_parity(repo)
                self.assertFalse(res_junc["ok"])
                self.assertEqual([r["target"] for r in res_junc["escaped_targets"]], ["docs/sub/ok.md"])
                with self.assertRaises(ValueError):
                    verify_doc_code_parity.write_diagnostic_code_catalog(REPO_ROOT, sub_dir / "out.md")

    def test_relative_repo_root_escapes_and_tilde_fences_work_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo / "docs").mkdir(parents=True)
            (repo / "README.md").write_text(
                "~~~bash\n"
                "echo hello\n"
                "~~~\n"
                "[escape1](../README.md)\n"
                "[escape2](../../README.md)\n"
                "[outside](../secret.txt)\n",
                encoding="utf-8",
            )
            (repo / "docs" / "a.md").write_text("[escape3](../../README.md)\n", encoding="utf-8")

            # Passing relative Path(".") must NOT clip Path(".").parent to Path(".").
            prev_cwd = os.getcwd()
            try:
                os.chdir(repo)
                res = verify_doc_code_parity.check_doc_links_parity(Path("."))
            finally:
                os.chdir(prev_cwd)
            self.assertFalse(res["ok"])
            self.assertEqual(
                sorted(r["target"] for r in res["escaped_targets"]),
                ["../../README.md", "../../README.md", "../README.md", "../secret.txt"],
            )
            self.assertEqual(res["broken_targets"], [])

            # Tilde fenced blocks must parse cleanly in _iter_fenced_blocks (no AttributeError).
            blocks = verify_doc_code_parity._iter_fenced_blocks((repo / "README.md").read_text(encoding="utf-8"))
            self.assertEqual(len(blocks), 1)
            self.assertEqual(blocks[0][1], "bash")
            self.assertEqual(blocks[0][2], [(2, "echo hello")])

    def test_code_catalog_includes_all_doctor_reasons_and_derived_audit_exceptions(self) -> None:
        data = verify_doc_code_parity.extract_diagnostic_codes(REPO_ROOT)
        for expected_reason in (
            "config_explained",
            "section_fatal",
            "section_warning",
            "context_ready",
            "context_intentionally_disabled",
            "executable_not_found",
            "current_directory_executable_refused",
            "windows_non_exe_launcher_not_run",
            "launch_failed",
            "timeout",
            "nonzero_exit",
        ):
            self.assertIn(expected_reason, data["doctor_reason_codes"])
        for expected_exc in (
            "symlink_skipped",
            "deny_zone_skipped",
            "index_note_disabled",
            "index_self",
            "retired_status:<status>",
            "exempt_folder:<top>",
        ):
            self.assertIn(expected_exc, data["derived_audit_exceptions"])

    def test_code_catalog_detects_one_char_drift_and_missing_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            copy_cat = Path(tmp) / "diagnostic-codes.md"
            rendered = verify_doc_code_parity.render_diagnostic_code_catalog(REPO_ROOT)
            copy_cat.write_text(rendered, encoding="utf-8")
            ok_res = verify_doc_code_parity.check_code_catalog_parity(REPO_ROOT, copy_cat)
            self.assertTrue(ok_res["ok"])

            copy_cat.write_text(rendered + "x", encoding="utf-8")
            drift_res = verify_doc_code_parity.check_code_catalog_parity(REPO_ROOT, copy_cat)
            self.assertFalse(drift_res["ok"])
            self.assertEqual(drift_res["reason"], "catalog_drift")
            self.assertTrue(drift_res["drift_detected"])

            missing_res = verify_doc_code_parity.check_code_catalog_parity(
                REPO_ROOT, Path(tmp) / "missing.md"
            )
            self.assertFalse(missing_res["ok"])
            self.assertEqual(missing_res["reason"], "missing_catalog")

    def test_code_catalog_cli_rejects_misused_flag(self) -> None:
        proc = subprocess.run(
            [
                sys.executable, "-B", str(PARITY_SCRIPT),
                "--repo", str(REPO_ROOT), "--code-catalog", str(CATALOG_PATH), "--json",
            ],
            cwd=str(REPO_ROOT),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(proc.returncode, 2)


class ParallelRunnerManifestAndFailOnSkipTests(unittest.TestCase):
    def test_committed_manifest_passes_check_manifest(self) -> None:
        proc = subprocess.run(
            [
                sys.executable, "-B", str(RUNNER_SCRIPT),
                "--manifest", str(MANIFEST_PATH), "--check-manifest", "--json",
            ],
            cwd=str(REPO_ROOT),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["unlisted_modules"], [])
        self.assertEqual(payload["missing_required"], [])
        self.assertGreaterEqual(payload["zero_skip_enforced_count"], 135)

    def test_validate_manifest_catches_unlisted_stale_overlap_and_env_guard(self) -> None:
        discovered = ["test_000_environment", "test_alpha", "test_beta", "test_gamma"]
        bad = {
            "schema": run_unittest_parallel.MANIFEST_SCHEMA,
            "required_modules": ["test_000_environment", "test_alpha", "test_stale"],
            "excluded_modules": {"test_alpha": "overlap", "test_missing_excl": "gone"},
            "allow_skip_modules": {
                "test_000_environment": {"reason": "forbidden", "allow_all_skipped": False},
                "test_beta": {"reason": "orphan", "allow_all_skipped": False},
            },
        }
        report = run_unittest_parallel.validate_test_manifest(bad, discovered)
        self.assertFalse(report["ok"])
        self.assertEqual(report["overlap"], ["test_alpha"])
        self.assertEqual(report["missing_required"], ["test_stale"])
        self.assertEqual(report["missing_excluded"], ["test_missing_excl"])
        self.assertEqual(report["unlisted_modules"], ["test_beta", "test_gamma"])
        self.assertIn("env_guard_cannot_allow_skip", report["guard_issues"])
        self.assertIn("test_beta", report["orphan_allow_skip"])

    def test_load_manifest_rejects_duplicate_json_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "dup.json"
            p.write_text(
                '{"schema":"agentic-vault/test-manifest/v1","required_modules":[],"required_modules":[],"excluded_modules":{},"allow_skip_modules":{}}',
                encoding="utf-8",
            )
            with self.assertRaises(run_unittest_parallel.ManifestError):
                run_unittest_parallel.load_test_manifest(p)

            p_top = Path(tmp) / "unknown_top.json"
            p_top.write_text(
                '{"schema":"agentic-vault/test-manifest/v1","required_modules":[],"excluded_modules":{},"allow_skip_modules":{},"extra":1}',
                encoding="utf-8",
            )
            with self.assertRaises(run_unittest_parallel.ManifestError):
                run_unittest_parallel.load_test_manifest(p_top)

            p_entry = Path(tmp) / "unknown_entry.json"
            p_entry.write_text(
                '{"schema":"agentic-vault/test-manifest/v1","required_modules":["test_a"],"excluded_modules":{},"allow_skip_modules":{"test_a":{"reason":"x","allow_all_skip":true}}}',
                encoding="utf-8",
            )
            with self.assertRaises(run_unittest_parallel.ManifestError):
                run_unittest_parallel.load_test_manifest(p_entry)

    def test_fail_on_skip_blocks_unexpected_and_all_skipped_modules(self) -> None:
        results = [
            {"module": "test_clean", "ran": 3, "skipped": 0},
            {"module": "test_partial_skip", "ran": 4, "skipped": 1},
            {"module": "test_all_skip", "ran": 2, "skipped": 2},
            {"module": "test_setup_mod_skip", "ran": 0, "skipped": 1},
            {"module": "test_zero_ran", "ran": 0, "skipped": 0},
        ]
        unexpected, zero_cov = run_unittest_parallel.evaluate_skip_violations(
            results, allow_skip_modules={}
        )
        self.assertEqual([r["module"] for r in unexpected], ["test_partial_skip"])
        self.assertEqual(
            [r["module"] for r in zero_cov],
            ["test_all_skip", "test_setup_mod_skip", "test_zero_ran"],
        )

        # Explicit allow_all_skipped=True permits all-skipped and setUpModule-skipped, NEVER empty (ran=0, skipped=0).
        unexpected3, zero_cov3 = run_unittest_parallel.evaluate_skip_violations(
            results,
            allow_skip_modules={
                "test_partial_skip": {"reason": "os", "allow_all_skipped": False},
                "test_all_skip": {"reason": "win-only", "allow_all_skipped": True},
                "test_setup_mod_skip": {"reason": "win-only", "allow_all_skipped": True},
                "test_zero_ran": {"reason": "win-only", "allow_all_skipped": True},
            },
        )
        self.assertEqual(unexpected3, [])
        self.assertEqual([r["module"] for r in zero_cov3], ["test_zero_ran"])

    def test_parse_counts_and_cli_guard_invariants(self) -> None:
        # Trailing text containing "Ran " after OK (skipped=2) must not reset skipped to 0.
        ran, skipped, parsed = run_unittest_parallel._parse_counts(
            "..\n----------------------------------------------------------------------\n"
            "Ran 2 tests in 0.010s\n\nOK (skipped=2)\nRan cleanup hook.\n"
        )
        self.assertTrue(parsed)
        self.assertEqual((ran, skipped), (2, 2))

        # --allow-skip-module test_000_environment must fail with exit 2 and JSON error.
        proc_env = subprocess.run(
            [
                sys.executable, "-B", str(RUNNER_SCRIPT),
                "--allow-skip-module", "test_000_environment", "--list", "--json",
            ],
            cwd=str(REPO_ROOT),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(proc_env.returncode, 2)
        self.assertEqual(json.loads(proc_env.stdout)["error"], "env_guard_cannot_allow_skip")

        # --check-manifest --modules bogus must fail with exit 2 (not exit 0).
        proc_bogus = subprocess.run(
            [
                sys.executable, "-B", str(RUNNER_SCRIPT),
                "--manifest", str(MANIFEST_PATH), "--check-manifest",
                "--modules", "test_does_not_exist_9999", "--json",
            ],
            cwd=str(REPO_ROOT),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(proc_bogus.returncode, 2)
        self.assertEqual(json.loads(proc_bogus.stdout)["error"], "unknown_test_modules")

        # --list --json must emit valid JSON list.
        proc_list = subprocess.run(
            [
                sys.executable, "-B", str(RUNNER_SCRIPT),
                "--modules", "test_000_environment", "--list", "--json",
            ],
            cwd=str(REPO_ROOT),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(proc_list.returncode, 0)
        list_payload = json.loads(proc_list.stdout)
        self.assertEqual(list_payload["mode"], "list")
        self.assertEqual(list_payload["modules"], ["test_000_environment"])

    def test_cli_json_output_is_clean_single_json_document(self) -> None:
        proc = subprocess.run(
            [
                sys.executable, "-B", str(RUNNER_SCRIPT),
                "--workers", "2", "--modules", "test_000_environment", "test_first_handoff",
                "--fail-on-skip", "--json",
            ],
            cwd=str(REPO_ROOT),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=120,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["schema"], run_unittest_parallel.SCHEMA)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["total_skipped"], 0)
        self.assertEqual(payload["unexpected_skip_modules"], [])
        self.assertEqual(payload["zero_coverage_modules"], [])


class UnchangedCertificateHashTests(unittest.TestCase):
    def test_checker_sha256_remains_unchanged_from_v0720(self) -> None:
        self.assertEqual(vault_warning_policy.checker_sha256(), EXPECTED_CHECKER_SHA256)


if __name__ == "__main__":
    unittest.main()
