"""Unit and integration tests for Agentic Vault v0.84.0.

Covers:
- Untrusted reading-aid cross-auditor (vault_derived_audit.py: T1-T4,
  failures/exceptions/info separation, symlink & duplicate-key fail-closed exit 2).
- Unified verifier mutation-kill evaluation harness (evaluate_verifier_mutations.py:
  16/16 baseline-delta detections and always_pass 0/16 negative control).
- Offline Git hardening (GIT_NO_LAZY_FETCH=1, GIT_TERMINAL_PROMPT=0, config env strip)
  across release_rebuild.py, verify_contract_compat.py, and build_antigravity_package.py,
  plus pre-swap staging self-verification in write_package().
- Opt-in two-way public readback comparison (verify_release_offline.py --readback-dir).
- Opt-in cross-surface version & provenance consistency (vault_install_state.py
  --check-surface-consistency and --plugin-root).
- Scoped config misplacement and CLI-only option warnings in vault_doctor.py.
- Unchanged warning-certificate checker_sha256.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "skills" / "agentic-vault" / "scripts"
TOOLS_DIR = REPO_ROOT / "scripts"
for _p in (str(SCRIPTS_DIR), str(TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import build_antigravity_package  # noqa: E402
import evaluate_verifier_mutations  # noqa: E402
import release_rebuild  # noqa: E402
import vault_derived_audit  # noqa: E402
import vault_doctor  # noqa: E402
import vault_install_state  # noqa: E402
import vault_warning_policy  # noqa: E402
import verify_contract_compat  # noqa: E402
import verify_release_offline  # noqa: E402

EXPECTED_CHECKER_SHA256 = "5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f"
GIT = shutil.which("git")


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


def _make_vault(root: Path, extra_cfg: dict | None = None) -> Path:
    cfg = {
        "vault_name": "v0840-vault",
        "deny_zones": ["10-inbox/_processed", "90-assets", ".obsidian"],
        "exclude_dirs": [".git", "node_modules"],
        "index_note": "00-meta/index.md",
        "hot_note": "00-meta/hot.md",
    }
    if extra_cfg:
        cfg.update(extra_cfg)
    _write(root / "00-meta/vault-config.json", json.dumps(cfg, indent=2) + "\n")
    return root


def _build_clean_derived_vault(root: Path) -> tuple[Path, Path]:
    v = _make_vault(root / "vault")
    _write(v / "00-meta/hot.md", "---\ntitle: Hot\ntype: reference\nstatus: active\n---\n# Hot\nStart [[alpha]].\n")
    _write(
        v / "20-knowledge/alpha.md",
        "---\ntitle: Alpha\ntype: concept\nstatus: active\n---\n# Alpha\nReferences [[beta]].\n",
    )
    _write(
        v / "20-knowledge/beta.md",
        "---\ntitle: Beta\ntype: guide\nstatus: active\n---\n# Beta\nLeaf note.\n",
    )
    _write(
        v / "20-knowledge/gamma.md",
        "---\ntitle: Gamma\ntype: concept\nstatus: active\n---\n# Gamma\nDetached note.\n",
    )
    _write(
        v / "30-journal/2026-12-22.md",
        "---\ntitle: Daily\ntype: journal\nstatus: active\n---\n# Daily\nJournal exempt.\n",
    )
    _write(v / "10-inbox/raw.md", "# Raw\nInbox exempt.\n")
    _write(v / "90-assets/secret-drop.md", "# Asset\nDenied.\n")
    _write(
        v / "00-meta/index.md",
        "---\ntitle: Index\ntype: reference\nstatus: active\n---\n# Index\n- [[alpha]]\n- [[beta]]\n- [[gamma]]\n",
    )

    def _sha(rel: str) -> str:
        return hashlib.sha256((v / rel).read_bytes()).hexdigest()

    manifest = {
        "schema": vault_derived_audit.VIEW_MANIFEST_SCHEMA,
        "roots": ["00-meta/hot.md"],
        "declared_counts": {"nodes": 3, "reachable": 2, "in_scope_notes": 3, "covered_in_scope": 3},
        "nodes": [
            {
                "path": "20-knowledge/alpha.md",
                "type": "concept",
                "sha256": _sha("20-knowledge/alpha.md"),
                "line_range": [5, 6],
                "anchor": "Alpha",
                "out_links": ["beta"],
                "used": True,
            },
            {
                "path": "20-knowledge/beta.md",
                "type": "guide",
                "sha256": _sha("20-knowledge/beta.md"),
                "line_range": [5, 6],
                "anchor": "Beta",
                "out_links": [],
                "used": True,
            },
            {
                "path": "20-knowledge/gamma.md",
                "type": "concept",
                "sha256": _sha("20-knowledge/gamma.md"),
                "line_range": [5, 6],
                "anchor": "Gamma",
                "out_links": [],
                "used": False,
            },
        ],
    }
    mp = _write(root / "derived-view.json", json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return v, mp


class DerivedViewAuditTests(unittest.TestCase):
    def test_clean_vault_index_and_manifest_pass_with_documented_exceptions(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av-v0840-derived-") as tmp:
            v, mp = _build_clean_derived_vault(Path(tmp))
            rep_idx, rc_idx = vault_derived_audit.audit_derived_view(v)
            self.assertEqual(rc_idx, 0)
            self.assertEqual(rep_idx["verdict"], "PASS")
            self.assertEqual(rep_idx["schema"], vault_derived_audit.SCHEMA)
            self.assertEqual(rep_idx["summary"]["covered_in_scope"], 3)
            self.assertEqual(rep_idx["summary"]["uncovered_in_scope"], 0)
            t1_exc = rep_idx["tests"]["T1_names"]["exceptions"]
            self.assertIn("deny_zone_skipped", t1_exc)
            self.assertIn("journal_type_exempt", t1_exc)
            self.assertIn("exempt_folder:10-inbox", t1_exc)

            rep_man, rc_man = vault_derived_audit.audit_derived_view(v, view_manifest_path=mp)
            self.assertEqual(rc_man, 0)
            self.assertEqual(rep_man["verdict"], "PASS")
            self.assertTrue(rep_man["manifest_audited"])
            self.assertEqual(rep_man["tests"]["T4_closure"]["counts"]["counts_verified"], 4)

    def test_t1_t2_t3_t4_failures_and_allow_uncovered(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av-v0840-derived-fail-") as tmp:
            v, mp = _build_clean_derived_vault(Path(tmp))
            # Add uncovered note, ghost entry, duplicate entry, denied target
            _write(v / "20-knowledge/uncovered.md", "---\ntitle: U\ntype: concept\nstatus: active\n---\n# U\n")
            idx_p = v / "00-meta/index.md"
            _write(
                idx_p,
                idx_p.read_text(encoding="utf-8")
                + "- [[alpha]]\n- [[ghost-note]]\n- [[90-assets/secret-drop]]\n",
            )
            rep, rc = vault_derived_audit.audit_derived_view(v)
            self.assertEqual(rc, 1)
            self.assertEqual(rep["verdict"], "FAIL")
            self.assertIn("ghost_index_entry", rep["tests"]["T1_names"]["failures"])
            self.assertIn("duplicate_index_entry", rep["tests"]["T1_names"]["failures"])
            self.assertIn("uncovered_in_scope_note", rep["tests"]["T1_names"]["failures"])
            self.assertIn("denied_target_in_view", rep["tests"]["T2_links"]["failures"])

            # --allow-uncovered moves uncovered_in_scope_note from failures to info
            _write(
                idx_p,
                "---\ntitle: Index\ntype: reference\nstatus: active\n---\n# Index\n- [[alpha]]\n- [[beta]]\n- [[gamma]]\n",
            )
            rep_allow, rc_allow = vault_derived_audit.audit_derived_view(v, allow_uncovered=True)
            self.assertEqual(rc_allow, 0)
            self.assertNotIn("uncovered_in_scope_note", rep_allow["tests"]["T1_names"]["failures"])
            self.assertIn("uncovered_in_scope_note", rep_allow["tests"]["T1_names"]["info"])

            # Manifest T2/T3/T4 failures
            man = json.loads(mp.read_text(encoding="utf-8"))
            man["roots"] = ["20-knowledge/no-such-root.md"]
            man["declared_counts"]["nodes"] = 99
            man["nodes"][0]["type"] = "guide"
            man["nodes"][0]["out_links"] = ["gamma"]  # drops beta, invents gamma
            man["nodes"][0]["sha256"] = "0" * 64
            man["nodes"][0]["line_range"] = [1, 1]
            man["nodes"][2]["used"] = True
            _write(mp, json.dumps(man, indent=2) + "\n")
            rep_m, rc_m = vault_derived_audit.audit_derived_view(v, view_manifest_path=mp, allow_uncovered=True)
            self.assertEqual(rc_m, 1)
            self.assertIn("node_type_mismatch", rep_m["tests"]["T1_names"]["failures"])
            self.assertIn("missing_edge", rep_m["tests"]["T2_links"]["failures"])
            self.assertIn("invented_edge", rep_m["tests"]["T2_links"]["failures"])
            self.assertIn("source_hash_mismatch", rep_m["tests"]["T3_source"]["failures"])
            self.assertIn("range_missing_anchor", rep_m["tests"]["T3_source"]["failures"])
            self.assertIn("invalid_root", rep_m["tests"]["T4_closure"]["failures"])
            self.assertIn("wrong_used_mark", rep_m["tests"]["T4_closure"]["failures"])
            self.assertIn("count_mismatch", rep_m["tests"]["T4_closure"]["failures"])

    def test_cli_duplicate_json_exits_2_and_zero_network_ast(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av-v0840-derived-cli-") as tmp:
            v, _ = _build_clean_derived_vault(Path(tmp))
            dup_man = _write(Path(tmp) / "dup.json", '{"schema": "x", "schema": "y"}\n')
            proc = subprocess.run(
                [
                    sys.executable, str(SCRIPTS_DIR / "vault_derived_audit.py"),
                    "--vault", str(v), "--view-manifest", str(dup_man), "--json",
                ],
                capture_output=True, text=True, encoding="utf-8", check=False,
            )
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            self.assertEqual(json.loads(proc.stdout)["verdict"], "NO_VERDICT")

            # Clean CLI pass in text and json modes
            ok_proc = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "vault_derived_audit.py"), "--vault", str(v)],
                capture_output=True, text=True, encoding="utf-8", check=False,
            )
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
            self.assertIn("derived_view_audit: PASS", ok_proc.stdout)

        # Static AST check: zero network / subprocess / env imports
        src = (SCRIPTS_DIR / "vault_derived_audit.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        for forbidden in ("urllib", "http", "socket", "subprocess", "ssl", "ftplib"):
            self.assertNotIn(forbidden, imported)


@unittest.skipUnless(GIT, "git is not installed")
class VerifierMutationHarnessTests(unittest.TestCase):
    def test_16_of_16_mutations_detected_and_negative_control_scores_zero(self) -> None:
        rep = evaluate_verifier_mutations.run_evaluation()
        self.assertEqual(rep["schema"], evaluate_verifier_mutations.SCHEMA)
        self.assertTrue(rep["ok"], rep)
        self.assertTrue(rep["baseline_ok"])
        self.assertEqual(rep["total"], 16)
        self.assertEqual(rep["detected"], 16)
        self.assertEqual(rep["kill_rate"], 1.0)

        ctrl = evaluate_verifier_mutations.run_evaluation(control="always_pass")
        self.assertTrue(ctrl["ok"])
        self.assertEqual(ctrl["detected"], 0)
        self.assertEqual(ctrl["kill_rate"], 0.0)

        proc = subprocess.run(
            [sys.executable, str(TOOLS_DIR / "evaluate_verifier_mutations.py"), "--only", "derived_drop_edge,offline_duplicate_json_key", "--json"],
            capture_output=True, text=True, encoding="utf-8", check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        sub_rep = json.loads(proc.stdout)
        self.assertEqual(sub_rep["detected"], 2)
        self.assertEqual(sub_rep["total"], 2)

        bad_proc = subprocess.run(
            [sys.executable, str(TOOLS_DIR / "evaluate_verifier_mutations.py"), "--only", "does_not_exist"],
            capture_output=True, text=True, encoding="utf-8", check=False,
        )
        self.assertEqual(bad_proc.returncode, 2)


class OfflineGitHardeningAndStagingTests(unittest.TestCase):
    def test_git_env_pins_no_lazy_fetch_and_strips_config_overrides(self) -> None:
        injected = {
            "GIT_DIR": "/evil/.git",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_PARAMETERS": "'core.fsmonitor=evil'",
            "GIT_CONFIG_KEY_0": "core.sshCommand",
            "GIT_CONFIG_VALUE_0": "evil",
        }
        with mock.patch.dict(os.environ, injected, clear=False):
            for env in (release_rebuild._git_env("UTC0"), verify_contract_compat._git_env()):
                self.assertEqual(env["GIT_NO_LAZY_FETCH"], "1")
                self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")
                for key in injected:
                    self.assertNotIn(key, env)

    def test_antigravity_write_package_aborts_before_swap_if_staging_readback_mismatches(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av-v0840-stage-") as tmp:
            out = Path(tmp) / "antigravity"
            good_manifest = json.dumps({
                "$schema": build_antigravity_package.SCHEMA_URL,
                "name": build_antigravity_package.PACKAGE_NAME,
                "version": "0.83.0",
            }).encode("utf-8")
            initial = {"plugin.json": good_manifest, "README.md": b"old\n"}
            build_antigravity_package.write_package(initial, out)
            self.assertEqual((out / "README.md").read_bytes(), b"old\n")

            new_files = {"plugin.json": good_manifest, "README.md": b"new\n"}
            with mock.patch.object(build_antigravity_package, "_read_tree", return_value={"plugin.json": b"corrupt"}):
                with self.assertRaises(build_antigravity_package.BuildError):
                    build_antigravity_package.write_package(new_files, out)
            # Existing package remained completely untouched.
            self.assertEqual((out / "README.md").read_bytes(), b"old\n")


@unittest.skipUnless(GIT, "git is not installed")
class OfflineReadbackTests(unittest.TestCase):
    def test_readback_dir_opt_in_match_mismatch_unexpected_and_self_refusal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av-v0840-rb-") as tmp:
            base = Path(tmp)
            paths = evaluate_verifier_mutations._build_release_baseline(base)

            # Default without --readback-dir omits readback condition (6 conditions unchanged)
            rep_def, rc_def = verify_release_offline.verify_offline(
                tag=evaluate_verifier_mutations.TAG,
                repo=paths["repo"],
                checksums_path=paths["checksums"],
                zip_path=paths["zip"],
                verification_path=paths["verification"],
                release_note_path=paths["release_note"],
                expected_checker_sha256=EXPECTED_CHECKER_SHA256,
                require_independent_review=True,
                require_lf=True,
            )
            self.assertEqual(rc_def, 0)
            self.assertEqual(len(rep_def["conditions"]), 6)
            self.assertNotIn("readback", rep_def["details"])

            # Matching readback dir -> 7 conditions, VERIFIED (exit 0)
            rep_ok, rc_ok = verify_release_offline.verify_offline(
                tag=evaluate_verifier_mutations.TAG,
                repo=paths["repo"],
                checksums_path=paths["checksums"],
                zip_path=paths["zip"],
                verification_path=paths["verification"],
                release_note_path=paths["release_note"],
                envelope_path=paths["envelope"],
                envelope_subject_path=paths["zip"],
                hmac_key_file=paths["hmac_key"],
                expected_checker_sha256=EXPECTED_CHECKER_SHA256,
                require_independent_review=True,
                require_lf=True,
                readback_dir=paths["readback_dir"],
            )
            self.assertEqual(rc_ok, 0)
            self.assertEqual(len(rep_ok["conditions"]), 7)
            rb_cond = next(c for c in rep_ok["conditions"] if c["condition"] == "readback")
            self.assertEqual(rb_cond["status"], "passed")

            # Unexpected extra file in readback_dir -> NOT_VERIFIED (exit 1)
            extra = paths["readback_dir"] / "rogue.txt"
            extra.write_text("rogue", encoding="utf-8")
            rep_extra, rc_extra = verify_release_offline.verify_offline(
                tag=evaluate_verifier_mutations.TAG,
                repo=paths["repo"],
                checksums_path=paths["checksums"],
                zip_path=paths["zip"],
                readback_dir=paths["readback_dir"],
            )
            self.assertEqual(rc_extra, 1)
            rb_cond_extra = next(c for c in rep_extra["conditions"] if c["condition"] == "readback")
            self.assertEqual(rb_cond_extra["status"], "failed")
            self.assertIn("readback_unexpected_file:rogue.txt", rb_cond_extra["reason"])
            extra.unlink()

            # Self-comparison (local_dir == readback_dir) -> NO_VERDICT (exit 2)
            with self.assertRaises(verify_release_offline.NoVerdictError) as ctx:
                verify_release_offline.verify_offline(
                    tag=evaluate_verifier_mutations.TAG,
                    repo=paths["repo"],
                    checksums_path=paths["checksums"],
                    zip_path=paths["zip"],
                    readback_dir=paths["local_dir"],
                )
            self.assertEqual(str(ctx.exception), "readback_dir_same_as_local")


class SurfaceConsistencyAndDoctorConfigTests(unittest.TestCase):
    def test_install_state_surface_consistency_pass_and_mismatches(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av-v0840-surf-") as tmp:
            base = Path(tmp)
            vault = _make_vault(base / "vault")
            _write(vault / "00-meta/scripts/vault_healthcheck.py", "#!/usr/bin/env python3\n# agentic-vault:healthcheck engine=0.84.0\n")
            _write(vault / "00-meta/scripts/deny-guard.py", "# agentic-vault:adapter deny-guard engine=0.67.0\n")
            _write(vault / ".claude/rules/vault-workflow.md", "<!-- agentic-vault:rule engine=0.43.0 -->\n")

            plugin = base / "plugin"
            _write(plugin / ".claude-plugin/plugin.json", json.dumps({"name": "agentic-vault", "version": "0.84.0"}))
            _write(plugin / ".codex-plugin/plugin.json", json.dumps({"name": "agentic-vault", "version": "0.84.0"}))
            _write(plugin / "antigravity/plugin.json", json.dumps({"name": "agentic-vault", "version": "0.84.0"}))
            _write(plugin / "skills/agentic-vault/scripts/vault_healthcheck.py", 'ENGINE_VERSION = "0.84.0"\n')

            vault_install_state.record_install_state(vault, engine_version="0.84.0")

            # Legacy default omits surface_consistency
            legacy = vault_install_state.diagnose_install_state(vault)
            self.assertEqual(legacy["status"], "clean")
            self.assertNotIn("surface_consistency", legacy)

            # Opt-in consistent pass (older unchanged deny-guard 0.67.0 and rule 0.43.0 allowed)
            ok_rep = vault_install_state.diagnose_install_state(
                vault, check_surfaces=True, plugin_root=plugin,
            )
            self.assertEqual(ok_rep["status"], "clean")
            self.assertEqual(ok_rep["surface_consistency"]["status"], "consistent")

            # Split plugin manifests caught
            _write(plugin / ".codex-plugin/plugin.json", json.dumps({"name": "agentic-vault", "version": "0.83.0"}))
            split_rep = vault_install_state.diagnose_install_state(
                vault, check_surfaces=True, plugin_root=plugin,
            )
            self.assertEqual(split_rep["status"], "drift_detected")
            codes = {m["code"] for m in split_rep["surface_consistency"]["mismatches"]}
            self.assertIn("plugin_manifest_version_mismatch", codes)

            # Optional surface newer than engine caught
            _write(plugin / ".codex-plugin/plugin.json", json.dumps({"name": "agentic-vault", "version": "0.84.0"}))
            _write(vault / "00-meta/scripts/deny-guard.py", "# agentic-vault:adapter deny-guard engine=0.99.0\n")
            vault_install_state.record_install_state(vault, engine_version="0.84.0")
            newer_rep = vault_install_state.diagnose_install_state(
                vault, check_surfaces=True, plugin_root=plugin,
            )
            self.assertEqual(newer_rep["status"], "drift_detected")
            self.assertIn(
                "surface_newer_than_engine",
                {m["code"] for m in newer_rep["surface_consistency"]["mismatches"]},
            )

            # CLI: --plugin-root without --check-surface-consistency exits 2
            bad_cli = subprocess.run(
                [
                    sys.executable, str(SCRIPTS_DIR / "vault_install_state.py"),
                    "status", "--vault", str(vault), "--plugin-root", str(plugin),
                ],
                capture_output=True, text=True, encoding="utf-8", check=False,
            )
            self.assertEqual(bad_cli.returncode, 2)

    def test_doctor_misplaced_and_cli_only_config_key_diagnostics(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av-v0840-doc-") as tmp:
            v = _make_vault(
                Path(tmp),
                extra_cfg={
                    "levels": {"secret_val": "DO_NOT_LEAK"},
                    "priority_paths": ["secret-dir"],
                    "dry_run": True,
                    "readback_dir": "/tmp/secret-rb",
                    "totally_unknown_typo": "hidden-value",
                },
            )
            _write(v / "00-meta/hot.md", "# Hot\nReady.\n")
            rep, rc = vault_doctor.diagnose(v)
            self.assertEqual(rc, 0)
            warnings = {w["key"]: w for w in rep["config_warnings"]}
            self.assertEqual(warnings["levels"]["code"], "misplaced_key")
            self.assertEqual(warnings["levels"]["expected_section"], "warning_policy")
            self.assertEqual(warnings["priority_paths"]["code"], "misplaced_key")
            self.assertEqual(warnings["priority_paths"]["expected_section"], "recall")
            self.assertEqual(warnings["dry_run"]["code"], "cli_only_key")
            self.assertEqual(warnings["dry_run"]["cli_flag"], "--dry-run")
            self.assertEqual(warnings["readback_dir"]["code"], "cli_only_key")
            self.assertEqual(warnings["readback_dir"]["cli_flag"], "--readback-dir")
            self.assertEqual(warnings["totally_unknown_typo"]["code"], "unknown_key")

            txt = vault_doctor._format_text(rep)
            self.assertIn('misplaced_key "levels" expected_section="warning_policy"', txt)
            self.assertIn('cli_only_key "dry_run" cli_flag="--dry-run"', txt)
            # Never echo config values
            for secret in ("DO_NOT_LEAK", "secret-dir", "secret-rb", "hidden-value"):
                self.assertNotIn(secret, txt)
                self.assertNotIn(secret, json.dumps(rep))

    def test_warning_certificate_checker_sha256_unchanged(self) -> None:
        self.assertEqual(vault_warning_policy.checker_sha256(), EXPECTED_CHECKER_SHA256)


if __name__ == "__main__":
    unittest.main()
