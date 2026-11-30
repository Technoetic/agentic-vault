"""Tests for v0.62.0 shirudo-inspired hardening:

1. Crash-safe append-only line & JSONL durability (vault_append_io.py)
2. Bidirectional doc-vs-code CLI & SECURITY.md parity gate (scripts/verify_doc_code_parity.py)
3. Structured adversarial security audit report validator (agentic-vault/security-audit-report/v1)
4. Unchanged warning-promotion certificate checker_sha256 across v0.55.0..v0.62.0
"""
from __future__ import annotations

import errno
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "skills" / "agentic-vault" / "scripts"
REPO_SCRIPTS_DIR = REPO_ROOT / "scripts"
for _p in (SCRIPTS_DIR, REPO_SCRIPTS_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import vault_append_io as append_io  # noqa: E402
import vault_warning_policy  # noqa: E402
import verify_doc_code_parity as doc_parity  # noqa: E402


EXPECTED_CHECKER_SHA256 = "3754f606efe8d48c55d5a835bf78552dc9deb6379673d883c5cb9eb56010e79d"


def _valid_audit_report() -> dict:
    return {
        "schema": doc_parity.AUDIT_REPORT_SCHEMA,
        "verdict": "PASS",
        "claims_checked": {
            "forward_checked": True,
            "reverse_checked": True,
        },
        "coverage": {
            "read_clean": [
                "skills/agentic-vault/scripts/vault_append_io.py",
                "scripts/verify_doc_code_parity.py",
            ],
            "not_read": ["scripts/evaluate_memory_formation.py"],
            "out_of_scope": ["upstream-host-runtime"],
        },
        "findings": [
            {
                "severity": "major",
                "status": "fixed",
                "adversary_and_input": "Untrusted log file containing a crash-truncated trailing partial line",
                "guard": "vault_append_io.last_line_end and append_line_durable",
                "trust_boundary": "append-only crash durability",
                "broken_goal": "Complete newline-delimited framing after crash recovery",
                "observed_result": "Fixed in regression test before release; partial bytes truncated cleanly",
                "refutation_attempted": True,
                "refutation_summary": "Verified raw bytes on disk after simulated mid-line write failure; guard triggers ftruncate rollback.",
                "variant_hunt_paths": [
                    "skills/agentic-vault/scripts/vault_append_io.py",
                    "scripts/verify_doc_code_parity.py",
                ],
            }
        ],
    }


class VaultAppendIOTests(unittest.TestCase):
    def test_append_line_and_jsonl_clean_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "events.jsonl"
            r1 = append_io.append_line_durable(log_path, "first-line")
            self.assertEqual(r1["status"], "appended")
            self.assertTrue(r1["created"])
            self.assertFalse(r1["had_partial_tail"])
            self.assertEqual(r1["truncated_bytes"], 0)

            r2 = append_io.append_jsonl_durable(log_path, {"b": 2, "a": "ok"})
            self.assertFalse(r2["created"])
            self.assertEqual(r2["truncated_bytes"], 0)

            lines = log_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(lines, ["first-line", '{"a":"ok","b":2}'])

            insp = append_io.inspect_append_log(log_path)
            self.assertEqual(insp["status"], "clean")
            self.assertEqual(insp["complete_lines"], 2)
            self.assertEqual(insp["truncated_bytes"], 0)

    def test_truncates_crash_truncated_partial_tail_before_append(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "events.jsonl"
            log_path.write_bytes(b'{"id":1}\n{"id":2,"torn":')
            insp = append_io.inspect_append_log(log_path)
            self.assertEqual(insp["status"], "partial_tail_detected")
            self.assertTrue(insp["had_partial_tail"])
            self.assertEqual(insp["complete_lines"], 1)
            self.assertEqual(insp["truncated_bytes"], len(b'{"id":2,"torn":'))

            res = append_io.append_jsonl_durable(log_path, {"id": 3})
            self.assertTrue(res["had_partial_tail"])
            self.assertEqual(res["truncated_bytes"], len(b'{"id":2,"torn":'))
            self.assertEqual(log_path.read_bytes(), b'{"id":1}\n{"id":3}\n')

    def test_truncates_partial_first_line_without_newline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "events.jsonl"
            log_path.write_bytes(b'{"torn_first_line":true')
            res = append_io.append_jsonl_durable(log_path, {"id": 1})
            self.assertEqual(res["clean_end"], 0)
            self.assertEqual(res["truncated_bytes"], len(b'{"torn_first_line":true'))
            self.assertEqual(log_path.read_bytes(), b'{"id":1}\n')

    def test_large_multiline_backward_scan_crosses_chunk_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "chunked.log"
            prefix = b"a" * 5000 + b"\n"
            tail = b"b" * 9000  # > 2 * 4096 chunk size, no newline
            log_path.write_bytes(prefix + tail)
            res = append_io.append_line_durable(log_path, "after-chunk")
            self.assertEqual(res["clean_end"], len(prefix))
            self.assertEqual(res["truncated_bytes"], len(tail))
            self.assertEqual(log_path.read_bytes(), prefix + b"after-chunk\n")

    def test_write_or_fsync_failure_rolls_back_via_ftruncate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "rollback.jsonl"
            initial = b'{"ok":1}\n'
            log_path.write_bytes(initial)

            real_write = os.write

            def _partial_then_fail(fd: int, data: bytes | memoryview) -> int:
                # Write half the bytes to disk, then fail with EIO
                raw = bytes(data)
                real_write(fd, raw[:4])
                raise OSError(errno.EIO, "simulated disk fault")

            with mock.patch("vault_append_io.os.write", side_effect=_partial_then_fail):
                with self.assertRaises(OSError):
                    append_io.append_jsonl_durable(log_path, {"ok": 2})

            self.assertEqual(log_path.read_bytes(), initial)

            # Also verify fsync failure after full write rolls back cleanly
            real_fsync = os.fsync
            calls = {"n": 0}

            def _fail_first_fsync(fd: int) -> None:
                calls["n"] += 1
                if calls["n"] == 1:
                    raise OSError(errno.EIO, "simulated fsync fault")
                real_fsync(fd)

            with mock.patch("vault_append_io.os.fsync", side_effect=_fail_first_fsync):
                with self.assertRaises(OSError):
                    append_io.append_jsonl_durable(log_path, {"ok": 3})

            self.assertEqual(log_path.read_bytes(), initial)

    def test_rejects_embedded_control_bytes_oversized_and_non_finite_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "strict.log"
            for bad in ("a\nb", "a\rb", "a\x00b", "", b"\xff\xfe"):
                with self.subTest(bad=bad):
                    with self.assertRaises(ValueError):
                        append_io.append_line_durable(log_path, bad)
            with self.assertRaises(ValueError):
                append_io.append_line_durable(log_path, "x" * 65, max_line_bytes=64)
            with self.assertRaises(ValueError):
                append_io.append_jsonl_durable(log_path, {"x": float("nan")})
            with self.assertRaises(TypeError):
                append_io.append_jsonl_durable(log_path, ["not", "a", "dict"])  # type: ignore[arg-type]
            self.assertFalse(log_path.exists())

    def test_rejects_unc_hardlink_and_symlink_targets(self) -> None:
        with self.assertRaises(ValueError):
            append_io.append_line_durable(Path("//server/share/events.log"), "ok")
        # Relative path resolved under a UNC current working directory must also fail closed
        with mock.patch("vault_append_io.os.path.abspath", return_value=r"\\server\share\events.log"):
            with self.assertRaises(ValueError):
                append_io.append_line_durable(Path("events.log"), "ok")

        with tempfile.TemporaryDirectory() as tmp:
            if os.name == "nt":
                for bad_win in (
                    Path("C:/tmp/NUL"),
                    Path(tmp) / "NUL:stream",
                    Path(tmp) / "base.log:hidden",
                    Path(tmp) / "CLOCK$",
                    Path(tmp) / "CONIN$",
                    Path(tmp) / "CONOUT$",
                    Path(tmp) / "COM¹.log",
                    Path(tmp) / "nul .log",
                    Path(tmp) / "trailing.",
                ):
                    with self.subTest(bad_win=str(bad_win)):
                        with self.assertRaises(ValueError):
                            append_io.append_line_durable(bad_win, "ok")

            real_file = Path(tmp) / "real.log"
            real_file.write_bytes(b"base\n")
            hardlink = Path(tmp) / "hard.log"
            try:
                os.link(real_file, hardlink)
            except OSError:
                hardlink = None
            if hardlink is not None:
                with self.assertRaises(ValueError):
                    append_io.append_line_durable(hardlink, "denied")
                hardlink.unlink()

            sym = Path(tmp) / "sym.log"
            try:
                os.symlink(real_file, sym)
            except OSError:
                sym = None
            if sym is not None:
                with self.assertRaises(ValueError):
                    append_io.append_line_durable(sym, "denied")

            # Depth >= 2 ancestor symlink / Windows directory junction traversal must fail closed
            outside = Path(tmp) / "outside"
            (outside / "sub").mkdir(parents=True)
            outside_target = outside / "sub" / "target.jsonl"
            outside_target.write_bytes(b'{"orig":1}\n')
            link_dir = Path(tmp) / "link_dir"
            link_created = False
            if os.name == "nt":
                import subprocess
                proc = subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(link_dir), str(outside)],
                    capture_output=True,
                    check=False,
                )
                link_created = proc.returncode == 0
            else:
                try:
                    os.symlink(outside, link_dir)
                    link_created = True
                except OSError:
                    link_created = False
            if link_created:
                nested = link_dir / "sub" / "target.jsonl"
                with self.assertRaises(ValueError):
                    append_io.append_line_durable(nested, '{"injected":2}')
                with self.assertRaises(ValueError):
                    append_io.inspect_append_log(nested)
                with self.assertRaises(ValueError):
                    append_io.recover_trailing_partial_line(nested, apply=True)
                self.assertEqual(outside_target.read_bytes(), b'{"orig":1}\n')
                if os.name == "nt":
                    os.rmdir(link_dir)
                else:
                    link_dir.unlink()

    def test_long_path_and_cli_inspect_recover_content_free(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Build a path exceeding 260 characters on Windows without long-path registry override
            deep = Path(tmp)
            for idx in range(5):
                deep = deep / (f"seg_{idx}_" + "a" * 44)
                deep_fs = append_io._fs_str(deep)
                os.makedirs(deep_fs, exist_ok=True)
            log_path = deep / "events.jsonl"
            secret_canary = "CANARY_SECRET_SHOULD_NOT_ECHO_998877"
            r = append_io.append_jsonl_durable(log_path, {"note": secret_canary})
            self.assertNotIn(secret_canary, json.dumps(r))

            # Append a synthetic partial line using extended-length fs path
            with open(append_io._fs_str(log_path), "ab") as fh:
                fh.write(f'{{"torn":"{secret_canary}'.encode("utf-8"))

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = append_io.main(["inspect", "--path", str(log_path), "--json"])
            self.assertEqual(rc, 1)
            self.assertNotIn(secret_canary, buf.getvalue())
            self.assertEqual(json.loads(buf.getvalue())["status"], "partial_tail_detected")

            # Dry-run recover leaves partial bytes untouched
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = append_io.main(["recover", "--path", str(log_path), "--json"])
            self.assertEqual(rc, 0)
            dry = json.loads(buf.getvalue())
            self.assertFalse(dry["applied"])
            self.assertTrue(dry["had_partial_tail"])
            self.assertNotIn(secret_canary, buf.getvalue())

            # Explicit --apply truncates partial tail
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = append_io.main(["recover", "--path", str(log_path), "--apply", "--json"])
            self.assertEqual(rc, 0)
            applied = json.loads(buf.getvalue())
            self.assertTrue(applied["applied"])
            self.assertEqual(applied["status"], "recovered")
            self.assertNotIn(secret_canary, buf.getvalue())

            # Subsequent inspect is clean
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = append_io.main(["inspect", "--path", str(log_path), "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["status"], "clean")


class DocCodeParityAndAuditReportTests(unittest.TestCase):
    def test_live_repository_passes_bidirectional_doc_code_parity_gate(self) -> None:
        report = doc_parity.run_parity_gate(REPO_ROOT)
        self.assertEqual(report["status"], "pass", json.dumps(report, indent=2))
        self.assertTrue(report["cli_flag_parity"]["ok"])
        self.assertGreaterEqual(report["cli_flag_parity"]["scripts_checked"], 13)
        self.assertGreaterEqual(report["cli_flag_parity"]["invocations_checked"], 35)
        self.assertTrue(report["security_claims_parity"]["ok"])
        self.assertGreaterEqual(report["security_claims_parity"]["checked_paths"], 35)

    def test_detects_phantom_doc_flag_undocumented_code_flag_and_broken_security_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scripts").mkdir()
            (root / "docs").mkdir()
            (root / "tests").mkdir()
            (root / "scripts" / "tool.py").write_text(
                "import argparse\n"
                "def build():\n"
                "    p = argparse.ArgumentParser()\n"
                "    p.add_argument('--real-flag')\n"
                "    p.add_argument('--missing-from-doc')\n"
                "    return p\n",
                encoding="utf-8",
            )
            (root / "docs" / "tool.md").write_text(
                "```bash\npython scripts/tool.py --real-flag --phantom-flag\n```\n",
                encoding="utf-8",
            )
            # An unrelated doc mentioning --missing-from-doc or --real-flag-extra must NOT mask tool.py
            (root / "docs" / "unrelated.md").write_text(
                "Some other tool accepts --missing-from-doc and --real-flag-extra.\n",
                encoding="utf-8",
            )
            (root / "SECURITY.md").write_text(
                "Checks `scripts/tool.py` and `scripts/nonexistent_module.py`.\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_tool.py").write_text("# tool.py\n", encoding="utf-8")

            cli_res = doc_parity.check_cli_flag_parity(root, scripts=("scripts/tool.py",))
            self.assertFalse(cli_res["ok"])
            self.assertEqual(
                cli_res["undocumented_flags"],
                [{"script": "scripts/tool.py", "flag": "--missing-from-doc"}],
            )
            self.assertEqual(len(cli_res["phantom_doc_flags"]), 1)
            self.assertEqual(cli_res["phantom_doc_flags"][0]["flag"], "--phantom-flag")

            sec_res = doc_parity.check_security_claims_parity(
                root,
                required_surfaces=(("scripts/tool.py", "tool.py"),),
            )
            self.assertFalse(sec_res["ok"])
            self.assertIn("scripts/nonexistent_module.py", sec_res["broken_security_paths"])

    def test_validate_audit_report_accepts_valid_and_rejects_incomplete_reports(self) -> None:
        good = _valid_audit_report()
        res = doc_parity.validate_audit_report(good)
        self.assertTrue(res["ok"], res)

        # Missing one of the 5 finding elements fails closed
        bad_elem = json.loads(json.dumps(good))
        bad_elem["findings"][0]["guard"] = ""
        res_elem = doc_parity.validate_audit_report(bad_elem)
        self.assertFalse(res_elem["ok"])
        self.assertIn("finding_0_missing_guard", res_elem["errors"])

        # Missing mandatory self-refutation fails closed
        bad_refute = json.loads(json.dumps(good))
        bad_refute["findings"][0]["refutation_attempted"] = False
        res_refute = doc_parity.validate_audit_report(bad_refute)
        self.assertFalse(res_refute["ok"])
        self.assertIn("finding_0_missing_self_refutation", res_refute["errors"])

        # Missing sibling-path variant hunt fails closed
        bad_var = json.loads(json.dumps(good))
        bad_var["findings"][0]["variant_hunt_paths"] = []
        res_var = doc_parity.validate_audit_report(bad_var)
        self.assertFalse(res_var["ok"])
        self.assertIn("finding_0_missing_variant_hunt_paths", res_var["errors"])

        # Overlapping 3-state coverage matrix fails closed (including ./, //, /../, and backslash variants)
        for sneaky in (
            "./skills\\agentic-vault\\scripts\\vault_append_io.py",
            "skills/agentic-vault/./scripts/vault_append_io.py",
            "skills/agentic-vault//scripts/vault_append_io.py",
            "skills/agentic-vault/foo/../scripts/vault_append_io.py",
        ):
            with self.subTest(sneaky=sneaky):
                bad_cov = json.loads(json.dumps(good))
                bad_cov["coverage"]["not_read"].append(sneaky)
                res_cov = doc_parity.validate_audit_report(bad_cov)
                self.assertFalse(res_cov["ok"])
                self.assertIn("overlapping_coverage:read_clean&not_read", res_cov["errors"])

        # PASS with open blocking/major finding fails closed
        bad_open = json.loads(json.dumps(good))
        bad_open["findings"][0]["status"] = "open"
        res_open = doc_parity.validate_audit_report(bad_open)
        self.assertFalse(res_open["ok"])
        self.assertIn("pass_with_open_blocking_or_major_finding", res_open["errors"])

    def test_cli_with_audit_report_exits_0_for_valid_and_1_for_invalid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            valid_path = Path(tmp) / "audit-pass.json"
            valid_path.write_text(json.dumps(_valid_audit_report()), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = doc_parity.main(["--repo", str(REPO_ROOT), "--audit-report", str(valid_path), "--json"])
            self.assertEqual(rc, 0, buf.getvalue())
            self.assertEqual(json.loads(buf.getvalue())["status"], "pass")

            # Structurally valid report with verdict="FAIL" must still fail the gate (exit 1)
            fail_verdict_path = Path(tmp) / "audit-verdict-fail.json"
            fail_report = _valid_audit_report()
            fail_report["verdict"] = "FAIL"
            fail_report["findings"][0]["status"] = "open"
            fail_verdict_path.write_text(json.dumps(fail_report), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = doc_parity.main(["--repo", str(REPO_ROOT), "--audit-report", str(fail_verdict_path), "--json"])
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads(buf.getvalue())["status"], "fail")

            invalid_path = Path(tmp) / "audit-fail.json"
            broken = _valid_audit_report()
            broken["coverage"]["read_clean"] = []
            invalid_path.write_text(json.dumps(broken), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = doc_parity.main(["--repo", str(REPO_ROOT), "--audit-report", str(invalid_path), "--json"])
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads(buf.getvalue())["status"], "fail")

    def test_warning_certificate_checker_sha256_unchanged_in_v0620(self) -> None:
        actual = vault_warning_policy.checker_sha256()
        self.assertEqual(actual, EXPECTED_CHECKER_SHA256)


if __name__ == "__main__":
    unittest.main()
