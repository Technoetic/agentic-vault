from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = REPO_ROOT / "skills" / "agentic-vault" / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import vault_instruction_hygiene as hygiene


class BloatBytesHygieneTests(unittest.TestCase):
    def _make_vault(self, tmp: str, files: dict[str, bytes]) -> Path:
        vault = Path(tmp) / "vault"
        vault.mkdir(parents=True, exist_ok=True)
        for rel, content in files.items():
            p = vault / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(content)
        return vault

    def test_default_without_flag_matches_v0700_shape_even_when_bytes_exceed_25kb(self) -> None:
        # 50 lines of dense CJK text (~30 KB UTF-8): under 200 lines, over 25,600 bytes.
        dense_cjk = ("규칙 항목 가나다라마바사아자차카타파하 " * 10 + "\n") * 50
        self.assertLess(len(dense_cjk.splitlines()), 200)
        self.assertGreater(len(dense_cjk.encode("utf-8")), hygiene.DEFAULT_BLOAT_BYTE_THRESHOLD)
        with tempfile.TemporaryDirectory() as tmp:
            vault = self._make_vault(tmp, {"CLAUDE.md": dense_cjk.encode("utf-8")})
            report = hygiene.diagnose_instruction_hygiene(vault)
            self.assertEqual(report["status"], "clean")
            self.assertNotIn("bloat_byte_threshold", report)
            self.assertNotIn("utf8_bytes", report["root_instructions"][0])
            self.assertEqual(report["findings"], [])
            text_out = "\n".join(hygiene.text_lines(report))
            self.assertNotIn("instruction_hygiene_bloat_byte_threshold", text_out)
            self.assertNotIn("instruction_hygiene_context_byte_bloat", text_out)

    def test_opt_in_bloat_bytes_flags_dense_cjk_under_line_limit(self) -> None:
        dense_cjk = ("규칙 항목 가나다라마바사아자차카타파하 " * 10 + "\n") * 50
        expected_bytes = len(dense_cjk.encode("utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            vault = self._make_vault(tmp, {"CLAUDE.md": dense_cjk.encode("utf-8")})
            report = hygiene.diagnose_instruction_hygiene(
                vault, bloat_byte_threshold=hygiene.DEFAULT_BLOAT_BYTE_THRESHOLD
            )
            self.assertEqual(report["status"], "findings")
            self.assertEqual(report["bloat_byte_threshold"], 25_600)
            self.assertEqual(report["root_instructions"][0]["utf8_bytes"], expected_bytes)
            self.assertEqual(report["finding_counts"].get("context_bloat", 0), 0)
            self.assertEqual(report["finding_counts"].get("context_byte_bloat"), 1)
            finding = report["findings"][0]
            self.assertEqual(
                finding,
                {
                    "kind": "context_byte_bloat",
                    "path": "CLAUDE.md",
                    "utf8_bytes": expected_bytes,
                    "threshold": 25_600,
                },
            )
            # Strictly content-free: no instruction text echoed anywhere in JSON or text output.
            self.assertNotIn("가나다라", json.dumps(report, ensure_ascii=False))
            text_out = "\n".join(hygiene.text_lines(report))
            self.assertIn("instruction_hygiene_bloat_byte_threshold: 25600", text_out)
            self.assertIn("instruction_hygiene_context_byte_bloat: 1", text_out)

    def test_boundary_equal_to_threshold_is_clean_and_plus_one_flags(self) -> None:
        exact = ("a" * 99 + "\n") * 10  # 1000 UTF-8 bytes
        self.assertEqual(len(exact.encode("utf-8")), 1000)
        with tempfile.TemporaryDirectory() as tmp:
            vault = self._make_vault(tmp, {"AGENTS.md": exact.encode("utf-8")})
            clean = hygiene.diagnose_instruction_hygiene(vault, bloat_byte_threshold=1000)
            self.assertEqual(clean["status"], "clean")
            self.assertEqual(clean["bloat_byte_threshold"], 1000)
            self.assertEqual(clean["root_instructions"][0]["utf8_bytes"], 1000)
            over = hygiene.diagnose_instruction_hygiene(vault, bloat_byte_threshold=999)
            self.assertEqual(over["status"], "findings")
            self.assertEqual(over["finding_counts"].get("context_byte_bloat"), 1)

    def test_bom_excluded_and_utf16_measured_by_decoded_utf8_bytes(self) -> None:
        body = "# Rules\n" + ("한" * 20) + "\n"  # 8 + 60 + 1 = 69 UTF-8 bytes
        utf8_len = len(body.encode("utf-8"))
        self.assertEqual(utf8_len, 69)
        with tempfile.TemporaryDirectory() as tmp:
            vault_bom = self._make_vault(str(Path(tmp) / "bom"), {"CLAUDE.md": b"\xef\xbb\xbf" + body.encode("utf-8")})
            rep_bom = hygiene.diagnose_instruction_hygiene(vault_bom, bloat_byte_threshold=69)
            self.assertEqual(rep_bom["status"], "clean")
            self.assertEqual(rep_bom["root_instructions"][0]["utf8_bytes"], 69)

            vault_u16 = self._make_vault(str(Path(tmp) / "u16"), {"CLAUDE.md": b"\xff\xfe" + body.encode("utf-16-le")})
            rep_u16 = hygiene.diagnose_instruction_hygiene(vault_u16, bloat_byte_threshold=68)
            self.assertEqual(rep_u16["status"], "findings")
            self.assertEqual(rep_u16["root_instructions"][0]["utf8_bytes"], 69)

    def test_non_root_files_not_flagged_by_bloat_bytes(self) -> None:
        big_rule = ("규칙 " * 200 + "\n") * 20
        with tempfile.TemporaryDirectory() as tmp:
            vault = self._make_vault(
                tmp,
                {
                    "CLAUDE.md": b"# Root\nShort.\n",
                    ".claude/rules/large.md": big_rule.encode("utf-8"),
                },
            )
            report = hygiene.diagnose_instruction_hygiene(vault, bloat_byte_threshold=100)
            self.assertEqual(report["status"], "clean")
            self.assertEqual(report["finding_counts"].get("context_byte_bloat", 0), 0)

    def test_invalid_bloat_byte_threshold_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault = self._make_vault(tmp, {"CLAUDE.md": b"# Root\n"})
            for bad in (0, -1, True, False, 1.5, "25600"):
                with self.subTest(bad=bad):
                    report = hygiene.diagnose_instruction_hygiene(vault, bloat_byte_threshold=bad)  # type: ignore[arg-type]
                    self.assertEqual(report["status"], "error")
                    self.assertEqual(report["reason_code"], "invalid_options")

    def test_ordering_places_bloat_bytes_after_default_findings_at_cap(self) -> None:
        # Create > MAX_FINDINGS blind path references plus a bloated root file.
        refs = "\n".join(f"See `20-knowledge/missing-{i:03d}.md`" for i in range(hygiene.MAX_FINDINGS + 5))
        with tempfile.TemporaryDirectory() as tmp:
            vault = self._make_vault(tmp, {"CLAUDE.md": refs.encode("utf-8")})
            report = hygiene.diagnose_instruction_hygiene(vault, bloat_byte_threshold=10)
            self.assertEqual(report["status"], "findings")
            self.assertEqual(len(report["findings"]), hygiene.MAX_FINDINGS)
            self.assertEqual(report["findings"][-1]["kind"], "instruction_scan_incomplete")
            # Default blind_path_reference findings are not displaced by opt-in context_byte_bloat.
            self.assertEqual(report["finding_counts"].get("context_byte_bloat", 0), 0)
            self.assertEqual(report["finding_counts"].get("blind_path_reference"), hygiene.MAX_FINDINGS - 1)

    def test_cli_bloat_bytes_exit_codes_json_and_text(self) -> None:
        script = SCRIPTS / "vault_instruction_hygiene.py"
        with tempfile.TemporaryDirectory() as tmp:
            vault = self._make_vault(tmp, {"CLAUDE.md": ("한글" * 100 + "\n").encode("utf-8")})
            # 601 UTF-8 bytes
            proc_clean = subprocess.run(
                [sys.executable, str(script), "--vault", str(vault), "--bloat-bytes", "700", "--format", "json"],
                capture_output=True, text=True, encoding="utf-8",
            )
            self.assertEqual(proc_clean.returncode, 0, proc_clean.stdout + proc_clean.stderr)
            self.assertEqual(json.loads(proc_clean.stdout)["status"], "clean")

            proc_find = subprocess.run(
                [sys.executable, str(script), "--vault", str(vault), "--bloat-bytes", "500", "--format", "text"],
                capture_output=True, text=True, encoding="utf-8",
            )
            self.assertEqual(proc_find.returncode, 1, proc_find.stdout + proc_find.stderr)
            self.assertIn("instruction_hygiene_bloat_byte_threshold: 500", proc_find.stdout)
            self.assertIn("instruction_hygiene_context_byte_bloat: 1", proc_find.stdout)

            proc_err = subprocess.run(
                [sys.executable, str(script), "--vault", str(vault), "--bloat-bytes", "0"],
                capture_output=True, text=True, encoding="utf-8",
            )
            self.assertEqual(proc_err.returncode, 2)
            self.assertEqual(json.loads(proc_err.stdout)["reason_code"], "invalid_options")


if __name__ == "__main__":
    unittest.main()
