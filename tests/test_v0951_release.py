"""Regression tests for v0.95.1 (Items 1-6):
1. Second label on a line with a preceding secret (including `|`, `/`, `,`, space, and session-start Authorization: Bearer).
2. Spaced labels (`API key:`, `API Key:`, etc.) below-label masking identical to `API_KEY:`.
3. Mid-word broken labels across a line break (`pass\\nword:`, `비밀\\n번호:`, and 5-line split in MCP).
4. `/vault-init` section 7 names both `EVIDENCE_BUDGET_REASONS` when byte limits skip files.
5. `TimingGateTests.elapsed` uses CPU process time (min of 3) with `TIMING_BUDGET == 0.25` and still catches quadratic oracles.
6. `docs/verification/v0.95.0.md` appends `## Errata` without modifying `v0.95.0-review.json`.
"""
from __future__ import annotations

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "agentic-vault" / "scripts"
HOOKS = ROOT / "hooks"
for path in (str(SCRIPTS), str(HOOKS)):
    if path not in sys.path:
        sys.path.insert(0, path)

import session_start  # noqa: E402
import vault_credential_scan as scan  # noqa: E402
import vault_healthcheck as health  # noqa: E402
import vault_mcp_server as server  # noqa: E402

try:
    from test_linear_line_parsers import DETECTOR_SHAPES, OLD_SENSITIVE, PAIR, SHAPES, TIMING_BUDGET, TimingGateTests
except ModuleNotFoundError:
    from tests.test_linear_line_parsers import DETECTOR_SHAPES, OLD_SENSITIVE, PAIR, SHAPES, TIMING_BUDGET, TimingGateTests

# Synthetic made-up values assembled at runtime (never literal secrets).
JUMBLED = "Zq7" + "Rt5Wb8" + "Np4xKd93"
SIMPLE = "summer" + "2026"
FIRST = "Ab1" + "cd2Ef3"
WINTER = "winter" + "2031"


def _read_hidden(text: str, value: str) -> bool:
    return value not in server._clean_text(text, markdown=True)[0]


def _search_hidden(text: str, value: str) -> bool:
    lines = text.split("\n")
    line_no = next(i for i, row in enumerate(lines) if value in row) + 1
    return value not in server._masked_line(lines, line_no)


def _start_hidden(text: str, value: str) -> bool:
    return value not in session_start._redact_sensitive_lines(text)


class SecondLabelAndListQuoteTests(unittest.TestCase):
    """Item 1: values below a second label, list/quote markers, and session-start Authorization: Bearer."""

    def test_pipe_and_second_labels_hide_in_all_three_places(self) -> None:
        cases = (
            f"password: {FIRST} | token:\n{JUMBLED}\n",
            f"password: {FIRST} | password:\n{JUMBLED}\n",
            f"DB_PASSWORD={FIRST} Authorization: Bearer\n{JUMBLED}\n",
            f"Authorization: Bearer\n{JUMBLED}\n",
            f"Authorization: Bearer\n- {SIMPLE}\n",
            f"> Authorization: Bearer\n> {SIMPLE}\n",
            f"DB_PASSWORD={FIRST} / Authorization: Bearer\n- {SIMPLE}\n",
            f"> pwd: {WINTER} / API 키:\n> {SIMPLE}\n",
            f"password: {FIRST}, Secret access key:\n{SIMPLE}\n",
        )
        for text in cases:
            val = JUMBLED if JUMBLED in text else SIMPLE
            with self.subTest(text=text.replace("\n", " / ")):
                self.assertTrue(_read_hidden(text, val))
                self.assertTrue(_search_hidden(text, val))
                self.assertTrue(_start_hidden(text, val))

    def test_list_and_quote_markers_match_unmarked_in_read_and_search(self) -> None:
        cases = (
            (f"pwd: {WINTER} / 토큰:\n- {SIMPLE}\n", SIMPLE),
            (f"pwd: {WINTER} / secret:\n- {SIMPLE}\n", SIMPLE),
            (f"> pwd: {WINTER} / password:\n> {SIMPLE} zebrafish\n", SIMPLE),
            (f"토큰:\n- {SIMPLE}\n", SIMPLE),
            (f"secret:\n* {SIMPLE}\n", SIMPLE),
            (f"암호:\n1. {SIMPLE}\n", SIMPLE),
            (f"> secret:\n> {SIMPLE}\n", SIMPLE),
        )
        for text, val in cases:
            with self.subTest(text=text.replace("\n", " / ")):
                self.assertTrue(_read_hidden(text, val))
                self.assertTrue(_search_hidden(text, val))

    def test_table_rows_keep_existing_rules(self) -> None:
        text = f"| name | token |\n| --- | --- |\n| app | {FIRST} |\nplain line\n"
        self.assertEqual(server._clean_text(text, markdown=True)[0].splitlines()[-1], "plain line")
        self.assertIn("plain line", session_start._redact_sensitive_lines(text))

    def test_single_cell_leading_pipe_and_monotonic_withholding(self) -> None:
        # Leading pipe with only one cell keeps below-label masking (not a multi-column table row).
        pipe_note = f"| token: {FIRST} -H \"token:\n\n{JUMBLED}\n"
        self.assertTrue(_read_hidden(pipe_note, JUMBLED))
        self.assertTrue(_search_hidden(pipe_note, JUMBLED))
        self.assertTrue(_start_hidden(pipe_note, JUMBLED))
        # A note withheld by v0.95.0 stays withheld even when v0.95.1 redacts an extra line.
        key_hf = "hf" + "_" + "HeseOK9xgepRj5VL5i2mfLQqN2Z7YGUwAM"
        key_sg = "SG" + ".Jh8RaQQLPxtPxR4UvksPhZ.iuTiOI2OkaDJJQdXyb2xh68CRjDUt3B1ahjuEPs89u2"
        withheld_note = (
            f"```\n> | password | {key_hf} | and access_token:\n"
            f"> mgns01 password:\n"
            f"- - token: {key_sg},**Password:**\n"
            f"1AtrouDS\nhost: db.example.test\n```"
        )
        self.assertEqual(server._clean_text(withheld_note, markdown=True)[0], server.WITHHELD_TEXT)

    def test_benign_second_lines_remain_visible(self) -> None:
        keep_cases = (
            ("API key:\nask the desk for a new one\n", "ask the desk for a new one"),
            ("API key:\n환경 변수에서 읽는다\n", "환경 변수에서 읽는다"),
            ("token:\n4096\n", "4096"),
            (f"password: {FIRST} / token:\n{SIMPLE}\n", SIMPLE),
        )
        for text, keep in keep_cases:
            with self.subTest(keep=keep):
                self.assertFalse(_read_hidden(text, keep))
                self.assertFalse(_search_hidden(text, keep))
                self.assertFalse(_start_hidden(text, keep))


class SpacedLabelTests(unittest.TestCase):
    """Item 2: spaced `API key:` / `API Key:` behaves identically to `API_KEY:`."""

    def test_api_key_spaced_matches_api_key_underscored(self) -> None:
        for val in (JUMBLED, SIMPLE):
            for mark in ("", "- ", "> "):
                lead = "> " if mark == "> " else ""
                for spaced in ("API key:", "API Key:"):
                    t_spaced = f"{lead}{spaced}\n{mark}{val}\n"
                    t_under = f"{lead}API_KEY:\n{mark}{val}\n"
                    with self.subTest(spaced=spaced, val=val, mark=mark):
                        self.assertEqual(_read_hidden(t_spaced, val), _read_hidden(t_under, val))
                        self.assertEqual(_search_hidden(t_spaced, val), _search_hidden(t_under, val))
                        self.assertEqual(_start_hidden(t_spaced, val), _start_hidden(t_under, val))
                        self.assertTrue(_read_hidden(t_spaced, val))
                        self.assertTrue(_search_hidden(t_spaced, val))
                        self.assertTrue(_start_hidden(t_spaced, val))

    def test_private_key_label_remains_unchanged(self) -> None:
        text = f"Private key:\n{JUMBLED}\n"
        self.assertFalse(_read_hidden(text, JUMBLED))
        self.assertFalse(_search_hidden(text, JUMBLED))
        self.assertFalse(_start_hidden(text, JUMBLED))

    def test_spaced_secret_labels_keep_v0950_monotonicity(self) -> None:
        # Regression for Round 2 Blocking Finding: _WRITTEN_APART_END must not rewrite
        # 'API secret', 'access secret', or 'refresh secret' into unknown '*_secret' forms.
        for prefix in ("API", "access", "refresh", "client"):
            lbl = f"{prefix} secret"
            forms = (
                f"note\n\n{lbl}:\n{JUMBLED}\n",
                f"note\n\n{lbl}\n{JUMBLED}\n",
                f"note\n\n## {lbl}\n{JUMBLED}\n",
                f"note\n\n| app | {lbl} |\n| --- | --- |\n| app1 | {JUMBLED} |\n",
                f"note\n\n| {lbl} | {JUMBLED} |\n",
            )
            for text in forms:
                with self.subTest(label=lbl, form=text.splitlines()[2]):
                    self.assertTrue(_read_hidden(text, JUMBLED))
                    self.assertTrue(_search_hidden(text, JUMBLED))
                    self.assertTrue(_start_hidden(text, JUMBLED))
                    self.assertTrue(bool(health._secret_lines(text, False)))


class BrokenLabelTests(unittest.TestCase):
    """Item 3: mid-word broken labels across a line break."""

    def test_broken_labels_hide_value_in_all_three_places(self) -> None:
        cases = (
            f"DB_PASSWORD={FIRST} pass\nword:\n{JUMBLED}\n",
            f"DB_PASSWORD={FIRST} 비밀\n번호:\n{JUMBLED}\n",
            f"pass\nword:\n{JUMBLED}\n",
            f"비밀\n번호:\n{JUMBLED}\n",
            f"API k\ney:\n{JUMBLED}\n",
            f"tok\nen:\n{JUMBLED}\n",
        )
        for text in cases:
            with self.subTest(text=text.replace("\n", " / ")):
                self.assertTrue(_read_hidden(text, JUMBLED))
                self.assertTrue(_search_hidden(text, JUMBLED))
                self.assertTrue(_start_hidden(text, JUMBLED))

    def test_five_line_broken_korean_label_hidden_in_read_and_search(self) -> None:
        text = f"물탱크\n비밀번호\uff1a{FIRST} 비밀\n번호\n\"\n:\n{JUMBLED}\n끝\n"
        self.assertTrue(_read_hidden(text, JUMBLED))
        self.assertTrue(_search_hidden(text, JUMBLED))

    def test_unknown_joined_word_is_not_masked(self) -> None:
        text = f"hand\nbook:\n{JUMBLED}\n"
        self.assertFalse(_read_hidden(text, JUMBLED))
        self.assertFalse(_search_hidden(text, JUMBLED))
        self.assertFalse(_start_hidden(text, JUMBLED))

    def test_one_char_tail_broken_labels_including_crlf_and_trailing_space(self) -> None:
        # Regression for Round 1 Major Finding #1: _LINE_MARKS must not strip 1-char tails like '번:' or 'd:'.
        pairs = (
            ("비", "번:"), ("암", "호:"), ("토", "큰:"), ("비밀번", "호:"),
            ("passwor", "d:"), ("pw", "d:"), ("API ke", "y:"), ("toke", "n:"), ("secre", "t:"),
            (f"DB_PASSWORD={FIRST} 비", "번:"),
        )
        for head, tail in pairs:
            for eol, sp in (("\n", ""), ("\r\n", ""), ("\n", " ")):
                text = f"{head}{eol}{tail}{sp}{eol}{JUMBLED}{eol}"
                with self.subTest(head=head, tail=tail, eol=repr(eol), sp=repr(sp)):
                    self.assertTrue(_read_hidden(text, JUMBLED))
                    self.assertTrue(_search_hidden(text, JUMBLED))
                    self.assertTrue(_start_hidden(text, JUMBLED))

    def test_broken_label_with_same_line_value_hides_line2_not_line3(self) -> None:
        # Regression for Round 1 Major Finding #2: same-line value triggers beside_hit without touching line 3.
        unrelated = "a1b2c3d4"
        cases = (
            (f"pass\nword: {JUMBLED}\n{unrelated}\n", False),
            (f"sec\nret: {JUMBLED}\n{unrelated}\n", False),
            (f"API_K\nEY: {JUMBLED}\n{unrelated}\n", False),
            (f"access_t\noken: {JUMBLED}\n{unrelated}\n", False),
            (f"비\n번: {JUMBLED}\n{unrelated}\n", False),
            # secret_filter matches `비밀\s*번호` across lines, so _clean_text already withholds whole in v0.95.0.
            (f"비밀\n번호: {JUMBLED}\n{unrelated}\n", True),
            (f"DB_PASSWORD={FIRST} pass\nword: {JUMBLED}\n{unrelated}\n", False),
            (f"pass\nword={JUMBLED}\n{unrelated}\n", False),
            # Regression for Round 2 Minor Finding #2: non-final-word splits and inline bold.
            (f"AP\nI key: {JUMBLED}\n{unrelated}\n", False),
            (f"Secret acc\ness key: {JUMBLED}\n{unrelated}\n", False),
            (f"pass\n**word:** {JUMBLED}\n{unrelated}\n", False),
        )
        for text, already_withheld in cases:
            with self.subTest(text=text.splitlines()[:2]):
                vbl = scan.values_below_labels(text.splitlines())
                self.assertIn(1, vbl)
                self.assertNotIn(2, vbl)
                self.assertTrue(_read_hidden(text, JUMBLED))
                self.assertTrue(_search_hidden(text, JUMBLED))
                self.assertTrue(_start_hidden(text, JUMBLED))
                if already_withheld:
                    cleaned, _ = server._clean_text(text, markdown=True)
                    self.assertEqual(cleaned, server.WITHHELD_TEXT)
                else:
                    self.assertFalse(_read_hidden(text, unrelated))
                self.assertFalse(_search_hidden(text, unrelated))
                self.assertFalse(_start_hidden(text, unrelated))

    def test_inline_bold_and_yaml_block_broken_labels(self) -> None:
        # Regression for Round 2 Minor Finding #2: bolded second half and multi-word YAML block scalar.
        cases = (
            f"pass\n**word:**\n{JUMBLED}\n",
            f"pass\n**word**:\n{JUMBLED}\n",
            f"AP\nI key: |\n{JUMBLED}\n",
            f"access\n_token:\n{JUMBLED}\n",
        )
        for text in cases:
            with self.subTest(text=text.splitlines()[:2]):
                self.assertTrue(_read_hidden(text, JUMBLED))
                self.assertTrue(_search_hidden(text, JUMBLED))
                self.assertTrue(_start_hidden(text, JUMBLED))

    def test_below_hidden_on_large_benign_list_is_fast(self) -> None:
        # Regression for Round 1 Major #3 and Round 2 Minor #1: benign bullet lists—even
        # with a matching list-prefixed label/value pair—must avoid O(N) _ends_a_secret calls.
        from unittest import mock
        base = [f"- 2026-12-01 09:00 | Claude | [ops] entry number {i}" for i in range(5_000)]
        for name, prefix, expect_found, max_calls in (
            ("pure", [], set(), 0),
            ("tok_2000", ["- 토큰:", "- 2000자 제한"], {1}, 32),
            ("secret_none", ["secret:", "- none"], {1}, 32),
            ("secret_summer", ["secret:", "- summer2026"], {1}, 32),
        ):
            lines = prefix + base
            with self.subTest(case=name):
                with mock.patch.object(server, "_ends_a_secret", wraps=server._ends_a_secret) as spy:
                    found = server._below_hidden(lines, lines, reach_limit=4, strip_marks=True)
                self.assertEqual(found, expect_found)
                self.assertLessEqual(spy.call_count, max_calls)


class VaultInitBudgetReasonsTests(unittest.TestCase):
    """Item 4: `/vault-init` section 7 names both EVIDENCE_BUDGET_REASONS."""

    def test_vault_init_names_both_evidence_budget_reasons(self) -> None:
        text = (ROOT / "commands" / "vault-init.md").read_text(encoding="utf-8")
        section7 = text.split("\n## 7. ", 1)[1].split("\n## ", 1)[0]
        self.assertEqual(len(health.EVIDENCE_BUDGET_REASONS), 2)
        for reason in health.EVIDENCE_BUDGET_REASONS:
            with self.subTest(reason=reason):
                self.assertIn(reason, section7)
        self.assertIn("크기 한도", section7)

    def test_repro_large_note_causes_budget_skip_on_cp949_readme(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av-v0951-init-") as tmp:
            vault = Path(tmp)
            (vault / "00-meta").mkdir(parents=True)
            (vault / "notes").mkdir(parents=True)
            (vault / "00-meta" / "vault-config.json").write_text(
                '{"vault_name":"test","required_keys":["title"],"enums":{},'
                '"index_note":"","log_note":"","hot_note":"","handoff_note":"",'
                '"ssot_note":"","rules_dir":"","health_report":"00-meta/health-report.md"}\n',
                encoding="utf-8",
            )
            (vault / "README.md").write_bytes("한글 안내\n".encode("cp949"))
            (vault / "notes" / "long.md").write_text(
                "---\ntitle: long\n---\n" + ("pots and ferns\n" * 70_000),
                encoding="utf-8",
            )
            done = subprocess.run(
                [sys.executable, str(SCRIPTS / "vault_healthcheck.py"), "--vault", str(vault)],
                capture_output=True, text=True, encoding="utf-8", timeout=120,
            )
            self.assertIn("읽기 실패", done.stdout)
            report = (vault / "00-meta" / "health-report.md").read_text(encoding="utf-8")
            sec14 = report.split("## 14. ", 1)[1].split("\n## ", 1)[0]
            self.assertIn("README.md", sec14)
            self.assertTrue(any(reason in sec14 for reason in health.EVIDENCE_BUDGET_REASONS), sec14)


class TimingGateProcessTimeTests(unittest.TestCase):
    """Item 5: TimingGateTests uses process_time min-of-3, keeps TIMING_BUDGET=0.25, catches old oracles."""

    def test_budget_unchanged_and_old_oracle_still_fails(self) -> None:
        self.assertEqual(TIMING_BUDGET, 0.25)
        gate = TimingGateTests()
        source = (ROOT / "tests" / "test_linear_line_parsers.py").read_text(encoding="utf-8")
        elapsed_block = source.split("def elapsed(", 1)[1].split("def test_", 1)[0]
        self.assertIn("process_time", elapsed_block)
        self.assertNotIn("perf_counter", elapsed_block)
        # An old super-linear oracle still exceeds TIMING_BUDGET.
        old_atx = PAIR["ssot ATX heading"].oracle
        self.assertGreater(gate.elapsed(old_atx, SHAPES["ssot ATX heading"]), TIMING_BUDGET)
        self.assertGreater(gate.elapsed(OLD_SENSITIVE.search, (DETECTOR_SHAPES[0],)), TIMING_BUDGET)


class VerificationErrataTests(unittest.TestCase):
    """Item 6: v0.95.0.md carries dated Errata; v0.95.0-review.json stays untouched."""

    def test_v0950_md_has_errata_correcting_git_limit(self) -> None:
        text = (ROOT / "docs" / "verification" / "v0.95.0.md").read_text(encoding="utf-8")
        self.assertIn("\n## Errata\n", text)
        errata = text.split("\n## Errata\n", 1)[1]
        self.assertIn("v0.95.1", errata)
        self.assertIn("git before 2.18", errata)
        self.assertIn("pre-commit", errata)
        self.assertIn("Windows", errata)
        self.assertIn("docs/stale-lines.md", errata)


if __name__ == "__main__":
    unittest.main()
