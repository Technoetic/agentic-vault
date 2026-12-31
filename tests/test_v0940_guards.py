"""Comparisons that no test held yet, and two texts that led into a dead end.

- A restore reads every file it wrote once more and compares it with the snapshot's record.
- One removed deny rule is enough to be the main reason and the next action of the drift report.
- Notes that fill the total read limit of a search exactly are all searched.
- `/vault-init` asks for a missing git name or address before the first commit.
- A decision that is written and linked as the template says is found by the full check. Old
  headings with more text are found the way both texts say, and keep working next to the short ones.

The first three pass on the code they were written for and fail when the named comparison is
switched off or moved by one. Vaults are made up and live in temporary folders.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest import mock

try:
    from _git_env import isolate_git
    from test_healthcheck_summary import run_healthcheck
    from test_vault_init_cleanliness import _scaffold_vault
except ImportError:  # run as tests.<module> from the repository root
    from tests._git_env import isolate_git
    from tests.test_healthcheck_summary import run_healthcheck
    from tests.test_vault_init_cleanliness import _scaffold_vault


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "agentic-vault" / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
import backup_vault  # noqa: E402
import vault_policy_drift  # noqa: E402
import vault_recall  # noqa: E402

CONFIG = "00-meta/vault-config.json"


class _TemporaryRoot(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        isolate_git(self, ceiling=self.root)

    def write(self, relative: str, data: str | bytes) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data.encode("utf-8") if isinstance(data, str) else data)
        return path


class RestoreComparisonTests(_TemporaryRoot):
    def test_a_file_damaged_after_it_was_written_stops_the_restore(self) -> None:
        original = "# 견적\n\n합계에서 한 번만 반올림한다.\n".encode("utf-8")
        self.write(f"vault/{CONFIG}", "{}")
        self.write("vault/20-knowledge/quote.md", original)
        snapshot = backup_vault.create_backup(self.root / "vault", self.root / "backups")
        copy_file = backup_vault._copy_file
        damaged = []

        def copy_then_damage(source, destination):
            record = copy_file(source, destination)
            if Path(destination).name == "quote.md":
                Path(destination).write_bytes(b"?" * len(original))  # the size still fits
                damaged.append(destination)
            return record

        with mock.patch.object(backup_vault, "_copy_file", side_effect=copy_then_damage), \
                self.assertRaisesRegex(backup_vault.BackupError, "^restored file checksum mismatch$"):
            backup_vault.restore_snapshot(snapshot, self.root / "damaged")
        self.assertEqual(len(damaged), 1)

        backup_vault.restore_snapshot(snapshot, self.root / "restored")
        self.assertEqual((self.root / "restored/20-knowledge/quote.md").read_bytes(), original)


class OneRemovedDenyRuleTests(_TemporaryRoot):
    def test_one_removed_rule_is_the_reason_and_sets_the_next_action(self) -> None:
        kept, removed = "Read(90-assets/**)", "Read(10-inbox/_processed/**)"
        vault = self.write(f"vault/{CONFIG}", '{"vault_name": "drift"}').parents[1]
        settings = "vault/.claude/settings.json"
        self.write(settings, json.dumps({"permissions": {"deny": [kept, removed]}}))
        recorded = vault_policy_drift.record_policy_baseline(vault, plugin_root=ROOT)
        self.assertEqual(recorded["deny_rules_recorded"], 2)
        self.assertEqual(vault_policy_drift.diagnose_policy_drift(vault, plugin_root=ROOT)["status"], "clean")

        self.write(settings, json.dumps({"permissions": {"deny": [kept]}}))
        report = vault_policy_drift.diagnose_policy_drift(vault, plugin_root=ROOT)
        self.assertEqual(
            {key: report[key] for key in ("status", "reason_code", "next_action", "deny_rules_removed")},
            {"status": "drift_detected", "reason_code": "deny_rules_removed",
             "next_action": "review_settings_deny_rules_and_hook_diffs", "deny_rules_removed": 1})
        # The report never quotes a rule; the digest says which one is gone.
        self.assertEqual(report["drift_findings"], [{
            "kind": "deny_rules_removed", "source": ".claude/settings.json", "removed_count": 1,
            "removed_digest_prefixes": [hashlib.sha256(removed.encode("utf-8")).hexdigest()[:12]]}])
        self.assertIn("policy_drift: drift_detected (deny_rules_removed)", vault_policy_drift.text_lines(report))


class ExactReadLimitTests(_TemporaryRoot):
    LIMIT = 512 * 1024  # the smallest total that the setting accepts
    NOTES = ("20-knowledge/first.md", "20-knowledge/last.md")

    def search(self, total: int) -> tuple[list[str], dict]:
        """Search two notes that hold the word and together have this many bytes."""
        self.write(f"vault/{CONFIG}", json.dumps({"recall": {"max_total_read_bytes": self.LIMIT}}))
        filler = "ordinary line of a long note\n"
        for path, size in zip(self.NOTES, (total // 2, total - total // 2)):
            text = "needle evidence\n" + filler * (size // len(filler) + 1)
            note = self.write(f"vault/{path}", text[:size - 1] + "\n")
            self.assertEqual(note.stat().st_size, size)
        result = vault_recall.recall(self.root / "vault", "needle")
        self.assertEqual(result["diagnostics"]["limits"]["total_read_bytes"], self.LIMIT)
        return sorted(match["path"] for match in result["matches"]), result["diagnostics"]

    def test_notes_that_fill_the_limit_exactly_are_all_searched(self) -> None:
        found, diagnostics = self.search(self.LIMIT)
        self.assertEqual(found, list(self.NOTES))
        self.assertEqual(diagnostics["omissions"], [])
        self.assertEqual(diagnostics["omitted_total_byte_limit"], 0)
        self.assertTrue(diagnostics["search_complete"])

        # One byte more is over the limit, so the sizes above really lie on it.
        found, diagnostics = self.search(self.LIMIT + 1)
        self.assertEqual(len(found), 1)
        self.assertIn("total_byte_limit", diagnostics["omissions"])
        self.assertFalse(diagnostics["search_complete"])


class FirstCommitTextTests(unittest.TestCase):
    def test_init_asks_for_a_missing_name_and_address_before_the_first_commit(self) -> None:
        text = (ROOT / "commands" / "vault-init.md").read_text(encoding="utf-8")
        section = text.split("\n## 6. ", 1)[1].split("\n## ", 1)[0]
        steps = [line for line in section.splitlines() if "`git config user.name`" in line]
        self.assertEqual(len(steps), 1)
        for literal in ("커밋하기 전에", "하나라도 비어 있으면", "로그인 계정·PC 사용자 이름·다른 저장소의 값을 스스로 가져다 쓰지 말고",
                        "사용자에게 물은 뒤", "이 볼트에만 설정", "스테이징한 채로 두고", "첫 커밋이 아직 남아 있다", "마치는 방법"):
            with self.subTest(literal=literal):
                self.assertIn(literal, steps[0])
        # Look at both values, set both for this vault alone, finish the commit: these commands and no others.
        self.assertEqual(re.findall(r"`(git [^`]+)`", steps[0]), [
            "git config user.name", "git config user.email",
            'git config user.name "<이름>"', 'git config user.email "<메일>"', 'git commit -m "볼트 초기화"'])
        self.assertNotRegex(text, r"git config[^`\n]*--global")


class DecisionLinkTests(_TemporaryRoot):
    """The decisions template's own example, filled in, and the links that the template shows."""

    def setUp(self) -> None:
        super().setUp()
        self.vault = self.root / "vault"
        self.vault.mkdir()
        _scaffold_vault(self.vault, project_name="Alpha")
        self.decisions = self.vault / "50-projects" / "Alpha" / "Alpha decisions.md"
        self.intro, _, example = self.decisions.read_text(encoding="utf-8").partition("\n## ADR-000")
        self.example = "## ADR-000" + example

    def filled(self, number: str, title: str) -> str:
        """One decision in the form of the template's example."""
        entry, count = re.subn(r"\(형식 예시[^)]*\)", title, self.example.replace("ADR-000", number))
        self.assertEqual(count, 1)
        return entry

    def full_check(self, *entries: str, links: tuple[str, ...] = ()) -> tuple[list[str], list[str]]:
        """Write the entries and a second note with one link per line; returns the lines of that
        note with a `missing-anchor` warning, and the lines of section 14d."""
        self.decisions.write_text("\n\n".join([self.intro, *entries]) + "\n", encoding="utf-8", newline="\n")
        note = self.vault / "20-knowledge" / "concepts" / "Quote rounding.md"
        note.write_text("\n".join([
            "---", 'title: "Quote rounding"', "type: concept", "status: active", "ai_priority: medium", "tags: [demo]",
            "created: 2026-11-16", "updated: 2026-11-16", "---", "", *links, "", "[[Alpha decisions]]", ""]),
            encoding="utf-8", newline="\n")
        code, output, errors = run_healthcheck("--vault", str(self.vault))
        self.assertEqual(code, 0, output + errors)
        report = (self.vault / "00-meta" / "health-report.md").read_text(encoding="utf-8").splitlines()
        lines, warned = note.read_text(encoding="utf-8").splitlines(), []
        for line in report:
            if "[missing-anchor]" in line and not line.startswith("  ["):  # that line explains the code
                place = re.search(r"Quote rounding\.md:(\d+)", line)
                self.assertIsNotNone(place, line)  # no other note may have one
                warned.append(lines[int(place[1]) - 1])
        return warned, [line for line in report if ": ADR-" in line]

    def test_a_decision_written_and_linked_as_the_template_says_is_found(self) -> None:
        link = re.search(r"\[\[[^\]]*#ADR-001\]\]", self.intro)[0]
        self.assertEqual(link, "[[Alpha decisions#ADR-001]]")
        missing = "[[Alpha decisions#ADR-009]]"  # shows that the check looks at this note
        warned, _ = self.full_check(
            self.filled("ADR-001", "합계 반올림"),
            "## ADR-002 | 2026-01-02 | 견적 유효 기간\n\n- **상태:** 채택",
            "## ADR-003 — 납기 표기\n\n- **상태:** 채택",
            links=(link, "[[Alpha decisions]] ADR-002", "[[Alpha decisions#ADR-003 — 납기 표기]]", missing))
        self.assertEqual(warned, [missing])

    def test_old_headings_are_found_the_way_both_texts_say(self) -> None:
        rules = (ROOT / "skills" / "agentic-vault" / "references" / "linking-rules.md").read_text(encoding="utf-8")
        for text in (self.intro, rules):
            self.assertIn("`##` 뒤의 글 전체를 앵커로 적어 가리킨다. 그 글에 `|`·`#`·백틱·대괄호가 들어 있으면", text)
        plain = ["ADR-001 — 납기 표기", "ADR-002: 통화 (2026-01-05)", "ADR-003 **굵은** snake_case 값"]
        marked = ["ADR-004 | 2026-01-02 | 견적 유효 기간", "ADR-005 — `max_retry` 기본값 3",
                  "ADR-006 — [[Quote rounding]] 채택", "ADR-007 — 끝 해시 ##"]
        whole = [f"[[Alpha decisions#{heading}]]" for heading in plain + marked]
        numbers = [f"[[Alpha decisions]] {heading[:7]}" for heading in marked]
        warned, _ = self.full_check(*(f"## {heading}\n\n- **상태:** 채택" for heading in plain + marked),
                                    links=(*whole, *numbers))
        self.assertCountEqual(warned, whole[len(plain):])  # with such a character only the link to the note works

    def test_short_and_old_headings_share_one_number_in_the_duplicate_list(self) -> None:
        old = "## ADR-007 | 2026-01-02 | 견적 유효 기간\n\n- **상태:** 채택"
        short = "## ADR-007\n\n- **제목:** 합계 반올림 (2026-01-03)\n- **상태:** 채택"
        for entries in ((short, short), (short, old), (old, old)):
            with self.subTest(headings=[entry.splitlines()[0] for entry in entries]):
                _, duplicates = self.full_check(*entries)
                self.assertEqual(len(duplicates), 1, duplicates)
                self.assertIn("Alpha decisions.md: ADR-007 ×2", duplicates[0])


if __name__ == "__main__":
    unittest.main()
