"""A removal that names what it removes, and messages that are true where v0.94.0 was vague or silent.

Damaged install records, a removal that is stopped halfway, a front matter without its closing line above
paragraphs of links, and three limits that the documents name. Vaults are made up and live in temporary folders.
"""
from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import re
import shutil
import sys
import tempfile
import unittest
from unittest import mock

try:
    from _git_env import isolate_git
    import test_v0940_checker as checker
    import test_v0940_stale_lines as stale_cases
except ImportError:  # run as tests.<module> from the repository root
    from tests._git_env import isolate_git
    from tests import test_v0940_checker as checker
    from tests import test_v0940_stale_lines as stale_cases

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills/agentic-vault/scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import vault_healthcheck as health  # noqa: E402
import vault_install_state as state  # noqa: E402

GUARD = "00-meta/scripts/deny-guard.py"
CHECKER = "00-meta/scripts/vault_healthcheck.py"
UNNEEDED = "00-meta/scripts/vault_recall.py"
NOT_CLOSED = "마지막 키 아래에 닫는 줄(`---`)이 빠졌는지 먼저 본다"


def run_cli(*args: str) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = state.main(list(args))
    return code, out.getvalue()


class RemovalTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="av-removal-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        isolate_git(self, ceiling=self.root)
        self.vault = self.new_vault("vault")

    def new_vault(self, name: str) -> Path:
        vault = self.root / name
        (vault / "00-meta").mkdir(parents=True)
        (vault / "note.md").write_text("a note\n", encoding="utf-8")
        self.assertEqual(state.copy_commit_check(vault, apply=True)["status"], "applied")
        return vault

    def files(self) -> set[str]:
        return {path.relative_to(self.vault).as_posix() for path in self.vault.rglob("*") if path.is_file()}

    def guard_in_use(self) -> None:
        shutil.copyfile(ROOT / "assets/adapters/deny-guard/deny-guard.py", self.vault / GUARD)
        (self.vault / ".claude").mkdir()
        hook = {"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": f"python {GUARD}"}]}]}}
        (self.vault / ".claude/settings.json").write_text(json.dumps(hook), encoding="utf-8")

    def damage(self, change) -> None:
        """Change the record by hand: without its own digest it was taken as it is."""
        record = self.vault / state.STATE_REL
        doc = json.loads(record.read_text(encoding="utf-8"))
        del doc["manifest_sha256"]
        text = change(doc)
        record.write_text(text if isinstance(text, str) else json.dumps(doc), encoding="utf-8")

    def test_the_reason_why_the_record_goes_is_true_beside_a_file_that_was_copied_later(self) -> None:
        state.record_install_state(self.vault)
        self.guard_in_use()
        for apply in ((), ("--apply",)):
            code, out = run_cli("uninstall", "--vault", str(self.vault), "--format", "text", *apply)
            self.assertEqual(code, 0)
            self.assertIn(f"  설치 기록(이 기록으로 확인할 엔진 파일이 남지 않으므로 함께 지움)\n    - {state.STATE_REL}\n", out)
            self.assertIn(f"    - {GUARD}\n", out[out.index("남는 파일 1개"):])
        self.assertEqual(self.files(), {"note.md", GUARD, ".claude/settings.json"})

    def test_the_words_for_a_file_that_stays_are_true_for_each(self) -> None:
        # Without a record: a checker without its stamp, a user's AGENTS.md, a plugin program copied by hand, a user's program.
        checker = self.vault / CHECKER
        checker.write_text(checker.read_text(encoding="utf-8").replace("engine=", "motor="), encoding="utf-8", newline="\n")
        (self.vault / "AGENTS.md").write_text("# mine\n", encoding="utf-8")
        shutil.copyfile(SCRIPTS / "backup_vault.py", self.vault / "00-meta/scripts/backup_vault.py")
        (self.vault / "00-meta/scripts/my.py").write_text("print()\n", encoding="utf-8")
        edited = self.vault / UNNEEDED.replace("vault_recall", "vault_credential_scan")
        edited.write_text(edited.read_text(encoding="utf-8") + "# mine\n", encoding="utf-8", newline="\n")
        out = run_cli("uninstall", "--vault", str(self.vault), "--format", "text")[1]
        groups = dict(re.findall(r"(?m)^  (\S.*)\n((?:    - .*\n)+)", out[out.index("남는 파일"):]))
        self.assertEqual({line.removeprefix("    - ") for line in groups["플러그인이 넣은 파일로 확인되지 않음"].splitlines()},
                         {"AGENTS.md", CHECKER, "00-meta/scripts/backup_vault.py", "00-meta/scripts/my.py"})
        self.assertIn(edited.name, groups["이 플러그인이 아는 배포본과 다름"])

    def test_preview_and_result_name_the_files_that_go(self) -> None:
        def edited() -> None:
            (self.vault / CHECKER).write_bytes(b"# mine\n")

        cases = {
            "no record": lambda: None,
            "recorded": lambda: state.record_install_state(self.vault),
            "recorded, then edited": lambda: (state.record_install_state(self.vault), edited()),
            "edited, then recorded": lambda: (edited(), state.record_install_state(self.vault)),
            "recorded, one file gone": lambda: (state.record_install_state(self.vault), (self.vault / CHECKER).unlink()),
            "a record of an earlier version": lambda: (
                state.record_install_state(self.vault), self.damage(lambda doc: doc.pop("content_checked") and None)),
            "a guard in use": lambda: (self.guard_in_use(), state.record_install_state(self.vault)),
        }
        for number, (name, prepare) in enumerate(cases.items()):
            with self.subTest(name):
                self.vault = self.new_vault(f"preview-{number}")
                prepare()
                before = self.files()
                planned = json.loads(run_cli("uninstall", "--vault", str(self.vault))[1])
                listed = run_cli("uninstall", "--vault", str(self.vault), "--format", "text")[1]
                self.assertEqual(self.files(), before)
                code, out = run_cli("uninstall", "--vault", str(self.vault), "--apply")
                done = json.loads(out)
                gone = before - self.files()
                self.assertEqual((code, set(planned["removable"]), set(done["removed"])), (0, gone, gone))
                self.assertEqual(set(re.findall(r"^    - (.*)$", listed.partition("남는 파일")[0], re.MULTILINE)), gone)
                self.assertEqual(state.STATE_REL in gone,
                                 name not in ("no record", "recorded, then edited", "a guard in use"))

    def test_a_record_that_cannot_be_written_again_is_refused_before_a_file_goes(self) -> None:
        self.guard_in_use()  # it stays, so the record would have to be written again
        shutil.copyfile(SCRIPTS / "vault_recall.py", self.vault / UNNEEDED)
        state.record_install_state(self.vault)
        whole = (self.vault / state.STATE_REL).read_bytes()
        digest = "0" * 64
        broken = {
            "a path": lambda doc: doc["entries"].append({"path": "00-meta/\ud800.py", "ownership": "managed", "sha256": digest}),
            "a user's path": lambda doc: doc["entries"].append({"path": "\ud800", "ownership": "user_owned"}),
            "a value": lambda doc: doc.update(host="\ud800"),
            "a key": lambda doc: doc.update({"\ud800": 1}),
            "a number without end": lambda doc: json.dumps(doc)[:-1] + ', "n": 1e999}',
            "a list": lambda doc: "[1]",
            "one file in two spellings": lambda doc: doc["entries"].append(
                dict(doc["entries"][0], path=doc["entries"][0]["path"].replace("/", "\\"))),
            "one odd spelling": lambda doc: doc["entries"][0].update(path=doc["entries"][0]["path"].replace("/", "\\")),
            "a leading slash": lambda doc: doc["entries"][0].update(path="/" + doc["entries"][0]["path"]),
            "a doubled slash": lambda doc: doc["entries"][0].update(path=doc["entries"][0]["path"].replace("/", "//", 1)),
            "a dot as a folder": lambda doc: doc["entries"][0].update(path=doc["entries"][0]["path"].replace("/", "/./", 1)),
            "200 levels": lambda doc: json.dumps(doc)[:-1] + ', "n": ' + "[" * 200 + "]" * 200 + "}",
        }
        before = self.files()
        for name, change in broken.items():
            with self.subTest(name):
                (self.vault / state.STATE_REL).write_bytes(whole)
                self.damage(change)
                code, out = run_cli("status", "--vault", str(self.vault))
                self.assertEqual((code, json.loads(out)["status"]), (1, "invalid_state"))
                for command in ("uninstall", "remove-unneeded"):
                    for apply in ((), ("--apply",)):
                        code, out = run_cli(command, "--vault", str(self.vault), "--format", "text", *apply)
                        self.assertEqual(code, 2, out)
                        self.assertIn(f"기록 파일 {state.STATE_REL}이 손상되었거나", out)
                        self.assertIn("아무것도 지우지 않았습니다", out)
                self.assertEqual(self.files(), before)
        # A new record takes the place of the damaged one; it reads nothing from it.
        self.assertEqual(run_cli("record", "--vault", str(self.vault))[0], 0)
        self.assertEqual(run_cli("status", "--vault", str(self.vault))[0], 0)
        self.assertEqual(run_cli("uninstall", "--vault", str(self.vault), "--apply")[0], 0)

    def test_a_record_of_more_than_16_levels_is_damaged_before_anything_writes_it(self) -> None:
        # Since Python 3.14 nothing but the memory ends the writing of 100,000 levels with indentation.
        state.record_install_state(self.vault)
        whole = (self.vault / state.STATE_REL).read_bytes()
        write, written = state._record_bytes, []
        for brackets, readable in ((15, True), (16, False), (900, False), (100_000, False)):
            for opening, closing in ("[]", ('{"a":', "}")):
                with self.subTest(levels=brackets + 1, opening=opening):
                    (self.vault / state.STATE_REL).write_bytes(whole)
                    self.damage(lambda doc: json.dumps(doc)[:-1] + ', "n": ' + opening * brackets + "1" + closing * brackets + "}")
                    written.clear()
                    with mock.patch.object(state, "_record_bytes", lambda doc: written.append(1) or write(doc)):
                        answer = json.loads(run_cli("status", "--vault", str(self.vault))[1])
                    self.assertEqual((answer["status"] != "invalid_state", bool(written)), (readable, readable), answer["status"])
                    if brackets in (16, 900):
                        self.assertEqual(state._load_manifest(self.vault)[1:], ("invalid_schema", "invalid"))

    def test_odd_values_in_a_record_end_in_an_answer(self) -> None:
        digest = "0" * 64
        odd = {
            "nul": lambda doc: doc["entries"].append({"path": "00-meta/scripts/a\0.py", "ownership": "managed", "sha256": digest}),
            "parent": lambda doc: doc["entries"].append({"path": "../note.md", "ownership": "managed", "sha256": digest}),
            "absolute": lambda doc: doc["entries"].append({"path": "/note.md/x", "ownership": "managed", "sha256": digest}),
            "long": lambda doc: doc["entries"].append({"path": "a" * 40_000, "ownership": "user_owned"}),
            "deep": lambda doc: doc["entries"].append({"path": "a/" * 20_000 + "b", "ownership": "user_owned"}),
            "types": lambda doc: doc["entries"][0].update(ownership=["managed"], sha256={"a": 1}),
            "version": lambda doc: doc.update(engine_version="9" * 5_000 + ".1.1"),
            "nested": lambda doc: json.dumps(doc)[:-1] + ', "n": ' + "[" * 100_000 + "]" * 100_000 + "}",
        }
        for number, (name, change) in enumerate(odd.items()):
            with self.subTest(name):
                self.vault = self.new_vault(f"odd-{number}")
                state.record_install_state(self.vault)
                self.damage(change)
                for command in ("status", "copy-check", "remove-unneeded", "uninstall"):
                    self.assertIsInstance(json.loads(run_cli(command, "--vault", str(self.vault))[1]), dict)
                before = self.files()
                report = json.loads(run_cli("uninstall", "--vault", str(self.vault), "--apply")[1])
                self.assertEqual(set(report["removed"]), before - self.files())
                self.assertIn("note.md", self.files())

    def test_a_removal_that_is_stopped_halfway_says_what_is_gone(self) -> None:
        unlink, calls = state.os.unlink, []

        def third_time(path, *args, **kwargs):
            calls.append(path)
            if len(calls) == 3:
                raise KeyboardInterrupt
            return unlink(path, *args, **kwargs)

        for command, name, fault in (
            ("remove-unneeded", "_update_record", RuntimeError("no")),
            ("uninstall", None, None),
            ("uninstall", "_claude_md_lines", MemoryError()),
        ):
            for output in ("json", "text"):
                with self.subTest(command=command, name=name, output=output):
                    self.vault = self.new_vault(f"stopped-{command}-{name}-{output}")
                    shutil.copyfile(SCRIPTS / "vault_recall.py", self.vault / UNNEEDED)
                    state.record_install_state(self.vault)
                    before = self.files()
                    calls.clear()
                    stop = mock.patch.object(state, name, side_effect=fault) if name else (
                        mock.patch.object(state.os, "unlink", third_time))
                    with stop:
                        try:
                            code, out = run_cli(command, "--vault", str(self.vault), "--apply", "--format", output)
                        except KeyboardInterrupt:  # it would end the whole test run
                            self.fail("the list of what is gone is lost")
                    gone = before - self.files()
                    self.assertTrue(gone)
                    self.assertEqual(code, 2)
                    self.assertIn("stopped_after_removal:", out)
                    self.assertEqual(set(json.loads(out)["removed"] if output == "json" else
                                         re.findall(r"^    - (.*)$", out, re.MULTILINE)), gone)
                    self.assertEqual(run_cli(command, "--vault", str(self.vault), "--apply")[0], 0)

    def test_nothing_is_reported_as_gone_when_nothing_is(self) -> None:
        with mock.patch.object(state, "_remove_files", side_effect=OSError(5, "no")):
            code, out = run_cli("uninstall", "--vault", str(self.vault), "--apply")
        self.assertEqual((code, json.loads(out)["reason_code"]), (2, "os_error:no"))


class ClosingLineTests(unittest.TestCase):
    """A body that was read as front matter and that holds only links."""

    def test_the_closing_line_is_asked_for_at_the_first_link_of_the_body(self) -> None:
        plain = "스테이징 차단: 20-knowledge/n.md:{} — 프런트매터 내 따옴표 없는 위키링크: {}"
        for body, first, shown in (("[[n1]]\n\n[[n2]]\n", 6, "[[n1]]"), ("[[n1]] [[n3]]\n\n[[n2]]\n", 6, "[[n1]] [[n3]]"),
                                   ("![[n1.png]]\n\n[[n2]]\n", 6, "![[n1.png]]"),
                                   ("[[n1]]에서 정했다.\n\n[[n2]]\n", 6, "[[n1]]에서 정했다.")):
            with self.subTest(body=body):
                errors = checker.commit_errors(f"{checker.GOOD}\n\n{body}")
                self.assertEqual(len(errors), 2)
                self.assertTrue(errors[0].startswith(plain.format(first, shown) + f" — {NOT_CLOSED}"), errors)
                self.assertEqual(errors[1], plain.format(first + 2, "[[n2]]"))
                self.assertEqual(checker.commit_errors(checker.GOOD, body=body), [])  # the repair that it asks for

    def test_a_list_of_links_below_a_key_that_has_its_value_gets_the_hint(self) -> None:
        for top in ("", "\nrelated: []", '\nrelated: "[[n3]]"', '\nrelated:\n  - "[[n3]]"', "\nproject: 가  # 메모"):
            for body in ("- [[n1]]\n- [[n2]]\n", "- [[n1]]\n\n- [[n2]]\n", "* [[n1]]\n* [[n2]]\n", "- [ ] [[n1]]\n",
                         "# 제목\n\n- [[n1]]\n", "**[[n1]]**\n", "-\t[[n1]]\n"):
                with self.subTest(top=top, body=body):
                    errors = checker.commit_errors(f"{checker.GOOD}{top}\n\n{body}")
                    self.assertEqual([NOT_CLOSED in error for error in errors], [True] + [False] * (len(errors) - 1), errors)
                    self.assertIn("[[n1]]", errors[0])
                    self.assertEqual(checker.commit_errors(f"{checker.GOOD}{top}", body=body), [])
        # A heading below a blank line starts the body also below a key without a value.
        self.assertIn(NOT_CLOSED, "".join(checker.commit_errors(f"{checker.GOOD}\nrelated:\n\n# 제목\n\n- [[n1]]")))

    def test_a_link_as_the_value_of_a_key_keeps_its_message(self) -> None:
        for front in ("related:\n  - [[n1]]\n  - [[n2]]", "related:\n\n  - [[n1]]", "related:\n\n- [[n1]]", "related: [[n1]]",
                      "related:\n\n  [[n1]]", "related: [\n\n[[n1]]\n]", "[[n1]]", "- [[n1]]", "related: # 메모\n\n- [[n1]]",
                      "related:\n# 메모\n- [[n1]]", "related:\n  # 메모\n\n- [[n1]]", 'related:\n- "[[n3]]"\n\n- [[n1]]'):
            with self.subTest(front=front):
                errors = checker.commit_errors(f"{checker.GOOD}\n{front}")
                self.assertTrue(errors)
                self.assertNotIn(NOT_CLOSED, "".join(errors))
        # Above the last required key the closing line is not what is missing.
        self.assertNotIn(NOT_CLOSED, "".join(checker.commit_errors('title: "가"\n\n[[n1]]\n\ntype: concept\nstatus: active')))

    def test_the_hint_comes_once(self) -> None:
        errors = checker.commit_errors(f"{checker.GOOD}\n\n[[n1]]\n\n오늘 정했다.\n\n[[n2]]")
        self.assertEqual([NOT_CLOSED in error for error in errors], [True, False, False], errors)

    def test_the_full_check_says_the_same_and_counts_the_same(self) -> None:
        run = checker.FullRun({"20-knowledge/n.md": checker.note(f"{checker.GOOD}\n\n[[n1]]\n\n[[n2]]\n"),
                               "00-meta/index.md": checker.index("n")})
        listed = run.section(4)
        self.assertTrue(listed[0].startswith(f"- 20-knowledge/n.md:6 → `[[n1]]` — {NOT_CLOSED}"), listed)
        self.assertEqual(listed[1:], ["- 20-knowledge/n.md:8 → `[[n2]]`"])
        self.assertEqual(run.section("1b"), [])


class NamedLimitTests(unittest.TestCase):
    """docs/reliability.md and docs/stale-lines.md name these limits."""

    def test_128_notes_with_a_secret_are_all_named_and_from_129_on_127(self) -> None:
        config = health.validate_config(json.loads((ROOT / "assets/templates/vault-config.json").read_text(encoding="utf-8")))
        secret = "pass" + "word = " + "Zx9" * 5
        for count, named, stopped in ((128, 128, False), (129, 127, True)):
            with self.subTest(count=count):
                notes = {f"20-knowledge/n{number:03}.md": f"{secret}\n" for number in range(count)}
                found = health.staged_extension_warnings(
                    notes, config, [health.StagedChange("A", path) for path in notes], incomplete=False)
                self.assertEqual(len({x["path"] for x in found if x["code"] == "egress-secret"}), named)
                self.assertEqual(any(x["code"] == "lint-incomplete" for x in found), stopped)

    def test_a_korean_number_word_of_one_syllable_gives_no_hint(self) -> None:
        for old, new, named in (("네 개", "여섯 개", False), ("4개", "6개", True), ("네개", "여섯개", True)):
            with self.subTest(old=old):
                chairs = "20-knowledge/의자.md"
                base = {chairs: stale_cases.note(f"창가 의자는 {old} 놓는다."),
                        "20-knowledge/청소.md": stale_cases.note(f"청소할 때 창가 의자 {old} 옮긴다.")}
                lines, near = stale_cases.hints(base, {chairs: stale_cases.note(f"창가 의자는 {new} 놓는다.")})
                self.assertEqual(bool([*lines, *near]), named)


if __name__ == "__main__":
    unittest.main()
