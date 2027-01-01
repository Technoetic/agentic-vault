"""What a session start says about a hidden rest and about an unfilled hot note (v0.95.0).

The block after a compaction took the number of hidden lines from the text of
the note, where a copied notice stands like a real one. A hot note that nobody
had filled put the placeholder sentences of its template into every session.

The key header is put together at run time, so that this file holds no literal
credential shape.
"""
from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "agentic-vault" / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import vault_doctor
import vault_healthcheck

MODES = ("startup", "resume", "clear", "compact", "antigravity")
HOT_HEADER = "=== HOT CONTEXT ==="
TEMPLATE = (ROOT / "assets" / "templates" / "hot.md").read_text(encoding="utf-8")
NAME = "Demo Vault"
KEY_HEADER = "-" * 5 + "BEGIN " + "PRIV" + "ATE KEY" + "-" * 5
KEY_BODY = "bWFkZSB1cCwgbm90IGEga2V5" * 2

# The lines that the template had before, in place of the line of today that starts the same.
TITLES = ("# 볼트 핫 컨텍스트 (세션 종료마다 갱신 — 500단어 권고)", "# 볼트 핫 컨텍스트 (500단어 이내 — 세션 종료마다 갱신)")
GUIDE = ("외부 세션·타 에이전트도 이 노트부터 읽는다. 항상 500단어 이내로 압축 유지하고, "
         "갱신 시 프런트매터 `updated`와 \"지금 상태\"의 날짜를 함께 바꿔라.")


def load_hook():
    """Load hooks/session_start.py as a module and leave sys.path as it was."""
    saved = list(sys.path)
    try:
        spec = importlib.util.spec_from_file_location("v0950_session_hook", ROOT / "hooks" / "session_start.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    finally:
        sys.path[:] = saved
    return module


hook = load_hook()


def made(template: str = TEMPLATE, name: str = NAME, date: str = "2026-01-02") -> str:
    """The note that /vault-init writes from the template."""
    return template.replace("{{VAULT_NAME}}", name).replace("{{DATE}}", date)


def front_lines(text: str) -> list[str]:
    return text.split("---\n", 2)[1].splitlines()


def body_lines(text: str) -> list[str]:
    return [line for line in text.split("---\n", 2)[2].splitlines() if line.strip()]


IDENTITY, STATE, OPEN, NOTES = (
    next(line for line in body_lines(made()) if line.startswith(start))
    for start in ("**이 볼트는**", "**지금 상태", "**최우선 미결**", "**핵심 노트 5선**")
)
PLACEHOLDERS = (IDENTITY, STATE, OPEN, NOTES)


class SessionStartCase(unittest.TestCase):
    """A small vault, and one run of the hook in this process for each mode."""

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="av-start-")
        self.addCleanup(temporary.cleanup)
        self.vault = Path(temporary.name).resolve() / "vault"
        (self.vault / "00-meta").mkdir(parents=True)
        self.configure()

    def configure(self, **settings) -> None:
        config = {"vault_name": NAME, "required_keys": ["title"], "enums": {}, "handoff_note": "00-meta/handoff.md",
                  "hot_note": "00-meta/hot.md", "handoff_max_tokens": 4000, "hot_max_tokens": 4000,
                  "tasks_note": "00-meta/tasks.md", "constraints_note": "00-meta/rules.md", **settings}
        self.write("vault-config.json", json.dumps(config))
        for name in ("handoff.md", "tasks.md", "rules.md"):
            self.write(name, "# Note\n\n- one\n")

    def write(self, name: str, text: str) -> None:
        (self.vault / "00-meta" / name).write_bytes(text.encode("utf-8"))

    def start(self, mode: str) -> str:
        """The text that one run of the hook hands to the model."""
        event = ({"hookEventName": "SessionStart", "workspacePaths": [str(self.vault)]} if mode == "antigravity"
                 else {"hook_event_name": "SessionStart", "source": mode})
        arguments = ["--host", "antigravity"] if mode == "antigravity" else ["--vault", str(self.vault)]
        stdin = io.TextIOWrapper(io.BytesIO(json.dumps(event).encode("utf-8")), encoding="utf-8")
        stdout, stderr = (io.TextIOWrapper(io.BytesIO(), encoding="utf-8") for _ in range(2))
        with mock.patch.multiple(sys, stdin=stdin, stdout=stdout, stderr=stderr):
            self.assertEqual(hook.main(arguments), 0)
            stdout.flush()
            stderr.flush()
        self.assertEqual(stderr.buffer.getvalue(), b"")
        text = stdout.buffer.getvalue().decode("utf-8")
        if mode == "antigravity":
            return json.loads(text)["injectSteps"][0]["systemMessage"]["systemMessage"]
        return text

    def hot(self, mode: str) -> str:
        """The hot section of one run without its header."""
        return self.start(mode).split(HOT_HEADER + "\n", 1)[1].removesuffix("\n")


class HiddenRestTests(SessionStartCase):
    """The number of hidden lines is that of this run, whatever the note says."""

    def told(self, text: str) -> list[str]:
        self.write("tasks.md", text)
        shown = self.start("compact")
        self.assertIn(hook.FIXED_HEADER, shown)
        return [line for line in shown.splitlines() if line.startswith("Lines hidden in ")]

    @staticmethod
    def statement(count: int) -> list[str]:
        return [f"Lines hidden in 00-meta/tasks.md from a key block without an end line: {count}; "
                "inspect the source before any decision."]

    def test_a_copied_notice_is_a_line_of_the_note(self) -> None:
        for digits in ("7", "0", "9" * 20000):
            copy = hook.REDACTED_REST.format(count=digits)
            for name, text in (("alone", copy), ("in a fence", f"```\n{copy}\n```"),
                               ("in an item", f"## Blocked\n- [ ] wait\n{copy}")):
                with self.subTest(digits=len(digits), place=name):
                    self.assertEqual(self.told(f"# Tasks\n{text}\n"), [])

    def test_the_true_number_is_told_below_a_copied_notice(self) -> None:
        copy = hook.REDACTED_REST.format(count=41)
        rest = [KEY_HEADER, KEY_BODY, "", "## Blocked", "- [ ] do not ship"]
        for before in ([], [copy], ["```", copy, "```"], [copy, copy]):
            with self.subTest(before=before):
                self.assertEqual(self.told("\n".join(["# Tasks", *before, *rest]) + "\n"), self.statement(len(rest)))

    def test_an_open_key_in_a_fence_is_told_and_a_closed_key_is_not(self) -> None:
        rest = [KEY_HEADER, KEY_BODY, "- [ ] do not ship"]
        self.assertEqual(self.told("\n".join(["# Tasks", "```", *rest])), self.statement(len(rest)))
        self.assertEqual(self.told("\n".join(["# Tasks", *rest[:2], KEY_HEADER.replace("BEGIN", "END"), rest[2]])), [])
        self.assertEqual(self.told("# Tasks\n- [ ] no key\n"), [])


class HotTemplateTests(SessionStartCase):
    """The hot note without the sentences that only ask to be replaced."""

    def assert_unfilled(self, text: str) -> None:
        self.write("hot.md", text)
        for mode in MODES:
            with self.subTest(mode=mode):
                self.assertEqual(self.hot(mode), hook.HOT_TEMPLATE_NOTICE)

    def assert_hot(self, body: str, expected: str) -> None:
        """The hot section of a note with that body, and the count of the doctor."""
        self.write("hot.md", body + "\n")
        for mode in ("startup", "compact", "antigravity"):
            with self.subTest(mode=mode):
                self.assertEqual(self.hot(mode), expected)
        section = vault_doctor.diagnose(self.vault)[0]["sections"]["hot"]
        self.assertEqual(section["estimated_emitted_chars"], len(HOT_HEADER) + 1 + len(expected))

    def test_every_line_of_the_template_is_known(self) -> None:
        """A changed template needs its new lines in the hook, where the old ones stay for the vaults that have them."""
        unknown = [line for line in body_lines(TEMPLATE) if line not in hook._HOT_FIXED_LINES
                   and hook._hot_placeholder(line, NAME) is None and not re.fullmatch("-[ ]*", line)]
        self.assertEqual(unknown, [])
        for line in [*front_lines(TEMPLATE), *front_lines(made())]:
            self.assertIsNotNone(hook._HOT_FRONT_LINE.fullmatch(line), line)
        # Every label of the template ends what stands below the label above it.
        parts = [line for line in body_lines(TEMPLATE) + body_lines(made()) if line.startswith("**")]
        self.assertEqual([line for line in parts if not hook._HOT_NEXT_PART.match(line)], [])
        # A line that asks for something stands in parentheses behind a label; the two fixed kinds are named here.
        asks = [line for line in body_lines(TEMPLATE) if re.match(r"\*\*[^*]+\*\*:", line) and "(" in line
                and not line.startswith("**하드 룰 요약**")]
        self.assertEqual(len(asks), 4)
        for line in asks:
            self.assertIsNotNone(hook._hot_placeholder(line, NAME), line)
            self.assertIsNotNone(hook._hot_placeholder(made(line), NAME), line)

    def test_an_unfilled_note_of_any_version_is_one_line(self) -> None:
        title, guide = (next(line for line in body_lines(TEMPLATE) if line.startswith(start)) for start in ("# ", "외부 세션"))
        for text in (TEMPLATE, TEMPLATE.replace(title, TITLES[0]), TEMPLATE.replace(title, TITLES[1]).replace(guide, GUIDE)):
            self.assert_unfilled(made(text))
            self.assert_unfilled(made(text).replace("\n", "\r\n"))
        self.assert_unfilled(TEMPLATE)
        self.assert_unfilled(made().split("---\n", 2)[2])
        self.assert_unfilled(made().replace("\n-\n", "\n- \n").replace("장)\n", "장)  \n\n"))

    def test_a_filled_line_stays_and_the_other_placeholders_go(self) -> None:
        fixed = [line for line in body_lines(made()) if line in hook._HOT_FIXED_LINES]
        front = made().split("# 볼트", 1)[0]
        for placeholder, filled in ((IDENTITY, "**이 볼트는**: 시험용 볼트다."), (STATE, "**지금 상태 (2026-01-03)**: 시작했다."),
                                    (OPEN, "**최우선 미결**: ① 이름 정하기 ② (그다음) ③ (그다음)")):
            with self.subTest(filled=filled):
                self.assert_hot(made().replace(placeholder, filled),
                                front + "\n\n".join(["\n".join(fixed[:1]), "\n".join(fixed[1:3]), filled, fixed[3]]))

    def test_what_the_user_wrote_below_a_placeholder_keeps_its_label(self) -> None:
        for body, expected in (
            (f"{NOTES}\n- [[One]]\n-\n-\n\nend", "**핵심 노트 5선**:\n- [[One]]\n-\n-\n\nend"),
            (f"{NOTES}\n\n- [[One]]\n  more\n- ", "**핵심 노트 5선**:\n\n- [[One]]\n  more\n-"),
            (f"{STATE}\nIt began.\n\n{OPEN}", "**지금 상태 (2026-01-02)**:\nIt began."),
            (f"{OPEN}\n- [ ] choose\n-", "**최우선 미결**:\n- [ ] choose\n-"),
            (f"{NOTES}\n-\n\n## Mine\n-\n- a", "**핵심 노트 5선**:\n-\n\n## Mine\n-\n- a"),
            (f"{NOTES}\n\nA paragraph.\n\n-", "**핵심 노트 5선**:\n\nA paragraph.\n\n-"),
            (f"{NOTES}\n-\n-\n\n1. [[One]]", "**핵심 노트 5선**:\n-\n-\n\n1. [[One]]"),
            (f"**지금 상태 (2026-01-03)**: It began.\n\n{OPEN}\n\n- no supplier yet",
             "**지금 상태 (2026-01-03)**: It began.\n\n**최우선 미결**:\n\n- no supplier yet"),
            (f"{OPEN}\n**Supplier**: none yet", "**최우선 미결**:\n**Supplier**: none yet"),
            (f"{STATE}\n\nIt began.", "**지금 상태 (2026-01-02)**:\n\nIt began."),
            (f"{IDENTITY}\n\nNotes on pots.", f"**이 볼트는**: {NAME}\n\nNotes on pots."),
            *((f"**지금 상태 (2026-01-03)**: It began.\n\n{OPEN}{gap}{head} Supplier\nthe one in town",
               f"**지금 상태 (2026-01-03)**: It began.\n\n**최우선 미결**:{gap}{head} Supplier\nthe one in town")
              for head in ("#", "##", "###", "######") for gap in ("\n", "\n\n")),
            (f"{OPEN}\n\n**하드 룰 요약**: own\n\n## Mine\n- a", "**하드 룰 요약**: own\n\n## Mine\n- a"),
            (f"{OPEN}\n#urgent pots", "**최우선 미결**:\n#urgent pots"),
            (f"{OPEN}\n\n---\nmine", "**최우선 미결**:\n\n---\nmine"),
            (f"{OPEN}\n{GUIDE}\nmine", f"**최우선 미결**:\n{GUIDE}\nmine"),
            (f"mine\n{OPEN}\n\n{NOTES}\n-\n\n**하드 룰 요약**: own", "mine\n\n**하드 룰 요약**: own"),
            (f"{STATE}\n\n{OPEN}\n\n{NOTES}\n-\n- a", "**핵심 노트 5선**:\n-\n- a"),
            (IDENTITY.replace(NAME, "만든 물건의 기록"), "**이 볼트는**: 만든 물건의 기록"),
        ):
            with self.subTest(body=body):
                self.assert_hot(body, expected)

    def test_a_line_of_the_user_in_the_front_matter_is_shown(self) -> None:
        fixed = [line for line in body_lines(made()) if line in hook._HOT_FIXED_LINES]
        rest = "\n\n".join(["\n".join(fixed[:1]), "\n".join(fixed[1:3]), fixed[3]])
        front, body = made().split("---\n", 2)[1:]
        for own in (
            front + 'summary: "pots and orders, read [[Stock]] first"\n',
            "note: read [[Stock]] first\n" + front,
            front.replace("hot — 볼트 핫 컨텍스트", "Pots"),
            front.replace("[hot, context]", "[hot, context, pots]"),
            front.replace("status: active", "status: draft"),
            front.replace("created: 2026-01-02", "created: 2026-01-02 by hand"),
            "Order no pots before March.\n",
        ):
            with self.subTest(own=own):
                self.assert_hot(f"---\n{own}---\n{body}", f"---\n{own}---\n\n{rest}")
                self.assertEqual(vault_doctor.diagnose(self.vault)[0]["sections"]["hot"]["reason_code"], "section_ready")
        for own in (front.replace("updated: 2026-01-02", "updated: 2026-11-30"), "".join(reversed(front.splitlines(True)))):
            self.assert_unfilled(f"---\n{own}---\n{body}")

    def test_the_note_as_vault_init_leaves_it(self) -> None:
        command = (ROOT / "commands" / "vault-init.md").read_text(encoding="utf-8")
        self.assertRegex(command, '"이 볼트는" 줄에서 ` — ` 뒤의 괄호 안내는, .*한 문장으로 바꾸고 말하지 않았으면 ` — `와 함께 지워라')
        dash = IDENTITY.index(" — ")
        bare = made().replace(IDENTITY, IDENTITY[:dash])
        self.assert_unfilled(bare)
        self.assertEqual(vault_doctor.diagnose(self.vault)[0]["sections"]["hot"]["reason_code"], "template_unfilled")
        purpose = IDENTITY[:dash] + " — pots and orders."
        self.write("hot.md", made().replace(IDENTITY, purpose))
        for mode in MODES:
            with self.subTest(mode=mode):
                shown = self.hot(mode).splitlines()
                self.assertIn(purpose, shown)
                self.assertEqual([line for line in shown if line.startswith(("**지금", "**최우선", "**핵심"))], [])
        # The name of another vault is a word of the user, and without a placeholder line the note stays as it is.
        other = bare.replace(NAME, "Other Vault")
        self.write("hot.md", other)
        self.assertIn("**이 볼트는**: Other Vault", self.hot("startup"))
        self.assert_hot(IDENTITY[:dash], IDENTITY[:dash])

    def test_sentences_with_such_words_stay(self) -> None:
        for body in (
            "가장 급한 결정·블로커는 이름이다. (그다음)은 날짜다.",
            "- (가장 급한 결정·블로커)",
            "> " + OPEN,
            OPEN + " 그리고 이름.",
            "노트에 " + IDENTITY,
            STATE.replace("2026-01-02", "어제"),
            STATE.replace("통째로 교체한다", "통째로 바꾼다"),
            "```\n" + "\n".join(PLACEHOLDERS) + "\n-\n```",
            "-\n-\n\n(그다음)",
            "# 볼트 핫 컨텍스트 (볼트 전체의 상태가 바뀌면 갱신 — 500단어 권고)\n\n-",
        ):
            with self.subTest(body=body):
                self.assert_hot(body, body)

    def test_only_the_hot_note_is_read_against_the_template(self) -> None:
        self.write("hot.md", "ok\n")
        self.write("handoff.md", OPEN + "\n")
        self.assertIn(OPEN, self.start("startup"))

    def test_a_copy_of_the_line_of_the_hook_is_no_unfilled_note(self) -> None:
        self.assert_hot(hook.HOT_TEMPLATE_NOTICE, hook.HOT_TEMPLATE_NOTICE)
        self.assertEqual(vault_doctor.diagnose(self.vault)[0]["sections"]["hot"]["reason_code"], "section_ready")

    def test_the_doctor_names_an_unfilled_note_without_a_warning(self) -> None:
        self.write("hot.md", made())
        report, code = vault_doctor.diagnose(self.vault)
        hot = report["sections"]["hot"]
        self.assertEqual((code, report["status"], hot["status"]), (0, "ready", "ready"))
        self.assertEqual((hot["reason_code"], hot["next_action"]), ("template_unfilled", "fill_the_note_at_the_session_close"))
        self.assertEqual(report["hook"]["estimated_emitted_chars"], len(self.start("startup")))
        self.write("hot.md", made().replace(STATE, "**지금 상태 (2026-01-03)**: 시작했다."))
        self.assertEqual(vault_doctor.diagnose(self.vault)[0]["sections"]["hot"]["reason_code"], "section_ready")

    def test_strange_notes_end_without_a_failure(self) -> None:
        for text in ("---\n" + NOTES, f"---\n---\n{NOTES}", NOTES, NOTES + "\n" + "-\n" * 20000, (OPEN + "\n") * 3000,
                     "```\n" + made(), "**이 볼트는**: " + " — (" * 20000):
            with self.subTest(start=text[:20], size=len(text)):
                self.write("hot.md", text)
                for mode in MODES:
                    self.assertIn(HOT_HEADER, self.start(mode))

    def test_the_session_close_finds_and_fills_what_the_hook_leaves_out(self) -> None:
        command = (ROOT / "commands" / "vault-session-end.md").read_text(encoding="utf-8")
        pattern = re.search(r"템플릿 자리표시[^\n]*`([^`]+)`로 grep", command)[1]
        for line in PLACEHOLDERS:
            self.assertRegex(line, pattern)
        self.assertFalse([line for line in hook._HOT_FIXED_LINES if re.search(pattern, line)])
        section = command.split("## 2. hot", 1)[1].split("\n## ", 1)[0]
        for words in ("자리표시가 나왔으면", "사용자에게 묻지 마라", "지워라"):
            self.assertIn(words, section)

    def test_the_session_close_adds_a_missing_anchor_line_that_the_check_reads(self) -> None:
        command = (ROOT / "commands" / "vault-session-end.md").read_text(encoding="utf-8")
        section = command.split("## 1. handoff", 1)[1].split("\n## ", 1)[0]
        form = re.search(r"이 줄\(``([^\n]+?) ``\)이나 위 섹션이 없으면 더하고", section)[1]
        self.assertIn("나머지는 그대로 두라", section)
        for value in ("0123abc", "(없음)"):
            self.assertRegex(form.replace("<값>", value), vault_healthcheck.ANCHOR_RE)


if __name__ == "__main__":
    unittest.main()
