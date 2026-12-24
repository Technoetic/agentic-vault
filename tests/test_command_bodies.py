"""The plugin's commands and skills inject no shell command.

Claude Code runs an inline `!` followed by a backquoted command, and a fenced block
whose opening fence is followed by `!`, when a slash command or skill body is
loaded, before the model's turn. Text typed after the command name is substituted
into such a command as shell text, and these commands did not reach PreToolUse
hooks in the runs observed for SECURITY.md. The plugin's commands, skills and
command assets therefore carry neither form and grant no tools in front matter.
"""
from __future__ import annotations

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
# The two documented injection forms: `!` + backquote at a line start or after whitespace,
# and a backquote or tilde fence whose info string starts with `!`. Whitespace is read widely
# (any Unicode whitespace, such as a no-break or an ideographic space): Claude Code's own
# definition of whitespace was not measured.
INLINE = re.compile(r"(?m)(?:^|(?<=\s))!`")
FENCE = re.compile(r"(?m)^[ \t]*(?:`{3,}|~{3,})!")


def scanned_files() -> list[Path]:
    """Every command, every skill file and every command asset an adapter copies into a vault."""
    return sorted({*(ROOT / "commands").glob("*.md"), *(ROOT / "skills").rglob("*.md"),
                   *(ROOT / "assets" / "adapters").glob("*/*-command.md")})


def front_matter(text: str) -> str:
    if not text.startswith("---\n"):
        return ""
    end = text.find("\n---\n", 3)
    return text[4:end] if end != -1 else ""


class CommandBodyTests(unittest.TestCase):
    def test_plugin_commands_and_skills_inject_no_shell(self) -> None:
        files = scanned_files()
        self.assertIn("commands/vault-init.md", {path.relative_to(ROOT).as_posix() for path in files})
        for path in files:
            text = path.read_text(encoding="utf-8")
            with self.subTest(path=path.relative_to(ROOT).as_posix()):
                # Offsets only, so a failure shows where without echoing a command.
                self.assertEqual([match.start() for match in INLINE.finditer(text)], [])
                self.assertEqual([match.start() for match in FENCE.finditer(text)], [])
                self.assertIsNone(re.search(r"(?m)^allowed-tools:", front_matter(text)))

    def test_plugin_leaves_the_aside_repl_command_to_the_vault(self) -> None:
        for relative in ("assets/adapters/aside/aside-repl-command.md", "commands/aside-repl.md",
                         "skills/aside-repl/SKILL.md"):
            with self.subTest(relative=relative):
                self.assertFalse((ROOT / relative).exists())

    def test_injection_patterns_match_the_documented_forms(self) -> None:
        def injected(text: str) -> bool:
            return bool(INLINE.search(text) or FENCE.search(text))

        for text in ("!`ls`", "see !`git status` now", "\t!`x`", "```!\nls\n```", "  ```!",
                     "a\N{NO-BREAK SPACE}!`x`", "가\N{IDEOGRAPHIC SPACE}!`x`"):
            with self.subTest(positive=text):
                self.assertTrue(injected(text))
        for text in ("`!`로", "KEY=!`cmd`", "a!`b`", "```bash"):
            with self.subTest(negative=text):
                self.assertFalse(injected(text))

    def test_reports_ask_for_places_where_sources_disagree(self) -> None:
        # The item sits in the report section, the last one, of each command and of its generated skill.
        for command, heading in (("vault-ingest", "\n## 5. 보고\n"), ("vault-process-inbox", "\n## 4. 보고\n")):
            for relative in (f"commands/{command}.md", f"antigravity/skills/{command}/SKILL.md"):
                with self.subTest(path=relative):
                    text = (ROOT / relative).read_text(encoding="utf-8")
                    self.assertEqual(text.count(heading), 1)
                    items = [line for line in text.split(heading)[1].splitlines()
                             if line.startswith("- **서로 맞지 않는 곳**: ")]
                    self.assertEqual(len(items), 1)
                    for literal in ("본문과 그림·표", "기존 노트", "양쪽 내용과 위치로", "어느 쪽이 맞는지 고르지 마라",
                                    "무엇을 대조했는지와 함께"):
                        self.assertIn(literal, items[0])
                    if command == "vault-process-inbox":
                        self.assertIn("이번에 처리한 원본끼리", items[0])
                        self.assertIn("이동한 원본은 다시 읽을 수 없으므로 2에서 읽을 때 찾아 둔다", items[0])


if __name__ == "__main__":
    unittest.main()
