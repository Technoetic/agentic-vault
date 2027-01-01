"""The README stays short, its longer parts stand on linked pages, and two sentences for new readers are true."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / "skills" / "agentic-vault" / "scripts" / "vault_healthcheck.py"
PAGES = ("design.md", "configuration.md", "commit-check.md", "optional-tools.md", "repository-tree.md")


def read(*parts: str) -> str:
    return ROOT.joinpath(*parts).read_text(encoding="utf-8")


README = read("README.md")


def template(**changes) -> dict:
    text = read("assets", "templates", "vault-config.json")
    return {**json.loads(text.replace("{{VAULT_NAME}}", "Sample").replace("{{DATE}}", "2026-01-01")), **changes}


class LengthAndPagesTests(unittest.TestCase):
    def test_the_readme_stays_short(self) -> None:
        self.assertLess(len(README.splitlines()), 500)
        self.assertLess(len(README.encode("utf-8")), 55_000)

    def test_the_readme_links_each_page_and_each_page_links_the_readme(self) -> None:
        index = read("docs", "README.md")
        for name in PAGES:
            with self.subTest(page=name):
                self.assertIn(f"](docs/{name})", README)
                self.assertIn(f"]({name})", index)
                self.assertRegex(read("docs", name).split("\n## ", 1)[0], r"\]\(\.\./README\.md[#)]")

    def test_the_pictures_of_the_readme_and_the_pages_exist(self) -> None:
        shown = 0
        for folder, text in ((ROOT, README), *((ROOT / "docs", read("docs", name)) for name in PAGES)):
            for target in re.findall(r'\b(?:src|srcset)="([^"]+)"', text):
                with self.subTest(picture=target):
                    shown += 1
                    self.assertTrue((folder / target).is_file())
        self.assertGreaterEqual(shown, 16)

    def test_the_order_of_the_sections(self) -> None:
        wanted = ("빠른 시작", "무엇을 해주는가", "Claude Code에 원래 있는 기억과 무엇이 다른가", "🚀 설치", "사용",
                  "갱신하기", "제거하기", "커밋 검사", "한계 (정직성)", "문서 지도", "라이선스")
        self.assertEqual(tuple(re.findall(r"(?m)^## (.+)$", README)), wanted)

    def test_the_comparison_with_written_rules_stays_in_the_readme_with_its_numbers(self) -> None:
        self.assertIn("노트 448개인 볼트에서 Opus는 1.3배, Haiku는 2.4배였다([견준 방법과 숫자](docs/rules-comparison.md))", README)


class TrueSentencesTests(unittest.TestCase):
    def test_notes_outside_the_listed_folders_are_not_read_by_the_property_check(self) -> None:
        sentence = re.search(r"설정 `frontmatter_roots`에 적힌 폴더\(처음에는 (.+?)\) 밖에 있는 노트의 "
                             r"속성\(프런트매터\)은 검사하지 않는다\.", README)
        self.assertIsNotNone(sentence)
        config = template()
        self.assertEqual(re.findall(r"`([^`]+)`", sentence[1]), config["frontmatter_roots"])
        environment = {key: value for key, value in os.environ.items() if key != "AGENTIC_VAULT_HOOK"}
        for folder, code in (("My old notes", 0), ("20-knowledge", 1)):
            with self.subTest(folder=folder), tempfile.TemporaryDirectory(prefix="readme-") as temporary:
                vault = Path(temporary).resolve() / "vault"
                for name, text in (("00-meta/vault-config.json", json.dumps(config)),
                                   (f"{folder}/bare.md", "# No properties\n\n[[20-knowledge]]\n")):
                    (vault / name).parent.mkdir(parents=True, exist_ok=True)
                    (vault / name).write_text(text, encoding="utf-8", newline="\n")
                done = subprocess.run([sys.executable, "-B", str(CHECKER), "--vault", str(vault)], cwd=temporary,
                                      env={**environment, "PYTHONUTF8": "1"}, capture_output=True, timeout=180, check=False)
                self.assertEqual(done.returncode, code, done.stdout.decode("utf-8", "replace")[-600:])
                report = (vault / "00-meta" / "health-report.md").read_text(encoding="utf-8")
                # The note is read either way: its link to nothing is in the report.
                self.assertIn("bare.md", report)

    def test_what_the_language_setting_changes(self) -> None:
        self.assertEqual(template()["language"], "ko")
        users = [path.name for path in sorted((ROOT / "commands").glob("*.md")) if "`language`" in path.read_text(encoding="utf-8")]
        self.assertEqual(users, ["vault-day.md"])
        self.assertIn("섹션 제목은 설정의 `language`에 맞춰 작성하라", read("commands", "vault-day.md"))
        self.assertIn("설정 `language`(처음 값 `ko`, 영어는 `en`)는 `/vault-day`가 쓰는 섹션 제목만 바꾼다.", README)
        english = " ".join(read("README.en.md").split())
        self.assertIn("The setting `language` in `00-meta/vault-config.json` (`ko` or `en`) changes only the section "
                      "titles of `/vault-day`.", english)


if __name__ == "__main__":
    unittest.main()
