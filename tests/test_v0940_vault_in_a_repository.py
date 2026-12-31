"""A vault in a folder of a larger repository: the commands switch its commit check on with the right path.

git looks for a relative core.hooksPath from the top of the repository, not from the folder in which
`git config` ran. Without the path down to the vault it finds no hook there, says nothing and commits
unchecked. The repository is made up and lives in a temporary folder.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

try:
    from _git_env import isolate_git
except ImportError:  # run as tests.<module> from the repository root
    from tests._git_env import isolate_git

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills/agentic-vault/scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import vault_install_state as state  # noqa: E402

HOOKS = "00-meta/scripts/git-hooks"
SWITCH_ON = f"`git config core.hooksPath {HOOKS}`"


@unittest.skipIf(shutil.which("git") is None, "git is not installed")
class VaultBelowTheTopTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="av-below-")
        self.addCleanup(temporary.cleanup)
        self.top = Path(temporary.name).resolve() / "repository"
        self.vault = self.top / "notes"
        (self.vault / "20-knowledge").mkdir(parents=True)
        (self.vault / "00-meta").mkdir()
        shutil.copyfile(ROOT / "assets/templates/vault-config.json", self.vault / "00-meta/vault-config.json")
        isolate_git(self, ceiling=self.top.parent)
        path = os.path.dirname(sys.executable) + os.pathsep + os.environ.get("PATH", "")
        environment = mock.patch.dict(os.environ, {"PATH": path})
        environment.start()
        self.addCleanup(environment.stop)
        self.git("init", "-q", ".", folder=self.top)
        for key, value in (("user.name", "tester"), ("user.email", "t@example.invalid"), ("maintenance.auto", "false"),
                           ("gc.auto", "0"), ("core.autocrlf", "false")):
            self.git("config", key, value)
        self.assertEqual(state.copy_commit_check(self.vault, apply=True)["status"], "applied")
        self.git("add", "--", "00-meta")
        self.git("commit", "-q", "-m", "the vault itself")

    def git(self, *args: str, folder: Path | None = None, check: bool = True) -> subprocess.CompletedProcess:
        result = subprocess.run(["git", *args], cwd=folder or self.vault, stdin=subprocess.DEVNULL, capture_output=True,
                                encoding="utf-8", errors="replace", timeout=300, check=False)
        if check:
            self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def test_git_finds_the_hooks_only_with_the_path_from_the_top(self) -> None:
        prefix = self.git("rev-parse", "--show-prefix").stdout.strip()
        self.assertEqual(prefix, "notes/")
        (self.vault / "20-knowledge/bad.md").write_text("# No front matter\n", encoding="utf-8")
        self.git("add", "--", "20-knowledge/bad.md")
        self.git("config", "core.hooksPath", prefix + HOOKS)
        blocked = self.git("commit", "-q", "-m", "checked", check=False)
        self.assertNotEqual(blocked.returncode, 0)
        self.assertIn("20-knowledge/bad.md", blocked.stdout + blocked.stderr)
        self.git("config", "core.hooksPath", HOOKS)
        unchecked = self.git("commit", "-q", "-m", "unchecked", check=False)
        self.assertEqual((unchecked.returncode, unchecked.stdout + unchecked.stderr), (0, ""))

    def test_a_deletion_in_a_folder_that_git_left_out_of_the_working_tree_is_seen(self) -> None:
        self.git("config", "core.hooksPath", f"notes/{HOOKS}")
        text = "---\ntitle: \"{0}\"\ntype: concept\ndomain: \"\"\nstatus: active\nai_priority: medium\ntags: []\ncreated: 2026-01-05\nupdated: 2026-01-05\n---\n\n{1}\n"
        for name, body in (("20-knowledge/Kept.md", "See [[Gone]]."), ("40-people/Gone.md", "Nothing else.")):
            path = self.vault / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text.format(path.stem, body), encoding="utf-8")
        self.git("add", "--", ".")
        self.git("commit", "-q", "-m", "two notes")
        self.git("sparse-checkout", "set", "--cone", "--sparse-index", "notes/00-meta", "notes/20-knowledge", folder=self.top)
        self.assertFalse((self.vault / "40-people").exists())
        self.git("rm", "-r", "-q", "--cached", "--sparse", "notes/40-people", folder=self.top)
        blocked = self.git("commit", "-q", "-m", "without the linked note", check=False)
        self.assertNotEqual(blocked.returncode, 0)
        self.assertIn("20-knowledge/Kept.md", blocked.stdout + blocked.stderr)
        self.assertIn("Gone", blocked.stdout + blocked.stderr)

    def test_a_commit_of_other_files_passes(self) -> None:
        self.git("config", "core.hooksPath", f"notes/{HOOKS}")
        (self.top / "main.py").write_text("print(1)\n", encoding="utf-8")
        self.git("add", "--", "main.py", folder=self.top)
        self.assertEqual(self.git("commit", "-q", "-m", "code", folder=self.top, check=False).returncode, 0)


class CommandTextTests(unittest.TestCase):
    """What the agent is told before it switches the hooks on."""

    def test_init_asks_and_names_the_path_from_the_top(self) -> None:
        text = (ROOT / "commands/vault-init.md").read_text(encoding="utf-8")
        existing = text[text.index("- 이미 git 리포지토리면"):text.index("- 아니면 \"로컬 git 버전관리를 켤까요?")]
        for literal in ("`git rev-parse --show-prefix`", "게이트를 켤지만 물어라", "예라고 답하지 않으면 켜지 말고", "**저장소 전체**",
                        "네트워크 push가 모두 막히고", "`.git/hooks`에 있던 훅은 돌지 않으며", f"`notes/{HOOKS}`"):
            with self.subTest(literal=literal):
                self.assertIn(literal, existing)
        self.assertRegex(text, re.escape(SWITCH_ON) + r"\(하위 폴더 볼트는 위에서 앞부분을 붙인 값\)")

    def test_upgrade_names_the_right_value_and_what_it_switches_off(self) -> None:
        lines = (ROOT / "commands/vault-upgrade.md").read_text(encoding="utf-8").splitlines()
        line = next(line for line in lines if "git config --get core.hooksPath" in line)
        for literal in (f"맞는 값은 `{HOOKS}`", "`git rev-parse --show-prefix`가 빈 줄이 아니면", "앞에 그 출력을 붙인 값", "사용자 확인 후",
                        "저장소 전체의 네트워크 push가 막히고 `.git/hooks`의 훅은 돌지 않는다"):
            with self.subTest(literal=literal):
                self.assertIn(literal, line)


if __name__ == "__main__":
    unittest.main()
