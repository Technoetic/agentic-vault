"""Two changes of v0.95.0: the release files get signed build provenance, and /vault-init looks at a folder's notes.

- The job `attest` of the release workflow signs the files that the publishing job has published. Nothing here
  reaches GitHub: the workflow is read as text, and its one shell step runs on Linux with made-up digests.
  That only the run which published them passes digests on is tried in .github/release/release.test.cjs.
- `/vault-init` tells the agent to use a hand-over or task list that is already there, and to say which
  folders the property check does not read. The settings it names are tried on a made-up vault.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest

try:
    from _git_env import git_environment
    from test_vault_init_cleanliness import HEALTHCHECK, _scaffold_vault
except ModuleNotFoundError as error:
    if error.name not in {"_git_env", "test_vault_init_cleanliness"}:
        raise
    from tests._git_env import git_environment
    from tests.test_vault_init_cleanliness import HEALTHCHECK, _scaffold_vault

ROOT = Path(__file__).resolve().parents[1]
SESSION_HOOK = ROOT / "hooks" / "session_start.py"
VERIFY = "gh attestation verify agentic-vault-VERSION.zip --repo Technoetic/agentic-vault"
STRICT = VERIFY + " --signer-workflow Technoetic/agentic-vault/.github/workflows/release.yml"
PROPERTIES = ("---\ntitle: note\ntype: {}\nstatus: active\nai_priority: low\ntags: [a]\n"
              "created: 2026-12-01\nupdated: 2026-12-01\n---\n\n# Note\n")


def _read(*parts: str) -> str:
    return ROOT.joinpath(*parts).read_text(encoding="utf-8").replace("\r\n", "\n")


def _section(text: str, heading: str) -> str:
    """The text below one `## ` heading up to the next one."""
    return text.split(f"\n{heading}", 1)[1].split("\n## ", 1)[0]


def _folded(text: str) -> str:
    return " ".join(text.split())


class AttestJobTests(unittest.TestCase):
    def setUp(self) -> None:
        workflow = _read(".github", "workflows", "release.yml")
        self.publish, self.attest = workflow.split("\n  publish:\n")[1].split("\n  attest:\n")

    def script(self, job: str, step: str) -> str:
        """The shell block of one step, as the runner gets it."""
        block = job.split(f"- name: {step}\n", 1)[1].split("        run: |\n", 1)[1]
        return textwrap.dedent(re.match(r"(?: {10}.*(?:\n|$))+", block)[0])

    def test_the_step_that_publishes_passes_the_digests_on(self) -> None:
        names = re.findall(r"- name: (.+)", self.publish)
        self.assertEqual(names, ["Build the release files", "Upload to a draft, compare, tag and publish"])
        self.assertIn("\n    outputs:\n      sums: ${{ steps.publish.outputs.sums }} ", self.publish)
        self.assertIn("      - name: Upload to a draft, compare, tag and publish\n        id: publish\n", self.publish)

    def test_the_job_runs_after_the_release_when_this_run_has_published_it(self) -> None:
        def condition(job: str) -> str:
            return re.search(r"\n    if: >-\n((?: {6}.*\n)+)", "\n" + job)[1].rstrip("\n")

        self.assertEqual(condition(self.attest), condition(self.publish) + " && needs.publish.outputs.sums != ''")
        # `needs` knows only the jobs named here, and the condition reads an output of `check`.
        self.assertIn("\n    needs: [check, publish]\n", self.attest)
        self.assertRegex(self.attest, r"\n    timeout-minutes: 10\n    runs-on: ubuntu-24\.04\n")

    def test_the_digests_reach_the_action_through_the_environment_and_a_file(self) -> None:
        self.assertIn("\n          SUMS: ${{ needs.publish.outputs.sums }}\n", self.attest)
        self.assertTrue(self.attest.endswith(
            "        uses: actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6 # v4.2.2\n"
            "        with:\n          subject-checksums: ${{ runner.temp }}/attest.sha256\n"))
        self.assertNotIn("${{", self.script(self.attest, "Take over the digests of the published files"))

    @unittest.skipUnless(sys.platform.startswith("linux"), "the step runs on Linux with bash")
    def test_the_shell_step_hands_every_line_over(self) -> None:
        lines = [f"{hashlib.sha256(name.encode('ascii')).hexdigest()}  {name}"
                 for name in ("SHA256SUMS", "agentic-vault-9.8.7.zip", "verification.json")]
        with tempfile.TemporaryDirectory(prefix="av-attest-") as folder:
            script = Path(folder) / "step.sh"
            script.write_text(self.script(self.attest, "Take over the digests of the published files"), encoding="utf-8", newline="\n")
            done = subprocess.run(["bash", "-e", str(script)], capture_output=True, text=True, encoding="utf-8", stdin=subprocess.DEVNULL,
                                  timeout=120, env={**os.environ, "RUNNER_TEMP": folder, "SUMS": "\n".join(lines)})
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual((Path(folder) / "attest.sha256").read_text(encoding="utf-8").splitlines(), lines)


class ProvenanceDocumentTests(unittest.TestCase):
    def test_the_guide_gives_the_commands_and_their_limits(self) -> None:
        guide = _read("docs", "release-integrity.md")
        step = guide.split("\n### 3. 빌드 출처 증명 확인(v0.95.0부터)\n", 1)[1].split("\n## ", 1)[0]
        for command in (VERIFY, STRICT):
            with self.subTest(command=command):
                self.assertIn(command, step.splitlines())
        self.assertIn("v0.94.0까지의 릴리스에는 이 증명이 없어 명령이 실패한다", step)
        self.assertNotIn("아직 도입하지 않았다", guide)
        row, = [line for line in guide.splitlines() if line.startswith("| 빌드 출처 증명(")]
        for literal in ("소스의 안전성", "검토 여부", "공개를 승인한 사람", "브랜치를 정하지 않는다"):
            with self.subTest(literal=literal):
                self.assertIn(literal, row.split("|")[3])

    def test_the_release_guide_says_what_to_do_when_the_job_fails(self) -> None:
        line, = [line for line in _read("docs", "releasing.md").splitlines() if line.startswith("- **Attest the Build 실패**")]
        self.assertIn("릴리스는 이미 공개됐고", line)
        self.assertIn("**Re-run failed jobs**", line)
        self.assertIn("**Re-run all jobs**는 누르지 마세요", line)


class InitInAFolderWithNotesTextTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = _read("commands", "vault-init.md")

    def test_the_first_step_looks_for_notes_and_asks_once(self) -> None:
        step = _section(self.text, "## 0. ")
        for literal in ("표준 폴더 밖에 Markdown 노트가 있으면", "`HANDOFF`·`DECISIONS`·`TODO`·`인계`·`결정`·`할 일`", "같은 질문에서 **한 번만** 물어라",
                        "그대로 쓸지, 새로 만들지", "속성 검사를 받게 할지",
                        "이미 있던 노트는 이 명령이 고치거나 옮기거나 덮어쓰지 않는다"):
            with self.subTest(literal=literal):
                self.assertIn(literal, step)

    def test_the_settings_point_to_the_notes_and_no_second_one_is_made(self) -> None:
        step = _section(self.text, "## 3. ")
        for literal in ("(0에서 기존 노트를 쓰기로 한 종류는 만들지 않는다)", "`handoff_note`에 인계 노트", "`tasks_note`(없는 키라 더한다)에 할 일 노트",
                        "`frontmatter_roots`에 그 폴더를 더하고", '`--output "<볼트 밖 임시 파일>"`', "답이 없으면 도로 뺀다",
                        "handoff를 만들었으면",
                        "기준 커밋 줄이 없으면 검사가 첫 `/vault-session-end`까지 그렇게 알린다"):
            with self.subTest(literal=literal):
                self.assertIn(literal, step)
        self.assertNotIn("tasks_note", json.loads(_read("assets", "templates", "vault-config.json")))

    def test_the_line_about_the_vault_is_filled_or_loses_its_placeholder(self) -> None:
        step = _section(self.text, "## 3. ")
        line, = [line for line in step.splitlines() if '"이 볼트는" 줄에서' in line]
        for literal in ("한 문장으로 바꾸고", "말하지 않았으면", "묻지 마라"):
            with self.subTest(literal=literal):
                self.assertIn(literal, line)
        # The place that the sentence names exists once in the template.
        self.assertEqual(len(re.findall(r"(?m)^\*\*이 볼트는\*\*: \{\{VAULT_NAME\}\} — \([^()]+\)$",
                                        _read("assets", "templates", "hot.md"))), 1)

    def test_the_check_leaves_old_notes_alone_and_the_report_names_unread_folders(self) -> None:
        self.assertIn("이미 있던 노트의 위반은 고치지 말고 수만 보고한다", _section(self.text, "## 7. "))
        self.assertIn("커밋 검사를 켰으면 그 노트를 건드린 커밋은 속성을 다 채울 때까지 막힌다", _section(self.text, "## 7. "))
        line, = [line for line in _section(self.text, "## 7. ").splitlines() if "`UTF-8이 아님`" in line]
        for literal in ("`읽기 실패`", "14절", "`UnicodeDecodeError`", "커밋 검사를 켰으면 어느 폴더든", "그 파일의 커밋이 막힌다", "인계 노트가 그러면"):
            with self.subTest(literal=literal):
                self.assertIn(literal, line)
        report = _folded(_section(self.text, "## 9. "))
        self.assertIn("커밋의 속성 검사가 읽지 않는 폴더(`frontmatter_roots` 밖)", report)


class InitInAFolderWithNotesSettingsTests(unittest.TestCase):
    """What the named settings do, on a vault made in a folder that had notes."""

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory(prefix="av-init-notes-")
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name).resolve()
        self.vault = self.base / "vault"
        self.old = {
            "HANDOFF.md": "# Hand-over\n\n## Next\n\n- repot the ferns\n",
            "TODO.md": "# 할 일\n\n- Now: count the clay pots\n",
            "notes/plain.md": "# Plain\n\nNo properties here.\n",
            "notes/type.md": PROPERTIES.format("memo"),
            "notes/good.md": PROPERTIES.format("concept"),
        }
        (self.vault / "notes").mkdir(parents=True)
        for name, text in self.old.items():
            (self.vault / name).write_text(text, encoding="utf-8", newline="\n")
        _scaffold_vault(self.vault)

    def settings(self, folders: tuple[str, ...] = (), **values: str) -> None:
        path = self.vault / "00-meta" / "vault-config.json"
        config = json.loads(path.read_text(encoding="utf-8"))
        config.update(values)
        config["frontmatter_roots"] += folders
        path.write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")

    def python(self, *arguments: object, **options) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-X", "utf8", *map(str, arguments)], capture_output=True, text=True,
                              encoding="utf-8", timeout=120, cwd=self.vault, **options)

    def session(self, source: str) -> str:
        event = json.dumps({"cwd": str(self.vault), "source": source, "hook_event_name": "SessionStart"})
        result = self.python(SESSION_HOOK, input=event, env={**os.environ, "CLAUDE_PROJECT_DIR": str(self.vault)})
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def failing(self) -> tuple[int, set[str]]:
        """The exit code of the full check and the notes in sections 1 to 4 of its report, written outside the vault."""
        report = self.base / "report.md"
        result = self.python(HEALTHCHECK, "--vault", self.vault, "--output", report, stdin=subprocess.DEVNULL)
        text = report.read_text(encoding="utf-8")
        part = text[text.index("\n## 1. "):text.index("\n## 4b. ")]
        self.assertFalse((self.vault / "00-meta" / "health-report.md").exists())
        return result.returncode, set(re.findall(r"(?m)^- ([^\s:]+\.md)", part))

    def test_sessions_get_the_notes_that_were_already_there(self) -> None:
        self.assertNotIn("repot the ferns", self.session("startup"))
        self.assertNotIn("\nSource TODO.md ", self.session("compact"))
        self.settings(handoff_note="HANDOFF.md", tasks_note="TODO.md")
        self.assertIn("repot the ferns", self.session("startup"))
        self.assertIn("\nSource TODO.md ", self.session("compact"))

    def test_the_folders_are_checked_only_when_they_are_listed(self) -> None:
        self.assertEqual(self.failing(), (0, set()))
        self.settings(folders=("notes", "HANDOFF.md"))
        self.assertEqual(self.failing(), (1, {"notes/plain.md", "notes/type.md", "HANDOFF.md"}))
        for name, text in self.old.items():
            self.assertEqual((self.vault / name).read_text(encoding="utf-8"), text)

    def git(self, *arguments: str) -> None:
        subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid", *arguments],
                       cwd=self.vault, check=True, capture_output=True, timeout=120, env=git_environment())

    def first_commit(self) -> None:
        for arguments in (("init", "-q"), ("config", "maintenance.auto", "false"), ("config", "gc.auto", "0"),
                          ("add", "."), ("commit", "-q", "-m", "start")):
            self.git(*arguments)

    def test_a_note_that_is_not_utf_8_is_named_and_its_commit_refused_in_any_folder(self) -> None:
        self.first_commit()
        for name in ("notes/old.md", "README.md"):
            (self.vault / name).write_bytes("# 오래된 노트\n".encode("cp949"))
        report = self.base / "report.md"
        result = self.python(HEALTHCHECK, "--vault", self.vault, "--output", report, stdin=subprocess.DEVNULL)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("읽기 실패 2건(§14)", result.stdout)
        # /vault-init counts both reasons: a file that the check does not take for a note has the second one.
        self.assertRegex(report.read_text(encoding="utf-8"), r"(?m)^- notes/old\.md — UTF-8이 아님")
        self.assertRegex(report.read_text(encoding="utf-8"), r"(?m)^- README\.md — UnicodeDecodeError")
        for name in ("notes/old.md", "README.md"):
            self.git("add", name)
            result = self.python(HEALTHCHECK, "--vault", self.vault, "--staged", env=git_environment(), stdin=subprocess.DEVNULL)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(f"UTF-8이 아닌 노트: {name}", result.stderr)
            self.git("reset", "-q", "--", name)

    def test_a_commit_that_touches_a_failing_note_is_refused_only_in_a_listed_folder(self) -> None:
        self.first_commit()
        (self.vault / "notes" / "plain.md").write_text(self.old["notes/plain.md"] + "\nOne more line.\n",
                                                        encoding="utf-8", newline="\n")
        for folders, code in (((), 0), (("notes",), 1)):
            with self.subTest(folders=folders):
                self.settings(folders=folders)
                self.git("add", ".")
                result = self.python(HEALTHCHECK, "--vault", self.vault, "--staged", env=git_environment(),
                                     stdin=subprocess.DEVNULL)
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertEqual("notes/plain.md" in result.stderr, bool(code))


if __name__ == "__main__":
    unittest.main()
