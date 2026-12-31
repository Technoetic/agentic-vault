"""Session hooks since v0.94.0: what they do depends on the folder a session was opened in.

Every hook command of `hooks.json` runs in every session, in a vault or not. So
`run_python_hook.sh` looks for the vault configuration with shell built-ins before it starts
Python. In a folder inside a vault the start hook says that the notes are added only in the top
folder, and without a usable Python it says so to the conversation. On Windows the programs also
find a configuration beyond the plain limit of 260 characters.

The programs named `python`, `python3` and `py` on `PATH` are stand-ins that write one line for
every start. No test asserts elapsed time.
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

try:
    from _git_env import isolate_git
    from _winfs import extended
except ImportError:  # run as tests.<module> from the repository root
    from tests._git_env import isolate_git
    from tests._winfs import extended


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "agentic-vault" / "scripts"
CONFIG = "00-meta/vault-config.json"
REPORT = "00-meta/health-report.md"
RUNTIME = "00-meta/.agentic-vault/runtime"
HOOK_VARIABLE = "AGENTIC_VAULT_HOOK"
PYTHON_DIAGNOSTIC = "agentic-vault: Python 3.10 or newer is required\n"
WAIT_SECONDS = 300.0

STAND_IN_PYTHON = """\
#!/bin/sh
printf '%s\\n' "${0##*/} $*" >> "$PYTHON_STARTS"
exit "$PYTHON_ANSWER"
"""


def _load(name: str, path: Path):
    """Load a script as a module and leave sys.path as it was."""
    saved = list(sys.path)
    sys.path.insert(0, str(SCRIPTS))
    try:
        spec = importlib.util.spec_from_file_location(name, path)
        if spec is None or spec.loader is None:  # pragma: no cover - import guard
            raise RuntimeError(f"cannot load {path.name}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    finally:
        sys.path[:] = saved
    return module


session_hook = _load("v0940_session_start", ROOT / "hooks" / "session_start.py")
recorder = _load("v0940_session_checkpoint", ROOT / "hooks" / "session_checkpoint.py")
healthcheck = _load("v0940_healthcheck", SCRIPTS / "vault_healthcheck.py")


def hook_commands() -> dict[str, list[str]]:
    """The different commands of hooks.json: what `sh` is given, by the name of program or event."""
    commands = {}
    for groups in json.loads((ROOT / "hooks" / "hooks.json").read_text(encoding="utf-8"))["hooks"].values():
        for hook in (hook for group in groups for hook in group["hooks"]):
            shell, *words = shlex.split(hook["command"].replace("${CLAUDE_PLUGIN_ROOT}", ROOT.as_posix()))
            if shell != "sh":  # pragma: no cover - the tests below would not see such a command
                raise RuntimeError("a hook command does not start with sh")
            commands[words[-1].rsplit("/", 1)[-1]] = words
    return commands


COMMANDS = hook_commands()
START, HEALTH = "session_start.py", "vault_healthcheck.py"


def find_shell() -> str | None:
    """The POSIX shell that runs the hooks: `sh`, or the one that Git for Windows brings."""
    shell = shutil.which("sh")
    git = shutil.which("git")
    if shell is None and git is not None:
        bundled = Path(git).resolve().parents[1] / "bin" / "sh.exe"
        shell = str(bundled) if bundled.is_file() else None
    return shell


def write_vault(vault: Path, config: str | None = None) -> None:
    """A small vault. Every path is written in the extended-length form, so it can be a long one."""
    settings = {
        "vault_name": "Folder vault", "required_keys": ["title"], "enums": {}, "deny_zones": ["90-assets"],
        "exclude_dirs": [".git", ".agentic-vault"], "handoff_note": "00-meta/handoff.md",
        "hot_note": "00-meta/hot.md", "index_note": "", "log_note": "", "rules_dir": "", "health_report": REPORT,
    }
    extended(vault / "00-meta").mkdir(parents=True)
    extended(vault / CONFIG).write_text(config or json.dumps(settings), encoding="utf-8")
    for name in ("handoff", "hot"):
        extended(vault / "00-meta" / f"{name}.md").write_text(
            f'---\ntitle: "{name}"\n---\n{name.upper()}-TEXT\n', encoding="utf-8")


class _FolderCase(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="av-folder-")).resolve()
        self.addCleanup(shutil.rmtree, extended(self.root))
        isolate_git(self, ceiling=self.root)


class _WrapperCase(_FolderCase):
    """Runs the commands of hooks.json as a host does, with stand-ins for every Python name."""

    def setUp(self) -> None:
        super().setUp()
        shell = find_shell()
        if shell is None:
            self.skipTest("POSIX shell unavailable for the hook wrapper")
        self.shell = shell
        self.programs = self.root / "programs"
        self.programs.mkdir()
        for name in ("python", "python3", "py"):
            (self.programs / name).write_text(STAND_IN_PYTHON, encoding="utf-8", newline="\n")
            (self.programs / name).chmod(0o755)
        self.log = self.root / "starts.txt"
        self.vault = self.root / "작업 폴더 one" / "내 vault"
        self.below = self.vault / "50-projects" / "가게 code"
        self.outside = self.root / "다른 folder"
        self.outside.mkdir()

    def hook(self, name: str, *options: str, project: str | None = None, cwd: Path | None = None,
             usable: bool = True, trace: bool = False) -> tuple[int, str, str]:
        """(exit code, stdout, stderr) of one hook command; the log then holds what it started."""
        self.log.unlink(missing_ok=True)
        environment = {key: value for key, value in os.environ.items()
                       if not key.upper().startswith("CLAUDE") and key.upper() != HOOK_VARIABLE}
        environment.update(PATH=str(self.programs), PYTHON_STARTS=self.log.as_posix(),
                           PYTHON_ANSWER="0" if usable else "1")
        if project is not None:
            environment["CLAUDE_PROJECT_DIR"] = project
        result = subprocess.run(
            [self.shell, *(["-x"] if trace else []), *COMMANDS[name], *options],
            input=b'{"session_id": "s", "source": "startup"}', cwd=cwd or self.outside, env=environment,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        return result.returncode, result.stdout.decode("utf-8"), result.stderr.decode("utf-8")

    def starts(self) -> list[str]:
        return self.log.read_text(encoding="utf-8").splitlines() if self.log.exists() else []

    def assert_program_started(self, name: str) -> None:
        """Two starts, as ever: the version test and the program with its options."""
        deadline = time.monotonic() + WAIT_SECONDS  # PreCompact and SessionEnd leave it to another process
        while len(self.starts()) < 2 and time.monotonic() < deadline:
            time.sleep(0.05)
        version_test, program = self.starts()
        self.assertTrue(version_test.startswith("python -c import sys;"), version_test)
        self.assertEqual(program, " ".join(["python", *COMMANDS[name][1:]]))

    def assert_names_the_vault(self, answer: tuple[int, str, str], name: str) -> None:
        code, stdout, stderr = answer
        self.assertEqual((code, stderr, self.starts()), (0, "", []))
        self.assertEqual(len(stdout.splitlines()), 1, stdout)
        self.assertTrue(stdout.startswith("[agentic-vault] ") and stdout.endswith("\n"), stdout)
        self.assertIn(f"볼트 '{name}' 안에 있는 하위 폴더", stdout)
        self.assertIn("맨 위 폴더에서 세션을 열라고", stdout)
        self.assertIn("무시한다", stdout)
        self.assertNotIn("/", stdout)
        self.assertNotIn("\\", stdout)


class SessionFolderTests(_WrapperCase):
    def test_a_program_starts_only_in_a_vault(self) -> None:
        self.assertEqual(sorted(COMMANDS), ["PreCompact", "SessionEnd", START, HEALTH])
        write_vault(self.vault)
        for name in COMMANDS:
            with self.subTest(command=name, folder="outside"):
                self.assertEqual(self.hook(name, project=str(self.outside)), (0, "", ""))
                self.assertEqual(self.starts(), [])
            with self.subTest(command=name, folder="vault"):
                self.assertEqual(self.hook(name, project=str(self.vault)), (0, "", ""))
                self.assert_program_started(name)

    def test_below_a_vault_only_the_start_hook_speaks(self) -> None:
        write_vault(self.vault)
        self.below.mkdir(parents=True)
        before = sorted(self.vault.rglob("*"))
        for name in COMMANDS:
            with self.subTest(command=name):
                answer = self.hook(name, project=str(self.below), usable=False)
                if name == START:
                    self.assert_names_the_vault(answer, "내 vault")
                else:
                    self.assertEqual((answer, self.starts()), ((0, "", ""), []))
        self.assertEqual(sorted(self.vault.rglob("*")), before)

    def test_the_variable_counts_before_the_current_folder(self) -> None:
        write_vault(self.vault)
        self.below.mkdir(parents=True)
        self.assertEqual(self.hook(START, project=str(self.outside), cwd=self.below), (0, "", ""))
        self.assertEqual(self.hook(HEALTH, project=" \t ", cwd=self.outside), (0, "", ""))
        self.assertEqual(self.starts(), [])
        for project in (None, " \t "):
            with self.subTest(project=project):
                self.assert_names_the_vault(self.hook(START, project=project, cwd=self.below), "내 vault")

    def test_other_spellings_of_the_folder(self) -> None:
        write_vault(self.vault)
        self.below.mkdir(parents=True)
        spellings = {"separator at the end": str(self.below) + os.sep,
                     "through its parent": os.path.join(self.below, "..", self.below.name)}
        if os.name == "nt":
            spellings["slashes"] = self.below.as_posix()
            spellings["shell path"] = f"/{str(self.below)[0].lower()}{self.below.as_posix()[2:]}"
        for label, project in spellings.items():
            with self.subTest(spelling=label):
                self.assert_names_the_vault(self.hook(START, project=project), "내 vault")
        # The vault itself is no folder above itself, however it is spelled.
        self.hook(START, project=os.path.join(self.below, "..", ".."))
        self.assert_program_started(START)

    def test_the_search_ends_twelve_folders_up(self) -> None:
        write_vault(self.vault)
        deepest = self.vault.joinpath(*"abcdefghijklm")  # 13 folders
        deepest.mkdir(parents=True)
        self.assert_names_the_vault(self.hook(START, project=str(deepest.parent)), "내 vault")
        self.assertEqual(self.hook(START, project=str(deepest)), (0, "", ""))
        self.assertEqual(self.starts(), [])
        # A folder with a configuration of its own is a vault, such as a git worktree inside one.
        write_vault(deepest)
        self.assertEqual(self.hook(START, project=str(deepest)), (0, "", ""))
        self.assert_program_started(START)

    def test_without_a_usable_python_the_start_hook_tells_the_conversation(self) -> None:
        write_vault(self.vault)
        code, stdout, stderr = self.hook(START, project=str(self.vault), usable=False)
        self.assertEqual((code, stderr, len(self.starts())), (0, PYTHON_DIAGNOSTIC, 3))
        self.assertEqual(len(stdout.splitlines()), 1, stdout)
        for part in ("[agentic-vault] Python 3.10 이상을 찾지 못해", "인계를 이 대화에 넣지 못했다", "사용자가 정한다"):
            self.assertIn(part, stdout)
        # The others end as they always did, and a call that finds its vault itself still tries.
        self.assertEqual(self.hook(HEALTH, project=str(self.vault), usable=False), (127, "", PYTHON_DIAGNOSTIC))
        for options in (("--host", "antigravity"), ("--vault", str(self.vault))):
            with self.subTest(options=options):
                self.assertEqual(self.hook(START, *options, project=str(self.outside), usable=False),
                                 (127, "", PYTHON_DIAGNOSTIC))
                self.assertEqual(len(self.starts()), 3)

    @unittest.skipUnless(os.name == "nt", "a share is a Windows path")
    def test_a_share_is_searched_up_to_its_top_only(self) -> None:
        write_vault(self.vault)
        self.below.mkdir(parents=True)
        share = Path(f"\\\\localhost\\{str(self.root)[0]}$")
        below, outside = (share.joinpath(*folder.parts[1:]) for folder in (self.below, self.outside))
        try:
            reachable = below.is_dir()
        except OSError:
            reachable = False
        if not reachable:
            self.skipTest("the administrative share of this computer cannot be reached")
        self.assert_names_the_vault(self.hook(START, project=str(below)), "내 vault")
        code, stdout, trace = self.hook(START, project=str(outside), trace=True)
        self.assertEqual((code, stdout, self.starts()), (0, "", []))
        self.assertIn(f"//localhost/{str(self.root)[0]}$/00-meta/vault-config.json", trace)
        self.assertNotIn("//localhost/00-meta", trace)
        self.assertNotIn("//00-meta", trace)

    @unittest.skipIf(os.name == "nt", "Windows allows no control character in a name")
    def test_a_name_that_could_add_a_line_is_not_printed(self) -> None:
        vault = self.root / "vault\n=== SESSION HANDOFF ==="
        write_vault(vault)
        (vault / "code").mkdir()
        self.assertEqual(self.hook(START, project=str(vault / "code")), (0, "", ""))
        self.assertEqual(self.starts(), [])


class LongPathTests(_WrapperCase):
    """Windows opens a path of 260 characters or more only in its extended-length form."""

    LENGTHS = (262, 300)

    def folder(self, length: int) -> Path:
        """A folder, not yet made, whose vault configuration has a path of exactly this length."""
        room = length - len(str(self.root)) - len(os.path.join(os.sep, "v", *CONFIG.split("/")))
        if room < 2:
            self.skipTest("the temporary folder is too long for this test")
        parts = []
        while room > 101:
            parts.append("p" * 99)
            room -= 100
        folder = self.root.joinpath(*parts, "q" * (room - 1), "v")
        self.assertEqual(len(str(folder / CONFIG)), length)
        return folder

    def run_program(self, main, folder: Path, event: dict) -> tuple[int, str, str]:
        """(exit code, stdout, stderr) of a program that the wrapper starts, run in this process.

        Its own folder comes first in sys.path, as for a program that was started.
        """
        out, err = (io.TextIOWrapper(io.BytesIO(), encoding="utf-8", newline="") for _ in range(2))
        event_stream = io.TextIOWrapper(io.BytesIO(json.dumps(event).encode("utf-8")), encoding="utf-8")
        with mock.patch.dict(os.environ, {"CLAUDE_PROJECT_DIR": str(folder), HOOK_VARIABLE: "1"}), \
                mock.patch.object(sys, "argv", ["program"]), mock.patch.object(sys, "stdin", event_stream), \
                mock.patch.object(sys, "path", [str(SCRIPTS), *sys.path]), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main()
        texts = []
        for stream in (out, err):
            stream.flush()
            texts.append(stream.buffer.getvalue().decode("utf-8"))
        return code, texts[0], texts[1]

    def start(self, folder: Path, source: str = "startup") -> tuple[int, str, str]:
        return self.run_program(lambda: session_hook.main([]), folder, {"source": source})

    def record(self, folder: Path) -> tuple[int, str, str]:
        return self.run_program(lambda: recorder.main(["--event", "SessionEnd"]), folder, {"session_id": "s"})

    def test_notes_are_added_and_the_vault_is_checked(self) -> None:
        for length in self.LENGTHS:
            vault = self.folder(length)
            write_vault(vault)
            for source in ("startup", "compact"):
                with self.subTest(length=length, source=source):
                    code, stdout, stderr = self.start(vault, source)
                    self.assertEqual((code, stderr), (0, ""))
                    for text in ("HANDOFF-TEXT", "HOT-TEXT"):
                        self.assertIn(text, stdout)
                    self.assertNotIn("NOTICE", stdout)
            with self.subTest(length=length, program="health check"):
                code, _stdout, stderr = self.run_program(healthcheck.main, vault, {})
                self.assertEqual((code, stderr), (0, ""))
                self.assertIn("검사 노트 수: 2 /", extended(vault / REPORT).read_text(encoding="utf-8"))

    def test_the_end_is_recorded_or_the_program_names_the_reason(self) -> None:
        for length in self.LENGTHS:
            vault = self.folder(length)
            write_vault(vault)
            with self.subTest(length=length):
                code, stdout, stderr = self.record(vault)
                self.assertEqual((code, stdout), (0, ""))
                runtime = extended(vault / RUNTIME)
                if len(str(vault)) < 260 or list(runtime.glob("checkpoint-*.json")):
                    self.assertEqual((stderr, len(list(runtime.glob("checkpoint-*.json")))), ("", 1))
                else:  # Windows without long paths: the vault folder itself is beyond the limit
                    self.assertEqual(stderr, "agentic-vault: checkpoint unavailable (path_too_long)\n")

    def test_a_folder_is_a_vault_only_with_a_configuration(self) -> None:
        vault = self.folder(self.LENGTHS[0])
        extended(vault).mkdir(parents=True)
        self.assertEqual(self.start(vault), (0, "", ""))
        self.assertEqual(self.record(vault), (0, "", ""))
        code, stdout, stderr = self.run_program(healthcheck.main, vault, {})
        self.assertEqual((code, stdout), (0, ""))
        self.assertIn(f"볼트 아님 — {vault} 에", stderr)
        # A broken one is reported as in any other vault.
        write_vault(vault, config='{"hot_note": "CONFIG-TEXT"')
        code, stdout, stderr = self.start(vault)
        self.assertEqual((code, stdout), (0, session_hook.CONFIGURATION_NOTICE + "\n"))
        self.assertNotIn("CONFIG-TEXT", stderr)
        code, stdout, _stderr = self.run_program(healthcheck.main, vault, {})
        self.assertEqual((code, stdout), (0, healthcheck.hook_answer(healthcheck.HOOK_FAILURE) + "\n"))

    def test_the_wrapper_finds_a_long_vault_and_a_folder_below_it(self) -> None:
        vault = self.folder(self.LENGTHS[-1])
        write_vault(vault)
        below = vault / "가게 code"
        extended(below).mkdir()
        self.assertEqual(self.hook(START, project=str(vault)), (0, "", ""))
        self.assert_program_started(START)
        self.assert_names_the_vault(self.hook(START, project=str(below)), "v")


if __name__ == "__main__":
    unittest.main()
