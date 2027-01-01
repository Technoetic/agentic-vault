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
    from _winfs import extended, make_junction
except ImportError:  # run as tests.<module> from the repository root
    from tests._git_env import isolate_git
    from tests._winfs import extended, make_junction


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
state = _load("v0940_state", SCRIPTS / "vault_state.py")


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


def find_shell(name: str = "sh") -> str | None:
    """The POSIX shell that runs the hooks, or another one; Git for Windows brings `sh` and `dash`."""
    shell = shutil.which(name)
    git = shutil.which("git")
    if shell is None and git is not None:
        for folder in ("bin", "usr/bin"):
            bundled = Path(git).resolve().parents[1] / folder / f"{name}.exe"
            if bundled.is_file():
                return str(bundled)
    return shell


def shell_path(path: Path) -> str:
    """The path as a shell spells it: /c/folder for a folder of drive C."""
    return f"/{str(path)[0].lower()}{path.as_posix()[2:]}" if os.name == "nt" else str(path)


def write_vault(vault: Path, config: str | None = None, **changed: str) -> None:
    """A small vault. Every path is written in the extended-length form, so it can be a long one."""
    settings = {
        "vault_name": "Folder vault", "required_keys": ["title"], "enums": {}, "deny_zones": ["90-assets"],
        "exclude_dirs": [".git", ".agentic-vault"], "handoff_note": "00-meta/handoff.md",
        "hot_note": "00-meta/hot.md", "index_note": "", "log_note": "", "rules_dir": "", "health_report": REPORT,
        **changed,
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

    def run_program(self, main, project: Path | str, event: dict) -> tuple[int, str, str]:
        """(exit code, stdout, stderr) of a program that the wrapper starts, run in this process.

        Its own folder comes first in sys.path, as for a program that was started.
        """
        out, err = (io.TextIOWrapper(io.BytesIO(), encoding="utf-8", newline="") for _ in range(2))
        event_stream = io.TextIOWrapper(io.BytesIO(json.dumps(event).encode("utf-8")), encoding="utf-8")
        with mock.patch.dict(os.environ, {"CLAUDE_PROJECT_DIR": str(project), HOOK_VARIABLE: "1"}), \
                mock.patch.object(sys, "argv", ["program"]), mock.patch.object(sys, "stdin", event_stream), \
                mock.patch.object(sys, "path", [str(SCRIPTS), *sys.path]), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main()
        texts = []
        for stream in (out, err):
            stream.flush()
            texts.append(stream.buffer.getvalue().decode("utf-8"))
        return code, texts[0], texts[1]

    def start(self, project: Path | str, source: str = "startup") -> tuple[int, str, str]:
        return self.run_program(lambda: session_hook.main([]), project, {"source": source})

    def record(self, project: Path | str) -> tuple[int, str, str]:
        return self.run_program(lambda: recorder.main(["--event", "SessionEnd"]), project, {"session_id": "s"})

    def records(self, vault: Path) -> int:
        return len(list(extended(vault / RUNTIME).glob("checkpoint-*.json")))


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
             usable: bool = True, trace: bool = False, **variables: str) -> tuple[int, str, str]:
        """(exit code, stdout, stderr) of one hook command; the log then holds what it started."""
        self.log.unlink(missing_ok=True)
        environment = {key: value for key, value in os.environ.items()
                       if not key.upper().startswith("CLAUDE") and key.upper() != HOOK_VARIABLE}
        environment.update(PATH=str(self.programs), PYTHON_STARTS=self.log.as_posix(),
                           PYTHON_ANSWER="0" if usable else "1", **variables)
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
        if name not in (START, HEALTH):  # PreCompact and SessionEnd leave it to another process
            deadline = time.monotonic() + WAIT_SECONDS
            while len(self.starts()) < 2 and time.monotonic() < deadline:
                time.sleep(0.05)
        self.assertEqual(len(self.starts()), 2, self.starts())
        version_test, program = self.starts()
        self.assertTrue(version_test.startswith("python -c import sys;"), version_test)
        self.assertEqual(program, " ".join(["python", *COMMANDS[name][1:]]))

    def assert_names_the_vault(self, answer: tuple[int, str, str], name: str) -> None:
        """The line for a folder inside a vault; without a name when `name` is empty."""
        code, stdout, stderr = answer
        self.assertEqual((code, stderr, self.starts()), (0, "", []))
        self.assertEqual(len(stdout.splitlines()), 1, stdout)
        self.assertTrue(stdout.startswith("[agentic-vault] ") and stdout.endswith("\n"), stdout)
        vault = f"볼트 '{name}'" if name else "볼트"
        self.assertIn(f"이 폴더는 {vault} 안에 있는 하위 폴더", stdout)
        self.assertIn("맨 위 폴더에서 세션을 열라고", stdout)
        self.assertIn("무시한다", stdout)
        self.assertNotIn("/", stdout)
        self.assertNotIn("\\", stdout)


class SessionFolderTests(_WrapperCase):
    def test_a_program_starts_only_in_a_vault(self) -> None:
        self.assertEqual(sorted(COMMANDS), ["PreCompact", "SessionEnd", START, HEALTH])
        write_vault(self.vault)
        unfinished = self.root / "unfinished"  # a vault that has no configuration yet
        (unfinished / "00-meta").mkdir(parents=True)
        (unfinished / "00-meta" / "handoff.md").touch()
        for name in COMMANDS:
            for folder in (self.outside, unfinished):
                with self.subTest(command=name, folder=folder.name):
                    self.assertEqual(self.hook(name, project=str(folder)), (0, "", ""))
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
        for project in (self.outside, self.outside / "missing"):
            with self.subTest(project=project.name):
                self.assertEqual(self.hook(START, project=str(project), cwd=self.below), (0, "", ""))
                self.assertEqual(self.starts(), [])
        self.assertEqual(self.hook(HEALTH, project=" \t ", cwd=self.outside), (0, "", ""))
        self.assertEqual(self.starts(), [])
        for project in (None, " \t "):
            with self.subTest(project=project):
                self.assert_names_the_vault(self.hook(START, project=project, cwd=self.below), "내 vault")
        self.hook(HEALTH, project=f" \t{self.vault}\r\n")
        self.assert_program_started(HEALTH)

    def test_the_programs_drop_blanks_around_the_variable_too(self) -> None:
        current = self.root / "current"
        for vault in (self.vault, current):
            write_vault(vault)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(current)
        for project, vault in ((f" \t{self.vault}\r\n", self.vault), (" \t ", current)):
            with self.subTest(vault=vault.name):
                self.assertIn("HANDOFF-TEXT", self.start(project)[1])
                self.assertEqual((self.record(project), self.records(vault)), ((0, "", ""), 1))
                self.assertEqual(self.run_program(healthcheck.main, project, {})[0], 0)
                self.assertTrue((vault / REPORT).is_file())

    def test_a_relative_folder_is_one_of_the_current_folder(self) -> None:
        write_vault(self.vault)
        for name in ("code", "-P"):  # cd would look for the first in CDPATH and take the second for an option
            for folder in (self.vault, self.outside):
                (folder / name).mkdir()
            with self.subTest(project=name):
                self.assert_names_the_vault(
                    self.hook(START, project=name, cwd=self.vault, CDPATH=shell_path(self.outside)), "내 vault")

    def test_a_korean_name_is_no_blank_in_the_c_locale(self) -> None:
        # In that locale the dash of Git for Windows takes the byte A0, the last one of the first
        # name, for a blank and two bytes of the second name for control characters.
        self.shell = find_shell("dash") or self.shell
        for name in ("젠", "수입"):
            write_vault(self.root / name)
        self.hook(START, project=f" {self.root / '젠'}\t", LC_ALL="C")
        self.assert_program_started(START)
        below = self.root / "수입" / "젠"
        below.mkdir()
        code, stdout, stderr = self.hook(START, project=str(below), LC_ALL="C")
        self.assertEqual((code, stderr, self.starts()), (0, "", []))
        self.assertRegex(stdout, r"\A\[agentic-vault\] 이 폴더는 볼트( '수입')? 안에 있는 하위 폴더[^\n]+\n\Z")

    def test_a_closed_folder_is_left_to_the_programs_that_say_so(self) -> None:
        write_vault(self.vault)
        self.close(self.vault / "00-meta")
        seen = subprocess.run([self.shell, "-c", 'test -f "$1"', "sh", str(self.vault / CONFIG)], check=False)
        if seen.returncode == 0:
            self.skipTest("this user may look into every folder")
        for name in (START, HEALTH):
            with self.subTest(command=name):
                self.assertEqual(self.hook(name, project=str(self.vault)), (0, "", ""))
                self.assert_program_started(name)
        # No record could be written there, so nothing is started for one.
        code, stdout, trace = self.hook("SessionEnd", project=str(self.vault), trace=True)
        self.assertEqual((code, stdout), (0, ""))
        self.assertIn("leave_unless_vault", trace)
        self.assertNotIn("record_in_background", trace)
        try:
            (self.vault / CONFIG).is_file()
        except PermissionError:  # this is what the programs name; a Python that answers False has no reason
            code, stdout, _stderr = self.run_program(healthcheck.main, self.vault, {})
            self.assertEqual((code, stdout), (0, healthcheck.hook_answer(healthcheck.HOOK_FAILURE) + "\n"))

    def close(self, folder: Path) -> None:
        """Let nobody look into the folder until the test ends; outside Windows its names can still be listed."""
        if os.name == "nt":
            icacls, everyone = ["icacls", str(folder)], "*S-1-1-0"  # the group in every language of Windows
            self.addCleanup(subprocess.run, [*icacls, "/remove:d", everyone], capture_output=True, check=True)
            # Listing, attributes and entering only: with every right denied, the denial could not be
            # taken back, because Python gives a temporary folder rights for its owner by name.
            subprocess.run([*icacls, "/deny", f"{everyone}:(OI)(CI)(RD,RA,X)"], capture_output=True, check=True)
        else:
            self.addCleanup(folder.chmod, folder.stat().st_mode & 0o777)
            folder.chmod(0o400)

    def test_other_spellings_of_the_folder(self) -> None:
        write_vault(self.vault)
        self.below.mkdir(parents=True)
        spellings = {"separator at the end": str(self.below) + os.sep,
                     "through its parent": os.path.join(self.below, "..", self.below.name)}
        if os.name == "nt":
            spellings["slashes"] = self.below.as_posix()
            spellings["shell path"] = shell_path(self.below)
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

    def test_a_name_that_could_add_a_line_is_not_printed(self) -> None:
        # Windows allows no newline in a name, but its shells show this character of the current folder as one.
        vault = self.root / ("vault\uf00a" if os.name == "nt" else "vault\n")
        write_vault(vault)
        (vault / "code").mkdir()
        self.assert_names_the_vault(self.hook(START, cwd=vault / "code"), "")


class LongPathTests(_WrapperCase):
    """Windows opens a path of 260 characters or more only in its extended-length form."""

    LENGTHS = (262, 300)

    def folder(self, length: int, name: str = "v") -> Path:
        """A folder, not yet made, whose vault configuration has a path of exactly this length."""
        room = length - len(str(self.root)) - len(os.path.join(os.sep, name, *CONFIG.split("/")))
        if room < 2:
            self.skipTest("the temporary folder is too long for this test")
        parts = []
        while room > 101:
            parts.append("p" * 99)
            room -= 100
        folder = self.root.joinpath(*parts, "q" * (room - 1), name)
        self.assertEqual(len(str(folder / CONFIG)), length)
        return folder

    def link(self, link: Path, target: Path) -> None:
        try:
            if os.name == "nt":
                make_junction(link, target)
                self.addCleanup(os.rmdir, extended(link))  # before the temporary folder goes
            else:
                link.symlink_to(target, target_is_directory=True)
        except OSError as error:
            self.skipTest(f"folder link unavailable: {error}")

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
        for length in (*self.LENGTHS, 285):
            vault = self.folder(length)
            write_vault(vault)
            with self.subTest(length=length):
                opens = vault.is_dir()  # not at 300 characters on Windows without long path support
                reason = "" if opens else "agentic-vault: checkpoint unavailable (path_too_long)\n"
                self.assertEqual((self.record(vault), self.records(vault)), ((0, "", reason), int(opens)))

    def test_a_link_out_of_the_vault_is_refused_at_every_length(self) -> None:
        # Of the last two lengths, the first has a vault folder of 259 characters, which Windows still
        # opens in its plain form, but no link inside it.
        links = {"a": ("00-meta", "unsafe_or_changed_source"), "b": ("00-meta/.agentic-vault", "unsafe_runtime_path"),
                 "c": (RUNTIME, "unsafe_runtime_path"), "d": ("linked", "unsafe_path")}
        for length in (200, 285, 300):
            for name, (link, reason) in links.items():
                with self.subTest(length=length, link=link):
                    vault, target = self.folder(length, name), self.root / f"outside {length}{name}"
                    write_vault(vault, handoff_note="linked/handoff.md" if link == "linked" else "00-meta/handoff.md")
                    if link == "00-meta":
                        os.replace(extended(vault / link), target)
                    else:
                        target.mkdir()
                        (target / "handoff.md").write_text("OUTSIDE-TEXT", encoding="utf-8")
                        extended((vault / link).parent).mkdir(exist_ok=True)
                    self.link(vault / link, target)
                    if link != "00-meta" and not vault.is_dir():
                        reason = "path_too_long"
                    before = sorted(target.rglob("*"))
                    self.assertEqual(self.record(vault),
                                     (0, "", f"agentic-vault: checkpoint unavailable ({reason})\n"))
                    self.assertEqual((sorted(target.rglob("*")), self.records(vault)), (before, 0))

    def test_no_tool_reads_a_record_behind_a_link(self) -> None:
        for length in (200, 285):
            with self.subTest(length=length):
                vault, target = self.folder(length), self.root / f"outside {length}"
                write_vault(vault)
                target.mkdir()
                (target / "operation.json").write_text("{}", encoding="utf-8")
                extended((vault / RUNTIME).parent).mkdir()
                self.link(vault / RUNTIME, target)
                with self.assertRaisesRegex(state.StateError, "unsafe_runtime_path"):
                    state._Policy(vault).runtime("operation.json")

    def test_a_link_in_place_of_a_vault_folder_is_refused_too(self) -> None:
        for length in (200, 262):
            with self.subTest(length=length):
                vault, alias = self.folder(length), self.root / f"alias {length}"
                write_vault(vault)
                self.link(alias, vault)
                code, stdout, stderr = self.record(alias)
                self.assertEqual((code, stdout, self.records(vault)), (0, "", 0))
                self.assertIn("checkpoint unavailable (unsafe_", stderr)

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
