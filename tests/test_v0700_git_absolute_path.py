"""git runs by absolute path at every engine call site (v0.70.0).

vault_worktrees.git_executable() finds git on PATH and adds no implicit folder.
The health check and the backup use it as vault_commit.py and vault_capacity.py
already did. The health check is copied into vaults and run alone, so it keeps
a verbatim copy of the function instead of importing it.

These tests pin that copy and its two holders, read every engine source for a
git command or lookup written with the bare name, and check the three call
sites. PATH, the file checks and subprocess.run are stand-ins: no git is needed
and no program file is created on any system.

Limits of the source gate: it reads list and tuple literals and which() calls.
A name that reaches subprocess through a variable, a default argument or text
built at run time is not seen. scripts/ and tests/ are outside the gate and
call git by name.
"""
from __future__ import annotations

import ast
import contextlib
import functools
import inspect
import io
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "agentic-vault" / "scripts"
ENGINE_FOLDERS = (SCRIPTS, ROOT / "hooks", ROOT / "assets")
HEALTHCHECK = "skills/agentic-vault/scripts/vault_healthcheck.py"
WORKTREES = "skills/agentic-vault/scripts/vault_worktrees.py"
BACKUP = "skills/agentic-vault/scripts/backup_vault.py"
GIT_WORDS = frozenset({"git", "git.exe"})
# Tables of program names that start with "git", as (file, second entry). They are
# matched against file names and command text and never run, so the gate lets them
# pass. It fails when one of them is gone, so this list cannot outlive what it excuses.
NAME_TABLES = frozenset({
    ("skills/agentic-vault/scripts/vault_policy_drift.py", "ssh"),
    ("assets/adapters/deny-guard/deny-guard.py", "base64"),
})
GIT_NAME = "git.exe" if os.name == "nt" else "git"
# Neutral folders that are never created: the file checks below are stand-ins.
BIN = os.path.join(os.path.abspath(os.sep), "opt", "example", "bin")
OTHER_BIN = os.path.join(os.path.abspath(os.sep), "opt", "example", "other")
GIT = os.path.join(BIN, GIT_NAME)
SAMPLE = '''\
import shutil
import subprocess


def bare():
    return subprocess.run(["git", "status"], check=False)


def held():
    command = ("git", "-c", "core.quotepath=false", "status")
    return subprocess.run(command, check=False)


def looked_up():
    return shutil.which("git")


def resolved(executable):
    names = ("ssh", "git")
    return subprocess.run([executable, "status"], check=False), shutil.which("node"), names
'''

sys.path.insert(0, str(SCRIPTS))
try:
    import backup_vault
    import vault_healthcheck
    import vault_worktrees
finally:
    sys.path.remove(str(SCRIPTS))


def _git_word(node: ast.AST) -> bool:
    """True for the constant git or git.exe, as text or bytes, in any letter case."""
    value = node.value if isinstance(node, ast.Constant) else None
    if isinstance(value, bytes):
        value = value.decode("ascii", "replace")
    return isinstance(value, str) and value.casefold() in GIT_WORDS


class Reading:
    """What one source text holds and how much of it was inspected."""

    def __init__(self) -> None:
        self.findings: list[tuple[int, str, object]] = []  # (line, "literal" or "which", second entry)
        self.literals = 0  # list and tuple literals inspected
        self.lookups = 0  # which() calls inspected
        self.definitions = 0  # functions named git_executable


def read_source(source: str | bytes, name: str = "<source>") -> Reading:
    """Find git written with the bare name in one source text.

    A finding is a list or tuple literal whose first entry is git or git.exe, which
    is a command whether it is passed to subprocess at once or held in a variable
    first, or a which() call that asks for one of those names: shutil.which, a
    .which attribute of any other name, or a name imported from shutil.
    """
    tree = ast.parse(source, filename=name)
    reading = Reading()
    lookups = {"which"}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "shutil":
            lookups.update(alias.asname or alias.name for alias in node.names if alias.name == "which")
    for node in ast.walk(tree):
        if isinstance(node, (ast.List, ast.Tuple)):
            reading.literals += 1
            if node.elts and _git_word(node.elts[0]):
                second = node.elts[1] if len(node.elts) > 1 else None
                reading.findings.append(
                    (node.lineno, "literal", second.value if isinstance(second, ast.Constant) else None))
        elif isinstance(node, ast.Call):
            called = node.func
            if (isinstance(called, ast.Attribute) and called.attr == "which") or (
                    isinstance(called, ast.Name) and called.id in lookups):
                reading.lookups += 1
                asked = [*node.args[:1], *(keyword.value for keyword in node.keywords if keyword.arg == "cmd")]
                if any(_git_word(argument) for argument in asked):
                    reading.findings.append((node.lineno, "which", None))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "git_executable":
            reading.definitions += 1
    reading.findings.sort(key=lambda finding: finding[:2])
    return reading


@functools.lru_cache(maxsize=None)
def read_engine() -> dict:
    """A Reading of every .py under the engine folders, by repository-relative path."""
    return {path.relative_to(ROOT).as_posix(): read_source(path.read_bytes(), str(path))
            for folder in ENGINE_FOLDERS for path in sorted(folder.rglob("*.py"))
            if "__pycache__" not in path.parts}


@contextlib.contextmanager
def stand_in(search_path: str, *present: str):
    """PATH and the two file checks of git_executable as stand-ins: present names the only files."""
    with mock.patch.dict(os.environ, {"PATH": search_path}), \
            mock.patch.object(os.path, "isfile", side_effect=lambda path: path in present), \
            mock.patch.object(os, "access", return_value=True):
        yield


def here() -> str:
    """Where a git in the current folder would be."""
    return os.path.join(os.path.abspath(os.curdir), GIT_NAME)


class GitExecutableSourceTests(unittest.TestCase):
    def test_healthcheck_carries_a_verbatim_copy_of_git_executable(self) -> None:
        # The health check is copied into vaults and run alone by the pre-commit hook, so
        # it cannot import vault_worktrees; its copy stays the exact source of the function.
        source = inspect.getsource(vault_worktrees.git_executable)
        self.assertIn('"""The absolute path of git on PATH, or None.', source)
        self.assertEqual(inspect.getsource(vault_healthcheck.git_executable), source)
        # The copy stands outside the SHARED blocks: one of them is carried by deny-guard.py too.
        text = (ROOT / HEALTHCHECK).read_text(encoding="utf-8")
        position = text.index("\ndef git_executable(")
        blocks = [(match.start(), text.index("# --- END SHARED", match.start()))
                  for match in re.finditer(r"^# --- BEGIN SHARED", text, re.MULTILINE)]
        self.assertGreater(len(blocks), 0)
        self.assertEqual([block for block in blocks if block[0] < position < block[1]], [])

    def test_no_other_engine_file_defines_git_executable(self) -> None:
        readings = read_engine()
        owners = sorted(name for name, reading in readings.items() if reading.definitions)
        self.assertEqual(owners, [HEALTHCHECK, WORKTREES])
        self.assertEqual([readings[name].definitions for name in owners], [1, 1])

    def test_both_holders_give_the_same_answer(self) -> None:
        other = os.path.join(OTHER_BIN, GIT_NAME)
        cases = (
            ("the current folder is not searched on its own", BIN, (GIT, here()), GIT),
            ("an empty entry is not the current folder", os.pathsep, (here(),), None),
            ("an empty PATH names no folder", "", (here(),), None),
            ("the current folder counts when PATH names it", os.curdir, (here(),), here()),
            ("the first match wins and quotes are read off",
             os.pathsep.join((f'"{BIN}"', OTHER_BIN)), (GIT, other), GIT),
            ("a later entry is reached", os.pathsep.join((BIN, OTHER_BIN)), (other,), other),
            ("no match", BIN, (), None),
        )
        for label, search_path, present, expected in cases:
            with self.subTest(case=label):
                with stand_in(search_path, *present):
                    answers = (vault_worktrees.git_executable(), vault_healthcheck.git_executable())
                self.assertEqual(answers, (expected, expected))
                if expected is not None:
                    self.assertTrue(os.path.isabs(expected))


class BareGitGateTests(unittest.TestCase):
    def test_no_engine_source_names_git_bare(self) -> None:
        readings = read_engine()
        self.assertGreater(len(readings), 0)
        for name in (HEALTHCHECK, WORKTREES, BACKUP, "hooks/session_start.py",
                     "assets/adapters/deny-guard/deny-guard.py"):
            self.assertIn(name, readings)
        self.assertEqual([name for name in readings if name.startswith(("antigravity/", "tests/", "scripts/"))], [])
        self.assertGreater(sum(reading.literals for reading in readings.values()), 0)
        self.assertGreater(sum(reading.lookups for reading in readings.values()), 0)
        found = [(name, line, kind, second) for name, reading in sorted(readings.items())
                 for line, kind, second in reading.findings]
        tables = {(name, second) for name, _line, kind, second in found if kind == "literal"} & NAME_TABLES
        self.assertEqual(tables, NAME_TABLES, "a listed name table is gone: remove it from NAME_TABLES")
        self.assertEqual([finding for finding in found
                          if finding[2] == "which" or (finding[0], finding[3]) not in NAME_TABLES], [])

    def test_the_gate_finds_each_bare_form_in_a_sample(self) -> None:
        # The negative control: a bare command, a command held in a variable and a lookup.
        reading = read_source(SAMPLE)
        self.assertEqual(reading.findings, [(6, "literal", "status"), (10, "literal", "-c"), (15, "which", None)])
        self.assertEqual((reading.literals, reading.lookups, reading.definitions), (5, 2, 0))

    def test_the_gate_reads_other_spellings_and_passes_other_names(self) -> None:
        for source in ('x = ["git.exe", "status"]', 'x = ("GIT",)', 'x = [b"git", b"status"]',
                       'x = ["git"] + arguments', 'from shutil import which as find\nfind("git")',
                       'import shutil as tools\ntools.which(cmd="git.exe")', 'which("Git.EXE")'):
            with self.subTest(source=source):
                self.assertEqual(len(read_source(source).findings), 1)
        for source in ('x = ["status", "git"]', 'x = {"git", "ssh"}', 'x = "git"', 'x = [git, "status"]',
                       'run([executable, "status"])', 'shutil.which("node")', 'shutil.which(name)'):
            with self.subTest(clean=source):
                self.assertEqual(read_source(source).findings, [])
        self.assertEqual(read_source("def git_executable():\n    return None\n").definitions, 1)


class HealthcheckCallSiteTests(unittest.TestCase):
    VAULT = Path("vault")  # handed to the stand-in as cwd and never opened

    def test_git_passes_the_resolved_absolute_path(self) -> None:
        done = subprocess.CompletedProcess([], 0, stdout="value\n", stderr="")
        with stand_in(BIN, GIT), mock.patch.object(vault_healthcheck.subprocess, "run", return_value=done) as run:
            self.assertEqual(vault_healthcheck._git(self.VAULT, "rev-parse", "HEAD"), "value")
            argv = run.call_args.args[0]
            self.assertEqual(argv, [GIT, "-c", "core.quotepath=false", "rev-parse", "HEAD"])
            self.assertTrue(os.path.isabs(argv[0]))
            self.assertEqual(argv[0], vault_healthcheck.git_executable())
        run.assert_called_once()
        self.assertEqual(run.call_args.kwargs["cwd"], self.VAULT)

    def test_run_git_bytes_passes_the_resolved_absolute_path(self) -> None:
        done = subprocess.CompletedProcess([], 0, stdout=b"value\n", stderr=b"")
        with stand_in(BIN, GIT), mock.patch.object(vault_healthcheck.subprocess, "run", return_value=done) as run:
            self.assertEqual(vault_healthcheck._run_git_bytes(self.VAULT, "show", ":note.md"), b"value\n")
            argv = run.call_args.args[0]
            self.assertEqual(argv, [GIT, "-c", "core.quotepath=false", "show", ":note.md"])
            self.assertTrue(os.path.isabs(argv[0]))
            self.assertEqual(argv[0], vault_healthcheck.git_executable())
        run.assert_called_once()
        self.assertEqual(run.call_args.kwargs["cwd"], self.VAULT)

    def test_git_answers_none_without_git(self) -> None:
        with mock.patch.object(vault_healthcheck, "git_executable", return_value=None), \
                mock.patch.object(vault_healthcheck.subprocess, "run") as run:
            self.assertIsNone(vault_healthcheck._git(self.VAULT, "rev-parse", "HEAD"))
            self.assertIsNone(vault_healthcheck._git(self.VAULT, "cat-file", "blob", "0" * 40, strip=False))
        run.assert_not_called()

    def test_run_git_bytes_keeps_its_could_not_run_error_without_git(self) -> None:
        with mock.patch.object(vault_healthcheck, "git_executable", return_value=None), \
                mock.patch.object(vault_healthcheck.subprocess, "run") as run:
            with self.assertRaisesRegex(vault_healthcheck.HealthcheckError, "^git command could not run: "):
                vault_healthcheck._run_git_bytes(self.VAULT, "show", ":note.md")
        run.assert_not_called()

    def test_a_git_in_the_current_folder_alone_is_not_run(self) -> None:
        for search_path in (os.pathsep, BIN):
            with self.subTest(path=search_path), stand_in(search_path, here()), \
                    mock.patch.object(vault_healthcheck.subprocess, "run") as run:
                self.assertIsNone(vault_healthcheck._git(self.VAULT, "rev-parse", "HEAD"))
                with self.assertRaisesRegex(vault_healthcheck.HealthcheckError, "^git command could not run: "):
                    vault_healthcheck._run_git_bytes(self.VAULT, "show", ":note.md")
                run.assert_not_called()

    def test_a_git_that_cannot_start_is_reported_as_before(self) -> None:
        # The branches for a program that fails to start stay as they were.
        gone = FileNotFoundError(2, "No such file or directory")
        with stand_in(BIN, GIT), mock.patch.object(vault_healthcheck.subprocess, "run", side_effect=gone) as run:
            self.assertIsNone(vault_healthcheck._git(self.VAULT, "rev-parse", "HEAD"))
            with self.assertRaisesRegex(vault_healthcheck.HealthcheckError, "^git command could not run: "):
                vault_healthcheck._run_git_bytes(self.VAULT, "show", ":note.md")
        self.assertEqual([call.args[0][0] for call in run.call_args_list], [GIT, GIT])

    def test_the_staged_gate_stops_with_exit_code_1_without_git(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        errors = io.StringIO()
        with mock.patch.object(vault_healthcheck, "git_executable", return_value=None), \
                mock.patch.object(vault_healthcheck.subprocess, "run") as run, \
                mock.patch.object(sys, "argv", ["vault_healthcheck.py", "--vault", temporary.name, "--staged"]), \
                contextlib.redirect_stderr(errors):
            code = vault_healthcheck.main()
        self.assertEqual(code, 1)
        self.assertIn("git command could not run: ", errors.getvalue())
        run.assert_not_called()


class BackupCallSiteTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name).resolve()
        self.vault = base / "vault"
        (self.vault / ".git").mkdir(parents=True)  # a plain folder: enough for the bundle step to ask for git
        self.stage = base / "stage"

    def test_bundle_passes_the_resolved_absolute_path(self) -> None:
        done = subprocess.CompletedProcess([], 0, stdout=b"", stderr=b"")
        record = {"size": 0, "sha256": "0" * 64}
        with stand_in(BIN, GIT), mock.patch.object(backup_vault.subprocess, "run", return_value=done) as run, \
                mock.patch.object(backup_vault, "_digest", return_value=record):
            self.assertEqual(backup_vault._make_bundle(self.vault, self.stage), record)
            argv = run.call_args.args[0]
            self.assertEqual(argv, [GIT, "-C", str(self.vault), "bundle", "create",
                                    str(self.stage / "history.bundle"), "--all"])
            self.assertTrue(os.path.isabs(argv[0]))
            self.assertEqual(argv[0], backup_vault.git_executable())
        run.assert_called_once()

    def test_bundle_keeps_its_git_is_required_error_without_git(self) -> None:
        with mock.patch.object(backup_vault, "git_executable", return_value=None), \
                mock.patch.object(backup_vault.subprocess, "run") as run:
            with self.assertRaisesRegex(backup_vault.BackupError,
                                        "^Git is required to back up this repository's history$"):
                backup_vault._make_bundle(self.vault, self.stage)
        run.assert_not_called()

    def test_a_git_in_the_current_folder_alone_is_not_run(self) -> None:
        # shutil.which can answer with a git in the current folder; the backup no longer asks it.
        for search_path in (os.pathsep, BIN):
            with self.subTest(path=search_path), stand_in(search_path, here()), \
                    mock.patch.object(backup_vault.shutil, "which", return_value=here()) as which, \
                    mock.patch.object(backup_vault.subprocess, "run") as run:
                with self.assertRaisesRegex(backup_vault.BackupError, "^Git is required"):
                    backup_vault._make_bundle(self.vault, self.stage)
                which.assert_not_called()
                run.assert_not_called()

    def test_the_backup_imports_the_rule_from_its_owner(self) -> None:
        self.assertEqual(backup_vault.git_executable.__module__, "vault_worktrees")
        self.assertEqual(inspect.getsource(backup_vault.git_executable),
                         inspect.getsource(vault_worktrees.git_executable))


if __name__ == "__main__":
    unittest.main()
