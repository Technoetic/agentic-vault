"""git runs by absolute path at every engine call site (v0.70.0).

vault_worktrees.git_executable() finds git on PATH and adds no implicit folder.
The health check and the backup use it as vault_commit.py and vault_capacity.py
already did. The health check is copied into vaults and run alone, so it keeps
a verbatim copy of the function instead of importing it.

These tests pin that copy and its two holders, read every engine source for a
git command or lookup written with the bare name, and check the three call
sites. PATH, the file checks and subprocess.run are stand-ins: no git is needed
and no program file is created on any system. A process without a PATH
variable is checked for both kinds of system on every runner, with the os
module of each holder as a stand-in.

Limits of the source gate: it reads list and tuple literals, which() calls and
a command written as one text constant in a call named run, Popen, call,
check_call, check_output, system or popen. A name that reaches subprocess
through a variable, a default argument, an 'or "git"' fallback or text put
together at run time (split, join, format) is not seen. Calls with other names
are not read either: subprocess.getoutput and getstatusoutput, the os.exec*,
os.spawn* and os.posix_spawn* functions, the asyncio subprocess helpers, and a
function imported under another name (from subprocess import run as sh). A git
command given to them is seen only as a list or tuple literal that starts with
git. scripts/ and tests/ are outside the gate and call git by name.
"""
from __future__ import annotations

import ast
import contextlib
import functools
import inspect
import io
import ntpath
import os
from pathlib import Path
import posixpath
import re
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "agentic-vault" / "scripts"
ENGINE_FOLDERS = (SCRIPTS, ROOT / "hooks", ROOT / "assets")
HEALTHCHECK = "skills/agentic-vault/scripts/vault_healthcheck.py"
WORKTREES = "skills/agentic-vault/scripts/vault_worktrees.py"
BACKUP = "skills/agentic-vault/scripts/backup_vault.py"
GIT_WORDS = frozenset({"git", "git.exe"})
# Calls that start a program, by the last part of their name, and the keywords that can
# carry the program or the whole command line.
COMMAND_CALLS = frozenset({"run", "Popen", "call", "check_call", "check_output", "system", "popen"})
COMMAND_KEYWORDS = frozenset({"args", "executable", "command", "cmd"})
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


def _git_word(node: ast.AST, line: bool = False) -> bool:
    """True for the constant git or git.exe, as text or bytes, in any letter case.

    With line, a command line whose first word is one of them counts as well.
    """
    value = node.value if isinstance(node, ast.Constant) else None
    if isinstance(value, bytes):
        value = value.decode("ascii", "replace")
    if not isinstance(value, str):
        return False
    if line:
        value = (value.split(None, 1) or [""])[0].strip("\"'")
    return value.casefold() in GIT_WORDS


class Reading:
    """What one source text holds and how much of it was inspected."""

    def __init__(self) -> None:
        self.findings: list[tuple[int, str, object]] = []  # (line, "literal", "which" or "text", second entry)
        self.literals = 0  # list and tuple literals inspected
        self.lookups = 0  # which() calls inspected
        self.commands = 0  # calls named in COMMAND_CALLS inspected
        self.definitions = 0  # functions named git_executable


def read_source(source: str | bytes, name: str = "<source>") -> Reading:
    """Find git written with the bare name in one source text.

    A finding is one of three things. A list or tuple literal whose first entry is
    git or git.exe: that is a command whether it is passed to subprocess at once or
    held in a variable first. A which() call that asks for one of those names:
    shutil.which, a .which attribute of any other name, or a name imported from
    shutil. A call named in COMMAND_CALLS whose first argument or program keyword
    is one text constant with one of those names as its first word.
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
            elif getattr(called, "attr", getattr(called, "id", None)) in COMMAND_CALLS:
                reading.commands += 1
                asked = [*node.args[:1],
                         *(keyword.value for keyword in node.keywords if keyword.arg in COMMAND_KEYWORDS)]
                if any(_git_word(argument, line=True) for argument in asked):
                    reading.findings.append((node.lineno, "text", None))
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
def stand_in(search_path: str | None, *present: str):
    """PATH and the two file checks of git_executable as stand-ins: present names the only files.

    None as search_path leaves the process without a PATH variable.
    """
    with mock.patch.dict(os.environ), \
            mock.patch.object(os.path, "isfile", side_effect=lambda path: path in present), \
            mock.patch.object(os, "access", return_value=True):
        os.environ.pop("PATH", None)
        if search_path is not None:
            os.environ["PATH"] = search_path
        yield


def here() -> str:
    """Where a git in the current folder would be."""
    return os.path.join(os.path.abspath(os.curdir), GIT_NAME)


# What git_executable makes a path absolute with: on Windows GetFullPathNameW, Windows' own
# reading, which os.path holds as _getfullpathname; elsewhere os.path.abspath.
MAKER = "_getfullpathname" if hasattr(os.path, "_getfullpathname") else "abspath"
MAKE = getattr(os.path, MAKER)


def current_folder_gone(entry: str) -> str:
    """Making a path absolute as it fails on a relative entry once the current folder is removed."""
    if not os.path.isabs(entry):
        raise FileNotFoundError(2, "No such file or directory")
    return MAKE(entry)


def refused_by_windows(entry: str) -> str:
    """GetFullPathNameW as Python reports a path that it refuses, here every relative one."""
    if not os.path.isabs(entry):
        raise ValueError("_getfullpathname: path too long for Windows")
    return MAKE(entry)


def handed(entry: str, system: str = os.name, name: str = GIT_NAME) -> str:
    """What git_executable makes absolute for an entry it uses as a folder.

    On Windows the entry and the file name are joined first, as the bare name joins them;
    elsewhere the entry is made absolute on its own.
    """
    if system != "nt":
        return entry
    return entry + ("" if entry.endswith(("\\", "/")) else "\\") + name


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
        defaults = tuple(os.path.join(os.path.abspath(entry), GIT_NAME) for entry in os.defpath.split(os.pathsep))
        cases = (
            ("the current folder is not searched on its own", BIN, (GIT, here()), GIT),
            ("an empty entry is not the current folder", os.pathsep, (here(),), None),
            ("an empty PATH names no folder", "", (here(),), None),
            ("the current folder counts when PATH names it", os.curdir, (here(),), here()),
            ("the first match wins and quotes are read off",
             os.pathsep.join((f'"{BIN}"', OTHER_BIN)), (GIT, other), GIT),
            ("a later entry is reached", os.pathsep.join((BIN, OTHER_BIN)), (other,), other),
            ("no match", BIN, (), None),
            ("no PATH variable: nothing is searched on Windows, the default elsewhere",
             None, (here(), *defaults), None if os.name == "nt" else defaults[0]),
        )
        for label, search_path, present, expected in cases:
            with self.subTest(case=label):
                with stand_in(search_path, *present):
                    answers = (vault_worktrees.git_executable(), vault_healthcheck.git_executable())
                self.assertEqual(answers, (expected, expected))
                if expected is not None:
                    self.assertTrue(os.path.isabs(expected))

    def test_quotes_are_removed_only_around_a_whole_entry(self) -> None:
        # PATH is split at the separator before quotes are looked at, so a quoted entry that held
        # the separator falls into pieces: the first starts with a quote and the last ends with one.
        # Every piece from the first to the last is skipped, so no piece is read as a folder and
        # <current folder>/rel is never searched, however many separators the entry held. A piece
        # wrapped whole in quotes neither starts nor ends such a run, and any other piece that holds
        # a quote is skipped on its own, so the entries between two stray quotes are still searched.
        relative = os.path.join(os.path.abspath("rel"), GIT_NAME)
        other = os.path.join(OTHER_BIN, GIT_NAME)
        cases = (
            ("the halves of a quoted entry that held the separator are skipped",
             f'"{OTHER_BIN}{os.pathsep}rel"', (relative,), None, []),
            ("the middle piece of a quoted entry that held two separators is skipped",
             f'"{OTHER_BIN}{os.pathsep}rel{os.pathsep}{BIN}"', (relative, GIT), None, []),
            ("the search goes on after a quoted entry that held two separators",
             os.pathsep.join((f'"{OTHER_BIN}', "rel", f'{OTHER_BIN}"', BIN)), (relative, GIT), GIT, [BIN]),
            ("two quoted entries that held the separator are read in order",
             os.pathsep.join((f'"{OTHER_BIN}', 'rel"', BIN, f'"{OTHER_BIN}', 'rel"')), (relative, GIT), GIT, [BIN]),
            ("an entry between two stray quotes is searched",
             os.pathsep.join((f'{OTHER_BIN}"', BIN, f'"{OTHER_BIN}')), (GIT,), GIT, [BIN]),
            ("a relative entry between two stray quotes is searched like any relative entry",
             os.pathsep.join((f'{OTHER_BIN}"', "rel", f'"{OTHER_BIN}')), (relative,), relative, ["rel"]),
            ("an entry with only a leading quote is skipped", f'"{BIN}', (GIT,), None, []),
            ("an entry with only a trailing quote is skipped", f'{BIN}"', (GIT,), None, []),
            ("a quote inside an entry is skipped", f'{BIN}"x', (GIT,), None, []),
            ("quotes around quotes leave a quote and are skipped", f'""{BIN}""', (GIT,), None, []),
            ("a fully quoted entry is still found", f'"{BIN}"', (GIT,), GIT, [BIN]),
            ("a lone quote and an empty quoted entry are passed over",
             os.pathsep.join(('"', '""', BIN)), (GIT,), GIT, [BIN]),
            ("a skipped entry does not stop the search",
             os.pathsep.join((f'"{BIN}', f'"{OTHER_BIN}"')), (GIT, other), other, [OTHER_BIN]),
            ("a lone quote can end a run",
             os.pathsep.join((f'"{OTHER_BIN}', "rel", '"', BIN)), (relative, GIT), GIT, [BIN]),
            ("a run reaches past a fully quoted piece to the next end",
             os.pathsep.join((f'"{OTHER_BIN}', f'"{BIN}"', 'rel"', BIN)), (relative, GIT), GIT, [BIN]),
        )
        for label, search_path, present, expected, made_absolute in cases:
            with self.subTest(case=label):
                with stand_in(search_path, *present), \
                        mock.patch.object(os.path, MAKER, side_effect=MAKE) as absolute:
                    answers = (vault_worktrees.git_executable(), vault_healthcheck.git_executable())
                self.assertEqual(answers, (expected, expected))
                # Only entries that are used as folders are made absolute, once in each holder.
                self.assertEqual([call.args[0] for call in absolute.call_args_list],
                                 [handed(entry) for entry in made_absolute] * 2)

    def test_no_path_variable_is_no_folder_on_windows_and_the_default_elsewhere(self) -> None:
        # Both kinds of system on every runner. Python's default search path starts with the
        # current folder on Windows, where the bare name never reads it; elsewhere it names
        # two system folders and the bare name reads it.
        for system, flavour, name in (("nt", ntpath, "git.exe"), ("posix", posixpath, "git")):
            defaults = tuple(flavour.join(flavour.abspath(entry), name)
                             for entry in flavour.defpath.split(flavour.pathsep))
            current = flavour.join(flavour.abspath(flavour.curdir), name)
            files = frozenset((current, *defaults))
            stand = types.SimpleNamespace(
                name=system, environ={}, defpath=flavour.defpath, pathsep=flavour.pathsep, X_OK=os.X_OK,
                access=lambda path, mode: True,
                path=types.SimpleNamespace(abspath=flavour.abspath, join=flavour.join, isfile=files.__contains__))
            with self.subTest(system=system):
                self.assertEqual(current in defaults, system == "nt")
                expected = None if system == "nt" else defaults[0]
                self.assertEqual(self.answers(stand), (expected, expected))
                # The stand-in is live: the same file is found once PATH names its folder.
                stand.environ["PATH"] = flavour.curdir
                self.assertEqual(self.answers(stand), (current, current))

    @staticmethod
    def answers(stand: types.SimpleNamespace) -> tuple:
        """What the two holders answer when stand is the os module each of them sees."""
        with mock.patch.object(vault_worktrees, "os", stand), mock.patch.object(vault_healthcheck, "os", stand):
            return vault_worktrees.git_executable(), vault_healthcheck.git_executable()

    def test_an_entry_that_cannot_be_made_absolute_is_skipped(self) -> None:
        # The bare name passes over such an entry and reaches the next one: a relative entry once the
        # current folder is removed, or a path that GetFullPathNameW refuses, which Python reports as
        # an OSError or a ValueError. On Windows os.path.abspath answers such a refusal by joining the
        # path to the current folder, so it is not used as a fallback.
        for refusal in (current_folder_gone, refused_by_windows):
            with self.subTest(refusal=refusal.__name__):
                with stand_in(os.pathsep.join(("relative", BIN)), GIT), \
                        mock.patch.object(os.path, MAKER, side_effect=refusal) as absolute:
                    answers = (vault_worktrees.git_executable(), vault_healthcheck.git_executable())
                self.assertEqual(answers, (GIT, GIT))
                self.assertEqual([call.args[0] for call in absolute.call_args_list],
                                 [handed("relative"), handed(BIN)] * 2)

    def test_on_windows_the_entry_and_the_name_are_joined_before_the_path_is_made_absolute(self) -> None:
        # The bare name joins an entry and the file name and then makes the whole path absolute, so
        # the entry's last name is read as a folder inside a path. os.path.abspath of the entry alone
        # reads that name as the end of a path, where Windows removes every final dot and space (an
        # entry made only of spaces, which Windows rejects, is kept by os.path.abspath's fallback to the
        # current folder) and a drive alone (C:) stands for that drive's current
        # folder. So on Windows the entry and the file name are made absolute together, by Windows' own
        # GetFullPathNameW where ntpath holds it as _getfullpathname (on a Windows runner, where
        # os.path.abspath must stay unused) and by ntpath.abspath elsewhere; on POSIX each entry is made
        # absolute on its own. A joined path that starts with \\?\ or \??\, written with backslashes, is
        # not made absolute: Windows opens and searches such a path as written, so its dots and slashes
        # are not read as folders. Other spellings of those prefixes (//?/, \\?/, \??/, /??/) and the
        # \\.\ prefix are normalized by Windows and are made absolute. Both kinds of system run on every
        # runner; an entry that holds the POSIX separator is two entries there and is left to the
        # Windows run.
        entries = ("...", "....", " .", ". ", " ..", ".. ", "  ", "C: ", "C:...", "...\\", "x\\...", "x/...",
                   "x\\ .", "x ", "x. ", "x..", '"..."', "...\\.", ".../.", "...\\.\\", "...\\.\\.", "...\\x\\..",
                   " .\\.", ". \\.", "x \\.", "x..\\.", " ..\\.", ".. \\.", "x \\y\\..", "C:...\\.", "C: \\.",
                   '"...\\."', "...\\..\\...", "  \\.", ".", "..", "x", "x.", "x\\", "x\\.", "x\\..", "x/.", "x/",
                   "C:.", "C:x", "C:x.", "\\", "C:\\", "C:/", "...\\x", "x\\...\\y", "x\\y\\..", "...\\..",
                   "x \\..", "x.\\.", "..\\..", "x\\.\\.", "C:", "c:", "x\\ ", "x\\  ",
                   "\\\\?\\C:\\x", "\\\\?\\C:\\x\\", "\\\\?\\C:\\x\\.", "\\\\?\\C:\\x/", "\\\\?\\C:\\x.",
                   "\\\\?\\C:\\y\\x\\..\\z", "\\\\?\\UNC\\server\\share\\x\\.", "\\\\?", "\\\\?\\",
                   '"\\\\?\\C:\\x\\."', "\\??\\C:\\x", "\\??\\C:\\x\\.", "\\??\\UNC\\server\\share\\x\\.",
                   "//?/C:/x/.", "\\\\?/C:\\x\\.", "\\??/C:\\x\\.", "/??/C:/x/.", "\\\\.\\C:\\x\\.")
        literals = []
        for system, flavour, name in (("nt", ntpath, "git.exe"), ("posix", posixpath, "git")):
            maker = "_getfullpathname" if hasattr(flavour, "_getfullpathname") else "abspath"
            make = getattr(flavour, maker)
            for entry in entries:
                if flavour.pathsep in entry:
                    continue
                used = entry[1:-1] if entry[:1] == '"' else entry
                given = handed(used, system, name)
                literal = system == "nt" and given.startswith(("\\\\?\\", "\\??\\"))
                if literal:
                    literals.append(entry)
                made_absolute = []

                def absolute(path: str, make=make, made_absolute=made_absolute) -> str:
                    made_absolute.append(path)
                    return make(path)

                def unused(path: str) -> str:
                    raise AssertionError(f"os.path.abspath({path!r}) where os.path has _getfullpathname")

                os_path = types.SimpleNamespace(abspath=unused, join=flavour.join, isfile=lambda path: True)
                setattr(os_path, maker, absolute)
                stand = types.SimpleNamespace(
                    name=system, environ={"PATH": entry}, defpath=flavour.defpath, pathsep=flavour.pathsep,
                    X_OK=os.X_OK, access=lambda path, mode: True, path=os_path)
                with self.subTest(system=system, entry=entry):
                    if system != "nt":
                        expected = flavour.join(flavour.abspath(used), name)
                    else:
                        expected = given if literal else make(given)
                    self.assertEqual(self.answers(stand), (expected, expected))
                    self.assertEqual(made_absolute, [] if literal else [given] * 2)
        # Thirteen entries start with \\?\ or \??\ once joined; the five other spellings are made absolute.
        self.assertEqual(len(literals), 13)

    @unittest.skipUnless(os.name == "nt", "the Windows reading of a folder name inside a path")
    def test_on_windows_a_folder_name_is_read_as_the_bare_name_reads_it(self) -> None:
        # Measured with SearchPathW, which looks a bare command name up along PATH, against folders
        # whose names end in dots or spaces (an ordinary mkdir with a trailing separator makes them).
        # git_executable makes the joined path absolute with Windows' own GetFullPathNameW, so these
        # answers are Windows' reading of the joined path. Inside a path Windows removes one dot that
        # ends a name after a character other than a dot (x. is x) and keeps the rest: ... and x.. stay,
        # and so do final spaces and names made only of spaces. Made absolute alone, '...', '...\\.',
        # '...\\x\\..', ' .\\.' and '. \\.' would name the current folder, and 'x \\.', 'x\\ ' and
        # 'x\\  ' the folder x; none of them names those folders for the bare name.
        cases = (("...", ("...",)), ("...\\.", ("...",)), (".../.", ("...",)), ("...\\x\\..", ("...",)),
                 (" .\\.", (" ",)), (". \\.", (". ",)), (" ..\\.", (" ..",)), (".. \\.", (".. ",)),
                 ("  ", ("  ",)), ("x \\.", ("x ",)), ("x..\\.", ("x..",)), ("x.", ("x",)),
                 ("x\\ ", ("x", " ")), ("x\\  ", ("x", "  ")), ("x\\..", ()), ("...\\..", ()))
        current = os.getcwd()
        for entry, parts in cases:
            expected = os.path.join(current, *parts, GIT_NAME)
            with self.subTest(entry=entry):
                with stand_in(entry, expected):
                    answers = (vault_worktrees.git_executable(), vault_healthcheck.git_executable())
                self.assertEqual(answers, (expected, expected))
        # A drive alone stands for the root of that drive, not for that drive's current folder.
        root = os.path.splitdrive(current)[0] + "\\" + GIT_NAME
        for entry in (os.path.splitdrive(current)[0], os.path.splitdrive(current)[0] + "\\"):
            with self.subTest(entry=entry):
                with stand_in(entry, root):
                    answers = (vault_worktrees.git_executable(), vault_healthcheck.git_executable())
                self.assertEqual(answers, (root, root))
        # A drive-relative entry starts at that drive's current folder, and a .. after a leading . climbs
        # out of it: C:.\.. names the parent of that drive's current folder, as SearchPathW reads it.
        # os.path.abspath normalizes the path on its own before asking Windows and on Python 3.12 reads
        # C:.\.. as the current folder itself, so a git in the current folder stands by in each case.
        drive = os.path.splitdrive(current)[0]
        above = os.path.dirname(current)
        climbs = ((".\\..", above), ("./..", above), (".\\x\\..\\..", above), (".\\..\\..", os.path.dirname(above)),
                  (".\\..\\t", os.path.join(above, "t")))
        for tail, folder in climbs:
            entry, expected = drive + tail, os.path.join(folder, GIT_NAME)
            with self.subTest(entry=entry):
                with stand_in(entry, expected, os.path.join(current, GIT_NAME)):
                    answers = (vault_worktrees.git_executable(), vault_healthcheck.git_executable())
                self.assertEqual(answers, (expected, expected))
        # Windows' own search skips an entry whose joined path, counting the current folder in front of a
        # relative entry, is 260 characters or longer before its . and .. parts are removed, when long
        # paths are not enabled (measured with SearchPathW). This lookup makes the joined path absolute
        # first and searches the folder that it names, here the current folder.
        entry, expected = "\\".join(["."] * 140), os.path.join(current, GIT_NAME)
        self.assertGreaterEqual(len(os.path.join(current, entry, GIT_NAME)), 260)
        with self.subTest(entry="140 parts of ."):
            with stand_in(entry, expected):
                answers = (vault_worktrees.git_executable(), vault_healthcheck.git_executable())
            self.assertEqual(answers, (expected, expected))
        # Windows opens and searches a path that starts with \\?\ or \??\ (backslashes only) as written:
        # under such an entry SearchPathW finds a file only where the entry names its folder as written,
        # and with a final '\\.', '/' or '.', or with 'x\\..' inside, it finds nothing. GetFullPathNameW
        # would remove those, and would put a \??\ path under the current drive, so such a path is looked
        # up as written. Other spellings, such as //?/ and \\.\, are normalized as SearchPathW normalizes
        # them, and a .. that climbs over the drive part of such a device path removes that drive part,
        # which os.path.abspath would keep.
        parent, last = os.path.split(current)
        plain = os.path.join(current, GIT_NAME)
        for prefix in ("\\\\?\\", "\\??\\"):
            exact = prefix + plain
            for entry, expected in ((prefix + current, exact), (prefix + current + "\\", exact),
                                    (prefix + current + "\\.", None), (prefix + current + "/", None),
                                    (prefix + current + ".", None),
                                    (prefix + os.path.join(parent, "x", "..", last), None)):
                with self.subTest(entry=entry):
                    with stand_in(entry, plain, "\\\\?\\" + plain, exact):
                        answers = (vault_worktrees.git_executable(), vault_healthcheck.git_executable())
                    self.assertEqual(answers, (expected, expected))
        for entry, expected in (("//?/" + current + "\\.", "\\\\?\\" + plain),
                                ("\\\\.\\" + current + "\\.", "\\\\.\\" + plain)):
            with self.subTest(entry=entry):
                with stand_in(entry, plain, expected):
                    answers = (vault_worktrees.git_executable(), vault_healthcheck.git_executable())
                self.assertEqual(answers, (expected, expected))
        for entry, expected in (("\\\\.\\" + drive + "\\..\\" + current, "\\\\.\\" + plain),
                                ("//./" + drive + "/../" + current, "\\\\.\\" + plain),
                                ("//?/" + drive + "/../" + current, "\\\\?\\" + plain)):
            kept = expected[:4] + drive + "\\" + plain  # where os.path.abspath, keeping the drive part, would look
            with self.subTest(entry=entry):
                with stand_in(entry, plain, kept, expected):
                    answers = (vault_worktrees.git_executable(), vault_healthcheck.git_executable())
                self.assertEqual(answers, (expected, expected))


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
        self.assertGreater(sum(reading.commands for reading in readings.values()), 0)
        found = [(name, line, kind, second) for name, reading in sorted(readings.items())
                 for line, kind, second in reading.findings]
        tables = {(name, second) for name, _line, kind, second in found if kind == "literal"} & NAME_TABLES
        self.assertEqual(tables, NAME_TABLES, "a listed name table is gone: remove it from NAME_TABLES")
        self.assertEqual([finding for finding in found
                          if finding[2] != "literal" or (finding[0], finding[3]) not in NAME_TABLES], [])

    def test_the_gate_finds_each_bare_form_in_a_sample(self) -> None:
        # The negative control: a bare command, a command held in a variable and a lookup.
        reading = read_source(SAMPLE)
        self.assertEqual(reading.findings, [(6, "literal", "status"), (10, "literal", "-c"), (15, "which", None)])
        self.assertEqual((reading.literals, reading.lookups, reading.commands, reading.definitions), (5, 2, 3, 0))

    def test_the_gate_reads_other_spellings_and_passes_other_names(self) -> None:
        for source in ('x = ["git.exe", "status"]', 'x = ("GIT",)', 'x = [b"git", b"status"]',
                       'x = ["git"] + arguments', 'from shutil import which as find\nfind("git")',
                       'import shutil as tools\ntools.which(cmd="git.exe")', 'which("Git.EXE")',
                       'subprocess.run("git status", shell=True)', 'subprocess.run("git")',
                       'os.system("git.exe status")', 'os.popen(b"GIT log")', 'system(\'"git" status\')',
                       'subprocess.Popen(arguments, executable="git")',
                       'check_output(args="git rev-parse HEAD", shell=True)'):
            with self.subTest(source=source):
                self.assertEqual(len(read_source(source).findings), 1)
        for source in ('x = ["status", "git"]', 'x = {"git", "ssh"}', 'x = "git"', 'x = [git, "status"]',
                       'run([executable, "status"])', 'shutil.which("node")', 'shutil.which(name)',
                       'os.system("gitk --all")', 'subprocess.run(command, shell=True)', 'print("git status")',
                       'subprocess.run("status git", shell=True)', 'subprocess.run(arguments, cwd="git")'):
            with self.subTest(clean=source):
                self.assertEqual(read_source(source).findings, [])
        self.assertEqual(read_source("def git_executable():\n    return None\n").definitions, 1)


class HealthcheckCallSiteTests(unittest.TestCase):
    VAULT = Path("vault")  # handed to the stand-in as cwd and never opened
    # The second and third keep a folder's own git configuration from starting a program. The last
    # two make git list the notes that a sparse index only holds as a folder.
    SETTINGS = ["-c", "core.quotepath=false", "-c", "core.fsmonitor=false", "-c", "log.showSignature=false",
                "-c", "index.sparse=false", "-c", "advice.sparseIndexExpanded=false"]

    def test_git_passes_the_resolved_absolute_path(self) -> None:
        done = subprocess.CompletedProcess([], 0, stdout="value\n", stderr="")
        with stand_in(BIN, GIT), mock.patch.object(vault_healthcheck.subprocess, "run", return_value=done) as run:
            self.assertEqual(vault_healthcheck._git(self.VAULT, "rev-parse", "HEAD"), "value")
            argv = run.call_args.args[0]
            self.assertEqual(argv, [GIT, *self.SETTINGS, "rev-parse", "HEAD"])
            self.assertTrue(os.path.isabs(argv[0]))
            self.assertEqual(argv[0], vault_healthcheck.git_executable())
        run.assert_called_once()
        self.assertEqual(run.call_args.kwargs["cwd"], self.VAULT)

    def test_run_git_bytes_passes_the_resolved_absolute_path(self) -> None:
        done = subprocess.CompletedProcess([], 0, stdout=b"value\n", stderr=b"")
        with stand_in(BIN, GIT), mock.patch.object(vault_healthcheck.subprocess, "run", return_value=done) as run, \
                mock.patch.object(vault_healthcheck, "_vault_in_tree", return_value=(self.VAULT, "")):
            self.assertEqual(vault_healthcheck._run_git_bytes(self.VAULT, "show", ":note.md"), b"value\n")
            argv = run.call_args.args[0]
            self.assertEqual(argv, [GIT, *self.SETTINGS, "show", ":note.md"])
            self.assertTrue(os.path.isabs(argv[0]))
            self.assertEqual(argv[0], vault_healthcheck.git_executable())
        run.assert_called_once()
        self.assertEqual(run.call_args.kwargs["cwd"], self.VAULT)

    def test_the_path_git_runs_even_when_the_current_folder_holds_one(self) -> None:
        # On Windows the bare name could start a git.exe in the current folder (the vault root under
        # the pre-commit hook) ahead of the git on PATH. Both call sites now run the PATH git.
        text = subprocess.CompletedProcess([], 0, stdout="value\n", stderr="")
        data = subprocess.CompletedProcess([], 0, stdout=b"value\n", stderr=b"")
        self.assertNotEqual(here(), GIT)
        with stand_in(BIN, here(), GIT), \
                mock.patch.object(vault_healthcheck.subprocess, "run", side_effect=[text, data]) as run:
            self.assertEqual(vault_healthcheck._git(self.VAULT, "rev-parse", "HEAD"), "value")
            self.assertEqual(vault_healthcheck._run_git_bytes(self.VAULT, "show", ":note.md"), b"value\n")
        self.assertEqual([call.args[0][0] for call in run.call_args_list], [GIT, GIT])

    def test_git_answers_none_without_git(self) -> None:
        with mock.patch.object(vault_healthcheck, "git_executable", return_value=None), \
                mock.patch.object(vault_healthcheck.subprocess, "run") as run:
            self.assertIsNone(vault_healthcheck._git(self.VAULT, "rev-parse", "HEAD"))
            self.assertIsNone(vault_healthcheck._git(self.VAULT, "cat-file", "blob", "0" * 40, strip=False))
        run.assert_not_called()

    def test_run_git_bytes_keeps_its_could_not_run_error_without_git(self) -> None:
        with mock.patch.object(vault_healthcheck, "git_executable", return_value=None), \
                mock.patch.object(vault_healthcheck.subprocess, "run") as run:
            with self.assertRaisesRegex(vault_healthcheck.HealthcheckError,
                                        "^git command could not run: git was not found on PATH$"):
                vault_healthcheck._run_git_bytes(self.VAULT, "show", ":note.md")
        run.assert_not_called()

    def test_a_lookup_that_raises_stays_inside_the_error_paths(self) -> None:
        # _git answers None on every failure and section 14c never raises; neither relies on
        # the lookup having no failing step.
        gone = FileNotFoundError(2, "No such file or directory")
        with mock.patch.object(vault_healthcheck, "git_executable", side_effect=gone), \
                mock.patch.object(vault_healthcheck.subprocess, "run") as run:
            self.assertIsNone(vault_healthcheck._git(self.VAULT, "rev-parse", "HEAD"))
            count, lines = vault_healthcheck.scan_worktree_heads(self.VAULT)
            self.assertEqual((count, len(lines)), (0, 1))
            with self.assertRaisesRegex(vault_healthcheck.HealthcheckError,
                                        "^git command could not run: .*No such file"):
                vault_healthcheck._run_git_bytes(self.VAULT, "show", ":note.md")
        run.assert_not_called()

    def test_a_git_in_the_current_folder_alone_is_not_run(self) -> None:
        for search_path in (None, os.pathsep, BIN):  # None: no PATH variable
            with self.subTest(path=search_path), stand_in(search_path, here()), \
                    mock.patch.object(vault_healthcheck.subprocess, "run") as run:
                self.assertIsNone(vault_healthcheck._git(self.VAULT, "rev-parse", "HEAD"))
                with self.assertRaisesRegex(vault_healthcheck.HealthcheckError, "^git command could not run: "):
                    vault_healthcheck._run_git_bytes(self.VAULT, "show", ":note.md")
                run.assert_not_called()

    def test_a_path_entry_that_cannot_be_read_is_no_error_of_its_own(self) -> None:
        # A lookup that raised would leave _git, which answers None on every failure.
        done = subprocess.CompletedProcess([], 0, stdout="value\n", stderr="")
        with stand_in(os.pathsep.join(("relative", BIN)), GIT), \
                mock.patch.object(os.path, MAKER, side_effect=current_folder_gone), \
                mock.patch.object(vault_healthcheck.subprocess, "run", return_value=done) as run:
            self.assertEqual(vault_healthcheck._git(self.VAULT, "rev-parse", "HEAD"), "value")
        self.assertEqual(run.call_args.args[0][0], GIT)
        with stand_in("relative", GIT), mock.patch.object(os.path, MAKER, side_effect=current_folder_gone), \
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

    def test_the_path_git_runs_even_when_the_current_folder_holds_one(self) -> None:
        # shutil.which, which v0.69.0 asked, could answer with a git.exe in the current folder on
        # Windows. The backup now runs the PATH git and does not ask which() at all.
        done = subprocess.CompletedProcess([], 0, stdout=b"", stderr=b"")
        record = {"size": 0, "sha256": "0" * 64}
        self.assertNotEqual(here(), GIT)
        with stand_in(BIN, here(), GIT), \
                mock.patch.object(backup_vault.shutil, "which", return_value=here()) as which, \
                mock.patch.object(backup_vault.subprocess, "run", return_value=done) as run, \
                mock.patch.object(backup_vault, "_digest", return_value=record):
            self.assertEqual(backup_vault._make_bundle(self.vault, self.stage), record)
        which.assert_not_called()
        run.assert_called_once()
        self.assertEqual(run.call_args.args[0][0], GIT)

    def test_bundle_keeps_its_git_is_required_error_without_git(self) -> None:
        with mock.patch.object(backup_vault, "git_executable", return_value=None), \
                mock.patch.object(backup_vault.subprocess, "run") as run:
            with self.assertRaisesRegex(backup_vault.BackupError,
                                        "^Git is required to back up this repository's history$"):
                backup_vault._make_bundle(self.vault, self.stage)
        run.assert_not_called()

    def test_a_git_in_the_current_folder_alone_is_not_run(self) -> None:
        # shutil.which can answer with a git in the current folder; the backup no longer asks it.
        for search_path in (None, os.pathsep, BIN):  # None: no PATH variable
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
