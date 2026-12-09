"""Tests for the v0.70.0 CLI script enumeration in scripts/verify_doc_code_parity.py.

The parity gate compares ``--flag`` names only for the scripts listed in
``CORE_CLI_SCRIPTS``. Its ``cli_flag_parity`` report now also states, for the
engine folder and for the maintainer folder, how many CLI scripts a static AST
rule finds, how many of them the gate compares and which it does not.

Synthetic trees in temporary folders pin the rule. On the repository tree only
relations between the counts are checked, so a new script does not break a test.
The verdict, the exit codes and the earlier report keys stay as they were.
The doc's pattern reference is held to what the page it cites documents.
"""
from __future__ import annotations

import ast
import io
import json
import os
import re
import stat
import sys
import tempfile
import unittest
import warnings
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
DEV_SCRIPTS = REPO_ROOT / "scripts"
if str(DEV_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(DEV_SCRIPTS))

import verify_doc_code_parity as doc_parity  # noqa: E402


ENGINE_DIR = "skills/agentic-vault/scripts"
TOOLS_DIR = "scripts"
SCOPES = (("engine", ENGINE_DIR), ("tools", TOOLS_DIR))
ENUMERATION_KEY = "cli_script_enumeration"
SCOPE_KEYS = {"directory", "python_files", "found", "compared", "not_compared", "unparsed"}
# The keys of cli_flag_parity and of the whole report as published in v0.69.0.
EARLIER_CLI_KEYS = {"ok", "scripts_checked", "docs_checked", "invocations_checked",
                    "missing_scripts", "undocumented_flags", "phantom_doc_flags"}
EARLIER_REPORT_KEYS = {"schema", "status", "cli_flag_parity", "security_claims_parity", "audit_report"}
EARLIER_SUMMARY = re.compile(
    r"^\[(PASS|FAIL)\] cli_flags\(scripts=\d+, invocations=\d+, undocumented=\d+, phantom=\d+\) "
    r"security_claims\(paths=\d+, broken=\d+, missing_docs=\d+, missing_tests=\d+\)$"
)

GUARD = 'if __name__ == "__main__":\n    raise SystemExit(main())\n'
DIRECT_CALL = (
    "import argparse\n\n\n"
    "def main():\n"
    "    argparse.ArgumentParser().parse_args()\n"
    "    return 0\n"
)
WITH_FLAG = (
    "import argparse\n\n\n"
    "def main():\n"
    "    parser = argparse.ArgumentParser()\n"
    "    parser.add_argument('--{flag}')\n"
    "    parser.parse_args()\n"
    "    return 0\n"
)
SUBCLASS = (
    "import argparse\n\n\n"
    "class _Parser(argparse.ArgumentParser):\n"
    "    pass\n\n\n"
    "def main():\n"
    "    _Parser().parse_args()\n"
    "    return 0\n"
)
# The parser class comes from another module; only add_argument is visible in this file.
BORROWED_PARSER = (
    "import subclassed\n\n\n"
    "def main():\n"
    "    parser = subclassed._Parser()\n"
    "    parser.add_argument('--beta')\n"
    "    parser.parse_args()\n"
    "    return 0\n"
)
NO_ARGPARSE = (
    "import sys\n\n\n"
    "def main():\n"
    "    print(sys.argv[1:])\n"
    "    return 0\n"
)
NESTED_GUARD = DIRECT_CALL + (
    "\n\n"
    "def run():\n"
    '    if __name__ == "__main__":\n'
    "        return main()\n"
    "    return 1\n"
)
LIBRARY = "def helper(value):\n    return value\n"
SYNTAX_ERROR = "def broken(:\n"
# Would leave a file beside itself if anything imported or ran it.
SENTINEL = (
    "from pathlib import Path\n\n"
    "Path(__file__).with_name('executed.txt').write_text('ran', encoding='utf-8')\n"
) + DIRECT_CALL


def _cli(body: str) -> str:
    return body + "\n\n" + GUARD


def _write(root: Path, rel: str, data: str | bytes) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data.encode("utf-8") if isinstance(data, str) else data)
    return path


def _stat_as(real: os.stat_result, mode: int, size: int) -> os.stat_result:
    """A stand-in for os.stat: the real result with another file type and size."""
    values = list(real)
    values[stat.ST_MODE] = mode
    values[stat.ST_SIZE] = size
    return os.stat_result(values)


def _python_files(root: Path, directory: str) -> list[str]:
    """The .py files under a folder, listed with pathlib instead of the tool's own os.walk."""
    return sorted(path.relative_to(root).as_posix() for path in (root / directory).rglob("*.py") if path.is_file())


def _run_main(argv: list[str]) -> tuple[int, str]:
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        code = doc_parity.main(argv)
    return code, buffer.getvalue()


def _summary_line(enumeration: dict) -> str:
    engine, tools = enumeration["engine"], enumeration["tools"]
    return (
        f"cli_script_enumeration(engine_found={engine['found']}, engine_compared={engine['compared']}, "
        f"engine_not_compared={len(engine['not_compared'])}, tools_found={tools['found']}, "
        f"tools_compared={tools['compared']}, tools_not_compared={len(tools['not_compared'])}, "
        f"unparsed={len(engine['unparsed']) + len(tools['unparsed'])})"
    )


def _synthetic_tree(root: Path) -> None:
    """A small repository: one compared engine script, uncompared scripts, non-scripts and unreadable files."""
    engine = {
        "core_tool.py": _cli(WITH_FLAG.format(flag="alpha")),      # compared
        "direct.py": _cli(DIRECT_CALL),                            # a call to argparse.ArgumentParser
        "subclassed.py": _cli(SUBCLASS),                           # a subclass of ArgumentParser
        "borrowed.py": _cli(BORROWED_PARSER),                      # a call to .add_argument only
        "bom.py": b"\xef\xbb\xbf" + _cli(DIRECT_CALL).encode("utf-8"),
        "sentinel.py": _cli(SENTINEL),
        "sub/nested.py": _cli(DIRECT_CALL),                        # subfolders are scanned
        "no_guard.py": WITH_FLAG.format(flag="unguarded"),         # argparse, no main guard
        "guard_only.py": _cli(NO_ARGPARSE),                        # main guard, no argparse
        "nested_guard.py": NESTED_GUARD,                           # the guard is not at module level
        "library.py": LIBRARY,
        "broken.py": SYNTAX_ERROR,
        "null_byte.py": b"x = 1\x00\n",
        "not_utf8.py": b"x = '\xff\xfe'\n",
        "notes.txt": _cli(DIRECT_CALL),                            # not a .py file
        "data.json": "{}\n",
    }
    tools = {
        "tool.py": _cli(WITH_FLAG.format(flag="undocumented")),    # not compared, so its flag is not checked
        "Upper.py": _cli(DIRECT_CALL),                             # sorts before tool.py by code point
        "listed_without_guard.py": WITH_FLAG.format(flag="gamma"),  # compared, although the rule does not match
        "helper.py": LIBRARY,
        "broken_tool.py": SYNTAX_ERROR,                            # each folder holds a file that does not parse
    }
    for name, data in engine.items():
        _write(root, f"{ENGINE_DIR}/{name}", data)
    for name, data in tools.items():
        _write(root, f"{TOOLS_DIR}/{name}", data)
    (root / ENGINE_DIR / "folder.py").mkdir()                      # a folder named like a module is not a file
    _write(root, "hooks/outside.py", _cli(DIRECT_CALL))             # outside both folders
    _write(root, "docs/tools.md", "Run `core_tool.py --alpha` or `listed_without_guard.py --gamma`.\n")


SYNTHETIC_COMPARED = (f"{ENGINE_DIR}/core_tool.py", f"{TOOLS_DIR}/listed_without_guard.py")
SYNTHETIC_ENGINE = {
    "directory": ENGINE_DIR,
    "python_files": 14,
    "found": 7,
    "compared": 1,
    "not_compared": [f"{ENGINE_DIR}/{name}" for name in (
        "bom.py", "borrowed.py", "direct.py", "sentinel.py", "sub/nested.py", "subclassed.py")],
    "unparsed": [f"{ENGINE_DIR}/{name}" for name in ("broken.py", "not_utf8.py", "null_byte.py")],
}
SYNTHETIC_TOOLS = {
    "directory": TOOLS_DIR,
    "python_files": 5,
    "found": 3,
    "compared": 1,
    "not_compared": [f"{TOOLS_DIR}/Upper.py", f"{TOOLS_DIR}/tool.py"],
    "unparsed": [f"{TOOLS_DIR}/broken_tool.py"],
}


class CliScriptRuleTests(unittest.TestCase):
    """classify_cli_script: a module-level main guard and an argparse marker, read from the AST only."""

    def _classify(self, data: str | bytes):
        with tempfile.TemporaryDirectory() as tmp:
            return doc_parity.classify_cli_script(_write(Path(tmp), "candidate.py", data))

    def test_a_main_guard_with_an_argparse_marker_is_a_cli_script(self) -> None:
        cases = {
            "call to argparse.ArgumentParser": _cli(DIRECT_CALL),
            "call through a module alias": _cli(DIRECT_CALL.replace("import argparse", "import argparse as ap")
                                                .replace("argparse.ArgumentParser", "ap.ArgumentParser")),
            "call to an imported ArgumentParser": _cli(
                DIRECT_CALL.replace("import argparse", "from argparse import ArgumentParser")
                .replace("argparse.ArgumentParser", "ArgumentParser")),
            "subclass of ArgumentParser": _cli(SUBCLASS),
            "call to add_argument on a borrowed parser": _cli(BORROWED_PARSER),
            "guard written the other way round": DIRECT_CALL + "\n\nif '__main__' == __name__:\n    main()\n",
            "UTF-8 byte order mark": b"\xef\xbb\xbf" + _cli(DIRECT_CALL).encode("utf-8"),
        }
        for name, data in cases.items():
            with self.subTest(case=name):
                self.assertIs(self._classify(data), True)

    def test_a_missing_guard_or_a_missing_marker_is_not_a_cli_script(self) -> None:
        cases = {
            "argparse without a main guard": DIRECT_CALL,
            "main guard without argparse": _cli(NO_ARGPARSE),
            "parser built wholly in another module": _cli(
                "import shared\n\n\ndef main():\n    shared.build_parser().parse_args()\n    return 0\n"),
            "guard only inside a function": NESTED_GUARD,
            "guard that tests for inequality": DIRECT_CALL + "\n\nif __name__ != '__main__':\n    main()\n",
            "comparison with another module name": DIRECT_CALL + "\n\nif __name__ == 'candidate':\n    main()\n",
            "comparison of another variable": "MODE = ''\n" + DIRECT_CALL + "\n\nif MODE == '__main__':\n    main()\n",
            "library module": LIBRARY,
            "empty file": "",
        }
        for name, data in cases.items():
            with self.subTest(case=name):
                self.assertIs(self._classify(data), False)

    def test_a_file_that_cannot_be_read_or_parsed_is_neither(self) -> None:
        cases = {
            "syntax error": SYNTAX_ERROR,
            "null byte": b"x = 1\x00\n",
            "bytes that are not UTF-8": b"x = '\xff\xfe'\n",
        }
        for name, data in cases.items():
            with self.subTest(case=name):
                self.assertIsNone(self._classify(data))
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(doc_parity.classify_cli_script(Path(tmp) / "absent.py"))

    def test_only_a_regular_file_of_at_most_4_mib_is_read(self) -> None:
        # Reading a FIFO blocks until a writer appears, and reading a link to a device such as
        # /dev/zero does not end, so the entry is checked with os.stat (which follows links) first.
        # The file types and sizes are stand-ins: no FIFO, device or large file is created.
        limit = 4 * 1024 * 1024
        self.assertEqual(doc_parity.CLI_ENUMERATION_MAX_FILE_BYTES, limit)
        real_read_bytes = Path.read_bytes
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(Path(tmp), "candidate.py", _cli(DIRECT_CALL))
            real = os.stat(path)
            self.assertIs(doc_parity.classify_cli_script(path), True)  # control: the file is a CLI script
            cases = (
                ("FIFO", stat.S_IFIFO | 0o644, 0, None),
                ("character device", stat.S_IFCHR | 0o666, 0, None),
                ("socket", stat.S_IFSOCK | 0o755, 0, None),
                ("folder", stat.S_IFDIR | 0o755, 4096, None),
                ("regular file one byte over the limit", stat.S_IFREG | 0o644, limit + 1, None),
                ("regular file at the limit", stat.S_IFREG | 0o644, limit, True),
            )
            for label, mode, size, expected in cases:
                with self.subTest(entry=label):
                    with mock.patch.object(doc_parity.os, "stat", return_value=_stat_as(real, mode, size)) as checked, \
                            mock.patch.object(Path, "read_bytes", autospec=True,
                                              side_effect=real_read_bytes) as read:
                        self.assertIs(doc_parity.classify_cli_script(path), expected)
                    checked.assert_called_once_with(path)
                    self.assertEqual(read.call_count, 0 if expected is None else 1)

    def test_an_entry_that_is_not_a_regular_file_is_listed_as_unparsed(self) -> None:
        # Through the enumeration: the stand-in FIFO is not read and lands in unparsed instead of
        # not_compared; every other count and list is the one of the plain synthetic tree.
        real_stat = os.stat
        with tempfile.TemporaryDirectory(prefix="av0700_cli_") as tmp:
            root = Path(tmp)
            _synthetic_tree(root)
            fifo = root / ENGINE_DIR / "direct.py"

            def stat_with_a_fifo(path, *args, **kwargs):
                result = real_stat(path, *args, **kwargs)
                if Path(path) == fifo:
                    return _stat_as(result, stat.S_IFIFO | 0o644, 0)
                return result

            with mock.patch.object(doc_parity.os, "stat", side_effect=stat_with_a_fifo):
                report = doc_parity.enumerate_cli_scripts(root, compared=SYNTHETIC_COMPARED)
        engine = dict(SYNTHETIC_ENGINE)
        engine["found"] -= 1
        engine["not_compared"] = [rel for rel in engine["not_compared"] if rel != f"{ENGINE_DIR}/direct.py"]
        engine["unparsed"] = sorted(engine["unparsed"] + [f"{ENGINE_DIR}/direct.py"])
        self.assertEqual(report["engine"], engine)
        self.assertEqual(report["tools"], SYNTHETIC_TOOLS)

    def test_every_parser_failure_counts_as_unparsed(self) -> None:
        # Which error a null byte or too deep nesting raises depends on the Python version.
        for error in (ValueError("null bytes"), RecursionError("too deep"), MemoryError("parser stack")):
            with self.subTest(error=type(error).__name__):
                with mock.patch.object(doc_parity.ast, "parse", side_effect=error):
                    self.assertIsNone(self._classify(_cli(DIRECT_CALL)))

    def test_a_parser_warning_neither_escapes_nor_changes_the_result(self) -> None:
        noisy = "PATTERN = '\\d'\n" + _cli(DIRECT_CALL)
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            with self.assertRaises((SyntaxError, Warning)):  # the control: this source makes the parser warn
                ast.parse(noisy)
            self.assertIs(self._classify(noisy), True)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            self.assertIs(self._classify(noisy), True)
        self.assertEqual([str(item.message) for item in caught if "escape" in str(item.message)], [])


class SyntheticTreeTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="av0700_cli_")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        _synthetic_tree(self.root)

    def test_enumeration_counts_found_compared_and_lists_the_rest(self) -> None:
        report = doc_parity.enumerate_cli_scripts(self.root, compared=SYNTHETIC_COMPARED)
        self.assertEqual(list(report), ["engine", "tools"])
        self.assertEqual(report["engine"], SYNTHETIC_ENGINE)
        self.assertEqual(report["tools"], SYNTHETIC_TOOLS)
        # The expectation itself is sorted and adds up, so the equality above is not vacuous.
        for scope in (SYNTHETIC_ENGINE, SYNTHETIC_TOOLS):
            self.assertEqual(scope["not_compared"], sorted(scope["not_compared"]))
            self.assertEqual(scope["unparsed"], sorted(scope["unparsed"]))
            self.assertEqual(scope["found"], scope["compared"] + len(scope["not_compared"]))
            self.assertEqual(scope["python_files"], len(_python_files(self.root, scope["directory"])))

    def test_scanned_files_are_parsed_and_never_run(self) -> None:
        report = doc_parity.enumerate_cli_scripts(self.root, compared=SYNTHETIC_COMPARED)
        self.assertIn(f"{ENGINE_DIR}/sentinel.py", report["engine"]["not_compared"])
        self.assertFalse((self.root / ENGINE_DIR / "executed.txt").exists())
        self.assertNotIn("subclassed", sys.modules)

    def test_compared_paths_are_matched_after_normalisation(self) -> None:
        spelled = ("./" + SYNTHETIC_COMPARED[0], SYNTHETIC_COMPARED[1].replace("/", "\\"))
        report = doc_parity.enumerate_cli_scripts(self.root, compared=spelled)
        self.assertEqual(report, {"engine": SYNTHETIC_ENGINE, "tools": SYNTHETIC_TOOLS})

    def test_compared_paths_are_matched_as_text(self) -> None:
        # Another letter case, or a listed file that is not a .py file, is not counted as compared,
        # whether or not the file system would open it for the flag check.
        self.assertTrue((self.root / ENGINE_DIR / "notes.txt").is_file())
        spelled = (SYNTHETIC_COMPARED[0].replace("core_tool", "Core_Tool"), f"{ENGINE_DIR}/notes.txt")
        engine = doc_parity.enumerate_cli_scripts(self.root, compared=spelled)["engine"]
        self.assertEqual(engine["compared"], 0)
        self.assertEqual(engine["found"], SYNTHETIC_ENGINE["found"])
        self.assertIn(SYNTHETIC_COMPARED[0], engine["not_compared"])

    def test_nothing_compared_lists_every_cli_script(self) -> None:
        report = doc_parity.enumerate_cli_scripts(self.root, compared=())
        self.assertEqual(report["engine"]["compared"], 0)
        self.assertEqual(report["engine"]["found"], 7)
        self.assertIn(f"{ENGINE_DIR}/core_tool.py", report["engine"]["not_compared"])
        # Without the compared list the rule alone decides: no main guard, so not a CLI script.
        self.assertEqual(report["tools"]["found"], 2)
        self.assertNotIn(f"{TOOLS_DIR}/listed_without_guard.py", report["tools"]["not_compared"])
        # A compared script outside both folders is counted in neither.
        self.assertTrue((self.root / "hooks" / "outside.py").is_file())
        self.assertEqual(doc_parity.enumerate_cli_scripts(self.root, compared=("hooks/outside.py",)), report)

    def test_a_listed_file_is_counted_as_compared_without_being_classified(self) -> None:
        listed = (f"{ENGINE_DIR}/broken.py", f"{ENGINE_DIR}/library.py")
        engine = doc_parity.enumerate_cli_scripts(self.root, compared=listed)["engine"]
        self.assertEqual(engine["compared"], 2)
        self.assertEqual(engine["found"], 2 + len(engine["not_compared"]))
        self.assertEqual(engine["unparsed"], [f"{ENGINE_DIR}/not_utf8.py", f"{ENGINE_DIR}/null_byte.py"])

    def test_a_listed_script_that_does_not_parse_stops_the_flag_check_before_the_enumeration(self) -> None:
        with mock.patch.object(doc_parity, "enumerate_cli_scripts") as scan:
            with self.assertRaises(SyntaxError):
                doc_parity.check_cli_flag_parity(self.root, scripts=(f"{ENGINE_DIR}/broken.py",))
        scan.assert_not_called()

    def test_a_missing_folder_counts_nothing_instead_of_failing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            report = doc_parity.enumerate_cli_scripts(Path(tmp))
        empty = {"python_files": 0, "found": 0, "compared": 0, "not_compared": [], "unparsed": []}
        nothing = {"engine": {"directory": ENGINE_DIR, **empty}, "tools": {"directory": TOOLS_DIR, **empty}}
        self.assertEqual(report, nothing)
        # The same holds for folders that exist and cannot be listed.
        with mock.patch.object(doc_parity.os, "scandir", side_effect=OSError("unreadable")) as scandir:
            unreadable = doc_parity.enumerate_cli_scripts(self.root, compared=SYNTHETIC_COMPARED)
        self.assertGreater(scandir.call_count, 0)
        self.assertEqual(unreadable, nothing)

    def test_uncompared_and_unparsed_scripts_do_not_change_the_flag_verdict(self) -> None:
        result = doc_parity.check_cli_flag_parity(self.root, scripts=SYNTHETIC_COMPARED)
        self.assertEqual(set(result), EARLIER_CLI_KEYS | {ENUMERATION_KEY})
        self.assertEqual(result[ENUMERATION_KEY], {"engine": SYNTHETIC_ENGINE, "tools": SYNTHETIC_TOOLS})
        # tool.py declares --undocumented and four files do not parse; none of them is compared.
        self.assertGreater(len(result[ENUMERATION_KEY]["engine"]["unparsed"]), 0)
        self.assertGreater(len(result[ENUMERATION_KEY]["tools"]["unparsed"]), 0)
        self.assertIn(f"{TOOLS_DIR}/tool.py", result[ENUMERATION_KEY]["tools"]["not_compared"])
        earlier = {key: result[key] for key in EARLIER_CLI_KEYS}
        self.assertEqual(earlier, {
            "ok": True, "scripts_checked": 2, "docs_checked": 1, "invocations_checked": 0,
            "missing_scripts": [], "undocumented_flags": [], "phantom_doc_flags": [],
        })

    def test_the_summary_line_carries_the_counts_of_the_scanned_tree(self) -> None:
        code, out = _run_main(["--repo", str(self.root)])
        self.assertEqual(code, 1)  # none of the core scripts exists in this tree, so nothing is compared
        # unparsed is the total of both folders: three files under the engine folder and one under scripts/.
        self.assertEqual((len(SYNTHETIC_ENGINE["unparsed"]), len(SYNTHETIC_TOOLS["unparsed"])), (3, 1))
        self.assertEqual(out.splitlines()[1], (
            "cli_script_enumeration(engine_found=7, engine_compared=0, engine_not_compared=7, "
            "tools_found=2, tools_compared=0, tools_not_compared=2, unparsed=4)"))

    def test_the_flag_verdict_still_fails_for_the_earlier_reasons(self) -> None:
        listed = SYNTHETIC_COMPARED + (f"{TOOLS_DIR}/tool.py", f"{TOOLS_DIR}/absent.py")
        result = doc_parity.check_cli_flag_parity(self.root, scripts=listed)
        self.assertIs(result["ok"], False)
        self.assertEqual(result["missing_scripts"], [f"{TOOLS_DIR}/absent.py"])
        self.assertEqual(result["undocumented_flags"], [{"script": f"{TOOLS_DIR}/tool.py", "flag": "--undocumented"}])
        # A listed path that is missing is not counted; tool.py moved from not_compared to compared.
        self.assertEqual(result[ENUMERATION_KEY]["tools"],
                         {**SYNTHETIC_TOOLS, "compared": 2, "not_compared": [f"{TOOLS_DIR}/Upper.py"]})


class RepositoryTreeTests(unittest.TestCase):
    """Relations between the counts on the repository tree; no count is pinned."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.report = doc_parity.run_parity_gate(REPO_ROOT)
        cls.files = {directory: _python_files(REPO_ROOT, directory) for _, directory in SCOPES}
        cls.cli = cls.report["cli_flag_parity"]
        cls.enumeration = cls.cli.get(ENUMERATION_KEY, {})

    def _listed(self, directory: str) -> list[str]:
        return [rel for rel in doc_parity.CORE_CLI_SCRIPTS if rel.startswith(directory + "/")]

    def test_each_scope_adds_up_and_counts_every_listed_script_as_compared(self) -> None:
        self.assertEqual(list(self.enumeration), [name for name, _ in SCOPES])
        for name, directory in SCOPES:
            with self.subTest(scope=name):
                scope = self.enumeration[name]
                self.assertEqual(set(scope), SCOPE_KEYS)
                self.assertEqual(scope["directory"], directory)
                self.assertGreater(len(self._listed(directory)), 0)
                self.assertEqual(scope["compared"], len(self._listed(directory)))
                self.assertEqual(scope["found"], scope["compared"] + len(scope["not_compared"]))
                self.assertEqual(set(scope["not_compared"]) & set(doc_parity.CORE_CLI_SCRIPTS), set())
                # The scan looked at files, and at more of them than the compared list names.
                self.assertEqual(scope["python_files"], len(self.files[directory]))
                self.assertGreater(scope["python_files"], scope["compared"])
                self.assertLessEqual(scope["found"] + len(scope["unparsed"]), scope["python_files"])
                # A clean checkout lists nothing here. An untracked draft may be listed, never a
                # compared script, and only when the file really does not compile.
                self.assertEqual(set(scope["unparsed"]) & set(doc_parity.CORE_CLI_SCRIPTS), set())
                for rel in scope["unparsed"]:
                    with self.assertRaises((SyntaxError, ValueError)):
                        compile((REPO_ROOT / rel).read_text(encoding="utf-8"), rel, "exec")

    def test_listed_paths_are_sorted_repository_relative_and_use_forward_slashes(self) -> None:
        inspected = 0
        for name, directory in SCOPES:
            scope = self.enumeration[name]
            for key in ("not_compared", "unparsed"):
                with self.subTest(scope=name, key=key):
                    self.assertEqual(scope[key], sorted(set(scope[key])))
                    for rel in scope[key]:
                        inspected += 1
                        self.assertTrue(rel.startswith(directory + "/"), rel)
                        self.assertTrue(rel.endswith(".py"), rel)
                        self.assertNotIn("\\", rel)
                        self.assertNotIn(":", rel)
                        self.assertTrue((REPO_ROOT / rel).is_file(), rel)
        self.assertGreater(inspected, 0)

    def test_the_two_folders_hold_every_compared_script(self) -> None:
        outside = [rel for rel in doc_parity.CORE_CLI_SCRIPTS
                   if not rel.startswith(tuple(directory + "/" for _, directory in SCOPES))]
        self.assertEqual(outside, [])
        self.assertEqual(sum(self.enumeration[name]["compared"] for name, _ in SCOPES), self.cli["scripts_checked"])

    def test_the_rule_alone_classifies_every_compared_script_as_a_cli_script(self) -> None:
        self.assertGreater(len(doc_parity.CORE_CLI_SCRIPTS), 0)
        for rel in doc_parity.CORE_CLI_SCRIPTS:
            with self.subTest(script=rel):
                self.assertIs(doc_parity.classify_cli_script(REPO_ROOT / rel), True)

    def test_no_guarded_script_with_extractable_flags_is_left_out(self) -> None:
        # An independent reading: a textual main guard and the gate's own flag extractor.
        guard = re.compile(r"""^if\s+__name__\s*==\s*["']__main__["']\s*:""", re.MULTILINE)
        checked = 0
        for name, directory in SCOPES:
            scope = self.enumeration[name]
            for rel in self.files[directory]:
                if rel in scope["unparsed"] or rel in doc_parity.CORE_CLI_SCRIPTS:
                    continue
                path = REPO_ROOT / rel
                if guard.search(path.read_text(encoding="utf-8")) and doc_parity.extract_cli_flags(path):
                    checked += 1
                    with self.subTest(script=rel):
                        self.assertIn(rel, scope["not_compared"])
        self.assertGreater(checked, 0)

    def test_earlier_report_keys_keep_their_meaning_and_one_key_is_added(self) -> None:
        self.assertEqual(set(self.report), EARLIER_REPORT_KEYS)
        self.assertEqual(set(self.cli), EARLIER_CLI_KEYS | {ENUMERATION_KEY})
        self.assertEqual(self.report["schema"], "agentic-vault/doc-code-parity/v1")
        self.assertEqual(self.report["status"], "pass", json.dumps(self.report, indent=2))
        self.assertIsNone(self.report["audit_report"])
        self.assertIs(self.cli["ok"], True)
        self.assertEqual(self.cli["scripts_checked"], len(doc_parity.CORE_CLI_SCRIPTS))
        self.assertGreaterEqual(self.cli["scripts_checked"], 23)
        self.assertGreaterEqual(self.cli["invocations_checked"], 35)
        self.assertGreater(self.cli["docs_checked"], 0)
        for key in ("missing_scripts", "undocumented_flags", "phantom_doc_flags"):
            self.assertEqual(self.cli[key], [], key)
        self.assertEqual(set(self.report["security_claims_parity"]), {
            "ok", "checked_paths", "surfaces_checked", "broken_security_paths",
            "missing_surface_docs", "missing_surface_tests"})
        self.assertIs(self.report["security_claims_parity"]["ok"], True)


class CommandLineTests(unittest.TestCase):
    def test_json_output_keeps_its_format_and_exit_code_with_uncompared_scripts_present(self) -> None:
        code, out = _run_main(["--repo", str(REPO_ROOT), "--json"])
        self.assertEqual(code, 0, out)
        report = json.loads(out)
        self.assertEqual(out, json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
        self.assertEqual(report["status"], "pass")
        enumeration = report["cli_flag_parity"][ENUMERATION_KEY]
        self.assertGreater(sum(len(enumeration[name]["not_compared"]) for name, _ in SCOPES), 0)

    def test_text_output_keeps_its_first_line_and_adds_one_summary_line(self) -> None:
        code, out = _run_main(["--repo", str(REPO_ROOT)])
        self.assertEqual(code, 0, out)
        lines = out.splitlines()
        self.assertEqual(len(lines), 2, out)
        self.assertRegex(lines[0], EARLIER_SUMMARY)
        self.assertTrue(lines[0].startswith("[PASS] "))
        enumeration = doc_parity.check_cli_flag_parity(REPO_ROOT)[ENUMERATION_KEY]
        self.assertEqual(lines[1], _summary_line(enumeration))
        self.assertGreater(enumeration["engine"]["found"], 0)

    def test_a_failing_gate_still_exits_1_and_prints_both_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            code, out = _run_main(["--repo", tmp])
            json_code, json_out = _run_main(["--repo", tmp, "--json"])
        self.assertEqual((code, json_code), (1, 1))
        self.assertEqual(out.splitlines(), [
            "[FAIL] cli_flags(scripts=0, invocations=0, undocumented=0, phantom=0) "
            "security_claims(paths=0, broken=0, missing_docs=0, missing_tests=0)",
            "cli_script_enumeration(engine_found=0, engine_compared=0, engine_not_compared=0, "
            "tools_found=0, tools_compared=0, tools_not_compared=0, unparsed=0)",
        ])
        report = json.loads(json_out)
        self.assertEqual(report["status"], "fail")
        self.assertEqual(report["cli_flag_parity"]["missing_scripts"], list(doc_parity.CORE_CLI_SCRIPTS))

    def test_the_verdict_and_the_exit_code_do_not_read_the_enumeration(self) -> None:
        alarming = {
            name: {"directory": directory, "python_files": 9, "found": 9, "compared": 0,
                   "not_compared": [f"{directory}/uncompared.py"], "unparsed": [f"{directory}/broken.py"]}
            for name, directory in SCOPES
        }
        with mock.patch.object(doc_parity, "enumerate_cli_scripts", return_value=alarming) as scan:
            code, out = _run_main(["--repo", str(REPO_ROOT), "--json"])
        self.assertEqual(scan.call_count, 1)
        self.assertEqual(code, 0, out)
        report = json.loads(out)
        self.assertEqual(report["status"], "pass")
        self.assertIs(report["cli_flag_parity"]["ok"], True)
        self.assertEqual(report["cli_flag_parity"][ENUMERATION_KEY], alarming)

    def test_error_output_and_exit_code_2_are_unchanged(self) -> None:
        code, out = _run_main(["--repo", str(REPO_ROOT), "--forbid-not-read"])
        self.assertEqual(code, 2)
        self.assertEqual(out, '{"schema": "agentic-vault/doc-code-parity/v1", "status": "error", "error": "ValueError"}\n')


class StaticOnlyTests(unittest.TestCase):
    """The tool reads syntax trees: it imports no module loader and calls no code runner."""

    LOADERS = {"importlib", "runpy", "subprocess", "multiprocessing", "pkgutil", "zipimport"}
    RUNNERS = {"exec", "eval", "compile", "__import__"}
    RUNNER_METHODS = {"import_module", "load_module", "run_path", "run_module", "Popen", "popen", "system",
                      "startfile"}
    RUNNER_PREFIXES = ("exec", "spawn")  # os.execv, os.spawnl, loader.exec_module

    def _violations(self, source: str) -> tuple[int, list[str]]:
        inspected, hits = 0, []
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Import):
                inspected += 1
                hits.extend(alias.name for alias in node.names if alias.name.split(".")[0] in self.LOADERS)
            elif isinstance(node, ast.ImportFrom):
                inspected += 1
                if (node.module or "").split(".")[0] in self.LOADERS:
                    hits.append(node.module)
            elif isinstance(node, ast.Call):
                inspected += 1
                if isinstance(node.func, ast.Name) and node.func.id in self.RUNNERS:
                    hits.append(node.func.id)
                elif isinstance(node.func, ast.Attribute) and (
                        node.func.attr in self.RUNNER_METHODS or node.func.attr.startswith(self.RUNNER_PREFIXES)):
                    hits.append(node.func.attr)
        return inspected, hits

    def test_the_tool_has_no_import_or_execution_path(self) -> None:
        inspected, hits = self._violations((DEV_SCRIPTS / "verify_doc_code_parity.py").read_text(encoding="utf-8"))
        self.assertGreater(inspected, 0)
        self.assertEqual(hits, [])

    def test_the_check_reports_a_loader_and_a_runner_when_they_are_present(self) -> None:
        inspected, hits = self._violations(
            "import importlib\nfrom subprocess import run\n"
            "importlib.import_module('candidate')\nexec('pass')\nos.spawnl(0, 'candidate')\n")
        self.assertEqual(inspected, 5)
        self.assertEqual(hits, ["importlib", "subprocess", "import_module", "exec", "spawnl"])


PROTOCOL_DOC = REPO_ROOT / "docs" / "security-audit-protocol.md"
CITED_SITE = "://bioq.bio/"
# What the cited page documents for the pattern, as read on 2026-12-08: an endpoint that asks every
# layer and a field that lists the layers that searched nothing. It states no number of entries.
DOCUMENTED_ON_THE_PAGE = ("`/whereis`", "`summary.unavailable_or_incomplete`")
WITHDRAWN_REFERENCE = (
    "Conceptual API pattern reference: [BioQ API documentation](https://bioq.bio/docs) "
    "(stating how many registry entries an enumeration covers); "
    "clean-room stdlib implementation with zero external code copied."
)


def _reference_problems(line: str) -> list[str]:
    """What a pattern reference leaves out of, or adds to, what the cited page documents."""
    problems = [f"does not name {item}" for item in DOCUMENTED_ON_THE_PAGE if item not in line]
    if re.search(r"\bhow many\b|\bnumber of\b", line):
        problems.append("attributes a count to the page")
    return problems


class PatternReferenceTests(unittest.TestCase):
    """The doc attributes to the page it cites only what that page documents.

    A test cannot read the page. It holds the reference to the endpoint and the field read
    there, so the first wording, a count the page does not state, cannot return unnoticed.
    """

    def test_the_reference_names_the_endpoint_and_the_field_the_page_documents(self) -> None:
        text = PROTOCOL_DOC.read_text(encoding="utf-8")
        references = [line for line in text.splitlines() if CITED_SITE in line]
        self.assertEqual(len(references), 1, references)
        self.assertIn("(https://bioq.bio/docs)", references[0])
        self.assertEqual(_reference_problems(references[0]), [])

    def test_the_check_rejects_the_withdrawn_wording(self) -> None:
        self.assertIn(CITED_SITE, WITHDRAWN_REFERENCE)
        self.assertEqual(_reference_problems(WITHDRAWN_REFERENCE), [
            "does not name `/whereis`",
            "does not name `summary.unavailable_or_incomplete`",
            "attributes a count to the page",
        ])


if __name__ == "__main__":
    unittest.main()
