"""Tests for the v0.70.0 live finding ``stdlib_shadow_module`` of vault_policy_drift.py.

The pre-commit hook runs ``python <vault>/00-meta/scripts/vault_healthcheck.py``, so that folder
is the first ``sys.path`` entry of the health check and a direct child that is importable under a
standard-library module name can be loaded in place of that module. A folder with a bare module
name is reported with or without ``__init__.py``: Python imports a plain folder as a namespace
package when the running platform lacks that module, and the scan never looks below an entry.

Extension-module names (``.pyd``, ``.so``) and ``.pyc``/``.pyw`` names reach the code only as
strings: no such file is created on disk. Positive controls use names that
``sys.stdlib_module_names`` holds from Python 3.10 to 3.14 (``json``, ``os``, ``calendar``).
"""
from __future__ import annotations

import ast
import contextlib
import inspect
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import textwrap
import types
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "skills" / "agentic-vault" / "scripts"
ADAPTERS_DIR = REPO_ROOT / "assets" / "adapters"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import vault_policy_drift
from tests._winfs import make_junction, plain

SHADOW_KEY = "<workspace-scripts-stdlib-shadow>"
STDLIB_NAMES = ("json", "os", "calendar")
UNREADABLE_FOLDER = [{"kind": "workspace_exec_unreadable", "source": SHADOW_KEY, "reason": "unsafe_path"}]
UNREADABLE_ENTRY = {"kind": "workspace_exec_unreadable", "source": SHADOW_KEY, "reason": "unreadable"}


def _make_vault(base: Path) -> Path:
    """A synthetic vault whose script folder holds five entries that shadow nothing."""
    vault = base / "v"
    meta = vault / "00-meta"
    scripts = meta / "scripts"
    (scripts / "resources").mkdir(parents=True)
    (scripts / "git-hooks").mkdir()
    config = {
        "vault_name": "stdlib-shadow-test",
        "hot_note": "00-meta/hot.md",
        "handoff_note": "00-meta/handoff.md",
        "hot_max_tokens": 500,
        "handoff_max_tokens": 500,
    }
    (meta / "vault-config.json").write_text(json.dumps(config, indent=2), encoding="utf-8")
    (meta / "hot.md").write_text("Hot context.\n", encoding="utf-8")
    (meta / "handoff.md").write_text("Handoff context.\n", encoding="utf-8")
    (scripts / "vault_healthcheck.py").write_text("print('hc')\n", encoding="utf-8")
    (scripts / "vault_x.py").write_text("X = 1\n", encoding="utf-8")
    (scripts / "notes.txt").write_text("notes\n", encoding="utf-8")
    (scripts / "resources" / "lint-benign-v1.json").write_text("{}\n", encoding="utf-8")
    return vault


def _scan(vault: Path) -> dict:
    """The surface result of the script-folder scan for a vault root that passed the root check."""
    resolved, state = vault_policy_drift._check_safe_root(vault)
    if resolved is None:
        raise AssertionError(f"the synthetic vault root was refused: {state}")
    return vault_policy_drift._scan_stdlib_shadow_modules(resolved)


def _shadow_findings(report: dict) -> list[dict]:
    listed = list(report.get("live_security_findings", [])) + list(report.get("drift_findings", []))
    return [f for f in listed if f.get("kind") == "stdlib_shadow_module"]


def _rel(path, root: Path) -> str:
    """A path given to ``os.lstat``, as POSIX text relative to ``root`` (as given when it lies elsewhere)."""
    target = plain(os.fsdecode(path))
    try:
        return target.relative_to(root).as_posix()
    except ValueError:
        return target.as_posix()


def _scan_recording_lstat(resolved: Path) -> tuple[list[str], dict]:
    """Run the script-folder scan and return every path it gave to ``os.lstat`` with the surface result."""
    real_lstat = os.lstat
    seen: list[str] = []

    def recording_lstat(path, *args, **kwargs):
        seen.append(_rel(path, resolved))
        return real_lstat(path, *args, **kwargs)

    with mock.patch.object(os, "lstat", side_effect=recording_lstat):
        surface = vault_policy_drift._scan_stdlib_shadow_modules(resolved)
    return seen, surface


def _run_main(argv: list[str]) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        rc = vault_policy_drift.main(argv)
    return rc, out.getvalue()


def _direct_calls(func) -> set[str]:
    """Names of the ``os.<name>(...)`` calls and of the file-reading calls written in a function body."""
    found: set[str] = set()
    reading = {"open", "read", "read_bytes", "read_text", "readlines", "fdopen", "stat", "resolve"}
    for node in ast.walk(ast.parse(textwrap.dedent(inspect.getsource(func)))):
        if not isinstance(node, ast.Call):
            continue
        target = node.func
        if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == "os":
            found.add("os." + target.attr)
        elif isinstance(target, ast.Attribute) and target.attr in reading:
            found.add("." + target.attr)
        elif isinstance(target, ast.Name) and target.id == "open":
            found.add("open")
    return found


class StdlibShadowNameRuleTests(unittest.TestCase):
    """The pure name rule, fed with strings only."""

    def classify(self, name: str) -> str | None:
        return vault_policy_drift._classify_stdlib_shadow_name(name)

    def test_positive_control_names_are_standard_library_names_here(self) -> None:
        for name in STDLIB_NAMES:
            with self.subTest(name=name):
                self.assertIn(name, sys.stdlib_module_names)

    def test_module_file_names_are_accepted(self) -> None:
        accepted = (
            "json.py",
            "json.pyc",
            "json.pyw",
            "json.pyd",
            "json.so",
            "json.cp312-win_amd64.pyd",
            "json.abi3.so",
            "json.cpython-312-x86_64-linux-gnu.so",
            "os.py",
            "calendar.py",
            "sys.py",
        )
        for name in accepted:
            with self.subTest(name=name):
                self.assertEqual(self.classify(name), "module_file")

    def test_suffix_letter_case_does_not_matter_but_module_letter_case_does(self) -> None:
        for name in ("json.PY", "json.Pyc", "calendar.PYW", "json.CP312-WIN_AMD64.PYD", "json.ABI3.SO"):
            with self.subTest(accepted=name):
                self.assertEqual(self.classify(name), "module_file")
        for name in ("JSON.py", "Json.py", "JSON", "Calendar.pyc", "OS.so"):
            with self.subTest(rejected=name):
                self.assertIsNone(self.classify(name))

    def test_bare_module_name_is_only_a_package_folder_candidate(self) -> None:
        for name in STDLIB_NAMES:
            with self.subTest(name=name):
                self.assertEqual(self.classify(name), "package_dir")

    def test_other_names_are_rejected(self) -> None:
        rejected = (
            "jsonx.py",
            "json.txt",
            "notes.txt",
            "vault_x.py",
            "vault_healthcheck.py",
            "json.py.bak",
            "json_d.pyd",  # the text before the first dot is the module name: a debug-build name has no hit
            "json_d.cp312-win_amd64.pyd",
            "json.cpython-312.pyc",
            "json.so.txt",
            "json.",
            "json..so",
            "json.x y.so",
            "json.\u212a.so",  # KELVIN SIGN: not an ASCII letter
            "json.py\n",
            ".py",
            "",
            "resources",
            "git-hooks",
            "__pycache__",
            "__init__.py",
        )
        for name in rejected:
            with self.subTest(name=name):
                self.assertIsNone(self.classify(name))

    def test_name_set_is_the_one_of_the_running_interpreter(self) -> None:
        with mock.patch.object(sys, "stdlib_module_names", frozenset({"vault_x"})):
            self.assertEqual(self.classify("vault_x.py"), "module_file")
            self.assertIsNone(self.classify("json.py"))
        self.assertIsNone(self.classify("vault_x.py"))
        self.assertEqual(self.classify("json.py"), "module_file")

    def test_engine_script_folder_and_adapter_names_have_no_hit(self) -> None:
        engine = sorted(os.listdir(SCRIPTS_DIR))
        self.assertGreater(len(engine), 0)
        self.assertIn("vault_healthcheck.py", engine)
        self.assertIn("resources", engine)
        adapters = sorted(name for folder in ADAPTERS_DIR.iterdir() if folder.is_dir() for name in os.listdir(folder))
        self.assertIn("deny-guard.py", adapters)
        hits = [name for name in engine + adapters + ["git-hooks", "__pycache__"] if self.classify(name) is not None]
        self.assertEqual(hits, [])


class StdlibShadowScanTests(unittest.TestCase):
    """The content-free scan of ``<vault>/00-meta/scripts/`` on synthetic vaults."""

    def test_module_file_is_reported_by_name(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av0700_ss_") as td:
            vault = _make_vault(Path(td))
            (vault / "00-meta" / "scripts" / "json.py").write_text("X = 1\n", encoding="utf-8")
            surface = _scan(vault)
            self.assertEqual(surface["state"], "ok")
            self.assertEqual(surface["scanned"], 6)
            self.assertEqual(surface["risk_findings"], [{"kind": "stdlib_shadow_module", "source": "json.py"}])
            report = vault_policy_drift.diagnose_policy_drift(vault, plugin_root=REPO_ROOT)
            self.assertEqual(_shadow_findings(report), [{"kind": "stdlib_shadow_module", "source": "json.py"}])
            self.assertEqual(report["stdlib_shadow_risk_findings"], 1)
            self.assertEqual(report["workspace_exec_risk_findings"], 1)

    def test_package_folder_is_reported_by_name_with_or_without_init(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av0700_ss_") as td:
            vault = _make_vault(Path(td))
            package = vault / "00-meta" / "scripts" / "json"
            package.mkdir()
            expected = [{"kind": "stdlib_shadow_module", "source": "json"}]
            self.assertEqual(_scan(vault)["risk_findings"], expected)
            (package / "__init__.py").write_text("", encoding="utf-8")
            self.assertEqual(_scan(vault)["risk_findings"], expected)
            report = vault_policy_drift.diagnose_policy_drift(vault, plugin_root=REPO_ROOT)
            self.assertEqual(_shadow_findings(report), expected)
            self.assertEqual(report["stdlib_shadow_risk_findings"], 1)

    def test_plain_folder_without_init_is_reported_and_never_looked_into(self) -> None:
        # Python imports a plain folder as a namespace package when the running platform lacks the
        # module, and an import from it runs a file in that folder: with Python 3.12 on Windows,
        # posixpath runs "from posix import _path_normpath", which loads posix/_path_normpath.py.
        # msvcrt/ does the same on Linux and macOS. json/ loses to the standard library and is
        # reported all the same: the rule reads names only.
        with tempfile.TemporaryDirectory(prefix="av0700_ss_") as td:
            vault = _make_vault(Path(td))
            scripts = vault / "00-meta" / "scripts"
            (scripts / "posix").mkdir()
            (scripts / "posix" / "_path_normpath.py").write_text("X = 1\n", encoding="utf-8")
            (scripts / "json").mkdir()
            (scripts / "json" / "helper.py").write_text("X = 1\n", encoding="utf-8")
            (scripts / "msvcrt").mkdir()
            for name in ("json", "msvcrt", "posix"):
                self.assertIn(name, sys.stdlib_module_names)
                self.assertFalse((scripts / name / "__init__.py").exists())
            expected = [{"kind": "stdlib_shadow_module", "source": name} for name in ("json", "msvcrt", "posix")]
            resolved, _state = vault_policy_drift._check_safe_root(vault)
            real_lstat, real_scandir = os.lstat, os.scandir
            seen: list[str] = []
            listed: list[str] = []

            def recording_lstat(path, *args, **kwargs):
                seen.append(_rel(path, resolved))
                return real_lstat(path, *args, **kwargs)

            def recording_scandir(path, *args, **kwargs):
                listed.append(_rel(path, resolved))
                return real_scandir(path, *args, **kwargs)

            with mock.patch.object(os, "lstat", side_effect=recording_lstat), \
                    mock.patch.object(os, "scandir", side_effect=recording_scandir):
                surface = vault_policy_drift._scan_stdlib_shadow_modules(resolved)
            self.assertEqual(surface["state"], "ok")
            self.assertEqual(surface["scanned"], 8)
            self.assertEqual(surface["risk_findings"], expected)
            # Each entry is examined by itself: only the script folder is listed, and nothing below
            # the three folders is looked up, __init__.py included.
            self.assertEqual(listed, ["00-meta/scripts"])
            for name in ("json", "msvcrt", "posix"):
                self.assertIn(f"00-meta/scripts/{name}", seen)
            below = ("00-meta/scripts/json/", "00-meta/scripts/msvcrt/", "00-meta/scripts/posix/")
            self.assertEqual([path for path in seen if path.startswith(below)], [])

            vault_policy_drift.record_policy_baseline(vault, plugin_root=REPO_ROOT)
            report = vault_policy_drift.diagnose_policy_drift(vault, plugin_root=REPO_ROOT)
            self.assertEqual(report["status"], "drift_detected")
            self.assertEqual(report["reason_code"], "stdlib_shadow_risk_detected")
            self.assertEqual(_shadow_findings(report), expected)
            self.assertEqual(report["stdlib_shadow_risk_findings"], 3)

    def test_several_hits_are_listed_in_name_order(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av0700_ss_") as td:
            vault = _make_vault(Path(td))
            scripts = vault / "00-meta" / "scripts"
            (scripts / "os.py").write_text("X = 1\n", encoding="utf-8")
            (scripts / "calendar").mkdir()
            (scripts / "calendar" / "__init__.py").write_text("", encoding="utf-8")
            (scripts / "json.py").write_text("X = 1\n", encoding="utf-8")
            report = vault_policy_drift.diagnose_policy_drift(vault, plugin_root=REPO_ROOT)
            self.assertEqual([f["source"] for f in _shadow_findings(report)], ["calendar", "json.py", "os.py"])
            self.assertEqual(report["stdlib_shadow_risk_findings"], 3)

            # The order must not come from the file system: the same folder, listed backwards.
            resolved, _state = vault_policy_drift._check_safe_root(vault)
            real_scandir = os.scandir
            listed: list[str] = []

            class BackwardsListing:
                def __init__(self, path) -> None:
                    with real_scandir(path) as scan:
                        self._entries = sorted(scan, key=lambda entry: entry.name, reverse=True)
                    listed.extend(entry.name for entry in self._entries)

                def __enter__(self):
                    return iter(self._entries)

                def __exit__(self, *exc_info) -> bool:
                    return False

            with mock.patch.object(os, "scandir", BackwardsListing):
                backwards = vault_policy_drift._scan_stdlib_shadow_modules(resolved)
            hits = ("calendar", "json.py", "os.py")
            self.assertEqual([name for name in listed if name in hits], ["os.py", "json.py", "calendar"])
            self.assertEqual([f["source"] for f in backwards["risk_findings"]], ["calendar", "json.py", "os.py"])

    def test_names_that_shadow_nothing_are_not_reported(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av0700_ss_") as td:
            vault = _make_vault(Path(td))
            scripts = vault / "00-meta" / "scripts"
            (scripts / "JSON.py").write_text("X = 1\n", encoding="utf-8")
            (scripts / "json.txt").write_text("x\n", encoding="utf-8")
            (scripts / "os.py").mkdir()  # a folder is not a module file
            (scripts / "os.py" / "helper.py").write_text("X = 1\n", encoding="utf-8")
            (scripts / "calendar").write_text("x\n", encoding="utf-8")  # a file is not a package folder
            surface = _scan(vault)
            self.assertEqual(surface["state"], "ok")
            self.assertEqual(surface["scanned"], 9)
            self.assertEqual(sorted(os.listdir(scripts)), sorted([
                "JSON.py", "calendar", "git-hooks", "json.txt", "notes.txt", "os.py",
                "resources", "vault_healthcheck.py", "vault_x.py",
            ]))
            self.assertEqual(surface["risk_findings"], [])
            report = vault_policy_drift.diagnose_policy_drift(vault, plugin_root=REPO_ROOT)
            self.assertEqual(report["stdlib_shadow_risk_findings"], 0)
            self.assertEqual(report["workspace_exec_risk_findings"], 0)
            # The two candidate entries are examined by themselves; nothing below either is looked up.
            resolved, _state = vault_policy_drift._check_safe_root(vault)
            seen, _surface = _scan_recording_lstat(resolved)
            for entry in ("calendar", "os.py"):
                self.assertIn(f"00-meta/scripts/{entry}", seen)
                self.assertEqual([path for path in seen if path.startswith(f"00-meta/scripts/{entry}/")], [])

    def test_clean_vault_has_no_finding_and_stays_clean(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av0700_ss_") as td:
            vault = _make_vault(Path(td))
            surface = _scan(vault)
            self.assertEqual(surface["state"], "ok")
            self.assertEqual(surface["scanned"], 5)
            self.assertFalse(surface["truncated"])
            self.assertEqual(surface["risk_findings"], [])
            vault_policy_drift.record_policy_baseline(vault, plugin_root=REPO_ROOT)
            report = vault_policy_drift.diagnose_policy_drift(vault, plugin_root=REPO_ROOT)
            self.assertEqual(report["status"], "clean")
            self.assertEqual(report["stdlib_shadow_risk_findings"], 0)
            self.assertEqual(report["workspace_exec_risk_findings"], 0)
            self.assertTrue(report["completeness_ledger"]["complete"])
            self.assertEqual(report["completeness_ledger"]["limits"]["max_root_entries"], 2048)

    def test_missing_script_folder_is_neither_a_finding_nor_an_error(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av0700_ss_") as td:
            no_scripts = Path(td) / "a"
            (no_scripts / "00-meta").mkdir(parents=True)
            no_meta = Path(td) / "b"
            no_meta.mkdir()
            for vault in (no_scripts, no_meta):
                with self.subTest(vault=vault.name):
                    surface = _scan(vault)
                    self.assertEqual(surface["state"], "missing")
                    self.assertFalse(surface["present"])
                    self.assertEqual(surface["risk_findings"], [])
                    self.assertIsNone(surface["error"])
                    before = vault_policy_drift.diagnose_policy_drift(vault, plugin_root=REPO_ROOT)
                    self.assertEqual(before["status"], "not_recorded")
                    self.assertEqual(before["stdlib_shadow_risk_findings"], 0)
                    self.assertEqual(before["workspace_exec_risk_findings"], 0)
            vault_policy_drift.record_policy_baseline(no_scripts, plugin_root=REPO_ROOT)
            after = vault_policy_drift.diagnose_policy_drift(no_scripts, plugin_root=REPO_ROOT)
            self.assertEqual(after["status"], "clean")
            self.assertEqual(after["stdlib_shadow_risk_findings"], 0)

    def test_file_content_is_never_read(self) -> None:
        garbage = b"\x00\xff\xfe\x80 not python \x00\r\n"
        with tempfile.TemporaryDirectory(prefix="av0700_ss_") as td:
            vault = _make_vault(Path(td))
            scripts = vault / "00-meta" / "scripts"
            (scripts / "json.py").write_text("X = 1\n", encoding="utf-8")
            (scripts / "os").mkdir()
            (scripts / "os" / "__init__.py").write_text("", encoding="utf-8")
            readable = _scan(vault)
            (scripts / "json.py").write_bytes(garbage)
            (scripts / "os" / "__init__.py").write_bytes(garbage)
            resolved, _state = vault_policy_drift._check_safe_root(vault)
            refuse = AssertionError("the scan must not open, stat or list through another call")
            with mock.patch("builtins.open", side_effect=refuse), \
                    mock.patch.object(io, "open", side_effect=refuse), \
                    mock.patch.object(os, "open", side_effect=refuse), \
                    mock.patch.object(os, "stat", side_effect=refuse), \
                    mock.patch.object(os, "listdir", side_effect=refuse):
                unreadable = vault_policy_drift._scan_stdlib_shadow_modules(resolved)
            self.assertEqual(unreadable, readable)
            self.assertEqual(unreadable["risk_findings"], [
                {"kind": "stdlib_shadow_module", "source": "json.py"},
                {"kind": "stdlib_shadow_module", "source": "os"},
            ])
            dumped = json.dumps(vault_policy_drift.diagnose_policy_drift(vault, plugin_root=REPO_ROOT))
            self.assertNotIn("not python", dumped)

    def test_scan_body_calls_only_scandir_and_lstat(self) -> None:
        scan_calls = _direct_calls(vault_policy_drift._scan_stdlib_shadow_modules)
        self.assertEqual(scan_calls, {"os.lstat", "os.scandir"})
        self.assertEqual(_direct_calls(vault_policy_drift._classify_stdlib_shadow_name), set())
        # Negative control: the same collector does see reads where a function makes them.
        reader_calls = _direct_calls(vault_policy_drift._read_regular_fd)
        self.assertIn("os.open", reader_calls)
        self.assertIn("os.fstat", reader_calls)
        self.assertIn(".read", reader_calls)

    def test_entry_cap_reports_a_limit_finding(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av0700_ss_") as td:
            vault = _make_vault(Path(td))
            scripts = vault / "00-meta" / "scripts"
            entries = len(os.listdir(scripts))
            self.assertEqual(entries, 5)
            with mock.patch.object(vault_policy_drift, "_MAX_ROOT_ENTRIES", entries):
                at_cap = _scan(vault)
            self.assertEqual(at_cap["scanned"], entries)
            self.assertFalse(at_cap["truncated"])
            self.assertEqual(at_cap["risk_findings"], [])

            (scripts / "one_more.txt").write_text("x\n", encoding="utf-8")
            vault_policy_drift.record_policy_baseline(vault, plugin_root=REPO_ROOT)
            with mock.patch.object(vault_policy_drift, "_MAX_ROOT_ENTRIES", entries):
                over = _scan(vault)
                report = vault_policy_drift.diagnose_policy_drift(vault, plugin_root=REPO_ROOT)
            limit_finding = {"kind": "stdlib_shadow_entry_limit_exceeded", "source": SHADOW_KEY, "limit": entries}
            self.assertEqual(over["scanned"], entries)
            self.assertTrue(over["truncated"])
            self.assertEqual(over["risk_findings"], [limit_finding])
            self.assertEqual(report["status"], "drift_detected")
            self.assertEqual(report["reason_code"], "stdlib_shadow_risk_detected")
            self.assertEqual(report["stdlib_shadow_risk_findings"], 1)
            self.assertEqual(report["workspace_exec_risk_findings"], 1)
            self.assertEqual(report["drift_findings"], [limit_finding])
            ledger = report["completeness_ledger"]
            self.assertFalse(ledger["complete"])
            self.assertIn(
                {"surface": "workspace_exec", "source": SHADOW_KEY, "reason": "stdlib_shadow_entry_limit_exceeded"},
                ledger["capped_items"],
            )
            self.assertIn("policy_drift_completeness: capped", vault_policy_drift.text_lines(report))

            unpatched = vault_policy_drift.diagnose_policy_drift(vault, plugin_root=REPO_ROOT)
            self.assertEqual(unpatched["status"], "clean")
            self.assertTrue(unpatched["completeness_ledger"]["complete"])

    def test_regular_file_in_place_of_the_script_folder_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av0700_ss_") as td:
            vault = Path(td) / "v"
            (vault / "00-meta").mkdir(parents=True)
            (vault / "00-meta" / "scripts").write_text("not a folder\n", encoding="utf-8")
            surface = _scan(vault)
            self.assertEqual(surface["state"], "error")
            self.assertEqual(surface["risk_findings"], UNREADABLE_FOLDER)
            self.assertEqual(surface["error"], {"source": SHADOW_KEY, "reason": "unsafe_path"})
            report = vault_policy_drift.diagnose_policy_drift(vault, plugin_root=REPO_ROOT)
            self.assertEqual(report["stdlib_shadow_risk_findings"], 1)
            self.assertEqual(report["workspace_exec_risk_findings"], 1)
            self.assertEqual(_shadow_findings(report), [])

    def test_script_folder_that_cannot_be_listed_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av0700_ss_") as td:
            vault = _make_vault(Path(td))
            (vault / "00-meta" / "scripts" / "json.py").write_text("X = 1\n", encoding="utf-8")
            resolved, _state = vault_policy_drift._check_safe_root(vault)
            with mock.patch.object(os, "scandir", side_effect=PermissionError("refused")):
                surface = vault_policy_drift._scan_stdlib_shadow_modules(resolved)
            self.assertEqual(surface["state"], "error")
            self.assertEqual(
                surface["risk_findings"],
                [{"kind": "workspace_exec_unreadable", "source": SHADOW_KEY, "reason": "unreadable"}],
            )
            self.assertNotIn("refused", json.dumps(surface))

    def test_linked_script_folder_is_not_followed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av0700_ss_") as td:
            outside = Path(td) / "outside"
            outside.mkdir()
            (outside / "json.py").write_text("X = 1\n", encoding="utf-8")
            vault = Path(td) / "v"
            (vault / "00-meta").mkdir(parents=True)
            link = vault / "00-meta" / "scripts"
            try:
                if os.name == "nt":
                    make_junction(link, outside)
                else:
                    os.symlink(outside, link, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("folder links cannot be created here")
            self.assertIn("json.py", os.listdir(link))
            surface = _scan(vault)
            self.assertEqual(surface["state"], "error")
            self.assertEqual(surface["scanned"], 0)
            self.assertEqual(surface["risk_findings"], UNREADABLE_FOLDER)

    def test_linked_module_file_is_reported_without_following_the_link(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av0700_ss_") as td:
            vault = _make_vault(Path(td))
            target = Path(td) / "elsewhere.txt"
            target.write_text("x\n", encoding="utf-8")
            try:
                os.symlink(target, vault / "00-meta" / "scripts" / "json.py")
            except (OSError, NotImplementedError):
                self.skipTest("symbolic links cannot be created here")
            self.assertEqual(_scan(vault)["risk_findings"], [{"kind": "stdlib_shadow_module", "source": "json.py"}])

    def test_link_or_reparse_entry_named_like_a_module_file_is_reported(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av0700_ss_") as td:
            vault = _make_vault(Path(td))
            scripts = vault / "00-meta" / "scripts"
            (scripts / "json.py").mkdir()
            (scripts / "os.py").mkdir()
            resolved, _state = vault_policy_drift._check_safe_root(vault)
            self.assertEqual(vault_policy_drift._scan_stdlib_shadow_modules(resolved)["risk_findings"], [])
            real_lstat = os.lstat

            def lstat_with_links(path, *args, **kwargs):
                st = real_lstat(path, *args, **kwargs)
                name = os.path.basename(str(path))
                if name == "json.py":  # seen as a symbolic link
                    return types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_file_attributes=0)
                if name == "os.py":  # seen as a folder that is a reparse point, such as a junction
                    return types.SimpleNamespace(
                        st_mode=st.st_mode, st_file_attributes=vault_policy_drift._REPARSE_ATTR,
                    )
                return st

            with mock.patch.object(os, "lstat", side_effect=lstat_with_links):
                surface = vault_policy_drift._scan_stdlib_shadow_modules(resolved)
            self.assertEqual(surface["risk_findings"], [
                {"kind": "stdlib_shadow_module", "source": "json.py"},
                {"kind": "stdlib_shadow_module", "source": "os.py"},
            ])

    def test_linked_package_entry_is_reported_by_name_and_never_looked_into(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av0700_ss_") as td:
            vault = _make_vault(Path(td))
            scripts = vault / "00-meta" / "scripts"
            outside = Path(td) / "outside"  # a folder that is not below the vault root
            outside.mkdir()
            try:
                if os.name == "nt":
                    make_junction(scripts / "json", outside)
                else:
                    os.symlink(outside, scripts / "json", target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("folder links cannot be created here")
            (scripts / "os").mkdir()  # control: a plain package folder, reported by name in the same way
            (scripts / "os" / "__init__.py").write_text("", encoding="utf-8")
            resolved, _state = vault_policy_drift._check_safe_root(vault)
            for target_holds_init in (False, True):
                with self.subTest(target_holds_init=target_holds_init):
                    if target_holds_init:
                        (outside / "__init__.py").write_text("", encoding="utf-8")
                    # The link works: what the folder outside the vault holds is reachable through it.
                    self.assertEqual(os.path.exists(scripts / "json" / "__init__.py"), target_holds_init)
                    seen, surface = _scan_recording_lstat(resolved)
                    self.assertEqual(surface["risk_findings"], [
                        {"kind": "stdlib_shadow_module", "source": "json"},
                        {"kind": "stdlib_shadow_module", "source": "os"},
                    ])
                    self.assertIn("00-meta/scripts/json", seen)
                    self.assertIn("00-meta/scripts/os", seen)
                    below = ("00-meta/scripts/json/", "00-meta/scripts/os/")
                    self.assertEqual([path for path in seen if path.startswith(below)], [])
                    self.assertEqual([path for path in seen if "outside" in path], [])
            report = vault_policy_drift.diagnose_policy_drift(vault, plugin_root=REPO_ROOT)
            self.assertIn({"kind": "stdlib_shadow_module", "source": "json"}, _shadow_findings(report))

    def test_link_or_reparse_entry_named_like_a_package_is_reported_without_a_look_inside(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av0700_ss_") as td:
            vault = _make_vault(Path(td))
            scripts = vault / "00-meta" / "scripts"
            for name in ("json", "calendar", "os"):
                (scripts / name).mkdir()  # plain folders without __init__.py: each is reported by name
            resolved, _state = vault_policy_drift._check_safe_root(vault)
            expected = [{"kind": "stdlib_shadow_module", "source": name} for name in ("calendar", "json", "os")]
            below = ("00-meta/scripts/json/", "00-meta/scripts/calendar/", "00-meta/scripts/os/")
            seen, surface = _scan_recording_lstat(resolved)
            self.assertEqual(surface["risk_findings"], expected)
            self.assertEqual([path for path in seen if path.startswith(below)], [])
            real_lstat = os.lstat
            seen = []

            def lstat_with_links(path, *args, **kwargs):
                rel = _rel(path, resolved)
                seen.append(rel)
                st = real_lstat(path, *args, **kwargs)
                if rel == "00-meta/scripts/json":  # seen as a symbolic link
                    return types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_file_attributes=0)
                if rel == "00-meta/scripts/calendar":  # seen as a folder that is a reparse point, such as a junction
                    return types.SimpleNamespace(
                        st_mode=st.st_mode, st_file_attributes=vault_policy_drift._REPARSE_ATTR,
                    )
                return st

            with mock.patch.object(os, "lstat", side_effect=lstat_with_links):
                surface = vault_policy_drift._scan_stdlib_shadow_modules(resolved)
            self.assertEqual(surface["risk_findings"], expected)
            # Nothing below the two links or the plain folder is looked up.
            for name in ("json", "calendar", "os"):
                self.assertIn(f"00-meta/scripts/{name}", seen)
            self.assertEqual([path for path in seen if path.startswith(below)], [])

    def test_entry_that_cannot_be_examined_fails_closed_without_exception_text(self) -> None:
        cases = (
            ("module file", "json.py", "00-meta/scripts/json.py", False),
            ("package folder", "os", "00-meta/scripts/os", True),
            ("plain folder without __init__.py", "calendar", "00-meta/scripts/calendar", False),
        )
        for label, entry, refused, with_init in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory(prefix="av0700_ss_") as td:
                vault = _make_vault(Path(td))
                scripts = vault / "00-meta" / "scripts"
                if entry.endswith(".py"):
                    (scripts / entry).write_text("X = 1\n", encoding="utf-8")
                else:
                    (scripts / entry).mkdir()
                    if with_init:
                        (scripts / entry / "__init__.py").write_text("", encoding="utf-8")
                resolved, _state = vault_policy_drift._check_safe_root(vault)
                vault_policy_drift.record_policy_baseline(vault, plugin_root=REPO_ROOT)
                readable = vault_policy_drift._scan_stdlib_shadow_modules(resolved)
                self.assertEqual(readable["risk_findings"], [{"kind": "stdlib_shadow_module", "source": entry}])
                real_lstat = os.lstat
                refusals: list[str] = []

                def lstat_refusing(path, *args, **kwargs):
                    if _rel(path, resolved) == refused:
                        refusals.append(refused)
                        raise PermissionError("do-not-echo-this-text")
                    return real_lstat(path, *args, **kwargs)

                with mock.patch.object(os, "lstat", side_effect=lstat_refusing):
                    surface = vault_policy_drift._scan_stdlib_shadow_modules(resolved)
                    report = vault_policy_drift.diagnose_policy_drift(vault, plugin_root=REPO_ROOT)
                self.assertEqual(len(refusals), 2)  # once in the direct scan, once in the full audit
                self.assertEqual(surface["state"], "ok")
                self.assertEqual(surface["risk_findings"], [UNREADABLE_ENTRY])
                self.assertEqual(report["status"], "drift_detected")
                self.assertEqual(report["reason_code"], "stdlib_shadow_risk_detected")
                self.assertEqual(report["stdlib_shadow_risk_findings"], 1)
                self.assertEqual(report["drift_findings"], [UNREADABLE_ENTRY])
                self.assertNotIn("do-not-echo-this-text", json.dumps(surface) + json.dumps(report))


class StdlibShadowStatusTests(unittest.TestCase):
    """Status, reason code, exit code and text output."""

    def test_main_turns_clean_into_drift_detected_with_exit_code_1(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av0700_ss_") as td:
            vault = _make_vault(Path(td))
            common = ["--vault", str(vault), "--plugin-root", str(REPO_ROOT)]
            rc, out = _run_main(["record", *common])
            self.assertEqual(rc, 0, out)
            rc, out = _run_main(["check", *common, "--format", "json"])
            clean = json.loads(out)
            self.assertEqual((rc, clean["status"]), (0, "clean"))

            shadow = vault / "00-meta" / "scripts" / "json.py"
            shadow.write_text("X = 1\n", encoding="utf-8")
            rc, out = _run_main(["check", *common, "--format", "json"])
            drift = json.loads(out)
            self.assertEqual(rc, 1)
            self.assertEqual(drift["status"], "drift_detected")
            self.assertEqual(clean["stdlib_shadow_risk_findings"], 0)
            self.assertEqual(drift["reason_code"], "stdlib_shadow_risk_detected")
            self.assertEqual(drift["next_action"], "inspect_vault_scripts_folder_for_stdlib_module_names")
            self.assertEqual(drift["stdlib_shadow_risk_findings"], 1)
            self.assertEqual(drift["workspace_exec_risk_findings"], 1)
            self.assertEqual(drift["drift_findings"], [{"kind": "stdlib_shadow_module", "source": "json.py"}])
            self.assertTrue(drift["completeness_ledger"]["complete"])
            rc, out = _run_main(["check", *common, "--format", "text"])
            self.assertEqual(rc, 1)
            lines = out.splitlines()
            self.assertEqual(lines[0], "policy_drift: drift_detected (stdlib_shadow_risk_detected)")
            self.assertIn("policy_drift_stdlib_shadow_risks: 1", lines)
            self.assertIn("policy_drift_workspace_exec_risks: 1", lines)
            self.assertEqual(
                lines.index("policy_drift_stdlib_shadow_risks: 1"),
                lines.index("policy_drift_workspace_exec_risks: 1") + 1,
            )

            # The finding is live: a newly recorded baseline does not clear it.
            rc, out = _run_main(["record", *common])
            self.assertEqual(rc, 0, out)
            rc, out = _run_main(["check", *common, "--format", "json"])
            self.assertEqual((rc, json.loads(out)["status"]), (1, "drift_detected"))

            shadow.unlink()
            rc, out = _run_main(["check", *common, "--format", "json"])
            self.assertEqual((rc, json.loads(out)["status"]), (0, "clean"))
            rc, out = _run_main(["check", *common, "--format", "text"])
            self.assertEqual(rc, 0)
            self.assertIn("policy_drift_stdlib_shadow_risks: 0", out.splitlines())

    def test_without_a_baseline_the_finding_is_listed_and_the_status_stays_not_recorded(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av0700_ss_") as td:
            vault = _make_vault(Path(td))
            (vault / "00-meta" / "scripts" / "json.py").write_text("X = 1\n", encoding="utf-8")
            rc, out = _run_main(["check", "--vault", str(vault), "--plugin-root", str(REPO_ROOT)])
            report = json.loads(out)
            self.assertEqual((rc, report["status"]), (0, "not_recorded"))
            self.assertEqual(report["stdlib_shadow_risk_findings"], 1)
            self.assertEqual(report["live_security_findings"], [{"kind": "stdlib_shadow_module", "source": "json.py"}])
            self.assertEqual(report["drift_findings"], [])

    def test_existing_reason_codes_keep_their_precedence(self) -> None:
        keys = list(vault_policy_drift.WORKSPACE_EXEC_RELS) + [vault_policy_drift._WORKSPACE_ROOT_BINARIES_KEY]
        self.assertEqual(vault_policy_drift._STDLIB_SHADOW_KEY, SHADOW_KEY)
        self.assertEqual(sorted(keys + [SHADOW_KEY])[-1], SHADOW_KEY)
        with tempfile.TemporaryDirectory(prefix="av0700_ss_") as td:
            vault = _make_vault(Path(td))
            with mock.patch.dict(os.environ):
                os.environ.pop("CLAUDE_PLUGIN_ROOT", None)
                vault_policy_drift.record_policy_baseline(vault)  # a baseline without plugin hooks
                self.assertEqual(vault_policy_drift.diagnose_policy_drift(vault)["status"], "clean")
                (vault / "00-meta" / "scripts" / "json.py").write_text("X = 1\n", encoding="utf-8")
                alone = vault_policy_drift.diagnose_policy_drift(vault)
            self.assertEqual(alone["reason_code"], "stdlib_shadow_risk_detected")
            self.assertEqual(alone["hooks_untracked"], 0)

            # Plugin hooks that the baseline does not hold are untracked hook targets: that code stays.
            untracked = vault_policy_drift.diagnose_policy_drift(vault, plugin_root=REPO_ROOT)
            self.assertGreater(untracked["hooks_untracked"], 0)
            self.assertEqual(untracked["reason_code"], "untracked_hook_target")
            self.assertEqual(untracked["next_action"], "review_new_hooks_and_re_record_baseline")
            self.assertEqual(untracked["stdlib_shadow_risk_findings"], 1)

            # A finding of an earlier workspace-exec surface keeps its code and is listed first.
            (vault / ".yarnrc.yml").write_text("yarnPath: .yarn/releases/yarn.cjs\n", encoding="utf-8")
            both = vault_policy_drift.diagnose_policy_drift(vault, plugin_root=REPO_ROOT)
            self.assertEqual(both["reason_code"], "workspace_exec_risk_detected")
            self.assertEqual(both["next_action"], "inspect_workspace_git_and_autoload_exec_configs")
            self.assertEqual(both["workspace_exec_risk_findings"], 2)
            self.assertEqual(both["stdlib_shadow_risk_findings"], 1)
            kinds = [f["kind"] for f in both["drift_findings"]]
            self.assertLess(kinds.index("yarn_custom_path"), kinds.index("stdlib_shadow_module"))

    def test_text_lines_accept_a_report_without_the_count(self) -> None:
        lines = vault_policy_drift.text_lines({"status": "unavailable", "reason_code": "probe_failed"})
        self.assertIn("policy_drift_stdlib_shadow_risks: 0", lines)

    def test_doctor_view_carries_the_finding_and_keeps_its_exit_code(self) -> None:
        doctor = str(SCRIPTS_DIR / "vault_doctor.py")
        with tempfile.TemporaryDirectory(prefix="av0700_ss_") as td:
            vault = _make_vault(Path(td))
            vault_policy_drift.record_policy_baseline(vault, plugin_root=REPO_ROOT)
            (vault / "00-meta" / "scripts" / "json.py").write_text("X = 1\n", encoding="utf-8")

            def run(*extra: str) -> subprocess.CompletedProcess:
                return subprocess.run(
                    [sys.executable, doctor, "--vault", str(vault), *extra],
                    capture_output=True, text=True, encoding="utf-8", errors="replace",
                )

            plain = run("--format", "json")
            self.assertNotIn("policy_drift", json.loads(plain.stdout))
            with_view = run("--policy-drift", "--format", "json")
            self.assertEqual(with_view.returncode, plain.returncode, with_view.stderr)
            view = json.loads(with_view.stdout)["policy_drift"]
            self.assertEqual(view["status"], "drift_detected")
            self.assertEqual(view["reason_code"], "stdlib_shadow_risk_detected")
            self.assertEqual(view["stdlib_shadow_risk_findings"], 1)
            self.assertIn({"kind": "stdlib_shadow_module", "source": "json.py"}, view["drift_findings"])
            as_text = run("--policy-drift", "--format", "text")
            self.assertEqual(as_text.returncode, plain.returncode, as_text.stderr)
            self.assertIn("policy_drift_stdlib_shadow_risks: 1", as_text.stdout.splitlines())


if __name__ == "__main__":
    unittest.main()
