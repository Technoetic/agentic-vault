#!/usr/bin/env python3
"""Closed-list AST boundary access inventory gate for runtime Python sources.

Adapted from the closed-list secret-access inventory pattern in
``pickle-com/credential-enclave`` (``egress/secret-access.tsv`` and
``scripts/secret-access.sh --check``, Apache-2.0); reimplemented cleanly using
Python's standard-library ``ast`` module with zero code execution of inspected
files and zero network calls.

Scans every production runtime module under:
  - ``skills/agentic-vault/scripts/*.py``
  - ``hooks/*.py``
  - ``assets/adapters/**/*.py``

Detects four runtime boundary categories:
  - ``network``      network/URL-fetch/socket/TLS/browser module imports or calls
                     (must be 0 across runtime scope)
  - ``subprocess``   process spawning (``subprocess.*``, ``os.system``, ``os.popen``,
                     ``os.exec*``, ``os.spawn*``, ``os.startfile``)
  - ``env``          process environment reads/writes (``os.environ``, ``os.getenv``,
                     ``os.putenv``, ``os.unsetenv``)
  - ``dynamic_exec`` dynamic execution/import/FFI (``eval``, ``exec``, ``compile``,
                     ``__import__``, ``importlib.import_module``,
                     ``importlib.util.spec_from_file_location``, ``runpy.*``,
                     ``ctypes``)

Verifies:
  1. Every detected ``(file, function, boundary)`` count matches ``ci/boundary-access.tsv``.
  2. Independent grand-total cross-check equals the sum of TSV counts.
  3. Zero ``network`` boundary hits exist in runtime scope.
  4. Zero ``unittest.TestCase`` classes exist inside production runtime modules.
  5. The TSV uses LF line endings, canonical sort order, positive integer counts,
     and only closed-enum ``use`` classifications.

Strict 3-way exit status:
  0  VERIFIED      exact inventory parity and zero network hits
  1  NOT_VERIFIED  unlisted access, count/total drift, invalid TSV, network hit, or
                   test class inside production runtime scope
  2  NO_VERDICT    usage error, unreadable/symlink/oversized/syntax-error input, or
                   any unexpected internal error (never masks a crash as exit 1)
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import stat
import sys
from pathlib import Path

SCHEMA = "agentic-vault/boundary-inventory/v1"
EXIT_VERIFIED = 0
EXIT_NOT_VERIFIED = 1
EXIT_NO_VERDICT = 2

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TSV_REL = "ci/boundary-access.tsv"
MAX_FILE_BYTES = 4 * 1024 * 1024
_REPARSE_FLAG = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)

TSV_HEADER = ("file", "function", "boundary", "count", "use", "note")
VALID_BOUNDARIES = frozenset({"network", "subprocess", "env", "dynamic_exec"})
VALID_USES = frozenset({
    "git-readonly",
    "git-commit",
    "host-cli-readonly",
    "ps-parser",
    "git-env-sanitize",
    "path-lookup",
    "host-config-resolve",
    "cloud-sync-detect",
    "lazy-sibling-import",
    "posix-atomic-ffi",
})

_NETWORK_MODULES = frozenset({
    "urllib.request",
    "urllib.error",
    "http.client",
    "http.server",
    "socket",
    "ssl",
    "ftplib",
    "smtplib",
    "imaplib",
    "poplib",
    "xmlrpc",
    "webbrowser",
    "socketserver",
})
_NETWORK_PARENT_MEMBERS: dict[str, frozenset[str]] = {
    "urllib": frozenset({"request", "error"}),
    "http": frozenset({"client", "server"}),
    "xmlrpc": frozenset({"client", "server"}),
}
_SUBPROCESS_ATTRS = frozenset({
    "run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput",
})
_OS_SUBPROCESS_ATTRS = frozenset({
    "system", "popen", "startfile", "posix_spawn", "posix_spawnp",
    "execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe",
    "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv", "spawnve", "spawnvp", "spawnvpe",
})
_OS_ENV_ATTRS = frozenset({
    "environ", "environb", "getenv", "getenvb", "putenv", "unsetenv",
})
_DYNAMIC_BUILTINS = frozenset({"eval", "exec", "compile", "__import__"})
_IMPORTLIB_ATTRS = frozenset({"import_module"})
_IMPORTLIB_UTIL_ATTRS = frozenset({"spec_from_file_location"})
_RUNPY_ATTRS = frozenset({"run_module", "run_path"})
_CTYPES_LOAD_ATTRS = frozenset({"CDLL", "WinDLL", "OleDLL", "PyDLL", "cdll", "windll"})
_DYNAMIC_MODULES = frozenset({"ctypes"})
_GUARDED_GETATTR_MODULES = frozenset({"os", "subprocess", "importlib", "runpy", "ctypes", "urllib", "http", "socket", "ssl"})


class InventoryError(Exception):
    """Operational/input error that prevents a verdict (exit 2)."""


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise InventoryError("invalid_options")


def _read_regular_bytes(path: Path, label: str) -> bytes:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise InventoryError(f"{label}_unreadable") from exc
    if stat.S_ISLNK(st.st_mode) or (getattr(st, "st_file_attributes", 0) & _REPARSE_FLAG):
        raise InventoryError(f"{label}_symlink_refused")
    if not stat.S_ISREG(st.st_mode):
        raise InventoryError(f"{label}_not_regular_file")
    if st.st_size > MAX_FILE_BYTES:
        raise InventoryError(f"{label}_too_large")
    try:
        return path.read_bytes()
    except OSError as exc:
        raise InventoryError(f"{label}_unreadable") from exc


def _is_network_module(name: str) -> bool:
    return name in _NETWORK_MODULES or any(name.startswith(mod + ".") for mod in _NETWORK_MODULES)


def _is_dynamic_module(name: str) -> bool:
    return name in _DYNAMIC_MODULES or any(name.startswith(mod + ".") for mod in _DYNAMIC_MODULES)


def _iter_runtime_files(repo: Path) -> list[Path]:
    if not repo.is_dir():
        raise InventoryError("invalid_repo")
    collected: list[Path] = []
    engine_dir = repo / "skills" / "agentic-vault" / "scripts"
    hooks_dir = repo / "hooks"
    adapters_dir = repo / "assets" / "adapters"
    if engine_dir.is_dir():
        collected.extend(sorted(engine_dir.glob("*.py")))
    if hooks_dir.is_dir():
        collected.extend(sorted(hooks_dir.glob("*.py")))
    if adapters_dir.is_dir():
        for dirpath, dirnames, filenames in os.walk(adapters_dir, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
            for fname in sorted(filenames):
                if fname.endswith(".py"):
                    collected.append(Path(dirpath) / fname)
    return sorted(collected, key=lambda p: p.relative_to(repo).as_posix())


def _is_unittest_testcase_base(base: ast.expr) -> bool:
    if isinstance(base, ast.Name) and base.id == "TestCase":
        return True
    if isinstance(base, ast.Attribute) and base.attr == "TestCase":
        return True
    return False


def scan_python_source(source: str, rel_path: str) -> tuple[dict[tuple[str, str, str], int], list[str]]:
    """Statically scan one Python module via AST.

    Returns ``({(file, function, boundary): count}, [test_class_names])``.
    Type annotations are ignored so type hints like ``process: subprocess.Popen``
    do not produce false positives, while runtime aliasing and dynamic ``getattr``
    on monitored modules are captured.
    """
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError as exc:
        raise InventoryError(f"syntax_error:{rel_path}") from exc

    counts: dict[tuple[str, str, str], int] = {}
    test_classes: list[str] = []

    def _bump(fn: str, boundary: str) -> None:
        key = (rel_path, fn, boundary)
        counts[key] = counts.get(key, 0) + 1

    def _collect_local_imports(
        body: list[ast.stmt],
        parent_mods: dict[str, str],
        parent_froms: dict[str, tuple[str, str]],
    ) -> tuple[dict[str, str], dict[str, tuple[str, str]]]:
        mods = dict(parent_mods)
        froms = dict(parent_froms)
        stack: list[ast.AST] = list(body)
        while stack:
            node = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(node, ast.Import):
                for alias in node.names:
                    bound = alias.asname or alias.name.split(".", 1)[0]
                    mods[bound] = alias.name if alias.asname else alias.name.split(".", 1)[0]
                    if alias.asname:
                        mods[alias.asname] = alias.name
            elif isinstance(node, ast.ImportFrom) and node.module:
                for alias in node.names:
                    froms[alias.asname or alias.name] = (node.module, alias.name)
            else:
                stack.extend(ast.iter_child_nodes(node))
        return mods, froms

    def _resolve_chain(node: ast.AST, mods: dict[str, str], froms: dict[str, tuple[str, str]]) -> str | None:
        parts: list[str] = []
        cur = node
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            name = cur.id
            if name in froms:
                mod, orig = froms[name]
                parts.append(orig)
                parts.append(mod)
            else:
                parts.append(mods.get(name, name))
            return ".".join(reversed(parts))
        return None

    def _walk_expr_or_stmt(
        node: ast.AST,
        fn: str,
        mods: dict[str, str],
        froms: dict[str, tuple[str, str]],
    ) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            sub_fn = f"{fn}.{node.name}" if fn != "<module>" else node.name
            # Scan decorators and defaults in enclosing scope, skip annotations.
            for dec in node.decorator_list:
                _walk_expr_or_stmt(dec, fn, mods, froms)
            for default in (*node.args.defaults, *(d for d in node.args.kw_defaults if d is not None)):
                _walk_expr_or_stmt(default, fn, mods, froms)
            sub_mods, sub_froms = _collect_local_imports(node.body, mods, froms)
            for stmt in node.body:
                _walk_expr_or_stmt(stmt, sub_fn, sub_mods, sub_froms)
            return

        if isinstance(node, ast.ClassDef):
            sub_fn = f"{fn}.{node.name}" if fn != "<module>" else node.name
            if any(_is_unittest_testcase_base(base) for base in node.bases):
                test_classes.append(sub_fn)
            for dec in node.decorator_list:
                _walk_expr_or_stmt(dec, fn, mods, froms)
            for base in node.bases:
                _walk_expr_or_stmt(base, fn, mods, froms)
            for kw in node.keywords:
                _walk_expr_or_stmt(kw.value, fn, mods, froms)
            sub_mods, sub_froms = _collect_local_imports(node.body, mods, froms)
            for stmt in node.body:
                _walk_expr_or_stmt(stmt, sub_fn, sub_mods, sub_froms)
            return

        if isinstance(node, ast.AnnAssign):
            _walk_expr_or_stmt(node.target, fn, mods, froms)
            if node.value is not None:
                _walk_expr_or_stmt(node.value, fn, mods, froms)
            return

        if isinstance(node, ast.Import):
            for alias in node.names:
                if _is_network_module(alias.name):
                    _bump(fn, "network")
                elif _is_dynamic_module(alias.name):
                    _bump(fn, "dynamic_exec")
            return

        if isinstance(node, ast.ImportFrom) and node.module:
            if _is_network_module(node.module):
                _bump(fn, "network")
            elif _is_dynamic_module(node.module):
                _bump(fn, "dynamic_exec")
            else:
                members = _NETWORK_PARENT_MEMBERS.get(node.module)
                if members:
                    for alias in node.names:
                        if alias.name in members or alias.name == "*":
                            _bump(fn, "network")
            return

        if isinstance(node, ast.Attribute):
            chain = _resolve_chain(node, mods, froms)
            if chain:
                if chain.startswith("subprocess.") and node.attr in _SUBPROCESS_ATTRS:
                    _bump(fn, "subprocess")
                    return
                if chain.startswith("os.") and node.attr in _OS_SUBPROCESS_ATTRS:
                    _bump(fn, "subprocess")
                    return
                if chain.startswith("os.") and node.attr in _OS_ENV_ATTRS:
                    _bump(fn, "env")
                    return
                if chain == "importlib.import_module":
                    _bump(fn, "dynamic_exec")
                    return
                if chain == "importlib.util.spec_from_file_location":
                    _bump(fn, "dynamic_exec")
                    return
                if chain.startswith("runpy.") and node.attr in _RUNPY_ATTRS:
                    _bump(fn, "dynamic_exec")
                    return
                if chain.startswith("ctypes.") and node.attr in _CTYPES_LOAD_ATTRS:
                    _bump(fn, "dynamic_exec")
                    return
                if _is_network_module(chain):
                    _bump(fn, "network")
                    return
            _walk_expr_or_stmt(node.value, fn, mods, froms)
            return

        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                fname = node.func.id
                if fname in _DYNAMIC_BUILTINS:
                    _bump(fn, "dynamic_exec")
                elif fname == "getattr" and node.args:
                    target = _resolve_chain(node.args[0], mods, froms)
                    if target in _GUARDED_GETATTR_MODULES:
                        attr_name = (
                            node.args[1].value
                            if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant)
                            and isinstance(node.args[1].value, str)
                            else None
                        )
                        if target in ("urllib", "http", "socket", "ssl"):
                            _bump(fn, "network")
                        elif target == "subprocess" and (attr_name is None or attr_name in _SUBPROCESS_ATTRS):
                            _bump(fn, "subprocess")
                        elif target == "os":
                            if attr_name in _OS_ENV_ATTRS:
                                _bump(fn, "env")
                            elif attr_name is None or attr_name in _OS_SUBPROCESS_ATTRS:
                                _bump(fn, "subprocess")
                        elif target in ("importlib", "runpy", "ctypes"):
                            _bump(fn, "dynamic_exec")
                elif fname in froms:
                    mod, orig = froms[fname]
                    if (mod == "subprocess" and orig in _SUBPROCESS_ATTRS) or (
                        mod == "os" and orig in _OS_SUBPROCESS_ATTRS
                    ):
                        _bump(fn, "subprocess")
                    elif mod == "os" and orig in _OS_ENV_ATTRS:
                        _bump(fn, "env")
                    elif (mod == "importlib" and orig in _IMPORTLIB_ATTRS) or (
                        mod == "importlib.util" and orig in _IMPORTLIB_UTIL_ATTRS
                    ) or (mod == "runpy" and orig in _RUNPY_ATTRS):
                        _bump(fn, "dynamic_exec")
            for child in ast.iter_child_nodes(node):
                if child is node.func and isinstance(child, ast.Name) and child.id in froms:
                    # Already accounted for above if it was an imported boundary function.
                    continue
                _walk_expr_or_stmt(child, fn, mods, froms)
            return

        if isinstance(node, ast.Name) and node.id in froms:
            mod, orig = froms[node.id]
            if mod == "os" and orig in _OS_ENV_ATTRS:
                _bump(fn, "env")
            elif (mod == "subprocess" and orig in _SUBPROCESS_ATTRS) or (
                mod == "os" and orig in _OS_SUBPROCESS_ATTRS
            ):
                _bump(fn, "subprocess")
            elif (mod == "importlib" and orig in _IMPORTLIB_ATTRS) or (
                mod == "importlib.util" and orig in _IMPORTLIB_UTIL_ATTRS
            ) or (mod == "runpy" and orig in _RUNPY_ATTRS):
                _bump(fn, "dynamic_exec")
            return

        for child in ast.iter_child_nodes(node):
            _walk_expr_or_stmt(child, fn, mods, froms)

    top_mods, top_froms = _collect_local_imports(tree.body, {}, {})
    for stmt in tree.body:
        _walk_expr_or_stmt(stmt, "<module>", top_mods, top_froms)
    return counts, test_classes


def scan_repository(repo: Path) -> dict:
    files = _iter_runtime_files(repo)
    actual: dict[tuple[str, str, str], int] = {}
    test_classes: list[dict[str, str]] = []
    for path in files:
        rel = path.relative_to(repo).as_posix()
        raw = _read_regular_bytes(path, f"source:{rel}")
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise InventoryError(f"non_utf8:{rel}") from exc
        file_counts, found_tests = scan_python_source(text, rel)
        for key, count in file_counts.items():
            actual[key] = actual.get(key, 0) + count
        for cls_name in found_tests:
            test_classes.append({"file": rel, "class": cls_name})
    return {
        "files_scanned": len(files),
        "actual": actual,
        "total_hits": sum(actual.values()),
        "network_hits": sum(v for (_, _, b), v in actual.items() if b == "network"),
        "test_classes_in_runtime": test_classes,
    }


def load_tsv(tsv_path: Path) -> tuple[dict[tuple[str, str, str], dict], list[str]]:
    raw = _read_regular_bytes(tsv_path, "tsv")
    problems: list[str] = []
    if b"\r" in raw:
        problems.append("tsv_has_crlf")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InventoryError("tsv_non_utf8") from exc
    lines = text.splitlines()
    if not lines:
        problems.append("tsv_empty")
        return {}, problems
    header = tuple(lines[0].split("\t"))
    if header != TSV_HEADER:
        problems.append("tsv_invalid_header")
        return {}, problems
    rows: dict[tuple[str, str, str], dict] = {}
    keys_in_order: list[tuple[str, str, str]] = []
    for lineno, line in enumerate(lines[1:], 2):
        if not line or line.startswith("#"):
            problems.append(f"tsv_blank_or_comment_line:{lineno}")
            continue
        cols = line.split("\t")
        if len(cols) != 6:
            problems.append(f"tsv_wrong_column_count:{lineno}")
            continue
        rel_file, fn_name, boundary, count_str, use_cat, note = cols
        if not rel_file or not fn_name or not note.strip() or note.strip().upper() == "TBD":
            problems.append(f"tsv_empty_or_tbd_field:{lineno}")
        if boundary not in VALID_BOUNDARIES:
            problems.append(f"tsv_invalid_boundary:{lineno}:{boundary}")
        if use_cat not in VALID_USES:
            problems.append(f"tsv_invalid_use:{lineno}:{use_cat}")
        if not count_str.isdigit() or int(count_str) <= 0:
            problems.append(f"tsv_invalid_count:{lineno}:{count_str}")
            continue
        key = (rel_file, fn_name, boundary)
        if key in rows:
            problems.append(f"tsv_duplicate_key:{lineno}:{rel_file}:{fn_name}:{boundary}")
            continue
        keys_in_order.append(key)
        rows[key] = {"count": int(count_str), "use": use_cat, "note": note}
    if keys_in_order != sorted(keys_in_order):
        problems.append("tsv_not_canonically_sorted")
    return rows, problems


def check_inventory(repo: Path, tsv_path: Path) -> tuple[dict, int]:
    scan = scan_repository(repo)
    declared, tsv_problems = load_tsv(tsv_path)
    actual: dict[tuple[str, str, str], int] = scan["actual"]

    unlisted = [
        {"file": k[0], "function": k[1], "boundary": k[2], "actual_count": actual[k]}
        for k in sorted(set(actual) - set(declared))
    ]
    stale = [
        {"file": k[0], "function": k[1], "boundary": k[2], "declared_count": declared[k]["count"]}
        for k in sorted(set(declared) - set(actual))
    ]
    count_mismatches = [
        {
            "file": k[0],
            "function": k[1],
            "boundary": k[2],
            "declared_count": declared[k]["count"],
            "actual_count": actual[k],
        }
        for k in sorted(set(actual) & set(declared))
        if actual[k] != declared[k]["count"]
    ]
    declared_total = sum(row["count"] for row in declared.values())
    actual_total = scan["total_hits"]
    totals_match = declared_total == actual_total
    network_zero = scan["network_hits"] == 0
    no_test_classes = len(scan["test_classes_in_runtime"]) == 0

    ok = (
        not tsv_problems
        and not unlisted
        and not stale
        and not count_mismatches
        and totals_match
        and network_zero
        and no_test_classes
    )
    verdict = "VERIFIED" if ok else "NOT_VERIFIED"
    exit_code = EXIT_VERIFIED if ok else EXIT_NOT_VERIFIED
    report = {
        "schema": SCHEMA,
        "verdict": verdict,
        "exit_code": exit_code,
        "files_scanned": scan["files_scanned"],
        "declared_rows": len(declared),
        "actual_rows": len(actual),
        "declared_total": declared_total,
        "actual_total": actual_total,
        "totals_match": totals_match,
        "network_hits": scan["network_hits"],
        "test_classes_in_runtime": scan["test_classes_in_runtime"],
        "tsv_problems": tsv_problems,
        "unlisted": unlisted,
        "stale": stale,
        "count_mismatches": count_mismatches,
    }
    return report, exit_code


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    parser = _Parser(description="Closed-list AST boundary access inventory check (0/1/2).")
    parser.add_argument("--repo", type=Path, default=REPO_ROOT, help="Repository root to scan.")
    parser.add_argument("--tsv", type=Path, default=None, help="Path to boundary-access.tsv.")
    parser.add_argument("--check", action="store_true", help="Verify repository matches the closed TSV inventory.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    args = parser.parse_args(argv)

    repo = args.repo.resolve()
    tsv_path = args.tsv.resolve() if args.tsv is not None else (repo / DEFAULT_TSV_REL)
    report, exit_code = check_inventory(repo, tsv_path)
    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(
            f"Verdict: {report['verdict']} "
            f"(files={report['files_scanned']}, rows={report['actual_rows']}, "
            f"total_hits={report['actual_total']}, network_hits={report['network_hits']})"
        )
        for problem in report["tsv_problems"]:
            print(f"  [TSV] {problem}")
        for item in report["unlisted"]:
            print(f"  [UNLISTED] {item['file']} {item['function']} {item['boundary']} ({item['actual_count']})")
        for item in report["stale"]:
            print(f"  [STALE] {item['file']} {item['function']} {item['boundary']} ({item['declared_count']})")
        for item in report["count_mismatches"]:
            print(
                f"  [COUNT] {item['file']} {item['function']} {item['boundary']} "
                f"declared={item['declared_count']} actual={item['actual_count']}"
            )
    return exit_code


def run(argv: list[str] | None = None) -> int:
    """Wrap main so any input/operational or unexpected error exits 2 (NO_VERDICT)."""
    try:
        return main(argv)
    except InventoryError as exc:
        print(json.dumps({"schema": SCHEMA, "verdict": "NO_VERDICT", "exit_code": EXIT_NO_VERDICT,
                          "error": str(exc)}, ensure_ascii=False, sort_keys=True))
        return EXIT_NO_VERDICT
    except SystemExit as exc:
        code = exc.code
        return code if isinstance(code, int) else EXIT_NO_VERDICT
    except Exception as exc:  # noqa: BLE001 - unexpected crash must exit 2 (NO_VERDICT), never 1
        print(json.dumps({"schema": SCHEMA, "verdict": "NO_VERDICT", "exit_code": EXIT_NO_VERDICT,
                          "error": f"unexpected:{type(exc).__name__}"}, ensure_ascii=False, sort_keys=True))
        return EXIT_NO_VERDICT


if __name__ == "__main__":
    raise SystemExit(run())
