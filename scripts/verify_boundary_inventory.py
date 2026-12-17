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

Detects four runtime boundary categories (including star-imports, union-set
alias tracking resilient against dead-branch shadowing, ``builtins``/``__builtins__``,
``getattr`` on guarded modules, and executable calls inside type annotations):
  - ``network``      network/URL-fetch/socket/TLS/browser/asyncio-net/multiprocessing-conn
                     module imports or calls (must be 0 across runtime scope)
  - ``subprocess``   process spawning (``subprocess.*``, ``os.system``/``popen``/``exec*``/
                     ``spawn*``/``startfile``, ``nt.*``/``posix.*``, ``multiprocessing``
                     ``Process``/``Pool``/``get_context``, ``pty.spawn``/``fork``,
                     ``asyncio.create_subprocess_*``, ``_posixsubprocess``, ``_winapi``)
  - ``env``          process environment reads/writes (``os``/``nt``/``posix``
                     ``environ``/``getenv``/``putenv``/``unsetenv``)
  - ``dynamic_exec`` dynamic execution/import/FFI (``eval``, ``exec``, ``compile``,
                     ``__import__``, ``builtins.*``, ``importlib.import_module``/
                     ``__import__``/``util.spec_from_file_location``/``machinery.*``,
                     ``runpy.*``, ``ctypes``/``_ctypes``)

Verifies:
  1. Every detected ``(file, function, boundary)`` count matches ``ci/boundary-access.tsv``.
  2. Independent grand-total cross-check equals the sum of TSV counts.
  3. Zero ``network`` boundary hits exist in runtime scope.
  4. Zero ``unittest.TestCase`` / ``IsolatedAsyncioTestCase`` classes exist inside
     production runtime modules.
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
    "bounded-regex-worker",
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
    "multiprocessing.connection",
})
_NETWORK_PARENT_MEMBERS: dict[str, frozenset[str]] = {
    "urllib": frozenset({"request", "error"}),
    "http": frozenset({"client", "server"}),
    "xmlrpc": frozenset({"client", "server"}),
    "multiprocessing": frozenset({"connection"}),
}
_ASYNCIO_NETWORK_ATTRS = frozenset({
    "open_connection", "start_server", "open_unix_connection", "start_unix_server",
})
_ASYNCIO_SUBPROCESS_ATTRS = frozenset({
    "create_subprocess_exec", "create_subprocess_shell",
})
_SUBPROCESS_ATTRS = frozenset({
    "run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput",
})
_MP_SUBPROCESS_ATTRS = frozenset({"Process", "Pool", "get_context"})
_PTY_SUBPROCESS_ATTRS = frozenset({"spawn", "fork"})
_LOWLEVEL_SUBPROCESS_MODULES = frozenset({"_posixsubprocess", "_winapi"})
_OS_MODULES = frozenset({"os", "nt", "posix"})
_OS_SUBPROCESS_ATTRS = frozenset({
    "system", "popen", "startfile", "posix_spawn", "posix_spawnp",
    "execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe",
    "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv", "spawnve", "spawnvp", "spawnvpe",
})
_OS_ENV_ATTRS = frozenset({
    "environ", "environb", "getenv", "getenvb", "putenv", "unsetenv",
})
_DYNAMIC_BUILTINS = frozenset({"eval", "exec", "compile", "__import__"})
_IMPORTLIB_ATTRS = frozenset({"import_module", "__import__"})
_IMPORTLIB_UTIL_ATTRS = frozenset({"spec_from_file_location"})
_IMPORTLIB_MACHINERY_ATTRS = frozenset({"SourceFileLoader", "SourcelessFileLoader", "ExtensionFileLoader"})
_RUNPY_ATTRS = frozenset({"run_module", "run_path"})
_CTYPES_LOAD_ATTRS = frozenset({"CDLL", "WinDLL", "OleDLL", "PyDLL", "cdll", "windll", "dlopen"})
_DYNAMIC_MODULES = frozenset({"ctypes", "_ctypes"})
_GUARDED_GETATTR_MODULES = frozenset({
    "os", "nt", "posix", "subprocess", "multiprocessing", "pty", "asyncio",
    "importlib", "runpy", "ctypes", "_ctypes", "builtins", "__builtins__",
    "urllib", "http", "socket", "ssl",
})
_STAR_IMPORT_BOUNDARIES: dict[str, tuple[str, ...]] = {
    "subprocess": ("subprocess",),
    "multiprocessing": ("subprocess",),
    "pty": ("subprocess",),
    "asyncio": ("subprocess", "network"),
    "_posixsubprocess": ("subprocess",),
    "_winapi": ("subprocess",),
    "os": ("subprocess", "env"),
    "nt": ("subprocess", "env"),
    "posix": ("subprocess", "env"),
    "importlib": ("dynamic_exec",),
    "importlib.util": ("dynamic_exec",),
    "importlib.machinery": ("dynamic_exec",),
    "runpy": ("dynamic_exec",),
    "ctypes": ("dynamic_exec",),
    "_ctypes": ("dynamic_exec",),
    "builtins": ("dynamic_exec",),
}
_TESTCASE_NAMES = frozenset({"TestCase", "IsolatedAsyncioTestCase"})


class InventoryError(Exception):
    """Operational/input error that prevents a verdict (exit 2)."""


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise InventoryError("invalid_options")


def _is_symlink_or_reparse(st: os.stat_result) -> bool:
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _REPARSE_FLAG)


def _read_regular_bytes(path: Path, label: str) -> bytes:
    try:
        lst = os.lstat(path)
    except OSError as exc:
        raise InventoryError(f"{label}_unreadable") from exc
    if _is_symlink_or_reparse(lst):
        raise InventoryError(f"{label}_symlink_refused")
    if not stat.S_ISREG(lst.st_mode):
        raise InventoryError(f"{label}_not_regular_file")
    if lst.st_size > MAX_FILE_BYTES:
        raise InventoryError(f"{label}_too_large")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = -1
    try:
        fd = os.open(os.fspath(path), flags)
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise InventoryError(f"{label}_not_regular_file")
        if os.name != "nt" and (fst.st_ino != lst.st_ino or fst.st_dev != lst.st_dev):
            raise InventoryError(f"{label}_changed_during_read")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, MAX_FILE_BYTES - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_FILE_BYTES:
                raise InventoryError(f"{label}_too_large")
            chunks.append(chunk)
        if os.name == "nt" and _is_symlink_or_reparse(os.lstat(path)):
            raise InventoryError(f"{label}_symlink_refused")
        return b"".join(chunks)
    except InventoryError:
        raise
    except OSError as exc:
        raise InventoryError(f"{label}_unreadable") from exc
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def _is_network_module(name: str) -> bool:
    return name in _NETWORK_MODULES or any(name.startswith(mod + ".") for mod in _NETWORK_MODULES)


def _is_dynamic_module(name: str) -> bool:
    return name in _DYNAMIC_MODULES or any(name.startswith(mod + ".") for mod in _DYNAMIC_MODULES)


def _is_lowlevel_subprocess_module(name: str) -> bool:
    return name in _LOWLEVEL_SUBPROCESS_MODULES or any(
        name.startswith(mod + ".") for mod in _LOWLEVEL_SUBPROCESS_MODULES
    )


def _iter_runtime_files(repo: Path) -> list[Path]:
    try:
        repo_st = os.lstat(repo)
    except OSError as exc:
        raise InventoryError("invalid_repo") from exc
    if _is_symlink_or_reparse(repo_st) or not stat.S_ISDIR(repo_st.st_mode):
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


def _has_future_annotations(tree: ast.Module) -> bool:
    for stmt in tree.body:
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
            continue
        if isinstance(stmt, ast.ImportFrom) and stmt.module == "__future__":
            if any(alias.name == "annotations" for alias in stmt.names):
                return True
            continue
        break
    return False


def _classify_chain(chain: str, attr: str) -> str | None:
    root = chain.split(".", 1)[0]
    if root == "subprocess" and attr in _SUBPROCESS_ATTRS:
        return "subprocess"
    if root in _OS_MODULES and attr in _OS_SUBPROCESS_ATTRS:
        return "subprocess"
    if root in _OS_MODULES and attr in _OS_ENV_ATTRS:
        return "env"
    if root == "multiprocessing" and attr in _MP_SUBPROCESS_ATTRS:
        return "subprocess"
    if root == "pty" and attr in _PTY_SUBPROCESS_ATTRS:
        return "subprocess"
    if root == "asyncio" and attr in _ASYNCIO_SUBPROCESS_ATTRS:
        return "subprocess"
    if root == "asyncio" and attr in _ASYNCIO_NETWORK_ATTRS:
        return "network"
    if chain in ("importlib.import_module", "importlib.__import__"):
        return "dynamic_exec"
    if chain == "importlib.util.spec_from_file_location":
        return "dynamic_exec"
    if chain.startswith("importlib.machinery.") and attr in _IMPORTLIB_MACHINERY_ATTRS:
        return "dynamic_exec"
    if root == "runpy" and attr in _RUNPY_ATTRS:
        return "dynamic_exec"
    if root in ("ctypes", "_ctypes") and attr in _CTYPES_LOAD_ATTRS:
        return "dynamic_exec"
    if root in ("builtins", "__builtins__") and attr in _DYNAMIC_BUILTINS:
        return "dynamic_exec"
    if _is_network_module(chain):
        return "network"
    if _is_lowlevel_subprocess_module(chain):
        return "subprocess"
    return None


def _classify_from_symbol(mod: str, orig: str) -> str | None:
    if mod == "subprocess" and orig in _SUBPROCESS_ATTRS:
        return "subprocess"
    if mod in _OS_MODULES and orig in _OS_SUBPROCESS_ATTRS:
        return "subprocess"
    if mod in _OS_MODULES and orig in _OS_ENV_ATTRS:
        return "env"
    if mod == "multiprocessing" and orig in _MP_SUBPROCESS_ATTRS:
        return "subprocess"
    if mod == "pty" and orig in _PTY_SUBPROCESS_ATTRS:
        return "subprocess"
    if mod == "asyncio" and orig in _ASYNCIO_SUBPROCESS_ATTRS:
        return "subprocess"
    if mod == "asyncio" and orig in _ASYNCIO_NETWORK_ATTRS:
        return "network"
    if (
        (mod == "importlib" and orig in _IMPORTLIB_ATTRS)
        or (mod == "importlib.util" and orig in _IMPORTLIB_UTIL_ATTRS)
        or (mod == "importlib.machinery" and orig in _IMPORTLIB_MACHINERY_ATTRS)
        or (mod == "runpy" and orig in _RUNPY_ATTRS)
        or (mod in ("ctypes", "_ctypes") and orig in _CTYPES_LOAD_ATTRS)
        or (mod == "builtins" and orig in _DYNAMIC_BUILTINS)
    ):
        return "dynamic_exec"
    return None


def scan_python_source(source: str, rel_path: str) -> tuple[dict[tuple[str, str, str], int], list[str]]:
    """Statically scan one Python module via AST.

    Uses union-set import binding maps so dead-branch alias shadowing cannot hide
    a real boundary import. Passive type annotations are ignored when
    ``from __future__ import annotations`` is active; otherwise executable calls
    inside annotations are scanned.
    """
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError as exc:
        raise InventoryError(f"syntax_error:{rel_path}") from exc

    future_ann = _has_future_annotations(tree)
    counts: dict[tuple[str, str, str], int] = {}
    test_classes: list[str] = []

    def _bump(fn: str, boundary: str) -> None:
        key = (rel_path, fn, boundary)
        counts[key] = counts.get(key, 0) + 1

    def _collect_local_imports(
        body: list[ast.stmt],
        parent_mods: dict[str, set[str]],
        parent_froms: dict[str, set[tuple[str, str]]],
    ) -> tuple[dict[str, set[str]], dict[str, set[tuple[str, str]]]]:
        mods: dict[str, set[str]] = {k: set(v) for k, v in parent_mods.items()}
        froms: dict[str, set[tuple[str, str]]] = {k: set(v) for k, v in parent_froms.items()}
        stack: list[ast.AST] = list(body)
        while stack:
            node = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(node, ast.Import):
                for alias in node.names:
                    bound = alias.asname or alias.name.split(".", 1)[0]
                    target = alias.name if alias.asname else alias.name.split(".", 1)[0]
                    mods.setdefault(bound, set()).add(target)
            elif isinstance(node, ast.ImportFrom) and node.module:
                for alias in node.names:
                    if alias.name == "*":
                        continue
                    bound = alias.asname or alias.name
                    froms.setdefault(bound, set()).add((node.module, alias.name))
            else:
                stack.extend(ast.iter_child_nodes(node))
        return mods, froms

    def _resolve_chains(
        node: ast.AST,
        mods: dict[str, set[str]],
        froms: dict[str, set[tuple[str, str]]],
    ) -> list[str]:
        parts: list[str] = []
        cur = node
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if not isinstance(cur, ast.Name):
            return []
        tail = ".".join(reversed(parts))
        out: set[str] = set()
        name = cur.id
        for target in mods.get(name, set()):
            out.add(f"{target}.{tail}" if tail else target)
        for mod, orig in froms.get(name, set()):
            prefix = f"{mod}.{orig}"
            out.add(f"{prefix}.{tail}" if tail else prefix)
        if not out:
            out.add(f"{name}.{tail}" if tail else name)
        return sorted(out)

    def _is_testcase_base(
        base: ast.expr,
        mods: dict[str, set[str]],
        froms: dict[str, set[tuple[str, str]]],
    ) -> bool:
        for chain in _resolve_chains(base, mods, froms):
            leaf = chain.rsplit(".", 1)[-1]
            if leaf in _TESTCASE_NAMES:
                return True
        return False

    def _scan_annotation_calls(
        ann: ast.expr | None,
        fn: str,
        mods: dict[str, set[str]],
        froms: dict[str, set[tuple[str, str]]],
    ) -> None:
        if ann is None or future_ann:
            return
        stack: list[ast.AST] = [ann]
        while stack:
            sub = stack.pop()
            if isinstance(sub, ast.Call):
                _walk_expr_or_stmt(sub, fn, mods, froms)
            else:
                stack.extend(ast.iter_child_nodes(sub))

    def _check_getattr_call(
        node: ast.Call,
        fn: str,
        mods: dict[str, set[str]],
        froms: dict[str, set[tuple[str, str]]],
    ) -> None:
        if not node.args:
            return
        attr_name = (
            node.args[1].value
            if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant)
            and isinstance(node.args[1].value, str)
            else None
        )
        recorded: set[str] = set()
        for target in _resolve_chains(node.args[0], mods, froms):
            root = target.split(".", 1)[0]
            if root not in _GUARDED_GETATTR_MODULES:
                continue
            if root in ("urllib", "http", "socket", "ssl"):
                recorded.add("network")
            elif root == "subprocess" and (attr_name is None or attr_name in _SUBPROCESS_ATTRS):
                recorded.add("subprocess")
            elif root == "multiprocessing":
                if attr_name == "connection":
                    recorded.add("network")
                elif attr_name is None or attr_name in _MP_SUBPROCESS_ATTRS:
                    recorded.add("subprocess")
            elif root == "pty" and (attr_name is None or attr_name in _PTY_SUBPROCESS_ATTRS):
                recorded.add("subprocess")
            elif root == "asyncio":
                if attr_name in _ASYNCIO_NETWORK_ATTRS:
                    recorded.add("network")
                elif attr_name is None or attr_name in _ASYNCIO_SUBPROCESS_ATTRS:
                    recorded.add("subprocess")
            elif root in _OS_MODULES:
                if attr_name in _OS_ENV_ATTRS:
                    recorded.add("env")
                elif attr_name is None or attr_name in _OS_SUBPROCESS_ATTRS:
                    recorded.add("subprocess")
            elif root in ("builtins", "__builtins__"):
                if attr_name is None or attr_name in _DYNAMIC_BUILTINS or attr_name == "getattr":
                    recorded.add("dynamic_exec")
            elif root in ("importlib", "runpy", "ctypes", "_ctypes"):
                recorded.add("dynamic_exec")
        for boundary in sorted(recorded):
            _bump(fn, boundary)

    def _walk_expr_or_stmt(
        node: ast.AST,
        fn: str,
        mods: dict[str, set[str]],
        froms: dict[str, set[tuple[str, str]]],
    ) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            sub_fn = f"{fn}.{node.name}" if fn != "<module>" else node.name
            for dec in node.decorator_list:
                _walk_expr_or_stmt(dec, fn, mods, froms)
            for default in (*node.args.defaults, *(d for d in node.args.kw_defaults if d is not None)):
                _walk_expr_or_stmt(default, fn, mods, froms)
            for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
                _scan_annotation_calls(arg.annotation, fn, mods, froms)
            if node.args.vararg is not None:
                _scan_annotation_calls(node.args.vararg.annotation, fn, mods, froms)
            if node.args.kwarg is not None:
                _scan_annotation_calls(node.args.kwarg.annotation, fn, mods, froms)
            _scan_annotation_calls(node.returns, fn, mods, froms)
            sub_mods, sub_froms = _collect_local_imports(node.body, mods, froms)
            for stmt in node.body:
                _walk_expr_or_stmt(stmt, sub_fn, sub_mods, sub_froms)
            return

        if isinstance(node, ast.ClassDef):
            sub_fn = f"{fn}.{node.name}" if fn != "<module>" else node.name
            if any(_is_testcase_base(base, mods, froms) for base in node.bases):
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
            _scan_annotation_calls(node.annotation, fn, mods, froms)
            if node.value is not None:
                _walk_expr_or_stmt(node.value, fn, mods, froms)
            return

        if isinstance(node, ast.Import):
            for alias in node.names:
                if _is_network_module(alias.name):
                    _bump(fn, "network")
                elif _is_dynamic_module(alias.name):
                    _bump(fn, "dynamic_exec")
                elif _is_lowlevel_subprocess_module(alias.name):
                    _bump(fn, "subprocess")
            return

        if isinstance(node, ast.ImportFrom) and node.module:
            if _is_network_module(node.module):
                _bump(fn, "network")
                return
            if _is_dynamic_module(node.module):
                _bump(fn, "dynamic_exec")
                return
            if _is_lowlevel_subprocess_module(node.module):
                _bump(fn, "subprocess")
                return
            has_star = any(alias.name == "*" for alias in node.names)
            if has_star and node.module in _STAR_IMPORT_BOUNDARIES:
                for boundary in _STAR_IMPORT_BOUNDARIES[node.module]:
                    _bump(fn, boundary)
            members = _NETWORK_PARENT_MEMBERS.get(node.module)
            if members:
                for alias in node.names:
                    if alias.name in members or alias.name == "*":
                        _bump(fn, "network")
            return

        if isinstance(node, ast.Attribute):
            hit_boundaries: set[str] = set()
            for chain in _resolve_chains(node, mods, froms):
                found = _classify_chain(chain, node.attr)
                if found is not None:
                    hit_boundaries.add(found)
            if hit_boundaries:
                for boundary in sorted(hit_boundaries):
                    _bump(fn, boundary)
                return
            _walk_expr_or_stmt(node.value, fn, mods, froms)
            return

        if isinstance(node, ast.Call):
            func_chains = _resolve_chains(node.func, mods, froms)
            if any(c in ("getattr", "builtins.getattr", "__builtins__.getattr") for c in func_chains):
                _check_getattr_call(node, fn, mods, froms)
            for child in ast.iter_child_nodes(node):
                _walk_expr_or_stmt(child, fn, mods, froms)
            return

        if isinstance(node, ast.Name):
            if isinstance(node.ctx, ast.Load):
                hit_boundaries: set[str] = set()
                if node.id in _DYNAMIC_BUILTINS:
                    hit_boundaries.add("dynamic_exec")
                for mod, orig in froms.get(node.id, set()):
                    found = _classify_from_symbol(mod, orig)
                    if found is not None:
                        hit_boundaries.add(found)
                for boundary in sorted(hit_boundaries):
                    _bump(fn, boundary)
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

    # Pass raw Path objects (no .resolve()) so symlink guards in scan_repository / load_tsv act.
    repo = args.repo
    tsv_path = args.tsv if args.tsv is not None else (repo / DEFAULT_TSV_REL)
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
