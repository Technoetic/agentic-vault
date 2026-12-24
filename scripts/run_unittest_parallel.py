#!/usr/bin/env python3
"""Run all unittest modules in tests/ in parallel worker subprocesses (stdlib-only).

Why this exists:
    A single-process ``python -m unittest discover -s tests`` run grew past
    55 minutes on ``windows-latest / Python 3.10`` (approaching the 60-minute
    job limit). Running each ``tests/test_*.py`` module in its own isolated
    Python subprocess across a bounded worker pool preserves unittest semantics
    and fail-closed exit codes while keeping CI runs well inside the timeout.

    Running modules as ``python -m unittest tests.<module>`` also ensures the
    ``tests`` package (including Windows extended-length cleanup in
    ``tests/__init__.py``) is always imported in every worker process.

Usage:
    python scripts/run_unittest_parallel.py [--workers N] [--list] [--modules M ...]
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
TESTS_DIR = ROOT / "tests"
SCHEMA = "agentic-vault/unittest-parallel/v1"
MANIFEST_SCHEMA = "agentic-vault/test-manifest/v1"
ENV_GUARD_MODULE = "test_000_environment"
RAN_RE = re.compile(r"^Ran (\d+) tests? in ([0-9.]+)s$", re.MULTILINE)
SKIPPED_RE = re.compile(r"\bskipped=(\d+)\b")
DEFAULT_WORKERS = 4
MAX_MANIFEST_BYTES = 2 * 1024 * 1024
_REPARSE_FLAG = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


_MANIFEST_TOP_KEYS = frozenset({
    "schema",
    "required_modules",
    "excluded_modules",
    "allow_skip_modules",
})
_ALLOW_SKIP_ENTRY_KEYS = frozenset({"reason", "allow_all_skipped"})


class ManifestError(ValueError):
    """Malformed, unreadable, or unsafe test manifest (exit 2)."""


def _is_symlink_or_reparse(st: os.stat_result) -> bool:
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _REPARSE_FLAG)


def _has_symlink_or_reparse_in_chain(path: Path) -> bool:
    tmp = Path(tempfile.gettempdir())
    stop_roots: set[Path] = {ROOT, tmp}
    for base in (ROOT, tmp):
        try:
            stop_roots.add(base.resolve())
        except OSError:
            pass
    cur = path
    visited: set[Path] = set()
    while True:
        if cur in stop_roots or cur in visited:
            return False
        visited.add(cur)
        if os.path.lexists(cur):
            try:
                st = os.lstat(cur)
            except OSError:
                return True
            if _is_symlink_or_reparse(st):
                return True
        parent = cur.parent
        if parent == cur:
            return False
        cur = parent


def _loads_strict_json(raw: str) -> Any:
    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ManifestError(f"duplicate_json_key:{k}")
            out[k] = v
        return out

    def _no_const(tok: str) -> Any:
        raise ManifestError(f"non_finite_constant:{tok}")

    try:
        return json.loads(raw, object_pairs_hook=_no_dups, parse_constant=_no_const)
    except ManifestError:
        raise
    except (ValueError, RecursionError) as exc:
        raise ManifestError("invalid_manifest_json") from exc


def load_test_manifest(path: Path) -> dict[str, Any]:
    """Read and validate the schema shape of a test coverage manifest (fail closed)."""
    if _has_symlink_or_reparse_in_chain(path):
        raise ManifestError("manifest_symlink_refused")
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ManifestError("manifest_unreadable") from exc
    if _is_symlink_or_reparse(st):
        raise ManifestError("manifest_symlink_refused")
    if not stat.S_ISREG(st.st_mode):
        raise ManifestError("manifest_not_regular_file")
    if st.st_size > MAX_MANIFEST_BYTES:
        raise ManifestError("manifest_too_large")
    try:
        raw = path.read_bytes().decode("utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise ManifestError("manifest_unreadable") from exc
    obj = _loads_strict_json(raw)
    if not isinstance(obj, dict) or obj.get("schema") != MANIFEST_SCHEMA:
        raise ManifestError("invalid_manifest_schema")
    if set(obj.keys()) - _MANIFEST_TOP_KEYS:
        raise ManifestError("unknown_manifest_keys")
    required = obj.get("required_modules")
    excluded = obj.get("excluded_modules")
    allow_skip = obj.get("allow_skip_modules")
    if not isinstance(required, list) or not all(isinstance(x, str) and x.strip() for x in required):
        raise ManifestError("invalid_required_modules")
    if not isinstance(excluded, dict) or not all(
        isinstance(k, str) and k.strip() and isinstance(v, str) and v.strip()
        for k, v in excluded.items()
    ):
        raise ManifestError("invalid_excluded_modules")
    if not isinstance(allow_skip, dict):
        raise ManifestError("invalid_allow_skip_modules")
    for k, entry in allow_skip.items():
        if not isinstance(k, str) or not k.strip() or not isinstance(entry, dict):
            raise ManifestError("invalid_allow_skip_modules")
        if set(entry.keys()) - _ALLOW_SKIP_ENTRY_KEYS:
            raise ManifestError("invalid_allow_skip_modules")
        reason = entry.get("reason")
        allow_all = entry.get("allow_all_skipped", False)
        if not isinstance(reason, str) or not reason.strip() or type(allow_all) is not bool:
            raise ManifestError("invalid_allow_skip_modules")
    return obj


def validate_test_manifest(
    manifest: dict[str, Any],
    discovered_modules: list[str],
) -> dict[str, Any]:
    """Static check ensuring every tests/test_*.py module is accounted for and non-stale.

    Adapted from the pre-merge manifest coverage and silent-skip check in
    ``bsafdi/axionMultiPhysics`` (``scripts/premerge_tests.py``, BSD-3-Clause).
    """
    discovered_set = set(discovered_modules)
    req_list: list[str] = list(manifest["required_modules"])
    excluded_map: dict[str, str] = dict(manifest["excluded_modules"])
    allow_skip_map: dict[str, dict[str, Any]] = dict(manifest["allow_skip_modules"])

    seen: set[str] = set()
    duplicates: list[str] = []
    for mod in req_list:
        if mod in seen:
            duplicates.append(mod)
        seen.add(mod)

    req_set = set(req_list)
    excl_set = set(excluded_map)
    allow_set = set(allow_skip_map)

    overlap = sorted(req_set & excl_set)
    missing_required = sorted(req_set - discovered_set)
    missing_excluded = sorted(excl_set - discovered_set)
    missing_allow_skip = sorted(allow_set - discovered_set)
    orphan_allow_skip = sorted(allow_set - req_set)
    unlisted_modules = sorted(discovered_set - (req_set | excl_set))
    guard_issues: list[str] = []
    if ENV_GUARD_MODULE in discovered_set:
        if ENV_GUARD_MODULE not in req_set:
            guard_issues.append("env_guard_not_required")
        if ENV_GUARD_MODULE in allow_set:
            guard_issues.append("env_guard_cannot_allow_skip")

    ok = not (
        duplicates
        or overlap
        or missing_required
        or missing_excluded
        or missing_allow_skip
        or orphan_allow_skip
        or unlisted_modules
        or guard_issues
    )
    return {
        "schema": SCHEMA,
        "mode": "check_manifest",
        "ok": ok,
        "discovered_count": len(discovered_modules),
        "required_count": len(req_set),
        "excluded_count": len(excl_set),
        "allow_skip_count": len(allow_set),
        "zero_skip_enforced_count": len(req_set - allow_set),
        "duplicates": sorted(set(duplicates)),
        "overlap": overlap,
        "missing_required": missing_required,
        "missing_excluded": missing_excluded,
        "missing_allow_skip": missing_allow_skip,
        "orphan_allow_skip": orphan_allow_skip,
        "unlisted_modules": unlisted_modules,
        "guard_issues": guard_issues,
    }


def evaluate_skip_violations(
    results: list[dict[str, object]],
    *,
    allow_skip_modules: dict[str, dict[str, Any]],
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    """Return (unexpected_skip_modules, zero_coverage_modules) for --fail-on-skip."""
    unexpected: list[dict[str, object]] = []
    zero_cov: list[dict[str, object]] = []
    for res in sorted(results, key=lambda r: str(r["module"])):
        mod = str(res["module"])
        ran = int(res["ran"])
        skipped = int(res["skipped"])
        rule = allow_skip_modules.get(mod)
        allow_all = bool(rule.get("allow_all_skipped", False)) if rule else False
        # Empty test module (0 tests discovered and 0 skipped) is always a coverage failure.
        if ran == 0 and skipped == 0:
            zero_cov.append({"module": mod, "ran": ran, "skipped": skipped})
            continue
        if (ran == 0 and skipped > 0) or (ran > 0 and skipped >= ran):
            if not allow_all:
                zero_cov.append({"module": mod, "ran": ran, "skipped": skipped})
            continue
        if skipped > 0 and rule is None:
            unexpected.append({"module": mod, "ran": ran, "skipped": skipped})
    return unexpected, zero_cov


def discover_modules(tests_dir: Path = TESTS_DIR) -> list[str]:
    """Return all tests/test_*.py module stems in deterministic order."""
    return sorted(
        path.stem
        for path in tests_dir.glob("test_*.py")
        if path.is_file()
    )


def schedule_order(modules: list[str], tests_dir: Path = TESTS_DIR) -> list[str]:
    """Place heavier modules first so long subprocess-heavy suites start at t=0."""
    def sort_key(stem: str) -> tuple[int, str]:
        path = tests_dir / f"{stem}.py"
        try:
            size = path.stat().st_size
        except OSError:
            size = 0
        return (-size, stem)

    return sorted(modules, key=sort_key)


def _parse_counts(stderr: str) -> tuple[int, int, bool]:
    ran_matches = list(RAN_RE.finditer(stderr))
    if not ran_matches:
        return 0, 0, False
    last = ran_matches[-1]
    ran = int(last.group(1))
    tail = stderr[last.end():]
    skip_match = SKIPPED_RE.search(tail)
    skipped = int(skip_match.group(1)) if skip_match else 0
    return ran, skipped, True


def run_module(
    module: str,
    *,
    cwd: Path = ROOT,
    env: dict[str, str] | None = None,
    timeout: int | None = None,
) -> dict[str, object]:
    """Execute one ``tests.<module>`` in a clean child interpreter."""
    started = time.monotonic()
    flags = subprocess._args_from_interpreter_flags()
    cmd = [sys.executable, *flags, "-m", "unittest", f"tests.{module}"]
    child_env = dict(os.environ if env is None else env)
    child_env.setdefault("PYTHONUTF8", "1")
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            env=child_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed = round(time.monotonic() - started, 2)
        return {
            "module": module,
            "returncode": 124,
            "ran": 0,
            "skipped": 0,
            "parsed": False,
            "elapsed_s": elapsed,
            "stdout": "",
            "stderr": f"TIMEOUT after {timeout}s: {exc}",
            "ok": False,
        }
    elapsed = round(time.monotonic() - started, 2)
    ran, skipped, parsed = _parse_counts(proc.stderr)
    ok = proc.returncode == 0 and parsed
    return {
        "module": module,
        "returncode": proc.returncode,
        "ran": ran,
        "skipped": skipped,
        "parsed": parsed,
        "elapsed_s": elapsed,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "ok": ok,
    }


def _print_result_line(res: dict[str, object]) -> None:
    status = "OK" if res["ok"] else f"FAIL(rc={res['returncode']})"
    skip_note = f", skipped={res['skipped']}" if res["skipped"] else ""
    print(
        f"[{status}] tests.{res['module']}: {res['ran']} tests{skip_note} ({res['elapsed_s']:.2f}s)",
        flush=True,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run agentic-vault unittest modules in parallel worker subprocesses."
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=DEFAULT_WORKERS,
        metavar="N",
        help=f"maximum parallel worker subprocesses (default: {DEFAULT_WORKERS})",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=None,
        metavar="SECONDS",
        help="optional per-module timeout in seconds",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="print discovered test modules and exit without running them",
    )
    parser.add_argument(
        "--modules",
        nargs="+",
        metavar="MODULE",
        help="explicit module stems (without 'tests.' prefix) to run instead of all discovered modules",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        metavar="PATH",
        help="optional test coverage manifest JSON (agentic-vault/test-manifest/v1)",
    )
    parser.add_argument(
        "--check-manifest",
        action="store_true",
        help="statically validate --manifest against tests/test_*.py without running tests",
    )
    parser.add_argument(
        "--fail-on-skip",
        action="store_true",
        help="fail closed (exit 1) when an unlisted module skips tests or any required module runs zero active tests",
    )
    parser.add_argument(
        "--allow-skip-module",
        action="append",
        default=None,
        metavar="MODULE",
        help="repeatable module stem permitted to have partial skips under --fail-on-skip",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="emit structured JSON summary (agentic-vault/unittest-parallel/v1)",
    )
    args = parser.parse_args(argv)
    if args.workers < 1:
        parser.error("--workers must be >= 1")
    if args.timeout is not None and args.timeout < 1:
        parser.error("--timeout must be >= 1")
    if args.check_manifest and args.manifest is None:
        parser.error("--check-manifest requires --manifest")

    discovered = discover_modules()

    def _emit_cli_error(code: str, message: str) -> int:
        if args.as_json:
            print(json.dumps({"schema": SCHEMA, "ok": False, "error": code}, ensure_ascii=False))
        else:
            print(f"run_unittest_parallel: {message}", file=sys.stderr)
        return 2

    # Validate explicit CLI module arguments before any early-exit mode (--check-manifest/--list).
    for mod in args.allow_skip_module or ():
        if mod not in discovered:
            return _emit_cli_error("unknown_allow_skip_module", f"unknown --allow-skip-module: {mod}")
        if mod == ENV_GUARD_MODULE:
            return _emit_cli_error("env_guard_cannot_allow_skip", f"--allow-skip-module cannot allow {ENV_GUARD_MODULE}")

    if args.modules is not None:
        unknown = [m for m in args.modules if m not in discovered]
        if unknown:
            return _emit_cli_error("unknown_test_modules", f"unknown test module(s): {', '.join(unknown)}")

    manifest_obj: dict[str, Any] | None = None
    allow_skip_map: dict[str, dict[str, Any]] = {}
    if args.manifest is not None:
        try:
            manifest_obj = load_test_manifest(args.manifest)
        except ManifestError as exc:
            return _emit_cli_error(str(exc), f"manifest error: {exc}")
        check_report = validate_test_manifest(manifest_obj, discovered)
        if args.check_manifest:
            if args.as_json:
                print(json.dumps(check_report, ensure_ascii=False, indent=2, sort_keys=True))
            else:
                status = "OK" if check_report["ok"] else "FAILED"
                print(
                    f"[{status}] manifest check: discovered={check_report['discovered_count']}, "
                    f"required={check_report['required_count']}, excluded={check_report['excluded_count']}, "
                    f"zero_skip_enforced={check_report['zero_skip_enforced_count']}, "
                    f"unlisted={len(check_report['unlisted_modules'])}"
                )
            return 0 if check_report["ok"] else 1
        if not check_report["ok"]:
            if args.as_json:
                print(json.dumps(check_report, ensure_ascii=False, indent=2, sort_keys=True))
            else:
                print(
                    f"run_unittest_parallel: manifest coverage check failed "
                    f"(unlisted={check_report['unlisted_modules']}, "
                    f"missing_required={check_report['missing_required']})",
                    file=sys.stderr,
                )
            return 1
        allow_skip_map.update(manifest_obj["allow_skip_modules"])

    for mod in args.allow_skip_module or ():
        allow_skip_map.setdefault(mod, {"reason": "cli_override", "allow_all_skipped": False})

    if args.modules is not None:
        selected = list(dict.fromkeys(args.modules))
    elif manifest_obj is not None:
        selected = list(manifest_obj["required_modules"])
    else:
        selected = discovered

    if args.list:
        if args.as_json:
            print(
                json.dumps(
                    {
                        "schema": SCHEMA,
                        "mode": "list",
                        "ok": True,
                        "count": len(selected),
                        "modules": selected,
                    },
                    ensure_ascii=False,
                    indent=2,
                    sort_keys=True,
                )
            )
        else:
            for mod in selected:
                print(mod)
        return 0

    if not selected:
        print("run_unittest_parallel: no test modules found", file=sys.stderr)
        return 1

    wall_start = time.monotonic()
    results: list[dict[str, object]] = []

    # Run the environment/long-TEMP guard first so a misconfigured run fails immediately.
    remaining = list(selected)
    if ENV_GUARD_MODULE in remaining:
        remaining.remove(ENV_GUARD_MODULE)
        guard_res = run_module(ENV_GUARD_MODULE, timeout=args.timeout)
        results.append(guard_res)
        if not args.as_json:
            _print_result_line(guard_res)
        if not guard_res["ok"]:
            if args.as_json:
                print(
                    json.dumps(
                        {
                            "schema": SCHEMA,
                            "mode": "run",
                            "ok": False,
                            "total_tests": int(guard_res["ran"]),
                            "total_modules": 1,
                            "total_skipped": int(guard_res["skipped"]),
                            "failed_modules": [ENV_GUARD_MODULE],
                            "unexpected_skip_modules": [],
                            "zero_coverage_modules": [],
                            "wall_elapsed_s": round(time.monotonic() - wall_start, 2),
                        },
                        ensure_ascii=False,
                        indent=2,
                        sort_keys=True,
                    )
                )
                return 1
            if guard_res["stdout"]:
                print(guard_res["stdout"], file=sys.stderr)
            if guard_res["stderr"]:
                print(guard_res["stderr"], file=sys.stderr)
            print(
                f"FAILED: guard module tests.{ENV_GUARD_MODULE} failed (rc={guard_res['returncode']})",
                file=sys.stderr,
            )
            return 1

    ordered = schedule_order(remaining)
    worker_count = min(args.workers, max(1, len(ordered)))
    if ordered:
        with concurrent.futures.ThreadPoolExecutor(max_workers=worker_count) as pool:
            future_map = {
                pool.submit(run_module, mod, timeout=args.timeout): mod
                for mod in ordered
            }
            for future in concurrent.futures.as_completed(future_map):
                res = future.result()
                results.append(res)
                if not args.as_json:
                    _print_result_line(res)

    wall_elapsed = time.monotonic() - wall_start
    total_tests = sum(int(r["ran"]) for r in results)
    total_skipped = sum(int(r["skipped"]) for r in results)
    failed = sorted(
        (r for r in results if not r["ok"]),
        key=lambda r: str(r["module"]),
    )

    if failed:
        if args.as_json:
            print(
                json.dumps(
                    {
                        "schema": SCHEMA,
                        "mode": "run",
                        "ok": False,
                        "total_tests": total_tests,
                        "total_modules": len(results),
                        "total_skipped": total_skipped,
                        "failed_modules": [str(r["module"]) for r in failed],
                        "unexpected_skip_modules": [],
                        "zero_coverage_modules": [],
                        "wall_elapsed_s": round(wall_elapsed, 2),
                    },
                    ensure_ascii=False,
                    indent=2,
                    sort_keys=True,
                )
            )
            return 1
        print("\n=== FAILED MODULES ===", file=sys.stderr)
        for res in failed:
            print(
                f"\n--- tests.{res['module']} (rc={res['returncode']}, parsed={res['parsed']}) ---",
                file=sys.stderr,
            )
            if res["stdout"]:
                print(res["stdout"], file=sys.stderr)
            if res["stderr"]:
                print(res["stderr"], file=sys.stderr)
        print(
            f"\nRan {total_tests} tests across {len(results)} modules in {wall_elapsed:.2f}s (workers={worker_count})",
            file=sys.stderr,
        )
        print(
            f"FAILED (failed_modules={len(failed)}, skipped={total_skipped})",
            file=sys.stderr,
        )
        return 1

    unexpected_skips: list[dict[str, object]] = []
    zero_coverage: list[dict[str, object]] = []
    if args.fail_on_skip:
        unexpected_skips, zero_coverage = evaluate_skip_violations(
            results, allow_skip_modules=allow_skip_map
        )

    skip_failed = bool(unexpected_skips or zero_coverage)
    if args.as_json:
        print(
            json.dumps(
                {
                    "schema": SCHEMA,
                    "mode": "run",
                    "ok": not skip_failed,
                    "total_tests": total_tests,
                    "total_modules": len(results),
                    "total_skipped": total_skipped,
                    "failed_modules": [],
                    "unexpected_skip_modules": unexpected_skips,
                    "zero_coverage_modules": zero_coverage,
                    "wall_elapsed_s": round(wall_elapsed, 2),
                },
                ensure_ascii=False,
                indent=2,
                sort_keys=True,
            )
        )
        return 1 if skip_failed else 0

    if skip_failed:
        print(
            f"\nRan {total_tests} tests across {len(results)} modules in {wall_elapsed:.2f}s (workers={worker_count})",
            file=sys.stderr,
        )
        if unexpected_skips:
            print(f"FAILED (--fail-on-skip unexpected_skip_modules={unexpected_skips})", file=sys.stderr)
        if zero_coverage:
            print(f"FAILED (--fail-on-skip zero_coverage_modules={zero_coverage})", file=sys.stderr)
        return 1

    skip_part = f" (skipped={total_skipped})" if total_skipped else ""
    print(
        f"\nRan {total_tests} tests across {len(results)} modules in {wall_elapsed:.2f}s (workers={worker_count})",
        flush=True,
    )
    print(f"OK{skip_part}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
