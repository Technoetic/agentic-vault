#!/usr/bin/env python3
"""Cross-tag monotonic backward-compatibility contract gate (stdlib only).

Adapted from the release-to-release monotonic contract check in
``pickle-com/credential-enclave`` (``secure-program/check.mjs``
``previousContract()`` / ``contractFailures()``, Apache-2.0); reimplemented
cleanly for ``agentic-vault`` using ``git show`` and static Python ``ast``
inspection (zero checkout mutation, zero execution of prior-tag code, zero
network calls).

Compares the current working tree against the highest strictly-lower ``v*``
release tag (or an explicit ``--base-ref``) across four public surfaces:
  1. ``cli_flags``     Public ``--flag`` names declared on core CLI and
                       integrity/interoperation scripts present at base-ref.
  2. ``schemas``       Top-level ``*SCHEMA = "agentic-vault/..."`` contract
                       identifiers present at base-ref.
  3. ``mcp_tools``     Public read-only MCP tool names in ``vault_mcp_server.py``.
  4. ``entrypoints``   Slash commands (``commands/*.md``) and generated
                       Antigravity skills (``antigravity/skills/*/SKILL.md``).

Any previously published item that disappears fails closed (exit 1) unless
explicitly declared in an optional ``--allowlist`` JSON file
(``agentic-vault/breaking-changes/v1``) with version and rationale.

Strict 3-way exit status:
  0  VERIFIED      current tree is a monotonic superset of base-ref contracts
  1  NOT_VERIFIED  one or more previously released contract items disappeared
  2  NO_VERDICT    missing git/tags, invalid options/allowlist, unreadable file,
                   or any unexpected internal error
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_doc_code_parity  # noqa: E402
import verify_release_claims  # noqa: E402

SCHEMA = "agentic-vault/contract-compat/v1"
ALLOWLIST_SCHEMA = "agentic-vault/breaking-changes/v1"
EXIT_VERIFIED = 0
EXIT_NOT_VERIFIED = 1
EXIT_NO_VERDICT = 2

GIT_TIMEOUT = 120
MAX_FILE_BYTES = 4 * 1024 * 1024
_REPARSE_FLAG = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_SEMVER_TAG_RE = re.compile(r"v(\d+)\.(\d+)\.(\d+)\Z")
_REPO_ENV = (
    "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE", "GIT_PREFIX",
)

EXTRA_CONTRACT_CLI_SCRIPTS: tuple[str, ...] = (
    "skills/agentic-vault/scripts/vault_transparency.py",
    "skills/agentic-vault/scripts/vault_mcp_server.py",
    "skills/agentic-vault/scripts/vault_claim_ledger.py",
    "skills/agentic-vault/scripts/vault_memory_guard.py",
    "scripts/release_rebuild.py",
    "scripts/verify_release_offline.py",
    "scripts/verify_boundary_inventory.py",
    "scripts/generate_protocol_vectors.py",
    "scripts/verify_contract_compat.py",
)

CONTRACT_CLI_SCRIPTS: tuple[str, ...] = tuple(dict.fromkeys((
    *verify_doc_code_parity.CORE_CLI_SCRIPTS,
    *EXTRA_CONTRACT_CLI_SCRIPTS,
)))


class CompatError(Exception):
    """Input/git/operational error preventing a verdict (exit 2)."""


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise CompatError("invalid_options")


def _git_env() -> dict[str, str]:
    env = dict(os.environ)
    for key in list(env):
        if key.upper() in _REPO_ENV:
            del env[key]
    return env


def _git(repo: Path, *args: str) -> bytes:
    if shutil.which("git") is None:
        raise CompatError("git_missing")
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=repo,
            env=_git_env(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=GIT_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise CompatError("git_failed") from exc
    if proc.returncode != 0:
        raise CompatError("git_failed")
    return proc.stdout


def _git_show_batch(repo: Path, ref: str, rel_paths: list[str]) -> dict[str, str]:
    """Read many files from a git ref in one subprocess via `git cat-file --batch`."""
    if not rel_paths:
        return {}
    if shutil.which("git") is None:
        raise CompatError("git_missing")
    query = "".join(f"{ref}:{p}\n" for p in rel_paths).encode("utf-8")
    try:
        proc = subprocess.run(
            ["git", "cat-file", "--batch"],
            cwd=repo,
            env=_git_env(),
            input=query,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=GIT_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise CompatError("git_failed") from exc
    if proc.returncode != 0:
        raise CompatError("git_failed")
    buf = proc.stdout
    pos = 0
    results: dict[str, str] = {}
    for rel in rel_paths:
        nl = buf.find(b"\n", pos)
        if nl < 0:
            raise CompatError("git_batch_truncated")
        header = buf[pos:nl].decode("utf-8", "replace")
        pos = nl + 1
        if header.endswith(" missing") or header.endswith(" ambiguous"):
            continue
        parts = header.split()
        if len(parts) < 3 or parts[1] != "blob" or not parts[2].isdigit():
            raise CompatError("git_batch_unexpected_header")
        size = int(parts[2])
        if size > MAX_FILE_BYTES:
            raise CompatError(f"base_file_too_large:{rel}")
        body = buf[pos:pos + size]
        pos += size + 1  # trailing LF after blob
        try:
            results[rel] = body.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise CompatError(f"non_utf8_at_base:{rel}") from exc
    return results


def _git_ls_tree_paths(repo: Path, ref: str, prefix: str) -> list[str]:
    if shutil.which("git") is None:
        raise CompatError("git_missing")
    try:
        proc = subprocess.run(
            ["git", "ls-tree", "-r", "--name-only", ref, "--", prefix],
            cwd=repo,
            env=_git_env(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=GIT_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise CompatError("git_failed") from exc
    if proc.returncode != 0:
        return []
    return sorted(line for line in proc.stdout.decode("utf-8", "replace").splitlines() if line)


def _parse_semver(version: str) -> tuple[int, int, int] | None:
    m = _SEMVER_TAG_RE.fullmatch(version if version.startswith("v") else "v" + version)
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def _current_manifest_version(repo: Path) -> str:
    manifest_path = repo / ".claude-plugin" / "plugin.json"
    try:
        data = verify_release_claims._strict_json_loads(manifest_path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, RecursionError) as exc:
        raise CompatError("invalid_manifest") from exc
    if not isinstance(data, dict) or not isinstance(data.get("version"), str):
        raise CompatError("invalid_manifest")
    return data["version"]


def resolve_previous_release_tag(repo: Path) -> str:
    """Find the highest release tag vX.Y.Z strictly below the current manifest version."""
    current = _parse_semver(_current_manifest_version(repo))
    if current is None:
        raise CompatError("invalid_current_version")
    raw = _git(repo, "tag", "--list", "v*").decode("utf-8", "replace")
    best_ver: tuple[int, int, int] | None = None
    best_tag: str | None = None
    for line in raw.splitlines():
        tag = line.strip()
        parsed = _parse_semver(tag)
        if parsed is None:
            continue
        if parsed < current and (best_ver is None or parsed > best_ver):
            best_ver = parsed
            best_tag = tag
    if best_tag is None:
        raise CompatError("no_previous_release_tag")
    return best_tag


def extract_flags_from_source(source: str) -> set[str]:
    """Static AST extraction of public --flag strings (matches verify_doc_code_parity)."""
    tree = ast.parse(source)
    const_seqs: dict[str, list[str]] = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            vals = verify_doc_code_parity._const_string_seq(stmt.value, const_seqs)
            if vals:
                const_seqs[stmt.targets[0].id] = vals
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            vals = verify_doc_code_parity._const_string_seq(stmt.value, const_seqs)
            if vals:
                const_seqs[stmt.target.id] = vals

    flags: set[str] = set()

    def _visit(node: ast.AST, loop_vars: dict[str, list[str]]) -> None:
        if isinstance(node, ast.For) and isinstance(node.target, ast.Name):
            seq = verify_doc_code_parity._const_string_seq(node.iter, const_seqs)
            next_vars = dict(loop_vars)
            if seq:
                next_vars[node.target.id] = seq
            for child in (*node.body, *node.orelse):
                _visit(child, next_vars)
            return
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and node.func.attr == "add_argument":
                for arg in node.args:
                    for flag in verify_doc_code_parity._eval_flag_expr(arg, loop_vars):
                        if flag != "--":
                            flags.add(flag)
        for child in ast.iter_child_nodes(node):
            _visit(child, loop_vars)

    _visit(tree, {})
    return flags


def extract_schemas_from_source(source: str) -> set[str]:
    """Extract top-level *_SCHEMA string literals starting with 'agentic-vault/'."""
    tree = ast.parse(source)
    schemas: set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            name = stmt.targets[0].id
            val = stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            name = stmt.target.id
            val = stmt.value
        else:
            continue
        if (name == "SCHEMA" or name.endswith("_SCHEMA")) and isinstance(val, ast.Constant) and isinstance(val.value, str):
            if val.value.startswith("agentic-vault/"):
                schemas.add(val.value)
    return schemas


def extract_mcp_tools_from_source(source: str) -> dict[str, bool]:
    """Extract declared MCP tool names and readOnlyHint flags statically via AST."""
    tree = ast.parse(source)
    tools: dict[str, bool] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "_tool_definitions":
            for sub in ast.walk(node):
                if isinstance(sub, ast.Dict):
                    keys = [k.value if isinstance(k, ast.Constant) and isinstance(k.value, str) else None for k in sub.keys]
                    if "name" in keys and "inputSchema" in keys:
                        mapping = {k: v for k, v in zip(keys, sub.values) if k is not None}
                        name_node = mapping.get("name")
                        if isinstance(name_node, ast.Constant) and isinstance(name_node.value, str):
                            read_only = False
                            ann = mapping.get("annotations")
                            if isinstance(ann, ast.Dict):
                                for ak, av in zip(ann.keys, ann.values):
                                    if (
                                        isinstance(ak, ast.Constant)
                                        and ak.value == "readOnlyHint"
                                        and isinstance(av, ast.Constant)
                                        and av.value is True
                                    ):
                                        read_only = True
                            tools[name_node.value] = read_only
    return tools


def _load_allowlist(path: Path | None) -> set[tuple[str, str]]:
    if path is None:
        return set()
    try:
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or (getattr(st, "st_file_attributes", 0) & _REPARSE_FLAG):
            raise CompatError("allowlist_symlink_refused")
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
            raise CompatError("invalid_allowlist")
        data = verify_release_claims._strict_json_loads(path.read_text(encoding="utf-8"))
    except CompatError:
        raise
    except (OSError, ValueError, RecursionError) as exc:
        raise CompatError("invalid_allowlist") from exc
    if not isinstance(data, dict) or data.get("schema") != ALLOWLIST_SCHEMA:
        raise CompatError("invalid_allowlist")
    entries = data.get("allowed_removals")
    if not isinstance(entries, list):
        raise CompatError("invalid_allowlist")
    allowed: set[tuple[str, str]] = set()
    for item in entries:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("surface"), str)
            or not isinstance(item.get("key"), str)
            or not isinstance(item.get("reason"), str)
            or not item["reason"].strip()
        ):
            raise CompatError("invalid_allowlist")
        allowed.add((item["surface"], item["key"]))
    return allowed


def _read_working_text(path: Path) -> str | None:
    if not path.is_file():
        return None
    try:
        return path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise CompatError(f"unreadable:{path.name}") from exc


def check_contract_compatibility(
    repo: Path,
    *,
    base_ref: str | None = None,
    allowlist_path: Path | None = None,
) -> tuple[dict, int]:
    if not repo.is_dir():
        raise CompatError("invalid_repo")
    resolved_base = base_ref or resolve_previous_release_tag(repo)
    # Verify base ref resolves to a commit.
    base_commit = _git(repo, "rev-parse", "--verify", f"{resolved_base}^{{commit}}").decode("ascii", "replace").strip()
    allowed = _load_allowlist(allowlist_path)

    regressions: list[dict[str, str]] = []
    checked_counts = {"cli_scripts": 0, "cli_flags": 0, "schemas": 0, "mcp_tools": 0, "commands": 0, "antigravity_skills": 0}

    # Batch-read all needed base-ref Python sources in a single git cat-file call.
    mcp_rel = "skills/agentic-vault/scripts/vault_mcp_server.py"
    base_py_files = [
        p for p in (
            *(_git_ls_tree_paths(repo, resolved_base, "skills/agentic-vault/scripts")),
            *(_git_ls_tree_paths(repo, resolved_base, "scripts")),
        )
        if p.endswith(".py")
    ]
    all_needed_base = list(dict.fromkeys((*CONTRACT_CLI_SCRIPTS, *base_py_files, mcp_rel)))
    base_sources = _git_show_batch(repo, resolved_base, all_needed_base)

    # 1. Public CLI flags across core scripts present at base_ref
    for rel in CONTRACT_CLI_SCRIPTS:
        base_src = base_sources.get(rel)
        if base_src is None:
            continue
        checked_counts["cli_scripts"] += 1
        base_flags = extract_flags_from_source(base_src)
        checked_counts["cli_flags"] += len(base_flags)
        cur_src = _read_working_text(repo / rel)
        if cur_src is None:
            if ("cli_script", rel) not in allowed:
                regressions.append({"surface": "cli_script", "key": rel, "detail": "script_removed"})
            continue
        cur_flags = extract_flags_from_source(cur_src)
        for flag in sorted(base_flags - cur_flags):
            key = f"{rel}:{flag}"
            if ("cli_flag", key) not in allowed:
                regressions.append({"surface": "cli_flag", "key": key, "detail": "flag_removed"})

    # 2. Public *_SCHEMA constants across engine & verifier Python files at base_ref
    base_schemas: set[str] = set()
    for rel in base_py_files:
        src = base_sources.get(rel)
        if src is not None:
            base_schemas |= extract_schemas_from_source(src)
    cur_schemas: set[str] = set()
    for folder in (repo / "skills" / "agentic-vault" / "scripts", repo / "scripts"):
        if folder.is_dir():
            for py in sorted(folder.glob("*.py")):
                src = _read_working_text(py)
                if src is not None:
                    cur_schemas |= extract_schemas_from_source(src)
    checked_counts["schemas"] = len(base_schemas)
    for schema_id in sorted(base_schemas - cur_schemas):
        if ("schema", schema_id) not in allowed:
            regressions.append({"surface": "schema", "key": schema_id, "detail": "schema_removed"})

    # 3. Public MCP tool surface (vault_mcp_server.py)
    base_mcp = base_sources.get(mcp_rel)
    if base_mcp is not None:
        base_tools = extract_mcp_tools_from_source(base_mcp)
        checked_counts["mcp_tools"] = len(base_tools)
        cur_mcp = _read_working_text(repo / mcp_rel)
        cur_tools = extract_mcp_tools_from_source(cur_mcp) if cur_mcp is not None else {}
        for tool_name, was_ro in sorted(base_tools.items()):
            if tool_name not in cur_tools:
                if ("mcp_tool", tool_name) not in allowed:
                    regressions.append({"surface": "mcp_tool", "key": tool_name, "detail": "mcp_tool_removed"})
            elif was_ro and not cur_tools[tool_name]:
                regressions.append({"surface": "mcp_tool", "key": tool_name, "detail": "read_only_hint_weakened"})

    # 4. Slash commands and Antigravity skills
    base_commands = [p for p in _git_ls_tree_paths(repo, resolved_base, "commands") if p.endswith(".md")]
    checked_counts["commands"] = len(base_commands)
    for rel in base_commands:
        if not (repo / rel).is_file():
            if ("command", rel) not in allowed:
                regressions.append({"surface": "command", "key": rel, "detail": "command_removed"})

    base_agy_skills = [
        p for p in _git_ls_tree_paths(repo, resolved_base, "antigravity/skills") if p.endswith("/SKILL.md")
    ]
    checked_counts["antigravity_skills"] = len(base_agy_skills)
    for rel in base_agy_skills:
        if not (repo / rel).is_file():
            if ("antigravity_skill", rel) not in allowed:
                regressions.append({"surface": "antigravity_skill", "key": rel, "detail": "skill_removed"})

    ok = len(regressions) == 0
    verdict = "VERIFIED" if ok else "NOT_VERIFIED"
    exit_code = EXIT_VERIFIED if ok else EXIT_NOT_VERIFIED
    report = {
        "schema": SCHEMA,
        "verdict": verdict,
        "exit_code": exit_code,
        "base_ref": resolved_base,
        "base_commit": base_commit,
        "checked": checked_counts,
        "allowed_removals_count": len(allowed),
        "regressions": regressions,
    }
    return report, exit_code


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    parser = _Parser(description="Cross-tag monotonic backward-compatibility contract gate (0/1/2).")
    parser.add_argument("--repo", type=Path, default=REPO_ROOT, help="Repository root.")
    parser.add_argument("--base-ref", default=None, help="Git ref/tag to compare against (default: previous v* tag).")
    parser.add_argument("--allowlist", type=Path, default=None, help="Optional breaking-changes allowlist JSON.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    args = parser.parse_args(argv)

    report, exit_code = check_contract_compatibility(
        args.repo.resolve(),
        base_ref=args.base_ref,
        allowlist_path=args.allowlist.resolve() if args.allowlist is not None else None,
    )
    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(
            f"Verdict: {report['verdict']} (base={report['base_ref']}, "
            f"flags={report['checked']['cli_flags']}, schemas={report['checked']['schemas']}, "
            f"mcp_tools={report['checked']['mcp_tools']}, regressions={len(report['regressions'])})"
        )
        for item in report["regressions"]:
            print(f"  [REGRESSION] {item['surface']} {item['key']}: {item['detail']}")
    return exit_code


def run(argv: list[str] | None = None) -> int:
    """Wrap main so any input/git/operational or unexpected error exits 2 (NO_VERDICT)."""
    try:
        return main(argv)
    except CompatError as exc:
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
