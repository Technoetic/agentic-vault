#!/usr/bin/env python3
"""Mechanical bidirectional doc-vs-code parity gate and adversarial audit report validator.

Adapted from the bidirectional documentation verification pattern in
``shirudo-dev/shirudo`` (``.github/scripts/check-docs.sh`` and
``.agents/skills/security-audit/``, BSD-2-Clause):

1. ``check_cli_flag_parity`` inspects core CLI scripts via AST (including
   constant ``for``-loop ``"--" + name`` / ``f"--{name}"`` bindings) and verifies:
   - Code -> Doc: every public ``--flag`` on core CLI scripts appears in active
     user-facing documentation.
   - Doc -> Code: every ``--flag`` passed to a core script inside fenced code
     blocks of active documentation actually exists in that script's parser.
2. ``check_security_claims_parity`` verifies:
   - Forward (``SECURITY.md`` -> repo): every backticked repository path or
     script name cited in ``SECURITY.md`` resolves to a real tracked/present
     file or directory.
   - Reverse (security surfaces -> ``SECURITY.md`` + ``tests/``): core security
     modules are documented in ``SECURITY.md`` and referenced by tests.
3. ``validate_audit_report`` validates structured adversarial audit reports
   (``agentic-vault/security-audit-report/v1``) fail-closed: five-element
   finding contract, mandatory self-refutation, global sibling-path variant
   hunting, bidirectional claim checks, and pairwise-disjoint three-state
   coverage matrix (``read_clean`` / ``not_read`` / ``out_of_scope``).
4. ``enumerate_cli_scripts`` states how much of the CLI surface check 1 covers:
   for the engine folder and for the maintainer folder it counts the CLI scripts
   a static AST rule finds, how many of them check 1 compares, and lists the
   rest. Report only: it never changes the verdict or the exit code.

Python standard library only; zero network calls; zero code execution of
inspected modules.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import posixpath
import re
import stat
import sys
import tempfile
import unicodedata
import urllib.parse
import warnings
from pathlib import Path
from typing import Any


SCHEMA = "agentic-vault/doc-code-parity/v1"
AUDIT_REPORT_SCHEMA = "agentic-vault/security-audit-report/v1"
DOC_LINKS_SCHEMA = "agentic-vault/doc-links-parity/v1"
CODE_CATALOG_SCHEMA = "agentic-vault/diagnostic-code-catalog/v1"
DEFAULT_CODE_CATALOG_REL = "docs/diagnostic-codes.md"
_REPARSE_FLAG = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_MAX_DOC_BYTES = 4 * 1024 * 1024

CORE_CLI_SCRIPTS: tuple[str, ...] = (
    "skills/agentic-vault/scripts/vault_healthcheck.py",
    "skills/agentic-vault/scripts/vault_doctor.py",
    "skills/agentic-vault/scripts/vault_recall.py",
    "skills/agentic-vault/scripts/vault_policy_drift.py",
    "skills/agentic-vault/scripts/vault_instruction_hygiene.py",
    "skills/agentic-vault/scripts/vault_lifecycle.py",
    "skills/agentic-vault/scripts/vault_install_state.py",
    "skills/agentic-vault/scripts/vault_append_io.py",
    "skills/agentic-vault/scripts/vault_handoff_fold.py",
    "skills/agentic-vault/scripts/backup_vault.py",
    "skills/agentic-vault/scripts/vault_coverage.py",
    "skills/agentic-vault/scripts/vault_staged_evaluation.py",
    "skills/agentic-vault/scripts/vault_improvement_cycles.py",
    "skills/agentic-vault/scripts/vault_evidence.py",
    "skills/agentic-vault/scripts/vault_task_contracts.py",
    "skills/agentic-vault/scripts/vault_ontology_cli.py",
    "skills/agentic-vault/scripts/vault_assembly.py",
    "skills/agentic-vault/scripts/vault_review_plan.py",
    "skills/agentic-vault/scripts/vault_derived_audit.py",
    "scripts/verify_release_claims.py",
    "scripts/verify_release_offline.py",
    "scripts/verify_boundary_inventory.py",
    "scripts/generate_protocol_vectors.py",
    "scripts/verify_contract_compat.py",
    "scripts/verify_doc_code_parity.py",
    "scripts/eval_integrity.py",
    "scripts/run_unittest_parallel.py",
)

# Folders whose CLI scripts are counted against CORE_CLI_SCRIPTS (report only).
CLI_ENUMERATION_SCOPES: tuple[tuple[str, str], ...] = (
    ("engine", "skills/agentic-vault/scripts"),
    ("tools", "scripts"),
)
# The enumeration reads only a regular file up to this size; any other entry is listed as unparsed.
CLI_ENUMERATION_MAX_FILE_BYTES = 4 * 1024 * 1024

REQUIRED_SECURITY_SURFACES: tuple[tuple[str, str], ...] = (
    ("hooks/session_start.py", "session_start.py"),
    ("hooks/session_checkpoint.py", "session_checkpoint.py"),
    ("hooks/antigravity_hook.py", "antigravity_hook.py"),
    ("assets/adapters/deny-guard/deny-guard.py", "deny-guard.py"),
    ("skills/agentic-vault/scripts/vault_policy_drift.py", "vault_policy_drift.py"),
    ("skills/agentic-vault/scripts/vault_hidden_text.py", "vault_hidden_text.py"),
    ("skills/agentic-vault/scripts/vault_instruction_hygiene.py", "vault_instruction_hygiene.py"),
    ("skills/agentic-vault/scripts/vault_append_io.py", "vault_append_io.py"),
    ("skills/agentic-vault/scripts/vault_derived_audit.py", "vault_derived_audit.py"),
    ("scripts/verify_release_claims.py", "verify_release_claims.py"),
    ("scripts/verify_release_offline.py", "verify_release_offline.py"),
    ("scripts/verify_boundary_inventory.py", "verify_boundary_inventory.py"),
    ("scripts/generate_protocol_vectors.py", "generate_protocol_vectors.py"),
    ("scripts/verify_contract_compat.py", "verify_contract_compat.py"),
    ("scripts/verify_doc_code_parity.py", "verify_doc_code_parity.py"),
)

_FINDING_FIVE_ELEMENTS: tuple[str, ...] = (
    "adversary_and_input",
    "guard",
    "trust_boundary",
    "broken_goal",
    "observed_result",
)
_VALID_SEVERITIES = frozenset({"blocking", "major", "minor"})
_VALID_FINDING_STATUSES = frozenset({"open", "fixed"})
_VALID_VERDICTS = frozenset({"PASS", "FAIL"})

_FENCE_RE = re.compile(r"^(?:(`{3,})([^`\n]*)|(~{3,})([^\n]*))$")
_FLAG_RE = re.compile(r"(?<![\w-])(--[a-z][a-z0-9-]*)")
_BACKTICK_RE = re.compile(r"`([^`\s]+)`")
_SCRIPT_CALL_RE = re.compile(r"(?:^|[\s/\\\"'])([a-zA-Z0-9_]+\.py)(?=[\s\"']|$)")
_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]+:")
_DRIVE_PREFIX_RE = re.compile(r"^[a-zA-Z]:")
_HTML_ATTR_RE = re.compile(r"""\b(?:href|src)\s*=\s*(?:"([^"]+)"|'([^']+)')""")
_HEADING_RE = re.compile(r"^#{1,6}\s+(.+?)\s*#*\s*$")
_NON_REPO_PATH_PREFIXES = (
    "http://",
    "https://",
    "00-meta/",
    ".claude/",
    "~/",
    "/",
    "scheme://",
    "google/",
    "v0.",
)


def _const_string_seq(node: ast.AST, env: dict[str, list[str]]) -> list[str]:
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        out: list[str] = []
        for elt in node.elts:
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                out.append(elt.value)
        return out
    if isinstance(node, ast.Name) and node.id in env:
        return list(env[node.id])
    return []


def _eval_flag_expr(node: ast.AST, loop_vars: dict[str, list[str]]) -> list[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value] if node.value.startswith("--") else []
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        if isinstance(node.left, ast.Constant) and node.left.value == "--":
            if isinstance(node.right, ast.Name) and node.right.id in loop_vars:
                return ["--" + v for v in loop_vars[node.right.id]]
    if isinstance(node, ast.JoinedStr) and len(node.values) == 2:
        first, second = node.values
        if (
            isinstance(first, ast.Constant)
            and first.value == "--"
            and isinstance(second, ast.FormattedValue)
            and isinstance(second.value, ast.Name)
            and second.value.id in loop_vars
        ):
            return ["--" + v for v in loop_vars[second.value.id]]
    return []


def extract_cli_flags(py_path: Path) -> set[str]:
    """Statically extract all ``--flag`` names declared via ``add_argument``."""
    tree = ast.parse(py_path.read_text(encoding="utf-8"))
    const_seqs: dict[str, list[str]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            vals = _const_string_seq(node.value, const_seqs)
            if vals:
                const_seqs[node.targets[0].id] = vals

    flags: set[str] = set()

    def _visit(node: ast.AST, loop_vars: dict[str, list[str]]) -> None:
        if isinstance(node, ast.For) and isinstance(node.target, ast.Name):
            seq = _const_string_seq(node.iter, const_seqs)
            next_vars = dict(loop_vars)
            if seq:
                next_vars[node.target.id] = seq
            for child in node.body:
                _visit(child, next_vars)
            for child in node.orelse:
                _visit(child, loop_vars)
            return
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "add_argument":
            for arg in node.args:
                for flag in _eval_flag_expr(arg, loop_vars):
                    if _FLAG_RE.fullmatch(flag):
                        flags.add(flag)
        for child in ast.iter_child_nodes(node):
            _visit(child, loop_vars)

    _visit(tree, {})
    return flags


def _spelled(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _is_main_guard(node: ast.AST) -> bool:
    if not isinstance(node, ast.If):
        return False
    test = node.test
    if not (isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq)):
        return False
    sides = (test.left, test.comparators[0])
    return any(isinstance(side, ast.Name) and side.id == "__name__" for side in sides) and any(
        isinstance(side, ast.Constant) and isinstance(side.value, str) and side.value == "__main__"
        for side in sides
    )


def classify_cli_script(py_path: Path) -> bool | None:
    """Statically classify one file: ``True`` CLI script, ``False`` not, ``None`` unreadable or unparsable.

    A CLI script has a module-level ``if __name__ == "__main__":`` statement and an
    argparse marker: a call to ``ArgumentParser``, a class that subclasses it, or a
    call to a method named ``add_argument`` (the call ``extract_cli_flags`` reads).
    Names are matched as written and imports are not resolved. The file is parsed
    only; it is never imported or run. A path that ``os.stat`` (which follows links)
    does not show as a regular file of at most ``CLI_ENUMERATION_MAX_FILE_BYTES`` is
    not read and gives ``None``, so a FIFO or a link to a device cannot block the
    scan or fill its memory.
    """
    try:
        st = os.stat(py_path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > CLI_ENUMERATION_MAX_FILE_BYTES:
            return None
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(py_path.read_bytes())
    # ValueError: null bytes before Python 3.12. RecursionError, MemoryError: source nested too deeply.
    except (OSError, SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    if not any(_is_main_guard(node) for node in tree.body):
        return False
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if _spelled(node.func) == "ArgumentParser":
                return True
            if isinstance(node.func, ast.Attribute) and node.func.attr == "add_argument":
                return True
        elif isinstance(node, ast.ClassDef) and any(_spelled(base) == "ArgumentParser" for base in node.bases):
            return True
    return False


def enumerate_cli_scripts(
    repo_root: Path,
    *,
    compared: tuple[str, ...] = CORE_CLI_SCRIPTS,
) -> dict[str, Any]:
    """Count the CLI scripts under each scope folder and list those outside ``compared``.

    A file in ``compared`` counts as found and compared without consulting the rule.
    Every other ``.py`` file under the folder, subfolders included, is classified by
    ``classify_cli_script``. Report only: nothing here feeds a verdict.

    ``compared`` is matched as text against the walked paths: ``./`` and backslashes
    are normalised, letter case is not, and only ``.py`` files are walked. An entry
    in another case or without that suffix is not counted here even where the flag
    check can open it.
    """
    compared_paths = {_normalize_coverage_path(rel) for rel in compared}
    report: dict[str, Any] = {}
    for name, directory in CLI_ENUMERATION_SCOPES:
        # os.walk skips a folder it cannot list instead of raising.
        rels = sorted(
            (Path(folder) / file_name).relative_to(repo_root).as_posix()
            for folder, _subfolders, file_names in os.walk(repo_root / directory)
            for file_name in file_names
            if file_name.endswith(".py")
        )
        compared_count = 0
        not_compared: list[str] = []
        unparsed: list[str] = []
        for rel in rels:
            if rel in compared_paths:
                compared_count += 1
                continue
            verdict = classify_cli_script(repo_root / rel)
            if verdict is None:
                unparsed.append(rel)
            elif verdict:
                not_compared.append(rel)
        report[name] = {
            "directory": directory,
            "python_files": len(rels),
            "found": compared_count + len(not_compared),
            "compared": compared_count,
            "not_compared": not_compared,
            "unparsed": unparsed,
        }
    return report


def _active_docs(repo_root: Path) -> list[Path]:
    docs: list[Path] = []
    for rel in ("README.md", "SECURITY.md", "skills/agentic-vault/SKILL.md"):
        p = repo_root / rel
        if p.is_file():
            docs.append(p)
    for folder in ("commands", "skills/agentic-vault/references", "docs"):
        d = repo_root / folder
        if d.is_dir():
            docs.extend(sorted(p for p in d.glob("*.md") if p.is_file()))
    return docs


def _iter_fenced_blocks(text: str) -> list[tuple[int, str, list[tuple[int, str]]]]:
    blocks: list[tuple[int, str, list[tuple[int, str]]]] = []
    open_fence: str | None = None
    open_lang = ""
    open_line = 0
    current: list[tuple[int, str]] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if open_fence is None:
            m = _FENCE_RE.match(stripped)
            if m:
                open_fence = m.group(1) or m.group(3)
                open_lang = (m.group(2) if m.group(1) is not None else m.group(4)).strip().lower()
                open_line = lineno
                current = []
        else:
            if stripped.startswith(open_fence[0] * len(open_fence)) and stripped.strip(open_fence[0]) == "":
                blocks.append((open_line, open_lang, current))
                open_fence = None
                current = []
            else:
                current.append((lineno, line))
    return blocks


def _join_shell_continuations(lines: list[tuple[int, str]]) -> list[tuple[int, str]]:
    joined: list[tuple[int, str]] = []
    buf = ""
    start_line = 0
    for lineno, raw in lines:
        stripped = raw.strip()
        if not buf:
            if not stripped or stripped.startswith("#"):
                continue
            start_line = lineno
            buf = stripped
        else:
            buf = buf + " " + stripped
        if buf.endswith("\\") and not buf.endswith("\\\\"):
            buf = buf[:-1].rstrip()
        else:
            joined.append((start_line, buf))
            buf = ""
    if buf:
        joined.append((start_line, buf))
    return joined


def check_cli_flag_parity(
    repo_root: Path,
    *,
    scripts: tuple[str, ...] = CORE_CLI_SCRIPTS,
) -> dict[str, Any]:
    """Run bidirectional Code <-> Doc CLI ``--flag`` parity checks."""
    script_flags: dict[str, set[str]] = {}
    missing_scripts: list[str] = []
    for rel in scripts:
        p = repo_root / rel
        if not p.is_file():
            missing_scripts.append(rel)
            continue
        script_flags[p.name] = extract_cli_flags(p)

    docs = _active_docs(repo_root)
    doc_texts = {doc: doc.read_text(encoding="utf-8") for doc in docs}

    undocumented_flags: list[dict[str, str]] = []
    for rel in scripts:
        name = Path(rel).name
        if name not in script_flags:
            continue
        scoped_text = "\n".join(text for text in doc_texts.values() if name in text)
        for flag in sorted(script_flags[name]):
            flag_pat = re.compile(r"(?<![A-Za-z0-9_-])" + re.escape(flag) + r"(?![A-Za-z0-9_-])")
            if not flag_pat.search(scoped_text):
                undocumented_flags.append({"script": rel, "flag": flag})

    phantom_doc_flags: list[dict[str, Any]] = []
    checked_invocations = 0
    for doc, text in doc_texts.items():
        rel_doc = doc.relative_to(repo_root).as_posix()
        for _blk_line, lang, blk_lines in _iter_fenced_blocks(text):
            if lang and lang not in ("bash", "sh", "shell", "zsh", "powershell", "pwsh", "console", "text", ""):
                continue
            for lineno, cmd in _join_shell_continuations(blk_lines):
                # Split shell pipelines/conjunctions cleanly
                for segment in re.split(r"\s*(?:&&|\|\||;|\|)\s*", cmd):
                    matches = list(_SCRIPT_CALL_RE.finditer(segment))
                    if not matches:
                        continue
                    first = matches[0]
                    script_name = first.group(1)
                    if script_name not in script_flags:
                        continue
                    tail = segment[first.end():]
                    if len(matches) > 1:
                        tail = segment[first.end():matches[1].start()]
                    found_flags = _FLAG_RE.findall(tail)
                    if not found_flags:
                        continue
                    checked_invocations += 1
                    allowed = script_flags[script_name] | {"--help"}
                    for fl in found_flags:
                        if fl not in allowed:
                            phantom_doc_flags.append(
                                {
                                    "doc": rel_doc,
                                    "line": lineno,
                                    "script": script_name,
                                    "flag": fl,
                                }
                            )

    ok = not (missing_scripts or undocumented_flags or phantom_doc_flags)
    return {
        "ok": ok,
        "scripts_checked": len(script_flags),
        "docs_checked": len(docs),
        "invocations_checked": checked_invocations,
        "missing_scripts": missing_scripts,
        "undocumented_flags": undocumented_flags,
        "phantom_doc_flags": phantom_doc_flags,
        "cli_script_enumeration": enumerate_cli_scripts(repo_root, compared=scripts),
    }


def _resolve_security_token(repo_root: Path, token: str) -> bool:
    if (repo_root / token).exists():
        return True
    if token.endswith("/") and (repo_root / token.rstrip("/")).is_dir():
        return True
    if "/" not in token and token.endswith(".py"):
        for folder in (
            repo_root / "skills" / "agentic-vault" / "scripts",
            repo_root / "scripts",
            repo_root / "hooks",
            repo_root / "assets",
        ):
            if folder.is_dir() and any(folder.rglob(token)):
                return True
    return False


def check_security_claims_parity(
    repo_root: Path,
    *,
    required_surfaces: tuple[tuple[str, str], ...] = REQUIRED_SECURITY_SURFACES,
) -> dict[str, Any]:
    """Verify bidirectional SECURITY.md claims <-> repository code & tests parity."""
    sec_path = repo_root / "SECURITY.md"
    if not sec_path.is_file():
        return {
            "ok": False,
            "error": "missing_security_md",
            "checked_paths": 0,
            "broken_security_paths": [],
            "missing_surface_docs": [],
            "missing_surface_tests": [],
        }

    sec_text = sec_path.read_text(encoding="utf-8")
    tokens = sorted(set(_BACKTICK_RE.findall(sec_text)))
    checked_paths = 0
    broken_paths: list[str] = []
    for tok in tokens:
        if any(tok.startswith(prefix) for prefix in _NON_REPO_PATH_PREFIXES):
            continue
        is_repo_ref = tok.endswith(".py") or (
            "/" in tok
            and (
                tok.endswith("/")
                or tok.startswith(("hooks/", "assets/", "scripts/", "skills/", "docs/", "tests/", "antigravity/", "commands/"))
            )
        )
        if not is_repo_ref:
            continue
        checked_paths += 1
        if not _resolve_security_token(repo_root, tok):
            broken_paths.append(tok)

    tests_dir = repo_root / "tests"
    all_test_text = ""
    if tests_dir.is_dir():
        all_test_text = "\n".join(
            p.read_text(encoding="utf-8", errors="replace")
            for p in sorted(tests_dir.glob("test_*.py"))
        )

    missing_surface_docs: list[str] = []
    missing_surface_tests: list[str] = []
    for rel_path, symbol in required_surfaces:
        if not (repo_root / rel_path).is_file():
            broken_paths.append(rel_path)
            continue
        if rel_path not in sec_text and symbol not in sec_text:
            missing_surface_docs.append(rel_path)
        stem = Path(rel_path).stem
        if symbol not in all_test_text and stem not in all_test_text:
            missing_surface_tests.append(rel_path)

    ok = not (broken_paths or missing_surface_docs or missing_surface_tests)
    return {
        "ok": ok,
        "checked_paths": checked_paths,
        "surfaces_checked": len(required_surfaces),
        "broken_security_paths": sorted(set(broken_paths)),
        "missing_surface_docs": missing_surface_docs,
        "missing_surface_tests": missing_surface_tests,
    }


def _nonempty_str(val: Any) -> bool:
    return isinstance(val, str) and bool(val.strip())


def _normalize_coverage_path(raw: str) -> str:
    stripped = raw.strip().replace("\\", "/")
    if not stripped:
        return ""
    norm = posixpath.normpath(stripped)
    while norm.startswith("./"):
        norm = norm[2:]
    return norm or stripped


def _string_list(val: Any) -> list[str] | None:
    if not isinstance(val, list):
        return None
    out: list[str] = []
    for item in val:
        if not _nonempty_str(item):
            return None
        out.append(item.strip())
    return out


def _validate_required_read_clean(paths: Any) -> list[str]:
    """Validate caller-enforced repo-relative POSIX paths required in coverage.read_clean."""
    if paths is None:
        return []
    if not isinstance(paths, (list, tuple, set, frozenset)):
        raise ValueError("invalid_required_read_clean")
    out: set[str] = set()
    for raw in paths:
        if not isinstance(raw, str):
            raise ValueError("invalid_required_read_clean")
        if (
            not raw
            or raw != raw.strip()
            or "\\" in raw
            or ":" in raw
            or raw.startswith("/")
            or any(
                ord(ch) < 32 or ord(ch) == 0x7F or unicodedata.category(ch) == "Cf"
                for ch in raw
            )
            or any(seg in ("", ".", "..") for seg in raw.split("/"))
        ):
            raise ValueError("invalid_required_read_clean")
        out.add(_normalize_coverage_path(raw))
    return sorted(out)


def validate_audit_report(
    report: Any,
    *,
    forbid_not_read: bool = False,
    required_read_clean: list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Fail-closed validator for ``agentic-vault/security-audit-report/v1``."""
    if type(forbid_not_read) is not bool:
        raise ValueError("invalid_override_options")
    req_paths = _validate_required_read_clean(required_read_clean)
    caller_overrides: dict[str, Any] = {}
    if forbid_not_read:
        caller_overrides["forbid_not_read"] = True
    if req_paths:
        caller_overrides["required_read_clean"] = req_paths

    errors: list[str] = []
    if not isinstance(report, dict):
        res: dict[str, Any] = {"ok": False, "errors": ["report_must_be_object"]}
        if caller_overrides:
            res["caller_overrides"] = caller_overrides
        return res

    if report.get("schema") != AUDIT_REPORT_SCHEMA:
        errors.append("invalid_schema")

    verdict = report.get("verdict")
    if verdict not in _VALID_VERDICTS:
        errors.append("invalid_verdict")

    claims_checked = report.get("claims_checked")
    if not isinstance(claims_checked, dict):
        errors.append("missing_claims_checked")
    else:
        if claims_checked.get("forward_checked") is not True:
            errors.append("forward_claims_not_checked")
        if claims_checked.get("reverse_checked") is not True:
            errors.append("reverse_claims_not_checked")

    coverage = report.get("coverage")
    read_clean: list[str] = []
    sets: dict[str, set[str]] = {}
    if not isinstance(coverage, dict):
        errors.append("missing_coverage_matrix")
    else:
        for bucket in ("read_clean", "not_read", "out_of_scope"):
            parsed = _string_list(coverage.get(bucket))
            if parsed is None:
                errors.append(f"invalid_coverage_{bucket}")
            else:
                sets[bucket] = {_normalize_coverage_path(p) for p in parsed}
                if bucket == "read_clean":
                    read_clean = sorted(sets[bucket])
        if len(sets) == 3:
            if not sets["read_clean"] and verdict == "PASS":
                errors.append("pass_requires_nonempty_read_clean")
            for a, b in (
                ("read_clean", "not_read"),
                ("read_clean", "out_of_scope"),
                ("not_read", "out_of_scope"),
            ):
                overlap = sorted(sets[a] & sets[b])
                if overlap:
                    errors.append(f"overlapping_coverage:{a}&{b}")
            if forbid_not_read and sets["not_read"]:
                errors.append("not_read_forbidden")

    if req_paths:
        read_clean_set = sets.get("read_clean", set())
        for req in req_paths:
            if req not in read_clean_set:
                errors.append(f"missing_required_read_clean:{req}")

    findings = report.get("findings")
    open_high_severity = 0
    if not isinstance(findings, list):
        errors.append("findings_must_be_list")
    else:
        for idx, item in enumerate(findings):
            if not isinstance(item, dict):
                errors.append(f"finding_{idx}_not_object")
                continue
            sev = item.get("severity")
            status = item.get("status")
            if sev not in _VALID_SEVERITIES:
                errors.append(f"finding_{idx}_invalid_severity")
            if status not in _VALID_FINDING_STATUSES:
                errors.append(f"finding_{idx}_invalid_status")
            if sev in ("blocking", "major") and status == "open":
                open_high_severity += 1
            for field in _FINDING_FIVE_ELEMENTS:
                if not _nonempty_str(item.get(field)):
                    errors.append(f"finding_{idx}_missing_{field}")
            if item.get("refutation_attempted") is not True:
                errors.append(f"finding_{idx}_missing_self_refutation")
            if not _nonempty_str(item.get("refutation_summary")):
                errors.append(f"finding_{idx}_missing_refutation_summary")
            variants = _string_list(item.get("variant_hunt_paths"))
            if not variants:
                errors.append(f"finding_{idx}_missing_variant_hunt_paths")

    if verdict == "PASS" and open_high_severity > 0:
        errors.append("pass_with_open_blocking_or_major_finding")

    result: dict[str, Any] = {
        "ok": len(errors) == 0,
        "verdict": verdict if verdict in _VALID_VERDICTS else None,
        "read_clean_count": len(read_clean),
        "finding_count": len(findings) if isinstance(findings, list) else 0,
        "open_high_severity": open_high_severity,
        "errors": errors,
    }
    if caller_overrides:
        result["caller_overrides"] = caller_overrides
    return result


def _loads_strict_json(raw: str) -> Any:
    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate_json_key:{k}")
            out[k] = v
        return out

    def _reject_const(token: str) -> Any:
        raise ValueError(f"non_finite_json_constant:{token}")

    return json.loads(raw, object_pairs_hook=_no_dups, parse_constant=_reject_const)


def _is_symlink_or_reparse(st: os.stat_result) -> bool:
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _REPARSE_FLAG)


def _default_stop_roots(repo_root: Path | None = None) -> set[Path]:
    tmp = Path(tempfile.gettempdir())
    roots: set[Path] = {tmp}
    try:
        roots.add(tmp.resolve())
    except OSError:
        pass
    if repo_root is not None:
        roots.add(repo_root)
        try:
            roots.add(repo_root.resolve())
        except OSError:
            pass
    return roots


def _has_symlink_or_reparse_in_chain(path: Path, stop_roots: set[Path]) -> bool:
    """Return True if ``path`` or any ancestor below ``stop_roots`` is a symlink or reparse point."""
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


def _read_regular_utf8(path: Path, *, repo_root: Path | None = None) -> str:
    if _has_symlink_or_reparse_in_chain(path, _default_stop_roots(repo_root)):
        raise ValueError("unsafe_or_oversized_file")
    try:
        lst = os.lstat(path)
    except OSError as exc:
        raise ValueError("unsafe_or_oversized_file") from exc
    if _is_symlink_or_reparse(lst) or not stat.S_ISREG(lst.st_mode) or lst.st_size > _MAX_DOC_BYTES:
        raise ValueError("unsafe_or_oversized_file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise ValueError("unsafe_or_oversized_file") from exc
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or fst.st_size > _MAX_DOC_BYTES:
            raise ValueError("unsafe_or_oversized_file")
        if lst.st_ino and (lst.st_dev, lst.st_ino) != (fst.st_dev, fst.st_ino):
            raise ValueError("unsafe_or_oversized_file")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_DOC_BYTES:
                raise ValueError("unsafe_or_oversized_file")
            chunks.append(chunk)
    finally:
        os.close(fd)
    return b"".join(chunks).decode("utf-8")


def _strip_fences(text: str) -> str:
    out_lines: list[str] = []
    open_fence: str | None = None
    for line in text.splitlines():
        stripped = line.strip()
        if open_fence is None:
            m = _FENCE_RE.match(stripped)
            if m:
                open_fence = m.group(1) or m.group(3)
                out_lines.append("")
            else:
                out_lines.append(line)
        else:
            if stripped.startswith(open_fence[0] * len(open_fence)) and stripped.strip(open_fence[0]) == "":
                open_fence = None
            out_lines.append("")
    return "\n".join(out_lines)


def _strip_inline_code(line: str) -> str:
    """Replace CommonMark inline code spans (any backtick count) with spaces in O(n)."""
    out: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        if line[i] != "`":
            out.append(line[i])
            i += 1
            continue
        run_end = i
        while run_end < n and line[run_end] == "`":
            run_end += 1
        tick_len = run_end - i
        # Find the next exact run of tick_len backticks.
        j = run_end
        close_end = -1
        while j < n:
            if line[j] == "`":
                k = j
                while k < n and line[k] == "`":
                    k += 1
                if k - j == tick_len:
                    close_end = k
                    break
                j = k
            else:
                j += 1
        if close_end != -1:
            out.append(" " * (close_end - i))
            i = close_end
        else:
            out.append(line[i:run_end])
            i = run_end
    return "".join(out)


def _github_heading_anchor(heading: str) -> str:
    """Compute GitHub's heading anchor slug (preserving identifiers' '_' and Unicode)."""
    text = re.sub(r"<[^>]+>", "", heading)
    text = re.sub(r"!\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    # Strip emphasis underscores/asterisks/tildes outside inline code spans while keeping code '_'.
    parts = re.split(r"(`+[^`]*`+)", text)
    cleaned_parts: list[str] = []
    for part in parts:
        if part.startswith("`") and part.endswith("`"):
            cleaned_parts.append(part.strip("`"))
        else:
            seg = re.sub(r"(?<!\w)_+([^_\n]+?)_+(?!\w)", r"\1", part)
            seg = re.sub(r"[*~]", "", seg)
            cleaned_parts.append(seg)
    text = "".join(cleaned_parts).strip().lower()
    chars: list[str] = []
    for ch in text:
        cat = unicodedata.category(ch)
        if ch in " -_" or cat.startswith(("L", "N", "M")):
            chars.append(ch)
    return "".join(chars).replace(" ", "-")


def _heading_anchors(md_path: Path, cache: dict[Path, set[str]], *, repo_root: Path | None = None) -> set[str]:
    if md_path in cache:
        return cache[md_path]
    stripped = _strip_fences(_read_regular_utf8(md_path, repo_root=repo_root))
    seen: dict[str, int] = {}
    anchors: set[str] = set()
    for line in stripped.splitlines():
        m = _HEADING_RE.match(line)
        if not m:
            continue
        slug = _github_heading_anchor(m.group(1))
        if slug in seen:
            seen[slug] += 1
            anchors.add(f"{slug}-{seen[slug]}")
        else:
            seen[slug] = 0
            anchors.add(slug)
    cache[md_path] = anchors
    return anchors


def _find_matching_open_bracket(line: str, close_idx: int) -> int:
    """Return index of matching '[' for ']' at ``close_idx``, or -1."""
    depth = 0
    for i in range(close_idx, -1, -1):
        ch = line[i]
        if ch == "]":
            depth += 1
        elif ch == "[":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _parse_md_link_dest(line: str, start: int) -> str | None:
    """Parse a Markdown inline link destination starting right after ']('."""
    n = len(line)
    i = start
    while i < n and line[i] in " \t":
        i += 1
    if i >= n:
        return None
    if line[i] == "<":
        end = line.find(">", i + 1)
        if end == -1:
            return None
        target = line[i + 1:end]
        j = end + 1
    else:
        buf: list[str] = []
        depth = 0
        j = i
        while j < n:
            ch = line[j]
            if ch == "\\" and j + 1 < n and line[j + 1] in "()\\ ":
                buf.append(line[j + 1])
                j += 2
                continue
            if ch in " \t":
                break
            if ch == "(":
                depth += 1
                buf.append(ch)
                j += 1
                continue
            if ch == ")":
                if depth == 0:
                    break
                depth -= 1
                buf.append(ch)
                j += 1
                continue
            buf.append(ch)
            j += 1
        if not buf or depth != 0:
            return None
        target = "".join(buf)

    while j < n and line[j] in " \t":
        j += 1
    if j < n and line[j] == ")":
        return target
    # Optional quoted or parenthesized title followed by ')'.
    if j < n and line[j] in ("\"", "'", "("):
        open_q = line[j]
        close_q = ")" if open_q == "(" else open_q
        j += 1
        while j < n:
            if line[j] == "\\" and j + 1 < n:
                j += 2
                continue
            if line[j] == close_q:
                j += 1
                break
            j += 1
        else:
            return None
        while j < n and line[j] in " \t":
            j += 1
        if j < n and line[j] == ")":
            return target
    return None


def _extract_doc_links(text: str) -> list[tuple[int, str]]:
    """Extract (1-based line, target) for Markdown links/images (including nested badges) and HTML href/src."""
    stripped = _strip_fences(text)
    out: list[tuple[int, str]] = []
    for lineno, line in enumerate(stripped.splitlines(), 1):
        clean = _strip_inline_code(line)
        pos = 0
        while True:
            idx = clean.find("](", pos)
            if idx == -1:
                break
            open_idx = _find_matching_open_bracket(clean, idx)
            # Skip plain code-like indexing such as arr[0](foo) where ASCII identifier immediately precedes '['.
            if open_idx != -1 and not (
                open_idx > 0 and clean[open_idx - 1].isascii() and (clean[open_idx - 1].isalnum() or clean[open_idx - 1] == "_")
            ):
                target = _parse_md_link_dest(clean, idx + 2)
                if target is not None:
                    out.append((lineno, target))
            pos = idx + 2
        for m in _HTML_ATTR_RE.finditer(clean):
            target = m.group(1) if m.group(1) is not None else m.group(2)
            if target is not None:
                out.append((lineno, target))
    return out


def _is_unsafe_link_path(raw: str) -> bool:
    return "\x00" in raw or raw.startswith("/") or "\\" in raw or bool(_DRIVE_PREFIX_RE.match(raw))


def _walk_checked_target(doc_dir: Path, unquoted: str, resolved_root: Path) -> tuple[Path | None, str | None]:
    """Walk link path components checking every intermediate/leaf component for symlinks/reparse/escape."""
    cur = doc_dir
    for part in unquoted.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            cur = cur.parent
            try:
                cur_res = cur.resolve()
            except OSError:
                return None, "broken"
            if cur_res != resolved_root and resolved_root not in cur_res.parents:
                return None, "escaped"
            continue
        cur = cur / part
        if os.path.lexists(cur):
            try:
                st = os.lstat(cur)
            except OSError:
                return None, "escaped"
            if _is_symlink_or_reparse(st):
                return None, "escaped"
    try:
        resolved_dest = cur.resolve()
    except OSError:
        return None, "broken"
    if resolved_dest != resolved_root and resolved_root not in resolved_dest.parents:
        return None, "escaped"
    return cur, None


def check_doc_links_parity(repo_root: Path) -> dict[str, Any]:
    """Verify relative file/image links and GitHub #heading anchors across active docs (zero network).

    Adapted from the README/docs link and anchor check pattern in
    ``bsafdi/axionMultiPhysics`` (``scripts/docs/check_readme.py``, BSD-3-Clause),
    extended across active docs with nested-badge extraction and repo-root containment.
    """
    resolved_root = repo_root.resolve()
    docs = _active_docs(repo_root)
    anchor_cache: dict[Path, set[str]] = {}
    broken_targets: list[dict[str, Any]] = []
    broken_anchors: list[dict[str, Any]] = []
    escaped_targets: list[dict[str, Any]] = []
    links_checked = 0

    for doc in docs:
        rel_doc = doc.relative_to(repo_root).as_posix()
        text = _read_regular_utf8(doc, repo_root=repo_root)
        for lineno, target in _extract_doc_links(text):
            if not target or _SCHEME_RE.match(target):
                continue
            links_checked += 1
            path_part, _, frag = target.partition("#")
            path_no_query = path_part.split("?", 1)[0]
            unquoted = urllib.parse.unquote(path_no_query)
            if _is_unsafe_link_path(path_no_query) or _is_unsafe_link_path(unquoted):
                escaped_targets.append({"doc": rel_doc, "line": lineno, "target": target})
                continue
            if not unquoted:
                dest = doc
            else:
                # Anchor start_dir to resolved_root so relative --repo . never clips Path('.').parent.
                start_dir = (resolved_root / doc.relative_to(repo_root)).parent
                dest_checked, err = _walk_checked_target(start_dir, unquoted, resolved_root)
                if err == "escaped":
                    escaped_targets.append({"doc": rel_doc, "line": lineno, "target": target})
                    continue
                if err == "broken" or dest_checked is None:
                    broken_targets.append({"doc": rel_doc, "line": lineno, "target": target})
                    continue
                dest = dest_checked
            if not dest.exists():
                broken_targets.append({"doc": rel_doc, "line": lineno, "target": target})
                continue
            if frag and dest.is_file() and dest.suffix.lower() == ".md":
                ufrag = urllib.parse.unquote(frag).lower()
                try:
                    valid_anchors = _heading_anchors(dest, anchor_cache, repo_root=repo_root)
                except ValueError:
                    escaped_targets.append({"doc": rel_doc, "line": lineno, "target": target})
                    continue
                if ufrag not in valid_anchors:
                    broken_anchors.append({
                        "doc": rel_doc,
                        "line": lineno,
                        "target": target,
                        "anchor": ufrag,
                    })

    ok = not (broken_targets or broken_anchors or escaped_targets)
    return {
        "schema": DOC_LINKS_SCHEMA,
        "ok": ok,
        "docs_checked": len(docs),
        "links_checked": links_checked,
        "broken_targets": broken_targets,
        "broken_anchors": broken_anchors,
        "escaped_targets": escaped_targets,
    }


def _ast_const_strings(node: ast.AST, env: dict[str, set[str]]) -> set[str]:
    if isinstance(node, (ast.Set, ast.List, ast.Tuple)):
        return {
            elt.value
            for elt in node.elts
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
        }
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("frozenset", "set"):
        if len(node.args) == 1:
            return _ast_const_strings(node.args[0], env)
    if isinstance(node, ast.Name) and node.id in env:
        return set(env[node.id])
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Sub):
        return _ast_const_strings(node.left, env) - _ast_const_strings(node.right, env)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _ast_const_strings(node.left, env) | _ast_const_strings(node.right, env)
    return set()


def _ast_string_dict(node: ast.AST) -> dict[str, str]:
    if not isinstance(node, ast.Dict):
        return {}
    out: dict[str, str] = {}
    for k, v in zip(node.keys, node.values):
        if (
            isinstance(k, ast.Constant)
            and isinstance(k.value, str)
            and isinstance(v, ast.Constant)
            and isinstance(v.value, str)
        ):
            out[k.value] = v.value
    return out


def _extract_module_bindings(tree: ast.Module) -> tuple[dict[str, set[str]], dict[str, dict[str, str]]]:
    sets_env: dict[str, set[str]] = {}
    dicts_env: dict[str, dict[str, str]] = {}
    for node in tree.body:
        target_name: str | None = None
        value: ast.AST | None = None
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            target_name = node.targets[0].id
            value = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            target_name = node.target.id
            value = node.value
        if target_name is None or value is None:
            continue
        vals = _ast_const_strings(value, sets_env)
        if vals:
            sets_env[target_name] = vals
        mapping = _ast_string_dict(value)
        if mapping:
            dicts_env[target_name] = mapping
    return sets_env, dicts_env


def _ast_string_expr_values(node: ast.AST) -> set[str]:
    """Extract constant string literal values from a Constant, IfExp, or JoinedStr template."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return {node.value}
    if isinstance(node, ast.IfExp):
        return _ast_string_expr_values(node.body) | _ast_string_expr_values(node.orelse)
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for val in node.values:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                parts.append(val.value)
            elif isinstance(val, ast.FormattedValue) and isinstance(val.value, ast.Name):
                parts.append(f"<{val.value.id}>")
            else:
                parts.append("<value>")
        rendered = "".join(parts)
        return {rendered} if rendered else set()
    return set()


def extract_diagnostic_codes(repo_root: Path) -> dict[str, Any]:
    """Statically extract closed diagnostic/warning/error code registries via AST (zero exec)."""
    # 1. vault_lint_extensions.py (WARNING_CODES & PROMOTABLE_CODES)
    lint_path = repo_root / "skills" / "agentic-vault" / "scripts" / "vault_lint_extensions.py"
    lint_tree = ast.parse(_read_regular_utf8(lint_path, repo_root=repo_root))
    lint_sets, _ = _extract_module_bindings(lint_tree)
    warning_codes = sorted(lint_sets.get("WARNING_CODES", set()))
    promotable_codes = set(lint_sets.get("PROMOTABLE_CODES", set()))
    lint_rows = [
        {
            "code": code,
            "kind": "promotable" if code in promotable_codes else "warning_only",
        }
        for code in warning_codes
    ]

    # 2. vault_doctor.py (reason codes, states, misplaced & CLI-only config keys)
    doc_path = repo_root / "skills" / "agentic-vault" / "scripts" / "vault_doctor.py"
    doc_tree = ast.parse(_read_regular_utf8(doc_path, repo_root=repo_root))
    doc_sets, doc_dicts = _extract_module_bindings(doc_tree)
    doctor_reasons: set[str] = set()
    for node in ast.walk(doc_tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id in ("_terminal_report", "_base_section", "_host_report"):
                if len(node.args) >= 2:
                    doctor_reasons.update(_ast_string_expr_values(node.args[1]))
            elif node.func.id == "_explain_unavailable":
                if len(node.args) >= 1:
                    doctor_reasons.update(_ast_string_expr_values(node.args[0]))
        elif isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                if isinstance(k, ast.Constant) and k.value == "reason_code" and v is not None:
                    doctor_reasons.update(_ast_string_expr_values(v))
        elif isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id == "reason_code":
                    doctor_reasons.update(_ast_string_expr_values(node.value))
        elif isinstance(node, ast.FunctionDef):
            if node.name == "_truncation_state":
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Return) and isinstance(sub.value, ast.Tuple) and len(sub.value.elts) == 3:
                        doctor_reasons.update(_ast_string_expr_values(sub.value.elts[1]))
            elif node.name == "_resolve_host_executable":
                for sub in ast.walk(node):
                    if (
                        isinstance(sub, ast.Return)
                        and isinstance(sub.value, ast.Tuple)
                        and len(sub.value.elts) == 2
                        and isinstance(sub.value.elts[0], ast.Constant)
                        and sub.value.elts[0].value is None
                    ):
                        doctor_reasons.update(_ast_string_expr_values(sub.value.elts[1]))
            elif node.name == "_run_host_version":
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Return) and isinstance(sub.value, ast.Tuple) and len(sub.value.elts) == 2:
                        for code in _ast_string_expr_values(sub.value.elts[0]):
                            if code != "completed":
                                doctor_reasons.add(code)

    # 3. vault_derived_audit.py (T1-T4 failure & exception categories)
    audit_path = repo_root / "skills" / "agentic-vault" / "scripts" / "vault_derived_audit.py"
    audit_tree = ast.parse(_read_regular_utf8(audit_path, repo_root=repo_root))
    audit_failures: set[str] = set()
    audit_exceptions: set[str] = set()
    for node in ast.walk(audit_tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in ("fail", "exc") and node.args:
                vals = _ast_string_expr_values(node.args[0])
                if node.func.attr == "fail":
                    audit_failures.update(vals)
                else:
                    audit_exceptions.update(vals)
        elif isinstance(node, ast.FunctionDef) and node.name == "_is_in_index_scope":
            for sub in ast.walk(node):
                if (
                    isinstance(sub, ast.Return)
                    and isinstance(sub.value, ast.Tuple)
                    and len(sub.value.elts) == 2
                    and isinstance(sub.value.elts[0], ast.Constant)
                    and sub.value.elts[0].value is False
                ):
                    audit_exceptions.update(_ast_string_expr_values(sub.value.elts[1]))

    # 4. eval_integrity.py (ALLOWED_ERROR_CODES)
    eval_path = repo_root / "scripts" / "eval_integrity.py"
    eval_tree = ast.parse(_read_regular_utf8(eval_path, repo_root=repo_root))
    eval_sets, _ = _extract_module_bindings(eval_tree)
    eval_error_codes = sorted(eval_sets.get("ALLOWED_ERROR_CODES", set()))

    return {
        "lint_warnings": lint_rows,
        "doctor_warning_states": sorted(doc_sets.get("WARNING_STATES", set())),
        "doctor_fatal_states": sorted(doc_sets.get("FATAL_STATES", set())),
        "doctor_reason_codes": sorted(doctor_reasons),
        "doctor_misplaced_keys": sorted(doc_dicts.get("_MISPLACED_CONFIG_KEYS", {}).items()),
        "doctor_cli_only_keys": sorted(doc_dicts.get("_CLI_ONLY_CONFIG_KEYS", {}).items()),
        "derived_audit_failures": sorted(audit_failures),
        "derived_audit_exceptions": sorted(audit_exceptions),
        "eval_integrity_errors": eval_error_codes,
    }


def render_diagnostic_code_catalog(repo_root: Path) -> str:
    """Deterministically render ``docs/diagnostic-codes.md`` from AST-extracted code tables.

    Adapted from ``scripts/docs/gen_error_codes.py`` in ``bsafdi/axionMultiPhysics``
    (BSD-3-Clause); zero code execution, deterministic LF-only Markdown output.
    """
    data = extract_diagnostic_codes(repo_root)
    lines = [
        "# Diagnostic, warning and error code catalog",
        "",
        "<!-- Generated by scripts/verify_doc_code_parity.py --write-code-catalog; do not edit by hand. -->",
        "",
        "Machine-checked reference of closed diagnostic, warning, failure and config-key",
        "codes extracted statically via Python AST from the core engine and verifier",
        "scripts. Regenerate with:",
        "",
        "```text",
        "python scripts/verify_doc_code_parity.py --write-code-catalog docs/diagnostic-codes.md",
        "```",
        "",
        "Verify parity (fails closed on any drift):",
        "",
        "```text",
        "python scripts/verify_doc_code_parity.py --repo . --check-doc-links --check-code-catalog --json",
        "```",
        "",
        "## Lint extension warning codes (`skills/agentic-vault/scripts/vault_lint_extensions.py`)",
        "",
        "| code | promotion |",
        "|---|---|",
    ]
    for row in data["lint_warnings"]:
        lines.append(f"| `{row['code']}` | `{row['kind']}` |")

    lines.extend([
        "",
        "## Doctor states and reason codes (`skills/agentic-vault/scripts/vault_doctor.py`)",
        "",
        f"- Warning states: {', '.join(f'`{s}`' for s in data['doctor_warning_states'])}",
        f"- Fatal states: {', '.join(f'`{s}`' for s in data['doctor_fatal_states'])}",
        "",
        "| reason_code |",
        "|---|",
    ])
    for code in data["doctor_reason_codes"]:
        lines.append(f"| `{code}` |")

    lines.extend([
        "",
        "### Doctor misplaced nested config keys (`misplaced_key`)",
        "",
        "| top-level key | expected_section |",
        "|---|---|",
    ])
    for key, sec in data["doctor_misplaced_keys"]:
        lines.append(f"| `{key}` | `{sec}` |")

    lines.extend([
        "",
        "### Doctor CLI-only config keys (`cli_only_key`)",
        "",
        "| config key | cli_flag |",
        "|---|---|",
    ])
    for key, flag in data["doctor_cli_only_keys"]:
        lines.append(f"| `{key}` | `{flag}` |")

    lines.extend([
        "",
        "## Derived-view audit categories (`skills/agentic-vault/scripts/vault_derived_audit.py`)",
        "",
        "| tier | category |",
        "|---|---|",
    ])
    for code in data["derived_audit_failures"]:
        lines.append(f"| `failure` | `{code}` |")
    for code in data["derived_audit_exceptions"]:
        lines.append(f"| `exception` | `{code}` |")

    lines.extend([
        "",
        "## Evaluation integrity error codes (`scripts/eval_integrity.py`)",
        "",
        "| error_code |",
        "|---|",
    ])
    for code in data["eval_integrity_errors"]:
        lines.append(f"| `{code}` |")

    return "\n".join(lines) + "\n"


def write_diagnostic_code_catalog(repo_root: Path, output_path: Path) -> dict[str, Any]:
    """Atomically write LF-only rendered catalog to ``output_path`` (refusing symlinks/junctions)."""
    if _has_symlink_or_reparse_in_chain(output_path, _default_stop_roots(repo_root)):
        raise ValueError("catalog_output_symlink_refused")
    rendered = render_diagnostic_code_catalog(repo_root)
    payload = rendered.encode("utf-8")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if _has_symlink_or_reparse_in_chain(output_path, _default_stop_roots(repo_root)):
        raise ValueError("catalog_output_symlink_refused")
    fd, tmp_name = tempfile.mkstemp(prefix=".diag-catalog-", suffix=".tmp", dir=str(output_path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
        os.replace(tmp_name, output_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return {
        "schema": CODE_CATALOG_SCHEMA,
        "status": "written",
        "path": output_path.as_posix(),
        "bytes": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
    }


def check_code_catalog_parity(
    repo_root: Path,
    catalog_path: Path | None = None,
) -> dict[str, Any]:
    """Compare committed diagnostic-code catalog against AST-generated bytes (fail closed)."""
    target = catalog_path if catalog_path is not None else (repo_root / DEFAULT_CODE_CATALOG_REL)
    expected = render_diagnostic_code_catalog(repo_root)
    expected_sha = hashlib.sha256(expected.encode("utf-8")).hexdigest()
    try:
        rel_label = target.resolve().relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        rel_label = target.name
    if not os.path.lexists(target):
        return {
            "schema": CODE_CATALOG_SCHEMA,
            "ok": False,
            "catalog_path": rel_label,
            "reason": "missing_catalog",
            "expected_sha256": expected_sha,
            "actual_sha256": None,
            "drift_detected": True,
        }
    try:
        actual = _read_regular_utf8(target, repo_root=repo_root).replace("\r\n", "\n")
    except (OSError, ValueError):
        return {
            "schema": CODE_CATALOG_SCHEMA,
            "ok": False,
            "catalog_path": rel_label,
            "reason": "unreadable_or_unsafe_catalog",
            "expected_sha256": expected_sha,
            "actual_sha256": None,
            "drift_detected": True,
        }
    actual_sha = hashlib.sha256(actual.encode("utf-8")).hexdigest()
    matched = actual == expected
    return {
        "schema": CODE_CATALOG_SCHEMA,
        "ok": matched,
        "catalog_path": rel_label,
        "reason": "matched" if matched else "catalog_drift",
        "expected_sha256": expected_sha,
        "actual_sha256": actual_sha,
        "drift_detected": not matched,
    }


def run_parity_gate(
    repo_root: Path,
    *,
    audit_report_path: Path | None = None,
    forbid_not_read: bool = False,
    required_read_clean: list[str] | tuple[str, ...] | None = None,
    check_doc_links: bool = False,
    check_code_catalog: bool = False,
    code_catalog_path: Path | None = None,
) -> dict[str, Any]:
    if type(forbid_not_read) is not bool:
        raise ValueError("invalid_override_options")
    req_paths = _validate_required_read_clean(required_read_clean)
    if (forbid_not_read or req_paths) and audit_report_path is None:
        raise ValueError("audit_override_requires_audit_report")
    if code_catalog_path is not None and not check_code_catalog:
        raise ValueError("code_catalog_path_requires_check_code_catalog")
    cli_res = check_cli_flag_parity(repo_root)
    sec_res = check_security_claims_parity(repo_root)
    doc_links_res = check_doc_links_parity(repo_root) if check_doc_links else None
    code_catalog_res = (
        check_code_catalog_parity(repo_root, code_catalog_path)
        if check_code_catalog
        else None
    )
    audit_res = None
    if audit_report_path is not None:
        try:
            parsed = _loads_strict_json(audit_report_path.read_text(encoding="utf-8"))
        except OSError as exc:
            audit_res = {"ok": False, "verdict": None, "errors": [f"invalid_audit_json:{type(exc).__name__}"]}
        except ValueError as exc:
            audit_res = {"ok": False, "verdict": None, "errors": [f"invalid_audit_json:{exc}"]}
        else:
            audit_res = validate_audit_report(
                parsed,
                forbid_not_read=forbid_not_read,
                required_read_clean=req_paths or None,
            )
    ok = (
        cli_res["ok"]
        and sec_res["ok"]
        and (doc_links_res is None or doc_links_res["ok"])
        and (code_catalog_res is None or code_catalog_res["ok"])
        and (audit_res is None or (audit_res["ok"] and audit_res.get("verdict") == "PASS"))
    )
    out: dict[str, Any] = {
        "schema": SCHEMA,
        "status": "pass" if ok else "fail",
        "cli_flag_parity": cli_res,
        "security_claims_parity": sec_res,
        "audit_report": audit_res,
    }
    if doc_links_res is not None:
        out["doc_links_parity"] = doc_links_res
    if code_catalog_res is not None:
        out["code_catalog_parity"] = code_catalog_res
    return out


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify bidirectional doc-vs-code CLI/SECURITY parity, doc links/anchors, diagnostic-code catalog, and optional adversarial audit reports."
    )
    parser.add_argument(
        "--repo",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Repository root directory (defaults to this repository).",
    )
    parser.add_argument(
        "--audit-report",
        type=Path,
        default=None,
        help="Optional JSON adversarial security audit report to validate fail-closed.",
    )
    parser.add_argument(
        "--forbid-not-read",
        action="store_true",
        help="With --audit-report, fail closed if coverage.not_read is non-empty.",
    )
    parser.add_argument(
        "--require-read-clean",
        action="append",
        default=None,
        dest="required_read_clean",
        help="With --audit-report, require this repo-relative POSIX path in coverage.read_clean (repeatable).",
    )
    parser.add_argument(
        "--check-doc-links",
        action="store_true",
        help="Also verify relative file/image links and GitHub #heading anchors across active docs (zero network).",
    )
    parser.add_argument(
        "--check-code-catalog",
        action="store_true",
        help="Also verify docs/diagnostic-codes.md (or --code-catalog) matches AST-extracted code tables byte-for-byte.",
    )
    parser.add_argument(
        "--code-catalog",
        type=Path,
        default=None,
        help="Optional path to diagnostic code catalog markdown file when --check-code-catalog is set.",
    )
    parser.add_argument(
        "--write-code-catalog",
        type=Path,
        default=None,
        help="Generate and atomically write the AST-extracted diagnostic code catalog to PATH and exit.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit JSON output.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    args = build_parser().parse_args(argv)
    if args.write_code_catalog is not None:
        try:
            res = write_diagnostic_code_catalog(args.repo, args.write_code_catalog)
        except (OSError, ValueError, SyntaxError) as exc:
            err = {"schema": CODE_CATALOG_SCHEMA, "status": "error", "error": type(exc).__name__}
            print(json.dumps(err, ensure_ascii=False))
            return 2
        if args.as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2, sort_keys=True))
        else:
            print(f"[WRITTEN] {res['path']} ({res['bytes']} bytes, sha256={res['sha256'][:12]})")
        return 0
    try:
        report = run_parity_gate(
            args.repo,
            audit_report_path=args.audit_report,
            forbid_not_read=args.forbid_not_read,
            required_read_clean=args.required_read_clean,
            check_doc_links=args.check_doc_links,
            check_code_catalog=args.check_code_catalog,
            code_catalog_path=args.code_catalog,
        )
    except (OSError, ValueError, SyntaxError, json.JSONDecodeError) as exc:
        err = {"schema": SCHEMA, "status": "error", "error": type(exc).__name__}
        print(json.dumps(err, ensure_ascii=False))
        return 2

    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        cli = report["cli_flag_parity"]
        sec = report["security_claims_parity"]
        print(
            f"[{report['status'].upper()}] cli_flags(scripts={cli['scripts_checked']}, "
            f"invocations={cli['invocations_checked']}, undocumented={len(cli['undocumented_flags'])}, "
            f"phantom={len(cli['phantom_doc_flags'])}) "
            f"security_claims(paths={sec['checked_paths']}, broken={len(sec['broken_security_paths'])}, "
            f"missing_docs={len(sec['missing_surface_docs'])}, missing_tests={len(sec['missing_surface_tests'])})"
        )
        if "doc_links_parity" in report:
            dl = report["doc_links_parity"]
            print(
                f"doc_links_parity(docs={dl['docs_checked']}, links={dl['links_checked']}, "
                f"broken_targets={len(dl['broken_targets'])}, broken_anchors={len(dl['broken_anchors'])}, "
                f"escaped={len(dl['escaped_targets'])})"
            )
        if "code_catalog_parity" in report:
            cc = report["code_catalog_parity"]
            print(
                f"code_catalog_parity(path={cc['catalog_path']}, reason={cc['reason']}, "
                f"drift={str(cc['drift_detected']).lower()})"
            )
        scopes = cli["cli_script_enumeration"]
        print(
            "cli_script_enumeration("
            + "".join(
                f"{name}_found={scope['found']}, {name}_compared={scope['compared']}, "
                f"{name}_not_compared={len(scope['not_compared'])}, "
                for name, scope in scopes.items()
            )
            + f"unparsed={sum(len(scope['unparsed']) for scope in scopes.values())})"
        )
    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
