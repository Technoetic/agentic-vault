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
import json
import os
import posixpath
import re
import stat
import sys
import unicodedata
import warnings
from pathlib import Path
from typing import Any


SCHEMA = "agentic-vault/doc-code-parity/v1"
AUDIT_REPORT_SCHEMA = "agentic-vault/security-audit-report/v1"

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

_FENCE_RE = re.compile(r"^([`~]{3,})([^\n]*)$")
_FLAG_RE = re.compile(r"(?<![\w-])(--[a-z][a-z0-9-]*)")
_BACKTICK_RE = re.compile(r"`([^`\s]+)`")
_SCRIPT_CALL_RE = re.compile(r"(?:^|[\s/\\\"'])([a-zA-Z0-9_]+\.py)(?=[\s\"']|$)")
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
                open_fence = m.group(1)
                open_lang = m.group(2).strip().lower()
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


def run_parity_gate(
    repo_root: Path,
    *,
    audit_report_path: Path | None = None,
    forbid_not_read: bool = False,
    required_read_clean: list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    if type(forbid_not_read) is not bool:
        raise ValueError("invalid_override_options")
    req_paths = _validate_required_read_clean(required_read_clean)
    if (forbid_not_read or req_paths) and audit_report_path is None:
        raise ValueError("audit_override_requires_audit_report")
    cli_res = check_cli_flag_parity(repo_root)
    sec_res = check_security_claims_parity(repo_root)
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
        and (audit_res is None or (audit_res["ok"] and audit_res.get("verdict") == "PASS"))
    )
    return {
        "schema": SCHEMA,
        "status": "pass" if ok else "fail",
        "cli_flag_parity": cli_res,
        "security_claims_parity": sec_res,
        "audit_report": audit_res,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify bidirectional doc-vs-code CLI/SECURITY parity and optional adversarial audit reports."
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
    try:
        report = run_parity_gate(
            args.repo,
            audit_report_path=args.audit_report,
            forbid_not_read=args.forbid_not_read,
            required_read_clean=args.required_read_clean,
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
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
