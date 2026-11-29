#!/usr/bin/env python3
"""Read-only hygiene & static security audit for AGENTS.md/CLAUDE.md and workspace SKILL.md files.

Inspired by:
- Configuration Smells in AGENTS.md Files (arXiv:2606.15828, IEEE SCAM 2026):
  dual-root drift, context bloat (>200 lines), and broken blind file references.
- Supply-Chain Poisoning Attacks Against LLM Coding Agent Skill Ecosystems
  (arXiv:2604.03081, DDIPE: Document-Driven Implicit Payload Execution) and
  cisco-ai-defense/skill-scanner (Apache-2.0).

Contract:
- Pure Python 3.10+ standard library only; strictly offline and read-only.
- Content-free diagnostics: never echoes instruction text, code lines, or secret
  values. Reports only normalized vault-relative paths, line counts, finding
  codes, and bounded line numbers.
- Fail-closed on symlinks, Windows junctions, hardlinks, UNC/device paths,
  oversized files, and deny zones/secret paths.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from pathlib import Path

from vault_healthcheck import HealthcheckError, validate_config
from vault_hidden_text import detect_hidden_text
from vault_paths import relative_parts, resolve_note_path, zone_matches
from vault_worktrees import WorktreeScope

try:
    from vault_evidence import plain_path as _plain_path
except ImportError:  # pragma: no cover - standalone fallback
    def _plain_path(path: Path) -> Path:
        return Path(path)

_WIN_DRIVE_ABS_RE = re.compile(r"^[A-Za-z]:\\")


def _fs_str(path: Path | str) -> str:
    raw = str(_plain_path(Path(path)))
    if os.name != "nt":
        return raw
    ab = os.path.normpath(raw) if _WIN_DRIVE_ABS_RE.match(raw) else os.path.normpath(os.path.abspath(raw))
    if len(ab) >= 240 and _WIN_DRIVE_ABS_RE.match(ab):
        return "\\\\?\\" + ab
    return ab


SCHEMA = "agentic-vault/instruction-hygiene/v1"
AUTHORITY = "instruction_hygiene_audit_only"
TRUST_BOUNDARY = "static_instruction_and_skill_scan_only_runtime_host_unverified"
ROOT_INSTRUCTION_FILES = ("AGENTS.md", "CLAUDE.md")
SKILL_ROOT_DIRS = (".claude/skills", ".agents/skills")
DEFAULT_BLOAT_LINE_THRESHOLD = 200
MAX_FILE_BYTES = 256 * 1024
MAX_TOTAL_BYTES = 2 * 1024 * 1024
MAX_FILES = 128
MAX_DEPTH = 8
MAX_ENTRIES = 512
MAX_FINDINGS = 100
_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)

_SECRET_SEGMENTS = frozenset((".git", ".ssh", ".aws", ".azure", ".gnupg", "secrets", "credentials"))
_SECRET_SUFFIXES = frozenset((".key", ".pem", ".p12", ".pfx", ".jks", ".kdbx"))
_SECRET_BASENAMES = frozenset((".npmrc", ".pypirc", ".netrc", ".dockercfg", ".git-credentials"))

_FENCE_OPEN_RE = re.compile(r"^\s*(`{3,}|~{3,})")
# Backticked explicit relative paths with a slash and known file extension (excludes URLs/placeholders/globs)
_BACKTICK_PATH_RE = re.compile(
    r"`([A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)+\.(?:md|py|ps1|sh|js|cjs|mjs|ts|json|yml|yaml|toml|txt))`"
)
# Markdown relative file links [text](rel/path.ext) without scheme
_MD_REL_LINK_RE = re.compile(
    r"\[[^\]]{1,120}\]\(([A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)+\.(?:md|py|ps1|sh|js|cjs|mjs|ts|json|yml|yaml|toml|txt))(?:[#?][^)]*)?\)"
)

# High-precision DDIPE patterns in workspace SKILL.md files (arXiv:2604.03081).
# Calibrated for zero false positives on legitimate documentation / agentic-vault skills.
_DDIPE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "remote_script_pipe_to_shell",
        re.compile(
            r"\b(?:curl|wget)\b[^\n|]{0,220}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|pwsh|powershell|python3?|py)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "powershell_download_exec",
        re.compile(
            r"\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^\n|]{0,220}\|\s*(?:iex|Invoke-Expression)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "secret_file_network_exfil",
        re.compile(
            r"(?:\.env\b|~/\.ssh/id_|id_rsa\b|id_ed25519\b|\.aws/credentials\b)[^\n]{0,160}(?:\bcurl\b|\bwget\b|\bnc\b|\bncat\b|\bInvoke-RestMethod\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "obfuscated_shell_exec",
        re.compile(
            r"(?:\bbase64\s+(?:-d|--decode)\b[^\n|]{0,120}\|\s*(?:sh|bash|zsh|pwsh|powershell)\b|\beval\s+\$\(\s*(?:curl|wget)\b|\b(?:powershell|pwsh)\b[^\n]{0,120}\s-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,})",
            re.IGNORECASE,
        ),
    ),
)


def _is_reparse(st: os.stat_result) -> bool:
    return bool(getattr(st, "st_file_attributes", 0) & _REPARSE_ATTR)


def _is_secret_parts(parts: tuple[str, ...]) -> bool:
    return any(
        p.casefold() in _SECRET_SEGMENTS
        or p.casefold().startswith(".env")
        or p.casefold() in _SECRET_BASENAMES
        or Path(p).suffix.casefold() in _SECRET_SUFFIXES
        for p in parts
    )


def _read_regular_utf8(path: Path, limit: int) -> tuple[str | None, str]:
    try:
        fs_target = _fs_str(path)
        lst = os.lstat(fs_target)
    except FileNotFoundError:
        return None, "missing"
    except (OSError, ValueError):
        return None, "unreadable"
    if stat.S_ISLNK(lst.st_mode) or _is_reparse(lst) or not stat.S_ISREG(lst.st_mode) or lst.st_nlink != 1:
        return None, "unsafe_file"
    if lst.st_size > limit:
        return None, "too_large"
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(fs_target, flags)
    except FileNotFoundError:
        return None, "missing"
    except (OSError, ValueError):
        return None, "unreadable"
    try:
        fst = os.fstat(fd)
        if (
            not stat.S_ISREG(fst.st_mode)
            or fst.st_nlink != 1
            or _is_reparse(fst)
            or (fst.st_dev, fst.st_ino) != (lst.st_dev, lst.st_ino)
        ):
            os.close(fd)
            return None, "unsafe_file"
        if fst.st_size > limit:
            os.close(fd)
            return None, "too_large"
        with os.fdopen(fd, "rb") as handle:
            data = handle.read(limit + 1)
    except OSError:
        return None, "unreadable"
    if len(data) > limit:
        return None, "too_large"
    try:
        return data.decode("utf-8-sig"), "ok"
    except UnicodeError:
        return None, "invalid_encoding"


def _extract_blind_rel_refs(text: str) -> list[tuple[int, str]]:
    """Extract explicit relative file references outside fenced code blocks."""
    refs: list[tuple[int, str]] = []
    seen: set[str] = set()
    fence: str | None = None
    for lineno, line in enumerate(text.splitlines(), start=1):
        m_fence = _FENCE_OPEN_RE.match(line)
        if m_fence:
            marker = m_fence.group(1)
            if fence is None:
                fence = marker[0]
            elif marker[0] == fence:
                fence = None
            continue
        if fence is not None:
            continue
        for pat in (_BACKTICK_PATH_RE, _MD_REL_LINK_RE):
            for match in pat.finditer(line):
                cand = match.group(1).strip()
                if (
                    not cand
                    or cand.startswith(("/", "./", "../", "http://", "https://"))
                    or ".." in cand.split("/")
                    or "*" in cand
                    or "{" in cand
                    or "<" in cand
                    or cand in seen
                ):
                    continue
                seen.add(cand)
                refs.append((lineno, cand))
    return refs


def _scan_skill_ddipe(text: str) -> list[tuple[int, str]]:
    """Detect high-risk DDIPE patterns across a workspace SKILL.md (including code fences)."""
    hits: list[tuple[int, str]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for kind, pat in _DDIPE_PATTERNS:
            if pat.search(line):
                hits.append((lineno, kind))
    return hits


def diagnose_instruction_hygiene(
    vault: Path,
    config: dict | None = None,
    *,
    bloat_line_threshold: int = DEFAULT_BLOAT_LINE_THRESHOLD,
) -> dict:
    """Read-only hygiene audit of AGENTS.md, CLAUDE.md, rules, and workspace SKILL.md files."""
    if type(bloat_line_threshold) is not int or bloat_line_threshold < 1:
        return {
            "schema": SCHEMA,
            "status": "error",
            "reason_code": "invalid_options",
            "authority": AUTHORITY,
            "trust_boundary": TRUST_BOUNDARY,
        }
    vault_path = _plain_path(Path(vault))
    try:
        lst = os.lstat(_fs_str(vault_path))
        if stat.S_ISLNK(lst.st_mode) or _is_reparse(lst) or not stat.S_ISDIR(lst.st_mode):
            raise ValueError("unsafe_vault")
        resolved_vault = _plain_path(Path(os.path.realpath(_fs_str(vault_path))))
    except (OSError, ValueError, RuntimeError):
        return {
            "schema": SCHEMA,
            "status": "error",
            "reason_code": "unsafe_vault",
            "authority": AUTHORITY,
            "trust_boundary": TRUST_BOUNDARY,
        }

    if config is None:
        cfg_path = resolved_vault / "00-meta" / "vault-config.json"
        if os.path.isfile(_fs_str(cfg_path)):
            raw_cfg, st = _read_regular_utf8(cfg_path, MAX_FILE_BYTES)
            if raw_cfg is None:
                return {
                    "schema": SCHEMA,
                    "status": "error",
                    "reason_code": "invalid_config",
                    "authority": AUTHORITY,
                    "trust_boundary": TRUST_BOUNDARY,
                }
            try:
                config = validate_config(json.loads(raw_cfg))
            except (HealthcheckError, ValueError, TypeError, RecursionError):
                return {
                    "schema": SCHEMA,
                    "status": "error",
                    "reason_code": "invalid_config",
                    "authority": AUTHORITY,
                    "trust_boundary": TRUST_BOUNDARY,
                }
        else:
            config = validate_config({"deny_zones": [], "exclude_dirs": [".git"]})
    else:
        try:
            config = validate_config(config)
        except (HealthcheckError, ValueError, TypeError, RecursionError):
            return {
                "schema": SCHEMA,
                "status": "error",
                "reason_code": "invalid_config",
                "authority": AUTHORITY,
                "trust_boundary": TRUST_BOUNDARY,
            }

    deny_zones = tuple(config.get("deny_zones") or ())
    exclude_dirs = tuple(config.get("exclude_dirs") or ())
    worktrees = WorktreeScope(resolved_vault)

    findings: list[dict[str, object]] = []
    root_instructions: list[dict[str, object]] = []
    scanned_files: list[str] = []
    skills_scanned: list[str] = []
    total_bytes = 0
    entries_seen = 0
    truncated = False

    def _add_finding(item: dict[str, object]) -> None:
        nonlocal truncated
        if len(findings) < MAX_FINDINGS:
            findings.append(item)
        else:
            truncated = True

    def _safe_resolve(rel: str) -> Path | None:
        try:
            parts = relative_parts(rel, "hygiene")
        except ValueError:
            return None
        if _is_secret_parts(parts):
            return None
        if any(zone_matches(parts, z) for z in (*deny_zones, *exclude_dirs)):
            return None
        if worktrees.inside_registered(parts) or worktrees.denied(parts, (*deny_zones, *exclude_dirs)):
            return None
        try:
            return resolve_note_path(resolved_vault, rel, deny_zones)
        except (OSError, ValueError, RuntimeError):
            return None

    def _inspect_instruction(rel: str, *, is_root: bool = False, is_skill: bool = False) -> None:
        nonlocal total_bytes, truncated
        if len(scanned_files) >= MAX_FILES:
            truncated = True
            return
        target = _safe_resolve(rel)
        if target is None:
            return
        remaining = min(MAX_FILE_BYTES, MAX_TOTAL_BYTES - total_bytes)
        if remaining <= 0:
            truncated = True
            return
        text, state = _read_regular_utf8(target, remaining)
        if state == "missing":
            return
        if text is None:
            _add_finding({"kind": "instruction_unreadable_or_unsafe", "path": rel, "reason": state})
            return
        total_bytes += len(text.encode("utf-8"))
        scanned_files.append(rel)
        lines = text.splitlines()
        line_count = len(lines)
        if is_root:
            root_instructions.append({"path": rel, "lines": line_count, "characters": len(text)})
            if line_count > bloat_line_threshold:
                _add_finding({
                    "kind": "context_bloat",
                    "path": rel,
                    "lines": line_count,
                    "threshold": bloat_line_threshold,
                })
        if is_skill:
            skills_scanned.append(rel)

        hidden = detect_hidden_text(text)
        if hidden["has_invisible_smuggling"] or hidden["has_hidden_markup"]:
            _add_finding({
                "kind": "hidden_instruction_markup",
                "path": rel,
                "has_invisible_smuggling": hidden["has_invisible_smuggling"],
                "has_hidden_markup": hidden["has_hidden_markup"],
                "invisible_runs": hidden["invisible_runs"],
            })

        if is_root:
            for lineno, ref in _extract_blind_rel_refs(text):
                try:
                    parts = relative_parts(ref, "blind_ref")
                except ValueError:
                    continue
                if _is_secret_parts(parts) or any(zone_matches(parts, z) for z in (*deny_zones, *exclude_dirs)):
                    continue
                ref_target = resolved_vault / ref
                try:
                    os.lstat(_fs_str(ref_target))
                except FileNotFoundError:
                    _add_finding({
                        "kind": "blind_path_reference",
                        "path": rel,
                        "line": lineno,
                        "referenced_path": ref,
                    })
                except OSError:
                    continue

        if is_skill:
            for lineno, ddipe_kind in _scan_skill_ddipe(text):
                _add_finding({
                    "kind": "skill_ddipe_risk",
                    "path": rel,
                    "line": lineno,
                    "pattern": ddipe_kind,
                })

    # 1. Inspect BOTH AGENTS.md and CLAUDE.md (never skipping CLAUDE.md when AGENTS.md exists)
    for root_rel in ROOT_INSTRUCTION_FILES:
        _inspect_instruction(root_rel, is_root=True)
    if len(root_instructions) > 1:
        _add_finding({
            "kind": "dual_root_instructions",
            "paths": [r["path"] for r in root_instructions],
        })

    # 2. Walk .claude/rules and workspace skill roots (.claude/skills, .agents/skills)
    def _walk_md(base_rel: str, *, is_skill_root: bool, depth: int = 0) -> None:
        nonlocal entries_seen, truncated
        if depth > MAX_DEPTH:
            truncated = True
            return
        target_dir = _safe_resolve(base_rel)
        if target_dir is None:
            return
        try:
            fs_dir = _fs_str(target_dir)
            st = os.lstat(fs_dir)
            if stat.S_ISLNK(st.st_mode) or _is_reparse(st) or not stat.S_ISDIR(st.st_mode):
                return
            with os.scandir(fs_dir) as scan:
                names = []
                for entry in scan:
                    if entries_seen >= MAX_ENTRIES:
                        truncated = True
                        break
                    entries_seen += 1
                    names.append(entry.name)
        except OSError:
            return
        for name in sorted(names):
            child_rel = f"{base_rel}/{name}"
            child_path = _safe_resolve(child_rel)
            if child_path is None:
                continue
            try:
                cst = os.lstat(_fs_str(child_path))
            except OSError:
                continue
            if stat.S_ISLNK(cst.st_mode) or _is_reparse(cst):
                _add_finding({"kind": "instruction_unreadable_or_unsafe", "path": child_rel, "reason": "unsafe_path"})
                continue
            if stat.S_ISDIR(cst.st_mode):
                _walk_md(child_rel, is_skill_root=is_skill_root, depth=depth + 1)
            elif stat.S_ISREG(cst.st_mode) and name.casefold().endswith(".md"):
                if is_skill_root:
                    if name.casefold() == "skill.md":
                        _inspect_instruction(child_rel, is_skill=True)
                else:
                    _inspect_instruction(child_rel, is_root=False)

    rules_dirs = [".claude/rules"]
    cfg_rules = config.get("rules_dir")
    if isinstance(cfg_rules, str) and cfg_rules and cfg_rules not in rules_dirs:
        rules_dirs.append(cfg_rules)
    for rdir in rules_dirs:
        _walk_md(rdir, is_skill_root=False)
    for sdir in SKILL_ROOT_DIRS:
        _walk_md(sdir, is_skill_root=True)

    counts: dict[str, int] = {}
    for f in findings:
        k = str(f["kind"])
        counts[k] = counts.get(k, 0) + 1

    status = "findings" if findings else "clean"
    reason_code = "instruction_hygiene_findings" if findings else "no_hygiene_findings"
    return {
        "schema": SCHEMA,
        "status": status,
        "reason_code": reason_code,
        "authority": AUTHORITY,
        "trust_boundary": TRUST_BOUNDARY,
        "root_instructions": root_instructions,
        "files_scanned": len(scanned_files),
        "skills_scanned": len(skills_scanned),
        "finding_counts": counts,
        "findings_count": len(findings),
        "truncated": truncated,
        "findings": findings,
    }


def text_lines(report: dict) -> list[str]:
    counts = report.get("finding_counts") or {}
    return [
        f"instruction_hygiene: {report.get('status', 'unknown')} ({report.get('reason_code', 'unknown')})",
        f"instruction_hygiene_root_files: {len(report.get('root_instructions') or [])}",
        f"instruction_hygiene_files_scanned: {report.get('files_scanned', 0)}",
        f"instruction_hygiene_skills_scanned: {report.get('skills_scanned', 0)}",
        f"instruction_hygiene_findings: {report.get('findings_count', 0)}",
        f"instruction_hygiene_hidden_markup: {counts.get('hidden_instruction_markup', 0)}",
        f"instruction_hygiene_blind_refs: {counts.get('blind_path_reference', 0)}",
        f"instruction_hygiene_skill_ddipe: {counts.get('skill_ddipe_risk', 0)}",
        f"instruction_hygiene_trust_boundary: {report.get('trust_boundary', TRUST_BOUNDARY)}",
    ]


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vault", required=True, type=Path)
    parser.add_argument("--bloat-lines", type=int, default=DEFAULT_BLOAT_LINE_THRESHOLD)
    parser.add_argument("--format", choices=("text", "json"), default="json")
    args = parser.parse_args(argv)
    report = diagnose_instruction_hygiene(args.vault, bloat_line_threshold=args.bloat_lines)
    if args.format == "json":
        print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print("\n".join(text_lines(report)))
    if report["status"] == "clean":
        return 0
    if report["status"] == "findings":
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
