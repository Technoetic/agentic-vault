#!/usr/bin/env python3
"""Read-only cross-auditor for untrusted derived views and reading aids (stdlib only).

Inspired by the untrusted reading-aid verification discipline in Andrew Sutherland's
independent MIT verification of Lean exports (``explorer_tests.py``, T1-T4 cross-checks
with explicit ``failures`` / ``exceptions`` / ``info`` separation):

- Treats ``00-meta/index.md`` and any caller-supplied derived-view manifest
  (``agentic-vault/derived-view/v1``) strictly as **untrusted reading aids** rather
  than sources of truth.
- Cross-checks them read-only against authoritative vault Markdown files on disk:
  - ``T1_names``: coverage partition (covered vs uncovered in-scope notes vs policy
    exceptions), ghost index entries, duplicate index entries, ambiguous basenames,
    and manifest node declarations.
  - ``T2_links``: reading-aid wikilink targets, prohibition of deny-zone or secret-path
    targets in the reading aid, and (when ``--view-manifest`` is supplied) lower/upper
    bound wikilink edge parity (``missing_edge`` / ``invented_edge``).
  - ``T3_source``: manifest SHA-256 identity against current file bytes, 1-based line
    range anchor containment (``range_missing_anchor``), and symlink/secret exclusion.
  - ``T4_closure``: root reachability closure over authoritative wikilinks, manifest
    ``used`` mark parity (``wrong_used_mark``), and declared-vs-measured count checks.

Strict 3-way exit contract:
  0  PASS        all checks passed with complete coverage (zero failures)
  1  FAIL        one or more audit failures or fail-closed incomplete coverage
  2  NO_VERDICT  usage error, invalid/symlink vault or manifest, duplicate-key JSON

Python 3.10+ standard library only; zero network calls; zero subprocess calls;
zero environment reads; never writes or modifies any vault file; never emits raw
note body or secret values.
"""
from __future__ import annotations

import argparse
from collections import Counter, deque
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any
import unicodedata

from secret_filter import contains_sensitive
from vault_healthcheck import HealthcheckError, validate_config
from vault_paths import fold_path_part, relative_parts, zone_matches


SCHEMA = "agentic-vault/derived-view-audit/v1"
VIEW_MANIFEST_SCHEMA = "agentic-vault/derived-view/v1"
AUTHORITY = "untrusted_reading_aid_audit_not_semantic_truth"

EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_NO_VERDICT = 2

CONFIG_REL = "00-meta/vault-config.json"
MAX_CONFIG_BYTES = 512 * 1024
MAX_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_NOTE_BYTES = 1024 * 1024
MAX_TOTAL_BYTES = 32 * 1024 * 1024
MAX_NOTES = 5000
MAX_MANIFEST_NODES = 2000
MAX_MANIFEST_EDGES_PER_NODE = 512
MAX_EXAMPLES_CAP = 50
DEFAULT_MAX_EXAMPLES = 10
MAX_EXAMPLE_CHARS = 120

_SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")
_WIKILINK_RE = re.compile(r"(!?)\[\[([^\[\]\r\n]+)\]\]")
_FENCE_LINE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
_REPARSE_FLAG = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_ESCAPE_CATEGORIES = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))
_ASSET_EMBED_SUFFIXES = frozenset((
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".bmp", ".ico", ".tif", ".tiff", ".avif",
    ".pdf", ".mp3", ".mp4", ".wav", ".ogg", ".m4a", ".webm", ".mov", ".avi", ".mkv",
    ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar",
    ".csv", ".tsv", ".xls", ".xlsx", ".doc", ".docx", ".ppt", ".pptx",
    ".canvas",
))

_BASE_DENY = (
    ".git", ".obsidian", "90-assets", "_archive", "_processed", "_completed",
    ".claude", ".codex", "node_modules",
)
_SECRET_NAMES = frozenset((
    "secrets", "secrets.json", "credentials.json", "tokens.json", "token.json",
    "private-key.pem", "service-account.json", "settings.json", "settings.local.json",
    "memoryhub-mcp",
))
_SECRET_SEGMENTS = frozenset((".ssh", ".aws", ".azure", ".gnupg", "secrets", "credentials"))
_SECRET_SUFFIXES = frozenset((".key", ".pem", ".p12", ".pfx", ".jks", ".kdbx"))
_SECRET_BASENAMES = frozenset((".npmrc", ".pypirc", ".netrc", ".dockercfg", ".git-credentials"))
_SECRET_STEMS = frozenset((
    "secret", "secrets", "credential", "credentials", "token", "tokens",
    "service-account", "service_account", "api-key", "api-keys",
    "api_key", "api_keys", "auth-config", "auth_config",
    "secret-config", "secret_config", "secrets-config", "secrets_config",
    "credentials-config", "credentials_config", "token-config", "token_config",
    "private-key", "private_key",
))


class AuditError(Exception):
    """Input, option, or safety failure preventing an audit verdict (exit 2)."""


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # noqa: ARG002 - never echo caller input
        raise AuditError("invalid_options")


def _is_symlink_or_reparse(st: os.stat_result) -> bool:
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _REPARSE_FLAG)


def _is_secret_parts(parts: tuple[str, ...]) -> bool:
    for part in parts:
        folded = part.casefold()
        if (
            folded in _SECRET_NAMES
            or folded in _SECRET_SEGMENTS
            or folded.startswith(".env")
            or folded in _SECRET_BASENAMES
            or Path(part).stem.casefold() in _SECRET_STEMS
            or Path(part).suffix.casefold() in _SECRET_SUFFIXES
        ):
            return True
    return False


def _is_denied_parts(parts: tuple[str, ...], deny_zones: tuple[str, ...]) -> bool:
    for zone in _BASE_DENY:
        if zone_matches(parts, zone):
            return True
    for zone in deny_zones:
        if zone_matches(parts, zone):
            return True
    return False


def _read_regular_bytes(path: Path, max_bytes: int, label: str) -> bytes:
    try:
        lst = os.lstat(path)
    except FileNotFoundError as exc:
        raise AuditError(f"{label}_missing") from exc
    except OSError as exc:
        raise AuditError(f"{label}_unreadable") from exc
    if _is_symlink_or_reparse(lst):
        raise AuditError(f"{label}_symlink_refused")
    if not stat.S_ISREG(lst.st_mode):
        raise AuditError(f"{label}_not_regular_file")
    if lst.st_size > max_bytes:
        raise AuditError(f"{label}_too_large")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = -1
    try:
        fd = os.open(os.fspath(path), flags)
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise AuditError(f"{label}_not_regular_file")
        if (os.name != "nt" or (lst.st_ino and fst.st_ino)) and (
            fst.st_dev != lst.st_dev or fst.st_ino != lst.st_ino
        ):
            raise AuditError(f"{label}_changed_during_read")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise AuditError(f"{label}_too_large")
            chunks.append(chunk)
        if os.name == "nt" and _is_symlink_or_reparse(os.lstat(path)):
            raise AuditError(f"{label}_symlink_refused")
        return b"".join(chunks)
    except AuditError:
        raise
    except OSError as exc:
        raise AuditError(f"{label}_unreadable") from exc
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate_json_key")
        out[key] = value
    return out


def _reject_nonfinite(token: str) -> Any:
    raise ValueError(f"nonfinite_json_number:{token}")


def _parse_strict_json_object(raw: bytes, label: str) -> dict[str, Any]:
    try:
        text = raw.decode("utf-8-sig")
        obj = json.loads(
            text,
            object_pairs_hook=_reject_dup_keys,
            parse_constant=_reject_nonfinite,
        )
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise AuditError(f"{label}_invalid_json") from exc
    if not isinstance(obj, dict):
        raise AuditError(f"{label}_not_object")
    return obj


def _check_vault_dir(vault: Path) -> Path:
    try:
        st = os.lstat(vault)
    except FileNotFoundError as exc:
        raise AuditError("vault_missing") from exc
    except OSError as exc:
        raise AuditError("vault_unreadable") from exc
    if _is_symlink_or_reparse(st):
        raise AuditError("vault_symlink_refused")
    if not stat.S_ISDIR(st.st_mode):
        raise AuditError("vault_not_directory")
    return vault.resolve()


def _safe_rel_path(vault_root: Path, rel: str, label: str) -> tuple[tuple[str, ...], Path]:
    try:
        parts = relative_parts(rel, label)
    except ValueError as exc:
        raise AuditError(f"{label}_unsafe_path") from exc
    cur = vault_root
    for segment in parts[:-1]:
        cur = cur / segment
        try:
            st = os.lstat(cur)
        except FileNotFoundError as exc:
            raise AuditError(f"{label}_missing") from exc
        except OSError as exc:
            raise AuditError(f"{label}_unreadable") from exc
        if _is_symlink_or_reparse(st) or not stat.S_ISDIR(st.st_mode):
            raise AuditError(f"{label}_symlink_refused")
    target = cur / parts[-1]
    return parts, target


def _sanitize_example(example: str) -> str:
    """Redact sensitive tokens, escape control/format characters, and bound length."""
    try:
        if contains_sensitive(example):
            return "[redacted]"
    except ValueError:
        return "[redacted]"
    out: list[str] = []
    for ch in example:
        if unicodedata.category(ch) in _ESCAPE_CATEGORIES:
            cp = ord(ch)
            if cp < 0x100:
                out.append(f"\\x{cp:02x}")
            elif cp < 0x10000:
                out.append(f"\\u{cp:04x}")
            else:
                out.append(f"\\U{cp:08x}")
        else:
            out.append(ch)
    cleaned = "".join(out)
    if len(cleaned) > MAX_EXAMPLE_CHARS:
        return cleaned[: MAX_EXAMPLE_CHARS - 3] + "..."
    return cleaned


class _TestBucket:
    """Three-tier reporting bucket (failures / exceptions / info), modeled on explorer_tests.py."""

    def __init__(self, key: str, title: str, max_examples: int) -> None:
        self.key = key
        self.title = title
        self.max_examples = max_examples
        self.counts: Counter[str] = Counter()
        self.failures: dict[str, dict[str, Any]] = {}
        self.exceptions: dict[str, dict[str, Any]] = {}
        self.info: dict[str, dict[str, Any]] = {}

    def count(self, name: str, delta: int = 1) -> None:
        self.counts[name] += delta

    def _add(
        self,
        store: dict[str, dict[str, Any]],
        category: str,
        example: str | None,
        why: str,
    ) -> None:
        entry = store.setdefault(category, {"count": 0, "why": why, "examples": []})
        entry["count"] += 1
        if why and not entry["why"]:
            entry["why"] = why
        if example is not None and len(entry["examples"]) < self.max_examples:
            entry["examples"].append(_sanitize_example(example))

    def fail(self, category: str, example: str | None = None, why: str = "") -> None:
        self._add(self.failures, category, example, why)

    def exc(self, category: str, example: str | None = None, why: str = "") -> None:
        self._add(self.exceptions, category, example, why)

    def record_info(self, category: str, example: str | None = None, why: str = "") -> None:
        self._add(self.info, category, example, why)

    @property
    def ok(self) -> bool:
        return not self.failures

    def to_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "status": "PASS" if self.ok else "FAIL",
            "counts": dict(sorted(self.counts.items())),
            "failures": dict(sorted(self.failures.items())),
            "exceptions": dict(sorted(self.exceptions.items())),
            "info": dict(sorted(self.info.items())),
        }


def _strip_frontmatter_and_parse(text: str) -> tuple[dict[str, str], str, int]:
    """Return (simple scalar frontmatter dict, body text, body_start_line_1based)."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, text, 1
    end_idx = -1
    for i in range(1, min(len(lines), 128)):
        if lines[i].strip() in ("---", "..."):
            end_idx = i
            break
    if end_idx < 0:
        return {}, text, 1
    meta: dict[str, str] = {}
    for line in lines[1:end_idx]:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or ":" not in stripped:
            continue
        k, _, v = stripped.partition(":")
        key = k.strip().casefold()
        val = v.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        if key and key not in meta:
            meta[key] = val
    return meta, "\n".join(lines[end_idx + 1:]), end_idx + 2


def _strip_inline_code_and_comments(line: str) -> tuple[str, bool]:
    """Linear-time strip of multi-backtick inline code spans and HTML comments on one line.

    Returns ``(visible_text, entered_unclosed_html_comment)``.
    """
    n = len(line)
    runs_by_len: dict[int, list[tuple[int, int]]] = {}
    run_idx: dict[int, int] = {}
    if "`" in line:
        p = 0
        while p < n:
            if line[p] == "`":
                q = p
                while q < n and line[q] == "`":
                    q += 1
                runs_by_len.setdefault(q - p, []).append((p, q))
                p = q
            else:
                p += 1

    out: list[str] = []
    i = 0
    while i < n:
        ch = line[i]
        if ch == "`":
            j = i
            while j < n and line[j] == "`":
                j += 1
            tick_len = j - i
            runs = runs_by_len.get(tick_len, ())
            idx = run_idx.get(tick_len, 0)
            while idx < len(runs) and runs[idx][0] < j:
                idx += 1
            run_idx[tick_len] = idx
            if idx < len(runs):
                i = runs[idx][1]
                run_idx[tick_len] = idx + 1
                continue
            out.append(line[i:j])
            i = j
            continue
        if line.startswith("<!--", i):
            # HTML5 §13.2.5.42 / CommonMark §4.6: <!--> and <!---> self-close on the same line.
            end = line.find("-->", i + 2)
            if end < 0:
                return "".join(out), True
            i = end + 3
            continue
        out.append(ch)
        i += 1
    return "".join(out), False


def _extract_wikilink_records(text: str) -> list[tuple[str, bool]]:
    """Extract ``(target, is_asset_embed)`` pairs outside fenced code blocks, inline code, and HTML comments."""
    records: list[tuple[str, bool]] = []
    in_fence_char: str | None = None
    in_fence_len = 0
    in_comment = False
    for raw_line in text.splitlines():
        if in_fence_char is not None:
            m = _FENCE_LINE_RE.match(raw_line)
            if m:
                fence, rest = m.group(1), m.group(2)
                if fence[0] == in_fence_char and len(fence) >= in_fence_len and not rest.strip():
                    in_fence_char = None
                    in_fence_len = 0
            continue

        line = raw_line
        from_comment_close = False
        if in_comment:
            end_idx = line.find("-->")
            if end_idx < 0:
                continue
            line = line[end_idx + 3:]
            in_comment = False
            from_comment_close = True

        if not from_comment_close:
            m = _FENCE_LINE_RE.match(line)
            if m:
                fence, rest = m.group(1), m.group(2)
                # CommonMark §4.5: backtick fence info strings may not contain backticks.
                if fence[0] == "~" or "`" not in rest:
                    in_fence_char = fence[0]
                    in_fence_len = len(fence)
                    continue

        visible, opened_comment = _strip_inline_code_and_comments(line)
        if opened_comment:
            in_comment = True
        for embed_flag, raw_link in _WIKILINK_RE.findall(visible):
            # Strip alias |... (including Obsidian table escaped pipe \|) and heading #...
            if "|" in raw_link:
                left = raw_link.split("|", 1)[0]
                if left.endswith("\\"):
                    left = left[:-1]
            else:
                left = raw_link
            core = left.split("#", 1)[0].strip()
            if not core:
                continue
            is_asset_embed = False
            if embed_flag == "!":
                suffix = Path(core.replace("\\", "/")).suffix.casefold()
                if suffix in _ASSET_EMBED_SUFFIXES:
                    is_asset_embed = True
            records.append((core, is_asset_embed))
    return records


def _extract_wikilinks(text: str) -> list[str]:
    """Extract non-asset wikilink targets outside fenced code blocks, inline code, and HTML comments."""
    return [core for core, is_asset in _extract_wikilink_records(text) if not is_asset]


def _fold_rel_path(rel: str) -> str:
    return "/".join(fold_path_part(p) for p in rel.split("/"))


def _normalize_target_key(raw: str) -> str:
    """Normalize a wikilink target into either a relative posix path or folded stem."""
    cleaned = raw.replace("\\", "/").strip()
    if cleaned.casefold().endswith(".md"):
        cleaned = cleaned[:-3]
    return cleaned


def _looks_like_denied_or_secret_target(raw: str, deny_zones: tuple[str, ...]) -> bool:
    cleaned = raw.replace("\\", "/").strip()
    if not cleaned:
        return False
    parts = tuple(seg for seg in cleaned.split("/") if seg)
    if not parts:
        return False
    if _is_secret_parts(parts):
        return True
    if _is_denied_parts(parts, deny_zones):
        return True
    return False


def _scan_vault_notes(
    vault_root: Path,
    *,
    deny_zones: tuple[str, ...],
    exclude_dirs: tuple[str, ...],
    t1: _TestBucket,
) -> tuple[dict[str, dict[str, Any]], bool, list[str]]:
    """Walk vault read-only, collecting authoritative Markdown note metadata."""
    notes: dict[str, dict[str, Any]] = {}
    total_bytes = 0
    incomplete_reasons: list[str] = []
    exclude_folded = frozenset(fold_path_part(d) for d in exclude_dirs)

    stack: list[tuple[Path, tuple[str, ...]]] = [(vault_root, ())]
    while stack:
        cur_dir, rel_parts = stack.pop()
        try:
            with os.scandir(cur_dir) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            incomplete_reasons.append("directory_unreadable")
            continue
        for entry in entries:
            name = entry.name
            child_parts = (*rel_parts, name)
            child_rel = "/".join(child_parts)
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                incomplete_reasons.append("entry_stat_failed")
                continue
            if _is_symlink_or_reparse(st):
                t1.exc("symlink_skipped", child_rel, "symlinks and reparse points are never traversed")
                continue
            if stat.S_ISDIR(st.st_mode):
                if fold_path_part(name) in exclude_folded or name == ".git":
                    t1.exc("exclude_dir_skipped", child_rel, "configured exclude_dirs skipped")
                    continue
                if _is_denied_parts(child_parts, deny_zones):
                    t1.exc("deny_zone_skipped", child_rel, "configured deny_zones skipped")
                    continue
                if _is_secret_parts(child_parts):
                    t1.exc("secret_dir_skipped", None, "secret-named directories skipped")
                    continue
                if os.path.lexists(os.path.join(entry.path, ".git")):
                    t1.exc("nested_git_dir_skipped", child_rel, "nested git repository or worktree skipped")
                    continue
                stack.append((Path(entry.path), child_parts))
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            if not name.casefold().endswith(".md"):
                continue
            if _is_denied_parts(child_parts, deny_zones):
                t1.exc("deny_zone_skipped", child_rel, "configured deny_zones skipped")
                continue
            if _is_secret_parts(child_parts):
                t1.exc("secret_file_skipped", None, "secret-named files skipped")
                continue
            if len(notes) >= MAX_NOTES:
                incomplete_reasons.append("max_notes_exceeded")
                return notes, False, sorted(set(incomplete_reasons))
            if st.st_size > MAX_NOTE_BYTES:
                incomplete_reasons.append(f"note_too_large:{child_rel}")
                continue
            if total_bytes + st.st_size > MAX_TOTAL_BYTES:
                incomplete_reasons.append("max_total_bytes_exceeded")
                return notes, False, sorted(set(incomplete_reasons))
            try:
                raw_bytes = _read_regular_bytes(Path(entry.path), MAX_NOTE_BYTES, "note")
            except AuditError:
                incomplete_reasons.append(f"note_unreadable:{child_rel}")
                continue
            total_bytes += len(raw_bytes)
            try:
                text = raw_bytes.decode("utf-8-sig")
            except UnicodeError:
                incomplete_reasons.append(f"note_non_utf8:{child_rel}")
                continue
            meta, body, _ = _strip_frontmatter_and_parse(text)
            link_records = _extract_wikilink_records(body)
            notes[child_rel] = {
                "path": child_rel,
                "parts": child_parts,
                "stem": Path(name).stem,
                "stem_folded": fold_path_part(Path(name).stem),
                "sha256": hashlib.sha256(raw_bytes).hexdigest(),
                "lines": text.splitlines(),
                "meta": meta,
                "wikilinks": [target for target, is_asset in link_records if not is_asset],
                "wikilink_records": link_records,
            }
    return notes, (not incomplete_reasons), sorted(set(incomplete_reasons))


def _validate_view_manifest(obj: dict[str, Any]) -> dict[str, Any]:
    if obj.get("schema") != VIEW_MANIFEST_SCHEMA:
        raise AuditError("manifest_schema_invalid")
    nodes = obj.get("nodes")
    if not isinstance(nodes, list) or len(nodes) > MAX_MANIFEST_NODES:
        raise AuditError("manifest_nodes_invalid")
    roots = obj.get("roots", [])
    if not isinstance(roots, list) or not all(isinstance(r, str) and r for r in roots):
        raise AuditError("manifest_roots_invalid")
    declared_counts = obj.get("declared_counts")
    if declared_counts is not None:
        if not isinstance(declared_counts, dict):
            raise AuditError("manifest_declared_counts_invalid")
        for k, v in declared_counts.items():
            if not isinstance(k, str) or isinstance(v, bool) or not isinstance(v, int) or v < 0:
                raise AuditError("manifest_declared_counts_invalid")
    seen_paths: set[str] = set()
    validated_nodes: list[dict[str, Any]] = []
    for idx, node in enumerate(nodes):
        if not isinstance(node, dict):
            raise AuditError(f"manifest_node_invalid:{idx}")
        rel = node.get("path")
        if not isinstance(rel, str) or not rel:
            raise AuditError(f"manifest_node_path_invalid:{idx}")
        try:
            parts = relative_parts(rel, f"nodes[{idx}].path")
        except ValueError as exc:
            raise AuditError(f"manifest_node_unsafe_path:{idx}") from exc
        norm = "/".join(parts)
        if norm in seen_paths:
            raise AuditError("manifest_duplicate_node_path")
        seen_paths.add(norm)
        sha = node.get("sha256")
        if sha is not None and (not isinstance(sha, str) or not _SHA256_RE.fullmatch(sha)):
            raise AuditError(f"manifest_node_sha256_invalid:{idx}")
        out_links = node.get("out_links")
        if out_links is not None:
            if (
                not isinstance(out_links, list)
                or len(out_links) > MAX_MANIFEST_EDGES_PER_NODE
                or not all(isinstance(x, str) and x for x in out_links)
            ):
                raise AuditError(f"manifest_node_out_links_invalid:{idx}")
        line_range = node.get("line_range")
        if line_range is not None:
            if (
                not isinstance(line_range, list)
                or len(line_range) != 2
                or any(isinstance(x, bool) or not isinstance(x, int) or x < 1 for x in line_range)
                or line_range[0] > line_range[1]
            ):
                raise AuditError(f"manifest_node_line_range_invalid:{idx}")
        anchor = node.get("anchor")
        if anchor is not None and (not isinstance(anchor, str) or not anchor.strip() or len(anchor) > 256):
            raise AuditError(f"manifest_node_anchor_invalid:{idx}")
        used = node.get("used")
        if used is not None and not isinstance(used, bool):
            raise AuditError(f"manifest_node_used_invalid:{idx}")
        note_type = node.get("type")
        if note_type is not None and not isinstance(note_type, str):
            raise AuditError(f"manifest_node_type_invalid:{idx}")
        validated_nodes.append({
            "path": norm,
            "parts": parts,
            "sha256": sha,
            "out_links": list(out_links) if out_links is not None else None,
            "line_range": tuple(line_range) if line_range is not None else None,
            "anchor": anchor,
            "used": used,
            "type": note_type,
        })
    return {
        "schema": VIEW_MANIFEST_SCHEMA,
        "nodes": validated_nodes,
        "roots": list(roots),
        "declared_counts": dict(declared_counts) if declared_counts is not None else None,
    }


def _resolve_wikilink(
    raw_target: str,
    *,
    notes_by_path: dict[str, dict[str, Any]],
    notes_by_folded_path: dict[str, list[str]],
    notes_by_stem: dict[str, list[str]],
) -> tuple[str | None, str]:
    """Resolve a wikilink target to a vault-relative path.

    Returns ``(resolved_path, status)`` where status is one of:
    ``exact``, ``unique_stem``, ``ambiguous``, ``missing``.
    """
    norm = _normalize_target_key(raw_target)
    if not norm:
        return None, "missing"
    candidate_rel = norm + ".md"
    if candidate_rel in notes_by_path:
        return candidate_rel, "exact"
    # Precomputed case/Unicode-folded path match (O(1) and ambiguity-aware)
    folded_matches = notes_by_folded_path.get(_fold_rel_path(candidate_rel), [])
    if len(folded_matches) == 1:
        return folded_matches[0], "exact"
    if len(folded_matches) > 1:
        return None, "ambiguous"
    # Filename stem match (Obsidian basename link)
    if "/" not in norm:
        matches = notes_by_stem.get(fold_path_part(norm), [])
        if len(matches) == 1:
            return matches[0], "unique_stem"
        if len(matches) > 1:
            return None, "ambiguous"
    return None, "missing"


def _is_in_index_scope(
    rel: str,
    note: dict[str, Any],
    *,
    index_scopes: tuple[str, ...],
    index_note: str,
    exclude_retired: bool,
) -> tuple[bool, str | None]:
    """Return (in_scope, exception_reason_if_excluded)."""
    if index_note and rel == index_note:
        return False, "index_self"
    status = note["meta"].get("status", "").casefold()
    if exclude_retired and status in ("withdrawn", "superseded", "archive"):
        return False, f"retired_status:{status}"
    norm_scopes = tuple(s.strip("/") for s in index_scopes if isinstance(s, str) and s.strip("/"))
    if norm_scopes:
        if not any(rel == s or rel.startswith(s + "/") for s in norm_scopes):
            return False, "outside_index_scopes"
        return True, None
    meta_top = index_note.split("/", 1)[0] if "/" in index_note else "00-meta"
    top = rel.split("/", 1)[0]
    if "/" not in rel:
        return False, "vault_root_note"
    if top == meta_top or top == "10-inbox":
        return False, f"exempt_folder:{top}"
    note_type = note["meta"].get("type", "").casefold()
    if note_type == "journal":
        return False, "journal_type_exempt"
    return True, None


def audit_derived_view(
    vault: Path,
    *,
    view_manifest_path: Path | None = None,
    allow_uncovered: bool = False,
    max_examples: int = DEFAULT_MAX_EXAMPLES,
) -> tuple[dict[str, Any], int]:
    """Run read-only T1-T4 cross-audit on vault index and optional derived-view manifest."""
    if not isinstance(max_examples, int) or isinstance(max_examples, bool) or not (1 <= max_examples <= MAX_EXAMPLES_CAP):
        raise AuditError("invalid_max_examples")

    vault_root = _check_vault_dir(vault)
    _, cfg_path = _safe_rel_path(vault_root, CONFIG_REL, "vault_config")
    cfg_raw = _read_regular_bytes(cfg_path, MAX_CONFIG_BYTES, "vault_config")
    cfg_obj = _parse_strict_json_object(cfg_raw, "vault_config")
    try:
        config = validate_config(cfg_obj)
    except HealthcheckError as exc:
        raise AuditError("vault_config_invalid") from exc

    manifest: dict[str, Any] | None = None
    if view_manifest_path is not None:
        m_raw = _read_regular_bytes(view_manifest_path, MAX_MANIFEST_BYTES, "view_manifest")
        m_obj = _parse_strict_json_object(m_raw, "view_manifest")
        manifest = _validate_view_manifest(m_obj)

    deny_zones = tuple(config.get("deny_zones") or ())
    exclude_dirs = tuple(config.get("exclude_dirs") or ())
    raw_index_note = config.get("index_note", "00-meta/index.md")
    index_note_rel = raw_index_note.strip() if isinstance(raw_index_note, str) else "00-meta/index.md"
    if not index_note_rel and manifest is None:
        raise AuditError("nothing_to_audit")
    if index_note_rel:
        try:
            idx_parts, idx_target = _safe_rel_path(vault_root, index_note_rel, "index_note")
            index_note_rel = "/".join(idx_parts)
            if os.path.lexists(idx_target) and _is_symlink_or_reparse(os.lstat(idx_target)):
                raise AuditError("index_note_symlink_refused")
        except AuditError as exc:
            if str(exc) != "index_note_missing":
                raise
    index_scopes = tuple(config.get("index_scopes") or ())
    exclude_retired = bool(config.get("exclude_retired_from_active_checks", False))

    t1 = _TestBucket("T1_names", "names and coverage partition", max_examples)
    t2 = _TestBucket("T2_links", "wikilink edges and target boundary", max_examples)
    t3 = _TestBucket("T3_source", "source identity and anchor ranges", max_examples)
    t4 = _TestBucket("T4_closure", "root reachability and count consistency", max_examples)

    notes, scan_complete, incomplete_reasons = _scan_vault_notes(
        vault_root,
        deny_zones=deny_zones,
        exclude_dirs=exclude_dirs,
        t1=t1,
    )
    t1.count("authoritative_notes", len(notes))
    if not scan_complete:
        for reason in incomplete_reasons:
            t1.fail("incomplete_vault_scan", reason, "vault scan hit a read limit or unreadable entry (fail-closed)")

    notes_by_stem: dict[str, list[str]] = {}
    notes_by_folded_path: dict[str, list[str]] = {}
    for rel, info in sorted(notes.items()):
        notes_by_stem.setdefault(info["stem_folded"], []).append(rel)
        notes_by_folded_path.setdefault(_fold_rel_path(rel), []).append(rel)

    # Read index.md as an untrusted reading aid
    index_links: list[str] = []
    index_resolved_counts: Counter[str] = Counter()
    resolved_index_rel = index_note_rel
    index_present = False
    if index_note_rel:
        if index_note_rel in notes:
            index_present = True
        else:
            idx_folded = notes_by_folded_path.get(_fold_rel_path(index_note_rel), [])
            if len(idx_folded) == 1:
                resolved_index_rel = idx_folded[0]
                index_present = True
            elif len(idx_folded) > 1:
                t1.fail("ambiguous_index_note", index_note_rel, "configured index_note matches multiple paths case-insensitively")
    if index_present:
        index_records = list(notes[resolved_index_rel]["wikilink_records"])
        t1.count("index_wikilinks", sum(1 for _target, is_asset in index_records if not is_asset))
        for raw_target, is_asset_embed in index_records:
            if _looks_like_denied_or_secret_target(raw_target, deny_zones):
                example_target = None if _is_secret_parts(tuple(seg for seg in raw_target.replace("\\", "/").split("/") if seg)) else raw_target
                t2.fail("denied_target_in_view", example_target, "reading aid references a denied or secret path")
                continue
            if is_asset_embed:
                continue
            resolved, status = _resolve_wikilink(
                raw_target,
                notes_by_path=notes,
                notes_by_folded_path=notes_by_folded_path,
                notes_by_stem=notes_by_stem,
            )
            if status == "missing":
                t1.fail("ghost_index_entry", raw_target, "index entry does not resolve to an authoritative note")
            elif status == "ambiguous":
                t1.fail("ambiguous_index_target", raw_target, "index target matches multiple notes")
            elif resolved is not None:
                index_resolved_counts[resolved] += 1
        for resolved, cnt in sorted(index_resolved_counts.items()):
            if cnt > 1:
                t1.fail("duplicate_index_entry", f"{resolved} ({cnt}x)", "note is indexed multiple times")
    elif not index_note_rel:
        t1.exc("index_note_disabled", None, "index_note disabled in vault-config.json; auditing view manifest only")
    elif "ambiguous_index_note" not in t1.failures:
        t1.fail("index_note_missing", index_note_rel, "configured index_note is missing from authoritative vault")

    # T1 coverage partition
    covered_by_index = set(index_resolved_counts)
    in_scope_notes: set[str] = set()
    for rel, info in sorted(notes.items()):
        in_scope, exc_reason = _is_in_index_scope(
            rel,
            info,
            index_scopes=index_scopes,
            index_note=resolved_index_rel,
            exclude_retired=exclude_retired,
        )
        if not in_scope:
            if exc_reason:
                t1.exc(exc_reason, rel, "note excluded from index coverage requirement by vault policy")
            continue
        in_scope_notes.add(rel)
        if rel in covered_by_index:
            t1.count("covered_in_scope")
        else:
            t1.count("uncovered_in_scope")
            if index_present:
                if allow_uncovered:
                    t1.record_info("uncovered_in_scope_note", rel, "in-scope note not listed in index (--allow-uncovered)")
                else:
                    t1.fail("uncovered_in_scope_note", rel, "in-scope authoritative note missing from index reading aid")

    # Build authoritative directed wikilink graph over allowed notes
    auth_edges: dict[str, set[str]] = {}
    for rel, info in sorted(notes.items()):
        targets: set[str] = set()
        for raw_target in info["wikilinks"]:
            resolved, status = _resolve_wikilink(
                raw_target,
                notes_by_path=notes,
                notes_by_folded_path=notes_by_folded_path,
                notes_by_stem=notes_by_stem,
            )
            if resolved is not None and resolved != rel:
                targets.add(resolved)
            elif status == "missing":
                t2.record_info("authoritative_unresolved_link", f"{rel} -> {raw_target}", "unresolved link in note body")
        auth_edges[rel] = targets
        t2.count("authoritative_edges", len(targets))

    # Optional manifest checks (T1, T2, T3, T4)
    if manifest is not None:
        manifest_nodes = manifest["nodes"]
        t1.count("manifest_nodes", len(manifest_nodes))
        manifest_paths: set[str] = set()

        for node in manifest_nodes:
            rel = node["path"]
            parts = node["parts"]
            if _is_denied_parts(parts, deny_zones) or _is_secret_parts(parts):
                example_node = None if _is_secret_parts(parts) else rel
                t2.fail("denied_target_in_view", example_node, "derived-view node points into a denied or secret path")
                continue
            if rel not in notes:
                t1.fail("ghost_manifest_node", rel, "derived-view node does not exist in authoritative vault")
                continue
            manifest_paths.add(rel)
            auth = notes[rel]

            # T1 node type check
            if node["type"] is not None:
                actual_type = auth["meta"].get("type", "")
                if actual_type != node["type"]:
                    t1.fail("node_type_mismatch", f"{rel} (view={node['type']}, actual={actual_type or 'none'})", "node type disagrees with frontmatter")
                else:
                    t1.count("manifest_types_matched")

            # T2 edge lower & upper bound parity
            if node["out_links"] is not None:
                declared_targets: set[str] = set()
                for raw_edge in node["out_links"]:
                    if _looks_like_denied_or_secret_target(raw_edge, deny_zones):
                        edge_parts = tuple(seg for seg in raw_edge.replace("\\", "/").split("/") if seg)
                        example_edge = None if _is_secret_parts(edge_parts) else f"{rel} -> {raw_edge}"
                        t2.fail("denied_target_in_view", example_edge, "derived-view edge points into a denied or secret path")
                        continue
                    resolved_edge, edge_status = _resolve_wikilink(
                        raw_edge,
                        notes_by_path=notes,
                        notes_by_folded_path=notes_by_folded_path,
                        notes_by_stem=notes_by_stem,
                    )
                    if resolved_edge is None:
                        t2.fail("invented_edge", f"{rel} -> {raw_edge}", f"derived-view edge target {edge_status}")
                    elif resolved_edge != rel:
                        declared_targets.add(resolved_edge)
                actual_targets = auth_edges.get(rel, set())
                for missing_t in sorted(actual_targets - declared_targets):
                    t2.fail("missing_edge", f"{rel} -> {missing_t}", "authoritative wikilink missing from derived view")
                for extra_t in sorted(declared_targets - actual_targets):
                    t2.fail("invented_edge", f"{rel} -> {extra_t}", "derived-view edge absent from authoritative note")
                t2.count("manifest_edges_checked", len(actual_targets | declared_targets))

            # T3 source sha256 & line-range anchor check
            if node["sha256"] is not None:
                if not hmac.compare_digest(node["sha256"], auth["sha256"]):
                    t3.fail("source_hash_mismatch", rel, "derived-view sha256 differs from authoritative file bytes")
                else:
                    t3.count("source_hashes_matched")
            if node["line_range"] is not None:
                start_ln, end_ln = node["line_range"]
                lines = auth["lines"]
                if end_ln > len(lines):
                    t3.fail("range_out_of_bounds", f"{rel}:{start_ln}-{end_ln}", "declared line_range exceeds file length")
                else:
                    snippet = "\n".join(lines[start_ln - 1:end_ln])
                    anchor = node["anchor"] or auth["meta"].get("title") or auth["stem"]
                    if anchor not in snippet:
                        t3.fail("range_missing_anchor", f"{rel}:{start_ln}-{end_ln}", "declared line_range does not contain expected anchor text")
                    else:
                        t3.count("ranges_verified")

        # T4 roots, closure, used marks, declared counts
        roots_resolved: set[str] = set()
        for raw_root in manifest["roots"]:
            if _looks_like_denied_or_secret_target(raw_root, deny_zones):
                root_parts = tuple(seg for seg in raw_root.replace("\\", "/").split("/") if seg)
                example_root = None if _is_secret_parts(root_parts) else raw_root
                t4.fail("invalid_root", example_root, "root points into a denied or secret path")
                continue
            r_path, _ = _resolve_wikilink(
                raw_root,
                notes_by_path=notes,
                notes_by_folded_path=notes_by_folded_path,
                notes_by_stem=notes_by_stem,
            )
            if r_path is None:
                t4.fail("invalid_root", raw_root, "declared root does not exist in authoritative vault")
            else:
                roots_resolved.add(r_path)
        t4.count("roots_verified", len(roots_resolved))

        reachable: set[str] = set(roots_resolved)
        queue: deque[str] = deque(sorted(roots_resolved))
        while queue:
            curr = queue.popleft()
            for nxt in sorted(auth_edges.get(curr, set())):
                if nxt not in reachable:
                    reachable.add(nxt)
                    queue.append(nxt)
        t4.count("reachable_from_roots", len(reachable))

        for node in manifest_nodes:
            rel = node["path"]
            if rel not in notes or node["used"] is None:
                continue
            expected_used = rel in reachable
            if node["used"] != expected_used:
                t4.fail(
                    "wrong_used_mark",
                    f"{rel} (view={node['used']}, actual={expected_used})",
                    "derived-view used mark disagrees with authoritative root reachability closure",
                )
            else:
                t4.count("used_marks_matched")

        if manifest["declared_counts"] is not None:
            measured = {
                "nodes": len(manifest_paths),
                "reachable": len(reachable & manifest_paths),
                "in_scope_notes": len(in_scope_notes),
                "covered_in_scope": len(in_scope_notes & covered_by_index),
            }
            for k, declared_val in sorted(manifest["declared_counts"].items()):
                if k not in measured:
                    t4.record_info("unmeasured_declared_count", k, "declared count key has no built-in comparator")
                elif declared_val != measured[k]:
                    t4.fail(
                        "count_mismatch",
                        f"{k} (declared={declared_val}, measured={measured[k]})",
                        "declared aggregate count disagrees with authoritative measurement",
                    )
                else:
                    t4.count("counts_verified")
    else:
        # Index-only T3/T4 summaries
        for rel in sorted(covered_by_index):
            if rel in notes:
                t3.count("indexed_notes_present")
        default_roots = [
            p for p in (config.get("hot_note"), config.get("handoff_note"), resolved_index_rel)
            if p and p in notes
        ]
        reachable_idx: set[str] = set(default_roots)
        q_idx: deque[str] = deque(default_roots)
        while q_idx:
            curr = q_idx.popleft()
            for nxt in sorted(auth_edges.get(curr, set())):
                if nxt not in reachable_idx:
                    reachable_idx.add(nxt)
                    q_idx.append(nxt)
        t4.count("default_roots", len(default_roots))
        t4.count("reachable_from_default_roots", len(reachable_idx))

    tests = {
        t1.key: t1.to_dict(),
        t2.key: t2.to_dict(),
        t3.key: t3.to_dict(),
        t4.key: t4.to_dict(),
    }
    total_failures = sum(
        entry["count"]
        for test in tests.values()
        for entry in test["failures"].values()
    )
    total_exceptions = sum(
        entry["count"]
        for test in tests.values()
        for entry in test["exceptions"].values()
    )
    passed = all(test["status"] == "PASS" for test in tests.values()) and scan_complete
    verdict = "PASS" if passed else "FAIL"
    exit_code = EXIT_PASS if passed else EXIT_FAIL

    report = {
        "schema": SCHEMA,
        "authority": AUTHORITY,
        "verdict": verdict,
        "exit_code": exit_code,
        "scan_complete": scan_complete,
        "index_note": index_note_rel,
        "manifest_audited": manifest is not None,
        "summary": {
            "authoritative_notes": len(notes),
            "in_scope_notes": len(in_scope_notes),
            "covered_in_scope": len(in_scope_notes & covered_by_index),
            "uncovered_in_scope": len(in_scope_notes - covered_by_index),
            "failure_categories": sum(len(t["failures"]) for t in tests.values()),
            "total_failures": total_failures,
            "exception_categories": sum(len(t["exceptions"]) for t in tests.values()),
            "total_exceptions": total_exceptions,
        },
        "tests": tests,
        "boundary": (
            "read-only cross-audit against authoritative vault files; treats index and "
            "derived views as untrusted reading aids; never modifies files or certifies truth"
        ),
    }
    return report, exit_code


def _format_text(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        f"derived_view_audit: {report['verdict']} (scan_complete={str(report['scan_complete']).lower()})",
        f"authority: {report['authority']}",
        f"coverage: {s['covered_in_scope']}/{s['in_scope_notes']} in-scope notes covered "
        f"(total_notes={s['authoritative_notes']}, uncovered={s['uncovered_in_scope']})",
        f"failures: {s['total_failures']} ({s['failure_categories']} categories); "
        f"documented_exceptions: {s['total_exceptions']} ({s['exception_categories']} categories)",
    ]
    for key, test in report["tests"].items():
        lines.append(f"  [{test['status']:4s}] {key}: {test['title']}")
        for cat, entry in test["failures"].items():
            lines.append(f"    FAIL {cat}: {entry['count']} ({entry['why']})")
        for cat, entry in test["exceptions"].items():
            lines.append(f"    EXC  {cat}: {entry['count']} ({entry['why']})")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    parser = _Parser(description="Read-only cross-auditor for untrusted derived views and reading aids.")
    parser.add_argument("--vault", required=True, type=Path, help="Vault root directory.")
    parser.add_argument(
        "--view-manifest", type=Path, default=None,
        help="Optional derived-view manifest JSON (agentic-vault/derived-view/v1).",
    )
    parser.add_argument(
        "--allow-uncovered", action="store_true",
        help="Report uncovered in-scope notes in info instead of failures.",
    )
    parser.add_argument(
        "--max-examples", type=int, default=DEFAULT_MAX_EXAMPLES,
        help=f"Max example items recorded per category (1..{MAX_EXAMPLES_CAP}, default {DEFAULT_MAX_EXAMPLES}).",
    )
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON report.")
    args = parser.parse_args(argv)
    report, exit_code = audit_derived_view(
        args.vault,
        view_manifest_path=args.view_manifest,
        allow_uncovered=args.allow_uncovered,
        max_examples=args.max_examples,
    )
    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(_format_text(report))
    return exit_code


def run(argv: list[str] | None = None) -> int:
    try:
        return main(argv)
    except AuditError as exc:
        print(json.dumps(
            {"schema": SCHEMA, "verdict": "NO_VERDICT", "exit_code": EXIT_NO_VERDICT, "error": str(exc)},
            ensure_ascii=False, sort_keys=True,
        ))
        return EXIT_NO_VERDICT
    except SystemExit as exc:
        code = exc.code
        return code if isinstance(code, int) else EXIT_NO_VERDICT
    except Exception as exc:  # noqa: BLE001
        print(json.dumps(
            {
                "schema": SCHEMA,
                "verdict": "NO_VERDICT",
                "exit_code": EXIT_NO_VERDICT,
                "error": f"unexpected:{type(exc).__name__}",
            },
            ensure_ascii=False, sort_keys=True,
        ))
        return EXIT_NO_VERDICT


if __name__ == "__main__":
    raise SystemExit(run())
