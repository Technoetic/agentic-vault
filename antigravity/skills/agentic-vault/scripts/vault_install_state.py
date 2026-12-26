#!/usr/bin/env python3
"""Deterministic install-state manifest, drift status, and ownership-guarded uninstall.

Inspired by ECC's install-state and ownership-guard lifecycle contract
(affaan-m/ECC, MIT), written in Python standard library only for
agentic-vault vaults:

- Distinguishes plugin-managed stamped artifacts (``managed``) from
  user-owned or customized files (``user_owned`` / ``modified_by_user``).
- ``record`` writes ``00-meta/.vault-install-state.json`` atomically with
  per-file SHA-256 digests and ownership classification.
- ``status`` performs a read-only drift comparison against the vault on disk.
- ``uninstall`` is dry-run by default and, even with ``--apply``, removes ONLY
  files that satisfy ALL of: (1) canonical managed surface allowlist (never
  user-owned paths or arbitrary notes even if the manifest is tampered with),
  (2) matching engine stamp on the file's current bytes, (3) exact recorded
  SHA-256 digest match, and (4) regular non-symlink, non-hardlink file inside
  the vault. User notes, ``CLAUDE.md``, ``00-meta/vault-config.json``,
  ``00-meta/lessons.md``, and any user-edited managed file are always preserved.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
from pathlib import Path

try:
    from vault_evidence import fs_path as _fs_path
except ImportError:  # pragma: no cover - standalone fallback
    def _fs_path(path: Path) -> str:
        return str(path)


SCHEMA = "agentic-vault/install-state/v1"
PLUGIN_PIN_SCHEMA = "agentic-vault/plugin-sha-pins/v1"
SURFACE_CONSISTENCY_SCHEMA = "agentic-vault/surface-consistency/v1"
STATE_REL = "00-meta/.vault-install-state.json"
MAX_STATE_BYTES = 1024 * 1024
MAX_SURFACE_BYTES = 4 * 1024 * 1024
MAX_PINNED_PLUGINS = 256
MAX_GIT_META_BYTES = 64 * 1024
MAX_PACKED_REFS_BYTES = 4 * 1024 * 1024
MAX_SYMREF_HOPS = 4
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
GIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_SAFE_GIT_REF_RE = re.compile(r"^refs/[A-Za-z0-9._/@+-]+$")
_WIN_DEVICE_PREFIXES = ("\\\\.\\", "//./", "\\\\?\\unc\\", "//?/unc/")

# Canonical engine-managed surfaces and their stamp markers (aligned with
# commands/vault-upgrade.md). Files at these paths without a matching stamp
# are classified as user_owned and never deleted by uninstall.
MANAGED_SURFACES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("00-meta/scripts/vault_healthcheck.py", re.compile(r"agentic-vault:healthcheck engine=([^\s]+)")),
    ("00-meta/scripts/git-hooks/pre-commit", re.compile(r"agentic-vault:hook engine=([^\s]+)")),
    ("00-meta/scripts/git-hooks/pre-push", re.compile(r"agentic-vault:hook engine=([^\s]+)")),
    ("00-meta/scripts/aside-up.ps1", re.compile(r"agentic-vault:adapter aside-up engine=([^\s]+)")),
    ("00-meta/scripts/deny-guard.py", re.compile(r"agentic-vault:adapter deny-guard engine=([^\s]+)")),
    ("00-meta/scripts/ps-parse.ps1", re.compile(r"agentic-vault:adapter ps-parse engine=([^\s]+)")),
    ("00-meta/scripts/lesson-cues.py", re.compile(r"agentic-vault:adapter lesson-cues engine=([^\s]+)")),
    ("AGENTS.md", re.compile(r"agentic-vault:generated")),
)
_MANAGED_SURFACE_MAP: dict[str, re.Pattern[str]] = dict(MANAGED_SURFACES)
# Older sealed manifests can list this vault-local command. Ignore that entry after validating the seal.
RETIRED_COMMAND_REL = ".claude/commands/aside-repl.md"
RULE_GLOB_DIR = ".claude/rules"
RULE_NAME_RE = re.compile(r"^vault-[a-z0-9-]+\.md$")
RULE_STAMP_RE = re.compile(r"agentic-vault:rule engine=([^\s]+)")

# Always user-owned: tracked for visibility, never eligible for removal.
USER_OWNED_SURFACES: tuple[str, ...] = (
    "CLAUDE.md",
    "00-meta/vault-config.json",
    "00-meta/lessons.md",
)
_USER_OWNED_SET: frozenset[str] = frozenset(USER_OWNED_SURFACES)
PRUNABLE_EMPTY_DIRS: tuple[str, ...] = (
    "00-meta/scripts/git-hooks",
    "00-meta/scripts",
    ".claude/rules",
)
_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


class InstallStateError(RuntimeError):
    """Raised when a vault path or install-state manifest fails safety checks."""


def _is_reparse(st: os.stat_result) -> bool:
    return bool(getattr(st, "st_file_attributes", 0) & _REPARSE_ATTR)


def _is_unsafe_raw_path(raw: str) -> bool:
    if not raw or "\x00" in raw:
        return True
    low = raw.lower()
    if any(low.startswith(pref) for pref in _WIN_DEVICE_PREFIXES):
        return True
    if raw.startswith(("\\\\?\\", "//?/")):
        rest = raw[4:]
        if not rest or rest.lower().startswith(("unc\\", "unc/")):
            return True
        if os.name == "nt" and not re.match(r"^[A-Za-z]:[\\/]", rest):
            return True
        return False
    if raw.startswith(("\\\\", "//", "/\\", "\\/")):
        return True
    return False


def _read_regular_file_direct(path: Path, limit: int) -> tuple[bytes | None, str]:
    """Read a regular non-symlink, single-link file via O_NOFOLLOW without executing anything."""
    raw_str = str(path)
    if _is_unsafe_raw_path(raw_str):
        return None, "unsafe_path"
    try:
        fs_target = _fs_path(path)
        lst = os.lstat(fs_target)
    except FileNotFoundError:
        return None, "missing"
    except (OSError, ValueError):
        return None, "unreadable"
    if stat.S_ISLNK(lst.st_mode) or _is_reparse(lst) or not stat.S_ISREG(lst.st_mode) or lst.st_nlink != 1:
        return None, "unsafe_path"
    if lst.st_size > limit:
        return None, "too_large"
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(fs_target, flags)
    except FileNotFoundError:
        return None, "missing"
    except (OSError, ValueError):
        return None, "unreadable"
    fd_owned = True
    try:
        fst = os.fstat(fd)
        if (
            not stat.S_ISREG(fst.st_mode)
            or fst.st_nlink != 1
            or _is_reparse(fst)
            or (fst.st_dev, fst.st_ino) != (lst.st_dev, lst.st_ino)
        ):
            return None, "unsafe_path"
        if fst.st_size > limit:
            return None, "too_large"
        fd_owned = False
        with os.fdopen(fd, "rb") as handle:
            data = handle.read(limit + 1)
    except OSError:
        return None, "unreadable"
    finally:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
    if len(data) > limit:
        return None, "too_large"
    return data, "ok"


def _check_regular_dir_direct(path: Path) -> tuple[Path | None, str]:
    """Verify a directory exists and is neither a symlink nor a reparse point."""
    raw_str = str(path)
    if _is_unsafe_raw_path(raw_str):
        return None, "unsafe_path"
    try:
        st = os.lstat(_fs_path(path))
    except FileNotFoundError:
        return None, "missing"
    except (OSError, ValueError):
        return None, "unreadable"
    if stat.S_ISLNK(st.st_mode) or _is_reparse(st) or not stat.S_ISDIR(st.st_mode):
        return None, "unsafe_path"
    try:
        resolved = path.resolve()
    except (OSError, RuntimeError):
        return None, "unreadable"
    if _is_unsafe_raw_path(str(resolved)):
        return None, "unsafe_path"
    return resolved, "dir"


def _read_safe_rel_under_dir(base_dir: Path, rel_parts: tuple[str, ...], limit: int) -> tuple[bytes | None, str]:
    """Walk rel_parts strictly inside base_dir rejecting symlinks/reparse points on every hop."""
    if not rel_parts or any(p in ("", ".", "..") or "\\" in p or "/" in p or "\x00" in p for p in rel_parts):
        return None, "unsafe_path"
    cur = base_dir
    for part in rel_parts[:-1]:
        cur = cur / part
        try:
            st = os.lstat(_fs_path(cur))
        except FileNotFoundError:
            return None, "missing"
        except (OSError, ValueError):
            return None, "unreadable"
        if stat.S_ISLNK(st.st_mode) or _is_reparse(st) or not stat.S_ISDIR(st.st_mode):
            return None, "unsafe_path"
    target = cur / rel_parts[-1]
    data, state = _read_regular_file_direct(target, limit)
    if data is None:
        return None, state
    try:
        target.resolve().relative_to(base_dir)
    except (OSError, ValueError):
        return None, "unsafe_path"
    return data, "ok"


def _resolve_git_dir(checkout_dir: Path) -> tuple[Path | None, Path | None, str]:
    """Resolve (git_dir, common_dir, state) purely via filesystem reads (never executes git)."""
    resolved_checkout, c_state = _check_regular_dir_direct(checkout_dir)
    if c_state != "dir" or resolved_checkout is None:
        return None, None, "missing_checkout" if c_state == "missing" else "unsafe_checkout"
    dot_git = resolved_checkout / ".git"
    try:
        st = os.lstat(_fs_path(dot_git))
    except FileNotFoundError:
        return None, None, "not_a_git_checkout"
    except (OSError, ValueError):
        return None, None, "unreadable_git_meta"
    if stat.S_ISLNK(st.st_mode) or _is_reparse(st):
        return None, None, "unsafe_git_path"
    if stat.S_ISDIR(st.st_mode):
        git_dir = dot_git
    elif stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
        raw_ptr, p_state = _read_regular_file_direct(dot_git, 4096)
        if raw_ptr is None:
            return None, None, "unsafe_git_path" if p_state == "unsafe_path" else "unreadable_git_meta"
        first_line = raw_ptr.decode("utf-8", errors="strict").splitlines()
        if not first_line or not first_line[0].startswith("gitdir:"):
            return None, None, "unreadable_git_meta"
        raw_target = first_line[0][len("gitdir:"):].strip()
        if _is_unsafe_raw_path(raw_target):
            return None, None, "unsafe_git_path"
        cand = Path(raw_target)
        if not cand.is_absolute():
            cand = resolved_checkout / cand
        git_dir, gd_state = _check_regular_dir_direct(cand)
        if gd_state != "dir" or git_dir is None:
            return None, None, "unsafe_git_path"
    else:
        return None, None, "unsafe_git_path"

    common_dir = git_dir
    cd_data, cd_state = _read_safe_rel_under_dir(git_dir, ("commondir",), 4096)
    if cd_state == "ok" and cd_data is not None:
        try:
            cd_lines = cd_data.decode("utf-8", errors="strict").splitlines()
        except UnicodeError:
            return None, None, "unreadable_git_meta"
        if cd_lines and cd_lines[0].strip():
            raw_cd = cd_lines[0].strip()
            if _is_unsafe_raw_path(raw_cd):
                return None, None, "unsafe_git_path"
            cd_cand = Path(raw_cd)
            if not cd_cand.is_absolute():
                cd_cand = git_dir / cd_cand
            resolved_cd, rcd_state = _check_regular_dir_direct(cd_cand)
            if rcd_state != "dir" or resolved_cd is None:
                return None, None, "unsafe_git_path"
            common_dir = resolved_cd
    elif cd_state != "missing":
        return None, None, "unsafe_git_path" if cd_state == "unsafe_path" else "unreadable_git_meta"
    return git_dir, common_dir, "ok"


def _lookup_packed_ref(base_dir: Path, ref_name: str) -> tuple[str | None, str]:
    data, state = _read_safe_rel_under_dir(base_dir, ("packed-refs",), MAX_PACKED_REFS_BYTES)
    if state == "missing":
        return None, "missing"
    if data is None:
        return None, state
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeError:
        return None, "unreadable_git_meta"
    for line in text.splitlines():
        if not line or line.startswith(("#", "^")):
            continue
        parts = line.split(" ", 1)
        if len(parts) == 2 and parts[1].strip() == ref_name and GIT_SHA_RE.fullmatch(parts[0]):
            return parts[0].lower(), "ok"
    return None, "missing"


def _resolve_git_head_sha(checkout_dir: Path) -> tuple[str | None, str]:
    """Read-only pure-stdlib Git HEAD 40-char SHA resolution (CVE-2026-86063; zero subprocesses)."""
    try:
        git_dir, common_dir, gd_state = _resolve_git_dir(checkout_dir)
    except UnicodeError:
        return None, "unreadable_git_meta"
    if gd_state != "ok" or git_dir is None or common_dir is None:
        return None, gd_state

    head_data, h_state = _read_safe_rel_under_dir(git_dir, ("HEAD",), MAX_GIT_META_BYTES)
    if head_data is None:
        return None, "unsafe_git_path" if h_state == "unsafe_path" else "unreadable_git_meta"
    try:
        cur_val = head_data.decode("utf-8", errors="strict").strip()
    except UnicodeError:
        return None, "unreadable_git_meta"

    for _ in range(MAX_SYMREF_HOPS + 1):
        if GIT_SHA_RE.fullmatch(cur_val):
            return cur_val.lower(), "ok"
        if not cur_val.startswith("ref:"):
            return None, "head_ref_unresolved"
        ref_name = cur_val[4:].strip()
        if (
            not _SAFE_GIT_REF_RE.fullmatch(ref_name)
            or "//" in ref_name
            or ".." in ref_name.split("/")
            or ref_name.endswith("/")
        ):
            return None, "unsafe_git_path"
        ref_parts = tuple(ref_name.split("/"))
        ref_bytes: bytes | None = None
        ref_state = "missing"
        for root_dir in (git_dir, common_dir) if common_dir != git_dir else (git_dir,):
            ref_bytes, ref_state = _read_safe_rel_under_dir(root_dir, ref_parts, MAX_GIT_META_BYTES)
            if ref_state == "unsafe_path":
                return None, "unsafe_git_path"
            if ref_state not in ("missing", "ok"):
                return None, "unreadable_git_meta"
            if ref_state == "ok" and ref_bytes is not None:
                break
        if ref_bytes is not None:
            try:
                cur_val = ref_bytes.decode("utf-8", errors="strict").strip()
            except UnicodeError:
                return None, "unreadable_git_meta"
            continue
        for root_dir in (git_dir, common_dir) if common_dir != git_dir else (git_dir,):
            packed_sha, p_state = _lookup_packed_ref(root_dir, ref_name)
            if p_state == "unsafe_path":
                return None, "unsafe_git_path"
            if p_state not in ("missing", "ok"):
                return None, "unreadable_git_meta"
            if p_state == "ok" and packed_sha is not None:
                return packed_sha, "ok"
        return None, "head_ref_unresolved"
    return None, "head_ref_unresolved"


def _iter_pinned_plugin_records(doc: object) -> tuple[list[tuple[str, dict]], bool]:
    """Extract (plugin_label, entry_dict) pairs across Claude Code v1/v2 installed_plugins.json shapes.

    Returns (records, schema_ok); fails closed (schema_ok=False) on malformed containers or unknown top-level objects.
    """
    out: list[tuple[str, dict]] = []
    if not isinstance(doc, dict):
        return out, False
    if "plugins" in doc:
        plugins = doc["plugins"]
        if isinstance(plugins, dict):
            for name in sorted(plugins.keys(), key=str):
                if not isinstance(name, str):
                    return [], False
                val = plugins[name]
                if isinstance(val, dict):
                    out.append((name, val))
                elif isinstance(val, list):
                    for idx, item in enumerate(val):
                        if not isinstance(item, dict):
                            return [], False
                        label = f"{name}#{idx}" if len(val) > 1 else name
                        out.append((label, item))
                else:
                    return [], False
            return out, True
        if isinstance(plugins, list):
            for idx, item in enumerate(plugins):
                if not isinstance(item, dict):
                    return [], False
                raw_name = item.get("name") or item.get("id") or f"plugin#{idx}"
                out.append((str(raw_name), item))
            return out, True
        return [], False
    if "installPath" in doc or "gitCommitSha" in doc:
        raw_name = doc.get("name") or doc.get("id") or "plugin#0"
        out.append((str(raw_name), doc))
        return out, True
    return [], False


def verify_plugin_sha_pins(
    manifest_path: Path,
    *,
    max_plugins: int = MAX_PINNED_PLUGINS,
) -> dict:
    """Read-only pure-stdlib verification of installed plugin Git HEAD against pinned 40-char SHA (CVE-2026-86063).

    Never executes git or modifies files; never echoes raw host filesystem paths.
    """
    if type(max_plugins) is not int or max_plugins < 1:
        return {
            "schema": PLUGIN_PIN_SCHEMA,
            "status": "error",
            "reason_code": "invalid_options",
            "findings": [],
        }
    data, read_state = _read_regular_file_direct(Path(manifest_path), MAX_STATE_BYTES)
    if data is None:
        return {
            "schema": PLUGIN_PIN_SCHEMA,
            "status": "not_found" if read_state == "missing" else "error",
            "reason_code": read_state,
            "plugins_checked": 0,
            "verified_count": 0,
            "non_git_count": 0,
            "mismatch_count": 0,
            "unverifiable_count": 0,
            "truncated": False,
            "findings": [],
            "items": [],
        }
    try:
        doc = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_nonfinite_json,
        )
    except (UnicodeError, ValueError, RecursionError):
        return {
            "schema": PLUGIN_PIN_SCHEMA,
            "status": "error",
            "reason_code": "invalid_json",
            "plugins_checked": 0,
            "verified_count": 0,
            "non_git_count": 0,
            "mismatch_count": 0,
            "unverifiable_count": 0,
            "truncated": False,
            "findings": [],
            "items": [],
        }
    if not isinstance(doc, dict):
        return {
            "schema": PLUGIN_PIN_SCHEMA,
            "status": "error",
            "reason_code": "invalid_schema",
            "plugins_checked": 0,
            "verified_count": 0,
            "non_git_count": 0,
            "mismatch_count": 0,
            "unverifiable_count": 0,
            "truncated": False,
            "findings": [],
            "items": [],
        }

    records, schema_ok = _iter_pinned_plugin_records(doc)
    if not schema_ok:
        return {
            "schema": PLUGIN_PIN_SCHEMA,
            "status": "error",
            "reason_code": "invalid_schema",
            "plugins_checked": 0,
            "verified_count": 0,
            "non_git_count": 0,
            "mismatch_count": 0,
            "unverifiable_count": 0,
            "truncated": False,
            "findings": [],
            "items": [],
        }
    truncated = len(records) > max_plugins
    records = records[:max_plugins]
    findings: list[dict[str, object]] = []
    items: list[dict[str, object]] = []
    verified_count = 0
    non_git_count = 0
    mismatch_count = 0
    unverifiable_count = 0

    for label, entry in records:
        if "gitCommitSha" not in entry:
            continue
        pinned_raw = entry["gitCommitSha"]
        plugin_digest = _sha256_bytes(label.encode("utf-8"))[:12]
        if not isinstance(pinned_raw, str) or not GIT_SHA_RE.fullmatch(pinned_raw.strip()):
            unverifiable_count += 1
            findings.append({
                "kind": "plugin_sha_pin_invalid",
                "plugin_digest_prefix": plugin_digest,
                "reason": "invalid_40_char_sha",
            })
            items.append({
                "plugin_digest_prefix": plugin_digest,
                "state": "invalid_pinned_sha",
                "pinned_sha_prefix": None,
                "actual_sha_prefix": None,
            })
            continue
        pinned_sha = pinned_raw.strip().lower()
        install_raw = entry.get("installPath")
        if not isinstance(install_raw, str) or not install_raw.strip() or _is_unsafe_raw_path(install_raw.strip()):
            unverifiable_count += 1
            findings.append({
                "kind": "plugin_sha_pin_unverifiable",
                "plugin_digest_prefix": plugin_digest,
                "pinned_sha_prefix": pinned_sha[:12],
                "reason": "unsafe_install_path",
            })
            items.append({
                "plugin_digest_prefix": plugin_digest,
                "state": "unsafe_checkout",
                "pinned_sha_prefix": pinned_sha[:12],
                "actual_sha_prefix": None,
            })
            continue
        actual_sha, head_state = _resolve_git_head_sha(Path(install_raw.strip()))
        if head_state == "not_a_git_checkout":
            non_git_count += 1
            items.append({
                "plugin_digest_prefix": plugin_digest,
                "state": "not_a_git_checkout",
                "pinned_sha_prefix": pinned_sha[:12],
                "actual_sha_prefix": None,
            })
            continue
        if head_state != "ok" or actual_sha is None:
            unverifiable_count += 1
            findings.append({
                "kind": "plugin_sha_pin_unverifiable",
                "plugin_digest_prefix": plugin_digest,
                "pinned_sha_prefix": pinned_sha[:12],
                "reason": head_state,
            })
            items.append({
                "plugin_digest_prefix": plugin_digest,
                "state": head_state,
                "pinned_sha_prefix": pinned_sha[:12],
                "actual_sha_prefix": None,
            })
            continue
        if actual_sha != pinned_sha:
            mismatch_count += 1
            findings.append({
                "kind": "plugin_sha_pin_mismatch",
                "plugin_digest_prefix": plugin_digest,
                "pinned_sha_prefix": pinned_sha[:12],
                "actual_sha_prefix": actual_sha[:12],
            })
            items.append({
                "plugin_digest_prefix": plugin_digest,
                "state": "mismatch",
                "pinned_sha_prefix": pinned_sha[:12],
                "actual_sha_prefix": actual_sha[:12],
            })
        else:
            verified_count += 1
            items.append({
                "plugin_digest_prefix": plugin_digest,
                "state": "verified",
                "pinned_sha_prefix": pinned_sha[:12],
                "actual_sha_prefix": actual_sha[:12],
            })

    if truncated:
        findings.append({
            "kind": "plugin_sha_pin_limit_exceeded",
            "limit": max_plugins,
        })

    if mismatch_count > 0:
        status = "mismatch"
        reason_code = "plugin_sha_pin_mismatch"
    elif unverifiable_count > 0 or truncated:
        status = "unverifiable"
        reason_code = "plugin_sha_pin_unverifiable"
    else:
        status = "verified"
        reason_code = "all_git_plugin_pins_verified"
    return {
        "schema": PLUGIN_PIN_SCHEMA,
        "status": status,
        "reason_code": reason_code,
        "plugins_checked": len(items),
        "verified_count": verified_count,
        "non_git_count": non_git_count,
        "mismatch_count": mismatch_count,
        "unverifiable_count": unverifiable_count,
        "truncated": truncated,
        "findings": findings,
        "items": items,
    }


def _managed_stamp_pattern(rel: str) -> re.Pattern[str] | None:
    """Return the required engine stamp regex iff rel is a canonical managed surface."""
    norm = rel.replace("\\", "/").strip("/")
    if not norm or norm in _USER_OWNED_SET:
        return None
    if norm in _MANAGED_SURFACE_MAP:
        return _MANAGED_SURFACE_MAP[norm]
    if norm.startswith(f"{RULE_GLOB_DIR}/"):
        tail = norm[len(RULE_GLOB_DIR) + 1:]
        if "/" not in tail and RULE_NAME_RE.match(tail):
            return RULE_STAMP_RE
    return None


def _check_safe_vault_dir(vault: Path, rel_dir: str) -> tuple[Path | None, str]:
    """Verify every directory component from vault to rel_dir is non-symlink/non-reparse."""
    norm = rel_dir.replace("\\", "/").strip("/")
    parts = [part for part in norm.split("/") if part]
    if not parts or any(part in (".", "..") for part in parts):
        return None, "invalid_relative_path"
    root = vault.resolve()
    cur = root
    for part in parts:
        cur = cur / part
        try:
            st = os.lstat(_fs_path(cur))
        except FileNotFoundError:
            return cur, "missing"
        except OSError:
            return None, "unreadable"
        if stat.S_ISLNK(st.st_mode) or _is_reparse(st) or not stat.S_ISDIR(st.st_mode):
            return None, "unsafe_path"
    try:
        cur.resolve().relative_to(root)
    except (OSError, ValueError):
        return None, "unsafe_path"
    return cur, "dir"


def _check_safe_vault_path(vault: Path, rel: str) -> tuple[Path | None, str]:
    """Verify every component from vault to rel is non-symlink/non-reparse and stays inside vault."""
    norm = rel.replace("\\", "/").strip("/")
    parts = [part for part in norm.split("/") if part]
    if not parts or any(part in (".", "..") for part in parts):
        return None, "invalid_relative_path"
    root = vault.resolve()
    cur = root
    for part in parts[:-1]:
        cur = cur / part
        try:
            st = os.lstat(_fs_path(cur))
        except FileNotFoundError:
            return root / norm, "missing"
        except OSError:
            return None, "unreadable"
        if stat.S_ISLNK(st.st_mode) or _is_reparse(st) or not stat.S_ISDIR(st.st_mode):
            return None, "unsafe_path"
    target = cur / parts[-1]
    try:
        st = os.lstat(_fs_path(target))
    except FileNotFoundError:
        return target, "missing"
    except OSError:
        return None, "unreadable"
    if stat.S_ISLNK(st.st_mode) or _is_reparse(st) or not stat.S_ISREG(st.st_mode):
        return None, "unsafe_path"
    if st.st_nlink != 1:
        return None, "unsafe_path"
    try:
        target.resolve().relative_to(root)
    except (OSError, ValueError):
        return None, "unsafe_path"
    return target, "regular"


def _read_regular_bytes(vault: Path, rel: str, limit: int = MAX_SURFACE_BYTES) -> tuple[bytes | None, str]:
    target, state = _check_safe_vault_path(vault, rel)
    if state != "regular" or target is None:
        return None, state
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(_fs_path(target), flags)
    except OSError:
        return None, "unreadable"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            os.close(fd)
            return None, "unsafe_path"
    except OSError:
        try:
            os.close(fd)
        except OSError:
            pass
        return None, "unreadable"
    try:
        with os.fdopen(fd, "rb") as handle:
            data = handle.read(limit + 1)
    except OSError:
        return None, "unreadable"
    if len(data) > limit:
        return None, "too_large"
    return data, "ok"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_manifest_sha256(doc: dict) -> str:
    """Compute canonical SHA-256 of an install-state manifest excluding ``manifest_sha256``."""
    body = {key: value for key, value in doc.items() if key != "manifest_sha256"}
    encoded = json.dumps(
        body,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict:
    out: dict = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate_json_key:{key}")
        out[key] = value
    return out


def _reject_nonfinite_json(token: str) -> object:
    raise ValueError(f"nonfinite_json_number:{token}")


def _detect_stamp(data: bytes, pattern: re.Pattern[str]) -> tuple[bool, str | None]:
    head = data[:4096].decode("utf-8-sig", errors="replace")
    match = pattern.search(head)
    if match is None:
        return False, None
    return True, (match.group(1) if match.lastindex else "generated")


def _discover_surfaces(vault: Path) -> list[dict]:
    """Scan canonical managed and user-owned vault surfaces without modifying anything."""
    entries: list[dict] = []
    seen: set[str] = set()

    for rel, stamp_re in MANAGED_SURFACES:
        seen.add(rel)
        data, state = _read_regular_bytes(vault, rel)
        if state == "missing":
            continue
        if data is None:
            entries.append({"path": rel, "ownership": "unknown", "state": state})
            continue
        stamped, stamp_ver = _detect_stamp(data, stamp_re)
        entries.append({
            "path": rel,
            "ownership": "managed" if stamped else "user_owned",
            "stamp": stamp_ver,
            "sha256": _sha256_bytes(data),
            "bytes": len(data),
        })

    # Discover stamped .claude/rules/vault-*.md files safely (verify every ancestor component).
    rules_dir, dir_state = _check_safe_vault_dir(vault, RULE_GLOB_DIR)
    if dir_state == "dir" and rules_dir is not None:
        for child in sorted(rules_dir.iterdir(), key=lambda p: p.name):
            if not RULE_NAME_RE.match(child.name):
                continue
            rel = f"{RULE_GLOB_DIR}/{child.name}"
            if rel in seen:
                continue
            seen.add(rel)
            data, state = _read_regular_bytes(vault, rel)
            if data is None:
                entries.append({"path": rel, "ownership": "unknown", "state": state})
                continue
            stamped, stamp_ver = _detect_stamp(data, RULE_STAMP_RE)
            entries.append({
                "path": rel,
                "ownership": "managed" if stamped else "user_owned",
                "stamp": stamp_ver,
                "sha256": _sha256_bytes(data),
                "bytes": len(data),
            })

    for rel in USER_OWNED_SURFACES:
        if rel in seen:
            continue
        seen.add(rel)
        data, state = _read_regular_bytes(vault, rel)
        if state == "missing":
            continue
        if data is None:
            entries.append({"path": rel, "ownership": "user_owned", "state": state})
            continue
        entries.append({
            "path": rel,
            "ownership": "user_owned",
            "stamp": None,
            "sha256": _sha256_bytes(data),
            "bytes": len(data),
        })

    entries.sort(key=lambda item: item["path"])
    return entries


def _write_json_atomic(vault: Path, rel: str, payload: dict) -> None:
    target, state = _check_safe_vault_path(vault, rel)
    if target is None or state in ("unsafe_path", "invalid_relative_path", "unreadable"):
        raise InstallStateError(f"unsafe_state_path:{rel}")
    parent_rel = rel.rsplit("/", 1)[0] if "/" in rel else ""
    if parent_rel:
        target.parent.mkdir(parents=True, exist_ok=True)
        _, pstate = _check_safe_vault_dir(vault, parent_rel)
        if pstate != "dir":
            raise InstallStateError(f"unsafe_parent_dir:{rel}")
    encoded = (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=".vault-install-state-", suffix=".tmp", dir=_fs_path(target.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, _fs_path(target))
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def record_install_state(
    vault: Path,
    *,
    host: str = "all",
    engine_version: str = "0.59.0",
) -> dict:
    """Record current managed and user-owned surfaces into 00-meta/.vault-install-state.json."""
    resolved = Path(vault).resolve()
    _, meta_state = _check_safe_vault_dir(resolved, "00-meta")
    if meta_state != "dir":
        raise InstallStateError("not_a_vault")
    entries = _discover_surfaces(resolved)
    manifest = {
        "schema": SCHEMA,
        "recorded_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": host,
        "engine_version": engine_version,
        "entries": entries,
    }
    manifest["manifest_sha256"] = _canonical_manifest_sha256(manifest)
    _write_json_atomic(resolved, STATE_REL, manifest)
    managed_count = sum(1 for item in entries if item.get("ownership") == "managed")
    user_count = sum(1 for item in entries if item.get("ownership") == "user_owned")
    return {
        "schema": SCHEMA,
        "action": "record",
        "state_path": STATE_REL,
        "engine_version": engine_version,
        "host": host,
        "manifest_sha256": manifest["manifest_sha256"],
        "managed_count": managed_count,
        "user_owned_count": user_count,
        "entries": entries,
    }


def _load_manifest(vault: Path) -> tuple[dict | None, str, str]:
    data, state = _read_regular_bytes(vault, STATE_REL, limit=MAX_STATE_BYTES)
    if state == "missing":
        return None, "not_recorded", "not_recorded"
    if data is None:
        return None, state, "invalid"
    try:
        doc = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_nonfinite_json,
        )
    except (UnicodeError, ValueError, RecursionError):
        return None, "invalid_json", "invalid"
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA or not isinstance(doc.get("entries"), list):
        return None, "invalid_schema", "invalid"
    seen_paths: set[str] = set()
    for entry in doc["entries"]:
        if not isinstance(entry, dict):
            return None, "invalid_schema", "invalid"
        rel = entry.get("path")
        if type(rel) is not str or not rel.strip() or rel in seen_paths:
            return None, "invalid_schema", "invalid"
        seen_paths.add(rel)
    if "manifest_sha256" in doc:
        claimed = doc["manifest_sha256"]
        if type(claimed) is not str or not HASH_RE.fullmatch(claimed):
            return None, "manifest_digest_mismatch", "mismatch"
        try:
            actual = _canonical_manifest_sha256(doc)
        except (TypeError, ValueError):
            return None, "manifest_digest_mismatch", "mismatch"
        if claimed != actual:
            return None, "manifest_digest_mismatch", "mismatch"
        return doc, "ok", "verified"
    return doc, "ok", "unsealed_legacy"


_SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$")
_ENGINE_VERSION_CONST_RE = re.compile(r'^ENGINE_VERSION\s*=\s*["\']([^"\']+)["\']', re.MULTILINE)


def _parse_semver_tuple(version: str | None) -> tuple[int, int, int] | None:
    if not isinstance(version, str):
        return None
    match = _SEMVER_RE.fullmatch(version.strip())
    if match is None:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def _extract_stamp_version(data: bytes, pattern: re.Pattern[str]) -> str | None:
    try:
        head = data[:8192].decode("utf-8-sig", errors="replace")
    except Exception:
        return None
    match = pattern.search(head)
    if match is None or match.lastindex is None:
        return None
    return match.group(1).strip()


def check_surface_consistency(
    vault: Path,
    *,
    plugin_root: Path | None = None,
    recorded_engine_version: str | None = None,
) -> dict:
    """Read-only cross-surface version & provenance consistency check (zero subprocess/network).

    Inspired by cross-artifact recorded-source provenance binding in meta-models/muse-inference:
    verifies that installed vault surfaces (healthcheck, hooks, adapters, rules), the recorded
    install-state engine version, and an optional plugin root checkout agree without split-version drift.
    """
    resolved_vault, v_state = _check_regular_dir_direct(vault)
    if v_state != "dir" or resolved_vault is None:
        raise InstallStateError("vault_path_invalid")

    surfaces: dict[str, dict[str, str | None]] = {}
    mismatches: list[dict[str, str | None]] = []

    for rel, pattern in MANAGED_SURFACES:
        if pattern.groups == 0:
            continue
        data, state = _read_safe_rel_under_dir(resolved_vault, tuple(rel.split("/")), MAX_SURFACE_BYTES)
        if state == "missing":
            continue
        if data is None:
            mismatches.append({"surface": rel, "code": f"surface_{state}", "expected": None, "actual": None})
            continue
        ver = _extract_stamp_version(data, pattern)
        surfaces[rel] = {"engine_version": ver}

    r_dir, r_state = _check_safe_vault_dir(resolved_vault, RULE_GLOB_DIR)
    if r_state == "dir" and r_dir is not None:
        try:
            with os.scandir(r_dir) as it:
                rule_entries = sorted(it, key=lambda e: e.name)
        except OSError:
            mismatches.append({"surface": RULE_GLOB_DIR, "code": "surface_unreadable", "expected": None, "actual": None})
            rule_entries = []
        for entry in rule_entries:
            if not RULE_NAME_RE.fullmatch(entry.name):
                continue
            rel = f"{RULE_GLOB_DIR}/{entry.name}"
            data, state = _read_safe_rel_under_dir(resolved_vault, (".claude", "rules", entry.name), MAX_SURFACE_BYTES)
            if data is None:
                mismatches.append({"surface": rel, "code": f"surface_{state}", "expected": None, "actual": None})
                continue
            ver = _extract_stamp_version(data, RULE_STAMP_RE)
            surfaces[rel] = {"engine_version": ver}
    elif r_state != "missing":
        mismatches.append({"surface": RULE_GLOB_DIR, "code": f"surface_{r_state}", "expected": None, "actual": None})

    hc_rel = "00-meta/scripts/vault_healthcheck.py"
    vault_hc_ver = surfaces.get(hc_rel, {}).get("engine_version")
    if hc_rel in surfaces and vault_hc_ver is None:
        mismatches.append({
            "surface": hc_rel,
            "code": "surface_stamp_missing",
            "expected": recorded_engine_version,
            "actual": None,
        })

    if recorded_engine_version is not None and vault_hc_ver is not None and vault_hc_ver != recorded_engine_version:
        mismatches.append({
            "surface": hc_rel,
            "code": "healthcheck_state_version_mismatch",
            "expected": recorded_engine_version,
            "actual": vault_hc_ver,
        })

    plugin_versions: dict[str, str | None] = {}
    plugin_version: str | None = None
    if plugin_root is not None:
        resolved_plugin, p_state = _check_regular_dir_direct(plugin_root)
        if p_state != "dir" or resolved_plugin is None:
            raise InstallStateError("plugin_root_invalid")
        manifest_paths = (
            (".claude-plugin", "plugin.json"),
            (".codex-plugin", "plugin.json"),
            ("antigravity", "plugin.json"),
        )
        for parts in manifest_paths:
            rel_m = "/".join(parts)
            m_data, m_state = _read_safe_rel_under_dir(resolved_plugin, parts, MAX_STATE_BYTES)
            if m_state == "missing":
                continue
            if m_data is None:
                mismatches.append({"surface": rel_m, "code": f"plugin_manifest_{m_state}", "expected": None, "actual": None})
                continue
            try:
                m_obj = json.loads(
                    m_data.decode("utf-8-sig"),
                    object_pairs_hook=_reject_duplicate_json_keys,
                    parse_constant=_reject_nonfinite_json,
                )
                ver_val = m_obj.get("version") if isinstance(m_obj, dict) else None
            except (UnicodeError, ValueError, RecursionError):
                ver_val = None
            if not isinstance(ver_val, str) or not ver_val.strip():
                mismatches.append({"surface": rel_m, "code": "plugin_manifest_version_invalid", "expected": None, "actual": None})
            else:
                plugin_versions[rel_m] = ver_val.strip()

        hc_src_parts = ("skills", "agentic-vault", "scripts", "vault_healthcheck.py")
        hc_src_rel = "/".join(hc_src_parts)
        hc_src_data, hc_src_state = _read_safe_rel_under_dir(resolved_plugin, hc_src_parts, MAX_SURFACE_BYTES)
        if hc_src_state != "missing":
            if hc_src_data is None:
                mismatches.append({
                    "surface": hc_src_rel,
                    "code": f"plugin_healthcheck_{hc_src_state}",
                    "expected": None,
                    "actual": None,
                })
            else:
                hc_text = hc_src_data[:32768].decode("utf-8-sig", errors="replace")
                m_eng = _ENGINE_VERSION_CONST_RE.search(hc_text)
                eng_ver = m_eng.group(1).strip() if m_eng else None
                stamp_ver = _extract_stamp_version(hc_src_data, _MANAGED_SURFACE_MAP[hc_rel])
                plugin_versions[hc_src_rel] = eng_ver
                if eng_ver is None:
                    mismatches.append({
                        "surface": hc_src_rel,
                        "code": "plugin_healthcheck_version_missing",
                        "expected": None,
                        "actual": None,
                    })
                if stamp_ver is not None and eng_ver is not None and stamp_ver != eng_ver:
                    mismatches.append({
                        "surface": f"{hc_src_rel}#stamp",
                        "code": "plugin_manifest_version_mismatch",
                        "expected": eng_ver,
                        "actual": stamp_ver,
                    })

        distinct_plugin_vers = sorted({v for v in plugin_versions.values() if v})
        if not distinct_plugin_vers:
            mismatches.append({
                "surface": "plugin_root",
                "code": "plugin_version_not_found",
                "expected": None,
                "actual": None,
            })
        elif len(distinct_plugin_vers) > 1:
            plugin_version = plugin_versions.get(".claude-plugin/plugin.json") or distinct_plugin_vers[0]
            for surf_name, surf_ver in sorted(plugin_versions.items()):
                if surf_ver is not None and surf_ver != plugin_version:
                    mismatches.append({
                        "surface": surf_name,
                        "code": "plugin_manifest_version_mismatch",
                        "expected": plugin_version,
                        "actual": surf_ver,
                    })
        else:
            plugin_version = distinct_plugin_vers[0]

        if plugin_version is not None and vault_hc_ver is not None and vault_hc_ver != plugin_version:
            mismatches.append({
                "surface": hc_rel,
                "code": "vault_plugin_version_mismatch",
                "expected": plugin_version,
                "actual": vault_hc_ver,
            })
        if plugin_version is not None and recorded_engine_version is not None and recorded_engine_version != plugin_version:
            mismatches.append({
                "surface": STATE_REL,
                "code": "state_plugin_version_mismatch",
                "expected": plugin_version,
                "actual": recorded_engine_version,
            })

    # Validate semver syntax on extracted versions and enforce monotonicity ceiling:
    # optional surfaces may retain older unchanged stamps (e.g. 0.67.0, 0.43.0)
    # but must never be non-semver or newer than the vault engine.
    ceiling_str = vault_hc_ver or recorded_engine_version or plugin_version
    ceiling_tuple = _parse_semver_tuple(ceiling_str)
    if ceiling_str is not None and ceiling_tuple is None:
        mismatches.append({
            "surface": hc_rel if vault_hc_ver else (STATE_REL if recorded_engine_version else "plugin_root"),
            "code": "surface_version_invalid",
            "expected": "semver",
            "actual": ceiling_str,
        })
    for rel, info in sorted(surfaces.items()):
        ver = info.get("engine_version")
        if ver is None:
            continue
        ver_tuple = _parse_semver_tuple(ver)
        if ver_tuple is None:
            if rel != hc_rel or ceiling_str != ver:
                mismatches.append({
                    "surface": rel,
                    "code": "surface_version_invalid",
                    "expected": "semver",
                    "actual": ver,
                })
            continue
        if rel != hc_rel and ceiling_tuple is not None and ver_tuple > ceiling_tuple:
            mismatches.append({
                "surface": rel,
                "code": "surface_newer_than_engine",
                "expected": f"<={ceiling_str}",
                "actual": ver,
            })

    status = "consistent" if not mismatches else "inconsistent"
    reason_code = "all_surfaces_consistent" if not mismatches else mismatches[0]["code"]
    result: dict = {
        "schema": SURFACE_CONSISTENCY_SCHEMA,
        "status": status,
        "reason_code": reason_code,
        "vault_healthcheck_version": vault_hc_ver,
        "recorded_engine_version": recorded_engine_version,
        "plugin_version": plugin_version,
        "surfaces": dict(sorted(surfaces.items())),
        "mismatches": mismatches,
    }
    if plugin_root is not None:
        result["plugin_surfaces"] = dict(sorted(plugin_versions.items()))
    return result


def diagnose_install_state(
    vault: Path,
    *,
    plugins_manifest: Path | None = None,
    check_surfaces: bool = False,
    plugin_root: Path | None = None,
) -> dict:
    """Read-only comparison between recorded install-state and current vault files."""
    resolved = Path(vault).resolve()
    manifest, state, integrity = _load_manifest(resolved)
    discovered = _discover_surfaces(resolved)
    discovered_by_path = {item["path"]: item for item in discovered}
    pin_audit = verify_plugin_sha_pins(plugins_manifest) if plugins_manifest is not None else None
    recorded_ver = manifest.get("engine_version") if isinstance(manifest, dict) else None
    surface_audit = (
        check_surface_consistency(vault, plugin_root=plugin_root, recorded_engine_version=recorded_ver)
        if check_surfaces
        else None
    )

    if manifest is None:
        untracked_managed = [
            item["path"] for item in discovered if item.get("ownership") == "managed"
        ]
        near_misses: list[dict[str, str]] = []
        if state != "not_recorded":
            near_misses.append({"path": STATE_REL, "mismatch": state})
        for path in untracked_managed:
            near_misses.append({"path": path, "mismatch": "untracked_managed"})
        result = {
            "schema": SCHEMA,
            "status": "not_recorded" if state == "not_recorded" else "invalid_state",
            "reason_code": state,
            "manifest_integrity": integrity,
            "state_path": STATE_REL,
            "recorded_engine_version": None,
            "managed_intact": 0,
            "managed_modified": 0,
            "managed_missing": 0,
            "user_owned_count": sum(1 for item in discovered if item.get("ownership") == "user_owned"),
            "untracked_managed": untracked_managed,
            "near_misses": near_misses,
            "items": [],
        }
        if pin_audit is not None:
            result["plugin_pin_audit"] = pin_audit
            if pin_audit["status"] != "verified":
                result["status"] = "drift_detected"
                result["reason_code"] = "plugin_sha_pin_drift"
        if surface_audit is not None:
            result["surface_consistency"] = surface_audit
            if surface_audit["status"] != "consistent" and result["status"] in ("not_recorded", "clean"):
                result["status"] = "drift_detected"
                result["reason_code"] = "surface_version_inconsistent"
        return result

    recorded_paths: set[str] = set()
    items: list[dict] = []
    near_misses = []
    managed_intact = 0
    managed_modified = 0
    managed_missing = 0
    user_owned_count = 0

    for rec in manifest["entries"]:
        rel = rec["path"]
        if rel == RETIRED_COMMAND_REL:
            continue
        recorded_paths.add(rel)
        ownership = rec.get("ownership", "user_owned")
        recorded_sha = rec.get("sha256")
        data, read_state = _read_regular_bytes(resolved, rel)

        if ownership == "user_owned":
            user_owned_count += 1
            items.append({
                "path": rel,
                "ownership": "user_owned",
                "status": "present" if data is not None else read_state,
            })
            continue

        if ownership != "managed":
            items.append({"path": rel, "ownership": str(ownership), "status": read_state})
            continue

        stamp_re = _managed_stamp_pattern(rel)
        if stamp_re is None:
            items.append({"path": rel, "ownership": "managed", "status": "not_managed_surface"})
            near_misses.append({"path": rel, "mismatch": "not_managed_surface"})
            managed_modified += 1
            continue

        if read_state == "missing":
            managed_missing += 1
            items.append({"path": rel, "ownership": "managed", "status": "missing"})
            near_misses.append({"path": rel, "mismatch": "missing_file"})
        elif data is None:
            managed_modified += 1
            items.append({"path": rel, "ownership": "managed", "status": read_state})
            near_misses.append({"path": rel, "mismatch": read_state})
        else:
            stamped, _ = _detect_stamp(data, stamp_re)
            if stamped and recorded_sha and _sha256_bytes(data) == recorded_sha:
                managed_intact += 1
                items.append({"path": rel, "ownership": "managed", "status": "intact"})
            else:
                managed_modified += 1
                items.append({"path": rel, "ownership": "managed", "status": "modified_by_user"})
                near_misses.append({
                    "path": rel,
                    "mismatch": "missing_engine_stamp" if not stamped else "sha256_mismatch",
                })

    untracked_managed = sorted(
        path for path, info in discovered_by_path.items()
        if info.get("ownership") == "managed" and path not in recorded_paths
    )
    for path in untracked_managed:
        near_misses.append({"path": path, "mismatch": "untracked_managed"})
    if managed_modified > 0 or managed_missing > 0 or untracked_managed:
        overall = "drift_detected"
        reason = "managed_surface_drift"
    elif pin_audit is not None and pin_audit["status"] != "verified":
        overall = "drift_detected"
        reason = "plugin_sha_pin_drift"
    elif surface_audit is not None and surface_audit["status"] != "consistent":
        overall = "drift_detected"
        reason = "surface_version_inconsistent"
    else:
        overall = "clean"
        reason = "all_recorded_managed_intact"

    out = {
        "schema": SCHEMA,
        "status": overall,
        "reason_code": reason,
        "manifest_integrity": integrity,
        "state_path": STATE_REL,
        "recorded_engine_version": manifest.get("engine_version"),
        "managed_intact": managed_intact,
        "managed_modified": managed_modified,
        "managed_missing": managed_missing,
        "user_owned_count": user_owned_count,
        "untracked_managed": untracked_managed,
        "near_misses": near_misses,
        "items": items,
    }
    if pin_audit is not None:
        out["plugin_pin_audit"] = pin_audit
    if surface_audit is not None:
        out["surface_consistency"] = surface_audit
    return out


def uninstall_managed(vault: Path, *, apply: bool = False) -> dict:
    """Plan (and with apply=True execute) removal of ONLY verified canonical managed files."""
    resolved = Path(vault).resolve()
    manifest, state, _integrity = _load_manifest(resolved)
    if manifest is None:
        return {
            "schema": SCHEMA,
            "action": "uninstall",
            "applied": False,
            "status": "refused",
            "reason_code": state,
            "removable": [],
            "removed": [],
            "preserved": [],
            "pruned_dirs": [],
            "state_removed": False,
        }

    removable: list[tuple[str, str, re.Pattern[str], dict]] = []
    preserved: list[dict[str, str]] = []
    remaining_entries: list[dict] = []

    for rec in manifest["entries"]:
        rel = rec["path"]
        if rel == RETIRED_COMMAND_REL:
            continue
        ownership = rec.get("ownership", "user_owned")
        recorded_sha = rec.get("sha256")

        if ownership != "managed":
            preserved.append({"path": rel, "reason": "user_owned"})
            remaining_entries.append(rec)
            continue

        # Never trust a tampered manifest to delete user-owned or arbitrary paths.
        stamp_re = _managed_stamp_pattern(rel)
        if stamp_re is None:
            preserved.append({"path": rel, "reason": "not_managed_surface"})
            remaining_entries.append(rec)
            continue

        data, read_state = _read_regular_bytes(resolved, rel)
        if read_state == "missing":
            preserved.append({"path": rel, "reason": "already_missing"})
            continue
        if data is None:
            preserved.append({"path": rel, "reason": read_state})
            remaining_entries.append(rec)
            continue
        stamped, _ = _detect_stamp(data, stamp_re)
        if not stamped:
            preserved.append({"path": rel, "reason": "missing_engine_stamp"})
            remaining_entries.append(rec)
            continue
        if not isinstance(recorded_sha, str) or _sha256_bytes(data) != recorded_sha:
            preserved.append({"path": rel, "reason": "modified_by_user"})
            remaining_entries.append(rec)
            continue
        removable.append((rel, recorded_sha, stamp_re, rec))

    removed: list[str] = []
    pruned_dirs: list[str] = []
    state_removed = False

    if apply:
        for rel, recorded_sha, stamp_re, rec in removable:
            # Re-verify regular file, stamp, and SHA-256 right before unlink.
            fresh_data, fresh_state = _read_regular_bytes(resolved, rel)
            if fresh_data is None or _sha256_bytes(fresh_data) != recorded_sha or not _detect_stamp(fresh_data, stamp_re)[0]:
                preserved.append({"path": rel, "reason": "changed_before_unlink"})
                remaining_entries.append(rec)
                continue
            target, check_state = _check_safe_vault_path(resolved, rel)
            if check_state != "regular" or target is None:
                preserved.append({"path": rel, "reason": "changed_before_unlink"})
                remaining_entries.append(rec)
                continue
            os.unlink(_fs_path(target))
            removed.append(rel)

        for rel_dir in PRUNABLE_EMPTY_DIRS:
            dir_path, dir_state = _check_safe_vault_dir(resolved, rel_dir)
            if dir_state != "dir" or dir_path is None:
                continue
            try:
                if not any(dir_path.iterdir()):
                    os.rmdir(_fs_path(dir_path))
                    pruned_dirs.append(rel_dir)
            except OSError:
                pass

        has_preserved_managed = any(
            item.get("ownership") == "managed" and _managed_stamp_pattern(str(item.get("path", ""))) is not None
            for item in remaining_entries
        )
        if not has_preserved_managed:
            st_target, st_state = _check_safe_vault_path(resolved, STATE_REL)
            if st_state == "regular" and st_target is not None:
                os.unlink(_fs_path(st_target))
                state_removed = True
        else:
            updated = dict(manifest)
            updated["entries"] = remaining_entries
            updated["manifest_sha256"] = _canonical_manifest_sha256(updated)
            _write_json_atomic(resolved, STATE_REL, updated)

    return {
        "schema": SCHEMA,
        "action": "uninstall",
        "applied": bool(apply),
        "status": "applied" if apply else "dry_run",
        "reason_code": "managed_removed" if apply else "dry_run_only",
        "removable": [rel for rel, _, _, _ in removable],
        "removed": removed,
        "preserved": preserved,
        "pruned_dirs": pruned_dirs,
        "state_removed": state_removed,
    }


def text_lines(report: dict) -> list[str]:
    lines = [
        f"install_state: {report['status']} ({report['reason_code']})",
        f"install_state_manifest_integrity: {report.get('manifest_integrity', 'unknown')}",
        f"install_state_engine_version: {report.get('recorded_engine_version')}",
        f"install_state_managed_intact: {report.get('managed_intact', 0)}",
        f"install_state_managed_modified: {report.get('managed_modified', 0)}",
        f"install_state_managed_missing: {report.get('managed_missing', 0)}",
        f"install_state_user_owned: {report.get('user_owned_count', 0)}",
        f"install_state_untracked_managed: {len(report.get('untracked_managed', ()))}"
    ]
    if "surface_consistency" in report:
        sc = report["surface_consistency"]
        lines.append(
            f"install_state_surface_consistency: {sc.get('status')} ({sc.get('reason_code')}, "
            f"mismatches={len(sc.get('mismatches', ()))})"
        )
    return lines


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_rec = sub.add_parser("record", help="Record current managed and user-owned vault surfaces.")
    p_rec.add_argument("--vault", required=True, type=Path)
    p_rec.add_argument("--host", choices=("claude", "codex", "antigravity", "all"), default="all")
    p_rec.add_argument("--engine-version", default="0.87.0")
    p_rec.add_argument("--format", choices=("text", "json"), default="json")

    p_stat = sub.add_parser("status", help="Inspect drift between recorded install-state and disk.")
    p_stat.add_argument("--vault", required=True, type=Path)
    p_stat.add_argument("--plugins-manifest", type=Path, default=None)
    p_stat.add_argument(
        "--check-surface-consistency", action="store_true",
        help="Also cross-check engine version stamps across vault surfaces and optional --plugin-root.",
    )
    p_stat.add_argument(
        "--plugin-root", type=Path, default=None,
        help="With --check-surface-consistency, compare vault surfaces against this plugin checkout root.",
    )
    p_stat.add_argument("--format", choices=("text", "json"), default="json")

    p_pins = sub.add_parser("verify-pins", help="Verify installed git plugin HEADs match 40-char gitCommitSha pins.")
    p_pins.add_argument("--plugins-manifest", required=True, type=Path)
    p_pins.add_argument("--format", choices=("text", "json"), default="json")

    p_un = sub.add_parser("uninstall", help="Dry-run or apply ownership-guarded uninstall of managed files.")
    p_un.add_argument("--vault", required=True, type=Path)
    p_un.add_argument("--apply", action="store_true", help="Actually unlink unmodified managed files.")
    p_un.add_argument("--format", choices=("text", "json"), default="json")

    args = parser.parse_args(argv)
    try:
        if args.command == "record":
            result = record_install_state(
                args.vault, host=args.host, engine_version=args.engine_version,
            )
            rc = 0
        elif args.command == "status":
            if args.plugin_root is not None and not args.check_surface_consistency:
                raise InstallStateError("plugin_root_requires_check_surface_consistency")
            result = diagnose_install_state(
                args.vault,
                plugins_manifest=args.plugins_manifest,
                check_surfaces=args.check_surface_consistency,
                plugin_root=args.plugin_root,
            )
            rc = 0 if result["status"] in ("clean", "not_recorded") else 1
        elif args.command == "verify-pins":
            result = verify_plugin_sha_pins(args.plugins_manifest)
            rc = 0 if result["status"] == "verified" else (1 if result["status"] in ("mismatch", "unverifiable") else 2)
        else:
            result = uninstall_managed(args.vault, apply=args.apply)
            rc = 0 if result["status"] in ("dry_run", "applied") else 2
    except InstallStateError as exc:
        err = {"schema": SCHEMA, "status": "error", "reason_code": str(exc)}
        print(json.dumps(err, ensure_ascii=False, sort_keys=True))
        return 2

    if args.format == "json":
        print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    elif args.command == "status":
        print("\n".join(text_lines(result)))
    elif args.command == "verify-pins":
        print("\n".join([
            f"plugin_sha_pins: {result['status']} ({result['reason_code']})",
            f"plugin_sha_pins_checked: {result.get('plugins_checked', 0)}",
            f"plugin_sha_pins_verified: {result.get('verified_count', 0)}",
            f"plugin_sha_pins_mismatches: {result.get('mismatch_count', 0)}",
            f"plugin_sha_pins_unverifiable: {result.get('unverifiable_count', 0)}",
            f"plugin_sha_pins_non_git: {result.get('non_git_count', 0)}",
        ]))
    else:
        print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
