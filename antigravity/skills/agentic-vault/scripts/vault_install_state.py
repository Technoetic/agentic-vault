#!/usr/bin/env python3
"""Copies of the engine in a vault: install, compare, record, drift status and removal.

Inspired by ECC's install-state and ownership-guard lifecycle contract
(affaan-m/ECC, MIT), written in Python standard library only for
agentic-vault vaults:

- Distinguishes plugin-managed stamped artifacts (``managed``) from
  user-owned or customized files (``user_owned`` / ``modified_by_user``).
- ``copy-check`` compares the files that the git commit check needs with this
  plugin and, with ``--apply``, installs them. It writes no file that was edited.
- ``record`` writes ``00-meta/.vault-install-state.json`` atomically with
  per-file SHA-256 digests and ownership classification.
- ``status`` performs a read-only drift comparison against the vault on disk.
- ``remove-unneeded`` lists, and with ``--apply`` removes, engine files that
  releases before v0.94.0 copied although the commit check never uses them.
- ``uninstall`` is dry-run by default and, even with ``--apply``, removes ONLY
  files that satisfy ALL of: (1) canonical managed surface allowlist (never
  user-owned paths or arbitrary notes even if the manifest is tampered with),
  (2) content of this plugin, of an earlier release, or unchanged since the
  record was written, and (3) regular non-symlink, non-hardlink file inside
  the vault. It works with and without a record. User notes, ``CLAUDE.md``,
  ``00-meta/vault-config.json`` and ``00-meta/lessons.md`` are always preserved,
  and an edited engine file is, unless ``--remove-changed`` names it.
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import functools
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from collections.abc import Iterable, Iterator, Mapping, Sequence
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
MAX_STATE_LEVELS = 16  # lists and objects inside one another; a record written here has three
MAX_SURFACE_BYTES = 4 * 1024 * 1024
MAX_PINNED_PLUGINS = 256
MAX_GIT_META_BYTES = 64 * 1024
MAX_PACKED_REFS_BYTES = 4 * 1024 * 1024
MAX_SYMREF_HOPS = 4
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
GIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_SAFE_GIT_REF_RE = re.compile(r"^refs/[A-Za-z0-9._/@+-]+$")
_WIN_DEVICE_PREFIXES = ("\\\\.\\", "//./", "\\\\?\\unc\\", "//?/unc/")

SCRIPTS_REL = "00-meta/scripts"
HOOKS_REL = "00-meta/scripts/git-hooks"
# What the commit check can import or read, relative to 00-meta/scripts: the import closure of
# vault_healthcheck.py. tests/test_v0940_vault_copies_and_removal.py computes it from the source.
COMMIT_CHECK_FILES: tuple[str, ...] = (
    "vault_healthcheck.py",
    "vault_lint_extensions.py",
    "vault_warning_policy.py",
    "vault_provenance.py",
    "vault_egress.py",
    "vault_ssot.py",
    "secret_filter.py",
    "vault_paths.py",
    "vault_state.py",
    "vault_evidence.py",
    "vault_worktrees.py",
    "vault_period.py",
    "vault_stale_lines.py",
    "vault_credential_scan.py",
    "resources/lint-benign-v1.json",
)
# The files of assets/git-hooks, copied after the files above.
GIT_HOOKS: tuple[str, ...] = ("pre-commit", "pre-merge-commit", "pre-push")

# Canonical engine-managed surfaces and their stamp markers (aligned with
# commands/vault-upgrade.md). Files at these paths without a matching stamp
# are classified as user_owned and never deleted by uninstall. The other files of
# the commit check carry no stamp and are known by their exact names (_engine_copies).
MANAGED_SURFACES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("00-meta/scripts/vault_healthcheck.py", re.compile(r"agentic-vault:healthcheck engine=([^\s]+)")),
    *((f"{HOOKS_REL}/{name}", re.compile(r"agentic-vault:hook engine=([^\s]+)")) for name in GIT_HOOKS),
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
    "00-meta/scripts/__pycache__",
    "00-meta/scripts/resources",
    "00-meta/scripts/git-hooks",
    "00-meta/scripts",
    ".claude/rules",
    ".claude",
)
# Where the plugin keeps the source of a vault file: next to this script for the engine, else assets/.
PLUGIN_DIR = Path(__file__).resolve().parent.parent.parent.parent
HEALTHCHECK_REL = f"{SCRIPTS_REL}/vault_healthcheck.py"
_ADAPTER_SOURCES = {
    "00-meta/scripts/aside-up.ps1": "assets/adapters/aside/aside-up.ps1",
    "00-meta/scripts/deny-guard.py": "assets/adapters/deny-guard/deny-guard.py",
    "00-meta/scripts/ps-parse.ps1": "assets/adapters/deny-guard/ps-parse.ps1",
    "00-meta/scripts/lesson-cues.py": "assets/adapters/lesson-cues/lesson-cues.py",
}
# Digests of the engine files of earlier releases (scripts/generate_engine_copies.py).
ENGINE_COPIES_RESOURCE = "resources/engine-copies-v1.json"
_UNSTAMPED = re.compile("")  # matches every file: a helper is known by its name and content alone
# Only a number counts as version text: words that a user put there make the file an edited one.
_STAMP_VERSION_RE = re.compile(rb"(agentic-vault:[a-z -]+ engine=)\d+\.\d+\.\d+")
_ENGINE_VERSION_TEXT_RE = re.compile(rb"(?m)^(ENGINE_VERSION\s*=\s*)[\"']\d+\.\d+\.\d+[\"']")
_RULE_HEADER_RE = re.compile(rb"\A\s*<!--.*?-->", re.DOTALL)
_RULE_ORDER = ("architecture", "linking", "frontmatter", "workflow", "collab", "browser")
_BYTECODE_RE = re.compile(r"^(\w+)\.[\w-]+(?:\.opt-\d)?\.pyc$")
_SETTINGS_RELS = (".claude/settings.json", ".claude/settings.local.json")
_MAX_FOREIGN_FILES = 200
# Content that may be removed. Anything else at an engine path goes only when the user names it.
REMOVABLE_FINDS = ("identical", "older_version", "recorded")
_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


class InstallStateError(RuntimeError):
    """Raised when a vault path or install-state manifest fails safety checks."""


class RemovalStopped(InstallStateError):
    """Raised when a removal ends after its first file is gone. ``removed`` names the files that are gone."""

    def __init__(self, removed: list[str], cause: BaseException) -> None:
        super().__init__(f"stopped_after_removal:{type(cause).__name__}")
        self.removed = removed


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
    return _UNSTAMPED if norm in _engine_copies() else None


def _check_safe_vault_dir(vault: Path, rel_dir: str) -> tuple[Path | None, str]:
    """Verify every directory component from vault to rel_dir is non-symlink/non-reparse."""
    norm = rel_dir.replace("\\", "/").strip("/")
    parts = [part for part in norm.split("/") if part]
    if not parts or "\0" in norm or any(part in (".", "..") for part in parts):
        return None, "invalid_relative_path"
    root = vault.resolve()
    cur = root
    for part in parts:
        cur = cur / part
        try:
            st = os.lstat(_fs_path(cur))
        except FileNotFoundError:
            return cur, "missing"
        except (OSError, ValueError):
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
    if not parts or "\0" in norm or any(part in (".", "..") for part in parts):
        return None, "invalid_relative_path"
    root = vault.resolve()
    cur = root
    for part in parts[:-1]:
        cur = cur / part
        try:
            st = os.lstat(_fs_path(cur))
        except FileNotFoundError:
            return root / norm, "missing"
        except (OSError, ValueError):
            return None, "unreadable"
        if stat.S_ISLNK(st.st_mode) or _is_reparse(st) or not stat.S_ISDIR(st.st_mode):
            return None, "unsafe_path"
    target = cur / parts[-1]
    try:
        st = os.lstat(_fs_path(target))
    except FileNotFoundError:
        return target, "missing"
    except (OSError, ValueError):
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


def content_digest(data: bytes) -> str:
    """SHA-256 of an engine file without its line-end style and its version text.

    A release that changes only the version in a stamp does not make the copies in vaults outdated.
    """
    text = data.replace(b"\r\n", b"\n")
    text = _STAMP_VERSION_RE.sub(rb"\1", text[:4096], count=1) + text[4096:]
    return _sha256_bytes(_ENGINE_VERSION_TEXT_RE.sub(rb"\1", text, count=1))


def _plugin_bytes(rel: str) -> bytes | None:
    """A file of this plugin with LF line ends; None when this script runs from a copy in a vault."""
    try:
        return Path(_fs_path(PLUGIN_DIR / rel)).read_bytes().replace(b"\r\n", b"\n")
    except OSError:
        return None


@functools.lru_cache(maxsize=1)
def _published_digests() -> dict[str, frozenset[str]]:
    """Digests of every engine file that a release before v0.94.0 put into vaults, by vault path."""
    data = _plugin_bytes(f"skills/agentic-vault/scripts/{ENGINE_COPIES_RESOURCE}")
    try:
        table = json.loads(data or b"")["sha256"]
        return {rel: frozenset(digests) for rel, digests in table.items()}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {}


def _engine_copies() -> set[str]:
    """Vault paths of the engine files without a stamp that this or an earlier release copied."""
    known = {f"{SCRIPTS_REL}/{name}" for name in COMMIT_CHECK_FILES}
    known.update(rel for rel in _published_digests() if rel.startswith(f"{SCRIPTS_REL}/"))
    return known - set(_MANAGED_SURFACE_MAP)


def _bundled_bytes(rel: str) -> bytes | None:
    """This plugin's version of an engine file in a vault."""
    folder, _, name = rel.rpartition("/")
    if rel in _ADAPTER_SOURCES:
        return _plugin_bytes(_ADAPTER_SOURCES[rel])
    if folder == HOOKS_REL:
        return _plugin_bytes(f"assets/git-hooks/{name}")
    if folder == RULE_GLOB_DIR:
        return _plugin_bytes(f"assets/templates/rules/{name}")
    if rel.startswith(f"{SCRIPTS_REL}/"):
        return _plugin_bytes(f"skills/agentic-vault/scripts/{rel[len(SCRIPTS_REL) + 1:]}")
    return None


def _vault_titles(vault: Path, stub_line: str) -> set[str]:
    """What the stub line with {{VAULT_NAME}} can say here: the name in vault-config.json, or the line in CLAUDE.md."""
    try:
        name = json.loads(_read_regular_bytes(vault, "00-meta/vault-config.json")[0] or b"").get("vault_name")
    except (ValueError, AttributeError, RecursionError):
        name = None
    claude_md = (_read_regular_bytes(vault, "CLAUDE.md")[0] or b"").decode("utf-8-sig", errors="replace")
    any_name = re.compile(".+".join(map(re.escape, stub_line.split("{{VAULT_NAME}}"))))
    titles = {line.strip() for line in claude_md.splitlines() if any_name.fullmatch(line.strip())}
    return titles | ({stub_line.replace("{{VAULT_NAME}}", name)} if isinstance(name, str) else set())


def _is_generated_agents(vault: Path, rules: Mapping[str, bytes | None], data: bytes) -> bool:
    """True when AGENTS.md is the stub and these six rule bodies as /vault-init joins them, with nothing added."""
    parts = [_plugin_bytes("assets/templates/AGENTS-vault-stub.md")]
    parts += [None if body is None else _RULE_HEADER_RE.sub(b"", body, count=1) for body in rules.values()]
    if None in parts:
        return False
    want, have = (
        [line.strip() for line in text.decode("utf-8-sig", errors="replace").splitlines() if line.strip()]
        for text in (b"\n".join(parts), data)
    )
    return len(want) == len(have) and all(
        line == actual or "{{VAULT_NAME}}" in line and actual in _vault_titles(vault, line)
        for line, actual in zip(want, have)
    )


def _known_content(vault: Path, rel: str, data: bytes) -> str | None:
    """``identical`` to this plugin's file, unchanged from an ``older_version``, or None: edited or unknown."""
    if rel == "AGENTS.md":
        paths = [f"{RULE_GLOB_DIR}/vault-{name}.md" for name in _RULE_ORDER]
        bundled_rules = {path: _bundled_bytes(path) for path in paths}
        own_rules = {path: _read_regular_bytes(vault, path)[0] or bundled_rules[path] for path in paths}
        generated = any(_is_generated_agents(vault, rules, data) for rules in (own_rules, bundled_rules))
        return "identical" if generated else None
    digest = content_digest(data)
    bundled = _bundled_bytes(rel)
    if bundled is not None and content_digest(bundled) == digest:
        return "identical"
    return "older_version" if digest in _published_digests().get(rel, ()) else None


def _check_comparable(vault: Path) -> None:
    """Stop when the folder is no vault, or when this script has no plugin files to compare with."""
    if _check_safe_vault_dir(vault, "00-meta")[1] != "dir":
        raise InstallStateError("not_a_vault")
    if _bundled_bytes(HEALTHCHECK_REL) is None or not _published_digests():
        raise InstallStateError("plugin_files_not_found")


def _discover_surfaces(vault: Path, *, check_content: bool = False) -> list[dict]:
    """Scan canonical managed and user-owned vault surfaces without modifying anything.

    With check_content=True the engine files without a stamp are listed too, and a file counts as
    managed only when a release published its content: an edited engine file belongs to the user.
    """
    entries: list[dict] = []
    seen: set[str] = set()
    surfaces = list(MANAGED_SURFACES)
    if check_content and _check_safe_vault_dir(vault, SCRIPTS_REL)[1] == "dir":
        surfaces += [(rel, _UNSTAMPED) for rel in sorted(_engine_copies())]

    for rel, stamp_re in surfaces:
        seen.add(rel)
        data, state = _read_regular_bytes(vault, rel)
        if state == "missing":
            continue
        if data is None:
            entries.append({"path": rel, "ownership": "unknown", "state": state})
            continue
        stamped, stamp_ver = _detect_stamp(data, stamp_re)
        if check_content:
            stamped = _known_content(vault, rel, data) is not None
        entries.append({
            "path": rel,
            "ownership": "managed" if stamped else "user_owned",
            "stamp": stamp_ver if stamp_re is not _UNSTAMPED else None,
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
            if check_content:
                stamped = _known_content(vault, rel, data) is not None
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


def _record_bytes(manifest: dict) -> bytes:
    return (json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _write_json_atomic(vault: Path, rel: str, payload: dict) -> None:
    _write_bytes_atomic(vault, rel, _record_bytes(payload))


def _unlink_if_there(path: str) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass


_TEMP_PREFIX = ".vault-install-state-"  # stays only when the computer or the program stops in the middle
_UNFINISHED_COPY_RE = re.compile("/" + re.escape(_TEMP_PREFIX) + r"[^/]*\.tmp\Z")


def _stage_bytes(vault: Path, rel: str, encoded: bytes, mode: int | None = None) -> tuple[str, str]:
    """Write the content into a temporary file next to its target; returns both paths for os.replace."""
    target, state = _check_safe_vault_path(vault, rel)
    if target is None or state in ("unsafe_path", "invalid_relative_path", "unreadable"):
        raise InstallStateError(f"unsafe_state_path:{rel}")
    parent_rel = rel.rsplit("/", 1)[0] if "/" in rel else ""
    if parent_rel:
        target.parent.mkdir(parents=True, exist_ok=True)
        _, pstate = _check_safe_vault_dir(vault, parent_rel)
        if pstate != "dir":
            raise InstallStateError(f"unsafe_parent_dir:{rel}")
    fd, tmp_name = tempfile.mkstemp(prefix=_TEMP_PREFIX, suffix=".tmp", dir=_fs_path(target.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        if mode is not None:
            os.chmod(tmp_name, mode)
    except BaseException:
        _unlink_if_there(tmp_name)
        raise
    return tmp_name, _fs_path(target)


def _write_bytes_atomic(vault: Path, rel: str, encoded: bytes, mode: int | None = None) -> None:
    tmp_name, target = _stage_bytes(vault, rel, encoded, mode)
    try:
        os.replace(tmp_name, target)
    except BaseException:
        _unlink_if_there(tmp_name)
        raise


def _error_text(exc: Exception) -> str:
    return str(exc) if isinstance(exc, InstallStateError) else f"os_error:{getattr(exc, 'strerror', None) or type(exc).__name__}"


def _write_together(vault: Path, contents: Mapping[str, tuple[bytes, int]]) -> dict | None:
    """Put all these files in place or none: after a failure the earlier content is back.

    Returns None, or the file that could not be written, the error and the files that could not be put back.
    """
    staged: dict[str, tuple[str, str]] = {}
    before: dict[str, tuple[bytes | None, int]] = {}

    def undo() -> list[str]:
        not_restored = []
        for name, (old, old_mode) in before.items():
            if _read_regular_bytes(vault, name)[0] == old:  # the one that failed was never replaced
                continue
            try:
                if old is None:
                    os.unlink(staged[name][1])
                else:
                    _write_bytes_atomic(vault, name, old, old_mode)
            except (InstallStateError, OSError):
                not_restored.append(name)
        for tmp_name, _ in staged.values():
            _unlink_if_there(tmp_name)
        return not_restored

    rel = ""
    try:
        for rel, (content, mode) in contents.items():
            staged[rel] = _stage_bytes(vault, rel, content, mode)
        for rel, (content, _) in contents.items():
            tmp_name, target = staged[rel]
            old, state = _read_regular_bytes(vault, rel)
            if state not in ("ok", "missing"):
                raise InstallStateError(state)
            before[rel] = old, 0 if old is None else stat.S_IMODE(os.stat(target).st_mode)
            os.replace(tmp_name, target)
            if _read_regular_bytes(vault, rel)[0] != content:
                raise InstallStateError("copy_differs_after_writing")
    except (InstallStateError, OSError) as exc:
        failed = {"path": rel, "error": _error_text(exc), "not_restored": undo()}
        length = len(str((vault / rel).parent)) + 34  # with the name of the temporary file
        if os.name == "nt" and isinstance(exc, FileNotFoundError) and length > 259:
            failed["path_length"] = length
        return failed
    except BaseException:
        undo()
        raise
    return None


def record_install_state(
    vault: Path,
    *,
    host: str = "all",
    engine_version: str = "0.59.0",
) -> dict:
    """Record current managed and user-owned surfaces into 00-meta/.vault-install-state.json."""
    resolved = Path(vault).resolve()
    _check_comparable(resolved)
    entries = _discover_surfaces(resolved, check_content=True)
    manifest = {
        "schema": SCHEMA,
        "recorded_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": host,
        "engine_version": engine_version,
        # Managed entries held published content when they were recorded (older records say nothing about that).
        "content_checked": True,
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


def _too_many_levels(doc: dict) -> bool:
    """Whether lists and objects stand deeper in one another than ``MAX_STATE_LEVELS``.

    With indentation a text grows with the square of its levels, and since Python 3.14 writing it no longer stops at
    a thousand of them: a record of 200 KB could take all memory.
    """
    holders: list = [doc]
    for _ in range(MAX_STATE_LEVELS):
        holders = [item for holder in holders for item in (holder.values() if isinstance(holder, dict) else holder)
                   if isinstance(item, (dict, list))]
    return bool(holders)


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
    if (not isinstance(doc, dict) or doc.get("schema") != SCHEMA or not isinstance(doc.get("entries"), list)
            or _too_many_levels(doc)):
        return None, "invalid_schema", "invalid"
    seen_paths: set[str] = set()
    for entry in doc["entries"]:
        if not isinstance(entry, dict):
            return None, "invalid_schema", "invalid"
        rel = entry.get("path")
        if type(rel) is not str or not rel.strip() or rel in seen_paths:
            return None, "invalid_schema", "invalid"
        # A record written here has no backslash and no empty or "." part. The checks below would read such a
        # path as the file without them, which may have a line of its own.
        if rel != "/".join(part for part in rel.replace("\\", "/").split("/") if part not in ("", ".")):
            return None, "invalid_schema", "invalid"
        seen_paths.add(rel)
    sealed = "manifest_sha256" in doc
    try:
        # A removal writes the record again when files are gone already: what cannot be written is refused here.
        _record_bytes(doc)
        actual = _canonical_manifest_sha256(doc)
    except (TypeError, ValueError, RecursionError):
        return (None, "manifest_digest_mismatch", "mismatch") if sealed else (None, "invalid_json", "invalid")
    if not sealed:
        return doc, "ok", "unsealed_legacy"
    if doc["manifest_sha256"] != actual:
        return None, "manifest_digest_mismatch", "mismatch"
    return doc, "ok", "verified"


_SEMVER_RE = re.compile(r"^v?(\d{1,9})\.(\d{1,9})\.(\d{1,9})(?:[-+].*)?$")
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
    same_content_ver: str | None = None  # this plugin's version when the copies differ in the version text alone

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
        if rel == HEALTHCHECK_REL and ver is not None and _known_content(resolved_vault, rel, data) == "identical":
            same_content_ver = _extract_stamp_version(_bundled_bytes(rel) or b"", pattern)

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

    hc_rel = HEALTHCHECK_REL
    vault_hc_ver = surfaces.get(hc_rel, {}).get("engine_version")
    if hc_rel in surfaces and vault_hc_ver is None:
        mismatches.append({
            "surface": hc_rel,
            "code": "surface_stamp_missing",
            "expected": recorded_engine_version,
            "actual": None,
        })

    if (
        recorded_engine_version is not None and vault_hc_ver is not None
        and recorded_engine_version not in (vault_hc_ver, same_content_ver)
    ):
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

        if (
            plugin_version is not None and vault_hc_ver is not None
            and plugin_version not in (vault_hc_ver, same_content_ver)
        ):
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
    ceiling_str = same_content_ver or vault_hc_ver or recorded_engine_version or plugin_version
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
    checked = manifest is not None and manifest.get("content_checked") is True
    discovered = _discover_surfaces(resolved, check_content=checked)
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
            if stamped and _as_recorded(data, recorded_sha):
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


def _as_recorded(data: bytes, recorded: object) -> bool:
    """True when the file has the recorded SHA-256 as it is or, in a text, with LF or CRLF line ends throughout:
    git changes them in a clone with core.autocrlf."""
    text = data if b"\0" in data else data.replace(b"\r\n", b"\n")
    crlf = data if b"\0" in data else text.replace(b"\n", b"\r\n")
    return any(recorded == _sha256_bytes(form) for form in (data, text, crlf))


def _find_copy(vault: Path, rel: str, record: dict | None, checked: bool) -> tuple[str, str | None]:
    """Say what an engine path holds, with the SHA-256 of the file when it can be read."""
    pattern = _managed_stamp_pattern(rel)
    managed = record is not None and record.get("ownership") == "managed"
    if pattern is None:  # a manifest can name any path: only engine paths are ever opened or removed
        return ("not_managed_surface" if managed else "user_owned"), None
    data, state = _read_regular_bytes(vault, rel)
    if data is None:
        return ("already_missing" if state == "missing" else state), None
    digest = _sha256_bytes(data)
    found = _known_content(vault, rel, data)
    if found is None:
        if not _detect_stamp(data, pattern)[0]:
            found = "missing_engine_stamp" if managed else "not_ours" if record is None else "user_owned"
        elif managed and not _as_recorded(data, record.get("sha256")):
            found = "modified_by_user"
        else:  # a record made before v0.94.0 also lists edited files as managed
            found = "recorded" if managed and checked else "differs"
    return found, digest


def _records(manifest: dict | None) -> tuple[dict[str, dict], bool]:
    entries = manifest["entries"] if manifest is not None else []
    return (
        {entry["path"]: entry for entry in entries if entry["path"] != RETIRED_COMMAND_REL},
        manifest is not None and manifest.get("content_checked") is True,
    )


def _named_paths(paths: Sequence[str], allowed: set[str]) -> set[str]:
    named = {path.replace("\\", "/").strip("/") for path in paths}
    unknown = sorted(named - allowed)
    if unknown:
        raise InstallStateError("not_a_changed_engine_file:" + ", ".join(unknown))
    return named


def _stamp_is_newer(rel: str, data: bytes | None) -> bool:
    pattern = _managed_stamp_pattern(rel)
    if data is None or pattern is None:
        return False
    theirs, ours = (
        _parse_semver_tuple(_extract_stamp_version(version, pattern)) for version in (data, _bundled_bytes(rel) or b"")
    )
    return theirs is not None and ours is not None and theirs > ours


def copy_commit_check(vault: Path, *, apply: bool = False, replace_changed: Sequence[str] = ()) -> dict:
    """Compare what the commit check needs with this plugin and, with apply=True, copy it.

    An edited engine file that stays would run next to files of another version, so then nothing is
    written. What is written goes in as a whole or not at all. core.hooksPath is never changed.
    """
    resolved = Path(vault).resolve()
    _check_comparable(resolved)
    manifest = _load_manifest(resolved)[0]
    records, checked = _records(manifest)
    engine = [f"{SCRIPTS_REL}/{name}" for name in COMMIT_CHECK_FILES]
    needed = engine + [f"{HOOKS_REL}/{name}" for name in GIT_HOOKS]
    sources = {rel: _bundled_bytes(rel) for rel in needed}
    missing = [rel for rel, source in sources.items() if source is None]
    if missing:
        raise InstallStateError("plugin_file_missing:" + ", ".join(missing))

    ours = _parse_semver_tuple(_extract_stamp_version(sources[HEALTHCHECK_REL], _MANAGED_SURFACE_MAP[HEALTHCHECK_REL]))
    recorded = _parse_semver_tuple(manifest.get("engine_version")) if manifest is not None else None
    newer = (ours is not None and recorded is not None and recorded > ours) or _stamp_is_newer(
        HEALTHCHECK_REL, _read_regular_bytes(resolved, HEALTHCHECK_REL)[0])
    finds = {rel: _find_copy(resolved, rel, records.get(rel), checked) for rel in needed}
    named = _named_paths(replace_changed, {rel for rel, (_, digest) in finds.items() if digest is not None})
    files: list[dict[str, str]] = []
    for rel, (found, digest) in finds.items():
        if found == "already_missing":
            found, action = "missing", "add"
        elif found == "identical":
            data, _ = _read_regular_bytes(resolved, rel)
            runs = rel in engine or os.name == "nt" or os.access(_fs_path(resolved / rel), os.X_OK)
            action = "none" if runs and b"\r" not in (data or b"") else "update"
        elif digest is not None and (newer or _stamp_is_newer(rel, _read_regular_bytes(resolved, rel)[0])):
            found, action = "newer", "keep"
        else:
            action = "update" if found in REMOVABLE_FINDS or rel in named else "keep"
        files.append({"path": rel, "found": found, "action": action})

    kept = [item for item in files if item["action"] == "keep"]
    engine_kept = [item for item in kept if item["path"] in engine]
    planned = [] if engine_kept else [item["path"] for item in files if item["action"] in ("add", "update")]
    contents = {rel: (sources[rel], 0o644 if rel in engine else 0o755) for rel in planned}
    failed = _write_together(resolved, contents) if apply else None

    if failed is not None:
        status, reason = "not_copied", "cannot_write"
    elif kept:
        status = "review_needed"
        reason = "vault_newer_than_plugin" if newer else "engine_file_kept" if engine_kept else "hook_kept"
    elif planned:
        status, reason = ("applied", "files_copied") if apply else ("changes_planned", "dry_run_only")
    else:
        status, reason = "up_to_date", "same_content"
    others = []
    for item in _discover_surfaces(resolved):
        rel = item["path"]
        if rel in finds or rel in _USER_OWNED_SET:
            continue
        found, _ = _find_copy(resolved, rel, records.get(rel), checked)
        if found != "identical" and _stamp_is_newer(rel, _read_regular_bytes(resolved, rel)[0]):
            found = "newer"
        others.append({"path": rel, "found": found})
    return {
        "schema": SCHEMA,
        "action": "copy-check",
        "applied": bool(apply),
        "status": status,
        "reason_code": reason,
        "needed_files": len(needed),
        "needed_bytes": sum(len(source) for source in sources.values()),
        "files": files,
        "written": planned if apply and failed is None else [],
        "failed": failed,
        "other_engine_files": others,
        "unneeded": [
            rel for rel in sorted(_engine_copies() - set(engine)) if _check_safe_vault_path(resolved, rel)[1] == "regular"
        ],
    }


def _named_script(paths: Iterable[str]) -> re.Pattern[str]:
    """Finds the names of these scripts, unless they stand behind the plugin's own folder."""
    names = "|".join(re.escape(rel.rpartition("/")[2].removesuffix(".py")) for rel in sorted(paths))
    return re.compile(rf"(?<!skills/agentic-vault/scripts/)(?<![\w-])(?:{names})(?![\w-])", re.IGNORECASE)


def _named_in_mcp_json(vault: Path, files: list[dict]) -> list[str]:
    """Engine scripts that a server in .mcp.json starts, when scripts are to be removed. They are only reported."""
    if not any(item["action"] == "remove" and item["path"].endswith(".py") for item in files):
        return []
    try:
        servers = json.loads(_read_regular_bytes(vault, ".mcp.json")[0] or b"{}")["mcpServers"].values()
        text = json.dumps([[server.get("command"), server.get("args")] for server in servers], ensure_ascii=False)
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        return []  # no file, or none that a host could start a server from
    text = re.sub(r"\\+", "/", text)
    return [item["path"] for item in files if item["path"].endswith(".py") and _named_script([item["path"]]).search(text)]


def _files_used_by_hooks(vault: Path) -> dict[str, str]:
    """Engine scripts that a Claude Code hook of the vault still names, with the files they need.

    Without its script a hook only fails (the deny guard then blocks every tool call), so they stay
    until the hook is gone. A hook can change into the folder first, so the file name counts, unless
    it stands behind the plugin's own folder. Permission rules name scripts too and do not count.
    """
    used: dict[str, str] = {}
    engine = {HEALTHCHECK_REL, *_engine_copies()}
    named = _named_script(engine)
    for settings in _SETTINGS_RELS:
        data, state = _read_regular_bytes(vault, settings)
        if state == "missing":
            continue
        if data is None:
            used.update((rel, "settings_unreadable") for rel in _ADAPTER_SOURCES if rel not in used)
            continue
        try:
            text = json.dumps(json.loads(data).get("hooks"), ensure_ascii=False)
        except (ValueError, AttributeError, RecursionError):
            text = data.decode("utf-8", errors="replace")
        text = re.sub(r"\\+", "/", re.sub(r"\\[nrt]", " ", text))
        used.update((rel, "called_by_settings") for rel in _ADAPTER_SOURCES if rel.rpartition("/")[2] in text)
        if named.search(text):
            used.update(dict.fromkeys(engine, "called_by_settings"))
    if f"{SCRIPTS_REL}/deny-guard.py" in used:
        used[f"{SCRIPTS_REL}/ps-parse.ps1"] = used[f"{SCRIPTS_REL}/deny-guard.py"]
    return used


def _is_engine_path(rel: str) -> bool:
    """True for a path where this or an earlier release puts a file, whatever stands there now."""
    return rel == "AGENTS.md" or _bundled_bytes(rel) is not None or rel in _published_digests()


def _changed_since_record(vault: Path, rel: str, record: Mapping[str, object]) -> bool:
    """True when the file is neither what was recorded nor this plugin's file, whatever its line ends are now."""
    data = _read_regular_bytes(vault, rel)[0] or b""
    return not _as_recorded(data, record.get("sha256")) and data.replace(b"\r\n", b"\n") != _bundled_bytes(rel)


def _plan_removal(vault: Path, paths: Iterable[str], manifest: dict | None, remove_changed: Sequence[str]) -> list[dict]:
    """Judge each path: known content goes, any other file at an engine path only when it is named."""
    records, checked = _records(manifest)
    finds = {rel: _find_copy(vault, rel, records.get(rel), checked) for rel in paths}
    can_be_named = {rel for rel, (_, digest) in finds.items() if digest is not None and _is_engine_path(rel)}
    named = _named_paths(remove_changed, can_be_named)
    used = _files_used_by_hooks(vault)
    files = []
    for rel, (found, digest) in finds.items():
        record = records.get(rel, {})
        if found == "identical" and checked and record.get("ownership") == "managed" and _changed_since_record(vault, rel, record):
            found = "modified_by_user"
        remove = found in REMOVABLE_FINDS or rel in named
        if remove and rel in used:
            found, remove = used[rel], False
        files.append({"path": rel, "found": found, "action": "remove" if remove else "keep", "sha256": digest,
                      "can_be_named": rel in can_be_named and rel not in used and not remove})
    return files


@contextlib.contextmanager
def _naming_what_is_gone(vault: Path, planned: list[str]) -> Iterator[None]:
    """Whatever stops a removal halfway, say which of these files are gone by then."""
    try:
        yield
    except (Exception, KeyboardInterrupt) as exc:
        gone = [rel for rel in planned if _check_safe_vault_path(vault, rel)[1] == "missing"]
        if not gone:
            raise
        raise RemovalStopped(gone, exc) from exc


def _remove_files(vault: Path, files: list[dict]) -> tuple[list[str], list[str]]:
    """Unlink the planned files that still hold the judged bytes, their byte code and the folders left empty."""
    removed: list[str] = []
    for item in files:
        if item["action"] != "remove":
            continue
        rel = item["path"]
        data, _ = _read_regular_bytes(vault, rel)
        target, state = _check_safe_vault_path(vault, rel)
        if data is None or _sha256_bytes(data) != item["sha256"] or state != "regular" or target is None:
            item.update(found="changed_before_unlink", action="keep")
            continue
        try:
            os.unlink(_fs_path(target))
        except OSError:
            item.update(found="cannot_remove", action="keep")
            continue
        removed.append(rel)

    cache, cache_state = _check_safe_vault_dir(vault, f"{SCRIPTS_REL}/__pycache__")
    try:
        cached = sorted(cache.iterdir()) if cache_state == "dir" and cache is not None else []
    except OSError:
        cached = []
    for child in cached:
        match = _BYTECODE_RE.match(child.name)
        module = f"{SCRIPTS_REL}/{match.group(1)}.py" if match else ""
        if _managed_stamp_pattern(module) is None or _check_safe_vault_path(vault, module)[1] != "missing":
            continue
        target, state = _check_safe_vault_path(vault, f"{SCRIPTS_REL}/__pycache__/{child.name}")
        if state == "regular" and target is not None:
            _unlink_if_there(_fs_path(target))

    pruned_dirs: list[str] = []
    for rel_dir in PRUNABLE_EMPTY_DIRS:
        if not any(rel.startswith(rel_dir.removesuffix("/__pycache__") + "/") for rel in removed):
            continue  # it was not emptied here
        dir_path, dir_state = _check_safe_vault_dir(vault, rel_dir)
        if dir_state != "dir" or dir_path is None:
            continue
        try:
            if not any(dir_path.iterdir()):
                os.rmdir(_fs_path(dir_path))
                pruned_dirs.append(rel_dir)
        except OSError:
            pass
    return removed, pruned_dirs


def _update_record(vault: Path, manifest: dict, gone: set[str], *, finished: bool) -> str:
    """Take the removed files out of the record, or remove it when the uninstall is finished.

    Returns ``updated``, ``removed`` or ``failed``: the files are gone by now, so the caller still has to report.
    """
    try:
        if finished:
            target, state = _check_safe_vault_path(vault, STATE_REL)
            if state != "regular" or target is None:
                return "failed"
            os.unlink(_fs_path(target))
            return "removed"
        updated = dict(manifest)
        updated["entries"] = [
            entry for entry in manifest["entries"] if entry["path"] not in gone | {RETIRED_COMMAND_REL}
        ]
        updated["manifest_sha256"] = _canonical_manifest_sha256(updated)
        _write_json_atomic(vault, STATE_REL, updated)
    except (InstallStateError, OSError, ValueError, RecursionError):
        return "failed"
    return "updated"


def _removal_reason(applied: bool, files: list[dict], record: str, done: str) -> str:
    if not applied:
        return "dry_run_only"
    incomplete = record == "failed" or any(item["found"] in ("cannot_remove", "changed_before_unlink") for item in files)
    return "partly_removed" if incomplete else done


def _refused_removal(action: str, state: str, linked: list[str]) -> dict:
    """The answer when the install record is damaged: nothing was judged, and nothing is removed."""
    return {
        "schema": SCHEMA,
        "action": action,
        "applied": False,
        "status": "refused",
        "reason_code": state,
        "removable": [],
        "removed": [],
        "preserved": [],
        "pruned_dirs": [],
        "state_removed": False,
        "linked_folders": linked,
    }


def remove_unneeded(vault: Path, *, apply: bool = False, remove_changed: Sequence[str] = ()) -> dict:
    """Plan (and with apply=True execute) removal of engine copies that the commit check never uses."""
    resolved = Path(vault).resolve()
    _check_comparable(resolved)
    manifest, state, _integrity = _load_manifest(resolved)
    if manifest is None and state != "not_recorded":
        return _refused_removal("remove-unneeded", state, [])
    unneeded = _engine_copies() - {f"{SCRIPTS_REL}/{name}" for name in COMMIT_CHECK_FILES}
    present = [
        rel for rel in sorted(unneeded) if _check_safe_vault_path(resolved, rel)[1] != "missing"
    ] if _check_safe_vault_dir(resolved, SCRIPTS_REL)[1] == "dir" else []
    files = _plan_removal(resolved, present, manifest, remove_changed)
    removable = [item["path"] for item in files if item["action"] == "remove"]
    in_mcp = _named_in_mcp_json(resolved, files)
    removed: list[str] = []
    pruned_dirs: list[str] = []
    record = "unchanged" if manifest is not None else "none"
    if apply:
        with _naming_what_is_gone(resolved, removable):
            removed, pruned_dirs = _remove_files(resolved, files)
            gone = {rel for rel in unneeded & set(_records(manifest)[0])
                    if _check_safe_vault_path(resolved, rel)[1] == "missing"}
            if gone:  # also what an earlier run removed without being able to change the record
                record = _update_record(resolved, manifest, gone, finished=False)
    return {
        "schema": SCHEMA,
        "action": "remove-unneeded",
        "applied": bool(apply),
        "status": "applied" if apply else "dry_run",
        "reason_code": _removal_reason(apply, files, record, "unneeded_removed"),
        "files": [{key: item[key] for key in ("path", "found", "action")} for item in files],
        "removable": removable,
        "removable_if_named": [item["path"] for item in files if item["can_be_named"]],
        "named_in_mcp_json": in_mcp,
        "removed": removed,
        "preserved": [{"path": item["path"], "reason": item["found"]} for item in files if item["action"] == "keep"],
        "pruned_dirs": pruned_dirs,
        "record": record,
    }


def _git_text(vault: Path, *args: str) -> str | None:
    """Output of git in the vault; None when git does not start, finds no repository or has no value."""
    from vault_commit import _run_git  # clears the GIT_* variables that would name another repository
    try:
        done = _run_git(vault, args)
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout.decode("utf-8", errors="replace") if done.returncode == 0 else None


def _own_hooks_paths(vault: Path) -> list[str]:
    """The values in the repository's own configuration file, without the files that it includes."""
    return (_git_text(vault, "config", "--local", "--null", "--get-all", "core.hooksPath") or "").split("\0")[:-1]


def _effective_hooks_path(vault: Path) -> tuple[str, str, str] | None:
    """The core.hooksPath that counts here as (scope, file, value). git before 2.26 names no scope."""
    ask = ("--show-origin", "--get", "core.hooksPath")
    text = _git_text(vault, "config", "--null", "--show-scope", *ask)
    if text is None:
        text = _git_text(vault, "config", "--null", *ask)
        text = None if text is None else "\0" + text
    if text is None:
        return None
    scope, origin, value = text.split("\0")[:3]
    return scope, origin.removeprefix("file:"), value


def _same_folder(one: Path, other: Path) -> bool:
    try:
        return one.resolve() == other.resolve()
    except (OSError, RuntimeError, ValueError):
        return False


def _plan_hooks_path(vault: Path) -> dict:
    """What core.hooksPath says about this vault, and what an uninstall does about it. Nothing is changed.

    ``action`` is ``would_unset`` only for the exact value that /vault-init puts into the repository's own
    configuration (the hook folder as seen from the top of the repository), and only while no other working
    folder of the repository runs hooks with it. Any other
    setting is ``kept`` with a ``reason``, and with the ``command`` that unsets it when it points here or is the value
    of earlier versions for a folder that does not exist; ``unknown`` says that git gave no answer.
    """
    plan: dict = {"value": None, "points_here": False, "action": "none", "reason": None, "command": None, "other_folders": []}
    top = _git_text(vault, "rev-parse", "--show-toplevel")
    if top is None:
        if any(os.path.lexists(folder / ".git") for folder in (vault, *vault.parents)):
            plan.update(action="unknown", command="git config --local --unset-all core.hooksPath")
        return plan
    setting = _effective_hooks_path(vault)
    if setting is None:
        return plan
    scope, origin, value = setting
    folder = Path(top.rstrip("\r\n"))
    plan.update(value=value, points_here=_same_folder(folder / value, vault / HOOKS_REL), action="kept", reason="points_elsewhere")
    if not plan["points_here"] and (value != HOOKS_REL or os.path.lexists(folder / value)):
        return plan  # the value of another tool or of another vault
    listed = (_git_text(vault, "worktree", "list", "--porcelain") or "").splitlines()
    others = [Path(line.removeprefix("worktree ")) for line in listed if line.startswith("worktree ")]
    plan["other_folders"] = [
        other.as_posix() for other in others
        if os.path.isdir(other) and not _same_folder(other, folder) and os.path.isdir(other / value)
    ]
    if not plan["points_here"] and plan["other_folders"]:
        return plan
    own = _own_hooks_paths(vault)
    place = "--local"
    if scope in ("global", "system", "worktree"):
        reason, place = scope, f"--{scope}"
    elif value not in own:
        reason, place = "other_file", f'--file "{origin}"'
    elif not plan["points_here"]:
        reason = None
    elif own != [(_git_text(vault, "rev-parse", "--show-prefix") or "").rstrip("\r\n") + HOOKS_REL]:
        reason = "other_value"
    elif plan["other_folders"]:
        reason = "other_folders"
    else:
        reason = None
        plan["action"] = "would_unset"
    plan.update(reason=reason if plan["points_here"] else "folder_missing", command=f"git config {place} --unset-all core.hooksPath")
    return plan


def _claude_md_lines(vault: Path, removed: list[str]) -> list[dict]:
    """The lines of CLAUDE.md that name a removed file. The file belongs to the user and is not edited."""
    names = {rel.rpartition("/")[2] for rel in removed}
    if any(rel.startswith(f"{RULE_GLOB_DIR}/") for rel in removed):
        names.add(f"{RULE_GLOB_DIR}/vault-*.md")
    text = (_read_regular_bytes(vault, "CLAUDE.md")[0] or b"").decode("utf-8-sig", errors="replace")
    return [
        {"line": number, "names": mentioned}
        for number, line in enumerate(text.splitlines(), 1)
        if (mentioned := sorted(name for name in names if name in line))
    ]


def _foreign_files(vault: Path, known: set[str]) -> list[str]:
    """Other files in the folders of the engine copies. They are named, never opened or removed."""
    foreign: list[str] = []
    for folder in (SCRIPTS_REL, f"{SCRIPTS_REL}/resources", HOOKS_REL, RULE_GLOB_DIR):
        path, state = _check_safe_vault_dir(vault, folder)
        if state == "dir" and path is not None:
            foreign += [f"{folder}/{child.name}" for child in sorted(path.iterdir()) if not child.is_dir()]
    return [rel for rel in foreign if rel not in known][:_MAX_FOREIGN_FILES]


def _linked_folders(vault: Path) -> list[str]:
    """The links and junctions on the way to the copied files. They are named, never opened."""
    linked: list[str] = []
    for folder in (f"{SCRIPTS_REL}/resources", HOOKS_REL, RULE_GLOB_DIR, RETIRED_COMMAND_REL.rpartition("/")[0]):
        parts = folder.split("/")
        for rel in ("/".join(parts[:depth]) for depth in range(1, len(parts) + 1)):
            try:
                st = os.lstat(_fs_path(vault / rel))
            except OSError:
                break
            if stat.S_ISLNK(st.st_mode) or _is_reparse(st):
                linked.append(rel)
                break
    return list(dict.fromkeys(linked))


def uninstall_managed(vault: Path, *, apply: bool = False, remove_changed: Sequence[str] = ()) -> dict:
    """Plan (and with apply=True execute) removal of ONLY verified engine files, recorded or not."""
    resolved = Path(vault).resolve()
    linked = _linked_folders(resolved)
    if "00-meta" not in linked:
        _check_comparable(resolved)
    manifest, state, _integrity = _load_manifest(resolved)
    if manifest is None and state != "not_recorded":
        return _refused_removal("uninstall", state, linked)

    def behind_link(rel: str) -> bool:
        return any(rel.startswith(f"{folder}/") for folder in linked)

    found_here = [item["path"] for item in _discover_surfaces(resolved, check_content=True)]
    paths = [rel for rel in dict.fromkeys([*_records(manifest)[0], *found_here]) if not behind_link(rel)]
    files = _plan_removal(resolved, paths, manifest, remove_changed)
    removable = [item["path"] for item in files if item["action"] == "remove"]
    # Everything that can fail is read before the first file goes.
    foreign = _foreign_files(resolved, {item["path"] for item in files})
    retired = [RETIRED_COMMAND_REL] if (
        not behind_link(RETIRED_COMMAND_REL) and os.path.isfile(_fs_path(resolved / RETIRED_COMMAND_REL))) else []
    in_mcp = _named_in_mcp_json(resolved, files)
    hooks_path = _plan_hooks_path(resolved)
    removed: list[str] = []
    pruned_dirs: list[str] = []
    record = "unchanged" if manifest is not None else "none"
    with _naming_what_is_gone(resolved, [*removable, *([STATE_REL] if manifest is not None else [])]):
        if apply:
            removed, pruned_dirs = _remove_files(resolved, files)
        gone = {*(removed if apply else removable), *(item["path"] for item in files if item["found"] == "already_missing")}
        record_stays = manifest is not None and any(
            entry.get("ownership") == "managed" and entry["path"] not in gone
            and _managed_stamp_pattern(entry["path"]) is not None
            for entry in manifest["entries"]
        )
        if apply:
            if manifest is not None:
                record = _update_record(resolved, manifest, gone, finished=not record_stays)
            if hooks_path["action"] == "would_unset":
                _git_text(resolved, "config", "--local", "--unset-all", "core.hooksPath")
                hooks_path["action"] = "failed" if _own_hooks_paths(resolved) else "unset"
        claude_md_lines = _claude_md_lines(resolved, removed if apply else removable)

    # The record itself goes with the last file that it names as the engine's.
    record_goes = [STATE_REL] if manifest is not None and not record_stays and record != "failed" else []
    left = {item["path"] for item in files if item["action"] == "keep" and item["found"] != "already_missing"}
    hooks_run = hooks_path["action"] == "unknown" or (
        hooks_path["points_here"] and hooks_path["action"] not in ("unset", "would_unset"))
    running = {name for name in GIT_HOOKS if hooks_run and (f"{HOOKS_REL}/{name}" in left or behind_link(f"{HOOKS_REL}/{name}"))}
    commits_checked = "pre-commit" in running and all(
        rel in left or behind_link(rel) for rel in (f"{SCRIPTS_REL}/{name}" for name in COMMIT_CHECK_FILES))
    return {
        "schema": SCHEMA,
        "action": "uninstall",
        "applied": bool(apply),
        "status": "applied" if apply else "dry_run",
        "reason_code": "partly_removed" if apply and hooks_path["action"] in ("failed", "unknown") else (
            _removal_reason(apply, files, record, "managed_removed")),
        "files": [
            *({key: item[key] for key in ("path", "found", "action")} for item in files),
            *({"path": rel, "found": "install_record", "action": "remove"} for rel in record_goes),
            *({"path": rel, "found": "unfinished_copy" if _UNFINISHED_COPY_RE.search(rel) else "not_ours",
               "action": "keep"} for rel in foreign),
            *({"path": rel, "found": "retired_command", "action": "keep"} for rel in retired),
        ],
        "removable": removable + record_goes,
        "removable_if_named": [item["path"] for item in files if item["can_be_named"]],
        "named_in_mcp_json": in_mcp,
        "removed": removed + record_goes if apply else [],
        "preserved": [
            {"path": item["path"], "reason": item["found"]} for item in files if item["action"] == "keep"
        ],
        "linked_folders": linked,
        "pruned_dirs": pruned_dirs,
        "record": record,
        "record_stays": record_stays,
        "state_removed": record == "removed",
        "after_removal": {
            "commits_checked": commits_checked,
            "commits_may_fail": "pre-commit" in running and not commits_checked,
            "merges_may_fail": "pre-merge-commit" in running and not commits_checked,
            "pushes_blocked": "pre-push" in running,
            "hooks_path": hooks_path,
            "hooks_no_longer_run": [] if hooks_run or not hooks_path["points_here"] else [
                rel for rel in sorted(left | set(foreign)) if rel.startswith(f"{HOOKS_REL}/")
            ],
            "claude_md_lines": claude_md_lines,
        },
    }


_FOUND_TEXT = {
    "missing": "볼트에 없던 파일",
    "same_text": "줄 끝이나 실행 권한만 다름",
    "identical": "이 플러그인의 파일과 같음",
    "older_version": "고치지 않은 이전 버전",
    "recorded": "설치한 뒤 바뀌지 않음",
    "newer": "이 플러그인보다 새 버전",
    "differs": "이 플러그인이 아는 배포본과 다름",
    "modified_by_user": "기록한 뒤 내용이 바뀜",
    "missing_engine_stamp": "엔진 표시(engine=)가 지워짐",
    "not_ours": "플러그인이 넣은 파일로 확인되지 않음",
    "unfinished_copy": "복사하다 끊겨 남은 임시 파일. 직접 지워도 됨",
    "install_record": "설치 기록(이 기록으로 확인할 엔진 파일이 남지 않으므로 함께 지움)",
    "retired_command": "이전 버전이 복사하던 명령 파일. 고쳤을 수 있어 남기며, 쓰지 않으면 직접 삭제",
    "user_owned": "사용자 파일",
    "not_managed_surface": "플러그인이 설치하는 자리가 아님",
    "called_by_settings": ".claude/settings*.json의 훅에 이름이 나오는 스크립트와 함께 쓰는 파일. 그 훅을 먼저 지우고 다시 실행",
    "settings_unreadable": ".claude/settings*.json을 읽지 못해 훅이 쓰는지 알 수 없음",
    "unsafe_path": "링크·하드 링크이거나 일반 파일이 아님",
    "unreadable": "읽지 못함",
    "too_large": "너무 커서 읽지 않음",
    "changed_before_unlink": "지우기 직전에 내용이 바뀜",
    "cannot_remove": "지우지 못함(읽기 전용이거나 다른 프로그램이 쓰는 중인지 확인)",
}
# Why core.hooksPath is not unset.
_KEPT_SETTING_TEXT = {
    "points_elsewhere": "이 볼트의 훅 폴더를 가리키지 않아",
    "folder_missing": "저장소 맨 위에 없는 폴더를 가리키지만 이 플러그인의 이전 버전이 적었는지 알 수 없어",
    "global": "이 저장소가 아니라 전역(global) 설정에 있어",
    "system": "이 저장소가 아니라 시스템(system) 설정에 있어",
    "worktree": "작업 폴더별(worktree) 설정에 있어",
    "other_file": "이 저장소의 설정 파일이 아닌 곳에 있어",
    "other_value": "/vault-init이 적는 값과 달라",
    "other_folders": "다른 작업 폴더의 훅도 이 설정으로 실행되므로",
}


def _file_lines(title: str, items: list[tuple[str, str]]) -> list[str]:
    """One heading, then the paths grouped by what was found."""
    lines = [f"{title} {len(items)}개"] if items else []
    for group in dict.fromkeys(found for _, found in items):
        lines.append(f"  {_FOUND_TEXT.get(group, group)}")
        lines += [f"    - {rel}" for rel, found in items if found == group]
    return lines


def copy_check_text(report: dict) -> list[str]:
    planned = [
        (item["path"], "same_text" if item["found"] == "identical" else item["found"])
        for item in report["files"] if item["action"] in ("add", "update")
    ]
    kept = [(item["path"], item["found"]) for item in report["files"] if item["action"] == "keep"]
    lines = [f"커밋 검사에 필요한 파일 {report['needed_files']}개({report['needed_bytes'] / 1e6:.2f} MB)"]
    if report["written"]:
        lines += _file_lines("복사한 파일", planned)
    elif planned:
        lines += _file_lines("복사할 파일", planned)
    lines += _file_lines("그대로 두는 파일", kept)
    failed = report["failed"] or {}
    left = failed.get("not_restored", [])
    too_long = "path_length" in failed
    cause = (f"쓸 파일의 경로가 {failed.get('path_length')}자여서 Windows의 기본 제한 259자를 넘습니다" if too_long else
             failed.get("error", "").removeprefix("os_error:"))
    lines += {
        "not_copied": [
            f"{failed.get('path')}에 쓰지 못했습니다({cause}). "
            + ("먼저 바꾼 아래 파일은 되돌리지 못해 버전이 섞여 있습니다." if left else "볼트의 파일은 복사하기 전과 같습니다."),
            *(f"    - {rel}" for rel in left),
            "볼트를 전체 경로가 200자보다 짧은 폴더로 옮기거나 Windows의 긴 경로 지원(LongPathsEnabled)을 켜고 같은 명령을 "
            "다시 실행하세요." if too_long else
            "읽기 전용이거나 다른 프로그램이 쓰는 중인지 확인하고 같은 명령을 다시 실행하세요.",
        ],
        "up_to_date": ["모두 이 플러그인의 내용과 같습니다. 할 일이 없습니다."],
        "changes_planned": ["아직 복사하지 않았습니다. 복사하려면 --apply를 붙입니다."],
        "applied": ["복사한 내용을 다시 읽어 확인했습니다."],
        "review_needed": {
            "vault_newer_than_plugin": ["이 볼트는 더 새 버전이 설치했습니다. 플러그인을 먼저 갱신하세요."],
            "hook_kept": [
                "고친 훅은 덮어쓰지 않습니다. 차이를 보고 바꾸기로 했으면 --replace-changed <경로>를 붙입니다.",
                *(["아직 복사하지 않았습니다. 나머지를 복사하려면 --apply를 붙입니다."] if planned and not report["applied"] else []),
            ],
        }.get(report["reason_code"], [
            "그대로 두는 엔진 파일이 있어 아무것도 복사하지 않았습니다. 버전이 섞이면 검사 결과를 믿을 수 없습니다.",
            "차이를 보고 바꾸기로 했으면 --replace-changed <경로>를 붙입니다.",
        ]),
    }[report["status"]]
    lines += _file_lines("내용이 원본과 다른 규칙·AGENTS.md·어댑터", [
        (item["path"], item["found"]) for item in report["other_engine_files"] if item["found"] != "identical"])
    if report["unneeded"]:
        lines.append(f"더는 쓰지 않는 엔진 파일 {len(report['unneeded'])}개가 있습니다. remove-unneeded가 목록을 보여 줍니다.")
    return lines


def removal_text(report: dict) -> list[str]:
    if "00-meta" in report.get("linked_folders", ()):
        return ["00-meta가 링크여서 열지 않았고 아무것도 지우지 않았습니다.",
                "링크를 실제 폴더로 바꾸고 같은 명령을 다시 실행하세요."]
    if report["status"] == "refused":
        return [f"기록 파일 {STATE_REL}이 손상되었거나 안전하게 읽을 수 없어 아무것도 지우지 않았습니다({report['reason_code']}).",
                "이 기록 파일을 지우고 같은 명령을 다시 실행하세요. 기록이 없어도 내용을 고친 파일은 남깁니다."]
    applied = report["applied"]
    finds = {item["path"]: item["found"] for item in report["files"]}
    kept = [
        (item["path"], item["found"]) for item in report["files"]
        if item["action"] == "keep" and item["found"] != "already_missing" and item["path"] not in _USER_OWNED_SET
    ]
    lines = _file_lines("지운 파일", [(rel, finds[rel]) for rel in report["removed"]]) if applied else (
        _file_lines("지울 파일", [(rel, finds[rel]) for rel in report["removable"]]))
    lines = lines or ["지운 파일이 없습니다." if applied else "지울 파일이 없습니다."]
    if report["pruned_dirs"]:
        lines.append("비어서 지운 폴더: " + ", ".join(report["pruned_dirs"]))
    if report["named_in_mcp_json"]:
        lines.insert(0, f"볼트의 .mcp.json에 이름이 나오는 엔진 파일: {', '.join(report['named_in_mcp_json'])}. "
                     + ("엔진 파일을 지웠으므로" if report["removed"] else "지우면") + " 이 파일을 실행하는 MCP 서버가 시작되지 "
                     "않을 수 있습니다. 계속 쓰려면 .mcp.json의 경로를 플러그인 폴더의 같은 파일로 바꾸세요.")
    lines += _file_lines("남는 파일", kept)
    if report["removable_if_named"]:
        lines.append("  내용이 다른 파일도 지우려면 파일마다 --remove-changed <경로>를 붙입니다: "
                     + ", ".join(report["removable_if_named"]))
    if report.get("linked_folders"):
        lines.append(f"링크여서 열지 않은 폴더: {', '.join(report['linked_folders'])}. 복사한 파일이 남아 있을 수 있으니 직접 확인하세요.")
    if report.get("record_stays") and report["record"] != "failed":
        lines.append(f"설치 기록 {STATE_REL}도 남습니다. 남는 플러그인 파일까지 모두 지워지면 이 명령이 기록도 지웁니다."
                     + (" 링크인 폴더는 링크를 없앤 뒤 다시 실행하세요." if report["linked_folders"] else ""))
    if report["record"] == "failed":
        lines.append(f"설치 기록 {STATE_REL}을 바꾸지 못해 지운 파일이 아직 적혀 있습니다. 읽기 전용이거나 다른 프로그램이 "
                     "쓰는 중인지 확인하고 같은 명령을 다시 실행하면 정리합니다.")
    if "after_removal" in report:
        lines += _after_removal_text(report["after_removal"], applied)
        lines.append("노트, 00-meta/vault-config.json, 00-meta/lessons.md, CLAUDE.md, 00-meta/.agentic-vault/의 기록과 "
                     "git 기록은 건드리지 않습니다.")
    if not applied and report["removable"]:
        lines.append("아직 지우지 않았습니다. 지우려면 --apply를 붙입니다.")
    return lines


def _after_removal_text(after: dict, applied: bool) -> list[str]:
    lines = []
    if after["commits_may_fail"]:
        lines.append(f"남는 훅 {HOOKS_REL}/pre-commit은 계속 실행되는데 검사기가 없어 모든 커밋이 막힐 수 있습니다. "
                     "아래 git 설정을 지우거나 이 훅도 지우세요.")
    elif not after["commits_checked"]:
        lines.append("커밋할 때 노트를 검사하지 않습니다." if applied else "지우면 커밋할 때 노트를 검사하지 않습니다.")
        if after["merges_may_fail"]:
            lines.append(f"남는 훅 {HOOKS_REL}/pre-merge-commit은 계속 실행되는데 pre-commit이 없어 git merge가 만드는 커밋이 "
                         "막힙니다. 아래 git 설정을 지우거나 이 훅도 지우세요.")
    if not after["pushes_blocked"]:
        lines.append("원격 push를 막지 않습니다." if applied else "지우면 원격 push를 막지 않습니다.")
    hooks_path = after["hooks_path"]
    value, command = hooks_path["value"], hooks_path["command"]
    warning = ""
    if hooks_path["reason"] == "folder_missing":
        warning = " 이 설정이 있으면 .git/hooks의 훅이 실행되지 않습니다."
        if not command.startswith(("git config --local ", "git config --worktree ")):
            warning += " 다른 저장소에도 적용될 수 있으니 다른 볼트가 쓰지 않을 때만 지우세요."
    lines += {
        "unset": [f"이 저장소의 git 설정 core.hooksPath({value})를 지웠습니다."],
        "would_unset": [f"이 저장소의 git 설정 core.hooksPath({value})도 지웁니다."],
        "failed": [f"git 설정 core.hooksPath를 지우지 못했습니다. 직접 지우세요: {command}"],
        "unknown": [f"git을 실행하지 못했거나 저장소를 읽지 못해 git 설정 core.hooksPath를 확인하지 못했습니다. 값이 {HOOKS_REL}이면 "
                    f"직접 지우세요: {command}"],
        "kept": [f"git 설정 core.hooksPath({value})는 {_KEPT_SETTING_TEXT.get(hooks_path['reason'])} 그대로 둡니다."
                 + warning + (f" 직접 지우려면: {command}" if command else "")],
    }.get(hooks_path["action"], [])
    if hooks_path["other_folders"]:
        shared = "이 볼트의 훅 파일을 함께 쓰던 다른 작업 폴더도 커밋을 검사하지 않습니다"
        lines.append(("이 설정으로 훅을 실행하는 다른 작업 폴더" if not os.path.isabs(value) else shared if applied else
                      f"지우면 {shared}") + ": " + ", ".join(hooks_path["other_folders"]))
    if after["hooks_no_longer_run"]:
        lines.append("남지만 더는 실행되지 않는 훅: " + ", ".join(after["hooks_no_longer_run"]))
    if after["claude_md_lines"]:
        lines.append("CLAUDE.md에서 지운 파일을 가리키는 줄(직접 고치세요): " + ", ".join(
            f"{item['line']}번째 줄({', '.join(item['names'])})" for item in after["claude_md_lines"]))
    return lines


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
    p_rec.add_argument("--engine-version", default="0.95.1")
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

    p_copy = sub.add_parser("copy-check", help="Compare or install the files that the git commit check needs.")
    p_copy.add_argument("--vault", required=True, type=Path)
    p_copy.add_argument("--apply", action="store_true", help="Actually copy the files.")
    p_copy.add_argument(
        "--replace-changed", action="append", default=[], metavar="PATH",
        help="Also replace this file although its content was changed (repeatable).",
    )
    p_copy.add_argument("--format", choices=("text", "json"), default="json")

    p_old = sub.add_parser("remove-unneeded", help="Dry-run or apply removal of engine copies that the commit check never uses.")
    p_un = sub.add_parser("uninstall", help="Dry-run or apply ownership-guarded uninstall of managed files.")
    for p_rm in (p_old, p_un):
        p_rm.add_argument("--vault", required=True, type=Path)
        p_rm.add_argument("--apply", action="store_true", help="Actually unlink unmodified managed files.")
        p_rm.add_argument(
            "--remove-changed", action="append", default=[], metavar="PATH",
            help="Also remove this engine file although its content was changed (repeatable).",
        )
        p_rm.add_argument("--format", choices=("text", "json"), default="json")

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
        elif args.command == "copy-check":
            result = copy_commit_check(args.vault, apply=args.apply, replace_changed=args.replace_changed)
            rc = {"review_needed": 1, "not_copied": 2}.get(result["status"], 0)
        else:
            remove = remove_unneeded if args.command == "remove-unneeded" else uninstall_managed
            result = remove(args.vault, apply=args.apply, remove_changed=args.remove_changed)
            rc = {"refused": 2, "partly_removed": 1}.get(
                result["status"] if result["status"] == "refused" else result["reason_code"], 0)
    except RemovalStopped as exc:
        if args.format == "text":
            print("\n".join([f"지우다가 멈췄습니다({exc}). 지운 파일 {len(exc.removed)}개",
                             *(f"    - {rel}" for rel in exc.removed),
                             "남은 파일은 같은 명령을 --apply 없이 실행해 확인하세요."]))
        else:
            print(json.dumps({"schema": SCHEMA, "action": args.command, "applied": True, "status": "error",
                              "reason_code": str(exc), "removed": exc.removed}, ensure_ascii=False, indent=2, sort_keys=True))
        return 2
    except (InstallStateError, OSError) as exc:
        err = {"schema": SCHEMA, "status": "error", "reason_code": _error_text(exc)}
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
    elif args.command == "record":
        print(f"엔진 파일 {result['managed_count']}개와 사용자 파일 {result['user_owned_count']}개를 {STATE_REL}에 적었습니다.")
    else:
        print("\n".join(copy_check_text(result) if args.command == "copy-check" else removal_text(result)))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
