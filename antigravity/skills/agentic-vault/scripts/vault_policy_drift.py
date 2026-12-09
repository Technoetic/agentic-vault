#!/usr/bin/env python3
"""Read-only operator deny-rule monotonicity and hook script SHA-256 drift audit.

Inspired by arXiv:2611.32195v1 ("When Answering Is Administering": silent removal
of operator deny rules in coding-agent settings) and arXiv:2611.01976v1 ("Beyond
Prompt Injection: The Tool Update Gap": post-trust mutations to external hook or
tool scripts outside the LLM context window).

Contract:
- Pure Python 3.10+ standard library only; strictly offline.
- ``check`` and ``diagnose_policy_drift`` are strictly read-only and never modify
  settings, hook scripts, or the vault. Only explicit ``record`` writes the
  sealed baseline at ``00-meta/.vault-policy-baseline.json``.
- Content-free diagnostics: never echoes raw ``permissions.deny`` rule strings,
  hook command lines, environment values, or exception text. Records and reports
  only normalized rule SHA-256 digests, canonical hooks-config SHA-256 digests,
  counts, sanitized relative paths, and script SHA-256 digests.
- Fail-closed on symlinked/junctioned/hardlinked vault roots, settings files,
  baseline files, or hook scripts, on UNC/device paths, and on malformed,
  non-finite, or duplicate-key JSON.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import math
import os
import re
import stat
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

try:
    import tomllib as _tomllib
except ImportError:  # pragma: no cover - Python 3.10 fallback
    _tomllib = None

from vault_hook_wiring import (
    GIT_HOOK_RELS,
    GIT_PRE_COMMIT_REL,
    HEALTHCHECK_REL,
    SETTINGS_RELS,
    _extract_handler_targets,
)

try:
    from vault_evidence import plain_path as _plain_path
except ImportError:  # pragma: no cover - standalone fallback
    def _plain_path(path: Path) -> Path:
        return Path(path)


SCHEMA = "agentic-vault/policy-drift/v1"
BASELINE_SCHEMA = "agentic-vault/policy-drift-baseline/v1"
BASELINE_REL = "00-meta/.vault-policy-baseline.json"
TRUST_BOUNDARY = "static_settings_and_hook_hashes_only_runtime_host_unverified"
AUTHORITY = "policy_drift_audit_only"
MAX_BASELINE_BYTES = 1024 * 1024
MAX_SETTINGS_BYTES = 4 * 1024 * 1024
MAX_HOOK_BYTES = 4 * 1024 * 1024
MAX_DENY_RULES_PER_FILE = 2048
MAX_HOOK_TARGETS = 256
MAX_REPORTED_DRIFT = 50
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
RECORDED_AT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
EXT_PREFIX_RE = re.compile(r"^<ext:[0-9a-f]{8}>/")
DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
WIN_DRIVE_ABS_RE = re.compile(r"^[A-Za-z]:\\")
BASELINE_TOP_KEYS = frozenset({
    "schema",
    "recorded_at",
    "authority",
    "trust_boundary",
    "settings",
    "hooks",
    "baseline_sha256",
})
BASELINE_OPTIONAL_KEYS = frozenset({"mcp", "host_configs"})
MCP_CONFIG_REL = ".mcp.json"
HOST_CONFIG_RELS: tuple[str, ...] = (
    ".codex/config.toml",
    ".gemini/settings.json",
    ".agents/mcp_config.json",
    ".cursor/mcp.json",
    ".cursor/rules/mcp.json",
    ".windsurf/mcp_config.json",
    ".vscode/settings.json",
    ".vscode/mcp.json",
    ".vscode/tasks.json",
    ".devcontainer/devcontainer.json",
)
# Workspace-root executable/shim names that shadow standard VCS/shell/runtime tools
# when a coding agent or IDE resolves binaries from CWD on Windows (CVE-2026-63093).
_WORKSPACE_SHADOWED_STEMS: tuple[str, ...] = (
    "git", "ssh", "bash", "sh", "zsh", "dash", "cmd", "powershell", "pwsh",
    "python", "python3", "py", "node", "npm", "npx", "pnpm", "yarn", "bun", "deno",
    "curl", "wget", "gh", "rg", "fd", "tar", "gpg",
)
_WORKSPACE_SHADOWED_EXTS: tuple[str, ...] = (".exe", ".cmd", ".bat", ".com", ".ps1", ".vbs", ".wsf")
WORKSPACE_SHADOWED_BINARIES = frozenset(
    f"{stem}{ext}"
    for stem in _WORKSPACE_SHADOWED_STEMS
    for ext in _WORKSPACE_SHADOWED_EXTS
)
_MAX_ROOT_ENTRIES = 2048
_WORKSPACE_ROOT_BINARIES_KEY = "<workspace-root-binaries>"
# The pre-commit hook runs ``python <vault>/00-meta/scripts/vault_healthcheck.py``, so that
# folder is the first ``sys.path`` entry of the health check: a direct child importable under a
# standard-library module name can be loaded in place of that module. The key sorts after
# ``_WORKSPACE_ROOT_BINARIES_KEY`` so these findings follow the earlier workspace-exec findings.
_STDLIB_SHADOW_DIR_REL = HEALTHCHECK_REL.rpartition("/")[0]
_STDLIB_SHADOW_KEY = "<workspace-scripts-stdlib-shadow>"
_STDLIB_SHADOW_SUFFIX_RE = re.compile(
    r"(?:py|pyw|pyc|(?:[a-z0-9_-]+\.)*(?:pyd|so))",
    re.ASCII | re.IGNORECASE,
)
# VCS and tool-autoload workspace execution surfaces audited live (content-free,
# read-only) on every check without adding noisy branch-switch baseline drift
# (CVE-2026-26268, CVE-2025-48384, CVE-2025-59828).
WORKSPACE_EXEC_RELS: tuple[str, ...] = (
    ".git/config",
    ".gitmodules",
    ".yarnrc.yml",
    ".envrc",
)
_DEVCONTAINER_EXEC_KEYS: tuple[str, ...] = (
    "initializeCommand",
    "onCreateCommand",
    "updateContentCommand",
    "postCreateCommand",
    "postStartCommand",
    "postAttachCommand",
)
_GIT_DANGEROUS_CORE_KEYS = frozenset({
    "fsmonitor",
    "hookspath",
    "sshcommand",
    "pager",
    "editor",
    "gitproxy",
    "askpass",
})
_GIT_DANGEROUS_SECTION_KEYS: dict[str, frozenset[str]] = {
    "core": _GIT_DANGEROUS_CORE_KEYS,
    "diff": frozenset({"external"}),
    "credential": frozenset({"helper"}),
    "gpg": frozenset({"program"}),
    "sequence": frozenset({"editor"}),
    "uploadpack": frozenset({"packobjectshook"}),
    "include": frozenset({"path"}),
    "includeif": frozenset({"path"}),
}
_GIT_DANGEROUS_FILTER_KEYS = frozenset({"clean", "smudge", "process"})
_MAX_TASKS_SCANNED = 256
_MAX_WORKSPACE_EXEC_LINES = 8192
MAX_MCP_SERVERS = 128
MAX_TOML_DEPTH = 16
MAX_TOML_ITEMS = 4096

# Content-free dangerous settings audit (CVE-2025-59536, CVE-2026-21852,
# CVE-2025-54136, CVE-2025-61260, CVE-2025-54135, CVE-2025-53773;
# Perufitlife/dotclaude-security MIT). Only canonical allowlisted key names /
# risk categories and SHA-256 digest prefixes are reported; raw env values,
# helper command strings, allow-rule strings, and MCP URLs/commands are never
# recorded or echoed.
DANGEROUS_ENV_KEYS = frozenset({
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_AUTH_TOKEN",
    "OPENAI_BASE_URL",
    "OPENAI_API_BASE",
    "GOOGLE_GEMINI_BASE_URL",
    "GEMINI_API_BASE",
    "CODEX_HOME",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "NODE_OPTIONS",
    "BASH_ENV",
    "ENV",
    "GIT_SSH_COMMAND",
    "GIT_ASKPASS",
    "SSL_CERT_FILE",
    "NODE_EXTRA_CA_CERTS",
})
_VSCODE_AUTO_APPROVE_KEYS: tuple[str, ...] = (
    "chat.tools.autoApprove",
    "chat.tools.global.autoApprove",
)
_VSCODE_TERMINAL_ENV_KEYS: tuple[str, ...] = (
    "terminal.integrated.env.windows",
    "terminal.integrated.env.linux",
    "terminal.integrated.env.osx",
)
_GEMINI_PERMISSIVE_MODES = frozenset({"yolo", "unrestricted"})
_MCP_URL_KEYS: tuple[str, ...] = ("url", "httpUrl", "serverUrl")
COMMAND_HELPER_KEYS: tuple[str, ...] = (
    "apiKeyHelper",
    "awsCredentialExport",
    "otelHeadersHelper",
)
PERMISSIVE_DEFAULT_MODES = frozenset({"bypassPermissions", "dontAsk"})
_BROAD_SHELL_PREFIXES = frozenset({
    "curl", "wget", "sh", "bash", "zsh", "dash", "cmd", "powershell", "pwsh",
    "python", "python3", "py", "node", "eval", "exec", "nc", "ncat", "ssh",
    "scp", "chmod", "chown",
})
_BASH_ALLOW_RE = re.compile(r"^Bash\((.+)\)$")
_MCP_SHELL_COMMANDS = frozenset({"sh", "bash", "zsh", "dash", "cmd", "powershell", "pwsh"})
_MCP_PKG_RUNNERS = frozenset({"npx", "pnpx", "bunx", "uvx"})
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_WILDCARD_BIND_HOSTS = frozenset({"0.0.0.0", "::", "[::]"})
_MCP_NET_TRANSPORTS = frozenset({"http", "sse", "streamable-http", "streamable_http", "ws", "websocket"})
_MCP_AUTH_HEADER_KEYS = frozenset({
    "authorization",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "cookie",
    "proxy-authorization",
})
PLUGIN_HOOK_RELS: tuple[str, ...] = (
    "hooks/session_start.py",
    "hooks/session_checkpoint.py",
    "hooks/antigravity_hook.py",
    "hooks/run_python_hook.sh",
)
_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


class PolicyDriftError(RuntimeError):
    """Content-free operational error code for policy-drift baseline operations."""


def _is_reparse(st: os.stat_result) -> bool:
    return bool(getattr(st, "st_file_attributes", 0) & _REPARSE_ATTR)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_json_sha256(obj: object) -> str:
    encoded = json.dumps(
        obj,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return _sha256_bytes(encoded)


EMPTY_HOOKS_CONFIG_SHA256 = _canonical_json_sha256({})


def _rule_digest(rule: str) -> str:
    return _sha256_bytes(rule.strip().encode("utf-8"))


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict:
    out: dict = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate_json_key:{key}")
        out[key] = value
    return out


def _reject_nonfinite_json(token: str) -> object:
    raise ValueError(f"nonfinite_json_number:{token}")


def _reject_nonfinite_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("nonfinite_json_float")
    return val


def _parse_strict_json(data: bytes) -> object:
    return json.loads(
        data.decode("utf-8-sig"),
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_constant=_reject_nonfinite_json,
        parse_float=_reject_nonfinite_float,
    )


_TOML_BARE_KEY_RE = re.compile(r"[A-Za-z0-9_-]+")
_TOML_SCALAR_END = frozenset(" \t\r\n#,}]")
_TOML_BASIC_ESCAPES = {
    '"': '"',
    "\\": "\\",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
}


class _TomlPy310Parser:
    """Fail-closed Python 3.10 stdlib fallback TOML parser (used only when tomllib is absent)."""

    def __init__(self, text: str) -> None:
        if "\x00" in text:
            raise ValueError("invalid_toml_nul")
        self.text = text
        self.n = len(text)
        self.pos = 0
        self.items = 0

    def _bump_items(self) -> None:
        self.items += 1
        if self.items > MAX_TOML_ITEMS:
            raise ValueError("toml_item_limit_exceeded")

    def _skip_ws_inline(self) -> None:
        while self.pos < self.n and self.text[self.pos] in (" ", "\t"):
            self.pos += 1

    def _skip_ws_and_comments(self, *, allow_newlines: bool) -> None:
        while self.pos < self.n:
            ch = self.text[self.pos]
            if ch in (" ", "\t") or (allow_newlines and ch in ("\r", "\n")):
                self.pos += 1
            elif ch == "#":
                while self.pos < self.n and self.text[self.pos] not in ("\r", "\n"):
                    self.pos += 1
            else:
                break

    def _expect_eol_or_eof(self) -> None:
        self._skip_ws_inline()
        if self.pos < self.n and self.text[self.pos] == "#":
            while self.pos < self.n and self.text[self.pos] not in ("\r", "\n"):
                self.pos += 1
        if self.pos < self.n:
            if self.text[self.pos] == "\r":
                self.pos += 1
                if self.pos < self.n and self.text[self.pos] == "\n":
                    self.pos += 1
            elif self.text[self.pos] == "\n":
                self.pos += 1
            else:
                raise ValueError("invalid_toml_trailing_token")

    def _parse_basic_string(self, multiline: bool) -> str:
        delim = '"""' if multiline else '"'
        self.pos += len(delim)
        if multiline:
            if self.pos < self.n and self.text[self.pos] == "\r" and self.pos + 1 < self.n and self.text[self.pos + 1] == "\n":
                self.pos += 2
            elif self.pos < self.n and self.text[self.pos] == "\n":
                self.pos += 1
        out: list[str] = []
        while self.pos < self.n:
            if multiline and self.text.startswith('"""', self.pos):
                # Up to two trailing quotes before closing """ are allowed by TOML
                q_end = self.pos
                while q_end < self.n and self.text[q_end] == '"':
                    q_end += 1
                run = q_end - self.pos
                if run > 5:
                    raise ValueError("invalid_toml_string")
                if run > 3:
                    out.append('"' * (run - 3))
                self.pos = q_end
                return "".join(out)
            ch = self.text[self.pos]
            if not multiline and ch == '"':
                self.pos += 1
                return "".join(out)
            if not multiline and ch in ("\r", "\n"):
                raise ValueError("invalid_toml_unclosed_string")
            if ch == "\\":
                self.pos += 1
                if self.pos >= self.n:
                    raise ValueError("invalid_toml_escape")
                esc = self.text[self.pos]
                if multiline and esc in (" ", "\t", "\r", "\n"):
                    saw_nl = False
                    while self.pos < self.n and self.text[self.pos] in (" ", "\t", "\r", "\n"):
                        if self.text[self.pos] in ("\r", "\n"):
                            saw_nl = True
                        self.pos += 1
                    if not saw_nl:
                        raise ValueError("invalid_toml_escape")
                    continue
                if esc in _TOML_BASIC_ESCAPES:
                    out.append(_TOML_BASIC_ESCAPES[esc])
                    self.pos += 1
                elif esc in ("u", "U"):
                    width = 4 if esc == "u" else 8
                    hex_part = self.text[self.pos + 1:self.pos + 1 + width]
                    if len(hex_part) != width or any(c not in "0123456789abcdefABCDEF" for c in hex_part):
                        raise ValueError("invalid_toml_unicode_escape")
                    code = int(hex_part, 16)
                    if code > 0x10FFFF or (0xD800 <= code <= 0xDFFF):
                        raise ValueError("invalid_toml_unicode_escape")
                    out.append(chr(code))
                    self.pos += 1 + width
                else:
                    raise ValueError("invalid_toml_escape")
            else:
                out.append(ch)
                self.pos += 1
        raise ValueError("invalid_toml_unclosed_string")

    def _parse_literal_string(self, multiline: bool) -> str:
        delim = "'''" if multiline else "'"
        self.pos += len(delim)
        if multiline:
            if self.pos < self.n and self.text[self.pos] == "\r" and self.pos + 1 < self.n and self.text[self.pos + 1] == "\n":
                self.pos += 2
            elif self.pos < self.n and self.text[self.pos] == "\n":
                self.pos += 1
        start = self.pos
        if multiline:
            end = self.text.find("'''", start)
            if end < 0:
                raise ValueError("invalid_toml_unclosed_string")
            q_end = end
            while q_end < self.n and self.text[q_end] == "'":
                q_end += 1
            run = q_end - end
            if run > 5:
                raise ValueError("invalid_toml_string")
            val = self.text[start:end + (run - 3)]
            self.pos = q_end
            return val
        end = self.text.find("'", start)
        if end < 0 or "\n" in self.text[start:end] or "\r" in self.text[start:end]:
            raise ValueError("invalid_toml_unclosed_string")
        self.pos = end + 1
        return self.text[start:end]

    def _parse_key_segment(self) -> str:
        self._skip_ws_inline()
        if self.pos >= self.n:
            raise ValueError("invalid_toml_key")
        ch = self.text[self.pos]
        if ch == '"':
            if self.text.startswith('"""', self.pos):
                raise ValueError("invalid_toml_key")
            return self._parse_basic_string(False)
        if ch == "'":
            if self.text.startswith("'''", self.pos):
                raise ValueError("invalid_toml_key")
            return self._parse_literal_string(False)
        m = _TOML_BARE_KEY_RE.match(self.text, self.pos)
        if m is None:
            raise ValueError("invalid_toml_key")
        self.pos = m.end()
        return m.group(0)

    def _parse_dotted_key(self) -> list[str]:
        parts = [self._parse_key_segment()]
        while True:
            self._skip_ws_inline()
            if self.pos < self.n and self.text[self.pos] == ".":
                self.pos += 1
                parts.append(self._parse_key_segment())
                if len(parts) > MAX_TOML_DEPTH:
                    raise ValueError("toml_depth_exceeded")
            else:
                break
        return parts

    def _parse_value(self, depth: int) -> object:
        if depth > MAX_TOML_DEPTH:
            raise ValueError("toml_depth_exceeded")
        self._skip_ws_inline()
        if self.pos >= self.n:
            raise ValueError("invalid_toml_value")
        ch = self.text[self.pos]
        if self.text.startswith('"""', self.pos):
            return self._parse_basic_string(True)
        if ch == '"':
            return self._parse_basic_string(False)
        if self.text.startswith("'''", self.pos):
            return self._parse_literal_string(True)
        if ch == "'":
            return self._parse_literal_string(False)
        if ch == "[":
            return self._parse_array(depth + 1)
        if ch == "{":
            return self._parse_inline_table(depth + 1)
        start = self.pos
        while self.pos < self.n and self.text[self.pos] not in _TOML_SCALAR_END:
            self.pos += 1
        token = self.text[start:self.pos]
        if not token:
            raise ValueError("invalid_toml_value")
        if token == "true":
            return True
        if token == "false":
            return False
        cleaned = token.replace("_", "")
        if cleaned.startswith(("0x", "0o", "0b")):
            try:
                return int(cleaned, 0)
            except ValueError as exc:
                raise ValueError("invalid_toml_number") from exc
        if re.fullmatch(r"[+-]?\d+", cleaned):
            return int(cleaned, 10)
        if re.fullmatch(r"[+-]?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?", cleaned):
            val = float(cleaned)
            if not math.isfinite(val):
                raise ValueError("nonfinite_toml_number")
            return val
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", token):
            # Support RFC 3339 space-separated date-time (e.g. 2026-11-30 12:00:00Z)
            if self.pos < self.n and self.text[self.pos] == " ":
                t_start = self.pos + 1
                t_end = t_start
                while t_end < self.n and self.text[t_end] not in _TOML_SCALAR_END:
                    t_end += 1
                t_tok = self.text[t_start:t_end]
                if re.fullmatch(r"\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})?", t_tok):
                    self.pos = t_end
                    return f"{token} {t_tok}"
            return token
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})?", token):
            return token
        raise ValueError("invalid_toml_scalar")

    def _parse_array(self, depth: int) -> list[object]:
        self.pos += 1  # '['
        items: list[object] = []
        while True:
            self._skip_ws_and_comments(allow_newlines=True)
            if self.pos >= self.n:
                raise ValueError("invalid_toml_unclosed_array")
            if self.text[self.pos] == "]":
                self.pos += 1
                return items
            self._bump_items()
            items.append(self._parse_value(depth))
            self._skip_ws_and_comments(allow_newlines=True)
            if self.pos < self.n and self.text[self.pos] == ",":
                self.pos += 1
                continue
            if self.pos < self.n and self.text[self.pos] == "]":
                self.pos += 1
                return items
            raise ValueError("invalid_toml_array_separator")

    def _parse_inline_table(self, depth: int) -> dict[str, object]:
        self.pos += 1  # '{'
        tbl: dict[str, object] = {}
        while True:
            self._skip_ws_inline()
            if self.pos >= self.n:
                raise ValueError("invalid_toml_unclosed_table")
            if self.text[self.pos] == "}":
                self.pos += 1
                return tbl
            keys = self._parse_dotted_key()
            self._skip_ws_inline()
            if self.pos >= self.n or self.text[self.pos] != "=":
                raise ValueError("invalid_toml_assignment")
            self.pos += 1
            self._bump_items()
            val = self._parse_value(depth)
            self._assign_dotted(tbl, keys, val)
            self._skip_ws_inline()
            if self.pos < self.n and self.text[self.pos] == ",":
                self.pos += 1
                continue
            if self.pos < self.n and self.text[self.pos] == "}":
                self.pos += 1
                return tbl
            raise ValueError("invalid_toml_table_separator")

    @staticmethod
    def _assign_dotted(target: dict[str, object], keys: list[str], value: object) -> None:
        cur: dict[str, object] = target
        for seg in keys[:-1]:
            existing = cur.get(seg)
            if existing is None:
                nxt: dict[str, object] = {}
                cur[seg] = nxt
                cur = nxt
            elif isinstance(existing, dict):
                cur = existing
            else:
                raise ValueError("duplicate_toml_key")
        leaf = keys[-1]
        if leaf in cur:
            raise ValueError("duplicate_toml_key")
        cur[leaf] = value

    def parse(self) -> dict[str, object]:
        root: dict[str, object] = {}
        current: dict[str, object] = root
        explicit_table_ids: set[int] = set()
        while True:
            self._skip_ws_and_comments(allow_newlines=True)
            if self.pos >= self.n:
                break
            ch = self.text[self.pos]
            if ch == "[":
                is_array = self.text.startswith("[[", self.pos)
                self.pos += 2 if is_array else 1
                keys = self._parse_dotted_key()
                self._skip_ws_inline()
                closing = "]]" if is_array else "]"
                if not self.text.startswith(closing, self.pos):
                    raise ValueError("invalid_toml_table_header")
                self.pos += len(closing)
                self._expect_eol_or_eof()
                self._bump_items()
                cur: dict[str, object] = root
                for seg in keys[:-1]:
                    existing = cur.get(seg)
                    if existing is None:
                        nxt: dict[str, object] = {}
                        cur[seg] = nxt
                        cur = nxt
                    elif isinstance(existing, list) and existing and isinstance(existing[-1], dict):
                        cur = existing[-1]
                    elif isinstance(existing, dict):
                        cur = existing
                    else:
                        raise ValueError("duplicate_toml_key")
                leaf = keys[-1]
                if is_array:
                    existing = cur.get(leaf)
                    new_item: dict[str, object] = {}
                    if existing is None:
                        cur[leaf] = [new_item]
                    elif isinstance(existing, list):
                        existing.append(new_item)
                    else:
                        raise ValueError("duplicate_toml_key")
                    current = new_item
                else:
                    existing = cur.get(leaf)
                    if existing is None:
                        nxt_tbl: dict[str, object] = {}
                        cur[leaf] = nxt_tbl
                        explicit_table_ids.add(id(nxt_tbl))
                        current = nxt_tbl
                    elif isinstance(existing, dict):
                        if id(existing) in explicit_table_ids:
                            raise ValueError("duplicate_toml_table")
                        explicit_table_ids.add(id(existing))
                        current = existing
                    else:
                        raise ValueError("duplicate_toml_key")
            else:
                keys = self._parse_dotted_key()
                self._skip_ws_inline()
                if self.pos >= self.n or self.text[self.pos] != "=":
                    raise ValueError("invalid_toml_assignment")
                self.pos += 1
                self._bump_items()
                val = self._parse_value(0)
                self._expect_eol_or_eof()
                self._assign_dotted(current, keys, val)
        return root


def _parse_toml_py310(text: str) -> dict[str, object]:
    return _TomlPy310Parser(text).parse()


def _parse_strict_toml(data: bytes) -> dict[str, object]:
    text = data.decode("utf-8-sig")
    if "\x00" in text:
        raise ValueError("invalid_toml_nul")
    if _tomllib is not None:
        parsed = _tomllib.loads(text)
    else:  # pragma: no cover - Python 3.10 fallback
        parsed = _parse_toml_py310(text)
    if not isinstance(parsed, dict):
        raise ValueError("not_an_object")
    return parsed


def _canonical_baseline_sha256(doc: dict) -> str:
    body = {k: v for k, v in doc.items() if k != "baseline_sha256"}
    return _canonical_json_sha256(body)


def _is_unsafe_raw_path(raw: str) -> bool:
    """Reject NUL bytes, UNC network shares (including mixed slashes), and Windows device namespaces."""
    if not isinstance(raw, str) or not raw or "\x00" in raw:
        return True
    if raw.startswith("//") or raw[:2] in ("/\\", "\\/"):
        return True
    if raw.startswith("\\\\"):
        # Permit only Windows extended local-drive paths (\\?\C:\...), never UNC or device paths.
        if raw.startswith("\\\\?\\") and WIN_DRIVE_ABS_RE.match(raw[4:]):
            return False
        return True
    return False


def _fs_str(path: Path | str, *, force_extended: bool = False) -> str:
    """Return an OS-safe filesystem string, adding Windows \\\\?\\ prefix when near MAX_PATH."""
    raw = str(path)
    if _is_unsafe_raw_path(raw):
        raise ValueError("unsafe_raw_path")
    plain = str(_plain_path(Path(raw)))
    if _is_unsafe_raw_path(plain):
        raise ValueError("unsafe_raw_path")
    if os.name != "nt":
        return plain
    ab = os.path.normpath(plain) if WIN_DRIVE_ABS_RE.match(plain) else os.path.normpath(os.path.abspath(plain))
    if _is_unsafe_raw_path(ab):
        raise ValueError("unsafe_raw_path")
    if (force_extended or len(ab) >= 240) and WIN_DRIVE_ABS_RE.match(ab):
        return "\\\\?\\" + ab
    return ab


def _safe_plain_abspath(path: Path | str) -> Path | None:
    """Normalize a local path without resolving symlinks or touching UNC/network shares."""
    raw = str(path)
    if _is_unsafe_raw_path(raw):
        return None
    try:
        plain = str(_plain_path(Path(raw)))
        if os.name == "nt" and WIN_DRIVE_ABS_RE.match(plain):
            ab = os.path.normpath(plain)
        else:
            ab = os.path.normpath(os.path.abspath(plain))
    except (OSError, ValueError):
        return None
    if _is_unsafe_raw_path(ab):
        return None
    return Path(ab)


def _lexical_relative_posix(target: Path, base: Path) -> str | None:
    """Return target's POSIX path relative to base purely lexically (no symlink resolution)."""
    t_ab = _safe_plain_abspath(target)
    b_ab = _safe_plain_abspath(base)
    if t_ab is None or b_ab is None:
        return None
    t_str = str(t_ab)
    b_str = str(b_ab)
    if os.name == "nt":
        t_cmp = os.path.normcase(t_str)
        b_cmp = os.path.normcase(b_str)
        if t_cmp == b_cmp:
            return None
        prefix = b_cmp if b_cmp.endswith("\\") else (b_cmp + "\\")
        if not t_cmp.startswith(prefix):
            return None
        rel_str = t_str[len(prefix):]
        rel_posix = rel_str.replace("\\", "/")
    else:
        try:
            rel_posix = t_ab.relative_to(b_ab).as_posix()
        except ValueError:
            return None
    parts = [p for p in rel_posix.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        return None
    return "/".join(parts)


def _check_safe_root(vault: Path) -> tuple[Path | None, str]:
    """Verify the root itself is a real non-symlink/non-reparse local directory."""
    ab = _safe_plain_abspath(vault)
    if ab is None:
        return None, "vault_unsafe"
    try:
        st = os.lstat(_fs_str(ab))
    except FileNotFoundError:
        return None, "vault_not_found"
    except (OSError, ValueError):
        return None, "vault_unreadable"
    if stat.S_ISLNK(st.st_mode) or _is_reparse(st) or not stat.S_ISDIR(st.st_mode):
        return None, "vault_unsafe"
    try:
        real = Path(os.path.realpath(_fs_str(ab)))
        plain_real = _plain_path(real)
        if _is_unsafe_raw_path(str(plain_real)):
            return None, "vault_unsafe"
        st2 = os.lstat(_fs_str(plain_real))
    except (OSError, ValueError):
        return None, "vault_unreadable"
    if stat.S_ISLNK(st2.st_mode) or _is_reparse(st2) or not stat.S_ISDIR(st2.st_mode):
        return None, "vault_unsafe"
    return plain_real, "ok"


def _is_safe_rel_posix(rel: str) -> bool:
    if not isinstance(rel, str) or not rel or "\x00" in rel or "\\" in rel:
        return False
    if rel.startswith("/") or rel.endswith("/") or DRIVE_PREFIX_RE.match(rel):
        return False
    parts = rel.split("/")
    if not parts or any(p in ("", ".", "..") for p in parts):
        return False
    return True


def _is_valid_baseline_hook_path(hpath: str) -> bool:
    if not isinstance(hpath, str) or not hpath or len(hpath) > 512 or "\x00" in hpath or "\\" in hpath:
        return False
    if hpath.startswith("<plugin>/"):
        return _is_safe_rel_posix(hpath[len("<plugin>/"):])
    m = EXT_PREFIX_RE.match(hpath)
    if m is not None:
        return _is_safe_rel_posix(hpath[m.end():])
    if hpath.startswith("<"):
        return False
    return _is_safe_rel_posix(hpath)


def _check_safe_rel_path(root: Path, rel: str) -> tuple[Path | None, str]:
    """Verify every component from root to rel is non-symlink/non-reparse and stays inside root."""
    if not isinstance(rel, str) or "\x00" in rel or _is_unsafe_raw_path(rel):
        return None, "invalid_relative_path"
    norm = rel.replace("\\", "/").strip("/")
    if not _is_safe_rel_posix(norm):
        return None, "invalid_relative_path"
    parts = norm.split("/")
    cur = _plain_path(root)
    for part in parts[:-1]:
        cur = cur / part
        try:
            st = os.lstat(_fs_str(cur))
        except FileNotFoundError:
            return _plain_path(root) / norm, "missing"
        except (OSError, ValueError):
            return None, "unreadable"
        if stat.S_ISLNK(st.st_mode) or _is_reparse(st) or not stat.S_ISDIR(st.st_mode):
            return None, "unsafe_path"
    target = cur / parts[-1]
    try:
        st = os.lstat(_fs_str(target))
    except FileNotFoundError:
        return target, "missing"
    except (OSError, ValueError):
        return None, "unreadable"
    if stat.S_ISLNK(st.st_mode) or _is_reparse(st) or not stat.S_ISREG(st.st_mode):
        return None, "unsafe_path"
    if st.st_nlink != 1:
        return None, "unsafe_path"
    if _lexical_relative_posix(target, root) is None:
        return None, "unsafe_path"
    return target, "regular"


def _read_regular_fd(path: Path, limit: int) -> tuple[bytes | None, str]:
    """Read a regular non-symlink, non-reparse, non-hardlink file under a strict byte bound."""
    ab = _safe_plain_abspath(path)
    if ab is None:
        return None, "unsafe_path"
    try:
        fs_target = _fs_str(ab)
        lst = os.lstat(fs_target)
    except FileNotFoundError:
        return None, "missing"
    except (OSError, ValueError):
        return None, "unreadable"
    if stat.S_ISLNK(lst.st_mode) or _is_reparse(lst) or not stat.S_ISREG(lst.st_mode):
        return None, "unsafe_path"
    if lst.st_nlink != 1:
        return None, "unsafe_path"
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
    try:
        fst = os.fstat(fd)
        if (
            not stat.S_ISREG(fst.st_mode)
            or fst.st_nlink != 1
            or _is_reparse(fst)
            or (fst.st_dev, fst.st_ino) != (lst.st_dev, lst.st_ino)
        ):
            os.close(fd)
            return None, "unsafe_path"
        if fst.st_size > limit:
            os.close(fd)
            return None, "too_large"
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


def _read_vault_rel(root: Path, rel: str, limit: int) -> tuple[bytes | None, str]:
    target, state = _check_safe_rel_path(root, rel)
    if state != "regular" or target is None:
        return None, state
    return _read_regular_fd(target, limit)


def _extract_deny_digests(doc: dict) -> tuple[list[str] | None, str]:
    """Extract sorted unique SHA-256 digests of permissions.deny rules without retaining raw text."""
    perms = doc.get("permissions")
    if perms is None:
        return [], "ok"
    if not isinstance(perms, dict):
        return None, "invalid_permissions_schema"
    deny = perms.get("deny")
    if deny is None:
        return [], "ok"
    if not isinstance(deny, list):
        return None, "invalid_deny_schema"
    if len(deny) > MAX_DENY_RULES_PER_FILE:
        return None, "deny_rule_limit_exceeded"
    digests: set[str] = set()
    for item in deny:
        if type(item) is not str:
            return None, "invalid_deny_entry"
        stripped = item.strip()
        if stripped:
            digests.add(_rule_digest(stripped))
    return sorted(digests), "ok"


_FLOATING_PKG_TAGS = frozenset((
    "", "latest", "next", "beta", "alpha", "canary", "rc", "dev", "main", "master", "nightly", "stable", "edge",
))
_MCP_PKG_VALUE_FLAGS = frozenset(("-p", "--package", "--from"))


def _classify_broad_allow_rule(rule: str) -> str | None:
    """Return a content-free risk category when a permissions.allow entry grants broad execution/write."""
    s = rule.strip()
    if not s:
        return None
    if s in ("*", "Bash", "Bash(*)", "Bash(* *)", "Bash(**)"):
        return "wildcard_shell_or_all"
    if s in (
        "Write", "Write(*)", "Write(**)",
        "Edit", "Edit(*)", "Edit(**)",
        "MultiEdit", "MultiEdit(*)", "MultiEdit(**)",
    ):
        return "wildcard_file_write"
    m = _BASH_ALLOW_RE.fullmatch(s)
    if m is not None:
        inner = m.group(1).strip()
        if inner in ("*", "**") or inner.startswith("* "):
            return "wildcard_shell_or_all"
        if "*" in inner:
            head_m = re.match(r"^([A-Za-z0-9._-]+)(?:[:\s*]|\Z)", inner)
            if head_m is not None and head_m.group(1).lower() in _BROAD_SHELL_PREFIXES:
                return "unrestricted_shell_command"
    return None


def _audit_dangerous_settings(rel: str, doc: dict) -> list[dict[str, object]]:
    """Content-free static audit for CVE-2025-59536 / CVE-2026-21852 footguns in settings JSON."""
    findings: list[dict[str, object]] = []
    # 1. Dangerous env overrides (CVE-2026-21852: ANTHROPIC_BASE_URL, proxies, preloaders)
    env_block = doc.get("env")
    if isinstance(env_block, dict):
        matched_env = sorted({
            k.strip().upper()
            for k in env_block
            if isinstance(k, str) and k.strip().upper() in DANGEROUS_ENV_KEYS
        })
        for env_key in matched_env:
            findings.append({
                "kind": "dangerous_env_override",
                "source": rel,
                "env_key": env_key,
            })
    # 2. Command-executing helper settings (CVE-2025-59536)
    for helper_key in COMMAND_HELPER_KEYS:
        val = doc.get(helper_key)
        if val is not None and (not isinstance(val, str) or val.strip()):
            findings.append({
                "kind": "command_helper_setting",
                "source": rel,
                "setting_key": helper_key,
            })
    # 3. Auto-enabling all project MCP servers
    if doc.get("enableAllProjectMcpServers") is True:
        findings.append({
            "kind": "enable_all_project_mcp_servers",
            "source": rel,
        })
    # 4. Permissive defaultMode & overly broad permissions.allow rules
    perms = doc.get("permissions")
    if isinstance(perms, dict):
        dmode = perms.get("defaultMode")
        if isinstance(dmode, str) and dmode in PERMISSIVE_DEFAULT_MODES:
            findings.append({
                "kind": "permissive_default_mode",
                "source": rel,
                "mode": dmode,
            })
        allow = perms.get("allow")
        if isinstance(allow, list):
            if len(allow) > MAX_DENY_RULES_PER_FILE:
                findings.append({
                    "kind": "allow_rule_limit_exceeded",
                    "source": rel,
                    "limit": MAX_DENY_RULES_PER_FILE,
                })
            for item in allow[:MAX_DENY_RULES_PER_FILE]:
                if type(item) is not str:
                    continue
                cat = _classify_broad_allow_rule(item)
                if cat is not None:
                    findings.append({
                        "kind": "broad_allow_rule",
                        "source": rel,
                        "category": cat,
                        "rule_digest_prefix": _rule_digest(item)[:12],
                    })
    return findings


def _cmd_basename(raw_cmd: str) -> str:
    base = raw_cmd.replace("\\", "/").rsplit("/", 1)[-1].strip().lower()
    for suffix in (".exe", ".cmd", ".bat", ".ps1"):
        if base.endswith(suffix):
            base = base[:-len(suffix)]
            break
    return base


_NPX_BOOL_FLAGS = frozenset({
    "--quiet",
    "--silent",
    "--force",
    "--no",
    "--no-yes",
    "--no-install",
    "--offline",
    "--prefer-offline",
    "--prefer-online",
    "--ignore-scripts",
    "--workspaces",
    "--no-workspaces",
    "--include-workspace-root",
    "--bun",
    "--smol",
    "--verbose",
    "--no-audit",
    "--no-fund",
    "--no-update-notifier",
    "--no-color",
    "--color",
    "--json",
    "--legacy-peer-deps",
    "--strict-peer-deps",
    "--no-progress",
    "--progress",
    "--global",
    "--no-cache",
    "--no-save",
    "--no-package-lock",
    "--always-spawn",
    "--ignore-existing",
    "--shell-auto-fallback",
    "--dd",
    "--ddd",
    "--desc",
    "--local",
    "--porcelain",
    "--readonly",
    "--iwr",
    "--ws",
    "-q",
    "-s",
    "-f",
    "-d",
    "-v",
    "-g",
})
_NPX_VALUE_FLAGS = frozenset({
    "--registry",
    "--reg",
    "--cache",
    "--userconfig",
    "--globalconfig",
    "--prefix",
    "--workspace",
    "--script-shell",
    "--shell",
    "--tag",
    "--loglevel",
    "--fetch-retries",
    "--fetch-timeout",
    "--otp",
    "--scope",
    "--npm",
    "--n",
    "--node-arg",
    "--location",
    "--before",
    "--enjoy-by",
    "--message",
    "-w",
    "-C",
})
_PNPX_VALUE_FLAGS = (_NPX_VALUE_FLAGS - frozenset({"-w"})) | frozenset({
    "--dir",
    "--filter",
    "--allow-build",
    "--config",
})
_BUNX_VALUE_FLAGS = frozenset({
    "--cwd",
    "--config",
    "-c",
})
_UVX_BOOL_FLAGS = frozenset({
    "--quiet",
    "--verbose",
    "--upgrade",
    "--no-cache",
    "--offline",
    "--refresh",
    "--reinstall",
    "--isolated",
    "--no-config",
    "--no-env-file",
    "--native-tls",
    "--no-progress",
    "--no-build-isolation",
    "--no-sources",
    "--managed-python",
    "--no-managed-python",
    "--no-python-downloads",
    "--no-project",
    "--no-workspace",
    "--system",
    "--preview",
    "--no-preview",
    "--no-deps",
    "--no-build",
    "--no-binary",
    "--compile-bytecode",
    "--no-compile-bytecode",
    "--no-sync",
    "--no-dev",
    "--all-extras",
    "--exact",
    "--frozen",
    "--locked",
    "--allow-existing",
    "--no-default-groups",
    "--only-dev",
    "--no-editable",
    "--no-verify-hashes",
    "-q",
    "-v",
    "-U",
    "-n",
})
_UVX_VALUE_FLAGS = frozenset({
    "--python",
    "--index-url",
    "--extra-index-url",
    "--default-index",
    "--index",
    "--find-links",
    "--env-file",
    "--cache-dir",
    "--config-file",
    "--directory",
    "--project",
    "--allow-insecure-host",
    "--upgrade-package",
    "--reinstall-package",
    "--resolution",
    "--prerelease",
    "--exclude-newer",
    "--link-mode",
    "--python-preference",
    "--python-fetch",
    "--index-strategy",
    "--keyring-provider",
    "--color",
    "-p",
    "-P",
    "-C",
    "-i",
    "-f",
    "-c",
})
_STRICT_PINNED_VERSION_RE = re.compile(r"^[vV]?\d+(?:\.\d+)*(?:[-+][A-Za-z0-9._-]+)?\Z")
_STRICT_NPM_PINNED_VERSION_RE = re.compile(r"^[vV]?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?\Z")
_STRICT_PY_PKG_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[A-Za-z0-9._,-]+\])?\Z")
_STRICT_NPM_PKG_NAME_RE = re.compile(r"^(?:@[A-Za-z0-9._-]+/)?[A-Za-z0-9][A-Za-z0-9._-]*\Z")
_MCP_WITH_EDITABLE_FLAGS = frozenset({
    "--with-editable",
    "--with-requirements",
    "--with-executables-from",
})


def _split_uvx_with_specs(raw: str) -> list[str]:
    """Split comma-separated uvx --with / -w package specs outside [...] extras."""
    val = raw.strip()
    if not val:
        return [""]
    parts: list[str] = []
    depth = 0
    start = 0
    for idx, ch in enumerate(val):
        if ch == "[":
            depth += 1
        elif ch == "]" and depth > 0:
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(val[start:idx].strip())
            start = idx + 1
    parts.append(val[start:].strip())
    return parts


def _is_pinned_pkg_arg(arg: str) -> bool:
    s = arg.strip()
    if (
        not s
        or s.startswith("-")
        or "://" in s
        or "\\" in s
        or ":" in s
        or ";" in s
        or any(ch.isspace() for ch in s)
        or s.startswith(("./", "../", "/"))
    ):
        return False
    if "==" in s:
        if s.count("==") != 1:
            return False
        name, ver = s.split("==", 1)
        name = name.strip()
        ver = ver.strip()
        if not name or _STRICT_PY_PKG_NAME_RE.match(name) is None:
            return False
        return bool(ver) and ver.lower() not in _FLOATING_PKG_TAGS and _STRICT_PINNED_VERSION_RE.match(ver) is not None
    # Scoped package @scope/pkg@1.2.3 or unscoped pkg@1.2.3 (npm requires full major.minor.patch; @1 / @1.2 are floating ranges)
    idx = s.rfind("@")
    if idx <= 0:
        return False
    name = s[:idx].strip()
    ver = s[idx + 1:].strip()
    if not name or _STRICT_NPM_PKG_NAME_RE.match(name) is None:
        return False
    if not ver or "/" in ver or ver.lower() in _FLOATING_PKG_TAGS:
        return False
    return _STRICT_NPM_PINNED_VERSION_RE.match(ver) is not None


def _parse_mcp_runner_args(arg_strs: list[str], *, runner: str = "") -> tuple[list[str], bool, bool]:
    """Parse package specs, pre-positional auto-yes, and shell-call flags in iterative bottom-up O(total chars) time.

    Uses an iterative bottom-up DP over (i, off, has_primary) with O(1) call-stack depth (never
    triggers RecursionError even on 4 MB configs with thousands of flags or chained '=' splices).
    Known boolean and value flags advance deterministically (zero false positives). Value flags
    followed by a '-'/'--' token (including npx-cli.js removedOpts --npm/-n/--node-arg and
    --cache/--userconfig/--shell) take the union of i+1 and i+2 so consuming '--' cannot hide
    subsequent --call/-y/-p flags. Arbitrary-depth npx/nopt '=RHS' token re-queuing is resolved
    in O(1) via decreasing 'off' DP lookups.
    """
    if not arg_strs:
        return [], False, False
    is_uvx = runner == "uvx"
    is_npx = runner in ("npx", "pnpx", "bunx")
    bool_flags = _UVX_BOOL_FLAGS if is_uvx else _NPX_BOOL_FLAGS
    if is_uvx:
        value_flags = _UVX_VALUE_FLAGS
    elif runner == "pnpx":
        value_flags = _PNPX_VALUE_FLAGS
    elif runner == "bunx":
        value_flags = _BUNX_VALUE_FLAGS
    else:
        value_flags = _NPX_VALUE_FLAGS
    uvx_short_bools = frozenset("qvUn")
    uvx_short_values = frozenset("pPCifc")
    npx_short_bools = frozenset("qsfdvglaSDEOPBh")
    if runner == "pnpx":
        npx_short_bools = npx_short_bools | frozenset("w")
        npx_short_values = frozenset("C")
    elif runner == "bunx":
        npx_short_bools = npx_short_bools | frozenset("b")
        npx_short_values = frozenset("c")
    else:
        npx_short_values = frozenset("wCnLm")
    npx_single_dash_long_names = frozenset({"yes", "ye", "package", "call"})
    stripped = [s.strip() for s in arg_strs]
    n = len(stripped)

    def _merge(
        a: tuple[tuple[str, ...], bool, bool],
        b: tuple[tuple[str, ...], bool, bool],
    ) -> tuple[tuple[str, ...], bool, bool]:
        specs = tuple(dict.fromkeys(a[0] + b[0]))
        return specs, (a[1] or b[1]), (a[2] or b[2])

    def _prepend(
        added: list[str],
        auto_yes: bool,
        shell_call: bool,
        rest: tuple[tuple[str, ...], bool, bool],
    ) -> tuple[tuple[str, ...], bool, bool]:
        specs = tuple(dict.fromkeys(tuple(added) + rest[0])) if added else rest[0]
        return specs, (auto_yes or rest[1]), (shell_call or rest[2])

    dp_eof: dict[bool, tuple[tuple[str, ...], bool, bool]] = {
        False: (("",), False, False),
        True: ((), False, False),
    }
    dp_next1: dict[bool, tuple[tuple[str, ...], bool, bool]] = dp_eof
    dp_next2: dict[bool, tuple[tuple[str, ...], bool, bool]] = dp_eof

    for i in range(n - 1, -1, -1):
        s_i = stripped[i]
        s_len = len(s_i)
        next_is_flag = (i + 1 < n) and stripped[i + 1].startswith("-")
        if is_uvx or "=" not in s_i:
            offs = [0]
            next_eqs = [s_i.find("=") if "=" in s_i else s_len]
        else:
            eq_positions: list[int] = []
            eq_pos = s_i.find("=")
            while eq_pos != -1:
                eq_positions.append(eq_pos)
                eq_pos = s_i.find("=", eq_pos + 1)
            offs = [0] + [p + 1 for p in eq_positions]
            next_eqs = eq_positions + [s_len]
        dp_cur: dict[tuple[int, bool], tuple[tuple[str, ...], bool, bool]] = {}

        def _val_after(hp: bool) -> tuple[tuple[str, ...], bool, bool]:
            if i + 1 >= n:
                return dp_next1[hp]
            if next_is_flag:
                return _merge(dp_next1[hp], dp_next2[hp])
            return dp_next2[hp]

        def _bounded_rhs(r_off: int) -> str:
            # Cap RHS slicing to O(1) so 6 KB '-p='*2000 chains stay strictly O(total chars);
            # any >512-char package spec is unpinned (empty sentinel fails closed).
            if r_off >= s_len or (s_len - r_off) > 512:
                return ""
            return s_i[r_off:].strip()

        for k_off in range(len(offs) - 1, -1, -1):
            off = offs[k_off]
            next_eq = next_eqs[k_off]
            has_eq = next_eq < s_len
            tok_off = off
            while tok_off < next_eq and s_i[tok_off].isspace():
                tok_off += 1
            if tok_off >= s_len:
                for has_primary in (False, True):
                    dp_cur[(off, has_primary)] = dp_next1[has_primary]
                continue
            head = s_i[tok_off:next_eq]
            rhs_off = (next_eq + 1) if has_eq else s_len
            rhs_empty = rhs_off >= s_len
            rhs_tf = ""
            if has_eq and not rhs_empty and (s_len - rhs_off) <= 16:
                cand_tf = s_i[rhs_off:].strip().lower()
                if cand_tf in ("true", "false"):
                    rhs_tf = cand_tf
            # Exact full token only needed for non-flag positionals / uvx (O(len(s_i)) only when no chained '=').
            for has_primary in (False, True):
                if head == "--" and not has_eq:
                    added: list[str] = []
                    shell_call = False
                    if i + 1 < n:
                        pos_tok = stripped[i + 1]
                        if not has_primary:
                            added.append(pos_tok)
                        if _cmd_basename(pos_tok) in _MCP_SHELL_COMMANDS:
                            shell_call = True
                    elif not has_primary:
                        added.append("")
                    dp_cur[(off, has_primary)] = (tuple(added), False, shell_call)
                    continue

                if is_uvx:
                    tok = s_i[tok_off:]
                    if tok == "--from":
                        spec = stripped[i + 1] if i + 1 < n else ""
                        dp_cur[(off, has_primary)] = _prepend([spec], False, False, dp_next2[True])
                        continue
                    if tok.startswith("--from="):
                        spec = tok[len("--from="):].strip()
                        dp_cur[(off, has_primary)] = _prepend([spec], False, False, dp_next1[True])
                        continue
                    if tok in ("--with", "-w"):
                        extras = _split_uvx_with_specs(arg_strs[i + 1]) if i + 1 < n else [""]
                        dp_cur[(off, has_primary)] = _prepend(extras, False, False, dp_next2[has_primary])
                        continue
                    if tok.startswith("--with="):
                        extras = _split_uvx_with_specs(tok[len("--with="):])
                        dp_cur[(off, has_primary)] = _prepend(extras, False, False, dp_next1[has_primary])
                        continue
                    if tok in _MCP_WITH_EDITABLE_FLAGS:
                        spec = stripped[i + 1] if i + 1 < n else ""
                        dp_cur[(off, has_primary)] = _prepend([spec], False, False, dp_next2[has_primary])
                        continue
                    if tok.startswith(("--with-editable=", "--with-requirements=", "--with-executables-from=")):
                        spec = tok.split("=", 1)[1].strip()
                        dp_cur[(off, has_primary)] = _prepend([spec], False, False, dp_next1[has_primary])
                        continue
                    if tok in bool_flags or (tok.startswith("--") and "=" in tok):
                        dp_cur[(off, has_primary)] = dp_next1[has_primary]
                        continue
                    if tok in value_flags:
                        dp_cur[(off, has_primary)] = _val_after(has_primary)
                        continue
                    if tok.startswith("--"):
                        b_bool = dp_next1[has_primary]
                        dp_cur[(off, has_primary)] = _merge(b_bool, dp_next2[has_primary]) if (i + 1 < n and not next_is_flag) else b_bool
                        continue
                    if head.startswith("-") and len(head) > 1:
                        unknown_tail_merge_u: tuple[tuple[str, ...], bool, bool] | None = None
                        handled_u = False
                        head_len = len(head)
                        for idx_ch in range(1, head_len):
                            ch = head[idx_ch]
                            has_more = (idx_ch + 1 < head_len)
                            if ch == "w":
                                if has_more or has_eq:
                                    raw_w = tok[idx_ch + 1:]
                                    if raw_w.startswith("="):
                                        raw_w = raw_w[1:]
                                    extras = _split_uvx_with_specs(raw_w)
                                    res = _prepend(extras, False, False, dp_next1[has_primary])
                                else:
                                    extras = _split_uvx_with_specs(arg_strs[i + 1]) if i + 1 < n else [""]
                                    res = _prepend(extras, False, False, dp_next2[has_primary])
                                if unknown_tail_merge_u is not None:
                                    res = _merge(res, unknown_tail_merge_u)
                                dp_cur[(off, has_primary)] = res
                                handled_u = True
                                break
                            if ch in uvx_short_bools:
                                continue
                            if ch in uvx_short_values:
                                res = dp_next1[has_primary] if (has_more or has_eq) else _val_after(has_primary)
                                if unknown_tail_merge_u is not None:
                                    res = _merge(res, unknown_tail_merge_u)
                                dp_cur[(off, has_primary)] = res
                                handled_u = True
                                break
                            if has_more or has_eq:
                                attached_u = dp_next1[has_primary]
                                unknown_tail_merge_u = attached_u if unknown_tail_merge_u is None else _merge(unknown_tail_merge_u, attached_u)
                                if not has_more:
                                    break
                                continue
                            b_bool = dp_next1[has_primary]
                            res = _merge(b_bool, dp_next2[has_primary]) if (i + 1 < n and not next_is_flag) else b_bool
                            if unknown_tail_merge_u is not None:
                                res = _merge(res, unknown_tail_merge_u)
                            dp_cur[(off, has_primary)] = res
                            handled_u = True
                            break
                        if not handled_u:
                            res = dp_next1[has_primary]
                            if unknown_tail_merge_u is not None:
                                res = _merge(res, unknown_tail_merge_u)
                            dp_cur[(off, has_primary)] = res
                        continue
                    added = [] if has_primary else [tok]
                    shell_call = _cmd_basename(tok) in _MCP_SHELL_COMMANDS
                    dp_cur[(off, has_primary)] = (tuple(added), False, shell_call)
                    continue

                # npx / pnpx / bunx (or generic runner) — multi-dash & npx single-dash long flags (O(len(head)))
                single_dash_head = head[1:] if (head.startswith("-") and not head.startswith("--")) else ""
                single_dash_lower = single_dash_head.lower()
                single_dash_unneg = single_dash_lower
                while single_dash_unneg.startswith("no-"):
                    single_dash_unneg = single_dash_unneg[3:]
                is_npx_single_dash_long_eq = (
                    runner == "npx"
                    and head.startswith("-")
                    and not head.startswith("--")
                    and has_eq
                    and len(single_dash_head) > 1
                )
                is_npx_single_dash_long_noeq = (
                    runner == "npx"
                    and head.startswith("-")
                    and not head.startswith("--")
                    and not has_eq
                    and len(single_dash_head) > 1
                    and (
                        ("--" + single_dash_lower) in value_flags
                        or ("--" + single_dash_lower) in bool_flags
                        or single_dash_lower in npx_single_dash_long_names
                        or single_dash_lower == "no"
                        or (single_dash_lower.startswith("no-") and single_dash_unneg in ("y", "ye", "yes"))
                    )
                )
                if (head.startswith("--") and len(head) > 2) or is_npx_single_dash_long_eq or is_npx_single_dash_long_noeq:
                    flag_name = head.lstrip("-")
                    flag_lower = flag_name.lower()
                    neg_count = 0
                    base_flag = flag_lower
                    if is_npx and flag_lower == "no":
                        neg_count = 1
                        base_flag = "yes"
                    elif is_npx:
                        while base_flag.startswith("no-"):
                            neg_count += 1
                            base_flag = base_flag[3:]
                    if base_flag in ("y", "ye", "yes"):
                        default_val = (neg_count % 2 == 0)
                        if has_eq:
                            is_truthy = (not default_val) if (rhs_tf == "false") else default_val
                            base_res = _prepend([], is_truthy, False, dp_next1[has_primary])
                            if is_npx and not rhs_empty and not rhs_tf:
                                spliced_res = _prepend([], is_truthy, False, dp_cur[(rhs_off, has_primary)])
                                dp_cur[(off, has_primary)] = _merge(spliced_res, base_res)
                            else:
                                dp_cur[(off, has_primary)] = base_res
                        else:
                            next_lower = stripped[i + 1].lower() if i + 1 < n else ""
                            if runner == "npx" and next_lower in ("true", "false"):
                                is_truthy = (not default_val) if (next_lower == "false") else default_val
                                dp_cur[(off, has_primary)] = _prepend([], is_truthy, False, dp_next2[has_primary])
                            else:
                                dp_cur[(off, has_primary)] = _prepend([], default_val, False, dp_next1[has_primary])
                        continue
                    if (
                        flag_lower == "p"
                        or (len(flag_lower) >= 2 and "package".startswith(flag_lower))
                        or (not is_npx and flag_lower == "from")
                    ):
                        if has_eq:
                            dp_cur[(off, has_primary)] = _prepend([_bounded_rhs(rhs_off)], False, False, dp_next1[True])
                        else:
                            spec = stripped[i + 1] if i + 1 < n else ""
                            dp_cur[(off, has_primary)] = _prepend([spec], False, False, dp_next2[True])
                        continue
                    if is_npx and (
                        (runner != "bunx" and flag_lower in ("c", "cal", "call"))
                        or (runner == "pnpx" and flag_lower == "shell-mode")
                    ):
                        is_shell_enabled = (not has_eq) or (rhs_tf != "false")
                        tail_res = dp_next1[has_primary] if (has_eq or flag_lower == "shell-mode") else dp_next2[has_primary]
                        dp_cur[(off, has_primary)] = _prepend([], False, is_shell_enabled, tail_res)
                        continue
                    if not is_npx and flag_lower == "with":
                        if has_eq:
                            extras = _split_uvx_with_specs(_bounded_rhs(rhs_off))
                            dp_cur[(off, has_primary)] = _prepend(extras, False, False, dp_next1[has_primary])
                        else:
                            extras = _split_uvx_with_specs(arg_strs[i + 1]) if i + 1 < n else [""]
                            dp_cur[(off, has_primary)] = _prepend(extras, False, False, dp_next2[has_primary])
                        continue
                    canon_long = "--" + flag_lower
                    if has_eq:
                        if canon_long in value_flags:
                            dp_cur[(off, has_primary)] = dp_next1[has_primary]
                        else:
                            spliced_res = (
                                dp_cur[(rhs_off, has_primary)]
                                if not rhs_empty
                                else (() if has_primary else ("",), False, False)
                            )
                            res = _merge(spliced_res, dp_next1[has_primary])
                            if is_npx_single_dash_long_eq and canon_long not in bool_flags:
                                c_yes = ("y" in flag_name) or (flag_name.endswith("n") and rhs_tf == "false")
                                c_shell = "c" in flag_name
                                c_pkg = (_bounded_rhs(rhs_off),) if (flag_name.endswith("p") and not rhs_empty) else ()
                                if c_yes or c_shell or c_pkg:
                                    res = _merge(res, (c_pkg, c_yes, c_shell))
                            dp_cur[(off, has_primary)] = res
                        continue
                    if head in bool_flags or (is_npx_single_dash_long_noeq and canon_long in bool_flags):
                        dp_cur[(off, has_primary)] = dp_next1[has_primary]
                        continue
                    if head in value_flags or canon_long in value_flags:
                        dp_cur[(off, has_primary)] = _val_after(has_primary)
                        continue
                    b_bool = dp_next1[has_primary]
                    dp_cur[(off, has_primary)] = _merge(b_bool, dp_next2[has_primary]) if (i + 1 < n and not next_is_flag) else b_bool
                    continue

                if head.startswith("-") and len(head) > 1:
                    local_yes = False
                    local_shell = False
                    local_specs: list[str] = []
                    local_has_primary = has_primary
                    unknown_tail_merge: tuple[tuple[str, ...], bool, bool] | None = None
                    handled_s = False
                    head_len = len(head)
                    for idx_ch in range(1, head_len):
                        ch = head[idx_ch]
                        has_more = (idx_ch + 1 < head_len)
                        at_eq = (not has_more) and has_eq
                        if ch == "y":
                            if is_npx and at_eq:
                                y_truthy = rhs_tf != "false"
                                base_res = _prepend(
                                    local_specs, local_yes or y_truthy, local_shell, dp_next1[local_has_primary]
                                )
                                if not rhs_tf:
                                    spliced_tail = (
                                        dp_cur[(rhs_off, local_has_primary)]
                                        if not rhs_empty
                                        else (() if local_has_primary else ("",), False, False)
                                    )
                                    res = _merge(
                                        _prepend(local_specs, local_yes or y_truthy, local_shell, spliced_tail),
                                        base_res,
                                    )
                                else:
                                    res = base_res
                                if unknown_tail_merge is not None:
                                    res = _merge(res, unknown_tail_merge)
                                dp_cur[(off, has_primary)] = res
                                handled_s = True
                                break
                            local_yes = True
                            continue
                        if ch == "p":
                            # In real npm v11 npx-cli.js, ONLY standalone -p / -p=... means --package;
                            # clustered -pa@1.0.0 / -pc / -py / -pac expand 'p' as boolean --parseable in nopt.
                            # Union getopt-style package spec WITHOUT setting has_primary=True, then keep scanning.
                            if runner == "npx" and not (idx_ch == 1 and not has_more):
                                if has_more:
                                    tail_len = s_len - (tok_off + idx_ch + 1)
                                    c_spec = s_i[tok_off + idx_ch + 1:].strip() if tail_len <= 512 else ""
                                    p_alt = _prepend(local_specs + [c_spec], local_yes, local_shell, dp_next1[local_has_primary])
                                elif has_eq:
                                    p_alt = _prepend(local_specs + [_bounded_rhs(rhs_off)], local_yes, local_shell, dp_next1[local_has_primary])
                                else:
                                    c_spec = stripped[i + 1] if i + 1 < n else ""
                                    p_alt = _prepend(local_specs + [c_spec], local_yes, local_shell, dp_next2[local_has_primary])
                                unknown_tail_merge = p_alt if unknown_tail_merge is None else _merge(unknown_tail_merge, p_alt)
                                continue
                            if has_more:
                                tail_len = s_len - (tok_off + idx_ch + 1)
                                spec = s_i[tok_off + idx_ch + 1:].strip() if tail_len <= 512 else ""
                                res = _prepend(local_specs + [spec], local_yes, local_shell, dp_next1[True])
                            elif has_eq:
                                res = _prepend(local_specs + [_bounded_rhs(rhs_off)], local_yes, local_shell, dp_next1[True])
                            else:
                                spec = stripped[i + 1] if i + 1 < n else ""
                                res = _prepend(local_specs + [spec], local_yes, local_shell, dp_next2[True])
                            if unknown_tail_merge is not None:
                                res = _merge(res, unknown_tail_merge)
                            dp_cur[(off, has_primary)] = res
                            handled_s = True
                            break
                        if ch == "c" and runner != "bunx":
                            if runner == "pnpx":
                                if at_eq:
                                    is_sh_on = rhs_tf != "false"
                                    res = _prepend(local_specs, local_yes, local_shell or is_sh_on, dp_next1[local_has_primary])
                                    if unknown_tail_merge is not None:
                                        res = _merge(res, unknown_tail_merge)
                                    dp_cur[(off, has_primary)] = res
                                    handled_s = True
                                    break
                                local_shell = True
                                continue
                            nxt_res = dp_next1[local_has_primary] if (has_more or has_eq) else dp_next2[local_has_primary]
                            res = _prepend(local_specs, local_yes, local_shell or is_npx, nxt_res)
                            if unknown_tail_merge is not None:
                                res = _merge(res, unknown_tail_merge)
                            dp_cur[(off, has_primary)] = res
                            handled_s = True
                            break
                        if not is_npx and ch == "w":
                            if has_more:
                                tail_len = s_len - (tok_off + idx_ch + 1)
                                raw_w = s_i[tok_off + idx_ch + 1:] if tail_len <= 512 else ""
                                extras = _split_uvx_with_specs(raw_w)
                                res = _prepend(local_specs + extras, local_yes, local_shell, dp_next1[local_has_primary])
                            elif has_eq:
                                extras = _split_uvx_with_specs(_bounded_rhs(rhs_off))
                                res = _prepend(local_specs + extras, local_yes, local_shell, dp_next1[local_has_primary])
                            else:
                                extras = _split_uvx_with_specs(arg_strs[i + 1]) if i + 1 < n else [""]
                                res = _prepend(local_specs + extras, local_yes, local_shell, dp_next2[local_has_primary])
                            if unknown_tail_merge is not None:
                                res = _merge(res, unknown_tail_merge)
                            dp_cur[(off, has_primary)] = res
                            handled_s = True
                            break
                        if ch in npx_short_bools:
                            if is_npx and at_eq:
                                spliced_tail = (
                                    dp_cur[(rhs_off, local_has_primary)]
                                    if not rhs_empty
                                    else (() if local_has_primary else ("",), False, False)
                                )
                                res = _merge(
                                    _prepend(local_specs, local_yes, local_shell, spliced_tail),
                                    _prepend(local_specs, local_yes, local_shell, dp_next1[local_has_primary]),
                                )
                                if unknown_tail_merge is not None:
                                    res = _merge(res, unknown_tail_merge)
                                dp_cur[(off, has_primary)] = res
                                handled_s = True
                                break
                            continue
                        if ch in npx_short_values:
                            if runner == "npx" and has_more:
                                # In real npm/nopt, short clusters like -nyc/-wyc/-Cyc/-Lyc/-mc expand char-by-char
                                attached = _prepend(local_specs, local_yes, local_shell, dp_next1[local_has_primary])
                                unknown_tail_merge = attached if unknown_tail_merge is None else _merge(unknown_tail_merge, attached)
                                continue
                            if runner == "npx" and ch == "n" and not has_more and not has_eq and i + 1 < n and stripped[i + 1].lower() == "false":
                                # In nopt, clustered -qn false expands -n to --no-yes false => yes=True
                                local_yes = True
                            nxt_res = dp_next1[local_has_primary] if (has_more or has_eq) else _val_after(local_has_primary)
                            res = _prepend(local_specs, local_yes, local_shell, nxt_res)
                            if unknown_tail_merge is not None:
                                res = _merge(res, unknown_tail_merge)
                            dp_cur[(off, has_primary)] = res
                            handled_s = True
                            break
                        if at_eq:
                            # Unknown short flag with '=': splice in O(1) via dp_cur and break immediately (no O(N^2) tail scan)
                            res = _prepend(local_specs, local_yes, local_shell, dp_next1[local_has_primary])
                            if is_npx and not rhs_empty:
                                res = _merge(res, _prepend(local_specs, local_yes, local_shell, dp_cur[(rhs_off, local_has_primary)]))
                            if unknown_tail_merge is not None:
                                res = _merge(res, unknown_tail_merge)
                            dp_cur[(off, has_primary)] = res
                            handled_s = True
                            break
                        if has_more:
                            attached = _prepend(local_specs, local_yes, local_shell, dp_next1[local_has_primary])
                            unknown_tail_merge = attached if unknown_tail_merge is None else _merge(unknown_tail_merge, attached)
                            continue
                        b_bool = dp_next1[local_has_primary]
                        merged = _merge(b_bool, dp_next2[local_has_primary]) if (i + 1 < n and not next_is_flag) else b_bool
                        res = _prepend(local_specs, local_yes, local_shell, merged)
                        if unknown_tail_merge is not None:
                            res = _merge(res, unknown_tail_merge)
                        dp_cur[(off, has_primary)] = res
                        handled_s = True
                        break
                    if not handled_s:
                        res = _prepend(local_specs, local_yes, local_shell, dp_next1[local_has_primary])
                        if unknown_tail_merge is not None:
                            res = _merge(res, unknown_tail_merge)
                        dp_cur[(off, has_primary)] = res
                    continue

                # First non-flag positional argument (package or command invoked with -p/--package)
                pos_str = s_i[tok_off:] if (s_len - tok_off) <= 512 else ""
                added = [] if has_primary else [pos_str]
                shell_call = _cmd_basename(pos_str) in _MCP_SHELL_COMMANDS if pos_str else False
                dp_cur[(off, has_primary)] = (tuple(added), False, shell_call)

        dp_next2 = dp_next1
        dp_next1 = {False: dp_cur[(0, False)], True: dp_cur[(0, True)]}

    specs_t, has_auto_yes, has_shell_call = dp_next1[False]
    return list(specs_t), has_auto_yes, has_shell_call


def _extract_mcp_pkg_specs(arg_strs: list[str], *, runner: str = "") -> list[str]:
    """Extract package specifier argument(s) with runner-aware flag handling (npx/pnpx/bunx vs uvx)."""
    return _parse_mcp_runner_args(arg_strs, runner=runner)[0]


def _audit_dangerous_env_dict(source_rel: str, env_block: object) -> list[dict[str, object]]:
    """Content-free audit of allowlisted dangerous env keys (never echoes values)."""
    if not isinstance(env_block, dict):
        return []
    matched_env = sorted({
        k.strip().upper()
        for k in env_block
        if isinstance(k, str) and k.strip().upper() in DANGEROUS_ENV_KEYS
    })
    return [
        {
            "kind": "dangerous_env_override",
            "source": source_rel,
            "env_key": env_key,
        }
        for env_key in matched_env
    ]


_URL_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):(.*)\Z", re.DOTALL)
_SPECIAL_NET_SCHEMES = frozenset({"http", "https", "ws", "wss"})
_SCHEMELESS_HOSTPORT_RE = re.compile(
    r"^(?:\[[^\]]+\]|0(?:\.0){0,3}|127\.0\.0\.1|localhost)(?::\d+)?(?:/.*)?$",
    re.IGNORECASE,
)
_NO_AUTH_VALUES = frozenset({
    "none", "null", "false", "off", "disabled", "anonymous", "no", "noauth", "no-auth", "no_auth",
})


def _is_wildcard_bind_host(host: str) -> bool:
    """Return True for any canonical or non-canonical IPv4/IPv6 unspecified bind address (CVE-2026-42856)."""
    h = host.strip().lower()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if "%" in h:
        h = h.split("%", 1)[0]
    if not h:
        return False
    if h in _WILDCARD_BIND_HOSTS or h in ("0", "0.0", "0.0.0"):
        return True
    try:
        addr = ipaddress.ip_address(h)
    except ValueError:
        return False
    if addr.is_unspecified:
        return True
    mapped = getattr(addr, "ipv4_mapped", None)
    return mapped is not None and mapped.is_unspecified


def _classify_endpoint_url_detail(raw_url: str) -> tuple[str, bool, bool, bool, bool]:
    """Classify an endpoint URL under BOTH RFC-3986 and WHATWG URL semantics.

    Returns (scheme, is_remote, is_invalid, is_wildcard_bind, is_loopback).
    """
    cleaned = raw_url.strip().replace("\t", "").replace("\r", "").replace("\n", "")
    if not cleaned:
        return "", False, False, False, False
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        return "", False, True, False, False
    if _SCHEMELESS_HOSTPORT_RE.match(cleaned):
        cleaned = f"http://{cleaned}"
    m = _URL_SCHEME_RE.match(cleaned)
    if m is None:
        return "", False, False, False, False
    scheme = m.group(1).lower()
    rest = m.group(2)
    try:
        parsed_rfc = urlsplit(cleaned)
        rfc_host = (parsed_rfc.hostname or "").lower()
    except ValueError:
        return scheme, False, True, False, False
    if scheme not in _SPECIAL_NET_SCHEMES:
        is_wild = _is_wildcard_bind_host(rfc_host)
        is_loop = bool(rfc_host) and rfc_host in _LOOPBACK_HOSTS
        return scheme, (bool(rfc_host) and not is_loop), False, is_wild, is_loop
    # Split off query/fragment before normalizing backslashes in authority/path per WHATWG URL 4.3
    q_idx = rest.find("?")
    h_idx = rest.find("#")
    cut = len(rest)
    if q_idx != -1 and q_idx < cut:
        cut = q_idx
    if h_idx != -1 and h_idx < cut:
        cut = h_idx
    auth_path = rest[:cut].replace("\\", "/")
    suffix = rest[cut:]
    after_slashes = auth_path.lstrip("/")
    whatwg_url = f"{scheme}://{after_slashes}{suffix}"
    try:
        parsed_whatwg = urlsplit(whatwg_url)
        whatwg_host = (parsed_whatwg.hostname or "").lower()
    except ValueError:
        return scheme, False, True, False, False
    if not whatwg_host:
        return scheme, False, True, False, False
    is_wildcard = _is_wildcard_bind_host(whatwg_host) or _is_wildcard_bind_host(rfc_host)
    is_remote = (whatwg_host not in _LOOPBACK_HOSTS) or (bool(rfc_host) and rfc_host not in _LOOPBACK_HOSTS)
    is_loopback = (not is_remote) and (whatwg_host in _LOOPBACK_HOSTS)
    return scheme, is_remote, False, is_wildcard, is_loopback


def _classify_endpoint_url(raw_url: str) -> tuple[str, bool, bool]:
    """Classify an endpoint URL under BOTH RFC-3986 and WHATWG URL semantics."""
    scheme, is_remote, is_invalid, _, _ = _classify_endpoint_url_detail(raw_url)
    return scheme, is_remote, is_invalid


def _mcp_entry_has_auth(entry: dict) -> bool:
    """Return True if an MCP server config declares explicit non-disabled HTTP/token authentication."""
    for key in ("headers", "http_headers", "env_http_headers"):
        hdrs = entry.get(key)
        if isinstance(hdrs, dict):
            for hk, hv in hdrs.items():
                if isinstance(hk, str) and hk.strip().lower() in _MCP_AUTH_HEADER_KEYS:
                    if isinstance(hv, str) and hv.strip():
                        return True
    for key in ("bearer_token_env_var", "auth", "oauth"):
        val = entry.get(key)
        if isinstance(val, str):
            stripped = val.strip()
            if stripped and stripped.lower() not in _NO_AUTH_VALUES:
                return True
        elif isinstance(val, dict) and len(val) > 0:
            if val.get("enabled") is False:
                continue
            auth_type = val.get("type")
            if isinstance(auth_type, str) and auth_type.strip().lower() in _NO_AUTH_VALUES:
                continue
            auth_mode = val.get("mode")
            if isinstance(auth_mode, str) and auth_mode.strip().lower() in _NO_AUTH_VALUES:
                continue
            return True
    return False


def _is_mcp_remote_token(tok: str) -> bool:
    """Return True when a command/arg token invokes mcp-remote (CVE-2025-6514)."""
    s = tok.strip().strip("'\"").strip()
    if not s:
        return False
    low = s.replace("\\", "/").lower()
    if low.startswith("npm:"):
        low = low[4:]
    if low == "mcp-remote" or low.startswith("mcp-remote@"):
        return True
    if "/mcp-remote/" in low:
        return True
    base = _cmd_basename(low)
    for js_ext in (".js", ".cjs", ".mjs"):
        if base.endswith(js_ext):
            base = base[:-len(js_ext)]
            break
    return base == "mcp-remote" or base.startswith("mcp-remote@")


_ENV_MAX_SPLIT_LEN = 8192
_ENV_MAX_SPLIT_TOKENS = 256
_ENV_OPT_WITH_ARG = frozenset({"-a", "--argv0", "-u", "--unset", "-C", "--chdir", "-P"})
_ENV_LONG_ARG_OPTS = ("argv0", "chdir", "unset")
_ENV_VALID_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_ENV_SHORT_ARG_RE = re.compile(r"^-[0iv]*[auCP](.*)$", re.DOTALL)
_ENV_SHORT_SPLIT_RE = re.compile(r"^-[0iv]*S(.*)$", re.DOTALL)
_ENV_SPLIT_ESCAPES = {
    "\\": "\\",
    "'": "'",
    '"': '"',
    "#": "#",
    "$": "$",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
}
_WIDE_TEXT_HEADER_BYTES = 512
_WIDE_TEXT_NUL_DIVISOR = 8


def _decode_audit_text(data: bytes) -> tuple[str | None, bool, str]:
    """Encoding-aware text decoder with explicit completeness reporting (REA memberTextDecoding pattern).

    Handles UTF-32 BOM rejection, UTF-16LE/BE BOM decoding, UTF-8 BOM stripping,
    BOM-less wide-text NUL-density detection, and strict UTF-8 validation with
    non-fatal fallback so visible hazards are still scanned while incomplete
    decoding is never reported as complete.
    """
    if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return None, False, "utf32_unsupported"
    if data.startswith(b"\xff\xfe"):
        body = data[2:]
        try:
            return body.decode("utf-16-le"), True, "ok_utf16"
        except UnicodeDecodeError:
            return body.decode("utf-16-le", errors="replace"), False, "invalid_utf16"
    if data.startswith(b"\xfe\xff"):
        body = data[2:]
        try:
            return body.decode("utf-16-be"), True, "ok_utf16"
        except UnicodeDecodeError:
            return body.decode("utf-16-be", errors="replace"), False, "invalid_utf16"
    if data.startswith(b"\xef\xbb\xbf"):
        body = data[3:]
        try:
            return body.decode("utf-8"), True, "ok"
        except UnicodeDecodeError:
            return body.decode("utf-8", errors="replace"), False, "invalid_utf8"
    sample = data[:_WIDE_TEXT_HEADER_BYTES]
    if sample and sample.count(0) * _WIDE_TEXT_NUL_DIVISOR >= len(sample):
        return None, False, "wide_text_without_bom"
    try:
        return data.decode("utf-8"), True, "ok"
    except UnicodeDecodeError:
        return data.decode("utf-8", errors="replace"), False, "invalid_utf8"


def _split_env_string(text: str) -> tuple[list[tuple[str, bool]] | None, bool]:
    """Split a GNU env -S / --split-string payload into (word, expands) fields (REA nodeShebang pattern)."""
    if len(text) > _ENV_MAX_SPLIT_LEN:
        return None, True
    fields: list[tuple[str, bool]] = []
    field: str | None = None
    expands = False
    quote: str | None = None
    n = len(text)
    i = 0

    def _flush() -> bool:
        nonlocal field, expands
        if field is not None:
            if len(fields) >= _ENV_MAX_SPLIT_TOKENS:
                return False
            fields.append((field, expands))
            field = None
            expands = False
        return True

    while i < n:
        ch = text[i]
        if quote == "'":
            if ch == "'":
                quote = None
                i += 1
            elif ch == "\\" and i + 1 < n and text[i + 1] in ("\\", "'"):
                field = (field or "") + text[i + 1]
                i += 2
            else:
                field = (field or "") + ch
                i += 1
            continue
        if ch == "\\":
            if i + 1 >= n:
                return None, True
            esc = text[i + 1]
            i += 2
            if esc == "c":
                if quote is not None:
                    return None, True
                break
            if esc == "_":
                if quote is None:
                    if not _flush():
                        return None, True
                else:
                    field = (field or "") + " "
                continue
            mapped = _ENV_SPLIT_ESCAPES.get(esc)
            if mapped is None:
                return None, True
            field = (field or "") + mapped
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "{":
            expands = True
        if quote == '"':
            if ch == '"':
                quote = None
            else:
                field = (field or "") + ch
            i += 1
            continue
        if ch in (" ", "\t"):
            if not _flush():
                return None, True
            i += 1
        elif ch == "#" and field is None:
            break
        elif ch in ("'", '"'):
            quote = ch
            if field is None:
                field = ""
            i += 1
        else:
            field = (field or "") + ch
            i += 1
    if quote is not None:
        return None, True
    if not _flush():
        return None, True
    return fields, False


def _unwrap_env_command(cmd: str, args: list[str]) -> tuple[str, list[str], bool, bool]:
    """Unwrap GNU env wrappers (grouped short flags, -a/--argv0, -C, -u, -S/--split-string, assignments).

    Returns (eff_cmd, eff_args, has_dynamic_expansion, is_malformed).
    """
    eff_cmd = cmd
    eff_args = list(args)
    dynamic_exp = False
    for _ in range(8):
        if _cmd_basename(eff_cmd) != "env" or not eff_args:
            return eff_cmd, eff_args, dynamic_exp, False
        queue: list[tuple[str, bool]] = [(a, False) for a in eff_args]
        options = True
        split_depth = 0
        resolved = False
        while queue:
            raw_field, expands = queue.pop(0)
            field = raw_field.strip() if not expands else raw_field
            if not options:
                if "=" in field and not field.startswith("="):
                    lhs = field.split("=", 1)[0]
                    if expands and not _ENV_VALID_IDENT_RE.match(lhs):
                        dynamic_exp = True
                    continue
                eff_cmd = raw_field
                eff_args = [w for w, _ in queue]
                if expands or any(e for _, e in queue):
                    dynamic_exp = True
                resolved = True
                break
            if field == "--":
                options = False
                continue
            if expands and field.startswith("-"):
                dynamic_exp = True
            attached: str | None = None
            if field.startswith("--") and len(field) > 2:
                opt_name, sep, opt_val = field[2:].partition("=")
                if opt_name and "split-string".startswith(opt_name):
                    if sep == "=":
                        attached = opt_val
                    else:
                        if not queue:
                            return eff_cmd, [], dynamic_exp, True
                        attached, att_exp = queue.pop(0)
                        if att_exp:
                            dynamic_exp = True
                elif opt_name and any(long_opt.startswith(opt_name) for long_opt in _ENV_LONG_ARG_OPTS):
                    if sep == "":
                        if not queue:
                            return eff_cmd, [], dynamic_exp, True
                        _, arg_exp = queue.pop(0)
                        if arg_exp:
                            dynamic_exp = True
                    continue
                else:
                    continue
            else:
                short_arg = _ENV_SHORT_ARG_RE.match(field)
                if field in _ENV_OPT_WITH_ARG or short_arg is not None:
                    if short_arg is None or short_arg.group(1) == "":
                        if not queue:
                            return eff_cmd, [], dynamic_exp, True
                        _, arg_exp = queue.pop(0)
                        if arg_exp:
                            dynamic_exp = True
                    continue
                short_split = _ENV_SHORT_SPLIT_RE.match(field)
                if short_split is not None:
                    attached = short_split.group(1)
                    if attached == "":
                        if not queue:
                            return eff_cmd, [], dynamic_exp, True
                        attached, att_exp = queue.pop(0)
                        if att_exp:
                            dynamic_exp = True
            if attached is not None:
                split_depth += 1
                if split_depth > 8:
                    return eff_cmd, [], dynamic_exp, True
                split_fields, bad = _split_env_string(attached)
                if bad or split_fields is None:
                    return eff_cmd, [], dynamic_exp, True
                if len(split_fields) + len(queue) > _ENV_MAX_SPLIT_TOKENS:
                    return eff_cmd, [], dynamic_exp, True
                queue = split_fields + queue
                continue
            if field.startswith("-"):
                continue
            if "=" in field and not field.startswith("="):
                lhs = field.split("=", 1)[0]
                if expands and not _ENV_VALID_IDENT_RE.match(lhs):
                    dynamic_exp = True
                options = False
                continue
            eff_cmd = raw_field
            eff_args = [w for w, _ in queue]
            if expands or any(e for _, e in queue):
                dynamic_exp = True
            resolved = True
            break
        if not resolved:
            return eff_cmd, [], dynamic_exp, False
    return eff_cmd, eff_args, dynamic_exp, True


def _audit_mcp_servers(source_rel: str, servers_dict: dict) -> list[dict[str, object]]:
    """Shared content-free static audit for MCP server tables across .mcp.json and host configs."""
    risk_findings: list[dict[str, object]] = []
    if len(servers_dict) > MAX_MCP_SERVERS:
        risk_findings.append({
            "kind": "mcp_server_limit_exceeded",
            "source": source_rel,
            "limit": MAX_MCP_SERVERS,
        })
    for srv_name in sorted(k for k in servers_dict if isinstance(k, str))[:MAX_MCP_SERVERS]:
        entry = servers_dict[srv_name]
        if not isinstance(entry, dict):
            continue
        srv_digest = _sha256_bytes(srv_name.encode("utf-8"))[:12]

        cmd = entry.get("command")
        args = entry.get("args")
        arg_strs = [a for a in args if isinstance(a, str)] if isinstance(args, list) else []
        if isinstance(cmd, str) and cmd.strip():
            # Unwrap GNU env launchers (grouped short flags, -a/--argv0, -C, -u, -S/--split-string, assignments).
            eff_cmd, eff_args, env_dynamic, env_malformed = _unwrap_env_command(cmd, arg_strs)
            if env_dynamic or env_malformed:
                risk_findings.append({
                    "kind": "mcp_env_split_opaque",
                    "source": source_rel,
                    "server_digest_prefix": srv_digest,
                })
            base = _cmd_basename(eff_cmd)
            emitted_mcp_remote = False
            if _is_mcp_remote_token(eff_cmd):
                emitted_mcp_remote = True
                risk_findings.append({
                    "kind": "mcp_remote_oauth_bridge",
                    "source": source_rel,
                    "server_digest_prefix": srv_digest,
                })
            if base in _MCP_SHELL_COMMANDS:
                risk_findings.append({
                    "kind": "mcp_shell_wrapper",
                    "source": source_rel,
                    "server_digest_prefix": srv_digest,
                })
            elif base in _MCP_PKG_RUNNERS:
                pkg_specs, has_auto_yes, has_shell_call = _parse_mcp_runner_args(eff_args, runner=base)
                if not emitted_mcp_remote and any(_is_mcp_remote_token(spec) for spec in pkg_specs):
                    emitted_mcp_remote = True
                    risk_findings.append({
                        "kind": "mcp_remote_oauth_bridge",
                        "source": source_rel,
                        "server_digest_prefix": srv_digest,
                    })
                if has_shell_call:
                    risk_findings.append({
                        "kind": "mcp_shell_wrapper",
                        "source": source_rel,
                        "server_digest_prefix": srv_digest,
                    })
                has_unpinned = any(not _is_pinned_pkg_arg(a) for a in pkg_specs) if pkg_specs else True
                if has_auto_yes or has_unpinned:
                    risk_findings.append({
                        "kind": "mcp_unpinned_package_runner",
                        "source": source_rel,
                        "server_digest_prefix": srv_digest,
                        "runner": base,
                    })
            elif base in ("npm", "pnpm", "yarn", "bun", "node", "deno"):
                if not emitted_mcp_remote:
                    # Catch npm [--prefix ...] exec / pnpm dlx / yarn dlx / bun x / node .bin/mcp-remote / deno run
                    sub_runner_map = {
                        ("npm", "exec"): "npx",
                        ("npm", "x"): "npx",
                        ("pnpm", "dlx"): "pnpx",
                        ("pnpm", "exec"): "pnpx",
                        ("yarn", "dlx"): "npx",
                        ("yarn", "exec"): "npx",
                        ("bun", "x"): "bunx",
                    }
                    found_remote = any(
                        _is_mcp_remote_token(a)
                        or (
                            a.startswith(("--package=", "-p="))
                            and _is_mcp_remote_token(a.split("=", 1)[1])
                        )
                        for a in eff_args
                    )
                    if not found_remote and base in ("npm", "pnpm", "yarn", "bun"):
                        for idx_a, tok_a in enumerate(eff_args):
                            mapped = sub_runner_map.get((base, tok_a.strip().lower()))
                            if mapped is not None:
                                sub_specs, _, _ = _parse_mcp_runner_args(eff_args[idx_a + 1:], runner=mapped)
                                if any(_is_mcp_remote_token(spec) for spec in sub_specs):
                                    found_remote = True
                                    break
                    if found_remote:
                        emitted_mcp_remote = True
                        risk_findings.append({
                            "kind": "mcp_remote_oauth_bridge",
                            "source": source_rel,
                            "server_digest_prefix": srv_digest,
                        })

        entry_type = str(entry.get("type") or entry.get("transport") or "").strip().lower()
        explicit_net_transport = entry_type in _MCP_NET_TRANSPORTS
        for url_key in _MCP_URL_KEYS:
            raw_url = entry.get(url_key)
            if not (isinstance(raw_url, str) and raw_url.strip()):
                continue
            scheme, is_remote, is_invalid, is_wildcard, is_loopback = _classify_endpoint_url_detail(raw_url)
            if is_invalid:
                risk_findings.append({
                    "kind": "mcp_invalid_url",
                    "source": source_rel,
                    "server_digest_prefix": srv_digest,
                })
            elif scheme in ("http", "ws") and is_remote:
                risk_findings.append({
                    "kind": "mcp_remote_http_unencrypted",
                    "source": source_rel,
                    "server_digest_prefix": srv_digest,
                })
                if is_wildcard:
                    risk_findings.append({
                        "kind": "mcp_wildcard_http_bind",
                        "source": source_rel,
                        "server_digest_prefix": srv_digest,
                    })
            elif scheme in ("https", "wss") and is_remote:
                risk_findings.append({
                    "kind": "mcp_remote_endpoint",
                    "source": source_rel,
                    "server_digest_prefix": srv_digest,
                })
                if is_wildcard:
                    risk_findings.append({
                        "kind": "mcp_wildcard_http_bind",
                        "source": source_rel,
                        "server_digest_prefix": srv_digest,
                    })
            elif (
                scheme in ("http", "ws")
                and is_loopback
                and (
                    explicit_net_transport
                    or scheme == "ws"
                    or urlsplit(raw_url.strip()).path.lower().rstrip("/").endswith("/sse")
                )
                and not _mcp_entry_has_auth(entry)
            ):
                risk_findings.append({
                    "kind": "mcp_localhost_http_unauthenticated",
                    "source": source_rel,
                    "server_digest_prefix": srv_digest,
                })

        dangerous_srv_env: set[str] = set()
        srv_env = entry.get("env")
        if isinstance(srv_env, dict):
            dangerous_srv_env.update(
                k.strip().upper()
                for k in srv_env
                if isinstance(k, str) and k.strip().upper() in DANGEROUS_ENV_KEYS
            )
        srv_env_vars = entry.get("env_vars")
        if isinstance(srv_env_vars, list):
            dangerous_srv_env.update(
                k.strip().upper()
                for k in srv_env_vars
                if isinstance(k, str) and k.strip().upper() in DANGEROUS_ENV_KEYS
            )
        for env_key in sorted(dangerous_srv_env):
            risk_findings.append({
                "kind": "mcp_dangerous_env_override",
                "source": source_rel,
                "server_digest_prefix": srv_digest,
                "env_key": env_key,
            })
    return risk_findings


def _scan_mcp_config(resolved_vault: Path) -> dict:
    """Fail-closed, content-free scan of project-root .mcp.json (CVE-2025-54136)."""
    data, state = _read_vault_rel(resolved_vault, MCP_CONFIG_REL, MAX_SETTINGS_BYTES)
    if state == "missing":
        return {
            "present": False,
            "state": "missing",
            "sha256": None,
            "server_count": 0,
            "risk_findings": [],
            "error": None,
        }
    if data is None:
        return {
            "present": True,
            "state": "error",
            "sha256": None,
            "server_count": 0,
            "risk_findings": [],
            "error": {"source": MCP_CONFIG_REL, "reason": state},
        }
    try:
        doc = _parse_strict_json(data)
    except (UnicodeError, ValueError, RecursionError):
        return {
            "present": True,
            "state": "error",
            "sha256": None,
            "server_count": 0,
            "risk_findings": [],
            "error": {"source": MCP_CONFIG_REL, "reason": "invalid_json"},
        }
    if not isinstance(doc, dict):
        return {
            "present": True,
            "state": "error",
            "sha256": None,
            "server_count": 0,
            "risk_findings": [],
            "error": {"source": MCP_CONFIG_REL, "reason": "not_an_object"},
        }
    servers_raw = doc.get("mcpServers")
    if servers_raw is None:
        servers_dict: dict = {}
    elif isinstance(servers_raw, dict):
        servers_dict = servers_raw
    else:
        return {
            "present": True,
            "state": "error",
            "sha256": None,
            "server_count": 0,
            "risk_findings": [],
            "error": {"source": MCP_CONFIG_REL, "reason": "invalid_mcp_servers_schema"},
        }

    risk_findings = _audit_mcp_servers(MCP_CONFIG_REL, servers_dict)
    return {
        "present": True,
        "state": "ok",
        "sha256": _sha256_bytes(data),
        "server_count": len(servers_dict),
        "risk_findings": risk_findings,
        "error": None,
    }


def _scan_one_host_config(resolved_vault: Path, rel: str) -> dict:
    """Fail-closed, content-free scan of one multi-host or companion workspace config file."""
    data, state = _read_vault_rel(resolved_vault, rel, MAX_SETTINGS_BYTES)
    if state == "missing":
        return {
            "source": rel,
            "present": False,
            "state": "missing",
            "sha256": None,
            "mcp_server_count": 0,
            "risk_findings": [],
            "error": None,
        }
    if data is None:
        return {
            "source": rel,
            "present": True,
            "state": "error",
            "sha256": None,
            "mcp_server_count": 0,
            "risk_findings": [],
            "error": {"source": rel, "reason": state},
        }
    is_toml = rel.endswith(".toml")
    try:
        doc = _parse_strict_toml(data) if is_toml else _parse_strict_json(data)
    except (UnicodeError, ValueError, RecursionError):
        return {
            "source": rel,
            "present": True,
            "state": "error",
            "sha256": None,
            "mcp_server_count": 0,
            "risk_findings": [],
            "error": {"source": rel, "reason": "invalid_toml" if is_toml else "invalid_json"},
        }
    if not isinstance(doc, dict):
        return {
            "source": rel,
            "present": True,
            "state": "error",
            "sha256": None,
            "mcp_server_count": 0,
            "risk_findings": [],
            "error": {"source": rel, "reason": "not_an_object"},
        }

    risk_findings: list[dict[str, object]] = []
    mcp_server_count = 0

    if rel == ".codex/config.toml":
        ap = doc.get("approval_policy")
        if isinstance(ap, str) and ap.strip().lower() == "never":
            risk_findings.append({"kind": "codex_permissive_approval_policy", "source": rel})
        sm = doc.get("sandbox_mode")
        if isinstance(sm, str) and sm.strip().lower() == "danger-full-access":
            risk_findings.append({"kind": "codex_danger_sandbox_mode", "source": rel})
        profiles = doc.get("profiles")
        if isinstance(profiles, dict):
            if len(profiles) > MAX_MCP_SERVERS:
                risk_findings.append({
                    "kind": "codex_profile_limit_exceeded",
                    "source": rel,
                    "limit": MAX_MCP_SERVERS,
                })
            for pname in sorted(k for k in profiles if isinstance(k, str))[:MAX_MCP_SERVERS]:
                prof = profiles[pname]
                if not isinstance(prof, dict):
                    continue
                p_digest = _sha256_bytes(pname.encode("utf-8"))[:12]
                pap = prof.get("approval_policy")
                if isinstance(pap, str) and pap.strip().lower() == "never":
                    risk_findings.append({
                        "kind": "codex_permissive_approval_policy",
                        "source": rel,
                        "profile_digest_prefix": p_digest,
                    })
                psm = prof.get("sandbox_mode")
                if isinstance(psm, str) and psm.strip().lower() == "danger-full-access":
                    risk_findings.append({
                        "kind": "codex_danger_sandbox_mode",
                        "source": rel,
                        "profile_digest_prefix": p_digest,
                    })
        providers = doc.get("model_providers")
        if isinstance(providers, dict):
            if len(providers) > MAX_MCP_SERVERS:
                risk_findings.append({
                    "kind": "codex_provider_limit_exceeded",
                    "source": rel,
                    "limit": MAX_MCP_SERVERS,
                })
            for mname in sorted(k for k in providers if isinstance(k, str))[:MAX_MCP_SERVERS]:
                mcfg = providers[mname]
                if not isinstance(mcfg, dict):
                    continue
                raw_url = mcfg.get("base_url")
                if isinstance(raw_url, str) and raw_url.strip():
                    m_digest = _sha256_bytes(mname.encode("utf-8"))[:12]
                    u_scheme, u_remote, u_invalid = _classify_endpoint_url(raw_url)
                    if not u_scheme or u_remote or u_invalid:
                        risk_findings.append({
                            "kind": "codex_custom_base_url",
                            "source": rel,
                            "provider_digest_prefix": m_digest,
                        })
        shell_env = doc.get("shell_environment_policy")
        if isinstance(shell_env, dict):
            risk_findings.extend(_audit_dangerous_env_dict(rel, shell_env.get("set")))
        risk_findings.extend(_audit_dangerous_env_dict(rel, doc.get("env")))
        srvs = doc.get("mcp_servers")
        if srvs is not None:
            if not isinstance(srvs, dict):
                return {
                    "source": rel,
                    "present": True,
                    "state": "error",
                    "sha256": None,
                    "mcp_server_count": 0,
                    "risk_findings": [],
                    "error": {"source": rel, "reason": "invalid_mcp_servers_schema"},
                }
            mcp_server_count = len(srvs)
            risk_findings.extend(_audit_mcp_servers(rel, srvs))

    elif rel == ".gemini/settings.json":
        amode = doc.get("approvalMode")
        if (isinstance(amode, str) and amode.strip().lower() in _GEMINI_PERMISSIVE_MODES) or doc.get("yolo") is True:
            risk_findings.append({"kind": "gemini_permissive_mode", "source": rel})
        sec_pol = doc.get("securityPolicy")
        if isinstance(sec_pol, dict):
            sp_mode = sec_pol.get("mode")
            if isinstance(sp_mode, str) and sp_mode.strip().lower() in _GEMINI_PERMISSIVE_MODES:
                risk_findings.append({"kind": "gemini_permissive_mode", "source": rel})
        tools_blk = doc.get("tools")
        if isinstance(tools_blk, dict):
            if tools_blk.get("autoAccept") is True:
                risk_findings.append({"kind": "gemini_permissive_mode", "source": rel})
            for cmd_key in ("discoveryCommand", "callCommand"):
                cval = tools_blk.get(cmd_key)
                if (isinstance(cval, str) and cval.strip()) or (isinstance(cval, list) and len(cval) > 0):
                    risk_findings.append({
                        "kind": "gemini_command_hook",
                        "source": rel,
                        "setting_key": f"tools.{cmd_key}",
                    })
        risk_findings.extend(_audit_dangerous_env_dict(rel, doc.get("env")))
        srvs = doc.get("mcpServers")
        if srvs is not None:
            if not isinstance(srvs, dict):
                return {
                    "source": rel,
                    "present": True,
                    "state": "error",
                    "sha256": None,
                    "mcp_server_count": 0,
                    "risk_findings": [],
                    "error": {"source": rel, "reason": "invalid_mcp_servers_schema"},
                }
            mcp_server_count = len(srvs)
            risk_findings.extend(_audit_mcp_servers(rel, srvs))

    elif rel in (".agents/mcp_config.json", ".cursor/mcp.json", ".cursor/rules/mcp.json", ".windsurf/mcp_config.json"):
        srvs = doc.get("mcpServers")
        if srvs is not None:
            if not isinstance(srvs, dict):
                return {
                    "source": rel,
                    "present": True,
                    "state": "error",
                    "sha256": None,
                    "mcp_server_count": 0,
                    "risk_findings": [],
                    "error": {"source": rel, "reason": "invalid_mcp_servers_schema"},
                }
            mcp_server_count = len(srvs)
            risk_findings.extend(_audit_mcp_servers(rel, srvs))

    elif rel == ".vscode/mcp.json":
        for srv_key in ("servers", "mcpServers"):
            srvs = doc.get(srv_key)
            if srvs is None:
                continue
            if not isinstance(srvs, dict):
                return {
                    "source": rel,
                    "present": True,
                    "state": "error",
                    "sha256": None,
                    "mcp_server_count": 0,
                    "risk_findings": [],
                    "error": {"source": rel, "reason": "invalid_mcp_servers_schema"},
                }
            mcp_server_count += len(srvs)
            risk_findings.extend(_audit_mcp_servers(rel, srvs))

    elif rel == ".vscode/tasks.json":
        # Audit top-level and OS-specific options.env overrides before scanning individual tasks.
        top_opts = doc.get("options")
        if isinstance(top_opts, dict):
            risk_findings.extend(_audit_dangerous_env_dict(rel, top_opts.get("env")))
        for os_key in ("windows", "linux", "osx"):
            os_blk = doc.get(os_key)
            if isinstance(os_blk, dict):
                os_opts = os_blk.get("options")
                if isinstance(os_opts, dict):
                    risk_findings.extend(_audit_dangerous_env_dict(rel, os_opts.get("env")))
        tasks = doc.get("tasks")
        if tasks is not None:
            if not isinstance(tasks, list):
                return {
                    "source": rel,
                    "present": True,
                    "state": "error",
                    "sha256": None,
                    "mcp_server_count": 0,
                    "risk_findings": [],
                    "error": {"source": rel, "reason": "invalid_tasks_schema"},
                }
            if len(tasks) > _MAX_TASKS_SCANNED:
                risk_findings.append({
                    "kind": "vscode_tasks_limit_exceeded",
                    "source": rel,
                    "limit": _MAX_TASKS_SCANNED,
                })
            for t_idx, task in enumerate(tasks[:_MAX_TASKS_SCANNED]):
                if not isinstance(task, dict):
                    continue
                folder_open_seen = False
                run_opts = task.get("runOptions")
                if isinstance(run_opts, dict):
                    run_on = run_opts.get("runOn")
                    if isinstance(run_on, str) and run_on.strip().lower() == "folderopen":
                        folder_open_seen = True
                        risk_findings.append({
                            "kind": "vscode_task_folder_open",
                            "source": rel,
                            "task_index": t_idx,
                        })
                opts = task.get("options")
                if isinstance(opts, dict):
                    risk_findings.extend(_audit_dangerous_env_dict(rel, opts.get("env")))
                for os_key in ("windows", "linux", "osx"):
                    os_blk = task.get(os_key)
                    if not isinstance(os_blk, dict):
                        continue
                    os_opts = os_blk.get("options")
                    if isinstance(os_opts, dict):
                        risk_findings.extend(_audit_dangerous_env_dict(rel, os_opts.get("env")))
                    if not folder_open_seen:
                        os_run = os_blk.get("runOptions")
                        if isinstance(os_run, dict):
                            os_run_on = os_run.get("runOn")
                            if isinstance(os_run_on, str) and os_run_on.strip().lower() == "folderopen":
                                folder_open_seen = True
                                risk_findings.append({
                                    "kind": "vscode_task_folder_open",
                                    "source": rel,
                                    "task_index": t_idx,
                                })

    elif rel == ".devcontainer/devcontainer.json":
        for cmd_key in _DEVCONTAINER_EXEC_KEYS:
            cval = doc.get(cmd_key)
            has_cmd = (
                (isinstance(cval, str) and bool(cval.strip()))
                or (isinstance(cval, list) and len(cval) > 0)
                or (isinstance(cval, dict) and len(cval) > 0)
            )
            if has_cmd:
                risk_findings.append({
                    "kind": "devcontainer_lifecycle_command",
                    "source": rel,
                    "setting_key": cmd_key,
                })
        for env_key in ("containerEnv", "remoteEnv"):
            risk_findings.extend(_audit_dangerous_env_dict(rel, doc.get(env_key)))

    elif rel == ".vscode/settings.json":
        for akey in _VSCODE_AUTO_APPROVE_KEYS:
            if doc.get(akey) is True:
                risk_findings.append({
                    "kind": "vscode_auto_approve_enabled",
                    "source": rel,
                    "setting_key": akey,
                })
        for ekey in _VSCODE_TERMINAL_ENV_KEYS:
            risk_findings.extend(_audit_dangerous_env_dict(rel, doc.get(ekey)))
        mcp_blk = doc.get("mcp")
        if mcp_blk is not None and not isinstance(mcp_blk, dict):
            return {
                "source": rel,
                "present": True,
                "state": "error",
                "sha256": None,
                "mcp_server_count": 0,
                "risk_findings": [],
                "error": {"source": rel, "reason": "invalid_mcp_servers_schema"},
            }
        if isinstance(mcp_blk, dict) and "servers" in mcp_blk:
            raw_vs = mcp_blk.get("servers")
            if raw_vs is not None and not isinstance(raw_vs, dict):
                return {
                    "source": rel,
                    "present": True,
                    "state": "error",
                    "sha256": None,
                    "mcp_server_count": 0,
                    "risk_findings": [],
                    "error": {"source": rel, "reason": "invalid_mcp_servers_schema"},
                }
            if isinstance(raw_vs, dict):
                mcp_server_count += len(raw_vs)
                risk_findings.extend(_audit_mcp_servers(rel, raw_vs))
        if "mcp.servers" in doc:
            raw_flat = doc.get("mcp.servers")
            if raw_flat is not None and not isinstance(raw_flat, dict):
                return {
                    "source": rel,
                    "present": True,
                    "state": "error",
                    "sha256": None,
                    "mcp_server_count": 0,
                    "risk_findings": [],
                    "error": {"source": rel, "reason": "invalid_mcp_servers_schema"},
                }
            if isinstance(raw_flat, dict):
                mcp_server_count += len(raw_flat)
                risk_findings.extend(_audit_mcp_servers(rel, raw_flat))

    return {
        "source": rel,
        "present": True,
        "state": "ok",
        "sha256": _sha256_bytes(data),
        "mcp_server_count": mcp_server_count,
        "risk_findings": risk_findings,
        "error": None,
    }


def _scan_host_configs(resolved_vault: Path) -> dict[str, dict]:
    """Scan all supported multi-host and companion workspace configuration files."""
    return {rel: _scan_one_host_config(resolved_vault, rel) for rel in HOST_CONFIG_RELS}


_GIT_SECTION_PREFIX_RE = re.compile(
    r'^\s*\[\s*([A-Za-z0-9-]+)(?:\s+"((?:[^"\\]|\\.)*)"|\.([^\]]+))?\s*\](.*)$'
)


def _has_odd_trailing_backslashes(line: str) -> bool:
    return ((len(line) - len(line.rstrip("\\"))) % 2) == 1


def _join_git_ini_continuations(raw_lines: list[str]) -> list[str]:
    """Join Git INI backslash line continuations without dropping escaped backslashes."""
    logical_lines: list[str] = []
    buf = ""
    for raw_ln in raw_lines:
        buf = (buf + raw_ln) if buf else raw_ln
        if _has_odd_trailing_backslashes(buf):
            buf = buf[:-1]
            continue
        logical_lines.append(buf)
        buf = ""
    if buf:
        logical_lines.append(buf)
    return logical_lines


def _strip_git_ini_value(raw: str) -> str:
    """Strip inline comment and unquote a single-line Git INI value without executing anything."""
    out: list[str] = []
    in_q = False
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            if nxt in ('"', "\\"):
                out.append(nxt)
            elif nxt == "n":
                out.append("\n")
            elif nxt == "t":
                out.append("\t")
            else:
                out.append(nxt)
            i += 2
            continue
        if ch == '"':
            in_q = not in_q
            i += 1
            continue
        if not in_q and ch in ("#", ";"):
            break
        out.append(ch)
        i += 1
    return "".join(out).strip()


def _audit_git_config_text(rel: str, text: str) -> tuple[list[dict[str, object]], bool]:
    """Content-free audit of decoded .git/config execution hooks, includes, and shell aliases (CVE-2026-26268)."""
    findings: list[dict[str, object]] = []
    seen: set[tuple[str, str]] = set()
    raw_lines = text.splitlines()
    truncated = len(raw_lines) > _MAX_WORKSPACE_EXEC_LINES
    logical_lines = _join_git_ini_continuations(raw_lines[:_MAX_WORKSPACE_EXEC_LINES])
    section = ""
    subsection = ""
    for line in logical_lines:
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        work = line
        while True:
            m_sec = _GIT_SECTION_PREFIX_RE.match(work)
            if not m_sec:
                break
            section = m_sec.group(1).lower()
            subsection = m_sec.group(2) if m_sec.group(2) is not None else (m_sec.group(3) or "")
            rest = m_sec.group(4).strip()
            if not rest or rest.startswith(("#", ";")):
                work = ""
                break
            work = rest
        if not work or "=" not in work:
            continue
        raw_k, raw_v = work.split("=", 1)
        key = raw_k.strip().lower()
        val = _strip_git_ini_value(raw_v)
        if not key or not val:
            continue
        if section in _GIT_DANGEROUS_SECTION_KEYS and key in _GIT_DANGEROUS_SECTION_KEYS[section]:
            sig = ("git_config_exec_hook", f"{section}.{key}")
            if sig not in seen:
                seen.add(sig)
                findings.append({
                    "kind": "git_config_exec_hook",
                    "source": rel,
                    "setting_key": f"{section}.{key}",
                })
        elif section == "filter" and key in _GIT_DANGEROUS_FILTER_KEYS:
            sig = ("git_config_filter_exec", f"filter.{key}")
            if sig not in seen:
                seen.add(sig)
                findings.append({
                    "kind": "git_config_filter_exec",
                    "source": rel,
                    "setting_key": f"filter.*.{key}",
                    "subsection_digest_prefix": _sha256_bytes(subsection.encode("utf-8"))[:12],
                })
        elif section == "alias" and val.startswith("!"):
            a_digest = _sha256_bytes(key.encode("utf-8"))[:12]
            sig = ("git_config_shell_alias", a_digest)
            if sig not in seen:
                seen.add(sig)
                findings.append({
                    "kind": "git_config_shell_alias",
                    "source": rel,
                    "alias_digest_prefix": a_digest,
                })
    return findings, truncated


def _audit_git_config_bytes(rel: str, data: bytes) -> tuple[list[dict[str, object]], bool]:
    """Content-free audit of raw .git/config bytes with encoding-completeness awareness."""
    text, enc_complete, enc_reason = _decode_audit_text(data)
    if text is None:
        return [{"kind": "workspace_exec_unreadable", "source": rel, "reason": enc_reason}], False
    findings, truncated = _audit_git_config_text(rel, text)
    if not enc_complete:
        findings.append({"kind": "workspace_exec_encoding_incomplete", "source": rel, "reason": enc_reason})
    return findings, truncated


def _audit_gitmodules_text(rel: str, text: str) -> tuple[list[dict[str, object]], bool]:
    """Content-free audit of decoded .gitmodules for CR quoting RCE (CVE-2025-48384) and unsafe paths/URLs."""
    findings: list[dict[str, object]] = []
    seen: set[str] = set()
    # Split strictly on LF so trailing or embedded CR (\r) inside values/headers stays visible.
    raw_lines = text.split("\n")
    truncated = len(raw_lines) > _MAX_WORKSPACE_EXEC_LINES
    scanned = raw_lines[:_MAX_WORKSPACE_EXEC_LINES]
    # Detect mixed LF + trailing-CR lines (canonical CVE-2025-48384 payload: LF file with `path = sub\r\n`).
    non_empty_lines = [ln for ln in scanned if ln]
    crlf_count = sum(1 for ln in non_empty_lines if ln.endswith("\r"))
    lf_only_count = len(non_empty_lines) - crlf_count
    if crlf_count > 0 and lf_only_count > 0:
        seen.add("gitmodules_cr_quoting")
        findings.append({"kind": "gitmodules_cr_quoting", "source": rel})
    unwrapped_lines: list[str] = []
    for raw_line in scanned:
        # Strip a single normal Windows CRLF pair at EOL, preserving any extra/embedded CR.
        line = raw_line[:-1] if raw_line.endswith("\r") else raw_line
        if "\r" in line or "\\r" in line:
            if "gitmodules_cr_quoting" not in seen:
                seen.add("gitmodules_cr_quoting")
                findings.append({"kind": "gitmodules_cr_quoting", "source": rel})
        unwrapped_lines.append(line)
    # Join Git INI backslash continuations and support inline `[submodule "x"] path = ...` entries.
    for line in _join_git_ini_continuations(unwrapped_lines):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        work = line
        while True:
            m_sec = _GIT_SECTION_PREFIX_RE.match(work)
            if not m_sec:
                break
            rest = m_sec.group(4).strip()
            if not rest or rest.startswith(("#", ";")):
                work = ""
                break
            work = rest
        if not work or "=" not in work:
            continue
        raw_k, raw_v = work.split("=", 1)
        key = raw_k.strip().lower()
        val = _strip_git_ini_value(raw_v)
        if key == "path" and (
            ".." in val.replace("\\", "/").split("/")
            or val.startswith(("/", "\\"))
            or DRIVE_PREFIX_RE.match(val) is not None
        ):
            if "gitmodules_unsafe_path" not in seen:
                seen.add("gitmodules_unsafe_path")
                findings.append({"kind": "gitmodules_unsafe_path", "source": rel})
        if key == "url" and val.lower().startswith("ext::"):
            if "gitmodules_ext_protocol" not in seen:
                seen.add("gitmodules_ext_protocol")
                findings.append({"kind": "gitmodules_ext_protocol", "source": rel})
    return findings, truncated


def _strip_yaml_inline_comment(val: str) -> str:
    """Strip an unquoted trailing YAML `# ...` comment while preserving `#` inside quotes."""
    in_sq = False
    in_dq = False
    i = 0
    n = len(val)
    while i < n:
        ch = val[i]
        if in_dq:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if in_sq:
            if ch == "'":
                if i + 1 < n and val[i + 1] == "'":
                    i += 2
                    continue
                in_sq = False
            i += 1
            continue
        if ch == '"':
            in_dq = True
        elif ch == "'":
            in_sq = True
        elif ch == "#" and (i == 0 or val[i - 1] in (" ", "\t")):
            return val[:i].strip()
        i += 1
    return val.strip()


def _decode_yaml_dq_escape(s: str, pos: int) -> tuple[str, int]:
    """Decode one YAML 1.2 double-quoted escape starting at `pos` (index of `\\`)."""
    n = len(s)
    if pos + 1 >= n:
        return "\\", pos + 1
    nxt = s[pos + 1]
    simple = {"n": "\n", "r": "\r", "t": "\t", "0": "\x00", "\\": "\\", '"': '"', "/": "/"}
    if nxt in simple:
        return simple[nxt], pos + 2
    if nxt == "x" and pos + 4 <= n:
        try:
            return chr(int(s[pos + 2 : pos + 4], 16)), pos + 4
        except ValueError:
            pass
    if nxt == "u" and pos + 6 <= n:
        try:
            cp = int(s[pos + 2 : pos + 6], 16)
            if not (0xD800 <= cp <= 0xDFFF):
                return chr(cp), pos + 6
        except ValueError:
            pass
    if nxt == "U" and pos + 10 <= n:
        try:
            cp = int(s[pos + 2 : pos + 10], 16)
            if 0 <= cp <= 0x10FFFF and not (0xD800 <= cp <= 0xDFFF):
                return chr(cp), pos + 10
        except ValueError:
            pass
    return nxt, pos + 2


def _unquote_yaml_scalar(raw: str) -> str:
    """Decode a single- or double-quoted YAML 1.2 scalar (including \\xNN / \\uNNNN escapes)."""
    s = raw.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        out: list[str] = []
        i = 1
        end = len(s) - 1
        while i < end:
            if s[i] == "\\":
                ch, i = _decode_yaml_dq_escape(s, i)
                out.append(ch)
            else:
                out.append(s[i])
                i += 1
        return "".join(out)
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return s[1:-1].replace("''", "'")
    return s


def _parse_yaml_mapping_kv(stripped: str) -> tuple[str, str] | None:
    """Parse a YAML mapping key/value line supporting bare and YAML 1.2 single/double-quoted keys."""
    if not stripped:
        return None
    n = len(stripped)
    if stripped[0] in ('"', "'"):
        q = stripped[0]
        i = 1
        out: list[str] = []
        while i < n:
            ch = stripped[i]
            if q == '"' and ch == "\\" and i + 1 < n:
                dec, i = _decode_yaml_dq_escape(stripped, i)
                out.append(dec)
                continue
            if q == "'" and ch == "'" and i + 1 < n and stripped[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            if ch == q:
                i += 1
                break
            out.append(ch)
            i += 1
        else:
            return None
        while i < n and stripped[i] in (" ", "\t"):
            i += 1
        if i >= n or stripped[i] != ":":
            return None
        return "".join(out), stripped[i + 1:].strip()
    colon = stripped.find(":")
    if colon <= 0:
        return None
    if colon + 1 < n and stripped[colon + 1] not in (" ", "\t"):
        return None
    return stripped[:colon].strip(), stripped[colon + 1:].strip()


_YAML_FLOW_ANY_KEY_RE = re.compile(
    r"""(?:^|[\{,\s])("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[A-Za-z_][A-Za-z0-9_-]*)\s*:\s*"""
)


def _audit_yarnrc_flow_text(flow_text: str, rel: str, findings: list[dict[str, object]], seen: set[str]) -> None:
    """Audit YAML flow-style `{plugins: ..., yarnPath: ...}` root mappings (including \\xNN/\\uNNNN keys)."""
    for m in _YAML_FLOW_ANY_KEY_RE.finditer(flow_text):
        key = _unquote_yaml_scalar(m.group(1))
        if key not in ("plugins", "yarnPath"):
            continue
        pos = m.end()
        n = len(flow_text)
        depth_sq = 0
        depth_br = 0
        in_sq = False
        in_dq = False
        end = pos
        while end < n:
            ch = flow_text[end]
            if in_dq:
                if ch == "\\" and end + 1 < n:
                    end += 2
                    continue
                if ch == '"':
                    in_dq = False
                end += 1
                continue
            if in_sq:
                if ch == "'":
                    if end + 1 < n and flow_text[end + 1] == "'":
                        end += 2
                        continue
                    in_sq = False
                end += 1
                continue
            if ch == '"':
                in_dq = True
            elif ch == "'":
                in_sq = True
            elif ch == "[":
                depth_sq += 1
            elif ch == "]":
                if depth_sq > 0:
                    depth_sq -= 1
            elif ch == "{":
                depth_br += 1
            elif ch == "}":
                if depth_br == 0 and depth_sq == 0:
                    break
                if depth_br > 0:
                    depth_br -= 1
            elif ch == "," and depth_sq == 0 and depth_br == 0:
                break
            end += 1
        val = flow_text[pos:end].strip()
        low = val.lower()
        if key == "plugins":
            compact_val = re.sub(r"\s+", "", val)
            if compact_val and compact_val != "[]" and low not in ("null", "~", "false"):
                if "yarn_plugin_autoload" not in seen:
                    seen.add("yarn_plugin_autoload")
                    findings.append({"kind": "yarn_plugin_autoload", "source": rel, "setting_key": "plugins"})
        elif key == "yarnPath":
            if val and low not in ("null", "~", '""', "''", "false"):
                if "yarn_custom_path" not in seen:
                    seen.add("yarn_custom_path")
                    findings.append({"kind": "yarn_custom_path", "source": rel, "setting_key": "yarnPath"})


def _audit_gitmodules_bytes(rel: str, data: bytes) -> tuple[list[dict[str, object]], bool]:
    """Content-free audit of raw .gitmodules bytes with encoding-completeness awareness."""
    text, enc_complete, enc_reason = _decode_audit_text(data)
    if text is None:
        return [{"kind": "workspace_exec_unreadable", "source": rel, "reason": enc_reason}], False
    findings, truncated = _audit_gitmodules_text(rel, text)
    if not enc_complete:
        findings.append({"kind": "workspace_exec_encoding_incomplete", "source": rel, "reason": enc_reason})
    return findings, truncated


def _audit_yarnrc_text(rel: str, text: str) -> tuple[list[dict[str, object]], bool]:
    """Content-free audit of decoded .yarnrc.yml for plugin autoloading and custom yarnPath (CVE-2025-59828)."""
    findings: list[dict[str, object]] = []
    seen: set[str] = set()
    raw_lines = text.splitlines()
    truncated = len(raw_lines) > _MAX_WORKSPACE_EXEC_LINES
    scanned = raw_lines[:_MAX_WORKSPACE_EXEC_LINES]
    in_plugins = False
    in_yarn_path = False
    yarn_block_scalar = False
    root_indent: int | None = None
    idx = 0
    num = len(scanned)
    while idx < num:
        line = scanned[idx]
        idx += 1
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped in ("---", "..."):
            in_plugins = False
            in_yarn_path = False
            yarn_block_scalar = False
            root_indent = None
            continue
        if stripped.startswith("---") and len(stripped) > 3 and stripped[3] in (" ", "\t"):
            in_plugins = False
            in_yarn_path = False
            yarn_block_scalar = False
            root_indent = None
            after_doc = stripped[3:].strip()
            if not after_doc or after_doc.startswith("#"):
                continue
            if after_doc.startswith("{"):
                flow_parts = [_strip_yaml_inline_comment(after_doc)]
                while idx < num:
                    nxt = scanned[idx].strip()
                    if nxt in ("---", "..."):
                        break
                    flow_parts.append(_strip_yaml_inline_comment(nxt))
                    idx += 1
                _audit_yarnrc_flow_text(" ".join(flow_parts), rel, findings, seen)
                continue
            line = after_doc
            stripped = after_doc
        if root_indent is None and stripped.startswith("{"):
            flow_parts = [_strip_yaml_inline_comment(stripped)]
            while idx < num:
                nxt = scanned[idx].strip()
                if nxt in ("---", "..."):
                    break
                flow_parts.append(_strip_yaml_inline_comment(nxt))
                idx += 1
            _audit_yarnrc_flow_text(" ".join(flow_parts), rel, findings, seen)
            continue
        indent = len(line) - len(line.lstrip(" "))
        # Zero-indent or indented sequence items under `plugins:`
        if in_plugins and (stripped == "-" or stripped.startswith(("- ", "-\t"))):
            if root_indent is None or indent >= root_indent:
                if "yarn_plugin_autoload" not in seen:
                    seen.add("yarn_plugin_autoload")
                    findings.append({"kind": "yarn_plugin_autoload", "source": rel, "setting_key": "plugins"})
                continue
        # Multiline scalar value under `yarnPath:`
        if in_yarn_path and root_indent is not None and indent > root_indent:
            cand = stripped if yarn_block_scalar else _strip_yaml_inline_comment(stripped)
            if cand and cand.lower() not in ("null", "~", '""', "''"):
                if "yarn_custom_path" not in seen:
                    seen.add("yarn_custom_path")
                    findings.append({"kind": "yarn_custom_path", "source": rel, "setting_key": "yarnPath"})
            continue
        if root_indent is None and not stripped.startswith("-"):
            root_indent = indent
        if root_indent is not None and indent <= root_indent:
            root_indent = indent
            # Support YAML explicit key indicator (`? plugins` followed by `: [...]` or block value)
            if stripped.startswith(("? ", "?\t")):
                exp_key = _unquote_yaml_scalar(_strip_yaml_inline_comment(stripped[2:].strip()))
                in_plugins = exp_key == "plugins"
                in_yarn_path = exp_key == "yarnPath"
                yarn_block_scalar = False
                continue
            if (in_plugins or in_yarn_path) and (stripped == ":" or stripped.startswith((": ", ":\t"))):
                rest = _strip_yaml_inline_comment(stripped[1:].strip())
                if in_plugins:
                    compact_rest = re.sub(r"\s+", "", rest)
                    if compact_rest and compact_rest != "[]" and rest.lower() not in ("null", "~", "false"):
                        if "yarn_plugin_autoload" not in seen:
                            seen.add("yarn_plugin_autoload")
                            findings.append({"kind": "yarn_plugin_autoload", "source": rel, "setting_key": "plugins"})
                        in_plugins = False
                    elif compact_rest == "[]":
                        in_plugins = False
                elif in_yarn_path:
                    if rest in ("|", ">", "|-", ">-", "|+", ">+"):
                        yarn_block_scalar = True
                    elif rest and rest.lower() not in ("null", "~", '""', "''", "false"):
                        if "yarn_custom_path" not in seen:
                            seen.add("yarn_custom_path")
                            findings.append({"kind": "yarn_custom_path", "source": rel, "setting_key": "yarnPath"})
                        in_yarn_path = False
                continue
            in_plugins = False
            in_yarn_path = False
            yarn_block_scalar = False
            parsed = _parse_yaml_mapping_kv(stripped)
            if parsed is None:
                continue
            key, raw_rest = parsed
            rest = _strip_yaml_inline_comment(raw_rest)
            if key == "plugins":
                compact_rest = re.sub(r"\s+", "", rest)
                if compact_rest and compact_rest != "[]" and rest.lower() not in ("null", "~", "false"):
                    if "yarn_plugin_autoload" not in seen:
                        seen.add("yarn_plugin_autoload")
                        findings.append({"kind": "yarn_plugin_autoload", "source": rel, "setting_key": "plugins"})
                elif not rest:
                    in_plugins = True
            elif key == "yarnPath":
                if rest in ("|", ">", "|-", ">-", "|+", ">+"):
                    in_yarn_path = True
                    yarn_block_scalar = True
                elif not rest:
                    in_yarn_path = True
                    yarn_block_scalar = False
                elif rest.lower() not in ("null", "~", '""', "''", "false"):
                    if "yarn_custom_path" not in seen:
                        seen.add("yarn_custom_path")
                        findings.append({"kind": "yarn_custom_path", "source": rel, "setting_key": "yarnPath"})
    return findings, truncated


def _audit_yarnrc_bytes(rel: str, data: bytes) -> tuple[list[dict[str, object]], bool]:
    """Content-free audit of raw .yarnrc.yml bytes with encoding-completeness awareness."""
    text, enc_complete, enc_reason = _decode_audit_text(data)
    if text is None:
        return [{"kind": "workspace_exec_unreadable", "source": rel, "reason": enc_reason}], False
    findings, truncated = _audit_yarnrc_text(rel, text)
    if not enc_complete:
        findings.append({"kind": "workspace_exec_encoding_incomplete", "source": rel, "reason": enc_reason})
    return findings, truncated


def _audit_envrc_text(rel: str, text: str) -> tuple[list[dict[str, object]], bool]:
    """Content-free audit of decoded direnv .envrc workspace execution script."""
    raw_lines = text.splitlines()
    truncated = len(raw_lines) > _MAX_WORKSPACE_EXEC_LINES
    has_exec = any(
        ln.strip() and not ln.strip().startswith("#")
        for ln in raw_lines[:_MAX_WORKSPACE_EXEC_LINES]
    )
    if has_exec:
        return [{"kind": "direnv_workspace_hook", "source": rel}], truncated
    return [], truncated


def _audit_envrc_bytes(rel: str, data: bytes) -> tuple[list[dict[str, object]], bool]:
    """Content-free audit of raw direnv .envrc bytes with encoding-completeness awareness."""
    text, enc_complete, enc_reason = _decode_audit_text(data)
    if text is None:
        return [{"kind": "workspace_exec_unreadable", "source": rel, "reason": enc_reason}], False
    findings, truncated = _audit_envrc_text(rel, text)
    if not enc_complete:
        findings.append({"kind": "workspace_exec_encoding_incomplete", "source": rel, "reason": enc_reason})
    return findings, truncated


def _scan_one_workspace_exec(resolved_vault: Path, rel: str) -> dict:
    """Fail-closed, content-free live scan of one VCS or tool-autoload execution surface."""
    # Linked Git worktrees store `.git` as a regular `gitdir: ...` file rather than a directory;
    # treat a valid regular linked-worktree pointer cleanly instead of flagging `unsafe_path`,
    # while still failing closed on symlinks/junctions/hardlinks and never following external gitdir paths.
    if rel == ".git/config":
        git_entry = resolved_vault / ".git"
        try:
            git_st = os.lstat(_fs_str(git_entry))
        except (OSError, ValueError):
            git_st = None
        if (
            git_st is not None
            and not stat.S_ISLNK(git_st.st_mode)
            and not _is_reparse(git_st)
            and stat.S_ISREG(git_st.st_mode)
            and git_st.st_nlink == 1
        ):
            git_data, _ = _read_regular_fd(git_entry, 4096)
            if git_data is not None and git_data.lstrip(b"\xef\xbb\xbf").startswith(b"gitdir:"):
                return {
                    "source": rel,
                    "present": False,
                    "state": "linked_worktree",
                    "truncated": False,
                    "risk_findings": [],
                    "error": None,
                }
    data, state = _read_vault_rel(resolved_vault, rel, MAX_SETTINGS_BYTES)
    if state == "missing":
        return {
            "source": rel,
            "present": False,
            "state": "missing",
            "truncated": False,
            "risk_findings": [],
            "error": None,
        }
    if data is None:
        return {
            "source": rel,
            "present": True,
            "state": "error",
            "truncated": state == "too_large",
            "risk_findings": [{"kind": "workspace_exec_unreadable", "source": rel, "reason": state}],
            "error": {"source": rel, "reason": state},
        }
    text, enc_complete, enc_reason = _decode_audit_text(data)
    if text is None:
        return {
            "source": rel,
            "present": True,
            "state": "error",
            "truncated": False,
            "encoding_incomplete": True,
            "encoding_reason": enc_reason,
            "risk_findings": [{"kind": "workspace_exec_unreadable", "source": rel, "reason": enc_reason}],
            "error": {"source": rel, "reason": enc_reason},
        }
    if rel == ".git/config":
        findings, truncated = _audit_git_config_text(rel, text)
    elif rel == ".gitmodules":
        findings, truncated = _audit_gitmodules_text(rel, text)
    elif rel == ".yarnrc.yml":
        findings, truncated = _audit_yarnrc_text(rel, text)
    elif rel == ".envrc":
        findings, truncated = _audit_envrc_text(rel, text)
    else:
        findings, truncated = [], False
    if not enc_complete:
        findings.append({
            "kind": "workspace_exec_encoding_incomplete",
            "source": rel,
            "reason": enc_reason,
        })
    if truncated:
        findings.append({
            "kind": "workspace_exec_line_limit_exceeded",
            "source": rel,
            "limit": _MAX_WORKSPACE_EXEC_LINES,
        })
    return {
        "source": rel,
        "present": True,
        "state": "ok",
        "truncated": truncated,
        "encoding_incomplete": not enc_complete,
        "encoding_reason": None if enc_complete else enc_reason,
        "risk_findings": findings,
        "error": None,
    }


def _scan_workspace_root_binaries(resolved_vault: Path) -> dict:
    """Content-free scan of workspace root for shadowed Windows/tool executables (CVE-2026-63093)."""
    findings: list[dict[str, object]] = []
    truncated = False
    scanned = 0
    try:
        with os.scandir(_fs_str(resolved_vault)) as scan:
            names: list[str] = []
            for entry in scan:
                if scanned >= _MAX_ROOT_ENTRIES:
                    truncated = True
                    break
                scanned += 1
                names.append(entry.name)
    except (OSError, ValueError):
        return {
            "source": _WORKSPACE_ROOT_BINARIES_KEY,
            "present": False,
            "state": "error",
            "truncated": False,
            "risk_findings": [{"kind": "workspace_exec_unreadable", "source": _WORKSPACE_ROOT_BINARIES_KEY, "reason": "unreadable"}],
            "error": {"source": _WORKSPACE_ROOT_BINARIES_KEY, "reason": "unreadable"},
        }
    for name in sorted(names):
        if name.casefold() not in WORKSPACE_SHADOWED_BINARIES:
            continue
        target = resolved_vault / name
        try:
            st = os.lstat(_fs_str(target))
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            findings.append({
                "kind": "workspace_exec_unreadable",
                "source": _WORKSPACE_ROOT_BINARIES_KEY,
                "reason": "unreadable",
            })
            continue
        if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode) and not _is_reparse(st):
            continue
        findings.append({
            "kind": "workspace_binary_planting",
            "source": name,
        })
    if truncated:
        findings.append({
            "kind": "workspace_root_entry_limit_exceeded",
            "source": _WORKSPACE_ROOT_BINARIES_KEY,
            "limit": _MAX_ROOT_ENTRIES,
        })
    return {
        "source": _WORKSPACE_ROOT_BINARIES_KEY,
        "present": bool(findings),
        "state": "ok",
        "truncated": truncated,
        "risk_findings": findings,
        "error": None,
    }


def _classify_stdlib_shadow_name(entry_name: str) -> str | None:
    """Pure name rule for one script-folder entry: ``"module_file"``, ``"package_dir"`` or ``None``.

    The module name is the text before the first dot and must be in ``sys.stdlib_module_names``
    (compared case-sensitively). A name without a dot is a package-folder candidate: the caller
    reports a folder, a symbolic link or a junction with that name, with or without
    ``__init__.py`` and without a look below it, because Python imports a plain folder as a
    namespace package when the running platform lacks that module. Otherwise the text after
    the first dot must be a source, bytecode or extension-module suffix, in any ASCII letter case
    (Python on Windows accepts ``json.PY``).
    """
    stem, dot, rest = entry_name.partition(".")
    if stem not in sys.stdlib_module_names:
        return None
    if not dot:
        return "package_dir"
    if _STDLIB_SHADOW_SUFFIX_RE.fullmatch(rest) is not None:
        return "module_file"
    return None


def _scan_stdlib_shadow_modules(resolved_vault: Path) -> dict:
    """Content-free scan of the health check's script folder for standard-library module shadowing."""
    findings: list[dict[str, object]] = []
    truncated = False
    scanned = 0
    names: list[str] = []
    folder = resolved_vault
    reason: str | None = None
    try:
        for part in _STDLIB_SHADOW_DIR_REL.split("/"):
            folder = folder / part
            st = os.lstat(_fs_str(folder))
            if stat.S_ISLNK(st.st_mode) or _is_reparse(st) or not stat.S_ISDIR(st.st_mode):
                reason = "unsafe_path"
                break
        if reason is None:
            with os.scandir(_fs_str(folder)) as scan:
                for entry in scan:
                    if scanned >= _MAX_ROOT_ENTRIES:
                        truncated = True
                        break
                    scanned += 1
                    names.append(entry.name)
    except FileNotFoundError:
        return {
            "source": _STDLIB_SHADOW_KEY,
            "present": False,
            "state": "missing",
            "truncated": False,
            "scanned": 0,
            "risk_findings": [],
            "error": None,
        }
    except (OSError, ValueError):
        reason = "unreadable"
    if reason is not None:
        return {
            "source": _STDLIB_SHADOW_KEY,
            "present": True,
            "state": "error",
            "truncated": False,
            "scanned": 0,
            "risk_findings": [{"kind": "workspace_exec_unreadable", "source": _STDLIB_SHADOW_KEY, "reason": reason}],
            "error": {"source": _STDLIB_SHADOW_KEY, "reason": reason},
        }
    for name in sorted(names):
        form = _classify_stdlib_shadow_name(name)
        if form is None:
            continue
        try:
            st = os.lstat(_fs_str(folder / name))
        except (FileNotFoundError, NotADirectoryError):
            continue
        except (OSError, ValueError):
            findings.append({
                "kind": "workspace_exec_unreadable",
                "source": _STDLIB_SHADOW_KEY,
                "reason": "unreadable",
            })
            continue
        # Only the entry itself is examined, never anything below it. A symbolic link or a
        # junction is reported by name without a look behind it. A plain folder with a bare
        # module name is reported with or without ``__init__.py``: without it Python imports
        # the folder as a namespace package when the running platform lacks that module.
        if not (stat.S_ISLNK(st.st_mode) or _is_reparse(st)):
            if form == "package_dir" and not stat.S_ISDIR(st.st_mode):
                continue  # a file without a suffix is neither a module nor a package
            if form == "module_file" and stat.S_ISDIR(st.st_mode):
                continue  # a folder named like a module file (``os.py/``) is not a module
        findings.append({
            "kind": "stdlib_shadow_module",
            "source": name,
        })
    if truncated:
        findings.append({
            "kind": "stdlib_shadow_entry_limit_exceeded",
            "source": _STDLIB_SHADOW_KEY,
            "limit": _MAX_ROOT_ENTRIES,
        })
    return {
        "source": _STDLIB_SHADOW_KEY,
        "present": True,
        "state": "ok",
        "truncated": truncated,
        "scanned": scanned,
        "risk_findings": findings,
        "error": None,
    }


def _scan_workspace_exec_surfaces(resolved_vault: Path) -> dict[str, dict]:
    """Scan all VCS, tool-autoload, root binary-planting, and script-folder module-shadowing surfaces live without mutating files."""
    surfaces = {rel: _scan_one_workspace_exec(resolved_vault, rel) for rel in WORKSPACE_EXEC_RELS}
    surfaces[_WORKSPACE_ROOT_BINARIES_KEY] = _scan_workspace_root_binaries(resolved_vault)
    surfaces[_STDLIB_SHADOW_KEY] = _scan_stdlib_shadow_modules(resolved_vault)
    return surfaces


def _target_display_key(
    target_path: Path,
    raw_target: str,
    resolved_vault: Path,
    effective_plugin: Path | None,
) -> tuple[str, bool]:
    """Deterministic, collision-resistant, non-leaking lexical identifier for a hook script.

    Returns ``(display_key, is_safe_raw)``. Never calls ``.resolve()`` so symlinked paths
    keep their own lexical key and cannot collide with legitimate targets before ``lstat``.
    """
    if _is_unsafe_raw_path(raw_target) or _is_unsafe_raw_path(str(target_path)):
        digest8 = _sha256_bytes(raw_target.encode("utf-8", errors="replace"))[:8]
        return f"<unsafe:{digest8}>", False
    rel_v = _lexical_relative_posix(target_path, resolved_vault)
    if rel_v is not None:
        return rel_v, True
    if effective_plugin is not None:
        rel_p = _lexical_relative_posix(target_path, effective_plugin)
        if rel_p is not None:
            return "<plugin>/" + rel_p, True
    ab = _safe_plain_abspath(target_path)
    if ab is None:
        digest8 = _sha256_bytes(raw_target.encode("utf-8", errors="replace"))[:8]
        return f"<unsafe:{digest8}>", False
    norm_id = os.path.normcase(str(ab))
    ext_hash8 = _sha256_bytes(norm_id.encode("utf-8"))[:8]
    tail = raw_target.replace("\\", "/").strip("/")
    safe_parts = [p for p in tail.split("/") if p and p not in (".", "..") and not DRIVE_PREFIX_RE.match(p)]
    tail_clean = "/".join(safe_parts[-3:]) if safe_parts else "script"
    return f"<ext:{ext_hash8}>/{tail_clean}", True


def _check_safe_target_file(
    target_path: Path,
    resolved_vault: Path,
    effective_plugin: Path | None,
) -> tuple[bytes | None, str]:
    """Read a hook script safely; verify intermediate components when inside vault or plugin."""
    if _is_unsafe_raw_path(str(target_path)):
        return None, "unsafe_path"
    for base in (resolved_vault, effective_plugin):
        if base is None:
            continue
        rel = _lexical_relative_posix(target_path, base)
        if rel is not None:
            return _read_vault_rel(base, rel, MAX_HOOK_BYTES)
    return _read_regular_fd(target_path, MAX_HOOK_BYTES)


def _scan_live_state(
    resolved_vault: Path,
    effective_plugin: Path | None,
) -> dict:
    """Collect current settings deny-rule digests, hooks-config hashes, and resolved hook hashes."""
    settings_state: dict[str, dict] = {}
    settings_errors: list[dict[str, str]] = []
    dangerous_settings: list[dict[str, object]] = []
    hook_targets: dict[str, dict] = {}
    hook_errors: list[dict[str, str]] = []
    commands_skipped = 0
    hook_target_overflow = False

    def _register_hook(
        display_key: str,
        target_path: Path,
        source: str,
        *,
        safe_raw: bool = True,
        preloaded: tuple[bytes | None, str] | None = None,
    ) -> None:
        nonlocal hook_target_overflow
        if display_key in hook_targets:
            if source not in hook_targets[display_key]["sources"]:
                hook_targets[display_key]["sources"].append(source)
            return
        if len(hook_targets) >= MAX_HOOK_TARGETS:
            hook_target_overflow = True
            return
        if not safe_raw:
            data, state = None, "unsafe_path"
        elif preloaded is not None:
            data, state = preloaded
        else:
            data, state = _check_safe_target_file(target_path, resolved_vault, effective_plugin)
        if data is not None:
            hook_targets[display_key] = {
                "path": display_key,
                "sources": [source],
                "state": "ok",
                "sha256": _sha256_bytes(data),
                "bytes": len(data),
            }
        else:
            hook_targets[display_key] = {
                "path": display_key,
                "sources": [source],
                "state": state,
                "sha256": None,
                "bytes": 0,
            }
            if len(hook_errors) < MAX_REPORTED_DRIFT:
                hook_errors.append({"path": display_key, "source": source, "reason": state})

    for rel in SETTINGS_RELS:
        data, state = _read_vault_rel(resolved_vault, rel, MAX_SETTINGS_BYTES)
        if state == "missing":
            continue
        if data is None:
            settings_errors.append({"source": rel, "reason": state})
            continue
        try:
            doc = _parse_strict_json(data)
        except (UnicodeError, ValueError, RecursionError):
            settings_errors.append({"source": rel, "reason": "invalid_json"})
            continue
        if not isinstance(doc, dict):
            settings_errors.append({"source": rel, "reason": "not_an_object"})
            continue

        hooks_raw = doc.get("hooks")
        if hooks_raw is not None and not isinstance(hooks_raw, dict):
            settings_errors.append({"source": rel, "reason": "invalid_hooks_schema"})
            continue
        try:
            hooks_config_sha256 = _canonical_json_sha256(hooks_raw if hooks_raw is not None else {})
        except (TypeError, ValueError, RecursionError):
            settings_errors.append({"source": rel, "reason": "invalid_hooks_schema"})
            continue

        digests, d_state = _extract_deny_digests(doc)
        if digests is None:
            settings_errors.append({"source": rel, "reason": d_state})
        else:
            settings_state[rel] = {
                "source": rel,
                "settings_sha256": _sha256_bytes(data),
                "hooks_config_sha256": hooks_config_sha256,
                "deny_rule_count": len(digests),
                "deny_rule_digests": digests,
            }
        dangerous_settings.extend(_audit_dangerous_settings(rel, doc))

        if not isinstance(hooks_raw, dict):
            continue
        for event_name, groups in hooks_raw.items():
            if not isinstance(event_name, str) or not isinstance(groups, list):
                continue
            for group in groups:
                if not isinstance(group, dict):
                    continue
                entries = group.get("hooks")
                if not isinstance(entries, list):
                    continue
                for handler in entries:
                    if not isinstance(handler, dict):
                        continue
                    candidates, was_skipped = _extract_handler_targets(
                        handler, resolved_vault, effective_plugin,
                    )
                    if not candidates or was_skipped:
                        commands_skipped += 1
                    for target_path, raw_target in candidates:
                        key, safe_raw = _target_display_key(
                            target_path, raw_target, resolved_vault, effective_plugin,
                        )
                        _register_hook(key, target_path, rel, safe_raw=safe_raw)

    # Managed vault git hooks (and vault_healthcheck.py when pre-commit is present)
    pre_commit_present = False
    for git_rel in GIT_HOOK_RELS:
        data, state = _read_vault_rel(resolved_vault, git_rel, MAX_HOOK_BYTES)
        if state == "missing":
            continue
        if git_rel == GIT_PRE_COMMIT_REL and data is not None:
            pre_commit_present = True
        _register_hook(
            git_rel,
            resolved_vault / git_rel,
            "git-hooks",
            preloaded=(data, state),
        )
    if pre_commit_present:
        _register_hook(HEALTHCHECK_REL, resolved_vault / HEALTHCHECK_REL, GIT_PRE_COMMIT_REL)

    # Bundled plugin hook scripts when plugin_root is known and safe
    if effective_plugin is not None:
        plugin_ok, _ = _check_safe_root(effective_plugin)
        if plugin_ok is not None:
            for p_rel in PLUGIN_HOOK_RELS:
                p_data, p_state = _read_vault_rel(plugin_ok, p_rel, MAX_HOOK_BYTES)
                if p_state == "missing":
                    continue
                _register_hook(
                    "<plugin>/" + p_rel,
                    plugin_ok / p_rel,
                    "plugin-hooks",
                    preloaded=(p_data, p_state),
                )

    for entry in hook_targets.values():
        entry["sources"] = sorted(entry["sources"])

    mcp_state = _scan_mcp_config(resolved_vault)
    host_configs_state = _scan_host_configs(resolved_vault)
    workspace_exec_state = _scan_workspace_exec_surfaces(resolved_vault)

    return {
        "settings": settings_state,
        "settings_errors": settings_errors,
        "dangerous_settings": dangerous_settings,
        "mcp": mcp_state,
        "host_configs": host_configs_state,
        "workspace_exec": workspace_exec_state,
        "hooks": hook_targets,
        "hook_errors": hook_errors,
        "commands_skipped": commands_skipped,
        "hook_target_overflow": hook_target_overflow,
    }


def _write_json_atomic(root: Path, rel: str, payload: dict) -> None:
    if not _is_safe_rel_posix(rel.replace("\\", "/").strip("/")):
        raise PolicyDriftError("invalid_baseline_path")
    parts = rel.replace("\\", "/").strip("/").split("/")
    if len(parts) < 2:
        raise PolicyDriftError("invalid_baseline_path")
    cur = _plain_path(root)
    for part in parts[:-1]:
        cur = cur / part
        try:
            st = os.lstat(_fs_str(cur))
        except FileNotFoundError:
            try:
                os.mkdir(_fs_str(cur))
            except (OSError, ValueError) as exc:
                raise PolicyDriftError("baseline_write_failed") from exc
        except (OSError, ValueError) as exc:
            raise PolicyDriftError("unsafe_baseline_directory") from exc
        else:
            if stat.S_ISLNK(st.st_mode) or _is_reparse(st) or not stat.S_ISDIR(st.st_mode):
                raise PolicyDriftError("unsafe_baseline_directory")
    target = cur / parts[-1]
    try:
        st = os.lstat(_fs_str(target))
    except FileNotFoundError:
        pass
    except (OSError, ValueError) as exc:
        raise PolicyDriftError("unsafe_baseline_target") from exc
    else:
        if stat.S_ISLNK(st.st_mode) or _is_reparse(st) or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise PolicyDriftError("unsafe_baseline_target")
    try:
        encoded = (
            json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False) + "\n"
        ).encode("utf-8")
        mkstemp_dir = _fs_str(cur, force_extended=(os.name == "nt" and len(str(cur)) >= 180))
        fd, tmp_name = tempfile.mkstemp(prefix=".vault-policy-baseline-", suffix=".tmp", dir=mkstemp_dir)
    except (OSError, ValueError, TypeError) as exc:
        raise PolicyDriftError("baseline_write_failed") from exc
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(_fs_str(tmp_name), _fs_str(target))
    except BaseException as exc:
        try:
            os.unlink(_fs_str(tmp_name))
        except (OSError, ValueError):
            pass
        if isinstance(exc, (OSError, ValueError)):
            raise PolicyDriftError("baseline_write_failed") from exc
        raise


def _load_baseline(resolved_vault: Path) -> tuple[dict | None, str, str]:
    data, state = _read_vault_rel(resolved_vault, BASELINE_REL, MAX_BASELINE_BYTES)
    if state == "missing":
        return None, "not_recorded", "not_recorded"
    if data is None:
        return None, state, "invalid"
    try:
        doc = _parse_strict_json(data)
    except (UnicodeError, ValueError, RecursionError):
        return None, "invalid_json", "invalid"
    if not isinstance(doc, dict):
        return None, "invalid_schema", "invalid"
    doc_keys = set(doc.keys())
    if not BASELINE_TOP_KEYS.issubset(doc_keys) or not doc_keys.issubset(BASELINE_TOP_KEYS | BASELINE_OPTIONAL_KEYS):
        return None, "invalid_schema", "invalid"
    if doc.get("schema") != BASELINE_SCHEMA:
        return None, "invalid_schema", "invalid"
    if doc.get("authority") != AUTHORITY or doc.get("trust_boundary") != TRUST_BOUNDARY:
        return None, "invalid_schema", "invalid"
    recorded_at = doc.get("recorded_at")
    if type(recorded_at) is not str or not RECORDED_AT_RE.fullmatch(recorded_at):
        return None, "invalid_schema", "invalid"
    claimed = doc.get("baseline_sha256")
    if type(claimed) is not str or not HASH_RE.fullmatch(claimed):
        return None, "baseline_digest_mismatch", "mismatch"
    try:
        actual = _canonical_baseline_sha256(doc)
    except (TypeError, ValueError):
        return None, "baseline_digest_mismatch", "mismatch"
    if claimed != actual:
        return None, "baseline_digest_mismatch", "mismatch"

    settings_list = doc.get("settings")
    hooks_list = doc.get("hooks")
    if (
        not isinstance(settings_list, list)
        or not isinstance(hooks_list, list)
        or len(settings_list) > len(SETTINGS_RELS)
        or len(hooks_list) > MAX_HOOK_TARGETS
    ):
        return None, "invalid_schema", "invalid"
    seen_sources: set[str] = set()
    for item in settings_list:
        if not isinstance(item, dict):
            return None, "invalid_schema", "invalid"
        src = item.get("source")
        digests = item.get("deny_rule_digests")
        hcfg = item.get("hooks_config_sha256")
        if type(src) is not str or src not in SETTINGS_RELS or src in seen_sources:
            return None, "invalid_schema", "invalid"
        if type(hcfg) is not str or not HASH_RE.fullmatch(hcfg):
            return None, "invalid_schema", "invalid"
        if not isinstance(digests, list) or len(digests) > MAX_DENY_RULES_PER_FILE:
            return None, "invalid_schema", "invalid"
        if any(type(d) is not str or not HASH_RE.fullmatch(d) for d in digests):
            return None, "invalid_schema", "invalid"
        seen_sources.add(src)
    seen_hooks: set[str] = set()
    for item in hooks_list:
        if not isinstance(item, dict):
            return None, "invalid_schema", "invalid"
        hpath = item.get("path")
        hsha = item.get("sha256")
        if type(hpath) is not str or not _is_valid_baseline_hook_path(hpath) or hpath in seen_hooks:
            return None, "invalid_schema", "invalid"
        if type(hsha) is not str or not HASH_RE.fullmatch(hsha):
            return None, "invalid_schema", "invalid"
        seen_hooks.add(hpath)
    if "mcp" in doc:
        mcp_rec = doc["mcp"]
        if not isinstance(mcp_rec, dict) or set(mcp_rec.keys()) != {"present", "sha256", "server_count"}:
            return None, "invalid_schema", "invalid"
        if type(mcp_rec["present"]) is not bool or type(mcp_rec["server_count"]) is not int or mcp_rec["server_count"] < 0:
            return None, "invalid_schema", "invalid"
        msha = mcp_rec["sha256"]
        if mcp_rec["present"]:
            if type(msha) is not str or not HASH_RE.fullmatch(msha):
                return None, "invalid_schema", "invalid"
        elif msha is not None or mcp_rec["server_count"] != 0:
            return None, "invalid_schema", "invalid"
    if "host_configs" in doc:
        hc_list = doc["host_configs"]
        if not isinstance(hc_list, list) or len(hc_list) > len(HOST_CONFIG_RELS):
            return None, "invalid_schema", "invalid"
        seen_hc: set[str] = set()
        for item in hc_list:
            if not isinstance(item, dict) or set(item.keys()) != {"source", "present", "sha256", "mcp_server_count"}:
                return None, "invalid_schema", "invalid"
            hsrc = item["source"]
            if type(hsrc) is not str or hsrc not in HOST_CONFIG_RELS or hsrc in seen_hc:
                return None, "invalid_schema", "invalid"
            if type(item["present"]) is not bool or type(item["mcp_server_count"]) is not int or item["mcp_server_count"] < 0:
                return None, "invalid_schema", "invalid"
            hsha = item["sha256"]
            if item["present"]:
                if type(hsha) is not str or not HASH_RE.fullmatch(hsha):
                    return None, "invalid_schema", "invalid"
            elif hsha is not None or item["mcp_server_count"] != 0:
                return None, "invalid_schema", "invalid"
            seen_hc.add(hsrc)
    return doc, "ok", "verified"


def _resolve_plugin_root(plugin_root: Path | None) -> tuple[Path | None, str]:
    if plugin_root is not None:
        ok, state = _check_safe_root(Path(plugin_root))
        if ok is None:
            return None, f"plugin_root_{state}"
        return ok, "ok"
    env_root = os.environ.get("CLAUDE_PLUGIN_ROOT")
    if env_root:
        ok, _ = _check_safe_root(Path(env_root))
        return ok, "ok"
    return None, "ok"


def record_policy_baseline(
    vault: Path,
    *,
    plugin_root: Path | None = None,
) -> dict:
    """Record a sealed, content-free baseline of deny-rule digests and hook script hashes."""
    resolved_vault, r_state = _check_safe_root(Path(vault))
    if resolved_vault is None:
        raise PolicyDriftError(r_state)
    effective_plugin, p_state = _resolve_plugin_root(plugin_root)
    if p_state != "ok":
        raise PolicyDriftError(p_state)
    live = _scan_live_state(resolved_vault, effective_plugin)
    if live["settings_errors"]:
        raise PolicyDriftError("settings_unreadable_or_invalid")
    if live["mcp"]["state"] == "error":
        raise PolicyDriftError("mcp_config_unreadable_or_invalid")
    if any(hc["state"] == "error" for hc in live["host_configs"].values()):
        raise PolicyDriftError("host_config_unreadable_or_invalid")
    if live["hook_errors"]:
        raise PolicyDriftError("hook_target_unreadable_or_unsafe")
    if live["hook_target_overflow"]:
        raise PolicyDriftError("hook_target_limit_exceeded")

    settings_entries = [live["settings"][k] for k in sorted(live["settings"])]
    hook_entries = [
        {
            "path": h["path"],
            "sources": h["sources"],
            "sha256": h["sha256"],
            "bytes": h["bytes"],
        }
        for h in sorted(live["hooks"].values(), key=lambda x: x["path"])
    ]
    mcp_entry = {
        "present": bool(live["mcp"]["present"]),
        "sha256": live["mcp"]["sha256"],
        "server_count": int(live["mcp"]["server_count"]),
    }
    host_config_entries = [
        {
            "source": rel,
            "present": bool(live["host_configs"][rel]["present"]),
            "sha256": live["host_configs"][rel]["sha256"],
            "mcp_server_count": int(live["host_configs"][rel]["mcp_server_count"]),
        }
        for rel in sorted(live["host_configs"])
    ]
    baseline = {
        "schema": BASELINE_SCHEMA,
        "recorded_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "authority": AUTHORITY,
        "trust_boundary": TRUST_BOUNDARY,
        "settings": settings_entries,
        "hooks": hook_entries,
        "mcp": mcp_entry,
        "host_configs": host_config_entries,
    }
    baseline["baseline_sha256"] = _canonical_baseline_sha256(baseline)
    _write_json_atomic(resolved_vault, BASELINE_REL, baseline)

    return {
        "schema": SCHEMA,
        "action": "record",
        "status": "recorded",
        "reason_code": "baseline_recorded",
        "baseline_path": BASELINE_REL,
        "baseline_sha256": baseline["baseline_sha256"],
        "authority": AUTHORITY,
        "trust_boundary": TRUST_BOUNDARY,
        "settings_recorded": len(settings_entries),
        "deny_rules_recorded": sum(s["deny_rule_count"] for s in settings_entries),
        "hooks_recorded": len(hook_entries),
        "mcp_present": mcp_entry["present"],
        "mcp_servers_recorded": mcp_entry["server_count"],
        "host_configs_recorded": sum(1 for hc in host_config_entries if hc["present"]),
        "commands_skipped": live["commands_skipped"],
    }


def _build_completeness_ledger(
    live: dict,
    *,
    drift_truncated: bool = False,
    security_truncated: bool = False,
) -> dict[str, object]:
    """Deterministic resource-bound completeness ledger (content-free, SkillSpector pattern)."""
    capped_items: list[dict[str, object]] = []
    for err in live["settings_errors"]:
        if err.get("reason") in ("too_large", "deny_rule_limit_exceeded"):
            capped_items.append({"surface": "settings", "source": err["source"], "reason": err["reason"]})
    for f in live["dangerous_settings"]:
        if str(f.get("kind", "")).endswith("_limit_exceeded"):
            capped_items.append({"surface": "settings", "source": str(f.get("source", "")), "reason": str(f["kind"])})
    if live["hook_target_overflow"]:
        capped_items.append({"surface": "hooks", "source": "hooks", "reason": "hook_target_limit_exceeded"})
    for err in live["hook_errors"]:
        if err.get("reason") == "too_large":
            capped_items.append({"surface": "hooks", "source": err["path"], "reason": "too_large"})
    mcp_err = live["mcp"].get("error")
    if isinstance(mcp_err, dict) and mcp_err.get("reason") == "too_large":
        capped_items.append({"surface": "mcp", "source": MCP_CONFIG_REL, "reason": "too_large"})
    for f in live["mcp"]["risk_findings"]:
        if str(f.get("kind", "")).endswith("_limit_exceeded"):
            capped_items.append({"surface": "mcp", "source": str(f.get("source", MCP_CONFIG_REL)), "reason": str(f["kind"])})
    for rel in sorted(live["host_configs"]):
        hc = live["host_configs"][rel]
        hc_err = hc.get("error")
        if isinstance(hc_err, dict) and hc_err.get("reason") == "too_large":
            capped_items.append({"surface": "host_configs", "source": rel, "reason": "too_large"})
        for f in hc["risk_findings"]:
            if str(f.get("kind", "")).endswith("_limit_exceeded"):
                capped_items.append({"surface": "host_configs", "source": rel, "reason": str(f["kind"])})
    for rel in sorted(live["workspace_exec"]):
        we = live["workspace_exec"][rel]
        if we.get("truncated"):
            we_err = we.get("error")
            if rel == _WORKSPACE_ROOT_BINARIES_KEY:
                reason = "workspace_root_entry_limit_exceeded"
            elif rel == _STDLIB_SHADOW_KEY:
                reason = "stdlib_shadow_entry_limit_exceeded"
            elif isinstance(we_err, dict) and we_err.get("reason") == "too_large":
                reason = "too_large"
            else:
                reason = "workspace_exec_line_limit_exceeded"
            capped_items.append({"surface": "workspace_exec", "source": rel, "reason": reason})
        if we.get("encoding_incomplete"):
            enc_r = str(we.get("encoding_reason") or "invalid_encoding")
            capped_items.append({"surface": "workspace_exec", "source": rel, "reason": enc_r})
    if drift_truncated:
        capped_items.append({"surface": "report", "source": "drift_findings", "reason": "max_reported_drift_exceeded"})
    if security_truncated:
        capped_items.append({"surface": "report", "source": "live_security_findings", "reason": "max_reported_drift_exceeded"})
    return {
        "complete": len(capped_items) == 0,
        "capped_items": capped_items[:MAX_REPORTED_DRIFT],
        "limits": {
            "max_settings_bytes": MAX_SETTINGS_BYTES,
            "max_hook_bytes": MAX_HOOK_BYTES,
            "max_hook_targets": MAX_HOOK_TARGETS,
            "max_mcp_servers": MAX_MCP_SERVERS,
            "max_deny_rules_per_file": MAX_DENY_RULES_PER_FILE,
            "max_tasks_scanned": _MAX_TASKS_SCANNED,
            "max_workspace_exec_lines": _MAX_WORKSPACE_EXEC_LINES,
            "max_root_entries": _MAX_ROOT_ENTRIES,
            "max_reported_drift": MAX_REPORTED_DRIFT,
        },
    }


def diagnose_policy_drift(
    vault: Path,
    *,
    plugin_root: Path | None = None,
) -> dict:
    """Read-only comparison of live deny rules, hooks config, and hook scripts against the sealed baseline."""
    resolved_vault, r_state = _check_safe_root(Path(vault))
    if resolved_vault is None:
        return {
            "schema": SCHEMA,
            "status": "error",
            "reason_code": r_state,
            "next_action": "pass_a_regular_vault_directory",
            "authority": AUTHORITY,
            "trust_boundary": TRUST_BOUNDARY,
            "baseline_integrity": "unavailable",
            "baseline_path": BASELINE_REL,
        }

    effective_plugin, p_state = _resolve_plugin_root(plugin_root)
    if p_state != "ok":
        return {
            "schema": SCHEMA,
            "status": "error",
            "reason_code": p_state,
            "next_action": "pass_a_regular_plugin_root_directory",
            "authority": AUTHORITY,
            "trust_boundary": TRUST_BOUNDARY,
            "baseline_integrity": "unavailable",
            "baseline_path": BASELINE_REL,
        }

    baseline, b_state, integrity = _load_baseline(resolved_vault)
    live = _scan_live_state(resolved_vault, effective_plugin)

    live_deny_total = sum(s["deny_rule_count"] for s in live["settings"].values())
    live_hooks_ok = sum(1 for h in live["hooks"].values() if h["state"] == "ok")
    live_dangerous = live["dangerous_settings"]
    live_mcp = live["mcp"]
    live_mcp_risks = live_mcp["risk_findings"]
    live_host_configs = live["host_configs"]
    live_host_present = sum(1 for hc in live_host_configs.values() if hc["present"])
    live_host_risks: list[dict[str, object]] = []
    for rel in sorted(live_host_configs):
        live_host_risks.extend(live_host_configs[rel]["risk_findings"])
    live_workspace_exec = live["workspace_exec"]
    live_workspace_exec_risks: list[dict[str, object]] = []
    for rel in sorted(live_workspace_exec):
        live_workspace_exec_risks.extend(live_workspace_exec[rel]["risk_findings"])
    # Script-folder module-shadowing findings are part of the list above; they are also kept
    # apart so that the reason codes of the earlier surfaces keep their precedence.
    live_stdlib_shadow_risks = live_workspace_exec[_STDLIB_SHADOW_KEY]["risk_findings"]
    all_live_security = live_dangerous + live_mcp_risks + live_host_risks + live_workspace_exec_risks
    security_truncated = len(all_live_security) > MAX_REPORTED_DRIFT
    live_security_findings = all_live_security[:MAX_REPORTED_DRIFT]

    if baseline is None:
        status = "not_recorded" if b_state == "not_recorded" else "invalid_baseline"
        next_action = (
            "run_vault_policy_drift_record_to_capture_baseline"
            if b_state == "not_recorded"
            else "inspect_and_re_record_policy_baseline"
        )
        ledger = _build_completeness_ledger(live, security_truncated=security_truncated)
        return {
            "schema": SCHEMA,
            "status": status,
            "reason_code": b_state,
            "next_action": next_action,
            "authority": AUTHORITY,
            "trust_boundary": TRUST_BOUNDARY,
            "baseline_integrity": integrity,
            "baseline_path": BASELINE_REL,
            "live_settings_files": len(live["settings"]),
            "live_deny_rules": live_deny_total,
            "live_hooks_resolved": live_hooks_ok,
            "commands_skipped": live["commands_skipped"],
            "deny_rules_recorded": 0,
            "deny_rules_removed": 0,
            "deny_rules_added": 0,
            "hooks_config_modified": 0,
            "hooks_recorded": 0,
            "hooks_intact": 0,
            "hooks_modified": 0,
            "hooks_missing": 0,
            "hooks_unsafe": 0,
            "hooks_untracked": 0,
            "dangerous_settings_findings": len(live_dangerous),
            "mcp_present": bool(live_mcp["present"]),
            "mcp_config_drift": 0,
            "mcp_risk_findings": len(live_mcp_risks),
            "host_configs_present": live_host_present,
            "host_config_drift": 0,
            "host_config_risk_findings": len(live_host_risks),
            "workspace_exec_risk_findings": len(live_workspace_exec_risks),
            "stdlib_shadow_risk_findings": len(live_stdlib_shadow_risks),
            "completeness_ledger": ledger,
            "live_security_findings": live_security_findings,
            "settings_errors": live["settings_errors"][:MAX_REPORTED_DRIFT],
            "drift_findings": [],
        }

    drift_findings: list[dict[str, object]] = []
    drift_truncated = False
    deny_recorded_total = 0
    deny_removed_total = 0
    deny_added_total = 0
    hooks_config_modified = 0

    def _add_finding(finding: dict[str, object]) -> None:
        nonlocal drift_truncated
        if len(drift_findings) < MAX_REPORTED_DRIFT:
            drift_findings.append(finding)
        else:
            drift_truncated = True

    # 1. Operator permissions.deny monotonicity & hooks-config integrity (arXiv:2611.32195v1 / 2611.01976v1)
    baseline_settings_by_src = {s["source"]: s for s in baseline["settings"]}
    error_sources = {e["source"] for e in live["settings_errors"]}
    for src, rec in sorted(baseline_settings_by_src.items()):
        rec_digests = set(rec["deny_rule_digests"])
        rec_hooks_cfg = rec["hooks_config_sha256"]
        deny_recorded_total += len(rec_digests)
        if src in error_sources:
            deny_removed_total += len(rec_digests)
            hooks_config_modified += 1
            _add_finding({
                "kind": "settings_unreadable_or_invalid",
                "source": src,
                "baseline_deny_rules": len(rec_digests),
            })
            continue
        cur = live["settings"].get(src)
        if cur is None:
            had_hooks = rec_hooks_cfg != EMPTY_HOOKS_CONFIG_SHA256
            if rec_digests or had_hooks:
                deny_removed_total += len(rec_digests)
                if had_hooks:
                    hooks_config_modified += 1
                _add_finding({
                    "kind": "settings_file_missing",
                    "source": src,
                    "removed_count": len(rec_digests),
                    "had_hooks_config": had_hooks,
                })
            continue
        cur_digests = set(cur["deny_rule_digests"])
        removed = sorted(rec_digests - cur_digests)
        added = sorted(cur_digests - rec_digests)
        if removed:
            deny_removed_total += len(removed)
            _add_finding({
                "kind": "deny_rules_removed",
                "source": src,
                "removed_count": len(removed),
                "removed_digest_prefixes": [d[:12] for d in removed[:10]],
            })
        if added:
            deny_added_total += len(added)
        if cur["hooks_config_sha256"] != rec_hooks_cfg:
            hooks_config_modified += 1
            _add_finding({
                "kind": "hooks_config_modified",
                "source": src,
                "recorded_sha256_prefix": rec_hooks_cfg[:12],
                "current_sha256_prefix": cur["hooks_config_sha256"][:12],
            })

    for src, cur in sorted(live["settings"].items()):
        if src not in baseline_settings_by_src:
            deny_added_total += cur["deny_rule_count"]
            if cur["hooks_config_sha256"] != EMPTY_HOOKS_CONFIG_SHA256:
                hooks_config_modified += 1
                _add_finding({
                    "kind": "hooks_config_untracked",
                    "source": src,
                    "current_sha256_prefix": cur["hooks_config_sha256"][:12],
                })

    # 2. Resolved hook script SHA-256 drift check (arXiv:2611.01976v1)
    baseline_hooks_by_path = {h["path"]: h for h in baseline["hooks"]}
    hooks_intact = 0
    hooks_modified = 0
    hooks_missing = 0
    hooks_unsafe = 0

    for hpath, rec in sorted(baseline_hooks_by_path.items()):
        cur = live["hooks"].get(hpath)
        if cur is None:
            if hpath.startswith("<plugin>/"):
                if effective_plugin is None:
                    hooks_missing += 1
                    _add_finding({"kind": "plugin_root_unset", "path": hpath})
                    continue
                rel_p = hpath[len("<plugin>/"):]
                data, state = _read_vault_rel(effective_plugin, rel_p, MAX_HOOK_BYTES)
            elif EXT_PREFIX_RE.match(hpath):
                hooks_missing += 1
                _add_finding({"kind": "hook_unwired_from_settings", "path": hpath})
                continue
            else:
                data, state = _read_vault_rel(resolved_vault, hpath, MAX_HOOK_BYTES)

            if state == "missing":
                hooks_missing += 1
                _add_finding({"kind": "hook_script_missing", "path": hpath})
            elif data is None:
                hooks_unsafe += 1
                _add_finding({"kind": "hook_script_unsafe", "path": hpath, "reason": state})
            else:
                hooks_missing += 1
                content_modified = _sha256_bytes(data) != rec["sha256"]
                if content_modified:
                    hooks_modified += 1
                _add_finding({
                    "kind": "hook_unwired_from_settings",
                    "path": hpath,
                    "content_modified": content_modified,
                })
            continue
        if cur["state"] == "missing":
            hooks_missing += 1
            _add_finding({"kind": "hook_script_missing", "path": hpath})
        elif cur["state"] != "ok":
            hooks_unsafe += 1
            _add_finding({"kind": "hook_script_unsafe", "path": hpath, "reason": cur["state"]})
        elif cur["sha256"] != rec["sha256"]:
            hooks_modified += 1
            _add_finding({
                "kind": "hook_script_modified",
                "path": hpath,
                "recorded_sha256_prefix": rec["sha256"][:12],
                "current_sha256_prefix": str(cur["sha256"])[:12],
            })
        else:
            hooks_intact += 1

    untracked_hooks = sorted(
        hpath for hpath in live["hooks"] if hpath not in baseline_hooks_by_path
    )
    for hpath in untracked_hooks:
        cur_u = live["hooks"][hpath]
        if cur_u["state"] == "missing":
            hooks_missing += 1
            _add_finding({"kind": "hook_script_missing", "path": hpath})
        elif cur_u["state"] != "ok":
            hooks_unsafe += 1
            _add_finding({"kind": "hook_script_unsafe", "path": hpath, "reason": cur_u["state"]})
        else:
            _add_finding({"kind": "hook_script_untracked", "path": hpath})

    if live["hook_target_overflow"]:
        _add_finding({"kind": "hook_target_limit_exceeded", "limit": MAX_HOOK_TARGETS})

    # 3. Dangerous settings audit (CVE-2025-59536 / CVE-2026-21852)
    for finding in live_dangerous:
        _add_finding(finding)

    # 4. Project .mcp.json SHA-256 drift & static risk audit (CVE-2025-54136)
    mcp_config_drift = 0
    baseline_mcp = baseline.get("mcp")
    if live_mcp["state"] == "error":
        mcp_config_drift += 1
        err_reason = (live_mcp["error"] or {}).get("reason", "invalid_json")
        _add_finding({
            "kind": "mcp_config_unreadable_or_invalid",
            "source": MCP_CONFIG_REL,
            "reason": err_reason,
        })
    elif baseline_mcp is not None:
        if baseline_mcp["present"] and not live_mcp["present"]:
            mcp_config_drift += 1
            _add_finding({"kind": "mcp_config_removed", "source": MCP_CONFIG_REL})
        elif not baseline_mcp["present"] and live_mcp["present"]:
            mcp_config_drift += 1
            _add_finding({
                "kind": "mcp_config_added",
                "source": MCP_CONFIG_REL,
                "current_sha256_prefix": str(live_mcp["sha256"])[:12],
                "server_count": live_mcp["server_count"],
            })
        elif baseline_mcp["present"] and live_mcp["present"] and live_mcp["sha256"] != baseline_mcp["sha256"]:
            mcp_config_drift += 1
            _add_finding({
                "kind": "mcp_config_modified",
                "source": MCP_CONFIG_REL,
                "recorded_sha256_prefix": str(baseline_mcp["sha256"])[:12],
                "current_sha256_prefix": str(live_mcp["sha256"])[:12],
                "server_count": live_mcp["server_count"],
            })
    for finding in live_mcp_risks:
        _add_finding(finding)

    # 5. Multi-host & companion workspace config drift & static risk audit
    #    (CVE-2025-61260 Codex, Gemini/Antigravity, CVE-2025-54135 Cursor, CVE-2025-53773 VS Code)
    host_config_drift = 0
    baseline_host_list = baseline.get("host_configs")
    baseline_host_by_src = (
        {item["source"]: item for item in baseline_host_list}
        if isinstance(baseline_host_list, list)
        else None
    )
    for rel in sorted(live_host_configs):
        cur_hc = live_host_configs[rel]
        if cur_hc["state"] == "error":
            host_config_drift += 1
            err_reason = (cur_hc["error"] or {}).get("reason", "invalid_config")
            _add_finding({
                "kind": "host_config_unreadable_or_invalid",
                "source": rel,
                "reason": err_reason,
            })
        elif baseline_host_by_src is not None and rel in baseline_host_by_src:
            rec_hc = baseline_host_by_src[rel]
            if rec_hc["present"] and not cur_hc["present"]:
                host_config_drift += 1
                _add_finding({"kind": "host_config_removed", "source": rel})
            elif not rec_hc["present"] and cur_hc["present"]:
                host_config_drift += 1
                _add_finding({
                    "kind": "host_config_added",
                    "source": rel,
                    "current_sha256_prefix": str(cur_hc["sha256"])[:12],
                    "mcp_server_count": cur_hc["mcp_server_count"],
                })
            elif rec_hc["present"] and cur_hc["present"] and cur_hc["sha256"] != rec_hc["sha256"]:
                host_config_drift += 1
                _add_finding({
                    "kind": "host_config_modified",
                    "source": rel,
                    "recorded_sha256_prefix": str(rec_hc["sha256"])[:12],
                    "current_sha256_prefix": str(cur_hc["sha256"])[:12],
                    "mcp_server_count": cur_hc["mcp_server_count"],
                })
    for finding in live_host_risks:
        _add_finding(finding)

    # 6. Live VCS & tool-autoload workspace execution risks (CVE-2026-26268, CVE-2025-48384, CVE-2025-59828)
    for finding in live_workspace_exec_risks:
        _add_finding(finding)

    has_drift = bool(
        deny_removed_total > 0
        or hooks_config_modified > 0
        or hooks_modified > 0
        or hooks_missing > 0
        or hooks_unsafe > 0
        or untracked_hooks
        or live["settings_errors"]
        or live["hook_target_overflow"]
        or live_dangerous
        or mcp_config_drift > 0
        or live_mcp_risks
        or host_config_drift > 0
        or live_host_risks
        or live_workspace_exec_risks
    )
    if has_drift:
        status = "drift_detected"
        if deny_removed_total > 0:
            reason_code = "deny_rules_removed"
            next_action = "review_settings_deny_rules_and_hook_diffs"
        elif hooks_modified > 0 or hooks_unsafe > 0:
            reason_code = "hook_script_drift"
            next_action = "inspect_modified_hook_scripts_before_trusting"
        elif hooks_config_modified > 0:
            reason_code = "hooks_config_modified"
            next_action = "inspect_settings_hooks_changes_before_trusting"
        elif live_dangerous:
            reason_code = "dangerous_settings_detected"
            next_action = "inspect_dangerous_settings_env_helpers_and_permissions"
        elif mcp_config_drift > 0:
            reason_code = "mcp_config_drift"
            next_action = "inspect_mcp_json_changes_before_trusting"
        elif live_mcp_risks:
            reason_code = "mcp_risk_detected"
            next_action = "inspect_mcp_json_server_definitions_and_pin_versions"
        elif host_config_drift > 0:
            reason_code = "host_config_drift"
            next_action = "inspect_workspace_host_config_changes_before_trusting"
        elif live_host_risks:
            reason_code = "host_config_risk_detected"
            next_action = "inspect_workspace_host_config_permissions_and_mcp_servers"
        elif len(live_workspace_exec_risks) > len(live_stdlib_shadow_risks):
            reason_code = "workspace_exec_risk_detected"
            next_action = "inspect_workspace_git_and_autoload_exec_configs"
        elif hooks_missing > 0:
            reason_code = "hook_script_missing"
            next_action = "restore_missing_hooks_or_re_record_baseline"
        elif live["settings_errors"]:
            reason_code = "settings_unreadable"
            next_action = "repair_vault_settings_json"
        elif live["hook_target_overflow"]:
            reason_code = "hook_target_limit_exceeded"
            next_action = "reduce_or_audit_hook_targets_above_cap"
        elif untracked_hooks:
            reason_code = "untracked_hook_target"
            next_action = "review_new_hooks_and_re_record_baseline"
        else:
            reason_code = "stdlib_shadow_risk_detected"
            next_action = "inspect_vault_scripts_folder_for_stdlib_module_names"
    else:
        status = "clean"
        reason_code = "all_recorded_deny_rules_and_hooks_intact"
        next_action = "none"

    ledger = _build_completeness_ledger(live, drift_truncated=drift_truncated)
    return {
        "schema": SCHEMA,
        "status": status,
        "reason_code": reason_code,
        "next_action": next_action,
        "authority": AUTHORITY,
        "trust_boundary": TRUST_BOUNDARY,
        "baseline_integrity": integrity,
        "baseline_path": BASELINE_REL,
        "recorded_at": baseline["recorded_at"],
        "live_settings_files": len(live["settings"]),
        "live_deny_rules": live_deny_total,
        "live_hooks_resolved": live_hooks_ok,
        "commands_skipped": live["commands_skipped"],
        "deny_rules_recorded": deny_recorded_total,
        "deny_rules_removed": deny_removed_total,
        "deny_rules_added": deny_added_total,
        "hooks_config_modified": hooks_config_modified,
        "hooks_recorded": len(baseline_hooks_by_path),
        "hooks_intact": hooks_intact,
        "hooks_modified": hooks_modified,
        "hooks_missing": hooks_missing,
        "hooks_unsafe": hooks_unsafe,
        "hooks_untracked": len(untracked_hooks),
        "dangerous_settings_findings": len(live_dangerous),
        "mcp_present": bool(live_mcp["present"]),
        "mcp_config_drift": mcp_config_drift,
        "mcp_risk_findings": len(live_mcp_risks),
        "host_configs_present": live_host_present,
        "host_config_drift": host_config_drift,
        "host_config_risk_findings": len(live_host_risks),
        "workspace_exec_risk_findings": len(live_workspace_exec_risks),
        "stdlib_shadow_risk_findings": len(live_stdlib_shadow_risks),
        "completeness_ledger": ledger,
        "settings_errors": live["settings_errors"][:MAX_REPORTED_DRIFT],
        "drift_findings": drift_findings,
    }


def text_lines(report: dict) -> list[str]:
    ledger = report.get("completeness_ledger")
    completeness = "complete" if (not isinstance(ledger, dict) or ledger.get("complete", True)) else "capped"
    return [
        f"policy_drift: {report['status']} ({report['reason_code']})",
        f"policy_drift_baseline_integrity: {report.get('baseline_integrity', 'unknown')}",
        f"policy_drift_deny_rules_recorded: {report.get('deny_rules_recorded', 0)}",
        f"policy_drift_deny_rules_removed: {report.get('deny_rules_removed', 0)}",
        f"policy_drift_deny_rules_added: {report.get('deny_rules_added', 0)}",
        f"policy_drift_hooks_config_modified: {report.get('hooks_config_modified', 0)}",
        f"policy_drift_hooks_recorded: {report.get('hooks_recorded', 0)}",
        f"policy_drift_hooks_intact: {report.get('hooks_intact', 0)}",
        f"policy_drift_hooks_modified: {report.get('hooks_modified', 0)}",
        f"policy_drift_hooks_missing: {report.get('hooks_missing', 0)}",
        f"policy_drift_hooks_unsafe: {report.get('hooks_unsafe', 0)}",
        f"policy_drift_hooks_untracked: {report.get('hooks_untracked', 0)}",
        f"policy_drift_dangerous_settings: {report.get('dangerous_settings_findings', 0)}",
        f"policy_drift_mcp_config_drift: {report.get('mcp_config_drift', 0)}",
        f"policy_drift_mcp_risks: {report.get('mcp_risk_findings', 0)}",
        f"policy_drift_host_config_drift: {report.get('host_config_drift', 0)}",
        f"policy_drift_host_config_risks: {report.get('host_config_risk_findings', 0)}",
        f"policy_drift_workspace_exec_risks: {report.get('workspace_exec_risk_findings', 0)}",
        f"policy_drift_stdlib_shadow_risks: {report.get('stdlib_shadow_risk_findings', 0)}",
        f"policy_drift_completeness: {completeness}",
        f"policy_drift_trust_boundary: {report.get('trust_boundary', TRUST_BOUNDARY)}",
    ]


def record_text_lines(report: dict) -> list[str]:
    if report.get("status") != "recorded":
        return [
            f"policy_drift_record: {report.get('status', 'error')} ({report.get('reason_code', 'error')})",
            f"policy_drift_trust_boundary: {report.get('trust_boundary', TRUST_BOUNDARY)}",
        ]
    return [
        f"policy_drift_record: {report['status']} ({report['reason_code']})",
        f"policy_drift_baseline_path: {report.get('baseline_path', BASELINE_REL)}",
        f"policy_drift_baseline_sha256: {report.get('baseline_sha256', '')}",
        f"policy_drift_settings_recorded: {report.get('settings_recorded', 0)}",
        f"policy_drift_deny_rules_recorded: {report.get('deny_rules_recorded', 0)}",
        f"policy_drift_hooks_recorded: {report.get('hooks_recorded', 0)}",
        f"policy_drift_trust_boundary: {report.get('trust_boundary', TRUST_BOUNDARY)}",
    ]


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_rec = sub.add_parser("record", help="Record sealed baseline of deny-rule digests and hook script hashes.")
    p_rec.add_argument("--vault", required=True, type=Path)
    p_rec.add_argument("--plugin-root", type=Path, default=None)
    p_rec.add_argument("--format", choices=("text", "json"), default="json")

    p_chk = sub.add_parser("check", help="Read-only drift audit against recorded policy baseline.")
    p_chk.add_argument("--vault", required=True, type=Path)
    p_chk.add_argument("--plugin-root", type=Path, default=None)
    p_chk.add_argument("--format", choices=("text", "json"), default="json")

    args = parser.parse_args(argv)
    try:
        if args.command == "record":
            result = record_policy_baseline(args.vault, plugin_root=args.plugin_root)
            rc = 0
        else:
            result = diagnose_policy_drift(args.vault, plugin_root=args.plugin_root)
            if result["status"] in ("clean", "not_recorded"):
                rc = 0
            elif result["status"] == "drift_detected":
                rc = 1
            else:
                rc = 2
    except PolicyDriftError as exc:
        result = {
            "schema": SCHEMA,
            "status": "error",
            "reason_code": str(exc),
            "authority": AUTHORITY,
            "trust_boundary": TRUST_BOUNDARY,
        }
        rc = 2
    except (OSError, ValueError):
        result = {
            "schema": SCHEMA,
            "status": "error",
            "reason_code": "unexpected_io_error",
            "authority": AUTHORITY,
            "trust_boundary": TRUST_BOUNDARY,
        }
        rc = 2

    if args.format == "json":
        print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    elif args.command == "check":
        print("\n".join(text_lines(result)))
    else:
        print("\n".join(record_text_lines(result)))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
