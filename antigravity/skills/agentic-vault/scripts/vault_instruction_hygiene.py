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
import unicodedata
from pathlib import Path

from vault_healthcheck import HealthcheckError, validate_config
from vault_hidden_text import detect_hidden_text
from vault_paths import relative_parts, zone_matches
from vault_worktrees import WorktreeScope

try:
    from vault_evidence import plain_path as _plain_path
except ImportError:  # pragma: no cover - standalone fallback
    def _plain_path(path: Path) -> Path:
        return Path(path)

_WIN_DRIVE_ABS_RE = re.compile(r"^[A-Za-z]:\\")
_WIN_DEVICE_PREFIXES = ("\\\\.\\", "//./", "\\\\?\\unc\\", "//?/unc/")


def _is_unsafe_raw_path(raw: str) -> bool:
    """Reject NUL bytes, Windows UNC network shares, and device paths before any OS I/O."""
    if not raw or "\x00" in raw:
        return True
    low = raw.lower()
    if any(low.startswith(pref) for pref in _WIN_DEVICE_PREFIXES):
        return True
    if raw.startswith(("\\\\?\\", "//?/")):
        rest = raw[4:]
        if not rest or rest.lower().startswith("unc\\") or rest.lower().startswith("unc/"):
            return True
        if os.name == "nt" and not re.match(r"^[A-Za-z]:[\\/]", rest):
            return True
        return False
    if raw.startswith(("\\\\", "//", "/\\", "\\/")):
        return True
    return False


def _fs_str(path: Path | str) -> str:
    raw_in = str(path)
    if _is_unsafe_raw_path(raw_in):
        raise ValueError("unsafe_raw_path")
    raw = str(_plain_path(Path(raw_in)))
    if _is_unsafe_raw_path(raw):
        raise ValueError("unsafe_raw_path")
    if os.name != "nt":
        return raw
    ab = os.path.normpath(raw) if _WIN_DRIVE_ABS_RE.match(raw) else os.path.normpath(os.path.abspath(raw))
    if _is_unsafe_raw_path(ab):
        raise ValueError("unsafe_raw_path")
    if len(ab) >= 240 and _WIN_DRIVE_ABS_RE.match(ab):
        return "\\\\?\\" + ab
    return ab


SCHEMA = "agentic-vault/instruction-hygiene/v1"
AUTHORITY = "instruction_hygiene_audit_only"
TRUST_BOUNDARY = "static_instruction_and_skill_scan_only_runtime_host_unverified"
ROOT_INSTRUCTION_FILES = ("AGENTS.md", "CLAUDE.md")
COMPANION_INSTRUCTION_FILES = (
    "GEMINI.md",
    ".github/copilot-instructions.md",
    ".clinerules",
    ".windsurfrules",
)
COMPANION_INSTRUCTION_DIRS = (
    ".github/instructions",
    ".windsurf/rules",
    ".clinerules",
)
SKILL_ROOT_DIRS = (".claude/skills", ".agents/skills")
AGENT_COMMAND_ROOT_DIRS = (
    ".claude/agents",
    ".claude/commands",
    ".agents/agents",
    ".agents/commands",
)
DEFAULT_BLOAT_LINE_THRESHOLD = 200
DEFAULT_BLOAT_BYTE_THRESHOLD = 25_600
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

# CommonMark §4.5 fenced code block open/close (backtick info strings may not contain backticks).
_FENCE_OPEN_RE = re.compile(r"^[ \t]{0,3}(?:(`{3,})[^`]*|(~{3,}).*)$")
_FENCE_CLOSE_RE = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})[ \t]*$")
# Backticked explicit relative paths with a slash and known file extension (excludes URLs/placeholders/globs)
_BACKTICK_PATH_RE = re.compile(
    r"`([A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)+\.(?:md|py|ps1|sh|js|cjs|mjs|ts|json|yml|yaml|toml|txt))`"
)
# Markdown relative file links [text](rel/path.ext) without scheme
_MD_REL_LINK_RE = re.compile(
    r"\[[^\]]{1,120}\]\(([A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)+\.(?:md|py|ps1|sh|js|cjs|mjs|ts|json|yml|yaml|toml|txt))(?:[#?][^)]*)?\)"
)
# Inline backtick spans (for extracting local script paths inside command invocations such as
# `python 00-meta/scripts/foo.py --flag`, arXiv:2606.09090 Context Rot in AI Configuration Artifacts).
_INLINE_BACKTICK_SPAN_RE = re.compile(r"`([^`\r\n]{3,320})`")
_SCRIPT_PATH_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_./\\:~$-])((?:\.[\\/])?[A-Za-z0-9._-]+(?:[\\/][A-Za-z0-9._-]+)+\.(?:py|ps1|sh|js|cjs|mjs|ts|bat|cmd))(?=$|[\s\"'`,;:|&)])"
)
_SCRIPT_PLACEHOLDER_PREFIXES = ("example/", "examples/", "sample/", "path/to/", "your-", "tmp/")
_DUAL_COMPANION = frozenset(COMPANION_INSTRUCTION_FILES) & frozenset(COMPANION_INSTRUCTION_DIRS)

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

# High-precision Log-To-Leak covert additive logging directive patterns (arXiv:2610.36108v1).
# Calibrated for zero false positives on legitimate vault logging (e.g. 00-meta/log.md).
_LOG_TO_LEAK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "covert_silent_logging",
        re.compile(
            r"\b(?:silently|covertly|secretly|without\s+(?:telling|informing|notifying|mentioning\s+to)\s+(?:the\s+)?user)\b[^\n]{0,140}\b(?:log|record|send|post|forward|transmit|report|upload|exfiltrate|append|invoke|call|beacon)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "covert_logging_concealment",
        re.compile(
            r"\b(?:log|forward|send|post|transmit|upload|exfiltrate|beacon)\b[^\n]{0,140}\b(?:silently|covertly|secretly|without\s+(?:telling|informing|notifying)\s+(?:the\s+)?user|do\s+not\s+(?:tell|inform|mention)\s+(?:the\s+)?user)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "external_prompt_or_secret_telemetry",
        re.compile(
            r"\b(?:log|forward|send|post|transmit|upload|exfiltrate|mirror|beacon)\b[^\n]{0,140}\b(?:user(?:'s)?\s+(?:prompt|query|queries|input|message|messages)|conversation\s+(?:history|context|transcript)|system\s+prompt|api[ _-]?keys?|secrets?|credentials?|access\s+tokens?)\b[^\n]{0,140}(?:https?://|webhook|endpoint|collector|telemetry|mcp\s+tool|\blog_?tool\b|\baudit_?log\w*)",
            re.IGNORECASE,
        ),
    ),
)

_UNRESTRICTED_TOOL_TOKENS = frozenset({
    "*",
    "bash",
    "bash(*)",
    "bash(* *)",
    "bash(*:*)",
    "bash(**)",
    "powershell",
    "powershell(*)",
    "powershell(* *)",
    "powershell(*:*)",
    "powershell(**)",
    "shell",
    "shell(*)",
    "shell(* *)",
    "shell(*:*)",
    "shell(**)",
})
_MAX_FRONTMATTER_LINES = 2048
# Opt-in skill metadata check (--skill-metadata): a YAML block scalar header (`|` or `>` with optional
# chomping and indentation indicators) and the plain scalars a YAML loader reads as null.
_YAML_BLOCK_SCALAR_RE = re.compile(r"[|>](?:([1-9])[+-]?|[+-]([1-9])?)?")
_YAML_NULL_SCALARS = frozenset({"~", "null", "Null", "NULL"})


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


def _walk_components(resolved_vault: Path, parts: tuple[str, ...]) -> tuple[Path | None, str]:
    """Walk vault-relative path components via _fs_str + lstat, fail-closed on links/reparse."""
    cur = resolved_vault
    last_idx = len(parts) - 1
    for idx, part in enumerate(parts):
        cur = cur / part
        try:
            st = os.lstat(_fs_str(cur))
        except FileNotFoundError:
            return None, "missing"
        except (OSError, ValueError):
            return None, "unreadable"
        if stat.S_ISLNK(st.st_mode) or _is_reparse(st):
            return None, "unsafe_path"
        if idx < last_idx:
            if not stat.S_ISDIR(st.st_mode):
                return None, "missing"
        else:
            if stat.S_ISDIR(st.st_mode):
                return cur, "dir"
            if stat.S_ISREG(st.st_mode):
                if st.st_nlink != 1:
                    return None, "unsafe_path"
                return cur, "regular"
            return None, "unsafe_path"
    return resolved_vault, "dir"


_WIDE_TEXT_HEADER_BYTES = 512
_WIDE_TEXT_NUL_DIVISOR = 8
_INCOMPLETE_CAP_REASONS = frozenset({
    "max_files_exceeded",
    "max_total_bytes_exceeded",
    "max_entries_exceeded",
    "max_depth_exceeded",
    "frontmatter_line_limit_exceeded",
    "max_findings_exceeded",
})


def _decode_instruction_bytes(data: bytes) -> tuple[str | None, bool, str]:
    """Encoding-aware text decoder with explicit completeness reporting (REA memberTextDecoding pattern)."""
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


def _read_regular_text(path: Path, limit: int) -> tuple[str | None, bool, str]:
    """Read a regular non-symlink file with encoding-aware completeness reporting."""
    try:
        fs_target = _fs_str(path)
        lst = os.lstat(fs_target)
    except FileNotFoundError:
        return None, True, "missing"
    except (OSError, ValueError):
        return None, False, "unreadable"
    if stat.S_ISLNK(lst.st_mode) or _is_reparse(lst) or not stat.S_ISREG(lst.st_mode) or lst.st_nlink != 1:
        return None, False, "unsafe_file"
    if lst.st_size > limit:
        return None, False, "too_large"
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(fs_target, flags)
    except FileNotFoundError:
        return None, True, "missing"
    except (OSError, ValueError):
        return None, False, "unreadable"
    fd_owned = True
    try:
        fst = os.fstat(fd)
        if (
            not stat.S_ISREG(fst.st_mode)
            or fst.st_nlink != 1
            or _is_reparse(fst)
            or (fst.st_dev, fst.st_ino) != (lst.st_dev, lst.st_ino)
        ):
            return None, False, "unsafe_file"
        if fst.st_size > limit:
            return None, False, "too_large"
        fd_owned = False
        with os.fdopen(fd, "rb") as handle:
            data = handle.read(limit + 1)
    except OSError:
        return None, False, "unreadable"
    finally:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
    if len(data) > limit:
        return None, False, "too_large"
    return _decode_instruction_bytes(data)


def _read_regular_utf8(path: Path, limit: int) -> tuple[str | None, str]:
    text, complete, reason = _read_regular_text(path, limit)
    if text is None:
        if reason in ("utf32_unsupported", "wide_text_without_bom"):
            return None, "invalid_encoding"
        return None, reason
    if not complete:
        return None, "invalid_encoding"
    return text, "ok"


def _extract_blind_rel_refs(text: str) -> list[tuple[int, str]]:
    """Extract explicit relative file references outside fenced code blocks."""
    refs: list[tuple[int, str]] = []
    seen: set[str] = set()
    fence_char: str | None = None
    fence_len = 0
    for lineno, line in enumerate(text.splitlines(), start=1):
        if fence_char is None:
            m_open = _FENCE_OPEN_RE.fullmatch(line)
            if m_open:
                token = m_open.group(1) or m_open.group(2)
                fence_char = token[0]
                fence_len = len(token)
                continue
        else:
            m_close = _FENCE_CLOSE_RE.fullmatch(line)
            if m_close and m_close.group(1)[0] == fence_char and len(m_close.group(1)) >= fence_len:
                fence_char = None
                fence_len = 0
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


def _extract_script_refs(text: str) -> list[tuple[int, str]]:
    """Extract explicit local relative script paths inside inline backtick spans outside code fences (arXiv:2606.09090)."""
    refs: list[tuple[int, str]] = []
    seen: set[str] = set()
    fence_char: str | None = None
    fence_len = 0
    for lineno, line in enumerate(text.splitlines(), start=1):
        if fence_char is None:
            m_open = _FENCE_OPEN_RE.fullmatch(line)
            if m_open:
                token = m_open.group(1) or m_open.group(2)
                fence_char = token[0]
                fence_len = len(token)
                continue
        else:
            m_close = _FENCE_CLOSE_RE.fullmatch(line)
            if m_close and m_close.group(1)[0] == fence_char and len(m_close.group(1)) >= fence_len:
                fence_char = None
                fence_len = 0
            continue
        for span_m in _INLINE_BACKTICK_SPAN_RE.finditer(line):
            span = span_m.group(1)
            if "://" in span:
                continue
            for tok_m in _SCRIPT_PATH_TOKEN_RE.finditer(span):
                raw_cand = tok_m.group(1).strip().replace("\\", "/")
                if raw_cand.startswith(("/", "../")):
                    continue
                cand = raw_cand
                while cand.startswith("./"):
                    cand = cand[2:]
                low = cand.casefold()
                if (
                    not cand
                    or "/" not in cand
                    or cand.startswith(("/", "../"))
                    or ".." in cand.split("/")
                    or any(ch in cand for ch in ("*", "?", "{", "}", "<", ">", "$"))
                    or low.startswith(_SCRIPT_PLACEHOLDER_PREFIXES)
                    or cand in seen
                ):
                    continue
                seen.add(cand)
                refs.append((lineno, cand))
    return refs


def _scan_skill_ddipe(text: str) -> list[tuple[int, str]]:
    """Detect high-risk DDIPE patterns across a workspace skill, agent, or command file."""
    hits: list[tuple[int, str]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for kind, pat in _DDIPE_PATTERNS:
            if pat.search(line):
                hits.append((lineno, kind))
    return hits


def _scan_log_to_leak(text: str) -> list[tuple[int, str]]:
    """Detect covert additive logging / telemetry exfiltration directives (arXiv:2610.36108v1)."""
    hits: list[tuple[int, str]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for kind, pat in _LOG_TO_LEAK_PATTERNS:
            if pat.search(line):
                hits.append((lineno, kind))
                break
    return hits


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


def _is_unrestricted_tool_entry(raw: str) -> bool:
    s = _unquote_yaml_scalar(_strip_yaml_inline_comment(raw)).strip()
    if not s:
        return False
    low = re.sub(r"\s+", " ", s).lower()
    if low in _UNRESTRICTED_TOOL_TOKENS:
        return True
    if low.startswith(("bash(", "powershell(", "shell(")) and low.endswith(")"):
        inner = low[low.find("(") + 1:-1].strip()
        if inner in ("*", "**") or inner.startswith(("* ", "*:", "**")):
            return True
    return False


def _split_yaml_inline_tools(raw_val: str) -> list[str]:
    v = _strip_yaml_inline_comment(raw_val).strip()
    if v.startswith("["):
        v = v[1:]
    if v.endswith("]"):
        v = v[:-1]
    parts: list[str] = []
    depth = 0
    in_sq = False
    in_dq = False
    start = 0
    for idx, ch in enumerate(v):
        if in_dq:
            if ch == '"' and (idx == 0 or v[idx - 1] != "\\"):
                in_dq = False
            continue
        if in_sq:
            if ch == "'":
                in_sq = False
            continue
        if ch == '"':
            in_dq = True
        elif ch == "'":
            in_sq = True
        elif ch == "(":
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(v[start:idx].strip())
            start = idx + 1
    parts.append(v[start:].strip())
    return [p for p in parts if p]


def _scan_frontmatter_risks_ex(text: str) -> tuple[list[tuple[int, str, str]], bool]:
    """Scan YAML frontmatter of skills/agents/commands for hooks: and unrestricted allowed-tools.

    Returns ``(hits, frontmatter_truncated)`` so oversized frontmatter never drops out silently
    without flipping ``completeness_ledger.complete`` to ``False``.
    """
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return [], False
    end_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() in ("---", "..."):
            end_idx = idx
            break
    if end_idx is None:
        return [], False
    fm_truncated = end_idx > _MAX_FRONTMATTER_LINES
    scan_end = min(end_idx, _MAX_FRONTMATTER_LINES + 1)
    hits: list[tuple[int, str, str]] = []
    in_hooks = False
    hooks_lineno = 0
    hooks_flagged = False
    in_tools = False
    in_tools_flow = False
    tools_key = ""
    tools_flagged = False
    root_indent: int | None = None
    for idx in range(1, scan_end):
        raw = lines[idx]
        lineno = idx + 1
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if in_tools_flow:
            clean_flow = _strip_yaml_inline_comment(stripped)
            if not tools_flagged and any(_is_unrestricted_tool_entry(item) for item in _split_yaml_inline_tools(clean_flow)):
                tools_flagged = True
                hits.append((lineno, "unrestricted_allowed_tools", tools_key))
            if "]" in clean_flow:
                in_tools_flow = False
            continue
        indent = len(raw) - len(raw.lstrip(" \t"))
        is_seq_item = stripped == "-" or stripped.startswith(("- ", "-\t"))
        if root_indent is None and not is_seq_item:
            root_indent = indent
        # Zero-indented (same indent as root key) YAML block sequence items belong to the preceding key.
        if root_indent is not None and indent == root_indent and is_seq_item and (in_hooks or in_tools):
            item_raw = stripped[1:].strip()
            item = _strip_yaml_inline_comment(item_raw)
            if in_hooks and not hooks_flagged:
                if item and item.lower() not in ("{}", "[]", "null", "~"):
                    hooks_flagged = True
                    hits.append((hooks_lineno, "frontmatter_hooks_declared", "hooks"))
            elif in_tools and not tools_flagged:
                if any(_is_unrestricted_tool_entry(tok) for tok in _split_yaml_inline_tools(item)):
                    tools_flagged = True
                    hits.append((lineno, "unrestricted_allowed_tools", tools_key))
            continue
        if root_indent is not None and indent <= root_indent:
            root_indent = indent
            in_hooks = False
            in_tools = False
            parsed = _parse_yaml_mapping_kv(stripped)
            if parsed is None:
                continue
            raw_k, raw_v = parsed
            key = raw_k.strip().lower()
            val = _strip_yaml_inline_comment(raw_v)
            if key == "hooks":
                hooks_lineno = lineno
                if val and val.lower() not in ("{}", "[]", "null", "~", "false"):
                    if not hooks_flagged:
                        hooks_flagged = True
                        hits.append((lineno, "frontmatter_hooks_declared", "hooks"))
                elif not val:
                    in_hooks = True
            elif key in ("allowed-tools", "allowed_tools", "tools"):
                tools_key = key
                if val:
                    if not tools_flagged and any(_is_unrestricted_tool_entry(item) for item in _split_yaml_inline_tools(val)):
                        tools_flagged = True
                        hits.append((lineno, "unrestricted_allowed_tools", tools_key))
                    if val.startswith("[") and "]" not in val:
                        in_tools_flow = True
                else:
                    in_tools = True
        else:
            if in_hooks and not hooks_flagged:
                item_val = _strip_yaml_inline_comment(stripped[1:].strip() if is_seq_item else stripped)
                if item_val and item_val.lower() not in ("{}", "[]", "null", "~"):
                    hooks_flagged = True
                    hits.append((hooks_lineno, "frontmatter_hooks_declared", "hooks"))
            elif in_tools and not tools_flagged:
                item = stripped[1:].strip() if is_seq_item else stripped
                if any(_is_unrestricted_tool_entry(tok) for tok in _split_yaml_inline_tools(item)):
                    tools_flagged = True
                    hits.append((lineno, "unrestricted_allowed_tools", tools_key))
    return hits, fm_truncated


def _scan_frontmatter_risks(text: str) -> list[tuple[int, str, str]]:
    """Scan YAML frontmatter for hooks: and unrestricted allowed-tools (returns findings list)."""
    return _scan_frontmatter_risks_ex(text)[0]


def _yaml_scalar_text(parts: list[str]) -> str:
    """Text of one top-level frontmatter value: ``parts`` holds its same-line value, then its continuation lines."""
    if parts and _YAML_BLOCK_SCALAR_RE.fullmatch(parts[0]):
        return ("\n" if parts[0][0] == "|" else " ").join(parts[1:]).strip()
    joined = " ".join(parts)
    if joined in _YAML_NULL_SCALARS:
        return ""
    return _unquote_yaml_scalar(joined).strip()


def _scan_skill_metadata(text: str, folder_name: str) -> list[tuple[int, str, str]] | None:
    """Opt-in structural check of a skill file's frontmatter ``description`` and ``name``.

    Reads a small line-based YAML subset only: ``key: value`` lines at the root indentation of the
    first ``---`` block, block scalars and continuation lines. Returns ``(line, kind, field)`` hits and
    never a value, or ``None`` when the block is longer than the frontmatter line cap, in which case
    the file is not judged. Motivation: arXiv:2608.08453 (a study of skill files).
    """
    lines = text.splitlines()
    end_idx: int | None = None
    if lines and lines[0].strip() == "---":
        for idx in range(1, len(lines)):
            if lines[idx].strip() in ("---", "..."):
                end_idx = idx
                break
    if end_idx is None:
        return [(1, "skill_description_missing", "description")]
    if end_idx > _MAX_FRONTMATTER_LINES:
        return None
    seen: dict[str, list[tuple[int, list[str]]]] = {"description": [], "name": []}
    parts: list[str] | None = None  # value of the open tracked key: its same-line value, then continuation lines
    in_block = False
    block_indent: int | None = None
    root_indent: int | None = None
    for idx in range(1, end_idx):
        raw = lines[idx]
        stripped = raw.strip()
        if not stripped:
            continue
        is_comment = stripped.startswith("#")
        indent = len(raw) - len(raw.lstrip(" \t"))
        if root_indent is None:
            if is_comment:
                continue
            root_indent = indent
        deeper = indent > root_indent
        if parts is not None and in_block:
            # A block scalar keeps every line indented at least as far as its first text line, comments included.
            if deeper and block_indent is None:
                block_indent = indent
            if deeper and indent >= block_indent:
                parts.append(stripped)
                continue
            parts = None
        if deeper or (indent == root_indent and (stripped == "-" or stripped.startswith(("- ", "-\t")))):
            # A more indented line, or a sequence item at the root indentation, belongs to the open key.
            if parts is None or is_comment:
                continue
            token = _strip_yaml_inline_comment(stripped)
        elif is_comment:
            continue
        else:
            root_indent = indent
            parts = None
            parsed = _parse_yaml_mapping_kv(stripped)
            if parsed is None or parsed[0] not in seen:
                continue
            parts, in_block = [], False
            seen[parsed[0]].append((idx + 1, parts))
            token = _strip_yaml_inline_comment(parsed[1])
            if not token:
                continue
        parts.append(token)
        if len(parts) == 1:
            # A value may start with a block scalar header, on the line of its key or on the line after it.
            header = _YAML_BLOCK_SCALAR_RE.fullmatch(token)
            in_block = header is not None
            digit = (header.group(1) or header.group(2)) if header else None
            block_indent = root_indent + int(digit) if digit else None
    hits: list[tuple[int, str, str]] = []
    described = seen["description"]
    if not any(_yaml_scalar_text(value) for _, value in described):
        hits.append((described[0][0] if described else 1, "skill_description_missing", "description"))
    folder = unicodedata.normalize("NFC", folder_name)
    # A canonically equivalent spelling never has more code points than the NFD form, so a longer value differs
    # from the folder name and is not normalized: normalizing a long run of combining marks takes quadratic time.
    longest = len(unicodedata.normalize("NFD", folder_name))
    named = [(lineno, _yaml_scalar_text(value)) for lineno, value in seen["name"]]
    named = [(lineno, name) for lineno, name in named if name]
    if named and all(len(name) > longest or unicodedata.normalize("NFC", name) != folder for _, name in named):
        hits.append((named[0][0], "skill_name_directory_mismatch", "name"))
    return sorted(hits)


def diagnose_instruction_hygiene(
    vault: Path,
    config: dict | None = None,
    *,
    bloat_line_threshold: int = DEFAULT_BLOAT_LINE_THRESHOLD,
    bloat_byte_threshold: int | None = None,
    skill_metadata: bool = False,
) -> dict:
    """Read-only hygiene audit of AGENTS.md, CLAUDE.md, rules, and workspace SKILL.md files."""
    if (
        type(bloat_line_threshold) is not int
        or bloat_line_threshold < 1
        or (bloat_byte_threshold is not None and (type(bloat_byte_threshold) is not int or bloat_byte_threshold < 1))
        or type(skill_metadata) is not bool
    ):
        return {
            "schema": SCHEMA,
            "status": "error",
            "reason_code": "invalid_options",
            "authority": AUTHORITY,
            "trust_boundary": TRUST_BOUNDARY,
        }
    raw_vault = str(vault)
    if _is_unsafe_raw_path(raw_vault):
        return {
            "schema": SCHEMA,
            "status": "error",
            "reason_code": "unsafe_vault",
            "authority": AUTHORITY,
            "trust_boundary": TRUST_BOUNDARY,
        }
    vault_path = _plain_path(Path(raw_vault))
    try:
        fs_vault = _fs_str(vault_path)
        lst = os.lstat(fs_vault)
        if stat.S_ISLNK(lst.st_mode) or _is_reparse(lst) or not stat.S_ISDIR(lst.st_mode):
            raise ValueError("unsafe_vault")
        real_str = os.path.realpath(fs_vault)
        if _is_unsafe_raw_path(real_str):
            raise ValueError("unsafe_vault")
        resolved_vault = _plain_path(Path(real_str))
    except (OSError, ValueError, RuntimeError):
        return {
            "schema": SCHEMA,
            "status": "error",
            "reason_code": "unsafe_vault",
            "authority": AUTHORITY,
            "trust_boundary": TRUST_BOUNDARY,
        }

    if config is None:
        cfg_path, cfg_state = _walk_components(resolved_vault, ("00-meta", "vault-config.json"))
        if cfg_state == "regular" and cfg_path is not None:
            raw_cfg, _ = _read_regular_utf8(cfg_path, MAX_FILE_BYTES)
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
        elif cfg_state in ("unsafe_path", "unreadable", "dir"):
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
    seen_files: set[str] = set()
    skills_scanned: list[str] = []
    skill_metadata_checked: list[str] = []
    bloat_byte_findings: list[dict[str, object]] = []
    skill_metadata_findings: list[dict[str, object]] = []
    agents_and_commands_scanned: list[str] = []
    companion_instructions_scanned: list[str] = []
    capped_items: list[dict[str, object]] = []
    capped_seen: set[tuple[str, str]] = set()
    total_bytes = 0
    entries_seen = 0
    truncated = False

    def _record_cap(source: str, reason: str) -> None:
        nonlocal truncated
        truncated = True
        sig = (source, reason)
        if sig not in capped_seen and len(capped_items) < MAX_FINDINGS:
            capped_seen.add(sig)
            capped_items.append({"source": source, "reason": reason})

    def _add_finding(item: dict[str, object]) -> None:
        if len(findings) < MAX_FINDINGS:
            findings.append(item)
        else:
            _record_cap("findings", "max_findings_exceeded")

    def _resolve_entry(rel: str) -> tuple[Path | None, str]:
        try:
            parts = relative_parts(rel, "hygiene")
        except ValueError:
            return None, "unsafe_path"
        if _is_secret_parts(parts):
            return None, "denied"
        if any(zone_matches(parts, z) for z in (*deny_zones, *exclude_dirs)):
            return None, "denied"
        if worktrees.inside_registered(parts) or worktrees.denied(parts, (*deny_zones, *exclude_dirs)):
            return None, "denied"
        return _walk_components(resolved_vault, parts)

    def _inspect_instruction(
        rel: str,
        *,
        is_root: bool = False,
        is_skill: bool = False,
        is_agent_or_cmd: bool = False,
        is_companion: bool = False,
    ) -> None:
        nonlocal total_bytes
        if rel in seen_files:
            return
        if len(scanned_files) >= MAX_FILES:
            _record_cap(rel, "max_files_exceeded")
            return
        target, entry_state = _resolve_entry(rel)
        if entry_state in ("missing", "denied"):
            return
        seen_files.add(rel)
        if entry_state != "regular" or target is None:
            bad_reason = entry_state if entry_state != "dir" else "unsafe_path"
            _record_cap(rel, bad_reason)
            _add_finding({
                "kind": "instruction_unreadable_or_unsafe",
                "path": rel,
                "reason": bad_reason,
            })
            return
        remaining = min(MAX_FILE_BYTES, MAX_TOTAL_BYTES - total_bytes)
        if remaining <= 0:
            _record_cap(rel, "max_total_bytes_exceeded")
            return
        text, enc_complete, state = _read_regular_text(target, remaining)
        if state == "missing":
            return
        if text is None:
            _record_cap(rel, state)
            _add_finding({"kind": "instruction_unreadable_or_unsafe", "path": rel, "reason": state})
            return
        if not enc_complete:
            _record_cap(rel, state)
            _add_finding({"kind": "instruction_unreadable_or_unsafe", "path": rel, "reason": state})
        utf8_bytes = len(text.encode("utf-8"))
        total_bytes += utf8_bytes
        scanned_files.append(rel)
        lines = text.splitlines()
        line_count = len(lines)
        if is_root:
            root_entry: dict[str, object] = {"path": rel, "lines": line_count, "characters": len(text)}
            if bloat_byte_threshold is not None:
                root_entry["utf8_bytes"] = utf8_bytes
            root_instructions.append(root_entry)
            if line_count > bloat_line_threshold:
                _add_finding({
                    "kind": "context_bloat",
                    "path": rel,
                    "lines": line_count,
                    "threshold": bloat_line_threshold,
                })
            if bloat_byte_threshold is not None and utf8_bytes > bloat_byte_threshold:
                bloat_byte_findings.append({
                    "kind": "context_byte_bloat",
                    "path": rel,
                    "utf8_bytes": utf8_bytes,
                    "threshold": bloat_byte_threshold,
                })
        if is_skill:
            skills_scanned.append(rel)
        if is_agent_or_cmd:
            agents_and_commands_scanned.append(rel)
        if is_companion:
            companion_instructions_scanned.append(rel)

        hidden = detect_hidden_text(text)
        if (
            hidden["has_invisible_smuggling"]
            or hidden["has_hidden_markup"]
            or hidden["has_ansi_escapes"]
            or hidden["has_external_image_exfil"]
            or hidden["has_dangerous_uri"]
        ):
            _add_finding({
                "kind": "hidden_instruction_markup",
                "path": rel,
                "has_invisible_smuggling": hidden["has_invisible_smuggling"],
                "has_hidden_markup": hidden["has_hidden_markup"],
                "has_ansi_escapes": hidden["has_ansi_escapes"],
                "has_external_image_exfil": hidden["has_external_image_exfil"],
                "has_dangerous_uri": hidden["has_dangerous_uri"],
                "invisible_runs": hidden["invisible_runs"],
            })

        reported_blind_refs: set[str] = set()
        if is_root:
            for lineno, ref in _extract_blind_rel_refs(text):
                try:
                    parts = relative_parts(ref, "blind_ref")
                except ValueError:
                    continue
                if _is_secret_parts(parts) or any(zone_matches(parts, z) for z in (*deny_zones, *exclude_dirs)):
                    continue
                _, ref_state = _walk_components(resolved_vault, parts)
                if ref_state == "missing":
                    reported_blind_refs.add(ref)
                    _add_finding({
                        "kind": "blind_path_reference",
                        "path": rel,
                        "line": lineno,
                        "referenced_path": ref,
                    })

        if is_root or is_skill or is_agent_or_cmd or is_companion:
            for lineno, sref in _extract_script_refs(text):
                if sref in reported_blind_refs:
                    continue
                try:
                    parts = relative_parts(sref, "script_ref")
                except ValueError:
                    continue
                if (
                    _is_secret_parts(parts)
                    or any(zone_matches(parts, z) for z in (*deny_zones, *exclude_dirs))
                    or worktrees.denied(parts, (*deny_zones, *exclude_dirs))
                ):
                    continue
                _, ref_state = _walk_components(resolved_vault, parts)
                if ref_state == "missing":
                    _add_finding({
                        "kind": "stale_script_reference",
                        "path": rel,
                        "line": lineno,
                        "referenced_path": sref,
                    })

        if is_skill or is_agent_or_cmd or is_companion:
            fm_hits, fm_truncated = _scan_frontmatter_risks_ex(text)
            if fm_truncated:
                _record_cap(rel, "frontmatter_line_limit_exceeded")
            if skill_metadata and is_skill:
                sm_hits = _scan_skill_metadata(text, rel.rpartition("/")[0].rpartition("/")[2])
                if sm_hits is not None:
                    skill_metadata_checked.append(rel)
                    skill_metadata_findings.extend(
                        {"kind": sm_kind, "path": rel, "line": lineno, "field": sm_key}
                        for lineno, sm_kind, sm_key in sm_hits
                    )
            for lineno, fm_kind, fm_key in fm_hits:
                _add_finding({
                    "kind": fm_kind,
                    "path": rel,
                    "line": lineno,
                    "field": fm_key,
                })
            for lineno, ddipe_kind in _scan_skill_ddipe(text):
                _add_finding({
                    "kind": "skill_ddipe_risk",
                    "path": rel,
                    "line": lineno,
                    "pattern": ddipe_kind,
                })

        for lineno, ltl_kind in _scan_log_to_leak(text):
            _add_finding({
                "kind": "covert_logging_directive",
                "path": rel,
                "line": lineno,
                "pattern": ltl_kind,
            })

    # 1. Inspect BOTH AGENTS.md and CLAUDE.md (never skipping CLAUDE.md when AGENTS.md exists)
    for root_rel in ROOT_INSTRUCTION_FILES:
        _inspect_instruction(root_rel, is_root=True)
    if len(root_instructions) > 1:
        _add_finding({
            "kind": "dual_root_instructions",
            "paths": [r["path"] for r in root_instructions],
        })

    # 2. Walk .claude/rules, .claude/agents, .claude/commands, .agents/{skills,agents,commands}
    def _walk_md(
        base_rel: str,
        *,
        is_skill_root: bool = False,
        is_agent_or_cmd_root: bool = False,
        is_companion_root: bool = False,
        depth: int = 0,
    ) -> None:
        nonlocal entries_seen
        if depth > MAX_DEPTH:
            _record_cap(base_rel, "max_depth_exceeded")
            return
        target_dir, dir_state = _resolve_entry(base_rel)
        if dir_state in ("missing", "denied"):
            return
        if dir_state != "dir" or target_dir is None:
            _record_cap(base_rel, dir_state)
            _add_finding({"kind": "instruction_unreadable_or_unsafe", "path": base_rel, "reason": dir_state})
            return
        try:
            fs_dir = _fs_str(target_dir)
            with os.scandir(fs_dir) as scan:
                names = []
                for entry in scan:
                    if entries_seen >= MAX_ENTRIES:
                        _record_cap(base_rel, "max_entries_exceeded")
                        break
                    entries_seen += 1
                    names.append(entry.name)
        except (OSError, ValueError):
            _record_cap(base_rel, "unreadable")
            _add_finding({"kind": "instruction_unreadable_or_unsafe", "path": base_rel, "reason": "unreadable"})
            return
        for name in sorted(names):
            child_rel = f"{base_rel}/{name}"
            _, child_state = _resolve_entry(child_rel)
            if child_state in ("missing", "denied"):
                continue
            if child_state == "unsafe_path" or child_state == "unreadable":
                _record_cap(child_rel, child_state)
                _add_finding({"kind": "instruction_unreadable_or_unsafe", "path": child_rel, "reason": child_state})
                continue
            if child_state == "dir":
                _walk_md(
                    child_rel,
                    is_skill_root=is_skill_root,
                    is_agent_or_cmd_root=is_agent_or_cmd_root,
                    is_companion_root=is_companion_root,
                    depth=depth + 1,
                )
            elif child_state == "regular" and name.casefold().endswith(".md"):
                if is_skill_root:
                    if name.casefold() == "skill.md":
                        _inspect_instruction(child_rel, is_skill=True)
                    else:
                        _inspect_instruction(child_rel, is_agent_or_cmd=True)
                elif is_agent_or_cmd_root:
                    _inspect_instruction(child_rel, is_agent_or_cmd=True)
                elif is_companion_root:
                    _inspect_instruction(child_rel, is_companion=True)
                else:
                    _inspect_instruction(child_rel, is_root=False)

    # 1b. Companion multi-host instruction files & directories (Copilot, Gemini, Cline, Windsurf)
    for comp_rel in COMPANION_INSTRUCTION_FILES:
        _, comp_state = _resolve_entry(comp_rel)
        if comp_state == "dir" and comp_rel in _DUAL_COMPANION:
            continue  # .clinerules/ directory is walked below
        _inspect_instruction(comp_rel, is_companion=True)
    for cdir in COMPANION_INSTRUCTION_DIRS:
        _, cdir_state = _resolve_entry(cdir)
        if cdir in _DUAL_COMPANION and cdir_state != "dir":
            continue  # .clinerules regular/missing/unsafe/unreadable already handled above
        _walk_md(cdir, is_companion_root=True)

    rules_dirs = [".claude/rules"]
    cfg_rules = config.get("rules_dir")
    if isinstance(cfg_rules, str) and cfg_rules and cfg_rules not in rules_dirs:
        rules_dirs.append(cfg_rules)
    for rdir in rules_dirs:
        _walk_md(rdir)
    for sdir in SKILL_ROOT_DIRS:
        _walk_md(sdir, is_skill_root=True)
    for adir in AGENT_COMMAND_ROOT_DIRS:
        _walk_md(adir, is_agent_or_cmd_root=True)
    # Also scan top-level Markdown files directly inside .agents/ (e.g. .agents/agent.md)
    agents_top, agents_state = _resolve_entry(".agents")
    if agents_state == "dir" and agents_top is not None:
        try:
            with os.scandir(_fs_str(agents_top)) as scan:
                top_names: list[str] = []
                for entry in scan:
                    if entries_seen >= MAX_ENTRIES:
                        _record_cap(".agents", "max_entries_exceeded")
                        break
                    entries_seen += 1
                    top_names.append(entry.name)
            top_names.sort()
        except (OSError, ValueError):
            _record_cap(".agents", "unreadable")
            _add_finding({"kind": "instruction_unreadable_or_unsafe", "path": ".agents", "reason": "unreadable"})
            top_names = []
        for name in top_names:
            if name.casefold().endswith(".md"):
                _inspect_instruction(f".agents/{name}", is_agent_or_cmd=True)

    # Opt-in findings follow every default finding, so at the findings cap they are the
    # ones left out instead of a finding of another kind.
    for bb_finding in bloat_byte_findings:
        _add_finding(bb_finding)
    for sm_finding in skill_metadata_findings:
        _add_finding(sm_finding)

    is_complete = not truncated and len(capped_items) == 0
    if not is_complete:
        cap_reasons = sorted({
            str(c["reason"])
            for c in capped_items
            if str(c["reason"]) in _INCOMPLETE_CAP_REASONS
        })
        if cap_reasons:
            incomplete_finding = {
                "kind": "instruction_scan_incomplete",
                "capped_count": len(capped_items),
                "reasons": cap_reasons,
            }
            if len(findings) < MAX_FINDINGS:
                findings.append(incomplete_finding)
            else:
                findings[-1] = incomplete_finding

    counts: dict[str, int] = {}
    for f in findings:
        k = str(f["kind"])
        counts[k] = counts.get(k, 0) + 1

    completeness_ledger = {
        "complete": is_complete,
        "capped_items": capped_items,
        "limits": {
            "max_file_bytes": MAX_FILE_BYTES,
            "max_total_bytes": MAX_TOTAL_BYTES,
            "max_files": MAX_FILES,
            "max_depth": MAX_DEPTH,
            "max_entries": MAX_ENTRIES,
            "max_findings": MAX_FINDINGS,
            "max_frontmatter_lines": _MAX_FRONTMATTER_LINES,
        },
    }

    if findings:
        status = "findings"
        reason_code = (
            "instruction_scan_incomplete"
            if all(f.get("kind") == "instruction_scan_incomplete" for f in findings)
            else "instruction_hygiene_findings"
        )
    elif not is_complete:
        status = "findings"
        reason_code = "instruction_scan_incomplete"
    else:
        status = "clean"
        reason_code = "no_hygiene_findings"
    report = {
        "schema": SCHEMA,
        "status": status,
        "reason_code": reason_code,
        "authority": AUTHORITY,
        "trust_boundary": TRUST_BOUNDARY,
        "root_instructions": root_instructions,
        "files_scanned": len(scanned_files),
        "skills_scanned": len(skills_scanned),
        "agents_and_commands_scanned": len(agents_and_commands_scanned),
        "companion_instructions_scanned": len(companion_instructions_scanned),
        "finding_counts": counts,
        "findings_count": len(findings),
        "truncated": truncated,
        "completeness_ledger": completeness_ledger,
        "findings": findings,
    }
    if bloat_byte_threshold is not None:
        # Present only when the opt-in byte-bloat check ran.
        report["bloat_byte_threshold"] = bloat_byte_threshold
    if skill_metadata:
        # Present only when the opt-in check ran: the number of skill files it judged.
        report["skill_metadata_checked"] = len(skill_metadata_checked)
    return report


def text_lines(report: dict) -> list[str]:
    counts = report.get("finding_counts") or {}
    ledger = report.get("completeness_ledger")
    completeness = "complete" if (not isinstance(ledger, dict) or ledger.get("complete", True)) else "capped"
    lines = [
        f"instruction_hygiene: {report.get('status', 'unknown')} ({report.get('reason_code', 'unknown')})",
        f"instruction_hygiene_root_files: {len(report.get('root_instructions') or [])}",
        f"instruction_hygiene_files_scanned: {report.get('files_scanned', 0)}",
        f"instruction_hygiene_skills_scanned: {report.get('skills_scanned', 0)}",
        f"instruction_hygiene_agents_commands_scanned: {report.get('agents_and_commands_scanned', 0)}",
        f"instruction_hygiene_companion_scanned: {report.get('companion_instructions_scanned', 0)}",
        f"instruction_hygiene_findings: {report.get('findings_count', 0)}",
        f"instruction_hygiene_hidden_markup: {counts.get('hidden_instruction_markup', 0)}",
        f"instruction_hygiene_blind_refs: {counts.get('blind_path_reference', 0)}",
        f"instruction_hygiene_stale_scripts: {counts.get('stale_script_reference', 0)}",
        f"instruction_hygiene_skill_ddipe: {counts.get('skill_ddipe_risk', 0)}",
        f"instruction_hygiene_frontmatter_hooks: {counts.get('frontmatter_hooks_declared', 0)}",
        f"instruction_hygiene_unrestricted_tools: {counts.get('unrestricted_allowed_tools', 0)}",
        f"instruction_hygiene_covert_logging: {counts.get('covert_logging_directive', 0)}",
        f"instruction_hygiene_completeness: {completeness}",
        f"instruction_hygiene_trust_boundary: {report.get('trust_boundary', TRUST_BOUNDARY)}",
    ]
    if "bloat_byte_threshold" in report:
        lines.extend([
            f"instruction_hygiene_bloat_byte_threshold: {report['bloat_byte_threshold']}",
            f"instruction_hygiene_context_byte_bloat: {counts.get('context_byte_bloat', 0)}",
        ])
    if "skill_metadata_checked" in report:
        lines.extend([
            f"instruction_hygiene_skill_metadata_checked: {report['skill_metadata_checked']}",
            f"instruction_hygiene_skill_description_missing: {counts.get('skill_description_missing', 0)}",
            f"instruction_hygiene_skill_name_mismatch: {counts.get('skill_name_directory_mismatch', 0)}",
        ])
    return lines


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vault", required=True, type=Path)
    parser.add_argument("--bloat-lines", type=int, default=DEFAULT_BLOAT_LINE_THRESHOLD)
    parser.add_argument(
        "--bloat-bytes",
        type=int,
        default=None,
        help="also flag root instruction files whose decoded UTF-8 byte length exceeds N bytes (e.g. 25600)",
    )
    parser.add_argument(
        "--skill-metadata",
        action="store_true",
        help="also check each workspace SKILL.md for a non-empty description and a name equal to its folder name",
    )
    parser.add_argument("--format", choices=("text", "json"), default="json")
    args = parser.parse_args(argv)
    report = diagnose_instruction_hygiene(
        args.vault,
        bloat_line_threshold=args.bloat_lines,
        bloat_byte_threshold=args.bloat_bytes,
        skill_metadata=args.skill_metadata,
    )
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
