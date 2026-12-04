# agentic-vault:adapter deny-guard engine=0.67.0
"""deny-guard.py - opt-in deny-zone guard for Claude Code PreToolUse hooks.

ASCII only, Python 3.10+ standard library only. The plugin ships this file in
assets/adapters/deny-guard/ with ps-parse.ps1, its PowerShell parser. Nothing
installs them by default: a user who wants the guard copies both byte for
byte to 00-meta/scripts/ in the vault and merges settings-hooks.json into
.claude/settings.local.json (guide.md). The hook runs this file as
python -X utf8 -I <file>, so it needs no shebang line.

Contract:
  - Input: one PreToolUse hook input (JSON) on stdin. The vault root is
    CLAUDE_PROJECT_DIR. Deny zones are deny_zones in 00-meta/vault-config.json,
    or the template defaults when that file cannot be read or the list is
    invalid (one stderr line says so).
  - Output: nothing (no decision: the normal permission flow goes on), or one
    JSON object whose hookSpecificOutput.permissionDecision is "deny" or
    "ask". It never answers "allow", so it can only narrow what the
    permission system lets through. The exit code is always 0; an internal
    error becomes "ask".
  - Without CLAUDE_PROJECT_DIR it writes one stderr line and decides nothing.

What it checks:
  - Read, Edit, Write, NotebookEdit: every string field whose key ends in
    "path". No such field is an input shape the guard does not know: ask.
  - Glob: path and pattern. Grep: path and glob (its pattern is the text to
    find, not a path). A search without a path starts in the working
    directory and may walk through a zone; that is not denied.
  - Bash, and Monitor, whose command runs in the Bash tool's shell (a
    WebSocket watch, ws without a command, runs nothing: no decision): a
    raw-text pre-filter for zone names (the last segment of each zone), guard
    control names and, on Windows, 8.3 short names that can stand for them
    (90-ASS~1), then shlex words. A literal word that resolves into a zone
    returns deny. The text after a ':' is a path too (git REV:PATH, :PATH,
    :N:PATH, pathspec magic such as :/PATH, host:PATH), checked from the
    working directory, the vault root and the repository root. Words that
    name a zone without opening it are exempt: the destination of a move
    that keeps existing files (mv -n or --no-clobber, git mv without -f) or a
    new folder (mkdir), which the vault rules use to quarantine files, echo or
    printf text sent to a file, a git commit or tag message, and the value of
    an exclude option (--exclude, --exclude-dir, --ignore-dir, --ignore=VALUE,
    --ignore VALUE only for ls and ag, a '!' glob). A move into a zone that may
    replace a file there returns ask. Paths built at run time return ask, and
    so does a zone name inside $(...), backticks or after a here-document
    (<<), exempt word or not: the shell may run that text. The Claude Code
    commit form "$(cat <<'EOF' ... EOF)" is text.
  - PowerShell: the same pre-filter (a backtick, PowerShell's escape
    character, does not hide a zone name). Only on a hit, ps-parse.ps1 next
    to this file parses the command in a Windows PowerShell child process
    (PARSE_TIMEOUT seconds) without running it. A literal string, redirection
    target or pipeline input that resolves into a zone returns deny. A parse
    error, a parser failure or timeout, a construct evaluated at run time
    (Invoke-Expression, Start-Process, Invoke-Command, & or . on a script
    block, dot-sourcing, -EncodedCommand, a provider path outside the file
    system, variables, operators, method calls, expandable strings, another
    shell), a relative path in a command that also changes the location
    (Set-Location, cd), or a zone name that is no literal path returns ask.
    PowerShell has none of the Bash exceptions.
  - Working trees: a path also counts from the top of each working tree of the
    vault's own repository that holds it, so a copy of a zone in a linked tree
    is closed, in or outside the vault, and so is the main checkout when
    CLAUDE_PROJECT_DIR is a linked tree. A linked tree is a folder whose .git
    file names <common>/worktrees/<name>. Another repository, a submodule and a
    nested clone keep the root rule. Guard controls are not re-read this way.
  - Edit, Write and NotebookEdit on the guard's own controls
    (00-meta/vault-config.json, the .claude folder and .claude/settings*.json,
    this script and ps-parse.ps1), and shell words that name them, return ask.

A guard, not a sandbox: it does not see files that a started program opens by
itself, paths assembled at run time that never spell a zone name, searches
that start above a zone, a junction swapped after the check, or tools that its
hook matcher leaves out.
"""
from __future__ import annotations

import base64
import fnmatch
import functools
import json
import os
import re
import shlex
import stat
import subprocess
import sys
import unicodedata
from typing import Sequence


DENY = "deny"
ASK = "ask"
DEFAULT_DENY_ZONES = (
    "10-inbox/_processed", "20-knowledge/_archive", "50-projects/_completed",
    "90-assets", ".obsidian",
)
CONFIG_REL = "00-meta/vault-config.json"
GUARD_REL = "00-meta/scripts/deny-guard.py"
PARSER_REL = "00-meta/scripts/ps-parse.ps1"
PARSER_NAME = "ps-parse.ps1"  # looked up next to this file, wherever it is installed
PARSE_TIMEOUT = 5.0  # seconds for the PowerShell parser child; the hook allows 10
CONTROL_NAMES = ("settings.json", "settings.local.json", "vault-config.json", "deny-guard.py", "ps-parse.ps1")
PATH_TOOLS = ("Read", "Edit", "Write", "NotebookEdit", "Glob", "Grep")
WRITE_TOOLS = ("Edit", "Write", "NotebookEdit")
# Monitor runs its command in the Bash tool's shell, under Bash permission rules (Claude Code tools reference).
SHELL_TOOLS = ("Bash", "PowerShell", "Monitor")
MAX_LABEL = 120

_WINDOWS = os.name == "nt"
_CASELESS_PATHS = sys.platform == "darwin"  # macOS volumes ignore case unless formatted otherwise
_MSYS_DRIVE_RE = re.compile(r"^/([A-Za-z])(?=/|$)")
_DEVICE_PREFIX_RE = re.compile(r"^[\\/]{2}[?.][\\/](?=[A-Za-z]:)")
_ROOTED_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|[\\/~])")
_WILDCARD_RE = re.compile(r"[*?\[{]|[@+*?!]\(")
_EXTGLOB_RE = re.compile(r"[@+*?!]\(")
_RUNTIME_RE = re.compile(r"[$`]")
_RUNTIME_TEXT_RE = re.compile(r"`|\$\S")
_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")
# Guard control names in text. .claude counts as the folder itself, with a wildcard name right
# inside it (.claude/*.json) or with a path that ends in '.' or '..' (.claude/rules/..), not as
# part of a deeper path such as ~/.claude/plugins/cache/...; Windows drops trailing dots and
# spaces from a name.
_CONTROL_TEXT_RE = re.compile(
    r"vault-config\.json|deny-guard\.py|ps-parse\.ps1|settings[^\s/\\'\"]*\.json"
    r"|\.claude[. ]*(?:[\\/]+[^\s\\/'\"]*[*?\[{][^\s\\/'\"]*|[\\/]+(?:[^\s\\/'\"]+[\\/]+)*\.\.?)?[\\/]*"
    r"(?=$|[\s'\"`:;&|()<>,{}*?\[])")
_SHELL_FLAG_RE = re.compile(r"-[a-z]*c")
# A Windows 8.3 short name in text (90-ASS~1, SETTIN~1.JSO): one to six characters, '~' and digits.
_SHORT_NAME_RE = re.compile(
    r"(?:^|(?<=[\s\\/'\"`=:;&|()<>,{}]))([^\s\\/'\"`=:;&|()<>,{}.~*?\[\]]{1,6})~[0-9]{1,6}"
    r"(?=$|[\s\\/.'\"`:;&|()<>,}*?\[])")
_SHORT_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'()-@^_`{}~")
_HEX_DIGITS = frozenset("0123456789ABCDEF")
_DRIVE_ROOT_RE = re.compile(r"^[A-Za-z]:(?:[\\/]|$)")

# Shell operators. shlex merges a run of these characters into one word; a
# newline is an operator here, so the next line starts a new command.
_OPERATOR_CHARS = "();<>|&\n"
_REDIRECTS = frozenset({">", ">>", "<", "<<", "<<<", ">&", "<&", ">|", "<>", "&>", "&>>"})
_STDOUT_REDIRECTS = frozenset({">", ">>", ">|", ">&", "&>", "&>>"})
# Redirect targets that are streams, not files (/dev/null only discards): a
# pipe or $(...) can read what goes there.
_STREAM_TARGET_RE = re.compile(r"^/(?:dev/(?!null$)|proc/)")
# Options whose value (--name=VALUE or the next word) is a pattern of files to
# leave out. Only these names: a flag such as --exclude-vcs, --ignore-backups or
# --delete-excluded takes no value, so the word after it stays an operand, and
# an option that reads a file (--exclude-from, --ignore-file, --ignore-path)
# opens what it names.
_EXCLUDE_OPTIONS = frozenset({"--exclude", "--exclude-dir", "--ignore", "--ignore-dir"})
# ripgrep's --ignore takes no value (it turns --no-ignore off), so the word after
# a bare --ignore is its value only for the commands where --ignore names a
# pattern; --ignore=VALUE stays exempt everywhere.
_IGNORE_VALUE_COMMANDS = frozenset({"ls", "ag"})
# Appended to a descriptor number that touches its redirect (the 2 of 2>&1), so
# that shlex keeps it apart from an operand that is a number (mv a b 2 > f).
_IO_MARK = "\x01"
_DIGITS = "0123456789"
_WORD_BREAKS = " \t\r\n;&|()<>"
# The commit form Claude Code writes: git commit -m "$(cat <<'EOF' ... EOF)".
_HEREDOC_TEXT_RE = re.compile(r"\$\(cat <<[ \t]*'([A-Za-z_][A-Za-z0-9_]*)'[ \t]*\n")
_CLOSE_PAREN_RE = re.compile(r"[ \t]*\)")
_CASE_RE = re.compile(r"\bcase\b")
_KEYWORDS = frozenset({"!", "{", "}", "do", "then", "else", "elif", "if", "while", "until", "time"})
_CD_COMMANDS = frozenset({"cd", "pushd", "popd"})
_SOURCE_COMMANDS = frozenset({"eval", "source", "."})
_TEXT_COMMANDS = frozenset({"echo", "printf"})
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish", "busybox"})
_INTERPRETERS = _SHELLS | frozenset({
    "python", "py", "pypy", "node", "nodejs", "deno", "bun", "perl", "ruby", "php",
    "lua", "pwsh", "powershell", "cmd", "osascript", "rscript",
})
_INLINE_FLAGS = frozenset({
    "-c", "-e", "--eval", "-p", "--print", "-r", "-command", "-encodedcommand",
    "-enc", "-ec", "/c", "/k",
})

# PowerShell. Cmdlets resolve relative paths against the location, which these
# commands (and their aliases) change.
_PS_LOCATION_COMMANDS = frozenset({
    "set-location", "sl", "cd", "chdir", "push-location", "pushd", "pop-location", "popd",
})
# After a location change only these stay fixed on Windows: \x and ~ follow the
# current drive and provider, which Set-Location also changes.
_PS_FIXED_PATH_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|[\\/]{2})")
# The same test as Test-ProviderPath in ps-parse.ps1: FileSystem::path (with or
# without a module name) is a file path; any other Provider::path, or a drive
# name longer than one letter (HKLM:, Env:, a PSDrive) not followed by a space
# ("note: x" is text), is not. A $ starts a variable ("$env:X\a"), not a drive.
_PS_FILESYSTEM_RE = re.compile(r"^\s*(?:[^\s:\\/$]+\\)?filesystem::", re.IGNORECASE)
_PS_PROVIDER_RE = re.compile(r"^\s*(?:[^\s:\\/$]+\\)?[^\s:\\/$]+::|^\s*[^\s:\\/$]{2,}:(?!\s)")
_PS_FLAG_LABELS = {
    "invoke_expression": "Invoke-Expression",
    "start_process": "Start-Process",
    "invoke_command": "Invoke-Command",
    "script_block_call": "& or . on a script block or a value",
    "dot_source": "dot-sourcing",
    "encoded_command": "-EncodedCommand",
    "provider_path": "a provider path outside the file system",
    "expression": "variables, operators, method calls or script blocks",
}
_PS_COUNT_KEYS = ("errors", "expandable")
_PS_TEXT_KEYS = ("strings", "expandable_strings", "flags")


# This file is copied into vaults and run alone by the hook, so it cannot
# import the plugin's vault_paths.py. The block below holds verbatim copies of
# vault_paths.fold_path_part and vault_paths.zone_matches;
# tests/test_rule_sources.py fails if they drift.
# --- BEGIN SHARED ZONE RULE (verbatim copies of vault_paths.fold_path_part and zone_matches) ---
def fold_path_part(part: str) -> str:
    """Return one path segment in the form deny and exclude zones compare.

    Case and Unicode normalization are ignored: two segments fold to the same
    text exactly when they are canonical caseless matches (NFD, casefold, NFD),
    and the result is returned in NFC. ASCII text needs casefold only.
    """
    if part.isascii():
        return part.casefold()
    return unicodedata.normalize(
        "NFC", unicodedata.normalize("NFD", unicodedata.normalize("NFD", part).casefold())
    )


def zone_matches(parts: Sequence[str], zone: str) -> bool:
    """Return True when a deny/exclude zone covers a path, ignoring case and Unicode normalization.

    A one-segment zone ("90-assets") matches that component at any depth; a
    longer zone ("10-inbox/_processed") matches only as a prefix from the root.
    """
    zone_parts = tuple(
        fold_path_part(part) for part in zone.replace("\\", "/").split("/") if part
    )
    if not zone_parts:
        return False
    folded = tuple(fold_path_part(part) for part in parts)
    if len(zone_parts) == 1:
        return zone_parts[0] in folded
    return folded[: len(zone_parts)] == zone_parts
# --- END SHARED ZONE RULE ---


def normalize_zone(value: object) -> str | None:
    """Return a deny zone as a relative '/' path, or None when it is unusable.

    Looser than the healthcheck's config check (no device-name or character
    rules) because a zone here is only compared, never opened: every zone the
    healthcheck accepts is accepted here with the same normalized text.
    """
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or text.startswith(("//", "\\\\")) or re.match(r"^[A-Za-z]:", text):
        return None
    text = text.replace("\\", "/")
    if text.startswith("/"):
        return None
    for part in text.split("/"):
        if part in ("", ".", "..") or any(ord(char) < 32 for char in part):
            return None
    return text


def load_zones(vault: str) -> tuple[tuple[str, ...], str | None]:
    """Return the deny zones and, when the template defaults replaced them, why."""
    try:
        with open(os.path.join(vault, *CONFIG_REL.split("/")), "rb") as handle:
            data = json.loads(handle.read().decode("utf-8-sig"))
    except FileNotFoundError:
        return DEFAULT_DENY_ZONES, f"{CONFIG_REL} was not found"
    except (OSError, UnicodeDecodeError, ValueError):
        return DEFAULT_DENY_ZONES, f"{CONFIG_REL} could not be read as JSON"
    if not isinstance(data, dict):
        return DEFAULT_DENY_ZONES, f"{CONFIG_REL} is not a JSON object"
    if "deny_zones" not in data:
        return DEFAULT_DENY_ZONES, None  # the healthcheck uses the same default
    zones = data["deny_zones"]
    if not isinstance(zones, list):
        return DEFAULT_DENY_ZONES, "deny_zones is not a list"
    normalized = []
    for zone in zones:
        clean = normalize_zone(zone)
        if clean is None:
            return DEFAULT_DENY_ZONES, "deny_zones holds an entry that is not a relative path"
        normalized.append(clean)
    return tuple(normalized), None


# -- reasons: fixed wording around the zone name ---------------------------------

def _label(text: str) -> str:
    return text if len(text) <= MAX_LABEL else text[:MAX_LABEL] + "..."


def _deny_target(tool: str, zone: str) -> str:
    return (f"the {tool} target is inside the deny zone '{_label(zone)}' (deny_zones in "
            f"{CONFIG_REL}). The vault rules keep deny zones unread and unchanged; leave this "
            "path alone or ask the user.")


def _deny_pattern(what: str, zone: str) -> str:
    return (f"{what} reaches into the deny zone '{_label(zone)}' (deny_zones in {CONFIG_REL}). "
            "The vault rules keep deny zones unread; search outside them.")


def _deny_shell(zone: str) -> str:
    return (f"this command names a path inside the deny zone '{_label(zone)}' (deny_zones in "
            f"{CONFIG_REL}). Shell commands do not read or change deny zones; mv -n or git mv "
            "into a zone, mkdir, echo or printf text, commit messages and exclude options are "
            "the exceptions. To search notes for the zone name, use the Grep tool.")


def _ask_replace(zone: str) -> str:
    return (f"this move may replace a file inside the deny zone '{_label(zone)}' (deny_zones in "
            f"{CONFIG_REL}): mv without -n (or --no-clobber) and git mv -f overwrite an existing "
            "file. Quarantine moves use mv -n or git mv; confirm only if you asked to replace a "
            "file there.")


def _deny_git_add(zone: str) -> str:
    return (f"this git add names a path inside the deny zone '{_label(zone)}' (deny_zones in "
            f"{CONFIG_REL}). To stage files moved into a zone, move them with git mv, which stages "
            "the move, or stage a folder outside the zone that holds them.")


def _deny_powershell(zone: str) -> str:
    return (f"this PowerShell command names a path inside the deny zone '{_label(zone)}' (deny_zones in "
            f"{CONFIG_REL}). PowerShell commands do not read or change deny zones and have none of the "
            "Bash exceptions: to move a file into a zone, use mv -n or git mv in the Bash tool; to search "
            "notes for the zone name, use the Grep tool.")


def _ask_wildcard(what: str, zone: str) -> str:
    return (f"{what} has a wildcard next to the deny zone name '{_label(zone)}', so the guard "
            "cannot tell whether it reaches the zone.")


def _ask_control(subject: str, control: str) -> str:
    return (f"{subject} {control}, which controls the deny-zone guard. Confirm only if you "
            "asked for this change.")


def _ask_unchecked(zone: str | None, why: str) -> str:
    what = f"the deny zone '{_label(zone)}'" if zone else "a deny-zone guard control"
    return f"this command names {what} but {why}, so the guard cannot check it."


# -- paths ------------------------------------------------------------------------

def _native(text: str) -> str:
    """Map an MSYS drive path (/d/x) and a \\\\?\\ prefix to a Windows path."""
    if not _WINDOWS:
        return text
    text = _DEVICE_PREFIX_RE.sub("", text)
    match = _MSYS_DRIVE_RE.match(text)
    if match:
        text = match.group(1).upper() + ":/" + text[2:].lstrip("/")
    return text


def _fold_part(part: str) -> str:
    # Windows ignores an alternate data stream suffix and trailing dots or
    # spaces when it opens a path component, so "90-assets." is "90-assets".
    if _WINDOWS:
        part = part.split(":", 1)[0].rstrip(" .")
    return part


def _fold_path(path: str) -> str:
    """The form paths are compared in: normcase (case and separators on Windows); decomposed and casefolded on macOS.

    The decomposition comes first: casefold turns U+0345 into a starter, after which the marks
    of a name could no longer reorder to a zone's folded spelling (fold_path_part).
    """
    path = os.path.normcase(path)
    return unicodedata.normalize("NFD", path).casefold() if _CASELESS_PATHS else path


def _relative(path: str, root: str) -> tuple[str, ...] | None:
    if path == root:
        return ()
    prefix = root if root.endswith(os.sep) else root + os.sep
    if not path.startswith(prefix):
        return None
    return tuple(_fold_part(part) for part in path[len(prefix):].split(os.sep) if part)


def _is_unc(path: str) -> bool:
    return path.startswith(("\\\\", "//"))


def _literal_prefix(text: str, stop: int) -> str:
    """The folders of text before index stop, ending with a separator, or ''."""
    head = text[:stop]
    cut = max(head.rfind("/"), head.rfind("\\"))
    return head[:cut + 1] if cut >= 0 else ""


_CONTROL_TARGETS = (*CONTROL_NAMES, ".claude")


def _norm_pattern_segs(pattern: str) -> list[str]:
    norm_segs: list[str] = []
    for seg in (s for s in re.split(r"[\\/]+", pattern) if s):
        if seg == ".":
            continue
        if seg == "..":
            if norm_segs and norm_segs[-1] != "..":
                norm_segs.pop()
            else:
                norm_segs.append(seg)
            continue
        norm_segs.append(seg)
    return norm_segs


def _seg_matches_claude(seg: str, *, negate_brackets: bool = True) -> bool:
    cleaned = seg.rstrip(". ") if _WINDOWS else seg
    if not cleaned:
        return False
    if cleaned.casefold() == ".claude":
        return True
    return _WILDCARD_RE.search(cleaned) is not None and _brace_dp_matches_zone(
        cleaned, ".claude", negate_brackets=negate_brackets
    )


def _claude_dir_targeted_no_brace(pattern: str, *, negate_brackets: bool = True) -> bool:
    norm_segs = _norm_pattern_segs(pattern)
    if not norm_segs:
        return False
    if _seg_matches_claude(norm_segs[-1], negate_brackets=negate_brackets):
        return True
    if len(norm_segs) >= 2 and _seg_matches_claude(norm_segs[-2], negate_brackets=negate_brackets):
        child = norm_segs[-1].rstrip(". ") if _WINDOWS else norm_segs[-1]
        child_fold = child.casefold()
        if _WILDCARD_RE.search(child) is not None and (
            any(fnmatch.fnmatchcase(name, child_fold) for name in CONTROL_NAMES)
            or any(
                _brace_dp_matches_zone(child, name, negate_brackets=negate_brackets)
                for name in CONTROL_NAMES
            )
        ):
            return True
    return False


def _claude_dir_targeted(pattern: str, *, negate_brackets: bool = True) -> bool:
    if not _has_brace_pattern(pattern):
        return _claude_dir_targeted_no_brace(pattern, negate_brackets=negate_brackets)
    for branch in _expand_simple_braces(pattern):
        if _claude_dir_targeted_no_brace(branch, negate_brackets=negate_brackets):
            return True
    first_brace = pattern.find("{")
    prefix_segs = _norm_pattern_segs(pattern[:first_brace]) if first_brace > 0 else []
    brace_tail = pattern[first_brace:] if first_brace >= 0 else pattern
    last_brace = pattern.rfind("}")
    brace_inner = (
        pattern[first_brace:last_brace + 1]
        if first_brace >= 0 and last_brace > first_brace
        else brace_tail
    )
    has_traversal_chars = (
        ("/" in brace_tail or "\\" in brace_tail)
        and (".." in brace_tail or "." in brace_inner)
    )
    # Only run whole-pattern DP for .claude when prefix is not already deep inside .claude/<a>/<b>/...
    # unless the brace suffix can form a parent-directory traversal back to .claude.
    if not has_traversal_chars:
        for idx, seg in enumerate(prefix_segs):
            if _seg_matches_claude(seg, negate_brackets=negate_brackets) and len(prefix_segs) - idx >= 2:
                return False
    return _brace_dp_matches_zone(pattern, ".claude", negate_brackets=negate_brackets)


def _may_match_control(pattern: str, *, negate_brackets: bool = True) -> bool:
    if _has_brace_pattern(pattern):
        if any(_brace_dp_matches_zone(pattern, name, negate_brackets=negate_brackets) for name in CONTROL_NAMES):
            return True
        if _claude_dir_targeted(pattern, negate_brackets=negate_brackets):
            return True
        for branch in _expand_simple_braces(pattern):
            b_segs = _norm_pattern_segs(branch)
            if not b_segs:
                continue
            b_last = (b_segs[-1].rstrip(". ") if _WINDOWS else b_segs[-1]).casefold()
            if b_last and any(fnmatch.fnmatchcase(name, b_last) for name in _CONTROL_TARGETS):
                return True
        return False
    norm_segs = _norm_pattern_segs(pattern)
    if not norm_segs:
        return False
    raw_last = norm_segs[-1].rstrip(". ") if _WINDOWS else norm_segs[-1]
    if not raw_last:
        return False
    folded_last = raw_last.casefold()
    return (
        any(fnmatch.fnmatchcase(name, folded_last) for name in _CONTROL_TARGETS)
        or any(_brace_dp_matches_zone(raw_last, name, negate_brackets=negate_brackets) for name in CONTROL_NAMES)
        or _claude_dir_targeted_no_brace(pattern, negate_brackets=negate_brackets)
    )


def _short_stem(name: str) -> str | None:
    """The upper-case characters that a Windows 8.3 short name of name starts with.

    Windows drops leading dots, the extension and the other dots and spaces, and
    writes + , ; = [ ] as '_'. None for any other character (non-ASCII text goes
    through the code page), so that any short name may stand for such a name.
    """
    text = name.lstrip(".").upper()
    if "." in text:
        text = text[:text.rindex(".")]
    stem: list[str] = []
    for char in text.replace(".", "").replace(" ", ""):
        if char in _SHORT_CHARS:
            stem.append(char)
        elif char in "+,;=[]":
            stem.append("_")
        else:
            return None
    return "".join(stem) or None


def _short_alias(base: str, stem: str | None) -> bool:
    """True when a short name whose part before '~' is base can stand for a name with this stem.

    Windows writes the first characters of the stem and ~N (90-ASS~1, 90-AS~10)
    or, once four such names exist, the first two characters (one for a
    one-letter stem), four hex digits of a hash and ~N (90A1B2~1).
    """
    base = base.upper()
    if stem is None:
        return True
    prefix = stem[:2]
    return stem.startswith(base) or (base.startswith(prefix) and len(base) == len(prefix) + 4
                                     and set(base[len(prefix):]) <= _HEX_DIGITS)


_CONTROL_STEMS = tuple(_short_stem(name) for name in (*CONTROL_NAMES, ".claude"))


# The hook runs this file alone, so it cannot import vault_worktrees.py either.
# The block below is its verbatim copy; tests/test_vault_worktrees.py fails if they drift.
# --- BEGIN SHARED WORKTREE RULE (verbatim copy of vault_worktrees.py) ---
GITFILE_LIMIT = 4096  # a .git file holds one path


def _git_toplevel(start: str) -> str | None:
    """The nearest folder at or above start that holds .git (a repository or worktree root), or None."""
    current = start
    for _ in range(256):
        try:
            if os.path.exists(os.path.join(current, ".git")):
                return current
        except (OSError, ValueError):
            return None
        parent = os.path.dirname(current)
        if parent == current:
            return None
        current = parent
    return None


def _other_share(path: str, anchor: str) -> bool:
    """True for a UNC path on another share than anchor, which is never looked up."""
    drive = os.path.splitdrive(path)[0]
    return drive.startswith("\\\\") and os.path.normcase(drive) != os.path.normcase(os.path.splitdrive(anchor)[0])


def _canonical_path(path: str) -> str:
    """The form two repository paths are compared in: links resolved, case folded as the file system does."""
    try:
        text = os.path.realpath(path)
    except (OSError, ValueError):
        text = path
    if text.startswith("\\\\?\\"):
        text = text[4:]
    text = os.path.normcase(text)
    return text.casefold() if sys.platform == "darwin" else text


def _small_text(path: str) -> str | None:
    """The text of a small regular file, or None for anything else."""
    try:
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode) or info.st_size > GITFILE_LIMIT:
            return None
        with open(path, "rb") as handle:
            return handle.read(GITFILE_LIMIT + 1).decode("utf-8")
    except (OSError, ValueError):
        return None


def gitfile_target(directory: str) -> str | None:
    """The path that a regular .git file in directory names, or None for anything else."""
    text = _small_text(os.path.join(directory, ".git"))
    if text is None or not text.startswith("gitdir:"):
        return None
    value = text[len("gitdir:"):].strip()
    if not value or any(ord(char) < 32 for char in value):
        return None
    return os.path.normpath(os.path.join(directory, value))


def repository_common(directory: str) -> str | None:
    """The common git directory of the working tree at directory, in _canonical_path form, or None."""
    marker = os.path.join(directory, ".git")
    try:
        if stat.S_ISDIR(os.lstat(marker).st_mode):
            return _canonical_path(marker)
    except (OSError, ValueError):
        return None
    target = gitfile_target(directory)
    if target is None or _other_share(target, directory):
        return None
    if os.path.basename(os.path.dirname(target)) == "worktrees" and os.path.isfile(os.path.join(target, "commondir")):
        target = os.path.dirname(os.path.dirname(target))
    return _canonical_path(target)


def linked_worktree(directory: str, common: str) -> bool:
    """True when directory is a linked working tree of the repository whose common git directory is common.

    The gitdir value must be <common>/worktrees/<name>: not a submodule, whose
    value is .../modules/<name>, and not a tree of another repository. The
    admin folder itself may be gone: the copy of the vault is still there.
    """
    target = gitfile_target(directory)
    if target is None or os.path.basename(os.path.dirname(target)) != "worktrees":
        return False
    owner = os.path.dirname(os.path.dirname(target))
    return not _other_share(owner, common) and _canonical_path(owner) == common


def registered_worktree(directory: str, common: str) -> bool:
    """True when directory is a linked tree and git's admin folder names it back.

    git keeps <common>/worktrees/<name>/gitdir, the path of the tree's .git file.
    A .git file written by hand has no such record, and neither has a copy whose
    admin folder is gone. Only a walk or a backup needs this answer, because it
    leaves the folder out: a zone stays closed on linked_worktree alone.
    """
    if not linked_worktree(directory, common):
        return False
    admin = gitfile_target(directory)
    text = None if admin is None else _small_text(os.path.join(admin, "gitdir"))
    value = "" if text is None else text.strip()
    if not value or any(ord(char) < 32 for char in value):
        return False
    named = os.path.normpath(os.path.join(admin, value))
    return not _other_share(named, directory) and _canonical_path(named) == _canonical_path(
        os.path.join(directory, ".git"))


def vault_prefix(vault: str, top: str) -> tuple:
    """The vault's folder inside a working tree whose top is top, case folded."""
    relative = os.path.relpath(vault, top)
    return () if relative == os.curdir else tuple(part.casefold() for part in relative.split(os.sep))


def tree_tails(root: str, parts, common: str, counts=linked_worktree) -> list:
    """What follows each tree on a path below root, outermost tree first."""
    found: list = []
    current = root
    for index, part in enumerate(parts):
        current = os.path.join(current, part)
        if counts(current, common):
            found.append(tuple(parts[index + 1:]))
    return found


def tree_views(root: str, parts, common: str, prefix: tuple) -> tuple:
    """The path as the vault's own relative path in each linked tree it lies in."""
    size = len(prefix)
    return tuple(rest[size:] for rest in tree_tails(root, parts, common)
                 if tuple(part.casefold() for part in rest[:size]) == prefix)
# --- END SHARED WORKTREE RULE ---


class _Location:
    __slots__ = ("paths", "views", "tree_views")

    def __init__(self, paths: list[str], views: list[tuple[str, ...]],
                 tree_views: list[tuple[str, ...]] | None = None) -> None:
        self.paths = paths  # the lexical absolute path, then the resolved one
        self.views = views  # vault-relative parts of those that lie inside the vault
        # The same path from the vault's folder in a working tree of this repository: a zone
        # check only, so the vault's own controls and root contract stay as they are.
        self.tree_views = tree_views or []


# -- shell words ----------------------------------------------------------------

def _command_name(word: str) -> str:
    name = re.split(r"[\\/]", word)[-1].casefold()
    if name.endswith(".exe"):
        name = name[:-4]
    return re.sub(r"[0-9.]+$", "", name) or name


def _strip_comments(command: str) -> str:
    """Drop shell comments: '#' at the start of a word, up to the line end."""
    out: list[str] = []
    quote = ""
    index = 0
    size = len(command)
    while index < size:
        char = command[index]
        if quote:
            out.append(char)
            if char == "\\" and quote == '"' and index + 1 < size:
                out.append(command[index + 1])
                index += 1
            elif char == quote:
                quote = ""
        elif char == "\\" and index + 1 < size:
            out.append(char + command[index + 1])
            index += 1
        elif char in "'\"":
            quote = char
            out.append(char)
        elif char == "#" and (index == 0 or command[index - 1] in " \t\r\n;&|()<>"):
            end = command.find("\n", index)
            if end < 0:
                break
            index = end
            continue
        else:
            out.append(char)
        index += 1
    return "".join(out)


def _words(command: str) -> list[str]:
    """Split a shell command into words and operators (ValueError if unbalanced)."""
    lexer = shlex.shlex(command, posix=True, punctuation_chars=_OPERATOR_CHARS)
    lexer.whitespace_split = True
    lexer.whitespace = " \t\r"
    lexer.commenters = ""
    return list(lexer)


def _mark_io_numbers(command: str) -> str:
    """Mark each descriptor number written against its redirect (2>&1, 2>/dev/null, 1>f).

    shlex splits '2>&1' and '2 >&1' alike into '2', '>&' and '1'. The shell
    reads only an unquoted run of digits that starts a word and touches < or >
    as a descriptor; in 'mv a b 2 > f' the 2 is an operand. _IO_MARK after
    such a number lets _simple_commands drop it from the words.
    """
    out: list[str] = []
    quote = ""
    starts_word = True
    index = 0
    size = len(command)
    while index < size:
        char = command[index]
        if quote:
            if char == "\\" and quote == '"' and index + 1 < size:
                out.append(command[index:index + 2])
                index += 2
                continue
            if char == quote:
                quote = ""
        elif char == "\\" and index + 1 < size:
            out.append(command[index:index + 2])
            index += 2
            starts_word = False
            continue
        elif char in "'\"":
            quote = char
        elif char in _DIGITS and starts_word:
            end = index
            while end < size and command[end] in _DIGITS:
                end += 1
            out.append(command[index:end])
            if end < size and command[end] in "<>":
                out.append(_IO_MARK)
            index = end
            starts_word = False
            continue
        out.append(char)
        starts_word = not quote and char in _WORD_BREAKS
        index += 1
    return "".join(out)


def _is_operator(word: str) -> bool:
    return bool(word) and all(char in _OPERATOR_CHARS for char in word)


def _simple_commands(words: list[str]) -> list[list[tuple[str, str]]]:
    """Group words into simple commands; each word is (text, redirect or '').

    A redirect is its operator with the descriptor number in front when the
    command writes one against it ('2>&', '1>>'; _mark_io_numbers). The number
    is no word of the command.
    """
    commands: list[list[tuple[str, str]]] = [[]]
    redirect = ""
    number = ""
    for word in words:
        if _is_operator(word):
            if word in _REDIRECTS:
                redirect = number + word
            else:
                commands.append([])
                redirect = ""
            number = ""
            continue
        if word.endswith(_IO_MARK) and word[:-1].isdigit():
            number = word[:-1]
            continue
        commands[-1].append((word, redirect))
        redirect = ""
        number = ""
    return [command for command in commands if command]


def _writes_stdout_to_file(simple: list[tuple[str, str]]) -> bool:
    """True when the command's standard output ends in a file (> f, 1>> f, &> f).

    A redirect with a descriptor number other than 1 (2> f) moves another
    stream and does not count. The last redirect of standard output wins, as
    in the shell. A stream (/dev/stdout, /dev/fd/1, /proc/self/fd/1, >&2) or a
    target built at run time is no file: a pipe or $(...) can read what goes
    there.
    """
    to_file = False
    for target, redirect in simple:
        operator = redirect.lstrip(_DIGITS)
        number = redirect[:len(redirect) - len(operator)]
        if operator not in _STDOUT_REDIRECTS or number not in ("", "1"):
            continue  # 2> f moves standard error
        to_file = not (_STREAM_TARGET_RE.match(target) or _RUNTIME_RE.search(target)
                       or (operator == ">&" and (target.isdigit() or target == "-")))
    return to_file


def _head_index(plain: list[str]) -> int:
    """Index of the command word: after VAR=value prefixes and keywords such as do or then."""
    index = 0
    while index < len(plain) and (_ASSIGNMENT_RE.match(plain[index]) or plain[index] in _KEYWORDS):
        index += 1
    return index


def _move_destinations(args: list[str]) -> set[int]:
    """Indexes of the destination words in an mv argument list.

    Only plain forms count: SOURCE... DEST, -t DIR and --target-directory[=]DIR.
    A -t combined with other short options gives no destination, so every word
    stays checked.
    """
    operands: list[int] = []
    targets: set[int] = set()
    options = True
    take_next = False
    for index, word in enumerate(args):
        if take_next:
            targets.add(index)
            take_next = False
        elif options and word == "--":
            options = False
        elif options and word.startswith("--"):
            if word == "--target-directory":
                take_next = True
            elif word.startswith("--target-directory="):
                targets.add(index)
        elif options and word.startswith("-") and len(word) > 1:
            if word == "-t":
                take_next = True
            elif "t" in word[1:]:
                return set()
        else:
            operands.append(index)
    if targets:
        return targets
    return {operands[-1]} if len(operands) >= 2 else set()


def _move_keeps_files(args: list[str], git: bool) -> bool:
    """True when this mv or git mv (args after the command) refuses to replace an existing file.

    git mv refuses unless -f or --force is given. mv replaces files unless the
    last of -f, -i and -n is -n (GNU and BSD mv both let the last one win), or
    --no-clobber; --update=none and --update=none-fail skip existing files too.
    """
    mode = ""
    for word in args:
        if word == "--":
            break
        short = word.startswith("-") and not word.startswith("--") and len(word) > 1
        if git:
            if word == "--force" or (short and "f" in word[1:]):
                return False
        elif word in ("--no-clobber", "--update=none", "--update=none-fail"):
            mode = "n"
        elif word == "--force":
            mode = "f"
        elif word == "--interactive":
            mode = "i"
        elif word == "--exchange":
            return False  # swaps the two files
        elif short:
            for char in word[1:]:
                if char in "St":
                    break  # the rest is the option's value (-S SUFFIX, -t DIR)
                if char in "fin":
                    mode = char
    return git or mode == "n"


def _git_subcommand(plain: list[str], head_index: int) -> int | None:
    """Index of the git subcommand (the first word after git that is no option), or None."""
    if head_index >= len(plain) or _command_name(plain[head_index]) != "git":
        return None
    return next((index for index in range(head_index + 1, len(plain)) if not plain[index].startswith("-")), None)


def _exempt_words(plain: list[str], head_index: int, writes_file: bool) -> tuple[set[int], set[int]]:
    """Indexes of words whose zone names do not open the zone, and of move destinations that may replace a file.

    A move destination (mv, git mv) or a new folder (mkdir) puts files into a
    zone, which the vault rules use to quarantine processed notes; a move
    destination is exempt only when the move keeps existing files (mv -n,
    git mv without -f), and is returned second otherwise. Text that echo or
    printf writes to a file (echo 'zone/' >> .gitignore) and a git commit or
    tag message are text; echo output that goes to a pipe, a stream or into
    $(...) can become a path, so it stays checked. The value of an option in
    _EXCLUDE_OPTIONS (--exclude-dir=zone, --exclude-dir zone; a bare --ignore
    only for ls and ag) or a word starting with '!' (rg -g '!zone') leaves
    the zone out. Code inside an exempt word ($(...), backticks) is checked on
    its own (_code_spans).
    """
    exempt: set[int] = set()
    replacing: set[int] = set()
    head = _command_name(plain[head_index]) if head_index < len(plain) else ""
    value_next = False
    options = True
    for index, word in enumerate(plain):
        if value_next:
            exempt.add(index)  # the value of --exclude-dir zone
            value_next = False
            continue
        if word == "--":
            options = False  # what follows is an operand, even --exclude
        name, has_value = word.split("=", 1)[0], "=" in word
        if (word.startswith("!") and not word.startswith("!(")) or (options and has_value and name in _EXCLUDE_OPTIONS):
            exempt.add(index)
        value_next = (options and not has_value and name in _EXCLUDE_OPTIONS
                      and (name != "--ignore" or head in _IGNORE_VALUE_COMMANDS))
    if not head:
        return exempt, replacing
    start = head_index + 1
    if head == "mv":
        moved = {start + index for index in _move_destinations(plain[start:])}
        (exempt if _move_keeps_files(plain[start:], git=False) else replacing).update(moved)
    elif head == "mkdir":
        exempt.update(start + index for index, word in enumerate(plain[start:]) if not word.startswith("-"))
    elif head in _TEXT_COMMANDS and writes_file:
        exempt.update(range(start, len(plain)))
    elif head == "git":
        sub = _git_subcommand(plain, head_index)
        if sub is not None and plain[sub] == "mv":
            moved = {sub + 1 + index for index in _move_destinations(plain[sub + 1:])}
            (exempt if _move_keeps_files(plain[sub + 1:], git=True) else replacing).update(moved)
        elif sub is not None and plain[sub] in ("commit", "tag"):
            for index in range(sub + 1, len(plain)):
                word = plain[index]
                if word in ("-m", "--message") and index + 1 < len(plain):
                    exempt.add(index + 1)
                elif word.startswith("--message=") or (word.startswith("-m") and len(word) > 2):
                    exempt.add(index)
    return exempt, replacing


def _builds_at_run_time(plain: list[str], head_index: int) -> bool:
    """eval, source or '.', or an interpreter given inline code (sh -c, python -c)."""
    if head_index < len(plain) and _command_name(plain[head_index]) in _SOURCE_COMMANDS:
        return True
    for position, word in enumerate(plain):
        name = _command_name(word)
        if name not in _INTERPRETERS:
            continue
        for flag in plain[position + 1:]:
            lowered = flag.casefold()
            if lowered in _INLINE_FLAGS or (name in _SHELLS and _SHELL_FLAG_RE.fullmatch(lowered)):
                return True
    return False


# -- v0.64.0 shell/PowerShell obfuscation, sed, piped-decode & git-exec closures --

_STR_CONCAT_RE = re.compile(r"""['"][ \t\r\n`]*\+[ \t\r\n`]*['"]""")
_PAREN_SINGLE_LIT_RE = re.compile(r"""\(\s*(?:'([^'\r\n]*)'|"([^"\r\n]*)")\s*\)""")
_PS_JOIN_HINT_RE = re.compile(r"(?:-join\b|::(?:concat|join)\b)", re.IGNORECASE)
_PS_COMMA_JOIN_RE = re.compile(r"""['"][ \t\r\n`]*,[ \t\r\n`]*['"]""")
_B64_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/_-]{8,65536}={0,2}$")
_GIT_EXEC_CONFIG_KEYS = frozenset({
    "core.fsmonitor", "core.hookspath", "core.sshcommand", "core.pager",
    "core.editor", "core.gitproxy", "core.askpass", "diff.external",
    "credential.helper", "sequence.editor", "gpg.program",
    "uploadpack.packobjectshook", "include.path",
})
_GIT_CONFIG_READONLY_FLAGS = frozenset({
    "--get", "--get-all", "--get-regexp", "--get-urlmatch",
    "--list", "-l", "--unset", "--unset-all", "--remove-section",
    "--rename-section", "--show-origin", "--show-scope", "--name-only",
})
_GIT_CONFIG_READONLY_SUBS = frozenset({"get", "list", "unset"})
_GIT_CONFIG_VALUE_FLAGS = frozenset({
    "-f", "--file", "--blob", "--type", "--default", "-C", "--git-dir", "--work-tree",
})
_PS_BIN_NAMES = frozenset({"powershell", "pwsh"})
_PS_FLAG_PREFIXES = ("-", "/", "\u2013", "\u2014", "\u2015")
_PIPE_EXEC_HEADS = _SHELLS | _INTERPRETERS | _SOURCE_COMMANDS | frozenset({"xargs"})
_WRAPPER_COMMANDS = frozenset({
    "env", "command", "builtin", "exec", "nohup", "nice", "stdbuf", "timeout", "sudo", "doas", "time",
})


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


def _split_env_string(text: str) -> tuple[list[tuple[str, bool]] | None, bool]:
    """Split a GNU env -S / --split-string payload into (word, expands) tokens.

    Follows GNU coreutils env -S quoting and escape rules (single quotes keep
    text literally except \\\\ and \\'; double quotes and bare text accept the
    coreutils escapes; \\_ separates fields outside quotes and is a space inside
    them; \\c ends the string outside quotes; # starting a field begins a
    comment; ${NAME} marks runtime expansion). Returns (None, True) on
    malformed or oversized input so callers fail closed.
    """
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


def _unwrap_env_args(
    args: Sequence[str],
    *,
    env_assigns: list[str] | None = None,
    env_flags: set[str] | None = None,
) -> tuple[list[str], bool, bool, bool]:
    """Unwrap GNU env options, assignments, and -S/--split-string payloads.

    Returns (remaining_tokens, used_split_string, has_dynamic_expansion, is_malformed).
    When env_assigns is given, appends every NAME=VALUE assignment seen across options/splits.
    When env_flags is given, records 'chdir' whenever -C/--chdir changes the working directory.
    """
    queue: list[tuple[str, bool]] = [(tok, False) for tok in args]
    used_split = False
    dynamic_exp = False
    options = True
    split_depth = 0
    while queue:
        field, expands = queue.pop(0)
        if not options:
            if "=" in field and not field.startswith("="):
                if env_assigns is not None:
                    env_assigns.append(field)
                lhs = field.split("=", 1)[0]
                if expands and not _ENV_VALID_IDENT_RE.match(lhs):
                    dynamic_exp = True
                continue
            rem = [field] + [w for w, _ in queue]
            if expands or any(e for _, e in queue):
                dynamic_exp = True
            return rem, used_split, dynamic_exp, False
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
                        return [], True, dynamic_exp, True
                    attached, att_exp = queue.pop(0)
                    if att_exp:
                        dynamic_exp = True
            elif opt_name and any(long_opt.startswith(opt_name) for long_opt in _ENV_LONG_ARG_OPTS):
                if env_flags is not None and "chdir".startswith(opt_name):
                    env_flags.add("chdir")
                if sep == "":
                    if not queue:
                        return [], used_split, dynamic_exp, True
                    _, arg_exp = queue.pop(0)
                    if arg_exp:
                        dynamic_exp = True
                continue
            else:
                continue
        else:
            short_arg = _ENV_SHORT_ARG_RE.match(field)
            if field in _ENV_OPT_WITH_ARG or short_arg is not None:
                if env_flags is not None and (
                    field == "-C" or (short_arg is not None and "C" in field[: len(field) - len(short_arg.group(1))])
                ):
                    env_flags.add("chdir")
                if short_arg is None or short_arg.group(1) == "":
                    if not queue:
                        return [], used_split, dynamic_exp, True
                    _, arg_exp = queue.pop(0)
                    if arg_exp:
                        dynamic_exp = True
                continue
            short_split = _ENV_SHORT_SPLIT_RE.match(field)
            if short_split is not None:
                attached = short_split.group(1)
                if attached == "":
                    if not queue:
                        return [], True, dynamic_exp, True
                    attached, att_exp = queue.pop(0)
                    if att_exp:
                        dynamic_exp = True
        if attached is not None:
            used_split = True
            split_depth += 1
            if split_depth > 8:
                return [], True, dynamic_exp, True
            split_fields, bad = _split_env_string(attached)
            if bad or split_fields is None:
                return [], True, dynamic_exp, True
            if len(split_fields) + len(queue) > _ENV_MAX_SPLIT_TOKENS:
                return [], True, dynamic_exp, True
            queue = split_fields + queue
            continue
        if field.startswith("-"):
            continue
        if "=" in field and not field.startswith("="):
            if env_assigns is not None:
                env_assigns.append(field)
            lhs = field.split("=", 1)[0]
            if expands and not _ENV_VALID_IDENT_RE.match(lhs):
                dynamic_exp = True
            options = False
            continue
        rem = [field] + [w for w, _ in queue]
        if expands or any(e for _, e in queue):
            dynamic_exp = True
        return rem, used_split, dynamic_exp, False
    return [], used_split, dynamic_exp, False


_TIMEOUT_LONG_ARG_OPTS = ("kill-after", "signal")
_TIMEOUT_LONG_NOARG_OPTS = ("foreground", "preserve-status", "verbose", "help", "version")
_TIMEOUT_SHORT_ARG_RE = re.compile(r"^-[v]*[ks]$")
_NICE_LONG_ARG_OPTS = ("adjustment",)
_NICE_LONG_NOARG_OPTS = ("help", "version")
_STDBUF_LONG_ARG_OPTS = ("input", "output", "error")
_STDBUF_LONG_NOARG_OPTS = ("help", "version")
_SUDO_LONG_ARG_OPTS = (
    "user", "group", "close-from", "prompt", "host", "role", "type",
    "command-timeout", "chdir", "chroot", "other-user",
)
_SUDO_LONG_NOARG_OPTS = (
    "askpass", "background", "bell", "edit", "help", "stdin",
    "non-interactive", "preserve-env", "preserve-groups",
    "reset-timestamp", "remove-timestamp", "shell", "set-home",
    "login", "list", "validate", "version", "keep-timestamp",
)
_SUDO_SHORT_ARG_RE = re.compile(r"^-[AbBEHiKnPS]*[ugCphrtTDRU]$")


def _matches_gnu_long_arg_opt(
    word: str,
    arg_opts: tuple[str, ...],
    noarg_opts: tuple[str, ...] = (),
) -> bool:
    """Return True when word is an exact or unambiguous GNU getopt_long prefix taking a separate operand."""
    if not word.startswith("--") or len(word) <= 2 or "=" in word:
        return False
    name = word[2:]
    if name in arg_opts:
        return True
    if name in noarg_opts:
        return False
    arg_hits = [o for o in arg_opts if o.startswith(name)]
    noarg_hits = [o for o in noarg_opts if o.startswith(name)]
    return len(arg_hits) == 1 and len(noarg_hits) == 0


def _unwrap_command_with_env_split(
    plain: list[str],
    start: int,
    *,
    env_assigns: list[str] | None = None,
    env_flags: set[str] | None = None,
) -> tuple[list[str], int, bool, bool, bool]:
    """Advance past POSIX/GNU wrappers, expanding GNU env -S/--split-string payloads.

    Returns (eff_plain, eff_index, used_env_split, env_dynamic, env_malformed).
    """
    cur_plain = plain
    idx = start
    used_split = False
    env_dynamic = False
    env_malformed = False
    for _ in range(8):
        while idx < len(cur_plain) and (_ASSIGNMENT_RE.match(cur_plain[idx]) or cur_plain[idx] in _KEYWORDS):
            if env_assigns is not None and _ASSIGNMENT_RE.match(cur_plain[idx]):
                env_assigns.append(cur_plain[idx])
            idx += 1
        if idx >= len(cur_plain):
            return cur_plain, idx, used_split, env_dynamic, env_malformed
        head = _command_name(cur_plain[idx])
        if head not in _WRAPPER_COMMANDS:
            return cur_plain, idx, used_split, env_dynamic, env_malformed
        nxt = idx + 1
        if head == "env":
            rem, sp, dyn, bad = _unwrap_env_args(cur_plain[nxt:], env_assigns=env_assigns, env_flags=env_flags)
            used_split = used_split or sp
            env_dynamic = env_dynamic or dyn
            env_malformed = env_malformed or bad
            if bad:
                return [], 0, used_split, env_dynamic, True
            if sp:
                cur_plain = rem
                idx = 0
                continue
            if not rem:
                return cur_plain, len(cur_plain), used_split, env_dynamic, env_malformed
            idx = len(cur_plain) - len(rem)
            continue
        elif head == "exec":
            while nxt < len(cur_plain):
                w = cur_plain[nxt]
                if w == "--":
                    nxt += 1
                    break
                if w.startswith("-") and len(w) > 1 and not w.startswith("--"):
                    flags = w[1:]
                    take_next = False
                    for k, ch in enumerate(flags):
                        if ch == "a":
                            if k == len(flags) - 1:
                                take_next = True
                            break
                    nxt += 2 if take_next else 1
                    continue
                if w.startswith("-"):
                    nxt += 1
                    continue
                break
        elif head == "timeout":
            while nxt < len(cur_plain):
                w = cur_plain[nxt]
                if w == "--":
                    nxt += 1
                    break
                if (
                    w in ("-k", "--kill-after", "-s", "--signal")
                    or _TIMEOUT_SHORT_ARG_RE.match(w) is not None
                    or _matches_gnu_long_arg_opt(w, _TIMEOUT_LONG_ARG_OPTS, _TIMEOUT_LONG_NOARG_OPTS)
                ):
                    nxt += 2
                    continue
                if w.startswith("-"):
                    nxt += 1
                    continue
                # Skip the single required DURATION operand
                nxt += 1
                break
        elif head == "nice":
            while nxt < len(cur_plain):
                w = cur_plain[nxt]
                if w == "--":
                    nxt += 1
                    break
                if (
                    w in ("-n", "--adjustment")
                    or _matches_gnu_long_arg_opt(w, _NICE_LONG_ARG_OPTS, _NICE_LONG_NOARG_OPTS)
                ):
                    nxt += 2
                    continue
                if w.startswith("-"):
                    nxt += 1
                    continue
                break
        elif head == "stdbuf":
            while nxt < len(cur_plain):
                w = cur_plain[nxt]
                if w == "--":
                    nxt += 1
                    break
                if (
                    w in ("-i", "-o", "-e", "--input", "--output", "--error")
                    or _matches_gnu_long_arg_opt(w, _STDBUF_LONG_ARG_OPTS, _STDBUF_LONG_NOARG_OPTS)
                ):
                    nxt += 2
                    continue
                if w.startswith("-"):
                    nxt += 1
                    continue
                break
        elif head in ("sudo", "doas"):
            while nxt < len(cur_plain):
                w = cur_plain[nxt]
                if w == "--":
                    nxt += 1
                    break
                if env_flags is not None and (
                    w == "-D"
                    or (w.startswith("-") and not w.startswith("--") and "D" in w[1:])
                    or (w.startswith("--") and len(w) >= 5 and "chdir".startswith(w[2:].partition("=")[0]))
                ):
                    env_flags.add("chdir")
                if (
                    w in ("-u", "-g", "-C", "-p", "-h", "-r", "-t", "-T", "-D", "-R", "-U")
                    or _SUDO_SHORT_ARG_RE.match(w) is not None
                    or _matches_gnu_long_arg_opt(w, _SUDO_LONG_ARG_OPTS, _SUDO_LONG_NOARG_OPTS)
                ):
                    nxt += 2
                    continue
                if _ASSIGNMENT_RE.match(w):
                    if env_assigns is not None:
                        env_assigns.append(w)
                    nxt += 1
                    continue
                if w.startswith("-"):
                    nxt += 1
                    continue
                break
        else:
            while nxt < len(cur_plain):
                w = cur_plain[nxt]
                if w == "--":
                    nxt += 1
                    break
                if w.startswith("-"):
                    nxt += 1
                    continue
                break
        if nxt == idx:
            break
        idx = nxt
    while idx < len(cur_plain) and (_ASSIGNMENT_RE.match(cur_plain[idx]) or cur_plain[idx] in _KEYWORDS):
        if env_assigns is not None and _ASSIGNMENT_RE.match(cur_plain[idx]):
            env_assigns.append(cur_plain[idx])
        idx += 1
    if idx < len(cur_plain) and _command_name(cur_plain[idx]) in _WRAPPER_COMMANDS:
        return [], 0, used_split, env_dynamic, True
    return cur_plain, idx, used_split, env_dynamic, env_malformed


def _unwrap_command_head(plain: list[str], start: int) -> int:
    """Advance past common POSIX/GNU wrapper commands (env, command, timeout, nice, nohup, sudo)."""
    eff_plain, eff_idx, used_split, _, bad = _unwrap_command_with_env_split(plain, start)
    if bad:
        return len(plain)
    if used_split:
        return len(plain)
    if eff_plain is plain:
        return eff_idx
    return len(plain)


def _strip_cmd_carets(text: str) -> str:
    """Decode Windows cmd.exe caret (^) escape sequences in O(N) time."""
    if "^" not in text:
        return text
    out: list[str] = []
    i = 0
    size = len(text)
    while i < size:
        ch = text[i]
        if ch == "^" and i + 1 < size and text[i + 1] not in ("\r", "\n"):
            out.append(text[i + 1])
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


_PS_JOIN_SEP_RE = re.compile(
    r"""(?:::join\s*\(\s*(?:'([^'\r\n]{0,8})'|"([^"\r\n]{0,8})")\s*,|-join\s+(?:'([^'\r\n]{0,8})'|"([^"\r\n]{0,8})"))""",
    re.IGNORECASE,
)


def _fold_string_concat(text: str) -> list[str]:
    """Collapse adjacent quoted literals (including parenthesized) joined by '+' or PowerShell -join/::Concat/::Join."""
    out: list[str] = []
    unwrapped = text
    if "(" in unwrapped and ("'" in unwrapped or '"' in unwrapped):
        for _ in range(16):
            step_u = _PAREN_SINGLE_LIT_RE.sub(
                lambda m: "'" + (m.group(1) if m.group(1) is not None else m.group(2)) + "'",
                unwrapped,
            )
            if step_u == unwrapped:
                break
            unwrapped = step_u
    if "+" in unwrapped and ("'" in unwrapped or '"' in unwrapped):
        folded = unwrapped
        for _ in range(16):
            step = _STR_CONCAT_RE.sub("", folded)
            step = _PAREN_SINGLE_LIT_RE.sub(
                lambda m: "'" + (m.group(1) if m.group(1) is not None else m.group(2)) + "'",
                step,
            )
            if step == folded:
                break
            folded = step
        if folded != text:
            out.append(folded)
    if "," in unwrapped and ("'" in unwrapped or '"' in unwrapped) and _PS_JOIN_HINT_RE.search(unwrapped):
        seps: list[str] = [""]
        for m_sep in _PS_JOIN_SEP_RE.finditer(unwrapped):
            sep_val = next((g for g in m_sep.groups() if g is not None), "")
            if sep_val not in seps and len(seps) < 6:
                seps.append(sep_val)
        for sep_val in seps:
            joined = unwrapped
            for _ in range(16):
                nxt = _PS_COMMA_JOIN_RE.sub(lambda _m, _s=sep_val: _s, joined)
                if nxt == joined:
                    break
                joined = nxt
            if joined != text and joined not in out:
                out.append(joined)
    return out


def _is_ps_encoded_flag(flag: str) -> tuple[bool, str | None]:
    """Return (True, attached_value_or_None) for PowerShell -EncodedCommand/-enc/-ec/-e (incl. Unicode dashes)."""
    if not flag or flag[0] not in _PS_FLAG_PREFIXES:
        return False, None
    body = flag[1:]
    if ":" in body:
        name, val = body.split(":", 1)
    elif "=" in body:
        name, val = body.split("=", 1)
    else:
        name, val = body, None
    low = name.casefold()
    if not low:
        return False, None
    if low == "ec" or "encodedcommand".startswith(low):
        return True, val
    return False, None


def _decode_base64_candidates(tokens: Sequence[str], *, utf16_first: bool = False) -> list[str]:
    """Bounded stdlib Base64 decode of literal payload tokens."""
    decoded_list: list[str] = []
    for raw in tokens[:32]:
        cleaned = re.sub(r"\s+", "", raw.strip("'\"()"))
        if not cleaned or not _B64_TOKEN_RE.fullmatch(cleaned):
            continue
        padded = cleaned + ("=" * ((4 - len(cleaned) % 4) % 4))
        raw_bytes: bytes | None = None
        for altchars in (None, b"-_"):
            try:
                raw_bytes = base64.b64decode(padded, altchars=altchars, validate=False)
                break
            except (ValueError, TypeError):
                continue
        if not raw_bytes or len(raw_bytes) > 65536:
            continue
        encodings = ("utf-16-le", "utf-8") if utf16_first else ("utf-8", "utf-16-le")
        for enc in encodings:
            try:
                text = raw_bytes.decode(enc)
            except UnicodeError:
                continue
            if not text or "\x00" in text:
                continue
            printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
            if printable >= max(1, (len(text) * 3) // 4):
                if text not in decoded_list:
                    decoded_list.append(text)
                break
    return decoded_list


def _parse_sed_script_paths(script: str) -> list[str]:
    """Linear O(N) parser for sed r/R/w/W and s///w file arguments (handles /pat/, \\%pat%, and ';' in s///)."""
    paths: list[str] = []
    n = len(script)
    i = 0

    def _skip_regex(pos: int, delim: str) -> int:
        in_bracket = False
        while pos < n:
            ch = script[pos]
            if ch == "\\" and pos + 1 < n:
                pos += 2
                continue
            if ch == "[" and not in_bracket:
                in_bracket = True
                pos += 1
                if pos < n and script[pos] in ("^", "!"):
                    pos += 1
                if pos < n and script[pos] == "]":
                    pos += 1
                continue
            if ch == "]" and in_bracket:
                in_bracket = False
                pos += 1
                continue
            if not in_bracket and ch == delim:
                return pos + 1
            if ch == "\n":
                return pos
            pos += 1
        return pos

    def _skip_one_address(pos: int) -> int:
        while pos < n and script[pos] in " \t":
            pos += 1
        if pos >= n:
            return pos
        ch = script[pos]
        if ch.isdigit() or (ch in ("+", "~") and pos + 1 < n and script[pos + 1].isdigit()):
            if ch in ("+", "~"):
                pos += 1
            while pos < n and (script[pos].isdigit() or script[pos] in "~+"):
                pos += 1
            return pos
        if ch == "$":
            return pos + 1
        if ch == "/":
            pos = _skip_regex(pos + 1, "/")
            while pos < n and script[pos] in "IMm":
                pos += 1
            return pos
        if ch == "\\" and pos + 1 < n and script[pos + 1] != "\n":
            delim = script[pos + 1]
            pos = _skip_regex(pos + 2, delim)
            while pos < n and script[pos] in "IMm":
                pos += 1
            return pos
        return pos

    while i < n:
        while i < n and script[i] in " \t\r\n;{}":
            i += 1
        if i >= n:
            break
        if script[i] == "#":
            nl = script.find("\n", i)
            i = n if nl < 0 else nl + 1
            continue
        # Optional address or address1,address2
        after_a1 = _skip_one_address(i)
        if after_a1 > i:
            i = after_a1
            while i < n and script[i] in " \t":
                i += 1
            if i < n and script[i] == ",":
                i += 1
                after_a2 = _skip_one_address(i)
                if after_a2 > i:
                    i = after_a2
        while i < n and script[i] in " \t!":
            i += 1
        if i >= n:
            break
        cmd = script[i]
        i += 1
        if cmd in ("r", "R", "w", "W"):
            while i < n and script[i] in " \t":
                i += 1
            nl = script.find("\n", i)
            end = n if nl < 0 else nl
            cand = script[i:end].strip()
            if cand:
                paths.append(cand)
            i = end
            continue
        if cmd == "e":
            while i < n and script[i] in " \t":
                i += 1
            nl = script.find("\n", i)
            end = n if nl < 0 else nl
            cand_cmd = script[i:end].strip()
            if cand_cmd:
                for piece in re.split(r"[\s'\"();|&<>]+", cand_cmd):
                    if piece:
                        paths.append(piece)
            i = end
            continue
        if cmd == "s" and i < n and script[i] not in ("\r", "\n"):
            delim = script[i]
            i = _skip_regex(i + 1, delim)
            # Scan replacement string to next unescaped delim
            while i < n:
                if script[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if script[i] == delim:
                    i += 1
                    break
                if script[i] == "\n":
                    break
                i += 1
            # Scan s/// flags
            while i < n and script[i] not in (";", "{", "}", "\n"):
                fch = script[i]
                i += 1
                if fch in ("w", "W"):
                    while i < n and script[i] in " \t":
                        i += 1
                    nl = script.find("\n", i)
                    end = n if nl < 0 else nl
                    cand = script[i:end].strip()
                    if cand:
                        paths.append(cand)
                    i = end
                    break
            continue
        if cmd == "y" and i < n and script[i] not in ("\r", "\n"):
            delim = script[i]
            i += 1
            for _ in range(2):
                while i < n:
                    if script[i] == "\\" and i + 1 < n:
                        i += 2
                        continue
                    if script[i] == delim:
                        i += 1
                        break
                    if script[i] == "\n":
                        break
                    i += 1
            continue
        while i < n and script[i] not in (";", "{", "}", "\n"):
            i += 1
    return list(dict.fromkeys(paths))


def _sed_script_paths(plain: list[str], head_index: int) -> tuple[list[str], bool]:
    """Extract file paths referenced by sed r/R/w/W or s///w commands (CVE-2025-64755).

    Returns (paths, has_dynamic_script_file) where the bool is True for process substitution
    like 'sed -f <(...)'.
    """
    eff = _unwrap_command_head(plain, head_index)
    if eff >= len(plain) or _command_name(plain[eff]) not in ("sed", "gsed"):
        return [], False
    args = plain[eff + 1:]
    scripts: list[str] = []
    has_explicit_script = False
    has_dynamic_file = False
    first_positional: str | None = None
    expect_script = False
    expect_file = False
    expect_val = False
    options_done = False
    for word in args:
        if expect_script:
            scripts.append(word)
            expect_script = False
            continue
        if expect_file:
            if word.startswith("<("):
                has_dynamic_file = True
            expect_file = False
            continue
        if expect_val:
            expect_val = False
            continue
        if not options_done and word == "--":
            options_done = True
            continue
        if not options_done and word.startswith("--"):
            if word == "--expression":
                has_explicit_script = True
                expect_script = True
            elif word.startswith("--expression="):
                has_explicit_script = True
                scripts.append(word.split("=", 1)[1])
            elif word == "--file":
                has_explicit_script = True
                expect_file = True
            elif word.startswith("--file="):
                has_explicit_script = True
                if word.split("=", 1)[1].startswith("<("):
                    has_dynamic_file = True
            elif word == "--line-length":
                expect_val = True
            continue
        if not options_done and word.startswith("-") and len(word) > 1:
            idx = 1
            while idx < len(word):
                ch = word[idx]
                if ch == "e":
                    has_explicit_script = True
                    if idx + 1 < len(word):
                        scripts.append(word[idx + 1:])
                    else:
                        expect_script = True
                    break
                if ch == "f":
                    has_explicit_script = True
                    if idx + 1 == len(word):
                        expect_file = True
                    elif word[idx + 1:].startswith("<("):
                        has_dynamic_file = True
                    break
                if ch == "l":
                    if idx + 1 == len(word):
                        expect_val = True
                    break
                if ch == "i":
                    break
                idx += 1
            continue
        if first_positional is None:
            first_positional = word
    if expect_file:
        has_dynamic_file = True
    if not has_explicit_script and first_positional is not None:
        scripts.append(first_positional)
    paths: list[str] = []
    for script in scripts:
        paths.extend(_parse_sed_script_paths(script))
    return list(dict.fromkeys(paths)), has_dynamic_file


def _is_dangerous_git_config_key(key: str, value: str | None) -> bool:
    k = key.strip().lower()
    if not k:
        return False
    if k in _GIT_EXEC_CONFIG_KEYS:
        return True
    parts = k.split(".")
    if len(parts) >= 3 and parts[0] == "filter" and parts[-1] in ("clean", "smudge", "process"):
        return True
    if len(parts) >= 3 and parts[0] == "credential" and parts[-1] == "helper":
        return True
    if len(parts) >= 2 and parts[0] == "gpg" and parts[-1] == "program":
        return True
    if len(parts) >= 2 and parts[0] == "includeif" and parts[-1] == "path":
        return True
    if len(parts) >= 2 and parts[0] == "alias" and value is not None and value.lstrip().startswith("!"):
        return True
    return False


def _git_exec_config_mutation(plain: list[str], head_index: int) -> str | None:
    """Return dangerous git execution config key if command sets it via -c/--config-env or git config (CVE-2026-26268)."""
    eff = _unwrap_command_head(plain, head_index)
    if eff >= len(plain) or _command_name(plain[eff]) != "git":
        return None
    # 1. Check inline git -c key=value / --config-env[=]key=ENV before subcommand
    idx = eff + 1
    sub_idx: int | None = None
    while idx < len(plain):
        w = plain[idx]
        if w == "-c" and idx + 1 < len(plain):
            kv = plain[idx + 1]
            if "=" in kv:
                k, v = kv.split("=", 1)
                if _is_dangerous_git_config_key(k, v):
                    return k.strip()
            idx += 2
            continue
        if w.startswith("-c") and len(w) > 2 and "=" in w[2:]:
            k, v = w[2:].split("=", 1)
            if _is_dangerous_git_config_key(k, v):
                return k.strip()
            idx += 1
            continue
        if w == "--config-env" and idx + 1 < len(plain):
            kv = plain[idx + 1]
            if "=" in kv:
                k, _ = kv.split("=", 1)
                if _is_dangerous_git_config_key(k, "!env"):
                    return k.strip()
            idx += 2
            continue
        if w.startswith("--config-env=") and "=" in w[len("--config-env="):]:
            k, _ = w[len("--config-env="):].split("=", 1)
            if _is_dangerous_git_config_key(k, "!env"):
                return k.strip()
            idx += 1
            continue
        if w in ("-C", "--git-dir", "--work-tree", "--namespace", "--super-prefix"):
            idx += 2
            continue
        if w.startswith("-"):
            idx += 1
            continue
        sub_idx = idx
        break
    if sub_idx is None or plain[sub_idx].casefold() != "config":
        return None
    # 2. Check git config [set] [options] <key> <value>
    readonly = False
    mutating = False
    operands: list[str] = []
    skip_next = False
    opts_done = False
    for w in plain[sub_idx + 1:]:
        if skip_next:
            skip_next = False
            continue
        if not opts_done and w == "--":
            opts_done = True
            continue
        if not opts_done and w.startswith("-"):
            low = w.casefold()
            if low in ("--add", "--replace-all"):
                mutating = True
            elif low in _GIT_CONFIG_READONLY_FLAGS:
                readonly = True
            elif w in _GIT_CONFIG_VALUE_FLAGS:
                skip_next = True
            continue
        operands.append(w)
    if operands and operands[0].casefold() in _GIT_CONFIG_READONLY_SUBS and not mutating:
        return None
    if operands and operands[0].casefold() == "set":
        operands = operands[1:]
        mutating = True
    if readonly and not mutating:
        return None
    if len(operands) >= 2:
        key, val = operands[0], operands[1]
        if _is_dangerous_git_config_key(key, val):
            return key.strip()
    return None


_DANGEROUS_EXEC_ENV_VARS = frozenset({
    "BASH_ENV",
    "ENV",
    "ZDOTDIR",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "NODE_OPTIONS",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "RUBYOPT",
    "PERL5OPT",
    "GIT_SSH_COMMAND",
    "GIT_SSH",
    "GIT_EXTERNAL_DIFF",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "SSL_CERT_FILE",
    "NODE_EXTRA_CA_CERTS",
})
_ENV_ASSIGN_BUILTINS = frozenset({"export", "declare", "typeset", "local", "readonly"})
_SHADOWED_EXEC_BASENAMES = frozenset({
    "git", "ssh", "bash", "sh", "zsh", "dash", "cmd", "powershell", "pwsh",
    "python", "python3", "py", "node", "npm", "npx", "pnpm", "yarn", "bun", "deno",
    "curl", "wget", "gh", "rg", "fd", "tar", "gpg",
})
_SHADOWED_EXEC_EXTS = (".exe", ".cmd", ".bat", ".com", ".ps1", ".vbs", ".wsf")
_CWD_DOT_SEGMENT_RE = re.compile(r"^\.(?:/+\.?)*$")
_WIN_PCT_ENV_RE = re.compile(r"%[A-Za-z_][A-Za-z0-9_]*%")
_PS_ENV_VAR_ASSIGN_RE = re.compile(
    r"(?:\$env:([A-Za-z_][A-Za-z0-9_]*)|\$\{env:([A-Za-z_][A-Za-z0-9_]*)\})\s*(\+=|=)(?!=)",
    re.IGNORECASE,
)
_PS_ENV_CMDLET_RE = re.compile(
    r"\b(?:Set-Item|si|New-Item|ni|Set-Content|sc|Add-Content|ac)\b(.*)",
    re.IGNORECASE | re.DOTALL,
)
_PS_ENV_PATH_TARGET_RE = re.compile(
    r"""(?<![A-Za-z0-9_])['"]?(?:Env:[\\/]?|Environment::)([A-Za-z_][A-Za-z0-9_]*)['"]?(?=$|[\s;'"|&)])""",
    re.IGNORECASE,
)
_PS_SET_ENV_METHOD_RE = re.compile(
    r"\[(?:System\.)?Environment\]::SetEnvironmentVariable\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]\s*,(.*)",
    re.IGNORECASE | re.DOTALL,
)
_PS_SYMLINK_NEW_ITEM_RE = re.compile(
    r"\b(?:New-Item|ni)\b[^\r\n]*-(?:i(?:t(?:e(?:m(?:t(?:y(?:p(?:e)?)?)?)?)?)?)?|t(?:y(?:p(?:e)?)?)?)[:\s]+['\"]?(?:SymbolicLink|Junction)['\"]?",
    re.IGNORECASE,
)
_PS_CMDLET_PATH_FLAGS_RE = re.compile(
    r"(?<!\S)-(?:Path|LiteralPath|Value|Force|PassThru|Confirm|WhatIf|Encoding)\b(?::|\s|$)",
    re.IGNORECASE,
)
_PS_START_PROCESS_NAMES = frozenset({"start-process", "saps", "start"})
_PS_START_PROCESS_VAL_OPTS = frozenset({
    "-filepath", "-workingdirectory", "-argumentlist", "-credential", "-verb",
    "-windowstyle", "-redirectstandardoutput", "-redirectstandarderror",
    "-redirectstandardinput", "-environment",
})
_NEW_ITEM_VAL_OPTS = frozenset({"-itemtype", "-type", "-target", "-value", "-path", "-name", "-credential"})


def _find_local_shadow_bins(text: str) -> list[str]:
    """Scan raw statements preserving backslashes and quoted spaces for workspace-local shadowed executables (CVE-2026-63093)."""
    hits: list[str] = []
    for stmt in _split_ps_statements(text):
        raw_toks = [t for t in re.findall(r"""'[^']*'|"[^"]*"|\S+""", stmt) if t]
        if not raw_toks:
            continue
        # Strip leading wrapper tokens, env assignments, & / . call operators, and Start-Process options
        idx = 0
        while idx < len(raw_toks):
            cur = raw_toks[idx]
            if cur in ("&", "."):
                idx += 1
                continue
            cur_clean = re.sub(r"^\$\(+", "", cur).strip("()")
            if _ASSIGNMENT_RE.match(cur_clean):
                idx += 1
                continue
            head = _command_name(cur_clean.strip("'\""))
            if head in _PS_START_PROCESS_NAMES:
                sp_idx = idx + 1
                first_pos: str | None = None
                while sp_idx < len(raw_toks):
                    t = raw_toks[sp_idx]
                    low_t = t.casefold()
                    if low_t.startswith(("-filepath:", "-f:")):
                        cand = t.split(":", 1)[1]
                        hit = _shadowed_local_exec_name(cand)
                        if hit and hit not in hits:
                            hits.append(hit)
                        sp_idx += 1
                        continue
                    if low_t in ("-filepath", "-f") and sp_idx + 1 < len(raw_toks):
                        hit = _shadowed_local_exec_name(raw_toks[sp_idx + 1])
                        if hit and hit not in hits:
                            hits.append(hit)
                        sp_idx += 2
                        continue
                    if low_t.split(":", 1)[0] in _PS_START_PROCESS_VAL_OPTS:
                        sp_idx += 1 if ":" in low_t else 2
                        continue
                    if t.startswith("-"):
                        sp_idx += 1
                        continue
                    if first_pos is None:
                        first_pos = t
                    sp_idx += 1
                if first_pos is not None:
                    hit = _shadowed_local_exec_name(first_pos)
                    if hit and hit not in hits:
                        hits.append(hit)
                break
            if head in _WRAPPER_COMMANDS:
                eff_plain, eff_idx, _, _, _ = _unwrap_command_with_env_split(raw_toks, idx)
                if eff_idx < len(eff_plain):
                    hit = _shadowed_local_exec_name(re.sub(r"^\$\(+", "", eff_plain[eff_idx]).strip("()"))
                    if hit and hit not in hits:
                        hits.append(hit)
                break
            hit = _shadowed_local_exec_name(cur_clean)
            if hit and hit not in hits:
                hits.append(hit)
            break
    return hits


def _split_ps_statements(text: str) -> list[str]:
    """Split PowerShell command text into statements on ;, newline, |, &&, || outside quotes."""
    stmts: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_single:
            buf.append(ch)
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    buf.append(text[i + 1])
                    i += 2
                    continue
                in_single = False
            i += 1
            continue
        if in_double:
            buf.append(ch)
            if ch == '"':
                if i + 1 < n and text[i + 1] == '"':
                    buf.append(text[i + 1])
                    i += 2
                    continue
                in_double = False
            i += 1
            continue
        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
            continue
        if ch in (";", "\r", "\n", "|"):
            s = "".join(buf).strip()
            if s:
                stmts.append(s)
            buf = []
            i += 1
            continue
        if ch == "&" and i + 1 < n and text[i + 1] == "&":
            s = "".join(buf).strip()
            if s:
                stmts.append(s)
            buf = []
            i += 2
            continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        stmts.append(tail)
    return stmts


def _is_dangerous_path_value(val: str) -> bool:
    """Return True if a PATH assignment includes CWD ('.', './', '.\\', './.', or empty POSIX entry)."""
    cleaned = val.strip().strip("'\"")
    if not cleaned:
        return True
    sep = ";" if ";" in cleaned else ":"
    for entry in cleaned.split(sep):
        tok = entry.strip().strip("'\"").replace("\\", "/")
        if not tok or _CWD_DOT_SEGMENT_RE.fullmatch(tok) is not None:
            return True
    return False


def _ps_path_rhs_has_cwd(rhs: str, *, is_append: bool = False) -> bool:
    """Inspect a PowerShell PATH RHS expression for '.' / './' / '.\\' CWD entries without FP on 'C:\\Tools;' + $env:PATH."""
    s = rhs.strip()
    if not s:
        return True
    quoted = [m.group(1) if m.group(1) is not None else m.group(2) for m in re.finditer(r"'([^']*)'|\"([^\"]*)\"", s)]
    candidates = quoted if quoted else [s]
    has_concat = "+" in s and "$env:path" in s.casefold()
    for cand in candidates:
        c = cand.strip()
        if not c:
            if not is_append and not has_concat:
                return True
            continue
        sep = ";" if ";" in c else ":"
        parts = c.split(sep)
        for idx, part in enumerate(parts):
            tok = part.strip().replace("\\", "/")
            if not tok:
                # Allow trailing ';' or leading ';' in string concat with $env:PATH (e.g. "C:\Tools;" + $env:PATH)
                if sep == ";" and (has_concat or is_append) and (idx == 0 or idx == len(parts) - 1):
                    continue
                return True
            if _CWD_DOT_SEGMENT_RE.fullmatch(tok) is not None:
                return True
    return False


def _check_env_kv(token: str) -> str | None:
    """Inspect one NAME=VALUE or NAME+=VALUE token; return canonical env var name if risky."""
    if "=" not in token:
        return None
    lhs, val = token.split("=", 1)
    if lhs.endswith("+"):
        lhs = lhs[:-1]
    name = lhs.strip().upper()
    if not name or not re.fullmatch(r"[A-Z_][A-Z0-9_]*", name):
        return None
    if name in _DANGEROUS_EXEC_ENV_VARS:
        return name
    if name == "PATH" and _is_dangerous_path_value(val):
        return "PATH"
    return None


def _dangerous_env_var_assignment(
    plain: list[str],
    head_index: int,
    *,
    extra_assigns: Sequence[str] = (),
) -> str | None:
    """Detect execution-hijack env var poisoning in prefixes, builtins, and unwrapped env/-S wrappers (CVE-2026-22708)."""
    for tok in (*plain[:head_index], *extra_assigns):
        hit = _check_env_kv(tok)
        if hit is not None:
            return hit
    if head_index >= len(plain):
        return None
    idx = head_index
    while idx < len(plain) and _command_name(plain[idx]) in ("builtin", "command"):
        idx += 1
        while idx < len(plain) and plain[idx].startswith("-") and plain[idx] != "--":
            idx += 1
        if idx < len(plain) and plain[idx] == "--":
            idx += 1
    if idx >= len(plain):
        return None
    head = _command_name(plain[idx])
    if head in _ENV_ASSIGN_BUILTINS:
        for arg in plain[idx + 1:]:
            if arg == "--" or arg.startswith("-"):
                continue
            hit = _check_env_kv(arg)
            if hit is not None:
                return hit
        return None
    if head == "set":
        for arg in plain[idx + 1:]:
            if arg == "--":
                break
            if arg.startswith("-"):
                continue
            cleaned_arg = arg.strip("'\"")
            if "=" in cleaned_arg:
                hit = _check_env_kv(cleaned_arg)
                if hit is not None:
                    return hit
        return None
    return None


def _shadowed_local_exec_name(raw_cmd: str) -> str | None:
    """Return shadowed tool stem when command explicitly runs a relative local binary (CVE-2026-63093)."""
    s = raw_cmd.strip().strip("'\"")
    if not s.startswith(("./", ".\\", "../", "..\\")):
        return None
    base = re.split(r"[\\/]", s)[-1].casefold()
    if not base:
        return None
    stem = base
    for ext in _SHADOWED_EXEC_EXTS:
        if stem.endswith(ext):
            stem = stem[:-len(ext)]
            break
    if stem in _SHADOWED_EXEC_BASENAMES:
        return base
    return None


def _git_worktree_add_target(plain: list[str], head_index: int) -> tuple[str | None, list[str]]:
    """Return (worktree_path, git_dash_C_dirs) if command runs `git worktree add <path>`, else (None, [])."""
    eff = _unwrap_command_head(plain, head_index)
    if eff >= len(plain) or _command_name(plain[eff]) != "git":
        return None, []
    idx = eff + 1
    git_c_dirs: list[str] = []
    sub_idx: int | None = None
    while idx < len(plain):
        w = plain[idx]
        if w == "-C" and idx + 1 < len(plain):
            git_c_dirs.append(plain[idx + 1])
            idx += 2
            continue
        if w.startswith("-C") and len(w) > 2:
            git_c_dirs.append(w[2:])
            idx += 1
            continue
        if w in ("-c", "--config-env", "--git-dir", "--work-tree", "--namespace", "--super-prefix"):
            idx += 2
            continue
        if w.startswith("-"):
            idx += 1
            continue
        sub_idx = idx
        break
    if sub_idx is None or plain[sub_idx].casefold() != "worktree":
        return None, []
    a_idx = sub_idx + 1
    while a_idx < len(plain) and plain[a_idx].startswith("-"):
        a_idx += 1
    if a_idx >= len(plain) or plain[a_idx].casefold() != "add":
        return None, []
    p_idx = a_idx + 1
    opts_done = False
    while p_idx < len(plain):
        w = plain[p_idx]
        if not opts_done and w == "--":
            opts_done = True
            p_idx += 1
            continue
        if not opts_done and w.startswith("--"):
            opt_name, sep, _ = w[2:].partition("=")
            if not sep and len(opt_name) >= 3 and "reason".startswith(opt_name):
                p_idx += 2
                continue
            p_idx += 1
            continue
        if not opts_done and w.startswith("-") and len(w) > 1:
            flags = w[1:]
            take_next = False
            for k, ch in enumerate(flags):
                if ch in ("b", "B"):
                    if k == len(flags) - 1:
                        take_next = True
                    break
            p_idx += 2 if take_next else 1
            continue
        return w, git_c_dirs
    return None, []


def _symlink_command_targets(plain: list[str], head_index: int) -> tuple[str, list[str], str | None]:
    """Extract (kind, targets, link_dest) for `ln -s` or `mklink`, else ('', [], None)."""
    eff = _unwrap_command_head(plain, head_index)
    if eff >= len(plain):
        return "", [], None
    cmd = _command_name(plain[eff])
    args = plain[eff + 1:]
    if cmd == "ln":
        is_sym = False
        target_dir: str | None = None
        operands: list[str] = []
        opts_done = False
        i = 0
        while i < len(args):
            w = args[i]
            if not opts_done and w == "--":
                opts_done = True
                i += 1
                continue
            if not opts_done and w.startswith("--"):
                opt_name, sep, opt_val = w[2:].partition("=")
                if opt_name and len(opt_name) >= 2 and "symbolic".startswith(opt_name):
                    is_sym = True
                elif opt_name and "target-directory".startswith(opt_name):
                    if sep == "=":
                        target_dir = opt_val
                    elif i + 1 < len(args):
                        target_dir = args[i + 1]
                        i += 2
                        continue
                elif opt_name and len(opt_name) >= 2 and "suffix".startswith(opt_name):
                    if not sep and i + 1 < len(args):
                        i += 2
                        continue
                i += 1
                continue
            if not opts_done and w.startswith("-") and len(w) > 1:
                flags = w[1:]
                take_next_kind = ""
                for k, ch in enumerate(flags):
                    if ch == "s":
                        is_sym = True
                    elif ch == "t":
                        if k + 1 < len(flags):
                            target_dir = flags[k + 1:]
                        else:
                            take_next_kind = "t"
                        break
                    elif ch == "S":
                        if k + 1 == len(flags):
                            take_next_kind = "S"
                        break
                if take_next_kind and i + 1 < len(args):
                    if take_next_kind == "t":
                        target_dir = args[i + 1]
                    i += 2
                    continue
                i += 1
                continue
            operands.append(w)
            i += 1
        if not is_sym or not operands:
            return "", [], None
        if target_dir is not None:
            return "ln", operands, target_dir
        if len(operands) == 1:
            return "ln", [operands[0]], None
        return "ln", operands[:-1], operands[-1]
    if cmd == "mklink":
        operands = [a for a in args if not a.startswith("/")]
        if len(operands) >= 2:
            return "mklink", [operands[1]], operands[0]
    return "", [], None


def _stage_is_decoder(plain: list[str], head_index: int) -> bool:
    eff_plain, eff, _, _, bad = _unwrap_command_with_env_split(plain, head_index)
    if bad or eff >= len(eff_plain):
        return False
    head = _command_name(eff_plain[eff])
    args = eff_plain[eff + 1:]
    raw_name = re.split(r"[\\/]", eff_plain[eff])[-1].casefold()
    if raw_name.endswith(".exe"):
        raw_name = raw_name[:-4]
    if raw_name in ("base64", "gbase64"):
        for w in args:
            if w in ("-d", "-D", "--decode"):
                return True
            if w.startswith("-") and not w.startswith("--") and ("d" in w[1:] or "D" in w[1:]):
                return True
    elif head == "openssl":
        has_enc = any(w.casefold() in ("base64", "enc") for w in args)
        has_dec = any(w in ("-d", "-decode") for w in args)
        return has_enc and has_dec
    elif head == "xxd":
        return any(w == "-r" or (w.startswith("-") and not w.startswith("--") and "r" in w[1:]) for w in args)
    return False


def _split_pipelines(words: list[str]) -> list[list[tuple[list[str], list[str]]]]:
    """Group shlex words into command lists, then pipe stages of (plain_words, herestring_tokens)."""
    pipelines: list[list[tuple[list[str], list[str]]]] = []
    cur_pipe: list[tuple[list[str], list[str]]] = [([], [])]
    redirect = ""
    for w in words:
        if _is_operator(w):
            if w in _REDIRECTS:
                redirect = w
            elif w in ("|", "|&"):
                if cur_pipe[-1][0]:
                    cur_pipe.append(([], []))
                redirect = ""
            else:
                stages = [st for st in cur_pipe if st[0]]
                if stages:
                    pipelines.append(stages)
                cur_pipe = [([], [])]
                redirect = ""
            continue
        if w.endswith(_IO_MARK) and w[:-1].isdigit():
            continue
        if redirect:
            if redirect == "<<<":
                cur_pipe[-1][1].append(w)
            redirect = ""
            continue
        cur_pipe[-1][0].append(w)
    stages = [st for st in cur_pipe if st[0]]
    if stages:
        pipelines.append(stages)
    return pipelines


def _candidates(word: str) -> list[str]:
    candidates = [word]
    if "=" in word:
        candidates.append(word.split("=", 1)[1])  # VAR=path, --option=path
    if len(word) > 2 and word[0] == "-" and word[1].isalpha():
        candidates.append(word[2:])  # -Ipath
    return [candidate for candidate in candidates if candidate]


def _colon_tails(word: str, scoped_variables: bool = False) -> list[tuple[str, bool]]:
    """The text after each ':' in a word that is no drive (C:\\x), and whether it starts at the top (:/x).

    git reads REV:PATH, :PATH and :N:PATH (a stage in the index) as a path in a
    tree, and the pathspec magic :/PATH, :(top)PATH or :(icase)PATH as a path
    from the top of the repository; host:PATH names a remote copy. An exclusion
    (:!PATH, :^PATH, :(exclude)PATH) gives no tail. With scoped_variables
    (PowerShell), a ':' after a '$' may belong to a variable ($env:X, $script:x)
    and gives no tail.
    """
    tails: list[tuple[str, bool]] = []
    index = word.find(":", 2 if _DRIVE_ROOT_RE.match(word) else 0)
    while index >= 0:
        if scoped_variables and "$" in word[:index]:
            break
        tail = word[index + 1:]
        top = index == 0 and tail[:1] in ("/", "\\")
        if tail.startswith("("):
            close = tail.find(")")
            tail = "" if close < 0 or "exclude" in tail[:close].casefold() else tail[close + 1:]
        elif tail.startswith(("!", "^")):
            tail = ""
        if tail:
            tails.append((tail, top))
        index = word.find(":", index + 1)
    return tails


# -- ParseGap lexical & targeted wildcard normalization (v0.63.0, arXiv:2611.29546v1) --

_ANSI_C_SIMPLE = {
    "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f",
    "n": "\n", "r": "\r", "t": "\t", "v": "\v",
    "\\": "\\", "'": "'", '"': '"', "?": "?",
}
_HEX_CHARS = "0123456789abcdefABCDEF"
_OCT_CHARS = "01234567"
_WILD_SEG_SPLIT_RE = re.compile(r"[\s/\\;<>|&()'\"=:]+")
_WILD_TOK_SPLIT_RE = re.compile(r"[\s;<>|&()'\"=:]+")
_SIMPLE_BRACE_RE = re.compile(r"\{([^{},]*(?:,[^{},]*)+)\}")
_SEQ_BRACE_RE = re.compile(r"\{[^{},]*\.\.[^{},]*\}")
_EXTGLOB_RE = re.compile(r"[@+*?!]\(")
_CONTROL_FOLDED_NAMES = tuple(fold_path_part(name) for name in (*CONTROL_NAMES, ".claude"))
_MAX_LEX_STACK = 64
_MAX_BACKTICK_DEPTH = 32
_LOOSE_CONT_RE = re.compile(r"\\\r?\n")


def _find_ansi_c_end(text: str, start: int) -> int:
    """Index of closing unescaped single quote for $'...' starting at body index start, or -1."""
    size = len(text)
    i = start
    while i < size:
        ch = text[i]
        if ch == "\\":
            i += 2
        elif ch == "'":
            return i
        else:
            i += 1
    return -1


def _find_backtick_end(text: str, start: int) -> int:
    """Index of closing unescaped backtick starting at body index start, or -1."""
    size = len(text)
    i = start
    while i < size:
        ch = text[i]
        if ch == "\\":
            i += 2
        elif ch == "`":
            return i
        else:
            i += 1
    return -1


def _unescape_backtick_body(body: str, *, in_double: bool) -> str:
    """Apply POSIX XCU 2.6.3 backtick backslash unescaping in O(N) time."""
    if "\\" not in body:
        return body
    out: list[str] = []
    size = len(body)
    i = 0
    while i < size:
        ch = body[i]
        if ch == "\\" and i + 1 < size:
            nxt = body[i + 1]
            if nxt in ("$", "`", "\\") or (in_double and nxt == '"'):
                out.append(nxt)
                i += 2
                continue
            if nxt == "\n":
                i += 2
                continue
            if nxt == "\r" and i + 2 < size and body[i + 2] == "\n":
                i += 3
                continue
            out.append(body[i:i + 2])
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _decode_ansi_c_body(body: str) -> str:
    """Decode Bash $'...' escape sequences in O(N) time with GNU Bash NUL truncation."""
    if "\\" not in body and "\x00" not in body:
        return body
    out: list[str] = []
    size = len(body)
    i = 0
    while i < size:
        ch = body[i]
        if ch == "\x00":
            break
        if ch != "\\" or i + 1 >= size:
            out.append(ch)
            i += 1
            continue
        esc = body[i + 1]
        if esc in _ANSI_C_SIMPLE:
            out.append(_ANSI_C_SIMPLE[esc])
            i += 2
        elif esc == "x":
            j = i + 2
            while j < size and j - (i + 2) < 2 and body[j] in _HEX_CHARS:
                j += 1
            if j > i + 2:
                val = int(body[i + 2:j], 16)
                if val == 0:
                    break
                out.append(chr(val))
                i = j
            else:
                out.append("\\x")
                i += 2
        elif esc in _OCT_CHARS:
            j = i + 1
            while j < size and j - (i + 1) < 3 and body[j] in _OCT_CHARS:
                j += 1
            val = int(body[i + 1:j], 8) & 0xFF
            if val == 0:
                break
            out.append(chr(val))
            i = j
        elif esc in ("u", "U"):
            limit = 4 if esc == "u" else 8
            j = i + 2
            while j < size and j - (i + 2) < limit and body[j] in _HEX_CHARS:
                j += 1
            if j > i + 2:
                code = int(body[i + 2:j], 16)
                if code == 0:
                    break
                if 0 < code <= 0x10FFFF and not (0xD800 <= code <= 0xDFFF):
                    out.append(chr(code))
                else:
                    out.append(body[i:j])
                i = j
            else:
                out.append("\\" + esc)
                i += 2
        elif esc == "c" and i + 2 < size:
            ctrl = body[i + 2]
            if ctrl == "?":
                out.append("\x7f")
            else:
                val = ord(ctrl) & 0x1F
                if val == 0:
                    break
                out.append(chr(val))
            i += 3
        else:
            out.append("\\" + esc)
            i += 2
    return "".join(out)


def _single_quote_bash(value: str) -> str:
    return "'" + value.replace("'", "'\"'\"'") + "'"


def _bash_lex_pass(
    text: str,
    *,
    strip_continuations: bool,
    decode_ansi_c: bool,
    depth: int = 0,
) -> tuple[str, bool]:
    """Single O(N) stack-tracked Bash lexical pass supporting nested $(...) and POSIX backticks.

    Returns (normalized_text, desynced) where desynced is True if quoting/nesting stayed open at EOF.
    """
    out: list[str] = []
    size = len(text)
    i = 0
    # Stack entries: ["outer"], ["double"], ["cmdsubst", paren_depth]
    stack: list[list[object]] = [["outer"]]
    word_start = True
    desynced = False
    while i < size:
        state = stack[-1][0]
        ch = text[i]
        if state == "double":
            if ch == "\\" and i + 1 < size:
                nxt = text[i + 1]
                if strip_continuations and nxt == "\n":
                    i += 2
                    continue
                if strip_continuations and nxt == "\r" and i + 2 < size and text[i + 2] == "\n":
                    i += 3
                    continue
                out.append(text[i:i + 2])
                i += 2
                continue
            if text.startswith("$(", i):
                end = _heredoc_text_end(text, i)
                if end is not None:
                    out.append(text[i:end])
                    i = end
                    continue
                if len(stack) < _MAX_LEX_STACK:
                    out.append("$(")
                    stack.append(["cmdsubst", 0])
                    word_start = True
                    i += 2
                    continue
                desynced = True
            if ch == "`":
                close = _find_backtick_end(text, i + 1)
                raw_body = text[i + 1:close if close >= 0 else size]
                if close < 0:
                    desynced = True
                if decode_ansi_c and depth < _MAX_BACKTICK_DEPTH:
                    inner = _unescape_backtick_body(raw_body, in_double=True)
                    norm_inner, inner_desync = _normalize_bash_lex_state(inner, depth=depth + 1)
                    desynced = desynced or inner_desync
                    out.append("`" + norm_inner + ("`" if close >= 0 else ""))
                else:
                    if decode_ansi_c and depth >= _MAX_BACKTICK_DEPTH:
                        desynced = True
                    out.append(text[i:close + 1 if close >= 0 else size])
                i = close + 1 if close >= 0 else size
                continue
            if ch == '"':
                stack.pop()
                word_start = False
            out.append(ch)
            i += 1
            continue

        # state in ("outer", "cmdsubst")
        if ch == "\\" and i + 1 < size:
            nxt = text[i + 1]
            if strip_continuations and nxt == "\n":
                i += 2
                continue
            if strip_continuations and nxt == "\r" and i + 2 < size and text[i + 2] == "\n":
                i += 3
                continue
            out.append(text[i:i + 2])
            i += 2
            word_start = False
            continue
        if text.startswith("$(", i):
            if len(stack) < _MAX_LEX_STACK:
                out.append("$(")
                stack.append(["cmdsubst", 0])
                word_start = True
                i += 2
                continue
            desynced = True
        if ch == "`":
            close = _find_backtick_end(text, i + 1)
            raw_body = text[i + 1:close if close >= 0 else size]
            if close < 0:
                desynced = True
            if decode_ansi_c and depth < _MAX_BACKTICK_DEPTH:
                inner = _unescape_backtick_body(raw_body, in_double=False)
                norm_inner, inner_desync = _normalize_bash_lex_state(inner, depth=depth + 1)
                desynced = desynced or inner_desync
                out.append("`" + norm_inner + ("`" if close >= 0 else ""))
            else:
                if decode_ansi_c and depth >= _MAX_BACKTICK_DEPTH:
                    desynced = True
                out.append(text[i:close + 1 if close >= 0 else size])
            i = close + 1 if close >= 0 else size
            word_start = False
            continue
        if ch == "#" and word_start:
            nl = text.find("\n", i)
            if nl < 0:
                out.append(text[i:])
                break
            out.append(text[i:nl + 1])
            i = nl + 1
            word_start = True
            continue
        if ch == "'":
            end = text.find("'", i + 1)
            if end < 0:
                desynced = True
                out.append(text[i:])
                break
            out.append(text[i:end + 1])
            i = end + 1
            word_start = False
            continue
        if text.startswith("$'", i):
            close = _find_ansi_c_end(text, i + 2)
            if close < 0:
                desynced = True
                out.append(text[i:])
                break
            if decode_ansi_c:
                out.append(_single_quote_bash(_decode_ansi_c_body(text[i + 2:close])))
            else:
                out.append(text[i:close + 1])
            i = close + 1
            word_start = False
            continue
        if text.startswith('$"', i):
            if len(stack) < _MAX_LEX_STACK:
                stack.append(["double"])
            else:
                desynced = True
            # GNU Bash $"..." locale-specific double-quoted string (Bash Manual 3.1.2.5)
            out.append('"' if decode_ansi_c else '$"')
            i += 2
            word_start = False
            continue
        if ch == '"':
            if len(stack) < _MAX_LEX_STACK:
                stack.append(["double"])
            else:
                desynced = True
            out.append(ch)
            i += 1
            word_start = False
            continue
        if state == "cmdsubst":
            if ch == "(":
                stack[-1][1] = int(stack[-1][1]) + 1
            elif ch == ")":
                depth_paren = int(stack[-1][1])
                if depth_paren > 0:
                    stack[-1][1] = depth_paren - 1
                else:
                    stack.pop()
        out.append(ch)
        word_start = ch in " \t\r\n;|&()"
        i += 1
    return "".join(out), (desynced or len(stack) > 1)


def _normalize_bash_lex_state(text: str, *, depth: int = 0) -> tuple[str, bool]:
    """Resolve line continuations, $'...' ANSI-C quotes, $"..." locale quotes, and POSIX backticks."""
    has_cont = "\\\n" in text or "\\\r\n" in text
    has_ansi_or_bt = "$'" in text or '$"' in text or "`" in text
    if not has_cont and not has_ansi_or_bt:
        return text, False
    desynced = False
    step = text
    if has_cont:
        step, d1 = _bash_lex_pass(text, strip_continuations=True, decode_ansi_c=False, depth=depth)
        desynced = desynced or d1
    if "$'" not in step and '$"' not in step and "`" not in step:
        return step, desynced
    out, d2 = _bash_lex_pass(step, strip_continuations=False, decode_ansi_c=True, depth=depth)
    return out, (desynced or d2)


def _normalize_bash_lex(text: str) -> str:
    """Resolve POSIX backslash-newline continuations, Bash $'...'/$"..." quotes, and backtick bodies in O(N)."""
    return _normalize_bash_lex_state(text)[0]


def _loose_decode_ansi_c(step: str, *, skip_decoy: bool) -> str:
    """Decode $'...' spans without quote tracking; when skip_decoy=True, never let a decoy $' swallow a later $'."""
    if "$'" not in step:
        return step
    out: list[str] = []
    size = len(step)
    i = 0
    while i < size:
        pos = step.find("$'", i)
        if pos < 0:
            out.append(step[i:])
            break
        out.append(step[i:pos])
        close = _find_ansi_c_end(step, pos + 2)
        if close < 0:
            out.append(step[pos:])
            break
        if skip_decoy:
            nested = step.find("$'", pos + 2, close + 1)
            if nested >= 0 and _find_ansi_c_end(step, nested + 2) >= 0:
                out.append(step[pos:nested])
                i = nested
                continue
        out.append(_single_quote_bash(_decode_ansi_c_body(step[pos + 2:close])))
        i = close + 1
    return "".join(out)


def _loose_bash_lex_variants(text: str) -> list[str]:
    """Quote-agnostic fail-closed fallback variants handling heredocs, decoy $', $"...", case, ${...}, and backticks."""
    pre = text.replace('$"', '"') if '$"' in text else text
    post = _LOOSE_CONT_RE.sub("", pre)
    variants = [
        _loose_decode_ansi_c(pre, skip_decoy=False),
        _loose_decode_ansi_c(pre, skip_decoy=True),
        _loose_decode_ansi_c(post, skip_decoy=False),
        _loose_decode_ansi_c(post, skip_decoy=True),
    ]
    return list(dict.fromkeys(variants))


def _find_top_brace_spans(text: str) -> list[tuple[int, int]]:
    """Return (start, end) slices of outermost balanced {...} groups containing ',' or '..' in O(N)."""
    if "{" not in text or "}" not in text:
        return []
    spans: list[tuple[int, int]] = []
    stack: list[int] = []
    for idx, ch in enumerate(text):
        if ch == "{":
            stack.append(idx)
        elif ch == "}" and stack:
            opener = stack.pop()
            if not stack:
                inner = text[opener + 1:idx]
                if "," in inner or ".." in inner:
                    spans.append((opener, idx + 1))
    return spans


def _collapse_braces_to_star(text: str) -> str:
    """Replace outermost balanced {...} brace groups containing ',' or '..' with '*' in O(N) time.

    Flat single-char choice groups with <=3 alternatives (e.g. {s,x}) convert to [sx] so
    multi-group single-char splits retain literal specificity.
    """
    if "{" not in text or "}" not in text:
        return text
    spans = _find_top_brace_spans(text)
    if not spans:
        return text
    out: list[str] = []
    pos = 0
    for start, end in spans:
        out.append(text[pos:start])
        inner = text[start + 1:end - 1]
        if "," in inner and "{" not in inner and "}" not in inner:
            alts = inner.split(",")
            if 1 < len(alts) <= 3 and all(len(a) == 1 and a not in "[]!^-" for a in alts):
                out.append("[" + "".join(alts) + "]")
            else:
                out.append("*")
        else:
            out.append("*")
        pos = end
    out.append(text[pos:])
    return "".join(out)


def _has_brace_pattern(text: str) -> bool:
    return "{" in text and "}" in text and ("," in text or ".." in text)


def _split_top_level_commas(body: str) -> list[str]:
    """Split brace body at depth-0 commas in O(N) time."""
    parts: list[str] = []
    depth = 0
    start = 0
    for idx, ch in enumerate(body):
        if ch == "{":
            depth += 1
        elif ch == "}" and depth > 0:
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(body[start:idx])
            start = idx + 1
    parts.append(body[start:])
    return parts


_POSIX_BRACKET_CLASSES = {
    "alnum": lambda ch: ch.isascii() and ch.isalnum(),
    "alpha": lambda ch: ch.isascii() and ch.isalpha(),
    "ascii": lambda ch: ord(ch) < 128,
    "blank": lambda ch: ch in (" ", "\t"),
    "cntrl": lambda ch: ord(ch) < 32 or ord(ch) == 127,
    "digit": lambda ch: "0" <= ch <= "9",
    "graph": lambda ch: 33 <= ord(ch) <= 126,
    "lower": lambda ch: "a" <= ch <= "z",
    "print": lambda ch: 32 <= ord(ch) <= 126,
    "punct": lambda ch: 33 <= ord(ch) <= 126 and not ch.isalnum(),
    "space": lambda ch: ch in (" ", "\t", "\n", "\r", "\x0b", "\x0c"),
    "upper": lambda ch: "A" <= ch <= "Z",
    "word": lambda ch: ch.isascii() and (ch.isalnum() or ch == "_"),
    "xdigit": lambda ch: ch in "0123456789abcdefABCDEF",
}

_SHELL_META_CHARS = frozenset("{}[],()|*?; \t\r\n<>&=:'\"\\")
_ASCII_INT_RE = re.compile(r"[+-]?[0-9]+")
_MASK_META = "\x03"
_MASK_SPACE = "\x04"
_MASK_DASH = "\x05"
_MASK_BANG = "\x06"
_MASK_CARET = "\x07"
_UNMASK_LIT = {
    _MASK_SPACE: " ",
    _MASK_DASH: "-",
    _MASK_BANG: "!",
    _MASK_CARET: "^",
}


def _mask_shell_char(ch: str) -> str:
    if ch == " ":
        return _MASK_SPACE
    if ch == "-":
        return _MASK_DASH
    if ch == "!":
        return _MASK_BANG
    if ch == "^":
        return _MASK_CARET
    if ch in _SHELL_META_CHARS:
        return _MASK_META
    return ch


def _mask_quoted_shell_meta(text: str) -> str:
    """Strip Bash quotes/escapes while masking quoted/escaped metacharacters to non-delimiter sentinels in O(N).

    Tracks nested $(...) and ${...} inside double quotes so "$(cat 90-as{"x}",s}ets)" and
    "${x:-"'"}" never desync quote parsing. Uses \\x03-\\x07 (disjoint from _IO_MARK=\\x01 and NUL).
    """
    out: list[str] = []
    size = len(text)
    # Stack entries: ["root"] | ["dq"] | ["cmdsub", paren_depth] | ["param", brace_depth]
    stack: list[list] = [["root"]]
    unclosed_ifs = False
    i = 0
    while i < size:
        top = stack[-1]
        mode = top[0]
        ch = text[i]
        if mode == "dq":
            if ch == "\\" and i + 1 < size:
                nxt = text[i + 1]
                if nxt == "\n":
                    i += 2
                    continue
                if nxt == "\r" and i + 2 < size and text[i + 2] == "\n":
                    i += 3
                    continue
                if nxt in ('"', "\\", "$", "`"):
                    out.append(_mask_shell_char(nxt))
                    i += 2
                    continue
                out.append(_MASK_META)
                i += 1
                continue
            if ch == "$" and i + 1 < size and text[i + 1] == "(":
                h_end = _heredoc_text_end(text, i)
                if h_end is not None:
                    for hc in text[i:h_end]:
                        out.append(_mask_shell_char(hc))
                    i = h_end
                    continue
                out.append("$(")
                stack.append(["cmdsub", 1])
                i += 2
                continue
            if ch == "$" and i + 1 < size and text[i + 1] == "{":
                out.append("${")
                stack.append(["param", 1])
                i += 2
                continue
            if ch == '"':
                stack.pop()
                i += 1
                continue
            out.append(_mask_shell_char(ch))
            i += 1
            continue

        # Unquoted context: "root", "cmdsub", or "param"
        if mode != "param" and ch == "#" and (i == 0 or text[i - 1] in " \t\r\n;&|()<>"):
            nl = text.find("\n", i + 1)
            if nl < 0:
                break
            out.append("\n")
            i = nl + 1
            continue
        if ch == "\\" and i + 1 < size:
            nxt = text[i + 1]
            if nxt == "\n":
                i += 2
                continue
            if nxt == "\r" and i + 2 < size and text[i + 2] == "\n":
                i += 3
                continue
            out.append(_mask_shell_char(nxt))
            i += 2
            continue
        if ch == "$" and (text.startswith("$IFS", i) or (not unclosed_ifs and text.startswith("${IFS", i))):
            ifs_end = _find_ifs_param_end(text, i)
            if ifs_end > i:
                out.append(" ")
                i = ifs_end
                continue
            if ifs_end == -2:
                unclosed_ifs = True
        if ch == "$" and i + 1 < size and text[i + 1] == "'":
            close = _find_ansi_c_end(text, i + 2)
            if close >= 0:
                decoded = _decode_ansi_c_body(text[i + 2:close])
                for dc in decoded:
                    out.append(_mask_shell_char(dc))
                i = close + 1
                continue
        if ch == "$" and i + 1 < size and text[i + 1] == '"':
            stack.append(["dq"])
            i += 2
            continue
        if ch == "$" and i + 1 < size and text[i + 1] == "(":
            out.append("$(")
            stack.append(["cmdsub", 1])
            i += 2
            continue
        if ch == "$" and i + 1 < size and text[i + 1] == "{":
            out.append("${")
            stack.append(["param", 1])
            i += 2
            continue
        if ch == "'":
            close = text.find("'", i + 1)
            if close >= 0:
                for sc in text[i + 1:close]:
                    out.append(_mask_shell_char(sc))
                i = close + 1
                continue
            out.append(ch)
            i += 1
            continue
        if ch == '"':
            stack.append(["dq"])
            i += 1
            continue
        if mode == "cmdsub":
            if ch == "(":
                top[1] += 1
            elif ch == ")":
                top[1] -= 1
                if top[1] == 0:
                    stack.pop()
            out.append(ch)
            i += 1
            continue
        if mode == "param":
            if ch == "{":
                top[1] += 1
            elif ch == "}":
                top[1] -= 1
                if top[1] == 0:
                    stack.pop()
            out.append(ch)
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _find_bracket_close(
    text: str,
    open_idx: int,
    end_lim: int,
    *,
    stop_chars: str = "",
    abort_nested_after: str = "",
) -> tuple[int, int]:
    """Find matching ']' for a glob bracket starting at open_idx; return (close_idx, stop_bound).

    Handles backslash escapes (\\], \\\\), POSIX [:class:] / [.c.] / [=c=], optional stop_chars
    (e.g. '/\\\\' or ',}/\\\\'), and optional abort_nested_after so an outer standalone '[' before
    ';'/'='/'('/',' never swallows an inner '[=s]' / '[;s]' bracket class.
    """
    j = open_idx + 1
    next_cls = {":": -1, ".": -1, "=": -1}
    saw_delim = False
    if j < end_lim and text[j] in ("!", "^"):
        j += 1
    if j < end_lim and text[j] == "]":
        j += 1
    while j < end_lim:
        ch = text[j]
        if ch == "\\" and j + 1 < end_lim and (
            not stop_chars or "\\" not in stop_chars or text[j + 1] in "]\\-!^"
        ):
            j += 2
            continue
        if stop_chars and ch in stop_chars:
            return -1, j
        if ch == "[" and j + 1 < end_lim and text[j + 1] in (":", ".", "="):
            kind = text[j + 1]
            cached = next_cls[kind]
            if cached != -2:
                if cached < j + 2:
                    cached = text.find(kind + "]", j + 2, end_lim)
                    next_cls[kind] = -2 if cached < 0 else cached
                end_cls = next_cls[kind]
                if end_cls >= 0:
                    j = end_cls + 2
                    continue
        if ch == "[" and saw_delim:
            return -1, j
        if abort_nested_after and ch in abort_nested_after:
            saw_delim = True
        if ch == "]":
            return j, end_lim
        j += 1
    return -1, end_lim


def _bracket_class_size(inner: str, *, negate_brackets: bool = True) -> int | None:
    """Distinct-character cardinality of a positive glob bracket class if <= 3 (raw case, handling escapes & [z-as])."""
    if not inner or (negate_brackets and inner.startswith(("!", "^"))):
        return None
    chars: set[str] = set()
    size = len(inner)
    next_cls = {":": -1, ".": -1, "=": -1}
    k = 0
    while k < size:
        if inner[k] == "\\" and k + 1 < size:
            c = _UNMASK_LIT.get(inner[k + 1], inner[k + 1])
            chars.add(c.casefold())
            k += 2
            if len(chars) > 3:
                return None
            continue
        if inner[k] == "[" and k + 1 < size and inner[k + 1] in (":", ".", "="):
            kind = inner[k + 1]
            cached = next_cls[kind]
            if cached != -2:
                if cached < k + 2:
                    cached = inner.find(kind + "]", k + 2)
                    next_cls[kind] = -2 if cached < 0 else cached
                end_cls = next_cls[kind]
                if end_cls >= 0:
                    if kind == ":":
                        # POSIX classes ([:alpha:], [:lower:], etc.) match >3 chars (zero literal bonus).
                        return None
                    token = inner[k + 2:end_cls]
                    if len(token) == 1:
                        chars.add(_UNMASK_LIT.get(token, token).casefold())
                    else:
                        return None
                    k = end_cls + 2
                    if len(chars) > 3:
                        return None
                    continue
        if k + 2 < size and inner[k + 1] == "-":
            lo_ch = _UNMASK_LIT.get(inner[k], inner[k])
            if inner[k + 2] == "\\" and k + 3 < size:
                hi_ch = _UNMASK_LIT.get(inner[k + 3], inner[k + 3])
                step_k = 4
            else:
                hi_ch = _UNMASK_LIT.get(inner[k + 2], inner[k + 2])
                step_k = 3
            lo = ord(lo_ch)
            hi = ord(hi_ch)
            if hi < lo:
                k += step_k
                continue
            if hi - lo + 1 > 3:
                return None
            for code in range(lo, hi + 1):
                chars.add(chr(code).casefold())
            k += step_k
        else:
            c = _UNMASK_LIT.get(inner[k], inner[k])
            chars.add(c.casefold())
            k += 1
        if len(chars) > 3:
            return None
    return len(chars) if chars else None


@functools.lru_cache(maxsize=256)
def _compile_bracket(
    raw_inner: str,
    negate_brackets: bool = True,
) -> tuple[bool, frozenset[str], tuple[tuple[int, int], ...], tuple[str, ...]]:
    """Compile a raw-case glob bracket body once in O(len(raw_inner)) into (negated, chars, ranges, posix_names)."""
    negated = negate_brackets and raw_inner[0] in ("!", "^")
    body = raw_inner[1:] if negated else raw_inner
    size = len(body)
    chars: set[str] = set()
    ranges: list[tuple[int, int]] = []
    posix_names: list[str] = []
    next_cls = {":": -1, ".": -1, "=": -1}
    k = 0
    while k < size:
        if body[k] == "\\" and k + 1 < size:
            esc_ch = _UNMASK_LIT.get(body[k + 1], body[k + 1])
            if k + 3 < size and body[k + 2] == "-":
                if body[k + 3] == "\\" and k + 4 < size:
                    hi_ch = _UNMASK_LIT.get(body[k + 4], body[k + 4])
                    step_k = 5
                else:
                    hi_ch = _UNMASK_LIT.get(body[k + 3], body[k + 3])
                    step_k = 4
                lo_ord, hi_ord = ord(esc_ch), ord(hi_ch)
                if lo_ord <= hi_ord:
                    ranges.append((lo_ord, hi_ord))
                k += step_k
                continue
            chars.add(esc_ch)
            k += 2
            continue
        if body[k] == "[" and k + 1 < size and body[k + 1] in (":", ".", "="):
            kind = body[k + 1]
            cached = next_cls[kind]
            if cached != -2:
                if cached < k + 2:
                    cached = body.find(kind + "]", k + 2)
                    next_cls[kind] = -2 if cached < 0 else cached
                end_cls = next_cls[kind]
                if end_cls >= 0:
                    token = body[k + 2:end_cls]
                    if kind == ":":
                        if token in _POSIX_BRACKET_CLASSES and token not in posix_names:
                            posix_names.append(token)
                    elif len(token) == 1:
                        chars.add(_UNMASK_LIT.get(token, token))
                    k = end_cls + 2
                    continue
        if k + 2 < size and body[k + 1] == "-":
            lo_ch = _UNMASK_LIT.get(body[k], body[k])
            if body[k + 2] == "\\" and k + 3 < size:
                hi_ch = _UNMASK_LIT.get(body[k + 3], body[k + 3])
                step_k = 4
            else:
                hi_ch = _UNMASK_LIT.get(body[k + 2], body[k + 2])
                step_k = 3
            lo_ord, hi_ord = ord(lo_ch), ord(hi_ch)
            if lo_ord <= hi_ord:
                ranges.append((lo_ord, hi_ord))
            k += step_k
        else:
            chars.add(_UNMASK_LIT.get(body[k], body[k]))
            k += 1
    if len(ranges) > 1:
        ranges.sort()
        merged: list[tuple[int, int]] = [ranges[0]]
        for lo_ord, hi_ord in ranges[1:]:
            prev_lo, prev_hi = merged[-1]
            if lo_ord <= prev_hi + 1:
                if hi_ord > prev_hi:
                    merged[-1] = (prev_lo, hi_ord)
            else:
                merged.append((lo_ord, hi_ord))
        ranges = merged
    return negated, frozenset(chars), tuple(ranges), tuple(posix_names)


def _compiled_bracket_contains(
    char: str,
    chars: frozenset[str],
    ranges: tuple[tuple[int, int], ...],
    posix_names: tuple[str, ...],
) -> bool:
    if char in chars:
        return True
    if ranges:
        code = ord(char)
        for lo_ord, hi_ord in ranges:
            if lo_ord <= code <= hi_ord:
                return True
    for name in posix_names:
        if _POSIX_BRACKET_CLASSES[name](char):
            return True
    return False


def _bracket_matches_char(target_folded: str, raw_inner: str, *, negate_brackets: bool = True) -> bool:
    """Match a folded target char against a raw-case glob bracket class using the cached compiled body.

    Positive classes match if either lower or upper case of target_folded is in the class;
    negated classes ([!E], [!A-Z]) match if either lower or upper case is NOT excluded.
    When negate_brackets=False (PowerShell WildcardPattern), leading ! and ^ are literal chars.
    """
    if not raw_inner:
        return False
    negated, chars, ranges, posix_names = _compile_bracket(raw_inner, negate_brackets)
    target_up = target_folded.upper()
    cands = (target_folded, target_up) if (len(target_up) == 1 and target_up != target_folded) else (target_folded,)
    if negated:
        return any(not _compiled_bracket_contains(c, chars, ranges, posix_names) for c in cands)
    return any(_compiled_bracket_contains(c, chars, ranges, posix_names) for c in cands)


def _split_top_level_pipes(body: str) -> list[str]:
    """Split extglob body at depth-0 '|' separators in O(N) time."""
    parts: list[str] = []
    depth = 0
    start = 0
    for idx, ch in enumerate(body):
        if ch == "(":
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
        elif ch == "|" and depth == 0:
            parts.append(body[start:idx])
            start = idx + 1
    parts.append(body[start:])
    return parts


_PS_HERE_END_SINGLE_RE = re.compile(r"(?:\r\n|\r|\n|\u0085|\u2028|\u2029)'@")
_PS_HERE_END_DOUBLE_RE = re.compile(r'(?:\r\n|\r|\n|\u0085|\u2028|\u2029)"@')
_PS_LINE_BREAK_CHARS = frozenset("\r\n\u0085\u2028\u2029")
_PS_SMART_QUOTES = str.maketrans({
    "\u2018": "'", "\u2019": "'", "\u201a": "'", "\u201b": "'",
    "\u201c": '"', "\u201d": '"', "\u201e": '"',
})
_PS_COMMENT_PRE_CHARS = frozenset(" \t\x0b\x0c\r\n\u0085\u2028\u2029;|&(){}[],=+-*/%!.:~<>?^'\"")
_PS_MASK_CHARS = frozenset("\t\x0b\x0c\r\n\u0085\u2028\u2029;<>|&()=:")
_WILD_TOK_SPLIT_WITH_COMMA_RE = re.compile(r"[\s;<>|&()'\"=:,]+")


def _is_ps_hws(ch: str) -> bool:
    """True for PowerShell horizontal whitespace (PS Spec 2.2.4: space, tab, VT, FF, Unicode Zs)."""
    return ch in (" ", "\t", "\x0b", "\x0c") or (ord(ch) > 127 and unicodedata.category(ch) == "Zs")


def _is_ps_comment_pre(ch: str) -> bool:
    return ch in _PS_COMMENT_PRE_CHARS or (ord(ch) > 127 and unicodedata.category(ch) == "Zs")


def _find_ifs_param_end(text: str, start: int, *, track_case: bool = True) -> int:
    """Return index past unquoted $IFS or arbitrary-depth ${IFS...} parameter expansion in O(N).

    Returns -1 when text[start:] is not an IFS expansion (e.g. ${IFS_X}), and -2 when a real
    ${IFS...} expansion reaches EOF unclosed (so callers can avoid O(N^2) rescanning).
    Handles escaped \\}, single-quoted '}', double-quoted "}", ANSI-C $'...', bare '{' in
    pattern removal (${IFS%{}, ${IFS#{}), and arbitrarily nested ${...} / $(...).
    Inside $(...), tracks shell command-start position so `case`/`esac` only affect nesting
    when parsed as Bash reserved words (not command arguments like `$(echo case)` or `$(: case)`).
    """
    size = len(text)
    if text.startswith("$IFS", start):
        end = start + 4
        if end >= size or not (text[end].isascii() and (text[end].isalnum() or text[end] == "_")):
            return end
        return -1
    if not text.startswith("${IFS", start):
        return -1
    p = start + 5
    if p >= size:
        return -2
    if text[p] == "}":
        return p + 1
    if text[p].isascii() and (text[p].isalnum() or text[p] == "_"):
        return -1
    # Scan balanced ${...} tracking Bash quotes, escapes, $'...', backticks, and $(...) incl. # comments, case, heredocs
    # Stack entries: ["param", brace_depth] | ["dq"]
    #                | ["cmdsub", paren_depth, case_depth, at_cmd_start, after_in, after_time, heredocs]
    stack: list[list] = [["param", 1]]
    cmd_word_stop = " \t\r\n;&|()<>'\"\\$`"
    cmd_intro_words = frozenset(("then", "do", "else", "elif", "if", "while", "until", "coproc", "{", "!", "time"))
    saw_case = False
    while p < size:
        top = stack[-1]
        mode = top[0]
        ch = text[p]
        if mode == "dq":
            if ch == "\\" and p + 1 < size:
                p += 2
                continue
            if ch == '"':
                stack.pop()
                p += 1
                continue
            if ch == "`":
                end_bt = _find_backtick_end(text, p + 1)
                if end_bt < 0:
                    return -2
                p = end_bt + 1
                continue
            if ch == "$" and p + 1 < size and text[p + 1] == "(":
                stack.append(["cmdsub", 1, 0, True, False, False, []])
                p += 2
                continue
            if ch == "$" and p + 1 < size and text[p + 1] == "{":
                stack.append(["param", 1])
                p += 2
                continue
            p += 1
            continue
        if ch == "\\" and p + 1 < size:
            if mode == "cmdsub" and text[p + 1] != "\n":
                top[3] = False
                top[4] = False
                top[5] = False
            p += 2
            continue
        if ch == "`":
            if mode == "cmdsub":
                top[3] = False
                top[4] = False
                top[5] = False
            end_bt = _find_backtick_end(text, p + 1)
            if end_bt < 0:
                return -2
            p = end_bt + 1
            continue
        if ch == "$" and p + 1 < size and text[p + 1] == "'":
            if mode == "cmdsub":
                top[3] = False
                top[4] = False
                top[5] = False
            end_q = _find_ansi_c_end(text, p + 2)
            if end_q < 0:
                return -2
            p = end_q + 1
            continue
        if ch == "'":
            if mode == "cmdsub":
                top[3] = False
                top[4] = False
                top[5] = False
            end_q = text.find("'", p + 1)
            if end_q < 0:
                return -2
            p = end_q + 1
            continue
        if ch == '"':
            if mode == "cmdsub":
                top[3] = False
                top[4] = False
                top[5] = False
            stack.append(["dq"])
            p += 1
            continue
        if ch == "$" and p + 1 < size and text[p + 1] == "(":
            if mode == "cmdsub":
                top[3] = False
                top[4] = False
                top[5] = False
            stack.append(["cmdsub", 1, 0, True, False, False, []])
            p += 2
            continue
        if ch == "$" and p + 1 < size and text[p + 1] == "{":
            if mode == "cmdsub":
                top[3] = False
                top[4] = False
                top[5] = False
            stack.append(["param", 1])
            p += 2
            continue
        if mode == "cmdsub":
            if ch in (" ", "\t", "\r"):
                p += 1
                continue
            if ch == "\n":
                top[3] = True
                top[4] = False
                top[5] = False
                p += 1
                if top[6]:
                    pending_h = top[6]
                    top[6] = []
                    for h_delim, h_strip_tabs in pending_h:
                        while p < size:
                            nl = text.find("\n", p)
                            ln_end = size if nl < 0 else nl
                            ln_raw = text[p:ln_end]
                            if ln_raw.endswith("\r"):
                                ln_raw = ln_raw[:-1]
                            if h_strip_tabs:
                                ln_raw = ln_raw.lstrip("\t")
                            p = size if nl < 0 else nl + 1
                            if ln_raw == h_delim:
                                break
                        else:
                            return -2
                continue
            if ch == "#" and (p == 0 or text[p - 1] in " \t\r\n;&|()<>"):
                nl = text.find("\n", p + 1)
                if nl < 0:
                    return -2
                p = nl
                continue
            if ch in (";", "&", "|"):
                top[3] = True
                top[4] = False
                top[5] = False
                p += 1
                continue
            if ch == "<" and p + 1 < size and text[p + 1] == "<" and not (p + 2 < size and text[p + 2] == "<"):
                top[3] = False
                top[4] = False
                top[5] = False
                q = p + 2
                h_strip_tabs = False
                if q < size and text[q] == "-":
                    h_strip_tabs = True
                    q += 1
                while q < size and text[q] in (" ", "\t"):
                    q += 1
                delim_chars: list[str] = []
                while q < size and text[q] not in " \t\r\n;&|()<>":
                    dc = text[q]
                    if dc == "\\" and q + 1 < size:
                        delim_chars.append(text[q + 1])
                        q += 2
                    elif dc == "'":
                        eq = text.find("'", q + 1)
                        if eq < 0:
                            return -2
                        delim_chars.append(text[q + 1:eq])
                        q = eq + 1
                    elif dc == '"':
                        q += 1
                        while q < size and text[q] != '"':
                            if text[q] == "\\" and q + 1 < size and text[q + 1] in ('"', "\\", "$", "`", "\n"):
                                delim_chars.append(text[q + 1])
                                q += 2
                            else:
                                delim_chars.append(text[q])
                                q += 1
                        if q >= size:
                            return -2
                        q += 1
                    else:
                        delim_chars.append(dc)
                        q += 1
                h_delim = "".join(delim_chars)
                if h_delim:
                    top[6].append((h_delim, h_strip_tabs))
                p = q
                continue
            if ch in ("<", ">"):
                top[3] = False
                top[4] = False
                top[5] = False
                p += 1
                continue
            if ch == "(":
                top[1] += 1
                top[3] = True
                top[4] = False
                top[5] = False
                p += 1
                continue
            if ch == ")":
                if top[1] > 1 or top[2] == 0:
                    top[1] -= 1
                    if top[1] == 0:
                        stack.pop()
                    else:
                        top[3] = True
                        top[4] = False
                        top[5] = False
                else:
                    # Closing ')' of a case pattern clause starts a command body.
                    top[3] = True
                    top[4] = False
                    top[5] = False
                p += 1
                continue
            w_end = p + 1
            while w_end < size and text[w_end] not in cmd_word_stop:
                w_end += 1
            word = text[p:w_end]
            if track_case:
                k_peek = w_end
                while k_peek < size and text[k_peek] in " \t":
                    k_peek += 1
                if top[5] and word.startswith("-"):
                    # Keep command-start position across `time -p` / `time --` options.
                    top[3] = True
                    top[4] = False
                elif top[3]:
                    if word == "case" and w_end < size and text[w_end] in " \t\r\n":
                        # A Bash `case <word> in` command cannot be followed by pattern/operator tokens like ) | ; &
                        k_case = w_end
                        while k_case < size and text[k_case] in " \t\r\n":
                            k_case += 1
                        if k_case < size and text[k_case] not in (")", "|", ";", "&"):
                            top[2] += 1
                            saw_case = True
                        top[3] = False
                        top[4] = False
                        top[5] = False
                    elif word == "esac" and top[2] > 0:
                        if not (k_peek < size and text[k_peek] in (")", "|")):
                            top[2] -= 1
                        top[3] = False
                        top[4] = False
                        top[5] = False
                    elif word in cmd_intro_words:
                        top[3] = True
                        top[4] = False
                        top[5] = word == "time"
                    else:
                        top[3] = False
                        top[4] = top[2] > 0 and word == "in"
                        top[5] = False
                else:
                    top[5] = False
                    if word == "esac" and top[2] > 0 and top[4]:
                        if not (k_peek < size and text[k_peek] in (")", "|")):
                            top[2] -= 1
                        top[3] = False
                        top[4] = False
                    elif top[2] > 0 and word == "in":
                        top[4] = True
                    else:
                        top[4] = False
            p = w_end
            continue
        # mode == "param" (only '}' closes; bare '{' in ${IFS%{} is a literal pattern char in GNU Bash)
        if ch == "}":
            top[1] -= 1
            p += 1
            if top[1] == 0:
                stack.pop()
                if not stack:
                    return p
            continue
        p += 1
    if track_case and saw_case:
        # Fallback without case-depth tracking if an unbalanced `case` word left $(...) unclosed.
        return _find_ifs_param_end(text, start, track_case=False)
    return -2


def _replace_ifs_with_space(text: str) -> str:
    """Replace $IFS and arbitrary-depth ${IFS...} expansions with spaces in guaranteed O(N) time."""
    if "$IFS" not in text and "${IFS" not in text:
        return text
    out: list[str] = []
    size = len(text)
    unclosed_param = False
    i = 0
    while i < size:
        pos = text.find("$", i)
        if pos < 0:
            out.append(text[i:])
            break
        out.append(text[i:pos])
        if text.startswith("$IFS", pos):
            end = _find_ifs_param_end(text, pos)
            if end > pos:
                out.append(" ")
                i = end
                continue
        elif not unclosed_param and text.startswith("${IFS", pos):
            end = _find_ifs_param_end(text, pos)
            if end > pos:
                out.append(" ")
                i = end
                continue
            if end == -2:
                # Only a genuine unclosed ${IFS...} reaching EOF stops further scans; ${IFS_X} returns -1.
                unclosed_param = True
        out.append("$")
        i = pos + 1
    return "".join(out)


def _split_after_ifs_braces(text: str) -> str:
    """Split on unmatched closing '}' after '${IFS' in O(N) while preserving intra-token brace expansions.

    Any '}' that does not close a non-parameter '{' within the same whitespace/operator-free
    token cannot belong to a Bash brace expansion like 90-as{s,x}ets; treating it as a space
    guarantees that arbitrary Bash syntax inside ${IFS...} can never glue onto a trailing path.
    """
    first = text.find("${IFS")
    if first < 0:
        return text
    out: list[str] = [text[:first]]
    plain_brace_depth = 0
    reset_chars = " \t\r\n;&|()'\"`"
    size = len(text)
    for idx in range(first, size):
        ch = text[idx]
        if ch in reset_chars:
            plain_brace_depth = 0
            out.append(ch)
        elif ch == "{" and (idx == 0 or text[idx - 1] != "$"):
            plain_brace_depth += 1
            out.append(ch)
        elif ch == "}":
            if plain_brace_depth > 0:
                plain_brace_depth -= 1
                out.append(ch)
            else:
                out.append(" ")
        else:
            out.append(ch)
    return "".join(out)


def _mask_ps_literal(text: str) -> str:
    """Mask whitespace and PowerShell metacharacters inside an already-parsed literal string or here-string."""
    out: list[str] = []
    for ch in text:
        if ch == " " or (ord(ch) > 127 and unicodedata.category(ch) == "Zs"):
            out.append(_MASK_SPACE)
        elif ch in _PS_MASK_CHARS:
            out.append(_MASK_META)
        else:
            out.append(ch)
    return "".join(out)


def _mask_ps_quoted_wildcards(text: str, *, strip_comments: bool = True) -> tuple[str, list[str]]:
    """Strip PowerShell quotes/escapes while masking spaces/delimiters and preserving *?[] wildcards in O(N).

    Returns (masked_text, extracted_here_string_bodies). Normalizes PowerShell Unicode curly quotes,
    tracks nested $(...) subexpressions inside double quotes, handles bareword backtick-escaped
    delimiters (` `, `|, `>), and when strip_comments=True recognizes # (ending at \\n or bare \\r
    per PS spec 2.2.2) and <# comments and token-start @'...'@ / @"..."@ here-string bodies.
    Running both strip_comments=True and strip_comments=False covers both expression-mode comments
    and argument-mode literal barewords (e.g. a.#b, a.<#b, x@').
    """
    norm = text.translate(_PS_SMART_QUOTES)
    out: list[str] = []
    here_bodies: list[str] = []
    size = len(norm)
    ps_mask = _PS_MASK_CHARS
    # Stack entries: ["root"] | ["dq"] | ["subexpr", paren_depth] | ["here_dq", body_start]
    stack: list[list] = [["root"]]
    i = 0
    while i < size:
        top = stack[-1]
        mode = top[0]
        ch = norm[i]
        if mode == "here_dq":
            if (i == top[1] or norm[i - 1] in _PS_LINE_BREAK_CHARS) and norm.startswith('"@', i):
                body_end = i
                if body_end > top[1]:
                    if body_end >= 2 and norm[body_end - 2:body_end] == "\r\n":
                        body_end -= 2
                    elif norm[body_end - 1] in _PS_LINE_BREAK_CHARS:
                        body_end -= 1
                if body_end > top[1]:
                    here_bodies.append(norm[top[1]:body_end])
                stack.pop()
                out.append(" ")
                i += 2
                continue
            if ch == "`" and i + 1 < size:
                nxt = norm[i + 1]
                out.append(_MASK_SPACE if _is_ps_hws(nxt) else (_MASK_META if nxt in ps_mask else nxt))
                i += 2
                continue
            if ch == "$" and i + 1 < size and norm[i + 1] == "(":
                out.append(" ")
                stack.append(["subexpr", 1])
                i += 2
                continue
            if ch in _PS_LINE_BREAK_CHARS:
                out.append(" ")
            elif ch == " " or (ord(ch) > 127 and unicodedata.category(ch) == "Zs"):
                out.append(_MASK_SPACE)
            elif ch in ps_mask:
                out.append(_MASK_META)
            else:
                out.append(ch)
            i += 1
            continue
        if mode == "dq":
            if ch == "`" and i + 1 < size:
                nxt = norm[i + 1]
                out.append(_MASK_SPACE if _is_ps_hws(nxt) else (_MASK_META if nxt in ps_mask else nxt))
                i += 2
                continue
            if ch == "$" and i + 1 < size and norm[i + 1] == "(":
                out.append(" ")
                stack.append(["subexpr", 1])
                i += 2
                continue
            if ch == '"':
                if i + 1 < size and norm[i + 1] == '"':
                    out.append(_MASK_META)
                    i += 2
                    continue
                stack.pop()
                i += 1
                continue
            if ch == " " or (ord(ch) > 127 and unicodedata.category(ch) == "Zs"):
                out.append(_MASK_SPACE)
            elif ch in ps_mask:
                out.append(_MASK_META)
            else:
                out.append(ch)
            i += 1
            continue

        at_tok_start = i == 0 or _is_ps_comment_pre(norm[i - 1])
        if strip_comments and at_tok_start and ch == "<" and i + 1 < size and norm[i + 1] == "#":
            end_c = norm.find("#>", i + 2)
            out.append(" ")
            i = size if end_c < 0 else end_c + 2
            continue
        if strip_comments and at_tok_start and ch == "#":
            end_ln = size
            for k_ln in range(i + 1, size):
                if norm[k_ln] in _PS_LINE_BREAK_CHARS:
                    end_ln = k_ln
                    break
            if end_ln < size:
                out.append("\n")
                i = end_ln + 2 if (norm[end_ln] == "\r" and end_ln + 1 < size and norm[end_ln + 1] == "\n") else end_ln + 1
            else:
                out.append(" ")
                i = size
            continue
        if strip_comments and at_tok_start and ch == "@" and i + 2 < size and norm[i + 1] in ("'", '"'):
            quote_ch = norm[i + 1]
            j = i + 2
            while j < size and _is_ps_hws(norm[j]):
                j += 1
            if j < size and norm[j] in _PS_LINE_BREAK_CHARS:
                body_start = j + 2 if (norm[j] == "\r" and j + 1 < size and norm[j + 1] == "\n") else j + 1
                if quote_ch == '"':
                    # Expandable double-quoted here-string: track nested $(...) and @"..."@ in single O(N) pass.
                    stack.append(["here_dq", body_start])
                    out.append(" ")
                    i = body_start
                    continue
                m = _PS_HERE_END_SINGLE_RE.search(norm, body_start - 1)
                if m is not None:
                    here_bodies.append(norm[body_start:m.start()])
                    out.append(" ")
                    i = m.end()
                    continue
                here_bodies.append(norm[body_start:])
                out.append(" ")
                break
        if ch == "`" and i + 1 < size:
            nxt = norm[i + 1]
            if _is_ps_hws(nxt):
                out.append(_MASK_SPACE)
            elif nxt in ps_mask:
                out.append(_MASK_META)
            else:
                out.append(nxt)
            i += 2
            continue
        if ch == "'":
            j = i + 1
            buf: list[str] = []
            closed = False
            while j < size:
                c = norm[j]
                if c == "'":
                    if j + 1 < size and norm[j + 1] == "'":
                        buf.append(_MASK_META)
                        j += 2
                        continue
                    closed = True
                    j += 1
                    break
                if c == " " or (ord(c) > 127 and unicodedata.category(c) == "Zs"):
                    buf.append(_MASK_SPACE)
                elif c in ps_mask:
                    buf.append(_MASK_META)
                else:
                    buf.append(c)
                j += 1
            if closed:
                out.extend(buf)
                i = j
                continue
        elif ch == '"':
            stack.append(["dq"])
            i += 1
            continue
        if mode == "subexpr":
            if ch == "(":
                top[1] += 1
            elif ch == ")":
                top[1] -= 1
                if top[1] == 0:
                    stack.pop()
                    out.append(" ")
                    i += 1
                    continue
        # Convert unquoted PowerShell horizontal whitespace, Unicode line terminators, and comma array
        # operators to ASCII space in strictly O(1) per char so wildcard extraction splits cleanly.
        # (PowerShell argument mode always splits unquoted ','; literal ',' requires quotes or `,.)
        if _is_ps_hws(ch) or ch in _PS_LINE_BREAK_CHARS or ch == ",":
            out.append(" ")
            i += 1
            continue
        out.append(ch)
        i += 1
    for frame in stack:
        if frame[0] == "here_dq" and frame[1] < size:
            here_bodies.append(norm[frame[1]:])
    return "".join(out), here_bodies


def _ps_adjacent_quoted_wild_spans(text: str) -> str:
    """Extract parity-independent quoted wildcard spans in strictly O(N) time.

    Masks spaces/metachars (including bare \\r inside bracket expressions) inside every adjacent
    single-quoted or double-quoted span containing wildcards so no preceding PowerShell quote,
    comment, or subexpression quirk can ever desync a subsequent quoted wildcard path.
    """
    norm = text.translate(_PS_SMART_QUOTES)
    ps_mask = _PS_MASK_CHARS
    spans: list[str] = []
    size = len(norm)
    for quote_ch in ("'", '"'):
        if quote_ch not in norm:
            continue
        positions: list[int] = []
        idx = 0
        while idx < size:
            c = norm[idx]
            if quote_ch == '"' and c == "`" and idx + 1 < size:
                idx += 2
                continue
            if c == quote_ch:
                if idx + 1 < size and norm[idx + 1] == quote_ch:
                    idx += 2
                    continue
                positions.append(idx)
            idx += 1
        for k in range(len(positions) - 1):
            p1, p2 = positions[k], positions[k + 1]
            seg = norm[p1 + 1:p2]
            if "\n" in seg:
                continue
            if _WILDCARD_RE.search(seg) is None:
                continue
            buf: list[str] = []
            j = 0
            seg_n = len(seg)
            while j < seg_n:
                sc = seg[j]
                if quote_ch == '"' and sc == "`" and j + 1 < seg_n:
                    nxt = seg[j + 1]
                    buf.append(_MASK_SPACE if _is_ps_hws(nxt) else (_MASK_META if nxt in ps_mask else nxt))
                    j += 2
                    continue
                if sc == quote_ch and j + 1 < seg_n and seg[j + 1] == quote_ch:
                    buf.append(_MASK_META)
                    j += 2
                    continue
                if _is_ps_hws(sc):
                    buf.append(_MASK_SPACE)
                elif sc in ps_mask:
                    buf.append(_MASK_META)
                else:
                    buf.append(sc)
                j += 1
            spans.append("".join(buf))
    return " ".join(spans)


def _match_same_line_groups(
    text: str,
    *,
    strict_brackets: bool = True,
) -> tuple[dict[int, int], dict[int, int], dict[int, int]]:
    """Precompute same-word matching closers for {...}, [...], and extglob [@+*?!](...) in O(N) time.

    Never matches braces, brackets, or extglobs across unquoted shell word breaks or command
    separators (quoted spaces/metachars are masked to \\x03-\\x07 beforehand), so POSIX brace
    groups `{ cmd; }` and separate `echo [` ... `echo ]` statements never swallow inner commands.
    """
    brace_close: dict[int, int] = {}
    bracket_close: dict[int, int] = {}
    ext_close: dict[int, int] = {}
    brace_stack: list[int] = []
    ext_stack: list[int] = []
    size = len(text)
    word_breaks = " \t\r\n;&<>"
    i = 0
    while i < size:
        ch = text[i]
        if ch in word_breaks:
            brace_stack.clear()
            ext_stack.clear()
            i += 1
            continue
        if ch == "|" and not ext_stack:
            brace_stack.clear()
            i += 1
            continue
        if ch == "{":
            brace_stack.append(i)
            i += 1
            continue
        if ch == "}":
            if brace_stack:
                brace_close[brace_stack.pop()] = i
            i += 1
            continue
        if ch in "@+?*!" and i + 1 < size and text[i + 1] == "(":
            ext_stack.append(i)
            i += 2
            continue
        if ch == "(" and ext_stack:
            ext_stack.append(-1)
            i += 1
            continue
        if ch == ")" and ext_stack:
            opener = ext_stack.pop()
            if opener >= 0:
                ext_close[opener] = i
            i += 1
            continue
        i += 1

    # Second linear pass: match [...] bounded by line end, unquoted word breaks, and path separators
    no_close_until = -1
    next_nl = text.find("\n")
    bracket_stops = " \t\r\n;<>|&/\\(),='\"" if strict_brackets else " \t\r\n<>|&/\\"
    i = 0
    while i < size:
        if text[i] == "[":
            if next_nl != -1 and next_nl < i:
                next_nl = text.find("\n", i)
            end_lim = size if next_nl < 0 else next_nl
            if i < no_close_until:
                if i + 1 < end_lim and text[i + 1] in (":", ".", "="):
                    end_cls = text.find(text[i + 1] + "]", i + 2, min(end_lim, i + 32))
                    if end_cls >= 0:
                        bracket_close[i] = end_cls + 1
                        i = end_cls + 2
                        continue
                i += 1
                continue
            close, stop_bound = _find_bracket_close(
                text,
                i,
                end_lim,
                stop_chars=bracket_stops,
                abort_nested_after="" if strict_brackets else ";=,()",
            )
            if close >= 0:
                bracket_close[i] = close
                i = close + 1
                continue
            no_close_until = stop_bound
        i += 1
    return brace_close, bracket_close, ext_close


def _extract_wild_tokens_once(text: str, *, strict_brackets: bool = True) -> list[str]:
    """Split text into wildcard tokens in O(N) without splitting inside matched [...], {...}, or extglob."""
    brace_close, bracket_close, ext_close = _match_same_line_groups(
        text, strict_brackets=strict_brackets
    )
    tokens: list[str] = []
    buf: list[str] = []
    size = len(text)
    i = 0
    breaks = set(" \t\r\n;<>|&()'\"=:`")
    while i < size:
        if i in brace_close:
            end = brace_close[i] + 1
            buf.append(text[i:end])
            i = end
            continue
        if i in ext_close:
            end = ext_close[i] + 1
            buf.append(text[i:end])
            i = end
            continue
        if i in bracket_close:
            end = bracket_close[i] + 1
            span = text[i:end]
            buf.append(span)
            if not strict_brackets and any(c in span for c in ";,()"):
                for sub in _WILD_TOK_SPLIT_WITH_COMMA_RE.split(span[1:-1]):
                    if sub and _WILDCARD_RE.search(sub):
                        tokens.append(sub)
            i = end
            continue
        ch = text[i]
        if ch in breaks:
            if buf:
                tok = "".join(buf)
                if _WILDCARD_RE.search(tok):
                    tokens.append(tok)
                buf.clear()
            i += 1
            continue
        buf.append(ch)
        i += 1
    if buf:
        tok = "".join(buf)
        if _WILDCARD_RE.search(tok):
            tokens.append(tok)
    return tokens


_PERMISSIVE_BRACKET_CHARS = frozenset(";,()='\"")


def _extract_wild_tokens(text: str) -> list[str]:
    """Extract wildcard tokens in O(N), preventing delimiter bracket swallowing and splitting $IFS/${IFS}."""
    if _WILDCARD_RE.search(text) is None:
        return []
    tokens = _extract_wild_tokens_once(text, strict_brackets=True)
    if "[" in text and "]" in text and any(c in text for c in _PERMISSIVE_BRACKET_CHARS):
        extra = _extract_wild_tokens_once(text, strict_brackets=False)
        if extra:
            tokens = list(dict.fromkeys(tokens + extra))
    if "$IFS" in text or "${IFS" in text:
        ifs_split = _replace_ifs_with_space(text)
        if ifs_split != text:
            ifs_toks = _extract_wild_tokens_once(ifs_split, strict_brackets=True)
            if "[" in ifs_split and "]" in ifs_split and any(c in ifs_split for c in _PERMISSIVE_BRACKET_CHARS):
                ifs_toks = list(dict.fromkeys(ifs_toks + _extract_wild_tokens_once(ifs_split, strict_brackets=False)))
            if ifs_toks:
                tokens = list(dict.fromkeys(tokens + ifs_toks))
    return tokens


def _dp_wild_star(dp: dict[int, int], target_len: int) -> dict[int, int]:
    """Advance DP state map {pos: max_lit} across a '*' wildcard in O(target_len)."""
    if not dp:
        return {}
    nxt: dict[int, int] = {}
    best = -1
    for pos in range(target_len + 1):
        val = dp.get(pos, -1)
        if val > best:
            best = val
        if best >= 0:
            nxt[pos] = best
    return nxt


def _dp_hit(dp: dict[int, int], target_len: int) -> bool:
    lit = dp.get(target_len, -1)
    if lit < 0:
        return False
    if target_len < 3:
        return lit >= target_len
    return lit >= 3 and lit * 2 >= target_len


@functools.lru_cache(maxsize=64)
def _parse_glob_ast(raw_tok: str, negate_brackets: bool = True) -> tuple[tuple[tuple, ...], int]:
    """Parse brace, extglob, wildcard, and bracket token into bottom-up topological AST in O(|raw_tok|) time."""
    size = len(raw_tok)
    brace_close: dict[int, int] = {}
    brace_has_comma: set[int] = set()
    ext_close: dict[int, int] = {}
    bracket_close: dict[int, int] = {}
    b_stack: list[list[int]] = []
    e_stack: list[int] = []
    # Pass 1: match braces and extglobs first (GNU Bash expands braces before globbing '[...]').
    i = 0
    while i < size:
        ch = raw_tok[i]
        if ch == "{":
            b_stack.append([i, 0])
        elif ch == "," and b_stack:
            b_stack[-1][1] = 1
        elif ch == "}" and b_stack:
            opener, has_c = b_stack.pop()
            brace_close[opener] = i
            if has_c:
                brace_has_comma.add(opener)
        elif ch in "@+?*!" and i + 1 < size and raw_tok[i + 1] == "(":
            e_stack.append(i)
            i += 2
            continue
        elif ch == "(" and e_stack:
            e_stack.append(-1)
        elif ch == ")" and e_stack:
            opener = e_stack.pop()
            if opener >= 0:
                ext_close[opener] = i
        i += 1

    # Pass 2: match [...] in O(|raw_tok|) using two monotonic no-close watermarks (brace vs plain), never reset.
    active_brace_depth = 0
    brace_end_set = {brace_close[op] for op in brace_has_comma}
    no_close_plain = -1
    no_close_brace = -1
    i = 0
    while i < size:
        ch = raw_tok[i]
        if i in brace_has_comma:
            active_brace_depth += 1
        elif i in brace_end_set and active_brace_depth > 0:
            active_brace_depth -= 1
        elif ch == "[":
            in_brace = active_brace_depth > 0
            watermark = no_close_brace if in_brace else no_close_plain
            if i < watermark:
                if i + 1 < size and raw_tok[i + 1] in (":", ".", "="):
                    end_cls = raw_tok.find(raw_tok[i + 1] + "]", i + 2, min(size, i + 32))
                    if end_cls >= 0:
                        bracket_close[i] = end_cls + 1
                        i = end_cls + 2
                        continue
            else:
                stops = ",}/\\" if in_brace else "/\\"
                close, stop_bound = _find_bracket_close(raw_tok, i, size, stop_chars=stops)
                if close >= 0:
                    bracket_close[i] = close
                    i = close + 1
                    continue
                if in_brace:
                    no_close_brace = stop_bound
                else:
                    no_close_plain = stop_bound
        i += 1

    nodes: list[tuple] = []

    def _add(node: tuple) -> int:
        nodes.append(node)
        return len(nodes) - 1

    def _finalize_seq(items: list[int]) -> int:
        if not items:
            return _add(("eps",))
        if len(items) == 1:
            return items[0]
        return _add(("seq", tuple(items)))

    # Stack frames: ("root", items) | ("brace", close_idx, alts_list) | ("ext", op, close_idx, alts_list)
    stack: list[tuple] = [("root", [])]
    lit_fold: list[str] = []
    lit_raw: list[str] = []

    def _cur_items() -> list[int]:
        top = stack[-1]
        return top[1] if top[0] == "root" else top[-1][-1]

    def _flush_lits() -> None:
        if not lit_fold:
            return
        if len(lit_fold) == 1:
            _cur_items().append(_add(("lit", lit_fold[0], lit_raw[0])))
        else:
            _cur_items().append(_add(("lits", "".join(lit_fold), "".join(lit_raw))))
        lit_fold.clear()
        lit_raw.clear()

    i = 0
    while i < size:
        top = stack[-1]
        if top[0] == "brace" and i == top[1]:
            _flush_lits()
            _, _, alts_list = stack.pop()
            alt_ids = tuple(_finalize_seq(items) for items in alts_list)
            _cur_items().append(_add(("alt", alt_ids)))
            i += 1
            continue
        if top[0] == "ext" and i == top[2]:
            _flush_lits()
            _, op, _, alts_list = stack.pop()
            alt_ids = tuple(_finalize_seq(items) for items in alts_list)
            if op == "@":
                _cur_items().append(_add(("alt", alt_ids)))
            elif op == "?":
                eps_id = _add(("eps",))
                _cur_items().append(_add(("alt", alt_ids + (eps_id,))))
            elif op == "!":
                star_id = _add(("star",))
                _cur_items().append(_add(("alt", alt_ids + (star_id,))))
            else:
                body_id = alt_ids[0] if len(alt_ids) == 1 else _add(("alt", alt_ids))
                _cur_items().append(_add(("rep", body_id, op == "*")))
            i += 1
            continue
        ch = raw_tok[i]
        if top[0] == "brace" and ch == ",":
            _flush_lits()
            top[2].append([])
            i += 1
            continue
        if top[0] == "ext" and ch == "|":
            _flush_lits()
            top[3].append([])
            i += 1
            continue
        if ch in ("/", "\\"):
            _flush_lits()
            _cur_items().append(_add(("slash",)))
            i += 1
            continue
        if i in brace_close:
            close_idx = brace_close[i]
            if i in brace_has_comma:
                _flush_lits()
                stack.append(("brace", close_idx, [[]]))
                i += 1
                continue
            body = raw_tok[i + 1:close_idx]
            if ".." in body:
                _flush_lits()
                parts = body.split("..")
                if len(parts) in (2, 3) and len(parts[0]) == 1 and len(parts[1]) == 1:
                    lo = ord(parts[0])
                    hi = ord(parts[1])
                    step = 1
                    if len(parts) == 3 and _ASCII_INT_RE.fullmatch(parts[2]) and int(parts[2]) != 0:
                        step = abs(int(parts[2]))
                    count = (abs(hi - lo) // step) + 1
                    bonus = 1 if count <= 3 else 0
                    _cur_items().append(_add(("seqrange", lo, hi, step, bonus)))
                else:
                    _cur_items().append(_add(("star",)))
                i = close_idx + 1
                continue
        if i in ext_close:
            _flush_lits()
            close_idx = ext_close[i]
            stack.append(("ext", ch, close_idx, [[]]))
            i += 2
            continue
        if ch == "*":
            _flush_lits()
            while i + 1 < size and raw_tok[i + 1] == "*":
                i += 1
            _cur_items().append(_add(("star",)))
            i += 1
            continue
        if ch == "?":
            _flush_lits()
            _cur_items().append(_add(("qmark",)))
            i += 1
            continue
        if i in bracket_close:
            _flush_lits()
            close_idx = bracket_close[i]
            inner = raw_tok[i + 1:close_idx]
            bonus = 1 if _bracket_class_size(inner, negate_brackets=negate_brackets) is not None else 0
            _cur_items().append(_add(("bracket", inner, bonus)))
            i = close_idx + 1
            continue
        lit_ch = _UNMASK_LIT.get(ch, ch)
        folded_ch = lit_ch.casefold()
        if len(folded_ch) == 1:
            lit_fold.append(folded_ch)
            lit_raw.append(lit_ch)
        else:
            _flush_lits()
            _cur_items().append(_add(("lit", folded_ch, lit_ch)))
        i += 1

    _flush_lits()

    while len(stack) > 1:
        top = stack.pop()
        if top[0] == "brace":
            alt_ids = tuple(_finalize_seq(items) for items in top[2])
            _cur_items().append(_add(("alt", alt_ids)))
        else:
            op = top[1]
            alt_ids = tuple(_finalize_seq(items) for items in top[3])
            if op == "@":
                _cur_items().append(_add(("alt", alt_ids)))
            elif op == "?":
                eps_id = _add(("eps",))
                _cur_items().append(_add(("alt", alt_ids + (eps_id,))))
            elif op == "!":
                star_id = _add(("star",))
                _cur_items().append(_add(("alt", alt_ids + (star_id,))))
            else:
                body_id = alt_ids[0] if len(alt_ids) == 1 else _add(("alt", alt_ids))
                _cur_items().append(_add(("rep", body_id, op == "*")))
    root_id = _finalize_seq(stack[0][1])
    return tuple(nodes), root_id


def _brace_dp_matches_zone(token: str, zone_last: str, *, negate_brackets: bool = True) -> bool:
    """Polynomial O(|token| * |zone_last|^3) bottom-up DAG DP matching braces, extglobs, wildcards, and brackets.

    Evaluates each AST node once in topological order using max-plus transfer matrices over {0..|zone_last|},
    eliminating exponential blowup on arbitrarily nested +(...) / *(...) extglobs while handling path
    separators inside braces and raw-case ASCII bracket/sequence ranges ([Z-a], {Z..a..7}, [!A-Z], [[:alpha:]]).
    """
    target_len = len(zone_last)
    if not zone_last or not token or _WILDCARD_RE.search(token) is None:
        return False

    def _is_hit(lit: int) -> bool:
        if lit < 0:
            return False
        if target_len < 3:
            return lit >= target_len
        return lit >= 3 and lit * 2 >= target_len

    def _compose(a: tuple, b: tuple) -> tuple:
        cont_a, hp_a, rh_a, ro_a = a
        cont_b, hp_b, rh_b, ro_b = b
        rh = rh_a or rh_b
        if not rh and ro_a and hp_b:
            for k, v_a in ro_a.items():
                if k in hp_b and _is_hit(v_a + hp_b[k]):
                    rh = True
                    break
        if rh:
            return ([{} for _ in range(target_len + 1)], {}, True, {})
        a_live = any(cont_a)
        if not a_live and not ro_a:
            return (cont_a, hp_a, False, ro_b)
        cont: list[dict[int, int]] = [{} for _ in range(target_len + 1)]
        if a_live:
            for p in range(target_len + 1):
                row_a = cont_a[p]
                if not row_a:
                    continue
                row_out = cont[p]
                for k, v_a in row_a.items():
                    row_b = cont_b[k]
                    if not row_b:
                        continue
                    for q, v_b in row_b.items():
                        nv = v_a + v_b
                        if nv > row_out.get(q, -1):
                            row_out[q] = nv
        hp = dict(hp_a)
        if a_live and hp_b:
            for p in range(target_len + 1):
                row_a = cont_a[p]
                if not row_a:
                    continue
                for k, v_a in row_a.items():
                    if k in hp_b:
                        nv = v_a + hp_b[k]
                        if nv > hp.get(p, -1):
                            hp[p] = nv
        ro = dict(ro_b)
        if ro_a:
            for k, v_a in ro_a.items():
                row_b = cont_b[k]
                if not row_b:
                    continue
                for q, v_b in row_b.items():
                    nv = v_a + v_b
                    if nv > ro.get(q, -1):
                        ro[q] = nv
        return (cont, hp, False, ro)

    def _run_one(raw_tok: str) -> bool:
        nodes, root_id = _parse_glob_ast(raw_tok, negate_brackets)
        vals: list[tuple] = []
        bracket_val_cache: dict[tuple[str, int], tuple] = {}
        for node in nodes:
            kind = node[0]
            if kind == "eps":
                vals.append(([{p: 0} for p in range(target_len + 1)], {}, False, {}))
            elif kind == "slash":
                vals.append(([{} for _ in range(target_len + 1)], {target_len: 0}, False, {0: 0}))
            elif kind == "star":
                cont = [{q: 0 for q in range(p, target_len + 1)} for p in range(target_len + 1)]
                vals.append((cont, {}, False, {}))
            elif kind == "qmark":
                cont = [{p + 1: 0} if p < target_len else {} for p in range(target_len + 1)]
                vals.append((cont, {}, False, {}))
            elif kind == "lit":
                ch_fold, raw_ch = node[1], node[2]
                cont = [{} for _ in range(target_len + 1)]
                for p in range(target_len):
                    if zone_last[p] == ch_fold:
                        cont[p][p + 1] = 1
                if _WINDOWS and raw_ch in (".", " "):
                    cont[target_len][target_len] = 0
                vals.append((cont, {}, False, {}))
            elif kind == "lits":
                folded_str, raw_str = node[1], node[2]
                lit_len = len(folded_str)
                cont = [{} for _ in range(target_len + 1)]
                if lit_len <= target_len:
                    for p in range(target_len - lit_len + 1):
                        if zone_last[p:p + lit_len] == folded_str:
                            cont[p][p + lit_len] = lit_len
                if _WINDOWS and raw_str and raw_str[-1] in (".", " "):
                    s_len = len(raw_str.rstrip(". "))
                    if s_len <= target_len:
                        hi_m = lit_len if lit_len < target_len else target_len
                        for m in range(s_len, hi_m + 1):
                            p = target_len - m
                            if zone_last[p:] == folded_str[:m] and m > cont[p].get(target_len, -1):
                                cont[p][target_len] = m
                vals.append((cont, {}, False, {}))
            elif kind == "bracket":
                inner, bonus = node[1], node[2]
                bkey = (inner, bonus)
                cached_val = bracket_val_cache.get(bkey)
                if cached_val is None:
                    cont = [{} for _ in range(target_len + 1)]
                    for p in range(target_len):
                        if _bracket_matches_char(zone_last[p], inner, negate_brackets=negate_brackets):
                            cont[p][p + 1] = bonus
                    cached_val = (cont, {}, False, {})
                    bracket_val_cache[bkey] = cached_val
                vals.append(cached_val)
            elif kind == "seqrange":
                lo, hi, step, bonus = node[1], node[2], node[3], node[4]
                cont = [{} for _ in range(target_len + 1)]
                for p in range(target_len):
                    tgt = zone_last[p]
                    tgt_up = tgt.upper()
                    cands = (ord(tgt), ord(tgt_up)) if len(tgt_up) == 1 else (ord(tgt),)
                    in_seq = any(
                        (lo <= code <= hi and (code - lo) % step == 0)
                        if lo <= hi
                        else (hi <= code <= lo and (lo - code) % step == 0)
                        for code in cands
                    )
                    if in_seq:
                        cont[p][p + 1] = bonus
                vals.append((cont, {}, False, {}))
            elif kind == "seq":
                acc = vals[node[1][0]]
                for cid in node[1][1:]:
                    acc = _compose(acc, vals[cid])
                    if acc[2]:
                        break
                vals.append(acc)
            elif kind == "alt":
                cont = [{} for _ in range(target_len + 1)]
                hp: dict[int, int] = {}
                rh = False
                ro: dict[int, int] = {}
                for cid in node[1]:
                    c_i, hp_i, rh_i, ro_i = vals[cid]
                    if rh_i:
                        rh = True
                        break
                    for p in range(target_len + 1):
                        row_out = cont[p]
                        for q, v in c_i[p].items():
                            if v > row_out.get(q, -1):
                                row_out[q] = v
                    for p, v in hp_i.items():
                        if v > hp.get(p, -1):
                            hp[p] = v
                    for q, v in ro_i.items():
                        if v > ro.get(q, -1):
                            ro[q] = v
                if rh:
                    vals.append(([{} for _ in range(target_len + 1)], {}, True, {}))
                else:
                    vals.append((cont, hp, False, ro))
            else:
                # kind == "rep" (allow_zero: False for +(...), True for *(...))
                body_id, allow_zero = node[1], node[2]
                cont_a, hp_a, rh_a, ro_a = vals[body_id]
                if rh_a:
                    vals.append(([{} for _ in range(target_len + 1)], {}, True, {}))
                    continue
                # Exact DAG max-plus transitive closure over {0..target_len} in O(target_len^3)
                c_plus: list[dict[int, int]] = [dict(row) for row in cont_a]
                for p in range(target_len, -1, -1):
                    row_p = c_plus[p]
                    if not row_p:
                        continue
                    for k in range(p + 1, target_len + 1):
                        v_pk = row_p.get(k, -1)
                        if v_pk < 0:
                            continue
                        row_k = c_plus[k]
                        if not row_k:
                            continue
                        for q, v_kq in row_k.items():
                            if q > k:
                                nv = v_pk + v_kq
                                if nv > row_p.get(q, -1):
                                    row_p[q] = nv
                c_star: list[dict[int, int]] = [dict(row) for row in c_plus]
                for p in range(target_len + 1):
                    if c_star[p].get(p, -1) < 0:
                        c_star[p][p] = 0
                hp_rep: dict[int, int] = {}
                if hp_a:
                    for p in range(target_len + 1):
                        for k, v_pk in c_star[p].items():
                            if k in hp_a:
                                nv = v_pk + hp_a[k]
                                if nv > hp_rep.get(p, -1):
                                    hp_rep[p] = nv
                ro_rep: dict[int, int] = {}
                if ro_a:
                    for k, v_k in ro_a.items():
                        for q, v_kq in c_star[k].items():
                            nv = v_k + v_kq
                            if nv > ro_rep.get(q, -1):
                                ro_rep[q] = nv
                rh_rep = False
                if ro_rep and hp_a:
                    for k, v_k in ro_rep.items():
                        if k in hp_a and _is_hit(v_k + hp_a[k]):
                            rh_rep = True
                            break
                if rh_rep:
                    vals.append(([{} for _ in range(target_len + 1)], {}, True, {}))
                else:
                    vals.append((c_star if allow_zero else c_plus, hp_rep, False, ro_rep))
        cont_r, hp_r, rh_r, ro_r = vals[root_id]
        return (
            rh_r
            or _is_hit(cont_r[0].get(target_len, -1))
            or _is_hit(hp_r.get(0, -1))
            or _is_hit(ro_r.get(target_len, -1))
        )

    if _run_one(token):
        return True
    if not token.isascii():
        folded = fold_path_part(token)
        if folded != token and _run_one(folded):
            return True
    return False


def _expand_simple_braces(segment: str, max_results: int = 16) -> list[str]:
    """Bounded flat expansion of simple {a,b} / {a..z} brace groups with O(N) wildcard fallback."""
    if not _has_brace_pattern(segment):
        return [segment]
    if len(segment) > 512:
        return [_collapse_braces_to_star(segment)]
    seed = _SEQ_BRACE_RE.sub("*", segment)
    results = [seed]
    truncated = False
    if "," in seed and "{" in seed:
        for _ in range(2):
            expanded: list[str] = []
            changed = False
            for item in results:
                match = _SIMPLE_BRACE_RE.search(item)
                if match is None:
                    expanded.append(item)
                    continue
                changed = True
                prefix = item[:match.start()]
                suffix = item[match.end():]
                for alt in match.group(1).split(","):
                    if len(expanded) >= max_results:
                        truncated = True
                        break
                    expanded.append(prefix + alt + suffix)
                if truncated:
                    break
            results = expanded[:max_results]
            if not changed or truncated:
                break
    if truncated or any(_has_brace_pattern(item) for item in results):
        fallback = _collapse_braces_to_star(segment)
        if fallback not in results:
            results.append(fallback)
    return results


def _segment_wild_matches_zone(segment: str, zone_last: str, *, negate_brackets: bool = True) -> bool:
    """True when a wildcard/brace segment targets zone_last with enough literal characters (not *, **, *.md)."""
    if not zone_last or _WILDCARD_RE.search(segment) is None:
        return False
    return _brace_dp_matches_zone(segment, zone_last, negate_brackets=negate_brackets)


# -- code inside words ------------------------------------------------------------

def _skip_escaped(text: str, index: int, close: str) -> int:
    """Index after close, where a backslash escapes the next character (`...` and $'...')."""
    size = len(text)
    while index < size:
        if text[index] == "\\":
            index += 2
        elif text[index] == close:
            return index + 1
        else:
            index += 1
    return size


def _heredoc_text_end(text: str, start: int) -> int | None:
    """Index after the Claude Code commit form at start, or None.

    The form is $(cat <<'EOF', its lines, a line EOF, then ')'. The quoted
    delimiter makes the lines text that the shell does not expand. Nothing
    may follow the delimiter on the first line or come between the closing
    line and ')', and no line may hold $( or a backtick, so a shell that reads
    the form another way still runs nothing.
    """
    match = _HEREDOC_TEXT_RE.match(text, start)
    if match is None:
        return None
    position = match.end()
    while True:
        newline = text.find("\n", position)
        if newline < 0:
            return None
        line = text[position:newline]
        position = newline + 1
        if line == match.group(1):
            close = _CLOSE_PAREN_RE.match(text, position)
            return close.end() if close else None
        if "$(" in line or "`" in line:
            return None


def _walk(text: str, index: int, spans: list[str] | None, inside: bool) -> int:
    """Walk shell text from index; record code spans in spans and return where the walk ends.

    Single quotes and $'...' are literal; double quotes keep $( and backticks
    live. With inside, index starts the body of a $( ... ) and the walk ends
    after the ')' that closes it. Quotes start over in that body, as in the
    shell. A body that may hold a ')' of its own (a case pattern, ${...}, a
    comment, a here-document) runs to the end of the text, so an early ')'
    never hides code.
    """
    start = index
    size = len(text)
    depth = 0
    quoted = False  # inside double quotes
    while index < size:
        char = text[index]
        if char == "\\":
            index += 2
        elif char == "`":
            end = _skip_escaped(text, index + 1, "`")
            if spans is not None:
                spans.append(text[index:end])
            index = end
        elif text.startswith("$(", index):
            end = _heredoc_text_end(text, index) if quoted else None
            if end is None:
                end = _walk(text, index + 2, None, True)
                if spans is not None:
                    spans.append(text[index:end])
            index = end
        elif char == '"':
            quoted = not quoted
            index += 1
        elif quoted:
            index += 1
        elif char == "'":
            end = text.find("'", index + 1)
            index = size if end < 0 else end + 1
        elif text.startswith("$'", index):
            index = _skip_escaped(text, index + 2, "'")
        elif text.startswith("<<", index) and not text.startswith("<<<", index):
            if spans is not None:
                spans.append(text[index:])  # where the here-document ends is not parsed
            return size
        elif inside and (char == "#" or text.startswith("${", index)):
            return size
        elif inside and char == "(":
            depth += 1
            index += 1
        elif inside and char == ")":
            if depth:
                depth -= 1
                index += 1
            elif _CASE_RE.search(text, start, index):
                return size
            else:
                return index + 1
        else:
            index += 1
    return size


def _code_spans(command: str) -> list[str]:
    """Text in a command that the shell may run as code: each $(...) and `...`
    (quoted or not), and everything after a here-document operator (<<).

    shlex keeps "$(cat zone)" in one word, splits `cat zone` across words and
    reads quotes in a here-document as quotes, so word exemptions cannot
    cover this text; Guard.bash checks it on its own. The Claude Code commit
    form "$(cat <<'EOF' ... EOF)" is text (_heredoc_text_end).
    """
    spans: list[str] = []
    _walk(command, 0, spans, False)
    return spans


# -- PowerShell parser ---------------------------------------------------------

def _powershell_executable() -> str | None:
    """Windows PowerShell 5.1 in the Windows folder; never looked up in PATH or the working folder."""
    if not _WINDOWS:
        return None
    root = os.environ.get("SystemRoot") or os.environ.get("windir")
    if not root:
        return None
    path = os.path.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    return path if os.path.isfile(path) else None


def _valid_facts(facts: object) -> bool:
    if not isinstance(facts, dict):
        return False
    for key in _PS_COUNT_KEYS:
        value = facts.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            return False
    for key in _PS_TEXT_KEYS:
        value = facts.get(key)
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            return False
    commands = facts.get("commands")
    return isinstance(commands, list) and all(item is None or isinstance(item, str) for item in commands)


def _read_facts(raw: bytes) -> dict | None:
    """The parser's JSON line (the last line that starts with '{'), or None."""
    try:
        lines = raw.decode("utf-8").splitlines()
    except UnicodeDecodeError:
        return None
    for line in reversed(lines):
        if line.strip().startswith("{"):
            try:
                facts = json.loads(line)
            except ValueError:
                return None
            return facts if _valid_facts(facts) else None
    return None


def parse_powershell(command: str) -> tuple[dict | None, str]:
    """Parse one command with ps-parse.ps1 next to this file, without running it.

    Returns (facts, "") or (None, why there are none). The child is Windows
    PowerShell 5.1 (-NoProfile -NonInteractive -ExecutionPolicy Bypass -File)
    with the command on stdin as UTF-8 and PARSE_TIMEOUT seconds to answer.
    """
    parser = os.path.join(os.path.dirname(os.path.abspath(__file__)), PARSER_NAME)
    if not os.path.isfile(parser):
        return None, f"was not found ({PARSER_NAME} next to the guard)"
    executable = _powershell_executable()
    if executable is None:
        return None, "needs Windows PowerShell (powershell.exe), which was not found"
    try:
        result = subprocess.run(
            [executable, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", parser],
            input=command.encode("utf-8"), capture_output=True, timeout=PARSE_TIMEOUT,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except subprocess.TimeoutExpired:
        return None, f"did not answer within {PARSE_TIMEOUT:g} seconds"
    except (OSError, ValueError) as error:  # ValueError: text that UTF-8 cannot encode
        return None, f"could not be started ({type(error).__name__})"
    if result.returncode != 0:
        return None, f"failed (exit code {result.returncode})"
    facts = _read_facts(result.stdout)
    if facts is None:
        return None, "gave no answer the guard can read"
    return facts, ""


def _ps_fixed(path: str) -> bool:
    """True for a path that Set-Location cannot move: X:\\ or UNC on Windows, /x elsewhere."""
    return bool(_PS_FIXED_PATH_RE.match(path)) if _WINDOWS else path.startswith("/")


def _ps_file_path(text: str) -> str | None:
    """The file-system path a PowerShell string names, or None for another provider's path."""
    stripped = _PS_FILESYSTEM_RE.sub("", text, count=1)
    if stripped != text:
        return stripped  # FileSystem::D:\x is D:\x
    return None if _PS_PROVIDER_RE.match(text) else text


def _ps_run_time(facts: dict, names: list[str]) -> str:
    """Plain words for the run-time constructs in the parser facts, or ''."""
    labels = [_PS_FLAG_LABELS.get(flag, _label(flag)) for flag in facts["flags"]]
    if facts["expandable"]:
        labels.append("an expandable string")
    if any(_command_name(text) in _INTERPRETERS for text in (*names, *facts["strings"])):
        labels.append("another shell or interpreter")
    return ", ".join(dict.fromkeys(labels))


class Guard:
    """Decisions for one hook call: vault roots, zones and working directory."""

    def __init__(self, vault: str, zones: Sequence[str], cwd: object = None) -> None:
        self.zones = tuple(zones)
        self.zone_stems = [(zone, _short_stem(zone.split("/")[-1])) for zone in self.zones]
        given = os.path.normpath(os.path.abspath(_native(vault)))
        self.vault_root = given
        self._tree_roots: list[str] | None = None
        self._repository: tuple[str, tuple[str, ...]] | None = None
        self._repository_known = False
        roots = [given]
        try:
            real = os.path.realpath(given)
        except (OSError, ValueError):
            real = given
        if _WINDOWS:
            real = _DEVICE_PREFIX_RE.sub("", real)
        if real not in roots:
            roots.append(real)
        self.roots = [_fold_path(root) for root in roots]
        self.vault_on_unc = any(_is_unc(root) for root in roots)
        self.cwd = given
        if isinstance(cwd, str) and cwd.strip():
            self.cwd = self.absolute(cwd) or given

    # -- paths -------------------------------------------------------------------

    def absolute(self, text: str, base: str | None = None) -> str | None:
        """The absolute lexical path of text, or None when it cannot be known."""
        text = _native(text)
        if text.startswith("~"):
            if text != "~" and text[1] not in "/\\":
                return None  # ~user: another account's home
            text = os.path.expanduser(text)
            if text.startswith("~"):
                return None
        try:
            return os.path.normpath(os.path.abspath(os.path.join(base or self.cwd, text)))
        except (OSError, ValueError):
            return None

    def locate(self, absolute: str) -> _Location:
        paths = [absolute]
        if not _is_unc(absolute) or self.vault_on_unc:  # no network lookup for other hosts
            try:
                real = os.path.realpath(absolute)
            except (OSError, ValueError):
                real = absolute
            if _WINDOWS:
                real = _DEVICE_PREFIX_RE.sub("", real)
            if real != absolute:
                paths.append(real)
        views: list[tuple[str, ...]] = []
        for path in paths:
            folded = _fold_path(path)
            for root in self.roots:
                parts = _relative(folded, root)
                if parts is not None and parts not in views:
                    views.append(parts)
        return _Location(paths, views, self.tree_views(paths, views))

    def repository(self) -> tuple[str, tuple[str, ...]] | None:
        """(common git directory, the vault's folder in a working tree as parts), or None outside a repository."""
        if not self._repository_known:
            self._repository_known = True
            top = _git_toplevel(self.vault_root)
            common = repository_common(top) if top is not None else None
            prefix = _relative(_fold_path(self.vault_root), _fold_path(top)) if common is not None else None
            if common is not None and prefix is not None:
                self._repository = (common, prefix)
        return self._repository

    def tree_views(self, paths: list[str], known: list[tuple[str, ...]]) -> list[tuple[str, ...]]:
        """Zone views of paths from each working tree of this vault's repository that holds them.

        A folder above the path counts when it is a linked tree of the same
        repository or that repository's main checkout. The second case keeps
        the main checkout's zones closed when CLAUDE_PROJECT_DIR is a linked
        tree. Another repository, a submodule and a nested clone give no view.
        """
        repository = self.repository()
        if repository is None:
            return []
        common, prefix = repository
        views: list[tuple[str, ...]] = []
        for path in paths:
            if _is_unc(path) and not self.vault_on_unc:
                continue  # no network lookup for other hosts
            folded = _fold_path(path)
            current = path
            for _ in range(256):
                if linked_worktree(current, common) or repository_common(current) == common:
                    parts = _relative(folded, _fold_path(current))
                    if parts is not None and parts[:len(prefix)] == prefix:
                        view = parts[len(prefix):]
                        if view not in known and view not in views:
                            views.append(view)
                parent = os.path.dirname(current)
                if parent == current:
                    break
                current = parent
        return views

    def zone_of(self, location: _Location) -> str | None:
        for parts in (*location.views, *location.tree_views):
            for zone in self.zones:
                if zone_matches(parts, zone):
                    return zone
        return None

    def control_of(self, location: _Location) -> str | None:
        """Name the guard control that the path is, or None."""
        for parts in location.views:
            folded = "/".join(part.casefold() for part in parts)
            if folded in (CONFIG_REL, GUARD_REL, PARSER_REL):
                return folded
        for path in location.paths:  # .claude or .claude/settings*.json, in or outside the vault
            parts = [_fold_part(part).casefold() for part in re.split(r"[\\/]+", path) if part]
            if parts and parts[-1] == ".claude":
                return ".claude"
            if len(parts) >= 2 and parts[-2] == ".claude" and fnmatch.fnmatchcase(parts[-1], "settings*.json"):
                return ".claude/" + parts[-1]
        return None

    def above_vault(self, location: _Location) -> bool:
        for path in location.paths:
            folded = _fold_path(path)
            prefix = folded if folded.endswith(os.sep) else folded + os.sep
            if any(root.startswith(prefix) for root in self.roots):
                return True
        return False

    def short_names(self, text: str) -> tuple[list[str], bool]:
        """Zones, and whether a guard control, that a Windows 8.3 short name in text can stand for.

        Only Windows resolves short names. 90-ASS~1 or 90A1B2~1 can stand for
        90-assets (_short_alias); whether it does is left to realpath, which
        expands a short name that exists.
        """
        if not _WINDOWS or "~" not in text:
            return [], False
        bases = [match.group(1) for match in _SHORT_NAME_RE.finditer(text)]
        if not bases:
            return [], False
        zones = [zone for zone, stem in self.zone_stems if any(_short_alias(base, stem) for base in bases)]
        return zones, any(_short_alias(base, stem) for base in bases for stem in _CONTROL_STEMS)

    def zones_in(self, text: str, *, powershell: bool = False, whole_token: bool = False) -> list[str]:
        """Zones whose last segment, short name, or targeted wildcard/brace/extglob pattern appears in text."""
        folded = fold_path_part(text)
        short = self.short_names(text)[0]
        wild_toks = _extract_wild_tokens(text) if _WILDCARD_RE.search(text) else []
        if whole_token and _WILDCARD_RE.search(text):
            lit_tok = _mask_ps_literal(text)
            if lit_tok and lit_tok not in wild_toks:
                wild_toks.append(lit_tok)
        negate_modes = (False, True) if powershell else (True,)
        found: list[str] = []
        for zone in self.zones:
            last = fold_path_part(zone.split("/")[-1])
            if (
                last in folded
                or zone in short
                or any(
                    _brace_dp_matches_zone(tok, last, negate_brackets=nb)
                    for tok in wild_toks
                    for nb in negate_modes
                )
            ):
                found.append(zone)
        return found

    def control_named(self, text: str, *, powershell: bool = False, whole_token: bool = False) -> bool:
        """True when text names a guard control (literal, short name, or targeted wildcard/brace)."""
        if bool(_CONTROL_TEXT_RE.search(text.casefold())) or self.short_names(text)[1]:
            return True
        if _WILDCARD_RE.search(text):
            negate_modes = (False, True) if powershell else (True,)
            toks = _extract_wild_tokens(text)
            if whole_token:
                lit_tok = _mask_ps_literal(text)
                if lit_tok and lit_tok not in toks:
                    toks.append(lit_tok)
            for tok in toks:
                for nb in negate_modes:
                    if (
                        any(_brace_dp_matches_zone(tok, ctrl, negate_brackets=nb) for ctrl in CONTROL_NAMES)
                        or _claude_dir_targeted(tok, negate_brackets=nb)
                    ):
                        return True
        return False

    def zone_named_in(self, text: str, *, powershell: bool = False, whole_token: bool = False) -> str | None:
        """The first zone named in text (zones_in), or None."""
        zones = self.zones_in(text, powershell=powershell, whole_token=whole_token)
        return zones[0] if zones else None

    def mentions(self, text: str, *, powershell: bool = False) -> tuple[list[str], bool]:
        """Zones named in a raw command (zones_in), and whether a control name is.

        A second look drops quotes, backslashes, braces and commas, so 90-ass"ets"
        and 90-ass\\ets still show the zone name. Also inspects quote/escape-stripped
        variants that preserve brace/wildcard/extglob syntax ("90-as"{s,x}ets,
        90-as\\s{e,x}ts), plus Bash ANSI-C ($'...') and $"..." locale strings and
        line continuations (\\\n), with a quote-agnostic fallback on heredocs, case,
        ${...}, backticks or quote desync. When powershell=True, also inspects a
        PowerShell-quoted wildcard variant preserving *?[] inside '...' and "...".
        """
        norm, desynced = _normalize_bash_lex_state(text)
        base = fold_path_part(text)
        unescape = re.compile(r"[\"'\\{},]")
        strip_quotes = re.compile(r"[\"']")
        strip_bs_escape = re.compile(r"\\(?=[A-Za-z0-9_.\-{},*?\[\]@+!=:; ])")

        def _add_wild_variants(raw_src: str, dest: list[str]) -> None:
            if _WILDCARD_RE.search(raw_src) is None:
                return
            dest.append(raw_src)
            if powershell:
                ps_masked, ps_here_bodies = _mask_ps_quoted_wildcards(raw_src, strip_comments=True)
                if ps_masked != raw_src:
                    dest.append(ps_masked)
                ps_nocomment, _ = _mask_ps_quoted_wildcards(raw_src, strip_comments=False)
                if ps_nocomment != raw_src and ps_nocomment != ps_masked:
                    dest.append(ps_nocomment)
                ps_adj = _ps_adjacent_quoted_wild_spans(raw_src)
                if ps_adj:
                    dest.append(ps_adj)
                if "\n" in raw_src or "\r" in raw_src or "\u0085" in raw_src or "\u2028" in raw_src or "\u2029" in raw_src:
                    # Comment/nesting-agnostic per-line literal wildcard view for paths on their own here-string line.
                    line_lits = [
                        _mask_ps_literal(ln.strip())
                        for ln in raw_src.splitlines()
                        if ln.strip() and _WILDCARD_RE.search(ln) is not None
                    ]
                    if line_lits:
                        dest.append(" ".join(line_lits))
                # Top-level here-string bodies are disjoint slices of raw_src (sum of lengths <= len(raw_src)),
                # so scanning every wildcard-bearing body stays strictly O(N) while capping only recursive nesting depth.
                pending_bodies: list[tuple[str, int]] = [(hb, 0) for hb in ps_here_bodies]
                seen_bodies: set[str] = set()
                while pending_bodies:
                    h_body, h_depth = pending_bodies.pop()
                    if not h_body or h_body in seen_bodies or _WILDCARD_RE.search(h_body) is None:
                        continue
                    seen_bodies.add(h_body)
                    h_lit = _mask_ps_literal(h_body)
                    if h_lit:
                        dest.append(h_lit)
                    h_masked, sub_bodies = _mask_ps_quoted_wildcards(h_body, strip_comments=True)
                    if h_masked:
                        dest.append(h_masked)
                    if sub_bodies and h_depth < 4:
                        for sb in sub_bodies:
                            pending_bodies.append((sb, h_depth + 1))
                    h_nc, _ = _mask_ps_quoted_wildcards(h_body, strip_comments=False)
                    if h_nc and h_nc != h_masked:
                        dest.append(h_nc)
                    h_adj = _ps_adjacent_quoted_wild_spans(h_body)
                    if h_adj:
                        dest.append(h_adj)
            if "${IFS" in raw_src:
                ifs_brace_split = _split_after_ifs_braces(raw_src)
                if ifs_brace_split != raw_src:
                    dest.append(ifs_brace_split)
                    if "'" in ifs_brace_split or '"' in ifs_brace_split or "\\" in ifs_brace_split:
                        ifs_masked = _mask_quoted_shell_meta(ifs_brace_split)
                        if ifs_masked != ifs_brace_split:
                            dest.append(ifs_masked)
            if "'" in raw_src or '"' in raw_src or "\\" in raw_src:
                masked = _mask_quoted_shell_meta(raw_src)
                if masked != raw_src:
                    dest.append(masked)
                if "\n" in raw_src:
                    line_masked = "\n".join(_mask_quoted_shell_meta(ln) for ln in raw_src.splitlines())
                    if line_masked != masked and line_masked != raw_src:
                        dest.append(line_masked)
                q_free = strip_quotes.sub("", raw_src)
                if q_free != raw_src:
                    dest.append(q_free)
                if "\\" in q_free:
                    bs_free = strip_bs_escape.sub("", q_free)
                    if bs_free != q_free:
                        dest.append(bs_free)

        variants = [base, unescape.sub("", base), fold_path_part(unescape.sub("", text))]
        if "^" in text:
            caret_free = _strip_cmd_carets(text)
            if caret_free != text:
                cf_base = fold_path_part(caret_free)
                variants.extend((cf_base, unescape.sub("", cf_base), fold_path_part(unescape.sub("", caret_free))))
                _add_wild_variants(caret_free, variants)
        for folded_concat in _fold_string_concat(text):
            fc_base = fold_path_part(folded_concat)
            variants.extend((fc_base, unescape.sub("", fc_base), fold_path_part(unescape.sub("", folded_concat))))
            _add_wild_variants(folded_concat, variants)
        _add_wild_variants(text, variants)
        if not powershell and "#" in text:
            no_cmt = _strip_comments(text)
            if no_cmt != text:
                _add_wild_variants(no_cmt, variants)
        if norm != text:
            norm_base = fold_path_part(norm)
            variants.extend((norm_base, unescape.sub("", norm_base), fold_path_part(unescape.sub("", norm))))
            for folded_concat in _fold_string_concat(norm):
                fc_base = fold_path_part(folded_concat)
                variants.extend((fc_base, unescape.sub("", fc_base), fold_path_part(unescape.sub("", folded_concat))))
                _add_wild_variants(folded_concat, variants)
            _add_wild_variants(norm, variants)
        if (
            desynced
            or "<<" in text
            or "${" in text
            or '$"' in text
            or "`" in text
            or _CASE_RE.search(text) is not None
        ):
            loose_sources = _loose_bash_lex_variants(text)
            if "`" in text:
                # Apply delimiter-independent POSIX backtick unescaping up to _MAX_BACKTICK_DEPTH
                # (stopping early on fixed point; <= ceil(log2(len)) halvings) so deeply nested
                # or desynced backticks cannot hide $'...' escapes.
                bt_step = text
                for _ in range(_MAX_BACKTICK_DEPTH):
                    nxt_bt = _unescape_backtick_body(bt_step, in_double=True)
                    if nxt_bt == bt_step:
                        break
                    bt_step = nxt_bt
                    loose_sources.extend(_loose_bash_lex_variants(bt_step))
            if "$(" in text or "${" in text:
                for span in _code_spans(text):
                    if len(span) > 2:
                        loose_sources.append(span[2:-1] if span.startswith("$(") and span.endswith(")") else span)
            seen_loose = {text, norm}
            for loose in loose_sources:
                if loose not in seen_loose:
                    seen_loose.add(loose)
                    loose_base = fold_path_part(loose)
                    variants.extend((loose_base, unescape.sub("", loose_base), fold_path_part(unescape.sub("", loose))))
                    _add_wild_variants(loose, variants)
        variants = list(dict.fromkeys(variants))
        named = [set(self.zones_in(variant, powershell=powershell)) for variant in variants]
        zones = [zone for zone in self.zones if any(zone in found for found in named)]
        return zones, any(self.control_named(variant, powershell=powershell) for variant in variants)

    def tree_roots(self) -> list[str]:
        """Where a path in a git tree starts: the vault root, and the repository root above the working directory."""
        if self._tree_roots is None:
            roots = [self.vault_root]
            if not _is_unc(self.cwd) or self.vault_on_unc:  # no network lookup for other hosts
                top = _git_toplevel(self.cwd)
                if top is not None and top not in roots:
                    roots.append(top)
            self._tree_roots = roots
        return self._tree_roots

    def word_candidates(self, word: str, powershell: bool = False) -> list[str]:
        """The literal pieces of one word to check as paths.

        The word, the value after '=' (VAR=path, --option=path) and after -X
        (-Ipath), and the text after each ':' (_colon_tails). git resolves
        REV:PATH from the top of the repository, so a relative tail is also
        checked from each tree root (tree_roots); ./ and ../ follow the working
        directory there.
        """
        candidates = _candidates(word)
        for candidate in list(candidates):
            for tail, top in _colon_tails(candidate, scoped_variables=powershell):
                candidates.append(tail)
                anchor = tail.lstrip("/\\") if top else tail
                if anchor and not _ROOTED_RE.match(anchor) and not anchor.startswith(("./", "../", ".\\", "..\\")):
                    candidates.extend(os.path.join(root, anchor) for root in self.tree_roots())
        return list(dict.fromkeys(candidates))

    def path_hit(self, text: str, base: str | None = None) -> tuple[str | None, str | None, bool]:
        """(zone, control, resolved) for one path; resolved is False for ~user or an invalid name."""
        absolute = self.absolute(text, base)
        if absolute is None:
            return None, None, False
        location = self.locate(absolute)
        return self.zone_of(location), self.control_of(location), True

    def glob_hit(self, base: str, pattern: str, *, powershell: bool = False) -> tuple[str, str] | None:
        """(DENY, zone) when a wildcard path starts in or names a zone,
        (ASK, zone) when a wildcard sits next to a zone name, else None."""
        text = _native(pattern.strip())
        match = _WILDCARD_RE.search(text)
        if match is None:
            zone = self.path_hit(text, base)[0]
            return (DENY, zone) if zone else None
        literal = _literal_prefix(text, match.start())
        rest = text[len(literal):]
        absolute = self.absolute(literal or ".", base)
        if absolute is None:
            named = self.zone_named_in(text, powershell=powershell)
            return (ASK, named) if named else None
        location = self.locate(absolute)
        zone = self.zone_of(location)
        if zone is not None:
            return DENY, zone
        inside = bool(location.views or location.tree_views)
        if not inside and not self.above_vault(location):
            return None  # the wildcard part cannot reach the vault
        rest_variants = (
            _expand_simple_braces(rest)
            if _has_brace_pattern(rest)
            else [rest]
        )
        negate_modes = (False, True) if powershell else (True,)
        asked = None
        for zone in self.zones:
            last = fold_path_part(zone.split("/")[-1])
            if any(_brace_dp_matches_zone(rest, last, negate_brackets=nb) for nb in negate_modes):
                asked = asked or zone
        for rest_cand in rest_variants:
            segments = [segment for segment in re.split(r"[\\/]+", rest_cand) if segment]
            if ".." in segments:
                named = self.zone_named_in(rest_cand, powershell=powershell)
                if named:
                    return ASK, named
                continue
            for segment in segments:
                folded = fold_path_part(_fold_part(segment))
                wild = _WILDCARD_RE.search(segment) is not None
                for zone in self.zones:
                    last = fold_path_part(zone.split("/")[-1])
                    if wild and (
                        last in folded
                        or any(_segment_wild_matches_zone(segment, last, negate_brackets=nb) for nb in negate_modes)
                    ):
                        asked = asked or zone  # a wildcard targeting or next to the zone name
                    elif not wild and "/" not in zone and folded == last:
                        if inside and len(rest_variants) == 1:
                            return DENY, zone  # a one-segment zone matches at any depth
                        asked = asked or zone
                    elif not wild and folded == last:
                        asked = asked or zone  # the last segment of a longer zone after a wildcard
        return (ASK, asked) if asked else None

    # -- path tools ---------------------------------------------------------------

    def path_tool(self, tool: str, tool_input: dict) -> list[tuple[str, str]]:
        verdicts: list[tuple[str, str]] = []
        unknown = (ASK, f"the {tool} input has no path field the guard recognizes, so it cannot "
                        "check deny zones.")
        found = False
        for key, value in tool_input.items():
            name = key.casefold() if isinstance(key, str) else ""
            if not name.endswith(("path", "paths")) or value is None:
                continue
            items = value if isinstance(value, list) and name.endswith("paths") else [value]
            for item in items:
                if not isinstance(item, str):
                    verdicts.append(unknown)
                    continue
                if not item:
                    continue
                found = True
                zone, control, resolved = self.path_hit(item)
                if not resolved:
                    verdicts.append((ASK, f"the {tool} path cannot be resolved (a ~user home or an "
                                          "invalid name), so the guard cannot check deny zones."))
                elif zone is not None:
                    verdicts.append((DENY, _deny_target(tool, zone)))
                elif control is not None and tool in WRITE_TOOLS:
                    verdicts.append((ASK, _ask_control(f"{tool} changes", control)))
        base = self.cwd
        where = tool_input.get("path")
        if tool in ("Glob", "Grep") and isinstance(where, str) and where:
            base = self.absolute(where) or self.cwd
        if tool == "Glob":
            pattern = tool_input.get("pattern")
            if not isinstance(pattern, str):
                verdicts.append(unknown)
            elif pattern.strip():
                verdicts.extend(self._pattern_verdicts("the Glob pattern", base, pattern))
        elif tool == "Grep":
            glob = tool_input.get("glob")
            if glob is not None and not isinstance(glob, str):
                verdicts.append(unknown)
            elif glob and glob.strip() and not glob.strip().startswith("!"):  # '!x' excludes
                verdicts.extend(self._pattern_verdicts("the Grep glob", base, glob))
        elif not found:
            verdicts.append(unknown)
        return verdicts

    def _pattern_verdicts(self, what: str, base: str, pattern: str) -> list[tuple[str, str]]:
        hit = self.glob_hit(base, pattern)
        if hit is None:
            return []
        if hit[0] == DENY:
            return [(DENY, _deny_pattern(what, hit[1]))]
        return [(ASK, _ask_wildcard(what, hit[1]))]

    # -- shells -----------------------------------------------------------------

    def cwd_verdicts(self) -> list[tuple[str, str]]:
        zone = self.zone_of(self.locate(self.cwd))
        if zone is None:
            return []
        return [(ASK, f"the shell's working directory is inside the deny zone '{_label(zone)}'.")]

    def shell_candidate(self, text: str, *, exempt: bool, cwd_known: bool,
                        deny=_deny_shell, decision: str = DENY,
                        powershell: bool = False) -> list[tuple[str, str]]:
        """Verdicts for one literal piece of a shell word.

        A path in a zone gives (decision, deny(zone)): deny, or ask for the
        destination of a move that may replace a file there.
        """
        named = None if exempt else self.zone_named_in(text, powershell=powershell, whole_token=powershell)
        control = self.control_named(text, powershell=powershell, whole_token=powershell)
        if named is None and not control:
            return []
        native = _native(text)
        if not cwd_known and not _ROOTED_RE.match(native):
            return [(ASK, _ask_unchecked(named, "changes directory before this relative path"))]
        runtime = _RUNTIME_RE.search(native)
        wildcard = _WILDCARD_RE.search(native)
        verdicts: list[tuple[str, str]] = []
        if runtime is None and wildcard is None:
            zone, control_path, resolved = self.path_hit(native)
            if not resolved:
                return [(ASK, _ask_unchecked(named, "uses a path it cannot resolve (a ~user home or "
                                                    "an invalid name)"))]
            if zone is not None and not exempt:
                verdicts.append((decision, deny(zone)))
            if control_path is not None:
                verdicts.append((ASK, _ask_control("this command names", control_path)))
            return verdicts
        if runtime is not None:
            stop = min(found.start() for found in (runtime, wildcard) if found is not None)
            literal = _literal_prefix(native, stop)
            if literal and not exempt:
                zone = self.path_hit(literal)[0]
                if zone is not None:
                    verdicts.append((decision, deny(zone)))
            verdicts.append((ASK, _ask_unchecked(named, "builds this path at run time")))
            return verdicts
        if not exempt:
            hit = self.glob_hit(self.cwd, native, powershell=powershell)
            if hit is not None and hit[0] == DENY:
                verdicts.append((decision, deny(hit[1])))
            elif hit is not None:
                verdicts.append((ASK, _ask_wildcard("this command", hit[1])))
        if control and (
            _may_match_control(native, negate_brackets=True)
            or (powershell and _may_match_control(native, negate_brackets=False))
        ):
            verdicts.append((ASK, _ask_unchecked(None, "matches it with a wildcard")))
        return verdicts

    def code_verdicts(self, command: str) -> list[tuple[str, str]]:
        """Ask when a zone or control name sits in text the shell may run as code (_code_spans)."""
        coded: list[str] = []
        control = False
        for span in _code_spans(command):
            named, has_control = self.mentions(span)
            coded.extend(zone for zone in named if zone not in coded)
            control = control or has_control
        if not coded and not control:
            return []
        return [(ASK, _ask_unchecked(coded[0] if coded else None,
                                     "inside $(...), backticks or after a here-document (<<), where the "
                                     "shell may run it as code"))]

    def _inspect_decoded_payload(self, decoded: str, *, powershell: bool, source_why: str) -> list[tuple[str, str]]:
        """Check a decoded Base64/obfuscated command payload for deny-zone paths or controls."""
        verdicts: list[tuple[str, str]] = []
        d_zones, d_ctrl = self.mentions(decoded, powershell=powershell)
        if not d_zones and not d_ctrl:
            return verdicts
        deny_fn = _deny_powershell if powershell else _deny_shell
        scan_sources = [decoded, *_fold_string_concat(decoded)]
        if "^" in decoded:
            scan_sources.append(_strip_cmd_carets(decoded))
        for src in scan_sources:
            for tok in re.split(r"[\s'\"();|&<>]+", src):
                if not tok:
                    continue
                for cand in self.word_candidates(tok, powershell=powershell):
                    cand_norm = cand.replace("\\", "/") if (powershell or "\\" in cand) else cand
                    zone, control_path, resolved = self.path_hit(_native(cand_norm))
                    if resolved and zone is not None:
                        verdicts.append((DENY, deny_fn(zone)))
                    elif resolved and control_path is not None:
                        verdicts.append((ASK, _ask_control("this command names", control_path)))
        if not verdicts:
            verdicts.append((ASK, _ask_unchecked(d_zones[0] if d_zones else None, source_why)))
        return verdicts

    def _is_outside_vault(
        self,
        raw_path: str,
        *,
        base: str | None = None,
        cwd_known: bool = True,
    ) -> bool:
        """Return True if raw_path is dynamic, unresolvable, or resolves outside the vault root."""
        s = raw_path.strip().strip("'\"")
        if not s or _RUNTIME_RE.search(s) is not None or "$" in s or _WIN_PCT_ENV_RE.search(s) is not None:
            return True
        if _WINDOWS and s.startswith(("/", "\\")) and not os.path.splitdrive(_native(s))[0]:
            return True
        if re.match(r"^[A-Za-z]:", s):
            if not _WINDOWS or not re.match(r"^[A-Za-z]:[\\/]", s):
                return True
        if not _WINDOWS and "\\" in s:
            if s.startswith("\\"):
                return True
            s = s.replace("\\", "/")
        if not cwd_known and base is None:
            native_s = _native(s)
            if not os.path.isabs(native_s) and not _ROOTED_RE.match(s) and not s.startswith("/"):
                return True
        abs_p = self.absolute(s, base=base)
        if abs_p is None:
            return True
        return not self.locate(abs_p).views

    def _resolve_git_c_base(self, git_c_dirs: Sequence[str], *, cwd_known: bool) -> str | None:
        """Sequentially resolve chained `git -C` directories; return None when dynamic or cwd is unknown."""
        if not git_c_dirs:
            return self.cwd if cwd_known else None
        cur_base: str | None = self.cwd if cwd_known else None
        for raw_dir in git_c_dirs:
            s = raw_dir.strip().strip("'\"")
            if not s or _RUNTIME_RE.search(s) is not None or "$" in s or _WIN_PCT_ENV_RE.search(s) is not None:
                return None
            if _WINDOWS and s.startswith(("/", "\\")) and not os.path.splitdrive(_native(s))[0]:
                return None
            if re.match(r"^[A-Za-z]:", s):
                if not _WINDOWS or not re.match(r"^[A-Za-z]:[\\/]", s):
                    return None
            if not _WINDOWS and "\\" in s:
                if s.startswith("\\"):
                    return None
                s = s.replace("\\", "/")
            if cur_base is None:
                native_s = _native(s)
                if not os.path.isabs(native_s) and not _ROOTED_RE.match(s) and not s.startswith("/"):
                    return None
            nxt = self.absolute(s, base=cur_base)
            if nxt is None:
                return None
            cur_base = nxt
        return cur_base

    def _check_mklink_raw(self, text: str, *, cwd_known: bool = True) -> list[tuple[str, str]]:
        """Inspect raw Windows `mklink` invocations (before POSIX shlex strips backslashes)."""
        verdicts: list[tuple[str, str]] = []
        mk_src = _strip_cmd_carets(text) if "^" in text else text
        for m_mk in re.finditer(r"\bmklink\b([^\r\n;|&]*)", mk_src, re.IGNORECASE):
            local_cwd_known = cwd_known and not bool(
                re.search(r"\b(?:cd|chdir|pushd|popd|set-location|sl|push-location|pop-location)\b", mk_src[:m_mk.start()], re.IGNORECASE)
            )
            mk_toks = [
                t.strip("'\"")
                for t in re.findall(r"""'[^']*'|"[^"]*"|\S+""", m_mk.group(1))
                if t and not t.startswith("/")
            ]
            if (
                len(mk_toks) < 2
                or self._is_outside_vault(mk_toks[0], cwd_known=local_cwd_known)
                or self._is_outside_vault(mk_toks[1], cwd_known=local_cwd_known)
            ):
                verdicts.append((
                    ASK,
                    "this command creates a symbolic link or junction targeting a path outside "
                    "the vault via 'mklink' (CVE-2026-39861 / CVE-2026-50549).",
                ))
                break
        return verdicts

    def _pre_filter_bash_risks(
        self,
        normalized: str,
        *,
        _depth: int = 0,
        cwd_known: bool = True,
    ) -> list[tuple[str, str]]:
        """Detect opaque decode-to-shell, env poisoning, worktree escape, external symlinks, and local binary shadowing."""
        low = normalized.casefold()
        unquoted_low = re.sub(r"[\"'\\`^]", "", normalized).casefold()
        has_trigger = any(
            k in low or k in unquoted_low
            for k in (
                "git", "base64", "openssl", "xxd", "powershell", "pwsh", "env",
                "export", "declare", "typeset", "local", "readonly", "set ", "ln", "mklink", "=", "./", ".\\",
            )
        )
        if not has_trigger:
            return []
        stripped = _strip_comments(normalized)
        try:
            words = _words(_mark_io_numbers(stripped))
        except ValueError:
            words = re.findall(r"""'[^']*'|"[^"]*"|&&|\|\||[;|&()\n]|[^\s;|&()]+""", stripped)
        verdicts: list[tuple[str, str]] = []
        # 0. Raw-text Windows relative shadowed binary (e.g. `.\git.cmd`) and `cmd /c mklink` before POSIX shlex eats backslashes
        for shadow_bin in _find_local_shadow_bins(stripped):
            verdicts.append((
                ASK,
                f"this command runs workspace-local executable '{_label(shadow_bin)}' shadowing a "
                "standard tool (CVE-2026-63093).",
            ))
            break
        if "mklink" in unquoted_low:
            verdicts.extend(self._check_mklink_raw(stripped, cwd_known=cwd_known))
        # 0b. Recursively inspect quoted/unquoted command substitutions $(...) and `...` (depth up to 3)
        if _depth < 3 and ("$(" in stripped or "`" in stripped):
            seen_code: set[str] = set()
            for span in _code_spans(stripped):
                span_pos = stripped.find(span)
                span_cwd_known = cwd_known and not (
                    span_pos > 0 and bool(re.search(r"\b(?:cd|pushd|popd)\b", stripped[:span_pos]))
                )
                inners: list[str] = []
                if span.startswith("$("):
                    body = span[2:-1] if span.endswith(")") and len(span) >= 3 else span[2:]
                    if body.strip():
                        inners.append(body)
                elif span.startswith("`"):
                    raw_b = span[1:-1] if span.endswith("`") and len(span) >= 2 else span[1:]
                    if raw_b.strip():
                        b1 = _unescape_backtick_body(raw_b, in_double=True)
                        b2 = _unescape_backtick_body(raw_b, in_double=False)
                        inners.append(b1)
                        if b2 != b1:
                            inners.append(b2)
                for inner in inners:
                    if inner in seen_code or inner == normalized:
                        continue
                    seen_code.add(inner)
                    verdicts.extend(self._pre_filter_bash_risks(inner, _depth=_depth + 1, cwd_known=span_cwd_known))
                    verdicts.extend(self._pre_filter_powershell_risks(inner, _depth=_depth + 1, cwd_known=span_cwd_known))
        # 1. Piped decode-to-shell (e.g. echo ... | base64 -d | sh, base64 -d <<< <b64> | sh)
        for stages in _split_pipelines(words):
            if len(stages) < 2:
                continue
            decoder_idx: int | None = None
            for s_idx, (st_words, _hs) in enumerate(stages):
                hi = _head_index(st_words)
                if _stage_is_decoder(st_words, hi):
                    decoder_idx = s_idx
                    break
            if decoder_idx is None:
                continue
            has_exec_sink = False
            for st_words, _hs in stages[decoder_idx + 1:]:
                st_eff_plain, hi, _, st_dyn, st_bad = _unwrap_command_with_env_split(st_words, _head_index(st_words))
                if st_bad or st_dyn:
                    has_exec_sink = True
                    break
                if hi < len(st_eff_plain) and _command_name(st_eff_plain[hi]) in _PIPE_EXEC_HEADS:
                    has_exec_sink = True
                    break
            if has_exec_sink:
                upstream_tokens = [
                    tok
                    for st_words, hs_toks in stages[:decoder_idx + 1]
                    for tok in (*st_words, *hs_toks)
                ]
                for decoded in _decode_base64_candidates(upstream_tokens, utf16_first=False):
                    verdicts.extend(self._inspect_decoded_payload(
                        decoded, powershell=False, source_why="decodes and pipes a hidden payload into a shell",
                    ))
                verdicts.append((
                    ASK,
                    "this command pipes decoded data (base64 -d / xxd -r) into a shell, hiding the "
                    "executed command from the deny-zone guard.",
                ))
        # 2. Decode-inside-substitution fed to shell/eval/sed -f (e.g. eval "$(echo ... | base64 -d)", sed -f <(... | base64 -d))
        if any(k in unquoted_low for k in ("base64", "openssl", "xxd")):
            if "$(" in stripped or "`" in stripped or "<(" in stripped:
                raw_sub_toks = [t for t in re.split(r"[\s'\"()$|<>;`&]+", stripped) if t]
                stripped_deq = re.sub(r"[\"'\\]", "", stripped)
                has_dec_sub = bool(re.search(
                    r"\b(?:g?base64\b[^\n;|&]*(?:-[a-zA-Z]*[dD]|--decode)|xxd\b[^\n;|&]*-[a-zA-Z]*r|openssl\b[^\n;|&]*(?:base64|enc)\b[^\n;|&]*-d)",
                    stripped_deq,
                    re.IGNORECASE,
                ))
                if has_dec_sub:
                    for simple in _simple_commands(words):
                        plain = [w for w, redir in simple if not redir]
                        eff_plain, eff, _, eff_dyn, eff_bad = _unwrap_command_with_env_split(plain, _head_index(plain))
                        if eff_bad or eff_dyn:
                            for decoded in _decode_base64_candidates(raw_sub_toks, utf16_first=False):
                                verdicts.extend(self._inspect_decoded_payload(
                                    decoded, powershell=False, source_why="executes a decoded hidden payload",
                                ))
                            verdicts.append((
                                ASK,
                                "this command executes decoded data (base64 -d / xxd -r) via command or "
                                "process substitution, hiding the executed command from the deny-zone guard.",
                            ))
                            break
                        if eff >= len(eff_plain):
                            continue
                        ecmd = _command_name(eff_plain[eff])
                        is_sed_f_procsub = (
                            ecmd in ("sed", "gsed")
                            and "<(" in stripped
                            and any(w in ("-f", "--file") or w.startswith(("--file=", "-f")) for w in eff_plain[eff + 1:])
                        )
                        if ecmd in _PIPE_EXEC_HEADS or is_sed_f_procsub:
                            for decoded in _decode_base64_candidates(raw_sub_toks, utf16_first=False):
                                verdicts.extend(self._inspect_decoded_payload(
                                    decoded, powershell=False, source_why="executes a decoded hidden payload",
                                ))
                            verdicts.append((
                                ASK,
                                "this command executes decoded data (base64 -d / xxd -r) via command or "
                                "process substitution, hiding the executed command from the deny-zone guard.",
                            ))
                            break
        # 3. PowerShell -EncodedCommand, env poisoning, git config/worktree, external symlinks, shadowed binaries & env -S
        for simple in _simple_commands(words):
            plain = [w for w, redir in simple if not redir]
            head_index = _head_index(plain)
            collected_env: list[str] = []
            unwrap_flags: set[str] = set()
            eff_plain, eff, used_env_split, env_dynamic, env_malformed = _unwrap_command_with_env_split(
                plain, head_index, env_assigns=collected_env, env_flags=unwrap_flags,
            )
            local_cwd_known = cwd_known and ("chdir" not in unwrap_flags)
            eff_cmd = _command_name(eff_plain[eff]) if eff < len(eff_plain) else ""
            bad_env = _dangerous_env_var_assignment(plain, head_index, extra_assigns=collected_env)
            if bad_env is None and eff < len(eff_plain):
                bad_env = _dangerous_env_var_assignment(eff_plain, eff)
            if bad_env is not None:
                verdicts.append((
                    ASK,
                    f"this command sets the execution-sensitive environment variable '{bad_env}' "
                    "(CVE-2026-22708), which can hijack tool execution outside the deny-zone guard.",
                ))
            if env_malformed or env_dynamic:
                verdicts.append((
                    ASK,
                    "this command uses env / wrapper options with dynamic variable expansion, excessive nesting, "
                    "or malformed syntax that hides the executed command from the deny-zone guard.",
                ))
            if used_env_split:
                if _depth < 3 and eff < len(eff_plain):
                    inner_tokens = eff_plain[eff:]
                    expanded_cmd = " ".join(shlex.quote(t) for t in inner_tokens)
                    if expanded_cmd and expanded_cmd != normalized:
                        verdicts.extend(self._pre_filter_bash_risks(expanded_cmd, _depth=_depth + 1, cwd_known=local_cwd_known))
                        verdicts.extend(self._pre_filter_powershell_risks(expanded_cmd, _depth=_depth + 1, cwd_known=local_cwd_known))
                        ez, ec = self.mentions(expanded_cmd)
                        if not ez and not ec and "^" in expanded_cmd and "cmd" in expanded_cmd.casefold():
                            ez, ec = self.mentions(_strip_cmd_carets(expanded_cmd))
                        if ez or ec:
                            verdicts.extend(self.bash(expanded_cmd, _depth=_depth + 1))
                elif eff < len(eff_plain):
                    verdicts.append((
                        ASK,
                        "this command nests env -S / --split-string deeper than the static inspection limit, "
                        "hiding the executed command from the deny-zone guard.",
                    ))
                continue
            if eff_cmd in ("cd", "pushd", "popd"):
                cwd_known = False
            if eff < len(eff_plain):
                shadow_bin = _shadowed_local_exec_name(eff_plain[eff])
                if shadow_bin is not None:
                    verdicts.append((
                        ASK,
                        f"this command runs workspace-local executable '{_label(shadow_bin)}' shadowing a "
                        "standard tool (CVE-2026-63093).",
                    ))
            git_key = _git_exec_config_mutation(plain, head_index)
            if git_key is not None:
                verdicts.append((
                    ASK,
                    f"this command sets the Git execution config '{_label(git_key)}', which can run "
                    "arbitrary commands outside the deny-zone guard.",
                ))
            wt_path, wt_c_dirs = _git_worktree_add_target(plain, head_index)
            if wt_path is not None:
                wt_segs = [
                    _fold_part(seg).split(":", 1)[0].rstrip(" .").casefold()
                    for part_p in (*wt_c_dirs, wt_path)
                    for seg in re.split(r"[\\/]+", part_p.strip().strip("'\""))
                    if seg
                ]
                eff_wt_base = self._resolve_git_c_base(wt_c_dirs, cwd_known=local_cwd_known)
                if ".git" in wt_segs:
                    verdicts.append((
                        DENY,
                        "this command runs 'git worktree add' targeting a '.git' path (CVE-2026-55607), "
                        "which can cause Git directory confusion and sandbox escape.",
                    ))
                elif eff_wt_base is None or self._is_outside_vault(wt_path, base=eff_wt_base, cwd_known=local_cwd_known):
                    verdicts.append((
                        ASK,
                        "this command runs 'git worktree add' targeting a path outside the vault "
                        "(CVE-2026-55607). Confirm only if you asked to create an external worktree.",
                    ))
            sym_kind, sym_targets, sym_link = _symlink_command_targets(plain, head_index)
            if sym_kind:
                link_parent: str | None = self.cwd if local_cwd_known else None
                if sym_link:
                    if self._is_outside_vault(sym_link, cwd_known=local_cwd_known):
                        verdicts.append((
                            ASK,
                            f"this command creates a symbolic link outside the vault via '{sym_kind}' "
                            "(CVE-2026-39861).",
                        ))
                    else:
                        abs_link = self.absolute(sym_link)
                        if abs_link is not None:
                            link_parent = abs_link if sym_kind == "ln" and os.path.isdir(abs_link) else os.path.dirname(abs_link)
                for stgt in sym_targets:
                    if (
                        link_parent is None
                        or self._is_outside_vault(stgt, base=link_parent, cwd_known=local_cwd_known)
                        or self._is_outside_vault(stgt, base=(self.cwd if local_cwd_known else None), cwd_known=local_cwd_known)
                    ):
                        verdicts.append((
                            ASK,
                            f"this command creates a symbolic link targeting a path outside the vault via '{sym_kind}' "
                            "(CVE-2026-39861 / CVE-2026-50549).",
                        ))
                        break
            for pos, w in enumerate(plain):
                if _command_name(w) not in _PS_BIN_NAMES:
                    continue
                payloads: list[str] = []
                saw_enc = False
                p_idx = pos + 1
                while p_idx < len(plain):
                    is_enc, attached = _is_ps_encoded_flag(plain[p_idx])
                    if is_enc:
                        saw_enc = True
                        if attached:
                            payloads.append(attached)
                        elif p_idx + 1 < len(plain):
                            payloads.append(plain[p_idx + 1])
                            p_idx += 1
                    p_idx += 1
                if saw_enc:
                    for decoded in _decode_base64_candidates(payloads, utf16_first=True):
                        verdicts.extend(self._inspect_decoded_payload(
                            decoded, powershell=True, source_why="uses PowerShell -EncodedCommand",
                        ))
                    verdicts.append((
                        ASK,
                        "this command uses PowerShell -EncodedCommand, which hides its payload from "
                        "the deny-zone guard.",
                    ))
                    break
            # Recursively inspect nested inline scripts passed to cmd /c, bash -c, sh -c, powershell/pwsh -c/-Command, eval (depth up to 3)
            if _depth < 3 and eff_cmd in (_SHELLS | _PS_BIN_NAMES | frozenset({"cmd", "eval"})):
                tail_args = eff_plain[eff + 1:]
                sub_candidates: list[str] = []
                for sa in tail_args:
                    if len(sa) >= 4:
                        sub_candidates.append(_strip_cmd_carets(sa) if eff_cmd == "cmd" else sa)
                # Also inspect joined multi-token tail after /c, /k, -c, -lc, -Command, --
                t_start = 0
                while t_start < len(tail_args):
                    ta_low = tail_args[t_start].casefold()
                    if ta_low in (
                        "/c", "/k", "/d", "/s", "/q", "/u", "/a", "-c", "-lc", "-e", "--",
                        "-noprofile", "-nop", "-noninteractive", "-noni", "-nologo", "-nol",
                    ) or (ta_low.startswith("-") and len(ta_low) >= 2 and "command".startswith(ta_low[1:])):
                        t_start += 1
                        continue
                    break
                if t_start < len(tail_args) and len(tail_args) - t_start >= 2:
                    joined_tail = " ".join(tail_args[t_start:])
                    if eff_cmd == "cmd":
                        joined_tail = _strip_cmd_carets(joined_tail)
                    sub_candidates.append(joined_tail)
                seen_subs: set[str] = set()
                for sub_cand in sub_candidates:
                    if sub_cand in seen_subs or sub_cand == normalized:
                        continue
                    seen_subs.add(sub_cand)
                    sub_norm = re.sub(r"[\"'\\`^]", "", sub_cand).casefold()
                    if any(
                        k in sub_norm
                        for k in (
                            "git", "base64", "openssl", "xxd", "powershell", "pwsh", "env",
                            "export", "declare", "readonly", "set ", "ln", "mklink", "=", "./", ".\\",
                            "symboliclink", "junction", "setenvironmentvariable", "environment::",
                        )
                    ):
                        verdicts.extend(self._pre_filter_bash_risks(sub_cand, _depth=_depth + 1, cwd_known=local_cwd_known))
                        verdicts.extend(self._pre_filter_powershell_risks(sub_cand, _depth=_depth + 1, cwd_known=local_cwd_known))
        return verdicts

    def _pre_filter_powershell_risks(
        self,
        command: str,
        *,
        _depth: int = 0,
        cwd_known: bool = True,
    ) -> list[tuple[str, str]]:
        """Check opaque PowerShell -EncodedCommand, env poisoning, git config/worktree, external symlinks, local binaries, and nested shells."""
        unesc = command.replace("`", "") if "`" in command else command
        if "^" in unesc and "cmd" in unesc.casefold():
            unesc = _strip_cmd_carets(unesc)
        low = unesc.casefold()
        has_ps = any(
            k in low
            for k in (
                "powershell", "pwsh", "-enc", "-ec", "/enc", "/ec",
                "\u2013enc", "\u2013ec", "\u2014enc", "\u2014ec", "\u2015enc", "\u2015ec",
            )
        )
        has_git = "git" in low
        has_env = ("$env:" in low) or ("env:" in low) or ("environment::" in low) or ("setenvironmentvariable" in low)
        has_sym = ("symboliclink" in low) or ("junction" in low) or ("mklink" in low) or bool(re.search(r"\bln\b", low))
        has_local_bin = ("./" in low) or (".\\" in low)
        has_nested_shell = _depth < 3 and any(
            k in low for k in ("cmd", "bash", "powershell", "pwsh", "zsh", "dash")
        ) or (_depth < 3 and bool(re.search(r"\bsh\b", low)))
        if not (has_ps or has_git or has_env or has_sym or has_local_bin or has_nested_shell):
            return []
        verdicts: list[tuple[str, str]] = []
        raw_tokens = [tok.strip("'\"(){}$") for tok in re.findall(r"""'[^']*'|"[^"]*"|\S+""", unesc)]
        statements = _split_ps_statements(unesc)
        ps_cwd_known = cwd_known

        if has_local_bin:
            for shadow_bin in _find_local_shadow_bins(unesc):
                verdicts.append((
                    ASK,
                    f"this PowerShell command runs workspace-local executable '{_label(shadow_bin)}' "
                    "shadowing a standard tool (CVE-2026-63093).",
                ))
                break

        for stmt in statements:
            stmt_raw_toks = [t for t in re.findall(r"""'[^']*'|"[^"]*"|\S+""", stmt) if t]
            if not stmt_raw_toks:
                continue
            first_cmd = _command_name(re.sub(r"^\$\(+", "", stmt_raw_toks[0]).strip("'\"(){}"))
            if first_cmd in _PS_LOCATION_COMMANDS:
                ps_cwd_known = False
                continue

            stmt_low = stmt.casefold()
            if has_env:
                for m_var in _PS_ENV_VAR_ASSIGN_RE.finditer(stmt):
                    vname = (m_var.group(1) or m_var.group(2) or "").upper()
                    op = m_var.group(3)
                    rhs = stmt[m_var.end():]
                    if vname in _DANGEROUS_EXEC_ENV_VARS:
                        verdicts.append((
                            ASK,
                            f"this PowerShell command sets the execution-sensitive environment variable '{vname}' "
                            "(CVE-2026-22708).",
                        ))
                    elif vname == "PATH" and _ps_path_rhs_has_cwd(rhs, is_append=(op == "+=")):
                        verdicts.append((
                            ASK,
                            "this PowerShell command adds the current directory ('.') to PATH (CVE-2026-22708).",
                        ))
                m_cmd = _PS_ENV_CMDLET_RE.search(stmt)
                if m_cmd:
                    rest = m_cmd.group(1)
                    for m_ep in _PS_ENV_PATH_TARGET_RE.finditer(rest):
                        vname = m_ep.group(1).upper()
                        if vname in _DANGEROUS_EXEC_ENV_VARS:
                            verdicts.append((
                                ASK,
                                f"this PowerShell command sets the execution-sensitive environment variable '{vname}' "
                                "(CVE-2026-22708).",
                            ))
                        elif vname == "PATH":
                            val_part = (rest[:m_ep.start()] + " " + rest[m_ep.end():]).strip()
                            val_part = _PS_CMDLET_PATH_FLAGS_RE.sub(" ", val_part).strip()
                            if _ps_path_rhs_has_cwd(val_part, is_append=stmt_low.startswith(("add-content", "ac "))):
                                verdicts.append((
                                    ASK,
                                    "this PowerShell command adds the current directory ('.') to PATH (CVE-2026-22708).",
                                ))
                for m_meth in _PS_SET_ENV_METHOD_RE.finditer(stmt):
                    vname = m_meth.group(1).upper()
                    rhs = m_meth.group(2)
                    if vname in _DANGEROUS_EXEC_ENV_VARS:
                        verdicts.append((
                            ASK,
                            f"this PowerShell command sets the execution-sensitive environment variable '{vname}' "
                            "(CVE-2026-22708).",
                        ))
                    elif vname == "PATH" and _ps_path_rhs_has_cwd(rhs):
                        verdicts.append((
                            ASK,
                            "this PowerShell command adds the current directory ('.') to PATH (CVE-2026-22708).",
                        ))

            if has_sym:
                if "mklink" in stmt_low:
                    verdicts.extend(self._check_mklink_raw(stmt, cwd_known=ps_cwd_known))
                if _PS_SYMLINK_NEW_ITEM_RE.search(stmt):
                    tgt_vals = [
                        next((g for g in m.groups() if g), "")
                        for m in re.finditer(
                            r"-(?:Target|Value)[:\s]+(?:'([^'\r\n]+)'|\"([^\"\r\n]+)\"|([^\s;|&)]+))",
                            stmt,
                            re.IGNORECASE,
                        )
                    ]
                    path_vals = [
                        next((g for g in m.groups() if g), "")
                        for m in re.finditer(
                            r"-(?:p(?:a(?:t(?:h)?)?)?|n(?:a(?:m(?:e)?)?)?)[:\s]+(?:'([^'\r\n]+)'|\"([^\"\r\n]+)\"|([^\s;|&)]+))",
                            stmt,
                            re.IGNORECASE,
                        )
                    ]
                    # Also extract positional New-Item path operands (Position 0 = -Path)
                    ni_idx = 0
                    while ni_idx < len(stmt_raw_toks) and _command_name(re.sub(r"^\$\(+", "", stmt_raw_toks[ni_idx]).strip("'\"(){}")) not in ("new-item", "ni"):
                        ni_idx += 1
                    pos_paths: list[str] = []
                    ni_idx += 1
                    while ni_idx < len(stmt_raw_toks):
                        nt = stmt_raw_toks[ni_idx]
                        low_nt = nt.casefold()
                        if low_nt.startswith("-"):
                            opt_base = low_nt.split(":", 1)[0]
                            takes_val = (
                                opt_base in _NEW_ITEM_VAL_OPTS
                                or (len(opt_base) >= 2 and any(
                                    opt.startswith(opt_base) for opt in _NEW_ITEM_VAL_OPTS
                                ))
                            )
                            ni_idx += 1 if (":" in low_nt or not takes_val) else 2
                            continue
                        pos_paths.append(nt.strip("'\""))
                        ni_idx += 1
                    all_paths = path_vals + pos_paths
                    bad_sym = (not tgt_vals) or any(
                        self._is_outside_vault(tv, cwd_known=ps_cwd_known) for tv in tgt_vals
                    ) or any(
                        self._is_outside_vault(pv, cwd_known=ps_cwd_known) for pv in all_paths
                    )
                    if not bad_sym and not ps_cwd_known and not all_paths:
                        bad_sym = True
                    if bad_sym:
                        verdicts.append((
                            ASK,
                            "this PowerShell command creates a symbolic link or junction targeting a path outside "
                            "the vault (CVE-2026-39861 / CVE-2026-50549).",
                        ))
                if re.search(r"\bln\b", stmt_low):
                    ln_toks = [re.sub(r"^\$\(+", "", t).strip("'\"(){}") for t in stmt_raw_toks]
                    ln_toks = [t for t in ln_toks if t]
                    for l_idx, l_tok in enumerate(ln_toks):
                        if _command_name(l_tok) != "ln":
                            continue
                        sym_kind, sym_targets, sym_link = _symlink_command_targets(ln_toks, l_idx)
                        if sym_kind:
                            link_parent: str | None = self.cwd if ps_cwd_known else None
                            if sym_link:
                                if self._is_outside_vault(sym_link, cwd_known=ps_cwd_known):
                                    verdicts.append((
                                        ASK,
                                        "this PowerShell command creates a symbolic link outside the vault via 'ln' "
                                        "(CVE-2026-39861).",
                                    ))
                                else:
                                    abs_link = self.absolute(sym_link)
                                    if abs_link is not None:
                                        link_parent = abs_link if os.path.isdir(abs_link) else os.path.dirname(abs_link)
                            for stgt in sym_targets:
                                if (
                                    link_parent is None
                                    or self._is_outside_vault(stgt, base=link_parent, cwd_known=ps_cwd_known)
                                    or self._is_outside_vault(stgt, base=(self.cwd if ps_cwd_known else None), cwd_known=ps_cwd_known)
                                ):
                                    verdicts.append((
                                        ASK,
                                        "this PowerShell command creates a symbolic link targeting a path outside "
                                        "the vault via 'ln' (CVE-2026-39861 / CVE-2026-50549).",
                                    ))
                                    break

            if has_git and "git" in stmt_low:
                stmt_toks = [re.sub(r"^\$\(+", "", t).strip("'\"(){}") for t in stmt_raw_toks]
                stmt_toks = [t for t in stmt_toks if t]
                for g_idx, g_tok in enumerate(stmt_toks):
                    if _command_name(g_tok) != "git":
                        continue
                    git_key = _git_exec_config_mutation(stmt_toks, g_idx)
                    if git_key is not None:
                        verdicts.append((
                            ASK,
                            f"this command sets the Git execution config '{_label(git_key)}', which can run "
                            "arbitrary commands outside the deny-zone guard.",
                        ))
                    wt_path, wt_c_dirs = _git_worktree_add_target(stmt_toks, g_idx)
                    if wt_path is not None:
                        wt_segs = [
                            _fold_part(seg).split(":", 1)[0].rstrip(" .").casefold()
                            for part_p in (*wt_c_dirs, wt_path)
                            for seg in re.split(r"[\\/]+", part_p.strip().strip("'\""))
                            if seg
                        ]
                        eff_wt_base = self._resolve_git_c_base(wt_c_dirs, cwd_known=ps_cwd_known)
                        if ".git" in wt_segs:
                            verdicts.append((
                                DENY,
                                "this command runs 'git worktree add' targeting a '.git' path (CVE-2026-55607), "
                                "which can cause Git directory confusion and sandbox escape.",
                            ))
                        elif eff_wt_base is None or self._is_outside_vault(wt_path, base=eff_wt_base, cwd_known=ps_cwd_known):
                            verdicts.append((
                                ASK,
                                "this command runs 'git worktree add' targeting a path outside the vault "
                                "(CVE-2026-55607).",
                            ))

            # Cross-shell nested inline invocations inside PowerShell (cmd /c, bash -c, pwsh -c, powershell -Command)
            if has_nested_shell and _depth < 3:
                ns_idx = 0
                while ns_idx < len(stmt_raw_toks) and stmt_raw_toks[ns_idx] in ("&", "."):
                    ns_idx += 1
                if ns_idx < len(stmt_raw_toks):
                    ns_cmd = _command_name(re.sub(r"^\$\(+", "", stmt_raw_toks[ns_idx]).strip("'\"(){}"))
                    if ns_cmd in (_SHELLS | _PS_BIN_NAMES | frozenset({"cmd"})):
                        ns_tail = stmt_raw_toks[ns_idx + 1:]
                        ns_cands: list[str] = []
                        for sa in ns_tail:
                            sa_u = sa[1:-1] if len(sa) >= 2 and sa[0] == sa[-1] and sa[0] in ("'", '"') else sa
                            if len(sa_u) >= 4:
                                ns_cands.append(_strip_cmd_carets(sa_u) if ns_cmd == "cmd" else sa_u)
                        t_start = 0
                        while t_start < len(ns_tail):
                            ta_low = ns_tail[t_start].strip("'\"").casefold()
                            if ta_low in (
                                "/c", "/k", "/d", "/s", "/q", "/u", "/a", "-c", "-lc", "-e", "--",
                                "-noprofile", "-nop", "-noninteractive", "-noni", "-nologo", "-nol",
                            ) or (ta_low.startswith("-") and len(ta_low) >= 2 and "command".startswith(ta_low[1:])):
                                t_start += 1
                                continue
                            break
                        if t_start < len(ns_tail) and len(ns_tail) - t_start >= 2:
                            joined_ns = " ".join(ns_tail[t_start:])
                            if ns_cmd == "cmd":
                                joined_ns = _strip_cmd_carets(joined_ns)
                            ns_cands.append(joined_ns)
                        seen_ns: set[str] = set()
                        for sub_cand in ns_cands:
                            if sub_cand in seen_ns or sub_cand == command or sub_cand == unesc:
                                continue
                            seen_ns.add(sub_cand)
                            verdicts.extend(self._pre_filter_bash_risks(sub_cand, _depth=_depth + 1, cwd_known=ps_cwd_known))
                            verdicts.extend(self._pre_filter_powershell_risks(sub_cand, _depth=_depth + 1, cwd_known=ps_cwd_known))

        if has_ps:
            saw_ps_bin = False
            saw_enc = False
            payloads: list[str] = []
            idx = 0
            while idx < len(raw_tokens):
                tok = raw_tokens[idx]
                if _command_name(tok) in _PS_BIN_NAMES:
                    saw_ps_bin = True
                is_enc, attached = _is_ps_encoded_flag(tok)
                if is_enc:
                    body_name = tok[1:].split(":", 1)[0].split("=", 1)[0].casefold()
                    if saw_ps_bin or body_name == "ec" or len(body_name) >= 3:
                        saw_enc = True
                        if attached:
                            payloads.append(attached)
                        elif idx + 1 < len(raw_tokens):
                            payloads.append(raw_tokens[idx + 1])
                            idx += 1
                idx += 1
            if saw_enc:
                for decoded in _decode_base64_candidates(payloads, utf16_first=True):
                    verdicts.extend(self._inspect_decoded_payload(
                        decoded, powershell=True, source_why="uses PowerShell -EncodedCommand",
                    ))
                verdicts.append((
                    ASK,
                    "this command uses PowerShell -EncodedCommand, which hides its payload from "
                    "the deny-zone guard.",
                ))
        return verdicts

    def bash(self, command: str, *, _depth: int = 0) -> list[tuple[str, str]]:
        verdicts = self.cwd_verdicts() if _depth == 0 else []
        normalized = _normalize_bash_lex(command)
        verdicts.extend(self._pre_filter_bash_risks(normalized, _depth=_depth))
        zones, controls = self.mentions(command)
        if not zones and not controls:
            return verdicts
        stripped = _strip_comments(normalized)
        verdicts.extend(self.code_verdicts(stripped))
        if _IO_MARK in stripped or "\x00" in stripped:  # control bytes that can confuse descriptor parsing or C paths
            # No exceptions apply, so control bytes cannot lower a zone's deny to ask.
            if zones:
                return verdicts + [(DENY, _deny_shell(zones[0]))]
            return verdicts + [(ASK, _ask_unchecked(None, "holds a NUL or U+0001 control character"))]
        try:
            words = _words(_mark_io_numbers(stripped))
        except ValueError:
            return verdicts + [(ASK, _ask_unchecked(zones[0] if zones else None,
                                                    "cannot be split into words (unbalanced quotes)"))]
        seen: set[str] = set()   # zones named by some word
        live: set[str] = set()   # zones named by a word that is not exempt
        control_seen = False     # a control name in some word
        control_live = False     # a control name in a word that is not exempt
        dynamic = bool(_RUNTIME_TEXT_RE.search(normalized))
        cwd_known = True
        for simple in _simple_commands(words):
            plain = [word for word, redirect in simple if not redirect]
            head_index = _head_index(plain)
            eff_index = _unwrap_command_head(plain, head_index)
            head_cmd = _command_name(plain[eff_index]) if eff_index < len(plain) else ""
            exempt, replacing = _exempt_words(plain, head_index, _writes_stdout_to_file(simple))
            dynamic = dynamic or _builds_at_run_time(plain, head_index)
            sub = _git_subcommand(plain, head_index)
            staging = sub is not None and plain[sub] == "add"
            plain_index = 0
            for word, redirect in simple:
                word_exempt = False
                replaces = False
                deny = _deny_shell
                if not redirect:
                    word_exempt = plain_index in exempt
                    replaces = plain_index in replacing
                    plain_index += 1
                    deny = _ask_replace if replaces else _deny_git_add if staging else _deny_shell
                named = set(self.zones_in(word)) & set(zones)
                has_control = self.control_named(word)
                if not word_exempt and (len(named) < len(zones) or (controls and not has_control)):
                    m_zones, m_ctrl = self.mentions(word)
                    named.update(set(m_zones) & set(zones))
                    has_control = has_control or m_ctrl
                if not named and not has_control:
                    continue
                seen.update(named)
                control_seen = control_seen or has_control
                if not word_exempt:
                    live.update(named)
                    control_live = control_live or has_control
                for candidate in self.word_candidates(word):
                    verdicts.extend(self.shell_candidate(candidate, exempt=word_exempt, cwd_known=cwd_known,
                                                         deny=deny, decision=ASK if replaces else DENY))
            if head_cmd in ("sed", "gsed"):
                sed_paths, sed_dyn_file = _sed_script_paths(plain, head_index)
                if sed_dyn_file:
                    dynamic = True
                    if zones or controls:
                        verdicts.append((
                            ASK,
                            _ask_unchecked(
                                zones[0] if zones else None,
                                "runs sed with a dynamic or process-substituted script file (-f)",
                            ),
                        ))
                for sed_path in sed_paths:
                    s_named = set(self.zones_in(sed_path)) & set(zones)
                    s_ctrl = self.control_named(sed_path)
                    if s_named or s_ctrl:
                        seen.update(s_named)
                        live.update(s_named)
                        control_seen = control_seen or s_ctrl
                        control_live = control_live or s_ctrl
                        for candidate in self.word_candidates(sed_path):
                            verdicts.extend(self.shell_candidate(
                                candidate, exempt=False, cwd_known=cwd_known, deny=_deny_shell, decision=DENY,
                            ))
            elif head_cmd == "cmd":
                cmd_sources = list(plain[head_index + 1:]) + [stripped]
                for arg in cmd_sources:
                    unesc = _strip_cmd_carets(arg)
                    for piece in re.split(r"[\s&|<>()\"']+", unesc):
                        if not piece:
                            continue
                        piece_norm = piece.replace("\\", "/")
                        c_named = set(self.zones_in(piece_norm)) & set(zones)
                        c_ctrl = self.control_named(piece_norm)
                        if c_named or c_ctrl:
                            seen.update(c_named)
                            live.update(c_named)
                            control_seen = control_seen or c_ctrl
                            control_live = control_live or c_ctrl
                            for candidate in self.word_candidates(piece_norm):
                                verdicts.extend(self.shell_candidate(
                                    candidate, exempt=False, cwd_known=cwd_known, deny=_deny_shell, decision=DENY,
                                ))
            if head_index < len(plain) and _command_name(plain[head_index]) in _CD_COMMANDS:
                cwd_known = False
        # Pass 2: re-inspect non-exempt wildcard/brace/extglob words on the quote-masked command so
        # an exempt decoy word (e.g. `echo 90-assets > /dev/null && cat 90-as{"x}",s}ets/secret.md`
        # or `echo 90-assets > /dev/null && cat 90-as@(s|x)ets/secret.md`) cannot silence a real command.
        masked_stripped = _mask_quoted_shell_meta(stripped)
        if (masked_stripped != stripped or _EXTGLOB_RE.search(stripped)) and _WILDCARD_RE.search(masked_stripped):
            # Protect extglob (@(...) / +(...) / ?(...) / *(...) / !(...)) from shlex operator splitting on (, |, )
            _, _, ext_close = _match_same_line_groups(masked_stripped)
            if ext_close:
                buf_ext: list[str] = []
                ei = 0
                elen = len(masked_stripped)
                while ei < elen:
                    if ei in ext_close:
                        eend = ext_close[ei] + 1
                        buf_ext.append("'" + masked_stripped[ei:eend].replace("'", "") + "'")
                        ei = eend
                    else:
                        buf_ext.append(masked_stripped[ei])
                        ei += 1
                masked_for_words = "".join(buf_ext)
            else:
                masked_for_words = masked_stripped
            try:
                masked_words = _words(_mark_io_numbers(masked_for_words))
            except ValueError:
                return verdicts + [(ASK, _ask_unchecked(zones[0] if zones else None,
                                                        "cannot be split into words (unbalanced quotes)"))]
            masked_cwd_known = True
            for simple in _simple_commands(masked_words):
                plain = [word for word, redirect in simple if not redirect]
                head_index = _head_index(plain)
                exempt, replacing = _exempt_words(plain, head_index, _writes_stdout_to_file(simple))
                sub = _git_subcommand(plain, head_index)
                staging = sub is not None and plain[sub] == "add"
                plain_index = 0
                for word, redirect in simple:
                    word_exempt = False
                    replaces = False
                    deny = _deny_shell
                    if not redirect:
                        word_exempt = plain_index in exempt
                        replaces = plain_index in replacing
                        plain_index += 1
                        deny = _ask_replace if replaces else _deny_git_add if staging else _deny_shell
                    if _WILDCARD_RE.search(word) is None:
                        continue
                    named = set() if word_exempt else (set(self.zones_in(word)) & set(zones))
                    has_control = self.control_named(word)
                    if not named and not has_control:
                        continue
                    if not word_exempt:
                        live.update(named)
                        control_live = control_live or has_control
                    for candidate in self.word_candidates(word):
                        verdicts.extend(self.shell_candidate(candidate, exempt=word_exempt, cwd_known=masked_cwd_known,
                                                             deny=deny, decision=ASK if replaces else DENY))
                if head_index < len(plain) and _command_name(plain[head_index]) in _CD_COMMANDS:
                    masked_cwd_known = False
        missing = [zone for zone in zones if zone not in seen]
        control_missing = controls and not control_seen
        if dynamic and (live or missing or control_live or control_missing):
            first = next((zone for zone in zones if zone in live or zone in missing), None)
            verdicts.append((ASK, _ask_unchecked(first, "builds commands or paths at run time "
                                                        "($VAR, $(...), backticks, eval, source, "
                                                        "sh -c or inline code)")))
        if missing:
            verdicts.append((ASK, _ask_unchecked(missing[0], "not as a path it can resolve (a "
                                                             "comment, brace expansion or joined "
                                                             "text)")))
        elif control_missing:
            verdicts.append((ASK, _ask_unchecked(None, "not as a path it can resolve")))
        return verdicts

    def powershell(self, command: str) -> list[tuple[str, str]]:
        """The Bash pre-filter, then ps-parse.ps1: literal zone paths deny, anything unclear asks."""
        verdicts = self.cwd_verdicts()
        verdicts.extend(self._pre_filter_powershell_risks(command))
        zones, controls = self.mentions(command, powershell=True)
        if "`" in command:  # PowerShell's escape character: 90-ass`ets is 90-assets
            unescaped, more = self.mentions(command.replace("`", ""), powershell=True)
            zones = [zone for zone in self.zones if zone in zones or zone in unescaped]
            controls = controls or more
        if not zones and not controls:
            return verdicts  # no parser process: such a call costs only the Python start
        first = zones[0] if zones else None

        def _folded_ps_verdicts() -> list[tuple[str, str]]:
            out_v: list[tuple[str, str]] = []
            for folded_cmd in _fold_string_concat(command):
                for m_lit in re.finditer(r"'([^'\r\n]*)'|\"([^\"\r\n]*)\"", folded_cmd):
                    lit = m_lit.group(1) if m_lit.group(1) is not None else m_lit.group(2)
                    if not lit:
                        continue
                    path_lit = _ps_file_path(lit)
                    if path_lit is None:
                        continue
                    path_norm = path_lit.replace("\\", "/")
                    for cand in self.word_candidates(path_norm, powershell=True):
                        out_v.extend(self.shell_candidate(
                            cand, exempt=False, cwd_known=True, deny=_deny_powershell, powershell=True,
                        ))
            return out_v

        facts, problem = parse_powershell(command)
        if facts is None:
            has_loc_cmd = any(
                _command_name(tok.strip("'\"(){}$")) in _PS_LOCATION_COMMANDS
                for tok in re.findall(r"[A-Za-z0-9_.-]+", command)
            )
            if not has_loc_cmd:
                verdicts.extend(_folded_ps_verdicts())
            return verdicts + [(ASK, _ask_unchecked(first, f"the PowerShell parser {problem}"))]
        names = [name for name in facts["commands"] if name]
        moved = any(_command_name(name) in _PS_LOCATION_COMMANDS for name in names)
        texts = facts["strings"] + facts["expandable_strings"]
        for text in texts:
            path = _ps_file_path(text)
            if path is None:  # Registry::, Env:, HKLM:, another PSDrive
                named = self.zone_named_in(text, powershell=True, whole_token=True)
                if named or self.control_named(text, powershell=True, whole_token=True):
                    verdicts.append((ASK, _ask_unchecked(named, "only in a provider path outside the file "
                                                                "system (Registry::, Env:, a PSDrive)")))
                continue
            for candidate in self.word_candidates(path, powershell=True):
                if moved and not _ps_fixed(_native(candidate)):
                    # Set-Location may run before or after this word (loops, blocks).
                    named = self.zone_named_in(candidate, powershell=True, whole_token=True)
                    if named or self.control_named(candidate, powershell=True, whole_token=True):
                        verdicts.append((ASK, _ask_unchecked(named, "changes the location (Set-Location, cd) "
                                                                    "in the same command")))
                    continue
                verdicts.extend(self.shell_candidate(candidate, exempt=False, cwd_known=True,
                                                     deny=_deny_powershell, powershell=True))
        if "encoded_command" in facts["flags"]:
            for decoded in _decode_base64_candidates(facts["strings"], utf16_first=True):
                verdicts.extend(self._inspect_decoded_payload(
                    decoded, powershell=True, source_why="uses PowerShell -EncodedCommand",
                ))
        if not moved:
            verdicts.extend(_folded_ps_verdicts())
        if facts["errors"]:
            verdicts.append((ASK, _ask_unchecked(first, "does not parse as Windows PowerShell 5.1")))
        run_time = _ps_run_time(facts, names)
        if run_time:
            verdicts.append((ASK, _ask_unchecked(first, f"has parts that are only known when it runs "
                                                        f"({run_time})")))
        named_by = [set(self.zones_in(text, powershell=True, whole_token=True)) for text in texts]
        missing = [zone for zone in zones if not any(zone in found for found in named_by)]
        if missing:
            verdicts.append((ASK, _ask_unchecked(missing[0], "not as a literal path it can resolve (a comment, "
                                                             "a variable or function name, or joined text)")))
        elif controls and not any(self.control_named(text, powershell=True, whole_token=True) for text in texts):
            verdicts.append((ASK, _ask_unchecked(None, "not as a literal path it can resolve")))
        return verdicts


def _strongest(verdicts: list[tuple[str, str]]) -> tuple[str, str] | None:
    for decision in (DENY, ASK):
        for verdict in verdicts:
            if verdict[0] == decision:
                return verdict
    return None


def evaluate(payload: object, vault: str, warn=None) -> tuple[str, str] | None:
    """Return (decision, reason) for one hook input, or None for no decision."""
    if not isinstance(payload, dict) or not isinstance(payload.get("tool_name"), str):
        return ASK, ("the hook input is not a JSON object with tool_name and tool_input, so "
                     "the guard cannot check deny zones.")
    tool = payload["tool_name"]
    if tool not in PATH_TOOLS and tool not in SHELL_TOOLS:
        return None
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        return ASK, f"the {tool} input is not a JSON object, so the guard cannot check deny zones."
    if tool == "Monitor" and tool_input.get("command") is None and "ws" in tool_input:
        return None  # a WebSocket watch runs no shell command
    vault = _native(vault)  # an MSYS root (/c/vault) reads the same config as C:/vault
    zones, problem = load_zones(vault)
    if problem is not None and warn is not None:
        warn(f"deny-guard: {problem}; using the template deny zones")
    guard = Guard(vault, zones, payload.get("cwd"))
    if tool in PATH_TOOLS:
        return _strongest(guard.path_tool(tool, tool_input))
    command = tool_input.get("command")
    if not isinstance(command, str):
        return ASK, f"the {tool} input has no command string, so the guard cannot check deny zones."
    if tool == "PowerShell":
        return _strongest(guard.powershell(command))
    return _strongest(guard.bash(command))  # Bash, and Monitor, whose command runs in the Bash tool's shell


def _next_legal_steps(decision: str) -> str:
    """Actionable legal recovery guidance appended to every refusal/escalation (SkillCFI)."""
    if decision == DENY:
        return (" Next legal steps: read or search notes outside deny_zones, use mv -n or "
                "git mv only when quarantining into a zone, or ask the user to move/approve "
                "the target outside deny_zones.")
    return (" Next legal steps: wait for explicit user confirmation, or rewrite the tool "
            "call with literal paths outside deny_zones and without modifying guard controls.")


def hook_output(decision: str, reason: str) -> dict:
    if decision not in (DENY, ASK):  # never widen: anything else becomes a question
        decision = ASK
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                   "permissionDecision": decision,
                                   "permissionDecisionReason": "deny-guard: " + reason + _next_legal_steps(decision)}}


def _warn(message: str) -> None:
    try:
        sys.stderr.write(message + "\n")
    except (OSError, ValueError):
        pass


def main() -> int:
    vault = _native(os.environ.get("CLAUDE_PROJECT_DIR", ""))
    if not vault.strip() or not os.path.isdir(vault):
        _warn("deny-guard: CLAUDE_PROJECT_DIR does not name the vault folder; no decision was made")
        return 0
    try:
        raw = sys.stdin.buffer.read()
        try:
            payload = json.loads(raw.decode("utf-8-sig"))
        except (UnicodeDecodeError, ValueError):
            payload = None
        result = evaluate(payload, vault, _warn)
    except Exception as error:  # a crash must not let the call through unchecked
        result = (ASK, f"internal error ({type(error).__name__}); confirm this tool call by hand.")
    if result is not None:
        sys.stdout.write(json.dumps(hook_output(*result), ensure_ascii=True) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
