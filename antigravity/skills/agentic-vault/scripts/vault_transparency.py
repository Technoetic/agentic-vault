#!/usr/bin/env python3
"""Opt-in local transparency log and in-toto/DSSE envelope for vault events.

Patterns reimplemented from public specifications, no code copied:
RFC 9162 (Certificate Transparency v2, IETF) for the Merkle tree hash,
inclusion proofs and consistency proofs; the DSSE envelope and PAE
pre-auth-encoding (secure-systems-lab/dsse, Apache-2.0); and the in-toto
attestation Statement format (in-toto/attestation, Apache-2.0). The
checkpoint text follows the signed-tree-head shape of three lines: origin,
tree size, base64 root hash.

The log is a local append-only JSONL file inside the vault. Each entry is a
caller declaration (kind, vault-relative subject, content SHA-256,
timestamp, optional note); this module never authenticates the declaration,
proves the event happened, or reads the subject unless asked to hash it.
Rewrite detection holds only against a root or checkpoint the caller kept
outside the vault: an attacker who rewrites the log and every checkpoint
together is not detected. An unsigned DSSE envelope is not an integrity
claim; external signatures are attached, never created or verified here,
and the optional HMAC proves only possession of a shared secret. No model
or network call is made.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import unicodedata

from secret_filter import _normalized as _filter_normalized
from secret_filter import contains_sensitive
from vault_paths import relative_parts, zone_matches
from vault_worktrees import WorktreeScope


ENTRY_SCHEMA = "agentic-vault/transparency-entry/v1"
APPEND_SCHEMA = "agentic-vault/transparency-append/v1"
ROOT_SCHEMA = "agentic-vault/transparency-root/v1"
INCLUSION_SCHEMA = "agentic-vault/transparency-inclusion-proof/v1"
CONSISTENCY_SCHEMA = "agentic-vault/transparency-consistency-proof/v1"
CHECKPOINT_SCHEMA = "agentic-vault/transparency-checkpoint/v1"
VERIFY_SCHEMA = "agentic-vault/transparency-verify/v1"
ENVELOPE_SCHEMA = "agentic-vault/transparency-envelope/v1"
ENVELOPE_VERIFY_SCHEMA = "agentic-vault/transparency-envelope-verify/v1"
ERROR_SCHEMA = "agentic-vault/transparency-error/v1"

DEFAULT_LOG = "00-meta/transparency-log.jsonl"
DEFAULT_ORIGIN = "agentic-vault/transparency-log/v1"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PAYLOAD_TYPE = "application/vnd.in-toto+json"
DEFAULT_PREDICATE_TYPE = "urn:agentic-vault:transparency-artifact:v1"
CHECKPOINT_PREDICATE_TYPE = "urn:agentic-vault:transparency-checkpoint:v1"

MAX_ENTRIES = 100_000
MAX_LOG_BYTES = 64 * 1024 * 1024
MAX_LINE_BYTES = 16 * 1024
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_ENVELOPE_BYTES = 16 * 1024 * 1024
MAX_JSON_BYTES = 1024 * 1024
MAX_NOTE_CHARS = 1024
MAX_SUBJECT_CHARS = 512
MAX_KEY_BYTES = 4096
MIN_KEY_BYTES = 16
MAX_SIGNATURE_BYTES = 64 * 1024
MAX_SUBJECTS = 64

_HASH_RE = re.compile(r"[0-9a-f]{64}\Z")
_KIND_RE = re.compile(r"[a-z][a-z0-9_-]{0,63}\Z")
_ORIGIN_RE = re.compile(r"[!-~]{1,255}\Z")
_ENTRY_FIELDS = frozenset({
    "schema", "index", "kind", "subject", "content_sha256", "timestamp",
    "leaf_hash",
})
_BOUNDARY = (
    "rewrite detection requires a root or checkpoint kept outside the vault; "
    "rewriting the log and its checkpoints together is not detected"
)


class TransparencyError(Exception):
    """A non-sensitive operational error code."""


# --- canonical JSON (own implementation of the repository pattern) ---------

def _encode(value) -> bytes:
    try:
        return json.dumps(value, ensure_ascii=True, sort_keys=True,
                          separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise TransparencyError("invalid_json") from None


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise TransparencyError("duplicate_json_key")
        result[key] = value
    return result


def _constant(_value):
    raise TransparencyError("non_finite_json")


def _float(value):
    result = float(value)
    if not math.isfinite(result):
        raise TransparencyError("non_finite_json")
    return result


def _decode(data: bytes):
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_object,
                          parse_constant=_constant, parse_float=_float)
    except TransparencyError:
        raise
    except (ValueError, UnicodeError, RecursionError):
        raise TransparencyError("invalid_json") from None


# --- RFC 9162 Merkle tree ---------------------------------------------------

def leaf_hash(data: bytes) -> bytes:
    """RFC 9162 leaf hash: SHA-256(0x00 || data)."""
    return hashlib.sha256(b"\x00" + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    """RFC 9162 node hash: SHA-256(0x01 || left || right)."""
    if len(left) != 32 or len(right) != 32:
        raise TransparencyError("invalid_hash")
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(size: int) -> int:
    """Largest power of two strictly below size (size >= 2)."""
    return 1 << ((size - 1).bit_length() - 1)


def merkle_root(leaf_hashes) -> bytes:
    """RFC 9162 Merkle Tree Hash over leaf hashes; empty tree is SHA-256("")."""
    hashes = list(leaf_hashes)
    if not hashes:
        return hashlib.sha256(b"").digest()
    if len(hashes) == 1:
        if len(hashes[0]) != 32:
            raise TransparencyError("invalid_hash")
        return hashes[0]
    split = _split(len(hashes))
    return node_hash(merkle_root(hashes[:split]), merkle_root(hashes[split:]))


def inclusion_proof(index: int, leaf_hashes) -> list:
    """RFC 9162 audit path for the leaf at index."""
    hashes = list(leaf_hashes)
    if not 0 <= index < len(hashes):
        raise TransparencyError("index_out_of_range")
    if len(hashes) == 1:
        return []
    split = _split(len(hashes))
    if index < split:
        return inclusion_proof(index, hashes[:split]) + [merkle_root(hashes[split:])]
    return inclusion_proof(index - split, hashes[split:]) + [merkle_root(hashes[:split])]


def _root_from_inclusion(index: int, size: int, leaf: bytes, proof: list) -> bytes:
    if size == 1:
        if proof:
            raise TransparencyError("proof_too_long")
        return leaf
    if not proof:
        raise TransparencyError("proof_too_short")
    split = _split(size)
    sibling, rest = proof[-1], proof[:-1]
    if index < split:
        return node_hash(_root_from_inclusion(index, split, leaf, rest), sibling)
    return node_hash(sibling, _root_from_inclusion(index - split, size - split, leaf, rest))


def verify_inclusion(index: int, size: int, leaf: bytes, proof, root: bytes) -> bool:
    """Whether the audit path binds leaf at index to root in a tree of size."""
    if size <= 0 or not 0 <= index < size or len(leaf) != 32 or len(root) != 32:
        return False
    nodes = list(proof)
    if any(len(node) != 32 for node in nodes):
        return False
    try:
        return hmac.compare_digest(_root_from_inclusion(index, size, leaf, nodes), root)
    except TransparencyError:
        return False


def _subproof(first: int, hashes: list, complete: bool) -> list:
    size = len(hashes)
    if first == size:
        return [] if complete else [merkle_root(hashes)]
    split = _split(size)
    if first <= split:
        return _subproof(first, hashes[:split], complete) + [merkle_root(hashes[split:])]
    return _subproof(first - split, hashes[split:], False) + [merkle_root(hashes[:split])]


def consistency_proof(first: int, leaf_hashes) -> list:
    """RFC 9162 consistency proof from tree size first to len(leaf_hashes)."""
    hashes = list(leaf_hashes)
    if not 0 <= first <= len(hashes):
        raise TransparencyError("index_out_of_range")
    if first == 0 or first == len(hashes):
        return []
    return _subproof(first, hashes, True)


def verify_consistency(first: int, second: int, proof,
                       first_root: bytes, second_root: bytes) -> bool:
    """RFC 9162 consistency verification between two tree sizes and roots."""
    nodes = list(proof)
    if first < 0 or second < first or len(first_root) != 32 or len(second_root) != 32:
        return False
    if any(len(node) != 32 for node in nodes):
        return False
    if first == 0:
        return not nodes and hmac.compare_digest(
            first_root, hashlib.sha256(b"").digest())
    if first == second:
        return not nodes and hmac.compare_digest(first_root, second_root)
    if not nodes:
        return False
    if first & (first - 1) == 0:
        nodes = [first_root] + nodes
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    first_hash = second_hash = nodes[0]
    for node in nodes[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            first_hash = node_hash(node, first_hash)
            second_hash = node_hash(node, second_hash)
            while fn and not fn & 1:
                fn >>= 1
                sn >>= 1
        else:
            second_hash = node_hash(second_hash, node)
        fn >>= 1
        sn >>= 1
    return (sn == 0
            and hmac.compare_digest(first_hash, first_root)
            and hmac.compare_digest(second_hash, second_root))


# --- field validation --------------------------------------------------------

def _hash_hex(value, code="invalid_hash") -> str:
    if not isinstance(value, str) or not _HASH_RE.fullmatch(value):
        raise TransparencyError(code)
    return value


def _hash_bytes(value, code="invalid_hash") -> bytes:
    return bytes.fromhex(_hash_hex(value, code))



_IGNORABLES = dict.fromkeys(
    [0x180B, 0x180C, 0x180D, 0x180F, 0x17B4, 0x17B5, 0x2065]
    + list(range(0xFFF0, 0xFFF9)) + list(range(0xE0000, 0xE1000)))

_CREDENTIAL_WORDS = (
    "private", "secret", "credential", "token", "password", "passwd",
    "passphrase", "mnemonic", "bearer", "key",
    "개인키", "비밀키", "인증키", "토큰", "비밀번호", "패스워드", "시크릿",
    "비밀번호", "액세스키", "api키",
)


def _wildcard(word: str) -> "re.Pattern[str]":
    """Pattern matching a word with any letter replaced by a lookalike.

    Non-ASCII letters squash to "?", so one pattern covers every
    script's confusables without enumerating them.
    """
    return re.compile("".join(f"[{char}?]" for char in word))


_CREDENTIAL_PATTERNS = tuple(_wildcard(word) for word in _CREDENTIAL_WORDS)
_VERB_PATTERNS = {verb: _wildcard(verb) for verb in ("begin", "end")}


_NON_RENDERING = re.compile(
    r"<(script|style|template|noscript|title|dialog|datalist|head|svg"
    r"|math|iframe|object|select|textarea|option|canvas|video|audio"
    r"|progress|meter|noembed|noframes|rp|map|picture|popover)\b"
    r"(?:[^>\"']|\"[^\"]*\"|'[^']*')*>.*?</\1[^>]*>",
    re.S | re.IGNORECASE)
_TAG = re.compile(r"<(?:[^>\"']|\"[^\"]*\"|'[^']*')*>")


def _key_block_header(folded: str, verb: str,
                      keep_contents: bool = False) -> bool:
    """A credential block header in folded text, however it is written.

    Separators, boundary runs, padding, decoy words, inline tags,
    non-rendering elements and lookalike letters, marks, numbers or
    letter-shaped symbols from any script are not trusted: tags and
    non-rendering contents are stripped, the line is squashed to
    letters and digits (other characters become wildcards in a
    second pass), and the verb followed anywhere later by a
    credential word opens a block. Closing is narrower, because a
    wide close would leak: the end verb must start the squashed line
    with a credential word immediately after it. Prose that mentions
    both is masked too; over-masking is the fail-closed side.
    """
    import unicodedata

    text = folded if keep_contents else _TAG.sub(
        "", _NON_RENDERING.sub("", folded))
    for wide in (False, True):
        squashed = "".join(
            char if char.isascii() and char.isalnum()
            or "\uac00" <= char <= "\ud7a3"
            else "?" if char.isalpha() or wide
            and unicodedata.category(char)[0] in "LMNS" else ""
            for char in text)
        if verb == "end":
            prefix = re.split(r"e[^a-z0-9]*n[^a-z0-9]*d", text,
                              maxsplit=1)[0]
            if "[" in prefix:
                return False
            match = _VERB_PATTERNS[verb].match(squashed)
            if match is not None:
                rest = squashed[match.end():]
                for qualifier in ("", "rsa", "ec", "dsa", "openssh",
                                  "pgp", "ssh", "encrypted"):
                    if rest.startswith(qualifier) and any(
                            pattern.match(rest, len(qualifier))
                            for pattern in _CREDENTIAL_PATTERNS):
                        return True
            continue
        match = _VERB_PATTERNS[verb].search(squashed)
        if match is not None and any(
                pattern.search(squashed, match.end())
                for pattern in _CREDENTIAL_PATTERNS):
            return True
        # An unclosed non-rendering element merges its junk into the
        # verb; a verb fragment plus a credential word still counts.
        if any(fragment in squashed
               for fragment in ("begi", "egin", "beg", "gin")) and any(
                pattern.search(squashed)
                for pattern in _CREDENTIAL_PATTERNS):
            return True
    return False



def _sensitive(value) -> bool:
    """Secret-pattern or credential key-block content, at any nesting."""
    if contains_sensitive(value):
        return True
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            import html as _html
            folded = _filter_normalized(_html.unescape(item)).translate(
                _IGNORABLES).casefold()
            if _key_block_header(folded, "begin") or \
                    _key_block_header(folded, "begin",
                                      keep_contents=True):
                return True
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
    return False

def _kind(value) -> str:
    if (not isinstance(value, str) or not _KIND_RE.fullmatch(value)
            or _sensitive(value)):
        raise TransparencyError("invalid_kind")
    return value


def _subject(value) -> str:
    if (not isinstance(value, str) or len(value) > MAX_SUBJECT_CHARS
            or _has_control(value)):
        raise TransparencyError("invalid_subject")
    try:
        parts = relative_parts(value, "subject")
    except ValueError:
        raise TransparencyError("invalid_subject") from None
    return "/".join(parts)


def _timestamp(value) -> str:
    if value is None:
        return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    if not isinstance(value, str) or len(value) > 64:
        raise TransparencyError("invalid_timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise TransparencyError("invalid_timestamp") from None
    if parsed.tzinfo is None:
        raise TransparencyError("invalid_timestamp")
    return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _note(value):
    if value is None:
        return None
    if (not isinstance(value, str) or len(value) > MAX_NOTE_CHARS
            or "\x00" in value or _has_control(value)):
        raise TransparencyError("invalid_note")
    return value


def _has_control(value: str) -> bool:
    return any(unicodedata.category(char) in ("Cc", "Cf", "Cs")
               or char in "\u2028\u2029"
               or ord(char) in (0x115F, 0x1160, 0x3164, 0xFFA0)
               or ord(char) in _IGNORABLES
               or 0xFE00 <= ord(char) <= 0xFE0F
               or 0xE0100 <= ord(char) <= 0xE01EF for char in value)


def _keyid(value) -> str:
    if (not isinstance(value, str) or not value or len(value) > 512
            or any(ord(char) < 33 or unicodedata.category(char) == "Zs"
                   for char in value)
            or _has_control(value) or _sensitive(value)):
        raise TransparencyError("invalid_keyid")
    return value


def _origin(value) -> str:
    if (not isinstance(value, str) or not _ORIGIN_RE.fullmatch(value)
            or _sensitive(value)):
        raise TransparencyError("invalid_origin")
    return value


# --- vault file handling -----------------------------------------------------

def _vault_root(vault) -> Path:
    root = Path(vault)
    if root.is_symlink():
        raise TransparencyError("vault_not_found")
    try:
        info = root.stat()
    except OSError:
        raise TransparencyError("vault_not_found") from None
    if not stat.S_ISDIR(info.st_mode):
        raise TransparencyError("vault_not_found")
    return root.resolve()


_RESERVED_PARTS = ((".git",), ("00-meta", ".agentic-vault", "runtime"))


def _reserved(parts: tuple) -> bool:
    folded = tuple(part.casefold() for part in parts)
    return any(folded[:len(reserved)] == reserved for reserved in _RESERVED_PARTS)


def _deny_zones(root: Path) -> tuple:
    """Deny zones with the engine defaults merged, like recall.

    The log is operator-declared, so a missing config does not close it,
    but the default deny zones still apply; deleting the config or its
    ``deny_zones`` key must not open them. A present but malformed config
    is an error, never silently ignored. The config is read without
    traversing a symlinked parent and never through a hardlink.
    """
    from vault_healthcheck import DEFAULT_CONFIG, HealthcheckError, validate_config
    try:
        config = _inside(root, ("00-meta", "vault-config.json"))
        raw = _read_regular(config, 1024 * 1024)
    except TransparencyError as exc:
        if str(exc) == "input_not_found":
            return tuple(DEFAULT_CONFIG["deny_zones"])
        raise TransparencyError("invalid_vault_config") from None
    parsed = _decode(raw)
    if not isinstance(parsed, dict):
        raise TransparencyError("invalid_vault_config")
    try:
        merged = validate_config(parsed)
    except HealthcheckError:
        raise TransparencyError("invalid_vault_config") from None
    entries = merged.get("deny_zones", [])
    if not isinstance(entries, list) or len(entries) > 256:
        raise TransparencyError("invalid_vault_config")
    zones = []
    for entry in entries:
        try:
            zones.append("/".join(relative_parts(entry, "deny_zones")))
        except (ValueError, TypeError):
            raise TransparencyError("invalid_vault_config") from None
    return tuple(zones)


def _closed(root: Path, parts: tuple) -> bool:
    if _reserved(parts):
        return True
    zones = (*_deny_zones(root), ".git", "00-meta/.agentic-vault/runtime")
    if any(zone_matches(parts, zone) for zone in zones):
        return True
    scope = WorktreeScope(root)
    # A linked copy is not the vault's own file, and the zones as seen
    # from inside a copy close the same paths as in the vault itself.
    return scope.inside(parts) or scope.denied(parts, zones)


def _log_parts(log) -> tuple:
    if (not isinstance(log, str) or len(log) > MAX_SUBJECT_CHARS
            or _has_control(log)):
        raise TransparencyError("invalid_log_path")
    try:
        parts = relative_parts(log, "log")
    except ValueError:
        raise TransparencyError("invalid_log_path") from None
    if _reserved(parts):
        raise TransparencyError("invalid_log_path")
    if tuple(part.casefold() for part in parts) == ("00-meta", "vault-config.json"):
        raise TransparencyError("invalid_log_path")
    if parts[-1].casefold().endswith(".md"):
        raise TransparencyError("invalid_log_path")
    if _sensitive("/".join(parts)):
        raise TransparencyError("invalid_log_path")
    return parts


def _inside(root: Path, parts: tuple, *, create_parents: bool = False) -> Path:
    """Vault-relative path with no symlink or reparse component traversed."""
    current = root
    for depth, part in enumerate(parts):
        current = current / part
        try:
            info = current.lstat()
        except FileNotFoundError:
            if create_parents and depth < len(parts) - 1:
                current.mkdir()
                continue
            return root.joinpath(*parts)
        except OSError:
            raise TransparencyError("invalid_or_unreadable_input") from None
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & getattr(
                stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400):
            raise TransparencyError("unsafe_path")
        if depth < len(parts) - 1 and not stat.S_ISDIR(info.st_mode):
            raise TransparencyError("unsafe_path")
    return current


def _read_regular(path: Path, limit: int) -> bytes:
    try:
        info = path.lstat()
    except OSError:
        raise TransparencyError("input_not_found") from None
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or getattr(info, "st_file_attributes", 0) & getattr(
                stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)):
        raise TransparencyError("unsafe_file")
    if info.st_size > limit:
        raise TransparencyError("input_too_large")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        with os.fdopen(os.open(path, flags), "rb") as stream:
            data = stream.read(limit + 1)
    except OSError:
        raise TransparencyError("invalid_or_unreadable_input") from None
    if len(data) > limit:
        raise TransparencyError("input_too_large")
    return data


def _write_new(path: Path, data: bytes, *, force: bool = False) -> None:
    if _sensitive(str(path)):
        raise TransparencyError("invalid_or_unwritable_output")
    if not path.parent.is_dir():
        raise TransparencyError("output_parent_not_found")
    try:
        existing = path.lstat()
    except FileNotFoundError:
        existing = None
    except OSError:
        raise TransparencyError("invalid_or_unwritable_output") from None
    if existing is not None and (not stat.S_ISREG(existing.st_mode)
                                  or existing.st_nlink != 1):
        # A hardlink alias would overwrite the file it points at.
        raise TransparencyError("invalid_or_unwritable_output")
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    flags |= os.O_TRUNC if force else os.O_EXCL
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        with os.fdopen(os.open(path, flags, 0o644), "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    except FileExistsError:
        raise TransparencyError("output_exists") from None
    except OSError:
        raise TransparencyError("invalid_or_unwritable_output") from None


# --- the log -----------------------------------------------------------------

def _entry_leaf(entry: dict) -> bytes:
    body = {key: value for key, value in entry.items() if key != "leaf_hash"}
    return leaf_hash(_encode(body))


def _validate_entry(value, index: int) -> dict:
    if not isinstance(value, dict):
        raise TransparencyError("log_malformed")
    fields = set(value)
    if fields != _ENTRY_FIELDS and fields != _ENTRY_FIELDS | {"note"}:
        raise TransparencyError("log_malformed")
    if value["schema"] != ENTRY_SCHEMA:
        raise TransparencyError("log_malformed")
    if type(value["index"]) is not int or value["index"] != index:
        raise TransparencyError("index_mismatch")
    _kind(value["kind"])
    if _subject(value["subject"]) != value["subject"]:
        raise TransparencyError("log_malformed")
    _hash_hex(value["content_sha256"], "log_malformed")
    if _timestamp(value["timestamp"]) != value["timestamp"]:
        raise TransparencyError("log_malformed")
    if "note" in value and _note(value["note"]) is None:
        raise TransparencyError("log_malformed")
    if _sensitive(value["subject"]) or (
            "note" in value and _sensitive(value["note"])):
        raise TransparencyError("log_malformed")
    _hash_hex(value["leaf_hash"], "log_malformed")
    if not hmac.compare_digest(_entry_leaf(value).hex(), value["leaf_hash"]):
        raise TransparencyError("entry_hash_mismatch")
    return value


def read_log(vault, log: str = DEFAULT_LOG) -> list:
    """Validated entries of the vault log; a missing log is an empty tree."""
    root = _vault_root(vault)
    parts = _log_parts(log)
    if _closed(root, parts):
        raise TransparencyError("invalid_log_path")
    path = _inside(root, parts)
    if not path.exists():
        return []
    data = _read_regular(path, MAX_LOG_BYTES)
    if not data:
        return []
    if not data.endswith(b"\n"):
        raise TransparencyError("log_malformed")
    lines = data[:-1].split(b"\n")
    if len(lines) > MAX_ENTRIES:
        raise TransparencyError("log_too_large")
    entries = []
    for index, line in enumerate(lines):
        if not line or len(line) > MAX_LINE_BYTES:
            raise TransparencyError("log_malformed")
        entries.append(_validate_entry(_decode(line), index))
    return entries


def _leaf_hashes(entries) -> list:
    return [bytes.fromhex(entry["leaf_hash"]) for entry in entries]


def append_entry(vault, *, kind, subject, content_sha256, timestamp=None,
                 note=None, log: str = DEFAULT_LOG) -> dict:
    """Append one caller-declared entry; a malformed log is never extended."""
    entries = read_log(vault, log)
    if len(entries) >= MAX_ENTRIES:
        raise TransparencyError("log_too_large")
    subject = _subject(subject)
    if _sensitive(subject):
        raise TransparencyError("subject_contains_secret")
    entry = {
        "schema": ENTRY_SCHEMA,
        "index": len(entries),
        "kind": _kind(kind),
        "subject": subject,
        "content_sha256": _hash_hex(content_sha256, "invalid_content_sha256"),
        "timestamp": _timestamp(timestamp),
    }
    checked_note = _note(note)
    if checked_note is not None:
        if _sensitive(checked_note):
            raise TransparencyError("note_contains_secret")
        entry["note"] = checked_note
    entry["leaf_hash"] = _entry_leaf(entry).hex()
    line = _encode(entry) + b"\n"
    if len(line) > MAX_LINE_BYTES:
        raise TransparencyError("entry_too_large")
    root = _vault_root(vault)
    path = _inside(root, _log_parts(log), create_parents=True)
    flags = (os.O_WRONLY | os.O_APPEND | os.O_CREAT
             | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0))
    try:
        with os.fdopen(os.open(path, flags, 0o644), "ab") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise TransparencyError("unsafe_file")
            if info.st_size + len(line) > MAX_LOG_BYTES:
                raise TransparencyError("log_too_large")
            stream.write(line)
            stream.flush()
            os.fsync(stream.fileno())
    except TransparencyError:
        raise
    except OSError:
        raise TransparencyError("invalid_or_unwritable_output") from None
    entries.append(entry)
    return {
        "schema": APPEND_SCHEMA,
        "ok": True,
        "log": "/".join(_log_parts(log)),
        "entry": entry,
        "tree_size": len(entries),
        "root_hash": merkle_root(_leaf_hashes(entries)).hex(),
        "note": _BOUNDARY,
    }


def log_root(vault, log: str = DEFAULT_LOG) -> dict:
    root = _vault_root(vault)
    entries = read_log(vault, log)
    return {
        "schema": ROOT_SCHEMA,
        "ok": True,
        "log": "/".join(_log_parts(log)),
        "log_exists": _inside(root, _log_parts(log)).exists(),
        "tree_size": len(entries),
        "root_hash": merkle_root(_leaf_hashes(entries)).hex(),
    }


# --- checkpoint --------------------------------------------------------------

def checkpoint_text(origin: str, tree_size: int, root_hash: bytes) -> str:
    """Signed-tree-head text: origin, tree size, base64 root, one per line."""
    if tree_size < 0 or len(root_hash) != 32:
        raise TransparencyError("invalid_checkpoint")
    return "%s\n%d\n%s\n" % (
        _origin(origin), tree_size, base64.b64encode(root_hash).decode("ascii"))


def parse_checkpoint(text: str) -> dict:
    if not isinstance(text, str) or len(text) > 4096:
        raise TransparencyError("invalid_checkpoint")
    lines = text.split("\n")
    if len(lines) != 4 or lines[3] != "":
        raise TransparencyError("invalid_checkpoint")
    origin = _origin(lines[0])
    if not re.fullmatch(r"0|[1-9][0-9]{0,9}", lines[1]):
        raise TransparencyError("invalid_checkpoint")
    try:
        root_hash = base64.b64decode(lines[2], validate=True)
    except ValueError:
        raise TransparencyError("invalid_checkpoint") from None
    if len(root_hash) != 32 or base64.b64encode(root_hash).decode("ascii") != lines[2]:
        raise TransparencyError("invalid_checkpoint")
    return {"origin": origin, "tree_size": int(lines[1]),
            "root_hash": root_hash.hex()}


# --- in-toto Statement in a DSSE envelope ------------------------------------

def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE pre-auth-encoding: the bytes an external signer signs."""
    return b"DSSEv1 %d %s %d %s" % (
        len(payload_type.encode("utf-8")), payload_type.encode("utf-8"),
        len(payload), payload)


def _b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64decode(value, code: str, limit: int) -> bytes:
    if not isinstance(value, str) or len(value) > 4 * ((limit + 2) // 3) + 4:
        raise TransparencyError(code)
    try:
        data = base64.b64decode(value, validate=True)
    except ValueError:
        raise TransparencyError(code) from None
    if len(data) > limit or _b64encode(data) != value:
        raise TransparencyError(code)
    return data


def _read_key(path) -> bytes:
    data = _read_regular(Path(path), MAX_KEY_BYTES + 2)
    if data.endswith(b"\r\n"):
        data = data[:-2]
    elif data.endswith(b"\n"):
        data = data[:-1]
    if not MIN_KEY_BYTES <= len(data) <= MAX_KEY_BYTES:
        raise TransparencyError("invalid_key_file")
    return data


_CREDENTIAL_KEY = re.compile(
    r"(?:password|passwd|access[_-]?token|refresh[_-]?token|client[_-]?secret|"
    r"authorization|[a-z0-9_]*api[_-]?key|secret|token|credential|"
    r"비밀\s?번호|비번|패스워드|인증\s?키|액세스\s?키|api\s?키|"
    r"암호|토큰|시크릿)\Z",
    re.IGNORECASE)


def _labelled_secret(value) -> bool:
    """A credential-labelled key with any non-empty value, nested or not.

    The shared filter covers labelled scalars; a labelled list or object
    still embeds the credential in a shared envelope.
    """
    if isinstance(value, dict):
        for key, child in value.items():
            if isinstance(key, str) and _has_control(key):
                return True
            if isinstance(key, str):
                normalized = _filter_normalized(key).strip()
                if (_CREDENTIAL_KEY.fullmatch(normalized)
                        and child not in (None, "", [], {}, ())):
                    return True
            if _labelled_secret(child):
                return True
    elif isinstance(value, (list, tuple)):
        return any(_labelled_secret(item) for item in value)
    elif isinstance(value, str):
        return _has_control(value)
    return False


def build_envelope(subject_name: str, subject_sha256: str, predicate: dict,
                   predicate_type: str = DEFAULT_PREDICATE_TYPE) -> tuple:
    """An unsigned DSSE envelope and its in-toto Statement."""
    if (not isinstance(subject_name, str) or not subject_name
            or len(subject_name) > MAX_SUBJECT_CHARS
            or _has_control(subject_name) or _sensitive(subject_name)):
        raise TransparencyError("invalid_subject_name")
    if (not isinstance(predicate_type, str) or not predicate_type
            or len(predicate_type) > 512
            or any(ord(c) < 33 or unicodedata.category(c) == "Zs"
                   for c in predicate_type)
            or _has_control(predicate_type)
            or _sensitive(predicate_type)):
        raise TransparencyError("invalid_predicate_type")
    if not isinstance(predicate, dict):
        raise TransparencyError("invalid_predicate")
    try:
        sensitive = _sensitive(predicate)
    except ValueError:
        raise TransparencyError("invalid_predicate") from None
    if sensitive or _labelled_secret(predicate):
        raise TransparencyError("invalid_predicate")
    statement = {
        "_type": STATEMENT_TYPE,
        "subject": [{"name": subject_name,
                     "digest": {"sha256": _hash_hex(subject_sha256,
                                                     "invalid_content_sha256")}}],
        "predicateType": predicate_type,
        "predicate": predicate,
    }
    payload = _encode(statement)
    if len(payload) > MAX_JSON_BYTES:
        raise TransparencyError("statement_too_large")
    envelope = {"payloadType": PAYLOAD_TYPE, "payload": _b64encode(payload),
                "signatures": []}
    return envelope, statement


def _validate_statement(value) -> dict:
    if not isinstance(value, dict) or set(value) != {
            "_type", "subject", "predicateType", "predicate"}:
        raise TransparencyError("invalid_statement")
    if value["_type"] != STATEMENT_TYPE:
        raise TransparencyError("invalid_statement")
    subjects = value["subject"]
    if not isinstance(subjects, list) or not 1 <= len(subjects) <= MAX_SUBJECTS:
        raise TransparencyError("invalid_statement")
    names = [s.get("name") if isinstance(s, dict) else None for s in subjects]
    if any(not isinstance(name, str) for name in names):
        raise TransparencyError("invalid_statement")
    if len(set(names)) != len(names):
        raise TransparencyError("invalid_statement")
    for subject in subjects:
        if not isinstance(subject, dict) or set(subject) != {"name", "digest"}:
            raise TransparencyError("invalid_statement")
        name = subject["name"]
        if (not isinstance(name, str) or not name
                or len(name) > MAX_SUBJECT_CHARS or _has_control(name)
                or _sensitive(name)):
            raise TransparencyError("invalid_statement")
        digest = subject["digest"]
        if not isinstance(digest, dict) or set(digest) != {"sha256"}:
            raise TransparencyError("invalid_statement")
        _hash_hex(digest["sha256"], "invalid_statement")
    if (not isinstance(value["predicateType"], str)
            or not value["predicateType"] or len(value["predicateType"]) > 512
            or any(ord(c) < 33 or unicodedata.category(c) == "Zs"
                   for c in value["predicateType"])
            or _has_control(value["predicateType"])
            or _sensitive(value["predicateType"])):
        raise TransparencyError("invalid_statement")
    if not isinstance(value["predicate"], dict):
        raise TransparencyError("invalid_statement")
    try:
        sensitive = _sensitive(value["predicate"])
    except ValueError:
        raise TransparencyError("invalid_statement") from None
    if sensitive or _labelled_secret(value["predicate"]):
        raise TransparencyError("invalid_statement")
    return value


def parse_envelope(data: bytes) -> tuple:
    """Envelope, statement and payload bytes after strict validation."""
    if len(data) > MAX_ENVELOPE_BYTES:
        raise TransparencyError("envelope_too_large")
    envelope = _decode(data)
    if not isinstance(envelope, dict) or set(envelope) != {
            "payloadType", "payload", "signatures"}:
        raise TransparencyError("invalid_envelope")
    if envelope["payloadType"] != PAYLOAD_TYPE:
        raise TransparencyError("invalid_envelope")
    payload = _b64decode(envelope["payload"], "invalid_envelope", MAX_JSON_BYTES)
    signatures = envelope["signatures"]
    if not isinstance(signatures, list) or len(signatures) > 16:
        raise TransparencyError("invalid_envelope")
    for signature in signatures:
        if not isinstance(signature, dict) or not set(signature) <= {"keyid", "sig"} \
                or "sig" not in signature:
            raise TransparencyError("invalid_envelope")
        if "keyid" in signature:
            try:
                _keyid(signature["keyid"])
            except TransparencyError:
                raise TransparencyError("invalid_envelope") from None
        if not _b64decode(signature["sig"], "invalid_envelope",
                          MAX_SIGNATURE_BYTES):
            raise TransparencyError("invalid_envelope")
    statement = _validate_statement(_decode(payload))
    return envelope, statement, payload


# --- CLI ---------------------------------------------------------------------

class _Parser(argparse.ArgumentParser):
    def error(self, message):
        print(json.dumps({"schema": ERROR_SCHEMA, "ok": False,
                          "error": "invalid_argument"}, sort_keys=True))
        raise SystemExit(2)


def _proof_hex(nodes) -> list:
    return [node.hex() for node in nodes]


def _parse_proof(text, proof_file) -> list:
    values = None
    if proof_file:
        report = _decode(_read_regular(Path(proof_file), MAX_JSON_BYTES))
        if not isinstance(report, dict) or not isinstance(report.get("proof"), list):
            raise TransparencyError("invalid_proof_file")
        values = report["proof"]
    if text is not None:
        values = [] if text == "" else text.split(",")
    if values is None:
        raise TransparencyError("missing_proof")
    if len(values) > 64:
        raise TransparencyError("invalid_proof")
    return [_hash_bytes(value, "invalid_proof") for value in values]


def _proof_report_fields(proof_file) -> dict:
    if not proof_file:
        return {}
    report = _decode(_read_regular(Path(proof_file), MAX_JSON_BYTES))
    return report if isinstance(report, dict) else {}


def _int_field(args_value, report, name):
    if args_value is not None:
        return args_value
    value = report.get(name)
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    raise TransparencyError("missing_argument")


def _hash_field(args_value, report, name):
    if args_value is not None:
        return _hash_bytes(args_value)
    value = report.get(name)
    if isinstance(value, str):
        return _hash_bytes(value)
    raise TransparencyError("missing_argument")


def _cmd_append(args) -> tuple:
    if bool(args.content_sha256) == bool(args.hash_subject):
        raise TransparencyError("missing_argument")
    content_sha256 = args.content_sha256
    if args.hash_subject:
        root = _vault_root(args.vault)
        subject_parts = tuple(_subject(args.subject).split("/"))
        if _closed(root, subject_parts):
            raise TransparencyError("subject_in_closed_zone")
        path = _inside(root, subject_parts)
        content_sha256 = hashlib.sha256(
            _read_regular(path, MAX_FILE_BYTES)).hexdigest()
    return append_entry(args.vault, kind=args.kind, subject=args.subject,
                        content_sha256=content_sha256, timestamp=args.timestamp,
                        note=args.note, log=args.log), 0


def _cmd_prove_inclusion(args) -> tuple:
    entries = read_log(args.vault, args.log)
    hashes = _leaf_hashes(entries)
    if (args.index is None) == (args.leaf_hash is None):
        raise TransparencyError("missing_argument")
    index = args.index
    if index is None:
        wanted = _hash_hex(args.leaf_hash)
        matches = [i for i, entry in enumerate(entries)
                   if entry["leaf_hash"] == wanted]
        if not matches:
            raise TransparencyError("leaf_not_found")
        if len(matches) > 1:
            raise TransparencyError("leaf_ambiguous")
        index = matches[0]
    proof = inclusion_proof(index, hashes)
    return {
        "schema": INCLUSION_SCHEMA, "ok": True, "index": index,
        "tree_size": len(entries), "leaf_hash": hashes[index].hex(),
        "root_hash": merkle_root(hashes).hex(), "proof": _proof_hex(proof),
    }, 0


def _cmd_verify_inclusion(args) -> tuple:
    report = _proof_report_fields(args.proof_file)
    index = _int_field(args.index, report, "index")
    size = _int_field(args.tree_size, report, "tree_size")
    leaf = _hash_field(args.leaf_hash, report, "leaf_hash")
    root = _hash_field(args.root, report, "root_hash")
    proof = _parse_proof(args.proof, args.proof_file)
    ok = verify_inclusion(index, size, leaf, proof, root)
    return {
        "schema": INCLUSION_SCHEMA, "ok": ok, "index": index, "tree_size": size,
        "leaf_hash": leaf.hex(), "root_hash": root.hex(),
        "proof": _proof_hex(proof),
        "reason": "verified" if ok else "proof_does_not_bind_leaf_to_root",
    }, 0 if ok else 1


def _cmd_prove_consistency(args) -> tuple:
    entries = read_log(args.vault, args.log)
    hashes = _leaf_hashes(entries)
    second = len(entries) if args.second_size is None else args.second_size
    if not 0 <= args.first_size <= second <= len(entries):
        raise TransparencyError("index_out_of_range")
    proof = consistency_proof(args.first_size, hashes[:second])
    return {
        "schema": CONSISTENCY_SCHEMA, "ok": True,
        "first_size": args.first_size, "second_size": second,
        "first_root": merkle_root(hashes[:args.first_size]).hex(),
        "second_root": merkle_root(hashes[:second]).hex(),
        "proof": _proof_hex(proof),
    }, 0


def _cmd_verify_consistency(args) -> tuple:
    report = _proof_report_fields(args.proof_file)
    first = _int_field(args.first_size, report, "first_size")
    second = _int_field(args.second_size, report, "second_size")
    first_root = _hash_field(args.first_root, report, "first_root")
    second_root = _hash_field(args.second_root, report, "second_root")
    proof = _parse_proof(args.proof, args.proof_file)
    ok = verify_consistency(first, second, proof, first_root, second_root)
    return {
        "schema": CONSISTENCY_SCHEMA, "ok": ok, "first_size": first,
        "second_size": second, "first_root": first_root.hex(),
        "second_root": second_root.hex(), "proof": _proof_hex(proof),
        "reason": ("verified_empty_prefix_binds_no_root" if ok and first == 0
                   else "verified" if ok else "proof_does_not_bind_roots"),
    }, 0 if ok else 1


def _cmd_checkpoint(args) -> tuple:
    entries = read_log(args.vault, args.log)
    root_hash = merkle_root(_leaf_hashes(entries))
    text = checkpoint_text(args.origin, len(entries), root_hash)
    if args.output:
        _write_new(Path(args.output), text.encode("ascii"), force=args.force)
    return {
        "schema": CHECKPOINT_SCHEMA, "ok": True, "origin": _origin(args.origin),
        "tree_size": len(entries), "root_hash": root_hash.hex(),
        "checkpoint_text": text,
        "output": args.output,
        "note": "store the checkpoint outside the vault; " + _BOUNDARY,
    }, 0


def _cmd_verify(args) -> tuple:
    expected = None
    if args.origin and not args.checkpoint:
        raise TransparencyError("missing_argument")
    if args.checkpoint:
        try:
            text = _read_regular(Path(args.checkpoint), 4096).decode("ascii")
        except UnicodeError:
            raise TransparencyError("invalid_checkpoint") from None
        parsed = parse_checkpoint(text)
        expected = parsed
        if args.origin and _origin(args.origin) != parsed["origin"]:
            return {
                "schema": VERIFY_SCHEMA, "ok": False,
                "reason": "origin_mismatch", "expected": parsed,
                "note": _BOUNDARY,
            }, 1
    if args.expected_root is not None or args.expected_size is not None:
        if args.expected_root is None or args.expected_size is None:
            raise TransparencyError("missing_argument")
        if expected is not None:
            raise TransparencyError("missing_argument")
        expected = {"origin": None, "tree_size": args.expected_size,
                    "root_hash": _hash_hex(args.expected_root)}
    try:
        entries = read_log(args.vault, args.log)
    except TransparencyError as exc:
        return {
            "schema": VERIFY_SCHEMA, "ok": False, "reason": str(exc),
            "expected": expected, "note": _BOUNDARY,
        }, 1
    hashes = _leaf_hashes(entries)
    report = {
        "schema": VERIFY_SCHEMA, "ok": True, "reason": "verified",
        "tree_size": len(entries), "root_hash": merkle_root(hashes).hex(),
        "expected": expected, "note": _BOUNDARY,
    }
    if expected is None:
        report["reason"] = "log_recomputed_no_external_root"
        return report, 0
    if expected["tree_size"] < 0 or expected["tree_size"] > len(entries):
        report.update(ok=False, reason="log_shorter_than_expected")
        return report, 1
    prefix_root = merkle_root(hashes[:expected["tree_size"]]).hex()
    report["prefix_root_hash"] = prefix_root
    if not hmac.compare_digest(prefix_root, expected["root_hash"]):
        report.update(ok=False, reason="root_mismatch_rewrite_detected")
        return report, 1
    return report, 0


def _cmd_wrap(args) -> tuple:
    data = _read_regular(Path(args.subject_file), MAX_FILE_BYTES)
    subject_sha256 = hashlib.sha256(data).hexdigest()
    subject_name = args.subject_name or Path(args.subject_file).name
    predicate = {}
    predicate_type = args.predicate_type
    if args.checkpoint:
        try:
            parsed = parse_checkpoint(data.decode("ascii"))
        except (UnicodeError, TransparencyError):
            raise TransparencyError("invalid_checkpoint") from None
        predicate = {"origin": parsed["origin"],
                     "tree_size": parsed["tree_size"],
                     "root_hash": parsed["root_hash"]}
        predicate_type = predicate_type or CHECKPOINT_PREDICATE_TYPE
    if args.predicate_file:
        loaded = _decode(_read_regular(Path(args.predicate_file), MAX_JSON_BYTES))
        if not isinstance(loaded, dict):
            raise TransparencyError("invalid_predicate")
        predicate = loaded
        if args.predicate_type is None:
            predicate_type = None
    if args.predicate_json is not None:
        loaded = _decode(args.predicate_json.encode("utf-8"))
        if not isinstance(loaded, dict):
            raise TransparencyError("invalid_predicate")
        predicate = loaded
        if args.predicate_type is None:
            predicate_type = None
    envelope, statement = build_envelope(
        subject_name, subject_sha256, predicate,
        predicate_type or DEFAULT_PREDICATE_TYPE)
    payload = base64.b64decode(envelope["payload"])
    pae = dsse_pae(PAYLOAD_TYPE, payload)
    kinds = []
    if args.signature_file:
        raw = _read_regular(Path(args.signature_file), MAX_SIGNATURE_BYTES * 2)
        try:
            text = raw.decode("ascii").strip()
        except UnicodeError:
            raise TransparencyError("invalid_signature_file") from None
        signature = _b64decode(text, "invalid_signature_file", MAX_SIGNATURE_BYTES)
        if not signature:
            raise TransparencyError("invalid_signature_file")
        entry = {"sig": _b64encode(signature)}
        if args.keyid:
            entry["keyid"] = _keyid(args.keyid)
        envelope["signatures"].append(entry)
        kinds.append("external_signature_attached_unverified")
    if args.hmac_key_file:
        key = _read_key(args.hmac_key_file)
        signature = hmac.new(key, pae, hashlib.sha256).digest()
        envelope["signatures"].append(
            {"keyid": _keyid(args.keyid) if args.keyid else "hmac-sha256",
             "sig": _b64encode(signature)})
        kinds.append("hmac_shared_secret")
    if args.pae_output:
        _write_new(Path(args.pae_output), pae, force=args.force)
    if args.output:
        _write_new(Path(args.output), _encode(envelope) + b"\n", force=args.force)
    claim = kinds[0] if len(kinds) == 1 else (
        "multiple_signatures" if kinds else "none_unsigned")
    return {
        "schema": ENVELOPE_SCHEMA, "ok": True, "envelope": envelope,
        "statement": statement, "output": args.output,
        "pae_sha256": hashlib.sha256(pae).hexdigest(),
        "integrity_claim": claim,
        "note": ("an unsigned envelope is not an integrity claim; external "
                 "signatures sign the DSSE PAE bytes and are not verified here"),
    }, 0


def _cmd_verify_envelope(args) -> tuple:
    data = _read_regular(Path(args.envelope), MAX_ENVELOPE_BYTES)
    try:
        envelope, statement, payload = parse_envelope(data)
    except TransparencyError as exc:
        return {
            "schema": ENVELOPE_VERIFY_SCHEMA, "ok": False, "reason": str(exc),
            "checks": [], "integrity_claim": "none_unsigned",
        }, 1
    checks = ["payload_statement_valid"]
    ok = True
    reason = "verified"
    if args.subject_file:
        digest = hashlib.sha256(
            _read_regular(Path(args.subject_file), MAX_FILE_BYTES)).hexdigest()
        name = args.subject_name or Path(args.subject_file).name
        matched = [s for s in statement["subject"] if s["name"] == name]
        checks.append("subject_digest")
        if not matched or not hmac.compare_digest(
                matched[0]["digest"]["sha256"], digest):
            ok, reason = False, "subject_digest_mismatch"
    hmac_verified = False
    if args.hmac_key_file:
        key = _read_key(args.hmac_key_file)
        wanted = args.keyid or "hmac-sha256"
        pae = dsse_pae(PAYLOAD_TYPE, payload)
        expected = hmac.new(key, pae, hashlib.sha256).digest()
        checks.append("hmac_signature")
        for signature in envelope["signatures"]:
            if signature.get("keyid") == wanted and hmac.compare_digest(
                    _b64decode(signature["sig"], "invalid_envelope",
                               MAX_SIGNATURE_BYTES), expected):
                hmac_verified = True
        if not hmac_verified:
            ok, reason = False, "hmac_verification_failed"
    external = len(envelope["signatures"]) - (1 if hmac_verified else 0)
    claim = ("multiple_signatures" if hmac_verified and external > 0 else
             "hmac_shared_secret" if hmac_verified else
             "external_signature_attached_unverified" if envelope["signatures"]
             else "none_unsigned")
    return {
        "schema": ENVELOPE_VERIFY_SCHEMA, "ok": ok, "reason": reason,
        "checks": checks, "statement": statement,
        "signatures": len(envelope["signatures"]),
        "external_signatures_unverified": max(external, 0),
        "integrity_claim": claim,
        "note": ("external signatures are not verified here; an unsigned "
                 "envelope is not an integrity claim"),
    }, 0 if ok else 1


def main(argv=None) -> int:
    parser = _Parser(description="Opt-in local transparency log and DSSE envelope")
    commands = parser.add_subparsers(dest="command", required=True)

    def log_command(name, help_text):
        sub = commands.add_parser(name, help=help_text)
        sub.add_argument("--vault", required=True)
        sub.add_argument("--log", default=DEFAULT_LOG)
        return sub

    append = log_command("append", "append one caller-declared entry")
    append.add_argument("--kind", required=True)
    append.add_argument("--subject", required=True)
    append.add_argument("--content-sha256")
    append.add_argument("--hash-subject", action="store_true",
                        help="hash the subject file inside the vault")
    append.add_argument("--timestamp")
    append.add_argument("--note")

    log_command("root", "report the current tree size and root hash")

    prove = log_command("prove-inclusion", "inclusion proof for one entry")
    prove.add_argument("--index", type=int)
    prove.add_argument("--leaf-hash")

    verify_inc = commands.add_parser("verify-inclusion",
                                     help="verify an inclusion proof")
    verify_inc.add_argument("--index", type=int)
    verify_inc.add_argument("--tree-size", type=int)
    verify_inc.add_argument("--leaf-hash")
    verify_inc.add_argument("--root")
    verify_inc.add_argument("--proof", help="comma-separated hex nodes")
    verify_inc.add_argument("--proof-file")

    prove_con = log_command("prove-consistency", "consistency proof")
    prove_con.add_argument("--first-size", type=int, required=True)
    prove_con.add_argument("--second-size", type=int)

    verify_con = commands.add_parser("verify-consistency",
                                     help="verify a consistency proof")
    verify_con.add_argument("--first-size", type=int)
    verify_con.add_argument("--second-size", type=int)
    verify_con.add_argument("--first-root")
    verify_con.add_argument("--second-root")
    verify_con.add_argument("--proof", help="comma-separated hex nodes")
    verify_con.add_argument("--proof-file")

    checkpoint = log_command("checkpoint", "signable checkpoint text")
    checkpoint.add_argument("--origin", default=DEFAULT_ORIGIN)
    checkpoint.add_argument("--output")
    checkpoint.add_argument("--force", action="store_true")

    verify = log_command("verify", "recompute and compare an external root")
    verify.add_argument("--expected-root")
    verify.add_argument("--expected-size", type=int)
    verify.add_argument("--checkpoint")
    verify.add_argument("--origin")

    wrap = commands.add_parser("wrap", help="in-toto Statement in a DSSE envelope")
    wrap.add_argument("--subject-file", required=True)
    wrap.add_argument("--subject-name")
    wrap.add_argument("--checkpoint", action="store_true",
                      help="subject file is checkpoint text; embed it as predicate")
    wrap.add_argument("--predicate-type")
    wrap.add_argument("--predicate-json")
    wrap.add_argument("--predicate-file")
    wrap.add_argument("--signature-file",
                      help="base64 signature over the DSSE PAE, made externally")
    wrap.add_argument("--keyid")
    wrap.add_argument("--hmac-key-file")
    wrap.add_argument("--pae-output",
                      help="write the PAE bytes for an external signer")
    wrap.add_argument("--output")
    wrap.add_argument("--force", action="store_true")

    verify_env = commands.add_parser("verify-envelope", help="verify a DSSE envelope")
    verify_env.add_argument("--envelope", required=True)
    verify_env.add_argument("--subject-file")
    verify_env.add_argument("--subject-name")
    verify_env.add_argument("--hmac-key-file")
    verify_env.add_argument("--keyid")

    args = parser.parse_args(argv)
    handlers = {
        "append": _cmd_append,
        "root": lambda a: (log_root(a.vault, a.log), 0),
        "prove-inclusion": _cmd_prove_inclusion,
        "verify-inclusion": _cmd_verify_inclusion,
        "prove-consistency": _cmd_prove_consistency,
        "verify-consistency": _cmd_verify_consistency,
        "checkpoint": _cmd_checkpoint,
        "verify": _cmd_verify,
        "wrap": _cmd_wrap,
        "verify-envelope": _cmd_verify_envelope,
    }
    try:
        report, code = handlers[args.command](args)
    except TransparencyError as exc:
        report = {"schema": ERROR_SCHEMA, "ok": False, "error": str(exc)}
        code = 2
    except (OSError, ValueError, RecursionError, OverflowError):
        report = {"schema": ERROR_SCHEMA, "ok": False,
                  "error": "invalid_or_unreadable_input"}
        code = 2
    print(json.dumps(report, ensure_ascii=True, sort_keys=True))
    return code


if __name__ == "__main__":
    sys.exit(main())
