"""The one shared secret filter for local redaction and validation.

Every local consumer (the egress and lint scans, the local evidence
preparation, the session hook output masking) applies SENSITIVE below, so
no consumer can use a narrower copy. The filter logic is unchanged from
the module it was extracted from; only the external judgment API client
that used to live beside it was removed. Also owns DecisionError, the
allowlisted operational error code shared by the filter's callers.
"""
from __future__ import annotations

import re
import unicodedata


MAX_BODY_BYTES = 64 * 1024
MAX_INPUT_NODES = 8192
MAX_INPUT_DEPTH = 64

# Known credential shapes. Detection is best effort, not a guarantee.
# The pattern is the union of the two earlier copies,
# so merging them never let through anything either copy used to reject.
# Callers use only whether search() finds a match. It runs in linear time and
# finds one in the same texts as the v0.31.0 pattern (kept as the oracle in
# tests/test_linear_line_parsers.py), though not always at the same position.
# The JWT and URL branches repeat only single characters, so their memory does
# not grow with a run.
SENSITIVE = re.compile(
    r"apikey_[a-f0-9]{32}_[a-f0-9]{64}|"
    r"\b(?:sk[-_][a-zA-Z0-9_-]{16,}|gh[pousr]_[a-zA-Z0-9]{20,}|"
    r"github_pat_[a-zA-Z0-9_]{20,}|AKIA[A-Z0-9]{16}|(?:ts|tsk|typesafe)[_-][a-zA-Z0-9_-]{16,})\b|"
    # A JWT is tried only where a [a-zA-Z0-9_-] run starts. The lookahead finds
    # an "eyJ" with eight characters after it, at the run start after a word
    # boundary or after a "-"; every such start reaches the same ".".
    r"(?<![a-zA-Z0-9_-])(?=[a-zA-Z0-9_-])"
    r"(?=\beyJ[a-zA-Z0-9_-]{8}|[a-zA-Z0-9_-]*-eyJ[a-zA-Z0-9_-]{8})"
    r"[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}\b|"
    r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----|"
    # Here and for the Korean labels below, an optional quote is taken with the
    # whitespace after it; \s* on both sides of it tried every split of a run.
    r"\b(?:authorization\s*[:=]\s*(?:bearer|basic)\s+\S+|"
    r"(?:[A-Z0-9_]*API[_-]?KEY|access[_-]?token|refresh[_-]?token|client[_-]?secret|"
    r"password|passwd|secret)\s*(?:[\"']\s*)?[:=]\s*[\"']?[^\s\"',;]{4,})|"
    # Earlier form: also matches "bearer" without a space and
    # values that contain quotes, commas or semicolons.
    r"\b(?:authorization\s*:\s*bearer|api[_-]?key\s*[:=]|"
    r"password\s*[:=]|secret\s*[:=])\s*[^\s]{8,}|"
    # Added in 0.15.1 after review: Telegram bot tokens (the bridge's own
    # credential shape), Slack tokens and webhooks, Google API keys,
    # credentials embedded in URLs, and Korean labels followed by an ASCII value.
    r"(?<![0-9])[0-9]{5,12}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])|"
    r"\bxox[abposr]-[A-Za-z0-9-]{10,}|\bxapp-[0-9]-[A-Za-z0-9-]{10,}|"
    r"hooks\.slack\.com/services/[A-Za-z0-9_/-]{20,}|"
    r"\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])|"
    # A URL scheme is tried only where a [a-z0-9+.-] run starts. The lookahead
    # finds a letter at the run start after a word boundary or after a "+", "."
    # or "-"; every such scheme start reaches the same "://".
    r"(?<![a-z0-9+.-])(?=[a-z0-9+.-])(?=\b[a-z]|[a-z0-9+.-]*?[+.-][a-z])"
    r"[a-z0-9+.-]+://[^\s:/?#@]*:[^\s/?#@]+@|"
    r"(?:비밀\s?번호|비번|패스워드|암호|토큰|인증\s?키|액세스\s?키|시크릿|api\s?키)"
    r"\s*(?:[\"']\s*)?[:=]\s*[\"']?(?:(?![\"',;])[\x21-\x7e]){4,}", re.IGNORECASE)
# Whole JSON field names only. A bare "secret" or "token" may be an ordinary
# question label; their existing assignment/text patterns remain in SENSITIVE.
_CREDENTIAL_LABEL = re.compile(
    r"(?:password|passwd|access[_-]?token|refresh[_-]?token|client[_-]?secret|"
    r"authorization|[a-z0-9_]*api[_-]?key|비밀\s?번호|비번|패스워드|"
    r"인증\s?키|액세스\s?키|api\s?키)\Z", re.IGNORECASE)
_HANGUL_FILLERS = frozenset((0x115F, 0x1160, 0x3164, 0xFFA0))


def _normalized(text):
    """Return an inspection-only NFKC copy without known invisible splitters.

    Remove Cf, four Hangul fillers, tags and variation selectors by explicit
    range. Keep other letters, combining marks and unassigned code points;
    the caller's original text and payload bytes are never normalized.
    """
    folded = unicodedata.normalize("NFKC", text)
    return "".join(
        char for char in folded
        if unicodedata.category(char) != "Cf"
        and ord(char) not in _HANGUL_FILLERS
        and not 0xE0000 <= ord(char) <= 0xE007F
        and not 0xFE00 <= ord(char) <= 0xFE0F
        and not 0xE0100 <= ord(char) <= 0xE01EF
    )


def _matches_sensitive(text):
    # The raw text is checked too, so normalization can only add matches.
    # ASCII text is already NFKC and contains no format characters.
    if SENSITIVE.search(text):
        return True
    if text.isascii():
        return False
    normalized = _normalized(text)
    return normalized != text and SENSITIVE.search(normalized) is not None


def contains_sensitive(value, literals=()):
    """Return True when any string in a JSON-like value (object keys included)
    matches SENSITIVE, before or after inspection-only normalization of known
    invisible splitters, or contains one of the non-empty literal strings.

    Credential-labelled nonempty JSON scalars are sensitive even when the label
    and value are separate strings. Cycles, excessive traversal/depth/text and
    unsupported Python objects raise ValueError before encoding or transport.
    Shared containers are allowed, but each occurrence uses the traversal budget.
    """
    literals = tuple(literal for literal in literals if isinstance(literal, str) and literal)
    active = set()
    pending = [(iter(((value, None),)), 0, None)]
    nodes = characters = 0
    while pending:
        iterator, depth, identity = pending[-1]
        try:
            item, label = next(iterator)
        except StopIteration:
            pending.pop()
            if identity is not None:
                active.remove(identity)
            continue
        nodes += 1
        if nodes > MAX_INPUT_NODES or depth > MAX_INPUT_DEPTH:
            raise ValueError("invalid_input")
        kind = type(item)
        if kind is str:
            characters += len(item)
            if characters > MAX_BODY_BYTES:
                raise ValueError("invalid_input")
        elif kind is int and item.bit_length() > MAX_BODY_BYTES * 4:
            # iterencode converts an integer before yielding its chunk. Bound
            # that conversion even if Python's own decimal digit cap is disabled.
            raise ValueError("invalid_input")
        elif kind not in (dict, list, tuple, int, float, bool, type(None)):
            raise ValueError("invalid_input")
        if (isinstance(label, str) and _CREDENTIAL_LABEL.fullmatch(_normalized(label).strip())
                and kind in (str, int, float, bool) and (kind is not str or item.strip())):
            return True
        if kind is str:
            if _matches_sensitive(item) or any(literal in item for literal in literals):
                return True
        elif kind in (dict, list, tuple):
            identity = id(item)
            if identity in active:
                raise ValueError("invalid_input")
            active.add(identity)
            pending.append((_members(item), depth + 1, identity))
    return False


def _members(value):
    """Visit children lazily: a large container never expands the pending stack."""
    if type(value) is dict:
        for key, child in value.items():
            yield key, None
            yield child, key
    else:
        for child in value:
            yield child, None



_CODES = frozenset({"invalid_input", "sensitive_input", "missing_api_key", "authentication",
                    "rate_limit", "timeout", "transport", "malformed_response"})


class DecisionError(Exception):
    """A non-sensitive operational error code."""

    def __init__(self, code):
        self.code = code if isinstance(code, str) and code in _CODES else "transport"
        super().__init__(self.code)
