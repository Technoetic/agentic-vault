#!/usr/bin/env python3
"""Deterministic claim-citation link checking for caller-declared atomic facts.

A claim ledger (``agentic-vault/claim-ledger/v1``) is a JSON document the
caller authors and keeps: a list of atomic claims, each with citations to a
vault-relative source note and the exact span (quoted text, or a 1-based
inclusive line range) said to back it, plus the span's SHA-256. This module
checks only that the declared links are real: the source exists inside the
vault and outside every deny zone, the span text is actually present in the
source, and the declared hash matches the span. It never judges whether a
claim semantically follows from its source. That entailment judgment is
deliberately outside this engine: no NLI model, no LLM, no network call and
no external judgment API is used or permitted here; semantic support
assessment belongs to an offline harness or a separate decision component.

Measurement language is adapted, clean-room, from two MIT-licensed research
projects; no upstream code is copied:

- ALCE (princeton-nlp, MIT): citation recall / citation precision vocabulary.
- FActScore (shmsw25, MIT): decomposition into atomic facts and a supported
  atomic-fact rate.

Both are redefined deterministically for this engine, which is a material
deviation from the originals (ALCE and FActScore score semantic support,
usually with a model or human judgment):

- ``citation_recall`` = claims carrying at least one citation / all claims.
- ``citation_precision`` = valid citations / all citations, where a valid
  citation passes every deterministic link check below.
- ``supported_claim_rate`` = supported claims / all claims, where
  "supported" means only "at least one citation link was deterministically
  confirmed" (source present and allowed, span present, hash matching).
  It is not a semantic-support verdict.
- ``source_coverage`` = distinct sources with at least one valid citation /
  eligible vault sources (``.md`` regular files outside deny zones,
  exclude dirs and ``.git``).

Every metric is reported with its numerator and denominator; the value is
``null`` when the denominator is zero.

Span normalization (the only equivalence applied, documented exactly):
Unicode NFC, then every run of Unicode whitespace collapses to one ASCII
space, then leading/trailing space is stripped. Case and punctuation are
preserved. A text span matches when its normalized form is a substring of
the normalized source text. A line-range span extracts those lines joined
by ``"\\n"`` and is normalized the same way. ``span_sha256`` is the SHA-256
of the normalized span encoded as UTF-8; use :func:`span_sha256` to compute
it. Source notes are decoded as UTF-8 (a leading BOM is stripped).

This is an opt-in tool: nothing runs unless a caller invokes it, and no
existing output changes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import unicodedata

from vault_paths import relative_parts, resolve_note_path, zone_matches
from secret_filter import contains_sensitive
from vault_worktrees import WorktreeScope, checked_note_path

LEDGER_SCHEMA = "agentic-vault/claim-ledger/v1"
CHECK_SCHEMA = "agentic-vault/claim-ledger-check/v1"
MEASURE_SCHEMA = "agentic-vault/claim-ledger-measure/v1"

MAX_LEDGER_BYTES = 1024 * 1024
MAX_CLAIMS = 512
MAX_CITATIONS_PER_CLAIM = 32
MAX_TOTAL_CITATIONS = 4096
MAX_CLAIM_TEXT_CHARS = 2000
MAX_SPAN_CHARS = 4000
MAX_SOURCE_CHARS = 1024
MAX_SOURCE_BYTES = 4 * 1024 * 1024
MAX_TOTAL_SOURCE_BYTES = 64 * 1024 * 1024
MAX_ELIGIBLE_TOTAL_BYTES = 256 * 1024 * 1024
MAX_SPAN_SEARCH_CHARS = 128 * 1024 * 1024
MAX_CONFIG_BYTES = 256 * 1024
MAX_VAULT_SOURCES = 20000
MAX_ZONE_ENTRIES = 256
CONFIG_PATH = "00-meta/vault-config.json"

_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
_HASH_RE = re.compile(r"[0-9a-f]{64}\Z")
_WHITESPACE_RUN = re.compile(r"\s+")
_LIMITATIONS = (
    "deterministic_citation_link_check_only",
    "supported_means_link_confirmed_not_semantic_entailment",
    "claim_decomposition_is_caller_declared",
    "source_freshness_is_point_in_time",
    "checksum_is_not_signature",
)


class ClaimLedgerError(ValueError):
    """Fixed error code, deliberately free of input text and source content."""


def _reject(code):
    raise ClaimLedgerError(code)


def normalize_span_text(text: str) -> str:
    """Return the canonical span form: NFC, whitespace runs collapsed, stripped."""
    return _WHITESPACE_RUN.sub(" ", unicodedata.normalize("NFC", text)).strip(" ")


def span_sha256(text: str) -> str:
    """SHA-256 of the normalized span text, the ledger's hash contract."""
    return hashlib.sha256(normalize_span_text(text).encode("utf-8")).hexdigest()


def template_ledger() -> dict:
    """Return an empty claim-ledger frame for a caller to fill in."""
    return {"schema": LEDGER_SCHEMA, "claims": []}


# --- Ledger parsing and structural validation (fail closed) -----------------

def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            _reject("duplicate_json_key")
        result[key] = value
    return result


def _constant(_value):
    _reject("non_finite_json")


def _float(value):
    result = float(value)
    if not math.isfinite(result):
        _reject("non_finite_json")
    return result


def _decode_json(raw: bytes, code: str):
    try:
        return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_object,
                          parse_constant=_constant, parse_float=_float)
    except ClaimLedgerError:
        raise
    except (ValueError, UnicodeError, RecursionError):
        _reject(code)


def load_ledger_bytes(raw: bytes) -> dict:
    """Parse and structurally validate ledger JSON bytes (size-bounded)."""
    if type(raw) is not bytes:
        _reject("invalid_ledger")
    if len(raw) > MAX_LEDGER_BYTES:
        _reject("ledger_too_large")
    ledger = _decode_json(raw, "invalid_ledger_json")
    validate_ledger(ledger)
    return ledger


def _clean_text(value, ceiling, *, nonempty=True):
    if type(value) is not str or len(value) > ceiling:
        return False
    if nonempty and not value.strip():
        return False
    return not any(
        (ord(char) < 32 and char not in "\n\t")
        or 0xD800 <= ord(char) <= 0xDFFF
        or char in "\u2028\u2029"
        or ord(char) in (0x115F, 0x1160, 0x3164, 0xFFA0,
                         0x180B, 0x180C, 0x180D, 0x180F,
                         0x17B4, 0x17B5, 0x2065)
        or 0xFE00 <= ord(char) <= 0xFE0F
        or 0xFFF0 <= ord(char) <= 0xFFF8
        or 0xE0000 <= ord(char) <= 0xE0FFF
        or unicodedata.category(char) in ("Cc", "Cf", "Cs")
        for char in value
    )


def _validate_span(span) -> None:
    if span is None:
        return  # A missing span is a finding, not a structural error.
    if type(span) is str:
        if not _clean_text(span, MAX_SPAN_CHARS) or not normalize_span_text(span):
            _reject("invalid_span")
        return
    if type(span) is dict:
        if set(span) != {"start_line", "end_line"}:
            _reject("invalid_span")
        start, end = span["start_line"], span["end_line"]
        if (type(start) is not int or type(end) is not int
                or not 1 <= start <= end <= 2**31 - 1):
            _reject("invalid_span")
        return
    _reject("invalid_span")


def validate_ledger(ledger) -> None:
    """Reject structurally invalid ledgers; link failures are findings instead.

    Duplicate claim ids, citation-less claims, missing spans and broken
    source links are reported by :func:`check_claim_ledger`, not raised
    here, so they can be measured. Unknown keys, bad types and exceeded
    caps raise :class:`ClaimLedgerError` with a fixed code.
    """
    if type(ledger) is not dict or set(ledger) != {"schema", "claims"}:
        _reject("invalid_ledger")
    if ledger["schema"] != LEDGER_SCHEMA:
        _reject("invalid_ledger_schema")
    claims = ledger["claims"]
    if type(claims) is not list:
        _reject("invalid_ledger")
    if len(claims) > MAX_CLAIMS:
        _reject("too_many_claims")
    total_citations = 0
    for claim in claims:
        if type(claim) is not dict or not {"id", "text"} <= set(claim) \
                or not set(claim) <= {"id", "text", "citations"}:
            _reject("invalid_claim")
        if (type(claim["id"]) is not str or not _ID_RE.fullmatch(claim["id"])
                or contains_sensitive(claim["id"])):
            _reject("invalid_claim_id")
        if not _clean_text(claim["text"], MAX_CLAIM_TEXT_CHARS):
            _reject("invalid_claim_text")
        citations = claim.get("citations", [])
        if type(citations) is not list:
            _reject("invalid_citations")
        if len(citations) > MAX_CITATIONS_PER_CLAIM:
            _reject("too_many_citations")
        total_citations += len(citations)
        if total_citations > MAX_TOTAL_CITATIONS:
            _reject("too_many_citations")
        for citation in citations:
            if type(citation) is not dict or "source" not in citation \
                    or not set(citation) <= {"source", "span", "span_sha256", "source_role"}:
                _reject("invalid_citation")
            if not _clean_text(citation["source"], MAX_SOURCE_CHARS):
                _reject("invalid_citation_source")
            if "source_role" in citation:
                role = citation["source_role"]
                if type(role) is not str or role not in ("raw_input", "distilled_note", "verified_artifact"):
                    _reject("invalid_source_role")
            _validate_span(citation.get("span"))
            digest = citation.get("span_sha256")
            if digest is not None and type(digest) is not str:
                _reject("invalid_span_sha256")


# --- Vault access ------------------------------------------------------------

def _vault_zones(vault: Path):
    """Return (deny_zones, exclude_dirs) from the vault config, fail closed.

    A vault without a config is an error, never a vault without zones:
    deleting the config must not open the gate. ``.git`` is always denied
    and the reserved runtime folder is always excluded.
    """
    try:
        config_path = resolve_note_path(vault, CONFIG_PATH, (".git",))
    except (ValueError, OSError):
        _reject("invalid_vault")
    zones = {".git"}
    exclude = {"00-meta/.agentic-vault/runtime"}
    try:
        metadata = config_path.lstat()
    except FileNotFoundError:
        _reject("vault_config_missing")
    except OSError:
        _reject("invalid_vault_config")
    if (not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
            or metadata.st_size > MAX_CONFIG_BYTES):
        _reject("invalid_vault_config")
    try:
        with config_path.open("rb") as stream:
            raw = stream.read(MAX_CONFIG_BYTES + 1)
    except OSError:
        _reject("invalid_vault_config")
    if len(raw) > MAX_CONFIG_BYTES:
        _reject("invalid_vault_config")
    config = _decode_json(raw, "invalid_vault_config")
    if type(config) is not dict:
        _reject("invalid_vault_config")
    # Merge the engine defaults exactly like recall: deleting the
    # deny_zones/exclude_dirs keys must not open the default zones.
    from vault_healthcheck import HealthcheckError, validate_config
    try:
        config = validate_config(config)
    except HealthcheckError:
        _reject("invalid_vault_config")
    for key, sink in (("deny_zones", zones), ("exclude_dirs", exclude)):
        entries = config.get(key, [])
        if type(entries) is not list or len(entries) > MAX_ZONE_ENTRIES:
            _reject("invalid_vault_config")
        for entry in entries:
            try:
                relative_parts(entry, key)
            except ValueError:
                _reject("invalid_vault_config")
            sink.add(entry)
    return tuple(sorted(zones)), tuple(sorted(exclude))


def _eligible_source_count(root: Path, deny_zones, exclude_dirs) -> int:
    """Count eligible ``.md`` sources: regular files outside every zone."""
    rules = deny_zones + exclude_dirs
    count = 0

    def _fail(_error):
        _reject("vault_unreadable")

    scope = WorktreeScope(root)
    total_read = 0
    items_seen = 0
    for current, dirnames, filenames in os.walk(root, onerror=_fail):
        items_seen += len(dirnames) + len(filenames)
        if items_seen > MAX_VAULT_SOURCES:
            _reject("vault_too_large")
        current_path = Path(current)
        kept = []
        for name in sorted(dirnames):
            child = current_path / name
            rel_parts = child.relative_to(root).parts
            if child.is_symlink() or any(zone_matches(rel_parts, rule) for rule in rules):
                continue
            if scope.denied(rel_parts, rules):
                continue
            if scope.linked(child) or scope.registered(child):
                # A linked copy is not the vault's own source.
                continue
            kept.append(name)
        dirnames[:] = kept
        for name in sorted(filenames):
            if not name.casefold().endswith(".md"):
                continue
            child = current_path / name
            rel_parts = child.relative_to(root).parts
            if any(zone_matches(rel_parts, rule) for rule in rules):
                continue
            if scope.denied(rel_parts, rules):
                continue
            try:
                metadata = child.lstat()
            except OSError:
                _reject("vault_unreadable")
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                continue
            if metadata.st_size > MAX_SOURCE_BYTES:
                continue
            rel = "/".join(rel_parts)
            if "\\" in rel or len(rel) > MAX_SOURCE_CHARS:
                continue
            if any(unicodedata.category(char) in ("Cc", "Cf", "Cs")
                   or char in "\u2028\u2029"
                   or ord(char) in (0x115F, 0x1160, 0x3164, 0xFFA0,
                                    0x180B, 0x180C, 0x180D, 0x180F,
                                    0x17B4, 0x17B5, 0x2065)
                   or 0xFE00 <= ord(char) <= 0xFE0F
                   or 0xFFF0 <= ord(char) <= 0xFFF8
                   or 0xE0000 <= ord(char) <= 0xE0FFF
                   for char in rel):
                continue
            try:
                relative_parts(rel, "source")
            except ValueError:
                continue
            if contains_sensitive(rel):
                continue
            total_read += metadata.st_size
            if total_read > MAX_ELIGIBLE_TOTAL_BYTES:
                _reject("vault_too_large")
            try:
                with child.open("rb") as stream:
                    stream.read(MAX_SOURCE_BYTES + 1).decode("utf-8-sig")
            except (OSError, UnicodeError):
                continue
            count += 1
            if count > MAX_VAULT_SOURCES:
                _reject("vault_too_large")
    return count


class _SourceCache:
    """Read each cited source once; never read a closed or escaping path.

    Deny zones, excluded directories, the reserved runtime folder and
    linked-worktree copies are all closed, matching what recall and the
    eligible-source count treat as visible. Normalized text is cached with
    the source so repeated citations do not re-normalize it, and the total
    bytes read across distinct sources is bounded.
    """

    def __init__(self, vault: Path, deny_zones, exclude_dirs):
        self._vault = vault
        self._deny_zones = deny_zones
        self._exclude_dirs = exclude_dirs
        self._scope = WorktreeScope(vault)
        self._cache = {}
        self._bytes_read = 0
        self._search_chars = 0

    def charge_search(self, chars: int) -> bool:
        self._search_chars += chars
        return self._search_chars <= MAX_SPAN_SEARCH_CHARS

    def read(self, source: str):
        """Return (text, None) or (None, error_code) for one declared source."""
        if source in self._cache:
            return self._cache[source]
        result = self._read(source)
        self._cache[source] = result
        return result

    def _read(self, source: str):
        if "\\" in source or not source.casefold().endswith(".md"):
            return None, "invalid_source_path"
        if contains_sensitive(source):
            return None, "invalid_source_path"
        try:
            parts = relative_parts(source, "source")
        except ValueError:
            return None, "unsafe_source_path"
        if any(zone_matches(parts, zone) for zone in self._deny_zones):
            return None, "denied_source"
        if any(zone_matches(parts, zone) for zone in self._exclude_dirs):
            return None, "excluded_source"
        if self._scope.denied(parts, self._deny_zones):
            return None, "denied_source"
        if self._scope.denied(parts, self._exclude_dirs):
            return None, "excluded_source"
        if self._scope.inside(parts):
            return None, "excluded_source"
        try:
            resolved = checked_note_path(
                self._vault, source, (*self._deny_zones, *self._exclude_dirs))
        except ValueError as exc:
            if "denied zone" in str(exc):
                return None, "denied_source"
            return None, "unsafe_source_path"
        except OSError:
            return None, "invalid_vault"
        try:
            metadata = resolved.lstat()
        except FileNotFoundError:
            return None, "source_missing"
        except OSError:
            return None, "source_unreadable_or_unsafe"
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            # A hardlink can alias a denied or outside file.
            return None, "source_unreadable_or_unsafe"
        if metadata.st_size > MAX_SOURCE_BYTES:
            return None, "source_too_large"
        if self._bytes_read + metadata.st_size > MAX_TOTAL_SOURCE_BYTES:
            return None, "source_budget_exceeded"
        try:
            with resolved.open("rb") as stream:
                raw = stream.read(MAX_SOURCE_BYTES + 1)
        except OSError:
            return None, "source_unreadable_or_unsafe"
        if len(raw) > MAX_SOURCE_BYTES:
            return None, "source_too_large"
        self._bytes_read += len(raw)
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeError:
            return None, "source_not_utf8"
        canonical = resolved.relative_to(
            Path(self._vault).resolve(strict=True)).as_posix()
        lines = text.splitlines()
        from array import array
        prefix = array("q", [0])
        for line in lines:
            prefix.append(prefix[-1] + len(line) + 1)
        return (text, normalize_span_text(text), canonical, lines, prefix), None


# --- Checking and measurement ------------------------------------------------

def _metric(numerator: int, denominator: int) -> dict:
    return {
        "value": numerator / denominator if denominator else None,
        "numerator": numerator,
        "denominator": denominator,
    }


def _is_raw_input_citation(citation: dict, canonical: str | None) -> bool:
    if citation.get("source_role") == "raw_input":
        return True
    target = canonical if canonical is not None else str(citation.get("source", ""))
    parts = [
        unicodedata.normalize("NFC", p).casefold()
        for p in target.replace("\\", "/").split("/")
        if p and p != "."
    ]
    return bool(parts and parts[0] == "10-inbox")


def _check_citation(citation, cache: _SourceCache, *, require_distilled_sources: bool = False):
    """Return (valid, [error codes], canonical source or None)."""
    errors = []
    source = citation["source"]
    loaded, source_error = cache.read(source)
    text = loaded[0] if loaded is not None else None
    normalized = loaded[1] if loaded is not None else None
    if source_error is not None:
        errors.append(source_error)
    span = citation.get("span")
    digest = citation.get("span_sha256")
    span_text = None
    if span is None:
        errors.append("missing_span")
    elif text is not None:
        if type(span) is str:
            span_text = span
            if not cache.charge_search(len(normalized)):
                errors.append("span_search_budget_exceeded")
            elif normalize_span_text(span) not in normalized:
                errors.append("span_not_found")
        else:
            lines = loaded[3]
            if span["end_line"] > len(lines):
                errors.append("span_line_range_out_of_bounds")
            else:
                prefix = loaded[4]
                span_chars = prefix[span["end_line"]] - prefix[span["start_line"] - 1] - 1
                if span_chars > MAX_SPAN_CHARS:
                    errors.append("span_too_large")
                else:
                    span_text = "\n".join(
                        lines[span["start_line"] - 1:span["end_line"]])
                    if not normalize_span_text(span_text):
                        errors.append("span_not_found")
    elif type(span) is str:
        span_text = span
    if digest is None:
        errors.append("missing_span_sha256")
    elif not _HASH_RE.fullmatch(digest):
        errors.append("invalid_span_sha256")
    elif span_text is not None and digest != span_sha256(span_text):
        errors.append("span_sha256_mismatch")
    canonical = loaded[2] if loaded is not None else None
    if require_distilled_sources and _is_raw_input_citation(citation, canonical):
        errors.append("raw_input_citation")
    return not errors, errors, canonical


def check_claim_ledger(ledger, vault, *, require_distilled_sources: bool = False) -> dict:
    """Check every declared citation link against the vault, deterministically.

    Raises :class:`ClaimLedgerError` for a structurally invalid ledger or an
    unreadable vault; broken links are findings in the returned report.
    Neither input is mutated, and claim/span text is never echoed back.
    """
    if type(require_distilled_sources) is not bool:
        _reject("invalid_options")
    validate_ledger(ledger)
    if isinstance(vault, (str, os.PathLike)):
        vault = Path(vault)
    if not isinstance(vault, Path):
        _reject("invalid_vault")
    try:
        root = vault.resolve(strict=True)
    except (OSError, RuntimeError):
        _reject("invalid_vault")
    if not root.is_dir() or vault.is_symlink():
        _reject("invalid_vault")
    deny_zones, exclude_dirs = _vault_zones(vault)
    eligible_sources = _eligible_source_count(root, deny_zones, exclude_dirs)
    cache = _SourceCache(vault, deny_zones, exclude_dirs)

    claims = ledger["claims"]
    id_counts = {}
    for claim in claims:
        id_counts[claim["id"]] = id_counts.get(claim["id"], 0) + 1
    duplicated = {claim_id for claim_id, n in id_counts.items() if n > 1}

    findings = []
    claim_rows = []
    citation_rows = []
    claims_with_citation = 0
    supported_claims = 0
    total_citations = 0
    valid_citations = 0
    valid_sources = set()

    if not claims:
        findings.append({"code": "empty_ledger"})
    for claim_index, claim in enumerate(claims):
        claim_errors = []
        if claim["id"] in duplicated:
            claim_errors.append("duplicate_claim_id")
            findings.append({"code": "duplicate_claim_id", "claim_id": claim["id"],
                             "claim_index": claim_index})
        citations = claim.get("citations", [])
        if citations:
            claims_with_citation += 1
        else:
            claim_errors.append("missing_citation")
            findings.append({"code": "missing_citation", "claim_id": claim["id"],
                             "claim_index": claim_index})
        valid_for_claim = 0
        for citation_index, citation in enumerate(citations):
            total_citations += 1
            valid, errors, canonical = _check_citation(
                citation, cache,
                require_distilled_sources=require_distilled_sources,
            )
            if valid:
                valid_citations += 1
                valid_for_claim += 1
                valid_sources.add(canonical)
            shown_source = ("[redacted]" if contains_sensitive(citation["source"])
                            else citation["source"])
            for code in errors:
                findings.append({"code": code, "claim_id": claim["id"],
                                 "claim_index": claim_index,
                                 "citation_index": citation_index,
                                 "source": shown_source})
            citation_rows.append({
                "claim_id": claim["id"],
                "claim_index": claim_index,
                "citation_index": citation_index,
                "source": shown_source,
                "valid": valid,
                "errors": errors,
            })
        # A duplicated id makes claim identity ambiguous, so neither copy
        # counts as supported even when its links are intact.
        supported = valid_for_claim > 0 and claim["id"] not in duplicated
        if supported:
            supported_claims += 1
        claim_rows.append({
            "id": claim["id"],
            "claim_index": claim_index,
            "supported": supported,
            "citation_count": len(citations),
            "valid_citation_count": valid_for_claim,
            "errors": claim_errors,
        })

    metrics = {
        "citation_recall": _metric(claims_with_citation, len(claims)),
        "citation_precision": _metric(valid_citations, total_citations),
        "supported_claim_rate": _metric(supported_claims, len(claims)),
        "source_coverage": _metric(len(valid_sources), eligible_sources),
    }
    if require_distilled_sources:
        valid_distilled = sum(
            1 for row in citation_rows
            if row["valid"] and "raw_input_citation" not in row["errors"]
        )
        metrics["distilled_citation_rate"] = _metric(
            valid_distilled, total_citations
        )
    return {
        "schema": CHECK_SCHEMA,
        "ledger_schema": LEDGER_SCHEMA,
        "ok": not findings,
        "claim_count": len(claims),
        "citation_count": total_citations,
        "valid_citation_count": valid_citations,
        "supported_claim_count": supported_claims,
        "eligible_source_count": eligible_sources,
        "metrics": metrics,
        "claims": claim_rows,
        "citations": citation_rows,
        "errors": findings,
        "limitations": list(_LIMITATIONS),
    }


def measure_claim_ledger(ledger, vault, *, require_distilled_sources: bool = False) -> dict:
    """Return only the metrics summary of :func:`check_claim_ledger`."""
    report = check_claim_ledger(
        ledger, vault, require_distilled_sources=require_distilled_sources
    )
    error_counts = {}
    for finding in report["errors"]:
        error_counts[finding["code"]] = error_counts.get(finding["code"], 0) + 1
    return {
        "schema": MEASURE_SCHEMA,
        "ledger_schema": LEDGER_SCHEMA,
        "ok": report["ok"],
        "claim_count": report["claim_count"],
        "citation_count": report["citation_count"],
        "valid_citation_count": report["valid_citation_count"],
        "supported_claim_count": report["supported_claim_count"],
        "eligible_source_count": report["eligible_source_count"],
        "metrics": report["metrics"],
        "error_counts": dict(sorted(error_counts.items())),
        "limitations": list(_LIMITATIONS),
    }


# --- CLI ----------------------------------------------------------------------

class _SafeArgumentParser(argparse.ArgumentParser):
    def error(self, _message):
        self.exit(2, "error: invalid claim ledger arguments\n")


def _read_argument_bytes(value: str, ceiling: int) -> bytes:
    """Bounded file or stdin input shared by the ledger and citation review."""
    if value == "-":
        raw = sys.stdin.buffer.read(ceiling + 1)
    else:
        try:
            metadata = Path(value).lstat()
        except OSError:
            _reject("ledger_unreadable")
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            _reject("ledger_unreadable")
        try:
            flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
            flags |= getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
            with os.fdopen(os.open(value, flags), "rb") as handle:
                raw = handle.read(ceiling + 1)
        except OSError:
            _reject("ledger_unreadable")
    return raw


def _read_ledger_argument(value: str) -> dict:
    return load_ledger_bytes(_read_argument_bytes(value, MAX_LEDGER_BYTES))


def main(argv=None) -> int:
    parser = _SafeArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (
        ("check", "check every citation link and report findings as JSON"),
        ("measure", "report citation metrics only, for the same inputs"),
    ):
        sub = commands.add_parser(name, help=help_text)
        sub.add_argument("--vault", required=True)
        sub.add_argument("--ledger", required=True,
                         help="ledger JSON path, or - to read stdin")
        sub.add_argument("--require-distilled-sources", action="store_true",
                         help="opt-in check rejecting citations to unrefined 10-inbox/ or raw_input sources")
    commands.add_parser("template", help="print an empty claim-ledger frame")
    args = parser.parse_args(argv)
    try:
        if args.command == "template":
            result = template_ledger()
            print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
            return 0
        ledger = _read_ledger_argument(args.ledger)
        if args.command == "check":
            result = check_claim_ledger(
                ledger, Path(args.vault),
                require_distilled_sources=args.require_distilled_sources,
            )
        else:
            result = measure_claim_ledger(
                ledger, Path(args.vault),
                require_distilled_sources=args.require_distilled_sources,
            )
    except ClaimLedgerError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True))
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True,
                     allow_nan=False))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
