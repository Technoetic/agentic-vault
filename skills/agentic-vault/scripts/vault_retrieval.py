#!/usr/bin/env python3
"""Optional temporal, BM25/RRF and bounded wikilink source retrieval.

This is a small deterministic adaptation of memory retrieval patterns, not a
paper reproduction. No source or rank confers authority. The caller reviews
claims and decides abstention, unless the caller opts in to the abstention
gate (abstain_margin / abstain_floor), which then decides from the channel
signal and withholds the result set. Derivation-lineage tags and the lineage
gate are likewise opt-in. Default arguments use the unchanged lexical
recall path. Core executes no commands, network calls or model downloads.
An opt-in Hangul syllable-bigram BM25 rank (lexical_ngrams="hangul2") is built
in memory per call; it is never persisted as an index or cache.
"""
from __future__ import annotations

import bisect
import hashlib
import json
import math
import re
import stat
import unicodedata
from collections import Counter, defaultdict
from datetime import datetime, timezone
from functools import partial
from pathlib import Path

import vault_recall as _legacy
import vault_credential_scan as _cred_scan
from vault_hidden_text import sanitize_hidden_text, sanitize_markdown_body
from vault_paths import fold_path_part, relative_parts, resolve_note_path
from vault_worktrees import checked_note_path
import vault_query_expansion as _query_expansion
import vault_lineage as _lineage
from vault_revocation import RevocationError, RevocationPolicy

MAX_EXTERNAL_BYTES = 64 * 1024
MAX_EXTERNAL_CANDIDATES = 50
MAX_METADATA_LINES = 128
MAX_LINKS_PER_NOTE = 128
MAX_GRAPH_PROOFS = 8
MAX_BLAST_RADIUS_ITEMS = 12
MAX_BLAST_RADIUS_HOPS = 2
MIN_SIBLINGS_FOR_SKELETON = 3
MAX_SKELETON_HEADINGS = 6
MAX_SKELETON_CHARS = 200
_SAFE_ROLES = frozenset((
    "decision", "project", "reference", "guide", "concept",
    "journal", "meeting", "pattern", "tool", "person", "organization",
))
_ROLE_PRIORITY = {
    "decision": 0,
    "project": 1,
    "reference": 2,
    "guide": 2,
    "concept": 2,
}
_NON_RENDERING_OPEN = re.compile(
    r"<(?:" + "|".join(_cred_scan.NON_RENDERING_NAMES) + r")\b",
    re.IGNORECASE,
)
_SEMANTIC_HEADER_KEYS = frozenset(("title", "aliases", "tags", "summary"))
RRF_K = 60
LEXICAL_NGRAM_MODES = ("hangul2",)
MAX_NGRAM_QUERY_TERMS = 128
MAX_QUESTION_UNITS = 512  # of backend="auto": 32 terms of 17 syllables each
# Precomposed Hangul syllables U+AC00..U+D7A3. Jamo and other scripts are not split.
_HANGUL_FIRST, _HANGUL_LAST = chr(0xAC00), chr(0xD7A3)
_HANGUL_SEGMENT = re.compile(f"[{_HANGUL_FIRST}-{_HANGUL_LAST}]+|[^{_HANGUL_FIRST}-{_HANGUL_LAST}]+")
# The most common particles. Another one behind a noun of one syllable only costs weight (INSIDE_SHARE).
_PARTICLES = "은|는|이|가|을|를|의|에|로|으로|와|과|도|만|에서|에는|까지|부터|이다|입니다"
# The shares used by backend="auto". The ranking of the measured question sets does
# not change for a title share of 0.25 to 0.5 or a retired share of 0.5 to 0.9. With an
# inside share of 0.2, a whole word in a note of up to three times the average length
# weighs more than any number of longer words that hold it.
TITLE_SHARE = 0.5
HEADING_SHARE = 0.5
INSIDE_SHARE = 0.2
RETIRED_SHARE = 0.8
_ASKED_YEAR = re.compile(r"(?<![^\W_])((?:19|20)\d{2})(?:\s?(학?년)|(?![^\W_]))")
_NOTED_YEAR = re.compile(r"^(?:created|updated):[ \t]*[\"']?((?:19|20)\d{2})-", re.MULTILINE)
_ISO_DATE = re.compile(r"\d{4}-\d{2}-\d{2}\Z")
_ISO_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)\Z")
_FIELD = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*):\s*(.*)$")
_LINK = re.compile(r"\[\[([^\[\]\n]{1,512})\]\]")
# YAML values that say nothing, and a value or a list item on a line below its key.
_NO_VALUE = re.compile(r"(?:null|~|\"\s*\"|'\s*'|\[\s*\])?(?:(?:^|\s+)#.*)?", re.IGNORECASE)
_BELOW_KEY = re.compile(r"(?:\s*-(?=\s|$)|\s)(.*)")
_TEMPORAL_FIELDS = {"valid_from", "valid_until", "checked_at", "superseded_by"}
_RETIRED_LIFECYCLE_STATUSES = frozenset({"withdrawn", "superseded", "archive"})
# Statuses that drop a source when an explicit as_of is given. "annotate_only"
# is an evaluation control: it keeps such sources with the same annotation.
TEMPORAL_REJECTED_STATUSES = ("invalid", "expired", "not_yet_valid", "superseded", "supersession_unknown", "withdrawn")
TEMPORAL_FILTERS = ("exclude", "annotate_only")
ORIGIN_OCCUPANCY_SCHEMA = "agentic-vault/origin-occupancy/v1"
ABSTENTION_GATE_SCHEMA = "agentic-vault/abstention-gate/v1"
# content_origin values of the capture frontmatter; only "own" is the vault owner's text.
ORIGIN_UNTRUSTED_LABELS = ("forwarded", "url", "via_bot", "unrecognized")
ORIGIN_LABELS = ("own", "unlabeled", *ORIGIN_UNTRUSTED_LABELS)
_ORIGIN_KEY_NAME = "content_origin"
_LINE_END = re.compile(r"\r\n|\r|\n")
# The other characters str.splitlines() ends a line at; a sibling reader may split there.
_OTHER_LINE_END = re.compile(r"[\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]")
# Numeric escapes and the escaped line break of a double-quoted YAML scalar. YAML 1.1 readers
# also break lines at NEL, LS and PS; CR and CRLF are already split away.
_YAML_NUMERIC_ESCAPE = re.compile(r"\\(?:x([0-9A-Fa-f]{2})|u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8}))")
_YAML_ESCAPED_BREAK = re.compile(r"\\[\n\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029][ \t]*")
# Characters that can start a second key on the line of another key, or let its value be reused as one.
_YAML_KEY_OPENER = re.compile(r"[,{}\[\]&]")
_LEADING_BLANK = re.compile(r"[\s\ufeff]*")
# A first content line that opens a flow collection or carries a tag, an anchor or an alias:
# the root is then not a plain block mapping, and a value may go on over a line that is not indented.
_YAML_ROOT_NOT_PLAIN = ("{", "[", "!", "&", "*")
_ASCII_LOWER = {code: code + 32 for code in range(ord("A"), ord("Z") + 1)}


def _time(value: object) -> datetime:
    if not isinstance(value, str) or len(value) > 64:
        raise ValueError("time must be an explicit ISO date or zoned datetime")
    if _ISO_DATE.fullmatch(value):
        return datetime.fromisoformat(value).replace(tzinfo=timezone.utc)
    if not _ISO_TIME.fullmatch(value):
        raise ValueError("datetime requires seconds and an explicit timezone")
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def _scalar(value: str) -> str:
    # A deliberately small YAML subset. Structured/anchored/tagged scalars are
    # ambiguous here and are not interpreted as dates or trusted instructions.
    value = value.strip()
    if len(value) > 512:
        raise ValueError("metadata scalar exceeds bounded output")
    if value.startswith('"'):
        decoded = json.loads(value)
        if not isinstance(decoded, str):
            raise ValueError("scalar must be text")
        return decoded
    if value.startswith("'"):
        i = 1
        while i < len(value):
            if value[i] == "'":
                if i + 1 < len(value) and value[i + 1] == "'":
                    i += 2
                    continue
                if i != len(value) - 1:
                    raise ValueError("trailing content after quoted scalar")
                return value[1:-1].replace("''", "'")
            i += 1
        raise ValueError("unclosed scalar")
    if not value or value[:1] in "[{&*!>|#" or " #" in value or "\t#" in value:
        raise ValueError("unsupported scalar")
    return value


def _status_scalar(value: str) -> str:
    """Parse a YAML status scalar, tolerating inline comments and quotes like vault_lifecycle."""
    s = value.strip()
    if not s or len(s) > 512:
        return ""
    if s[0] == '"':
        i = 1
        escaped = False
        while i < len(s):
            ch = s[i]
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                rest = s[i + 1:].strip()
                if rest and not rest.startswith("#"):
                    return ""
                try:
                    decoded = json.loads(s[:i + 1])
                except json.JSONDecodeError:
                    return ""
                return decoded.strip().casefold() if isinstance(decoded, str) else ""
            i += 1
        return ""
    if s[0] == "'":
        i = 1
        while i < len(s):
            if s[i] == "'":
                if i + 1 < len(s) and s[i + 1] == "'":
                    i += 2
                    continue
                rest = s[i + 1:].strip()
                if rest and not rest.startswith("#"):
                    return ""
                return s[1:i].replace("''", "'").strip().casefold()
            i += 1
        return ""
    if s[0] in "[{&*!>|#":
        return ""
    for idx, ch in enumerate(s):
        if ch == "#" and idx > 0 and s[idx - 1] in (" ", "\t"):
            s = s[:idx].strip()
            break
    return s.strip().casefold()


def _says_nothing(value: str) -> bool:
    """Whether a YAML value is null, ~, an empty string or list, or only a comment."""
    return _NO_VALUE.fullmatch(value.strip()) is not None


def _metadata(text: str) -> dict:
    lines = text.splitlines()
    fields: dict[str, str] = {}
    errors: list[str] = []
    lifecycle_status: str | None = None
    replaced = below = False  # superseded_by holds a value; its value may stand on the next lines
    if lines and lines[0].strip() == "---":
        closed = False
        seen: set[str] = set()
        for line in lines[1:MAX_METADATA_LINES + 1]:
            if line.strip() == "---":
                closed = True
                break
            if below and not _says_nothing(line):
                item = _BELOW_KEY.match(line)
                below = item is not None
                replaced = replaced or below and not _says_nothing(item[1])
            if line.lstrip().startswith("<<:"):
                errors.append("inherited_temporal_metadata")
            match = _FIELD.match(line)
            if not match:
                # Indented temporal fields cannot establish a root date.
                if any(re.match(r"^\s+" + name + r"\s*:", line) for name in _TEMPORAL_FIELDS):
                    errors.append("nested_temporal_field")
                if re.match(r"^\s*['\"](?:valid_from|valid_until|checked_at|superseded_by)['\"]\s*:", line, re.IGNORECASE):
                    errors.append("quoted_temporal_key")
                if re.match(r"^\s*(?:valid_from|valid_until|checked_at|superseded_by)\s+:", line, re.IGNORECASE) or line.lstrip().startswith("{"):
                    errors.append("ambiguous_temporal_metadata")
                continue
            name, value = match.groups()
            if name == "status":
                raw_status = _status_scalar(value)
                if raw_status == "withdrawn":
                    lifecycle_status = "withdrawn"
                elif raw_status == "superseded" and lifecycle_status != "withdrawn":
                    lifecycle_status = "superseded"
                elif raw_status == "archive" and lifecycle_status is None:
                    lifecycle_status = "archive"
                continue
            if name != name.casefold() and name.casefold() in _TEMPORAL_FIELDS:
                errors.append("nonstandard_temporal_key")
                continue
            if name not in _TEMPORAL_FIELDS:
                continue
            if name == "superseded_by":
                below = _says_nothing(value)
                replaced = replaced or not below
            if name in seen:
                errors.append("duplicate_" + name)
                continue
            seen.add(name)
            try:
                fields[name] = _scalar(value)
            except (ValueError, json.JSONDecodeError, RecursionError):
                errors.append("invalid_" + name)
        if not closed:
            errors.append("unclosed_or_overlong_frontmatter")
    dates: dict[str, datetime] = {}
    for name in ("valid_from", "valid_until", "checked_at"):
        if name in fields:
            try:
                dates[name] = _time(fields[name])
            except (ValueError, OverflowError):
                errors.append("invalid_" + name)
    if "valid_from" in dates and "valid_until" in dates and dates["valid_from"] >= dates["valid_until"]:
        errors.append("nonpositive_validity_interval")
    return {"fields": fields, "dates": dates, "errors": sorted(set(errors)), "lifecycle_status": lifecycle_status, "replaced": replaced}


def _filename(target: str) -> str | None:
    target = target.split("|", 1)[0].split("#", 1)[0]
    if not target or target != target.strip() or "/" in target or "\\" in target:
        return None
    name = target if target.endswith(".md") else target + ".md"
    try:
        relative_parts(name, "wikilink filename")
    except ValueError:
        return None
    return name


def _successor_name(value: str) -> str | None:
    if value.startswith("[[") and value.endswith("]]"):
        value = value[2:-2]
    return _filename(value)


def _temporal(doc: dict, documents: dict, filenames: dict, as_of: datetime | None, complete_filenames: bool = True) -> dict:
    meta = doc["metadata"]
    fields, dates = meta["fields"], meta["dates"]
    lifecycle_status = meta.get("lifecycle_status")
    result = {"status": "unknown", "currentness": "unknown", **fields, "errors": meta["errors"]}
    if not meta["replaced"]:
        result.pop("superseded_by", None)  # null, ~ or an empty string
    if lifecycle_status in _RETIRED_LIFECYCLE_STATUSES:
        result["lifecycle_status"] = lifecycle_status
    elif meta["replaced"] and "superseded_by" not in fields:
        # The name cannot be read here (a comment behind it, a list): the note is marked without it.
        result["lifecycle_status"] = "superseded"
    if meta["errors"]:
        result["status"] = "invalid"
        return result
    if as_of is None:
        # Validity is not guessed from mtime, hash, ingestion or the clock.
        result["status"] = "not_evaluated" if dates else "unknown"
        return result
    if lifecycle_status == "withdrawn":
        # A withdrawn note's proof/evidence is retracted regardless of as_of.
        result["status"] = "withdrawn"
        return result
    lower, upper = dates.get("valid_from"), dates.get("valid_until")
    if lower is not None and as_of < lower:
        result["status"] = "not_yet_valid"
        return result
    if upper is not None and as_of >= upper:
        result["status"] = "expired"
        return result
    if "superseded_by" in fields:
        if not complete_filenames:
            result["status"] = "supersession_unknown"
            return result
        successors = filenames.get(_successor_name(fields["superseded_by"]), [])
        successor = documents.get(successors[0]) if len(successors) == 1 else None
        next_dates = successor["metadata"]["dates"] if successor else {}
        if not successor or successor["metadata"]["errors"] or "valid_from" not in next_dates or successor["path"] == doc["path"]:
            result["status"] = "supersession_unknown"
            return result
        result["superseded_at"] = successor["metadata"]["fields"]["valid_from"]
        result["supersession_source"] = {"path": successor["path"], "sha256": successor["sha256"]}
        if as_of >= next_dates["valid_from"]:
            result["status"] = "superseded"
            return result
    elif lifecycle_status == "superseded":
        result["status"] = "superseded"
        return result
    if lower is not None or upper is not None:
        result["status"] = "within_explicit_bounds"
        result["currentness"] = "within_declared_interval"
    return result


def _sanitize_temporal_output(temporal: dict) -> dict:
    """Return a copy of temporal metadata with echoed string fields sanitized after evaluation."""
    cleaned = dict(temporal)
    for key in (*_TEMPORAL_FIELDS, "superseded_at"):
        val = cleaned.get(key)
        if isinstance(val, str):
            clean_val = sanitize_hidden_text(val).strip()[:512]
            if clean_val:
                cleaned[key] = clean_val
            else:
                cleaned.pop(key, None)
    return cleaned


def _stamp(path: Path) -> tuple:
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1 or getattr(metadata, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400):
        raise ValueError("unsafe source")
    return (metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mtime_ns, metadata.st_ctime_ns)


def _duplicate_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def _candidate_list(raw) -> list[dict]:
    if isinstance(raw, dict):
        raw = raw.get("candidates")
    if not isinstance(raw, (tuple, list)) or len(raw) > MAX_EXTERNAL_CANDIDATES:
        raise ValueError("external candidates must contain at most 50 paths")
    checked = []
    for index, item in enumerate(raw):
        if isinstance(item, str):
            path, rank = item, index + 1
        elif isinstance(item, dict):
            path, rank = item.get("path"), item.get("rank", index + 1)
        else:
            raise ValueError("candidate must be path/rank data")
        if not isinstance(path, str) or len(path) > 1024 or not isinstance(rank, int) or isinstance(rank, bool) or not 1 <= rank <= 1_000_000:
            raise ValueError("invalid candidate path/rank")
        checked.append({"path": path, "rank": rank})
    return checked


def _sidecar(vault: Path, rel: str, deny, exclude, diagnostics) -> list[dict]:
    parts = relative_parts(rel, "candidate sidecar")
    if not rel.casefold().endswith(".json") or _legacy._classified_skip(parts, deny, exclude):
        raise ValueError("sidecar excluded by policy")
    path = checked_note_path(vault, rel, deny)
    before = _stamp(path)
    content, stable = _legacy._read_regular_bytes(path, MAX_EXTERNAL_BYTES)
    diagnostics["external_bytes_read"] = len(content)
    if not stable or before != _stamp(path):
        raise ValueError("sidecar changed")
    data = json.loads(content.decode("utf-8-sig"), object_pairs_hook=_duplicate_pairs, parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))
    return _candidate_list(data)


def _source(doc: dict, match: dict) -> dict:
    lines = doc["text"].splitlines()
    line = lines[match["line"] - 1] if 0 < match["line"] <= len(lines) else ""
    snippet = match["snippet"]
    alternatives = [snippet, snippet[3:] if snippet.startswith("...") else snippet, snippet[:-3] if snippet.endswith("...") else snippet, snippet[3:-3] if snippet.startswith("...") and snippet.endswith("...") else snippet]
    quote = max((value for value in alternatives if value and value in line), key=len, default=line[:_legacy.MAX_SNIPPET_CHARS])
    return {"path": doc["path"], "line": match["line"], "quote": quote, "sha256": doc["sha256"]}


def _fallback(doc: dict, phrase: str, terms) -> dict:
    lines = doc["text"].splitlines()
    title, line_number, title_source, has_source = _legacy._title(lines, Path(doc["path"]).stem)
    if not has_source:
        line_number = next((n for n, line in enumerate(lines, 1) if line.strip()), 0)
        title_source = lines[line_number - 1] if line_number else ""
    start = 0
    if lines and lines[0].strip() == "---":
        start = next((n + 1 for n, value in enumerate(lines[1:], 1) if value.strip() == "---"), len(lines))
    body_line = next((n for n, value in enumerate(lines[start:], start + 1) if value.strip() and not value.lstrip().startswith("#")), None)
    if body_line is not None:
        line_number = body_line
        title_source = lines[body_line - 1]
    return {"path": doc["path"], "line": line_number, "title": title[:_legacy.MAX_TITLE_CHARS], "score": 0.0, "snippet": _legacy._snippet(title_source, phrase, terms)}


def _hangul2_tokens(normalized: str) -> list[str]:
    """Split normalized word tokens into Hangul syllable bigrams.

    Each maximal run of precomposed Hangul syllables inside a word token becomes
    overlapping syllable bigrams when it has two or more syllables; a one-syllable
    run stays a unigram. Non-Hangul segments keep the existing word-token text, so
    ``handoff를`` yields ``handoff`` and ``를``. No morphology or stemming is applied.
    """
    tokens = []
    for word in _legacy._WORD_RE.findall(normalized):
        for segment in _HANGUL_SEGMENT.findall(word):
            if len(segment) > 1 and _HANGUL_FIRST <= segment[0] <= _HANGUL_LAST:
                tokens.extend(segment[index:index + 2] for index in range(len(segment) - 1))
            else:
                tokens.append(segment)
    return tokens


def _hangul2_query_terms(query_terms) -> tuple[list[str], int]:
    """Original-first unique n-gram terms from the bounded word terms, and the omitted count."""
    terms = list(dict.fromkeys(token for term in query_terms for token in _hangul2_tokens(term)))
    return terms[:MAX_NGRAM_QUERY_TERMS], max(0, len(terms) - MAX_NGRAM_QUERY_TERMS)


def _bm25(documents: dict, query_terms, tokenize=None) -> dict[str, float]:
    tokenize = tokenize or _legacy._WORD_RE.findall
    counts = {path: Counter(tokenize(_legacy._normalize(doc["text"]))) for path, doc in documents.items()}
    lengths = {path: sum(words.values()) for path, words in counts.items()}
    average = sum(lengths.values()) / len(lengths) if lengths else 1.0
    average = average or 1.0
    frequencies = {term: sum(term in words for words in counts.values()) for term in query_terms}
    scores = {}
    for path, words in counts.items():
        score = 0.0
        for term in query_terms:
            frequency = words.get(term, 0)
            if not frequency:
                continue
            inverse = math.log(1 + (len(counts) - frequencies[term] + 0.5) / (frequencies[term] + 0.5))
            denominator = frequency + 1.2 * (1 - 0.75 + 0.75 * lengths[path] / average)
            score += inverse * frequency * 2.2 / denominator
        if score > 0:
            scores[path] = score
    return scores


def _bm25_passage(doc: dict, match: dict, phrase: str, query_terms, tokenize=None) -> None:
    """Attribute exact-token BM25 evidence rather than a substring title hit.

    ``tokenize`` must be the tokenizer of the BM25 view being cited.
    """
    tokenize = tokenize or _legacy._WORD_RE.findall
    best_quality = (0, 0)
    for number, line in enumerate(doc["text"].splitlines(), 1):
        words = Counter(tokenize(_legacy._normalize(line)))
        quality = (sum(term in words for term in query_terms), sum(min(words[term], 3) for term in query_terms))
        if quality > best_quality:
            best_quality = quality
            match["line"] = number
            match["snippet"] = _legacy._snippet(line, phrase, query_terms)


def _folded(text: str) -> str:
    return unicodedata.normalize("NFKC", text).casefold()


def _question_units(query_terms) -> list[tuple[str, re.Pattern | None, str]]:
    """What backend="auto" counts: overlapping syllable pairs of Hangul, any other word whole.

    A Korean particle, an ending or another spacing changes the edge of a word
    and leaves most of its pairs, so ``점검을``, ``점검주기`` and ``점검 주기`` still
    meet. A single syllable counts only as a term of its own, and a note may hold
    it with a particle (``핀은``). Behind a number or a Latin word it is itself a
    particle or a counter (``2024년``) and is not counted. A word of four or more
    letters also counts where a longer word begins with it (``backups``).

    The third value is what a note without the whole word is searched for (see
    _count_units): ``핀`` stands in ``핀셋`` and ``SLX200`` in ``SLX200B``. A number or
    a single letter keeps its Korean letters there: ``8일`` stands in ``18일``, and
    ``2018`` does not hold it.
    """
    units: dict[str, tuple[re.Pattern | None, str]] = {}
    for term in query_terms:
        segments = _HANGUL_SEGMENT.findall(term)
        for segment in segments:
            hangul = _HANGUL_FIRST <= segment[0] <= _HANGUL_LAST
            if hangul and len(segment) > 1:
                for index in range(len(segment) - 1):
                    units[segment[index:index + 2]] = None, ""
            elif not hangul or len(segments) == 1:
                beside = r"[^\W_]" if hangul else rf"[^\W_{_HANGUL_FIRST}-{_HANGUL_LAST}]"
                particle = f"(?:{_PARTICLES})?" if hangul else ""
                open_end = len(segment) >= 4 and segment.isalpha()
                word = re.compile(f"(?<!{beside}){re.escape(segment)}{particle}" + ("" if open_end else f"(?!{beside})"))
                units[segment] = word, term if len(segment) == 1 or segment.isdigit() else segment
    return [(unit, word, inside) for unit, (word, inside) in units.items()]


def _count_units(folded: str, units) -> dict[tuple[str, bool], int]:
    """How often a text holds each unit, under (unit, True); under (unit, False) when only longer words hold it."""
    counts = {}
    for unit, word, inside in units:
        if unit in folded:
            whole = folded.count(unit) if word is None else len(word.findall(folded))
            if count := whole or folded.count(inside):
                counts[unit, whole > 0] = count
    return counts


def _rank_units(documents: dict, units) -> tuple[dict, dict, dict]:
    """BM25 of each note over the units of the question, the weight of each unit, and the titles.

    The file name is part of the text, a unit in the file name or title adds
    TITLE_SHARE of its weight, and a note is as long as it has characters. A unit
    that a note holds only inside longer words has INSIDE_SHARE of the weight that
    it would have if every such note held it.
    """
    found, lengths = {}, {}
    for rel, doc in documents.items():
        if not doc["text"].strip():
            continue
        text = _folded(f"{Path(rel).stem}\n{doc['text']}")
        lengths[rel] = len(text)
        if counts := _count_units(text, units):
            found[rel] = counts
    average = sum(lengths.values()) / len(lengths) if lengths else 1.0
    spread = Counter(key for counts in found.values() for key in counts)
    weights = {}
    for unit, _, _ in units:
        for whole, share, notes in ((True, 1.0, spread[unit, True]),
                                    (False, INSIDE_SHARE, spread[unit, True] + spread[unit, False])):
            weights[unit, whole] = share * math.log(1 + (len(lengths) - notes + 0.5) / (notes + 0.5))
    scores, titles = {}, {}
    for rel, counts in found.items():
        titles[rel] = _legacy._title(documents[rel]["text"].splitlines(), Path(rel).stem)[0]
        named = _count_units(_folded(f"{Path(rel).stem}\n{titles[rel]}"), units)
        length = 1.2 * (1 - 0.75 + 0.75 * lengths[rel] / average)
        scores[rel] = sum(weights[key] * (count * 2.2 / (count + length) + (TITLE_SHARE if key in named else 0.0))
                          for key, count in counts.items())
    return scores, weights, titles


def _asks_for_the_past(phrase: str, documents: dict) -> bool:
    """Whether the question names a year before the newest one in the created and updated dates of the notes.

    ``2000원`` is an amount. A number alone (``2024``) is a year only when the notes go back that far.
    """
    asked = [(int(year), marked) for year, marked in _ASKED_YEAR.findall(phrase)]
    if not asked:
        return False
    noted = [int(year) for doc in documents.values() if doc["text"].startswith("---")
             for year in _NOTED_YEAR.findall(doc["text"][:4096].partition("\n---")[0])]
    today = datetime.now().year
    present = min(max(noted, default=today), today)
    return any(year < present and (marked or year >= min(noted, default=present)) for year, marked in asked)


def _heaviest_part(line: str, units, weights: dict) -> str:
    """The part of a line that a result shows: of a long one, the part that holds most of the question."""
    clean, size = line.strip(), _legacy.MAX_SNIPPET_CHARS
    if len(clean) <= size:
        return clean
    begins = range(0, len(clean) - size + size // 4, size // 4)
    values = [sum(weights[key] for key in _count_units(_folded(clean[begin:begin + size]), units)) for begin in begins]
    # Neighbouring parts often hold the same words: the middle one keeps the text on both sides of them.
    first = last = values.index(max(values))
    while last + 1 < len(values) and values[last + 1] == values[first]:
        last += 1
    begin = min(begins[(first + last) // 2], len(clean) - size)
    end = begin + size
    # Cut at a space where one is near.
    if begin:
        begin = clean.find(" ", begin - 1, begin + size // 4) + 1 or begin
    if end < len(clean) and (space := clean.rfind(" ", end - size // 4, end + 1)) >= 0:
        end = space
    return ("..." if begin else "") + clean[begin:end] + ("..." if end < len(clean) else "")


def _cite_units(doc: dict, match: dict, units, weights: dict) -> None:
    """Cite the line that holds most of the question, by the weights that ranked the note.

    A heading adds HEADING_SHARE of its units to every line of its section. Code,
    headings and frontmatter are cited only when no line of the body holds a unit.
    """
    lines = doc["text"].splitlines()
    frontmatter = bool(lines and lines[0].strip() == "---")
    fenced = False
    sections: list[tuple[int, dict]] = []  # enclosing headings: (level, weight of each unit in this heading or above it)
    best: dict[bool, tuple | None] = {True: None, False: None}
    for number, line in enumerate(lines, 1):
        body = False
        held = {key[0]: weights[key] for key in _count_units(_folded(line), units)}
        if frontmatter:
            frontmatter = number == 1 or line.strip() != "---"
        elif line.lstrip().startswith(("```", "~~~")):
            fenced = not fenced
        elif not fenced:
            marks = line.lstrip(" ")
            if _legacy._heading_label(line) is None:
                body = True
            elif len(line) - len(marks) <= 3 and marks.startswith("#"):
                # Deeper lines are indented code, such as a shell comment, and open no section.
                level = len(marks) - len(marks.lstrip("#"))
                while sections and sections[-1][0] >= level:
                    sections.pop()
                sections.append((level, {**sections[-1][1], **held} if sections else held))
        if not held:
            continue
        above = sections[-1][1] if body and sections else {}
        value = (sum(held.values())
                 + HEADING_SHARE * sum(weight for unit, weight in above.items() if unit not in held))
        if best[body] is None or value > best[body][0] + 1e-9:
            best[body] = (value, number, line)
    if chosen := best[True] or best[False]:
        match.update(line=chosen[1], snippet=_heaviest_part(chosen[2], units, weights))


def _brief_diagnostics(diagnostics: dict, returned: list[dict], unlisted: set[str], unused: list[str]) -> None:
    """Keep what belongs to the returned notes and to the scope; full_diagnostics=True keeps the rest.

    ``unlisted`` names returned notes that diagnostics.temporal must not list, ``unused``
    the counters of options that this call did not use.
    """
    diagnostics["temporal"] = [{"path": match["path"], **match["temporal"]}
                               for match in returned if match["path"] not in unlisted]
    for key in unused:
        diagnostics.pop(key, None)
    expansion = diagnostics.get("query_expansion", {})
    expansion.pop("limits", None)
    expansion["ambiguities"] = [{**entry, "source_paths": entry["source_paths"][:3], "source_count": len(entry["source_paths"])}
                                for entry in expansion.get("ambiguities", [])[:3]]
    expansion["errors"] = expansion.get("errors", [])[:3]
    for key in ("method", "assurance"):
        expansion.get("inventory_verification", {}).pop(key, None)
    for match in returned:
        # The quote is the snippet once more, and every match carries the same two labels.
        for key in ("scores", "ranks", "review_status", "source_authority"):
            match.pop(key, None)
        match["source"].pop("quote", None)
        if not match["graph"]:
            del match["graph"]


def _ranked_paths(scores: dict, priority=(), *, order_evidence=(), corroborated=()) -> list[str]:
    """Break score ties by explicit step order, then by configured priority (final results only)."""
    return sorted(scores, key=lambda path: (
        path not in corroborated,
        -scores[path],
        path not in order_evidence,
        _legacy._priority_rank(path, priority),
        path.casefold(),
        path,
    ))


def _fold_relpath(rel_path: str) -> str:
    """Fold every path segment with Unicode canonical caseless matching."""
    return "/".join(
        fold_path_part(seg)
        for seg in str(rel_path).replace("\\", "/").split("/")
        if seg
    )


def _blank_non_rendering(text: str) -> str:
    """Remove non-rendering HTML elements while preserving newlines; truncate unclosed openers fail-closed."""
    cleaned = text
    while True:
        stripped = _cred_scan.blank_elements(cleaned)
        if stripped == cleaned:
            break
        cleaned = stripped
    opener = _NON_RENDERING_OPEN.search(cleaned)
    if opener is not None:
        cleaned = cleaned[:opener.start()]
    return cleaned


def _masked_part(part: str, lines: list[str], number: int, mask_line) -> str:
    """The title or heading in line ``number`` with its secrets hidden. It can be a line of a key, which only its
    note shows: then the line goes whole. A heading has no element that is not rendered, its line can have one."""
    whole, alone = mask_line(lines, number), mask_line([part], 1)
    return alone if whole == lines[number - 1] or part in whole or alone in whole else whole


def _note_header_and_headings(text: str, mask_line=None) -> tuple[str, str, str, str, list[str]]:
    """Extract sanitized frontmatter type/status, semantic header values, and visible headings."""
    lines = text.splitlines()
    note_type = "untyped"
    note_status = ""
    header_parts: list[str] = []
    body_start = 0
    if lines and lines[0].strip() == "---":
        closing_idx: int | None = None
        for idx, line in enumerate(lines[1:MAX_METADATA_LINES + 1], 1):
            if line.strip() == "---":
                closing_idx = idx
                break
        if closing_idx is not None:
            body_start = closing_idx + 1
            for line in lines[1:closing_idx]:
                match = _FIELD.match(line)
                if not match:
                    continue
                key, raw_val = match.groups()
                key_cf = key.casefold()
                if key_cf == "type":
                    val = raw_val.strip().strip("\"'").casefold()
                    if val in _SAFE_ROLES:
                        note_type = val
                elif key_cf == "status":
                    val = raw_val.strip().strip("\"'").casefold()
                    if val in ("active", "draft", "archive", "withdrawn", "superseded"):
                        note_status = val
                elif key_cf in _SEMANTIC_HEADER_KEYS:
                    cleaned_val = raw_val.strip().strip("\"'")
                    if cleaned_val:
                        header_parts.append(cleaned_val)
    role = note_type if note_type in _SAFE_ROLES else "note"
    body_text = _blank_non_rendering("\n".join(lines[body_start:]))
    headings: list[str] = []
    fence_char = ""
    fence_len = 0
    for number, line in enumerate(body_text.splitlines()[:512], body_start + 1):
        if line.startswith("\t"):
            continue
        lead = len(line) - len(line.lstrip(" "))
        if lead >= 4:
            continue
        stripped = line[lead:]
        if fence_char:
            if stripped.startswith(fence_char * fence_len):
                rest_fence = stripped.lstrip(fence_char)
                if not rest_fence.strip():
                    fence_char = ""
                    fence_len = 0
            continue
        if stripped.startswith("```") or stripped.startswith("~~~"):
            ch = stripped[0]
            run_len = len(stripped) - len(stripped.lstrip(ch))
            info = stripped[run_len:]
            if run_len >= 3 and (ch == "~" or "`" not in info):
                fence_char = ch
                fence_len = run_len
                continue
        if stripped.startswith("#"):
            hashes = len(stripped) - len(stripped.lstrip("#"))
            rest = stripped[hashes:]
            if 1 <= hashes <= 3 and rest and rest[0] in (" ", "\t"):
                label = rest.strip().rstrip("#").strip()
                if label:
                    if mask_line:
                        label = _masked_part(label, lines, number, mask_line)
                    headings.append(label[:80])
                    if len(headings) >= MAX_SKELETON_HEADINGS:
                        break
    return note_type, role, note_status, " ".join(header_parts), headings


def _build_link_graph(
    eligible: dict,
    filenames: dict,
    excluded_paths: set,
) -> tuple[dict[str, list[tuple[str, int]]], dict[str, int]]:
    """Build bounded incoming-wikilink map and undirected neighbor degree over eligible notes."""
    incoming: dict[str, list[tuple[str, int]]] = defaultdict(list)
    neighbors: dict[str, set[str]] = defaultdict(set)
    for origin in sorted(eligible):
        if origin in excluded_paths:
            continue
        doc = eligible[origin]
        links = 0
        seen_targets_for_origin: set[str] = set()
        for line_number, line in enumerate(doc["text"].splitlines(), 1):
            for found in _LINK.finditer(line):
                if links >= MAX_LINKS_PER_NOTE:
                    break
                links += 1
                filename = _filename(found.group(1))
                destinations = filenames.get(filename, []) if filename else []
                if len(destinations) != 1:
                    continue
                target = destinations[0]
                if target == origin or target not in eligible or target in excluded_paths:
                    continue
                if target not in seen_targets_for_origin:
                    seen_targets_for_origin.add(target)
                    incoming[target].append((origin, line_number))
                neighbors[origin].add(target)
                neighbors[target].add(origin)
            if links >= MAX_LINKS_PER_NOTE:
                break
    degree = {rel: len(adj) for rel, adj in neighbors.items()}
    return incoming, degree


def _blast_radius_for(
    target_path: str,
    incoming: dict[str, list[tuple[str, int]]],
    roles: dict[str, str],
) -> list[dict]:
    """Return bounded, location-only incoming dependent list up to 2 hops (no body text)."""
    visited: set[str] = {target_path}
    found: list[dict] = []
    frontier: list[tuple[str, int]] = [(target_path, 0)]
    while frontier and len(found) < MAX_BLAST_RADIUS_ITEMS * 4:
        node, hop = frontier.pop(0)
        if hop >= MAX_BLAST_RADIUS_HOPS:
            continue
        for ref_path, line_no in incoming.get(node, ()):
            if ref_path in visited:
                continue
            visited.add(ref_path)
            found.append({
                "path": ref_path,
                "line": line_no,
                "hop": hop + 1,
                "role": roles.get(ref_path, "note"),
            })
            if hop + 1 < MAX_BLAST_RADIUS_HOPS:
                frontier.append((ref_path, hop + 1))
    found.sort(key=lambda item: (
        item["hop"],
        _ROLE_PRIORITY.get(item["role"], 3),
        item["path"].casefold(),
        item["path"],
        item["line"],
    ))
    return found[:MAX_BLAST_RADIUS_ITEMS]


def _skeleton_snippet(note_type: str, note_status: str, title: str, headings: list[str]) -> str:
    """Render compact signature-only skeleton (frontmatter tags + headings, body elided)."""
    meta = [f"type={note_type}"]
    if note_status:
        meta.append(f"status={note_status}")
    head_part = "; ".join(headings) if headings else title[:80]
    text = f"[skeleton | {', '.join(meta)}] {head_part}"
    if len(text) > MAX_SKELETON_CHARS:
        text = text[:MAX_SKELETON_CHARS - 3].rstrip() + "..."
    return text


def _invalid(diagnostics, status="invalid_options"):
    diagnostics["status"] = status
    diagnostics["search_complete"] = False
    return _legacy._empty_result(diagnostics)


def _unopened(diagnostics, path: Path, error: Exception, status: str):
    if _legacy._path_too_long(path, error):
        _legacy._omit(diagnostics, "config_path_too_long")
        status = "vault_path_too_long"
    return _invalid(diagnostics, status)


def _policy_changed(diagnostics):
    diagnostics["temporal"] = []
    diagnostics["oversized_files"] = []
    return _invalid(diagnostics, "policy_changed")


def _same_policy_stamp(vault: Path, expected: tuple) -> bool:
    try:
        return _stamp(resolve_note_path(vault, _legacy.CONFIG_RELPATH)) == expected
    except (ValueError, OSError):
        return False


def _same_file(path: Path, expected: tuple) -> bool:
    """The file at a path that resolve_note_path returned earlier is still the same one, unchanged."""
    try:
        return _stamp(path) == expected
    except (ValueError, OSError):
        return False


def _drop_unsafe_folders(vault: Path, documents: dict, deny, diagnostics) -> None:
    """Check the folders of the notes that were read once more, and drop the notes of one that became a link.

    A folder that was a link only while its notes were read passes that check. The mark of each note, taken
    again behind it, then belongs to another file than the one that was read, and the note is dropped too.
    """
    folders = defaultdict(list)
    for rel in documents:
        folders[rel.rpartition("/")[0]].append(rel)
    for folder, members in folders.items():
        try:
            resolve_note_path(vault, folder or _legacy.CONFIG_RELPATH, deny if folder else ())
        except (ValueError, OSError):
            for rel in members:
                del documents[rel]
            diagnostics["skipped_unsafe"] += len(members)
            _legacy._omit(diagnostics, "unsafe_path")
            continue
        for rel in members:
            if not _same_file(documents[rel]["disk_path"], documents[rel]["stamp"]):
                del documents[rel]
                _legacy._omit(diagnostics, "source_changed")


def _decode_numeric_escapes(text: str) -> str:
    if "\\" not in text:
        return text

    def char(found: re.Match) -> str:
        code = int(found.group(1) or found.group(2) or found.group(3), 16)
        return chr(code) if code <= 0x10FFFF else ""

    return _YAML_NUMERIC_ESCAPE.sub(char, text)


def _holds_cut(position: int, cuts: list[tuple[int, int]]) -> bool:
    """True when a key name that starts at position holds one of the cuts, each a (low, high) pair in order."""
    index = bisect.bisect_left(cuts, (position + 1, 0))
    if index and cuts[index - 1][1] > position:
        return True
    return index < len(cuts) and cuts[index][0] < position + len(_ORIGIN_KEY_NAME)


def _straddles(text: str, cuts: list[tuple[int, int]]) -> bool:
    # The name is ASCII, and no other letter folds to one of its letters, so lower-casing
    # A to Z finds what case folding finds and keeps every position where it was.
    lowered = text.translate(_ASCII_LOWER)
    position = lowered.find(_ORIGIN_KEY_NAME)
    while position != -1:
        if _holds_cut(position, cuts):
            return True
        position = lowered.find(_ORIGIN_KEY_NAME, position + 1)
    return False


def _named_across_escaped_break(region: list[str]) -> bool:
    """True when the key name can be read across an escaped line break.

    Counting the namings before and after the join is not enough: one join can remove a
    naming (an unfinished \\x escape takes the first letter of the next line) while another
    join adds one. So every naming in the joined text is placed instead, and one that
    holds a join point counts, whichever way the escapes around the join are read:
    left as written, decoded piece by piece, or decoded after the join.
    """
    joined = "\n".join(region)
    pieces, last = [], 0
    for found in _YAML_ESCAPED_BREAK.finditer(joined):
        pieces.append(joined[last:found.start()])
        last = found.end()
    if not pieces:
        return False
    pieces.append(joined[last:])

    def across(texts: list[str]) -> bool:
        cuts, length = [], 0
        for piece in texts[:-1]:
            length += len(piece)
            cuts.append((length, length))
        return _straddles("".join(texts), cuts)

    if across(pieces) or across([_decode_numeric_escapes(piece) for piece in pieces]):
        return True
    # Decoded after the join: an escape can begin before a join point and end after it.
    raw = "".join(pieces)
    joins, length = [], 0
    for piece in pieces[:-1]:
        length += len(piece)
        joins.append(length)
    out, cuts, position, length, index = [], [], 0, 0, 0
    for found in _YAML_NUMERIC_ESCAPE.finditer(raw):
        while index < len(joins) and joins[index] <= found.start():
            cuts.append((length + joins[index] - position,) * 2)
            index += 1
        out.append(raw[position:found.start()])
        length += found.start() - position
        code = int(found.group(1) or found.group(2) or found.group(3), 16)
        char = chr(code) if code <= 0x10FFFF else ""
        while index < len(joins) and joins[index] < found.end():
            # The join point lies inside this escape: the character it makes holds the join.
            cuts.append((length, length + len(char)))
            index += 1
        out.append(char)
        length += len(char)
        position = found.end()
    for join in joins[index:]:
        cuts.append((length + join - position,) * 2)
    out.append(raw[position:])
    return _straddles("".join(out), cuts)


def _names_origin_key(text: str) -> bool:
    """True when the text names the key in any letter case: as written, with escapes decoded, or across an escaped line break."""
    if not text.strip():
        return False
    text = _LINE_END.sub("\n", text)
    if _ORIGIN_KEY_NAME in text.casefold() or _ORIGIN_KEY_NAME in _decode_numeric_escapes(text).casefold():
        return True
    return "\\" in text and _named_across_escaped_break([text])


def _origin_label(text: str) -> str:
    """Root frontmatter content_origin as one of ORIGIN_LABELS; an unclear label is "unrecognized".

    A line reader, not a YAML parser, and linear in the frontmatter it reads. It fails closed:
    the label is trusted only when the key is named once, on one plain line of its own, before
    any line that some reader takes for the closing line. Every other naming of the key is an
    unclear label, except inside the plain value of another key's own line.
    """
    # Only CR and LF end a line here. Other separators stay inside the line, so a closing
    # line or a second key hidden behind one is not taken for the end of the frontmatter.
    lines = _LINE_END.split(text, MAX_METADATA_LINES + 1)
    if lines[0].strip() == "---":
        return _frontmatter_origin(lines[1:], "")
    # A reader that also ends lines at VT, FF, NEL and the like sees an opening line here.
    cut = _OTHER_LINE_END.search(lines[0])
    if cut is not None and lines[0][:cut.start()].strip() == "---":
        return _frontmatter_origin(lines[1:], lines[0][cut.start():])
    # No frontmatter for the readers here. One that skips a byte-order mark or leading blank
    # lines, or takes a longer marker or content on the marker line, may still see some. The
    # same reading is made for it, and anything but no label at all is unclear.
    rest = text[_LEADING_BLANK.match(text).end():]
    if not rest.startswith("---"):
        return "unlabeled"
    lines = _LINE_END.split(rest, MAX_METADATA_LINES + 1)
    seen = _frontmatter_origin(lines[1:], lines[0][3:], doubtful=True)
    return "unlabeled" if seen == "unlabeled" else "unrecognized"


def _frontmatter_origin(following: list[str], opening_rest: str, *, doubtful: bool = False) -> str:
    """The label of frontmatter whose lines after the opening line are given, the last entry being unread text.

    With doubtful set, the opening line is one that only some reader accepts, and so may the
    closing line be: a text read to its end without one is then read whole.
    """
    header = following[:MAX_METADATA_LINES]
    unread = following[MAX_METADATA_LINES] if len(following) > MAX_METADATA_LINES else ""
    if opening_rest:
        header = [opening_rest, *header]
    # Readers differ on the closing line: some take "---" with white space around it, some
    # only the exact line. The key is looked for up to the last line any of them reads.
    lenient = strict = None
    for position, line in enumerate(header):
        if lenient is None and line.strip() == "---":
            lenient = position
        if line == "---":
            strict = position
            break
    if lenient is None and not doubtful:
        # No closing line within the bound: the rest could hold a label this did not read.
        return "unrecognized"
    if strict is None and unread.strip():
        # Only a closing line that some readers do not accept, or none: for a reader that goes on
        # to the exact line, a naming past the bound is in the frontmatter. The key can also be
        # spelled across the bound itself, over lines that each end in an escaped line break.
        first = len(header)
        while first and header[first - 1].rstrip().endswith("\\"):
            first -= 1
        if _names_origin_key("\n".join([*header[first:], unread])):
            return "unrecognized"
    if lenient is None:
        lenient = len(header)
    region = header if strict is None else header[:strict]
    found = None
    unclear = False
    for position, line in enumerate(region):
        # A naming counts as written and with its numeric escapes decoded: readers differ on which holds.
        written, plain = line.casefold(), _decode_numeric_escapes(line).casefold()
        count = max(written.count(_ORIGIN_KEY_NAME), plain.count(_ORIGIN_KEY_NAME))
        if not count:
            continue
        match = _FIELD.match(line)
        if match and match.group(1) == _ORIGIN_KEY_NAME and count == 1 and found is None and position < lenient:
            rest = line[len(_ORIGIN_KEY_NAME) + 1:]
            try:
                # Only a space or a tab is white space around a YAML value; a no-break space
                # or another separator there is part of the value for a YAML reader.
                value = _scalar(match.group(2)) if rest.strip() == rest.strip(" \t") else ""
            except (ValueError, json.JSONDecodeError, RecursionError):
                value = ""
            found = value if value == "own" or value in ORIGIN_UNTRUSTED_LABELS[:3] else "unrecognized"
            # A plain YAML value goes on over indented lines, so the value read here would not be all of it.
            # Only a line of spaces and tabs is blank to a YAML reader: a line that holds a no-break
            # space or another separator goes on with the value.
            after = next((later for later in header[position + 1:] if later.strip(" \t")), "")
            unclear = unclear or after[:1].isspace()
        elif (match and match.group(1).casefold() != _ORIGIN_KEY_NAME and not _OTHER_LINE_END.search(line)
              and not any(_YAML_KEY_OPENER.search(form, 0, max(form.rfind(_ORIGIN_KEY_NAME), 0))
                          for form in (written, plain))):
            # Named inside the plain value of another key's own line: no reader takes that for a key.
            continue
        else:
            # Twice, quoted, indented, spaced before the colon, in another case, in a flow mapping,
            # behind an anchor, a tag, an explicit-key mark or a separator, or after a closing line.
            unclear = True
    if found is not None and not unclear:
        # A root that is a flow collection, or that carries a tag or an anchor, is not read line by line.
        first = next((line.lstrip() for line in region if line.strip() and not line.lstrip().startswith("#")), "")
        unclear = first.startswith(_YAML_ROOT_NOT_PLAIN)
    if not unclear and any("\\" in line for line in region):
        # An escaped line break joins the two halves of a double-quoted scalar, so the key may be spelled across one.
        unclear = _named_across_escaped_break(region)
    if unclear:
        return "unrecognized"
    return "unlabeled" if found is None else found


def _build_origin_occupancy(selected: list[dict], documents: dict, cap, displaced: list[str], withheld=()) -> dict:
    """Count how much of the returned set each content_origin label holds (arXiv:2608.21230, arXiv:2606.22030)."""
    by_label = {label: {"sources": 0, "snippet_chars": 0} for label in ORIGIN_LABELS}
    for match in selected:
        entry = by_label[documents[match["path"]]["origin"]]
        entry["sources"] += 1
        entry["snippet_chars"] += len(match["snippet"])
    total = len(selected)
    total_chars = sum(entry["snippet_chars"] for entry in by_label.values())
    untrusted = sum(by_label[label]["sources"] for label in ORIGIN_UNTRUSTED_LABELS)
    untrusted_chars = sum(by_label[label]["snippet_chars"] for label in ORIGIN_UNTRUSTED_LABELS)
    return {
        "schema": ORIGIN_OCCUPANCY_SCHEMA,
        "basis": "frontmatter_content_origin_label",
        "returned_count": total,
        "by_label": by_label,
        "untrusted_labels": list(ORIGIN_UNTRUSTED_LABELS),
        "untrusted_sources": untrusted,
        "untrusted_source_share": round(untrusted / total, 6) if total else None,
        "untrusted_snippet_char_share": round(untrusted_chars / total_chars, 6) if total_chars else None,
        "cap": None if cap is None else {
            "max_untrusted_results": cap,
            "displaced": len(displaced),
            "displaced_paths": displaced[:_legacy.MAX_RESULTS],
            "link_targets_withheld": len(withheld),
        },
        "note": "labels are each note's own frontmatter; an unlabeled or falsely labeled note is not capped",
    }


def _build_channel_scores(match: dict) -> dict:
    scores = match.get("scores", {})
    ranks = match.get("ranks", {})
    channels = {}
    matched_by = []
    specs = (
        ("lexical", "lexical", "term_overlap_weight"),
        ("bm25", "bm25", "bm25_idf"),
        ("bm25_hangul2", "bm25_hangul2", "hangul_bigram_bm25_idf"),
        ("external", "external", "external_rank_only"),
        ("graph", "graph", "link_hop_decay"),
    )
    for key, rank_key, scale in specs:
        score_val = scores.get(key)
        rank_val = ranks.get(rank_key) if rank_key in ranks else None
        is_hit = (rank_val is not None) or (isinstance(score_val, (int, float)) and score_val > 0)
        if is_hit:
            matched_by.append(key)
            channels[key] = {"score": score_val, "rank": rank_val, "scale": scale}
    return {
        "schema": "agentic-vault/channel-scores/v1",
        "matched_by": matched_by,
        "channels": channels,
        "scores_fused": False,
        "note": "channel scores are reported on separate native scales and must not be added directly",
    }


def _build_null_control(eligible: dict, selected: list[dict]) -> dict:
    """Exact deterministic permutation-null same-folder baseline over eligible notes (BioQ /cell_neighbour)."""
    n_corpus = len(eligible)
    folder_counts: dict[str, int] = defaultdict(int)
    for rel in eligible:
        folder = rel.split("/", 1)[0] if "/" in rel else "<root>"
        folder_counts[folder] += 1
    perm_null = (
        round(sum(c * (c - 1) for c in folder_counts.values()) / (n_corpus * (n_corpus - 1)), 6)
        if n_corpus >= 2 else None
    )
    n_sel = len(selected)
    top_k_share = None
    if n_sel >= 2:
        sel_folders = [m["path"].split("/", 1)[0] if "/" in m["path"] else "<root>" for m in selected]
        same_pairs = sum(
            1 for i in range(n_sel) for j in range(n_sel) if i != j and sel_folders[i] == sel_folders[j]
        )
        top_k_share = round(same_pairs / (n_sel * (n_sel - 1)), 6)
    lift = (
        round(top_k_share - perm_null, 6)
        if (top_k_share is not None and perm_null is not None) else None
    )
    return {
        "schema": "agentic-vault/retrieval-null-control/v1",
        "eligible_corpus_size": n_corpus,
        "returned_count": n_sel,
        "distinct_eligible_folders": len(folder_counts),
        "top_k_same_folder_share": top_k_share,
        "perm_null_mean": perm_null,
        "lift_over_null": lift,
        "basis": "exact_pair_permutation_null_over_eligible_notes",
    }


def _resolve_parent(declared: str, documents: dict, filenames: dict) -> str | None:
    """One declared derived_from name as a read note path, or None.

    A wikilink resolves only when its filename is unique among the walked
    notes and that note was read; a vault-relative path resolves only when
    that exact note was read. Anything else is unresolved and counts as an
    unrecognized ancestor: the gate cannot see what the derivative came
    from, and the raw declaration is never echoed into the result.
    """
    if declared.startswith("[[") and declared.endswith("]]"):
        filename = _filename(declared[2:-2])
        destinations = filenames.get(filename, []) if filename else []
        return destinations[0] if len(destinations) == 1 and destinations[0] in documents else None
    try:
        rel = "/".join(relative_parts(declared, "derived_from parent"))
    except ValueError:
        return None
    return rel if rel in documents else None


def _lineage_state(documents: dict, filenames: dict, approved_names) -> dict:
    """Effective origins and resolved parents for every read note."""
    by_casefold: dict[str, list] = {}
    for rel in documents:
        by_casefold.setdefault(rel.casefold(), []).append(rel)
    approved = set()
    for name in approved_names:
        try:
            normalized = "/".join(relative_parts(name, "lineage approval"))
        except ValueError:
            continue
        if normalized in documents:
            approved.add(normalized)
        else:
            matches = by_casefold.get(normalized.casefold(), [])
            if len(matches) == 1:
                approved.add(matches[0])
    approved = frozenset(approved)
    origins = {}
    parents = {}
    for rel, doc in documents.items():
        origins[rel] = doc["origin"]
        declared, unclear = doc["derived_from"]
        resolved = [_resolve_parent(name, documents, filenames) for name in declared]
        if unclear:
            resolved.append(None)
        parents[rel] = resolved
    return {
        "approved": approved,
        "parents": parents,
        "effective": _lineage.effective_origins(origins, parents, approved),
    }


def _abstention_gate(ranked: list[dict], withheld_out: set, dropped: set,
                     backend: str, abstain_margin, abstain_floor) -> dict:
    """Decide answer or abstain from the channel signal of the ranked set.

    The signal is one channel's native score (lexical for the lexical
    backend, bm25 otherwise), never the RRF sum: a fused rank is not an
    absolute strength. The gate reads the two strongest channel signals
    among the returnable candidates, in signal order rather than fused-rank
    order, so a graph, external or ngram-only candidate with no channel
    signal cannot dilute the margin, and the margin is never negative.
    Margin is the relative gap between those two signals, so it is
    scale-free; the floor is on the top signal itself and therefore
    backend-specific. Candidates the origin cap or the lineage gate already
    withheld, and candidates dropped at source verification, do not count.
    """
    signal = "lexical" if backend == "lexical" else "bm25"
    returnable = [match for match in ranked
                  if match["path"] not in withheld_out and match["path"] not in dropped]
    scores = sorted(
        (float(match["scores"].get(signal) or 0.0) for match in returnable),
        reverse=True)
    scores = [score for score in scores if score > 0]
    top = scores[0] if scores else None
    second = scores[1] if len(scores) > 1 else None
    raw_margin = (top - (second or 0.0)) / top if top else None
    margin = round(raw_margin, 6) if raw_margin is not None else None
    if not returnable:
        decision, reason = "abstain", "no_returnable_candidates"
    elif not scores:
        # Returnable candidates exist but none carries channel evidence.
        decision = "abstain"
        reason = "below_floor" if abstain_floor else "margin_too_small"
    elif abstain_floor is not None and top < abstain_floor:
        decision, reason = "abstain", "below_floor"
    elif abstain_margin is not None and raw_margin < abstain_margin:
        decision, reason = "abstain", "margin_too_small"
    else:
        decision, reason = "answer", "gate_passed"
    return {
        "schema": ABSTENTION_GATE_SCHEMA,
        "decision": decision,
        "reason": reason,
        "signal": signal,
        "top_score": top,
        "second_score": second,
        "margin": margin,
        "margin_threshold": abstain_margin,
        "floor_threshold": abstain_floor,
        "candidate_count": len(scores),
        "returnable_count": len(returnable),
        "note": "the gate reads the two strongest channel signals, never the fused rank; thresholds are the caller's calibration",
    }

def retrieve(vault: Path, query: str, limit: int = 5, max_tokens: int = 1500, *, as_of=None, expand_links=0, backend="lexical", external_candidates=None, excluded_sources=(), expand_query=False, query_mapping=None, lexical_ngrams=None, temporal_filter="exclude", exclude_withdrawn=False, exclude_superseded=False, raw_snippets=False, miss_diagnostics=False, separate_channel_scores=False, include_null_control=False, origin_occupancy=False, max_untrusted_results=None, abstain_margin=None, abstain_floor=None, lineage_tags=False, lineage_gate=False, lineage_approve=(), include_blast_radius=False, corroboration_boost=False, skeletonize_siblings=False, full_diagnostics=False, _withheld_paths=(), _mask_line=None) -> dict:
    """Retrieve source-bound review context; explicit temporal bounds are half-open.

    as_of: ISO date (UTC midnight) or zoned ISO datetime. checked_at is an
    observation timestamp, not a validity boundary. Unknown currentness stays
    unknown. superseded_by uses a unique literal successor's valid_from.
    status: withdrawn notes are dropped under as_of (when temporal_filter="exclude")
    and when exclude_withdrawn=True. status: superseded notes without superseded_by
    are dropped under as_of and when exclude_superseded=True.
    external_candidates: <=50 path strings/path+rank mappings, {candidates:[]},
    or a vault-relative <=64KiB JSON sidecar. Other provider fields are ignored.
    excluded_sources only adds deny scope. Links use literal unique filenames.
    backend="auto" enables local query expansion and reads every note up to
    MAX_AUTO_FILES and MAX_AUTO_READ_BYTES. It ranks with one BM25 over words
    and Hangul syllable pairs (_question_units) and cites the line that holds
    most of them. A replaced, withdrawn or archived note keeps RETIRED_SHARE of
    its score, unless as_of is given or the question names a past year
    (_asks_for_the_past). Its diagnostics cover the returned notes and the
    scope only; full_diagnostics=True adds every note read and the scores of
    each match.
    lexical_ngrams: None (default, unchanged output) or "hangul2". "hangul2"
    ranks the same eligible notes with a separate in-memory BM25 over Hangul
    syllable bigrams and adds rrf_bm25_hangul2 to the RRF sum of the bm25 and
    hybrid backends. The lexical backend has no BM25 rank and auto counts
    syllable pairs without it: both ignore the channel and say so in
    diagnostics. Other values are invalid options.
    origin_occupancy: True adds diagnostics.origin_occupancy, the count and
    snippet share of the returned sources per frontmatter content_origin label.
    max_untrusted_results: None (default) or an integer from 0 to the result
    limit. It returns at most that many sources labelled forwarded, url, via_bot
    or with an unclear label, passes over the rest in rank order and reports
    them; it also turns the occupancy report on. The notes it passes over are
    no link-expansion seed, origin or target either. Unlabeled notes are
    counted apart and never capped.
    temporal_filter: "exclude" (default) drops TEMPORAL_REJECTED_STATUSES under
    as_of. "annotate_only" is an evaluation control, not a currentness answer:
    the same machinery, fields and status annotations, but no source is dropped
    for its status. Without as_of neither value drops a source.
    abstain_margin / abstain_floor: None (default) or a threshold. Either one
    turns the abstention gate on: the gate reads the channel signal (lexical
    for the lexical backend, bm25 otherwise, never the RRF sum) of the ranked
    returnable candidates and, when the top signal is below the floor or the
    relative gap to the second candidate is below the margin, withholds the
    whole result set (empty context and matches, diagnostics.abstention_gate
    records the decision and diagnostics.abstention becomes "gate_abstained";
    a passed gate records "gate_answered"). Without either threshold the
    abstention stays "host_decision" and nothing is withheld.
    lineage_tags: True attaches a capability tag (vault_lineage) to each
    returned match: its content_origin label, the effective origin over its
    declared derived_from ancestry, the lineage paths, unresolved ancestor
    count, approval and allowed readers. lineage_gate: True additionally
    withholds every candidate whose effective origin is forwarded, url,
    via_bot or unrecognized, from results, link expansion, the temporal list
    and miss diagnostics, like the untrusted-source cap; it implies the tags
    and a diagnostics.lineage report. lineage_approve names vault-relative
    paths the user approved for this call: an approved note is relabeled
    trusted for itself and its derivatives, and the approval is recorded in
    the tag. Labels and lineage are frontmatter declarations; an undeclared
    copy is not detected.
    The legacy fast path runs only when every option is at its default,
    lexical_ngrams=None, temporal_filter="exclude", exclude_withdrawn=False and
    exclude_superseded=False included; any other valid value selects the advanced
    output, whose diagnostics name that option.
    """
    if (
        as_of is None and expand_links == 0 and not isinstance(expand_links, bool)
        and backend == "lexical" and external_candidates is None and excluded_sources == ()
        and expand_query is False and query_mapping is None and lexical_ngrams is None
        and type(temporal_filter) is str and temporal_filter == "exclude"
        and exclude_withdrawn is False and exclude_superseded is False
        and type(raw_snippets) is bool and type(miss_diagnostics) is bool
        and separate_channel_scores is False and include_null_control is False
        and origin_occupancy is False and max_untrusted_results is None
        and abstain_margin is None and abstain_floor is None
        and lineage_tags is False and lineage_gate is False and lineage_approve in ((), [])
        and include_blast_radius is False and corroboration_boost is False
        and skeletonize_siblings is False and type(full_diagnostics) is bool and not _withheld_paths
    ):
        return _legacy._legacy_recall(
            vault, query, limit, max_tokens,
            raw_snippets=raw_snippets, miss_diagnostics=miss_diagnostics,
        )
    diagnostics = _legacy._diagnostics()
    diagnostics.update({"mode": "advanced", "backend": backend if isinstance(backend, str) else "invalid", "temporal": [], "temporal_rejected": 0, "graph_ambiguous": 0, "graph_unresolved": 0, "graph_links_considered": 0, "external_rejected": 0, "external_bytes_read": 0, "external_provider_status": "not_requested", "abstention": "host_decision", "source_authority": "unverified", "ranking": "lexical/BM25; hybrid uses RRF k=60; graph decays 0.5 per hop"})
    if not isinstance(query, str) or not _legacy._terms(query[:_legacy.MAX_QUERY_CHARS]):
        return _invalid(diagnostics, "invalid_query")
    if not isinstance(vault, Path):
        return _invalid(diagnostics, "invalid_vault")
    try:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= _legacy.MAX_RESULTS or not isinstance(max_tokens, int) or isinstance(max_tokens, bool) or max_tokens < 0:
            raise ValueError("invalid bounds")
        if not isinstance(expand_links, int) or isinstance(expand_links, bool) or not 0 <= expand_links <= 2 or backend not in ("lexical", "bm25", "hybrid", "auto"):
            raise ValueError("invalid advanced mode")
        if type(expand_query) is not bool or (query_mapping is not None and not expand_query):
            raise ValueError("query mapping requires explicit expansion")
        if type(exclude_withdrawn) is not bool or type(exclude_superseded) is not bool:
            raise ValueError("lifecycle exclusion flags must be booleans")
        if type(raw_snippets) is not bool:
            raise ValueError("raw_snippets flag must be a boolean")
        if type(miss_diagnostics) is not bool:
            raise ValueError("miss_diagnostics flag must be a boolean")
        if type(separate_channel_scores) is not bool or type(include_null_control) is not bool:
            raise ValueError("channel/null diagnostic flags must be booleans")
        if type(origin_occupancy) is not bool:
            raise ValueError("origin_occupancy flag must be a boolean")
        if max_untrusted_results is not None and (
                type(max_untrusted_results) is not int or not 0 <= max_untrusted_results <= _legacy.MAX_RESULTS):
            raise ValueError("invalid untrusted result cap")
        if abstain_margin is not None and (
                type(abstain_margin) not in (int, float) or not math.isfinite(abstain_margin)
                or not 0 <= abstain_margin <= 1):
            raise ValueError("invalid abstention margin")
        if abstain_floor is not None and (
                type(abstain_floor) not in (int, float) or not math.isfinite(abstain_floor)
                or abstain_floor < 0):
            raise ValueError("invalid abstention floor")
        if type(lineage_tags) is not bool or type(lineage_gate) is not bool:
            raise ValueError("lineage flags must be booleans")
        if (type(include_blast_radius) is not bool
                or type(corroboration_boost) is not bool
                or type(skeletonize_siblings) is not bool):
            raise ValueError("graph-recall option flags must be booleans")
        if type(full_diagnostics) is not bool:
            raise ValueError("full_diagnostics flag must be a boolean")
        if not isinstance(lineage_approve, (tuple, list)) or len(lineage_approve) > _legacy.MAX_RESULTS:
            raise ValueError("invalid lineage approval list")
        for value in lineage_approve:
            if not isinstance(value, str) or len(value) > 1024:
                raise ValueError("lineage approval path exceeds bounds")
            relative_parts(value, "lineage approval")
        if lineage_approve and not (lineage_tags or lineage_gate):
            raise ValueError("lineage approval requires lineage tags or gate")
        if lexical_ngrams is not None and (type(lexical_ngrams) is not str or lexical_ngrams not in LEXICAL_NGRAM_MODES):
            raise ValueError("invalid lexical n-gram mode")
        # Exact str, as for lexical_ngrams: a subclass cannot pose as a mode.
        if type(temporal_filter) is not str or temporal_filter not in TEMPORAL_FILTERS:
            raise ValueError("invalid temporal filter")
        temporal_time = None if as_of is None else _time(as_of)
        if not isinstance(excluded_sources, (tuple, list)) or len(excluded_sources) > _legacy.MAX_RESULTS:
            raise ValueError("invalid excluded scope")
        for value in excluded_sources:
            if not isinstance(value, str) or len(value) > 1024:
                raise ValueError("excluded path exceeds bounds")
            relative_parts(value, "excluded source")
        external = [] if external_candidates is None or isinstance(external_candidates, str) else _candidate_list(external_candidates)
    except (ValueError, TypeError, OverflowError):
        return _invalid(diagnostics)
    lineage_wanted = lineage_tags or lineage_gate
    origin_wanted = origin_occupancy or max_untrusted_results is not None or lineage_wanted
    automatic = backend == "auto"
    if automatic:
        # Keep explicit mapping-file opt-in and all validation above the automatic selection.
        backend = "bm25"
        expand_query = True
        diagnostics.update(requested_backend="auto", backend=backend,
                           ranking="BM25 over words and Hangul syllable pairs, file name and title included")
    # Only an explicit, valid non-default value adds fields; the default output is unchanged.
    ngram_active = lexical_ngrams is not None and backend != "lexical" and not automatic
    if lexical_ngrams is not None:
        diagnostics["lexical_ngrams"] = lexical_ngrams
        diagnostics["lexical_ngram_channel"] = {
            "status": "active" if ngram_active else f"ignored_{'auto' if automatic else 'lexical'}_backend",
            "rank_key": "rrf_bm25_hangul2", "tokenizer": "hangul_syllable_bigram",
            "query_terms_used": 0, "query_terms_omitted": 0, "candidates": 0,
            "index": "in_memory_per_call", "limits": {"query_terms": MAX_NGRAM_QUERY_TERMS}}
        diagnostics["ranking"] += ("; lexical_ngrams=hangul2 adds a Hangul syllable-bigram BM25 rank to RRF k=60"
                                   if ngram_active else "; lexical_ngrams=hangul2 ignored: "
                                   + ("syllable pairs are counted without it" if automatic else "lexical backend has no BM25 rank"))
    if temporal_filter != "exclude":
        # Default output stays byte-identical; only the control arm says so.
        diagnostics.update({"temporal_filter": temporal_filter, "temporal_unfiltered": 0})
    if exclude_withdrawn:
        diagnostics.update({"exclude_withdrawn": True, "withdrawn_excluded": 0})
    if exclude_superseded:
        diagnostics.update({"exclude_superseded": True, "superseded_excluded": 0})
    if raw_snippets:
        diagnostics["raw_snippets"] = True
    try:
        resolve_note_path(vault, _legacy.CONFIG_RELPATH)
        safe_vault = vault.resolve(strict=True)
    except (ValueError, OSError) as exc:
        return _unopened(diagnostics, vault, exc, "invalid_vault")
    try:
        # Bind the bootstrap to a mark taken before reading/parsing. A mark
        # captured after the read could accidentally bless a replacement.
        config_path = resolve_note_path(safe_vault, _legacy.CONFIG_RELPATH)
        policy_stamp = _stamp(config_path)
    except (ValueError, OSError) as exc:
        return _unopened(diagnostics, safe_vault / _legacy.CONFIG_RELPATH, exc, "invalid_config")
    config = _legacy._read_config(safe_vault, diagnostics)
    if config is None:
        return _legacy._empty_result(diagnostics)
    if not _same_policy_stamp(safe_vault, policy_stamp):
        return _policy_changed(diagnostics)
    try:
        revocations = RevocationPolicy(safe_vault, config)
    except RevocationError:
        return _invalid(diagnostics, "revocation_unavailable")
    deny = tuple(config.get("deny_zones") or ())
    exclude = (*tuple(config.get("exclude_dirs") or ()), *_legacy.NOT_SEARCHED, *tuple(excluded_sources))
    priority = _legacy._priority_rules(config)
    if priority:
        diagnostics["ranking"] += "; final score ties prefer recall.priority_paths in listed order"
    # One bootstrap read establishes policy. If that policy forbids its own
    # config, subsequent reads cannot lawfully establish freshness.
    if _legacy._classified_skip(relative_parts(_legacy.CONFIG_RELPATH, "config path"), deny, exclude):
        return _invalid(diagnostics, "invalid_config")
    if isinstance(external_candidates, str):
        try:
            external = _sidecar(safe_vault, external_candidates, deny, exclude, diagnostics)
        except (ValueError, OSError, UnicodeError, OverflowError, RecursionError):
            return _invalid(diagnostics, "invalid_external_candidates")
    if external_candidates is not None:
        diagnostics["external_provider_status"] = "candidates_only_unverified"
    bounded_query = query[:_legacy.MAX_QUERY_CHARS]
    original_terms, query_limits = _legacy._bounded_terms(query)
    query_terms = original_terms
    phrase = _legacy._normalize(bounded_query)
    diagnostics["query_terms_used"] = len(query_terms)
    alias_directories = {}
    if expand_query:
        bind_mark, bind_listing = _query_expansion.directory_sinks(alias_directories)
        paths = _legacy._markdown_paths(safe_vault, deny, exclude, diagnostics,
                                        directory_sink=bind_mark, listing_sink=bind_listing)
    else:
        paths = _legacy._markdown_paths(safe_vault, deny, exclude, diagnostics)
    paths = _legacy._searched_notes(paths, config)
    if _withheld_paths:
        withheld_folded = {
            _fold_relpath(item)
            for item in _withheld_paths if isinstance(item, str)
        }
        paths = [(rel, p) for rel, p in paths if _fold_relpath(rel) not in withheld_folded]
    # Filename ambiguity is determined before file-count trimming. If the walk
    # itself was incomplete, graph expansion cannot prove global uniqueness.
    filenames = defaultdict(list)
    for rel, _ in paths:
        filenames[Path(rel).name].append(rel)
    complete_names = diagnostics["search_complete"]
    paths = _legacy._read_order(paths, priority)
    candidate_paths = [rel for rel, _ in paths]
    limits = diagnostics["limits"]
    if automatic:
        limits.update(files=_legacy.MAX_AUTO_FILES,
                      total_read_bytes=max(_legacy.MAX_AUTO_READ_BYTES, limits["total_read_bytes"]))
    if len(paths) > limits["files"]:
        diagnostics["omitted_file_limit"] = len(paths) - limits["files"]
        _legacy._omit(diagnostics, "file_count_limit")
        paths = paths[:limits["files"]]
    total_limit = limits["total_read_bytes"]
    documents = {}
    for index, (rel, path) in enumerate(paths):
        if not _same_file(config_path, policy_stamp):
            return _policy_changed(diagnostics)
        diagnostics["files_considered"] += 1
        try:
            # The walk checked the folder. The note itself is checked before and after its
            # bytes are read, its folder again below, and the whole path before it is returned.
            before = _stamp(path)
            if diagnostics["bytes_read"] + min(before[2], _legacy.MAX_FILE_BYTES + 1) > total_limit:
                diagnostics["omitted_total_byte_limit"] += len(paths) - index
                _legacy._omit(diagnostics, "total_byte_limit")
                break
            original_bytes = []
            text = _legacy._read_markdown(path, diagnostics, rel, raw_sink=original_bytes.append)
            if text is None:
                continue
            # UTF-8 notes are decoded without a BOM for ranking. Hash the raw
            # stable bytes, not normalized snippets or metadata guesses.
            raw = original_bytes[0]
            if before != _stamp(path) or raw.decode("utf-8-sig", errors="replace") != text:
                _legacy._omit(diagnostics, "source_changed")
                continue
            if revocations.enabled:
                text = revocations.filter_text(rel, raw.decode("utf-8")).removeprefix("\ufeff")
            metadata = _metadata(text)
            origin = _origin_label(text) if origin_wanted else None
            derived_from = _lineage.parse_derived_from(text) if lineage_wanted else ([], False)
            if not raw_snippets:
                text = sanitize_markdown_body(text, preserve_lines=True)
            documents[rel] = {"path": rel, "disk_path": path, "text": text, "stamp": before, "sha256": hashlib.sha256(raw).hexdigest(), "metadata": metadata, "origin": origin, "derived_from": derived_from}
        except OverflowError:
            _legacy._omit(diagnostics, "total_byte_limit")
        except (ValueError, OSError):
            diagnostics["skipped_unsafe"] += 1
            _legacy._omit(diagnostics, "unsafe_path")
    _drop_unsafe_folders(safe_vault, documents, deny, diagnostics)
    lineage_state = _lineage_state(documents, filenames, lineage_approve) if lineage_wanted else None
    lineage_gated = set()
    if lineage_gate:
        # The gate withholds by effective origin, so a derivative of an
        # untrusted source is withheld even under its own "own" label.
        lineage_gated = {rel for rel in documents
                         if lineage_state["effective"][rel] in ORIGIN_UNTRUSTED_LABELS
                         and rel not in lineage_state["approved"]}
    eligible = {}
    for rel, doc in documents.items():
        temporal = _temporal(doc, documents, filenames, temporal_time, complete_names)
        emitted_temporal = temporal if raw_snippets else _sanitize_temporal_output(temporal)
        if lineage_gate and emitted_temporal.get("supersession_source", {}).get("path") in lineage_gated:
            # The successor is withheld by the gate; its path and hash do
            # not ride along in another note's temporal entry.
            emitted_temporal = {key: value for key, value in emitted_temporal.items()
                                if key not in ("supersession_source", "superseded_by",
                                               "superseded_at")}
        doc["temporal"] = emitted_temporal
        # Under a cap this list names no note of a capped label; a returned match keeps its own entry.
        # The lineage gate withholds its notes from the list the same way.
        if len(diagnostics["temporal"]) < _legacy.MAX_RESULTS and not (
                max_untrusted_results is not None and doc["origin"] in ORIGIN_UNTRUSTED_LABELS) and not (
                rel in lineage_gated):
            diagnostics["temporal"].append({"path": rel, **emitted_temporal})
        lc_status = doc["metadata"].get("lifecycle_status")
        if exclude_withdrawn and lc_status == "withdrawn":
            diagnostics["withdrawn_excluded"] += 1
            continue
        if exclude_superseded and lc_status == "superseded":
            diagnostics["superseded_excluded"] += 1
            continue
        if temporal_time is not None and temporal["status"] in TEMPORAL_REJECTED_STATUSES:
            if temporal_filter == "exclude":
                diagnostics["temporal_rejected"] += 1
                continue
            diagnostics["temporal_unfiltered"] += 1
        eligible[rel] = doc
    if expand_query:
        expansion_eligible = (
            {rel: doc for rel, doc in eligible.items() if rel not in lineage_gated}
            if lineage_gate else eligible)
        expansion = _query_expansion._expand_documents(safe_vault, query, expansion_eligible,
            mapping=query_mapping, deny=deny, exclude=exclude, inventory_complete=diagnostics["search_complete"],
            plural_acronyms=automatic,
            mapping_byte_limit=max(0, total_limit-diagnostics["bytes_read"]))
        diagnostics["query_expansion"] = expansion
        diagnostics["bytes_read"] += expansion["mapping_bytes_read"]
        if expansion["status"] != "ok":
            return _invalid(diagnostics, "invalid_query_mapping")
        query_terms = tuple(expansion["terms"])
        diagnostics["query_terms_used"] = len(query_terms)
    if automatic:
        units = _question_units(query_terms)
        if len(units) > MAX_QUESTION_UNITS:
            units = units[:MAX_QUESTION_UNITS]
            query_limits = tuple(dict.fromkeys((*query_limits, "query_term_limit")))
        bm25, unit_weights, unit_titles = _rank_units(eligible, units)
        lexical_matches = {rel: {"path": rel, "line": 0, "title": title[:_legacy.MAX_TITLE_CHARS], "snippet": ""}
                           for rel, title in unit_titles.items()}
        lexical_scores = {}
        if temporal_time is None and not _asks_for_the_past(phrase, documents):
            for rel in bm25:
                metadata = eligible[rel]["metadata"]
                if metadata["lifecycle_status"] or metadata["replaced"]:
                    bm25[rel] *= RETIRED_SHARE
    else:
        rank_document = _query_expansion.rank_expanded if expand_query else _legacy._rank_document
        lexical_matches = {rel: match for rel, doc in eligible.items() if (match := rank_document(rel, doc["text"], phrase, query_terms)) is not None}
        lexical_scores = {rel: match["score"] for rel, match in lexical_matches.items()}
        bm25 = _bm25(eligible, query_terms) if backend != "lexical" else {}
    ngram_terms, ngram_scores = [], {}
    if ngram_active:
        # A separate view of the same eligible notes; no index survives this call.
        ngram_terms, ngram_omitted = _hangul2_query_terms(query_terms)
        ngram_scores = _bm25(eligible, ngram_terms, tokenize=_hangul2_tokens)
        diagnostics["lexical_ngram_channel"].update(query_terms_used=len(ngram_terms), query_terms_omitted=ngram_omitted, candidates=len(ngram_scores))
    external_ranks = {}
    for item in external:
        rel = item["path"]
        try:
            parts = relative_parts(rel, "external candidate")
            rel = "/".join(parts)
            if not rel.casefold().endswith(".md") or _legacy._classified_skip(parts, deny, exclude):
                raise ValueError("external path denied")
            resolve_note_path(safe_vault, rel, deny)
            if rel not in eligible or not eligible[rel]["text"].strip():
                raise ValueError("external source not safely read/temporally eligible")
            external_ranks[rel] = min(item["rank"], external_ranks.get(rel, item["rank"]))
        except (ValueError, OSError):
            diagnostics["external_rejected"] += 1
    step_order = _legacy._korean_step_order(query[:_legacy.MAX_QUERY_CHARS].strip().removesuffix("?"))
    order_evidence = {}
    if step_order:
        for rel in lexical_matches:
            if proof := _legacy._order_evidence(eligible[rel]["text"], step_order):
                order_evidence[rel] = proof
                if automatic:
                    # Ahead of a similar note that names the same steps without their order.
                    bm25[rel] /= RETIRED_SHARE
    lexical_ranks = {path: n for n, path in enumerate(_ranked_paths(lexical_scores, order_evidence=order_evidence), 1)}
    bm25_ranks = {path: n for n, path in enumerate(_ranked_paths(bm25, order_evidence=order_evidence), 1)}
    ngram_ranks = {path: n for n, path in enumerate(_ranked_paths(ngram_scores, order_evidence=order_evidence), 1)}
    rrf_keys = ("rrf_lexical", "rrf_bm25", "rrf_external", "rrf_bm25_hangul2") if ngram_active else ("rrf_lexical", "rrf_bm25", "rrf_external")
    active = lexical_scores if backend == "lexical" else bm25
    candidates = set(active) | set(external_ranks)
    if backend == "hybrid":
        candidates |= set(lexical_scores)
    candidates |= set(ngram_scores)
    matches = {}
    for rel in candidates:
        doc = eligible[rel]
        match = dict(lexical_matches.get(rel) or _fallback(doc, phrase, query_terms))
        if automatic:
            pass  # cited below, when the note is returned
        elif backend == "bm25" and rel in bm25:
            _bm25_passage(doc, match, phrase, query_terms)
        elif rel in ngram_scores and (backend == "bm25" or rel not in lexical_matches):
            # The bigram view scored this note and the active backend has no evidence line
            # for it: under bm25 no word-token BM25 score (the branch above), under hybrid no
            # lexical match (a word-token BM25 hit implies one). It may still hold an
            # external candidate rank, so cite a line holding those bigrams.
            _bm25_passage(doc, match, phrase, ngram_terms, tokenize=_hangul2_tokens)
        if rel in order_evidence:
            match["line"], line = order_evidence[rel]
            match["snippet"] = _legacy._snippet(line, phrase, query_terms)
        contributions = {"lexical": lexical_scores.get(rel, 0), "bm25": bm25.get(rel, 0.0), "rrf_lexical": 0.0, "rrf_bm25": 0.0, "rrf_external": 0.0, "graph": 0.0}
        ranks = {"lexical": lexical_ranks.get(rel), "bm25": bm25_ranks.get(rel), "external": external_ranks.get(rel)}
        if ngram_active:
            contributions.update(bm25_hangul2=ngram_scores.get(rel, 0.0), rrf_bm25_hangul2=0.0)
            ranks["bm25_hangul2"] = ngram_ranks.get(rel)
        if backend == "hybrid" or external_candidates is not None or ngram_active:
            if rel in lexical_ranks and backend != "bm25":
                contributions["rrf_lexical"] = 1 / (RRF_K + lexical_ranks[rel])
            if rel in bm25_ranks and backend != "lexical":
                contributions["rrf_bm25"] = 1 / (RRF_K + bm25_ranks[rel])
            if rel in external_ranks:
                contributions["rrf_external"] = 1 / (RRF_K + external_ranks[rel])
            if rel in ngram_ranks:
                contributions["rrf_bm25_hangul2"] = 1 / (RRF_K + ngram_ranks[rel])
            match["score"] = sum(contributions[key] for key in rrf_keys)
        else:
            match["score"] = active[rel]
        match.update({"scores": contributions, "ranks": ranks, "source": None if automatic else _source(doc, match), "temporal": doc["temporal"], "graph": [], "review_status": "needs_review", "source_authority": "unverified"})
        matches[rel] = match
    # Under a cap the first N direct matches of a capped label, in final rank order, are the
    # only such notes that take part: the rest are no result, seed, link origin or link target.
    capped_out = set()
    cap_link_targets_withheld = set()
    lineage_link_targets_withheld = set()
    if max_untrusted_results is not None:
        kept = 0
        for rel in _ranked_paths({rel: match["score"] for rel, match in matches.items()}, priority, order_evidence=order_evidence):
            if documents[rel]["origin"] in ORIGIN_UNTRUSTED_LABELS:
                kept += 1
                if kept > max_untrusted_results:
                    capped_out.add(rel)
    seeds = [rel for rel in _ranked_paths({rel: match["score"] for rel, match in matches.items()}, order_evidence=order_evidence)
             if rel not in capped_out and rel not in lineage_gated][:limit]
    if expand_links and complete_names:
        frontier = [(seed, seed, 0, (seed,)) for seed in seeds]
        while frontier:
            origin, seed, depth, visited = frontier.pop(0)
            if depth >= expand_links:
                continue
            doc = eligible[origin]
            links = 0
            for line_number, line in enumerate(doc["text"].splitlines(), 1):
                for found in _LINK.finditer(line):
                    if links >= MAX_LINKS_PER_NOTE:
                        _legacy._omit(diagnostics, "graph_link_limit")
                        break
                    links += 1
                    diagnostics["graph_links_considered"] += 1
                    filename = _filename(found.group(1))
                    destinations = filenames.get(filename, []) if filename else []
                    if len(destinations) > 1:
                        diagnostics["graph_ambiguous"] += 1
                        continue
                    if not destinations or destinations[0] not in eligible:
                        diagnostics["graph_unresolved"] += 1
                        continue
                    target = destinations[0]
                    if target in visited:
                        continue
                    withheld_link = False
                    if target in lineage_gated:
                        lineage_link_targets_withheld.add(target)
                        withheld_link = True
                    if max_untrusted_results is not None and (target in capped_out or (
                            target not in matches and documents[target]["origin"] in ORIGIN_UNTRUSTED_LABELS)):
                        cap_link_targets_withheld.add(target)
                        withheld_link = True
                    if withheld_link:
                        continue
                    proof = {"origin_path": origin, "origin_line": line_number, "origin_quote": found.group(0), "origin_sha256": doc["sha256"], "target_filename": filename, "depth": depth + 1, "seed_path": seed}
                    propagation = matches[seed]["score"] * (0.5 ** (depth + 1))
                    if target not in matches:
                        target_doc = eligible[target]
                        match = _fallback(target_doc, phrase, query_terms)
                        scores = {"lexical": 0, "bm25": 0.0, "rrf_lexical": 0.0, "rrf_bm25": 0.0, "rrf_external": 0.0, "graph": propagation}
                        ranks = {"lexical": None, "bm25": None, "external": None}
                        if ngram_active:
                            scores.update(bm25_hangul2=0.0, rrf_bm25_hangul2=0.0)
                            ranks["bm25_hangul2"] = None
                        match.update({"score": propagation, "scores": scores, "ranks": ranks, "source": _source(target_doc, match), "temporal": target_doc["temporal"], "graph": [], "review_status": "needs_review", "source_authority": "unverified"})
                        matches[target] = match
                    if len(matches[target]["graph"]) < MAX_GRAPH_PROOFS and proof not in matches[target]["graph"]:
                        matches[target]["graph"].append(proof)
                    if len(frontier) < limits["files"] and len(matches) < limits["files"]:
                        frontier.append((target, seed, depth + 1, (*visited, target)))
                if links >= MAX_LINKS_PER_NOTE:
                    break
    elif expand_links:
        _legacy._omit(diagnostics, "graph_filename_index_incomplete")
    # Build opt-in backlink/degree/header metadata over eligible non-withheld notes.
    need_graph_meta = include_blast_radius or corroboration_boost or skeletonize_siblings
    revoked_paths_graph = (
        {p.casefold() for p in revocations.affected_paths}
        if revocations.enabled else set()
    )
    non_matching_untrusted = (
        {
            rel for rel in eligible
            if rel not in matches and documents[rel]["origin"] in ORIGIN_UNTRUSTED_LABELS
        }
        if max_untrusted_results is not None else set()
    )
    graph_excluded = capped_out | non_matching_untrusted | lineage_gated | {
        rel for rel in eligible if rel.casefold() in revoked_paths_graph
    }
    note_types: dict[str, str] = {}
    note_roles: dict[str, str] = {}
    note_statuses: dict[str, str] = {}
    note_headers: dict[str, str] = {}
    note_headings: dict[str, list[str]] = {}
    incoming_links: dict[str, list[tuple[str, int]]] = {}
    link_degree: dict[str, int] = {}
    complete_graph = bool(complete_names and diagnostics["search_complete"])
    if need_graph_meta:
        for rel, doc in eligible.items():
            ntype, nrole, nstatus, nheader, nheads = _note_header_and_headings(doc["text"])
            note_types[rel] = ntype
            note_roles[rel] = nrole
            note_statuses[rel] = nstatus
            note_headers[rel] = nheader
            note_headings[rel] = nheads
        if complete_graph and (include_blast_radius or corroboration_boost):
            incoming_links, link_degree = _build_link_graph(
                eligible, filenames, graph_excluded)
        elif include_blast_radius and not complete_graph:
            _legacy._omit(
                diagnostics,
                "blast_radius_filename_index_incomplete"
                if not complete_names else "blast_radius_scan_incomplete",
            )
    corroborated_paths: set[str] = set()
    if corroboration_boost:
        distinct_query_terms = tuple(dict.fromkeys(query_terms))
        for rel, match in matches.items():
            if rel in graph_excluded:
                match["corroborated"] = False
                match["distinct_terms_matched"] = 0
                match["corroboration_guard"] = "none"
                continue
            norm_body = _legacy._normalize(eligible[rel]["text"])
            distinct_matched = sum(1 for term in distinct_query_terms if term in norm_body)
            norm_title = _legacy._normalize(str(match.get("title", "")))
            norm_header = _legacy._normalize(note_headers.get(rel, ""))
            entry_hit = (
                any(term in norm_title or term in norm_header for term in distinct_query_terms)
                or _legacy._priority_rank(rel, priority) < len(priority)
            )
            central_hit = complete_graph and link_degree.get(rel, 0) >= 2
            is_corrob = len(distinct_query_terms) >= 2 and distinct_matched >= 2 and (entry_hit or central_hit)
            if entry_hit and central_hit:
                guard = "entry_and_central"
            elif entry_hit:
                guard = "entry"
            elif central_hit:
                guard = "central"
            else:
                guard = "none"
            match["corroborated"] = is_corrob
            match["distinct_terms_matched"] = distinct_matched
            match["corroboration_guard"] = guard
            if is_corrob:
                corroborated_paths.add(rel)
        diagnostics["corroboration_boost"] = {
            "enabled": True,
            "query_terms": len(distinct_query_terms),
            "promoted_count": len(corroborated_paths),
        }
        diagnostics["ranking"] += "; corroboration_boost promotes entry/central notes matching >=2 distinct query terms"
    # Recheck the policy and every returned source/graph origin. A changed
    # policy never yields previously read content. No old index/cache is used.
    final_config = _legacy._read_config(safe_vault, _legacy._diagnostics())
    if final_config != config:
        return _policy_changed(diagnostics)
    ranked = [matches[rel] for rel in _ranked_paths(
        {rel: match["score"] for rel, match in matches.items()},
        priority,
        order_evidence=order_evidence,
        corroborated=corroborated_paths,
    )]
    selected = []
    dropped = []
    verified_hashes = {}
    note_texts: dict[str, str] = {}  # the same notes as they are, for _mask_line
    expansion_sources = {entry['source_path'] for entry in diagnostics.get('query_expansion', {}).get('expansions', [])
                         if entry['source_kind'] == 'frontmatter_alias'}
    displaced = []
    lineage_displaced = []
    for match in ranked:
        if not _same_policy_stamp(safe_vault, policy_stamp):
            return _policy_changed(diagnostics)
        if match["path"] in capped_out:
            # A ceiling, not a weight: the slot is left for a later source instead.
            displaced.append(match["path"])
            if match["path"] in lineage_gated:
                lineage_displaced.append(match["path"])
            continue
        if match["path"] in lineage_gated:
            # Withheld by effective origin; the slot goes to a later source.
            lineage_displaced.append(match["path"])
            continue
        bound_paths = {match["path"]} | {proof["origin_path"] for proof in match["graph"]} | {proof["seed_path"] for proof in match["graph"]}
        bound_paths |= expansion_sources
        bound_paths |= {documents[rel]["temporal"]["supersession_source"]["path"] for rel in tuple(bound_paths) if "supersession_source" in documents[rel]["temporal"]}
        try:
            for rel in sorted(bound_paths):
                if not _same_policy_stamp(safe_vault, policy_stamp):
                    return _policy_changed(diagnostics)
                path = resolve_note_path(safe_vault, rel, deny)
                if _legacy._classified_skip(relative_parts(rel, "source recheck"), deny, exclude) or _stamp(path) != documents[rel]["stamp"]:
                    raise ValueError("source changed")
                if rel not in verified_hashes:
                    # A note that was found is not dropped because the search used up its bytes.
                    # This reread has its own bound: the few notes behind the results, each up
                    # to MAX_FILE_BYTES. Past the search budget it is counted on its own.
                    raw, stable = _legacy._read_regular_bytes(path, _legacy.MAX_FILE_BYTES)
                    within = diagnostics["bytes_read"] + len(raw) <= total_limit
                    counter = "bytes_read" if within else "verification_bytes_read"
                    diagnostics[counter] = diagnostics.get(counter, 0) + len(raw)
                    if not stable or _stamp(path) != documents[rel]["stamp"]:
                        raise ValueError("source changed while verifying")
                    verified_hashes[rel] = hashlib.sha256(raw).hexdigest()
                    if _mask_line is not None:
                        note_texts[rel] = raw.decode("utf-8", "ignore").removeprefix("\ufeff")
                if verified_hashes[rel] != documents[rel]["sha256"]:
                    raise ValueError("source content changed")
        except (ValueError, OSError, OverflowError):
            _legacy._omit(diagnostics, "source_changed")
            dropped.append(match["path"])
            continue
        if match["source"] is None:
            doc = documents[match["path"]]
            if not match["line"]:
                _cite_units(doc, match, units, unit_weights)
            if not match["line"]:
                # Only the file name matched.
                match.update(_fallback(doc, phrase, query_terms), score=match["score"])
            match["source"] = _source(doc, match)
        if _mask_line is not None and match["line"]:
            # The MCP server hides secrets in the whole line: its filter knows neither a piece of one nor the label above it.
            # It gets the whole note as well, because the text of the search has no comments any more.
            lines = documents[match["path"]]["text"].splitlines()
            of_note = partial(_mask_line, note=note_texts[match["path"]])
            if (masked := of_note(lines, match["line"])) != lines[match["line"] - 1]:
                match["snippet"] = _heaviest_part(masked, units, unit_weights)
            title = unit_titles.get(match["path"], match["title"])  # not cut yet
            title_line = _legacy._title(lines, Path(match["path"]).stem)[1]
            # A note without a title goes by its file name.
            if (masked := _masked_part(title, lines, title_line, of_note) if title_line else _mask_line([title], 1, "")) != title:
                match["title"] = masked[:_legacy.MAX_TITLE_CHARS]
            successor = match["temporal"].get("superseded_by", "").strip("[]")
            if (masked := of_note([successor], 1)) != successor:
                match["temporal"] = {**match["temporal"], "superseded_by": masked}
        selected.append(match)
        if len(selected) >= limit:
            break
    if _legacy._read_config(safe_vault, _legacy._diagnostics()) != config or not _same_policy_stamp(safe_vault, policy_stamp):
        return _policy_changed(diagnostics)
    abstention_gate = None
    returned = selected
    if abstain_margin is not None or abstain_floor is not None:
        # Decided on the verified selection's ranked candidates, before any
        # context is rendered: an abstained call returns no context and no
        # matches, and the withheld paths are named in the gate report. The
        # freshness sweeps below still bind the withheld sources.
        abstention_gate = _abstention_gate(
            ranked, capped_out | lineage_gated, set(dropped), backend,
            abstain_margin, abstain_floor)
        abstention_gate["withheld_count"] = len(selected) if abstention_gate["decision"] == "abstain" else 0
        abstention_gate["withheld_paths"] = (
            [match["path"] for match in selected] if abstention_gate["decision"] == "abstain" else [])
        diagnostics["abstention"] = (
            "gate_abstained" if abstention_gate["decision"] == "abstain" else "gate_answered")
        if abstention_gate["decision"] == "abstain":
            returned = []
    blast_bound_paths: set[str] = set()
    if include_blast_radius:
        matches_with_deps = 0
        total_deps = 0
        for match in returned:
            deps = (
                _blast_radius_for(match["path"], incoming_links, note_roles)
                if complete_graph else []
            )
            match["blast_radius"] = deps
            if deps:
                matches_with_deps += 1
                total_deps += len(deps)
                for dep in deps:
                    blast_bound_paths.add(dep["path"])
        diagnostics["blast_radius"] = {
            "enabled": True,
            "complete": complete_graph,
            "matches_with_dependents": matches_with_deps,
            "total_dependents": total_deps,
        }
    if skeletonize_siblings:
        spine_paths: set[str] = set()
        for match in returned:
            if match.get("graph"):
                spine_paths.add(match["path"])
                for proof in match["graph"]:
                    spine_paths.add(proof["seed_path"])
                    spine_paths.add(proof["origin_path"])
        families: dict[tuple[str, str], list[dict]] = defaultdict(list)
        for match in returned:
            parent_dir = Path(match["path"]).parent.as_posix()
            if parent_dir == ".":
                parent_dir = ""
            families[(parent_dir, note_types.get(match["path"], "untyped"))].append(match)
        families_skeletonized = 0
        notes_skeletonized = 0
        chars_saved = 0
        for members in families.values():
            if len(members) < MIN_SIBLINGS_FOR_SKELETON:
                for match in members:
                    match["skeleton"] = False
                continue
            family_did_skeleton = False
            for idx, match in enumerate(members):
                rel = match["path"]
                if idx == 0 or rel in spine_paths:
                    match["skeleton"] = False
                    continue
                if _mask_line is not None and rel in note_headings:
                    note_headings[rel] = _note_header_and_headings(documents[rel]["text"], partial(_mask_line, note=note_texts[rel]))[4]
                skel = _skeleton_snippet(
                    note_types.get(rel, "untyped"),
                    note_statuses.get(rel, ""),
                    str(match.get("title", Path(rel).stem)),
                    note_headings.get(rel, []),
                )
                orig = str(match.get("snippet", ""))
                if len(skel) < len(orig):
                    chars_saved += len(orig) - len(skel)
                    match["snippet"] = skel
                    match["skeleton"] = True
                    match["skeleton_headings"] = list(note_headings.get(rel, []))
                    notes_skeletonized += 1
                    family_did_skeleton = True
                else:
                    match["skeleton"] = False
            if family_did_skeleton:
                families_skeletonized += 1
        diagnostics["sibling_skeletonization"] = {
            "enabled": True,
            "min_siblings": MIN_SIBLINGS_FOR_SKELETON,
            "families_skeletonized": families_skeletonized,
            "notes_skeletonized": notes_skeletonized,
            "chars_saved": chars_saved,
        }
    render_matches = returned
    if include_blast_radius and returned:
        render_matches = []
        for match in returned:
            deps = match.get("blast_radius") or []
            if deps:
                dep_summary = ", ".join(
                    f"{dep['path']}:{dep['line']} ({dep['role']})" for dep in deps[:6]
                )
                if len(deps) > 6:
                    dep_summary += f", +{len(deps) - 6} more"
                render_item = dict(match)
                render_item["snippet"] = f"{match['snippet']}\nBlast radius: {dep_summary}"
                render_matches.append(render_item)
            else:
                render_matches.append(match)
    context = _legacy._render_context(render_matches, max_tokens, diagnostics)
    # A later hash/config read or rendering callback must not leave an earlier
    # source silently stale. Sweep every selected provenance dependency after
    # the last data read and render, and check policy on both sides of the sweep.
    if not _same_policy_stamp(safe_vault, policy_stamp):
        return _policy_changed(diagnostics)
    if expand_query:
        checked_bytes, fresh = _query_expansion.verify_mapping(safe_vault, diagnostics['query_expansion'],
            deny=deny, exclude=exclude, byte_limit=max(0, total_limit-diagnostics['bytes_read']))
        diagnostics['bytes_read'] += checked_bytes
        diagnostics['query_expansion']['mapping_bytes_read'] += checked_bytes
        if not fresh:
            _legacy._omit(diagnostics, 'query_mapping_changed_or_verification_byte_limit')
            return _invalid(diagnostics, 'source_changed')
        if not _same_policy_stamp(safe_vault, policy_stamp):
            return _policy_changed(diagnostics)
    final_bound = {match["path"] for match in selected}
    final_bound |= expansion_sources
    final_bound |= blast_bound_paths
    final_bound |= {proof[key] for match in selected for proof in match["graph"] for key in ("origin_path", "seed_path")}
    final_bound |= {documents[rel]["temporal"]["supersession_source"]["path"] for rel in tuple(final_bound) if "supersession_source" in documents[rel]["temporal"]}
    try:
        for rel in sorted(final_bound):
            path = resolve_note_path(safe_vault, rel, deny)
            if _legacy._classified_skip(relative_parts(rel, "final source sweep"), deny, exclude) or _stamp(path) != documents[rel]["stamp"]:
                raise ValueError("source changed after verification")
    except (ValueError, OSError):
        diagnostics["temporal"] = []
        _legacy._omit(diagnostics, "source_changed")
        return _invalid(diagnostics, "source_changed")
    if not _same_policy_stamp(safe_vault, policy_stamp):
        return _policy_changed(diagnostics)
    if expansion_sources:
        checked = _query_expansion.verify_inventory(safe_vault, documents, alias_directories, deny=deny, exclude=exclude)
        diagnostics['query_expansion']['inventory_verification'] = checked
        if checked['status'] != 'ok':
            _query_expansion.invalidate_expansion(diagnostics['query_expansion'], query)
            _legacy._omit(diagnostics, 'alias_inventory_changed')
            return _invalid(diagnostics, 'source_changed')
        if not _same_policy_stamp(safe_vault, policy_stamp):
            return _policy_changed(diagnostics)
    try:
        revocations.recheck()
    except RevocationError:
        return _invalid(diagnostics, "revocation_changed_or_unavailable")
    if revocations.enabled:
        if (_legacy._read_config(safe_vault, _legacy._diagnostics()) != config
                or not _same_policy_stamp(safe_vault, policy_stamp)):
            return _policy_changed(diagnostics)
        try:
            for rel in final_bound:
                if _stamp(resolve_note_path(safe_vault, rel, deny)) != documents[rel]['stamp']:
                    raise ValueError('source_changed')
        except (ValueError, OSError):
            return _invalid(diagnostics, 'source_changed')
    # Only here, past every freshness check: a failed run names no path. A note
    # dropped by the temporal filter was read and is no omission.
    _legacy._sample_omitted(diagnostics, [*(rel for rel in candidate_paths if rel not in documents), *dropped])
    # Query limits affect the answer, never filename uniqueness, expansion or
    # historical resolution. Apply them after the inventory has served its users.
    _legacy._record_query_limits(diagnostics, query_limits)
    _legacy._record_scope(diagnostics, len(returned))
    if abstention_gate is not None and abstention_gate["decision"] == "abstain" and selected:
        diagnostics["answer_state"] = "abstained"
        withheld_paths = {match["path"] for match in selected}
        diagnostics["temporal"] = [
            entry for entry in diagnostics["temporal"]
            if entry["path"] not in withheld_paths]
        for entry in diagnostics["temporal"]:
            if entry.get("supersession_source", {}).get("path") in withheld_paths:
                for key in ("supersession_source", "superseded_by", "superseded_at"):
                    entry.pop(key, None)
        expansion = diagnostics.get("query_expansion")
        if expansion:
            removed_terms = set()
            kept_expansions = []
            for entry in expansion.get("expansions", []):
                if entry.get("source_path") in withheld_paths:
                    removed_terms.update(entry.get("added_terms", []))
                else:
                    kept_expansions.append(entry)
            expansion["expansions"] = kept_expansions
            expansion["ambiguities"] = [
                entry for entry in expansion.get("ambiguities", [])
                if not withheld_paths.intersection(entry.get("source_paths", []))]
            expansion["terms"] = [
                term for term in expansion.get("terms", [])
                if term in original_terms or term not in removed_terms]
    if automatic:
        # Each rendered block is a source label followed by its budgeted
        # snippet. Report literal overlap only, never infer answerability.
        passages = _legacy._normalize(" ".join(block.partition("\n")[2] for block in context.split("\n\n")))
        diagnostics["literal_query_coverage"] = {
            "terms": len(original_terms),
            "in_context": sum(term in passages for term in original_terms),
        }
    if miss_diagnostics:
        revoked_paths = {p.casefold() for p in revocations.affected_paths} if revocations.enabled else set()
        revoked_excluded = 0
        capped_unlisted = 0
        lineage_unlisted = 0
        eligible_meta = []
        for rel, doc in eligible.items():
            if rel.casefold() in revoked_paths or not doc["text"].strip():
                if rel.casefold() in revoked_paths:
                    revoked_excluded += 1
                continue
            if max_untrusted_results is not None and doc["origin"] in ORIGIN_UNTRUSTED_LABELS:
                # Under a cap the near-key list names no note of a capped label, like diagnostics.temporal.
                capped_unlisted += 1
                continue
            if rel in lineage_gated:
                # The lineage gate withholds its notes from near_keys the same way.
                lineage_unlisted += 1
                continue
            eligible_meta.append((rel, _legacy._near_key_title(doc["text"], Path(rel).stem)))
        diagnostics["miss_diagnostics"] = _legacy._build_miss_diagnostics(
            phrase,
            query_terms,
            eligible_meta,
            diagnostics,
            len(selected),
            temporal_rejected=diagnostics.get("temporal_rejected", 0),
            withdrawn_excluded=diagnostics.get("withdrawn_excluded", 0),
            superseded_excluded=diagnostics.get("superseded_excluded", 0),
            revoked_excluded=revoked_excluded,
        )
        missed = diagnostics["miss_diagnostics"]
        if abstention_gate is not None and abstention_gate["decision"] == "abstain" and selected:
            missed.update({"triggered": True, "why": "abstained_by_gate",
                           "near_keys": [],
                           "not_answered": ["abstention_gate_withheld_matches"]})
        if missed["triggered"]:
            if capped_unlisted:
                missed["not_answered"].append("capped_origin_notes_not_listed")
            if lineage_unlisted:
                missed["not_answered"].append("lineage_gated_notes_not_listed")
            if displaced and missed["why"] == "no_matching_terms_in_searched_notes":
                # The terms did match: the cap passed over every note that held them.
                missed["why"] = "filtered_by_origin_cap"
            elif lineage_displaced and missed["why"] == "no_matching_terms_in_searched_notes":
                missed["why"] = "filtered_by_lineage_gate"
    if separate_channel_scores:
        diagnostics["channel_score_separation"] = True
        for match in returned:
            match["channel_scores"] = _build_channel_scores(match)
    if include_null_control:
        revoked_paths = {p.casefold() for p in revocations.affected_paths} if revocations.enabled else set()
        active_eligible = {
            rel: doc
            for rel, doc in eligible.items()
            if not (rel.casefold() in revoked_paths or not doc["text"].strip())
        }
        diagnostics["null_control"] = _build_null_control(active_eligible, returned)
    if origin_occupancy or max_untrusted_results is not None:
        diagnostics["origin_occupancy"] = _build_origin_occupancy(returned, documents, max_untrusted_results, displaced, cap_link_targets_withheld)
    if origin_wanted:
        for match in returned:
            match["content_origin"] = documents[match["path"]]["origin"]
    if lineage_wanted:
        diagnostics["lineage"] = {
            "schema": _lineage.LINEAGE_REPORT_SCHEMA,
            "basis": "frontmatter_content_origin_and_derived_from",
            "gate": lineage_gate,
            "approved_paths": sorted(lineage_state["approved"]),
            "withheld": len(lineage_displaced),
            "withheld_paths": lineage_displaced[:_legacy.MAX_RESULTS],
            "link_targets_withheld": len(lineage_link_targets_withheld),
            "note": "labels and lineage are frontmatter declarations; an undeclared copy is not detected",
        }
        for match in returned:
            rel = match["path"]
            match["lineage"] = _lineage.capability_tag(
                rel, documents[rel]["origin"], lineage_state["effective"][rel],
                _lineage.lineage_paths(rel, lineage_state["parents"]),
                approved=rel in lineage_state["approved"],
                unresolved=_lineage.unresolved_ancestors(rel, lineage_state["parents"]),
                truncated=_lineage.lineage_truncated(rel, lineage_state["parents"]),
                approved_ancestor=any(
                    ancestor in lineage_state["approved"]
                    for ancestor in _lineage.lineage_paths(rel, lineage_state["parents"])),
            )
    if abstention_gate is not None:
        diagnostics["abstention_gate"] = abstention_gate
    if automatic and not full_diagnostics:
        unused = [] if expand_links else ["graph_ambiguous", "graph_unresolved", "graph_links_considered"]
        if external_candidates is None:
            unused += ["external_rejected", "external_bytes_read", "external_provider_status"]
        if temporal_time is None:
            unused.append("temporal_rejected")
        capped = set() if max_untrusted_results is None else {
            match["path"] for match in returned if match["content_origin"] in ORIGIN_UNTRUSTED_LABELS}
        _brief_diagnostics(diagnostics, returned, capped, unused)
    return {"context": context, "matches": returned, "diagnostics": diagnostics}
