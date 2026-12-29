#!/usr/bin/env python3
"""Capture or compare citation context without editing a note or judging truth.

Only the current ledger selects files. A snapshot holds digests, labels and
positions, never instructions, source paths or snippets. Keep it trusted.
"""
from __future__ import annotations

import argparse
from bisect import bisect_left, bisect_right
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import sys

import vault_claim_ledger as links

INPUT = "agentic-vault/citation-review-input/v1"
SNAPSHOT = "agentic-vault/citation-snapshot/v1"
REPORT = "agentic-vault/citation-review/v1"
ROLES = ("direct", "indirect", "method", "mention", "background", "unclassified")
SOURCE_ROLES = (None, "raw_input", "distilled_note", "verified_artifact")
MAX_SNAPSHOT_BYTES = 4 * 1024 * 1024
MAX_LINES = 250_000
MAX_CANDIDATES = 64
FLANK = 48
_ATX = re.compile(r"^ {0,3}(#{1,6})(?:[ \t]+|$)")
_FENCE = re.compile(r"^ {0,3}(\x60{3,}|~{3,})")
_HASHED = ("source_sha256", "span_sha256", "context_sha256")


def _hash(value):
    raw = json.dumps(value, ensure_ascii=False, separators=(",", ":"),
                     sort_keys=True, allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _digest(value):
    return type(value) is str and links._HASH_RE.fullmatch(value) is not None


def _inputs(data):
    """Only the annotated format adds scope and role. Validate v1 unchanged."""
    if type(data) is not dict or data.get("schema") != INPUT:
        links.validate_ledger(data)
        return data["claims"]
    if set(data) != {"schema", "claims"} or type(data["claims"]) is not list:
        links._reject("invalid_review_input")
    claims = data["claims"]
    if len(claims) > links.MAX_CLAIMS:
        links._reject("too_many_claims")
    bare = []
    for claim in claims:
        if type(claim) is not dict or ("scope" in claim and
                not links._clean_text(claim["scope"], 500)):
            links._reject("invalid_review_claim")
        row = claim.copy()
        row.pop("scope", None)
        cites = row.get("citations", [])
        if type(cites) is not list or len(cites) > links.MAX_CITATIONS_PER_CLAIM:
            links._reject("invalid_citations")
        row["citations"] = []
        for cite in cites:
            if type(cite) is not dict or cite.get("role", "unclassified") not in ROLES:
                links._reject("invalid_evidence_role")
            item = cite.copy()
            item.pop("role", None)
            row["citations"].append(item)
        bare.append(row)
    links.validate_ledger({"schema": links.LEDGER_SCHEMA, "claims": bare})
    return claims


def _identity(item):
    # Roles and locations can change. Neither is the identity of the citation.
    return item["source_sha256"], item["span_sha256"], item["kind"]


def _validate_snapshot(snapshot):
    def require(ok):
        if not ok:
            links._reject("invalid_snapshot")

    require(type(snapshot) is dict and set(snapshot) == {
        "schema", "require_distilled_sources", "claims", "snapshot_sha256"})
    require(snapshot["schema"] == SNAPSHOT and _digest(snapshot["snapshot_sha256"]))
    require(type(snapshot["require_distilled_sources"]) is bool)
    rows = snapshot["claims"]
    require(type(rows) is list and 0 < len(rows) <= links.MAX_CLAIMS)
    ids = set()
    total = 0
    for row in rows:
        require(type(row) is dict and set(row) == {"id", "text_sha256", "scope_sha256", "citations"})
        key = row["id"]
        require(type(key) is str and links._ID_RE.fullmatch(key)
                and key not in ids and not links.contains_sensitive(key))
        ids.add(key)
        require(_digest(row["text_sha256"]))
        require(row["scope_sha256"] is None or _digest(row["scope_sha256"]))
        cites = row["citations"]
        require(type(cites) is list and 0 < len(cites) <= links.MAX_CITATIONS_PER_CLAIM)
        total += len(cites)
        require(total <= links.MAX_TOTAL_CITATIONS)
        seen = set()
        for cite in cites:
            require(type(cite) is dict and set(cite) == {
                *_HASHED, "kind", "role", "source_role", "width", "start_line", "end_line"})
            require(all(_digest(cite[field]) for field in _HASHED))
            require(cite["kind"] in ("text", "lines") and cite["role"] in ROLES
                    and cite["source_role"] in SOURCE_ROLES)
            require(all(type(cite[k]) is int for k in ("width", "start_line", "end_line")))
            require(1 <= cite["start_line"] <= cite["end_line"] <= MAX_LINES
                    and 1 <= cite["width"] <= 4 * links.MAX_SPAN_CHARS)
            require(_identity(cite) not in seen)
            seen.add(_identity(cite))
    if snapshot["snapshot_sha256"] != _hash({
            k: v for k, v in snapshot.items() if k != "snapshot_sha256"}):
        links._reject("snapshot_checksum_mismatch")


class _Document:
    """Map normalized offsets back to physical lines and local Markdown context."""

    def __init__(self, loaded):
        _, self.text, _, lines, _ = loaded
        self.starts, self.ends, self.lines = [], [], []
        self.sections, self.blocks = [], []
        self.bounds = []
        offset = 0
        headings = []
        fence = ""
        section = _hash([])
        boundary = True
        for number, raw in enumerate(lines, 1):
            line = links.normalize_span_text(raw)
            if not line:
                boundary = True
                continue
            mark = _FENCE.match(raw)
            title = None if fence else _ATX.match(raw)
            marker = False
            if fence:
                if (mark and mark[1].startswith(fence)
                        and not raw[mark.end():].strip()):
                    fence = ""
                    marker = True
            elif mark:
                fence = mark[1]
                marker = True
            elif title:
                level = len(title[1])
                while headings and headings[-1][0] >= level:
                    headings.pop()
                headings.append((level, _hash(line)))
                section = _hash(headings)
            start, end = offset, offset + len(line)
            if boundary or title or marker:
                self.bounds.append([start, end])
            self.bounds[-1][1] = end
            self.starts.append(start)
            self.ends.append(end)
            self.lines.append(number)
            self.blocks.append(len(self.bounds) - 1)
            self.sections.append((section, bool(fence), marker))
            offset = end + 1
            boundary = bool(title or marker)
        if self.text and offset - 1 != len(self.text):
            links._reject("normalization_mismatch")

    def _location(self, start, end):
        first = bisect_right(self.starts, start) - 1
        last = bisect_left(self.ends, end)
        left = self.bounds[self.blocks[first]][0]
        right = self.bounds[self.blocks[last]][1]
        # Keep enough to tell a repeated quote from its neighbour, without
        # tying a citation to edits elsewhere in the file.
        context = _hash([self.sections[first], self.sections[last],
                         self.text[max(left, start - FLANK):start],
                         self.text[end:min(right, end + FLANK)]])
        return {"start_line": self.lines[first], "end_line": self.lines[last],
                "width": end - start, "context_sha256": context}

    def places(self, cite, width, work):
        work.charge(len(self.text))
        if type(cite["span"]) is str:
            needle = links.normalize_span_text(cite["span"])
            start = self.text.find(needle)
            while start >= 0:
                yield self._location(start, start + len(needle))
                start = self.text.find(needle, start + 1)
            return
        # For line selectors the snapshot contains no quote. Consider only
        # whole-line windows of the recorded width with the exact span digest.
        for start in self.starts:
            end = start + width
            if end > len(self.text):
                break
            if end != self.ends[bisect_left(self.ends, end)]:
                continue
            work.charge(width)
            if hashlib.sha256(self.text[start:end].encode("utf-8")).hexdigest() == cite["span_sha256"]:
                yield self._location(start, end)


class _Review:
    def __init__(self, vault, strict):
        if type(strict) is not bool:
            links._reject("invalid_options")
        try:
            if not isinstance(vault, (str, os.PathLike)):
                links._reject("invalid_vault")
            root = Path(vault)
            if not root.is_dir() or root.is_symlink():
                links._reject("invalid_vault")
        except (OSError, RuntimeError):
            links._reject("invalid_vault")
        self.strict = strict
        self.cache = links._SourceCache(root, *links._vault_zones(root))
        self.documents = {}
        self.lines = self.chars = 0

    def charge(self, n):
        self.chars += n
        if self.chars > links.MAX_SPAN_SEARCH_CHARS:
            links._reject("review_budget_exceeded")

    def places(self, cite, width):
        key = cite["source"]
        if key not in self.documents:
            loaded, error = self.cache.read(key)
            if error:
                links._reject("source_unavailable")
            self.lines += len(loaded[3])
            if self.lines > MAX_LINES:
                links._reject("review_line_limit")
            self.documents[key] = _Document(loaded)
        result = []
        for item in self.documents[key].places(cite, width, self):
            if len(result) == MAX_CANDIDATES:
                links._reject("too_many_locations")
            result.append(item)
        return result

    def check(self, cite):
        return links._check_citation(cite, self.cache,
                                     require_distilled_sources=self.strict)[1]


def _claim(claim):
    return {"id": claim["id"], "text_sha256": links.span_sha256(claim["text"]),
            "scope_sha256": links.span_sha256(claim["scope"]) if "scope" in claim else None}


def _citation(cite):
    return {"source_sha256": _hash(cite["source"]), "span_sha256": cite.get("span_sha256"),
            "kind": "lines" if type(cite.get("span")) is dict else "text",
            "role": cite.get("role", "unclassified"), "source_role": cite.get("source_role")}


def _validate_ids(claims):
    if len({c["id"] for c in claims}) != len(claims):
        links._reject("duplicate_claim_id")
    for claim in claims:
        cites = claim.get("citations", [])
        if len({_identity(_citation(c)) for c in cites}) != len(cites):
            links._reject("duplicate_citation")


def capture(ledger, vault, *, require_distilled_sources=False):
    """Make an all-or-nothing snapshot from currently verifiable links."""
    claims = _inputs(ledger)
    _validate_ids(claims)
    if not claims:
        links._reject("empty_ledger")
    work = _Review(vault, require_distilled_sources)
    rows = []
    for claim in claims:
        anchors = []
        for cite in claim.get("citations", []):
            if work.check(cite):
                links._reject("capture_invalid_link")
            item = _citation(cite)
            span = cite["span"]
            if item["kind"] == "text":
                places = work.places(cite, None)
            else:
                lines = work.cache.read(cite["source"])[0][3]
                a, b = span["start_line"], span["end_line"]
                if not lines[a - 1].strip() or not lines[b - 1].strip():
                    links._reject("blank_range_boundary")
                width = len(links.normalize_span_text("\n".join(lines[a - 1:b])))
                all_places = work.places(cite, width)
                places = [p for p in all_places if (p["start_line"], p["end_line"]) == (a, b)]
                if places and sum(p["context_sha256"] == places[0]["context_sha256"]
                                  for p in all_places) != 1:
                    links._reject("ambiguous_location")
            if len(places) != 1:
                links._reject("ambiguous_location")
            anchors.append({**item, **places[0]})
        if not anchors:
            links._reject("missing_citation")
        rows.append({**_claim(claim), "citations": anchors})
    snapshot = {"schema": SNAPSHOT, "require_distilled_sources": work.strict, "claims": rows}
    snapshot["snapshot_sha256"] = _hash(snapshot)
    _validate_snapshot(snapshot)
    return snapshot


def _compare_location(work, cite, old, errors):
    # A stale line reference can still yield a suggestion. A denied source,
    # bad digest or stricter source policy must never yield any position.
    if errors and (old["kind"] != "lines" or set(errors) - {
            "span_sha256_mismatch", "span_line_range_out_of_bounds", "span_not_found"}):
        return ("missing" if errors == ["span_not_found"] else "unavailable"), None
    places = work.places(cite, old["width"])
    if not places:
        return "missing", None
    same = [p for p in places if p["context_sha256"] == old["context_sha256"]]
    if len(same) != 1:
        return ("ambiguous" if len(places) > 1 else "context_changed"), None
    found = same[0]
    lines = [found["start_line"], found["end_line"]]
    if old["kind"] == "lines":
        span = cite["span"]
        if errors or lines != [span["start_line"], span["end_line"]]:
            # A normalized match is not necessarily a valid raw line span.
            # Reuse the ledger check after uniqueness is established; never
            # discard competing matches or replace the original link errors.
            candidate = dict(cite, span={"start_line": lines[0], "end_line": lines[1]})
            return "line_target_changed", None if work.check(candidate) else lines
    return ("unchanged" if lines == [old["start_line"], old["end_line"]] else "moved"), lines


def _compare_citation(work, cite, old, index, previous_index):
    if cite is None:
        return {"index": None, "previous_index": previous_index, "role": None,
                "previous_role": old["role"], "source_sha256": old["source_sha256"],
                "link_valid": None, "context": "removed", "issues": ["citation_removed"]}
    errors = work.check(cite)
    current = _citation(cite)
    row = {"index": index, "previous_index": previous_index, "role": current["role"],
           "previous_role": old["role"] if old else None, "source_sha256": current["source_sha256"],
           "link_valid": not errors, "issues": list(errors)}
    if old is None:
        row["context"] = "added"
        row["issues"].append("citation_added")
        return row
    for key in ("role", "source_role"):
        if current[key] != old[key]:
            row["issues"].append(key + "_changed")
    state, location = _compare_location(work, cite, old, errors)
    row["context"] = state
    if state not in ("unchanged", "moved"):
        row["issues"].append(state)
    if location:
        row["matched_lines"] = location
    return row


def _impact(claims):
    # One contribution per source and claim, at the strongest affected role.
    # Keep the previous role on downgrades, including removed references.
    groups = {}
    tier = {"mention": 0, "background": 0, "indirect": 1, "unclassified": 1,
            "method": 1, "direct": 2}
    for claim in claims:
        for row in claim["citations"]:
            if not row["issues"]:
                continue
            group = groups.setdefault(row["source_sha256"], {})
            weight = max(tier.get(row["role"], -1), tier.get(row["previous_role"], -1))
            key = claim["id"]
            group[key] = max(weight, group.get(key, -1))
    result = []
    for source, group in groups.items():
        counts = Counter(group.values())
        result.append({"source_sha256": source, "affected_claims": len(group),
                       "direct": counts[2], "other": counts[1], "mention": counts[0],
                       "single_direct": len(group) == counts[2] == 1, "claim_ids": sorted(group)})
    return sorted(result, key=lambda r: (-r["direct"], -r["affected_claims"],
                                         -r["other"], r["source_sha256"]))


def compare(ledger, vault, baseline, *, require_distilled_sources=False):
    """Report changes since capture, preserving all v1 citation failures."""
    if type(require_distilled_sources) is not bool:
        links._reject("invalid_options")
    _validate_snapshot(baseline)
    claims = _inputs(ledger)
    _validate_ids(claims)
    work = _Review(vault, require_distilled_sources or baseline["require_distilled_sources"])
    previous = {c["id"]: c for c in baseline["claims"]}
    current = {c["id"]: c for c in claims}
    rows = []
    roles = Counter()
    for key in dict.fromkeys([*current, *previous]):
        old = previous.get(key)
        claim = current.get(key)
        issues = []
        if old is None:
            issues.append("claim_added")
        elif claim is None:
            issues.append("claim_removed")
        else:
            now = _claim(claim)
            if now["text_sha256"] != old["text_sha256"]:
                issues.append("claim_changed")
            if now["scope_sha256"] != old["scope_sha256"]:
                issues.append("scope_changed")
        anchors = {_identity(a): (j, a) for j, a in enumerate(old["citations"] if old else [])}
        citations = []
        for i, cite in enumerate(claim.get("citations", []) if claim else []):
            j, anchor = anchors.pop(_identity(_citation(cite)), (None, None))
            row = _compare_citation(work, cite, anchor, i, j)
            roles[row["role"]] += 1
            citations.append(row)
        if claim and not citations:
            issues.append("missing_citation")
        for j, anchor in anchors.values():
            citations.append(_compare_citation(work, None, anchor, None, j))
        review = bool(issues) or any(c["issues"] for c in citations)
        rows.append({"id": key, "issues": issues, "citations": citations, "review_required": review})
    count = sum(row["review_required"] for row in rows)
    return {"schema": REPORT, "ok": not count, "review_claim_count": count,
            "require_distilled_sources": work.strict, "claims": rows,
            "role_counts": {r: roles[r] for r in ROLES}, "source_review_order": _impact(rows),
            "semantic_support_verified": False, "roles_are_caller_declared": True}


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "error: invalid citation review arguments\n")


def _read(path, ceiling):
    raw = links._read_argument_bytes(path, ceiling)
    if len(raw) > ceiling:
        links._reject("review_input_too_large")
    return links._decode_json(raw, "invalid_review_json")


def main(argv=None):
    parser = _Parser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    for op, purpose in (("capture", "record current, unambiguous citations as trusted review input"),
                        ("compare", "compare a current ledger with a previous capture")):
        sub = commands.add_parser(op, allow_abbrev=False, help=purpose, description=purpose)
        sub.add_argument("--vault", required=True)
        sub.add_argument("--ledger", required=True, help="v1 ledger or annotated review input, - for stdin")
        sub.add_argument("--require-distilled-sources", action="store_true")
        if op == "compare":
            sub.add_argument("--baseline", required=True, help="trusted JSON from capture")
    args = parser.parse_args(argv)
    if args.command == "compare" and args.ledger == args.baseline == "-":
        parser.error("two stdin inputs")
    try:
        data = _read(args.ledger, links.MAX_LEDGER_BYTES)
        strict = args.require_distilled_sources
        if args.command == "capture":
            report = capture(data, args.vault, require_distilled_sources=strict)
        else:
            baseline = _read(args.baseline, MAX_SNAPSHOT_BYTES)
            report = compare(data, args.vault, baseline, require_distilled_sources=strict)
    except links.ClaimLedgerError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 2
    except (OSError, RuntimeError, ValueError, OverflowError):
        print(json.dumps({"ok": False, "error": "review_unavailable"}))
        return 2
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return 0 if args.command == "capture" or report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
