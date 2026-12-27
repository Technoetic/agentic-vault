#!/usr/bin/env python3
"""Opt-in bi-temporal ledger queries: valid time plus transaction time.

The fact ledger already records when a fact was valid
(valid_from/valid_until) and when it was recorded. This module adds
the missing transaction-time axis without touching the
certificate-bound ledger module: an opt-in retracted_at column closes
the interval during which the system believed a row, so
--as-believed-at answers "what did we believe on that date" separately
from --as-of "what was valid on that date". Rows without a recorded
date are never guessed into the timeline; they are reported as
unknown. When a newer confirmed row contradicts an older open row,
an invalidation *proposal* is emitted (proposed retracted_at = the
newer row's recorded date); nothing is rewritten. Evaluation uses a
synthetic FactConsolidation-shaped fixture (old fact, updated fact,
query) with current-value and lookback scores kept separate; no
external dataset is vendored. Standard library only, no model or
network calls.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import date
from pathlib import Path
from typing import Sequence

import secret_filter
import vault_state as _state


QUERY_SCHEMA = "agentic-vault/bitemporal-query/v1"
PROPOSAL_SCHEMA = "agentic-vault/bitemporal-invalidation-proposal/v1"
EVALUATION_SCHEMA = "agentic-vault/bitemporal-evaluation/v1"
MAX_BYTES = 256 * 1024
MAX_ROWS = 256
MAX_TABLES = 8

ALIASES = {
    "subject": ("subject", "entity", "주체", "대상", "주어"),
    "relation": ("relation", "predicate", "property", "항목", "관계",
                 "속성"),
    "value": ("value", "fact", "값", "사실", "내용"),
    "valid_from": ("valid_from", "from", "effective_from", "시작일",
                   "유효 시작", "유효시작", "유효시작일"),
    "valid_until": ("valid_until", "valid_to", "until",
                    "effective_until", "종료일", "유효 종료", "유효종료",
                    "유효종료일"),
    "recorded": ("recorded", "recorded_at", "observed_at", "기록일",
                 "기록시각", "관측일"),
    "retracted_at": ("retracted_at", "retracted", "철회일", "철회시각"),
    "superseded_by": ("superseded_by", "superseded", "대체 항목",
                      "대체항목", "후속항목", "대체됨"),
    "status": ("status", "state", "상태", "확정여부"),
    "scope": ("scope", "범위"),
    "polarity": ("polarity", "극성"),
}
_ALIAS = {alias.casefold(): field
          for field, aliases in ALIASES.items() for alias in aliases}
_IDENTITY = frozenset(("subject", "relation", "value"))
_CONFIRMED = frozenset(("confirmed", "확정", "✅확정"))
_REJECTED = frozenset(("rejected", "excluded", "기각", "배제", "🚫배제"))
_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
_DIVIDER_RE = re.compile(r":?-{3,}:?")


class BitemporalError(ValueError):
    """Invalid input; messages contain fixed codes only."""


def _date(value) -> date | None:
    if not isinstance(value, str) or not _DATE_RE.fullmatch(value.strip()):
        return None
    try:
        return date.fromisoformat(value.strip())
    except ValueError:
        return None


def _cells(line: str) -> list[str] | None:
    stripped = line.strip()
    if not stripped.startswith("|"):
        return None
    if stripped.endswith("|") and not stripped.endswith("\\|"):
        stripped = stripped[:-1]
    parts, current, escaped = [], [], False
    depth, tick, index = 0, False, 1
    while index < len(stripped):
        char = stripped[index]
        index += 1
        if stripped.startswith("[[", index - 1):
            depth += 1
            current.append("[[")
            index += 1
            continue
        if stripped.startswith("]]", index - 1) and depth:
            depth -= 1
            current.append("]]")
            index += 1
            continue
        if char == "`":
            tick = not tick
        if escaped:
            current.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == "|" and not depth and not tick:
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(char)
    if escaped:
        current.append("\\")
    parts.append("".join(current).strip())
    return parts


def parse_rows(text: str) -> list[dict]:
    """Fact rows from recognizable Markdown tables, without I/O.

    A table is recognizable when it carries subject/relation/value
    columns (documented aliases accepted). retracted_at is opt-in: a
    ledger without the column parses exactly as before, with every
    row's transaction interval open-ended.
    """
    if not isinstance(text, str) or "\x00" in text:
        raise BitemporalError("invalid_text")
    if len(text.encode("utf-8")) > MAX_BYTES:
        raise BitemporalError("input_byte_limit")
    # A comment can span physical lines inside one logical table row. NUL
    # is forbidden above, so it can count those breaks without changing cells.
    text = re.sub(r"<!--.*?-->", lambda m: "\x00" * m[0].count("\n"), text, flags=re.S)
    lines, line_numbers = [], []
    physical = 1
    for raw in text.replace("\r\n", "\n").split("\n"):
        # Count breaks before the first table delimiter, including comments
        # preceded by indentation. Later breaks belong to the row itself.
        line_numbers.append(physical + raw.partition("|")[0].count("\x00"))
        physical += 1 + raw.count("\x00")
        line = raw.replace("\x00", "")
        lines.append("" if line.startswith(("    ", "\t")) else line)
    rows: list[dict] = []
    tables = 0
    index = 0
    fence = ""
    while index + 1 < len(lines):
        line = lines[index]
        stripped = line.lstrip()
        marker = ""
        for char in ("`", "~"):
            run = len(stripped) - len(stripped.lstrip(char))
            if run >= 3:
                marker = char * run
                break
        if marker:
            if not fence:
                fence = marker
            elif marker[0] == fence[0] and len(marker) >= len(fence) \
                    and not stripped[len(marker):].strip():
                fence = ""
            index += 1
            continue
        in_fence = bool(fence)
        if in_fence:
            index += 1
            continue
        header = _cells(line)
        divider = _cells(lines[index + 1]) if header else None
        if not header or not divider or len(header) != len(divider) \
                or not all(_DIVIDER_RE.fullmatch(cell) for cell in divider):
            index += 1
            continue
        columns = [_ALIAS.get(cell.strip().casefold()) for cell in header]
        known = [c for c in columns if c]
        if not _IDENTITY.issubset(set(known)):
            index += 1
            continue
        if len(known) != len(set(known)):
            raise BitemporalError("duplicate_column")
        tables += 1
        if tables > MAX_TABLES:
            raise BitemporalError("table_limit")
        index += 2
        while index < len(lines):
            cells = _cells(lines[index])
            if not cells or len(cells) != len(columns):
                break
            fields = {field: cells[pos]
                      for pos, field in enumerate(columns) if field}
            if all(fields.get(field, "").strip() for field in _IDENTITY):
                rows.append({"line": line_numbers[index], "fields": fields})
                if len(rows) > MAX_ROWS:
                    raise BitemporalError("row_limit")
            index += 1
    return rows


def _masked(value: str) -> str:
    try:
        return "[redacted]" if secret_filter.contains_sensitive(value) \
            else value
    except ValueError:
        return "[redacted]"


def _row_view(row: dict) -> dict:
    fields = row["fields"]
    return {
        "line": row["line"],
        "subject": _masked(fields.get("subject", "")),
        "relation": _masked(fields.get("relation", "")),
        "value": _masked(fields.get("value", "")),
        "valid_from": fields.get("valid_from", "") or None,
        "valid_until": fields.get("valid_until", "") or None,
        "recorded": fields.get("recorded", "") or None,
        "retracted_at": fields.get("retracted_at", "") or None,
        "superseded_by": _masked(fields.get("superseded_by", "")) or None,
    }


def believed_at(text: str, *, as_believed_at: str,
                as_of: str | None = None) -> dict:
    """Rows believed on a transaction date, optionally valid on as_of.

    Transaction interval is half-open [recorded, retracted_at). A row
    with no usable recorded date is unknown, never assumed believed.
    Rejected rows are not believed. Validity is only filtered when
    as_of is given; an unknown valid_from does not exclude a row from
    the believed set, it is reported in the row view as null.
    """
    believed = _date(as_believed_at)
    if believed is None:
        raise BitemporalError("invalid_as_believed_at")
    valid_on = _date(as_of) if as_of is not None else None
    if as_of is not None and valid_on is None:
        raise BitemporalError("invalid_as_of")
    believed_rows, unknown, retracted, unconfirmed = [], [], [], []
    for row in parse_rows(text):
        fields = row["fields"]
        status = fields.get("status", "").strip().casefold()
        if status in _REJECTED:
            continue
        if status and status not in _CONFIRMED:
            unconfirmed.append(_row_view(row))
            continue
        for field in ("valid_from", "valid_until"):
            raw = fields.get(field, "").strip()
            if raw and _date(raw) is None:
                unknown.append(_row_view(row))
                break
        else:
            pass
        if unknown and unknown[-1]["line"] == row["line"]:
            continue
        recorded = _date(fields.get("recorded", ""))
        if recorded is None:
            unknown.append(_row_view(row))
            continue
        if recorded > believed:
            continue
        retracted_on = _date(fields.get("retracted_at", ""))
        if fields.get("retracted_at", "").strip() \
                and retracted_on is None:
            unknown.append(_row_view(row))
            continue
        if retracted_on is not None and believed >= retracted_on:
            retracted.append(_row_view(row))
            continue
        if valid_on is not None:
            lower = _date(fields.get("valid_from", ""))
            upper = _date(fields.get("valid_until", ""))
            if lower is not None and valid_on < lower:
                continue
            if upper is not None and valid_on >= upper:
                continue
        believed_rows.append(_row_view(row))
    return {
        "schema": QUERY_SCHEMA,
        "as_believed_at": believed.isoformat(),
        "as_of": valid_on.isoformat() if valid_on else None,
        "believed": believed_rows,
        "retracted_before": retracted,
        "unknown_recorded": unknown,
        "unconfirmed": unconfirmed,
        "ledger_sha256": hashlib.sha256(
            text.encode("utf-8")).hexdigest(),
        "claim": "declared_dates_only_not_truth",
    }


def invalidation_proposals(text: str) -> dict:
    """Propose retracted_at for open rows a newer confirmed row replaces.

    A proposal fires when a confirmed row with a later recorded date
    carries a different value for the same subject/relation and the
    older row has neither retracted_at nor superseded_by. The
    proposed retracted_at is the newer row's recorded date. This is a
    proposal only; applying it is an explicit human edit, and undo is
    clearing the retracted_at cell.
    """
    rows = parse_rows(text)
    proposals = []
    for old in rows:
        old_fields = old["fields"]
        if old_fields.get("retracted_at", "").strip() \
                or old_fields.get("superseded_by", "").strip():
            continue
        if old_fields.get("status", "").strip().casefold()                 not in _CONFIRMED:
            continue
        old_recorded = _date(old_fields.get("recorded", ""))
        if old_recorded is None:
            continue
        candidates = []
        for new in rows:
            if new is old:
                continue
            new_fields = new["fields"]
            if (new_fields.get("subject"), new_fields.get("relation")) != \
                    (old_fields.get("subject"),
                     old_fields.get("relation")):
                continue
            if new_fields.get("value") == old_fields.get("value"):
                continue
            if new_fields.get("status", "").strip().casefold() \
                    not in _CONFIRMED:
                continue
            if new_fields.get("retracted_at", "").strip():
                continue
            if new_fields.get("superseded_by", "").strip():
                continue
            if any(new_fields.get(field, "") != old_fields.get(field, "")
                   for field in ("scope", "polarity")):
                continue
            new_recorded = _date(new_fields.get("recorded", ""))
            if new_recorded is None or new_recorded <= old_recorded:
                continue
            new_valid_from = _date(new_fields.get("valid_from", ""))
            if new_valid_from is not None                     and new_valid_from > new_recorded:
                continue
            candidates.append((new_recorded, new))
        if not candidates:
            continue
        new_recorded, new = min(candidates, key=lambda item: item[0])
        proposals.append({
            "subject": _masked(old_fields.get("subject", "")),
            "relation": _masked(old_fields.get("relation", "")),
            "old_line": old["line"],
            "old_value": _masked(old_fields.get("value", "")),
            "new_line": new["line"],
            "new_value": _masked(new["fields"].get("value", "")),
            "proposed_retracted_at": new_recorded.isoformat(),
            "undo": "clear the retracted_at cell on the old row",
        })
    report = {
        "schema": PROPOSAL_SCHEMA,
        "claim": "proposal_only_not_applied",
        "ledger_sha256": hashlib.sha256(
            text.encode("utf-8")).hexdigest(),
        "proposals": proposals,
    }
    report["proposal_sha256"] = hashlib.sha256(json.dumps(
        report, ensure_ascii=False, sort_keys=True,
        separators=(",", ":")).encode("utf-8")).hexdigest()
    return report


def _fixture_text() -> str:
    """FactConsolidation-shaped synthetic ledger (no external data)."""
    return (
        "| subject | relation | value | valid_from | valid_until | "
        "recorded | retracted_at | status |\n"
        "|---|---|---|---|---|---|---|---|\n"
        "| alpha | owner | kim | 2026-01-01 | | 2026-01-02 | "
        "2026-03-01 | confirmed |\n"
        "| alpha | owner | lee | 2026-03-01 | | 2026-03-01 | | "
        "confirmed |\n"
        "| beta | status | open | 2026-01-01 | 2026-02-01 | "
        "2026-01-03 | 2026-02-02 | confirmed |\n"
        "| beta | status | closed | 2026-02-01 | | 2026-02-02 | | "
        "confirmed |\n"
        "| gamma | tier | basic | 2026-01-01 | | | | confirmed |\n"
    )


def evaluate() -> dict:
    """Current-value and lookback scores, kept separate.

    Current: believed at the latest date must hold the updated value.
    Lookback: believed before the update must still hold the old
    value, which is exactly what transaction time preserves.
    """
    text = _fixture_text()
    cases = [
        ("current", "2026-04-01", "alpha", "lee"),
        ("current", "2026-04-01", "beta", "closed"),
        ("lookback", "2026-02-15", "alpha", "kim"),
        ("lookback", "2026-01-15", "beta", "open"),
    ]
    scores: dict = {}
    for kind, when, subject, expected in cases:
        result = believed_at(text, as_believed_at=when)
        values = [row["value"] for row in result["believed"]
                  if row["subject"] == subject]
        bucket = scores.setdefault(kind, {"cases": 0, "correct": 0})
        bucket["cases"] += 1
        if values == [expected]:
            bucket["correct"] += 1
    for bucket in scores.values():
        bucket["accuracy"] = bucket["correct"] / bucket["cases"]
    return {
        "schema": EVALUATION_SCHEMA,
        "fixture": "synthetic FactConsolidation-shaped ledger; "
                   "no external dataset",
        "scores": scores,
        "unknown_recorded_rows": len(
            believed_at(text, as_believed_at="2026-04-01")
            ["unknown_recorded"]),
    }


def _read_ledger(vault: Path, path: str) -> str:
    policy = _state._Policy(vault)
    info, _meta, raw = policy.read_note(path)
    policy.fresh()
    latest, _meta, _raw = policy.read_note(info["path"])
    if latest["sha256"] != info["sha256"]:
        raise BitemporalError("stale_base")
    return raw.decode("utf-8")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Opt-in bi-temporal ledger queries "
                    "(valid time plus transaction time).")
    commands = parser.add_subparsers(dest="command", required=True)
    believed = commands.add_parser(
        "believed", help="rows believed on a transaction date (JSON)")
    believed.add_argument("--vault", type=Path, required=True)
    believed.add_argument("--path", required=True)
    believed.add_argument("--as-believed-at", required=True,
                          help="ISO date the system belief is sampled at")
    believed.add_argument("--as-of",
                          help="optional ISO date the fact must be "
                               "valid on")
    proposals = commands.add_parser(
        "proposals",
        help="retracted_at proposals for superseded open rows (JSON)")
    proposals.add_argument("--vault", type=Path, required=True)
    proposals.add_argument("--path", required=True)
    commands.add_parser(
        "evaluate",
        help="current/lookback scores on the synthetic fixture")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "evaluate":
            report = evaluate()
        elif args.command == "believed":
            report = believed_at(
                _read_ledger(args.vault, args.path),
                as_believed_at=args.as_believed_at, as_of=args.as_of)
        else:
            report = invalidation_proposals(
                _read_ledger(args.vault, args.path))
    except Exception as error:  # fixed codes only, no content leaks
        code = str(error) if isinstance(error, BitemporalError) \
            else "bitemporal_operation_unavailable"
        print(json.dumps({"schema": QUERY_SCHEMA, "error": code},
                         ensure_ascii=False, sort_keys=True),
              file=sys.stderr)
        return 1
    print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
