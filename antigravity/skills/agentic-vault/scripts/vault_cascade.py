#!/usr/bin/env python3
"""Opt-in dependency-cascading bitemporal revision proposals (read-only).

Single-row bitemporal invalidation (``vault_bitemporal.py``) closes one fact's
transaction interval without propagating the change across downstream notes
that depend on that fact. This module bridges ``vault_bitemporal.py`` and
``vault_impact.py`` without altering either module or any certificate-bound
file:

1. Identifies retracted, superseded, or proposed-invalidated rows in a
   bitemporal Markdown fact ledger.
2. Walks multi-hop dependency edges in a verified ``vault_impact`` inventory
   (cycle-safe BFS up to ``max_depth``) with graded attenuation weights.
3. Flags Type II latent dependency conflicts (downstream notes whose bytes are
   unchanged since inventory capture while an upstream premise was retracted
   or changed) and notes that still cite a retracted value without the active
   replacement.
4. Audits ``hot.md`` and ``handoff.md`` (when readable and outside deny zones)
   for behavior-memory drift where a retracted value persists after a confirmed
   replacement exists.

All outputs are read-only proposals; nothing in the vault is modified.
Standard library only, no model or network calls.
"""
from __future__ import annotations

import argparse
from collections import deque
import hashlib
import json
import math
import re
import sys
import tempfile
from pathlib import Path
from typing import Sequence

import secret_filter
import vault_bitemporal as _bt
import vault_evidence as _ev
import vault_impact as _impact


CASCADE_SCHEMA = "agentic-vault/cascade-revision-proposal/v1"
EVALUATION_SCHEMA = "agentic-vault/cascade-revision-evaluation/v1"
MAX_DEPTH_LIMIT = 16
DEFAULT_MAX_DEPTH = 8
DEFAULT_ATTENUATION = 0.7
MAX_PROPOSALS = 512
MAX_DRIFT_ITEMS = 128
MAX_CITATIONS_PER_NOTE = 32
_MIN_VALUE_SCAN_LEN = 3


class CascadeError(ValueError):
    """Invalid input; messages contain fixed codes only."""


def _canonical(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _mask(text: str) -> str:
    try:
        return "[redacted]" if secret_filter.contains_sensitive(text) else text
    except ValueError:
        return "[redacted]"


_REVIEW_RANK = {"current_value": 0, "context_review": 1, "history": 2, "dependency_only": 3}
_AS_OF = re.compile(r"\bas\s+of\s+(\d{4}-\d{2}-\d{2})(?![\d-])|(?<![\d-])(\d{4}-\d{2}-\d{2})\s*기준")
_TIME_CUE = re.compile(r"\b(?:archived|historical|formerly|previously|was|were|past|as\s+of)\b|기준|당시|과거|이전")
_AMBIGUOUS = re.compile(r"\b(?:not|never|isn['’]t|except|instead|if|unless)\b|아니|아님|제외|금지|미정|[?？]")
_CURRENT = re.compile(r"\b(?:current|currently|now|today)\b|현재|지금")
_SENTENCE = re.compile(r"(?<=[.!?。！？])\s+")


def _mentions(sentence: str, token: str) -> bool:
    """Match whole identifiers. A Korean particle may follow a Hangul word."""
    value = token.strip().casefold()
    if not value or value not in sentence:
        return False
    left = r"(?<![\w-])" if value[0].isalnum() else ""
    right = r"(?![\w-])" if value[-1].isalnum() else ""
    if "가" <= value[-1] <= "힣":
        right = r"(?=$|[^\w-]|[은는이가을를과와의]|에서|으로|입니다|이었다|이다)"
    return bool(re.search(left + re.escape(value) + right, sentence))


def _date_marker(sentence: str) -> str | None:
    markers = list(_AS_OF.finditer(sentence))
    if len(markers) == 1 and len(re.findall(r"\d{4}-\d{2}-\d{2}", sentence)) == 1:
        return markers[0][1] or markers[0][2]
    return None


def _historical_date(rev: dict, marker: str | None) -> str | None:
    """Use effective dates only. Recording/retraction dates are a separate clock."""
    as_of = _bt._date(marker)
    lower = _bt._date(rev["valid_from"])
    if not lower or not as_of or as_of < lower:
        return None
    upper_bounds = [_bt._date(raw) for raw in (rev["valid_until"], rev["next_valid_from"]) if raw]
    if upper_bounds and all(end and as_of < end for end in upper_bounds):
        return as_of.isoformat()
    return None


def _references(body: str, revisions: list[dict]):
    """Yield sentence-local review evidence. Never return note text or assume entailment."""
    candidates = [rev for rev in revisions
                  if rev["old_value"] and rev["old_value"].casefold() in body]
    if not candidates:
        return
    for number, line in enumerate(body.splitlines(), 1):
        previous = None
        for sentence in _SENTENCE.split(line):
            inherited = previous if sentence.startswith(("at that time ", "당시 ")) else None
            previous = _date_marker(sentence) if _TIME_CUE.search(sentence) else None
            for rev in candidates:
                if not _mentions(sentence, rev["old_value"]):
                    continue
                subject = _mentions(sentence, rev["subject"])
                local = subject and _mentions(sentence, rev["relation"])
                if (len(rev["old_value"]) < _MIN_VALUE_SCAN_LEN and not local
                        or len(rev["old_value"]) < 5 and not subject):
                    continue
                ambiguous = (not local or _AMBIGUOUS.search(sentence)
                             or (rev["scope"] and not _mentions(sentence, rev["scope"]))
                             or (rev["new_value"] and _mentions(sentence, rev["new_value"])))
                dated = _TIME_CUE.search(sentence) or inherited or re.search(r"\d{4}-\d{2}-\d{2}", sentence)
                # A separate date in the new sentence invalidates an inherited
                # reference. It cannot establish the validity of this claim.
                marker = None if inherited and re.search(r"\d{4}-\d{2}-\d{2}", sentence) else previous or inherited
                as_of = None
                if not ambiguous and not _CURRENT.search(sentence):
                    as_of = _historical_date(rev, marker)
                if as_of:
                    priority = "history"
                elif dated or ambiguous:
                    priority = "context_review"
                else:
                    priority = "current_value"
                yield priority, number, rev, as_of


def _note_reviews(body: str | None, revisions: list[dict]) -> tuple:
    """Keep a bounded set, even if the relevant current sentence comes last."""
    if body is None:
        return "context_review", [], [], False
    groups = {key: [] for key in _REVIEW_RANK}
    total = 0
    for priority, line, rev, as_of in _references(body, revisions):
        total += 1
        if len(groups[priority]) < MAX_CITATIONS_PER_NOTE:
            groups[priority].append((line, rev, as_of))
        if len(groups["current_value"]) == MAX_CITATIONS_PER_NOTE and total > MAX_CITATIONS_PER_NOTE:
            break
    citations, historical = [], []
    for priority, rows in groups.items():
        for line, rev, as_of in rows:
            if len(citations) + len(historical) >= MAX_CITATIONS_PER_NOTE:
                break
            item = {
                "line": rev["line"], "note_line": line, "review_priority": priority,
                "revision_kind": rev["revision_kind"],
                "subject": _mask(rev["subject"]), "relation": _mask(rev["relation"]),
                "old_value": _mask(rev["old_value"]),
                "new_value": _mask(rev["new_value"]) if rev["new_value"] else None,
            }
            if as_of:
                historical.append({**item, "as_of": as_of})
            else:
                citations.append(item)
    rank = next((key for key, rows in groups.items() if rows), "dependency_only")
    return rank, citations, historical, total > MAX_CITATIONS_PER_NOTE


def _fact_key(fields: dict) -> tuple[str, ...]:
    return tuple(fields.get(k, "").strip().casefold()
                 for k in ("subject", "relation", "scope", "polarity"))


def _effective_ends(rows: list[dict]) -> dict:
    """First effective change per value, including subsequently retracted rows."""
    groups = {}
    for row in rows:
        fields = row["fields"]
        status = fields.get("status", "").strip().casefold()
        start = _bt._date(fields.get("valid_from"))
        if not start or (status and status not in _bt._CONFIRMED):
            continue
        timeline = groups.setdefault(_fact_key(fields), {})
        timeline.setdefault(start.isoformat(), set()).add(fields["value"].strip().casefold())

    ends = {}
    for key, timeline in groups.items():
        # Adjacent confirmations of the same value share an end. A conflict
        # at one effective start cannot prove any history at that start.
        following = end = ""
        following_values = set()
        for start, values in sorted(timeline.items(), reverse=True):
            if len(values) > 1:
                end = start
            elif values != following_values:
                end = following
            ends[key, start] = end
            following, following_values = start, values
    return ends


def parse_revisions(ledger_text: str) -> dict:
    """Extract retracted, superseded, and proposed-invalidated facts.

    Returns active confirmed replacements per ``(subject, relation, scope,
    polarity)`` so downstream scans can detect stale values whose replacement
    has not yet propagated.
    """
    rows = _bt.parse_rows(ledger_text)
    inv_report = _bt.invalidation_proposals(ledger_text)
    proposed_lines = {
        item["old_line"]: item for item in inv_report["proposals"]
    }

    by_line = {row["line"]: row["fields"] for row in rows}
    effective_ends = _effective_ends(rows)
    active_by_key: dict[tuple[str, ...], tuple[str, str, str]] = {}
    for row in rows:
        f = row["fields"]
        status = f.get("status", "").strip().casefold()
        if status and status not in _bt._CONFIRMED:
            continue
        if f.get("retracted_at", "").strip() or f.get("superseded_by", "").strip():
            continue
        if row["line"] in proposed_lines:
            continue
        key = _fact_key(f)
        rec = f.get("recorded", "").strip()
        val = f.get("value", "").strip()
        prev = active_by_key.get(key)
        if prev is None or rec >= prev[0]:
            active_by_key[key] = (rec, val, f.get("valid_from", "").strip())

    revisions: list[dict] = []
    for row in rows:
        f = row["fields"]
        retracted_at = f.get("retracted_at", "").strip()
        superseded_by = f.get("superseded_by", "").strip()
        proposed = proposed_lines.get(row["line"])
        if not retracted_at and not superseded_by and proposed is None:
            continue
        if retracted_at:
            kind = "explicit_retracted"
        elif superseded_by:
            kind = "explicit_superseded"
        else:
            kind = "proposed_invalidation"
        key = _fact_key(f)
        replacement = None
        next_valid_from = ""
        if proposed is not None:
            replacement = proposed["new_value"]
            next_valid_from = by_line[proposed["new_line"]].get("valid_from", "").strip()
        elif key in active_by_key:
            cand = active_by_key[key][1]
            if cand != f.get("value", "").strip():
                replacement = cand
                next_valid_from = active_by_key[key][2]
        # The replacement shown to the reviewer can be newer than the first
        # change. Use the earliest effective bound, irrespective of row order.
        start = f.get("valid_from", "").strip()
        cutoff = effective_ends.get((key, start))
        if cutoff and (not next_valid_from or (_bt._date(next_valid_from) and cutoff < next_valid_from)):
            next_valid_from = cutoff
        revisions.append({
            "line": row["line"],
            "revision_kind": kind,
            "subject": f.get("subject", "").strip(),
            "relation": f.get("relation", "").strip(),
            "valid_from": start,
            "valid_until": f.get("valid_until", "").strip(),
            "next_valid_from": next_valid_from,
            "scope": f.get("scope", "").strip(),
            "old_value": f.get("value", "").strip(),
            "new_value": replacement,
            "retracted_at": retracted_at or (
                proposed["proposed_retracted_at"] if proposed else None
            ),
            "superseded_by": superseded_by or None,
        })

    return {
        "ledger_sha256": hashlib.sha256(ledger_text.encode("utf-8")).hexdigest(),
        "total_rows": len(rows),
        "revisions": revisions,
        "invalidation_proposal_sha256": inv_report["proposal_sha256"],
    }


def _read_note_text_safe(policy: _impact._Policy, rel_path: str) -> str | None:
    try:
        _info, _mark, raw = policy.source(rel_path)
    except (FileNotFoundError, OSError, _ev.EvidenceError, ValueError):
        return None
    if isinstance(raw, str):
        if len(raw.encode("utf-8")) > _bt.MAX_BYTES:
            return None
        return raw
    if len(raw) > _bt.MAX_BYTES:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def cascade_revisions(
    vault: Path,
    ledger_rel: str,
    inventory: dict,
    *,
    max_depth: int = DEFAULT_MAX_DEPTH,
    attenuation: float = DEFAULT_ATTENUATION,
    hot_rel: str = "00-meta/hot.md",
    handoff_rel: str = "00-meta/handoff.md",
    check_behavior_drift: bool = True,
) -> dict:
    """Propagate bitemporal fact revisions across a dependency inventory.

    Returns a hash-bound dry-run proposal JSON. Never writes to the vault.
    """
    if isinstance(vault, (str, bytes)) or not isinstance(vault, Path):
        raise CascadeError("invalid_vault")
    if type(max_depth) is not int or not 1 <= max_depth <= MAX_DEPTH_LIMIT:
        raise CascadeError("invalid_max_depth")
    if (
        isinstance(attenuation, bool)
        or not isinstance(attenuation, (int, float))
        or not math.isfinite(attenuation)
        or not 0.0 < float(attenuation) <= 1.0
    ):
        raise CascadeError("invalid_attenuation")
    if type(check_behavior_drift) is not bool:
        raise CascadeError("invalid_options")

    try:
        ledger_path = _impact.path_name(ledger_rel)
        _impact.inventory_schema(inventory)
        pol = _impact.policy(vault)
    except (_ev.EvidenceError, OSError, ValueError) as exc:
        raise CascadeError(
            str(exc) if isinstance(exc, _ev.EvidenceError) else "vault_unavailable"
        ) from exc

    if pol.config_info["sha256"] != inventory["config_sha256"]:
        raise CascadeError("configuration_changed")

    ledger_text = _read_note_text_safe(pol, ledger_path)
    if ledger_text is None:
        raise CascadeError("ledger_unavailable")

    try:
        rev_info = parse_revisions(ledger_text)
    except _bt.BitemporalError as exc:
        raise CascadeError(str(exc)) from exc

    revisions = rev_info["revisions"]

    # Check currentness of every note/source in the inventory via vault_impact.
    impact_report = _impact.check_inventory(vault, inventory, transitive=True)
    if impact_report.get("status") == "unavailable":
        raise CascadeError(impact_report.get("reason", "impact_unavailable"))

    claim_status_by_id: dict[str, dict] = {
        c["claim_id"]: c for c in impact_report.get("claims", [])
    }

    # Build source -> dependent note adjacency map (case-folded keys).
    dependents_of: dict[str, list[tuple[str, str]]] = {}
    display_path: dict[str, str] = {}
    all_claim_notes: dict[str, list[str]] = {}
    for claim in inventory["claims"]:
        note_p = claim["note"]["path"]
        note_k = note_p.casefold()
        display_path.setdefault(note_k, note_p)
        all_claim_notes.setdefault(note_k, []).append(claim["claim_id"])
        for src in claim["sources"]:
            src_p = src["path"]
            src_k = src_p.casefold()
            display_path.setdefault(src_k, src_p)
            dependents_of.setdefault(src_k, []).append((note_k, claim["claim_id"]))

    for key in dependents_of:
        dependents_of[key].sort()

    # Determine seed sources:
    # 1) The ledger itself whenever it holds retracted/superseded/proposed rows.
    # 2) Any source node whose bytes changed or went missing relative to inventory.
    seed_reasons: dict[str, set[str]] = {}
    ledger_k = ledger_path.casefold()
    display_path.setdefault(ledger_k, ledger_path)
    if revisions:
        seed_reasons.setdefault(ledger_k, set()).add("bitemporal_revision")

    for claim in impact_report.get("claims", []):
        for src in claim.get("sources", []):
            if src.get("status") != "current":
                src_k = src["path"].casefold()
                display_path.setdefault(src_k, src["path"])
                seed_reasons.setdefault(src_k, set()).add(f"source_{src.get('status', 'changed')}")

    # Cycle-safe multi-hop BFS from seeds across source -> dependent edges.
    best_visit: dict[tuple[str, str], dict] = {}
    queue: deque[tuple[str, int, list[str], set[str]]] = deque()
    for seed_k in sorted(seed_reasons):
        queue.append((seed_k, 0, [display_path[seed_k]], seed_reasons[seed_k]))

    visited_depth: dict[str, int] = {seed_k: 0 for seed_k in seed_reasons}
    propagated_reasons: dict[str, set[str]] = {
        seed_k: set(rs) for seed_k, rs in seed_reasons.items()
    }
    while queue:
        cur_k, depth, path_chain, reasons = queue.popleft()
        if depth >= max_depth:
            continue
        for dep_k, cid in dependents_of.get(cur_k, ()):
            if dep_k in {p.casefold() for p in path_chain}:
                continue
            hop = depth + 1
            dep_path = display_path[dep_k]
            pair_key = (dep_k, cid)
            new_chain = [*path_chain, dep_path]
            existing = best_visit.get(pair_key)
            if existing is None or hop < existing["hop"]:
                best_visit[pair_key] = {
                    "note": dep_path,
                    "claim_id": cid,
                    "hop": hop,
                    "attenuation_weight": round(float(attenuation) ** hop, 6),
                    "causal_path": new_chain,
                    "seed_reasons": sorted(reasons),
                }
            else:
                existing["seed_reasons"] = sorted(
                    set(existing["seed_reasons"]) | set(reasons)
                )
            prev_d = visited_depth.get(dep_k)
            prev_reasons = propagated_reasons.get(dep_k, set())
            if prev_d is None or hop < prev_d:
                visited_depth[dep_k] = hop
                propagated_reasons[dep_k] = set(reasons)
                queue.append((dep_k, hop, new_chain, set(reasons)))
            elif hop <= max_depth and not reasons.issubset(prev_reasons):
                merged_reasons = prev_reasons | set(reasons)
                propagated_reasons[dep_k] = merged_reasons
                queue.append((dep_k, hop, new_chain, merged_reasons))

    # Inspect each reached dependent note for Type II latent conflicts & stale value citations.
    note_text_cache: dict[str, str | None] = {}

    def get_note_folded(rel_p: str) -> str | None:
        k = rel_p.casefold()
        if k not in note_text_cache:
            txt = _read_note_text_safe(pol, rel_p)
            note_text_cache[k] = txt.casefold() if txt is not None else None
        return note_text_cache[k]

    cascade_proposals: list[dict] = []
    truncated = False
    for (_dep_k, cid), entry in sorted(
        best_visit.items(), key=lambda kv: (kv[1]["hop"], kv[1]["note"], kv[1]["claim_id"])
    ):
        if len(cascade_proposals) >= MAX_PROPOSALS:
            truncated = True
            break
        note_p = entry["note"]
        c_state = claim_status_by_id.get(cid, {})
        note_state = c_state.get("note_status", "unknown")
        folded_body = get_note_folded(note_p)
        priority, cited_revisions, historical, capped = _note_reviews(folded_body, revisions)
        truncated |= capped

        conflict_kinds: list[str] = []
        if cited_revisions:
            conflict_kinds.append("retracted_value_still_cited")
        if note_state == "current" and "bitemporal_revision" in entry["seed_reasons"]:
            conflict_kinds.append("type_ii_latent_conflict")
        if any(r.startswith("source_") for r in entry["seed_reasons"]):
            conflict_kinds.append("stale_source_cascade")
        if not conflict_kinds:
            conflict_kinds.append("upstream_revision_review")

        cascade_proposals.append({
            "note": note_p,
            "claim_id": cid,
            "hop": entry["hop"],
            "attenuation_weight": entry["attenuation_weight"],
            "causal_path": entry["causal_path"],
            "note_byte_state": note_state,
            "conflict_kinds": conflict_kinds,
            "review_priority": priority,
            "historical_references": historical,
            "cited_revisions": cited_revisions,
            "proposed_action": "review_and_reverify_dependent_note",
            "undo": "no state changed; review proposals are advisory only",
        })

    # StateAuditor: check behavior surfaces (hot.md / handoff.md) for retracted values
    # persisting when a confirmed replacement exists.
    behavior_drift: list[dict] = []
    behavior_surfaces_checked: list[str] = []
    behavior_surfaces_skipped: list[dict] = []
    if check_behavior_drift:
        for surface_name, rel in (("hot", hot_rel), ("handoff", handoff_rel)):
            if not rel:
                continue
            try:
                norm_rel = _impact.path_name(rel)
            except _ev.EvidenceError:
                behavior_surfaces_skipped.append({
                    "surface": surface_name,
                    "reason": "invalid_path",
                })
                continue
            body = _read_note_text_safe(pol, norm_rel)
            if body is None:
                behavior_surfaces_skipped.append({
                    "surface": surface_name,
                    "path": norm_rel,
                    "reason": "unavailable_or_denied",
                })
                continue
            behavior_surfaces_checked.append(norm_rel)
            eligible = [r for r in revisions if r["new_value"]]
            for priority, line, rev, _ in _references(body.casefold(), eligible):
                if priority == "history":
                    continue
                if len(behavior_drift) >= MAX_DRIFT_ITEMS:
                    truncated = True
                    break
                behavior_drift.append({
                    "surface": surface_name,
                    "path": norm_rel,
                    "note_line": line,
                    "review_priority": priority,
                    "ledger_line": rev["line"],
                    "subject": _mask(rev["subject"]),
                    "relation": _mask(rev["relation"]),
                    "stale_value": _mask(rev["old_value"]),
                    "active_replacement": _mask(rev["new_value"]),
                    "proposed_action": "review_and_update_behavior_surface",
                })

    revisions_public = [
        {
            "line": r["line"],
            "revision_kind": r["revision_kind"],
            "subject": _mask(r["subject"]),
            "relation": _mask(r["relation"]),
            "old_value": _mask(r["old_value"]),
            "new_value": _mask(r["new_value"]) if r["new_value"] else None,
            "retracted_at": _mask(r["retracted_at"]) if r["retracted_at"] else None,
            "superseded_by": _mask(r["superseded_by"]) if r["superseded_by"] else None,
        }
        for r in revisions
    ]

    report = {
        "schema": CASCADE_SCHEMA,
        "claim": "proposal_only_not_applied",
        "ledger_path": ledger_path,
        "ledger_sha256": rev_info["ledger_sha256"],
        "inventory_sha256": inventory["inventory_sha256"],
        "max_depth": max_depth,
        "attenuation": float(attenuation),
        "revisions_detected": len(revisions_public),
        "revisions": revisions_public,
        "affected_notes": sorted({p["note"] for p in cascade_proposals}),
        "cascade_proposals": cascade_proposals,
        "review_order": [p["claim_id"] for p in sorted(
            cascade_proposals, key=lambda p: _REVIEW_RANK[p["review_priority"]])],
        "behavior_surfaces_checked": behavior_surfaces_checked,
        "behavior_surfaces_skipped": behavior_surfaces_skipped,
        "behavior_drift": behavior_drift,
        "truncated": truncated,
    }
    report["proposal_sha256"] = hashlib.sha256(_canonical(report)).hexdigest()
    return report


def evaluate() -> dict:
    """Synthetic StateGraph-shaped evaluation keeping over/under-invalidation separate.

    Builds a temporary synthetic vault with a 3-hop dependency chain plus an
    unrelated branch and a drifted ``hot.md``, retracts a fact in the root
    ledger, and reports under-invalidation, over-invalidation, and behavior-drift
    detection separately without fusing them into one score.
    """
    with tempfile.TemporaryDirectory(prefix="av-cascade-eval-") as tmp:
        root = Path(tmp)
        (root / "00-meta").mkdir(parents=True)
        (root / "20-knowledge").mkdir(parents=True)
        cfg = {
            "version": 1,
            "deny_zones": ["90-private"],
            "exclude_dirs": [".obsidian"],
        }
        (root / "00-meta/vault-config.json").write_text(
            json.dumps(cfg, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
        ledger = (
            "| subject | relation | value | valid_from | valid_until | "
            "recorded | retracted_at | status |\n"
            "|---|---|---|---|---|---|---|---|\n"
            "| gateway-api | owner | team-alpha | 2026-01-01 | | 2026-01-02 | "
            "2026-03-01 | confirmed |\n"
            "| gateway-api | owner | team-beta | 2026-03-01 | | 2026-03-01 | | "
            "confirmed |\n"
        )
        (root / "20-knowledge/ledger.md").write_text(ledger, encoding="utf-8", newline="\n")
        (root / "20-knowledge/policy.md").write_text(
            "# Policy\ngateway-api escalation goes to team-alpha.\n",
            encoding="utf-8",
            newline="\n",
        )
        (root / "20-knowledge/deploy.md").write_text(
            "# Deploy\nFollows policy.md for gateway-api rollout.\n",
            encoding="utf-8",
            newline="\n",
        )
        (root / "20-knowledge/runbook.md").write_text(
            "# Runbook\nUses deploy.md approvals.\n",
            encoding="utf-8",
            newline="\n",
        )
        (root / "20-knowledge/unrelated-src.md").write_text(
            "# Unrelated Source\nStatic baseline note.\n",
            encoding="utf-8",
            newline="\n",
        )
        (root / "20-knowledge/unrelated-note.md").write_text(
            "# Unrelated Note\nDepends only on unrelated-src.md.\n",
            encoding="utf-8",
            newline="\n",
        )
        (root / "00-meta/hot.md").write_text(
            "# Hot\nActive owner of gateway-api: team-alpha\n",
            encoding="utf-8",
            newline="\n",
        )
        (root / "00-meta/handoff.md").write_text(
            "# Handoff\nPending migration review.\n",
            encoding="utf-8",
            newline="\n",
        )

        decls = {
            "schema_version": 1,
            "claims": [
                {
                    "claim_id": "c-policy",
                    "note": "20-knowledge/policy.md",
                    "sources": ["20-knowledge/ledger.md"],
                },
                {
                    "claim_id": "c-deploy",
                    "note": "20-knowledge/deploy.md",
                    "sources": ["20-knowledge/policy.md"],
                },
                {
                    "claim_id": "c-runbook",
                    "note": "20-knowledge/runbook.md",
                    "sources": ["20-knowledge/deploy.md"],
                },
                {
                    "claim_id": "c-unrelated",
                    "note": "20-knowledge/unrelated-note.md",
                    "sources": ["20-knowledge/unrelated-src.md"],
                },
            ],
        }
        inv = _impact.capture_inventory(root, decls)
        res = cascade_revisions(root, "20-knowledge/ledger.md", inv)

    expected_affected = {
        "20-knowledge/policy.md",
        "20-knowledge/deploy.md",
        "20-knowledge/runbook.md",
    }
    expected_unrelated = {"20-knowledge/unrelated-note.md"}
    actual = set(res["affected_notes"])
    missed = sorted(expected_affected - actual)
    over_flagged = sorted(actual & expected_unrelated)
    under_rate = len(missed) / len(expected_affected)
    over_rate = len(over_flagged) / len(expected_unrelated)
    drift_detected = any(
        d["surface"] == "hot" and d["stale_value"] == "team-alpha"
        for d in res["behavior_drift"]
    )
    return {
        "schema": EVALUATION_SCHEMA,
        "claim": "synthetic_fixture_only_not_a_vault_guarantee",
        "metrics_kept_separate": True,
        "under_invalidation": {
            "expected": len(expected_affected),
            "missed": len(missed),
            "rate": under_rate,
        },
        "over_invalidation": {
            "unrelated_total": len(expected_unrelated),
            "falsely_flagged": len(over_flagged),
            "rate": over_rate,
        },
        "behavior_drift_detected": drift_detected,
        "passed": under_rate == 0.0 and over_rate == 0.0 and drift_detected,
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Opt-in dependency-cascading bitemporal revision proposals."
    )
    sub = parser.add_subparsers(dest="command", required=True)
    analyze = sub.add_parser(
        "analyze", help="compute multi-hop cascade revision proposals (JSON)"
    )
    analyze.add_argument("--vault", type=Path, required=True)
    analyze.add_argument("--ledger", required=True, help="vault-relative ledger .md path")
    analyze.add_argument(
        "--inventory",
        type=Path,
        required=True,
        help="path to vault_impact knowledge_dependency_inventory JSON",
    )
    analyze.add_argument("--max-depth", type=int, default=DEFAULT_MAX_DEPTH)
    analyze.add_argument("--attenuation", type=float, default=DEFAULT_ATTENUATION)
    analyze.add_argument("--hot", default="00-meta/hot.md")
    analyze.add_argument("--handoff", default="00-meta/handoff.md")
    analyze.add_argument("--no-behavior-drift", action="store_true")
    sub.add_parser("evaluate", help="run synthetic StateGraph-shaped evaluation")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "evaluate":
        result = evaluate()
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result["passed"] else 1
    try:
        raw_inv = args.inventory.read_bytes()
        if len(raw_inv) > _impact.MAX_JSON_BYTES:
            raise CascadeError("inventory_too_large")
        inv = _ev.decode(raw_inv)
        report = cascade_revisions(
            args.vault,
            args.ledger,
            inv,
            max_depth=args.max_depth,
            attenuation=args.attenuation,
            hot_rel=args.hot,
            handoff_rel=args.handoff,
            check_behavior_drift=not args.no_behavior_drift,
        )
    except (CascadeError, _ev.EvidenceError, OSError, ValueError) as exc:
        code = str(exc) if isinstance(exc, (CascadeError, _ev.EvidenceError)) else "cascade_unavailable"
        print(json.dumps({"schema": CASCADE_SCHEMA, "error": code}), file=sys.stderr)
        return 2
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 1 if (report["cascade_proposals"] or report["behavior_drift"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
