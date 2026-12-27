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


def _safe_match_token(body_folded: str, token: str) -> bool:
    needle = token.strip().casefold()
    if len(needle) < _MIN_VALUE_SCAN_LEN:
        return False
    return needle in body_folded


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

    active_by_key: dict[tuple[str, str, str, str], tuple[str, str]] = {}
    for row in rows:
        f = row["fields"]
        status = f.get("status", "").strip().casefold()
        if status and status not in _bt._CONFIRMED:
            continue
        if f.get("retracted_at", "").strip() or f.get("superseded_by", "").strip():
            continue
        if row["line"] in proposed_lines:
            continue
        key = (
            f.get("subject", "").strip().casefold(),
            f.get("relation", "").strip().casefold(),
            f.get("scope", "").strip().casefold(),
            f.get("polarity", "").strip().casefold(),
        )
        rec = f.get("recorded", "").strip()
        val = f.get("value", "").strip()
        prev = active_by_key.get(key)
        if prev is None or rec >= prev[0]:
            active_by_key[key] = (rec, val)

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
        key = (
            f.get("subject", "").strip().casefold(),
            f.get("relation", "").strip().casefold(),
            f.get("scope", "").strip().casefold(),
            f.get("polarity", "").strip().casefold(),
        )
        replacement = None
        if proposed is not None:
            replacement = proposed["new_value"]
        elif key in active_by_key:
            cand = active_by_key[key][1]
            if cand != f.get("value", "").strip():
                replacement = cand
        revisions.append({
            "line": row["line"],
            "revision_kind": kind,
            "subject": f.get("subject", "").strip(),
            "relation": f.get("relation", "").strip(),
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
        cited_revisions: list[dict] = []
        if folded_body is not None:
            for rev in revisions:
                old_hit = _safe_match_token(folded_body, rev["old_value"])
                subj_hit = _safe_match_token(folded_body, rev["subject"])
                new_hit = (
                    _safe_match_token(folded_body, rev["new_value"])
                    if rev["new_value"]
                    else False
                )
                if old_hit and (subj_hit or len(rev["old_value"]) >= 5) and not new_hit:
                    cited_revisions.append({
                        "line": rev["line"],
                        "revision_kind": rev["revision_kind"],
                        "subject": _mask(rev["subject"]),
                        "relation": _mask(rev["relation"]),
                        "old_value": _mask(rev["old_value"]),
                        "new_value": _mask(rev["new_value"]) if rev["new_value"] else None,
                    })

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
            folded = body.casefold()
            for rev in revisions:
                if len(behavior_drift) >= MAX_DRIFT_ITEMS:
                    truncated = True
                    break
                if not rev["new_value"]:
                    continue
                if (
                    _safe_match_token(folded, rev["old_value"])
                    and not _safe_match_token(folded, rev["new_value"])
                ):
                    behavior_drift.append({
                        "surface": surface_name,
                        "path": norm_rel,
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
