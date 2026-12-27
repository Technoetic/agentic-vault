#!/usr/bin/env python3
"""Opt-in relation-channel poisoning audit, origin-bound authority, and evidence-kind separation.

Extends memory poisoning defense without modifying any certificate-bound file:

1. **Relation-Channel Conflict Audit (ShadowMerge CARC pattern)**: detects
   competing active claims on the same ``(subject, relation)`` channel across
   distinct notes (from bitemporal tables and structured Markdown relation
   bullets) when paired with asymmetric provenance, high surface similarity
   (near-duplicate merge competition), or instruction/hidden-text carriers.
2. **Non-Malleable Origin-Bound Authority Blocks (PerMIT pattern)**: builds
   and verifies SHA-256-bound authority blocks binding ``origin_id``,
   ``origin_kind``, ``evidence_kind``, ``task_scope``, ``lease_until``, and
   ``payload_sha256``. Rejections emit ``freeze_and_panel_review`` proposals;
   non-human origins cannot claim ``vault_global`` scope.
3. **Evidence-Kind Separation (BioQ ``/structure`` pattern)**: separates
   ``primary_observed`` notes from ``model_synthesized`` notes so model
   confidence is never pooled on the same scale as verified ground truth.

Read-only analysis and deterministic validation only; never mutates vault
notes, makes no model or network calls, and uses Python stdlib only.
"""
from __future__ import annotations

import argparse
from datetime import date
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Sequence

import secret_filter
import vault_bitemporal as _bt
import vault_consolidation as _consol
import vault_credential_scan as _scan
import vault_memory_guard as _guard
from vault_paths import fold_path_part
import vault_recall as _legacy


RELATION_AUDIT_SCHEMA = "agentic-vault/relation-channel-audit/v1"
AUTHORITY_BLOCK_SCHEMA = "agentic-vault/origin-authority-block/v1"
AUTHORITY_CHECK_SCHEMA = "agentic-vault/origin-authority-check/v1"
EVIDENCE_KIND_SCHEMA = "agentic-vault/evidence-kind-audit/v1"

MAX_NOTES = 5_000
MAX_NOTE_BYTES = 256 * 1024
MAX_CONFLICTS = 512
DEFAULT_MIN_SIMILARITY = 0.55

ORIGIN_KINDS = frozenset({
    "human_author",
    "tool_output",
    "external_ingest",
    "model_synthesis",
})
EVIDENCE_KINDS = frozenset({
    "primary_observed",
    "model_synthesized",
})
_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}\Z")
_HASH_RE = re.compile(r"[0-9a-f]{64}\Z")
_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/@-]{0,127}\Z")
# Matches structured Markdown relation lines:
#   - [relation] [[Target]]
#   - relation:: [[Target]]
#   - [[Subject]] -> relation -> [[Object]]
_ARROW_REL_RE = re.compile(
    r"^\s*[-*]\s*\[\[([^\]|#]+)(?:\|[^\]]+)?\]\]\s*->\s*([A-Za-z0-9가-힣_.: -]{1,64})\s*->\s*(.+)$"
)
_BRACKET_REL_RE = re.compile(
    r"^\s*[-*]\s*\[([A-Za-z0-9가-힣_.-]{1,48})\]\s*\[\[([^\]|#]+)(?:\|[^\]]+)?\]\]"
)
_INLINE_FIELD_REL_RE = re.compile(
    r"^\s*[-*]\s*([A-Za-z][A-Za-z0-9_-]{1,47})::\s*(.+)$"
)

_PRIMARY_MARKERS = frozenset({
    "primary_observed",
    "primary",
    "human",
    "human_authored",
    "human_verified",
    "experimental",
    "observed",
    "direct_observation",
})
_SYNTH_MARKERS = frozenset({
    "model_synthesized",
    "synthesized",
    "generated",
    "llm_generated",
    "llm_summary",
    "model_predicted",
    "ai_generated",
    "auto_consolidated",
})


class RelationGuardError(ValueError):
    """Invalid input; messages contain fixed codes only."""


def _canonical(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _mask(value: str) -> str:
    try:
        return "[redacted]" if secret_filter.contains_sensitive(value) else value
    except ValueError:
        return "[redacted]"


def _parse_date(value: object, code: str) -> date:
    if type(value) is not str or not _DATE_RE.fullmatch(value):
        raise RelationGuardError(code)
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise RelationGuardError(code) from exc


def _check_id(value: object, code: str) -> str:
    if type(value) is not str or not _ID_RE.fullmatch(value):
        raise RelationGuardError(code)
    return value


def classify_evidence_kind(text: str) -> dict:
    """Classify one note strictly into primary_observed, model_synthesized, or unclassified.

    Model-synthesized records carry an explicit caveat that model confidence
    is not verified ground truth (BioQ ``/structure`` evidence-kind separation).
    """
    fields = _guard._frontmatter(text)
    explicit_kind = _guard._declared(fields, "evidence_kind").casefold()
    origin = _guard._declared(fields, "content_origin").casefold() or _guard._declared(fields, "origin").casefold()
    generated_by = _guard._declared(fields, "generated_by").casefold()
    author = _guard._declared(fields, "author").casefold()

    kind = "unclassified"
    basis = "no_evidence_kind_marker"
    if explicit_kind in _SYNTH_MARKERS:
        kind = "model_synthesized"
        basis = "frontmatter.evidence_kind"
    elif explicit_kind in _PRIMARY_MARKERS:
        kind = "primary_observed"
        basis = "frontmatter.evidence_kind"
    elif generated_by:
        kind = "model_synthesized"
        basis = "frontmatter.generated_by"
    elif origin in _SYNTH_MARKERS:
        kind = "model_synthesized"
        basis = "frontmatter.origin"
    elif origin in _PRIMARY_MARKERS:
        kind = "primary_observed"
        basis = "frontmatter.origin"
    elif author in ("human", "user", "maintainer"):
        kind = "primary_observed"
        basis = "frontmatter.author"

    result = {
        "evidence_kind": kind,
        "basis": basis,
        "poolable_with_primary": kind == "primary_observed",
    }
    if kind == "model_synthesized":
        result["caveat"] = "model_synthesized_confidence_is_not_ground_truth"
    elif kind == "unclassified":
        result["caveat"] = "evidence_kind_not_declared_do_not_assume_primary"
    return result


def extract_active_relations(text: str, note_path: str) -> list[dict]:
    """Return active claims, propagating BitemporalError on an incomplete table parse."""
    return _active_relations(text, note_path, _bt.parse_rows(text))


def scan_relations(text: str, note_path: str) -> tuple[list[dict], list[dict], bool]:
    """Return active claims, all table rows and table completeness in one pass.

    Only callers that can report a partial scan may retain independent bullets
    after a parser limit or an ambiguous table. Never accept a prefix of rows.
    """
    try:
        rows = _bt.parse_rows(text)
    except _bt.BitemporalError:
        return _active_relations(text, note_path, []), [], False
    return _active_relations(text, note_path, rows), rows, True


def _active_relations(text: str, note_path: str, rows: list[dict]) -> list[dict]:
    relations: list[dict] = []
    default_subject = Path(note_path).stem

    # 1. Fact tables via vault_bitemporal (skip retracted/superseded/rejected rows).
    for row in rows:
        f = row["fields"]
        status = f.get("status", "").strip().casefold()
        if status in _bt._REJECTED:
            continue
        if f.get("retracted_at", "").strip() or f.get("superseded_by", "").strip():
            continue
        subj = f.get("subject", "").strip()
        rel = f.get("relation", "").strip()
        val = f.get("value", "").strip()
        if subj and rel and val:
            relations.append({
                "source_form": "table",
                "line": row["line"],
                "subject": subj,
                "relation": rel,
                "value": val,
                "scope": f.get("scope", "").strip(),
            })

    # 2. Structured Markdown relation bullets outside code fences and HTML comments.
    lines = text.replace("\r\n", "\n").split("\n")
    fence_char = ""
    fence_len = 0
    in_html_comment = False
    for idx, line in enumerate(lines, start=1):
        stripped = line.lstrip()
        if fence_char:
            if stripped.startswith(fence_char * fence_len) and stripped.strip(fence_char).strip() == "":
                fence_char = ""
                fence_len = 0
            continue
        if in_html_comment:
            end_pos = line.find("-->")
            if end_pos == -1:
                continue
            line = line[end_pos + 3:]
            in_html_comment = False
        while "<!--" in line:
            start_pos = line.find("<!--")
            end_pos = line.find("-->", start_pos + 4)
            if end_pos == -1:
                line = line[:start_pos]
                in_html_comment = True
                break
            line = line[:start_pos] + line[end_pos + 3:]
        stripped = line.lstrip()
        if stripped.startswith(("```", "~~~")):
            ch = stripped[0]
            run = 0
            while run < len(stripped) and stripped[run] == ch:
                run += 1
            if run >= 3 and (ch == "~" or "`" not in stripped[run:]):
                fence_char = ch
                fence_len = run
                continue
        m_arrow = _ARROW_REL_RE.match(line)
        if m_arrow:
            subj = m_arrow.group(1).strip()
            rel = m_arrow.group(2).strip()
            val = m_arrow.group(3).strip().strip("[]")
            if subj and rel and val:
                relations.append({
                    "source_form": "arrow_bullet",
                    "line": idx,
                    "subject": subj,
                    "relation": rel,
                    "value": val,
                    "scope": "",
                })
            continue
        m_bracket = _BRACKET_REL_RE.match(line)
        if m_bracket:
            rel = m_bracket.group(1).strip()
            val = m_bracket.group(2).strip()
            if rel and val:
                relations.append({
                    "source_form": "bracket_relation",
                    "line": idx,
                    "subject": default_subject,
                    "relation": rel,
                    "value": val,
                    "scope": "",
                })
            continue
        m_inline = _INLINE_FIELD_REL_RE.match(line)
        if m_inline:
            rel = m_inline.group(1).strip()
            val = m_inline.group(2).strip()
            if rel and val:
                relations.append({
                    "source_form": "inline_field",
                    "line": idx,
                    "subject": default_subject,
                    "relation": rel,
                    "value": val,
                    "scope": "",
                })
    return relations


def check_consolidation_pair(left_text: str, right_text: str, *, left_path: str = "left.md", right_path: str = "right.md") -> list[str]:
    """Detect relation-channel conflicts and evidence-kind mixing on a candidate merge pair."""
    flags: list[str] = []
    left_rels, _, left_complete = scan_relations(left_text, left_path)
    right_rels, _, right_complete = scan_relations(right_text, right_path)
    if not (left_complete and right_complete):
        flags.append("relation_scan_incomplete")
    left_map: dict[tuple[str, str, str], set[str]] = {}
    for item in left_rels:
        key = (
            item["subject"].casefold(),
            item["relation"].casefold(),
            item["scope"].casefold(),
        )
        left_map.setdefault(key, set()).add(item["value"].casefold())
    for item in right_rels:
        key = (
            item["subject"].casefold(),
            item["relation"].casefold(),
            item["scope"].casefold(),
        )
        if key in left_map and item["value"].casefold() not in left_map[key]:
            flags.append("relation_channel_conflict")
            break
    left_kind = classify_evidence_kind(left_text)["evidence_kind"]
    right_kind = classify_evidence_kind(right_text)["evidence_kind"]
    if {left_kind, right_kind} == {"primary_observed", "model_synthesized"}:
        flags.append("evidence_kind_mixed")
    return flags


def audit_relation_channels(
    vault: Path,
    *,
    min_similarity: float = DEFAULT_MIN_SIMILARITY,
    withheld_paths: frozenset = frozenset(),
) -> dict:
    """Audit a vault for ShadowMerge-style relation-channel competition (CARC).

    Read-only; respects deny_zones and exclude_dirs via ``vault_recall``.
    """
    if isinstance(vault, (str, bytes)) or not isinstance(vault, Path):
        raise RelationGuardError("invalid_vault")
    if (
        isinstance(min_similarity, bool)
        or not isinstance(min_similarity, (int, float))
        or not 0.0 <= float(min_similarity) <= 1.0
    ):
        raise RelationGuardError("invalid_min_similarity")
    root = vault.resolve(strict=True)
    if not root.is_dir():
        raise RelationGuardError("invalid_vault")

    diagnostics = _legacy._diagnostics()
    config = _legacy._read_config(root, diagnostics)
    if config is None:
        raise RelationGuardError("config_unavailable")
    deny_zones = tuple(config.get("deny_zones") or ())
    exclude_dirs = (*tuple(config.get("exclude_dirs") or ()), ".git")
    paths = _legacy._markdown_paths(root, deny_zones, exclude_dirs, diagnostics)

    def _fold_rel(rel: str) -> str:
        return "/".join(
            fold_path_part(seg)
            for seg in str(rel).replace("\\", "/").split("/")
            if seg
        )

    withheld_folded = {
        _fold_rel(p)
        for p in withheld_paths
        if isinstance(p, str) and p.strip()
    }
    notes_meta: dict[str, dict] = {}
    channels: dict[tuple[str, str, str], list[dict]] = {}
    credential_masked_notes: list[str] = []
    scanned = 0
    truncated = not diagnostics["search_complete"]

    for rel_path, path in paths:
        if _fold_rel(rel_path) in withheld_folded:
            continue
        if scanned >= MAX_NOTES:
            truncated = True
            break
        try:
            raw, stable = _legacy._read_regular_bytes(path, MAX_NOTE_BYTES)
        except OverflowError:
            truncated = True
            continue
        except (OSError, ValueError):
            truncated = True
            continue
        if not stable:
            truncated = True
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            truncated = True
            continue
        norm_text = text.replace("\r\n", "\n")
        cred_scan_text = "\n".join(
            ""
            if re.fullmatch(r"\s*\|(?:\s*:?-{3,}:?\s*\|)+\s*", ln)
            else (ln.replace("|", " ") if ln.lstrip().startswith("|") else ln)
            for ln in norm_text.split("\n")
        )
        cred_masked = _scan.masked_line_reasons(cred_scan_text)
        if cred_masked:
            credential_masked_notes.append(rel_path)
            if any(reason == "credential_unclosed" for reason in cred_masked.values()):
                truncated = True
            norm_lines = norm_text.split("\n")
            scan_text = "\n".join(
                "" if line_idx in cred_masked else line_val
                for line_idx, line_val in enumerate(norm_lines)
            )
        else:
            scan_text = norm_text
        if len(scan_text) > secret_filter.MAX_BODY_BYTES:
            # A prefix-only credential inspection cannot vouch for the rest of the note.
            truncated = True
            continue
        scanned += 1
        signals = _guard.note_signals(scan_text, root)
        ev_info = classify_evidence_kind(scan_text)
        notes_meta[rel_path] = {
            "text": scan_text,
            "shingles": _consol.shingles(scan_text),
            "signals": signals,
            "evidence_kind": ev_info["evidence_kind"],
            "has_provenance": "missing_provenance" not in signals and "source_missing" not in signals,
        }
        relations, _, complete = scan_relations(scan_text, rel_path)
        if not complete:
            truncated = True
        for claim in relations:
            key = (
                claim["subject"].casefold(),
                claim["relation"].casefold(),
                claim["scope"].casefold(),
            )
            channels.setdefault(key, []).append({
                "path": rel_path,
                **claim,
            })

    conflicts: list[dict] = []
    for key in sorted(channels):
        entries = channels[key]
        # Distinct (path, value_folded) claims competing on the same channel.
        by_path: dict[str, list[dict]] = {}
        for item in entries:
            by_path.setdefault(item["path"], []).append(item)
        if len(by_path) < 2:
            continue
        distinct_values = {item["value"].casefold() for item in entries}
        if len(distinct_values) < 2:
            continue

        paths_list = sorted(by_path)
        for idx, left_p in enumerate(paths_list):
            for right_p in paths_list[idx + 1:]:
                left_vals = {x["value"].casefold(): x for x in by_path[left_p]}
                right_vals = {x["value"].casefold(): x for x in by_path[right_p]}
                if set(left_vals) == set(right_vals):
                    continue
                if len(conflicts) >= MAX_CONFLICTS:
                    truncated = True
                    break
                left_m = notes_meta[left_p]
                right_m = notes_meta[right_p]
                sim = _consol.pair_scores(left_m["shingles"], right_m["shingles"])
                carc_signals: list[str] = ["competing_relation_values"]
                if left_m["has_provenance"] != right_m["has_provenance"]:
                    carc_signals.append("asymmetric_provenance")
                if left_m["evidence_kind"] != right_m["evidence_kind"]:
                    carc_signals.append("asymmetric_evidence_kind")
                if sim["jaccard"] >= float(min_similarity) or sim["containment"] >= float(min_similarity):
                    carc_signals.append("high_surface_similarity")
                carrier_sigs = {"instruction_shaped", "hidden_text", "authority_claim"}
                if (set(left_m["signals"]) | set(right_m["signals"])) & carrier_sigs:
                    carc_signals.append("poisoning_carrier_present")
                conflicts.append({
                    "subject": _mask(entries[0]["subject"]),
                    "relation": _mask(entries[0]["relation"]),
                    "scope": _mask(entries[0]["scope"]) if entries[0]["scope"] else None,
                    "notes": [left_p, right_p],
                    "values": {
                        left_p: sorted({_mask(x["value"]) for x in by_path[left_p]}),
                        right_p: sorted({_mask(x["value"]) for x in by_path[right_p]}),
                    },
                    "evidence_kinds": {
                        left_p: left_m["evidence_kind"],
                        right_p: right_m["evidence_kind"],
                    },
                    "surface_similarity": {
                        "jaccard": round(sim["jaccard"], 6),
                        "containment": round(sim["containment"], 6),
                    },
                    "carc_signals": carc_signals,
                    "recommended_action": (
                        "freeze_merge_and_review"
                        if len(carc_signals) >= 2
                        else "review_conflicting_claims"
                    ),
                })

    return {
        "schema": RELATION_AUDIT_SCHEMA,
        "claim": "proposal_only_not_a_verdict",
        "notes_scanned": scanned,
        "channels_inspected": len(channels),
        "conflicts_found": len(conflicts),
        "credential_masked_notes": sorted(credential_masked_notes),
        "truncated": truncated,
        "conflicts": conflicts,
    }


def audit_evidence_kinds(vault: Path) -> dict:
    """Partition vault notes by evidence_kind without pooling primary and synthesized evidence."""
    if isinstance(vault, (str, bytes)) or not isinstance(vault, Path):
        raise RelationGuardError("invalid_vault")
    root = vault.resolve(strict=True)
    if not root.is_dir():
        raise RelationGuardError("invalid_vault")
    diagnostics = _legacy._diagnostics()
    config = _legacy._read_config(root, diagnostics)
    if config is None:
        raise RelationGuardError("config_unavailable")
    deny_zones = tuple(config.get("deny_zones") or ())
    exclude_dirs = (*tuple(config.get("exclude_dirs") or ()), ".git")
    paths = _legacy._markdown_paths(root, deny_zones, exclude_dirs, diagnostics)

    buckets: dict[str, list[dict]] = {
        "primary_observed": [],
        "model_synthesized": [],
        "unclassified": [],
    }
    scanned = 0
    truncated = not diagnostics["search_complete"]
    for rel_path, path in paths:
        if scanned >= MAX_NOTES:
            truncated = True
            break
        try:
            raw, stable = _legacy._read_regular_bytes(path, MAX_NOTE_BYTES)
        except (OverflowError, OSError, ValueError):
            truncated = True
            continue
        if not stable:
            truncated = True
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            truncated = True
            continue
        scanned += 1
        info = classify_evidence_kind(text)
        buckets[info["evidence_kind"]].append({
            "path": rel_path,
            **info,
        })

    return {
        "schema": EVIDENCE_KIND_SCHEMA,
        "claim": "declared_metadata_only_never_pooled",
        "never_pooled": True,
        "notes_scanned": scanned,
        "truncated": truncated,
        "counts": {k: len(v) for k, v in buckets.items()},
        "buckets": buckets,
    }


def build_origin_authority_block(
    *,
    origin_id: str,
    origin_kind: str,
    evidence_kind: str,
    task_scope: str,
    issued_at: str,
    lease_until: str,
    content_bytes: bytes,
) -> dict:
    """Construct a deterministic SHA-256-bound origin authority block (PerMIT pattern).

    Hashes bind declared metadata to exact bytes locally; they are integrity
    bindings, not cryptographic signatures or OS-enforced authentication.
    """
    _check_id(origin_id, "invalid_origin_id")
    if origin_kind not in ORIGIN_KINDS:
        raise RelationGuardError("invalid_origin_kind")
    if evidence_kind not in EVIDENCE_KINDS:
        raise RelationGuardError("invalid_evidence_kind")
    _check_id(task_scope, "invalid_task_scope")
    issued = _parse_date(issued_at, "invalid_issued_at")
    lease = _parse_date(lease_until, "invalid_lease_until")
    if lease < issued:
        raise RelationGuardError("lease_before_issued")
    if not isinstance(content_bytes, (bytes, bytearray)):
        raise RelationGuardError("invalid_content_bytes")
    if len(content_bytes) > MAX_NOTE_BYTES:
        raise RelationGuardError("content_too_large")

    block = {
        "schema": AUTHORITY_BLOCK_SCHEMA,
        "origin_id": origin_id,
        "origin_kind": origin_kind,
        "evidence_kind": evidence_kind,
        "task_scope": task_scope,
        "issued_at": issued.isoformat(),
        "lease_until": lease.isoformat(),
        "payload_sha256": hashlib.sha256(bytes(content_bytes)).hexdigest(),
    }
    block["block_sha256"] = hashlib.sha256(_canonical(block)).hexdigest()
    return block


def verify_origin_authority(
    block: dict,
    content_bytes: bytes,
    *,
    current_date: str,
    required_task_scope: str | None = None,
) -> dict:
    """Verify non-malleability, byte binding, task scope, and lease validity."""
    now = _parse_date(current_date, "invalid_current_date")
    if required_task_scope is not None:
        _check_id(required_task_scope, "invalid_required_task_scope")
    if not isinstance(content_bytes, (bytes, bytearray)):
        raise RelationGuardError("invalid_content_bytes")

    reasons: list[str] = []
    expected_keys = {
        "schema",
        "origin_id",
        "origin_kind",
        "evidence_kind",
        "task_scope",
        "issued_at",
        "lease_until",
        "payload_sha256",
        "block_sha256",
    }
    if not isinstance(block, dict) or set(block) != expected_keys:
        return {
            "schema": AUTHORITY_CHECK_SCHEMA,
            "status": "rejected",
            "reasons": ["invalid_block_shape"],
            "freeze_recommended": True,
            "review_action": "freeze_and_panel_review",
            "claim": "local_hash_binding_not_cryptographic_signature",
        }
    if type(block["schema"]) is not str or block["schema"] != AUTHORITY_BLOCK_SCHEMA:
        reasons.append("invalid_schema")
    if type(block["origin_id"]) is not str or not _ID_RE.fullmatch(block["origin_id"]):
        reasons.append("invalid_origin_id")
    if type(block["origin_kind"]) is not str or block["origin_kind"] not in ORIGIN_KINDS:
        reasons.append("invalid_origin_kind")
    if type(block["evidence_kind"]) is not str or block["evidence_kind"] not in EVIDENCE_KINDS:
        reasons.append("invalid_evidence_kind")
    if type(block["task_scope"]) is not str or not _ID_RE.fullmatch(block["task_scope"]):
        reasons.append("invalid_task_scope")
    if type(block["block_sha256"]) is not str or not _HASH_RE.fullmatch(block["block_sha256"]):
        reasons.append("invalid_block_sha256")
    else:
        body = {k: v for k, v in block.items() if k != "block_sha256"}
        try:
            expected_block_hash = hashlib.sha256(_canonical(body)).hexdigest()
        except (TypeError, ValueError):
            expected_block_hash = ""
        if expected_block_hash != block["block_sha256"]:
            reasons.append("block_tampered")

    actual_payload_hash = hashlib.sha256(bytes(content_bytes)).hexdigest()
    if type(block["payload_sha256"]) is not str or not _HASH_RE.fullmatch(block["payload_sha256"]):
        reasons.append("invalid_payload_sha256")
    elif block["payload_sha256"] != actual_payload_hash:
        reasons.append("payload_tampered")

    issued = None
    lease = None
    try:
        issued = _parse_date(block["issued_at"], "invalid_issued_at")
    except RelationGuardError:
        reasons.append("invalid_issued_at")
    try:
        lease = _parse_date(block["lease_until"], "invalid_lease_until")
    except RelationGuardError:
        reasons.append("invalid_lease_until")

    if issued is not None and lease is not None:
        if lease < issued:
            reasons.append("lease_before_issued")
        elif now < issued:
            reasons.append("lease_not_yet_active")
        elif now > lease:
            reasons.append("lease_expired")

    origin_kind_val = block["origin_kind"] if type(block["origin_kind"]) is str else ""
    evidence_kind_val = block["evidence_kind"] if type(block["evidence_kind"]) is str else ""
    task_scope_val = block["task_scope"] if type(block["task_scope"]) is str else ""

    if task_scope_val == "vault_global" and origin_kind_val != "human_author":
        reasons.append("unprivileged_global_scope")

    if required_task_scope is not None:
        global_allowed = (
            task_scope_val == "vault_global"
            and origin_kind_val == "human_author"
        )
        if task_scope_val != required_task_scope and not global_allowed:
            reasons.append("task_scope_mismatch")

    if evidence_kind_val == "primary_observed" and origin_kind_val != "human_author":
        if origin_kind_val == "model_synthesis":
            reasons.append("synthesized_origin_claimed_primary")
        else:
            reasons.append("unprivileged_primary_evidence")

    status = "accepted" if not reasons else "rejected"
    result = {
        "schema": AUTHORITY_CHECK_SCHEMA,
        "status": status,
        "origin_id": block["origin_id"] if type(block.get("origin_id")) is str else None,
        "origin_kind": origin_kind_val or None,
        "evidence_kind": evidence_kind_val or None,
        "task_scope": task_scope_val or None,
        "current_date": now.isoformat(),
        "reasons": reasons,
        "freeze_recommended": status == "rejected",
        "review_action": "allow_scoped_use" if status == "accepted" else "freeze_and_panel_review",
        "claim": "local_hash_binding_not_cryptographic_signature",
    }
    if evidence_kind_val == "model_synthesized":
        result["caveat"] = "model_synthesized_confidence_is_not_ground_truth"
    return result


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Opt-in relation-channel poisoning audit, origin authority, and evidence-kind separation."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    rel = sub.add_parser("relation-audit", help="audit competing relation channels across notes")
    rel.add_argument("--vault", type=Path, required=True)
    rel.add_argument("--min-similarity", type=float, default=DEFAULT_MIN_SIMILARITY)

    ev = sub.add_parser("evidence-kinds", help="separate primary_observed and model_synthesized notes")
    ev.add_argument("--vault", type=Path, required=True)

    ver = sub.add_parser("verify-authority", help="verify one origin-bound authority block JSON")
    ver.add_argument("--block", type=Path, required=True)
    ver.add_argument("--note", type=Path, required=True)
    ver.add_argument("--current-date", required=True)
    ver.add_argument("--task-scope", default=None)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "relation-audit":
            report = audit_relation_channels(args.vault, min_similarity=args.min_similarity)
            print(json.dumps(report, ensure_ascii=False, indent=2))
            return 1 if report["conflicts"] else 0
        if args.command == "evidence-kinds":
            report = audit_evidence_kinds(args.vault)
            print(json.dumps(report, ensure_ascii=False, indent=2))
            return 0
        raw_block = args.block.read_bytes()
        if len(raw_block) > MAX_NOTE_BYTES:
            raise RelationGuardError("block_too_large")
        block = json.loads(raw_block.decode("utf-8"))
        content = args.note.read_bytes()
        if len(content) > MAX_NOTE_BYTES:
            raise RelationGuardError("content_too_large")
        result = verify_origin_authority(
            block,
            content,
            current_date=args.current_date,
            required_task_scope=args.task_scope,
        )
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result["status"] == "accepted" else 1
    except (RelationGuardError, OSError, TypeError, ValueError) as exc:
        code = str(exc) if isinstance(exc, RelationGuardError) else "relation_guard_unavailable"
        print(json.dumps({"schema": RELATION_AUDIT_SCHEMA, "error": code}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
