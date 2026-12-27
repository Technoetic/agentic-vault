#!/usr/bin/env python3
"""Opt-in multi-axis entity overlay, ordinary-explanation elimination, why-not recall, and minimal-view projection.

Read-only diagnostics combining four clean-room API and provenance patterns:

1. **Multi-Axis Non-Fused Entity Overlay (BioQ ``/overlay`` & ``/whereis``)**:
   Queries independent vault axes (lexical recall, bitemporal ledger, memory
   guard, relation-channel guard, evidence-kind separation, quarantine state)
   in strictly separate score/status spaces. Every axis carries one of six
   explicit claims (``same_bytes``, ``similar``, ``annotation``, ``miss``,
   ``unavailable``, ``not_applicable``) so an unloaded layer never silently
   masquerades as ``miss``. A ``convergence_lead`` is emitted only when two or
   more independent axes point to the same note or risk.
2. **Layer Readiness Map (BioQ ``/status`` & AstroQ ``/ready``)**:
   Fail-closed readiness check for vault config, visible notes, optional
   ledgers, and session surfaces (200-equivalent when ready, 503-equivalent
   when required layers are unavailable).
3. **Ordinary-Explanation Elimination (AstroQ ``/object/anomalies``)**:
   Before reporting a conflict as unexplained, deterministically eliminates
   ordinary causes (alias/case normalization, declared retraction/supersede,
   disjoint validity windows, distinct scope/polarity, archive/fold paths) and
   surfaces ``checked[]``, ``explained[]``, ``unexplained[]``, and
   ``needs_confirmation[]``.
4. **Why-Not Recall Provenance (KR 2026) & Minimal-View Sanitization (Minim)**:
   Explains why a target note did not surface in top-k recall without probing
   denied paths on disk, and projects notes to a minimal sanitized view before
   prompt or MCP reuse.

Standard library only; read-only; no model or network calls.
"""
from __future__ import annotations

import argparse
from datetime import date
import hashlib
import json
import re
import sys
import unicodedata
from pathlib import Path
from typing import Sequence

import secret_filter
import vault_bitemporal as _bt
import vault_credential_scan as _scan
from vault_hidden_text import sanitize_markdown_body
import vault_memory_guard as _guard
from vault_paths import fold_path_part, relative_parts, zone_matches
import vault_recall as _legacy
import vault_relation_guard as _rel_guard
from vault_worktrees import WorktreeScope, checked_note_path


OVERLAY_SCHEMA = "agentic-vault/entity-overlay/v1"
LAYER_STATUS_SCHEMA = "agentic-vault/layer-status/v1"
ANOMALY_ELIMINATION_SCHEMA = "agentic-vault/ordinary-explanation-audit/v1"
WHY_NOT_SCHEMA = "agentic-vault/why-not-recall/v1"
MINIMAL_VIEW_SCHEMA = "agentic-vault/minimal-view/v1"
_RESERVED_RUNTIME_ZONE = "00-meta/.agentic-vault/runtime"

MAX_NOTES = 5_000
MAX_NOTE_BYTES = 256 * 1024
MAX_MINIMAL_CHARS = 16_000
DEFAULT_MINIMAL_CHARS = 1_200

CLAIM_LEGEND = {
    "same_bytes": "Exact vault path or byte/span identity hit.",
    "similar": "Lexical or token-overlap match; not byte identity.",
    "annotation": "Structured frontmatter, ledger, or audit metadata match.",
    "miss": "Layer was ready and searched cleanly with zero matching items.",
    "unavailable": "Layer was unreadable, truncated, denied, or failed; never treat as miss.",
    "not_applicable": "Layer was not configured or does not apply to this target.",
}

_ARCHIVE_PREFIXES = ("99-archive/", "archive/", "archives/", "00-meta/handoff")
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.S)
_TOKEN_RE = re.compile(r"[0-9a-zA-Z가-힣_-]{2,}")
_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}\Z")


class OverlayError(ValueError):
    """Invalid input; messages contain fixed codes only."""


def _mask(text: str) -> str:
    try:
        return "[redacted]" if secret_filter.contains_sensitive(text) else text
    except ValueError:
        return "[redacted]"


def _fold_rel(rel_path: str) -> str:
    return "/".join(
        fold_path_part(seg)
        for seg in str(rel_path).replace("\\", "/").split("/")
        if seg
    )


def _norm_text(value: str) -> str:
    collapsed = re.sub(r"\s+", " ", unicodedata.normalize("NFC", value).strip())
    return collapsed.casefold()


def _parse_iso_date(raw: str) -> date | None:
    s = raw.strip()
    if not _DATE_RE.fullmatch(s):
        return None
    try:
        return date.fromisoformat(s)
    except ValueError:
        return None


def _windows_disjoint(
    a_from: date | None,
    a_until: date | None,
    b_from: date | None,
    b_until: date | None,
) -> bool:
    """True when half-open intervals [a_from, a_until) and [b_from, b_until) cannot overlap."""
    if a_until is not None and b_from is not None and a_until <= b_from:
        return True
    if b_until is not None and a_from is not None and b_until <= a_from:
        return True
    return False


def _validate_vault(vault: Path) -> Path:
    if isinstance(vault, (str, bytes)) or not isinstance(vault, Path):
        raise OverlayError("invalid_vault")
    try:
        root = vault.resolve(strict=True)
    except OSError as exc:
        raise OverlayError("invalid_vault") from exc
    if not root.is_dir():
        raise OverlayError("invalid_vault")
    return root


_TABLE_DIVIDER_LINE_RE = re.compile(r"^\s*\|(?:\s*:?-{3,}:?\s*\|)+\s*$")


def _has_credential_block(text: str) -> bool:
    """Credential-block check normalizing Markdown table dividers/pipes without weakening headers."""
    out_lines: list[str] = []
    for line in text.replace("\r\n", "\n").split("\n"):
        if _TABLE_DIVIDER_LINE_RE.fullmatch(line):
            out_lines.append("")
        elif line.lstrip().startswith("|"):
            out_lines.append(line.replace("|", " "))
        else:
            out_lines.append(line)
    return _scan.contains_credential_block("\n".join(out_lines))


def _outside_screen(text: str) -> bool:
    # The guard's legacy MAX_BODY_BYTES constant bounds characters for a string.
    return len(text) > secret_filter.MAX_BODY_BYTES or _has_credential_block(text)


def _screen_notes(paths, withheld: set[str], diagnostics: dict) -> set[str]:
    """Screen before ranking. Policy exclusions are outside the query scope."""
    approved = set()
    inspected = 0
    for rel, path in paths:
        key = _fold_rel(rel)
        if key in withheld:
            continue
        if inspected >= MAX_NOTES:
            _legacy._omit(diagnostics, "screen_limit")
            withheld.add(key)
            continue
        inspected += 1
        try:
            raw, stable = _legacy._read_regular_bytes(path, MAX_NOTE_BYTES)
            text = raw.decode("utf-8")
        except (UnicodeError, OverflowError, OSError, ValueError):
            text, stable = "", False
        if not stable or len(text) > secret_filter.MAX_BODY_BYTES:
            _legacy._omit(diagnostics, "screen_incomplete")
            withheld.add(key)
        elif _has_credential_block(text):
            withheld.add(key)
        else:
            approved.add(rel)
    return {p for p in approved if _fold_rel(p) not in withheld}


def _zone_excluded(parts: tuple[str, ...], zones: Sequence[str]) -> bool:
    return any(zone_matches(parts, zone) for zone in zones)


def _sanitize_plain(value: str) -> str:
    cleaned = sanitize_markdown_body(value)
    return _mask(cleaned)


def _mask_row_view(view: dict) -> dict:
    out: dict = {}
    for k, v in view.items():
        if isinstance(v, str):
            out[k] = _sanitize_plain(v)
        elif isinstance(v, list):
            out[k] = [_sanitize_plain(x) if isinstance(x, str) else x for x in v]
        else:
            out[k] = v
    return out


def _read_safe_rel(
    root: Path,
    rel: str,
    deny_zones: tuple[str, ...],
    exclude_dirs: tuple[str, ...],
    *,
    scope: WorktreeScope | None = None,
) -> tuple[str | None, str]:
    """Read one vault-relative Markdown file safely; never probes denied/reserved/worktree paths."""
    try:
        parts = relative_parts(rel, "path")
    except ValueError:
        return None, "invalid_path"
    if not rel.endswith(".md") or "\\" in rel:
        return None, "invalid_path"
    if _legacy._classified_skip(parts, deny_zones, exclude_dirs) is not None:
        return None, "denied_or_excluded"
    wt_scope = scope if scope is not None else WorktreeScope(root)
    if wt_scope.inside(parts):
        return None, "denied_or_excluded"
    denied = (*deny_zones, *exclude_dirs, _RESERVED_RUNTIME_ZONE)
    try:
        resolved = checked_note_path(root, "/".join(parts), denied)
        raw, stable = _legacy._read_regular_bytes(resolved, MAX_NOTE_BYTES)
    except FileNotFoundError:
        return None, "missing"
    except OverflowError:
        return None, "too_large"
    except (OSError, ValueError):
        return None, "unavailable"
    if not stable:
        return None, "changed_during_read"
    try:
        return raw.decode("utf-8"), "ready"
    except UnicodeDecodeError:
        return None, "invalid_utf8"


def layer_status(
    vault: Path,
    *,
    ledger_rel: str | None = None,
    claim_ledger_rel: str | None = None,
    quarantine_paths: frozenset = frozenset(),
    withhold_quarantined: bool = False,
    withhold_credential_blocks: bool = False,
) -> dict:
    """Fail-closed readiness map for vault layers (BioQ ``/status`` & AstroQ ``/ready``)."""
    root = _validate_vault(vault)
    diagnostics = _legacy._diagnostics()
    config = _legacy._read_config(root, diagnostics)
    layers: dict[str, dict] = {}

    if config is None:
        layers["config"] = {
            "status": "unavailable",
            "reason": diagnostics.get("status", "config_unavailable"),
        }
        layers["markdown_notes"] = {"status": "unavailable", "reason": "config_unavailable"}
        layers["bitemporal_ledger"] = {"status": "unavailable", "reason": "config_unavailable"}
        layers["claim_ledger"] = {"status": "unavailable", "reason": "config_unavailable"}
        layers["hot_surface"] = {"status": "unavailable", "reason": "config_unavailable"}
        layers["handoff_surface"] = {"status": "unavailable", "reason": "config_unavailable"}
        return {
            "schema": LAYER_STATUS_SCHEMA,
            "ready": False,
            "http_equivalent_status": 503,
            "layers": layers,
            "unavailable_layers": sorted(layers),
        }

    deny_zones = tuple(config.get("deny_zones") or ())
    exclude_dirs = (*tuple(config.get("exclude_dirs") or ()), ".git")
    denied = (*deny_zones, *exclude_dirs, _RESERVED_RUNTIME_ZONE)
    wt_scope = WorktreeScope(root)
    quarantined_folded = {_fold_rel(p) for p in quarantine_paths} if withhold_quarantined else set()

    layers["config"] = {
        "status": "ready",
        "deny_zone_count": len(deny_zones),
        "exclude_dir_count": len(exclude_dirs),
    }

    paths = _legacy._markdown_paths(root, deny_zones, exclude_dirs, diagnostics)
    if withhold_credential_blocks:
        visible_count = len(_screen_notes(paths, set(quarantined_folded), diagnostics))
    else:
        visible_count = sum(_fold_rel(p) not in quarantined_folded for p, _ in paths)
    layers["markdown_notes"] = {
        "status": "ready",
        "visible_count": visible_count,
        "search_complete": bool(diagnostics.get("search_complete", True)),
    }

    if ledger_rel:
        try:
            l_parts = relative_parts(ledger_rel, "path")
            l_norm = "/".join(l_parts)
        except ValueError:
            l_norm = ""
        if withhold_quarantined and l_norm and _fold_rel(l_norm) in quarantined_folded:
            layers["bitemporal_ledger"] = {
                "status": "unavailable",
                "path": ledger_rel,
                "reason": "withheld",
            }
        else:
            txt, st = _read_safe_rel(root, ledger_rel, deny_zones, exclude_dirs, scope=wt_scope)
            if st == "ready" and txt is not None and withhold_credential_blocks and _has_credential_block(txt):
                layers["bitemporal_ledger"] = {
                    "status": "unavailable",
                    "path": ledger_rel,
                    "reason": "withheld",
                }
            elif st == "ready" and txt is not None:
                try:
                    rows = _bt.parse_rows(txt)
                    layers["bitemporal_ledger"] = {
                        "status": "ready",
                        "path": ledger_rel,
                        "row_count": len(rows),
                    }
                except _bt.BitemporalError as exc:
                    layers["bitemporal_ledger"] = {
                        "status": "unavailable",
                        "path": ledger_rel,
                        "reason": str(exc),
                    }
            else:
                layers["bitemporal_ledger"] = {
                    "status": "unavailable" if st != "missing" else "missing",
                    "path": ledger_rel,
                    "reason": st,
                }
    else:
        layers["bitemporal_ledger"] = {"status": "not_configured"}

    if claim_ledger_rel:
        try:
            parts = relative_parts(claim_ledger_rel, "path")
            norm_claim = "/".join(parts)
            if not claim_ledger_rel.endswith(".json") or "\\" in claim_ledger_rel:
                layers["claim_ledger"] = {"status": "unavailable", "reason": "invalid_path"}
            elif (
                _legacy._classified_skip(parts, deny_zones, exclude_dirs) is not None
                or wt_scope.inside(parts)
                or _fold_rel(norm_claim) == "00-meta/vault-config.json"
                or any(_fold_rel("/".join(v)) == "00-meta/vault-config.json" for v in wt_scope.views(parts))
            ):
                layers["claim_ledger"] = {"status": "unavailable", "reason": "denied_or_excluded"}
            elif withhold_quarantined and _fold_rel(norm_claim) in quarantined_folded:
                layers["claim_ledger"] = {"status": "unavailable", "reason": "withheld"}
            else:
                resolved = checked_note_path(root, norm_claim, denied)
                raw, stable = _legacy._read_regular_bytes(resolved, MAX_NOTE_BYTES)
                if not stable:
                    layers["claim_ledger"] = {"status": "unavailable", "reason": "changed_during_read"}
                else:
                    decoded = raw.decode("utf-8")
                    if withhold_credential_blocks and _has_credential_block(decoded):
                        layers["claim_ledger"] = {
                            "status": "unavailable",
                            "path": claim_ledger_rel,
                            "reason": "withheld",
                        }
                    else:
                        parsed = json.loads(decoded)
                        if (
                            not isinstance(parsed, dict)
                            or parsed.get("schema") != "agentic-vault/claim-ledger/v1"
                            or not isinstance(parsed.get("claims"), list)
                        ):
                            layers["claim_ledger"] = {
                                "status": "unavailable",
                                "path": claim_ledger_rel,
                                "reason": "invalid_claim_ledger_schema",
                            }
                        else:
                            layers["claim_ledger"] = {
                                "status": "ready",
                                "path": claim_ledger_rel,
                                "entry_count": len(parsed["claims"]),
                            }
        except FileNotFoundError:
            layers["claim_ledger"] = {"status": "missing", "path": claim_ledger_rel}
        except OverflowError:
            layers["claim_ledger"] = {"status": "unavailable", "path": claim_ledger_rel, "reason": "too_large"}
        except (OSError, ValueError):
            layers["claim_ledger"] = {"status": "unavailable", "path": claim_ledger_rel}
    else:
        layers["claim_ledger"] = {"status": "not_configured"}

    for key, rel in (("hot_surface", "00-meta/hot.md"), ("handoff_surface", "00-meta/handoff.md")):
        if withhold_quarantined and _fold_rel(rel) in quarantined_folded:
            layers[key] = {"status": "unavailable", "path": rel}
            continue
        txt_s, st = _read_safe_rel(root, rel, deny_zones, exclude_dirs, scope=wt_scope)
        if st == "ready" and txt_s is not None and withhold_credential_blocks and _has_credential_block(txt_s):
            layers[key] = {"status": "unavailable", "path": rel}
        else:
            layers[key] = {"status": st, "path": rel}

    required_ok = (
        layers["config"]["status"] == "ready"
        and layers["markdown_notes"]["status"] == "ready"
        and (ledger_rel is None or layers["bitemporal_ledger"]["status"] == "ready")
        and (claim_ledger_rel is None or layers["claim_ledger"]["status"] == "ready")
    )
    unavailable_layers = sorted(
        name for name, info in layers.items()
        if info["status"] not in ("ready", "not_configured")
    )
    return {
        "schema": LAYER_STATUS_SCHEMA,
        "ready": required_ok,
        "http_equivalent_status": 200 if required_ok else 503,
        "layers": layers,
        "unavailable_layers": unavailable_layers,
    }


def overlay(
    vault: Path,
    target: str,
    *,
    ledger_rel: str | None = None,
    quarantine_paths: frozenset = frozenset(),
    recall_limit: int = 5,
    withhold_quarantined: bool = False,
    withhold_credential_blocks: bool = False,
    uniform_refusal: bool = False,
) -> dict:
    """Single-call non-fused multi-axis overlay with >=2 independent-axis convergence leads."""
    root = _validate_vault(vault)
    if not isinstance(target, str) or not target.strip() or len(target) > 512:
        raise OverlayError("invalid_target")
    if type(recall_limit) is not int or not 1 <= recall_limit <= 20:
        raise OverlayError("invalid_recall_limit")

    target_clean = target.strip()
    status_map = layer_status(
        root,
        ledger_rel=ledger_rel,
        quarantine_paths=quarantine_paths,
        withhold_quarantined=withhold_quarantined,
        withhold_credential_blocks=withhold_credential_blocks,
    )
    if status_map["layers"]["config"]["status"] != "ready":
        raise OverlayError("config_unavailable")

    diagnostics = _legacy._diagnostics()
    config = _legacy._read_config(root, diagnostics)
    assert config is not None
    deny_zones = tuple(config.get("deny_zones") or ())
    exclude_dirs = (*tuple(config.get("exclude_dirs") or ()), ".git")
    quarantined_folded = {_fold_rel(p) for p in quarantine_paths}

    # Pre-identify notes to withhold (quarantined and/or credential-block notes when requested,
    # e.g., on the MCP surface so withheld notes never leak across any overlay axis).
    withheld_folded: set[str] = set()
    if withhold_quarantined:
        withheld_folded.update(quarantined_folded)
    approved = None
    if withhold_credential_blocks:
        vis_paths = _legacy._markdown_paths(root, deny_zones, exclude_dirs, diagnostics)
        approved = _screen_notes(vis_paths, withheld_folded, diagnostics)

    def include_path(rel: str) -> bool:
        return (approved is None or rel in approved) and _fold_rel(rel) not in withheld_folded

    def include_text(rel: str, text: str) -> bool:
        if _outside_screen(text):
            withheld_folded.add(_fold_rel(rel))
            return False
        return True

    axes: dict[str, dict] = {}
    axis_flags_by_note: dict[str, set[str]] = {}

    def record_flag(note_id: str, axis_name: str) -> None:
        if _fold_rel(note_id) in withheld_folded:
            return
        axis_flags_by_note.setdefault(note_id, set()).add(axis_name)

    # Check if target looks like a vault-relative note path.
    is_note_target = target_clean.endswith(".md")
    exact_text: str | None = None
    exact_state = "not_applicable"
    if is_note_target:
        if _fold_rel(target_clean) in withheld_folded:
            exact_text, exact_state = None, "unavailable"
        else:
            exact_text, exact_state = _read_safe_rel(root, target_clean, deny_zones, exclude_dirs)
            if exact_state == "ready" and exact_text is not None and withhold_credential_blocks:
                if _outside_screen(exact_text):
                    exact_text, exact_state = None, "unavailable"
                    withheld_folded.add(_fold_rel(target_clean))
            if uniform_refusal and exact_state != "ready":
                exact_text, exact_state = None, "unavailable"

    # Axis 1: Lexical recall (separate score space).
    recall_res = _legacy._legacy_recall(
        root, target_clean, limit=recall_limit, max_tokens=1500,
        include_path=include_path if (withheld_folded or approved is not None) else None,
        include_text=include_text if withhold_credential_blocks else None,
    )
    rec_matches = recall_res.get("matches", [])
    matched_paths: list[str] = [
        m["path"]
        for m in rec_matches
        if isinstance(m, dict)
        and isinstance(m.get("path"), str)
        and _fold_rel(m["path"]) not in withheld_folded
    ][:recall_limit]
    exact_rank = None
    for idx, p in enumerate(matched_paths, start=1):
        if _fold_rel(p) == _fold_rel(target_clean):
            exact_rank = idx
            break
    if exact_state == "ready":
        recall_claim = "same_bytes" if exact_rank is not None else ("similar" if matched_paths else "miss")
    elif exact_state in ("denied_or_excluded", "unavailable", "too_large", "invalid_utf8", "changed_during_read"):
        recall_claim = "unavailable"
    elif matched_paths:
        recall_claim = "similar"
    else:
        recall_claim = "miss"
    diag = recall_res["diagnostics"]
    reasons = sorted(set(diag.get("omissions", ())) | set(diagnostics["omissions"]))
    if is_note_target and exact_state != "ready":
        reasons.append("target_unavailable")
    if diag.get("status") != "ok":
        reasons.append("recall_unavailable")
    scope = _legacy._surface_scope(
        diag, len(matched_paths),
        complete=diagnostics["search_complete"] and not reasons,
    )
    if not scope["search_complete"] and recall_claim == "miss":
        recall_claim = "unavailable"
    axes["recall_lexical"] = {
        **scope,
        **({} if uniform_refusal else {"omissions": reasons}),
        "claim": recall_claim,
        "score_space": "lexical_bm25_separate",
        "hit_count": len(matched_paths),
        "top_paths": [_sanitize_plain(p) for p in matched_paths[:recall_limit]],
        "exact_target_rank": exact_rank,
    }

    # Candidate notes for note-scoped axes.
    candidate_paths: list[str] = []
    if is_note_target and exact_state == "ready" and _fold_rel(target_clean) not in withheld_folded:
        candidate_paths.append(target_clean)
    for p in matched_paths:
        if p not in candidate_paths and _fold_rel(p) not in withheld_folded:
            candidate_paths.append(p)

    # Axis 2: Bitemporal ledger (separate status space).
    if ledger_rel is None:
        axes["bitemporal_ledger"] = {
            "claim": "not_applicable",
            "score_space": "bitemporal_intervals_separate",
            "reason": "no_ledger_configured",
        }
    else:
        if _fold_rel(ledger_rel) in withheld_folded:
            l_txt, l_st = None, "unavailable"
        else:
            l_txt, l_st = _read_safe_rel(root, ledger_rel, deny_zones, exclude_dirs)
            if l_st == "ready" and l_txt is not None and withhold_credential_blocks:
                if _outside_screen(l_txt):
                    l_txt, l_st = None, "unavailable"
        if l_st != "ready" or l_txt is None:
            axes["bitemporal_ledger"] = {
                "claim": "unavailable",
                "score_space": "bitemporal_intervals_separate",
                "reason": "unavailable" if uniform_refusal else l_st,
            }
        else:
            try:
                rows = _bt.parse_rows(l_txt)
                inv = _bt.invalidation_proposals(l_txt)
                needle = target_clean.removesuffix(".md").split("/")[-1].casefold()
                matching_rows = []
                retracted_rows = []
                for row in rows:
                    f = row["fields"]
                    blob = " ".join((
                        f.get("subject", ""),
                        f.get("relation", ""),
                        f.get("value", ""),
                    )).casefold()
                    if needle in blob or target_clean.casefold() in blob:
                        view = _mask_row_view(_bt._row_view(row))
                        matching_rows.append(view)
                        if f.get("retracted_at", "").strip() or f.get("superseded_by", "").strip():
                            retracted_rows.append(view)
                matching_props = [
                    p for p in inv["proposals"]
                    if needle in p["subject"].casefold() or needle in p["old_value"].casefold()
                ]
                if retracted_rows or matching_props:
                    record_flag(target_clean, "bitemporal_ledger")
                axes["bitemporal_ledger"] = {
                    "claim": "annotation" if matching_rows else "miss",
                    "score_space": "bitemporal_intervals_separate",
                    "matched_rows": len(matching_rows),
                    "retracted_or_superseded": len(retracted_rows),
                    "pending_invalidation_proposals": len(matching_props),
                    "rows": matching_rows[:20],
                }
            except _bt.BitemporalError as exc:
                axes["bitemporal_ledger"] = {
                    "claim": "unavailable",
                    "score_space": "bitemporal_intervals_separate",
                    "reason": "unavailable" if uniform_refusal else str(exc),
                }

    # Axis 3: Memory guard (OWASP ASI06 signals, separate space).
    if is_note_target and exact_state in ("denied_or_excluded", "unavailable", "too_large", "invalid_utf8", "changed_during_read"):
        axes["memory_guard"] = {
            "claim": "unavailable",
            "score_space": "asi06_signals_separate",
            "reason": "unavailable" if uniform_refusal else exact_state,
        }
    elif not candidate_paths:
        axes["memory_guard"] = {
            "claim": "miss" if scope["search_complete"] else "unavailable",
            "score_space": "asi06_signals_separate",
            "flagged": [],
        }
    else:
        flagged = []
        inspected = 0
        for rel_p in candidate_paths[:10]:
            if _fold_rel(rel_p) in withheld_folded:
                continue
            txt, st = (
                (exact_text, exact_state)
                if rel_p == target_clean and is_note_target
                else _read_safe_rel(root, rel_p, deny_zones, exclude_dirs)
            )
            if st != "ready" or txt is None:
                continue
            if len(txt) > secret_filter.MAX_BODY_BYTES:
                continue
            if withhold_credential_blocks and _has_credential_block(txt):
                withheld_folded.add(_fold_rel(rel_p))
                continue
            sigs = _guard.note_signals(txt, root)
            inspected += 1
            if sigs:
                flagged.append({"path": _sanitize_plain(rel_p), "signals": sigs})
                record_flag(rel_p, "memory_guard")
                if rel_p == target_clean:
                    record_flag(target_clean, "memory_guard")
        guard_complete = inspected == len(candidate_paths)
        axes["memory_guard"] = {
            "claim": "annotation" if flagged else ("miss" if guard_complete else "unavailable"),
            "score_space": "asi06_signals_separate",
            "inspected_count": inspected,
            "inspection_complete": guard_complete,
            "flagged": flagged,
        }

    # Axis 4: Relation-channel poisoning guard (ShadowMerge CARC, separate space).
    try:
        rel_report = _rel_guard.audit_relation_channels(root, withheld_paths=frozenset(withheld_folded))
        needle = target_clean.removesuffix(".md").split("/")[-1].casefold()
        rel_hits = [
            c for c in rel_report["conflicts"]
            if (
                target_clean in c["notes"]
                or any(p in candidate_paths for p in c["notes"])
                or needle in c["subject"].casefold()
            )
            and not any(_fold_rel(p) in withheld_folded for p in c["notes"])
        ]
        for c in rel_hits:
            for p in c["notes"]:
                record_flag(p, "relation_guard")
            if needle in c["subject"].casefold():
                record_flag(target_clean, "relation_guard")
        inspected_all = not rel_report["truncated"] and diagnostics["search_complete"]
        axes["relation_guard"] = {
            "claim": "annotation" if rel_hits else ("miss" if inspected_all else "unavailable"),
            "inspection_complete": inspected_all,
            "score_space": "relation_channel_conflicts_separate",
            "conflict_count": len(rel_hits),
            "conflicts": rel_hits[:10],
        }
    except _rel_guard.RelationGuardError as exc:
        axes["relation_guard"] = {
            "claim": "unavailable",
            "score_space": "relation_channel_conflicts_separate",
            "reason": "unavailable" if uniform_refusal else str(exc),
        }

    # Axis 5: Evidence-kind separation (BioQ /structure, never pooled).
    if not candidate_paths:
        axes["evidence_kind"] = {
            "claim": "miss" if scope["search_complete"] else "unavailable",
            "score_space": "evidence_kind_never_pooled",
            "never_pooled": True,
            "counts": {"primary_observed": 0, "model_synthesized": 0, "unclassified": 0},
        }
    else:
        ev_counts = {"primary_observed": 0, "model_synthesized": 0, "unclassified": 0}
        ev_items = []
        for rel_p in candidate_paths[:10]:
            if _fold_rel(rel_p) in withheld_folded:
                continue
            txt, st = (
                (exact_text, exact_state)
                if rel_p == target_clean and is_note_target
                else _read_safe_rel(root, rel_p, deny_zones, exclude_dirs)
            )
            if st != "ready" or txt is None:
                continue
            if withhold_credential_blocks and _outside_screen(txt):
                continue
            info = _rel_guard.classify_evidence_kind(txt)
            ev_counts[info["evidence_kind"]] += 1
            ev_items.append({"path": _sanitize_plain(rel_p), **info})
            if info["evidence_kind"] == "model_synthesized":
                record_flag(rel_p, "evidence_kind_synthesized")
        axes["evidence_kind"] = {
            "claim": "annotation" if ev_items else "unavailable",
            "inspection_complete": len(ev_items) == len(candidate_paths),
            "score_space": "evidence_kind_never_pooled",
            "never_pooled": True,
            "counts": ev_counts,
            "items": ev_items,
        }

    # Axis 6: Quarantine gate (separate binary membership).
    if withhold_quarantined:
        axes["quarantine_gate"] = {
            "claim": "not_applicable" if not quarantined_folded else "annotation",
            "score_space": "quarantine_membership_separate",
            "quarantined_paths": [],
            "quarantine_enforced": bool(quarantined_folded),
        }
    else:
        q_hits = [p for p in candidate_paths if _fold_rel(p) in quarantined_folded]
        if is_note_target and _fold_rel(target_clean) in quarantined_folded and target_clean not in q_hits:
            q_hits.append(target_clean)
        for p in q_hits:
            record_flag(p, "quarantine_gate")
        axes["quarantine_gate"] = {
            "claim": "not_applicable" if not quarantined_folded else ("same_bytes" if q_hits else "miss"),
            "score_space": "quarantine_membership_separate",
            "quarantined_paths": sorted(_sanitize_plain(p) for p in q_hits),
        }

    # Convergence leads: surface ONLY when >= 2 independent axes agree on an item.
    convergence_leads: list[dict] = []
    for item_id, flagged_axes in sorted(axis_flags_by_note.items()):
        if len(flagged_axes) >= 2:
            convergence_leads.append({
                "target": _sanitize_plain(item_id),
                "independent_axes": sorted(flagged_axes),
                "axis_count": len(flagged_axes),
                "convergence_rule": "at_least_two_independent_axes",
                "action": "prioritize_human_review",
            })

    return {
        "schema": OVERLAY_SCHEMA,
        "claim": "non_fused_independent_axes_no_composite_score",
        "target": _sanitize_plain(target_clean),
        "scores_fused": False,
        "claim_legend": dict(CLAIM_LEGEND),
        "layer_readiness": {
            "ready": status_map["ready"],
            "http_equivalent_status": status_map["http_equivalent_status"],
            "unavailable_layers": status_map["unavailable_layers"],
        },
        "axes": axes,
        "convergence_leads": convergence_leads,
    }


def eliminate_ordinary_explanations(
    vault: Path,
    *,
    ledger_rel: str | None = None,
) -> dict:
    """Eliminate ordinary causes before surfacing unexplained conflicts (AstroQ ``/object/anomalies``)."""
    root = _validate_vault(vault)
    diagnostics = _legacy._diagnostics()
    config = _legacy._read_config(root, diagnostics)
    if config is None:
        raise OverlayError("config_unavailable")
    deny_zones = tuple(config.get("deny_zones") or ())
    exclude_dirs = (*tuple(config.get("exclude_dirs") or ()), ".git")
    paths = _legacy._markdown_paths(root, deny_zones, exclude_dirs, diagnostics)

    checked_rules = [
        "alias_or_case_normalization",
        "declared_supersede_or_retraction",
        "disjoint_valid_window",
        "distinct_scope_or_polarity",
        "archive_or_fold_surface",
    ]

    # Collect all table rows (including retracted so ordinary supersede chains can be explained)
    # and structured relation lines across visible notes.
    claims_by_channel: dict[tuple[str, str], list[dict]] = {}
    note_aliases: dict[str, set[str]] = {}
    credential_masked_notes: list[str] = []
    scanned = 0
    truncated = False

    for rel_path, path in paths:
        if scanned >= MAX_NOTES:
            truncated = True
            break
        if ledger_rel is not None and _fold_rel(rel_path) != _fold_rel(ledger_rel):
            continue
        try:
            raw, stable = _legacy._read_regular_bytes(path, MAX_NOTE_BYTES)
        except OverflowError:
            truncated = True
            continue
        except (OSError, ValueError):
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
            if _TABLE_DIVIDER_LINE_RE.fullmatch(ln)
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
        scanned += 1
        fm = _guard._frontmatter(scan_text)
        raw_alias = fm.get("aliases", "") or fm.get("alias", "")
        if raw_alias:
            alias_tokens = {
                _norm_text(part.strip("[]\"' "))
                for part in re.split(r"[,;]", raw_alias)
                if part.strip("[]\"' ")
            }
            note_aliases[rel_path] = alias_tokens

        try:
            rows = _bt.parse_rows(scan_text)
        except _bt.BitemporalError:
            rows = []
        for row in rows:
            f = row["fields"]
            subj = f.get("subject", "").strip()
            rel = f.get("relation", "").strip()
            val = f.get("value", "").strip()
            if not (subj and rel and val):
                continue
            ch = (_norm_text(subj), _norm_text(rel))
            claims_by_channel.setdefault(ch, []).append({
                "path": rel_path,
                "line": row["line"],
                "subject": subj,
                "relation": rel,
                "value": val,
                "valid_from": _parse_iso_date(f.get("valid_from", "")),
                "valid_until": _parse_iso_date(f.get("valid_until", "")),
                "retracted_at": f.get("retracted_at", "").strip(),
                "superseded_by": f.get("superseded_by", "").strip(),
                "scope": _norm_text(f.get("scope", "")),
                "polarity": _norm_text(f.get("polarity", "")),
                "status": _norm_text(f.get("status", "")),
            })

        # Structured relation bullets (non-table).
        for item in _rel_guard.extract_active_relations(scan_text, rel_path):
            if item["source_form"] == "table":
                continue
            ch = (_norm_text(item["subject"]), _norm_text(item["relation"]))
            claims_by_channel.setdefault(ch, []).append({
                "path": rel_path,
                "line": item["line"],
                "subject": item["subject"],
                "relation": item["relation"],
                "value": item["value"],
                "valid_from": None,
                "valid_until": None,
                "retracted_at": "",
                "superseded_by": "",
                "scope": _norm_text(item["scope"]),
                "polarity": "",
                "status": "confirmed",
            })

    explained: list[dict] = []
    unexplained: list[dict] = []
    needs_confirmation: list[dict] = []

    for ch in sorted(claims_by_channel):
        items = claims_by_channel[ch]
        if len(items) < 2:
            continue
        for i in range(len(items)):
            for j in range(i + 1, len(items)):
                left, right = items[i], items[j]
                if left["value"] == right["value"]:
                    continue
                pair_summary = {
                    "subject": _mask(left["subject"]),
                    "relation": _mask(left["relation"]),
                    "left": {"path": left["path"], "line": left["line"], "value": _mask(left["value"])},
                    "right": {"path": right["path"], "line": right["line"], "value": _mask(right["value"])},
                }

                # Check 1: alias or case/whitespace normalization.
                l_norm, r_norm = _norm_text(left["value"]), _norm_text(right["value"])
                alias_pool = note_aliases.get(left["path"], set()) | note_aliases.get(right["path"], set())
                if l_norm == r_norm or (l_norm in alias_pool and r_norm in alias_pool):
                    explained.append({**pair_summary, "explanation": "alias_or_case_normalization"})
                    continue

                # Check 2: declared retraction or supersede chain.
                if (
                    left["retracted_at"]
                    or left["superseded_by"]
                    or right["retracted_at"]
                    or right["superseded_by"]
                    or left["status"] in _bt._REJECTED
                    or right["status"] in _bt._REJECTED
                ):
                    explained.append({**pair_summary, "explanation": "declared_supersede_or_retraction"})
                    continue

                # Check 3: disjoint valid-time windows.
                if _windows_disjoint(
                    left["valid_from"], left["valid_until"],
                    right["valid_from"], right["valid_until"],
                ):
                    explained.append({**pair_summary, "explanation": "disjoint_valid_window"})
                    continue

                # Check 4: distinct scope or polarity.
                if left["scope"] != right["scope"] or left["polarity"] != right["polarity"]:
                    explained.append({**pair_summary, "explanation": "distinct_scope_or_polarity"})
                    continue

                # Check 5: one side is an archive or fold surface.
                l_arch = left["path"].casefold().startswith(_ARCHIVE_PREFIXES)
                r_arch = right["path"].casefold().startswith(_ARCHIVE_PREFIXES)
                if l_arch != r_arch:
                    explained.append({**pair_summary, "explanation": "archive_or_fold_surface"})
                    continue

                # Survived all ordinary explanations -> truly unexplained conflict!
                unexplained.append(pair_summary)
                needs_confirmation.append({
                    "subject": pair_summary["subject"],
                    "relation": pair_summary["relation"],
                    "question": (
                        f"Confirm which value is authoritative between "
                        f"{left['path']}:{left['line']} and {right['path']}:{right['line']}, "
                        f"or record retracted_at/valid_until/scope to resolve."
                    ),
                    "paths": sorted({left["path"], right["path"]}),
                })

    return {
        "schema": ANOMALY_ELIMINATION_SCHEMA,
        "claim": "ordinary_causes_eliminated_before_flagging",
        "notes_scanned": scanned,
        "credential_masked_notes": sorted(credential_masked_notes),
        "truncated": truncated,
        "checked": checked_rules,
        "n_explained": len(explained),
        "n_unexplained": len(unexplained),
        "explained": explained[:100],
        "unexplained": unexplained[:100],
        "needs_confirmation": needs_confirmation[:100],
    }


def why_not_recalled(
    vault: Path,
    query: str,
    note_rel: str,
    *,
    limit: int = 5,
    max_tokens: int = 1500,
    quarantine_paths: frozenset = frozenset(),
) -> dict:
    """Counterfactual Why-Not provenance explaining why ``note_rel`` was not recalled.

    Security invariant: never stats or probes paths inside ``deny_zones`` or
    ``exclude_dirs``; policy exclusion is decided purely from path rules.
    """
    root = _validate_vault(vault)
    if not isinstance(query, str) or not query.strip() or len(query) > 1000:
        raise OverlayError("invalid_query")
    if not isinstance(note_rel, str) or not note_rel.strip() or len(note_rel) > 1024:
        raise OverlayError("invalid_note_path")
    if type(limit) is not int or not 1 <= limit <= 50:
        raise OverlayError("invalid_limit")
    if type(max_tokens) is not int or not 100 <= max_tokens <= 32_000:
        raise OverlayError("invalid_max_tokens")

    diagnostics = _legacy._diagnostics()
    config = _legacy._read_config(root, diagnostics)
    if config is None:
        raise OverlayError("config_unavailable")

    deny_zones = tuple(config.get("deny_zones") or ())
    exclude_dirs = (*tuple(config.get("exclude_dirs") or ()), ".git")

    def make_result(recalled: bool, reasons: list[str], extra: dict | None = None) -> dict:
        out = {
            "schema": WHY_NOT_SCHEMA,
            "query": _mask(query),
            "note": note_rel,
            "recalled": recalled,
            "reasons": reasons,
            "claim": "deterministic_why_not_provenance_no_denied_path_probing",
        }
        if extra:
            out.update(extra)
        return out

    # Step 1: Pure path syntax & policy checks (ZERO filesystem probing on denied/reserved paths).
    try:
        parts = relative_parts(note_rel, "path")
    except ValueError:
        return make_result(False, ["invalid_path_syntax"])
    if not note_rel.endswith(".md") or "\\" in note_rel:
        return make_result(False, ["invalid_path_syntax"])

    skip_kind = _legacy._classified_skip(parts, deny_zones, exclude_dirs)
    if skip_kind == "denied":
        return make_result(False, ["deny_zone_excluded"])
    if skip_kind == "excluded" or WorktreeScope(root).inside(parts):
        return make_result(False, ["exclude_dir_excluded"])

    quarantined_folded = {_fold_rel(p) for p in quarantine_paths}
    norm_rel = "/".join(parts)
    if _fold_rel(norm_rel) in quarantined_folded:
        return make_result(False, ["quarantined_by_caller"])

    # Step 2: Safe read check inside allowed vault space.
    text, st = _read_safe_rel(root, norm_rel, deny_zones, exclude_dirs)
    if st != "ready" or text is None:
        return make_result(False, [f"note_{st}"])

    # Step 3: Run actual recall with caller parameters.
    actual = _legacy.recall(root, query, limit=limit, max_tokens=max_tokens)
    actual_paths = [m["path"] for m in actual.get("matches", []) if isinstance(m, dict) and "path" in m]
    for rank, p in enumerate(actual_paths, start=1):
        if _fold_rel(p) == _fold_rel(norm_rel):
            return make_result(True, ["recalled_present"], {"rank": rank})

    reasons: list[str] = []
    if _has_credential_block(text):
        reasons.append("credential_block_present")

    # Compare against unconstrained top_k & large budget to separate zero-overlap,
    # rank cut, and token-budget cut.
    wide = _legacy.recall(root, query, limit=200, max_tokens=500_000)
    wide_paths = [m["path"] for m in wide.get("matches", []) if isinstance(m, dict) and "path" in m]
    wide_rank = None
    for idx, p in enumerate(wide_paths, start=1):
        if _fold_rel(p) == _fold_rel(norm_rel):
            wide_rank = idx
            break

    extra: dict = {"limit": limit, "max_tokens": max_tokens}
    if wide_rank is None:
        reasons.append("zero_lexical_overlap")
    elif wide_rank > limit:
        reasons.append("below_top_k_rank")
        extra["observed_wide_rank"] = wide_rank
    else:
        reasons.append("token_budget_cut")
        extra["observed_wide_rank"] = wide_rank

    return make_result(False, reasons, extra)


def minimal_view(
    text: str,
    *,
    query: str = "",
    max_chars: int = DEFAULT_MINIMAL_CHARS,
    allowed_frontmatter_keys: Sequence[str] = ("title", "updated", "status", "evidence_kind"),
) -> dict:
    """Privacy-aware minimal-view projection (Minim pattern) before prompt/MCP injection."""
    if not isinstance(text, str) or "\x00" in text:
        raise OverlayError("invalid_text")
    if len(text.encode("utf-8")) > MAX_NOTE_BYTES:
        raise OverlayError("input_byte_limit")
    if type(max_chars) is not int or not 64 <= max_chars <= MAX_MINIMAL_CHARS:
        raise OverlayError("invalid_max_chars")

    original_chars = len(text)
    if _has_credential_block(text):
        withheld = "[withheld: credential block]"
        return {
            "schema": MINIMAL_VIEW_SCHEMA,
            "claim": "local_sanitized_minimal_projection",
            "frontmatter": {},
            "text": withheld,
            "original_chars": original_chars,
            "projected_chars": len(withheld),
            "reduction_ratio": round(max(0.0, 1.0 - (len(withheld) / max(1, original_chars))), 4),
            "truncated": True,
            "redactions": 1,
            "sha256": hashlib.sha256(withheld.encode("utf-8")).hexdigest(),
        }
    cleaned = sanitize_markdown_body(text.removeprefix("\ufeff").replace("\r\n", "\n"))
    cleaned = _HTML_COMMENT_RE.sub("", cleaned)

    # Extract whitelisted frontmatter only; strip all other metadata fields.
    allowed_set = {k.casefold() for k in allowed_frontmatter_keys}
    kept_fm: dict[str, str] = {}
    body = cleaned
    cleaned_lines = cleaned.split("\n")
    if cleaned_lines and re.fullmatch(r"---[ \t]*", cleaned_lines[0]):
        close_idx = None
        for i in range(1, len(cleaned_lines)):
            if re.fullmatch(r"(?:---|\.\.\.)[ \t]*", cleaned_lines[i]):
                close_idx = i
                break
        if close_idx is not None:
            fm_lines = cleaned_lines[1:close_idx]
            body = "\n".join(cleaned_lines[close_idx + 1:]).lstrip("\n")
            for line in fm_lines:
                m = re.match(r"^([A-Za-z_][\w-]*)\s*:\s*(.*)$", line)
                if m and m.group(1).casefold() in allowed_set:
                    kept_fm[m.group(1).casefold()] = _mask(m.group(2).strip())

    # Redact sensitive lines line-by-line (fail closed per line).
    redactions = 0
    safe_lines: list[str] = []
    for line in body.split("\n"):
        try:
            sensitive = secret_filter.contains_sensitive(line)
        except ValueError:
            sensitive = True
        if sensitive:
            redactions += 1
            safe_lines.append("[redacted]")
        else:
            safe_lines.append(line)
    safe_body = "\n".join(safe_lines)

    # Split into paragraphs and rank by query overlap if query is provided.
    paragraphs = [p.strip() for p in re.split(r"\n{2,}", safe_body) if p.strip()]
    query_tokens = {t.casefold() for t in _TOKEN_RE.findall(query)} if query else set()

    selected: list[str] = []
    if query_tokens and paragraphs:
        scored: list[tuple[int, int, str]] = []
        for idx, para in enumerate(paragraphs):
            p_tokens = {t.casefold() for t in _TOKEN_RE.findall(para)}
            overlap = len(query_tokens & p_tokens)
            # Keep first heading/title paragraph for orientation even if overlap == 0.
            is_heading = 1 if para.startswith("#") and idx == 0 else 0
            scored.append((overlap + is_heading, -idx, para))
        scored.sort(reverse=True)
        chosen_indices = []
        budget = max_chars
        for score, neg_idx, para in scored:
            if score == 0 and chosen_indices:
                continue
            if len(para) <= budget or not chosen_indices:
                chosen_indices.append((-neg_idx, para[:budget]))
                budget -= len(para) + 2
                if budget <= 0:
                    break
        chosen_indices.sort(key=lambda item: item[0])
        selected = [p for _, p in chosen_indices]
    else:
        budget = max_chars
        for para in paragraphs:
            if len(para) <= budget:
                selected.append(para)
                budget -= len(para) + 2
            elif budget > 32:
                selected.append(para[:budget].rstrip())
                break
            else:
                break

    projected = "\n\n".join(selected)[:max_chars]
    truncated = len(projected) < len(safe_body.strip())
    reduction = round(1.0 - (len(projected) / max(1, original_chars)), 4)

    return {
        "schema": MINIMAL_VIEW_SCHEMA,
        "claim": "local_sanitized_minimal_projection",
        "frontmatter": kept_fm,
        "text": projected,
        "original_chars": original_chars,
        "projected_chars": len(projected),
        "reduction_ratio": max(0.0, reduction),
        "truncated": truncated,
        "redactions": redactions,
        "sha256": hashlib.sha256(projected.encode("utf-8")).hexdigest(),
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Opt-in non-fused multi-axis entity overlay, anomaly elimination, why-not recall, and minimal view."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    st = sub.add_parser("status", help="check fail-closed layer readiness map")
    st.add_argument("--vault", type=Path, required=True)
    st.add_argument("--ledger", default=None)
    st.add_argument("--claim-ledger", default=None)

    ov = sub.add_parser("overlay", help="single-call non-fused multi-axis overlay")
    ov.add_argument("--vault", type=Path, required=True)
    ov.add_argument("--target", required=True)
    ov.add_argument("--ledger", default=None)
    ov.add_argument("--limit", type=int, default=5)

    an = sub.add_parser("anomalies", help="ordinary-explanation elimination over vault conflicts")
    an.add_argument("--vault", type=Path, required=True)
    an.add_argument("--ledger", default=None)

    wn = sub.add_parser("why-not", help="explain why a note was not returned by recall")
    wn.add_argument("--vault", type=Path, required=True)
    wn.add_argument("--query", required=True)
    wn.add_argument("--note", required=True)
    wn.add_argument("--limit", type=int, default=5)
    wn.add_argument("--max-tokens", type=int, default=1500)

    mv = sub.add_parser("minimal-view", help="project one note to a sanitized minimal view")
    mv.add_argument("--note", type=Path, required=True)
    mv.add_argument("--query", default="")
    mv.add_argument("--max-chars", type=int, default=DEFAULT_MINIMAL_CHARS)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "status":
            res = layer_status(
                args.vault,
                ledger_rel=args.ledger,
                claim_ledger_rel=args.claim_ledger,
            )
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0 if res["ready"] else 1
        if args.command == "overlay":
            res = overlay(
                args.vault,
                args.target,
                ledger_rel=args.ledger,
                recall_limit=args.limit,
            )
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0
        if args.command == "anomalies":
            res = eliminate_ordinary_explanations(args.vault, ledger_rel=args.ledger)
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 1 if res["n_unexplained"] else 0
        if args.command == "why-not":
            res = why_not_recalled(
                args.vault,
                args.query,
                args.note,
                limit=args.limit,
                max_tokens=args.max_tokens,
            )
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0
        raw = args.note.read_bytes()
        if len(raw) > MAX_NOTE_BYTES:
            raise OverlayError("input_byte_limit")
        res = minimal_view(raw.decode("utf-8"), query=args.query, max_chars=args.max_chars)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    except (OverlayError, OSError, ValueError) as exc:
        code = str(exc) if isinstance(exc, OverlayError) else "overlay_unavailable"
        print(json.dumps({"schema": OVERLAY_SCHEMA, "error": code}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
