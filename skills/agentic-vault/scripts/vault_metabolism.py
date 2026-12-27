#!/usr/bin/env python3
"""Opt-in biological memory decay advisor, E-detector drift monitor, and censored-measurement reliability.

Implements three read-only governance tools with zero destructive mutations:

1. **ACT-R / Ebbinghaus Decay-Driven Salience Advisor & Active Alerts
   (FadeMem / Memory as Metabolism / User as Code patterns)**:
   Computes deterministic base-level activation and spaced-reinforcement
   retention relative to an explicit ``--as-of`` date (YYYY-MM-DD), emits
   non-destructive archive/review proposals, and surfaces proactive expiry or
   overdue-review alerts before a user asks. Never deletes or moves notes.
2. **Nonparametric E-Detector Sequential Drift Monitor
   (Shin, Ramdas & Rinaldo 2022)**:
   Computes anytime-valid CUSUM and Shiryaev-Roberts e-detector trajectories
   over an ordered sequence of binary/bounded outcomes against a declared
   baseline success rate ``p0`` and degradation alternative ``p1 < p0``.
3. **Censored-vs-Exact Reliability Assessment
   (BioQ ``/abag_reliability`` & ``/chembl_potency`` patterns)**:
   Classifies lesson/procedure observation histories into ``reliable``,
   ``partial``, or ``unreliable`` with an explicit ``information_value``,
   keeping censored/incomplete/unverified observations strictly separated from
   exact verified counts (never pooling censored bounds as exact rates).

Python 3.10+ standard library only; read-only; no model or network calls.
"""
from __future__ import annotations

import argparse
from datetime import date
import hashlib
import json
import math
import re
import sys
from pathlib import Path
from typing import Sequence

import secret_filter
import vault_memory_guard as _guard
import vault_recall as _legacy


METABOLISM_SCHEMA = "agentic-vault/metabolism-advisory/v1"
DRIFT_SCHEMA = "agentic-vault/e-detector-drift/v1"
RELIABILITY_SCHEMA = "agentic-vault/censored-reliability/v1"

MAX_NOTES = 5_000
MAX_NOTE_BYTES = 256 * 1024
MAX_OUTCOMES = 10_000
DEFAULT_DECAY_EXPONENT = 0.5
DEFAULT_ARCHIVE_ACTIVATION_THRESHOLD = -1.8
DEFAULT_ALERT_HORIZON_DAYS = 7

_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}\Z")
_WIKILINK_RE = re.compile(r"\[\[([^\]|#]+?)(?:#[^\]|]+)?(?:\|[^\]]+)?\]\]")
_PROTECTED_PREFIXES = ("00-meta/",)
_PROTECTED_TAGS = frozenset({
    "pinned", "ssot", "decision", "evergreen", "hot", "canonical", "protected",
})
_CENSORED_STATUSES = frozenset({
    "unknown", "unverified", "timeout", "truncated", "censored", "incomplete", "aborted",
})
_VERIFIED_STATUSES = frozenset({"verified", "confirmed"})
_COMPLETE_STATUS_NOTES = frozenset({"", "ok", "complete", "completed", "verified", "confirmed", "exact"})
_EXACT_OUTCOMES = frozenset({"success", "recurrence", "adverse"})


class MetabolismError(ValueError):
    """Invalid input; messages contain fixed codes only."""


def _canonical(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _mask(text: str) -> str:
    try:
        return "[redacted]" if secret_filter.contains_sensitive(text) else text
    except ValueError:
        return "[redacted]"


def _parse_iso_date(value: object, code: str) -> date:
    if type(value) is not str or not _DATE_RE.fullmatch(value.strip()):
        raise MetabolismError(code)
    try:
        return date.fromisoformat(value.strip())
    except ValueError as exc:
        raise MetabolismError(code) from exc


def _optional_iso_date(raw: str) -> date | None:
    s = raw.strip().strip("\"'")
    if not _DATE_RE.fullmatch(s):
        return None
    try:
        return date.fromisoformat(s)
    except ValueError:
        return None


def _extract_tags(fields: dict[str, str], raw_text: str = "") -> set[str]:
    tags: set[str] = set()
    raw = fields.get("tags", "") or fields.get("tag", "")
    if raw:
        cleaned = raw.strip().strip("[]")
        tags.update(
            tok.strip(" \"'#").casefold()
            for tok in re.split(r"[,;\s]+", cleaned)
            if tok.strip(" \"'#")
        )
    if raw_text:
        lines = raw_text.removeprefix("\ufeff").replace("\r\n", "\n").split("\n")
        if lines and re.fullmatch(r"---[ \t]*", lines[0]):
            in_tags_list = False
            for line in lines[1:]:
                if re.fullmatch(r"(?:---|\.\.\.)[ \t]*", line):
                    break
                if re.match(r"^(?:tags|tag)\s*:\s*$", line, flags=re.IGNORECASE):
                    in_tags_list = True
                    continue
                if in_tags_list:
                    m_item = re.match(r"^[ \t]*-[ \t]+(.+)$", line)
                    if m_item:
                        raw_item = re.sub(r"[ \t]+#.*$", "", m_item.group(1))
                        val = raw_item.strip().strip("\"'#").casefold()
                        if val:
                            tags.add(val)
                        continue
                    if line.strip() == "":
                        continue
                    in_tags_list = False
    return tags


def compute_activation(
    access_ages_days: Sequence[int],
    *,
    decay: float = DEFAULT_DECAY_EXPONENT,
    in_degree: int = 0,
) -> dict:
    """Compute ACT-R base-level activation and Ebbinghaus spaced retention.

    ``B_i = ln(sum_j max(1, t_j)^(-d)) + 0.15 * ln(1 + in_degree)``
    ``R_i = exp(-t_min / stability)`` where ``stability = 14 * (1 + n_reinforcements + 0.5 * in_degree)``.
    """
    if not access_ages_days:
        return {
            "base_level_activation": None,
            "retention_estimate": None,
            "reinforcements": 0,
        }
    ages = [max(1, int(a)) for a in access_ages_days]
    summed = sum(float(age) ** (-float(decay)) for age in ages)
    base_b = math.log(max(summed, 1e-12)) + 0.15 * math.log1p(max(0, int(in_degree)))
    stability_days = 14.0 * (1.0 + len(ages) + 0.5 * max(0, int(in_degree)))
    t_recent = min(ages)
    retention = math.exp(-float(t_recent) / stability_days)
    return {
        "base_level_activation": round(base_b, 6),
        "retention_estimate": round(retention, 6),
        "reinforcements": len(ages),
        "stability_days": round(stability_days, 2),
    }


def advise_vault(
    vault: Path,
    *,
    as_of: str,
    decay: float = DEFAULT_DECAY_EXPONENT,
    archive_threshold: float = DEFAULT_ARCHIVE_ACTIVATION_THRESHOLD,
    alert_horizon_days: int = DEFAULT_ALERT_HORIZON_DAYS,
) -> dict:
    """Read-only decay-driven archive/review advisor and proactive expiry alerts."""
    if isinstance(vault, (str, bytes)) or not isinstance(vault, Path):
        raise MetabolismError("invalid_vault")
    ref_date = _parse_iso_date(as_of, "invalid_as_of")
    if (
        isinstance(decay, bool)
        or not isinstance(decay, (int, float))
        or not math.isfinite(decay)
        or not 0.05 <= float(decay) <= 2.0
    ):
        raise MetabolismError("invalid_decay")
    if (
        isinstance(archive_threshold, bool)
        or not isinstance(archive_threshold, (int, float))
        or not math.isfinite(archive_threshold)
    ):
        raise MetabolismError("invalid_archive_threshold")
    if type(alert_horizon_days) is not int or not 0 <= alert_horizon_days <= 365:
        raise MetabolismError("invalid_alert_horizon_days")

    root = vault.resolve(strict=True)
    if not root.is_dir():
        raise MetabolismError("invalid_vault")

    diagnostics = _legacy._diagnostics()
    config = _legacy._read_config(root, diagnostics)
    if config is None:
        raise MetabolismError("config_unavailable")

    deny_zones = tuple(config.get("deny_zones") or ())
    exclude_dirs = (*tuple(config.get("exclude_dirs") or ()), ".git")
    paths = _legacy._markdown_paths(root, deny_zones, exclude_dirs, diagnostics)

    notes_data: list[dict] = []
    stem_to_paths: dict[str, list[str]] = {}
    in_degree_by_stem: dict[str, int] = {}
    scanned = 0
    truncated = False

    for rel_path, path in paths:
        if scanned >= MAX_NOTES:
            truncated = True
            break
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
        scanned += 1
        stem = Path(rel_path).stem.casefold()
        stem_to_paths.setdefault(stem, []).append(rel_path)
        fields = _guard._frontmatter(text)
        links = {m.group(1).strip().casefold() for m in _WIKILINK_RE.finditer(text)}
        for target_stem in links:
            if target_stem != stem:
                in_degree_by_stem[target_stem] = in_degree_by_stem.get(target_stem, 0) + 1
        notes_data.append({
            "path": rel_path,
            "stem": stem,
            "fields": fields,
            "tags": _extract_tags(fields, text),
        })

    archive_proposals: list[dict] = []
    review_candidates: list[dict] = []
    proactive_alerts: list[dict] = []
    undated_notes: list[str] = []

    for item in notes_data:
        rel_path = item["path"]
        fields = item["fields"]
        tags = item["tags"]
        in_deg = in_degree_by_stem.get(item["stem"], 0)
        protected = (
            rel_path.casefold().startswith(_PROTECTED_PREFIXES)
            or bool(tags & _PROTECTED_TAGS)
            or _guard._declared(fields, "status").casefold() in ("pinned", "evergreen", "active-ssot")
        )

        # Tier 3 Active-Service proactive alerts (User as Code): explicit expiry/review dates.
        for date_key, alert_kind in (
            ("lease_until", "lease_expiring_or_expired"),
            ("expires_at", "note_expiring_or_expired"),
            ("review_by", "scheduled_review_due"),
        ):
            due = _optional_iso_date(fields.get(date_key, ""))
            if due is None:
                continue
            days_remaining = (due - ref_date).days
            if days_remaining <= alert_horizon_days:
                proactive_alerts.append({
                    "path": rel_path,
                    "alert_kind": alert_kind,
                    "field": date_key,
                    "due_date": due.isoformat(),
                    "days_remaining": days_remaining,
                    "severity": "overdue" if days_remaining < 0 else "upcoming",
                })

        # Gather explicit dated touches (created, updated, last_reviewed).
        touch_dates: list[date] = []
        for key in ("created", "updated", "last_reviewed", "reviewed_at"):
            parsed = _optional_iso_date(fields.get(key, ""))
            if parsed is not None and parsed <= ref_date:
                touch_dates.append(parsed)

        if not touch_dates:
            undated_notes.append(rel_path)
            continue

        ages = [max(1, (ref_date - d).days) for d in touch_dates]
        metrics = compute_activation(ages, decay=float(decay), in_degree=in_deg)
        act = metrics["base_level_activation"]
        ret = metrics["retention_estimate"]
        assert act is not None and ret is not None

        if protected:
            if ret < 0.25 and in_deg >= 2:
                proactive_alerts.append({
                    "path": rel_path,
                    "alert_kind": "protected_hub_aging",
                    "days_since_touch": min(ages),
                    "in_degree": in_deg,
                    "retention_estimate": ret,
                    "severity": "advisory",
                })
            continue

        if act < float(archive_threshold) and in_deg == 0:
            archive_proposals.append({
                "path": rel_path,
                "days_since_touch": min(ages),
                "in_degree": in_deg,
                **metrics,
                "proposed_action": "review_for_manual_archive",
                "undo": "no state changed; proposal is read-only",
            })
        elif ret < 0.35:
            review_candidates.append({
                "path": rel_path,
                "days_since_touch": min(ages),
                "in_degree": in_deg,
                **metrics,
                "proposed_action": "spaced_reinforcement_review",
            })

    archive_proposals.sort(key=lambda x: (x["base_level_activation"], x["path"]))
    review_candidates.sort(key=lambda x: (x["retention_estimate"], -x["in_degree"], x["path"]))
    proactive_alerts.sort(key=lambda x: (x.get("days_remaining", 9999), x["path"]))

    report = {
        "schema": METABOLISM_SCHEMA,
        "claim": "read_only_advisory_no_auto_delete",
        "as_of": ref_date.isoformat(),
        "decay_exponent": float(decay),
        "archive_threshold": float(archive_threshold),
        "alert_horizon_days": alert_horizon_days,
        "notes_scanned": scanned,
        "truncated": truncated,
        "undated_count": len(undated_notes),
        "proactive_alerts": proactive_alerts[:128],
        "review_candidates": review_candidates[:128],
        "archive_proposals": archive_proposals[:128],
    }
    report["proposal_sha256"] = hashlib.sha256(_canonical(report)).hexdigest()
    return report


def detect_drift(
    outcomes: Sequence[int | bool],
    *,
    baseline_rate: float = 0.85,
    degraded_rate: float = 0.55,
    alpha: float = 0.05,
) -> dict:
    """Nonparametric sequential E-detector for downward performance drift (Shin et al. 2022).

    ``outcomes`` is an ordered sequence of 1/True (hit/success) and 0/False (miss/failure).
    Tests H0 (success rate >= ``baseline_rate``) vs H1 (degraded success rate ``degraded_rate`` < ``baseline_rate``).
    Under H0, each step's likelihood-ratio e-value satisfies ``E[e_t] <= 1``, so the
    CUSUM e-detector ``M_t = max(1, M_{t-1}) * e_t`` and Shiryaev-Roberts e-detector
    ``R_t = (R_{t-1} + 1) * e_t`` provide anytime-valid change-point alarms at threshold ``1 / alpha``.
    """
    if not isinstance(outcomes, Sequence) or isinstance(outcomes, (str, bytes)):
        raise MetabolismError("invalid_outcomes")
    if len(outcomes) > MAX_OUTCOMES:
        raise MetabolismError("outcomes_limit")
    for name, val in (("baseline_rate", baseline_rate), ("degraded_rate", degraded_rate), ("alpha", alpha)):
        if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
            raise MetabolismError(f"invalid_{name}")
    p0 = float(baseline_rate)
    p1 = float(degraded_rate)
    a = float(alpha)
    if not (0.0 < p1 < p0 < 1.0):
        raise MetabolismError("invalid_rate_order")
    if not (0.0 < a < 1.0):
        raise MetabolismError("invalid_alpha")

    threshold = 1.0 / a
    cusum_e = 0.0
    sr_e = 0.0
    max_cusum = 0.0
    max_sr = 0.0
    cusum_alarm_step: int | None = None
    sr_alarm_step: int | None = None
    hits = 0

    for idx, raw in enumerate(outcomes, start=1):
        if type(raw) is bool:
            x = 1 if raw else 0
        elif type(raw) is int and raw in (0, 1):
            x = raw
        else:
            raise MetabolismError("invalid_outcome_value")
        hits += x
        # Likelihood ratio of H1 (degraded p1) over H0 (baseline p0).
        step_e = (p1 / p0) if x == 1 else ((1.0 - p1) / (1.0 - p0))
        cusum_e = max(1.0, cusum_e) * step_e
        sr_e = (sr_e + 1.0) * step_e
        # Cap floats to avoid overflow on very long degraded streams while preserving alarm state.
        cusum_e = min(cusum_e, 1e12)
        sr_e = min(sr_e, 1e12)
        if cusum_e > max_cusum:
            max_cusum = cusum_e
        if sr_e > max_sr:
            max_sr = sr_e
        if cusum_alarm_step is None and cusum_e >= threshold:
            cusum_alarm_step = idx
        if sr_alarm_step is None and sr_e >= threshold:
            sr_alarm_step = idx

    n = len(outcomes)
    return {
        "schema": DRIFT_SCHEMA,
        "claim": "anytime_valid_e_detector_under_declared_baseline_only",
        "observations": n,
        "observed_success_rate": round(hits / n, 6) if n else None,
        "baseline_rate": p0,
        "degraded_rate": p1,
        "alpha": a,
        "threshold": round(threshold, 6),
        "cusum_alarm": cusum_alarm_step is not None,
        "cusum_alarm_step": cusum_alarm_step,
        "max_cusum_e": round(max_cusum, 6),
        "shiryaev_roberts_alarm": sr_alarm_step is not None,
        "shiryaev_roberts_alarm_step": sr_alarm_step,
        "max_shiryaev_roberts_e": round(max_sr, 6),
    }


def assess_reliability(
    observations: Sequence[dict],
    *,
    min_exact_for_reliable: int = 5,
    max_censored_fraction_for_reliable: float = 0.25,
) -> dict:
    """BioQ ``/abag_reliability`` + ``/chembl_potency`` censored-vs-exact reliability gate.

    Never pools censored, unverified, or incomplete observations into exact
    verified success/failure counts.
    """
    if not isinstance(observations, Sequence) or isinstance(observations, (str, bytes)):
        raise MetabolismError("invalid_observations")
    if len(observations) > MAX_OUTCOMES:
        raise MetabolismError("observations_limit")
    if type(min_exact_for_reliable) is not int or min_exact_for_reliable < 1:
        raise MetabolismError("invalid_min_exact")
    if (
        isinstance(max_censored_fraction_for_reliable, bool)
        or not isinstance(max_censored_fraction_for_reliable, (int, float))
        or not 0.0 <= float(max_censored_fraction_for_reliable) <= 1.0
    ):
        raise MetabolismError("invalid_max_censored_fraction")

    exact_counts = {"success": 0, "recurrence": 0, "adverse": 0}
    censored_count = 0
    censored_reasons: dict[str, int] = {}
    not_applicable_count = 0

    for item in observations:
        if not isinstance(item, dict):
            raise MetabolismError("invalid_observation_item")
        app = str(item.get("applicability", "applicable")).strip().casefold()
        if app == "not_applicable":
            not_applicable_count += 1
            continue
        outcome = str(item.get("outcome", "unknown")).strip().casefold()
        ver = str(item.get("verification_status", "verified")).strip().casefold()
        explicit_censored = bool(item.get("censored", False))
        status_note = str(item.get("status", "")).strip().casefold()

        if (
            explicit_censored
            or outcome not in _EXACT_OUTCOMES
            or ver not in _VERIFIED_STATUSES
            or status_note not in _COMPLETE_STATUS_NOTES
        ):
            censored_count += 1
            if explicit_censored:
                reason = status_note or "explicit_censored"
            elif ver not in _VERIFIED_STATUSES:
                reason = f"verification_{ver or 'empty'}"
            elif status_note not in _COMPLETE_STATUS_NOTES:
                reason = f"status_{status_note}"
            else:
                reason = f"outcome_{outcome or 'empty'}"
            censored_reasons[reason] = censored_reasons.get(reason, 0) + 1
            continue

        exact_counts[outcome] += 1

    exact_total = sum(exact_counts.values())
    applicable_total = exact_total + censored_count
    censored_fraction = (censored_count / applicable_total) if applicable_total else 1.0
    exact_success_rate = (exact_counts["success"] / exact_total) if exact_total else None

    if exact_total == 0:
        verdict = "unreliable"
        info_value = "insufficient"
    elif (
        exact_total >= min_exact_for_reliable
        and censored_fraction <= float(max_censored_fraction_for_reliable)
        and exact_counts["adverse"] == 0
    ):
        verdict = "reliable"
        info_value = "high" if exact_total >= min_exact_for_reliable * 2 else "moderate"
    elif exact_total >= max(2, min_exact_for_reliable // 2) and exact_counts["adverse"] == 0:
        verdict = "partial"
        info_value = "moderate" if censored_fraction <= 0.5 else "low"
    else:
        verdict = "unreliable"
        info_value = "low"

    return {
        "schema": RELIABILITY_SCHEMA,
        "claim": "censored_bounds_never_pooled_with_exact_counts",
        "censored_never_pooled": True,
        "verdict": verdict,
        "information_value": info_value,
        "exact_measurements": {
            "total": exact_total,
            "counts": exact_counts,
            "exact_success_rate": round(exact_success_rate, 6) if exact_success_rate is not None else None,
        },
        "censored_measurements": {
            "total": censored_count,
            "fraction_of_applicable": round(censored_fraction, 6) if applicable_total else None,
            "reasons": dict(sorted(censored_reasons.items())),
        },
        "not_applicable_count": not_applicable_count,
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Opt-in biological decay advisor, E-detector drift monitor, and censored reliability assessment."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    adv = sub.add_parser("advise", help="read-only decay-driven review/archive advisor and expiry alerts")
    adv.add_argument("--vault", type=Path, required=True)
    adv.add_argument("--as-of", required=True, help="reference date YYYY-MM-DD")
    adv.add_argument("--decay", type=float, default=DEFAULT_DECAY_EXPONENT)
    adv.add_argument("--archive-threshold", type=float, default=DEFAULT_ARCHIVE_ACTIVATION_THRESHOLD)
    adv.add_argument("--alert-horizon-days", type=int, default=DEFAULT_ALERT_HORIZON_DAYS)

    dr = sub.add_parser("detect-drift", help="run sequential E-detector on JSON outcomes list")
    dr.add_argument("--outcomes", type=Path, required=True)
    dr.add_argument("--baseline-rate", type=float, default=0.85)
    dr.add_argument("--degraded-rate", type=float, default=0.55)
    dr.add_argument("--alpha", type=float, default=0.05)

    rel = sub.add_parser("assess-reliability", help="assess reliability keeping censored values separate")
    rel.add_argument("--observations", type=Path, required=True)
    rel.add_argument("--min-exact", type=int, default=5)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "advise":
            res = advise_vault(
                args.vault,
                as_of=args.as_of,
                decay=args.decay,
                archive_threshold=args.archive_threshold,
                alert_horizon_days=args.alert_horizon_days,
            )
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0
        if args.command == "detect-drift":
            raw = args.outcomes.read_bytes()
            if len(raw) > MAX_NOTE_BYTES:
                raise MetabolismError("input_too_large")
            data = json.loads(raw.decode("utf-8"))
            seq = data["outcomes"] if isinstance(data, dict) and "outcomes" in data else data
            res = detect_drift(
                seq,
                baseline_rate=args.baseline_rate,
                degraded_rate=args.degraded_rate,
                alpha=args.alpha,
            )
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 1 if (res["cusum_alarm"] or res["shiryaev_roberts_alarm"]) else 0
        raw = args.observations.read_bytes()
        if len(raw) > MAX_NOTE_BYTES:
            raise MetabolismError("input_too_large")
        data = json.loads(raw.decode("utf-8"))
        obs = data["observations"] if isinstance(data, dict) and "observations" in data else data
        res = assess_reliability(obs, min_exact_for_reliable=args.min_exact)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res["verdict"] == "reliable" else 1
    except (MetabolismError, OSError, ValueError) as exc:
        code = str(exc) if isinstance(exc, MetabolismError) else "metabolism_unavailable"
        print(json.dumps({"schema": METABOLISM_SCHEMA, "error": code}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
