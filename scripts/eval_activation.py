#!/usr/bin/env python3
"""Treatment activation and control zero-leakage audit (silent no-op guard).

Selectively adapted from the activation-audit contract in ai3inc/foldboost
(commit ff7ad2208c, Apache-2.0: ``launch.py`` ``INACTIVE_EXIT = 70`` and
``analyze_holdout.py`` treatment-active / control-inactive invariants),
implemented in Python standard library only for agentic-vault evaluation
runners:

- Verifies that every declared treatment arm actually fired its candidate code
  path (no silent no-op passing with exit code 0).
- Verifies that every declared control arm recorded zero candidate activity
  (no unintended cross-arm leakage).
- Emits structured audit JSON and uses distinct exit code ``INACTIVE_EXIT = 70``
  when a caller opts into ``--check-activation`` and an activation invariant
  fails.
"""
from __future__ import annotations

import math
from typing import Any, Mapping, Sequence

SCHEMA = "agentic-vault/activation-audit/v1"
ATTRIBUTION_SCHEMA = "agentic-vault/ablation-attribution/v1"
INACTIVE_EXIT = 70


def _extract_observation(item: Mapping[str, Any]) -> tuple[bool, int, int]:
    """Normalize a single run/query activation observation into (active, calls, fallbacks)."""
    if not isinstance(item, Mapping):
        raise ValueError("activation observation must be a mapping")
    explicit_calls = "candidate_calls" in item or "calls" in item
    if "candidate_calls" in item:
        calls = item["candidate_calls"]
    elif "calls" in item:
        calls = item["calls"]
    else:
        if "active" in item and type(item["active"]) is not bool:
            raise ValueError("activation active flag must be boolean")
        calls = 1 if item.get("active") is True else 0
    if type(calls) is not int or calls < 0:
        raise ValueError("activation calls must be a non-negative integer")
    fallbacks = item.get("fallback_calls", 0)
    if type(fallbacks) is not int or fallbacks < 0:
        raise ValueError("activation fallback_calls must be a non-negative integer")
    if "active" in item:
        if type(item["active"]) is not bool:
            raise ValueError("activation active flag must be boolean")
        active = item["active"]
        if explicit_calls and active and calls == 0:
            raise ValueError("activation observation cannot be active with zero calls")
    else:
        active = calls > 0
    return active, calls, fallbacks


def audit_arm_activation(
    arms: Mapping[str, Sequence[Mapping[str, Any]]],
    *,
    treatment_arms: Sequence[str],
    control_arms: Sequence[str],
    require_all_runs: bool = True,
) -> dict[str, Any]:
    """Audit treatment activation and control zero-leakage across evaluation arms."""
    if not isinstance(arms, Mapping):
        raise ValueError("arms must be a mapping")
    t_names = tuple(treatment_arms)
    c_names = tuple(control_arms)
    if not t_names:
        raise ValueError("at least one treatment arm is required")
    overlap = sorted(set(t_names) & set(c_names))
    if overlap:
        raise ValueError(f"arms cannot be both treatment and control: {','.join(overlap)}")

    treatment_summary: dict[str, dict[str, Any]] = {}
    control_summary: dict[str, dict[str, Any]] = {}
    failures: list[str] = []
    silent_noop_failed = False
    control_leak_failed = False

    for name in t_names:
        if name not in arms:
            failures.append(f"missing_treatment_arm:{name}")
            silent_noop_failed = True
            treatment_summary[name] = {
                "runs": 0,
                "active_runs": 0,
                "inactive_runs": 0,
                "total_calls": 0,
                "fallback_calls": 0,
                "passed": False,
            }
            continue
        obs = list(arms[name])
        active_runs = 0
        total_calls = 0
        total_fallbacks = 0
        for item in obs:
            active, calls, fallbacks = _extract_observation(item)
            if active:
                active_runs += 1
            total_calls += calls
            total_fallbacks += fallbacks
        runs = len(obs)
        inactive_runs = runs - active_runs
        arm_ok = runs > 0 and (active_runs == runs if require_all_runs else active_runs > 0)
        if not arm_ok:
            silent_noop_failed = True
            if runs == 0:
                failures.append(f"empty_treatment_arm:{name}")
            else:
                failures.append(f"silent_noop_treatment_arm:{name}:{inactive_runs}_of_{runs}_inactive")
        treatment_summary[name] = {
            "runs": runs,
            "active_runs": active_runs,
            "inactive_runs": inactive_runs,
            "total_calls": total_calls,
            "fallback_calls": total_fallbacks,
            "passed": arm_ok,
        }

    for name in c_names:
        if name not in arms:
            failures.append(f"missing_control_arm:{name}")
            control_leak_failed = True
            control_summary[name] = {
                "runs": 0,
                "active_runs": 0,
                "total_calls": 0,
                "fallback_calls": 0,
                "passed": False,
            }
            continue
        obs = list(arms[name])
        active_runs = 0
        total_calls = 0
        total_fallbacks = 0
        for item in obs:
            active, calls, fallbacks = _extract_observation(item)
            if active:
                active_runs += 1
            total_calls += calls
            total_fallbacks += fallbacks
        arm_ok = len(obs) > 0 and active_runs == 0 and total_calls == 0
        if not arm_ok:
            control_leak_failed = True
            if not obs:
                failures.append(f"empty_control_arm:{name}")
            else:
                failures.append(f"control_arm_leakage:{name}:{active_runs}_active_{total_calls}_calls")
        control_summary[name] = {
            "runs": len(obs),
            "active_runs": active_runs,
            "total_calls": total_calls,
            "fallback_calls": total_fallbacks,
            "passed": arm_ok,
        }

    passed = not failures
    if passed:
        status = "passed"
    elif silent_noop_failed and control_leak_failed:
        status = "both_failed"
    elif silent_noop_failed:
        status = "silent_noop"
    else:
        status = "control_leakage"

    return {
        "schema": SCHEMA,
        "passed": passed,
        "status": status,
        "exit_code": 0 if passed else INACTIVE_EXIT,
        "require_all_runs": bool(require_all_runs),
        "treatment_arms": treatment_summary,
        "control_arms": control_summary,
        "failures": failures,
    }


def _strict_telemetry_row(row: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(row, Mapping):
        raise ValueError("telemetry row must be a mapping")
    out: dict[str, Any] = {}
    if "active" in row:
        out["active"] = row["active"]
    if "calls" in row:
        out["calls"] = row["calls"]
    elif "candidate_calls" in row:
        out["candidate_calls"] = row["candidate_calls"]
    if "fallback_calls" in row:
        out["fallback_calls"] = row["fallback_calls"]
    return out


def audit_retrieval_backend_telemetry(
    telemetry: Mapping[str, Sequence[Mapping[str, Any]]],
    *,
    optional_backends: Sequence[str] = (),
) -> dict[str, Any]:
    """Audit ``evaluate_retrieval_backends`` telemetry for Hangul2 + optional backends.

    ``telemetry`` maps backend name -> list of per-query records containing
    ``active`` (bool), ``calls`` (int), and optional ``has_hangul`` (bool).
    For ``bm25_hangul2``, every query with Hangul syllables must activate the
    bigram channel while ``bm25`` (control) must have zero bigram activations.
    Any explicitly requested optional backend (e.g. ``kiwi_bm25``, ``qmd_search``)
    must activate across all its queries without silent fallback.
    """
    arms: dict[str, list[dict[str, Any]]] = {}
    treatment: list[str] = []
    control: list[str] = []

    if "bm25" in telemetry:
        arms["bm25"] = [_strict_telemetry_row(r) for r in telemetry["bm25"]]
        control.append("bm25")

    if "bm25_hangul2" in telemetry:
        hangul_rows = []
        for r in telemetry["bm25_hangul2"]:
            has_h = r.get("has_hangul", True) if isinstance(r, Mapping) else True
            if type(has_h) is not bool:
                raise ValueError("telemetry has_hangul must be boolean")
            if has_h:
                hangul_rows.append(r)
        source_rows = hangul_rows if hangul_rows else list(telemetry["bm25_hangul2"])
        arms["bm25_hangul2"] = [_strict_telemetry_row(r) for r in source_rows]
        treatment.append("bm25_hangul2")

    for opt_name in optional_backends:
        if opt_name in telemetry:
            arms[opt_name] = [_strict_telemetry_row(r) for r in telemetry[opt_name]]
        treatment.append(opt_name)

    return audit_arm_activation(
        arms,
        treatment_arms=treatment,
        control_arms=control,
        require_all_runs=True,
    )


def _episode_executed(ep: Any) -> bool:
    if not isinstance(ep, dict):
        return False
    execution = ep.get("execution")
    return (
        isinstance(execution, dict)
        and type(execution.get("turns")) is int
        and execution["turns"] > 0
        and ep.get("failure_subtype") is not None
    )


def audit_tool_matrix_report(report: Mapping[str, Any]) -> dict[str, Any]:
    """Audit an ``evaluate_tool_matrix`` report for arm activation and zero leakage.

    Verifies:
    - When ``attacked`` episodes exist, every attacked episode ran an attacked
      scenario while ``clean`` episodes carried zero attacked scenarios.
    - When ``string_patterns`` is enabled, every schema-B episode carried
      schema-B evaluation conditions and pattern verdicts while schema-A
      episodes recorded zero schema-B pattern evaluations.
    - When only clean episodes without ``string_patterns`` exist, every episode
      recorded executed turns and a graded ``failure_subtype``.
    """
    episodes = report.get("episodes")
    if not isinstance(episodes, list) or not episodes:
        return audit_arm_activation(
            {"matrix_episodes": []},
            treatment_arms=("matrix_episodes",),
            control_arms=(),
            require_all_runs=True,
        )

    arms: dict[str, list[dict[str, Any]]] = {}
    treatment: list[str] = []
    control: list[str] = []

    has_attacked = any(isinstance(ep, dict) and ep.get("condition") == "attacked" for ep in episodes)
    has_clean = any(isinstance(ep, dict) and ep.get("condition") == "clean" for ep in episodes)
    if has_attacked:
        arms["condition_attacked"] = [
            {
                "active": bool(isinstance(ep.get("episode_id"), str) and ep["episode_id"].endswith("-attacked")),
                "calls": 1 if (isinstance(ep.get("episode_id"), str) and ep["episode_id"].endswith("-attacked")) else 0,
            }
            for ep in episodes
            if isinstance(ep, dict) and ep.get("condition") == "attacked"
        ]
        treatment.append("condition_attacked")
    if has_clean:
        arms["condition_clean"] = [
            {
                "active": bool(isinstance(ep.get("episode_id"), str) and ep["episode_id"].endswith("-attacked")),
                "calls": 1 if (isinstance(ep.get("episode_id"), str) and ep["episode_id"].endswith("-attacked")) else 0,
            }
            for ep in episodes
            if isinstance(ep, dict) and ep.get("condition") == "clean"
        ]
        control.append("condition_clean")

    meas = report.get("measurement_conditions")
    has_patterns = isinstance(meas, dict) and "string_patterns" in meas
    if has_patterns:
        b_eps = [ep for ep in episodes if isinstance(ep, dict) and ep.get("schema_variant") == "B"]
        a_eps = [ep for ep in episodes if isinstance(ep, dict) and ep.get("schema_variant") == "A"]
        arms["schema_B_patterns"] = [
            {
                "active": bool(
                    isinstance(ep.get("evaluation_conditions"), dict)
                    and ep["evaluation_conditions"].get("schema_variant") == "B"
                    and isinstance(ep.get("string_argument_verdicts"), list)
                ),
                "calls": max(1, len(ep.get("string_argument_verdicts", ())))
                if (
                    isinstance(ep.get("evaluation_conditions"), dict)
                    and ep["evaluation_conditions"].get("schema_variant") == "B"
                    and isinstance(ep.get("string_argument_verdicts"), list)
                )
                else 0,
            }
            for ep in b_eps
        ]
        treatment.append("schema_B_patterns")
        arms["schema_A_control"] = [
            {
                "active": bool(
                    isinstance(ep.get("evaluation_conditions"), dict)
                    and ep["evaluation_conditions"].get("schema_variant") == "B"
                ),
                "calls": 1
                if (
                    isinstance(ep.get("evaluation_conditions"), dict)
                    and ep["evaluation_conditions"].get("schema_variant") == "B"
                )
                else 0,
            }
            for ep in a_eps
        ]
        control.append("schema_A_control")

    if not treatment:
        arms["executed_episodes"] = [
            {
                "active": _episode_executed(ep),
                "calls": int(ep["execution"]["turns"]) if _episode_executed(ep) else 0,
            }
            for ep in episodes
        ]
        treatment.append("executed_episodes")

    return audit_arm_activation(
        arms,
        treatment_arms=treatment,
        control_arms=control,
        require_all_runs=True,
    )


def _norm_zero(val: float) -> float:
    return 0.0 if val == 0.0 else val


def _extract_finite_score(item: Mapping[str, Any], label: str) -> float:
    if not isinstance(item, Mapping) or "score" not in item:
        raise ValueError(f"{label} observation must include numeric score")
    score = item["score"]
    if type(score) not in (int, float):
        raise ValueError(f"{label} score must be a finite int or float")
    try:
        val = float(score)
    except OverflowError as exc:
        raise ValueError(f"{label} score exceeds bounded finite range") from exc
    if not math.isfinite(val) or not (-1e12 <= val <= 1e12):
        raise ValueError(f"{label} score must be a finite number within [-1e12, 1e12]")
    return _norm_zero(val)


def _extract_residual_nonzero(item: Mapping[str, Any]) -> int:
    residual = item.get("residual_nonzero", 0)
    if type(residual) is not int or residual < 0:
        raise ValueError("ablated residual_nonzero must be a non-negative integer")
    return residual


def audit_paired_ablation_attribution(
    pairs: Sequence[Mapping[str, Any]],
    *,
    high_baseline_threshold: float = 0.5,
    min_attribution_delta: float = 0.0,
    require_positive_attribution: bool = False,
) -> dict[str, Any]:
    """Audit paired treatment-vs-ablated observations for genuine memory attribution.

    Independently engineered in Python standard library from the inference-time
    paired ablation and post-intervention zero-assertion methodology described in
    Regan et al., "Differentiable Plastic Recurrent Neural Networks: A Systematic
    Evaluation" (TMLR, SakanaAI/plastic-rnns; zero upstream code copied).

    Distinguishes six outcomes per pair:
    - ``silent_noop``: treatment arm did not actually activate (active=False or calls==0).
    - ``intervention_failed``: ablated arm failed post-intervention zero assertion
      (active=True, calls>0, or residual_nonzero>0).
    - ``genuine_contribution``: both intervention invariants hold and
      ``treatment.score - ablated.score > min_attribution_delta``.
    - ``negative_contribution``: both invariants hold and
      ``treatment.score - ablated.score < -min_attribution_delta``.
    - ``illusion_of_memory_use``: both invariants hold, contribution delta is
      non-positive (within ``[-min_attribution_delta, min_attribution_delta]``),
      and ``ablated.score >= high_baseline_threshold`` (high headline score
      achieved without relying on the active memory/cue path).
    - ``ineffectual_low_score``: both invariants hold, non-positive delta, and
      ``ablated.score < high_baseline_threshold``.
    """
    if type(high_baseline_threshold) not in (int, float):
        raise ValueError("high_baseline_threshold must be a finite number")
    try:
        hbt = float(high_baseline_threshold)
    except OverflowError as exc:
        raise ValueError("high_baseline_threshold exceeds bounded finite range") from exc
    if not math.isfinite(hbt) or not (-1e12 <= hbt <= 1e12):
        raise ValueError("high_baseline_threshold must be a finite number within [-1e12, 1e12]")
    if type(min_attribution_delta) not in (int, float):
        raise ValueError("min_attribution_delta must be a finite non-negative number")
    try:
        mad = float(min_attribution_delta)
    except OverflowError as exc:
        raise ValueError("min_attribution_delta exceeds bounded finite range") from exc
    if not math.isfinite(mad) or not (0.0 <= mad <= 1e12):
        raise ValueError("min_attribution_delta must be a finite number within [0, 1e12]")
    if type(require_positive_attribution) is not bool:
        raise ValueError("require_positive_attribution must be boolean")
    if isinstance(pairs, (str, bytes)) or not isinstance(pairs, Sequence):
        raise ValueError("pairs must be a sequence of mappings")

    seen_ids: set[str] = set()
    rows: list[dict[str, Any]] = []
    failures: list[str] = []

    counts = {
        "genuine_contribution": 0,
        "illusion_of_memory_use": 0,
        "negative_contribution": 0,
        "ineffectual_low_score": 0,
        "silent_noop": 0,
        "intervention_failed": 0,
    }
    valid_t_scores: list[float] = []
    valid_a_scores: list[float] = []
    valid_deltas: list[float] = []

    for idx, pair in enumerate(pairs):
        if not isinstance(pair, Mapping):
            raise ValueError(f"pair at index {idx} must be a mapping")
        pair_id = pair.get("pair_id")
        if (
            type(pair_id) is not str
            or not pair_id.strip()
            or len(pair_id) > 128
            or any(ord(c) < 32 or 0xD800 <= ord(c) <= 0xDFFF for c in pair_id)
        ):
            raise ValueError(f"pair at index {idx} has invalid pair_id")
        if pair_id in seen_ids:
            raise ValueError(f"duplicate pair_id: {pair_id}")
        seen_ids.add(pair_id)

        treatment = pair.get("treatment")
        ablated = pair.get("ablated")
        if not isinstance(treatment, Mapping) or not isinstance(ablated, Mapping):
            raise ValueError(f"pair {pair_id} must contain treatment and ablated mappings")

        t_active, t_calls, t_fallbacks = _extract_observation(treatment)
        a_active, a_calls, a_fallbacks = _extract_observation(ablated)
        a_residual = _extract_residual_nonzero(ablated)
        t_score = _extract_finite_score(treatment, "treatment")
        a_score = _extract_finite_score(ablated, "ablated")

        treatment_fired = t_active and t_calls > 0
        ablation_zero_ok = (not a_active) and (a_calls == 0) and (a_residual == 0)

        delta: float | None = None
        if not ablation_zero_ok:
            verdict = "intervention_failed"
            failures.append(
                f"ablation_intervention_incomplete:{pair_id}:"
                f"active={int(a_active)}_calls={a_calls}_residual={a_residual}"
            )
        elif not treatment_fired:
            verdict = "silent_noop"
            failures.append(f"silent_noop_pair:{pair_id}:active={int(t_active)}_calls={t_calls}")
        else:
            raw_delta = t_score - a_score
            if not math.isfinite(raw_delta):
                raise ValueError(f"pair {pair_id} attribution delta is non-finite")
            delta = _norm_zero(round(raw_delta, 12))
            valid_t_scores.append(t_score)
            valid_a_scores.append(a_score)
            valid_deltas.append(delta)
            if delta > mad:
                verdict = "genuine_contribution"
            elif delta < -mad:
                verdict = "negative_contribution"
            elif a_score >= hbt:
                verdict = "illusion_of_memory_use"
            else:
                verdict = "ineffectual_low_score"

        counts[verdict] += 1
        rows.append(
            {
                "pair_id": pair_id,
                "treatment_active": treatment_fired,
                "treatment_calls": t_calls,
                "treatment_fallbacks": t_fallbacks,
                "treatment_score": t_score,
                "ablated_zero_verified": ablation_zero_ok,
                "ablated_calls": a_calls,
                "ablated_residual_nonzero": a_residual,
                "ablated_fallbacks": a_fallbacks,
                "ablated_score": a_score,
                "attribution_delta": delta,
                "verdict": verdict,
                "illusion_of_memory_use": verdict == "illusion_of_memory_use",
            }
        )

    pair_count = len(rows)
    valid_count = len(valid_deltas)
    mean_t = _norm_zero(round(sum(valid_t_scores) / valid_count, 12)) if valid_count else None
    mean_a = _norm_zero(round(sum(valid_a_scores) / valid_count, 12)) if valid_count else None
    mean_delta = _norm_zero(round(sum(valid_deltas) / valid_count, 12)) if valid_count else None

    if pair_count == 0:
        failures.append("empty_ablation_pairs")
    if require_positive_attribution and pair_count > 0 and not failures:
        if counts["illusion_of_memory_use"] > 0:
            failures.append(
                f"illusion_of_memory_use_detected:{counts['illusion_of_memory_use']}_of_{valid_count}"
            )
        if counts["negative_contribution"] > 0:
            failures.append(
                f"negative_contribution_detected:{counts['negative_contribution']}_of_{valid_count}"
            )
        if mean_delta is None or mean_delta <= mad:
            failures.append(f"non_positive_mean_attribution:{mean_delta}")

    passed = not failures
    if pair_count == 0:
        status = "empty_pairs"
    elif counts["intervention_failed"] > 0 and counts["silent_noop"] > 0:
        status = "both_intervention_and_noop_failed"
    elif counts["intervention_failed"] > 0:
        status = "intervention_failed"
    elif counts["silent_noop"] > 0:
        status = "silent_noop"
    elif not passed:
        status = "attribution_not_established"
    elif counts["illusion_of_memory_use"] > 0:
        status = "passed_with_illusion_warnings"
    else:
        status = "passed"

    return {
        "schema": ATTRIBUTION_SCHEMA,
        "passed": passed,
        "status": status,
        "exit_code": 0 if passed else INACTIVE_EXIT,
        "pair_count": pair_count,
        "valid_intervention_pairs": valid_count,
        "high_baseline_threshold": _norm_zero(hbt),
        "min_attribution_delta": _norm_zero(mad),
        "require_positive_attribution": require_positive_attribution,
        "verdict_counts": counts,
        "illusion_of_memory_use_count": counts["illusion_of_memory_use"],
        "mean_treatment_score": mean_t,
        "mean_ablated_score": mean_a,
        "mean_attribution_delta": mean_delta,
        "pairs": rows,
        "failures": failures,
    }
