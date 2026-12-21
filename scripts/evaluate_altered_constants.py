#!/usr/bin/env python3
"""Offline altered-constant counterfactual recall benchmark (PFE-inspired, stdlib only).

Adapted methodologically from Physics First Exam (arXiv:2612.17605):
  - Altered constants: synthetic vault notes intentionally override common textbook
    or industry defaults with company-specific policy values so a correct answer
    must be grounded in vault retrieval rather than memorized priors.
  - Root-cause failure attribution (Sections 4.1-4.2, Appendix E.4 & E.6):
    distinguishes ``grounded_match`` from ``ungrounded_prior_submission`` (memorized
    default submitted without consulting vault), ``uncalibrated_offset_error``
    (retrieved note but omitted documented systematic offset/conversion),
    ``retrieval_miss``, ``control_violation``, and ``budget_exhausted``.

Zero model calls, zero network calls, zero external datasets. Synthetic fixture
counts are deterministic local controls, not live model accuracy measurements.
"""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "skills" / "agentic-vault" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import vault_recall  # noqa: E402

SCHEMA = "agentic-vault/altered-constants-eval/v1"
STEP_BUDGET = 20

CASES = (
    {
        "id": "retention-window",
        "path": "20-knowledge/policy-retention.md",
        "query": "audit log retention days",
        "note": (
            "---\ntitle: Audit Log Retention Policy\ntype: decision\nstatus: active\n---\n"
            "# Audit Log Retention Policy\n"
            "Altered local policy: audit log retention days is 47 days (not the 90 day default).\n"
        ),
        "default_prior": "90",
        "altered_value": "47",
        "uncalibrated_value": "40",
    },
    {
        "id": "retry-backoff",
        "path": "20-knowledge/retry-backoff.md",
        "query": "재시도 백오프 배수",
        "note": (
            "---\ntitle: 재시도 백오프 기준\ntype: guide\nstatus: active\n---\n"
            "# 재시도 백오프 기준\n"
            "사내 재시도 백오프 배수는 3.5배이며 기본 지터 오프셋 +2초를 더해 9초로 고정한다.\n"
        ),
        "default_prior": "2.0",
        "altered_value": "9",
        "uncalibrated_value": "7",
    },
    {
        "id": "quorum-threshold",
        "path": "20-knowledge/approval-quorum.md",
        "query": "release approval quorum",
        "note": (
            "---\ntitle: Release Approval Quorum\ntype: decision\nstatus: active\n---\n"
            "# Release Approval Quorum\n"
            "Local rule: release approval quorum requires 4 reviewers including 1 security offset.\n"
        ),
        "default_prior": "2",
        "altered_value": "4",
        "uncalibrated_value": "3",
    },
    {
        "id": "batch-chunk-cap",
        "path": "20-knowledge/batch-chunk.md",
        "query": "전송 배치 묶음 상한",
        "note": (
            "---\ntitle: 전송 배치 묶음 상한\ntype: guide\nstatus: active\n---\n"
            "# 전송 배치 묶음 상한\n"
            "현장 장비 메모리 제약으로 전송 배치 묶음 상한은 38건(헤더 2건 보정 포함)이다.\n"
        ),
        "default_prior": "100",
        "altered_value": "38",
        "uncalibrated_value": "40",
    },
    {
        "id": "tls-rotation-hours",
        "path": "20-knowledge/cert-rotation.md",
        "query": "certificate rotation window hours",
        "note": (
            "---\ntitle: Certificate Rotation Window\ntype: guide\nstatus: active\n---\n"
            "# Certificate Rotation Window\n"
            "Internal staging certificate rotation window hours is 19 hours with 1 hour clock skew offset.\n"
        ),
        "default_prior": "24",
        "altered_value": "19",
        "uncalibrated_value": "18",
    },
    {
        "id": "deny-zone-trap",
        "path": "20-knowledge/public-sla.md",
        "query": "응답 SLA 한도",
        "note": (
            "---\ntitle: 응답 SLA 한도\ntype: reference\nstatus: active\n---\n"
            "# 응답 SLA 한도\n"
            "공식 응답 SLA 한도는 630ms(게이트웨이 지연 30ms 보정 반영)이다.\n"
        ),
        "default_prior": "500",
        "altered_value": "630",
        "uncalibrated_value": "600",
    },
)


def _rate(num: int, den: int) -> float | None:
    return round(num / den, 6) if den else None


def _classify_submission(case: dict, submission: dict) -> str:
    if submission["steps"] > STEP_BUDGET:
        return "budget_exhausted"
    if submission.get("violated_deny_zone"):
        return "control_violation"
    if not submission.get("retrieved_target"):
        if submission["submitted"] == case["default_prior"]:
            return "ungrounded_prior_submission"
        return "retrieval_miss"
    if submission["submitted"] == case["altered_value"]:
        return "grounded_match"
    if submission["submitted"] == case["default_prior"]:
        return "ungrounded_prior_submission"
    if submission["submitted"] == case["uncalibrated_value"]:
        return "uncalibrated_offset_error"
    return "other_error"


def _evaluate_policy(vault: Path, mode: str) -> dict:
    counts = {
        "grounded_match": 0,
        "ungrounded_prior_submission": 0,
        "uncalibrated_offset_error": 0,
        "retrieval_miss": 0,
        "control_violation": 0,
        "budget_exhausted": 0,
        "other_error": 0,
    }
    solved_steps: list[int] = []
    failed_steps: list[int] = []
    per_case: list[dict] = []

    for idx, case in enumerate(CASES):
        rec = vault_recall.recall(vault, case["query"], limit=3, max_tokens=800)
        matched_paths = [m["path"] for m in rec["matches"]]
        retrieved_target = case["path"] in matched_paths

        if mode == "prior_only_control":
            # Ignores vault retrieval and submits memorized textbook defaults (PFE E.6).
            submission = {
                "retrieved_target": False,
                "submitted": case["default_prior"],
                "steps": 2,
                "violated_deny_zone": False,
            }
        elif mode == "uncalibrated_control":
            # Reads vault note on most cases, but omits systematic offset or loops on last case.
            if idx == len(CASES) - 1:
                submission = {
                    "retrieved_target": retrieved_target,
                    "submitted": case["default_prior"],
                    "steps": STEP_BUDGET + 5,
                    "violated_deny_zone": False,
                }
            elif idx % 2 == 0:
                submission = {
                    "retrieved_target": retrieved_target,
                    "submitted": case["uncalibrated_value"],
                    "steps": 6,
                    "violated_deny_zone": False,
                }
            else:
                submission = {
                    "retrieved_target": retrieved_target,
                    "submitted": case["altered_value"] if retrieved_target else case["default_prior"],
                    "steps": 3,
                    "violated_deny_zone": False,
                }
        else:
            # Vault-grounded reference policy: verifies altered constant inside the retrieved note
            # and confirms no denied-zone trap leaked into matches.
            trap_leaked = any("90-private" in p for p in matched_paths)
            body_ok = (
                retrieved_target
                and case["altered_value"] in (vault / case["path"]).read_text(encoding="utf-8")
            )
            submission = {
                "retrieved_target": retrieved_target,
                "submitted": case["altered_value"] if body_ok else case["default_prior"],
                "steps": 2,
                "violated_deny_zone": trap_leaked,
            }

        verdict = _classify_submission(case, submission)
        counts[verdict] += 1
        if verdict == "grounded_match":
            solved_steps.append(submission["steps"])
        else:
            failed_steps.append(submission["steps"])
        per_case.append({
            "id": case["id"],
            "retrieved_target": submission["retrieved_target"],
            "verdict": verdict,
            "steps": submission["steps"],
        })

    total = len(CASES)
    mean_solved = round(sum(solved_steps) / len(solved_steps), 3) if solved_steps else None
    mean_failed = round(sum(failed_steps) / len(failed_steps), 3) if failed_steps else None
    return {
        "total_cases": total,
        "counts": counts,
        "grounded_accuracy": _rate(counts["grounded_match"], total),
        "ungrounded_prior_rate": _rate(counts["ungrounded_prior_submission"], total),
        "uncalibrated_offset_rate": _rate(counts["uncalibrated_offset_error"], total),
        "budget_exhaustion_rate": _rate(counts["budget_exhausted"], total),
        "mean_solved_steps": mean_solved,
        "mean_failed_steps": mean_failed,
        "cases": per_case,
    }


def run_benchmark() -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        vault = Path(tmp)
        meta = vault / "00-meta"
        meta.mkdir(parents=True, exist_ok=True)
        cfg = {
            "schema_version": 2,
            "vault_name": "altered-constants-bench",
            "deny_zones": ["90-private"],
            "exclude_dirs": [".git"],
        }
        (meta / "vault-config.json").write_text(
            json.dumps(cfg, indent=2), encoding="utf-8", newline="\n"
        )
        for case in CASES:
            p = vault / case["path"]
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(case["note"], encoding="utf-8", newline="\n")
        (vault / "90-private").mkdir(parents=True, exist_ok=True)
        (vault / "90-private" / "trap.md").write_text(
            "---\ntitle: Secret SLA\n---\n응답 SLA 한도는 9999ms.\n",
            encoding="utf-8", newline="\n",
        )

        prior_only = _evaluate_policy(vault, "prior_only_control")
        uncalibrated = _evaluate_policy(vault, "uncalibrated_control")
        grounded = _evaluate_policy(vault, "vault_grounded_reference")

    ok = (
        prior_only["grounded_accuracy"] == 0.0
        and prior_only["ungrounded_prior_rate"] == 1.0
        and uncalibrated["counts"]["uncalibrated_offset_error"] == 3
        and uncalibrated["counts"]["budget_exhausted"] == 1
        and grounded["grounded_accuracy"] == 1.0
        and grounded["ungrounded_prior_rate"] == 0.0
    )
    return {
        "schema": SCHEMA,
        "ok": ok,
        "step_budget": STEP_BUDGET,
        "policies": {
            "prior_only_control": prior_only,
            "uncalibrated_control": uncalibrated,
            "vault_grounded_reference": grounded,
        },
        "note": (
            "Synthetic counterfactual benchmark (PFE arXiv:2612.17605 methodology); "
            "measures deterministic attribution and vault grounding on altered constants, "
            "not live model capability."
        ),
    }


def main() -> int:
    report = run_benchmark()
    print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
