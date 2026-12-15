#!/usr/bin/env python3
"""Deterministic abstention-gate fixture over synthetic vaults (stdlib only).

The opt-in recall abstention gate (abstain_margin / abstain_floor) is run
against labelled synthetic cases in five subsets: answerable, unanswerable,
knowledge update, temporal order and conflict. Labels are never passed to
the retriever; the gate sees only the query and the vault. No user vault,
model call, network or executor is involved. The gate-off control runs the
same cases with no thresholds and never abstains, so the report shows what
the gate changes and what it costs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills/agentic-vault/scripts"))
from vault_recall import recall

MARGIN = 0.15
FLOOR = 20.0
CONFIG = {"deny_zones": [], "exclude_dirs": []}


def _note(title, body, extra=""):
    return f"---\ntitle: {title}\n{extra}---\n# {title}\n{body}\n"


# Each case: subset, query, notes {path: text}, expected decision, and the
# expected top path when the gate answers. Expectations are the fixture
# labels; the retriever never sees them.
CASES = [
    {
        "id": "answerable-clear",
        "subset": "answerable",
        "query": "deploy window tuesday",
        "notes": {
            "notes/deploy.md": _note("Deploy window Tuesday",
                                     "The deploy window is Tuesday morning. "
                                     "The deploy window Tuesday checklist is signed."),
            "notes/lunch.md": _note("Lunch menu", "The cafeteria serves soup on Tuesday."),
            "notes/retro.md": _note("Retro notes", "We talked about the window light in the office."),
        },
        "expected": "answer",
        "expected_top": "notes/deploy.md",
    },
    {
        "id": "answerable-single",
        "subset": "answerable",
        "query": "quorum threshold",
        "notes": {
            "notes/quorum.md": _note("Quorum threshold",
                                     "The quorum threshold is three of five signers."),
            "notes/other.md": _note("Other", "Nothing about signing here."),
        },
        "expected": "answer",
        "expected_top": "notes/quorum.md",
    },
    {
        "id": "unanswerable-weak",
        "subset": "unanswerable",
        "query": "budget approval limit",
        "notes": {
            "notes/a.md": _note("Meeting a", "Someone mentioned a budget once."),
            "notes/b.md": _note("Meeting b", "Approval came up in passing."),
            "notes/c.md": _note("Meeting c", "There is a limit somewhere."),
        },
        "expected": "abstain",
        "expected_top": None,
    },
    {
        "id": "unanswerable-absent",
        "subset": "unanswerable",
        "query": "submarine periscope depth",
        "notes": {
            "notes/a.md": _note("Meeting a", "Someone mentioned a budget once."),
        },
        "expected": "abstain",
        "expected_top": None,
    },
    {
        "id": "knowledge-update",
        "subset": "knowledge_update",
        "query": "release train cadence",
        "as_of": "2026-06-01",
        "notes": {
            "notes/cadence-old.md": _note(
                "Release train cadence",
                "The release train cadence is weekly. The release train cadence note is old.",
                "valid_from: 2025-01-01\nsuperseded_by: [[cadence-new]]\n"),
            "notes/cadence-new.md": _note(
                "Release train cadence",
                "The release train cadence is monthly. The release train cadence note is current.",
                "valid_from: 2026-01-01\n"),
        },
        "expected": "answer",
        "expected_top": "notes/cadence-new.md",
    },
    {
        "id": "temporal-order",
        "subset": "temporal_order",
        "query": "검수 이후 배포",
        "notes": {
            "notes/order.md": _note("순서", "검수 이후 배포 순서로 진행한다. 검수 이후 배포가 원칙이다."),
            "notes/other.md": _note("기타", "배포와 검수라는 단어가 따로 있다."),
        },
        "expected": "answer",
        "expected_top": "notes/order.md",
    },
    {
        "id": "conflict-equal",
        "subset": "conflict",
        "query": "server port number",
        "notes": {
            "notes/port-a.md": _note("Server port number",
                                     "The server port number is 8080 for the gateway."),
            "notes/port-b.md": _note("Server port number",
                                     "The server port number is 9090 for the gateway."),
        },
        "expected": "abstain",
        "expected_top": None,
    },
]


def _run_case(case, *, gate: bool) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        vault = Path(tmp)
        (vault / "00-meta").mkdir()
        (vault / "00-meta" / "vault-config.json").write_text(
            json.dumps(CONFIG), encoding="utf-8")
        for rel, text in case["notes"].items():
            path = vault / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        options = {"abstain_margin": MARGIN, "abstain_floor": FLOOR} if gate else {}
        result = recall(vault, case["query"], limit=5, max_tokens=1500,
                        as_of=case.get("as_of"), **options)
    diagnostics = result["diagnostics"]
    gate_report = diagnostics.get("abstention_gate") or {}
    decision = gate_report.get("decision", "answer")
    top = result["matches"][0]["path"] if result["matches"] else None
    return {
        "id": case["id"],
        "subset": case["subset"],
        "expected": case["expected"],
        "decision": decision,
        "reason": gate_report.get("reason"),
        "margin": gate_report.get("margin"),
        "top_score": gate_report.get("top_score"),
        "top": top,
        "expected_top": case["expected_top"],
        "correct": decision == case["expected"]
                   and (case["expected"] == "abstain" or top == case["expected_top"]),
    }


def evaluate() -> dict:
    gated = [_run_case(case, gate=True) for case in CASES]
    control = [_run_case(case, gate=False) for case in CASES]
    answered = [row for row in gated if row["decision"] == "answer"]
    abstained = [row for row in gated if row["decision"] == "abstain"]
    expected_abstain = [row for row in gated if row["expected"] == "abstain"]
    subsets = {}
    for row in gated:
        entry = subsets.setdefault(row["subset"], {"cases": 0, "correct": 0})
        entry["cases"] += 1
        entry["correct"] += int(row["correct"])
    report = {
        "schema": "agentic-vault/abstention-gate-evaluation/v1",
        "synthetic": True,
        "thresholds": {"abstain_margin": MARGIN, "abstain_floor": FLOOR, "signal": "lexical"},
        "cases": gated,
        "subsets": subsets,
        "coverage": round(len(answered) / len(gated), 6),
        "selective_accuracy": (
            round(sum(row["correct"] for row in answered) / len(answered), 6) if answered else None),
        "abstention_recall": (
            round(sum(row["decision"] == "abstain" for row in expected_abstain)
                  / len(expected_abstain), 6) if expected_abstain else None),
        "control_gate_off": {
            "answered": sum(row["decision"] == "answer" for row in control),
            "correct": sum(row["correct"] for row in control),
        },
        "fixture_sha256": hashlib.sha256(
            json.dumps(CASES, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest(),
    }
    report["passed"] = all(row["correct"] for row in gated)
    return report


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--format", choices=("json",), default="json")
    parser.parse_args(argv)
    report = evaluate()
    print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
