#!/usr/bin/env python3
"""Compare real consolidation blockers with bounded exhaustive synthetic cases."""
from __future__ import annotations

import json
import sys
from itertools import combinations
from pathlib import Path

ENGINE = Path(__file__).resolve().parents[1] / "skills" / "agentic-vault" / "scripts"
sys.path.insert(0, str(ENGINE))

import vault_consolidation as consolidation

SCHEMA = "agentic-vault/consolidation-blocking-evaluation/v1"
MODES = ("rare-shingle", "minhash-lsh")


def _fixtures():
    english = (
        "operations archive daily route inspection confirmed "
        "dispatch reports contain loading records delivery conditions driver "
        "notes packaging status weather details and supervisor observations "
        "after each scheduled shift at the depot"
    )
    korean = (
        "출하점검 기록보관 운영절차 운송계획 현장보고 물류센터 출고확인 "
        "적재점검 포장상태 담당자 검토기록 도착확인 인수기록 주간보고 "
        "작업일지 배차기록 교대점검 보관상태 배송완료"
    )
    separate = (
        "The dispatch coordinator posts this reminder after checking the "
        "weekly loading plan and logs the dock assignment for"
    )
    return (
        # Authored truth: same dispatch record, two editorial suffixes; the
        # third note negates it. Shared boilerplate ceases to be a rare key.
        ("en-common", (english + " filed", english + " archived", english + " not"),
         ((0, 1),)),
        ("ko-common", (korean + " 편집본", korean + " 정리본", korean + " 금지"),
         ((0, 1),)),
        ("exact-copy", (english, english, english + " not"), ((0, 1),)),
        ("rare-key", (korean + " 원본", korean + " 사본", "재무 결산 마감"), ((0, 1),)),
        # Similar wording is not sufficient for a duplicate: different docks.
        ("different-entity", (separate + " harbor", separate + " valley"), ()),
        # Same topic and decision, but much lower lexical overlap.
        ("paraphrase", ("archive the agreed delivery plan before leaving",
                       "save our approved shipping schedule at shift end"), ((0, 1),)),
    )


def _pair_paths(rows):
    return {tuple(sorted(row["pair"])) for row in rows}


def _rate(numerator, denominator):
    return numerator / denominator if denominator else None


def _measure(selected, blocked, candidates, truth, reference, reference_blocked):
    if not selected <= reference or not blocked <= reference_blocked:
        raise RuntimeError("blocked/exhaustive scoring disagrees")
    eligible_truth = truth & reference
    false_proposals = selected - truth
    return {
        "pairs_examined": candidates,
        "proposals": len(selected),
        "blocked_pairs": len(blocked),
        "true_duplicate_proposals": len(selected & truth),
        "false_proposals": len(false_proposals),
        "false_proposal_rate": _rate(len(false_proposals), len(selected)),
        "authored_recall": _rate(len(selected & truth), len(truth)),
        "reference_proposal_recall": _rate(len(selected), len(reference)),
        "eligible_duplicate_recall": _rate(len(selected & eligible_truth), len(eligible_truth)),
        "missed_authored_pairs": sorted(truth - selected),
        "missed_eligible_duplicate_pairs": sorted(eligible_truth - selected),
        "missed_reference_proposal_pairs": sorted(reference - selected),
    }


def _benchmark_case(case_id, texts, labels):
    threshold = consolidation.DEFAULT_THRESHOLD
    notes = [{"path": f"{case_id}-{i}.md", "text": entry} for i, entry in enumerate(texts)]
    all_pairs = list(combinations(range(len(notes)), 2))

    def paths(left, right):
        return notes[left]["path"], notes[right]["path"]

    truth = {paths(left, right) for left, right in labels}
    sets = [consolidation.shingles(note["text"]) for note in notes]
    reference, reference_blocked = set(), set()
    for left, right in all_pairs:
        score = consolidation.pair_scores(sets[left], sets[right])
        if score["jaccard"] < threshold:
            continue
        if consolidation._risk_flags(texts[left], texts[right]):
            reference_blocked.add(paths(left, right))
        else:
            reference.add(paths(left, right))

    rows = {"exhaustive": (reference, reference_blocked, len(all_pairs))}
    for mode in MODES:
        observed = consolidation.propose(notes, blocking=mode, threshold=threshold)
        if any(observed[key] for key in (
                "candidates_truncated", "proposals_truncated", "blocked_truncated")):
            raise RuntimeError("fixture exceeded an engine limit")
        rows[mode] = (_pair_paths(observed["proposals"]),
                      _pair_paths(observed["blocked_pairs"]), observed["candidate_pairs"])
    report = {
        "id": case_id,
        "notes": len(notes),
        "authored_duplicate_pairs": len(truth),
        "eligible_duplicate_pairs": len(truth & reference),
        "reference_proposals": len(reference),
        "ineligible_authored_pairs": sorted(truth - reference),
        "methods": {mode: _measure(*row, truth, reference, reference_blocked)
                    for mode, row in rows.items()},
    }
    return report, rows, truth, reference, reference_blocked


def evaluate():
    cases = [_benchmark_case(*fixture) for fixture in _fixtures()]
    all_truth = set().union(*(case[2] for case in cases))
    all_reference = set().union(*(case[3] for case in cases))
    all_blocked = set().union(*(case[4] for case in cases))
    totals = {}
    for mode in ("exhaustive", *MODES):
        rows = [case[1][mode] for case in cases]
        totals[mode] = _measure(
            set().union(*(row[0] for row in rows)), set().union(*(row[1] for row in rows)),
            sum(row[2] for row in rows), all_truth, all_reference, all_blocked)
    return {
        "schema": SCHEMA,
        "scope": "bundled_synthetic_notes_only_no_runtime_change",
        "threshold": consolidation.DEFAULT_THRESHOLD,
        "cases": [case[0] for case in cases],
        "totals": totals,
    }


if __name__ == "__main__":
    print(json.dumps(evaluate(), ensure_ascii=True, indent=2))
