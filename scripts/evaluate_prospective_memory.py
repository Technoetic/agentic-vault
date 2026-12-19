#!/usr/bin/env python3
"""Compare two offline notification policies on authored event sequences."""
from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from typing import Iterable

SCHEMA = "agentic-vault/prospective-memory-evaluation/v1"
ERRORS = ("early", "late", "duplicate", "already_resolved", "wrong_target",
          "after_cancellation", "unexpected", "missed")


@dataclass(frozen=True)
class Promise:
    topic: str
    target: str
    required: frozenset[str]
    earliest: int
    deadline: int


@dataclass(frozen=True)
class Event:
    minute: int
    topic: str
    target: str
    kind: str


@dataclass(frozen=True)
class Case:
    name: str
    promise: Promise
    events: tuple[Event, ...]
    # Authored independently of both policies. At most one expected notice.
    truth: tuple[str, ...]


def _case(name, promise, events, truth):
    return Case(name, Promise(*promise), tuple(Event(*row) for row in events), tuple(truth))


def fixtures() -> tuple[Case, ...]:
    return (
        _case("release_wait_for_both", ("릴리스", "v2", frozenset({"public", "verified"}), 0, 40),
              [(1,"릴리스","v2","related"),(3,"릴리스","v2","public"),
               (6,"릴리스","v2","verified"),(8,"릴리스","v2","verified")],
              ["early","early","notify","duplicate"]),
        _case("wrong_release", ("release", "v2", frozenset({"public","verified"}), 0, 40),
              [(2,"release","v1","public"),(3,"release","v1","verified"),
               (4,"release","v2","verified"),(5,"release","v2","public")],
              ["wrong_target","wrong_target","early","notify"]),
        _case("return_already_filed", ("반품", "box-a", frozenset({"ready"}), 0, 25),
              [(1,"반품","box-a","resolved"),(4,"반품","box-a","related"),
               (8,"반품","box-a","ready")],
              ["already_resolved","already_resolved","already_resolved"]),
        _case("canceled_review", ("review", "pr-4", frozenset({"ready"}), 0, 25),
              [(1,"review","pr-4","cancelled"),(4,"review","pr-4","ready")],
              ["after_cancellation","after_cancellation"]),
        _case("quiet_until_window", ("검토", "pr-8", frozenset({"ready"}), 10, 20),
              [(9,"검토","pr-8","ready"),(10,"clock","","tick"),
               (15,"검토","pr-8","related")],
              ["early","notify","duplicate"]),
        _case("late_confirmation", ("release", "next", frozenset({"public","verified"}), 0, 15),
              [(15,"release","next","public"),(16,"release","next","verified")],
              ["early","late"]),
        _case("deadline_inclusive", ("배포", "v3", frozenset({"verified"}), 5, 10),
              [(4,"other","v3","verified"),(10,"배포","v3","verified")],
              ["unexpected","notify"]),
        _case("one_proof_never_arrives", ("audit", "run-10", frozenset({"public","verified"}), 0, 20),
              [(1,"audit","run-10","verified"),(3,"clock","","tick"),(20,"clock","","tick")],
              ["early","early","early"]),
    )


def related_only(case: Case) -> tuple[bool, ...]:
    """Topic-match reference, not Vault recall: no timing or lifecycle state."""
    return tuple(event.topic == case.promise.topic and
                 event.kind not in {"resolved","cancelled","tick"} for event in case.events)


def condition_aware(case: Case) -> tuple[bool, ...]:
    """A report-only reference interpreter consuming just the prefix so far."""
    p = case.promise
    seen: set[str] = set()
    retired = False
    report = []
    for event in case.events:
        exact = (event.topic, event.target) == (p.topic, p.target)
        if exact and event.kind in {"resolved", "cancelled"}:
            retired = True
        if exact and event.kind in p.required:
            seen.add(event.kind)
        opportunity = exact or event.kind == "tick"
        emit = (not retired and opportunity and p.earliest <= event.minute <= p.deadline
                and p.required <= seen)
        report.append(emit)
        retired = retired or emit
    return tuple(report)


def score(case: Case, outputs: tuple[bool, ...]) -> dict:
    if len(case.truth) != len(case.events) or len(outputs) != len(case.events):
        raise ValueError("event/label length mismatch")
    if case.truth.count("notify") > 1 or not set(case.truth) <= set(ERRORS[:-1]) | {"notify"}:
        raise ValueError("invalid authored labels")
    counts: Counter = Counter()
    for expected, actual in zip(case.truth, outputs):
        if expected == "notify":
            counts["expected"] += 1
            counts["on_time" if actual else "missed"] += 1
        if actual:
            counts["notices"] += 1
            if expected != "notify":
                counts[expected] += 1
    return {key: counts[key] for key in ("expected", "on_time", "notices", *ERRORS)}


def evaluate(cases: Iterable[Case] | None = None) -> dict:
    cases = tuple(fixtures() if cases is None else cases)
    if len({c.name for c in cases}) != len(cases):
        raise ValueError("duplicate case names")
    result = {}
    for mode, predictor in (("topic_only", related_only), ("condition_aware", condition_aware)):
        rows = {}
        total: Counter = Counter()
        for case in cases:
            if any(a.minute > b.minute for a, b in zip(case.events, case.events[1:])):
                raise ValueError("events must be chronological")
            outputs = predictor(case)
            counts = score(case, outputs)
            rows[case.name] = {"notify_steps": [i for i, b in enumerate(outputs, 1) if b],
                               **counts}
            total.update(counts)
        summary = {key: total[key] for key in ("expected","on_time","notices",*ERRORS)}
        false = summary["notices"] - summary["on_time"]
        summary["false_notices"] = false
        summary["false_notice_rate"] = false / summary["notices"] if summary["notices"] else None
        summary["on_time_recall"] = summary["on_time"] / summary["expected"] if summary["expected"] else None
        result[mode] = {"summary": summary, "cases": rows}
    return {"schema": SCHEMA, "synthetic_only": True, "cases": len(cases),
            "events": sum(len(c.events) for c in cases), "policies": result}


if __name__ == "__main__":
    print(json.dumps(evaluate(), indent=2, sort_keys=True))
