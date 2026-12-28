"""Evaluate review flags on paired, synthetic changes with no external services."""
from __future__ import annotations

import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills" / "agentic-vault" / "scripts"))
import vault_citation_review as review
import vault_claim_ledger as links


QUOTE = "Checked nine queries."
SOURCE = "## Trial\n" + QUOTE
BASE = {"schema": review.INPUT, "claims": [{
    "id": "check", "text": "Nine trial queries were checked.", "scope": "test",
    "citations": [{"source": "notes/trial.md", "span": QUOTE, "role": "direct",
                   "span_sha256": links.span_sha256(QUOTE)}],
}]}


def _variants():
    """Each row has a benign control, a change to review and its expected reason."""
    def claim(**values):
        return {"claims": [{**BASE["claims"][0], **values}], "schema": review.INPUT}

    def cite(**values):
        return claim(citations=[{**BASE["claims"][0]["citations"][0], **values}])

    padded = "Overview\n" + SOURCE
    yield "statement", BASE, (claim(text="Nine trial  queries were checked."), SOURCE), (
        claim(text="Nine production queries were checked."), SOURCE), "claim_changed"
    yield "scope", BASE, (claim(scope=" test "), SOURCE), (claim(scope="live"), SOURCE), "scope_changed"
    yield "role", BASE, (cite(role="direct"), padded), (cite(role="mention"), SOURCE), "role_changed"
    yield "heading", BASE, (BASE, padded), (BASE, SOURCE.replace("Trial", "Production")), "context_changed"
    yield "flank", BASE, (BASE, SOURCE + "\n\nMore notes."), (
        BASE, SOURCE + " Unconfirmed."), "context_changed"
    other = "## Live\n" + QUOTE
    yield "duplicate", BASE, (BASE, SOURCE + "\n" + other), (
        BASE, SOURCE + "\n" + SOURCE), "ambiguous"
    yield "removed_original", BASE, (BASE, other + "\n" + SOURCE), (
        BASE, "## Trial\nPending\n" + other), "context_changed"
    yield "quantity", BASE, (BASE, SOURCE.replace("nine ", "nine  ")), (
        BASE, SOURCE.replace("nine", "two")), "span_not_found"
    pinned = cite(span={"start_line": 2, "end_line": 2})
    moved = cite(span={"start_line": 3, "end_line": 3})
    yield "line", pinned, (moved, padded), (pinned, padded), "line_target_changed"


def _score(cases):
    review_cases = [case for case in cases if case["needs_review"]]
    clean = [case for case in cases if not case["needs_review"]]
    missed = sum(not c["flagged"] for c in review_cases)
    false = sum(c["flagged"] for c in clean)
    wrong = sum(not c["reason_matches"] for c in cases)
    return {"passed": bool(clean and review_cases) and not (missed or false or wrong),
            "missed_review_rate": links._metric(missed, len(review_cases)),
            "false_alert_rate": links._metric(false, len(clean)),
            "unexpected_reasons": wrong}


def evaluate():
    cases = []
    with TemporaryDirectory() as folder:
        root = Path(folder)
        (root / "00-meta").mkdir()
        (root / "00-meta/vault-config.json").write_text(
            json.dumps({"schema_version": 2, "vault_name": "review-example"}), encoding="utf-8")
        doc = root / "notes/trial.md"
        doc.parent.mkdir()
        for name, first, clean, changed, reason in _variants():
            doc.write_text(SOURCE, encoding="utf-8")
            baseline = review.capture(first, root)
            for expected, (ledger, body) in ((False, clean), (True, changed)):
                doc.write_text(body, encoding="utf-8")
                report = review.compare(ledger, root, baseline)
                row = report["claims"][0]
                reasons = sorted(set(row["issues"] + row["citations"][0]["issues"]))
                cases.append({"pair": name, "needs_review": expected,
                              "flagged": not report["ok"], "issues": reasons,
                              "reason_matches": reason in reasons if expected else not reasons})
    return {"schema": "agentic-vault/citation-review-evaluation/v1", "synthetic_only": True,
            "by_edit": {name: _score([c for c in cases if c["pair"] == name])
                        for name in sorted({c["pair"] for c in cases})},
            "cases": cases, **_score(cases)}


if __name__ == "__main__":
    result = evaluate()
    print(json.dumps(result, indent=2, sort_keys=True))
    sys.exit(0 if result["passed"] else 1)
