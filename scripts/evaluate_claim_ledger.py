#!/usr/bin/env python3
"""Deterministic claim-ledger fixture over an original synthetic vault.

The fixture measures the deterministic citation-link checker in
``vault_claim_ledger``: a clean ledger whose spans and hashes match, and a
flawed ledger carrying one of each link failure (missing citation, missing
span, span not in source, hash mismatch, missing source, path escape and a
deny-zone source). Expected metrics and error codes are frozen below and
compared exactly. "Supported" here means only that a citation link was
deterministically confirmed; no semantic entailment is judged, and no user
vault, model call, network or executor is involved.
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
import vault_claim_ledger as claim_ledger

CONFIG = {"deny_zones": ["90-private"], "exclude_dirs": [".git"]}
NOTES = {
    "notes/gateway.md": "# Gateway\nThe gateway port is 8080.\nThe gateway retries three times.\n",
    "notes/schedule.md": "# Schedule\nThe deploy window is Tuesday.\n",
    "notes/uncited.md": "# Uncited\nNothing cites this note.\n",
    "90-private/secret.md": "# Private\nThe private marker is ZXQW.\n",
}


def _citation(source, span):
    return {"source": source, "span": span,
            "span_sha256": claim_ledger.span_sha256(span)}


CLEAN_LEDGER = {
    "schema": claim_ledger.LEDGER_SCHEMA,
    "claims": [
        {"id": "gateway-port", "text": "The gateway port is 8080.",
         "citations": [_citation("notes/gateway.md", "The gateway port is 8080.")]},
        {"id": "deploy-window", "text": "The deploy window is Tuesday.",
         "citations": [{"source": "notes/schedule.md",
                        "span": {"start_line": 2, "end_line": 2},
                        "span_sha256": claim_ledger.span_sha256(
                            "The deploy window is Tuesday.")}]},
    ],
}

FLAWED_LEDGER = {
    "schema": claim_ledger.LEDGER_SCHEMA,
    "claims": [
        {"id": "ok-claim", "text": "The gateway retries three times.",
         "citations": [_citation("notes/gateway.md",
                                 "The gateway retries three times.")]},
        {"id": "no-citation", "text": "An uncited atomic fact.", "citations": []},
        {"id": "no-span", "text": "A claim citing a source without a span.",
         "citations": [{"source": "notes/gateway.md"}]},
        {"id": "span-absent", "text": "A claim whose span is not in the source.",
         "citations": [_citation("notes/gateway.md",
                                 "The gateway port is 9090.")]},
        {"id": "hash-wrong", "text": "A claim whose span hash does not match.",
         "citations": [{"source": "notes/schedule.md",
                        "span": "The deploy window is Tuesday.",
                        "span_sha256": "0" * 64}]},
        {"id": "source-absent", "text": "A claim citing a missing note.",
         "citations": [_citation("notes/missing.md", "Anything.")]},
        {"id": "escape", "text": "A claim citing outside the vault.",
         "citations": [_citation("../outside.md", "Anything.")]},
        {"id": "denied", "text": "A claim citing a deny-zone note.",
         "citations": [_citation("90-private/secret.md",
                                 "The private marker is ZXQW.")]},
    ],
}

# Eligible sources: gateway, schedule, uncited (the deny-zone note is not
# eligible). Clean ledger cites 2 of 3; flawed ledger validly cites 1 of 3.
SCENARIOS = [
    {
        "id": "clean-ledger",
        "ledger": CLEAN_LEDGER,
        "expected_ok": True,
        "expected_error_codes": [],
        "expected_metrics": {
            "citation_recall": (2, 2),
            "citation_precision": (2, 2),
            "supported_claim_rate": (2, 2),
            "source_coverage": (2, 3),
        },
    },
    {
        "id": "flawed-ledger",
        "ledger": FLAWED_LEDGER,
        "expected_ok": False,
        "expected_error_codes": [
            "denied_source", "missing_citation", "missing_span",
            "missing_span_sha256", "source_missing", "span_not_found",
            "span_sha256_mismatch", "unsafe_source_path",
        ],
        "expected_metrics": {
            "citation_recall": (7, 8),
            "citation_precision": (1, 7),
            "supported_claim_rate": (1, 8),
            "source_coverage": (1, 3),
        },
    },
]


def _make_vault(root: Path) -> Path:
    (root / "00-meta").mkdir(parents=True)
    (root / "00-meta" / "vault-config.json").write_text(
        json.dumps(CONFIG), encoding="utf-8")
    for rel, text in NOTES.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return root


def evaluate() -> dict:
    rows = []
    with tempfile.TemporaryDirectory(prefix="av-claim-ledger-") as tmp:
        vault = _make_vault(Path(tmp))
        for scenario in SCENARIOS:
            report = claim_ledger.check_claim_ledger(scenario["ledger"], vault)
            measured = claim_ledger.measure_claim_ledger(scenario["ledger"], vault)
            error_codes = sorted({finding["code"] for finding in report["errors"]})
            metrics = {
                name: (metric["numerator"], metric["denominator"])
                for name, metric in report["metrics"].items()
            }
            correct = (
                report["ok"] is scenario["expected_ok"]
                and measured["ok"] is scenario["expected_ok"]
                and measured["metrics"] == report["metrics"]
                and error_codes == scenario["expected_error_codes"]
                and metrics == scenario["expected_metrics"]
                and "ZXQW" not in json.dumps(report, ensure_ascii=False)
            )
            rows.append({
                "id": scenario["id"],
                "ok": report["ok"],
                "claim_count": report["claim_count"],
                "citation_count": report["citation_count"],
                "valid_citation_count": report["valid_citation_count"],
                "supported_claim_count": report["supported_claim_count"],
                "eligible_source_count": report["eligible_source_count"],
                "metrics": report["metrics"],
                "error_codes": error_codes,
                "correct": correct,
            })
    fixture_body = {"config": CONFIG, "notes": NOTES,
                    "ledgers": [scenario["ledger"] for scenario in SCENARIOS]}
    report = {
        "schema": "agentic-vault/claim-ledger-evaluation/v1",
        "synthetic": True,
        "scenarios": rows,
        "fixture_sha256": hashlib.sha256(
            json.dumps(fixture_body, ensure_ascii=False, sort_keys=True)
            .encode("utf-8")).hexdigest(),
        "note": ("supported means a citation link was deterministically "
                 "confirmed; semantic entailment is not judged"),
    }
    report["passed"] = all(row["correct"] for row in rows)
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
