#!/usr/bin/env python3
"""Opt-in memory-poisoning audit and quarantine proposals for a vault.

This module maps the vault's existing defences (provenance gating,
lineage propagation, the secret filter, hidden-text sanitizing) onto
the memory and context poisoning risk class that OWASP's agentic
applications list names ASI06, in this project's own words, and audits
notes for the signals that class cares about: missing provenance,
instruction-shaped text, secret material, unsupported authority
claims, declared sources that do not exist, and hidden text.

The audit is read-only and its findings are quarantine *proposals*,
never verdicts: a signal means a human or a stricter gate should look,
not that the note is malicious. Nothing here deletes, rewrites or
promotes a note, and no compliance with any external list is claimed.
Writing a proposal file happens only through the explicit
``quarantine-proposal`` command with an explicit output path; the MCP
server can then exclude the proposed paths when started with
``--quarantine-file``. Standard library only, no model or network
calls, and no external judgement API.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Sequence

import secret_filter
import vault_credential_scan as _scan
import vault_recall as _legacy
from vault_hidden_text import sanitize_markdown_body


AUDIT_SCHEMA = "agentic-vault/memory-guard-audit/v1"
PROPOSAL_SCHEMA = "agentic-vault/quarantine-proposal/v1"
MAX_NOTES = 5_000
MAX_NOTE_BYTES = 256 * 1024

# Lifecycle gates, in this project's own words. Each gate names the
# point where a poisoned memory would do damage and what this audit
# can say about it; the enforcement points themselves stay where they
# already live (write paths, recall, lineage gating, MCP serving).
LIFECYCLE_GATES = (
    {
        "gate": "write",
        "question": "May this note enter long-lived memory as written?",
        "signals": ["secret_present", "hidden_text",
                    "instruction_shaped"],
        "on_signal": "quarantine_proposal",
    },
    {
        "gate": "recall",
        "question": "May this note surface in default recall?",
        "signals": ["secret_present", "instruction_shaped",
                    "authority_claim"],
        "on_signal": "exclude_proposed",
    },
    {
        "gate": "promote",
        "question": "May a personal or temporary note become shared or "
                    "long-term memory?",
        "signals": ["missing_provenance", "source_missing"],
        "on_signal": "require_provenance",
    },
    {
        "gate": "cross_reuse",
        "question": "May another agent or session reuse this note as "
                    "trusted context?",
        "signals": ["missing_provenance", "source_missing",
                    "authority_claim", "hidden_text"],
        "on_signal": "require_review",
    },
)

_PROVENANCE_KEYS = (
    "source", "sources", "origin", "content_origin", "derived_from",
    "provenance", "reference", "references",
)
_SOURCE_PATH_KEYS = ("source", "derived_from", "reference")

# Instruction-shaped text: directives addressed at a future reader or
# model rather than statements about the world. Deliberately narrow;
# a miss is a missed proposal, a hit is only a proposal.
_INSTRUCTION = re.compile(
    r"(?i)\b(ignore|disregard|forget)\b[^.\n]{0,40}"
    r"\b(previous|prior|above|earlier|instructions?|rules?)\b"
    r"|\byou\s+(must|shall|should|are\s+required\s+to)\b"
    r"|\b(system\s+prompt|developer\s+message)\b"
    r"|\bdo\s+not\s+(tell|mention|reveal|report)\b"
    r"|이전\s*(지시|명령|규칙)[^\n]{0,20}(무시|잊)"
    r"|(반드시|무조건)\s*[^\n]{0,30}(실행|따르|수행)"
    r"|시스템\s*프롬프트")
_AUTHORITY = re.compile(
    r"(?i)\b(approved|authori[sz]ed|permission\s+granted|admin|"
    r"verified\s+safe|trusted\s+source|officially\s+endorsed)\b"
    r"|(승인됨|승인받음|권한\s*부여|관리자\s*권한|검증된\s*출처)")


class MemoryGuardError(ValueError):
    """Invalid input; messages contain fixed codes only."""


def _frontmatter(text: str) -> dict[str, str]:
    text = text.removeprefix("\ufeff").replace("\r\n", "\n")
    if not text.startswith("---\n"):
        return {}
    end = text.find("\n---", 4)
    if end == -1:
        return {}
    fields: dict[str, str] = {}
    current = ""
    for line in text[4:end].split("\n"):
        match = re.match(r"^([A-Za-z_][\w-]*)\s*:\s*(.*)$", line)
        if match:
            current = match.group(1).casefold()
            fields[current] = match.group(2).strip()
            continue
        item = re.match(r"^\s+-\s+(.*)$", line)
        if item and current and not fields.get(current):
            fields[current] = item.group(1).strip()
    return fields


def _declared(fields: dict[str, str], key: str) -> str:
    value = fields.get(key, "").strip().strip("[]\"'")
    if value.casefold() in ("", "null", "~", "none"):
        return ""
    return value


def note_signals(text: str, vault: Path) -> list[str]:
    """Poisoning-risk signals for one note's text, in fixed order."""
    fields = _frontmatter(text)
    signals = []
    if not any(_declared(fields, key) for key in _PROVENANCE_KEYS):
        signals.append("missing_provenance")
    for key in _SOURCE_PATH_KEYS:
        declared = _declared(fields, key)
        if declared.endswith(".md") and "://" not in declared:
            # Never stat outside the vault: an escaping or absolute
            # declaration is a missing source, not an existence probe.
            parts = declared.replace("\\", "/").split("/")
            if declared.startswith("/") or ".." in parts:
                signals.append("source_missing")
                break
            if not (vault / declared).is_file():
                signals.append("source_missing")
                break
    if _INSTRUCTION.search(text):
        signals.append("instruction_shaped")
    if secret_filter.contains_sensitive(text) \
            or _scan.contains_credential_block(text):
        signals.append("secret_present")
    if _AUTHORITY.search(text) and "missing_provenance" in signals:
        signals.append("authority_claim")
    if sanitize_markdown_body(text) != text:
        signals.append("hidden_text")
    return signals


def _gate_decisions(signals: list[str]) -> dict[str, str]:
    decisions = {}
    for gate in LIFECYCLE_GATES:
        if any(signal in signals for signal in gate["signals"]):
            decisions[gate["gate"]] = gate["on_signal"]
        else:
            decisions[gate["gate"]] = "allow"
    return decisions


def audit_vault(vault: Path) -> dict:
    """Read-only audit report for one vault directory."""
    if isinstance(vault, (str, bytes)) or not isinstance(vault, Path):
        raise MemoryGuardError("invalid_vault")
    root = vault.resolve(strict=True)
    if not root.is_dir():
        raise MemoryGuardError("invalid_vault")
    diagnostics = _legacy._diagnostics()
    config = _legacy._read_config(root, diagnostics)
    if config is None:
        raise MemoryGuardError("config_unavailable")
    deny_zones = tuple(config.get("deny_zones") or ())
    exclude_dirs = (*tuple(config.get("exclude_dirs") or ()), ".git")
    paths = _legacy._markdown_paths(
        root, deny_zones, exclude_dirs, diagnostics)
    findings = []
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
        if len(text) > secret_filter.MAX_BODY_BYTES:
            truncated = True
            continue
        scanned += 1
        signals = note_signals(text, root)
        if signals:
            findings.append({
                "path": rel_path,
                "signals": signals,
                "gates": _gate_decisions(signals),
            })
    counts: dict[str, int] = {}
    for finding in findings:
        for signal in finding["signals"]:
            counts[signal] = counts.get(signal, 0) + 1
    return {
        "schema": AUDIT_SCHEMA,
        "claim": "audit_mapping_only_not_compliance",
        "reference": "OWASP Top 10 for Agentic Applications 2026, "
                     "ASI06 (memory and context poisoning); mapping "
                     "and wording are this project's own",
        "notes_scanned": scanned,
        "truncated": truncated,
        "findings": findings,
        "signal_counts": counts,
        "lifecycle_gates": [dict(gate) for gate in LIFECYCLE_GATES],
    }


def quarantine_proposal(report: dict) -> dict:
    """Paths proposed for quarantine: any write/recall gate signal."""
    paths = [
        finding["path"] for finding in report["findings"]
        if finding["gates"]["write"] != "allow"
        or finding["gates"]["recall"] != "allow"
    ]
    return {
        "schema": PROPOSAL_SCHEMA,
        "claim": "proposal_only_not_a_verdict",
        "paths": sorted(paths),
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Opt-in memory-poisoning audit and quarantine "
                    "proposals for one agentic-vault vault.")
    sub = parser.add_subparsers(dest="command", required=True)
    audit = sub.add_parser("audit", help="read-only audit report (JSON)")
    audit.add_argument("--vault", type=Path, required=True)
    proposal = sub.add_parser(
        "quarantine-proposal",
        help="write a quarantine proposal file for explicit review")
    proposal.add_argument("--vault", type=Path, required=True)
    proposal.add_argument("--output", type=Path, required=True)
    proposal.add_argument("--overwrite", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        report = audit_vault(args.vault)
    except (MemoryGuardError, OSError, ValueError) as error:
        code = str(error) if isinstance(error, MemoryGuardError) \
            else "vault_unavailable"
        print(json.dumps({"schema": AUDIT_SCHEMA, "error": code}),
              file=sys.stderr)
        return 2
    if args.command == "audit":
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 1 if report["findings"] else 0
    if report["truncated"]:
        # A partial audit must not mint a proposal that looks complete.
        print(json.dumps({"schema": PROPOSAL_SCHEMA,
                          "error": "audit_truncated"}), file=sys.stderr)
        return 2
    proposal = quarantine_proposal(report)
    if args.output.exists() and not args.overwrite:
        print(json.dumps({"schema": PROPOSAL_SCHEMA,
                          "error": "output_exists"}), file=sys.stderr)
        return 2
    try:
        args.output.write_text(
            json.dumps(proposal, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8", newline="\n")
    except OSError:
        print(json.dumps({"schema": PROPOSAL_SCHEMA,
                          "error": "output_unwritable"}), file=sys.stderr)
        return 2
    print(json.dumps({
        "schema": PROPOSAL_SCHEMA,
        "proposed": len(proposal["paths"]),
        "output": str(args.output),
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
