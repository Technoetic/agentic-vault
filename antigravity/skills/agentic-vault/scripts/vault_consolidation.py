#!/usr/bin/env python3
"""Opt-in dedup-first consolidation proposals (dry-run only).

Sleep-phase consolidation research reports that removing near-duplicates
dominates summarisation as the mechanism that keeps a memory store
small, and merge-accountability work points out that shipped memory
systems hardcode merge thresholds without publishing a false-merge
rate. This module is the pattern reimplemented in this project's
constraints: standard library only, no model or network calls, and no
apply path at all. It reads a vault, blocks candidate pairs through a
rare-shingle inverted index (MinHash/LSH banding is included as the
large-store option), re-verifies every candidate pair with exact
Jaccard and containment over word shingles, and emits a hash-bound
proposal JSON. A proposal names a representative candidate, the pair
scores, a bounded diff preview, and the merge-accountability fields:
the measured false-merge rate at the chosen threshold, the decision
record a human must fill in, the undo shape, and how the threshold
was derived from an explicit error budget. Nothing is merged, moved,
deleted or rewritten; applying a proposal is a separate, explicit,
human-reviewed act outside this module.
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import re
import sys
import unicodedata
from pathlib import Path
from typing import Sequence

import vault_recall as _legacy
from vault_evidence import EvidenceError, decode, stable_read
from vault_healthcheck import HealthcheckError
from vault_impact import policy
from vault_memory import MAX_JSON_BYTES
import vault_consolidation_review as _review
from vault_hidden_text import sanitize_markdown_body
from vault_mcp_server import _clean_text


PROPOSAL_SCHEMA = "agentic-vault/consolidation-proposal/v1"
EVALUATION_SCHEMA = "agentic-vault/consolidation-evaluation/v1"
MAX_NOTES = 5_000
MAX_NOTE_BYTES = 256 * 1024
MAX_PAIRS = 2_000
MAX_CANDIDATE_PAIRS = 200_000
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_SIGNATURE_SHINGLES = 2_000
_MASK_CACHE: dict[str, str] = {}
_ANTONYMS = (("활성", "비활성"), ("허용", "거부"), ("승인", "기각"))
DEFAULT_THRESHOLD = 0.8
DEFAULT_ERROR_BUDGET = 0.01
SHINGLE_SIZE = 3
# A shingle is a blocking key only while it stays rare; common shingles
# would pair the whole vault with itself.
RARE_DF_FLOOR = 2
RARE_DF_FRACTION = 0.02
MINHASH_PERMUTATIONS = 64
LSH_BANDS = 16

_TOKEN = re.compile(r"[0-9a-z]+|[가-힣]+", re.IGNORECASE)
_NEGATION = frozenset((
    "not", "no", "never", "none", "without", "false", "아니", "없",
    "금지", "불가", "않", "안", "못", "cannot", "can't",
))
_NUMBER = re.compile(r"\d+(?:[.,]\d+)?")


class ConsolidationError(ValueError):
    """Invalid input; messages contain fixed codes only."""


def tokens(text: str) -> list[str]:
    """Case-folded word tokens; Hangul runs also yield syllable bigrams."""
    normalized = unicodedata.normalize("NFC", text).casefold()
    out: list[str] = []
    for match in _TOKEN.finditer(normalized):
        word = match.group(0)
        out.append(word)
        if len(word) > 2 and "가" <= word[0] <= "힣":
            out.extend(word[i:i + 2] for i in range(len(word) - 1))
    return out


def shingles(text: str) -> frozenset:
    """Word 3-shingles, falling back to tokens for very short notes."""
    words = tokens(text)
    if len(words) < SHINGLE_SIZE:
        return frozenset(words)
    return frozenset(
        " ".join(words[i:i + SHINGLE_SIZE])
        for i in range(len(words) - SHINGLE_SIZE + 1))


def _minhash(shingle_set: frozenset) -> tuple:
    """Deterministic MinHash signature (pattern reimplementation).

    datasketch is MIT but pulls numpy/scipy, so the estimator is
    rebuilt on hashlib: each permutation is a salted SHA-256 prefix.
    """
    if not shingle_set:
        return tuple([2 ** 64 - 1] * MINHASH_PERMUTATIONS)
    # Bound signature cost: a deterministic sorted sample stands in
    # for very large shingle sets; exact Jaccard still decides.
    if len(shingle_set) > MAX_SIGNATURE_SHINGLES:
        shingle_set = frozenset(
            sorted(shingle_set)[:MAX_SIGNATURE_SHINGLES])
    signature = []
    for salt in range(MINHASH_PERMUTATIONS):
        best = min(
            int.from_bytes(
                hashlib.sha256(
                    salt.to_bytes(2, "little")
                    + shingle.encode("utf-8")).digest()[:8], "little")
            for shingle in shingle_set)
        signature.append(best)
    return tuple(signature)


def _lsh_candidate_pairs(signatures: list[tuple]) -> set:
    """Pairs sharing at least one LSH band of their MinHash signature."""
    rows = MINHASH_PERMUTATIONS // LSH_BANDS
    pairs: set = set()
    for band in range(LSH_BANDS):
        buckets: dict = {}
        for index, signature in enumerate(signatures):
            key = signature[band * rows:(band + 1) * rows]
            buckets.setdefault(key, []).append(index)
        for members in buckets.values():
            for i, left in enumerate(members):
                for right in members[i + 1:]:
                    if len(pairs) >= MAX_CANDIDATE_PAIRS:
                        break
                    pairs.add((left, right))
    return pairs


def _blocking_pairs(shingle_sets: list[frozenset]) -> set:
    """Candidate pairs from the rare-shingle inverted index."""
    count = len(shingle_sets)
    rare_cap = max(RARE_DF_FLOOR, int(count * RARE_DF_FRACTION))
    index: dict = {}
    for position, shingle_set in enumerate(shingle_sets):
        for shingle in shingle_set:
            index.setdefault(shingle, []).append(position)
    pairs: set = set()
    for members in index.values():
        if len(members) > rare_cap:
            continue
        for i, left in enumerate(members):
            for right in members[i + 1:]:
                pairs.add((left, right))
    return pairs


def pair_scores(left: frozenset, right: frozenset) -> dict:
    """Exact Jaccard and containment; the only scores that decide."""
    if not left or not right:
        return {"jaccard": 0.0, "containment": 0.0}
    shared = len(left & right)
    return {
        "jaccard": shared / len(left | right),
        "containment": shared / min(len(left), len(right)),
    }


def _risk_flags(left_text: str, right_text: str) -> list[str]:
    """Differences a merge must not silently absorb."""
    flags = []
    left_tokens, right_tokens = set(tokens(left_text)), set(tokens(right_text))
    stems = ("않", "아니", "없", "금지", "불가")
    def negated(token_set):
        return bool(token_set & _NEGATION) or any(
            stem in token for token in token_set for stem in stems)
    if negated(left_tokens) != negated(right_tokens):
        flags.append("negation_differs")
    for positive, negative in _ANTONYMS:
        def has(token_set, word):
            return any(word in token for token in token_set)
        if has(left_tokens, positive) != has(right_tokens, positive) \
                or has(left_tokens, negative) != has(right_tokens,
                                                      negative):
            flags.append("antonym_differs")
            break
    if sorted(_NUMBER.findall(left_text)) != sorted(
            _NUMBER.findall(right_text)):
        flags.append("numbers_differ")
    return flags


def _diff_preview(left_text: str, right_text: str,
                  left_name: str, right_name: str) -> list[str]:
    # The preview leaves the process in proposal JSON, so it passes
    # the same secret masking as the MCP surface.
    left_text = _MASK_CACHE.setdefault(
        left_text, _clean_text(left_text, markdown=True)[0])
    right_text = _MASK_CACHE.setdefault(
        right_text, _clean_text(right_text, markdown=True)[0])
    diff = difflib.unified_diff(
        left_text.splitlines(), right_text.splitlines(),
        fromfile=left_name, tofile=right_name, lineterm="", n=1)
    return [line[:200] for line in list(diff)[:24]]


def _canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def propose(notes: list[dict], *, threshold: float = DEFAULT_THRESHOLD,
            error_budget: float = DEFAULT_ERROR_BUDGET,
            blocking: str = "rare-shingle", bindings: dict | None = None,
            candidate_graph: bool = False) -> dict:
    """Hash-bound dry-run merge proposals for [{path, text}] notes.

    Every proposed pair passed exact Jaccard >= threshold after
    blocking; blocking only proposes candidates, it never decides.
    Pairs whose negation or numbers differ are reported separately as
    blocked, never proposed, however similar they are.
    """
    if not 0.0 < threshold <= 1.0:
        raise ConsolidationError("invalid_threshold")
    if not 0.0 <= error_budget < 1.0:
        raise ConsolidationError("invalid_error_budget")
    if blocking not in ("rare-shingle", "minhash-lsh"):
        raise ConsolidationError("invalid_blocking")
    if type(candidate_graph) is not bool:
        raise ConsolidationError("invalid_candidate_graph")
    checks = {}
    outcomes = {}
    try:
        if bindings is not None or candidate_graph:
            indices = _review.note_index(notes)
        if bindings is not None:
            checks, binding_report = _review.check_bindings(notes, indices, bindings)
    except (EvidenceError, KeyError, TypeError, ValueError, OverflowError, RecursionError):
        raise ConsolidationError("invalid_bindings") from None
    shingle_sets = [shingles(note["text"]) for note in notes]
    if blocking == "minhash-lsh":
        candidates = _lsh_candidate_pairs(
            [_minhash(item) for item in shingle_sets])
    else:
        candidates = _blocking_pairs(shingle_sets)
    # Exact-duplicate groups are always candidates, even when every
    # shingle is too frequent for rare-shingle blocking.
    by_text: dict = {}
    for position, note in enumerate(notes):
        by_text.setdefault(note["text"], []).append(position)
    for group in by_text.values():
        for i, left in enumerate(group):
            for right in group[i + 1:]:
                candidates.add((left, right))
    candidates_truncated = len(candidates) > MAX_CANDIDATE_PAIRS
    if candidates_truncated:
        candidates = set(sorted(candidates)[:MAX_CANDIDATE_PAIRS])
    proposals, blocked = [], []
    blocked_truncated = False
    proposals_truncated = False
    for left, right in sorted(candidates):
        scores = pair_scores(shingle_sets[left], shingle_sets[right])
        if scores["jaccard"] < threshold:
            if candidate_graph:
                outcomes[left, right] = "below_threshold"
            continue
        flags = _risk_flags(notes[left]["text"], notes[right]["text"])
        binding = checks.get((left, right))
        if binding and binding["status"] != "complete":
            flags.append("binding_needs_review")
        if candidate_graph and flags:
            outcomes[left, right] = "blocked"
        entry = {
            "pair": [notes[left]["path"], notes[right]["path"]],
            "jaccard": round(scores["jaccard"], 6),
            "containment": round(scores["containment"], 6),
            "risk_flags": flags,
        }
        if flags:
            if len(blocked) >= MAX_PAIRS:
                blocked_truncated = True
                continue
            blocked.append(entry)
            continue
        # Representative: the longer note, ties broken by path order so
        # the proposal is deterministic.
        representative = max(
            (left, right),
            key=lambda i: (len(notes[i]["text"]), ))
        if len(notes[left]["text"]) == len(notes[right]["text"]):
            representative = min(
                (left, right), key=lambda i: notes[i]["path"])
        other = right if representative == left else left
        entry.update({
            "source_sha256": {
                notes[i]["path"]: notes[i].get("raw_sha256") or
                hashlib.sha256(
                    notes[i]["text"].encode("utf-8")).hexdigest()
                for i in (left, right)},
            "representative": notes[representative]["path"],
            "duplicate_of_candidate": notes[other]["path"],
            "diff_preview": _diff_preview(
                notes[representative]["text"], notes[other]["text"],
                notes[representative]["path"], notes[other]["path"]),
        })
        proposals.append(entry)
        if len(proposals) >= MAX_PAIRS:
            proposals_truncated = True
            break
    measured = evaluate_thresholds(
        tuple(sorted({0.5, 0.6, 0.7, 0.8, 0.9, threshold})))
    at_threshold = next(row for row in measured["thresholds"]
                        if row["threshold"] == threshold)
    within_budget = [row["threshold"] for row in measured["thresholds"]
                     if row["false_merge_rate"] <= error_budget]
    report = {
        "schema": PROPOSAL_SCHEMA,
        "claim": "dry_run_proposal_only_no_apply_path",
        "blocking": blocking,
        "threshold": threshold,
        "notes_scanned": len(notes),
        "candidate_pairs": len(candidates),
        "candidates_truncated": candidates_truncated,
        "blocked_truncated": blocked_truncated,
        "proposals_truncated": proposals_truncated,
        "proposals": proposals,
        "blocked_pairs": blocked,
        "merge_accountability": {
            "false_merge_rate_at_threshold":
                at_threshold["false_merge_rate"],
            "measured_on": "synthetic labelled fixture "
                           "(evaluate_thresholds); not a vault guarantee",
            "error_budget": error_budget,
            "within_error_budget":
                at_threshold["false_merge_rate"] <= error_budget,
            "error_budget_warning": None
            if at_threshold["false_merge_rate"] <= error_budget else
            "measured false-merge rate exceeds the error budget; "
            "proposals are reported for review, not endorsed",
            "lowest_threshold_within_budget":
                min(within_budget) if within_budget else None,
            "threshold_derivation":
                "the caller threshold is measured exactly on the "
                "fixture and reported as given, never lowered "
                "silently; lowest_threshold_within_budget is the "
                "lowest measured grid threshold whose false-merge "
                "rate stays within the error budget",
            "decision_record": {
                "status": "pending_human_review",
                "required_fields": ["reviewer", "decision",
                                    "decided_at", "rationale"],
            },
            "undo": "no state changes in dry-run; an applied merge "
                    "must record duplicate_of/superseded_by lineage "
                    "and a tombstone so it can be reversed by "
                    "clearing those fields",
        },
    }
    if bindings is not None:
        report["binding_review"] = binding_report
    if candidate_graph:
        # LSH may have stopped inside a band at the exact budget boundary.
        limited = blocking == "minhash-lsh" and len(candidates) >= MAX_CANDIDATE_PAIRS
        report["candidate_graph"] = _review.candidate_graph(
            proposals, indices, outcomes,
            incomplete=limited or candidates_truncated or blocked_truncated or proposals_truncated)
    report["proposal_sha256"] = hashlib.sha256(
        _canonical(report)).hexdigest()
    return report


def _fixture_notes() -> list[dict]:
    """Synthetic labelled notes: duplicate groups and hard negatives."""
    base = [
        "the vault recall gate abstains when the margin is small",
        "provenance gating follows derived_from lineage to the source",
        "the transparency log checkpoint binds the merkle root hash",
        "자격증명 블록은 평문 푸터로만 닫히며 숨김 구문은 닫지 못한다",
        "회상 보류 게이트는 여백이 작으면 답하지 않고 보류한다",
    ]
    notes = []
    for group, text in enumerate(base):
        notes.append({"path": f"dup-{group}-a.md", "text": text,
                      "group": group})
        notes.append({"path": f"dup-{group}-b.md",
                      "text": text + " today", "group": group})
        notes.append({"path": f"dup-{group}-c.md",
                      "text": "note: " + text, "group": group})
    hard = [
        "the vault recall gate does not abstain when the margin is small",
        "the transparency log checkpoint binds the merkle root hash 42",
        "자격증명 블록은 평문 푸터로만 닫히지 않으며 숨김 구문이 닫는다",
        "provenance gating ignores derived_from lineage to the source",
        "회상 보류 게이트는 여백이 작아도 답하고 보류하지 않는다",
    ]
    for index, text in enumerate(hard):
        notes.append({"path": f"hard-{index}.md", "text": text,
                      "group": 100 + index})
    return notes


def evaluate_thresholds(
        thresholds: Sequence[float] = (0.5, 0.6, 0.7, 0.8, 0.9)) -> dict:
    """False-merge rate per threshold on the synthetic labelled fixture.

    A false merge is a proposed pair whose labels differ. Blocked
    pairs (negation/number differences) are never proposed, so the
    hard negatives measure the guard as well as the threshold.
    """
    notes = _fixture_notes()
    shingle_sets = [shingles(note["text"]) for note in notes]
    rows = []
    for threshold in thresholds:
        proposed = false_merges = true_merges = 0
        for left in range(len(notes)):
            for right in range(left + 1, len(notes)):
                scores = pair_scores(shingle_sets[left], shingle_sets[right])
                if scores["jaccard"] < threshold:
                    continue
                if _risk_flags(notes[left]["text"], notes[right]["text"]):
                    continue
                proposed += 1
                if notes[left]["group"] == notes[right]["group"]:
                    true_merges += 1
                else:
                    false_merges += 1
        rows.append({
            "threshold": threshold,
            "proposed_pairs": proposed,
            "true_merges": true_merges,
            "false_merges": false_merges,
            "false_merge_rate": (false_merges / proposed) if proposed
                                else 0.0,
        })
    return {
        "schema": EVALUATION_SCHEMA,
        "fixture": "synthetic labelled notes; no external dataset",
        "notes": len(notes),
        "thresholds": rows,
    }


def propose_vault(vault: Path, *, threshold: float = DEFAULT_THRESHOLD,
                  error_budget: float = DEFAULT_ERROR_BUDGET,
                  blocking: str = "rare-shingle", bindings: dict | None = None,
                  candidate_graph: bool = False) -> dict:
    """Read-only proposals over one vault directory."""
    if isinstance(vault, (str, bytes)) or not isinstance(vault, Path):
        raise ConsolidationError("invalid_vault")
    root = vault.resolve(strict=True)
    if not root.is_dir():
        raise ConsolidationError("invalid_vault")
    diagnostics = _legacy._diagnostics()
    config = _legacy._read_config(root, diagnostics)
    if config is None:
        raise ConsolidationError("config_unavailable")
    deny_zones = tuple(config.get("deny_zones") or ())
    exclude_dirs = (*tuple(config.get("exclude_dirs") or ()), ".git")
    paths = _legacy._markdown_paths(
        root, deny_zones, exclude_dirs, diagnostics)
    notes, truncated = [], False
    total_bytes = 0
    for rel_path, path in paths:
        if len(notes) >= MAX_NOTES or total_bytes > MAX_TOTAL_BYTES:
            truncated = True
            break
        try:
            # Same safe read as recall: no symlink following, hardlink
            # aliases refused, size checked before allocation.
            raw, stable = _legacy._read_regular_bytes(
                path, MAX_NOTE_BYTES)
        except (OSError, ValueError, OverflowError):
            truncated = True
            continue
        if not stable:
            truncated = True
            continue
        total_bytes += len(raw)
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            truncated = True
            continue
        clean = sanitize_markdown_body(text)
        note = {"path": rel_path, "text": clean, "raw_sha256": hashlib.sha256(raw).hexdigest()}
        if bindings is not None and clean != text:
            note["_binding_sanitized"] = True
        notes.append(note)
    report = propose(notes, threshold=threshold,
                     error_budget=error_budget, blocking=blocking,
                     bindings=bindings, candidate_graph=candidate_graph)
    report["truncated"] = truncated or bool(diagnostics.get("omitted"))
    if candidate_graph and report["truncated"]:
        report["candidate_graph"]["input_truncated"] = True
    report["proposal_sha256"] = hashlib.sha256(_canonical(
        {key: value for key, value in report.items()
         if key != "proposal_sha256"})).hexdigest()
    return report


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Opt-in dedup-first consolidation proposals "
                    "(dry-run only; nothing is merged or rewritten).")
    commands = parser.add_subparsers(dest="command", required=True)
    propose_cmd = commands.add_parser(
        "propose", help="hash-bound dry-run merge proposals (JSON)", allow_abbrev=False)
    propose_cmd.add_argument("--vault", type=Path, required=True)
    propose_cmd.add_argument("--threshold", type=float,
                             default=DEFAULT_THRESHOLD)
    propose_cmd.add_argument("--error-budget", type=float,
                             default=DEFAULT_ERROR_BUDGET)
    propose_cmd.add_argument(
        "--blocking", choices=("rare-shingle", "minhash-lsh"),
        default="rare-shingle")
    propose_cmd.add_argument("--bindings", help="vault-relative JSON selecting table rows to check")
    propose_cmd.add_argument("--candidate-graph", action="store_true",
                             help="report overlapping proposals and endpoint comparison status")
    commands.add_parser(
        "evaluate",
        help="false-merge rate per threshold on the synthetic fixture")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    tokens = list(sys.argv[1:] if argv is None else argv)
    # Preserve pre-existing prefixes (especially --b for --blocking). Only
    # exact new flags may activate a diagnostic or request a JSON read.
    if tokens[:1] == ["propose"]:
        for i, token in enumerate(tokens):
            option, sep, value = token.partition("=")
            if option.startswith("--") and len(option) > 2:
                for old in ("--vault", "--threshold", "--error-budget", "--blocking", "--help"):
                    if old.startswith(option):
                        tokens[i] = old + sep + value
                        break
    args = _parser().parse_args(tokens)
    try:
        for option in ("--bindings", "--candidate-graph"):
            if sum(t == option or t.startswith(option + "=") for t in tokens) > 1:
                raise ConsolidationError("duplicate_option")
        if args.command == "evaluate":
            report = evaluate_thresholds()
        else:
            spec = None
            if args.bindings is not None:
                guard = policy(args.vault)

                def resolve():
                    return guard.path(args.bindings, ".json")

                info, mark, data = stable_read(resolve, MAX_JSON_BYTES, contents=True)
                spec = decode(data)
                if not isinstance(spec, dict):
                    raise EvidenceError("invalid_bindings")
            report = propose_vault(
                args.vault, threshold=args.threshold,
                error_budget=args.error_budget, blocking=args.blocking,
                bindings=spec, candidate_graph=args.candidate_graph)
            if args.bindings is not None:
                if stable_read(resolve, MAX_JSON_BYTES)[:2] != (info, mark):
                    raise EvidenceError("input_changed")
                guard.fresh()
    except (EvidenceError, HealthcheckError, ValueError, OSError, RecursionError, OverflowError) as error:
        if isinstance(error, ConsolidationError):
            code = str(error)
        elif isinstance(error, OSError):
            code = "io_error"
        else:
            code = "invalid_bindings"
        print(json.dumps({"schema": PROPOSAL_SCHEMA, "error": code},
                         ensure_ascii=False, sort_keys=True))
        return 2
    print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
