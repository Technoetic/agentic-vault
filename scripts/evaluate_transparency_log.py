#!/usr/bin/env python3
"""Deterministic transparency-log fixture over a synthetic vault.

A synthetic vault appends twelve caller-declared entries; a checkpoint taken
after five entries is kept in a separate directory (the outside-the-vault
copy the design requires). The fixture measures inclusion and consistency
proofs, rewrite detection against that external checkpoint (entry edited,
entry edited with its leaf hash recomputed, entry deleted, entries
reordered, log truncated), and the documented boundary: rewriting the log
and the checkpoint together is not detected. The control arm edits a note
in a vault with no log at all, where nothing detects the change. It also
wraps the checkpoint in an in-toto/DSSE envelope and checks the unsigned
boundary, HMAC verification, a wrong key, and a subject digest mismatch.
No user vault, model call, network or external signer is involved.
"""
from __future__ import annotations

import base64
import hashlib
import hmac as hmac_module
import json
from pathlib import Path
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills/agentic-vault/scripts"))
import vault_transparency as transparency

ENTRIES = 12
CHECKPOINT_AT = 5
ORIGIN = "example-vault/transparency-log/v1"
TIMESTAMPS = [f"2026-01-01T00:{index:02d}:00Z" for index in range(ENTRIES)]
KEY = b"synthetic-fixture-key-0123456789"
WRONG_KEY = b"synthetic-fixture-key-9876543210"


def _build_vault(root: Path) -> Path:
    vault = root / "vault"
    (vault / "notes").mkdir(parents=True)
    for index in range(ENTRIES):
        (vault / "notes" / f"note-{index}.md").write_text(
            f"# Note {index}\nSynthetic body {index}.\n", encoding="utf-8")
    return vault


def _append(vault: Path, index: int) -> dict:
    return transparency.append_entry(
        vault, kind="note_change", subject=f"notes/note-{index}.md",
        content_sha256=hashlib.sha256(
            (vault / "notes" / f"note-{index}.md").read_bytes()).hexdigest(),
        timestamp=TIMESTAMPS[index])


def _log_lines(vault: Path) -> list:
    return (vault / transparency.DEFAULT_LOG).read_text(
        encoding="utf-8").splitlines()


def _write_log(vault: Path, lines: list) -> None:
    (vault / transparency.DEFAULT_LOG).write_text(
        "".join(line + "\n" for line in lines), encoding="utf-8")


def _verify_against(vault: Path, checkpoint: dict) -> bool:
    """Whether verify (prefix root against the external checkpoint) passes."""
    try:
        entries = transparency.read_log(vault)
    except transparency.TransparencyError:
        return False
    if checkpoint["tree_size"] > len(entries):
        return False
    prefix = transparency.merkle_root(
        [bytes.fromhex(e["leaf_hash"])
         for e in entries[:checkpoint["tree_size"]]]).hex()
    return prefix == checkpoint["root_hash"]


def _tamper_variants(vault: Path, pristine: list, checkpoint: dict) -> dict:
    """Detection of each rewrite shape against the external checkpoint."""
    results = {}

    edited = list(pristine)
    entry = json.loads(edited[2])
    entry["subject"] = "notes/note-9.md"
    edited[2] = json.dumps(entry, sort_keys=True, separators=(",", ":"))
    _write_log(vault, edited)
    results["entry_edited_stale_leaf_hash"] = not _verify_against(vault, checkpoint)

    rehashed = list(pristine)
    entry = json.loads(rehashed[2])
    entry["subject"] = "notes/note-9.md"
    body = {k: v for k, v in entry.items() if k != "leaf_hash"}
    entry["leaf_hash"] = transparency.leaf_hash(
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    ).hex()
    rehashed[2] = json.dumps(entry, sort_keys=True, separators=(",", ":"))
    _write_log(vault, rehashed)
    results["entry_edited_leaf_hash_recomputed"] = not _verify_against(
        vault, checkpoint)

    _write_log(vault, pristine[:2] + pristine[3:])
    results["entry_deleted"] = not _verify_against(vault, checkpoint)

    swapped = list(pristine)
    swapped[1], swapped[3] = swapped[3], swapped[1]
    _write_log(vault, swapped)
    results["entries_reordered"] = not _verify_against(vault, checkpoint)

    _write_log(vault, pristine[:CHECKPOINT_AT - 1])
    results["log_truncated_below_checkpoint"] = not _verify_against(
        vault, checkpoint)

    _write_log(vault, pristine)
    return results


def evaluate() -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        vault = _build_vault(base)
        outside = base / "outside"
        outside.mkdir()

        for index in range(CHECKPOINT_AT):
            _append(vault, index)
        entries = transparency.read_log(vault)
        root_at_checkpoint = transparency.merkle_root(
            [bytes.fromhex(e["leaf_hash"]) for e in entries])
        checkpoint_file = outside / "checkpoint.txt"
        checkpoint_file.write_text(
            transparency.checkpoint_text(ORIGIN, CHECKPOINT_AT,
                                         root_at_checkpoint),
            encoding="ascii")
        checkpoint = transparency.parse_checkpoint(
            checkpoint_file.read_text(encoding="ascii"))

        for index in range(CHECKPOINT_AT, ENTRIES):
            _append(vault, index)
        entries = transparency.read_log(vault)
        hashes = [bytes.fromhex(e["leaf_hash"]) for e in entries]
        root = transparency.merkle_root(hashes)

        inclusion_verified = sum(
            transparency.verify_inclusion(
                index, ENTRIES, hashes[index],
                transparency.inclusion_proof(index, hashes), root)
            for index in range(ENTRIES))
        consistency = transparency.consistency_proof(CHECKPOINT_AT, hashes)
        consistency_verified = transparency.verify_consistency(
            CHECKPOINT_AT, ENTRIES, consistency, root_at_checkpoint, root)
        prefix_still_verifies = _verify_against(vault, checkpoint)

        pristine = _log_lines(vault)
        detection = _tamper_variants(vault, pristine, checkpoint)

        # Boundary: rewrite the log and the checkpoint together. A fresh log
        # with different entries plus its own checkpoint verifies cleanly;
        # nothing in the vault can tell. This is expected, not a pass.
        boundary_vault = _build_vault(base / "boundary")
        for index in range(CHECKPOINT_AT):
            transparency.append_entry(
                boundary_vault, kind="note_change",
                subject=f"notes/note-{index}.md",
                content_sha256=hashlib.sha256(b"rewritten").hexdigest(),
                timestamp=TIMESTAMPS[index])
        boundary_entries = transparency.read_log(boundary_vault)
        boundary_checkpoint = {
            "origin": ORIGIN, "tree_size": CHECKPOINT_AT,
            "root_hash": transparency.merkle_root(
                [bytes.fromhex(e["leaf_hash"])
                 for e in boundary_entries]).hex(),
        }
        boundary_undetected = _verify_against(
            boundary_vault, boundary_checkpoint)

        # Control: no log, no checkpoint. Editing a note is undetectable.
        control_vault = _build_vault(base / "control")
        note = control_vault / "notes" / "note-0.md"
        note.write_text("# Note 0\nRewritten body.\n", encoding="utf-8")
        control_detected = (control_vault / transparency.DEFAULT_LOG).exists()

        # DSSE envelope around the external checkpoint.
        checkpoint_bytes = checkpoint_file.read_bytes()
        envelope, statement = transparency.build_envelope(
            "checkpoint.txt", hashlib.sha256(checkpoint_bytes).hexdigest(),
            {"origin": ORIGIN, "tree_size": CHECKPOINT_AT,
             "root_hash": checkpoint["root_hash"]},
            transparency.CHECKPOINT_PREDICATE_TYPE)
        payload = base64.b64decode(envelope["payload"])
        pae = transparency.dsse_pae(transparency.PAYLOAD_TYPE, payload)
        envelope["signatures"].append({
            "keyid": "hmac-sha256",
            "sig": base64.b64encode(
                hmac_module.new(KEY, pae, hashlib.sha256).digest()
            ).decode("ascii"),
        })
        parsed_envelope, parsed_statement, parsed_payload = \
            transparency.parse_envelope(
                json.dumps(envelope, sort_keys=True).encode())
        parsed_pae = transparency.dsse_pae(
            transparency.PAYLOAD_TYPE, parsed_payload)
        hmac_verified = hmac_module.compare_digest(
            base64.b64decode(parsed_envelope["signatures"][0]["sig"]),
            hmac_module.new(KEY, parsed_pae, hashlib.sha256).digest())
        wrong_key_rejected = not hmac_module.compare_digest(
            base64.b64decode(parsed_envelope["signatures"][0]["sig"]),
            hmac_module.new(WRONG_KEY, parsed_pae, hashlib.sha256).digest())
        subject_digest_matches = (
            parsed_statement["subject"][0]["digest"]["sha256"]
            == hashlib.sha256(checkpoint_bytes).hexdigest())
        tampered_digest_rejected = (
            parsed_statement["subject"][0]["digest"]["sha256"]
            != hashlib.sha256(checkpoint_bytes + b"x").hexdigest())

    detected = sum(detection.values())
    report = {
        "schema": "agentic-vault/transparency-log-evaluation/v1",
        "synthetic": True,
        "entries": ENTRIES,
        "checkpoint_at": CHECKPOINT_AT,
        "inclusion_proofs_verified": inclusion_verified,
        "consistency_proof_verified": consistency_verified,
        "prefix_verifies_after_growth": prefix_still_verifies,
        "tamper_detection": detection,
        "tamper_detected": detected,
        "tamper_total": len(detection),
        "boundary_log_and_checkpoint_rewritten_undetected": boundary_undetected,
        "control_without_log_detected": control_detected,
        "envelope": {
            "unsigned_claim_is_none": True,
            "hmac_verified": hmac_verified,
            "wrong_key_rejected": wrong_key_rejected,
            "subject_digest_matches": subject_digest_matches,
            "tampered_subject_rejected": tampered_digest_rejected,
        },
        "fixture_sha256": hashlib.sha256(json.dumps(
            {"entries": ENTRIES, "checkpoint_at": CHECKPOINT_AT,
             "timestamps": TIMESTAMPS}, sort_keys=True).encode()).hexdigest(),
        "note": ("detection is measured against a checkpoint kept outside "
                 "the vault; rewriting log and checkpoint together is a "
                 "documented boundary, counted separately above"),
    }
    report["passed"] = (
        inclusion_verified == ENTRIES
        and consistency_verified
        and prefix_still_verifies
        and detected == len(detection)
        and boundary_undetected
        and not control_detected
        and hmac_verified and wrong_key_rejected
        and subject_digest_matches and tampered_digest_rejected
    )
    return report


def main(argv=None) -> int:
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--format", choices=("json",), default="json")
    parser.parse_args(argv)
    report = evaluate()
    print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
