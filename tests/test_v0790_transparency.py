"""Tests for the v0.79.0 opt-in transparency log and DSSE envelope.

Axis 3 of the upgrade survey: an RFC 9162 Merkle tree over a local
append-only JSONL log of caller-declared vault events, with inclusion and
consistency proofs, signable checkpoint text, and an in-toto Statement in a
DSSE envelope. Rewrite detection is measured only against a root or
checkpoint kept outside the vault; rewriting both together is a documented
boundary, and an unsigned envelope is not an integrity claim.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
ENGINE_DIR = REPO_ROOT / "skills" / "agentic-vault" / "scripts"
TOOLS_DIR = REPO_ROOT / "scripts"
for _dir in (ENGINE_DIR, TOOLS_DIR):
    if str(_dir) not in sys.path:
        sys.path.insert(0, str(_dir))

import evaluate_transparency_log
import vault_transparency as transparency


def _sha(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _leaf(data: bytes) -> bytes:
    return _sha(b"\x00" + data)


def _node(left: bytes, right: bytes) -> bytes:
    return _sha(b"\x01" + left + right)


def _run_cli(argv):
    stream = io.StringIO()
    with contextlib.redirect_stdout(stream):
        code = transparency.main(argv)
    return code, json.loads(stream.getvalue())


def _vault(root: Path, entries: int = 0) -> Path:
    vault = root / "vault"
    (vault / "notes").mkdir(parents=True)
    for index in range(max(entries, 1)):
        (vault / "notes" / f"note-{index}.md").write_text(
            f"# Note {index}\nBody {index}.\n", encoding="utf-8")
    for index in range(entries):
        transparency.append_entry(
            vault, kind="note_change", subject=f"notes/note-{index}.md",
            content_sha256=hashlib.sha256(
                (vault / "notes" / f"note-{index}.md").read_bytes()).hexdigest(),
            timestamp=f"2026-01-01T00:{index:02d}:00Z")
    return vault


def _log_path(vault: Path) -> Path:
    return vault / transparency.DEFAULT_LOG


class MerkleVectorTests(unittest.TestCase):
    def test_empty_and_single_leaf_roots(self):
        self.assertEqual(transparency.merkle_root([]), _sha(b""))
        self.assertEqual(transparency.leaf_hash(b""), _leaf(b""))
        self.assertEqual(
            transparency.merkle_root([_leaf(b"a")]), _leaf(b"a"))

    def test_small_tree_roots_match_manual_construction(self):
        leaves = [_leaf(bytes([index])) for index in range(5)]
        self.assertEqual(transparency.merkle_root(leaves[:2]),
                         _node(leaves[0], leaves[1]))
        self.assertEqual(transparency.merkle_root(leaves[:3]),
                         _node(_node(leaves[0], leaves[1]), leaves[2]))
        self.assertEqual(
            transparency.merkle_root(leaves[:4]),
            _node(_node(leaves[0], leaves[1]), _node(leaves[2], leaves[3])))
        self.assertEqual(
            transparency.merkle_root(leaves),
            _node(_node(_node(leaves[0], leaves[1]),
                        _node(leaves[2], leaves[3])), leaves[4]))

    def test_domain_separation(self):
        # A leaf hash is never a node hash of the same bytes split in two.
        data = b"x" * 64
        self.assertNotEqual(transparency.leaf_hash(data),
                            transparency.node_hash(data[:32], data[32:]))


class ProofTests(unittest.TestCase):
    def test_inclusion_round_trip_all_indices(self):
        for size in (1, 2, 3, 5, 8, 13, 16, 17):
            leaves = [_leaf(b"entry-%d" % index) for index in range(size)]
            root = transparency.merkle_root(leaves)
            for index in range(size):
                proof = transparency.inclusion_proof(index, leaves)
                self.assertTrue(transparency.verify_inclusion(
                    index, size, leaves[index], proof, root), (size, index))

    def test_inclusion_rejects_wrong_leaf_root_and_index(self):
        leaves = [_leaf(b"entry-%d" % index) for index in range(7)]
        root = transparency.merkle_root(leaves)
        proof = transparency.inclusion_proof(3, leaves)
        self.assertFalse(transparency.verify_inclusion(
            3, 7, _leaf(b"other"), proof, root))
        self.assertFalse(transparency.verify_inclusion(
            3, 7, leaves[3], proof, _leaf(b"other")))
        self.assertFalse(transparency.verify_inclusion(
            4, 7, leaves[3], proof, root))
        self.assertFalse(transparency.verify_inclusion(
            3, 7, leaves[3], proof[:-1], root))
        self.assertFalse(transparency.verify_inclusion(
            3, 7, leaves[3], proof + [_leaf(b"extra")], root))
        self.assertFalse(transparency.verify_inclusion(
            7, 7, leaves[3], proof, root))

    def test_consistency_round_trip_all_pairs(self):
        leaves = [_leaf(b"entry-%d" % index) for index in range(20)]
        for first in range(21):
            for second in range(first, 21):
                proof = transparency.consistency_proof(first, leaves[:second])
                self.assertTrue(transparency.verify_consistency(
                    first, second, proof,
                    transparency.merkle_root(leaves[:first]),
                    transparency.merkle_root(leaves[:second])),
                    (first, second))

    def test_consistency_rejects_rewritten_first_tree(self):
        leaves = [_leaf(b"entry-%d" % index) for index in range(9)]
        proof = transparency.consistency_proof(4, leaves)
        rewritten = [_leaf(b"forged-%d" % index) for index in range(4)]
        self.assertFalse(transparency.verify_consistency(
            4, 9, proof, transparency.merkle_root(rewritten),
            transparency.merkle_root(leaves)))
        self.assertFalse(transparency.verify_consistency(
            4, 9, proof[:-1], transparency.merkle_root(leaves[:4]),
            transparency.merkle_root(leaves)))


class LogCliTests(unittest.TestCase):
    def test_append_root_and_hash_subject(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _vault(Path(tmp))
            code, report = _run_cli([
                "append", "--vault", str(vault), "--kind", "note_change",
                "--subject", "notes/note-0.md", "--hash-subject",
                "--timestamp", "2026-01-01T00:00:00Z", "--note", "first"])
            self.assertEqual(code, 0)
            self.assertEqual(report["schema"],
                             "agentic-vault/transparency-append/v1")
            self.assertEqual(report["tree_size"], 1)
            self.assertEqual(report["entry"]["content_sha256"], hashlib.sha256(
                (vault / "notes/note-0.md").read_bytes()).hexdigest())
            code, root = _run_cli(["root", "--vault", str(vault)])
            self.assertEqual(code, 0)
            self.assertEqual(root["root_hash"], report["root_hash"])
            self.assertTrue(root["log_exists"])

    def test_root_of_missing_log_is_empty_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _vault(Path(tmp))
            code, root = _run_cli(["root", "--vault", str(vault)])
            self.assertEqual(code, 0)
            self.assertEqual(root["tree_size"], 0)
            self.assertFalse(root["log_exists"])
            self.assertEqual(root["root_hash"], hashlib.sha256(b"").hexdigest())

    def test_prove_and_verify_inclusion_via_cli_and_proof_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _vault(Path(tmp), entries=6)
            code, proof = _run_cli([
                "prove-inclusion", "--vault", str(vault), "--index", "4"])
            self.assertEqual(code, 0)
            proof_file = Path(tmp) / "proof.json"
            proof_file.write_text(json.dumps(proof), encoding="utf-8")
            code, verified = _run_cli(
                ["verify-inclusion", "--proof-file", str(proof_file)])
            self.assertEqual((code, verified["ok"]), (0, True))
            code, rejected = _run_cli([
                "verify-inclusion", "--index", "4", "--tree-size", "6",
                "--leaf-hash", proof["leaf_hash"],
                "--root", hashlib.sha256(b"other").hexdigest(),
                "--proof", ",".join(proof["proof"])])
            self.assertEqual((code, rejected["ok"]), (1, False))
            code, by_hash = _run_cli([
                "prove-inclusion", "--vault", str(vault),
                "--leaf-hash", proof["leaf_hash"]])
            self.assertEqual((code, by_hash["index"]), (0, 4))

    def test_prove_and_verify_consistency_via_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _vault(Path(tmp), entries=9)
            code, proof = _run_cli([
                "prove-consistency", "--vault", str(vault),
                "--first-size", "4"])
            self.assertEqual(code, 0)
            self.assertEqual(proof["second_size"], 9)
            proof_file = Path(tmp) / "proof.json"
            proof_file.write_text(json.dumps(proof), encoding="utf-8")
            code, verified = _run_cli(
                ["verify-consistency", "--proof-file", str(proof_file)])
            self.assertEqual((code, verified["ok"]), (0, True))

    def test_checkpoint_text_round_trip_and_output_no_clobber(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _vault(Path(tmp), entries=3)
            output = Path(tmp) / "checkpoint.txt"
            code, report = _run_cli([
                "checkpoint", "--vault", str(vault),
                "--origin", "example-vault/log/v1",
                "--output", str(output)])
            self.assertEqual(code, 0)
            parsed = transparency.parse_checkpoint(
                output.read_text(encoding="ascii"))
            self.assertEqual(parsed["tree_size"], 3)
            self.assertEqual(parsed["root_hash"], report["root_hash"])
            self.assertEqual(report["checkpoint_text"],
                             output.read_text(encoding="ascii"))
            code, error = _run_cli([
                "checkpoint", "--vault", str(vault), "--output", str(output)])
            self.assertEqual((code, error["error"]), (2, "output_exists"))

    def test_verify_prefix_after_growth_and_rewrite_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _vault(Path(tmp), entries=4)
            checkpoint = Path(tmp) / "checkpoint.txt"
            _run_cli(["checkpoint", "--vault", str(vault),
                      "--output", str(checkpoint)])
            for index in range(4, 7):
                (vault / "notes" / f"note-{index}.md").write_text(
                    "later\n", encoding="utf-8")
                transparency.append_entry(
                    vault, kind="handoff", subject=f"notes/note-{index}.md",
                    content_sha256=hashlib.sha256(b"later").hexdigest(),
                    timestamp="2026-01-02T00:00:00Z")
            code, report = _run_cli([
                "verify", "--vault", str(vault),
                "--checkpoint", str(checkpoint)])
            self.assertEqual((code, report["ok"]), (0, True))
            # Rewrite an early entry and recompute its leaf hash: the
            # external checkpoint still catches it.
            lines = _log_path(vault).read_text(encoding="utf-8").splitlines()
            entry = json.loads(lines[1])
            entry["subject"] = "notes/note-3.md"
            body = {k: v for k, v in entry.items() if k != "leaf_hash"}
            entry["leaf_hash"] = transparency.leaf_hash(json.dumps(
                body, sort_keys=True, separators=(",", ":")).encode()).hex()
            lines[1] = json.dumps(entry, sort_keys=True,
                                  separators=(",", ":"))
            _log_path(vault).write_text(
                "".join(line + "\n" for line in lines), encoding="utf-8")
            code, report = _run_cli([
                "verify", "--vault", str(vault),
                "--checkpoint", str(checkpoint)])
            self.assertEqual(code, 1)
            self.assertEqual(report["reason"], "root_mismatch_rewrite_detected")

    def test_verify_detects_edit_delete_reorder_truncate(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _vault(Path(tmp), entries=5)
            pristine = _log_path(vault).read_text(
                encoding="utf-8").splitlines()
            _, root = _run_cli(["root", "--vault", str(vault)])
            expected = ["--expected-root", root["root_hash"],
                        "--expected-size", "5"]

            def verify():
                return _run_cli(["verify", "--vault", str(vault)] + expected)

            edited = list(pristine)
            entry = json.loads(edited[0])
            entry["note"] = "tampered"
            edited[0] = json.dumps(entry, sort_keys=True,
                                   separators=(",", ":"))
            _log_path(vault).write_text(
                "".join(line + "\n" for line in edited), encoding="utf-8")
            code, report = verify()
            self.assertEqual((code, report["reason"]),
                             (1, "entry_hash_mismatch"))

            _log_path(vault).write_text(
                "".join(line + "\n" for line in pristine[:2] + pristine[3:]),
                encoding="utf-8")
            code, report = verify()
            self.assertEqual(code, 1)
            self.assertFalse(report["ok"])

            swapped = list(pristine)
            swapped[0], swapped[1] = swapped[1], swapped[0]
            _log_path(vault).write_text(
                "".join(line + "\n" for line in swapped), encoding="utf-8")
            code, report = verify()
            self.assertEqual((code, report["reason"]), (1, "index_mismatch"))

            _log_path(vault).write_text(
                "".join(line + "\n" for line in pristine[:3]),
                encoding="utf-8")
            code, report = verify()
            self.assertEqual((code, report["reason"]),
                             (1, "log_shorter_than_expected"))

    def test_rewriting_log_and_checkpoint_together_is_the_boundary(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _vault(Path(tmp), entries=3)
            # A wholly rewritten log with its own fresh checkpoint verifies:
            # detection needs a checkpoint the rewriter cannot also replace.
            _log_path(vault).unlink()
            transparency.append_entry(
                vault, kind="note_change", subject="notes/note-0.md",
                content_sha256=hashlib.sha256(b"rewritten").hexdigest(),
                timestamp="2026-01-01T00:00:00Z")
            checkpoint = Path(tmp) / "checkpoint.txt"
            _run_cli(["checkpoint", "--vault", str(vault),
                      "--output", str(checkpoint)])
            code, report = _run_cli([
                "verify", "--vault", str(vault),
                "--checkpoint", str(checkpoint)])
            self.assertEqual((code, report["ok"]), (0, True))
            self.assertIn("outside the vault", report["note"])

    def test_append_refuses_to_extend_a_malformed_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _vault(Path(tmp), entries=2)
            with _log_path(vault).open("a", encoding="utf-8") as stream:
                stream.write('{"schema": "forged"}\n')
            code, error = _run_cli([
                "append", "--vault", str(vault), "--kind", "export",
                "--subject", "notes/note-0.md",
                "--content-sha256", hashlib.sha256(b"x").hexdigest()])
            self.assertEqual(code, 2)
            self.assertFalse(error["ok"])

    def test_duplicate_json_key_in_log_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _vault(Path(tmp), entries=1)
            line = _log_path(vault).read_text(encoding="utf-8").strip()
            forged = line[:-1] + ', "kind": "export"}'
            _log_path(vault).write_text(forged + "\n", encoding="utf-8")
            code, error = _run_cli(["root", "--vault", str(vault)])
            self.assertEqual((code, error["error"]), (2, "duplicate_json_key"))


class InputValidationTests(unittest.TestCase):
    def test_path_escape_subject_and_log_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _vault(Path(tmp))
            digest = hashlib.sha256(b"x").hexdigest()
            for subject in ("../outside.md", "/etc/passwd", "notes/../../x.md",
                            "C:/windows/x.md"):
                code, error = _run_cli([
                    "append", "--vault", str(vault), "--kind", "note_change",
                    "--subject", subject, "--content-sha256", digest])
                self.assertEqual((code, error["error"]),
                                 (2, "invalid_subject"), subject)
            code, error = _run_cli([
                "root", "--vault", str(vault), "--log", "../escape.jsonl"])
            self.assertEqual((code, error["error"]), (2, "invalid_log_path"))

    def test_invalid_kind_timestamp_and_digest_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _vault(Path(tmp))
            digest = hashlib.sha256(b"x").hexdigest()
            cases = [
                (["--kind", "Note Change", "--content-sha256", digest],
                 "invalid_kind"),
                (["--kind", "note_change", "--content-sha256", "xyz"],
                 "invalid_content_sha256"),
                (["--kind", "note_change", "--content-sha256", digest,
                  "--timestamp", "2026-01-01"], "invalid_timestamp"),
                (["--kind", "note_change", "--content-sha256", digest,
                  "--timestamp", "not-a-time"], "invalid_timestamp"),
            ]
            for extra, code_expected in cases:
                code, error = _run_cli([
                    "append", "--vault", str(vault),
                    "--subject", "notes/note-0.md"] + extra)
                self.assertEqual((code, error["error"]), (2, code_expected))

    def test_argument_error_is_structured_json(self):
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            with self.assertRaises(SystemExit) as caught:
                transparency.main(["append", "--vault", "/nonexistent"])
        self.assertEqual(caught.exception.code, 2)
        self.assertEqual(json.loads(stream.getvalue())["error"],
                         "invalid_argument")


class EnvelopeTests(unittest.TestCase):
    def _wrap(self, tmp: Path, extra=()):
        vault = _vault(tmp, entries=3)
        checkpoint = tmp / "checkpoint.txt"
        _run_cli(["checkpoint", "--vault", str(vault),
                  "--output", str(checkpoint)])
        envelope_file = tmp / "envelope.json"
        code, report = _run_cli([
            "wrap", "--subject-file", str(checkpoint), "--checkpoint",
            "--output", str(envelope_file)] + list(extra))
        self.assertEqual(code, 0, report)
        return checkpoint, envelope_file, report

    def test_unsigned_envelope_round_trip_and_boundary(self):
        with tempfile.TemporaryDirectory() as tmp:
            checkpoint, envelope_file, report = self._wrap(Path(tmp))
            self.assertEqual(report["integrity_claim"], "none_unsigned")
            envelope = json.loads(envelope_file.read_text(encoding="utf-8"))
            self.assertEqual(envelope["payloadType"],
                             "application/vnd.in-toto+json")
            self.assertEqual(envelope["signatures"], [])
            statement = json.loads(base64.b64decode(envelope["payload"]))
            self.assertEqual(statement["_type"],
                             "https://in-toto.io/Statement/v1")
            self.assertEqual(statement["subject"][0]["digest"]["sha256"],
                             hashlib.sha256(
                                 checkpoint.read_bytes()).hexdigest())
            self.assertEqual(statement["predicate"]["tree_size"], 3)
            code, verified = _run_cli([
                "verify-envelope", "--envelope", str(envelope_file),
                "--subject-file", str(checkpoint)])
            self.assertEqual((code, verified["ok"]), (0, True))
            self.assertEqual(verified["integrity_claim"], "none_unsigned")

    def test_subject_digest_mismatch_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            checkpoint, envelope_file, _ = self._wrap(Path(tmp))
            checkpoint.write_bytes(checkpoint.read_bytes() + b"tampered\n")
            code, verified = _run_cli([
                "verify-envelope", "--envelope", str(envelope_file),
                "--subject-file", str(checkpoint)])
            self.assertEqual((code, verified["ok"]), (1, False))
            self.assertEqual(verified["reason"], "subject_digest_mismatch")

    def test_hmac_signature_verifies_and_wrong_key_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_file = Path(tmp) / "key.bin"
            key_file.write_bytes(b"synthetic-test-key-0123456789\n")
            checkpoint, envelope_file, report = self._wrap(
                Path(tmp), ["--hmac-key-file", str(key_file)])
            self.assertEqual(report["integrity_claim"], "hmac_shared_secret")
            self.assertNotIn("synthetic-test-key",
                             json.dumps(report))
            code, verified = _run_cli([
                "verify-envelope", "--envelope", str(envelope_file),
                "--subject-file", str(checkpoint),
                "--hmac-key-file", str(key_file)])
            self.assertEqual((code, verified["ok"]), (0, True))
            wrong = Path(tmp) / "wrong.bin"
            wrong.write_bytes(b"synthetic-test-key-9876543210\n")
            code, verified = _run_cli([
                "verify-envelope", "--envelope", str(envelope_file),
                "--hmac-key-file", str(wrong)])
            self.assertEqual((code, verified["ok"]), (1, False))
            self.assertEqual(verified["reason"], "hmac_verification_failed")

    def test_external_signature_is_attached_not_verified(self):
        with tempfile.TemporaryDirectory() as tmp:
            signature_file = Path(tmp) / "signature.b64"
            signature_file.write_text(
                base64.b64encode(b"external-signature-bytes").decode() + "\n",
                encoding="ascii")
            pae_file = Path(tmp) / "pae.bin"
            _, envelope_file, report = self._wrap(Path(tmp), [
                "--signature-file", str(signature_file),
                "--keyid", "external-key-1",
                "--pae-output", str(pae_file)])
            self.assertEqual(report["integrity_claim"],
                             "external_signature_attached_unverified")
            envelope = json.loads(envelope_file.read_text(encoding="utf-8"))
            self.assertEqual(envelope["signatures"][0]["keyid"],
                             "external-key-1")
            payload = base64.b64decode(envelope["payload"])
            self.assertEqual(pae_file.read_bytes(), transparency.dsse_pae(
                transparency.PAYLOAD_TYPE, payload))
            code, verified = _run_cli([
                "verify-envelope", "--envelope", str(envelope_file)])
            self.assertEqual((code, verified["ok"]), (0, True))
            self.assertEqual(verified["external_signatures_unverified"], 1)

    def test_tampered_payload_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, envelope_file, _ = self._wrap(Path(tmp))
            envelope = json.loads(envelope_file.read_text(encoding="utf-8"))
            statement = json.loads(base64.b64decode(envelope["payload"]))
            statement["predicate"]["tree_size"] = 99
            envelope["payload"] = base64.b64encode(json.dumps(
                statement, sort_keys=True).encode()).decode()
            envelope_file.write_text(json.dumps(envelope), encoding="utf-8")
            code, verified = _run_cli([
                "verify-envelope", "--envelope", str(envelope_file),
                "--subject-file", str(Path(tmp) / "checkpoint.txt")])
            # The subject digest still matches; without a signature the
            # predicate edit is exactly what an unsigned envelope cannot
            # detect, and the report must say so.
            self.assertEqual((code, verified["ok"]), (0, True))
            self.assertEqual(verified["integrity_claim"], "none_unsigned")

    def test_malformed_envelope_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            envelope_file = Path(tmp) / "envelope.json"
            envelope_file.write_text(
                '{"payloadType": "text/plain", "payload": "e30=", '
                '"signatures": []}', encoding="utf-8")
            code, verified = _run_cli([
                "verify-envelope", "--envelope", str(envelope_file)])
            self.assertEqual((code, verified["ok"]), (1, False))
            self.assertEqual(verified["reason"], "invalid_envelope")


class FixtureTests(unittest.TestCase):
    def test_evaluation_fixture_passes(self):
        report = evaluate_transparency_log.evaluate()
        self.assertTrue(report["passed"], report)
        self.assertEqual(report["tamper_detected"], report["tamper_total"])
        self.assertFalse(report["control_without_log_detected"])




class ClosedSurfaceRegressionTests(unittest.TestCase):
    """Reserved paths, secret notes, empty signatures and strict types."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.vault = _vault(Path(self.temporary.name), entries=1)

    def test_log_inside_git_is_refused(self):
        with self.assertRaises(transparency.TransparencyError):
            transparency.append_entry(
                self.vault, kind="note_change", subject="notes/note-0.md",
                content_sha256="0" * 64, log=".git/hooks/log.jsonl")

    def test_note_with_secret_pattern_is_refused(self):
        secret = "sk-" + "A" * 24
        with self.assertRaises(transparency.TransparencyError):
            transparency.append_entry(
                self.vault, kind="note_change", subject="notes/note-0.md",
                content_sha256="0" * 64, note=f"key {secret}")

    def test_float_index_and_null_note_are_malformed(self):
        path = _log_path(self.vault)
        entry = json.loads(path.read_text(encoding="utf-8"))
        for mutate in (lambda e: e.update(index=0.0),
                       lambda e: e.update(note=None)):
            broken = dict(entry)
            mutate(broken)
            body = {k: v for k, v in broken.items() if k != "leaf_hash"}
            broken["leaf_hash"] = transparency.leaf_hash(
                json.dumps(body, ensure_ascii=True, sort_keys=True,
                           separators=(",", ":")).encode()).hex()
            path.write_text(json.dumps(broken) + "\n", encoding="utf-8")
            with self.assertRaises(transparency.TransparencyError):
                transparency.read_log(self.vault)

    def test_empty_signature_is_not_a_signature(self):
        envelope, _statement = transparency.build_envelope(
            "note.md", "0" * 64, {})
        envelope["signatures"] = [{"sig": ""}]
        with self.assertRaises(transparency.TransparencyError):
            transparency.parse_envelope(json.dumps(envelope).encode())



class DefaultZoneAndStatementTests(unittest.TestCase):
    def test_default_deny_zone_closed_without_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _vault(Path(tmp), entries=0)
            secret = vault / "90-assets" / "secret.md"
            secret.parent.mkdir(parents=True)
            secret.write_text("# S\nmarker\n", encoding="utf-8")
            code, report = _run_cli([
                "append", "--vault", str(vault), "--kind", "note_change",
                "--subject", "90-assets/secret.md", "--hash-subject"])
            self.assertNotEqual(code, 0, report)
            with self.assertRaises(transparency.TransparencyError):
                transparency.append_entry(
                    vault, kind="note_change", subject="notes/note-0.md",
                    content_sha256="0" * 64, log="90-assets/log.jsonl")

    def test_duplicate_subject_names_are_invalid(self):
        envelope, statement = transparency.build_envelope(
            "a.txt", "0" * 64, {})
        statement["subject"].append(
            {"name": "a.txt", "digest": {"sha256": "1" * 64}})
        envelope["payload"] = base64.b64encode(json.dumps(
            statement, sort_keys=True, separators=(",", ":")).encode()
        ).decode()
        with self.assertRaises(transparency.TransparencyError):
            transparency.parse_envelope(json.dumps(envelope).encode())

if __name__ == "__main__":
    unittest.main()
