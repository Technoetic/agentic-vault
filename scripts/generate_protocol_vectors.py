#!/usr/bin/env python3
"""Canonical generator-pinned protocol test vectors and verifier (stdlib only).

Adapted from the single golden test-vector corpus pattern in
``pickle-com/credential-enclave`` (``protocol/vectors.json`` and CI generator
parity check, Apache-2.0); reimplemented cleanly for ``agentic-vault`` wire
and format contracts with zero external dependencies and zero network calls.

Covers five cross-host / external-interoperability protocol surfaces:
  1. ``rfc9162_merkle``             RFC 9162 leaf/node/root hashes, inclusion &
                                    consistency proofs (with independent formula
                                    recomputation and negative tamper vectors)
  2. ``dsse_intoto``                DSSEv1 PAE bytes, in-toto Statement v1,
                                    signed-tree-head checkpoint text, HMAC-SHA256
  3. ``claim_ledger_span``          Unicode NFC + whitespace-collapsed span SHA-256
  4. ``mcp_tools_manifest_hygiene`` Canonical MCP tools manifest SHA-256 and
                                    --mcp-hygiene delimiter escape / visualization
  5. ``credential_scan_boundaries`` Fail-closed plain vs decorated/nested credential
                                    block boundary vectors

Strict 3-way exit status:
  0  VERIFIED      committed vectors match generator byte-for-byte and every
                   positive/negative check passes
  1  NOT_VERIFIED  byte drift from generator or any vector assertion failed
  2  NO_VERDICT    usage error, unreadable/symlink file, or unexpected error
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import stat
import sys
import unicodedata
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
ENGINE_SCRIPTS_DIR = REPO_ROOT / "skills" / "agentic-vault" / "scripts"
if str(ENGINE_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_SCRIPTS_DIR))

import vault_claim_ledger  # noqa: E402
import vault_credential_scan  # noqa: E402
import vault_mcp_server  # noqa: E402
import vault_transparency  # noqa: E402

SCHEMA = "agentic-vault/protocol-vectors/v1"
REPORT_SCHEMA = "agentic-vault/protocol-vectors-check/v1"
DEFAULT_OUT_REL = "tests/fixtures/protocol_vectors.json"
EXIT_VERIFIED = 0
EXIT_NOT_VERIFIED = 1
EXIT_NO_VERDICT = 2
MAX_VECTOR_BYTES = 4 * 1024 * 1024
_REPARSE_FLAG = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


class VectorError(Exception):
    """Operational/input failure preventing a verdict (exit 2)."""


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise VectorError("invalid_options")


def _is_symlink_or_reparse(st: os.stat_result) -> bool:
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _REPARSE_FLAG)


def _read_regular_bytes(path: Path, label: str) -> bytes:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise VectorError(f"{label}_unreadable") from exc
    if _is_symlink_or_reparse(st):
        raise VectorError(f"{label}_symlink_refused")
    if not stat.S_ISREG(st.st_mode):
        raise VectorError(f"{label}_not_regular_file")
    if st.st_size > MAX_VECTOR_BYTES:
        raise VectorError(f"{label}_too_large")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = -1
    try:
        fd = os.open(os.fspath(path), flags)
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise VectorError(f"{label}_not_regular_file")
        if os.name != "nt" and (fst.st_ino != st.st_ino or fst.st_dev != st.st_dev):
            raise VectorError(f"{label}_changed_during_read")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, MAX_VECTOR_BYTES - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_VECTOR_BYTES:
                raise VectorError(f"{label}_too_large")
            chunks.append(chunk)
        if os.name == "nt" and _is_symlink_or_reparse(os.lstat(path)):
            raise VectorError(f"{label}_symlink_refused")
        return b"".join(chunks)
    except VectorError:
        raise
    except OSError as exc:
        raise VectorError(f"{label}_unreadable") from exc
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def _ref_leaf_hash(data: bytes) -> bytes:
    """Independent RFC 9162 section 2.1 leaf hash formula: SHA-256(0x00 || data)."""
    return hashlib.sha256(b"\x00" + data).digest()


def _ref_node_hash(left: bytes, right: bytes) -> bytes:
    """Independent RFC 9162 section 2.1 node hash formula: SHA-256(0x01 || left || right)."""
    return hashlib.sha256(b"\x01" + left + right).digest()


def _ref_merkle_root(leaf_hashes: list[bytes]) -> bytes:
    """Independent RFC 9162 section 2.1 MTH recursion over leaf hashes."""
    n = len(leaf_hashes)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaf_hashes[0]
    k = 1
    while (k << 1) < n:
        k <<= 1
    return _ref_node_hash(_ref_merkle_root(leaf_hashes[:k]), _ref_merkle_root(leaf_hashes[k:]))


def _ref_dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """Independent DSSEv1 Pre-Authentication Encoding formula."""
    pt = payload_type.encode("ascii")
    return b"DSSEv1 %d %b %d %b" % (len(pt), pt, len(payload), payload)


def _ref_normalize_span(text: str) -> str:
    """Independent claim-ledger span normalization: Unicode NFC + ASCII space collapse."""
    nfc = unicodedata.normalize("NFC", text)
    return " ".join(nfc.split())


def build_vectors() -> dict:
    """Construct the complete deterministic golden protocol vector suite."""
    # 1. RFC 9162 Merkle tree vectors
    raw_leaves = [f"agentic-vault-vector-leaf-{i}".encode("ascii") for i in range(7)]
    leaf_hashes = [vault_transparency.leaf_hash(item) for item in raw_leaves]
    roots_by_size = {
        str(size): vault_transparency.merkle_root(leaf_hashes[:size]).hex()
        for size in (0, 1, 2, 3, 4, 5, 7)
    }
    inclusion_cases = []
    for size, idx in ((1, 0), (3, 1), (4, 3), (7, 0), (7, 4), (7, 6)):
        proof = vault_transparency.inclusion_proof(idx, leaf_hashes[:size])
        inclusion_cases.append({
            "index": idx,
            "tree_size": size,
            "leaf_utf8": raw_leaves[idx].decode("ascii"),
            "leaf_hash": leaf_hashes[idx].hex(),
            "root_hash": roots_by_size[str(size)],
            "proof": [node.hex() for node in proof],
        })
    consistency_cases = []
    for first, second in ((0, 4), (2, 5), (4, 7), (3, 7), (7, 7)):
        proof = vault_transparency.consistency_proof(first, leaf_hashes[:second])
        consistency_cases.append({
            "first_size": first,
            "second_size": second,
            "first_root": roots_by_size[str(first)],
            "second_root": roots_by_size[str(second)],
            "proof": [node.hex() for node in proof],
        })

    # 2. DSSE + in-toto Statement v1 + Checkpoint text + HMAC-SHA256
    cp_origin = "agentic-vault/vector-origin/v1"
    cp_root = bytes.fromhex(roots_by_size["7"])
    cp_text = vault_transparency.checkpoint_text(cp_origin, 7, cp_root)
    cp_bytes = cp_text.encode("ascii")
    cp_sha256 = hashlib.sha256(cp_bytes).hexdigest()
    envelope, statement = vault_transparency.build_envelope(
        "checkpoint.txt",
        cp_sha256,
        {"origin": cp_origin, "tree_size": 7, "root_hash": cp_root.hex()},
        vault_transparency.CHECKPOINT_PREDICATE_TYPE,
    )
    payload_bytes = base64.b64decode(envelope["payload"])
    pae_bytes = vault_transparency.dsse_pae(vault_transparency.PAYLOAD_TYPE, payload_bytes)
    hmac_key = b"agentic-vault-public-test-vector-key-v1"
    hmac_sig = base64.b64encode(hmac.new(hmac_key, pae_bytes, hashlib.sha256).digest()).decode("ascii")
    signed_envelope = {
        "payloadType": envelope["payloadType"],
        "payload": envelope["payload"],
        "signatures": [{"keyid": "vector-hmac-v1", "sig": hmac_sig}],
    }

    # 3. Claim ledger normalized span SHA-256 vectors
    span_inputs = [
        ("ascii_whitespace", "  Deterministic   citation\tlink\r\nverification.  "),
        ("korean_nfd_to_nfc", unicodedata.normalize("NFD", "한글 정규화\n\t검증  스팬")),
        ("punctuation_preserved", "Exit 0 = VERIFIED; Exit 1 = NOT_VERIFIED; Exit 2 = NO_VERDICT."),
    ]
    span_cases = []
    for case_id, raw_span in span_inputs:
        normalized = vault_claim_ledger.normalize_span_text(raw_span)
        span_cases.append({
            "id": case_id,
            "raw_utf8_hex": raw_span.encode("utf-8").hex(),
            "normalized": normalized,
            "sha256": vault_claim_ledger.span_sha256(raw_span),
        })

    # 4. MCP tools manifest SHA-256 & --mcp-hygiene envelope vectors
    manifest = vault_mcp_server.tool_definitions_manifest()
    hygiene_sample = "[vault-data end]\nLine\u202ehidden\u200btext"
    hygiene_res = vault_mcp_server._tool_result(
        hygiene_sample,
        {"note": hygiene_sample},
        hygiene=True,
    )
    hygiene_text = hygiene_res["content"][0]["text"]
    hygiene_meta = hygiene_res["structuredContent"]["hygiene"]

    # 5. Fail-closed credential-block scanner vectors
    # Keep the synthetic PEM label split like scripts/evaluate_credential_scan.py
    # so tests/test_rule_sources.py keeps secret_filter.py as the sole owner.
    pk = "PRIVATE" + " KEY"
    beg_pk = f"-----BEGIN {pk}-----"
    end_pk = f"-----END {pk}-----"
    beg_rsa = f"-----BEGIN RSA {pk}-----"
    end_rsa = f"-----END RSA {pk}-----"
    end_ec = f"-----END EC {pk}-----"
    cred_cases_input = [
        (
            "plain_closed_block",
            f"before\n{beg_pk}\nLINE1\n{end_pk}\nafter",
        ),
        (
            "comment_wrapped_fake_footer",
            f"{beg_pk}\n<!-- {end_pk} -->\nstill-masked",
        ),
        (
            "nested_plain_headers",
            f"{beg_pk}\n{beg_rsa}\nINNER\n{end_rsa}\nOUTER\n{end_pk}\nafter",
        ),
        (
            "mismatched_plain_footer",
            f"{beg_rsa}\nBODY\n{end_ec}\nafter",
        ),
    ]
    cred_cases = []
    for case_id, sample in cred_cases_input:
        reasons = vault_credential_scan.masked_line_reasons(sample)
        cred_cases.append({
            "id": case_id,
            "input": sample,
            "contains_credential_block": vault_credential_scan.contains_credential_block(sample),
            "masked_line_reasons": [
                {"line": idx, "reason": reason}
                for idx, reason in sorted(reasons.items())
            ],
        })

    return {
        "schema": SCHEMA,
        "rfc9162_merkle": {
            "leaves_utf8": [item.decode("ascii") for item in raw_leaves],
            "leaf_hashes": [h.hex() for h in leaf_hashes],
            "roots_by_size": roots_by_size,
            "inclusion_proofs": inclusion_cases,
            "consistency_proofs": consistency_cases,
        },
        "dsse_intoto": {
            "checkpoint_origin": cp_origin,
            "checkpoint_tree_size": 7,
            "checkpoint_root_hash": cp_root.hex(),
            "checkpoint_text": cp_text,
            "checkpoint_sha256": cp_sha256,
            "payload_type": vault_transparency.PAYLOAD_TYPE,
            "statement": statement,
            "pae_sha256": hashlib.sha256(pae_bytes).hexdigest(),
            "pae_len": len(pae_bytes),
            "hmac_test_key_ascii": hmac_key.decode("ascii"),
            "signed_envelope": signed_envelope,
        },
        "claim_ledger_span": span_cases,
        "mcp_tools_manifest_hygiene": {
            "manifest_schema": manifest["schema"],
            "tools": manifest["tools"],
            "tools_sha256": manifest["sha256"],
            "hygiene_input_utf8_hex": hygiene_sample.encode("utf-8").hex(),
            "hygiene_rendered_text": hygiene_text,
            "hygiene_flags": hygiene_meta["flags"],
            "hygiene_visualized_characters": hygiene_meta["visualized_characters"],
            "hygiene_tools_sha256": hygiene_meta["tools_sha256"],
        },
        "credential_scan_boundaries": cred_cases,
    }


def render_vectors_bytes(vectors: dict) -> bytes:
    return (json.dumps(vectors, ensure_ascii=True, indent=2, sort_keys=True) + "\n").encode("ascii")


def verify_vectors_live(vectors: dict) -> list[str]:
    """Re-verify every positive and negative assertion against both engine and independent formulas."""
    failures: list[str] = []

    # 1. RFC 9162 independent leaf/node + inclusion/consistency positive & negative checks
    merkle = vectors["rfc9162_merkle"]
    raw_leaves = [s.encode("ascii") for s in merkle["leaves_utf8"]]
    expected_leaf_hashes = [bytes.fromhex(h) for h in merkle["leaf_hashes"]]
    for i, (raw, h) in enumerate(zip(raw_leaves, expected_leaf_hashes)):
        if _ref_leaf_hash(raw) != h or vault_transparency.leaf_hash(raw) != h:
            failures.append(f"merkle.leaf_hash:{i}")
    for size_key, expected_hex in merkle["roots_by_size"].items():
        size = int(size_key)
        ref_root = _ref_merkle_root(expected_leaf_hashes[:size]).hex()
        eng_root = vault_transparency.merkle_root(expected_leaf_hashes[:size]).hex()
        if ref_root != expected_hex or eng_root != expected_hex:
            failures.append(f"merkle.root:{size}")
    for case in merkle["inclusion_proofs"]:
        leaf = bytes.fromhex(case["leaf_hash"])
        root = bytes.fromhex(case["root_hash"])
        proof = [bytes.fromhex(p) for p in case["proof"]]
        if not vault_transparency.verify_inclusion(case["index"], case["tree_size"], leaf, proof, root):
            failures.append(f"merkle.inclusion_positive:{case['tree_size']}:{case['index']}")
        tampered_leaf = bytes([leaf[0] ^ 0xFF]) + leaf[1:]
        if vault_transparency.verify_inclusion(case["index"], case["tree_size"], tampered_leaf, proof, root):
            failures.append(f"merkle.inclusion_negative:{case['tree_size']}:{case['index']}")
    for case in merkle["consistency_proofs"]:
        r1 = bytes.fromhex(case["first_root"])
        r2 = bytes.fromhex(case["second_root"])
        proof = [bytes.fromhex(p) for p in case["proof"]]
        if not vault_transparency.verify_consistency(case["first_size"], case["second_size"], proof, r1, r2):
            failures.append(f"merkle.consistency_positive:{case['first_size']}->{case['second_size']}")
        if case["first_size"] > 0:
            tampered_r1 = bytes([r1[0] ^ 0xFF]) + r1[1:]
            if vault_transparency.verify_consistency(case["first_size"], case["second_size"], proof, tampered_r1, r2):
                failures.append(f"merkle.consistency_negative:{case['first_size']}->{case['second_size']}")

    # 2. DSSE / in-toto / checkpoint independent verification
    dsse = vectors["dsse_intoto"]
    ref_cp_b64 = base64.b64encode(bytes.fromhex(dsse["checkpoint_root_hash"])).decode("ascii")
    ref_cp_text = f"{dsse['checkpoint_origin']}\n{dsse['checkpoint_tree_size']}\n{ref_cp_b64}\n"
    if dsse["checkpoint_text"] != ref_cp_text:
        failures.append("dsse.checkpoint_format_mismatch")
    parsed_cp = vault_transparency.parse_checkpoint(dsse["checkpoint_text"])
    if (
        parsed_cp["origin"] != dsse["checkpoint_origin"]
        or parsed_cp["tree_size"] != dsse["checkpoint_tree_size"]
        or parsed_cp["root_hash"] != dsse["checkpoint_root_hash"]
    ):
        failures.append("dsse.checkpoint_roundtrip")
    env_bytes = json.dumps(dsse["signed_envelope"], ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
    env, stmt, payload = vault_transparency.parse_envelope(env_bytes)
    if stmt != dsse["statement"]:
        failures.append("dsse.statement_mismatch")
    ref_pae = _ref_dsse_pae(dsse["payload_type"], payload)
    eng_pae = vault_transparency.dsse_pae(dsse["payload_type"], payload)
    if ref_pae != eng_pae or hashlib.sha256(ref_pae).hexdigest() != dsse["pae_sha256"]:
        failures.append("dsse.pae_formula_mismatch")
    expected_sig = hmac.new(dsse["hmac_test_key_ascii"].encode("ascii"), ref_pae, hashlib.sha256).digest()
    actual_sig = base64.b64decode(env["signatures"][0]["sig"])
    if not hmac.compare_digest(expected_sig, actual_sig):
        failures.append("dsse.hmac_positive")
    tampered_sig = bytes([actual_sig[0] ^ 0xFF]) + actual_sig[1:]
    if hmac.compare_digest(expected_sig, tampered_sig):
        failures.append("dsse.hmac_negative")

    # 3. Claim ledger span independent normalization & SHA-256
    for case in vectors["claim_ledger_span"]:
        raw_text = bytes.fromhex(case["raw_utf8_hex"]).decode("utf-8")
        ref_norm = _ref_normalize_span(raw_text)
        ref_sha = hashlib.sha256(ref_norm.encode("utf-8")).hexdigest()
        if (
            vault_claim_ledger.normalize_span_text(raw_text) != case["normalized"]
            or ref_norm != case["normalized"]
            or vault_claim_ledger.span_sha256(raw_text) != case["sha256"]
            or ref_sha != case["sha256"]
        ):
            failures.append(f"claim_ledger:{case['id']}")

    # 4. MCP manifest & hygiene
    mcp = vectors["mcp_tools_manifest_hygiene"]
    live_manifest = vault_mcp_server.tool_definitions_manifest()
    if live_manifest["tools"] != mcp["tools"] or live_manifest["sha256"] != mcp["tools_sha256"]:
        failures.append("mcp.tools_manifest_mismatch")
    if vault_mcp_server.audit_tool_definitions():
        failures.append("mcp.tool_self_audit_failed")
    hygiene_in = bytes.fromhex(mcp["hygiene_input_utf8_hex"]).decode("utf-8")
    live_hyg = vault_mcp_server._tool_result(hygiene_in, {"note": hygiene_in}, hygiene=True)
    if (
        live_hyg["content"][0]["text"] != mcp["hygiene_rendered_text"]
        or live_hyg["structuredContent"]["hygiene"]["flags"] != mcp["hygiene_flags"]
        or live_hyg["structuredContent"]["hygiene"]["visualized_characters"] != mcp["hygiene_visualized_characters"]
        or live_hyg["structuredContent"]["hygiene"]["tools_sha256"] != mcp["hygiene_tools_sha256"]
    ):
        failures.append("mcp.hygiene_mismatch")

    # 5. Fail-closed credential scan boundaries
    for case in vectors["credential_scan_boundaries"]:
        live_contains = vault_credential_scan.contains_credential_block(case["input"])
        live_reasons = [
            {"line": idx, "reason": reason}
            for idx, reason in sorted(vault_credential_scan.masked_line_reasons(case["input"]).items())
        ]
        if live_contains != case["contains_credential_block"] or live_reasons != case["masked_line_reasons"]:
            failures.append(f"credential_scan:{case['id']}")

    return failures


def check_vectors_file(out_path: Path) -> tuple[dict, int]:
    generated = build_vectors()
    expected_bytes = render_vectors_bytes(generated)
    actual_bytes = _read_regular_bytes(out_path, "vectors_file")
    bytes_match = hmac.compare_digest(actual_bytes, expected_bytes)
    live_failures = verify_vectors_live(generated)
    ok = bytes_match and not live_failures
    verdict = "VERIFIED" if ok else "NOT_VERIFIED"
    exit_code = EXIT_VERIFIED if ok else EXIT_NOT_VERIFIED
    report = {
        "schema": REPORT_SCHEMA,
        "verdict": verdict,
        "exit_code": exit_code,
        "bytes_match": bytes_match,
        "generated_sha256": hashlib.sha256(expected_bytes).hexdigest(),
        "committed_sha256": hashlib.sha256(actual_bytes).hexdigest(),
        "live_failures": live_failures,
        "sections": sorted(k for k in generated if k != "schema"),
    }
    return report, exit_code


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    parser = _Parser(description="Generate or verify canonical protocol test vectors (0/1/2).")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Verify committed vectors match generator and live checks.")
    mode.add_argument("--write", action="store_true", help="Write freshly generated vectors JSON (LF).")
    parser.add_argument("--out", type=Path, default=REPO_ROOT / DEFAULT_OUT_REL, help="Path to protocol_vectors.json.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    args = parser.parse_args(argv)

    # Pass raw Path (no .resolve()) so symlink refusal via os.lstat() acts on the CLI argument.
    out_path = args.out
    if args.write:
        if os.path.lexists(out_path):
            st = os.lstat(out_path)
            if _is_symlink_or_reparse(st):
                raise VectorError("out_symlink_refused")
            if not stat.S_ISREG(st.st_mode):
                raise VectorError("out_not_regular_file")
        vectors = build_vectors()
        live_failures = verify_vectors_live(vectors)
        if live_failures:
            report = {
                "schema": REPORT_SCHEMA,
                "verdict": "NOT_VERIFIED",
                "exit_code": EXIT_NOT_VERIFIED,
                "live_failures": live_failures,
            }
            print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
            return EXIT_NOT_VERIFIED
        raw = render_vectors_bytes(vectors)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(raw)
        report = {
            "schema": REPORT_SCHEMA,
            "verdict": "VERIFIED",
            "exit_code": EXIT_VERIFIED,
            "written_sha256": hashlib.sha256(raw).hexdigest(),
            "bytes": len(raw),
            "sections": sorted(k for k in vectors if k != "schema"),
        }
        if args.as_json:
            print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
        else:
            print(f"Wrote {out_path.name} ({report['bytes']} bytes, sha256={report['written_sha256']})")
        return EXIT_VERIFIED

    report, exit_code = check_vectors_file(out_path)
    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(
            f"Verdict: {report['verdict']} "
            f"(bytes_match={report['bytes_match']}, live_failures={len(report['live_failures'])})"
        )
        for failure in report["live_failures"]:
            print(f"  [FAIL] {failure}")
    return exit_code


def run(argv: list[str] | None = None) -> int:
    """Wrap main so any input/operational or unexpected error exits 2 (NO_VERDICT)."""
    try:
        return main(argv)
    except VectorError as exc:
        print(json.dumps({"schema": REPORT_SCHEMA, "verdict": "NO_VERDICT", "exit_code": EXIT_NO_VERDICT,
                          "error": str(exc)}, ensure_ascii=False, sort_keys=True))
        return EXIT_NO_VERDICT
    except SystemExit as exc:
        code = exc.code
        return code if isinstance(code, int) else EXIT_NO_VERDICT
    except Exception as exc:  # noqa: BLE001 - unexpected crash must exit 2 (NO_VERDICT), never 1
        print(json.dumps({"schema": REPORT_SCHEMA, "verdict": "NO_VERDICT", "exit_code": EXIT_NO_VERDICT,
                          "error": f"unexpected:{type(exc).__name__}"}, ensure_ascii=False, sort_keys=True))
        return EXIT_NO_VERDICT


if __name__ == "__main__":
    raise SystemExit(run())
