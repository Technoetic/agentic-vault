"""Tests for v0.81.0 offline 3-way verification, AST boundary inventory, golden vectors, and contract compatibility."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
ENGINE = ROOT / "skills" / "agentic-vault" / "scripts"
for _p in (SCRIPTS, ENGINE):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import generate_protocol_vectors  # noqa: E402
import release_rebuild  # noqa: E402
import vault_transparency  # noqa: E402
import verify_boundary_inventory  # noqa: E402
import verify_contract_compat  # noqa: E402
import verify_release_claims  # noqa: E402
import verify_release_offline  # noqa: E402

GIT = shutil.which("git")
CHECKER_HEX = "5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f"


def _make_git_repo(root: Path, files: dict[str, bytes], tag: str = "v0.81.0") -> Path:
    repo = root / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env.update({
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
        "TZ": "UTC0",
    })
    for k in list(env):
        if k.upper() in ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE"):
            del env[k]
    subprocess.run([GIT, "init", "-q"], cwd=repo, env=env, check=True)
    subprocess.run([GIT, "config", "core.autocrlf", "false"], cwd=repo, env=env, check=True)
    for rel, content in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    subprocess.run([GIT, "add", "."], cwd=repo, env=env, check=True)
    subprocess.run([GIT, "commit", "-q", "-m", "init"], cwd=repo, env=env, check=True)
    subprocess.run([GIT, "tag", "-a", tag, "-m", tag], cwd=repo, env=env, check=True)
    return repo


def _valid_verification_dict(tag: str, zip_sha: str, commit: str, spec: dict | None = None) -> dict:
    def _ci(run_id: int, ts: str) -> dict:
        return {
            "run_id": run_id,
            "conclusion": "success",
            "updated_at": ts,
            "jobs": [{"name": f"j{i}", "conclusion": "success"} for i in range(12)],
        }

    obj: dict = {
        "schema": "agentic-vault/release-verification/v1",
        "tag": tag,
        "commit": commit,
        "published_at": "2026-12-17T12:00:00Z",
        "review_status": "independent_reviewed",
        "zip_sha256": zip_sha,
        "local_checks": {
            "unit_default_temp": {"tests": 100, "returncode": 0},
            "unit_long_temp_150": {
                "tests": 100,
                "returncode": 0,
                "temp_length": 150,
                "tempfile_uses_temp": True,
                "long_paths_enabled": 0,
            },
            "hypothesis_long_temp_150": {"tests": 14, "returncode": 0},
            "offline_smoke": {"passed": 23, "total": 23},
        },
        "ci": {
            "candidate": _ci(1, "2026-12-17T10:00:00Z"),
            "tag": _ci(2, "2026-12-17T10:30:00Z"),
            "master": _ci(3, "2026-12-17T11:00:00Z"),
        },
        "archive_check": {
            "sha256": zip_sha,
            "l1": {"status": "match", "given_sha256": zip_sha},
            "l2": {"status": "match"},
        },
        "certificate": {
            "checker_sha256": CHECKER_HEX,
            "false_positives": 0,
        },
    }
    if spec is not None:
        obj["rebuild_spec"] = spec
    return obj


class ThreeWayHardeningTests(unittest.TestCase):
    def test_verify_release_claims_rejects_duplicate_json_keys_in_verification(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av-v0810-claims-") as tmp:
            base = Path(tmp)
            vp = base / "verification.json"
            np = base / "v0.81.0.md"
            sp = base / "SHA256SUMS"
            vp.write_text('{"tag": "v0.81.0", "tag": "v0.80.0"}', encoding="utf-8")
            np.write_text(f"# v0.81.0\n{CHECKER_HEX}\n", encoding="utf-8")
            sp.write_text("a" * 64 + "  agentic-vault-0.81.0.zip\n", encoding="utf-8")
            proc = subprocess.run(
                [
                    sys.executable, str(SCRIPTS / "verify_release_claims.py"),
                    "--verification", str(vp),
                    "--release-note", str(np),
                    "--checksums", str(sp),
                    "--tag", "v0.81.0",
                    "--json",
                ],
                capture_output=True, text=True, encoding="utf-8", check=False,
            )
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["verdict"], "NO_VERDICT")

    def test_verify_release_claims_not_checked_and_uncaught_exception_exits_2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av-v0810-claims2-") as tmp:
            base = Path(tmp)
            ver = _valid_verification_dict("v0.81.0", "a" * 64, "b" * 40)
            ver["published_at"] = None
            vp = base / "verification.json"
            np = base / "v0.81.0.md"
            sp = base / "SHA256SUMS"
            vp.write_text(json.dumps(ver), encoding="utf-8")
            np.write_text(f"# v0.81.0\n{CHECKER_HEX}\n", encoding="utf-8")
            sp.write_text("a" * 64 + "  agentic-vault-0.81.0.zip\n", encoding="utf-8")
            idx = verify_release_claims.build_numbers_index(vp, np, sp, tag="v0.81.0")
            claims = verify_release_claims.evaluate_claims(idx)
            pub_claim = next(c for c in claims if "published_at" in c["claim"])
            self.assertTrue(pub_claim["passed"])
            self.assertEqual(pub_claim["status"], "not_checked")

            # Unexpected internal error in run() exits 2 (NO_VERDICT), never 1.
            with contextlib.redirect_stdout(io.StringIO()):
                with mock.patch.object(verify_release_claims, "main", side_effect=RuntimeError("boom")):
                    rc = verify_release_claims.run([])
            self.assertEqual(rc, 2)

    def test_transparency_verify_envelope_reports_per_condition_matrix_and_preserves_first_failure(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av-v0810-trans-") as tmp:
            base = Path(tmp)
            subj = base / "checkpoint.txt"
            subj.write_bytes(b"origin\n1\n" + b"A" * 43 + b"=\n")
            key = base / "hmac.key"
            key.write_bytes(b"0123456789abcdef0123456789abcdef")
            wrong_key = base / "wrong.key"
            wrong_key.write_bytes(b"fedcba9876543210fedcba9876543210")
            env_file = base / "env.json"
            envelope, _ = vault_transparency.build_envelope(
                subj.name,
                hashlib.sha256(subj.read_bytes()).hexdigest(),
                {"k": "v"},
                vault_transparency.DEFAULT_PREDICATE_TYPE,
            )
            env_file.write_text(json.dumps(envelope), encoding="utf-8")
            # Tamper subject AND pass wrong HMAC key -> both conditions fail, first reason preserved.
            subj.write_bytes(b"tampered")
            proc = subprocess.run(
                [
                    sys.executable, str(ENGINE / "vault_transparency.py"),
                    "verify-envelope",
                    "--envelope", str(env_file),
                    "--subject-file", str(subj),
                    "--hmac-key-file", str(wrong_key),
                ],
                capture_output=True, text=True, encoding="utf-8", check=False,
            )
            self.assertEqual(proc.returncode, 1)
            rep = json.loads(proc.stdout)
            self.assertEqual(rep["verdict"], "NOT_VERIFIED")
            self.assertEqual(rep["reason"], "subject_digest_mismatch")
            conds = {c["condition"]: c["status"] for c in rep["conditions"]}
            self.assertEqual(conds["envelope_structure"], "passed")
            self.assertEqual(conds["subject_digest"], "failed")
            self.assertEqual(conds["hmac_signature"], "failed")
            self.assertEqual(conds["external_signatures"], "not_checked")

        # Unexpected exception in transparency main() exits 2 (NO_VERDICT).
        with contextlib.redirect_stdout(io.StringIO()):
            with mock.patch.object(vault_transparency, "_cmd_verify_envelope", side_effect=RuntimeError("boom")):
                rc = vault_transparency.main(["verify-envelope", "--envelope", "unused.json"])
        self.assertEqual(rc, 2)

        # CLI usage error also includes verdict=NO_VERDICT and exits 2.
        proc_bad = subprocess.run(
            [sys.executable, str(ENGINE / "vault_transparency.py"), "verify-envelope", "--nonexistent-flag"],
            capture_output=True, text=True, encoding="utf-8", check=False,
        )
        self.assertEqual(proc_bad.returncode, 2)
        self.assertEqual(json.loads(proc_bad.stdout)["verdict"], "NO_VERDICT")

    @unittest.skipUnless(GIT, "git is not installed")
    def test_release_rebuild_strict_exit_and_unexpected_error_exit_2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av-v0810-rebuild-") as tmp:
            base = Path(tmp)
            repo = _make_git_repo(base, {"README.md": b"hello\n"}, tag="v0.81.0")
            zip_out = base / "agentic-vault-0.81.0.zip"
            proc_b = subprocess.run(
                [sys.executable, str(SCRIPTS / "release_rebuild.py"), "build", "--repo", str(repo), "--tag", "v0.81.0", "--out", str(zip_out)],
                capture_output=True, text=True, encoding="utf-8", check=False,
            )
            self.assertEqual(proc_b.returncode, 0, proc_b.stdout + proc_b.stderr)
            proc_ok = subprocess.run(
                [sys.executable, str(SCRIPTS / "release_rebuild.py"), "check", "--repo", str(repo), "--tag", "v0.81.0", "--zip", str(zip_out), "--strict-exit"],
                capture_output=True, text=True, encoding="utf-8", check=False,
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stdout + proc_ok.stderr)
            self.assertEqual(json.loads(proc_ok.stdout)["verdict"], "VERIFIED")

            bad_zip = base / "bad.zip"
            bad_zip.write_bytes(b"not a zip")
            proc_fail = subprocess.run(
                [sys.executable, str(SCRIPTS / "release_rebuild.py"), "check", "--repo", str(repo), "--tag", "v0.81.0", "--zip", str(bad_zip), "--strict-exit"],
                capture_output=True, text=True, encoding="utf-8", check=False,
            )
            self.assertEqual(proc_fail.returncode, 1)
            self.assertEqual(json.loads(proc_fail.stdout)["verdict"], "NOT_VERIFIED")

            with contextlib.redirect_stdout(io.StringIO()):
                with mock.patch.object(release_rebuild, "_check", side_effect=RuntimeError("boom")):
                    rc = release_rebuild.main(["check", "--repo", str(repo), "--tag", "v0.81.0", "--zip", str(zip_out)])
            self.assertEqual(rc, 2)


@unittest.skipUnless(GIT, "git is not installed")
class OfflineReleaseVerifierTests(unittest.TestCase):
    def test_full_end_to_end_verified_tampered_and_no_verdict(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av-v0810-offline-") as tmp:
            base = Path(tmp)
            repo = _make_git_repo(base, {"README.md": b"hello world\n", "docs/note.md": b"# Note\n"}, tag="v0.81.0")
            zip_out = base / "agentic-vault-0.81.0.zip"
            build_proc = subprocess.run(
                [sys.executable, str(SCRIPTS / "release_rebuild.py"), "build", "--repo", str(repo), "--tag", "v0.81.0", "--out", str(zip_out)],
                capture_output=True, text=True, encoding="utf-8", check=True,
            )
            spec = json.loads(build_proc.stdout)["rebuild_spec"]
            zip_sha = spec["expected_sha256"]
            commit = spec["commit"]

            ver_dict = _valid_verification_dict("v0.81.0", zip_sha, commit, spec=spec)
            vp = base / "verification.json"
            vp.write_text(json.dumps(ver_dict, indent=2) + "\n", encoding="utf-8")
            ver_sha = hashlib.sha256(vp.read_bytes()).hexdigest()

            np = base / "v0.81.0.md"
            np.write_text(f"# v0.81.0\nchecker_sha256 `{CHECKER_HEX}`\n", encoding="utf-8")

            sp = base / "SHA256SUMS"
            sp.write_bytes(
                f"{zip_sha}  agentic-vault-0.81.0.zip\n{ver_sha}  verification.json\n".encode("ascii")
            )

            # DSSE envelope with HMAC
            key = base / "hmac.key"
            key.write_bytes(b"test-offline-hmac-key-0123456789")
            env_path = base / "release.dsse.json"
            wrap_proc = subprocess.run(
                [
                    sys.executable, str(ENGINE / "vault_transparency.py"),
                    "wrap", "--subject-file", str(zip_out),
                    "--hmac-key-file", str(key),
                    "--output", str(env_path),
                ],
                capture_output=True, text=True, encoding="utf-8", check=True,
            )
            self.assertEqual(json.loads(wrap_proc.stdout)["ok"], True)

            # 1) Full clean run -> exit 0 VERIFIED
            ok_proc = subprocess.run(
                [
                    sys.executable, str(SCRIPTS / "verify_release_offline.py"),
                    "--tag", "v0.81.0",
                    "--repo", str(repo),
                    "--checksums", str(sp),
                    "--zip", str(zip_out),
                    "--verification", str(vp),
                    "--release-note", str(np),
                    "--envelope", str(env_path),
                    "--envelope-subject", str(zip_out),
                    "--hmac-key-file", str(key),
                    "--expected-checker-sha256", CHECKER_HEX,
                    "--require-independent-review",
                    "--require-lf",
                    "--json",
                ],
                capture_output=True, text=True, encoding="utf-8", check=False,
            )
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
            ok_rep = json.loads(ok_proc.stdout)
            self.assertEqual(ok_rep["verdict"], "VERIFIED")
            self.assertEqual(ok_rep["counts"]["failed"], 0)
            self.assertEqual(ok_rep["counts"]["not_checked"], 0)
            self.assertEqual(ok_rep["diffs"], [])

            # 2) Tampered checksums -> exit 1 NOT_VERIFIED with explicit field diff
            sp_bad = base / "SHA256SUMS.bad"
            sp_bad.write_bytes(
                f"{'0' * 64}  agentic-vault-0.81.0.zip\n{ver_sha}  verification.json\n".encode("ascii")
            )
            bad_proc = subprocess.run(
                [
                    sys.executable, str(SCRIPTS / "verify_release_offline.py"),
                    "--tag", "v0.81.0",
                    "--repo", str(repo),
                    "--checksums", str(sp_bad),
                    "--zip", str(zip_out),
                    "--json",
                ],
                capture_output=True, text=True, encoding="utf-8", check=False,
            )
            self.assertEqual(bad_proc.returncode, 1)
            bad_rep = json.loads(bad_proc.stdout)
            self.assertEqual(bad_rep["verdict"], "NOT_VERIFIED")
            self.assertTrue(any(d["field"] == "checksums.agentic-vault-0.81.0.zip" for d in bad_rep["diffs"]))

            # 3) Zero checks supplied -> exit 2 NO_VERDICT (never falsely VERIFIED)
            empty_proc = subprocess.run(
                [sys.executable, str(SCRIPTS / "verify_release_offline.py"), "--tag", "v0.81.0", "--json"],
                capture_output=True, text=True, encoding="utf-8", check=False,
            )
            self.assertEqual(empty_proc.returncode, 2)
            self.assertEqual(json.loads(empty_proc.stdout)["verdict"], "NO_VERDICT")

            # 4) Duplicate JSON key in verification.json -> exit 2 NO_VERDICT
            vp_dup = base / "dup.json"
            vp_dup.write_text('{"tag": "v0.81.0", "tag": "v0.80.0"}', encoding="utf-8")
            dup_proc = subprocess.run(
                [
                    sys.executable, str(SCRIPTS / "verify_release_offline.py"),
                    "--tag", "v0.81.0",
                    "--verification", str(vp_dup),
                    "--json",
                ],
                capture_output=True, text=True, encoding="utf-8", check=False,
            )
            self.assertEqual(dup_proc.returncode, 2)
            self.assertEqual(json.loads(dup_proc.stdout)["verdict"], "NO_VERDICT")

            # 5) Unexpected internal exception -> exit 2 NO_VERDICT
            with contextlib.redirect_stdout(io.StringIO()):
                with mock.patch.object(verify_release_offline, "main", side_effect=RuntimeError("boom")):
                    self.assertEqual(verify_release_offline.run([]), 2)

    def test_checksums_crlf_duplicate_and_receipt_diff_failures(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av-v0810-offline2-") as tmp:
            base = Path(tmp)
            sp_crlf = base / "SHA256SUMS"
            sp_crlf.write_bytes((("a" * 64) + "  file.zip\r\n").encode("ascii"))
            rep, rc = verify_release_offline.verify_offline(
                tag="v0.81.0", checksums_path=sp_crlf, require_lf=True
            )
            self.assertEqual(rc, 1)
            self.assertEqual(rep["verdict"], "NOT_VERIFIED")
            fmt = next(c for c in rep["conditions"] if c["condition"] == "checksums_format")
            self.assertIn("crlf_line_endings", fmt["reason"])

            sp_dup = base / "SHA256SUMS.dup"
            sp_dup.write_bytes(
                ((("a" * 64) + "  file.zip\n") + (("b" * 64) + "  file.zip\n")).encode("ascii")
            )
            rep_dup, rc_dup = verify_release_offline.verify_offline(tag="v0.81.0", checksums_path=sp_dup)
            self.assertEqual(rc_dup, 1)
            fmt_dup = next(c for c in rep_dup["conditions"] if c["condition"] == "checksums_format")
            self.assertIn("duplicate_entry", fmt_dup["reason"])

            vp = base / "verification.json"
            vp.write_text(json.dumps({"tag": "v0.80.0", "certificate": {"checker_sha256": "0" * 64}}), encoding="utf-8")
            rep_diff, rc_diff = verify_release_offline.verify_offline(
                tag="v0.81.0", verification_path=vp, expected_checker_sha256=CHECKER_HEX
            )
            self.assertEqual(rc_diff, 1)
            diff_fields = {d["field"] for d in rep_diff["diffs"]}
            self.assertIn("verification.tag", diff_fields)
            self.assertIn("verification.certificate.checker_sha256", diff_fields)

    def test_offline_verifier_closes_split_brain_bare_envelope_checksum_whitespace_and_bad_types(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av-v0810-offline3-") as tmp:
            base = Path(tmp)
            # 1) Checksums with internal whitespace or double asterisk fail format check.
            sp_ws = base / "SHA256SUMS.ws"
            sp_ws.write_bytes((("a" * 64) + "  bad name.zip\n").encode("ascii"))
            rep_ws, rc_ws = verify_release_offline.verify_offline(tag="v0.81.0", checksums_path=sp_ws)
            self.assertEqual(rc_ws, 1)
            self.assertEqual(rep_ws["verdict"], "NOT_VERIFIED")

            sp_star = base / "SHA256SUMS.star"
            sp_star.write_bytes((("a" * 64) + "  **agentic-vault-0.81.0.zip\n").encode("ascii"))
            rep_star, rc_star = verify_release_offline.verify_offline(tag="v0.81.0", checksums_path=sp_star)
            self.assertEqual(rc_star, 1)

            # 2) Contradicting SHA256SUMS vs verification.json without --zip fails closed.
            vp_clash = base / "ver_copy.json"
            vp_clash.write_text(
                json.dumps({
                    "tag": "v0.81.0",
                    "zip_sha256": "a" * 64,
                    "archive_check": "not-a-dict",
                    "certificate": ["not-a-dict"],
                    "rebuild_spec": "not-a-dict",
                }),
                encoding="utf-8",
            )
            ver_sha = hashlib.sha256(vp_clash.read_bytes()).hexdigest()
            sp_clash = base / "SHA256SUMS.clash"
            sp_clash.write_bytes(
                f"{'b' * 64}  agentic-vault-0.81.0.zip\n{ver_sha}  verification.json\n".encode("ascii")
            )
            rep_clash, rc_clash = verify_release_offline.verify_offline(
                tag="v0.81.0", checksums_path=sp_clash, verification_path=vp_clash
            )
            self.assertEqual(rc_clash, 1, rep_clash)
            self.assertEqual(rep_clash["verdict"], "NOT_VERIFIED")
            self.assertTrue(any(d["field"] == "verification.zip_sha256" for d in rep_clash["diffs"]))

            # 3) Split-brain zip/commit/checker fields and missing tag inside verification.json fail closed.
            vp_split = base / "split.json"
            vp_split.write_text(
                json.dumps({
                    "zip_sha256": "a" * 64,
                    "archive_check": {"sha256": "b" * 64},
                    "commit": "1" * 40,
                    "source_commit": "2" * 40,
                    "certificate": {"checker_sha256": CHECKER_HEX},
                    "certificate_replay": {"source": {"checker_sha256": "0" * 64}},
                }),
                encoding="utf-8",
            )
            rep_split, rc_split = verify_release_offline.verify_offline(
                tag="v0.81.0", verification_path=vp_split, expected_checker_sha256=CHECKER_HEX
            )
            self.assertEqual(rc_split, 1, rep_split)
            receipt_cond = next(c for c in rep_split["conditions"] if c["condition"] == "receipt_diff")
            self.assertIn("tag_mismatch", receipt_cond["reason"])
            self.assertIn("split_brain_zip_sha256", receipt_cond["reason"])
            self.assertIn("split_brain_commit", receipt_cond["reason"])
            self.assertIn("split_brain_checker_sha256", receipt_cond["reason"])

            # 4) Bare unsigned OR externally-signed DSSE envelope without subject/HMAC -> NO_VERDICT (exit 2).
            envelope, _ = vault_transparency.build_envelope(
                "agentic-vault-0.81.0.zip", "a" * 64, {"k": "v"}, vault_transparency.DEFAULT_PREDICATE_TYPE
            )
            env_unsigned = base / "unsigned.dsse.json"
            env_unsigned.write_text(json.dumps(envelope), encoding="utf-8")
            rep_u, rc_u = verify_release_offline.verify_offline(tag="v0.81.0", envelope_path=env_unsigned)
            self.assertEqual(rc_u, 2, rep_u)
            self.assertEqual(rep_u["verdict"], "NO_VERDICT")

            envelope["signatures"] = [{"keyid": "unverified-ext", "sig": "AAAA"}]
            env_ext = base / "ext.dsse.json"
            env_ext.write_text(json.dumps(envelope), encoding="utf-8")
            rep_e, rc_e = verify_release_offline.verify_offline(tag="v0.81.0", envelope_path=env_ext)
            self.assertEqual(rc_e, 2, rep_e)
            self.assertEqual(rep_e["verdict"], "NO_VERDICT")

            # 5) --hmac-key-file without --envelope -> NO_VERDICT (exit 2).
            with self.assertRaises(verify_release_offline.NoVerdictError):
                verify_release_offline.verify_offline(tag="v0.81.0", hmac_key_file=env_ext)

            # 6) Invalid --repo exits cleanly 2 NO_VERDICT with no traceback.
            dummy_zip = base / "agentic-vault-0.81.0.zip"
            dummy_zip.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
            proc_bad_repo = subprocess.run(
                [
                    sys.executable, str(SCRIPTS / "verify_release_offline.py"),
                    "--tag", "v0.81.0",
                    "--repo", str(base / "does-not-exist"),
                    "--zip", str(dummy_zip),
                    "--json",
                ],
                capture_output=True, text=True, encoding="utf-8", check=False,
            )
            self.assertEqual(proc_bad_repo.returncode, 2)
            self.assertEqual(json.loads(proc_bad_repo.stdout)["verdict"], "NO_VERDICT")

            # 7) Symlink refusal checked before .resolve() (mocked lstat for cross-platform determinism).
            fake_link = mock.MagicMock(st_mode=stat.S_IFLNK | 0o777, st_size=10, st_ino=1, st_dev=1)
            with mock.patch("os.lstat", return_value=fake_link):
                with self.assertRaises(verify_release_offline.NoVerdictError):
                    verify_release_offline._read_regular_bytes(sp_ws, 1024, "checksums")


class BoundaryInventoryTests(unittest.TestCase):
    def test_live_repository_passes_closed_inventory_with_zero_network_hits(self) -> None:
        report, rc = verify_boundary_inventory.check_inventory(ROOT, ROOT / "ci" / "boundary-access.tsv")
        self.assertEqual(rc, 0, report)
        self.assertEqual(report["verdict"], "VERIFIED")
        self.assertEqual(report["network_hits"], 0)
        self.assertEqual(report["test_classes_in_runtime"], [])
        self.assertTrue(report["totals_match"])

    def test_catches_unlisted_network_alias_getattr_and_test_class_in_runtime(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av-v0810-bound-") as tmp:
            repo = Path(tmp)
            scripts_dir = repo / "skills" / "agentic-vault" / "scripts"
            scripts_dir.mkdir(parents=True)
            (repo / "ci").mkdir()
            tsv = repo / "ci" / "boundary-access.tsv"
            tsv.write_bytes(b"file\tfunction\tboundary\tcount\tuse\tnote\n")

            # Clean module with type annotation only -> passes with 0 hits.
            (scripts_dir / "clean.py").write_text(
                "from __future__ import annotations\n"
                "import subprocess\n"
                "def helper(p: subprocess.Popen) -> None:\n"
                "    pass\n",
                encoding="utf-8",
            )
            rep_clean, rc_clean = verify_boundary_inventory.check_inventory(repo, tsv)
            self.assertEqual(rc_clean, 0, rep_clean)

            # Aliased network import + getattr(os, 'system') + TestCase in runtime -> fails closed (exit 1).
            (scripts_dir / "sneaky.py").write_text(
                "import unittest\n"
                "from urllib import request as req\n"
                "import os as operating_system\n"
                "def fetch():\n"
                "    return getattr(operating_system, 'system')('echo hi')\n"
                "class SneakyTest(unittest.TestCase):\n"
                "    pass\n",
                encoding="utf-8",
            )
            rep_bad, rc_bad = verify_boundary_inventory.check_inventory(repo, tsv)
            self.assertEqual(rc_bad, 1, rep_bad)
            self.assertEqual(rep_bad["verdict"], "NOT_VERIFIED")
            self.assertGreater(rep_bad["network_hits"], 0)
            self.assertEqual(len(rep_bad["test_classes_in_runtime"]), 1)
            self.assertTrue(any(u["boundary"] == "subprocess" for u in rep_bad["unlisted"]))

    def test_syntax_error_and_unexpected_crash_exit_2_no_verdict(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av-v0810-bound2-") as tmp:
            repo = Path(tmp)
            scripts_dir = repo / "skills" / "agentic-vault" / "scripts"
            scripts_dir.mkdir(parents=True)
            (scripts_dir / "broken.py").write_text("def broken(:\n", encoding="utf-8")
            (repo / "ci").mkdir()
            tsv = repo / "ci" / "boundary-access.tsv"
            tsv.write_bytes(b"file\tfunction\tboundary\tcount\tuse\tnote\n")
            proc = subprocess.run(
                [sys.executable, str(SCRIPTS / "verify_boundary_inventory.py"), "--repo", str(repo), "--tsv", str(tsv), "--check", "--json"],
                capture_output=True, text=True, encoding="utf-8", check=False,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertEqual(json.loads(proc.stdout)["verdict"], "NO_VERDICT")

            with contextlib.redirect_stdout(io.StringIO()):
                with mock.patch.object(verify_boundary_inventory, "main", side_effect=RuntimeError("boom")):
                    self.assertEqual(verify_boundary_inventory.run([]), 2)

    def test_catches_ctypes_eval_unsorted_tsv_and_invalid_use(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av-v0810-bound3-") as tmp:
            repo = Path(tmp)
            scripts_dir = repo / "skills" / "agentic-vault" / "scripts"
            scripts_dir.mkdir(parents=True)
            (repo / "ci").mkdir()
            (scripts_dir / "mod.py").write_text(
                "import ctypes\n"
                "def run_it(x):\n"
                "    return eval(x)\n",
                encoding="utf-8",
            )
            tsv = repo / "ci" / "boundary-access.tsv"
            tsv.write_bytes(
                b"file\tfunction\tboundary\tcount\tuse\tnote\n"
                b"skills/agentic-vault/scripts/mod.py\trun_it\tdynamic_exec\t1\tinvalid-use\tbad\n"
                b"skills/agentic-vault/scripts/mod.py\t<module>\tdynamic_exec\t1\tposix-atomic-ffi\tunsorted\n"
            )
            rep, rc = verify_boundary_inventory.check_inventory(repo, tsv)
            self.assertEqual(rc, 1)
            self.assertTrue(any("tsv_invalid_use" in p for p in rep["tsv_problems"]))
            self.assertIn("tsv_not_canonically_sorted", rep["tsv_problems"])

    def test_catches_evasion_vectors_multiprocessing_star_builtins_shadowing_and_annotations(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av-v0810-bound4-") as tmp:
            repo = Path(tmp)
            scripts_dir = repo / "skills" / "agentic-vault" / "scripts"
            scripts_dir.mkdir(parents=True)
            (repo / "ci").mkdir()
            tsv = repo / "ci" / "boundary-access.tsv"
            tsv.write_bytes(b"file\tfunction\tboundary\tcount\tuse\tnote\n")

            (scripts_dir / "evade.py").write_text(
                "import builtins\n"
                "import multiprocessing\n"
                "import asyncio\n"
                "import os\n"
                "from subprocess import *\n"
                "from unittest import IsolatedAsyncioTestCase as IAT\n"
                "import subprocess as sp\n"
                "if False:\n"
                "    sp = object()\n"
                "def dead_branch_shadow():\n"
                "    return sp.run(['echo'])\n"
                "def spawn_proc():\n"
                "    ctx = multiprocessing.get_context('spawn')\n"
                "    return ctx\n"
                "def bare_eval_ref():\n"
                "    g = eval\n"
                "    return g('1')\n"
                "def builtins_bypass():\n"
                "    return builtins.__import__('urllib.request')\n"
                "async def async_sub():\n"
                "    return await asyncio.create_subprocess_exec('echo')\n"
                "def live_annotation():\n"
                "    def inner(x: os.system('echo')):\n"
                "        return x\n"
                "    return inner\n"
                "class HiddenAsyncTest(IAT):\n"
                "    pass\n",
                encoding="utf-8",
            )
            rep, rc = verify_boundary_inventory.check_inventory(repo, tsv)
            self.assertEqual(rc, 1, rep)
            unlisted_by_fn = {(u["function"], u["boundary"]) for u in rep["unlisted"]}
            self.assertIn(("dead_branch_shadow", "subprocess"), unlisted_by_fn)
            self.assertIn(("spawn_proc", "subprocess"), unlisted_by_fn)
            self.assertIn(("bare_eval_ref", "dynamic_exec"), unlisted_by_fn)
            self.assertIn(("builtins_bypass", "dynamic_exec"), unlisted_by_fn)
            self.assertIn(("async_sub", "subprocess"), unlisted_by_fn)
            self.assertIn(("live_annotation", "subprocess"), unlisted_by_fn)
            self.assertIn(("<module>", "subprocess"), unlisted_by_fn)  # from subprocess import *
            self.assertEqual(len(rep["test_classes_in_runtime"]), 1)

            # Symlink refusal on TSV checked before .resolve().
            fake_link = mock.MagicMock(st_mode=stat.S_IFLNK | 0o777, st_size=10)
            with mock.patch("os.lstat", return_value=fake_link):
                with self.assertRaises(verify_boundary_inventory.InventoryError):
                    verify_boundary_inventory._read_regular_bytes(tsv, "tsv")


class GoldenVectorsTests(unittest.TestCase):
    def test_committed_protocol_vectors_match_generator_and_live_checks(self) -> None:
        vec_path = ROOT / "tests" / "fixtures" / "protocol_vectors.json"
        report, rc = generate_protocol_vectors.check_vectors_file(vec_path)
        self.assertEqual(rc, 0, report)
        self.assertTrue(report["bytes_match"])
        self.assertEqual(report["live_failures"], [])

    def test_drifted_vector_file_fails_closed_exit_1_and_missing_exits_2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av-v0810-vec-") as tmp:
            drifted = Path(tmp) / "protocol_vectors.json"
            drifted.write_text('{"schema": "agentic-vault/protocol-vectors/v1"}\n', encoding="utf-8")
            proc_drift = subprocess.run(
                [sys.executable, str(SCRIPTS / "generate_protocol_vectors.py"), "--check", "--out", str(drifted), "--json"],
                capture_output=True, text=True, encoding="utf-8", check=False,
            )
            self.assertEqual(proc_drift.returncode, 1)
            self.assertEqual(json.loads(proc_drift.stdout)["verdict"], "NOT_VERIFIED")

            proc_missing = subprocess.run(
                [sys.executable, str(SCRIPTS / "generate_protocol_vectors.py"), "--check", "--out", str(Path(tmp) / "missing.json"), "--json"],
                capture_output=True, text=True, encoding="utf-8", check=False,
            )
            self.assertEqual(proc_missing.returncode, 2)
            self.assertEqual(json.loads(proc_missing.stdout)["verdict"], "NO_VERDICT")

            # Symlink refusal on vector file checked before .resolve().
            fake_link = mock.MagicMock(st_mode=stat.S_IFLNK | 0o777, st_size=10)
            with mock.patch("os.lstat", return_value=fake_link):
                with self.assertRaises(generate_protocol_vectors.VectorError):
                    generate_protocol_vectors._read_regular_bytes(drifted, "vectors")


@unittest.skipUnless(GIT, "git is not installed")
class CrossTagContractCompatTests(unittest.TestCase):
    def test_live_tree_is_monotonic_superset_of_v0800(self) -> None:
        if not (ROOT / ".git").exists():
            self.skipTest("not running inside a Git checkout (e.g. extracted release ZIP)")
        tag_probe = subprocess.run(
            [GIT, "-C", str(ROOT), "rev-parse", "--verify", "--quiet", "refs/tags/v0.80.0^{commit}"],
            capture_output=True, text=True, check=False,
        )
        if tag_probe.returncode != 0:
            self.skipTest("baseline tag v0.80.0 is not available in this Git clone")
        report, rc = verify_contract_compat.check_contract_compatibility(ROOT, base_ref="v0.80.0")
        self.assertEqual(rc, 0, report)
        self.assertEqual(report["verdict"], "VERIFIED")
        self.assertEqual(report["regressions"], [])
        self.assertGreater(report["checked"]["cli_flags"], 100)
        self.assertGreater(report["checked"]["schemas"], 40)
        self.assertGreaterEqual(report["checked"]["mcp_tools"], 4)
        # Verify real vault_mcp_server.py resolves readOnlyHint=True for all 4 baseline tools
        # plus the v0.89.0 opt-in read-only overlay tools.
        mcp_src = (ROOT / "skills" / "agentic-vault" / "scripts" / "vault_mcp_server.py").read_text(encoding="utf-8")
        mcp_tools = verify_contract_compat.extract_mcp_tools_from_source(mcp_src)
        self.assertEqual(
            mcp_tools,
            {
                "vault_recall": True,
                "vault_read_note": True,
                "vault_list_notes": True,
                "vault_health": True,
                "vault_overlay": True,
                "vault_layer_status": True,
            },
        )

    def test_removed_flag_schema_and_command_fail_closed_unless_allowlisted(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av-v0810-compat-") as tmp:
            base = Path(tmp)
            v1_files = {
                ".claude-plugin/plugin.json": b'{"version": "0.2.0"}\n',
                "commands/vault-day.md": b"# day\n",
                "antigravity/skills/vault-day/SKILL.md": b"# skill\n",
                "scripts/verify_release_claims.py": (
                    b'SCHEMA = "agentic-vault/demo-schema/v1"\n'
                    b"import argparse\n"
                    b"def main():\n"
                    b"    p = argparse.ArgumentParser()\n"
                    b"    p.add_argument('--keep')\n"
                    b"    p.add_argument('--drop-me')\n"
                ),
            }
            repo = _make_git_repo(base, v1_files, tag="v0.1.0")
            # Remove --drop-me, remove SCHEMA, remove command.
            (repo / "scripts" / "verify_release_claims.py").write_text(
                "import argparse\ndef main():\n    p = argparse.ArgumentParser()\n    p.add_argument('--keep')\n",
                encoding="utf-8",
            )
            (repo / "commands" / "vault-day.md").unlink()

            rep_fail, rc_fail = verify_contract_compat.check_contract_compatibility(repo)
            self.assertEqual(rc_fail, 1, rep_fail)
            self.assertEqual(rep_fail["verdict"], "NOT_VERIFIED")
            surfaces = {(r["surface"], r["key"]) for r in rep_fail["regressions"]}
            self.assertIn(("cli_flag", "scripts/verify_release_claims.py:--drop-me"), surfaces)
            self.assertIn(("schema", "agentic-vault/demo-schema/v1"), surfaces)
            self.assertIn(("command", "commands/vault-day.md"), surfaces)

            # Explicit allowlist permits declared breaking changes.
            allow = base / "breaking.json"
            allow.write_text(json.dumps({
                "schema": verify_contract_compat.ALLOWLIST_SCHEMA,
                "allowed_removals": [
                    {"surface": "cli_flag", "key": "scripts/verify_release_claims.py:--drop-me", "reason": "major deprecation"},
                    {"surface": "schema", "key": "agentic-vault/demo-schema/v1", "reason": "major schema bump"},
                    {"surface": "command", "key": "commands/vault-day.md", "reason": "renamed in v1.0"},
                ],
            }), encoding="utf-8")
            rep_ok, rc_ok = verify_contract_compat.check_contract_compatibility(repo, allowlist_path=allow)
            self.assertEqual(rc_ok, 0, rep_ok)

            # Invalid ref -> exit 2 NO_VERDICT.
            proc_bad = subprocess.run(
                [sys.executable, str(SCRIPTS / "verify_contract_compat.py"), "--repo", str(repo), "--base-ref", "v9.9.9", "--json"],
                capture_output=True, text=True, encoding="utf-8", check=False,
            )
            self.assertEqual(proc_bad.returncode, 2)
            self.assertEqual(json.loads(proc_bad.stdout)["verdict"], "NO_VERDICT")

    def test_weakened_mcp_readonly_hint_and_invalid_allowlist_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="av-v0810-compat2-") as tmp:
            base = Path(tmp)
            # Match vault_mcp_server.py's real variable + dict(annotations) pattern.
            mcp_ro = (
                "def _tool_definitions():\n"
                "    annotations = {'readOnlyHint': True, 'destructiveHint': False}\n"
                "    return [{\n"
                "        'name': 'vault_health',\n"
                "        'inputSchema': {'type': 'object'},\n"
                "        'annotations': dict(annotations),\n"
                "    }]\n"
            ).encode("utf-8")
            repo = _make_git_repo(
                base,
                {
                    ".claude-plugin/plugin.json": b'{"version": "0.2.0"}\n',
                    "skills/agentic-vault/scripts/vault_mcp_server.py": mcp_ro,
                },
                tag="v0.1.0",
            )
            # Weaken readOnlyHint to False via dict copy -> must fail closed even without removal.
            (repo / "skills" / "agentic-vault" / "scripts" / "vault_mcp_server.py").write_text(
                "def _tool_definitions():\n"
                "    annotations = {'readOnlyHint': False, 'destructiveHint': False}\n"
                "    return [{\n"
                "        'name': 'vault_health',\n"
                "        'inputSchema': {'type': 'object'},\n"
                "        'annotations': dict(annotations),\n"
                "    }]\n",
                encoding="utf-8",
            )
            rep, rc = verify_contract_compat.check_contract_compatibility(repo)
            self.assertEqual(rc, 1)
            self.assertTrue(any(r["detail"] == "read_only_hint_weakened" for r in rep["regressions"]))

            bad_allow = base / "bad_allow.json"
            bad_allow.write_text('{"schema": "wrong/v1", "allowed_removals": []}', encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(SCRIPTS / "verify_contract_compat.py"), "--repo", str(repo), "--allowlist", str(bad_allow), "--json"],
                capture_output=True, text=True, encoding="utf-8", check=False,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertEqual(json.loads(proc.stdout)["verdict"], "NO_VERDICT")

            # Symlink refusal on allowlist checked before .resolve().
            fake_link = mock.MagicMock(st_mode=stat.S_IFLNK | 0o777, st_size=10)
            with mock.patch("os.lstat", return_value=fake_link):
                with self.assertRaises(verify_contract_compat.CompatError):
                    verify_contract_compat._read_regular_bytes_nofollow(bad_allow, "allowlist")


if __name__ == "__main__":
    unittest.main()
