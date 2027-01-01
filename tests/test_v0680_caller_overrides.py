"""Regression tests for agentic-vault v0.68.0 caller-enforced verification overrides.

Covers the three stdlib-only caller-enforcement surfaces inspired by
anthropics/formal-math (.github/scripts/comparator-check.sh#L131-L136, Apache-2.0):
1. vault_coverage.py check (--require-independent-review, --forbid-permitted-gaps, --allow-permitted-gap)
2. vault_staged_evaluation.py evaluate & vault_improvement_cycles.py audit (--require-independent)
3. scripts/verify_doc_code_parity.py --audit-report (--forbid-not-read, --require-read-clean)
"""
from __future__ import annotations

import hashlib
import importlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = REPO_ROOT / "skills" / "agentic-vault" / "scripts"
DEV_SCRIPTS = REPO_ROOT / "scripts"
for p in (str(SCRIPTS), str(DEV_SCRIPTS)):
    if p not in sys.path:
        sys.path.insert(0, p)

import vault_coverage as coverage  # noqa: E402
import vault_evidence as evidence  # noqa: E402
import vault_improvement_cycles as cycles  # noqa: E402
import vault_staged_evaluation as staged  # noqa: E402
import vault_task_contracts as contracts  # noqa: E402
import verify_doc_code_parity as doc_parity  # noqa: E402


class VaultCoverageCallerOverrideTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="av0680_cov_")
        self.addCleanup(self.tmp.cleanup)
        self.vault = Path(self.tmp.name).resolve() / "vault"
        self.vault.mkdir()
        self._write_json("00-meta/vault-config.json", {"deny_zones": ["private"], "exclude_dirs": ["excluded"]})
        self._write("notes/result.md", "# Result\n")
        self._write("output/check.log", "Check passed.\n")
        self.manifest = {
            "version": 1,
            "task": "T-068",
            "requirements": ["REQ-001"],
            "acceptance": [{"id": "AC-001", "requirements": ["REQ-001"], "checks": ["C-001", "C-002"]}],
            "required_checks": ["C-001", "C-002"],
        }

    def _write(self, rel: str, raw: str | bytes) -> Path:
        path = self.vault / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw.encode("utf-8") if isinstance(raw, str) else raw)
        return path

    def _write_json(self, rel: str, obj: object) -> Path:
        return self._write(rel, json.dumps(obj, ensure_ascii=True, allow_nan=False))

    def _receipt(self, checks=None, *, pending: bool = False) -> str:
        store = evidence.Store(self.vault)
        rec = evidence.snapshot(
            store,
            SimpleNamespace(task="T-068", objective="Verify v0.68.0 overrides.", artifact=["notes/result.md"]),
        )
        if not pending:
            checks = checks if checks is not None else [("C-001", "verified"), ("C-002", "verified")]
            report = {
                "verifier": "fixture-host",
                "checks": [
                    {
                        "id": ident,
                        "claim": "Fixture claim.",
                        "status": status,
                        "method": "Fixture method.",
                        "observed": "Fixture observation.",
                        "evidence": ["output/check.log"],
                        "preserve": "Keep condition." if status == "verified" else "",
                        "next_check": "" if status == "verified" else "Recheck.",
                    }
                    for ident, status in checks
                ],
                "next_action": "Review.",
            }
            path = f"input/native-{rec['id']}.json"
            self._write_json(path, report)
            evidence.record(store, rec["id"], path)
        return rec["id"]

    def _run(self, record_id: str, **kwargs):
        self._write_json("input/coverage.json", self.manifest)
        return coverage.check(self.vault, "input/coverage.json", record_id, **kwargs)

    def test_default_behavior_omits_caller_overrides_and_remains_compatible(self):
        rec_id = self._receipt()
        res = self._run(rec_id)
        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], "complete")
        self.assertNotIn("caller_overrides", res)
        self.assertFalse(res["independent_reviewed"])

    def test_require_independent_review_blocks_unchecked_manifest_and_passes_reviewed(self):
        rec_id = self._receipt()
        blocked = self._run(rec_id, require_independent_review=True)
        self.assertFalse(blocked["ok"])
        self.assertEqual(blocked["status"], "incomplete")
        self.assertIn({"code": "independent_review_required"}, blocked["issues"])
        self.assertEqual(blocked["caller_overrides"], {"require_independent_review": True})

        self.manifest["review_status"] = "independent_reviewed"
        passed = self._run(rec_id, require_independent_review=True)
        self.assertTrue(passed["ok"], passed["issues"])
        self.assertEqual(passed["status"], "complete")
        self.assertEqual(passed["caller_overrides"], {"require_independent_review": True})

    def test_forbid_permitted_gaps_rejects_declared_exemption_even_when_all_checks_verified(self):
        self.manifest["permitted_gaps"] = ["C-002"]
        # Even when C-002 is actually verified, declaring an unapproved permitted_gap fails closed.
        verified_rec = self._receipt([("C-001", "verified"), ("C-002", "verified")])
        res_verified = self._run(verified_rec, forbid_permitted_gaps=True)
        self.assertFalse(res_verified["ok"])
        self.assertEqual(res_verified["status"], "incomplete")
        self.assertIn({"code": "disallowed_permitted_gap", "id": "C-002"}, res_verified["issues"])
        self.assertEqual(res_verified["caller_overrides"], {"forbid_permitted_gaps": True})

        # When C-002 has status gap, it is BOTH disallowed_permitted_gap AND unsupported_outcome (not excused).
        gap_rec = self._receipt([("C-001", "verified"), ("C-002", "gap")])
        res_gap = self._run(gap_rec, forbid_permitted_gaps=True)
        self.assertFalse(res_gap["ok"])
        self.assertIn({"code": "disallowed_permitted_gap", "id": "C-002"}, res_gap["issues"])
        self.assertIn({"code": "unsupported_outcome", "id": "C-002"}, res_gap["issues"])
        self.assertEqual(res_gap["permitted_gaps_used"], [])

        # Empty permitted_gaps passes under --forbid-permitted-gaps.
        self.manifest["permitted_gaps"] = []
        ok_res = self._run(verified_rec, forbid_permitted_gaps=True)
        self.assertTrue(ok_res["ok"], ok_res["issues"])
        self.assertEqual(ok_res["caller_overrides"], {"forbid_permitted_gaps": True})

    def test_allow_permitted_gap_enforces_closed_caller_subset(self):
        self.manifest["permitted_gaps"] = ["C-002"]
        gap_rec = self._receipt([("C-001", "verified"), ("C-002", "gap")])

        # Approved subset passes and records caller_overrides.
        ok_res = self._run(gap_rec, allowed_permitted_gaps=["C-002"])
        self.assertTrue(ok_res["ok"], ok_res["issues"])
        self.assertEqual(ok_res["permitted_gaps_used"], ["C-002"])
        self.assertEqual(ok_res["caller_overrides"], {"allowed_permitted_gaps": ["C-002"]})

        # Unapproved gap fails closed.
        bad_res = self._run(gap_rec, allowed_permitted_gaps=["C-001"])
        self.assertFalse(bad_res["ok"])
        self.assertIn({"code": "disallowed_permitted_gap", "id": "C-002"}, bad_res["issues"])
        self.assertIn({"code": "unsupported_outcome", "id": "C-002"}, bad_res["issues"])
        self.assertEqual(bad_res["permitted_gaps_used"], [])

        # Manifest declaring a superset of caller allowlist fails closed.
        self.manifest["permitted_gaps"] = ["C-001", "C-002"]
        superset_res = self._run(gap_rec, allowed_permitted_gaps=["C-002"])
        self.assertFalse(superset_res["ok"])
        self.assertIn({"code": "disallowed_permitted_gap", "id": "C-001"}, superset_res["issues"])

        # Empty allowlist tuple forbids all declared permitted_gaps.
        self.manifest["permitted_gaps"] = ["C-002"]
        empty_res = self._run(gap_rec, allowed_permitted_gaps=())
        self.assertFalse(empty_res["ok"])
        self.assertIn({"code": "disallowed_permitted_gap", "id": "C-002"}, empty_res["issues"])

    def test_invalid_conflicting_and_sensitive_override_options_fail_closed_without_echo(self):
        rec_id = self._receipt()
        with self.assertRaisesRegex(coverage.CoverageError, "conflicting_permitted_gap_options"):
            self._run(rec_id, forbid_permitted_gaps=True, allowed_permitted_gaps=["C-002"])
        with self.assertRaisesRegex(coverage.CoverageError, "invalid_override_options"):
            self._run(rec_id, require_independent_review=1)  # type: ignore[arg-type]
        with self.assertRaisesRegex(coverage.CoverageError, "invalid_override_options"):
            self._run(rec_id, allowed_permitted_gaps="C-002")  # bare string rejected
        secret = "sk-" + "z" * 48
        with self.assertRaises(coverage.CoverageError) as ctx:
            self._run(rec_id, allowed_permitted_gaps=[secret])
        self.assertEqual(str(ctx.exception), "invalid_id")
        self.assertNotIn(secret, str(ctx.exception))

    def test_cli_flags_exit_codes_and_content_free_arg_errors(self):
        rec_id = self._receipt([("C-001", "verified"), ("C-002", "gap")])
        self.manifest["permitted_gaps"] = ["C-002"]
        self._write_json("input/coverage.json", self.manifest)
        script = SCRIPTS / "vault_coverage.py"
        base = [
            sys.executable, str(script), "--vault", str(self.vault),
            "check", "--manifest", "input/coverage.json", "--evidence", rec_id,
        ]

        # Fails closed with --require-independent-review (exit 1).
        p1 = subprocess.run(base + ["--require-independent-review"], capture_output=True, text=True, timeout=120)
        self.assertEqual(p1.returncode, 1, p1.stdout + p1.stderr)
        self.assertEqual(p1.stderr, "")
        self.assertIn({"code": "independent_review_required"}, json.loads(p1.stdout)["issues"])

        # Passes with --allow-permitted-gap C-002 (exit 0).
        p2 = subprocess.run(base + ["--allow-permitted-gap", "C-002"], capture_output=True, text=True, timeout=120)
        self.assertEqual(p2.returncode, 0, p2.stdout + p2.stderr)
        self.assertEqual(json.loads(p2.stdout)["caller_overrides"], {"allowed_permitted_gaps": ["C-002"]})

        # Conflicting --forbid-permitted-gaps + --allow-permitted-gap exits 2.
        p3 = subprocess.run(
            base + ["--forbid-permitted-gaps", "--allow-permitted-gap", "C-002"],
            capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(p3.returncode, 2)
        self.assertEqual(json.loads(p3.stdout)["error"], "conflicting_permitted_gap_options")

        # Unknown CLI flag never echoes raw secret token (content-free _ArgumentParser).
        secret_flag = "--sk-" + "q" * 32
        p4 = subprocess.run(base + [secret_flag], capture_output=True, text=True, timeout=120)
        self.assertEqual(p4.returncode, 2)
        self.assertEqual(p4.stderr, "")
        self.assertNotIn(secret_flag, p4.stdout)
        self.assertEqual(json.loads(p4.stdout)["error"], "invalid_cli_arguments")


class StagedAndCycleCallerOverrideTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="av0680_stg_")
        self.addCleanup(self.tmp.cleanup)
        self.vault = Path(self.tmp.name).resolve() / "vault"
        self.vault.mkdir()
        self._write_json("00-meta/vault-config.json", {"deny_zones": ["private"], "exclude_dirs": ["excluded"]})
        self._write("notes/request.md", "Goal.\nScope.\nAcceptance passes.\n")
        self._write("notes/result.md", "# Result\n")
        self._write("output/check.log", "Passed.\n")
        self._write("output/semantic.md", "Semantic reviewer supports criteria.\n")
        self._write("output/independent.md", "Independent reviewer supports criteria.\n")
        contract_input = {
            "version": 1,
            "task": "T-068",
            "fields": [
                {
                    "id": ident,
                    "kind": kind,
                    "text": text,
                    "origin": "user_request",
                    "status": "confirmed",
                    "sources": [{"path": "notes/request.md", "excerpt": text}],
                }
                for ident, kind, text in [
                    ("GOAL-001", "goal", "Goal."),
                    ("SCOPE-001", "scope", "Scope."),
                    ("AC-001", "acceptance", "Acceptance passes."),
                ]
            ],
            "questions": [],
        }
        self._write_json("input/contract.json", contract_input)
        self.contract_id = contracts.capture(self.vault, "input/contract.json")["contract_id"]
        self._write_json(
            "input/coverage.json",
            {
                "version": 1,
                "task": "T-068",
                "requirements": ["REQ-001"],
                "acceptance": [{"id": "AC-001", "requirements": ["REQ-001"], "checks": ["C-001"]}],
                "required_checks": ["C-001"],
            },
        )
        store = evidence.Store(self.vault)
        rec = evidence.snapshot(
            store, SimpleNamespace(task="T-068", objective="Check.", artifact=["notes/result.md"])
        )
        self._write_json(
            "input/native.json",
            {
                "verifier": "fixture-host",
                "checks": [
                    {
                        "id": "C-001",
                        "claim": "Criterion holds.",
                        "status": "verified",
                        "method": "Fixture method.",
                        "observed": "Fixture observed.",
                        "evidence": ["output/check.log"],
                        "preserve": "Keep.",
                        "next_check": "",
                    }
                ],
                "next_action": "Done.",
            },
        )
        evidence.record(store, rec["id"], "input/native.json")
        self.evidence_id = rec["id"]

    def _write(self, rel: str, raw: str | bytes) -> Path:
        path = self.vault / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw.encode("utf-8") if isinstance(raw, str) else raw)
        return path

    def _write_json(self, rel: str, obj: object) -> Path:
        return self._write(rel, json.dumps(obj, ensure_ascii=True, allow_nan=False))

    def _source(self, rel: str) -> dict[str, str]:
        return {"path": rel, "sha256": hashlib.sha256((self.vault / rel).read_bytes()).hexdigest()}

    def _write_staged(self, rel: str, *, independent_status: str = "not_run", independent_required: bool = False):
        ind_source = None if independent_status == "not_run" else self._source("output/independent.md")
        self._write_json(
            rel,
            {
                "version": 1,
                "contract_id": self.contract_id,
                "evidence_id": self.evidence_id,
                "coverage_manifest": "input/coverage.json",
                "mechanical": [{"check_id": "C-001", "status": "passed", "source": self._source("output/check.log")}],
                "reviews": [
                    {
                        "kind": "semantic",
                        "status": "support",
                        "acceptance_ids": ["AC-001"],
                        "source": self._source("output/semantic.md"),
                    },
                    {
                        "kind": "independent",
                        "status": independent_status,
                        "acceptance_ids": ["AC-001"],
                        "source": ind_source,
                    },
                ],
                "independent_required": independent_required,
            },
        )

    def test_staged_require_independent_defeats_self_declared_false_and_separates_fingerprint(self):
        self._write_staged("input/staged.json", independent_status="not_run", independent_required=False)

        # Default passes without caller_overrides.
        default_res = staged.evaluate(self.vault, "input/staged.json")
        self.assertTrue(default_res["ok"])
        self.assertEqual(default_res["status"], "passed")
        self.assertNotIn("caller_overrides", default_res)
        self.assertNotIn("effective_independent_required", default_res)

        # Caller --require-independent forces unverified and separates fingerprint.
        forced = staged.evaluate(self.vault, "input/staged.json", require_independent=True)
        self.assertFalse(forced["ok"])
        self.assertEqual(forced["status"], "unverified")
        self.assertFalse(forced["independent_required"])
        self.assertTrue(forced["effective_independent_required"])
        self.assertEqual(forced["caller_overrides"], {"require_independent": True})
        self.assertIn({"code": "required_review_not_supported"}, forced["issues"])
        self.assertEqual(forced["acceptance_results"][0]["status"], "unverified")
        self.assertNotEqual(forced["fingerprint"], default_res["fingerprint"])

        # With independent support, --require-independent passes.
        self._write_staged("input/staged-ok.json", independent_status="support", independent_required=False)
        passed = staged.evaluate(self.vault, "input/staged-ok.json", require_independent=True)
        self.assertTrue(passed["ok"])
        self.assertEqual(passed["status"], "passed")
        self.assertTrue(passed["effective_independent_required"])
        self.assertEqual(passed["caller_overrides"], {"require_independent": True})

        # Withhold still produces blocked precedence under --require-independent.
        self._write_staged("input/staged-withhold.json", independent_status="withhold", independent_required=False)
        blocked = staged.evaluate(self.vault, "input/staged-withhold.json", require_independent=True)
        self.assertFalse(blocked["ok"])
        self.assertEqual(blocked["status"], "blocked")
        self.assertEqual(blocked["caller_overrides"], {"require_independent": True})

        # Non-bool option rejected fail-closed.
        with self.assertRaisesRegex(staged.EvaluationError, "invalid_override_options"):
            staged.evaluate(self.vault, "input/staged.json", require_independent=1)  # type: ignore[arg-type]

    def test_staged_stale_contract_short_circuit_preserves_caller_overrides(self):
        self._write_staged("input/staged.json", independent_status="support", independent_required=False)
        contracts.revise(self.vault, self.contract_id, "input/contract.json")
        res_default = staged.evaluate(self.vault, "input/staged.json")
        res_forced = staged.evaluate(self.vault, "input/staged.json", require_independent=True)
        self.assertEqual(res_default["status"], "stale")
        self.assertNotIn("caller_overrides", res_default)
        self.assertEqual(res_forced["status"], "stale")
        self.assertTrue(res_forced["effective_independent_required"])
        self.assertEqual(res_forced["caller_overrides"], {"require_independent": True})
        self.assertNotEqual(res_forced["fingerprint"], res_default["fingerprint"])

    def test_improvement_cycles_propagates_require_independent_cli_and_api(self):
        self._write_staged("input/eval-1.json", independent_status="not_run", independent_required=False)
        self._write_staged("input/eval-2.json", independent_status="support", independent_required=False)
        self._write_json(
            "input/cycle-single.json",
            {
                "version": 1,
                "contract_id": self.contract_id,
                "max_generations": 1,
                "generations": [{"id": 1, "evaluation_report": "input/eval-1.json", "cost_microusd": 10}],
            },
        )
        # Default succeeds on generation 1.
        default_out = cycles.audit(self.vault, "input/cycle-single.json")
        self.assertTrue(default_out["success"])
        self.assertNotIn("caller_overrides", default_out)

        # With --require-independent, generation 1 is unverified -> stops at max_generations without success.
        forced_out = cycles.audit(self.vault, "input/cycle-single.json", require_independent=True)
        self.assertFalse(forced_out["success"])
        self.assertEqual((forced_out["status"], forced_out["reason"]), ("stopped", "max_generations"))
        self.assertEqual(forced_out["observations"][0]["status"], "unverified")
        self.assertEqual(forced_out["caller_overrides"], {"require_independent": True})

        # Multi-generation cycle: gen 1 unverified -> gen 2 supported -> succeeds on gen 2!
        self._write_json(
            "input/cycle-two.json",
            {
                "version": 1,
                "contract_id": self.contract_id,
                "max_generations": 2,
                "generations": [
                    {"id": 1, "evaluation_report": "input/eval-1.json", "cost_microusd": 10},
                    {"id": 2, "evaluation_report": "input/eval-2.json", "cost_microusd": 10},
                ],
            },
        )
        two_out = cycles.audit(self.vault, "input/cycle-two.json", require_independent=True)
        self.assertTrue(two_out["success"])
        self.assertEqual(two_out["terminal_generation"], 2)
        self.assertEqual(two_out["observations"][0]["status"], "unverified")
        self.assertEqual(two_out["observations"][1]["status"], "passed")
        self.assertEqual(two_out["caller_overrides"], {"require_independent": True})

        # CLI check for both staged and cycles.
        p_staged = subprocess.run(
            [
                sys.executable, str(SCRIPTS / "vault_staged_evaluation.py"),
                "--vault", str(self.vault), "evaluate", "--input", "input/eval-1.json", "--require-independent",
            ],
            capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(p_staged.returncode, 1)
        self.assertEqual(json.loads(p_staged.stdout)["status"], "unverified")

        p_cycle = subprocess.run(
            [
                sys.executable, str(SCRIPTS / "vault_improvement_cycles.py"),
                "--vault", str(self.vault), "audit", "--input", "input/cycle-single.json", "--require-independent",
            ],
            capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(p_cycle.returncode, 0)
        parsed = json.loads(p_cycle.stdout)
        self.assertFalse(parsed["success"])
        self.assertEqual(parsed["caller_overrides"], {"require_independent": True})


class DocParityAuditOverrideTests(unittest.TestCase):
    def _sample_report(self, *, read_clean=None, not_read=None):
        return {
            "schema": doc_parity.AUDIT_REPORT_SCHEMA,
            "verdict": "PASS",
            "claims_checked": {"forward_checked": True, "reverse_checked": True},
            "coverage": {
                "read_clean": read_clean if read_clean is not None else ["skills/agentic-vault/scripts/vault_coverage.py"],
                "not_read": not_read if not_read is not None else [],
                "out_of_scope": [],
            },
            "findings": [],
        }

    def test_forbid_not_read_and_require_read_clean_validate_fail_closed(self):
        with_not_read = self._sample_report(not_read=["skills/agentic-vault/scripts/vault_staged_evaluation.py"])
        # Default passes without caller_overrides.
        default_res = doc_parity.validate_audit_report(with_not_read)
        self.assertTrue(default_res["ok"])
        self.assertNotIn("caller_overrides", default_res)

        # --forbid-not-read rejects non-empty not_read.
        forbid_res = doc_parity.validate_audit_report(with_not_read, forbid_not_read=True)
        self.assertFalse(forbid_res["ok"])
        self.assertIn("not_read_forbidden", forbid_res["errors"])
        self.assertEqual(forbid_res["caller_overrides"], {"forbid_not_read": True})

        # --require-read-clean fails when target path is absent from read_clean.
        req_res = doc_parity.validate_audit_report(
            with_not_read,
            required_read_clean=["skills/agentic-vault/scripts/vault_staged_evaluation.py"],
        )
        self.assertFalse(req_res["ok"])
        self.assertIn(
            "missing_required_read_clean:skills/agentic-vault/scripts/vault_staged_evaluation.py",
            req_res["errors"],
        )

        # Passes when all required paths are in read_clean and not_read is empty.
        clean = self._sample_report(
            read_clean=[
                "skills/agentic-vault/scripts/vault_coverage.py",
                "skills/agentic-vault/scripts/vault_staged_evaluation.py",
            ],
            not_read=[],
        )
        ok_res = doc_parity.validate_audit_report(
            clean,
            forbid_not_read=True,
            required_read_clean=["skills/agentic-vault/scripts/vault_coverage.py"],
        )
        self.assertTrue(ok_res["ok"], ok_res["errors"])
        self.assertEqual(
            ok_res["caller_overrides"],
            {
                "forbid_not_read": True,
                "required_read_clean": ["skills/agentic-vault/scripts/vault_coverage.py"],
            },
        )

    def test_audit_overrides_without_audit_report_or_unsafe_paths_fail_closed_exit_2(self):
        with self.assertRaisesRegex(ValueError, "audit_override_requires_audit_report"):
            doc_parity.run_parity_gate(REPO_ROOT, forbid_not_read=True)
        with self.assertRaisesRegex(ValueError, "audit_override_requires_audit_report"):
            doc_parity.run_parity_gate(REPO_ROOT, required_read_clean=["scripts/verify_doc_code_parity.py"])

        for bad in (
            "",
            "   ",
            "../escape.py",
            "/etc/passwd",
            r"skills\vault_coverage.py",
            "C:/vault_coverage.py",
            "skills/./vault_coverage.py",
            "skills/a\x00b.py",
            "skills/vault_coverage.py\n",
            "\tskills/vault_coverage.py",
            " skills/vault_coverage.py",
            "skills/vault_coverage.py ",
            "skills/a\x7fb.py",
            "skills/a\u202eb.py",
        ):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ValueError, "invalid_required_read_clean"):
                    doc_parity.validate_audit_report(self._sample_report(), required_read_clean=[bad])

        # CLI without --audit-report exits 2.
        p = subprocess.run(
            [sys.executable, str(DEV_SCRIPTS / "verify_doc_code_parity.py"), "--repo", str(REPO_ROOT), "--forbid-not-read"],
            capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(p.returncode, 2)
        self.assertEqual(json.loads(p.stdout)["status"], "error")

    def test_live_repo_parity_gate_passes_with_18_core_scripts(self):
        report = doc_parity.run_parity_gate(REPO_ROOT)
        self.assertEqual(report["status"], "pass", json.dumps(report, indent=2))
        self.assertGreaterEqual(report["cli_flag_parity"]["scripts_checked"], 18)


if __name__ == "__main__":
    unittest.main()
