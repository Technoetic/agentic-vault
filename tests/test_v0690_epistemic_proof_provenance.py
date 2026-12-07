"""Regression tests for v0.69.0 opt-in epistemic, PROOF, and provenance hardening."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = REPO_ROOT / "skills" / "agentic-vault" / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import vault_assembly
import vault_evidence
import vault_healthcheck
import vault_impact
import vault_ontology
import vault_ontology_cli
import vault_ontology_query
import vault_recall
import vault_recall_support
import vault_review_plan
import vault_task_contracts
import vault_warning_policy


CHECKER_SHA256_V0550 = "3754f606efe8d48c55d5a835bf78552dc9deb6379673d883c5cb9eb56010e79d"


def _load_script(relpath: str, name: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / relpath)
    module = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    spec.loader.exec_module(module)
    return module


def _write_json(path: Path, obj: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def _write_text(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


class ProofLadderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="av-v0690-proof-")
        self.addCleanup(self.tmp.cleanup)
        self.vault = Path(self.tmp.name).resolve()
        _write_json(self.vault / "00-meta/vault-config.json", {
            "required_keys": ["title"], "enums": {}, "deny_zones": ["10-inbox/_processed"],
        })
        _write_text(self.vault / "20-knowledge/target.md", "# Target\nValue: 42\n")
        _write_text(self.vault / "00-meta/ev1.txt", "test run 1: ok\n")
        _write_text(self.vault / "00-meta/ev2.txt", "test run 2: ok\n")

    def _run_cli(self, *args: str) -> tuple[int, dict]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = vault_evidence.main(["--vault", str(self.vault), *args])
        return rc, json.loads(out.getvalue())

    def _snapshot(self) -> str:
        rc, res = self._run_cli(
            "snapshot", "--task", "t-1", "--objective", "Verify target",
            "--artifact", "20-knowledge/target.md",
        )
        self.assertEqual(rc, 0)
        return res["id"]

    def _record(self, rec_id: str, report: dict, name: str = "00-meta/rep.json") -> None:
        _write_json(self.vault / name, report)
        rc, res = self._run_cli("record", rec_id, "--report", name)
        self.assertEqual(rc, 0, res)

    def test_default_check_and_handoff_omit_proof_ladder(self) -> None:
        rec_id = self._snapshot()
        rc, res = self._run_cli("check", rec_id)
        self.assertEqual(rc, 1)
        self.assertNotIn("proof_ladder", res)
        rc2, res2 = self._run_cli("handoff", rec_id)
        self.assertEqual(rc2, 1)
        self.assertNotIn("proof_ladder", res2)

    def test_proof_ladder_levels_l1_through_l6(self) -> None:
        # L1: pending snapshot
        rec1 = self._snapshot()
        rc, r1 = self._run_cli("check", rec1, "--proof-level")
        self.assertEqual(rc, 1)
        self.assertEqual(r1["proof_ladder"]["level"], 1)
        self.assertEqual(r1["proof_ladder"]["level_label"], "L1:artifact_snapshot")
        self.assertIn("record_verifier_report", r1["proof_ladder"]["missing_for_next_level"])

        # L2: recorded with a failed check
        rec2 = self._snapshot()
        self._record(rec2, {
            "verifier": "Author self-check",
            "checks": [{
                "id": "c1", "claim": "passes", "status": "failed",
                "method": "ran unit tests", "observed": "failed 1 test",
                "evidence": ["00-meta/ev1.txt"], "preserve": "", "next_check": "fix test",
            }],
            "next_action": "fix",
        }, "00-meta/rep2.json")
        rc, r2 = self._run_cli("check", rec2, "--proof-level")
        self.assertEqual(rc, 0)
        self.assertEqual(r2["proof_ladder"]["level"], 2)
        self.assertIn("resolve_failed_or_regression_checks", r2["proof_ladder"]["missing_for_next_level"])

        # L3: verified check + remaining gap check
        rec3 = self._snapshot()
        self._record(rec3, {
            "verifier": "Author self-check",
            "checks": [
                {"id": "c1", "claim": "a", "status": "verified",
                 "method": "ran suite", "observed": "all 3 passed",
                 "evidence": ["00-meta/ev1.txt"], "preserve": "keep a", "next_check": ""},
                {"id": "c2", "claim": "b", "status": "gap",
                 "method": "scope check", "observed": "not run on linux",
                 "evidence": [], "preserve": "", "next_check": "run on linux"},
            ],
            "next_action": "close gap",
        }, "00-meta/rep3.json")
        rc, r3 = self._run_cli("handoff", rec3, "--proof-level")
        self.assertEqual(rc, 0)
        self.assertEqual(r3["proof_ladder"]["level"], 3)
        self.assertIn("resolve_remaining_gap_checks", r3["proof_ladder"]["missing_for_next_level"])

        # L4: zero gaps, 1 check & 1 evidence file
        rec4 = self._snapshot()
        self._record(rec4, {
            "verifier": "Author self-check",
            "checks": [
                {"id": "c1", "claim": "a", "status": "verified",
                 "method": "ran suite", "observed": "exit 0, 5 passed",
                 "evidence": ["00-meta/ev1.txt"], "preserve": "keep a", "next_check": ""},
            ],
            "next_action": "ready",
        }, "00-meta/rep4.json")
        rc, r4 = self._run_cli("check", rec4, "--proof-level")
        self.assertEqual(rc, 0)
        self.assertEqual(r4["proof_ladder"]["level"], 4)
        self.assertEqual(
            r4["proof_ladder"]["missing_for_next_level"],
            ["add_second_independent_check", "bind_at_least_two_distinct_evidence_files"],
        )

        # L5: 2 checks + 2 distinct evidence files, non-independent verifier label
        rec5 = self._snapshot()
        self._record(rec5, {
            "verifier": "Primary builder session",
            "checks": [
                {"id": "c1", "claim": "a", "status": "verified",
                 "method": "ran suite 1", "observed": "exit 0, 5 passed",
                 "evidence": ["00-meta/ev1.txt"], "preserve": "keep a", "next_check": ""},
                {"id": "c2", "claim": "b", "status": "verified",
                 "method": "ran suite 2", "observed": "exit 0, negative controls passed",
                 "evidence": ["00-meta/ev2.txt"], "preserve": "keep b", "next_check": ""},
            ],
            "next_action": "request independent review",
        }, "00-meta/rep5.json")
        rc, r5 = self._run_cli("check", rec5, "--proof-level")
        self.assertEqual(rc, 0)
        self.assertEqual(r5["proof_ladder"]["level"], 5)
        self.assertEqual(r5["proof_ladder"]["missing_for_next_level"], ["declare_independent_verifier_oversight"])

        # L6: independent verifier declared + 2 checks + 2 distinct evidence files
        rec6 = self._snapshot()
        self._record(rec6, {
            "verifier": "Independent Read-Only Auditor",
            "checks": [
                {"id": "c1", "claim": "a", "status": "verified",
                 "method": "ran suite 1", "observed": "exit 0, 5 passed",
                 "evidence": ["00-meta/ev1.txt"], "preserve": "keep a", "next_check": ""},
                {"id": "c2", "claim": "b", "status": "verified",
                 "method": "ran suite 2", "observed": "exit 0, negative controls passed",
                 "evidence": ["00-meta/ev2.txt"], "preserve": "keep b", "next_check": ""},
            ],
            "next_action": "ready for merge",
        }, "00-meta/rep6.json")
        rc, r6 = self._run_cli("check", rec6, "--proof-level")
        self.assertEqual(rc, 0)
        ladder = r6["proof_ladder"]
        self.assertEqual(ladder["level"], 6)
        self.assertEqual(ladder["level_label"], "L6:independent_declared")
        self.assertEqual(ladder["missing_for_next_level"], [])
        self.assertTrue(all(ladder["axes"].values()))
        self.assertIn("verifier_label_is_caller_declared", ladder["limitations"])

        # Mutate artifact -> drops back to L1 stale
        _write_text(self.vault / "20-knowledge/target.md", "# Target\nValue: 99\n")
        rc_stale, r_stale = self._run_cli("check", rec6, "--proof-level")
        self.assertEqual(rc_stale, 1)
        self.assertEqual(r_stale["status"], "stale")
        self.assertEqual(r_stale["proof_ladder"]["level"], 1)

    def test_non_boolean_proof_level_rejected(self) -> None:
        rec_id = self._snapshot()
        store = vault_evidence.Store(self.vault)
        with self.assertRaises(vault_evidence.EvidenceError) as ctx:
            vault_evidence.review(store, rec_id, proof_level="yes")  # type: ignore[arg-type]
        self.assertEqual(str(ctx.exception), "invalid_options")

    def test_negated_self_audit_and_korean_polite_labels_do_not_reach_l6(self) -> None:
        for label in ("not independent", "non-independent", "self-audit", "비독립 검토자", "감사합니다"):
            with self.subTest(verifier=label):
                self.assertFalse(vault_evidence._declares_independent_oversight(label))
        for label in ("Independent Read-Only Auditor", "독립 감사자", "외부 검토"):
            with self.subTest(verifier=label):
                self.assertTrue(vault_evidence._declares_independent_oversight(label))


class UnderspecificationAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="av-v0690-underspec-")
        self.addCleanup(self.tmp.cleanup)
        self.vault = Path(self.tmp.name).resolve()
        _write_json(self.vault / "00-meta/vault-config.json", {
            "required_keys": ["title"], "enums": {}, "deny_zones": ["10-inbox/_processed"],
        })
        _write_text(self.vault / "notes/req.md", "Goal A.\nScope B.\nAccept C.\nConstraint D.\nNonGoal E.\n")
        _write_text(self.vault / "notes/orphan_fact.md", "Unused thermal threshold 60C.\n")

    def _capture(self, contract_obj: dict, rel: str = "input/c.json") -> str:
        _write_json(self.vault / rel, contract_obj)
        res = vault_task_contracts.capture(self.vault, rel)
        return res["contract_id"]

    def test_default_inspect_omits_underspec_audit(self) -> None:
        cid = self._capture({
            "version": 1, "task": "Demo",
            "fields": [
                {"id": "g1", "kind": "goal", "text": "Goal A.", "origin": "user_request",
                 "status": "confirmed", "sources": [{"path": "notes/req.md", "excerpt": "Goal A."}]},
            ],
            "questions": [],
        })
        res = vault_task_contracts.inspect(self.vault, cid)
        self.assertNotIn("underspecification_audit", res)

    def test_separates_source_underspecification_advisories_and_execution_failure(self) -> None:
        # 1) source_underspecification (missing scope/acceptance + open blocking question)
        cid_under = self._capture({
            "version": 1, "task": "Under",
            "fields": [
                {"id": "g1", "kind": "goal", "text": "Goal A.", "origin": "user_request",
                 "status": "confirmed", "sources": [{"path": "notes/req.md", "excerpt": "Goal A."}]},
            ],
            "questions": [{"id": "q1", "text": "Units?", "blocking": True, "status": "open"}],
        }, "input/c1.json")
        r_under = vault_task_contracts.inspect(self.vault, cid_under, underspec_audit=True)
        audit = r_under["underspecification_audit"]
        self.assertEqual(audit["failure_class"], "source_underspecification")
        self.assertEqual(audit["missing_blocking_dimensions"], ["scope", "acceptance"])
        self.assertEqual(audit["unresolved_blocking_questions"], ["q1"])

        # 2) complete_with_advisories + retrieved_but_unlinked_facts
        cid_adv = self._capture({
            "version": 1, "task": "Advisory",
            "fields": [
                {"id": "g1", "kind": "goal", "text": "Goal A.", "origin": "user_request",
                 "status": "confirmed", "sources": [{"path": "notes/req.md", "excerpt": "Goal A."}]},
                {"id": "s1", "kind": "scope", "text": "Scope B.", "origin": "user_request",
                 "status": "confirmed", "sources": [{"path": "notes/req.md", "excerpt": "Scope B."}]},
                {"id": "a1", "kind": "acceptance", "text": "Accept C.", "origin": "user_confirmation",
                 "status": "confirmed", "sources": [{"path": "notes/req.md", "excerpt": "Accept C."}]},
                {"id": "d1", "kind": "constraint", "text": "Default timeout", "origin": "host_default",
                 "status": "proposed", "sources": []},
                {"id": "rf_unlinked", "kind": "constraint", "text": "Thermal 60C", "origin": "repository_fact",
                 "status": "confirmed", "sources": [{"path": "notes/orphan_fact.md", "excerpt": "Unused thermal threshold 60C."}]},
            ],
            "questions": [],
        }, "input/c2.json")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = vault_task_contracts.main(["--vault", str(self.vault), "check", cid_adv, "--underspec-audit"])
        self.assertEqual(rc, 0)
        r_adv = json.loads(out.getvalue())
        adv_audit = r_adv["underspecification_audit"]
        self.assertEqual(adv_audit["failure_class"], "complete_with_advisories")
        self.assertEqual(adv_audit["unsourced_host_default_ids"], ["d1"])
        self.assertEqual(adv_audit["unconfirmed_proposed_ids"], ["d1"])
        self.assertEqual(len(adv_audit["retrieved_but_unlinked_facts"]), 1)
        self.assertEqual(adv_audit["retrieved_but_unlinked_facts"][0]["id"], "rf_unlinked")

        # 3) Fully specified -> failure_class == "none"
        cid_full = self._capture({
            "version": 1, "task": "Full",
            "fields": [
                {"id": "g1", "kind": "goal", "text": "Goal A.", "origin": "user_request",
                 "status": "confirmed", "sources": [{"path": "notes/req.md", "excerpt": "Goal A."}]},
                {"id": "s1", "kind": "scope", "text": "Scope B.", "origin": "user_request",
                 "status": "confirmed", "sources": [{"path": "notes/req.md", "excerpt": "Scope B."}]},
                {"id": "a1", "kind": "acceptance", "text": "Accept C (uses rf_linked).", "origin": "user_confirmation",
                 "status": "confirmed", "sources": [{"path": "notes/req.md", "excerpt": "Accept C."}]},
                {"id": "c1", "kind": "constraint", "text": "Constraint D.", "origin": "user_request",
                 "status": "confirmed", "sources": [{"path": "notes/req.md", "excerpt": "Constraint D."}]},
                {"id": "ng1", "kind": "non_goal", "text": "NonGoal E.", "origin": "user_request",
                 "status": "confirmed", "sources": [{"path": "notes/req.md", "excerpt": "NonGoal E."}]},
                {"id": "rf_linked", "kind": "constraint", "text": "Thermal 60C", "origin": "repository_fact",
                 "status": "confirmed", "sources": [{"path": "notes/orphan_fact.md", "excerpt": "Unused thermal threshold 60C."}]},
            ],
            "questions": [],
        }, "input/c3.json")
        r_full = vault_task_contracts.inspect(self.vault, cid_full, underspec_audit=True)
        self.assertEqual(r_full["underspecification_audit"]["failure_class"], "none")
        self.assertEqual(r_full["underspecification_audit"]["retrieved_but_unlinked_facts"], [])

        # 4) Stale runtime drift -> execution_failure
        _write_text(self.vault / "notes/req.md", "Modified after capture.\n")
        r_stale = vault_task_contracts.inspect(self.vault, cid_full, underspec_audit=True)
        self.assertEqual(r_stale["status"], "stale")
        self.assertEqual(r_stale["underspecification_audit"]["failure_class"], "execution_failure")

    def test_non_boolean_underspec_audit_rejected(self) -> None:
        with self.assertRaises(vault_task_contracts.ContractError) as ctx:
            vault_task_contracts.inspect(self.vault, "0" * 64, underspec_audit=1)  # type: ignore[arg-type]
        self.assertEqual(str(ctx.exception), "invalid_options")


class PlausibleWrongCohortTests(unittest.TestCase):
    def test_default_omits_cohort_and_opt_in_emits_bounded_control_suite(self) -> None:
        ev = _load_script("scripts/evaluate_verifier_fidelity.py", "eval_vf_v0690")
        default_report = ev.evaluate(control="always_complete")
        self.assertNotIn("plausible_wrong_cohort", default_report)

        opt_report = ev.evaluate(include_plausible_wrong=True)
        cohort = opt_report["plausible_wrong_cohort"]
        self.assertEqual(cohort["schema"], "agentic-vault/plausible-wrong-cohort/v1")
        self.assertEqual(cohort["reference"], "arXiv:2604.25345")
        self.assertEqual(cohort["trials"], 12)
        self.assertEqual(cohort["declared_flagged"], 12)
        by_cat = {r["category"]: r for r in cohort["rows"]}
        self.assertEqual(by_cat["order_of_magnitude_unit_shift"]["library"]["flagged"], 3)
        self.assertEqual(by_cat["silent_unit_drop"]["library"]["flagged"], 3)
        self.assertEqual(by_cat["bound_or_range_inversion"]["library"]["survived"], 3)
        self.assertEqual(by_cat["sign_or_polarity_flip"]["library"]["survived"], 3)
        # All 12 pass propose syntax without schema blocking (plausible-but-wrong!)
        for row in cohort["rows"]:
            self.assertEqual(row["preserve_check"]["blocked"], 0)


class OntologyEpistemicHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="av-v0690-ont-")
        self.addCleanup(self.tmp.cleanup)
        self.vault = Path(self.tmp.name).resolve()
        _write_json(self.vault / "00-meta/vault-config.json", {
            "required_keys": ["title"], "enums": {}, "deny_zones": ["10-inbox/_processed"],
        })
        (self.vault / "20-knowledge").mkdir(parents=True, exist_ok=True)
        (self.vault / "20-knowledge/terms.md").write_bytes(b"Alpha line.\nBeta line.\n")
        decl = {
            "schema_version": 1, "ontology_id": "demo", "version": "1",
            "types": ["org", "loc"],
            "entities": [
                {"id": "factory_old", "type": "org", "label": "Old Factory", "aliases": ["PlantOld"],
                 "review": "reviewed",
                 "sources": [{"path": "20-knowledge/terms.md", "line": 1, "quote": "Alpha line."}]},
                {"id": "factory_new", "type": "org", "label": "New Factory", "aliases": ["PlantNew"],
                 "review": "reviewed",
                 "sources": [
                     {"path": "20-knowledge/terms.md", "line": 1, "quote": "Alpha line."},
                     {"path": "20-knowledge/terms.md", "line": 2, "quote": "Beta line."},
                 ]},
                {"id": "secret_draft", "type": "loc", "label": "HiddenDraft", "aliases": ["DraftLoc"],
                 "review": "candidate",
                 "sources": [{"path": "20-knowledge/terms.md", "line": 2, "quote": "Beta line."}]},
            ],
            "relations": [
                {"id": "replaced_by", "label": "Replaced By", "domain": "org", "range": "org",
                 "review": "reviewed",
                 "sources": [{"path": "20-knowledge/terms.md", "line": 1, "quote": "Alpha line."}]},
            ],
            "links": [
                {"id": "old_to_new", "subject": "factory_old", "predicate": "replaced_by",
                 "object": "factory_new", "review": "reviewed",
                 "sources": [{"path": "20-knowledge/terms.md", "line": 2, "quote": "Beta line."}]},
            ],
            "metrics": [
                {"id": "good_output", "label": "Good Output", "aliases": ["Yield"],
                 "definition": "Accepted pieces", "unit": "pcs", "grain": "day",
                 "population": "factory_new", "aggregation": "sum", "review": "reviewed",
                 "sources": [{"path": "20-knowledge/terms.md", "line": 1, "quote": "Alpha line."}]},
            ],
        }
        _write_json(self.vault / "00-meta/decl.json", decl)
        self.reg = vault_ontology.capture_registry(self.vault, "00-meta/decl.json")
        self.assertEqual(self.reg.get("type"), "ontology_registry", self.reg)
        _write_json(self.vault / "00-meta/reg.json", self.reg)

    def test_default_omits_new_fields_and_opt_in_emits_tiers_and_miss_diagnostics(self) -> None:
        base = vault_ontology_query.get_term(self.vault, self.reg, "old_to_new")
        self.assertNotIn("evidence_summary", base)
        self.assertNotIn("miss_diagnostics", base)

        # Direct vs transitive counts + tier histogram + obsolete detection
        tiered = vault_ontology_query.get_term(
            self.vault, self.reg, "old_to_new", include_evidence_tiers=True,
        )
        ev_sum = tiered["evidence_summary"]
        self.assertEqual(ev_sum["n_direct"], 1)
        self.assertEqual(ev_sum["n_transitive"], 4)
        self.assertEqual(ev_sum["counts_include"], "direct_and_transitive_dependencies")
        self.assertEqual(ev_sum["tier_histogram"]["reviewed_multi_source"], 1)
        self.assertEqual(ev_sum["tier_histogram"]["reviewed_single_source"], 3)
        self.assertEqual(ev_sum["tier_histogram"]["candidate_unreviewed"], 0)
        self.assertTrue(ev_sum["obsolete_checked"])
        self.assertEqual(ev_sum["obsolete_records"][0]["replaced_by"], "factory_new")

        # Miss diagnostics suggest reviewed near_keys and NEVER leak unreviewed candidate
        miss = vault_ontology_query.search_terms(
            self.vault, self.reg, "New Factry", include_miss_diagnostics=True,
        )
        self.assertEqual(miss["status"], "not_found")
        self.assertEqual(miss["context"], [])
        md = miss["miss_diagnostics"]
        self.assertEqual(md["why"], "no_exact_nfc_casefold_match_in_reviewed_terms")
        self.assertIn("absence_in_registry", md["not_answered"])
        self.assertTrue(any(item["id"] == "factory_new" for item in md["near_keys"]))

        miss_draft = vault_ontology_query.search_terms(
            self.vault, self.reg, "HiddenDraft", include_miss_diagnostics=True,
        )
        self.assertFalse(any(item["id"] == "secret_draft" for item in miss_draft["miss_diagnostics"]["near_keys"]))

        # CLI check --evidence-tiers and search-terms --miss-diagnostics
        cli_check = vault_ontology_cli.run_operation(
            self.vault, "check", registry_path="00-meta/reg.json", include_evidence_tiers=True,
        )
        self.assertEqual(cli_check["status"], "current")
        self.assertEqual(cli_check["evidence_summary"]["counts_include"], "whole_registry_records")
        self.assertEqual(cli_check["evidence_summary"]["tier_histogram"]["candidate_unreviewed"], 1)

    def test_candidate_obsolete_link_never_leaks_into_reviewed_evidence_summary(self) -> None:
        decl = json.loads((self.vault / "00-meta/decl.json").read_text(encoding="utf-8"))
        decl["entities"].append({
            "id": "secret_draft_replacement", "type": "org", "label": "DraftReplacement",
            "aliases": [], "review": "candidate",
            "sources": [{"path": "20-knowledge/terms.md", "line": 2, "quote": "Beta line."}],
        })
        decl["links"] = [{
            "id": "draft_obsolete_link", "subject": "factory_old", "predicate": "replaced_by",
            "object": "secret_draft_replacement", "review": "candidate",
            "sources": [{"path": "20-knowledge/terms.md", "line": 2, "quote": "Beta line."}],
        }]
        _write_json(self.vault / "00-meta/decl_cand.json", decl)
        reg_cand = vault_ontology.capture_registry(self.vault, "00-meta/decl_cand.json")
        self.assertEqual(reg_cand.get("type"), "ontology_registry", reg_cand)
        res = vault_ontology_query.get_term(
            self.vault, reg_cand, "factory_old", include_evidence_tiers=True,
        )
        self.assertEqual(res["status"], "matched")
        self.assertEqual(res["evidence_summary"]["obsolete_records"], [])


class RecallMissDiagnosticsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="av-v0690-recall-")
        self.addCleanup(self.tmp.cleanup)
        self.vault = Path(self.tmp.name).resolve()
        _write_json(self.vault / "00-meta/vault-config.json", {
            "required_keys": ["title"], "enums": {}, "deny_zones": ["90-assets"],
        })
        _write_text(
            self.vault / "20-knowledge/retention.md",
            "---\ntitle: Access log retention\nstatus: active\n---\nKeep logs 90 days.\n",
        )
        _write_text(
            self.vault / "20-knowledge/retired.md",
            "---\ntitle: Legacy billing policy\nstatus: withdrawn\n---\nOld billing terms.\n",
        )
        _write_text(
            self.vault / "90-assets/denied_secret.md",
            "---\ntitle: Secret vault token\n---\nTOPSECRET_DENIED_NEARKEY\n",
        )

    def test_default_omits_miss_diagnostics_and_opt_in_reports_near_keys_without_denied_leak(self) -> None:
        base = vault_recall.recall(self.vault, "retenton")
        self.assertNotIn("miss_diagnostics", base["diagnostics"])

        opt = vault_recall.recall(self.vault, "retenton", miss_diagnostics=True)
        md = opt["diagnostics"]["miss_diagnostics"]
        self.assertTrue(md["triggered"])
        self.assertEqual(md["why"], "no_matching_terms_in_searched_notes")
        self.assertTrue(any(item["path"] == "20-knowledge/retention.md" for item in md["near_keys"]))
        self.assertIn("zero_hits_does_not_prove_fact_absence", md["not_answered"])

        # Denied note never leaks into near_keys
        denied_q = vault_recall.recall(self.vault, "Secret vault tokn", miss_diagnostics=True)
        self.assertFalse(any("90-assets" in item["path"] for item in denied_q["diagnostics"]["miss_diagnostics"]["near_keys"]))
        self.assertIn("denied_and_excluded_zones_not_searched", denied_q["diagnostics"]["miss_diagnostics"]["not_answered"])

        # Lifecycle exclusion reports filtered_by_temporal_or_lifecycle
        filtered = vault_recall.recall(
            self.vault, "billing", exclude_withdrawn=True, miss_diagnostics=True,
        )
        fmd = filtered["diagnostics"]["miss_diagnostics"]
        self.assertTrue(fmd["triggered"])
        self.assertEqual(fmd["why"], "filtered_by_temporal_or_lifecycle")
        self.assertIn("retired_lifecycle_notes_excluded", fmd["not_answered"])

        # Hit sets triggered=False
        hit = vault_recall.recall(self.vault, "retention", miss_diagnostics=True)
        self.assertFalse(hit["diagnostics"]["miss_diagnostics"]["triggered"])
        self.assertEqual(hit["diagnostics"]["miss_diagnostics"]["why"], "matches_found")

    def test_fully_revoked_note_never_leaks_into_near_keys(self) -> None:
        import vault_revocation

        rev_note = _write_text(
            self.vault / "20-knowledge/secret-project.md",
            "---\ntitle: Secret Project\n---\nClassified details.\n",
        )
        rev_reg = vault_revocation.capture_registry(self.vault, {
            "schema_version": 1,
            "nodes": [{"id": "n1", "path": "20-knowledge/secret-project.md", "start_line": 1, "end_line": 4}],
            "derivations": [],
            "revoked": ["n1"],
        })
        _write_json(self.vault / "00-meta/revocations.json", rev_reg)
        _write_json(self.vault / "00-meta/vault-config.json", {
            "required_keys": ["title"], "enums": {}, "deny_zones": ["90-assets"],
            "memory_revocation_file": "00-meta/revocations.json",
        })
        for kwargs in ({"miss_diagnostics": True}, {"backend": "bm25", "miss_diagnostics": True}):
            with self.subTest(kwargs=kwargs):
                res = vault_recall.recall(self.vault, "secret project", **kwargs)
                self.assertEqual(res["matches"], [])
                md = res["diagnostics"]["miss_diagnostics"]
                self.assertFalse(any("secret-project" in item["path"] for item in md["near_keys"]))
                self.assertIn("revoked_content_excluded", md["not_answered"])
                self.assertEqual(md["why"], "filtered_by_revocation")


class HealthcheckPositiveControlTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="av-v0690-hc-")
        self.addCleanup(self.tmp.cleanup)
        self.vault = Path(self.tmp.name).resolve()
        _write_json(self.vault / "00-meta/vault-config.json", {
            "vault_name": "ControlVault",
            "required_keys": ["title"], "enums": {}, "deny_zones": [],
            "exclude_dirs": [".git"], "frontmatter_roots": ["20-knowledge"],
            "index_note": "00-meta/index.md", "log_note": "", "log_tags": [],
            "hot_note": "", "handoff_note": "", "health_report": "00-meta/health-report.md",
        })
        _write_text(self.vault / "20-knowledge/valid.md", "---\ntitle: \"Valid\"\n---\nBody.\n")
        _write_text(self.vault / "00-meta/index.md", "---\ntitle: \"Index\"\n---\n- [[valid]]\n- [[phantom_missing]]\n")

    def _run(self, *extra: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "argv", ["vault_healthcheck.py", "--vault", str(self.vault), *extra]), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = vault_healthcheck.main()
            except SystemExit as exc:
                rc = int(exc.code) if isinstance(exc.code, int) else 2
        return rc, out.getvalue(), err.getvalue()

    def test_positive_control_and_index_source_crosscheck(self) -> None:
        # Default json-summary omits positive_control fields
        rc0, out0, _ = self._run("--json-summary")
        self.assertEqual(rc0, 0)
        s0 = json.loads(out0.strip().splitlines()[-1])
        self.assertNotIn("positive_control_passed", s0)
        self.assertNotIn("index_phantom_links", s0)

        # Opt-in --positive-control passes all 5 detectors and flags index phantom link
        rc1, out1, _ = self._run("--json-summary", "--positive-control")
        self.assertEqual(rc1, 0)
        s1 = json.loads(out1.strip().splitlines()[-1])
        self.assertTrue(s1["positive_control_passed"])
        self.assertEqual(s1["index_phantom_links"], 1)
        report = (self.vault / "00-meta/health-report.md").read_text(encoding="utf-8")
        self.assertIn("## 14e.", report)
        self.assertIn("[[phantom_missing]]", report)

        # Simulated broken detector fails closed (exit 1, complete=False)
        with mock.patch.object(
            vault_healthcheck, "run_positive_control",
            return_value=(False, [{"id": "missing_frontmatter", "caught": False}]),
        ):
            rc_fail, out_fail, _ = self._run("--json-summary", "--positive-control")
        self.assertEqual(rc_fail, 1)
        s_fail = json.loads(out_fail.strip().splitlines()[-1])
        self.assertFalse(s_fail["positive_control_passed"])
        self.assertFalse(s_fail["complete"])
        self.assertGreaterEqual(s_fail["critical"], 1)

        # Staged + --positive-control rejected (exit 2)
        rc_bad, _, _ = self._run("--staged", "--positive-control")
        self.assertEqual(rc_bad, 2)

    def test_positive_control_catches_broken_yaml_parser_and_ignores_inline_code_in_index(self) -> None:
        # Broken parse_simple_yaml_keys returning {} must fail positive control (no silent green)
        with mock.patch.object(vault_healthcheck, "parse_simple_yaml_keys", return_value={}):
            passed, checks = vault_healthcheck.run_positive_control()
        self.assertFalse(passed)
        by_id = {c["id"]: c["caught"] for c in checks}
        self.assertFalse(by_id["missing_required_key"])
        self.assertFalse(by_id["enum_violation"])

        # Inline code example like `- [[노트 이름]]` in index.md must NOT be flagged as phantom link
        _write_text(
            self.vault / "00-meta/index.md",
            "---\ntitle: \"Index\"\n---\n예시: `- [[노트 이름]] — 1줄 설명`\n- [[valid]]\n",
        )
        rc, out, _ = self._run("--json-summary", "--positive-control")
        self.assertEqual(rc, 0)
        summary = json.loads(out.strip().splitlines()[-1])
        self.assertTrue(summary["positive_control_passed"])
        self.assertEqual(summary["index_phantom_links"], 0)


class AssemblySectionCompletenessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="av-v0690-asm-")
        self.addCleanup(self.tmp.cleanup)
        self.vault = Path(self.tmp.name).resolve()
        _write_json(self.vault / "00-meta/vault-config.json", {
            "required_keys": ["title"], "enums": {}, "deny_zones": ["90-assets"],
        })
        ledger_text = (
            "# Ledger\n"
            "| subject | relation | value | valid_from | valid_until | recorded | source | superseded_by | status | scope | polarity |\n"
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n"
            "| Atlas | retention | 24 months | 2026-01-01 | | 2026-01-02 | [[Policy]] | | confirmed | production | positive |\n"
            "| Atlas | retention | 12 months | 2026-01-01 | | 2026-01-02 | [[Policy]] | | confirmed | staging | positive |\n"
            "Freeform non-table line\n"
        )
        ledger_path = _write_text(self.vault / "notes/ledger.md", ledger_text)
        self.ledger_sha = vault_evidence.digest(ledger_path.read_bytes())

    def test_section_completeness_separates_ok_absent_and_unavailable(self) -> None:
        req = {
            "version": 1,
            "query": {"subject": "Atlas", "relation": "retention", "scope": "production", "as_of": "2026-10-22"},
            "sources": [{"path": "notes/ledger.md", "sha256": self.ledger_sha}],
            "candidates": [
                {"path": "notes/ledger.md", "line": 4},
                {"path": "notes/ledger.md", "line": 5},
            ],
            "limitations": ["test"],
        }
        _write_json(self.vault / "input/ok_absent.json", req)
        auth = [{"path": "notes/ledger.md", "sha256": self.ledger_sha}]

        base = vault_assembly.assemble(self.vault, "input/ok_absent.json", authorized_sources=auth)
        self.assertNotIn("completeness", base)

        comp = vault_assembly.assemble(
            self.vault, "input/ok_absent.json", authorized_sources=auth, section_completeness=True,
        )["completeness"]
        self.assertTrue(comp["complete"])
        self.assertEqual(comp["n_sections_ok"], 1)
        self.assertEqual(comp["n_sections_absent"], 1)
        self.assertEqual(comp["n_sections_unavailable"], 0)

        # Adding non-table line makes n_sections_unavailable=1 and complete=False
        req_unavail = dict(req, candidates=[*req["candidates"], {"path": "notes/ledger.md", "line": 6}])
        _write_json(self.vault / "input/unavail.json", req_unavail)
        comp2 = vault_assembly.assemble(
            self.vault, "input/unavail.json", authorized_sources=auth, section_completeness=True,
        )["completeness"]
        self.assertFalse(comp2["complete"])
        self.assertEqual(comp2["n_sections_unavailable"], 1)


class ReviewPlanFreshnessAndDigestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="av-v0690-rp-")
        self.addCleanup(self.tmp.cleanup)
        self.vault = Path(self.tmp.name).resolve()
        _write_json(self.vault / "00-meta/vault-config.json", {
            "required_keys": ["title"], "enums": {}, "deny_zones": ["90-assets"],
        })
        self.old_note = _write_text(self.vault / "notes/a.md", "alpha")
        self.new_note = _write_text(self.vault / "notes/b.md", "beta")
        self.src = _write_text(self.vault / "notes/src.md", "source")
        # Set deterministic timestamps: a.md & src.md old (2026-01-01), b.md recent (2026-12-06)
        old_ts = datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc).timestamp()
        new_ts = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc).timestamp()
        os.utime(self.old_note, (old_ts, old_ts))
        os.utime(self.src, (old_ts, old_ts))
        os.utime(self.new_note, (new_ts, new_ts))
        self.inv = vault_impact.capture_inventory(self.vault, {
            "schema_version": 1,
            "claims": [
                {"claim_id": "a", "note": "notes/a.md", "sources": ["notes/src.md"]},
                {"claim_id": "b", "note": "notes/b.md", "sources": ["notes/src.md"]},
            ],
        })
        self.graph = {
            "schema_version": 1,
            "dependencies": [
                {"claim_id": "a", "depends_on": []},
                {"claim_id": "b", "depends_on": ["a"]},
            ],
        }
        _write_json(self.vault / "inv.json", self.inv)
        _write_json(self.vault / "graph.json", self.graph)

    def test_freshness_and_since_days_sliding_window(self) -> None:
        base = vault_review_plan.plan_review(self.vault, self.inv, self.graph)
        self.assertNotIn("freshness", base)
        self.assertNotIn("change_digest", base)

        res = vault_review_plan.plan_review(
            self.vault, self.inv, self.graph,
            include_freshness=True, since_days=7, reference_time="2026-12-07T12:00:00Z",
        )
        self.assertEqual(res["status"], "current")
        self.assertEqual(res["freshness"]["schema"], "agentic-vault/review-freshness/v1")
        self.assertEqual(res["freshness"]["unavailable_layer_count"], 0)
        by_path = {item["path"]: item for item in res["freshness"]["layers"]}
        self.assertAlmostEqual(by_path["notes/b.md"]["age_hours"], 24.0, places=1)
        self.assertGreater(by_path["notes/a.md"]["age_hours"], 1000.0)

        digest_block = res["change_digest"]
        self.assertEqual(digest_block["window_days"], 7)
        self.assertEqual(digest_block["recently_modified_paths"], ["notes/b.md"])
        self.assertEqual(digest_block["recently_affected_claims"], ["b"])

        # Files with mtime strictly after reference_time (window_end_utc) are excluded
        res_past = vault_review_plan.plan_review(
            self.vault, self.inv, self.graph,
            since_days=7, reference_time="2026-12-01T00:00:00Z",
        )
        self.assertEqual(res_past["change_digest"]["recently_modified_paths"], [])

        # CLI validation rejects out-of-range and duplicate flags fail-closed (exit 2)
        for bad in (["--since-days", "0"], ["--since-days", "9999"], ["--freshness", "--freshness"]):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = vault_review_plan.main([
                    "--vault", str(self.vault), "--inventory", "inv.json", "--graph", "graph.json", *bad,
                ])
            self.assertEqual(rc, 2)
            self.assertEqual(json.loads(out.getvalue())["status"], "unavailable")


class GlobalEvidenceLedgerTests(unittest.TestCase):
    def _obs(self, path: str, line: int, quote: str, claim_id: str, *, blocker: bool = False) -> dict:
        block = f"[Source: {path}:{line}]\n{quote}"
        recalled = {
            "context": block,
            "matches": [{"path": path, "line": line, "snippet": quote, "title": "Note", "score": 10}],
            "diagnostics": {
                "status": "ok", "search_complete": True, "omissions": [],
                "context_matches": 1, "context_truncated": 0, "context_omitted": 0,
            },
        }
        contract = {
            "schema_version": 1,
            "requirements": [{"id": claim_id, "alternatives": [{"path": path, "line": line, "quote": quote}]}],
            "blockers": (
                [{"id": "blk1", "alternatives": [{"path": path, "line": line, "quote": quote}]}]
                if blocker else []
            ),
        }
        return vault_recall_support.assess_support(recalled, contract)

    def test_build_and_verify_ledger_dedup_and_tamper_detection(self) -> None:
        obs1 = self._obs("20-knowledge/a.md", 4, "voltage is 22kV", "req-v")
        obs2 = self._obs("20-knowledge/a.md", 4, "voltage is 22kV", "req-v2")
        obs_empty = {
            "schema_version": 1, "observed_requirement_ids": [], "missing_requirement_ids": ["req-x"],
            "observed_blocker_ids": [], "scope_complete": True, "output_complete": True,
            "observation_state": "requirements_missing", "evidence": [],
            "limitations": ["literal_observation_only"],
        }
        ledger = vault_recall_support.build_evidence_ledger([
            {"step_id": "fast-path", "observation": obs1},
            {"step_id": "deep-search", "observation": obs2},
            {"step_id": "gap-step", "observation": obs_empty},
        ])
        self.assertEqual(ledger["schema"], "agentic-vault/evidence-ledger/v1")
        self.assertEqual(len(ledger["entries"]), 1)
        entry = ledger["entries"][0]
        self.assertEqual(entry["first_seen_step"], "fast-path")
        self.assertEqual(entry["seen_in_steps"], ["fast-path", "deep-search"])
        self.assertEqual(entry["claim_ids"], ["req-v", "req-v2"])
        self.assertEqual(ledger["unattributed_steps"], ["gap-step"])

        verified = vault_recall_support.verify_evidence_ledger(ledger)
        self.assertTrue(verified["ok"], verified)
        self.assertEqual(verified["entry_count"], 1)

        # Tampering fails closed
        tampered = json.loads(json.dumps(ledger))
        tampered["entries"][0]["line"] = 99
        bad = vault_recall_support.verify_evidence_ledger(tampered)
        self.assertFalse(bad["ok"])
        self.assertIn("ledger_checksum_mismatch", bad["errors"])

        # Duplicate step_id rejected
        with self.assertRaises(vault_recall_support.SupportValidationError):
            vault_recall_support.build_evidence_ledger([
                {"step_id": "s1", "observation": obs1},
                {"step_id": "s1", "observation": obs2},
            ])

    def test_ledger_rejects_unhashable_and_cross_field_forgeries_fail_closed(self) -> None:
        obs_blk = self._obs("20-knowledge/a.md", 4, "voltage is 22kV", "req-v", blocker=True)
        # Contradictory observation (blocker evidence but observation_state != blocker_observed) rejected
        bad_obs = json.loads(json.dumps(obs_blk))
        bad_obs["observed_blocker_ids"] = []
        bad_obs["observation_state"] = "requirements_observed"
        with self.assertRaises(vault_recall_support.SupportValidationError):
            vault_recall_support.build_evidence_ledger([{"step_id": "s1", "observation": bad_obs}])

        obs_empty = {
            "schema_version": 1, "observed_requirement_ids": [], "missing_requirement_ids": ["req-x"],
            "observed_blocker_ids": [], "scope_complete": True, "output_complete": True,
            "observation_state": "requirements_missing", "evidence": [],
            "limitations": ["literal_observation_only"],
        }
        valid_ledger = vault_recall_support.build_evidence_ledger([
            {"step_id": "s1", "observation": obs_blk},
            {"step_id": "s2", "observation": obs_empty},
        ])
        self.assertTrue(valid_ledger["any_blocker_observed"])
        self.assertTrue(vault_recall_support.verify_evidence_ledger(valid_ledger)["ok"])

        def rehash(obj: dict) -> dict:
            unsigned = {k: v for k, v in obj.items() if k != "ledger_sha256"}
            obj["ledger_sha256"] = vault_evidence.digest(vault_recall_support._canonical_json(unsigned))
            return obj

        # 1) Unhashable container inside seen_in_steps must fail closed (never TypeError)
        unhashable = rehash(json.loads(json.dumps(valid_ledger)))
        unhashable["entries"][0]["seen_in_steps"] = ["s1", []]
        r_unhash = vault_recall_support.verify_evidence_ledger(rehash(unhashable))
        self.assertFalse(r_unhash["ok"])

        # 2) Forged any_blocker_observed=False while blocker kind present fails closed
        forged_blk = json.loads(json.dumps(valid_ledger))
        forged_blk["any_blocker_observed"] = False
        r_blk = vault_recall_support.verify_evidence_ledger(rehash(forged_blk))
        self.assertFalse(r_blk["ok"])
        self.assertIn("blocker_flag_mismatch", r_blk["errors"])

        # 3) Forged unattributed_steps omission fails closed
        forged_unattr = json.loads(json.dumps(valid_ledger))
        forged_unattr["unattributed_steps"] = []
        r_unattr = vault_recall_support.verify_evidence_ledger(rehash(forged_unattr))
        self.assertFalse(r_unattr["ok"])
        self.assertIn("unattributed_steps_mismatch", r_unattr["errors"])

        # 4) Forged limitations or duplicate entry lists fail closed
        forged_lim = json.loads(json.dumps(valid_ledger))
        forged_lim["limitations"] = 12345
        self.assertFalse(vault_recall_support.verify_evidence_ledger(rehash(forged_lim))["ok"])

        forged_dup = json.loads(json.dumps(valid_ledger))
        forged_dup["entries"][0]["kinds"] = ["blocker", "blocker"]
        self.assertFalse(vault_recall_support.verify_evidence_ledger(rehash(forged_dup))["ok"])

        # 5) Unhashable observation_state raises SupportValidationError (never TypeError)
        for bad_state in ([], {}):
            bad_obs_state = json.loads(json.dumps(obs_empty))
            bad_obs_state["observation_state"] = bad_state
            with self.assertRaises(vault_recall_support.SupportValidationError):
                vault_recall_support.build_evidence_ledger([{"step_id": "s1", "observation": bad_obs_state}])

        # 6) Wrong-typed second entry key fields fail closed (never TypeError on cur_key <= prev_key)
        obs_b = self._obs("20-knowledge/b.md", 5, "current is 10A", "req-c")
        two_entry_ledger = vault_recall_support.build_evidence_ledger([
            {"step_id": "s1", "observation": obs_blk},
            {"step_id": "s2", "observation": obs_b},
        ])
        for field, bad_val in (("path", 123), ("line", "bad"), ("quote_sha256", []), ("block_sha256", None)):
            mut = json.loads(json.dumps(two_entry_ledger))
            mut["entries"][1][field] = bad_val
            res = vault_recall_support.verify_evidence_ledger(rehash(mut))
            self.assertFalse(res["ok"], f"expected failure for {field}={bad_val!r}")

        # 7) Multi-step ledger aggregating >256 distinct claim_ids on one shared entry round-trips cleanly
        shared_path = "20-knowledge/shared.md"
        shared_line = 2
        shared_quote = "shared invariant"
        shared_block = f"[Source: {shared_path}:{shared_line}]\n{shared_quote}"
        recalled_shared = {
            "context": shared_block,
            "matches": [{"path": shared_path, "line": shared_line, "snippet": shared_quote, "title": "Shared", "score": 10}],
            "diagnostics": {
                "status": "ok", "search_complete": True, "omissions": [],
                "context_matches": 1, "context_truncated": 0, "context_omitted": 0,
            },
        }
        many_steps = []
        for s_idx in range(3):
            reqs = [
                {"id": f"r-{s_idx}-{i}", "alternatives": [{"path": shared_path, "line": shared_line, "quote": shared_quote}]}
                for i in range(100)
            ]
            obs_many = vault_recall_support.assess_support(
                recalled_shared, {"schema_version": 1, "requirements": reqs, "blockers": []},
            )
            many_steps.append({"step_id": f"step-{s_idx}", "observation": obs_many})
        big_ledger = vault_recall_support.build_evidence_ledger(many_steps)
        self.assertEqual(len(big_ledger["entries"]), 1)
        self.assertEqual(len(big_ledger["entries"][0]["claim_ids"]), 300)
        v_big = vault_recall_support.verify_evidence_ledger(big_ledger)
        self.assertTrue(v_big["ok"], v_big)


class V0690ParityAndCertificateTests(unittest.TestCase):
    def test_checker_sha256_remains_unchanged_and_parity_covers_23_scripts(self) -> None:
        self.assertEqual(vault_warning_policy.checker_sha256(), CHECKER_SHA256_V0550)
        parity = _load_script("scripts/verify_doc_code_parity.py", "verify_parity_v0690")
        report = parity.run_parity_gate(REPO_ROOT)
        self.assertGreaterEqual(report["cli_flag_parity"]["scripts_checked"], 23)
        self.assertEqual(report["cli_flag_parity"]["phantom_doc_flags"], [])
        self.assertEqual(report["cli_flag_parity"]["undocumented_flags"], [], report["cli_flag_parity"])
        self.assertEqual(report["status"], "pass")


if __name__ == "__main__":
    unittest.main()
