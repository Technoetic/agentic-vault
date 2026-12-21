"""Unit and integration tests for Agentic Vault v0.83.0.

Covers:
- Opt-in graph recall controls (include_blast_radius, corroboration_boost,
  skeletonize_siblings) and CLI/MCP exposure with security isolation.
- ASTRA-inspired transitive staleness & cycle detection, check-decisions
  EXCLUDED_OPTION_SELECTED guard, raw-input vs distilled-note claim ledger
  check, and isolated deterministic Git conformance environment.
- Offline stdlib benchmarks (evaluate_graph_recall.py,
  evaluate_altered_constants.py) and unchanged warning-certificate hash.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "skills" / "agentic-vault" / "scripts"
TOOLS_DIR = REPO_ROOT / "scripts"
for _p in (str(SCRIPTS_DIR), str(TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import vault_claim_ledger  # noqa: E402
import vault_impact  # noqa: E402
import vault_mcp_server  # noqa: E402
import vault_recall  # noqa: E402
import vault_warning_policy  # noqa: E402
import evaluate_altered_constants  # noqa: E402
import evaluate_graph_recall  # noqa: E402

EXPECTED_CHECKER_SHA256 = "5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f"


def _make_vault(root: Path, extra_config: dict | None = None) -> Path:
    meta = root / "00-meta"
    meta.mkdir(parents=True, exist_ok=True)
    cfg = {
        "schema_version": 2,
        "vault_name": "v0830-test-vault",
        "deny_zones": ["90-private"],
        "exclude_dirs": [".git", "80-archive"],
    }
    if extra_config:
        cfg.update(extra_config)
    (meta / "vault-config.json").write_text(
        json.dumps(cfg, indent=2), encoding="utf-8", newline="\n"
    )
    return root


def _write_note(vault: Path, rel: str, content: str) -> Path:
    p = vault / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8", newline="\n")
    return p


class GraphRecallTests(unittest.TestCase):
    def test_default_recall_omits_v0830_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            v = _make_vault(Path(tmp))
            _write_note(
                v, "20-knowledge/core.md",
                "---\ntitle: Core Rule\ntype: concept\nstatus: active\n---\n"
                "# Core Rule\nDeterministic vault policy alpha.\n",
            )
            _write_note(
                v, "50-projects/dep.md",
                "---\ntitle: Dep\ntype: decision\nstatus: active\n---\n"
                "Links [[core]].\n",
            )
            res = vault_recall.recall(v, "policy alpha", limit=5)
            self.assertEqual(res["diagnostics"]["status"], "ok")
            for m in res["matches"]:
                self.assertNotIn("blast_radius", m)
                self.assertNotIn("corroborated", m)
                self.assertNotIn("skeleton", m)
            self.assertNotIn("blast_radius", res["diagnostics"])
            self.assertNotIn("corroboration_boost", res["diagnostics"])
            self.assertNotIn("sibling_skeletonization", res["diagnostics"])

    def test_invalid_boolean_options_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            v = _make_vault(Path(tmp))
            _write_note(v, "20-knowledge/a.md", "# A\nalpha beta\n")
            for kw in (
                {"include_blast_radius": 1},
                {"corroboration_boost": "true"},
                {"skeletonize_siblings": 0},
            ):
                with self.subTest(kw=kw):
                    res = vault_recall.recall(v, "alpha", **kw)  # type: ignore[arg-type]
                    self.assertEqual(res["diagnostics"]["status"], "invalid_options")

    def test_blast_radius_two_hops_role_priority_and_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            v = _make_vault(Path(tmp))
            _write_note(
                v, "20-knowledge/anchor.md",
                "---\ntitle: Anchor Spec\ntype: concept\nstatus: active\n---\n"
                "# Anchor Spec\nUnique anchor token zanzibar.\n",
            )
            _write_note(
                v, "30-journal/note-j.md",
                "---\ntitle: Journal Ref\ntype: journal\nstatus: active\n---\n"
                "Mentions [[anchor]] on line two.\n",
            )
            _write_note(
                v, "50-projects/adr-main.md",
                "---\ntitle: Main ADR\ntype: decision\nstatus: active\n---\n"
                "Depends on [[anchor]].\n",
            )
            _write_note(
                v, "50-projects/plan-2hop.md",
                "---\ntitle: Plan Two Hop\ntype: project\nstatus: active\n---\n"
                "Follows [[adr-main]].\n",
            )
            _write_note(
                v, "50-projects/untrusted-ref.md",
                "---\ntitle: Forwarded Ref\ntype: project\ncontent_origin: forwarded\n---\n"
                "Forwards [[anchor]].\n",
            )
            _write_note(
                v, "90-private/secret.md",
                "---\ntitle: Secret\ntype: decision\n---\n"
                "Secret link to [[anchor]].\n",
            )
            res = vault_recall.recall(
                v, "zanzibar", limit=3, include_blast_radius=True, lineage_gate=True
            )
            self.assertEqual(res["diagnostics"]["status"], "ok")
            top = next(m for m in res["matches"] if m["path"] == "20-knowledge/anchor.md")
            deps = top["blast_radius"]
            dep_paths = [d["path"] for d in deps]
            self.assertEqual(
                dep_paths,
                [
                    "50-projects/adr-main.md",
                    "30-journal/note-j.md",
                    "50-projects/plan-2hop.md",
                ],
            )
            self.assertEqual(deps[0]["role"], "decision")
            self.assertEqual(deps[0]["hop"], 1)
            self.assertEqual(deps[2]["hop"], 2)
            # Denied and lineage-gated notes never leak into blast_radius.
            self.assertNotIn("90-private/secret.md", dep_paths)
            self.assertNotIn("50-projects/untrusted-ref.md", dep_paths)
            # Location-only items (no body text leaked).
            for item in deps:
                self.assertEqual(set(item.keys()), {"path", "line", "hop", "role"})
            self.assertIn("Blast radius:", res["context"])
            self.assertTrue(res["diagnostics"]["blast_radius"]["complete"])
            self.assertEqual(res["diagnostics"]["blast_radius"]["total_dependents"], 3)

    def test_blast_radius_fails_closed_when_filename_index_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            v = _make_vault(Path(tmp), {"recall": {"max_total_read_bytes": vault_recall.MAX_FILE_BYTES}})
            _write_note(
                v, "20-knowledge/a-target.md",
                "---\ntitle: Target\ntype: concept\n---\nUnique needle quokka.\n",
            )
            # Exceeds MAX_FILE_BYTES (512 KiB) so it is omitted and filename index is incomplete.
            _write_note(
                v, "50-projects/z-heavy.md",
                "---\ntitle: Heavy\ntype: decision\n---\n"
                + ("x" * (vault_recall.MAX_FILE_BYTES + 1024))
                + "\n[[a-target]]\n",
            )
            res = vault_recall.recall(v, "quokka", limit=3, include_blast_radius=True)
            self.assertEqual(res["diagnostics"]["status"], "ok")
            self.assertFalse(res["diagnostics"]["blast_radius"]["complete"])
            self.assertIn(
                "blast_radius_scan_incomplete",
                res["diagnostics"]["omissions"],
            )
            for m in res["matches"]:
                self.assertEqual(m["blast_radius"], [])

    def test_corroboration_boost_rescues_central_note_and_blocks_distractor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            v = _make_vault(Path(tmp))
            for i in range(1, 5):
                _write_note(
                    v, f"30-journal/day-0{i}.md",
                    f"---\ntitle: batch batch status {i}\ntype: journal\n---\n"
                    f"# batch batch status {i}\nbatch batch batch log {i}.\n",
                )
            _write_note(
                v, "20-knowledge/recovery-core.md",
                "---\ntitle: Recovery Guide\ntype: guide\n---\n"
                "# Recovery Guide\nSafe batch recovery procedure.\n"
                "Failed imports require an explicit rollback step.\n",
            )
            _write_note(v, "50-projects/h1.md", "Uses [[recovery-core]].\n")
            _write_note(v, "50-projects/h2.md", "Audits [[recovery-core]].\n")
            _write_note(
                v, "30-journal/casual.md",
                "---\ntitle: Lunch Chat\ntype: journal\n---\n"
                "Mentioned batch and rollback casually.\n",
            )

            base = vault_recall.recall(v, "batch rollback", limit=3)
            self.assertNotEqual(base["matches"][0]["path"], "20-knowledge/recovery-core.md")

            boosted = vault_recall.recall(
                v, "batch rollback", limit=3, corroboration_boost=True
            )
            self.assertEqual(boosted["matches"][0]["path"], "20-knowledge/recovery-core.md")
            self.assertTrue(boosted["matches"][0]["corroborated"])
            self.assertEqual(boosted["matches"][0]["corroboration_guard"], "central")
            casual = next(
                (m for m in boosted["matches"] if m["path"] == "30-journal/casual.md"),
                None,
            )
            if casual is not None:
                self.assertFalse(casual["corroborated"])
                self.assertEqual(casual["corroboration_guard"], "none")

            # Single-term query must not promote anything.
            single = vault_recall.recall(v, "batch", limit=3, corroboration_boost=True)
            self.assertEqual(single["diagnostics"]["corroboration_boost"]["promoted_count"], 0)

    def test_sibling_skeletonization_preserves_exemplar_and_graph_spine(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            v = _make_vault(Path(tmp))
            for i in range(1, 5):
                _write_note(
                    v, f"30-journal/note-{i}.md",
                    f"---\ntitle: Daily Note {i}\ntype: journal\nstatus: active\n---\n"
                    f"# Daily Note {i}\n## Observation\n"
                    f"Detailed telemetry incident {i} with verbose context and extra narrative "
                    f"explaining latency spikes, queue depth, retry counters, and mitigation {i}.\n",
                )
            _write_note(
                v, "20-knowledge/policy.md",
                "---\ntitle: Telemetry Policy\ntype: decision\nstatus: active\n---\n"
                "# Telemetry Policy\nPrimary telemetry incident policy linked to [[note-3]].\n",
            )
            res = vault_recall.recall(
                v, "telemetry incident", limit=6, max_tokens=2000,
                expand_links=1, skeletonize_siblings=True,
            )
            by_path = {m["path"]: m for m in res["matches"]}
            self.assertFalse(by_path["20-knowledge/policy.md"]["skeleton"])
            # First sibling in 30-journal stays full; link-expanded spine sibling also stays full.
            journal_matches = [m for m in res["matches"] if m["path"].startswith("30-journal/")]
            self.assertGreaterEqual(len(journal_matches), 3)
            self.assertFalse(journal_matches[0]["skeleton"])
            skeletonized = [m for m in journal_matches if m["skeleton"]]
            self.assertGreaterEqual(len(skeletonized), 1)
            for m in skeletonized:
                self.assertTrue(m["snippet"].startswith("[skeleton | "))
            self.assertGreater(res["diagnostics"]["sibling_skeletonization"]["chars_saved"], 0)

    def test_cli_graph_recall_flags_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            v = _make_vault(Path(tmp))
            _write_note(
                v, "20-knowledge/core.md",
                "---\ntitle: Core\ntype: concept\nstatus: active\n---\n"
                "# Core\nAlpha beta protocol.\n",
            )
            _write_note(
                v, "50-projects/ref.md",
                "---\ntitle: Ref\ntype: decision\nstatus: active\n---\n"
                "Uses [[core]].\n",
            )
            proc = subprocess.run(
                [
                    sys.executable, str(SCRIPTS_DIR / "vault_recall.py"),
                    "--vault", str(v),
                    "--query", "alpha beta",
                    "--include-blast-radius",
                    "--corroboration-boost",
                    "--skeletonize-siblings",
                    "--format", "json",
                ],
                capture_output=True, text=True, encoding="utf-8", check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertIn("blast_radius", payload["diagnostics"])
            self.assertIn("corroboration_boost", payload["diagnostics"])
            self.assertIn("sibling_skeletonization", payload["diagnostics"])


class McpGraphRecallTests(unittest.TestCase):
    def _call(self, server: vault_mcp_server.VaultMcpServer, arguments: dict) -> dict:
        resp = server.handle_message({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "vault_recall", "arguments": arguments},
        })
        assert resp is not None
        return resp

    def test_mcp_vault_recall_strict_bool_and_withheld_blast_radius(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            v = _make_vault(Path(tmp))
            _write_note(
                v, "20-knowledge/target.md",
                "---\ntitle: Target\ntype: concept\nstatus: active\n---\n"
                "# Target\nUnique obsidian quartz rule.\n",
            )
            _write_note(
                v, "50-projects/public-dep.md",
                "---\ntitle: Public Dep\ntype: decision\nstatus: active\n---\n"
                "References [[target]].\n",
            )
            _write_note(
                v, "50-projects/quarantined-dep.md",
                "---\ntitle: Quarantined Dep\ntype: decision\nstatus: active\n---\n"
                "References [[target]].\n",
            )
            _write_note(
                v, "50-projects/cred-dep.md",
                "---\ntitle: Cred Dep\ntype: project\nstatus: active\n---\n"
                "References [[target]].\n"
                "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAn\n-----END RSA PRIVATE KEY-----\n",
            )
            q_file = Path(tmp) / "quarantine.json"
            q_file.write_text(
                json.dumps({
                    "schema": "agentic-vault/quarantine-proposal/v1",
                    "paths": ["50-projects/quarantined-dep.md"],
                }),
                encoding="utf-8",
            )
            server = vault_mcp_server.VaultMcpServer(v, quarantine_paths={"50-projects/quarantined-dep.md"})
            server.handle_message({
                "jsonrpc": "2.0", "id": 0, "method": "initialize",
                "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
            })

            # Strict boolean rejects integer 1 and string "true".
            bad = self._call(server, {"query": "quartz", "include_blast_radius": 1})
            self.assertEqual(bad["error"]["code"], -32602)
            bad_str = self._call(server, {"query": "quartz", "corroboration_boost": "true"})
            self.assertEqual(bad_str["error"]["code"], -32602)

            # Default call omits new fields.
            base = self._call(server, {"query": "quartz"})
            base_struct = base["result"]["structuredContent"]
            self.assertNotIn("blast_radius", base_struct["diagnostics"])
            self.assertNotIn("blast_radius", base_struct["matches"][0])

            # With include_blast_radius=True, quarantined and credential notes are withheld
            # from BOTH match.blast_radius AND diagnostics.blast_radius counts.
            ok = self._call(server, {
                "query": "quartz",
                "include_blast_radius": True,
                "corroboration_boost": True,
                "skeletonize_siblings": True,
            })
            struct = ok["result"]["structuredContent"]
            target_match = next(m for m in struct["matches"] if m["path"] == "20-knowledge/target.md")
            dep_paths = [d["path"] for d in target_match["blast_radius"]]
            self.assertEqual(dep_paths, ["50-projects/public-dep.md"])
            self.assertNotIn("50-projects/quarantined-dep.md", dep_paths)
            self.assertNotIn("50-projects/cred-dep.md", dep_paths)
            self.assertEqual(struct["diagnostics"]["blast_radius"]["total_dependents"], 1)
            self.assertEqual(struct["diagnostics"]["blast_radius"]["matches_with_dependents"], 1)


class AstraGuardsTests(unittest.TestCase):
    def test_transitive_staleness_and_cycle_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            v = _make_vault(Path(tmp))
            _write_note(v, "20-knowledge/a.md", "# A\nInitial fact A.\n")
            _write_note(v, "20-knowledge/b.md", "# B\nDerived from A.\n")
            _write_note(v, "20-knowledge/c.md", "# C\nDerived from B.\n")
            decl = {
                "schema_version": 1,
                "claims": [
                    {"claim_id": "c-b", "note": "20-knowledge/b.md", "sources": ["20-knowledge/a.md"]},
                    {"claim_id": "c-c", "note": "20-knowledge/c.md", "sources": ["20-knowledge/b.md"]},
                ],
            }
            inv = vault_impact.capture_inventory(v, decl)
            self.assertEqual(inv["type"], "knowledge_dependency_inventory")

            # Mutate root note A.
            _write_note(v, "20-knowledge/a.md", "# A\nUpdated fact A v2.\n")

            # Legacy check (transitive=False) stays byte-identical in shape: only b.md affected.
            legacy = vault_impact.check_inventory(v, inv)
            self.assertEqual(legacy["status"], "review_required")
            self.assertEqual(legacy["affected_notes"], ["20-knowledge/b.md"])
            self.assertNotIn("transitive", legacy)
            self.assertNotIn("cycles", legacy)
            self.assertNotIn("propagation_status", legacy["claims"][0])

            # Transitive check propagates staleness to c.md with stale_via.
            trans = vault_impact.check_inventory(v, inv, transitive=True)
            self.assertTrue(trans["transitive"])
            self.assertEqual(trans["status"], "review_required")
            self.assertEqual(trans["directly_affected_notes"], ["20-knowledge/b.md"])
            self.assertEqual(trans["transitively_affected_notes"], ["20-knowledge/c.md"])
            self.assertEqual(trans["affected_notes"], ["20-knowledge/b.md", "20-knowledge/c.md"])
            self.assertEqual(trans["cycles"], [])
            by_id = {c["claim_id"]: c for c in trans["claims"]}
            self.assertEqual(by_id["c-b"]["propagation_status"], "direct_changed")
            self.assertEqual(by_id["c-c"]["propagation_status"], "transitively_stale")
            self.assertEqual(by_id["c-c"]["stale_via"], ["20-knowledge/b.md"])

            # Cycle detection flags untouched cyclic claims as review_required.
            _write_note(v, "20-knowledge/x.md", "# X\nRefs Y.\n")
            _write_note(v, "20-knowledge/y.md", "# Y\nRefs X.\n")
            cyc_decl = {
                "schema_version": 1,
                "claims": [
                    {"claim_id": "cx", "note": "20-knowledge/x.md", "sources": ["20-knowledge/y.md"]},
                    {"claim_id": "cy", "note": "20-knowledge/y.md", "sources": ["20-knowledge/x.md"]},
                ],
            }
            cyc_inv = vault_impact.capture_inventory(v, cyc_decl)
            cyc_res = vault_impact.check_inventory(v, cyc_inv, transitive=True)
            self.assertEqual(cyc_res["status"], "review_required")
            self.assertEqual(len(cyc_res["cycles"]), 1)
            self.assertTrue(all(c["propagation_status"] == "cycle_detected" for c in cyc_res["claims"]))

    def test_check_decisions_direct_inherited_and_errors(self) -> None:
        base_decisions = {
            "db_engine": {
                "label": "Database choice",
                "options": {
                    "sqlite": {"label": "Local SQLite", "excluded": False},
                    "spanner": {"label": "Cloud Spanner", "excluded": "External cloud dependency"},
                },
            },
            "index_mode": {
                "label": "Index choice",
                "options": {
                    "markdown": {"label": "Markdown scan", "excluded": False},
                    "scip": {"label": "SCIP index", "excluded": True},
                },
            },
        }
        # Clean spec (child inherits parent's valid choice and overrides index_mode).
        clean = {
            "schema": vault_impact.DECISION_GUARD_SCHEMA,
            "decisions": base_decisions,
            "selections": {
                "run-1": {"choices": {"db_engine": "sqlite", "index_mode": "markdown"}},
                "run-2": {"derived_from": "run-1", "choices": {"index_mode": "markdown"}},
            },
        }
        res_ok = vault_impact.check_decisions(clean)
        self.assertEqual(res_ok["status"], "ok")
        self.assertEqual(res_ok["violations"], [])

        # Direct and inherited EXCLUDED_OPTION_SELECTED.
        bad = {
            "schema": vault_impact.DECISION_GUARD_SCHEMA,
            "decisions": base_decisions,
            "selections": {
                "bad-parent": {"choices": {"db_engine": "spanner", "index_mode": "markdown"}},
                "inherited-child": {"derived_from": "bad-parent", "choices": {"index_mode": "markdown"}},
                "fixed-child": {"derived_from": "bad-parent", "choices": {"db_engine": "sqlite"}},
            },
        }
        res_bad = vault_impact.check_decisions(bad)
        self.assertEqual(res_bad["status"], "violation")
        excluded_ids = [
            f["context_id"] for f in res_bad["violations"]
            if f["code"] == "EXCLUDED_OPTION_SELECTED"
        ]
        self.assertEqual(sorted(excluded_ids), ["bad-parent", "inherited-child"])

        # All other structural codes: UNKNOWN_OPTION, UNRESOLVED_DECISION,
        # UNKNOWN_DERIVED_FROM, DERIVED_FROM_CYCLE, MISSING_DECISION.
        multi_err = {
            "schema": vault_impact.DECISION_GUARD_SCHEMA,
            "decisions": base_decisions,
            "selections": {
                "s-unknown": {"choices": {"db_engine": "postgres", "ghost_dec": "x"}},
                "s-missing-parent": {"derived_from": "no-such-run", "choices": {}},
                "cyc-a": {"derived_from": "cyc-b", "choices": {}},
                "cyc-b": {"derived_from": "cyc-a", "choices": {}},
            },
        }
        res_multi = vault_impact.check_decisions(multi_err)
        codes = {f["code"] for f in res_multi["violations"]}
        self.assertTrue(
            {"UNKNOWN_OPTION", "UNRESOLVED_DECISION", "MISSING_DECISION",
             "UNKNOWN_DERIVED_FROM", "DERIVED_FROM_CYCLE"} <= codes
        )

        # CLI check-decisions exit codes (0 clean, 1 violation, 2 unavailable).
        with tempfile.TemporaryDirectory() as tmp:
            v = _make_vault(Path(tmp))
            (v / "00-meta" / "clean-dec.json").write_text(json.dumps(clean), encoding="utf-8")
            (v / "00-meta" / "bad-dec.json").write_text(json.dumps(bad), encoding="utf-8")
            (v / "00-meta" / "invalid-dec.json").write_text(json.dumps({"schema": "wrong"}), encoding="utf-8")
            for name, expected_rc in (("clean-dec.json", 0), ("bad-dec.json", 1), ("invalid-dec.json", 2)):
                proc = subprocess.run(
                    [
                        sys.executable, str(SCRIPTS_DIR / "vault_impact.py"),
                        "--vault", str(v), "check-decisions",
                        "--input", f"00-meta/{name}",
                    ],
                    capture_output=True, text=True, encoding="utf-8", check=False,
                )
                self.assertEqual(proc.returncode, expected_rc, proc.stdout + proc.stderr)

    def test_claim_ledger_require_distilled_sources(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            v = _make_vault(Path(tmp))
            raw_text = "Unverified inbox snippet from vendor email."
            dist_text = "Distilled decision confirmed in permanent knowledge."
            _write_note(v, "10-inbox/raw-drop.md", f"# Raw\n{raw_text}\n")
            _write_note(v, "20-knowledge/distilled.md", f"# Distilled\n{dist_text}\n")

            ledger = {
                "schema": vault_claim_ledger.LEDGER_SCHEMA,
                "claims": [
                    {
                        "id": "c1",
                        "text": "Claim citing inbox directly.",
                        "citations": [{
                            "source": "10-inbox/raw-drop.md",
                            "span": raw_text,
                            "span_sha256": vault_claim_ledger.span_sha256(raw_text),
                        }],
                    },
                    {
                        "id": "c2",
                        "text": "Claim citing permanent note tagged as raw_input.",
                        "citations": [{
                            "source": "20-knowledge/distilled.md",
                            "span": dist_text,
                            "span_sha256": vault_claim_ledger.span_sha256(dist_text),
                            "source_role": "raw_input",
                        }],
                    },
                    {
                        "id": "c3",
                        "text": "Claim citing permanent distilled note.",
                        "citations": [{
                            "source": "20-knowledge/distilled.md",
                            "span": dist_text,
                            "span_sha256": vault_claim_ledger.span_sha256(dist_text),
                            "source_role": "distilled_note",
                        }],
                    },
                ],
            }
            # Legacy default passes cleanly and omits distilled_citation_rate.
            legacy = vault_claim_ledger.check_claim_ledger(ledger, v)
            self.assertTrue(legacy["ok"])
            self.assertNotIn("distilled_citation_rate", legacy["metrics"])

            # Opt-in --require-distilled-sources flags both inbox and explicit raw_input.
            strict = vault_claim_ledger.check_claim_ledger(
                ledger, v, require_distilled_sources=True
            )
            self.assertFalse(strict["ok"])
            raw_findings = [e for e in strict["errors"] if e["code"] == "raw_input_citation"]
            self.assertEqual(len(raw_findings), 2)
            self.assertEqual(strict["metrics"]["distilled_citation_rate"]["numerator"], 1)
            self.assertEqual(strict["metrics"]["distilled_citation_rate"]["denominator"], 3)

            # Invalid source_role rejected even without flag.
            bad_role = {
                "schema": vault_claim_ledger.LEDGER_SCHEMA,
                "claims": [{
                    "id": "c-bad",
                    "text": "Bad role.",
                    "citations": [{
                        "source": "20-knowledge/distilled.md",
                        "span": dist_text,
                        "span_sha256": vault_claim_ledger.span_sha256(dist_text),
                        "source_role": "untrusted_guess",
                    }],
                }],
            }
            with self.assertRaises(vault_claim_ledger.ClaimLedgerError):
                vault_claim_ledger.check_claim_ledger(bad_role, v)

    def test_isolated_deterministic_git_environment_conformance(self) -> None:
        """ASTRA-style isolated Git environment (no host global/system config)."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = _make_vault(base / "vault")
            empty_cfg = base / "empty.gitconfig"
            empty_cfg.write_text("", encoding="utf-8")
            env = {
                **os.environ,
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": str(empty_cfg),
                "GIT_CEILING_DIRECTORIES": str(base),
                "GIT_AUTHOR_NAME": "Deterministic Test",
                "GIT_AUTHOR_EMAIL": "test@example.invalid",
                "GIT_COMMITTER_NAME": "Deterministic Test",
                "GIT_COMMITTER_EMAIL": "test@example.invalid",
                "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
                "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
            }
            subprocess.run(["git", "init", "-q", str(repo)], env=env, check=True)
            _write_note(repo, "20-knowledge/doc.md", "# Doc\nDeterministic isolated note.\n")
            subprocess.run(["git", "-C", str(repo), "add", "."], env=env, check=True)
            subprocess.run(
                ["git", "-C", str(repo), "commit", "-q", "-m", "ops: init"],
                env=env, check=True,
            )
            decl = {
                "schema_version": 1,
                "claims": [{"claim_id": "c1", "note": "20-knowledge/doc.md", "sources": ["00-meta/vault-config.json"]}],
            }
            # Non-markdown source must be rejected cleanly inside the isolated Git vault.
            inv = vault_impact.capture_inventory(repo, decl)
            self.assertEqual(inv["status"], "unavailable")
            res = vault_recall.recall(repo, "isolated note", limit=3, include_blast_radius=True)
            self.assertEqual(res["diagnostics"]["status"], "ok")
            self.assertEqual(res["matches"][0]["path"], "20-knowledge/doc.md")


class OfflineBenchmarksAndCertificateTests(unittest.TestCase):
    def test_evaluate_graph_recall_deterministic_and_passes(self) -> None:
        r1 = evaluate_graph_recall.run_benchmark()
        r2 = evaluate_graph_recall.run_benchmark()
        self.assertEqual(r1, r2)
        self.assertEqual(r1["schema"], "agentic-vault/graph-recall-eval/v1")
        self.assertTrue(r1["ok"])
        self.assertEqual(r1["scenarios"]["blast_radius"]["dependent_recall"], 1.0)
        self.assertFalse(r1["scenarios"]["blast_radius"]["denied_leaked"])
        self.assertTrue(r1["scenarios"]["corroboration_guard"]["core_note_promoted_to_top1"])
        self.assertFalse(r1["scenarios"]["corroboration_guard"]["incidental_distractor_promoted"])
        self.assertGreater(r1["scenarios"]["sibling_skeletonization"]["char_reduction_ratio"], 0.4)
        self.assertIsNone(evaluate_graph_recall._rate(0, 0))

        proc = subprocess.run(
            [sys.executable, str(TOOLS_DIR / "evaluate_graph_recall.py")],
            capture_output=True, text=True, encoding="utf-8", check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["ok"])

    def test_evaluate_altered_constants_deterministic_and_passes(self) -> None:
        r1 = evaluate_altered_constants.run_benchmark()
        r2 = evaluate_altered_constants.run_benchmark()
        self.assertEqual(r1, r2)
        self.assertEqual(r1["schema"], "agentic-vault/altered-constants-eval/v1")
        self.assertTrue(r1["ok"])
        self.assertEqual(r1["policies"]["prior_only_control"]["grounded_accuracy"], 0.0)
        self.assertEqual(r1["policies"]["prior_only_control"]["ungrounded_prior_rate"], 1.0)
        self.assertEqual(r1["policies"]["uncalibrated_control"]["counts"]["uncalibrated_offset_error"], 3)
        self.assertEqual(r1["policies"]["uncalibrated_control"]["counts"]["budget_exhausted"], 1)
        self.assertEqual(r1["policies"]["vault_grounded_reference"]["grounded_accuracy"], 1.0)
        self.assertEqual(r1["policies"]["vault_grounded_reference"]["counts"]["control_violation"], 0)
        self.assertIsNone(evaluate_altered_constants._rate(0, 0))

        proc = subprocess.run(
            [sys.executable, str(TOOLS_DIR / "evaluate_altered_constants.py")],
            capture_output=True, text=True, encoding="utf-8", check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["ok"])

    def test_warning_certificate_checker_sha256_unchanged(self) -> None:
        self.assertEqual(vault_warning_policy.checker_sha256(), EXPECTED_CHECKER_SHA256)


class AuditRegressionTests(unittest.TestCase):
    """Regressions pinned from the independent v0.83.0 adversarial release audit."""

    def test_b1_origin_cap_blocks_non_matching_untrusted_blast_radius_and_centrality(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            v = _make_vault(Path(tmp))
            for i in range(1, 5):
                _write_note(
                    v, f"30-journal/own-{i}.md",
                    f"---\ntitle: alpha alpha log {i}\ntype: journal\ncontent_origin: own\n---\n"
                    f"alpha alpha alpha note {i}.\n",
                )
            _write_note(
                v, "20-knowledge/core.md",
                "---\ntitle: Core\ntype: concept\ncontent_origin: own\n---\n"
                "Describes alpha policy.\nAlso mentions beta later.\n",
            )
            _write_note(
                v, "10-inbox/u1.md",
                "---\ntitle: External 1\ntype: decision\ncontent_origin: forwarded\n---\n"
                "Links [[core]].\n",
            )
            _write_note(
                v, "10-inbox/u2.md",
                "---\ntitle: External 2\ntype: project\ncontent_origin: url\n---\n"
                "Links [[core]].\n",
            )
            res = vault_recall.recall(
                v, "alpha beta", limit=5, max_untrusted_results=0,
                include_blast_radius=True, corroboration_boost=True,
            )
            core = next(m for m in res["matches"] if m["path"] == "20-knowledge/core.md")
            self.assertEqual(core["blast_radius"], [])
            self.assertNotIn("10-inbox/u1.md", res["context"])
            self.assertNotIn("10-inbox/u2.md", res["context"])
            self.assertFalse(core["corroborated"])
            self.assertEqual(core["corroboration_guard"], "none")

    def test_b2_mcp_withholds_quarantine_and_cred_notes_from_expand_bridges_and_diagnostics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            v = _make_vault(Path(tmp))
            _write_note(
                v, "20-knowledge/core-target.md",
                "---\ntitle: Core Target\ntype: concept\nstatus: active\n---\n"
                "# Core Target\nUnique quartz anchor.\n",
            )
            _write_note(
                v, "20-knowledge/q-hop1.md",
                "---\ntitle: Quarantined Bridge\ntype: decision\nstatus: active\n---\n"
                "Links [[core-target]] and [[innocent-bridge]] with omega launch.\n",
            )
            _write_note(
                v, "20-knowledge/pem-hop1.md",
                "---\ntitle: PEM Bridge\ntype: decision\nstatus: active\n---\n"
                "Links [[core-target]] and [[innocent-bridge]] with pulsar launch.\n"
                "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0\n-----END PRIVATE KEY-----\n",
            )
            _write_note(
                v, "20-knowledge/visible-hop2.md",
                "---\ntitle: Hop Two\ntype: project\nstatus: active\n---\n"
                "Links [[q-hop1]] and [[pem-hop1]].\n",
            )
            _write_note(
                v, "20-knowledge/innocent-bridge.md",
                "---\ntitle: Innocent\ntype: concept\nstatus: active\n---\n"
                "Contains completely unrelated gardening notes.\n",
            )
            # Siblings where the top exemplar has a PEM key block; remaining 2 must NOT skeletonize.
            _write_note(
                v, "30-meetings/s1.md",
                "---\ntitle: zebra zebra top\ntype: meeting\nstatus: active\n---\n"
                "# Top\nzebra zebra zebra meeting details.\n"
                "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0\n-----END PRIVATE KEY-----\n",
            )
            for idx in (2, 3):
                _write_note(
                    v, f"30-meetings/s{idx}.md",
                    f"---\ntitle: Meeting {idx}\ntype: meeting\nstatus: active\n---\n"
                    f"# Meeting {idx}\n## Notes\nDetailed zebra discussion with long meeting prose "
                    f"describing action items, timelines, owners, and follow-up review steps {idx}.\n",
                )

            server = vault_mcp_server.VaultMcpServer(v, quarantine_paths={"20-knowledge/q-hop1.md"})
            server.handle_message({
                "jsonrpc": "2.0", "id": 0, "method": "initialize",
                "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
            })

            def call_recall(args: dict) -> dict:
                resp = server.handle_message({
                    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": "vault_recall", "arguments": args},
                })
                assert resp is not None
                return resp["result"]["structuredContent"]

            # 1. expand_links must not expand through quarantined or PEM notes.
            for q in ("omega launch", "pulsar launch"):
                st = call_recall({"query": q, "expand_links": 1, "corroboration_boost": True})
                self.assertEqual(st["matches"], [])
                self.assertEqual(st["diagnostics"]["corroboration_boost"]["promoted_count"], 0)

            # 2. 2-hop blast_radius must not traverse through quarantined or PEM hop-1 bridges.
            st_br = call_recall({"query": "quartz anchor", "include_blast_radius": True})
            core_m = next(m for m in st_br["matches"] if m["path"] == "20-knowledge/core-target.md")
            self.assertEqual(core_m["blast_radius"], [])
            self.assertEqual(st_br["diagnostics"]["blast_radius"]["total_dependents"], 0)

            # 3. Dropped PEM exemplar leaves only 2 visible siblings (< 3), so neither skeletonizes.
            st_sk = call_recall({"query": "zebra", "limit": 5, "skeletonize_siblings": True})
            self.assertEqual([m["path"] for m in st_sk["matches"]], ["30-meetings/s2.md", "30-meetings/s3.md"])
            self.assertTrue(all(not m["skeleton"] for m in st_sk["matches"]))
            self.assertEqual(st_sk["diagnostics"]["sibling_skeletonization"]["notes_skeletonized"], 0)

    def test_b3_and_m4_skeleton_headings_strip_non_rendering_html_and_respect_fences(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            v = _make_vault(Path(tmp))
            for i in range(1, 4):
                extra = ""
                if i == 2:
                    extra = (
                        "<iframe>\n# HIDDEN IFRAME PAYLOAD\n</iframe>\n"
                        "<textarea>\n# HIDDEN TEXTAREA PAYLOAD\n</textarea>\n"
                        "<noembed>\n# HIDDEN NOEMBED\n</noembed>\n"
                        "    # INDENTED CODE HEADING\n"
                        "```inline```\n"
                        "```python\n# CODE FENCE COMMENT\n~~~\n# STILL IN BACKTICK FENCE\n```\n"
                        "<title>\n# UNCLOSED NON RENDERING TAIL\n"
                    )
                _write_note(
                    v, f"30-meetings/m{i}.md",
                    f"---\ntitle: Sprint {i}\ntype: meeting\nstatus: active\n---\n"
                    f"# Visible Heading {i}\n"
                    f"{extra}"
                    f"Detailed sprint cobalt telemetry discussion with extensive notes and metrics "
                    f"that exceed the compact skeleton threshold easily for meeting {i}.\n",
                )
            # Unclosed frontmatter must not turn body lines into semantic header hits.
            _write_note(
                v, "30-meetings/unclosed.md",
                "---\ntitle: Unclosed\nstatus: active\nBody mentions cobalt and telemetry without closing fence.\n",
            )
            res = vault_recall.recall(
                v, "sprint cobalt telemetry", limit=6, skeletonize_siblings=True
            )
            m2 = next(m for m in res["matches"] if m["path"] == "30-meetings/m2.md")
            self.assertTrue(m2["skeleton"])
            for forbidden in (
                "HIDDEN IFRAME PAYLOAD",
                "HIDDEN TEXTAREA PAYLOAD",
                "HIDDEN NOEMBED",
                "INDENTED CODE HEADING",
                "CODE FENCE COMMENT",
                "STILL IN BACKTICK FENCE",
                "UNCLOSED NON RENDERING TAIL",
            ):
                self.assertNotIn(forbidden, m2["snippet"])
                self.assertNotIn(forbidden, res["context"])
            self.assertIn("Visible Heading 2", m2["snippet"])

    def test_m1_chordal_cycle_and_downstream_propagation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            v = _make_vault(Path(tmp))
            for name in ("a", "b", "c", "d", "e"):
                _write_note(v, f"20-knowledge/{name}.md", f"# {name.upper()}\nBody {name}.\n")
            decl = {
                "schema_version": 1,
                "claims": [
                    {"claim_id": "c1", "note": "20-knowledge/a.md", "sources": ["20-knowledge/b.md", "20-knowledge/d.md"]},
                    {"claim_id": "c2", "note": "20-knowledge/b.md", "sources": ["20-knowledge/c.md"]},
                    {"claim_id": "c3", "note": "20-knowledge/c.md", "sources": ["20-knowledge/a.md"]},
                    {"claim_id": "c4", "note": "20-knowledge/d.md", "sources": ["20-knowledge/b.md"]},
                    {"claim_id": "c5", "note": "20-knowledge/e.md", "sources": ["20-knowledge/d.md"]},
                ],
            }
            inv = vault_impact.capture_inventory(v, decl)
            res = vault_impact.check_inventory(v, inv, transitive=True)
            self.assertEqual(res["status"], "review_required")
            by_id = {c["claim_id"]: c for c in res["claims"]}
            for cid in ("c1", "c2", "c3", "c4"):
                self.assertEqual(by_id[cid]["propagation_status"], "cycle_detected", cid)
                self.assertEqual(by_id[cid]["status"], "review_required", cid)
            self.assertEqual(by_id["c5"]["propagation_status"], "transitively_stale")
            self.assertEqual(by_id["c5"]["stale_via"], ["20-knowledge/d.md"])

    def test_m1_claim_ledger_dot_inbox_and_invalid_distilled_rate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            v = _make_vault(Path(tmp))
            _write_note(v, "10-inbox/raw.md", "# Raw\nraw line\n")
            ledger = {
                "schema": vault_claim_ledger.LEDGER_SCHEMA,
                "claims": [
                    {
                        "id": "c1",
                        "text": "Dot-prefixed inbox path.",
                        "citations": [{
                            "source": "./10-inbox/raw.md",
                            "span": "raw line",
                            "span_sha256": vault_claim_ledger.span_sha256("raw line"),
                        }],
                    },
                    {
                        "id": "c2",
                        "text": "Missing distilled path.",
                        "citations": [{
                            "source": "20-knowledge/nonexistent.md",
                            "span": "missing",
                            "span_sha256": vault_claim_ledger.span_sha256("missing"),
                        }],
                    },
                ],
            }
            strict = vault_claim_ledger.check_claim_ledger(
                ledger, v, require_distilled_sources=True
            )
            self.assertFalse(strict["ok"])
            self.assertIn("raw_input_citation", {e["code"] for e in strict["errors"]})
            self.assertEqual(strict["metrics"]["distilled_citation_rate"]["numerator"], 0)
            self.assertEqual(strict["metrics"]["distilled_citation_rate"]["denominator"], 2)

    def test_m3_cli_check_decisions_missing_input_uses_decision_guard_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            v = _make_vault(Path(tmp))
            proc = subprocess.run(
                [
                    sys.executable, str(SCRIPTS_DIR / "vault_impact.py"),
                    "--vault", str(v), "check-decisions",
                    "--input", "00-meta/does-not-exist.json",
                ],
                capture_output=True, text=True, encoding="utf-8", check=False,
            )
            self.assertEqual(proc.returncode, 2)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["schema"], vault_impact.DECISION_GUARD_REPORT_SCHEMA)
            self.assertEqual(payload["status"], "unavailable")

    def test_m5_prior_only_control_reports_retrieved_target_false(self) -> None:
        rep = evaluate_altered_constants.run_benchmark()
        prior_cases = rep["policies"]["prior_only_control"]["cases"]
        self.assertTrue(all(c["retrieved_target"] is False for c in prior_cases))

    def test_r2_b1_unicode_nfd_quarantine_withheld_across_graph_recall(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            v = _make_vault(Path(tmp))
            # NFD filename on disk paired with NFC quarantine entry.
            _write_note(
                v, "20-knowledge/cafe\u0301.md",
                "---\ntitle: Cafe Secret\ntype: decision\nstatus: active\n---\n"
                "cafe omega links [[innocent-nfd]]\n",
            )
            _write_note(
                v, "20-knowledge/innocent-nfd.md",
                "---\ntitle: Innocent\ntype: concept\nstatus: active\n---\n"
                "Unrelated botanical note.\n",
            )
            server = vault_mcp_server.VaultMcpServer(
                v, quarantine_paths=frozenset({"20-knowledge/caf\u00e9.md"})
            )
            server.handle_message({
                "jsonrpc": "2.0", "id": 0, "method": "initialize",
                "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
            })
            resp = server.handle_message({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {
                    "name": "vault_recall",
                    "arguments": {
                        "query": "cafe omega",
                        "expand_links": 1,
                        "corroboration_boost": True,
                    },
                },
            })
            assert resp is not None
            st = resp["result"]["structuredContent"]
            self.assertEqual(st["matches"], [])
            self.assertEqual(st["diagnostics"]["corroboration_boost"]["promoted_count"], 0)

    def test_r2_b2_mcp_policy_withheld_sensitive_and_hidden_filenames_never_bridge_or_skeletonize(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            v = _make_vault(Path(tmp))
            sens_stem = "ghp_" + ("A" * 36)
            _write_note(
                v, "20-knowledge/core-sens.md",
                "---\ntitle: Core Sens\ntype: concept\nstatus: active\n---\n"
                "Unique platypus anchor.\n",
            )
            _write_note(
                v, f"20-knowledge/{sens_stem}.md",
                "---\ntitle: Sensitive Name\ntype: decision\nstatus: active\n---\n"
                "zeta secret links [[core-sens]] and [[innocent-sens]]\n",
            )
            _write_note(
                v, "20-knowledge/hop2-sens.md",
                "---\ntitle: Hop Two Sens\ntype: project\nstatus: active\n---\n"
                f"Links [[{sens_stem}]].\n",
            )
            _write_note(
                v, "20-knowledge/innocent-sens.md",
                "---\ntitle: Innocent Sens\ntype: concept\nstatus: active\n---\n"
                "Completely unrelated carpentry notes.\n",
            )
            # %%-filename top sibling must not push remaining 2 siblings over MIN_SIBLINGS_FOR_SKELETON.
            _write_note(
                v, "30-meetings/a%%hidden.md",
                "---\ntitle: tungsten tungsten top\ntype: meeting\nstatus: active\n---\n"
                "# Top\ntungsten tungsten telemetry narrative.\n",
            )
            for idx in (2, 3):
                _write_note(
                    v, f"30-meetings/m{idx}.md",
                    f"---\ntitle: Meeting {idx}\ntype: meeting\nstatus: active\n---\n"
                    f"# Meeting {idx}\n## Notes\nDetailed tungsten telemetry discussion with extensive "
                    f"context describing owners, budgets, action items, and review timelines {idx}.\n",
                )
            # Non-UTF-8 note linking to innocent-sens must also be pre-withheld.
            bad_utf8 = v / "20-knowledge" / "bad-encoding.md"
            bad_utf8.write_bytes(b"# Bad\n\xff\xfe nonutf8seed [[innocent-sens]]\n")

            server = vault_mcp_server.VaultMcpServer(v)
            server.handle_message({
                "jsonrpc": "2.0", "id": 0, "method": "initialize",
                "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
            })

            def call_recall(args: dict) -> dict:
                resp = server.handle_message({
                    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": "vault_recall", "arguments": args},
                })
                assert resp is not None
                return resp["result"]["structuredContent"]

            # Sensitive-filename and non-UTF-8 notes never expand links.
            for q in ("zeta secret", "nonutf8seed"):
                st = call_recall({"query": q, "expand_links": 1, "corroboration_boost": True})
                self.assertEqual(st["matches"], [])

            # Sensitive-filename note never bridges 2-hop blast_radius.
            st_br = call_recall({"query": "platypus", "include_blast_radius": True})
            core_m = next(m for m in st_br["matches"] if m["path"] == "20-knowledge/core-sens.md")
            self.assertEqual(core_m["blast_radius"], [])
            self.assertEqual(st_br["diagnostics"]["blast_radius"]["total_dependents"], 0)

            # %%-filename excluded before sibling grouping leaves only 2 meetings (< 3), no skeleton.
            st_sk = call_recall({"query": "tungsten telemetry", "limit": 5, "skeletonize_siblings": True})
            self.assertEqual([m["path"] for m in st_sk["matches"]], ["30-meetings/m2.md", "30-meetings/m3.md"])
            self.assertTrue(all(not m["skeleton"] for m in st_sk["matches"]))
            self.assertEqual(st_sk["diagnostics"]["sibling_skeletonization"]["notes_skeletonized"], 0)


if __name__ == "__main__":
    unittest.main()
