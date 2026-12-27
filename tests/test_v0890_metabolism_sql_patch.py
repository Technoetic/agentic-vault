"""Tests for v0.89.0 P1/P2 modules: vault_metabolism and vault_sql_query."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "skills" / "agentic-vault" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import vault_metabolism as metab
import vault_sql_query as sqlq


def _write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


def _make_base_vault(tmp: str) -> Path:
    root = Path(tmp)
    _write(
        root,
        "00-meta/vault-config.json",
        json.dumps(
            {
                "version": 1,
                "deny_zones": ["90-private"],
                "exclude_dirs": [".obsidian"],
            },
            indent=2,
        )
        + "\n",
    )
    return root


class MetabolismDriftAndReliabilityTests(unittest.TestCase):
    def test_decay_advisor_protects_pinned_notes_and_emits_proactive_alerts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_base_vault(tmp)
            _write(
                root,
                "20-knowledge/stale-orphan.md",
                "---\ncreated: 2025-01-01\n---\n# Old Orphan\nUnreferenced draft.\n",
            )
            _write(
                root,
                "20-knowledge/pinned-decision.md",
                "---\ncreated: 2025-01-01\ntags: [decision, pinned]\n---\n# Core Decision\nStay protected.\n",
            )
            _write(
                root,
                "20-knowledge/expiring.md",
                "---\nupdated: 2026-04-10\nlease_until: 2026-04-20\nreview_by: 2026-04-14\n---\n# Lease Note\nLinks [[pinned-decision]].\n",
            )
            _write(
                root,
                "20-knowledge/hub-referrer.md",
                "---\nupdated: 2026-04-14\n---\n# Ref\nLinks [[pinned-decision]].\n",
            )
            res = metab.advise_vault(root, as_of="2026-04-15", alert_horizon_days=7)
            self.assertEqual(res["schema"], metab.METABOLISM_SCHEMA)
            self.assertEqual(res["claim"], "read_only_advisory_no_auto_delete")
            archive_paths = [p["path"] for p in res["archive_proposals"]]
            self.assertIn("20-knowledge/stale-orphan.md", archive_paths)
            self.assertNotIn("20-knowledge/pinned-decision.md", archive_paths)

            alert_kinds = {(a["path"], a["alert_kind"], a["severity"]) for a in res["proactive_alerts"]}
            self.assertIn(("20-knowledge/expiring.md", "lease_expiring_or_expired", "upcoming"), alert_kinds)
            self.assertIn(("20-knowledge/expiring.md", "scheduled_review_due", "overdue"), alert_kinds)
            self.assertIn(("20-knowledge/pinned-decision.md", "protected_hub_aging", "advisory"), alert_kinds)
            self.assertEqual(len(res["proposal_sha256"]), 64)

    def test_e_detector_triggers_on_degradation_and_stays_quiet_on_baseline(self) -> None:
        healthy = metab.detect_drift([1] * 25, baseline_rate=0.85, degraded_rate=0.55, alpha=0.05)
        self.assertFalse(healthy["cusum_alarm"])
        self.assertFalse(healthy["shiryaev_roberts_alarm"])

        degraded = metab.detect_drift(
            [1] * 10 + [0, 0, 1, 0, 0, 0, 1, 0, 0, 0],
            baseline_rate=0.85,
            degraded_rate=0.55,
            alpha=0.05,
        )
        self.assertEqual(degraded["schema"], metab.DRIFT_SCHEMA)
        self.assertTrue(degraded["cusum_alarm"])
        self.assertTrue(degraded["shiryaev_roberts_alarm"])
        self.assertGreaterEqual(degraded["cusum_alarm_step"], 11)

    def test_censored_reliability_never_pools_censored_with_exact(self) -> None:
        obs_reliable = [
            {"outcome": "success", "verification_status": "verified"} for _ in range(6)
        ] + [{"outcome": "unknown", "verification_status": "unknown"}]
        r1 = metab.assess_reliability(obs_reliable, min_exact_for_reliable=5)
        self.assertTrue(r1["censored_never_pooled"])
        self.assertEqual(r1["verdict"], "reliable")
        self.assertEqual(r1["exact_measurements"]["total"], 6)
        self.assertEqual(r1["exact_measurements"]["exact_success_rate"], 1.0)
        self.assertEqual(r1["censored_measurements"]["total"], 1)

        # Heavily censored or unverified observations must NOT become reliable.
        obs_censored = [
            {"outcome": "success", "verification_status": "verified"},
            {"outcome": "success", "verification_status": "unverified"},
            {"outcome": "success", "status": "timeout", "verification_status": "verified"},
            {"outcome": "unknown", "censored": True},
        ]
        r2 = metab.assess_reliability(obs_censored, min_exact_for_reliable=5)
        self.assertEqual(r2["verdict"], "unreliable")
        self.assertEqual(r2["exact_measurements"]["total"], 1)
        self.assertEqual(r2["censored_measurements"]["total"], 3)


class SqlSandboxPatchOntologyAndRevisitTests(unittest.TestCase):
    def test_sqlite_derived_query_reads_visible_notes_and_blocks_writes_pragmas_and_recursive_ctes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_base_vault(tmp)
            _write(
                root,
                "20-knowledge/service.md",
                (
                    "---\n"
                    "title: Gateway Service\n"
                    "evidence_kind: primary_observed\n"
                    "updated: 2026-04-10\n"
                    "---\n"
                    "# Gateway\n"
                    "Links [[ops]].\n"
                    "| subject | relation | value | recorded | status |\n"
                    "|---|---|---|---|---|\n"
                    "| gateway | port | 8443 | 2026-04-10 | confirmed |\n"
                ),
            )
            _write(root, "90-private/secret.md", "# Private\nNever indexed.\n")
            _write(
                root,
                "20-knowledge/cred-note.md",
                "-----BEGIN PRIVATE KEY-----\nMIIEfakebody\n-----END PRIVATE KEY-----\n",
            )

            res = sqlq.query_vault_sql(
                root,
                "SELECT path, title, evidence_kind FROM notes ORDER BY path",
                source_date_epoch=1_700_000_000,
            )
            self.assertEqual(res["schema"], sqlq.SQL_QUERY_SCHEMA)
            self.assertTrue(res["read_only"])
            self.assertEqual(res["row_count"], 1)
            self.assertEqual(res["rows"][0]["path"], "20-knowledge/service.md")
            self.assertEqual(res["provenance"]["timestamp"], "2023-11-14T22:13:20Z")
            self.assertEqual(res["provenance"]["tables"]["bitemporal_rows"], 1)

            # Forbidden SQL statements must fail closed.
            for bad_sql in (
                "DELETE FROM notes",
                "DROP TABLE notes",
                "PRAGMA table_info(notes)",
                "SELECT * FROM notes; DROP TABLE notes",
                "SELECT * FROM sqlite_master",
                "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) SELECT x FROM c",
                "SELECT load_extension('evil')",
            ):
                with self.subTest(sql=bad_sql):
                    with self.assertRaises(sqlq.SqlQueryError):
                        sqlq.query_vault_sql(root, bad_sql)

    def test_rfc6902_json_patch_dry_run_is_atomic_and_strict_on_booleans(self) -> None:
        doc = {"version": 1, "deny_zones": ["90-private"], "flag": True, "a/b": {"c~d": 1}}
        patch = [
            {"op": "test", "path": "/flag", "value": True},
            {"op": "test", "path": "/a~1b/c~0d", "value": 1},
            {"op": "add", "path": "/deny_zones/-", "value": "95-secrets"},
            {"op": "replace", "path": "/version", "value": 2},
            {"op": "copy", "from": "/version", "path": "/schema_rev"},
            {"op": "move", "from": "/schema_rev", "path": "/moved_rev"},
            {"op": "remove", "path": "/moved_rev"},
        ]
        res = sqlq.apply_json_patch_dry_run(doc, patch, source_date_epoch=1_700_000_000)
        self.assertEqual(res["schema"], sqlq.JSON_PATCH_SCHEMA)
        self.assertEqual(res["after_document"]["deny_zones"], ["90-private", "95-secrets"])
        self.assertEqual(res["after_document"]["version"], 2)
        self.assertEqual(res["timestamp"], "2023-11-14T22:13:20Z")
        # Original document is untouched (dry-run).
        self.assertEqual(doc["deny_zones"], ["90-private"])

        # Strict JSON equality: True != 1 must reject test op atomically.
        with self.assertRaises(sqlq.SqlQueryError):
            sqlq.apply_json_patch_dry_run(
                doc,
                [{"op": "test", "path": "/flag", "value": 1}],
            )

        # Moving a container into its own proper child must be rejected (RFC 6902 §4.4).
        with self.assertRaises(sqlq.SqlQueryError):
            sqlq.apply_json_patch_dry_run(
                {"a": {"b": {}}},
                [{"op": "move", "from": "/a", "path": "/a/b/c"}],
            )

    def test_oops_ontology_pitfall_linter_detects_all_six_pitfalls(self) -> None:
        ont = {
            "ontology_id": "test-ont",
            "entities": [
                {"id": "e1", "type": "service", "label": "Gateway", "aliases": ["GW"]},
                {"id": "e2", "type": "team", "label": "GW", "aliases": []},
                {"id": "e3", "type": "service", "label": "Orphan", "aliases": []},
            ],
            "relations": [
                {"id": "owns", "domain": "team", "range": "service"},
            ],
            "links": [
                {"id": "l1", "subject": "e1", "predicate": "owns", "object": "e2"},
                {"id": "l2", "subject": "e2", "predicate": "owns", "object": "e1"},
                {"id": "l3", "subject": "e1", "predicate": "owns", "object": "e1"},
            ],
            "metrics": [
                {"id": "m1", "label": "Latency", "definition": "p99", "unit": "ms", "grain": "", "population": "", "aggregation": ""},
            ],
        }
        res = sqlq.lint_ontology_pitfalls(ont)
        self.assertEqual(res["schema"], sqlq.ONTOLOGY_PITFALL_SCHEMA)
        found = set(res["counts_by_pitfall"])
        self.assertEqual(found, {
            "P01_ISOLATED_ENTITY",
            "P02_SYNONYM_COLLISION",
            "P03_DOMAIN_RANGE_MISMATCH",
            "P04_SELF_LOOP_LINK",
            "P05_RELATION_CYCLE",
            "P06_MISSING_METRIC_SLOTS",
        })

    def test_eight_class_generational_revisit_diff_surfaces_regressions(self) -> None:
        before = {
            "q1": {"found": True},
            "q2": {"found": False},
            "q3": {"found": False},
            "q4": {"found": True},
            "q5": {"found": True, "misread": False},
            "q6": {"found": True, "misread": True},
            "q7": {"found": True},
        }
        after = {
            "q1": {"found": True},                  # stable_pass
            "q2": {"found": False},                 # stable_miss
            "q3": {"found": True},                  # revealed
            "q4": {"found": False},                 # vanished (regression)
            "q5": {"found": True, "misread": True}, # misread_introduced (regression)
            "q6": {"found": True, "misread": False},# misread_eliminated
            "q7": {"found": True, "flagged": True}, # flagged
            "q8": {"found": True},                  # appeared
        }
        res = sqlq.compare_generations(before, after)
        self.assertEqual(res["schema"], sqlq.REVISIT_DIFF_SCHEMA)
        self.assertTrue(res["has_regressions"])
        self.assertEqual(res["regression_count"], 2)
        for cls in ("stable_pass", "stable_miss", "revealed", "appeared",
                    "vanished", "misread_introduced", "misread_eliminated", "flagged"):
            self.assertEqual(res["counts"][cls], 1, cls)

    def test_korean_entity_ngram_similarity_matches_abbreviated_names(self) -> None:
        high = sqlq.korean_entity_similarity("김민지", "민지")
        low = sqlq.korean_entity_similarity("김민지", "박서준")
        self.assertGreater(high, 0.7)
        self.assertEqual(low, 0.0)


class CliEndToEndTests(unittest.TestCase):
    def test_cli_entrypoints_for_metabolism_and_sql_query(self) -> None:
        import io
        from contextlib import redirect_stdout

        with tempfile.TemporaryDirectory() as tmp:
            root = _make_base_vault(tmp)
            _write(root, "20-knowledge/item.md", "---\nupdated: 2026-04-01\n---\n# Item\nHello.\n")
            outcomes_file = Path(tmp) / "outcomes.json"
            outcomes_file.write_text(json.dumps({"outcomes": [1, 1, 1, 1, 1]}), encoding="utf-8")
            doc_file = Path(tmp) / "doc.json"
            doc_file.write_text(json.dumps({"a": 1}), encoding="utf-8")
            patch_file = Path(tmp) / "patch.json"
            patch_file.write_text(json.dumps([{"op": "replace", "path": "/a", "value": 2}]), encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = metab.main(["advise", "--vault", str(root), "--as-of", "2026-04-15"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["notes_scanned"], 1)

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = metab.main(["detect-drift", "--outcomes", str(outcomes_file)])
            self.assertEqual(rc, 0)
            self.assertFalse(json.loads(buf.getvalue())["cusum_alarm"])

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = sqlq.main(["query", "--vault", str(root), "--sql", "SELECT COUNT(*) AS n FROM notes"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["rows"][0]["n"], 1)

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = sqlq.main([
                    "patch-dry-run", "--document", str(doc_file),
                    "--patch", str(patch_file), "--source-date-epoch", "1700000000",
                ])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["after_document"]["a"], 2)


class Round1AuditRegressionTests(unittest.TestCase):
    def test_sqlite_masks_all_columns_before_insert_and_blocks_printf_replace_dos(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_base_vault(tmp)
            fake_tok = "ghp_" + "C" * 36
            _write(
                root,
                "20-knowledge/leak.md",
                (
                    "---\n"
                    f"status: {fake_tok}\n"
                    f"updated: {fake_tok}\n"
                    f"{fake_tok}: val\n"
                    "---\n"
                    "| subject | relation | value | valid_from | valid_until | recorded | status | retracted_at |\n"
                    "| --- | --- | --- | --- | --- | --- | --- | --- |\n"
                    f"| s | r | v | 2026-01-01 | | {fake_tok} | confirmed | |\n"
                ),
            )
            # Finding #1: substr()/unicode() cannot reconstruct masked secrets from any column.
            res = sqlq.query_vault_sql(
                root,
                "SELECT substr(status, 1, 10) AS p1, substr(status, 11, 30) AS p2, "
                "substr(updated, 1, 10) AS u1 FROM notes",
            )
            self.assertEqual(res["rows"][0]["p1"], "[redacted]")
            self.assertEqual(res["rows"][0]["p2"], "")
            self.assertEqual(res["rows"][0]["u1"], "[redacted]")

            bt_res = sqlq.query_vault_sql(root, "SELECT substr(recorded, 1, 10) AS r1 FROM bitemporal_rows")
            self.assertEqual(bt_res["rows"][0]["r1"], "[redacted]")

            # Finding #6: printf and replace are blocked by the SQLite authorizer.
            for dos_sql in (
                "SELECT length(printf('%50000000s', 'a')) AS n",
                "SELECT replace('aaaaaaaaaa', 'a', 'aaaaaaaaaa') AS s",
            ):
                with self.assertRaises(sqlq.SqlQueryError):
                    sqlq.query_vault_sql(root, dos_sql)

    def test_rfc6902_move_rejects_bad_path_type_missing_self_move_and_non_finite_json(self) -> None:
        # Finding #10: non-string path, missing self-move, invalid self-move, and NaN fail closed.
        for bad_patch in (
            [{"op": "move", "from": "/a", "path": 123}],
            [{"op": "move", "from": "/missing", "path": "/missing"}],
            [{"op": "move", "from": "bad", "path": "bad"}],
            [{"op": "add", "path": "/x", "value": float("nan")}],
        ):
            with self.assertRaises(sqlq.SqlQueryError):
                sqlq.apply_json_patch_dry_run({"a": 1}, bad_patch)
        with self.assertRaises(sqlq.SqlQueryError):
            sqlq.apply_json_patch_dry_run({"a": float("inf")}, [])

    def test_revisit_diff_classifies_vanished_misread_as_regression_and_metabolism_fixes(self) -> None:
        # Finding #12: previously misread item that vanishes is a regression (vanished), not misread_eliminated.
        diff = sqlq.compare_generations(
            {"q1": {"found": True, "misread": True}},
            {"q1": {"found": False, "misread": False}},
        )
        self.assertEqual(diff["counts"]["vanished"], 1)
        self.assertEqual(diff["counts"]["misread_eliminated"], 0)
        self.assertTrue(diff["has_regressions"])

        # Finding #13: multi-line YAML tags protect pinned note; pending/draft verification_status is censored.
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_base_vault(tmp)
            _write(
                root,
                "20-knowledge/pinned-ml.md",
                "---\nupdated: 2020-01-01\ntags:\n  - architecture\n  - pinned\n---\n# Pinned\nKeep.\n",
            )
            adv = metab.advise_vault(root, as_of="2026-05-01")
            archived = [p["path"] for p in adv["archive_proposals"]]
            self.assertNotIn("20-knowledge/pinned-ml.md", archived)

        rel = metab.assess_reliability(
            [{"outcome": "success", "verification_status": "pending"} for _ in range(5)]
        )
        self.assertEqual(rel["verdict"], "unreliable")
        self.assertEqual(rel["exact_measurements"]["total"], 0)
        self.assertEqual(rel["censored_measurements"]["total"], 5)


class Round2AuditRegressionTests(unittest.TestCase):
    def test_rfc6902_copy_amplification_fails_fast_and_sensitive_paths_do_not_crash_sqlite(self) -> None:
        # R2 Finding 3: 30 self-doubling copy ops fail immediately under MAX_JSON_BYTES without OOM.
        doc = {"seed": "x" * 1024}
        bomb = [{"op": "copy", "from": "", "path": f"/k{i}"} for i in range(30)]
        with self.assertRaises(sqlq.SqlQueryError) as ctx:
            sqlq.apply_json_patch_dry_run(doc, bomb)
        self.assertEqual(str(ctx.exception), "patched_document_too_large")

        # R2 Finding 4: two visible notes with secret-shaped paths do not crash SQLite with IntegrityError.
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_base_vault(tmp)
            tok1 = "ghp_" + "D" * 36
            tok2 = "ghp_" + "E" * 36
            _write(root, f"20-knowledge/note-{tok1}.md", "# One\nBody.\n")
            _write(root, f"20-knowledge/note-{tok2}.md", "# Two\nBody.\n")
            _write(root, "20-knowledge/clean.md", "# Clean\nBody.\n")
            res = sqlq.query_vault_sql(root, "SELECT path FROM notes ORDER BY path")
            self.assertTrue(res["index_truncated"])
            self.assertEqual(res["rows"], [{"path": "20-knowledge/clean.md"}])

    def test_zero_indent_yaml_tags_and_pending_status_note_censored(self) -> None:
        # R2 Finding 6: zero-indent YAML tags protect pinned note; status='pending'/'draft' is censored.
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_base_vault(tmp)
            _write(
                root,
                "20-knowledge/zero-indent.md",
                "---\nupdated: 2020-01-01\ntags:\n- pinned # keep\n---\n# ZeroIndent\nBody.\n",
            )
            adv = metab.advise_vault(root, as_of="2026-05-01")
            self.assertNotIn("20-knowledge/zero-indent.md", [p["path"] for p in adv["archive_proposals"]])

        rel = metab.assess_reliability(
            [{"outcome": "success", "status": "pending"} for _ in range(5)]
        )
        self.assertEqual(rel["verdict"], "unreliable")
        self.assertEqual(rel["exact_measurements"]["total"], 0)
        self.assertEqual(rel["censored_measurements"]["total"], 5)


if __name__ == "__main__":
    unittest.main()
