"""v0.82.0: dedup dry-run, MCP dual-era, bi-temporal completion."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
ENGINE_DIR = REPO_ROOT / "skills" / "agentic-vault" / "scripts"
sys.path.insert(0, str(ENGINE_DIR))

import vault_bitemporal as bitemporal  # noqa: E402
import vault_consolidation as consolidation  # noqa: E402
import vault_mcp_server as mcp  # noqa: E402


def modern_params(**extra):
    params = {"_meta": {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "t",
                                               "version": "0"},
    }}
    params.update(extra)
    return params


def request(request_id, method, params=None):
    message = {"jsonrpc": "2.0", "id": request_id, "method": method}
    if params is not None:
        message["params"] = params
    return message


class McpDualEraTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        (root / "00-meta").mkdir()
        (root / "00-meta" / "vault-config.json").write_text(json.dumps({
            "schema_version": 2, "vault_name": "t",
            "deny_zones": ["90-private"], "exclude_dirs": [".git"],
        }), encoding="utf-8")
        (root / "notes").mkdir()
        (root / "notes" / "hello.md").write_text(
            "# Hello\nmarker text here\n", encoding="utf-8")
        self.server = mcp.VaultMcpServer(root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_discover_without_initialize(self):
        response = self.server.handle_message(
            request(1, "server/discover", modern_params()))
        result = response["result"]
        self.assertEqual(result["resultType"], "complete")
        self.assertEqual(result["supportedVersions"][0], "2026-07-28")
        self.assertIn("2025-11-25", result["supportedVersions"])
        self.assertEqual(result["ttlMs"], 0)
        self.assertEqual(result["cacheScope"], "private")
        self.assertEqual(
            result["_meta"]["io.modelcontextprotocol/serverInfo"],
            {"name": "agentic-vault", "version": mcp.SERVER_VERSION})

    def test_modern_tools_list_and_call_stateless(self):
        response = self.server.handle_message(
            request(1, "tools/list", modern_params()))
        self.assertEqual(response["result"]["cacheScope"], "private")
        self.assertEqual(response["result"]["ttlMs"], 0)
        response = self.server.handle_message(request(
            2, "tools/call",
            modern_params(name="vault_health", arguments={})))
        self.assertEqual(response["result"]["resultType"], "complete")
        self.assertNotIn("ttlMs", response["result"])
        self.assertTrue(
            response["result"]["structuredContent"]["read_only"])

    def test_modern_resources_read_cache_hints_and_error_code(self):
        response = self.server.handle_message(request(
            1, "resources/read",
            modern_params(uri="vault://note/notes/hello.md")))
        self.assertEqual(response["result"]["ttlMs"], 0)
        self.assertEqual(response["result"]["cacheScope"], "private")
        response = self.server.handle_message(request(
            2, "resources/read",
            modern_params(uri="vault://note/notes/missing.md")))
        self.assertEqual(response["error"]["code"], -32602)

    def test_modern_unsupported_version_lists_supported(self):
        params = {"_meta": {
            "io.modelcontextprotocol/protocolVersion": "2099-01-01",
            "io.modelcontextprotocol/clientCapabilities": {}}}
        response = self.server.handle_message(
            request(1, "tools/list", params))
        self.assertEqual(response["error"]["code"], -32022)
        self.assertEqual(response["error"]["data"]["supported"],
                         ["2026-07-28"])

    def test_modern_missing_capabilities_refused(self):
        params = {"_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28"}}
        response = self.server.handle_message(
            request(1, "server/discover", params))
        self.assertEqual(response["error"]["code"], -32602)

    def test_modern_initialize_and_ping_removed(self):
        for method in ("initialize", "ping"):
            response = self.server.handle_message(
                request(1, method, modern_params()))
            self.assertEqual(response["error"]["code"], -32601, method)

    def test_legacy_handshake_unchanged(self):
        response = self.server.handle_message(request(1, "initialize", {
            "protocolVersion": "2025-11-25", "capabilities": {},
            "clientInfo": {"name": "t", "version": "0"}}))
        self.assertEqual(response["result"]["protocolVersion"],
                         "2025-11-25")
        self.assertNotIn("resultType", response["result"])
        response = self.server.handle_message(request(2, "tools/list"))
        self.assertNotIn("ttlMs", response["result"])
        response = self.server.handle_message(request(
            3, "resources/read",
            {"uri": "vault://note/notes/missing.md"}))
        self.assertEqual(response["error"]["code"], -32002)

    def test_legacy_meta_progress_token_stays_legacy(self):
        self.server.handle_message(request(1, "initialize", {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "t", "version": "0"}}))
        response = self.server.handle_message(request(
            2, "tools/list", {"_meta": {"progressToken": "abc"}}))
        self.assertIn("tools", response["result"])
        self.assertNotIn("resultType", response["result"])

    def test_manifest_hash_covers_input_schema_descriptions(self):
        manifest = mcp.tool_definitions_manifest()
        self.assertIn("inputSchema", manifest["hash_covers"])
        self.assertIn("description", manifest["hash_covers"])
        self.assertEqual(mcp.audit_tool_definitions(), [])


class ConsolidationTests(unittest.TestCase):
    def test_propose_dry_run_with_mac_fields(self):
        notes = [
            {"path": "a.md",
             "text": "the recall gate abstains when margin is small"},
            {"path": "b.md",
             "text": "the recall gate abstains when margin is small today"},
            {"path": "c.md",
             "text": "completely different topic about cooking rice"},
        ]
        report = consolidation.propose(notes, threshold=0.5)
        self.assertEqual(report["claim"],
                         "dry_run_proposal_only_no_apply_path")
        self.assertEqual(len(report["proposals"]), 1)
        proposal = report["proposals"][0]
        self.assertIn(proposal["representative"], ("a.md", "b.md"))
        self.assertTrue(proposal["diff_preview"])
        mac = report["merge_accountability"]
        self.assertIn("false_merge_rate_at_threshold", mac)
        self.assertEqual(mac["decision_record"]["status"],
                         "pending_human_review")
        self.assertIn("undo", mac)
        self.assertEqual(len(report["proposal_sha256"]), 64)

    def test_negation_difference_blocked_not_proposed(self):
        notes = [
            {"path": "a.md",
             "text": "the gate abstains when the margin is small today"},
            {"path": "b.md",
             "text": "the gate does not abstain when the margin is "
                     "small today"},
        ]
        report = consolidation.propose(notes, threshold=0.3)
        self.assertEqual(report["proposals"], [])
        self.assertEqual(len(report["blocked_pairs"]), 1)
        self.assertIn("negation_differs",
                      report["blocked_pairs"][0]["risk_flags"])

    def test_evaluate_thresholds_publishes_false_merge_rate(self):
        report = consolidation.evaluate_thresholds()
        self.assertEqual(len(report["thresholds"]), 5)
        for row in report["thresholds"]:
            self.assertEqual(row["false_merges"], 0)
            self.assertEqual(row["false_merge_rate"], 0.0)
        at_default = [row for row in report["thresholds"]
                      if row["threshold"] == 0.8][0]
        self.assertGreater(at_default["true_merges"], 0)

    def test_minhash_lsh_blocking_finds_duplicates(self):
        notes = consolidation._fixture_notes()
        report = consolidation.propose(
            notes, threshold=0.8, blocking="minhash-lsh")
        self.assertGreater(len(report["proposals"]), 0)
        for proposal in report["proposals"]:
            self.assertGreaterEqual(proposal["jaccard"], 0.8)


class BitemporalTests(unittest.TestCase):
    def test_believed_at_separates_transaction_time(self):
        text = bitemporal._fixture_text()
        before = bitemporal.believed_at(text, as_believed_at="2026-02-15")
        alpha = [row["value"] for row in before["believed"]
                 if row["subject"] == "alpha"]
        self.assertEqual(alpha, ["kim"])
        after = bitemporal.believed_at(text, as_believed_at="2026-04-01")
        alpha = [row["value"] for row in after["believed"]
                 if row["subject"] == "alpha"]
        self.assertEqual(alpha, ["lee"])
        self.assertEqual(len(after["unknown_recorded"]), 1)

    def test_as_of_filters_validity(self):
        text = bitemporal._fixture_text()
        result = bitemporal.believed_at(
            text, as_believed_at="2026-01-15", as_of="2026-01-15")
        beta = [row["value"] for row in result["believed"]
                if row["subject"] == "beta"]
        self.assertEqual(beta, ["open"])
        # Believed later, the retracted row no longer answers even for
        # a validity date inside its old interval.
        result = bitemporal.believed_at(
            text, as_believed_at="2026-04-01", as_of="2026-01-15")
        beta = [row["value"] for row in result["believed"]
                if row["subject"] == "beta"]
        self.assertEqual(beta, [])

    def test_invalidation_proposals(self):
        text = (
            "| subject | relation | value | valid_from | recorded | "
            "status |\n|---|---|---|---|---|---|\n"
            "| alpha | owner | kim | 2026-01-01 | 2026-01-02 | "
            "confirmed |\n"
            "| alpha | owner | lee | 2026-03-01 | 2026-03-01 | "
            "confirmed |\n")
        report = bitemporal.invalidation_proposals(text)
        self.assertEqual(len(report["proposals"]), 1)
        self.assertEqual(report["proposals"][0]
                         ["proposed_retracted_at"], "2026-03-01")
        self.assertEqual(len(report["proposal_sha256"]), 64)

    def test_evaluate_current_and_lookback_separate(self):
        report = bitemporal.evaluate()
        self.assertEqual(report["scores"]["current"]["accuracy"], 1.0)
        self.assertEqual(report["scores"]["lookback"]["accuracy"], 1.0)
        self.assertEqual(report["unknown_recorded_rows"], 1)

    def test_ledger_without_retracted_column_still_parses(self):
        text = (
            "| subject | relation | value | recorded |\n"
            "|---|---|---|---|\n"
            "| alpha | owner | kim | 2026-01-02 |\n")
        result = bitemporal.believed_at(text, as_believed_at="2026-02-01")
        self.assertEqual(len(result["believed"]), 1)
        self.assertIsNone(result["believed"][0]["retracted_at"])



class ReviewRegressionTests(unittest.TestCase):
    def test_diff_preview_masks_secrets(self):
        secret = "password = hunter2secretvalue"
        notes = [
            {"path": "a.md", "text": "shared body words here today\n" + secret},
            {"path": "b.md", "text": "shared body words here today\n" + secret + " x"},
        ]
        report = consolidation.propose(notes, threshold=0.3)
        self.assertNotIn("hunter2secretvalue", json.dumps(report))

    def test_korean_negation_blocked(self):
        common = " ".join(f"단어{i}" for i in range(60))
        notes = [
            {"path": "a.md", "text": common + " 보류한다"},
            {"path": "b.md", "text": common + " 보류하지 않는다"},
        ]
        report = consolidation.propose(notes, threshold=0.5)
        self.assertEqual(report["proposals"], [])
        self.assertTrue(report["blocked_pairs"])

    def test_bitemporal_alias_and_unconfirmed(self):
        text = (
            "| subject | relation | value | until | recorded | status |\n"
            "|---|---|---|---|---|---|\n"
            "| alpha | owner | kim | 2026-02-01 | 2026-01-02 | confirmed |\n"
            "| beta | owner | lee | | 2026-01-02 | proposed |\n")
        result = bitemporal.believed_at(
            text, as_believed_at="2026-04-01", as_of="2026-04-01")
        self.assertEqual(result["believed"], [])
        self.assertEqual(len(result["unconfirmed"]), 1)

    def test_invalidation_picks_earliest_unretracted(self):
        text = (
            "| subject | relation | value | recorded | retracted_at | status |\n"
            "|---|---|---|---|---|---|\n"
            "| alpha | owner | kim | 2026-01-02 | | confirmed |\n"
            "| alpha | owner | park | 2026-05-01 | | confirmed |\n"
            "| alpha | owner | lee | 2026-03-01 | 2026-04-01 | confirmed |\n"
            "| alpha | owner | choi | 2026-04-15 | | confirmed |\n")
        report = bitemporal.invalidation_proposals(text)
        self.assertEqual(report["proposals"][0]["proposed_retracted_at"],
                         "2026-04-15")


if __name__ == "__main__":
    unittest.main()
