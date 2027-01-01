"""Public recall, overlay and revision reports, exercised with synthetic notes only."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS = Path(__file__).resolve().parents[1] / "skills" / "agentic-vault" / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import vault_cascade as cascade
import vault_impact as impact
import vault_mcp_server as mcp
import vault_overlay as overlay
import vault_recall as recall
import vault_recall_support as support
import vault_sql_query as sql


class SyntheticVault(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.vault = Path(tmp.name)
        self.write("00-meta/vault-config.json", json.dumps({
            "version": 1, "deny_zones": ["90-private"], "exclude_dirs": [".obsidian"],
        }))

    def write(self, rel, text):
        dest = self.vault / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8", newline="\n")
        return dest

    def call_tool(self, name, args, quarantine=()):
        server = mcp.VaultMcpServer(self.vault, enable_overlay_tools=True,
                                    quarantine_paths=frozenset(quarantine))
        server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                               "params": {"protocolVersion": mcp.LATEST_PROTOCOL_VERSION,
                                          "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}})
        message = server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                         "params": {"name": name, "arguments": args}})
        return message

    def tool(self, name, args, quarantine=()):
        message = self.call_tool(name, args, quarantine)
        self.assertNotIn("error", message)
        self.assertFalse(message["result"].get("isError"), message)
        return message["result"]


class OverlayCoverage(SyntheticVault):
    def lexical(self, target="needle"):
        return overlay.overlay(self.vault, target)["axes"]["recall_lexical"]

    def test_true_miss_and_missing_budget_are_distinct(self):
        self.write("90-private/unseen.md", "needle")
        self.write("empty.md", "other")
        clean = self.lexical()
        self.assertEqual((clean["claim"], clean["answer_state"]), ("miss", "no_match_in_scope"))
        self.assertTrue(clean["search_complete"])
        self.write("oversize.md", "needle".ljust(recall.MAX_FILE_BYTES + 1))
        axes = overlay.overlay(self.vault, "needle")["axes"]
        item = axes["recall_lexical"]
        self.assertFalse(item["search_complete"])
        self.assertEqual(item["answer_state"], "not_enough_scope")
        self.assertIn("file_byte_limit", item["omissions"])
        for key in ("recall_lexical", "evidence_kind", "memory_guard"):
            self.assertEqual(axes[key]["claim"], "unavailable")
        self.write("visible.md", "needle")
        hit = self.lexical()
        self.assertEqual((hit["claim"], hit["answer_state"]), ("similar", "partial_matches"))
        self.assertEqual(hit["top_paths"], ["visible.md"])
        self.assertEqual(hit["scope_state"], "partial")

    def test_reader_boundaries_and_independent_budget(self):
        for length in (65536, 65537, 262144, 262145, 524288, 524289):
            with self.subTest(length=length):
                self.write("report.md", "needle\n".ljust(length, "x"))
                axes = overlay.overlay(self.vault, "needle")["axes"]
                self.assertEqual(axes["recall_lexical"]["claim"],
                                 "similar" if length <= 524288 else "unavailable")
                self.assertEqual(axes["memory_guard"]["claim"] == "unavailable", length > 65536)
                self.assertEqual(axes["evidence_kind"]["claim"] == "unavailable", length > 262144)
        # The text check counts characters, not UTF-8 bytes.
        self.write("report.md", "needle\n"+"가"*25000)
        self.assertNotEqual(overlay.overlay(self.vault, "needle")["axes"]["memory_guard"]["claim"],
                            "unavailable")

    def test_mcp_scope_withholds_details_even_when_there_is_a_small_hit(self):
        for size in (65537, 262145, 524289):
            with self.subTest(size=size):
                self.write("undisclosed.md", "needle\n".ljust(size))
                hidden = self.tool("vault_overlay", {"target": "needle"})
                self.assertNotIn("undisclosed", json.dumps(hidden))
                self.assertNotIn("file_byte_limit", json.dumps(hidden))
                lex = hidden["structuredContent"]["axes"]["recall_lexical"]
                self.assertEqual((lex["claim"], lex["answer_state"]), ("unavailable", "not_enough_scope"))
                path = self.write("visible.md", "needle")
                lex = self.tool("vault_overlay", {"target": "needle"})["structuredContent"]["axes"]["recall_lexical"]
                self.assertEqual((lex["top_paths"], lex["answer_state"]), (["visible.md"], "partial_matches"))
                path.unlink()

    def test_withholding_is_not_a_query_oracle_or_a_ranking_slot(self):
        self.write("public.md", "different")
        before = self.tool("vault_overlay", {"target":"needle", "limit":1})
        held = [f"hidden-{i}.md" for i in range(6)]
        for path in held:
            self.write(path, "# needle\nneedle needle")
        hidden = self.tool("vault_overlay", {"target":"needle", "limit":1}, held)
        self.assertEqual(before["structuredContent"]["axes"]["recall_lexical"],
                         hidden["structuredContent"]["axes"]["recall_lexical"])
        self.write("public.md", "needle")
        hit = self.tool("vault_overlay", {"target":"needle", "limit":1}, held)
        self.assertEqual(hit["structuredContent"]["axes"]["recall_lexical"]["top_paths"], ["public.md"])
        self.assertNotIn("hidden-", json.dumps(hit))

    def test_incomplete_mcp_recall_never_says_no_matching_notes(self):
        self.write("large.md", "needle".ljust(524289))
        result = self.tool("vault_recall", {"query":"needle"})
        self.assertEqual(result["structuredContent"]["diagnostics"]["answer_state"], "not_enough_scope")
        self.assertNotIn("No matching notes", result["content"][0]["text"])

    def test_query_budget_and_invalid_target_are_not_evidence_of_absence(self):
        self.write("one.md", "unique")
        self.assertEqual(self.lexical(" ".join(["q"+str(i) for i in range(32)]+["unique"]))["claim"],
                         "unavailable")
        self.assertEqual(self.lexical("?!")["claim"], "unavailable")

    def test_cli_keeps_the_other_axes_when_one_guard_cannot_finish(self):
        self.write("one.md", "needle".ljust(65537))
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(overlay.main(["overlay", "--vault", str(self.vault), "--target", "needle"]), 0)
        report = json.loads(output.getvalue())
        self.assertEqual(report["axes"]["memory_guard"]["claim"], "unavailable")
        self.assertEqual(report["axes"]["recall_lexical"]["claim"], "similar")

    def test_standalone_guards_disclose_partial_scans(self):
        self.write("large.md", "n".ljust(65537))
        self.write("small.md", "ready")
        for check in (overlay._guard.audit_vault, overlay._rel_guard.audit_relation_channels):
            report = check(self.vault)
            self.assertTrue(report["truncated"])
            self.assertEqual(report["notes_scanned"], 1)

    def test_screening_limit_is_partial_and_quarantine_is_outside_scope(self):
        self.write("a.md", "other")
        self.write("b.md", "needle")
        with mock.patch.object(overlay, "MAX_NOTES", 1):
            limited = self.tool("vault_overlay", {"target": "needle"})
            self.assertEqual(limited["structuredContent"]["axes"]["recall_lexical"]["claim"], "unavailable")
            allowed = self.tool("vault_overlay", {"target": "needle"}, ["a.md"])
            self.assertEqual(allowed["structuredContent"]["axes"]["recall_lexical"]["top_paths"], ["b.md"])

    def test_term_and_character_caps_across_backends(self):
        self.write("public.md", "needle")
        for backend in ("lexical", "bm25", "auto"):
            for query,reason in ((" ".join(f"q{i}" for i in range(40)), "query_term_limit"),
                                 ("needle "+"a"*1000, "query_character_limit")):
                report = recall.recall(self.vault, query, backend=backend)
                diagnostics = report["diagnostics"]
                self.assertEqual(diagnostics["query_truncated"], 1)
                self.assertIn(reason,diagnostics["omissions"])
                expected = "partial_matches" if report["matches"] else "not_enough_scope"
                self.assertEqual(diagnostics["answer_state"],expected)

    def test_clipped_query_keeps_inventory_for_supersession_and_graph(self):
        self.write("old.md", '---\nvalid_from: 2024-01-01\nsuperseded_by: "[[new]]"\n---\nrollback [[detail]]')
        self.write("new.md", "---\nvalid_from: 2025-01-01\n---\nrollback")
        self.write("detail.md", "Connected evidence")
        words = "rollback " + " ".join(f"p{i}" for i in range(31))
        options = dict(as_of="2024-12-31", expand_links=1, include_blast_radius=True)
        normal = recall.recall(self.vault, words, **options)
        self.assertEqual({m["path"] for m in normal["matches"]}, {"old.md", "detail.md"})
        for clipped in (words + " excess", words.ljust(1001)):
            result = recall.recall(self.vault, clipped, **options)
            self.assertEqual(result["matches"], normal["matches"])
            diag = result["diagnostics"]
            self.assertEqual(diag["answer_state"], "partial_matches")
            self.assertEqual(diag["blast_radius"], normal["diagnostics"]["blast_radius"])
            self.assertEqual(diag["omissions"], [
                "query_character_limit" if len(clipped) > 1000 else "query_term_limit"])
        mcp_options = {"expand_links": 1, "include_blast_radius": True}
        def diagnostics(query):
            args = {**mcp_options, "query": query}
            return self.tool("vault_recall", args)["structuredContent"]["diagnostics"]
        limited = diagnostics(words + " extra")
        self.assertEqual(limited["answer_state"], "partial_matches")
        self.assertEqual(limited["blast_radius"], diagnostics(words)["blast_radius"])

    def test_mcp_rejects_overlong_query_before_reading(self):
        self.write("a.md", "needle")
        query = "needle".ljust(1000)
        self.assertTrue(self.tool("vault_recall", {"query":query})["structuredContent"]["matches"])
        error = self.call_tool("vault_recall", {"query":query+"x"})["error"]
        self.assertEqual(error["code"], mcp.INVALID_PARAMS)
        self.assertEqual(error["data"]["error_code"], "bad_parameter")
        self.assertEqual(error["data"]["parameter"], "query")

    def test_undecodable_bytes_are_never_a_complete_miss(self):
        note = self.write("unknown.md", "")
        note.write_bytes(b"\xff\xfe" + "관리자 승인".encode("utf-16-le"))
        for backend in ("lexical", "auto", "bm25", "hybrid"):
            result = recall.recall(self.vault, "관리자", backend=backend)
            self.assertEqual(result["diagnostics"]["answer_state"], "not_enough_scope")
            self.assertIn("invalid_utf8", result["diagnostics"]["omissions"])
        self.assertEqual(self.lexical("관리자")["claim"], "unavailable")
        note.write_bytes(b"needle \xff")
        result = recall.recall(self.vault, "needle")
        self.assertEqual(result["diagnostics"]["answer_state"], "partial_matches")
        note.write_text("needle \ufffd", encoding="utf8")
        self.assertTrue(recall.recall(self.vault, "needle")["diagnostics"]["search_complete"])

    def test_unavailable_target_keeps_related_hits_without_a_success_claim(self):
        self.write("related.md", "see missing.md")
        for axis in (self.lexical("missing.md"),
                     self.tool("vault_overlay", {"target":"missing.md"})["structuredContent"]["axes"]["recall_lexical"]):
            self.assertEqual(axis["claim"], "unavailable")
            self.assertEqual(axis["answer_state"], "partial_matches")
            self.assertEqual(axis["top_paths"], ["related.md"])

    def test_ledger_and_layer_screening_are_consistent(self):
        cap = overlay.secret_filter.MAX_BODY_BYTES
        ledger = RevisionScope.ledger
        self.write("ledger.md", ledger.ljust(cap))
        args = {"ledger":"ledger.md"}
        ready = self.tool("vault_layer_status", args)["structuredContent"]
        self.assertEqual(ready["layers"]["bitemporal_ledger"]["row_count"], 2)
        self.write("ledger.md", ledger.ljust(cap+1))
        self.write("00-meta/hot.md", "a"*(cap+1))
        self.write("00-meta/handoff.md", "a"*(cap+1))
        self.write("claims.json", json.dumps({
            "schema": "agentic-vault/claim-ledger/v1", "claims": [],
        }).ljust(cap+1))
        status = self.call_tool("vault_layer_status", {**args, "claim_ledger":"claims.json"})["result"]
        self.assertTrue(status["isError"])
        layers = status["structuredContent"]["layers"]
        for key in ("bitemporal_ledger","claim_ledger","hot_surface","handoff_surface"):
            self.assertEqual(layers[key]["status"],"unavailable")
            self.assertNotIn("row_count",layers[key])
        view = self.tool("vault_overlay", {**args, "target":"owner"})["structuredContent"]
        self.assertEqual(view["layer_readiness"]["http_equivalent_status"],503)
        self.assertEqual(view["axes"]["bitemporal_ledger"]["claim"],"unavailable")
        self.write("ledger.md", ledger)
        with mock.patch.object(overlay,"MAX_NOTES",0):
            report = self.call_tool("vault_layer_status",args)["result"]["structuredContent"]
            self.assertFalse(report["ready"])
            self.assertEqual(report["layers"]["bitemporal_ledger"], {"status":"unavailable"})

    def test_evidence_kind_audit_tracks_uninspected_files(self):
        self.write("example.md", "test")
        guard = overlay._rel_guard
        self.assertFalse(guard.audit_evidence_kinds(self.vault)["truncated"])
        original = recall._read_regular_bytes
        def checked(path, *args, **kwargs):
            if path.name == "example.md":
                raise PermissionError("fixture")
            return original(path,*args,**kwargs)
        with mock.patch.object(recall, "_read_regular_bytes", checked):
            self.assertTrue(guard.audit_evidence_kinds(self.vault)["truncated"])
        def partial(root, deny, exclude, diagnostics):
            recall._omit(diagnostics,"scan_limit")
            return []
        with mock.patch.object(recall,"_markdown_paths",partial):
            self.assertTrue(guard.audit_evidence_kinds(self.vault)["truncated"])

    def test_unreadable_utf8_is_partial_on_both_mcp_surfaces(self):
        self.write("invalid.md", "").write_bytes(b"\xff\xfe")
        result = self.tool("vault_recall", {"query":"needle"})
        item = self.tool("vault_overlay", {"target":"needle"})
        self.assertEqual(result["structuredContent"]["diagnostics"]["answer_state"], "not_enough_scope")
        self.assertEqual(item["structuredContent"]["axes"]["recall_lexical"]["claim"], "unavailable")
        self.assertNotIn("invalid.md", json.dumps([result,item]))

    def test_mcp_recall_excludes_credential_blocks_before_ranking(self):
        self.write("public.md", "needle")
        self.write("hidden.md", "# needle\n-----BEGIN PRIVATE KEY-----\nneedle\n-----END PRIVATE KEY-----")
        for graph in (False, True):
            result = self.tool("vault_recall", {"query":"needle","limit":1,"corroboration_boost":graph})
            data = result["structuredContent"]
            self.assertEqual([m["path"] for m in data["matches"]], ["public.md"])
            # The note that was left out is counted, not named.
            self.assertEqual((data["diagnostics"]["answer_state"], data["diagnostics"]["withheld_notes"]), ("partial_matches", 1))
            self.assertNotIn("hidden.md", json.dumps(result))

    def test_partial_positives_keep_their_own_counts(self):
        self.write("large.md", "needle\n".ljust(65537))
        self.write("other.md", "needle")
        axes = overlay.overlay(self.vault, "needle")["axes"]
        self.assertEqual(axes["memory_guard"]["inspected_count"], 1)
        self.assertFalse(axes["memory_guard"]["inspection_complete"])
        self.assertTrue(axes["evidence_kind"]["inspection_complete"])
        self.assertFalse(axes["relation_guard"]["inspection_complete"])


class PartialEvidence(SyntheticVault):
    header = "| subject | relation | value |\n|---|---|---|\n"

    def facts(self, n):
        return self.header + "| endpoint | owner | first |\n" + "".join(
            f"| service{i} | owner | next |\n" for i in range(1, n))

    def sql(self):
        return sql.query_vault_sql(self.vault, "SELECT COUNT(*) AS total FROM bitemporal_rows")

    def test_relation_reader_limits_are_not_completed_misses(self):
        guard = overlay._rel_guard
        self.write("right.md", self.header + "| endpoint | owner | second |\n")
        for readable in (self.facts(256), (self.facts(1) + "\n") * 8):
            with self.subTest(size=len(readable)):
                self.write("left.md", readable)
                audit = guard.audit_relation_channels(self.vault)
                self.assertFalse(audit["truncated"])
                self.assertEqual(audit["conflicts_found"], 1)
                self.assertFalse(self.sql()["index_truncated"])
                self.assertFalse(overlay.eliminate_ordinary_explanations(self.vault)["truncated"])
        duplicate = "| subject | relation | value | subject |\n|---|---|---|---|\n| a | r | v | b |"
        for invalid in (self.facts(257), (self.facts(1) + "\n") * 9, duplicate):
            with self.subTest(size=len(invalid)):
                self.write("left.md", invalid)
                self.assertTrue(guard.audit_relation_channels(self.vault)["truncated"])
                self.assertTrue(overlay.eliminate_ordinary_explanations(self.vault)["truncated"])
                self.assertTrue(self.sql()["index_truncated"])
                for left, right in [(invalid, self.facts(1)), (self.facts(1), invalid)]:
                    self.assertIn("relation_scan_incomplete", guard.check_consolidation_pair(left, right))
                with self.assertRaises(cascade._bt.BitemporalError):
                    guard.extract_active_relations(invalid, "left.md")
                direct = overlay.overlay(self.vault, "endpoint")
                public = self.tool("vault_overlay", {"target": "endpoint"})["structuredContent"]
                for diag in (direct, public):
                    axis = diag["axes"]["relation_guard"]
                    self.assertFalse(axis["inspection_complete"])
                    self.assertEqual(axis["claim"], "unavailable")

    def test_unreadable_table_keeps_structured_bullets_with_partial_label(self):
        self.write("left.md", self.facts(257) + "\n- [[service]] -> owner -> blue\n")
        self.write("right.md", "- [[service]] -> owner -> green\n")
        report = overlay.overlay(self.vault, "service")["axes"]["relation_guard"]
        self.assertFalse(report["inspection_complete"])
        self.assertEqual(report["claim"], "annotation")
        self.assertEqual(report["conflict_count"], 1)
        query = sql.query_vault_sql(self.vault, "SELECT * FROM relations")
        self.assertTrue(query["index_truncated"])
        self.assertEqual(query["row_count"], 2)

    def test_unfinished_directory_walk_and_unreadable_note_are_partial(self):
        self.write("one.md", self.facts(1))
        def interrupted(root, deny, exclude, diagnostics):
            recall._omit(diagnostics, "directory_entry_limit")
            return []
        original = recall._read_regular_bytes
        def unreadable(path, *args, **kwargs):
            if path.name == "one.md":
                raise PermissionError("fixture")
            return original(path, *args, **kwargs)
        for name, impl in (("_markdown_paths", interrupted), ("_read_regular_bytes", unreadable)):
            with self.subTest(name=name), mock.patch.object(recall, name, impl):
                self.assertTrue(overlay.eliminate_ordinary_explanations(self.vault)["truncated"])
                self.assertTrue(self.sql()["index_truncated"])

    def test_miss_reasons_distinguish_query_and_file_limits(self):
        self.write("one.md", "baseline")
        query = " ".join(f"word{i}" for i in range(33))
        for backend in ("lexical", "bm25", "hybrid", "auto"):
            def reasons(q):
                result = recall.recall(self.vault, q, backend=backend, miss_diagnostics=True)
                return result["diagnostics"]["miss_diagnostics"]["not_answered"]
            with self.subTest(backend=backend):
                for q in (query, "Z"*1001):
                    markers = reasons(q)
                    self.assertIn("query_truncated", markers)
                    self.assertNotIn("omitted_files_not_searched", markers)
                with mock.patch.object(recall, "MAX_FILE_BYTES", 2):
                    markers = reasons(query)
                    self.assertIn("query_truncated", markers)
                    self.assertIn("omitted_files_not_searched", markers)
                    self.assertNotIn("query_truncated", reasons("unique"))

    def test_why_not_uses_real_rank_and_respects_quarantine(self):
        self.write("a.md", "needle")
        self.write("b.md", "needle")
        def why(name, held=frozenset()):
            return overlay.why_not_recalled(self.vault, "needle", name,
                                            limit=1, max_tokens=100, quarantine_paths=held)
        first = why("a.md")
        self.assertTrue(first["recalled"])
        second = why("b.md")
        self.assertEqual(second["reasons"], ["below_top_k_rank"])
        self.assertEqual(second["observed_wide_rank"], 2)
        self.assertEqual(why("b.md", frozenset(["a.md"]))["rank"], 1)
        for i in range(51):
            self.write(f"c{i:02d}.md", "needle")
        last = why("c50.md")
        self.assertEqual(last["observed_wide_rank"], 53)
        self.assertEqual(last["reasons"], ["below_top_k_rank"])

    def test_why_not_cannot_certify_no_overlap_after_a_limit(self):
        self.write("a.md", "unrelated")
        self.write("b.md", "needle")
        many = " ".join([*(f"rare{i}" for i in range(32)), "needle"])
        def why(q):
            return overlay.why_not_recalled(self.vault, q, "b.md", limit=1)["reasons"]
        self.assertIn("search_incomplete", why(many))
        self.assertNotIn("zero_lexical_overlap", why(many))
        with mock.patch.object(recall, "MAX_FILES", 1):
            self.assertIn("search_incomplete", why("needle"))
            self.assertNotIn("zero_lexical_overlap", why("needle"))
        self.assertEqual(why("other"), ["zero_lexical_overlap"])


class SnippetCoverage(SyntheticVault):
    query = "출고 승인 취소"

    def test_korean_coverage_and_literal_blocker_are_independent(self):
        complete = "출고 승인 취소 절차는 담당자 확인이다."
        negated = "출고 승인 취소는 금지한다."
        def rule(name, quote):
            return {"id":name, "alternatives":[{"path":"entry.md", "line":2, "quote":quote}]}
        contract = {"schema_version":1, "requirements":[rule("process", complete)],
                    "blockers":[rule("no", negated)]}
        for body, missing, observation in (
            (complete, [], "requirements_observed"),
            ("출고 승인 절차는 담당자 확인이다.", [3], "requirements_missing"),
            (negated, [], "blocker_observed"),
            ("출고 승인 절차는 담당자 확인이다.\n회의 취소는 전화로 한다.", [3], "requirements_missing"),
            ("비용 집계 절차는 담당자 확인이다.", None, "requirements_missing"),
        ):
            with self.subTest(body=body):
                self.write("entry.md", "# 규칙\n"+body+"\n")
                old = recall.recall(self.vault, self.query)
                result = recall.recall(self.vault, self.query, snippet_coverage=True)
                self.assertEqual(support.assess_support(result, contract)["observation_state"], observation)
                if missing is not None:
                    info = result["matches"][0].pop("snippet_coverage")
                    self.assertEqual(info["missing_term_positions"], missing)
                    self.assertEqual(info["matched_count"], 3-len(missing))
                    self.assertEqual(info["basis"], "visible_normalized_terms_only")
                    self.assertNotIn("취소", json.dumps(info, ensure_ascii=False))
                self.assertEqual(result, old)

    def test_cap_normalization_and_invalid_input(self):
        self.write("x.md", "Example ＡＰＩ")
        result = recall.recall(self.vault, "API api example", snippet_coverage=True)
        info = result["matches"][0]["snippet_coverage"]
        self.assertEqual((info["matched_count"], info["term_count"]), (2, 2))
        self.assertFalse(info["query_truncated"])
        for tail in (" ".join(f"q{i}" for i in range(35)), "X"*1050):
            result = recall.recall(self.vault, "api "+tail, snippet_coverage=True)
            self.assertTrue(result["matches"][0]["snippet_coverage"]["query_truncated"])
        self.assertEqual(recall.recall(self.vault, "api", snippet_coverage=1)["diagnostics"]["status"],
                         "invalid_options")

    def test_advanced_and_mcp_see_only_the_returned_snippet(self):
        self.write("취소.md", "출고 승인 절차\n이벤트 취소")
        for data in (recall.recall(self.vault, self.query, snippet_coverage=True, corroboration_boost=True),
                     self.tool("vault_recall", {"query":self.query, "snippet_coverage":True})["structuredContent"]):
            info = data["matches"][0]["snippet_coverage"]
            self.assertEqual(info["missing_term_positions"], [3])
            self.assertEqual(info["matched_term_positions"], [1, 2])
        default = self.tool("vault_recall", {"query":self.query})
        self.assertNotIn("snippet_coverage", default["structuredContent"]["matches"][0])

    def test_post_redaction_no_query_echo_or_synthetic_evidence(self):
        self.write("rule.md", "출고 승인 %%취소%%")
        result = self.tool("vault_recall", {"query":self.query, "snippet_coverage":True})
        self.assertNotIn("취소", json.dumps(result, ensure_ascii=False))
        self.assertEqual(result["structuredContent"]["matches"][0]["snippet_coverage"]["matched_count"], 2)
        skeleton = {"snippet": "출고 승인 취소", "skeleton": True}
        recall._annotate_snippet_coverage([skeleton], self.query)
        self.assertNotIn("snippet_coverage", skeleton)

    def test_text_preview_counts_only_retained_prefix_and_no_label(self):
        self.write("취소.md", "출고 승인 "+("test "*65)+"취소")
        for budget in (0, 35):
            output, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(err):
                self.assertEqual(recall.main(["--vault",str(self.vault),"--query",self.query,
                                              "--max-tokens",str(budget),"--snippet-coverage"]),0)
            if budget:
                self.assertIn("2/3", err.getvalue())
                self.assertNotIn("취소", err.getvalue())
                self.assertNotIn("취소", output.getvalue().splitlines()[1])
            else:
                self.assertEqual(err.getvalue(), "")

    def test_cli_json_includes_no_detail_for_omitted_notes(self):
        self.write("safe.md", "출고 승인")
        self.write("90-private/hidden.md", self.query)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(recall.main(["--vault",str(self.vault),"--query",self.query,
                                          "--format","json","--snippet-coverage"]),0)
        matches = json.loads(output.getvalue())["matches"]
        self.assertEqual([m["path"] for m in matches], ["safe.md"])
        self.assertEqual(matches[0]["snippet_coverage"]["missing_term_positions"], [3])


class RevisionScope(SyntheticVault):
    ledger = (
        "| subject | relation | value | valid_from | valid_until | recorded | retracted_at | status |\n"
        "|---|---|---|---|---|---|---|---|\n"
        "| gateway-api | owner | team-alpha | 2026-01-01 | | 2026-01-02 | 2026-03-05 | confirmed |\n"
        "| gateway-api | owner | team-beta | 2026-03-01 | | 2026-03-05 | | confirmed |\n"
    )
    old = "Current owner of gateway-api is team-alpha."
    archive = "Archived as of 2026-02-01. At that time the owner of gateway-api was team-alpha."

    def snapshot(self):
        return {p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in self.vault.rglob("*") if p.is_file()}

    def run_case(self, notes, ledger=None):
        self.write("ledger.md", ledger or self.ledger)
        claims = []
        for key, text in notes.items():
            self.write(f"{key}.md", "# Sample\n"+text+"\n")
            claims.append({"claim_id":"c-"+key, "note":key+".md", "sources":["ledger.md"]})
        initial = self.snapshot()
        inv = impact.capture_inventory(self.vault, {"schema_version":1, "claims":claims})
        result = cascade.cascade_revisions(self.vault, "ledger.md", inv)
        self.assertEqual(initial, self.snapshot())
        self.assertEqual(result["claim"], "proposal_only_not_applied")
        self.assertEqual(result["affected_notes"], sorted(c["note"] for c in claims))
        self.assertEqual(result, cascade.cascade_revisions(self.vault, "ledger.md", inv))
        return result, {row["claim_id"][2:]:row for row in result["cascade_proposals"]}

    def test_separate_sentences_and_paragraphs_do_not_cancel_current_value(self):
        mixed = "Unrelated team-beta serves finance.\n\n"+self.old
        self.write("00-meta/hot.md", mixed)
        self.write("00-meta/handoff.md", self.archive)
        result, props = self.run_case({
            "old": self.old, "mixed":mixed, "history":self.archive,
            "same-line":self.old+" Other teams use team-beta.",
            "updated":"Current owner of gateway-api is team-beta.",
            "region":"Current region of gateway-api is seoul.",
            "other":"Another service has owner team-alpha.",
        })
        self.assertEqual([r["surface"] for r in result["behavior_drift"]], ["hot"])
        self.assertEqual(result["behavior_drift"][0]["note_line"], 3)
        self.assertEqual(result["behavior_drift"][0]["ledger_line"], 3)
        self.assertEqual(props["mixed"]["cited_revisions"][0]["note_line"], 4)
        self.assertEqual(set(result["review_order"][:3]), {"c-mixed","c-old","c-same-line"})
        for key in ("mixed","old","same-line"):
            self.assertEqual(props[key]["review_priority"], "current_value")
            self.assertIn("retracted_value_still_cited",props[key]["conflict_kinds"])
        self.assertEqual(props["history"]["historical_references"][0]["as_of"],"2026-02-01")
        self.assertEqual(props["history"]["cited_revisions"],[])
        self.assertEqual(props["history"]["review_priority"],"history")
        self.assertEqual(props["region"]["review_priority"],"dependency_only")
        self.assertEqual(props["updated"]["review_priority"],"dependency_only")
        self.assertEqual(props["other"]["review_priority"],"context_review")
        self.assertNotIn("Unrelated",json.dumps(result))

    def test_ambiguous_or_outside_validity_never_becomes_verified_history(self):
        _, props = self.run_case({
            "both":"gateway-api owner changed from team-alpha to team-beta.",
            "negated":"gateway-api owner is not team-alpha.",
            "invalid":"As of 2026-02-31 gateway-api owner was team-alpha.",
            "end":"As of 2026-03-01 gateway-api owner was team-alpha.",
            "before":"As of 2025-12-31 gateway-api owner was team-alpha.",
            "prefix":"gateway-api owner is team-alphabet.",
            "too-many":"As of 2026-02-01 and as of 2026-02-02 gateway-api owner was team-alpha.",
            "ambig":"As of 2026-02-01 gateway-api owner is currently team-alpha.",
            "start":"As of 2026-01-01 gateway-api owner was team-alpha.",
            "recent":self.archive+"\n\n"+self.old,
        })
        for name in ("invalid","end","before","too-many","ambig","both","negated"):
            self.assertEqual(props[name]["review_priority"],"context_review",name)
            self.assertEqual(props[name]["historical_references"],[])
        self.assertEqual(props["prefix"]["review_priority"],"dependency_only")
        self.assertEqual(props["start"]["review_priority"],"history")
        self.assertEqual(props["recent"]["review_priority"],"current_value")
        self.assertEqual(len(props["recent"]["historical_references"]),1)

    def test_korean_historical_interval_short_names_and_scope(self):
        ledger = (self.ledger.replace("gateway-api", "물류").replace("owner","담당")
                  .replace("team-alpha","A팀").replace("team-beta","B팀"))
        _, props = self.run_case({
            "kr":"현재 물류 담당은 A팀입니다.\n별도 지원 부서는 B팀입니다.",
            "past":"2026-02-28 기준 물류 담당은 A팀이었다.",
            "other":"현재 조달 담당은 A팀입니다.",
            "mixed":"물류 담당을 A팀에서 B팀으로 변경했다.",
        },ledger)
        self.assertEqual(props["kr"]["review_priority"],"current_value")
        self.assertEqual(props["past"]["review_priority"],"history")
        self.assertEqual(props["other"]["review_priority"],"dependency_only")
        self.assertEqual(props["mixed"]["review_priority"],"context_review")

    def test_transaction_time_is_not_a_validity_boundary(self):
        ledger = self.ledger.replace("| 2026-03-01 | |", "| | |")
        _, props = self.run_case({"history":self.archive},ledger)
        self.assertEqual(props["history"]["review_priority"], "context_review")
        self.assertEqual(props["history"]["historical_references"], [])

    def test_first_replacement_bounds_history_even_when_it_was_later_retracted(self):
        records = self.ledger.replace("2026-03-05 | | confirmed", "2026-03-05 | 2026-06-02 | confirmed")
        records += "| gateway-api | owner | team-gamma | 2026-06-01 | | 2026-06-02 | | confirmed |\n"
        records += "| gateway-api | owner | team-alpha | 2026-01-08 | | 2026-01-09 | 2026-03-05 | confirmed |\n"
        records += "| gateway-api | owner | team-test | 2026-01-15 | | 2026-01-16 | | draft |\n"
        records += "| unrelated | owner | team-test | 2026-01-10 | | 2026-01-12 | | confirmed |\n"
        later = "As of 2026-04-01 gateway-api owner was team-alpha."
        self.write("00-meta/hot.md",later)
        result,props = self.run_case({
            "stale": later,
            "before": self.archive,
            "boundary": later.replace("04-01","03-01"),
            "during": later.replace("team-alpha","team-beta"),
        }, records)
        for key in ("stale","boundary"):
            self.assertEqual(props[key]["historical_references"],[])
            self.assertEqual(props[key]["review_priority"],"context_review")
        for key in ("before","during"):
            self.assertEqual(props[key]["review_priority"],"history")
        self.assertTrue(result["behavior_drift"])
        self.assertEqual(result["behavior_drift"][0]["active_replacement"],"team-gamma")

    def test_inherited_date_cannot_hide_a_conflicting_explicit_date(self):
        text = "Archived as of 2026-02-01. At that time the owner of gateway-api was team-alpha on 2026-05-08."
        _,props = self.run_case({"english":text,
             "korean":"2026-02-01 기준 기록입니다. 당시 gateway-api owner team-alpha (2026-05-08)."})
        for name in props:
            self.assertEqual(props[name]["review_priority"],"context_review")
            self.assertEqual(props[name]["historical_references"],[])

    def test_ledger_line_is_physical_after_multiline_comments(self):
        ledger = "<!-- heading\ninternal\n-->\n" + self.ledger
        _, props = self.run_case({"old":self.old},ledger)
        self.assertEqual(props["old"]["cited_revisions"][0]["line"], 6)
        # The trailing fields of a multiline inline comment remain part of the row.
        amended = ledger.replace("team-alpha", "team-alpha<!-- detail\nhidden -->")
        rows = cascade._bt.parse_rows(amended)
        self.assertEqual([row["line"] for row in rows], [6,8])
        for row in rows:
            self.assertIn(row["fields"]["value"], amended.splitlines()[row["line"]-1])

        leading = ledger.replace("| gateway-api | owner | team-alpha", " <!-- heading\n-->| gateway-api | owner | team-alpha")
        self.assertEqual([row["line"] for row in cascade._bt.parse_rows(leading)], [7, 8])

    def test_explicit_end_and_simultaneous_conflict_bound_history(self):
        ended = self.ledger.replace("2026-01-01 | |", "2026-01-01 | 2026-02-01 |")
        _, props = self.run_case({"boundary": self.archive,
                                  "inside": self.archive.replace("02-01", "01-31")}, ended)
        self.assertEqual(props["inside"]["review_priority"], "history")
        self.assertEqual(props["boundary"]["review_priority"], "context_review")
        conflicting = self.ledger + (
            "| gateway-api | owner | team-gamma | 2026-01-01 | | 2026-01-03 | 2026-03-03 | confirmed |\n")
        _, props = self.run_case({"ambiguous": self.archive}, conflicting)
        self.assertEqual(props["ambiguous"]["review_priority"], "context_review")
        self.assertFalse(props["ambiguous"]["historical_references"])

    def test_bounded_citations_keep_current_evidence_first(self):
        with mock.patch.object(cascade, "MAX_CITATIONS_PER_NOTE", 3):
            report, props = self.run_case({"lots":(self.archive+"\n")*10+self.old})
        self.assertTrue(report["truncated"])
        self.assertEqual(props["lots"]["review_priority"],"current_value")
        self.assertLessEqual(len(props["lots"]["historical_references"])+len(props["lots"]["cited_revisions"]),3)
