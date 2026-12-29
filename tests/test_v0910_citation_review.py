"""Regression checks for the opt-in citation review and its paired evaluation."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unicodedata
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
ENGINE = ROOT / "skills" / "agentic-vault" / "scripts"
sys.path.insert(0, str(ENGINE))
sys.path.insert(0, str(ROOT / "scripts"))
import evaluate_citation_review as fixture
import vault_citation_review as review
import vault_claim_ledger as links


def citation(text, path="notes/report.md", role="direct", line=None):
    span = text if line is None else {"start_line": line[0], "end_line": line[1]}
    return {"source": path, "span": span, "span_sha256": links.span_sha256(text), "role": role}


def claim(key, *cites):
    return {"id": key, "text": "Private assertion", "scope": "private scope", "citations": list(cites)}


class ReviewTests(unittest.TestCase):
    def setUp(self):
        box = TemporaryDirectory()
        self.addCleanup(box.cleanup)
        self.vault = Path(box.name)
        self.config = self.vault / "00-meta/vault-config.json"
        self.config.parent.mkdir()
        self.config.write_text(json.dumps({"schema_version": 2, "vault_name": "review",
                                          "deny_zones": ["private"], "exclude_dirs": ["hidden"]}),
                               encoding="utf-8")
        self.note = self.vault / "notes/report.md"
        self.note.parent.mkdir()
        self.source = "# Draft\n## Lab\n점검 9개 완료."
        self.note.write_text(self.source, encoding="utf-8")
        self.cite = citation("점검 9개 완료.")
        self.row = claim("sample", self.cite)
        self.data = {"schema": review.INPUT, "claims": [self.row]}

    def capture(self):
        return review.capture(self.data, self.vault)

    def compare(self, snap, source=None):
        if source is not None:
            self.note.write_text(source, encoding="utf-8")
        out = review.compare(self.data, self.vault, snap)
        self.assertFalse(out["semantic_support_verified"])
        self.assertTrue(out["roles_are_caller_declared"])
        self.assertEqual(out["ok"], out["review_claim_count"] == 0)
        return out

    def place(self, snap, source):
        return self.compare(snap, source)["claims"][0]["citations"][0]

    def test_v1_does_not_start_accepting_new_fields(self):
        data = deepcopy(self.data)
        data["schema"] = links.LEDGER_SCHEMA
        with self.assertRaisesRegex(links.ClaimLedgerError, "^invalid_claim$"):
            review.capture(data, self.vault)
        del data["claims"][0]["scope"]
        with self.assertRaisesRegex(links.ClaimLedgerError, "^invalid_citation$"):
            review.capture(data, self.vault)
        del data["claims"][0]["citations"][0]["role"]
        old = links.check_claim_ledger(data, self.vault)
        self.assertTrue(old["ok"])
        a = review.capture(data, self.vault)
        data["claims"][0]["text"] = "A different assertion"
        self.assertEqual(links.check_claim_ledger(data, self.vault), old)
        actual = review.compare(data, self.vault, a)
        self.assertEqual(actual["claims"][0]["issues"], ["claim_changed"])
        self.assertEqual(actual["role_counts"]["unclassified"], 1)
        self.assertEqual(actual["source_review_order"], [])

    def test_stable_private_result_and_no_mutation(self):
        before = deepcopy(self.data)
        snap = self.capture()
        copy = deepcopy(snap)
        out = self.compare(snap)
        self.assertTrue(out["ok"])
        self.assertEqual(snap, self.capture())
        self.assertEqual(snap, copy)
        self.assertEqual(self.data, before)
        self.assertEqual(self.source, self.note.read_text(encoding="utf-8"))
        rendered = json.dumps([snap, out], ensure_ascii=False)
        for forbidden in ("점검", "private scope", "Private assertion", "Draft", "report.md", "## Lab"):
            self.assertNotIn(forbidden, rendered)

    def test_scope_role_and_source_role_are_independent(self):
        snap = self.capture()
        self.row["scope"] = "another place"
        self.cite.update(role="method", source_role="distilled_note")
        result = self.compare(snap)
        self.assertEqual(result["claims"][0]["issues"], ["scope_changed"])
        cite = result["claims"][0]["citations"][0]
        self.assertTrue(cite["link_valid"])
        self.assertEqual(cite["issues"], ["role_changed", "source_role_changed"])
        self.assertEqual(result["source_review_order"][0]["direct"], 1)
        self.assertEqual(result["role_counts"]["method"], 1)

    def test_nested_titles_bom_nfc_and_fences(self):
        snap = self.capture()
        text = unicodedata.normalize("NFD", self.source.replace("9개 ", "9개  "))
        same = self.place(snap, "\ufeff" + text)
        self.assertEqual(same["context"], "unchanged")
        changed = self.place(snap, self.source.replace("Draft", "Final"))
        self.assertTrue(changed["link_valid"])
        self.assertEqual(changed["context"], "context_changed")
        self.assertNotIn("matched_lines", changed)
        moved = self.place(snap, "## Preamble\n" + self.source)
        self.assertEqual(moved["context"], "moved")
        self.assertEqual(moved["matched_lines"], [4, 4])
        with_code = self.source.replace("점검", "~~~\n# Example heading\n~~~\n점검")
        self.assertEqual(self.place(snap, with_code)["context"], "moved")
        as_code = self.source.replace("점검", "~~~\n점검") + "\n~~~"
        self.assertEqual(self.place(snap, as_code)["context"], "context_changed")

    def test_duplicate_and_wrong_section_never_suggest_another_occurrence(self):
        snap = self.capture()
        other = self.source.replace("Lab", "Live")
        duplicate = self.place(snap, other + "\n" + self.source)
        self.assertEqual(duplicate["matched_lines"], [6, 6])
        self.assertEqual(duplicate["issues"], [])
        for body, verdict in ((other, "context_changed"),
                              (self.source + "\n" + self.source, "ambiguous")):
            row = self.place(snap, body)
            self.assertEqual(row["context"], verdict)
            self.assertNotIn("matched_lines", row)
            self.assertTrue(row["link_valid"])
        with self.assertRaisesRegex(links.ClaimLedgerError, "ambiguous_location"):
            self.capture()

    def test_overlapping_text_ambiguous_at_capture(self):
        self.note.write_text("abcdab" * 2 + "cdab", encoding="utf-8")
        self.cite.update(citation("abcdab"))
        with self.assertRaisesRegex(links.ClaimLedgerError, "ambiguous_location"):
            self.capture()
        self.note.write_text("aaaa", encoding="utf-8")
        self.cite.update(citation("aaa"))
        with self.assertRaisesRegex(links.ClaimLedgerError, "ambiguous_location"):
            self.capture()

    def test_flanks_and_multiline_quote(self):
        self.cite.update(citation("one two"))
        self.note.write_text("## Test\nwas one\n two now", encoding="utf-8")
        snap = self.capture()
        self.assertEqual(self.place(snap, "## Test\nwas one two now")["context"], "moved")
        for text in ("is one two now", "was one two later"):
            self.assertEqual(self.place(snap, "## Test\n" + text)["context"], "context_changed")

    def test_line_can_move_but_never_retargets_automatically(self):
        self.cite.update(citation("value here", line=(2, 4)))
        text = "## Trial\nvalue\n\nhere"
        self.note.write_text(text, encoding="utf-8")
        snap = self.capture()
        short = self.place(snap, "## Trial\nvalue here")
        self.assertFalse(short["link_valid"])
        self.assertIn("span_line_range_out_of_bounds", short["issues"])
        self.assertEqual(short["matched_lines"], [2, 2])
        stale = self.place(snap, "## Live\nvalue\n\nhere\n" + text)
        self.assertTrue(stale["link_valid"])
        self.assertIn("line_target_changed", stale["issues"])
        self.assertEqual(stale["matched_lines"], [6, 8])
        self.assertEqual(self.cite["span"], {"start_line": 2, "end_line": 4})
        self.assertNotIn("matched_lines", self.place(snap, "## Live\nvalue here"))

    def ledger_errors(self, line):
        # Independently check the proposed selector with the public v1 ledger.
        cite = deepcopy(self.cite)
        cite.pop("role")
        cite["span"] = {"start_line": line[0], "end_line": line[1]}
        data = {"schema": links.LEDGER_SCHEMA, "claims": [
            {"id": self.row["id"], "text": self.row["text"], "citations": [cite]}]}
        return links.check_claim_ledger(data, self.vault)["citations"][0]["errors"]

    def test_replacement_uses_raw_ledger_span_limit(self):
        # Unicode, whitespace, and the inter-line LF count toward the raw
        # limit; the normalized digest is identical at both lengths.
        for multiline in (False, True):
            original = "알려진\n텍스트" if multiline else "알려진 텍스트"
            old_lines = (2, 3) if multiline else (2, 2)
            new_lines = (4, 5) if multiline else (4, 4)
            for size in (4000, 4001):
                with self.subTest(multiline=multiline, size=size):
                    self.cite.update(citation(original, line=old_lines))
                    self.note.write_text("# Lab\n" + original, encoding="utf-8")
                    snap = self.capture()
                    expanded = original[:-3] + " " * (size - len(original)) + original[-3:]
                    self.assertEqual(len(expanded), size)
                    self.assertEqual(links.span_sha256(expanded), self.cite["span_sha256"])
                    body = "# Lab\nother\n\n" + expanded
                    row = self.place(snap, body)
                    self.assertEqual(self.ledger_errors(old_lines), ["span_sha256_mismatch"])
                    self.assertFalse(row["link_valid"])
                    self.assertEqual(row["context"], "line_target_changed")
                    self.assertEqual(row["issues"], ["span_sha256_mismatch", "line_target_changed"])
                    if size == 4000:
                        self.assertEqual(row["matched_lines"], list(new_lines))
                        self.assertEqual(self.ledger_errors(new_lines), [])
                    else:
                        self.assertNotIn("matched_lines", row)
                        self.assertEqual(self.ledger_errors(new_lines), ["span_too_large"])
                    self.assertEqual(self.cite["span"], {"start_line": old_lines[0],
                                                         "end_line": old_lines[1]})
                    self.assertEqual(self.note.read_text(encoding="utf-8"), body)

    def test_oversize_replacement_preserves_out_of_bounds_and_ambiguity(self):
        self.cite.update(citation("known text", line=(2, 4)))
        self.note.write_text("# Lab\nknown\n\ntext", encoding="utf-8")
        snap = self.capture()
        expanded = "known" + " " * 3992 + "text"
        row = self.place(snap, "# Lab\n" + expanded)
        self.assertEqual(row["issues"], ["span_line_range_out_of_bounds", "line_target_changed"])
        self.assertNotIn("matched_lines", row)
        self.assertEqual(self.ledger_errors((2, 2)), ["span_too_large"])
        self.cite.update(citation("known text", line=(2, 2)))
        self.note.write_text("# Lab\nknown text", encoding="utf-8")
        snap = self.capture()
        row = self.place(snap, "# Lab\nknown text\n# Lab\n" + expanded)
        self.assertEqual(row["context"], "ambiguous")
        self.assertNotIn("matched_lines", row)
        # A valid but contextually wrong current selector also stays flagged.
        row = self.place(snap, "# Other\nknown text\n# Lab\n" + expanded)
        self.assertTrue(row["link_valid"])
        self.assertEqual(row["issues"], ["line_target_changed"])
        self.assertNotIn("matched_lines", row)
        # An already oversize current selector is still unavailable even
        # when another matching range could otherwise be suggested.
        row = self.place(snap, "# Lab\n" + expanded + "\n# Lab\nknown text")
        self.assertEqual(row["issues"], ["span_too_large", "unavailable"])
        self.assertNotIn("matched_lines", row)

    def test_text_selector_retains_normalized_match_in_long_line(self):
        self.cite.update(citation("known text"))
        self.note.write_text("# Lab\nknown text", encoding="utf-8")
        snap = self.capture()
        row = self.place(snap, "# Lab\n\nknown" + " " * 3992 + "text")
        self.assertTrue(row["link_valid"])
        self.assertEqual(row["issues"], [])
        self.assertEqual(row["matched_lines"], [3, 3])

    def test_replacement_cli_and_generated_package_match(self):
        self.cite.update(citation("known text", line=(2, 2)))
        self.note.write_text("# Lab\nknown text", encoding="utf-8")
        baseline = self.vault / "saved.json"
        baseline.write_text(json.dumps(self.capture()), encoding="utf-8")
        scripts = (ENGINE, ROOT / "antigravity/skills/agentic-vault/scripts")
        for size in (4000, 4001):
            self.note.write_text("# Lab\n\nknown" + " " * (size - 9) + "text", encoding="utf-8")
            results = []
            for engine in scripts:
                proc = subprocess.run(
                    [sys.executable, "-B", str(engine / "vault_citation_review.py"),
                     "compare", "--vault", str(self.vault), "--ledger", "-",
                     "--baseline", str(baseline)],
                    input=json.dumps(self.data).encode(), capture_output=True)
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertEqual(proc.stderr, b"")
                row = json.loads(proc.stdout)["claims"][0]["citations"][0]
                self.assertEqual(row["issues"], ["span_not_found", "span_sha256_mismatch", "line_target_changed"])
                self.assertEqual(row.get("matched_lines"), [3, 3] if size == 4000 else None)
                results.append(proc.stdout)
            self.assertEqual(*results)

    def test_ambiguous_line_needs_a_unique_context(self):
        self.cite.update(citation("same", line=(2, 2)))
        self.note.write_text("# A\nsame\n# B\nsame", encoding="utf-8")
        snap = self.capture()
        ambiguous = self.place(snap, "# A\nsame\n# A\nsame")
        self.assertEqual(ambiguous["issues"], ["ambiguous"])
        with self.assertRaisesRegex(links.ClaimLedgerError, "ambiguous_location"):
            self.capture()
        self.note.write_text("# A\n\nsame\n", encoding="utf-8")
        self.cite["span"]["end_line"] = 3
        with self.assertRaisesRegex(links.ClaimLedgerError, "blank_range_boundary"):
            self.capture()

    def test_review_order_counts_worst_role_once_per_source_and_claim(self):
        (self.vault / "notes/b.md").write_text("b", encoding="utf-8")
        (self.vault / "notes/c.md").write_text("c", encoding="utf-8")
        self.data["claims"] = [
            claim("A", citation("9개", role="mention"), citation("점검"), citation("완료", role="method")),
            claim("B", citation("9개", role="indirect")),
            claim("C", citation("b", "notes/b.md")),
            *[claim(k, citation("c", "notes/c.md", "mention")) for k in ("D", "E", "F")]]
        snap = self.capture()
        for p in self.note.parent.glob("*.md"):
            p.write_text("no content", encoding="utf-8")
        out = self.compare(snap)
        self.assertEqual(out["review_claim_count"], 6)
        groups = out["source_review_order"]
        self.assertEqual([(g["affected_claims"], g["direct"], g["other"], g["mention"])
                          for g in groups], [(2, 1, 1, 0), (1, 1, 0, 0), (3, 0, 0, 3)])
        self.assertEqual(groups[0]["claim_ids"], ["A", "B"])
        self.assertEqual([g["single_direct"] for g in groups], [False, True, False])

    def test_background_is_explicit_and_does_not_mask_a_role_change(self):
        self.cite["role"] = "background"
        baseline = self.capture()
        out = self.compare(baseline)
        self.assertEqual(out["role_counts"]["background"], 1)
        self.cite["role"] = "mention"
        edited = self.compare(baseline)
        self.assertEqual(edited["claims"][0]["citations"][0]["issues"], ["role_changed"])
        self.assertEqual(edited["source_review_order"][0]["mention"], 1)
        self.assertFalse(edited["source_review_order"][0]["single_direct"])

    def test_order_is_not_identity_and_deletion_is_reported(self):
        self.row["citations"].append(citation("점검", role="mention"))
        self.data["claims"].append(claim("second", citation("완료")))
        snap = self.capture()
        self.row["citations"].reverse()
        self.data["claims"].reverse()
        self.assertTrue(self.compare(snap)["ok"])
        self.row["citations"].pop()
        self.data["claims"][0]["id"] = "third"
        out = self.compare(snap)
        self.assertEqual(out["review_claim_count"], 3)
        self.assertEqual([r["issues"] for r in out["claims"]], [["claim_added"], [], ["claim_removed"]])
        self.assertEqual(out["claims"][1]["citations"][1]["issues"], ["citation_removed"])
        self.data["claims"].clear()
        self.assertEqual(self.compare(snap)["review_claim_count"], 2)

    def test_missing_invalid_and_new_link_do_not_inherit_an_old_anchor(self):
        snap = self.capture()
        self.cite.update(citation("9개"))
        out = self.compare(snap)
        self.assertEqual([c["context"] for c in out["claims"][0]["citations"]], ["added", "removed"])
        self.cite.pop("span_sha256")
        out = self.compare(snap)
        self.assertIn("missing_span_sha256", out["claims"][0]["citations"][0]["issues"])
        self.row["citations"].clear()
        self.assertIn("missing_citation", self.compare(snap)["claims"][0]["issues"])
        with self.assertRaisesRegex(links.ClaimLedgerError, "^missing_citation$"):
            self.capture()

    def test_closed_source_and_policy_changes_never_return_a_location(self):
        snap = self.capture()
        self.cite["source_role"] = "raw_input"
        entry = review.compare(self.data, self.vault, snap, require_distilled_sources=True)
        ref = entry["claims"][0]["citations"][0]
        self.assertIn("raw_input_citation", ref["issues"])
        self.assertNotIn("matched_lines", ref)
        self.cite.pop("source_role")
        strict = review.capture(self.data, self.vault, require_distilled_sources=True)
        self.cite["source_role"] = "raw_input"
        self.assertFalse(self.compare(strict)["ok"])
        self.cite.pop("source_role")
        self.config.write_text(json.dumps({"schema_version": 2, "vault_name": "review",
                                           "deny_zones": ["notes"]}), encoding="utf-8")
        out = self.compare(snap)
        ref = out["claims"][0]["citations"][0]
        self.assertIn("denied_source", ref["issues"])
        self.assertNotIn("matched_lines", ref)
        self.assertNotIn("report.md", json.dumps(out))
        with self.assertRaisesRegex(links.ClaimLedgerError, "capture_invalid_link"):
            self.capture()
        self.config.unlink()
        with self.assertRaisesRegex(links.ClaimLedgerError, "vault_config_missing"):
            self.compare(snap)

    def test_closed_paths_are_not_inspected(self):
        for path in ("../outside.md", ".git/foo.md", "hidden/n.md", "private/q.md",
                     "00-meta/.agentic-vault/runtime/source.md", "notes/missing.md", "bad.txt"):
            self.cite["source"] = path
            with self.subTest(path=path), self.assertRaisesRegex(links.ClaimLedgerError, "capture_invalid_link"):
                self.capture()

    def test_malformed_tampered_and_duplicate_baselines(self):
        snap = self.capture()
        altered = deepcopy(snap)
        altered["claims"][0]["citations"][0]["role"] = "mention"
        with self.assertRaisesRegex(links.ClaimLedgerError, "snapshot_checksum_mismatch"):
            self.compare(altered)
        for update in ({"source": "notes/t.md"}, {"width": True}, {"start_line": -2},
                       {"role": "hidden"}, {"context_sha256": "invalid"}, {"kind": {}}):
            bad = deepcopy(snap)
            bad["claims"][0]["citations"][0].update(update)
            with self.assertRaisesRegex(links.ClaimLedgerError, "invalid_snapshot"):
                self.compare(bad)
        snap["claims"] *= 2
        with self.assertRaisesRegex(links.ClaimLedgerError, "invalid_snapshot"):
            self.compare(snap)

    def test_duplicates_bad_annotations_and_limits(self):
        for patch in ({"scope": True}, {"scope": "x" * 501}, {"name": "unknown"},
                      {"citations": [dict(self.cite, role="wrong")]},
                      {"citations": [self.cite, dict(self.cite, role="mention")]}):
            data = deepcopy(self.data)
            data["claims"][0].update(patch)
            with self.assertRaises(links.ClaimLedgerError):
                review.capture(data, self.vault)
        with mock.patch.object(review, "MAX_LINES", 2), self.assertRaisesRegex(
                links.ClaimLedgerError, "review_line_limit"):
            self.capture()
        self.data["claims"] *= 2
        with self.assertRaisesRegex(links.ClaimLedgerError, "duplicate_claim_id"):
            self.capture()

    def test_candidates_and_hash_work_are_bounded(self):
        snap = self.capture()
        self.note.write_text((self.source + "\n") * (review.MAX_CANDIDATES + 1), encoding="utf-8")
        with self.assertRaisesRegex(links.ClaimLedgerError, "^too_many_locations$"):
            self.compare(snap)
        self.note.write_text(self.source, encoding="utf-8")
        self.cite.update(citation("점검 9개 완료.", line=(3, 3)))
        with mock.patch.object(links, "MAX_SPAN_SEARCH_CHARS", len(self.source)), self.assertRaisesRegex(
                links.ClaimLedgerError, "^review_budget_exceeded$"):
            self.capture()

    def test_cli_round_trip_and_closed_errors(self):
        def run(*args, raw=None):
            return subprocess.run([sys.executable, "-B", str(ENGINE / "vault_citation_review.py"),
                                   *args, "--vault", str(self.vault)], input=raw, capture_output=True)

        data = json.dumps(self.data).encode()
        args = ("--ledger", "-")
        result = run("capture", *args, raw=data)
        self.assertEqual(result.returncode, 0, result.stderr)
        baseline = self.vault / "saved.json"
        baseline.write_bytes(result.stdout)
        args += ("--baseline", str(baseline))
        checked = run("compare", *args, raw=data)
        self.assertEqual(checked.returncode, 0)
        self.assertTrue(json.loads(checked.stdout)["ok"])
        self.note.write_text(self.source.replace("Lab", "Live"), encoding="utf-8")
        changed = run("compare", *args, raw=data)
        self.assertEqual(changed.returncode, 1)
        self.assertEqual(json.loads(changed.stdout)["review_claim_count"], 1)
        for raw in (b'{"x":1,"x":1}', b"[]", b'{"schema":NaN}', b"X" * (links.MAX_LEDGER_BYTES + 1)):
            rejected = run("compare", *args, raw=raw)
            self.assertEqual(rejected.returncode, 2)
            self.assertEqual(set(json.loads(rejected.stdout)), {"ok", "error"})
        msg = run("capture", "--ledger", "missing confidential input")
        self.assertEqual(msg.returncode, 2)
        self.assertNotIn(b"confidential", msg.stdout + msg.stderr)
        self.assertEqual(run("compare", "--ledger", "-", "--baseline", "-").returncode, 2)
        baseline.write_bytes(b"0" * (review.MAX_SNAPSHOT_BYTES + 1))
        self.assertEqual(run("compare", *args, raw=data).returncode, 2)

    def test_paired_metrics_have_independent_denominators(self):
        result = fixture.evaluate()
        self.assertTrue(result["passed"])
        self.assertTrue(result["synthetic_only"])
        self.assertEqual(len(result["cases"]), 18)
        for metric in ("missed_review_rate", "false_alert_rate"):
            self.assertEqual(result[metric], {"denominator": 9, "numerator": 0, "value": 0})
        self.assertEqual(len(result["by_edit"]), 9)
        for pair in result["by_edit"].values():
            self.assertTrue(pair["passed"])
            self.assertEqual(pair["false_alert_rate"]["denominator"], 1)
            self.assertEqual(pair["missed_review_rate"]["denominator"], 1)
        bad = deepcopy(result["cases"][:3])
        for case in bad[:2]:
            case["flagged"] = not case["flagged"]
        score = fixture._score(bad)
        self.assertFalse(score["passed"])
        self.assertEqual(score["missed_review_rate"]["value"], 1)
        self.assertEqual(score["false_alert_rate"]["value"], 0.5)
        self.assertIsNone(fixture._score([])["false_alert_rate"]["value"])


if __name__ == "__main__":
    unittest.main()
