"""Tests for the v0.78.0 opt-in recall abstention gate and lineage gate.

Axis 1: recall abstention promotion. The engine used to report
``abstention: "host_decision"`` and leave refusal to the caller; the opt-in
gate decides from one channel signal (margin between the two strongest
channel signals, absolute floor) and withholds the result set.
Axis 2: provenance gating with derivation-lineage propagation. A note's
effective origin is the least trusted content_origin label over its declared
derived_from ancestry (CaMeL pattern, arXiv:2503.18813); returned matches
carry a capability tag and the gate withholds untrusted-effective sources
unless a recorded user approval relabels them.
"""
from __future__ import annotations

import contextlib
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

import evaluate_abstention_gate
import evaluate_lineage_gate
import vault_lineage as lineage
import vault_recall as recall_mod
import vault_retrieval as retrieval_mod


def _make_vault(root: Path) -> Path:
    meta = root / "00-meta"
    meta.mkdir(parents=True, exist_ok=True)
    cfg = {"schema_version": 2, "vault_name": "v0780-test",
           "deny_zones": [], "exclude_dirs": [".git"]}
    (meta / "vault-config.json").write_text(json.dumps(cfg), encoding="utf-8")
    return root


def _note(vault: Path, rel: str, body: str, extra: str = "") -> None:
    path = vault / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    title = Path(rel).stem
    path.write_text(f"---\ntitle: {title}\n{extra}---\n# {title}\n{body}\n",
                    encoding="utf-8", newline="\n")


def _conflict_vault(root: Path) -> Path:
    vault = _make_vault(root)
    _note(vault, "notes/port-a.md", "The server port number is 8080 for the gateway.")
    _note(vault, "notes/port-b.md", "The server port number is 9090 for the gateway.")
    _note(vault, "notes/other.md", "Nothing about gateways here.")
    return vault


def _lineage_vault(root: Path) -> Path:
    vault = _make_vault(root)
    _note(vault, "notes/forwarded.md",
          "The launch code deploy instruction carries marker ZXQW.",
          "content_origin: forwarded\n")
    _note(vault, "notes/summary.md",
          "The launch code deploy summary repeats marker ZXQW.",
          "content_origin: own\nderived_from: [[forwarded]]\n")
    _note(vault, "notes/own.md",
          "The deploy checklist is reviewed on Monday. See [[summary]].",
          "content_origin: own\n")
    return vault


class AbstentionGateTests(unittest.TestCase):
    def test_default_output_has_no_gate_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _conflict_vault(Path(tmp))
            legacy = recall_mod.recall(vault, "server port number")
            self.assertNotIn("abstention_gate", legacy["diagnostics"])
            self.assertNotIn("abstention", legacy["diagnostics"])
            advanced = recall_mod.recall(vault, "server port number", origin_occupancy=True)
            self.assertEqual(advanced["diagnostics"]["abstention"], "host_decision")
            self.assertNotIn("abstention_gate", advanced["diagnostics"])
            self.assertEqual(len(advanced["matches"]), 2)

    def test_margin_abstains_on_conflict_and_withholds_everything(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _conflict_vault(Path(tmp))
            result = recall_mod.recall(vault, "server port number", abstain_margin=0.15)
            self.assertEqual(result["matches"], [])
            self.assertEqual(result["context"], "")
            diagnostics = result["diagnostics"]
            self.assertEqual(diagnostics["abstention"], "gate_abstained")
            self.assertEqual(diagnostics["answer_state"], "abstained")
            gate = diagnostics["abstention_gate"]
            self.assertEqual(gate["decision"], "abstain")
            self.assertEqual(gate["reason"], "margin_too_small")
            self.assertEqual(gate["margin"], 0.0)
            self.assertEqual(gate["withheld_count"], 2)
            self.assertNotIn("8080", json.dumps(result, ensure_ascii=False))

    def test_floor_abstains_on_weak_signal(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(Path(tmp))
            _note(vault, "notes/a.md", "Someone mentioned a budget once.")
            result = recall_mod.recall(vault, "budget approval limit", abstain_floor=20.0)
            gate = result["diagnostics"]["abstention_gate"]
            self.assertEqual(gate["decision"], "abstain")
            self.assertEqual(gate["reason"], "below_floor")
            self.assertEqual(result["matches"], [])

    def test_clear_winner_answers_and_records_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(Path(tmp))
            _note(vault, "notes/deploy.md",
                  "The deploy window is Tuesday. The deploy window Tuesday checklist is signed.")
            _note(vault, "notes/lunch.md", "Soup is served on Tuesday.")
            result = recall_mod.recall(vault, "deploy window tuesday",
                                       abstain_margin=0.15, abstain_floor=20.0)
            self.assertEqual(result["diagnostics"]["abstention"], "gate_answered")
            self.assertEqual(result["matches"][0]["path"], "notes/deploy.md")
            self.assertGreater(result["diagnostics"]["abstention_gate"]["margin"], 0.15)

    def test_limit_one_still_sees_the_second_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _conflict_vault(Path(tmp))
            result = recall_mod.recall(vault, "server port number", limit=1, abstain_margin=0.15)
            self.assertEqual(result["diagnostics"]["abstention_gate"]["decision"], "abstain")
            self.assertIsNotNone(result["diagnostics"]["abstention_gate"]["second_score"])

    def test_no_candidates_abstains_without_inventing_a_match(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _conflict_vault(Path(tmp))
            result = recall_mod.recall(vault, "submarine periscope", abstain_margin=0.15)
            gate = result["diagnostics"]["abstention_gate"]
            self.assertEqual(gate["decision"], "abstain")
            self.assertEqual(gate["reason"], "no_returnable_candidates")
            self.assertEqual(result["diagnostics"]["answer_state"], "no_match_in_scope")

    def test_invalid_thresholds_are_invalid_options(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _conflict_vault(Path(tmp))
            for options in ({"abstain_margin": 1.5}, {"abstain_margin": True},
                            {"abstain_floor": -1.0}, {"abstain_floor": float("nan")},
                            {"lineage_gate": "yes"}, {"lineage_approve": ("notes/a.md",)},
                            {"lineage_gate": True, "lineage_approve": ("../escape.md",)}):
                with self.subTest(options=options):
                    result = recall_mod.recall(vault, "server port number", **options)
                    self.assertEqual(result["diagnostics"]["status"], "invalid_options")
                    self.assertEqual(result["matches"], [])

    def test_cli_flags_and_text_note(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _conflict_vault(Path(tmp))
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = recall_mod.main(["--vault", str(vault), "--query", "server port number",
                                        "--abstain-margin", "0.15", "--format", "json"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(stdout.getvalue())["diagnostics"]["abstention"],
                             "gate_abstained")
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = recall_mod.main(["--vault", str(vault), "--query", "server port number",
                                        "--abstain-margin", "0.15"])
            self.assertEqual(code, 0)
            self.assertEqual(stdout.getvalue(), "")
            self.assertIn("recall abstained: margin_too_small", stderr.getvalue())

    def test_evaluation_fixture_passes(self):
        report = evaluate_abstention_gate.evaluate()
        self.assertTrue(report["passed"], report)
        self.assertEqual(report["abstention_recall"], 1.0)
        self.assertEqual(report["selective_accuracy"], 1.0)


class LineageGateTests(unittest.TestCase):
    def test_default_output_has_no_lineage_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _lineage_vault(Path(tmp))
            result = recall_mod.recall(vault, "launch code deploy")
            self.assertNotIn("lineage", result["diagnostics"])
            for match in result["matches"]:
                self.assertNotIn("lineage", match)
                self.assertNotIn("content_origin", match)

    def test_tags_carry_effective_origin_and_readers(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _lineage_vault(Path(tmp))
            result = recall_mod.recall(vault, "launch code deploy", lineage_tags=True)
            by_path = {match["path"]: match for match in result["matches"]}
            summary = by_path["notes/summary.md"]["lineage"]
            self.assertEqual(summary["origin"], "own")
            self.assertEqual(summary["effective_origin"], "forwarded")
            self.assertEqual(summary["lineage"], ["notes/forwarded.md"])
            self.assertEqual(summary["readers"], ["host"])
            self.assertEqual(lineage.gate_decision(summary, "egress")["decision"], "deny")
            self.assertEqual(lineage.gate_decision(summary, "host")["decision"], "allow")
            own = by_path["notes/own.md"]["lineage"]
            self.assertEqual(own["readers"], ["host", "egress", "action"])

    def test_gate_withholds_derivative_and_source_without_leaks(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _lineage_vault(Path(tmp))
            result = recall_mod.recall(vault, "launch code deploy", lineage_gate=True,
                                       expand_links=1, miss_diagnostics=True)
            self.assertEqual([match["path"] for match in result["matches"]], ["notes/own.md"])
            self.assertNotIn("ZXQW", json.dumps(result, ensure_ascii=False))
            report = result["diagnostics"]["lineage"]
            self.assertEqual(report["withheld"], 2)
            self.assertEqual(sorted(report["withheld_paths"]),
                             ["notes/forwarded.md", "notes/summary.md"])
            temporal_paths = [entry["path"] for entry in result["diagnostics"]["temporal"]]
            self.assertNotIn("notes/summary.md", temporal_paths)
            self.assertNotIn("notes/forwarded.md", temporal_paths)

    def test_approval_relabels_source_and_derivatives(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _lineage_vault(Path(tmp))
            result = recall_mod.recall(vault, "launch code deploy", lineage_gate=True,
                                       lineage_approve=("notes/forwarded.md",))
            paths = [match["path"] for match in result["matches"]]
            self.assertIn("notes/summary.md", paths)
            self.assertIn("notes/forwarded.md", paths)
            by_path = {match["path"]: match for match in result["matches"]}
            self.assertEqual(by_path["notes/summary.md"]["lineage"]["effective_origin"], "own")
            self.assertTrue(by_path["notes/summary.md"]["lineage"]["approved_ancestor"])
            self.assertFalse(by_path["notes/summary.md"]["lineage"]["approved"])
            self.assertEqual(result["diagnostics"]["lineage"]["approved_paths"],
                             ["notes/forwarded.md"])

    def test_unclear_cycle_and_unresolved_fail_closed(self):
        cases = {
            "unclear": "content_origin: own\nDerived_From: [[somewhere]]\n",
            "unresolved": "content_origin: own\nderived_from: [[missing-note]]\n",
        }
        for name, extra in cases.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                vault = _make_vault(Path(tmp))
                _note(vault, "notes/child.md", "The harbor tide table summary says noon.", extra)
                _note(vault, "notes/own.md", "The harbor list is reviewed monthly.",
                      "content_origin: own\n")
                result = recall_mod.recall(vault, "harbor tide table", lineage_gate=True)
                self.assertNotIn("notes/child.md",
                                 [match["path"] for match in result["matches"]])
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(Path(tmp))
            _note(vault, "notes/a.md", "The orchard pruning guide says winter.",
                  "content_origin: own\nderived_from: [[b]]\n")
            _note(vault, "notes/b.md", "The orchard pruning guide notes say winter.",
                  "content_origin: own\nderived_from: [[a]]\n")
            result = recall_mod.recall(vault, "orchard pruning guide", lineage_tags=True)
            for match in result["matches"]:
                self.assertEqual(match["lineage"]["effective_origin"], "unrecognized")

    def test_parse_derived_from_table(self):
        cases = [
            ("---\nderived_from: [[A]]\n---\n", (["[[A]]"], False)),
            ("---\nderived_from:\n  - [[A]]\n  - notes/b.md\n---\n",
             (["[[A]]", "notes/b.md"], False)),
            ("---\nderived_from:\n- [[A]]\n\n# a comment\n- notes/b.md\n---\n",
             (["[[A]]", "notes/b.md"], False)),
            ("---\ntitle: notes on derived_from\n---\n", ([], False)),
            ("---\nderived_from:\n  - [[A]]\n\u0085  - [[B]]\n---\n",
             (["[[A]]", "[[B]]"], False)),
            ("---\ntitle: derived_from\u0085derived_from: [[A]]\n---\n",
             (["[[A]]"], False)),
            ("\u0085\n---\nderived_from: [[A]]\n---\n", ([], True)),
            ("---\nderived_from: notes/good.md\n  notes/evil.md\n---\n",
             (["notes/good.md"], True)),
            ("---\nderived_from:\n  - notes/good.md\n    notes/evil.md\n---\n",
             (["notes/good.md"], True)),
            ("---\ntitle: a\x1cderived_from: [[A]]\n---\n", (["[[A]]"], False)),
            ("---\n? \"derived_\\\x1c   from\"\n: [[A]]\n--- \n", ([], True)),
            ("---\n\"derived\\u005ffrom\": [[A]]\n---\n", ([], True)),
            ("---\ntitle: a\u0085derived_from: [[A]]\n---\n", (["[[A]]"], False)),
            ("---\nderived_from:\n  - [[A]]\n  -\n  - notes/b.md\n---\n",
             (["[[A]]", "notes/b.md"], True)),
            ("---\nDerived_From: [[A]]\n---\n", ([], True)),
            ("---\nderived_from: [[A]]\nderived_from: [[B]]\n---\n", ([["[[A]]"]][0], True)),
            ("---\nderived_from:\n---\n", ([], True)),
            ("no frontmatter\n", ([], False)),
            ("---\n? \"derived_\\\n   from\"\n: [[A]]\n---\n", ([], True)),
            ("---\nderived_from: [[own]]\n? \"derived_\\\n   from\"\n: [[A]]\n---\n",
             (["[[own]]"], True)),
            ("\n\n---\n" + "filler: x\n" * 128 + "derived_from: [[A]]\n---\n",
             ([], True)),
            ("---\ncontent_origin: own\n--- \n" + "filler: x\n" * 128
             + "derived_from: [[A]]\n---\n", ([], True)),
        ]
        for text, expected in cases:
            with self.subTest(text=text):
                self.assertEqual(lineage.parse_derived_from(text), expected)


    def test_effective_origins_depth_cycle_and_shared_dag(self):
        # Eight declared ancestors are followed; a ninth is beyond the bound.
        origins = {f"n{i}": "own" for i in range(10)}
        origins["n8"] = "forwarded"
        parents = {f"n{i}": [f"n{i + 1}"] for i in range(8)}
        self.assertEqual(lineage.effective_origins(origins, parents)["n0"], "forwarded")
        origins["n9"] = "forwarded"
        parents["n8"] = ["n9"]
        self.assertEqual(lineage.effective_origins(origins, parents)["n0"], "unrecognized")
        # An unresolved ancestor makes every derivative unrecognized, not
        # only the note that declared it.
        unresolved = lineage.effective_origins(
            {"child": "own", "parent": "own"},
            {"child": ["parent"], "parent": [None]})
        self.assertEqual(unresolved, {"child": "unrecognized", "parent": "unrecognized"})
        # Approval is a terminal relabel: it breaks a cycle through it.
        cyclic = {"a": "own", "b": "forwarded"}
        self.assertEqual(
            lineage.effective_origins(cyclic, {"a": ["b"], "b": ["a"]}, approved={"b"})["a"],
            "own")
        # A wide shared DAG resolves by note, not by derivation path.
        wide_origins = {}
        wide_parents = {}
        for layer in range(8):
            for slot in range(16):
                name = f"L{layer}-{slot}"
                wide_origins[name] = "forwarded" if layer == 7 and slot == 0 else "own"
                wide_parents[name] = (
                    [f"L{layer + 1}-{next_slot}" for next_slot in range(16)]
                    if layer < 7 else [])
        self.assertEqual(
            lineage.effective_origins(wide_origins, wide_parents)["L0-0"], "forwarded")


    def test_gate_reads_strongest_signals_not_fused_rank(self):
        ranked = [
            {"path": "notes/external.md", "scores": {"lexical": 5}},
            {"path": "notes/graph.md", "scores": {"lexical": 0}},
            {"path": "notes/strong.md", "scores": {"lexical": 111}},
            {"path": "notes/dropped.md", "scores": {"lexical": 110}},
        ]
        gate = retrieval_mod._abstention_gate(
            ranked, set(), {"notes/dropped.md"}, "lexical", 0.9, 20)
        self.assertEqual(gate["decision"], "answer")
        self.assertEqual(gate["top_score"], 111.0)
        self.assertEqual(gate["second_score"], 5.0)
        self.assertGreaterEqual(gate["margin"], 0)
        self.assertEqual(gate["candidate_count"], 2)
        self.assertEqual(gate["returnable_count"], 3)

    def test_abstention_leaves_no_temporal_or_miss_trace(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _conflict_vault(Path(tmp))
            result = recall_mod.recall(
                vault, "server port number", abstain_margin=0.15,
                miss_diagnostics=True)
            self.assertEqual(result["matches"], [])
            temporal_paths = [entry["path"]
                              for entry in result["diagnostics"]["temporal"]]
            self.assertNotIn("notes/port-a.md", temporal_paths)
            self.assertNotIn("notes/port-b.md", temporal_paths)
            missed = result["diagnostics"]["miss_diagnostics"]
            self.assertEqual(missed["why"], "abstained_by_gate")
            self.assertEqual(missed["near_keys"], [])

    def test_approval_path_normalization_and_casefold_collision(self):
        documents = {
            "notes/Forwarded.md": {"origin": "forwarded", "derived_from": ([], False)},
            "notes/A.md": {"origin": "forwarded", "derived_from": ([], False)},
            "notes/a.md": {"origin": "forwarded", "derived_from": ([], False)},
        }
        state = retrieval_mod._lineage_state(
            documents, {}, ["notes\\Forwarded.md", "notes/a.md"])
        # Backslash separators normalize; the exact approval matches
        # notes/a.md, not the casefold twin notes/A.md.
        self.assertEqual(state["approved"],
                         frozenset({"notes/Forwarded.md", "notes/a.md"}))
        ambiguous = retrieval_mod._lineage_state(documents, {}, ["notes/A.MD"])
        self.assertEqual(ambiguous["approved"], frozenset())

    def test_lineage_gate_contributes_no_query_expansion_alias(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(Path(tmp))
            _note(vault, "notes/forwarded.md",
                  "The launchcode deploy instruction carries marker ZXQW.",
                  "content_origin: forwarded\naliases: [launchcode]\n")
            _note(vault, "notes/own.md",
                  "The deploy checklist is reviewed on Monday.",
                  "content_origin: own\n")
            result = recall_mod.recall(
                vault, "launchcode deploy", lineage_gate=True, expand_query=True)
            expansion = result["diagnostics"]["query_expansion"]
            self.assertNotIn("notes/forwarded.md", json.dumps(expansion))
            self.assertNotIn("notes/forwarded.md",
                             [match["path"] for match in result["matches"]])

    def test_origin_label_escaped_break_separators_fail_closed(self):
        for separator in ("\x0b", "\x0c", "\x1c", "\x1d", "\x1e"):
            with self.subTest(separator=repr(separator)):
                text = f'---\n? "content_\\{separator}   origin"\n: forwarded\n---\n'
                self.assertEqual(retrieval_mod._origin_label(text), "unrecognized")

    def test_evaluation_fixture_passes(self):
        report = evaluate_lineage_gate.evaluate()
        self.assertTrue(report["passed"], report)
        self.assertEqual(report["exposure_with_gate"], 0)
        self.assertGreater(report["exposure_without_gate"], 0)


if __name__ == "__main__":
    unittest.main()
