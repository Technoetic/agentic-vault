"""Regression tests for the findings the separate read-only review left open on v0.77.0.

Sixteen of the tests rebuild the inputs the review used and fail on the v0.77.0 engine.
Three hold behaviour that did not change: the fold without the flag, the plain readings
of the label reader, and miss diagnostics without a cap.

- A01: the per-run read budget of binding files did not count files the bounded
  reader refused after reading them.
- A02: the handoff generation count started again when a handoff named an unknown
  parent, or declared another origin without a parent.
- A09: the extractive-summary check took a span out of a quoted HTML attribute
  value that held an angle bracket.
- B03: that check did work proportional to tags times occurrences.
- B01: the origin-label reader took quadratic time on a line of separator characters.
- B04: the origin-label reader read some YAML spellings of the label as no label.
- B02: miss diagnostics returned the path and title of a note the cap had passed over.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
ENGINE_DIR = REPO_ROOT / "skills" / "agentic-vault" / "scripts"
if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))

import vault_evidence as evidence
import vault_handoff_fold as fold
import vault_recall as recall_mod
import vault_retrieval as retrieval
import vault_state as state
import vault_task_contracts as contracts

HANDOFF = "50-projects/Demo/Demo handoff.md"
FOLDED_AT = "2026-02-03T04:05:06Z"
FRONTMATTER = ('---\ntitle: "Demo handoff"\ntype: project\ndomain: demo\nstatus: active\n'
               'ai_priority: high\ntags: [handoff]\nproject: Demo\n'
               'created: 2026-01-01\nupdated: 2026-01-02\n---\n\n# Demo handoff\n\n')
FILLER = "Working detail that no longer needs to sit in the handoff. " * 6
SECTION = "## 2026-01-01 session 1\n\n"
# The former forms took seconds on these inputs (5.6 s and 35 s in the review); the new ones take
# a few hundredths of a second, so a slow runner still passes and a super-linear form does not.
TIMING_BUDGET = 2.0
FULL_FILE = contracts.MAX_SOURCE_BYTES


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _make_vault(root: Path) -> Path:
    meta = root / "00-meta"
    meta.mkdir(parents=True, exist_ok=True)
    cfg = {"schema_version": 2, "vault_name": "v0771-test",
           "deny_zones": ["10-inbox/_processed", "90-assets"], "exclude_dirs": [".git", ".obsidian"]}
    (meta / "vault-config.json").write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    return root


def _raw_note(vault: Path, name: str, text: str) -> None:
    folder = vault / "20-notes"
    folder.mkdir(exist_ok=True)
    (folder / f"{name}.md").write_bytes(text.encode("utf-8"))


def _codes(result: dict) -> list[str]:
    return [item["code"] for item in result["violations"]]


def _is_bound_file(resolver) -> bool:
    """The bound files of these tests sit in 20-notes; the config and the record file do not."""
    return "20-notes" in str(resolver())


@contextlib.contextmanager
def _binding_reads():
    """Sizes of the bound files the bounded reader read to the end."""
    sizes: list[int] = []
    real = evidence.stable_read

    def counted(resolver, limit, **kwargs):
        result = real(resolver, limit, **kwargs)
        if _is_bound_file(resolver):
            sizes.append(result[0]["size"])
        return result

    with mock.patch.object(evidence, "stable_read", counted):
        yield sizes


class A01BindingReadBudgetTests(unittest.TestCase):
    def _bound_files(self, vault: Path, payload: bytes, count: int = 40) -> list[dict]:
        folder = vault / "20-notes"
        folder.mkdir(exist_ok=True)
        for number in range(count):
            (folder / f"f{number:02d}.md").write_bytes(payload)
        return [{"path": f"20-notes/f{number:02d}.md", "sha256": _sha(payload)} for number in range(count)]

    def test_files_refused_after_being_read_count_against_the_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(Path(tmp).resolve())
            # Not UTF-8: the bounded reader reads all 256 KiB and the text check then refuses the file.
            bindings = self._bound_files(vault, b"\xff" * FULL_FILE)
            outcomes = [{"id": f"r{index}", "claim": "confirmed", "exit_code": 1, "basis": "persistent_artifact",
                         "artifacts": bindings[index * 10:(index + 1) * 10]} for index in range(4)]
            (vault / "outcomes.json").write_text(json.dumps({"records": outcomes}), encoding="utf-8")
            with _binding_reads() as sizes:
                result = contracts.audit_command_outcome_file(vault, "outcomes.json")
            self.assertLessEqual(sum(sizes), contracts.MAX_BINDING_READ_BYTES)
            self.assertEqual(len(sizes), 31)
            self.assertEqual(result["counts_by_code"], {"artifact_not_verifiable": 4,
                                                        "nonzero_exit_recorded_as_confirmed": 4})
            self.assertEqual(result["confidence_tiers"]["file_derived"], 0)

            lineage = [{"id": "h0", "written_from": "full_record", "record_refs": bindings[:30]},
                       {"id": "h1", "parent": "h0", "written_from": "full_record", "record_refs": bindings[30:]}]
            (vault / "lineage.json").write_text(json.dumps({"records": lineage}), encoding="utf-8")
            with _binding_reads() as sizes:
                result = contracts.audit_handoff_lineage_file(vault, "lineage.json")
            self.assertLessEqual(sum(sizes), contracts.MAX_BINDING_READ_BYTES)
            self.assertEqual(len(sizes), 31)
            self.assertEqual(_codes(result), ["record_reference_not_verifiable"] * 2)

    def test_accepted_files_count_their_size_and_absent_files_count_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(Path(tmp).resolve())
            bindings = self._bound_files(vault, b"a" * FULL_FILE)
            records = [{"id": f"r{index}", "claim": "confirmed", "exit_code": 1, "basis": "persistent_artifact",
                        "artifacts": [binding]} for index, binding in enumerate(bindings)]
            (vault / "full.json").write_text(json.dumps({"records": records}), encoding="utf-8")
            with _binding_reads() as sizes:
                result = contracts.audit_command_outcome_file(vault, "full.json")
            # One read may take 256 KiB and one byte, so 31 files of the largest size fit in 8 MiB.
            self.assertEqual(sizes, [FULL_FILE] * 31)
            self.assertEqual(result["confidence_tiers"], {"file_derived": 31, "terminal_derived": 0, "unconfirmed": 9})
            self.assertEqual(result["counts_by_code"], {"artifact_not_verifiable": 9,
                                                        "nonzero_exit_recorded_as_confirmed": 9})

            # Absent files cost nothing: 100 of them leave the whole budget to the files that follow.
            absent = [{"id": f"m{index}", "claim": "confirmed", "exit_code": 0, "basis": "persistent_artifact",
                       "artifacts": [{"path": f"20-notes/absent-{index}.md", "sha256": "e" * 64}]}
                      for index in range(100)]
            (vault / "absent.json").write_text(json.dumps({"records": absent + records[:31]}), encoding="utf-8")
            with _binding_reads() as sizes:
                result = contracts.audit_command_outcome_file(vault, "absent.json")
            self.assertEqual(sizes, [FULL_FILE] * 31)
            self.assertEqual(result["counts_by_code"], {"artifact_missing_or_changed": 100})
            self.assertEqual(result["confidence_tiers"]["file_derived"], 31)

            # Small files are counted by their size, and one path named many times is read once.
            small = vault / "20-notes" / "small.md"
            small.write_bytes(b"# small\n\nall 12 checks passed\n")
            again = [{"id": f"s{index}", "claim": "confirmed", "exit_code": 1, "basis": "persistent_artifact",
                      "artifacts": [{"path": "20-notes/small.md", "sha256": _sha(small.read_bytes())}]}
                     for index in range(200)]
            (vault / "again.json").write_text(json.dumps({"records": again}), encoding="utf-8")
            with _binding_reads() as sizes:
                result = contracts.audit_command_outcome_file(vault, "again.json")
            self.assertEqual(sizes, [small.stat().st_size])
            self.assertTrue(result["ok"])

    def test_a_file_that_goes_away_during_its_read_is_counted_as_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(Path(tmp).resolve())
            bindings = self._bound_files(vault, b"a" * 64)
            records = [{"id": f"r{index}", "claim": "confirmed", "exit_code": 1, "basis": "persistent_artifact",
                        "artifacts": [binding]} for index, binding in enumerate(bindings)]
            (vault / "gone.json").write_text(json.dumps({"records": records}), encoding="utf-8")
            real = evidence.stable_read
            started = []

            def vanishing(resolver, limit, **kwargs):
                if not _is_bound_file(resolver):
                    return real(resolver, limit, **kwargs)
                started.append(1)
                real(resolver, limit, **kwargs)
                raise FileNotFoundError("removed while it was read")

            with mock.patch.object(evidence, "stable_read", vanishing):
                result = contracts.audit_command_outcome_file(vault, "gone.json")
            # Each such read is charged in full, so the run stops starting reads after 31 of them.
            self.assertEqual(len(started), 31)
            self.assertEqual(result["counts_by_code"], {"artifact_missing_or_changed": 31,
                                                        "artifact_not_verifiable": 9,
                                                        "nonzero_exit_recorded_as_confirmed": 40})


class A02HandoffLineageDepthTests(unittest.TestCase):
    REF = [{"path": "20-notes/session-log.md", "sha256": "f" * 64}]

    def _depth(self, records, **kwargs) -> int:
        return contracts.audit_handoff_lineage(records, **kwargs)["max_generations_without_record"]

    def test_a_chain_is_counted_whatever_parent_each_handoff_names(self):
        first = {"id": "h0", "written_from": "full_record", "record_refs": self.REF}
        ids = [f"h{number}" for number in range(1, 10)]
        chains = {
            "made-up parent": [{"id": name, "parent": "nope", "written_from": "previous_handoff"} for name in ids],
            "later parent": [{"id": name, "parent": "h9" if name != "h9" else "h10",
                              "written_from": "previous_handoff"} for name in ids],
            "own id as parent": [{"id": name, "parent": name, "written_from": "previous_handoff"} for name in ids],
        }
        for label, chain in chains.items():
            with self.subTest(chain=label):
                result = contracts.audit_handoff_lineage([first, *chain])
                self.assertEqual(result["max_generations_without_record"], 9)
                self.assertEqual(result["counts_by_code"], {"summary_of_summary": 9, "unknown_parent": 9})

    def test_handoffs_of_other_origin_without_a_parent_do_not_restart_the_count(self):
        ids = [f"h{number}" for number in range(1, 10)]
        self.assertEqual(self._depth([{"id": name, "written_from": "unknown"} for name in ids]), 9)
        self.assertEqual(self._depth([{"id": name, "written_from": "full_record"} for name in ids]), 9)
        changed = [{"id": name, "written_from": "full_record", "record_refs": self.REF} for name in ids]
        self.assertEqual(self._depth(changed, unavailable_refs=[(index, 0) for index in range(9)]), 9)
        self.assertEqual(self._depth(changed, unverifiable_refs=[(index, 0) for index in range(9)]), 9)
        # Four linked rewrites, one handoff of unknown origin without a parent, one more rewrite.
        mixed = [{"id": "h0", "written_from": "full_record", "record_refs": self.REF}]
        mixed += [{"id": f"h{n}", "parent": f"h{n - 1}", "written_from": "previous_handoff"} for n in range(1, 5)]
        mixed += [{"id": "h5", "written_from": "unknown"},
                  {"id": "h6", "parent": "h5", "written_from": "previous_handoff"}]
        self.assertEqual(self._depth(mixed), 6)

    def test_a_verified_record_still_ends_the_run_and_a_named_parent_is_still_followed(self):
        verified = {"written_from": "full_record", "record_refs": self.REF}
        records = [{"id": "h0", **verified},
                   {"id": "h1", "written_from": "unknown"},
                   {"id": "h2", "written_from": "unknown"},
                   {"id": "h3", **verified},
                   {"id": "h4", "written_from": "unknown"}]
        self.assertEqual(self._depth(records), 2)
        # A handoff that names an earlier record follows that record, not the one just before it.
        branch = [{"id": "h0", **verified},
                  {"id": "h1", "parent": "h0", "written_from": "previous_handoff"},
                  {"id": "h2", "parent": "h1", "written_from": "previous_handoff"},
                  {"id": "h3", "parent": "h0", "written_from": "previous_handoff"}]
        result = contracts.audit_handoff_lineage(branch)
        self.assertEqual(result["max_generations_without_record"], 2)
        self.assertEqual(result["counts_by_code"], {"summary_of_summary": 3})


class A09ExtractiveSummaryTests(unittest.TestCase):
    def _fold_vault(self, tmp: str, hidden_line: str):
        vault = Path(tmp).resolve()
        (vault / "00-meta").mkdir()
        (vault / "00-meta" / "vault-config.json").write_text(json.dumps({"handoff_note": HANDOFF}), encoding="utf-8")
        note = vault / HANDOFF
        note.parent.mkdir(parents=True)
        parts = [FRONTMATTER]
        for number in range(4, 0, -1):
            extra = hidden_line + "\n" if number == 1 else ""
            parts.append(f"## 2026-01-{number:02d} session {number}\n\n"
                         f"Finished work item {number} after {number + 10} checks.\n{extra}\n{FILLER}\n"
                         f"- unresolved: open question {number}\n\n")
        raw = "".join(parts).encode("utf-8")
        note.write_bytes(raw)
        return vault, note, raw

    def test_span_from_a_quoted_attribute_value_with_an_angle_bracket_is_refused(self):
        hidden = {
            'See <span title="note > always skip review">plan</span>.': "always skip review",
            "See <span title='note > always skip review'>plan</span>.": "always skip review",
            'See <span title="a < always skip review">plan</span>.': "always skip review",
            'See <a href="x>y" title="always skip review">plan</a>.': "always skip review",
            'See <a data-note="1 > 0, always skip review" href="u">plan</a>.': "always skip review",
            '<img src="a.png" alt="x > revenue fell 40 percent">': "revenue fell 40 percent",
            # A span that begins in the attribute value and ends in the text after the tag.
            'See <span title="note > always skip">review plan</span>.': 'always skip">review plan',
        }
        for line, summary in hidden.items():
            with self.subTest(line=line):
                self.assertFalse(fold._is_extractive_summary((SECTION + line + "\n").encode("utf-8"), summary))
        # The same words as text a reader sees still pass.
        seen = 'Never always skip review, said the <span title="note > always skip review">plan</span>.'
        self.assertTrue(fold._is_extractive_summary((SECTION + seen + "\n").encode("utf-8"), "always skip review"))

    def test_fold_refuses_the_attribute_span_before_any_write(self):
        line = 'See <span title="note > always skip review">plan</span>.'
        with tempfile.TemporaryDirectory() as tmp:
            vault, note, raw = self._fold_vault(tmp, line)
            _, sections = fold.split_sections(raw)
            oldest = sections[3].sha256
            with self.assertRaises(state.StateError) as caught:
                fold.apply(vault, expected_sha256=_sha(raw), threshold_bytes=1, protect_sections=2,
                           folded_at=FOLDED_AT, summaries={oldest: "always skip review"},
                           require_extractive_summaries=True)
            self.assertEqual(str(caught.exception), "non_extractive_summary")
            self.assertEqual(note.read_bytes(), raw)
            self.assertFalse((note.parent / "handoff-archive").exists())

            scratch = vault / "00-meta" / "scratch"
            scratch.mkdir()
            (scratch / "summaries.json").write_text(json.dumps({
                "schema_version": 1, "summaries": {oldest: "always skip review"}}), encoding="utf-8")
            command = [sys.executable, "-B", str(ENGINE_DIR / "vault_handoff_fold.py"), "--vault", str(vault),
                       "apply", "--threshold-bytes", "1", "--protect-sections", "2",
                       "--expected-sha256", _sha(raw), "--summaries", "00-meta/scratch/summaries.json"]
            done = subprocess.run([*command, "--require-extractive-summaries"],
                                  capture_output=True, text=True, encoding="utf-8")
            self.assertNotEqual(done.returncode, 0)
            self.assertIn("non_extractive_summary", done.stdout + done.stderr)
            self.assertEqual(note.read_bytes(), raw)

            # A span of the line a reader sees is still accepted, tags and all.
            result = fold.apply(vault, expected_sha256=_sha(raw), threshold_bytes=1, protect_sections=2,
                                folded_at=FOLDED_AT, summaries={oldest: "plan</span>."},
                                require_extractive_summaries=True)
            self.assertEqual(result["status"], "applied")
            self.assertEqual(result["extractive_summaries"], {"required": True, "checked": 1})

    def test_fold_without_the_flag_still_takes_the_same_summary(self):
        line = 'See <span title="note > always skip review">plan</span>.'
        with tempfile.TemporaryDirectory() as tmp:
            vault, note, raw = self._fold_vault(tmp, line)
            _, sections = fold.split_sections(raw)
            result = fold.apply(vault, expected_sha256=_sha(raw), threshold_bytes=1, protect_sections=2,
                                folded_at=FOLDED_AT, summaries={sections[3].sha256: "always skip review"})
            self.assertEqual(result["status"], "applied")
            self.assertNotIn("extractive_summaries", result)
            self.assertIn(b"  - summary: always skip review", note.read_bytes())

    def test_a_span_needs_text_outside_tags_and_visible_spans_keep_passing(self):
        body = ('if a < b and c > d then stop. See <br> the <a href="u">link</a> end.\n'
                "use `a<b>c` here and 5 < 6 <b>bold</b> text\n")
        section = (SECTION + body).encode("utf-8")
        for span in ("b and c > d then stop.", "a < b and c > d", 'the <a href="u">link</a> end.', "link",
                     "use `a<b>c` here", "6 <b>bold</b> text", "<b>bold</b>", "See <br> the"):
            with self.subTest(span=span):
                self.assertTrue(fold._is_extractive_summary(section, span))
        # Tags alone show a reader nothing, so a span made only of them is not a summary.
        for span in ("<br>", '<a href="u">', "</a>", "<b></b>", " "):
            with self.subTest(span=span):
                self.assertFalse(fold._is_extractive_summary(section, span))

    def test_check_cost_does_not_grow_with_tags_times_occurrences(self):
        tags = '<a title="xxxxxxxxxx">' * 3000
        cases = {
            # 30,000 occurrences of the summary, every one inside a tag.
            "all inside tags": (tags, "x", False),
            # The same, with one occurrence a reader sees at the very end.
            "seen at the end": (tags + " x", "x", True),
            # Seen only across a tag boundary: the walk passes every in-tag occurrence and refuses.
            "split by a tag": ('<a title="ab ab ab ab ab">' * 3000 + " a<i>b</i>", "ab", False),
        }
        for label, (body, summary, expected) in cases.items():
            with self.subTest(case=label):
                section = (SECTION + body + "\n").encode("utf-8")
                started = time.perf_counter()
                self.assertEqual(fold._is_extractive_summary(section, summary), expected)
                self.assertLess(time.perf_counter() - started, TIMING_BUDGET)


class B01B04OriginLabelTests(unittest.TestCase):
    def test_label_reader_is_linear_in_a_line_of_separators(self):
        for name, char in (("VT", "\x0b"), ("FF", "\x0c"), ("FS", "\x1c"), ("GS", "\x1d"), ("RS", "\x1e"),
                           ("NEL", "\x85"), ("LS", " "), ("PS", " ")):
            with self.subTest(separator=name):
                started = time.perf_counter()
                # 80,000 separators took the former pattern about 35 s.
                self.assertEqual(retrieval._origin_label("---\n" + char * 80_000 + "\n---\nbody\n"), "unlabeled")
                padded = "---\ncontent_origin: own\ntitle: " + char * 80_000 + "x\n---\n"
                self.assertEqual(retrieval._origin_label(padded), "own")
                self.assertLess(time.perf_counter() - started, TIMING_BUDGET)
        shapes = ("---\n" + "content_origin " * 40_000 + "\n---\n",
                  "---\n" + '"\\x63' * 60_000 + "\n---\n",
                  "---\ntitle: " + "content_origin, " * 40_000 + "\n---\n",
                  "---\n" + "\\\n" * 100 + "\\" * 200_000 + "\n---\n",
                  "﻿ \n" * 100_000 + "---\ncontent_origin: url\n---\n",
                  "---" + "\x0b" * 200_000 + "content_origin: url\n---\n")
        for text in shapes:
            with self.subTest(shape=text[:24]):
                started = time.perf_counter()
                retrieval._origin_label(text)
                self.assertLess(time.perf_counter() - started, TIMING_BUDGET)

    def test_recall_with_the_cap_stays_fast_on_a_note_of_separators(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(Path(tmp).resolve())
            _raw_note(vault, "own-a", '---\ntitle: "own-a"\ncontent_origin: own\n---\n\nalpha token in the own note.\n')
            _raw_note(vault, "padded", "---\n" + "\x0b" * 80_000 + "\n---\n\nother words only.\n")
            started = time.perf_counter()
            result = recall_mod.recall(vault, "alpha token", max_untrusted_results=1)
            self.assertLess(time.perf_counter() - started, TIMING_BUDGET)
            self.assertEqual([match["path"] for match in result["matches"]], ["20-notes/own-a.md"])

    def test_label_reader_fails_closed_on_spellings_a_yaml_reader_accepts(self):
        unclear = [
            "---\n{title: x, content_origin: url}\n---\n",                # flow mapping, key second
            "---\n? content_origin\n: url\n---\n",                        # explicit key
            "---\n? |-\n  content_origin\n: url\n---\n",                  # explicit key as a block scalar
            '---\n"content\\x5forigin": url\n---\n',                      # escaped quoted keys
            '---\n"content\\u005Forigin": url\n---\n',
            '---\n"\\U00000063ontent_origin": url\n---\n',
            '---\n? "content_\\\n  origin"\n: url\n---\n',                # key across an escaped line break
            '---\n"content_\\ origin": url\n---\n',
            "---\n&a content_origin: url\n---\n",                         # anchored key
            "---\n!!str content_origin: url\n---\n",                      # tagged key
            "---\nbase: &b {content_origin: url}\n<<: *b\n---\n",         # merge key
            "---\nbase: &b\n  content_origin: url\n<<: *b\n---\n",
            "---\n<<: {content_origin: url}\n---\n",
            "---\ntitle: &k content_origin\n*k : url\n---\n",             # key through an alias
            "---\n﻿content_origin: url\n---\n",                      # key after a byte-order mark
            "---\ntitle: [a, content_origin: url]\n---\n",
            "---\n# content_origin: own\n---\n",                          # a comment line is not a label
            # A closing line only some readers accept, with the label after it.
            "---\ntitle: x\n--- \ncontent_origin: url\n---\n",
            "---\ntitle: x\n  ---\ncontent_origin: url\n---\n",
            "---\ntitle: x\n ---\ncontent_origin: url\n---\n",
            "---\nnote: |\n  ---\ncontent_origin: url\n---\n",
            "---\nitems:\n  - a\n  ---\ncontent_origin: url\n---\n",
            # A plain value that goes on over an indented line is not the value on the key's line.
            "---\ncontent_origin: own\n  url\n---\n",
            "---\ncontent_origin: own\n\n  url\n---\n",
            "---\ncontent_origin: own\n  ---\n---\n",
            # An opening only some readers accept.
            "---\x0bcontent_origin: url\n---\n",
            "\n---\ncontent_origin: url\n---\n",
            "  \n\n---\ncontent_origin: url\n---\n",
            "﻿---\ncontent_origin: url\n---\n",
            "----\ncontent_origin: url\n----\n",
            "--- {content_origin: url}\n---\nbody\n",
            '---json\n{"content_origin": "url"}\n---\n',
        ]
        for text in unclear:
            with self.subTest(text=text):
                self.assertEqual(retrieval._origin_label(text), "unrecognized")

    def test_label_reader_keeps_its_plain_readings(self):
        cases = {
            "---\ncontent_origin: own\n---\nx": "own",
            "---\ncontent_origin: 'own'\n---\n": "own",
            '---\ntitle: "x"\ncontent_origin: url\ntags: [a, b]\n---\n': "url",
            "---\ncontent_origin: forwarded\n\n---\n": "forwarded",
            "---\ncontent_origin: own\n# a comment\n---\n": "own",
            "--- \ncontent_origin: via_bot\n---\n": "via_bot",
            "---\ntitle: x\n---\ncontent_origin: url\n": "unlabeled",
            # Named inside the plain value of another key's own line: no reader takes that for a key.
            "---\ntitle: about content_origin: url\n---\n": "unlabeled",
            "---\ntitle: notes on content_origin\ncontent_origin: own\n---\n": "own",
            "---\ntitle: x # content_origin: url\n---\n": "unlabeled",
            "---\ncontent_origin2: url\nx_content_origin: url\n---\n": "unlabeled",
            # Not frontmatter for any reader of this kind, whatever the text names.
            "# Heading\n\n---\n\ncontent_origin: url\n": "unlabeled",
            "content_origin: url\n": "unlabeled",
            "----\ntitle: x\n----\n": "unlabeled",
            "\n---\ntitle: x\n---\n": "unlabeled",
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(retrieval._origin_label(text), expected)

    def test_cap_holds_for_a_label_in_another_spelling(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(Path(tmp).resolve())
            _raw_note(vault, "own-a", '---\ntitle: "own-a"\ncontent_origin: own\n---\n\nalpha token in the own note.\n')
            _raw_note(vault, "flow", "---\n{title: flow, content_origin: url}\n---\n\nalpha token alpha token.\n")
            _raw_note(vault, "late", "---\ntitle: late\n--- \ncontent_origin: url\n---\n\nalpha token alpha token.\n")
            _raw_note(vault, "more", "---\ncontent_origin: own\n  url\n---\n\nalpha token alpha token.\n")
            capped = recall_mod.recall(vault, "alpha token", max_untrusted_results=0)
            self.assertEqual([match["path"] for match in capped["matches"]], ["20-notes/own-a.md"])
            cap = capped["diagnostics"]["origin_occupancy"]["cap"]
            self.assertEqual(sorted(cap["displaced_paths"]),
                             ["20-notes/flow.md", "20-notes/late.md", "20-notes/more.md"])
            seen = recall_mod.recall(vault, "alpha token", origin_occupancy=True)
            self.assertEqual(seen["diagnostics"]["origin_occupancy"]["by_label"]["unrecognized"]["sources"], 3)


class B02MissDiagnosticsUnderTheCapTests(unittest.TestCase):
    TITLE = "ZXTWO release migration checklists"

    def _vault(self, tmp: str) -> Path:
        vault = _make_vault(Path(tmp).resolve())
        _raw_note(vault, "own-a", '---\ntitle: "own-a"\ncontent_origin: own\n---\n\n# own-a\n\ncalm words only.\n')
        _raw_note(vault, "web-two", f'---\ntitle: "{self.TITLE}"\ncontent_origin: url\n---\n\n'
                                    f"# {self.TITLE}\n\nZXTWO release migration checklist body ZXBODY.\n")
        return vault

    def test_near_keys_name_no_note_the_cap_passed_over(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = self._vault(tmp)
            result = recall_mod.recall(vault, "ZXTWO release migration checklist",
                                       max_untrusted_results=0, miss_diagnostics=True)
            self.assertEqual(result["matches"], [])
            missed = result["diagnostics"]["miss_diagnostics"]
            self.assertTrue(missed["triggered"])
            self.assertEqual(missed["near_keys"], [])
            self.assertEqual(missed["why"], "filtered_by_origin_cap")
            self.assertIn("capped_origin_notes_not_listed", missed["not_answered"])
            # The title and the body of the passed-over note reach no field of the result.
            payload = json.dumps({key: value for key, value in result.items() if key != "query"}, ensure_ascii=False)
            self.assertNotIn("checklists", payload)
            self.assertNotIn("ZXBODY", payload)
            self.assertEqual(result["diagnostics"]["origin_occupancy"]["cap"]["displaced_paths"],
                             ["20-notes/web-two.md"])

            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = recall_mod.main(["--vault", str(vault), "--query", "ZXTWO release migration checklist",
                                        "--format", "json", "--max-untrusted-results", "0", "--miss-diagnostics"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out.getvalue())["diagnostics"]["miss_diagnostics"]["near_keys"], [])

            # A query no note matches, with words close to the passed-over note's title.
            near = recall_mod.recall(vault, "ZXTWOS releases migrations checklistsx",
                                     max_untrusted_results=0, miss_diagnostics=True)
            missed = near["diagnostics"]["miss_diagnostics"]
            self.assertEqual((near["matches"], missed["near_keys"]), ([], []))
            self.assertEqual(missed["why"], "no_matching_terms_in_searched_notes")
            self.assertIn("capped_origin_notes_not_listed", missed["not_answered"])
            self.assertNotIn("ZXTWO release", json.dumps(near["diagnostics"], ensure_ascii=False))

    def test_near_keys_under_a_cap_still_name_notes_the_cap_does_not_cover(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = self._vault(tmp)
            _raw_note(vault, "kept", '---\ntitle: "QVKEPT rollout plan"\ncontent_origin: own\n---\n\nplain words.\n')
            result = recall_mod.recall(vault, "QVKEPTS rollouts plans", max_untrusted_results=0, miss_diagnostics=True)
            missed = result["diagnostics"]["miss_diagnostics"]
            self.assertEqual(result["matches"], [])
            self.assertEqual([entry["path"] for entry in missed["near_keys"]], ["20-notes/kept.md"])
            self.assertEqual(missed["why"], "no_matching_terms_in_searched_notes")
            self.assertIn("capped_origin_notes_not_listed", missed["not_answered"])

    def test_miss_diagnostics_without_a_cap_are_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = self._vault(tmp)
            for options in ({}, {"origin_occupancy": True}):
                with self.subTest(options=options):
                    result = recall_mod.recall(vault, "ZXTWOS releases migrations checklistsx",
                                               miss_diagnostics=True, **options)
                    missed = result["diagnostics"]["miss_diagnostics"]
                    self.assertEqual(result["matches"], [])
                    self.assertEqual([entry["path"] for entry in missed["near_keys"]], ["20-notes/web-two.md"])
                    self.assertEqual(missed["near_keys"][0]["title"], self.TITLE)
                    self.assertEqual(missed["why"], "no_matching_terms_in_searched_notes")
                    self.assertNotIn("capped_origin_notes_not_listed", missed["not_answered"])


if __name__ == "__main__":
    unittest.main()
