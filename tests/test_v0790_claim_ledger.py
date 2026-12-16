"""Tests for the v0.79.0 opt-in claim-citation fidelity ledger.

The ledger is caller-declared: atomic claims with citations to vault notes
and exact spans. Checking is deterministic link verification only (source
exists outside deny zones, span present under the documented normalization,
span hash matches). "Supported" means a link was confirmed, never that the
claim semantically follows from the source; no model judges entailment.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import sys
import tempfile
import unicodedata
import unittest
from unittest import mock
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
ENGINE_DIR = REPO_ROOT / "skills" / "agentic-vault" / "scripts"
TOOLS_DIR = REPO_ROOT / "scripts"
for _dir in (ENGINE_DIR, TOOLS_DIR):
    if str(_dir) not in sys.path:
        sys.path.insert(0, str(_dir))

import evaluate_claim_ledger
import vault_claim_ledger as ledger_mod


def _make_vault(root: Path) -> Path:
    meta = root / "00-meta"
    meta.mkdir(parents=True, exist_ok=True)
    cfg = {"schema_version": 2, "vault_name": "v0790-test",
           "deny_zones": ["90-private"], "exclude_dirs": [".git"]}
    (meta / "vault-config.json").write_text(json.dumps(cfg), encoding="utf-8")
    notes = {
        "notes/gateway.md": "# Gateway\nThe gateway port is 8080.\n"
                            "The gateway retries three times.\n",
        "notes/schedule.md": "# Schedule\nThe deploy window is Tuesday.\n",
        "notes/uncited.md": "# Uncited\nNothing cites this note.\n",
        "90-private/secret.md": "# Private\nThe private marker is ZXQW.\n",
    }
    for rel, text in notes.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return root


def _citation(source, span):
    return {"source": source, "span": span,
            "span_sha256": ledger_mod.span_sha256(span)}


def _ledger(*claims):
    return {"schema": ledger_mod.LEDGER_SCHEMA, "claims": list(claims)}


def _claim(claim_id, citations, text="An atomic fact."):
    return {"id": claim_id, "text": text, "citations": citations}


def _codes(report):
    return [finding["code"] for finding in report["errors"]]


class ClaimLedgerCheckTests(unittest.TestCase):
    def test_clean_ledger_passes_with_exact_metrics(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(Path(tmp))
            report = ledger_mod.check_claim_ledger(_ledger(
                _claim("port", [_citation("notes/gateway.md",
                                          "The gateway port is 8080.")]),
                _claim("window", [_citation("notes/schedule.md",
                                            "The deploy window is Tuesday.")]),
            ), vault)
            self.assertTrue(report["ok"], report)
            self.assertEqual(report["errors"], [])
            metrics = report["metrics"]
            self.assertEqual(metrics["citation_recall"],
                             {"value": 1.0, "numerator": 2, "denominator": 2})
            self.assertEqual(metrics["citation_precision"],
                             {"value": 1.0, "numerator": 2, "denominator": 2})
            self.assertEqual(metrics["supported_claim_rate"],
                             {"value": 1.0, "numerator": 2, "denominator": 2})
            # Eligible sources exclude the deny-zone note: 2 cited of 3.
            self.assertEqual(metrics["source_coverage"],
                             {"value": 2 / 3, "numerator": 2, "denominator": 3})
            self.assertTrue(all(row["supported"] for row in report["claims"]))

    def test_span_normalization_whitespace_and_unicode(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(Path(tmp))
            decomposed = unicodedata.normalize("NFD", "café opens at dawn")
            (vault / "notes" / "cafe.md").write_text(
                f"# Cafe\nThe  {decomposed}\n  every day.\n", encoding="utf-8")
            span = "The café opens at dawn every day."
            report = ledger_mod.check_claim_ledger(_ledger(
                _claim("cafe", [_citation("notes/cafe.md", span)])), vault)
            self.assertTrue(report["ok"], report)
            # Case is preserved by the normalization contract.
            report = ledger_mod.check_claim_ledger(_ledger(
                _claim("cafe", [_citation("notes/cafe.md",
                                          "the café opens at dawn every day.")])),
                vault)
            self.assertEqual(_codes(report), ["span_not_found"])

    def test_line_range_span(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(Path(tmp))
            citation = {"source": "notes/gateway.md",
                        "span": {"start_line": 2, "end_line": 3},
                        "span_sha256": ledger_mod.span_sha256(
                            "The gateway port is 8080.\n"
                            "The gateway retries three times.")}
            report = ledger_mod.check_claim_ledger(
                _ledger(_claim("both", [citation])), vault)
            self.assertTrue(report["ok"], report)
            citation["span"] = {"start_line": 2, "end_line": 99}
            report = ledger_mod.check_claim_ledger(
                _ledger(_claim("both", [citation])), vault)
            self.assertIn("span_line_range_out_of_bounds", _codes(report))
            self.assertFalse(report["ok"])

    def test_missing_citation_lowers_recall_and_support(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(Path(tmp))
            report = ledger_mod.check_claim_ledger(_ledger(
                _claim("cited", [_citation("notes/gateway.md",
                                           "The gateway port is 8080.")]),
                _claim("uncited", []),
                {"id": "no-key", "text": "No citations key at all."},
            ), vault)
            self.assertFalse(report["ok"])
            self.assertEqual(_codes(report),
                             ["missing_citation", "missing_citation"])
            self.assertEqual(report["metrics"]["citation_recall"]["numerator"], 1)
            self.assertEqual(report["metrics"]["citation_recall"]["denominator"], 3)
            self.assertEqual(
                report["metrics"]["supported_claim_rate"]["numerator"], 1)

    def test_citation_without_span(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(Path(tmp))
            report = ledger_mod.check_claim_ledger(_ledger(
                _claim("bare", [{"source": "notes/gateway.md"}]),
                _claim("null-span", [{"source": "notes/gateway.md", "span": None,
                                      "span_sha256": "0" * 64}]),
            ), vault)
            self.assertFalse(report["ok"])
            self.assertIn("missing_span", _codes(report))
            self.assertIn("missing_span_sha256", _codes(report))
            self.assertEqual(report["valid_citation_count"], 0)
            self.assertEqual(report["metrics"]["citation_precision"],
                             {"value": 0.0, "numerator": 0, "denominator": 2})

    def test_span_not_found(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(Path(tmp))
            report = ledger_mod.check_claim_ledger(_ledger(
                _claim("wrong", [_citation("notes/gateway.md",
                                           "The gateway port is 9090.")])),
                vault)
            self.assertEqual(_codes(report), ["span_not_found"])
            self.assertFalse(report["claims"][0]["supported"])

    def test_span_hash_mismatch_and_bad_format(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(Path(tmp))
            span = "The gateway port is 8080."
            wrong = {"source": "notes/gateway.md", "span": span,
                     "span_sha256": hashlib.sha256(b"other").hexdigest()}
            report = ledger_mod.check_claim_ledger(
                _ledger(_claim("hash", [wrong])), vault)
            self.assertEqual(_codes(report), ["span_sha256_mismatch"])
            bad = {"source": "notes/gateway.md", "span": span,
                   "span_sha256": "not-a-hash"}
            report = ledger_mod.check_claim_ledger(
                _ledger(_claim("hash", [bad])), vault)
            self.assertEqual(_codes(report), ["invalid_span_sha256"])
            # The hash contract is over the normalized span, not the raw span.
            raw_hash = hashlib.sha256("The  gateway   port is 8080."
                                      .encode("utf-8")).hexdigest()
            spaced = {"source": "notes/gateway.md",
                      "span": "The  gateway   port is 8080.",
                      "span_sha256": raw_hash}
            report = ledger_mod.check_claim_ledger(
                _ledger(_claim("hash", [spaced])), vault)
            self.assertEqual(_codes(report), ["span_sha256_mismatch"])

    def test_missing_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(Path(tmp))
            report = ledger_mod.check_claim_ledger(_ledger(
                _claim("gone", [_citation("notes/missing.md", "Anything.")])),
                vault)
            self.assertEqual(_codes(report), ["source_missing"])
            self.assertFalse(report["ok"])

    def test_path_escape_and_absolute_source_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(Path(tmp))
            outside = Path(tmp).parent / "outside-note.md"
            for source in ("../outside.md", "notes/../../outside.md",
                           "/etc/passwd.md", "C:/outside.md",
                           "notes\\gateway.md", "notes/gateway.txt"):
                with self.subTest(source=source):
                    report = ledger_mod.check_claim_ledger(_ledger(
                        _claim("escape", [_citation(source, "Anything.")])),
                        vault)
                    self.assertFalse(report["ok"])
                    self.assertEqual(report["valid_citation_count"], 0)
                    self.assertTrue(
                        set(_codes(report))
                        <= {"unsafe_source_path", "invalid_source_path"},
                        _codes(report))
            self.assertFalse(outside.exists())

    def test_deny_zone_source_rejected_without_reading(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(Path(tmp))
            report = ledger_mod.check_claim_ledger(_ledger(
                _claim("denied", [_citation("90-private/secret.md",
                                            "The private marker is ZXQW.")])),
                vault)
            self.assertEqual(_codes(report), ["denied_source"])
            self.assertNotIn("ZXQW", json.dumps(report, ensure_ascii=False))
            # Case-folded spelling of the zone is denied too.
            report = ledger_mod.check_claim_ledger(_ledger(
                _claim("denied", [_citation("90-PRIVATE/secret.md",
                                            "The private marker is ZXQW.")])),
                vault)
            self.assertEqual(_codes(report), ["denied_source"])

    def test_duplicate_claim_id_unsupported(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(Path(tmp))
            citation = _citation("notes/gateway.md", "The gateway port is 8080.")
            report = ledger_mod.check_claim_ledger(_ledger(
                _claim("same", [citation]), _claim("same", [citation])), vault)
            self.assertFalse(report["ok"])
            self.assertEqual(_codes(report),
                             ["duplicate_claim_id", "duplicate_claim_id"])
            self.assertEqual(report["supported_claim_count"], 0)
            # The citations themselves are still valid links.
            self.assertEqual(report["valid_citation_count"], 2)

    def test_mixed_metrics_arithmetic(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(Path(tmp))
            report = ledger_mod.check_claim_ledger(_ledger(
                _claim("a", [_citation("notes/gateway.md",
                                       "The gateway port is 8080."),
                             _citation("notes/gateway.md", "Not present.")]),
                _claim("b", [_citation("notes/schedule.md",
                                       "The deploy window is Tuesday.")]),
                _claim("c", []),
                _claim("d", [_citation("notes/missing.md", "Anything.")]),
            ), vault)
            metrics = report["metrics"]
            self.assertEqual(metrics["citation_recall"]["numerator"], 3)
            self.assertEqual(metrics["citation_recall"]["denominator"], 4)
            self.assertEqual(metrics["citation_precision"]["numerator"], 2)
            self.assertEqual(metrics["citation_precision"]["denominator"], 4)
            # Claim a is supported by its one valid link despite the bad one.
            self.assertEqual(metrics["supported_claim_rate"]["numerator"], 2)
            self.assertEqual(metrics["source_coverage"]["numerator"], 2)
            self.assertEqual(metrics["source_coverage"]["denominator"], 3)

    def test_empty_ledger_fails_with_null_metrics(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(Path(tmp))
            report = ledger_mod.check_claim_ledger(
                ledger_mod.template_ledger(), vault)
            self.assertFalse(report["ok"])
            self.assertEqual(_codes(report), ["empty_ledger"])
            self.assertIsNone(report["metrics"]["citation_recall"]["value"])
            self.assertIsNone(report["metrics"]["citation_precision"]["value"])
            self.assertEqual(report["metrics"]["source_coverage"]["denominator"], 3)

    def test_symlinked_source_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(Path(tmp))
            link = vault / "notes" / "link.md"
            try:
                link.symlink_to(vault / "notes" / "gateway.md")
            except OSError:
                self.skipTest("symlinks unavailable")
            report = ledger_mod.check_claim_ledger(_ledger(
                _claim("link", [_citation("notes/link.md",
                                          "The gateway port is 8080.")])),
                vault)
            self.assertFalse(report["ok"])
            self.assertEqual(_codes(report), ["unsafe_source_path"])


class ClaimLedgerValidationTests(unittest.TestCase):
    def test_caps_fail_closed(self):
        too_many_claims = _ledger(*(
            _claim(f"c{i}", []) for i in range(ledger_mod.MAX_CLAIMS + 1)))
        with self.assertRaises(ledger_mod.ClaimLedgerError) as caught:
            ledger_mod.validate_ledger(too_many_claims)
        self.assertEqual(str(caught.exception), "too_many_claims")
        citation = _citation("notes/gateway.md", "The gateway port is 8080.")
        too_many_citations = _ledger(_claim(
            "c", [citation] * (ledger_mod.MAX_CITATIONS_PER_CLAIM + 1)))
        with self.assertRaises(ledger_mod.ClaimLedgerError) as caught:
            ledger_mod.validate_ledger(too_many_citations)
        self.assertEqual(str(caught.exception), "too_many_citations")
        with self.assertRaises(ledger_mod.ClaimLedgerError) as caught:
            ledger_mod.load_ledger_bytes(b"x" * (ledger_mod.MAX_LEDGER_BYTES + 1))
        self.assertEqual(str(caught.exception), "ledger_too_large")

    def test_duplicate_json_key_and_non_finite_rejected(self):
        raw = (b'{"schema": "agentic-vault/claim-ledger/v1",'
               b' "schema": "agentic-vault/claim-ledger/v1", "claims": []}')
        with self.assertRaises(ledger_mod.ClaimLedgerError) as caught:
            ledger_mod.load_ledger_bytes(raw)
        self.assertEqual(str(caught.exception), "duplicate_json_key")
        with self.assertRaises(ledger_mod.ClaimLedgerError):
            ledger_mod.load_ledger_bytes(b'{"schema": NaN, "claims": []}')

    def test_structural_rejections(self):
        cases = [
            ({"schema": "other/v1", "claims": []}, "invalid_ledger_schema"),
            ({"schema": ledger_mod.LEDGER_SCHEMA, "claims": [], "extra": 1},
             "invalid_ledger"),
            (_ledger({"id": "bad id!", "text": "x", "citations": []}),
             "invalid_claim_id"),
            (_ledger({"id": "ok", "text": "  ", "citations": []}),
             "invalid_claim_text"),
            (_ledger(_claim("ok", [{"span": "x"}])), "invalid_citation"),
            (_ledger(_claim("ok", [{"source": "notes/a.md", "span": "",
                                    "span_sha256": "0" * 64}])), "invalid_span"),
            (_ledger(_claim("ok", [{"source": "notes/a.md",
                                    "span": {"start_line": 3, "end_line": 2}}])),
             "invalid_span"),
        ]
        for ledger, code in cases:
            with self.subTest(code=code):
                with self.assertRaises(ledger_mod.ClaimLedgerError) as caught:
                    ledger_mod.validate_ledger(ledger)
                self.assertEqual(str(caught.exception), code)


class ClaimLedgerCliTests(unittest.TestCase):
    def _run_cli(self, argv, stdin_text=None):
        stdout = io.StringIO()
        stdin = io.TextIOWrapper(io.BytesIO(
            (stdin_text or "").encode("utf-8")), encoding="utf-8")
        with contextlib.redirect_stdout(stdout), \
                mock.patch.object(sys, "stdin", stdin):
            code = ledger_mod.main(argv)
        return code, stdout.getvalue()

    def test_cli_check_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(Path(tmp))
            ledger_path = Path(tmp) / "ledger.json"
            good = _ledger(_claim("port", [_citation(
                "notes/gateway.md", "The gateway port is 8080.")]))
            ledger_path.write_text(json.dumps(good), encoding="utf-8")
            code, out = self._run_cli(
                ["check", "--vault", str(vault), "--ledger", str(ledger_path)])
            self.assertEqual(code, 0)
            self.assertTrue(json.loads(out)["ok"])
            bad = _ledger(_claim("port", []))
            ledger_path.write_text(json.dumps(bad), encoding="utf-8")
            code, out = self._run_cli(
                ["check", "--vault", str(vault), "--ledger", str(ledger_path)])
            self.assertEqual(code, 1)
            self.assertFalse(json.loads(out)["ok"])
            ledger_path.write_text("{not json", encoding="utf-8")
            code, out = self._run_cli(
                ["check", "--vault", str(vault), "--ledger", str(ledger_path)])
            self.assertEqual(code, 2)
            self.assertEqual(json.loads(out)["error"], "invalid_ledger_json")
            code, out = self._run_cli(
                ["check", "--vault", str(vault), "--ledger",
                 str(Path(tmp) / "absent.json")])
            self.assertEqual(code, 2)
            self.assertEqual(json.loads(out)["error"], "ledger_unreadable")

    def test_cli_template_measure_and_stdin(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(Path(tmp))
            code, out = self._run_cli(["template"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out),
                             {"schema": ledger_mod.LEDGER_SCHEMA, "claims": []})
            good = _ledger(_claim("port", [_citation(
                "notes/gateway.md", "The gateway port is 8080.")]))
            code, out = self._run_cli(
                ["measure", "--vault", str(vault), "--ledger", "-"],
                stdin_text=json.dumps(good))
            self.assertEqual(code, 0)
            measured = json.loads(out)
            self.assertEqual(measured["schema"], ledger_mod.MEASURE_SCHEMA)
            self.assertNotIn("claims", measured)
            self.assertEqual(measured["metrics"]["citation_recall"]["value"], 1.0)
            code, out = self._run_cli(
                ["check", "--vault", str(vault), "--ledger", "-"],
                stdin_text=json.dumps(_ledger(_claim("port", []))))
            self.assertEqual(code, 1)
            self.assertFalse(json.loads(out)["ok"])

    def test_measure_api_error_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(Path(tmp))
            measured = ledger_mod.measure_claim_ledger(_ledger(
                _claim("a", []), _claim("b", [])), vault)
            self.assertFalse(measured["ok"])
            self.assertEqual(measured["error_counts"], {"missing_citation": 2})

    def test_evaluation_fixture_passes(self):
        report = evaluate_claim_ledger.evaluate()
        self.assertTrue(report["passed"], report)
        clean, flawed = report["scenarios"]
        self.assertTrue(clean["ok"])
        self.assertFalse(flawed["ok"])
        self.assertEqual(flawed["supported_claim_count"], 1)




class ClosedSourceRegressionTests(unittest.TestCase):
    """Excluded, runtime, hardlinked and config-less sources stay closed."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.vault = _make_vault(Path(self.temporary.name) / "vault")
        cfg = {"schema_version": 2, "vault_name": "v0790-test",
               "deny_zones": ["90-private"], "exclude_dirs": [".git", "80-archive"]}
        (self.vault / "00-meta" / "vault-config.json").write_text(
            json.dumps(cfg), encoding="utf-8")
        for rel, text in {
                "80-archive/old.md": "# Old\nThe archived marker is OLD.\n",
                "00-meta/.agentic-vault/runtime/rt.md":
                    "# Runtime\nThe runtime marker is RT.\n"}.items():
            path = self.vault / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8", newline="\n")

    def check(self, source, span):
        return ledger_mod.check_claim_ledger(
            _ledger(_claim("c1", [_citation(source, span)])), self.vault)

    def test_excluded_and_runtime_sources_are_invalid(self):
        report = self.check("80-archive/old.md", "The archived marker is OLD.")
        self.assertFalse(report["ok"])
        self.assertIn("excluded_source", _codes(report))
        report = self.check("00-meta/.agentic-vault/runtime/rt.md",
                            "The runtime marker is RT.")
        self.assertFalse(report["ok"])
        self.assertIn("excluded_source", _codes(report))

    def test_coverage_never_exceeds_one(self):
        report = ledger_mod.check_claim_ledger(_ledger(_claim("c1", [
            _citation("notes/gateway.md", "The gateway port is 8080."),
            _citation("80-archive/old.md", "The archived marker is OLD."),
        ])), self.vault)
        coverage = report["metrics"]["source_coverage"]
        self.assertLessEqual(coverage["numerator"], coverage["denominator"])

    def test_hardlink_to_denied_file_is_invalid(self):
        import os
        try:
            os.link(self.vault / "90-private" / "secret.md",
                    self.vault / "notes" / "hard.md")
        except OSError:
            self.skipTest("hardlinks unavailable")
        report = self.check("notes/hard.md", "The private marker is ZXQW.")
        self.assertFalse(report["ok"])

    def test_missing_config_fails_closed(self):
        (self.vault / "00-meta" / "vault-config.json").unlink()
        with self.assertRaises(ledger_mod.ClaimLedgerError):
            self.check("notes/gateway.md", "The gateway port is 8080.")



class DefaultZoneTests(unittest.TestCase):
    """Deleting zone keys must not open the engine default zones."""

    def test_missing_zone_keys_keep_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(Path(tmp) / "vault")
            (vault / "00-meta" / "vault-config.json").write_text(
                json.dumps({"schema_version": 2}), encoding="utf-8")
            for rel, span in (
                    ("90-assets/secret.md", "The asset marker is A."),
                    (".trash/trashed.md", "The trash marker is T.")):
                path = vault / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(f"# X\n{span}\n", encoding="utf-8")
                report = ledger_mod.check_claim_ledger(
                    _ledger(_claim("c1", [_citation(rel, span)])), vault)
                self.assertFalse(report["ok"], rel)

    def test_line_span_over_cap_is_too_large(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = _make_vault(Path(tmp) / "vault")
            big = vault / "notes" / "big.md"
            big.write_text("# Big\n" + "x" * 5000 + "\n", encoding="utf-8")
            citation = {"source": "notes/big.md",
                        "span": {"start_line": 1, "end_line": 2},
                        "span_sha256": "0" * 64}
            report = ledger_mod.check_claim_ledger(
                _ledger(_claim("c1", [citation])), vault)
            self.assertIn("span_too_large", _codes(report))

if __name__ == "__main__":
    unittest.main()
