"""The benchmark distinguishes candidate loss from decision-rule errors."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

from scripts import evaluate_consolidation_blocking as benchmark


class ConsolidationBlockingEvaluationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = benchmark.evaluate()
        cls.cases = {case["id"]: case for case in cls.report["cases"]}

    def test_counts_real_candidate_work_and_missed_eligible_pairs(self):
        totals = self.report["totals"]
        self.assertEqual([row["pairs_examined"] for row in totals.values()], [14, 3, 11])
        self.assertEqual(totals["rare-shingle"]["missed_eligible_duplicate_pairs"], [
            ("en-common-0.md", "en-common-1.md"),
            ("ko-common-0.md", "ko-common-1.md"),
        ])
        self.assertEqual(totals["minhash-lsh"]["eligible_duplicate_recall"], 1.0)
        self.assertEqual(totals["rare-shingle"]["eligible_duplicate_recall"], 0.5)

    def test_exact_duplicates_survive_and_ineligible_paraphrase_is_separate(self):
        exact = self.cases["exact-copy"]["methods"]
        self.assertTrue(all(row["true_duplicate_proposals"] == 1 for row in exact.values()))
        paraphrase = self.cases["paraphrase"]
        self.assertEqual(paraphrase["ineligible_authored_pairs"],
                         [("paraphrase-0.md", "paraphrase-1.md")])
        self.assertTrue(all(row["eligible_duplicate_recall"] is None
                            for row in paraphrase["methods"].values()))

    def test_false_proposals_and_empty_denominator_are_not_conflated(self):
        for row in self.cases["different-entity"]["methods"].values():
            self.assertEqual(row["false_proposals"], 1)
            self.assertEqual(row["false_proposal_rate"], 1.0)
            self.assertIsNone(row["authored_recall"])
        rare = self.cases["en-common"]["methods"]["rare-shingle"]
        self.assertEqual(rare["proposals"], 0)
        self.assertIsNone(rare["false_proposal_rate"])
        self.assertEqual(rare["authored_recall"], 0.0)

    def test_same_threshold_and_guard_with_real_blocker(self):
        rows = self.cases["en-common"]["methods"]
        self.assertEqual(self.report["threshold"], benchmark.consolidation.DEFAULT_THRESHOLD)
        self.assertEqual(rows["exhaustive"]["blocked_pairs"], 2)
        self.assertEqual(rows["minhash-lsh"]["blocked_pairs"], 2)

    def test_documented_cli_has_deterministic_json_and_resolves_repo_path(self):
        script = Path(benchmark.__file__).resolve()
        command = [sys.executable, "-I", str(script)]
        outputs = [
            subprocess.check_output(command, cwd=folder)
            for folder in (script.parent, script.parent.parent)
        ]
        self.assertEqual(outputs[0], outputs[1])
        self.assertEqual(json.loads(outputs[0]), json.loads(json.dumps(self.report)))
