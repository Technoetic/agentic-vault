"""Regression tests for synthetic prospective-memory comparison."""
import dataclasses
import json
import subprocess
import sys
import unittest
from pathlib import Path

from scripts import evaluate_prospective_memory as e

ROOT = Path(__file__).resolve().parents[1]


class ProspectiveMemoryTest(unittest.TestCase):
    def test_exact_replay(self):
        r = e.evaluate()
        self.assertEqual((r["cases"], r["events"]), (8, 23))
        aware = r["policies"]["condition_aware"]["summary"]
        base = r["policies"]["topic_only"]["summary"]
        self.assertEqual((aware["on_time"], aware["notices"], aware["false_notices"]), (4, 4, 0))
        self.assertEqual((base["on_time"], base["missed"]), (3, 1))
        self.assertTrue(all(base[k] > 0 for k in ("early","late","duplicate","wrong_target",
                                                 "already_resolved","after_cancellation")))
        self.assertTrue(all(aware[k] == 0 for k in e.ERRORS))

    def test_no_future_leak_and_no_label_leak(self):
        for case in e.fixtures():
            expected = e.condition_aware(case)
            for n in range(len(case.events) + 1):
                partial = dataclasses.replace(case, events=case.events[:n], truth=())
                self.assertEqual(e.condition_aware(partial), expected[:n])

    def test_evidence_mismatch_and_duplicate(self):
        first, wrong, resolved, cancelled, tick, late, boundary, missing = e.fixtures()
        for case, notices in ((first, (False,False,True,False)),
                              (wrong, (False,False,False,True)),
                              (resolved, (False,False,False)),
                              (cancelled, (False,False)),
                              (tick, (False,True,False)),
                              (late, (False,False)),
                              (boundary, (False,True)),
                              (missing, (False,False,False))):
            self.assertEqual(e.condition_aware(case), notices, case.name)

    def test_empty_denominators_and_invalid_order(self):
        for mode in e.evaluate(())["policies"].values():
            self.assertIsNone(mode["summary"]["false_notice_rate"])
            self.assertIsNone(mode["summary"]["on_time_recall"])
        case = e.fixtures()[0]
        with self.assertRaises(ValueError):
            e.evaluate([dataclasses.replace(case, events=case.events[::-1])])

    def test_real_cli_deterministic(self):
        command = [sys.executable, str(ROOT / "scripts/evaluate_prospective_memory.py")]
        first = subprocess.check_output(command, cwd=ROOT)
        self.assertEqual(first, subprocess.check_output(command, cwd=ROOT))
        self.assertEqual(json.loads(first), e.evaluate())
