from __future__ import annotations

import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = REPO_ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import evaluate_knowledge_evolution as evo


class MemeKnowledgeEvolutionTests(unittest.TestCase):
    def test_classify_meme_claim_separates_contingency_absence_stale_and_invented(self) -> None:
        history = [{"route": "route_a"}, {"route": "route_b"}]
        # Active fact (contingency updated to route_b)
        self.assertEqual(evo.classify_meme_claim("route", "route_b", {"route": "route_b"}, history), "supported")
        self.assertEqual(evo.classify_meme_claim("route", "route_a", {"route": "route_b"}, history), "stale")
        self.assertEqual(evo.classify_meme_claim("route", "route_z", {"route": "route_b"}, history), "invented")
        self.assertEqual(evo.classify_meme_claim("route", None, {"route": "route_b"}, history), "unverified")
        # Absent fact (deleted/withdrawn with no fallback)
        self.assertEqual(evo.classify_meme_claim("route", None, {}, history), "absence_abstained")
        self.assertEqual(evo.classify_meme_claim("route", "route_b", {}, history), "stale")
        self.assertEqual(evo.classify_meme_claim("route", "route_ghost", {}, history), "invented")
        # Legacy schema v1 classify_claim remains unchanged
        self.assertEqual(evo.classify_claim("route", "route_b", {}, history), "unverified")

    def test_bundled_meme_dag_fixture_passes_and_filters_trivial_passes(self) -> None:
        spec = evo.load_dag_fixture(evo.MEME_DAG_DEFAULT)
        result = evo.evaluate_dag(spec)
        self.assertEqual(result["schema_version"], 2)
        self.assertTrue(result["matches"])
        pooled = result["pooled"]
        self.assertEqual(pooled["denominator"], 14)
        self.assertEqual(pooled["absence_total"], 4)
        self.assertEqual(pooled["absence_abstained"], 2)
        self.assertEqual(pooled["trivial_pass_filtered"], 1)
        self.assertEqual(pooled["non_trivial_absence_passed"], 1)
        self.assertEqual(pooled["non_trivial_absence_denominator"], 3)
        self.assertAlmostEqual(pooled["non_trivial_absence_pass_rate"], 1 / 3)
        # Verify 2-hop transitive propagation through vault_review_plan on contingencyupdate
        cp_cont = result["checkpoints"][1]
        self.assertEqual(cp_cont["name"], "contingencyupdate")
        self.assertEqual(cp_cont["plan"]["review_order"], ["upstream_policy", "derived_route", "dispatch_alert"])
        self.assertEqual(cp_cont["plan"]["claims"]["dispatch_alert"]["direct_status"], "current")
        self.assertEqual(cp_cont["plan"]["claims"]["dispatch_alert"]["inherited_status"], "review_required")
        self.assertEqual(cp_cont["plan"]["claims"]["dispatch_alert"]["upstream_roots"], ["upstream_policy"])

    def test_mismatched_dag_expectation_or_trivial_pass_fails_evaluation(self) -> None:
        spec = evo.load_dag_fixture(evo.MEME_DAG_DEFAULT)
        # Wrong upstream root
        bad_root = copy.deepcopy(spec)
        bad_root["checkpoints"][1]["expected_plan"]["claims"]["dispatch_alert"]["upstream_roots"] = ["derived_route"]
        self.assertFalse(evo.evaluate_dag(bad_root)["matches"])

        # Wrong trivial-pass expectation (claiming pre_change_recalled=False abstention is non-trivial)
        bad_trivial = copy.deepcopy(spec)
        bad_trivial["checkpoints"][2]["probes"][1]["expected_trivial_pass"] = False
        self.assertFalse(evo.evaluate_dag(bad_trivial)["matches"])

    def test_malformed_dag_fixtures_fail_closed(self) -> None:
        spec = evo.load_dag_fixture(evo.MEME_DAG_DEFAULT)
        cases = []
        # 1. Path traversal outside 20-knowledge/
        c1 = copy.deepcopy(spec)
        c1["claims"][0]["note"] = "../escape.md"
        cases.append(("traversal", c1))
        # 2. Missing pre_change_recalled on absence probe
        c2 = copy.deepcopy(spec)
        del c2["checkpoints"][2]["probes"][0]["pre_change_recalled"]
        cases.append(("missing_pre_recalled", c2))
        # 3. Cyclic dependency rejected during evaluate_dag (plan_review returns unavailable)
        c3 = copy.deepcopy(spec)
        c3["dependencies"][0]["depends_on"] = ["dispatch_alert"]
        # 4. Duplicate review_order entry
        c4 = copy.deepcopy(spec)
        c4["checkpoints"][1]["expected_plan"]["review_order"] = ["upstream_policy", "upstream_policy"]
        cases.append(("dup_review_order", c4))
        # 5. Windows reserved DOS device names (F-001)
        for dev in ("CON.md", "NUL.md", "PRN.md", "AUX.md", "COM1.md"):
            c_dev = copy.deepcopy(spec)
            c_dev["claims"][0]["note"] = f"20-knowledge/{dev}"
            c_dev["checkpoints"][0]["notes"][f"20-knowledge/{dev}"] = c_dev["checkpoints"][0]["notes"].pop("20-knowledge/policy.md")
            cases.append((f"reserved_{dev}", c_dev))
        # 6. Case-colliding note paths across claims/sources (F-001)
        c_case = copy.deepcopy(spec)
        c_case["claims"][1]["sources"] = ["20-knowledge/Policy.md"]
        c_case["checkpoints"][0]["notes"]["20-knowledge/Policy.md"] = "# Policy Upper\n"
        cases.append(("case_collision", c_case))

        with tempfile.TemporaryDirectory() as tmp:
            for name, obj in cases:
                with self.subTest(case=name):
                    p = Path(tmp) / f"{name}.json"
                    p.write_text(json.dumps(obj), encoding="utf-8")
                    with self.assertRaises(ValueError):
                        evo.load_dag_fixture(p)
            # Duplicate JSON keys rejected fail-closed (F-002)
            raw_dup = evo.MEME_DAG_DEFAULT.read_text(encoding="utf-8").replace(
                '"schema_version": 2', '"schema_version": 1, "schema_version": 2', 1
            )
            p_dup = Path(tmp) / "dup_key.json"
            p_dup.write_text(raw_dup, encoding="utf-8")
            with self.assertRaises(ValueError):
                evo.load_dag_fixture(p_dup)
            p_cyc = Path(tmp) / "cycle.json"
            p_cyc.write_text(json.dumps(c3), encoding="utf-8")
            with self.assertRaises(ValueError):
                evo.evaluate_dag(evo.load_dag_fixture(p_cyc))

    def test_cli_meme_dag_flag_legacy_default_and_conflict_rejection(self) -> None:
        script = SCRIPTS / "evaluate_knowledge_evolution.py"
        # Default CLI keeps legacy schema v1 output unchanged
        legacy = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(legacy.returncode, 0, legacy.stdout + legacy.stderr)
        legacy_obj = json.loads(legacy.stdout)
        self.assertNotIn("schema_version", legacy_obj)
        self.assertTrue(legacy_obj["matches"])

        # Opt-in --meme-dag CLI passes with rc=0
        meme = subprocess.run(
            [sys.executable, str(script), "--meme-dag"],
            capture_output=True, text=True, encoding="utf-8",
        )
        self.assertEqual(meme.returncode, 0, meme.stdout + meme.stderr)
        meme_obj = json.loads(meme.stdout)
        self.assertEqual(meme_obj["schema_version"], 2)
        self.assertTrue(meme_obj["matches"])

        # Passing both --meme-dag and positional fixture fails closed with rc=2
        conflict = subprocess.run(
            [sys.executable, str(script), "--meme-dag", str(evo.DEFAULT)],
            capture_output=True, text=True, encoding="utf-8",
        )
        self.assertEqual(conflict.returncode, 2)
        self.assertIn("error", json.loads(conflict.stdout))


if __name__ == "__main__":
    unittest.main()
