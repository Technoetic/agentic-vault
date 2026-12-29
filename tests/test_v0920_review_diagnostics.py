"""Synthetic, offline checks for the optional consolidation and source diagnostics."""
from __future__ import annotations

import contextlib
import hashlib
import io
import itertools
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "skills/agentic-vault/scripts"
sys.path.insert(0, str(SCRIPTS))
import vault_consolidation as consolidation
import vault_consolidation_review as review
import vault_impact as impact
import vault_review_plan as plans


KEYS = ("가온", "누리", "마루", "다솜")
VALUES = (10, 20, 30, 40)
BASE = tuple(zip(KEYS, VALUES))
HEADER = """# 모의 창고 주간 점검
자재 입출고 명세에 따라 각 구역의 기준 수량을 대조한다.
인수 담당자는 현장 확인이 끝난 뒤 대장에 점검 사실을 남긴다.
기초 수량은 전일 마감 기록에서 가져오며 현장 수량은 실사표에서 확인한다.
보관 위치는 창고별 표지판을 기준으로 식별한다.
재고 실사 대상 품목은 포장 상태와 라벨 정보를 함께 대조한다.
구역별 목록은 아래 표에 정리한다.
| 구역 | 기준 수량 |
| --- | ---: |
"""


def table(rows=BASE):
    return HEADER + "".join(f"| {name} | {value}개 |\n" for name, value in rows)


def bindings(**kw):
    pair = {"paths": ["a.md", "b.md"], "key_column": "구역", "quantity_column": "기준 수량",
            "keys": list(KEYS)}
    return {"schema_version": 1, "pairs": [{**pair, **kw}]}


def sample(b, a=None):
    return [{"path": "a.md", "text": table() if a is None else a}, {"path": "b.md", "text": b}]


def checked(b, a=None, **kwargs):
    return consolidation.propose(sample(b, a), bindings=bindings(), **kwargs)


class BindingTests(unittest.TestCase):
    def test_every_reassignment_and_reordering(self):
        for changed, cases in ((True, itertools.permutations(VALUES)), (False, itertools.permutations(BASE))):
            total = 0
            for case in cases:
                if case == (VALUES if changed else BASE):
                    continue
                text = table(zip(KEYS, case) if changed else case)
                self.assertEqual(len(consolidation.propose(sample(text))["proposals"]), 1)
                report = checked(text)
                review_row = report["binding_review"]["pairs"][0]
                self.assertEqual(len(report["proposals"]), int(not changed))
                self.assertEqual(len(report["blocked_pairs"]), int(changed))
                self.assertEqual(review_row["status"], "needs_review" if changed else "complete")
                if changed:
                    self.assertEqual(report["blocked_pairs"][0]["risk_flags"], ["binding_needs_review"])
                    altered = [r["index"] for r in review_row["rows"] if r["changes"] == ["quantity_changed"]]
                    self.assertEqual(altered, [i for i, v in enumerate(case) if v != VALUES[i]])
                total += 1
            self.assertEqual(total, 23)

    def test_format_only_and_quantity_control(self):
        report = checked(table().replace("10개", "10 개"))
        self.assertEqual(len(report["proposals"]), 1)
        result = report["binding_review"]["pairs"][0]
        self.assertTrue(result["rows"][0]["spacing_only"])
        self.assertEqual(result["status"], "complete")
        changed = checked(table().replace("10개", "11개"))
        self.assertEqual(changed["blocked_pairs"][0]["risk_flags"],
                         ["numbers_differ", "binding_needs_review"])

    def test_units_dates_named_columns_and_exact_key(self):
        a = "| ID | qty | day |\n| --- | --- | --- |\n| A | 30kg | 01 |\n| AA | 30kg | 02 |"
        b = a.replace("30kg | 01", "30g | 02").replace("30kg | 02", "30kg | 01")
        spec = bindings(key_column="ID", quantity_column="qty", keys=["A", "AA"])
        report = consolidation.propose(sample(b, a), bindings=spec)
        rows = report["binding_review"]["pairs"][0]["rows"]
        self.assertEqual(rows[0]["changes"], ["unit_changed", "context_changed"])
        self.assertEqual(rows[1]["changes"], ["context_changed"])
        self.assertNotIn("30kg", json.dumps(report["binding_review"]))

    def test_malformed_and_ambiguous_rows_in_either_note(self):
        cases = [(table(BASE[:-1]), "missing_key"),
                 (table(BASE + BASE[:1]), "duplicate_key"),
                 (table().replace("10개", "1 0개"), "unsupported_quantity"),
                 (table().replace("가온", ""), "missing_key"),
                 (table().replace("| --- |", "| - |"), "invalid_table"),
                 (table().replace("| 구역 |", "| 구역 | 구역 |"), "invalid_table"),
                 (table().replace("기준 수량", "total"), "missing_table"),
                 (table() + "\n" + table(), "ambiguous_table"),
                 ("~~~\n" + table() + "~~~\n", "unsupported_table")]
        for text, reason in cases:
            for a, b in ((text, table()), (table(), text)):
                report = checked(a, b)
                self.assertFalse(report["proposals"])
                self.assertIn(reason, report["binding_review"]["pairs"][0]["reasons"])

    def test_named_table_width_cannot_hide_a_second_table(self):
        def wide(width, names=("구역", "기준 수량")):
            def row(fields):
                return "| " + " | ".join(fields) + " |\n"

            extra = width - 2
            return (row([f"field-{i}" for i in range(extra)] + list(names))
                    + row(["---"] * width)
                    + "".join(row(["x"] * extra + [key, f"{value}개"])
                              for key, value in zip(KEYS, reversed(VALUES))))

        # Place both selectors at the far end, past the row parser's cap.
        for width in (32, 33, 128):
            other = wide(width)
            with self.subTest(width=width):
                lone = checked(other, other)["binding_review"]["pairs"][0]
                self.assertEqual(lone["status"], "complete" if width == 32 else "needs_review")
                for first, last in ((table(), other), (other, table())):
                    both = first + "\n" + last
                    result = checked(both, both)
                    self.assertFalse(result["proposals"])
                    self.assertEqual(result["binding_review"]["pairs"][0]["status"], "needs_review")
        unrelated = table() + "\n" + wide(33, ("보관 구역", "기준 수량 합계"))
        self.assertEqual(checked(unrelated, unrelated)["binding_review"]["pairs"][0]["status"],
                         "complete")
        no_edges = table() + "\n구역 | 기준 수량\n--- | ---\n가온 | 40개\n"
        self.assertEqual(checked(no_edges, no_edges)["binding_review"]["pairs"][0]["status"],
                         "needs_review")

    def test_selected_row_may_contain_both_column_names(self):
        source = ("| 구역 | 기준 수량 | 설명 |\n| --- | --- | --- |\n"
                  "| 구역 | 10개 | 기준 수량 |\n| 가온 | 20개 | 일반 |\n")
        opts = bindings(keys=["구역"])
        for candidate, expected in ((source, []),
                                    (source.replace("10개", "20개"), ["quantity_changed"]),
                                    (source.replace("수량 |\n| 가온", "수량 확인 |\n| 가온"), ["context_changed"])):
            result = consolidation.propose(sample(candidate, source), bindings=opts)
            pair = result["binding_review"]["pairs"][0]
            self.assertEqual(pair["status"], "needs_review" if expected else "complete")
            self.assertEqual(pair["rows"][0]["changes"], expected)

    def test_bindings_are_explicit_and_never_clear_existing_blocks(self):
        text = table().replace("10개", "11개")
        scoped = bindings(keys=["마루"])
        report = consolidation.propose(sample(text), bindings=scoped)
        self.assertEqual(report["blocked_pairs"][0]["risk_flags"], ["numbers_differ"])
        self.assertEqual(report["binding_review"]["pairs"][0]["status"], "complete")
        default = consolidation.propose(sample(text))
        self.assertEqual(default, consolidation.propose(sample(text), bindings=None, candidate_graph=False))
        self.assertNotIn("binding_review", default)
        self.assertNotIn("candidate_graph", default)
        self.assertNotEqual(default["proposal_sha256"], report["proposal_sha256"])
        expected = report.pop("proposal_sha256")
        self.assertEqual(hashlib.sha256(consolidation._canonical(report)).hexdigest(), expected)

    def test_max_keys_and_reordered_columns(self):
        keys = [str(i) for i in range(64)]
        first = "| key | count |\n| --- | --- |\n" + "".join(f"| {k} | {k}.50 kg |\n" for k in keys)
        last = "| count | key |\n| --- | --- |\n" + "".join(f"| {k}.50kg | {k} |\n" for k in reversed(keys))
        spec = bindings(keys=keys, key_column="key", quantity_column="count")
        result = consolidation.propose(sample(last, first), bindings=spec)["binding_review"]["pairs"][0]
        self.assertEqual(result["status"], "complete")
        self.assertEqual(len(result["rows"]), 64)
        self.assertTrue(all(row["spacing_only"] for row in result["rows"]))

    def test_invalid_selectors_fail_closed(self):
        duplicates = bindings()
        duplicates["pairs"] *= 2
        for bad in [duplicates, {}, [], bindings(keys=[]), bindings(keys=["A", "A"]),
                    bindings(keys=["가", "\u1100\u1161"]), bindings(keys=["A\nB"]),
                    bindings(keys=[str(i) for i in range(65)]),
                    bindings(paths=["x.md", "a.md"]), bindings(paths=["b.md", "b.md"]),
                    bindings(key_column="기준 수량"), bindings(extra=True),
                    dict(bindings(), schema_version=True)]:
            with self.assertRaisesRegex(consolidation.ConsolidationError, "^invalid_bindings$"):
                consolidation.propose(sample(table()), bindings=bad)

    def test_only_named_pair_is_blocked_and_graph_shows_why(self):
        notes = sample(table(zip(KEYS, reversed(VALUES))))
        notes.append({"path": "c.md", "text": table()})
        result = consolidation.propose(notes, bindings=bindings(), candidate_graph=True,
                                       blocking="minhash-lsh")
        self.assertEqual(result["candidate_graph"]["chains"], [
            {"via": "c.md", "ends": ["a.md", "b.md"], "comparison": "blocked"}])


def chain():
    def words(prefix, n):
        return [prefix + chr(97 + i) for i in range(n)]
    middle = words("center", 22)
    left, right = words("left", 4), words("right", 4)
    return [{"path": k + ".md", "text": " ".join(tokens)} for k, tokens in zip(
        "ABC", (left + middle, left + middle + right, middle + right))]


class GraphTests(unittest.TestCase):
    def test_open_chain_order_and_blocking(self):
        for mode, reason in (("rare-shingle", "not_compared"), ("minhash-lsh", "below_threshold")):
            for perm in itertools.permutations(chain()):
                report = consolidation.propose(list(perm), blocking=mode, candidate_graph=True)
                self.assertEqual(len(report["proposals"]), 2)
                self.assertEqual(report["candidate_graph"]["chains"], [
                    {"via": "B.md", "ends": ["A.md", "C.md"], "comparison": reason}])
                self.assertFalse(report["candidate_graph"]["input_truncated"])

    def test_no_false_warning_for_complete_triangle(self):
        notes = [{"path": k, "text": "identical note"} for k in "abc"]
        out = consolidation.propose(notes, candidate_graph=True)
        self.assertEqual(len(out["proposals"]), 3)
        self.assertEqual(out["candidate_graph"]["chains"], [])
        with self.assertRaises(consolidation.ConsolidationError):
            consolidation.propose(notes, candidate_graph=1)
        with self.assertRaises(consolidation.ConsolidationError):
            consolidation.propose([notes[0]] * 2, candidate_graph=True)

    def test_reporting_caps_and_unscored_pair(self):
        with patch.object(consolidation, "MAX_PAIRS", 1):
            graph = consolidation.propose(chain(), candidate_graph=True)["candidate_graph"]
            self.assertTrue(graph["input_truncated"])
        edges = [{"pair": ["middle", str(n)]} for n in range(20)]
        indices = {key: i for i, key in enumerate(["middle"] + [str(n) for n in range(20)])}
        graph = review.candidate_graph(edges, indices, {}, incomplete=True)
        self.assertEqual(len(graph["chains"]), review.MAX_CHAINS)
        self.assertTrue(graph["chains_truncated"])
        self.assertTrue(all(c["comparison"] == "not_compared" for c in graph["chains"]))


class VaultTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.put("00-meta/vault-config.json", {"required_keys": ["title"], "enums": {},
                                              "deny_zones": ["private"]})
        self.put("a.md", table())
        self.put("b.md", table(zip(KEYS, reversed(VALUES))))
        self.inventory = impact.capture_inventory(self.root, {"schema_version": 1, "claims": [
            {"claim_id": "A", "note": "a.md", "sources": ["b.md"]}]})
        self.graph = {"schema_version": 1, "dependencies": [{"claim_id": "A", "depends_on": []}]}
        self.digest = self.inventory["claims"][0]["sources"][0]["sha256"]
        self.now = "2026-02-08T00:00:00Z"
        self.success = "2026-02-07T00:00:00Z"
        self.touch(0)

    def touch(self, offset):
        instant = int(plans._source_time(self.now).timestamp()) + offset * 3600
        os.utime(self.root / "b.md", (instant, instant))

    def put(self, name, data):
        path = self.root / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")

    def spec(self, **kw):
        item = {"path": "b.md", "source_at": "2026-02-01T09:00:00+09:00",
                "last_success_at": self.success, "last_attempt_at": self.success,
                "status": "ok", "sha256": self.digest}
        return {"schema_version": 1, "sources": [{**item, **kw}]}

    def plan(self, spec, **kw):
        return plans.plan_review(self.root, self.inventory, self.graph, reference_time=self.now,
                                 source_checks=spec, **kw)

    def test_copied_file_does_not_reset_observation(self):
        for offset in (-168, 0, 24):
            self.touch(offset)
            report = self.plan(self.spec(), include_freshness=True, since_days=1)
            self.assertEqual(report["status"], "current")
            local = next(f for f in report["freshness"]["layers"] if f["path"] == "b.md")
            self.assertEqual(local["age_hours"], max(-offset, 0))
            row = report["source_checks"]["sources"][0]
            self.assertEqual(row["source_age_hours"], 168)
            self.assertEqual(row["file_matches_last_success"], True)
            self.assertEqual(row["state"], "unknown" if offset > 0 else "matched_observation")
            self.assertEqual(row["reasons"], ["clock_skew"] if offset > 0 else [])
        self.assertNotIn("source_checks", self.plan(None))

    def test_failed_attempt_keeps_previous_success(self):
        for status in ("rate_limited", "failed", "timeout"):
            spec = self.spec(status=status, last_attempt_at=self.now)
            result = self.plan(spec)
            row = result["source_checks"]["sources"][0]
            self.assertEqual(row["last_success_at"], "2026-02-07T00:00:00+00:00")
            self.assertEqual(row["last_attempt_status"], status)
            self.assertEqual(row["state"], "unknown")
            self.assertEqual(row["reasons"], ["last_attempt_failed"])
            self.assertFalse(result["actions"])
        spec = self.spec(status="failed", last_success_at=None, source_at=None, sha256=None)
        row = self.plan(spec)["source_checks"]["sources"][0]
        self.assertIsNone(row["source_age_hours"])
        self.assertIsNone(row["last_success_at"])
        self.assertIsNone(row["file_matches_last_success"])

    def test_changed_missing_and_unbound_observations(self):
        future = self.spec(source_at="2026-03-01T00:00:00Z")
        obs = self.plan(future)["source_checks"]["sources"][0]
        self.assertIn("clock_skew", obs["reasons"])
        self.assertIsNone(obs["source_age_hours"])
        unbound = self.plan(self.spec(sha256=None))["source_checks"]["sources"][0]
        self.assertEqual(unbound["reasons"], ["unbound"])
        self.put("b.md", "other data")
        self.touch(-1)
        result = self.plan(self.spec())
        self.assertEqual(result["status"], "review_required")
        self.assertEqual(result["source_checks"]["sources"][0]["reasons"], ["file_changed"])
        (self.root / "b.md").unlink()
        missing = self.plan(self.spec())["source_checks"]["sources"][0]
        self.assertEqual(missing["reasons"], ["file_unavailable"])
        self.assertIsNone(missing["file_mtime_utc"])

    def test_unknown_inventory_paths_are_not_read(self):
        self.put("c.md", "unreported")
        self.inventory = impact.capture_inventory(self.root, {"schema_version": 1, "claims": [
            {"claim_id": "A", "note": "a.md", "sources": ["b.md", "c.md"]}]})
        self.assertEqual(self.plan(self.spec())["source_checks"]["unreported"], ["c.md"])
        bad = self.spec(path="private/other.md")
        result = self.plan(bad)
        self.assertEqual(result["status"], "unavailable")
        self.assertNotIn("private", json.dumps(result))

    def test_invalid_time_and_shape(self):
        duplicate = self.spec()
        duplicate["sources"] *= 2
        for spec in [duplicate, {}, dict(self.spec(), schema_version=True), self.spec(extra=True),
                     self.spec(path="a.md"), self.spec(status=True), self.spec(status="pending"),
                     self.spec(last_attempt_at=self.now), self.spec(sha256="bad"),
                     self.spec(last_success_at=None), self.spec(last_success_at=self.now, status="failed"),
                     self.spec(source_at="2026-01-01T00:00:00"), self.spec(source_at="invalid"),
                     self.spec(source_at="2026-01-01T00:00:00+00:67"),
                     self.spec(source_at="2026-01-01T00:00:00-00:00")]:
            self.assertEqual(self.plan(spec)["status"], "unavailable", spec)

    def test_mutation_of_caller_metadata_is_rejected(self):
        spec = self.spec()
        original = plans.check_inventory

        def mutate(*args):
            spec["sources"][0]["status"] = "failed"
            return original(*args)

        with patch.object(plans, "check_inventory", mutate):
            self.assertEqual(self.plan(spec)["status"], "unavailable")

    def cli(self, func, argv, code):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(func([*argv, "--vault", str(self.root)]), code)
        return json.loads(out.getvalue())

    def test_cli_both_options_and_no_writes(self):
        self.put("bindings.json", bindings())
        self.put("inv.json", self.inventory)
        self.put("graph.json", self.graph)
        self.put("checks.json", self.spec(status="rate_limited"))

        def capture():
            return {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}

        before = capture()
        c = self.cli(consolidation.main, ["propose", "--bindings", "bindings.json",
                                          "--candidate-graph"], 0)
        self.assertEqual(len(c["blocked_pairs"]), 1)
        self.assertEqual(c["candidate_graph"]["chains"], [])
        self.assertEqual(c["binding_review"]["pairs"][0]["status"], "needs_review")
        digest = c.pop("proposal_sha256")
        self.assertEqual(digest, hashlib.sha256(consolidation._canonical(c)).hexdigest())
        p = self.cli(plans.main, ["--inventory", "inv.json", "--graph", "graph.json",
                                  "--source-checks", "checks.json", "--freshness"], 0)
        self.assertEqual(p["source_checks"]["sources"][0]["state"], "unknown")
        self.assertEqual(before, capture())

    def test_refuse_unsafe_duplicate_oversize_and_alias_inputs(self):
        self.put("inv.json", self.inventory)
        self.put("graph.json", self.graph)
        self.put("dup.json", '{"x":0,"x":1}')
        self.put("nil.json", "null")
        self.put("long.json", " " * 65537)
        self.put("private/a.json", bindings())
        for name in ("private/a.json", "../a.json", "a.md", "long.json", "dup.json", "nil.json"):
            c = self.cli(consolidation.main, ["propose", "--bindings", name], 2)
            self.assertNotIn(name, json.dumps(c))
            p = self.cli(plans.main, ["--inventory", "inv.json", "--graph", "graph.json",
                                      "--source-checks", name], 2)
            self.assertNotIn(name, json.dumps(p))
        for extra in (["--source-checks", "graph.json"], ["--source-checks", "inv.json"] * 2):
            self.cli(plans.main, ["--inventory", "inv.json", "--graph", "graph.json", *extra], 2)
        self.cli(consolidation.main, ["propose", "--candidate-graph", "--candidate-graph"], 2)

    def test_existing_cli_prefixes_and_sanitization(self):
        before = self.cli(consolidation.main, ["propose", "--b", "rare-shingle", "--t=.8"], 0)
        self.assertEqual(before, self.cli(consolidation.main, ["propose"], 0))
        self.put("bindings.json", bindings())
        self.put("b.md", table().replace("가온", "가\u200b온"))
        malformed = self.cli(consolidation.main, ["propose", "--bindings=bindings.json"], 0)
        self.assertEqual(malformed["binding_review"]["pairs"][0]["reasons"], ["invalid_table"])
        self.put("b.md", table().replace("가온", "가\u202e온"))
        result = self.cli(consolidation.main, ["propose", "--bindings=bindings.json"], 0)
        self.assertFalse(result["proposals"])
        self.assertEqual(result["binding_review"]["pairs"][0]["reasons"], ["sanitized_note"])

    def test_source_checks_alongside_recheck(self):
        extra = {"version": 1, "coverage": {
            "version": 1, "task": "T-1", "requirements": ["REQ-1"],
            "acceptance": [{"id": "AC-1", "requirements": ["REQ-1"], "checks": ["C-1"]}],
            "required_checks": ["C-1"]}, "mapping": {"A": ["AC-1"]}, "history": []}
        for name, data in [("inv", self.inventory), ("graph", self.graph), ("recheck", extra),
                           ("checks", self.spec(source_at="2026-02-01T00:00:00.1Z"))]:
            self.put(name + ".json", data)
        args = ["--inventory", "inv.json", "--graph", "graph.json", "--recheck", "recheck.json"]
        plain = self.cli(plans.main, args, 0)
        result = self.cli(plans.main, [*args, "--source-checks", "checks.json"], 0)
        self.assertEqual(result.pop("source_checks")["sources"][0]["source_at"],
                         "2026-02-01T00:00:00.100000+00:00")
        self.assertEqual(result, plain)

    def test_refuse_changed_binding_file(self):
        self.put("bindings.json", bindings())
        original = consolidation.propose_vault

        def changed(*args, **kwargs):
            result = original(*args, **kwargs)
            self.put("bindings.json", {})
            return result

        with patch.object(consolidation, "propose_vault", changed):
            self.cli(consolidation.main, ["propose", "--bindings", "bindings.json"], 2)


if __name__ == "__main__":
    unittest.main()
