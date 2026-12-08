"""Regression tests for the v0.70.0 additive keys of the ontology evidence summary.

Both additions appear only with the existing opt-in ``--evidence-tiers``: source
path counts in ``evidence_summary`` and the end of the replacement chain in each
``obsolete_records`` entry. They are left out when the report would not fit its
size bound with them. The pinned SHA-256 values were computed by running the
published v0.69.0 scripts on the fixture bytes written below.
"""
from __future__ import annotations

import contextlib
import copy
import hashlib
import importlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = REPO_ROOT / "skills" / "agentic-vault" / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
if str(REPO_ROOT) not in sys.path:
    sys.path.append(str(REPO_ROOT))

import vault_evidence  # noqa: E402
import vault_lifecycle  # noqa: E402
import vault_ontology  # noqa: E402
import vault_ontology_cli  # noqa: E402
import vault_ontology_query  # noqa: E402


CONFIG = {"required_keys": ["title"], "enums": {}, "deny_zones": ["10-inbox/_processed"]}
NOTES = {
    "20-knowledge/terms.md": b"Alpha line.\nBeta line.\n",
    "20-knowledge/other.md": b"Gamma line.\n",
    "20-knowledge/repeat.md": b"Same text.\nSame text.\n",
}
ALPHA = {"path": "20-knowledge/terms.md", "line": 1, "quote": "Alpha line."}
BETA = {"path": "20-knowledge/terms.md", "line": 2, "quote": "Beta line."}
GAMMA = {"path": "20-knowledge/other.md", "line": 1, "quote": "Gamma line."}
REPEAT_1 = {"path": "20-knowledge/repeat.md", "line": 1, "quote": "Same text."}
REPEAT_2 = {"path": "20-knowledge/repeat.md", "line": 2, "quote": "Same text."}
TERMS_SHA256 = hashlib.sha256(NOTES["20-knowledge/terms.md"]).hexdigest()

REPORT_KEYS_V0690 = {"type", "schema_version", "authority", "registry_sha256",
                     "status", "context", "matches", "gaps"}
SUMMARY_KEYS_V0690 = {"tier_histogram", "n_direct", "n_transitive", "counts_include",
                      "obsolete_checked", "obsolete_records"}
SUMMARY_KEYS_ADDED = {"source_path_counts", "same_path_multi_quote", "exact_duplicate_sources"}
ENTRY_KEYS_V0690 = {"id", "predicate", "replaced_by", "link_id"}
ENTRY_KEYS_ADDED = {"final_id", "hops", "cycle", "chain_status"}
CHAIN_STATUSES = {"resolved", "cycle", "ambiguous", "unresolved", "capped"}

# The records of the v0.69.0 regression fixture (OntologyEpistemicHardeningTests),
# written here as fixed bytes so that the reports can be pinned on every platform.
PUBLISHED_DECLARATION = {
    "schema_version": 1, "ontology_id": "demo", "version": "1",
    "types": ["org", "loc"],
    "entities": [
        {"id": "factory_old", "type": "org", "label": "Old Factory", "aliases": ["PlantOld"],
         "review": "reviewed", "sources": [ALPHA]},
        {"id": "factory_new", "type": "org", "label": "New Factory", "aliases": ["PlantNew"],
         "review": "reviewed", "sources": [ALPHA, BETA]},
        {"id": "secret_draft", "type": "loc", "label": "HiddenDraft", "aliases": ["DraftLoc"],
         "review": "candidate", "sources": [BETA]},
    ],
    "relations": [
        {"id": "replaced_by", "label": "Replaced By", "domain": "org", "range": "org",
         "review": "reviewed", "sources": [ALPHA]},
    ],
    "links": [
        {"id": "old_to_new", "subject": "factory_old", "predicate": "replaced_by",
         "object": "factory_new", "review": "reviewed", "sources": [BETA]},
    ],
    "metrics": [
        {"id": "good_output", "label": "Good Output", "aliases": ["Yield"],
         "definition": "Accepted pieces", "unit": "pcs", "grain": "day",
         "population": "factory_new", "aggregation": "sum", "review": "reviewed",
         "sources": [ALPHA]},
    ],
}
PUBLISHED_PLAN = {
    "schema_version": 1, "entities": ["factory_old"],
    "relations": [{"subject": "factory_old", "predicate": "replaced_by", "object": "factory_new"}],
    "metrics": [{"id": "good_output", "slots": {
        "unit": "pcs", "grain": "day", "population": "factory_new", "aggregation": "sum",
        "period": {"start": "2026-01-01", "end": "2026-02-01"}}}],
}
REGISTRY = ("--registry", "00-meta/reg.json")
# operation: (arguments, exit code, SHA-256 of the v0.69.0 stdout,
#             SHA-256 of the v0.69.0 stdout with --evidence-tiers)
PUBLISHED_OUTPUT = {
    "check": (("check", *REGISTRY), 0,
              "5054f5735b47451e4ee0907e9b428a6b6aab9a4f6383d4aec40c0d7c16f52641",
              "29bac044e0ab0af5be4eb065b89e7aa154f8cdf37854a7ff6091abee0c8e5f90"),
    "search": (("search-terms", *REGISTRY, "--text", "PlantNew"), 0,
               "70e77634706c8da4a386a7b09005ed07f97645d0ffc7a9812a259cec2e20979e",
               "36df29e97c4a7a405c1ca412581b8e421662ab7d1b105772d59f8fe18b41652a"),
    "search_miss": (("search-terms", *REGISTRY, "--text", "HiddenDraft"), 1,
                    "abad6f995746d898153fe9d7e104904d1750bee14a955542c13e90774db39711",
                    "a31c6d1e2bd06dccff62fcc810de581611f12ddd2856a23b310c01155e378aec"),
    "get_link": (("get-term", *REGISTRY, "--id", "old_to_new"), 0,
                 "3a35ad105344915628b1f317f83f72fa884fd02151728247752f32fd3956fb75",
                 "c85575045951de6a3428b2487b61ee0813f904dd2f378d36b0347da378974c44"),
    "get_candidate": (("get-term", *REGISTRY, "--id", "secret_draft"), 1,
                      "67d26858f17f5b0cc413f91842c6360dd021a54b8032f28a5476e10a5614c17f",
                      "441f2cec78dc24f5363c6fece68e09a4341009faf5eaf94d9d9262cbcb1bfd74"),
    "get_missing": (("get-term", *REGISTRY, "--id", "absent"), 1,
                    "abad6f995746d898153fe9d7e104904d1750bee14a955542c13e90774db39711",
                    "92a9ea1b50463f239c442de081472b8ed95a053bc922f47d277e332b41ef5baa"),
    "answerable": (("check-answerable", *REGISTRY, "--input", "00-meta/plan.json"), 0,
                   "45bb87b21272cd4bc0dd44b27cc7bf168c5da3bab42efe5b25e9c1ce668542fa",
                   "04ccd80d9208f6061f6fa36f518966e7be0dda2fab909455270bc7d215dc141d"),
    # The other v0.69.0 opt-in flag, alone and together with --evidence-tiers.
    "search_near": (("search-terms", *REGISTRY, "--text", "New Factry", "--miss-diagnostics"), 1,
                    "063ed56a4f5f484ae9656a24e4d7b61cd2f5737441c97d25c8ca3e5046f22048",
                    "648a5819a9ee50731df19dfe2753868720f8a7197f537ae4e570e52b8a059a98"),
    "get_near": (("get-term", *REGISTRY, "--id", "factory_nev", "--miss-diagnostics"), 1,
                 "85a771b8cabcae492f7587d54f0c73e0220213c240bd4257bbe13cd000a2ef5e",
                 "a82b78622b788b5428f9a589bc8ac80b9aed6be551359e3ea8a1314a933756bc"),
}
# The v0.69.0 evidence_summary of ``get-term --id old_to_new --evidence-tiers`` and of
# ``check --evidence-tiers`` for those records.
PUBLISHED_LINK_SUMMARY = {
    "tier_histogram": {"reviewed_multi_source": 1, "reviewed_single_source": 3, "candidate_unreviewed": 0},
    "n_direct": 1, "n_transitive": 4, "counts_include": "direct_and_transitive_dependencies",
    "obsolete_checked": True,
    "obsolete_records": [{"id": "factory_old", "predicate": "replaced_by",
                          "replaced_by": "factory_new", "link_id": "old_to_new"}],
}
PUBLISHED_REGISTRY_SUMMARY = {
    "tier_histogram": {"reviewed_multi_source": 1, "reviewed_single_source": 4, "candidate_unreviewed": 1},
    "n_direct": 6, "n_transitive": 6, "counts_include": "whole_registry_records",
    "obsolete_checked": True,
    "obsolete_records": [{"id": "factory_old", "predicate": "replaced_by",
                          "replaced_by": "factory_new", "link_id": "old_to_new"}],
}
# SHA-256 of the v0.69.0 stdout of ``check --evidence-tiers`` for ``_all_shapes()``.
PUBLISHED_SHAPES_SHA256 = "ef7a27dbbfbb24d9fedfd5ad3375af890fa68e22064b2e7b04dc9d8e6d6d3604"
# ``check-answerable --evidence-tiers`` for ``_near_bound(padding)``:
# padding -> (v0.69.0 exit code, SHA-256 of the v0.69.0 stdout). With padding 0
# the added keys fit the 64 KiB report bound, with 80 only the v0.69.0 report
# fits, and with 180 the v0.69.0 report does not fit either.
PUBLISHED_NEAR_BOUND = {
    0: (0, "d3054a22e7d9aa2f1a29a736fb4a509dcfdf5e4fca7173a76d547947e8f64f86"),
    80: (0, "52c98827c547d9898b2cbbd72bcc3d2381f4d79cea799d4760fb549959dd9d5f"),
    180: (2, "2ddafdf03d34dfcd5a12561b50a0b25d7bcde337da22ce447a1d0bd49f0a9529"),
}


def _report_keys(arguments: tuple) -> set:
    return REPORT_KEYS_V0690 | ({"miss_diagnostics"} if "--miss-diagnostics" in arguments else set())


def _canonical(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")


def _entity(ident: str, *sources: dict, review: str = "reviewed", label: str | None = None) -> dict:
    return {"id": ident, "type": "org", "label": label or ident, "aliases": [],
            "review": review, "sources": [dict(source) for source in (sources or (ALPHA,))]}


def _relation(ident: str = "replaced_by", review: str = "reviewed") -> dict:
    return {"id": ident, "label": ident, "domain": "org", "range": "org",
            "review": review, "sources": [dict(ALPHA)]}


def _link(subject: str, target: str, *, predicate: str = "replaced_by", review: str = "reviewed",
          ident: str | None = None) -> dict:
    return {"id": ident or f"{subject}_to_{target}", "subject": subject, "predicate": predicate,
            "object": target, "review": review, "sources": [dict(BETA)]}


def _declaration(*shapes: tuple[list, list], relations: list | None = None) -> dict:
    """One registry declaration from (entities, links) shapes whose ids do not overlap."""
    return {
        "schema_version": 1, "ontology_id": "demo", "version": "1", "types": ["org"],
        "entities": [record for entities, _links in shapes for record in entities],
        "relations": [_relation()] if relations is None else relations,
        "links": [record for _entities, links in shapes for record in links],
        "metrics": [],
    }


def _line(prefix: str, count: int) -> tuple[list, list]:
    """``count`` records ``<prefix>_00 ...`` where each one is replaced by the next."""
    names = [f"{prefix}_{index:02d}" for index in range(count)]
    return ([_entity(name) for name in names],
            [_link(old, new) for old, new in zip(names, names[1:])])


def _one() -> tuple[list, list]:
    return [_entity("one_a"), _entity("one_b")], [_link("one_a", "one_b")]


def _three() -> tuple[list, list]:
    names = ["three_a", "three_b", "three_c", "three_d"]
    return [_entity(name) for name in names], [_link(old, new) for old, new in zip(names, names[1:])]


def _loop(with_self: bool = True) -> tuple[list, list]:
    """loop_a and loop_b replace each other, loop_t leads into them, loop_self names itself."""
    entities = [_entity("loop_a"), _entity("loop_b"), _entity("loop_t")]
    links = [_link("loop_a", "loop_b"), _link("loop_b", "loop_a"), _link("loop_t", "loop_a")]
    if with_self:
        entities.append(_entity("loop_self"))
        links.append(_link("loop_self", "loop_self"))
    return entities, links


def _fork() -> tuple[list, list]:
    return ([_entity("fork_a"), _entity("fork_b"), _entity("fork_c"), _entity("fork_z")],
            [_link("fork_a", "fork_b"), _link("fork_a", "fork_c"), _link("fork_z", "fork_a")])


def _veil(review: str = "candidate") -> tuple[list, list]:
    """veil_a -> veil_b -> veil_draft -> veil_end; every link is reviewed, veil_draft may not be."""
    return ([_entity("veil_a"), _entity("veil_b"),
             _entity("veil_draft", review=review, label="Veil Draft"), _entity("veil_end")],
            [_link("veil_a", "veil_b"), _link("veil_b", "veil_draft", ident="veil_second"),
             _link("veil_draft", "veil_end", ident="veil_third")])


def _memo(with_draft_link: bool = True) -> tuple[list, list]:
    """memo_a -> memo_b is reviewed; memo_b -> memo_c exists only as an unreviewed (candidate) link."""
    links = [_link("memo_a", "memo_b")]
    if with_draft_link:
        links.append(_link("memo_b", "memo_c", review="candidate", ident="memo_draft_link"))
    return [_entity("memo_a"), _entity("memo_b"), _entity("memo_c")], links


def _sources() -> tuple[list, list]:
    return ([
        _entity("src_one_path", ALPHA, BETA),
        _entity("src_two_paths", ALPHA, GAMMA),
        _entity("src_twice", ALPHA, ALPHA),
        _entity("src_thrice", ALPHA, ALPHA, GAMMA),
        _entity("src_pinned_twice", ALPHA, {**ALPHA, "expected_sha256": TERMS_SHA256}),
        _entity("src_two_lines", REPEAT_1, REPEAT_2),
        _entity("src_single", ALPHA),
        _entity("src_draft", ALPHA, ALPHA, GAMMA, review="candidate", label="Source Draft"),
    ], [])


def _all_shapes() -> dict:
    return _declaration(_one(), _three(), _loop(), _fork(), _veil(), _memo(), _sources())


def _near_bound(padding: int) -> tuple[dict, dict]:
    """A 128-record registry and a plan that selects all of it.

    ``padding`` lengthens every entity label, which moves the size of the
    preflight report toward the 64 KiB report bound without changing any id.
    """
    names = [f"b{index:02d}" for index in range(64)]
    links = [_link(old, new) for old, new in zip(names[0::2], names[1::2])]
    metrics = [{"id": f"bm{index:02d}", "label": f"Metric {index}", "aliases": [],
                "definition": "Counted pieces", "unit": "pcs", "grain": "day", "population": "all",
                "aggregation": "sum", "review": "reviewed", "sources": [dict(ALPHA)]}
               for index in range(31)]
    declaration = _declaration(([_entity(name, label="n" * (padding + 1)) for name in names], links))
    declaration["metrics"] = metrics
    plan = {
        "schema_version": 1, "entities": [],
        "relations": [{"subject": link["subject"], "predicate": "replaced_by", "object": link["object"]}
                      for link in links],
        "metrics": [{"id": metric["id"], "slots": {
            "unit": "pcs", "grain": "day", "population": "all", "aggregation": "sum",
            "period": {"start": "2026-01-01", "end": "2026-02-01"}}} for metric in metrics],
    }
    return declaration, plan


def _published_summary(registry: dict, direct_ids: set, closure_ids: set, counts_include: str) -> dict:
    """The v0.69.0 evidence summary, restated as the reference for the keys that must not change."""
    records = {record["id"]: record
               for name in ("entities", "relations", "links", "metrics") for record in registry[name]}

    def reviewed(term_id: str) -> bool:
        return term_id in records and records[term_id]["review"] == "reviewed"

    histogram = {"reviewed_multi_source": 0, "reviewed_single_source": 0, "candidate_unreviewed": 0}
    for term_id in closure_ids:
        record = records[term_id]
        if record["review"] != "reviewed":
            histogram["candidate_unreviewed"] += 1
        elif len(record["sources"]) >= 2:
            histogram["reviewed_multi_source"] += 1
        else:
            histogram["reviewed_single_source"] += 1
    obsolete = [
        {"id": link["subject"], "predicate": link["predicate"],
         "replaced_by": link["object"], "link_id": link["id"]}
        for link in registry["links"]
        if link["review"] == "reviewed"
        and re.search(r"obsolet|supersed|replac|deprecat", link["predicate"], re.IGNORECASE)
        and (link["subject"] in closure_ids or link["id"] in closure_ids)
        and all(reviewed(link[key]) for key in ("subject", "predicate", "object"))
    ]
    return {
        "tier_histogram": histogram, "n_direct": len(direct_ids), "n_transitive": len(closure_ids),
        "counts_include": counts_include, "obsolete_checked": True,
        "obsolete_records": sorted(obsolete, key=lambda item: (item["id"], item["link_id"])),
    }


def _without_added(report: dict) -> dict:
    """The report with every added key removed: what v0.69.0 returned for the same input."""
    kept = copy.deepcopy(report)
    summary = kept.get("evidence_summary")
    if summary is not None:
        for key in SUMMARY_KEYS_ADDED:
            summary.pop(key, None)
        for entry in summary["obsolete_records"]:
            for key in ENTRY_KEYS_ADDED:
                entry.pop(key, None)
    return kept


def _all_ids(registry: dict) -> set:
    return {record["id"] for name in ("entities", "relations", "links", "metrics") for record in registry[name]}


def _text(value: object) -> str:
    return _canonical(value).decode("ascii")


class _VaultCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="av-v0700-ont-")
        self.addCleanup(self.tmp.cleanup)
        self.vault = Path(self.tmp.name).resolve()
        self.write("00-meta/vault-config.json", _canonical(CONFIG))
        for relative, data in NOTES.items():
            self.write(relative, data)

    def write(self, relative: str, data: bytes) -> None:
        path = self.vault / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def capture(self, declaration: dict, name: str = "decl") -> dict:
        self.write(f"00-meta/{name}.json", _canonical(declaration))
        registry = vault_ontology.capture_registry(self.vault, f"00-meta/{name}.json")
        self.assertEqual(registry.get("type"), "ontology_registry", registry)
        return registry

    def report(self, registry: dict) -> dict:
        report = vault_ontology_query.summarize_registry_tiers(self.vault, registry)
        self.assertEqual(report.get("status"), "current", report)
        return report

    def summary(self, registry: dict) -> dict:
        return self.report(registry)["evidence_summary"]

    def chains(self, summary: dict) -> dict:
        """link id -> (final_id, hops, cycle, chain_status), with shape and types checked."""
        found = {}
        for entry in summary["obsolete_records"]:
            self.assertEqual(set(entry), ENTRY_KEYS_V0690 | ENTRY_KEYS_ADDED, entry)
            self.assertIs(type(entry["hops"]), int, entry)
            self.assertIs(type(entry["cycle"]), bool, entry)
            self.assertIn(entry["chain_status"], CHAIN_STATUSES, entry)
            self.assertEqual(entry["final_id"] is not None, entry["chain_status"] == "resolved", entry)
            self.assertEqual(entry["cycle"], entry["chain_status"] == "cycle", entry)
            found[entry["link_id"]] = (entry["final_id"], entry["hops"], entry["cycle"], entry["chain_status"])
        return found

    def cli(self, *arguments: str) -> tuple[int, bytes]:
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            code = vault_ontology_cli.main(["--vault", str(self.vault), *arguments])
        return code, stream.getvalue().encode("ascii")


class ReplacementChainTests(_VaultCase):
    def test_chains_of_one_and_three_links_end_at_the_last_record(self) -> None:
        registry = self.capture(_declaration(_one(), _three()))
        summary = self.summary(registry)
        self.assertEqual(self.chains(summary), {
            "one_a_to_one_b": ("one_b", 1, False, "resolved"),
            "three_a_to_three_b": ("three_d", 3, False, "resolved"),
            "three_b_to_three_c": ("three_d", 2, False, "resolved"),
            "three_c_to_three_d": ("three_d", 1, False, "resolved"),
        })
        first = next(entry for entry in summary["obsolete_records"] if entry["link_id"] == "three_a_to_three_b")
        self.assertEqual({key: first[key] for key in ENTRY_KEYS_V0690}, {
            "id": "three_a", "predicate": "replaced_by", "replaced_by": "three_b",
            "link_id": "three_a_to_three_b"})
        # The walk leaves the dependency closure of the queried record: three_d is not in it.
        single = vault_ontology_query.get_term(self.vault, registry, "three_a", include_evidence_tiers=True)
        self.assertEqual(single["status"], "matched", single)
        self.assertEqual(single["evidence_summary"]["n_transitive"], 1)
        self.assertEqual(self.chains(single["evidence_summary"]),
                         {"three_a_to_three_b": ("three_d", 3, False, "resolved")})

    def test_a_loop_sets_cycle_and_gives_no_final_id(self) -> None:
        chains = self.chains(self.summary(self.capture(_declaration(_loop()))))
        self.assertEqual(chains, {
            "loop_a_to_loop_b": (None, 2, True, "cycle"),
            "loop_b_to_loop_a": (None, 2, True, "cycle"),
            "loop_t_to_loop_a": (None, 3, True, "cycle"),
            "loop_self_to_loop_self": (None, 1, True, "cycle"),
        })
        # Negative control: without the link that closes the loop the same records resolve.
        entities, links = _loop(with_self=False)
        opened = [link for link in links if link["id"] != "loop_b_to_loop_a"]
        chains = self.chains(self.summary(self.capture(_declaration((entities, opened)), "open")))
        self.assertEqual(chains, {
            "loop_a_to_loop_b": ("loop_b", 1, False, "resolved"),
            "loop_t_to_loop_a": ("loop_b", 2, False, "resolved"),
        })

    def test_a_fork_is_ambiguous_and_no_link_is_picked(self) -> None:
        chains = self.chains(self.summary(self.capture(_declaration(_fork()))))
        self.assertEqual(chains, {
            "fork_a_to_fork_b": (None, 0, False, "ambiguous"),
            "fork_a_to_fork_c": (None, 0, False, "ambiguous"),
            "fork_z_to_fork_a": (None, 1, False, "ambiguous"),
        })
        # Negative control: with one of the two links removed the record is followed.
        entities, links = _fork()
        single = [link for link in links if link["id"] != "fork_a_to_fork_c"]
        chains = self.chains(self.summary(self.capture(_declaration((entities, single)), "single")))
        self.assertEqual(chains, {
            "fork_a_to_fork_b": ("fork_b", 1, False, "resolved"),
            "fork_z_to_fork_a": ("fork_b", 2, False, "resolved"),
        })
        # Links are counted, not objects: two predicates that name the same object are a fork too.
        pair = ([_entity("pair_a"), _entity("pair_b")],
                [_link("pair_a", "pair_b"),
                 _link("pair_a", "pair_b", predicate="superseded_by", ident="pair_a_superseded")])
        registry = self.capture(_declaration(pair, relations=[_relation(), _relation("superseded_by")]), "pair")
        self.assertEqual(self.chains(self.summary(registry)), {
            "pair_a_to_pair_b": (None, 0, False, "ambiguous"),
            "pair_a_superseded": (None, 0, False, "ambiguous"),
        })

    def test_a_chain_through_an_unreviewed_record_is_unresolved_and_hides_its_id(self) -> None:
        registry = self.capture(_declaration(_veil()))
        self.assertIn("veil_draft", _text(registry))
        reports = [self.report(registry),
                   vault_ontology_query.get_term(self.vault, registry, "veil_a", include_evidence_tiers=True),
                   vault_ontology_query.get_term(self.vault, registry, "veil_a_to_veil_b",
                                                 include_evidence_tiers=True)]
        inspected = 0
        for report in reports:
            # veil_b is replaced by a record that may not be named: no end is given, and
            # the reviewed record behind the unreviewed one (veil_end) is not offered as one.
            self.assertEqual(self.chains(report["evidence_summary"]),
                             {"veil_a_to_veil_b": (None, 1, False, "unresolved")})
            self.assertIn("veil_a", _text(report))
            for hidden in ("veil_draft", "Veil Draft"):
                self.assertNotIn(hidden, _text(report))
            inspected += len(report["evidence_summary"]["obsolete_records"])
        self.assertEqual(inspected, 3)
        # Positive control: once that record is reviewed the same scan finds its id and
        # the chain goes on to the end.
        report = self.report(self.capture(_declaration(_veil(review="reviewed")), "reviewed"))
        self.assertEqual(self.chains(report["evidence_summary"]), {
            "veil_a_to_veil_b": ("veil_end", 3, False, "resolved"),
            "veil_second": ("veil_end", 2, False, "resolved"),
            "veil_third": ("veil_end", 1, False, "resolved"),
        })
        self.assertIn("veil_draft", _text(report))

    def test_a_reviewed_link_with_an_unreviewed_predicate_stops_the_walk(self) -> None:
        relations = [_relation(), _relation("deprecated_by", review="candidate")]
        entities = [_entity("mark_a"), _entity("mark_b"), _entity("mark_c")]
        after = (entities, [_link("mark_a", "mark_b"),
                            _link("mark_b", "mark_c", predicate="deprecated_by", ident="mark_second")])
        report = self.report(self.capture(_declaration(after, relations=relations)))
        self.assertEqual(self.chains(report["evidence_summary"]),
                         {"mark_a_to_mark_b": (None, 1, False, "unresolved")})
        self.assertNotIn("deprecated_by", _text(report))
        # A record with one listed link and one such link is not followed either.
        beside = (entities, [_link("mark_a", "mark_b"),
                             _link("mark_a", "mark_c", predicate="deprecated_by", ident="mark_second")])
        report = self.report(self.capture(_declaration(beside, relations=relations), "beside"))
        self.assertEqual(self.chains(report["evidence_summary"]),
                         {"mark_a_to_mark_b": (None, 0, False, "unresolved")})
        self.assertNotIn("deprecated_by", _text(report))
        # With two listed links and one such link, the listed fork is what is reported.
        both = (entities, [_link("mark_a", "mark_b"),
                           _link("mark_a", "mark_c", predicate="superseded_by", ident="mark_third"),
                           _link("mark_a", "mark_c", predicate="deprecated_by", ident="mark_second")])
        report = self.report(self.capture(
            _declaration(both, relations=[*relations, _relation("superseded_by")]), "both"))
        self.assertEqual(self.chains(report["evidence_summary"]), {
            "mark_a_to_mark_b": (None, 0, False, "ambiguous"),
            "mark_third": (None, 0, False, "ambiguous"),
        })
        self.assertNotIn("deprecated_by", _text(report))
        # Negative control: with the predicate reviewed both links are listed and followed.
        relations = [_relation(), _relation("deprecated_by")]
        report = self.report(self.capture(_declaration(after, relations=relations), "reviewed"))
        self.assertEqual(self.chains(report["evidence_summary"]), {
            "mark_a_to_mark_b": ("mark_c", 2, False, "resolved"),
            "mark_second": ("mark_c", 1, False, "resolved"),
        })

    def test_candidate_links_never_change_a_chain(self) -> None:
        with_draft = self.report(self.capture(_declaration(_memo())))
        without = self.report(self.capture(_declaration(_memo(with_draft_link=False)), "plain"))
        self.assertEqual(self.chains(with_draft["evidence_summary"]),
                         {"memo_a_to_memo_b": ("memo_b", 1, False, "resolved")})
        self.assertEqual(with_draft["evidence_summary"]["obsolete_records"],
                         without["evidence_summary"]["obsolete_records"])
        self.assertNotIn("memo_draft_link", _text(with_draft))
        # The draft link is in the registry and counted: the comparison above is not vacuous.
        self.assertEqual(with_draft["evidence_summary"]["tier_histogram"]["candidate_unreviewed"], 1)
        self.assertEqual(without["evidence_summary"]["tier_histogram"]["candidate_unreviewed"], 0)

    def test_the_walk_stops_at_the_hop_cap_with_an_explicit_marker(self) -> None:
        cap = vault_ontology_query._MAX_REPLACEMENT_HOPS
        self.assertEqual(cap, 16)
        chains = self.chains(self.summary(self.capture(_declaration(_line("hop", cap + 2)))))
        self.assertEqual(len(chains), cap + 1)
        last = f"hop_{cap + 1:02d}"
        self.assertEqual(chains["hop_00_to_hop_01"], (None, cap, False, "capped"))
        self.assertEqual(chains["hop_01_to_hop_02"], (last, cap, False, "resolved"))
        self.assertEqual(chains[f"hop_{cap:02d}_to_{last}"], (last, 1, False, "resolved"))
        self.assertEqual(sum(1 for chain in chains.values() if chain[3] == "capped"), 1)

    def test_a_loop_longer_than_the_cap_is_capped_and_not_reported_as_a_cycle(self) -> None:
        entities, links = _line("ring", 3)
        links.append(_link("ring_02", "ring_00"))
        registry = self.capture(_declaration((entities, links)))
        self.assertEqual(set(self.chains(self.summary(registry)).values()), {(None, 3, True, "cycle")})
        with mock.patch.object(vault_ontology_query, "_MAX_REPLACEMENT_HOPS", 3):
            self.assertEqual(set(self.chains(self.summary(registry)).values()), {(None, 3, True, "cycle")})
        with mock.patch.object(vault_ontology_query, "_MAX_REPLACEMENT_HOPS", 2):
            self.assertEqual(set(self.chains(self.summary(registry)).values()), {(None, 2, False, "capped")})

    def test_chain_results_agree_with_the_note_lifecycle_traversal(self) -> None:
        def note(target: str | None) -> str:
            if target is None:
                return "---\nstatus: active\n---\nbody\n"
            return f'---\nstatus: superseded\nsuperseded_by: "[[{target}]]"\n---\nbody\n'

        replaced_by = {"one_a": "one_b", "one_b": None,
                       "three_a": "three_b", "three_b": "three_c", "three_c": "three_d", "three_d": None,
                       "loop_a": "loop_b", "loop_b": "loop_a", "loop_t": "loop_a"}
        notes = {f"notes/{name}.md": note(target) for name, target in replaced_by.items()}
        audit = vault_lifecycle.analyze_lifecycle(notes, {"deny_zones": [], "exclude_dirs": []})
        cascade = {entry["path"]: entry for entry in audit["cascade"]}
        # loop_self is left out: the note audit reports a note that names itself as an
        # unresolved target, while a record that names itself is a loop of one link.
        summary = self.summary(self.capture(_declaration(_one(), _three(), _loop(with_self=False))))
        compared = 0
        for entry in summary["obsolete_records"]:
            root = cascade[f"notes/{entry['id']}.md"]
            terminal = root["terminal_replacement"]
            self.assertEqual(entry["final_id"], None if terminal is None else Path(terminal).stem, entry)
            self.assertEqual(entry["cycle"], root["in_cycle"], entry)
            compared += 1
        self.assertEqual(compared, 7)
        self.assertEqual({entry["cycle"] for entry in summary["obsolete_records"]}, {True, False})

    def test_following_hops_links_from_id_gives_the_reported_result(self) -> None:
        # The walk is redone here from the ``replaced_by`` values of the summary itself.
        summary = self.summary(self.capture(_declaration(
            _one(), _three(), _loop(), _fork(), _veil(review="reviewed"), _line("hop", 10))))
        step: dict = {}
        for entry in summary["obsolete_records"]:
            step.setdefault(entry["id"], []).append(entry["replaced_by"])
        counted = {"resolved": 0, "cycle": 0, "ambiguous": 0}
        for entry in summary["obsolete_records"]:
            passed = [entry["id"]]
            for _ in range(entry["hops"]):
                self.assertEqual(len(step[passed[-1]]), 1, entry)
                passed.append(step[passed[-1]][0])
            status = entry["chain_status"]
            if status == "resolved":
                self.assertEqual((passed[-1], passed[-1] in step), (entry["final_id"], False), entry)
            elif status == "cycle":
                # The last link followed is the first one that comes back to a record already passed.
                self.assertEqual(len(set(passed[:-1])), entry["hops"], entry)
                self.assertIn(passed[-1], passed[:-1], entry)
            else:
                self.assertEqual((status, len(step[passed[-1]]) > 1), ("ambiguous", True), entry)
            counted[status] += 1
        self.assertEqual(counted, {"resolved": 16, "cycle": 4, "ambiguous": 3})

    def test_the_walk_is_the_lifecycle_helper_and_runs_only_with_the_flag(self) -> None:
        registry = self.capture(_declaration(_three(), _fork(), _veil()))
        original = vault_lifecycle._resolve_superseded_chains
        seen = []

        def recording(edges):
            seen.append(dict(edges))
            return original(edges)

        with mock.patch.object(vault_lifecycle, "_resolve_superseded_chains", recording):
            plain = vault_ontology_query.get_term(self.vault, registry, "three_a")
            self.assertEqual(plain["status"], "matched", plain)
            self.assertEqual(seen, [])
            self.summary(registry)
        # One call per summary; a record that is not followed (fork, unreviewed target) has no target.
        self.assertEqual(seen, [{
            "three_a": "three_b", "three_b": "three_c", "three_c": "three_d",
            "fork_a": None, "fork_z": "fork_a", "veil_a": "veil_b", "veil_b": None,
        }])
        with mock.patch.object(vault_lifecycle, "_resolve_superseded_chains",
                               side_effect=RuntimeError("planted")):
            broken = vault_ontology_query.summarize_registry_tiers(self.vault, registry)
            self.assertEqual((broken["status"], broken["reason"]), ("unavailable", "builder_failed"))
            self.assertEqual(vault_ontology_query.get_term(self.vault, registry, "three_a"), plain)


class SourcePathCountTests(_VaultCase):
    def test_counts_separate_one_path_two_paths_and_exact_duplicates(self) -> None:
        summary = self.summary(self.capture(_declaration(_sources(), relations=[])))
        self.assertEqual(summary["source_path_counts"], [
            {"id": "src_one_path", "sources": 2, "distinct_paths": 1},
            {"id": "src_pinned_twice", "sources": 2, "distinct_paths": 1},
            {"id": "src_single", "sources": 1, "distinct_paths": 1},
            {"id": "src_thrice", "sources": 3, "distinct_paths": 2},
            {"id": "src_twice", "sources": 2, "distinct_paths": 1},
            {"id": "src_two_lines", "sources": 2, "distinct_paths": 1},
            {"id": "src_two_paths", "sources": 2, "distinct_paths": 2},
        ])
        # src_one_path, src_pinned_twice, src_twice and src_two_lines: several sources, one path.
        self.assertEqual(summary["same_path_multi_quote"], 4)
        # src_twice, src_thrice and src_pinned_twice each repeat one source; the same
        # quote on another line (src_two_lines) is not a repeat.
        self.assertEqual(summary["exact_duplicate_sources"], 3)
        self.assertEqual(summary["tier_histogram"], {
            "reviewed_multi_source": 6, "reviewed_single_source": 1, "candidate_unreviewed": 1})
        for value in (summary["same_path_multi_quote"], summary["exact_duplicate_sources"]):
            self.assertIs(type(value), int)

    def test_the_list_covers_exactly_the_reviewed_records_of_the_histogram(self) -> None:
        registry = self.capture(_all_shapes())
        whole = self.summary(registry)
        link = vault_ontology_query.get_term(self.vault, registry, "one_a_to_one_b",
                                             include_evidence_tiers=True)["evidence_summary"]
        self.assertEqual([item["id"] for item in link["source_path_counts"]],
                         ["one_a", "one_a_to_one_b", "one_b", "replaced_by"])
        inspected = 0
        for summary in (whole, link):
            histogram = summary["tier_histogram"]
            listed = summary["source_path_counts"]
            self.assertEqual([item["id"] for item in listed], sorted(item["id"] for item in listed))
            self.assertEqual(len(listed),
                             histogram["reviewed_multi_source"] + histogram["reviewed_single_source"])
            self.assertEqual(sum(1 for item in listed if item["sources"] >= 2),
                             histogram["reviewed_multi_source"])
            self.assertEqual(sum(1 for item in listed if item["sources"] >= 2 and item["distinct_paths"] == 1),
                             summary["same_path_multi_quote"])
            for item in listed:
                self.assertEqual(set(item), {"id", "sources", "distinct_paths"})
                self.assertTrue(1 <= item["distinct_paths"] <= item["sources"] <= 4, item)
            inspected += len(listed)
        self.assertGreater(whole["same_path_multi_quote"], 0)
        self.assertGreater(inspected, 4)

    def test_candidate_records_are_counted_but_never_listed(self) -> None:
        registry = self.capture(_declaration(_sources(), _veil(), _memo()))
        report = self.report(registry)
        summary = report["evidence_summary"]
        candidates = {record["id"] for name in ("entities", "relations", "links", "metrics")
                      for record in registry[name] if record["review"] != "reviewed"}
        self.assertEqual(candidates, {"src_draft", "veil_draft", "memo_draft_link"})
        self.assertEqual(summary["tier_histogram"]["candidate_unreviewed"], len(candidates))
        self.assertEqual(candidates & {item["id"] for item in summary["source_path_counts"]}, set())
        self.assertIn("src_single", _text(report))
        for hidden in sorted(candidates) + ["Source Draft", "Veil Draft"]:
            self.assertNotIn(hidden, _text(report))
        # src_draft repeats a source as well, but only reviewed records are counted.
        self.assertEqual(summary["exact_duplicate_sources"], 3)
        self.assertEqual(summary["same_path_multi_quote"], 4)

    def test_search_and_preflight_summaries_carry_the_same_keys(self) -> None:
        registry = self.capture(PUBLISHED_DECLARATION)
        found = vault_ontology_query.search_terms(self.vault, registry, "PlantNew", include_evidence_tiers=True)
        self.assertEqual(found["evidence_summary"]["source_path_counts"],
                         [{"id": "factory_new", "sources": 2, "distinct_paths": 1}])
        self.assertEqual(found["evidence_summary"]["same_path_multi_quote"], 1)
        ready = vault_ontology_query.check_answerable(self.vault, registry, PUBLISHED_PLAN,
                                                      include_evidence_tiers=True)
        self.assertEqual(ready["status"], "ready_for_evidence", ready)
        self.assertEqual([item["id"] for item in ready["evidence_summary"]["source_path_counts"]],
                         ["factory_new", "factory_old", "good_output", "old_to_new", "replaced_by"])
        self.assertEqual(self.chains(ready["evidence_summary"]),
                         {"old_to_new": ("factory_new", 1, False, "resolved")})
        missing = vault_ontology_query.get_term(self.vault, registry, "absent", include_evidence_tiers=True)
        self.assertEqual(missing["status"], "not_found")
        self.assertEqual({key: missing["evidence_summary"][key] for key in SUMMARY_KEYS_ADDED}, {
            "source_path_counts": [], "same_path_multi_quote": 0, "exact_duplicate_sources": 0})


class PublishedOutputTests(_VaultCase):
    def setUp(self) -> None:
        super().setUp()
        self.registry = self.capture(PUBLISHED_DECLARATION)
        self.write("00-meta/reg.json", vault_evidence.encode(self.registry) + b"\n")
        self.write("00-meta/plan.json", _canonical(PUBLISHED_PLAN))

    def test_output_without_the_flag_is_byte_identical_to_v0690(self) -> None:
        checked = 0
        for name, (arguments, code, plain_sha256, _tiers_sha256) in PUBLISHED_OUTPUT.items():
            with self.subTest(operation=name):
                observed, data = self.cli(*arguments)
                self.assertEqual(observed, code)
                self.assertEqual(hashlib.sha256(data).hexdigest(), plain_sha256)
                self.assertEqual(set(json.loads(data)), _report_keys(arguments))
                checked += 1
        self.assertEqual(checked, 9)
        arguments, code, plain_sha256, _tiers_sha256 = PUBLISHED_OUTPUT["get_link"]
        process = subprocess.run(
            [sys.executable, str(SCRIPTS / "vault_ontology_cli.py"), "--vault", str(self.vault), *arguments],
            capture_output=True, timeout=300)
        self.assertEqual((process.returncode, process.stderr), (code, b""))
        self.assertEqual(hashlib.sha256(process.stdout).hexdigest(), plain_sha256)

    def test_removing_the_added_keys_gives_back_the_v0690_bytes(self) -> None:
        checked = entries = 0
        for name, (arguments, code, _plain_sha256, tiers_sha256) in PUBLISHED_OUTPUT.items():
            with self.subTest(operation=name):
                observed, data = self.cli(*arguments, "--evidence-tiers")
                self.assertEqual(observed, code)
                report = json.loads(data)
                self.assertEqual(vault_evidence.encode(report) + b"\n", data)
                kept = vault_evidence.encode(_without_added(report)) + b"\n"
                self.assertEqual(hashlib.sha256(kept).hexdigest(), tiers_sha256)
                entries += len(report["evidence_summary"]["obsolete_records"])
                checked += 1
        self.assertEqual((checked, entries), (9, 3))
        # The same holds for a registry with every chain and source shape of this file.
        registry = self.capture(_all_shapes(), "shapes")
        self.write("00-meta/shapes-reg.json", vault_evidence.encode(registry) + b"\n")
        code, data = self.cli("check", "--registry", "00-meta/shapes-reg.json", "--evidence-tiers")
        self.assertEqual(code, 0)
        report = json.loads(data)
        self.assertEqual(len(report["evidence_summary"]["obsolete_records"]), 13)
        kept = vault_evidence.encode(_without_added(report)) + b"\n"
        self.assertEqual(hashlib.sha256(kept).hexdigest(), PUBLISHED_SHAPES_SHA256)

    def test_the_flag_adds_exactly_the_documented_keys(self) -> None:
        checked = entries = 0
        for name, (arguments, _code, _plain_sha256, _tiers_sha256) in PUBLISHED_OUTPUT.items():
            with self.subTest(operation=name):
                report = json.loads(self.cli(*arguments, "--evidence-tiers")[1])
                self.assertEqual(set(report), _report_keys(arguments) | {"evidence_summary"})
                self.assertEqual(set(report["evidence_summary"]), SUMMARY_KEYS_V0690 | SUMMARY_KEYS_ADDED)
                for entry in report["evidence_summary"]["obsolete_records"]:
                    self.assertEqual(set(entry), ENTRY_KEYS_V0690 | ENTRY_KEYS_ADDED)
                    entries += 1
                checked += 1
        self.assertEqual((checked, entries), (9, 3))
        whole = json.loads(self.cli(*PUBLISHED_OUTPUT["check"][0], "--evidence-tiers")[1])["evidence_summary"]
        self.assertEqual(self.chains(whole), {"old_to_new": ("factory_new", 1, False, "resolved")})
        self.assertEqual({key: whole[key] for key in SUMMARY_KEYS_ADDED}, {
            "source_path_counts": [
                {"id": "factory_new", "sources": 2, "distinct_paths": 1},
                {"id": "factory_old", "sources": 1, "distinct_paths": 1},
                {"id": "good_output", "sources": 1, "distinct_paths": 1},
                {"id": "old_to_new", "sources": 1, "distinct_paths": 1},
                {"id": "replaced_by", "sources": 1, "distinct_paths": 1},
            ],
            "same_path_multi_quote": 1, "exact_duplicate_sources": 0})

    def test_kept_keys_follow_the_published_rule_on_every_fixture(self) -> None:
        # The restated v0.69.0 rule is first held against output captured from v0.69.0 itself.
        ids = _all_ids(self.registry)
        self.assertEqual(_published_summary(self.registry, ids, ids, "whole_registry_records"),
                         PUBLISHED_REGISTRY_SUMMARY)
        link = {"old_to_new", "factory_old", "replaced_by", "factory_new"}
        self.assertEqual(
            _published_summary(self.registry, {"old_to_new"}, link, "direct_and_transitive_dependencies"),
            PUBLISHED_LINK_SUMMARY)
        declarations = {
            "published": PUBLISHED_DECLARATION,
            "shapes": _all_shapes(),
            "line": _declaration(_line("hop", 18)),
            "reviewed_veil": _declaration(_veil(review="reviewed")),
            "two_predicates": _declaration(
                ([_entity("pair_a"), _entity("pair_b"), _entity("pair_c")],
                 [_link("pair_a", "pair_b"),
                  _link("pair_a", "pair_b", predicate="superseded_by", ident="pair_a_superseded"),
                  _link("pair_b", "pair_c", predicate="deprecated_by", ident="pair_b_deprecated")]),
                relations=[_relation(), _relation("superseded_by"),
                           _relation("deprecated_by", review="candidate")]),
        }
        summaries = entries = 0
        for name, declaration in declarations.items():
            with self.subTest(fixture=name):
                registry = self.capture(declaration, name)
                ids = _all_ids(registry)
                kept = _without_added(self.report(registry))["evidence_summary"]
                self.assertEqual(kept, _published_summary(registry, ids, ids, "whole_registry_records"))
                summaries += 1
                entries += len(kept["obsolete_records"])
        self.assertEqual((summaries, entries), (5, 36))

    def test_the_v0690_test_fixture_keeps_its_values(self) -> None:
        published = importlib.import_module("tests.test_v0690_epistemic_proof_provenance")
        case = published.OntologyEpistemicHardeningTests(
            "test_default_omits_new_fields_and_opt_in_emits_tiers_and_miss_diagnostics")
        case.setUp()
        self.addCleanup(case.doCleanups)
        plain = vault_ontology_query.get_term(case.vault, case.reg, "old_to_new")
        self.assertEqual(set(plain), REPORT_KEYS_V0690)
        tiered = vault_ontology_query.get_term(case.vault, case.reg, "old_to_new", include_evidence_tiers=True)
        self.assertEqual(_without_added(tiered)["evidence_summary"], PUBLISHED_LINK_SUMMARY)
        self.assertEqual({key: value for key, value in tiered.items() if key != "evidence_summary"}, plain)
        whole = vault_ontology_cli.run_operation(
            case.vault, "check", registry_path="00-meta/reg.json", include_evidence_tiers=True)
        self.assertEqual(_without_added(whole)["evidence_summary"], PUBLISHED_REGISTRY_SUMMARY)

    def near_bound(self, padding: int) -> tuple[int, bytes, dict]:
        declaration, plan = _near_bound(padding)
        registry = self.capture(declaration, "big")
        self.assertEqual(len(_all_ids(registry)), 128)
        self.write("00-meta/big-reg.json", vault_evidence.encode(registry) + b"\n")
        self.write("00-meta/big-plan.json", _canonical(plan))
        code, data = self.cli("check-answerable", "--registry", "00-meta/big-reg.json",
                              "--input", "00-meta/big-plan.json", "--evidence-tiers")
        return code, data, json.loads(data)

    def test_a_report_near_the_report_bound_keeps_its_v0690_bytes(self) -> None:
        statuses = []
        for padding, (code, sha256) in PUBLISHED_NEAR_BOUND.items():
            with self.subTest(padding=padding):
                observed, _data, report = self.near_bound(padding)
                self.assertEqual(observed, code)
                kept = vault_evidence.encode(_without_added(report)) + b"\n"
                self.assertEqual(hashlib.sha256(kept).hexdigest(), sha256)
                statuses.append(report["status"])
        self.assertEqual(statuses, ["ready_for_evidence", "ready_for_evidence", "unavailable"])

    def test_added_keys_are_left_out_only_when_they_do_not_fit_the_report_bound(self) -> None:
        bound = vault_ontology.MAX_JSON_BYTES
        self.assertEqual(bound, 64 * 1024)
        _code, fitting, report = self.near_bound(0)
        summary = report["evidence_summary"]
        self.assertEqual(set(summary), SUMMARY_KEYS_V0690 | SUMMARY_KEYS_ADDED)
        self.assertEqual(len(summary["source_path_counts"]), 128)
        chains = self.chains(summary)
        self.assertEqual((len(chains), {chain[1:] for chain in chains.values()}),
                         (32, {(1, False, "resolved")}))
        added = len(fitting) - len(vault_evidence.encode(_without_added(report)) + b"\n")
        self.assertGreater(added, 0)
        self.assertLessEqual(len(fitting), bound)
        # Same ids and longer labels: the added keys would take the same number of
        # bytes, and with them this report would no longer fit.
        _code, data, report = self.near_bound(80)
        self.assertLessEqual(len(data), bound)
        self.assertGreater(len(data) + added, bound)
        self.assertEqual(report["status"], "ready_for_evidence")
        summary = report["evidence_summary"]
        self.assertEqual(set(summary), SUMMARY_KEYS_V0690)
        self.assertEqual(len(summary["obsolete_records"]), 32)
        for entry in summary["obsolete_records"]:
            self.assertEqual(set(entry), ENTRY_KEYS_V0690)

    def test_the_lifecycle_module_is_loaded_only_with_the_flag(self) -> None:
        # A query that does not ask for the summary must not depend on that module.
        program = ("import contextlib, io, sys\n"
                   "sys.path.insert(0, sys.argv[1])\n"
                   "import vault_ontology_cli\n"
                   "with contextlib.redirect_stdout(io.StringIO()):\n"
                   "    code = vault_ontology_cli.main(sys.argv[2:])\n"
                   "print(code, 'vault_lifecycle' in sys.modules)\n")
        arguments = PUBLISHED_OUTPUT["get_link"][0]
        for flag, expected in (((), b"0 False"), (("--evidence-tiers",), b"0 True")):
            with self.subTest(flag=flag):
                process = subprocess.run(
                    [sys.executable, "-c", program, str(SCRIPTS), "--vault", str(self.vault),
                     *arguments, *flag], capture_output=True, timeout=300)
                self.assertEqual((process.returncode, process.stderr, process.stdout.strip()),
                                 (0, b"", expected))


class GuideTests(unittest.TestCase):
    def test_the_guide_names_every_added_key_and_the_hop_cap(self) -> None:
        guide = (REPO_ROOT / "docs" / "ontology-contracts.md").read_text(encoding="utf-8")
        names = SUMMARY_KEYS_ADDED | ENTRY_KEYS_ADDED | CHAIN_STATUSES | {"distinct_paths"}
        self.assertEqual(len(names), 12)
        for name in sorted(names):
            with self.subTest(name=name):
                self.assertIn(f"`{name}`", guide)
        self.assertIn(f"at most {vault_ontology_query._MAX_REPLACEMENT_HOPS} links", guide)
        self.assertIn("A path count is not independence.", guide)


if __name__ == "__main__":
    unittest.main()
