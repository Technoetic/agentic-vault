#!/usr/bin/env python3
"""Read-only lookup and structured definition preflight for ontology contracts.

Reviewed annotations and current source bindings are data, not proof of truth,
approval, or the existence of underlying answer data. No query is executed.
"""
from __future__ import annotations

from datetime import date
import difflib
from pathlib import Path
import re
import unicodedata

from vault_evidence import EvidenceError, decode
from vault_ontology import (REPORT_TYPE, SCHEMA_VERSION, _with_registry,
                            bounded_json, unavailable)


MAX_ITEMS = 32
MAX_TEXT = 8192
_ID = re.compile(r"[a-z][a-z0-9_.:-]{0,95}", re.ASCII)
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", re.ASCII)
_COLLECTIONS = (("entities", "entity"), ("relations", "relation"),
                ("links", "link"), ("metrics", "metric"))
_SLOTS = ("unit", "grain", "population", "aggregation", "period")
_TRIPLE = ("subject", "predicate", "object")
_MAX_NEAR_KEYS = 5
_MIN_NEAR_SIMILARITY = 0.35
_OBSOLETE_PREDICATE_RE = re.compile(r"obsolet|supersed|replac|deprecat", re.IGNORECASE)
_MAX_REPLACEMENT_HOPS = 16
_ADDED_SUMMARY_KEYS = ("source_path_counts", "same_path_multi_quote", "exact_duplicate_sources")
_ADDED_OBSOLETE_KEYS = ("final_id", "hops", "cycle", "chain_status")


def _id(value):
    return type(value) is str and _ID.fullmatch(value) is not None


def _text(value):
    return (type(value) is str and 0 < len(value) <= MAX_TEXT
            and bool(value.strip()) and "\x00" not in value)


def _keys(value, keys):
    return type(value) is dict and set(value) == set(keys)


def _period(value):
    if not _keys(value, ("start", "end")):
        return False
    if any(type(value[key]) is not str or not _DATE.fullmatch(value[key])
           for key in ("start", "end")):
        return False
    try:
        return date.fromisoformat(value["start"]) < date.fromisoformat(value["end"])
    except ValueError:
        return False


def _validate_request(request):
    """Validate the whole bounded host plan before consulting any definition."""
    if (not _keys(request, ("schema_version", "entities", "relations", "metrics"))
            or type(request["schema_version"]) is not int
            or request["schema_version"] != SCHEMA_VERSION):
        raise ValueError("invalid_request")
    for key in ("entities", "relations", "metrics"):
        if type(request[key]) is not list or len(request[key]) > MAX_ITEMS:
            raise ValueError("invalid_request")
    entities = request["entities"]
    if any(not _id(value) for value in entities) or len(set(entities)) != len(entities):
        raise ValueError("invalid_request")
    triples = set()
    for relation in request["relations"]:
        if (not _keys(relation, _TRIPLE)
                or any(not _id(relation[key]) for key in _TRIPLE)):
            raise ValueError("invalid_request")
        triple = tuple(relation[key] for key in _TRIPLE)
        if triple in triples:
            raise ValueError("invalid_request")
        triples.add(triple)
    metrics = set()
    for metric in request["metrics"]:
        if (not _keys(metric, ("id", "slots")) or not _id(metric["id"])
                or metric["id"] in metrics or type(metric["slots"]) is not dict
                or not set(metric["slots"]).issubset(_SLOTS)):
            raise ValueError("invalid_request")
        metrics.add(metric["id"])
        for slot, value in metric["slots"].items():
            if not (_period(value) if slot == "period" else _text(value)):
                raise ValueError("invalid_request")


def _report(registry, status, *, context=None, matches=None, gaps=None, extra=None):
    payload = {
        "type": REPORT_TYPE, "schema_version": SCHEMA_VERSION,
        "authority": "data_only", "registry_sha256": registry["registry_sha256"],
        "status": status, "context": [] if context is None else context,
        "matches": [] if matches is None else matches,
        "gaps": [] if gaps is None else gaps,
    }
    if extra:
        payload.update(extra)
        if "evidence_summary" in extra:
            try:
                bounded_json(payload)
            except EvidenceError:
                # The added keys never cost a report that fits without them.
                payload["evidence_summary"] = _without_added_keys(extra["evidence_summary"])
    return payload


def _without_added_keys(summary):
    """The evidence summary with the v0.69.0 keys only."""
    kept = {key: value for key, value in summary.items() if key not in _ADDED_SUMMARY_KEYS}
    kept["obsolete_records"] = [
        {key: value for key, value in entry.items() if key not in _ADDED_OBSOLETE_KEYS}
        for entry in summary["obsolete_records"]]
    return kept


def _tier_for_record(record):
    if record.get("review") != "reviewed":
        return "candidate_unreviewed"
    if len(record.get("sources") or ()) >= 2:
        return "reviewed_multi_source"
    return "reviewed_single_source"


def _source_path_counts(records, closure_ids):
    """Count sources and distinct source paths per reviewed record of the summary.

    A path count is not independence: two files can copy one origin and one
    file can hold independent observations. Candidate ids are never listed.
    """
    listed, same_path, duplicates = [], 0, 0
    for rec_id in sorted(closure_ids):
        entry = records.get(rec_id)
        tier = "candidate_unreviewed" if entry is None else _tier_for_record(entry[1])
        if tier == "candidate_unreviewed":
            continue
        sources = entry[1].get("sources") or ()
        paths = {source["path"] for source in sources}
        listed.append({"id": rec_id, "sources": len(sources), "distinct_paths": len(paths)})
        if tier == "reviewed_multi_source" and len(paths) == 1:
            same_path += 1
        duplicates += len(sources) - len(
            {(source["path"], source["line"], source["quote"]) for source in sources})
    return listed, same_path, duplicates


def _replacement_chains(registry, records):
    """Return a lookup from a record id to the end of its reviewed replacement chain.

    Only the links that ``obsolete_records`` lists are followed. A record with
    more than one such link, or with a reviewed replacement link whose predicate
    or object is unreviewed, is where the walk stops. The end and the loops come
    from the traversal behind the note lifecycle ``terminal_replacement`` and
    ``in_cycle`` fields; this function only builds its edges and counts links.
    """
    from vault_lifecycle import _resolve_superseded_chains  # opt-in path only

    def reviewed(term_id):
        entry = records.get(term_id)
        return entry is not None and entry[1].get("review") == "reviewed"

    listed, stops = {}, {}
    for link in registry.get("links") or ():
        if (link.get("review") != "reviewed" or not reviewed(link["subject"])
                or not _OBSOLETE_PREDICATE_RE.search(link["predicate"])):
            continue
        if reviewed(link["predicate"]) and reviewed(link["object"]):
            listed.setdefault(link["subject"], []).append(link["object"])
        else:
            stops[link["subject"]] = "unresolved"
    for subject, objects in listed.items():
        if len(objects) > 1:
            stops[subject] = "ambiguous"
    edges = {subject: None for subject in stops}
    edges.update((subject, objects[0]) for subject, objects in listed.items()
                 if subject not in stops)
    terminal, looping, lengths = _resolve_superseded_chains(edges)

    def chain(start):
        if start in looping:
            hops = min(lengths[start], _MAX_REPLACEMENT_HOPS)
            status = "cycle" if lengths[start] <= _MAX_REPLACEMENT_HOPS else "capped"
        else:
            hops, node = 0, start
            while edges.get(node) is not None and hops < _MAX_REPLACEMENT_HOPS:
                hops, node = hops + 1, edges[node]
            status = "capped" if edges.get(node) is not None else stops.get(node, "resolved")
        return {
            "final_id": terminal.get(start) if status == "resolved" else None,
            "hops": hops,
            "cycle": status == "cycle",
            "chain_status": status,
        }

    return chain


def _build_evidence_summary(registry, direct_ids, closure_ids, *, counts_include):
    """Opt-in BioQ-style epistemic tier histogram and direct vs transitive breakdown."""
    records = _index(registry)
    path_counts, same_path, duplicates = _source_path_counts(records, closure_ids)
    chain = _replacement_chains(registry, records)
    histogram = {
        "reviewed_multi_source": 0,
        "reviewed_single_source": 0,
        "candidate_unreviewed": 0,
    }
    for rec_id in closure_ids:
        entry = records.get(rec_id)
        if entry is not None:
            histogram[_tier_for_record(entry[1])] += 1
    obsolete_records = []
    for link in registry.get("links") or ():
        if link.get("review") != "reviewed":
            continue
        if not _OBSOLETE_PREDICATE_RE.search(link["predicate"]):
            continue
        if link["subject"] not in closure_ids and link["id"] not in closure_ids:
            continue
        subj = records.get(link["subject"])
        pred = records.get(link["predicate"])
        obj = records.get(link["object"])
        if (subj is None or subj[1].get("review") != "reviewed"
                or pred is None or pred[1].get("review") != "reviewed"
                or obj is None or obj[1].get("review") != "reviewed"):
            continue
        obsolete_records.append({
            "id": link["subject"],
            "predicate": link["predicate"],
            "replaced_by": link["object"],
            "link_id": link["id"],
            **chain(link["subject"]),
        })
    return {
        "tier_histogram": histogram,
        "n_direct": len(direct_ids),
        "n_transitive": len(closure_ids),
        "counts_include": counts_include,
        "obsolete_checked": True,
        "obsolete_records": sorted(obsolete_records, key=lambda item: (item["id"], item["link_id"])),
        "source_path_counts": path_counts,
        "same_path_multi_quote": same_path,
        "exact_duplicate_sources": duplicates,
    }


def _near_keys(registry, query_text, *, collections=(("entities", "entity"), ("metrics", "metric"))):
    """Bounded near-key suggestions over reviewed records only (never candidate drafts)."""
    norm_q = unicodedata.normalize("NFC", query_text).casefold().strip()
    if not norm_q:
        return []
    scored = []
    for collection, kind in collections:
        for record in registry.get(collection) or ():
            if record.get("review") != "reviewed":
                continue
            terms = [record["id"]]
            if "label" in record:
                terms.append(record["label"])
            if "aliases" in record:
                terms.extend(record["aliases"])
            best_sim = 0.0
            best_term = record["id"]
            for term in terms:
                norm_t = unicodedata.normalize("NFC", term).casefold()
                sim = difflib.SequenceMatcher(None, norm_q, norm_t).ratio()
                if norm_q in norm_t or norm_t in norm_q:
                    sim = max(sim, min(0.95, 0.55 + 0.4 * (min(len(norm_q), len(norm_t)) / max(len(norm_q), len(norm_t), 1))))
                if sim > best_sim:
                    best_sim = sim
                    best_term = term
            if best_sim >= _MIN_NEAR_SIMILARITY:
                scored.append((
                    -round(best_sim, 4),
                    record["id"],
                    {
                        "id": record["id"],
                        "kind": kind,
                        "label": record.get("label", record["id"]),
                        "matched_term": best_term,
                        "similarity": round(best_sim, 3),
                    },
                ))
    scored.sort(key=lambda item: (item[0], item[1]))
    return [item[2] for item in scored[:_MAX_NEAR_KEYS]]


def summarize_registry_tiers(vault: Path, snapshot: dict) -> dict:
    """Opt-in whole-registry evidence tier histogram and currentness report."""
    def build(registry):
        all_ids = set(_index(registry))
        summary = _build_evidence_summary(
            registry, all_ids, all_ids, counts_include="whole_registry_records",
        )
        return _report(registry, "current", extra={"evidence_summary": summary})

    return _with_registry(vault, snapshot, build)


def _index(registry):
    return {record["id"]: (kind, record)
            for collection, kind in _COLLECTIONS for record in registry[collection]}


def _context(registry, selected):
    # Declaration order is preserved; neither labels nor source quotes normalize.
    return [{"kind": kind, "record": record}
            for collection, kind in _COLLECTIONS for record in registry[collection]
            if record["id"] in selected]


def _match(kind, record):
    return {"id": record["id"], "kind": kind, "label": record.get("label", record["id"])}


class _Selection:
    def __init__(self, registry):
        self.records = _index(registry)
        self.selected = set()
        self.gaps = []

    def gap(self, code, **fields):
        gap = {"code": code, **fields}
        if gap not in self.gaps:
            self.gaps.append(gap)

    def add(self, term_id):
        if term_id in self.selected:
            return
        kind, record = self.records[term_id]
        self.selected.add(term_id)
        if record["review"] != "reviewed":
            self.gap("unreviewed_dependency", id=term_id)
        if kind == "link":
            for key in _TRIPLE:
                self.add(record[key])


def search_terms(
    vault: Path, snapshot: dict, text: str, *,
    include_evidence_tiers: bool = False, include_miss_diagnostics: bool = False,
) -> dict:
    """Find reviewed entity/metric labels, aliases, or IDs by exact NFC casefold."""
    if type(include_evidence_tiers) is not bool or type(include_miss_diagnostics) is not bool:
        return unavailable("invalid_options")
    if not _text(text):
        return unavailable("invalid_search_text")
    normalized = unicodedata.normalize("NFC", text).casefold()

    def build(registry):
        found = []
        for collection, kind in (("entities", "entity"), ("metrics", "metric")):
            for record in registry[collection]:
                if record["review"] != "reviewed":
                    continue
                terms = (record["id"], record["label"], *record["aliases"])
                if any(unicodedata.normalize("NFC", term).casefold() == normalized for term in terms):
                    found.append((kind, record))
        status = "not_found" if not found else "matched" if len(found) == 1 else "ambiguous"
        selected = {found[0][1]["id"]} if len(found) == 1 else set()
        extra = {}
        if include_evidence_tiers:
            matched_ids = {record["id"] for _, record in found}
            extra["evidence_summary"] = _build_evidence_summary(
                registry, matched_ids, matched_ids, counts_include="direct_matches_only",
            )
        if include_miss_diagnostics:
            if status == "not_found":
                extra["miss_diagnostics"] = {
                    "why": "no_exact_nfc_casefold_match_in_reviewed_terms",
                    "near_keys": _near_keys(registry, text),
                    "not_answered": "absence_in_registry_does_not_prove_nonexistence_in_vault",
                }
            else:
                extra["miss_diagnostics"] = {
                    "why": status,
                    "near_keys": [],
                    "not_answered": None,
                }
        return _report(registry, status, context=_context(registry, selected),
                       matches=[_match(kind, record) for kind, record in found],
                       extra=extra or None)

    return _with_registry(vault, snapshot, build)


def get_term(
    vault: Path, snapshot: dict, term_id: str, *,
    include_evidence_tiers: bool = False, include_miss_diagnostics: bool = False,
) -> dict:
    """Get a global ID only with its complete reviewed definition dependencies."""
    if type(include_evidence_tiers) is not bool or type(include_miss_diagnostics) is not bool:
        return unavailable("invalid_options")
    if not _id(term_id):
        return unavailable("invalid_term_id")

    def build(registry):
        selection = _Selection(registry)
        if term_id not in selection.records:
            extra = {}
            if include_evidence_tiers:
                extra["evidence_summary"] = _build_evidence_summary(
                    registry, set(), set(), counts_include="direct_and_transitive_dependencies",
                )
            if include_miss_diagnostics:
                extra["miss_diagnostics"] = {
                    "why": "term_id_not_in_registry",
                    "near_keys": _near_keys(registry, term_id, collections=_COLLECTIONS),
                    "not_answered": "absence_in_registry_does_not_prove_nonexistence_in_vault",
                }
            return _report(registry, "not_found", extra=extra or None)
        selection.add(term_id)
        extra = {}
        if include_evidence_tiers:
            extra["evidence_summary"] = _build_evidence_summary(
                registry, {term_id}, selection.selected,
                counts_include="direct_and_transitive_dependencies",
            )
        if include_miss_diagnostics:
            extra["miss_diagnostics"] = {
                "why": "needs_review" if selection.gaps else "matched",
                "near_keys": [],
                "not_answered": None,
            }
        if selection.gaps:
            return _report(registry, "needs_review", gaps=selection.gaps, extra=extra or None)
        kind, record = selection.records[term_id]
        return _report(registry, "matched", context=_context(registry, selection.selected),
                       matches=[_match(kind, record)], extra=extra or None)

    return _with_registry(vault, snapshot, build)


def check_answerable(
    vault: Path, snapshot: dict, request: dict, *,
    include_evidence_tiers: bool = False, include_miss_diagnostics: bool = False,
) -> dict:
    """Preflight explicit definitions and slots; success only readies evidence work."""
    if type(include_evidence_tiers) is not bool or type(include_miss_diagnostics) is not bool:
        return unavailable("invalid_options")
    try:
        # Do not let a caller change the validated plan during registry reads.
        request = decode(bounded_json(request))
        _validate_request(request)
    except (ValueError, TypeError, EvidenceError, RecursionError, OverflowError):
        return unavailable("invalid_request")

    def build(registry):
        selection = _Selection(registry)
        entities = {record["id"]: record for record in registry["entities"]}
        relations = {record["id"]: record for record in registry["relations"]}
        metrics = {record["id"]: record for record in registry["metrics"]}
        links = {tuple(record[key] for key in _TRIPLE): record for record in registry["links"]}
        direct_ids = set()
        unknown_ids = []
        if not any(request[key] for key in ("entities", "relations", "metrics")):
            selection.gap("empty_plan")
        for term_id in request["entities"]:
            if term_id not in entities:
                selection.gap("unknown_entity", id=term_id)
                unknown_ids.append((term_id, (("entities", "entity"),)))
            else:
                direct_ids.add(term_id)
                selection.add(term_id)
        for relation in request["relations"]:
            known = True
            for key in ("subject", "object"):
                term_id = relation[key]
                if term_id not in entities:
                    selection.gap("unknown_entity", id=term_id)
                    unknown_ids.append((term_id, (("entities", "entity"),)))
                    known = False
                else:
                    direct_ids.add(term_id)
                    selection.add(term_id)
            predicate = relation["predicate"]
            if predicate not in relations:
                selection.gap("unknown_relation", id=predicate)
                unknown_ids.append((predicate, (("relations", "relation"),)))
                known = False
            else:
                direct_ids.add(predicate)
                selection.add(predicate)
            triple = tuple(relation[key] for key in _TRIPLE)
            if known:
                if triple not in links:
                    selection.gap("unsupported_link", **relation)
                else:
                    direct_ids.add(links[triple]["id"])
                    selection.add(links[triple]["id"])
        for metric in request["metrics"]:
            term_id, slots = metric["id"], metric["slots"]
            definition = metrics.get(term_id)
            if definition is None:
                selection.gap("unknown_metric", id=term_id)
                unknown_ids.append((term_id, (("metrics", "metric"),)))
            else:
                direct_ids.add(term_id)
                selection.add(term_id)
            for slot in _SLOTS:
                if slot not in slots:
                    selection.gap("missing_slot", id=term_id, slot=slot)
                elif definition is not None and slot != "period" and slots[slot] != definition[slot]:
                    selection.gap("conflicting_slot", id=term_id, slot=slot)
        extra = {}
        if include_evidence_tiers:
            extra["evidence_summary"] = _build_evidence_summary(
                registry, direct_ids, selection.selected,
                counts_include="direct_and_transitive_dependencies",
            )
        if include_miss_diagnostics:
            if unknown_ids:
                seen_near = set()
                near = []
                for missing_id, cols in unknown_ids:
                    for item in _near_keys(registry, missing_id, collections=cols):
                        if item["id"] not in seen_near:
                            seen_near.add(item["id"])
                            near.append(item)
                        if len(near) >= _MAX_NEAR_KEYS:
                            break
                    if len(near) >= _MAX_NEAR_KEYS:
                        break
                extra["miss_diagnostics"] = {
                    "why": "unknown_plan_references",
                    "near_keys": near,
                    "not_answered": "unlisted_ids_may_exist_in_unregistered_vault_notes",
                }
            else:
                extra["miss_diagnostics"] = {
                    "why": "needs_clarification" if selection.gaps else "ready_for_evidence",
                    "near_keys": [],
                    "not_answered": None,
                }
        if selection.gaps:
            return _report(registry, "needs_clarification", gaps=selection.gaps, extra=extra or None)
        return _report(registry, "ready_for_evidence", context=_context(registry, selection.selected),
                       extra=extra or None)

    return _with_registry(vault, snapshot, build)
