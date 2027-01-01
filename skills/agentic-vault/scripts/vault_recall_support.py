"""Observe caller-authored literal evidence in an already emitted recall result.

This pure API does not retrieve, read files, certify truth, or grant permission.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import unicodedata

from vault_paths import relative_parts

MAX_REQUIREMENTS = 128
MAX_BLOCKERS = 128
MAX_ALTERNATIVES = 16
MAX_QUOTE_CHARS = 500
MAX_CONTEXT_CHARS = 262144
MAX_INPUT_NODES = 50000
MAX_INPUT_CHARS = 2097152
MAX_DEPTH = 20
MAX_INTEGER = 2**63 - 1
LEDGER_SCHEMA = "agentic-vault/evidence-ledger/v1"
MAX_LEDGER_STEPS = 64
MAX_LEDGER_ENTRIES = 256
MAX_LEDGER_ENTRY_CLAIM_IDS = MAX_LEDGER_STEPS * (MAX_REQUIREMENTS + MAX_BLOCKERS)
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
_HASH_RE = re.compile(r"[0-9a-f]{64}\Z")
_OBS_KEYS = frozenset({
    "schema_version", "observed_requirement_ids", "missing_requirement_ids",
    "observed_blocker_ids", "scope_complete", "output_complete",
    "observation_state", "evidence", "limitations",
})
_OBS_STATES = frozenset({"blocker_observed", "requirements_missing", "requirements_observed"})
_LEDGER_LIMITATIONS = (
    "literal_observation_only",
    "source_freshness_unverified",
    "permission_not_assessed",
    "checksum_is_not_signature",
)
_LINE_BREAKS = frozenset("\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029")
# vault_recall writes the state of a replaced, withdrawn or archived note behind its source label.
_RETIRED_MARK = re.compile(r" \((?:대체됨|철회됨|보관)(?: → .{1,120})?\)\Z")


class SupportValidationError(ValueError):
    """Fixed error code, deliberately free of input text and source identifiers."""


def _reject(code="invalid_recall"):
    raise SupportValidationError(code)


def _bounded_json(value, code):
    """Bound direct Python objects too; no serialization or recursive repr calls."""
    stack = [(value, 0, False)]
    ancestors = set()
    nodes = chars = 0
    while stack:
        item, depth, leaving = stack.pop()
        if leaving:
            ancestors.remove(id(item))
            continue
        nodes += 1
        if nodes > MAX_INPUT_NODES or depth > MAX_DEPTH:
            _reject(code)
        kind = type(item)
        if kind in (dict, list):
            if id(item) in ancestors or len(item) > MAX_INPUT_NODES - nodes:
                _reject(code)
            ancestors.add(id(item))
            stack.append((item, depth, True))
            if kind is dict:
                for key, child in item.items():
                    if type(key) is not str or any(0xD800 <= ord(char) <= 0xDFFF for char in key):
                        _reject(code)
                    chars += len(key)
                    stack.append((child, depth + 1, False))
            else:
                stack.extend((child, depth + 1, False) for child in item)
        elif kind is str:
            chars += len(item)
            if chars > MAX_INPUT_CHARS:
                _reject(code)
            # UTF-8 hashing must not fail later on an unpaired surrogate.
            if any(0xD800 <= ord(char) <= 0xDFFF for char in item):
                _reject(code)
        elif kind is int:
            if not -MAX_INTEGER <= item <= MAX_INTEGER:
                _reject(code)
        elif kind is float:
            if not math.isfinite(item):
                _reject(code)
        elif item is not None and kind is not bool:
            _reject(code)
        if chars > MAX_INPUT_CHARS:
            _reject(code)


def _single_line(value, ceiling, *, nonempty=False):
    return (type(value) is str and len(value) <= ceiling
            and (not nonempty or bool(value.strip()))
            and not any(char in _LINE_BREAKS or ord(char) < 32
                        or unicodedata.category(char) in ("Cc", "Cf", "Cs") for char in value))


def _path(value, code):
    if (not _single_line(value, 1024, nonempty=True) or "\\" in value
            or not value.casefold().endswith(".md")):
        _reject(code)
    try:
        relative_parts(value, "source")
    except ValueError:
        _reject(code)


def _contract(contract):
    _bounded_json(contract, "invalid_contract")
    if (type(contract) is not dict or set(contract) != {"schema_version", "requirements", "blockers"}
            or type(contract["schema_version"]) is not int or contract["schema_version"] != 1):
        _reject("invalid_contract")
    identifiers = set()
    for key, ceiling in (("requirements", MAX_REQUIREMENTS), ("blockers", MAX_BLOCKERS)):
        entries = contract[key]
        if type(entries) is not list or len(entries) > ceiling or (key == "requirements" and not entries):
            _reject("invalid_contract")
        for entry in entries:
            if type(entry) is not dict or set(entry) != {"id", "alternatives"}:
                _reject("invalid_contract")
            identifier = entry["id"]
            if type(identifier) is not str or not _ID.fullmatch(identifier) or identifier in identifiers:
                _reject("invalid_contract")
            identifiers.add(identifier)
            alternatives = entry["alternatives"]
            if type(alternatives) is not list or not 1 <= len(alternatives) <= MAX_ALTERNATIVES:
                _reject("invalid_contract")
            unique = set()
            for alternative in alternatives:
                if type(alternative) is not dict or set(alternative) != {"path", "line", "quote"}:
                    _reject("invalid_contract")
                _path(alternative["path"], "invalid_contract")
                if type(alternative["line"]) is not int or not 1 <= alternative["line"] <= 2**31 - 1:
                    _reject("invalid_contract")
                if not _single_line(alternative["quote"], MAX_QUOTE_CHARS, nonempty=True):
                    _reject("invalid_contract")
                binding = (alternative["path"], alternative["line"], alternative["quote"])
                if binding in unique:
                    _reject("invalid_contract")
                unique.add(binding)


def _emitted(recalled):
    _bounded_json(recalled, "invalid_recall")
    if type(recalled) is not dict or set(recalled) != {"context", "matches", "diagnostics"}:
        _reject()
    context, matches, diagnostics = recalled["context"], recalled["matches"], recalled["diagnostics"]
    if type(context) is not str or len(context) > MAX_CONTEXT_CHARS:
        _reject()
    if type(matches) is not list or len(matches) > 50 or type(diagnostics) is not dict:
        _reject()
    if diagnostics.get("status") != "ok":
        _reject("recall_unavailable")
    if type(diagnostics.get("search_complete")) is not bool:
        _reject()
    omissions = diagnostics.get("omissions")
    if type(omissions) is not list or any(not _single_line(item, 128, nonempty=True) for item in omissions):
        _reject()
    if diagnostics["search_complete"] and omissions:
        _reject()
    counters = []
    for key in ("context_matches", "context_truncated", "context_omitted"):
        number = diagnostics.get(key)
        if type(number) is not int or not 0 <= number <= len(matches):
            _reject()
        counters.append(number)
    if counters[0] + counters[2] != len(matches) or counters[1] > counters[0]:
        _reject()
    lookup = {}
    order = {}
    for index, match in enumerate(matches):
        if type(match) is not dict or not {"path", "line", "snippet", "title", "score"}.issubset(match):
            _reject()
        _path(match["path"], "invalid_recall")
        if type(match["line"]) is not int or not 0 <= match["line"] <= 2**31 - 1:
            _reject()
        if (not _single_line(match["snippet"], 506) or not _single_line(match["title"], 512)
                or type(match["score"]) not in (int, float)):
            _reject()
        # One match per path is the actual recall invariant; ambiguous metadata
        # must not provide a second interpretation for an emitted source label.
        if match["path"] in order:
            _reject()
        order[match["path"]] = index
        lookup[f"[Source: {match['path']}:{match['line']}]"] = match
    emitted = {}
    last_index = -1
    truncated = 0
    for block in context.split("\n\n") if context else ():
        parts = block.split("\n")
        label = _RETIRED_MARK.sub("", parts[0])
        if len(parts) != 2 or label not in lookup:
            _reject()
        match = lookup[label]
        index = order[match["path"]]
        if index <= last_index or not _single_line(parts[1], 506):
            _reject()
        last_index = index
        visible = parts[1]
        prefix = visible
        if visible != match["snippet"]:
            if (not visible.endswith("...") or not visible[:-3]
                    or not match["snippet"].startswith(visible[:-3])
                    or len(visible[:-3]) >= len(match["snippet"])):
                _reject()
            truncated += 1
            # Remove the context renderer's suffix before mapping the retained
            # prefix to snippet coordinates; it can overlap a partial crop marker.
            prefix = visible[:-3]
        # Determine the eligible interval from the original snippet, not from
        # the shortened text. A retained prefix may contain only one or two of
        # its leading crop periods, or part of its trailing crop marker. None is
        # source evidence. Literal edge ellipses remain conservatively excluded.
        start = 3 if match["snippet"].startswith("...") else 0
        end = len(match["snippet"]) - (3 if match["snippet"].endswith("...") else 0)
        literal = prefix[start:min(len(prefix), end)]
        emitted[(match["path"], match["line"])] = (literal, block)
    if len(emitted) != counters[0] or truncated != counters[1]:
        _reject()
    return emitted, diagnostics


def _hash(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def assess_support(recalled: dict, contract: dict) -> dict:
    """Observe exact authored quotations in emitted, correctly attributed blocks.

    Invalid inputs raise SupportValidationError with a fixed code. No source is
    reopened, no freshness is established, and neither input is mutated.
    """
    _contract(contract)
    emitted, diagnostics = _emitted(recalled)
    observed = {"requirements": [], "blockers": []}
    missing = []
    evidence = []
    for key in ("requirements", "blockers"):
        for entry in contract[key]:
            found = False
            for alternative in entry["alternatives"]:
                block = emitted.get((alternative["path"], alternative["line"]))
                if block and alternative["quote"] in block[0]:
                    found = True
                    evidence.append({"kind": "requirement" if key == "requirements" else "blocker",
                        "id": entry["id"], "path": alternative["path"], "line": alternative["line"],
                        "quote_sha256": _hash(alternative["quote"]), "block_sha256": _hash(block[1])})
                    break
            if found:
                observed[key].append(entry["id"])
            elif key == "requirements":
                missing.append(entry["id"])
    state = ("blocker_observed" if observed["blockers"] else
             "requirements_missing" if missing else "requirements_observed")
    return {"schema_version": 1, "observed_requirement_ids": observed["requirements"],
        "missing_requirement_ids": missing, "observed_blocker_ids": observed["blockers"],
        "scope_complete": diagnostics["search_complete"],
        "output_complete": not (diagnostics["context_truncated"] or diagnostics["context_omitted"]),
        "observation_state": state, "evidence": evidence,
        "limitations": ["literal_observation_only", "source_freshness_unverified", "permission_not_assessed"]}


def _canonical_json(value) -> bytes:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def _validate_observation(obs) -> None:
    if type(obs) is not dict or set(obs) != _OBS_KEYS:
        _reject("invalid_ledger_input")
    if type(obs["schema_version"]) is not int or obs["schema_version"] != 1:
        _reject("invalid_ledger_input")
    if type(obs["scope_complete"]) is not bool or type(obs["output_complete"]) is not bool:
        _reject("invalid_ledger_input")
    if type(obs["observation_state"]) is not str or obs["observation_state"] not in _OBS_STATES:
        _reject("invalid_ledger_input")
    for list_key in ("observed_requirement_ids", "missing_requirement_ids", "observed_blocker_ids"):
        items = obs[list_key]
        if type(items) is not list or len(items) > MAX_REQUIREMENTS:
            _reject("invalid_ledger_input")
        if any(type(item) is not str or not _ID.fullmatch(item) for item in items):
            _reject("invalid_ledger_input")
        if len(set(items)) != len(items):
            _reject("invalid_ledger_input")
    obs_req_set = set(obs["observed_requirement_ids"])
    obs_blk_set = set(obs["observed_blocker_ids"])
    limitations = obs["limitations"]
    if type(limitations) is not list or len(limitations) > 16 or any(not _single_line(x, 128, nonempty=True) for x in limitations):
        _reject("invalid_ledger_input")
    ev = obs["evidence"]
    if type(ev) is not list or len(ev) > MAX_REQUIREMENTS + MAX_BLOCKERS:
        _reject("invalid_ledger_input")
    for item in ev:
        if type(item) is not dict or set(item) != {"kind", "id", "path", "line", "quote_sha256", "block_sha256"}:
            _reject("invalid_ledger_input")
        if type(item["kind"]) is not str or item["kind"] not in ("requirement", "blocker"):
            _reject("invalid_ledger_input")
        if type(item["id"]) is not str or not _ID.fullmatch(item["id"]):
            _reject("invalid_ledger_input")
        if item["kind"] == "blocker":
            if item["id"] not in obs_blk_set or obs["observation_state"] != "blocker_observed":
                _reject("invalid_ledger_input")
        elif item["id"] not in obs_req_set:
            _reject("invalid_ledger_input")
        _path(item["path"], "invalid_ledger_input")
        if type(item["line"]) is not int or not 1 <= item["line"] <= 2**31 - 1:
            _reject("invalid_ledger_input")
        if (type(item["quote_sha256"]) is not str or not _HASH_RE.fullmatch(item["quote_sha256"])
                or type(item["block_sha256"]) is not str or not _HASH_RE.fullmatch(item["block_sha256"])):
            _reject("invalid_ledger_input")


def build_evidence_ledger(steps: list[dict], *, max_entries: int = MAX_LEDGER_ENTRIES) -> dict:
    """Accumulate deduplicated multi-step evidence attribution with integrity digest.

    Pure, stdlib-only adaptation of MARVEL's global evidence ledger (arXiv:2601.03436,
    Apache-2.0; clean-room, zero upstream code copied): merges evidence records emitted by
    assess_support across fast-path/deep-search/subagent steps without dropping source
    path, line, or quote/block hashes. Never reads files or mutates inputs.
    """
    _bounded_json(steps, "invalid_ledger_input")
    if type(max_entries) is not int or not 1 <= max_entries <= MAX_LEDGER_ENTRIES:
        _reject("invalid_ledger_input")
    if type(steps) is not list or not 1 <= len(steps) <= MAX_LEDGER_STEPS:
        _reject("invalid_ledger_input")

    seen_steps: set[str] = set()
    step_ids: list[str] = []
    unattributed_steps: list[str] = []
    merged: dict[tuple[str, int, str, str], dict] = {}
    any_blocker = False
    all_scope = True
    all_output = True

    for step in steps:
        if type(step) is not dict or set(step) != {"step_id", "observation"}:
            _reject("invalid_ledger_input")
        step_id = step["step_id"]
        if type(step_id) is not str or not _ID.fullmatch(step_id) or step_id in seen_steps:
            _reject("invalid_ledger_input")
        seen_steps.add(step_id)
        step_ids.append(step_id)
        obs = step["observation"]
        _validate_observation(obs)
        if (obs["observed_blocker_ids"] or obs["observation_state"] == "blocker_observed"
                or any(item["kind"] == "blocker" for item in obs["evidence"])):
            any_blocker = True
        if not obs["scope_complete"]:
            all_scope = False
        if not obs["output_complete"]:
            all_output = False
        if not obs["evidence"]:
            unattributed_steps.append(step_id)
        for item in obs["evidence"]:
            key = (item["path"], item["line"], item["quote_sha256"], item["block_sha256"])
            record = merged.get(key)
            if record is None:
                if len(merged) >= max_entries:
                    _reject("ledger_entry_limit")
                record = {
                    "path": item["path"],
                    "line": item["line"],
                    "quote_sha256": item["quote_sha256"],
                    "block_sha256": item["block_sha256"],
                    "first_seen_step": step_id,
                    "seen_in_steps": [step_id],
                    "kinds": {item["kind"]},
                    "claim_ids": {item["id"]},
                }
                merged[key] = record
            else:
                if step_id not in record["seen_in_steps"]:
                    record["seen_in_steps"].append(step_id)
                record["kinds"].add(item["kind"])
                record["claim_ids"].add(item["id"])

    entries = []
    for key in sorted(merged):
        rec = merged[key]
        entries.append({
            "path": rec["path"],
            "line": rec["line"],
            "quote_sha256": rec["quote_sha256"],
            "block_sha256": rec["block_sha256"],
            "first_seen_step": rec["first_seen_step"],
            "seen_in_steps": list(rec["seen_in_steps"]),
            "kinds": sorted(rec["kinds"]),
            "claim_ids": sorted(rec["claim_ids"]),
        })

    body = {
        "schema": LEDGER_SCHEMA,
        "schema_version": 1,
        "step_ids": step_ids,
        "unattributed_steps": unattributed_steps,
        "any_blocker_observed": any_blocker,
        "all_scope_complete": all_scope,
        "all_output_complete": all_output,
        "entries": entries,
        "limitations": list(_LEDGER_LIMITATIONS),
    }
    body["ledger_sha256"] = hashlib.sha256(_canonical_json(body)).hexdigest()
    return body


def verify_evidence_ledger(ledger: dict) -> dict:
    """Fail-closed integrity check for a ledger returned by build_evidence_ledger."""
    errors: list[str] = []
    try:
        _bounded_json(ledger, "invalid_ledger")
    except SupportValidationError:
        return {"ok": False, "schema": LEDGER_SCHEMA, "entry_count": 0, "step_count": 0,
                "errors": ["invalid_ledger_bounds"]}
    expected_keys = {
        "schema", "schema_version", "step_ids", "unattributed_steps",
        "any_blocker_observed", "all_scope_complete", "all_output_complete",
        "entries", "limitations", "ledger_sha256",
    }
    if type(ledger) is not dict or set(ledger) != expected_keys:
        return {"ok": False, "schema": LEDGER_SCHEMA, "entry_count": 0, "step_count": 0,
                "errors": ["invalid_ledger_keys"]}
    if ledger["schema"] != LEDGER_SCHEMA or type(ledger["schema_version"]) is not int or ledger["schema_version"] != 1:
        errors.append("invalid_schema")
    if (type(ledger["any_blocker_observed"]) is not bool
            or type(ledger["all_scope_complete"]) is not bool
            or type(ledger["all_output_complete"]) is not bool):
        errors.append("invalid_flags")
    if ledger["limitations"] != list(_LEDGER_LIMITATIONS):
        errors.append("invalid_limitations")
    step_ids = ledger["step_ids"]
    if (type(step_ids) is not list or not 1 <= len(step_ids) <= MAX_LEDGER_STEPS
            or any(type(s) is not str or not _ID.fullmatch(s) for s in step_ids)
            or len(set(step_ids)) != len(step_ids)):
        errors.append("invalid_step_ids")
        step_set: set[str] = set()
        step_order: dict[str, int] = {}
    else:
        step_set = set(step_ids)
        step_order = {sid: pos for pos, sid in enumerate(step_ids)}
    unattributed = ledger["unattributed_steps"]
    if (type(unattributed) is not list
            or any(type(s) is not str or s not in step_set for s in unattributed)
            or len(set(unattributed)) != len(unattributed)):
        errors.append("invalid_unattributed_steps")
    entries = ledger["entries"]
    if type(entries) is not list or len(entries) > MAX_LEDGER_ENTRIES:
        errors.append("invalid_entries")
        entries = []
    prev_key = None
    attributed_steps: set[str] = set()
    has_blocker_entry = False
    for idx, entry in enumerate(entries):
        req_entry_keys = {"path", "line", "quote_sha256", "block_sha256",
                          "first_seen_step", "seen_in_steps", "kinds", "claim_ids"}
        if type(entry) is not dict or set(entry) != req_entry_keys:
            errors.append(f"invalid_entry_{idx}")
            continue
        key_valid = True
        try:
            _path(entry["path"], "invalid_ledger")
        except SupportValidationError:
            errors.append(f"invalid_entry_path_{idx}")
            key_valid = False
        if type(entry["line"]) is not int or not 1 <= entry["line"] <= 2**31 - 1:
            errors.append(f"invalid_entry_line_{idx}")
            key_valid = False
        if (type(entry["quote_sha256"]) is not str or not _HASH_RE.fullmatch(entry["quote_sha256"])
                or type(entry["block_sha256"]) is not str or not _HASH_RE.fullmatch(entry["block_sha256"])):
            errors.append(f"invalid_entry_hash_{idx}")
            key_valid = False
        seen_in = entry["seen_in_steps"]
        first_seen = entry["first_seen_step"]
        if (type(seen_in) is not list or not 1 <= len(seen_in) <= MAX_LEDGER_STEPS
                or any(type(s) is not str or s not in step_set for s in seen_in)
                or len(set(seen_in)) != len(seen_in)
                or type(first_seen) is not str
                or first_seen != seen_in[0]
                or (step_order and [step_order[s] for s in seen_in] != sorted(step_order[s] for s in seen_in))):
            errors.append(f"invalid_entry_steps_{idx}")
        else:
            attributed_steps.update(seen_in)
        kinds = entry["kinds"]
        if (type(kinds) is not list or not 1 <= len(kinds) <= 2
                or any(type(k) is not str or k not in ("requirement", "blocker") for k in kinds)
                or kinds != sorted(set(kinds))):
            errors.append(f"invalid_entry_kinds_{idx}")
        elif "blocker" in kinds:
            has_blocker_entry = True
        claim_ids = entry["claim_ids"]
        if (type(claim_ids) is not list or not 1 <= len(claim_ids) <= MAX_LEDGER_ENTRY_CLAIM_IDS
                or any(type(cid) is not str or not _ID.fullmatch(cid) for cid in claim_ids)
                or claim_ids != sorted(set(claim_ids))):
            errors.append(f"invalid_entry_claim_ids_{idx}")
        if key_valid:
            cur_key = (entry["path"], entry["line"], entry["quote_sha256"], entry["block_sha256"])
            if prev_key is not None and cur_key <= prev_key:
                errors.append("entries_not_strictly_ordered")
            prev_key = cur_key
    if step_order and isinstance(unattributed, list) and "invalid_unattributed_steps" not in errors:
        expected_unattributed = [s for s in step_ids if s not in attributed_steps]
        if unattributed != expected_unattributed:
            errors.append("unattributed_steps_mismatch")
    if has_blocker_entry and ledger["any_blocker_observed"] is not True:
        errors.append("blocker_flag_mismatch")
    digest_val = ledger["ledger_sha256"]
    if type(digest_val) is not str or not _HASH_RE.fullmatch(digest_val):
        errors.append("invalid_ledger_sha256")
    else:
        unsigned = {k: v for k, v in ledger.items() if k != "ledger_sha256"}
        expected = hashlib.sha256(_canonical_json(unsigned)).hexdigest()
        if digest_val != expected:
            errors.append("ledger_checksum_mismatch")
    return {
        "ok": len(errors) == 0,
        "schema": LEDGER_SCHEMA,
        "entry_count": len(entries),
        "step_count": len(step_ids) if isinstance(step_ids, list) else 0,
        "errors": errors,
    }
