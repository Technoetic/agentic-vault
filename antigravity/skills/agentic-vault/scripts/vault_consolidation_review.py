"""Authored table checks and bounded diagnostics on a dry-run proposal graph."""
from __future__ import annotations

from itertools import combinations
import re
import unicodedata

from vault_evidence import EvidenceError, decode, digest, encode
from vault_memory import MAX_JSON_BYTES, _bounded_input
from vault_relation_probes import MAX_PROBES, MAX_TEXT_BYTES, _body, check_relation_records

MAX_CHAINS = 128
MAX_COLUMNS = 32
# Only a plain decimal and optional unit. Never round, case-fold or convert units.
_QUANTITY = re.compile(r"([+-]?[0-9]+(?:\.[0-9]+)?)[ \t]*([A-Za-z가-힣%°µ]+)?")
_DIVIDER = re.compile(r":?-{3,}:?")


def _require(valid):
    if not valid:
        raise EvidenceError("invalid_bindings")


def _label(value):
    _require(isinstance(value, str) and 0 < len(value) <= 128
             and value == value.strip() and "|" not in value
             and all(ch.isprintable() for ch in value))
    return unicodedata.normalize("NFC", value)


def _cells(line):
    line = line.strip(" \t")
    if not line.startswith("|") or not line.endswith("|") or line.count("|") > MAX_COLUMNS + 1:
        return []
    return [cell.strip(" \t") for cell in line[1:-1].split("|")]


def _names_both(line, key_name, quantity_name):
    # Identify a possible header before enforcing width and outer pipes.
    # A second table outside our grammar must not disappear as unrelated text.
    if "|" not in line or key_name not in line or quantity_name not in line:
        return False
    pending = {key_name, quantity_name}
    for match in re.finditer(r"[^|]+", line):
        pending.discard(match[0].strip(" \t"))
        if not pending:
            return True
    return False


def _table(text, key_name, quantity_name, keys):
    """One named, simple pipe table. Never silently choose among duplicates."""
    _require(isinstance(text, str) and len(text) <= MAX_TEXT_BYTES
             and len(text.encode("utf-8")) <= MAX_TEXT_BYTES)
    lines = iter(unicodedata.normalize("NFC", _body(text)).split("\n"))
    header = None
    selected = {}
    for line in lines:
        # This intentionally small grammar has no nested Markdown, fenced blocks,
        # escaped pipes or continuation rows. Ambiguity requires a human.
        if line.lstrip().startswith(("```", "~~~")):
            return {}, "unsupported_table"
        if not _names_both(line, key_name, quantity_name):
            continue
        if header is not None:
            return {}, "ambiguous_table"
        header = _cells(line)
        divider = _cells(next(lines, ""))
        if (not header or len(set(header)) != len(header) or not all(header)
                or any(len(h) > 128 or not h.isprintable() for h in header)
                or len(header) != len(divider) or not all(map(_DIVIDER.fullmatch, divider))
                or "\\" in line or "`" in line):
            return {}, "invalid_table"
        key_idx, qty_idx = header.index(key_name), header.index(quantity_name)
        # Consume each row once. A key and a context cell may themselves
        # contain both header labels without starting another table.
        for row_line in lines:
            if not row_line.strip():
                break
            row = _cells(row_line)
            if len(row) != len(header) or "\\" in row_line or "`" in row_line:
                return {}, "invalid_table"
            key = row[key_idx]
            if not key:
                return {}, "missing_key"
            if not key.isprintable():
                return {}, "invalid_table"
            if key not in keys:
                continue
            if key in selected:
                return {}, "duplicate_key"
            match = _QUANTITY.fullmatch(row[qty_idx])
            if not match:
                return {}, "unsupported_quantity"
            context = {name: value for i, (name, value) in enumerate(zip(header, row))
                       if i != qty_idx}
            selected[key] = (match.groups(), context, row[qty_idx])
    if header is None:
        return {}, "missing_table"
    if len(selected) != len(keys):
        return {}, "missing_key"
    return selected, None


def _compare(notes, spec, keys):
    """Check unique rows through the existing line probe. No table data in diagnostics."""
    if any(note.get("_binding_sanitized") for note in notes):
        return {"status": "needs_review", "reasons": ["sanitized_note"], "rows": []}
    sides = [_table(note["text"], spec[0], spec[1], keys) for note in notes]
    problems = {error for _, error in sides if error}
    if problems:
        return {"status": "needs_review", "reasons": sorted(problems), "rows": []}
    left, right = (data for data, _ in sides)
    # Short, collision-free locators even for keys such as A and AA. The
    # canonical payload binds the decimal, unit and every other named field.
    probes = [{"id": str(i), "anchor": f"[{i}]", "scope": "line"}
              for i in range(len(keys))]

    def projection(data):
        return "\n".join(f"[{i}] " + digest(encode(data[key][:2]))
                         for i, key in enumerate(keys))

    comparison = check_relation_records(projection(left), projection(right), probes)
    rows = []
    for record, key in zip(comparison["relation_rows"], keys):
        (a, unit_a), context_a, raw_a = left[key]
        (b, unit_b), context_b, raw_b = right[key]
        changes = []
        if not record["preserved"]:
            if a != b:
                changes.append("quantity_changed")
            if unit_a != unit_b:
                changes.append("unit_changed")
            if context_a != context_b:
                changes.append("context_changed")
        rows.append({"index": int(record["id"]), "changes": changes,
                     "spacing_only": record["preserved"] and raw_a != raw_b})
    return {"status": comparison["status"], "reasons": [], "rows": rows}


def note_index(notes):
    paths = {}
    for i, note in enumerate(notes):
        path = note["path"]
        _require(isinstance(path, str) and 0 < len(path) <= 1024 and path not in paths)
        paths[path] = i
    return paths


def check_bindings(notes, paths, bindings):
    """Compile explicit pairs only. Paths are lookups in the scan, never read requests."""
    _bounded_input([bindings])
    raw = encode(bindings)
    _require(len(raw) <= MAX_JSON_BYTES)
    manifest = decode(raw)
    _require(isinstance(manifest, dict) and set(manifest) == {"schema_version", "pairs"}
             and type(manifest["schema_version"]) is int and manifest["schema_version"] == 1
             and isinstance(manifest["pairs"], list) and 1 <= len(manifest["pairs"]) <= MAX_PROBES)
    checks = {}
    total = 0
    for pair in manifest["pairs"]:
        _require(isinstance(pair, dict)
                 and set(pair) == {"paths", "key_column", "quantity_column", "keys"})
        names = pair["paths"]
        _require(isinstance(names, list) and len(names) == 2 and names[0] != names[1]
                 and all(isinstance(name, str) and name in paths for name in names))
        indices = tuple(sorted(paths[name] for name in names))
        _require(indices not in checks)
        labels = (_label(pair["key_column"]), _label(pair["quantity_column"]))
        _require(labels[0] != labels[1])
        _require(isinstance(pair["keys"], list) and pair["keys"])
        keys = [_label(key) for key in pair["keys"]]
        total += len(keys)
        _require(total <= MAX_PROBES and len(keys) == len(set(keys)))
        result = _compare([notes[i] for i in indices], labels, keys)
        checks[indices] = {"pair": sorted(names), **result}
    return checks, {"schema": "agentic-vault/consolidation-bindings/v1",
                    "manifest_sha256": digest(raw), "pairs": list(checks.values())}


def candidate_graph(proposals, indices, outcomes, *, incomplete):
    """Open wedges of emitted edges, without assuming transitivity or scoring new pairs."""
    neighbours = {}
    for row in proposals:
        a, b = row["pair"]
        neighbours.setdefault(a, set()).add(b)
        neighbours.setdefault(b, set()).add(a)
    result = {"schema": "agentic-vault/consolidation-graph/v1",
              "scope": "emitted_proposals", "input_truncated": incomplete,
              "chains_truncated": False, "chains": []}
    for middle in sorted(neighbours):
        for left, right in combinations(sorted(neighbours[middle]), 2):
            if right in neighbours[left]:
                continue
            if len(result["chains"]) >= MAX_CHAINS:
                result["chains_truncated"] = True
                return result
            endpoints = tuple(sorted((indices[left], indices[right])))
            result["chains"].append({
                "via": middle, "ends": [left, right],
                "comparison": outcomes.get(endpoints, "not_compared"),
            })
    return result
