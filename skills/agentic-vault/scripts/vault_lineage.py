#!/usr/bin/env python3
"""Opt-in derivation-lineage tags and action-time gate for recalled notes.

A note declares what it was derived from with a root frontmatter
``derived_from`` line (one wikilink or vault-relative path, or a block list of
them). The effective origin of a note is the least trusted ``content_origin``
label on the note and every ancestor it declares, so text copied or
summarized out of a forwarded, url, via_bot or unclear source keeps that
origin instead of being laundered by an ``own`` label on the derivative.
Each returned match can carry a value-level capability tag (origin,
effective origin, lineage, allowed readers) after the CaMeL pattern
(arXiv:2503.18813): the tag travels with the value, and the gate is checked
where the value would be used, not where it was written.

Labels and lineage declarations are each note's own frontmatter. This module
never authenticates a label, proves a derivation really happened, or detects
an undeclared copy. A user approval list relabels named notes as trusted for
one call; approval is a caller declaration, recorded in the tag, and is never
written back to the vault. No model or network call is made.
"""
from __future__ import annotations

import re


LINEAGE_SCHEMA = "agentic-vault/lineage-tag/v1"
LINEAGE_REPORT_SCHEMA = "agentic-vault/lineage-gate/v1"
MAX_PARENTS = 16
MAX_DEPTH = 8
MAX_LINEAGE_PATHS = 32
# Least trusted wins. "unlabeled" ranks above "own" but stays trusted for the
# gate, matching the untrusted-source cap: only the four labels below gate.
ORIGIN_RANK = {"own": 0, "unlabeled": 1, "forwarded": 2, "url": 3, "via_bot": 4, "unrecognized": 5}
UNTRUSTED_LABELS = ("forwarded", "url", "via_bot", "unrecognized")
READERS = ("host", "egress", "action")
_KEY_NAME = "derived_from"
_FIELD = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*):[ \t]*(.*)$")
_LIST_ITEM = re.compile(r"^[ \t]*-[ \t]+(.+)$")
_LINE_END = re.compile(r"\r\n|\r|\n|\x0b|\x0c|\x1c|\x1d|\x1e|\x85|\u2028|\u2029")
MAX_FRONTMATTER_LINES = 128
# YAML also breaks lines at NEL/LS/PS and treats VT/FF as separation space; a
# key named after one of those is a naming this line reader must not miss.
_SEPARATORS = "\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029"
_NUMERIC_ESCAPE = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8}))")


def _decode_escapes(text: str) -> str:
    """Decode YAML numeric escapes for key detection only, never for values."""
    def replace(match):
        digits = next(group for group in match.groups() if group is not None)
        try:
            return chr(int(digits, 16))
        except ValueError:
            return match.group(0)
    return _NUMERIC_ESCAPE.sub(replace, text)


def _names_key(text: str) -> bool:
    """Whether text names derived_from in any spelling a YAML reader accepts.

    Numeric escapes are decoded and an escaped line break inside a quoted
    key is removed first, so ``"derived\\u005ffrom"`` and a key split over
    an escaped break count as namings. This is detection for failing closed,
    not a YAML parser.
    """
    joined = re.sub(r"\\(?:\r\n|\r|\n|\x0b|\x0c|\x1c|\x1d|\x1e|\x85|\u2028|\u2029)[ \t]*", "", text)
    return _KEY_NAME in _decode_escapes(joined).casefold()


def _normalized_key_count(text: str) -> int:
    joined = re.sub(r"\\(?:\r\n|\r|\n|\x0b|\x0c|\x1c|\x1d|\x1e|\x85|\u2028|\u2029)[ \t]*", "", text)
    return _decode_escapes(joined).casefold().count(_KEY_NAME)


def parse_derived_from(text: str) -> tuple[list[str], bool]:
    """Declared parents of a note and whether the declaration is unclear.

    A bounded line reader, not a YAML parser. It trusts only a root
    frontmatter ``derived_from`` named once on a plain line of its own, with
    one scalar value or a block list of scalar values below it. Any other
    naming of the key (another case, indented, quoted, in a flow mapping, a
    second naming) is unclear, and the caller treats an unclear declaration
    as an unrecognized ancestor: the gate fails closed instead of guessing
    that the note has no parents. No frontmatter, or no naming at all, is an
    empty declaration.
    """
    lines = _LINE_END.split(text, MAX_FRONTMATTER_LINES + 1)
    if not lines or lines[0].strip() != "---":
        # The origin reader treats an irregular opening as doubtful; a
        # derivation declared there is not read here either, so name it
        # unclear only when the key appears at all in the bounded head.
        head = "\n".join(lines[:MAX_FRONTMATTER_LINES])
        return [], _names_key(text) and head.lstrip("\ufeff \t\n\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029").startswith("---")
    header = lines[1:MAX_FRONTMATTER_LINES + 1]
    closing = next((i for i, line in enumerate(header) if line == "---"), None)
    if closing is None:
        # No exact closing line within the bound: a naming past it could be
        # frontmatter for some reader, so any naming in the note is unclear.
        return [], _names_key(text)
    region = header[:closing]
    parents: list[str] = []
    found = False
    region_text = "\n".join(region)
    unclear = _normalized_key_count(region_text) > region_text.casefold().count(_KEY_NAME)
    index = 0
    while index < len(region):
        line = region[index]
        index += 1
        decoded = _decode_escapes(line)
        if _KEY_NAME not in decoded.casefold():
            continue
        if _KEY_NAME not in line.casefold():
            # Named only through a numeric escape: a YAML reader sees the
            # key, this reader does not trust the spelling.
            unclear = True
            continue
        match = _FIELD.match(line)
        if not match or match.group(1) != _KEY_NAME or found:
            # Named in another key's value only when that line is a plain
            # field of its own and holds no flow opener or YAML line
            # separator before the name.
            prefix = decoded[:decoded.casefold().rfind(_KEY_NAME)]
            if match and match.group(1).casefold() != _KEY_NAME and not any(
                    char in prefix for char in ",{}[]&" + _SEPARATORS):
                continue
            unclear = True
            continue
        found = True
        value = match.group(2).strip()
        if value:
            scalar = _scalar(value)
            if scalar is None:
                unclear = True
            else:
                parents.append(scalar)
            peek = index
            while peek < len(region) and (
                    not region[peek].strip()
                    or region[peek].lstrip(" \t").startswith("#")):
                peek += 1
            if peek < len(region) and region[peek][:1] in (" ", "\t"):
                unclear = True
            continue
        # Block list: "- item" lines below the key. Blank and comment lines
        # may stand between items in YAML, so they do not end the list; the
        # next field line does.
        while index < len(region):
            if not region[index].strip() or region[index].lstrip(" \t").startswith("#"):
                index += 1
                continue
            if re.fullmatch(r"[ \t]*-[ \t]*", region[index]):
                # An empty item is a null parent a reader cannot follow;
                # it does not end the list for the items after it.
                unclear = True
                index += 1
                continue
            item = _LIST_ITEM.match(region[index])
            if not item:
                if region[index][:1] in (" ", "\t"):
                    # A plain-scalar continuation of the previous item: the
                    # item value a YAML reader sees is not the one read.
                    unclear = True
                    index += 1
                    continue
                break
            index += 1
            scalar = _scalar(item.group(1).strip())
            if scalar is None:
                unclear = True
            else:
                parents.append(scalar)
        if not parents and not unclear:
            # "derived_from:" with nothing under it declares no parent a
            # reader could follow; treat it as unclear, not as none.
            unclear = True
    if len(parents) > MAX_PARENTS:
        unclear = True
        parents = parents[:MAX_PARENTS]
    return parents, unclear


def _scalar(value: str) -> str | None:
    """One plain or quoted scalar, or None when it is not a bounded name."""
    if not value or len(value) > 512:
        return None
    if value[0] in "\"'":
        quote = value[0]
        if len(value) < 2 or value[-1] != quote:
            return None
        value = value[1:-1].replace("''", "'") if quote == "'" else value[1:-1]
    if value.startswith("[[") and value.endswith("]]") and len(value) > 4:
        # A wikilink name, optionally with an alias or heading part the
        # resolver strips; the brackets are the declaration, not a flow list.
        inner = value[2:-2].strip()
        if inner and "[" not in inner and "]" not in inner and not any(
                ord(char) < 32 for char in inner):
            return value
        return None
    if not value or value[0] in "[{&*!>|#" or any(ord(char) < 32 for char in value):
        return None
    return value.strip() or None


def effective_origins(origins: dict, parents: dict, approved=frozenset()) -> dict:
    """Least-trusted origin per note over its declared derivation DAG.

    ``origins`` maps path to its own content_origin label, ``parents`` maps
    path to resolved parent paths. A parent missing from ``origins`` (not
    read, denied, excluded or absent) counts as ``unrecognized``: the gate
    cannot see what the derivative came from. A cycle counts as
    ``unrecognized`` for every note that can reach it. An approved path is
    relabeled ``own`` for this call, for itself and for everything derived
    from it, and traversal stops there. Ancestry deeper than MAX_DEPTH is
    read as ``unrecognized`` rather than followed.

    The graph is evaluated once per note, not once per derivation path: a
    shared ancestor reached through many derivatives costs one visit, so a
    wide DAG cannot make the gate exponential in its depth.
    """
    approved = set(approved)
    present = set(origins)
    edges: dict[str, list] = {}
    reverse: dict[str, list] = {path: [] for path in origins if path not in approved}
    bad: set[str] = set()
    for path in origins:
        if path in approved:
            continue
        targets = []
        for parent in parents.get(path, ()):
            if parent in approved:
                continue
            if parent not in present:
                bad.add(path)
                continue
            targets.append(parent)
            reverse[parent].append(path)
        edges[path] = targets

    def propagate(seeds) -> None:
        stack = list(seeds)
        bad.update(stack)
        while stack:
            node = stack.pop()
            for child in reverse.get(node, ()):
                if child not in bad:
                    bad.add(child)
                    stack.append(child)

    propagate(bad)

    # Tarjan SCC, iterative: a note on, or able to reach, a derivation cycle
    # is unrecognized. Approved notes are terminals and break cycles.
    index_of: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    on_stack: set[str] = set()
    tarjan_stack: list[str] = []
    cycle_seeds: set[str] = set()
    counter = 0
    for root in edges:
        if root in index_of:
            continue
        work = [(root, 0)]
        while work:
            node, child_index = work[-1]
            if child_index == 0:
                index_of[node] = lowlink[node] = counter
                counter += 1
                tarjan_stack.append(node)
                on_stack.add(node)
            descended = False
            targets = edges[node]
            while child_index < len(targets):
                target = targets[child_index]
                child_index += 1
                if target not in index_of:
                    work[-1] = (node, child_index)
                    work.append((target, 0))
                    descended = True
                    break
                if target in on_stack:
                    lowlink[node] = min(lowlink[node], index_of[target])
            if descended:
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                lowlink[parent] = min(lowlink[parent], lowlink[node])
            if lowlink[node] == index_of[node]:
                component = []
                while True:
                    member = tarjan_stack.pop()
                    on_stack.discard(member)
                    component.append(member)
                    if member == node:
                        break
                if len(component) > 1 or component[0] in edges[component[0]]:
                    cycle_seeds.update(component)
    propagate(cycle_seeds)

    # Remaining notes form a DAG with no missing parent. One postorder pass
    # gives each note's longest ancestry and least-trusted reachable label.
    labels_by_rank = sorted(ORIGIN_RANK, key=ORIGIN_RANK.get)
    longest: dict[str, int] = {}
    rank: dict[str, int] = {}
    visited: set[str] = set()
    for root in edges:
        if root in bad or root in visited:
            continue
        work = [(root, False)]
        while work:
            node, expanded = work.pop()
            if expanded:
                depth = 0
                worst = ORIGIN_RANK.get(origins.get(node), ORIGIN_RANK["unrecognized"])
                for parent in edges[node]:
                    depth = max(depth, longest[parent] + 1)
                    worst = max(worst, rank[parent])
                longest[node] = depth
                rank[node] = worst
                continue
            if node in visited:
                continue
            visited.add(node)
            work.append((node, True))
            for parent in edges[node]:
                if parent not in visited:
                    work.append((parent, False))

    result = {}
    for path in origins:
        if path in approved:
            result[path] = "own"
        elif path in bad or longest.get(path, 0) > MAX_DEPTH:
            result[path] = "unrecognized"
        else:
            result[path] = labels_by_rank[rank[path]]
    return result

def lineage_paths(path: str, parents: dict) -> list[str]:
    """Ancestors of a note in declaration order, bounded, cycle-safe.

    Approved ancestors are still listed: approval relabels trust, it does
    not rewrite where the text came from. Unresolved or unclear parents are
    None in ``parents`` and are counted by the caller, never listed raw:
    a declaration is note text, not a verified path.
    """
    seen: list[str] = []
    known = {path}
    frontier = list(parents.get(path, ()))
    depth = 0
    while frontier and depth < MAX_DEPTH and len(seen) < MAX_LINEAGE_PATHS:
        following = []
        for parent in frontier:
            if parent is None or parent in known:
                continue
            known.add(parent)
            seen.append(parent)
            if len(seen) >= MAX_LINEAGE_PATHS:
                break
            following.extend(parents.get(parent, ()))
        frontier = following
        depth += 1
    return seen[:MAX_LINEAGE_PATHS]


def unresolved_ancestors(path: str, parents: dict) -> int:
    """How many declared ancestors could not be resolved to a read note."""
    count = 0
    known = {path}
    frontier = list(parents.get(path, ()))
    depth = 0
    while frontier and depth <= MAX_DEPTH:
        following = []
        for parent in frontier:
            if parent is None:
                count += 1
                continue
            if parent in known:
                continue
            known.add(parent)
            following.extend(parents.get(parent, ()))
        frontier = following
        depth += 1
    return count


def lineage_truncated(path: str, parents: dict) -> bool:
    """Whether lineage_paths stopped at its depth or count bound."""
    known = {path}
    frontier = list(parents.get(path, ()))
    seen = 0
    depth = 0
    while frontier:
        if depth >= MAX_DEPTH:
            return any(parent is not None and parent not in known for parent in frontier)
        following = []
        for parent in frontier:
            if parent is None or parent in known:
                continue
            known.add(parent)
            seen += 1
            if seen >= MAX_LINEAGE_PATHS:
                return bool(following or parents.get(parent))
            following.extend(parents.get(parent, ()))
        frontier = following
        depth += 1
    return False


def capability_tag(path: str, origin: str, effective: str, lineage: list, *,
                   approved: bool, unresolved: int = 0, truncated: bool = False,
                   approved_ancestor: bool = False) -> dict:
    """The value-level tag attached to one returned match.

    Readers name where the value may go without a further decision: the
    host may always read it for review; egress (leaving the vault) and
    action (driving a tool or a write) require a trusted effective origin
    or a recorded approval.
    """
    trusted = effective not in UNTRUSTED_LABELS
    return {
        "schema": LINEAGE_SCHEMA,
        "origin": origin,
        "effective_origin": effective,
        "lineage": list(lineage),
        "lineage_truncated": truncated,
        "unresolved_ancestors": unresolved,
        "approved": approved,
        "approved_ancestor": approved_ancestor,
        "readers": list(READERS) if trusted or approved else ["host"],
        "note": "labels and lineage are frontmatter declarations; an undeclared copy is not detected",
    }


def gate_decision(tag: dict, action: str) -> dict:
    """Action-time check of one capability tag: allow or deny, with reason."""
    if action not in READERS:
        return {"decision": "deny", "action": action, "reason": "unknown_action"}
    if action in tag.get("readers", ()):
        return {"decision": "allow", "action": action,
                "reason": "approved" if tag.get("approved") and tag.get("effective_origin") in UNTRUSTED_LABELS
                else "trusted_effective_origin" if action != "host" else "host_review"}
    return {"decision": "deny", "action": action,
            "reason": "untrusted_effective_origin", "effective_origin": tag.get("effective_origin")}
