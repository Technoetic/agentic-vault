#!/usr/bin/env python3
"""Opt-in sandboxed read-only SQLite derived query, RFC 6902 dry-run JSON Patch, OOPS! ontology pitfall linter, and 8-class generational revisit diff.

Implements four complementary deterministic governance utilities using Python's
standard library only (zero external packages, zero network calls, zero vault
writes):

1. **Sandboxed Read-Only SQLite Derived Query (AstroQ ``POST /query`` & Basic
   Memory local SQLite mirror pattern)**:
   Builds an ephemeral in-memory SQLite derived view of non-denied vault notes
   (``notes``, ``frontmatter``, ``links``, ``relations``, ``bitemporal_rows``)
   after hidden-text sanitization and secret redaction, then executes a single
   ``SELECT``/``WITH`` query guarded by ``set_authorizer`` (read-only closed
   allowlist, no writes/PRAGMA/ATTACH/recursive CTEs), ``set_progress_handler``
   VM step cap, and hard row cap.
2. **RFC 6901 JSON Pointer & RFC 6902 Atomic Dry-Run JSON Patch**:
   Validates and applies RFC 6902 patches (``add``, ``remove``, ``replace``,
   ``move``, ``copy``, ``test``) atomically on an in-memory deep copy for
   ``vault-config.json`` or JSON ledger proposals, with optional deterministic
   ``source_date_epoch`` (Reproducible Builds ``SOURCE_DATE_EPOCH``) timestamps.
3. **OOPS! Ontology Pitfall Linter**:
   Detects isolated entities, synonym collisions, domain/range mismatches,
   self-loops, directed relation cycles, and incomplete metric slots on
   ``vault_ontology`` declarations/registries without modifying
   ``vault_ontology.py``.
4. **8-Class Generational Revisit Diff (AstroQ ``/revisit``) & Korean Char
   N-Gram Entity Matcher (Hindsight pattern)**:
   Classifies per-item before/after outcomes into ``stable_pass``,
   ``stable_miss``, ``revealed``, ``appeared``, ``vanished``,
   ``misread_introduced``, ``misread_eliminated``, and ``flagged`` so
   aggregate recall improvements never mask per-item regressions.
"""
from __future__ import annotations

import argparse
import copy
from datetime import datetime, timezone
import hashlib
import json
import re
import sqlite3
import sys
import unicodedata
from pathlib import Path
from typing import Any, Sequence

import secret_filter
import vault_credential_scan as _scan
from vault_hidden_text import sanitize_markdown_body
import vault_memory_guard as _guard
import vault_recall as _legacy
import vault_relation_guard as _rel_guard


SQL_QUERY_SCHEMA = "agentic-vault/sql-derived-query/v1"
JSON_PATCH_SCHEMA = "agentic-vault/json-patch-proposal/v1"
ONTOLOGY_PITFALL_SCHEMA = "agentic-vault/ontology-pitfall-report/v1"
REVISIT_DIFF_SCHEMA = "agentic-vault/generational-revisit-diff/v1"

MAX_NOTES = 5_000
MAX_NOTE_BYTES = 256 * 1024
MAX_SQL_CHARS = 4_096
MAX_SQL_ROWS = 200
MAX_VM_STEPS = 200_000
MAX_PATCH_OPS = 128
MAX_JSON_BYTES = 256 * 1024

_WIKILINK_RE = re.compile(r"\[\[([^\]|#]+?)(?:#[^\]|]+)?(?:\|[^\]]+)?\]\]")
_ALLOWED_SQL_FUNCTIONS = frozenset({
    "lower", "upper", "length", "substr", "substring", "trim", "ltrim", "rtrim",
    "coalesce", "ifnull", "nullif", "abs", "round", "min", "max",
    "count", "sum", "avg", "total", "typeof", "instr", "like", "glob", "unicode",
})
_REVISIT_CLASSES = (
    "stable_pass",
    "stable_miss",
    "revealed",
    "appeared",
    "vanished",
    "misread_introduced",
    "misread_eliminated",
    "flagged",
)
SQLITE_MAX_LENGTH_BYTES = 65_536
SQLITE_MAX_EXPR_DEPTH = 64


class SqlQueryError(ValueError):
    """Invalid input or refused SQL/patch operation; fixed codes only."""


def _canonical(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _reject_json_constant(token: str) -> Any:
    raise SqlQueryError("non_finite_json_constant")


def _mask(text: str) -> str:
    try:
        return "[redacted]" if secret_filter.contains_sensitive(text) else text
    except ValueError:
        return "[redacted]"


def deterministic_utc_timestamp(source_date_epoch: int | None) -> str | None:
    """Format an explicit SOURCE_DATE_EPOCH integer as canonical ISO-8601 UTC."""
    if source_date_epoch is None:
        return None
    if type(source_date_epoch) is not int or not 0 <= source_date_epoch <= 4_102_444_800:
        raise SqlQueryError("invalid_source_date_epoch")
    return datetime.fromtimestamp(source_date_epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# 1. Sandboxed Read-Only SQLite Derived Query (AstroQ POST /query)
# ---------------------------------------------------------------------------

def _validate_single_select_sql(sql: str) -> str:
    if not isinstance(sql, str) or not sql.strip() or "\x00" in sql:
        raise SqlQueryError("invalid_sql")
    if len(sql) > MAX_SQL_CHARS:
        raise SqlQueryError("sql_too_long")
    # Strip SQL line/block comments and check for multiple statements outside strings.
    in_single = False
    in_double = False
    i = 0
    n = len(sql)
    cleaned: list[str] = []
    while i < n:
        ch = sql[i]
        if in_single:
            cleaned.append(ch)
            if ch == "'":
                if i + 1 < n and sql[i + 1] == "'":
                    cleaned.append("'")
                    i += 2
                    continue
                in_single = False
            i += 1
            continue
        if in_double:
            cleaned.append(ch)
            if ch == '"':
                if i + 1 < n and sql[i + 1] == '"':
                    cleaned.append('"')
                    i += 2
                    continue
                in_double = False
            i += 1
            continue
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            # Skip single-line comment.
            while i < n and sql[i] != "\n":
                i += 1
            cleaned.append(" ")
            continue
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            if end == -1:
                raise SqlQueryError("unterminated_sql_comment")
            i = end + 2
            cleaned.append(" ")
            continue
        if ch == "'":
            in_single = True
            cleaned.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            cleaned.append(ch)
            i += 1
            continue
        if ch == ";":
            # Only a single trailing semicolon with whitespace after is permitted.
            if sql[i + 1:].strip():
                raise SqlQueryError("multiple_sql_statements_forbidden")
            break
        cleaned.append(ch)
        i += 1
    if in_single or in_double:
        raise SqlQueryError("unterminated_sql_string")
    stripped = "".join(cleaned).strip()
    if not stripped:
        raise SqlQueryError("invalid_sql")
    first_word = re.match(r"^([A-Za-z]+)", stripped)
    if not first_word or first_word.group(1).upper() not in ("SELECT", "WITH"):
        raise SqlQueryError("only_select_or_with_allowed")
    return stripped


def _readonly_authorizer(action: int, arg1: str | None, arg2: str | None, db_name: str | None, trigger_name: str | None) -> int:
    """Strict SQLite authorizer: allow read-only SELECT/READ and safe scalar/agg functions only."""
    if action == sqlite3.SQLITE_SELECT:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_READ:
        if db_name not in (None, "", "main"):
            return sqlite3.SQLITE_DENY
        if arg1 and arg1.lower().startswith("sqlite_"):
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_FUNCTION:
        if arg2 and arg2.lower() in _ALLOWED_SQL_FUNCTIONS:
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_DENY


def query_vault_sql(
    vault: Path,
    sql: str,
    *,
    limit: int = MAX_SQL_ROWS,
    max_vm_steps: int = MAX_VM_STEPS,
    source_date_epoch: int | None = None,
) -> dict:
    """Execute one read-only SELECT/WITH query over an ephemeral derived SQLite vault view."""
    if isinstance(vault, (str, bytes)) or not isinstance(vault, Path):
        raise SqlQueryError("invalid_vault")
    if type(limit) is not int or not 1 <= limit <= MAX_SQL_ROWS:
        raise SqlQueryError("invalid_limit")
    if type(max_vm_steps) is not int or not 1_000 <= max_vm_steps <= 2_000_000:
        raise SqlQueryError("invalid_max_vm_steps")
    cleaned_sql = _validate_single_select_sql(sql)
    ts = deterministic_utc_timestamp(source_date_epoch)

    root = vault.resolve(strict=True)
    if not root.is_dir():
        raise SqlQueryError("invalid_vault")
    diagnostics = _legacy._diagnostics()
    config = _legacy._read_config(root, diagnostics)
    if config is None:
        raise SqlQueryError("config_unavailable")

    deny_zones = tuple(config.get("deny_zones") or ())
    exclude_dirs = (*tuple(config.get("exclude_dirs") or ()), ".git")
    paths = _legacy._markdown_paths(root, deny_zones, exclude_dirs, diagnostics)

    conn = sqlite3.connect(":memory:")
    try:
        cur = conn.cursor()
        cur.executescript(
            """
            CREATE TABLE notes (
                path TEXT PRIMARY KEY,
                title TEXT,
                updated TEXT,
                status TEXT,
                evidence_kind TEXT,
                line_count INTEGER,
                char_count INTEGER,
                sha256 TEXT
            );
            CREATE TABLE frontmatter (
                path TEXT,
                key TEXT,
                value TEXT
            );
            CREATE TABLE links (
                source_path TEXT,
                target TEXT
            );
            CREATE TABLE relations (
                path TEXT,
                line INTEGER,
                subject TEXT,
                relation TEXT,
                value TEXT,
                scope TEXT,
                source_form TEXT
            );
            CREATE TABLE bitemporal_rows (
                path TEXT,
                line INTEGER,
                subject TEXT,
                relation TEXT,
                value TEXT,
                valid_from TEXT,
                valid_until TEXT,
                recorded TEXT,
                retracted_at TEXT,
                superseded_by TEXT,
                status TEXT,
                scope TEXT
            );
            """
        )

        vault_hasher = hashlib.sha256()
        scanned = 0
        truncated_index = not diagnostics["search_complete"]
        for rel_path, path in sorted(paths, key=lambda x: x[0]):
            if scanned >= MAX_NOTES:
                truncated_index = True
                break
            try:
                raw, stable = _legacy._read_regular_bytes(path, MAX_NOTE_BYTES)
            except OverflowError:
                truncated_index = True
                continue
            except (OSError, ValueError):
                truncated_index = True
                continue
            if not stable:
                truncated_index = True
                continue
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                truncated_index = True
                continue
            if _scan.contains_credential_block(
                "\n".join(
                    ""
                    if re.fullmatch(r"\s*\|(?:\s*:?-{3,}:?\s*\|)+\s*", ln)
                    else (ln.replace("|", " ") if ln.lstrip().startswith("|") else ln)
                    for ln in text.replace("\r\n", "\n").split("\n")
                )
            ):
                continue
            safe_rel_path = _mask(rel_path)
            if safe_rel_path != rel_path:
                truncated_index = True
                continue
            scanned += 1
            note_sha = hashlib.sha256(raw).hexdigest()
            vault_hasher.update(f"{rel_path}:{note_sha}\n".encode("utf-8"))

            sanitized = sanitize_markdown_body(text)
            fm = _guard._frontmatter(sanitized)
            ev_kind = _rel_guard.classify_evidence_kind(sanitized)["evidence_kind"]
            title = _mask(fm.get("title", "") or Path(rel_path).stem)
            safe_updated = _mask(fm.get("updated", "")) if fm.get("updated", "") else None
            safe_status = _mask(fm.get("status", "")) if fm.get("status", "") else None
            cur.execute(
                "INSERT INTO notes VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    safe_rel_path,
                    title,
                    safe_updated,
                    safe_status,
                    ev_kind,
                    len(sanitized.splitlines()),
                    len(sanitized),
                    note_sha,
                ),
            )
            for k, v in sorted(fm.items()):
                cur.execute("INSERT INTO frontmatter VALUES (?, ?, ?)", (safe_rel_path, _mask(k), _mask(v)))
            for m in _WIKILINK_RE.finditer(sanitized):
                cur.execute("INSERT INTO links VALUES (?, ?)", (safe_rel_path, _mask(m.group(1).strip())))
            relations, bt_rows, complete = _rel_guard.scan_relations(sanitized, rel_path)
            if not complete:
                truncated_index = True
            for rel in relations:
                cur.execute(
                    "INSERT INTO relations VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        safe_rel_path,
                        rel["line"],
                        _mask(rel["subject"]),
                        _mask(rel["relation"]),
                        _mask(rel["value"]),
                        _mask(rel["scope"]),
                        rel["source_form"],
                    ),
                )
            for row in bt_rows:
                f = row["fields"]
                cur.execute(
                    "INSERT INTO bitemporal_rows VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        safe_rel_path,
                        row["line"],
                        _mask(f.get("subject", "")),
                        _mask(f.get("relation", "")),
                        _mask(f.get("value", "")),
                        _mask(f.get("valid_from", "")) if f.get("valid_from", "") else None,
                        _mask(f.get("valid_until", "")) if f.get("valid_until", "") else None,
                        _mask(f.get("recorded", "")) if f.get("recorded", "") else None,
                        _mask(f.get("retracted_at", "")) if f.get("retracted_at", "") else None,
                        _mask(f.get("superseded_by", "")) if f.get("superseded_by", "") else None,
                        _mask(f.get("status", "")) if f.get("status", "") else None,
                        _mask(f.get("scope", "")) if f.get("scope", "") else None,
                    ),
                )

        conn.commit()
        table_counts = {}
        for tbl in ("notes", "frontmatter", "links", "relations", "bitemporal_rows"):
            table_counts[tbl] = cur.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]

        # Lock down connection before compiling or executing caller SQL.
        if hasattr(conn, "setlimit"):
            if hasattr(sqlite3, "SQLITE_LIMIT_LENGTH"):
                conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, SQLITE_MAX_LENGTH_BYTES)
            if hasattr(sqlite3, "SQLITE_LIMIT_EXPR_DEPTH"):
                conn.setlimit(sqlite3.SQLITE_LIMIT_EXPR_DEPTH, SQLITE_MAX_EXPR_DEPTH)
        conn.set_authorizer(_readonly_authorizer)
        steps_left = [max_vm_steps]

        def _progress() -> int:
            steps_left[0] -= 1_000
            return 1 if steps_left[0] <= 0 else 0

        conn.set_progress_handler(_progress, 1_000)

        try:
            qcur = conn.execute(cleaned_sql)
            columns = [desc[0] for desc in (qcur.description or ())]
            fetched = qcur.fetchmany(limit + 1)
        except sqlite3.OperationalError as exc:
            msg = str(exc).lower()
            if "not authorized" in msg:
                raise SqlQueryError("sql_not_authorized") from exc
            if "interrupted" in msg:
                raise SqlQueryError("sql_step_limit_exceeded") from exc
            raise SqlQueryError("sql_execution_error") from exc
        except sqlite3.DatabaseError as exc:
            raise SqlQueryError("sql_execution_error") from exc

        rows_truncated = len(fetched) > limit
        rows = [
            {
                col: (_mask(val) if isinstance(val, str) else val)
                for col, val in zip(columns, raw_row)
            }
            for raw_row in fetched[:limit]
        ]

        return {
            "schema": SQL_QUERY_SCHEMA,
            "claim": "derived_view_not_source_of_truth",
            "read_only": True,
            "columns": columns,
            "row_count": len(rows),
            "rows_truncated": rows_truncated,
            "index_truncated": truncated_index,
            "rows": rows,
            "provenance": {
                "notes_indexed": scanned,
                "tables": table_counts,
                "derived_from_vault_sha256": vault_hasher.hexdigest(),
                "timestamp": ts,
            },
        }
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 2. RFC 6901 JSON Pointer & RFC 6902 Atomic Dry-Run JSON Patch
# ---------------------------------------------------------------------------

def _decode_pointer_tokens(pointer: str) -> list[str]:
    if type(pointer) is not str:
        raise SqlQueryError("invalid_json_pointer")
    if pointer == "":
        return []
    if not pointer.startswith("/"):
        raise SqlQueryError("invalid_json_pointer")
    tokens: list[str] = []
    for raw in pointer[1:].split("/"):
        # RFC 6901 §4: only ~0 and ~1 escapes are valid; unescape ~1 before ~0.
        if re.search(r"~(?![01])", raw):
            raise SqlQueryError("invalid_json_pointer_escape")
        tokens.append(raw.replace("~1", "/").replace("~0", "~"))
    return tokens


def _array_index(token: str, length: int, *, allow_dash: bool = False) -> int:
    if allow_dash and token == "-":
        return length
    if not re.fullmatch(r"0|[1-9][0-9]*", token):
        raise SqlQueryError("invalid_array_index")
    idx = int(token)
    upper = length if allow_dash else length - 1
    if idx < 0 or idx > upper:
        raise SqlQueryError("array_index_out_of_bounds")
    return idx


def resolve_json_pointer(doc: Any, pointer: str) -> Any:
    """Resolve an RFC 6901 JSON Pointer against ``doc``."""
    cur = doc
    for tok in _decode_pointer_tokens(pointer):
        if isinstance(cur, dict):
            if tok not in cur:
                raise SqlQueryError("pointer_target_missing")
            cur = cur[tok]
        elif isinstance(cur, list):
            cur = cur[_array_index(tok, len(cur), allow_dash=False)]
        else:
            raise SqlQueryError("pointer_target_missing")
    return cur


def _resolve_parent(doc: Any, pointer: str) -> tuple[Any, str]:
    tokens = _decode_pointer_tokens(pointer)
    if not tokens:
        raise SqlQueryError("cannot_target_root")
    cur = doc
    for tok in tokens[:-1]:
        if isinstance(cur, dict):
            if tok not in cur:
                raise SqlQueryError("pointer_parent_missing")
            cur = cur[tok]
        elif isinstance(cur, list):
            cur = cur[_array_index(tok, len(cur), allow_dash=False)]
        else:
            raise SqlQueryError("pointer_parent_missing")
    return cur, tokens[-1]


def _strict_json_equal(left: Any, right: Any) -> bool:
    """RFC 6902 JSON value equality (distinct from Python's True == 1)."""
    if type(left) is bool or type(right) is bool:
        return type(left) is type(right) and left == right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left == right
    if type(left) is not type(right):
        return False
    if isinstance(left, list):
        return len(left) == len(right) and all(
            _strict_json_equal(a, b) for a, b in zip(left, right)
        )
    if isinstance(left, dict):
        return set(left) == set(right) and all(
            _strict_json_equal(left[k], right[k]) for k in left
        )
    return left == right


def apply_json_patch_dry_run(
    document: Any,
    patch: Sequence[dict],
    *,
    source_date_epoch: int | None = None,
) -> dict:
    """Validate and apply an RFC 6902 JSON Patch atomically on a deep copy (dry-run only)."""
    if not isinstance(patch, list) or len(patch) > MAX_PATCH_OPS:
        raise SqlQueryError("invalid_patch_list")
    ts = deterministic_utc_timestamp(source_date_epoch)
    try:
        before_bytes = _canonical(document)
    except ValueError as exc:
        raise SqlQueryError("non_finite_json_constant") from exc
    if len(before_bytes) > MAX_JSON_BYTES:
        raise SqlQueryError("document_too_large")
    working = copy.deepcopy(document)

    def _op_add(target: Any, path: str, value: Any) -> Any:
        if path == "":
            return copy.deepcopy(value)
        parent, key = _resolve_parent(target, path)
        if isinstance(parent, dict):
            parent[key] = copy.deepcopy(value)
        elif isinstance(parent, list):
            idx = _array_index(key, len(parent), allow_dash=True)
            parent.insert(idx, copy.deepcopy(value))
        else:
            raise SqlQueryError("pointer_parent_not_container")
        return target

    def _op_remove(target: Any, path: str) -> tuple[Any, Any]:
        parent, key = _resolve_parent(target, path)
        if isinstance(parent, dict):
            if key not in parent:
                raise SqlQueryError("remove_target_missing")
            return target, parent.pop(key)
        if isinstance(parent, list):
            idx = _array_index(key, len(parent), allow_dash=False)
            return target, parent.pop(idx)
        raise SqlQueryError("pointer_parent_not_container")

    cur_size = len(before_bytes)

    def _checked_size(obj: Any) -> int:
        try:
            size = len(_canonical(obj))
        except ValueError as exc:
            raise SqlQueryError("non_finite_json_constant") from exc
        if size > MAX_JSON_BYTES:
            raise SqlQueryError("patched_document_too_large")
        return size

    for step_idx, op_obj in enumerate(patch):
        if not isinstance(op_obj, dict) or "op" not in op_obj or "path" not in op_obj:
            raise SqlQueryError("invalid_patch_op")
        op = op_obj["op"]
        path = op_obj["path"]
        if type(op) is not str or type(path) is not str:
            raise SqlQueryError("invalid_patch_op")
        if op == "add":
            if "value" not in op_obj:
                raise SqlQueryError("missing_patch_value")
            val_size = _checked_size(op_obj["value"])
            if cur_size + val_size > MAX_JSON_BYTES * 2:
                raise SqlQueryError("patched_document_too_large")
            working = _op_add(working, path, op_obj["value"])
            cur_size = _checked_size(working)
        elif op == "remove":
            working, _removed = _op_remove(working, path)
            cur_size = _checked_size(working)
        elif op == "replace":
            if "value" not in op_obj:
                raise SqlQueryError("missing_patch_value")
            _checked_size(op_obj["value"])
            if path == "":
                working = copy.deepcopy(op_obj["value"])
            else:
                parent, key = _resolve_parent(working, path)
                if isinstance(parent, dict):
                    if key not in parent:
                        raise SqlQueryError("replace_target_missing")
                    parent[key] = copy.deepcopy(op_obj["value"])
                elif isinstance(parent, list):
                    idx = _array_index(key, len(parent), allow_dash=False)
                    parent[idx] = copy.deepcopy(op_obj["value"])
                else:
                    raise SqlQueryError("pointer_parent_not_container")
            cur_size = _checked_size(working)
        elif op == "move":
            if "from" not in op_obj or type(op_obj["from"]) is not str:
                raise SqlQueryError("missing_patch_from")
            from_p = op_obj["from"]
            from_tokens = _decode_pointer_tokens(from_p)
            path_tokens = _decode_pointer_tokens(path)
            # RFC 6902 §4.4: source must exist, and cannot move into a proper child of itself.
            resolve_json_pointer(working, from_p)
            if len(path_tokens) > len(from_tokens) and path_tokens[:len(from_tokens)] == from_tokens:
                raise SqlQueryError("move_into_child_forbidden")
            if path_tokens == from_tokens:
                continue
            working, val = _op_remove(working, from_p)
            working = _op_add(working, path, val)
            cur_size = _checked_size(working)
        elif op == "copy":
            if "from" not in op_obj or type(op_obj["from"]) is not str:
                raise SqlQueryError("missing_patch_from")
            val = resolve_json_pointer(working, op_obj["from"])
            val_size = _checked_size(val)
            # Fail before copy.deepcopy when appending the copied subtree would exceed MAX_JSON_BYTES.
            if path != "" and cur_size + val_size > MAX_JSON_BYTES:
                raise SqlQueryError("patched_document_too_large")
            working = _op_add(working, path, val)
            cur_size = _checked_size(working)
        elif op == "test":
            if "value" not in op_obj:
                raise SqlQueryError("missing_patch_value")
            actual = resolve_json_pointer(working, path)
            if not _strict_json_equal(actual, op_obj["value"]):
                raise SqlQueryError(f"test_op_failed_at_{step_idx}")
        else:
            raise SqlQueryError("unsupported_patch_op")

    try:
        after_bytes = _canonical(working)
    except ValueError as exc:
        raise SqlQueryError("non_finite_json_constant") from exc
    if len(after_bytes) > MAX_JSON_BYTES:
        raise SqlQueryError("patched_document_too_large")

    proposal = {
        "schema": JSON_PATCH_SCHEMA,
        "claim": "dry_run_atomic_patch_not_applied",
        "op_count": len(patch),
        "before_sha256": hashlib.sha256(before_bytes).hexdigest(),
        "after_sha256": hashlib.sha256(after_bytes).hexdigest(),
        "timestamp": ts,
        "after_document": working,
    }
    proposal["proposal_sha256"] = hashlib.sha256(_canonical(proposal)).hexdigest()
    return proposal


# ---------------------------------------------------------------------------
# 3. OOPS! Ontology Pitfall Linter (over vault_ontology declaration dicts)
# ---------------------------------------------------------------------------

def lint_ontology_pitfalls(ontology: dict) -> dict:
    """Detect structural ontology pitfalls (OOPS! pattern) without mutating vault_ontology."""
    if not isinstance(ontology, dict):
        raise SqlQueryError("invalid_ontology")
    entities = ontology.get("entities", [])
    relations = ontology.get("relations", [])
    links = ontology.get("links", [])
    metrics = ontology.get("metrics", [])
    if not all(isinstance(x, list) for x in (entities, relations, links, metrics)):
        raise SqlQueryError("invalid_ontology_collections")

    findings: list[dict] = []
    entity_types: dict[str, str] = {}
    referenced_entities: set[str] = set()
    label_owners: dict[str, list[str]] = {}

    for ent in entities:
        if not isinstance(ent, dict) or "id" not in ent:
            continue
        eid = str(ent["id"])
        entity_types[eid] = str(ent.get("type", ""))
        names = [str(ent.get("label", ""))] + [str(a) for a in (ent.get("aliases") or [])]
        for nm in names:
            norm = nm.strip().casefold()
            if norm:
                label_owners.setdefault(norm, []).append(f"entity:{eid}")

    rel_meta: dict[str, dict] = {}
    for rel in relations:
        if isinstance(rel, dict) and "id" in rel:
            rel_meta[str(rel["id"])] = rel

    adj: dict[str, list[str]] = {}
    for lnk in links:
        if not isinstance(lnk, dict):
            continue
        lid = str(lnk.get("id", ""))
        subj = str(lnk.get("subject", ""))
        pred = str(lnk.get("predicate", ""))
        obj = str(lnk.get("object", ""))
        if subj:
            referenced_entities.add(subj)
        if obj:
            referenced_entities.add(obj)
        if subj and obj:
            adj.setdefault(subj, []).append(obj)
        if subj and subj == obj:
            findings.append({
                "pitfall": "P04_SELF_LOOP_LINK",
                "target": lid or f"{subj}->{obj}",
                "detail": "link connects an entity to itself",
            })
        if pred in rel_meta:
            rm = rel_meta[pred]
            dom = str(rm.get("domain", ""))
            rng = str(rm.get("range", ""))
            if dom and subj in entity_types and entity_types[subj] and entity_types[subj] != dom:
                findings.append({
                    "pitfall": "P03_DOMAIN_RANGE_MISMATCH",
                    "target": lid or subj,
                    "detail": f"subject type {entity_types[subj]} != declared domain {dom}",
                })
            if rng and obj in entity_types and entity_types[obj] and entity_types[obj] != rng:
                findings.append({
                    "pitfall": "P03_DOMAIN_RANGE_MISMATCH",
                    "target": lid or obj,
                    "detail": f"object type {entity_types[obj]} != declared range {rng}",
                })

    # P01: Isolated entities.
    for eid in sorted(entity_types):
        if eid not in referenced_entities:
            findings.append({
                "pitfall": "P01_ISOLATED_ENTITY",
                "target": eid,
                "detail": "entity participates in zero links",
            })

    # P06: Metric slot completeness + synonym tracking.
    required_metric_slots = ("definition", "unit", "grain", "population", "aggregation")
    for met in metrics:
        if not isinstance(met, dict) or "id" not in met:
            continue
        mid = str(met["id"])
        names = [str(met.get("label", ""))] + [str(a) for a in (met.get("aliases") or [])]
        for nm in names:
            norm = nm.strip().casefold()
            if norm:
                label_owners.setdefault(norm, []).append(f"metric:{mid}")
        missing = [s for s in required_metric_slots if not str(met.get(s, "")).strip()]
        if missing:
            findings.append({
                "pitfall": "P06_MISSING_METRIC_SLOTS",
                "target": mid,
                "detail": f"missing metric slots: {', '.join(missing)}",
            })

    # P02: Synonym / label collisions across distinct records.
    for norm_label, owners in sorted(label_owners.items()):
        uniq = sorted(set(owners))
        if len(uniq) >= 2:
            findings.append({
                "pitfall": "P02_SYNONYM_COLLISION",
                "target": norm_label,
                "detail": f"shared label/alias across {', '.join(uniq)}",
            })

    # P05: Directed cycles in links (iterative 3-color DFS).
    color: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done
    cycle_nodes: set[str] = set()
    for start in sorted(adj):
        if color.get(start, 0) != 0:
            continue
        stack: list[tuple[str, int]] = [(start, 0)]
        color[start] = 1
        while stack:
            node, idx = stack[-1]
            nbrs = adj.get(node, ())
            if idx < len(nbrs):
                stack[-1] = (node, idx + 1)
                nxt = nbrs[idx]
                st = color.get(nxt, 0)
                if st == 1:
                    cycle_nodes.add(nxt)
                elif st == 0:
                    color[nxt] = 1
                    stack.append((nxt, 0))
            else:
                color[node] = 2
                stack.pop()
    for node in sorted(cycle_nodes):
        findings.append({
            "pitfall": "P05_RELATION_CYCLE",
            "target": node,
            "detail": "node lies on a directed relation cycle",
        })

    counts: dict[str, int] = {}
    for f in findings:
        counts[f["pitfall"]] = counts.get(f["pitfall"], 0) + 1

    return {
        "schema": ONTOLOGY_PITFALL_SCHEMA,
        "claim": "structural_pitfall_lint_not_semantic_truth",
        "ontology_id": ontology.get("ontology_id"),
        "pitfall_count": len(findings),
        "counts_by_pitfall": dict(sorted(counts.items())),
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# 4. AstroQ 8-Class Generational Revisit Diff & Korean Char N-Gram Entity Matcher
# ---------------------------------------------------------------------------

def compare_generations(
    before: dict[str, dict],
    after: dict[str, dict],
) -> dict:
    """Classify per-item evaluation/recall changes into AstroQ's 8 revisit classes.

    Each item maps ``item_id`` to ``{"found": bool, "misread": bool (opt), "flagged": bool (opt)}``.
    Never hides ``vanished`` or ``misread_introduced`` regressions inside aggregate totals.
    """
    if not isinstance(before, dict) or not isinstance(after, dict):
        raise SqlQueryError("invalid_generation_maps")

    buckets: dict[str, list[str]] = {cls: [] for cls in _REVISIT_CLASSES}
    all_ids = sorted(set(before) | set(after))

    for item_id in all_ids:
        b = before.get(item_id)
        a = after.get(item_id)
        if b is not None and not isinstance(b, dict):
            raise SqlQueryError("invalid_generation_item")
        if a is not None and not isinstance(a, dict):
            raise SqlQueryError("invalid_generation_item")

        if a is not None and bool(a.get("flagged", False)):
            buckets["flagged"].append(item_id)
            continue
        if b is None and a is not None:
            buckets["appeared"].append(item_id)
            continue
        if b is not None and a is None:
            buckets["vanished"].append(item_id)
            continue

        assert b is not None and a is not None
        b_found = bool(b.get("found", False))
        a_found = bool(a.get("found", False))
        b_mis = bool(b.get("misread", False))
        a_mis = bool(a.get("misread", False))

        if not b_mis and a_mis:
            buckets["misread_introduced"].append(item_id)
        elif b_found and not a_found:
            buckets["vanished"].append(item_id)
        elif b_mis and not a_mis:
            buckets["misread_eliminated"].append(item_id)
        elif not b_found and a_found:
            buckets["revealed"].append(item_id)
        elif b_found and a_found:
            buckets["stable_pass"].append(item_id)
        else:
            buckets["stable_miss"].append(item_id)

    counts = {cls: len(buckets[cls]) for cls in _REVISIT_CLASSES}
    regressions = counts["vanished"] + counts["misread_introduced"]
    return {
        "schema": REVISIT_DIFF_SCHEMA,
        "claim": "per_item_eight_class_diff_never_masks_regressions",
        "total_items": len(all_ids),
        "counts": counts,
        "has_regressions": regressions > 0,
        "regression_count": regressions,
        "items": buckets,
    }


def korean_entity_ngrams(text: str, *, n: int = 2) -> frozenset[str]:
    """Character n-grams over NFC-normalized Hangul/alphanumeric entity mentions (Hindsight pattern)."""
    if type(text) is not str or type(n) is not int or not 2 <= n <= 4:
        raise SqlQueryError("invalid_ngram_args")
    norm = re.sub(r"[^0-9a-z가-힣]+", "", unicodedata.normalize("NFC", text).casefold())
    if not norm:
        return frozenset()
    if len(norm) < n:
        return frozenset({norm})
    return frozenset(norm[i:i + n] for i in range(len(norm) - n + 1))


def korean_entity_similarity(left: str, right: str, *, n: int = 2) -> float:
    """Containment-aware char n-gram similarity for Korean entity resolution (e.g. '김민지' vs '민지')."""
    a = korean_entity_ngrams(left, n=n)
    b = korean_entity_ngrams(right, n=n)
    if not a or not b:
        return 0.0
    shared = len(a & b)
    containment = shared / min(len(a), len(b))
    jaccard = shared / len(a | b)
    return round(0.5 * (containment + jaccard), 6)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Opt-in sandboxed SQLite derived query, RFC 6902 dry-run JSON Patch, OOPS! ontology linter, and 8-class revisit diff."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    q = sub.add_parser("query", help="run read-only SELECT/WITH SQL over ephemeral vault SQLite index")
    q.add_argument("--vault", type=Path, required=True)
    q.add_argument("--sql", required=True)
    q.add_argument("--limit", type=int, default=MAX_SQL_ROWS)
    q.add_argument("--source-date-epoch", type=int, default=None)

    p = sub.add_parser("patch-dry-run", help="validate and preview an RFC 6902 JSON Patch atomically")
    p.add_argument("--document", type=Path, required=True)
    p.add_argument("--patch", type=Path, required=True)
    p.add_argument("--source-date-epoch", type=int, default=None)

    ont = sub.add_parser("lint-ontology", help="run OOPS! pitfall linter on an ontology JSON file")
    ont.add_argument("--ontology", type=Path, required=True)

    rev = sub.add_parser("revisit-diff", help="compute 8-class generational diff between two JSON outcome maps")
    rev.add_argument("--before", type=Path, required=True)
    rev.add_argument("--after", type=Path, required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "query":
            res = query_vault_sql(
                args.vault,
                args.sql,
                limit=args.limit,
                source_date_epoch=args.source_date_epoch,
            )
            print(json.dumps(res, ensure_ascii=False, indent=2, allow_nan=False))
            return 0
        if args.command == "patch-dry-run":
            doc_raw = args.document.read_bytes()
            patch_raw = args.patch.read_bytes()
            if len(doc_raw) > MAX_JSON_BYTES or len(patch_raw) > MAX_JSON_BYTES:
                raise SqlQueryError("input_too_large")
            res = apply_json_patch_dry_run(
                json.loads(doc_raw.decode("utf-8"), parse_constant=_reject_json_constant),
                json.loads(patch_raw.decode("utf-8"), parse_constant=_reject_json_constant),
                source_date_epoch=args.source_date_epoch,
            )
            print(json.dumps(res, ensure_ascii=False, indent=2, allow_nan=False))
            return 0
        if args.command == "lint-ontology":
            raw = args.ontology.read_bytes()
            if len(raw) > MAX_JSON_BYTES:
                raise SqlQueryError("input_too_large")
            res = lint_ontology_pitfalls(
                json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
            )
            print(json.dumps(res, ensure_ascii=False, indent=2, allow_nan=False))
            return 1 if res["pitfall_count"] else 0
        b_raw = args.before.read_bytes()
        a_raw = args.after.read_bytes()
        if len(b_raw) > MAX_JSON_BYTES or len(a_raw) > MAX_JSON_BYTES:
            raise SqlQueryError("input_too_large")
        res = compare_generations(
            json.loads(b_raw.decode("utf-8"), parse_constant=_reject_json_constant),
            json.loads(a_raw.decode("utf-8"), parse_constant=_reject_json_constant),
        )
        print(json.dumps(res, ensure_ascii=False, indent=2, allow_nan=False))
        return 1 if res["has_regressions"] else 0
    except (SqlQueryError, sqlite3.DatabaseError, OSError, TypeError, ValueError) as exc:
        code = str(exc) if isinstance(exc, SqlQueryError) else "sql_query_unavailable"
        print(json.dumps({"schema": SQL_QUERY_SCHEMA, "error": code}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
