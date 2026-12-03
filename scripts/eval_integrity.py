#!/usr/bin/env python3
"""Strict multi-run evaluation aggregation integrity and synthetic scale-extrapolation probe.

Independently engineered in Python 3.10+ standard library from the evaluation
collection and length/capacity extrapolation methodology described in Regan et al.,
"Continuous Memory Machines" (arXiv:2610.07907, SakanaAI/continuous-memory-machines;
zero upstream code copied):

1. ``aggregate_seeded_runs`` enforces five fail-closed collection invariants:
   - Duplicate ``(group_id, seed)`` entries at the same precision tier are rejected.
   - ``n_valid < 2`` sets ``sample_std = None``, ``ddof = None``, and
     ``uncertainty_valid = False`` (never reporting single-run ``std = 0.0`` as an
     uncertainty estimate).
   - Missing primary metrics are never inferred or imputed from surrogate metrics;
     present surrogates are explicitly listed under ``ignored_surrogate_metrics``.
   - Cherry-picked endpoints (``peak``, ``best``, ``ema``) are rejected; only
     ``final_current`` observations are eligible.
   - ``full_precision`` records deterministically take precedence over
     ``rounded_continuation`` logs for the same ``(group_id, seed)``.
2. ``evaluate_scale_extrapolation`` measures offline bilingual retrieval rank and
   context inclusion across increasing synthetic vault sizes using production
   ``vault_retrieval.retrieve()``, while verifying vault tree immutability before
   and after every probe.

Zero network access, zero external models, zero user-vault reads or edits.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import time
from typing import Any, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "skills" / "agentic-vault" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

AGGREGATE_SCHEMA = "agentic-vault/eval-aggregation-integrity/v1"
SCALE_SWEEP_SCHEMA = "agentic-vault/eval-scale-extrapolation/v1"

MAX_JSON_BYTES = 1024 * 1024
MAX_RECORDS = 1000
MAX_DEPTH = 16
MAX_SCALE_TIERS = 6
MAX_SCALE_NOTES = 256
MAX_TOKENS = 4096

ELIGIBLE_CHECKPOINT_POLICY = "final_current"
CHERRY_PICKED_POLICIES = frozenset({"peak", "best", "ema"})
ALLOWED_CHECKPOINT_POLICIES = frozenset({ELIGIBLE_CHECKPOINT_POLICY, *CHERRY_PICKED_POLICIES})
ALLOWED_PRECISION_TIERS = ("full_precision", "rounded_continuation")
ALLOWED_BACKENDS = ("lexical", "bm25", "hybrid")

ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}\Z")
ALLOWED_ERROR_CODES = frozenset(
    {
        "invalid_arguments",
        "unsafe_input_path",
        "input_unreadable",
        "input_unreadable_or_invalid_json",
        "duplicate_json_key",
        "invalid_json",
        "input_limit",
        "invalid_input",
        "unsupported_schema",
        "duplicate_seed",
        "cherry_picked_endpoint",
        "invalid_precision_tier",
        "invalid_scale_options",
        "scale_probe_failed",
    }
)


class IntegrityError(ValueError):
    """Content-free validation or integrity error code."""


def _fail(code: str = "invalid_input") -> None:
    raise IntegrityError(code if code in ALLOWED_ERROR_CODES else "invalid_input")


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def _safe_id(value: Any, *, code: str = "invalid_input") -> str:
    if type(value) is not str or ID_RE.fullmatch(value) is None:
        _fail(code)
    return value


def _strict_int(value: Any, *, minimum: int = 0, maximum: int = 10**9, code: str = "invalid_input") -> int:
    if type(value) is not int or not (minimum <= value <= maximum):
        _fail(code)
    return value


def _finite_number(value: Any, *, code: str = "invalid_input") -> float:
    if type(value) not in (int, float) or not (-10**12 <= value <= 10**12) or not math.isfinite(value):
        _fail(code)
    out = float(value)
    return 0.0 if out == 0.0 else out


def _bounded_tree(value: Any) -> None:
    pending: list[tuple[Any, int]] = [(value, 0)]
    nodes = 0
    while pending:
        item, depth = pending.pop()
        nodes += 1
        if nodes > 25000 or depth > MAX_DEPTH:
            _fail("input_limit")
        if type(item) is dict:
            if len(item) > 128:
                _fail("input_limit")
            for k, v in item.items():
                if type(k) is not str or not k or len(k) > 128:
                    _fail("invalid_input")
                if any(ord(c) < 32 or 0xD800 <= ord(c) <= 0xDFFF for c in k):
                    _fail("invalid_input")
                pending.append((v, depth + 1))
        elif type(item) is list:
            if len(item) > MAX_RECORDS:
                _fail("input_limit")
            pending.extend((child, depth + 1) for child in item)
        elif type(item) is str:
            if len(item) > 4096:
                _fail("input_limit")
            if any(ord(c) < 32 or 0xD800 <= ord(c) <= 0xDFFF for c in item):
                _fail("invalid_input")
        elif item is None or type(item) is bool:
            pass
        elif type(item) in (int, float):
            if not (-10**12 <= item <= 10**12) or not math.isfinite(item):
                _fail("invalid_input")
        else:
            _fail("invalid_input")
    if len(_canonical_json(value).encode("utf-8")) > MAX_JSON_BYTES:
        _fail("input_limit")


def _safe_path(path: str | os.PathLike[str]) -> Path:
    try:
        raw = os.fspath(path)
    except TypeError:
        _fail("unsafe_input_path")
    if type(raw) is not str or not raw or len(raw) > 4096:
        _fail("unsafe_input_path")
    normalized = raw.replace("\\", "/")
    if normalized.startswith("//") or any(ord(c) < 32 or 0xD800 <= ord(c) <= 0xDFFF for c in normalized):
        _fail("unsafe_input_path")
    if len(normalized) >= 2 and normalized[1] == ":" and normalized[0].isascii() and normalized[0].isalpha():
        if len(normalized) < 3 or normalized[2] != "/":
            _fail("unsafe_input_path")
        normalized = normalized[2:]
    reserved = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    reserved.update(prefix + digit for prefix in ("COM", "LPT") for digit in "123456789\u00b9\u00b2\u00b3")
    for component in normalized.split("/"):
        if component in ("", ".", ".."):
            continue
        if (
            any(c in component for c in ':<>"|?*')
            or component.endswith((".", " "))
            or component.split(".")[0].upper() in reserved
        ):
            _fail("unsafe_input_path")
    result = Path(raw).absolute()
    for component in (result, *result.parents):
        try:
            info = component.lstat()
        except OSError:
            _fail("input_unreadable")
        if stat.S_ISLNK(info.st_mode) or (
            getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        ):
            _fail("unsafe_input_path")
    return result


def _stamp(info: os.stat_result) -> tuple[int, int, int, int, int]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_nlink


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            _fail("duplicate_json_key")
        out[key] = val
    return out


def _json_number(token: str) -> int | float:
    if len(token) > 32:
        _fail("input_limit")
    result: int | float = float(token) if any(ch in token for ch in ".eE") else int(token)
    if not math.isfinite(result) or not (-10**12 <= result <= 10**12):
        _fail("invalid_input")
    return result


def _check_json_depth(raw: str) -> None:
    depth = 0
    in_string = False
    escaped = False
    for ch in raw:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            if depth > MAX_DEPTH:
                _fail("input_limit")
        elif ch in "]}":
            depth -= 1


def load_json_bounded(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Read one explicitly named local regular JSON file, fail-closed on links and duplicates."""
    safe = _safe_path(path)
    fd: int | None = None
    try:
        before = safe.lstat()
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            _fail("unsafe_input_path")
        if before.st_size > MAX_JSON_BYTES:
            _fail("input_limit")
        fd = os.open(
            safe,
            os.O_RDONLY
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0),
        )
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or _stamp(before) != _stamp(info):
            _fail("unsafe_input_path")
        if info.st_size > MAX_JSON_BYTES:
            _fail("input_limit")
        with os.fdopen(fd, "rb") as handle:
            fd = None
            raw = handle.read(MAX_JSON_BYTES + 1)
            after = os.fstat(handle.fileno())
        final = safe.lstat()
        if (
            _stamp(info) != _stamp(after)
            or _stamp(after) != _stamp(final)
            or info.st_ctime_ns != after.st_ctime_ns
            or before.st_ctime_ns != final.st_ctime_ns
        ):
            _fail("unsafe_input_path")
        _safe_path(safe)
        if len(raw) > MAX_JSON_BYTES:
            _fail("input_limit")
        decoded = raw.decode("utf-8")
        _check_json_depth(decoded)
        parsed = json.loads(
            decoded,
            object_pairs_hook=_unique_object,
            parse_int=_json_number,
            parse_float=_json_number,
            parse_constant=lambda _: _fail("invalid_json"),
        )
    except IntegrityError:
        raise
    except (OSError, UnicodeError, RecursionError, json.JSONDecodeError):
        _fail("input_unreadable_or_invalid_json")
    finally:
        if fd is not None:
            os.close(fd)
    if type(parsed) is not dict:
        _fail("invalid_input")
    _bounded_tree(parsed)
    return parsed


def _validate_record(rec: Any) -> dict[str, Any]:
    if type(rec) is not dict:
        _fail("invalid_input")
    required = {"group_id", "seed", "checkpoint_policy", "precision_tier", "metrics"}
    optional = {"source_run", "final_epoch"}
    keys = set(rec)
    if not required <= keys or keys - required - optional:
        _fail("invalid_input")
    group_id = _safe_id(rec["group_id"])
    seed = _strict_int(rec["seed"], minimum=0, maximum=10**9)
    policy = rec["checkpoint_policy"]
    if type(policy) is not str or policy not in ALLOWED_CHECKPOINT_POLICIES:
        _fail("invalid_input")
    if policy in CHERRY_PICKED_POLICIES:
        _fail("cherry_picked_endpoint")
    tier = rec["precision_tier"]
    if type(tier) is not str or tier not in ALLOWED_PRECISION_TIERS:
        _fail("invalid_precision_tier")
    metrics = rec["metrics"]
    if type(metrics) is not dict or not metrics or len(metrics) > 32:
        _fail("invalid_input")
    cleaned_metrics: dict[str, float | None] = {}
    for mk, mv in metrics.items():
        _safe_id(mk)
        if mv is None:
            cleaned_metrics[mk] = None
        else:
            cleaned_metrics[mk] = _finite_number(mv)
    source_run = _safe_id(rec["source_run"]) if "source_run" in rec else None
    final_epoch = _strict_int(rec["final_epoch"], minimum=0, maximum=10**9) if "final_epoch" in rec else None
    return {
        "group_id": group_id,
        "seed": seed,
        "checkpoint_policy": policy,
        "precision_tier": tier,
        "metrics": cleaned_metrics,
        "source_run": source_run,
        "final_epoch": final_epoch,
    }


def select_authoritative_observations(
    records: Sequence[Mapping[str, Any]],
) -> tuple[dict[tuple[str, int], dict[str, Any]], int]:
    """Deduplicate (group_id, seed) allowing full_precision to supersede rounded_continuation.

    Rejects duplicate entries at the same precision tier fail-closed with
    ``IntegrityError('duplicate_seed')`` and rejects cherry-picked endpoints
    (``peak``, ``best``, ``ema``) with ``IntegrityError('cherry_picked_endpoint')``.
    """
    if isinstance(records, (str, bytes)) or not isinstance(records, Sequence) or len(records) > MAX_RECORDS:
        _fail("invalid_input")
    by_key_tier: dict[tuple[str, int], dict[str, dict[str, Any]]] = {}
    for raw in records:
        rec = _validate_record(raw)
        key = (rec["group_id"], rec["seed"])
        tier_map = by_key_tier.setdefault(key, {})
        if rec["precision_tier"] in tier_map:
            _fail("duplicate_seed")
        tier_map[rec["precision_tier"]] = rec

    selected: dict[tuple[str, int], dict[str, Any]] = {}
    superseded_rounded = 0
    for key, tier_map in by_key_tier.items():
        if "full_precision" in tier_map:
            selected[key] = tier_map["full_precision"]
            if "rounded_continuation" in tier_map:
                superseded_rounded += 1
        else:
            selected[key] = tier_map["rounded_continuation"]
    return selected, superseded_rounded


def aggregate_seeded_runs(pack: Mapping[str, Any], *, require_complete: bool = False) -> dict[str, Any]:
    """Aggregate multi-seed evaluation runs under strict non-fabrication invariants."""
    if type(require_complete) is not bool:
        _fail("invalid_input")
    if type(pack) is not dict:
        _fail("invalid_input")
    _bounded_tree(pack)
    required = {"schema_version", "primary_metric", "records"}
    optional = {"expected_seeds", "allow_rounded_fallback"}
    keys = set(pack)
    if not required <= keys or keys - required - optional:
        _fail("invalid_input")
    if type(pack["schema_version"]) is not int or pack["schema_version"] != 1:
        _fail("unsupported_schema")
    primary_metric = _safe_id(pack["primary_metric"])
    allow_rounded = pack.get("allow_rounded_fallback", True)
    if type(allow_rounded) is not bool:
        _fail("invalid_input")

    expected_seeds: list[int] | None = None
    if "expected_seeds" in pack and pack["expected_seeds"] is not None:
        raw_seeds = pack["expected_seeds"]
        if type(raw_seeds) is not list or not raw_seeds or len(raw_seeds) > MAX_RECORDS:
            _fail("invalid_input")
        parsed_seeds = [_strict_int(s, minimum=0, maximum=10**9) for s in raw_seeds]
        if len(set(parsed_seeds)) != len(parsed_seeds):
            _fail("duplicate_seed")
        expected_seeds = sorted(parsed_seeds)

    records = pack["records"]
    if type(records) is not list or not records or len(records) > MAX_RECORDS:
        _fail("invalid_input")

    selected, superseded_rounded = select_authoritative_observations(records)
    by_group: dict[str, list[dict[str, Any]]] = {}
    for (_, _), rec in sorted(selected.items()):
        by_group.setdefault(rec["group_id"], []).append(rec)

    groups_out: dict[str, dict[str, Any]] = {}
    failures: list[str] = []
    warnings: list[str] = []

    for group_id, g_records in sorted(by_group.items()):
        valid_values: list[float] = []
        complete_seeds: list[int] = []
        missing_metric_seeds: list[int] = []
        rounded_only_seeds: list[int] = []
        ignored_surrogates: set[str] = set()
        group_warnings: list[str] = []

        for rec in sorted(g_records, key=lambda r: r["seed"]):
            seed = rec["seed"]
            if rec["precision_tier"] == "rounded_continuation":
                rounded_only_seeds.append(seed)
            val = rec["metrics"].get(primary_metric)
            if val is None:
                missing_metric_seeds.append(seed)
                for mk, mv in rec["metrics"].items():
                    if mk != primary_metric and mv is not None:
                        ignored_surrogates.add(mk)
            else:
                valid_values.append(val)
                complete_seeds.append(seed)

        n_valid = len(valid_values)
        if n_valid >= 1:
            raw_mean = sum(valid_values) / n_valid
            mean_val: float | None = round(raw_mean, 12)
            if mean_val == 0.0:
                mean_val = 0.0
        else:
            raw_mean = 0.0
            mean_val = None
        if n_valid >= 2:
            variance = sum((v - raw_mean) ** 2 for v in valid_values) / (n_valid - 1)
            std_val: float | None = round(math.sqrt(max(0.0, variance)), 12)
            if std_val == 0.0:
                std_val = 0.0
            ddof_val: int | None = 1
            uncertainty_valid = True
        else:
            std_val = None
            ddof_val = None
            uncertainty_valid = False
            group_warnings.append("insufficient_seeds_for_uncertainty")

        if missing_metric_seeds:
            group_warnings.append("missing_primary_metric_not_inferred")
        if rounded_only_seeds:
            group_warnings.append("rounded_continuation_only")

        unrecorded_expected: list[int] = []
        unexpected_seeds: list[int] = []
        if expected_seeds is not None:
            observed_set = {rec["seed"] for rec in g_records}
            expected_set = set(expected_seeds)
            unrecorded_expected = sorted(expected_set - observed_set)
            unexpected_seeds = sorted(observed_set - expected_set)
            if unrecorded_expected:
                group_warnings.append("missing_expected_seeds")
            if unexpected_seeds:
                group_warnings.append("unexpected_seed_present")

        if not allow_rounded and rounded_only_seeds:
            failures.append(f"rounded_continuation_disallowed:{group_id}")
        if require_complete:
            if missing_metric_seeds:
                failures.append(f"incomplete_primary_metric:{group_id}:{len(missing_metric_seeds)}")
            if unrecorded_expected:
                failures.append(f"missing_expected_seeds:{group_id}:{len(unrecorded_expected)}")
            if unexpected_seeds:
                failures.append(f"unexpected_seeds:{group_id}:{len(unexpected_seeds)}")

        for w in group_warnings:
            warnings.append(f"{group_id}:{w}")

        groups_out[group_id] = {
            "n_records": len(g_records),
            "n_valid": n_valid,
            "n_missing_metric": len(missing_metric_seeds),
            "complete_seeds": complete_seeds,
            "missing_metric_seeds": missing_metric_seeds,
            "unrecorded_expected_seeds": unrecorded_expected,
            "unexpected_seeds": unexpected_seeds,
            "rounded_only_seeds": rounded_only_seeds,
            "ignored_surrogate_metrics": sorted(ignored_surrogates),
            "mean": mean_val,
            "sample_std": std_val,
            "ddof": ddof_val,
            "uncertainty_valid": uncertainty_valid,
            "warnings": group_warnings,
        }

    passed = not failures
    return {
        "schema": AGGREGATE_SCHEMA,
        "schema_version": 1,
        "passed": passed,
        "status": "passed" if passed else "failed",
        "primary_metric": primary_metric,
        "checkpoint_policy_enforced": ELIGIBLE_CHECKPOINT_POLICY,
        "require_complete": require_complete,
        "allow_rounded_fallback": allow_rounded,
        "input_sha256": _digest(pack),
        "total_input_records": len(records),
        "authoritative_records": len(selected),
        "superseded_rounded_logs": superseded_rounded,
        "groups": groups_out,
        "warnings": warnings,
        "failures": failures,
        "limits": [
            "Duplicate (group_id, seed) observations at the same precision tier fail closed.",
            "Single-seed observations never emit std=0.0 as an uncertainty estimate (sample_std=null, uncertainty_valid=false).",
            "Missing primary metrics are never inferred from surrogate metrics.",
            "Only final_current checkpoint observations are eligible; peak/best/ema endpoints are rejected.",
        ],
    }


def _snapshot_dir_sha256(root: Path) -> str:
    entries: list[list[Any]] = []
    stack = [Path(".")]
    try:
        while stack:
            rel_dir = stack.pop()
            cur = root if rel_dir == Path(".") else root / rel_dir
            meta = cur.lstat()
            if (
                not stat.S_ISDIR(meta.st_mode)
                or stat.S_ISLNK(meta.st_mode)
                or (getattr(meta, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))
            ):
                _fail("unsafe_input_path")
            for child in sorted(cur.iterdir(), key=lambda p: p.name):
                rel = child.name if rel_dir == Path(".") else (rel_dir / child.name).as_posix()
                cmeta = child.lstat()
                if (
                    stat.S_ISLNK(cmeta.st_mode)
                    or (getattr(cmeta, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))
                ):
                    _fail("unsafe_input_path")
                if stat.S_ISDIR(cmeta.st_mode):
                    entries.append(["dir", rel])
                    stack.append(Path(rel))
                elif stat.S_ISREG(cmeta.st_mode):
                    if cmeta.st_nlink != 1:
                        _fail("unsafe_input_path")
                    raw = child.read_bytes()
                    entries.append(["file", rel, len(raw), hashlib.sha256(raw).hexdigest()])
                else:
                    _fail("unsafe_input_path")
    except IntegrityError:
        raise
    except OSError:
        _fail("scale_probe_failed")
    entries.sort(key=lambda row: (row[1], row[0]))
    return _digest(entries)


def evaluate_scale_extrapolation(
    *,
    note_counts: Sequence[int] = (8, 32, 96),
    max_tokens: int = 1500,
    backend: str = "hybrid",
) -> dict[str, Any]:
    """Measure retrieval rank & context inclusion across increasing synthetic vault scales."""
    if isinstance(note_counts, (str, bytes)) or not isinstance(note_counts, Sequence):
        _fail("invalid_scale_options")
    if not (1 <= len(note_counts) <= MAX_SCALE_TIERS):
        _fail("invalid_scale_options")
    counts = [_strict_int(n, minimum=1, maximum=MAX_SCALE_NOTES, code="invalid_scale_options") for n in note_counts]
    if any(counts[i] >= counts[i + 1] for i in range(len(counts) - 1)):
        _fail("invalid_scale_options")
    _strict_int(max_tokens, minimum=1, maximum=MAX_TOKENS, code="invalid_scale_options")
    if type(backend) is not str or backend not in ALLOWED_BACKENDS:
        _fail("invalid_scale_options")

    from vault_healthcheck import estimate_tokens
    from vault_retrieval import retrieve

    target_rel = "20-knowledge/target-retention-policy.md"
    needle_en = "retention_window_days_cobalt_731"
    needle_ko = "보존기간_코발트_731일_정책"
    query_en = "cobalt 731 retention policy"
    query_ko = "코발트 731일 보존기간 정책"

    tiers: list[dict[str, Any]] = []
    try:
        for count in counts:
            with tempfile.TemporaryDirectory(prefix="vault-scale-") as tmpdir:
                vault = Path(tmpdir).resolve()
                (vault / "00-meta").mkdir(parents=True, exist_ok=True)
                (vault / "20-knowledge").mkdir(parents=True, exist_ok=True)
                (vault / "00-meta" / "vault-config.json").write_text(
                    json.dumps({"deny_zones": ["private"], "exclude_dirs": [".git"]}, sort_keys=True),
                    encoding="utf-8",
                )
                (vault / target_rel).write_text(
                    "---\n"
                    'title: "Archive Specification"\n'
                    "type: knowledge\n"
                    "---\n"
                    "# Archive Specification\n\n"
                    f"Cobalt 731 retention policy authoritative rule: {needle_en}.\n"
                    f"코발트 731일 보존기간 정책 공식 기준: {needle_ko}.\n",
                    encoding="utf-8",
                )
                for idx in range(1, count):
                    distractor_rel = f"20-knowledge/distractor-{idx:03d}.md"
                    (vault / distractor_rel).write_text(
                        "---\n"
                        f'title: "General Retention Note {idx:03d}"\n'
                        "type: knowledge\n"
                        "---\n"
                        f"# General Retention Note {idx:03d}\n\n"
                        f"Standard review note {idx:03d} discussing archive retention policy lifecycle and verification.\n"
                        f"일반 보존 정책 검토 메모 {idx:03d}: 백업 주기와 검증 절차를 정리한다.\n",
                        encoding="utf-8",
                    )
                anchor_before = _snapshot_dir_sha256(vault)

                probes: dict[str, dict[str, Any]] = {}
                for lang, query, needle in (("en", query_en, needle_en), ("ko", query_ko, needle_ko)):
                    t0 = time.perf_counter()
                    res = retrieve(vault, query, limit=10, max_tokens=max_tokens, backend=backend)
                    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                    matched_paths = [item["path"] for item in res["matches"]]
                    rank = matched_paths.index(target_rel) + 1 if target_rel in matched_paths else None
                    in_context = needle in res["context"]
                    probes[lang] = {
                        "target_rank": rank,
                        "target_in_top_k": rank is not None,
                        "target_in_context": in_context,
                        "match_count": len(matched_paths),
                        "context_tokens": estimate_tokens(res["context"]),
                        "elapsed_ms": elapsed_ms,
                    }

                anchor_after = _snapshot_dir_sha256(vault)
                tiers.append(
                    {
                        "note_count": count,
                        "anchor_before_sha256": anchor_before,
                        "anchor_after_sha256": anchor_after,
                        "vault_unchanged": anchor_before == anchor_after,
                        "probes": probes,
                    }
                )
    except IntegrityError:
        raise
    except (OSError, ValueError, RuntimeError):
        _fail("scale_probe_failed")

    def _rank_drift(lang: str) -> int | None:
        ranks = [t["probes"][lang]["target_rank"] for t in tiers]
        if any(r is None for r in ranks):
            return None
        return max(ranks) - ranks[0]

    drift_en = _rank_drift("en")
    drift_ko = _rank_drift("ko")
    all_found = all(t["probes"][lang]["target_in_top_k"] for t in tiers for lang in ("en", "ko"))
    all_in_ctx = all(t["probes"][lang]["target_in_context"] for t in tiers for lang in ("en", "ko"))
    all_unchanged = all(t["vault_unchanged"] for t in tiers)
    degraded = (
        (not all_found)
        or (not all_in_ctx)
        or (drift_en is None or drift_en > 0)
        or (drift_ko is None or drift_ko > 0)
    )

    return {
        "schema": SCALE_SWEEP_SCHEMA,
        "schema_version": 1,
        "backend": backend,
        "max_tokens": max_tokens,
        "tiers_evaluated": len(tiers),
        "smallest_tier_notes": counts[0],
        "largest_tier_notes": counts[-1],
        "all_targets_found": all_found,
        "all_targets_in_context": all_in_ctx,
        "all_vaults_unchanged": all_unchanged,
        "max_rank_drift_en": drift_en,
        "max_rank_drift_ko": drift_ko,
        "extrapolation_degraded": degraded,
        "tiers": tiers,
        "limits": {
            "synthetic_only": True,
            "real_vault_input": False,
            "network": False,
            "external_models": False,
            "max_tiers": MAX_SCALE_TIERS,
            "max_notes_per_tier": MAX_SCALE_NOTES,
        },
    }


def demo_aggregate_pack() -> dict[str, Any]:
    """Built-in falsifiable synthetic pack demonstrating all aggregation integrity rules."""
    return {
        "schema_version": 1,
        "primary_metric": "query_accuracy",
        "expected_seeds": [0, 1, 2],
        "records": [
            {
                "group_id": "baseline_v1",
                "seed": 0,
                "checkpoint_policy": "final_current",
                "precision_tier": "rounded_continuation",
                "metrics": {"query_accuracy": 0.80, "mse": 0.12},
                "final_epoch": 100,
            },
            {
                "group_id": "baseline_v1",
                "seed": 0,
                "checkpoint_policy": "final_current",
                "precision_tier": "full_precision",
                "metrics": {"query_accuracy": 0.8125, "mse": 0.118},
                "final_epoch": 100,
            },
            {
                "group_id": "baseline_v1",
                "seed": 1,
                "checkpoint_policy": "final_current",
                "precision_tier": "full_precision",
                "metrics": {"query_accuracy": 0.8375, "mse": 0.105},
                "final_epoch": 100,
            },
            {
                "group_id": "baseline_v1",
                "seed": 2,
                "checkpoint_policy": "final_current",
                "precision_tier": "full_precision",
                "metrics": {"query_accuracy": None, "mse": 0.110},
                "final_epoch": 100,
            },
            {
                "group_id": "single_seed_candidate",
                "seed": 0,
                "checkpoint_policy": "final_current",
                "precision_tier": "full_precision",
                "metrics": {"query_accuracy": 0.90},
                "final_epoch": 100,
            },
        ],
    }


class _StrictParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        _fail("invalid_arguments")


def _parse_counts(raw: str) -> tuple[int, ...]:
    if type(raw) is not str or not raw.strip() or len(raw) > 64:
        _fail("invalid_scale_options")
    parts = [p.strip() for p in raw.split(",")]
    if not parts or any(not re.fullmatch(r"[0-9]+", p) for p in parts):
        _fail("invalid_scale_options")
    return tuple(int(p) for p in parts)


def main(argv: Sequence[str] | None = None) -> int:
    parser = _StrictParser(description=__doc__, allow_abbrev=False)
    sub = parser.add_subparsers(dest="command", required=True, parser_class=_StrictParser)

    p_agg = sub.add_parser("aggregate", help="aggregate multi-seed runs with strict integrity guards")
    p_agg.add_argument("--input", help="explicit local JSON pack path; default runs built-in synthetic demo")
    p_agg.add_argument(
        "--require-complete",
        action="store_true",
        help="fail closed (exit 1) when any expected seed or primary metric is missing",
    )
    p_agg.add_argument("--json", action="store_true", help="emit full JSON report")

    p_scale = sub.add_parser("scale-sweep", help="offline synthetic vault scale-extrapolation probe")
    p_scale.add_argument(
        "--counts",
        default="8,32,96",
        help="comma-separated strictly increasing synthetic note counts (1..256, max 6 tiers)",
    )
    p_scale.add_argument("--max-tokens", type=int, default=1500, help="context token budget (1..4096)")
    p_scale.add_argument(
        "--backend",
        choices=ALLOWED_BACKENDS,
        default="hybrid",
        help="production retrieval backend for synthetic scale sweep",
    )
    p_scale.add_argument("--json", action="store_true", help="emit full JSON report")

    try:
        args = parser.parse_args(argv)
        if args.command == "aggregate":
            pack = load_json_bounded(args.input) if args.input is not None else demo_aggregate_pack()
            report = aggregate_seeded_runs(pack, require_complete=args.require_complete)
            if args.json:
                print(json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False))
            else:
                print(f"Aggregation integrity: status={report['status']} groups={len(report['groups'])}")
                for gid, g in report["groups"].items():
                    print(
                        f"  {gid}: n_valid={g['n_valid']} mean={g['mean']} "
                        f"sample_std={g['sample_std']} uncertainty_valid={g['uncertainty_valid']}"
                    )
            return 0 if report["passed"] else 1
        counts = _parse_counts(args.counts)
        report = evaluate_scale_extrapolation(
            note_counts=counts,
            max_tokens=args.max_tokens,
            backend=args.backend,
        )
        if args.json:
            print(json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False))
        else:
            print(
                f"Scale extrapolation ({report['backend']}): tiers={report['tiers_evaluated']} "
                f"found={report['all_targets_found']} in_context={report['all_targets_in_context']} "
                f"unchanged={report['all_vaults_unchanged']} degraded={report['extrapolation_degraded']}"
            )
        return 0 if (report["all_targets_in_context"] and report["all_vaults_unchanged"]) else 1
    except IntegrityError as exc:
        code = str(exc) if str(exc) in ALLOWED_ERROR_CODES else "invalid_input"
        print("eval_integrity_error:" + code, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
