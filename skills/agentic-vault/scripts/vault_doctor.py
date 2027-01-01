#!/usr/bin/env python3
"""Diagnose session-start context without changing the vault."""
from __future__ import annotations

import argparse
from copy import deepcopy
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType


def _resolve_repo_root() -> Path:
    resolved = Path(__file__).resolve()
    if len(resolved.parents) > 3:
        candidate = resolved.parents[3]
        if (candidate / "hooks" / "session_start.py").is_file():
            return candidate
    env_root = os.environ.get("CLAUDE_PLUGIN_ROOT")
    if env_root:
        candidate = Path(env_root).resolve()
        if (candidate / "hooks" / "session_start.py").is_file():
            return candidate
    return resolved.parents[3] if len(resolved.parents) > 3 else resolved.parent


REPO_ROOT = _resolve_repo_root()
HOOK_PATH = REPO_ROOT / "hooks" / "session_start.py"
TRUST_BOUNDARY = "diagnosis_only_host_hook_execution_unverified"

# Opt-in host version check (--host-version). Claude Code 2.1.295 fixed an
# async SessionStart hook's unchanged context being added again on every
# resume; this plugin registers an async healthcheck SessionStart hook.
HOST_NAME = "claude-code"
HOST_RECOMMENDED_MIN_PARTS = (2, 1, 295)
HOST_RECOMMENDED_MIN = ".".join(str(part) for part in HOST_RECOMMENDED_MIN_PARTS)
# `claude --version` may run this long; a killed launcher then gets at most the
# reap bound, so the whole probe stays within 5 seconds.
HOST_VERSION_TIMEOUT_SECONDS = 4.0
HOST_VERSION_REAP_SECONDS = 1.0
HOST_VERSION_PARSE_BYTES = 4096
HOST_TRUST_BOUNDARY = "path_executable_version_only_running_host_unverified"
_HOST_VERSION_LINE = re.compile(r"([0-9]{1,9})\.([0-9]{1,9})\.([0-9]{1,9})(?:[ \t].*)?")
_HOST_NEXT_ACTIONS = {
    "ok": "none",
    "below_recommended": "update_claude_code",
    "unavailable": "check_claude_version_manually",
    "unparsed": "check_claude_version_manually",
}


def _load_hook() -> ModuleType | None:
    if not HOOK_PATH.is_file():
        return None
    spec = importlib.util.spec_from_file_location("agentic_vault_session_hook", HOOK_PATH)
    if spec is None or spec.loader is None:  # pragma: no cover - installation guard
        raise RuntimeError("session hook unavailable")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


session_hook = _load_hook()

from vault_healthcheck import (
    DEFAULT_CONFIG,
    DEFAULT_FRONTMATTER_EXEMPT_PATHS,
    DEFAULT_FRONTMATTER_ROOTS,
    HealthcheckError,
    KNOWN_CONFIG_KEYS,
    config_key_display,
    estimate_tokens,
    unknown_config_keys,
    validate_config,
)
from vault_paths import resolve_note_path
from vault_worktrees import checked_note_path


SECTION_SPECS = (
    (
        "handoff", "handoff_note", "handoff_max_tokens",
        session_hook.HANDOFF_HEADER if session_hook is not None else "=== SESSION HANDOFF (직전 세션 인계) ===",
    ),
    (
        "hot", "hot_note", "hot_max_tokens",
        session_hook.HOT_HEADER if session_hook is not None else "=== HOT CONTEXT ===",
    ),
)
WARNING_STATES = {"missing", "empty", "truncated", "budget_too_small"}
FATAL_STATES = {"unreadable", "unsafe_path"}

# Nested config keys verified against engine validators (vault_healthcheck.py,
# vault_recall.RECALL_SETTING_KEYS, vault_handoff_fold.py) frequently misplaced
# at the top level of vault-config.json.
_MISPLACED_CONFIG_KEYS: dict[str, str] = {
    "levels": "warning_policy",
    "certificate": "warning_policy",
    "confirm": "gates.<action>",
    "log": "gates.<action>",
    "repeat": "gates.<action>",
    "probation_days": "gates.<action>",
    "deny": "gates.<action>",
    "priority_paths": "recall",
    "max_total_read_bytes": "recall",
    "type": "enums",
    "status": "enums",
    "ai_priority": "enums",
    "unresolved_prefixes": "handoff_fold",
    "protect_titles": "handoff_fold",
}

# CLI-only runtime flags that must be passed on the command line rather than stored in vault-config.json.
_CLI_ONLY_CONFIG_KEYS: dict[str, str] = {
    "top_k": "--top-k",
    "expand_links": "--expand-links",
    "max_tokens": "--max-tokens",
    "max_untrusted_results": "--max-untrusted-results",
    "dry_run": "--dry-run",
    "strict_exit": "--strict-exit",
    "require_vault": "--require-vault",
    "include_blast_radius": "--include-blast-radius",
    "corroboration_boost": "--corroboration-boost",
    "skeletonize_siblings": "--skeletonize-siblings",
    "require_distilled_sources": "--require-distilled-sources",
    "check_surface_consistency": "--check-surface-consistency",
    "readback_dir": "--readback-dir",
    "no_verify": "--no-verify",
    "apply": "--apply",
    "overwrite": "--overwrite",
    "staged": "--staged",
    "explain_config": "--explain-config",
}

CONFIG_EXPLAIN_SCHEMA = "agentic-vault/config-explain/v1"
CONFIG_EXPLAIN_TRUST_BOUNDARY = "config_provenance_and_counts_only_no_raw_values"
CONFIG_EXPLAIN_UNAVAILABLE = {
    "schema": CONFIG_EXPLAIN_SCHEMA,
    "status": "unavailable",
    "reason_code": "probe_failed",
    "counts": {"written": 0, "default": 0, "implicit": 0},
    "unknown_key_count": 0,
    "entries": [],
    "trust_boundary": CONFIG_EXPLAIN_TRUST_BOUNDARY,
}
_EXPLAIN_INT_DEFAULT_KEYS = frozenset({
    "frontmatter_max_lines",
    "stale_days",
    "rules_max_lines",
    "hot_max_tokens",
    "handoff_max_tokens",
    "anchor_drift_threshold",
})
_EXPLAIN_LIST_DEFAULT_KEYS = frozenset({
    "deny_zones",
    "exclude_dirs",
    "required_keys",
    "log_tags",
    "ssot_facts",
    "index_scopes",
})
_EXPLAIN_STRING_DEFAULT_KEYS = frozenset({
    "vault_name",
    "language",
    "index_note",
    "log_note",
    "log_tag_epoch",
    "hot_note",
    "handoff_note",
    "ssot_note",
    "health_report",
    "backup_target",
    "rules_dir",
})
_EXPLAIN_OPTIONAL_BOOL_KEYS = frozenset({
    "sync_conflict_check",
    "checkpoint_drift_check",
    "checked_at_annual_rollover",
    "exclude_retired_from_active_checks",
    "skip_stale_lines",
})
_EXPLAIN_OPTIONAL_INT_MIN = {
    "staged_growth_max_tokens": 0,
    "lint_max_warnings": 0,
    "promotion_review_sessions": 1,
    "checked_at_stale_days": 1,
}
_EXPLAIN_OPTIONAL_INT_KEYS = frozenset(_EXPLAIN_OPTIONAL_INT_MIN)
_EXPLAIN_OPTIONAL_LIST_KEYS = frozenset({
    "sync_conflict_patterns",
    "privileged_notes",
})
_EXPLAIN_OPTIONAL_STR_KEYS = frozenset({
    "memory_revocation_file",
    "tasks_note",
    "constraints_note",
})
_EXPLAIN_OPTIONAL_DICT_KEYS = frozenset({
    "recall",
    "handoff_fold",
})
_STAGED_GROWTH_MODES = frozenset({"off", "warn", "block"})


def _summarize_default_key(key: str, value: object) -> str:
    if key in _EXPLAIN_INT_DEFAULT_KEYS:
        if isinstance(value, int) and not isinstance(value, bool):
            return str(value)
        return "invalid"
    if key in _EXPLAIN_LIST_DEFAULT_KEYS:
        return f"count={len(value)}" if isinstance(value, list) else "invalid"
    if key == "enums":
        return f"groups={len(value)}" if isinstance(value, dict) else "invalid"
    if key == "gates":
        return f"actions={len(value)}" if isinstance(value, dict) else "invalid"
    if key in _EXPLAIN_STRING_DEFAULT_KEYS:
        if not isinstance(value, str):
            return "invalid"
        return "set" if value.strip() else "empty"
    return "set" if value is not None else "unset"


def _summarize_optional_key(key: str, raw: dict) -> tuple[str, str, str | None]:
    """Return (source, value_summary, derived_from) for an optional known key."""
    if key == "frontmatter_roots":
        if key in raw:
            val = raw[key]
            return "written", f"count={len(val)}" if isinstance(val, list) else "invalid", None
        return "default", f"count={len(DEFAULT_FRONTMATTER_ROOTS)}", None
    if key == "frontmatter_exempt_paths":
        if key in raw:
            val = raw[key]
            return "written", f"count={len(val)}" if isinstance(val, list) else "invalid", None
        if "fm_exempt_zones" in raw:
            val = raw["fm_exempt_zones"]
            return (
                "implicit",
                f"count={len(val)}" if isinstance(val, list) else "invalid",
                "fm_exempt_zones",
            )
        return "default", f"count={len(DEFAULT_FRONTMATTER_EXEMPT_PATHS)}", None
    if key == "fm_exempt_zones":
        if key in raw:
            val = raw[key]
            return "written", f"count={len(val)}" if isinstance(val, list) else "invalid", None
        return "default", "unset", None
    if key == "warning_policy":
        if key in raw:
            val = raw[key]
            if isinstance(val, dict):
                levels = val.get("levels")
                count = len(levels) if isinstance(levels, dict) else 0
                return "written", f"levels={count}", None
            return "written", "invalid", None
        return "default", "unset", None
    if key == "staged_growth_check":
        if key in raw:
            val = raw[key]
            if isinstance(val, str) and val in _STAGED_GROWTH_MODES:
                return "written", val, None
            return "written", "invalid", None
        return "default", "off", None
    if key in _EXPLAIN_OPTIONAL_BOOL_KEYS:
        if key in raw:
            val = raw[key]
            if isinstance(val, bool):
                return "written", "true" if val else "false", None
            return "written", "invalid", None
        return "default", "false", None
    if key in _EXPLAIN_OPTIONAL_INT_KEYS:
        if key in raw:
            val = raw[key]
            min_val = _EXPLAIN_OPTIONAL_INT_MIN[key]
            if isinstance(val, int) and not isinstance(val, bool) and val >= min_val:
                return "written", str(val), None
            return "written", "invalid", None
        return "default", "unset", None
    if key in _EXPLAIN_OPTIONAL_LIST_KEYS:
        if key in raw:
            val = raw[key]
            return "written", f"count={len(val)}" if isinstance(val, list) else "invalid", None
        return "default", "unset", None
    if key in _EXPLAIN_OPTIONAL_STR_KEYS:
        if key in raw:
            val = raw[key]
            if isinstance(val, str):
                return "written", "set" if val.strip() else "empty", None
            return "written", "invalid", None
        return "default", "unset", None
    if key in _EXPLAIN_OPTIONAL_DICT_KEYS:
        if key in raw:
            val = raw[key]
            return "written", f"keys={len(val)}" if isinstance(val, dict) else "invalid", None
        return "default", "unset", None
    return ("written" if key in raw else "default"), ("set" if key in raw else "unset"), None


def _explain_unavailable(reason_code: str) -> dict:
    return {
        "schema": CONFIG_EXPLAIN_SCHEMA,
        "status": "unavailable",
        "reason_code": reason_code,
        "counts": {"written": 0, "default": 0, "implicit": 0},
        "unknown_key_count": 0,
        "entries": [],
        "trust_boundary": CONFIG_EXPLAIN_TRUST_BOUNDARY,
    }


def explain_config(vault: Path, *, hook_effective_token_budget: int | None = None) -> dict:
    """Explain effective vault-config provenance as [written], [default], or [implicit].

    Read-only and strictly content-free: never echoes raw string values, vault
    paths, regex patterns, or unknown key values. Adapted from the explicit
    default-provenance listing pattern (written/default/implicit) in
    bsafdi/axionMultiPhysics (BSD-3-Clause), reimplemented independently.
    """
    if session_hook is None:
        return _explain_unavailable("session_hook_not_bundled")
    if not vault.is_dir():
        return _explain_unavailable("vault_path_not_found")
    config_candidate = vault / session_hook.CONFIG_REL
    try:
        if not os.path.lexists(config_candidate):
            return _explain_unavailable("config_not_found")
        config_path = resolve_note_path(vault, session_hook.CONFIG_REL)
        if not config_path.is_file():
            return _explain_unavailable("config_path_unsafe")
    except ValueError:
        return _explain_unavailable("config_path_unsafe")
    except (OSError, RuntimeError):
        return _explain_unavailable("config_unreadable")
    try:
        raw_bytes, oversized = session_hook._read_bounded(
            config_path, session_hook.MAX_CONFIG_BYTES
        )
    except OSError:
        return _explain_unavailable("config_unreadable")
    if oversized:
        return _explain_unavailable("config_too_large")
    try:
        raw_text = raw_bytes.decode("utf-8-sig")
    except UnicodeError:
        return _explain_unavailable("config_encoding_invalid")
    try:
        raw = json.loads(raw_text)
    except (ValueError, RecursionError):
        return _explain_unavailable("config_json_invalid")
    if not isinstance(raw, dict):
        return _explain_unavailable("config_schema_invalid")
    try:
        effective = _validated(raw)
    except (HealthcheckError, TypeError, ValueError):
        return _explain_unavailable("config_schema_invalid")

    entries: list[dict] = []
    for key in sorted(DEFAULT_CONFIG):
        source = "written" if key in raw else "default"
        entries.append({
            "key": key,
            "source": source,
            "value_summary": _summarize_default_key(key, effective.get(key)),
        })

    optional_keys = sorted(KNOWN_CONFIG_KEYS - set(DEFAULT_CONFIG))
    for key in optional_keys:
        source, summary, derived_from = _summarize_optional_key(key, raw)
        item: dict[str, object] = {
            "key": key,
            "source": source,
            "value_summary": summary,
        }
        if derived_from is not None:
            item["derived_from"] = derived_from
        entries.append(item)

    # Implicit runtime constraints derived by the engine rather than directly written.
    host_cap = session_hook.HOST_MAX_OUTPUT_CHARS
    if isinstance(hook_effective_token_budget, int) and not isinstance(hook_effective_token_budget, bool):
        effective_budget = hook_effective_token_budget
    else:
        effective_budget = 0
        for _, path_key, budget_key, _ in SECTION_SPECS:
            rel_path = effective.get(path_key, "")
            budget = effective.get(budget_key, 0)
            if isinstance(rel_path, str) and rel_path.strip() and isinstance(budget, int) and budget > 0:
                effective_budget += budget
    wp = raw.get("warning_policy")
    wp_levels = wp.get("levels") if isinstance(wp, dict) else None
    has_fatal_promotion = isinstance(wp_levels, dict) and any(
        sev == "fatal" for sev in wp_levels.values()
    )
    entries.extend([
        {
            "key": "hook.effective_token_budget",
            "source": "implicit",
            "value_summary": str(effective_budget),
            "derived_from": "handoff_note+handoff_max_tokens+hot_note+hot_max_tokens",
        },
        {
            "key": "hook.host_char_cap",
            "source": "implicit",
            "value_summary": str(host_cap),
            "derived_from": "engine_host_cap",
        },
        {
            "key": "warning_policy.effective_mode",
            "source": "implicit",
            "value_summary": "promoted" if has_fatal_promotion else "warning_only",
            "derived_from": "warning_policy",
        },
    ])
    entries.sort(key=lambda row: str(row["key"]))
    counts = {"written": 0, "default": 0, "implicit": 0}
    for row in entries:
        src = str(row["source"])
        if src in counts:
            counts[src] += 1
    return {
        "schema": CONFIG_EXPLAIN_SCHEMA,
        "status": "ok",
        "reason_code": "config_explained",
        "counts": counts,
        "unknown_key_count": len(unknown_config_keys(raw)),
        "entries": entries,
        "trust_boundary": CONFIG_EXPLAIN_TRUST_BOUNDARY,
    }


def _format_config_explain_lines(explained: dict) -> list[str]:
    if explained.get("status") != "ok":
        return [
            f"config_explain: {explained.get('status', 'unavailable')} "
            f"({explained.get('reason_code', 'probe_failed')})",
        ]
    counts = explained["counts"]
    lines = [
        f"config_explain: ok (written={counts['written']}, "
        f"default={counts['default']}, implicit={counts['implicit']}, "
        f"unknown={explained.get('unknown_key_count', 0)})",
        f"config_explain_trust_boundary: {explained['trust_boundary']}",
    ]
    entries = explained.get("entries", ())
    if entries:
        key_w = max(len(str(row["key"])) for row in entries)
        val_w = max(len(str(row["value_summary"])) for row in entries)
        for row in entries:
            suffix = (
                f" (derived_from={row['derived_from']})"
                if "derived_from" in row
                else ""
            )
            lines.append(
                f"  {str(row['key']).ljust(key_w)}  "
                f"{str(row['value_summary']).ljust(val_w)}  "
                f"[{row['source']}]{suffix}"
            )
    return lines


def _classify_unknown_config_key(name: str, suggestion: str | None) -> dict:
    """Classify an unknown top-level config key without echoing any value."""
    display = config_key_display(name)[1:-1]
    normalized = name.strip().casefold().replace("-", "_")
    if normalized in _MISPLACED_CONFIG_KEYS:
        return {
            "code": "misplaced_key",
            "key": display,
            "expected_section": _MISPLACED_CONFIG_KEYS[normalized],
            "suggestion": None,
        }
    if normalized in _CLI_ONLY_CONFIG_KEYS:
        return {
            "code": "cli_only_key",
            "key": display,
            "cli_flag": _CLI_ONLY_CONFIG_KEYS[normalized],
            "suggestion": None,
        }
    return {"code": "unknown_key", "key": display, "suggestion": suggestion}


def _utf8_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def _hook_report(
    *,
    configured_budget: int | None,
    effective_budget: int | None,
    emitted_tokens: int,
    emitted_chars: int,
    would_emit: bool,
) -> dict:
    return {
        "would_emit_context": would_emit,
        "configured_token_budget": configured_budget,
        "effective_token_budget": effective_budget,
        "estimated_emitted_tokens": emitted_tokens,
        # UTF-16 units of the exact stdout, final newline included: the length
        # the host compares with its hook output limit.
        "estimated_emitted_chars": emitted_chars,
        "host_char_cap": session_hook.HOST_MAX_OUTPUT_CHARS if session_hook is not None else 9500,
        "trust_boundary": TRUST_BOUNDARY,
    }


def _terminal_report(status: str, reason_code: str, next_action: str) -> dict:
    return {
        "schema_version": 1,
        "status": status,
        "reason_code": reason_code,
        "next_action": next_action,
        "hook": _hook_report(
            configured_budget=None,
            effective_budget=None,
            emitted_tokens=0,
            emitted_chars=0,
            would_emit=False,
        ),
        "sections": {},
    }


def _validated(raw: object) -> dict:
    config = validate_config(raw)
    for key in ("handoff_max_tokens", "hot_max_tokens"):
        if config[key] < 0:
            raise HealthcheckError("session token budget must not be negative")
    return config


def _base_section(status: str, reason_code: str, budget: int, next_action: str) -> dict:
    return {
        "status": status,
        "reason_code": reason_code,
        "configured_token_budget": budget,
        "effective_token_budget": 0,
        "independently_would_emit": False,
        "independently_estimated_tokens": 0,
        "would_emit": False,
        "estimated_emitted_tokens": 0,
        "estimated_emitted_chars": 0,
        "next_action": next_action,
    }


def _truncation_state(
    source_truncated: bool, rendered: session_hook.RenderedSection | None, unfilled: bool = False,
) -> tuple[str, str, str]:
    """Return status, reason_code and next_action for one rendered section.

    The source byte limit is reported first: the note is too large to read
    whole, which also explains any later cut. A section left with no room
    at all (rendered is None) was cut by the host output cap. A hot note that
    is the unfilled template still is no fault: the session close fills it.
    """
    if source_truncated:
        return "truncated", "source_byte_limit", "reduce_the_note_or_review_the_budget"
    if rendered is None or rendered.host_capped:
        # The cap is fixed, so no budget change makes the whole notes fit.
        return "truncated", "host_char_cap", "shorten_the_notes_below_the_host_cap"
    if rendered.truncated:
        return "truncated", "token_budget_limit", "reduce_the_note_or_review_the_budget"
    if unfilled:
        return "ready", "template_unfilled", "fill_the_note_at_the_session_close"
    return "ready", "section_ready", "none"


def _diagnose_section(
    vault: Path,
    config: dict,
    *,
    path_key: str,
    budget_key: str,
    header: str,
) -> tuple[dict, session_hook.SectionSource | None]:
    budget = config[budget_key]
    rel_path = config[path_key]
    if budget == 0:
        return _base_section(
            "disabled", "budget_disabled", budget,
            "enable_section_if_context_is_expected",
        ), None
    if not rel_path:
        return _base_section(
            "disabled", "path_disabled", budget,
            "configure_a_note_if_context_is_expected",
        ), None

    try:
        path = checked_note_path(vault, rel_path, config["deny_zones"])
    except (ValueError, RuntimeError):
        return _base_section(
            "unsafe_path", "note_path_unsafe", budget,
            "choose_a_vault_local_allowed_note",
        ), None
    except OSError:
        return _base_section(
            "unreadable", "note_path_unreadable", budget,
            "restore_note_read_access",
        ), None

    try:
        if not path.is_file():
            section = _base_section(
                "missing", "note_missing", budget,
                "create_the_configured_note_or_disable_the_section",
            )
            section["effective_token_budget"] = budget
            return section, None
        text, source_truncated = session_hook._read_note(path)
    except (OSError, UnicodeError) as exc:
        unsafe_file = getattr(session_hook, "UnsafeFileError", None)
        if unsafe_file is not None and isinstance(exc, unsafe_file):
            return _base_section(
                "unsafe_path", "note_path_unsafe", budget,
                "choose_a_vault_local_allowed_note",
            ), None
        return _base_section(
            "unreadable", "note_unreadable", budget,
            "restore_note_read_access",
        ), None

    if text is None:
        section = _base_section(
            "empty", "note_empty", budget,
            "add_context_or_disable_the_section",
        )
        section["effective_token_budget"] = budget
        return section, None

    # The hook strips invisible smuggling chars (v0.54.0), strips hidden HTML/
    # Markdown comments and invisible tags (v0.58.0), redacts sensitive lines
    # (v0.51.0), and then prefixes note lines that open like its section headers
    # (v0.52.1) before rendering, so the counts follow the exact same text. An
    # older hook without any helper is reproduced as it is.
    strip_smuggling = getattr(session_hook, "_strip_invisible_smuggling", None)
    if strip_smuggling is not None:
        text = strip_smuggling(text)
    strip_hidden = getattr(session_hook, "_strip_hidden_markup", None)
    if strip_hidden is not None:
        text = strip_hidden(text)
    redact = getattr(session_hook, "_redact_sensitive_lines", None)
    if redact is not None:
        text = redact(text)
    neutralize = getattr(session_hook, "_neutralize_header_lines", None)
    if neutralize is not None:
        text = neutralize(text)
    if not text.strip():
        section = _base_section(
            "empty", "note_empty", budget,
            "add_context_or_disable_the_section",
        )
        section["effective_token_budget"] = budget
        return section, None
    source = session_hook.SectionSource(header, text, budget, source_truncated, rel_path)
    # Since v0.95.0 the hook leaves out the placeholder lines of the hot template.
    hot_source = getattr(session_hook, "_hot_source", None)
    if path_key == "hot_note" and hot_source is not None:
        source = hot_source(source, config["vault_name"])
    # This section alone, under the same token budget and host output cap.
    rendered = session_hook.compose_context([source]).sections[0]
    if rendered is None:
        section = _base_section(
            "budget_too_small", "section_header_exceeds_budget", budget,
            "raise_the_budget_or_disable_the_section",
        )
        section["effective_token_budget"] = budget
        return section, None

    emitted_tokens = estimate_tokens(rendered.text)
    status, reason_code, next_action = _truncation_state(
        source_truncated, rendered, getattr(source, "unfilled", False)
    )
    section = _base_section(status, reason_code, budget, next_action)
    section.update(
        effective_token_budget=budget,
        independently_would_emit=True,
        independently_estimated_tokens=emitted_tokens,
        would_emit=True,
        estimated_emitted_tokens=emitted_tokens,
        estimated_emitted_chars=session_hook.utf16_len(rendered.text),
    )
    return section, source


def _diagnose_compact_notes(vault: Path, config: dict, revocations) -> list[dict]:
    """The tasks and constraints notes that a session start after compaction cannot use.

    The hook's own reader decides, so an empty list means that it accepts both; a note
    that is not there is no error for it.
    """
    problems = []

    def add(key: str, status: str, reason_code: str, next_action: str, after: str = "only_the_notice") -> None:
        problems.append({
            "key": key, "status": status, "reason_code": reason_code,
            "after_compaction": after, "next_action": next_action,
        })

    for key, fallback in (
        ("tasks_note", session_hook._tasks_fallback(config["handoff_note"])), ("constraints_note", ""),
    ):
        left_out = session_hook.LeftOut([], [])
        try:
            session_hook._compact_extra_source(
                vault, config, key, fallback, revocations=revocations, left_out=left_out,
            )
        except (ValueError, RuntimeError, session_hook.UnsafeFileError):
            add(key, "unsafe_path", "note_path_unsafe", "choose_a_vault_local_allowed_note")
        except OSError:
            add(key, "unreadable", "note_path_unreadable", "restore_note_read_access")
        if left_out.unreadable:
            add(key, "unreadable", "note_unreadable", "restore_note_read_access", "without_this_note")
    return problems


def _isolated_configs(raw: dict) -> tuple[dict, dict] | None:
    neutral = deepcopy(raw)
    for _, path_key, _, _ in SECTION_SPECS:
        neutral[path_key] = ""
    try:
        base = _validated(neutral)
    except (HealthcheckError, TypeError, ValueError):
        return None

    configs: dict[str, dict] = {}
    for name, path_key, _, _ in SECTION_SPECS:
        candidate = deepcopy(neutral)
        if path_key in raw:
            candidate[path_key] = raw[path_key]
        else:
            candidate.pop(path_key, None)
        try:
            configs[name] = _validated(candidate)
        except (HealthcheckError, TypeError, ValueError):
            invalid = deepcopy(base)
            invalid[path_key] = None
            configs[name] = invalid
    return configs["handoff"], configs["hot"]


def diagnose(vault: Path, *, instructions: bool = False) -> tuple[dict, int]:
    if session_hook is None:
        return _terminal_report(
            "unavailable", "session_hook_not_bundled",
            "run_vault_doctor_from_installed_plugin_or_set_claude_plugin_root",
        ), 2
    if not vault.is_dir():
        return _terminal_report(
            "invalid_vault", "vault_path_not_found", "pass_an_existing_vault_directory",
        ), 2
    config_candidate = vault / session_hook.CONFIG_REL
    try:
        if not config_candidate.is_file():
            return _terminal_report(
                "not_vault", "config_not_found",
                "run_with_a_vault_containing_00_meta_vault_config_json",
            ), 0
        config_path = resolve_note_path(vault, session_hook.CONFIG_REL)
    except ValueError:
        return _terminal_report(
            "invalid_config", "config_path_unsafe", "restore_a_regular_vault_config_file",
        ), 2
    except (OSError, RuntimeError):
        return _terminal_report(
            "invalid_config", "config_unreadable", "restore_vault_config_read_access",
        ), 2

    try:
        raw_bytes, oversized = session_hook._read_bounded(
            config_path, session_hook.MAX_CONFIG_BYTES
        )
    except OSError:
        return _terminal_report(
            "invalid_config", "config_unreadable", "restore_vault_config_read_access",
        ), 2
    if oversized:
        return _terminal_report(
            "invalid_config", "config_too_large", "reduce_vault_config_below_the_read_limit",
        ), 2
    try:
        raw_text = raw_bytes.decode("utf-8-sig")
    except UnicodeError:
        return _terminal_report(
            "invalid_config", "config_encoding_invalid", "save_vault_config_as_utf_8",
        ), 2
    try:
        raw = json.loads(raw_text)
    except (ValueError, RecursionError):
        return _terminal_report(
            "invalid_config", "config_json_invalid", "repair_vault_config_json",
        ), 2
    # Top-level keys the engine does not read: names only, never values, and
    # never a change of the exit code.
    unknown_keys = unknown_config_keys(raw)

    full_config: dict | None
    try:
        full_config = session_hook._load_config(config_path)
    except (HealthcheckError, OSError, RuntimeError, UnicodeError, ValueError):
        full_config = None

    if full_config is not None:
        configs = {"handoff": full_config, "hot": full_config}
    elif isinstance(raw, dict):
        isolated = _isolated_configs(raw)
        if isolated is None:
            return _terminal_report(
                "invalid_config", "config_schema_invalid", "repair_vault_config_schema",
            ), 2
        configs = {"handoff": isolated[0], "hot": isolated[1]}
    else:
        return _terminal_report(
            "invalid_config", "config_schema_invalid", "repair_vault_config_schema",
        ), 2

    revocations = None
    if full_config is not None and hasattr(session_hook, "RevocationPolicy"):
        try:
            revocations = session_hook.RevocationPolicy(vault, full_config)
        except (HealthcheckError, OSError, RuntimeError, ValueError):
            return _terminal_report(
                "invalid_config", "revocation_registry_unusable",
                "repair_the_memory_revocation_file_or_unset_its_key",
            ), 2

    sections: dict[str, dict] = {}
    sources: dict[str, session_hook.SectionSource | None] = {}
    for name, path_key, budget_key, header in SECTION_SPECS:
        config = configs[name]
        if config[path_key] is None:
            budget = config[budget_key]
            sections[name] = _base_section(
                "unsafe_path", "note_path_unsafe", budget,
                "choose_a_vault_local_allowed_note",
            )
            sources[name] = None
            continue
        sections[name], sources[name] = _diagnose_section(
            vault,
            config,
            path_key=path_key,
            budget_key=budget_key,
            header=header,
        )

    fatal = full_config is None or any(
        section["status"] in FATAL_STATES for section in sections.values()
    )
    # The hook leaves out only a note whose file it cannot read. Every other fatal section
    # stops the whole injection, and so does any in a hook without LeftOut (before v0.93.0).
    stopped = full_config is None or any(
        section["status"] in FATAL_STATES
        and not (section["reason_code"] == "note_unreadable" and hasattr(session_hook, "LeftOut"))
        for section in sections.values()
    )
    # The hook reads these two only beside a handoff note that is there and has a budget.
    compact_notes = [] if (
        stopped or not hasattr(session_hook, "LeftOut")
        or sections["handoff"]["status"] in {"disabled", "missing", "empty"}
    ) else _diagnose_compact_notes(vault, full_config, revocations)
    configured_budget = sum(
        sections[name]["configured_token_budget"] for name, *_ in SECTION_SPECS
    )
    if stopped:
        for section in sections.values():
            section["effective_token_budget"] = 0
            section["would_emit"] = False
            section["estimated_emitted_tokens"] = 0
            section["estimated_emitted_chars"] = 0
        context = session_hook.compose_context([])
    else:
        # The hook's own composition: the host output cap applies to the
        # sections together, exactly as they would be emitted.
        ordered = [sources[name] for name, *_ in SECTION_SPECS]
        context = session_hook.compose_context(ordered)
        for (name, *_), source, rendered in zip(SECTION_SPECS, ordered, context.sections):
            if source is None:
                continue
            section_status, section_reason, section_action = _truncation_state(
                source.source_truncated, rendered, getattr(source, "unfilled", False)
            )
            text = "" if rendered is None else rendered.text
            sections[name].update(
                status=section_status,
                reason_code=section_reason,
                next_action=section_action,
                would_emit=rendered is not None,
                estimated_emitted_tokens=estimate_tokens(text),
                estimated_emitted_chars=session_hook.utf16_len(text),
            )
    if fatal:
        status = "invalid_config"
        reason_code = "section_fatal"
        next_action = "repair_fatal_section_diagnostics"
        exit_code = 2
    elif compact_notes:
        status = "invalid_config"
        reason_code = "compact_note_fatal"
        next_action = "repair_compact_note_diagnostics"
        exit_code = 2
    elif any(section["status"] in WARNING_STATES for section in sections.values()):
        status = "degraded"
        reason_code = "section_warning"
        next_action = "review_section_diagnostics"
        exit_code = 1
    else:
        status = "ready"
        reason_code = (
            "context_ready" if context.text else "context_intentionally_disabled"
        )
        next_action = "none"
        exit_code = 0

    report = {
        "schema_version": 1,
        "status": status,
        "reason_code": reason_code,
        "next_action": next_action,
        "hook": _hook_report(
            configured_budget=configured_budget,
            effective_budget=(
                0 if stopped else sum(s["effective_token_budget"] for s in sections.values())
            ),
            emitted_tokens=estimate_tokens(context.text) if context.text else 0,
            emitted_chars=session_hook.utf16_len(context.stdout),
            would_emit=bool(context.text),
        ),
        "sections": sections,
    }
    if compact_notes:
        report["compact_notes"] = compact_notes
    if unknown_keys:
        config_warnings: list[dict] = [
            _classify_unknown_config_key(name, suggestion)
            for name, suggestion in unknown_keys[:20]
        ]
        if len(unknown_keys) > 20:
            config_warnings.append({"code": "more_unknown_keys", "count": len(unknown_keys) - 20})
        report["config_warnings"] = config_warnings
    if instructions:
        from vault_instruction_budget import diagnose_instructions
        from vault_evidence import EvidenceError, stable_read
        # The opt-in reader uses descriptor checks for the config as well as
        # instruction files. Legacy Doctor behavior remains unchanged.
        config = full_config if full_config is not None else raw
        try:
            denied = (*full_config["deny_zones"], ".git") if full_config is not None else (".git",)
            resolver = lambda: resolve_note_path(vault, session_hook.CONFIG_REL, denied)
            initial, _mark, current_bytes = stable_read(resolver, session_hook.MAX_CONFIG_BYTES, contents=True)
            if current_bytes != raw_bytes:
                raise EvidenceError("configuration_changed")
            inventory = diagnose_instructions(vault, config)
            after, _mark, _data = stable_read(resolver, session_hook.MAX_CONFIG_BYTES)
            if after != initial:
                inventory["status"] = "partial"
                if len(inventory["issues"]) < inventory["limits"]["issues"]:
                    inventory["issues"].append({"code": "configuration_changed"})
            report["instructions"] = inventory
        except (EvidenceError, OSError, ValueError, RuntimeError):
            report["instructions"] = diagnose_instructions(vault, None)
        if report["instructions"]["status"] != "complete" and exit_code == 0:
            exit_code = 1
    return report, exit_code


def _host_report(status: str, reason_code: str, version: str | None = None) -> dict:
    return {
        "host": HOST_NAME,
        "status": status,
        "reason_code": reason_code,
        "version": version,
        "recommended_min": HOST_RECOMMENDED_MIN,
        "next_action": _HOST_NEXT_ACTIONS[status],
        "trust_boundary": HOST_TRUST_BOUNDARY,
    }


def _is_windows() -> bool:
    return os.name == "nt"


def _found_only_in_current_directory(executable: str) -> bool:
    """True when a bare-name lookup hit the implicit current-directory search.

    Windows ``shutil.which`` may search the current directory before PATH, so
    a ``claude`` placed in the working directory (for example the vault root)
    is not run unless that directory is an explicit PATH entry.
    """
    current = os.path.normcase(os.path.abspath(os.getcwd()))
    if os.path.normcase(os.path.dirname(executable)) != current:
        return False
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if os.path.normcase(os.path.abspath(entry or os.curdir)) == current:
            return False
    return True


def _resolve_host_executable() -> tuple[str | None, str]:
    found = shutil.which("claude")
    if not found:
        return None, "executable_not_found"
    executable = os.path.abspath(found)
    if _found_only_in_current_directory(executable):
        return None, "current_directory_executable_refused"
    # CreateProcess hands .cmd/.bat launchers to cmd.exe, which re-parses the
    # command line; only a native executable runs.
    if _is_windows() and os.path.splitext(executable)[1].lower() != ".exe":
        return None, "windows_non_exe_launcher_not_run"
    return executable, "resolved"


def _stop_host_probe(process: subprocess.Popen) -> None:
    try:
        process.kill()
        # A launcher's child can hold the pipe open: never wait without a bound.
        process.communicate(timeout=HOST_VERSION_REAP_SECONDS)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass


def _run_host_version(executable: str) -> tuple[str, bytes]:
    """Run ``<executable> --version``: fixed argv, no shell, bounded time."""
    # Windows: never open a console window for the probe.
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if _is_windows() else 0
    try:
        process = subprocess.Popen(
            [executable, "--version"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            creationflags=creationflags,
        )
    except (OSError, ValueError):
        return "launch_failed", b""
    try:
        stdout, _ = process.communicate(timeout=HOST_VERSION_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        _stop_host_probe(process)
        return "timeout", b""
    except BaseException:
        _stop_host_probe(process)
        raise
    if process.returncode != 0:
        return "nonzero_exit", b""
    return "completed", stdout or b""


def _parse_host_version(stdout: bytes) -> tuple[int, int, int] | None:
    """Read ``x.y.z`` at the start of the first non-empty output line."""
    text = stdout[:HOST_VERSION_PARSE_BYTES].decode("utf-8", errors="replace").strip()
    if not text:
        return None
    match = _HOST_VERSION_LINE.fullmatch(text.splitlines()[0].strip())
    if match is None:
        return None
    major, minor, patch = (int(part) for part in match.groups())
    return major, minor, patch


def diagnose_host_version() -> dict:
    """Compare the ``claude`` on PATH with the recommended Claude Code minimum.

    Opt-in and fail-soft: runs only ``claude --version`` locally, never raises
    for an ordinary error and never affects the doctor exit code. The result
    describes the executable found on PATH, which need not be the host process
    that runs this plugin's hooks.
    """
    try:
        executable, reason_code = _resolve_host_executable()
        if executable is None:
            return _host_report("unavailable", reason_code)
        outcome, stdout = _run_host_version(executable)
        if outcome != "completed":
            return _host_report("unavailable", outcome)
        version = _parse_host_version(stdout)
        if version is None:
            return _host_report("unparsed", "version_unparsed")
        text = ".".join(str(part) for part in version)
        if version >= HOST_RECOMMENDED_MIN_PARTS:
            return _host_report("ok", "version_at_or_above_recommended_min", text)
        return _host_report("below_recommended", "version_below_recommended_min", text)
    except Exception:  # fail-soft by contract: this check never breaks the doctor
        return _host_report("unavailable", "probe_failed")


# --session-evidence when its reader cannot be loaded or run (a damaged install):
# the reader's own probe_failed words, no exception text, the same exit code.
SESSION_EVIDENCE_UNAVAILABLE = {
    "schema_version": 1,
    "status": "unparsed",
    "reason_code": "probe_failed",
    "next_action": "check_the_named_transcript_file",
    "trust_boundary": "host_internal_format_undocumented",
    "complete": False,
}
SESSION_EVIDENCE_UNAVAILABLE_LINES = (
    "session_evidence: unparsed (probe_failed)",
    "session_trust_boundary: host_internal_format_undocumented",
    "session_complete: false",
    "session_next_action: check_the_named_transcript_file",
)


# --plugin-scope when its reader cannot be loaded or run: fixed words, the same exit code.
PLUGIN_SCOPE_UNAVAILABLE = {
    "schema_version": 1,
    "status": "unknown",
    "reason_code": "probe_failed",
    "next_action": "check_the_plugin_install",
    "trust_boundary": "settings_files_only_other_sources_unknown",
}
HOOK_WIRING_UNAVAILABLE = {
    "schema_version": 1,
    "status": "unavailable",
    "reason_code": "probe_failed",
    "next_action": "check_vault_settings_manually",
    "trust_boundary": "static_path_existence_only_hooks_not_executed",
}
INSTALL_STATE_UNAVAILABLE = {
    "schema": "agentic-vault/install-state/v1",
    "status": "unavailable",
    "reason_code": "probe_failed",
}
POLICY_DRIFT_UNAVAILABLE = {
    "schema": "agentic-vault/policy-drift/v1",
    "status": "unavailable",
    "reason_code": "probe_failed",
    "next_action": "check_vault_settings_and_hooks_manually",
    "authority": "policy_drift_audit_only",
    "trust_boundary": "static_settings_and_hook_hashes_only_runtime_host_unverified",
}
INSTRUCTION_HYGIENE_UNAVAILABLE = {
    "schema": "agentic-vault/instruction-hygiene/v1",
    "status": "unavailable",
    "reason_code": "probe_failed",
    "authority": "instruction_hygiene_audit_only",
    "trust_boundary": "static_instruction_and_skill_scan_only_runtime_host_unverified",
}
CLOUD_SYNC_UNAVAILABLE = {
    "schema_version": 1,
    "status": "unavailable",
    "reason_code": "probe_failed",
    "next_action": "check_vault_path_manually",
    "trust_boundary": "lexical_path_and_env_heuristics_only",
}
SUMMARY_UNAVAILABLE = {
    "schema_version": 1,
    "vault_status": "unavailable",
    "cloud_sync_detected": False,
    "cloud_sync_provider": None,
    "ready_now": [],
    "optional_setup": [],
    "next_step": "run_vault_doctor_without_summary",
    "trust_boundary": "local_metadata_heuristics_only_host_runtime_unverified",
}
COVERAGE_UNAVAILABLE = {
    "schema": "agentic-vault/capability-coverage/v1",
    "status": "unavailable",
    "platform": "unknown",
    "host_filter": "all",
    "vault_initialized": False,
    "counts": {"supported": 0, "opt_in_available": 0, "unsupported": 0, "not_measured": 0},
    "rows": [],
    "trust_boundary": "declared_surface_matrix_and_static_metadata_only",
}


def _format_text(report: dict) -> str:
    hook = report["hook"]
    lines = [
        f"agentic-vault doctor: {report['status']} ({report['reason_code']})",
        f"next_action: {report['next_action']}",
        f"hook_would_emit_context: {str(hook['would_emit_context']).lower()}",
        f"configured_token_budget: {hook['configured_token_budget']}",
        f"effective_token_budget: {hook['effective_token_budget']}",
        f"estimated_emitted_tokens: {hook['estimated_emitted_tokens']}",
        f"estimated_emitted_chars: {hook['estimated_emitted_chars']}",
        f"host_char_cap: {hook['host_char_cap']}",
        f"trust_boundary: {hook['trust_boundary']}",
    ]
    for name in ("handoff", "hot"):
        section = report["sections"].get(name)
        if section is not None:
            lines.append(
                f"{name}: {section['status']} ({section['reason_code']}); "
                f"would_emit={str(section['would_emit']).lower()}; "
                f"configured_budget={section['configured_token_budget']}; "
                f"effective_budget={section['effective_token_budget']}"
            )
    for note in report.get("compact_notes", ()):
        lines.append(
            f"compact {note['key']}: {note['status']} ({note['reason_code']}); "
            f"after_compaction={note['after_compaction']}; next_action={note['next_action']}"
        )
    for warning in report.get("config_warnings", ()):
        if warning["code"] == "unknown_key":
            line = f"config_warning: unknown_key \"{warning['key']}\""
            if warning["suggestion"] is not None:
                line += f" suggestion=\"{warning['suggestion']}\""
            lines.append(line)
        elif warning["code"] == "misplaced_key":
            lines.append(
                f"config_warning: misplaced_key \"{warning['key']}\" "
                f"expected_section=\"{warning['expected_section']}\""
            )
        elif warning["code"] == "cli_only_key":
            lines.append(
                f"config_warning: cli_only_key \"{warning['key']}\" "
                f"cli_flag=\"{warning['cli_flag']}\""
            )
        else:
            lines.append(f"config_warning: more_unknown_keys {warning['count']}")
    if "instructions" in report:
        inventory = report["instructions"]
        lines.extend([
            f"instructions: {inventory['status']}",
            f"instruction_unique_files: {inventory['totals']['unique_files']}",
            f"instruction_characters: {inventory['totals']['characters']}",
            f"instruction_runtime_loading: {inventory['runtime_loading']}",
        ])
    if "host_version" in report:
        host = report["host_version"]
        lines.extend([
            f"host_version: {host['status']} ({host['reason_code']})",
            f"host: {host['host']}",
            f"host_detected_version: {host['version']}",
            f"host_recommended_min: {host['recommended_min']}",
            f"host_next_action: {host['next_action']}",
            f"host_trust_boundary: {host['trust_boundary']}",
        ])
    if "session_evidence" in report:
        try:
            from vault_session_evidence import text_lines
            session_lines = text_lines(report["session_evidence"])
        except Exception:  # fail-soft by contract: fixed lines, never exception text
            session_lines = list(SESSION_EVIDENCE_UNAVAILABLE_LINES)
        lines.extend(session_lines)
    if "capacity" in report:
        try:
            from vault_capacity import text_lines as capacity_lines
            lines.extend(capacity_lines(report["capacity"]))
        except Exception:  # fail-soft by contract: a fixed line, never exception text
            lines.append("capacity: unavailable (probe_failed)")
    if "plugin_scope" in report:
        try:
            from vault_plugin_scope import text_lines as scope_lines
            lines.extend(scope_lines(report["plugin_scope"]))
        except Exception:  # fail-soft by contract: a fixed line, never exception text
            lines.append("plugin_scope: unknown (probe_failed)")
    if "hook_wiring" in report:
        try:
            from vault_hook_wiring import text_lines as wiring_lines
            lines.extend(wiring_lines(report["hook_wiring"]))
        except Exception:  # fail-soft by contract: a fixed line, never exception text
            lines.append("hook_wiring: unavailable (probe_failed)")
    if "install_state" in report:
        try:
            from vault_install_state import text_lines as state_lines
            lines.extend(state_lines(report["install_state"]))
        except Exception:  # fail-soft by contract: a fixed line, never exception text
            lines.append("install_state: unavailable (probe_failed)")
    if "policy_drift" in report:
        try:
            from vault_policy_drift import text_lines as drift_lines
            lines.extend(drift_lines(report["policy_drift"]))
        except Exception:  # fail-soft by contract: a fixed line, never exception text
            lines.append("policy_drift: unavailable (probe_failed)")
    if "instruction_hygiene" in report:
        try:
            from vault_instruction_hygiene import text_lines as hygiene_lines
            lines.extend(hygiene_lines(report["instruction_hygiene"]))
        except Exception:  # fail-soft by contract: a fixed line, never exception text
            lines.append("instruction_hygiene: unavailable (probe_failed)")
    if "cloud_sync" in report:
        try:
            from vault_cloud_sync import text_lines as sync_lines
            lines.extend(sync_lines(report["cloud_sync"]))
        except Exception:  # fail-soft by contract: a fixed line, never exception text
            lines.append("cloud_sync: unavailable (probe_failed)")
    if "capability_summary" in report:
        try:
            from vault_cloud_sync import summary_text_lines
            lines.extend(summary_text_lines(report["capability_summary"]))
        except Exception:  # fail-soft by contract: a fixed line, never exception text
            lines.append("summary_vault_status: unavailable (probe_failed)")
    if "coverage_matrix" in report:
        try:
            from vault_coverage_matrix import text_lines as coverage_lines
            lines.extend(coverage_lines(report["coverage_matrix"]))
        except Exception:  # fail-soft by contract: a fixed line, never exception text
            lines.append("coverage_matrix: unavailable (probe_failed)")
    if "config_explain" in report:
        try:
            lines.extend(_format_config_explain_lines(report["config_explain"]))
        except Exception:  # fail-soft by contract: a fixed line, never exception text
            lines.append("config_explain: unavailable (probe_failed)")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    _utf8_streams()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vault", required=True, type=Path, help="Vault directory to diagnose.")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--instructions", action="store_true", help="Include a bounded metadata-only instruction inventory; runtime loading is unverified.")
    parser.add_argument(
        "--host-version", action="store_true",
        help=(
            "Also run the local `claude --version` (fixed argument, no shell, waits at most "
            f"5 seconds) and compare it with the recommended Claude Code {HOST_RECOMMENDED_MIN}. "
            "Fail-soft; never changes the exit code."
        ),
    )
    parser.add_argument(
        "--session-evidence", type=Path, metavar="TRANSCRIPT_JSONL",
        help=(
            "Also read this one Claude Code session transcript (.jsonl; no directory scan) for "
            "SessionStart hook records, instruction loads, first-turn prompt tokens and API error "
            "codes. Prints counts, lengths and status words only, never content. The format is "
            "host-internal and undocumented. Fail-soft; never changes the exit code."
        ),
    )
    parser.add_argument(
        "--session-instruction-paths", action="store_true",
        help=(
            "With --session-evidence, also list the instruction file paths the transcript "
            "records; they can contain account names."
        ),
    )
    parser.add_argument(
        "--capacity", action="store_true",
        help=(
            "Also compare the configured notes with the state and recall read limits and estimate "
            "from local Git history when each reaches them. Read-only; never changes the exit code."
        ),
    )
    parser.add_argument(
        "--plugin-scope", action="store_true",
        help=(
            "Also report which settings file turns this plugin on or off, whether the vault's "
            "settings add SessionStart hooks, and the engine stamp of the vault's health-check "
            "copy. Reads no hook command and runs no hook. Fail-soft; never changes the exit code."
        ),
    )
    parser.add_argument(
        "--plugin-scope-host", action="store_true",
        help=(
            "With --plugin-scope, also run `claude plugin list --json` in the vault (fixed "
            "arguments, no shell, bounded time) to compare the host's merged value."
        ),
    )
    parser.add_argument(
        "--hook-wiring", action="store_true",
        help=(
            "Also audit whether scripts referenced by the vault's Claude settings hooks "
            "and vault git hooks exist on disk. Read-only, no-leak, runs no hook, and "
            "never changes the exit code."
        ),
    )
    parser.add_argument(
        "--install-state", action="store_true",
        help=(
            "Also report read-only drift between 00-meta/.vault-install-state.json and "
            "managed vs user-owned vault files. Fail-soft; never changes the exit code."
        ),
    )
    parser.add_argument(
        "--policy-drift", action="store_true",
        help=(
            "Also audit read-only drift against 00-meta/.vault-policy-baseline.json for "
            "removed operator permissions.deny rules, dangerous settings keys, .mcp.json "
            "and multi-host workspace configs (.codex/config.toml, .gemini/settings.json, "
            ".agents/mcp_config.json, .cursor/mcp.json, .vscode/settings.json), and "
            "modified/untracked hook script SHA-256 digests. "
            "Content-free, fail-soft; never changes the exit code."
        ),
    )
    parser.add_argument(
        "--instruction-hygiene", action="store_true",
        help=(
            "Also audit AGENTS.md and CLAUDE.md coexistence, context bloat, broken "
            "blind path references, hidden instruction markup, and workspace SKILL.md "
            "DDIPE risk patterns. Read-only, content-free, fail-soft; never changes "
            "the exit code."
        ),
    )
    parser.add_argument(
        "--cloud-sync", action="store_true",
        help=(
            "Also heuristically check whether the vault or configured backup_target sits "
            "inside a cloud-synced folder (OneDrive, Google Drive, Dropbox, iCloud) and "
            "note local-only artifacts. Read-only, path-redacted, fail-soft; never changes the exit code."
        ),
    )
    parser.add_argument(
        "--summary", action="store_true",
        help=(
            "Also include a concise first-run capability digest (what is ready now vs "
            "optional setup) for initialized vaults and non-vault folders. Fail-soft; "
            "never changes the exit code."
        ),
    )
    parser.add_argument(
        "--coverage", action="store_true",
        help=(
            "Also include a read-only host/OS/adapter capability coverage matrix "
            "(supported, opt_in_available, unsupported, not_measured). Fail-soft; "
            "never changes the exit code."
        ),
    )
    parser.add_argument(
        "--explain-config", action="store_true",
        help=(
            "Also list effective vault-config policy keys tagged as [written], [default], "
            "or [implicit] using content-free summaries only (no raw values or paths). "
            "Read-only, fail-soft; never changes the exit code."
        ),
    )
    parser.add_argument(
        "--require-vault", action="store_true",
        help=(
            "Exit 2 instead of 0 when the folder has no 00-meta/vault-config.json "
            "(not_vault); the report is unchanged."
        ),
    )
    args = parser.parse_args(argv)
    if args.session_instruction_paths and args.session_evidence is None:
        parser.error("--session-instruction-paths requires --session-evidence")
    if args.plugin_scope_host and not args.plugin_scope:
        parser.error("--plugin-scope-host requires --plugin-scope")

    report, exit_code = diagnose(args.vault, instructions=args.instructions)
    if args.require_vault and report["status"] == "not_vault":
        exit_code = 2
    if args.host_version:
        # Reported beside the vault diagnosis; the exit code stays the vault's.
        report["host_version"] = diagnose_host_version()
    if args.session_evidence is not None:
        # Loaded only on request; the exit code stays the vault's here as well.
        try:
            from vault_session_evidence import diagnose_session_evidence
            evidence = diagnose_session_evidence(
                args.session_evidence, include_paths=args.session_instruction_paths,
            )
        except Exception:  # fail-soft by contract: no exception text, which may quote content
            evidence = dict(SESSION_EVIDENCE_UNAVAILABLE)
        report["session_evidence"] = evidence
    if args.capacity:
        # Loaded only on request; the exit code stays the vault's here as well.
        try:
            from vault_capacity import diagnose_capacity
            report["capacity"] = diagnose_capacity(args.vault)
        except Exception:  # fail-soft by contract: fixed words, never exception text
            report["capacity"] = {"schema_version": 1, "status": "unavailable",
                                  "reason_code": "probe_failed", "complete": False}
    if args.plugin_scope:
        # Loaded only on request; the exit code stays the vault's here as well.
        try:
            from vault_plugin_scope import diagnose_plugin_scope
            report["plugin_scope"] = diagnose_plugin_scope(
                args.vault, host=args.plugin_scope_host, resolve_host=_resolve_host_executable,
            )
        except Exception:  # fail-soft by contract: no exception text, which may quote content
            report["plugin_scope"] = dict(PLUGIN_SCOPE_UNAVAILABLE)
    if args.hook_wiring:
        # Loaded only on request; read-only, no-leak, exit code stays the vault's.
        try:
            from vault_hook_wiring import diagnose_hook_wiring
            report["hook_wiring"] = diagnose_hook_wiring(args.vault, plugin_root=REPO_ROOT)
        except Exception:  # fail-soft by contract: fixed words, never exception text
            report["hook_wiring"] = dict(HOOK_WIRING_UNAVAILABLE)
    if args.install_state:
        # Loaded only on request; read-only drift view, exit code stays the vault's.
        try:
            from vault_install_state import diagnose_install_state
            report["install_state"] = diagnose_install_state(args.vault)
        except Exception:  # fail-soft by contract: fixed words, never exception text
            report["install_state"] = dict(INSTALL_STATE_UNAVAILABLE)
    if args.policy_drift:
        # Loaded only on request; read-only deny-rule & hook hash drift, exit code stays the vault's.
        try:
            from vault_policy_drift import diagnose_policy_drift
            report["policy_drift"] = diagnose_policy_drift(args.vault, plugin_root=REPO_ROOT)
        except Exception:  # fail-soft by contract: fixed words, never exception text
            report["policy_drift"] = dict(POLICY_DRIFT_UNAVAILABLE)
    if args.instruction_hygiene:
        # Loaded only on request; read-only dual-root & SKILL.md DDIPE hygiene, exit code stays the vault's.
        try:
            from vault_instruction_hygiene import diagnose_instruction_hygiene
            report["instruction_hygiene"] = diagnose_instruction_hygiene(args.vault)
        except Exception:  # fail-soft by contract: fixed words, never exception text
            report["instruction_hygiene"] = dict(INSTRUCTION_HYGIENE_UNAVAILABLE)
    if args.cloud_sync:
        # Loaded only on request; lexical/env heuristic only, exit code stays the vault's.
        try:
            from vault_cloud_sync import diagnose_cloud_sync
            report["cloud_sync"] = diagnose_cloud_sync(args.vault)
        except Exception:  # fail-soft by contract: fixed words, never exception text
            report["cloud_sync"] = dict(CLOUD_SYNC_UNAVAILABLE)
    if args.summary:
        # Loaded only on request; concise first-run digest, exit code stays the vault's.
        try:
            from vault_cloud_sync import summarize_capabilities
            report["capability_summary"] = summarize_capabilities(args.vault, report)
        except Exception:  # fail-soft by contract: fixed words, never exception text
            report["capability_summary"] = dict(SUMMARY_UNAVAILABLE)
    if args.coverage:
        # Loaded only on request; host/OS/adapter coverage matrix, exit code stays the vault's.
        try:
            from vault_coverage_matrix import diagnose_coverage
            report["coverage_matrix"] = diagnose_coverage(args.vault)
        except Exception:  # fail-soft by contract: fixed words, never exception text
            report["coverage_matrix"] = dict(COVERAGE_UNAVAILABLE)
    if args.explain_config:
        # Loaded only on request; content-free provenance listing, exit code stays the vault's.
        try:
            hook_budget = (
                report["hook"].get("effective_token_budget")
                if isinstance(report.get("hook"), dict)
                else None
            )
            report["config_explain"] = explain_config(
                args.vault,
                hook_effective_token_budget=hook_budget,
            )
        except Exception:  # fail-soft by contract: fixed words, never exception text
            report["config_explain"] = deepcopy(CONFIG_EXPLAIN_UNAVAILABLE)
    if args.format == "json":
        print(json.dumps(report, ensure_ascii=False, sort_keys=True))
    else:
        print(_format_text(report))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
