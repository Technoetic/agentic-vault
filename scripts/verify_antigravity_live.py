#!/usr/bin/env python3
"""Live E2E verifier for the Antigravity CLI package using an AI Studio GEMINI_API_KEY.

Runs strictly against a disposable temporary home and a zero-personal-data synthetic vault:
1. Installs the generated ``antigravity/`` package into the disposable home (leaving the real
   ``~/.gemini/config`` untouched and verified byte-for-byte via metadata fingerprinting).
2. Strips all consumer OAuth/host env vars and passes ONLY ``GEMINI_API_KEY`` (from the caller's
   environment; never accepted on the command line and never printed) together with a session-only
   ``--settings`` file setting ``{"modelProvider": "gemini"}`` — the sanctioned headless API-key
   path documented by Antigravity instead of wrapping consumer sign-in.
3. Verifies:
   - ``agy --version`` and ``agy plugin list --json``
   - ``agy -p "/hooks" --output-format json`` (read-only hook registration check)
   - Live ``SessionStart`` ``injectSteps`` delivery: tool-free turn echoes both per-run synthetic
     canary tokens (handoff + hot) without invoking tools and without any ``panicked:`` /
     ``proto_utils.go`` error in ``--log-file``
   - Live ``Stop`` checkpoint creation under ``00-meta/.agentic-vault/runtime/checkpoint-*.json``
   - Optional ``agy conversations compact`` + ``--resume`` observation (records empirically whether
     injected steps survive compaction)

Exit codes: 0 pass, 1 check failed, 2 usage error / missing agy or GEMINI_API_KEY.
"""
from __future__ import annotations

import argparse
from collections.abc import Sequence
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
PLUGIN_NAME = "agentic-vault"
DEFAULT_MODEL = "flash"
CALL_TIMEOUT = 180.0
HOME_VARIABLES = ("USERPROFILE", "HOME", "APPDATA", "LOCALAPPDATA", "TMP", "TEMP")
DROPPED_PREFIXES = ("GEMINI_", "GOOGLE_", "ANTIGRAVITY_", "AGY_", "CLOUDSDK_", "CLAUDE_")
DROPPED_NAMES = frozenset({
    "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME",
    "CLAUDE_PROJECT_DIR",
})
COPY_IGNORE = ("__pycache__", "*.pyc")
INSTALLED = Path(".gemini", "config", "plugins", PLUGIN_NAME)
RUNTIME_REL = Path("00-meta", ".agentic-vault", "runtime")
PANIC_MARKERS = ("panicked:", "proto_utils.go", "cannot convert string to message")


# --- long-path helpers (keep this block identical in the standalone tools that carry it) ---
PLAIN_PATH_LIMIT = 240  # the margin below Windows MAX_PATH (260) that vault_evidence.fs_path uses


def _extended(path) -> Path:
    """The Windows extended-length form of an absolute path; any other path, and any other system, unchanged."""
    text = str(path)
    if os.name != "nt" or text.startswith("\\\\?\\"):
        return Path(path)
    if re.match(r"^[A-Za-z]:\\", text):
        return Path("\\\\?\\" + text)
    if text.startswith("\\\\"):
        return Path("\\\\?\\UNC\\" + text[2:])
    return Path(path)


def _plain(path) -> Path:
    """The path without the extended-length prefix, for messages, reports and comparisons.

    Only a drive or UNC path loses the prefix; another extended-length path (a volume GUID or a
    container mapping, which Path.resolve() can return) has no plain form and is kept as it is.
    """
    text = str(path)
    if os.name == "nt" and text.startswith("\\\\?\\UNC\\"):
        return Path("\\\\" + text[8:])
    if os.name == "nt" and re.match(r"^\\\\\?\\[A-Za-z]:\\", text):
        return Path(text[4:])
    return Path(path)


def _workspace(root, reserve: int) -> Path:
    """root, in extended-length form when root plus `reserve` more characters reaches the plain limit."""
    return _extended(root) if len(str(root)) + reserve >= PLAIN_PATH_LIMIT else Path(root)
# --- end of long-path helpers ---


def _copied_length(folder: Path) -> int:
    """Longest relative path inside folder that copytree(ignore=COPY_IGNORE) will copy."""
    ignore = shutil.ignore_patterns(*COPY_IGNORE)
    base = len(os.path.join(str(folder), ""))
    longest = 0
    for current, directories, files in os.walk(folder):
        skipped = ignore(current, [*directories, *files])
        directories[:] = [name for name in directories if name not in skipped]
        names = [*directories, *(name for name in files if name not in skipped)]
        offset = len(os.path.join(current, "")) - base
        longest = max([longest, *(offset + len(name) for name in names)])
    return longest


def _workspace_reserve(package: Path) -> int:
    """Upper bound of characters verify_live adds below its temporary workspace root."""
    return len(str(Path("home") / INSTALLED)) + 2 + _copied_length(package)


def _reachable(package: Path) -> Path:
    """package as given, or extended-length form when files to copy reach the plain limit."""
    absolute = Path(os.path.abspath(package))
    deep = _workspace(absolute, 1 + _copied_length(package))
    return package if deep == absolute else deep


def _remove_tree(root: Path) -> None:
    """Remove root cleanly even when paths exceed MAX_PATH or agy marked entries read-only."""
    def retry(function, path, _error) -> None:
        if function in (os.unlink, os.rmdir):
            try:
                os.chmod(path, stat.S_IWRITE)
                function(path)
            except OSError:
                pass

    shutil.rmtree(root, **{"onexc" if sys.version_info >= (3, 12) else "onerror": retry})


def fingerprint(folder: Path) -> list[tuple] | None:
    """Metadata-only fingerprint of folder (names, types, sizes, mtimes; never contents)."""
    try:
        top = os.lstat(folder)
    except (FileNotFoundError, NotADirectoryError):
        return None
    entries = [(".", stat.S_IFMT(top.st_mode), 0, top.st_mtime_ns)]
    for current, directories, files in os.walk(folder):
        for name in (*directories, *files):
            path = os.path.join(current, name)
            relative = Path(path).relative_to(folder).as_posix()
            try:
                info = os.lstat(path)
            except OSError:
                entries.append((relative, "unreadable", 0, 0))
                continue
            size = info.st_size if stat.S_ISREG(info.st_mode) else 0
            entries.append((relative, stat.S_IFMT(info.st_mode), size, info.st_mtime_ns))
    return sorted(entries, key=lambda entry: entry[0])


def real_gemini_config() -> Path:
    base = os.environ.get("USERPROFILE") if os.name == "nt" else os.environ.get("HOME")
    return (Path(base) if base else Path.home()) / ".gemini" / "config"


def isolated_environment(home: Path, *, api_key: str | None) -> dict[str, str]:
    """Disposable-home env: blocks consumer OAuth paths; injects ONLY GEMINI_API_KEY when requested."""
    env = {
        key: value for key, value in os.environ.items()
        if not key.upper().startswith(DROPPED_PREFIXES) and key.upper() not in DROPPED_NAMES
    }
    appdata = home / "AppData" / "Roaming"
    local = home / "AppData" / "Local"
    temp = home / "tmp"
    for folder in (home, appdata, local, temp):
        folder.mkdir(parents=True, exist_ok=True)
    values = {
        "USERPROFILE": str(home),
        "HOME": str(home),
        "APPDATA": str(appdata),
        "LOCALAPPDATA": str(local),
        "TMP": str(temp),
        "TEMP": str(temp),
        "TMPDIR": str(temp),
        "PYTHONUTF8": "1",
    }
    for name in list(env):
        if name.upper() in values or name.upper() == "TMPDIR":
            del env[name]
    env.update(values)
    if api_key:
        env["GEMINI_API_KEY"] = api_key
    return env


def build_synthetic_vault(vault: Path, handoff_canary: str, hot_canary: str) -> None:
    """Create a zero-personal-data synthetic vault with unique canary markers."""
    (vault / "00-meta").mkdir(parents=True, exist_ok=True)
    (vault / "20-knowledge").mkdir(parents=True, exist_ok=True)
    config = {
        "vault_name": "synthetic-agy-e2e",
        "language": "ko",
        "deny_zones": ["10-inbox/_processed", "90-assets", ".obsidian"],
        "exclude_dirs": [".git", "__pycache__", "00-meta/.agentic-vault/runtime"],
        "frontmatter_roots": ["00-meta", "20-knowledge"],
        "required_keys": ["title", "type", "status", "ai_priority", "tags", "created", "updated"],
        "index_note": "00-meta/index.md",
        "log_note": "00-meta/log.md",
        "hot_note": "00-meta/hot.md",
        "handoff_note": "00-meta/handoff.md",
        "hot_max_tokens": 2500,
        "handoff_max_tokens": 4000,
    }
    (vault / "00-meta" / "vault-config.json").write_text(
        json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8",
    )
    (vault / "00-meta" / "handoff.md").write_text(
        "---\ntitle: handoff\ntype: reference\nstatus: active\nai_priority: high\n"
        "tags: [handoff]\ncreated: 2026-12-06\nupdated: 2026-12-06\n---\n\n"
        f"# Synthetic Session Handoff\n\n- Handoff canary marker: `{handoff_canary}`\n",
        encoding="utf-8",
    )
    (vault / "00-meta" / "hot.md").write_text(
        "---\ntitle: hot\ntype: reference\nstatus: active\nai_priority: high\n"
        "tags: [hot]\ncreated: 2026-12-06\nupdated: 2026-12-06\n---\n\n"
        f"# Synthetic Hot Context\n\n- Hot canary marker: `{hot_canary}`\n",
        encoding="utf-8",
    )
    (vault / "00-meta" / "index.md").write_text(
        "---\ntitle: index\ntype: reference\nstatus: active\nai_priority: medium\n"
        "tags: [index]\ncreated: 2026-12-06\nupdated: 2026-12-06\n---\n\n# Index\n",
        encoding="utf-8",
    )
    (vault / "00-meta" / "log.md").write_text(
        "---\ntitle: log\ntype: reference\nstatus: active\nai_priority: medium\n"
        "tags: [log]\ncreated: 2026-12-06\nupdated: 2026-12-06\n---\n\n# Log\n",
        encoding="utf-8",
    )


def agy_command(path: Path) -> list[str]:
    if path.suffix.lower() == ".py":
        return [sys.executable, str(path)]
    return [str(path)]


def _run(command: list[str], args: Sequence[str], *, cwd: Path, env: dict[str, str],
         timeout: float) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            [*command, *args], cwd=str(cwd), env=env, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=timeout,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "timed out"


def _parse_json_output(text: str) -> dict | None:
    stripped = text.strip()
    if not stripped:
        return None
    try:
        parsed = json.loads(stripped)
        return parsed if isinstance(parsed, dict) else None
    except ValueError:
        # Handle stream or trailing JSON line if agy prefixed non-JSON status text.
        for line in reversed(stripped.splitlines()):
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                parsed = json.loads(line)
                if isinstance(parsed, dict):
                    return parsed
            except ValueError:
                continue
        return None


def _scan_log_for_panics(log_path: Path, *, api_key: str = "", temp_root: Path | None = None) -> list[str]:
    if not log_path.is_file():
        return []
    hits: list[str] = []
    redact_roots = [_extended(temp_root), _plain(temp_root)] if temp_root is not None else []
    for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
        low = line.lower()
        if any(marker.lower() in low for marker in PANIC_MARKERS):
            cleaned = line.strip()
            if api_key:
                cleaned = cleaned.replace(api_key, "[REDACTED]")
            for folder in redact_roots:
                cleaned = cleaned.replace(str(folder), "<temp>")
            hits.append(cleaned[:200])
            if len(hits) >= 10:
                break
    return hits


def _inspect_stop_checkpoints(vault: Path) -> tuple[int, list[str]]:
    runtime = vault / RUNTIME_REL
    if not runtime.is_dir():
        return 0, []
    events: list[str] = []
    count = 0
    for path in sorted(runtime.glob("checkpoint-*.json")):
        count += 1
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        for item in data.get("events", []):
            if isinstance(item, dict) and isinstance(item.get("event"), str):
                events.append(item["event"])
    return count, events


def verify_live(agy: Path, package: Path, *, api_key: str, model: str = DEFAULT_MODEL,
                check_compact: bool = True, timeout: float = CALL_TIMEOUT,
                keep: bool = False) -> dict:
    """Run the isolated live E2E verification and return a structured JSON-ready dict."""
    real_config = real_gemini_config()
    before_real = fingerprint(real_config)
    command = agy_command(agy)
    failures: list[str] = []
    report: dict = {
        "schema": "agentic-vault/antigravity-live-verify/v1",
        "platform": sys.platform,
        "agy_version": None,
        "model": model,
        "checks": {},
        "real_home_unchanged": None,
        "passed": False,
        "failures": failures,
    }

    source = _reachable(package)
    reserve = _workspace_reserve(source)
    shallow = _plain(Path(tempfile.mkdtemp(prefix="av-agy-live-")).resolve())
    temp_root = _workspace(shallow, reserve)
    try:
        copy = temp_root / "package" / PLUGIN_NAME
        shutil.copytree(source, copy, ignore=shutil.ignore_patterns(*COPY_IGNORE))
        home = temp_root / "home"
        vault = temp_root / "vault"
        handoff_canary = f"AV-HANDOFF-{secrets.token_hex(6).upper()}"
        hot_canary = f"AV-HOT-{secrets.token_hex(6).upper()}"
        build_synthetic_vault(vault, handoff_canary, hot_canary)
        start = _plain(vault)

        settings_path = temp_root / "gemini-settings.json"
        settings_path.write_text(json.dumps({"modelProvider": "gemini"}) + "\n", encoding="utf-8")
        log_path = temp_root / "cli.log"
        settings_arg = str(_plain(settings_path))
        log_arg = str(_plain(log_path))

        # 1. Login-free checks (no API key in env)
        env_no_key = isolated_environment(home, api_key=None)
        rc, out, _ = _run(command, ["--version"], cwd=start, env=env_no_key, timeout=timeout)
        version = next((ln.strip() for ln in out.splitlines() if ln.strip()), None) if rc == 0 else None
        report["agy_version"] = version
        if rc != 0 or not version:
            failures.append(f"version_failed: rc={rc}")

        rc, _, _ = _run(command, ["plugin", "install", str(copy)], cwd=start, env=env_no_key, timeout=timeout)
        report["checks"]["install"] = {"rc": rc, "ok": rc == 0}
        if rc != 0:
            failures.append(f"install_failed: rc={rc}")

        # 2. Live API-key checks (consumer OAuth env stripped; only GEMINI_API_KEY + modelProvider=gemini)
        env_live = isolated_environment(home, api_key=api_key)
        rc, hooks_out, _ = _run(
            command, ["-p", "/hooks", "--settings", settings_arg, "--output-format", "json"],
            cwd=start, env=env_live, timeout=timeout,
        )
        hooks_json = _parse_json_output(hooks_out)
        hooks_text = json.dumps(hooks_json, ensure_ascii=False) if hooks_json else hooks_out
        hooks_ok = (rc == 0 and PLUGIN_NAME in hooks_text and "SessionStart" in hooks_text and "Stop" in hooks_text)
        report["checks"]["hooks_list"] = {"rc": rc, "ok": hooks_ok}
        if not hooks_ok:
            failures.append(f"hooks_list_failed: rc={rc}")
        prompt = (
            "Do NOT call any tools. From the SessionStart injected vault context already present "
            "in this conversation, echo back the exact Handoff canary marker and Hot canary marker "
            "on one line. If neither marker is in your context, reply ONLY: MISSING."
        )
        rc, live_out, _ = _run(
            command,
            [
                "-p", prompt,
                "--model", model,
                "--settings", settings_arg,
                "--output-format", "json",
                "--log-file", log_arg,
                "--print-timeout", f"{int(timeout)}s",
            ],
            cwd=start, env=env_live, timeout=timeout + 15.0,
        )
        live_json = _parse_json_output(live_out) or {}
        response_text = str(live_json.get("response", ""))
        conversation_id = str(live_json.get("conversation_id", ""))
        num_turns = live_json.get("num_turns")
        has_handoff = handoff_canary in response_text
        has_hot = hot_canary in response_text
        panics = _scan_log_for_panics(log_path, api_key=api_key, temp_root=shallow)
        cp_count, cp_events = _inspect_stop_checkpoints(vault)

        inject_ok = (rc == 0 and has_handoff and has_hot and not panics)
        stop_ok = (cp_count >= 1 and "Stop" in cp_events)
        report["checks"]["session_start_injection"] = {
            "rc": rc,
            "status": live_json.get("status"),
            "has_handoff_canary": has_handoff,
            "has_hot_canary": has_hot,
            "num_turns": num_turns,
            "ok": inject_ok,
        }
        report["checks"]["log_no_panic"] = {
            "panic_count": len(panics),
            "sample": panics[:3],
            "ok": len(panics) == 0,
        }
        report["checks"]["stop_checkpoint"] = {
            "checkpoint_files": cp_count,
            "has_stop_event": "Stop" in cp_events,
            "ok": stop_ok,
        }
        if not inject_ok:
            failures.append(
                f"session_start_injection_failed: rc={rc}, handoff={has_handoff}, hot={has_hot}, panics={len(panics)}"
            )
        if panics:
            failures.append(f"hook_panic_detected: {panics[0]}")
        if not stop_ok:
            failures.append(f"stop_checkpoint_missing: files={cp_count}")

        # 3. Optional compact + resume observation (empirical measurement, does not require re-injection)
        if check_compact and conversation_id and rc == 0:
            c_rc, _, _ = _run(
                command, ["conversations", "compact", conversation_id],
                cwd=start, env=env_live, timeout=timeout,
            )
            survived_handoff = None
            survived_hot = None
            r_rc = None
            if c_rc == 0:
                r_rc, res_out, _ = _run(
                    command,
                    [
                        "--resume", conversation_id,
                        "-p", "Do NOT call any tools. If you still see the AV-HANDOFF and AV-HOT canary markers, repeat them; otherwise reply GONE.",
                        "--model", model,
                        "--settings", settings_arg,
                        "--output-format", "json",
                        "--log-file", log_arg,
                        "--print-timeout", f"{int(timeout)}s",
                    ],
                    cwd=start, env=env_live, timeout=timeout + 15.0,
                )
                res_json = _parse_json_output(res_out) or {}
                res_text = str(res_json.get("response", ""))
                survived_handoff = handoff_canary in res_text
                survived_hot = hot_canary in res_text
            report["checks"]["compact_resume"] = {
                "compact_rc": c_rc,
                "resume_rc": r_rc,
                "handoff_survived": survived_handoff,
                "hot_survived": survived_hot,
                "ok": c_rc == 0 and (r_rc == 0),
            }
            if c_rc != 0 or r_rc != 0:
                failures.append(f"compact_resume_command_failed: compact_rc={c_rc}, resume_rc={r_rc}")
    finally:
        if not keep:
            _remove_tree(temp_root)
        else:
            report["kept_workspace"] = str(shallow)

    after_real = fingerprint(real_config)
    unchanged = before_real == after_real
    report["real_home_unchanged"] = unchanged
    if not unchanged:
        failures.append("real_home_changed")
    report["passed"] = len(failures) == 0
    return report


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run live Antigravity CLI SessionStart/Stop E2E verification with GEMINI_API_KEY in a disposable home.",
    )
    parser.add_argument("--agy", required=True, type=Path, help="Path to the agy executable.")
    parser.add_argument("--package", type=Path, default=ROOT / "antigravity",
                        help="Path to the generated antigravity/ package (default: repo antigravity/).")
    parser.add_argument("--model", default=DEFAULT_MODEL,
                        help=f"Model alias or ID for agy -p (default: {DEFAULT_MODEL}).")
    parser.add_argument("--skip-compact", action="store_true",
                        help="Skip the conversations compact + --resume observation.")
    parser.add_argument("--timeout", type=float, default=CALL_TIMEOUT,
                        help=f"Per-command timeout in seconds (default: {int(CALL_TIMEOUT)}).")
    parser.add_argument("--json", dest="json_out", type=Path, default=None,
                        help="Write the JSON report to this path.")
    parser.add_argument("--keep", action="store_true",
                        help="Keep the temporary disposable workspace for debugging.")
    args = parser.parse_args(argv)

    if not args.agy.is_file():
        print("verify_antigravity_live: agy executable not found", file=sys.stderr)
        return 2
    if not (args.package / "plugin.json").is_file():
        print("verify_antigravity_live: antigravity package plugin.json not found", file=sys.stderr)
        return 2
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        print("verify_antigravity_live: GEMINI_API_KEY environment variable is required", file=sys.stderr)
        return 2

    report = verify_live(
        args.agy.resolve(), args.package.resolve(), api_key=api_key,
        model=args.model, check_compact=not args.skip_compact,
        timeout=args.timeout, keep=args.keep,
    )
    rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
