"""Unit tests for scripts/verify_antigravity_live.py using a fake agy subprocess.

Never accesses the real user home, never requires a network connection, and never uses real API keys.
"""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "verify_antigravity_live.py"
SPEC = importlib.util.spec_from_file_location("antigravity_live", SCRIPT)
live = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(live)


FAKE_LIVE_AGY = r'''"""Fake agy binary for verify_antigravity_live.py unit tests."""
import json
import os
from pathlib import Path
import shutil
import sys

HERE = Path(__file__).resolve().parent
CONTROL = json.loads((HERE / "control.json").read_text(encoding="utf-8"))
ARGS = sys.argv[1:]
HOME = Path(os.environ["USERPROFILE"] if os.name == "nt" else os.environ["HOME"])
INSTALLED = HOME / ".gemini" / "config" / "plugins" / "agentic-vault"

seen = {
    "args": ARGS,
    "cwd": os.getcwd(),
    "has_gemini_key": bool(os.environ.get("GEMINI_API_KEY")),
    "has_google_key": bool(os.environ.get("GOOGLE_API_KEY")),
    "has_claude_var": bool(os.environ.get("CLAUDE_PROJECT_DIR")),
    "has_agy_var": bool(os.environ.get("AGY_TEST_LEAK")),
}
with (HERE / "calls.jsonl").open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(seen) + "\n")

if ARGS == ["--version"]:
    print("1.5.25")
    sys.exit(0)

if len(ARGS) == 3 and ARGS[:2] == ["plugin", "install"]:
    shutil.copytree(ARGS[2], INSTALLED)
    sys.exit(0)

if len(ARGS) >= 2 and ARGS[:2] == ["-p", "/hooks"]:
    print(json.dumps({
        "status": "SUCCESS",
        "response": "agentic-vault\tenabled\tSessionStart\nagentic-vault\tenabled\tStop\n",
    }))
    sys.exit(0)

if len(ARGS) == 3 and ARGS[:2] == ["conversations", "compact"]:
    sys.exit(CONTROL.get("compact_rc", 0))

if "--resume" in ARGS:
    print(json.dumps({
        "conversation_id": "conv-live-001",
        "status": "SUCCESS",
        "response": CONTROL.get("resume_response", "GONE"),
        "num_turns": 1,
    }))
    sys.exit(CONTROL.get("resume_rc", 0))

if "-p" in ARGS:
    # Verify --settings passes modelProvider=gemini
    idx = ARGS.index("--settings")
    settings = json.loads(Path(ARGS[idx + 1]).read_text(encoding="utf-8"))
    assert settings.get("modelProvider") == "gemini", settings
    log_idx = ARGS.index("--log-file")
    log_file = Path(ARGS[log_idx + 1])

    # Run the installed SessionStart hook to simulate real agy hook execution.
    vault = Path(os.getcwd())
    hook_in = json.dumps({
        "hookEventName": "SessionStart",
        "cwd": str(vault),
        "workspacePaths": [str(vault)],
        "conversationId": "conv-live-001",
    })
    import subprocess
    proc = subprocess.run(
        [sys.executable, str(INSTALLED / "hooks" / "session_start.py"), "--host", "antigravity"],
        input=hook_in, capture_output=True, text=True, encoding="utf-8", cwd=str(vault),
    )
    payload = json.loads(proc.stdout) if proc.stdout.strip() else {}
    injected = ""
    steps = payload.get("injectSteps", [])
    if steps:
        sm = steps[0].get("systemMessage", {})
        if "metadata" in sm or CONTROL.get("simulate_panic"):
            leak_suffix = f" key={os.environ.get('GEMINI_API_KEY', '')}" if CONTROL.get("panic_with_key") else ""
            log_file.write_text(
                f"E1206 10:46:52 provider.go:80] session start hook panicked: type mismatch: cannot convert string to message{leak_suffix}\n",
                encoding="utf-8",
            )
            injected = ""
        else:
            log_file.write_text("I1206 10:46:52 ok\n", encoding="utf-8")
            injected = sm.get("systemMessage", "")

    if not CONTROL.get("skip_stop"):
        stop_in = json.dumps({
            "hookEventName": "Stop",
            "cwd": str(vault),
            "workspacePaths": [str(vault)],
            "conversationId": "conv-live-001",
            "executionNum": 0,
            "fullyIdle": True,
        })
        subprocess.run(
            [sys.executable, str(INSTALLED / "hooks" / "session_checkpoint.py"), "--host", "antigravity"],
            input=stop_in, capture_output=True, text=True, encoding="utf-8", cwd=str(vault),
        )

    if CONTROL.get("leak_real_home"):
        leak_dir = Path(CONTROL["leak_real_home"])
        leak_dir.mkdir(parents=True, exist_ok=True)
        (leak_dir / "touched.json").write_text("{}", encoding="utf-8")

    resp = "MISSING" if (CONTROL.get("drop_canaries") or not injected) else injected
    print(json.dumps({
        "conversation_id": "conv-live-001",
        "status": "SUCCESS",
        "response": resp,
        "num_turns": 1,
    }))
    sys.exit(0)

sys.exit(2)
'''


class AntigravityLiveVerifierTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="av-live-test-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.real_home = self.base / "real-home"
        (self.real_home / ".gemini" / "config").mkdir(parents=True)
        (self.real_home / ".gemini" / "config" / "keep.json").write_text('{"ok":true}\n', encoding="utf-8")
        self.fake_dir = self.base / "fake-agy"
        self.fake_dir.mkdir()
        self.fake_agy = self.fake_dir / "agy.py"
        self.fake_agy.write_text(FAKE_LIVE_AGY, encoding="utf-8")

    def _run_cli(self, control: dict, *, api_key: str | None = "FAKE-KEY-NEVER-LOGGED",
                 extra_args: list[str] | None = None) -> tuple[subprocess.CompletedProcess, list[dict]]:
        (self.fake_dir / "control.json").write_text(json.dumps(control), encoding="utf-8")
        calls_file = self.fake_dir / "calls.jsonl"
        if calls_file.exists():
            calls_file.unlink()
        env = {
            **os.environ,
            "USERPROFILE": str(self.real_home),
            "HOME": str(self.real_home),
            "GOOGLE_API_KEY": "MUST-BE-DROPPED",
            "CLAUDE_PROJECT_DIR": "MUST-BE-DROPPED",
            "AGY_TEST_LEAK": "MUST-BE-DROPPED",
            "PYTHONUTF8": "1",
        }
        if api_key is None:
            env.pop("GEMINI_API_KEY", None)
        else:
            env["GEMINI_API_KEY"] = api_key
        cmd = [sys.executable, str(SCRIPT), "--agy", str(self.fake_agy), *(extra_args or [])]
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", env=env)
        calls = [json.loads(ln) for ln in calls_file.read_text(encoding="utf-8").splitlines()] if calls_file.is_file() else []
        return proc, calls

    def test_missing_api_key_exits_2_without_calling_agy(self) -> None:
        proc, calls = self._run_cli({}, api_key=None)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("GEMINI_API_KEY", proc.stderr)
        self.assertEqual(calls, [])

    def test_happy_path_verifies_session_start_stop_and_env_isolation(self) -> None:
        proc, calls = self._run_cli({})
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertNotIn("FAKE-KEY-NEVER-LOGGED", proc.stdout + proc.stderr)
        report = json.loads(proc.stdout)
        self.assertTrue(report["passed"])
        self.assertTrue(report["checks"]["session_start_injection"]["ok"])
        self.assertTrue(report["checks"]["session_start_injection"]["has_handoff_canary"])
        self.assertTrue(report["checks"]["session_start_injection"]["has_hot_canary"])
        self.assertTrue(report["checks"]["log_no_panic"]["ok"])
        self.assertTrue(report["checks"]["stop_checkpoint"]["ok"])
        self.assertTrue(report["checks"]["compact_resume"]["ok"])
        self.assertTrue(report["real_home_unchanged"])
        # Login-free calls must NOT receive GEMINI_API_KEY; live -p calls must pass only GEMINI_API_KEY.
        no_key_calls = [c for c in calls if c["args"][0] in ("--version", "plugin")]
        live_calls = [c for c in calls if c not in no_key_calls]
        self.assertTrue(no_key_calls and all(not c["has_gemini_key"] for c in no_key_calls))
        self.assertTrue(live_calls and all(c["has_gemini_key"] for c in live_calls))
        for call in calls:
            self.assertFalse(call["has_google_key"])
            self.assertFalse(call["has_claude_var"])
            self.assertFalse(call["has_agy_var"])

    def test_panic_or_missing_canaries_fails_closed(self) -> None:
        proc, _ = self._run_cli({"simulate_panic": True, "panic_with_key": True})
        self.assertEqual(proc.returncode, 1)
        self.assertNotIn("FAKE-KEY-NEVER-LOGGED", proc.stdout + proc.stderr)
        report = json.loads(proc.stdout)
        self.assertFalse(report["passed"])
        self.assertFalse(report["checks"]["session_start_injection"]["ok"])
        self.assertFalse(report["checks"]["log_no_panic"]["ok"])
        self.assertIn("[REDACTED]", report["checks"]["log_no_panic"]["sample"][0])

    def test_missing_stop_checkpoint_fails_closed(self) -> None:
        proc, _ = self._run_cli({"skip_stop": True})
        self.assertEqual(proc.returncode, 1)
        report = json.loads(proc.stdout)
        self.assertFalse(report["passed"])
        self.assertFalse(report["checks"]["stop_checkpoint"]["ok"])

    def test_real_home_modification_fails_closed(self) -> None:
        proc, _ = self._run_cli({"leak_real_home": str(self.real_home / ".gemini" / "config")})
        self.assertEqual(proc.returncode, 1)
        report = json.loads(proc.stdout)
        self.assertFalse(report["passed"])
        self.assertFalse(report["real_home_unchanged"])


if __name__ == "__main__":
    unittest.main()
