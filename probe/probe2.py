"""Trial only: the runtime path check of v0.84.0 and of the fix while another process deletes the lock file,
and the concurrent prepare test with each."""
import collections, json, os, shutil, subprocess, sys, tempfile, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills/agentic-vault/scripts"
SECONDS = 20
if sys.argv[1] == "delete":
    target, stop = Path(sys.argv[2]), Path(sys.argv[3])
    while not stop.exists():
        for _ in range(200):
            try: os.close(os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY)); os.unlink(target)
            except OSError: pass
    raise SystemExit
if sys.argv[1] == "ask":
    sys.path.insert(0, str(SCRIPTS))
    import vault_state
    policy, name, seen = vault_state._Policy(Path(sys.argv[2])), sys.argv[3], collections.Counter()
    end = time.time() + SECONDS
    while time.time() < end:
        try: policy.runtime(name); seen["ok"] += 1
        except Exception as exc: seen[str(exc)] += 1
    print(json.dumps(seen)); raise SystemExit
new = (SCRIPTS / "vault_state.py").read_bytes()
old = (ROOT / "probe/vault_state_old.py").read_bytes()
TEST = "test_vault_runs.VaultRunsTests.test_concurrent_prepares_preserve_one_manifest_and_at_most_one_completion"
for label, code in (("OLD", old), ("NEW", new)):
    (SCRIPTS / "vault_state.py").write_bytes(code)
    root = Path(tempfile.mkdtemp()).resolve()
    runtime = root / "vault/00-meta/.agentic-vault/runtime"; runtime.mkdir(parents=True)
    (root / "vault/00-meta/vault-config.json").write_text('{"deny_zones": []}')
    name, stop = "lock-" + "a" * 64 + ".json.guard", root / "stop"
    kids = [subprocess.Popen([sys.executable, __file__, "delete", str(runtime / name), str(stop)]) for _ in range(2)]
    print(label, "race", subprocess.run([sys.executable, __file__, "ask", str(root / "vault"), name], capture_output=True, text=True).stdout.strip(), flush=True)
    stop.write_text("x"); [k.wait(30) for k in kids]
    failed = runs = 0; end = time.time() + 150
    while time.time() < end:
        batch = [subprocess.Popen([sys.executable, "-m", "unittest", TEST], cwd=ROOT / "tests", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for _ in range(4)]
        for p in batch: failed += p.wait() != 0; runs += 1
    print(label, "test failed", failed, "of", runs, flush=True)
(SCRIPTS / "vault_state.py").write_bytes(new)
raise SystemExit(subprocess.run([sys.executable, "-m", "unittest", "test_vault_state", "test_windows_state_replace"], cwd=ROOT / "tests").returncode)
