"""Trial only: what still fails in the concurrent prepare test with the fix, under more load."""
import collections, re, subprocess, sys, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
TEST = "test_vault_runs.VaultRunsTests.test_concurrent_prepares_preserve_one_manifest_and_at_most_one_completion"
seen, runs, end = collections.Counter(), 0, time.time() + 330
while time.time() < end:
    batch = [subprocess.Popen([sys.executable, "-m", "unittest", TEST], cwd=ROOT / "tests", stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace") for _ in range(8)]
    for p in batch:
        text = p.communicate()[0]; runs += 1
        if p.returncode:
            line = [l for l in text.splitlines() if re.match(r"\s+child \d|AssertionError|\w+Error", l)]
            seen[" / ".join(line)[:300]] += 1
print("LOAD runs", runs, "failed", sum(seen.values()))
for k, v in seen.most_common(): print("SIG", v, k)
