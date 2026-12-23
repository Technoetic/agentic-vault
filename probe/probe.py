"""Trial only: what does path resolution return while another process deletes the file?"""
import collections, os, re, subprocess, sys, tempfile, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills/agentic-vault/scripts"))
import vault_paths
SECONDS = 25
if len(sys.argv) > 1:  # child: make and delete the file until told to stop
    target, stop = Path(sys.argv[1]), Path(sys.argv[2])
    while not stop.exists():
        for _ in range(200):
            try:
                os.close(os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY)); os.unlink(target)
            except OSError:
                pass
    raise SystemExit
DELETED = re.compile(r"^(?:\\\\\?\\)?[A-Za-z]:\\\$Extend\\\$Deleted\\", re.I)
original = Path.resolve
def again(self, strict=False):
    for _ in range(8):
        found = original(self, strict=strict)
        if not DELETED.match(str(found)):
            break
    return found
root = Path(tempfile.mkdtemp()).resolve()
(root / "run").mkdir()
target, stop = root / "run" / "lock", root / "stop"
children = [subprocess.Popen([sys.executable, __file__, str(target), str(stop)]) for _ in range(2)]
time.sleep(1)
def shape(path):
    text = str(path).replace(str(root), "<root>")
    return re.sub(r"[0-9A-Fa-f]{8,}", "<hex>", text)
raw, now, fixed = collections.Counter(), collections.Counter(), collections.Counter()
end = time.time() + SECONDS
while time.time() < end:
    try: raw[shape(original(target))] += 1
    except Exception as exc: raw[type(exc).__name__ + str(getattr(exc, "winerror", ""))] += 1
for counter, method in ((now, original), (fixed, again)):
    Path.resolve = method
    end = time.time() + SECONDS
    while time.time() < end:
        try: counter["ok " + shape(vault_paths.resolve_note_path(root, "run/lock"))] += 1
        except Exception as exc: counter[f"{type(exc).__name__} {exc}"[:80] + str(getattr(exc, "winerror", ""))] += 1
Path.resolve = original
stop.write_text("x")
for child in children: child.wait(30)
print(sys.version); print("RAW", dict(raw)); print("NOW", dict(now)); print("RETRY", dict(fixed))
