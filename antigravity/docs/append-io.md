# Crash-Safe Append-Only Log I/O (`vault_append_io.py`)

`skills/agentic-vault/scripts/vault_append_io.py` provides pure-stdlib crash-safe append-only line and JSONL persistence adapted from the `append_line()` / `last_line_end()` tail-recovery pattern in [`shirudo-dev/shirudo`](https://github.com/shirudo-dev/shirudo) (`util/io.c`, `BSD-2-Clause`). It complements `agentic-vault`'s existing Pillai/ALICE atomic full-file replacement (`atomic_write` + `fsync`) for append-only log files where a power loss or process crash can leave an incomplete trailing line.

## Guarantees

- **Pre-write framing validation**: rejects embedded `\n`, `\r`, `\0`, non-UTF-8 bytes, empty lines (by default), and lines exceeding `MAX_LINE_BYTES` (1 MiB) before opening or mutating disk; `append_jsonl_durable()` also rejects non-dict payloads and `NaN`/`Infinity`.
- **Fail-closed path containment**: refuses UNC/device paths, symlinks, Windows reparse points, hardlinks (`nlink > 1`), and non-regular files; supports Windows paths longer than 260 characters under `LongPathsEnabled=0`.
- **Trailing partial-line recovery (`last_line_end`)**: scans backward from EOF to the byte right after the last `\n` and truncates any prior crash-truncated trailing bytes (`os.ftruncate` + `os.fsync`) before appending the new line.
- **Write/`fsync` rollback**: writes the full newline-terminated frame and calls `os.fsync()`. If writing or `os.fsync()` fails with `OSError`, rolls back to `clean_end` via `os.ftruncate()` + `os.fsync()` so torn records do not linger.
- **POSIX parent-directory durability**: when creating a new log file on POSIX, performs best-effort `O_RDONLY | O_DIRECTORY` parent-directory `fsync`.
- **Content-free reporting**: return dicts and CLI outputs emit only byte offsets, sizes, and status words—never appended line text.
- **Internal wiring (`v0.63.0`)**: `vault_handoff_fold.py apply --audit-log <vault-relative.jsonl>` uses `append_jsonl_durable()` to persist content-free fold audit records (`agentic-vault/handoff-fold-audit/v1`) with crash-tail recovery.

## CLI Usage

Read-only inspection (exits `0` if clean, `1` if a crash-truncated trailing line is present, `2` on error):

```bash
python skills/agentic-vault/scripts/vault_append_io.py inspect --path 00-meta/events.jsonl --json
```

Dry-run recovery preview (default, no disk write) and explicit in-place tail truncation:

```bash
python skills/agentic-vault/scripts/vault_append_io.py recover --path 00-meta/events.jsonl --json
python skills/agentic-vault/scripts/vault_append_io.py recover --path 00-meta/events.jsonl --apply --json
```

## Boundaries

- `vault_append_io.py` is a single-process crash-durability primitive; concurrent multi-writer ordering requires an external lock or lease.
- Hardware write-cache semantics and OS-level power-loss ordering still bound real-world durability.
- On Windows, parent-directory `fsync` is skipped while file-descriptor `os.fsync()` and `ftruncate` rollback remain active.
