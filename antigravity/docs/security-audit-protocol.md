# Structured Adversarial Security Audit Protocol

This protocol defines the evidence contract for pre-release and security reviews of `agentic-vault` and companion Technoetic plugins. It adapts the adversarial security-audit discipline from [`shirudo-dev/shirudo`](https://github.com/shirudo-dev/shirudo) (`.agents/skills/security-audit/`, `BSD-2-Clause`, commit `dbdb125e`) to pure-stdlib, local-first agent plugins—with zero runtime dependencies and no external code copied.

## 1. Five-Element Finding Contract

Every reported security or correctness finding **must** state all five concrete elements before it can be classified as a blocking or major defect:

1. **`adversary_and_input`**: Who holds the capability and what exact untrusted input or sequence triggers the path (for example, a note inside a synced vault, a malformed `.mcp.json`, or a symlink placed under a candidate directory).
2. **`guard`**: Which deterministic check, sanitizer, parser, or boundary is supposed to prevent the issue (exact file and function).
3. **`trust_boundary`**: Which boundary from [`SECURITY.md`](https://github.com/Technoetic/agentic-vault/blob/v0.71.0/SECURITY.md) is crossed (deny zone, secret egress, read-only guarantee, symlink/reparse containment, or content-free output).
4. **`broken_goal`**: Which stated security or integrity invariant fails.
5. **`observed_result`**: The concrete failure observed by reading code or running a synthetic reproduction (never real credentials, private vault text, or speculative chains).

### Explicit Not-Findings

Do **not** report any of the following as vulnerabilities:

- Documented design boundaries already listed under `## Known limitations` or `Out of scope` in [`SECURITY.md`](https://github.com/Technoetic/agentic-vault/blob/v0.71.0/SECURITY.md) unless a concrete bypass violates the stated limit itself.
- Local same-user adversaries who already hold arbitrary write access to both the repository/engine and its local baselines.
- Speculative multi-step chains without a verified reachable code path or synthetic witness.

## 2. Mandatory Self-Refutation ("Refute it")

Before reporting any candidate finding, the reviewer must attempt to refute it:

- Check upstream callers, canonicalization steps, OS open flags (`O_NOFOLLOW`, `lstat`/`fstat`), and fail-closed defaults that might already block the input.
- Record `refutation_attempted: true` and a concise `refutation_summary` explaining why the finding survived refutation (or drop the candidate if refuted).

## 3. Global Sibling-Path Variant Hunting

Whenever a real defect class is confirmed in one path, do not stop at the first instance. Explicitly enumerate and inspect all sibling paths (`variant_hunt_paths`) across:

- All supported host surfaces (Claude Code, Codex, and generated `antigravity/`).
- All parallel backends or modes (for example, `lexical`, `bm25`, and `hybrid` recall; `inspect` and `recover` paths; Windows and POSIX path handling).
- All hooks, adapters, and release-verification scripts that touch the same untrusted input class.

## 4. Bidirectional Claims ↔ Code Verification

Every audit checks both directions mechanically (backed by `scripts/verify_doc_code_parity.py`):

- **Forward (`docs` / `SECURITY.md` → `code` + `tests`)**: Every documented CLI flag, hook guarantee, and security scope item maps to an existing file, parser option, and regression test.
- **Reverse (`code` → `docs` / `SECURITY.md`)**: Every public CLI flag on core tools and every security-critical module is documented without stale or missing entries.

### CLI Script Enumeration (Report Only)

The CLI flag check compares the scripts listed in `CORE_CLI_SCRIPTS`, not every script in the repository. To state how much of the CLI surface that list covers, the `cli_flag_parity` report carries `cli_script_enumeration` with one entry per scanned folder: `engine` (`skills/agentic-vault/scripts/`) and `tools` (`scripts/`).

| Key | Meaning |
| --- | --- |
| `directory` | The folder that was scanned. |
| `python_files` | Number of `.py` files under the folder, subfolders included. |
| `found` | Number of CLI scripts among them. |
| `compared` | Number of those listed in `CORE_CLI_SCRIPTS`. |
| `not_compared` | Sorted repository-relative paths of the CLI scripts that are not listed; `found` equals `compared` plus the length of this list. |
| `unparsed` | Sorted paths of entries that were not read (not a regular file, or larger than 4 MiB) or could not be read or parsed; they are not classified. |

A file counts as a CLI script when it is listed in `CORE_CLI_SCRIPTS`, or when its syntax tree has both a module-level `if __name__ == "__main__":` statement and an argparse marker: a call to `ArgumentParser`, a class that subclasses `ArgumentParser`, or a call to a method named `add_argument`. The scan parses files with `ast` and never imports or runs them. Without `--json`, the tool prints the counts on a second output line that starts with `cli_script_enumeration(`: `<entry>_found`, `<entry>_compared` and `<entry>_not_compared` for each entry, then `unparsed` as the total of both entries.

Limits:

- The enumeration is report-only. It does not change `ok`, `status`, or the exit code, and a path in `not_compared` or `unparsed` does not fail the gate.
- `unparsed` holds only files outside `CORE_CLI_SCRIPTS`. A listed script that does not parse stops the flag check with an error before the enumeration runs.
- The rule matches names as written and does not resolve imports. A script that reads `sys.argv` or standard input without argparse, has no module-level main guard, or builds its whole parser in another module is not counted.
- Only the two folders are scanned. Scripts elsewhere (for example under `hooks/`) are not enumerated, and a `CORE_CLI_SCRIPTS` entry outside both folders would be counted in neither.
- The scan reads the working tree, so an untracked `.py` file in either folder is counted as well.
- The scan walks each folder with `os.walk`. Before it reads a `.py` entry it classifies, it checks with `os.stat`, which follows links, that the entry is a regular file of at most 4 MiB (`CLI_ENUMERATION_MAX_FILE_BYTES`); any other entry, such as a FIFO, a link to a device or a larger file, is not read and is listed in `unparsed`. A file that passes this check is read in full. On Windows the walk descends into directory junctions (observed on Python 3.12), so a junction that leads back into a scanned folder lists the same files again at each level until the path length limit ends the walk.

Conceptual API pattern reference: [BioQ API documentation](https://bioq.bio/docs) (`/whereis` asks every database layer at once, and its `summary.unavailable_or_incomplete` field lists the layers that searched nothing); clean-room stdlib implementation with zero external code copied.

## 5. Three-State Coverage Matrix

Every review report must explicitly partition the audited surface into three disjoint sets:

| State | Meaning |
| --- | --- |
| `read_clean` | File or surface was actually inspected and no unrefuted findings remain. |
| `not_read` | File or surface was **not** inspected in this pass; never treat `not_read` as clean. |
| `out_of_scope` | Explicitly excluded with documented rationale (for example, upstream host internals). |

## 6. Machine-Checkable Audit Report Schema (`agentic-vault/security-audit-report/v1`)

Independent pre-release audit reports can be validated fail-closed with:

```bash
python scripts/verify_doc_code_parity.py --audit-report audit-report.json --json
python scripts/verify_doc_code_parity.py --audit-report audit-report.json --forbid-not-read --require-read-clean skills/agentic-vault/scripts/vault_coverage.py --json
```

Caller-enforced audit coverage overrides (v0.68.0, opt-in; fail closed with exit code `2` if passed without `--audit-report` or with unsafe path syntax):

- `--forbid-not-read`: fails closed (`not_read_forbidden`) whenever `coverage.not_read` is non-empty.
- `--require-read-clean <PATH>` (repeatable): requires each specified repo-relative POSIX path to appear in `coverage.read_clean`, failing closed (`missing_required_read_clean:<PATH>`) otherwise.
- When active, the validated `audit_report` block includes `caller_overrides`; default output without these flags is unchanged.

Required top-level keys:

- `schema`: `"agentic-vault/security-audit-report/v1"`
- `verdict`: `"PASS"` or `"FAIL"` (`"PASS"` is rejected if `coverage.read_clean` is empty or any unresolved `blocking`/`major` finding remains)
- `claims_checked`: `{"forward_checked": true, "reverse_checked": true}`
- `coverage`: `{"read_clean": [...], "not_read": [...], "out_of_scope": [...]}` (pairwise disjoint)
- `findings`: list of objects, each requiring `severity` (`blocking`|`major`|`minor`), `status` (`open`|`fixed`), the five contract fields, `refutation_attempted: true`, non-empty `refutation_summary`, and non-empty `variant_hunt_paths`.
