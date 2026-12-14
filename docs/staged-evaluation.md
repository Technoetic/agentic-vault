# Staged evaluation

`vault_staged_evaluation.py` is an opt-in, offline, read-only adapter over
[task contracts](task-contracts.md), [native verification receipts](evidence.md)
and the native coverage checker. The host runs checks, obtains reviews and
submits the observations. The adapter executes no method text, invokes no model,
makes no network call and writes no vault state.

```text
python vault_staged_evaluation.py --vault /path/to/vault evaluate --input input/staged.json
python vault_staged_evaluation.py --vault /path/to/vault evaluate --input input/staged.json --require-independent
```

The Python interface is `evaluate(vault, report_path, *, require_independent=False)`. `report_path` is a
vault-relative JSON path. CLI exit codes are `0` for `passed`, `1` for another
evaluated status and `2` for a content-free input/operational error. When
`--require-independent` (`require_independent=True`) is supplied, independent
review `support` is required even if the submitted report sets
`"independent_required": false`; results include `effective_independent_required: true`
and `caller_overrides: {"require_independent": true}` only when active, leaving
default output byte-identical.

## Input

The report has exactly these fields. Replace the illustrative identifiers and
hashes with the selected native receipts and SHA-256 of the actual source bytes.
The example is synthetic.

```json
{
  "version": 1,
  "contract_id": "<64 lowercase hexadecimal contract ID>",
  "evidence_id": "<32 lowercase hexadecimal native evidence ID>",
  "coverage_manifest": "input/coverage.json",
  "mechanical": [
    {
      "check_id": "C-001",
      "status": "passed",
      "source": {
        "path": "output/check.log",
        "sha256": "<64 lowercase hexadecimal SHA-256>"
      }
    }
  ],
  "reviews": [
    {
      "kind": "semantic",
      "status": "support",
      "acceptance_ids": ["AC-001"],
      "source": {
        "path": "output/semantic.md",
        "sha256": "<64 lowercase hexadecimal SHA-256>"
      }
    },
    {
      "kind": "independent",
      "status": "not_run",
      "acceptance_ids": ["AC-001"],
      "source": null
    }
  ],
  "independent_required": false
}
```

The corresponding native coverage manifest uses the existing version 1 schema:

```json
{
  "version": 1,
  "task": "T-001",
  "requirements": ["REQ-001"],
  "acceptance": [
    {"id": "AC-001", "requirements": ["REQ-001"], "checks": ["C-001"]}
  ],
  "required_checks": ["C-001"]
}
```

The contract's accepted acceptance IDs must exactly match the manifest's AC IDs,
and its task label must match the manifest and native evidence receipt. Native
coverage retains its `REQ-` and `AC-` ID conventions. Unknown mapping/check IDs,
duplicate records, extra fields, duplicate JSON keys, non-finite numbers and
boolean versions are rejected. Every review names the full fixed set of accepted
AC IDs; support for a different criterion set cannot substitute for it.

## Mechanical observations and reviews

Each declared mechanical record names one native required check. Its status is
`passed`, `failed`, `not_run`, `skipped` or `no_evidence`. An omitted record becomes
`no_evidence`. `passed` and `failed` require a source binding to a log actually
listed by that native check and included in the receipt's evidence bindings.
Other statuses require `source: null`.

A `passed` declaration needs a native `verified` result and current log bytes.
Native `failed` or `regression` results veto a pass even if a mechanical row is
missing, relabeled `passed`, or supported by both reviews. Native `gap`, an
unrecorded receipt, a missing check, and skipped/unexecuted checks stay
unverified. Every check mapped to every accepted criterion must pass; one passing
check cannot conceal another missing or failed check.

Exactly one `semantic` and one `independent` review record are required. Review
statuses are `support`, `withhold` or `not_run`. Support and withholding bind a
separate review file; `not_run` uses `source: null`. Semantic support is required
for a pass. Independent support is additionally required when the explicitly
declared `independent_required` flag is true. Either review's `withhold` blocks a
pass, including an optional independent review.

Review sources must be separate from the staged report, coverage manifest,
contract input/sources, native candidate, native report and native evidence logs.
Semantic and independent reviews cannot reuse the same source path. This checks
structural separation only: distinct files, role names and execution claims do
not authenticate reviewer independence or demonstrate actual execution. Model
support alone always remains unverified. As external motivation for separating
review from authorship and never trusting unauthenticated caller-supplied actor
identifiers as binding authorization, [arXiv:2612.07908](https://arxiv.org/abs/2612.07908)
(§§4.2, 5.3, 5.5) observes in multi-agent benchmarks that flat self-review and
caller-supplied identity claims fail under adversarial pressure unless paired
with independent adjudication and deterministic infrastructure enforcement; this
adapter stays strictly data-only and offline, enforcing structural separation
and caller `--require-independent` overrides without claiming cryptographic
identity or runtime enforcement.

## Results and bounds

The result status is `passed`, `failed`, `unverified`, `blocked` or `stale`.
Staleness takes precedence; current failed checks then take precedence over
withholding or missing reviews. A failed criterion does not erase the separate
result of another criterion. Unresolved consequential contract questions block a
pass. Superseded contracts and changed contract sources are stale. Historical
criterion metadata is used only to display stale results and stable criterion
identity; it never becomes current acceptance authority. A corrupt or missing
contract has no historical accepted criteria.

Results include `contract_id`, `acceptance_ids`, `failed_acceptance_ids`,
`acceptance_results` with per-AC `check_ids`, `mechanical_results`, review records,
`criteria_fingerprint`, `contract_fingerprint`, `report_source`,
`source_bindings`, the native `coverage` result and a combined `fingerprint`.
Bindings use `{path, size, sha256}` and cover selected inputs, native receipt and
contract receipt bytes, and relevant public source files. A stale-contract
short circuit returns `coverage: null` and historical source metadata where
available. Recompute evaluation to check contract supersession; source bindings
alone do not capture that lifecycle. No submitted claim, method, observation or
review body is copied into the result.

`authority` is always `data_only`; `execution_verified` and
`semantic_fulfillment_verified` are always false. `passed` means all declared
current data satisfied the staged structural rules. It grants no permission and
does not independently establish task completion, command execution, source
truth or reviewer identity. Native receipts and hashes preserve their existing
declaration and checksum boundaries.

The adapter reuses native deny/exclude, path, worktree, symlink, hardlink,
credential-path, secret-value and stable-read rules. JSON inputs are limited to
64 KiB each, review sources to 256 KiB, selected mechanical logs to 1 MiB, and
unique staged inputs/logs/reviews to 2 MiB. Native evidence retains its existing
per-file and set bounds. There are at most 64 mechanical records and two review
records. Inputs, selected source bytes, policy, native receipts and contract
lifecycle are rechecked before a current pass can be returned. These checks are
point-in-time observations, not a workspace freeze.

## Auditing partitioned evidence

Use `python skills/agentic-vault/scripts/vault_staged_evaluation.py --vault VAULT audit-parts --input input/parts.json` for a read-only completeness audit. Prepare the following inputs inside the vault.

1. Capture a [task contract](task-contracts.md). Use a ready contract. In a matching coverage manifest declare all required checks, a nonempty `solution_files` array and any pinned `spec_files`. Match the contract's accepted criteria.
2. Write `input/binding.json` before recording any part. Replace the placeholder with the actual contract ID.

```json
{"version":1,"contract_id":"<contract ID>","coverage_manifest":"input/coverage.json"}
```

3. For every part use the [native evidence workflow](evidence.md) for the same task. Pass one snapshot `--artifact` per file for exactly the binding, manifest, every solution and every spec. Record disjoint subsets of the required check IDs. Keep each receipt's logs and report file separate. Optional integrated verification gets its own snapshot and report with all required IDs.
4. Write `input/parts.json` after recording. Replace the placeholders with 2–32 distinct native IDs. Set `integration` to a separate ID if available.

```json
{"version":1,"binding":"input/binding.json","parts":["<first ID>","<second ID>"],"integration":null}
```

Exit 0 indicates complete declared parts with no contradictory integration report. Exit 1 indicates missing, duplicate, pending or unverified checks or an incomplete integration report. Exit 2 indicates invalid or unavailable inputs, such as a stale log, different snapshot, changed contract or reused receipt ID. A permitted gap still counts as unverified. Files share the existing policy checks. The audit limits individual inputs to 64 KiB, artifacts and logs to 1 MiB each, and combined public input bytes to 2 MiB.

Read `parts_complete` separately from `integration`. An absent integrated run stays `not_supplied`. Even `reported_verified` describes an explicit host report only. The audit cannot establish independent execution or replace semantic and independent review in `evaluate`.

The approach draws on [the symmetric q-stability paper, Appendix L.2](https://arxiv.org/abs/2612.11578) and the [Google Research assembly checker](https://github.com/google-research/symmetric-q-stability-lean/blob/d891d0d792fccc54fb9d4cd7a61ac6756678141d/BUILD/check_assembly.py#L243-L261). It uses the native evidence format and requires no Lean toolchain.

## Opt-in sample budget and out-of-taxonomy triage helpers (v0.76.0)

Two pure-Python standard-library helpers support offline evaluation sizing and human review triage without altering `evaluate` or `audit-parts`:

- `recommend_eval_samples(pilot_scores, *, target_se=0.05, min_samples=5, max_samples=50)` (schema `agentic-vault/eval-sample-budget/v1`) computes the unbiased pilot standard deviation (`ddof=1`, `sample_sd_basis`) and bounded `recommended_samples` with an explicit `information_note` warning against generalizing one slice's dispersion to unseen targets. Conceptual API pattern reference: [BioQ API documentation](https://bioq.bio/docs) (`/abag_reliability` `sample_sd_basis` and `recommended_samples`).
- `prioritize_out_of_taxonomy_review(items, *, review_budget_ratio=0.15)` (schema `agentic-vault/out-of-taxonomy-review/v1`) ranks items by `max(out_of_taxonomy_score, 1 - confidence)` into an explicit bounded `selected_for_human_review` slice instead of silently dropping out-of-taxonomy anomalies under a blind confidence cutoff. Conceptual reference: [FLARE / AppleCiDEr (arXiv:2610.30656)](https://arxiv.org/abs/2610.30656).
