# Declared dependency review planning

`vault_review_plan.py` builds a read-only worklist from an existing `vault_impact.py` inventory and a caller-declared complete dependency graph. It does not infer truth or discover lineage. A graph declaration is not authentication that all real dependencies have been supplied.

```console
python skills/agentic-vault/scripts/vault_review_plan.py --vault /path/to/vault --inventory inventory.json --graph graph.json
```

Both inputs must be explicit, distinct, safe relative JSON files inside the vault. No output-file, recapture, edit, model, subprocess or network action is supported. Exit codes are 0 current, 1 review required and 2 invalid/unavailable. `--help` describes arguments. Duplicate options, abbreviated flags, duplicate JSON keys, nonfinite numbers and unsafe input aliases are rejected. Error output uses fixed codes, never exception text or note bodies.

## Graph and API

```json
{"schema_version":1,"dependencies":[
  {"claim_id":"A","depends_on":[]},
  {"claim_id":"B","depends_on":["A"]},
  {"claim_id":"C","depends_on":["B"]}
]}
```

Every inventory claim must appear exactly once, including roots with empty parents. There are at most 128 claims and eight parents per claim. Unknown, duplicate and self edges, cycles, missing claims and extra schema fields invalidate the entire plan. Identifiers are exact inventory identifiers; names and aliases are not merged.

`plan_review(vault: Path, inventory: dict, graph: dict) -> dict` snapshots bounded JSON inputs before validating them, then rechecks caller input bytes before returning. Successful results have type `knowledge_review_plan`, authority `data_only`, schema version 1, config/inventory/graph digests, `claims`, `review_order`, `affected_notes` and `actions`. Graph digest binds the supplied JSON declaration; changing list order changes that digest even when the dependency relation is equivalent.

Each claim preserves the exact existing impact result in `direct`, including owning-note and individual-source statuses. `inherited_status` and `upstream` explain the additional review requirement. For each directly affected ancestor, the planner retains one shortest dependency path, breaking equal-length ties lexicographically. It never enumerates all possible paths. Explanations traverse at most 128 roots by 128 nodes by eight parents, with paths bounded by 128 nodes. Output exceeding 64 KiB, including portable CRLF newline allowance, becomes unavailable with no usable partial order.

If A's source changes, B and C require review even when their own Markdown bytes remain identical. `review_order` uses a lexicographically stable topological ordering of affected claims. Owning notes are sorted and deduplicated. `review_then_recapture` actions are data for a caller to consider, not commands or authorization to execute. Direct and inherited causes coexist; unrelated branches remain current.

## Guard scope and limitations

The planner reuses inventory schema validation, actual `check_inventory` direct results and current policy/read guards. It observes source content hashes and identities before direct checking and after worklist construction, and rechecks policy/configuration and observed bytes. Missing and blocked sources retain their direct review requirement and propagate it without bypassing deny rules. Blocked files use only policy-permitted metadata observations; denied bytes are never opened. Changed observations, configuration or CLI input identity/bytes invalidate the whole result. Existing source-count, byte, runtime, deny/exclude, hardlink and reparse restrictions remain in force; adding graph capacity does not expand those limits. JSON input/output is limited to the existing 64 KiB budget.

Checks are point-in-time observations. A/B/A changes or malicious ancestor replacement outside final observations are not prevented, and no filesystem freeze is claimed. Inventory bindings establish byte versions, not semantic correctness. Ontology definitions may be represented by claims owned by Markdown notes; whole-registry recapture and revalidation remain separate caller operations. Existing ontology registry validation is unchanged.

The conceptual reference is DVC's declared computation graph, previously researched generally and now applied specifically to explicit review propagation: [`treeverse/dvc` pinned source](https://github.com/treeverse/dvc/tree/1c06f9860af61d3947adafac99d8206f713dbfdd), formerly `iterative/dvc`. No DVC code is copied and no computational execution or cache semantics are implemented.

## Opt-in freshness table and sliding-window change digest (`--freshness`, `--since-days`, v0.69.0)

```console
python skills/agentic-vault/scripts/vault_review_plan.py --vault /path/to/vault --inventory inventory.json --graph graph.json --freshness --since-days 7
```

- `--freshness` (`plan_review(..., include_freshness=True)`): appends `freshness` (`agentic-vault/review-freshness/v1`) listing `observed_at`, `max_age_hours`, `unavailable_layer_count`, and per-path `mtime_utc`/`age_hours` strictly from already-read regular files. Missing and policy-blocked files report `mtime_utc: null, age_hours: null` without opening denied bytes.
- `--since-days N` (`plan_review(..., since_days=N)`, integer `1..3650`; duplicate or out-of-range flags fail closed with exit code `2`): appends `change_digest` (`agentic-vault/review-change-digest/v1`) with `schema`, `window_days`, `window_start_utc`, `window_end_utc`, `recently_modified_paths`, `total_recently_modified`, and `recently_affected_claims`.
  - v0.70.0 adds a split of the claims in `recently_affected_claims` to the same digest: the lists `changed_since_capture` and `mtime_only_since_capture` and the counts `total_changed_since_capture` and `total_mtime_only_since_capture`. Every v0.69.0 key keeps its value. The split repeats what the plan's direct check compared: it reads no file again and does not guess whether many mtimes were reset at once.
  - `changed_since_capture`: claims with a file of their own (owning note or source) in the direct status `changed`: the file was read, and its path, SHA-256 or size differs from the inventory binding. This comparison is what makes the claim `review_required`, so the claim is listed whatever the mtime of that file is.
  - `mtime_only_since_capture`: claims whose plan status is `current` and that are listed only because the mtime of one of their files is inside the window. The key means "same bytes as at inventory capture", not "unchanged within the window": a file can change and change back. Every file of such a claim was read with the path, SHA-256 and size of its inventory binding. The inventory stores no capture time and no mtime, so a claim whose file was last written inside the window before the capture is reported here as well.
  - The two lists are disjoint subsets of `recently_affected_claims`, and `recently_affected_claims` without `mtime_only_since_capture` is the set of claims in `review_order`. A listed claim in neither list requires review without a `changed` file of its own: one of its files is `missing` or `blocked`, so no bytes were compared, or the requirement comes from an ancestor (`inherited_status`). An inherited requirement is never reported as mtime-only, even when the claim's own files equal their bindings and one of their mtimes is inside the window.
  - Limits: mtime still selects the window. A checkout or a sync tool that moves mtimes into the window still adds those paths to `recently_modified_paths` and their claims to `recently_affected_claims`; the split reports the `current` ones among those claims under `mtime_only_since_capture` and removes nothing. A changed file whose mtime is outside the window is not in `recently_modified_paths`; its claim is listed because it is `review_required`. `changed_since_capture` repeats the binding comparison, which is not the same as "content changed": on Windows a file renamed only in letter case is `changed` with the same bytes, and a file rewritten into bytes the reader rejects (invalid UTF-8, a bare CR, more than 512 KiB) is `blocked`, so its claim is in neither list unless another file of the claim is `changed`.
  - Output limit: the four keys repeat each listed claim identifier at most once more. When the result with them would exceed the 64 KiB output limit, all four are left out together and the result is the v0.69.0 result, so for the same inputs `--since-days` returns a plan whenever v0.69.0 returns one; a result that is too large without them is unavailable, as in v0.69.0. Absent keys do not mean empty lists. Both lists can be derived from the rest of the same output: `changed_since_capture` is the claims with a `changed` status in `claims[].direct` (`note_status` or `sources[].status`), and `mtime_only_since_capture` is `recently_affected_claims` without the claims in `review_order`.
- Default output without either flag is byte-identical. Conceptual API pattern reference: [AstroQ API documentation](https://astroq.ai3discovery.com/docs) (`/freshness` and `/new?days=N`). The split follows a design pattern from the same documentation, which states that a layer's first load on an engine host is left out of the `catalog.layers` list of `/new` by default and is named in a separate list. It is cited as a design pattern only: no AstroQ code, data or endpoint is used, and the split excludes nothing from the v0.69.0 lists.

## Selecting checks and replaying earlier failures

Add `--recheck input/recheck.json` to the command above, or pass `recheck=spec` to `plan_review`. The selected JSON file includes a coverage manifest, a complete claim-to-acceptance mapping and up to 64 historical cases. This example assumes the inventory and graph contain claims A, B and C.

```json
{
  "version": 1,
  "coverage": {
    "version": 1, "task": "T-1", "requirements": ["REQ-1"],
    "acceptance": [
      {"id":"AC-1","requirements":["REQ-1"],"checks":["C-1"]},
      {"id":"AC-2","requirements":["REQ-1"],"checks":["C-2"]}
    ],
    "required_checks": ["C-1","C-2"]
  },
  "mapping": {"A":["AC-1"],"B":["AC-2"],"C":["AC-2"]},
  "history": [{"changed_claims":["A"],"failed_checks":["C-2"]}]
}
```

Each case supplies the directly changed roots and the checks that actually failed. The selector follows today's declared graph from those roots and compares the recommended IDs with the failures. Use null for unknown roots. An empty history provides no replay evidence. The report includes the input digest, per-claim reasons, the unique sorted checks, and each replay outcome. It never runs a check.

A missed failure, unreplayable case, incomplete mapping or unavailable source forces `mode: full` with every required check and exit 1. Malformed inputs or an invalid coverage graph produce no usable selection and exit 2. A valid subset is advisory. An omitted real-world dependency can still cause an omission. Keep the full release checks.

The new replay method draws on [MoAI-ADK v4 past-failure selection tests](https://github.com/modu-ai/moai-adk/blob/ca7aea3bce3c5bdbdd45b8e9c63cd351919ad9f3/tests/check_affected_selection_replay.rs#L201-L243). The earlier v0.21.0 diagnostics drew on the Go generation.

## Source observations

A copied file can have a recent modification time while its contents
describe an older observation. Add a separate JSON input when you know
the observation times. The normal `--freshness` table continues to
describe local files.

```console
python skills/agentic-vault/scripts/vault_review_plan.py --vault /path/to/vault --inventory inventory.json --graph graph.json --source-checks sources.json --freshness
```

In this example `b.md` must already be an inventory source. Replace `null`
in `sha256` with the 64 lowercase hexadecimal digits of the file digest
recorded on the successful fetch when that digest is available.

```json
{"schema_version":1,"sources":[{
  "path":"b.md",
  "source_at":"2026-02-01T00:00:00Z",
  "last_success_at":"2026-02-07T00:00:00Z",
  "last_attempt_at":"2026-02-08T00:00:00Z",
  "status":"rate_limited",
  "sha256":null
}]}
```

The equivalent keyword is `source_checks=` for `plan_review`. A collector
supplies these observations and retains the previous success across a
failure. The planner never contacts an upstream service or saves state.
Supply 1 to 128 distinct source paths from the inventory within the usual
64 KiB bounds. Each record requires all six fields. Paths omitted from
this subset appear under `unreported`. Use ISO timestamps with seconds,
an optional 1–6 digit fraction and a known UTC offset or `Z`.

- `source_at` is the time represented by the source, or `null` if unknown.
- `last_success_at` must equal `last_attempt_at` when `status` is `ok`.
  For `rate_limited`, `timeout` or `failed`, keep the previous success
  time, source time and digest. When no success is known all three must
  be `null`. A success cannot be later than the last attempt.
- `source_checks.sources` reports UTC instants, source age in hours,
  file time, a digest comparison and reasons. A failed attempt gives
  `unknown` even if the old bytes still match. So do clock anomalies,
  a missing source time, unavailable or changed files, or an absent
  digest. A future observation has no age. `matched_observation` means
  only that supplied metadata agrees with local bytes and time checks.
  It gives no guarantee of current upstream data or genuine timestamps.

The result includes a digest of the canonical input. These diagnostics
leave review order, actions and exit status alone for valid, bounded plans.
An unchanged local plan can be `current` with an `unknown` source observation.
Malformed, unsafe, aliased, oversized or changing inputs yield exit 2.
The combined report must fit the existing output limit.

- [The dbt freshness implementation](https://github.com/dbt-labs/dbt/blob/b0c589603a98a6966d301aa50fc751b074e0938a/crates/dbt-freshness/src/freshness.rs#L59-L88) distinguishes data load time from snapshot time. The local report also preserves the last successful observation after a failed attempt.
