# Knowledge impact inventory

This opt-in tool records explicitly declared note dependencies and checks their file versions. It does not extract claims, judge truth, or authorize actions. Hashes provide integrity checks, not authenticity or signatures. Results describe a point-in-time observation; review is needed when any owner or source changes, disappears, or is blocked.

Declare a non-empty JSON object with `schema_version: 1` and `claims`, each containing a unique `claim_id`, an owning vault-relative Markdown `note`, and a non-empty array of Markdown `sources`. Paths must be portable, allowed by the current deny and exclude policy, and contain no symlinks or reparse points. Duplicate sources within a claim and a source equal to its owner are rejected. The same source can be shared across claims.

For example, save this as UTF-8 `declarations.json` after replacing the two paths with existing allowed notes:

```json
{
  "schema_version": 1,
  "claims": [{
    "claim_id": "retention-policy",
    "note": "20-knowledge/policy-summary.md",
    "sources": ["20-knowledge/policy-source.md"]
  }]
}
```

```console
python skills/agentic-vault/scripts/vault_impact.py --vault VAULT capture --input declarations.json
python skills/agentic-vault/scripts/vault_impact.py --vault VAULT check --input inventory.json
python skills/agentic-vault/scripts/vault_impact.py --vault VAULT check --input inventory.json --transitive
python skills/agentic-vault/scripts/vault_impact.py --vault VAULT check-decisions --input decisions.json
```

Both inputs are vault-relative JSON files. Output is JSON on stdout; neither command writes a file. Save a captured inventory explicitly if needed. Capture emits `knowledge_dependency_inventory` with SHA-256 and size bindings, configuration hash, and `inventory_sha256`, computed over the canonical compact ASCII JSON encoding of the remaining fields with sorted keys. Check emits `knowledge_impact_review`, `authority: data_only`, claim and source statuses (`current`, `changed`, `missing`, `blocked`) and sorted affected owner paths. Claim status is `current` or `review_required`. A changed or unavailable configuration, malformed inventory, race or input failure returns a structured `unavailable` result. Exit codes are 0 for capture/current, 1 for review required, and 2 for unavailable.

### Transitive staleness, cycle detection and decision guards (v0.83.0)

Adapted from the staleness propagation and excluded-option invariants of [ASTRA (`astra-project/astra-spec`)](https://github.com/astra-project/astra-spec) (pure Python stdlib, zero external code copied):

- **`check --transitive`**: preserves the exact default `check` output when omitted. When enabled, walks downstream claims whose `sources` reference an already-affected owner `note`, adding top-level `transitive: true`, `directly_affected_notes`, `transitively_affected_notes`, and elementary dependency `cycles`, plus per-claim `propagation_status` (`current`, `direct_changed`, `transitively_stale`, `cycle_detected`) and `stale_via`. Downstream claims whose owner becomes transitively stale are marked `review_required` (exit 1), and dependency cycles also require review (exit 1).
- **`check-decisions --input PATH`**: validates a bounded decision specification (`agentic-vault/decision-guard/v1`, max 64 KiB, max 64 decisions, max 32 options per decision, max 64 selections) and emits `agentic-vault/decision-guard-report/v1` (`status: "ok"`, exit 0 when clean; `status: "violation"`, exit 1 on violations; `status: "unavailable"`, exit 2 on schema/input error). Checks `EXCLUDED_OPTION_SELECTED` (both direct and inherited across `derived_from` ancestry), `UNKNOWN_OPTION`, `UNRESOLVED_DECISION`, `UNKNOWN_DERIVED_FROM`, `DERIVED_FROM_CYCLE`, and `MISSING_DECISION`.

Inputs are bounded to 64 KiB JSON, 128 claims, eight sources per claim, 64 unique files and 512 KiB per file. Shared memory guards also limit total read bytes and input depth. Capture reserves two trailing bytes for portable CRLF stdout and rejects inventories that exceed the JSON or schema limits, so successful output can be used as check input. Store captured output as UTF-8; a shell's default redirected encoding may differ. Capture rechecks every file and the configuration; check repeats observations, including missing and blocked paths, and rechecks successfully read files and the configuration. A file changing during a read makes the result unavailable. Concurrent changes after the final observation remain possible.
