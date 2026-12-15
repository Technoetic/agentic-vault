# Source-bound task contracts

`vault_task_contracts.py` is an opt-in, standard-library helper for reviewing a task before execution. It records caller-supplied declarations and exact excerpts from selected local files in immutable native runtime receipts. It never executes a command, calls a model, accesses the network, or grants permission.

```text
python vault_task_contracts.py --vault <vault> capture --input input/task.json
python vault_task_contracts.py --vault <vault> inspect <contract-id>
python vault_task_contracts.py --vault <vault> check <contract-id>
python vault_task_contracts.py --vault <vault> revise <contract-id> --input input/revision.json
```

The Python API provides `capture(vault, input_path)`, `inspect(vault, contract_id)`, and `revise(vault, contract_id, input_path)`. `check` is a CLI alias for read-only `inspect`. Capture and revision are explicit writes; repeated identical capture or revision reuses the existing immutable receipt. Operational failures raise `ContractError` with a content-free code; the CLI returns JSON and exit code 2. A syntactically valid ID with missing, corrupt, changed, unsafe, or superseded bindings returns `status: "stale"` from inspection, with empty current accepted declarations. Consumers must gate execution review on `ready_for_execution_review`.

## Input

The JSON object has exactly four keys. Unknown keys, duplicate JSON keys, duplicate IDs, invalid enum values, and booleans in place of integers are rejected.

```json
{
  "version": 1,
  "task": "Local reader",
  "fields": [
    {
      "id": "goal",
      "kind": "goal",
      "text": "Create a small reader.",
      "origin": "user_request",
      "status": "confirmed",
      "sources": [{"path": "notes/request.md", "excerpt": "Create a small reader."}]
    },
    {
      "id": "scope",
      "kind": "scope",
      "text": "Only local notes.",
      "origin": "user_request",
      "status": "confirmed",
      "sources": [{"path": "notes/request.md", "excerpt": "Only local notes."}]
    },
    {
      "id": "ac-title",
      "kind": "acceptance",
      "text": "Opening a note shows its title.",
      "origin": "user_confirmation",
      "status": "confirmed",
      "sources": [{"path": "notes/request.md", "excerpt": "Opening a note shows its title."}]
    }
  ],
  "questions": [{"id": "q-format", "text": "Which optional theme?", "blocking": false, "status": "unknown"}]
}
```

Create `notes/request.md` separately with those three exact sentences. Each source excerpt must occur literally in its UTF-8 source file; hashes bind the complete file. A source cannot be the input JSON itself. All paths use a portable vault-relative spelling with forward slashes and inherit the native deny/exclude, credential-file, reserved-store, symlink/reparse-point, hard-link, stable-read, size, and secret policies. An unsafe or changed source fails closed without returning its contents.

Field kinds are `goal`, `scope`, `non_goal`, `constraint`, and `acceptance`. Origins are `user_request`, `user_confirmation`, `repository_fact`, and `host_default`. Field status is `confirmed` or `proposed`. Every field except a host default requires at least one source. IDs begin with an ASCII letter and contain at most 64 ASCII letters, digits, underscores, or hyphens; IDs are unique across both fields and questions. Task labels are bounded to 256 characters, field text and excerpts to 4,096 characters. Questions have exactly `id`, `text`, `blocking` (a JSON boolean), and `status` (`open`, `resolved`, or `unknown`).

Only confirmed fields declared as `user_request` or `user_confirmation` enter `accepted_fields`. Repository facts are returned separately; proposed fields and host defaults never become accepted requirements automatically. A confirmation still requires its explicit source declaration. These origin labels describe what the caller says: an exact excerpt does not authenticate the author or prove the excerpt supports the declaration. The helper cannot prevent a dishonest caller from mislabeling a source; reviewers retain that responsibility.

## Result and readiness

Capture, inspection, and revision return the same stable result shape:

- `contract_id` and `fingerprint`: the SHA-256 identity of the complete bound payload.
- `status`: `ready_for_execution_review`, `needs_clarification`, or `stale`.
- `task`, `fields`, `accepted_fields`, `repository_facts`, `acceptance_ids`, and `questions`: normalized declarations, sorted by ID.
- `input_source`, `source_bindings`, and `config_sha256`: current input/source/configuration byte bindings.
- `parent`: null or the previous `contract_id` and native `receipt_sha256`.
- `receipt_sha256`, `path`, `limits`, `authority: "data_only"`, `limitations`, and `historical_metadata` (normally null).

Readiness requires exactly one accepted goal, at least one accepted scope field, at least one accepted acceptance criterion, and no blocking question whose status is open or unknown. A nonblocking unknown question is allowed. Readiness means the declarations are ready for execution review; it is neither execution approval nor evidence that the task is complete.

The published limits are 64 KiB per input/receipt, 256 KiB per source, 2 MiB across input and selected sources, 64 fields, 32 questions, 64 unique source files, 64 receipts in a revision chain, 256 contracts, and 4,096 runtime directory entries scanned. Reaching a bound fails closed. Capture uses the existing native advisory lock and atomic publication path; inspection writes nothing.

## Revision and freshness

`revise` supplies the parent through its API argument. The input cannot forge a parent or receipt ID. A revision receives a new content-derived ID and preserves the previous receipt unchanged. Its parent binding includes the parent's native receipt checksum. The previous contract becomes stale when a verified child receipt exists, so evaluations must select the revision explicitly. An already superseded parent cannot acquire another different revision. Identical revision calls reuse the same child.

A revision may replace an input or source that made its parent stale; the historical parent's source files need not remain current. Its immutable native receipt and complete parent chain must still verify. Inspection rechecks current input bytes, normalized declarations, literal excerpts, selected source bytes, configuration, receipt integrity, parent receipt bindings, and supersession. Stale results clear current accepted fields, IDs, and bindings. If the receipt and parent chain verify but its source/input/configuration/supersession is stale, `historical_metadata` retains `task`, `acceptance_ids`, `accepted_fields`, `source_bindings`, `input_source`, `config_sha256`, `receipt_sha256`, and `path` for stale display and fingerprint comparison only. It never supplies current acceptance and cannot make an evaluation pass. Corrupt or unsafe receipts and parent chains have no historical metadata. A changed source, even an irrelevant trailing byte, requires an explicit new capture or revision.

Checksums detect ordinary corruption and bind data. They are not signatures, proof of source truth, authenticated identity, execution evidence, or permissions. Retain each revision's input and sources separately when historical current inspection is needed. Staged evaluation consumes the current contract's accepted acceptance IDs and retains its own evidence limitations.

## Opt-in underspecification audit (`--underspec-audit`, v0.69.0)

Pass `--underspec-audit` to `inspect` or `check` (or `inspect(vault, contract_id, underspec_audit=True)`) to append a deterministic `underspecification_audit` block (`agentic-vault/underspec-audit/v1`) without extra disk reads or default output changes:

```text
python skills/agentic-vault/scripts/vault_task_contracts.py --vault <vault> inspect <contract-id> --underspec-audit
python skills/agentic-vault/scripts/vault_task_contracts.py --vault <vault> check <contract-id> --underspec-audit
```

- Separates `execution_failure` (stale/changed/superseded runtime bindings) from `source_underspecification` (missing blocking goal/scope/acceptance dimensions or unresolved blocking questions), `complete_with_advisories` (missing `constraint`/`non_goal`, unresolved non-blocking questions, unconfirmed `proposed` fields, unsourced `host_default` fields, or `retrieved_but_unlinked_facts`), and `none`.
- `retrieved_but_unlinked_facts` flags `repository_fact` records whose bound sources and excerpts do not connect to any accepted field.
- Conceptual reference: [Reconstructing Implicit Scientific Knowledge (arXiv:2609.35900)](https://arxiv.org/abs/2609.35900) and [Quantifying Reconstructability with Information Theory (arXiv:2605.11154)](https://arxiv.org/abs/2605.11154); structural declaration audit only, never infers domain truth.

## Opt-in handoff identity and pre-signing requirement audits (`handoff-audit`, `manifest-audit`, v0.76.0)

Two read-only opt-in subcommands audit coding-agent handoff logs and pre-signing requirement manifests without changing `capture`, `revise`, `inspect`, or `check`:

```text
python skills/agentic-vault/scripts/vault_task_contracts.py --vault <vault> handoff-audit --input input/handoff.json
python skills/agentic-vault/scripts/vault_task_contracts.py --vault <vault> manifest-audit --input input/manifest.json
```

- `handoff-audit` (`audit_handoff_identity`, schema `agentic-vault/handoff-identity-audit/v1`) inspects `records` for missing `sender_id`, shared agent-name collisions without distinct instance IDs, sender/recipient instance ID collisions, self-echo reported as a remote reply, child `approval_mode` escalation above `parent_approval_mode`, writes recorded under `plan` or `read_only` mode (`kind: "write"` or `performed_write: true`), unacknowledged `exec_cwd` vs `target_cwd` divergence, and missing or topic-mismatched `correlation_id` / `reply_to` links.
- `manifest-audit` (`verify_requirement_manifest`, schema `agentic-vault/requirement-manifest-audit/v1`) checks that every requirement `quote` appears verbatim in `source_text`, screens quotes for pre-signing injection patterns, enforces valid checkable deterministic predicates (`must_contain`, fail-closed `must_not_contain`, type-safe `equals_field`, normalized traversal-free `path_within`, non-negative integer `max_count`), optionally verifies an HMAC-SHA256 transit signature in Python (`hmac_key`, failing closed when a signature is present without a key), and evaluates an optional `decision` object.
- Both subcommands exit `0` when clean/pass, `1` on detected violations, and `2` on invalid or unsafe vault inputs. All results stay `authority: "data_only"` and never prove unstated semantic completeness or grant execution approval.
- Conceptual references: [Who Said That? Identity and Intent in Coding-Agent Handoffs (arXiv:2612.13980)](https://arxiv.org/abs/2612.13980), [Signed but Not Safe: Requirement Integrity in Multi-Agent LLM Handoffs (arXiv:2611.07483)](https://arxiv.org/abs/2611.07483), and shared multi-agent crew logbook structure in [obsidian-second-brain](https://github.com/eugeniughelbur/obsidian-second-brain) (MIT, conceptual reference only; zero code copied).

## Opt-in command outcome and handoff lineage audits (`command-outcome-audit`, `handoff-lineage-audit`, v0.77.0)

Two read-only opt-in subcommands check what a handoff or a compaction summary declares about command results and about what it was written from. `capture`, `revise`, `inspect`, `check`, `handoff-audit` and `manifest-audit` are unchanged:

```text
python skills/agentic-vault/scripts/vault_task_contracts.py --vault <vault> command-outcome-audit --input input/outcomes.json
python skills/agentic-vault/scripts/vault_task_contracts.py --vault <vault> handoff-lineage-audit --input input/lineage.json
```

Each reads a vault-relative JSON file shaped `{"records": [...]}` with 1 to 256 records.

- `command-outcome-audit` (`audit_command_outcomes`, schema `agentic-vault/command-outcome-audit/v1`) takes records of `id`, `claim` (`confirmed` or `unconfirmed`), `exit_code`, optional `timed_out` and `output_complete`, `basis` (`terminal_output` or `persistent_artifact`) and optional `artifacts` (up to 16 `{path, sha256}` bindings). A `confirmed` claim over a non-zero exit, a timeout or cut-off output is reported as `nonzero_exit_recorded_as_confirmed`, `timeout_recorded_as_confirmed` or `partial_output_recorded_as_confirmed`, unless the record rests on an artifact whose current bytes match the declared hash. A record with no exit code is reported as `missing_exit_code`, a `persistent_artifact` basis that names no artifact as `artifact_basis_without_artifact`, and an absent or changed artifact as `artifact_missing_or_changed`. An artifact that the bounded reader refuses is reported as `artifact_not_verifiable`, which says nothing about its bytes: a binding is checked only when it names, by its canonical vault-relative path with forward slashes, a regular UTF-8 file of at most 256 KiB inside the vault, outside deny zones and without secret-like text, and one run reads at most 8 MiB of bindings. From v0.77.1 a read starts only while the most one read can take (256 KiB and one byte) still fits in that budget. An accepted file counts its size, and a read that started without ending in an accepted file counts that most, because its bytes may have been read before the refusal; a file that is absent before the read counts nothing. Before v0.77.1 only accepted files were counted, so files refused after being read could take a run past the budget. Once the budget is spent, every further binding is reported as not verifiable, so a run of largest-size files verifies 31 of them. `exit_code` is an integer from -2147483648 to 4294967295, so the signed and the unsigned spelling of a Windows status are both accepted. `confidence_tiers` counts the records as `file_derived`, `terminal_derived` or `unconfirmed`; a record with any finding counts as `unconfirmed`.
- `handoff-lineage-audit` (`audit_handoff_lineage`, schema `agentic-vault/handoff-lineage-audit/v1`) takes records, oldest first, of `id`, optional `parent`, `written_from` (`full_record`, `previous_handoff` or `unknown`) and optional `record_refs` (up to 32 `{path, sha256}` bindings). It reports `summary_of_summary` for a handoff rewritten from the previous handoff, and `lineage_unknown`, `full_record_without_reference`, `unknown_parent`, `previous_handoff_without_parent`, `record_reference_missing_or_changed` and, under the same reader limits as above, `record_reference_not_verifiable`. `max_generations_without_record` is the longest run of handoffs since one was last written from a record whose bytes still match. A handoff not written from such a record counts one generation more than the handoff it followed, so a single handoff of unknown origin counts 1. It follows its `parent` when that names an earlier record. Otherwise, whatever its `written_from`, it is read as following the record just before it: with no `parent`, or with one that names no record, a later record or the record itself (v0.77.1; before that only a `previous_handoff` record without `parent` was read this way, so such a chain counted from 1 again).
- Both subcommands exit `0` when nothing is reported, `1` when something is, and `2` on invalid or unsafe vault inputs. Results stay `authority: "data_only"`. They audit declarations only: no command is run, no terminal output is read, and a handoff's text is not compared with the record. A matching hash binds bytes. It does not show that a claim is true or that the writer read the record.
- Conceptual references: [Compaction as Epistemic Failure: How Agentic LLM Tools Fabricate Confirmed Results from Killed Processes (arXiv:2607.13071)](https://arxiv.org/abs/2607.13071), which reports the partial output of a timed-out command carried into a summary as a confirmed result and gives no record format, so the fields here are this tool's own; and [Agents Cannot Hand Over What They Have Not Yet Understood (arXiv:2611.18642)](https://arxiv.org/abs/2611.18642), whose result that a handoff written again from the full record loses less than one rewritten from the previous note comes from synthetic worlds and may differ in size elsewhere.
