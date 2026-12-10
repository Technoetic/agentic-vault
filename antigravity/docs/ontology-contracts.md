# Optional ontology contracts

Use an explicit JSON sidecar to describe what selected business entities,
directed relations and metrics mean. The helper binds those host-authored
annotations to current Markdown, then checks a structured plan against them.
It is an optional Python3.10+ standard-library helper, not a new storage engine.

Existing aliases, source proofs, dependency checks and revocation remain useful.
The new contract adds stable entity IDs, declared relation types/direction,
literal metric dimensions and a shared read-only preflight surface. No default
hook, recall behavior, existing memory record schema or vault configuration is
changed. Active installation updates and real-vault configuration are separate.

## A fictitious example

The complete small vault is in
[`tests/fixtures/ontology_contracts`](https://github.com/Technoetic/agentic-vault/tree/v0.72.0/tests/fixtures/ontology_contracts).
All names, definitions and dates are fictitious. Its Markdown says Machine Alpha
is located in Factory One; good output counts accepted pieces while planned
output counts planned pieces. Both metrics have the alias `production`.

Run these checkout-relative commands:

```text
python skills/agentic-vault/scripts/vault_ontology_cli.py --vault tests/fixtures/ontology_contracts capture --input 00-meta/ontology/declarations.json
```

Capture prints a source-bound registry; it does not save or edit anything.
To run the remaining example without changing the checkout, copy the fixture to
a temporary directory and explicitly save the output bytes there. This avoids
PowerShell5's UTF16 redirection and preserves source-byte hashes on all platforms:

```python
from pathlib import Path
import json
import shutil
import subprocess
import sys
import tempfile

cli = Path("skills/agentic-vault/scripts/vault_ontology_cli.py").resolve()
with tempfile.TemporaryDirectory() as directory:
    vault = Path(directory).resolve() / "demo"
    shutil.copytree("tests/fixtures/ontology_contracts", vault)
    base = [sys.executable, str(cli), "--vault", str(vault)]
    captured = subprocess.run(base + ["capture", "--input",
        "00-meta/ontology/declarations.json"], capture_output=True, check=True)
    (vault / "00-meta/ontology/registry.json").write_bytes(captured.stdout)
    for operation in (
        ["check", "--registry", "00-meta/ontology/registry.json"],
        ["search-terms", "--registry", "00-meta/ontology/registry.json",
         "--text", "production"],
        ["get-term", "--registry", "00-meta/ontology/registry.json",
         "--id", "metric:good"],
        ["check-answerable", "--registry", "00-meta/ontology/registry.json",
         "--input", "complete-plan.json"],
    ):
        observed = subprocess.run(base + operation, capture_output=True)
        result = json.loads(observed.stdout)
        print(observed.returncode, result["status"])
```

Expected: `0 current`, `1 ambiguous`, `0 matched`, `0 ready_for_evidence`.
The ambiguous search returns both metric IDs and no usable `context`. The
complete plan selects the good-output metric and explicitly names its unit,
grain, population, aggregation and half-open calendar period. Remove a required
slot and the result becomes `needs_clarification`, again with empty context.
Changing even an unrelated byte in the bound Markdown invalidates the old
registry; `get-term` then returns `unavailable` until an explicit new capture.
The published example is exercised by `tests/test_ontology_example.py`.

## Declaration schema v1

Exact root keys are `schema_version` (integer1), `ontology_id`, `version`,
`types`, `entities`, `relations`, `links`, `metrics`. IDs are lowercase ASCII
`[a-z][a-z0-9_.:-]{0,95}`. A version is a host-authored nonempty label; it does not
hide edits when left unchanged. Types are unique host-declared schema categories.
Record IDs across entities, relations, links and metrics must be globally unique.

Every record has `review` (`candidate` or `reviewed`) and one to four `sources`.
Each source is exactly `{path,line,quote,expected_sha256?}`: relative Markdown
path, positive integer physical line, literal quote and optional expected raw
file SHA256. Quotes split only on LF; CR in CRLF is literal and must be present
in the quote. Captured proofs retain raw file binding and a `span_sha256` over
literal UTF8 quote bytes, without newline/Unicode normalization.

| Collection | Exact record keys |
|---|---|
| entities | id, type, label, aliases, review, sources |
| relations | id, label, domain, range, review, sources |
| links | id, subject, predicate, object, review, sources |
| metrics | id, label, aliases, definition, unit, grain, population, aggregation, review, sources |

Entity types and relation domain/range must reference declared types. Links must
reference existing entities/relations with the correct direction and types;
duplicate triples are invalid. Metric dimensions are nonempty strings treated
as literals; the helper does not execute SQL, formulas or validation expressions. Definitions are
source-bound annotations; matching quote bytes does not prove the annotation is
semantically justified. Review state is supplied by the host, not an identity,
signature, approval capability or a status inferred from source text.

At most32 types and128 records total are accepted. Generic JSON work is bounded
to8192 primitive/container nodes, depth12, lists512, dictionaries32 keys and a
64KiB canonical encoded size including the output newline. Schema-specific
limits remain stricter (for example128 aliases per record,4 proofs and32 plan
items). Existing source readers additionally limit unique files, bytes per file
and aggregate source bytes. Compiled proof metadata can make an otherwise small
declaration exceed the output budget; this fails closed.

## Currentness and whole-registry failure

Capture binds the exact declaration file, config, source files and quoted spans.
Check validates strict cached shapes/digest, then re-reads and recompiles the
current declarations under current policy; it does not trust a self-authored
cache checksum. A new digest is not evidence of a verified author or true fact.

Deny/exclude rules, `.git`, symlink/reparse/hardlink restrictions, configured
revocation, and unconditional `00-meta/.agentic-vault/runtime` exclusion apply
before input data is read. Capture/check do not scan the vault. The runtime
guard also applies before configured revocation inputs can be read.

Any malformed, stale, missing, blocked or revoked definition invalidates the
entire registry, including an unselected record: no silent dropping into a
partial pass. All lookups/preflight revalidate that complete registry. Current
policy and exact declarations are part of currentness even when the version
label or quoted text is unchanged. Sources are rechecked after building results;
CLI JSON inputs are checked before that final sweep and metadata-swept afterward.
These are point-in-time observations, not an OS-enforced multi-file freeze.

## Structured plan preflight

`check-answerable` accepts an exact object with `schema_version` (integer1),
`entities`, `relations`, `metrics`. It does not parse a natural-language question.
The host must supply the required plan; its interpretation of a question is not
authenticated by the helper.

- `entities`: unique explicit entity IDs.
- `relations`: unique `{subject,predicate,object}` triples, supported by a
  reviewed link and reviewed dependency closure.
- `metrics`: unique `{id,slots}` objects. Slots must explicitly contain `unit`,
  `grain`, `population`, `aggregation`, `period`. The first four must match the
  metric's literal definition. Period is `{start,end}` in canonical YYYY-MM-DD,
  start strictly before end, with half-open `[start,end)` interpretation.

Unknown or missing IDs, candidate dependencies, unsupported links, missing or
conflicting dimensions, or an empty plan produce stable `gaps`,
`needs_clarification` and empty context. Malformed shapes, duplicate JSON keys,
invalid dates, extra slots and stale input produce `unavailable`.
Search uses NFC/casefold exact ID/label/alias comparison without fuzzy merging;
source text is never normalized. ID lookup of a link includes its reviewed
entities and relation. Other unrelated records are not query context.

`ready_for_evidence` means the supplied plan fits current reviewed annotations.
It proves neither that business data exists for the period nor that a value,
formula, interpretation or eventual answer is correct. No percentage,
`answerable=true`, computed value, SQL or authority to execute is returned.

## Read-only interfaces and status

API modules are `vault_ontology.py` and `vault_ontology_query.py`; the CLI is
`vault_ontology_cli.py`. All commands print canonical ASCII-escaped JSON with
LF and never write registry/source files. Host code may explicitly save output.
There is no management/delete/promotion/SQL/command execution surface.

| Command | Input | Successful status / exit |
|---|---|---|
| capture | --input relative.json | ontology_registry /0 |
| check | --registry relative.json | current /0 |
| search-terms | --registry ... --text ... | matched /0 |
| get-term | --registry ... --id ... | matched /0 |
| check-answerable | --registry ... --input plan.json | ready_for_evidence /0 |

Ambiguous, not-found, needs-review and needs-clarification results exit1.
Unavailable/invalid operations exit2 with empty context/matches/gaps. Every report
is data-only; no hashes or review labels grant execution permission. This
interface is a narrow CLI/API, not an implemented MCP server. It adds no model,
network or database dependency and does not turn on existing optional services.

## Inspiration and evaluation boundary

NVIDIA's [October21,2026 Agent Toolkit article](https://blogs.nvidia.com/blog/enterprise-platforms-agent-toolkit/)
and [Auto Ontology at2a24f5d](https://github.com/NVIDIA/auto-ontology/tree/2a24f5d34ef6b6e168a7f22d308504d3ab36a198)
inspire the business-definition, review/preflight and limited-tool patterns.
Its [Term model](https://github.com/NVIDIA/auto-ontology/blob/2a24f5d34ef6b6e168a7f22d308504d3ab36a198/auto_ontology/semantic/models.py)
and [curated tool surface](https://github.com/NVIDIA/auto-ontology/blob/2a24f5d34ef6b6e168a7f22d308504d3ab36a198/mcp/auto_ontology_mcp/tools.py)
are pinned references, not adopted code or dependencies. Typed domain/range,
file sidecars and structured literal slots are this repository's scoped
application. Existing source/alias/impact/revocation mechanisms are reused.

The upstream [coverage implementation](https://github.com/NVIDIA/auto-ontology/blob/2a24f5d34ef6b6e168a7f22d308504d3ab36a198/auto_ontology/retrieval/entity_coverage/agents/coverage.py)
measures entity-hit coverage, not answer correctness. This helper emits no such
score. Synthetic tests and the fictitious example establish code contracts;
they do not measure model search quality, hallucination reduction, company
data quality or production effectiveness. See [release scope](https://github.com/Technoetic/agentic-vault/blob/v0.72.0/docs/releases/v0.41.0.md)
and [verification](https://github.com/Technoetic/agentic-vault/blob/v0.72.0/docs/verification/v0.41.0.md) for recorded gate status.

## Opt-in evidence tiers and miss diagnostics (v0.69.0)

`vault_ontology_cli.py` and `vault_ontology_query.py` accept two opt-in flags that keep default output byte-identical when omitted:

```text
python skills/agentic-vault/scripts/vault_ontology_cli.py --vault PATH check --registry 00-meta/ontology/registry.json --evidence-tiers
python skills/agentic-vault/scripts/vault_ontology_cli.py --vault PATH get-term --registry 00-meta/ontology/registry.json --id factory_city --evidence-tiers --miss-diagnostics
python skills/agentic-vault/scripts/vault_ontology_cli.py --vault PATH search-terms --registry 00-meta/ontology/registry.json --text "Factry" --miss-diagnostics
python skills/agentic-vault/scripts/vault_ontology_cli.py --vault PATH check-answerable --registry 00-meta/ontology/registry.json --input plan.json --evidence-tiers --miss-diagnostics
```

- `--evidence-tiers` (`include_evidence_tiers=True`): adds `evidence_summary` with `tier_histogram` (`reviewed_multi_source`, `reviewed_single_source`, `candidate_unreviewed`), `n_direct`, `n_transitive`, explicit `counts_include` (`direct_matches_only`, `direct_and_transitive_dependencies`, or `whole_registry_records`), and `obsolete_checked` / `obsolete_records` for superseding/replacement link predicates.
- `--miss-diagnostics` (`include_miss_diagnostics=True`): on `not_found` or unknown plan references, adds bounded `miss_diagnostics` (`why`, up to 5 reviewed-only `near_keys` — never exposing unreviewed `candidate` drafts — and explicit `not_answered` disclaiming non-existence) while keeping `context: []`.
- Conceptual API pattern reference: [BioQ API documentation](https://bioq.bio/docs) (`/go` tier histogram & direct/transitive count disclosure, `/pubchem_preferred` `near_keys`/`why`/`not_answered`); clean-room stdlib implementation with zero external code copied.

## Source path counts and replacement chain ends (v0.70.0)

`--evidence-tiers` (`include_evidence_tiers=True`) also returns the keys below.
Output without the flag is unchanged. With the flag, every key and value that
v0.69.0 returned is unchanged; keys are only added. If the report with the added
keys would not fit the generic JSON bounds above (for example the 64 KiB size),
all of them are left out and the report is the v0.69.0 one, so read the added
keys only when they are present.

`evidence_summary` gains three keys. They cover the reviewed records counted in
`tier_histogram`; a `candidate` record is counted there but is neither listed
nor counted here.

- `source_path_counts`: one `{id, sources, distinct_paths}` item per reviewed
  record, sorted by `id`. `sources` is the number of sources the record lists and
  `distinct_paths` the number of different `path` values among them, compared as
  the strings captured in the registry.
- `same_path_multi_quote`: the number of `reviewed_multi_source` records whose
  `distinct_paths` is 1. A record that lists the same source twice is one of them.
- `exact_duplicate_sources`: the number of sources that repeat the `path`, `line`
  and `quote` of an earlier source of the same record. `expected_sha256` is not
  compared, and the same quote on another line is not a repeat.

A path count is not independence. Two files can copy one origin, and one file
can hold independent observations; the helper does not know where a quote came
from. Tier names and tier counts keep the v0.69.0 rule: a reviewed record with
two or more listed sources is `reviewed_multi_source` whatever their paths.

Each `obsolete_records` entry keeps `id`, `predicate`, `replaced_by` and
`link_id` and gains `final_id`, `hops`, `cycle` and `chain_status`. The walk
starts at `id` and follows replacement links from subject to object, the
direction `replaced_by` already reports. It follows only links that
`obsolete_records` can list: reviewed links with a replacement predicate whose
subject, predicate and object are all reviewed. It is not limited to the records
the query selected, so `final_id` can name a reviewed record that is not in
`context`. `cycle` is `true` only when `chain_status` is `cycle`.

| `chain_status` | When | `final_id` | `hops` |
|---|---|---|---|
| `resolved` | the chain ends at a reviewed record that has no reviewed replacement link | id of that record | links from `id` to `final_id` |
| `cycle` | the chain comes back to a record it already passed | `null` | links followed until a record repeats |
| `ambiguous` | a record on the chain has more than one listed replacement link | `null` | links followed before that record |
| `unresolved` | a record on the chain has a reviewed replacement link whose predicate or object is unreviewed | `null` | links followed before that record |
| `capped` | none of the above was reached within the hop cap | `null` | 16 |

- The walk follows at most 16 links. A longer chain, or a loop that needs more
  than 16 links before a record repeats, is `capped`.
- No link is picked at a fork. Links are counted, not objects: two listed links
  from one record to the same object through two predicates are `ambiguous`. A
  record that has several listed links and also a link with an unreviewed
  predicate or object is `ambiguous`.
- For `unresolved`, the summary does not name the unreviewed record, and the
  reviewed records behind it are not offered as an end. A `candidate` link is
  not followed and does not stop a chain; it changes none of the added keys.
- A record that names itself is a `cycle` with `hops` 1, and a record that leads
  into a loop without being part of it is a `cycle` too.
- The end of a chain and its loops come from the traversal that the
  [note lifecycle audit](note-lifecycle.md) uses for its `superseded-cycle`
  warning and its `terminal_replacement` and `in_cycle` fields. That audit
  reports a note that names itself as an unresolved target, not as a loop.
- Replacement predicates are still matched by name only (`obsolet`, `supersed`,
  `replac`, `deprecat`, case-insensitive). A predicate named in the opposite
  direction, such as `replaces`, is read from subject to object like the others.
  `final_id` is the end of the declared links; it is not a check that the final
  record is current or correct.

Design-pattern reference only: [BioQ API documentation](https://bioq.bio/docs)
(reporting independent evidence origins; resolving a retired identifier to the
end of its replacement chain). No code, data or service call comes from it.
