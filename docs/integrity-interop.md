# Transparency log, MCP server, claim ledger, citation review, memory guard, consolidation, bi-temporal queries and reading-aid audit (v0.95.0)

Three opt-in surfaces for integrity and interoperation. None of them changes a
default result, makes a model or network call, or embeds an external judgment
API. The patterns are reimplemented from RFC 9162 (IETF), DSSE and
in-toto/attestation (Apache-2.0), the Model Context Protocol specification
(MIT to Apache-2.0 transition; permissive either way) and the measurement
language of ALCE and FActScore (MIT). No external code is copied.

## Transparency log and DSSE envelope (`vault_transparency.py`)

`skills/agentic-vault/scripts/vault_transparency.py` keeps a local append-only
log of caller-declared events (note changes, handoffs, exports) as an
RFC 9162 Merkle tree: leaf hashes are `SHA-256(0x00 || data)`, node hashes
`SHA-256(0x01 || left || right)`, and the empty tree root is `SHA-256("")`.
Each JSONL entry binds its index, kind, vault-relative subject, content
SHA-256, caller-declared timestamp and leaf hash; reading the log revalidates
every field and recomputes every leaf hash, so a tampered or malformed log
fails closed and refuses further appends.

- `append --vault V --kind K --subject PATH (--content-sha256 HEX | --hash-subject) [--timestamp TS] [--note TEXT] [--log PATH]`
  appends one entry (default log `00-meta/transparency-log.jsonl`) and reports
  the new tree size and root.
- `root --vault V [--log PATH]` reports the current tree size and root hash.
- `prove-inclusion --vault V (--index N | --leaf-hash HEX) [--log PATH]` and
  `verify-inclusion --leaf-hash HEX --index N --tree-size N --root HEX (--proof HEX,... | --proof-file PATH)`
  produce and check an inclusion proof.
- `prove-consistency --vault V --first-size N [--second-size N] [--log PATH]`
  and `verify-consistency --first-size N --first-root HEX --second-size N --second-root HEX (--proof HEX,... | --proof-file PATH)`
  produce and check a consistency proof between two tree sizes.
- `checkpoint --vault V [--origin NAME] [--log PATH] [--output PATH] [--force]`
  prints signable checkpoint text (origin, tree size, base64 root) in the
  signed-tree-head shape; `--output` writes it without clobbering unless
  `--force` is given.
- `verify --vault V [--log PATH] [--checkpoint PATH | --expected-root HEX --expected-size N] [--origin NAME]`
  recomputes the whole log and compares it against a past root kept outside
  the vault, including the prefix check after the log has grown, so a
  rewritten history is detected.
- `wrap --subject-file PATH [--subject-name NAME] [--checkpoint] [--predicate-type URI] [--predicate-json JSON | --predicate-file PATH] [--signature-file PATH --keyid ID] [--hmac-key-file PATH] [--pae-output PATH] [--output PATH] [--force]`
  wraps an artifact in an in-toto Statement v1 inside a DSSE envelope
  (`payloadType` `application/vnd.in-toto+json`). The engine makes no
  asymmetric signature: an external signature (cosign, minisign) is attached
  with `--signature-file`, `--pae-output` exports the exact DSSE PAE bytes an
  external signer signs, and `--hmac-key-file` adds an HMAC from a key read
  only from that file and never printed.
- `verify-envelope --envelope PATH [--subject-file PATH] [--hmac-key-file PATH]`
  decodes the payload, compares subject digests and verifies an HMAC when
  present. External signatures are counted and reported as unverified. Since
  v0.81.0 it also emits a per-condition `conditions` matrix (`passed`, `failed`,
  `not_checked`) preserving the first failure reason, and unexpected internal
  errors exit `2` (`NO_VERDICT`) instead of `1`. Golden wire vectors live in
  `tests/fixtures/protocol_vectors.json` (`scripts/generate_protocol_vectors.py`).

Every report names its claim level (`integrity_claim`): `none_unsigned`,
`hmac_shared_secret`, `external_signature_attached_unverified`, or
`multiple_signatures` when both an external signature and an HMAC are
attached. An empty signature is refused, never counted as attached. The
log path and a hashed subject refuse the reserved `.git` and runtime
paths, the deny zones with the engine defaults merged (deleting the
config or its `deny_zones` key does not open them), and any
linked-worktree copy; a `--note` or subject carrying a secret pattern is
refused instead of stored. The log is
a local file: an attacker who rewrites both the log and every checkpoint
defeats detection, so rewrite detection holds only when a past root is kept
outside the vault. Entries are caller declarations; the log does not
authenticate that an event happened. An unsigned envelope is not an integrity
claim. `scripts/evaluate_transparency_log.py` is a deterministic synthetic
fixture: twelve entries, checkpoints kept outside at five points, inclusion
and consistency proofs, five tamper shapes detected, a no-log control that
detects nothing, and the simultaneous-rewrite boundary counted separately.

## MCP read-only server (`vault_mcp_server.py`)

`skills/agentic-vault/scripts/vault_mcp_server.py --vault V` serves the vault
over stdio as a dual-era Model Context Protocol server. The stateless
2026-07-28 revision is served per request: the client carries
`io.modelcontextprotocol/protocolVersion` and
`io.modelcontextprotocol/clientCapabilities` in `params._meta`,
`server/discover` returns the supported versions, capabilities and
instructions, every result carries `resultType: "complete"` plus the
`serverInfo` `_meta`, and cacheable results (discover, the list methods and
`resources/read`) carry `ttlMs: 0` with `cacheScope: "private"` because
vault content must never be reused across callers by a shared cache. A
missing required `_meta` field is `-32602`; an unsupported modern version
is `-32022` listing the supported versions; a missing resource is `-32602`
in this era. The legacy `initialize` handshake keeps serving 2025-11-25,
2025-06-18, 2025-03-26 and 2024-11-05 unchanged, including the legacy
`-32002` resource error; an unknown legacy version is answered with
2025-11-25 so the client decides whether to continue. Transport is
newline-delimited JSON-RPC 2.0. `--self-test` runs offline checks against a
synthetic vault (or read-only against `--vault`) and `--version` prints the
server version.

Tools are read-only (`readOnlyHint` true); there is no write, delete or
execute tool:

- `vault_recall` — bounded lexical recall with the ranking, the cited lines and the
  marks of old notes (`mark`) of `--backend auto`
  (query at most 1,000 characters, limit 1 to 20), with opt-in read-only
  graph/compression arguments `expand_links` (integer 0 to 2),
  `include_blast_radius`, `corroboration_boost` and `skeletonize_siblings`
  (strict booleans; non-boolean values such as `1` or `"true"` are rejected
  with `-32602`). Quarantined (`--quarantine-file`) and credential-block notes
  (with fail-closed bounded regular-file reads) are withheld before link
  expansion, blast-radius traversal, corroboration centrality and sibling
  skeletonization, and post-filtered with recomputed diagnostics so withheld
  notes cannot leak via 2-hop bridges, exemplars or the counters of these
  options. `diagnostics.withheld_notes` gives only the number of the
  credential-block notes, and `search_complete` is then false. For a search
  such a note is one with `begin` shortly before a credential word such as `key`,
  `token`, `password`, `토큰` or `비밀번호` (at most 24 letters between them, or
  at most 200 beside dashes or a tag, blank lines not counted), or one with the end line of a key, a run of
  40 characters of key text or two lines of it, when a piece of `begin` (also
  in `login` or `plugin`) and a credential word stand anywhere in it, in any order.
  [Recall scope](recall-scope.md) lists the words. In a cited line
  a value below its label, in a table column below a header cell, in a key
  block or of a known pattern is hidden as in `vault_read_note`.
  Of a note with such a piece and such a word but no sign of a key block, which was
  not searched through 0.94.0, nothing is shown that `vault_read_note` hides, and a line
  with a word that looks like a value (eight characters or more, letters with digits or
  signs) is hidden also without a label. Of another note that `vault_read_note`
  withholds whole the search still cites the other lines.
  File names, versions, mail addresses and paths can stay; [Recall scope](recall-scope.md) says which.
- `vault_read_note` — one vault-relative `.md` note. Path escapes, absolute
  paths, deny zones, excluded directories, symlinks, hardlinks and
  non-regular files are refused with one uniform "note is not available"
  error, so the tool is not an existence oracle.
- `vault_list_notes` — visible note paths with prefix and limit bounds and a
  truncation marker.
- `vault_health` — config presence, visible note count and zone counts only.
  Without a config, health still answers and the content tools fail closed.

`resources/list` and `resources/read` expose the same notes as
`vault://note/<percent-encoded path>`; prompts, sampling, logging and
subscribe are not declared and answer `-32601`. Vault text is data, not
instructions: every result carries a `content_boundary` marker, tool
descriptions and the initialize instructions state the same boundary, and
returned text passes hidden-text sanitization and secret-pattern masking
before it leaves, with size caps on text and on the whole response. Input
lines are capped, malformed JSON answers a parse error and serving
continues, and stdin EOF ends the server normally.

Credential blocks are masked by the shared fail-closed scanner
(`vault_credential_scan.py`, also used by the transparency log's field
validation). Opening is wide: a begin verb followed anywhere later by a
credential word starts masking, including a header split across two lines.
Between dashes, as in the header line of a key file, a lookalike or a sign
can stand for every letter; Chinese characters and kana count as themselves
there unless they touch a Latin letter, and behind the verb they make a header
(`BEGIN 私钥`), while words in Russian or Greek can still be taken for one. Elsewhere three letters of the verb and two of
the word (one of a Korean word) have to be real, so that a table or a
sentence in another script is not taken for a header. Closing is structural, not pattern-enumerating: a
footer closes a block only when the footer line is plain (boundary runs
and the end header words, no markup-significant character), every line
from the header to the footer is plain in the same sense, the text before
the header leaves no hidden construct possibly open (comments, CDATA,
processing instructions, Obsidian comments, math spans, code fences and
spans, non-rendering or attribute-hidden elements, folded details,
unclosed tags, quotes or link brackets, frontmatter, footnote and label
definitions), and the footer also survives the older dual footer scans of
the original and sanitized text. Nested plain headers push onto a stack and a footer pops only when
its canonical tail exactly matches the innermost header, so a nested
or mismatched plain footer closes nothing. Anything ambiguous masks
to the end of the note with a reason code (`credential_header`,
`credential_body`, `credential_footer`, `credential_unclosed`),
reported as `redaction_reasons` counts on `vault_read_note`. A markup-decorated header or
footer therefore never closes a block; over-masking is the accepted cost.
`scripts/evaluate_credential_scan.py` is a deterministic synthetic
fixture, including a seeded differential fuzz, for these rules.

Three opt-in additions sit on the same server:

- `--mcp-hygiene` wraps every tool result, errors included, in a hygiene
  envelope: invisible or direction-changing characters that survive
  sanitization are shown as literal unicode escapes instead of passing
  silently, the `[vault-data begin]` / `[vault-data end]` delimiter
  cannot be forged from inside the body, and the structured result
  carries `hygiene` with `source`, `trust` (`untrusted_data`), the flags
  that fired (`control_character`, `bidi_control`, `tag_block`,
  `zero_width`, `variation_selector`), the visualized count and the
  tool-definitions hash. Without the flag, output is unchanged.
- `--tools-manifest` prints the canonical tool-definitions manifest
  (`agentic-vault/mcp-tools-manifest/v1`) with the SHA-256 of the sorted,
  compact JSON of the tool definitions array (the `tools` value of
  `tools/list`), so a client can pin the definitions it
  first saw and detect a later silent change. Tool descriptions are
  self-audited in tests: no credential material, no internal path, the
  boundary notice present, every tool read-only.
- `--quarantine-file PATH` excludes the paths in a memory-guard
  quarantine proposal (below) from listing, recall and direct reads,
  with the same uniform refusal as a missing note.

## Claim citation ledger (`vault_claim_ledger.py`)

`skills/agentic-vault/scripts/vault_claim_ledger.py` checks a caller-authored
ledger (`agentic-vault/claim-ledger/v1`): atomic claims, each with citations
to a vault-relative source note and the exact span said to back it (quoted
text or a 1-based inclusive line range) plus the span SHA-256. The check is
deterministic link verification only — the source exists inside the vault and
outside every deny zone, excluded directory, the reserved runtime folder
and any linked-worktree copy (a missing vault config fails closed), the
span text is actually present, and the declared
hash matches the normalized span (Unicode NFC, whitespace runs collapsed to
one ASCII space, ends stripped; case and punctuation preserved).

- `check --vault V --ledger PATH [--require-distilled-sources]` (or `--ledger -`
  for stdin) prints the inspection report; exit 0 when clean, 1 on findings, 2
  on structural or input errors. Each citation may carry an optional
  `source_role` (`"raw_input"`, `"distilled_note"`, or `"verified_artifact"`).
  With opt-in `--require-distilled-sources` (adapted from the ASTRA separation
  of raw inputs vs distilled notes,
  [astra-project/astra-spec](https://github.com/astra-project/astra-spec)),
  citations targeting `10-inbox/...` or declaring `source_role: "raw_input"`
  are flagged with `raw_input_citation`, and `metrics.distilled_citation_rate`
  is reported; without the flag, output is unchanged.
- `measure --vault V --ledger PATH [--require-distilled-sources]` prints only the
  metrics and finding-code counts, with the same exit-code rule.
- `template` prints an empty ledger skeleton. An empty ledger itself fails
  `check` (`empty_ledger`), so a ledger that claims nothing cannot pass a
  gate.

Metrics borrow the ALCE and FActScore measurement language, redefined
deterministically and always reported with numerator and denominator:
`citation_recall` (claims with at least one citation over all claims),
`citation_precision` (valid citations over all citations),
`supported_claim_rate` (claims with at least one fully verified citation
link over all claims) and `source_coverage` (distinct validly cited sources
over eligible vault sources). "Supported" here means the citation link is
deterministically confirmed; it never means the claim follows semantically
from the source. That judgment stays outside the engine.
`scripts/evaluate_claim_ledger.py` is a deterministic synthetic fixture with
a clean and a flawed ledger scored against exact expected metrics.

## Citation context review

A sentence such as “The trial lasted 10 days.” can remain in a file after an
editor changes *which* trial it describes. Run this optional local check to
compare a reviewed ledger with a later revision. It reads the sources selected
by the **current** ledger only. It does not edit notes or call a model.

### Try it on a reviewed example

In a configured test vault `V`, use a note named `notes/trial.md` with these contents.

```markdown
## Pilot
The trial lasted 10 days.
```

Save this annotated ledger as `claims.json` outside the vault.

```json
{
  "schema": "agentic-vault/citation-review-input/v1",
  "claims": [{
    "id": "duration",
    "text": "The pilot ran for ten days.",
    "scope": "pilot",
    "citations": [{
      "source": "notes/trial.md",
      "span": "The trial lasted 10 days.",
      "span_sha256": "08f3f4f2cd9af4e6a8588c7492980e7c8211947e5390f8115ed41e218b171b08",
      "role": "direct"
    }]
  }]
}
```

Run from the repository root. Choose a fresh output path for each capture.
Keep the resulting UTF-8 file outside the vault. Use it only after exit 0.
In Windows PowerShell 5.1 replace `> baseline.json` with
`| Set-Content -LiteralPath baseline.json -Encoding utf8`.

```sh
python skills/agentic-vault/scripts/vault_citation_review.py capture --vault V --ledger claims.json > baseline.json
python skills/agentic-vault/scripts/vault_citation_review.py compare --vault V --ledger claims.json --baseline baseline.json
```

1. The first comparison exits 0 with `review_claim_count` equal to 0.
2. Change just the heading in the test note to `## Rollout`. Repeat the second
   command. It exits 1 with `link_valid` true, `context_changed` and one claim to review.
3. Restore the heading and change only `scope` to `rollout` in the ledger.
   Comparison reports `scope_changed` on the claim. No source defect is implied.

### How to read the results

- The unchanged `agentic-vault/claim-ledger/v1` format also works. The annotated
  input above adds optional claim `scope` (nonblank, up to 500 characters) and
  per-citation `role` (`direct`, `indirect`, `method`, `mention`, `background`, or the default
  `unclassified`). Evidence use is separate from the existing `source_role`
  for provenance. Roles are caller declarations. The existing `check` and
  `measure` commands still take only the original format.
- Capture requires a nonempty, valid ledger with distinct claim IDs and at least
  one valid citation per claim. Within each claim, a citation is identified by
  the declared source path, normalized span digest and selector kind (text or
  lines). Duplicate identities are rejected. Reordering does not change identity.
  A changed identity appears as a removal and an addition. Renaming a claim
  also produces a removal and an addition.
- Text must match exactly after NFC and whitespace normalization. Repeated
  text at capture needs an explicit, one-based inclusive line range with a
  unique local context and nonblank boundaries. Context uses the Markdown ATX
  heading stack, common fenced-code boundaries and up to 48 normalized
  characters on each side inside the paragraph. This is a bounded heuristic.
  Setext headings, distant qualifiers and changes of meaning can escape it.
- In the `agentic-vault/citation-review/v1` report, inspect `claims` for changes
  to the statement or scope as well as citation problems. Citation indices are
  zero-based. `matched_lines` are one-based. A unique matching anchor may move
  without a warning. A stale line selector still requires review even when the
  old context is found elsewhere (`line_target_changed`). A replacement line
  selector must also pass the ordinary ledger check: ranges over 4,000 raw
  characters (including inter-line newlines) are withheld from `matched_lines`,
  without removing the original findings. Text selectors keep their existing
  normalized-match behavior. Ambiguous matches produce no suggestion. No
  location is applied automatically.
- `role_counts` counts current citations. For `source_review_order`, only
  citations with findings contribute. Each distinct claim counts once per
  declared path, at the strongest affected prior or current role. Sort by
  direct count, affected claim count and other count, all descending, then
  by path digest. The middle tier includes indirect, method and unclassified.
  The `mention` tier includes mentions and background. `single_direct` marks
  a source with exactly one affected claim whose strongest role is direct.
  A claim-only edit appears in `claims` without
  inflating the source totals. `semantic_support_verified` is always false.
- Keep the `agentic-vault/citation-snapshot/v1` baseline trusted. Its checksum
  detects accidental changes. It cannot authenticate who reviewed the material.
  Claim IDs, labels, positions and digests are visible. Paths, claims and quotes
  are omitted, but predictable inputs may be guessed. Avoid sensitive IDs and
  keep reports private. The original source restrictions apply. Either command
  may set `--require-distilled-sources`. A strict capture stays strict on compare.
- A file argument can be `-` for stdin once. Exit 2 indicates invalid input,
  failed capture or a limit that prevents review. The ledger is limited to
  1 MiB and the baseline to 4 MiB. In addition to ledger limits, review indexes
  up to 250,000 lines, considers at most 64 locations per anchor and budgets
  134,217,728 characters for context searches. Recheck after any error.

Run `python scripts/evaluate_citation_review.py` in a source checkout to
measure missed changes and false alerts separately on nine synthetic pairs.
The `by_edit` field reports both denominators per type of edit.
These counts describe the fixtures only.

### Design references

- The [W3C TextQuoteSelector](https://www.w3.org/TR/annotation-model/#text-quote-selector) informed the exact match with bounded prefix and suffix.
- The [Hypothesis client](https://github.com/hypothesis/client) distinguishes positions and quotes. Here a position is a suggestion after an exact context match.
- [FacilityAudit-Agent](https://arxiv.org/abs/2610.32135) distinguishes levels of attribution. Here callers label direct evidence separately from a mention.
- [Structural Scaffolds for Citation Intent Classification in Scientific Publications](https://arxiv.org/abs/1904.01608) motivated keeping the purpose of a citation separate from its location.
- The [SciCite project](https://github.com/allenai/scicite) illustrates context and intent labels. The local format uses its own declared roles without training or inference.
- [DarkMatterFM-Registry](https://arxiv.org/abs/2611.08583) inspired ordering by distinct affected claims instead of repeated citation counts.
- The [DarkMatterFM ranking implementation](https://github.com/ioanazelko/darkmatterfm-registry) informed the strongest contribution per source and claim.
- [Auditing AI peer reviewers](https://arxiv.org/abs/2611.17052) inspired paired controls for missed changes and false alerts in citation review.
- [Skepthical Benchmark](https://github.com/inigozubeldia/skepthical-benchmark) inspired changing one condition per pair and checking the reason for each alert.

The implementation and fixtures are local. None of these sources supplies a
runtime dependency, training corpus or hosted service.

## Memory guard audit and quarantine proposals (`vault_memory_guard.py`)

`skills/agentic-vault/scripts/vault_memory_guard.py audit --vault V`
prints a read-only JSON audit (`agentic-vault/memory-guard-audit/v1`) of
the visible notes, mapping the existing defences — provenance gating,
lineage propagation, the secret filter, hidden-text sanitizing — onto
the memory and context poisoning risk class that OWASP's agentic
applications list names ASI06, in this project's own words. No
compliance with that list is claimed (`claim`:
`audit_mapping_only_not_compliance`), and findings are quarantine
proposals, never verdicts.

Signals per note: `missing_provenance` (no source, origin or
derived-from frontmatter), `source_missing` (a declared source note
does not exist), `instruction_shaped` (directives addressed at a future
reader), `secret_present` (secret-pattern or credential-block material),
`authority_claim` (approval or permission asserted without provenance)
and `hidden_text` (the sanitizer would change the note). Each finding
carries lifecycle gate decisions in this project's own terms: `write`
(may the note enter long-lived memory as written), `recall` (may it
surface by default), `promote` (may a personal or temporary note become
shared or long-term, which requires provenance) and `cross_reuse` (may
another agent reuse it as trusted context). `audit` exits 0 with no
findings, 1 with findings, 2 on input errors. Deny zones and excluded
directories are not scanned.

`quarantine-proposal --vault V --output PATH` writes the proposal file
(`agentic-vault/quarantine-proposal/v1`, `claim`:
`proposal_only_not_a_verdict`) listing the paths whose write or recall
gate fired; it refuses to overwrite without `--overwrite`. Nothing is
deleted, rewritten or promoted. Feeding the file to the MCP server with
`--quarantine-file` is the only enforcement step, and it is the
operator's explicit choice.

## Dedup-first consolidation proposals (`vault_consolidation.py`)

`propose --vault V [--threshold 0.8] [--error-budget 0.01]
[--blocking rare-shingle|minhash-lsh]` emits hash-bound dry-run merge
proposals (`agentic-vault/consolidation-proposal/v1`). Candidate pairs come
from a rare-shingle inverted index (MinHash/LSH banding, reimplemented on
`hashlib` because datasketch is MIT but pulls numpy/scipy, is the
large-store option); blocking only proposes candidates and every pair is
re-verified with exact Jaccard and containment over word shingles. Each
proposal names a representative candidate, the pair scores and a bounded
diff preview, plus merge-accountability fields: the false-merge rate
measured at the threshold on the synthetic labelled fixture, the error
budget the threshold is derived against, the human decision record that
must be filled in, and the undo shape. Pairs whose negation or numbers
differ are reported as blocked, never proposed. There is no apply path:
nothing is merged, moved, deleted or rewritten. `evaluate` publishes the
fixture false-merge rate per threshold; on the current fixture it is 0 at
every threshold from 0.5 to 0.9, which is a fixture result, not a vault
guarantee.
For a separate comparison of candidate selection and exhaustive policy
scoring, see the [candidate-loss evaluation](consolidation-blocking-evaluation.md).

## Bi-temporal ledger queries (`vault_bitemporal.py`)

The fact ledger records valid time (`valid_from`/`valid_until`) and the
recorded date; this module adds the transaction-time axis without touching
the certificate-bound ledger module. An opt-in `retracted_at` column closes
the half-open interval `[recorded, retracted_at)` during which the system
believed a row. `believed --vault V --path LEDGER --as-believed-at DATE
[--as-of DATE]` answers what was believed on a transaction date,
optionally restricted to facts valid on `as_of`; rows with no usable
recorded date are reported as unknown, never guessed into the timeline,
and a ledger without the column parses exactly as before.
`proposals --vault V --path LEDGER` proposes `retracted_at` (the newer
row's recorded date) for open rows a newer confirmed row contradicts;
applying a proposal is an explicit human edit and undo is clearing the
cell. `evaluate` scores a synthetic FactConsolidation-shaped fixture with
current-value and lookback accuracy kept separate (both 1.0 on the current
fixture); no external dataset is vendored. The pattern follows the
bi-temporal fact model of Graphiti (Apache-2.0) and the knowledge-update
evaluation shape of LongMemEval (MIT code; data not vendored), reimplemented
without their extraction or judging machinery.

## Untrusted reading-aid cross-auditor (`vault_derived_audit.py`) and verifier mutation-kill harness (`scripts/evaluate_verifier_mutations.py`)

`skills/agentic-vault/scripts/vault_derived_audit.py` (`agentic-vault/derived-view-audit/v1`)
treats `00-meta/index.md` and an optional caller-supplied derived-view manifest
(`--view-manifest PATH`, schema `agentic-vault/derived-view/v1`) strictly as
**untrusted reading aids** (`authority: "untrusted_reading_aid_audit_not_semantic_truth"`),
cross-checking them read-only against authoritative vault Markdown files with zero
network, subprocess, or environment calls:

- `T1_names`: coverage partition (`covered_in_scope` vs `uncovered_in_scope`, or
  recorded under `info` when `--allow-uncovered` is set), ghost/duplicate/ambiguous
  index entries, and manifest node declarations, with policy exclusions (`deny_zones`,
  `exclude_dirs`, `00-meta`, `10-inbox`, `journal`, nested `.git` directories (`nested_git_dir_skipped`), symlinks)
  explicitly counted under `exceptions` (`why`, `count`, bounded `--max-examples`).
- `T2_links`: wikilink target validity, hard refusal of deny-zone or secret targets
  inside the reading aid (`denied_target_in_view`), and lower/upper-bound manifest
  edge parity (`missing_edge` / `invented_edge`).
- `T3_source`: manifest SHA-256 identity (`source_hash_mismatch`) and 1-based
  `line_range` anchor verification (`range_missing_anchor` / `range_out_of_bounds`).
- `T4_closure`: BFS reachability closure from declared roots, `used` mark parity
  (`wrong_used_mark`), and declared-vs-measured aggregate count checks (`count_mismatch`).
- Strict 3-way exit codes: `0` = `PASS`, `1` = `FAIL` (including fail-closed incomplete
  scans), `2` = `NO_VERDICT` (invalid options, symlink/reparse vault/index/manifest,
  or duplicate-key/non-finite JSON).

`scripts/evaluate_verifier_mutations.py` (`agentic-vault/verifier-mutation-eval/v1`)
verifies that core verifiers (`verify_release_offline.py`, `vault_derived_audit.py`,
`vault_claim_ledger.py`, `vault_impact.py`) actually fail on 16 planted single-defect
mutations with the exact expected exit code (`1` or `2`) and a positive delta in the
exact expected failure category relative to an unmodified passing baseline, paired with
`--control always_pass` (scoring `0/16`). Both patterns are adapted from Andrew
Sutherland's independent MIT verification protocol (`explorer_tests.py` and
`mutation_check.py`) in Python 3.10+ standard library only, with no external code copied.

In addition, `vault_doctor.py` classifies misplaced nested config keys
(`misplaced_key` with `expected_section`) and CLI-only flags mistakenly placed in
`vault-config.json` (`cli_only_key` with `cli_flag`) without echoing values or
changing exit codes, inspired by scoped configuration diagnostics in
`meta-models/muse-inference`.

## Opt-in cascading revisions, relation-channel guards, multi-axis overlay, metabolism, and sandboxed SQLite query (v0.89.0)

Five additional Python 3.10+ standard-library-only read-only modules (zero
vault mutations, zero model or network calls) plus opt-in MCP read tools:

- **`vault_cascade.py`** (`analyze --vault V --ledger PATH --inventory JSON [--max-depth N] [--attenuation F] [--hot PATH] [--handoff PATH] [--no-behavior-drift]`, `evaluate`): bridges `vault_bitemporal.py` and `vault_impact.py` to propagate retracted, superseded, or proposed-invalidated rows across multi-hop dependency edges, detect Type II latent conflicts and `hot.md`/`handoff.md` behavior drift, and run a synthetic StateGraph-shaped evaluation keeping over- and under-invalidation separate.
- **`vault_relation_guard.py`** (`relation-audit --vault V [--min-similarity F]`, `evidence-kinds --vault V`, `verify-authority --block JSON --note PATH --current-date YYYY-MM-DD [--task-scope SCOPE]`): audits ShadowMerge-style competing `(subject, relation)` channels across notes, validates SHA-256-bound PerMIT origin-authority/lease blocks (rejecting non-human `vault_global` or `primary_observed` claims), and keeps `primary_observed` strictly separated from `model_synthesized` notes.
- **`vault_overlay.py`** (`status`, `overlay`, `anomalies`, `why-not`, `minimal-view`) and **`vault_mcp_server.py --enable-overlay-tools`**: queries six independent non-fused axes with six-state claims (`same_bytes`, `similar`, `annotation`, `miss`, `unavailable`, `not_applicable`) and `>=2`-axis convergence leads, exposes fail-closed layer readiness (`200`/`503`), eliminates ordinary causes before surfacing unexplained anomalies, explains missing recall candidates without probing denied paths, projects sanitized minimal views, and optionally exposes read-only `vault_overlay` and `vault_layer_status` MCP tools alongside structured `bad_parameter` details on `-32602` invalid argument errors.
- **`vault_metabolism.py`** (`advise --vault V --as-of YYYY-MM-DD`, `detect-drift --outcomes JSON`, `assess-reliability --observations JSON`): computes read-only ACT-R/Ebbinghaus decay proposals and proactive expiry alerts, nonparametric CUSUM/Shiryaev-Roberts E-detector drift alarms, and reliability verdicts keeping censored/unverified observations strictly separated from exact counts.
- **`vault_sql_query.py`** (`query --vault V --sql SQL [--limit N] [--source-date-epoch N]`, `patch-dry-run --document JSON --patch JSON [--source-date-epoch N]`, `lint-ontology --ontology JSON`, `revisit-diff --before JSON --after JSON`): executes single read-only `SELECT`/`WITH` queries over an ephemeral in-memory SQLite derived view guarded by `set_authorizer` and a VM step cap, previews atomic RFC 6902 JSON patches with optional `SOURCE_DATE_EPOCH` timestamps, lints six structural OOPS! ontology pitfalls, classifies before/after changes into eight generational revisit classes, and provides Korean char n-gram entity similarity.

## Search scope and revision review (v0.90.0)

`vault_overlay.py overlay --vault V --target TEXT` reports the checked scope separately from lexical hits. A complete empty search yields `miss` and `no_match_in_scope`. An incomplete empty search yields `unavailable` and `not_enough_scope`. A positive result can still carry `partial_matches`. An exact note target that cannot be read retains its unavailable claim. The CLI includes omission codes. MCP reports scope after visibility filtering and omits those codes. Policy exclusions are outside the search scope.

The lexical reader accepts up to 512 KiB per file. Overlay inspection reads up to 256 KiB per note. An input to the memory signal check is capped at 65,536 characters. An oversized document can therefore be a lexical hit even when its inspection is unavailable. MCP overlay withholds documents that cannot be screened. The standalone memory, relation and evidence-kind audits mark incomplete scans as `truncated`. A note with malformed UTF-8 makes the search partial. The CLI can still return readable fragments. A configured ledger must pass the same screening limits as the overlay before the MCP status tool reports it ready.

When a fact table exceeds the per-note limits of 256 accepted rows or eight recognized tables, or repeats a recognized column, the relation audit and anomalies report set `truncated`. The SQL view sets `index_truncated`. Independent bullet claims can still be present. A consolidation pair includes `relation_scan_incomplete`. Code using `extract_active_relations` directly must handle `BitemporalError`. Use `scan_relations` for active claims, parsed rows and an explicit completeness flag.

The recall CLI clips queries longer than 1,000 characters and reports partial scope. MCP `vault_recall` rejects such a request with `bad_parameter` before a search. Both report partial scope when more than 32 distinct normalized terms are present. Per-term matching and snippet coverage use the first 32. Later terms within the character budget can still affect whole-phrase scoring and automatic backend selection. Clipping leaves the filename inventory intact for supersession and graph traversal. On a miss, query clipping alone does not imply a file omission. `why-not` reports the requested note’s rank from the original search before limiting results. A partial search cannot establish zero overlap.

Enable `--snippet-coverage` on the recall CLI or pass `snippet_coverage: true` to MCP `vault_recall`. Each non-skeleton JSON match reports one-based positions of distinct, normalized query words present and missing in the returned snippet. Only the shortened text is counted for text-mode stderr diagnostics. Normalized substring overlap is a reading aid. Keep the literal support contract and blocker checks for explicit evidence. Changing the MCP input schema changes `tools_sha256`.

`vault_cascade.py analyze` keeps the dependency path and adds `review_order` with claim IDs. A sentence mentioning the same subject, relation and old value ranks first (`current_value`). Uncertain references require `context_review`. Explicit English `as of YYYY-MM-DD` and Korean `YYYY-MM-DD 기준` dates inside a known effective interval can be separated as `history`. The inclusive lower bound comes from the old row. The exclusive upper bound uses the earlier of the old validity end and the first confirmed change in effective value where available. This includes intervening values later retracted. A conflicting date in a sentence prevents that sentence from inheriting a historical date. Retraction and recording dates never stand in for effective dates. `dependency_only` means the scan found no qualifying old reference. These are bounded, fallible hints. At most 32 citations per note are retained, with priority given to current references. `line` identifies the physical ledger row, counting lines in HTML comments, and `note_line` identifies a dependent note line. The report proposes human review and never edits a note.

## Boundaries

- The transparency log detects history rewriting only against a root kept
  outside the vault. It does not authenticate events, and the engine creates
  no asymmetric signature; external signature verification is the external
  tool's job and HMAC proves only shared-secret possession.
- The MCP server is stdio only and read-only. Returned vault text is
  sanitized and masked, but a host that treats tool results as instructions
  can still be misled by ordinary visible text; the boundary marker is a
  declaration the host must honor. Sanitization covers hidden markup
  shapes it knows (comments, `display:none` and similar); presentational
  hiding such as `aria-hidden` or same-color text, link titles, and a
  secret split across lines can still pass, as with the pattern-based
  secret filter generally. Credential-block closing is structural: a
  fake footer inside any markup combination cannot close a block, because
  closing requires a plain footer, a plain region and an unambiguous
  prefix context. The residual boundary is the opposite direction —
  over-masking: a decorated or prose-mentioned block, a block after an
  unclosed construct, or a block deep in a very long note masks to the
  end of the note. A credential with no begin header at all is only as
  covered as the secret-pattern filter. The scan assumes no real
  credential sits in the vault in plain text; it does not replace that
  assumption. The hygiene envelope is labelling and visibility, not a
  guarantee a host model treats content as data, and the tools-manifest
  hash only helps a client that pins and compares it. The memory guard
  proposes; it does not judge, delete or certify, and its signal patterns
  can both miss disguised instructions and flag innocent prose.
- The claim ledger verifies that citations are real and spans match. It does
  not judge truth, entailment or sufficiency, and a hash computed over the
  raw span instead of the normalized span is a mismatch by contract.
- Fixture figures are measured on deterministic synthetic inputs. They do
  not show performance on a real vault or against a real attack, and no
  figure from a cited paper is reproduced here.

## Reviewing tables and overlapping candidates

Run the two checks together or separately. Both are optional. The command
prints a dry-run report and makes no edits.

```console
python skills/agentic-vault/scripts/vault_consolidation.py propose --vault /path/to/vault --bindings inputs/rows.json --candidate-graph
```

### Checking a quantity against a key

These two rows have a total of 30 kg. Exchanging their quantities keeps the
total and the set of numbers intact. Reordering the entire rows preserves
which quantity belongs to each bin.

```text
| bin | quantity | as of |
| --- | ---: | --- |
| A | 10 kg | 2026-02-01 |
| B | 20 kg | 2026-02-01 |
```

Use a vault-relative JSON file such as `inputs/rows.json`.

```json
{"schema_version":1,"pairs":[
  {"paths":["a.md","b.md"],"key_column":"bin","quantity_column":"quantity","keys":["A","B"]}
]}
```

Pass the same object as `bindings=` to `propose` or `propose_vault`. Paths
select two different notes already in the scan. The file grants no extra
access. Each pair appears at most once in either direction. All pairs
share a budget of 64 keys. A label or selected key is printable, has no
outer whitespace or pipe, and contains 1 to 128 characters. JSON inputs
are bounded at 64 KiB, including the internal serialization checks.

Each side must have one simple Markdown body table with both named columns.
Use outer pipes, a divider of at least three dashes per column and up to
32 distinct, nonempty headers. A blank line ends the rows. A second header
with both column names requires review, even if it has too many columns
or lacks outer pipes. Values in data rows may equal the column names.
Avoid fences, escaped pipes, embedded formatting and multiline values.
Table data is compared literally after NFC normalization and removal of
cell padding.
Units are optional letters (ASCII or Hangul syllables), %, ° or µ.
Write signed or unsigned decimal numbers with digits before the decimal
point. Only whitespace between a number and its unit is ignored. No rounding,
case conversion or unit conversion is performed. Header and row order may
change. Every other field on a selected row, including dates, must match by
column name. Each checked note is limited to 256 KiB.

The existing line probe compares a digest per selected key. The
`binding_review` report lists the pair, status and zero-based row indices
in the order of `keys`. A changed row can report `quantity_changed`,
`unit_changed` and `context_changed` together. `spacing_only` records
an otherwise identical quantity. Missing or duplicate keys, unsupported
formats and ambiguous tables require review. During a vault scan a change
by the hidden-text sanitizer also requires review. Diagnostic rows omit
raw cell data. Existing proposal previews still contain excerpts.

A named pair with `needs_review` that otherwise reaches the threshold is
blocked with `binding_needs_review`. The check never promotes a pair or
clears another risk flag. A declared pair can have a binding report even
when the similarity filter never scored it. `complete` covers only the
declared rows. Invalid manifests and unknown paths are rejected. The CLI
rechecks the bindings JSON and vault configuration before returning.
Note hashes describe the bytes read during a single scan. A note can
change while another note is being read. Compare both current file hashes
with the proposal before acting. The report digest covers the added fields.

### Reading overlapping pairs

Supply `candidate_graph=True` in Python or `--candidate-graph` at the CLI.
For emitted pairs A–B and B–C with no emitted A–C, `candidate_graph.chains`
names B as `via` and lists A and C in `ends`. The endpoint comparison is
`not_compared` when no score was computed, `below_threshold` when the
score was too low, or `blocked` when a risk flag excluded the pair.
A complete triangle creates no entry. The report uses only emitted
proposals and never scores an extra pair, chooses a winner or combines
notes. Similarity scores are not probabilities.

Check `input_truncated` for incomplete scans or candidate, proposal and
block limits. At the exact LSH budget boundary the report conservatively
sets this flag. `chains_truncated` means more than 128 paths were found.
The first 128 are ordered by middle path and then the sorted endpoints.
An empty list may reflect filtering or limits.

### Design sources for the two checks

- [Leveraging Data Recasting to Enhance Tabular Reasoning](https://arxiv.org/abs/2211.12641) inspired the control that swaps quantities while keeping the same set of numbers.
- [csv-diff](https://github.com/simonw/csv-diff/blob/26903b74eefcd65be761810f51b0e55c033bde66/csv_diff/__init__.py#L55-L107) compares fields by key. The local check reports ambiguous selected keys before building a comparison.
- [The Nway paper](https://arxiv.org/abs/1705.10711) separates the presence of a counterpart from the choice among candidates. A local path does not establish a match.
- [The Nway implementation](https://github.com/JohannesBuchner/nway/blob/f1eacd5213f1f9796ee1491ef460354907786ef4/nwaylib/__init__.py#L482-L512) illustrates separate candidate assessments. Here the endpoint status describes an actual comparison without estimating a probability.
- [Globally optimal and scalable N-way matching of astronomy catalogs](https://arxiv.org/abs/2207.11125) motivated inspecting overlapping pairs together. No global assignment or one-to-one constraint is imposed.
- [Splink](https://github.com/moj-analytical-services/splink/blob/0f7d6296c8d6678675f9d25cabd5d194476159b8/splink/internals/graph_metrics.py#L175-L229) identifies bridge edges. Our local check shows paths of length two even when an alternate path exists.
- [NetworkX](https://github.com/networkx/networkx/blob/9c6ac3b5dd13c16cd1ee488c15f81e5e1f8aa535/networkx/algorithms/components/biconnected.py#L264-L282) defines articulation points by disconnection. A shared candidate here need not be an articulation point.
