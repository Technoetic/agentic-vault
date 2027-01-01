# Recall read scope

`vault_recall.py` reads Markdown notes under fixed budgets. On a large vault the
reader can stop before it reaches notes that matter. This page describes the two
optional settings that widen or steer the read, and the diagnostics that say what
was not read.

| Limit of one search | `--backend auto` (the `/vault-recall` default) | `lexical`, `bm25`, `hybrid` |
|---|---|---|
| Notes | 20,000 | 2,000 |
| Bytes of all notes | 256 MiB, or `recall.max_total_read_bytes` if that is larger | 16 MiB, or `recall.max_total_read_bytes` |
| Bytes of one note | 512 KiB | 512 KiB |
| Folder entries | 20,000 | 20,000 |
| Question | 1,000 characters and 32 words; of these the first 512 words and syllable pairs | 1,000 characters and 32 words |

`auto` reads every note once and holds the text in memory until the search ends. The MCP
server searches with `auto` too, but reads the notes in the order of their paths until
64 MiB are full, and `recall.priority_paths` does not change that. When a limit of the
command cuts something, text output adds a `recall left out: ...` line with the number of
notes and the setting that helps: `recall.priority_paths` puts the named folders in
front, `recall.max_total_read_bytes` raises the byte limit. In JSON the numbers are
`omitted_file_limit` and `omitted_total_byte_limit`. A question that is cut makes the search
incomplete, too: `query_truncated` is 1 and `omissions` names `query_character_limit` or
`query_term_limit`.

In a cited line the MCP server hides, as `vault_read_note` does, a value below its label, in a
table column below a header cell, in a key block or of a known pattern. When `vault_read_note`
withholds a whole note, the search still cites its other lines.

One kind of note is read more strictly. A piece of `begin` (also in `login` or `plugin`) and a
credential word such as `password` stand in it, also when one of them stands in a comment or in the
front matter, but it seems to hold no key block. Through 0.94.0
the search left such a note out. Now it cites the note, and a cited line, a title, a heading or the
name of a successor comes as `[redacted]` in two cases:

- `vault_read_note` hides it. When the piece and the word stand on one line, in any order, both
  tools take it for the start of a key block, and that line and mostly all below it go. `path` and
  `line` still say where the answer is.
- It has a word that looks like a value, with a label or without one: eight or more ASCII characters
  with letters and a digit, or with a sign between letters, such as a hash, a password or a name like
  `checker_sha256`. In an address the text before the `@` counts as well, as in
  `https://<token>@github.com/…` or `user:<password>@host`. Two words with one slash between them
  count as a login pair, such as `admin/<password>`, so a branch name like `feat/v2-search` goes, too.

Dates, plain versions such as 0.95.0 and names of files whose ending has only letters stay; lines with
`install.ps1`, `setup-video.mp4` or `v1.2.3-beta1` do not. A mail address, the rest of an address, a
path of more than two parts and a path below a folder like `20-knowledge` can stay, also with a
password in them, when no part is jumbled, that is, has letters between digits or a sign between
letters. Names in capitals such as `DB_KEY_2024`, codes such as `ABCD-1234-5678`, variables such as `%NAME%`
and words that begin like the name of a method, such as `oauth-` or `tls`, stay also with a value in
them. So do shorter values and values of letters or of digits alone, and `path` is shown. In the
documents of this repository 18 of 100 lines of such notes are hidden, and in one note out of four
all from some line on.

Of other notes the search can also cite text that `vault_read_note` leaves out because it is not
rendered, such as the content of `<textarea>` or an example in a code block. The search leaves out
notes that seem to hold a key block, such as a private key: `diagnostics.withheld_notes` gives their
number, no path is named, and `search_complete` is false.
A note is left out when one of these holds:

- The word `begin` stands before one of the credential words, with at most 24 letters between them
  or, where two dashes or a tag stand beside them, at most 200, on one line or over three lines,
  not counting blank ones. Both count inside longer words as well: `Begin typing on the keyboard.`
  and `We begin with the tokenizer.` leave their notes out, `begins` and `beginner` do not. The
  credential words are `private`, `secret`, `credential`, `token`, `password`, `passwd`,
  `passphrase`, `mnemonic`, `bearer` and `key`, and in Korean `개인키`, `비밀키`, `인증키`, `토큰`,
  `비밀번호`, `패스워드`, `시크릿` and `액세스키`. The verb also counts when it is split or written with
  lookalike letters, and between dashes the words can be Chinese or Japanese.
- The note shows other signs of a key: the end line of a key between dashes, a run of at least
  40 characters such as in a key file with capitals, small letters and digits, or two lines in a row
  that look like such text. This counts only when a piece of `begin` (`beg` or `gin`, so also in
  `login` or `plugin` and across two words) and a credential word stand in the note as well, at any
  distance and in any order.

So a note about a login page and its password is searched, and an ordinary sentence such as "begin
with the token" still leaves its note out. A disguised header, such as one with `BEG!N` between
spaced dashes, can be missed when only short lines stand below it; then the stricter reading above
hides the lines with letters and a digit. A cited line that holds such a piece and a credential
word, as in "the login page asks for the password", is shown as `[redacted]` in every note. A path that holds both, such as `login token.md`, is hidden the same way.
The command leaves out no such note and hides no secret.

`auto`, `bm25` and `hybrid` read the notes that they return a second time to check that
they did not change. That reading has a budget of its own, so a found note is never left
out for lack of bytes; what it reads past the search budget is counted in
`verification_bytes_read`. `lexical` does this only with an option such as `--as-of` or
`--origin-occupancy`. Without one it reads each note once, so its result can hold a note
that was changed or deleted during the search.

The report of the health check (`health_report` in the configuration) is not searched. Neither are
instructions for programs and forms: `.git` and `.claude` folders and files named `AGENTS.md`,
`CLAUDE.md` or `GEMINI.md` (in this spelling) anywhere in the vault, `00-meta/schemas` and
`00-meta/templates`. As with `exclude_dirs`, the search stays complete without them. The MCP server
still lists and reads them. For a copy of the vault in `.claude/worktrees` the rules for linked
worktrees hold as before.
A vault path so long that the system cannot open the folder or its configuration returns
`status=vault_path_too_long`.

## Optional settings

Add a `recall` object to `00-meta/vault-config.json`. Neither key is in the
template, and `vault-upgrade` does not add them.

```json
{"recall": {"max_total_read_bytes": 67108864,
            "priority_paths": ["50-projects/atlas/decisions.md", "50-projects/atlas"]}}
```

| Key | Value | Effect |
|---|---|---|
| `recall.max_total_read_bytes` | Integer from 512 KiB (one file) to 1 GiB. Absent: 16 MiB, for `auto` 256 MiB | Replaces the total read budget of one recall call; `auto` uses it only when it is larger than 256 MiB |
| `recall.priority_paths` | Up to 32 vault-relative file or folder paths without a trailing slash, 1,024 characters each. Absent: none | Reads the covered notes first and prefers them in score ties |

A wrong type, an out-of-range number, an unknown key inside the block, or a priority
path that is unsafe or falls under a deny or exclusion rule stops recall with
`status=invalid_config` and the omission `recall_config_invalid`. The error names no
path and no value. `vault_links.py` reports the same status through recall.
`vault_healthcheck.py` does not read the block.

### `recall.max_total_read_bytes`

The same value governs the search reads of one call: the lexical reader, the advanced
retrieval reader, query-mapping reads and the evaluator's note
scan. `diagnostics.limits.total_read_bytes` shows the value in force.

The per-file limit (`MAX_FILE_BYTES`, 512 KiB) is not a setting. Raising it would
let large logs take result slots, would spend the total budget sooner on large files
so the reader stops earlier, and would shrink link proposals. A note
over that limit is therefore still skipped, so a vault that holds such a note keeps
`search_complete=false` however large the total budget is, and features that require
a complete inventory, such as aliases under `--expand-query` or `--backend auto`, stay off there.

Read time and memory grow with the bytes read. Advanced retrieval holds the note
text in memory for the whole call. Raise the budget only as far as the vault needs.

### `recall.priority_paths`

An entry is a path prefix from the vault root, compared by whole segments and without
regard to letter case. `core` covers `core/a.md`, not `src/core/a.md` and not
`corehouse/a.md`. Earlier entries come first. An entry that matches nothing, or only files that
the search leaves out, such as `AGENTS.md`, is harmless.

Priority acts in two places only:

- **Read order.** Covered notes move to the front before the file-count cut and the
  byte budget apply, so they are read even when the budget stops the run.
- **Tie-break.** Among equal final scores, covered notes sort ahead of the path order
  that decides otherwise. This is the last step of ranking. Per-channel ranks and graph
  seeds do not use it, so with the same notes read every score stays what it is without
  the setting, on the lexical, `bm25` and `hybrid` paths.

Under `hybrid` the channel ranks already separate notes that tie inside a channel, by
path order, so two identical notes usually have different RRF scores. Priority acts
there only when the fused scores are equal.

A priority path never lifts a note over a higher score. Read order can still change
which notes are read when a limit stops the run, and BM25 statistics are computed over
the notes read, so scores of such a partial run are not comparable with a run without
the setting. A priority path never adds a note that a deny zone, `exclude_dirs` or
`--exclude-source` removes, and never grants trust. A configured list is reported as a
count in `diagnostics.limits.priority_paths`, and advanced `diagnostics.ranking` says
that final score ties use it. Whether a given list improves
results on a given vault is not measured here: compare it on labeled queries with
[`evaluate_recall.py`](memory-evaluation.md).

## Marks of old notes

The source line of a passage says what the note's frontmatter says about the note:

| Frontmatter | Mark |
|---|---|
| `status: superseded` or `superseded_by` | `[Source: path:line] (대체됨 → successor)`; only `(대체됨)` when `superseded_by` is missing, holds a path with `/`, or is not one plain or quoted name (a comment behind it, a list, `[[link]]` without quotes) |
| `status: withdrawn` | `[Source: path:line] (철회됨)` |
| `status: archive` | `[Source: path:line] (보관)` |

A `superseded_by` that is empty, `null`, `~` or an empty string names no newer note and adds no
mark. Every backend and the MCP server show the marks. Under `auto` a marked note keeps 0.8 of
its score, so a current note with similar words comes first. The score stays whole when
the call gives `--as-of` or the question names a past year. A year is past when the clock
and the newest `created` or `updated` date of the notes (if any has one) are both beyond
it. A number alone (`2019`) counts as a year only when the notes go back that far, and
`2000원` is an amount.

## Size of the `auto` result

By default the JSON of `auto` describes the returned notes and the scope of the search.
`--diagnostics full` (`full_diagnostics=True`) adds `diagnostics.temporal` for every note
read (up to 50), the counters of options that were not used, and per match `scores`,
`ranks`, `source.quote`, `graph`, `review_status` and `source_authority`. By default
`diagnostics.query_expansion` also stops after three ambiguous aliases, three notes of each
(`source_count` is their number) and three errors. The other backends always return all of it.

## Scope diagnostics

Every recall result carries three keys in `diagnostics`. They are diagnostics only:
matches, ranking and `context` do not depend on them, and no result is hidden.

| Key | Meaning |
|---|---|
| `omitted_paths_sample` | Up to 10 candidate paths that did not reach the result, in path order and evenly spaced over the whole omitted list, so the end of the list is represented |
| `scope_state` | `complete` when `search_complete` is true, otherwise `partial` |
| `answer_state` | `matches`, `partial_matches`, `no_match_in_scope` or `not_enough_scope` |

`answer_state` is a derived label, not a new judgement. It combines `search_complete`
with whether anything was returned:

| | Returned something | Returned nothing |
|---|---|---|
| `search_complete=true` | `matches` | `no_match_in_scope` |
| `search_complete=false` | `partial_matches` | `not_enough_scope` |

`no_match_in_scope` means only that the words were not found in the eligible notes.
It does not show that the vault lacks the fact, and scores carry no sufficiency
threshold unless the caller opts in to the abstention gate below. `not_enough_scope` means an empty result proves nothing, because some of
the scope was not searched. On an unavailable result (`status` other than `ok`) read
the status first: the labels then report `partial` and `not_enough_scope`.

`omitted_paths_sample` counts a candidate as omitted when it was skipped by the file
count, the total budget, the file limit, or a read, safety or revocation failure, and
when advanced retrieval read and ranked it but dropped it at the source recheck. It
excludes what is not an omission: deny zones, exclusions and notes rejected by
`--as-of`. Notes beyond a directory-entry limit have no known path, so that omission
shows only in `omissions`. A failed or policy-changed run lists no path. The sample
holds vault paths, so remove it before sharing a report.

The counters `omitted_total_byte_limit`, `omitted_file_limit` and `skipped_oversized`,
the bounded `oversized_files` list and `omissions` are unchanged.

## Interaction with other limits

`vault_links.py` keeps its own binding budget of 16 MiB. That budget pays for reading
the source and the proposed targets, and its reserve is a multiple of the per-file
limit. Raising `recall.max_total_read_bytes` changes neither, so proposal counts stay
the same. `tests/test_recall_scope.py` holds the inequality that keeps ten proposals
affordable at the unchanged file limit.

Both settings change what an evaluation sees. When the block has any setting,
`vault_snapshot_sha256` of `--abstention-calibration` binds it, and `vault_snapshot`
adds `total_read_bytes` and `priority_path_count`, so a threshold calibrated under
other settings no longer matches. The configured paths themselves are not printed.
Without the block the digest keeps its definition. Gold-set label listing and the
twin note scan use the same read order and budget as recall.

## Sources

The split between "not searched" and "searched and absent", and the shape of a bounded
sample of what was skipped, follow these public sources. Only the ideas are used; no
code is copied.

- Sourcegraph, `Skipped` in
  [`internal/search/streaming/api/types.go`](https://github.com/sourcegraph/sourcegraph-public-snapshot/blob/c864f15af264f0f456a6d8a83290b5c940715349/internal/search/streaming/api/types.go),
  archived snapshot, commit `c864f15af264` of 2024-08-22: a skip reason with a count and
  a sample of the missing items. The snapshot declares no clear license, so only the
  structure is referenced.
- Zoekt, `Stats` in
  [`api.go`](https://github.com/sourcegraph/zoekt/blob/a5a933bc043e/api.go), commit
  `a5a933bc043e` of 2026-11-03, Apache-2.0: shards skipped because a query was canceled
  are counted apart from shards that a filter proved to have no match.

## Opt-in zero-hit miss diagnostics (`--miss-diagnostics`, v0.69.0)

```text
python skills/agentic-vault/scripts/vault_recall.py --vault "C:/vault" --query "retenton" --miss-diagnostics --format json
```

Passing `--miss-diagnostics` (or `recall(..., miss_diagnostics=True)`) attaches `diagnostics.miss_diagnostics` (`triggered`, `why`, up to 5 `near_keys` drawn exclusively from already-allowed, sanitized eligible notes, and `not_answered` disclaimers explaining whether omissions, deny/exclude zones, or temporal/lifecycle filters prevented coverage). Denied, excluded, revoked, and unreadable paths never appear in `near_keys`. Default output without `--miss-diagnostics` is unchanged. Conceptual API pattern reference: [BioQ API documentation](https://bioq.bio/docs) (`/pubchem_preferred` `near_keys`/`why`/`not_answered`).

## Opt-in non-fused channel scores and permutation-null baseline (`--channel-scores`, `--null-control`, v0.76.0)

```text
python skills/agentic-vault/scripts/vault_recall.py --vault "C:/vault" --query "release integrity" --backend auto --channel-scores --null-control --format json
```

- `--channel-scores` (`separate_channel_scores=True`) attaches a `channel_scores` block to each returned match with `scores_fused: false`, `matched_by` provenance channels, and native per-channel scores on their own scales (lexical/BM25/link/external) without normalizing heterogeneous channels into a single opaque probability. Default ranking and outputs without `--channel-scores` are unchanged. Conceptual API pattern reference: [BioQ API documentation](https://bioq.bio/docs) (`POST /semantic_search`).
- `--null-control` (`include_null_control=True`) attaches `diagnostics.null_control` (`schema: "agentic-vault/retrieval-null-control/v1"`) computing the exact hypergeometric pair permutation-null expectation (`perm_null_mean`) for same-folder co-occurrence across the already-allowed, non-revoked, non-empty eligible notes alongside `top_k_same_folder_share` and `lift_over_null`. It reads no additional files and never touches deny, excluded, or revoked paths. Conceptual API pattern reference: [BioQ API documentation](https://bioq.bio/docs) (`GET /cell_neighbour` `perm_null_mean`).

## Opt-in origin occupancy report and untrusted-source cap (`--origin-occupancy`, `--max-untrusted-results`, v0.77.0)

```text
python skills/agentic-vault/scripts/vault_recall.py --vault "C:/vault" --query "release integrity" --origin-occupancy --format json
python skills/agentic-vault/scripts/vault_recall.py --vault "C:/vault" --query "release integrity" --max-untrusted-results 1 --format json
```

- `--origin-occupancy` (`origin_occupancy=True`) reads the root frontmatter `content_origin` of each returned note and attaches `diagnostics.origin_occupancy` (`schema: "agentic-vault/origin-occupancy/v1"`): sources and snippet characters per label (`own`, `unlabeled`, `forwarded`, `url`, `via_bot`, `unrecognized`), `untrusted_sources`, `untrusted_source_share` and `untrusted_snippet_char_share`. Each match gains `content_origin`. The order of the matches, their snippets and the context text are the same as without the flag. The flag runs recall on the advanced path, like `--channel-scores`: each match also carries that path's fields (`source`, `scores`, `ranks`, `temporal`, `graph`), and each returned note is read a second time to check its bytes.
- `--max-untrusted-results N` (`max_untrusted_results=N`, an integer from 0 to 50) lets at most N notes whose label is `forwarded`, `url`, `via_bot` or `unrecognized` take part in a call. The first N such direct matches in final rank order keep their place. Every later one is passed over, and the freed places go to the next `own` or `unlabeled` candidates. A passed-over note is also no seed, origin or target of `--expand-links`, and link expansion adds no note of a capped label that was not already a direct match, so a call with fewer than N such direct matches does not fill the rest through links. `diagnostics.temporal` lists no note of a capped label, and from v0.77.1 neither does `near_keys` of `--miss-diagnostics`: when the cap keeps a note out of that list, `not_answered` gains `capped_origin_notes_not_listed`, and when the only notes that matched were passed over by the cap, `why` is `filtered_by_origin_cap`. The flag implies the report. A value outside the range returns `invalid_options`.
- `diagnostics.origin_occupancy.cap` gives `displaced`, up to 50 `displaced_paths` and `link_targets_withheld`. `displaced` counts every capped direct match the selection walk passed before the result was full. It can be larger than the number of places that changed, because the walk goes further down the list than a call without the cap. `link_targets_withheld` counts the distinct notes link expansion did not follow for the cap.
- A label counts as `unrecognized`, and is capped, when the key appears twice, is quoted, indented, written with a space before the colon or in another case, follows a separator other than CR or LF on the same line, holds anything but one of the four known values, or sits in frontmatter that does not close within its first 128 lines. Frontmatter longer than that reads `unrecognized` even when it labels itself `own`. Only CR and LF end a frontmatter line for this reader. A note with no frontmatter, or with closed frontmatter that has no `content_origin`, is `unlabeled` and is not capped.
- From v0.77.1 the reader fails closed on other spellings that a YAML reader accepts. It trusts the label only when `content_origin` is named once in the frontmatter, as the key of one plain line that starts at the first column, before any line a reader could take for the closing line, with a value that does not go on over an indented line and has only spaces or tabs around it. A no-break space or another separator beside the value makes the label `unrecognized`. To see whether the value goes on, the reader takes the first later line that holds something other than spaces and tabs, a closing line included, and the label is `unrecognized` when that line starts with white space. Only spaces and tabs make a line blank for this: an indented line that holds a no-break space or another white-space character is a line the value goes on over. Any other naming of the key in the frontmatter is `unrecognized`, in any letter case, as written or with its `\x`, `\u` or `\U` escapes decoded: for example in a flow mapping, after `?`, an anchor or a tag, on an indented or comment line, or between a closing line that only some readers accept (`---` with white space around it) and the exact `---` line. A naming spelled across an escaped line break counts too, whatever else the frontmatter names and whichever way the escapes beside the break are read. A label is also `unrecognized` when the first frontmatter line that is neither blank nor a comment opens a flow collection or starts with a tag, an anchor or an alias (`{`, `[`, `!`, `&`, `*`), because a reader then does not take the lines after it one by one. One naming is not counted: inside the value of another key's own plain line, such as `title: notes on content_origin`, when no `,`, `{`, `}`, `[`, `]` or `&` stands before it and the line holds no other line separator. When the first line holds VT, FF, NEL or a similar separator right after `---`, the rest of that line is read as the first frontmatter line. When the first 128 lines hold no exact `---` line and the frontmatter is still read, because a `---` line with white space around it stands there, the label is `unrecognized` if the rest of the note names the key anywhere, or if the key is spelled across the 128-line bound over lines that end in an escaped line break. A note whose first line is not `---` but whose first text starts with `---` (after a byte-order mark or blank lines, as a longer marker, or with text on the marker line) is read by the same rules from that line, and without a closing line through its first 128 lines with the same look at the rest of the note. Such a note is `unlabeled` when that reading finds no naming that counts and `unrecognized` otherwise, never `own`. This is a line reader, not a YAML parser, checked against a YAML parser on generated frontmatter and not proven against one, and its work is linear in the text it reads. It reads YAML frontmatter fenced by `---` at the top of the note only: TOML or JSON frontmatter, YAML directives or comments before the marker, and a note read whole as a YAML stream are outside it, and such a note is `unlabeled`. As before, a note that leaves the label out, or labels itself `own`, is not capped.
- The cap is a ceiling on which labelled notes are returned and followed. It is not an isolation boundary. Steps that run over every scanned note before ranking are not filtered by it: `--expand-query` aliases, supersession and lifecycle metadata that one note declares about another, and the counters in `diagnostics`. Paths of passed-over notes appear in `displaced_paths`. In v0.77.0 the `near_keys` list of `--miss-diagnostics` was also unfiltered and could return the path and title of a capped note; v0.77.1 filters it.
- The labels are each note's own frontmatter. Nothing checks them, so a note with no label, or with a false `own`, passes the cap. The cap bounds how much of the returned context labelled outside text can take. It does not detect poisoning. Default output without either flag is unchanged, and no file beyond those recall already read is opened.
- Conceptual references: [Utility Under Attack: Agent Memory Poisoning and the Limits of Content Screening and Provenance Ranking (arXiv:2608.21230)](https://arxiv.org/abs/2608.21230) found that screening at write time stopped none of its poisoned entries and that adding a provenance weight to the rank did not hold, and proposes limiting the share of retrieved context that untrusted sources may take. The paper does not evaluate that limit, and neither does this repository. [When Does Belief-Based Agent Memory Help? Reliability-Conditional Updating and Provenance-Capped Poisoning Defense (arXiv:2606.22030)](https://arxiv.org/abs/2606.22030) reports that a provenance ceiling held against a flood of entries from an untrusted channel, in synthetic tasks with correct labels.

## Opt-in abstention gate (`--abstain-margin`, `--abstain-floor`, v0.78.0)

```text
python skills/agentic-vault/scripts/vault_recall.py --vault "C:/vault" --query "server port number" --abstain-margin 0.15 --abstain-floor 20 --format json
```

- Without either threshold the engine reports `abstention: "host_decision"` on the advanced path and withholds nothing: the caller reviews the claims and decides whether the evidence is enough. Either threshold turns the gate on. The gate reads one channel signal of the ranked returnable candidates — `scores.lexical` for the lexical backend, `scores.bm25` otherwise, never the RRF sum, which is a fused rank and not an absolute strength — and decides before any context is rendered. It compares the two strongest channel signals among the returnable candidates, in signal order rather than fused-rank order: a graph, external or ngram-only candidate with no channel signal does not dilute the margin, candidates dropped at source verification do not count, and the margin is never negative. Returnable candidates with no channel signal at all abstain.
- `--abstain-margin X` (`abstain_margin=X`, 0 to 1) abstains when the relative gap `(top - second) / top` between the two strongest channel signals is below `X`. The second signal is read from the full ranked set, so `--limit 1` still sees it. Candidates the untrusted-source cap or the lineage gate already withheld do not count as the second candidate. A single candidate has margin 1.0; a tie has margin 0.
- `--abstain-floor Y` (`abstain_floor=Y`, 0 or above) abstains when the top signal itself is below `Y`. The floor is on the channel's native scale, so a floor calibrated for the lexical backend does not transfer to bm25 or hybrid, and `auto` has a scale of its own. A floor or margin that was chosen for `auto` with an earlier ranking has to be measured again. The conformal calibration in `scripts/evaluate_recall.py --abstention-calibration` is the measurement surface for choosing thresholds; the gate itself only applies them.
- An abstained call returns empty `context` and `matches`, `diagnostics.abstention: "gate_abstained"`, `answer_state: "abstained"` when sources were withheld, and `diagnostics.abstention_gate` (`schema: "agentic-vault/abstention-gate/v1"`) with the decision, reason (`margin_too_small`, `below_floor`, `no_returnable_candidates`, `gate_passed`), signal name, top and second scores, margin, thresholds, signal-bearing candidate count, returnable count and the withheld paths. Withheld sources also leave `diagnostics.temporal` and the `query_expansion` report (expansions, ambiguities and added terms sourced from them), and `--miss-diagnostics` reports `why: "abstained_by_gate"` with no `near_keys`. A passed gate records `abstention: "gate_answered"` and returns the result set unchanged. Text format prints one `recall abstained: ...` note to stderr. Values outside the ranges return `invalid_options`. The gate runs recall on the advanced path, like `--origin-occupancy`.
- The gate decides from retrieval signal strength and separation only. It does not judge whether the top source is true, current or sufficient for the question, and an answered gate is not a correctness claim. `scripts/evaluate_abstention_gate.py` is the deterministic synthetic fixture (answerable, unanswerable, knowledge update, temporal order and conflict subsets, with a gate-off control).

## Opt-in derivation-lineage tags and gate (`--lineage-tags`, `--lineage-gate`, `--lineage-approve`, v0.78.0)

```text
python skills/agentic-vault/scripts/vault_recall.py --vault "C:/vault" --query "launch code deploy" --lineage-gate --format json
python skills/agentic-vault/scripts/vault_recall.py --vault "C:/vault" --query "launch code deploy" --lineage-gate --lineage-approve notes/forwarded.md --format json
```

- A note declares what it was derived from with a root frontmatter `derived_from` line: one wikilink or vault-relative path, or a block list of them (at most 16). The effective origin of a note is the least trusted `content_origin` label on the note and every declared ancestor, so a summary of a forwarded note keeps the `forwarded` origin instead of being laundered by its own `own` label. The declaration reader is a bounded line reader, not a YAML parser: only a plain `derived_from` line of its own (or its block list) is trusted, and any other naming of the key is an unclear declaration that counts as an `unrecognized` ancestor. A parent that is missing, ambiguous, denied, excluded or unread also counts as `unrecognized`, as does a derivation cycle and ancestry deeper than 8. The raw declaration is never echoed into the result; unresolved ancestors are counted, not named.
- `--lineage-tags` (`lineage_tags=True`) attaches a capability tag to each returned match (`match.lineage`, `schema: "agentic-vault/lineage-tag/v1"`) and the note's `content_origin`: the tag carries the note's own label, its effective origin, the resolved lineage paths (with `lineage_truncated` when the depth or count bound stopped the list), the unresolved ancestor count, whether the note or an ancestor was approved (`approved`, `approved_ancestor`), and the allowed readers. `host` may always read a returned source for review; `egress` (leaving the vault) and `action` (driving a tool or a write) require a trusted effective origin (`own` or `unlabeled`) or a recorded approval. The tag travels with the value, and `vault_lineage.gate_decision(tag, action)` is the action-time check, after the CaMeL pattern ([arXiv:2503.18813](https://arxiv.org/abs/2503.18813)): the check belongs where the value would be used, not where it was written.
- `--lineage-gate` (`lineage_gate=True`) additionally withholds every candidate whose effective origin is `forwarded`, `url`, `via_bot` or `unrecognized`, from the results, from link-expansion seeds, origins and targets, from `diagnostics.temporal`, and from `near_keys` of `--miss-diagnostics` (`lineage_gated_notes_not_listed`, and `why: "filtered_by_lineage_gate"` when only gated notes matched). It implies the tags and a `diagnostics.lineage` report (`schema: "agentic-vault/lineage-gate/v1"`) with the approved paths, the count and paths of ranked candidates withheld during selection, and withheld link targets. Gated notes also contribute no `--expand-query` aliases, and a returned note's `temporal.supersession_source` never names a gated successor. Like the untrusted-source cap it is a ceiling on which notes are returned and followed, not an isolation boundary: other steps that run over every scanned note before ranking are not filtered by it, and withheld paths are named in the report.
- `--lineage-approve PATH` (`lineage_approve=(...)`, repeatable, requires `--lineage-tags` or `--lineage-gate`) records a user approval for this call: an approved note is relabeled trusted for itself and for everything derived from it, the approval is recorded in the tag and the report, and nothing is written back to the vault. Approval relabels trust; it does not rewrite where the text came from, and approved ancestors stay listed in the lineage. The path is matched after separator normalization, exactly first and then by a unique case-insensitive match; a path that matches nothing is ignored and absent from `approved_paths`. Approval does not lift the untrusted-source cap, which still counts the note's own label, and a derivative whose own label is untrusted stays gated unless it is approved itself.
- Labels and lineage are frontmatter declarations. Nothing checks them: a note that copies outside text without declaring `derived_from`, or labels itself `own`, passes the gate. The gate bounds declared derivation only and does not detect poisoning. `scripts/evaluate_lineage_gate.py` is the deterministic synthetic red-team fixture (AgentPoison-style laundered summary, MINJA-style two-hop derivation, and the documented boundaries). Default output without these flags is unchanged, and no file beyond those recall already read is opened.

## Opt-in graph blast radius, corroboration boost and sibling skeletonization (`--include-blast-radius`, `--corroboration-boost`, `--skeletonize-siblings`, v0.83.0)

```text
python skills/agentic-vault/scripts/vault_recall.py --vault "C:/vault" --query "batch rollback" --include-blast-radius --corroboration-boost --skeletonize-siblings --format json
```

Three opt-in pure-stdlib graph-recall and context-compaction controls adapted from the retrieval and compression patterns of [Spanner Code Graph (`cloudspannerecosystem/spannercg`)](https://github.com/cloudspannerecosystem/spannercg) and [Google Cloud Blog: Cut AI coding agent token costs with code graphs on Spanner](https://cloud.google.com/blog/products/databases/cut-ai-coding-agent-token-costs-with-code-graphs-on-spanner?hl=en) without adding any database, SCIP indexer or external dependency (zero external code copied):

- `--include-blast-radius` (`include_blast_radius=True`) computes bounded reverse wikilink dependents up to 2 hops (at most 12 entries per returned match) over the already-scanned allowed note graph and attaches location-only `match.blast_radius` records (`path`, `line`, `hop`, `role`) plus a compact `Blast radius:` footer line in `context` and `diagnostics.blast_radius` (`enabled`, `complete`, `matches_with_dependents`, `total_dependents`). Roles use a closed safe frontmatter `type` whitelist (`decision`, `project`, `reference`, `guide`, `concept`, `journal`, `meeting`, `pattern`, `tool`, `person`, `organization`, fallback `note`) prioritized so decisions and project notes appear first. Denied, excluded, revoked, lineage-gated and origin-capped paths are excluded; every blast-radius referrer is re-verified against its final TOCTOU file stamp, and when either the directory walk or note scan is incomplete (for example due to `file_byte_limit` or `total_byte_limit` omission) the surface fails closed with `blast_radius_filename_index_incomplete` or `blast_radius_scan_incomplete`.
- `--corroboration-boost` (`corroboration_boost=True`) rescues core vault notes buried under dense clusters on multi-term queries (at least 2 distinct query terms). A candidate is promoted into the corroborated tier only when it matches at least two distinct query terms AND satisfies an entry-point or graph-centrality guard (a query term in the note title or semantic frontmatter fields `title`/`aliases`/`tags`/`summary`, a configured `recall.priority_paths` match, or undirected wikilink neighbor degree >= 2 when the filename index and scan are complete), blocking incidental off-topic multi-term distractors. Single-term queries leave ranking unchanged.
- `--skeletonize-siblings` (`skeletonize_siblings=True`) adaptively compacts redundant off-spine sibling matches when at least 3 returned matches share the same `(parent_dir, note_type)` group. The highest-ranked exemplar in each sibling group and any note on the link-expanded graph spine (`match.graph` and its `seed_path`/`origin_path`) stay full; other siblings are compacted to a compact `[skeleton | type=..., status=...] headings` representation strictly when shorter than the original snippet, never inflating short snippets. `diagnostics.sibling_skeletonization` reports `enabled`, `min_siblings`, `families_skeletonized`, `notes_skeletonized` and `chars_saved`.
- `scripts/evaluate_graph_recall.py` (`agentic-vault/graph-recall-eval/v1`) is the deterministic offline synthetic benchmark measuring blast-radius recall/isolation, corroboration burial rescue without distractor promotion, and sibling compaction savings. Default output without these flags is byte-identical to v0.82.2.
