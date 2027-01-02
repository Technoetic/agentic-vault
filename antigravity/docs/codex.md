# Claude Code · Codex 겸용 사용

**처음 설치할 때**는 터미널에서 아래 두 명령을 실행한다. 이미 등록한 적이 있다면 [기존 설치 갱신](#설치)을 먼저 확인한다.

```text
codex plugin marketplace add Technoetic/agentic-vault --ref v0.95.1
codex plugin add agentic-vault@agentic-vault-local
```

새 볼트로 쓸 빈 폴더에서 Codex를 열고 다음 순서로 대화한다.

1. `$agentic-vault:agentic-vault init 연구볼트 서가`로 볼트와 첫 프로젝트를 만든다. 프로젝트를 생략하면 기본 설정에서는 공통 상태인 `hot`만 복원한다.
2. 작업을 마칠 때 `$agentic-vault:agentic-vault session-end`로 결정과 다음 행동을 기록한다.
3. 같은 폴더의 새 세션에서 `$agentic-vault:agentic-vault session-start`로 인계를 확인한다. 자동 복원을 쓰려면 `/hooks`에서 이 플러그인의 훅을 검토하고 신뢰한다.

[설치 전 인계 실습](first-handoff.md) · [설치와 갱신](#설치) · [작업별 명령](#사용) · [실행과 검증 범위](#실행과-검증-범위)

<details>
<summary>버전별 변경 사항과 호환성 기록</summary>

## v0.95.1 — Values below second, spaced or broken labels, `/vault-init` byte-limit notice, and CPU-time tests

Session start and the MCP tool server now hide values on the line below a second label on a line with an earlier secret (separated by whitespace, `/`, `|` or `,`), spaced `API key:` / `API Key:` labels (matching `API_KEY:` under the value table in `docs/reliability.md`), and labels broken once mid-word across adjacent lines (`pass` / `word:`, `비밀` / `번호:`, `비` / `번:`) when the joined word is already known (including same-line `pass` / `word: <val>`). MCP note reading and search give the same verdict when a value line starts with `-`, `*`, `+`, `1.` or `>`, and also hide a five-line split Korean label; session start also hides values below `Authorization: Bearer`. Markdown table rows keep their existing rules, and `egress-secret` promoted to `fatal` blocks no note that v0.95.0 passed. `/vault-init` section 7 names files skipped for `extension evidence total byte limit` or `extension evidence note/total byte limit` and warns that non-UTF-8 files still block commits. Linear-time tests use `time.process_time()` (minimum of three runs) with the same 0.25s budget, and `docs/verification/v0.95.0.md` carries an errata note for `v0.95.0-review.json`. In Codex the changed checker reaches the vault with `$agentic-vault:agentic-vault upgrade`.

The health check carries `engine=0.95.1`; the six rule files keep `engine=0.94.0` and the optional deny guard retains `engine=0.67.0`. The warning certificate keeps `checker_sha256` equal to `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f` for matching checker files. `gh attestation verify` checks the build provenance of the release files. See [release integrity](release-integrity.md), the [release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.95.1.md) and the [verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.95.1.md).

## v0.95.0 — More keys withheld, no unfilled template in the session, and a shorter README

Session start withholds keys of GitLab, npm, PyPI, Hugging Face and SendGrid also without a label, values behind `pwd` and the AWS secret access key, and behind `token` a word of eight characters or more that mixes letters and digits; `token: summer2026` stays visible ([which words count](reliability.md)). The commit check names such lines and does not block for them. Placeholder lines of `00-meta/hot.md` that nobody has filled stay out of the conversation; the closing command fills them. In a folder that already holds notes, `$agentic-vault:agentic-vault init` asks once whether to use them and says which folders the property check does not read and how many notes are not UTF-8, which the commit check refuses in any folder. The search of the tool server no longer leaves out a note only because it holds a word such as login together with a word such as password. It hides in such a note what `vault_read_note` hides and the lines that hold something like a value; when both words stand on one line, that line and mostly the rest of the note come as `[redacted]`, with the line number and, unless it holds both words itself, the path. It still leaves out notes that seem to hold a key block, also for `begin with the token` ([recall scope](recall-scope.md)). It ends also when a note holds an open `<` with many quoted words behind it. Removal refuses a damaged install record before it deletes anything. The README is shorter, and the tables that left it stand on pages of their own. In Codex the changed checker reaches the vault with `$agentic-vault:agentic-vault upgrade`.

The health check carries `engine=0.95.0`; the six rule files keep `engine=0.94.0` and the optional deny guard retains `engine=0.67.0`. The warning certificate keeps `checker_sha256` equal to `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f` for matching checker files. `gh attestation verify` checks the build provenance of the release files. See [release integrity](release-integrity.md), the [release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.95.0.md) and the [verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.95.0.md).

## v0.94.0 — More broken front matter stopped, a search of up to 20,000 notes and a clean removal

The commit check reads front matter as YAML does and links as Obsidian does. It stops notes whose properties are broken, lets harmless spellings pass, and also judges merges and a vault in a folder of a larger repository. When a commit changes a fact, it names lines of other notes that may still say the old one, and other notes on the same subject; `skip_stale_lines` turns this off. The default search of `$agentic-vault:agentic-vault recall` reads up to 20,000 notes and 256 MiB, cites the line that answers best and marks superseded, withdrawn and archived notes. A git vault gets only the files that the commit check needs, and one command takes them out again. Session start withholds private keys behind quote, list or table marks and values on the line below their label. Outside a vault the session hooks start no Python, and in a folder inside a vault one line says to open the session at its top. The closing command is shorter and asks before anything is saved to a memory server. In Codex the changed rules reach the generated `AGENTS.md` with `$agentic-vault:agentic-vault upgrade`.

The health check and the six rule files carry `engine=0.94.0`. The optional deny guard retains `engine=0.67.0`. The warning certificate keeps `checker_sha256` equal to `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f` for matching checker files. See [release integrity](release-integrity.md), the [release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.94.0.md) and the [verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.94.0.md).

## v0.93.0 — Faster commit check, detached end record and start notices

The commit check of a git vault asks git about all notes together instead of once per note. With ordinary git settings, what it blocks and reports stays the same. Where `color.ui` or `color.grep` is `always`, the old check missed links that still point to a deleted or renamed note, and the new one blocks such a commit. In Claude Code, `SessionEnd` and `PreCompact` leave the record to a separate process, so it no longer depends on Python starting before the host stops the hook. A computer that needs longer than that just to start a shell can still lose the record. `SessionStart` tells the conversation in Korean when the configuration or a handoff note cannot be read, and an unreadable `hot.md` no longer holds the handoff back. The doctor also ends with exit code 2 when the revocation list, or a tasks or constraints note that is read only after compaction, cannot be used. In Claude Code, the health check adds one summary line to the conversation only when something needs attention. An existing git vault gets the faster check with `/vault-upgrade`.

The health check carries `engine=0.93.0`. The optional deny guard retains `engine=0.67.0`. The warning certificate keeps `checker_sha256` equal to `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f` for matching checker files. See [release integrity](release-integrity.md), the [release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.93.0.md) and the [verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.93.0.md).

## v0.92.0 — Review table quantities, overlapping candidates and source observations

With `vault_consolidation.py propose`, use [`--bindings` and `--candidate-graph`](integrity-interop.md#reviewing-tables-and-overlapping-candidates) to check author-selected table rows and distinguish unscored endpoints from low similarity or a risk block. In `vault_review_plan.py`, [`--source-checks`](review-planning.md#source-observations) compares caller-supplied observations with local files and keeps the last success visible when a later request fails. All three options are read-only. Default reports and the MCP tool surface stay unchanged.

The health check carries `engine=0.92.0`. The optional deny guard retains `engine=0.67.0`. The warning certificate keeps `checker_sha256` equal to `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f` for matching checker files. See [release integrity](release-integrity.md), the [release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.92.0.md) and the [verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.92.0.md).

## v0.91.1 — Validate suggested citation line ranges

The opt-in `vault_citation_review.py compare` checks a unique replacement line range with the existing ledger validator before returning `matched_lines`. The 4,000-character limit includes inter-line newlines. Oversized replacements are withheld; the original finding, link validity, ambiguity handling and text-selector behavior remain unchanged. No citation is rewritten. The CLI schemas and MCP tool surface are unchanged.

The health check carries `engine=0.91.1`. The optional deny guard retains `engine=0.67.0`. The warning certificate keeps `checker_sha256` equal to `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f` for matching checker files. See [release integrity](release-integrity.md), the [release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.91.1.md) and the [verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.91.1.md).

## v0.91.0 — Citation context, evidence roles and source review order

Run `vault_citation_review.py capture` after reviewing a claim and `compare --baseline` after an edit. Both commands are opt-in. A matching quote can still trigger review if its heading, surrounding words, claim, scope or declared evidence role changed. The output lists affected sources in `source_review_order`. It never rewrites a citation or verifies semantic support. See the [examples and limits](integrity-interop.md#citation-context-review) and the paired synthetic check in `scripts/evaluate_citation_review.py`.

The health check carries `engine=0.91.0`. The optional deny guard retains `engine=0.67.0`. The warning certificate keeps `checker_sha256` equal to `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f` for matching checker files. Run `/vault-upgrade` explicitly to update installed helpers. See [release integrity](release-integrity.md), the [release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.91.0.md) and the [verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.91.0.md).

## v0.90.0 — Search scope, sentence-level revision review and visible term coverage

Release `v0.90.0` distinguishes `not_enough_scope` from `no_match_in_scope` in `vault_overlay.py` and reports `partial_matches` after an incomplete search. `vault_cascade.py` adds `review_order` and note line numbers while keeping all reached proposals. Both the direct recall CLI (`--snippet-coverage`) and MCP `vault_recall` (`snippet_coverage: true`) can show one-based positions of distinct terms in each visible snippet. A match does not establish support or negate a blocker. The MCP input schema changes its tool-list digest.

The recall command retains `--backend auto`, `--origin-occupancy`, `--max-untrusted-results` and `--miss-diagnostics`. Doctor keeps `--summary` and backup keeps `--preview`. Run `/vault-upgrade` for the Git vault's `engine=0.90.0`. Optional guards retain `engine=0.67.0` and the warning certificate retains `checker_sha256` `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f`. See [release integrity](release-integrity.md), [release notes](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.90.0.md) and the [verification record](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.90.0.md).

## v0.89.0 — Cascading bitemporal revisions, relation-channel guards, multi-axis overlay, metabolism advisory, and sandboxed SQLite derived query

Release `v0.89.0` adds five opt-in Python 3.10+ standard-library-only read-only modules (`vault_cascade.py`, `vault_relation_guard.py`, `vault_overlay.py`, `vault_metabolism.py`, and `vault_sql_query.py`) plus opt-in read-only MCP overlay and layer-readiness tools (`vault_mcp_server.py --enable-overlay-tools`) and structured `bad_parameter` error details (`parameter`, `why`, `allowed`) on JSON-RPC `-32602` invalid tool/argument errors. None of the five new modules writes to vaults or makes model or network calls. Valid MCP requests, the default four-tool list, hooks, commands, recall, backup, healthcheck, and doctor keep their v0.88.1 behavior apart from version strings. The release gates are unchanged, see [release integrity](release-integrity.md).

The recall command keeps `--backend auto`, `--origin-occupancy`, `--max-untrusted-results` and `--miss-diagnostics`; doctor keeps `--summary`, and backup keeps `--preview`. Run `/vault-upgrade` for the Git vault's `engine=0.89.0`. Both optional guards retain `engine=0.67.0`. The warning certificate retains `checker_sha256` `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f`. See the [release notes](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.89.0.md) and [verification record](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.89.0.md).

## v0.88.1 — One Windows test no longer depends on the speed of the machine

Nothing changes for users. This release changes one test, `tests/test_windows_state_replace.py`: it now checks the retry schedule of a blocked file replacement and no longer how long the machine took. Commands, hooks, templates and engine scripts are those of v0.88.0 apart from version strings, on every host. The release gates are unchanged, see [release integrity](release-integrity.md).

The recall command keeps `--backend auto`, `--origin-occupancy`, `--max-untrusted-results` and `--miss-diagnostics`; doctor keeps `--summary`, and backup keeps `--preview`. `/vault-upgrade` moves the Git vault's health check to `engine=0.88.1`; only the version in that file differs. Both optional guards retain `engine=0.67.0`. The warning certificate retains `checker_sha256` `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f`. See the [release notes](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.88.1.md) and [verification record](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.88.1.md).

## v0.88.0 — Retry suggestions that do not repeat, and recall that picks its evidence first

`/vault-session-start` leaves two kinds of work out of its retry suggestions: a task that the text loaded at the start shows as finished, and a task that the user declined to retry on the current model. `/vault-session-end` records the decline as `재시도 거절: <model>, <date>` on the held task and on the matching Blocked line of the tasks note, and moves a finished task that carries `모델 한계:` from the held section to the completed one and from Blocked to Done. When neither the current model nor the one of the decline is known, the task is left out without the notice. No answer, or choosing other work first, is not a decline, and another model can still get the suggestion. `/vault-recall` first picks the sentences of the returned context that match the question, conflicting ones included, and then answers from them; the search output is unchanged. All three apply without a new option. The Codex `session-start`, `session-end` and `recall` tasks read the same command files. They are guidance for the model, and whether a model follows them has not been measured. The release gates are unchanged, see [release integrity](release-integrity.md).

The recall command keeps `--backend auto`, `--origin-occupancy`, `--max-untrusted-results` and `--miss-diagnostics`; doctor keeps `--summary`, and backup keeps `--preview`. Run `/vault-upgrade` for the Git vault's `engine=0.88.0`. Both optional guards retain `engine=0.67.0`. The warning certificate retains `checker_sha256` `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f`. See the [release notes](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.88.0.md) and [verification record](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.88.0.md).

## v0.87.0 — Held work names the model that could not do it, and review matched to risk

`/vault-session-end` writes the stop reason and the resume condition for every held item of the handoff, and adds `모델 한계: <model>, <date>` to a held task that stopped because the model could not do it, there and on the matching Blocked line of the tasks note. `/vault-session-start` can then add one line to its briefing when the handoff or tasks text loaded at the start holds such a mark on a task whose line does not name the current model: it suggests another try, says only that no comparison is possible when a name is unknown, and starts nothing until the user picks the task. Both apply without a new option; work that waits on a person, a permission or a missing file gets no mark. The Codex `session-end` and `session-start` tasks read the same command files. The two lines are guidance for the model, and whether a model follows them has not been measured. In the contributor guide, one review round is the norm for a release that only changes explanations; the release gates are unchanged, see [release integrity](release-integrity.md).

The recall command keeps `--backend auto`, `--origin-occupancy`, `--max-untrusted-results` and `--miss-diagnostics`; doctor keeps `--summary`, and backup keeps `--preview`. Run `/vault-upgrade` for the Git vault's `engine=0.87.0`. Both optional guards retain `engine=0.67.0`. The warning certificate retains `checker_sha256` `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f`. See the [release notes](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.87.0.md) and [verification record](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.87.0.md).

## v0.86.0 — Reports name where sources disagree, and limits on testing and review

`/vault-ingest` and `/vault-process-inbox` add one item to their final report without a new option: where the text and the pictures or tables of a source, or a source and an existing note, say different things. The report gives both sides with their locations and picks neither; when nothing is found it says what was compared. The Codex `ingest` and `process-inbox` tasks read the same command files. The item is guidance for the model, and how many differences it finds has not been measured. The contributor guide limits one task on this repository to two local full-suite runs and a release to three review rounds, then asks the maintainer; the release gates are unchanged, see [release integrity](release-integrity.md).

The recall command keeps `--backend auto`, `--origin-occupancy`, `--max-untrusted-results` and `--miss-diagnostics`; doctor keeps `--summary`, and backup keeps `--preview`. Run `/vault-upgrade` for the Git vault's `engine=0.86.0`. Both optional guards retain `engine=0.67.0`. The warning certificate retains `checker_sha256` `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f`. See the [release notes](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.86.0.md) and [verification record](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.86.0.md).

## v0.85.0 — Content-free config provenance, doc-link and diagnostic-code parity, and fail-on-skip test gates

Opt-in effective config provenance, offline active-doc link/anchor and AST diagnostic-code catalog parity, and complete test-module manifest plus silent-skip failure gates; see [common engine reliability](reliability.md), [release integrity](release-integrity.md) and [diagnostic code catalog](diagnostic-codes.md). `skills/agentic-vault/scripts/vault_doctor.py --explain-config` (`agentic-vault/config-explain/v1`) lists every effective policy key plus engine-derived implicit constraints (`hook.host_char_cap`, `hook.effective_token_budget`, `warning_policy.effective_mode`, and `fm_exempt_zones`-inherited `frontmatter_exempt_paths`) tagged as `[written]`, `[default]`, or `[implicit]` in single-column aligned text and sorted JSON using strictly content-free summaries (no raw strings, paths, regexes, or unknown key values), while classifying misplaced top-level `explain_config` as `cli_only_key`. `scripts/verify_doc_code_parity.py` adds `--check-doc-links` (`agentic-vault/doc-links-parity/v1`, verifying local file/image links including nested badges, GitHub `#heading` anchors, and repo-root containment offline) and `--write-code-catalog` / `--check-code-catalog [--code-catalog PATH]` (`agentic-vault/diagnostic-code-catalog/v1`, extracting closed warning, diagnostic, failure and error code tables via Python AST from `vault_lint_extensions.py`, `vault_doctor.py`, `vault_derived_audit.py` and `eval_integrity.py` into `docs/diagnostic-codes.md` and failing closed on any byte drift). `scripts/run_unittest_parallel.py` adds `--manifest ci/test-manifest.json --check-manifest` (`agentic-vault/test-manifest/v1`, enforcing every `tests/test_*.py` module is accounted for with zero stale/overlapping entries and protecting `test_000_environment`) plus `--fail-on-skip`, `--allow-skip-module` and `--json` (`agentic-vault/unittest-parallel/v1`, blocking unexpected skips across 140+ core modules and zero-coverage all-skipped modules) and is registered in `CORE_CLI_SCRIPTS` and `CONTRACT_CLI_SCRIPTS`. Patterns are independently adapted from `bsafdi/axionMultiPhysics` (BSD-3-Clause) in Python 3.10+ standard library only, with zero external code copied and default runtime results unchanged.

The recall command keeps `--backend auto`, `--origin-occupancy`, `--max-untrusted-results` and `--miss-diagnostics`; doctor keeps `--summary`, and backup keeps `--preview`. Run `/vault-upgrade` for the Git vault's `engine=0.85.0`. Both optional guards retain `engine=0.67.0`. The warning certificate retains `checker_sha256` `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f`. See the [release notes](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.85.0.md) and [verification record](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.85.0.md).

## v0.84.1 — Automatic recall cites the section the question names

Automatic recall picks a better cited line; see [memory patterns](memory-patterns.md). `vault_recall.py --backend auto` (the `/vault-recall` default) and `--expand-query` also count the query terms in the headings that enclose a body line when they choose the line to cite, so a sentence that is repeated under several headings is cited from the section the question names. This changes the cited line for existing users without a new option. Only body lines that hold at least one query term are considered, an exact phrase still comes first, the heading is not added to the snippet, and note scores and ranking do not change. A query that mixes in a word from another section's heading can move the citation to that section. The `lexical` default of the bare command line and Python API, `--backend bm25` and `--backend hybrid` on their own, and MCP `vault_recall` are unchanged.

From this release the ZIP, `SHA256SUMS` and `verification.json` are built by GitHub Actions from the merged commit, and nothing is published without a recorded independent review that passed on exactly those files; see [release integrity](release-integrity.md).

The recall command keeps `--backend auto`, `--origin-occupancy`, `--max-untrusted-results` and `--miss-diagnostics`; doctor keeps `--summary`, and backup keeps `--preview`. Run `/vault-upgrade` for the Git vault's `engine=0.84.1`. Both optional guards retain `engine=0.67.0`. The warning certificate retains `checker_sha256` `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f`. See the [release notes](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.84.1.md) and [verification record](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.84.1.md).

## v0.84.0 — Verifier mutation-kill harness, untrusted reading-aid auditor, offline readback and surface consistency

Opt-in verifier self-testing, untrusted reading-aid auditing, offline Git/readback hardening and cross-surface provenance checks; see [release integrity](release-integrity.md) and [integrity and interoperation](integrity-interop.md). `scripts/evaluate_verifier_mutations.py` (`agentic-vault/verifier-mutation-eval/v1`) plants 16 surgical single-defect mutations across `verify_release_offline.py`, `vault_derived_audit.py`, `vault_claim_ledger.py` and `vault_impact.py`, asserting both exact exit codes (`1` or `2`) and positive deltas in the exact expected failure category relative to an unmodified baseline, paired with `--control always_pass` (scoring `0/16`). `skills/agentic-vault/scripts/vault_derived_audit.py` (`agentic-vault/derived-view-audit/v1`) treats `00-meta/index.md` and optional `--view-manifest PATH` (`agentic-vault/derived-view/v1`) strictly as untrusted reading aids audited read-only across `T1_names`, `T2_links`, `T3_source` and `T4_closure` with three-tier `failures`/`exceptions`/`info` reporting and zero network/subprocess/env calls. `release_rebuild.py`, `verify_contract_compat.py` and `build_antigravity_package.py` pin `GIT_NO_LAZY_FETCH=1` and `GIT_TERMINAL_PROMPT=0` while stripping `GIT_CONFIG_COUNT`, `GIT_CONFIG_PARAMETERS`, `GIT_CONFIG_KEY_*` and `GIT_CONFIG_VALUE_*` overrides, and `build_antigravity_package.py` verifies staged readback before swapping `antigravity/`. `verify_release_offline.py --readback-dir DIR` compares local release assets against an independent public readback directory (refusing self-comparison and unexpected files), `vault_install_state.py status --check-surface-consistency [--plugin-root DIR]` detects cross-surface version drift without flagging intentionally pinned older stamps, and `vault_doctor.py` classifies `misplaced_key` (`expected_section`) and `cli_only_key` (`cli_flag`) without echoing values. Patterns are independently adapted from Andrew Sutherland's MIT verification protocol (`explorer_tests.py`, `mutation_check.py`, `check-vm.sh`) and `meta-models/muse-inference` (Apache-2.0) in Python 3.10+ standard library only, with zero external code copied and default runtime results unchanged.

The recall command keeps `--backend auto`, `--origin-occupancy`, `--max-untrusted-results` and `--miss-diagnostics`; doctor keeps `--summary`, and backup keeps `--preview`. Run `/vault-upgrade` for the Git vault's `engine=0.84.0`. Both optional guards retain `engine=0.67.0`. The warning certificate retains `checker_sha256` `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f`. See the [release notes](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.84.0.md) and [verification record](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.84.0.md).

## v0.83.0 — Graph recall & sibling skeletonization, ASTRA structural guards and altered-constants benchmark

Opt-in graph-aware recall, ASTRA-style staleness/decision/distilled-source guards and offline synthetic evaluation; see [recall scope](recall-scope.md), [knowledge impact](knowledge-impact.md), [integrity and interoperation](integrity-interop.md) and [memory stage evaluation](memory-stage-evaluation.md). `vault_recall.py` adds `--include-blast-radius` (bounded 2-hop location-only reverse wikilink dependents, max 12 per match, TOCTOU-verified, fail-closed `blast_radius_filename_index_incomplete` / `blast_radius_scan_incomplete` on incomplete directory walk or note scan), `--corroboration-boost` (entry/central-guarded multi-term rescue for buried core notes without promoting incidental distractors), and `--skeletonize-siblings` (adaptive heading-only compaction for off-spine sibling groups of 3+ matches strictly when shorter), with matching read-only opt-in arguments (`expand_links`, `include_blast_radius`, `corroboration_boost`, `skeletonize_siblings`) on MCP `vault_recall` that filter withheld/credential referrers and recompute `diagnostics.blast_radius`. `vault_impact.py` adds `check --transitive` (multi-hop `transitively_stale` propagation with `stale_via` and elementary cycle detection) and `check-decisions --input PATH` (`agentic-vault/decision-guard/v1` detecting direct and inherited `EXCLUDED_OPTION_SELECTED`, `UNKNOWN_OPTION`, `UNRESOLVED_DECISION`, `UNKNOWN_DERIVED_FROM`, `DERIVED_FROM_CYCLE`, `MISSING_DECISION`). `vault_claim_ledger.py` adds optional citation `source_role` (`raw_input`, `distilled_note`, `verified_artifact`) and `--require-distilled-sources` (`raw_input_citation`, `distilled_citation_rate`). Two offline stdlib benchmarks (`scripts/evaluate_graph_recall.py` and `scripts/evaluate_altered_constants.py`) measure graph-recall isolation/savings and altered-constant counterfactual grounding without any model, database, GPU or network call. All additions are opt-in, Python 3.10+ standard-library-only, copy zero external code, and leave default runtime results unchanged.

The recall command keeps `--backend auto`, `--origin-occupancy`, `--max-untrusted-results` and `--miss-diagnostics`; doctor keeps `--summary`, and backup keeps `--preview`. Run `/vault-upgrade` for the Git vault's `engine=0.83.0`. Both optional guards retain `engine=0.67.0`. The warning certificate retains `checker_sha256` `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f`. See the [release notes](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.83.0.md) and [verification record](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.83.0.md).

## v0.82.2 — Offline prospective-memory notification-decision benchmark

Compare a topic-only control with a condition-aware reference policy on eight original synthetic cases (23 events). The [benchmark](memory-stage-evaluation.md#prospective-memory-미래-약속-알림-판단) separates on-time capture from early, late, duplicate, already-resolved, wrong-target and after-cancellation proposals. It sends no notification, runs nothing automatically, and changes no runtime behavior. See the [release notes](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.82.2.md) and [verification record](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.82.2.md).

## v0.82.1 — Offline consolidation candidate-loss benchmark

Compare exhaustive scoring with the existing rare-shingle and MinHash/LSH candidate selectors on original synthetic notes. The [benchmark](consolidation-blocking-evaluation.md) separates candidate loss from false proposals and policy exclusions. No consolidation runtime behavior changes. See the [release notes](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.82.1.md) and [verification record](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.82.1.md).

## v0.82.0 — Dedup-first consolidation, MCP 2026-07-28 dual-era and bi-temporal completion

Memory consolidation and compatibility recovery; see [integrity and interoperation](integrity-interop.md). `vault_consolidation.py propose --vault V [--threshold 0.8] [--error-budget 0.01] [--blocking rare-shingle|minhash-lsh]` emits hash-bound dry-run merge proposals (`agentic-vault/consolidation-proposal/v1`): rare-shingle blocking (MinHash/LSH pattern reimplementation as the large-store option) only proposes candidates, exact Jaccard/containment re-verification decides, negation/number-differing pairs are blocked rather than proposed, and every proposal carries merge-accountability fields (fixture false-merge rate at the threshold, error budget and threshold derivation, human decision record, undo shape). There is no apply path; `vault_consolidation.py evaluate` publishes the synthetic fixture false-merge rate per threshold (0 at 0.5-0.9). The MCP server is dual-era: stateless 2026-07-28 requests carry `io.modelcontextprotocol/protocolVersion` and `io.modelcontextprotocol/clientCapabilities` in `params._meta`, `server/discover` is implemented, modern results carry `resultType: "complete"` and cacheable results carry `ttlMs: 0` with `cacheScope: "private"`, unsupported modern versions answer `-32022` listing supported versions, and the legacy `initialize` handshake for 2025-11-25 and earlier is unchanged. The tools manifest names its `hash_covers` (including `inputSchema` descriptions) and the description self-audit lints imperative, hidden and cross-server shapes. `vault_bitemporal.py` adds the transaction-time axis without touching the certificate-bound ledger module: opt-in `retracted_at`, `believed --as-believed-at DATE [--as-of DATE]`, hash-bound invalidation `proposals`, and `evaluate` with current/lookback accuracy separate (both 1.0 on the synthetic fixture; no external dataset vendored). The v0.81.0 offline-verification surfaces (`scripts/verify_release_offline.py`, `ci/boundary-access.tsv`, `scripts/verify_boundary_inventory.py`, `scripts/generate_protocol_vectors.py`, `scripts/verify_contract_compat.py`, `--strict-exit`, `NO_VERDICT`) remain. All additions are opt-in, Python 3.10+ standard-library-only, make no model or network call, and copy zero external code.

The recall command keeps `--backend auto`, `--origin-occupancy`, `--max-untrusted-results` and `--miss-diagnostics`; doctor keeps `--summary`, and backup keeps `--preview`. Run `/vault-upgrade` for the Git vault's `engine=0.82.0`. Both optional guards retain `engine=0.67.0`. The warning certificate retains `checker_sha256` `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f`. See the [release notes](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.82.0.md) and [verification record](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.82.0.md).

## v0.81.0 — Offline 3-way release verification, AST boundary inventory and protocol compatibility gates

Offline verification and contract gates; see [release integrity](release-integrity.md) and [integrity and interoperation](integrity-interop.md). `scripts/verify_release_offline.py` verifies `SHA256SUMS`, L1/L2 ZIP rebuilds, declarative release claims, field-level receipt diffs and optional DSSE envelopes offline by calling the exact internal functions of `release_rebuild.py`, `verify_release_claims.py` and `vault_transparency.py`, enforcing strict 3-way exit codes (`0=VERIFIED`, `1=NOT_VERIFIED`, `2=NO_VERDICT`) and per-condition `passed`/`failed`/`not_checked` outcomes. Existing verifiers gain top-level uncaught-exception-to-2 guards, duplicate-key JSON rejection on `verification.json`, per-condition `conditions` in `vault_transparency.py verify-envelope`, and opt-in `--strict-exit` on `release_rebuild.py check`. `ci/boundary-access.tsv` and `scripts/verify_boundary_inventory.py --check` statically audit all runtime Python files via AST, locking zero `network` calls and exact per-function `subprocess`/`env`/`dynamic_exec` counts with an independent total cross-check and zero `unittest.TestCase` classes in production runtime files. `tests/fixtures/protocol_vectors.json` (`scripts/generate_protocol_vectors.py`) pins canonical wire vectors across RFC 9162 Merkle proofs, DSSE/in-toto, claim-ledger normalized spans, MCP tools manifest/hygiene and credential scan boundaries; `scripts/verify_contract_compat.py` checks monotonic backward compatibility against the previous `v*` tag for public CLI flags, `*_SCHEMA` constants, read-only MCP tools, slash commands and Antigravity skills. The v0.80.0 security-closure surfaces (`vault_credential_scan.py`, `vault_mcp_server.py --mcp-hygiene`, `--tools-manifest`, `--quarantine-file`, `vault_memory_guard.py`) remain. All additions are Python 3.10+ standard-library-only, make no model or network call, copy zero external code, and leave default runtime results unchanged.

The recall command keeps `--backend auto`, `--origin-occupancy`, `--max-untrusted-results` and `--miss-diagnostics`; doctor keeps `--summary`, and backup keeps `--preview`. Run `/vault-upgrade` for the Git vault's `engine=0.81.0`. Both optional guards retain `engine=0.67.0`. The warning certificate retains `checker_sha256` `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f`. See the [release notes](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.81.0.md) and [verification record](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.81.0.md).

## v0.80.0 — Fail-closed credential scan, MCP hygiene and memory guard

Security-closure surfaces; see [integrity and interoperation](integrity-interop.md). The shared `vault_credential_scan.py` closes credential blocks structurally — plain footer, plain region, unambiguous prefix context, plus the older dual footer scans — so a fake footer hidden in any markup combination cannot release the body after it; ambiguity masks to the end of the note with reason codes (`credential_header`, `credential_body`, `credential_footer`, `credential_unclosed`), and `scripts/evaluate_credential_scan.py` measures the rules with a seeded differential fuzz. `vault_mcp_server.py --mcp-hygiene` wraps tool results in a hygiene envelope (visualized invisible characters, unforgeable `[vault-data begin]` / `[vault-data end]` delimiter, `hygiene` source/trust/flags), `--tools-manifest` prints the canonical `agentic-vault/mcp-tools-manifest/v1` hash for client-side pinning, and `--quarantine-file` excludes memory-guard-proposed paths. `vault_memory_guard.py audit` maps existing defences onto the memory-poisoning risk class OWASP's agentic list names ASI06 in this project's own words (`audit_mapping_only_not_compliance`), reporting `missing_provenance`, `source_missing`, `instruction_shaped`, `secret_present`, `authority_claim` and `hidden_text` with lifecycle gate decisions; `quarantine-proposal` writes proposals only (`proposal_only_not_a_verdict`). The v0.79.0 surfaces (`vault_transparency.py`, `vault_mcp_server.py`, `vault_claim_ledger.py`, `integrity_claim`, `content_boundary`, `citation_recall`, `citation_precision`, `supported_claim_rate`, `source_coverage`, `empty_ledger`) remain. All additions are opt-in, make no model or network call, are Python 3.10+ standard-library-only, and copy zero external code or specification text. Default results are unchanged apart from stricter credential-block closing.

The recall command keeps `--backend auto`, `--origin-occupancy`, `--max-untrusted-results` and `--miss-diagnostics`; doctor keeps `--summary`, and backup keeps `--preview`. Run `/vault-upgrade` for the Git vault's `engine=0.80.0`. Both optional guards retain `engine=0.67.0`. The warning certificate retains `checker_sha256` `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f`. See the [release notes](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.80.0.md) and [verification record](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.80.0.md).

## v0.79.0 — Transparency log, MCP read-only server and claim ledger

Three opt-in integrity and interoperation surfaces; see [integrity and interoperation](integrity-interop.md). `vault_transparency.py` keeps a local append-only RFC 9162 Merkle log of caller-declared events with inclusion and consistency proofs and signable checkpoints, and wraps artifacts in in-toto Statements inside DSSE envelopes. The engine makes no asymmetric signature: external signatures (cosign, minisign) attach with `--signature-file`, `--pae-output` exports the bytes an external signer signs, and `--hmac-key-file` adds an optional HMAC. Rewrite detection holds only against a past root kept outside the vault, and every report names its `integrity_claim` level. `vault_mcp_server.py --vault V` serves the vault read-only over MCP stdio (specification 2025-11-25, older versions accepted in negotiation): `vault_recall`, `vault_read_note`, `vault_list_notes` and `vault_health` tools plus note resources, no write tool, and returned vault text is sanitized, secret-masked and carries a `content_boundary` marker stating it is data, not instructions. `vault_claim_ledger.py` checks a caller-authored claim ledger (`agentic-vault/claim-ledger/v1`) deterministically — cited sources exist outside deny zones, spans are present, span hashes match — and reports `citation_recall`, `citation_precision`, `supported_claim_rate` and `source_coverage` with numerators and denominators (an empty ledger fails as `empty_ledger`); "supported" means the citation link is confirmed, never that the claim follows semantically. Deterministic synthetic fixtures (`scripts/evaluate_transparency_log.py` and `scripts/evaluate_claim_ledger.py`) measure the log and the ledger without a model judge. The v0.78.0 recall gates (`--abstain-margin`, `--abstain-floor`, `--lineage-tags`, `--lineage-gate`, `--lineage-approve`) remain. All additions are opt-in, make no model or network call, are Python 3.10+ standard-library-only, and copy zero external code. Default results are unchanged.

The recall command keeps `--backend auto`, `--origin-occupancy`, `--max-untrusted-results` and `--miss-diagnostics`; doctor keeps `--summary`, and backup keeps `--preview`. Run `/vault-upgrade` for the Git vault's `engine=0.79.0`. Both optional guards retain `engine=0.67.0`. The warning certificate retains `checker_sha256` `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f`. See the [release notes](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.79.0.md) and [verification record](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.79.0.md).

## v0.78.0 — Recall abstention and derivation-lineage gates

Add `--abstain-margin` and/or `--abstain-floor` to [recall](recall-scope.md) (`vault_recall.py`) to turn on an opt-in abstention gate. The gate reads one channel signal of the ranked returnable candidates — lexical for the lexical backend, BM25 otherwise, never the RRF sum — and withholds the whole result set when the top signal is below the floor or the relative gap between the two strongest channel signals is below the margin. Signal-less graph, external or ngram-only candidates do not dilute the margin. An abstained call returns empty context and matches with `diagnostics.abstention: "gate_abstained"` and an `agentic-vault/abstention-gate/v1` decision record; a passed gate records `gate_answered`. Without either threshold, abstention remains `host_decision` and nothing is withheld. Thresholds are the caller's calibration, and the floor is on the backend's native scale.

Add `--lineage-tags` to attach a capability tag to each returned source: its own `content_origin`, the effective origin over its declared `derived_from` ancestry, resolved lineage paths, unresolved ancestor count, approval state and allowed readers (`host`, and for trusted or approved values also `egress` and `action`). Add `--lineage-gate` to withhold candidates whose effective origin is `forwarded`, `url`, `via_bot` or `unrecognized` from results, link expansion, the temporal list and miss diagnostics. `--lineage-approve PATH` records a user approval for that call only, relabeling the approved note and its derivatives as trusted without writing anything back. Unclear, unresolved, cyclic or deeper-than-8 ancestry fails closed as `unrecognized`. Labels and lineage are declarations, not authentication: an undeclared copy is not detected, and an unlabeled ancestor is not gated. Deterministic synthetic fixtures (`scripts/evaluate_abstention_gate.py` and `scripts/evaluate_lineage_gate.py`) measure the gates without a model judge. All additions are opt-in, make no model or network call, are Python 3.10+ standard-library-only, and copy zero external code. Default results are unchanged.

The recall command keeps `--backend auto`, `--origin-occupancy`, `--max-untrusted-results` and `--miss-diagnostics`; doctor keeps `--summary`, and backup keeps `--preview`. Run `/vault-upgrade` for the Git vault's `engine=0.78.0`. Both optional guards retain `engine=0.67.0`. The warning certificate retains `checker_sha256` `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f`. See the [release notes](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.78.0.md) and [verification record](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.78.0.md).

## v0.77.1 — Review fixes for the v0.77.0 audits, fold check and origin cap

v0.77.1 supersedes the unpublished v0.77.0 candidate and publishes its additions for the first time (see the v0.77.0 section below). It fixes the seven findings that a separate read-only review left open at the `v0.77.0` tag, all on the candidate's opt-in options, and one more that a review of this release's pull request found in the hidden-text reader, which the published releases share. In [task contracts](task-contracts.md), `command-outcome-audit` and `handoff-lineage-audit` count every started read of a bound file against the 8 MiB budget of one run, so a run of largest-size files verifies 31 of them, and `max_generations_without_record` keeps counting when a handoff names a parent that is not an earlier record or declares another origin without one. In a [handoff fold](handoff-fold.md), `--require-extractive-summaries` passes a summary only where five rules hold: one line without a tag opener, on a line the hidden-text reader leaves as it is, not on a line that starts a code fence and not in a bracket run (from a line that starts with `[` to the next blank line), touching no HTML comment, tag or declaration in two readings of the markup, and cutting no character reference. It refuses more than a renderer hides, for instance everything after a tag with an attribute and a paragraph that starts with a link, and its work no longer grows with tags times occurrences. In the hidden-text reader, which the default paths run through, the line-end search uses one search, and three places that took time growing with the square of the length of one long line (reading tag names, checking the rest of a line after a comment, tracking an HTML block after a stripped span) now reuse what they found; the reader returns what it returned. In [recall](recall-scope.md), the `content_origin` reader works a line at a time in linear time and reads other spellings of the label that a YAML reader accepts as `unrecognized`, a spelling across an escaped line break or across the 128-line bound and a value that goes on over an indented line of other white space included, so `--max-untrusted-results` covers them, and `--miss-diagnostics` under the cap lists no capped note in `near_keys` (`capped_origin_notes_not_listed`, `filtered_by_origin_cap`). Results without these options are unchanged.

Run `/vault-upgrade` for the Git vault's `engine=0.77.1`. Both optional guards retain `engine=0.67.0`. The warning certificate retains `checker_sha256` `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f`. See the [release notes](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.77.1.md) and [verification record](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.77.1.md).

## v0.77.0 — Handoff fidelity, recall origin occupancy and memory-update evaluation

The v0.77.0 candidate, which was not published (see v0.77.1 above), adds the tools in this section. Use [task contracts](task-contracts.md) with `command-outcome-audit` to check that a command result recorded as confirmed has an exit code and an artifact that is still there and readable, and with `handoff-lineage-audit` to count how many handoffs in a row were written without a verified record. Add `--require-extractive-summaries` to a [handoff fold](handoff-fold.md) `apply` so that the fold stops before any write unless every summary is an unchanged span of the section it stands for. Add `--origin-occupancy` to [recall](recall-scope.md) (`vault_recall.py`) to report how much of the returned set carries an outside-origin label, and `--max-untrusted-results` to cap how many such sources are returned and followed by link expansion. Use [memory-update evaluation](memory-update-evaluation.md) (`scripts/evaluate_memory_updates.py`) with `fix-transitions` to compare a corrected lesson against both the uncorrected run and a fresh start, and with `retention-gate` to choose between keeping and dropping stale memory per calibration regime. Use the [lesson recurrence](lesson-recurrence.md) `shape-audit` to list draft lessons that record only a failure or lack a verified outcome, an applicability condition or an observable check. All additions are opt-in, make no model or network call, are Python 3.10+ standard-library-only, and copy zero external code. Default results are unchanged.

The recall command keeps `--backend auto`, doctor keeps `--summary`, and backup keeps `--preview`. The candidate stamped the Git vault's engine as `engine=0.77.0`; `/vault-upgrade` now installs `engine=0.77.1`. Both optional guards retain `engine=0.67.0`. The warning certificate retains `checker_sha256` `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f`. See the [release notes](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.77.0.md) and [verification record](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.77.0.md).

## v0.76.0 — Handoff identity, preregistered cycles and epistemic recall contracts

Use [task contracts](task-contracts.md) with `handoff-audit` and `manifest-audit`, [memory trust](memory-trust.md) with `async-audit`, and [handoff resume](handoff-resume.md) with `tracks` / `tracks-demo` to audit coding-agent handoff identity, pre-signing requirement extraction, asynchronous self-reinforcement poisoning, and two-track handoff recovery. Use [improvement cycles](improvement-cycles.md) with `preregister-check`, [lesson proposals](lesson-proposals.md) `audit_interpretation_quarantine`, and [index fold](moai-diagnostics.md) `verify_index_flip` for pre-read preregistration locking, rolling control gates, five-failure circuit breaking, claim-ledger resurrection blocking, AI interpretation quarantine, and partitioned index flip proofs. Add `--channel-scores` and `--null-control` to [recall](recall-scope.md) (`vault_recall.py`), plus `resolve_ambiguous_target`, `audit_claim_independence`, `recommend_eval_samples`, and `prioritize_out_of_taxonomy_review`. All additions are opt-in, read-only, Python 3.10+ standard-library-only, and copy zero external code.

The recall command keeps `--backend auto`, doctor keeps `--summary`, and backup keeps `--preview`. Run `/vault-upgrade` for the Git vault's `engine=0.76.0`. Both optional guards retain `engine=0.67.0`. The warning certificate retains `checker_sha256` `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f`. See the [release notes](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.76.0.md) and [verification record](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.76.0.md).

## v0.75.0 — Handoff decisions, targeted rechecks and partitioned evidence

Use the [handoff experiment](handoff-resume.md) with `warnings` to score matched stop and continue observations. Add `--recheck` to a [review plan](review-planning.md) to map affected claims to checks and replay known failures. Use [staged evaluation](staged-evaluation.md) with `audit-parts` to compare native receipts bound to the same contract and snapshot. All three options are read-only.

The recall command keeps `--backend auto`, doctor keeps `--summary` and backup keeps `--preview`. Run `/vault-upgrade` for the Git vault's `engine=0.75.0`. Both optional guards retain `engine=0.67.0`. The warning certificate retains `checker_sha256` `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f`. See the [release notes](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.75.0.md) and [verification record](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.75.0.md).

## v0.74.0 — Automatic bilingual recall, handoff diagnostics and backup preview

The shared `/vault-recall` command uses `--backend auto` to resolve unique local aliases and prefer passages from note bodies. Korean and mixed Korean–English queries combine word matches with Hangul syllable bigrams. The standalone CLI and Python API still default to lexical search. The `literal_query_coverage` metric measures how many original query terms appear in the returned passages. It does not assess answer quality.

Doctor `--summary` lists only the hot and handoff sections available to the next session. Run `$agentic-vault:agentic-vault backup --preview` to check included, excluded and included deny-zone file counts and Git history coverage before creating a snapshot. Synthetic tests cover all six handoff directions between Claude Code, Codex and Antigravity using local subprocesses.

Run `/vault-upgrade` to update the Git vault's healthcheck to `engine=0.74.0`. The optional guards `deny-guard.py` and `ps-parse.ps1` stay at `engine=0.67.0`. The seven certificate-bound checker files are byte-identical from v0.72.0 through v0.74.0, so `checker_sha256` stays `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f`. Users upgrading from v0.72.0 or later can keep their warning promotion certificates. [Release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.74.0.md) · [Verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.74.0.md)

## v0.73.0 — HarnessTax TOST equivalence & Pareto stability, run-ending taxonomy, and five-part midpoint cost decomposition

Builds on v0.72.1 with three opt-in Python 3.10+ standard-library additions motivated by HarnessTax (`arXiv:2612.05657v1`, Pan et al., 2026-12-03; zero external code copied, zero runtime dependencies): (1) `paired_tost_equivalence` (`agentic-vault/tost-equivalence/v1`; Schuirmann 1987 TOST `(1 - 2*alpha)` task-paired percentile bootstrap CI with equivalence-gated `harness_tax`) and `pareto_frontier_stability` (`agentic-vault/pareto-stability/v1`; task-paired bootstrap Pareto membership rate over 2–64 arms) in `scripts/eval_stats.py` (descriptive only); (2) optional caller-declared outcome `ending` (`completed_passed`, `completed_rejected`, `request_size_cap`, `hung_tool_call`, `wait_limit`, `safety_refusal`, `repeated_compaction_guard`, `rule_violation_leakage`, `error`) with fail-closed consistency checks, `rule_violation_leakage` eligibility veto in `compare()`, and read-only `endings` verb in `vault_runs.py`; and (3) optional caller-reported `call_role` (`main`, `subagent`, `auxiliary`), conserved `breakdown` (`prefix_tokens`, `tool_output_tokens`, `other_input_tokens`, `cached_read_tokens`, `cache_write_tokens`), `by_call_role`/`breakdown_totals`/`prefix_overtaken_by_context` summaries, and read-only five-part midpoint cost-difference decomposition (`decompose` with optional `--pricing`, exact zero residual per Appendix D.6) in `vault_run_costs.py`. Existing v1 receipts without the new optional fields stay byte-identical to v0.72.1; ships 12 commands, 1 Codex required skill, and 13 Antigravity CLI skills; unchanged `deny-guard.py` and `ps-parse.ps1` stay at `engine=0.67.0`. The seven certificate-bound checker files are byte-identical from v0.72.0 through v0.73.0, so `checker_sha256` stays `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f` and no certificate regeneration is needed when crossing v0.72.0 or v0.72.1. [Release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.73.0.md) · [Verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.73.0.md)

## v0.72.1 — Patch: PR #49 CI fixture fix on top of the v0.72.0 external-judgment removal

Builds on v0.72.0 (tag `v0.72.0` points at `d78ab41`, before the PR #49 CI fix) by adding the CI fix commit `237751a`: `tests/test_antigravity_texts.py` (`test_current_skill_preserves_the_unaffected_v048_text`) is updated so the v0.48.0 skill-text fixture accounts for the intentional v0.72.0 removals — the Jev-first routing section, the `/jev-ask` and `/vault-judge` command rows, and the Jev-first work-selection section replaced by the "no external judgment" section. No engine, command, skill, hook, or document behavior changes; the external judgment APIs stay removed, the secret filter (`secret_filter.py`) stays local, and the seven certificate-bound checker files are byte-identical to v0.72.0, so `checker_sha256` stays `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f` and no certificate regeneration is needed when crossing v0.72.0. Ships 12 commands, 1 Codex required skill, and 13 Antigravity CLI skills; unchanged `deny-guard.py` and `ps-parse.ps1` stay at `engine=0.67.0`. [Release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.72.1.md) · [Verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.72.1.md)

## v0.72.0 — Remove all embedded external judgment APIs and keep the secret filter local

Builds on v0.71.0 by removing all embedded external judgment APIs (breaking change): the TypeSafe Jev API and the BizRouter Decisions API are both gone. The secret filter (`SENSITIVE`, `contains_sensitive`) moves verbatim from `jev_client.py` to `skills/agentic-vault/scripts/secret_filter.py` and is kept only for local redaction and validation; `jev_client.py`, `jev_ask.py`, `bizrouter_client.py`, `bizrouter_ask.py`, `vault_judge.py`, `vault_connectors.py` and `scripts/rerank_candidates.py` are deleted, the `jev-ask` and `vault-judge` commands and skills are deleted, and `docs/jev-judgments.md` is deleted without a replacement. Local evidence preparation (`scripts/evaluate_revocation_egress.py:prepare_evidence`, consumer `local_evidence.prepare`) keeps the former judge evidence binding (deny-zone, TOCTOU and revocation checks) with no outbound call. The `Jev-first` and `BizRouter-first` routing concepts are removed; direct and file-grounded questions are answered by the host from local evidence. Ships 12 commands, 1 Codex required skill, and 13 Antigravity CLI skills; unchanged `deny-guard.py` and `ps-parse.ps1` stay at `engine=0.67.0`. The seven certificate-bound checker files were byte-identical from v0.55.0 through v0.71.0; v0.72.0 replaces the bound `jev_client.py` with `secret_filter.py` and updates its documentation comments, so `checker_sha256` becomes `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f` and vaults that promoted warnings to `fatal` must demote, align every engine copy, regenerate the certificate, and promote again when crossing v0.71.0. [Release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.72.0.md) · [Verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.72.0.md)

## v0.71.0 — Opt-in root byte-size bloat checks, proposal hidden-text auditing, and MEME multi-claim DAG & trivial-pass evaluation

Builds on v0.70.0 with three Python 3.10+ standard-library additions (no external code copied; cited papers are motivation and operational boundary references only): (1) opt-in `--bloat-bytes N` (`bloat_byte_threshold`, reference `DEFAULT_BLOAT_BYTE_THRESHOLD = 25600`) in `vault_instruction_hygiene.py` emits content-free `context_byte_bloat` (`path`, `utf8_bytes`, `threshold`) when a root instruction file (`AGENTS.md`, `CLAUDE.md`) exceeds `N` decoded UTF-8 bytes, catching dense CJK or tabular root files under 200 lines (adds `utf8_bytes` to `root_instructions`, top-level `bloat_byte_threshold`, and two `--format text` lines only when enabled; `docs/instruction-hygiene.md` also adds an operational prompt-cache prefix note citing `arXiv:2601.06007`); (2) read-only `hidden-check ID` (`audit_hidden_text()`, schema `agentic-vault/proposal-hidden-text/v1`) and opt-in `--reject-hidden-text` on `propose` and `reject` in `vault_proposals.py` reuse linear-time `vault_hidden_text.detect_hidden_text()` across `lesson`, `summary`, `original`, `candidate`, and recorded event `reason` strings with post-audit TOCTOU rechecks while keeping v1 proposal receipts unchanged (motivated by `arXiv:2612.07908` section 5.4; `docs/staged-evaluation.md` cites §§4.2, 5.3, 5.5 for caller-enforced independent review boundaries); and (3) opt-in `--meme-dag` and `schema_version: 2` fixture support (`tests/fixtures/knowledge_evolution/meme_dag.json`) in `scripts/evaluate_knowledge_evolution.py` exercise `vault_review_plan.plan_review()` over a 3-claim 2-hop DAG, add `classify_meme_claim()` separating contingency updates from no-fallback absence (`absence_abstained` vs `stale` vs `invented`), and apply pre/post trivial-pass filtering (`pre_change_recalled`, `trivial_pass_filtered`, `non_trivial_absence_pass_rate`; motivated by `arXiv:2605.12477`). Default outputs without the new opt-in flags are unchanged (except `--help` and the now-ambiguous `--bloat` abbreviation in `vault_instruction_hygiene.py`). Ships 14 commands, 1 Codex required skill, and 15 Antigravity CLI skills; unchanged `deny-guard.py` and `ps-parse.ps1` stay at `engine=0.67.0`. The seven certificate-bound checker files remain byte-identical from v0.55.0 through v0.71.0. [Release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.71.0.md) · [Verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.71.0.md)

## v0.70.0 — Standard-library shadowing notice, absolute git path, skill metadata checks, item-level variance, capture-based change digest, source path counts and replacement chains, and CLI parity coverage

Builds on v0.69.0 with eight Python 3.10+ standard-library changes (no external code copied; the cited advisories and papers are motivation or analogies, not reports against this project): (1) `vault_policy_drift.py` adds the content-free live finding `stdlib_shadow_module` for an entry directly in a vault's `00-meta/scripts/` that is named like a standard-library module (a file such as `json.py`, or a folder of that name with or without `__init__.py`), which Python can import in place of that module, counted in the new key `stdlib_shadow_risk_findings`; with a recorded baseline a clean check becomes `drift_detected` (exit code `1`, `stdlib_shadow_risk_detected`); it is a notice, not a defence (analogy: `CVE-2026-115791` in another project); (2) `vault_healthcheck.py` (through a verbatim copy of `vault_worktrees.git_executable()`) and `backup_vault.py` (through the function itself) run git by its absolute path from `PATH` instead of the bare name (health check) or `shutil.which("git")` (backup), which Windows may resolve in the current folder; a git on no `PATH` entry counts as missing (analogy: `GHSA-4p2j-qj3c-6x84` / `CVE-2026-88066` in another project); (3) opt-in `--skill-metadata` in `vault_instruction_hygiene.py` reports `skill_description_missing` and `skill_name_directory_mismatch` for skill files with a line-based frontmatter reader, not a YAML parser (motivation: `arXiv:2608.08453`); (4) `scripts/evaluate_tool_matrix.py` at `--repeats` 2 to 5 adds an `item_variance` block (between-item and within-item variance, variance of the mean, ICC, and a seeded item-clustered bootstrap interval that can come out narrow; motivation: `arXiv:2606.00920`), absent at the default `--repeats 1`; (5) the `--since-days` digest of `vault_review_plan.py` separates `changed_since_capture` from `mtime_only_since_capture` (same bytes as at inventory capture, not unchanged within the window); (6) `--evidence-tiers` adds per-record distinct source path counts, `same_path_multi_quote` and `exact_duplicate_sources` to `evidence_summary` (a path count is not independence); (7) `cli_flag_parity` in `scripts/verify_doc_code_parity.py` reports how many CLI scripts it compares and lists those it does not compare (`cli_script_enumeration`, report-only); and (8) `--evidence-tiers` `obsolete_records` entries add `final_id`, `hops`, `cycle` and `chain_status` for the end of the replacement chain among reviewed records, never exposing candidate ids. Items 5 to 8 follow design patterns of the AstroQ and BioQ API documentation. Some results change without a new option; the release note lists them. Ships 14 commands, 1 Codex required skill, and 15 Antigravity CLI skills; unchanged `deny-guard.py` and `ps-parse.ps1` stay at `engine=0.67.0`. The seven certificate-bound checker files remain byte-identical from v0.55.0 through v0.70.0. [Release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.70.0.md) · [Verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.70.0.md)

## v0.69.0 — PROOF maturity ladder, underspecification & plausible-wrong audits, ontology/recall/healthcheck epistemic hardening, assembly completeness, freshness digest, and global evidence ledger

Builds on v0.68.1 with three opt-in Python 3.10+ standard-library epistemic, PROOF maturity, and provenance hardening bundles (zero external code copied; explicitly excluding non-commercial `RoryBarnes/vaibify` code): (1) adds opt-in `--proof-level` (`classify_proof_ladder()`, L1–L6 maturity ladder; conceptual `arXiv:2611.23334`) to `vault_evidence.py`, opt-in `--underspec-audit` (`execution_failure` vs `source_underspecification` and `retrieved_but_unlinked_facts`; conceptual `arXiv:2609.35900` & `arXiv:2605.11154`) to `vault_task_contracts.py`, and opt-in `--plausible-wrong` (12-case synthetic silent-invariant-violation control cohort; conceptual `arXiv:2604.25345`) to `scripts/evaluate_verifier_fidelity.py`; (2) adds BioQ-inspired opt-in `--evidence-tiers` (`tier_histogram`, `n_direct`, `n_transitive`, `counts_include`, `obsolete_records`) and reviewed-only `--miss-diagnostics` (`near_keys`, `why`, `not_answered`) to `vault_ontology_query.py`/`vault_ontology_cli.py`, opt-in `--miss-diagnostics` (zero deny-zone leaks) to `vault_recall.py`/`vault_retrieval.py`, and opt-in `--positive-control` (5 in-memory planted fault checks + `index_note` vs disk phantom-link cross-check, report §14e) to `vault_healthcheck.py`; and (3) adds AstroQ and Apache-2.0 MARVEL (`arXiv:2601.03436`)-inspired opt-in `--section-completeness` (`ok`/`absent`/`unavailable`) to `vault_assembly.py`, opt-in `--freshness` and `--since-days` to `vault_review_plan.py`, pure zero-I/O `build_evidence_ledger()`/`verify_evidence_ledger()` to `vault_recall_support.py`, and expands `CORE_CLI_SCRIPTS` in `scripts/verify_doc_code_parity.py` from 18 to 23 core CLI scripts. Default outputs, hooks, and exit codes without opt-in flags are unchanged; ships 14 commands, 1 Codex required skill, and 15 Antigravity CLI skills; unchanged `deny-guard.py` and `ps-parse.ps1` stay at `engine=0.67.0`. The seven certificate-bound checker files remain byte-identical from v0.55.0 through v0.69.0. [Release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.69.0.md) · [Verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.69.0.md)

## v0.68.1 — Antigravity SessionStart panic fix, 3-OS SHA-256-verified agy package CI, opt-in live E2E verifier, and Korean-only README refresh

Builds on v0.68.0 with a live Antigravity `SessionStart` hook fix, cross-platform `agy` package CI, an opt-in maintainer/CI headless live verifier, and refreshed Korean-only root documentation (`README.md`, `docs/antigravity.md`): updates `hooks/session_start.py` (`--host antigravity`) to omit optional `systemMessage.metadata` so upstream Antigravity CLI `utils.ScrubInternalFields` (`proto_utils.go`, `google-antigravity/antigravity-cli#1394` & `#1845`) does not panic and drop `injectSteps` handoff payloads (with regression assertions in `tests/test_antigravity_hooks.py`); adds `.github/workflows/antigravity-verify.yml` (`package-check` across Windows, macOS, and Linux verifying SHA-256-pinned `agy 1.5.25`, `scripts/verify_antigravity_plugin.py`, and Unix `assets/git-hooks/pre-commit`/`pre-push` `+x` mode preservation, plus opt-in `workflow_dispatch` `live-e2e`); adds `scripts/verify_antigravity_live.py` and `tests/test_antigravity_live.py` for optional headless maintainer/CI E2E with `GEMINI_API_KEY` in an isolated home (ordinary VS Code Antigravity extension, IDE, App, and `agy` CLI users never need `GEMINI_API_KEY` and use their normal Google sign-in); and updates the Korean-only current-version `README.md`, `docs/antigravity.md`, and `docs/screenshots/readme/` visuals with truthful verification boundaries and Windows folder-lock upgrade notes. Codex entry points, hooks, and defaults are unchanged; ships 14 commands, 1 Codex required skill, and 15 Antigravity CLI skills; unchanged `deny-guard.py` and `ps-parse.ps1` stay at `engine=0.67.0`. The seven certificate-bound checker files remain byte-identical from v0.55.0 through v0.68.1. [Release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.68.1.md) · [Verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.68.1.md)

## v0.68.0 — Caller-enforced verification policy overrides across coverage, staged evaluation, improvement cycles, and audit reports

Builds on v0.67.0 by selectively adapting the caller-enforced verification override pattern from `anthropics/formal-math` (commit `6bb031d7`, `.github/scripts/comparator-check.sh#L131-L136`, Apache-2.0) in Python 3.10+ standard library only: extends `vault_coverage.py check` (`docs/moai-diagnostics.md`) with opt-in `--require-independent-review`, `--forbid-permitted-gaps`, and repeatable `--allow-permitted-gap ID` so submitted manifests cannot bypass `independent_reviewed` or self-declare unapproved `permitted_gaps` exemptions (`independent_review_required`, `disallowed_permitted_gap`); extends `vault_staged_evaluation.py evaluate` (`docs/staged-evaluation.md`) and `vault_improvement_cycles.py audit` (`docs/improvement-cycles.md`) with opt-in `--require-independent` so callers can enforce independent review `support` even when submitted reports declare `"independent_required": false` (recording `effective_independent_required` and `caller_overrides` only when active); and extends `scripts/verify_doc_code_parity.py --audit-report` (`docs/security-audit-protocol.md`, expanding bidirectional CLI parity coverage from 15 to 18 core scripts) with opt-in `--forbid-not-read` and repeatable `--require-read-clean <PATH>`. Ships 14 commands, 1 Codex required skill, and 15 Antigravity CLI skills; unchanged `deny-guard.py` and `ps-parse.ps1` stay at `engine=0.67.0`. The seven certificate-bound checker files remain byte-identical from v0.55.0 through v0.68.0. [Release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.68.0.md) · [Verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.68.0.md)

## v0.67.0 — Shell-guard env/worktree/symlink/local-binary defenses, workspace binary-planting & MCP bind drift audits, companion instruction/script-rot checks, and zero-subprocess plugin SHA pin verification

Builds on v0.66.0 with four Python 3.10+ stdlib-only security, workspace-drift, instruction-hygiene, and supply-chain controls grounded in ten 2026 coding-agent CVEs (`CVE-2026-22708`, `CVE-2026-55607`, `CVE-2026-39861`, `CVE-2026-50549`, `CVE-2026-63093`, `CVE-2026-30615`, `CVE-2026-42856`, `CVE-2026-34742`, `CVE-2026-75130`, `CVE-2026-86063`) and two Context Rot papers (`arXiv:2606.09090`, `arXiv:2607.17937`): hardens pure-ASCII optional `assets/adapters/deny-guard/deny-guard.py` (with paired `ps-parse.ps1` aligned to `engine=0.67.0`) across Bash and PowerShell against execution-hijack env vars (`BASH_ENV`, `LD_PRELOAD`, `NODE_OPTIONS`, `GIT_SSH_COMMAND`, CWD `PATH`, etc.), `git worktree add` `.git`/external targets, external/dynamic symlink and junction creation (`ln -s`, `mklink`, `New-Item`), and workspace-local shadowed executables (`./git.exe`, `.\git.cmd`); extends content-free `vault_policy_drift.py` (`docs/policy-drift.md`) with workspace-root binary planting (`workspace_binary_planting`, `max_root_entries`), `.windsurf/mcp_config.json` drift, `mcp_wildcard_http_bind` (`0.0.0.0`/`::`), and `mcp_localhost_http_unauthenticated` (explicit HTTP/SSE/WebSocket loopback without auth); extends read-only `vault_instruction_hygiene.py` (`docs/instruction-hygiene.md`) to audit companion multi-host instruction files (`GEMINI.md`, `.github/copilot-instructions.md`, `.github/instructions/`, `.clinerules`, `.windsurfrules`, `.windsurf/rules/`; `companion_instructions_scanned`) and missing inline script paths (`stale_script_reference`); and adds zero-subprocess 40-char Git HEAD SHA pin verification (`verify-pins --plugins-manifest`, `status --plugins-manifest`) to `vault_install_state.py` (`docs/release-integrity.md`). Ships 14 commands, 1 Codex required skill, and 15 Antigravity CLI skills. The seven certificate-bound checker files remain byte-identical from v0.55.0 through v0.67.0. [Release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.67.0.md) · [Verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.67.0.md)

## v0.66.0 — Paired ablation attribution, cloned-anchor `BWT/FWT` sequential transfer, and evaluation aggregation integrity & scale-extrapolation probes

Builds on v0.65.0 by independently implementing three Python 3.10+ stdlib-only evaluation and integrity controls inspired by the published methodology of `SakanaAI/plastic-rnns` (TMLR, commit `bbd20a0c`) and `arXiv:2610.07907` / `SakanaAI/continuous-memory-machines` (commit `2bdb6a4d`), with zero upstream code copied (`docs/evaluation-integrity.md`): adds `audit_paired_ablation_attribution()` (`agentic-vault/ablation-attribution/v1`) to `scripts/eval_activation.py` and opt-in `--ablation-audit` to `scripts/evaluate_lesson_cue_effects.py` to enforce post-intervention zero assertions (`intervention_failed` exit `70`) and separate genuine attribution from `illusion_of_memory_use`; adds `evaluate_sequential_transfer()` (`--transfer-audit` / `--transfer-control` `bounded`, `wipe-all`, `budget-crowd`) to `scripts/evaluate_memory_lifecycle.py` for cross-process bilingual `FWT`/`BWT` scoring with byte-cloned anchor-state probe isolation (`anchor_unchanged`, `probe_side_effect_free`); and adds `scripts/eval_integrity.py` (15th script in `verify_doc_code_parity.py`) for strict multi-seed aggregation (`aggregate`: fail-closed `duplicate_seed`, `cherry_picked_endpoint` rejection of `peak`/`best`/`ema`, `full_precision` precedence, `sample_std: null` / `uncertainty_valid: false` for `n < 2`, and zero surrogate inference) and offline synthetic bilingual retrieval scale sweeps (`scale-sweep`). Ships 14 commands, 1 Codex required skill, and 15 Antigravity CLI skills; unchanged `deny-guard.py` and `ps-parse.ps1` stay at `engine=0.65.0`. The seven certificate-bound checker files remain byte-identical from v0.55.0 through v0.66.0. [Release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.66.0.md) · [Verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.66.0.md)

## v0.65.0 — GNU `env` grouped-flag & `-S` unwrapping, UTF-16/wide-text completeness decoding, non-clean incomplete hygiene scans, and isolated-TEMP zero-residue checks

Builds on v0.64.0 by selectively adapting four Python 3.10+ stdlib-only hardening and test-hygiene patterns inspired by `morluto/rea` (`MIT`, commit `8aae53b5`): adds `O(N)` GNU coreutils `env` parsing (`_split_env_string()`, `_unwrap_env_args()`, `_unwrap_env_command()`) to pure-ASCII `assets/adapters/deny-guard/deny-guard.py` (with paired `ps-parse.ps1` stamped `engine=0.65.0`) and content-free `vault_policy_drift.py` (`docs/policy-drift.md`, `vault_doctor --policy-drift`) to unwrap grouped short options (`-iu`/`-iC`/`-ivS`), argument-taking flags (`-a`/`--argv0`, `-u`/`--unset`, `-C`/`--chdir`, `-P`), `--`/`NAME=val`, and `-S`/`--split-string=` (`\_`, `\c`, `#`, `${NAME}` dynamic expansion) across direct, piped, nested-wrapper, and 9-host MCP configs (`mcp_env_split_opaque` on dynamic/malformed splits); adds `_decode_audit_text()` / `_decode_instruction_bytes()` across `vault_policy_drift.py` workspace execution surfaces (`.git/config`, `.gitmodules`, `.yarnrc.yml`, `.envrc`) and `vault_instruction_hygiene.py` (`docs/instruction-hygiene.md`) to decode valid UTF-16LE/BE BOM files while failing closed on UTF-32 BOM (`utf32_unsupported`), BOM-less wide text (`wide_text_without_bom`), and invalid UTF-8/UTF-16 (`completeness_ledger.complete = false`); enforces an epistemic non-clean invariant in `vault_instruction_hygiene.py` so cap-truncated or unreadable scans never return `status: "clean"` (emitting content-free `instruction_scan_incomplete` with `status: "findings"`); and adds opt-in `--check-residue` / `--fail-on-residue` (exit code `4` on leaked temp entries, default JSON schema unchanged) to `scripts/long_temp_suite.py`. Ships 14 commands, 1 Codex required skill, and 15 Antigravity CLI skills. The seven certificate-bound checker files remain byte-identical from v0.55.0 through v0.65.0. [Release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.65.0.md) · [Verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.65.0.md)

## v0.64.0 — ANSI & EchoLeak hidden-exfil sanitization, workspace Git/VS Code/DevContainer/Yarn execution audit, 6-vector `deny-guard` hardening, and agent/command hygiene with completeness ledgers

Builds on v0.63.0 with four Python 3.10+ stdlib-only security, workspace-execution drift, shell-guard, and instruction-hygiene improvements: expands shared `O(N)` `vault_hidden_text.py` (`hooks/session_start.py`, `vault_doctor.py`, `vault_recall.py`, `vault_retrieval.py`, `vault_handoff_fold.py`, `vault_instruction_hygiene.py`; `CVE-2025-58160`, `CVE-2025-32711`, `arXiv:2509.10540`) to strip ANSI CSI/SGR (including SGR-8 conceal spans)/OSC-8/OSC-0/DCS/ESC and non-whitespace C0 controls and neutralize EchoLeak inline/reference external Markdown images, external/zero-size HTML `<img>` tags, and `javascript:`/`data:`/`vbscript:` URIs without mutating notes on disk; extends content-free `vault_policy_drift.py` (`docs/policy-drift.md`, `vault_doctor --policy-drift`; `CVE-2026-26268`, `CVE-2025-48384`, `CVE-2025-6514`, `CVE-2025-59828`, `NVIDIA/SkillSpector` Apache-2.0) to audit `.cursor/rules/mcp.json`, `.vscode/mcp.json` (including explicit `mcp-remote` detection), `.vscode/tasks.json` (`runOn: folderOpen`), `.devcontainer/devcontainer.json` lifecycle commands, and live VCS/autoload surfaces (`.git/config`, `.gitmodules`, `.yarnrc.yml`, `.envrc`) alongside a deterministic `completeness_ledger`; hardens optional `assets/adapters/deny-guard/deny-guard.py` (with paired `ps-parse.ps1` stamped `engine=0.64.0`; `CVE-2025-64755`, `CVE-2026-26268`, `arXiv:2607.21642` CARE) to block `sed` `r/R/w/W` file scripts, Windows `cmd /c` caret `^` obfuscation, PowerShell `-EncodedCommand`, adjacent literal string-concatenation paths, `base64 -d | sh` decode pipes, and `git config`/`git -c` execution-hook mutations; and expands read-only `vault_instruction_hygiene.py` (`docs/instruction-hygiene.md`; `arXiv:2610.36108` Log-To-Leak, `NVIDIA/SkillSpector`) to scan `.claude/agents/*.md`, `.claude/commands/*.md`, and `.agents/` Markdown files for YAML frontmatter `hooks:`, unrestricted `allowed-tools`, ANSI/EchoLeak/URI risks, covert additive logging directives, and deterministic `completeness_ledger` reporting. Ships 14 commands, 1 Codex required skill, and 15 Antigravity CLI skills. The seven certificate-bound checker files remain byte-identical from v0.55.0 through v0.64.0. [Release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.64.0.md) · [Verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.64.0.md)

## v0.63.0 — ParseGap shell hardening, 3-host & companion config/MCP drift audit, expanded O(N) hidden-text sanitization, and handoff summary policy guard

Builds on v0.62.0 with four Python stdlib-only security, multi-host drift, hidden-text, and handoff-compaction improvements: hardens `assets/adapters/deny-guard/deny-guard.py` (with paired `ps-parse.ps1` stamped `engine=0.63.0`; `arXiv:2611.29546` ParseGap) against Bash ANSI-C `$'...'` quoting, POSIX backslash-newline line continuations, nested `$(...)`/backticks, and targeted obfuscated wildcard/brace globs without false positives on generic globs (`*`, `**`, `*.md`); extends content-free `vault_policy_drift.py` (`docs/policy-drift.md`, `vault_doctor --policy-drift`; `CVE-2025-61260`, `CVE-2025-54135`, `CVE-2025-53773`, `arXiv:2611.02611`, `arXiv:2611.06585`) with a pure-stdlib Python 3.10+ TOML parser to audit `.codex/config.toml`, `.gemini/settings.json`, `.agents/mcp_config.json`, `.cursor/mcp.json`, and `.vscode/settings.json` while keeping v0.60.0–v0.62.0 baselines compatible; expands `O(N)` `vault_hidden_text.py` (`paulgb/emoji-encoder` MIT, `arXiv:2611.11571`) to strip BMP Variation Selectors `U+FE00`–`U+FE0E` (preserving `U+FE0F`/`U+200D`/`U+200B`/`U+2060`), `<noscript>`, extended CSS hiding tricks (`color: transparent`/`rgba(...,0)`, `clip`, `clip-path`, `transform: scale(0)`, offscreen `text-indent`, `overflow: hidden` + zero size), and hidden YAML frontmatter `#` comments; and adds hidden-markup rejection, ungrounded summary policy-directive auditing (`--reject-ungrounded-summary-policy`; `arXiv:2611.06545`, `arXiv:2611.03223`), and opt-in crash-safe JSONL audit logging via `vault_append_io.py` (`--audit-log`) to `vault_handoff_fold.py` plus non-breaking `lifecycle_status` metadata on retired default `vault_recall.py` matches. Ships 14 commands, 1 Codex required skill, and 15 Antigravity CLI skills. The seven certificate-bound checker files remain byte-identical from v0.55.0 through v0.63.0. [Release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.63.0.md) · [Verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.63.0.md)

## v0.62.0 — Crash-safe append-only log tail recovery, structured adversarial security audit protocol, and mechanical bidirectional doc-vs-code parity gate

Builds on v0.61.0 by adapting three zero-dependency engineering, crash-durability, and security-audit patterns from `shirudo-dev/shirudo` (`BSD-2-Clause`, commit `dbdb125e`): adds `skills/agentic-vault/scripts/vault_append_io.py` (`docs/append-io.md`; rejecting embedded newlines/CR/NUL, refusing symlinks/reparse points/hardlinks/UNC paths, scanning backward with `last_line_end()` to truncate crash-truncated trailing partial lines, fsyncing, and rolling back via `ftruncate` on write/fsync errors); adds the structured adversarial security audit protocol (`docs/security-audit-protocol.md`; five-element finding contract, mandatory self-refutation, global sibling-path variant hunting, bidirectional claims-vs-code verification, and pairwise-disjoint three-state coverage matrix); and adds `scripts/verify_doc_code_parity.py` to CI (verifying bidirectional CLI `--flag` parity across core tools, `SECURITY.md` claims-vs-code/test parity, and fail-closed `agentic-vault/security-audit-report/v1` validation). Ships 14 commands, 1 Codex required skill, and 15 Antigravity CLI skills. The seven certificate-bound checker files remain byte-identical from v0.55.0 through v0.62.0. [Release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.62.0.md) · [Verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.62.0.md)

## v0.61.0 — CVE settings & `.mcp.json` drift audit, recall hidden-text sanitization parity, instruction/skill hygiene audit, and anytime-valid e-values

Builds on v0.60.0 with four Python stdlib-only security, recall-sanitization parity, instruction/skill hygiene, and sequential evaluation improvements: extends content-free `vault_policy_drift.py` (`docs/policy-drift.md`, `vault_doctor --policy-drift`; `CVE-2025-59536`, `CVE-2026-21852`, `CVE-2025-54136`, `Perufitlife/dotclaude-security` MIT) to audit dangerous `.claude/settings*.json` env/helper/permission keys and `.mcp.json` SHA-256 drift and static risks (keeping v0.60.0 baselines compatible); unifies linear-time `_strip_invisible_smuggling()` / `_strip_hidden_markup()` in `skills/agentic-vault/scripts/vault_hidden_text.py` and applies line-preserving sanitization to `vault_recall.py` and `vault_retrieval.py` (`--raw-snippets` opt-out control; `arXiv:2610.13227`, `arXiv:2603.12277`, `arXiv:2507.06185`); adds opt-in read-only `skills/agentic-vault/scripts/vault_instruction_hygiene.py` (`docs/instruction-hygiene.md`, `vault_doctor --instruction-hygiene`; `arXiv:2606.15828`, `arXiv:2604.03081`, `cisco-ai-defense/skill-scanner` Apache-2.0) to inspect coexisting `AGENTS.md` and `CLAUDE.md`, context bloat, broken blind path references, hidden instruction markup, and workspace `SKILL.md` DDIPE patterns; and adds `jeffreys_beta_e_value()` and `sequential_e_process()` to `scripts/eval_stats.py` (`doi:10.1093/jrsssb/qkae011`, `doi:10.1214/23-sts894`, `doi:10.1214/20-aos1991`). Ships 14 commands, 1 Codex required skill, and 15 Antigravity CLI skills. The seven certificate-bound checker files remain byte-identical from v0.55.0 through v0.61.0. [Release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.61.0.md) · [Verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.61.0.md)

## v0.60.0 — Obsidian & SVG hidden-comment sanitization, read-only operator deny-rule & hook hash drift audit, and non-breaking retired-note lifecycle propagation

Builds on v0.59.0 with three Python stdlib-only security, policy-integrity, and lifecycle-propagation improvements: extends linear-time `_strip_hidden_markup()` in `hooks/session_start.py` and `skills/agentic-vault/scripts/vault_doctor.py` (`arXiv:2602.10498`) to strip Obsidian `%% ... %%` comments, zero-dimension `<svg>`, and `<svg>`-scoped `<desc>`/`<title>`/`<metadata>` in the injected buffer only (preserving fenced code, inline code spans, single `%`, and plain prose); adds the opt-in read-only content-free operator `permissions.deny` monotonicity and hook script SHA-256 drift auditor (`skills/agentic-vault/scripts/vault_policy_drift.py`, `docs/policy-drift.md`, `vault_doctor --policy-drift`; grounded in `arXiv:2611.32195` and `arXiv:2611.01976`); and propagates `v0.59.0` `status: withdrawn` and `superseded` metadata non-breakingly into `vault_retrieval.py` (`lifecycle_status` annotations, `--as-of` exclusion, opt-in `--exclude-withdrawn` and `--exclude-superseded`; grounded in `arXiv:2605.14478` and `ccf/agentcairn`) and `vault_healthcheck.py` (opt-in `--exclude-retired` and `exclude_retired_from_active_checks`). Ships 14 commands, 1 Codex required skill, and 15 Antigravity CLI skills. The seven certificate-bound checker files remain byte-identical from v0.55.0 through v0.60.0. [Release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.60.0.md) · [Verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.60.0.md)

## v0.59.0 — Note withdrawal & supersession lifecycle audit, exact verification-bundle tree membership with zero-count negative evidence, and coverage spec/review separation

Selectively adapts three Python stdlib-only artifact-governance and verification patterns from `openai/math` (`3344da59`, Apache-2.0): adds the opt-in read-only note withdrawal & supersession lifecycle auditor (`skills/agentic-vault/scripts/vault_lifecycle.py`, `docs/note-lifecycle.md`; validating `withdrawn_reason`, pinned 40/64-hex `withdrawn_revision`, `superseded_by` targets and cycles, `proof_or_evidence_only` scope, active stale-citation warnings, and bounded transitive cascade dependents without echoing note prose; also adding `withdrawn` and `superseded` to default `vault_healthcheck.py` `enums.status`), adds opt-in `review_status` (`unchecked` default vs `independent_reviewed`), `automation_methods`, pinned immutable `spec_files` vs disjoint `solution_files` separation, and explicit `permitted_gaps` allowlists to `vault_coverage.py`, and adds `check_exact_tree_membership()` (fail-closed on missing/extra files, directories, and symlinks plus required zero-count negative-evidence files) and `--require-independent-review` to `scripts/verify_release_claims.py`. Ships 14 commands, 1 Codex required skill, and 15 Antigravity CLI skills. The seven certificate-bound checker files remain byte-identical from v0.55.0 through v0.59.0. [Release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.59.0.md) · [Verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.59.0.md)

## v0.58.0 — Hidden markup injection sanitization, Holm & PPI++ evaluation statistics, deterministic refusal recovery guidance, and `/aside-repl` & Jarvis Telegram removal

Builds on v0.57.0 with the PR #25 (`/aside-repl`) and PR #26 (Jarvis Telegram) removals plus three Python stdlib-only hardening, statistical, and recovery improvements: adds linear-time `_strip_hidden_markup()` to `hooks/session_start.py` and `skills/agentic-vault/scripts/vault_doctor.py` (`arXiv:2611.28763`) to strip non-rendered HTML comments, hidden Markdown link-reference comments, and invisible HTML tags in the injected buffer only (never mutating vault files; preserving fenced code, inline code spans, normal URLs, and trailing/standalone single-token anchors) before redaction and fake-header neutralization; adds `holm_bonferroni_adjust()` (`doi:10.2307/4615733`) and `ppi_pp_mean_ci()` (`doi:10.1126/science.adi6000`, `arXiv:2311.01453`, `arXiv:2601.18777`) to `scripts/eval_stats.py`; and adds deterministic recovery guidance (`Next legal steps:` in pure ASCII to `assets/adapters/deny-guard/deny-guard.py` with matching `engine=0.58.0` on `ps-parse.ps1`, and content-free `next_legal_steps` lists to `vault_task_contracts.py`; SkillCFI `arXiv:2611.24185`). Ships 14 commands, 1 Codex required skill, and 15 Antigravity CLI skills. The seven certificate-bound checker files remain byte-identical from v0.55.0 through v0.58.0. [Release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.58.0.md) · [Verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.58.0.md)

## v0.57.0 — Paired bootstrap & cross-fitting statistics, recall leakage & layout-invariance hygiene, result table sync, opt-in decision-API reranking, and webapp-principles removal

Selectively adapts five Python stdlib-only patterns from `ai3inc/opentoolsearch` (`v0.2.1`, Apache-2.0): adds `paired_bootstrap_ci()` (flat and `(language, scenario)` stratified macro 95% CIs) and deterministic SHA-256 `cross_fit_two_fold()` to `scripts/eval_stats.py` (wired via opt-in `--bootstrap-ci` in `scripts/evaluate_recall.py`), adds cross-split near-duplicate query leakage auditing and isolated Markdown layout-invariance probing (`scripts/eval_recall_hygiene.py`, opt-in `--check-split-leakage` and `--layout-invariance` in `scripts/evaluate_recall.py`), adds fail-closed JSON-to-Markdown table synchronization (`scripts/sync_result_tables.py`), adds multi-turn query framing guidance to `commands/vault-recall.md`, and adds opt-in single-choice Stage-2 candidate reranking via TypeSafe Jev or BizRouter with optional z-score fusion and `external_candidates` sidecar output (`scripts/rerank_candidates.py`). Also removes the embedded `webapp-principles` skill and guide (now maintained separately in `Technoetic/webapp6`), bringing Codex required skills from 2 to 1 (`agentic-vault:agentic-vault`) and Antigravity CLI skills from 17 to 16. The seven certificate-bound checker files remain byte-identical from v0.55.0 through v0.57.0. [Release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.57.0.md) · [Verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.57.0.md)

## v0.56.0 — Pre-registered evaluation plans with dual-verdict amendments, install-state self-digest & coverage matrix, and silent no-op activation audits

Selectively adapts three Python stdlib-only patterns from `ai3inc/foldboost` (`v0.3.0`, Apache-2.0): adds `scripts/verify_eval_plan.py` (`frozen_core_sha256` + `plan_sha256`, mandatory `claim_limit`, dual-verdict `original_verdict` beside `amended_verdict` for post-hoc amendments, `--strict-original`), adds self-verifying `manifest_sha256` digests and structured `near_misses` drift diagnostics to `vault_install_state.py` (with `unsealed_legacy` backward compatibility) plus the read-only host/OS/adapter capability coverage matrix (`vault_coverage_matrix.py`, `vault_doctor --coverage`), and adds treatment activation / control zero-leakage silent no-op audits (`scripts/eval_activation.py`, exit `70`, opt-in `--check-activation` in `evaluate_retrieval_backends.py` and `evaluate_tool_matrix.py`). The seven certificate-bound checker files remain byte-identical from v0.55.0 through v0.56.0. [Release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.56.0.md) · [Verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.56.0.md)

## v0.55.0 — Verification-date staleness, alias-collision lint, URL-query egress guard, cloud-sync awareness and capability summary

Selectively adapts six Python stdlib-only patterns from `seulee26/stock-team-harness` (`v2.4.0`, MIT): adds `checked-at-stale` (`checked_at_stale_days`, `checked_at_annual_rollover`) and `review-by-passed` verification-date warnings plus deterministic `alias-collision` lint in `vault_lint_extensions.py`, adds URL query-parameter credential/signature inspection (`egress-url-secret`) in `vault_egress.py`, adds read-only cloud-sync destination awareness and first-run capability summaries (`vault_cloud_sync.py`, `vault_doctor --cloud-sync` and `--summary`, plus non-blocking `stderr` advisories in `backup_vault.py` and `vault_okf.py`), adds optional ADR invalidation triggers to `assets/templates/decisions.md`, and adds unexplained conclusion-reversal guidance to `commands/vault-lint.md`. Because `vault_lint_extensions.py` and `vault_egress.py` change, `checker_sha256` transitions cleanly from `09642e7aa77d0b812f5afa646b491fe2d79d44104e399bea4a3001a6f2f1279d` to `3754f606efe8d48c55d5a835bf78552dc9deb6379673d883c5cb9eb56010e79d` with zero false positives on the unchanged harmless corpus (see migration section below). Codex hooks, skill discovery and default behavior are otherwise unchanged. [Release scope](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.55.0.md) · [Verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.55.0.md)

## v0.54.1 — Expanded invisible Unicode hardening, UTF-8 BOM cleanup & guard, POSIX backup directory fsync and CI actionlint

Builds on v0.54.0 with four Python stdlib-only security, durability, and hygiene fixes: expands invisible Unicode stripping in `SessionStart`, `vault_doctor`, and `tests/test_repo_hygiene.py` with seven `Default_Ignorable` code points (`U+00AD`, `U+034F`, `U+061C`, `U+200E`, `U+200F`, `U+3164`, `U+FFA0`), strips five tracked leading UTF-8 BOM files and adds a CI leading-BOM guard, adds POSIX parent-directory `fsync` (`_sync_dir`) to `backup_vault.py` snapshot publish and restore, and adds SHA-256-verified advisory `rhysd/actionlint` (`v1.7.12`, MIT) to CI alongside repository Dependabot security updates. Codex hooks, skill discovery and default behavior are otherwise unchanged, and the seven certificate-bound checker files remain unchanged from v0.46.0 through v0.54.1. [Release scope](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.54.1.md) · [Verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.54.1.md)

## v0.54.0 — Invisible Unicode defense, hook-wiring & install-state diagnostics, static CI hygiene and release claim verification

Implements four Python stdlib-only improvements inspired by `affaan-m/ECC` (`v2.2.3`, MIT) and `connectome-cognition-benchmark` (`v1.1.0`, `doi:10.5281/zenodo.24361690`, MIT): strips invisible Unicode smuggling and bidi controls in `SessionStart` and `vault_doctor` before redaction/header defusing, adds opt-in read-only no-leak hook-wiring target auditing (`vault_hook_wiring.py` / `vault_doctor --hook-wiring`), adds deterministic install-state tracking and ownership-guarded dry-run/apply uninstall (`vault_install_state.py` / `vault_doctor --install-state`), adds repository-wide static CI hygiene/portability/workflow security tests, and adds a provenance-bound release claim verifier (`scripts/verify_release_claims.py`). Codex hooks, skill discovery and default behavior are otherwise unchanged, and the seven certificate-bound checker files remain unchanged from v0.46.0 through v0.54.0. [Release scope](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.54.0.md) · [Verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.54.0.md)

## v0.53.2 — External-review fixes, parallel CI runner, documentation sync and race fixes

Supersedes the unpublished `v0.53.1` candidate tag (disabling automatic git maintenance/GC in `test_vault_capacity` fixtures and retrying vanishing zero-link regular guard entries during concurrent POSIX unlinks in `vault_state._guard`) and publishes for the first time all seven findings from the external v0.53.0 evaluation: documents the opt-in BizRouter Decisions egress path (`bizrouter_client.py`) and fixes the `0.52.1` version reference in `SECURITY.md`, updates stale Antigravity `Stop` dedup text in `docs/antigravity.md`, applies `SessionStart` credential redaction inside `vault_doctor` injection estimates, adds `--help` and `--dir` CLI parsing to `scripts/first_handoff.py`, neutralizes personal example paths in `jarvis_bridge.py`, uses Windows extended-length paths in Hypothesis lifecycle receipt checks so 150-character TEMP runs succeed, and adds `scripts/run_unittest_parallel.py --workers 4` (Python stdlib only) to CI so `windows-latest` jobs finish well below the 60-minute cap. Codex hooks, skill discovery and default behavior are otherwise unchanged, and the seven certificate-bound checker files remain unchanged from v0.46.0 through v0.53.2. [Release scope](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.53.2.md) · [Verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.53.2.md)

## v0.53.0 — Order-sensitive recall and first handoff

An explicit order cue in a Korean query can break a tie between notes describing opposite sequences. The source checkout includes a first-handoff tutorial and a paired resumption experiment with an independent artifact grader. Use `prepare` and `score` in the experiment to assess results from a human or agent. Its default demo uses scripted workers. [Recall examples](ko-order-recall.md) · [First-handoff tutorial](first-handoff.md) · [Resumption experiment](handoff-resume.md) · [Release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.53.0.md) · [Verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.53.0.md)

## v0.52.1 — same-number report, defused header lines and kept Jev answers on escalation

v0.52.1 supersedes the unpublished v0.52.0 candidate and publishes its changes for the first time. The candidate's independent release review found that the long Windows TEMP path run its contract required had really used the default TEMP folder (with `LongPathsEnabled` 0, Python's `tempfile` cannot use a TEMP folder beyond the plain path limit and skips it without an error). v0.52.1 makes the three repository tools and the test fixtures use the Windows extended-length path form where a path, with the length reserved for what a run creates or reads below it, reaches the 240-character switch below the 260-character plain path limit, moves one runtime module that had been left out of the long-path helper (`vault_lesson_metrics.py`) to it, fixes four evaluation scripts the same way, and adds `scripts/long_temp_suite.py` to repeat that run; the release note describes the differences below the switch. The section 14d report, the defused header lines, the kept Jev answer and the BizRouter model narrowing described in the v0.52.0 section below are unchanged, and Codex receives the same hook output. The seven certificate-bound checker files are unchanged from v0.46.0 through v0.52.1. See [release scope](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.52.1.md) and [verification](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.52.1.md).

## v0.52.0 — same-number report, defused header lines and kept Jev answers on escalation

The v0.52.0 candidate, which was not published (see v0.52.1 above), adds a report-only health-check section 14d that lists level-2 headings repeating one `ADR-<n>` or `M-<n>` number within a note (keep both committed headings and name the title in references; renumber an uncommitted one), prefixes note lines that start with one of the `SessionStart` hook's own section headers with `[note line, not a hook header] ` (Codex receives the same hook output), and makes `jev_ask.py --escalate-bizrouter` keep the original Jev answer as `primary` with an `agreement` flag, `escalation.disagreed_ids` and, when the two answers differ, a `provider_disagreement` review reason. The BizRouter path (`--provider bizrouter`) now accepts only `google/gemini-decision-1`; TypeSafe `Jev` models are reached only through the direct TypeSafe API. The repository gained a `v*` tag ruleset and private vulnerability reporting. The seven certificate-bound checker files are unchanged from v0.46.0 through v0.52.0. See [release scope](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.52.0.md) and [verification](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.52.0.md).

## v0.51.0 — independent-evaluation fixes and opt-in BizRouter Decisions adapter

Release v0.51.0 fixes Windows runtime and backup paths beyond `MAX_PATH` (classifying OS path-length failures as `path_too_long` instead of `unsafe_lock` or `unsafe_or_invalid_input`), redacts credential lines and PEM private-key blocks across `SessionStart` outputs, deduplicates Antigravity `Stop` checkpoints when `executionNum` is `0` or omitted, exempts `rules_dir` files from orphan/unindexed counts and registers `lessons.md` in the template index so fresh `/vault-init` vaults pass healthcheck with zero management issues, moves `test_rules_inheritance.py` out of engine scripts to `scripts/manual_rules_inheritance_probe.py`, repairs the English README overview and stale `0.48.0` version references, and adds an opt-in BizRouter Decisions adapter (`--provider bizrouter` with `google/gemini-decision-1` via `BIZROUTER_API_KEY`, plus `--escalate-bizrouter` low-confidence escalation on `jev_ask.py`; TypeSafe `Jev` remains the unchanged default). The seven certificate-bound checker files are unchanged from v0.46.0 through v0.51.0. See [release scope](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.51.0.md) and [verification](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.51.0.md).

## v0.50.0 — superseded pull-request CI runs and linked-worktree HEADs

The health check gains an opt-in, read-only `--worktree-heads` flag that lists registered linked worktrees whose
detached HEAD no local branch or tag contains, and the [concurrent commits guide](concurrent-commits.md) adds how to land
linked-worktree work on master. The repository CI now cancels a pull request's older run when a newer commit arrives
on it; the installed plugin does not change. The seven certificate-bound checker files are unchanged from v0.49.0.
See [release scope](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.50.0.md) and [verification](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.50.0.md).

## v0.49.0 — source-aware task workflows

Opt-in helpers add source-aware task contracts, staged evaluation over existing evidence, and bounded cycle observation.
They run no commands or models and grant no authority. See [task contracts](task-contracts.md),
[staged evaluation](staged-evaluation.md), [cycle observation](improvement-cycles.md),
[release scope](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.49.0.md) and [verification](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.49.0.md).

## v0.48.0 — Antigravity CLI package

v0.48.0 adds a generated package for Antigravity CLI in `antigravity/` ([guide](antigravity.md)). The
repository root stays the Claude Code and Codex plugin: `.codex-plugin/plugin.json` keeps its layout and
the Codex hook definitions are unchanged. On the Codex side the shared skill and the vault `AGENTS.md`
stub also name Antigravity CLI, `upgrade` writes the new lines when it regenerates a generated
`AGENTS.md`, and `lint` passes the vault root with `--vault`. The seven certificate-bound checker files
are unchanged from v0.46.0 and v0.47.0. No Codex session and no agy conversation was run for this
release. See [scope](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.48.0.md) and [verification](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.48.0.md).

## v0.47.0 — guide-comparison fixes and the aside-repl procedure command

v0.47.0 takes up eleven items: eight from a review that compared the plugin with a vendor prompting
guide, one request handled in the same review (the `/aside-repl` procedure command) and two carried
over from the v0.46.0 release. In that release, `init` and `upgrade` offered the optional procedure when
the Aside clause was present. Codex read the file when the clause pointed to it. The shared
session-end, process-inbox and lesson-delta changes applied as in Claude Code. The seven certificate-bound
checker files are unchanged from v0.46.0, and the native Codex check byte-compares 130 installed
resources. No Codex session ran the procedure for this release. See [scope](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.47.0.md) and
[verification](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.47.0.md).

## v0.46.0 — deny-zone normalization and check gap fixes

v0.46.0 fixes seven defects that an outside review of v0.45.1 found. Deny zones compare
folder names by Unicode canonical caseless matching, so NFC and NFD spellings are one zone;
the front-matter check finds unquoted wiki links that YAML reads as nested lists; unknown
configuration keys, non-`.md` `hot_note`/`handoff_note` values and a `--vault` that is not a
folder are reported; the template anchor is no longer a contract violation; and the butler
shows its check mark only for a complete clean check. Some default results change, and vault
copies keep the old behaviour until `upgrade`. See [scope](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.46.0.md) and
[verification](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.46.0.md).

## v0.55.0 source and certificate migration

v0.55.0 changes two of the seven certificate-bound checker files, `vault_lint_extensions.py` and
`vault_egress.py`, adding `checked-at-stale` / `review-by-passed` verification-date warnings,
deterministic `alias-collision` lint, and `egress-url-secret` URL query-parameter inspection.
The measured `checker_sha256` changes from
`09642e7aa77d0b812f5afa646b491fe2d79d44104e399bea4a3001a6f2f1279d` (v0.46.0 to v0.54.1) to
`3754f606efe8d48c55d5a835bf78552dc9deb6379673d883c5cb9eb56010e79d`. The harmless corpus
`38efaabde0ce1e1df4008276db9761ba1b88eff35ddd91cb8d4fc4899023d04a` is unchanged.
A vault that promotes warnings to `fatal` stops under the new engine until it follows the
coordination below: the health check exits 1, SessionStart injects nothing, the staged gate
refuses commits, and doctor and recall report `invalid_config`. Vaults without promotion
are unaffected. While engine versions are mixed no single certificate fits every copy, so
keep promotion off until every copy runs the same bytes.

Before switching to or from these source bytes, return promoted levels to `warning`;
align every engine copy that checks the vault (Claude Code, Codex, and the git vault's
`00-meta/scripts/`) to the same bytes; run `vault_warning_policy.py --certificate` on
that installation (including its harmless replay), then promote again.
Returning to v0.54.1, or to any release from v0.46.0 to v0.54.1, needs the same coordination.
See the [release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.55.0.md#하위호환업그레이드) and the
[verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.55.0.md). No installed plugin or vault
engine copy is updated by release preparation.

## v0.46.0 source and certificate migration

v0.46.0 changes two of the seven certificate-bound checker files, `vault_paths.py` and
`vault_lint_extensions.py`, because deny zones now compare folder names by Unicode
canonical caseless matching. The measured `checker_sha256` changes from
`be02b141ffed91cbe34f8cb2317a790c60075740bfe5d8dc435ef202f113174f` (v0.34.0 to v0.45.1) to
`09642e7aa77d0b812f5afa646b491fe2d79d44104e399bea4a3001a6f2f1279d`. The harmless corpus
`38efaabde0ce1e1df4008276db9761ba1b88eff35ddd91cb8d4fc4899023d04a` is unchanged.
A vault that promotes warnings to `fatal` stops under the new engine until it follows the
coordination below: the health check exits 1, SessionStart injects nothing, the staged gate
refuses commits, and doctor and recall report `invalid_config`. Vaults without promotion
are unaffected. While engine versions are mixed no single certificate fits every copy, so
keep promotion off until every copy runs the same bytes.

Before switching to or from these source bytes, return promoted levels to `warning`;
align every engine copy that checks the vault (Claude Code, Codex, and the git vault's
`00-meta/scripts/`) to the same bytes; run `vault_warning_policy.py --certificate` on
that installation (including its harmless replay), then promote again.
Returning to v0.45.1, or to any release from v0.34.0 to v0.45.1, needs the same coordination.
See the [release note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.46.0.md#하위호환업그레이드) and the
[verification contract](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.46.0.md). No installed plugin or vault
engine copy is updated by release preparation.

## v0.45.1 — canonical owned test roots

v0.45.1 supersedes the unpublished v0.45.0 macOS CI candidate. Only test-owned
temporary roots are canonicalized; runtime linked-parent rejection is retained.
The authored evidence and lesson tools below are unchanged. See
[scope](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.45.1.md) and [verification](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.45.1.md).

## v0.45.0 — authored recall evidence and lesson observations

An optional [assessor](recall-support.md) observes exact declared evidence in
actually emitted, attributed recall blocks. A [synthetic stress evaluation](recall-support-evaluation.md)
runs real recall against original distractor, multi-record, truncation and 512 KiB
boundary cases. A [lesson observation scorer](lesson-cue-effects.md) compares
explicit paired trial records without executing a host or model. Scripted demos,
caller-reported actual-host observations, missing measurements and confounds remain
separate. These are scoped observations, not semantic truth, authentic execution,
causal efficacy or permission. Default recall, hooks and configuration stay unchanged.
See [release scope](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.45.0.md) and [verification](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.45.0.md).

## v0.44.0 - authored record probes and configured revocation at egress

[Relation preservation](relation-preservation.md) optionally compares a uniquely anchored
source line or paragraph with its candidate record. This is literal record preservation,
not semantic truth or permission to edit. Omitted probes keep the existing checks.
[Configured revocation](revocation-egress.md) now filters full raw source text for Jev
file-grounded judgments before normalization or truncation. The host rechecks the same
policy and source around dispatch. Already-sent data and undeclared copies are outside this check.
v0.72.0 removed these judgment calls.

Generated tests extend the existing development-only Hypothesis dependency. Their sink
is simulated and their inputs are synthetic; no persistent outbox or actual-model
defense result is claimed. Conversation-budget research remains exploratory. Current
install refs target v0.48.0; publication does not update active installations or company
vaults. See [scope](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.44.0.md) and [verification](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.44.0.md).

Earlier version sections below are historical; use the current installation commands.

## v0.43.0 - large-vault operations, shared worktrees and verifier fidelity

[Recall scope](recall-scope.md) adds optional read settings and three result
diagnostics. [`doctor --capacity`](capacity.md) and
[`doctor --plugin-scope`](reliability.md#double-injection-broken-output-and-plugin-scope-optional)
are read-only reports; only `--plugin-scope-host` runs the `claude` program. These
checks read Claude Code settings and need no Codex change. [Handoff folding](handoff-fold.md)
and [`vault_commit.py`](concurrent-commits.md) are write tools that run only when
called. [Lesson recurrence](lesson-recurrence.md) is read-only, and the
[lesson cue hook](../assets/adapters/lesson-cues/guide.md) is Claude Code only.
[Linked worktree handling](hardening.md#linked-worktree-copies-and-deny-zones) applies
to walks in both hosts; its deny guard part is Claude Code only. Synthetic numbers in
[verifier fidelity](verifier-fidelity.md) are not evidence of real-world safety. Current
install refs target v0.43.0; publication does not update live installations or company
vaults. See [scope](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.43.0.md) and [verification](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.43.0.md).

## v0.42.0 - optional recovery, review planning and generated-memory experiments

[Recoverable edit bundles](recoverable-bundles.md) check explicit preview digests
and resume forward after interrupted writes; they do not provide multi-file atomic
visibility. [Review planning](review-planning.md) propagates direct impact through
an explicitly declared graph without editing notes or authenticating truth.
The checkout-only [generated-memory lifecycle](generated-memory-lifecycle.md)
persists authored checksum memories and reopens them in fresh workers. Scripted
and mock-HTTP controls do not measure actual-model performance. Defaults remain
offline; real local inference requires an explicit model, loopback endpoint and
network opt-in. Current install refs target v0.42.0; publication does not update
live installations or company vaults. See [scope](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.42.0.md) and
[verification](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.42.0.md). Earlier sections retain their history.

## v0.41.0 - optional source-bound ontology contracts

The [ontology contracts guide](ontology-contracts.md) covers an explicit JSON
sidecar for types, entities, relations, typed links and metric definitions bound
to exact Markdown source spans. The read-only CLI captures/checks registries,
finds reviewed exact terms, and preflights definition closure and literal/date
slots in a host-authored structured plan. Ambiguity, unreviewed dependencies,
missing slots and stale or blocked sources withhold usable context.
`ready_for_evidence` establishes neither available answer data, answer truth nor
permission to execute a query. No NLP extraction, model/network/database call,
MCP server, default hook/config change, active-installation update or company-vault
conversion is added. No new model-performance observation is claimed. Current
install refs target v0.41.0. See [release scope](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.41.0.md) and
[pending final gates](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.41.0.md). Earlier sections retain their history.

## v0.40.1 - canonical temporary test setup

This patch supersedes the unpublished v0.40.0 candidate after macOS CI exposed
temporary-directory alias paths in positive test setup. Canonicalizing those
test paths preserves production evaluator behavior and strict symlink rejection.
The v0.40.0 tag and failed CI remain history. Routing controls still measure the
grader, not actual host/model routing; there is no live Codex adapter or automatic
installation update. Its preparation install refs targeted v0.40.1. See
[release scope](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.40.1.md) and [pending gates](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.40.1.md).

## v0.40.0 - optional routing evaluation

Historical preparation for the unpublished candidate, superseded by v0.40.1.

The checkout-only [routing evaluator](skill-routing-evaluation.md) grades supplied
ordered observations and compares compatible trusted grader outputs. Its 32 KR/EN
synthetic cases are grader controls, not actual-model routing measurements. There
is no live Codex observation adapter, installation update or default hook/config
change. Explicit owned-root catalog collection uses a strict frontmatter subset;
overlap analysis is advisory. Its unpublished candidate refs targeted v0.40.0. See
[release scope](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.40.0.md) and [pending gates](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.40.0.md).
Earlier version sections retain their historical scope.

## v0.39.3 - align the existing CI policy expectation

This patch supersedes the unpublished v0.39.2 candidate after Ubuntu Python 3.14
CI rejected the mismatch between the workflow's approved 45-minute unit-job cap
and the supply-chain test's stale 35-minute expectation. The existing test now
requires exactly 45; the strict finite-cap assertion and other 10-minute caps
remain. Workflow, evaluator runtime, timeout tests, guides and installed-resource
requirements remain unchanged from v0.39.2. No model-performance result is added.

All three candidate tags and failed CI records are preserved; the last published
release remains v0.38.1 until new publication. Its preparation install refs targeted v0.39.3.
See [release scope](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.39.3.md) and [verification gates](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.39.3.md).
Publication and active installation updates remain separate. Older sections are historical.

## v0.39.2 - clock-independent stop contracts

Historical preparation for the unpublished v0.39.2 candidate, superseded by v0.39.3.

This test-only patch supersedes the unpublished v0.39.0 and v0.39.1 candidates.
Tiny-clock HTTP timeout fixtures now use deterministic bounded-call stop contracts
for stage and Korean evaluation: exactly one attempt, no later calls, both valid
error codes and no successful abstention. Normal-budget real HTTP contract tests
remain; attempt counts do not prove server acceptance or actual model inference.
Runtime scripts, limits, failure accounting, dependencies and installed resources
are unchanged. The CI unit-job cap rises to 45 minutes for the measured suite and
smoke steps; no tests are omitted. No new model-performance result is added.

Candidate tags and failed CI records are retained, alongside the last published
v0.38.1 history. Candidate installation refs targeted v0.39.2. See
[release scope](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.39.2.md) and [verification gates](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.39.2.md).
Publication and active installation updates remain separate. The following
version sections are historical.

## v0.39.1 - portable timeout assertions

Historical preparation for the unpublished v0.39.1 candidate, superseded by v0.39.2.

This test-only patch supersedes the unpublished v0.39.0 candidate. macOS Python
3.10 CI observed `transport_error` from a native socket timeout, while the test
required only the outer queue's `request_timeout`. Both outcomes already stop
later requests. Accepting either valid transport outcome and adding deterministic
coverage of each leaves runtime behavior, limits and error accounting unchanged.

The original stage/Korean tools below remain available; no new model-performance
measurement, dependency or installed-resource requirement is added. The seven
certificate-bound files and committed LF harmless corpus remain unchanged when
installed bytes match. Keep the failed candidate tag and CI records. The
candidate installation refs targeted v0.39.1. See [release scope](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.39.1.md) and
[verification gates](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.39.1.md); publication and active installation
updates remain separate operations. The following version sections are historical.

## v0.39.0 - optional stage and Korean observation tools

Historical preparation for the unpublished v0.39.0 candidate, superseded by v0.39.1.

The checkout-only [stage evaluator](memory-stage-evaluation.md) compares writing,
management and retrieval interventions on original ASCII/Korean synthetic memory.
Actual stored or retrieved context changes, while clean-task preservation,
poison exposure, bad-plan adoption and incomplete observations remain separate.
The [Korean observation evaluator](model-korean-memory.md) obtains fresh responses
for both retrieval arms and supports strict source-bound replay. Identical prompts
do not establish annotation efficacy; receipt hashes do not authenticate inference.

Defaults are offline scripted controls. Actual inference needs an explicit model,
literal-loopback endpoint and network opt-in. These are not official Inspect SDK
or NoMIRACL benchmark integrations, and no external dataset is copied. Controls
and HTTP contract services are not actual-model performance evidence. Existing
installed defaults and previous evaluator contracts remain unchanged.

The seven certificate-bound checker files and committed LF harmless corpus remain
unchanged from v0.38.1 when installed bound bytes match. Older changed-byte
transitions retain warning reset, engine alignment, certificate regeneration with
harmless replay and re-promotion. Publication does not update an active installation
or a company vault. See [release scope](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.39.0.md) and
[verification gates](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.39.0.md). The following version sections are historical.

## v0.38.1 - portable timing test

This patch supersedes the unpublished [v0.38.0 candidate](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.38.0.md).
A coarse monotonic clock on Windows Python 3.10 can legitimately report `0.0` for a
short measurement. The timing test now accepts finite nonnegative elapsed durations;
no duration is fabricated and the evaluation runtime remains unchanged.

The candidate's optional source binding, bilingual synthetic controls and paired
local-model lifecycle evaluation remain available. The `9d55755` implementation-checkpoint
16-plan model observation is historical, with strict repair credit zero and efficacy
unconfirmed; this patch adds no model measurement. The seven certificate-bound checker
files and committed LF harmless corpus remain unchanged from v0.37.0 and the v0.38.0
candidate when installed bound bytes match. Older changed-byte transitions retain warning
reset, engine alignment, certificate regeneration with harmless replay and re-promotion.
See [release scope](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.38.1.md) and [verification gates](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.38.1.md).
The following version sections are historical; current install refs target v0.48.0.

## v0.38.0 - optional source binding and local-model evaluation

Historical preparation for the unpublished v0.38.0 candidate, superseded by v0.38.1.

The [typed source helper](memory-trust.md) preserves host-attested roles and exact hashes
and reviews separately bound observations. Its assessments are advisory, never authenticated
origin, truth or authority. Original bilingual synthetic controls cover forged roles and
poisoned successful experiences; they are not actual model measurements.

The [paired lifecycle runner](model-memory-lifecycle.md) reuses actual persisted synthetic
memory and fresh processes. It defaults to offline scripted controls. Actual inference needs
an explicit literal-loopback model endpoint and network opt-in; this is not an official
Inspect AI adapter. The implementation-checkpoint local-model run completed 16 plans with zero errors but did
not meet the pre-repair contamination condition, so strict repair credit is zero and efficacy
remains unconfirmed. Default hooks/configuration and active installations are unchanged.

The seven certificate-bound checker files and committed LF harmless corpus are unchanged
from v0.37.0 when installed bound bytes match. Older changed-byte transitions retain warning
reset, engine alignment, certificate regeneration with harmless replay and re-promotion.
See [release scope](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.38.0.md) and [verification gates](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.38.0.md).
The following older version sections are historical.

## v0.37.0 — optional memory revocation and repair controls

The shared engine now supports [declared source-span revocation](memory-revocation.md)
and [offline cross-process lifecycle controls](memory-lifecycle.md). Existing defaults
are unchanged without `memory_revocation_file`. Capture/check do not write or activate
a registry; only reviewed physical spans and declared derivations are covered.
The installed-resource verifier checks the new module, evaluator and both guides as well
as the two enabled skills. Synthetic controls do not measure actual LLM robustness.

The seven certificate-bound checker files and committed LF harmless corpus remain
compatible with v0.36.1 when installed bound bytes match. Older changed-byte transitions
retain warning reset, engine alignment, certificate regeneration with harmless replay and
re-promotion. Publication does not change an active installation or configure a vault.
See [release scope](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.37.0.md) and [verification gates](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.37.0.md).


## v0.36.1 source and certificate migration

v0.36.1 supersedes the unpublished v0.36.0 candidate after a Windows Python 3.10
test-fixture failure. Test paths are constructed before mocking `os.name`; actual
export behavior and guards remain unchanged. Preserve the failed candidate tag and
its preparation records. Fresh gates are required; see the
[v0.36.1 release](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.36.1.md) and [verification](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.36.1.md).

The seven certificate-bound checker files and harmless corpus are unchanged from v0.35.1.
The checker fingerprint is `be02b141ffed91cbe34f8cb2317a790c60075740bfe5d8dc435ef202f113174f`
and the corpus fingerprint is `38efaabde0ce1e1df4008276db9761ba1b88eff35ddd91cb8d4fc4899023d04a`.
When installed bound bytes match, this transition alone needs no certificate regeneration.
Older transitions with changed bound bytes still require reverting fatal warnings, aligning
Claude Code, Codex and git-vault engine copies, regenerating the certificate with harmless
replay, then promoting again. Publication does not authorize an active installation update or
vault migration. Final CI and publication gates remain pending; see [verification](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.36.1.md).

## v0.36.0 source and certificate migration

The seven certificate-bound checker files and harmless corpus are unchanged from v0.35.1.
The checker fingerprint is `be02b141ffed91cbe34f8cb2317a790c60075740bfe5d8dc435ef202f113174f`
and the corpus fingerprint is `38efaabde0ce1e1df4008276db9761ba1b88eff35ddd91cb8d4fc4899023d04a`.
When installed bound bytes match, this transition alone needs no certificate regeneration.
Older transitions with changed bound bytes still require reverting fatal warnings, aligning
Claude Code, Codex and git-vault engine copies, regenerating the certificate with harmless
replay, then promoting again. Publication does not authorize an active installation update or
vault migration. Final CI and publication gates remain pending; see [verification](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.36.0.md).

## v0.35.1 웹앱 생성 원칙

v0.35.1은 공개하지 않은 [v0.35.0 후보](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.35.0.md)를 대체하며, 백업 시험의
임시 Git 저장소만 안정화한다. 백업 엔진과 아래 공통 스킬의 동작 범위는 유지한다.

당시 내장 `webapp-principles` 스킬은 여섯 원칙과 검증 기준을 웹앱 작업에서 읽도록 연결했다
(v0.57.0부터 독립 저장소 `Technoetic/webapp6`로 분리돼 `agentic-vault` 내장 스킬·문서에서 제거됐다).
v0.35.1 전체 설치본에서는 `/skills`에
`agentic-vault:webapp-principles`가 추가로 나타나며,
`$agentic-vault:webapp-principles`로 명시할 수 있다.
Claude Code도 같은 공통 스킬 문서를 사용한다.

볼트 밖에서도 사용할 수 있고, 기존 프로젝트 지시와 프레임워크를 우선한다.
웹앱 개발·수정·검토 때의 지침이며, 일반 볼트 세션을 앱 생성으로 전환하지 않는다.
호스트가 스킬을 발견하는지와 실제 앱에서 원칙이 동작하는지는 각각 검증한다.
플러그인 게시·기존 설치본 갱신·운영 앱 배포는 각각 별도 작업이다.

## v0.35.1 source and certificate migration

v0.35.1 added the shared `webapp-principles` skill and six-rule guide (removed from `agentic-vault` in v0.57.0 after extraction to standalone `Technoetic/webapp6`) and stricter installed-skill discovery checks.
It retains all seven certificate-bound checker files and the harmless corpus from v0.34.0.
The measured `checker_sha256` remains
`be02b141ffed91cbe34f8cb2317a790c60075740bfe5d8dc435ef202f113174f`.
Changing only between v0.34.0 and v0.35.1 does not invalidate an existing certificate
or require promotion reset or certificate regeneration, provided the installed bound bytes match.
The healthcheck release stamp is outside those seven bound files.

Older transitions that change bound bytes still require the migration and rollback
coordination documented in the historical sections below. The v0.34.0 features and
its original migration record remain available; their dated observations are not
new v0.35.1 release measurements. Final source, CI, ZIP, draft and publication gates
are recorded separately in `verification.json` and `post-publication.json`;
version preparation does not certify them. See the [v0.35.1 release record](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.35.1.md).
This patch supersedes the [unpublished v0.35.0 candidate](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.35.0.md);
its failed/canceled CI is retained as history, and the fixture-only repair requires fresh CI.
Plugin installation, vault upgrade and application deployment remain separate operations.

## v0.34.0 source and certificate migration

v0.34.0 adds five opt-in items: a left edge for `check-support --bind-subject` subjects,
a conformal refusal threshold in `evaluate_recall.py`, a `plan` subcommand for
`real_vault_audit.py`, `--receipt-order` for improvement `inspect` and `compare`, and
`--string-patterns` for `evaluate_tool_matrix.py`. Opt-in `check-support --bind-subject`
now requires a left edge before a subject that starts with a non-ASCII letter, so a
subject written right after a letter of most scripts (for example one more Hangul syllable
before it) no longer binds; values, default output and exit codes are unchanged. Changing
`vault_ssot.py` gives v0.34.0 the `checker_sha256`
`be02b141ffed91cbe34f8cb2317a790c60075740bfe5d8dc435ef202f113174f`,
which differs from the v0.33.1 fingerprint stated in the next section. That section's
migration text is kept as published with v0.33.1, and the v0.33.1 release/verification
records retain their fingerprint as history.
Final source, CI, ZIP, draft and publication gates are recorded separately in
`verification.json` and `post-publication.json`; version preparation does not certify them.
See the [v0.34.0 release record](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.34.0.md) and [subject boundary note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/subject-boundary-20261030.md).

Before switching to or from these source bytes, return promoted levels to `warning`;
align every engine copy that checks the vault (Claude Code, Codex, and the git vault's
`00-meta/scripts/`) to the same bytes; run `vault_warning_policy.py --certificate` on
that installation (including its harmless replay), then promote again.
This coordination also applies when returning to published v0.33.1. No installed
plugin or vault engine copy is updated by release preparation.

v0.34.0의 다섯 선택형 기능과 한계는 [릴리스 노트](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.34.0.md)와 [주어 왼쪽 경계](support-row-diagnostics.md#subject-left-edge)·[답 없음 보정 문턱](memory-evaluation.md#답-없음-보정-문턱)·[표본 감사 계획](memory-evaluation.md#실제-볼트-표본-감사초기하-정확-상한)·[영수증 기록 순서](improvement-experiments.md#영수증-기록-순서-선택)·[문자열 인자 패턴 짝 비교](evaluation-stability.md#문자열-인자-패턴-짝-비교)에 있다. 새 옵션은 명시적으로 켜며 켜지 않으면 기존 출력·판정은 유지한다. 이미 있던 `--bind-subject`를 켠 결과는 주어 경계 때문에 바뀔 수 있다. 아래 v0.33.1 절의 인증서 전환 안내와 버전별 변경 서술은 이전 버전의 기록이고, v0.34.0 기능 서술은 그 버전의 이력이며, 설치 ref·검증 기록 안내와 [설치](#설치) 절은 v0.73.0 기준이다.

## v0.33.1 source and certificate migration

v0.33.1 includes offline synthetic state/dependency revision and evidence-insufficiency
evaluations, plus opt-in support-row diagnostics. Its `checker_sha256` is
`af8f4c5ab9fc809a4998e55870e769d5f617d6742a53d0c5c2844df7ff3d7b92`.
The v0.33.0 candidate was not published after macOS CI exposed temporary-root fixture failures.
Positive test fixtures canonicalize temporary roots; strict runtime guards stay unchanged.
The published baseline remains v0.32.0. Its release/verification records retain their fingerprint as history.
Final source, CI, ZIP, draft and publication gates are recorded separately in
`verification.json` and `post-publication.json`; version preparation does not certify them.
See the [v0.33.1 release record](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.33.1.md) and [source fingerprint and verification note](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/memory-boundaries-20261028.md).

Before switching to or from these source bytes, return promoted levels to `warning`;
align every engine copy that checks the vault (Claude Code, Codex, and the git vault's
`00-meta/scripts/`) to the same bytes; run `vault_warning_policy.py --certificate` on
that installation (including its harmless replay), then promote again.
This coordination also applies when returning to published v0.32.0. No installed
plugin or vault engine copy is updated by release preparation.

v0.33.1의 세 기능과 한계는 [릴리스 노트](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.33.1.md)와 [행 진단](support-row-diagnostics.md)·[상태 변경 평가](state-revision-evaluation.md)·[근거 부족 평가](evidence-insufficiency-evaluation.md)에 있다. 새 옵션은 명시적으로 켜며 기본 출력·기존 판정은 유지한다.

v0.32.0은 기본 lint·`check-support`·healthcheck·`recall`이 노트마다 돌리던 정규식(제목·frontmatter 줄, 인라인 코드·링크 등)을 시험한 입력에서 같은 결과를 내는 [선형 처리](hardening.md#제목frontmatter-파싱과-코드링크-스캔의-선형-시간)로 바꾼다. `check-support`는 [표를 뺀 자리와 줄 나눔](hardening.md#표를-뺀-자리와-줄-나눔)과 자기 인용 대장의 BOM을 다르게 읽어 그 경우에만 기본 출력이 바뀌고, 선택형 `--normalize-periods`는 잘못 읽던 꼴을 더 보류하고 v0.31.0이 지나치게 보류한 몇 꼴(`초과`, `2주 차질`, 목록 구분 기호 뒤의 시각·개수)은 기간 전체로 비교하며, 남은 실패를 [생성한 사례로 센다](hardening.md#기간-정규화의-알려진-실패-목록). 선택형 [답 없음 쌍둥이](memory-evaluation.md#답-없음-쌍둥이)(`--gold-removal-twins`)와 키 가명화 보고서의 행 토큰 정렬(`--redact-row-order token`), 저장소 도구 [실제 볼트 표본 감사](memory-evaluation.md#실제-볼트-표본-감사초기하-정확-상한)(`scripts/real_vault_audit.py`)를 더한다. Claude Code 전용 deny zone 가드 템플릿은 아래 [실행과 검증 범위](#실행과-검증-범위)에 있다. `checker_sha256`가 묶는 파일이 바뀌어 경고 승격 인증서의 `checker_sha256`가 바뀌므로 아래 [설치](#설치)의 인증서 순서를 따른다. 기본 훅·검색·15명령·Python 3.10+ 표준 라이브러리와, v0.31.0의 읽기 전용 [사례별 뒤집힘 표와 정정·유지 역할](tower-reliability.md#사례별-뒤집힘-표와-정정유지-역할-선택)(`runs`의 `flips`, fixture assertion의 선택 키 `role`)·[다른 대장 사실 표 표시](hardening.md#다른-대장의-사실-표에만-있는-값)·선택형 [기간 표현 정규화](hardening.md#기간-표현-정규화---normalize-periods)·`doctor`의 선택형 [세션 기록 SessionStart 확인](reliability.md#세션-기록으로-sessionstart-실행-확인-선택)(`--session-evidence`, Claude Code 세션 기록 하나와 상태 표시 문구를 확인하려고 이 플러그인 설치본의 `hooks/hooks.json`을 읽는다), v0.30.0의 [평가기 식별·개선 비용 근거](improvement-accounting.md)와 v0.29.0의 측정 기능을 유지한다.

v0.26.0은 Jarvis가 인라인 봇을 거친 메시지를 신뢰하지 않는 `via_bot` 출처로 수집하도록 기본 동작을 바꾸고([수집과 경고](hardening.md#수집과-경고)), 선택형 질의 확장·지침량 진단이 디렉터리 이름 목록도 대조하게 한다. [골드셋 보고서 키 가명화](memory-evaluation.md#개인정보와-보관), [재현 가능한 릴리스 ZIP과 재빌드 확인](release-integrity.md#zip-재현과-재빌드-명세), [간헐 실패 테스트의 반복 측정](evaluation-stability.md#간헐-실패-테스트-분류와-반복-측정)은 명시적으로 실행하는 선택형 도구다. 평가·진단 도구는 기본 모델·네트워크 호출이나 의존성을 추가하지 않는다. v0.25.0의 Claude Code 2.1.295 이상 권장과 요청할 때만 실행하는 `vault_doctor.py --host-version`, [동기화 충돌 사본·checkpoint 이후 변경 경고](hardening.md#동기화-충돌-사본과-checkpoint-이후-변경-경고-선택), [실제 볼트 골드셋 평가·소표본 통계](memory-evaluation.md), [llama-server 측정 조건 기록](evaluation-stability.md)과 해시로 고정한 CI 경고 전용 pip-audit 설치를 유지한다. v0.24.0의 [Windows 부분 편집 보강·선택형 언어 매트릭스·공개 fixture Kiwi/qmd 비교](evaluation-stability.md), v0.23.0의 [도구 호출 실패 진단과 시간 유효성 render-matched 대조군](memory-evaluation.md), [한글 음절 bigram BM25](memory-patterns.md), [날조 후보·대장 출처 뒷받침 경고](hardening.md)와 [GitHub 불변 릴리스](release-integrity.md)를 유지한다. v0.22.1의 [한국어 답변·근거 분리, 상태 변경 순서, 합성 도구 호출 평가](memory-evaluation.md), 기존 [지침량·인덱스·검증 누락 진단](moai-diagnostics.md)과 [Tower 신뢰성 도구](tower-reliability.md)도 유지한다.
GitHub 설치 명령과 그 ref는 아래 [설치](#설치)에 있다. 로컬 소스 설치도 계속 지원하며,
기존 캐시·설정·활성 범위는 갱신 전에 확인하고 보존한다.

Claude Code와 Codex는 같은 Markdown 볼트, Python 엔진, 명령 문서를
사용하고, Antigravity CLI는 같은 엔진으로 만든 생성 패키지(`antigravity/`)로 쓴다([Antigravity CLI 안내](antigravity.md)).
이번 릴리스의 기능 검증과 게시 전 대기 항목은 [v0.95.1 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.95.1.md)에 있다.
최종 CI와 자산 확인 결과는 릴리스의 게시 전 영수증(`verification.json`)에 남는다.
이전 [v0.90.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.90.0.md), [v0.89.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.89.0.md), [v0.88.1 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.88.1.md), [v0.88.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.88.0.md), [v0.87.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.87.0.md), [v0.86.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.86.0.md), [v0.85.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.85.0.md), [v0.84.1 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.84.1.md), [v0.84.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.84.0.md), [v0.83.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.83.0.md), [v0.78.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.78.0.md), [v0.77.1 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.77.1.md), 미공개 후보의 [v0.77.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.77.0.md)과 [v0.76.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.76.0.md), [v0.75.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.75.0.md), [v0.74.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.74.0.md), [v0.73.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.73.0.md), [v0.72.1 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.72.1.md), [v0.72.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.72.0.md), [v0.70.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.70.0.md), [v0.69.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.69.0.md), [v0.68.1 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.68.1.md), [v0.68.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.68.0.md), [v0.67.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.67.0.md), [v0.66.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.66.0.md), [v0.65.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.65.0.md), [v0.64.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.64.0.md), [v0.63.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.63.0.md), [v0.62.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.62.0.md), [v0.61.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.61.0.md), [v0.60.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.60.0.md), [v0.59.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.59.0.md), [v0.58.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.58.0.md), [v0.57.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.57.0.md), [v0.56.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.56.0.md), [v0.55.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.55.0.md), [v0.54.1 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.54.1.md), [v0.54.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.54.0.md), [v0.53.2 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.53.2.md), [v0.53.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.53.0.md), [v0.52.1 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.52.1.md), [v0.51.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.51.0.md), [v0.50.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.50.0.md), [v0.49.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.49.0.md), [v0.48.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.48.0.md), [v0.47.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.47.0.md), [v0.46.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.46.0.md), [v0.45.1 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.45.1.md), [v0.44.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.44.0.md), [v0.43.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.43.0.md), [v0.42.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.42.0.md), [v0.41.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.41.0.md), [v0.34.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.34.0.md), [v0.33.1 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.33.1.md), [v0.32.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.32.0.md), [v0.31.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.31.0.md), [v0.30.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.30.0.md), [v0.29.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.29.0.md), [v0.28.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.28.0.md), [v0.27.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.27.0.md), [v0.26.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.26.0.md), [v0.25.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.25.0.md), [v0.24.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.24.0.md), [v0.23.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.23.0.md), [v0.22.1 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.22.1.md), [v0.21.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.21.0.md)과 [v0.20.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.20.0.md)을 보존한다. 그 이전 공개판의 검증은 [v0.19.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.19.0.md)과 [v0.18.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.18.0.md)에 보존한다.
이전 Codex 설치·발견·실행 실측은 [v0.15.0 검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/v0.15.0.md)에 보존한다.
Python 3.10+와 Git이 필요하며, Windows의 공통 훅 실행에는 Git Bash가 필요하다.
v0.9.0의 겸용 구조, v0.10.0의 기억 진단·교훈 수정안 도구, v0.11.0의 검증 근거·인계에 이어 v0.12.0은 브라우저 자동화 경계 규칙을 추가했다.
v0.14.0의 파일 근거 Jev 판단과 v0.15.0의 직접 질문 경로는 v0.72.0에서 제거했다. 행동 정책 설정(`gates`)은
스키마를 검증하며 실행 시 자동 집행은 제공하지 않는다. v0.15.1은 Telegram Jarvis의 Claude
실행을 보강한 보안·내구성 패치이며 Codex 진입점과 명령 대응은 바뀌지 않았다.
v0.16.0은 workflow·collab 규칙과 세션·lint·trace·recall 명령 문서에 긴 작업 규율을
더했다. Codex 진입점과 명령 대응은 그대로이며, 기존 볼트는 `$agentic-vault:agentic-vault upgrade`로 두 규칙과
생성 AGENTS.md를 갱신한다.
v0.17.0은 선택형 Aside 어댑터와 browser 규칙 9번을 더했다. Codex는 `doctor`에서 어댑터 상태를
보고받고, Claude Code 전용 자동 기동 훅 대신 CLAUDE.md의 Aside 조항에 적힌 기동 절차를 따른다.
v0.17.1은 세션 시작 주입을 호스트 출력 상한 아래로 묶고 recall이 건너뛴 파일 이름을 밝히는
결함 수정이다. 두 클라이언트는 같은 훅 출력을 받으며, Codex 진입점과 명령 대응은 그대로다.
v0.18.0은 하드링크·구조화된 비밀값·자원 상한을 보강했다. [당시의 변경과 검증](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.18.0.md)
v0.19.0은 compact 제약 재주입, 모델 없이 기록하는 수명주기 체크포인트, 출처 검증,
공유 상태 부분 수정, 시간 대장, 교훈 델타, 정제 품질·전송 경고와 명시적 토큰 보정을
더한다. 기억 단위·교훈 관측·연속 작업 평가와 선택형 검색 확장도 포함한다.
v0.20.0의 비교·복구·작업 기록과 단계 연결 진단은 명시적 helper로 수행한다.
v0.21.0의 지침량·정리 미리보기·요구별 검증 진단, v0.22.1의 개발·평가 도구와 v0.23.0의 진단·대조군·경고도 선택해서 사용한다. v0.24.0의 언어·문자열 보존 매트릭스와 검색 비교, v0.25.0의 골드셋 평가·소표본 통계·측정 조건 기록·호스트 버전 확인, v0.26.0의 골드셋 키 가명화·릴리스 ZIP 재빌드 확인·간헐 실패 반복 측정도 명시적으로 실행한다. 기본 네트워크 호출이나 자동 적용은 추가하지 않는다.
설정을 바꾸거나 교훈·SSOT를 실제로 갱신하는 작업은 명시적 적용 경로를 쓴다.

</details>

## 설치

터미널에서 GitHub의 해당 릴리스 태그를 등록한다:

```text
codex plugin marketplace add Technoetic/agentic-vault --ref v0.95.1
codex plugin add agentic-vault@agentic-vault-local
```

`agentic-vault-local`은 기존 marketplace 식별자이며 GitHub 설치에서도 동일하다.
Windows PowerShell에서 `codex.ps1` 실행 정책 오류가 나면 `codex` 대신 `codex.cmd`를
사용한다. 실행 정책을 변경할 필요는 없다.

이전 Git 태그나 로컬 폴더를 사용하는 `agentic-vault-local` 설치를 v0.95.1 태그로
전환할 때는 같은 이름의 등록 소스를 먼저 교체한다. `marketplace upgrade`는 고정된
옛 태그를 새 태그로 바꾸는 명령이 아니다. 아래 순서로 등록 소스와 설치본을 갱신한다.

```text
codex plugin marketplace remove agentic-vault-local
codex plugin marketplace add Technoetic/agentic-vault --ref v0.95.1
codex plugin add agentic-vault@agentic-vault-local
```

등록 제거 시 기존 플러그인 캐시나 활성화 상태가 보존된다고 가정하지 않는다.
현재 세션이 참조 중인 구버전 캐시는 갱신 전에 보존하고 설치 후 실제 경로가 남아 있는지
확인한다. 갱신 후 `codex plugin list`로 v0.95.1과 활성화 상태를 확인하고 새 대화를 연다.
소스 갱신을 훅 신뢰 승인으로 해석하지 않는다. 볼트 파일은 플러그인과 별도 데이터다.
로컬 소스를 계속 쓰려면 위 전환 대신 해당 소스를 갱신하고 로컬 설치 절차를 따른다.

v0.95.1은 인증서가 묶는 일곱 파일을 바꾸지 않으므로 v0.72.0부터 v0.95.1 사이에서는 인증서를 다시 만들 필요가 없다(실제 설치 바이트가 같을 때). v0.95.0은 인증서가 묶는 일곱 파일을 바꾸지 않으므로 v0.72.0부터 v0.95.0 사이에서는 인증서를 다시 만들 필요가 없다(실제 설치 바이트가 같을 때). v0.88.1은 인증서가 묶는 일곱 파일을 바꾸지 않으므로 v0.72.0부터 v0.88.1 사이에서는 인증서를 다시 만들 필요가 없다(실제 설치 바이트가 같을 때). v0.84.1은 인증서가 묶는 일곱 파일을 바꾸지 않으므로 v0.72.0부터 v0.84.1 사이에서는 인증서를 다시 만들 필요가 없다(실제 설치 바이트가 같을 때). v0.84.0은 인증서가 묶는 일곱 파일을 바꾸지 않으므로 v0.72.0부터 v0.84.0 사이에서는 인증서를 다시 만들 필요가 없다(실제 설치 바이트가 같을 때). v0.83.0은 인증서가 묶는 일곱 파일을 바꾸지 않으므로 v0.72.0부터 v0.83.0 사이에서는 인증서를 다시 만들 필요가 없다(실제 설치 바이트가 같을 때). v0.82.2은 인증서가 묶는 일곱 파일을 바꾸지 않으므로 v0.72.0부터 v0.82.2 사이에서는 인증서를 다시 만들 필요가 없다(실제 설치 바이트가 같을 때). v0.82.1은 인증서가 묶는 일곱 파일을 바꾸지 않으므로 v0.72.0부터 v0.82.1 사이에서는 인증서를 다시 만들 필요가 없다(실제 설치 바이트가 같을 때). v0.81.0은 인증서가 묶는 일곱 파일을 바꾸지 않으므로 v0.72.0부터 v0.81.0 사이에서는 인증서를 다시 만들 필요가 없다(실제 설치 바이트가 같을 때). v0.80.0은 인증서가 묶는 일곱 파일을 바꾸지 않으므로 v0.72.0부터 v0.80.0 사이에서는 인증서를 다시 만들 필요가 없다(실제 설치 바이트가 같을 때). v0.79.0은 인증서가 묶는 일곱 파일을 바꾸지 않으므로 v0.72.0부터 v0.79.0 사이에서는 인증서를 다시 만들 필요가 없다(실제 설치 바이트가 같을 때). v0.78.0은 인증서가 묶는 일곱 파일을 바꾸지 않으므로 v0.72.0부터 v0.78.0 사이에서는 인증서를 다시 만들 필요가 없다(실제 설치 바이트가 같을 때). v0.77.1은 인증서가 묶는 일곱 파일을 바꾸지 않으므로 v0.72.0부터 v0.77.1 사이에서는 인증서를 다시 만들 필요가 없다(실제 설치 바이트가 같을 때). v0.77.0 후보도 인증서가 묶는 일곱 파일을 바꾸지 않았다. v0.76.0은 인증서가 묶는 일곱 파일을 바꾸지 않으므로 v0.72.0부터 v0.76.0 사이에서는 인증서를 다시 만들 필요가 없다(실제 설치 바이트가 같을 때). v0.75.0은 인증서가 묶는 일곱 파일을 바꾸지 않으므로 v0.72.0부터 v0.75.0 사이에서는 인증서를 다시 만들 필요가 없다(실제 설치 바이트가 같을 때). v0.72.1은 인증서가 묶는 일곱 파일을 바꾸지 않으므로 v0.72.0과 v0.72.1 사이에서는 인증서를 다시 만들 필요가 없다(실제 설치 바이트가 같을 때). v0.72.0은 인증서가 묶는 파일 중 `jev_client.py`를 `secret_filter.py`로 바꾸고 그 문서 주석도 달라졌다(`checker_sha256`가 `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f`로 전환). 그래서 경고를 `fatal`로 승격한 볼트가 v0.72.0과 v0.71.0 이하 사이를 오갈 때는 경고 승격을 해제하고, 모든 엔진 사본을 같은 버전으로 맞추고, harmless replay와 함께 인증서를 다시 만든 뒤 다시 승격한다. v0.71.0은 인증서가 묶는 일곱 파일을 바꾸지 않으므로 v0.55.0부터 v0.71.0 사이에서는 인증서를 다시 만들 필요가 없다(실제 설치 바이트가 같을 때). v0.55.0은 검증일 노화·별칭 충돌 린트와 URL 쿼리 비밀키·서명 검사를 위해 인증서가 묶는 `vault_lint_extensions.py`·`vault_egress.py`를 바꿨다(`checker_sha256`가 `3754f606efe8d48c55d5a835bf78552dc9deb6379673d883c5cb9eb56010e79d`로 전환, harmless corpus 불변). 그래서 경고를 `fatal`로 승격한 볼트가 v0.55.0과 v0.54.1 이하 사이를 오갈 때는 경고 승격을 해제하고, 모든 엔진 사본을 같은 버전으로 맞추고, harmless replay와 함께 인증서를 다시 만든 뒤 다시 승격한다([v0.55.0 업그레이드 안내](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.55.0.md#하위호환업그레이드)). 그 이전 판의 이력은 다음과 같다. v0.47.0부터 v0.54.1까지는 인증서가 묶는 일곱 파일을 바꾸지 않으므로 v0.46.0부터 v0.54.1 사이에서는 인증서를 다시 만들 필요가 없다(실제 설치 바이트가 같을 때). v0.45.1 이하와 오갈 때는 아래 v0.46.0 안내를 따른다. v0.46.0은 금지 구역 비교를 바꾸면서 인증서가 묶는 `vault_paths.py`·`vault_lint_extensions.py`를 바꿨다. 그래서 v0.46.0과 v0.45.1 이하 사이를 오갈 때는 경고 승격을 해제하고, 모든 엔진 사본을 같은 버전으로 맞추고, harmless replay와 함께 인증서를 다시 만든 뒤 다시 승격한다([v0.46.0 업그레이드 안내](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.46.0.md#하위호환업그레이드)). 다음은 그 이전 버전 사이의 이력이다. v0.34.0에서 v0.35.1으로만 갱신하거나 되돌릴 때는 인증서가 묶는 일곱 파일과 harmless corpus가 같아 인증서 재생성이 필요하지 않다(실제 설치 바이트가 같을 때). 더 이전 버전과 오갈 때는 아래 이력과 [v0.35.1 업그레이드 안내](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.35.1.md#하위호환업그레이드)를 따른다. v0.34.0은 선택형 주어 경계 때문에 `vault_ssot.py`를 다시 바꿔 v0.33.1과 인증서가 다르다. [v0.34.0 업그레이드 안내](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.34.0.md#하위호환업그레이드)에 따라 이전 버전으로 되돌릴 때도 승격 해제·모든 엔진 사본 정렬·harmless replay와 인증서 재생성·재승격 순서를 따른다. 그 앞 버전의 이력은 다음과 같다.
v0.33.1은 v0.33.0 후보의 `vault_ssot.py` 보강을 포함하므로 v0.32.0과 인증서가 다르다. [v0.33.1 업그레이드 안내](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.33.1.md#하위호환업그레이드)에 따라 이전 버전으로 되돌릴 때도 승격 해제·모든 엔진 사본 정렬·harmless replay와 인증서 재생성·재승격 순서를 따른다. 다음 문단은 v0.32.0의 변경 이력이다.
v0.32.0은 `checker_sha256`가 묶는 파일 가운데
`vault_ssot.py`·`vault_lint_extensions.py`·`vault_provenance.py`·`jev_client.py`·`vault_paths.py`를 바꿨다(`d8f9559a…`에서
`9bca12a79bfa87ff2bf44afecb2e5527e19c199b95fc1435d9513d2be73b3563`로, 저장소 바이트로 측정. corpus는 같다).
그래서 v0.31.0 이하에서 만든 인증서는 새 설치본에서, 새 설치본에서 만든 인증서는 이전
설치본에서 맞지 않는다. 맞지 않으면 healthcheck가 종료 코드 1로 멈추고, SessionStart 훅이 주입하지 않으며,
staged 검사(`--staged`)가 커밋을 막고, `doctor`가 `invalid_config`(종료 코드 2)를 보고한다. 볼트 설정 전체를
검증하는 다른 명령도 멈춘다(예: `recall`은 `invalid_config`, `check-support`를 포함한 `vault_ssot.py`는
`ssot_operation_unavailable`). 갱신하거나 되돌리기 전에 승격 단계를 warning으로 되돌리고, Claude Code와 Codex
설치본과 git 볼트의 엔진 사본(`00-meta/scripts/`, pre-commit 훅이 실행한다)을 모두 같은 버전으로 바꾼 뒤, 바꾼
설치본에서 `vault_warning_policy.py --certificate`로 다시 생성해 승격한다([v0.32.0 업그레이드 안내](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.32.0.md#하위호환업그레이드)).
v0.31.0은 `checker_sha256`가 묶는 `vault_ssot.py`를 바꿨다(`84cf5235…`에서 `d8f9559a…`로, 저장소 바이트로
측정). `role`로 준비한 실행은 v0.30.0 이하가 조회·비교하지 못하므로 그런 실행을 읽는 두 설치본도 함께 갱신한다.
v0.26.0은 via_bot 수집 출처를 위해 `checker_sha256`가 묶는 `vault_provenance.py`를 바꿨다(`2ef4b9d4…`에서
`84cf5235…`로, 저장소 바이트로 측정). 그래서 v0.25.0 이하에서 만든 인증서는 새 설치본에서 맞지 않고 fatal 승격이
설정 오류로 멈춘다. 갱신 전에 승격 단계를 warning으로 되돌리고, 새 설치본에서 `vault_warning_policy.py --certificate`로
다시 생성한 뒤 승격한다. 측정과 되돌리기 조건은 [v0.26.0 업그레이드 안내](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.26.0.md#하위호환업그레이드)에,
이전 버전 사이의 조건은 [v0.25.0 안내](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/releases/v0.25.0.md#하위호환업그레이드)에 있다.
v0.26.0 이전 엔진은 via_bot 수집을 `provenance-invalid`로 보고하므로 Claude Code와 Codex 설치본을 함께 갱신한다.
게시만으로 활성 캐시나 볼트 엔진이 갱신되지는 않는다.
인증서는 설치본의 실제 바이트를 묶으므로 줄바꿈 등 차이까지 자동 호환을 보장하지 않는다. v0.32.0부터 인증서가 묶는
corpus 파일은 `core.autocrlf=true`인 Windows git checkout에서도 LF로 받는다. 이미 CRLF로 받은 checkout은 그 파일을
지우고 다시 받는다([수집과 경고](hardening.md#수집과-경고)).

로컬 설치도 가능하다. Release ZIP을 풀거나 저장소를 clone한 뒤
`.codex-plugin/plugin.json`과 README가 있는 디렉터리를 지정한다:

```text
codex plugin marketplace add "C:/path/to/agentic-vault"
codex plugin add agentic-vault@agentic-vault-local
```

macOS/Linux도 같은 명령에 해당 OS의 절대경로를 쓴다. 설치 후 볼트 디렉터리에서
새 Codex 세션을 연다. `/skills`에서 `agentic-vault:agentic-vault`를 확인한다.
이 이름은 전체 배포본의 플러그인 설치 기준이다. 스킬 폴더만 떼어 복사하면 공통
명령 문서·훅·템플릿을 찾을 수 없으므로 위 방식으로 전체 배포본을 설치한다.

자동 복원을 사용하려면 `/hooks`에서 이 플러그인의 SessionStart 정의를 검토하고
신뢰한다. 설치만으로 훅을 신뢰하지 않는다. 정의가 바뀌면 다시 검토해야 한다.
주입 훅은 hot/handoff를 읽고, 비동기 건강 검사 훅은 설정된 보고서 파일을 쓴다.
건강 검사 훅은 챙길 일이 있을 때만 요약 한 줄을 JSON(`additionalContext`)으로 낸다. Codex가 비동기 훅의
이 줄을 대화에 넣는지는 확인하지 않았으므로, Codex에서는 보고서 파일을 본다.
신뢰 전에도 아래의 명시적 `session-start` 요청으로 복원할 수 있다.
[Codex 훅 공식 문서](https://learn.chatgpt.com/docs/hooks)

Claude Code 설치는 [README의 설치 안내](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/README.md#-설치)를
따른다. 두 클라이언트를 별도로 설치해도 볼트 데이터는 한 벌이다.
Antigravity CLI에는 저장소의 `antigravity/` 생성 패키지를 따로 설치한다([Antigravity CLI 안내](antigravity.md)).
같은 볼트를 쓰지만 훅 사건과 입출력이 다르고, 실제 agy 대화 세션으로는 확인하지 않았다.

Claude Code는 2.1.295 이상을 권장한다. 그 이전 버전은 비동기 건강 검사 SessionStart 훅의
바뀌지 않은 컨텍스트를 resume할 때마다 대화에 다시 붙일 수 있다.
[Claude Code 공식 변경 기록](https://github.com/anthropics/claude-code/blob/main/CHANGELOG.md)
2.1.295 항목: "Fixed an async SessionStart hook's unchanged context being added to the
conversation again on every resume"(2026-10-19 원문 확인). `hooks/hooks.json`은 바꾸지 않았다.
같은 버전의 `onFailure: "block"`은 훅 실패 시 동작을 막도록 바꾸므로 `hooks/hooks.json`에는 채택하지 않았고(선택형 deny zone
가드 템플릿만 자기 설정 조각에서 쓴다),
Codex 훅에서는 대응 필드가 확인되지 않았다. `vault_doctor.py --host-version`은 PATH의
`claude --version`만 확인하며 Codex 버전은 보지 않는다. 선택형 `--session-evidence`도 Claude Code 세션 기록만
읽고 Codex 기록은 읽지 않는다. [확인 방법과 실측 절차](reliability.md#호스트-버전과-sessionstart-실측)

## 사용

Codex 대화 입력란에서 다음처럼 요청한다. 셸 명령이 아니다.

| 작업 | Claude Code | Codex |
|---|---|---|
| 새 볼트 | `/vault-init 연구볼트` | `$agentic-vault:agentic-vault init 연구볼트` |
| 기존 볼트 갱신 | `/vault-upgrade` | `$agentic-vault:agentic-vault upgrade` |
| 세션 복원 | `/vault-session-start` | `$agentic-vault:agentic-vault session-start` |
| 출처 검색 | `/vault-recall 배포 롤백` | `$agentic-vault:agentic-vault recall 배포 롤백` |
| 기억 진단¹ | `/vault-doctor` | `$agentic-vault:agentic-vault doctor` |
| 검증 근거 인계² | [검증 근거 CLI](evidence.md)의 `handoff ID` | `$agentic-vault:agentic-vault evidence handoff ID` |
| 인계 저장 | `/vault-session-end` | `$agentic-vault:agentic-vault session-end` |
| 건강 검사 | `/vault-lint` | `$agentic-vault:agentic-vault lint` |

Codex는 `day`, `ingest`, `process-inbox`, `trace`도 같은 이름으로 호출한다.
¹ `doctor`와 `proposals`는 v0.10.0부터 제공한다.
기존 파일 교훈 수정안은 `$agentic-vault:agentic-vault proposals <하위 명령과 인자>`로
[제안·검토·적용 절차](lesson-proposals.md)에 연결한다. 진단 요청은 볼트를 수정하지 않는다.
² `evidence`는 v0.11.0부터 제공한다. `snapshot` → 별도 검증 → `record` 순서로 기록하고,
`check`·`handoff`로 명시한 ID를 읽기 전용 조회한다. `current`는 파일 해시 연결이
현재와 일치한다는 뜻이며 모든 검사가 통과했다는 판정이 아니다. [보고서 형식과 경계](evidence.md)를 따른다.
`backup --preview`로 백업 전 포함·제외 파일 수와 그중 읽기 금지 구역에서 복사할 파일 수를 확인한다.
백업의 파일 제외 기준은 `exclude_dirs`다. `deny_zones`에 넣은 폴더도 복사될 수 있고, Git 이력에는 과거에 커밋한 파일도 포함될 수 있다.
`backup`, `verify <스냅샷 경로>`, `restore <스냅샷 경로> <새 복구 경로>`는
기존 백업 CLI로 연결한다. [전체 연결 규약](../skills/agentic-vault/references/codex.md),
[공통 검색·백업 사용법](reliability.md)을 참고한다.

외부 판단 API는 없다. 직접 질문·선택한 텍스트·파일 근거 질문은 모두 호스트가
로컬 근거(회상·증거 바인딩)와 기존 규칙으로 답한다. 파일 근거는 출처 바인딩·정책을
유지하며 deny/excluded/비밀 파일을 인라인으로 바꿔 우회하지 않는다. 근거가 부족하면
보류·미확인으로 표시하고, 외부 전송이나 모델 호출을 새로 만들지 않는다. 글·코드·이미지
생성, 브라우저·파일·테스트 실행과 답변 종합은 호스트가 맡는다.

Codex용 계약이 없는 기존 볼트는 먼저 `upgrade`를 요청한다. 엔진 규칙 여섯 개와 전용 스텁을 합친
`AGENTS.md`가 생성된다. 수제 AGENTS와 사용자 수정은 자동으로 덮어쓰지 않는다.
볼트 고유 규칙은 `CLAUDE.md`의 관리 마커 밖에 보존하고 Codex에도 읽도록 안내한다.
`CLAUDE.md`와 `.claude/rules/`는 Claude Code용 계약으로 계속 유지된다.
v0.10.0에서 v0.11.0의 검증 근거 도구만 추가할 때는 볼트 마이그레이션이 필요 없다. v0.12.0은 `upgrade`가 `.claude/rules/vault-browser.md`를 추가하고 AGENTS.md를 재생성한다.

Claude에서 인계를 저장한 뒤 Codex에서 복원하거나 그 반대로 사용할 수 있다.
동시에 같은 노트·handoff를 편집하지 않고 세션을 번갈아 마감하는 방식을 권장한다.
한 작업 트리를 여러 세션이 함께 쓸 때는 선택형 [경로 선언 커밋](concurrent-commits.md)으로 자기 파일만 커밋할 수 있다.
일반 `git commit`을 쓰는 다른 세션은 막지 못하고, 두 방식을 섞으면 파일이 조용히 빠질 수 있다.
스냅샷 생성 중에도 볼트 쓰기를 멈춘다. 전체 볼트를 잠그는 동시 편집 조정 기능은 없다.

## 실행과 검증 범위

세션 스크립트의 볼트 선택 순서는 `--vault` → 비어 있지 않은
`CLAUDE_PROJECT_DIR` → 작업 디렉터리다. Codex의 수동 진입점은 `--vault`를
명시하므로 남아 있는 Claude 환경변수보다 사용자가 지정한 볼트가 우선한다.
자동 훅은 `CLAUDE_PROJECT_DIR`가 없거나 비어 있을 때 세션 작업 디렉터리를 사용한다.
다른 볼트의 Claude 환경변수가 남아 있으면 제거하고 Codex를 시작하거나,
사용할 볼트를 지정해 스킬의 수동 `session-start`를 요청한다.

경로·deny zone 검증과 섹션별 토큰 예산은 두 클라이언트에 동일하게 적용한다.
예산 0은 해당 섹션 주입을 끈다. 토큰 수는 추정치이며 Codex가 큰 훅 출력을
추가로 줄일 수 있다. 생략된 내용을 원본 재읽기로 다시 주입하지 않는다.
추정 토큰 예산은 비용 예산이고, 호스트 전송 상한(Claude Code 훅 출력 10,000자 —
엔진은 9,500자로 묶는다)은 별도다. 훅은 두 클라이언트에 같은 출력을 내며, 잘린 섹션
끝의 생략 표시에는 들어가는 한 원문 경로·생략된 제목과 주제 검색용 `recall` 안내가 붙는다.
Claude의 `.claude/settings.json` 권한을 Codex 권한으로 자동 변환하지 않는다.
이 접근 검증은 OS나 Codex의 권한 샌드박스를 대체하지 않는다.
v0.32.0의 선택형 [deny zone 가드 템플릿](../assets/adapters/deny-guard/guide.md)(PreToolUse 훅)은 Claude Code 전용이다.
Codex는 훅 모델이 달라 `init`·`upgrade`가 이 가드를 제안·설치·갱신하지 않고, `doctor`는
`vault_adapters.py`의 `adapters.deny_guard` 상태를 보고만 한다. Claude Code에서 켠 가드도 Codex 세션의
도구 호출은 검사하지 않는다. 선택형 [교훈 단서 훅](../assets/adapters/lesson-cues/guide.md)도 같은 이유로
Claude Code 전용이고, 설치 흔적이 있으면 `doctor`가 `adapters.lesson_cues`를 보고만 한다.
Codex는 볼트의 Aside 조항을 따라 외부 CLI의 `aside repl`을 호출한다.
[공식 플러그인 구조](https://developers.openai.com/plugins/build/plugins),
[스킬](https://learn.chatgpt.com/docs/build-skills),
[AGENTS.md](https://learn.chatgpt.com/docs/agent-configuration/agents-md)

사용자 설정을 건드리지 않는 설치 검증은 저장소 루트에서 실행한다:

```text
python -X utf8 scripts/verify_codex_plugin.py
```

CLI가 PATH에 없으면 `--codex <실행 파일 경로>`를 추가한다. Windows에서는 일반 npm
런처의 네이티브 실행 파일을 찾아 사용한다. 사용자 제작 `.cmd`·`.bat` 런처처럼
해석할 수 없는 경우에는 `--codex`에 네이티브 `codex.exe` 경로를 지정한다. 검증기는 임시
`CODEX_HOME`에 이 배포본을 복사·설치하고 app-server의 스킬·훅 목록만 조회한 뒤
임시 디렉터리를 정리한다. 모델 턴을 만들거나 훅을 신뢰·실행하지 않는다.
볼트 엔진의 실제 읽기·검색·복구 동작은 별도 Python 테스트에서 검증한다:

```text
python -m unittest discover -s tests -v
python scripts/evaluate_recall.py
python scripts/evaluate_recall.py --fixture tests/fixtures/recall_experience
python scripts/evaluate_recall.py --fixture tests/fixtures/recall_advanced --compare
python scripts/evaluate_memory_workflows.py --backend deterministic
```

경험 fixture는 정답 없음과 오래된·오염된 근거의 검색 노출을 추가로 기록한다.
해당 노출 지표는 최종 답변 오류나 공격 성공률이 아니며, 기존 어휘 검색의
한계를 관찰하는 용도다. [연결 제안 helper](link-proposals.md)는 후보·해시·diff만
반환한다. 검증기는 이 helper와 사용 문서의 설치본도 원본과 대조한다. `doctor`의 어댑터 보고가 비교
기준으로 읽는 `vault_adapters.py`, 번들 deny zone 가드 스크립트 두 개, Aside 도우미 `aside-up.ps1`도
대조한다.

실제 모델이 초기화·마감을 수행하는 대화, 신뢰 후 자동 훅 실행, Codex의 출력
축약 동작은 통합 실세션으로 검증하지 않았다.
