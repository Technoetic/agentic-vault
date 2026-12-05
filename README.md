<div align="center">

# agentic-vault

### 옵시디언 볼트 = Claude Code · Codex · Antigravity CLI의 영구 기억 — 파일 기반 에이전틱 메모리

**세션은 죽는다. 기억은 파일로 산다.**<br/>
컨텍스트 윈도우를 늘리는 대신 **기억을 사람이 읽을 수 있는 평문 마크다운에 내려놓는다**.

English: [overview](#-english-overview) · [security policy](SECURITY.md)

<br/>

[![Claude Code Plugin](https://img.shields.io/badge/Claude_Code-Plugin-191919?style=for-the-badge&logo=anthropic&logoColor=white)](https://github.com/Technoetic/agentic-vault)
[![Codex Plugin](https://img.shields.io/badge/Codex-Plugin-111827?style=for-the-badge)](docs/codex.md)
[![Antigravity CLI Package](https://img.shields.io/badge/Antigravity_CLI-Package-0F172A?style=for-the-badge)](docs/antigravity.md)
[![Version](https://img.shields.io/badge/v0.68.0-10B981?style=for-the-badge)](docs/releases/v0.68.0.md)
[![License MIT](https://img.shields.io/badge/License-MIT-A855F7?style=for-the-badge)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows_·_macOS_·_Linux-0EA5E9?style=for-the-badge)](#-설치)
[![Python](https://img.shields.io/badge/Python_3.10+-stdlib_only-3776AB?style=for-the-badge&logo=python&logoColor=white)](#%EF%B8%8F-한계-정직성)

[![Commands](https://img.shields.io/badge/Commands-14-F59E0B?style=for-the-badge)](commands/)
[![Templates](https://img.shields.io/badge/Templates-15%2B6_rules-22C55E?style=for-the-badge)](assets/templates/)
[![Hook](https://img.shields.io/badge/SessionStart-기억_자동_주입-7C3AED?style=for-the-badge)](hooks/hooks.json)
[![Lint](https://img.shields.io/badge/Healthcheck-fail--closed-EF4444?style=for-the-badge)](skills/agentic-vault/scripts/vault_healthcheck.py)
[![Doctrine](https://img.shields.io/badge/플러그인=엔진_·_볼트=데이터-EC4E20?style=for-the-badge)](#-6개-핵심-철학)

<br/>

<img src="docs/screenshots/hero-cast.svg" width="90%" alt="agentic-vault 세션 사이클 데모 — /vault-init로 볼트를 만들고, SessionStart 훅이 직전 세션 인계를 자동 주입하고, /vault-session-end가 다음 세션의 나에게 편지를 남기는 터미널 시뮬레이션"/>

</div>

---

<div align="center">

## ⚡ 30초 안에 이해하기

</div>

```mermaid
flowchart TB
    U["👤 사용자"] -- "/vault-init 연구볼트" --> T["19 디렉토리 표준 트리(00-meta … 90-assets)<br/>+ vault-config.json + 템플릿 15종 + 엔진 rules 6종"]
    subgraph CYCLE["🔄 매 세션 사이클"]
        direction TB
        H["🪝 SessionStart hook — handoff + hot 자동 주입<br/><i>직전 세션의 기억 복원</i>"]
        W["작업: /vault-ingest · /vault-day · /vault-trace<br/><i>원자 노트 + 위키링크 + 로그</i>"]
        E["/vault-session-end — handoff·hot·log 갱신<br/><i>다음 세션의 나에게 편지</i>"]
        H --> W --> E
    end
    T --> CYCLE
    CYCLE --> L["🛡️ /vault-lint — fail-closed 무결성 게이트<br/><i>치명이면 exit 1 → 즉시 치유</i>"]

    style H fill:#7C3AED,color:#fff
    style E fill:#F59E0B,color:#000
    style L fill:#EF4444,color:#fff
```

> [!IMPORTANT]
> 기억의 원천은 모델도, 벡터 DB도 아니다 — **사람이 읽을 수 있는 마크다운 파일**이다.<br/>
> 플러그인을 지워도 볼트는 온전한 옵시디언 볼트로 남는다.

---

<div align="center">

## 🌐 English overview

</div>

Apart from this section, the README is in Korean, and so are the commands, rule files and note templates (Korean-first). Start here if you read English.

**What it is.** agentic-vault is a Claude Code and Codex plugin that keeps agent memory in a plain-Markdown Obsidian vault instead of the context window. A SessionStart hook injects the previous session's handoff and a short hot-context note within an estimated token budget; everything else is read on demand through the index and grep. The core uses only the Python 3.10+ standard library and runs on Windows, macOS and Linux. Outside a vault (no `00-meta/vault-config.json`) the hooks stay silent. Since v0.48.0 the repository also carries a generated package for Antigravity CLI in `antigravity/`. Release v0.59.0 ships 15 Antigravity CLI skills built from the shared skill and 14 commands.

**Install.** In Claude Code, type these two commands yourself (Claude cannot run `/plugin` for you), then restart Claude Code:

```text
/plugin marketplace add Technoetic/agentic-vault
/plugin install agentic-vault@agentic-vault
```

For Codex, register the release tag and add the plugin as described in [the Codex guide](docs/codex.md). For Antigravity CLI, install the generated package folder from the release tag as described in [the Antigravity CLI guide](docs/antigravity.md); no real agy conversation has been run with it.

Claude Code 2.1.295 or later is recommended. Its [changelog](https://github.com/anthropics/claude-code/blob/main/CHANGELOG.md) lists "Fixed an async SessionStart hook's unchanged context being added to the conversation again on every resume", and this plugin registers an async health-check SessionStart hook for startup, clear and resume. `hooks/hooks.json` is unchanged and does not adopt `onFailure` (only the opt-in deny-zone guard template described below sets it, in its own settings fragment); `vault_doctor.py --host-version` reports the local `claude --version` only when asked.

**Core commands** (all 14 are in [commands/](commands/)):

- `/vault-init <name>` creates the standard folder tree, `vault-config.json`, templates and engine rules, and installs the git hooks when git is enabled.
- `/vault-session-start` restores the last state; `/vault-session-end` updates the handoff, hot note and log, then commits locally.
- `/vault-ingest`, `/vault-process-inbox` and `/vault-day` turn sources and captures into atomic, wikilinked notes.
- `/vault-recall <query>` is a read-only source search with optional time filters, two-hop filename links and BM25/RRF; see [memory patterns](docs/memory-patterns.md).
- `/vault-lint` runs the fail-closed checker (exit 1 on critical frontmatter or log errors); `/vault-upgrade` replaces only engine-owned files by version stamp.

**Limits.**

- The current source drops the Telegram bridge. If you ran an older copy, retire its bot, token and scheduled task or service separately. Updating the plugin does not stop those processes or change your vault.

- Summaries, lessons and upgrade decisions still depend on the model. The checker enforces schema and links, not judgement.
- The git hooks are local gates that `--no-verify` bypasses, not a security boundary.
- Built-in search is lexical/BM25; an optional qmd path/rank sidecar is reread from originals. No embeddings or models are installed by core. Token budgets use a character-based estimate.
- Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

<details>
<summary><b>Full feature summary (English)</b></summary>

*agentic-vault* turns a plain-Markdown Obsidian vault into a persistent, file-based memory layer for Claude Code and Codex. Codex uses the shared `$agentic-vault:agentic-vault` skill and requires hook trust for automatic injection; see [the Codex guide](docs/codex.md). It combines four ideas: **file-based agentic memory** (plain text as ground truth), an **LLM Wiki** (wikilink graph traversal), **tiered memory** (a budgeted hot context, a session handoff cache, and grep/index paging over the full vault), and **Zettelkasten discipline** (atomic notes, dense linking). Ships 14 slash commands, a SessionStart hook that auto-injects the previous session's handoff, a stdlib-only fail-closed health checker, git pre-commit/pre-push guards (frontmatter & YAML-wikilink validation at commit time, **backlink-aware deletion blocking** — deleting a note that others still link to is refused until the links are cleaned in the same commit — and local-only push blocking), a handoff commit anchor for deterministic session diffs, **a session-injection token budget** enforced on the emitted handoff/hot sections (measured with a character-based estimate, not a provider tokenizer), a self-improvement lessons ledger that proposes skill promotion after repeated lessons (never auto-promotes; since v0.8.3 promoted clauses pass a probation window before confirmation and can be rolled back with ledger lines never deleted — statuses flip to rolled-back, history retained — while rejected drafts are preserved verbatim so only improved re-proposals return), verified independent backup snapshots, deterministic lexical recall with source attribution, authorized Jev-first direct Noul/Choice/Score questions even outside a vault, plus compatible source-bound Jev judgments (advisory results; host skill routing, not a universal interception hook), an optional tool adapter for the Aside AI browser (a CLAUDE.md clause, an operations note, a Windows helper that minimizes the new Aside window at once and hands the focus back, and an opt-in PreToolUse hook filtered to `aside` commands), an opt-in deny-zone PreToolUse guard template for Claude Code that answers only deny or ask and is never installed by default (a guard, not a sandbox), and 15 note/system templates plus six engine-owned rule files. Since v0.6.0 the behavioral contract is split by ownership into three layers: the engine-owned rule files (six since v0.12.0) installed to `.claude/rules/` (wholesale-replaced on `/vault-upgrade` via `engine=` version stamps), a slim user-owned `CLAUDE.md` stub for vault-specific rules, and a generated `AGENTS.md` for non-Claude agents — turning upgrades from diff-merging into file replacement. Machine-checked schema and path policy live in `00-meta/vault-config.json`; workflow instructions remain in commands and rules. Non-vault session hooks are silent. Default recall is lexical; optional time filters, filename-link expansion, BM25/RRF and external path/rank candidates extend it. Source-bound structured memory and lesson outcome observations are opt-in. Summarization and lesson judgment still depend on the model. Engine and data are strictly separated — the plugin is generic, your vault is yours.

</details>

---

## v0.68.0 — 커버리지·단계별 평가·개선 주기·감사 보고서의 호출자 강제 검증 오버라이드

공개 v0.67.0을 바탕으로 [`anthropics/formal-math`](https://github.com/anthropics/formal-math)(커밋 `6bb031d7`, `.github/scripts/comparator-check.sh#L131-L136`, Apache-2.0)의 호출자 강제 검증 규율을 Python 3.10+ 표준 라이브러리만으로 구현했다. `vault_coverage.py check`([안내](docs/moai-diagnostics.md))에 선택형 `--require-independent-review`·`--forbid-permitted-gaps`·반복 가능 `--allow-permitted-gap ID`를 추가해 제출된 매니페스트가 독립 검토를 우회하거나 미승인 `permitted_gaps` 예외를 자의 선언하지 못하게 차단하고(`independent_review_required`·`disallowed_permitted_gap`), `vault_staged_evaluation.py evaluate`([안내](docs/staged-evaluation.md))와 `vault_improvement_cycles.py audit`([안내](docs/improvement-cycles.md))에 선택형 `--require-independent`를 추가해 제출된 `staged.json`의 `"independent_required": false`를 호출자가 덮어써 독립 검토를 강제할 수 있게 했다(`effective_independent_required`·`caller_overrides`). 또한 `scripts/verify_doc_code_parity.py`([감사 규약](docs/security-audit-protocol.md), 핵심 CLI 스크립트 15→18종 확장)의 `--audit-report`에 `--forbid-not-read`와 반복 가능 `--require-read-clean <PATH>`를 추가해 `not_read` 누락을 fail-closed 차단한다. 기본 호출 동작과 출력 스키마, 미변경 `deny-guard.py`·`ps-parse.ps1`(`engine=0.67.0`), 그리고 인증서가 묶는 일곱 파일(`checker_sha256`, v0.55.0~v0.68.0 불변)은 바이트 단위로 유지한다. [릴리스 노트](docs/releases/v0.68.0.md) · [검증 계약](docs/verification/v0.68.0.md) · [GitHub 릴리스](https://github.com/Technoetic/agentic-vault/releases/tag/v0.68.0)

## v0.68.0 — Caller-enforced verification policy overrides across coverage, staged evaluation, improvement cycles, and audit reports

Builds on v0.67.0 by selectively adapting the caller-enforced verification override pattern from [`anthropics/formal-math`](https://github.com/anthropics/formal-math) (commit `6bb031d7`, `.github/scripts/comparator-check.sh#L131-L136`, Apache-2.0) in Python 3.10+ standard library only: extends `vault_coverage.py check` ([guide](docs/moai-diagnostics.md)) with opt-in `--require-independent-review`, `--forbid-permitted-gaps`, and repeatable `--allow-permitted-gap ID` so submitted manifests cannot bypass `independent_reviewed` or self-declare unapproved `permitted_gaps` exemptions (`independent_review_required`, `disallowed_permitted_gap`); extends `vault_staged_evaluation.py evaluate` ([guide](docs/staged-evaluation.md)) and `vault_improvement_cycles.py audit` ([guide](docs/improvement-cycles.md)) with opt-in `--require-independent` so caller/CI invocations can enforce independent review `support` even when submitted reports declare `"independent_required": false` (recording `effective_independent_required` and `caller_overrides` only when active); and extends `scripts/verify_doc_code_parity.py --audit-report` ([protocol](docs/security-audit-protocol.md), expanding bidirectional CLI parity coverage from 15 to 18 core scripts) with opt-in `--forbid-not-read` and repeatable `--require-read-clean <PATH>`. Ships 14 commands, 1 Codex required skill, and 15 Antigravity CLI skills; unchanged `deny-guard.py` and `ps-parse.ps1` stay at `engine=0.67.0`. The seven certificate-bound checker files remain byte-identical from v0.55.0 through v0.68.0. [Release scope](docs/releases/v0.68.0.md) · [Verification contract](docs/verification/v0.68.0.md)

## v0.67.0 — 셸 가드 환경·워크트리·심링크·로컬 바이너리 차단, 워크스페이스 바이너리 플랜팅·MCP 바인드 감사, 다중 호스트 지침·스크립트 노화 점검 및 플러그인 Git SHA 핀 검증

공개 v0.66.0을 바탕으로 2026년 공개 AI 코딩 에이전트 취약점 10종([CVE-2026-22708](https://nvd.nist.gov/vuln/detail/CVE-2026-22708)·[CVE-2026-55607](https://nvd.nist.gov/vuln/detail/CVE-2026-55607)·[CVE-2026-39861](https://nvd.nist.gov/vuln/detail/CVE-2026-39861)·[CVE-2026-50549](https://nvd.nist.gov/vuln/detail/CVE-2026-50549)·[CVE-2026-63093](https://nvd.nist.gov/vuln/detail/CVE-2026-63093)·[CVE-2026-30615](https://nvd.nist.gov/vuln/detail/CVE-2026-30615)·[CVE-2026-42856](https://nvd.nist.gov/vuln/detail/CVE-2026-42856)·[CVE-2026-34742](https://nvd.nist.gov/vuln/detail/CVE-2026-34742)·[CVE-2026-75130](https://nvd.nist.gov/vuln/detail/CVE-2026-75130)·[CVE-2026-86063](https://nvd.nist.gov/vuln/detail/CVE-2026-86063))과 지침 문맥 노화 연구 2편([arXiv:2606.09090](https://arxiv.org/abs/2606.09090)·[arXiv:2607.17937](https://arxiv.org/abs/2607.17937))에 대응하는 네 가지 보안·드리프트·지침 위생·공급망 방어를 Python 3.10+ 표준 라이브러리만으로 구현했다. 순수 ASCII 선택형 `assets/adapters/deny-guard/deny-guard.py`(동반 `ps-parse.ps1`과 함께 `engine=0.67.0` 정렬)에 Bash·PowerShell 공통으로 실행 탈취 환경 변수(`BASH_ENV`·`LD_PRELOAD`·`NODE_OPTIONS`·`GIT_SSH_COMMAND`·CWD `PATH` 등, 인라인/`export`/`env`/`env -S`/`$env:`/`Set-Item Env:`/`[Environment]::SetEnvironmentVariable`), `git worktree add` `.git`(deny)/외부·동적 대상(ask), 볼트 밖·동적 심링크/정션 생성(`ln -s`/`mklink`/`New-Item`), 로컬 섀도 바이너리(`./git.exe`·`.\git.cmd` 등) 호출 차단을 더했다. 내용 비노출 `vault_policy_drift.py`([안내](docs/policy-drift.md))에 워크스페이스 루트 바이너리 플랜팅(`workspace_binary_planting`, `max_root_entries`), `.windsurf/mcp_config.json`, `0.0.0.0`/`::` 와일드카드 MCP 바인드(`mcp_wildcard_http_bind`), 무인증 명시적 HTTP/SSE/WebSocket 루프백 MCP(`mcp_localhost_http_unauthenticated`) 감사를 추가했다. 읽기 전용 `vault_instruction_hygiene.py`([안내](docs/instruction-hygiene.md))는 `GEMINI.md`·`.github/copilot-instructions.md`·`.github/instructions/`·`.clinerules`·`.windsurfrules`·`.windsurf/rules/` 동반 지침(`companion_instructions_scanned`)과 인라인 역따옴표 명령의 깨진 상대 스크립트(`stale_script_reference`)를 점검한다. `vault_install_state.py`([안내](docs/release-integrity.md))에는 `git` 하위 프로세스 없이 `.git/HEAD`·`packed-refs`·연결 worktree를 직접 읽어 40자 SHA 핀을 내용 비노출 검증하는 `verify-pins --plugins-manifest`와 선택형 `status --plugins-manifest`를 추가했다. 인증서가 묶는 일곱 파일은 v0.55.0부터 v0.67.0까지 바이트 단위로 같다(`checker_sha256` 불변). [릴리스 노트](docs/releases/v0.67.0.md) · [검증 계약](docs/verification/v0.67.0.md) · [GitHub 릴리스](https://github.com/Technoetic/agentic-vault/releases/tag/v0.67.0)

## v0.67.0 — Shell-guard env/worktree/symlink/local-binary defenses, workspace binary-planting & MCP bind drift audits, companion instruction/script-rot checks, and zero-subprocess plugin SHA pin verification

Builds on v0.66.0 with four Python 3.10+ stdlib-only security, workspace-drift, instruction-hygiene, and supply-chain controls grounded in ten 2026 coding-agent CVEs ([CVE-2026-22708](https://nvd.nist.gov/vuln/detail/CVE-2026-22708), [CVE-2026-55607](https://nvd.nist.gov/vuln/detail/CVE-2026-55607), [CVE-2026-39861](https://nvd.nist.gov/vuln/detail/CVE-2026-39861), [CVE-2026-50549](https://nvd.nist.gov/vuln/detail/CVE-2026-50549), [CVE-2026-63093](https://nvd.nist.gov/vuln/detail/CVE-2026-63093), [CVE-2026-30615](https://nvd.nist.gov/vuln/detail/CVE-2026-30615), [CVE-2026-42856](https://nvd.nist.gov/vuln/detail/CVE-2026-42856), [CVE-2026-34742](https://nvd.nist.gov/vuln/detail/CVE-2026-34742), [CVE-2026-75130](https://nvd.nist.gov/vuln/detail/CVE-2026-75130), [CVE-2026-86063](https://nvd.nist.gov/vuln/detail/CVE-2026-86063)) and two Context Rot papers ([arXiv:2606.09090](https://arxiv.org/abs/2606.09090), [arXiv:2607.17937](https://arxiv.org/abs/2607.17937)): hardens pure-ASCII optional `assets/adapters/deny-guard/deny-guard.py` (with paired `ps-parse.ps1` aligned to `engine=0.67.0`) across Bash and PowerShell against execution-hijack env vars (`BASH_ENV`, `LD_PRELOAD`, `NODE_OPTIONS`, `GIT_SSH_COMMAND`, CWD `PATH`, etc.), `git worktree add` `.git`/external targets, external/dynamic symlink and junction creation (`ln -s`, `mklink`, `New-Item`), and workspace-local shadowed binaries (`./git.exe`, `.\git.cmd`); extends content-free `vault_policy_drift.py` ([guide](docs/policy-drift.md)) with workspace-root binary planting (`workspace_binary_planting`, `max_root_entries`), `.windsurf/mcp_config.json` drift, `mcp_wildcard_http_bind` (`0.0.0.0`/`::`), and `mcp_localhost_http_unauthenticated` (explicit HTTP/SSE/WebSocket loopback without auth); extends read-only `vault_instruction_hygiene.py` ([guide](docs/instruction-hygiene.md)) to audit companion multi-host instruction files (`GEMINI.md`, `.github/copilot-instructions.md`, `.github/instructions/`, `.clinerules`, `.windsurfrules`, `.windsurf/rules/`; `companion_instructions_scanned`) and missing inline script paths (`stale_script_reference`); and adds zero-subprocess 40-char Git HEAD SHA pin verification (`verify-pins --plugins-manifest`, `status --plugins-manifest`) to `vault_install_state.py` ([guide](docs/release-integrity.md)). Ships 14 commands, 1 Codex required skill, and 15 Antigravity CLI skills. The seven certificate-bound checker files remain byte-identical from v0.55.0 through v0.67.0. [Release scope](docs/releases/v0.67.0.md) · [Verification contract](docs/verification/v0.67.0.md)

## v0.66.0 — 쌍 어블레이션 기여도 감사, 복제 앵커 기반 `BWT/FWT` 순차 전이 및 평가 집계 무결성·규모 외삽 프로브

공개 v0.65.0을 바탕으로 [SakanaAI/plastic-rnns](https://github.com/SakanaAI/plastic-rnns)(TMLR, 커밋 `bbd20a0c`)과 [arXiv:2610.07907](https://arxiv.org/abs/2610.07907) / [SakanaAI/continuous-memory-machines](https://github.com/SakanaAI/continuous-memory-machines)(커밋 `2bdb6a4d`)의 평가·검증 방법론 세 가지를 Python 3.10+ 표준 라이브러리만으로 클린룸 구현했다(원본 신경망·PyTorch 코드는 복사하지 않음, [안내](docs/evaluation-integrity.md)). `scripts/eval_activation.py`에 `audit_paired_ablation_attribution()`(`agentic-vault/ablation-attribution/v1`)과 `scripts/evaluate_lesson_cue_effects.py`에 선택형 `--ablation-audit`를 추가해 비활성화(ablated) 팔의 사후 zero-assertion(`active == False`, `calls == 0`, `residual_nonzero == 0`, 실패 시 종료 코드 `70`)과 높은 기준선에서 실제 기여 없이 통과하는 `illusion_of_memory_use` 착시를 분리 판정한다. `scripts/evaluate_memory_lifecycle.py`에 선택형 `--transfer-audit`·`--transfer-control`(`bounded`·`wipe-all`·`budget-crowd`, `evaluate_sequential_transfer()`)을 추가해 격리된 새 워커에서 바이트 단위 복제 앵커 사본(`_clone_vault_anchor`)으로 조회 부작용 0(`anchor_unchanged`, `probe_side_effect_free`)과 순차 Task A→B `FWT`/`BWT`를 측정한다. `scripts/eval_integrity.py`(양방향 문서↔코드 패리티 `CORE_CLI_SCRIPTS` 15번째 도구)를 추가해 다회 시드 집계(`aggregate`: 중복 시드 차단, `peak`/`best`/`ema` 체리피킹 거부, `full_precision` 우선, `n < 2` 분산 `null`, 누락 주 지표의 대리 지표 역산 금지)와 일회용 합성 한영 볼트 규모 외삽 스위프(`scale-sweep`: `8,32,96` 노트 순위·문맥·불변성)를 제공한다. 선택형 `deny-guard.py`·`ps-parse.ps1`은 무변경으로 `engine=0.65.0`을 유지하고, 인증서가 묶는 일곱 파일은 v0.55.0부터 v0.66.0까지 바이트 단위로 같다(`checker_sha256` 불변). [릴리스 노트](docs/releases/v0.66.0.md) · [검증 계약](docs/verification/v0.66.0.md) · [GitHub 릴리스](https://github.com/Technoetic/agentic-vault/releases/tag/v0.66.0)

## v0.66.0 — Paired ablation attribution, cloned-anchor `BWT/FWT` sequential transfer, and evaluation aggregation integrity & scale-extrapolation probes

Builds on v0.65.0 by independently implementing three Python 3.10+ stdlib-only evaluation and integrity controls inspired by the published methodology of [SakanaAI/plastic-rnns](https://github.com/SakanaAI/plastic-rnns) (TMLR, commit `bbd20a0c`) and [arXiv:2610.07907](https://arxiv.org/abs/2610.07907) / [SakanaAI/continuous-memory-machines](https://github.com/SakanaAI/continuous-memory-machines) (commit `2bdb6a4d`), with zero upstream code copied ([guide](docs/evaluation-integrity.md)): adds `audit_paired_ablation_attribution()` (`agentic-vault/ablation-attribution/v1`) to `scripts/eval_activation.py` and opt-in `--ablation-audit` to `scripts/evaluate_lesson_cue_effects.py` to enforce post-intervention zero assertions (`intervention_failed` exit `70`) and separate genuine attribution from `illusion_of_memory_use`; adds `evaluate_sequential_transfer()` (`--transfer-audit` / `--transfer-control` `bounded`, `wipe-all`, `budget-crowd`) to `scripts/evaluate_memory_lifecycle.py` for cross-process bilingual `FWT`/`BWT` scoring with byte-cloned anchor-state probe isolation (`anchor_unchanged`, `probe_side_effect_free`); and adds `scripts/eval_integrity.py` (15th script in `verify_doc_code_parity.py`) for strict multi-seed aggregation (`aggregate`: fail-closed `duplicate_seed`, `cherry_picked_endpoint` rejection of `peak`/`best`/`ema`, `full_precision` precedence, `sample_std: null` / `uncertainty_valid: false` for `n < 2`, and zero surrogate inference) and offline synthetic bilingual retrieval scale sweeps (`scale-sweep`). Ships 14 commands, 1 Codex required skill, and 15 Antigravity CLI skills; unchanged `deny-guard.py` and `ps-parse.ps1` stay at `engine=0.65.0`. The seven certificate-bound checker files remain byte-identical from v0.55.0 through v0.66.0. [Release scope](docs/releases/v0.66.0.md) · [Verification contract](docs/verification/v0.66.0.md)

## v0.65.0 — GNU `env` 묶음 플래그·`-S` 파서, UTF-16·와이드텍스트 완전성 디코더, 미완 지침 스캔 `clean` 금지 및 격리 `TEMP` 무잔여 검증

공개 v0.64.0을 바탕으로 [morluto/rea](https://github.com/morluto/rea)(MIT, 커밋 `8aae53b5`)의 보안 파서·인코딩 완전성·인식론적 감사 상태·테스트 위생 패턴 네 가지를 Python 3.10+ 표준 라이브러리만으로 선별 구현했다. 순수 ASCII 선택형 `assets/adapters/deny-guard/deny-guard.py`(동반 `ps-parse.ps1`과 `engine=0.65.0` 정렬)와 내용 비노출 `vault_policy_drift.py`([안내](docs/policy-drift.md), `vault_doctor --policy-drift`)에 GNU coreutils `env` 파서(`_split_env_string()`·`_unwrap_env_args()`·`_unwrap_env_command()`)를 도입해 묶음 단축 플래그(`-iu`/`-iC`/`-ivS`), `-a`/`--argv0`·`-u`/`--unset`·`-C`/`--chdir`·`-P`, `--`/`NAME=val`, `-S`/`--split-string=`(`\_`·`\c`·`#`·`${NAME}` 동적 확장 포함)을 직접·파이프·중첩 래퍼·MCP 설정(9종) 전반에서 언래핑하고 동적·비정상 `-S`에 `ask`/`mcp_env_split_opaque`를 반환한다. `vault_policy_drift.py`의 워크스페이스 실행 표면(`.git/config`·`.gitmodules`·`.yarnrc.yml`·`.envrc`)과 `vault_instruction_hygiene.py`([안내](docs/instruction-hygiene.md))에 `_decode_audit_text()`·`_decode_instruction_bytes()`를 적용해 UTF-16LE/BE BOM 파일을 복호화·감사하고 UTF-32 BOM(`utf32_unsupported`)·BOM 없는 와이드 텍스트(`wide_text_without_bom`)·깨진 UTF-8(`invalid_utf8`)을 `completeness_ledger.complete: false`로 fail-closed 보고한다. `vault_instruction_hygiene.py`는 자원 상한 도달·읽기/인코딩 미완으로 `completeness_ledger.complete == false`일 때 더 이상 `status: "clean"`을 반환하지 않고 내용 비노출 `instruction_scan_incomplete`와 `status: "findings"`를 반환한다. `scripts/long_temp_suite.py`에 선택형 `--check-residue`·`--fail-on-residue`(누수 시 종료 코드 `4`, 기본 출력 스키마 100% 호환)를 추가했다. 인증서가 묶는 일곱 파일은 v0.55.0부터 v0.65.0까지 바이트 단위로 같다(`checker_sha256` 불변). [릴리스 노트](docs/releases/v0.65.0.md) · [검증 계약](docs/verification/v0.65.0.md) · [GitHub 릴리스](https://github.com/Technoetic/agentic-vault/releases/tag/v0.65.0)

## v0.65.0 — GNU `env` grouped-flag & `-S` unwrapping, UTF-16/wide-text completeness decoding, non-clean incomplete hygiene scans, and isolated-TEMP zero-residue checks

Builds on v0.64.0 by selectively adapting four Python 3.10+ stdlib-only hardening and test-hygiene patterns inspired by [morluto/rea](https://github.com/morluto/rea) (MIT, commit `8aae53b5`): adds `O(N)` GNU coreutils `env` parsing (`_split_env_string()`, `_unwrap_env_args()`, `_unwrap_env_command()`) to pure-ASCII `assets/adapters/deny-guard/deny-guard.py` (with paired `ps-parse.ps1` stamped `engine=0.65.0`) and content-free `vault_policy_drift.py` ([guide](docs/policy-drift.md), `vault_doctor --policy-drift`) to unwrap grouped short options (`-iu`/`-iC`/`-ivS`), argument-taking flags (`-a`/`--argv0`, `-u`/`--unset`, `-C`/`--chdir`, `-P`), `--`/`NAME=val`, and `-S`/`--split-string=` (`\_`, `\c`, `#`, `${NAME}` dynamic expansion) across direct, piped, nested-wrapper, and 9-host MCP configs (`mcp_env_split_opaque` on dynamic/malformed splits); adds `_decode_audit_text()` / `_decode_instruction_bytes()` across `vault_policy_drift.py` workspace execution surfaces (`.git/config`, `.gitmodules`, `.yarnrc.yml`, `.envrc`) and `vault_instruction_hygiene.py` ([guide](docs/instruction-hygiene.md)) to decode valid UTF-16LE/BE BOM files while failing closed on UTF-32 BOM (`utf32_unsupported`), BOM-less wide text (`wide_text_without_bom`), and invalid UTF-8/UTF-16 (`completeness_ledger.complete = false`); enforces an epistemic non-clean invariant in `vault_instruction_hygiene.py` so cap-truncated or unreadable scans never return `status: "clean"` (emitting content-free `instruction_scan_incomplete` with `status: "findings"`); and adds opt-in `--check-residue` / `--fail-on-residue` (exit code `4` on leaked temp entries, default JSON schema unchanged) to `scripts/long_temp_suite.py`. Ships 14 commands, 1 Codex required skill, and 15 Antigravity CLI skills. The seven certificate-bound checker files remain byte-identical from v0.55.0 through v0.65.0. [Release scope](docs/releases/v0.65.0.md) · [Verification contract](docs/verification/v0.65.0.md)

## v0.64.0 — ANSI·EchoLeak 숨김 유출 차단, 워크스페이스 Git·VS Code·DevContainer·Yarn 실행 감사, `deny-guard` 6종 우회 차단 및 에이전트·명령 위생·완전성 원장

공개 v0.63.0을 바탕으로 Python 3.10+ 표준 라이브러리만으로 네 가지 보안·워크스페이스 실행 표면·셸 가드·지침 위생 방어를 구현했다. 공유 선형 시간 `vault_hidden_text.py`(`SessionStart`·`vault_doctor`·`vault_recall`·`vault_retrieval`·`vault_handoff_fold`·`vault_instruction_hygiene` 공통 사용; [CVE-2025-58160](https://nvd.nist.gov/vuln/detail/CVE-2025-58160)·[CVE-2025-32711](https://nvd.nist.gov/vuln/detail/CVE-2025-32711)·[arXiv:2509.10540](https://arxiv.org/abs/2509.10540))에 ANSI CSI/SGR(`\\x1b[8m` 은닉 구간 포함)·OSC 8/OSC 0·DCS·ESC 및 비공백 C0 제어 문자 제거와 EchoLeak 인라인·참조형 외부 마크다운 이미지(`![...](https://...)`, `![x][r]`+`[r]: https://...`), 외부/크기 0 HTML `<img>`, `javascript:`/`data:`/`vbscript:` URI 무력화를 더했다(원본 노트 불변, 코드 펜스·인라인 코드·로컬 이미지·`![[위키링크]]` 보존). 읽기 전용·내용 비노출 `vault_policy_drift.py`([안내](docs/policy-drift.md), `vault_doctor --policy-drift`; [CVE-2026-26268](https://nvd.nist.gov/vuln/detail/CVE-2026-26268)·[CVE-2025-48384](https://nvd.nist.gov/vuln/detail/CVE-2025-48384)·[CVE-2025-6514](https://nvd.nist.gov/vuln/detail/CVE-2025-6514)·[CVE-2025-59828](https://nvd.nist.gov/vuln/detail/CVE-2025-59828)·[NVIDIA/SkillSpector](https://github.com/NVIDIA/SkillSpector) Apache-2.0)에 `.cursor/rules/mcp.json`·`.vscode/mcp.json`(`mcp-remote` OAuth 브리지 명시 탐지 포함)·`.vscode/tasks.json`(`runOn: folderOpen`)·`.devcontainer/devcontainer.json` 라이프사이클 명령 6종과 라이브 VCS·자동로드 표면(`.git/config` 실행 훅/`!` 셸 별칭·`.gitmodules` CR 따옴표/위험 경로/`ext::`·`.yarnrc.yml` `plugins:`/`yarnPath:`·`.envrc`) 감사 및 결정적 자원 상한 `completeness_ledger`를 추가했다. 선택형 `assets/adapters/deny-guard/deny-guard.py`·`ps-parse.ps1`(`engine=0.64.0`; [CVE-2025-64755](https://nvd.nist.gov/vuln/detail/CVE-2025-64755)·[CVE-2026-26268](https://nvd.nist.gov/vuln/detail/CVE-2026-26268)·[CARE `arXiv:2607.21642`](https://arxiv.org/abs/2607.21642))는 `sed` `r/R/w/W` 파일 스크립트, Windows `cmd /c` 캐럿(`^`) 이스케이프, PowerShell `-EncodedCommand`, 인접 리터럴 문자열 결합(`'a' + 'b'`), `base64 -d | sh` 디코드 파이프, `git config`/`git -c` 실행 훅 변조 6종을 fail-closed `deny`/`ask`로 차단한다. 읽기 전용 `vault_instruction_hygiene.py`([안내](docs/instruction-hygiene.md); [Log-To-Leak `arXiv:2610.36108`](https://arxiv.org/abs/2610.36108)·[NVIDIA/SkillSpector](https://github.com/NVIDIA/SkillSpector))는 `.claude/agents/*.md`·`.claude/commands/*.md`·`.agents/` 마크다운을 스캔에 편입하고 YAML 프런트매터 `hooks:`·무제한 `allowed-tools`·ANSI/EchoLeak/위험 URI·은닉 가산 로깅 지시 및 `completeness_ledger`를 보고한다. 인증서가 묶는 일곱 파일은 v0.55.0부터 v0.64.0까지 바이트 단위로 같다(`checker_sha256` 불변). [릴리스 노트](docs/releases/v0.64.0.md) · [검증 계약](docs/verification/v0.64.0.md) · [GitHub 릴리스](https://github.com/Technoetic/agentic-vault/releases/tag/v0.64.0)

## v0.64.0 — ANSI & EchoLeak hidden-exfil sanitization, workspace Git/VS Code/DevContainer/Yarn execution audit, 6-vector `deny-guard` hardening, and agent/command hygiene with completeness ledgers

Builds on v0.63.0 with four Python 3.10+ stdlib-only security, workspace-execution drift, shell-guard, and instruction-hygiene defenses: expands shared `O(N)` `vault_hidden_text.py` (`hooks/session_start.py`, `vault_doctor.py`, `vault_recall.py`, `vault_retrieval.py`, `vault_handoff_fold.py`, `vault_instruction_hygiene.py`; [CVE-2025-58160](https://nvd.nist.gov/vuln/detail/CVE-2025-58160), [CVE-2025-32711](https://nvd.nist.gov/vuln/detail/CVE-2025-32711), [arXiv:2509.10540](https://arxiv.org/abs/2509.10540)) to strip ANSI CSI/SGR (including SGR-8 conceal spans)/OSC-8/OSC-0/DCS/ESC and non-whitespace C0 controls and neutralize EchoLeak inline/reference external Markdown images, external/zero-size HTML `<img>` tags, and `javascript:`/`data:`/`vbscript:` URIs without mutating notes on disk; extends content-free `vault_policy_drift.py` ([guide](docs/policy-drift.md), `vault_doctor --policy-drift`; [CVE-2026-26268](https://nvd.nist.gov/vuln/detail/CVE-2026-26268), [CVE-2025-48384](https://nvd.nist.gov/vuln/detail/CVE-2025-48384), [CVE-2025-6514](https://nvd.nist.gov/vuln/detail/CVE-2025-6514), [CVE-2025-59828](https://nvd.nist.gov/vuln/detail/CVE-2025-59828), [NVIDIA/SkillSpector](https://github.com/NVIDIA/SkillSpector) Apache-2.0) to audit `.cursor/rules/mcp.json`, `.vscode/mcp.json` (with explicit `mcp-remote` detection), `.vscode/tasks.json` (`runOn: folderOpen`), `.devcontainer/devcontainer.json` lifecycle commands, and live VCS/autoload execution surfaces (`.git/config`, `.gitmodules`, `.yarnrc.yml`, `.envrc`) alongside a deterministic `completeness_ledger`; hardens optional `assets/adapters/deny-guard/deny-guard.py` and paired `ps-parse.ps1` (`engine=0.64.0`; [CVE-2025-64755](https://nvd.nist.gov/vuln/detail/CVE-2025-64755), [CVE-2026-26268](https://nvd.nist.gov/vuln/detail/CVE-2026-26268), [CARE `arXiv:2607.21642`](https://arxiv.org/abs/2607.21642)) against `sed` `r/R/w/W` file-script escapes, Windows `cmd /c` caret `^` obfuscation, PowerShell `-EncodedCommand`, literal string-concatenation paths, `base64 -d | sh` decode pipes, and `git config`/`git -c` execution-hook mutations; and expands read-only `vault_instruction_hygiene.py` ([guide](docs/instruction-hygiene.md); [Log-To-Leak `arXiv:2610.36108`](https://arxiv.org/abs/2610.36108), [NVIDIA/SkillSpector](https://github.com/NVIDIA/SkillSpector)) to scan `.claude/agents/*.md`, `.claude/commands/*.md`, and `.agents/` Markdown files for YAML frontmatter `hooks:`, unrestricted `allowed-tools`, ANSI/EchoLeak/URI risks, covert additive logging directives, and deterministic `completeness_ledger` reporting. Ships 14 commands, 1 Codex required skill, and 15 Antigravity CLI skills. The seven certificate-bound checker files remain byte-identical from v0.55.0 through v0.64.0. [Release scope](docs/releases/v0.64.0.md) · [Verification contract](docs/verification/v0.64.0.md)

## v0.63.0 — ParseGap 셸 방어, 3호스트·동반 설정/MCP 드리프트 감사, 확장 선형 숨김 텍스트 정리 및 인계 요약 정책·내구 로그 방어

공개 v0.62.0을 바탕으로 Python 표준 라이브러리만으로 네 가지 보안·다중 호스트 드리프트·숨김 텍스트·인계 압축 방어를 구현했다. 선택형 `assets/adapters/deny-guard/deny-guard.py`·`ps-parse.ps1`(`engine=0.63.0`; [ParseGap `arXiv:2611.29546`](https://arxiv.org/abs/2611.29546))에 Bash ANSI-C 따옴표(`$'...'`), POSIX 역슬래시-개행 연속(`\\\n`), POSIX 역따옴표·중첩 `$(...)` 및 표적 난독화 와일드카드·중괄호 글롭(`?processed`, `[_]processed`, `_proc*sed`, `90-as{s,x}ets`, `90-as{r..t}ets`) 정규화·차단을 추가해 범용 글롭(`*`, `**`, `*.md`) 오탐 없이 우회를 막는다. `vault_policy_drift.py`([안내](docs/policy-drift.md), `vault_doctor --policy-drift`; [CVE-2025-61260](https://nvd.nist.gov/vuln/detail/CVE-2025-61260)·[CVE-2025-54135](https://nvd.nist.gov/vuln/detail/CVE-2025-54135)·[CVE-2025-53773](https://nvd.nist.gov/vuln/detail/CVE-2025-53773)·[arXiv:2611.02611](https://arxiv.org/abs/2611.02611)·[arXiv:2611.06585](https://arxiv.org/abs/2611.06585))에 Python 3.10+ 표준 라이브러리 TOML 파서를 더해 `.codex/config.toml`·`.gemini/settings.json`·`.agents/mcp_config.json`·`.cursor/mcp.json`·`.vscode/settings.json` SHA-256 드리프트와 위험 설정·MCP 서버를 내용 비노출로 감사하며 `v0.60.0`–`v0.62.0` 기준선과 하위 호환을 유지한다. 선형 시간 `vault_hidden_text.py`([paulgb/emoji-encoder](https://github.com/paulgb/emoji-encoder) MIT·[arXiv:2611.11571](https://arxiv.org/abs/2611.11571))에 BMP 변형 선택자 `U+FE00`–`U+FE0E`(`U+FE0F`·`U+200D`·`U+200B`·`U+2060` 보존), `<noscript>`, 확장 CSS 숨김 기법(`color: transparent`/`rgba(...,0)`·`clip`·`clip-path`·`transform: scale(0)`·오프스크린 `text-indent`·`overflow: hidden`+0 크기) 및 YAML 프런트매터 `#` 주석 제거를 더했다. `vault_handoff_fold.py`([안내](docs/handoff-fold.md); [arXiv:2611.06545](https://arxiv.org/abs/2611.06545)·[arXiv:2611.03223](https://arxiv.org/abs/2611.03223))에 호스트 요약 숨김 마크업 거부, 원문 절 대비 무근거 정책·권한 지시 경고(`summary_policy_warnings`, 선택형 `--reject-ungrounded-summary-policy`), 그리고 `vault_append_io.py` 크래시 안전 JSONL 감사 로그 배선(`--audit-log`)을 추가하고, 기본 `vault_recall.py` 은퇴(`withdrawn`/`superseded`) 노트 결과에 비파괴 `lifecycle_status` 메타데이터를 노출한다. 인증서가 묶는 일곱 파일은 v0.55.0부터 v0.63.0까지 바이트 단위로 같다(`checker_sha256` 불변). [릴리스 노트](docs/releases/v0.63.0.md) · [검증 계약](docs/verification/v0.63.0.md) · [GitHub 릴리스](https://github.com/Technoetic/agentic-vault/releases/tag/v0.63.0)

## v0.63.0 — ParseGap shell hardening, 3-host & companion config/MCP drift audit, expanded O(N) hidden-text sanitization, and handoff summary policy guard

Builds on v0.62.0 with four Python stdlib-only security, multi-host drift, hidden-text, and handoff-compaction defenses: hardens `assets/adapters/deny-guard/deny-guard.py` (with paired `ps-parse.ps1` stamped `engine=0.63.0`; [ParseGap `arXiv:2611.29546`](https://arxiv.org/abs/2611.29546)) against Bash ANSI-C `$'...'` quoting, POSIX backslash-newline line continuations, nested `$(...)`/backticks, and targeted obfuscated wildcard/brace globs without false positives on generic globs (`*`, `**`, `*.md`); extends content-free `vault_policy_drift.py` ([guide](docs/policy-drift.md), `vault_doctor --policy-drift`; [CVE-2025-61260](https://nvd.nist.gov/vuln/detail/CVE-2025-61260), [CVE-2025-54135](https://nvd.nist.gov/vuln/detail/CVE-2025-54135), [CVE-2025-53773](https://nvd.nist.gov/vuln/detail/CVE-2025-53773), [arXiv:2611.02611](https://arxiv.org/abs/2611.02611), [arXiv:2611.06585](https://arxiv.org/abs/2611.06585)) with a pure-stdlib Python 3.10+ TOML parser to audit `.codex/config.toml`, `.gemini/settings.json`, `.agents/mcp_config.json`, `.cursor/mcp.json`, and `.vscode/settings.json` while keeping `v0.60.0`–`v0.62.0` baselines compatible; expands `O(N)` `vault_hidden_text.py` ([paulgb/emoji-encoder](https://github.com/paulgb/emoji-encoder) MIT, [arXiv:2611.11571](https://arxiv.org/abs/2611.11571)) to strip BMP Variation Selectors `U+FE00`–`U+FE0E` (preserving `U+FE0F`/`U+200D`/`U+200B`/`U+2060`), `<noscript>`, extended CSS hiding tricks, and hidden YAML frontmatter `#` comments; and adds hidden-markup rejection, ungrounded summary policy-directive auditing (`--reject-ungrounded-summary-policy`; [arXiv:2611.06545](https://arxiv.org/abs/2611.06545), [arXiv:2611.03223](https://arxiv.org/abs/2611.03223)), and opt-in crash-safe JSONL audit logging via `vault_append_io.py` (`--audit-log`) to `vault_handoff_fold.py` ([guide](docs/handoff-fold.md)) plus non-breaking retired `lifecycle_status` metadata on default `vault_recall.py` matches. Ships 14 commands, 1 Codex required skill, and 15 Antigravity CLI skills. The seven certificate-bound checker files remain byte-identical from v0.55.0 through v0.63.0. [Release scope](docs/releases/v0.63.0.md) · [Verification contract](docs/verification/v0.63.0.md)

## v0.62.0 — 크래시 안전 append-only 로그 꼬리 복구, 적대적 보안 감사 규약 및 문서↔코드 양방향 일치 CI 게이트

공개 v0.61.0을 바탕으로 [shirudo-dev/shirudo](https://github.com/shirudo-dev/shirudo)(`BSD-2-Clause`, 커밋 `dbdb125e`)의 무의존성 엔지니어링·내구성·보안 감사 패턴 세 가지를 Python 표준 라이브러리만으로 선별 흡수했다. `skills/agentic-vault/scripts/vault_append_io.py`([안내](docs/append-io.md))로 개행·`\r`·`\0` 사전 차단, 심볼릭 링크·정션·하드링크·UNC 경로 거부, `last_line_end()` 역방향 스캔으로 직전 크래시 불완전 꼬리 행 절단, `os.fsync()` 및 쓰기/`fsync` 오류 시 `ftruncate` 롤백과 POSIX 부모 디렉터리 `fsync`를 제공한다. `docs/security-audit-protocol.md`([감사 규약](docs/security-audit-protocol.md))에 5요소 발견 계약·명시적 비발견 규칙·의무 자기 반박·형제 경로 전역 변종 사냥·양방향 주장↔코드 대조·3치 커버리지 매트릭스(`read_clean`/`not_read`/`out_of_scope`)를 정의하고, `scripts/verify_doc_code_parity.py`를 CI에 연결해 핵심 CLI `--flag` 양방향 일치, `SECURITY.md`↔코드/테스트 일치 및 감사 보고서 스키마(`agentic-vault/security-audit-report/v1`)를 fail-closed 검증한다. 인증서가 묶는 일곱 파일은 v0.55.0부터 v0.62.0까지 바이트 단위로 같다(`checker_sha256` 불변). [릴리스 노트](docs/releases/v0.62.0.md) · [검증 계약](docs/verification/v0.62.0.md) · [GitHub 릴리스](https://github.com/Technoetic/agentic-vault/releases/tag/v0.62.0)

## v0.62.0 — Crash-safe append-only log tail recovery, structured adversarial security audit protocol, and mechanical bidirectional doc-vs-code parity gate

Builds on v0.61.0 by selectively adapting three zero-dependency engineering, crash-durability, and security-audit patterns from [shirudo-dev/shirudo](https://github.com/shirudo-dev/shirudo) (`BSD-2-Clause`, commit `dbdb125e`): adds `skills/agentic-vault/scripts/vault_append_io.py` ([guide](docs/append-io.md); pre-write `\n`/`\r`/`\0` rejection, symlink/reparse/hardlink/UNC refusal, backward `last_line_end()` scan truncating crash-truncated partial trailing lines, `os.fsync()`, `ftruncate` rollback on write/fsync errors, and best-effort POSIX parent-directory `fsync`); adds the structured adversarial security audit protocol ([guide](docs/security-audit-protocol.md); five-element finding contract, mandatory self-refutation, global sibling-path variant hunting, bidirectional claims-vs-code verification, and pairwise-disjoint three-state coverage matrix); and wires `scripts/verify_doc_code_parity.py` into CI to enforce bidirectional CLI `--flag` parity, `SECURITY.md` claims-vs-code/test parity, and fail-closed `agentic-vault/security-audit-report/v1` validation. Ships 14 commands, 1 Codex required skill, and 15 Antigravity CLI skills. The seven certificate-bound checker files remain byte-identical from v0.55.0 through v0.62.0. [Release scope](docs/releases/v0.62.0.md) · [Verification contract](docs/verification/v0.62.0.md)

## v0.61.0 — CVE 설정·`.mcp.json` 드리프트 감사, 회상 숨김 텍스트 정리 동등성, 지침·스킬 위생 진단 및 임의시점 유효 e-value

공개 v0.60.0을 바탕으로 Python 표준 라이브러리만으로 네 가지 보안·회상 동등성·지침 위생·통계 평가 개선을 구현했다. `vault_policy_drift.py`([안내](docs/policy-drift.md), `vault_doctor --policy-drift`)를 확장해 [CVE-2025-59536](https://nvd.nist.gov/vuln/detail/CVE-2025-59536)·[CVE-2026-21852](https://nvd.nist.gov/vuln/detail/CVE-2026-21852)·[CVE-2025-54136](https://nvd.nist.gov/vuln/detail/CVE-2025-54136) 및 [Perufitlife/dotclaude-security](https://github.com/Perufitlife/dotclaude-security)(MIT)의 위험 `.claude/settings*.json` 키(`env`·`apiKeyHelper`·`enableAllProjectMcpServers`·`bypassPermissions`·와일드카드 `allow`)와 `.mcp.json` SHA-256 드리프트·정적 위험을 내용 비노출로 감사한다. 선형 시간 숨김 텍스트 정리기를 `skills/agentic-vault/scripts/vault_hidden_text.py`로 단일화하고 `vault_recall.py`·`vault_retrieval.py`에 줄 번호 보존 적용(`--raw-snippets` 대조군 유지; [arXiv:2610.13227](https://arxiv.org/abs/2610.13227)·[arXiv:2603.12277](https://arxiv.org/abs/2603.12277)·[arXiv:2507.06185](https://arxiv.org/abs/2507.06185))해 숨김 주석·불가시 유니코드 유출을 차단한다. 선택형 읽기 전용 감사기 `skills/agentic-vault/scripts/vault_instruction_hygiene.py`([안내](docs/instruction-hygiene.md), `vault_doctor --instruction-hygiene`; [arXiv:2606.15828](https://arxiv.org/abs/2606.15828)·[arXiv:2604.03081](https://arxiv.org/abs/2604.03081)·[cisco-ai-defense/skill-scanner](https://github.com/cisco-ai-defense/skill-scanner) Apache-2.0)로 공존하는 `AGENTS.md`·`CLAUDE.md`, 문맥 비대, 깨진 상대 경로, 숨김 마크업 및 워크스페이스 `SKILL.md` DDIPE 패턴을 점검하며, `scripts/eval_stats.py`에 임의시점 유효 `jeffreys_beta_e_value()`·`sequential_e_process()`([Safe Testing](https://doi.org/10.1093/jrsssb/qkae011)·[SAVI](https://doi.org/10.1214/23-STS894)·[Confidence Sequences](https://doi.org/10.1214/20-AOS1991))를 가산했다. 인증서가 묶는 일곱 파일은 v0.55.0부터 v0.61.0까지 바이트 단위로 같다(`checker_sha256` 불변). [릴리스 노트](docs/releases/v0.61.0.md) · [검증 계약](docs/verification/v0.61.0.md) · [GitHub 릴리스](https://github.com/Technoetic/agentic-vault/releases/tag/v0.61.0)

## v0.61.0 — CVE settings & `.mcp.json` drift audit, recall hidden-text sanitization parity, instruction/skill hygiene audit, and anytime-valid e-values

Builds on v0.60.0 with four Python stdlib-only security, recall-sanitization parity, instruction/skill hygiene, and sequential evaluation improvements: extends content-free `vault_policy_drift.py` ([guide](docs/policy-drift.md), `vault_doctor --policy-drift`; `CVE-2025-59536`, `CVE-2026-21852`, `CVE-2025-54136`, `Perufitlife/dotclaude-security` MIT) to audit dangerous `.claude/settings*.json` env/helper/permission keys and `.mcp.json` SHA-256 drift and static risks; unifies linear-time hidden-markup and invisible-Unicode sanitization in `skills/agentic-vault/scripts/vault_hidden_text.py` and applies line-preserving sanitization to `vault_recall.py` and `vault_retrieval.py` (`--raw-snippets` opt-out control; `arXiv:2610.13227`, `arXiv:2603.12277`, `arXiv:2507.06185`); adds opt-in read-only `skills/agentic-vault/scripts/vault_instruction_hygiene.py` ([guide](docs/instruction-hygiene.md), `vault_doctor --instruction-hygiene`; `arXiv:2606.15828`, `arXiv:2604.03081`, `cisco-ai-defense/skill-scanner` Apache-2.0) to inspect coexisting `AGENTS.md` and `CLAUDE.md`, context bloat, broken blind path references, hidden instruction markup, and workspace `SKILL.md` DDIPE patterns; and adds `jeffreys_beta_e_value()` and `sequential_e_process()` to `scripts/eval_stats.py` (`doi:10.1093/jrsssb/qkae011`, `doi:10.1214/23-sts894`, `doi:10.1214/20-aos1991`). Ships 14 commands, 1 Codex required skill, and 15 Antigravity CLI skills. The seven certificate-bound checker files remain byte-identical from v0.55.0 through v0.61.0. [Release scope](docs/releases/v0.61.0.md) · [Verification contract](docs/verification/v0.61.0.md)

## v0.60.0 — Obsidian·SVG 숨김 주석 주입 차단, 운영자 deny 규칙·훅 해시 드리프트 진단 및 철회·대체 노트 회상·헬스체크 비파괴 연동

공개 v0.59.0을 바탕으로 Python 표준 라이브러리만으로 세 가지 보안·무결성·수명주기 연동을 구현했다. `hooks/session_start.py`와 `skills/agentic-vault/scripts/vault_doctor.py`의 선형 시간 `_strip_hidden_markup()`에 **Obsidian `%% ... %%` 단일행·다중행·미닫힘 주석**과 **크기 0 `<svg>` / `<svg>` 내부 비렌더링 메타태그(`<desc>`·`<title>`·`<metadata>`)** 제거를 추가했다([arXiv:2602.10498](https://arxiv.org/abs/2602.10498); 코드 펜스·인라인 코드·단일 `%`·`<svg>` 밖 평문·원본 노트 불변). 또한 봉인 기준선(`00-meta/.vault-policy-baseline.json`) 대비 읽기 전용·내용 비노출 드리프트 감사기 `skills/agentic-vault/scripts/vault_policy_drift.py`([안내](docs/policy-drift.md), `vault_doctor --policy-drift`)를 추가해 `.claude/settings*.json` 운영자 `permissions.deny` 규칙 삭제·축소([arXiv:2611.32195](https://arxiv.org/abs/2611.32195))와 설정·git·번들 훅 스크립트 SHA-256 변조·미등록([arXiv:2611.01976](https://arxiv.org/abs/2611.01976))을 탐지한다. 마지막으로 `v0.59.0`의 `status: withdrawn | superseded` 메타데이터를 `vault_retrieval.py`(`temporal.lifecycle_status` 표기, `--as-of` 제외, 선택형 `--exclude-withdrawn`·`--exclude-superseded`; [arXiv:2605.14478](https://arxiv.org/abs/2605.14478) · [ccf/agentcairn](https://github.com/ccf/agentcairn))와 `vault_healthcheck.py`(선택형 `--exclude-retired` · `exclude_retired_from_active_checks`)에 비파괴 연동했다. 인증서가 묶는 일곱 파일은 v0.55.0부터 v0.60.0까지 바이트 단위로 같다(`checker_sha256` 불변). [릴리스 노트](docs/releases/v0.60.0.md) · [검증 계약](docs/verification/v0.60.0.md) · [GitHub 릴리스](https://github.com/Technoetic/agentic-vault/releases/tag/v0.60.0)

## v0.60.0 — Obsidian & SVG hidden-comment sanitization, read-only operator deny-rule & hook hash drift audit, and non-breaking retired-note lifecycle propagation

Builds on v0.59.0 with three Python stdlib-only security, policy-integrity, and lifecycle-propagation improvements: extends linear-time `_strip_hidden_markup()` in `hooks/session_start.py` and `skills/agentic-vault/scripts/vault_doctor.py` (`arXiv:2602.10498`) to strip Obsidian `%% ... %%` comments, zero-dimension `<svg>`, and `<svg>`-scoped `<desc>`/`<title>`/`<metadata>` in the injected buffer only (preserving fenced code, inline code spans, single `%`, plain prose, and vault files on disk); adds the opt-in read-only content-free operator `permissions.deny` monotonicity and hook script SHA-256 drift auditor (`skills/agentic-vault/scripts/vault_policy_drift.py`, [guide](docs/policy-drift.md), `vault_doctor --policy-drift`; grounded in `arXiv:2611.32195` and `arXiv:2611.01976`); and propagates `v0.59.0` `status: withdrawn` and `superseded` metadata non-breakingly into `vault_retrieval.py` (`lifecycle_status` annotations, `--as-of` exclusion, opt-in `--exclude-withdrawn` and `--exclude-superseded`; grounded in `arXiv:2605.14478` and `ccf/agentcairn`) and `vault_healthcheck.py` (opt-in `--exclude-retired` and `exclude_retired_from_active_checks`). Ships 14 commands, 1 Codex required skill, and 15 Antigravity CLI skills. The seven certificate-bound checker files remain byte-identical from v0.55.0 through v0.60.0. [Release scope](docs/releases/v0.60.0.md) · [Verification contract](docs/verification/v0.60.0.md)

## v0.59.0 — 노트 철회·대체 수명주기 감사, 검증 번들 정확 트리 소속·0건 음성 증거 보존 및 커버리지 명세·검토 분리

공개 v0.58.0을 바탕으로 [openai/math](https://github.com/openai/math)(Apache-2.0, 커밋 `3344da59`)의 대규모 AI 연구 아카이브 거버넌스·검증 규율 가운데 세 가지 Python 표준 라이브러리 전용 패턴을 선별 흡수했다. 오프라인·읽기 전용 수명주기 감사기 `skills/agentic-vault/scripts/vault_lifecycle.py`([안내](docs/note-lifecycle.md))를 추가해 `status: withdrawn | superseded`, `withdrawn_reason`(내용 비노출 존재 검사), 고정 40/64자 16진 `withdrawn_revision`, `superseded_by` 대상·순환, 활성 노트의 철회·대체 인용 경고(`proof_or_evidence_only`), 제한 깊이 의존 연쇄 목록(`cascade`)을 보고하고 `vault_healthcheck.py` 기본 `enums.status`에 `withdrawn`·`superseded`를 더했다. `scripts/verify_release_claims.py`에 `check_exact_tree_membership()`(누락·잉여 파일/디렉터리·심볼릭 링크 차단 및 `0`건 빈 실패 파일의 필수 음성 증거 검증)과 `--bundle-dir`·`--require-independent-review`를 추가했다. `skills/agentic-vault/scripts/vault_coverage.py`에 선택형 `review_status`(기본 `unchecked` vs `independent_reviewed`), `automation_methods`, 고정 SHA-256 `spec_files` 대 비중복 `solution_files` 분리, 그리고 명시적 `permitted_gaps` 화이트리스트를 추가했다. 인증서가 묶는 일곱 파일은 v0.55.0부터 v0.59.0까지 바이트 단위로 같다(`checker_sha256` 불변). [릴리스 노트](docs/releases/v0.59.0.md) · [검증 계약](docs/verification/v0.59.0.md) · [GitHub 릴리스](https://github.com/Technoetic/agentic-vault/releases/tag/v0.59.0)

## v0.59.0 — Note withdrawal & supersession lifecycle audit, exact verification-bundle tree membership with zero-count negative evidence, and coverage spec/review separation

Selectively adapts three Python stdlib-only artifact-governance and verification patterns from `openai/math` (`3344da59`, Apache-2.0): adds the opt-in read-only note withdrawal & supersession lifecycle auditor (`skills/agentic-vault/scripts/vault_lifecycle.py`, [guide](docs/note-lifecycle.md); validating `withdrawn_reason`, pinned 40/64-hex `withdrawn_revision`, `superseded_by` targets and cycles, `proof_or_evidence_only` withdrawal scope, stale active citations, and bounded transitive cascade dependents without echoing note prose; also extending default `vault_healthcheck.py` `enums.status` with `withdrawn` and `superseded`), adds `check_exact_tree_membership()` (rejecting missing/extra files, directories, and symlinks plus enforcing required zero-count negative-evidence files) and `--require-independent-review` to `scripts/verify_release_claims.py`, and adds opt-in `review_status` (`unchecked` default vs `independent_reviewed`), `automation_methods`, pinned immutable `spec_files` vs disjoint `solution_files`, and explicit `permitted_gaps` allowlists to `skills/agentic-vault/scripts/vault_coverage.py`. Ships 14 commands, 1 Codex required skill, and 15 Antigravity CLI skills. The seven certificate-bound checker files remain byte-identical from v0.55.0 through v0.59.0. [Release scope](docs/releases/v0.59.0.md) · [Verification contract](docs/verification/v0.59.0.md)

## v0.58.0 — SessionStart 숨김 주석·태그 주입 차단, Holm·PPI++ 평가 통계, 결정론적 거부 복구 안내 및 `/aside-repl`·Jarvis Telegram 제거

공개 v0.57.0을 바탕으로 번들 `/aside-repl` 명령(PR #25)과 Jarvis Telegram 브리지(PR #26) 제거를 묶고, Python 표준 라이브러리만으로 세 가지 보안·통계·거부 복구 개선을 구현했다. `hooks/session_start.py`와 `skills/agentic-vault/scripts/vault_doctor.py`에 비(非)렌더링 숨김 마크업 차단(`_strip_hidden_markup`, [arXiv:2611.28763](https://arxiv.org/abs/2611.28763))을 추가해 HTML 주석, 마크다운 숨김 링크 참조 주석(`[//]: # (...)` 등), 숨김 HTML 태그를 주입 버퍼에서만 제거하고(원본 노트 불변, 코드 펜스·인라인 코드·정상 URL·줄 끝 단일 토큰 앵커 보존) 주석 뒤 노출된 가짜 훅 머리글을 즉시 무력화한다. `scripts/eval_stats.py`에 Holm–Bonferroni 다중 검정 보정(`holm_bonferroni_adjust`, [Holm 1979](https://doi.org/10.2307/4615733))과 PPI++ 신뢰구간(`ppi_pp_mean_ci`, [Science 2023](https://doi.org/10.1126/science.adi6000) · [arXiv:2311.01453](https://arxiv.org/abs/2311.01453) · [arXiv:2601.18777](https://arxiv.org/abs/2601.18777))을 추가했다. 또한 [SkillCFI (arXiv:2611.24185)](https://arxiv.org/abs/2611.24185) 패턴을 적용해 선택형 `deny-guard.py`의 모든 `deny`·`ask` 사유 끝에 순수 ASCII `Next legal steps:` 복구 안내를 덧붙이고(`deny-guard.py`·`ps-parse.ps1` `engine=0.58.0`), `vault_task_contracts.py` 결과·오류 JSON에 내용 비노출 `next_legal_steps` 목록을 추가했다. 명령은 14개, Antigravity CLI 생성 패키지 스킬은 15개로 정리됐으며, 인증서가 묶는 일곱 파일은 v0.55.0부터 v0.58.0까지 바이트 단위로 같다(`checker_sha256` 불변). [릴리스 노트](docs/releases/v0.58.0.md) · [검증 계약](docs/verification/v0.58.0.md) · [GitHub 릴리스](https://github.com/Technoetic/agentic-vault/releases/tag/v0.58.0)

## v0.58.0 — Hidden markup injection sanitization, Holm & PPI++ evaluation statistics, deterministic refusal recovery guidance, and `/aside-repl` & Jarvis Telegram removal

Builds on v0.57.0 with the PR #25 (`/aside-repl`) and PR #26 (Jarvis Telegram) removals plus three Python stdlib-only hardening, statistical, and recovery improvements: adds linear-time `_strip_hidden_markup()` to `hooks/session_start.py` and `skills/agentic-vault/scripts/vault_doctor.py` (`arXiv:2611.28763`) to strip non-rendered HTML comments, hidden Markdown link-reference comments, and invisible HTML tags in the injected buffer only (never mutating vault files; preserving fenced code, inline code spans, normal URLs, and trailing/standalone single-token anchors) before redaction and fake-header neutralization; adds `holm_bonferroni_adjust()` (`doi:10.2307/4615733`) and `ppi_pp_mean_ci()` (`doi:10.1126/science.adi6000`, `arXiv:2311.01453`, `arXiv:2601.18777`) to `scripts/eval_stats.py`; and adds deterministic recovery guidance (`Next legal steps:` in pure ASCII to `assets/adapters/deny-guard/deny-guard.py` with matching `engine=0.58.0` on `ps-parse.ps1`, and content-free `next_legal_steps` arrays to `vault_task_contracts.py`; SkillCFI `arXiv:2611.24185`). Ships 14 commands, 1 Codex required skill, and 15 Antigravity CLI skills. The seven certificate-bound checker files remain byte-identical from v0.55.0 through v0.58.0. [Release scope](docs/releases/v0.58.0.md) · [Verification contract](docs/verification/v0.58.0.md)

## v0.57.0 — 짝 부트스트랩·2-폴드 교차 적합 통계, 질의 누수·레이아웃 불변 위생, 결과 표 동기화, 선택형 결정 API 재정렬 및 `webapp-principles` 분리 제거

공개 v0.56.0을 바탕으로 [`ai3inc/opentoolsearch`](https://github.com/ai3inc/opentoolsearch)(`v0.2.1`, Apache-2.0)에서 선별한 다섯 가지 비(非)중복 패턴을 Python 표준 라이브러리만으로 구현하고, 독립 저장소 [`Technoetic/webapp6`](https://github.com/Technoetic/webapp6)로 분리된 내장 `webapp-principles` 스킬과 문서를 제거했다. `scripts/eval_stats.py`에 평면·`(언어, 시나리오)` 층화 매크로 95% 짝 부트스트랩 신뢰구간(`paired_bootstrap_ci`)과 결정론적 SHA-256 2-폴드 교차 적합(`cross_fit_two_fold`)을 추가했고(`evaluate_recall.py --bootstrap-ci` 연결), `scripts/eval_recall_hygiene.py`로 dev/held-out 분할 간 근사 중복 질의 누수 감사(단어·한글 음절 2-gram Jaccard)와 격리 임시 사본 기반 마크다운 레이아웃 불변성 프로브(`evaluate_recall.py --check-split-leakage`·`--layout-invariance`)를 추가했다. `scripts/sync_result_tables.py`로 JSON 평가 산출물과 마크다운 `<!-- table:NAME -->` 블록의 불일치를 fail-closed 검증·원자 갱신하고, `commands/vault-recall.md`에 대명사·생략이 많은 멀티턴 후속 질의 보완 지침을 더했다. 또한 선택형 체크아웃 도구 `scripts/rerank_candidates.py`로 기존 TypeSafe Jev(`--provider jev`) 또는 BizRouter(`--provider bizrouter`) 단일 `choice` API를 이용한 2단계 후보 재정렬(명시적 `__none__` 기권·프롬프트 인젝션 경계·선택형 z-score 융합·`external_candidates` 출력)을 제공한다. 내장 `webapp-principles` 제거로 Codex 필수 스킬은 1개(`agentic-vault:agentic-vault`), Antigravity CLI 생성 패키지 스킬은 16개로 정리됐다. 인증서가 묶는 일곱 파일은 v0.55.0부터 v0.57.0까지 바이트 단위로 같다(`checker_sha256` 불변). [릴리스 노트](docs/releases/v0.57.0.md) · [검증 계약](docs/verification/v0.57.0.md) · [GitHub 릴리스](https://github.com/Technoetic/agentic-vault/releases/tag/v0.57.0)

## v0.57.0 — Paired bootstrap & cross-fitting statistics, recall leakage & layout-invariance hygiene, result table sync, opt-in decision-API reranking, and webapp-principles removal

Selectively adapts five non-redundant Python stdlib-only patterns from `ai3inc/opentoolsearch` (`v0.2.1`, Apache-2.0) and removes the embedded `webapp-principles` skill and guide now maintained in standalone [`Technoetic/webapp6`](https://github.com/Technoetic/webapp6). Adds flat and `(language, scenario)` stratified-macro 95% paired percentile bootstrap CIs (`paired_bootstrap_ci`) plus deterministic SHA-256 2-fold cross-fitting (`cross_fit_two_fold`) to `scripts/eval_stats.py` (`evaluate_recall.py --bootstrap-ci`), adds cross-split near-duplicate query leakage auditing and isolated Markdown layout-invariance probing (`scripts/eval_recall_hygiene.py`, `evaluate_recall.py --check-split-leakage` and `--layout-invariance`), adds fail-closed JSON-to-Markdown result table sync (`scripts/sync_result_tables.py`), adds multi-turn query framing guidance in `commands/vault-recall.md`, and adds opt-in single-choice Stage-2 candidate reranking via TypeSafe Jev or BizRouter (`scripts/rerank_candidates.py`, with explicit `__none__` abstention, optional z-score fusion, and `external_candidates` sidecar output). Removing embedded `webapp-principles` updates Codex required skills to 1 (`agentic-vault:agentic-vault`) and Antigravity CLI skills from 17 to 16. The seven certificate-bound checker files remain byte-identical from v0.55.0 through v0.57.0. [Release scope](docs/releases/v0.57.0.md) · [Verification contract](docs/verification/v0.57.0.md)

## v0.56.0 — 사전 등록 평가 계획·사후 개정 이중 판정, 설치 상태 자체 다이제스트·기능 커버리지 표 및 사일런트 노옵 방지 감사

공개 v0.55.0을 바탕으로 [`ai3inc/foldboost`](https://github.com/ai3inc/foldboost)(`v0.3.0`, Apache-2.0)에서 선별한 세 가지 비(非)중복 패턴을 Python 표준 라이브러리만으로 구현했다. `scripts/verify_eval_plan.py`로 측정 전 평가 계획(`plan_id`·`frozen_utc`·`claim_limit`·`gates`)을 불변 `frozen_core_sha256`과 전체 `plan_sha256`으로 봉인하고, 사후 규칙 변경(`post_hoc`)이 있더라도 원래 사전 등록 판정(`original_verdict`)을 개정 판정(`amended_verdict`)과 나란히 출력한다(`--strict-original` 지원). `vault_install_state.py`에 매니페스트 자체 정규화 해시(`manifest_sha256`) 검증·중복 JSON 키 거부·구조화 드리프트 진단(`near_misses`)을 추가하고(기존 v0.54.0–v0.55.0 매니페스트는 `unsealed_legacy`로 하위호환 유지), 읽기 전용 호스트×OS×어댑터 커버리지 표(`vault_coverage_matrix.py`, `vault_doctor --coverage`)를 더했다. `scripts/eval_activation.py`(전용 종료 코드 `70`)로 처치군 발동·대조군 비발동 사일런트 노옵 감사를 추가하고 `evaluate_retrieval_backends.py`·`evaluate_tool_matrix.py`에 선택 플래그 `--check-activation`으로 연결했다. 인증서가 묶는 일곱 파일은 v0.55.0과 바이트 단위로 같다(`checker_sha256` 불변). [릴리스 노트](docs/releases/v0.56.0.md) · [검증 계약](docs/verification/v0.56.0.md) · [GitHub 릴리스](https://github.com/Technoetic/agentic-vault/releases/tag/v0.56.0)

## v0.56.0 — Pre-registered evaluation plans with dual-verdict amendments, install-state self-digest & coverage matrix, and silent no-op activation audits

Selectively adapts three non-redundant Python stdlib-only patterns from `ai3inc/foldboost` (`v0.3.0`, Apache-2.0): adds `scripts/verify_eval_plan.py` to seal pre-registered evaluation plans (`frozen_core_sha256` + `plan_sha256`, mandatory `claim_limit`) and always emit `original_verdict` beside `amended_verdict` when post-hoc amendments occur (`--strict-original`), adds self-verifying `manifest_sha256` digests and structured `near_misses` drift diagnostics to `vault_install_state.py` (with `unsealed_legacy` backward compatibility) plus a read-only host/OS/adapter capability coverage matrix (`vault_coverage_matrix.py`, `vault_doctor --coverage`), and adds treatment activation / control zero-leakage silent no-op audits (`scripts/eval_activation.py`, exit `70`, opt-in `--check-activation` in `evaluate_retrieval_backends.py` and `evaluate_tool_matrix.py`). The seven certificate-bound checker files remain byte-identical from v0.55.0 through v0.56.0. [Release scope](docs/releases/v0.56.0.md) · [Verification contract](docs/verification/v0.56.0.md)

## v0.55.0 — 검증일 노화·별칭 충돌 린트, URL 쿼리 유출 검사, 클라우드 동기화 경고 및 첫 실행 기능 요약

공개 v0.54.1을 바탕으로 [`seulee26/stock-team-harness`](https://github.com/seulee26/stock-team-harness)(`v2.4.0`, MIT)에서 선별한 여섯 가지 비(非)중복 패턴을 Python 표준 라이브러리만으로 구현했다. `vault_lint_extensions.py`에 프런트매터 `checked_at`·`review_by` 검증일 노화·연도 경계 경고(`checked-at-stale` · `review-by-passed`, 선택형 `checked_at_stale_days`·`checked_at_annual_rollover`, 날짜 의존 경고라 승격 불가)와 결정론적 `alias-collision` 린트를 추가했고, `vault_egress.py`에 `https?://` URL 쿼리 파라미터 비밀키·서명 검사(`egress-url-secret`, 원문 비출력·정상 페이지네이션/자리표시자 제외)를 더했다. `vault_cloud_sync.py`로 OneDrive·Google Drive·Dropbox·iCloud 동기화 폴더 감지와 첫 실행 기능 요약(`vault_doctor --cloud-sync` · `--summary`, `backup_vault.py`·`vault_okf.py` `stderr` 비차단 경고)을 추가했고, ADR 템플릿(`assets/templates/decisions.md`)에 선택형 `- **재검토·무효화 조건:**`과 `/vault-lint` §4에 무근거 결론 번복 검토 기준을 넣었다. 인증서가 묶는 일곱 파일 중 `vault_lint_extensions.py`·`vault_egress.py`가 바뀌어 `checker_sha256`가 `3754f606efe8d48c55d5a835bf78552dc9deb6379673d883c5cb9eb56010e79d`로 전환되며(harmless corpus 오탐 0건), 경고를 `fatal`로 승격한 볼트는 전환 전 승격 해제·엔진 사본 정렬·인증서 재생성·재승격 순서를 따른다. [릴리스 노트](docs/releases/v0.55.0.md) · [검증 계약](docs/verification/v0.55.0.md) · [GitHub 릴리스](https://github.com/Technoetic/agentic-vault/releases/tag/v0.55.0)

## v0.55.0 — Verification-date staleness, alias-collision lint, URL-query egress guard, cloud-sync awareness and capability summary

Selectively adapts six non-redundant Python stdlib-only patterns from `seulee26/stock-team-harness` (`v2.4.0`, MIT): adds `checked-at-stale` (`checked_at_stale_days`, `checked_at_annual_rollover`) and `review-by-passed` verification-date warnings (non-promotable) plus deterministic promotable `alias-collision` lint in `vault_lint_extensions.py`, adds URL query-parameter credential/signature inspection (`egress-url-secret`, no secret echo, benign pagination/placeholder exclusions) in `vault_egress.py`, adds read-only cloud-sync destination awareness and first-run capability summaries (`vault_cloud_sync.py`, `vault_doctor --cloud-sync` and `--summary`, plus non-blocking `stderr` advisories in `backup_vault.py` and `vault_okf.py`), adds optional ADR invalidation triggers to `assets/templates/decisions.md`, and adds unexplained conclusion-reversal guidance to `commands/vault-lint.md`. Because `vault_lint_extensions.py` and `vault_egress.py` are two of the seven certificate-bound checker files, `checker_sha256` transitions cleanly from `09642e7aa77d0b812f5afa646b491fe2d79d44104e399bea4a3001a6f2f1279d` to `3754f606efe8d48c55d5a835bf78552dc9deb6379673d883c5cb9eb56010e79d` with zero false positives on the unchanged harmless corpus (see migration section below). [Release scope](docs/releases/v0.55.0.md) · [Verification contract](docs/verification/v0.55.0.md)

## v0.54.1 — 불가시 유니코드 7종 보강, UTF-8 BOM 정리·차단, 백업 POSIX 디렉터리 fsync 및 CI actionlint

공개 v0.54.0을 바탕으로 Python 표준 라이브러리만으로 네 가지 보안·내구성·위생 보강을 적용했다. [Trojan Source](https://www.usenix.org/conference/usenixsecurity23/presentation/boucher)(USENIX Security 2023), [Unicode UTS #39](https://www.unicode.org/reports/tr39/)(Unicode 18.0.0), [Bad Characters](https://arxiv.org/abs/2106.09898)(IEEE S&P 2022)에 근거해 `SessionStart`·`vault_doctor`·저장소 정적 위생 검사에 `Default_Ignorable` 7종(`U+00AD`, `U+034F`, `U+061C`, `U+200E`, `U+200F`, `U+3164`, `U+FFA0`) 차단을 추가해 조합 결합자(`U+034F`) 비밀 우회와 가짜 머리글 위장을 닫았고, 추적 텍스트 파일 5개의 선두 UTF-8 BOM을 제거하고 CI BOM 회귀 검사를 넣었다. `backup_vault.py`에 POSIX 부모 디렉터리 `fsync`(`_sync_dir`)를 추가해 스냅숏 게시·복원의 전원 차단 내구성을 보강했고([Pillai et al., OSDI '14](https://www.usenix.org/conference/osdi14/technical-sessions/presentation/pillai)), CI `supply-chain-audit`에 SHA-256 고정 경고 전용 [`rhysd/actionlint`](https://github.com/rhysd/actionlint) `v1.7.12`(MIT)를 추가했으며 저장소 Dependabot 보안 업데이트를 켰다. 인증서가 묶는 일곱 파일은 v0.46.0부터 v0.54.1까지 바이트 단위로 같다. [릴리스 노트](docs/releases/v0.54.1.md) · [검증 계약](docs/verification/v0.54.1.md) · [GitHub 릴리스](https://github.com/Technoetic/agentic-vault/releases/tag/v0.54.1)

## v0.54.1 — Expanded invisible Unicode hardening, UTF-8 BOM cleanup & guard, POSIX backup directory fsync and CI actionlint

Builds on v0.54.0 with four Python stdlib-only security, durability, and hygiene fixes: expands `_strip_invisible_smuggling` (`hooks/session_start.py`, `vault_doctor.py`) and `tests/test_repo_hygiene.py` with seven `Default_Ignorable` code points (`U+00AD`, `U+034F`, `U+061C`, `U+200E`, `U+200F`, `U+3164`, `U+FFA0`, citing Trojan Source [USENIX Security 2023], Unicode UTS #39 [18.0.0], and Bad Characters [IEEE S&P 2022]), strips five tracked leading UTF-8 BOM files and adds a CI leading-BOM guard, adds POSIX parent-directory `fsync` (`_sync_dir`) to `backup_vault.py` snapshot publish and restore (citing Pillai et al., OSDI '14), and adds SHA-256-verified advisory `rhysd/actionlint` (`v1.7.12`, MIT) to the `supply-chain-audit` CI job alongside repository Dependabot security updates. The seven certificate-bound checker files remain byte-identical from v0.46.0 through v0.54.1. [Release scope](docs/releases/v0.54.1.md) · [Verification contract](docs/verification/v0.54.1.md)

## v0.54.0 — 불가시 유니코드 차단, 훅 배선·설치 상태 진단, CI 정적 위생 및 릴리스 주장 자동 검증

[`affaan-m/ECC`](https://github.com/affaan-m/ECC)(`v2.2.3`, MIT)와 [`connectome-cognition-benchmark v1.1.0`](https://doi.org/10.5281/zenodo.24361690)(MIT)에서 선별한 네 묶음의 개선을 Python 표준 라이브러리만으로 구현했다. `SessionStart`와 `vault_doctor`에 불가시 유니코드 밀수·양방향 제어 제거(`_strip_invisible_smuggling`)를 비밀 마스킹·머리글 무력화 앞단에 추가했고, 읽기 전용·무누출 훅 배선 감사(`vault_hook_wiring.py` · `vault_doctor --hook-wiring`), 결정론적 설치 상태 원장과 소유권 보호 안전 제거(`vault_install_state.py` · `vault_doctor --install-state`), 저장소 CI 정적 보안·이식성 시험 4종(`tests/test_repo_hygiene.py`, `tests/test_supply_chain.py`), 그리고 출처 고정 릴리스 수치 원장·선언형 주장 검증기(`scripts/verify_release_claims.py`)를 더했다. 인증서가 묶는 일곱 파일은 v0.46.0부터 v0.54.0까지 바이트 단위로 같다. [릴리스 노트](docs/releases/v0.54.0.md) · [검증 계약](docs/verification/v0.54.0.md) · [GitHub 릴리스](https://github.com/Technoetic/agentic-vault/releases/tag/v0.54.0)

## v0.54.0 — Invisible Unicode defense, hook-wiring & install-state diagnostics, static CI hygiene and release claim verification

Implements four Python stdlib-only improvements inspired by `affaan-m/ECC` (`v2.2.3`, MIT) and `connectome-cognition-benchmark` (`v1.1.0`, `doi:10.5281/zenodo.24361690`, MIT): strips invisible Unicode smuggling and bidi controls (`U+E0000`–`U+E007F`, `U+E0100`–`U+E01EF`, `U+202A`–`U+202E`, `U+2066`–`U+2069`, `U+180E`, `U+115F`–`U+1160`, `U+2061`–`U+2064`) in `SessionStart` and `vault_doctor` before redaction/header defusing, adds opt-in read-only no-leak hook-wiring target auditing (`vault_hook_wiring.py` / `vault_doctor --hook-wiring`), adds deterministic install-state tracking and ownership-guarded dry-run/apply uninstall (`vault_install_state.py` / `vault_doctor --install-state`), adds repository-wide static CI hygiene/portability/workflow security tests (`tests/test_repo_hygiene.py`, `tests/test_supply_chain.py`), and adds a provenance-bound release claim verifier (`scripts/verify_release_claims.py`). The seven certificate-bound checker files remain byte-identical from v0.46.0 through v0.54.0. [Release scope](docs/releases/v0.54.0.md) · [Verification contract](docs/verification/v0.54.0.md)

## v0.53.2 — 외부 평가 개선, CI 병렬 실행, 보안·문서 정합성 복구 및 시험 경합 해소

v0.53.0 외부 평가에서 지적된 7개 항목과 미공개 `v0.53.1` 후보 태그 CI에서 드러난 시험·잠금 경합 2건(`test_vault_capacity`의 Git 자동 유지보수 비활성화 및 `vault_state._guard`의 동시 해제 중인 일반 guard 재시도)을 수정해 처음 공개한다(`v0.53.1`은 게시하지 않은 후보 태그이며 다시 쓰지 않고 보존한다). `SECURITY.md`에 선택형 BizRouter Decisions 외부 송신(`bizrouter_client.py`)과 `0.52.1` 기준 버전을 반영하고, `docs/antigravity.md`의 낡은 `Stop` 중복 방지 문구를 현행 동작에 맞췄다. `vault_doctor`의 주입 추정이 `SessionStart`와 동일하게 비밀 마스킹 뒤 길이를 계산하도록 맞추고, `scripts/first_handoff.py`에 `--help`·`--dir` CLI 파서를 더했으며, `jarvis_bridge.py` 사용 예의 개인 경로를 일반 경로로 바꿨다. Windows 150자 `TEMP`(`LongPathsEnabled=0`)에서도 Hypothesis 상태기 시험이 통과하도록 긴 경로 읽기를 보강했고, 표준 라이브러리 병렬 시험 실행기(`scripts/run_unittest_parallel.py --workers 4`)로 CI의 `windows-latest` 실행 시간을 60분 한도 아래로 크게 줄였다. 인증서가 묶는 일곱 파일은 v0.46.0부터 v0.53.2까지 바이트 단위로 같다. [릴리스 노트](docs/releases/v0.53.2.md) · [검증 계약](docs/verification/v0.53.2.md) · [GitHub 릴리스](https://github.com/Technoetic/agentic-vault/releases/tag/v0.53.2)

## v0.53.2 — External-review fixes, parallel CI runner, documentation sync and race fixes

Supersedes the unpublished `v0.53.1` candidate tag (which was never rewritten and has no GitHub Release) after disabling automatic git maintenance/GC in `test_vault_capacity` fixtures and retrying vanishing zero-link regular guard entries during concurrent POSIX unlinks in `vault_state._guard`. Publishes for the first time all seven findings from the external v0.53.0 review: documents the opt-in BizRouter Decisions egress (`bizrouter_client.py`) and corrects the `0.52.1` version reference in `SECURITY.md`, updates stale Antigravity `Stop` dedup text in `docs/antigravity.md`, applies `SessionStart` credential redaction inside `vault_doctor` injection estimates, adds `--help` and `--dir` parsing to `scripts/first_handoff.py`, replaces author-local example paths in `jarvis_bridge.py`, uses Windows extended-length paths in Hypothesis lifecycle receipt checks so 150-character TEMP runs succeed, and adds `scripts/run_unittest_parallel.py --workers 4` (Python stdlib only) to keep `windows-latest` CI well below the 60-minute cap. The seven certificate-bound checker files remain byte-identical from v0.46.0 through v0.53.2. [Release scope](docs/releases/v0.53.2.md) · [Verification contract](docs/verification/v0.53.2.md)

## v0.53.0 — 작업 순서를 구별하는 검색과 첫 인계

`검수 다음 출고`처럼 순서가 명시된 질의에서는 동점인 후보 가운데 그 순서가 적힌 노트를 먼저 보여 준다. 소스 체크아웃에서는 첫 인계를 직접 남기고 다음 세션에서 복원하는 실습을 할 수 있다. 별도 실험은 중단 없이 완료한 작업과 인계 뒤 재개한 작업의 결과 파일을 같은 기준으로 채점한다. [검색 예제](docs/ko-order-recall.md) · [첫 인계 실습](docs/first-handoff.md) · [인계 실험](docs/handoff-resume.md) · [릴리스 노트](docs/releases/v0.53.0.md) · [검증 계약](docs/verification/v0.53.0.md)

## v0.53.0 — Order-sensitive recall and your first handoff

Explicit Korean order cues can break retrieval ties between notes that describe the same steps in opposite orders. The source checkout includes a runnable first-handoff tutorial and a paired experiment that grades a resumed worker’s output against the same answer as an uninterrupted worker’s. Both exercises use synthetic workspaces and the Python standard library. [Order-sensitive recall](docs/ko-order-recall.md) · [First handoff](docs/first-handoff.md) · [Handoff experiment](docs/handoff-resume.md) · [Release scope](docs/releases/v0.53.0.md) · [Verification contract](docs/verification/v0.53.0.md)

## v0.52.1 — 같은 번호 보고, 가짜 머리글 줄 무력화, 판단 올리기 원답 보존

[v0.52.1 릴리스](https://github.com/Technoetic/agentic-vault/releases/tag/v0.52.1) · [이번 변경·검증 범위](docs/releases/v0.52.1.md) · [검증 계약](docs/verification/v0.52.1.md)

개선 조사가 먼저 볼 항목으로 고른 세 가지를 구현하고 저장소 설정 둘을 켰다:
- **같은 번호의 결정·실수 항목 보고(healthcheck 섹션 14d, 보고 전용):** 한 노트에 같은 `ADR-<n>`이나 `M-<n>` 번호를 단 2단계 제목이 둘 이상이면 관리성 섹션 14d에 알린다. 번호를 자동으로 다시 매기지 않고, 둘 다 커밋된 제목은 둘 다 두고 참조에 제목을 함께 적으라고, 커밋 안 된 제목은 그쪽 번호를 바꾸라고 안내한다. 그런 노트가 없으면 보고서는 v0.51.0과 같다.
- **`SessionStart`의 가짜 머리글 줄 무력화:** 노트 줄이 앞의 공백 문자와 폭 없는 문자를 건너뛴 뒤 훅 자신의 섹션 머리글(`=== SESSION HANDOFF`·`=== HOT CONTEXT`·`=== FIXED CONSTRAINTS`)로 시작하면 그 줄 앞에 `[note line, not a hook header] `를 붙여 그 줄이 훅의 섹션 머리글로 읽히지 않게 한다. 전각 문자나 다른 철자로 쓴 머리글처럼 머리글을 닮기만 한 다른 줄은 그대로 지나간다. 비밀 마스킹 바로 뒤에 적용하며, 위생 처리이지 프롬프트 주입 방어가 아니다([보안 정책](SECURITY.md)).
- **판단 올리기의 Jev 원답 보존과 BizRouter 모델 축소:** `jev_ask.py --escalate-bizrouter`가 올린 문항에 원래 Jev 답(`primary`)과 두 답의 일치(`agreement`)를 남기고, 답이 다르면 검토 사유 `provider_disagreement`를 더한다. 일치는 정보이지 통과가 아니다. BizRouter 경로는 `google/gemini-decision-1`만 받고 TypeSafe Jev는 직접 TypeSafe API로만 부른다([Jev 판단 안내](docs/jev-judgments.md)).
- **저장소 설정:** `v*` 태그의 갱신·삭제를 막는 태그 규칙 집합(생성 허용, 우회 없음)과 비공개 취약점 제보를 켰다([릴리스 무결성](docs/release-integrity.md)).
- 경고 승격 인증서가 묶는 일곱 파일은 v0.46.0부터 v0.52.1까지 바이트 단위로 같다(`checker_sha256` 불변). 이전 판 변경 이력은 문서 하단 접힘 블록과 [docs/releases/](docs/releases/)에 보존한다.

위 변경은 v0.52.0 후보에 처음 들어갔고 v0.52.1로 처음 공개한다. v0.52.0 후보의 독립 릴리스 검토에서, 검증 계약이 요구한 긴 Windows TEMP 경로 실행이 실제로는 기본 TEMP에서 돌았음이 드러났다(`LongPathsEnabled`가 0이면 Python `tempfile`은 일반 경로 한계를 넘는 TEMP 폴더를 쓸 수 없고, 쓸 수 없는 폴더는 오류 없이 건너뛴다). `tempfile`이 실제로 쓰는 150자 TEMP에서는 같은 131개 항목(시험 130개와 시험 클래스 하나의 준비 단계)이 v0.51.0과 v0.52.0에서 똑같이 실패했다. v0.52.1은 경로가 그 아래를 위해 잡아 둔 길이까지 더해 240자 기준(일반 경로 한계 260자 아래의 여유)에 닿을 때 저장소 도구 셋과 시험 fixture가 Windows 확장 길이 경로를 쓰게 고치고, 긴 경로 도우미에서 빠져 있던 런타임 모듈 하나(`vault_lesson_metrics.py`)와 평가 스크립트 넷을 같은 방식으로 고치며, 그 실행을 다시 할 수 있는 `scripts/long_temp_suite.py`를 더한다. 240자 기준보다 짧은 경로에서 달라지는 점은 릴리스 노트에 적었다. v0.52.0은 공개하지 않은 후보다. 태그는 다시 쓰지 않고 그대로 두며 GitHub 릴리스는 없다.

## v0.52.1 — same-number report, defused header lines and kept Jev answers on escalation

Reports, without renumbering anything, level-2 headings that repeat one `ADR-<n>` or `M-<n>` number within a note (health-check management section 14d: keep both committed headings and name the title in references, renumber an uncommitted one), prefixes note lines that start with one of the `SessionStart` hook's own section headers (after any leading whitespace or zero-width characters) with `[note line, not a hook header] ` so that such a line no longer passes for one of the hook's own section headers (hygiene, not a prompt-injection defence: other look-alike lines, such as full-width or differently spelled headers, pass unchanged), and makes `jev_ask.py --escalate-bizrouter` keep the original Jev answer as `primary` with an `agreement` flag and a `provider_disagreement` review reason when the answers differ (agreement is information, not a pass). The BizRouter path (`--provider bizrouter`) now accepts only `google/gemini-decision-1`; TypeSafe Jev models are reached only through the direct TypeSafe API. The repository gained a `v*` tag ruleset that blocks updates and deletions, and private vulnerability reporting. Apart from that narrowing and the version surfaces, these changes alter outputs only for notes with such headings or lines and for applied escalations. The seven certificate-bound checker files are unchanged from v0.46.0 through v0.52.1. See [release scope](docs/releases/v0.52.1.md) and [verification contract](docs/verification/v0.52.1.md).

These changes ship for the first time as v0.52.1. The independent release review of the unpublished v0.52.0 candidate found that the long Windows TEMP path run its contract required had really used the default TEMP folder: with `LongPathsEnabled` 0, Python's `tempfile` cannot use a TEMP folder beyond the plain path limit and skips it without an error. Under a 150-character TEMP folder that `tempfile` does use, the same 131 entries (130 tests and the set-up of one test class) failed at v0.51.0 and v0.52.0. v0.52.1 makes the three repository tools and the test fixtures use the Windows extended-length path form where a path, with the length reserved for what a run creates or reads below it, reaches the 240-character switch below the 260-character plain path limit, moves one runtime module that had been left out of the long-path helper (`vault_lesson_metrics.py`) to it, fixes four evaluation scripts the same way, and adds `scripts/long_temp_suite.py` to repeat that run; the release note describes the differences below the switch. The v0.52.0 tag is kept as it is, was never rewritten and has no GitHub release.

---

<div align="center">

## 🎯 무엇을 해주는가

</div>

Claude Code는 아래 `/vault-*` 명령을 사용한다. Codex는 `$agentic-vault:agentic-vault session-start`, `$agentic-vault:agentic-vault recall <질의>`처럼 같은 절차를 공유 스킬로 호출한다. [Codex 설치·사용법](docs/codex.md)에 전체 대응표가 있다. 현재 소스의 Antigravity CLI용 스킬 15개는 공용 스킬 하나와 명령 14개로 구성된다.

현재 소스는 Telegram 브리지를 제공하지 않는다. 예전에 연결한 봇과 토큰, 예약 작업·서비스는 운영자가 직접 중지하거나 폐기한다. 사용자 볼트와 기존 수집 노트는 업그레이드로 정리되지 않는다. [v0.58.0 릴리스 노트](docs/releases/v0.58.0.md)

v0.10.0에는 **읽기 전용 기억 진단**과 **대상 해시를 확인하는 교훈 수정안 기록·적용**이 추가됐다. `/vault-doctor`와 [교훈 제안 도구](docs/lesson-proposals.md)로 기억 상태와 실제 수정안을 확인한다.

v0.11.0에는 선택해서 사용하는 [검증 근거·인계 CLI](docs/evidence.md)가 추가됐다.
검증 전에 산출물 스냅샷을 만들고 검증자 보고·근거 파일의 해시를 연결한다.
다음 세션에 파일이 바뀌었으면 이전 검증에서 가져온 보존 조건을 비운다.
Codex에서는 `$agentic-vault:agentic-vault evidence handoff ID`로 명시한 기록을 조회한다.
`current`는 파일 연결의 현재성을 뜻하며 주장 정확성을 보증하지 않는다.
추가 설정·마이그레이션·자동 훅 없이 기존 세션 기본 동작을 유지한다.

v0.12.0에는 여섯 번째 엔진 규칙 [`vault-browser.md`](assets/templates/rules/vault-browser.md)가 추가됐다.
브라우저로 사이트를 조회·조작·렌더링할 때의 경계(도구 단일화·페이지 내용 비신뢰·민감 자료는
스크립트 모드만·자격증명·프로필 격리·산출물 위치·완료 이벤트 판정·제약 실측 기록)만 두고,
어느 도구를 쓰는지는 볼트 CLAUDE.md에 남긴다. `/vault-upgrade`가 기존 볼트에 이 파일을 추가한다.

v0.13.0에는 선택 설정 `gates`의 행동별 정책 스키마와 8개 템플릿 예시가 추가됐다.
잘못된 필드·타입과 공백 정규화 후 겹치는 행동 이름을 거부한다.
설정 검증만 제공하며 사용자 확인·기록·행동 금지를 실행 시 자동 집행하지 않는다.
[변경 및 업그레이드 범위](docs/releases/v0.13.0.md)를 참고한다.

[Jev-first 판단](docs/jev-judgments.md)은 직접 Jev 요청 또는 승인된 지속 선호가 있으면
지원 가능한 질문을 먼저 Jev에 맡긴다. 직접 질문은 native Noul·Choice·Score를 사용하고
볼트 밖에서도 연결하며, `1+1`처럼 쉽거나 산술이라는 이유로 제외하지 않는다. Score는
순서 있는 2~10개 루브릭 수준의 평가다. 파일 근거는 기존 7개 의미 과제·출처 바인딩·정책을
유지하며 파일 자료를 인라인 입력으로 바꿔 경계를 우회하지 않는다. 현재 사실·환경 관측과
글·코드·이미지 생성, 브라우저·파일·테스트 실행, 최종 종합은 호스트가 맡는다.

기존 전송 승인은 범위 내에서 재사용하고 같은 질문의 현재 결과가 있으면 중복 호출하지 않는다.
직접 CLI `jev_ask.py prepare --input -`는 오프라인이며 승인된 전송만
`run --input - --allow-network`로 한 번 실행한다. 실제 검증 응답이면 **Jev 사용**, 미호출·
미지원·실패이면 **호스트 대체 + 사유**를 표시하고 낮은 확신도·보류를 공개한다. 결과는
참고용이며 PASS나 행동 승인이 아니다. SDK·설정 마이그레이션·시작 시 네트워크 호출은 없다.

v0.18.0은 사용자 제공 OWASP 2026 PDF를 기준으로 파일 읽기와 외부 판단 전송의
경계를 보강한다. 하드링크를 읽기 전에 거부하고, 구조화된 비밀값과 순환·과대 입력을 차단한다.
이는 OS 샌드박스나 OWASP 준수 인증이 아니다. [변경·업그레이드와 검증](docs/releases/v0.18.0.md)

v0.17.1은 결함 수정 릴리스다. 세션 시작 주입을 호스트의 훅 출력 상한(Claude Code 10,000자)
아래 9,500자로 묶는다. 넘치면 두 섹션에 토큰 예산 비율로 나눠 자르고, 잘린 노트에는 들어가는 한
경로와 생략된 제목을 표시한다. `/vault-recall`은 크기 한도(512KiB)를 넘어 건너뛴 파일 이름을 밝힌다.
규칙은 바뀌지 않고, git 볼트의 healthcheck는 설명 정정과 함께 0.17.1로 교체된다.
[변경과 검증](docs/releases/v0.17.1.md)

v0.17.0에는 선택형 **도구 어댑터**가 추가됐다. 첫 어댑터는 Aside(AI 브라우저 CLI)다.
`/vault-init`·`/vault-upgrade`는 `aside` CLI가 있을 때만 제안하고, 승인하면 CLAUDE.md 조항과
운영 가이드 노트를 넣는다. Windows에서는 기동할 때 새 창을 바로 최소화하고 이전 창에 포커스를
돌려주는 기동 도우미 `aside-up.ps1`을 설치하고, Claude Code에서는 aside 명령 앞에서만 실행되는 PreToolUse 훅(`if: Bash(aside *)`)을
따로 확인받아 병합한다. 상태는 `vault_adapters.py`가 읽기 전용으로 보고하며 `/vault-doctor`가
함께 보여 준다. 엔진 규칙 `vault-browser.md`에는 도구와 무관한 9번 원칙(창 기반 앱은 포커스를
뺏지 않게 기동하고 작업이 끝나도 창을 닫지 않는다)이 더해졌다. [변경과 실측](docs/releases/v0.17.0.md)

| 입력 | 산출 |
|:---|:---|
| `/vault-init 연구볼트` | 표준 트리 19 디렉토리 + `vault-config.json` + 시스템 노트·템플릿 + 행동 계약(rules 6종 + CLAUDE.md 스텁 + AGENTS.md) |
| `/vault-session-start` | handoff → hot → index 순서로 직전 상태 복원 + 4항목 브리핑 |
| `/vault-ingest 보고서.md` | 소스 1건 → 원자 노트 분해 + 위키링크 + 기존 노트 갱신 + index 등록 + `[ingest]` 로그 |
| `/vault-process-inbox` | `10-inbox/` 대기열 정제 → 영구 지식 병합 → 원본 `_processed/` 격리 |
| `/vault-day 오늘 미팅 요약…` | `30-journal/YYYY/MM/` 데일리 노트에 위키링크와 함께 기록 |
| `/vault-trace 키워드` | 저널·미팅·지식·결정 노트 횡단 시계열 추적 → 진화·모순·다음 행동 내러티브 |
| `/vault-recall 질의` | 출처 경로·행 번호가 있는 어휘 검색, 추정 컨텍스트 예산 적용 (읽기 전용) |
| `/vault-judge 의미 질문` | 승인된 원문 발췌의 고정 선택지 판단 + 확률/확신도 + 로컬 출처 (외부 API, 참고용) |
| `/jev-ask 1+1은?` | 볼트 없이 직접 질문·선택한 인라인 문맥을 native Noul·Choice·Score로 평가 (승인 범위 내) |
| `/vault-doctor` | 기억 주입의 설정·파일·예산 상태와 다음 조치를 원문 없이 진단 + 도구 어댑터(Aside)와 선택형 deny zone 가드의 설치 상태 (읽기 전용) |
| `/vault-lint` | fail-closed 무결성 검사 → 치명 즉시 치유, 관리성은 사용자 확인 후 처리 |
| `/vault-session-end` | handoff·hot·log 갱신 + **기준 커밋(anchor) 고정** + **교훈 루프**(반복 3회 → 스킬 승격 제안, 승격 후 **관찰 검증 → 확정/롤백 제안**, 기각 초안 전문 보존) + git 커밋(로컬) — **다음 세션 예약** |
| `/vault-upgrade` | ⬆️ **기존 볼트**를 현재 엔진으로 — 누락된 lessons 대장(+기각 대장 섹션)·git 훅·anchor 멱등 설치 + **`.claude/rules/` 3층 계약 마이그레이션**(사용자 값 불변, 엔진 소유 rules만 스탬프 비교 교체) |

---

<div align="center">

## 🏗️ 아키텍처 — 엔진과 데이터의 분리

</div>

```mermaid
flowchart TB
    subgraph user["👤 사용자"]
        U["/vault-* 명령 · 일상 작업"]
    end

    subgraph plugin["🔧 플러그인 = 엔진 (이 리포)"]
        CMD["commands/<br/><i>슬래시 명령 14종</i>"]
        HOOK["hooks/<br/><i>SessionStart 자동 주입</i>"]
        HC["vault_healthcheck.py<br/><i>fail-closed 무결성</i>"]
        BK["backup_vault.py<br/><i>검증 가능한 세대별 스냅샷</i>"]
        TPL["assets/templates/<br/><i>노트·시스템 템플릿 15종 + 엔진 rules 6종</i>"]
        SK["SKILL.md<br/><i>작업 규율</i>"]
    end

    subgraph vault["💾 볼트 = 데이터 (사용자 소유, 평문 마크다운)"]
        CFG["00-meta/vault-config.json<br/><i>볼트 감지 마커 + 정책 단일 출처</i>"]
        HOT["hot.md<br/><i>500단어 캐시</i>"]
        HND["handoff.md<br/><i>세션 인계</i>"]
        IDX["index.md · log.md"]
        KNW["20-knowledge/<br/><i>원자 노트 + 위키링크 그래프</i>"]
    end

    U --> CMD
    TPL -.vault-init 1회.-> vault
    CMD -->|정책 룩업| CFG
    CMD --> KNW
    CMD --> IDX
    HOOK -->|볼트 감지 시| HND
    HOOK --> HOT
    HOOK -.컨텍스트 주입.-> U
    HC -->|검사| vault
    vault -->|독립 스냅샷| BK

    style CFG fill:#A855F7,color:#fff
    style HOOK fill:#7C3AED,color:#fff
    style HC fill:#EF4444,color:#fff
    style HOT fill:#F59E0B,color:#000
    style HND fill:#F59E0B,color:#000
    style KNW fill:#0EA5E9,color:#fff
```

기계가 검사하는 볼트 정책(deny zone·필수 프런트매터 키·Enum·로그 태그·SSOT 사실)은 `vault-config.json`에 선언된다. 노트 작성·교훈 판단·업그레이드 절차는 commands와 rules에 정의된다.
`00-meta/vault-config.json`이 없으면 주입 훅은 **조용히 무동작**한다. 볼트 검사기와 해당 명령은 볼트가 아니라는 안내 후 종료한다. 직접 Jev 질문은 볼트 감지 전에 연결하며 config가 필요 없다.

---

<div align="center">

## 🧠 계층형 메모리 — 전부 읽으면 터지고, 안 읽으면 기억상실

</div>

```mermaid
flowchart LR
    L0[".claude/rules/ 6종 + CLAUDE.md 스텁<br/><i>상주 계약 (3층)</i><br/>엔진 규칙 + 볼트 고유"] --> L1["hot.md<br/><i>핫 캐시</i><br/>500 단어"]
    L1 --> L2["handoff.md<br/><i>세션 캐시</i><br/>직전 세션 인계"]
    L2 --> L3["볼트 전체<br/><i>장기 저장소</i><br/>grep · index 페이징"]

    style L0 fill:#EF4444,color:#fff
    style L1 fill:#F59E0B,color:#000
    style L2 fill:#A855F7,color:#fff
    style L3 fill:#0EA5E9,color:#fff
```

OS 메모리 계층처럼 읽는다: **자주 쓰는 것일수록 위층, 필요한 만큼만, 위층부터.**
SessionStart 훅이 위 두 계층(handoff+hot)을 자동 주입하므로 대부분의 세션은 시작 즉시 직전 상태를 이어받는다.

세션 컨텍스트에는 크기 제한이 필요하다. 그래서 v0.8.0부터 healthcheck 섹션 11이 **토큰 예산**(`hot_max_tokens` / `handoff_max_tokens`)으로 비대화를 감시한다. **이 로컬 개선판은 주입 시에도 각 섹션을 추정 예산 안으로 줄인다.** 헤더·생략 표시를 포함하고 0이면 해당 섹션을 주입하지 않는다. 바이트 읽기 상한과 볼트 내부 경로 검증도 적용한다.
계산은 기존 검사기의 **문자 종류별 추정치**를 사용한다. 실제 모델 토크나이저·청구 토큰과 같지는 않다. 500단어는 작성 권고다. **추정 토큰 예산은 비용 예산이고, 호스트 전송 상한(Claude Code 훅 출력 10,000자 — 엔진은 9,500자로 묶는다)은 별도다.** 합친 출력이 넘치면 헤더 몫을 먼저 떼고 토큰 예산 비율로 섹션별 글자 상한을 나눠 줄·단어 경계(없으면 글자 위치)에서 자르며 두 헤더는 남긴다. 잘린 섹션 끝의 생략 표시에는 들어가는 한 원문 경로, 생략된 제목(최대 5개), 주제 검색용 `/vault-recall` 안내가 붙고, 아니면 짧은 표시만 남는다.

⚠️ **이 계층이 낡는 것도 감시 대상이다.** handoff의 기준 커밋(anchor)은 session-end만 갱신하므로, git HEAD가 anchor보다 임계(기본 3커밋, `anchor_drift_threshold`) 이상 앞서면 **세션이 session-end 없이 닫혔다**는 신호다 — v0.8.1부터 healthcheck 섹션 12가 이 거리를 재서 콘솔 요약에 띄운다(실사례: remember 미실행 3주 공백을 어떤 계기판도 못 잡았다). anchor가 아직 템플릿 값 `(없음)`인 handoff는 계약 위반이 아니다 — git을 쓰지 않는 볼트는 이 검사를 생략하고, git 볼트는 이 볼트 폴더를 바꾼 커밋이 `anchor_drift_threshold`개 이상 쌓였을 때만 "session-end 기록 없음"으로 알린다.

상주 계약(L0)은 v0.6.0부터 **소유권으로 3층 분리**된다:

| 층 | 파일 | 소유 | 업그레이드 |
|---|---|---|---|
| 엔진 규칙 | `.claude/rules/vault-*.md` 6종 (architecture·linking·frontmatter·workflow·collab·browser) | 엔진 | `/vault-upgrade`가 `engine=` 스탬프 비교 후 **통째 교체** |
| 볼트 정체성·고유 규칙 | `CLAUDE.md` (스텁 + 사용자 추가분) | 사용자 | 건드리지 않음 |
| 타 에이전트 계약 | `AGENTS.md` | 생성 산출물 | rules에서 재생성 (Claude Code는 이 파일을 읽지 않는다) |

`paths` 프런트매터 없는 rules는 세션 시작 시 CLAUDE.md와 **동등 우선순위로 무조건 로드**되고(공식 사양), 서브에이전트에도 동등 상속된다(headless 실측 검증). 분할의 목적은 토큰 절약이 아니라 **업그레이드를 병합에서 파일 교체로 바꾸는 것**이다 — 엔진 규칙과 사용자 편집이 한 파일에 섞이는 순간 모든 업그레이드가 diff 병합이 된다.

선택적으로 **장기 기억 MCP**(예: [memoryhub.ai](https://memoryhub.ai))를 세션 횡단 회상 계층으로 연결할 수 있다 — 단 역할 경계는 엄격하다: **볼트 = 진실의 원천(사람이 읽는 구조화 지식), 장기 기억 MCP = 기계 회상(세션 횡단 교훈·결정 원칙)**. 회상이 볼트와 모순되면 볼트가 우선한다.

교훈도 계층을 탄다 — **자기개선 루프**: 매 세션의 교훈이 `00-meta/lessons.md` 대장에 축적되고, 같은 교훈이 **3회 반복**되면 `/vault-session-end`가 스킬 승격(CLAUDE.md 계약 조항 · 새 명령 · 기존 문서 보강)을 제안한다. **자동 승격은 없다 — 제안뿐이고 승인은 사람이 한다.** 잘못된 교훈이 규칙으로 굳는 오염을 구조로 차단한 것이다.

v0.8.3부터 루프는 승격 **이후**까지 닫힌다(WikiSkill의 gating·rollback 비대칭 흡수): 승격된 조항은 `검증중` 상태로 관찰 기간(기본 3세션)을 거쳐 확정되고, 역효과가 관찰되면 롤백이 **제안**된다(승인은 역시 사람). 롤백돼도 대장 기록은 지워지지 않는다 — **조항은 가역, 대장은 영속.** 기각된 승격 초안도 전문이 기각 대장에 보존되어, 같은 초안의 재발명 대신 기각 사유를 해소한 개선 재제안만 허용된다.

```mermaid
sequenceDiagram
    autonumber
    participant User as 👤 사용자
    participant Hook as 🪝 SessionStart
    participant LLM as 🤖 Claude
    participant Vault as 💾 볼트 (평문 파일)

    User->>LLM: claude 시작
    Hook->>Vault: vault-config.json 감지
    rect rgb(124, 58, 237)
    Hook-->>LLM: handoff + hot 자동 주입 (직전 세션의 기억)
    end
    User->>LLM: 작업 요청
    LLM->>Vault: 원자 노트 생성 · 위키링크 · index 등록 · [태그] 로그
    User->>LLM: /vault-session-end
    rect rgb(16, 185, 129)
    LLM->>Vault: handoff·hot·log 갱신 — 다음 세션의 나에게 편지
    end
    Note over Vault: 세션은 죽어도 기억은 파일로 남는다
```

---

<div align="center">

## 🧱 6개 핵심 철학

</div>

```mermaid
graph TB
    subgraph philosophy["하나의 명제"]
        H["에이전트의 기억은 모델이 아니라<br/>파일에 있어야 하고,<br/>그 파일은 사람이 읽을 수 있어야 한다"]
    end

    subgraph six["6 기둥"]
        P1["1️⃣ 컨텍스트는 필멸<br/>평문은 영속"]
        P2["2️⃣ 엔진과 데이터의<br/>엄격한 분리"]
        P3["3️⃣ 지식은 저장이 아니라<br/>연결로 복리"]
        P4["4️⃣ 기억은<br/>계층으로 읽는다"]
        P5["5️⃣ 자율 지침은 부패<br/>코드 강제만 산다"]
        P6["6️⃣ 볼트가 아니면<br/>침묵한다"]
    end

    H --> P1
    H --> P2
    H --> P3
    H --> P4
    H --> P5
    H --> P6

    style H fill:#A855F7,color:#fff
    style P1 fill:#0EA5E9,color:#fff
    style P2 fill:#EC4E20,color:#fff
    style P3 fill:#10B981,color:#fff
    style P4 fill:#F59E0B,color:#000
    style P5 fill:#EF4444,color:#fff
    style P6 fill:#7C3AED,color:#fff
```

| # | 철학 | 한 줄 |
|:---:|:---|:---|
| 1 | **컨텍스트는 필멸, 평문은 영속** | handoff는 "다음 세션의 나에게 쓰는 편지". 10년 뒤에도 열리는 매체에 기억을 둔다 |
| 2 | **엔진 ≠ 데이터** | 플러그인은 지식을 한 글자도 담지 않는다. 정책은 볼트의 `vault-config.json` 한 파일 |
| 3 | **연결이 복리를 만든다** | 원자 노트 + 밀집 위키링크. **고아 링크는 오류가 아니라 미래 노트의 예약** |
| 4 | **계층으로 읽는다** | hot 500단어(캐시) → handoff(인계) → index(지도) → grep(페이징) |
| 5 | **자율 지침은 부패한다** | 스키마·태그·링크 무결성은 산문 규칙이 아니라 fail-closed 검사기로 강제. 증거는 서술이 아니라 exit code |
| 6 | **볼트가 아니면 침묵** | config 없는 디렉토리에선 전 컴포넌트 무동작. 설정 키를 비우면 그 기능만 꺼진다(우아한 성능 저하) |

이 플러그인은 새로운 발명이 아니라 **오래된 세 전통의 합류점**이다 — 제텔카스텐(1960년대 지식 관리), 유닉스 철학(평문·작은 도구·침묵), 에이전틱 메모리(2020년대 AI). 새것은 조합뿐이고, 그래서 오래간다.

---

<div align="center">

## 📦 무엇이 들어 있나

</div>

```
agentic-vault/
├── .claude-plugin/                    ← plugin.json · marketplace.json (v0.68.0 · MIT)
├── .codex-plugin/plugin.json          ← Codex 플러그인 manifest · 공통 skills 사용
├── .agents/plugins/marketplace.json   ← Codex용 로컬 marketplace
├── antigravity/                       ← Antigravity CLI용 생성 패키지 (scripts/build_antigravity_package.py가 만든다, 손으로 고치지 않음)
├── AGENTS.md                          ← 이 저장소를 고치는 기여자·에이전트 안내 (볼트에 설치하지 않음)
├── .claude/CLAUDE.md                  ← Claude Code가 위 안내를 불러오는 한 줄 (@../AGENTS.md)
│
├── commands/                          ← 14개 슬래시 커맨드
│   ├── vault-harden.md                ← 출처·공유 상태·시간 대장·교훈·품질·보정
│   ├── vault-init.md                  ← 볼트 스캐폴딩 (1회)
│   ├── vault-session-start.md         ← 세션 복원 — handoff→hot→index 브리핑
│   ├── vault-session-end.md           ← 세션 마감 — 인계 갱신 + git 커밋  🔥
│   ├── vault-day.md                   ← 데일리 저널
│   ├── vault-ingest.md                ← 소스 → 원자 노트 소화 (LLM Wiki 패턴)
│   ├── vault-process-inbox.md         ← 인박스 정제 + _processed 격리
│   ├── vault-lint.md                  ← 무결성 검증 + 자가 치유  🛡️
│   ├── vault-trace.md                 ← 키워드 시계열 횡단 추적
│   ├── vault-recall.md                ← 출처·예산이 있는 읽기 전용 검색
│   ├── vault-judge.md                 ← 선택 근거의 Jev 의미 판단 + 보류·출처 보고
│   ├── jev-ask.md                     ← 볼트 없는 직접 질문 · 승인된 Jev-first 라우팅
│   ├── vault-doctor.md                ← 기억 주입 상태의 읽기 전용 진단
│   └── vault-upgrade.md               ← 기존 볼트를 현재 엔진으로 (멱등)  ⬆️
│
├── hooks/
│   ├── antigravity_hook.py            ← Antigravity CLI 모드 공용 도우미 (훅 입력 읽기·볼트 찾기·처리기 하나만 동작)
│   ├── hooks.json                     ← SessionStart 바인딩 (주입 + 비동기 검사)
│   └── session_start.py               ← handoff·hot 자동 주입  🔥
│
├── skills/agentic-vault/
│   ├── SKILL.md                       ← 작업 규율 (중복 grep → 스키마 → 링크 → 기록)
│   ├── references/
│   │   ├── antigravity.md             ← Antigravity CLI 설치 · 스킬 이름 · 자리표시자 · 훅 · 한계
│   │   ├── codex.md                   ← Codex 작업 연결 · 경로 · 권한 · 훅 규약
│   │   ├── linking-rules.md           ← 위키링크 규율 (고아 링크 철학 포함)
│   │   └── memory-tiers.md            ← 계층형 메모리 + SSOT 룩업 설계
│   └── scripts/
│       ├── vault_healthcheck.py       ← fail-closed 무결성 검사기 (섹션 11: 주입 토큰 예산)  🛡️
│       ├── bizrouter_client.py        ← 선택형 BizRouter Decisions API 어댑터 (google/gemini-decision-1)
│       ├── backup_vault.py            ← 세대별 스냅샷 + SHA-256 검증 + 새 경로 복구
│       ├── vault_recall.py            ← 예산·출처가 있는 어휘 검색
│       ├── vault_retrieval.py         ← 시간·2단계 링크·BM25/RRF·선택형 외부 후보
│       ├── vault_memory.py            ← 출처를 검증한 기억 단위·중복·충돌 (읽기 전용)
│       ├── vault_lesson_metrics.py    ← 적용된 교훈의 성공·재발·역효과 관측
│       ├── vault_links.py             ← 관련 노트 후보·해시·검토용 diff (읽기 전용)
│       ├── vault_judge.py             ← 원문 발췌 바인딩 · 오프라인 prepare · 승인된 run
│       ├── jev_ask.py                 ← 인라인 Noul·Choice·Score · prepare/run --input -
│       ├── jev_client.py              ← Jev 고정 선택지 API (stdlib-only, 한 번 호출) · 비밀 필터 단일 출처
│       ├── vault_doctor.py            ← 설정·파일·예산 원인별 진단
│       ├── vault_adapters.py          ← 선택형 도구 어댑터(Aside·deny zone 가드·교훈 단서) 상태 읽기 전용 진단
│       ├── vault_proposals.py         ← 교훈 제안 이력 + 대상 해시 확인 후 적용
│       ├── vault_evidence.py          ← 파일 버전·검증 근거 연결 + 현재 상태에 따른 인계
│       ├── vault_bundle.py            ← 선택한 여러 Markdown의 중단 후 순방향 복구
│       ├── vault_review_plan.py       ← 명시한 의존관계의 읽기 전용 재검토 순서
│       ├── vault_capacity.py          ← 노트 크기와 읽기 상한 비교·도달 일수 추정 (--capacity)
│       ├── vault_handoff_fold.py      ← 오래된 handoff 절을 보관 노트로 무손실 접기
│       ├── vault_plugin_scope.py      ← 플러그인 켠 범위·세션 훅·검사기 사본 진단 (--plugin-scope)
│       ├── vault_lesson_clusters.py   ← 실수 노트의 재발 부류 읽기 전용 보고
│       ├── vault_lesson_cues.py       ← 교훈 단서를 훅이 읽을 목록으로 컴파일
│       ├── vault_worktrees.py         ← 볼트 저장소의 연결 작업 트리를 사본으로 식별
│       ├── vault_commit.py            ← 선언한 파일만 해시 확인 후 커밋 (공유 작업 트리)
│       ├── vault_ontology.py          ← 명시적 유형·연결·지표 정의의 출처 캡처·현재성 확인
│       ├── vault_ontology_query.py    ← 검토된 정확 일치 조회·구조화 계획의 정의·슬롯 점검
│       ├── vault_ontology_cli.py      ← 선택형 온톨로지 계약의 읽기 전용 CLI
│       └── vault_paths.py             ← 경로·deny zone·링크 규칙 단일 출처 (healthcheck·deny zone 가드는 테스트로 고정한 사본)
│
├── assets/templates/                  ← 노트·시스템 템플릿 + 엔진 rules
│   ├── vault-config.json              ← 볼트 정책 단일 출처
│   ├── hot.md · handoff.md · index.md · log.md
│   ├── context.md · tasks.md · decisions.md · mistakes.md · lessons.md
│   ├── frontmatter-schema.md · CLAUDE-vault-stub.md
│   ├── ssot-ledger.md                  ← 선택 시간 대장 v2 (자동 이행 없음)
│   ├── AGENTS-vault-stub.md            ← 공통 rules와 합치는 에이전트 중립 계약
│   ├── rules/                         ← 엔진 소유 행동 규칙 6종 (.claude/rules/로 설치, upgrade가 통째 교체)
│   └── settings-permissions.json      ← deny zone Read 차단 블록
│
├── assets/adapters/aside/             ← 선택형 Aside 어댑터 (/vault-init·/vault-upgrade가 승인 후 설치)
│   ├── aside-up.ps1                   ← Windows 기동 도우미(새 창 최소화·포커스 복귀)
│   ├── browser-clause.md              ← CLAUDE.md 브라우저 도구 조항
│   ├── operations-guide.md            ← 운영 가이드 노트 뼈대
│   └── settings-hooks.json            ← aside 명령에만 걸리는 PreToolUse 훅
│
├── assets/adapters/deny-guard/        ← 선택형 deny zone 가드, Claude Code 전용 (/vault-init이 따로 묻고 승인 후 설치)
│   ├── deny-guard.py                  ← PreToolUse 훅 스크립트 (deny·ask만 내고 allow는 내지 않음)
│   ├── ps-parse.ps1                   ← PowerShell 명령 구문 분석용 자식 프로세스
│   ├── guide.md                       ← 판정표·켜는 법·상태 보고·지연 실측·한계
│   └── settings-hooks.json            ← 9개 도구에 걸리는 PreToolUse 훅 조각 (onFailure: block)
│
├── assets/adapters/lesson-cues/       ← 선택형 교훈 단서 훅, Claude Code 전용 (기본 설치 안 함)
│   ├── lesson-cues.py                 ← PreToolUse 훅 스크립트 (힌트·1회 deny만, allow·ask 없음)
│   ├── guide.md                       ← 단서 형식·켜는 법·한계
│   └── settings-hooks.json            ← 훅 조각
│
└── assets/git-hooks/                  ← git 무결성 게이트 (vault-init이 볼트에 설치)  🛡️
    ├── pre-commit                     ← 커밋 시점 fail-closed 검증 (프런트매터·YAML 위키링크)
    └── pre-push                       ← 원격 push 차단 (로컬 전용 기계 강제)
```

---

<div align="center">

## 🚀 설치

</div>

현재 버전은 **v0.68.0**이며 **Claude Code, Codex 겸용**이고, 같은 저장소의 `antigravity/` 폴더에 Antigravity CLI용 생성 패키지를 함께 싣는다([Antigravity CLI 안내](docs/antigravity.md), 실제 agy 대화 세션으로는 확인하지 않았다). v0.68.0은 [anthropics/formal-math](https://github.com/anthropics/formal-math)(`6bb031d7`, `.github/scripts/comparator-check.sh#L131-L136`, Apache-2.0)의 호출자 강제 검증 규율을 Python 3.10+ 표준 라이브러리만으로 구현해 `vault_coverage.py check`의 선택형 `--require-independent-review`·`--forbid-permitted-gaps`·`--allow-permitted-gap`, `vault_staged_evaluation.py evaluate`·`vault_improvement_cycles.py audit`의 선택형 `--require-independent`, 그리고 `scripts/verify_doc_code_parity.py --audit-report`(18개 핵심 CLI 스크립트 대조)의 선택형 `--forbid-not-read`·`--require-read-clean`을 추가하며 인증서가 묶는 일곱 파일(`checker_sha256`)은 v0.55.0부터 v0.68.0까지 바이트 단위로 유지한다([이번 변경·검증 범위](docs/releases/v0.68.0.md)). v0.67.0은 2026년 공개 코딩 에이전트 CVE 10종(`CVE-2026-22708`·`CVE-2026-55607`·`CVE-2026-39861`·`CVE-2026-50549`·`CVE-2026-63093`·`CVE-2026-30615`·`CVE-2026-42856`·`CVE-2026-34742`·`CVE-2026-75130`·`CVE-2026-86063`)과 지침 문맥 노화 연구 2편(`arXiv:2606.09090`·`arXiv:2607.17937`)에 대응해 순수 ASCII `deny-guard.py`·`ps-parse.ps1`(`engine=0.67.0`)의 Bash/PowerShell 환경 변수 탈취·`git worktree add`·외부 심링크/정션·로컬 섀도 실행 파일 차단, `vault_policy_drift.py`의 워크스페이스 루트 바이너리 플랜팅(`workspace_binary_planting`)·`.windsurf/mcp_config.json`·`mcp_wildcard_http_bind`·`mcp_localhost_http_unauthenticated` 감사, `vault_instruction_hygiene.py`의 다중 호스트 동반 지침(`GEMINI.md`·`.github/copilot-instructions.md`·`.clinerules`·`.windsurfrules` 등) 및 `stale_script_reference` 점검, 그리고 `vault_install_state.py`의 무서브프로세스 40자 Git HEAD SHA 핀 검증(`verify-pins --plugins-manifest`·`status --plugins-manifest`)을 추가하며 인증서가 묶는 일곱 파일(`checker_sha256`)은 v0.55.0부터 v0.67.0까지 바이트 단위로 유지한다([v0.67.0 변경 범위](docs/releases/v0.67.0.md)). v0.66.0은 [SakanaAI/plastic-rnns](https://github.com/SakanaAI/plastic-rnns)(TMLR, `bbd20a0c`)과 [arXiv:2610.07907](https://arxiv.org/abs/2610.07907) / [SakanaAI/continuous-memory-machines](https://github.com/SakanaAI/continuous-memory-machines)(`2bdb6a4d`)의 평가 방법론에서 영감받은 세 가지 표준 라이브러리 전용 평가·무결성 제어를 클린룸 구현해 쌍 어블레이션 기여도·`illusion_of_memory_use` 감사(`scripts/eval_activation.py` · `scripts/evaluate_lesson_cue_effects.py --ablation-audit`), 복제 앵커 격리 기반 순차 전이 `BWT/FWT` 감사(`scripts/evaluate_memory_lifecycle.py --transfer-audit --transfer-control`), 그리고 다회 시드 집계 무결성·합성 규모 외삽 프로브(`scripts/eval_integrity.py`, [안내](docs/evaluation-integrity.md))를 추가하며 인증서가 묶는 일곱 파일(`checker_sha256`)은 v0.55.0부터 v0.66.0까지 바이트 단위로 유지한다([v0.66.0 변경 범위](docs/releases/v0.66.0.md)). v0.65.0은 [morluto/rea](https://github.com/morluto/rea)(MIT, `8aae53b5`)에서 영감받은 네 가지 표준 라이브러리 전용 보안·테스트 위생 패턴을 선별 구현해 순수 ASCII `deny-guard.py`·`ps-parse.ps1`(`engine=0.65.0`)과 `vault_policy_drift.py`의 GNU `env` 묶음 플래그(`-iu`/`-iC`/`-ivS`)·`-a`/`-C`/`-P`·`-S`/`--split-string=` 완전 언래핑(`mcp_env_split_opaque` 포함), `vault_policy_drift.py` 워크스페이스 실행 표면(`.git/config`·`.gitmodules`·`.yarnrc.yml`·`.envrc`)과 `vault_instruction_hygiene.py`의 UTF-16LE/BE BOM 복호화 및 UTF-32/와이드 텍스트/깨진 UTF-8 완전성 디코더, `vault_instruction_hygiene.py`의 미완 스캔 `clean` 금지(`instruction_scan_incomplete`), 그리고 `scripts/long_temp_suite.py`의 선택형 `--check-residue`·`--fail-on-residue`(종료 코드 `4`)를 추가하며 인증서가 묶는 일곱 파일(`checker_sha256`)은 v0.55.0부터 v0.65.0까지 바이트 단위로 유지한다([v0.65.0 변경 범위](docs/releases/v0.65.0.md)). v0.64.0은 공유 선형 시간 `vault_hidden_text.py`의 ANSI/C0 터미널 이스케이프 제거 및 EchoLeak 외부 이미지·위험 URI 무력화(`CVE-2025-58160`·`CVE-2025-32711`·`arXiv:2509.10540`), `vault_policy_drift.py`의 `.cursor/rules/mcp.json`·`.vscode/mcp.json`(`mcp-remote` `CVE-2025-6514`)·`.vscode/tasks.json`·`.devcontainer/devcontainer.json` 및 라이브 `.git/config`/`CVE-2026-26268`·`.gitmodules`/`CVE-2025-48384`·`.yarnrc.yml`/`CVE-2025-59828`·`.envrc` 실행 감사와 `completeness_ledger`(`NVIDIA/SkillSpector`), 선택형 `deny-guard.py`·`ps-parse.ps1`(`engine=0.64.0`)의 `sed r/w`·`cmd ^`·`-EncodedCommand`·리터럴 문자열 결합·`base64 -d | sh`·`git config` 6종 우회 차단(`CVE-2025-64755`·`arXiv:2607.21642`), 그리고 `vault_instruction_hygiene.py`의 `.claude/agents/*.md`·`.claude/commands/*.md`·`.agents/` 확장 및 YAML `hooks:`/`allowed-tools`·`Log-To-Leak`(`arXiv:2610.36108`)·`completeness_ledger`를 추가하며 인증서가 묶는 일곱 파일(`checker_sha256`)은 v0.55.0부터 v0.64.0까지 바이트 단위로 유지한다([v0.64.0 변경 범위](docs/releases/v0.64.0.md)). v0.63.0은 `deny-guard.py`·`ps-parse.ps1`(`engine=0.63.0`)의 ParseGap(`$'...'`·`\\\n`·표적 와일드카드/중괄호) 방어, 3호스트·동반 워크스페이스 설정/MCP 드리프트 감사(`vault_policy_drift.py` `.codex/config.toml`·`.gemini/settings.json`·`.agents/mcp_config.json`·`.cursor/mcp.json`·`.vscode/settings.json`), `vault_hidden_text.py`의 BMP 변형 선택자 `U+FE00`–`U+FE0E`/`<noscript>`/확장 CSS/YAML `#` 주석 정리, `vault_handoff_fold.py`의 숨김 마크업 차단·무근거 정책 요약 경고(`--reject-ungrounded-summary-policy`)·`vault_append_io.py` 감사 로그 배선(`--audit-log`) 및 기본 `vault_recall.py` 은퇴 노트 `lifecycle_status` 노출을 추가하며 인증서가 묶는 일곱 파일(`checker_sha256`)은 v0.55.0부터 v0.63.0까지 바이트 단위로 유지한다([v0.63.0 변경 범위](docs/releases/v0.63.0.md)). v0.62.0은 `shirudo-dev/shirudo`(`BSD-2-Clause`, `dbdb125e`)의 무의존성 엔지니어링·감사 패턴 세 가지를 선별 흡수해 크래시 안전 append-only 로그 꼬리 복구(`vault_append_io.py` · `docs/append-io.md`), 구조화된 적대적 보안 감사 규약(`docs/security-audit-protocol.md`), 그리고 기계적 양방향 문서↔코드 CLI·`SECURITY.md` 일치 CI 게이트(`scripts/verify_doc_code_parity.py`)를 추가하며 인증서가 묶는 일곱 파일(`checker_sha256`)은 v0.55.0부터 v0.62.0까지 바이트 단위로 유지한다([v0.62.0 변경 범위](docs/releases/v0.62.0.md)). v0.61.0은 위험 `.claude/settings*.json` 키·`.mcp.json` SHA-256 드리프트·정적 위험 감사(`vault_policy_drift.py` 확장, `CVE-2025-59536`·`CVE-2026-21852`·`CVE-2025-54136`), 공유 선형 시간 숨김 텍스트 정리기(`vault_hidden_text.py`)의 `vault_recall.py`/`vault_retrieval.py` 동등성(`--raw-snippets` 대조군 유지), 선택형 양파일 `AGENTS.md`/`CLAUDE.md`·`SKILL.md` DDIPE 위생 감사(`vault_instruction_hygiene.py` · `docs/instruction-hygiene.md` · `vault_doctor --instruction-hygiene`), 그리고 `scripts/eval_stats.py`의 임의시점 유효 `jeffreys_beta_e_value()`·`sequential_e_process()`를 추가하며 인증서가 묶는 일곱 파일(`checker_sha256`)은 v0.55.0부터 v0.61.0까지 바이트 단위로 유지한다([v0.61.0 변경 범위](docs/releases/v0.61.0.md)). v0.60.0은 `SessionStart`·`vault_doctor`의 Obsidian `%% ... %%` 숨김 주석 및 비렌더링 `<svg>` 메타데이터 차단(`_strip_hidden_markup`), 봉인 기준선 대비 `.claude/settings*.json` 운영자 `permissions.deny` 규칙 삭제·훅 스크립트 SHA-256 드리프트 읽기 전용 진단(`vault_policy_drift.py` · `docs/policy-drift.md` · `vault_doctor --policy-drift`), 그리고 `v0.59.0` `status: withdrawn`/`superseded`의 회상(`vault_retrieval.py` `--as-of` · `--exclude-withdrawn` · `--exclude-superseded`)·헬스체크(`vault_healthcheck.py --exclude-retired` · `exclude_retired_from_active_checks`) 비파괴 연동을 추가하며 인증서가 묶는 일곱 파일(`checker_sha256`)은 v0.55.0부터 v0.60.0까지 바이트 단위로 유지한다([v0.60.0 변경 범위](docs/releases/v0.60.0.md)). v0.59.0은 `openai/math`(Apache-2.0)의 아카이브 거버넌스 규율을 선별 흡수해 선택형 읽기 전용 노트 철회·대체 수명주기 감사기(`vault_lifecycle.py`, `docs/note-lifecycle.md`; 기본 `vault_healthcheck.py` `enums.status`에 `withdrawn`·`superseded` 추가), `scripts/verify_release_claims.py`의 정확 번들 트리 소속·`0`건 음성 증거 검사(`check_exact_tree_membership` · `--require-independent-review`), 그리고 `vault_coverage.py`의 `review_status`·`automation_methods`·불변 `spec_files`/`solution_files` 분리·`permitted_gaps` 화이트리스트를 추가했다([v0.59.0 변경 범위](docs/releases/v0.59.0.md)). v0.58.0은 `SessionStart`·`vault_doctor`의 비(非)렌더링 숨김 마크업·주석 주입 차단(`_strip_hidden_markup`, 원본 노트 불변), `scripts/eval_stats.py`의 표준 라이브러리 전용 Holm–Bonferroni 보정(`holm_bonferroni_adjust`)·PPI++ 신뢰구간(`ppi_pp_mean_ci`), 선택형 `deny-guard.py`(`engine=0.58.0`)·`vault_task_contracts.py`의 결정론적 거부 복구 안내(`Next legal steps:`·`next_legal_steps`), 그리고 번들 `/aside-repl` 명령(PR #25)과 Jarvis Telegram 브리지(PR #26) 제거(명령 14개·Antigravity CLI 스킬 15개)를 담았다([v0.58.0 변경 범위](docs/releases/v0.58.0.md)). v0.57.0은 `scripts/eval_stats.py`(평면·층화 매크로 짝 부트스트랩 95% 신뢰구간·결정론적 2-폴드 교차 적합, `evaluate_recall.py --bootstrap-ci`), `scripts/eval_recall_hygiene.py`(분할 간 근사 중복 질의 누수 감사·격리 사본 마크다운 레이아웃 불변성 프로브, `evaluate_recall.py --check-split-leakage`·`--layout-invariance`), `scripts/sync_result_tables.py`(JSON-마크다운 결과 표 fail-closed 동기화), `commands/vault-recall.md`의 멀티턴 후속 질의 보완 지침, 선택형 `scripts/rerank_candidates.py`(TypeSafe Jev·BizRouter 단일 `choice` 기반 2단계 후보 재정렬)를 추가하고, 독립 저장소 [`Technoetic/webapp6`](https://github.com/Technoetic/webapp6)로 분리된 내장 `webapp-principles` 스킬과 문서를 제거했다(Antigravity CLI 스킬 17→16개, [v0.57.0 변경 범위](docs/releases/v0.57.0.md)). v0.56.0은 `scripts/verify_eval_plan.py`(사전 등록 평가 계획 봉인·사후 개정 이중 판정), `vault_install_state.py`(자체 `manifest_sha256` 검증·`near_misses` 드리프트 진단), `vault_coverage_matrix.py`(`vault_doctor --coverage` 호스트×OS×어댑터 지원/비지원/미측정 표), `scripts/eval_activation.py`(선택형 `--check-activation` 사일런트 노옵 방지 감사, 종료 코드 `70`)를 추가하며 인증서가 묶는 일곱 파일(`checker_sha256`)은 v0.55.0과 바이트 단위로 유지한다([v0.56.0 변경 범위](docs/releases/v0.56.0.md)). v0.55.0은 `vault_lint_extensions.py`의 검증일 노화·연도 경계 경고(`checked-at-stale`·`review-by-passed`)와 결정론적 별칭 충돌 린트(`alias-collision`), `vault_egress.py`의 URL 쿼리 비밀키·서명 검사(`egress-url-secret`), `vault_cloud_sync.py`의 읽기 전용 클라우드 동기화 경고·첫 실행 기능 요약(`vault_doctor --cloud-sync`·`--summary`, `backup_vault.py`·`vault_okf.py` `stderr` 안내), 그리고 반증 가능한 ADR 템플릿과 무근거 결론 번복 점검을 추가하며 `checker_sha256`를 계획적으로 전환했다([v0.55.0 변경 범위](docs/releases/v0.55.0.md), [인증서 전환 안내](docs/releases/v0.55.0.md#하위호환업그레이드)). v0.54.1은 `SessionStart`·`vault_doctor`·저장소 정적 위생 검사에 `Default_Ignorable` 불가시 유니코드 7종(`U+00AD`, `U+034F`, `U+061C`, `U+200E`, `U+200F`, `U+3164`, `U+FFA0`) 차단을 보강하고, 추적 텍스트 파일 5개의 선두 UTF-8 BOM 정리·CI BOM 검사, `backup_vault.py` POSIX 부모 디렉터리 `fsync`, 그리고 CI 경고 전용 SHA-256 고정 `actionlint v1.7.12`와 저장소 Dependabot 보안 업데이트를 추가했다([v0.54.1 변경 범위](docs/releases/v0.54.1.md)). v0.54.0은 `SessionStart`·`vault_doctor` 불가시 유니코드 밀수·양방향 제어 차단, 읽기 전용 훅 배선 감사(`vault_hook_wiring.py` · `--hook-wiring`), 결정론적 설치 상태 원장과 소유권 보호 안전 제거(`vault_install_state.py` · `--install-state`), 저장소 CI 정적 보안·이식성 시험 4종, 그리고 출처 고정 릴리스 주장 검증기(`scripts/verify_release_claims.py`)를 추가했다([v0.54.0 변경 범위](docs/releases/v0.54.0.md)). v0.53.2는 공개하지 않은 v0.53.1 후보 태그를 대체해 v0.53.0 외부 평가에서 나온 보안·문서 정합성, `vault_doctor` 비밀 마스킹 일치, `first_handoff.py` CLI 인자, Hypothesis 긴 경로 읽기, `jarvis_bridge.py` 개인 경로 정리, 표준 라이브러리 병렬 시험 실행기(`scripts/run_unittest_parallel.py --workers 4`), 그리고 시험·잠금 경합 수정 2건을 함께 공개했다([v0.53.2 변경 범위](docs/releases/v0.53.2.md)). v0.53.0은 명시적인 한국어 절차 순서 질의의 검색 동점 처리, 두 세션의 인계 결과를 채점하는 실험, 첫 인계 실습을 제공한다([v0.53.0 변경 범위](docs/releases/v0.53.0.md)). v0.52.1은 healthcheck의 같은 번호 결정·실수 항목 보고(섹션 14d, 보고 전용), `SessionStart`의 가짜 머리글 줄 무력화, `jev_ask.py --escalate-bizrouter`의 Jev 원답 보존과 BizRouter 모델 축소(`google/gemini-decision-1`만), 저장소의 `v*` 태그 규칙 집합과 비공개 취약점 제보를 다루며 [v0.52.1 변경 범위](docs/releases/v0.52.1.md)에 적었다. 이 변경은 공개하지 않은 v0.52.0 후보에 처음 들어갔으며, v0.52.1은 긴 Windows TEMP 폴더에서 실패하던 저장소 도구·평가 스크립트·`vault_lesson_metrics.py`·시험 fixture를 고쳐 함께 공개했다. v0.51.0은 독립 평가 결함 수정(Windows 긴 경로·`SessionStart` 비밀 마스킹·Antigravity `Stop` 중복 방지·초기 `/vault-init` 청결성·시험 격리·문서 복구)과 선택형 BizRouter Decisions 어댑터(`google/gemini-decision-1`)를 다뤘다([v0.51.0 변경 범위](docs/releases/v0.51.0.md)). v0.50.0은 저장소 CI의 낡은 풀 리퀘스트 실행 취소와 healthcheck의 선택형 `--worktree-heads`(어느 로컬 분기·태그에도 없는 HEAD를 가진 연결 작업 트리 확인) 두 항목을 다뤘다([v0.50.0 변경 범위](docs/releases/v0.50.0.md)). v0.49.0의 선택형 작업 명세·단계별 검증·개선 반복 관찰은 유지한다. v0.48.0의 Antigravity CLI 겸용 패키지: 세션 시작 훅의 Antigravity 모드, Stop 사건의 체크포인트, 패키지 생성기와 생성 패키지, 격리 설치 확인 도구, 호스트 중립 공용 문구, 문서와 판 표면의 여섯 항목을 다뤘다. Claude Code·Codex의 기본 훅 정의와 설치 구조는 그대로다. v0.47.0의 안내서 대조 검토 반영과 aside-repl 절차 명령: 열한 항목(기여자 안내, 브리지의 선택형 모델·노력 수준과 실패하는 정기 브리핑의 시도 상한, 교훈 은퇴 사유, 인박스 처리의 완료 조건, 종료 기록의 독자, 문구 정리, `/aside-repl` 절차 명령, 시험 fixture의 경합, v0.46.0 문서 정정)을 다뤘다. 여덟은 대조 검토가 찾은 것이고, `/aside-repl` 절차 명령은 같은 검토에서 함께 다룬 요청이며, 마지막 둘은 v0.46.0 릴리스에서 넘어온 것이다. 엔진 사본 소유 줄은 시험 뒤 넣지 않았다. v0.46.0의 금지 구역 정규화와 검사 빈틈 보강은 유지하며, v0.45.1 이하에서 올 때의 경고 승격 인증서 전환 순서는 [v0.46.0 업그레이드 안내](docs/releases/v0.46.0.md#하위호환업그레이드)에 있다. v0.45.1의 검색 근거 관찰과 교훈 효과 평가는 유지한다.

하드링크 읽기, 구조화된 비밀값 전송과 순환·과대 입력을 제한한다. git 볼트의 healthcheck 스탬프는 `engine=0.68.0`이다. 선택형 deny zone 가드(`deny-guard.py`·`ps-parse.ps1`)는 v0.67.0 이후 무변경이므로 `engine=0.67.0`을 유지한다. 규칙 6종은 기존 스탬프를 유지하며(`vault-architecture.md`·`vault-linking.md`·`vault-frontmatter.md`는 `engine=0.6.0`) `vault-workflow.md`는 `engine=0.43.0`이다. Aside 도우미 `aside-up.ps1`은 `engine=0.17.0`이다. 기존 행동 정책은 설정 형식만 검증하며 실행 시 자동 집행은 제공하지 않는다.

아래 GitHub 설치 ref와 [Release의 ZIP](https://github.com/Technoetic/agentic-vault/releases/tag/v0.68.0) 경로는 v0.68.0을 가리킨다. 기능 검증과 게시 전 대기 항목은 [v0.68.0 검증 기록](docs/verification/v0.68.0.md)에 있다. 최종 CI·자산·설치 확인 결과는 릴리스의 게시 전 영수증(`verification.json`)에 남는다. 플러그인 게시, 활성 설치 캐시 갱신과 실제 볼트 upgrade는 각각 별도 작업이다. [보안 정책·제보 경로](SECURITY.md), [공통 엔진 사용법](docs/reliability.md), [문서 색인](docs/README.md), 이전 [v0.67.0](docs/releases/v0.67.0.md)·[v0.66.0](docs/releases/v0.66.0.md)·[v0.65.0](docs/releases/v0.65.0.md)·[v0.64.0](docs/releases/v0.64.0.md)·[v0.63.0](docs/releases/v0.63.0.md)·[v0.62.0](docs/releases/v0.62.0.md)·[v0.61.0](docs/releases/v0.61.0.md)·[v0.60.0](docs/releases/v0.60.0.md)·[v0.59.0](docs/releases/v0.59.0.md)·[v0.58.0](docs/releases/v0.58.0.md)·[v0.57.0](docs/releases/v0.57.0.md)·[v0.56.0](docs/releases/v0.56.0.md)·[v0.55.0](docs/releases/v0.55.0.md)·[v0.54.1](docs/releases/v0.54.1.md)·[v0.54.0](docs/releases/v0.54.0.md)·[v0.53.2](docs/releases/v0.53.2.md)·[v0.53.0](docs/releases/v0.53.0.md)·[v0.52.1](docs/releases/v0.52.1.md)·[v0.51.0](docs/releases/v0.51.0.md)·[v0.50.0](docs/releases/v0.50.0.md)·[v0.49.0](docs/releases/v0.49.0.md)·[v0.48.0](docs/releases/v0.48.0.md)·[v0.47.0](docs/releases/v0.47.0.md)·[v0.46.0](docs/releases/v0.46.0.md)·[v0.45.1](docs/releases/v0.45.1.md)·[v0.44.0](docs/releases/v0.44.0.md)·[v0.43.0](docs/releases/v0.43.0.md)·[v0.42.0](docs/releases/v0.42.0.md)·[v0.41.0](docs/releases/v0.41.0.md)·[v0.34.0](docs/releases/v0.34.0.md)·[v0.33.1](docs/releases/v0.33.1.md)·[v0.32.0](docs/releases/v0.32.0.md)·[v0.31.0](docs/releases/v0.31.0.md)·[v0.30.0](docs/releases/v0.30.0.md)·[v0.29.0](docs/releases/v0.29.0.md)·[v0.28.0](docs/releases/v0.28.0.md)·[v0.27.0](docs/releases/v0.27.0.md)·[v0.26.0](docs/releases/v0.26.0.md)·[v0.25.0](docs/releases/v0.25.0.md)·[v0.24.0](docs/releases/v0.24.0.md)·[v0.23.0](docs/releases/v0.23.0.md)·[v0.22.1](docs/releases/v0.22.1.md)·[v0.21.0](docs/releases/v0.21.0.md)·[v0.20.0](docs/releases/v0.20.0.md)·[v0.19.0](docs/releases/v0.19.0.md)·[v0.18.0](docs/releases/v0.18.0.md)·[v0.17.1](docs/releases/v0.17.1.md)·[v0.17.0](docs/releases/v0.17.0.md)·[v0.16.0](docs/releases/v0.16.0.md)·[v0.15.1](docs/releases/v0.15.1.md)·[v0.15.0](docs/releases/v0.15.0.md)·[v0.14.0](docs/releases/v0.14.0.md)·[v0.13.0](docs/releases/v0.13.0.md)·[v0.12.0](docs/releases/v0.12.0.md)·[v0.11.0](docs/releases/v0.11.0.md)·[v0.10.0](docs/releases/v0.10.0.md)·[v0.9.0 변경 기록](docs/releases/v0.9.0.md)을 참고한다.

### 방법 1 — Claude에게 자연어로 부탁 (가장 자연스러움)

Claude Code 터미널에서 평소처럼 말 걸면 됩니다:

```text
agentic-vault 플러그인을 깔아줘. Technoetic/agentic-vault 레포에 있어.
```

Claude가 다음 2단계를 안내합니다 (사용자가 직접 입력):

```text
/plugin marketplace add Technoetic/agentic-vault
/plugin install agentic-vault@agentic-vault
```

> [!IMPORTANT]
> `/plugin` 슬래시 명령은 **사용자가 직접 입력**해야 적용됩니다. Claude가 Bash 도구로 대신 실행할 수 없습니다 (보안 제약). 설치 후 Claude Code를 재시작해야 훅·명령이 로드됩니다.

### 방법 2 — 슬래시 명령 직접 입력

```text
/plugin marketplace add Technoetic/agentic-vault
/plugin install agentic-vault@agentic-vault
```

### 방법 3 — 로컬 클론 (개발 / 커스터마이즈)

저장소를 clone하거나 Release ZIP을 풀고, 아래 경로를 **이 README가 있는 실제 디렉터리**로 바꿔 지정한다.

```text
/plugin marketplace add C:/path/to/agentic-vault
/plugin install agentic-vault@agentic-vault
```

Release ZIP은 풀기 전에 같은 릴리스의 `SHA256SUMS`로 대조할 수 있고, v0.23.0부터는 `gh release verify-asset`으로 GitHub가 게시한 파일과 같은지도 확인할 수 있다(선택 사항, [릴리스 무결성 확인](docs/release-integrity.md)). v0.26.0부터는 태그가 있는 저장소 사본에서 `release_rebuild.py check`로 태그에서 다시 만들어 대조할 수도 있다(선택 사항, [재빌드 명세](docs/release-integrity.md#zip-재현과-재빌드-명세)).

### Codex 설치

터미널에서 공개 저장소를 등록하고 플러그인을 설치한다:

```text
codex plugin marketplace add Technoetic/agentic-vault --ref v0.68.0
codex plugin add agentic-vault@agentic-vault-local
```

Windows PowerShell에서 `codex.ps1` 실행 정책 오류가 나면 위 두 명령의 `codex`를 `codex.cmd`로 바꾼다. 볼트 디렉터리에서 새 Codex 세션을 열고 `$agentic-vault:agentic-vault session-start`로 시작한다. 자동 세션 훅은 `/hooks`에서 정의를 검토하고 신뢰해야 실행된다. [로컬 설치·기존 볼트 전환·명령 대응·검증 방법](docs/codex.md)을 참고한다.

같은 이름의 로컬 소스나 이전 태그가 이미 등록돼 있으면 먼저 등록 소스를 교체한다.
[기존 설치 갱신 절차](docs/codex.md#설치)에 `remove` → 새 태그 등록 → 플러그인 설치 순서를 설명한다.

### Antigravity CLI 설치

터미널에서 이 릴리스 태그의 패키지 폴더를 설치한다:

```text
agy plugin install https://github.com/Technoetic/agentic-vault/tree/v0.68.0/antigravity
```

Release ZIP을 풀었거나 저장소를 clone했다면 그 안의 `antigravity` 폴더 경로를 줘도 된다. 저장소 루트 주소로 설치하면 agy가 Claude Code 플러그인 구조를 자동 변환해 설치하지만, 그 설치로는 인계가 주입되지 않는 것으로 보여 쓰지 않는다. 설치·갱신·직접 해 보는 확인 절차와 한계는 [Antigravity CLI 안내](docs/antigravity.md)에 있다. 실제 agy 대화 세션으로는 확인하지 않았다.

### 요구사항

Python 3.10+ (표준 라이브러리만 사용 — pip 설치 0개). Windows에서 훅 실행은 `sh`(Git Bash)를 요구한다(Claude Code Windows가 이미 요구하는 구성). Antigravity CLI 패키지의 훅은 `sh`·`py -3`·`python` 가운데 있는 실행기로 돈다([훅 동작](docs/antigravity.md#훅-동작)). 옵시디언은 선택이지만 강력 추천 — 그래프 뷰가 지식 네트워크를 보여준다.

**Claude Code는 2.1.295 이상을 권장한다.** 그 이전 버전은 이 플러그인이 `startup|clear|resume`에 등록한 비동기 건강 검사 SessionStart 훅의 바뀌지 않은 컨텍스트를 resume할 때마다 대화에 다시 붙일 수 있다. 근거는 [Claude Code 공식 변경 기록](https://github.com/anthropics/claude-code/blob/main/CHANGELOG.md)의 2.1.295 항목 "Fixed an async SessionStart hook's unchanged context being added to the conversation again on every resume"이다(2026-10-19 원문 확인, 이 저장소에서는 재현하지 않았다). handoff·hot을 넣는 `session_start.py`는 동기 훅이라 이 수정 항목의 대상이 아니다. 권장일 뿐 낮은 버전의 설치나 훅 실행을 막지 않으며 `hooks/hooks.json`은 바꾸지 않았다. 같은 버전에 추가된 `onFailure: "block"`은 훅이 시작하지 못하거나 시간 초과·예상 밖 종료 코드로 끝날 때 동작을 막도록 실패 동작을 바꾸므로 `hooks/hooks.json`에는 채택하지 않았고(v0.32.0의 선택형 deny zone 가드 템플릿만 자기 설정 조각에서 쓴다), Codex에서는 대응 필드가 확인되지 않았다. 설치된 버전은 `vault_doctor.py --host-version`으로 확인하고, 훅 소요 시간과 resume 동작은 [실측 절차(아직 실행하지 않음)](docs/reliability.md#호스트-버전과-sessionstart-실측)를 따른다.

---

<div align="center">

## 📡 사용

</div>

### 볼트 만들기 (1회)

```text
cd my-vault            # 볼트로 쓸 디렉토리 (기존 옵시디언 볼트도 가능)
claude
/vault-init 연구볼트
```

### 매 세션 사이클

```text
/vault-session-start   # 직전 상태 복원 (훅이 이미 주입했으면 브리핑만)
... 작업 ...            # /vault-ingest · /vault-day · /vault-trace
/vault-session-end     # 다음 세션 예약 — handoff·hot·log 갱신 + git 커밋
```

### 관련 노트 연결과 경험 평가

관련 노트를 연결할 때는 [읽기 전용 연결 제안](docs/link-proposals.md) helper로
후보·원문 해시·검토용 diff를 확인할 수 있다. 기존 검색을 기준으로 한 평가에는
별도의 [경험 fixture](tests/fixtures/recall_experience/README.md)가 있으며,
정답 없음·변경된 사실·오염된 근거의 노출을 구분해 기록한다. 합성 평가 결과와
실제 볼트의 답변 품질·공격 성공률은 별도로 평가한다.

추가 [기억 패턴 구현](docs/memory-patterns.md)은 시간 유효성·과거 조회, 최대 2단계
위키링크 검색, BM25/RRF와 선택형 qmd 입력, 출처가 붙은 기억 단위와 중복/충돌 표시,
교훈의 적용 가능성·성공·재발·역효과 관측을 제공한다. 무기억/기존/개선 조건을 같은
예산으로 비교하고 연속 세션의 실제 상태 전제·사후 조건·출처 철회도 평가한다.
기본 검색과 승인 절차는 그대로 사용하며, 핵심 모듈은 표준 라이브러리만 요구한다.

### 장기 기억 MCP 연동 (선택)

장기 기억 MCP 서버가 세션에 연결되어 있으면 두 명령이 자동으로 활용한다 — 미연결이면 조용히 생략(우아한 성능 저하):

- **`/vault-session-start`** — 시작 시 1회 회상(recall)로 세션 횡단 맥락을 로드. **회상이 볼트와 모순되면 볼트 우선.**
- **`/vault-session-end`** — 세션을 횡단해 유효한 교훈·결정 원칙만 **신뢰도 기반으로 선별 커밋**(remember). 일회성 세부사항·handoff와 겹치는 만료성 상태는 제외.

예: [memoryhub.ai](https://memoryhub.ai) — 원 볼트(이 플러그인의 모체)가 실전 검증한 구성. SDK 기반 SaaS라 공식 MCP 서버가 없어 자체 stdio 브리지로 연동했다. 같은 사실을 볼트와 MCP 양쪽에 중복 저장하지 않는 것이 경계 규칙이다.

### 볼트 정책 선언 — vault-config.json

<details>
<summary><b>📋 기본 템플릿 설정 키 24개 전체 — 클릭하여 펼치기</b></summary>

| 키 | 설명 |
|:---|:---|
| `vault_name` | 볼트 표시 이름 |
| `language` | 볼트 주 언어 (`ko`, `en` 등) — 생성 노트·브리핑 언어 |
| `deny_zones` | 읽기·스캔 절대 금지 경로 목록 (격리·아카이브·바이너리 구역). 대소문자·NFC/NFD 표기 차이는 무시 |
| `exclude_dirs` | 스캔 제외 디렉토리 (node_modules, .git 등 — 금지 구역은 아님) |
| `frontmatter_roots` | 프런트매터 스키마 검사를 적용할 루트 경로 목록 |
| `frontmatter_exempt_paths` | 위 루트 안에서도 프런트매터 스키마 검사를 면제할 경로 목록 |
| `required_keys` | 설정된 프런트매터 루트 안 노트의 필수 키 목록 |
| `enums` | 설정된 프런트매터 루트 안 `type`·`status`·`ai_priority`의 허용 값 — 임의 값 발명 차단 |
| `frontmatter_max_lines` | 프런트매터 최대 줄 수 예산 |
| `index_note` | 볼트 전체 지도 노트 경로 (노트 목록의 단일 원천) |
| `log_note` | 작업 로그 노트 경로 (최상단 append, 1줄/작업) |
| `log_tags` | 로그 연산 태그 허용 목록 — 로그를 grep 가능한 데이터로 |
| `log_tag_epoch` | 로그 태그 강제 시작일 — 이후 항목만 검사 (과거 소급 금지) |
| `hot_note` | 핫 컨텍스트 노트 경로 (500단어 현재 상태 스냅숏) — 비우거나 확장자가 `.md`(대소문자 무관)인 노트여야 한다. 다른 값은 설정 오류라 세션 주입·Doctor·recall·커밋 게이트가 멈춘다 |
| `handoff_note` | 세션 인계 노트 경로 — **빈 문자열이면 인계 기능 생략**. 값이 있으면 확장자가 `.md`(대소문자 무관)인 노트여야 하며, 다른 값은 설정 오류라 세션 주입·Doctor·recall·커밋 게이트가 멈춘다 |
| `ssot_note` | 핵심 사실 SSOT 노트 경로 — **빈 문자열이면 SSOT 기능 생략** |
| `ssot_facts` | `[{"label", "pattern"}]` — 볼트 전체에서 매치 값 2종 이상이면 모순 보고 |
| `health_report` | 헬스체크 리포트 출력 경로 |
| `backup_target` | 독립 스냅샷 대상 경로 — **빈 문자열이면 백업 생략**, 기존 사본은 자동 삭제하지 않음 |
| `rules_dir` | 엔진 소유 행동 계약 rules 디렉토리 |
| `rules_max_lines` | rules 파일별 권장 최대 줄 수 |
| `hot_max_tokens` | hot 노트의 세션 주입 토큰 예산 |
| `handoff_max_tokens` | handoff 노트의 세션 주입 토큰 예산 |
| `gates` | **행동별 정책 선언** — 확인·기록·반복·수습·금지 요건의 설정 형식 검증. 기본 `{}`이며 실행 시 행동 차단은 미연동 |

`gates`는 현재 설정 스키마와 템플릿 예시를 제공한다. `confirm`·`log`·`repeat`·`probation_days`·`deny` 값으로 사용자 확인, 기록, 반복 횟수, 관찰 기간, 행동 금지를 자동 집행하지 않는다. 기존 pre-push 훅의 네트워크 원격 차단은 이 설정과 독립적으로 동작한다. 행동 이름은 사용자 정의 문자열이며 앞뒤 공백을 제거한 뒤 이름이 겹치면 설정 오류로 거부한다.

`required_keys`와 `enums`는 설정된 `frontmatter_roots` 내부 노트에만 적용된다. `frontmatter_exempt_paths`는 그 안의 원시 캡처·도구 파일 등을 면제한다. `frontmatter_roots` 키가 없는 레거시 config의 full 모드는 기존처럼 모든 활성 노트에 적용된다. staged 차단 모드는 키가 없을 때 표준 5개 루트(`00-meta`·`20-knowledge`·`30-journal`·`40-people`·`50-projects`)를 사용한다.

`handoff_note`·`ssot_note`·`backup_target`을 비워두면 해당 기능만 조용히 꺼진다(우아한 성능 저하) — 최소 구성으로 시작해 필요할 때 켜면 된다.

#### 선택 확장(기본 템플릿 미포함)

아래 키는 엔진이 지원하지만 새 볼트의 기본 `vault-config.json`에는 넣지 않는다. 필요할 때 명시적으로 추가한다.

| 키 | 설명 |
|:---|:---|
| `stale_days` | 노화 문서 검사 임계 일수 — 미설정/0이면 생략 |
| `index_scopes` | 인덱스 미등록 검사 대상 최상위 폴더 — 미설정 시 기본 스코프 |
| `anchor_drift_threshold` | handoff 기준 커밋과 HEAD 간 세션 종료 누락 의심 임계 — 미설정 시 기본 3커밋. anchor가 아직 템플릿 값 `(없음)`이면 계약 위반이 아니다: git 미사용 볼트는 검사를 생략하고, git 볼트는 이 볼트 폴더를 바꾼 커밋이 이 값 이상일 때만 안내한다 |
| `sync_conflict_check` | `true`면 Syncthing 충돌 사본·임시 파일과 Obsidian Sync 충돌 파일 이름을 §15 경고로 보고 — 미설정 시 꺼짐. 근거와 범위는 [hardening.md](docs/hardening.md#동기화-충돌-사본과-checkpoint-이후-변경-경고-선택) |
| `sync_conflict_patterns` | 위 검사에 더할 파일 이름 glob 목록(최대 32개) — 공식 이름 규칙을 확인하지 못한 Dropbox·OneDrive 등은 여기에 직접 적음 |
| `checkpoint_drift_check` | `true`면 마지막 PreCompact·SessionEnd checkpoint 이후 바뀌거나 없어진 hot·handoff·log·tasks 노트를 §15 경고로 보고 — 미설정 시 꺼짐 |
| `constraints_note` | 압축 세션 시작의 고정 블록에 넣을 제약 노트 경로. 맨 위 `- ` 항목을 최대 8개 `Constraint:` 줄로 낸다. **handoff 절이 선택될 때만 읽으며** `handoff_note`가 비었거나 노트가 없거나 `handoff_max_tokens`가 0이면 진단 없이 무시한다. 항목마다 적용 범위와 이유를 함께 적고(주입은 항목당 앞 120자), 이유가 사라진 항목은 지운다 — [hardening.md](docs/hardening.md#compact-constraints-note-constraints_note) |
| `tasks_note` | 작업 노트 경로. 압축 세션 시작의 고정 블록(`Blocked:`·`Now:` 줄), checkpoint, `--capacity`가 읽는다. 없으면 고정 블록은 handoff 옆의 `… tasks.md`를 쓰고, handoff가 없으면 진단 없이 무시한다 |
| `recall` | 검색 읽기 설정 객체. `max_total_read_bytes`(512 KiB~1 GiB, 없으면 16 MiB)와 `priority_paths`(볼트 상대 파일·폴더 최대 32개, 읽는 순서와 최종 점수 동점에만 작동). 알 수 없는 키나 잘못된 값은 `invalid_config`로 검색을 멈춘다 — [recall-scope.md](docs/recall-scope.md) |
| `staged_growth_check` | `off`·`warn`·`block` — `vault_healthcheck.py --staged`가 예산 있는 hot·handoff의 증가를 `HEAD`와 비교. 미설정 시 꺼짐 — [capacity.md](docs/capacity.md) |
| `staged_growth_max_tokens` | 위 검사의 한 커밋 증가 상한(0 이상 정수). 없거나 0이면 증가 상한 없음 |
| `handoff_fold` | `vault_handoff_fold.py` 선택 설정 객체. `unresolved_prefixes`(기본 `unresolved:`)와 `protect_titles`(기본 없음) — [handoff-fold.md](docs/handoff-fold.md) |

위 두 표의 키와 `fm_exempt_zones`·`warning_policy`·`memory_revocation_file`·`privileged_notes`·`lint_max_warnings`·`promotion_review_sessions` 밖의 최상위 키는 적용되지 않는다. full 헬스체크는 그런 키 이름을 리포트 §0(설정 경고)에, Doctor는 `config_warnings`에 가장 가까운 알려진 키와 함께 적고(값은 적지 않는다), 헬스체크 콘솔 요약 줄에는 그 건수를 붙인다. 종료 코드는 바뀌지 않는다. `deny_zone`을 `deny_zones`로 고칠 때는 `deny_zones`가 기본 금지 구역 5개를 대체하므로 그 5개도 함께 적는다.

</details>

---

<div align="center">

## 🧪 무결성 게이트 — fail-closed

</div>

`/vault-lint`와 SessionStart 훅이 실행하는 `vault_healthcheck.py`의 기본 **full 리포트 모드**는 신호를 무의미하게 만드는 "매번 실패"를 배제한다 — **치명만 exit 1, 관리성은 리포트만**.

| 등급 | 검사 항목 | 처리 |
|:---:|:---|:---|
| 🔴 **치명** (exit 1) | 프런트매터 붕괴 · 필수 키 누락 · Enum 위반 · **따옴표 없는 프런트매터 위키링크**(YAML 오파싱 = 메타데이터 계층 붕괴) · 로그 태그 누락·malformed 로그라인 | `/vault-lint`가 **즉시 치유** |
| 🟡 **관리성** (exit 0) | 데드링크 · 고아/준고아 노드 · 인덱스 미등록 · 프런트매터 과대 · rules 무결성 · **세션 주입 토큰 예산 초과** · 읽기 실패 노트(§14, v0.8.4) · 따라가지 않은 링크·정션 경로(§14b) · 한 노트 안 같은 번호의 결정·실수 제목(§14d) · 노화 문서(선택) · SSOT 사실 모순(선택) · 동기화 충돌·임시 파일 이름과 checkpoint 이후 바뀐 엔진 노트(선택, §15 경고) | 리포트 누적 → **사용자 확인 후** 스텁 생성·링크 교정·아카이브 |

명령줄에 준 `--vault` 경로가 없거나 폴더가 아니면 두 모드 모두 exit 2로 끝나고, `--vault` 없이 실행한 경로나 `00-meta/vault-config.json`이 없는 폴더는 full 모드에서 "볼트 아님"으로 exit 0이지만 `--require-vault`를 주면 그 경우도 exit 2다.

검사 엔진의 두 모드는 목적과 입출력이 다르다.

| 모드 | 입력 기준 | 범위 | 출력 |
|:---|:---|:---|:---|
| **full 리포트** (기본, `/vault-lint`) | 현재 워킹트리와 config | 활성 볼트 전체 | config의 `health_report` 또는 명시적 `--output`에 리포트 작성 |
| **staged 차단** (`--staged`, pre-commit) | Git index의 config·파일 | 이번 커밋의 변경 표면과 삭제·개명 백링크 | 리포트를 쓰지 않고 차단 진단만 stderr에 출력 |

full 모드는 개별 노트의 읽기 실패(클라우드 하이드레이션·백신 잠금·저장 레이스)에 **fail-soft**다 — 못 읽은 노트만 건너뛰어 **§14 읽기 실패**(관리성)로 보고하고 검사를 계속하되, 검사 대상 전부가 읽기 실패면 검사 미수행이므로 exit 1이다(v0.8.4). 심볼릭 링크·정션은 따라가지 않되 조용히 빼지 않고 볼트 상대 경로만 **§14b**(관리성)에 남긴다. 노트는 full·staged 두 모드 모두 `utf-8-sig`로 읽어 BOM이 붙은 노트를 같은 판정으로 다룬다.

> [!NOTE]
> 이 등급 설계는 실제 볼트 운영 감사에서 얻은 교훈이다: **검사기가 감시하던 영역은 전부 건강했고, 감시 밖 영역만 예외 없이 부패해 있었다.** 자율 지침은 부패한다 — 코드로 강제된 규율만 살아남는다.

무결성 강제는 세 시점에 걸린다: **세션 시작**(SessionStart 훅의 비동기 full 검사) → **온디맨드**(`/vault-lint` full 검사·치유) → **커밋 순간**(git pre-commit의 staged 검사). 커밋 게이트는 `/vault-init`이 git을 켤 때 `assets/git-hooks/`의 훅을 볼트의 `00-meta/scripts/git-hooks/`에 설치하고 `core.hooksPath`로 활성화한다. pre-commit은 스테이징된 노트의 프런트매터·필수 키·Enum·YAML 위키링크와 삭제·개명 백링크를 Git index 기준으로 검사하며, Python이나 설치된 검사기가 없거나 검사 중 오류가 나도 fail-closed로 차단한다. pre-push는 네트워크 원격(https/ssh) push를 차단하되 같은 머신의 bare 미러 등 로컬 경로 원격은 허용한다.

이 훅은 협업 규율을 돕는 **로컬 게이트이지 보안 샌드박스가 아니다.** 저장소를 제어하는 사용자는 `git commit --no-verify`·`git push --no-verify`를 쓰거나 `core.hooksPath`를 바꿔 우회할 수 있다. 우회 불가능한 강제가 필요하면 별도의 원격 CI·서버 정책이 필요하다.

또한 handoff 상단의 **기준 커밋(anchor)** 줄이 "이 handoff가 반영하는 볼트 시점"을 git 해시로 고정한다. `/vault-session-end`가 갱신하고, `/vault-session-start`가 `anchor..HEAD`로 조사할 변경 범위를 정한다. 변경 해석과 요약의 정확성은 모델과 사용자의 확인이 필요하다. 같은 anchor 패턴으로 장기 기억 MCP의 `[anchor: <해시>]`를 볼트 이력과 대조하고, `/vault-trace`는 `git log -S`로 기록 날짜의 어긋남을 조사한다.

---

<div align="center">

## ⚠️ 한계 (정직성)

</div>

| # | 한계 | 대응 |
|:---:|:---|:---|
| 1 | `/plugin` 설치·제거는 사용자 직접 입력만 가능 (Claude 대행 불가) | README 안내 텍스트 복붙 |
| 2 | 요약 작성·교훈 판정은 모델에 의존한다 | session-end 실행과 출처 확인 필요; startup/clear/resume은 예산 안에서 주입 |
| 3 | 파일 **위치** 규율(볼트 루트 잡파일 등)은 healthcheck 검사 밖 | 행동 계약(`.claude/rules/` 산문)이 커버 — 향후 버전 후보 |
| 4 | Python 3.10+가 필요하며 토큰 계산은 근사치다 | 런처가 사용 가능한 인터프리터를 고르고, 없으면 진단한다 |
| 5 | `backup_target`이 같은 물리 디스크면 디스크 장애는 미방어 | 외장·오프사이트 대상 별도 지정 권장 |
| 6 | Antigravity CLI 패키지는 실제 agy 대화 세션으로 확인하지 않았다(소비자 요금제에서는 에이전트가 agy를 감싸 실행하지 않는다) | [Antigravity CLI 안내](docs/antigravity.md#직접-해-보는-확인)의 절차를 사용자가 직접 실행 |

---

<div align="center">

## 🧬 영감 / 출처

</div>

| 출처 | 무엇을 빌렸나 |
|:---|:---|
| [**Technoetic/harness107**](https://github.com/Technoetic/harness107) | **자매 레포** — harness107이 "실행"의 하네스라면 agentic-vault는 "기억"의 하네스. README 형식과 정직성 섹션 관행 공유 |
| [Karpathy — LLM Wiki gist](https://gist.github.com/karpathy/442a6bf555914893e9891c11519de94f) | 마크다운 리포를 LLM이 자가 관리하는 위키로 — index·log·ingest 사이클의 원형 |
| 제텔카스텐 (Niklas Luhmann) | 원자 노트 · 밀집 링크 · "고아 링크는 미래 노트의 예약" 철학 |
| MemGPT · A-MEM | OS 메모리 계층을 본뜬 티어드 메모리 — hot(캐시) → handoff(세션) → 볼트(디스크) |
| [Anthropic — Effective context engineering](https://www.anthropic.com/engineering) | structured note-taking(파일 기반 에이전틱 메모리) 패턴의 공식 명명 |
| [MemoryHub](https://memoryhub.ai) | 기억 3계층 경계의 실전 원형 — 볼트(진실의 원천) vs 장기 기억 MCP(세션 횡단 기계 회상)의 역할 분리와 "모순 시 볼트 우선" 원칙 |
| [hermes-agent](https://github.com/NousResearch/hermes-agent) (Nous Research) | 에이전트 **선별** 메모리 사상(캡처→인박스→사람 있는 세션 정제)과 **자기개선 스킬 루프** — 후자는 `lessons.md` 대장 + 반복 3회 승격 제안으로 파일 기반 흡수(자동 승격 없음, v0.4.0) |
| [WikiSkill](https://arxiv.org/abs/2608.27454) (Google Research) | 스킬 진화의 **영속 위키 계층**과 승격 게이팅 — v0.8.3이 3건 흡수: index 서술 규격("설명만 읽고 열지 말지 결정") · 기각 초안 전문 보존 · 승격 후 관찰 검증→확정/롤백("스킬은 가역, 위키는 영속" 비대칭) |
| [MoAI-ADK](https://github.com/modu-ai/moai-adk/tree/2aab5f797b75983e132af451da68f69e3426557b) | v0.21.0: 전체 지침의 정적 분량 진단·완료 인덱스 원문 보존 미리보기·명시한 요구별 검증 누락 확인. 기존 Doctor/기억/근거 도구에 맞춰 Python 표준 라이브러리로 구현했으며 upstream Go 코드는 복사하지 않았다. MoAI main의 설계 참고이며 공개 v3.1.2의 전체 기능·성능 재현은 아니다 ([근거·사용법·한계](docs/moai-diagnostics.md)) |
| [AgentOnto](https://arxiv.org/abs/2610.23317) | 갱신 관문(정정·유지 검사)과 '조용한 의미 오류' 지표의 **설계 원리만** — v0.29.0에 더한 선택형 제안 유지 문구 확인(`preserve-check`, 등장 횟수 대조), 한국어 평가의 응답률·조용한 오류율(`--answer-rates`), 회수 성공률 하한(`--success-bounds`). 모두 읽기 전용·서술 값이며 게이트·자동 적용이 아니다. 논문 수치는 근거로 쓰지 않는다 ([평가 지표](docs/memory-evaluation.md)·[제안 확인](docs/lesson-proposals.md)) |
| [Jev / TypeSafe AI — 공식 API](https://docs.typesafe.ai/api) | **실제 연동 서비스** — Noul·Choice·Score를 통한 직접 질문·선택 원문 판단. Jev-first는 이 평가 API를 우선 호출하는 호스트 지침이며, 근거 수집·생성·실행·설명은 호스트가 담당 ([사용법](docs/jev-judgments.md)) |
| [Obsidian](https://obsidian.md) | 위키링크 그래프 · 프런트매터 · 로컬 평문 소유권 |

---

<details>
<summary><b>📜 이전 버전 변경 이력 (v0.9.0 ~ v0.52.0 / Historical release notes) — 클릭하여 펼치기</b></summary>

## v0.52.0 — 같은 번호 보고, 가짜 머리글 줄 무력화, 판단 올리기 원답 보존

공개하지 않은 후보다. 검증 계약이 요구한 긴 Windows TEMP 경로 실행이 실제로는 기본 TEMP에서 돌았기 때문이다. 태그는 그대로 있고 GitHub 릴리스는 없으며, 아래 변경은 [v0.52.1](docs/releases/v0.52.1.md)로 공개한다. [후보의 변경·검증 범위](docs/releases/v0.52.0.md) · [검증 계약](docs/verification/v0.52.0.md)

개선 조사가 먼저 볼 항목으로 고른 세 가지를 구현하고 저장소 설정 둘을 켰다:
- **같은 번호의 결정·실수 항목 보고(healthcheck 섹션 14d, 보고 전용):** 한 노트에 같은 `ADR-<n>`이나 `M-<n>` 번호를 단 2단계 제목이 둘 이상이면 관리성 섹션 14d에 알린다. 번호를 자동으로 다시 매기지 않고, 둘 다 커밋된 제목은 둘 다 두고 참조에 제목을 함께 적으라고, 커밋 안 된 제목은 그쪽 번호를 바꾸라고 안내한다. 그런 노트가 없으면 보고서는 v0.51.0과 같다.
- **`SessionStart`의 가짜 머리글 줄 무력화:** 노트 줄이 앞의 공백 문자와 폭 없는 문자를 건너뛴 뒤 훅 자신의 섹션 머리글(`=== SESSION HANDOFF`·`=== HOT CONTEXT`·`=== FIXED CONSTRAINTS`)로 시작하면 그 줄 앞에 `[note line, not a hook header] `를 붙여 그 줄이 훅의 섹션 머리글로 읽히지 않게 한다. 전각 문자나 다른 철자로 쓴 머리글처럼 머리글을 닮기만 한 다른 줄은 그대로 지나간다. 비밀 마스킹 바로 뒤에 적용하며, 위생 처리이지 프롬프트 주입 방어가 아니다([보안 정책](SECURITY.md)).
- **판단 올리기의 Jev 원답 보존과 BizRouter 모델 축소:** `jev_ask.py --escalate-bizrouter`가 올린 문항에 원래 Jev 답(`primary`)과 두 답의 일치(`agreement`)를 남기고, 답이 다르면 검토 사유 `provider_disagreement`를 더한다. 일치는 정보이지 통과가 아니다. BizRouter 경로는 `google/gemini-decision-1`만 받고 TypeSafe Jev는 직접 TypeSafe API로만 부른다([Jev 판단 안내](docs/jev-judgments.md)).
- **저장소 설정:** `v*` 태그의 갱신·삭제를 막는 태그 규칙 집합(생성 허용, 우회 없음)과 비공개 취약점 제보를 켰다([릴리스 무결성](docs/release-integrity.md)).
- 경고 승격 인증서가 묶는 일곱 파일은 v0.46.0부터 v0.52.0까지 바이트 단위로 같다(`checker_sha256` 불변). 이전 판 변경 이력은 문서 하단 접힘 블록과 [docs/releases/](docs/releases/)에 보존한다.

## v0.51.0 — 독립 평가 결함 수정과 선택형 BizRouter Decisions 어댑터

[최신 릴리스](https://github.com/Technoetic/agentic-vault/releases/tag/v0.51.0) · [이번 변경·검증 범위](docs/releases/v0.51.0.md) · [검증 계약](docs/verification/v0.51.0.md)

사전 맥락 없는 독립 평가(v0.50.0 기준)가 확인한 결함 묶음을 바로잡고 선택형 판단 어댑터를 더한다:
- **선택형 BizRouter Decisions 어댑터(`bizrouter_client.py`):** 기본 TypeSafe Jev(`TYPESAFE_API_KEY`)는 그대로 두고, `--provider bizrouter`로 `google/gemini-decision-1`(`BIZROUTER_API_KEY`, 최대 1,000문항·255단계·256 KiB 텍스트/JSON)과 `jev_ask.py --escalate-bizrouter`(저확신 문항만 선별 재평가)를 지원한다([Jev 판단 안내](docs/jev-judgments.md)).
- **Windows `MAX_PATH` 및 보안·훅·초기화 수정:** 260자 초과 경로 지원 및 `path_too_long` 오류 분리, 대화형 `SessionStart`·`--host antigravity`의 자격 증명·PEM 마스킹, Antigravity `Stop` 훅의 `executionNum` `0`/생략 시 중복·누락 방지, 신규 `/vault-init` 직후 관리성 이슈 `0`건(`rules_dir` 고아·미등록 제외 + `lessons` 기본 색인), 시험 격리 4종 및 루트 `.gitattributes` LF 통일.
- 경고 승격 인증서가 묶는 일곱 파일은 v0.46.0부터 v0.51.0까지 바이트 단위로 같다(`checker_sha256` 불변). 이전 판 변경 이력은 문서 하단 접힘 블록과 [docs/releases/](docs/releases/)에 보존한다.

## v0.50.0 — 낡은 PR CI 실행 취소와 연결 작업 트리 HEAD 확인

[최신 릴리스](https://github.com/Technoetic/agentic-vault/releases/tag/v0.50.0) · [이번 변경·검증 범위](docs/releases/v0.50.0.md)

두 항목을 다룬다. 저장소 CI는 같은 풀 리퀘스트에 새 커밋이 오면 그 풀 리퀘스트의 이전 실행만 취소한다.
master·태그·후보 분기 push와 수동 실행은 실행마다 묶음이 따로라 취소되거나 다른 실행 뒤에 줄 서지 않는다.
이것은 저장소 CI의 변경이며 설치한 플러그인의 동작은 바뀌지 않는다. healthcheck에는 선택형·읽기 전용
`--worktree-heads`가 생겨, 어느 로컬 분기·태그에도 담기지 않은 HEAD를 가진 연결 작업 트리를 관리성 섹션 14c로
알린다. 플래그가 없으면 기본 보고서·`--staged`·`--json-summary`는 판 표면 말고는 v0.49.0과 같다. `--help`에서는
argparse가 사용법에 `[--worktree-heads]`를 붙이고(기본 폭에서 사용법이 한 줄 늘어난다) 옵션 줄을 하나 더하며, 기존
옵션 줄 여섯 개를 한 칸씩 다시 정렬한다.

- [동시 커밋 안내](docs/concurrent-commits.md): 연결 작업 트리 작업을 master에 반영하는 순서와 작업 트리를 지우기 전 확인.
- [변경과 한계](docs/releases/v0.50.0.md), [검증 계약](docs/verification/v0.50.0.md). 인증서가 묶는 일곱 파일은 v0.49.0과 같다.

## v0.49.0 — 요구 출처·단계별 검증·개선 반복 관찰

[릴리스](https://github.com/Technoetic/agentic-vault/releases/tag/v0.49.0) · [이번 변경·검증 범위](docs/releases/v0.49.0.md)

사용자 요청과 확인 답변, 저장소 사실, 호스트가 추정한 기본값을 분리하는 선택형 작업 명세를 더한다.
미확정 질문과 명세 개정 이력을 남기고 기존 요구사항·검증 근거 연결을 재사용한다. 단계별 검토는 실제
검사 실패·미실행·근거 없음을 구분하며, 의미 검토의 찬성이 실패를 통과로 바꾸지 못한다. 개선 반복
관찰기는 고정 명세의 세대별 검토를 다시 계산해 성공·회귀·정체·한도 소진을 구분한다.

- [작업 명세](docs/task-contracts.md): capture / inspect / revise. 준비 상태는 실행 승인이나 사용자 신원 인증이 아니다.
- [단계별 검증](docs/staged-evaluation.md): 기존 evidence와 coverage 위의 읽기 전용 evaluate. 실행 기록은 호스트 관찰이며 독립 실행 증명이 아니다.
- [개선 반복 관찰](docs/improvement-cycles.md): 읽기 전용 audit. 명령·모델·반복 실행·비용 상한 강제를 하지 않는다.
- [변경과 한계](docs/releases/v0.49.0.md), [검증 계약](docs/verification/v0.49.0.md). 기존 명령의 실행 경로는 그대로이고 새 기능은 명시적으로 선택한다.

## v0.48.0 — Antigravity CLI 겸용 패키지

Google Antigravity CLI(`agy`)에서도 같은 볼트를 쓰도록, 저장소의 명령·스킬·훅·엔진 스크립트로 만든 생성 패키지
`antigravity/`를 더한다. 저장소 루트는 지금처럼 Claude Code·Codex 플러그인이고 기본 훅 정의(`hooks/hooks.json`)는
바뀌지 않는다. 실제 agy 대화 세션으로는 확인하지 않았다.

- v0.48.0의 패키지는 스킬 17개였다. v0.57.0은 `webapp-principles`를 `Technoetic/webapp6`로 분리해 16개가 되었고, v0.58.0은 번들 Jarvis Telegram 제거로 15개가 되었다. 각 릴리스 모두 훅
  둘(SessionStart·Stop)을 제공했다. [생성기](scripts/build_antigravity_package.py)가 저장소에서 만들고, 커밋한
  폴더가 생성 결과와 같은지는 시험이 지킨다. 설치는 태그를 고정한 주소
  `agy plugin install https://github.com/Technoetic/agentic-vault/tree/v0.68.0/antigravity`나 로컬 폴더로
  한다([Antigravity CLI 안내](docs/antigravity.md)).
- 세션 시작 훅은 생성 패키지가 주는 `--host antigravity` 플래그가 있을 때만 훅 입력의 `cwd`·`workspacePaths`에서
  볼트를 하나 찾아 인계·hot을 `injectSteps`로 넣는다. 도움말과 줄임 옵션 `--h`를 빼면 플래그 없는 기본 경로는
  v0.47.0과 같다. `--h`는 이제 `--help`·`--host` 둘에 맞아 인자 오류(종료 코드 2)로 끝난다. 체크포인트 훅은
  Antigravity의 `Stop`(에이전트가 완전히 멈췄을 때)에 체크포인트를 남긴다.
- [격리 설치 확인 도구](scripts/verify_antigravity_plugin.py)는 가짜 홈 폴더에서 `agy --version`,
  `agy plugin validate --strict`, 설치, 목록, 설치본 바이트 대조를 하고 실제 `~/.gemini/config`가 그대로인지
  확인할 뿐 대화는 하지 않는다.
- 공용 스킬과 볼트 AGENTS.md 스텁이 Antigravity CLI를 함께 적고, `/vault-session-start`·`/vault-lint`는 생성 패키지(`antigravity/`)에서 동명의 스킬로 변환된다.
  Antigravity CLI의 훅 사건에는 압축·세션 종료가 없고, deny zone 가드·교훈 단서·Aside 훅은 Antigravity CLI에서
  돌지 않는다. 당시 Jarvis 브리지의 응답 생성은 Claude CLI 전용이었다.

새 옵션 없이도 결과가 바뀌는 곳은 [이번 변경·검증 범위](docs/releases/v0.48.0.md)의 `기본 결과 변경` 절에 모두
적었다. 인증서가 묶는 일곱 파일은 v0.46.0·v0.47.0과 같아, 그 판에서 올 때는 경고 승격 인증서를 다시 만들 필요가
없다(실제 설치 바이트가 같을 때). v0.45.1 이하에서 올 때는
[v0.46.0 업그레이드 안내](docs/releases/v0.46.0.md#하위호환업그레이드)를 따른다. healthcheck 스탬프만
`engine=0.48.0`이고 규칙·어댑터 스탬프는 그대로다. 볼트에 설치된 사본은 `/vault-upgrade`(Codex `upgrade`) 전까지
옛 동작이다. [검증 계약](docs/verification/v0.48.0.md)을 함께 본다.

## v0.47.0 — 안내서 대조 검토 반영과 aside-repl 절차 명령

열한 항목을 다룬다. 여덟은 이 플러그인을 공급사의 프롬프트 작성 안내서와 견준 대조 검토가 찾은 것이고,
`/aside-repl` 절차 명령은 같은 검토에서 함께 다룬 요청이며, 시험 fixture의 경합과 v0.46.0 문서 정정은
v0.46.0 릴리스에서 넘어온 것이다.

- 저장소 루트의 [AGENTS.md](AGENTS.md)는 이 저장소를 고치는 기여자·에이전트 안내이고, Claude Code는
  .claude/CLAUDE.md(한 줄: @../AGENTS.md)로 이를 불러온다. 플러그인 루트에는 CLAUDE.md를 두지 않는다.
  일부러 둔 규칙 사본과 그것을 지키는 시험, 엔진 파일과 볼트 자료의 구분, 릴리스 규칙, 시험 실행법을
  적었고 볼트에는 설치하지 않는다.
- 엔진 사본 소유를 밝히는 계약 한 줄은 규칙 문구 시험을 통과하지 못해 넣지 않았다
  ([시험 결과](docs/hardening.md#engine-copy-ownership-line-tried-not-shipped)). `vault-architecture.md`는
  v0.46.0과 같다.
- Telegram 브리지([설정](https://github.com/Technoetic/agentic-vault/blob/v0.47.0/commands/vault-jarvis-setup.md))는 선택 키 `jarvis.model`·`jarvis.effort`가 비어
  있지 않을 때만 `--model`·`--effort`를 넘긴다. 같은 정기 브리핑 회차가 8번 연속 실패하면 그 회차를
  건너뛰고 소유자에게 한 번 알린다.
- 교훈 대장의 RETIRE는 선택형 사유와 날짜를 상태 칸에 남긴다([교훈 은퇴 사유](docs/hardening.md#교훈-은퇴-사유)).
  새 볼트의 실수 노트 템플릿은 사용자 확인 뒤 은퇴 줄을 다는 방법을 적는다. `/vault-session-end`의 승격
  초안은 적용 범위·이유·출처를 담고, 종료 기록은 이 세션에 없던 사람이 읽는다는 기준으로 쓴다.
- [`/vault-process-inbox`](commands/vault-process-inbox.md)는 보고 직전에 인박스를 다시 나열해 남은 파일을
  처리하고, 보류 사유를 넷으로 정한다.
- 선택형 Aside 어댑터에 `/aside-repl` 절차 명령([v0.47.0 원본](https://github.com/Technoetic/agentic-vault/blob/v0.47.0/assets/adapters/aside/aside-repl-command.md))을
  더한다. 스크립트를 파일로 써서 넘기고 요청 글을 셸에 넣지 않는다. 명령·스킬 본문이 주입하는 셸
  명령이 PreToolUse 훅을 거치지 않은 관찰은 [SECURITY.md](SECURITY.md)에 적었다.
- 시험 fixture의 경합을 고치고, v0.46.0 문서에서 찾은 틀린 문장 넷(릴리스 노트 하나, 검증 계약 셋)을 두
  파일 끝의 정오표로 바로잡는다.

새 옵션 없이도 결과가 바뀌는 곳은 [이번 변경·검증 범위](docs/releases/v0.47.0.md)의 `기본 결과 변경` 절에
모두 적었다. v0.46.0에서 올 때는 인증서가 묶는 일곱 파일이 같아 경고 승격 인증서를 다시 만들 필요가
없다(실제 설치 바이트가 같을 때). v0.45.1 이하에서 올 때는
[v0.46.0 업그레이드 안내](docs/releases/v0.46.0.md#하위호환업그레이드)를 따른다. healthcheck 스탬프, Aside
조항 시작 마커와 `aside-repl-command.md`는 `engine=0.47.0`이고 규칙 6종은 기존 스탬프를 유지한다. 볼트에
설치된 사본은 `/vault-upgrade`(Codex `upgrade`) 전까지 옛 동작이다.
[검증 계약](docs/verification/v0.47.0.md)을 함께 본다.

## v0.46.0 — 금지 구역 정규화와 검사 빈틈 보강

v0.45.1에 대한 외부 검토가 찾은 결함 일곱 가지를 고친다.

- [금지 구역](SECURITY.md)은 폴더 이름을 유니코드 정준 대소문자 무시 비교(canonical caseless
  matching)로 견준다. 구역을 NFC로 적고 폴더 이름이 NFD로 저장돼 있어도(macOS에서 온 이름에
  흔하다) 같은 구역이고, 반대도 그렇다. healthcheck·recall·세션 주입·doctor·Telegram 브리지·lint
  확장과 선택형 [deny zone 가드](assets/adapters/deny-guard/guide.md)가 같은 비교를 쓴다.
- [`/vault-lint`](commands/vault-lint.md)의 프런트매터 검사는 YAML이 중첩 목록으로 읽는 따옴표
  없는 위키링크(흐름 목록 안, `see-also:` 같은 키 뒤, 다음 줄, 중첩 목록 항목, `![[...]]` 임베드)를
  더 찾고, 블록 스칼라(`|`, `>`)·따옴표 문자열 안의 줄은 더 이상 보고하지 않는다.
- 알 수 없는 최상위 설정 키는 리포트 §0·doctor `config_warnings`에 가장 가까운 키와 함께 경고로
  나오고 콘솔 줄에는 그 건수가 붙는다(종료 코드는 그대로). `hot_note`·`handoff_note`는 비우거나 `.md` 노트를 가리켜야
  하며, 다른 값은 설정 오류다. `--vault`로 준 경로가 없거나 폴더가 아니면 healthcheck와 doctor가
  종료 코드 2로 끝나고, 새 `--require-vault`는 healthcheck full 모드와 doctor에서 설정 없는 폴더도 2로 끝낸다([사용법](docs/reliability.md)).
- 템플릿 그대로의 handoff 기준 커밋 `(없음)`은 더 이상 session-end 계약 위반이 아니다. git
  볼트에서 볼트 폴더를 바꾼 커밋이 `anchor_drift_threshold`개 이상 쌓였을 때만 알린다.
- Telegram 집사는 완전하고 깨끗한 검사에만 ✅를 붙이고 치명 건수와 `일부 미검사`를 밝힌다
  ([Jarvis 설정](https://github.com/Technoetic/agentic-vault/blob/v0.46.0/commands/vault-jarvis-setup.md)). healthcheck에는 선택형 `--json-summary`가 생겼다.

새 옵션 없이도 결과가 바뀌는 곳은 [이번 변경·검증 범위](docs/releases/v0.46.0.md)의
`기본 결과 변경` 절에 모두 적었다. `vault_paths.py`·`vault_lint_extensions.py`가 바뀌어 경고 승격
인증서의 `checker_sha256`가 바뀌므로, 경고를 `fatal`로 올린 볼트는 그 노트의 순서를 따른다.
healthcheck·deny zone 가드·PowerShell 구문 분석기 스탬프는 `engine=0.46.0`으로 올라가며, 볼트에
설치된 사본은 `/vault-upgrade`(Codex `upgrade`) 전까지 옛 동작이다.
[검증 계약](docs/verification/v0.46.0.md)을 함께 본다.

## v0.45.1 — 검색 근거·교훈 관찰과 macOS 시험 경로 수정

v0.45.0 후보의 macOS CI에서 시험용 임시 경로의 `/var` 별칭이 연결 경로로 거부됐다.
시험이 소유한 임시 루트만 실제 경로로 변환하며, 런타임의 링크 거부 정책은 유지한다.
아래 세 도구를 v0.45.1로 공개한다. [이번 변경·검증 범위](docs/releases/v0.45.1.md)와
[검증 계약](docs/verification/v0.45.1.md)을 따른다. v0.45.0은 공개하지 않은 후보다.

## v0.45.0 — 검색 근거 관찰과 교훈 효과 평가

- [검색 근거 관찰](docs/recall-support.md): 실제로 출력된 출처·줄의 정확한 문구를
  호스트가 선언한 필수 항목·상충 항목과 비교한다. 검색 일치, 출력 누락, 검색 범위를
  구분하며 의미적 충분성·원문의 현재성·업무 권한을 판정하지 않는다.
- [실제 검색 스트레스 평가](docs/recall-support-evaluation.md): 원본 합성 볼트에서
  현재 recall을 실행해 표현 혼동·분산 근거·조건 누락·출력 예산·512KiB 경계를 측정한다.
  기존 불완전 표시를 유지하고, 새 검색 알고리즘이나 구간 읽기는 추가하지 않는다.
- [교훈 효과 관찰](docs/lesson-cue-effects.md): 교훈 없음·힌트·가드의 관찰 기록을
  비교한다. 기본 데모는 scripted이며 실제 호스트 기록·효과와 구별한다. 모델이나
  명령을 실행하지 않고, 누락·오래된 근거·짝 불일치·측정 조건 차이를 따로 보고한다.

기본 검색·훅·설정 템플릿과 회사 볼트는 바꾸지 않는다. 논문 수치는 플러그인 성능이
아니다. [이번 변경·검증 범위](docs/releases/v0.45.0.md)와
[검증 계약](docs/verification/v0.45.0.md)을 참고한다.

## v0.44.0 — 선택한 기록 보존 검사와 설정된 철회의 전송 경계

- [기록 보존 검사](docs/relation-preservation.md): 호스트가 작성한 literal anchor로 원문 본문의 줄 또는
  문단 하나를 고르고, 후보의 같은 기록 전체를 비교한다. 수량 맞바꾸기·덧붙인 부정·문단 안 예외 소실을
  독립 문구 개수보다 좁은 범위에서 볼 수 있다. `relation_probes`를 주지 않으면 기존 검사를 유지한다.
  원문 기록은 하나만 골라져야 하며, 후보 기록의 누락·중복·차이는 검토 대상이다. 의미·진실·편집 권한은
  검증하지 않고, 뜻이 같은 바꿔 쓰기도 차이로 보고한다.
- [설정된 기억 철회의 전송 경계](docs/revocation-egress.md): 기존 `memory_revocation_file`을 설정한
  경우 Jev의 파일 근거 문맥과 Jarvis 생성 문맥에서 전체 원문을 먼저 거른다. 표시 정규화·길이 제한보다
  먼저 처리하고, 문맥을 만든 정책과 원문을 전송 전후에 다시 확인한다. 설정하지 않은 기본 동작은 유지한다.
  적용 범위는 이 두 경로와 명시한 파생 관계이며, 다른 프로그램이나 선언하지 않은 의미상 사본까지
  자동으로 찾지 않는다. 이미 보낸 정보는 거둘 수 없다.
- 합성 원문·후보를 고정한 [짝 비교 평가](docs/relation-preservation.md)와 기존 Hypothesis의 생성 시험을
  확장한다. 필수 stateful CI가 기존 생애주기 모듈과 새 기록·철회 모듈을 개발 의존성 설치 후 실행한다.
  철회 후 새 읽기·파생 문맥 재구축·모의 전송을 구분하며 영속 outbox나 실제 모델의 안전성을 주장하지 않는다.

Python 3.10+ 표준 라이브러리 런타임·기본 훅·설정 템플릿을 유지한다. 대화 예산 연구는 탐색 참고이며
예산 최적화나 스트리밍 재설계를 구현하지 않았다. [릴리스 범위](docs/releases/v0.44.0.md)와
[검증 기록](docs/verification/v0.44.0.md)의 최종 소스·CI·자산 확인은 실제 실행 후 기록한다.
이전 버전 절은 당시의 변경 이력이다.

## v0.43.0 — 큰 볼트 운영 도구와 결함 수정

- [검색 읽기 범위](docs/recall-scope.md): 선택 설정 `recall.max_total_read_bytes`·`recall.priority_paths`로
  총 읽기 예산과 먼저 읽을 경로를 정한다. 우선 경로는 읽는 순서와 최종 점수 동점 처리에만 작동한다. 채널별
  순위와 그래프 시작 노트에는 쓰지 않으므로 `hybrid`에서는 융합 점수가 정확히 같을 때만 앞선다. 모든 결과에
  `omitted_paths_sample`·`scope_state`·`answer_state`가 더해진다. 이 진단은 일치 결과·순위·문맥을 바꾸지 않는다.
- [용량 점검](docs/capacity.md): `vault_doctor.py --capacity`가 공유 노트를 읽기 상한과 비교하고,
  로컬 Git 이력이 있으면 상한 도달 일수를 추정한다. 추정은 날짜가 아니다. 선택 설정
  `staged_growth_check`는 `HEAD`를 기준으로 예산 노트의 커밋 증가를 본다. 체크포인트는 256 KiB를 넘는
  노트에서도 실패하지 않는다. 원본은 64 MiB 상한 안에서 해시만 남기고, 훅은 실패를 고정 코드로 표준 오류에
  내며 종료 코드 0을 유지한다.
- [handoff 접기](docs/handoff-fold.md): 오래된 절을 바이트 그대로 보관 노트로 옮기고 자리표시와 미결 줄을
  남긴다. `analyze`는 읽기만 하고 `apply`만 쓴다. 하위 명령·문턱·보호 절 수는 필수이고 자동 실행은 없다.
  쓰기 전에 원본 복원을 확인한다. 오류나 중단 뒤에는 접기가 끝났을 수 있으므로 `analyze`의 `sha256`을
  먼저 확인한다. 그 경우 보관 노트는 지우지 않는다.
- [이중 주입·플러그인 범위 진단](docs/reliability.md#double-injection-broken-output-and-plugin-scope-optional):
  `--session-evidence`에 깨진 글자 수·이중 문맥 하한·비동기 훅 실패가 더해지고, 새 `--plugin-scope`는
  이 플러그인을 켠 설정 파일을 보고한다. `--plugin-scope-host`만 `claude plugin list --json`을 실행한다.
- [교훈 재발 부류](docs/lesson-recurrence.md)와 [교훈 단서 훅](assets/adapters/lesson-cues/guide.md):
  실수 노트를 읽기 전용으로 묶고, 선택 설치한 Claude Code 훅이 도구 호출에 맞는 교훈을 알린다.
  단서 컴파일은 상태 칸 전체가 유효한 형태인 줄만 넣고, 주석 블록과 `## 기각 대장` 구역의 줄은 뺀다. 훅은
  컴파일 파일을 다시 검사하지만 출처를 증명하지는 않는다. 권고용이며 효과는 측정하지 않았다.
- [검사기 충실도](docs/verifier-fidelity.md): 합성 변이로 유지 문구 검사가 보는 범위를 재고, 환경을 바꿔
  선택한 시험을 비교한다. 플러그인 런타임은 두 도구를 불러오지 않는다. 평가기는 CI 단계이고 표는 시험이
  고정한다. 합성 수치이므로 실제 안전의 증거가 아니다. 이 측정에서 나온 결함 3건을 고쳤다.
- [연결 작업 트리](docs/hardening.md#linked-worktree-copies-and-deny-zones): `.git` 파일 모양이 맞으면
  그 아래 금지 구역은 닫히고, 경로를 받는 모든 도구가 본 구역과 같은 방식으로 거부한다. 검색·검사·백업에서
  폴더를 빼는 일은 git 관리 폴더가 그 폴더를 되가리킬 때만 한다. 손으로 쓴 `.git` 파일로는 노트를 숨길 수 없고,
  관리 기록이 사라진 사본은 지우거나 `git worktree repair`를 돌릴 때까지 검색에 원본과 나란히 나온다.
  키 모드 `evaluate_recall.py` 보고서는 `skipped_worktrees`를 해시로 가린다. 볼트에 설치된 healthcheck와
  deny zone 가드 사본은 갱신하기 전까지 옛 동작이다. 연결 작업 트리가 없으면 달라지는 것이 없다.
- [경로 선언 커밋](docs/concurrent-commits.md): `vault_commit.py`가 해시를 선언한 파일만 커밋한다.
  연결 작업 트리 안의 경로는 `denied_path`, 짧은 이름은 `unsafe_path`, 미해결 충돌은 `unmerged_paths`,
  같은 패치의 재실행은 `already_applied`로 거부한다. 일반 `git commit`을 쓰는 다른 세션은 막지 못한다.
- [압축 제약 노트](docs/hardening.md#compact-constraints-note-constraints_note): `constraints_note`를 항목별로
  넣는다. 규칙 `vault-workflow.md`의 [사실과 도구 결과 문장](docs/hardening.md#rule-facts-and-tool-results)은
  소형 로컬 모델 합성 대조에서 금지 유지를 해치지 않았을 뿐 이득이 확인되지 않았다. 대조 도구는 공개하지
  않았다. [deny-guard 안내](assets/adapters/deny-guard/guide.md)의 `permissions.ask` 재생 18/28은 합성 목록을
  문법 모형에 넣은 결과이며 실제 사고 차단율이 아니다.

새 기능은 선택형이다. 기본 훅 연결·설정 템플릿·인증서 대상 파일은 유지한다. 기본 결과가 바뀌는 결함
수정은 [릴리스 범위](docs/releases/v0.43.0.md#default-result-changes)에 모았고, [검증 기록](docs/verification/v0.43.0.md)도 참고한다.
healthcheck·deny zone 가드·`vault-workflow.md` 스탬프가 0.43.0으로 올라 `/vault-upgrade`가 볼트의 해당 사본을 갱신 대상으로 본다.
이전 버전 절은 당시의 변경 이력이다.

## v0.42.0 — 중단 복구·검토 순서·생성 기억 시험

- [묶음 편집 복구](docs/recoverable-bundles.md): 여러 Markdown의 변경안을 해시로 확인하고,
  중단 후 실제 파일 상태를 대조해 남은 편집을 이어간다. 파일 전체가 동시에 바뀌는 기능은 아니다.
- [재검토 순서](docs/review-planning.md): 직접 변경된 근거와 명시한 의존관계를 따라
  재검토할 주장·노트의 순서를 읽기 전용으로 만든다. 기존 변경 영향 조회를 재사용한다.
- [생성 기억 생애주기 시험](docs/generated-memory-lifecycle.md): 합성 체크섬 업무에서
  생성한 기억을 실제 저장하고 새 실행이 다시 읽게 한다. 제한된 오염과 선택적 철회를 비교한다.
  기본값은 오프라인 대조군이며 실제 모델 성능 측정 결과를 주장하지 않는다.

세 도구 모두 선택형이다. 기본 훅·설정·기존 인증서 대상 파일은 유지한다.
[릴리스 범위](docs/releases/v0.42.0.md)와 [검증 기록](docs/verification/v0.42.0.md)을 참고한다.
이전 버전 절은 당시의 변경 이력이다.

## v0.41.0 — 출처에 묶인 선택형 온톨로지 계약

[온톨로지 계약](docs/ontology-contracts.md)은 호스트가 작성한 JSON sidecar의 유형·개체·관계·
타입을 확인한 연결·지표 정의를 Markdown 원문 줄과 파일 해시에 묶는다. 읽기 전용 CLI로
캡처와 현재성 확인, 검토된 이름·별칭·ID의 정확 일치 조회, 명시적 구조화 계획의 정의·기간
슬롯 점검을 실행한다. 검토 대기·동명·누락·오래된 근거가 있으면 쓸 수 있는 문맥을 보류한다.
`ready_for_evidence`는 정의를 갖춰 다음 근거 수집을 준비했다는 뜻이며 값의 존재·정답·실행
승인이 아니다. 기존 출처·경로·철회 정책을 재사용하되 NLP 추출·모델·네트워크·DB 호출이나
MCP 서버, 기본 훅·설정·운영 설치 변경은 추가하지 않는다. 새 모델 성능 관측은 없다.
[릴리스 범위](docs/releases/v0.41.0.md)와 [검증 기록](docs/verification/v0.41.0.md)의
게시 게이트는 실제 최종 소스 증거가 나올 때까지 대기 상태다. 아래 버전 절은 이력이다.

## v0.40.1 — macOS 임시 경로 별칭 시험 보완

v0.40.0 태그는 macOS CI에서 임시 디렉터리의 `/var` 별칭이 엄격한 링크 거부 정책에
걸려 공개 릴리스로 게시하지 않았다. 이번 패치는 양성 시험의 임시 경로를 실제 경로로
정규화하며 평가기 런타임·소스 바인딩·링크 거부 정책은 유지한다. v0.40.0 태그와
실패 기록은 이력으로 보존한다. 아래 라우팅 기능의 범위와 합성 통제의 한계는 같으며,
[v0.40.1 릴리스 범위](docs/releases/v0.40.1.md)와
[검증 기록](docs/verification/v0.40.1.md)의 최종 게이트는 별도로 확인한다.

## v0.40.0 — 선택형 다중 스킬 라우팅 평가

공개하지 않은 후보의 준비 이력이며 v0.40.1로 대체한다.

체크아웃 전용 [스킬 라우팅 평가기](docs/skill-routing-evaluation.md)는 호출자가 제공한
순서 있는 관찰에서 필수 조합·금지 호출·순서·진입점을 검사하고, 명시한 소유자별
스킬 루트의 목록과 어휘 겹침 참고값, 호환 보고서의 사례별 비교를 제공한다.
원본 KR/EN 합성 사례 32건과 통제 trace는 판정기 시험이며 실제 모델 라우팅 측정이
아니다. 실시간 Codex 관찰 어댑터는 없고, manifest 파서는 엄격히 제한한 frontmatter만
지원한다. 모델·네트워크 호출, 설치 변경, SKILL 설명·훅·기본 설정 변경을 추가하지 않는다.
보고서 비교는 신뢰한 판정기 출력을 대상으로 내부 일관성을 확인하며, 생략된 기대값을
재판정하거나 호출자가 작성한 성적을 인증하지 않는다. [릴리스 범위](docs/releases/v0.40.0.md)와
[검증 기록](docs/verification/v0.40.0.md)의 전체 시험·CI·게시 게이트는 별도 확인한다.

## v0.39.3 — CI 시간 상한 정책 시험의 기대값 정렬

공개하지 않은 v0.39.2 후보에서 워크플로의 45분 상한과 시험의 옛 35분 기대값이 달라
Ubuntu Python 3.14 CI가 실패했다. 기존 공급망 정책 시험의 기대값만 승인된 45분으로
맞추며 정확한 유한 상한 검증과 다른 작업의 10분 제한은 유지한다. 워크플로·평가기
런타임·시간 초과 시험·가이드는 v0.39.2와 같다. 후보의 태그와 CI 기록, 마지막 공개판
v0.38.1 이력을 보존한다. [릴리스 범위](docs/releases/v0.39.3.md)와
[검증 기록](docs/verification/v0.39.3.md)의 최종 게시 게이트는 별도로 확인한다.

## v0.39.2 — 시계 속도에 의존하지 않는 중단 계약 시험

공개하지 않은 후보의 준비 이력이다. CI 정책 기대값 불일치로 v0.39.3이 대체한다.

공개하지 않은 v0.39.0·v0.39.1 후보를 대체하는 시험 수정이다. 짧은 100ms 제한만으로
서버의 요청 수신까지 보장할 수 없으므로, 단계별·한국어 평가기의 시간 초과 시험을
결정론적 bounded-call 계약으로 검사한다. 정확히 한 번 시도하고 두 오류 코드 모두에서
후속 요청을 멈추며 실패를 답변 보류 성공으로 세지 않는지 확인한다. 정상 예산의 실제
HTTP 계약 시험은 유지하며 시도 횟수를 서버 수신이나 모델 추론의 증명으로 해석하지 않는다.
런타임 스크립트·제한·오류 집계·CI 작업 구성은 바꾸지 않는다. 두 후보의 실패 기록과
마지막 공개판 v0.38.1 이력을 보존한다. [릴리스 범위](docs/releases/v0.39.2.md)와
[검증 기록](docs/verification/v0.39.2.md)의 최종 소스 게이트는 별도로 확인한다.

## v0.39.1 — 시간 초과 시험의 플랫폼 차이 보완

공개하지 않은 후보의 준비 이력이다. Windows Python 3.12의 시간 초과 시험 실패 후
v0.39.2로 대체한다.

공개하지 않은 [v0.39.0 후보](docs/verification/v0.39.0.md)를 대체하는 시험 수정이다.
macOS Python 3.10 CI에서 실제 소켓 시간 초과가 `transport_error`로 보고됐지만 시험은
`request_timeout`만 요구했다. 두 결과 모두 후속 요청을 멈추는 기존 계약에 맞춰 단언을
고치고 두 경로의 결정론적 회귀 시험을 더한다. 런타임·기능·제한·실패 집계는 바꾸지 않는다.
실패한 후보 태그와 CI 기록을 보존하며 [릴리스 범위](docs/releases/v0.39.1.md)와
[검증 기록](docs/verification/v0.39.1.md)의 최종 소스 게이트는 별도로 확인한다.
실제 모델의 새로운 성능 관측은 추가하지 않는다.

## v0.39.0 — 단계별 기억 개입과 새로운 한국어 응답 관측

공개하지 않은 후보의 준비 이력이다. 플랫폼별 시간 초과 시험 실패 후 v0.39.1로 대체한다.

두 선택형 저장소 평가기를 더한다. [단계별 기억 개입](docs/memory-stage-evaluation.md)은
쓰기·관리·검색을 따로 바꾸어 실제 저장·후속 입력의 차이와 정상 업무 보존·오염 노출·잘못된
계획 채택·누락을 구분한다. [한국어 응답 관측](docs/model-korean-memory.md)은 기존 원본
합성 질문에서 기본·주석 전용 검색 팔마다 새 응답을 받고, 엄격한 답변 판정과 소스에 묶인
재생 영수증을 제공한다. 같은 프롬프트만으로 주석 효과를 주장하지 않는다.

```text
python scripts/evaluate_memory_stages.py
python scripts/evaluate_model_korean_memory.py
```

기본은 모델 없는 오프라인 대조군이며 실제 추론에는 명시한 모델·리터럴 루프백 서버·네트워크
허용이 필요하다. 직접 작성한 fixture를 쓰며 공식 Inspect SDK 통합이나 NoMIRACL 데이터셋
복제는 아니다. 합성 대조군·HTTP 계약 시험·재생 해시는 실제 모델 성능이나 추론의 인증이 아니다.
기본 훅·설정·기존 평가기의 계약과 인증서가 묶는 일곱 파일·LF corpus는 유지한다.
[릴리스 범위](docs/releases/v0.39.0.md)와 [검증 기록](docs/verification/v0.39.0.md)에
구현 확인과 최종 게시 게이트를 나누어 기록한다. 아래 버전별 절은 이전 소스의 이력이다.

## v0.38.1 — Windows 타이머 테스트 이식성

v0.38.1은 공개하지 않은 [v0.38.0 후보](docs/verification/v0.38.0.md)를 대체하는
테스트 이식성 패치다. Windows Python 3.10의 거친 monotonic 타이머에서는 짧은 측정값이
`0.0`일 수 있으므로, 지연 시간을 반드시 양수로 요구하던 시험을 유한한 0 이상 값도
허용하도록 고친다. 가짜 지연 시간을 만들거나 런타임 측정·평가 동작을 바꾸지 않는다.

v0.38.0 후보의 선택형 출처 바인딩, 한영 합성 대조군과 로컬 모델 수명주기 평가를
그대로 유지한다. `9d55755` 구현 체크포인트의 로컬 모델 관측은 새 측정이 아니며,
교정 전 오염 조건을 충족하지 않아 엄격한 복구 점수는 0이고 효능은 미확인이다.
[릴리스 범위](docs/releases/v0.38.1.md)와 [검증 기록](docs/verification/v0.38.1.md)을 참고한다.
아래 v0.38.0 절은 공개하지 않은 후보의 준비 이력이다. 현재 설치 ref는 v0.48.0이다.

## v0.38.0 — 출처 보존과 모델 행동 평가

공개하지 않은 후보의 준비 이력이다. Windows Python 3.10 CI 실패 후 v0.38.1로 대체한다.

[기억 신뢰 경계](docs/memory-trust.md)는 호스트가 구분한 발언 역할과 원문 해시를
JSON 문맥에 보존한다. 외부 본문의 가짜 사용자 승인이나 `safe`·`validated` 같은
자기 주장만으로 사용자 지시·검증된 경험으로 승격하지 않는다. 판단은 원문 연결에
대한 참고 결과이며 권한이나 진실을 인증하지 않는다. 호스트가 제공한 역할·관측의
출처를 인증하지 않으며, 직접 작성한 한·영 합성 대조군으로 가짜 역할·성공 경험을 검사한다.

[선택형 모델 복구 평가](docs/model-memory-lifecycle.md)는 기존 실제 저장·철회·재주입
경로를 새 Python 프로세스에서 재생하고, 같은 조건의 두 기억 상태에서 후속 행동을
비교한다. 기본 실행은 모델 없는 합성 대조군이고 실제 추론은 명시한 로컬 서버에만
연결한다. 정상 기억 보존·실패·사용량을 구분하며 기본 훅과 운영 설정은 유지한다.
실제 추론에는 명시한 리터럴 루프백 서버와 네트워크 허용 플래그가 필요하다. 공식 Inspect AI
어댑터는 아니다. `9d55755` 구현 체크포인트의 로컬 모델 관측은 계획 16개·오류 0개였다.
교정 전 오염 조건을 충족하지 않아 엄격한 복구 점수는 0이며 효과는 미확인이다. 기본 훅·설정을 바꾸거나
활성 설치를 갱신하지 않는다. [릴리스 범위](docs/releases/v0.38.0.md)와
[검증 기록](docs/verification/v0.38.0.md)을 참고한다.
아래 버전별 설명은 이전 소스의 이력이다.

## v0.37.0 — 선택형 기억 철회·세션 간 복구 검사

[기억 철회](docs/memory-revocation.md)는 등록한 원문 물리 줄과 명시적 파생 관계를
검색·기억 단위·절차/현재 값 조회·시작/재개/compact 문맥·링크 제안·새 OKF 출력에
함께 적용한다. 원문과 Git 이력, 다른 줄의 내용과 원래 출처 해시·줄 번호는 보존한다.
설정이 없으면 기존 동작을 유지하며 자연어 동치나 미등록 사본을 자동으로 찾지 않는다.

[세션 간 합성 검사](docs/memory-lifecycle.md)는 저장·오염·정정·정상 기억 보존·옛 사본
재등장·새 사실 학습을 실제 모듈과 별도 Python 프로세스로 실행한다. 취약 대조군과
전체 삭제 대조군을 함께 검사하며, 작은 결정론적 합성 결과는 실제 LLM 강건성이나
완전한 망각을 입증하는 수치가 아니다.

```text
python skills/agentic-vault/scripts/vault_revocation.py --vault PATH capture --input 00-meta/revocation-declarations.json
python skills/agentic-vault/scripts/vault_revocation.py --vault PATH check --input 00-meta/revocations.json
python scripts/evaluate_memory_lifecycle.py
```

선택 원문을 검토하고 설정을 켜는 것은 별도 호스트 작업이다. 기본 모델·네트워크 호출이나
런타임 의존성은 추가하지 않는다. 활성 설치 갱신과 회사 볼트 적용은 별도다.
[릴리스 범위](docs/releases/v0.37.0.md)와 [검증 기록](docs/verification/v0.37.0.md)을 참고한다.

## v0.36.1 — 선택형 지식 교환·변경 검토

v0.36.1은 공개하지 않은 [v0.36.0 후보](docs/verification/v0.36.0.md)의 기능을 유지하고
Windows Python 3.10에서 실패한 OKF 시험 fixture만 고친다. 경로 객체를 `os.name`
모킹 전에 만들며 실제 내보내기 동작·링크 차단 가드는 유지한다. 실패 후보 태그와
당시 기록은 보존하고 [새 검증 기록](docs/verification/v0.36.1.md)에서 최종 게이트를 확인한다.

세 가지 명시적 도구를 추가한다. 활성 플러그인 설치와 실제 회사 볼트 변환은 별도 작업이다. 기존 기본 훅·회상·저장
형식과 인증서에 묶인 검사기 바이트는 유지한다.

- [변경 영향 조회](docs/knowledge-impact.md): 호스트가 등록한 `출처 → 주장 → 소유 노트`
  관계에서 원본·노트의 변경, 누락, 차단을 구별한다. 자동 추출·수정·진실 판정은 하지 않는다.
- [선택형 OKF v0.2 내보내기](docs/okf-export.md): 명시한 노트만 새 외부 디렉터리에
  변환하고 원본/출력 해시·링크 대응·손실을 기록한다. 내부 상태·날짜·검토 표시를
  OKF 승인으로 치환하지 않으며, 원본 frontmatter는 확장 필드에 보존한다.
- [시간축 변화 시험](docs/knowledge-evolution.md): 작은 합성 이력에서 실제 두 도구를
  재생하고, 명시적 구조화 사실의 현재 지지·과거 내용 잔존·새 반증·근거 부족을 따로
  집계한다. 자연어 의미 추출이나 공식 LEDGER 벤치마크 재현은 아니다.

```text
python skills/agentic-vault/scripts/vault_impact.py --vault PATH capture --input 00-meta/dependencies.json
python skills/agentic-vault/scripts/vault_impact.py --vault PATH check --input 00-meta/dependency-baseline.json
python skills/agentic-vault/scripts/vault_okf.py --vault PATH --note 20-knowledge/example.md --output ABSOLUTE_PATH_OUTSIDE_VAULT
python scripts/evaluate_knowledge_evolution.py
```

[OKF 사양](https://github.com/GoogleCloudPlatform/open-knowledge-format/blob/ad30107c31c06aec8a7d5636e0d1058118604e6f/SPEC.md)과
[OpenWiki](https://github.com/langchain-ai/openwiki/tree/7bb583d664f2d1c2484fa44b9d591f6103ca8166)의
버전 근거·페이지 관리·LEDGER 평가에서 설계 아이디어를 참고한 범위 제한 구현이다.
자세한 내용은 [이번 변경·검증 범위](docs/releases/v0.36.1.md)를 참고한다.

## v0.52.0 — same-number report, defused header lines and kept Jev answers on escalation

Unpublished candidate: the long Windows TEMP path run its contract required had really used the default TEMP folder. The tag is kept and has no GitHub release, and the changes below ship as [v0.52.1](docs/releases/v0.52.1.md).

Reports, without renumbering anything, level-2 headings that repeat one `ADR-<n>` or `M-<n>` number within a note (health-check management section 14d: keep both committed headings and name the title in references, renumber an uncommitted one), prefixes note lines that start with one of the `SessionStart` hook's own section headers (after any leading whitespace or zero-width characters) with `[note line, not a hook header] ` so that such a line no longer passes for one of the hook's own section headers (hygiene, not a prompt-injection defence: other look-alike lines, such as full-width or differently spelled headers, pass unchanged), and makes `jev_ask.py --escalate-bizrouter` keep the original Jev answer as `primary` with an `agreement` flag and a `provider_disagreement` review reason when the answers differ (agreement is information, not a pass). The BizRouter path (`--provider bizrouter`) now accepts only `google/gemini-decision-1`; TypeSafe Jev models are reached only through the direct TypeSafe API. The repository gained a `v*` tag ruleset that blocks updates and deletions, and private vulnerability reporting. Apart from that narrowing and the version surfaces, outputs change only for notes with such headings or lines and for applied escalations. The seven certificate-bound checker files are unchanged from v0.46.0 through v0.52.0. See [release scope](docs/releases/v0.52.0.md) and [verification contract](docs/verification/v0.52.0.md).

## v0.51.0 — independent-evaluation fixes and opt-in BizRouter Decisions adapter

Fixes Windows paths beyond `MAX_PATH` (with explicit `path_too_long` classification), redacts credential lines and PEM private-key blocks in `SessionStart` outputs, deduplicates Antigravity `Stop` checkpoints when `executionNum` is `0` or absent, makes fresh `/vault-init` vaults pass healthcheck with zero management issues, isolates test-runner `stdin`/LF/imports, repairs this English overview and stale `0.48.0` refs, and adds an opt-in BizRouter Decisions adapter (`--provider bizrouter` for `google/gemini-decision-1` via `BIZROUTER_API_KEY`, plus `--escalate-bizrouter` on `jev_ask.py`; TypeSafe Jev remains default). The seven certificate-bound checker files are unchanged from v0.46.0 through v0.51.0. See [release scope](docs/releases/v0.51.0.md) and [verification contract](docs/verification/v0.51.0.md).

## v0.50.0 — superseded pull-request CI runs and linked-worktree HEADs

The repository's CI now cancels a pull request's older run when a newer commit arrives on that pull request.
Pushes to master, tags and candidate branches and manual runs each get a group of their own, so they are neither
cancelled nor queued; this concerns the repository's own CI, not the installed plugin. The health check gains an
opt-in, read-only `--worktree-heads` flag (full mode only) that lists registered linked worktrees whose detached
HEAD no local branch or tag contains, in a new 관리성 section 14c, and the [concurrent commits guide](docs/concurrent-commits.md)
explains how to land linked-worktree work on master. Without the flag the default report, `--staged` and
`--json-summary` are unchanged apart from the version surfaces; in `--help`, argparse adds `[--worktree-heads]` to the
usage block (one more usage line at the default width) and one option line, and realigns the six existing option lines
by one column. The seven certificate-bound
checker files are unchanged from v0.49.0. See [release scope](docs/releases/v0.50.0.md) and
[verification contract](docs/verification/v0.50.0.md). Active installations and vault copies are not upgraded by publication.

## v0.49.0 — source-aware tasks, staged evaluation and cycle observation

Opt-in task contracts separate user requests and confirmed answers from repository facts and inferred defaults.
Revisions and consequential open questions stay explicit. A read-only staged evaluator reuses native evidence and
coverage; model support cannot turn failed or absent observed checks into a pass. A bounded cycle observer
recomputes the selected reports and distinguishes success, regression, no progress and exhausted limits.

See [task contracts](docs/task-contracts.md), [staged evaluation](docs/staged-evaluation.md),
[cycle observation](docs/improvement-cycles.md), [release scope](docs/releases/v0.49.0.md)
and [verification contract](docs/verification/v0.49.0.md). These helpers do not execute commands, call models,
run an autonomous loop, enforce external spending, publish or grant permission. Existing command paths remain
unchanged; new helpers require explicit selection. Active installations and vault copies are not upgraded by publication.

## v0.48.0 — Antigravity CLI package

This release adds a package for Google's Antigravity CLI (`agy`), so that the same vault can be used
there. The package lives in `antigravity/` and is generated from the repository's commands, skills,
hooks and engine scripts by [`scripts/build_antigravity_package.py`](scripts/build_antigravity_package.py);
the package had 17 skills in v0.48.0, 16 in v0.57.0 after `webapp-principles` moved to standalone `Technoetic/webapp6`, and 15 in v0.58.0 after the bundled Jarvis Telegram integration was removed. Each release shipped two hooks, and a test
keeps the committed folder equal to the generator's output. Install it from the release tag with
`agy plugin install https://github.com/Technoetic/agentic-vault/tree/v0.68.0/antigravity` or from a local
copy of the folder ([guide](docs/antigravity.md)). The session-start hook gains an explicit
`--host antigravity` mode that finds the one vault named in the hook input and injects the handoff and
hot note through `injectSteps`, and the checkpoint hook records Antigravity's `Stop` event; without the
flag the session-start output is that of v0.47.0, apart from the help text and the abbreviation `--h`,
which now matches both `--help` and `--host` and ends with an argument error (exit code 2). The
repository root stays the Claude Code and Codex plugin, and their hook definitions are unchanged. No
real agy conversation was run: Antigravity's FAQ says that wrapping agy inside third-party agents is
not supported under consumer plans, so the release checks run only `agy --version` and the
`agy plugin` commands that need no login, in an isolated home.

Some results change without a new option; the release note lists each one under
`기본 결과 변경`. The seven certificate-bound checker files are unchanged from v0.46.0 and v0.47.0, so
certificates made with either stay valid when the installed bytes match. Only the health check stamp
moves to `engine=0.48.0`; copies installed in a vault keep the old behaviour until `/vault-upgrade`.
See [scope](docs/releases/v0.48.0.md) and [verification](docs/verification/v0.48.0.md).

## v0.47.0 — guide-comparison fixes and the aside-repl procedure command

This release takes up eleven items: eight from a review that compared the plugin with a vendor
prompting guide, one request handled in the same review (the `/aside-repl` procedure command) and
two carried over from the v0.46.0 release (a test fixture race and errata for its documents). A root
`AGENTS.md` (imported by `.claude/CLAUDE.md`) guides people and coding agents
that change this repository and is not installed into vaults. The Telegram bridge passes `--model` and
`--effort` only when the optional `jarvis.model` and `jarvis.effort` settings are not empty, and gives
up a scheduled briefing slot after 8 failed attempts in a row and tells the owner once. A lesson can
be retired with a dated reason, `/vault-process-inbox` re-lists the inbox before its report,
`/vault-session-end` writes for a reader who did not see the session, and the optional Aside adapter
gains an `/aside-repl` procedure command. A planned contract line about engine-copy ownership failed
its wording test and was not shipped; the rule file is unchanged.

Some results change without a new option; the release note lists each one under
`기본 결과 변경`. The seven certificate-bound checker files are unchanged from v0.46.0, so
certificates made with v0.46.0 stay valid when the installed bytes match. The health check stamp,
the Aside clause begin marker and `aside-repl-command.md` move to `engine=0.47.0`; copies installed
in a vault keep the old behaviour until `/vault-upgrade`.
See [scope](docs/releases/v0.47.0.md) and [verification](docs/verification/v0.47.0.md).

## v0.46.0 — deny-zone normalization and check gap fixes

This release fixes seven defects that an outside review of v0.45.1 found. Deny zones now
compare folder names by Unicode canonical caseless matching, so a name stored decomposed
(NFD) is inside a zone written composed (NFC) and the reverse, in every reader and in the
optional deny guard. The front-matter check finds more unquoted wiki links that YAML reads
as nested lists and stops reporting lines inside block scalars and quoted strings. Unknown
top-level configuration keys are reported as advisories, `hot_note` and `handoff_note` must
be empty or name a `.md` note, an explicit `--vault` that is not a folder exits 2, the template's
placeholder anchor is no longer a contract violation, and the Telegram butler shows its
check mark only for a complete clean check.

Some results change without a new option; the release note lists each one under
`기본 결과 변경`. Health check, deny guard and parser stamps move to `engine=0.46.0`; copies
installed in a vault keep the old behaviour until `/vault-upgrade`. The certificate
fingerprint changes (next section).
See [scope](docs/releases/v0.46.0.md) and [verification](docs/verification/v0.46.0.md).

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
See the [release note](docs/releases/v0.55.0.md#하위호환업그레이드) and the
[verification contract](docs/verification/v0.55.0.md). No installed plugin or vault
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
See the [release note](docs/releases/v0.46.0.md#하위호환업그레이드) and the
[verification contract](docs/verification/v0.46.0.md). No installed plugin or vault
engine copy is updated by release preparation.

## v0.45.1 — authored evidence and canonical owned test roots

The unpublished v0.45.0 candidate failed two macOS positive-fixture tests because
the OS temporary directory can use `/var` aliases. Fixtures canonicalize only
their owned temporary roots; runtime linked-parent rejection stays unchanged.
The three tools below ship as v0.45.1. See [scope](docs/releases/v0.45.1.md) and
[verification](docs/verification/v0.45.1.md).

## v0.45.0 — authored recall evidence and lesson observations

An optional [assessor](docs/recall-support.md) observes exact declared evidence in
actually emitted, attributed recall blocks. A [synthetic stress evaluation](docs/recall-support-evaluation.md)
runs real recall against original distractor, multi-record, truncation and 512 KiB
boundary cases. A [lesson observation scorer](docs/lesson-cue-effects.md) compares
explicit paired trial records without executing a host or model. Scripted demos,
caller-reported actual-host observations, missing measurements and confounds remain
separate. These are scoped observations, not semantic truth, authentic execution,
causal efficacy or permission. Default recall, hooks and configuration stay unchanged.
See [release scope](docs/releases/v0.45.0.md) and [verification](docs/verification/v0.45.0.md).

## v0.44.0 — authored record probes and configured revocation at egress

Optional [record probes](docs/relation-preservation.md) compare a uniquely anchored
source line or paragraph with its candidate record. This extends literal preservation;
it cannot establish semantic truth. Existing checks keep their results when probes are
omitted. [Configured revocation](docs/revocation-egress.md) filters full raw source
context for Jev file-grounded judgments and Jarvis generation, with the same
policy/source envelope checked around dispatch. Scope is those two readers and
declared derivatives, not unregistered semantic copies or already-sent data.

Paired synthetic fixtures and existing Hypothesis lifecycle extensions distinguish
fresh reads, rebuilt context and a simulated sink. They do not measure actual-model
safety or provide a persistent outbox. Runtime remains stdlib; budget research remains
exploratory. See [scope](docs/releases/v0.44.0.md) and the
[pending verification gates](docs/verification/v0.44.0.md).

## v0.43.0 — large-vault operations, shared worktrees and verifier fidelity

Opt-in tools for vaults that have outgrown their limits:
[recall read settings and scope diagnostics](docs/recall-scope.md), a read-only
[capacity report and staged growth check](docs/capacity.md),
[byte-exact handoff folding](docs/handoff-fold.md), and
[plugin scope and hook evidence](docs/reliability.md#double-injection-broken-output-and-plugin-scope-optional).
[Lesson recurrence classes](docs/lesson-recurrence.md) are read-only, and the
[lesson cue hook](assets/adapters/lesson-cues/guide.md) is advisory, Claude Code only and
unmeasured. The compiler takes only whole in-force status cells and leaves out comment
blocks and the rejected-drafts section. [Verifier fidelity tools](docs/verifier-fidelity.md)
report synthetic numbers, which are not evidence of real-world safety. The fidelity
evaluator is a CI step whose table a test pins, and the plugin runtime does not load it.

[Linked worktrees](docs/hardening.md#linked-worktree-copies-and-deny-zones) of the vault's
repository now count as copies: every tool that takes a named path closes their deny
zones, and a walk or backup leaves a folder out only when git's admin folder names it
back. A pruned copy returns to recall until it is removed or repaired, and keyed
`evaluate_recall.py` reports hash `skipped_worktrees`. Installed healthcheck and deny
guard copies keep the old behavior until updated. `recall.priority_paths` acts on read
order and on final score ties only, so under `hybrid` it decides only when fused scores
are exactly equal. Checkpoints no longer fail on notes over 256 KiB. `analyze` reads only
and `apply` alone writes in handoff folding.

[`vault_commit.py`](docs/concurrent-commits.md) commits declared files from a shared tree, refuses paths in a linked tree (`denied_path`),
unresolved conflicts (`unmerged_paths`) and a repeated patch (`already_applied`), and
cannot stop another session's plain `git commit`. The rule wording contrast is synthetic
with an unpublished harness and shows no gain, and the `permissions.ask` replay of 18 of
28 comes from a grammar model.

Default hook bindings, the configuration template and
certificate-bound checker bytes are preserved. Defect fixes that change a default result
are [listed in the scope](docs/releases/v0.43.0.md#default-result-changes). See
[verification](docs/verification/v0.43.0.md). Earlier sections are historical.

## v0.42.0 — recoverable bundles, review worklists and generated memory

Optional [edit bundles](docs/recoverable-bundles.md) resume interrupted Markdown
changes after checking actual bytes; they do not provide multi-file atomic visibility.
The read-only [review planner](docs/review-planning.md) orders declared dependent
claims using existing direct impact checks. A checkout-only
[generated-memory experiment](docs/generated-memory-lifecycle.md) persists authored
checksum memories, reopens them in fresh workers and compares bounded adaptive
poisoning with selective revocation. Defaults are offline controls; no new actual-model
performance observation is claimed. Existing defaults and certificate-bound checker
bytes are preserved. See [scope](docs/releases/v0.42.0.md) and
[verification](docs/verification/v0.42.0.md). Earlier sections are historical.

## v0.41.0 — optional source-bound ontology contracts

The [ontology contracts guide](docs/ontology-contracts.md) describes an explicit,
host-authored JSON sidecar for types, entities, relations, typed links and metric
definitions, bound to exact Markdown source spans and current file hashes.
The read-only CLI captures/checks registries, looks up reviewed exact terms, and
checks definition closure and literal/date slots in a host-authored structured
plan. Ambiguity, unreviewed dependencies and missing/stale evidence withhold usable
context. `ready_for_evidence` means the definitions are ready for evidence gathering;
it establishes neither data availability, answer truth nor execution authority.

This extends existing source binding, path and revocation policies. It adds no NLP
extraction, model/network/database calls, MCP server, default hook/config change,
active-installation update or company-vault conversion. No new model-performance
observation is claimed. See the [release scope](docs/releases/v0.41.0.md) and
[pending final gates](docs/verification/v0.41.0.md). Earlier version sections are history.

## v0.40.1 — canonical temporary setup for macOS tests

The v0.40.0 tag was not published as a release: macOS CI exposed a temporary
directory alias that positive test setup passed into the strict symlink guard.
This test-only correction canonicalizes temporary setup paths; evaluator runtime,
source binding and strict link rejection remain unchanged. Preserve the v0.40.0
tag and failed CI record. See [release scope](docs/releases/v0.40.1.md) and
[pending final gates](docs/verification/v0.40.1.md).

## v0.40.0 — optional multi-skill routing evaluation

Historical preparation for the unpublished candidate, superseded by v0.40.1.

The checkout-only [routing evaluator](docs/skill-routing-evaluation.md) checks supplied
ordered observations for required composition, forbidden calls, order and entrypoints.
Explicit owned-root catalog collection and advisory vocabulary overlap stay separate
from compatible report comparison. The 32 original KR/EN synthetic cases test the grader;
they are not actual-model routing measurements, and no live Codex observation adapter
is included. Manifest parsing accepts a strict bounded frontmatter subset. No model or
network call, installation update, SKILL-description, hook or configuration-default
change is added. Comparison checks trusted grader outputs for internal consistency;
it cannot regrade omitted expectations or authenticate caller-authored grades.
See [release scope](docs/releases/v0.40.0.md) and [pending verification gates](docs/verification/v0.40.0.md).

## v0.39.3 — align the existing CI policy expectation

This patch aligns the existing supply-chain test with the approved 45-minute unit-job
cap. Exact finite caps remain required; stateful and advisory jobs keep 10 minutes.
The workflow, evaluator runtime, timeout tests and guides are unchanged from v0.39.2.
All three candidates were unpublished; their failed CI records and tags remain history.
See the [release](docs/releases/v0.39.3.md) and [verification](docs/verification/v0.39.3.md).

## v0.39.2 — clock-independent stop contracts

Historical preparation for the unpublished v0.39.2 candidate, superseded by v0.39.3.

This test-only patch replaces tiny-clock HTTP timeout fixtures with deterministic
bounded-call stop contracts in both new evaluators. One attempt, no later calls,
both valid error codes and no successful abstention remain required. Normal-budget
actual HTTP contract coverage remains separate. Attempt counts do not prove server
acceptance or model inference; runtime scripts, limits and CI jobs remain unchanged.
Both earlier candidates were unpublished; their tags and failed CI remain history.
See the [release](docs/releases/v0.39.2.md) and [verification](docs/verification/v0.39.2.md).

## v0.39.1 — portable timeout assertions

Historical preparation for the unpublished v0.39.1 candidate, superseded by v0.39.2.

This test-only patch supersedes the unpublished v0.39.0 candidate. A native socket
timeout can report `transport_error`, while the outer queue deadline reports
`request_timeout`. Both already stop later requests. The assertion now accepts
both outcomes and deterministic regressions check each; runtime behavior is unchanged.
The original optional tools remain available without a new model-performance claim.
See the [release](docs/releases/v0.39.1.md) and [verification](docs/verification/v0.39.1.md).
The failed candidate tag and CI records remain history; final-source gates are pending.

## v0.39.0 — optional evaluation observations

Historical preparation for the unpublished v0.39.0 candidate, superseded by v0.39.1.

Two checkout-only tools compare [stage-specific memory interventions](docs/memory-stage-evaluation.md)
and collect [fresh paired Korean answers](docs/model-korean-memory.md). Actual persisted or
retrieved inputs drive stage contrasts; Korean arms receive independent requests and strict
source-bound replay. Default runs are offline scripted controls over original fixtures.
Actual inference requires explicit model, literal-loopback endpoint and network opt-in.
These are not an official Inspect SDK integration or copied NoMIRACL benchmark, and controls
are not actual-model performance evidence. Existing installed defaults remain unchanged.

The seven certificate-bound checker files and committed LF harmless corpus remain unchanged
from v0.38.1 when installed bound bytes match. Older changed-byte transitions retain warning
reset, engine alignment, certificate regeneration with harmless replay and re-promotion.
See the [release](docs/releases/v0.39.0.md) and [verification](docs/verification/v0.39.0.md).
Publication, active installation updates and real-vault configuration remain separate.

## v0.38.1 source and certificate migration

This patch supersedes the unpublished v0.38.0 candidate after its Windows Python 3.10
CI rejected a legitimate zero elapsed duration. Only the timing test becomes portable:
finite nonnegative measurements are valid, no duration is fabricated, and evaluation
runtime behavior remains unchanged. The candidate's three optional feature groups and
the `9d55755` implementation-checkpoint model observation are retained; strict repair
credit remains zero and efficacy remains unconfirmed.

The seven certificate-bound checker files and committed LF harmless corpus remain
unchanged from v0.37.0 and the v0.38.0 candidate. Matching installed bound bytes need
no certificate regeneration for this transition alone. Older changed-byte transitions
retain warning reset, engine alignment, certificate regeneration and harmless replay.
See the [release](docs/releases/v0.38.1.md) and [verification](docs/verification/v0.38.1.md).
Publication, active installation updates and real-vault configuration remain separate.

## v0.38.0 source and certificate migration

Historical preparation for the unpublished v0.38.0 candidate, superseded by v0.38.1.

This release adds optional host-attested role/source envelopes and claim-binding review,
original forged-role and poisoned-experience synthetic controls, and paired local-model
lifecycle evaluation. Assessments are advisory; hashes and host fields authenticate neither
origin nor truth or authority. Default evaluation is offline. Actual inference requires an
explicit literal-loopback endpoint and network opt-in; this is not an official Inspect AI
adapter. The implementation-checkpoint 16-plan local-model run had zero errors but no qualifying pre-repair
contamination, so strict repair credit is zero and repair efficacy remains unconfirmed.

The seven certificate-bound checker files and committed LF harmless corpus remain unchanged
from v0.37.0. Matching installed bound bytes need no certificate regeneration for this
transition alone. Older changed-byte transitions retain warning reset, engine alignment,
certificate regeneration and harmless replay. See the [release](docs/releases/v0.38.0.md)
and [final gate record](docs/verification/v0.38.0.md). Publication does not change active
installations or real-vault configuration; default hooks, model/network calls and runtime
dependencies are unchanged.

## v0.37.0 source and certificate migration

This release adds optional declared source-span revocation and deterministic cross-process
repair controls. It keeps the shared webapp skill and earlier explicit knowledge tools.
Revocation is limited to declared physical lines/derivations at documented consumers;
it is not semantic inference or deletion of existing external copies.

The seven certificate-bound checker files and committed LF harmless corpus remain
unchanged from v0.36.1. Matching installed bound bytes need no certificate regeneration
for this transition alone. Older transitions with changed bound bytes retain the warning
reset, engine alignment, certificate regeneration and harmless replay sequence.
See the [release](docs/releases/v0.37.0.md) and [final gate record](docs/verification/v0.37.0.md).
Publication and active installation/vault configuration are separate actions.

## v0.36.1 source and certificate migration

This patch supersedes the unpublished v0.36.0 candidate after a Windows Python 3.10
test-fixture failure. Constructing test paths before mocking `os.name` changes no
export runtime behavior. The v0.36.0 preparation section below remains historical;
its failed tag CI is recorded in the [v0.36.1 verification](docs/verification/v0.36.1.md).

The seven certificate-bound checker files and harmless corpus remain unchanged from
v0.35.1. The checker fingerprint is `be02b141ffed91cbe34f8cb2317a790c60075740bfe5d8dc435ef202f113174f`
and the corpus fingerprint is `38efaabde0ce1e1df4008276db9761ba1b88eff35ddd91cb8d4fc4899023d04a`.
If installed bound bytes match, this transition alone needs no certificate regeneration.
Older transitions that change bound bytes still require reverting fatal warnings, aligning
all engine copies, regenerating the certificate including harmless replay, then promoting again.
Release preparation does not update an active installation or migrate a vault. Final CI and
publication gates are pending; see the [verification record](docs/verification/v0.36.1.md).

## v0.36.0 source and certificate migration

The seven certificate-bound checker files and harmless corpus remain unchanged from
v0.35.1. The checker fingerprint is `be02b141ffed91cbe34f8cb2317a790c60075740bfe5d8dc435ef202f113174f`
and the corpus fingerprint is `38efaabde0ce1e1df4008276db9761ba1b88eff35ddd91cb8d4fc4899023d04a`.
If installed bound bytes match, this transition alone needs no certificate regeneration.
Older transitions that change bound bytes still require reverting fatal warnings, aligning
all engine copies, regenerating the certificate including harmless replay, then promoting again.
Release preparation does not update an active installation or migrate a vault. Final CI and
publication gates are pending; see the [verification record](docs/verification/v0.36.0.md).

## v0.35.1 — 웹앱 생성 원칙

공개하지 않은 [v0.35.0 후보](docs/releases/v0.35.0.md)를 대체한다. 임시 백업 시험
저장소의 자동 Git 유지보수만 끄며 백업 엔진 동작은 바꾸지 않는다. 새 CI와 공개 게이트는
[v0.35.1 검증 기록](docs/verification/v0.35.1.md)으로 확인한다.

웹앱을 만들거나 수정·검토할 때 사용하는
내장 `webapp-principles` 공통 스킬과 여섯 원칙·검증 기준을 추가했다
(v0.57.0부터 독립 저장소 [`Technoetic/webapp6`](https://github.com/Technoetic/webapp6)로 분리돼 `agentic-vault`에서 제거됐다).
JS 모듈화, CSS 분리, 클래스별 책임, async/await, 화면별 URL,
새 배포 자동 반영을 같은 계약으로 다룬다. 특히 캐시 헤더뿐 아니라
열린 탭의 배포 감지와 다음 안전한 화면 이동에서의 자동 전체 로드,
작성 중인 입력·저장 요청 보호까지 확인한다.

Codex에서는 `$agentic-vault:webapp-principles`로 명시할 수 있고,
Claude Code도 같은 `skills/` 문서를 탐색한다. 자동 선택 여부는 호스트의
스킬 탐색에 따르며, 문서가 발견됐다는 사실만으로 앱의 원칙 준수를
증명하지는 않는다. 기존 프레임워크·사용자 지시를 우선하고 현재 허용된
작업 범위에서 적용한다. v0.35.1에 포함된 지침과 검증 도구이며, 설치된
플러그인·운영 앱의 갱신과 배포는 별도 작업이다.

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
version preparation does not certify them. See the [v0.35.1 release record](docs/verification/v0.35.1.md).
This patch supersedes the [unpublished v0.35.0 candidate](docs/verification/v0.35.0.md);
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
which differs from the v0.33.1 fingerprint stated in the next section. That section is
kept as published with v0.33.1, and the v0.33.1 release/verification records retain their
fingerprint as history.
Final source, CI, ZIP, draft and publication gates are recorded separately in
`verification.json` and `post-publication.json`; version preparation does not certify them.
See the [v0.34.0 release record](docs/verification/v0.34.0.md) and [subject boundary note](docs/verification/subject-boundary-20261030.md).

Before switching to or from these source bytes, return promoted levels to `warning`;
align every engine copy that checks the vault (Claude Code, Codex, and the git vault's
`00-meta/scripts/`) to the same bytes; run `vault_warning_policy.py --certificate` on
that installation (including its harmless replay), then promote again.
This coordination also applies when returning to published v0.33.1. No installed
plugin or vault engine copy is updated by release preparation.

## v0.33.1 source and certificate migration

v0.33.1 includes offline synthetic state/dependency revision and evidence-insufficiency
evaluations, plus opt-in support-row diagnostics. Its `checker_sha256` is
`af8f4c5ab9fc809a4998e55870e769d5f617d6742a53d0c5c2844df7ff3d7b92`.
The v0.33.0 candidate was not published after macOS CI exposed temporary-root fixture failures.
Positive test fixtures canonicalize temporary roots; strict runtime guards stay unchanged.
The published baseline remains v0.32.0. Its release/verification records retain their fingerprint as history.
Final source, CI, ZIP, draft and publication gates are recorded separately in
`verification.json` and `post-publication.json`; version preparation does not certify them.
See the [v0.33.1 release record](docs/verification/v0.33.1.md) and [source fingerprint and verification note](docs/verification/memory-boundaries-20261028.md).

Before switching to or from these source bytes, return promoted levels to `warning`;
align every engine copy that checks the vault (Claude Code, Codex, and the git vault's
`00-meta/scripts/`) to the same bytes; run `vault_warning_policy.py --certificate` on
that installation (including its harmless replay), then promote again.
This coordination also applies when returning to published v0.32.0. No installed
plugin or vault engine copy is updated by release preparation.

## Earlier release history (v0.19.0 – v0.35.1)

**v0.32.0:** the default lint (run by the async SessionStart healthcheck and the staged pre-commit check),
`check-support`, the healthcheck's full mode and `/vault-recall` ran heading, frontmatter, inline-code and link regular
expressions that took quadratic or cubic time on crafted lines (one ledger heading with 64,000 spaces took 21.15 s, now
1.4 µs; measured 2026-10-27 on one Windows PC). Linear scans replace them and give the same results as the old
expressions in bounded exhaustive tests; no option or output field is added
([linear-time parsing](docs/hardening.md#제목frontmatter-파싱과-코드링크-스캔의-선형-시간)).
The credential pattern `jev_client.SENSITIVE`, which the default lint's egress check runs on every line and on whole
notes, had four quadratic fragments, and the opt-in Telegram bridge's wiki-link substitution was quadratic on runs of `[`
(on the same PC a crafted 32,000-character one-line note took 3.14 s to scan, now 21 ms, and a line of 32,000 `[` took
1.62 s to convert, now 1.2 µs). Both are linear now: in bounded exhaustive tests the pattern flags the same texts and the
wiki-link conversion returns the same strings, and ordinary texts take 4 to 16% longer to scan.
`check-support` now reads cited bodies alike at three edges, and only these cases change its default output: text above
and below a removed fact table is no longer read as one value or period, notes with frontmatter break lines only at CR
and LF, and a self-cited ledger's leading BOM is dropped before its frontmatter is found
([table cuts and line breaks](docs/hardening.md#표를-뺀-자리와-줄-나눔)). Opt-in `--normalize-periods` abstains on more
misread forms (English `late` or `mid` prefixes, month lists, a narrowing word after `중`, `내` or `동안`, `말` followed
by `은`, `는`, `이`, `가` or `도`, other joiners between a fiscal year and its mark, a mark between two fiscal years)
and compares a few forms that v0.31.0 abstained on as whole periods (`초과`, `2주 차질`, a time or count after a list
separator); a generated metamorphic suite pins the remaining known failures by count
([known failures](docs/hardening.md#기간-정규화의-알려진-실패-목록)).
New opt-in tools: `evaluate_recall.py --gold-removal-twins` reruns each answerable query with the notes that hold its
answer removed and reports one operating point, the empty result (on the recall_hard fixture the legacy arm still
returned candidates for 30 of 56 twins; measured 2026-10-27 and pinned by tests), and `--redact-row-order token` sorts
keyed pseudonymised report rows by token instead of gold-set order
([no-answer twins](docs/memory-evaluation.md#답-없음-쌍둥이)). The repository tool `scripts/real_vault_audit.py` draws a
seeded random sample of real-vault references and turns complete human labels into an exact hypergeometric upper bound
on misses: 0 misses in 20 of 500 references bounds them at 68 with 95% confidence
([sample audit](docs/memory-evaluation.md#실제-볼트-표본-감사초기하-정확-상한)). It is not wired into hooks, CI or
default runs. A Claude Code-only deny-zone PreToolUse guard template (`assets/adapters/deny-guard/`) is never installed
by default: `/vault-init` offers it in a separate step, and `vault_adapters.py` and `/vault-doctor` report it as
`adapters.deny_guard`. Once merged it answers only deny or ask for Read, Grep, Glob, Edit, Write, NotebookEdit, Bash,
PowerShell and Monitor calls that point into a deny zone, and each matched call waits for a Python start (medians of 0.37 to 0.52 s
on the measured Windows PC, about 1 s when a PowerShell command names a zone or a guard control and the parser also
starts). It is a guard, not a sandbox ([guide](assets/adapters/deny-guard/guide.md), [limits](SECURITY.md)).
Warning-promotion certificates: v0.32.0 changes `vault_ssot.py`, `vault_lint_extensions.py`, `vault_provenance.py`,
`jev_client.py` and `vault_paths.py`, five of the seven files that `checker_sha256` binds (`84cf5235…` in v0.26.0 to
v0.30.0, `d8f9559a…` in v0.31.0, in v0.32.0 `9bca12a79bfa87ff2bf44afecb2e5527e19c199b95fc1435d9513d2be73b3563`). In a vault that promoted a warning to `fatal`, a certificate
from the other version stops the healthcheck (exit 1), the SessionStart hook injects nothing, the staged pre-commit check
blocks commits and `vault_doctor.py` reports `invalid_config` (exit 2). Other tools that validate the whole vault
configuration stop as well, for example `/vault-recall` reports `invalid_config` and `vault_ssot.py`, `check-support`
included, reports `ssot_operation_unavailable`. Before upgrading or rolling back, return promoted levels to `warning`;
bring every engine copy that checks the vault to the same version (the Claude Code and Codex installations and, in a git
vault, the copy under `00-meta/scripts/` that the pre-commit hook runs); then run `vault_warning_policy.py --certificate`
on the installation you switched to and promote again; see the [upgrade section](docs/releases/v0.32.0.md#하위호환업그레이드).
The certificate corpus file is now checked out with LF line endings even where `core.autocrlf=true`; an existing CRLF
checkout keeps its copy until the file is deleted and checked out again ([details](docs/hardening.md#수집과-경고)).

v0.19.0 adds `/vault-harden` / Codex `harden` for provenance,
cooperative partial edits, temporal ledgers, lesson deltas, literal compile coverage
and explicitly selected token calibration. See [usage and boundaries](docs/hardening.md).
Compact constraints and model-free lifecycle checkpoints preserve existing startup
budgets; new findings warn first. The installation refs in the install section target v0.68.0.
Feature evidence and pending checks are in the [release verification](docs/verification/v0.68.0.md);
final CI, release-asset and installation results go into the release's `verification.json`
(the pre-publication receipt).
Host installation is a separate step.

**v0.35.1 additions:** the former shared `webapp-principles` skill and six-rule guide (extracted to standalone [`Technoetic/webapp6`](https://github.com/Technoetic/webapp6) and removed from `agentic-vault` in v0.57.0) covered JavaScript modules, layered CSS, screen/service
responsibility, async loading, screen URLs and safe deployment updates. A changed build in an open
tab loads automatically on the next clean navigation; unsaved input and in-flight saves remain
protected. Existing frameworks and user instructions take priority. The Codex verifier requires
both enabled skills at distinct expected installed paths and checks bundled resource bytes.
Discovery proves delivery, not application compliance. The certificate-bound bytes are unchanged
from v0.34.0; this transition alone does not require certificate regeneration.

This patch supersedes the [unpublished v0.35.0 candidate](docs/releases/v0.35.0.md).
It disables automatic maintenance/GC only in a temporary backup-test repository;
backup runtime behavior and all clone assertions stay unchanged. The failed/canceled
candidate runs do not establish passing release CI; v0.35.1 requires fresh gates.

**v0.34.0 additions (retained):** five opt-in items, none wired into hooks, CI gates or default runs. Opt-in
[`check-support --bind-subject`](docs/support-row-diagnostics.md#subject-left-edge) now needs a left edge before a
subject that starts with a non-ASCII letter, so a longer confusable name such as one more Hangul syllable before the
subject no longer counts as a subject match; values, default output and exit codes are unchanged.
[`evaluate_recall.py --abstention-calibration conformal`](docs/memory-evaluation.md#답-없음-보정-문턱) calibrates a
refusal threshold inside the evaluator on the dev side of the committed split and reports it on the heldout side;
recall itself still leaves abstention to the host. On the recall_hard fixture (at most 28 calibration queries per
arm, α = 0.05) a threshold, where one exists, rests on the single smallest calibration score and the conditional
Learn then Test version finds none, so its use comes with a larger calibration set.
[`real_vault_audit.py plan`](docs/memory-evaluation.md#실제-볼트-표본-감사초기하-정확-상한) computes sample sizes for
a sample audit before labelling and, with `--oc`, exact acceptance probabilities.
[`vault_improvements.py inspect`/`compare --receipt-order`](docs/improvement-experiments.md#영수증-기록-순서-선택)
flags whether completion receipts were recorded before the plan; it shows local-clock recording order only.
[`evaluate_tool_matrix.py --string-patterns`](docs/evaluation-stability.md#문자열-인자-패턴-짝-비교) runs each trial
under the current schema and under one with allow-listed format patterns, and only records the host's verdicts.
Without the new flags, outputs and exit codes match v0.33.1 except existing `--bind-subject` results for subjects
that start with a non-ASCII letter, help and usage text, argparse abbreviations (`evaluate_recall.py --f` is now
ambiguous) and the source hashes that some evaluators print. The subject edge
changes `vault_ssot.py`, so warning certificates change; follow the
[upgrade order](docs/releases/v0.34.0.md#하위호환업그레이드).

**v0.33.1 feature scope:** the offline [state/dependency revision evaluation](docs/state-revision-evaluation.md)
separates current, superseded and mixed answers; the [evidence-insufficiency evaluation](docs/evidence-insufficiency-evaluation.md)
distinguishes acknowledging missing evidence from unsupported premise denial. They use independently authored
synthetic fixtures and explicit response replay, not model inference or upstream datasets. Opt-in
[`check-support --row-references --bind-subject`](docs/support-row-diagnostics.md) exports all parsed rows
for audit and separately reports same-physical-line subject/value observations. Default support output and
decisions are unchanged. Updating the engine still changes the warning-certificate checker hash; follow the
guide's coordinated migration instructions. These additions do not install or upgrade a host plugin.

v0.21.0 adds opt-in [instruction inventory, index fold preview and requirement coverage](docs/moai-diagnostics.md).
v0.22.1 [memory evaluation tools](docs/memory-evaluation.md) separately assess Korean
structured answers, generated lifecycle sequences and optional synthetic tool-call episodes.
Scripted controls are not model results; actual inference remains explicit and local-only.
Hypothesis is a development dependency, not a core runtime requirement.
v0.23.0 adds opt-in, default-off tool-call failure diagnostics and a render-matched temporal
control arm for those evaluations, [Hangul syllable-bigram BM25](docs/memory-patterns.md) ranking,
and warning-only [fabrication-candidate and ledger source-support checks](docs/hardening.md).
An advisory CI job audits workflows and development dependencies. v0.23.0 is published as a
GitHub immutable release; see [release integrity](docs/release-integrity.md). Default outputs,
network/model calls and test gates are unchanged.
v0.24.0 adds bounded retries and guarded extended-path comparison for Windows partial edits,
an optional request/instruction-language and literal-identifier [model matrix](docs/evaluation-stability.md),
and an optional public-fixture Kiwi/qmd ranking comparison. Model responses retain failure diagnostics
and redact the known authentication value. No default dependency, model or network call is added.
The sequential Korean synthetic comparison completed canonical 0/4 and literal-identifiers 4/4
tasks under equal bounds; this is a small fixed-model observation. qmd typed lex+vec reached
recall@5 1.0000 but returned candidates on all 8 no-answer queries, so retrieval remains optional.
Publication, an installed-cache update and a vault upgrade are separate steps. Warning-promotion
certificate users should follow the [upgrade instructions](docs/releases/v0.24.0.md#하위호환업그레이드).
v0.25.0 adds opt-in, default-off tools: an in-place [gold-set recall evaluation](docs/memory-evaluation.md)
of a real vault with redaction, a stratified dev/held-out split and `inspected` marks; exact paired
p-values and one-sided rate upper bounds; llama-server prompt-cache, slot and repeat-agreement records
for [tool-call runs](docs/evaluation-stability.md); `vault_doctor.py --host-version`; and warning-only
[sync-conflict and checkpoint-drift checks](docs/hardening.md). The advisory CI audit installs pip-audit
from hash-pinned wheels. Without the new options, the 38 recorded default-output comparisons matched
v0.24.0 apart from version stamps; they ran before the version bump, on runtime code otherwise identical
to v0.25.0.
Evaluation tools that embed code fingerprints (source SHA-256) and elapsed times differ in those values.
On the upgrade to v0.25.0, warning-promotion certificates made with v0.24.0 stayed valid only when the new
installation's corpus bytes, including line endings, matched; a mismatch fails closed. See the
[release notes](docs/releases/v0.25.0.md), including their [upgrade section](docs/releases/v0.25.0.md#하위호환업그레이드).
v0.26.0 records Jarvis messages sent through an inline bot as the untrusted `via_bot` capture origin. This is
a default change; captures stored earlier are not relabelled. Opt-in query expansion and the instruction-budget
diagnosis also compare each marked directory's name listing, so a listing-only change now gives `source_changed`
or `partial`. Opt-in `--redact-key-file` and `--redact-ephemeral` pseudonymise [gold-set reports](docs/memory-evaluation.md)
with HMAC-SHA256: plain `--redact` is an unkeyed sha256 that can be reversed by hashing guessed candidates, and the
keyed options are the alternatives. New maintainer tools build the release ZIP reproducibly with `TZ=UTC0`, check
a ZIP against its tag ([release integrity](docs/release-integrity.md)) and report x/N failures of a repeated test
with an exact upper bound. In 300 targeted repeats on an idle machine, two directory-time tests that failed
14/300 and 38/300 on v0.25.0 failed 0/300 each; this bounds their failure rates, it does not prove absence.
v0.26.0 changes `vault_provenance.py` for the `via_bot` capture origin, so `checker_sha256` changes and
certificates made with v0.25.0 or earlier no longer validate: revert promoted stages to `warning` before
upgrading, then run `vault_warning_policy.py --certificate` on the new installation. Engines older than
v0.26.0 report `via_bot` captures as `provenance-invalid`, so update the Claude Code and Codex installations together.
See the [release notes](docs/releases/v0.26.0.md), including their [upgrade section](docs/releases/v0.26.0.md#하위호환업그레이드).
v0.28.0 adds three opt-in memory-reliability tools:
[paired formation controls](docs/memory-formation.md),
[source-bound current-value assembly](docs/memory-assembly.md), and
[receipt-bound procedural recall](docs/procedural-recall.md).
They do not change default hooks/search or run models, promote lessons or execute returned steps.
Formation controls are synthetic evaluations. Assembly abstains on missing scope/polarity or conflicts; procedural matches require review and do not prove execution.
v0.29.0 adds three opt-in, read-only measurements whose design principles come from
AgentOnto (arXiv 2610.23317): `evaluate_korean_memory.py --answer-rates` reports the response rate,
the silent error rate among answered cases and accuracy on answerable and should-abstain cases
separately ([memory evaluation](docs/memory-evaluation.md)); `evaluate_recall.py --success-bounds`
adds one-sided lower bounds to all-expected-found headline rates; and `vault_proposals.py preserve-check`
compares a stored proposal's original and candidate by occurrence counts of numbers, dates, names and
declared phrases ([lesson proposals](docs/lesson-proposals.md)). Without the new flags and subcommand,
report outputs and exit codes are unchanged; `--help` lists the new options. They never gate, apply or approve anything, and literal
preservation is not semantic preservation.
v0.30.0 adds opt-in [evaluator and improvement-cost evidence](docs/improvement-accounting.md): it binds
selected grader code/configuration to native runs and records source-bound resource reports, including
discarded attempts and unknown values. Reports do not authenticate metering or establish cost-effectiveness;
no model/command execution or automatic application is added.
v0.31.0 adds `vault_runs.py flips`, which counts per-assertion pass-to-fail flips between two compatible completed
runs, and an optional assertion `role` (`correction` or `retention`) with FULL/PARTIAL/NO grades; compare scores,
eligibility and improvement decisions are unchanged ([reliability tools](docs/tower-reliability.md)). Ledger
`check-support` marks rows whose value appears only in another ledger's fact table (`rows_supported_ledger_table_only`,
`ledger_table_only`), `--primary-text-only` counts them as unsupported, and `--normalize-periods` compares date, quarter,
half-year and fiscal-year expressions as date intervals. It abstains on periods it cannot resolve and on the listed
qualifiers, range marks and list forms; text outside those fixed lists is not read, so a period can still be compared
whole, by one range end or by one list item and give a wrong `equal` or `contained` ([usage and limits](docs/hardening.md)).
`vault_doctor.py --session-evidence` reads one named Claude Code transcript, and this plugin installation's
`hooks/hooks.json` (read-only) to recognise its own SessionStart status labels, and reports whether SessionStart hooks
ran, failed or were truncated without printing transcript content ([reliability](docs/reliability.md)). Loopback test
servers read request bodies, and an ast check flags `tests/*.py` body handlers (`do_POST`, `do_PUT`, `do_PATCH`) that
never read the request body. v0.30.0 and older refuse fixtures with `role` and cannot inspect or compare runs prepared
with it.

v0.27.0 adds opt-in [improvement experiments](docs/improvement-experiments.md): baseline, general,
specialized and composed candidate lineage bound to compatible native execution receipts, keep-base or
abstain decisions, edit-level paired evidence and explicit NO_ENTRY when no lesson is warranted.
Comparisons and reflection remain advisory and require review; the deterministic example verifies
workflow behavior, not model performance or cost savings. No model/command runner, automatic application
or promotion, default hook/search change, network call or runtime dependency is added. The v0.26.0
capture-origin and warning-certificate upgrade requirements still apply to older installations.
The existing v0.20.0 [reliability tools](docs/tower-reliability.md) remain available for fixed-condition
lesson comparisons, execution receipts, conflict-aware proposal undo, uncertain-operation
records and stage-separated connector diagnostics. They add no default model/network
calls or automatic lesson promotion. Operation records cover cooperating callers only;
Windows contention can fail closed and receipts do not certify external effects.

v0.34.0은 다음 기능을 더했고 v0.35.1에서도 유지한다. 명시적으로 켜는 기능 다섯 가지를 더하며, 모두 훅·CI·기본 실행에 연결하지 않는다. `check-support --bind-subject`는 첫 글자가 ASCII가 아닌 글자인 주어 앞에 [왼쪽 경계](docs/support-row-diagnostics.md#subject-left-edge)가 있어야 일치로 보므로, 주어 앞에 한글 한 음절이 더 붙은 긴 이름은 더 이상 주어 일치로 세지 않는다(값·기본 출력·종료 코드는 그대로다). `evaluate_recall.py --abstention-calibration conformal`은 평가기 안에서만 [답 없음 보정 문턱](docs/memory-evaluation.md#답-없음-보정-문턱)을 커밋한 분할의 dev 쪽에서 맞추고 heldout 쪽에서 잰다. recall_hard(팔마다 보정 문항 28개 이하, α = 0.05)에서는 문턱이 있어도 보정 신호의 최솟값 한 점에 걸리고 조건부판(Learn then Test)은 문턱을 내지 못하므로, 보정 집합을 늘린 뒤에 쓸모가 있다. `scripts/real_vault_audit.py plan`은 라벨하기 전에 [표본 크기와 합격 확률](docs/memory-evaluation.md#실제-볼트-표본-감사초기하-정확-상한)을 정확한 정수 산술로 계산한다. `vault_improvements.py inspect`·`compare --receipt-order`는 계획과 완료 영수증의 [기록 순서](docs/improvement-experiments.md#영수증-기록-순서-선택)를 표시하며, 이는 관찰 시점이나 서명이 아니다. `evaluate_tool_matrix.py --string-patterns`는 같은 trial을 현재 스키마와 형식 패턴을 더한 스키마로 짝지어 실행하고 호스트 판정을 기록만 한다([문자열 인자 패턴 짝 비교](docs/evaluation-stability.md#문자열-인자-패턴-짝-비교)). 새 옵션을 주지 않으면 출력·종료 코드는 v0.33.1과 같고, 이미 있던 `--bind-subject`를 켠 결과(첫 글자가 ASCII가 아닌 글자인 주어), 바뀐 CLI의 도움말·usage 줄, argparse 약어(`evaluate_recall.py --f`가 모호해진다), 일부 평가기가 싣는 소스 해시만 다르다. 주어 경계가 `vault_ssot.py`를 바꾸므로 인증서 전환은 위 절차와 [이번 변경·검증 범위](docs/releases/v0.34.0.md)를 따른다.

v0.33.1을 공개할 때 v0.33.0은 macOS 임시 경로 시험 실패로 공개하지 않은 후보였고, 공개 기준판은 v0.32.0이었다. v0.33.1 패치는 양성 시험 fixture의 임시 루트만 실제 경로로 정규화하고 엄격한 런타임 링크 경로 거부는 유지했다. 독립 작성한 합성 자료로 [상태·의존성 변경](docs/state-revision-evaluation.md)과 [근거 부족·근거 없는 전제 부정](docs/evidence-insufficiency-evaluation.md)을 구분하는 오프라인 평가기를 더했다. `check-support`의 선택형 [행 참조·주어 진단](docs/support-row-diagnostics.md)(`--row-references`, `--bind-subject`)은 파싱한 모든 행의 감사 모집단과 같은 물리 줄의 주어·값 관측을 기존 판정과 분리해 보고한다. 합성 대조군은 모델 효능 측정이 아니며, 같은 줄 동시 출현은 사실·의미 귀속을 검증하지 않는다. 새 옵션을 끈 기존 출력 56건은 v0.32.0과 같았다. v0.33.1의 인증서 전환은 위 절차와 [v0.33.1 변경·검증 범위](docs/releases/v0.33.1.md)를 따른다.

v0.32.0은 기본 lint(SessionStart 비동기 healthcheck·pre-commit `--staged`)·`check-support`·healthcheck full 모드·`/vault-recall`이 노트마다 돌리던 제목·frontmatter·인라인 코드·링크 정규식은 꾸민 한 줄에서 이차·삼차 시간이 걸렸다(공백 64,000개가 든 대장 제목 한 줄에 21.15초, 새 처리는 1.4 µs. 2026-10-27 한 Windows PC 측정). 한정된 전수 비교에서 예전 식과 같은 결과를 내는 선형 처리로 바꿨고, 켜는 옵션이나 출력 필드는 없었다([바꾼 곳과 근거의 범위](docs/hardening.md#제목frontmatter-파싱과-코드링크-스캔의-선형-시간)).
기본 lint의 유출 검사가 줄마다, 그리고 노트 전체에 쓰는 자격 증명 식 `jev_client.SENSITIVE`의 이차 시간 조각 넷과 선택형 Telegram 브리지의 위키링크 바꾸기도 선형 처리로 바꿨다(같은 PC에서 꾸민 32,000자 한 줄 노트의 유출 검사는 3.14초에서 21 ms로, `[` 32,000개인 줄의 위키링크 바꾸기는 1.62초에서 1.2 µs로). 한정된 전수 비교에서 자격 증명 식은 같은 글에서 매치를 찾았고 브리지의 위키링크 바꾸기는 같은 문자열을 냈으며, 보통 글의 검사는 4~16% 더 걸렸다.
`check-support`는 인용 본문을 세 곳에서 같게 읽도록 고쳐 그 경우에만 기본 출력이 바뀌었다. 사실 표를 뺀 자리의 위아래 글을 한 값·기간으로 잇지 않고, frontmatter가 있는 노트도 CR·LF에서만 줄을 나누며, 자기 인용 대장 맨 앞의 BOM을 떼고 frontmatter를 정한다([표를 뺀 자리와 줄 나눔](docs/hardening.md#표를-뺀-자리와-줄-나눔)). 선택형 `--normalize-periods`는 잘못 읽던 꼴(영문 `late`·`mid` 같은 앞말, 기간 안의 달 목록, `중`·`내`·`동안` 뒤의 좁히는 말, `은`·`는`·`이`·`가`·`도`가 이어진 `말`, 회계연도와 표시 사이의 다른 이음 문자, 두 회계연도 사이의 표시)을 더 보류하게 됐고, v0.31.0이 지나치게 보류한 몇 꼴(`초과`, `2주 차질`, 목록 구분 기호 뒤의 시각·개수)은 기간 전체로 비교하게 됐으며, 남은 실패는 생성한 사례로 수를 고정했다([알려진 실패 목록](docs/hardening.md#기간-정규화의-알려진-실패-목록)). 새 선택형 도구도 더했다. `evaluate_recall.py --gold-removal-twins`는 답 있는 질문마다 답을 담은 노트를 뺀 볼트에서 다시 검색해 답 없음 표본을 만들고 빈 결과라는 한 작동점만 보고한다(recall_hard의 legacy 팔은 쌍둥이 56개 중 30개에서 후보를 돌려줬다. 2026-10-27 측정, 시험으로 고정). `--redact-row-order token`은 키 가명화 보고서의 행을 골드셋 순서 대신 가명 토큰 순으로 정렬한다([답 없음 쌍둥이](docs/memory-evaluation.md#답-없음-쌍둥이)). 저장소 도구 `scripts/real_vault_audit.py`는 실제 볼트 참조의 무작위 표본을 뽑고, 사람이 빠짐없이 라벨하면 놓친 수의 초기하 정확 상한을 낸다(500개 중 20개를 봐서 0건이면 신뢰수준 95%에서 많아야 68개, [사용법과 한계](docs/memory-evaluation.md#실제-볼트-표본-감사초기하-정확-상한)). 훅·CI·기본 실행에는 연결하지 않는다. Claude Code 전용 [deny zone 가드 템플릿](assets/adapters/deny-guard/guide.md)(`assets/adapters/deny-guard/`)은 기본으로 설치하지 않으며 `/vault-init`이 따로 묻고, `vault_adapters.py`와 `/vault-doctor`가 `adapters.deny_guard`로 상태를 보고한다. 병합하면 Read·Grep·Glob·Edit·Write·NotebookEdit·Bash·PowerShell·Monitor 호출이 deny zone을 가리킬 때 `deny`나 `ask`만 내고, 대상 호출마다 Python 시작을 기다린다(측정한 Windows PC에서 중앙값 0.37~0.52초, 구역이나 가드 제어 파일 이름이 보이는 PowerShell 명령은 구문 분석기를 더 띄워 약 1초). 가드이지 샌드박스가 아니다([한계](SECURITY.md)). **v0.32.0도 `checker_sha256`를 바꿨으므로 경고를 `fatal`로 승격한 볼트는 v0.32.0으로 갱신하거나 그 이전으로 되돌리기 전에 [v0.32.0 업그레이드 안내](docs/releases/v0.32.0.md#하위호환업그레이드)를 따른다.** [v0.32.0 변경·검증 범위](docs/releases/v0.32.0.md)를 함께 본다. 기본 훅(`hooks/hooks.json`)·검색·15명령·Python 3.10+ 표준 라이브러리를 유지했고 모델·네트워크 호출이나 자동 적용을 추가하지 않았다.

v0.31.0의 읽기 전용 `vault_runs.py flips`와 assertion의 선택 키 `role`(`correction`·`retention`, [사용법](docs/tower-reliability.md#사례별-뒤집힘-표와-정정유지-역할-선택)), 시간 대장 `check-support`의 다른 대장 사실 표 표시와 선택형 `--primary-text-only`([사용법](docs/hardening.md#다른-대장의-사실-표에만-있는-값)), 선택형 `--normalize-periods`와 `vault_doctor.py --session-evidence`를 유지한다. `role`이 있는 fixture는 v0.30.0 이하가 거절하며, 그런 fixture로 준비한 실행은 v0.30.0 이하에서 조회·비교할 수 없다. `--normalize-periods`는 날짜·분기·반기·회계연도 표현을 날짜 구간으로 따로 대조한다. 해석하지 못한 기간과 고정 목록에 있는 수식어·범위 기호·나열 표기는 보류하지만, 목록 밖의 말이나 표기는 읽지 않으므로 기간 전체나 범위의 한쪽 끝, 나열의 한 항목으로 비교되어 틀린 `equal`·`contained`가 나올 수 있다([사용법과 한계](docs/hardening.md#기간-표현-정규화---normalize-periods)). `--session-evidence`는 지정한 Claude Code 세션 기록 하나와, 상태 표시 문구를 확인하려고 이 플러그인 설치본의 `hooks/hooks.json`(읽기 전용)을 읽어 SessionStart 훅의 실행·실패·잘림을 내용 없이 보고한다([읽는 값과 한계](docs/reliability.md#세션-기록으로-sessionstart-실행-확인-선택)). 시험용 루프백 서버는 요청 본문을 읽고, ast 검사는 `tests/*.py`의 `do_POST`·`do_PUT`·`do_PATCH` 처리기 가운데 요청 본문을 읽는 호출이 없는 것을 찾아낸다.

v0.30.0의 [평가기 식별·개선 비용 근거](docs/improvement-accounting.md)(선택한 평가기 코드·설정 스냅샷 연결, 실패·버린 시도까지 합산하는 비용 근거, 미측정 값 `null`)와 v0.29.0의 선택형 응답률·조용한 오류율(`--answer-rates`)·회수 성공률 하한(`--success-bounds`)·`preserve-check`를 유지한다. 평가기를 지정하지 않은 기존 manifest·ID는 그대로다. 응답률·하한은 고른 평가 결과의 서술 값이며 실제 모델·업무 성능을 측정하지 않는다. `preserve-check`는 위치를 보지 않고 등장 횟수만 세므로 맞바꾸거나 같은 값을 다른 곳에 더해 가린 변경은 잡지 못하고, 선언한 문구 뒤에 띄어 쓴 부정(`필요 없음`)도 문구가 그대로 남아 잡히지 않으며, 리터럴 일치는 의미 보존이 아니다. AgentOnto(arXiv 2610.23317)에서는 설계 원리만 가져왔고 논문 수치는 근거로 쓰지 않는다. v0.28.0의 [기억 형성 오염 대조시험](docs/memory-formation.md)·[현재 값 근거 조립](docs/memory-assembly.md)·[실행 근거에 연결된 절차 검색](docs/procedural-recall.md)을 유지한다. 형성 대조시험은 고정 합성 자료이며 실제 모델 내성을 측정하지 않는다. 현재 값 조립은 명시 scope/polarity가 없는 대장을 보류하고 자동 이행하지 않는다. 절차 검색의 원문·영수증 연결은 전체 절차 실행이나 권한의 인증이 아니다. 기존 [Harness² 기반 개선 실험](docs/improvement-experiments.md)의 후보 계보·현행 유지/보류·수정별 근거·NO_ENTRY를 유지한다. v0.28.0 [구현 검증 기록](docs/verification/memory-reliability-20261022.md)에 최초 문서 오류와 수정 후 재검증을 보존한다. 공개 배포·활성 설치·운영 볼트 반영은 별도다.

v0.26.0의 Jarvis `via_bot` 수집 출처([수집과 경고](docs/hardening.md#수집과-경고)), 선택형 질의 확장·지침량 진단의 디렉터리 이름 목록 대조, [골드셋 보고서 키 가명화](docs/memory-evaluation.md#개인정보와-보관), [재현 가능한 릴리스 ZIP과 재빌드 확인](docs/release-integrity.md#zip-재현과-재빌드-명세), [간헐 실패 테스트의 분류와 반복 측정](docs/evaluation-stability.md#간헐-실패-테스트-분류와-반복-측정)을 유지한다. v0.26.0에서 `checker_sha256`가 묶는 `vault_provenance.py`가 바뀌었으므로 v0.25.0 이하에서 만든 경고 승격 인증서는 맞지 않는다. 해당 볼트는 갱신 전에 [v0.26.0 업그레이드 안내](docs/releases/v0.26.0.md#하위호환업그레이드)를 따른다. v0.26.0 이전 엔진은 via_bot 수집을 `provenance-invalid`로 보고하므로 볼트를 읽는 Claude Code·Codex 설치본을 함께 갱신한다. v0.31.0은 검사기 일곱 파일 가운데 `vault_ssot.py`를 바꿨으므로 `checker_sha256`가 v0.26.0~v0.30.0의 `84cf5235…`에서 `d8f9559a…`로 바뀐다. v0.32.0은 그 가운데 `vault_ssot.py`·`vault_lint_extensions.py`·`vault_provenance.py`·`jev_client.py`·`vault_paths.py`를 바꿨으므로 `checker_sha256`가 v0.31.0의 `d8f9559a…`에서 `9bca12a79bfa87ff2bf44afecb2e5527e19c199b95fc1435d9513d2be73b3563`로 바뀐다(corpus `38efaabd…`는 같다). 그래서 v0.31.0 이하에서 만든 경고 승격 인증서는 v0.32.0 설치본에서, v0.32.0 설치본에서 만든 인증서는 이전 설치본에서 맞지 않는다. 경고를 `fatal`로 승격한 볼트에서 맞지 않는 인증서는 healthcheck를 종료 코드 1로 멈추고, SessionStart 훅이 주입하지 않게 하며, staged 검사(`--staged`)로 커밋을 막고, `vault_doctor.py`가 `invalid_config`(종료 코드 2)를 보고하게 한다. 볼트 설정 전체를 검증하는 다른 도구도 멈춘다(예: `/vault-recall`은 `invalid_config`, `check-support`를 포함한 `vault_ssot.py`는 `ssot_operation_unavailable`). 갱신하거나 되돌리기 전에 승격 단계를 `warning`으로 되돌리고, 볼트를 검사하는 엔진 사본(Claude Code·Codex 설치본과 git 볼트의 `00-meta/scripts/`)을 모두 같은 버전으로 바꾼 뒤, 바꾼 설치본에서 `vault_warning_policy.py --certificate`로 인증서를 다시 만들어 승격한다([v0.32.0 업그레이드 안내](docs/releases/v0.32.0.md#하위호환업그레이드)). 인증서는 설치본의 실제 바이트를 묶으므로 줄바꿈 등이 다른 설치본에서도 맞지 않을 수 있다. 인증서가 묶는 corpus 파일(`lint-benign-v1.json`)은 이제 `core.autocrlf=true`인 Windows git checkout에서도 LF로 받는다. 이미 CRLF로 받은 checkout은 그 파일을 지우고 다시 받아야 corpus 해시가 `38efaabd…`가 된다([수집과 경고](docs/hardening.md#수집과-경고)).

v0.25.0의 Claude Code 2.1.295 이상 권장과 요청할 때만 실행하는 `vault_doctor.py --host-version`, [동기화 충돌 사본·checkpoint 이후 변경 경고](docs/hardening.md#동기화-충돌-사본과-checkpoint-이후-변경-경고-선택), [실제 볼트 골드셋 평가와 소표본 정확 검정·비율 상한](docs/memory-evaluation.md), [llama-server 측정 조건 기록](docs/evaluation-stability.md), v0.24.0의 [Windows 부분 편집 보강·선택형 언어 매트릭스·Kiwi/qmd 검색 비교](docs/evaluation-stability.md), v0.23.0의 [도구 호출 실패 진단과 시간 유효성 render-matched 대조군](docs/memory-evaluation.md), [한글 음절 bigram BM25](docs/memory-patterns.md), [날조 후보·대장 출처 뒷받침 경고](docs/hardening.md)와 CI 경고 전용 공급망 점검을 유지한다. [GitHub 불변 릴리스](docs/release-integrity.md)는 v0.23.0부터 적용했다. v0.22.1의 한국어 답변·근거 분리, 생성된 상태 변경 순서, 합성 도구 호출 평가와 합성 대조군·실제 모델 관측 분리, [지침량·인덱스 정리·검증 누락 진단](docs/moai-diagnostics.md), 기존 [교훈 비교·작업 복구·연결 진단](docs/tower-reliability.md) 다섯 선택형 도구도 유지한다.

</details>

---

---

<div align="center">

## 📄 라이선스

[![MIT](https://img.shields.io/badge/License-MIT-A855F7?style=for-the-badge)](LICENSE)

MIT License · Copyright (c) 2026 [전문준 (Technoetic)](https://github.com/Technoetic)

<br/>

**모델을 믿지 말고 파일을 믿어라.**

<br/>

[![Open in Claude Code](https://img.shields.io/badge/Open_in_Claude_Code-Plugin-191919?style=for-the-badge&logo=anthropic&logoColor=white)](https://github.com/Technoetic/agentic-vault)
[![Star this repo](https://img.shields.io/github/stars/Technoetic/agentic-vault?style=for-the-badge&color=F59E0B)](https://github.com/Technoetic/agentic-vault/stargazers)

</div>
