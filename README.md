# agentic-vault

[![Version](https://img.shields.io/badge/v0.94.0-10B981?style=for-the-badge)](docs/releases/v0.94.0.md)
[![슬래시 명령 12종](https://img.shields.io/badge/Commands-12-F59E0B?style=for-the-badge)](commands/)
[![Antigravity CLI 패키지](https://img.shields.io/badge/Antigravity_CLI-Package-0F172A?style=for-the-badge)](docs/antigravity.md)
[![템플릿 15종과 행동 규칙 6종](https://img.shields.io/badge/Templates-15%2B6_rules-22C55E?style=for-the-badge)](assets/templates/)
[![라이선스 MIT](https://img.shields.io/badge/License-MIT-A855F7?style=for-the-badge)](LICENSE)
[![Python 3.10 이상, 표준 라이브러리만](https://img.shields.io/badge/Python_3.10+-stdlib_only-3776AB?style=for-the-badge&logo=python&logoColor=white)](#한계-정직성)

[Short guide in English](README.en.md)

옵시디언 볼트(마크다운 노트 폴더)를 **Claude Code · Codex · Antigravity CLI**가 함께 쓰는 기억으로 만드는 플러그인입니다. 작업을 마칠 때 결정과 다음 할 일을 노트에 남기고, 새 대화를 열면 그 인계를 넣어 주어 이어서 일하게 합니다. 답의 근거는 노트 경로와 줄 번호로 확인합니다.

**이럴 때 맞습니다:** 여러 번의 대화로 이어지는 일을 할 때, 세 프로그램이 같은 노트를 쓰게 할 때, 남은 기억을 직접 읽고 고치고 싶을 때. **없어도 되는 경우:** 혼자 Claude Code만 쓰고 프로젝트가 짧으면 [원래 있는 기억](#claude-code에-원래-있는-기억과-무엇이-다른가)이나 `CLAUDE.md`의 규칙 몇 줄로 충분합니다. 규칙 일곱 줄과 견준 시험에서 맞힌 답은 더 많지 않았고 비용은 더 들었습니다([숫자](docs/rules-comparison.md)).

<!-- md-viz:start:session-lifecycle -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/session-lifecycle-dark.svg">
  <img src="docs/art/session-lifecycle.svg" width="640" alt="agentic-vault 한 세션의 흐름: 시작 주입, 작업과 커밋 게이트, 종료 인계. 세션 시작 시 hooks/session_start.py가 hot.md와 handoff.md를 9,500자 상한 안에서 자동 주입한다. 작업 중 /vault-ingest로 20-knowledge/ 원자 노트와 위키링크를 쓰면 git pre-commit이 프런트매터와 따옴표를 검사해 누락 시 exit 1로 막는다. 종료 시 /vault-session-end가 handoff.md 기준 커밋과 log.md를 갱신해 커밋한다. 볼트 전체는 /vault-lint가 vault_healthcheck.py로 점검하며 치명 0건이면 exit 0으로 끝난다">
</picture>
<!-- md-viz:end:session-lifecycle -->

[빠른 시작](#빠른-시작) · [무엇을 해주는가](#무엇을-해주는가) · [원래 있는 기억과 다른 점](#claude-code에-원래-있는-기억과-무엇이-다른가) · [한계](#한계-정직성) · [설치](#-설치) · [제거하기](#제거하기) · [사용](#사용) · [아키텍처](#아키텍처--엔진과-데이터의-분리) · [계층형 메모리](#계층형-메모리--전부-읽으면-터지고-안-읽으면-기억상실) · [무결성 게이트](#무결성-게이트--fail-closed) · [문서 지도](#문서-지도) · [보안 정책](SECURITY.md) · [릴리스 노트](docs/releases/)

## 빠른 시작

1. **10분 먼저 체험하기 (계정 불필요):** 저장소를 내려받아 아래처럼 실행하면 임시 폴더에 예제 볼트가 생깁니다. Python 3.10 이상이 필요하고, 실행할 때는 네트워크를 쓰지 않습니다. git이 없으면 [릴리스](https://github.com/Technoetic/agentic-vault/releases/latest)의 ZIP을 풀고 그 폴더에서 마지막 줄만 실행합니다. [첫 인계 실습](docs/first-handoff.md)에서 새 터미널로 인계를 읽고 글자 크기를 정한 근거가 어느 노트 몇 번째 줄에 있는지 확인해 보세요.

```sh
git clone https://github.com/Technoetic/agentic-vault
cd agentic-vault
python -B scripts/first_handoff.py
```

2. **사용하는 호스트에 설치하기:** [Claude Code](#방법-2--슬래시-명령-직접-입력) · [Codex](#codex-설치) · [Antigravity CLI](#antigravity-cli-설치) 안내를 따라 플러그인을 설치합니다.
3. **빈 폴더에서 새 볼트 만들기:** 볼트로 쓸 폴더에서 대화를 열고 아래 표의 초기화 명령을 실행합니다(`연구볼트`는 볼트 이름, `서가`는 인계를 주고받을 프로젝트 이름).
4. **작업을 마칠 때 인계 남기기:** 작업 중 `/vault-ingest`·`/vault-day`·`/vault-trace`로 기록하고, 마칠 때 `/vault-session-end`로 다음 대화가 읽을 인계와 작업 로그를 쓰고, git을 켠 볼트면 이 컴퓨터에 커밋합니다.

| 호스트 설치 안내 | 대화창에서 새 볼트 만들기 | 작업을 마칠 때 |
|:---|:---|:---|
| [Claude Code](#방법-2--슬래시-명령-직접-입력) | `/vault-init 연구볼트 서가` | `/vault-session-end` |
| [Codex](#codex-설치) | `$agentic-vault:agentic-vault init 연구볼트 서가` | `$agentic-vault:agentic-vault session-end` |
| [Antigravity](#antigravity-cli-설치) | `/vault-init 연구볼트 서가` | `/vault-session-end` |

프로젝트를 생략하면 기본 설정에서 공통 상태인 `hot`만 복원합니다. Codex에서 자동 복원을 쓰려면 `/hooks`에서 훅을 검토하고 신뢰해야 합니다. [호스트별 차이](#호스트별-동작-비교-claude-code--codex--antigravity)

**핵심 원칙:** 기억의 원천은 모델도, 벡터 DB도 아닌 **사람이 읽을 수 있는 마크다운 파일**입니다. 플러그인을 지워도 볼트는 온전한 옵시디언 볼트로 남습니다([제거하기](#제거하기)).

---

## 무엇을 해주는가

Claude Code는 아래 `/vault-*` 명령을 사용한다. Codex는 `$agentic-vault:agentic-vault session-start`, `$agentic-vault:agentic-vault recall <질의>`처럼 같은 절차를 공유 스킬로 호출한다([Codex 설치·사용법](docs/codex.md)). Antigravity CLI용 스킬 13개는 공용 스킬 하나와 명령 12개로 구성되며, Antigravity CLI(`agy`)·App·IDE에서 `/vault-init`, `/vault-session-start`, `/vault-session-end`처럼 슬래시 명령이나 자연어로 호출한다([Antigravity CLI 안내](docs/antigravity.md)).

기억 단계별 평가는 [단계별 기억 개입 평가](docs/memory-stage-evaluation.md)에, 재개 실험은 [인계 뒤 재개 평가](docs/handoff-resume.md)에, 한국어 검색·응답 관측은 [한국어 순서 질의 검색](docs/ko-order-recall.md)·[한국어 기억 응답 관측](docs/model-korean-memory.md)에, 선택형 출처 바인딩 정의는 [선택형 온톨로지 계약](docs/ontology-contracts.md)에 있다.

### 슬래시 명령 12종

| 입력 | 산출 |
|:---|:---|
| `/vault-init 연구볼트` | 표준 폴더(말단 폴더 19개) + 설정 파일 `vault-config.json` + 시스템 노트(프로젝트 이름을 함께 주면 인계·할 일·결정 노트도) + 에이전트가 지킬 규칙(rules 6종 + `CLAUDE.md` + `AGENTS.md`). git을 켜면 커밋 검사에 필요한 파일 18개(약 0.6MB)도 볼트에 복사하고 첫 커밋을 만든다. git 이름이나 메일이 하나라도 비어 있으면 그 전에 무엇을 넣을지 묻는다 |
| `/vault-session-start` | handoff → hot → index 순서로 직전 상태 복원 + 4항목 브리핑(다시 해 볼 작업이 있으면 한 줄 추가) |
| `/vault-ingest 보고서.md` | 소스 1건 → 원자 노트 분해 + 위키링크 + 기존 노트 갱신 + index 등록 + `[ingest]` 로그 |
| `/vault-process-inbox` | `10-inbox/` 대기열 정제 → 영구 지식 병합 → 원본 `_processed/` 격리 |
| `/vault-day 오늘 미팅 요약…` | `30-journal/YYYY/MM/` 데일리 노트에 위키링크와 함께 기록 |
| `/vault-trace 키워드` | 저널·미팅·지식·결정 노트 횡단 시계열 추적 → 진화·모순·다음 행동 내러티브 |
| `/vault-recall 질의` | 노트 경로와 줄 번호가 붙은 근거를 정해 둔 토큰 안에서 찾는다(읽기 전용). 별칭도 함께 찾고, 대체되거나 철회된 노트에는 표시를 붙인다. 낱말이 겹치는 노트를 찾으므로 뜻만 같은 다른 낱말은 찾지 못한다 |
| `/vault-doctor` | 기억 주입의 설정·파일·예산 상태와 다음 조치를 원문 없이 진단 + 도구 어댑터(Aside·deny zone 가드·교훈 단서)의 설치 상태 + 선택 점검 `--capacity`·`--plugin-scope`·`--host-version` (볼트에서 플러그인 파일을 지워 달라고 할 때 말고는 읽기 전용 · 플러그인 범위·세션 기록 진단은 Claude Code 기준, Antigravity 설치 상태는 `agy plugin list --json`으로 확인) |
| `/vault-harden 작업` | 출처·공유 상태·시간 대장·교훈 델타·정제 품질·토큰 보정 등 보강 도구 한 가지를 명시적으로 실행 ([보강 도구 안내](docs/hardening.md)) |
| `/vault-lint` | fail-closed 무결성 검사 → 치명 즉시 치유, 관리성은 사용자 확인 후 처리 |
| `/vault-session-end` | 인계(handoff)와 **기준 커밋(anchor)**, 로그 한 줄, 이번에 내린 결정을 적고, git을 켠 볼트면 이 컴퓨터에 커밋한다. `hot`은 볼트 전체에 걸리는 것이 바뀌었거나 거기 적힌 내용이 틀리게 됐을 때만 고친다(`handoff_note`를 비워 둔 볼트에서는 매번). 같은 교훈이 3번 되풀이되면 규칙으로 올릴지 제안한다. 드문 경우의 절차는 [세부 절차](docs/session-end-details.md)에서 해당하는 절만 읽는다 |
| `/vault-upgrade` | **기존 볼트**를 현재 엔진으로 — 누락된 lessons 대장(+기각 대장 섹션)·git 훅·anchor 멱등 설치 + **`.claude/rules/` 3층 계약 마이그레이션**(사용자 값 불변, 엔진 소유 rules만 내용을 비교해 교체) |

### 호스트별 동작 비교 (Claude Code · Codex · Antigravity)

같은 볼트(`00-meta/vault-config.json`)와 같은 Python 엔진 스크립트를 쓰지만, **규칙 적재 파일 · 호출 문법 · 훅 이벤트 · 도구 권한**은 호스트마다 다르다.

| 구분 | Claude Code | Codex | Antigravity (`agy` · App · IDE) |
|:---|:---|:---|:---|
| **상주 규칙 파일** | `CLAUDE.md` + `.claude/rules/vault-*.md` | 생성 `AGENTS.md` | 생성 `AGENTS.md` (24,000 B 제한 내, `CLAUDE.md` 미적재) |
| **호출 표기** | `/vault-*` | `$agentic-vault:agentic-vault <작업>` | `/vault-*` (스킬 13개) 또는 자연어 |
| **자동 훅 이벤트** | `SessionStart`(주입·비동기 검사·compact 재주입) · `PreCompact` · `SessionEnd`(뒤 둘은 별도 프로세스가 체크포인트를 씀) | `/hooks` 검토·신뢰 후 `SessionStart` · `PreCompact` · `SessionEnd` | `SessionStart`(동기 `injectSteps` 주입만, compact 재주입·비동기 검사 없음) · `Stop`(`fullyIdle` 체크포인트) |
| **설치 경로** | `/plugin install` (저장소 루트) | `codex plugin add` (저장소 루트) | `agy plugin install .../tree/v0.94.0/antigravity` (`~/.gemini/config/plugins/`, App·IDE와 동기화) |
| **`deny_zones` 도구 차단** | `settings-permissions.json` 병합 | 규칙·엔진 검사 기준 | 자동 이식 안 됨 — 필요 시 `/permissions`에 `read_file` deny 직접 추가 |
| **전용 어댑터·진단** | `deny-guard`·`lesson-cues`·Aside PreToolUse 훅 + `vault-doctor --plugin-scope` | 규칙·엔진 CLI 공통 (PreToolUse 어댑터 미포함) | PreToolUse 어댑터 미포함 · 설치 확인은 `agy plugin list --json` |

### 선택해서 쓰는 도구

필요할 때만 실행하는 도구도 있다. 도구 어댑터를 빼면 기본 세션 동작·설정을 바꾸지 않고 훅도 걸지 않는다. 어댑터는 승인받은 뒤에만 훅과 CLAUDE.md 조항을 넣는다.

<details>
<summary>선택형 도구와 경계 규칙 펼치기</summary>

| 영역 | 하는 일 | 안내 |
|:---|:---|:---|
| 기억 진단 | `/vault-doctor`가 기억 주입의 설정·파일·예산 상태와 다음 조치를 원문 없이 진단한다(읽기 전용) | [공통 엔진 사용법](docs/reliability.md) |
| 교훈 수정안 | 수정안을 기록·검토하고, 대상 파일의 해시를 확인한 뒤에만 적용한다 | [교훈 제안 도구](docs/lesson-proposals.md) |
| 검증 근거·인계 | 검증 전에 산출물 스냅샷을 만들고 검증자 보고·근거 파일의 해시를 연결한다. 다음 세션에 파일이 바뀌었으면 이전 검증에서 가져온 보존 조건을 비운다 | [검증 근거·인계 CLI](docs/evidence.md) |
| 연결 제안 | 관련 노트 후보·원문 해시·검토용 diff를 돌려준다(읽기 전용) | [연결 제안](docs/link-proposals.md) |
| handoff 접기 | 오래된 handoff 절을 보관 노트로 바이트 그대로 옮기고 복원을 확인한다. 기본 문턱과 자동 실행은 없다 | [handoff 접기](docs/handoff-fold.md) |
| 용량 점검 | 노트 크기를 엔진의 읽기 상한과 비교하고 상한에 닿을 날을 추정한다(`vault_doctor.py --capacity`) | [용량](docs/capacity.md) |
| 공유 작업 트리 커밋 | 해시를 선언한 파일만 커밋한다(`vault_commit.py`). 일반 `git commit`은 막지 못한다 | [동시 커밋](docs/concurrent-commits.md) |
| 노트 수명주기 | 철회·대체된 노트를 인용하면 경고하고 의존 노트를 따라가며 감사한다(읽기 전용) | [노트 수명주기](docs/note-lifecycle.md) |
| 지침 점검 | `AGENTS.md`·`CLAUDE.md` 공존, 문맥 비대, 깨진 경로, 낡은 스크립트 참조, 숨은 마크업을 찾는다 | [지침 점검](docs/instruction-hygiene.md) |
| 정책 변화 감사 | 운영자의 `permissions.deny` 규칙 삭제·축소와 위험 설정·`.mcp.json` 변화를 보고한다 | [정책 변화](docs/policy-drift.md) |
| 도구 어댑터 | Aside(AI 브라우저 CLI)·deny zone 가드·교훈 단서 훅. `/vault-init`이 하나씩 따로 묻고 승인받은 뒤에만 설치한다. `/vault-upgrade`는 Aside만 설치를 제안하고, 가드·교훈 단서 훅은 이미 설치된 낡은 스크립트만 승인받아 교체한다. `vault_adapters.py`가 설치 상태를 읽기 전용으로 보고한다 (PreToolUse 훅 3종은 Claude Code 전용, Antigravity 패키지 미포함) | [deny zone 가드](assets/adapters/deny-guard/guide.md) · [교훈 단서](assets/adapters/lesson-cues/guide.md) |

검증 근거를 조회하면 상태가 `current`·`pending`·`stale` 가운데 하나로 나온다. `current`는 파일 연결이 현재라는 뜻이지 주장이 맞다는 보증이 아니다. Codex에서는 `$agentic-vault:agentic-vault evidence handoff ID`로 명시한 기록을 조회한다.

Aside 어댑터는 `aside` CLI가 있을 때만 제안된다. 승인하면 CLAUDE.md 조항과 운영 가이드 노트를 넣고, Windows에서는 새 창을 바로 최소화하고 이전 창에 포커스를 돌려주는 기동 도우미 `aside-up.ps1`을 설치한다. Windows의 Claude Code에서는 aside 명령 앞에서만 실행되는 자동 기동 PreToolUse 훅(`Bash(aside *)`·`PowerShell(aside *)`)을 따로 확인받아 병합한다.

여섯 번째 엔진 규칙 [`vault-browser.md`](assets/templates/rules/vault-browser.md)는 브라우저로 사이트를 조회·조작·렌더링할 때의 경계만 둔다. 아홉 원칙은 도구 단일화·페이지 내용 비신뢰·민감 자료의 스크립트 모드 한정·자격증명·프로필 격리·산출물 위치·완료 이벤트 판정·제약 실측 기록, 그리고 창 기반 앱을 포커스를 뺏지 않게 띄우고 작업 뒤에도 창을 닫지 않는 것이다. 어느 도구를 쓰는지는 볼트의 CLAUDE.md에 남긴다.

선택 설정 `gates`는 행동별 정책을 선언한다. 잘못된 필드·타입과, 앞뒤 공백을 지운 뒤 겹치는 행동 이름을 거부한다. 설정 형식만 검증하며 사용자 확인·기록·행동 금지를 실행할 때 자동으로 집행하지는 않는다.

세션 시작 훅과 검색은 하드링크(한 파일에 이름이 여러 개인 것)로 된 노트를 읽지 않는다. 이는 OS 샌드박스나 OWASP 준수 인증이 아니다.

</details>

### 답은 대화 중인 에이전트가 낸다

볼트에서 쓰는 엔진과 훅은 네트워크에 접속하지 않는다. 볼트 글을 외부 서비스에 보내 판단을 받는 코드도 없다. 질문에는 지금 대화 중인 에이전트가 볼트에서 찾은 근거로 답하고, 근거가 부족하면 보류나 미확인으로 적는다. 다만 에이전트가 읽은 노트는 대화의 일부로 그 에이전트의 모델 회사에 전달된다. 밖으로 나가면 안 되는 자료가 든 폴더는 `deny_zones`와 호스트의 읽기 차단 설정에 넣는다.

---

## Claude Code에 원래 있는 기억과 무엇이 다른가

Claude Code에는 자동 기억이 들어 있다. 표에서 자동 기억 쪽은 [공식 문서](https://code.claude.com/docs/en/memory)를 2026-12-31에 읽고 적었다.

| | Claude Code의 자동 기억 | agentic-vault |
|:---|:---|:---|
| 누가 쓰나 | Claude가 알아서 적는다 | 명령을 받은 에이전트가 적고, 사용자가 옵시디언에서 읽고 고친다 |
| 어디에 있나 | `~/.claude/projects/<project>/memory/`. 저장소마다 따로 있고, 같은 저장소의 작업 트리(worktree)끼리는 함께 쓴다 | 사용자가 고른 볼트 폴더 하나 |
| 시작할 때 무엇을 읽나 | `MEMORY.md`의 앞 200줄 또는 25KB. 다른 파일은 필요할 때 읽는다 | 인계와 `hot` 노트를 정해 둔 크기 안에서 넣는다. 나머지는 `/vault-recall`로 찾는다 |
| 어느 프로그램이 읽나 | 문서에 다른 프로그램이 읽는다는 말은 없다 | Claude Code·Codex·Antigravity가 같은 볼트를 쓴다 |
| 어떻게 켜나 | 로컬 세션에서는 처음부터 켜져 있다. `/memory`에서 끄고 켠다 | 설치한 뒤 `/vault-init`으로 볼트를 만든다 |

agentic-vault는 여기에 정해진 자리에 남는 인계, git 이력, 커밋 전 검사를 더한다. 이 검사는 커밋이 어떤 사실을 바꿨을 때 다른 노트에 옛 값으로 남은 줄과 주제가 가까운 노트도 알려 준다([고칠 곳 알림](docs/stale-lines.md)).

**원래 있는 기억으로 충분한 경우:** 혼자서 Claude Code만 쓰고, 프로젝트가 짧고, 나중에 사람이 읽을 노트가 필요 없다면 이 플러그인은 없어도 된다. `CLAUDE.md`에 규칙 일곱 줄만 적어 둔 경우와 견주었을 때 맞힌 답도 고친 옛 노트도 더 많지 않았고, 비용은 더 들었다. 노트 448개인 볼트에서 Opus는 1.3배, Haiku는 2.4배였다([견준 방법과 숫자](docs/rules-comparison.md)).

**함께 쓸 때:** 사실과 결정은 볼트에 적는다. Claude Code가 스스로 남기는 기억은 켜 두어도 된다. 둘이 다르면 볼트를 따른다.

---

## 아키텍처 — 엔진과 데이터의 분리

<!-- md-viz:start:architecture-layers -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/architecture-layers-dark.svg">
  <img src="docs/art/architecture-layers.svg" width="640" alt="세 호스트가 같은 엔진으로 평문 볼트를 공유한다. 플러그인은 엔진, 볼트는 데이터 · 외부 판단 API 없음. Claude Code, Codex, Antigravity → 계약 · 훅 · Python 3.10+ 엔진: SessionStart, git 훅, 공통 엔진 → 평문 옵시디언 볼트: 00-meta/, 20-knowledge/, 50-projects/ → 선택 연동 도구: MemoryHub, qmd, MCP 서버">
</picture>
<!-- md-viz:end:architecture-layers -->

기계가 검사하는 볼트 정책(deny zone·필수 프런트매터 키·Enum·로그 태그·SSOT 사실)은 `vault-config.json`에 적는다. 노트 작성·교훈 판단·업그레이드 절차는 commands와 rules에 있다. 볼트가 아닌 폴더에서 연 Claude Code·Codex 세션에서는 훅이 Python도 켜지 않고 **아무 말 없이** 끝난다. 볼트 안의 하위 폴더에서 열면 볼트의 맨 위 폴더에서 열라는 한 줄만 대화에 넣는다. 볼트 노트를 다루는 명령과 검사기는 볼트가 아니라고 알리고 끝난다. 예외는 둘이다. `/vault-init`은 그런 곳에 볼트를 만들고, `/vault-upgrade`는 `00-meta/`는 있지만 설정 파일이 없는 볼트에 설정 파일을 만들지 묻는다.

---

## 계층형 메모리 — 전부 읽으면 터지고, 안 읽으면 기억상실

```mermaid
flowchart TB
    L0[".claude/rules/ 6종 + CLAUDE.md<br/>생성 AGENTS.md (Codex · agy)<br/>상주 계약 (3층)"] --> L1["hot.md<br/>핫 캐시 (500 단어 권고)"]
    L1 --> L2["handoff.md<br/>직전 세션 인계"]
    L2 --> L3["볼트 전체<br/>장기 저장소 (index · recall · grep)"]
```

OS 메모리 계층처럼 읽는다: **자주 쓰는 것일수록 위층, 필요한 만큼만, 위층부터.** SessionStart 훅이 hot과 handoff 두 계층을 자동 주입하므로 대부분의 세션은 시작 즉시 직전 상태를 이어받는다.

세션 컨텍스트에는 크기 제한이 필요하다. 그래서 healthcheck 섹션 11이 **토큰 예산**(`hot_max_tokens` / `handoff_max_tokens`)으로 비대화를 감시한다. SessionStart 훅은 주입할 때 각 섹션을 추정 예산 안으로 줄이며, 이 계산에는 헤더·생략 표시가 포함된다. 예산이 0이면 그 섹션을 주입하지 않는다. 바이트 읽기 상한과 볼트 내부 경로 검증도 적용한다.

주입하지 못한 것 가운데 다음 셋은 대화에 알린다.

- **설정 파일이나 철회 목록(`memory_revocation_file`)이 깨졌거나, 넣을 노트의 경로가 안전하지 않을 때** — 노트를 하나도 넣지 않고, 넣지 못했다는 사실과 다음 단계(`/vault-doctor`)를 적은 짧은 알림만 넣는다.
- **노트 파일이 있는데 읽을 수 없을 때**(다른 프로그램이 잡고 있거나 읽을 권한이 없다) — 그 노트의 경로를 알리고 나머지는 그대로 넣는다.
- **설정에 적은 handoff 노트 파일이 없을 때** — 그 경로를 알린다.

그 밖의 이유로 빠진 것은 알리지 않는다. 노트가 비었거나 hot 노트가 없을 때, 절의 머리글도 들어가지 않을 만큼 예산이 작을 때, 철회한 줄이 있는 노트를 그 뒤에 고쳤을 때는 그 부분이 말없이 빠진다. 압축 뒤에는 고정 블록(제약, 막힌 일, 지금 할 일)이 예산에 들어가지 않으면 아무것도 넣지 않는다.

### 예산은 두 겹이다 — 토큰 예산과 글자 상한

토큰 수는 검사기의 **문자 종류별 추정치**로 센다. 실제 모델 토크나이저·청구 토큰과 같지는 않다. 500단어는 작성 권고다.

```math
\text{추정 토큰} = \left\lfloor 1.375 \times \text{한글 글자 수} + 0.3 \times \text{그 밖의 글자 수} \right\rfloor
```

기본 템플릿의 예산은 hot 2,500토큰, handoff 4,000토큰이다. 같은 예산이라도 글자 종류에 따라 담기는 양이 네 배 넘게 차이 난다. 아래 막대는 추정치가 예산을 넘지 않는 최대 글자 수다. 실제 주입에서는 섹션 머리글 줄도 함께 계산되므로 본문에 쓸 수 있는 양은 조금 적다.

<!-- md-viz:start:budget-chars -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/budget-chars-dark.svg">
  <img src="docs/art/budget-chars.svg" width="640" alt="한글 노트는 같은 토큰 예산에 영문의 4분의 1만 들어간다. 추정 토큰 예산별 최대 글자 수 (단위: 자 · 엔진 출력 상한 9,500자). hot (2,500토큰): 한글만 1,818자, 영문·숫자·기호만 8,336자; handoff (4,000토큰): 한글만 2,909자, 영문·숫자·기호만 13,336자">
</picture>
<!-- md-viz:end:budget-chars -->

**토큰 예산은 비용을 아끼려고 두고, 글자 상한은 호스트가 받는 크기 때문에 둔다.** Claude Code는 훅 출력이 10,000자를 넘으면 앞부분만 대화에 보여 주므로 엔진은 9,500자로 묶는다. Antigravity CLI에도 같은 9,500자 묶음을 보내며, 그쪽의 실제 상한은 확인하지 않았다.

합친 글이 9,500자를 넘으면 토큰 예산의 비율로 자리를 나누고, 짧은 노트가 남긴 자리는 다른 노트가 쓴다. 줄이나 단어의 경계에서 자르고 머리글은 남긴다. 잘린 곳에는 노트 경로, 빠진 제목(최대 5개), `/vault-recall` 안내를 적고, 자리가 모자라면 짧은 표시만 남긴다. 대화가 압축된 뒤에 다시 넣을 때는 고정 제약 블록을 먼저 넣고, 그 블록이 쓴 글자와 토큰을 뺀 나머지를 나눈다([나누는 순서](docs/reliability.md)).

인계와 `hot`이 둘 다 길 때, 영문 노트는 글자 상한에 먼저 걸리고 한글 노트는 토큰 예산에 먼저 걸린다. 그래서 한국어 볼트에서는 토큰 예산이 먼저 한계가 된다.

**인계가 낡았는지 살피기:** 인계 맨 위의 기준 커밋(anchor)은 `/vault-session-end`만 고친다. 그래서 git의 최신 커밋이 기준 커밋보다 `anchor_drift_threshold`(기본 3)개 이상 앞서면 **세션이 session-end 없이 닫혔다**는 신호로 본다 — healthcheck 섹션 12가 이 거리를 재서 콘솔 요약에 띄운다. 기준 커밋이 아직 템플릿 값 `(없음)`인 것은 잘못이 아니다. git을 쓰지 않는 볼트는 이 검사를 하지 않고, git 볼트는 이 볼트 폴더를 바꾼 커밋이 그만큼 쌓였을 때만 "session-end 기록 없음"으로 알린다.

### 상주 계약 3층 분리와 교훈 루프

상주 계약(L0)은 **소유권으로 3층 분리**된다:

| 층 | 파일 | 소유 | 업그레이드 |
|:---|:---|:---|:---|
| 엔진 규칙 | `.claude/rules/`의 `vault-*.md` 6종 | 엔진 | `/vault-upgrade`가 내용을 비교해 **통째 교체**(고친 파일은 먼저 묻는다) |
| 볼트 정체성·고유 규칙 | `CLAUDE.md` (스텁 + 사용자 추가분) | 사용자 | 건드리지 않음 |
| 타 에이전트 계약 | `AGENTS.md` | 생성 산출물 | rules에서 재생성 |

엔진 규칙 6종은 architecture·linking·frontmatter·workflow·collab·browser다. Claude Code는 `CLAUDE.md`와 rules를 읽는다. `AGENTS.md`는 Codex와 Antigravity CLI(`agy`·App·IDE)처럼 `CLAUDE.md`를 읽지 않는 에이전트가 읽도록 에이전트 중립 스텁(`AGENTS-vault-stub.md`)과 rules 6종을 합쳐 만드는 산출물이며, Antigravity의 24,000바이트 규칙 상한 안에 들도록 시험으로 지킨다.

`paths` 프런트매터 없는 rules는 세션 시작 시 CLAUDE.md와 **동등 우선순위로 무조건 로드**되고(공식 사양), 서브에이전트에도 동등 상속된다(`claude -p` 비대화형 실행으로 실측 검증). 분할의 목적은 토큰 절약이 아니라 **업그레이드를 병합에서 파일 교체로 바꾸는 것**이다 — 엔진 규칙과 사용자 편집이 한 파일에 섞이는 순간 모든 업그레이드가 diff 병합이 된다.

장기 기억 MCP 서버를 따로 연결해 쓸 수도 있다. 원본은 볼트이고, 회상한 내용이 볼트와 다르면 볼트를 따른다. 무엇이 컴퓨터 밖으로 나가는지는 [장기 기억 MCP 연동](#장기-기억-mcp-연동-선택)에 적었다.

교훈도 파일에 쌓인다. 다른 세션에도 통할 교훈은 `00-meta/lessons.md` 대장에 적고, 같은 교훈이 **3회 반복**되면 `/vault-session-end`가 규칙·새 명령·기존 문서 보강 가운데 하나로 올릴지 제안한다. **자동 승격은 없다 — 제안뿐이고 승인은 사람이 한다.**

승격한 조항은 `검증중` 상태로 관찰 기간(기본 3세션)을 거친 뒤 확정을 제안하고, 역효과가 보이면 되돌리자고 제안한다. 되돌려도 대장 기록은 지우지 않는다. 기각한 초안도 전문을 기각 대장에 남기며, 같은 초안을 다시 내지 않고 기각 사유를 고친 안만 다시 낸다.

<details>
<summary>한 세션의 시퀀스 흐름 보기 (Mermaid)</summary>

```mermaid
sequenceDiagram
    autonumber
    participant User as 사용자
    participant LLM as 호스트 에이전트
    participant Vault as 볼트 (평문 파일)
    participant Hook as SessionStart 훅

    User->>LLM: 세션 시작
    Hook->>Vault: vault-config.json 감지
    Vault-->>LLM: handoff + hot 주입 (직전 세션의 기억)
    User->>LLM: 작업 요청
    LLM->>Vault: 원자 노트 · 위키링크 · index 등록 · 로그
    User->>LLM: /vault-session-end
    LLM->>Vault: 인계 · 로그 · 결정 기록 (다음 세션 인계)
    Note over Vault: 세션은 죽어도 기억은 파일로 남는다
```

</details>

---

## 6개 핵심 철학

**하나의 명제:** 에이전트의 기억은 모델이 아니라 파일에 있어야 하고, 그 파일은 사람이 읽을 수 있어야 한다.

| # | 철학 | 한 줄 |
|:---:|:---|:---|
| 1 | **컨텍스트는 필멸, 평문은 영속** | handoff는 "다음 세션의 나에게 쓰는 편지". 10년 뒤에도 열리는 매체에 기억을 둔다 |
| 2 | **엔진 ≠ 데이터** | 플러그인은 지식을 한 글자도 담지 않는다. 정책은 볼트의 `vault-config.json` 한 파일 |
| 3 | **연결이 복리를 만든다** | 원자 노트 + 밀집 위키링크. **고아 링크는 오류가 아니라 미래 노트의 예약** |
| 4 | **계층으로 읽는다** | hot 500단어(캐시) → handoff(인계) → index(지도) → grep(페이징) |
| 5 | **자율 지침은 부패한다** | 스키마·태그·링크 무결성은 산문 규칙이 아니라 fail-closed 검사기로 강제. 증거는 서술이 아니라 exit code |
| 6 | **볼트가 아니면 침묵** | config 없는 디렉터리에선 주입 훅이 아무것도 하지 않고, 볼트 노트를 다루는 명령과 검사기는 볼트가 아니라는 안내만 한다(`/vault-init`·`/vault-upgrade`는 예외). 설정 키를 비우면 그 기능만 꺼진다(우아한 성능 저하) |

---

## 무엇이 들어 있나

<!-- md-viz:start:repo-kpi -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/repo-kpi-dark.svg">
  <img src="docs/art/repo-kpi.svg" width="640" alt="외부 패키지 0개로 명령 12종과 엔진 스크립트 83개를 구동한다. 태그 v0.94.0 파일 실측 · Python 3.10+ 표준 라이브러리만 사용. 슬래시 명령: 12, Antigravity 스킬 13개; 템플릿 + 규칙: 15+6, .claude/rules/ 설치; 엔진 스크립트: 83, skills/.../scripts/; 시험 모듈: 237, tests/test_*.py; CI 매트릭스: 9, OS 3종 × Python 3종; 외부 패키지: 0, 표준 라이브러리만">
</picture>
<!-- md-viz:end:repo-kpi -->

<details>
<summary>추적 파일 1,255개 영역별 구성 보기 (v0.94.0 기준)</summary>

<!-- md-viz:start:repo-composition -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/repo-composition-dark.svg">
  <img src="docs/art/repo-composition.svg" width="640" alt="추적 파일 1,255개 중 시험과 문서가 64%를 차지한다. v0.94.0 기준 git ls-tree 집계 (단위: 파일). 시험 · tests/: 395개 · 31.5%; 문서 · docs/: 412개 · 32.8%; 패키지 · antigravity/: 210개 · 16.7%; 스킬·엔진 · skills/: 90개 · 7.2%; 저장소 도구 · scripts/: 72개 · 5.7%; 템플릿·훅 · assets/: 35개 · 2.8%; 명령·훅·설정 (기타): 41개 · 3.3%">
</picture>
<!-- md-viz:end:repo-composition -->

</details>

<!-- md-viz:start:repo-tree -->
<details><summary>저장소 2단계 요약 트리 (tree_gen.py 자동 생성)</summary>

```text
agentic-vault-2level/
├── .agents/         ← Codex 로컬 마켓플레이스 설정
│   └── plugins/
├── .claude/         ← 기여자 안내 불러오기 (.claude/CLAUDE.md)
│   └── CLAUDE.md
├── .claude-plugin/  ← Claude Code 플러그인·마켓플레이스 manifest (v0.94.0)
│   ├── icon.png
│   ├── marketplace.json
│   └── plugin.json
├── .codex-plugin/   ← Codex 플러그인 manifest
│   └── plugin.json
├── .github/         ← CI(tests.yml · antigravity-verify.yml) 및 릴리스 워크플로
│   ├── release/
│   └── workflows/
├── antigravity/     ← Antigravity CLI 생성 패키지 (직접 수정 금지)
│   ├── assets/
│   ├── docs/
│   ├── hooks/
│   ├── skills/
│   ├── hooks.json
│   ├── plugin.json
│   └── README.md
├── assets/          ← 노트·시스템 템플릿 15종, 엔진 rules 6종, 선택 어댑터, git 훅
│   ├── adapters/
│   ├── git-hooks/
│   └── templates/
├── ci/              ← CI 테스트 매니페스트·경계 접근 인벤토리·의존성 감사
│   ├── boundary-access.tsv
│   ├── requirements-audit.in
│   ├── requirements-audit.txt
│   └── test-manifest.json
├── commands/        ← Claude Code 슬래시 명령 12종
│   ├── vault-day.md
│   ├── vault-doctor.md
│   ├── vault-harden.md
│   ├── vault-ingest.md
│   ├── vault-init.md
│   ├── vault-lint.md
│   ├── vault-process-inbox.md
│   ├── vault-recall.md
│   ├── vault-session-end.md
│   ├── vault-session-start.md
│   ├── vault-trace.md
│   └── vault-upgrade.md
├── docs/            ← 사용자 안내, 릴리스 노트, 검증 기록, 시각화 자산
│   ├── art/
│   ├── plans/
│   ├── releases/
│   ├── screenshots/
│   ├── security/
│   ├── superpowers/
│   └── verification/
├── hooks/           ← SessionStart 자동 주입 및 체크포인트 훅
│   ├── antigravity_hook.py
│   ├── hooks.json
│   ├── run_python_hook.sh
│   ├── session_checkpoint.py
│   └── session_start.py
├── scripts/         ← 패키지 생성, 문서↔코드 대조, 오프라인 검증 도구
├── skills/          ← 공유 작업 규율(SKILL.md)과 Python 엔진 스크립트 83개
│   └── agentic-vault/
├── tests/           ← 단위·통합·계약 회귀 시험 모듈 237개
│   └── fixtures/
├── .gitattributes
├── .gitignore
├── AGENTS.md        ← 이 저장소 기여자·에이전트 안내
├── LICENSE          ← MIT 라이선스
├── README.en.md     ← 짧은 영어 안내
├── README.md        ← 한국어 기본 README
├── requirements-dev.txt
└── SECURITY.md      ← 지원 버전 및 비공개 취약점 제보 정책
```

</details>
<!-- md-viz:end:repo-tree -->

<details>
<summary>저장소 전체 상세 트리 (명령 12종 · 엔진 스크립트 · 템플릿 15종 · 행동 규칙 6종 · 어댑터)</summary>

```text
agentic-vault/
├── .claude-plugin/                    ← plugin.json · marketplace.json (v0.94.0 · MIT)
├── .codex-plugin/plugin.json          ← Codex 플러그인 manifest · 공통 skills 사용
├── .agents/plugins/marketplace.json   ← Codex용 로컬 marketplace
├── antigravity/                       ← Antigravity CLI용 생성 패키지 (scripts/build_antigravity_package.py가 만든다, 손으로 고치지 않음)
├── AGENTS.md                          ← 이 저장소를 고치는 기여자·에이전트 안내 (볼트에 설치하지 않음)
├── .claude/CLAUDE.md                  ← Claude Code가 위 안내를 불러오는 한 줄 (@../AGENTS.md)
│
├── commands/                          ← 슬래시 명령 12종
│   ├── vault-harden.md                ← 출처·공유 상태·시간 대장·교훈·품질·보정
│   ├── vault-init.md                  ← 볼트 스캐폴딩 (1회)
│   ├── vault-session-start.md         ← 세션 복원 — handoff→hot→index 브리핑
│   ├── vault-session-end.md           ← 세션 마감 — 인계 갱신 + git 커밋
│   ├── vault-day.md                   ← 데일리 저널
│   ├── vault-ingest.md                ← 소스 → 원자 노트 소화 (LLM Wiki 패턴)
│   ├── vault-process-inbox.md         ← 인박스 정제 + _processed 격리
│   ├── vault-lint.md                  ← 무결성 검증 + 자가 치유
│   ├── vault-trace.md                 ← 키워드 시계열 횡단 추적
│   ├── vault-recall.md                ← 출처·예산이 있는 읽기 전용 검색
│   ├── vault-doctor.md                ← 기억 주입 상태의 읽기 전용 진단
│   └── vault-upgrade.md               ← 기존 볼트를 현재 엔진으로 (멱등)
│
├── hooks/
│   ├── antigravity_hook.py            ← Antigravity CLI 모드 공용 도우미 (훅 입력 읽기·볼트 찾기·처리기 하나만 동작)
│   ├── hooks.json                     ← 훅 바인딩 (SessionStart 주입·비동기 검사, compact 재주입, PreCompact·SessionEnd 체크포인트)
│   ├── run_python_hook.sh             ← 볼트인지 먼저 보고, 볼트면 쓸 수 있는 Python을 골라 훅을 실행하는 런처 (PreCompact·SessionEnd는 별도 프로세스에 맡기고 바로 끝남)
│   ├── session_checkpoint.py          ← PreCompact·SessionEnd 때 모델 없이 최소 상태를 기록
│   └── session_start.py               ← handoff·hot 자동 주입
│
├── skills/agentic-vault/
│   ├── SKILL.md                       ← 작업 규율 (중복 grep → 스키마 → 링크 → 기록)
│   ├── references/
│   │   ├── antigravity.md             ← Antigravity CLI 설치 · 스킬 이름 · 자리표시자 · 훅 · 한계
│   │   ├── codex.md                   ← Codex 작업 연결 · 경로 · 권한 · 훅 규약
│   │   ├── linking-rules.md           ← 위키링크 규율 (고아 링크 철학 포함)
│   │   └── memory-tiers.md            ← 계층형 메모리 + SSOT 룩업 설계
│   └── scripts/                       ← 엔진 스크립트 83개 (아래는 주요 스크립트)
│       ├── vault_healthcheck.py       ← fail-closed 무결성 검사기 (섹션 11: 주입 토큰 예산)
│       ├── backup_vault.py            ← 세대별 스냅샷 + SHA-256 검증 + 새 경로 복구
│       ├── vault_recall.py            ← 예산·출처가 있는 어휘 검색
│       ├── vault_retrieval.py         ← 시간·2단계 링크·BM25/RRF·선택형 외부 후보
│       ├── vault_memory.py            ← 출처를 검증한 기억 단위·중복·충돌 (읽기 전용)
│       ├── vault_lesson_metrics.py    ← 적용된 교훈의 성공·재발·역효과 관측
│       ├── vault_links.py             ← 관련 노트 후보·해시·검토용 diff (읽기 전용)
│       ├── secret_filter.py           ← 비밀 필터 단일 출처
│       ├── vault_doctor.py            ← 설정·파일·예산 원인별 진단
│       ├── vault_adapters.py          ← 선택형 도구 어댑터(Aside·deny zone 가드·교훈 단서) 상태 읽기 전용 진단
│       ├── vault_proposals.py         ← 교훈 제안 이력 + 대상 해시 확인 후 적용
│       ├── vault_evidence.py          ← 파일 버전·검증 근거 연결 + 현재 상태에 따른 인계
│       ├── vault_bundle.py            ← 선택한 여러 Markdown의 중단 후 순방향 복구
│       ├── vault_consolidation.py     ← 중복 후보 제안과 표의 수량 대조
│       ├── vault_review_plan.py       ← 재검토 순서와 원자료 확인 시점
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
│   ├── ssot-ledger.md                 ← 선택 시간 대장 v2 (자동 이행 없음)
│   ├── AGENTS-vault-stub.md           ← 공통 rules와 합치는 에이전트 중립 계약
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
├── assets/git-hooks/                  ← git 무결성 게이트 (vault-init이 볼트에 설치)
│   ├── pre-commit                     ← 커밋 시점 fail-closed 검증 (프런트매터·YAML 위키링크)
│   ├── pre-merge-commit               ← git merge가 만드는 커밋도 pre-commit으로 똑같이 검증
│   └── pre-push                       ← 네트워크 원격(https·ssh·git·UNC) push 차단, 절대 경로 로컬 원격은 허용
│
├── scripts/                           ← 저장소 도구 (Antigravity 패키지 생성·문서↔코드 대조·릴리스 재빌드·3-way 오프라인 검증·AST 경계 인벤토리·프로토콜 벡터·태그 호환 게이트·병렬 시험)
├── tests/                             ← 시험 모듈 237개 (CI: OS 3종 × Python 3종)
├── ci/                                ← CI 의존성 감사 요구사항 목록 · 런타임 AST 경계 인벤토리 (`boundary-access.tsv`)
├── .github/workflows/                 ← CI(tests.yml · antigravity-verify.yml)와 릴리스 자동화(release.yml)
├── docs/                              ← 사용자 안내·릴리스 노트·검증 기록 (색인: docs/README.md)
├── SECURITY.md                        ← 지원 버전·비공개 취약점 제보
└── LICENSE                            ← MIT
```

</details>

<details>
<summary>/vault-init이 만드는 볼트 트리 (말단 폴더 19개 · 읽기 금지 구역 4곳 포함)</summary>

```text
my-vault/                  ← /vault-init이 만드는 표준 트리 (말단 폴더 19개)
├── 00-meta/               ← 규칙·스키마·스크립트, index·log·hot 노트
│   ├── schemas/           ← 프런트매터 스키마
│   └── scratch/           ← 임시 작업 구역
│       └── step_archive/  ← 임시 조사 산출물 (지식 노트 금지)
├── 10-inbox/              ← 수집 대기열
│   ├── _processed/        ← 정제한 원본 격리 · 읽기 금지 구역
│   ├── quick/             ← 빠른 캡처
│   ├── voice/             ← 음성 캡처
│   └── web/               ← 웹 캡처
├── 20-knowledge/          ← 영구 지식 (원자 노트 + 위키링크)
│   ├── _archive/          ← 보관 · 읽기 금지 구역
│   ├── concepts/          ← 개념
│   ├── domains/           ← 도메인
│   ├── patterns/          ← 패턴
│   ├── references/        ← 참고 자료
│   ├── sources/           ← 원전·긴 보고서
│   └── tools/             ← 검증된 사용법·운영 가이드
├── 30-journal/            ← 일일 로그 YYYY/MM/YYYY-MM-DD.md
├── 40-people/             ← 인물·조직·미팅 기록
│   ├── individuals/       ← 인물
│   ├── interactions/      ← 미팅 노트
│   └── organizations/     ← 조직
├── 50-projects/           ← 활성 프로젝트 미니볼트
│   └── _completed/        ← 끝난 프로젝트 · 읽기 금지 구역
└── 90-assets/             ← 이미지·PDF·원시 데이터 · 읽기 금지 구역
```

</details>

---

## 🚀 설치

[Claude Code](#방법-1--claude에게-자연어로-부탁-가장-자연스러움) · [Codex](#codex-설치) · [Antigravity CLI](#antigravity-cli-설치) · [요구사항](#요구사항) · [갱신](#claude-code에서-갱신하기) · [제거하기](#제거하기)

현재 버전은 **v0.94.0**이며 **Claude Code · Codex · Antigravity(`agy` · App · IDE)** 3개 호스트를 지원한다(저장소 루트는 Claude Code·Codex 플러그인, `antigravity/` 폴더는 Antigravity용 생성 패키지 — [Antigravity CLI 안내](docs/antigravity.md)). 이 버전에서 바뀐 것은 [이번 변경·검증 범위](docs/releases/v0.94.0.md)에 있다. 플러그인을 설치하거나 갱신해도 볼트 파일은 바뀌지 않으며, 볼트 갱신은 `/vault-upgrade`로 따로 한다.

git 볼트의 healthcheck 스탬프는 `engine=0.94.0`이다. 선택형 deny zone 가드(`deny-guard.py`·`ps-parse.ps1`)는 이번 버전에서 바뀌지 않아 스탬프가 `engine=0.67.0` 그대로다. 규칙 6종과 Aside 도우미 `aside-up.ps1`도 파일마다 따로 스탬프를 가진다. `/vault-upgrade`는 스탬프 번호만 보지 않고 내용을 비교한다. 이전 버전이 넣은 뒤 고치지 않은 파일은 새 파일로 바꾸고, 스탬프의 버전 글자만 다른 파일은 묻지 않고 그대로 둔다. 직접 고친 파일은 허락 없이 덮어쓰지 않는다.

GitHub에서 받는 아래 설치 명령은 모두 v0.94.0을 지정한다. Claude Code에서 `#v0.94.0`을 떼고 등록하면 저장소의 기본 브랜치를 쓴다. 폴더 경로로 설치하면(방법 3, Antigravity 로컬 설치) 그 폴더에 든 버전이 설치된다. 파일로 받아 두려면 [v0.94.0 릴리스 ZIP](https://github.com/Technoetic/agentic-vault/releases/tag/v0.94.0)을 풀어 방법 3으로 설치한다.

[v0.94.0 검증 기록](docs/verification/v0.94.0.md)에서 검증 범위와 게시 조건을 확인할 수 있다. 최종 CI와 자산 확인 결과는 게시 전 릴리스 자산 `verification.json`에 남는다. 릴리스 파일은 GitHub Actions가 병합된 커밋으로 만들고, 독립 검토 통과 기록이 없으면 게시하지 않는다([릴리스하기](docs/releasing.md)). 함께 볼 문서는 [보안 정책·제보 경로](SECURITY.md), [공통 엔진 사용법](docs/reliability.md), [문서 색인](docs/README.md), [릴리스 노트 전체](docs/releases/)다.

경고를 `fatal`로 승격해 쓰는 볼트는 플러그인을 갱신하거나 되돌리기 전에 위 ‘이번 변경·검증 범위’ 노트의 하위호환·업그레이드 절을 먼저 본다. 경고 승격 인증서가 묶는 파일이 바뀐 버전을 건널 때는 승격 단계를 `warning`으로 되돌리고, 볼트를 검사하는 엔진 사본(Claude Code·Codex·Antigravity CLI 설치본과 git 볼트의 `00-meta/scripts/`)을 모두 같은 버전으로 바꾼 뒤, 바꾼 설치본에서 `vault_warning_policy.py --certificate`로 인증서를 다시 만들어 승격한다. 인증서는 설치본의 실제 바이트를 묶으므로, 같은 버전이라도 줄바꿈 등이 다른 사본에서는 맞지 않을 수 있다. `/vault-upgrade`는 인증서를 다시 만들지 않는다.

### 방법 1 — Claude에게 자연어로 부탁 (가장 자연스러움)

Claude Code 대화창에 “agentic-vault 플러그인을 깔아줘. Technoetic/agentic-vault 레포에 있어.”라고 부탁한다. 모델이 답하므로 매번 같지는 않다. 알려 주거나 실행하려는 명령이 `#v0.94.0`까지 방법 2와 같은지 먼저 확인한다.

### 방법 2 — 슬래시 명령 직접 입력

```text
/plugin marketplace add Technoetic/agentic-vault#v0.94.0
/plugin install agentic-vault@agentic-vault
```

`/plugin` 명령은 대화 입력란에 **사용자가 직접 입력**한다. 터미널에서는 `claude plugin marketplace add Technoetic/agentic-vault#v0.94.0`과 `claude plugin install agentic-vault@agentic-vault`가 같은 일을 한다. 설치한 뒤 Claude Code를 다시 시작해야 훅과 명령이 켜지고, 그때부터 새로 여는 대화에 인계가 들어간다.

### 방법 3 — 로컬 클론 (개발 / 커스터마이즈)

저장소를 clone하거나 Release ZIP을 풀고, 아래 경로를 **이 README가 있는 실제 디렉터리**로 바꿔 지정한다.

```text
/plugin marketplace add C:/path/to/agentic-vault
/plugin install agentic-vault@agentic-vault
```

Release ZIP은 풀기 전에 같은 릴리스의 `SHA256SUMS`로 대조할 수 있고, `gh release verify-asset`으로 GitHub가 게시한 파일과 같은지도 확인할 수 있다(선택 사항, [릴리스 무결성 확인](docs/release-integrity.md)). 태그가 있는 저장소 사본에서 `release_rebuild.py check`로 태그에서 다시 만들어 대조할 수도 있다(선택 사항, [재빌드 명세](docs/release-integrity.md#zip-재현과-재빌드-명세)).

### Claude Code에서 갱신하기

직접 등록한 저장소의 플러그인은 처음 설정으로는 저절로 갱신되지 않는다.

- **`#v0.94.0`처럼 번호를 붙여 등록했다면** 그 버전에 머문다. `claude plugin marketplace remove agentic-vault`로 등록을 지우고 새 번호로 방법 2의 두 명령을 다시 실행한다.
- **번호 없이 등록했다면** `/plugin marketplace update agentic-vault`를 입력한 뒤 `/plugin` 창에서 갱신한다. 터미널에서는 그다음에 `claude plugin update agentic-vault@agentic-vault`를 실행해도 된다.

플러그인을 갱신한 뒤에는 볼트마다 `/vault-upgrade`를 실행한다.

### Codex 설치

터미널에서 공개 저장소를 등록하고 플러그인을 설치한다:

```text
codex plugin marketplace add Technoetic/agentic-vault --ref v0.94.0
codex plugin add agentic-vault@agentic-vault-local
```

Windows PowerShell에서 `codex.ps1` 실행 정책 오류가 나면 위 두 명령의 `codex`를 `codex.cmd`로 바꾼다. 볼트 디렉터리에서 새 Codex 세션을 열고 `$agentic-vault:agentic-vault session-start`로 시작한다. 자동 세션 훅은 `/hooks`에서 정의를 검토하고 신뢰해야 실행된다. [로컬 설치·기존 볼트 전환·명령 대응·검증 방법](docs/codex.md)을 참고한다.

같은 이름의 로컬 소스나 이전 태그가 이미 등록돼 있으면 먼저 등록 소스를 교체한다. [기존 설치 갱신 절차](docs/codex.md#설치)에 `remove` → 새 태그 등록 → 플러그인 설치 순서를 설명한다.

### Antigravity CLI 설치

지원 표면: CLI · App · IDE ([안내](docs/antigravity.md)) · 훅: `SessionStart` · `Stop` ([훅 동작](docs/antigravity.md#훅-동작))

터미널에서 이 릴리스 태그의 패키지 폴더를 설치한다:

```sh
agy plugin install https://github.com/Technoetic/agentic-vault/tree/v0.94.0/antigravity
```

- **로컬 설치:** Release ZIP을 풀었거나 저장소를 clone했다면 그 안의 `antigravity` 폴더 경로(`agy plugin install "C:/path/to/agentic-vault/antigravity"`)를 넘겨도 된다. 저장소 루트 주소로 설치하면 agy가 Claude Code 플러그인 구조를 자동 변환해 설치하지만, 그 설치로는 인계가 주입되지 않는 것으로 보여 쓰지 않는다.
- **설치 확인·갱신:** 설치 뒤 `agy plugin list --json`에서 `agentic-vault`의 `source: "antigravity"`, `version: "0.94.0"`, 훅 묶음 `agentic-vault`, 스킬 13개가 보이는지 확인한다. 새 버전으로 갱신할 때는 주소의 태그만 바꿔 같은 설치 명령을 다시 실행한다(`~/.gemini/config/plugins/agentic-vault`는 읽기 전용 사본이며, 같은 경로를 쓰는 **Antigravity App·IDE와도 자동 동기화**된다. Windows에서 Antigravity·`agy` 프로세스가 열려 있으면 폴더 잠금으로 `Access is denied`가 날 수 있으므로 닫은 뒤 갱신한다).
- **권한·상세 안내:** 볼트의 `settings-permissions.json`은 자동 이식되지 않으므로 민감 폴더(`.env`·`.obsidian/`)는 `/permissions`에서 `read_file` deny로 직접 막는다. 일반 사용자는 별도 API 키 없이 기존 Google 로그인 그대로 사용하면 되며, 훅 동작·직접 확인 절차·검증 상세는 [Antigravity CLI 안내](docs/antigravity.md)에 있다.

<details>
<summary>Antigravity 생성 패키지 구성 (antigravity/ · 210파일, 태그 v0.94.0 기준)</summary>

<!-- md-viz:start:antigravity-package -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/antigravity-package-dark.svg">
  <img src="docs/art/antigravity-package.svg" width="640" alt="Antigravity 생성 패키지 210파일은 스크립트와 문서가 70%다. v0.94.0 기준 antigravity/ 구성 (단위: 파일). scripts/ (엔진): 85개; docs/ (연결 문서): 63개; assets/ (템플릿·훅): 35개; SKILL.md (스킬): 13개; references/ (참조): 7개; hooks/ (훅): 4개; 루트 (manifest 등): 3개">
</picture>
<!-- md-viz:end:antigravity-package -->

</details>

### 요구사항

Python 3.10+ (표준 라이브러리만 사용 — pip 설치 0개). Windows에서 이 플러그인의 훅은 `sh`(Git Bash)로 실행되므로 Git Bash가 필요하다. Antigravity CLI 패키지의 훅은 `sh`·`py -3`·`python` 가운데 있는 실행기로 돈다([훅 동작](docs/antigravity.md#훅-동작)). 옵시디언은 선택이지만 강력 추천 — 그래프 뷰가 지식 네트워크를 보여준다.

**Claude Code는 2.1.295 이상을 권장한다.** 그 이전 버전은 세션을 이어서 열 때마다 이 플러그인의 비동기 건강 검사 결과를 대화에 다시 붙일 수 있다(공식 변경 기록의 내용이며 이 저장소에서는 재현하지 않았다). 낮은 버전에서도 설치와 훅은 막지 않는다. 설치된 버전은 `vault_doctor.py --host-version`으로 확인한다. 근거와 아직 실행하지 않은 실측 절차는 [호스트 버전 안내](docs/reliability.md#호스트-버전과-sessionstart-실측)에 있다.

---

## 제거하기

볼트에 복사된 파일을 먼저 지우고 플러그인을 나중에 지운다. 볼트를 정리하는 명령이 플러그인 안에 있기 때문이다.

**1. 볼트에서 지우기.** 이 저장소 폴더나 설치된 플러그인 폴더에서 아래 명령을 실행한다. `PATH`는 볼트 경로로 바꾼다. 이 명령은 지울 파일과 남길 파일을 보여 주기만 한다. 목록이 맞으면 끝에 `--apply`를 붙여 다시 실행한다. 폴더를 찾기 어려우면 볼트에서 `/vault-doctor 이 볼트에서 플러그인 파일을 지워 줘`라고 부탁해도 같은 목록을 먼저 보여 준다.

```text
python skills/agentic-vault/scripts/vault_install_state.py uninstall --vault "PATH" --format text
```

| 지우는 것 | 남기는 것 |
|:---|:---|
| `00-meta/scripts/`의 검사기·git 훅·선택형 어댑터 | 노트와 git 기록 |
| `.claude/rules/vault-*.md`와 자동으로 만든 `AGENTS.md` | `00-meta/`의 설정·인계·로그·교훈 대장과 `00-meta/.agentic-vault/`의 기록 |
| 설치 기록 파일(기록한 뒤 고친 파일이나 지우지 못한 파일이 남으면 함께 남고, 출력이 알려 준다)과 파일을 지워서 비게 된 폴더 | `CLAUDE.md`·`.gitignore`·`.claude/settings.json`·`.claude/settings.local.json` |
| 이 저장소의 git 설정 `core.hooksPath`(값이 `/vault-init`이 적은 그대로이고, `git worktree`로 연결된 다른 폴더가 함께 쓰지 않을 때만. 남길 때는 이유를 알려 준다. 값이 이 볼트의 훅 폴더나 이전 버전이 적던 없는 폴더를 가리키면 지우는 명령도 알려 준다) | 직접 고친 파일. 그 파일도 지우려면 파일마다 `--remove-changed <경로>`를 붙인다 |

`.claude/settings*.json`의 훅에 이름이 나오는 스크립트는 지우지 않고 알려 준다. 그 훅을 먼저 지우고 다시 실행한다. 링크나 정션인 폴더는 열지 않고 폴더 이름만 알려 준다. 볼트의 `.mcp.json`에 이름이 나오는 스크립트는 알려 주지만 남기지는 않는다. 예약 작업, 다른 스크립트, 볼트 밖의 설정이 부르는지는 알 수 없으므로 직접 확인한다. git 설정을 남기면 이유를, 지우지 못한 파일이 있으면 이유와 다음에 할 일을 출력한다. 지운 뒤에는 커밋할 때 노트를 검사하지 않고 원격 push도 막지 않는다. `CLAUDE.md`에서는 `agentic-vault:begin`부터 `agentic-vault:end`까지를 직접 지운다. Aside를 켰다면 `agentic-vault:adapter aside begin`부터 `end`까지도 지운다. git 볼트라면 지운 내용을 커밋한다.

**2. 호스트에서 지우기.** 볼트를 정리하지 않고 플러그인만 지우면 볼트에 복사된 커밋 검사와 push 차단은 계속 동작한다.

- **Codex:** `codex plugin marketplace remove agentic-vault-local`로 등록을 지운다. 설치된 사본도 함께 지워지는지는 이 저장소에서 확인하지 않았으므로, `codex plugin list`에 남아 있는지 본다([Codex 안내](docs/codex.md#설치)).
- **Claude Code:** 터미널에서 `claude plugin uninstall agentic-vault@agentic-vault`로 플러그인을 지우고 `claude plugin marketplace remove agentic-vault`로 등록을 지운다.
- **Antigravity CLI:** 이 저장소에서 확인한 제거 명령이 아직 없다. Antigravity의 플러그인 안내를 따른다. 설치 폴더는 `~/.gemini/config/plugins/agentic-vault`다.

---

## 사용

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/screenshots/readme/session-cycle.png">
  <img src="docs/screenshots/readme/session-cycle.gif" width="100%" alt="세션 사이클 타임라인: 트랙 네 줄과 8칸. 주입은 첫 칸, 검사는 첫 칸과 마지막 칸, 작업은 둘째부터 여섯째 칸, 마감은 마지막 두 칸에 있다.">
</picture>

| 트랙 | 색 | 언제 켜지나 |
|:---|:---:|:---|
| 주입 | 청록 | 세션 시작 — SessionStart 훅이 handoff·hot을 넣는다 |
| 검사 | 분홍 | 세션 시작의 비동기 full 검사, 커밋할 때의 pre-commit staged 검사 |
| 작업 | 연두 | `/vault-ingest`·`/vault-day`·`/vault-trace`로 노트를 쓰는 동안 |
| 마감 | 주황 | `/vault-session-end`가 인계와 로그를 쓰고 커밋한다 |

**체크포인트 안내:** Claude Code·Codex에서는 <kbd>Ctrl</kbd>+<kbd>C</kbd>를 두 번 눌러 세션을 그냥 닫아도 `SessionEnd` 훅이 모델 없이 최소 체크포인트(hot·handoff·log·tasks 노트의 해시와 시각)를 남기려 한다. 대화가 압축될 때도 남긴다. 호스트는 세션을 닫을 때 훅을 잠깐만 기다린다(Claude Code는 1.5초). 그래서 훅은 기록을 별도 프로세스에 맡기고 바로 끝난다. 셸을 켜는 데만 그보다 오래 걸리거나 기록이 끝나기 전에 컴퓨터가 꺼지면 그 세션의 체크포인트는 남지 않고, 그 사실을 따로 알리지도 않는다.

Antigravity(`agy`, 종료 <kbd>Ctrl</kbd>+<kbd>D</kbd>×2 또는 `/exit`)는 `SessionEnd`·`PreCompact`가 없는 대신 턴이 완전히 멈출 때(`fullyIdle`) `Stop` 훅이 체크포인트를 남긴다. 압축 뒤 다시 넣는 일은 없으므로 필요하면 `/vault-session-start`로 복원한다. 어느 호스트든 다음 세션이 읽을 인계는 `/vault-session-end`만 쓴다.

<details>
<summary>Antigravity (agy) 2-훅 세션 사이클 타임라인 — Claude Code와의 차이</summary>

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/screenshots/readme/agy-session-cycle.png">
  <img src="docs/screenshots/readme/agy-session-cycle.gif" width="100%" alt="Antigravity 2-훅 세션 사이클 타임라인: 트랙 네 줄과 8칸. 1칸 SessionStart 동기 주입, 2~6칸 스킬 13종과 AGENTS.md 작업, 6~7칸 /vault-session-end와 pre-commit, 3·5·8칸 턴 종료 Stop(fullyIdle) 체크포인트.">
</picture>

| 트랙 | 색 | Antigravity (`agy` · App · IDE) 동작 시점 |
|:---|:---:|:---|
| `SessionStart` | 청록 | 세션 시작 1회 — `injectSteps`로 handoff·hot 동기 주입 (비동기 healthcheck·compact 재주입 없음) |
| 스킬 13종 | 연두 | 생성 `AGENTS.md` 규칙 아래 `/vault-ingest`·`/vault-day`·`/vault-trace`·`/vault-lint` 실행 |
| 마감·게이트 | 주황 | `/vault-session-end`가 인계와 로그를 쓴 뒤 `git pre-commit` staged 게이트 통과 |
| `Stop` 체크포인트 | 분홍 | 에이전트 턴 완전 종료(`fullyIdle=true`) 시 모델 없이 최소 메타 체크포인트 기록 |

</details>

### 볼트 만들기 (1회)

```sh
cd my-vault            # 볼트로 쓸 디렉터리 (기존 옵시디언 볼트도 가능)
claude                 # 또는 agy (Antigravity CLI)
/vault-init 연구볼트
```

명령은 프로젝트 이름, git을 켤지, 백업 폴더를 둘지, 읽기 차단과 선택형 도구를 넣을지를 하나씩 묻고 승인한 것만 켠다. 폴더·노트·규칙 말고도 설치 기록 `00-meta/.vault-install-state.json`을 쓴다. git을 켜면 `.gitignore`와 git 설정 `core.hooksPath`도 쓴다(볼트가 더 큰 저장소의 하위 폴더면 그 저장소의 설정이다). 읽기 차단은 `.claude/settings.json`에, 선택형 도구의 훅은 `.claude/settings.local.json`에 넣는다. 볼트 밖에 남는 것은 호스트의 플러그인 폴더에 든 플러그인, 사용자가 정한 백업·출력 폴더, 운영체제 임시 폴더의 빈 표시 파일이다. 표시 파일은 Antigravity 훅과 선택형 교훈 단서 훅이 같은 일을 두 번 하지 않으려고 만든다.

### 매 세션 사이클

```text
/vault-session-start   # 직전 상태 복원 (훅이 이미 주입했으면 브리핑만)
... 작업 ...            # /vault-ingest · /vault-day · /vault-trace
/vault-session-end     # 다음 세션 준비 — 인계·로그 쓰기 + git 커밋
```

### 관련 노트 연결과 경험 평가

관련 노트를 연결할 때는 [읽기 전용 연결 제안](docs/link-proposals.md) 도우미로 후보·원문 해시·검토용 diff를 확인할 수 있다. 기본 검색을 기준으로 한 평가에는 별도의 [경험 평가 자료(fixture)](tests/fixtures/recall_experience/README.md)가 있으며, 정답 없음·변경된 사실·오염된 근거의 노출을 구분해 기록한다. 합성 평가 결과와 실제 볼트의 답변 품질·공격 성공률은 별도로 평가한다.

추가 [기억 패턴 구현](docs/memory-patterns.md)은 시간 유효성·과거 조회, 최대 2단계 위키링크 검색, BM25/RRF와 선택형 qmd 입력, 출처가 붙은 기억 단위와 중복/충돌 표시, 교훈의 적용 가능성·성공·재발·역효과 관측을 제공한다. 무기억/기존/개선 조건을 같은 예산으로 비교하고 연속 세션의 실제 상태 전제·사후 조건·출처 철회도 평가한다. 기본 검색과 승인 절차 위에서 동작하며, 핵심 모듈은 표준 라이브러리만 요구한다.

### 장기 기억 MCP 연동 (선택)

장기 기억 MCP 서버(예: [memoryhub.ai](https://memoryhub.ai))는 보통 이 컴퓨터 밖에 있는 서비스다. 사용자가 직접 연결했을 때만 두 명령이 쓰고, 연결하지 않았으면 이 단계를 건너뛴다.

- **`/vault-session-start`** — 시작할 때 서버에 한 번 물어 지난 기억을 받아 온다. 그 내용이 볼트와 다르면 볼트를 따른다.
- **`/vault-session-end`** — 저장할 문장 전부와 서버 이름을 먼저 보여 주고, 사용자가 예라고 답한 문장만 보낸다. 답이 없으면 저장하지 않는다. 보내는 것은 다음 세션에도 통할 결정·교훈·막힌 문제이고, 비밀값·개인정보·기밀로 표시한 노트의 글은 보내지 않게 되어 있다.

이 문장들은 비밀 필터를 거치지 않으므로 허락하기 전에 직접 읽는다. 서비스가 MCP 서버를 제공하지 않으면 stdio 브리지를 따로 만들어 연결해야 한다. 같은 사실을 볼트와 MCP 양쪽에 중복 저장하지 않는다.

### 볼트 정책 선언 — vault-config.json

**백업 전에 범위를 확인하려면** 저장소 루트에서 아래 명령의 `PATH`를 볼트 경로로 바꿔 실행한다. 스냅샷을 만들기 전에 포함·제외할 파일 수, 읽기 금지 구역에서 복사할 파일 수와 Git 이력 포함 여부를 확인할 수 있다([백업과 복구 안내](docs/reliability.md#세대별-백업)).

```sh
python skills/agentic-vault/scripts/backup_vault.py --vault "PATH" --preview
```

<details>
<summary>📋 기본 템플릿 설정 키 24개 전체 — 클릭하여 펼치기</summary>

| 키 | 설명 |
|:---|:---|
| `vault_name` | 볼트 표시 이름 |
| `language` | 볼트 주 언어(`ko`, `en` 등). `/vault-day`가 섹션 제목을 쓸 때 본다. 다른 노트를 영어로 쓰게 하려면 `CLAUDE.md`의 플러그인 블록 밖에 그렇게 적는다 |
| `deny_zones` | 노트 검색과 세션 주입 등에서 읽기를 막는 경로 목록. 대소문자·NFC/NFD 표기 차이는 무시한다. 백업은 별도의 `exclude_dirs`를 사용하므로 금지 구역의 파일도 스냅샷에 들어갈 수 있다. |
| `exclude_dirs` | 스캔 제외 디렉터리 (node_modules, .git 등 — 금지 구역은 아님) |
| `frontmatter_roots` | 프런트매터 스키마 검사를 적용할 루트 경로 목록 |
| `frontmatter_exempt_paths` | 위 루트 안에서도 프런트매터 스키마 검사를 면제할 경로 목록 |
| `required_keys` | 설정된 프런트매터 루트 안 노트의 필수 키 목록 |
| `enums` | 설정된 프런트매터 루트 안 `type`·`status`·`ai_priority`의 허용 값 — 임의 값 발명 차단 |
| `frontmatter_max_lines` | 프런트매터 최대 줄 수 예산 — 기본 16줄 |
| `index_note` | 볼트 전체 지도 노트 경로 (노트 목록의 단일 원천) |
| `log_note` | 작업 로그 노트 경로 (최상단 append, 1줄/작업) |
| `log_tags` | 로그 연산 태그 허용 목록 — 로그를 grep 가능한 데이터로 |
| `log_tag_epoch` | 로그 태그 강제 시작일 — 이후 항목만 검사 (과거 소급 금지) |
| `hot_note` | 핫 컨텍스트 노트 경로 (500단어 현재 상태 스냅샷) — 비우거나 확장자가 `.md`(대소문자 무관)인 노트여야 한다. 다른 값은 설정 오류라 세션 주입·진단·회상·커밋 게이트가 멈춘다 |
| `handoff_note` | 세션 인계 노트 경로 — **빈 문자열이면 인계 기능 생략**. 값이 있으면 확장자가 `.md`(대소문자 무관)인 노트여야 하며, 다른 값은 설정 오류라 세션 주입·진단·회상·커밋 게이트가 멈춘다 |
| `ssot_note` | 핵심 사실 SSOT 노트 경로 — **빈 문자열이면 SSOT 기능 생략** |
| `ssot_facts` | `[{"label", "pattern"}]` — 볼트 전체에서 매치 값 2종 이상이면 모순 보고 |
| `health_report` | 헬스체크 리포트 출력 경로 |
| `backup_target` | [독립 스냅샷](docs/reliability.md#세대별-백업) 대상 경로. **빈 문자열이면 기본 대상 생략**. 백업에는 기본적으로 `90-assets/`와 `.obsidian/`도 포함되며 Git 이력은 별도 번들로 보관한다. 기존 사본은 자동 삭제하지 않는다. |
| `rules_dir` | 엔진 소유 행동 계약 rules 디렉터리 |
| `rules_max_lines` | rules 파일별 권장 최대 줄 수 — 기본 120줄 |
| `hot_max_tokens` | hot 노트의 세션 주입 토큰 예산 — 기본 템플릿 2,500(키가 없으면 2,000) |
| `handoff_max_tokens` | handoff 노트의 세션 주입 토큰 예산 — 기본 4,000 |
| `gates` | **행동별 정책 선언** — 확인·기록·반복·수습·금지 요건의 설정 형식 검증. 엔진 기본값은 `{}`이고 기본 템플릿에는 예시 8개가 있다. 실행 시 행동 차단은 미연동 |

`gates`는 현재 설정 스키마와 템플릿 예시를 제공한다. `confirm`·`log`·`repeat`·`probation_days`·`deny` 값으로 사용자 확인, 기록, 반복 횟수, 관찰 기간, 행동 금지를 자동 집행하지 않는다. pre-push 훅의 네트워크 원격 차단은 이 설정과 따로 동작한다. 행동 이름은 사용자 정의 문자열이며 앞뒤 공백을 제거한 뒤 이름이 겹치면 설정 오류로 거부한다.

`required_keys`와 `enums`는 설정된 `frontmatter_roots` 내부 노트에만 적용된다. `frontmatter_exempt_paths`는 그 안의 원시 캡처·도구 파일 등을 면제한다. `frontmatter_roots` 키가 없는 레거시 config의 full 모드는 모든 활성 노트에 적용된다. staged 차단 모드는 키가 없을 때 표준 5개 루트(`00-meta`·`20-knowledge`·`30-journal`·`40-people`·`50-projects`)를 사용한다.

#### 선택 확장(기본 템플릿 미포함)

아래 키는 엔진이 지원하지만 새 볼트의 기본 `vault-config.json`에는 넣지 않는다. 필요할 때 명시적으로 추가한다.

| 키 | 설명 |
|:---|:---|
| `stale_days` | 노화 문서 검사 임계 일수 — 미설정/0이면 생략 |
| `index_scopes` | 인덱스 미등록 검사 대상 최상위 폴더 — 미설정 시 기본 스코프 |
| `anchor_drift_threshold` | handoff 기준 커밋과 HEAD 간 세션 종료 누락 의심 임계 — 미설정 시 기본 3커밋 |
| `sync_conflict_check` | `true`면 Syncthing 충돌 사본·임시 파일과 Obsidian Sync 충돌 파일 이름을 §15 경고로 보고 — 미설정 시 꺼짐. 근거와 범위는 [hardening.md](docs/hardening.md#동기화-충돌-사본과-checkpoint-이후-변경-경고-선택) |
| `sync_conflict_patterns` | 위 검사에 더할 파일 이름 glob 목록(최대 32개) — 공식 이름 규칙을 확인하지 못한 Dropbox·OneDrive 등은 여기에 직접 적음 |
| `checkpoint_drift_check` | `true`면 마지막으로 남은 PreCompact·SessionEnd checkpoint 이후 바뀌거나 없어진 hot·handoff·log·tasks 노트를 §15 경고로 보고 — 미설정 시 꺼짐. 직전 세션의 checkpoint가 남지 않았으면 더 오래된 것과 비교한다 |
| `constraints_note` | 압축 세션 시작의 고정 블록에 넣을 제약 노트 경로. 맨 위 `- ` 항목을 최대 8개 `Constraint:` 줄로 낸다. **handoff 절이 선택될 때만 읽으며** `handoff_note` 설정이 비었거나, 그 노트가 없거나 비었거나, `handoff_max_tokens`가 0이면 진단 없이 무시한다. handoff 노트가 있는데 읽을 수 없을 때는 무시하지 않고 읽는다. 항목마다 적용 범위와 이유를 함께 적고(주입은 항목당 앞 120자), 이유가 사라진 항목은 지운다 — [hardening.md](docs/hardening.md#compact-constraints-note-constraints_note) |
| `tasks_note` | 작업 노트 경로. 압축 세션 시작의 고정 블록(`Blocked:`·`Now:` 줄), checkpoint, `--capacity`가 읽는다. 없으면 고정 블록은 handoff 옆의 `… tasks.md`를 쓰고, handoff가 없으면 진단 없이 무시한다 |
| `recall` | 검색 읽기 설정 객체. `max_total_read_bytes`(512 KiB~1 GiB, 없으면 `/vault-recall`의 기본 검색 `auto`는 256 MiB, 다른 검색 방식은 16 MiB. `auto`는 256 MiB보다 클 때만 이 값을 쓴다)와 `priority_paths`(볼트 상대 파일·폴더 최대 32개, 읽는 순서와 최종 점수 동점에만 작동). 알 수 없는 키나 잘못된 값은 `invalid_config`로 검색을 멈춘다 — [recall-scope.md](docs/recall-scope.md) |
| `staged_growth_check` | `off`·`warn`·`block` — `vault_healthcheck.py --staged`가 예산 있는 hot·handoff의 증가를 `HEAD`와 비교. 미설정 시 꺼짐 — [capacity.md](docs/capacity.md) |
| `staged_growth_max_tokens` | 위 검사의 한 커밋 증가 상한(0 이상 정수). 없거나 0이면 증가 상한 없음 |
| `skip_stale_lines` | `true`면 커밋할 때 옛 사실이 남았을 수 있는 줄과 노트를 찾지 않는다. 없으면 찾는다 — [stale-lines.md](docs/stale-lines.md) |
| `handoff_fold` | `vault_handoff_fold.py` 선택 설정 객체. `unresolved_prefixes`(기본 `unresolved:`)와 `protect_titles`(기본 없음) — [handoff-fold.md](docs/handoff-fold.md) |

위 두 표의 키와 `fm_exempt_zones`·`warning_policy`·`memory_revocation_file`·`privileged_notes`·`lint_max_warnings`·`promotion_review_sessions`·`checked_at_stale_days`·`checked_at_annual_rollover`·`exclude_retired_from_active_checks` 밖의 최상위 키는 적용되지 않는다. full 헬스체크는 그런 키 이름을 리포트 §0(설정 경고)에, `/vault-doctor`는 `config_warnings`에 가장 가까운 알려진 키와 함께 적고(값은 적지 않는다), 헬스체크 콘솔 요약 줄에는 그 건수를 붙인다. 종료 코드는 바뀌지 않는다. `deny_zone`을 `deny_zones`로 고칠 때는 `deny_zones`가 기본 금지 구역 5개를 대체하므로 그 5개도 함께 적는다.

</details>

**최소 구성 팁:** `handoff_note`·`ssot_note`·`backup_target`을 비워두면 해당 기능만 조용히 꺼진다. 최소 구성으로 시작해 필요할 때 켜면 된다.

---

## 무결성 게이트 — fail-closed

`/vault-lint`와 SessionStart 훅([`hooks/hooks.json`](hooks/hooks.json))이 실행하는 [`vault_healthcheck.py`](skills/agentic-vault/scripts/vault_healthcheck.py)의 기본 **full 리포트 모드**는 신호를 무의미하게 만드는 "매번 실패"를 배제한다 — **치명만 exit 1, 관리성은 리포트만**.

| 등급 | 검사 항목 | 처리 |
|:---:|:---|:---|
| **치명** (exit 1) | 프런트매터 누락 · **YAML 문법 오류**(닫히지 않은 따옴표·괄호, 탭 들여쓰기, 따옴표 없는 값 안의 `: `, 닫는 따옴표·괄호 뒤의 글, 키도 목록 항목도 아닌 줄, 키와 같은 줄에서 시작한 목록, `@`·`%`·`*`처럼 YAML이 따로 쓰는 문자로 시작하는 따옴표 없는 값) · 필수 키 누락 · Enum 위반 · **따옴표 없는 프런트매터 위키링크**(YAML 오파싱 = 메타데이터 계층 붕괴) · 로그 항목의 태그 누락, `log_tags`에 없는 태그, 틀린 날짜 형식, 달력에 없는 날짜 | `/vault-lint`가 **즉시 치유** |
| **관리성** (exit 0) | 데드링크 · 고아/준고아 노드 · 인덱스 미등록 · 프런트매터 과대 · rules 무결성 · **세션 주입 토큰 예산 초과**(§11) · 세션 종료 누락 의심 — 기준 커밋 뒤 커밋 누적(anchor drift, §12) · 읽기 실패 노트(§14) · 따라가지 않은 링크·정션 경로(§14b) · 로컬 분기·태그 밖 HEAD를 가진 연결 작업 트리(선택, §14c — `--worktree-heads`) · 한 노트 안 같은 번호의 결정·실수 제목(§14d) · 노화 문서(선택) · SSOT 사실 모순(선택) · 확장 경고(§15 — Markdown 확장 검사는 경고만 한다. 선택한 동기화 충돌·임시 파일 이름과 checkpoint 이후 바뀐 엔진 노트 포함) | 리포트 누적 → **사용자 확인 후** 스텁 생성·링크 교정·아카이브 |

명령줄에 준 `--vault` 경로가 없거나 폴더가 아니면 두 모드 모두 exit 2로 끝나고, `--vault` 없이 실행한 경로나 `00-meta/vault-config.json`이 없는 폴더는 full 모드에서 "볼트 아님"으로 exit 0이지만 `--require-vault`를 주면 그 경우도 exit 2다.

검사 엔진의 두 모드는 목적과 입출력이 다르다.

| 모드 | 입력 기준 | 범위 | 출력 |
|:---|:---|:---|:---|
| **full 리포트** (기본, `/vault-lint`) | 현재 워킹트리와 config | 활성 볼트 전체 | config의 `health_report` 또는 명시적 `--output`에 리포트 작성 |
| **staged 차단** (`--staged`, pre-commit) | Git index의 config·파일 | 이번 커밋의 변경 표면과 삭제·개명 백링크. 이름을 그대로 두고 git이 추적하는 금지 구역으로 옮긴 노트는 지운 것으로 보지 않는다. 경고를 내려고 금지 구역·제외 폴더 밖의 Markdown 노트도 index에서 읽는다(최대 10,000개·노트당 1MB·합계 8MB) | 리포트를 쓰지 않고 차단 진단과 경고를 stderr에 출력 |

full 모드는 개별 노트의 읽기 실패(클라우드 하이드레이션·백신 잠금·저장 레이스)에 **fail-soft**다 — 못 읽은 노트만 건너뛰어 **§14 읽기 실패**(관리성)로 보고하고 검사를 계속하되, 검사 대상 전부가 읽기 실패면 검사 미수행이므로 exit 1이다. UTF-8이 아닌 노트도 읽지 않고 §14에 까닭과 함께 적는다. 인덱스 노트를 못 읽었으면 고아 노드와 인덱스 미등록은 판정하지 않고 '검사 생략'으로 적는다. 심볼릭 링크·정션은 따라가지 않되 조용히 빼지 않고 볼트 상대 경로만 **§14b**(관리성)에 남긴다. 노트는 full·staged 두 모드 모두 `utf-8-sig`로 읽어 BOM이 붙은 노트를 같은 판정으로 다룬다.

`vault_healthcheck.py --json-summary`를 주면 full 모드 표준 출력 마지막 줄에 건수만 담은 JSON 요약 한 줄을 더한다(경로와 노트 내용은 넣지 않는다).

SessionStart 훅으로 돌 때는 리포트를 똑같이 쓰되, 치명 이슈나 설정 오류가 있어도 0으로 끝낸다. Claude Code에서는 챙길 일이 있을 때만 요약 한 줄을 대화에 전한다(Codex가 전하는지는 확인하지 않았으므로 Codex에서는 보고서를 본다): 치명 이슈, 세션 종료 누락 의심, 읽기 실패, 따라가지 않은 링크, 동기화 충돌 이름, checkpoint 이후 바뀐 노트, 알 수 없는 설정 키, 끝내지 못한 검사, 꺼져 있는 커밋 검사. 그 밖의 관리성 이슈만 있으면 대화에는 아무 말도 하지 않으므로 리포트에서 본다.

무결성 강제는 세 시점에 걸린다: **세션 시작**(SessionStart 훅의 비동기 full 검사) → **온디맨드**(`/vault-lint` full 검사·치유) → **커밋 순간**(git pre-commit의 staged 검사). 커밋 게이트는 `/vault-init`이 git을 켤 때 커밋 검사에 필요한 파일 18개(약 0.6MB)만 볼트의 `00-meta/scripts/`에 복사하고 `core.hooksPath`로 활성화한다. 검사기 쪽 15개와 `assets/git-hooks/`의 훅 3개이며, 커밋할 때는 볼트에 있는 이 사본이 돈다. 예전 버전이 더 복사해 둔 파일은 `/vault-upgrade`가 목록을 보여 주고 지울지 한 번 묻는다.

pre-commit은 스테이징된 노트의 프런트매터·필수 키·Enum·YAML 위키링크와 삭제·개명 백링크를 Git index 기준으로 검사하며, Python이나 설치된 검사기가 없거나 검사 중 오류가 나도 fail-closed로 차단한다. 차단할 때는 파일과 줄, 틀린 값에 쓸 수 있는 값, 다음에 할 일을 적는다. 커밋이 노트에 적힌 사실을 바꾸면 같은 일을 적은 다른 노트의 줄과 주제가 가까운 노트를 최대 8개씩 보여 준다([고칠 곳 알림](docs/stale-lines.md)). 이 알림은 커밋을 막지 않는다. `git merge`가 만드는 커밋은 pre-merge-commit이 같은 검사로 막는다. 볼트가 더 큰 저장소의 하위 폴더면 그 볼트의 노트만 검사한다. pre-push는 네트워크 원격(https·ssh·git 프로토콜·UNC 경로) push를 차단하되 같은 머신의 bare 미러처럼 절대 경로로 지정한 로컬 원격은 허용하고 상대 경로 원격은 막는다.

> [!WARNING]
> 이 훅은 협업 규율을 돕는 **로컬 게이트이지 보안 샌드박스가 아니다.** 저장소를 다루는 사용자는 `git commit --no-verify`·`git push --no-verify`를 쓰거나 `core.hooksPath`를 바꿔 지나갈 수 있다. 검사를 거치지 않는 다른 길은 [한계](#한계-정직성)에 적었다.

검사가 알리지 않는 것도 있다.

- 로그에서는 날짜로 시작하는 목록 줄(`- 2026-12-31 …`)을 항목으로 보고 검사한다. 날짜로 시작하지 않는 줄, 들여 쓴 줄, `log_tag_epoch`보다 앞선 날짜의 항목은 검사하지 않고 아무 말 없이 지나간다.
- 프런트매터는 표준 라이브러리만으로 만든 작은 판독기가 읽는다. 위 표에 적은 것 밖의 YAML 오류는 알리지 않는다. 전체를 중괄호로 감싼 프런트매터(JSON)에서는 필수 키와 값을 검사하지 않고, 맨 위 키를 `?`로 쓴 프런트매터에서는 필수 키 누락을 알리지 않는다. `[[1, 2]]`처럼 링크와 꼴이 같은 목록은 따옴표 없는 링크로 알린다. 목록이면 `[ [1, 2] ]`처럼 띄어 쓴다.
- 확장 경고 가운데 비밀 값 검사는 노트 256개 또는 2 MiB까지만 보고, 출처 검사는 노트가 256개를 넘으면 하지 않는다. 커밋할 때는 그 커밋의 노트부터 보므로 볼트가 커도 바꾼 노트의 비밀 값을 찾는다. 한도에 걸리면 몇 개를 봤는지 §15나 커밋 출력에 한 줄로 적고 이슈로 세지 않는다. 치명으로 올린 경고 코드가 있으면 검사가 끝나지 않았다는 경고를 그대로 남긴다.

또한 handoff 상단의 **기준 커밋(anchor)** 줄이 "이 handoff가 반영하는 볼트 시점"을 git 해시로 고정한다. `/vault-session-end`가 갱신하고, `/vault-session-start`가 `anchor..HEAD`로 조사할 변경 범위를 정한다. 변경 해석과 요약의 정확성은 모델과 사용자의 확인이 필요하다. 같은 anchor 패턴으로 장기 기억 MCP의 `[anchor: <해시>]`를 볼트 이력과 대조하고, `/vault-trace`는 `git log -S`로 기록 날짜의 어긋남을 조사한다.

---

## 문서 지도

README는 현재 동작만 설명한다. 도구별 사용법·평가 방법·한계는 아래 안내에 있고, 버전마다 바뀐 내용은 [릴리스 노트](docs/releases/)와 [검증 기록](docs/verification/)에 있다.

<details open>
<summary>설치·운영 안내</summary>

| 안내 | 내용 |
|:---|:---|
| [Codex 설치·사용법](docs/codex.md) | Claude Code·Codex 겸용 설치, 명령 대응표, 훅 신뢰, 기존 설치 갱신 |
| [Antigravity CLI 안내](docs/antigravity.md) | 생성 패키지(`antigravity/`) 설치·갱신, 스킬과 훅 둘(SessionStart 인계 주입·Stop 체크포인트)의 동작, 직접 해 보는 확인 절차 |
| [공통 엔진 사용법](docs/reliability.md) | 세션 주입 예산, 기억 주입 진단, 권장 호스트 버전과 SessionStart 실측 절차, 출처가 있는 로컬 검색, 세대별 백업의 보장 범위 |
| [보강 도구 안내](docs/hardening.md) | `/vault-harden` 작업 — 출처·공유 상태·시간 대장·교훈 델타·정제 품질·전송 경고·토큰 보정 |
| [릴리스 무결성 확인](docs/release-integrity.md) | 공개 자산(ZIP·`SHA256SUMS`·`verification.json`) 대조, 불변 릴리스 게시 절차, ZIP 재현과 재빌드 명세 |
| [보안 정책](SECURITY.md) | 지원 버전, 비공개 취약점 제보, 범위와 알려진 한계 |
| [deny zone 가드](assets/adapters/deny-guard/guide.md) | 선택형 PreToolUse 훅(Claude Code 전용, 기본 설치 안 함)의 판정표·PowerShell 구문 분석·켜는 법 |
| [교훈 단서 훅](assets/adapters/lesson-cues/guide.md) | 선택형 PreToolUse 훅(Claude Code 전용, 기본 설치 안 함)의 단서 형식·컴파일·켜는 법 |

</details>

<details>
<summary>기억·운영 도구 안내</summary>

| 안내 | 내용 |
|:---|:---|
| [교훈 제안 도구](docs/lesson-proposals.md) | 교훈 수정안 기록·검토·적용, 유지 문구 확인 `preserve-check`(읽기 전용) |
| [검증 근거·인계 CLI](docs/evidence.md) | 산출물 스냅샷·검증 근거 해시 연결과 현재 상태에 따른 인계 |
| [연결 제안](docs/link-proposals.md) | 관련 노트 후보·해시·검토용 diff (읽기 전용) |
| [기억 패턴](docs/memory-patterns.md) | 시간 유효성·2단계 링크·BM25/RRF·qmd·기억 단위·교훈 관측의 적용 범위, 선택형 한글 음절 bigram BM25, 발췌문에서 [빠진 검색어 보기](docs/memory-patterns.md#발췌문에서-빠진-검색어-확인) |
| [검색 범위](docs/recall-scope.md) | 선택형 검색 읽기 한도·우선 경로, 큰 볼트에서 검색이 끝나지 않았을 때의 해석 |
| [검색 근거 대조](docs/recall-support.md) | 실제 출력 블록의 출처·줄·정확 문구를 작성자가 선언한 필수·상충 항목과 비교하는 선택형 API |
| [절차 회상](docs/procedural-recall.md) | 실행 근거·재사용 조건·단계 의존성을 검증하는 읽기 전용 절차 후보 검색 |
| [기억 조립](docs/memory-assembly.md) | 원문 대장 후보 추출과 호스트 정책(권한·범위·유효기간)에 따른 현재 값 선택, 충돌·근거 부족 보류 |
| [기억 신뢰](docs/memory-trust.md) | 역할·출처를 보존한 문맥과 주장 근거 검토 — 권한을 부여하지 않는다 |
| [기억 철회](docs/memory-revocation.md) | 출처에 묶인 줄 단위 철회, 선언한 파생 관계, 지원하는 기억 소비자 전반의 선택적 보존 |
| [철회와 전송 경계](docs/revocation-egress.md) | 철회한 줄을 가리고 원문·설정·철회 대장이 바뀌었는지 찾는 도우미. 평가 프로그램만 쓰며 볼트 글을 보내는 코드는 없다 |
| [용량](docs/capacity.md) | 엔진 읽기·쓰기 상한 표, `--capacity` 도달 일수 추정, 선택형 staged 증가 검사 |
| [handoff 접기](docs/handoff-fold.md) | 오래된 handoff 절의 바이트 보존 접기·복원 확인·미결 줄 끌어올리기, 강제 종료 뒤 복구 절차 |
| [동시 커밋](docs/concurrent-commits.md) | 공유 작업 트리에서 해시를 선언한 파일만 커밋, 연결 작업 트리 반영 순서, 같은 결정·실수 번호 처리 |
| [복구 가능한 묶음](docs/recoverable-bundles.md) | 선택한 Markdown 묶음의 해시 승인·저널·순방향 복구 — 다중 파일 원자성은 보장하지 않는다 |
| [인용 문맥 비교](docs/integrity-interop.md#citation-context-review) | 인용문이 같아도 주장이나 절의 내용이 달라지면 알려 주고, 여러 주장에 영향을 주는 출처를 먼저 보여 준다. 합계가 같은 [표의 항목별 수량](docs/integrity-interop.md#reviewing-tables-and-overlapping-candidates)도 견준다. 선택형 MCP 도구(`--enable-overlay-tools`)는 검색 범위를 함께 보이고 잘못된 인자에 `bad_parameter`를 돌려준다 |
| [재검토 계획](docs/review-planning.md) | 직접 변경 신호와 명시적 의존관계에 따른 읽기 전용 재검토 순서, [자료를 마지막으로 확인한 시각](docs/review-planning.md#source-observations) |
| [노트 수명주기](docs/note-lifecycle.md) | 철회·대체 수명주기 메타데이터, 인용 경고와 의존 노트 연쇄 감사 |
| [append 로그 복구](docs/append-io.md) | 크래시로 잘린 append-only 로그의 마지막 불완전 행 절단·`fsync`·롤백, 내용을 드러내지 않는 검사와 복구 |
| [지침 점검](docs/instruction-hygiene.md) | `AGENTS.md`·`CLAUDE.md` 공존, 문맥 비대, 깨진 경로, 낡은 스크립트 참조, 숨은 마크업 |
| [정책 변화](docs/policy-drift.md) | `permissions.deny` 규칙 삭제·축소, 위험 설정·`.mcp.json` 변화 감사 |
| [작업 계약](docs/task-contracts.md) | 요청·확인·사실·가정의 출처, 미확정 질문, 불변 개정 이력 |
| [지식 영향](docs/knowledge-impact.md) | 명시적 출처·주장·소유 노트 의존관계의 변경·누락·차단 조회 (읽기 전용) |
| [선택형 온톨로지 계약](docs/ontology-contracts.md) | 출처 바인딩 JSON sidecar의 유형·관계·지표 정의, 검토된 정확 일치 조회와 구조화 계획의 슬롯 점검 |
| [OKF 내보내기](docs/okf-export.md) | 선택 노트의 OKF 교환 묶음, 원본 메타데이터 보존, 해시와 손실 보고 |
| [지침량 진단](docs/moai-diagnostics.md) | 전체 지침량, 원문 보존 인덱스 정리 미리보기, 요구별 검증 누락 진단(옵션: 독립 검토 선언 요구, 허용 예외 금지·제한) |
| [교훈 재발](docs/lesson-recurrence.md) | 실수 노트의 재발 부류 읽기 전용 보고, 대장 없는 부류 표시 |
| [교훈·실행 신뢰성](docs/tower-reliability.md) | 교훈 반복 비교, 실행 조건 기록, 충돌 복구, 단계별 연결 진단, 사례별 뒤집힘 표 |
| [보안 감사 절차](docs/security-audit-protocol.md) | 발견 계약, 의무 자기 반박, 형제 경로 변종 찾기, 주장↔코드 양방향 대조, 감사 보고서 스키마 검증(옵션: `not_read` 0건·지정 경로의 `read_clean` 기재 요구) |

</details>

평가·실험 문서는 [문서 색인](docs/README.md)에 모두 있다. 기능별 검증 기록은 [기억 신뢰성](docs/verification/memory-reliability-20261022.md) · [기억 경계](docs/verification/memory-boundaries-20261028.md) · [주체 경계](docs/verification/subject-boundary-20261030.md)에 있다.

---

## 한계 (정직성)

설치하기 전에 읽어 두면 좋은 것들이다.

| 한계 | 어떻게 하면 되나 |
|:---|:---|
| **Python 3.10+가 필요하다.** 없으면 인계가 들어가지 않고(Claude Code·Codex에서는 그 사실이 대화에 한 줄 들어간다), 커밋 검사는 커밋을 막는다 | Python을 먼저 설치한다. Windows에서는 Git Bash도 있어야 한다([요구사항](#요구사항)) |
| **명령 본문·템플릿·규칙·검사 메시지는 한국어다** | 대화는 다른 언어로 할 수 있다. 짧은 영어 안내는 [README.en.md](README.en.md)에 있다 |
| **세션은 볼트의 맨 위 폴더(`00-meta`가 있는 폴더)에서 연다.** 다른 폴더에서 열면 인계가 들어오지 않는다. 볼트의 하위 폴더면 Claude Code·Codex에서는 맨 위 폴더에서 열라는 한 줄이 들어온다 | 볼트 폴더에서 프로그램을 시작한다 |
| **요약과 교훈 판단은 모델이 한다.** 틀리거나 빠뜨릴 수 있다 | 인계와 결정 노트를 직접 읽고 고친다 |
| **세션을 닫을 때의 기록이 빠질 수 있다.** 남기지 못해도 알리지 않는다 | 다음 대화가 읽을 인계는 `/vault-session-end`로 남긴다 |
| **검색은 낱말이 겹치는 노트만 찾는다.** `/vault-recall`은 노트 20,000개, 합계 256 MiB, 파일 하나에 512 KiB까지 읽고 나머지는 건너뛴다 | 건너뛴 노트 수를 결과에서 알린다. 폴더와 다른 파일까지 합쳐 20,000항목을 넘으면 거기서 멈추고, 남은 노트 수는 모른다고 알린다. 다른 말로 다시 묻거나 `recall.priority_paths`에 먼저 읽을 폴더를 적는다 |
| **커밋 검사를 거치지 않는 길이 있다.** `git commit --no-verify`, 바꾼 `core.hooksPath`, `git cherry-pick`·`git rebase`·`git revert`·`git am`, fast-forward 병합, git 훅을 실행하지 않는 다른 프로그램이다 | 그 뒤에 `/vault-lint`로 볼트 전체를 검사한다. 꼭 막아야 하면 원격 CI나 서버 정책을 따로 둔다. 복제하거나 되살린 볼트에는 git 훅 설정이 없다. `/vault-lint`가 이를 알리고(Claude Code에서는 세션을 시작할 때도 알린다) `/vault-upgrade`로 켤 수 있다 |
| **비밀을 가리는 기능은 정해 둔 모양만 알아본다.** `비밀번호:`·`password:`·`API_KEY=` 같은 이름표 뒤에 적은 영문·숫자 값(네 글자 이상)과 `ghp_`·`sk-`·`AKIA`처럼 알려진 앞머리로 시작하는 키는 가린다. “현관 번호는 4711”처럼 둘 다 없는 값, 목록에 없는 서비스의 키, 다른 이름표나 다른 언어 뒤에 적은 값, 쪼개거나 base64·hex로 바꾼 값, 그림과 첨부 파일 속의 값은 놓친다. 세션 시작 때 넣는 글과 MCP 서버의 답에는 쓰지만, `/vault-recall`이 보여 주는 줄에는 쓰지 않는다 | 비밀은 노트에 적지 않는다. 밖으로 보내는 글은 직접 읽고 경로·개인정보·비밀을 뺀다([보안 정책](SECURITY.md)) |
| **볼트는 이 컴퓨터에만 두는 것이 기본이다(로컬 전용).** git 볼트의 pre-push 훅이 네트워크 원격 push를 막는다. 볼트가 더 큰 저장소의 하위 폴더면 그 저장소 전체의 push를 막는다 | 원격에 올려야 하면 기밀을 뺀 브랜치를 만들고 `git push --no-verify`로 직접 푼다 |
| **백업은 저절로 돌지 않는다.** `backup_target`이 비어 있으면 권하지도 않는다. 같은 디스크에 둔 백업은 디스크가 고장 나면 함께 잃는다 | 다른 디스크나 다른 곳의 폴더를 적고, `/vault-session-end`가 물을 때 실행한다 |
| **파일이 제자리에 있는지는 검사하지 않는다**(볼트 루트에 잘못 둔 파일 등) | 규칙(`.claude/rules/`)에 글로만 적혀 있다 |
| **토큰 수는 어림값이다.** 실제 모델의 계산이나 청구와 다르다 | `/vault-doctor`로 어림값을 본다 |
| **한 사람이 관리한다.** 답과 수정이 늦을 수 있고 시한을 약속하지 않는다 | 작업이 멈춰도 노트는 평범한 마크다운이라 이 플러그인 없이 읽는다. 볼트에 복사된 검사기와 git 훅은 이 컴퓨터에서만 돌고, MIT 라이선스라 누구나 고쳐 쓸 수 있다 |
| **가장 새 버전만 고친다.** 보안 수정도 옛 버전에는 나가지 않는다 | [새 버전으로 갱신](#claude-code에서-갱신하기)하고 볼트마다 `/vault-upgrade`를 실행한다 |
| **실제 대화로 시험하지 않은 것이 있다.** 기본 무로그인 CI는 세 호스트(Claude Code·Codex·Antigravity) 모두 실제 로그인·모델 호출 대화 E2E를 실행하지 않는다. 공통 엔진은 OS 3종 × Python 3종(`tests.yml`)으로, Antigravity는 실제 `agy` 바이너리의 설치와 권한까지(`antigravity-verify.yml`) 자동으로 확인한다. Antigravity에서 인계가 실제 대화에 들어가는지는 확인하지 않았다 | 호스트별 안내([공통 실측](docs/reliability.md) · [Codex](docs/codex.md) · [Antigravity](docs/antigravity.md#직접-해-보는-확인))의 절차로 직접 확인한다 |

---

## 라이선스

[MIT License](LICENSE) · Copyright (c) 2026 [전문준 (Technoetic)](https://github.com/Technoetic) — **모델을 믿지 말고 파일을 믿어라.**
