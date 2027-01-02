# agentic-vault

[![Version](https://img.shields.io/badge/v0.95.1-10B981?style=for-the-badge)](docs/releases/v0.95.1.md)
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

[빠른 시작](#빠른-시작) · [무엇을 해주는가](#무엇을-해주는가) · [원래 있는 기억과 다른 점](#claude-code에-원래-있는-기억과-무엇이-다른가) · [설치](#-설치) · [사용](#사용) · [갱신하기](#갱신하기) · [제거하기](#제거하기) · [커밋 검사](#커밋-검사) · [한계](#한계-정직성) · [문서 지도](#문서-지도) · [보안 정책](SECURITY.md) · [릴리스 노트](docs/releases/)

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

### 슬래시 명령 12종

| 입력 | 산출 |
|:---|:---|
| `/vault-init 연구볼트` | 표준 폴더(말단 폴더 19개) + 설정 파일 `vault-config.json` + 시스템 노트(프로젝트 이름을 함께 주면 인계·할 일·결정 노트도. 폴더에 그런 노트가 이미 있으면 그대로 쓸지 묻는다) + 에이전트가 지킬 규칙(rules 6종 + `CLAUDE.md` + `AGENTS.md`). git을 켜면 커밋 검사에 필요한 파일 18개(약 0.7MB)도 볼트에 복사하고 첫 커밋을 만든다. git 이름이나 메일이 하나라도 비어 있으면 그 전에 무엇을 넣을지 묻는다 |
| `/vault-session-start` | handoff → hot → index 순서로 직전 상태 복원 + 4항목 브리핑(다시 해 볼 작업이 있으면 한 줄 추가) |
| `/vault-ingest 보고서.md` | 소스 1건 → 원자 노트 분해 + 위키링크 + 기존 노트 갱신 + index 등록 + `[ingest]` 로그 |
| `/vault-process-inbox` | `10-inbox/` 대기열 정제 → 영구 지식 병합 → 원본 `_processed/` 격리 |
| `/vault-day 오늘 미팅 요약…` | `30-journal/YYYY/MM/` 데일리 노트에 위키링크와 함께 기록 |
| `/vault-trace 키워드` | 저널·미팅·지식·결정 노트 횡단 시계열 추적 → 진화·모순·다음 행동 내러티브 |
| `/vault-recall 질의` | 노트 경로와 줄 번호가 붙은 근거를 정해 둔 토큰 안에서 찾는다(읽기 전용). 별칭도 함께 찾고, 대체되거나 철회된 노트에는 표시를 붙인다. 낱말이 겹치는 노트를 찾으므로 뜻만 같은 다른 낱말은 찾지 못한다 |
| `/vault-doctor` | 기억 주입의 설정·파일·예산 상태와 다음 조치를 원문 없이 진단 + 도구 어댑터(Aside·deny zone 가드·교훈 단서)의 설치 상태 + 선택 점검 `--capacity`·`--plugin-scope`·`--host-version` (볼트에서 플러그인 파일을 지워 달라고 할 때 말고는 읽기 전용 · 플러그인 범위·세션 기록 진단은 Claude Code 기준, Antigravity 설치 상태는 `agy plugin list --json`으로 확인) |
| `/vault-harden 작업` | 출처·공유 상태·시간 대장·교훈 델타·정제 품질·토큰 보정 등 보강 도구 한 가지를 명시적으로 실행 ([보강 도구 안내](docs/hardening.md)) |
| `/vault-lint` | fail-closed 무결성 검사 → 치명 즉시 치유, 관리성은 사용자 확인 후 처리 |
| `/vault-session-end` | 인계(handoff)와 **기준 커밋(anchor)**, 로그 한 줄, 이번에 내린 결정을 적고, git을 켠 볼트면 이 컴퓨터에 커밋한다. `hot`은 볼트 전체에 걸리는 것이 바뀌었거나, 거기 적힌 내용이 틀리게 됐거나, 템플릿의 자리표시가 남아 있을 때만 고친다(`handoff_note`를 비워 둔 볼트에서는 매번). 같은 교훈이 3번 되풀이되면 규칙으로 올릴지 제안한다. 드문 경우의 절차는 [세부 절차](docs/session-end-details.md)에서 해당하는 절만 읽는다 |
| `/vault-upgrade` | **기존 볼트**를 현재 엔진으로 — 누락된 lessons 대장(+기각 대장 섹션)·git 훅·anchor 멱등 설치 + **`.claude/rules/` 3층 계약 마이그레이션**(사용자 값 불변, 엔진 소유 rules만 내용을 비교해 교체) |

### 호스트별 동작 비교 (Claude Code · Codex · Antigravity)

같은 볼트(`00-meta/vault-config.json`)와 같은 Python 엔진 스크립트를 쓰지만, **규칙 적재 파일 · 호출 문법 · 훅 이벤트 · 도구 권한**은 호스트마다 다르다.

| 구분 | Claude Code | Codex | Antigravity (`agy` · App · IDE) |
|:---|:---|:---|:---|
| **상주 규칙 파일** | `CLAUDE.md` + `.claude/rules/vault-*.md` | 생성 `AGENTS.md` | 생성 `AGENTS.md` (24,000 B 제한 내, `CLAUDE.md` 미적재) |
| **호출 표기** | `/vault-*` | `$agentic-vault:agentic-vault <작업>` | `/vault-*` (스킬 13개) 또는 자연어 |
| **자동 훅 이벤트** | `SessionStart`(주입·비동기 검사·compact 재주입) · `PreCompact` · `SessionEnd`(뒤 둘은 별도 프로세스가 체크포인트를 씀) | `/hooks` 검토·신뢰 후 `SessionStart` · `PreCompact` · `SessionEnd` | `SessionStart`(동기 `injectSteps` 주입만, compact 재주입·비동기 검사 없음) · `Stop`(`fullyIdle` 체크포인트) |
| **설치 경로** | `/plugin install` (저장소 루트) | `codex plugin add` (저장소 루트) | `agy plugin install .../tree/v0.95.1/antigravity` (`~/.gemini/config/plugins/`, App·IDE와 동기화) |
| **`deny_zones` 도구 차단** | `settings-permissions.json` 병합 | 규칙·엔진 검사 기준 | 자동 이식 안 됨 — 필요 시 `/permissions`에 `read_file` deny 직접 추가 |
| **전용 어댑터·진단** | `deny-guard`·`lesson-cues`·Aside PreToolUse 훅 + `vault-doctor --plugin-scope` | 규칙·엔진 CLI 공통 (PreToolUse 어댑터 미포함) | PreToolUse 어댑터 미포함 · 설치 확인은 `agy plugin list --json` |

### 선택해서 쓰는 도구

필요할 때만 실행하는 도구도 있다. 교훈 수정안 검토, 검증 근거 기록, 오래된 인계 접기, 용량 점검, 선언한 파일만 커밋하기, 브라우저와 금지 구역을 위한 훅 등이다. 무엇이 있고 어디까지 하는지는 [선택해서 쓰는 도구](docs/optional-tools.md)에 있다.

장기 기억 MCP 서버는 사용자가 직접 연결했을 때만 쓴다. 세션을 시작할 때 서버에 한 번 묻고, 마칠 때는 저장할 문장을 먼저 보여 준 뒤 사용자가 예라고 답한 문장만 보낸다([장기 기억 MCP 연동](docs/optional-tools.md#장기-기억-mcp-연동-선택)). 이 문장은 비밀 필터를 거치지 않으므로 허락하기 전에 직접 읽는다.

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

## 🚀 설치

[Claude Code](#방법-1--claude에게-자연어로-부탁-가장-자연스러움) · [Codex](#codex-설치) · [Antigravity CLI](#antigravity-cli-설치) · [요구사항](#요구사항) · [갱신](#갱신하기) · [제거하기](#제거하기)

현재 버전은 **v0.95.1**이며 **Claude Code · Codex · Antigravity(`agy` · App · IDE)** 3개 호스트를 지원한다(저장소 루트는 Claude Code·Codex 플러그인, `antigravity/` 폴더는 Antigravity용 생성 패키지 — [Antigravity CLI 안내](docs/antigravity.md)). 이 버전에서 바뀐 것은 [이번 변경·검증 범위](docs/releases/v0.95.1.md)에 있다. 플러그인을 설치하거나 갱신해도 볼트 파일은 바뀌지 않으며, 볼트 갱신은 `/vault-upgrade`로 따로 한다.

GitHub에서 받는 아래 설치 명령은 모두 v0.95.1을 지정한다. Claude Code에서 `#v0.95.1`을 떼고 등록하면 저장소의 기본 브랜치를 쓴다. 폴더 경로로 설치하면(방법 3, Antigravity 로컬 설치) 그 폴더에 든 버전이 설치된다. 파일로 받아 두려면 [v0.95.1 릴리스 ZIP](https://github.com/Technoetic/agentic-vault/releases/tag/v0.95.1)을 풀어 방법 3으로 설치한다.

[v0.95.1 검증 기록](docs/verification/v0.95.1.md)에서 검증 범위와 게시 조건을 확인할 수 있다. 최종 CI와 자산 확인 결과는 게시 전 릴리스 자산 `verification.json`에 남는다. 릴리스 파일은 GitHub Actions가 병합된 커밋으로 만들고, 독립 검토 통과 기록이 없으면 게시하지 않는다([릴리스하기](docs/releasing.md)). 함께 볼 문서는 [보안 정책·제보 경로](SECURITY.md), [공통 엔진 사용법](docs/reliability.md), [문서 색인](docs/README.md), [릴리스 노트 전체](docs/releases/)다.

### 방법 1 — Claude에게 자연어로 부탁 (가장 자연스러움)

Claude Code 대화창에 “agentic-vault 플러그인을 깔아줘. Technoetic/agentic-vault 레포에 있어.”라고 부탁한다. 모델이 답하므로 매번 같지는 않다. 알려 주거나 실행하려는 명령이 `#v0.95.1`까지 방법 2와 같은지 먼저 확인한다.

### 방법 2 — 슬래시 명령 직접 입력

```text
/plugin marketplace add Technoetic/agentic-vault#v0.95.1
/plugin install agentic-vault@agentic-vault
```

`/plugin` 명령은 대화 입력란에 **사용자가 직접 입력**한다. 터미널에서는 `claude plugin marketplace add Technoetic/agentic-vault#v0.95.1`과 `claude plugin install agentic-vault@agentic-vault`가 같은 일을 한다. 설치한 뒤 Claude Code를 다시 시작해야 훅과 명령이 켜지고, 그때부터 새로 여는 대화에 인계가 들어간다.

### 방법 3 — 로컬 클론 (개발 / 커스터마이즈)

저장소를 clone하거나 Release ZIP을 풀고, 아래 경로를 **이 README가 있는 실제 디렉터리**로 바꿔 지정한다.

```text
/plugin marketplace add C:/path/to/agentic-vault
/plugin install agentic-vault@agentic-vault
```

Release ZIP은 풀기 전에 같은 릴리스의 `SHA256SUMS`로 대조할 수 있고, `gh release verify-asset`으로 GitHub가 게시한 파일과 같은지도, `gh attestation verify`로 이 저장소의 워크플로가 만든 파일인지도 확인할 수 있다(선택 사항, [릴리스 무결성 확인](docs/release-integrity.md)). 태그가 있는 저장소 사본에서 `release_rebuild.py check`로 태그에서 다시 만들어 대조할 수도 있다(선택 사항, [재빌드 명세](docs/release-integrity.md#zip-재현과-재빌드-명세)).

### Codex 설치

터미널에서 공개 저장소를 등록하고 플러그인을 설치한다:

```text
codex plugin marketplace add Technoetic/agentic-vault --ref v0.95.1
codex plugin add agentic-vault@agentic-vault-local
```

Windows PowerShell에서 `codex.ps1` 실행 정책 오류가 나면 위 두 명령의 `codex`를 `codex.cmd`로 바꾼다. 볼트 디렉터리에서 새 Codex 세션을 열고 `$agentic-vault:agentic-vault session-start`로 시작한다. 자동 세션 훅은 `/hooks`에서 정의를 검토하고 신뢰해야 실행된다. [로컬 설치·기존 볼트 전환·명령 대응·검증 방법](docs/codex.md)을 참고한다.

같은 이름의 로컬 소스나 이전 태그가 이미 등록돼 있으면 먼저 등록 소스를 교체한다. [기존 설치 갱신 절차](docs/codex.md#설치)에 `remove` → 새 태그 등록 → 플러그인 설치 순서를 설명한다.

### Antigravity CLI 설치

지원 표면: CLI · App · IDE ([안내](docs/antigravity.md)) · 훅: `SessionStart` · `Stop` ([훅 동작](docs/antigravity.md#훅-동작))

터미널에서 이 릴리스 태그의 패키지 폴더를 설치한다:

```sh
agy plugin install https://github.com/Technoetic/agentic-vault/tree/v0.95.1/antigravity
```

- **로컬 설치:** Release ZIP을 풀었거나 저장소를 clone했다면 그 안의 `antigravity` 폴더 경로(`agy plugin install "C:/path/to/agentic-vault/antigravity"`)를 넘겨도 된다. 저장소 루트 주소로 설치하면 agy가 Claude Code 플러그인 구조를 자동 변환해 설치하지만, 그 설치로는 인계가 주입되지 않는 것으로 보여 쓰지 않는다.
- **설치 확인·갱신:** 설치 뒤 `agy plugin list --json`에서 `agentic-vault`의 `source: "antigravity"`, `version: "0.95.1"`, 훅 묶음 `agentic-vault`, 스킬 13개가 보이는지 확인한다. 새 버전으로 갱신할 때는 주소의 태그만 바꿔 같은 설치 명령을 다시 실행한다(`~/.gemini/config/plugins/agentic-vault`는 읽기 전용 사본이며, 같은 경로를 쓰는 **Antigravity App·IDE와도 자동 동기화**된다. Windows에서 Antigravity·`agy` 프로세스가 열려 있으면 폴더 잠금으로 `Access is denied`가 날 수 있으므로 닫은 뒤 갱신한다).
- **권한·상세 안내:** 볼트의 `settings-permissions.json`은 자동 이식되지 않으므로 민감 폴더(`.env`·`.obsidian/`)는 `/permissions`에서 `read_file` deny로 직접 막는다. 일반 사용자는 별도 API 키 없이 기존 Google 로그인 그대로 사용하면 되며, 훅 동작·직접 확인 절차·검증 상세는 [Antigravity CLI 안내](docs/antigravity.md)에 있다.

### 요구사항

Python 3.10+ (표준 라이브러리만 사용 — pip 설치 0개). Windows에서 이 플러그인의 훅은 `sh`(Git Bash)로 실행되므로 Git Bash가 필요하다. Antigravity CLI 패키지의 훅은 `sh`·`py -3`·`python` 가운데 있는 실행기로 돈다([훅 동작](docs/antigravity.md#훅-동작)). 옵시디언은 선택이지만 강력 추천 — 그래프 뷰가 지식 네트워크를 보여준다.

**Claude Code는 2.1.295 이상을 권장한다.** 그 이전 버전은 세션을 이어서 열 때마다 이 플러그인의 비동기 건강 검사 결과를 대화에 다시 붙일 수 있다(공식 변경 기록의 내용이며 이 저장소에서는 재현하지 않았다). 낮은 버전에서도 설치와 훅은 막지 않는다. 설치된 버전은 `vault_doctor.py --host-version`으로 확인한다. 근거와 아직 실행하지 않은 실측 절차는 [호스트 버전 안내](docs/reliability.md#호스트-버전과-sessionstart-실측)에 있다.

---

## 사용

### 볼트 만들기 (1회)

```sh
cd my-vault            # 볼트로 쓸 디렉터리 (기존 옵시디언 볼트도 가능)
claude                 # 또는 agy (Antigravity CLI)
/vault-init 연구볼트
```

이미 노트가 있는 폴더에서 만들면, 인계·결정·할 일을 이미 맡은 노트를 그대로 쓸지와 노트가 있는 폴더도 커밋할 때 속성을 검사할지를 한 번에 묻는다. 있던 노트는 고치거나 옮기지 않는다. 폴더를 더하지 않으면, 설정 `frontmatter_roots`에 적힌 폴더(처음에는 `00-meta`·`20-knowledge`·`30-journal`·`40-people`·`50-projects`) 밖에 있는 노트의 속성(프런트매터)은 검사하지 않는다.

명령은 프로젝트 이름, git을 켤지, 백업 폴더를 둘지, 읽기 차단과 선택형 도구를 넣을지를 하나씩 묻고 승인한 것만 켠다. 만드는 폴더는 `00-meta/`부터 `90-assets/`까지다([볼트 트리](docs/repository-tree.md#vault-init이-만드는-볼트-트리-말단-폴더-19개--읽기-금지-구역-4곳-포함)). 폴더·노트·규칙 말고도 설치 기록 `00-meta/.vault-install-state.json`을 쓴다. git을 켜면 `.gitignore`와 git 설정 `core.hooksPath`도 쓴다(볼트가 더 큰 저장소의 하위 폴더면 그 저장소의 설정이다). 읽기 차단은 `.claude/settings.json`에, 선택형 도구의 훅은 `.claude/settings.local.json`에 넣는다. 볼트 밖에 남는 것은 호스트의 플러그인 폴더에 든 플러그인, 사용자가 정한 백업·출력 폴더, 운영체제 임시 폴더의 빈 표시 파일이다. 표시 파일은 Antigravity 훅과 선택형 교훈 단서 훅이 같은 일을 두 번 하지 않으려고 만든다.

### 매 세션 사이클

```text
/vault-session-start   # 직전 상태 복원 (훅이 이미 주입했으면 브리핑만)
... 작업 ...            # /vault-ingest · /vault-day · /vault-trace
/vault-session-end     # 다음 세션 준비 — 인계·로그 쓰기 + git 커밋
```

### 볼트 설정

읽기 금지 구역, 필수 속성, 세션 시작 때 넣는 글의 크기 같은 정책은 볼트의 `00-meta/vault-config.json`에 적는다. 키마다 하는 일과 백업 범위를 미리 보는 명령은 [볼트 설정](docs/configuration.md)에 있다.

---

## 갱신하기

플러그인을 갱신한 뒤에는 볼트마다 `/vault-upgrade`를 실행한다. Codex와 Antigravity CLI에서 플러그인을 갱신하는 방법은 [Codex 설치](#codex-설치)와 [Antigravity CLI 설치](#antigravity-cli-설치)에 있다.

### Claude Code에서 갱신하기

직접 등록한 저장소의 플러그인은 처음 설정으로는 저절로 갱신되지 않는다.

- **`#v0.95.1`처럼 번호를 붙여 등록했다면** 그 버전에 머문다. `claude plugin marketplace remove agentic-vault`로 등록을 지우고 새 번호로 방법 2의 두 명령을 다시 실행한다.
- **번호 없이 등록했다면** `/plugin marketplace update agentic-vault`를 입력한 뒤 `/plugin` 창에서 갱신한다. 터미널에서는 그다음에 `claude plugin update agentic-vault@agentic-vault`를 실행해도 된다.

### 볼트 사본과 경고 승격

git 볼트의 healthcheck 스탬프는 `engine=0.95.1`이다. 선택형 deny zone 가드(`deny-guard.py`·`ps-parse.ps1`)는 이번 버전에서 바뀌지 않아 스탬프가 `engine=0.67.0` 그대로다. 규칙 6종과 Aside 도우미 `aside-up.ps1`도 파일마다 따로 스탬프를 가진다. `/vault-upgrade`는 스탬프 번호만 보지 않고 내용을 비교한다. 이전 버전이 넣은 뒤 고치지 않은 파일은 새 파일로 바꾸고, 스탬프의 버전 글자만 다른 파일은 묻지 않고 그대로 둔다. 직접 고친 파일은 허락 없이 덮어쓰지 않는다.

경고를 `fatal`로 승격해 쓰는 볼트는 플러그인을 갱신하거나 되돌리기 전에 위 ‘이번 변경·검증 범위’ 노트의 ‘기본 결과 변경’과 [`/vault-upgrade`의 사전 점검](commands/vault-upgrade.md#경고를-치명-오류로-승격한-볼트의-사전-점검)을 먼저 본다. 경고 승격 인증서가 묶는 파일이 바뀐 버전을 건널 때는 승격 단계를 `warning`으로 되돌리고, 볼트를 검사하는 엔진 사본(Claude Code·Codex·Antigravity CLI 설치본과 git 볼트의 `00-meta/scripts/`)을 모두 같은 버전으로 바꾼 뒤, 바꾼 설치본에서 `vault_warning_policy.py --certificate`로 인증서를 다시 만들어 승격한다. 인증서는 설치본의 실제 바이트를 묶으므로, 같은 버전이라도 줄바꿈 등이 다른 사본에서는 맞지 않을 수 있다. `/vault-upgrade`는 인증서를 다시 만들지 않는다.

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
| 설치 기록 파일(이 기록으로 확인할 엔진 파일이 하나라도 남으면 함께 남고, 출력이 알려 준다)과 파일을 지워서 비게 된 폴더 | `CLAUDE.md`·`.gitignore`·`.claude/settings.json`·`.claude/settings.local.json` |
| 이 저장소의 git 설정 `core.hooksPath`(값이 `/vault-init`이 적은 그대로이고, `git worktree`로 연결된 다른 폴더가 함께 쓰지 않을 때만. 남길 때는 이유를 알려 준다. 값이 이 볼트의 훅 폴더나 이전 버전이 적던 없는 폴더를 가리키면 지우는 명령도 알려 준다) | 직접 고친 파일. 그 파일도 지우려면 파일마다 `--remove-changed <경로>`를 붙인다 |

`.claude/settings*.json`의 훅에 이름이 나오는 스크립트는 지우지 않고 알려 준다. 그 훅을 먼저 지우고 다시 실행한다. 링크나 정션인 폴더는 열지 않고 폴더 이름만 알려 준다. 볼트의 `.mcp.json`에 이름이 나오는 스크립트는 알려 주지만 남기지는 않는다. 예약 작업, 다른 스크립트, 볼트 밖의 설정이 부르는지는 알 수 없으므로 직접 확인한다. git 설정을 남기면 이유를, 지우지 못한 파일이 있으면 이유와 다음에 할 일을 출력한다. 지운 뒤에는 커밋할 때 노트를 검사하지 않고 원격 push도 막지 않는다. `CLAUDE.md`에서는 `agentic-vault:begin`부터 `agentic-vault:end`까지를 직접 지운다. Aside를 켰다면 `agentic-vault:adapter aside begin`부터 `end`까지도 지운다. git 볼트라면 지운 내용을 커밋한다.

**2. 호스트에서 지우기.** 볼트를 정리하지 않고 플러그인만 지우면 볼트에 복사된 커밋 검사와 push 차단은 계속 동작한다.

- **Codex:** `codex plugin marketplace remove agentic-vault-local`로 등록을 지운다. 설치된 사본도 함께 지워지는지는 이 저장소에서 확인하지 않았으므로, `codex plugin list`에 남아 있는지 본다([Codex 안내](docs/codex.md#설치)).
- **Claude Code:** 터미널에서 `claude plugin uninstall agentic-vault@agentic-vault`로 플러그인을 지우고 `claude plugin marketplace remove agentic-vault`로 등록을 지운다.
- **Antigravity CLI:** 이 저장소에서 확인한 제거 명령이 아직 없다. Antigravity의 플러그인 안내를 따른다. 설치 폴더는 `~/.gemini/config/plugins/agentic-vault`다.

---

## 커밋 검사

git을 켠 볼트에서는 커밋할 때마다 이번에 바꾼 노트를 검사한다. 볼트 전체는 `/vault-lint`가 검사하고, Claude Code에서는 세션을 시작할 때도 뒤에서 검사한다.

| 구분 | 무엇인가 |
|:---|:---|
| **막는다** | 속성(프런트매터)이 없거나 깨진 노트, 빠진 필수 키, 설정에 없는 값, 속성 안의 따옴표 없는 위키링크, 지우거나 이름을 바꾼 노트를 가리키는 링크. Python이나 검사기가 없거나 검사 중에 오류가 나도 막는다 |
| **알리기만 한다** | 바꾼 사실의 옛 값이 남았을 수 있는 다른 노트의 줄, 주제가 가까운 노트, 비밀로 보이는 값 |
| **지나갈 수 있다** | `git commit --no-verify`처럼 검사를 거치지 않는 길이 있다. [한계](#한계-정직성)에 모두 적었다. 이 검사는 실수를 줄이는 장치이지 보안 장치가 아니다 |

같은 훅 묶음이 네트워크 원격으로 가는 push도 막는다. 등급별 검사 항목, 종료 코드, 읽는 범위, 검사가 알리지 않는 것은 [무결성 게이트](docs/commit-check.md)에 있다.

---

## 한계 (정직성)

설치하기 전에 읽어 두면 좋은 것들이다.

| 한계 | 어떻게 하면 되나 |
|:---|:---|
| **Python 3.10+가 필요하다.** 없으면 인계가 들어가지 않고(Claude Code·Codex에서는 그 사실이 대화에 한 줄 들어간다), 커밋 검사는 커밋을 막는다 | Python을 먼저 설치한다. Windows에서는 Git Bash도 있어야 한다([요구사항](#요구사항)) |
| **명령 본문·템플릿·규칙·검사 메시지는 한국어다** | 대화는 다른 언어로 할 수 있다. 노트를 영어로 쓰게 하려면 볼트를 만들 때 그렇게 말하거나 `CLAUDE.md`의 플러그인 블록 밖에 적는다. 설정 `language`(처음 값 `ko`, 영어는 `en`)는 `/vault-day`가 쓰는 섹션 제목만 바꾼다. 짧은 영어 안내는 [README.en.md](README.en.md)에 있다 |
| **세션은 볼트의 맨 위 폴더(`00-meta`가 있는 폴더)에서 연다.** 다른 폴더에서 열면 인계가 들어오지 않는다. 볼트의 하위 폴더면 Claude Code·Codex에서는 맨 위 폴더에서 열라는 한 줄이 들어온다 | 볼트 폴더에서 프로그램을 시작한다 |
| **요약과 교훈 판단은 모델이 한다.** 틀리거나 빠뜨릴 수 있다 | 인계와 결정 노트를 직접 읽고 고친다 |
| **세션을 닫을 때의 기록이 빠질 수 있다.** 남기지 못해도 알리지 않는다 | 다음 대화가 읽을 인계는 `/vault-session-end`로 남긴다 |
| **검색은 낱말이 겹치는 노트만 찾는다.** `/vault-recall`은 노트 20,000개, 합계 256 MiB, 파일 하나에 512 KiB까지 읽고 나머지는 건너뛴다 | 건너뛴 노트 수를 결과에서 알린다. 폴더와 다른 파일까지 합쳐 20,000항목을 넘으면 거기서 멈추고, 남은 노트 수는 모른다고 알린다. 다른 말로 다시 묻거나 `recall.priority_paths`에 먼저 읽을 폴더를 적는다 |
| **커밋 검사를 거치지 않는 길이 있다.** `git commit --no-verify`, 바꾼 `core.hooksPath`, `git cherry-pick`·`git rebase`·`git revert`·`git am`, fast-forward 병합, git 훅을 실행하지 않는 다른 프로그램이다 | 그 뒤에 `/vault-lint`로 볼트 전체를 검사한다. 꼭 막아야 하면 원격 CI나 서버 정책을 따로 둔다. 복제하거나 되살린 볼트에는 git 훅 설정이 없다. `/vault-lint`가 이를 알리고(Claude Code에서는 세션을 시작할 때도 알린다) `/vault-upgrade`로 켤 수 있다. 다만 다른 도구의 pre-commit 훅이 실행되는 볼트에서는 이 플러그인의 커밋 검사가 꺼져 있어도 알리지 않는다 |
| **Windows에서 볼트 경로가 길면 일부가 빠진다.** 긴 경로 지원이 꺼진 Windows에서는 볼트의 전체 경로가 200자 이상이면 커밋 검사 파일을 복사하지 못하고, 260자 이상이면 압축과 세션 종료 기록도 남지 않는다 | 볼트를 짧은 경로에 두거나 Windows의 긴 경로 지원을 켠다 |
| **비밀을 가리는 기능은 정해 둔 모양만 알아본다.** `비밀번호:`·`password:`·`API_KEY=` 같은 이름표 뒤에 적은 영문·숫자 값(네 글자 이상, `token:` 뒤에서는 여덟 글자 이상의 뒤섞인 값)과 `ghp_`·`sk-`·`AKIA`·`glpat-`·`npm_`처럼 알려진 앞머리로 시작하는 키는 가린다. “현관 번호는 4711”처럼 둘 다 없는 값, 목록에 없는 서비스의 키, 다른 이름표나 다른 언어 뒤에 적은 값, 쪼개거나 base64·hex로 바꾼 값, 그림과 첨부 파일 속의 값은 놓친다. 세션 시작 때 넣는 글과 이 플러그인의 읽기 전용 [MCP 서버](docs/integrity-interop.md)가 주는 답에는 쓰지만, `/vault-recall`이 보여 주는 줄에는 쓰지 않는다 | 비밀은 노트에 적지 않는다. 밖으로 보내는 글은 직접 읽고 경로·개인정보·비밀을 뺀다([보안 정책](SECURITY.md)) |
| **볼트는 이 컴퓨터에만 두는 것이 기본이다(로컬 전용).** git 볼트의 pre-push 훅이 네트워크 원격 push를 막는다. 볼트가 더 큰 저장소의 하위 폴더면 그 저장소 전체의 push를 막는다 | 원격에 올려야 하면 기밀을 뺀 브랜치를 만들고 `git push --no-verify`로 직접 푼다 |
| **백업은 저절로 돌지 않는다.** `backup_target`이 비어 있으면 권하지도 않는다. 같은 디스크에 둔 백업은 디스크가 고장 나면 함께 잃는다 | 다른 디스크나 다른 곳의 폴더를 적고, `/vault-session-end`가 물을 때 실행한다 |
| **파일이 제자리에 있는지는 검사하지 않는다**(볼트 루트에 잘못 둔 파일 등) | 규칙(`.claude/rules/`)에 글로만 적혀 있다 |
| **토큰 수는 어림값이다.** 실제 모델의 계산이나 청구와 다르다 | `/vault-doctor`로 어림값을 본다 |
| **한 사람이 관리한다.** 답과 수정이 늦을 수 있고 시한을 약속하지 않는다 | 작업이 멈춰도 노트는 평범한 마크다운이라 이 플러그인 없이 읽는다. 볼트에 복사된 검사기와 git 훅은 이 컴퓨터에서만 돌고, MIT 라이선스라 누구나 고쳐 쓸 수 있다 |
| **가장 새 버전만 고친다.** 보안 수정도 옛 버전에는 나가지 않는다 | [새 버전으로 갱신](#갱신하기)하고 볼트마다 `/vault-upgrade`를 실행한다 |
| **실제 대화로 시험하지 않은 것이 있다.** 기본 무로그인 CI는 세 호스트(Claude Code·Codex·Antigravity) 모두 실제 로그인·모델 호출 대화 E2E를 실행하지 않는다. 공통 엔진은 OS 3종 × Python 3종(`tests.yml`)으로, Antigravity는 실제 `agy` 바이너리의 설치와 권한까지(`antigravity-verify.yml`) 자동으로 확인한다. Antigravity에서 인계가 실제 대화에 들어가는지는 확인하지 않았다 | 호스트별 안내([공통 실측](docs/reliability.md) · [Codex](docs/codex.md) · [Antigravity](docs/antigravity.md#직접-해-보는-확인))의 절차로 직접 확인한다 |

---

## 문서 지도

README는 현재 동작만 설명한다. 도구별 사용법·평가 방법·한계는 아래 안내에 있고, 버전마다 바뀐 내용은 [릴리스 노트](docs/releases/)와 [검증 기록](docs/verification/)에 있다.

<details open>
<summary>구조와 설정</summary>

| 안내 | 내용 |
|:---|:---|
| [설계](docs/design.md) | 엔진과 볼트의 분리, 계층형 메모리, 주입 예산, 규칙 파일의 소유, 세션 사이클과 체크포인트, 6개 핵심 철학 |
| [볼트 설정](docs/configuration.md) | `vault-config.json`의 기본 키와 선택 키, 백업 범위 확인 |
| [무결성 게이트](docs/commit-check.md) | 커밋 검사와 전체 검사의 등급, 종료 코드, 읽는 범위, 알리지 않는 것 |
| [선택해서 쓰는 도구](docs/optional-tools.md) | 선택형 도구와 어댑터, 기억·운영 도구 안내 전체, 장기 기억 MCP 연동 |
| [저장소와 볼트의 폴더 구조](docs/repository-tree.md) | 저장소 트리, `/vault-init`이 만드는 볼트 트리, 생성 패키지 구성 |

</details>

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

기억 단계별 평가는 [단계별 기억 개입 평가](docs/memory-stage-evaluation.md)에, 재개 실험은 [인계 뒤 재개 평가](docs/handoff-resume.md)에, 한국어 검색·응답 관측은 [한국어 순서 질의 검색](docs/ko-order-recall.md)·[한국어 기억 응답 관측](docs/model-korean-memory.md)에, 선택형 출처 바인딩 정의는 [선택형 온톨로지 계약](docs/ontology-contracts.md)에 있다.

평가·실험 문서는 [문서 색인](docs/README.md)에 모두 있다. 기능별 검증 기록은 [기억 신뢰성](docs/verification/memory-reliability-20261022.md) · [기억 경계](docs/verification/memory-boundaries-20261028.md) · [주체 경계](docs/verification/subject-boundary-20261030.md)에 있다.

---

## 라이선스

[MIT License](LICENSE) · Copyright (c) 2026 [전문준 (Technoetic)](https://github.com/Technoetic) — **모델을 믿지 말고 파일을 믿어라.**
