# 설계

엔진과 볼트를 나누는 방식, 세션을 시작할 때 무엇을 얼마나 넣는지, 에이전트가 지키는 규칙이 어느 파일에 있는지를 설명한다. 설치와 사용법은 [README](../README.md)에 있다.

## 아키텍처 — 엔진과 데이터의 분리

<!-- md-viz:start:architecture-layers -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="art/architecture-layers-dark.svg">
  <img src="art/architecture-layers.svg" width="640" alt="세 호스트가 같은 엔진으로 평문 볼트를 공유한다. 플러그인은 엔진, 볼트는 데이터 · 외부 판단 API 없음. Claude Code, Codex, Antigravity → 계약 · 훅 · Python 3.10+ 엔진: SessionStart, git 훅, 공통 엔진 → 평문 옵시디언 볼트: 00-meta/, 20-knowledge/, 50-projects/ → 선택 연동 도구: MemoryHub, qmd, MCP 서버">
</picture>
<!-- md-viz:end:architecture-layers -->

기계가 검사하는 볼트 정책(deny zone·필수 프런트매터 키·Enum·로그 태그·SSOT 사실)은 `vault-config.json`에 적는다. 노트 작성·교훈 판단·업그레이드 절차는 commands와 rules에 있다. 볼트가 아닌 폴더에서 연 Claude Code·Codex 세션에서는 훅이 Python도 켜지 않고 **아무 말 없이** 끝난다. 볼트 안의 하위 폴더에서 열면 볼트의 맨 위 폴더에서 열라는 한 줄만 대화에 넣는다. 볼트 노트를 다루는 명령과 검사기는 볼트가 아니라고 알리고 끝난다. 예외는 둘이다. `/vault-init`은 그런 곳에 볼트를 만들고, `/vault-upgrade`는 `00-meta/`는 있지만 설정 파일이 없는 볼트에 설정 파일을 만들지 묻는다.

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

hot 노트에 템플릿의 자리표시 줄이 그대로 남아 있으면 그 줄은 말없이 빠진다. 템플릿의 다음 이름표가 나오기 전에 사용자가 쓴 글이나 제목이 있으면 이름표는 남는다. 속성까지 한 줄도 채우지 않은 노트면 노트 글 대신 아직 채우지 않은 템플릿이라는 한 줄을 넣는다.

### 예산은 두 겹이다 — 토큰 예산과 글자 상한

토큰 수는 검사기의 **문자 종류별 추정치**로 센다. 실제 모델 토크나이저·청구 토큰과 같지는 않다. 500단어는 작성 권고다.

```math
\text{추정 토큰} = \left\lfloor 1.375 \times \text{한글 글자 수} + 0.3 \times \text{그 밖의 글자 수} \right\rfloor
```

기본 템플릿의 예산은 hot 2,500토큰, handoff 4,000토큰이다. 같은 예산이라도 글자 종류에 따라 담기는 양이 네 배 넘게 차이 난다. 아래 막대는 추정치가 예산을 넘지 않는 최대 글자 수다. 실제 주입에서는 섹션 머리글 줄도 함께 계산되므로 본문에 쓸 수 있는 양은 조금 적다.

<!-- md-viz:start:budget-chars -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="art/budget-chars-dark.svg">
  <img src="art/budget-chars.svg" width="640" alt="한글 노트는 같은 토큰 예산에 영문의 4분의 1만 들어간다. 추정 토큰 예산별 최대 글자 수 (단위: 자 · 엔진 출력 상한 9,500자). hot (2,500토큰): 한글만 1,818자, 영문·숫자·기호만 8,336자; handoff (4,000토큰): 한글만 2,909자, 영문·숫자·기호만 13,336자">
</picture>
<!-- md-viz:end:budget-chars -->

**토큰 예산은 비용을 아끼려고 두고, 글자 상한은 호스트가 받는 크기 때문에 둔다.** Claude Code는 훅 출력이 10,000자를 넘으면 앞부분만 대화에 보여 주므로 엔진은 9,500자로 묶는다. Antigravity CLI에도 같은 9,500자 묶음을 보내며, 그쪽의 실제 상한은 확인하지 않았다.

합친 글이 9,500자를 넘으면 토큰 예산의 비율로 자리를 나누고, 짧은 노트가 남긴 자리는 다른 노트가 쓴다. 줄이나 단어의 경계에서 자르고 머리글은 남긴다. 잘린 곳에는 노트 경로, 빠진 제목(최대 5개), `/vault-recall` 안내를 적고, 자리가 모자라면 짧은 표시만 남긴다. 대화가 압축된 뒤에 다시 넣을 때는 고정 제약 블록을 먼저 넣고, 그 블록이 쓴 글자와 토큰을 뺀 나머지를 나눈다([나누는 순서](reliability.md)).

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

장기 기억 MCP 서버를 따로 연결해 쓸 수도 있다. 원본은 볼트이고, 회상한 내용이 볼트와 다르면 볼트를 따른다. 무엇이 컴퓨터 밖으로 나가는지는 [장기 기억 MCP 연동](optional-tools.md#장기-기억-mcp-연동-선택)에 적었다.

교훈도 파일에 쌓인다. 다른 세션에도 통할 교훈은 `00-meta/lessons.md` 대장에 적고, 같은 교훈이 **3회 반복**되면 `/vault-session-end`가 규칙·새 명령·기존 문서 보강 가운데 하나로 올릴지 제안한다. **자동 승격은 없다 — 제안뿐이고 승인은 사람이 한다.**

승격한 조항은 `검증중` 상태로 관찰 기간(기본 3세션)을 거친 뒤 확정을 제안하고, 역효과가 보이면 되돌리자고 제안한다. 되돌려도 대장 기록은 지우지 않는다. 기각한 초안도 전문을 기각 대장에 남기며, 같은 초안을 다시 내지 않고 기각 사유를 고친 안만 다시 낸다.

### 한 세션의 시퀀스 흐름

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

## 세션 사이클과 체크포인트

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="screenshots/readme/session-cycle.png">
  <img src="screenshots/readme/session-cycle.gif" width="100%" alt="세션 사이클 타임라인: 트랙 네 줄과 8칸. 주입은 첫 칸, 검사는 첫 칸과 마지막 칸, 작업은 둘째부터 여섯째 칸, 마감은 마지막 두 칸에 있다.">
</picture>

| 트랙 | 색 | 언제 켜지나 |
|:---|:---:|:---|
| 주입 | 청록 | 세션 시작 — SessionStart 훅이 handoff·hot을 넣는다 |
| 검사 | 분홍 | 세션 시작의 비동기 full 검사, 커밋할 때의 pre-commit staged 검사 |
| 작업 | 연두 | `/vault-ingest`·`/vault-day`·`/vault-trace`로 노트를 쓰는 동안 |
| 마감 | 주황 | `/vault-session-end`가 인계와 로그를 쓰고 커밋한다 |

**체크포인트 안내:** Claude Code·Codex에서는 <kbd>Ctrl</kbd>+<kbd>C</kbd>를 두 번 눌러 세션을 그냥 닫아도 `SessionEnd` 훅이 모델 없이 최소 체크포인트(hot·handoff·log·tasks 노트의 해시와 시각)를 남기려 한다. 대화가 압축될 때도 남긴다. 호스트는 세션을 닫을 때 훅을 잠깐만 기다린다(Claude Code는 1.5초). 그래서 훅은 기록을 별도 프로세스에 맡기고 바로 끝난다. 셸을 켜는 데만 그보다 오래 걸리거나 기록이 끝나기 전에 컴퓨터가 꺼지면 그 세션의 체크포인트는 남지 않고, 그 사실을 따로 알리지도 않는다.

Antigravity(`agy`, 종료 <kbd>Ctrl</kbd>+<kbd>D</kbd>×2 또는 `/exit`)는 `SessionEnd`·`PreCompact`가 없는 대신 턴이 완전히 멈출 때(`fullyIdle`) `Stop` 훅이 체크포인트를 남긴다. 압축 뒤 다시 넣는 일은 없으므로 필요하면 `/vault-session-start`로 복원한다. 어느 호스트든 다음 세션이 읽을 인계는 `/vault-session-end`만 쓴다.

### Antigravity (agy) 2-훅 세션 사이클 타임라인 — Claude Code와의 차이

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="screenshots/readme/agy-session-cycle.png">
  <img src="screenshots/readme/agy-session-cycle.gif" width="100%" alt="Antigravity 2-훅 세션 사이클 타임라인: 트랙 네 줄과 8칸. 1칸 SessionStart 동기 주입, 2~6칸 스킬 13종과 AGENTS.md 작업, 6~7칸 /vault-session-end와 pre-commit, 3·5·8칸 턴 종료 Stop(fullyIdle) 체크포인트.">
</picture>

| 트랙 | 색 | Antigravity (`agy` · App · IDE) 동작 시점 |
|:---|:---:|:---|
| `SessionStart` | 청록 | 세션 시작 1회 — `injectSteps`로 handoff·hot 동기 주입 (비동기 healthcheck·compact 재주입 없음) |
| 스킬 13종 | 연두 | 생성 `AGENTS.md` 규칙 아래 `/vault-ingest`·`/vault-day`·`/vault-trace`·`/vault-lint` 실행 |
| 마감·게이트 | 주황 | `/vault-session-end`가 인계와 로그를 쓴 뒤 `git pre-commit` staged 게이트 통과 |
| `Stop` 체크포인트 | 분홍 | 에이전트 턴 완전 종료(`fullyIdle=true`) 시 모델 없이 최소 메타 체크포인트 기록 |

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
