---
description: 새 프로젝트에 에이전틱 지식 볼트를 스캐폴딩 — 표준 트리 + 템플릿 + CLAUDE.md 행동 계약 + 검증
---

# /vault-init — 볼트 스캐폴딩

현재 프로젝트 디렉토리에 에이전틱 지식 볼트를 새로 구축하라. 인자: `$ARGUMENTS` = `<볼트명> [프로젝트명]` (둘 다 선택 — 없으면 질문).
아래 절차를 순서대로 수행하되, 사용자 확인이 필요한 단계(4-1·4-2·5·6·7-1)는 반드시 물어본 뒤 진행하라. 4-3도 따로 승인받은 경우에만 진행한다.

## 0. 가드 (이미 볼트면 중단)

- `00-meta/vault-config.json`이 이미 존재하면 **어떤 파일도 만들거나 덮어쓰지 말고 즉시 중단**하라. "이 디렉토리는 이미 볼트로 초기화되어 있다"고 한 줄로 보고만 한다(재구성·수리는 사용자가 명시적으로 요청할 때만 별도 진행).
- 디렉토리가 비어 있지 않으면 최상위 항목 목록을 간단히 보여주고 "이 디렉토리에 볼트를 구축할까요?"를 확인받아라. 2의 표준 폴더 밖에 Markdown 노트가 있으면(README·CLAUDE.md·AGENTS.md와 `node_modules` 같은 의존성 폴더는 뺀다) 폴더별 수와, 인계·결정·할 일을 이미 맡은 노트(파일 이름과 제목으로 찾는다: `HANDOFF`·`DECISIONS`·`TODO`·`인계`·`결정`·`할 일` 등)를 보여 주고 같은 질문에서 **한 번만** 물어라:
  - 그 노트를 그대로 쓸지, 새로 만들지. 그대로 쓴 인계 노트는 세션을 시작할 때마다 주입되고 `/vault-session-end`가 고친다고 알려라. 답이 없으면 그대로 쓴다.
  - 노트가 있는 폴더도 커밋할 때 속성 검사를 받게 할지. 답이 없으면 넣지 않는다.
- **이미 있던 노트는 이 명령이 고치거나 옮기거나 덮어쓰지 않는다.** 만들 경로에 파일이 이미 있으면 쓰지 말고 보고하라.

## 1. 볼트명·프로젝트명 확정

- **볼트명**: `$ARGUMENTS`의 첫 토큰. 없으면 사용자에게 물어라(기본값 제안: 현재 디렉토리 이름).
- **프로젝트명(선택)**: 둘째 토큰. 없으면 "초기 프로젝트 미니볼트(50-projects/)도 만들까요? 만들면 프로젝트명을 알려주세요"라고 한 번만 물어라. 사용자가 생략하면 프로젝트 템플릿 5종(context/tasks/handoff/decisions/mistakes)은 건너뛴다.
- 오늘 날짜(ISO `YYYY-MM-DD`)를 `{{DATE}}` 치환값으로 쓴다.

## 2. 표준 트리 생성

크로스 플랫폼으로 다음 디렉토리를 생성하라 (python 표준 라이브러리, 상대 경로·슬래시만 사용):

```
python -c "import pathlib; [pathlib.Path(d).mkdir(parents=True, exist_ok=True) for d in ['00-meta/schemas','00-meta/scratch/step_archive','10-inbox/quick','10-inbox/voice','10-inbox/web','10-inbox/_processed','20-knowledge/concepts','20-knowledge/domains','20-knowledge/patterns','20-knowledge/references','20-knowledge/tools','20-knowledge/sources','20-knowledge/_archive','30-journal','40-people/individuals','40-people/organizations','40-people/interactions','50-projects/_completed','90-assets']]"
```

생성 후, 빈 상태로 남는 말단 디렉토리 전부에 내용 없는 `.gitkeep` 파일을 만들어라(빈 디렉토리는 git이 추적하지 못한다).

## 3. 템플릿 복사 + 플레이스홀더 치환

`${CLAUDE_PLUGIN_ROOT}/assets/templates/`의 각 템플릿을 Read로 읽고, `{{VAULT_NAME}}` → 볼트명, `{{PROJECT_NAME}}` → 프로젝트명, `{{DATE}}` → 오늘 날짜로 **모든 등장 위치를** 치환한 뒤 Write로 대상 경로에 생성하라(0에서 기존 노트를 쓰기로 한 종류는 만들지 않는다):

| 템플릿 | 대상 경로 | 조건 |
|---|---|---|
| `vault-config.json` | `00-meta/vault-config.json` | 항상 (볼트 식별자 — 마지막에 쓰지 말고 여기서 생성) |
| `frontmatter-schema.md` | `00-meta/schemas/frontmatter.md` | 항상 |
| `hot.md` | `00-meta/hot.md` | 항상 |
| `index.md` | `00-meta/index.md` | 항상 |
| `log.md` | `00-meta/log.md` | 항상 |
| `lessons.md` | `00-meta/lessons.md` | 항상 (자기개선 루프 — 교훈 대장) |
| `context.md` | `50-projects/<프로젝트명>/<프로젝트명> context.md` | 프로젝트명 있을 때만 |
| `tasks.md` | `50-projects/<프로젝트명>/<프로젝트명> tasks.md` | 〃 |
| `handoff.md` | `50-projects/<프로젝트명>/<프로젝트명> handoff.md` | 〃 |
| `decisions.md` | `50-projects/<프로젝트명>/<프로젝트명> decisions.md` | 〃 |
| `mistakes.md` | `50-projects/<프로젝트명>/<프로젝트명> mistakes.md` | 〃 |

(`CLAUDE-vault-stub.md`·`AGENTS-vault-stub.md`·`rules/`·`settings-permissions.json`은 복사 대상이 아니라 4·5단계의 입력이다.)

`00-meta/hot.md`의 "이 볼트는" 줄에서 ` — ` 뒤의 괄호 안내는, 사용자가 볼트의 쓰임을 말했으면 그 내용의 한 문장으로 바꾸고 말하지 않았으면 ` — `와 함께 지워라(묻지 마라).

0에서 기존 노트를 그대로 쓰기로 했으면(프로젝트명이 없어도):
- `00-meta/vault-config.json`의 `handoff_note`에 인계 노트, `tasks_note`(없는 키라 더한다)에 할 일 노트의 볼트 기준 경로를 적는다. 인계 노트에 기준 커밋 줄이 없으면 검사가 첫 `/vault-session-end`까지 그렇게 알린다고 말해 두라. 결정 노트는 설정이 없고 index로 찾으므로, 셋 모두 `00-meta/index.md`의 "## 프로젝트"에 등록한다.
- 새로 만든 노트에서 만들지 않은 노트를 가리키는 링크(`[[<프로젝트명> handoff]]` 등)는 기존 노트 이름으로 바꾼다.

0에서 노트가 있는 폴더도 검사하기로 했으면 `frontmatter_roots`에 그 폴더를 더하고(예: `"notes"`, 볼트 루트의 노트는 파일 이름), 7의 healthcheck를 `--output "<볼트 밖 임시 파일>"`을 붙여 실행해 리포트 1~4절에 나온 그 폴더의 노트를 세라. 있으면 "지금 노트 <N>개가 검사에 걸립니다. 고칠 때까지 전체 검사가 실패로 끝나고, 커밋 검사를 켜면 그 노트를 건드린 커밋이 막힙니다"라고 알려 그대로 둘지 확인하고, 답이 없으면 도로 뺀다.

프로젝트 미니볼트를 만들었으면 추가로:
- handoff를 만들었으면 `00-meta/vault-config.json`의 `handoff_note` 값을 `"50-projects/<프로젝트명>/<프로젝트명> handoff.md"`로 Edit하라.
- 만든 core 노트를 `00-meta/index.md`의 "## 프로젝트" 섹션에 등록하라 (`- [[<프로젝트명> context]] — 프로젝트 컨텍스트` 형식으로 한 줄씩).

치환 검증: 쓰기 완료 후 생성 파일들에 `{{`가 남아 있지 않은지 grep으로 확인하라(남아 있으면 치환 누락 — 즉시 수정).

## 4. 행동 계약 설치 (rules + CLAUDE.md 스텁 + AGENTS.md)

행동 계약은 3층으로 설치한다 — **rules(엔진 소유 규칙) / CLAUDE.md 스텁(볼트 정체성·사용자 영역 안내) / AGENTS.md(타 에이전트용 생성 산출물)**.

1. **rules 설치**: `.claude/rules/` 디렉토리를 만들고 `${CLAUDE_PLUGIN_ROOT}/assets/templates/rules/`의 `vault-*.md` 6개(architecture·linking·frontmatter·workflow·collab·browser)를 그대로 복사하라(치환 불필요 — 엔진 규칙은 의도적으로 볼트 무관 내용만 담는다). 각 파일 첫 줄의 `engine=` 스탬프는 유지하라(/vault-upgrade의 교체 판단 기준).
2. **CLAUDE.md 스텁 append**: 루트 `CLAUDE.md`에 `agentic-vault:begin` 마커가 이미 있으면 건너뛰어라(중복 방지). `CLAUDE.md`가 존재하면 파일 끝에 빈 줄 하나를 두고 치환된 `${CLAUDE_PLUGIN_ROOT}/assets/templates/CLAUDE-vault-stub.md` 내용 전체를 append하라(Edit — 기존 내용을 절대 삭제·수정하지 마라). 존재하지 않으면 그 내용만으로 새로 생성하라(Write).
3. **AGENTS.md 생성**: 루트에 `AGENTS.md`가 없을 때만 생성하라. `${CLAUDE_PLUGIN_ROOT}/assets/templates/AGENTS-vault-stub.md`의 `{{VAULT_NAME}}`을 치환한 내용 전체를 먼저 쓰고, 설치된 rules 6개의 본문을 **architecture → linking → frontmatter → workflow → collab → browser** 순서로 빈 줄을 사이에 두고 이어 붙인다. 각 rule의 맨 앞 `agentic-vault:rule engine=` HTML 주석 블록만 제거하고 본문은 그대로 보존한다. 스텁의 `agentic-vault:generated` 소유권 마커를 유지한다. `CLAUDE-vault-stub.md`를 AGENTS에 복사하거나 플러그인 설치 절대경로를 박아 넣지 마라. 이 전용 스텁은 사용자 규칙을 루트 `CLAUDE.md`의 관리 마커 밖에서 안전하게 읽도록 안내한다. 이미 AGENTS.md가 존재하면 내용과 소유권을 그대로 유지하고 "/vault-upgrade가 재생성 경로"라고 한 줄 안내하라(Codex 표기는 `$agentic-vault:agentic-vault upgrade`).

## 4-1. 도구 어댑터 (선택 — 사용자 승인 후에만)

선택 기능이다. 설치된 도구에 맞춘 볼트 조항을 제안할 뿐 엔진 규칙을 바꾸지 않는다. 이 절에서 제안하는 어댑터는 Aside(AI 브라우저 CLI) 하나다. deny zone 가드는 4-2에서 따로 묻는다.

- `python "${CLAUDE_PLUGIN_ROOT}/skills/agentic-vault/scripts/vault_adapters.py" --vault . --format json`을 실행해 `adapters.aside`를 읽는다. 읽기 전용 진단이며 아무것도 설치하지 않는다.
- `actions`에 `offer_install`이 없으면 이 단계를 조용히 건너뛴다. 브라우저 도구는 사용자가 나중에 CLAUDE.md에 정한다(vault-browser 규칙 1).
- 있으면 "Aside CLI가 설치되어 있습니다. Aside를 이 볼트의 유일한 브라우저 도구로 정하는 어댑터를 켤까요? (CLAUDE.md 조항과 운영 가이드 노트를 추가하고, Windows에서는 기동할 때 새 창을 바로 최소화하고 포커스를 돌려주는 도우미도 설치합니다)"를 묻는다. 거부하거나 답이 없으면 아무것도 설치하지 않는다.
- 승인하면 아래 순서로 진행한다. 원본은 `${CLAUDE_PLUGIN_ROOT}/assets/adapters/aside/`에 있다.
  1. **CLAUDE.md 조항:** `browser-clause.md` 전체를 루트 `CLAUDE.md` 끝에 빈 줄 하나를 두고 append한다. `agentic-vault:begin`~`end` 관리 블록 **밖**에 둔다. `agentic-vault:adapter aside begin` 마커가 이미 있으면 건너뛴다. 기존 내용은 삭제·수정하지 않는다. CLAUDE.md에 다른 브라우저 도구 조항이 이미 있으면 append하지 말고 두 조항을 보여 주고 어느 쪽을 쓸지 묻는다.
  2. **기동 도우미(Windows만):** `platform`이 `windows`면 `aside-up.ps1`을 `00-meta/scripts/aside-up.ps1`로 바이트 그대로 복사한다(`agentic-vault:adapter aside-up engine=` 스탬프 보존). 다른 플랫폼에서는 복사하지 않고, 조항의 macOS·Linux 줄이 적용된다고 알린다.
  3. **운영 가이드 노트:** `20-knowledge/tools/Aside CLI 운영 가이드.md`가 없을 때만 `operations-guide.md`의 `{{DATE}}`를 치환해 생성하고 index의 도구 절에 서술 규격대로 등록한다. 프로젝트 decisions 노트가 있으면 "브라우저 도구 = Aside" 결정을 ADR로 남긴다. 이 노트의 「엔진 개발 실측」 표는 참고용이다. 이 기기에서 실행해 본 뒤 「이 볼트의 실측」 표를 채우고 `status: active`로 바꾸라고 안내한다.
  4. **자동 기동 훅(Claude Code·Windows만, 따로 확인):** `settings-hooks.json`을 보여 주고 "aside 명령 앞에서 기동 도우미를 자동으로 실행하는 훅을 이 기기의 `.claude/settings.local.json`에 병합할까요?"를 따로 묻는다. 훅은 기기마다 다르므로 기본 병합 대상은 공유되지 않는 `settings.local.json`이다. 공유 `.claude/settings.json`에 넣으려면 이유를 설명하고 따로 확인받는다. 거부하거나 답이 없으면 병합하지 않는다. 승인하면 JSON을 파싱해 `hooks.PreToolUse` 배열에 이 그룹을 추가한다. `aside-up.ps1`을 부르는 훅이 이미 있으면 건너뛰고, 기존 키와 훅은 모두 보존한다. 폴더 동기화(OneDrive 등)를 쓰는 볼트는 local 파일도 다른 기기로 퍼진다는 점을 알린다. 훅은 `if` 조건(`Bash(aside *)`·`PowerShell(aside *)`) 때문에 aside 명령에서만 실행되고, 도우미도 훅 입력을 다시 확인해 명령 위치에 aside가 없으면 곧바로 끝낸다. 결과와 상관없이 명령을 막지 않는다. 훅 명령은 작은따옴표로 감싼 `-Command` 안에서 `$env:CLAUDE_PROJECT_DIR`를 PowerShell이 풀도록 되어 있어 Git Bash·PowerShell 어느 훅 셸에서도 같은 경로를 가리킨다. 이 형태를 고치지 마라. Codex에서는 이 단계를 생략하고 조항의 기동 절차를 따르게 한다.
- 끝나면 같은 진단을 다시 실행해 `clause.state=present`를 확인한다. Windows에서는 `helper.state=current`도, 훅을 병합했다면 `hook.state=configured`도 확인한다.

## 4-2. deny zone 가드 (선택 — Claude Code 전용, 따로 승인한 경우에만)

선택 기능이다. Read·Grep·Glob·Edit·Write·NotebookEdit·Bash·PowerShell·Monitor 호출이 deny zone을 가리키면 PreToolUse 훅이 `deny`로 막거나 `ask`로 사용자 확인을 받게 하는 가드 템플릿을 설치한다. `allow`는 내지 않으므로 권한을 넓히지 않는다. 가드이지 샌드박스가 아니며 파일 시스템 권한을 바꾸지 않는다. 기본으로는 설치하지 않는다.

- **Codex에서는 이 단계를 생략한다.** Claude Code 전용 템플릿이다(Codex는 훅 모델이 다르다).
- `python "${CLAUDE_PLUGIN_ROOT}/skills/agentic-vault/scripts/vault_adapters.py" --vault . --format json --offer-deny-guard`를 실행해 `adapters.deny_guard`를 읽는다. 읽기 전용 진단이며 아무것도 설치하지 않는다. `--offer-deny-guard`는 이 단계에서만 붙인다(`/vault-doctor`·`/vault-upgrade`는 가드를 제안하지 않는다).
- `actions`에 `offer_deny_guard`가 없으면 묻지 않는다. `state`가 `absent`가 아니면 이미 일부가 있으므로 상태만 한 줄로 보고하고, `hook.unreadable`에 `.claude/settings.local.json`이 있으면(읽을 수 없거나 링크·정션을 거침) 병합할 수 없다고 보고한다.
- 있으면 4-1의 Aside 질문과 **따로** 묻는다: "deny zone 가드를 켤까요? Read·Grep·Glob·Edit·Write·NotebookEdit·Bash·PowerShell·Monitor 호출이 deny zone을 가리키면 막거나(deny) 확인을 받습니다(ask). 가드 스크립트 두 개를 `00-meta/scripts/`에 복사하고 이 기기의 `.claude/settings.local.json`에 훅을 병합합니다. 대상 도구를 부를 때마다 Python 시작 시간(약 0.5초)이 더 들고, 샌드박스가 아니어서 실행된 프로그램이 스스로 여는 파일 같은 경로는 막지 못합니다." 거부하거나 답이 없으면 아무것도 복사·병합하지 않는다.
- 승인하면 아래 순서로 진행한다. 원본은 `${CLAUDE_PLUGIN_ROOT}/assets/adapters/deny-guard/`에 있고, 판정표·한계·끄는 법은 같은 폴더의 `guide.md`에 있다.
  1. **python 확인:** 훅은 PATH의 `python`을 셸 없이 실행한다. `python -c "import sys; print(sys.version)"`이 3.10 이상을 출력하는지 확인한다. 실패하거나 낮으면 병합하지 말고 `guide.md` 「켜는 법」 1의 대안(python.exe 절대 경로, `py -3`)을 보여 주고 어느 쪽으로 바꿀지 다시 묻는다. Claude Code v2.1.295 이상에서는 훅이 `python`을 시작하지 못하면 대상 도구 호출이 모두 막힌다.
  2. **스크립트 복사:** `deny-guard.py`와 `ps-parse.ps1`을 `00-meta/scripts/deny-guard.py`·`00-meta/scripts/ps-parse.ps1`로 바이트 그대로 함께 복사한다(폴더가 없으면 만든다). 첫 줄의 `agentic-vault:adapter deny-guard engine=`·`agentic-vault:adapter ps-parse engine=` 스탬프를 지우지 않는다.
  3. **훅 병합:** `settings-hooks.json`을 보여 주고 JSON을 파싱해 `.claude/settings.local.json`의 `hooks.PreToolUse` 배열에 이 그룹을 추가한다(파일이 없으면 이 내용으로 만든다). 기존 키와 훅은 모두 보존하고, `deny-guard.py`를 부르는 훅이 이미 있으면 건너뛴다. 공유 `.claude/settings.json`에는 넣지 않는다(python 경로가 기기마다 다르다). `matcher`·`"onFailure": "block"`·`${CLAUDE_PROJECT_DIR}` 경로를 고치지 말고 `if` 필터를 더하지 마라. 1에서 실행기를 바꾸기로 했으면 그것만 `command`·`args`에 반영한다. 폴더 동기화를 쓰는 볼트는 local 파일도 다른 기기로 퍼진다는 점을 알린다.
  4. **확인:** 같은 진단을 `--offer-deny-guard` 없이 다시 실행해 `deny_guard.state=installed`, `guard.state`·`parser.state`=`current`, `hook.state=configured`를 확인한다. 끄는 법(`.claude/settings.local.json`에서 `deny-guard.py`를 부르는 그룹을 지운다)과, Claude Code v2.1.295 미만에서는 가드가 충돌하거나 시간을 넘기면 호출이 그대로 진행된다는 점(fail-open)을 한 줄씩 알린다. 훅 반영을 위해 세션 재시작을 권한다(9단계).
- 이 세션에 훅이 곧바로 적용되면 이후 단계(5단계 권한 병합, 6단계 초기 커밋에서 구역 폴더의 `.gitkeep`을 이름으로 스테이징하는 명령)가 `ask`·`deny`를 받을 수 있다. 우회하지 말고 결과를 그대로 보고한다.
- 가드를 켜면 엔진 작업 흐름 세 곳이 달라진다는 점을 한 줄로 알린다: `/vault-process-inbox`의 격리 이동과 `/vault-lint`의 노화 문서 아카이브 이동은 PowerShell `Move-Item`이 막히므로 Bash 도구의 `mv -n`(이미 추적 중인 파일은 `git mv`)으로 하고, 구역으로 옮긴 파일을 이름으로 스테이징하는 `git add`(`/vault-session-end` 7단계)는 `deny`이므로 `git mv`로 옮기거나 구역 밖 상위 폴더(`git add 10-inbox`)를 스테이징한다. 자세한 것은 `guide.md` 「한계」에 있다.

## 4-3. 교훈 단서 훅 (선택 — Claude Code 전용, 따로 승인한 경우에만)

선택 기능이다. 교훈 대장의 표지에 적은 단서(`cues`)가 도구 호출과 맞으면 PreToolUse 훅이 hint는 사실문으로 `additionalContext`에 넣고, guard는 세션당 1회 `deny`로 낸다. `allow`는 내지 않는다. `onFailure`를 쓰지 않으므로 훅이 실패하면 호출은 그대로 진행된다. 권고이며 차단 보장이 아니다. 기본으로는 설치하지 않는다.

- **Codex에서는 이 단계를 생략한다.** Claude Code 전용 템플릿이다.
- `python "${CLAUDE_PLUGIN_ROOT}/skills/agentic-vault/scripts/vault_adapters.py" --vault . --format json --offer-lesson-cues`를 실행해 `adapters.lesson_cues`를 읽는다. 읽기 전용 진단이며 아무것도 설치하지 않는다. `--offer-lesson-cues`는 이 단계에서만 붙인다.
- `actions`에 `offer_lesson_cues`가 없으면 묻지 않는다. 새 볼트의 대장에는 아직 단서가 없으므로 지금 켜도 효과가 없다는 점을 함께 말한다.
- 있으면 앞 단계들과 **따로** 묻는다: "교훈 단서 훅을 켤까요? 대장에 적은 단서가 도구 호출과 맞으면 그 교훈을 호출 옆에 사실문으로 붙이고, guard로 표시한 단서는 세션당 한 번 호출을 막습니다. 훅 스크립트 하나를 `00-meta/scripts/`에 복사하고 이 기기의 `.claude/settings.local.json`에 훅을 병합합니다. 대상 도구를 부를 때마다 Python 시작 시간이 더 들고, 힌트는 이미 낸 호출을 바꾸지 못하며 효과는 측정되지 않았습니다." 거부하거나 답이 없으면 아무것도 복사·병합하지 않는다.
- 승인하면 아래 순서로 진행한다. 원본은 `${CLAUDE_PLUGIN_ROOT}/assets/adapters/lesson-cues/`에 있고, 단서 형식·한계·끄는 법은 같은 폴더의 `guide.md`에 있다.
  1. **스크립트 복사:** `lesson-cues.py`를 `00-meta/scripts/lesson-cues.py`로 바이트 그대로 복사한다. 첫 줄의 `agentic-vault:adapter lesson-cues engine=` 스탬프를 지우지 않는다.
  2. **훅 병합:** `settings-hooks.json`을 보여 주고 JSON을 파싱해 `.claude/settings.local.json`의 `hooks.PreToolUse` 배열에 이 그룹을 추가한다. 기존 키와 훅은 모두 보존하고, `lesson-cues.py`를 부르는 훅이 이미 있으면 건너뛴다. `"onFailure": "block"`을 더하지 마라.
  3. **목록 컴파일:** 대장에 단서가 있으면 `python "${CLAUDE_PLUGIN_ROOT}/skills/agentic-vault/scripts/vault_lesson_cues.py" --vault . build --write`로 `00-meta/lesson-cues.json`을 만든다. 대장을 고친 뒤에는 다시 실행해야 훅에 반영된다.
  4. **확인:** 같은 진단을 `--offer-lesson-cues` 없이 다시 실행해 `lesson_cues.state=installed`, `script.state=current`, `hook.state=configured`를 확인한다. 끄는 법(`.claude/settings.local.json`에서 `lesson-cues.py`를 부르는 그룹을 지운다)을 한 줄로 알린다.

## 5. 권한 병합 (사용자 확인 후에만)

- **Claude Code 전용 단계다.** Codex에서 시작한 초기화는 생략한다. 사용자가 Claude Code 권한 설정도 명시적으로 요청한 경우에만 아래 절차를 적용한다. 이 deny 블록을 Codex 권한 설정으로 변환하지 마라.
- `${CLAUDE_PLUGIN_ROOT}/assets/templates/settings-permissions.json`의 deny 블록을 사용자에게 보여주고 "deny zone 읽기 차단 권한을 `.claude/settings.json`에 병합할까요?"를 물어라.
- **승인 시**: `.claude/settings.json`이 있으면 JSON을 파싱해 `permissions.deny` 배열에 **없는 항목만 추가**하라(기존 항목·다른 키는 전부 보존, 중복 금지). 파일이 없으면 이 블록만으로 새로 생성하라.
- **거부 시**: 건너뛰고, deny zone 보호가 CLAUDE.md 행동 계약(산문 규칙)만으로 동작함을 한 줄로 알려라.

## 6. git init 제안

- 이미 git 리포지토리면(`git rev-parse --show-prefix`가 오류 없이 끝나면) `git init`과 첫 커밋은 건너뛰고, 아래 무결성 게이트를 켤지만 물어라. 예라고 답하지 않으면 켜지 말고 커밋 검사가 없다고 보고하라.
  - 물을 때 함께 알려라: 켜면 **저장소 전체**에 걸린다. 네트워크 push가 모두 막히고, `.git/hooks`에 있던 훅은 돌지 않으며, 볼트 설정이 커밋되기 전에는 다른 커밋도 막힌다(켠 뒤 볼트 파일을 커밋할지 물어라).
  - 그 출력이 빈 줄이 아니면(예: `notes/`) 볼트는 더 큰 저장소의 하위 폴더다. git은 훅을 저장소 맨 위부터 찾으므로 아래 3의 `core.hooksPath` 값 앞에 그 출력을 붙여라(예: `notes/00-meta/scripts/git-hooks`). 붙이지 않으면 오류 없이 검사만 빠진다.
- 아니면 "로컬 git 버전관리를 켤까요? (권장 — 노트를 잘못 편집했을 때의 유일한 복구 수단)"을 물어라.
- **승인 시**: `git init` → 아래 내용으로 `.gitignore` 생성 → 지금까지 생성한 파일만 스테이징해 초기 커밋(`-A` 남발 금지, 기존 무관 파일 포함 주의):

```gitignore
# agentic-vault: 지식 노트(.md) 중심 추적 — 바이너리·비밀·자동생성물 제외
90-assets/
.obsidian/
**/.env
.claude/settings.local.json
00-meta/health-report.md
00-meta/scratch/step_archive/
00-meta/.agentic-vault/runtime/
__pycache__/
*.pptx
*.pdf
*.docx
*.xlsx
*.png
*.jpg
*.zip
```

- **첫 커밋의 이름·메일:** 커밋하기 전에 `git config user.name`과 `git config user.email`을 실행해 값이 있는지 확인하라. 하나라도 비어 있으면 로그인 계정·PC 사용자 이름·다른 저장소의 값을 스스로 가져다 쓰지 말고 무엇을 넣을지 사용자에게 물은 뒤, 답한 값을 이 볼트에만 설정하라(`git config user.name "<이름>"`, `git config user.email "<메일>"` — `--global`은 붙이지 않는다). 사용자가 지금 정하지 않으면 파일은 스테이징한 채로 두고, 첫 커밋이 아직 남아 있다는 것과 마치는 방법(위 두 명령으로 설정한 뒤 `git commit -m "볼트 초기화"`)을 알려라.
- **원격 push는 권하지 마라.** 볼트에는 기밀 노트가 쌓일 수 있으므로, 원격 도입은 사용자가 기밀 여부를 점검한 뒤 별도로 결정할 사안이라고 한 줄로만 안내하라(로컬 전용 권고).
- **git 무결성 게이트 설치** (git을 켠 경우에만): 아래 순서를 지켜 엔진과 훅을 설치하라. 앞 단계가 실패하면 뒤 단계를 실행하지 않는다.
  1. `python "${CLAUDE_PLUGIN_ROOT}/skills/agentic-vault/scripts/vault_install_state.py" copy-check --vault . --apply --format text`를 실행한다. 커밋 검사에 필요한 파일만 복사하고, 쓴 내용을 다시 읽어 원본과 대조한다. 종료 코드가 0이 아니면 출력한 이유를 보고하고 활성화하지 않은 채 fail-closed로 중단한다. 다른 스크립트를 손으로 더 복사하지 마라.
  2. 이 명령은 검사기 `${CLAUDE_PLUGIN_ROOT}/skills/agentic-vault/scripts/vault_healthcheck.py`와 검사기가 불러오는 파일을 먼저 `00-meta/scripts/`에 쓰고(검사기는 `00-meta/scripts/vault_healthcheck.py`), 그 뒤에만 `${CLAUDE_PLUGIN_ROOT}/assets/git-hooks/`의 `pre-commit`·`pre-merge-commit`·`pre-push`를 `00-meta/scripts/git-hooks/`에 쓴다. LF 줄바꿈, `engine=` 스탬프, 훅의 실행 권한도 명령이 지킨다. `00-meta/.agentic-vault/runtime/`와 `__pycache__/` 줄은 기존 `.gitignore`에도 없을 때만 추가한다.
  3. `git config --get core.hooksPath`의 유효 설정을 확인한다. 값이 없으면 `git config core.hooksPath 00-meta/scripts/git-hooks`(하위 폴더 볼트는 위에서 앞부분을 붙인 값)로 활성화하고, 이미 같은 값이면 유지한다. **다른 `core.hooksPath` 값**이 있으면 그 값을 보여주고 교체해도 되는지 **명시적 확인**을 받은 경우에만 위 활성화 명령을 실행한다. 거부하거나 답이 불명확하면 기존 값을 유지한다.
- 설치 효과를 한 줄로 안내하라: pre-commit은 설치된 Python staged 검사기로 Git index의 프런트매터·YAML 위키링크·삭제 백링크를 검사하고 검사기의 종료 코드를 그대로 반환하며, 검사기나 Python이 없으면 fail-closed로 차단한다. pre-merge-commit은 `git merge`가 만드는 커밋을 같은 검사로 막는다. pre-push는 기존 로컬 전용 정책대로 원격 push를 차단한다(세 훅 모두 `--no-verify` 명시 우회 가능).

## 7. 검증 (healthcheck)

- 먼저 설치한 파일을 기록한다(git을 켜지 않았어도 한다): `python "${CLAUDE_PLUGIN_ROOT}/skills/agentic-vault/scripts/vault_install_state.py" record --vault . --format text`. 복사한 rules·AGENTS.md·검사기·훅의 해시가 `00-meta/.vault-install-state.json`에 남아, 나중에 업그레이드하거나 지울 때 사용자가 고친 파일을 알아본다.
- `python "${CLAUDE_PLUGIN_ROOT}/skills/agentic-vault/scripts/vault_healthcheck.py" --vault .`를 실행하라.
- 스크립트가 그 경로에 없으면 `${CLAUDE_PLUGIN_ROOT}/skills/agentic-vault/scripts/`에서 이름에 healthcheck가 들어간 .py를 찾아 같은 인자로 실행하라. 그래도 없으면 검증을 건너뛰되 그 사실을 보고하고 `/vault-lint`로 추후 검증을 안내하라.
- exit code가 0이 아니면 `00-meta/health-report.md`를 읽고 이 명령이 만든 파일의 치명 위반(대개 플레이스홀더 치환 누락·프런트매터 오류)을 즉시 수정한 뒤 재실행해 0을 확인하라. 이미 있던 노트의 위반은 고치지 말고 수만 보고한다. 커밋 검사를 켰으면 그 노트를 건드린 커밋은 속성을 다 채울 때까지 막힌다고 함께 알려라.
- 출력에 `읽기 실패`가 있으면 `00-meta/health-report.md` 14절에서 `UTF-8이 아님`·`UnicodeDecodeError` 파일을 세어 알려라. 커밋 검사를 켰으면 어느 폴더든 UTF-8로 다시 저장할 때까지 그 파일의 커밋이 막힌다. 인계 노트가 그러면 세션에 깨져 나오니 다시 저장할지 물어라.

## 7-1. 백업 위치 (선택 — 답을 받은 뒤에만)

- "볼트 밖(가능하면 다른 디스크)에 백업 사본을 둘 폴더를 정할까요? 정하지 않으면 백업은 꺼져 있습니다."를 한 번만 물어라.
- 폴더를 답하면 그 디스크가 연결되어 있고 같은 이름의 파일이 없는지 확인한 뒤, 절대 경로를 `00-meta/vault-config.json`의 `backup_target`에 적고(경로는 `/`로 구분한다) `python "${CLAUDE_PLUGIN_ROOT}/skills/agentic-vault/scripts/backup_vault.py" --vault . --preview`를 실행하라. 파일 수만 세고 사본은 만들지 않는다. 종료 코드가 0이 아니면 백업할 수 없으니 값을 다시 비우고 그 사실을 알려라. 볼트 안 폴더와 볼트를 품은 상위 폴더는 쓸 수 없다.
- 거부하거나 답이 없으면 빈 값으로 두고, 나중에 이 값을 적으면 켜진다고 알려라.

## 8. 첫 로그 기록

`00-meta/log.md` 목록의 최상단에 첫 항목을 기록하라(템플릿의 "(아직 항목이 없다…)" 안내줄은 삭제):

```
- <YYYY-MM-DD HH:MM> | Claude | [ops] 볼트 초기화 — /vault-init로 표준 트리·템플릿 스캐폴딩 (<볼트명>)
```

## 9. 완료 보고

사용자에게 보고하라: ① 생성된 트리 요약(디렉토리 수·파일 수) ② 수행/생략된 선택 단계(프로젝트 미니볼트·도구 어댑터·deny zone 가드·권한 병합·git·백업 위치) ③ healthcheck 결과와, 이미 노트가 있던 디렉토리면 그대로 쓰기로 한 노트와 커밋의 속성 검사가 읽지 않는 폴더(`frontmatter_roots` 밖) ④ 다음 단계 안내 — 권한·훅 반영을 위해 세션 재시작 권장, 첫 지식은 `10-inbox/`에 수집한 뒤 볼트 명령(`/vault-*`, Codex는 `$agentic-vault:agentic-vault <작업>`)으로 처리, 세션 시작 시 이미 주입된 컨텍스트를 재사용하고 없으면 검증·예산이 적용된 session-start 절차로 복원. Codex의 플러그인 훅은 `/hooks`에서 현재 정의를 검토하고 신뢰한 뒤 실행된다.
