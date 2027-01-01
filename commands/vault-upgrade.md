---
description: 기존 볼트를 현재 엔진 기능으로 업그레이드 — 레거시 검사 범위를 보존하며 누락된 템플릿·설정 키·git 훅·anchor를 멱등 설치
---

# /vault-upgrade — 기존 볼트 업그레이드

기존 볼트에 이 플러그인 버전의 기능을 설치하라. **멱등(idempotent)**: 이미 있는 것은 건너뛰고, 기존 사용자 파일·값은 덮어쓰지 않으며, 아래 호환 범위 키 예외를 뺀 누락분과 명확히 식별되는 구버전 엔진 소유 파일만 절차대로 갱신한다. `/vault-init`이 새 볼트용이라면 이 명령은 살아 있는 볼트용이다.

## 0. 볼트 판별

- `00-meta/` 디렉토리가 없으면: "볼트 구조(00-meta/)가 없습니다 — 새 볼트는 /vault-init을 사용하세요." 안내 후 종료.
- `00-meta/`는 있는데 `00-meta/vault-config.json`이 **없으면** (플러그인 이전에 수제작한 볼트): 볼트의 기존 구조를 탐지해(hot·handoff·index·log 노트의 실제 경로를 grep/glob로 확인) 템플릿 `${CLAUDE_PLUGIN_ROOT}/assets/templates/vault-config.json` 기반으로 생성을 **제안**하라. 탐지한 경로를 채워 보여주고 사용자 확인 후 생성한다.

### 경고를 치명 오류로 승격한 볼트의 사전 점검

설정의 `warning_policy.levels`에 `fatal`이 있을 때만 엔진 교체 전에 확인한다.
새 플러그인에서 `python "${CLAUDE_PLUGIN_ROOT}/skills/agentic-vault/scripts/vault_warning_policy.py" --certificate`를
실행해 현재 `warning_policy.certificate`와 비교한다. 두 인증서가 같으면 기존 등급을 유지한다.
검증 실패나 인증서 불일치가 있으면 해당 엔진 교체를 보류하고 원인을 보고한다.
특히 v0.71.0 이하와 v0.72.0 이상 사이에서는 `checker_sha256`이 바뀐다.

이 경우 기존 승격 항목을 기록하고 사용자가 승인한 범위에서만 일시적으로 `warning`으로 되돌린다.
공유 볼트의 모든 호스트에 같은 버전을 설치하고 `00-meta/scripts/`는 3번의 `copy-check --apply`로 맞춘 뒤,
각 사본의 `vault_warning_policy.py --certificate`로 정상 사례를 다시 검사한다. 인증서는 검사기 파일 7개와
`resources/lint-benign-v1.json`의 바이트만 묶으므로 볼트에 있는 `vault_healthcheck.py`의 버전 글자는 달라도 된다.
`false_positives`가 0이고 모든 사본의 인증서가 일치하면 새 인증서를 기록하고 승인받은 원래
항목만 다시 승격한다. 승인이나 필요한 사본이 없으면 설정과 해당 엔진을 유지하고 대기 항목에 적는다.

## 1. 업그레이드 체크리스트 (누락분만, 순서대로)

각 항목을 검사하고 상태를 기록하라: `이미 있음(건너뜀)` / `추가함` / `사용자 거부` / `승인 대기(기존 유지)`.
먼저 `python "${CLAUDE_PLUGIN_ROOT}/skills/agentic-vault/scripts/vault_install_state.py" copy-check --vault . --format json`을 한 번 실행한다(읽기 전용). 1-1·3번의 엔진 파일 비교는 이 답의 `found`를 쓴다. `files`는 커밋 검사에 필요한 파일이고 `other_engine_files`는 볼트에 있는 rules·AGENTS.md·어댑터다. `identical`은 내용이 원본과 같다는 뜻이며 **스탬프의 버전 글자만 다른 파일도 여기에 든다**. 이런 파일은 교체하지도 묻지도 않는다(rules를 바꿨으면 AGENTS.md는 1-1대로 다시 만든다).

1. **vault-config 일반 누락 키 보충**: 템플릿 vault-config.json과 현재 파일을 키 수준에서 대조해 **없는 키만** 기본값으로 추가하라(Edit — 기존 키의 값은 절대 변경 금지). 대표 누락: `rules_dir`·`rules_max_lines`(v0.7.0), `hot_max_tokens`·`handoff_max_tokens`(v0.8.0), `gates`(v0.13.0). `stale_days`와 `index_scopes`는 템플릿에 없는 선택 키이므로 추가하지 마라. 없으면 노화 검사는 꺼져 있고(`stale_days` 0), 인덱스 등록 검사는 메타 폴더와 journal 노트를 뺀 전체를 본다. 사용자가 이 동작을 바꾸려 할 때만 값을 물어 넣어라.
   - `enums.status`에 `withdrawn`이나 `superseded`가 없으면 그 상태를 적은 노트의 커밋이 막힌다. 승인받아 두 값을 더한다.
   - **호환 범위 키 예외**: `frontmatter_roots`와 `frontmatter_exempt_paths`는 단순 기본값이 아니라 레거시 full 모드의 검사 범위를 선택하는 부재 marker다. 두 키를 일반 누락 키 보충에서 제외하라. 기존 config에 둘 중 하나라도 없으면 그 부재를 그대로 보존하고, 다른 키가 이미 있더라도 빠진 키를 자동 추가하지 마라.
   - `frontmatter_exempt_paths`가 없고 `fm_exempt_zones`가 있으면 기존 키가 호환 alias로 계속 적용된다. 템플릿 기본 `frontmatter_exempt_paths`를 넣어 alias를 가리지 마라.
   - 두 키 중 빠진 키를 추가하는 작업은 별도 **검사 범위 마이그레이션**이다. 추가 전 현재 full 모드의 유효 범위와 템플릿 값을 적용한 뒤의 범위를 비교해 보여주고, 범위가 넓어지거나 좁아지는 경로와 기존 alias 대체 여부를 설명하라. 그 뒤 사용자가 해당 키 추가를 명시적으로 승인한 경우에만 추가하고, 거부하거나 답이 없으면 config를 그대로 유지하라.
1-1. **행동 계약 rules 구조 (v0.6.0+)** — 3단계로 검사하라:
   - **rules 설치/교체**: `.claude/rules/vault-*.md` 6종(architecture·linking·frontmatter·workflow·collab·browser)이 없으면 `${CLAUDE_PLUGIN_ROOT}/assets/templates/rules/`에서 복사하라. 있으면 `other_engine_files`의 `found`로 판정하라. 고치지 않은 이전 버전(`older_version`·`recorded`)은 원본으로 **통째로 교체**하라(엔진 소유 파일 — 아래 안전 규칙의 명시적 예외). 고친 파일(`differs`·`modified_by_user`)은 첫 줄의 `engine=` 스탬프가 **대응하는 원본 템플릿 파일의 스탬프**보다 낮을 때만, 템플릿에 없는 로컬 추가분을(말만 바뀐 엔진 문장은 빼고) 사용자에게 보여주고 CLAUDE.md로 옮길지 물어본 뒤 교체하라. 나머지는 그대로 둔다. 전체 플러그인 버전이나 prerelease 문자열로 rules 버전을 추정하지 마라.
   - **구판 모놀리스 마이그레이션**: 루트 CLAUDE.md의 `agentic-vault:begin`~`end` 마커 사이에 상세 규칙 섹션(`## 볼트 아키텍처 맵`, `## Hard Rules:` 등)이 남아 있으면 구판(v0.5.x 이하) 설치다. **사용자 확인 후** 마이그레이션하라: ①마커 사이 내용을 rules 템플릿 5종과 대조해 **볼트 고유 추가·수정분을 식별**하고(예: 프로젝트명·SSOT 규칙·커스텀 deny 경로) ②마커 사이를 치환된 `CLAUDE-vault-stub.md` 내용으로 교체하되 ③식별한 볼트 고유분은 마커 **밖**(CLAUDE.md 본문, "볼트 고유 규칙" 섹션 신설)으로 보존 이동하라. 고유분인지 엔진 표준인지 판단이 서지 않는 줄은 **삭제하지 말고 보존 쪽을 택하라**. 마이그레이션 전 CLAUDE.md 원본을 `00-meta/scratch/step_archive/CLAUDE-premigration-<날짜>.md`로 백업하라.
   - **AGENTS.md 생성/재생성**: AGENTS.md가 없으면 생성하고, `agentic-vault:generated` 주석이 있으면 생성 산출물로 재생성하라. 입력은 `${CLAUDE_PLUGIN_ROOT}/assets/templates/AGENTS-vault-stub.md`의 `{{VAULT_NAME}}`을 현재 볼트명으로 치환한 내용 전체와 설치된 rules 6개 본문이다. **architecture → linking → frontmatter → workflow → collab → browser** 순서로 빈 줄을 두고 연결하며, 각 rule의 맨 앞 `agentic-vault:rule engine=` HTML 주석 블록만 제거한다. 스텁의 소유권 마커와 사용자 CLAUDE.md 관리 블록 밖을 안전하게 읽으라는 안내를 유지한다. Claude 전용 스텁을 재사용하거나 설치 절대경로를 넣지 마라. 기존 생성 파일에 사용자 추가·수정분이 보이면 먼저 CLAUDE.md 관리 마커 밖으로 보존 이동하는 변경안을 확인하고, 판단이 불명확하면 원본을 유지한다. 주석 없는 AGENTS.md(수제작)가 있으면 덮어쓰지 말고, 생성판으로의 전환 여부를 사용자에게 물어라(수제작 내용 중 rules에 없는 것은 CLAUDE.md 관리 마커 밖으로 보존 이동 대상).
2. **교훈 대장**: `00-meta/lessons.md`가 없으면 템플릿 `lessons.md`를 `{{DATE}}` 치환해 생성하라 — 자기개선 루프가 이 파일 존재로 켜진다. 이미 있는데 `## 기각 대장` 섹션이 없으면(v0.8.2 이하 생성분) 두 가지를 함께 하라 — 하나만 하면 파일이 자기모순이 된다: ①템플릿의 `## 기각 대장` 섹션을 파일 끝에 멱등 추가 ②`## 규칙` 섹션의 구판 보일러플레이트를 신판으로 정합 — 구판 문장 "기각하면 … 다시 제안하지 않는다"와 구판 형식 줄(상태 enum에 `검증중`·`롤백` 없음)을 템플릿의 해당 줄로 치환하고, 없는 규칙 불릿(승격 검증·하위 호환)을 추가하라. `## 규칙`·형식 줄은 엔진 보일러플레이트라 이 치환이 비파괴 계약의 예외이며, **`## 대장` 이하의 교훈·기각 데이터 줄은 절대 건드리지 마라.** 사용자가 규칙 섹션을 로컬 수정한 흔적(템플릿 구판과도 다른 문구)이 보이면 자동 치환하지 말고 diff를 보여주고 물어라.
3. **git 무결성 게이트** (볼트가 git 저장소일 때만): 위에서 실행한 `copy-check`의 `files`로 판정하라. 원본은 `${CLAUDE_PLUGIN_ROOT}/skills/agentic-vault/scripts/vault_healthcheck.py`와 검사기가 불러오는 파일, `${CLAUDE_PLUGIN_ROOT}/assets/git-hooks/`의 `pre-commit`·`pre-merge-commit`·`pre-push`이고, 설치 대상은 `00-meta/scripts/`와 `00-meta/scripts/git-hooks/`다. 모든 diff는 비밀값이 없는 엔진 파일끼리만 산출한다.
   - **누락**(`missing`)과 **설치 버전이 낮음**(`older_version`·`recorded`): 낮은 파일은 이전 릴리스가 배포한 내용 그대로라 로컬 수정이 없다. 추가·교체할 목록을 보여주고 아래 명령으로 복사한다.
   - **내용이 동일**(`identical`): `이미 있음(건너뜀)`.
   - **로컬 수정**(`differs`·`modified_by_user`)과 **스탬프 없음**(`not_ours`·`user_owned`·`missing_engine_stamp`): 원본과의 diff를 보여주되 **자동 덮어쓰기 금지**이며 기존 파일을 유지한다. 설치 기록이 없거나 깨진 볼트에서는 v0.94.0 이후의 파일이 고치지 않았어도 `differs`로 나오니, 이때는 고친 파일이라고 단정하지 마라. 사용자가 diff를 보고 명시 승인한 파일만 `--replace-changed <경로>`를 붙여 교체한다. 검사기 쪽 파일이 하나라도 이렇게 남으면 버전이 섞이지 않도록 명령이 아무것도 복사하지 않는다.
   - **설치 버전이 높음**(`newer`): 신버전 또는 별도 배포본으로 보고 절대 다운그레이드하지 않는다. 기존 파일을 유지하고 플러그인 갱신을 안내한다.
   - 복사: 위 `copy-check`를 `--apply --format text`로 다시 실행한다. 한 파일이라도 쓰지 못하면 바꾼 파일을 되돌리고, 그 파일과 되돌리지 못한 파일을 알려 준다. 종료 코드가 0이 아니면 이유를 보고하고 hooksPath를 활성화하지 않는다.
   - 파일 처리가 끝나면 `git config --get core.hooksPath`로 유효값을 본다. 맞는 값은 `00-meta/scripts/git-hooks`이고, `git rev-parse --show-prefix`가 빈 줄이 아니면(볼트가 더 큰 저장소의 하위 폴더) 앞에 그 출력을 붙인 값이다. 맞으면 유지하고, 없으면 사용자 확인 후 `git config core.hooksPath <맞는 값>`을 실행한다. **다른 값**이면 보여주고 교체할지 **명시적 확인**을 받아라. 물을 때 저장소 전체의 네트워크 push가 막히고 `.git/hooks`의 훅은 돌지 않는다고 알려라. 승인 없이는 그대로 유지한다.
   - 효과 1줄 안내: "pre-commit은 설치된 staged 검사기의 결과를 그대로 반영하고 Python·검사기 부재 시 fail-closed, pre-merge-commit은 `git merge`가 만드는 커밋에 같은 검사, pre-push는 네트워크 push 차단(로컬 미러 허용)". 세 훅은 로컬 강제 장치이며 `--no-verify`로 명시 우회할 수 있다.
4. **handoff anchor**: `handoff_note`가 설정돼 있고 그 파일 제목 아래에 "기준 커밋(anchor)" 줄이 없으면 삽입하라 — git 볼트면 `git rev-parse --short HEAD` 값으로, 아니면 `(없음)`으로.
5. **도구 어댑터(선택)**: `python "${CLAUDE_PLUGIN_ROOT}/skills/agentic-vault/scripts/vault_adapters.py" --vault . --format json`을 실행하고 `adapters.aside.actions`(Claude Code에서는 `adapters.deny_guard.actions`도)에 따라 처리하라. 진단은 읽기 전용이다. 교체·설치는 아래 각 항목의 조건을 따르며, 사용자 승인 없이 새로 설치하는 것은 없다.
   - `offer_helper_update`: 설치된 `00-meta/scripts/aside-up.ps1`의 `agentic-vault:adapter aside-up engine=` 스탬프가 번들 원본보다 낮고 내용도 다르다. 엔진 소유 구버전이므로 원본과의 diff를 보여 주고, 릴리스 노트로 설명되지 않는 로컬 수정이 없을 때만 원본으로 교체한다. 판단이 불명확하면 기존 파일을 유지하고 `승인 대기(기존 유지)`로 기록한다.
   - `review_helper`: 스탬프가 없거나 숫자 버전이 아니거나(사용자 제작), 같은 스탬프인데 내용이 다르거나(로컬 수정), 더 높거나(다른 배포본), 읽을 수 없거나, 링크·정션을 거치는 경로다. 자동 덮어쓰기 금지 — diff만 보여 주고 기존 파일을 유지한다.
   - `offer_install`: Aside CLI가 있는데 어댑터가 없다. `/vault-init` 4-1과 같은 질문·순서로 제안만 하고, 승인할 때만 설치한다.
   - `offer_helper`·`offer_guide_note`: 조항은 있는데 도우미(Windows) 또는 운영 가이드 노트가 없다. 빠진 것만 제안한다. 가이드 노트를 만들면 index의 도구 절에 서술 규격대로 등록하고 log에 기록한다.
   - `hook_optional`: Claude Code에서 자동 기동 훅을 켤 수 있다고 한 줄만 안내한다. 병합은 `/vault-init` 4-1의 4단계와 같은 확인을 거친다(기본 대상 `.claude/settings.local.json`).
   - `review_clause`: 조항 마커가 짝이 맞지 않거나, CLAUDE.md를 읽을 수 없거나, 링크·정션을 거친다. 수정하지 말고 보고한다.
   - `review_settings`: 설정 파일을 읽을 수 없거나 훅에 문제가 있다(`hook.problems`). `"$CLAUDE_PROJECT_DIR/..."` 형태의 명령은 PowerShell 훅 셸에서 경로가 비어 드라이브 루트의 같은 이름 파일을 실행할 수 있으므로, 현재 `settings-hooks.json`의 명령으로 바꾸는 변경안을 보여 주고 승인받아 교체한다. `if` 필터가 없는 aside-up 훅도 같은 방식으로 제안한다.
   - CLAUDE.md의 Aside 조항은 볼트 소유다. 이전 판에서 볼트에 복사한 브라우저 명령도 그대로 둔다. 조항 시작 마커의 `engine=` 값은 그 조항을 넣은 엔진 판일 뿐 교체 기준이 아니다.
   - **deny zone 가드(`adapters.deny_guard.actions`, Claude Code 전용 — Codex는 건너뛴다):** 업그레이드는 가드를 새로 설치하거나 제안하지 않는다(`--offer-deny-guard`를 붙이지 않는다. 새 설치는 `/vault-init` 4-2나 `assets/adapters/deny-guard/guide.md`의 수동 병합).
     - `offer_guard_update`: 설치된 `00-meta/scripts/deny-guard.py`·`ps-parse.ps1`의 스탬프(`agentic-vault:adapter deny-guard engine=`·`agentic-vault:adapter ps-parse engine=`)가 번들 원본보다 낮고 내용도 다르다. `offer_helper_update`와 같이 diff를 보여 주고 로컬 수정이 없을 때만 교체하며, 두 파일은 같은 버전으로 함께 바꾼다.
     - `review_guard`: 스크립트가 로컬 수정·스탬프 없음·더 높음·읽기 실패·링크/정션이거나, 일부만 있다(`state=incomplete`: 스크립트만 있고 훅이 없거나, 훅만 있고 스크립트가 없거나, `ps-parse.ps1`이 없음). 자동 덮어쓰기·삭제 금지 — 상태와 diff만 보여 주고, 빠진 파일 복사나 남은 훅 그룹 제거는 사용자가 승인할 때만 한다. 훅이 있는데 `deny-guard.py`가 없으면 python이 종료 코드 2로 끝나 대상 도구 호출이 막힌다는 점을 함께 알린다.
     - `review_settings`: 가드 훅에 문제가 있거나(`hook.problems`) 설정 파일을 읽을 수 없다. 현재 `settings-hooks.json`의 그룹으로 바꾸는 변경안을 보여 주고 승인받아 교체한다.
   - **교훈 단서 훅(`adapters.lesson_cues.actions`, Claude Code 전용 — Codex는 건너뛴다):** 설치 흔적이 있을 때만 이 항목이 보고된다. 업그레이드는 이 훅을 새로 설치하거나 제안하지 않는다(새 설치는 `/vault-init` 4-3이나 `assets/adapters/lesson-cues/guide.md`의 수동 병합).
     - `offer_cues_update`: 설치된 `00-meta/scripts/lesson-cues.py`의 스탬프가 번들 원본보다 낮고 내용도 다르다. diff를 보여 주고 로컬 수정이 없을 때만 교체한다.
     - `review_lesson_cues`: 스크립트가 로컬 수정·스탬프 없음·더 높음·읽기 실패·링크/정션이거나, 스크립트와 훅 가운데 하나만 있다. 자동 덮어쓰기·삭제 금지 — 상태와 diff만 보여 주고 사용자 승인으로 처리한다.
     - `review_settings`: 훅에 문제가 있거나 설정 파일을 읽을 수 없다. 현재 `settings-hooks.json`의 그룹으로 바꾸는 변경안을 보여 주고 승인받아 교체한다.
     - `build_lesson_cues`: 컴파일 목록 `00-meta/lesson-cues.json`이 없다. 대장에 단서가 있으면 `vault_lesson_cues.py --vault . build --write`를 안내한다.

## 2. 검증

### 보강 helper bundle과 선택 이행

볼트에는 커밋 검사가 불러오는 파일만 둔다. 목록과 비교는 3번의 `copy-check`가 맡는다.
v0.93.0 이하는 커밋 검사와 상관없는 스크립트까지 모두 복사했다. `copy-check`의 `unneeded`가 비어 있지 않으면
같은 스크립트의 `vault_install_state.py remove-unneeded --vault . --format text`로 목록을 보여주고 지울지 **한 번만** 묻는다.
직접 만든 예약 작업이나 스크립트가 볼트 안의 이 사본을 부르는지도 함께 묻는다(`.claude/settings*.json`의 훅에 이름이
나오는 스크립트는 명령이 스스로 남긴다). 출력에 `.mcp.json`이 나오면 그 서버가 지울 스크립트를 쓰는 것이니, 경로를 플러그인 폴더의
같은 파일로 먼저 바꿀지 묻는다.
승인하면 같은 명령에 `--apply`를 붙인다. 고친 파일은 남으며, 사용자가 지우라고 한 파일만 `--remove-changed <경로>`로 지운다. 거부하면 그대로 둔다.
의존성이 빠진 단일 검사기는 기존 fatal 게이트를 유지하되 새 경고는 incomplete다. 플러그인 checkpoint hook은 플러그인에
설치되며 이 절차가 Codex trust·전역 설정을 변경하지 않는다.

기존 `.gitignore`에 `00-meta/.agentic-vault/runtime/`나 `__pycache__/`가 없으면 없는 줄만 추가한다.
runtime을 일반 노트 inventory나 백링크 대상으로 넣지 않는다. [시간 대장 템플릿](../assets/templates/ssot-ledger.md)은
선택 자료다. 실제 SSOT 이행 요청이 있을 때만 `vault_ssot.py --vault <볼트> prepare --path <실제 대장>`으로
dry-run을 준비하고 값·추가 열·본문의 보존과 diff를 검토한다. 이미 승인된 정확한 안에만
`apply --approve`와 proposal stdin을 사용한다. 업그레이드가 지식/교훈 대장을 자동 이행하지 않는다.
[보강 도구](../docs/hardening.md)의 출처·교훈 델타·literal 품질·토큰 보정은 명시적으로 선택한다.
기존 budget 계수·warning severity·aliases는 유지한다.
파일 교체와 정리가 끝나면 `python "${CLAUDE_PLUGIN_ROOT}/skills/agentic-vault/scripts/vault_install_state.py" record --vault . --format text`로 엔진 파일의 SHA-256을 `00-meta/.vault-install-state.json`에 적는다. 다음 업그레이드와 `vault_install_state.py uninstall`(기본 dry-run, 사용자 파일·수정본 자동 보존)이 사용자가 고친 파일을 알아보는 기준이고, `/vault-doctor --install-state`로 상태를 볼 수 있다.

- `0.9.0`은 Codex에서도 같은 엔진을 사용한다. `$agentic-vault:agentic-vault session-start`·`recall <질의>`·`session-end`·`lint`·`backup` 진입점을 안내하라. Codex 플러그인 훅은 `/hooks`에서 현재 정의를 검토하고 신뢰해야 실행되며, 주입이 없으면 스킬의 `session-start`로 복원한다. 생성 AGENTS의 사용자 규칙 참조와 rules 여섯 본문이 모두 보존됐는지 확인한다. 이 업그레이드로 Codex 전역 설정이나 Claude 권한 설정을 변경하지 않는다.
- `0.9.0`의 세션 주입은 예산을 실제 출력에 적용하며 0은 주입 비활성화다. 주입은 검사기 `validate_config` 전체를 통과해야 동작한다 — 어떤 키든 형식 오류(정수 키에 문자열·실수, `null`, `./` 접두·끝 슬래시 경로, 확장자가 `.md`가 아닌 `hot_note`·`handoff_note`, 빈 enum 등)면 handoff·hot이 둘 다 빠지고 그 사실을 알리는 `=== SESSION START NOTICE` 알림만 대화에 들어가니, 업그레이드 직후 healthcheck로 config 오류부터 확인하라. 구판 설정값은 유지하고 이 의미 변경을 안내하라. 절대경로·상위 경로·deny zone·심볼릭 링크/정션을 가리키는 상태 파일은 주입되지 않으므로, 설정 오류를 우회하지 말고 사용자에게 정상적인 볼트 내부 경로를 제시하라.
- 새 `/vault-recall`은 플러그인 안의 `vault_recall.py`와 `vault_paths.py`, `vault_healthcheck.py`를 함께 사용한다. 스크립트 하나만 볼트에 복사하지 마라. 플러그인 갱신으로 세 파일을 같은 버전에서 로드한다.
- 새 백업은 `backup_target/snapshots/`에 독립 사본을 추가한다. 기존 `mirror/`·`bundles/`를 삭제하거나 덮어쓰지 않는다. 새 스냅샷을 검증한 뒤 필요하면 새 디렉터리로 복구할 수 있음을 `docs/reliability.md`의 CLI로 안내하라.

- 볼트가 git 저장소이고 훅을 설치했으면: 임시 검증 없이 다음 실제 커밋이 게이트를 통과하는지로 확인된다는 점을 안내하라.
- `python "${CLAUDE_PLUGIN_ROOT}/skills/agentic-vault/scripts/vault_healthcheck.py" --vault .`를 실행해 exit 0을 확인하라. 승격 인증서 오류는 위 사전 점검에서 엔진 사본과 해시를 다시 대조하고, 기존 노트 위반은 /vault-lint로 안내한다.

## 3. 보고

표로 보고하라: 항목 | 상태(승인 대기/이미 있음/추가함/거부) | 비고. `승인 대기` 행(답을 받지 못한 마이그레이션·로컬 수정 때문에 교체를 보류한 구버전 엔진 파일·다른 hooksPath 등)을 표 맨 위에 두고, 비고에 무엇을 결정해야 하는지 한 줄로 적어라. 추가분이 있으면 git 볼트에선 커밋을 권하라(`ops:` 태그). `log_note` 최상단에 `[ops] /vault-upgrade — <추가 항목 요약>` 1줄을 남겨라.

## 안전 규칙

- 기존 파일·키·값을 덮어쓰지 마라. 충돌이 의심되면 멈추고 물어라.
- **예외(엔진 소유 표면)**: `agentic-vault:rule engine=` 헤더가 있는 `.claude/rules/vault-*.md`, `agentic-vault:generated` 헤더가 있는 `AGENTS.md`, 3번의 `copy-check`가 이전 릴리스의 내용 그대로라고 확인한 검사기 파일·git 훅, 그리고 5번의 `agentic-vault:adapter aside-up engine=` 스탬프가 있는 `00-meta/scripts/aside-up.ps1`은 엔진 소유 파일이다. 5번에서 사용자가 승인한 aside-up 훅 명령 교체도 같은 예외에 든다. 5번의 `agentic-vault:adapter deny-guard engine=`·`agentic-vault:adapter ps-parse engine=` 스탬프가 있는 `00-meta/scripts/deny-guard.py`·`00-meta/scripts/ps-parse.ps1`(Claude Code)도 엔진 소유 파일이며, 사용자가 승인한 가드 훅 그룹 교체도 같은 예외에 든다. 구버전 교체 전에는 각 절의 로컬 편집분 보존 절차를 반드시 따른다. 고친 파일, 출처를 알 수 없는 파일, 동일·신버전인 파일은 자동 교체 예외에 포함되지 않는다.
- 이 명령은 볼트 내용(지식 노트)에 손대지 않는다 — 엔진 표면(설정·훅·시스템 파일)만 다룬다. 단, 5번에서 사용자가 승인한 어댑터 설치(운영 가이드 노트 생성과 index·log 기록, CLAUDE.md 관리 블록 밖 조항 추가)는 예외다.
