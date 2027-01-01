# 볼트 설정 — vault-config.json

볼트마다 `00-meta/vault-config.json` 한 파일에 정책을 적는다. `/vault-init`이 [템플릿](../assets/templates/vault-config.json)으로 만든다. 설치와 사용법은 [README](../README.md)에 있다.

**최소 구성 팁:** `handoff_note`·`ssot_note`·`backup_target`을 비워두면 해당 기능만 조용히 꺼진다. 최소 구성으로 시작해 필요할 때 켜면 된다.

## 기본 템플릿 설정 키 24개 전체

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
| `backup_target` | [독립 스냅샷](reliability.md#세대별-백업) 대상 경로. **빈 문자열이면 기본 대상 생략**. 백업에는 기본적으로 `90-assets/`와 `.obsidian/`도 포함되며 Git 이력은 별도 번들로 보관한다. 기존 사본은 자동 삭제하지 않는다. |
| `rules_dir` | 엔진 소유 행동 계약 rules 디렉터리 |
| `rules_max_lines` | rules 파일별 권장 최대 줄 수 — 기본 120줄 |
| `hot_max_tokens` | hot 노트의 세션 주입 토큰 예산 — 기본 템플릿 2,500(키가 없으면 2,000) |
| `handoff_max_tokens` | handoff 노트의 세션 주입 토큰 예산 — 기본 4,000 |
| `gates` | **행동별 정책 선언** — 확인·기록·반복·수습·금지 요건의 설정 형식 검증. 엔진 기본값은 `{}`이고 기본 템플릿에는 예시 8개가 있다. 실행 시 행동 차단은 미연동 |

`gates`는 현재 설정 스키마와 템플릿 예시를 제공한다. `confirm`·`log`·`repeat`·`probation_days`·`deny` 값으로 사용자 확인, 기록, 반복 횟수, 관찰 기간, 행동 금지를 자동 집행하지 않는다. pre-push 훅의 네트워크 원격 차단은 이 설정과 따로 동작한다. 행동 이름은 사용자 정의 문자열이며 앞뒤 공백을 제거한 뒤 이름이 겹치면 설정 오류로 거부한다.

`required_keys`와 `enums`는 설정된 `frontmatter_roots` 내부 노트에만 적용된다. `frontmatter_exempt_paths`는 그 안의 원시 캡처·도구 파일 등을 면제한다. `frontmatter_roots` 키가 없는 레거시 config의 full 모드는 모든 활성 노트에 적용된다. staged 차단 모드는 키가 없을 때 표준 5개 루트(`00-meta`·`20-knowledge`·`30-journal`·`40-people`·`50-projects`)를 사용한다.

## 선택 확장(기본 템플릿 미포함)

아래 키는 엔진이 지원하지만 새 볼트의 기본 `vault-config.json`에는 넣지 않는다. 필요할 때 명시적으로 추가한다.

| 키 | 설명 |
|:---|:---|
| `stale_days` | 노화 문서 검사 임계 일수 — 미설정/0이면 생략 |
| `index_scopes` | 인덱스 미등록 검사 대상 최상위 폴더 — 미설정 시 기본 스코프 |
| `anchor_drift_threshold` | handoff 기준 커밋과 HEAD 간 세션 종료 누락 의심 임계 — 미설정 시 기본 3커밋 |
| `sync_conflict_check` | `true`면 Syncthing 충돌 사본·임시 파일과 Obsidian Sync 충돌 파일 이름을 §15 경고로 보고 — 미설정 시 꺼짐. 근거와 범위는 [hardening.md](hardening.md#동기화-충돌-사본과-checkpoint-이후-변경-경고-선택) |
| `sync_conflict_patterns` | 위 검사에 더할 파일 이름 glob 목록(최대 32개) — 공식 이름 규칙을 확인하지 못한 Dropbox·OneDrive 등은 여기에 직접 적음 |
| `checkpoint_drift_check` | `true`면 마지막으로 남은 PreCompact·SessionEnd checkpoint 이후 바뀌거나 없어진 hot·handoff·log·tasks 노트를 §15 경고로 보고 — 미설정 시 꺼짐. 직전 세션의 checkpoint가 남지 않았으면 더 오래된 것과 비교한다 |
| `constraints_note` | 압축 세션 시작의 고정 블록에 넣을 제약 노트 경로. 맨 위 `- ` 항목을 최대 8개 `Constraint:` 줄로 낸다. **handoff 절이 선택될 때만 읽으며** `handoff_note` 설정이 비었거나, 그 노트가 없거나 비었거나, `handoff_max_tokens`가 0이면 진단 없이 무시한다. handoff 노트가 있는데 읽을 수 없을 때는 무시하지 않고 읽는다. 항목마다 적용 범위와 이유를 함께 적고(주입은 항목당 앞 120자), 이유가 사라진 항목은 지운다 — [hardening.md](hardening.md#compact-constraints-note-constraints_note) |
| `tasks_note` | 작업 노트 경로. 압축 세션 시작의 고정 블록(`Blocked:`·`Now:` 줄), checkpoint, `--capacity`가 읽는다. 없으면 고정 블록은 handoff 옆의 `… tasks.md`를 쓰고, handoff가 없으면 진단 없이 무시한다 |
| `recall` | 검색 읽기 설정 객체. `max_total_read_bytes`(512 KiB~1 GiB, 없으면 `/vault-recall`의 기본 검색 `auto`는 256 MiB, 다른 검색 방식은 16 MiB. `auto`는 256 MiB보다 클 때만 이 값을 쓴다)와 `priority_paths`(볼트 상대 파일·폴더 최대 32개, 읽는 순서와 최종 점수 동점에만 작동). 알 수 없는 키나 잘못된 값은 `invalid_config`로 검색을 멈춘다 — [recall-scope.md](recall-scope.md) |
| `staged_growth_check` | `off`·`warn`·`block` — `vault_healthcheck.py --staged`가 예산 있는 hot·handoff의 증가를 `HEAD`와 비교. 미설정 시 꺼짐 — [capacity.md](capacity.md) |
| `staged_growth_max_tokens` | 위 검사의 한 커밋 증가 상한(0 이상 정수). 없거나 0이면 증가 상한 없음 |
| `skip_stale_lines` | `true`면 커밋할 때 옛 사실이 남았을 수 있는 줄과 노트를 찾지 않는다. 없으면 찾는다 — [stale-lines.md](stale-lines.md) |
| `handoff_fold` | `vault_handoff_fold.py` 선택 설정 객체. `unresolved_prefixes`(기본 `unresolved:`)와 `protect_titles`(기본 없음) — [handoff-fold.md](handoff-fold.md) |

위 두 표의 키와 `fm_exempt_zones`·`warning_policy`·`memory_revocation_file`·`privileged_notes`·`lint_max_warnings`·`promotion_review_sessions`·`checked_at_stale_days`·`checked_at_annual_rollover`·`exclude_retired_from_active_checks` 밖의 최상위 키는 적용되지 않는다. full 헬스체크는 그런 키 이름을 리포트 §0(설정 경고)에, `/vault-doctor`는 `config_warnings`에 가장 가까운 알려진 키와 함께 적고(값은 적지 않는다), 헬스체크 콘솔 요약 줄에는 그 건수를 붙인다. 종료 코드는 바뀌지 않는다. `deny_zone`을 `deny_zones`로 고칠 때는 `deny_zones`가 기본 금지 구역 5개를 대체하므로 그 5개도 함께 적는다.

## 백업 범위 확인

**백업 전에 범위를 확인하려면** 저장소 루트에서 아래 명령의 `PATH`를 볼트 경로로 바꿔 실행한다. 스냅샷을 만들기 전에 포함·제외할 파일 수, 읽기 금지 구역에서 복사할 파일 수와 Git 이력 포함 여부를 확인할 수 있다([백업과 복구 안내](reliability.md#세대별-백업)).

```sh
python skills/agentic-vault/scripts/backup_vault.py --vault "PATH" --preview
```
