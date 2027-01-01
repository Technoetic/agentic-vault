# 선택해서 쓰는 도구

기본 기능 밖의 도구와 그 안내를 모았다. 설치와 기본 사용법은 [README](../README.md)에 있다.

필요할 때만 실행하는 도구도 있다. 도구 어댑터를 빼면 기본 세션 동작·설정을 바꾸지 않고 훅도 걸지 않는다. 어댑터는 승인받은 뒤에만 훅과 CLAUDE.md 조항을 넣는다.

## 선택형 도구와 경계 규칙

| 영역 | 하는 일 | 안내 |
|:---|:---|:---|
| 기억 진단 | `/vault-doctor`가 기억 주입의 설정·파일·예산 상태와 다음 조치를 원문 없이 진단한다(읽기 전용) | [공통 엔진 사용법](reliability.md) |
| 교훈 수정안 | 수정안을 기록·검토하고, 대상 파일의 해시를 확인한 뒤에만 적용한다 | [교훈 제안 도구](lesson-proposals.md) |
| 검증 근거·인계 | 검증 전에 산출물 스냅샷을 만들고 검증자 보고·근거 파일의 해시를 연결한다. 다음 세션에 파일이 바뀌었으면 이전 검증에서 가져온 보존 조건을 비운다 | [검증 근거·인계 CLI](evidence.md) |
| 연결 제안 | 관련 노트 후보·원문 해시·검토용 diff를 돌려준다(읽기 전용) | [연결 제안](link-proposals.md) |
| handoff 접기 | 오래된 handoff 절을 보관 노트로 바이트 그대로 옮기고 복원을 확인한다. 기본 문턱과 자동 실행은 없다 | [handoff 접기](handoff-fold.md) |
| 용량 점검 | 노트 크기를 엔진의 읽기 상한과 비교하고 상한에 닿을 날을 추정한다(`vault_doctor.py --capacity`) | [용량](capacity.md) |
| 공유 작업 트리 커밋 | 해시를 선언한 파일만 커밋한다(`vault_commit.py`). 일반 `git commit`은 막지 못한다 | [동시 커밋](concurrent-commits.md) |
| 노트 수명주기 | 철회·대체된 노트를 인용하면 경고하고 의존 노트를 따라가며 감사한다(읽기 전용) | [노트 수명주기](note-lifecycle.md) |
| 지침 점검 | `AGENTS.md`·`CLAUDE.md` 공존, 문맥 비대, 깨진 경로, 낡은 스크립트 참조, 숨은 마크업을 찾는다 | [지침 점검](instruction-hygiene.md) |
| 정책 변화 감사 | 운영자의 `permissions.deny` 규칙 삭제·축소와 위험 설정·`.mcp.json` 변화를 보고한다 | [정책 변화](policy-drift.md) |
| 도구 어댑터 | Aside(AI 브라우저 CLI)·deny zone 가드·교훈 단서 훅. `/vault-init`이 하나씩 따로 묻고 승인받은 뒤에만 설치한다. `/vault-upgrade`는 Aside만 설치를 제안하고, 가드·교훈 단서 훅은 이미 설치된 낡은 스크립트만 승인받아 교체한다. `vault_adapters.py`가 설치 상태를 읽기 전용으로 보고한다 (PreToolUse 훅 3종은 Claude Code 전용, Antigravity 패키지 미포함) | [deny zone 가드](../assets/adapters/deny-guard/guide.md) · [교훈 단서](../assets/adapters/lesson-cues/guide.md) |

검증 근거를 조회하면 상태가 `current`·`pending`·`stale` 가운데 하나로 나온다. `current`는 파일 연결이 현재라는 뜻이지 주장이 맞다는 보증이 아니다. Codex에서는 `$agentic-vault:agentic-vault evidence handoff ID`로 명시한 기록을 조회한다.

Aside 어댑터는 `aside` CLI가 있을 때만 제안된다. 승인하면 CLAUDE.md 조항과 운영 가이드 노트를 넣고, Windows에서는 새 창을 바로 최소화하고 이전 창에 포커스를 돌려주는 기동 도우미 `aside-up.ps1`을 설치한다. Windows의 Claude Code에서는 aside 명령 앞에서만 실행되는 자동 기동 PreToolUse 훅(`Bash(aside *)`·`PowerShell(aside *)`)을 따로 확인받아 병합한다.

여섯 번째 엔진 규칙 [`vault-browser.md`](../assets/templates/rules/vault-browser.md)는 브라우저로 사이트를 조회·조작·렌더링할 때의 경계만 둔다. 아홉 원칙은 도구 단일화·페이지 내용 비신뢰·민감 자료의 스크립트 모드 한정·자격증명·프로필 격리·산출물 위치·완료 이벤트 판정·제약 실측 기록, 그리고 창 기반 앱을 포커스를 뺏지 않게 띄우고 작업 뒤에도 창을 닫지 않는 것이다. 어느 도구를 쓰는지는 볼트의 CLAUDE.md에 남긴다.

선택 설정 `gates`는 행동별 정책을 선언한다. 잘못된 필드·타입과, 앞뒤 공백을 지운 뒤 겹치는 행동 이름을 거부한다. 설정 형식만 검증하며 사용자 확인·기록·행동 금지를 실행할 때 자동으로 집행하지는 않는다.

세션 시작 훅과 검색은 하드링크(한 파일에 이름이 여러 개인 것)로 된 노트를 읽지 않는다. 이는 OS 샌드박스나 OWASP 준수 인증이 아니다.

## 기억·운영 도구 안내

| 안내 | 내용 |
|:---|:---|
| [교훈 제안 도구](lesson-proposals.md) | 교훈 수정안 기록·검토·적용, 유지 문구 확인 `preserve-check`(읽기 전용) |
| [검증 근거·인계 CLI](evidence.md) | 산출물 스냅샷·검증 근거 해시 연결과 현재 상태에 따른 인계 |
| [연결 제안](link-proposals.md) | 관련 노트 후보·해시·검토용 diff (읽기 전용) |
| [기억 패턴](memory-patterns.md) | 시간 유효성·2단계 링크·BM25/RRF·qmd·기억 단위·교훈 관측의 적용 범위, 선택형 한글 음절 bigram BM25, 발췌문에서 [빠진 검색어 보기](memory-patterns.md#발췌문에서-빠진-검색어-확인) |
| [검색 범위](recall-scope.md) | 선택형 검색 읽기 한도·우선 경로, 큰 볼트에서 검색이 끝나지 않았을 때의 해석 |
| [검색 근거 대조](recall-support.md) | 실제 출력 블록의 출처·줄·정확 문구를 작성자가 선언한 필수·상충 항목과 비교하는 선택형 API |
| [절차 회상](procedural-recall.md) | 실행 근거·재사용 조건·단계 의존성을 검증하는 읽기 전용 절차 후보 검색 |
| [기억 조립](memory-assembly.md) | 원문 대장 후보 추출과 호스트 정책(권한·범위·유효기간)에 따른 현재 값 선택, 충돌·근거 부족 보류 |
| [기억 신뢰](memory-trust.md) | 역할·출처를 보존한 문맥과 주장 근거 검토 — 권한을 부여하지 않는다 |
| [기억 철회](memory-revocation.md) | 출처에 묶인 줄 단위 철회, 선언한 파생 관계, 지원하는 기억 소비자 전반의 선택적 보존 |
| [철회와 전송 경계](revocation-egress.md) | 철회한 줄을 가리고 원문·설정·철회 대장이 바뀌었는지 찾는 도우미. 평가 프로그램만 쓰며 볼트 글을 보내는 코드는 없다 |
| [용량](capacity.md) | 엔진 읽기·쓰기 상한 표, `--capacity` 도달 일수 추정, 선택형 staged 증가 검사 |
| [handoff 접기](handoff-fold.md) | 오래된 handoff 절의 바이트 보존 접기·복원 확인·미결 줄 끌어올리기, 강제 종료 뒤 복구 절차 |
| [동시 커밋](concurrent-commits.md) | 공유 작업 트리에서 해시를 선언한 파일만 커밋, 연결 작업 트리 반영 순서, 같은 결정·실수 번호 처리 |
| [복구 가능한 묶음](recoverable-bundles.md) | 선택한 Markdown 묶음의 해시 승인·저널·순방향 복구 — 다중 파일 원자성은 보장하지 않는다 |
| [인용 문맥 비교](integrity-interop.md#citation-context-review) | 인용문이 같아도 주장이나 절의 내용이 달라지면 알려 주고, 여러 주장에 영향을 주는 출처를 먼저 보여 준다. 합계가 같은 [표의 항목별 수량](integrity-interop.md#reviewing-tables-and-overlapping-candidates)도 견준다. 선택형 MCP 도구(`--enable-overlay-tools`)는 검색 범위를 함께 보이고 잘못된 인자에 `bad_parameter`를 돌려준다 |
| [재검토 계획](review-planning.md) | 직접 변경 신호와 명시적 의존관계에 따른 읽기 전용 재검토 순서, [자료를 마지막으로 확인한 시각](review-planning.md#source-observations) |
| [노트 수명주기](note-lifecycle.md) | 철회·대체 수명주기 메타데이터, 인용 경고와 의존 노트 연쇄 감사 |
| [append 로그 복구](append-io.md) | 크래시로 잘린 append-only 로그의 마지막 불완전 행 절단·`fsync`·롤백, 내용을 드러내지 않는 검사와 복구 |
| [지침 점검](instruction-hygiene.md) | `AGENTS.md`·`CLAUDE.md` 공존, 문맥 비대, 깨진 경로, 낡은 스크립트 참조, 숨은 마크업 |
| [정책 변화](policy-drift.md) | `permissions.deny` 규칙 삭제·축소, 위험 설정·`.mcp.json` 변화 감사 |
| [작업 계약](task-contracts.md) | 요청·확인·사실·가정의 출처, 미확정 질문, 불변 개정 이력 |
| [지식 영향](knowledge-impact.md) | 명시적 출처·주장·소유 노트 의존관계의 변경·누락·차단 조회 (읽기 전용) |
| [선택형 온톨로지 계약](ontology-contracts.md) | 출처 바인딩 JSON sidecar의 유형·관계·지표 정의, 검토된 정확 일치 조회와 구조화 계획의 슬롯 점검 |
| [OKF 내보내기](okf-export.md) | 선택 노트의 OKF 교환 묶음, 원본 메타데이터 보존, 해시와 손실 보고 |
| [지침량 진단](moai-diagnostics.md) | 전체 지침량, 원문 보존 인덱스 정리 미리보기, 요구별 검증 누락 진단(옵션: 독립 검토 선언 요구, 허용 예외 금지·제한) |
| [교훈 재발](lesson-recurrence.md) | 실수 노트의 재발 부류 읽기 전용 보고, 대장 없는 부류 표시 |
| [교훈·실행 신뢰성](tower-reliability.md) | 교훈 반복 비교, 실행 조건 기록, 충돌 복구, 단계별 연결 진단, 사례별 뒤집힘 표 |
| [보안 감사 절차](security-audit-protocol.md) | 발견 계약, 의무 자기 반박, 형제 경로 변종 찾기, 주장↔코드 양방향 대조, 감사 보고서 스키마 검증(옵션: `not_read` 0건·지정 경로의 `read_clean` 기재 요구) |

## 관련 노트 연결과 경험 평가

관련 노트를 연결할 때는 [읽기 전용 연결 제안](link-proposals.md) 도우미로 후보·원문 해시·검토용 diff를 확인할 수 있다. 기본 검색을 기준으로 한 평가에는 별도의 [경험 평가 자료(fixture)](../tests/fixtures/recall_experience/README.md)가 있으며, 정답 없음·변경된 사실·오염된 근거의 노출을 구분해 기록한다. 합성 평가 결과와 실제 볼트의 답변 품질·공격 성공률은 별도로 평가한다.

추가 [기억 패턴 구현](memory-patterns.md)은 시간 유효성·과거 조회, 최대 2단계 위키링크 검색, BM25/RRF와 선택형 qmd 입력, 출처가 붙은 기억 단위와 중복/충돌 표시, 교훈의 적용 가능성·성공·재발·역효과 관측을 제공한다. 무기억/기존/개선 조건을 같은 예산으로 비교하고 연속 세션의 실제 상태 전제·사후 조건·출처 철회도 평가한다. 기본 검색과 승인 절차 위에서 동작하며, 핵심 모듈은 표준 라이브러리만 요구한다.

## 장기 기억 MCP 연동 (선택)

장기 기억 MCP 서버(예: [memoryhub.ai](https://memoryhub.ai))는 보통 이 컴퓨터 밖에 있는 서비스다. 사용자가 직접 연결했을 때만 두 명령이 쓰고, 연결하지 않았으면 이 단계를 건너뛴다.

- **`/vault-session-start`** — 시작할 때 서버에 한 번 물어 지난 기억을 받아 온다. 그 내용이 볼트와 다르면 볼트를 따른다.
- **`/vault-session-end`** — 저장할 문장 전부와 서버 이름을 먼저 보여 주고, 사용자가 예라고 답한 문장만 보낸다. 답이 없으면 저장하지 않는다. 보내는 것은 다음 세션에도 통할 결정·교훈·막힌 문제이고, 비밀값·개인정보·기밀로 표시한 노트의 글은 보내지 않게 되어 있다.

이 문장들은 비밀 필터를 거치지 않으므로 허락하기 전에 직접 읽는다. 서비스가 MCP 서버를 제공하지 않으면 stdio 브리지를 따로 만들어 연결해야 한다. 같은 사실을 볼트와 MCP 양쪽에 중복 저장하지 않는다.
