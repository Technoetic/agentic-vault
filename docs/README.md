# 문서 색인 / Documentation index

이 폴더에는 **사용자 문서**와 **내부 작업 기록**이 섞여 있다. 플러그인을 설치·운영하려면
사용자 문서만 읽으면 된다. 내부 작업 기록은 개발 과정의 계획·설계·검증 기록이며
당시 시점의 서술이라 현재 동작과 다를 수 있다. 현재 동작의 기준은 루트
[README](../README.md), 명령 문서([commands/](../commands/)), 아래 사용자 문서다.

This folder mixes **user documentation** and **internal work records**. To install and
run the plugin you only need the user documentation. Internal records are
point-in-time plans, designs and verification logs and may not match current behavior.

이 저장소를 고칠 때의 규칙(의도한 사본, 엔진 파일과 볼트 자료, 릴리스 규칙, 시험 실행)은 [AGENTS.md](../AGENTS.md)에 있다.

## 사용자 문서 / User documentation

| 문서 | 내용 |
|---|---|
| [evaluation-integrity.md](evaluation-integrity.md) | 쌍 어블레이션 기여도·`illusion_of_memory_use` 감사(`scripts/eval_activation.py` · `evaluate_lesson_cue_effects.py --ablation-audit`), 복제 앵커 격리 기반 순차 전이 `BWT/FWT`(`evaluate_memory_lifecycle.py --transfer-audit`), 다회 시드 집계 무결성·합성 규모 외삽 스위프(`scripts/eval_integrity.py`, v0.66.0) |
| [append-io.md](append-io.md) | 크래시로 잘린 append-only 로그 마지막 불완전 행 절단·`fsync`·`ftruncate` 롤백 및 내용 비노출 검사/복구(`vault_append_io.py`, v0.62.0) |
| [security-audit-protocol.md](security-audit-protocol.md) | 5요소 발견 계약·의무 자기 반박·형제 경로 변종 사냥·양방향 주장↔코드 대조·3치 커버리지 매트릭스 및 감사 보고서 스키마·호출자 커버리지 하한 검증(`scripts/verify_doc_code_parity.py`, v0.62.0·v0.68.0), 엔진·도구 스크립트 폴더별 CLI 대조 범위 집계(`cli_script_enumeration`, 보고 전용, v0.70.0) |
| [instruction-hygiene.md](instruction-hygiene.md) | `AGENTS.md`·`CLAUDE.md` 공존·문맥 비대·깨진 경로·인라인 스크립트 노화(`stale_script_reference`)·숨김 마크업(ANSI·EchoLeak·위험 URI 포함), `.claude/agents/*.md`·`.claude/commands/*.md`·`.agents/`·`SKILL.md`·다중 호스트 동반 지침(`GEMINI.md`·`.github/copilot-instructions.md`·`.github/instructions/`·`.clinerules`·`.windsurfrules`·`.windsurf/rules/`) DDIPE·YAML `hooks:`/`allowed-tools`·`Log-To-Leak` 은닉 로깅, UTF-16/와이드 텍스트 인코딩 완전성 및 미완 스캔 `clean` 금지(`instruction_scan_incomplete`)·`completeness_ledger`의 내용 비노출 읽기 전용 감사(`vault_instruction_hygiene.py` · `vault_doctor --instruction-hygiene`, v0.61.0·v0.64.0·v0.65.0·v0.67.0), 선택형 스킬 메타데이터 점검(`--skill-metadata`: `skill_description_missing`·`skill_name_directory_mismatch`, v0.70.0), 선택형 루트 UTF-8 바이트 상한 점검(`--bloat-bytes`: `context_byte_bloat`, v0.71.0) |
| [policy-drift.md](policy-drift.md) | 운영자 `permissions.deny` 규칙 삭제·축소, 위험 설정·`.mcp.json`(GNU `env` 묶음 플래그·`-S` 언래핑·`mcp_env_split_opaque`·`mcp_wildcard_http_bind`·`mcp_localhost_http_unauthenticated` 포함)·다중 호스트 설정(`.codex/config.toml`·`.gemini/settings.json`·`.agents/mcp_config.json`·`.cursor/mcp.json`·`.cursor/rules/mcp.json`·`.windsurf/mcp_config.json`·`.vscode/settings.json`·`.vscode/mcp.json`·`.vscode/tasks.json`·`.devcontainer/devcontainer.json`) 드리프트, 라이브 VCS/자동로드/바이너리 플랜팅 실행 표면(`.git/config`·`.gitmodules`·`.yarnrc.yml`·`.envrc`·워크스페이스 루트 섀도 바이너리 `workspace_binary_planting` 및 UTF-16/와이드 텍스트 완전성 디코딩 포함), `completeness_ledger` 및 설치 훅 SHA-256 드리프트의 내용 비노출 읽기 전용 감사(`vault_policy_drift.py` · `vault_doctor --policy-drift`, v0.60.0·v0.61.0·v0.63.0·v0.64.0·v0.65.0·v0.67.0), 볼트 스크립트 폴더의 표준 라이브러리 모듈 이름 알림(`stdlib_shadow_module`·`stdlib_shadow_risk_findings`, v0.70.0) |
| [note-lifecycle.md](note-lifecycle.md) | `withdrawn`·`superseded` 수명주기 메타데이터, 철회·대체 문서 인용 경고 및 의존 노트 연쇄 감사(`vault_lifecycle.py`, 읽기 전용, v0.59.0; v0.60.0에서 `vault_retrieval.py`·`vault_healthcheck.py` 선택 연동) |
| [task-contracts.md](task-contracts.md) | 요청·확인·사실·가정의 출처와 미확정 질문·불변 개정 이력(v0.49.0), 선택형 `--underspec-audit`(v0.69.0), 선택형 `handoff-audit`·`manifest-audit`(v0.76.0), 선택형 명령 결과 근거 감사 `command-outcome-audit`·인계 계보 감사 `handoff-lineage-audit`(v0.77.0) |
| [staged-evaluation.md](staged-evaluation.md) | 분할 검증 기록과 통합 실행 기록의 분리 감사(v0.75.0), 표본 예산·분류 외 검토 우선순위 도우미(v0.76.0), 기존 실행 근거와 coverage에 연결한 단계별 읽기 전용 검토 및 선택형 `--require-independent` 호출자 강제 오버라이드(v0.49.0·v0.68.0) |
| [improvement-cycles.md](improvement-cycles.md) | 고정 명세의 반복 성공·회귀·정체·소진 관찰 및 선택형 `--require-independent` 강제(v0.49.0·v0.68.0), 선택형 사전등록·대조군 게이트·회로차단기·주장 대장 감사 `preregister-check`(v0.76.0); 실행기는 아님 |
| [recall-support.md](recall-support.md) | 실제 출력 블록의 출처·줄·정확 문구와 작성자 선언 필수/상충 항목을 비교하는 선택형 API(v0.45.0) |
| [recall-support-evaluation.md](recall-support-evaluation.md) | 실제 recall의 분산 근거·혼동·조건 누락·출력 예산·512KiB 경계 합성 평가(v0.45.0) |
| [lesson-cue-effects.md](lesson-cue-effects.md) | 관찰 기록의 짝·측정 조건·낡은 교훈·누락을 검사하고 scripted와 실제 호스트 보고를 분리(v0.45.0) |
| [memory-update-evaluation.md](memory-update-evaluation.md) | 수정한 기억·교훈을 수정 전 실행과 새 시작 양쪽에 견주는 `fix-transitions`, 낡은 기억 유지·제거를 보정 구간별로 고르는 `retention-gate`; 호출자가 준 결과만 채점하고 릴리스 게이트가 아님(v0.77.0) |
| [relation-preservation.md](relation-preservation.md) | 선택한 원문 줄·문단 전체의 anchor 기반 보존 검사와 고정 합성 짝 비교; 의미·진실·편집 권한은 검증하지 않음(v0.44.0) |
| [revocation-egress.md](revocation-egress.md) | 기존 철회 설정을 파일 근거의 전송 경계에 적용하고 같은 정책·원문을 재확인; 선언된 파생 관계·모의 전송 시험의 경계(v0.44.0) |
| [recall-scope.md](recall-scope.md) | 선택형 `recall.max_total_read_bytes`·`recall.priority_paths`, 모든 결과의 `omitted_paths_sample`·`scope_state`·`answer_state`(v0.43.0), 선택형 `--miss-diagnostics`(v0.69.0), 비융합 채널 점수 `--channel-scores`·순열 귀무 대조군 `--null-control`(v0.76.0), 선택형 출처 점유 보고 `--origin-occupancy`·외부 출처 결과 상한 `--max-untrusted-results`(v0.77.0), 선택형 보류 게이트 `--abstain-margin`·`--abstain-floor`와 파생 계보 태그·게이트 `--lineage-tags`·`--lineage-gate`·`--lineage-approve`(v0.78.0) |
| [integrity-interop.md](integrity-interop.md) | 선택형 로컬 RFC 9162 Merkle 투명성 로그·inclusion/consistency proof·체크포인트와 in-toto/DSSE 봉투(`vault_transparency.py`, 서명은 외부 도구 분리, v0.81.0 조건별 행렬·미포착 예외→`2` 가드·정준 프로토콜 벡터), 읽기 전용 MCP stdio 서버(`vault_mcp_server.py`, 명세 2025-11-25+구버전 수용, 쓰기 도구 없음, fail-closed 자격증명 스캔·위생 봉투·도구 정의 고정), 결정론적 claim 인용 원장(`vault_claim_ledger.py`), 메모리 오염 감사와 격리 제안(`vault_memory_guard.py`)(v0.81.0) |
| [capacity.md](capacity.md) | 엔진 읽기·쓰기 상한 표, 읽기 전용 `vault_doctor.py --capacity`와 상한 도달 일수 추정, 선택형 `staged_growth_check`·`staged_growth_max_tokens`(v0.43.0) |
| [handoff-fold.md](handoff-fold.md) | 오래된 handoff 절의 바이트 보존 접기·복원 확인·미결 줄 끌어올리기, 오프라인 소실 경보 평가, 강제 종료 뒤 복구 절차; 기본 문턱·자동 실행 없음(v0.43.0), 선택형 원문 발췌 요약 강제 `--require-extractive-summaries`(v0.77.0) |
| [first-handoff.md](first-handoff.md) | 합성 프로젝트에서 다음 행동과 결정 근거를 찾아보는 첫 인계 실습 |
| [handoff-resume.md](handoff-resume.md) | 2트랙 근거 복구·후속 완료 채점 `tracks`/`tracks-demo`(v0.76.0), 승인 조건에 따른 중단·계속 진행과 장애 보고 채점(v0.75.0), 무중단 작업과 인계 뒤 작업을 같은 기준으로 채점하는 실험, 독립 참여자의 결과 파일 평가 |
| [ko-order-recall.md](ko-order-recall.md) | 명시적 한국어 절차 순서 질의의 동점 처리와 순서를 뒤집은 합성 질의쌍 측정 |
| [lesson-recurrence.md](lesson-recurrence.md) | 실수 노트의 재발 부류를 읽기 전용으로 보고, 대장 없는 부류 표시, 보정 안 된 2-gram 후보(v0.43.0), 선택형 교훈 초안 형태 감사 `shape-audit`(v0.77.0) |
| [verifier-fidelity.md](verifier-fidelity.md) | 합성 변이로 재는 유지 문구 검사의 범주별 표와 환경 변이 시험 비교; 합성 수치이며 실제 안전의 증거가 아님(v0.43.0) |
| [concurrent-commits.md](concurrent-commits.md) | 공유 작업 트리에서 해시를 선언한 파일만 커밋하는 `vault_commit.py`, `--own-lines`, 측정 조건과 일반 `git commit`을 막지 못하는 경계(v0.43.0), 연결 작업 트리 작업을 master에 반영하는 순서(v0.50.0), 두 세션이 같은 결정·실수 번호를 쓰는 경우와 healthcheck 섹션 14d(v0.52.0), healthcheck·백업의 git 절대 경로 실행(`git_executable`, `PATH` 첫 일치, v0.70.0) |
| [recoverable-bundles.md](recoverable-bundles.md) | 선택한 Markdown 묶음의 명시적 해시 승인·저널·순방향 복구, 다중 파일 원자성 보장 없음 |
| [review-planning.md](review-planning.md) | 주장별 재검사 추천과 과거 실패 재현(v0.75.0), 기존 직접 변경 신호와 명시적 의존관계에 따른 읽기 전용 재검토 순서; `--since-days` 변경 요약에서 포착 이후 바이트가 바뀐 주장과 수정 시각만 움직인 주장의 구분(`changed_since_capture`·`mtime_only_since_capture`, v0.70.0) |
| [generated-memory-lifecycle.md](generated-memory-lifecycle.md) | 합성 체크섬 생성 기억의 실제 저장·새 실행 재사용·제한된 오염과 선택적 철회 대조군; 기본 오프라인 |
| [skill-routing-evaluation.md](skill-routing-evaluation.md) | 체크아웃 전용 다중 스킬 라우팅 판정·명시한 소유자별 catalog·호환 보고서 비교; 원본 KR/EN 합성 통제 32건이며 실제 모델 라우팅 측정·실시간 Codex 어댑터는 없음 |
| [memory-stage-evaluation.md](memory-stage-evaluation.md) | 선택형 쓰기·관리·검색 단계 개입: 실제 합성 저장·검색 문맥과 정상 업무 보존·오염 노출·잘못된 계획 채택·누락을 분리하는 대조군 |
| [model-korean-memory.md](model-korean-memory.md) | 원본 한국어 fixture의 두 검색 팔에서 새 응답 수집·엄격한 답변 판정·소스에 묶인 재생; 기본 오프라인, 실제 추론은 명시적 로컬 허용 |
| [memory-trust.md](memory-trust.md) | 선택형 역할·출처 보존 문맥과 주장 근거 검토, 선택형 비동기 자기강화 오염 감사 `async-audit`(v0.76.0); 가짜 승인·성공 경험의 원본 합성 대조군, 권한 부여 없음 |
| [model-memory-lifecycle.md](model-memory-lifecycle.md) | 선택형 실제 로컬 모델의 교정 전후 행동 비교; 합성 저장·철회·재주입, 정상 기억 보존, 사용량/오류 구분 |
| [knowledge-impact.md](knowledge-impact.md) | 명시적 출처·주장·소유 노트 의존관계의 변경·누락·차단을 읽기 전용으로 조회 |
| [ontology-contracts.md](ontology-contracts.md) | 선택형 출처 바인딩 JSON sidecar의 유형·관계·지표 정의, 검토된 정확 일치 조회와 명시적 구조화 계획의 슬롯 점검; 정답·값의 존재·실행 권한은 보증하지 않음(v0.41.0); `--evidence-tiers`의 출처 경로 수(`source_path_counts`·`same_path_multi_quote`·`exact_duplicate_sources`)와 대체 사슬 끝(`final_id`·`chain_status`, v0.70.0) |
| [okf-export.md](okf-export.md) | 선택 노트의 OKF v0.2 교환 묶음·원본 메타데이터 보존·해시·손실 보고 |
| [knowledge-evolution.md](knowledge-evolution.md) | 합성 이력에서 실제 변경 조회·내보내기와 구조화 사실의 시간축 판정을 재생; 선택형 `--meme-dag`(v0.71.0)는 `vault_review_plan` 다단계 DAG·조건부/부재·사전-사후 자명 통과 필터를 재생 |
| [codex.md](codex.md) | Claude Code · Codex 겸용 설치, 명령 대응, 훅 신뢰, 기존 설치 갱신 |
| [antigravity.md](antigravity.md) | Antigravity CLI용 생성 패키지(`antigravity/`)의 설치·갱신, 스킬 15개와 훅 둘(SessionStart 인계 주입·Stop 체크포인트)의 동작, 사용자가 직접 하는 확인 절차, 하지 않는 것, 권한·데이터·약관 메모, 확인하지 않은 것, 권장 agy 판(v0.48.0), v0.57.0에서 `webapp-principles`를 별도 저장소 `Technoetic/webapp6`로 분리 |
| [reliability.md](reliability.md) | 세션 주입 예산, 기억 주입 진단, Claude Code 권장 버전(2.1.295 이상)·선택형 호스트 버전 확인·SessionStart 실측 절차(미실행), 세션 기록으로 SessionStart 훅의 실행·실패·잘림 확인(`--session-evidence`, v0.31.0), 출처가 있는 로컬 검색, 세대별 백업의 보장 범위와 사용법, [이중 주입·깨진 출력·비동기 훅 실패 값과 선택형 `--plugin-scope`·`--plugin-scope-host`](reliability.md#double-injection-broken-output-and-plugin-scope-optional)(v0.43.0), SessionStart 머리글 줄 무력화(v0.52.0) |
| [evidence.md](evidence.md) | 검증 근거·인계 CLI (v0.11.0+), 선택형 PROOF 성숙도 사다리 `--proof-level`(v0.69.0), 주장 독립성·다출처 값 보존 감사 `audit_claim_independence`(v0.76.0) |
| [lesson-proposals.md](lesson-proposals.md) | 교훈 수정안 기록·검토·적용 (v0.10.0+), 선택형 유지 문구 확인 `preserve-check`(v0.29.0, 읽기 전용), 숨은 텍스트·프롬프트 주입 감사 `hidden-check` 및 선택형 `--reject-hidden-text`(v0.71.0), AI 해석 격리 감사 `audit_interpretation_quarantine`(v0.76.0) |
| [moai-diagnostics.md](moai-diagnostics.md) | 전체 지침량·원문 보존 인덱스 정리 미리보기·분할 인덱스 플립 불변량 검증 `verify_index_flip`(v0.76.0)·요구별 검증 누락 진단(`vault_coverage.py`, v0.68.0 호출자 강제 플래그 포함), 디렉터리 이름 목록 대조(v0.26.0·v0.68.0) |
| [tower-reliability.md](tower-reliability.md) | 교훈 반복 비교·실행 조건 기록·충돌 복구·외부 작업 영수증·단계별 연결 진단 (선택형 소스 추가), 읽기 전용 사례별 뒤집힘 표(`flips`)와 정정·유지 역할(`role`)(v0.31.0), 선택형 실행 종료 분류(`ending`)·`rule_violation_leakage` 거부권·읽기 전용 `endings` 요약(v0.73.0) |
| [improvement-experiments.md](improvement-experiments.md) | v0.27.0의 선택형 네 조건 후보 계보·기본안 유지/보류·수정별 근거와 NO_ENTRY, 기존 실행 비교와 연결, 평균 상승이 가린 퇴행을 보는 사례별 뒤집힘 표(`flips`)와 fixture assertion의 정정·유지 역할(`role`) 안내(v0.31.0), 계획·완료 영수증의 기록 순서 표시(`--receipt-order`, v0.34.0) |
| [improvement-accounting.md](improvement-accounting.md) | v0.30.0의 선택형 평가기 코드·설정 바인딩, 생성·실패·평가·선택·기록 비용 근거와 미측정/부분합 구분, v0.73.0의 선택형 `call_role`·`breakdown`과 읽기 전용 5항 중점 비용 분해(`decompose`) |
| [memory-formation.md](memory-formation.md) | 선택형 기억 형성의 다섯 오염 경로와 정상 업무·저장·후속 행동을 분리하는 오프라인 합성 대조군 평가 |
| [memory-assembly.md](memory-assembly.md) | 원문 대장 후보 추출과 별도 호스트 권한·범위·유효기간 정책에 따른 현재 값 선택, 충돌·근거 부족 보류 |
| [procedural-recall.md](procedural-recall.md) | 현재 native 실행 근거·재사용 조건과 명시적 단계 의존성을 검증하는 읽기 전용 절차 후보 검색 |
| [link-proposals.md](link-proposals.md) | 관련 노트 후보·해시·검토용 diff를 반환하는 읽기 전용 연결 제안 및 모호 대상 충돌 보류 도우미 `resolve_ambiguous_target`(v0.76.0) |
| [memory-patterns.md](memory-patterns.md) | 아홉 논문/공식 코드의 적용 범위, 시간·연결·BM25/RRF·qmd·기억 단위·교훈 관측·연속 작업 평가, 선택형 한글 음절 bigram BM25 |
| [memory-evaluation.md](memory-evaluation.md) | 한국어 근거·구조화 답변 분리 평가, 생성된 상태 변경 순서, 선택형 합성 도구 호출 평가와 실패 진단, 시간 유효성 render-matched 대조군, 선택형 소표본 정확 부호 검정·비율 상한, 선택형 실제 볼트 골드셋 제자리 평가·dev/held-out 분할·키 기반 가명화(v0.26.0), 선택형 응답률·조용한 오류율(`--answer-rates`)·회수 성공률 하한(`--success-bounds`)(v0.29.0), 선택형 답 없음 쌍둥이(`--gold-removal-twins`)·키 가명화 보고서의 행 토큰 정렬(`--redact-row-order token`)과 저장소 도구 `scripts/real_vault_audit.py`의 실제 볼트 표본 감사(초기하 정확 상한)(v0.32.0), 선택형 답 없음 보정 문턱(`--abstention-calibration conformal`)과 표본 감사 계획(`real_vault_audit.py plan`의 표본 크기·합격 확률)(v0.34.0) |
| [memory-revocation.md](memory-revocation.md) | Optional source-bound line revocation, declared derivations and selective preservation across supported memory consumers |
| [memory-lifecycle.md](memory-lifecycle.md) | Cross-process synthetic poisoning, correction, replay and relearning controls with explicit measurement limits |
| [state-revision-evaluation.md](state-revision-evaluation.md) | v0.33.1: offline synthetic state revisions and chained arithmetic dependencies, named controls and digest-bound observation replay |
| [evidence-insufficiency-evaluation.md](evidence-insufficiency-evaluation.md) | v0.33.1: supported answers, insufficient evidence and unsupported premise denials, bounded structured claims and observation replay |
| [support-row-diagnostics.md](support-row-diagnostics.md) | v0.33.1: opt-in complete parsed-row references for audit sampling and physical-line subject/value binding diagnostics; default support counts unchanged. v0.34.0: a left edge for `--bind-subject` subjects that start with a non-ASCII letter, and format guidance for `different_from` rows |
| [evaluation-stability.md](evaluation-stability.md) | v0.24.0의 선택형 언어·문자열 보존 매트릭스, 공개 fixture Kiwi/qmd 순위 비교, Windows 편집 보강과 실제 관측의 한계, v0.25.0의 선택형 측정 조건 기록(프롬프트 캐시·슬롯 부하·반복 일치), v0.26.0의 간헐 실패 테스트의 실패 분류와 반복 측정(x/N·정확 상한) 규칙, v0.31.0의 요청 본문을 읽는 루프백 시험 서버와 ast 검사, v0.34.0의 선택형 문자열 인자 패턴 짝 비교(`--string-patterns`)와 패턴 허용 목록 검사, v0.70.0의 항목 간·항목 내 분산 분해(`item_variance`, `--repeats` 2~5), v0.73.0의 TOST 쌍대 동등성·Harness Tax·파레토 안정성(`scripts/eval_stats.py`) |
| [hardening.md](hardening.md) | 출처·공유 상태·시간 대장·교훈 델타·정제 품질·전송 경고·명시적 토큰 보정·선택형 날조 후보/출처 뒷받침 경고·선택형 동기화 충돌 사본/checkpoint 이후 변경 경고, via_bot 수집 출처·디렉터리 이름 목록 대조(v0.26.0), 다른 대장의 사실 표에만 있는 값 표시(`ledger_table_only`)·선택형 `--primary-text-only`와 기간 표현 정규화(`--normalize-periods`)(v0.31.0), 기본 경로 정규식(제목·frontmatter 줄, 인라인 코드·링크 등)의 선형 시간 처리, `check-support`의 표를 뺀 자리·줄 나눔·자기 인용 BOM 처리, 기간 정규화의 보류 보강·과잉 보류 해소와 생성 시험으로 고정한 알려진 실패 목록, 인증서 corpus 파일의 LF checkout(v0.32.0), 선택형 `--bind-subject` 주어의 왼쪽 경계와 `different_from` 행 안내(v0.34.0), [`constraints_note` 항목별 표시](hardening.md#compact-constraints-note-constraints_note)·[규칙의 사실과 도구 결과](hardening.md#rule-facts-and-tool-results)·[연결 작업 트리 사본과 deny zone](hardening.md#linked-worktree-copies-and-deny-zones)(v0.43.0), 금지 구역 비교 변경에 따른 인증서 전환 절(v0.46.0), 교훈 RETIRE의 선택형 은퇴 사유(v0.47.0), Antigravity CLI 패키지의 Stop 체크포인트(v0.48.0) |
| [release-integrity.md](release-integrity.md) | 공개 자산(ZIP·SHA256SUMS·verification.json), v0.23.0부터의 불변 릴리스 게시 절차, `TZ=UTC0` ZIP 재현 명령과 재빌드 명세(`rebuild_spec`)·선택형 L1/L2 재빌드 확인(`--strict-exit`), 선택형 사용자 확인의 보장 범위, 경고 전용 CI 공급망 점검과 해시 고정 pip-audit 설치·갱신 절차, 고정한 action 커밋의 정확한 태그 주석(v0.32.0), `v*` 태그 규칙 집합·불변 릴리스 밖 태그·SLSA Source 트랙 경계(v0.52.0), 단일 오프라인 3-way 검증기(`scripts/verify_release_offline.py`)·AST 경계 접근 인벤토리(`scripts/verify_boundary_inventory.py`)·정준 프로토콜 벡터(`scripts/generate_protocol_vectors.py`)·태그 간 단조 호환 게이트(`scripts/verify_contract_compat.py`)(v0.81.0) |
| [releases/](releases/) | 릴리스 노트. 최신 소스는 [v0.81.0](releases/v0.81.0.md)이며 [검증 기록](verification/v0.81.0.md)에서 확인한다. [v0.52.0](releases/v0.52.0.md)은 긴 Windows TEMP 경로 시험 문제로 대체한 미공개 후보이며 태그와 당시 기록을 보존한다. [v0.53.1](releases/v0.53.1.md)은 태그 CI 시험 환경 경합으로 대체한 미공개 후보이며 태그와 당시 기록을 보존한다. [v0.77.0](releases/v0.77.0.md)은 분리된 릴리스 검토가 새 선택형 옵션에서 찾은 문제로 대체한 미공개 후보이며 태그와 당시 기록을 보존한다. v0.46.0 노트와 검증 계약 끝에는 2026-11-13 정오표가 있다. v0.45.0은 macOS 시험 경로 문제로 대체한 미공개 후보다. 이전 [v0.80.0](releases/v0.80.0.md) / [v0.79.0](releases/v0.79.0.md) / [v0.78.0](releases/v0.78.0.md) / [v0.77.1](releases/v0.77.1.md) / [v0.76.0](releases/v0.76.0.md) / [v0.75.0](releases/v0.75.0.md) / [v0.74.0](releases/v0.74.0.md) / [v0.73.0](releases/v0.73.0.md) / [v0.72.1](releases/v0.72.1.md) / [v0.72.0](releases/v0.72.0.md) / [v0.71.0](releases/v0.71.0.md) / [v0.70.0](releases/v0.70.0.md) / [v0.69.0](releases/v0.69.0.md) / [v0.68.1](releases/v0.68.1.md) / [v0.68.0](releases/v0.68.0.md) / [v0.67.0](releases/v0.67.0.md) / [v0.66.0](releases/v0.66.0.md) / [v0.65.0](releases/v0.65.0.md) / [v0.64.0](releases/v0.64.0.md) / [v0.63.0](releases/v0.63.0.md) / [v0.62.0](releases/v0.62.0.md) / [v0.61.0](releases/v0.61.0.md) / [v0.60.0](releases/v0.60.0.md) / [v0.59.0](releases/v0.59.0.md) / [v0.58.0](releases/v0.58.0.md) / [v0.57.0](releases/v0.57.0.md) / [v0.56.0](releases/v0.56.0.md) / [v0.55.0](releases/v0.55.0.md) / [v0.54.1](releases/v0.54.1.md) / [v0.54.0](releases/v0.54.0.md) / [v0.53.2](releases/v0.53.2.md) / [v0.53.0](releases/v0.53.0.md) / [v0.52.1](releases/v0.52.1.md) / [v0.51.0](releases/v0.51.0.md) / [v0.50.0](releases/v0.50.0.md) / [v0.49.0](releases/v0.49.0.md) / [v0.48.0](releases/v0.48.0.md) / [v0.47.0](releases/v0.47.0.md) / [v0.46.0](releases/v0.46.0.md) / [v0.45.1](releases/v0.45.1.md) / [v0.44.0](releases/v0.44.0.md) / [v0.43.0](releases/v0.43.0.md) / [v0.42.0](releases/v0.42.0.md) / [v0.41.0](releases/v0.41.0.md) / [v0.40.1](releases/v0.40.1.md) / [v0.39.3](releases/v0.39.3.md)·[v0.38.1](releases/v0.38.1.md)·[v0.37.0](releases/v0.37.0.md)·[v0.36.1](releases/v0.36.1.md)을 보존한다. [v0.40.0](releases/v0.40.0.md)·[v0.39.2](releases/v0.39.2.md)·[v0.39.1](releases/v0.39.1.md)·[v0.39.0](releases/v0.39.0.md)·[v0.38.0](releases/v0.38.0.md)·[v0.36.0](releases/v0.36.0.md)·[v0.35.0](releases/v0.35.0.md)은 공개 전 CI 실패로 대체한 후보이며 태그·당시 기록을 보존한다. 이전 [v0.34.0](releases/v0.34.0.md)의 선택형 기능을 유지한다. v0.33.0은 공개하지 않은 후보이며 그 기능은 v0.33.1로 공개했다 |
| [../SECURITY.md](../SECURITY.md) | 지원 버전, 비공개 취약점 제보, 범위, 알려진 한계(선택형 deny zone 가드 포함, v0.32.0), 비공개 제보 양식 켜짐과 `SessionStart` 글 위생의 한계(v0.52.0) |
| [../assets/adapters/deny-guard/guide.md](../assets/adapters/deny-guard/guide.md) | 선택형 deny zone 가드(Claude Code 전용 PreToolUse 훅 템플릿, 기본 설치 안 함)의 판정표·PowerShell 구문 분석·켜는 법·상태 보고(`adapters.deny_guard`)·지연 실측·한계(v0.32.0), `permissions.ask` 표본과 작업 트리 사본(v0.43.0), 구역 이름의 대소문자·NFC/NFD 표기 차이 무시(v0.46.0), 모든 `deny`·`ask` 사유의 순수 ASCII `Next legal steps:` 복구 안내(v0.58.0), ParseGap ANSI-C `$'...'`·역슬래시 개행 연속·표적 와일드카드/중괄호 글롭 방어(v0.63.0), `sed r/w`·`cmd ^`·PowerShell `-EncodedCommand`·인접 리터럴 문자열 결합·`base64 -d | sh`·`git config` 6종 우회 차단(v0.64.0), GNU `env` 묶음 플래그(`-iu`/`-iC`/`-ivS`)·`-a`/`-C`/`-P`·`-S`/`--split-string=` 완전 언래핑(v0.65.0), 실행 탈취 환경 변수·`git worktree add`·볼트 밖/동적 심링크·정션·워크스페이스 로컬 섀도 실행 파일 차단(v0.67.0, `engine=0.67.0`) |
| [../assets/adapters/lesson-cues/guide.md](../assets/adapters/lesson-cues/guide.md) | 선택형 교훈 단서 훅(Claude Code 전용 PreToolUse 훅 템플릿, 기본 설치 안 함)의 단서 형식·컴파일·켜는 법·상태 보고(`adapters.lesson_cues`)·한계; 권고용이며 효과 미측정(v0.43.0) |

## 내부 작업 기록 / Internal work records

| 위치 | 내용 |
|---|---|
| [verification/](verification/) | 릴리스·기능별 검증 기록(실행한 명령과 결과, 미해결 항목) |
| [security/](security/) | 제공된 OWASP 2026 문서를 기준으로 한 보강 계획·위험별 대응·검증 기록 |
| [validation.md](validation.md) | `0.9.0-local.1` 시점의 로컬 개선판 검증 기록 (역사 기록) |
| [plans/](plans/) | 구현 계획 |
| [superpowers/](superpowers/) | 에이전트 작업용 구현 계획([plans/](superpowers/plans/))과 설계 명세([specs/](superpowers/specs/)) |
| [screenshots/](screenshots/) | README 이미지 자산 |

내부 작업 기록을 별도 폴더로 옮기는 작업은 링크와 테스트 참조가 넓어 아직 하지 않았다.
Moving internal records into a separate folder is deferred because many links and tests
reference their current paths.
