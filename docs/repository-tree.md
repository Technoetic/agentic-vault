# 저장소와 볼트의 폴더 구조

이 저장소에 무엇이 들어 있는지와 `/vault-init`이 만드는 볼트의 폴더를 보여 준다. 쓰는 방법은 [README](../README.md)에 있다.

<!-- md-viz:start:repo-kpi -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="art/repo-kpi-dark.svg">
  <img src="art/repo-kpi.svg" width="640" alt="외부 패키지 0개로 명령 12종과 엔진 스크립트 83개를 구동한다. 태그 v0.95.0 파일 실측 · Python 3.10+ 표준 라이브러리만 사용. 슬래시 명령: 12, Antigravity 스킬 13개; 템플릿 + 규칙: 15+6, .claude/rules/ 설치; 엔진 스크립트: 83, skills/.../scripts/; 시험 모듈: 243, tests/test_*.py; CI 매트릭스: 9, OS 3종 × Python 3종; 외부 패키지: 0, 표준 라이브러리만">
</picture>
<!-- md-viz:end:repo-kpi -->

## 추적 파일 1,269개 영역별 구성 (v0.95.0 기준)

<!-- md-viz:start:repo-composition -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="art/repo-composition-dark.svg">
  <img src="art/repo-composition.svg" width="640" alt="추적 파일 1,269개 중 시험과 문서가 65%를 차지한다. v0.95.0 기준 git ls-tree 집계 (단위: 파일). 시험 · tests/: 401개 · 31.6%; 문서 · docs/: 420개 · 33.1%; 패키지 · antigravity/: 210개 · 16.5%; 스킬·엔진 · skills/: 90개 · 7.1%; 저장소 도구 · scripts/: 72개 · 5.7%; 템플릿·훅 · assets/: 35개 · 2.8%; 명령·훅·설정 (기타): 41개 · 3.2%">
</picture>
<!-- md-viz:end:repo-composition -->

<!-- md-viz:start:repo-tree -->
<details><summary>저장소 2단계 요약 트리 (tree_gen.py 자동 생성)</summary>

```text
agentic-vault-2level/
├── .agents/         ← Codex 로컬 마켓플레이스 설정
│   └── plugins/
├── .claude/         ← 기여자 안내 불러오기 (.claude/CLAUDE.md)
│   └── CLAUDE.md
├── .claude-plugin/  ← Claude Code 플러그인·마켓플레이스 manifest (v0.95.0)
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
├── tests/           ← 단위·통합·계약 회귀 시험 모듈 243개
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

## 저장소 전체 상세 트리 (명령 12종 · 엔진 스크립트 · 템플릿 15종 · 행동 규칙 6종 · 어댑터)

```text
agentic-vault/
├── .claude-plugin/                    ← plugin.json · marketplace.json (v0.95.0 · MIT)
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
├── tests/                             ← 시험 모듈 243개 (CI: OS 3종 × Python 3종)
├── ci/                                ← CI 의존성 감사 요구사항 목록 · 런타임 AST 경계 인벤토리 (`boundary-access.tsv`)
├── .github/workflows/                 ← CI(tests.yml · antigravity-verify.yml)와 릴리스 자동화(release.yml)
├── docs/                              ← 사용자 안내·릴리스 노트·검증 기록 (색인: docs/README.md)
├── SECURITY.md                        ← 지원 버전·비공개 취약점 제보
└── LICENSE                            ← MIT
```

## /vault-init이 만드는 볼트 트리 (말단 폴더 19개 · 읽기 금지 구역 4곳 포함)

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

## Antigravity 생성 패키지 구성 (antigravity/ · 210파일, 태그 v0.95.0 기준)

<!-- md-viz:start:antigravity-package -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="art/antigravity-package-dark.svg">
  <img src="art/antigravity-package.svg" width="640" alt="Antigravity 생성 패키지 210파일은 스크립트와 문서가 70%다. v0.95.0 기준 antigravity/ 구성 (단위: 파일). scripts/ (엔진): 85개; docs/ (연결 문서): 63개; assets/ (템플릿·훅): 35개; SKILL.md (스킬): 13개; references/ (참조): 7개; hooks/ (훅): 4개; 루트 (manifest 등): 3개">
</picture>
<!-- md-viz:end:antigravity-package -->
