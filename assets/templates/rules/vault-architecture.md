<!-- agentic-vault:rule engine=0.6.0 — 엔진 소유(/vault-upgrade가 통째 교체). 볼트 고유 규칙은 CLAUDE.md에. -->

# 볼트 아키텍처 맵 (디렉토리별 접근 규칙)

- `00-meta/` — 시스템 규칙·스키마·스크립트. 볼트 전체 지도는 `index.md`, 500단어 핫 컨텍스트는 `hot.md`.
- `10-inbox/` — 수집 대기열(quick/voice/web). 정제 후 20-knowledge로 옮긴다.
- `20-knowledge/` — 영구 지식(concepts/domains/patterns/references/tools/sources). sources는 원전·긴 보고서, tools는 검증된 사용법·운영 가이드다. 고립 노드를 만들지 마라.
- `30-journal/` — 일일 로그 `YYYY/MM/YYYY-MM-DD.md`와 주간·분기 회고.
- `40-people/` — 인물·조직·미팅 기록(individuals/organizations/interactions).
- `50-projects/` — 활성 프로젝트(context/tasks/handoff/decisions/mistakes).
- `90-assets/` — 이미지·PDF·원시 데이터. 바이너리를 읽지 말고 본문에서 `![[파일명.png]]` 임베드로만 참조하라.
- **DENY ZONE (읽기·스캔 절대 금지, 검색 범위에서도 제외):** `10-inbox/_processed/`, `20-knowledge/_archive/`, `50-projects/_completed/`, `90-assets/`, `.obsidian/`
  이곳으로는 **셸 move로 옮기고 파일명은 바꾸지 마라**. 프런트매터(`status: archive`, `ai_priority: archive`)는 반드시 옮기기 전에 고쳐라.
- `00-meta/scratch/step_archive/` — 임시 조사 산출물(스크린샷·원시 데이터)을 둔다. 지식 노트를 두지 마라.
- `00-meta/scripts/` 하위의 `.env`(비밀키)를 읽거나 출력하지 마라.
- 이 구조 밖에 파일·폴더를 임의로 만들지 마라. 볼트 루트에는 새 파일을 만들지 마라(예외: CLAUDE.md·AGENTS.md 같은 최상위 계약 파일).
