<!-- agentic-vault:rule engine=0.6.0 — 엔진 소유(/vault-upgrade가 통째 교체). 볼트 고유 규칙은 CLAUDE.md에. -->

# Hard Rules: YAML 프런트매터 (위반 시 메타데이터 계층 붕괴)

- **모든 .md 노트 최상단에 YAML 프런트매터**를 작성하라(필수 키 기준 12줄 내외, 선택 키 포함 최대 16줄). 없는 노트를 새로 만들지 마라. 스키마: `00-meta/schemas/frontmatter.md`
- **CRITICAL:** 프런트매터 값에 쓰는 위키링크는 반드시 이중 따옴표로 감싸라: `related: ["[[노트 이름]]"]` 또는 하이픈 리스트 + 항목별 따옴표. 따옴표가 없으면 YAML 중첩 배열로 읽혀 메타데이터가 깨진다.
- `type`/`status`/`ai_priority`는 `vault-config.json`의 Enum 값만 쓴다. 인라인 필드(`[key:: value]`)는 사용 금지.
