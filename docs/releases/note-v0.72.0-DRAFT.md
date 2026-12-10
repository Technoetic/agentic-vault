# DRAFT — v0.72.0 릴리스 노트 초안 (미발행, 검토용)

> 이 파일은 초안이다. 발행본은 `docs/releases/v0.72.0.md`이며, 이 초안은 그 내용을 검토용으로 요약한 것이다. 발행 전에 `docs/verification/v0.72.0.md`의 요구 관문을 모두 통과해야 한다.

## 한 줄 요약

내장 TypeSafe Jev와 BizRouter Decisions 외부 판단 API를 모두 제거한다. 외부 판단 기능 자체가 사라진다. **Breaking change**이다.

## 무엇이 바뀌나

- Jev 제거: `jev_client.py`·`jev_ask.py`·`commands/jev-ask.md`·`docs/jev-judgments.md`·`docs/jev-first-contract.md`·`skills/jev-ask/`·`tests/test_jev_ask.py`·`tests/test_jev_client.py` 삭제.
- BizRouter 제거: `bizrouter_client.py`·`bizrouter_ask.py`·`commands/bizrouter-ask.md`·`docs/bizrouter-judgments.md`·`tests/test_bizrouter_decisions.py` 삭제.
- 외부 판단 기능 자체 삭제: `vault_judge.py`·`commands/vault-judge.md`·`vault_connectors.py`·`scripts/rerank_candidates.py`와 관련 테스트 삭제.
- 비밀 필터(`SENSITIVE`, `contains_sensitive`)는 로직 그대로 `secret_filter.py`로 분리해 로컬 용도(유출·린트 검사, 로컬 증거 준비, 세션 훅 출력 마스킹)로 유지. `JevError`는 `DecisionError`로 이름을 바꿔 같은 allowlist 코드를 유지.
- 로컬 증거 준비: `scripts/evaluate_revocation_egress.py`에 `prepare_evidence`를 새로 만들어 예전 판단 증거 바인딩을 로컬로 수행(외부 호출 없음).
- 스킬 라우팅 픽스처: BizRouter 케이스 5건 제거(32건 → 27건), 고정 다이제스트 재계산.
- Antigravity 스킬 15개 → 13개, 명령 14종 → 12종, 엔진 스크립트 70개 → 66개, 시험 모듈 205개 → 201개.

## Breaking change 상세 (사용자 영향)

1. Jev·BizRouter를 직접 호출하던 스크립트·훅·볼트 사본(`jev_client.py`·`jev_ask.py`·`bizrouter_client.py`·`bizrouter_ask.py`)은 동작하지 않는다. 외부 판단 대체재는 없으며, 직접 질문·파일 근거 질문은 호스트가 로컬 근거로 답한다.
2. `TYPESAFE_API_KEY`와 `BIZROUTER_API_KEY`는 더 이상 읽지 않는다. Jev 모델명(`typesafe/jev-1.13.0`, `typesafe/jev-latest`)과 BizRouter 모델(`google/gemini-decision-1`)은 더 이상 존재하지 않는다.
3. `/vault-judge`, `/bizrouter-ask`, `/jev-ask` 명령과 `--provider bizrouter`, `--provider jev`, `--escalate-bizrouter`, `--allow-network` 판단 전송이 사라졌다.
4. **경고 승격 인증서 전환:** 묶는 파일 중 `jev_client.py`가 `secret_filter.py`로 바뀌고 그 문서 주석도 달라져 `checker_sha256`가 `3754f606efe8d48c55d5a835bf78552dc9deb6379673d883c5cb9eb56010e79d`에서 `5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f`로 전환된다. 경고를 `fatal`로 승격해 쓰던 볼트는 승격 해제 → 모든 엔진 사본 정렬 → 인증서 재생성 → 재승격 순서를 따라야 한다.

## 바뀌지 않는 것

- 비밀 필터 로직은 바이트 단위로 동일하다(필터가 막는 자격증명 꼴과 허용 범위는 그대로).
- `docs/releases/*`·`docs/verification/*`·`docs/superpowers/*`와 `docs/security/owasp-2026-verification.json`은 발행된 역사 기록이라 Jev·BizRouter 언급을 그대로 둔다.

## 검증 상태 (초안 작성 시점)

- `tests/test_v0720_external_judgment_removal.py` 신규, `V0720ReleaseMetadataTests` 신규, `V0710ReleaseMetadataTests`는 발행된 v0.71.0 텍스트를 읽도록 전환.
- 전체 스위트·150자 Windows TEMP·Hypothesis 상태기 시험·CI·독립 적대적 검토는 발행 전 `docs/verification/v0.72.0.md`의 요구 관문대로 수행해야 한다.
