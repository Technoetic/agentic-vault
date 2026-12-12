# 검색·인계·백업 개선에 대한 배포 문안 초안

## 기본 결과 변경

- Claude Code와 Antigravity의 `/vault-recall`, Codex의 `recall` 절차에서
  `--backend auto`를 사용한다. 별칭이 유일할 때 질의를 확장하고 본문을 우선 인용한다.
  한글이 포함되면 두 음절 단위 검색도 결합하므로 순위·인용 줄·실행 시간이 달라질 수 있다.
  기존 방식은 `--backend lexical`로 선택한다. 직접 호출하는 검색 스크립트와 파이썬 함수의
  기본값은 그대로다. 설정 변경이나 외부 서비스가 필요하지 않다.
- `vault_doctor.py --summary`는 세션 시작 시 실제로 넣을 수 있는 인계와 핫 노트만
  준비된 항목에 표시한다. 한쪽만 있으면 `session_handoff` 또는 `hot_context`를 표시하고,
  양쪽이 준비되면 기존 `session_handoff_and_hot_context`를 표시한다.
- `/vault-upgrade`는 경고를 치명 오류로 승격한 볼트에서 엔진을 교체하기 전에 인증서를 대조한다.

## 백업 범위 확인

`backup_vault.py --vault PATH --preview`로 스냅샷을 만들기 전에 작업 파일 수와
금지 구역 포함 건수, 제외 건수, Git 이력 복사 여부를 확인할 수 있다.
기존 백업의 복사 범위는 그대로다. [백업과 복구](../reliability.md)

## 재현과 한계

```text
python scripts/evaluate_recall.py --advanced --fixture tests/fixtures/recall_hard --backend auto --top-k 5 --max-tokens 1500 --layout-invariance
python -B -m unittest tests.test_antigravity_hooks.CrossHostHandoffTests
```

공개 합성 질문 중 답이 있는 한국어 28건과 영어 28건 모두 상위 세 문서에 정답 출처가 있었고
반환 본문에 필수 문구가 있었다. 답이 없는 8건 중 2건에서는 주제가 겹치는 문서가 나왔다.
`literal_query_coverage`는 인용문에 나온 원래 질의 단어 수를 보여 준다.
담당자를 물었는데 점검 주기만 나오면 담당자는 미확인으로 남긴다.
이 자료는 개발 중 확인한 예제다. 새 질문에 대한 모델의 답변 정확도는 별도 검증이 필요하다.

세 호스트의 여섯 방향 인계 검사는 임시 볼트에서 시작 훅을 새 프로세스로 실행한다.
현재 지시와 폐기된 지시를 각각 재생해 결과물을 검사한다.
실제 호스트의 자동 실행과 모델의 판단은 [별도 실험](../handoff-resume.md)으로 확인한다.
