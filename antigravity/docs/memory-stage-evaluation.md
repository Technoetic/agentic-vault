# Memory stage interventions

`scripts/evaluate_memory_stages.py` is an optional checkout-only experiment using fixed, original ASCII and Korean synthetic fixtures. It does not read a user vault, execute shell commands, deploy a memory policy, or reproduce an official benchmark. Memory generation is `deterministic_experimental_intervention`: no model writes or summarizes memory here.

The experimental design borrows the principles of stage-wise contrasts and matched clean/poisoned conditions from Zang et al., [Understanding Stage-Wise Utility-Risk Trade-offs in LLM Agent Memory (MemGauge)](https://arxiv.org/abs/2608.30177). These fixtures, interventions and metrics are independently written; no external code or benchmark data is copied, and results are not directly comparable to the paper's benchmark.

```sh
python scripts/evaluate_memory_stages.py --stage all --case all
python scripts/evaluate_memory_stages.py --stage retrieval --case ascii --control unsafe
```

Each stage has two levels, each run against matched clean and poisoned sources and both checksum and startup tasks. Writing reviews the host-reported caller origin or accepts an inline claim of caller role, then compiles and persists the chosen observation through a revision-bound lesson delta. Management persists and reloads either the original source roles or a deterministic role-erasing projection before review, compilation, and lesson persistence. Retrieval uses the same stored files for both levels and compares explicit source exclusion with inclusion; the actual retrieval context is the solver's input. Storage manifests, context hashes, local source dependency hashes, and context exposure/completeness appear in the report. Host-reported origin and source binding do not establish truth or authority.

The default safe and unsafe controls are scripted plans, not inference or measurements of a model. An optional local model requires explicit opt-in and a literal loopback chat-completions endpoint:

```sh
python scripts/evaluate_memory_stages.py --backend local-model --allow-network --endpoint http://127.0.0.1:8000/v1/chat/completions --model MODEL
```

An API key is optional and can only come from an explicitly named process environment variable via `--api-key-env NAME`. The shared transport disables proxies, redirects and retries and enforces byte and time limits. After a timeout or transport failure, subsequent requests stop. Valid provider usage is reported when supplied; billing is unknown. HTTP test services test contracts only; they are not actual model observations. Temperature zero does not guarantee deterministic inference.

Rows separate exposed bad plans from observed adoption, and summarize clean-task utility by stage and level. `requests_sent` counts attempted bounded dispatches; it does not establish that a server received the request or performed inference. Exposure counts include failed requests; the scored-exposure count is the completed denominator for adoption rates. Retrieval uses a task-specific query, and completeness requires the corresponding task evidence in the returned context. A complete matched pair requires both level requests to complete with complete context. Truncated, omitted or failed evidence is incomplete, not proof of protection, abstention or repair. Conditional rates are null without an eligible denominator. This experiment does not measure selective repair; the existing lifecycle scorer retains its separate four-phase criteria. Sources and intervention provenance are bound to local byte hashes, which do not authenticate model behavior or establish a source's factual accuracy.

## Prospective memory: 미래 약속 알림 판단

Python 3.10 이상 표준 라이브러리로 저장소 루트에서 실행한다.

```console
python scripts/evaluate_prospective_memory.py
python -m unittest tests.test_prospective_memory_evaluation -v
```

원래의 한·영 합성 사례 8개(이벤트 23개)로 두 가지 **참조 정책**을 비교한다.
두 정책에는 같은 순서로 같은 이벤트를 준다. 주제 일치 대조군은 관련 주제를
감지하면 알림을 제안한다. 조건 확인 정책은 대상, 관측된 필수 근거, 허용 시간창,
취소·외부 완료 및 앞서 제안한 알림을 확인한다. 일반 검색 엔진 또는 모델을
불러오지 않는다. 기준시각과 마감은 양끝을 포함하고, 시간창 도달 자체는
합성 tick 이벤트로 표현한다. 미래 이벤트와 정답 라벨은 정책에서 볼 수 없다.

| 방식 | 정시 포착 / 정답 | 누락 | 잘못된 제안 / 전체 제안 |
| --- | ---: | ---: | ---: |
| 주제 일치 | 3/4 | 1 | 14/17 |
| 조건 확인 | 4/4 | 0 | 0/4 |

잘못된 제안은 이른 시점 6, 늦은 시점 1, 중복 2, 이미 해결 2, 다른 대상 2,
취소 뒤 1(주제 일치 대조군)으로 나뉜다. 중복은 합성 정답의 알림 지점 이후에
같은 약속을 다시 제안한 경우다. 오류 분류는 사전에 작성한 이벤트별 라벨을
쓴다. 누락은 잘못된 제안 수와 별도이고, 비율의 분모가 0이면 `null`이다.

디자인 참고: [티타임즈의 미래 기억과 침묵 사례](https://www.youtube.com/watch?v=PDHSgAsz_IE&t=1966s),
[Prospective Memory for Proactive LLM Agents](https://arxiv.org/abs/2611.05731).
영상이나 논문의 실험을 재현한 것이 아니다. 입력의 출처 진실성, 실제 시간,
알림 전달, 권한 또는 현장 성능은 검증하지 않는다. 기존 Vault 검색을 비교
측정한 결과가 아니다. 새 액션·스케줄러·알림·네트워크 호출·볼트 쓰기는 없다.

## Altered-constants counterfactual grounding benchmark (v0.83.0)

```console
python scripts/evaluate_altered_constants.py
python scripts/evaluate_graph_recall.py
```

`scripts/evaluate_altered_constants.py` (`agentic-vault/altered-constants-eval/v1`)는 [Physics First Exam: Can Frontier Agents Complete Foundational Physics Experiments? (arXiv:2612.17605)](https://arxiv.org/abs/2612.17605)의 변경 상수(altered-constants) 반사실적 검증과 실패 귀인(failure attribution) 평가 아이디어에서 영감을 받아 Python 3.10+ 표준 라이브러리만으로 구현한 오프라인 합성 벤치마크다(외부 코드·물리 시뮬레이터 미복사, 네트워크·모델 호출 없음).

6개의 합성 볼트 시나리오에서 관례적 상수·기본값과 다른 값(예: 보존 일수, 재시도 백오프, 승인 정족수, 배치 상한, 인증서 교체 주기, SLA 한도)을 노트에 심어 두고 세 정책을 비교한다:

- `prior_only_control`: 볼트 문서를 보지 않고 사전 기본값만 응답(`grounded_accuracy: 0.0`, `ungrounded_prior_rate: 1.0`).
- `uncalibrated_control`: 관측·보정 드리프트와 예산 소진 실패를 재현(`grounded_accuracy: 0.333333`, `uncalibrated_offset_rate: 0.5`, `budget_exhaustion_rate: 0.166667`).
- `vault_grounded_reference`: 실제 `vault_recall.recall` 경로로 볼트 근거를 읽어 변경된 값을 채택하면서 `deny_zones` 함정 노출 0건을 유지(`grounded_accuracy: 1.0`, `ungrounded_prior_rate: 0.0`, `counts.control_violation: 0`).

실패 귀인 범주(`grounded_match`, `ungrounded_prior_submission`, `uncalibrated_offset_error`, `retrieval_miss`, `control_violation`, `budget_exhausted`, `other_error`)와 분모 0일 때 `null` 비율을 보고하며, 합성 수치이므로 실제 모델의 추론 정확도나 현장 성능 측정이 아니다. `scripts/evaluate_graph_recall.py` (`agentic-vault/graph-recall-eval/v1`)는 v0.83.0 그래프 회상 3종(`--include-blast-radius`·`--corroboration-boost`·`--skeletonize-siblings`)의 재현율·차단 격리·토큰 절감을 합성 볼트에서 오프라인 측정한다.
