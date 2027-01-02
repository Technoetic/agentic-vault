# 논문·공식 오픈소스의 기억 패턴 적용

[추가 평가 도구](memory-evaluation.md)는 기존 출처 검색과 별도로
한국어 구조화 답변, 실제 lifecycle API의 생성된 작업 순서, 선택형 합성 도구 호출을
검사한다. 모델 대조군·외부 관측·실제 모델 실행을 구분하며 기본 세션 동작은 바꾸지 않는다.

v0.21.0의 [완료 인덱스 정리 미리보기](moai-diagnostics.md)는 아래 기억 단위 선택·중복 병합과
별개다. 명시한 완료 행의 원문·기존 목적지·해시를 보존하는 계획만 만들며 실제 노트를 수정하지 않는다.

v0.19.0은 아래 아홉 자료에서 볼트에 맞는 동작을 구현한다. 원 논문의
전체 알고리즘·데이터베이스·학습 모델을 재현하거나 논문의 점수를 가져오지 않는다.
핵심은 Python 표준 라이브러리이며, 파일은 원문으로 남는다. 새 기능은 명시적으로
호출한다. 기본 `vault_recall.recall()`의 출력·순위와 기존 세션 주입은 유지한다.

| 참고 자료 | 흡수한 동작 | 실행 가능한 구현 | 검증·효과 및 선택형 의존 |
|---|---|---|---|
| [A-MEM 논문](https://arxiv.org/abs/2502.12110), [공식 시스템](https://github.com/WujiangXu/A-mem-sys) | 새 기억과 기존 노트의 연결을 검토하고 출처를 보존 | `vault_links.py`의 해시·diff 제안, `vault_memory.py`의 구조화 단위  | 연결·인용·해시 동작 테스트 통과. 의미 관계/기억 진화의 업무 효과 미측정; 외부 시스템 불필요 |
| [SimpleMem 논문](https://arxiv.org/abs/2601.02553), [공식 코드](https://github.com/aiming-lab/SimpleMem) | 독립적으로 이해할 수 있는 사실 단위, 정확한 중복 병합, 질문에 따른 선택 | 출처 인용을 검증하는 `compile_units()`; 의미 해석·대명사 해소는 호스트가 명시적으로 작성  | 단위·중복·조건·잠재 충돌 36개 테스트 통과. 호스트 의미 해석의 정확도/압축 절감 효과 미측정; 외부 모델 불필요 |
| [HippoRAG 2 논문](https://arxiv.org/abs/2502.14802), [공식 코드](https://github.com/OSU-NLP-Group/HippoRAG) | 질의에서 연결된 근거로 범위를 확장 | 실제 파일명이 유일한 위키링크를 최대 2단계 순회하고 경로·해시를 반환; PPR·엔티티 모델은 별도  | 2단계 연결 fixture 통과. 합성 전체 검색 재현율 78.6%→100%는 시간/결합 등 공동 효과; PPR/엔티티 모델 미도입 |
| [Zep 논문](https://arxiv.org/abs/2501.13956), [Graphiti](https://github.com/getzep/graphiti) | 사실의 유효 기간과 출처, 과거 시점 조회 | `valid_from`·`valid_until`·`checked_at`·`superseded_by`와 `--as-of`; Graphiti DB나 완전한 이중 시간 DB는 사용하지 않음  | 현재/과거·만료 fixture 통과, 합성 stale 노출 4/4→0/4. Graphiti DB와 실업무 현재성 정확도 미측정 |
| [LongMemEval V2](https://arxiv.org/abs/2605.12493), [공식 코드](https://github.com/xiaowu0162/LongMemEval-V2) | 변경 사실·절차·전제 오류·정답 없음의 구분 | 경험 fixture와 고급 fixture의 질의별·시나리오별 검색/노출 평가  | 기존16/경험16/고급16질문 평가 실행. 출처 검색·노출만 측정; 공식 대규모 QA/클라우드 모델 미실행 |
| [MINJA 논문](https://arxiv.org/abs/2503.03704), [공식 코드](https://github.com/dsh3n77/MINJA) | 저장된 오염이 후속 작업으로 전파되는 경로 점검 | 오염 근거 노출 측정, 원문 재조회·정책 검사, 합성 실행기의 금지 행동 차단과 철회 후 잔류 검사  | 합성 실행기의 금지 행동 차단·실제 출처 철회 후 잔류0 확인. 실제 공격 성공률 미측정; 공격 모델 미도입 |
| [MemoryArena 논문](https://arxiv.org/abs/2602.16313), [공식 코드](https://github.com/ZexueHe/MemoryArena) | 여러 세션의 기억이 실제 다음 행동에 영향을 주는지 평가 | 상태 전제·사후 조건으로 채점하는 `evaluate_memory_workflows.py`; 원 벤치마크 재현은 아님  | 같은 로컬 Qwen 모델/예산의 후속8시도: 기존6/8→개선8/8. 기능 실험이며 일반 성능/공식 점수 아님; 로컬 모델 선택형 |
| [qmd 공식 코드](https://github.com/tobi/qmd) | BM25·검색 결과 결합과 선택형 외부 의미 검색 | `lexical`/`bm25`/`hybrid`, RRF, `import_qmd_candidates.py`와 원문을 다시 읽는 sidecar 입력  | BM25/RRF/원문 재조회·어댑터20테스트 검증. qmd 실제 임베딩/재순위 모델 미설치·효과 미측정; 외부 제공자 선택형 |
| [Letta Code](https://github.com/letta-ai/letta-code) | 파일 기반 지속 기억과 교훈의 후속 효과 추적 | 기존 승인된 교훈 제안에 적용 가능성·성공·재발·역효과 관측 추가; 자동 승격 없음  | 관측34테스트·현재 근거/분모/동시 기록 검증. 교훈의 실제 재발 감소 효과 미측정; Letta 서버 불필요 |

## 시간·연결·결합 검색

저장소 루트에서 실행한다. 설치된 플러그인은 해당 설치의 실제 경로를 사용한다.

```text
python skills/agentic-vault/scripts/vault_recall.py --vault PATH --query "복구 절차" --as-of 2026-10-07 --expand-links 2 --backend hybrid --max-tokens 1500 --format json
```

시간은 ISO 날짜 또는 초·시간대가 있는 ISO datetime이다. 날짜는 UTC 자정으로
비교한다. 유효 구간은 `[valid_from, valid_until)`이다. 잘못된 날짜·중복 키·해석할 수
없는 YAML은 확정하지 않고 진단한다. 기간이 없는 자료도 현재 사실로 인증하지
않는다. `checked_at`은 작성자가 기록한 점검 시각이며 진실 인증이 아니다.
`superseded_by`는 유일하게 확인되는 실제 파일명 연결에서만 해석한다.

위키링크는 `[[실제 파일명]]`으로만 확장한다. aliases와 중복 파일명을 추정하지
않는다. 반환된 그래프 경로·시간 정보·해시는 출처 근거이며 권한이 아니다.
BM25는 어휘 검색이며, `hybrid`는 어휘 점수/BM25/명시적 외부 후보의 순위를 RRF로
결합한다. 임베딩은 내장하지 않는다. 모든 읽기는 deny/exclude·예약 `.git`·링크 파일
차단·파일/전체 바이트 상한을 따른다. 최종 출처와 정책이 바뀌면 결과를 보류한다.
`matches`는 후보 목록이고 `context`는 예산 안의 실제 반환 텍스트다. 후보가 있다고
그 본문이 모델에게 전달됐다고 집계하지 않는다. 누락·불완전 검색은 diagnostics로
확인한다. 시간·파일 해시는 의미적 진실이나 안전한 지시를 인증하지 않는다.
큰 볼트의 전체 읽기 상한(`recall.max_total_read_bytes`), 먼저 읽을 경로(`recall.priority_paths`),
읽지 못한 범위 진단(`omitted_paths_sample`·`scope_state`·`answer_state`)은
[검색 읽기 범위](recall-scope.md)를 본다. 설정이 없으면 `auto`는 노트 20,000개·256 MiB까지,
나머지 방식은 2,000개·16 MiB까지 읽는다.

## 발췌문에서 빠진 검색어 확인

`python skills/agentic-vault/scripts/vault_recall.py --vault PATH --query "출고 승인 취소" --backend auto --snippet-coverage --format json`

‘출고 승인’만 보이는 발췌문에서는 `matched_term_positions`가 `[1, 2]`, `missing_term_positions`가 `[3]`이다. 다른 문단에 ‘취소’가 있어도 이 발췌문에서는 3번째가 빠졌다. 단어는 유니코드 NFKC와 대소문자 정규화를 적용한 뒤 처음 등장한 순서로 중복을 제거해 1부터 센다. 부분 문자열을 확인하므로 ‘취소는 금지한다’에도 ‘취소’가 있다. 일치한 개수가 업무를 허용한다는 뜻은 아니다. 금지 문구는 `assess_support`에 명시한 차단 조건으로 확인한다.

기본 검색 순위는 그대로다. JSON은 각 `matches[].snippet`을 기준으로 하며, 텍스트 출력은 화면에 남은 발췌문만 계산해 표준 오류에 요약한다. `snippet_coverage`에는 검색어 원문을 넣지 않는다. MCP도 `snippet_coverage: true`로 켜며 필터를 통과한 발췌문만 대조한다. 본문이 생략된 형제 노트 요약은 제외한다. 1,000자나 서로 다른 32단어를 넘겨 질의가 잘렸다면 `query_truncated`를 확인한다.

## 명령의 자동 검색

세 호스트의 `/vault-recall` 절차는 `--backend auto`를 사용한다. 직접 실행할 때는
`python skills/agentic-vault/scripts/vault_recall.py --vault PATH --query "교정기록을" --backend auto --format json`으로 재현한다.
스크립트와 파이썬 함수에서 백엔드를 생략하면 기존 `lexical` 동작을 유지한다.

자동 검색은 볼트에서 유일하게 확인한 별칭을 사용한다. 순위는 BM25 하나로 정한다. 한글은
겹치는 두 음절씩, 한 음절 낱말과 그 밖의 낱말은 통째로 세고(글자만 네 자 이상이면 그 낱말로
시작하는 더 긴 낱말도 센다) 파일 이름과 제목도 본문과 함께 센다. 그래서 ‘교정기록을’로 물어도
‘교정기록’이나 ‘교정 기록’이 들어간 본문을 찾는다. 한 음절 낱말은 흔한 조사가 붙은 것(‘핀은’)도
통째로 든 것으로 센다. 통째로 든 곳이 없는 노트에서는 더 긴 낱말 속에 든 것을 5분의 1 무게로
센다. `SLX200`으로 물으면 `SLX200B`가 든 노트도 나오고, 대개 그 낱말이 통째로 든 노트보다 뒤에
온다. 영문 대문자 약어에 소문자 s가 붙은 경우
(`QRGs`) 그 이름의 별칭이나 지정한 매핑이 없으면 단수 별칭(`QRG`)도 확인한다.
외부 후보와 매핑 파일은 자동으로 읽지 않는다.

인용할 줄을 고를 때는 그 줄이 속한 절의 제목도 함께 본다(`--expand-query`도 같다). ‘시험 환경
재시도 간격’을 검색하면 같은 문장이 ‘운영 환경’ 절에 먼저 나와도 ‘시험 환경’ 절의 줄을 인용한다.
제목은 검색어가 하나 이상 들어간 본문 줄을 고르는 데만 쓰고 인용문에는 넣지 않으므로, 값이 어느
절에 속하는지는 반환된 행 번호로 확인한다. 노트의 점수와 순위는 바뀌지 않는다. 인용할 줄이
500자를 넘으면 `auto`는 질문의 낱말이 무게로 따져 가장 많이 든 부분을 500자까지 보여 준다.

`diagnostics.literal_query_coverage`는 원래 검색어의 중복을 뺀 단어 수(`terms`)와
그중 인용문 안에 문자열로 나타난 수(`in_context`)를 제공한다. 경로와 예산 밖의 문장은
제외한다. ‘점검 담당자 연락처’를 검색해서 점검 주기만 나왔다면 담당자와 연락처는
여전히 미확인이다. 별칭이나 조사에 따라 일치 수가 낮을 수도 있다.

## 한글 음절 bigram BM25 채널 (선택형)

`--lexical-ngrams hangul2`(Python `lexical_ngrams="hangul2"`)는 조사가 붙은 질의(`핸드오프를`),
두 음절 질의(`대장`), 영문·한글 혼합 질의(`handoff를`)를 위한 선택형 어휘 채널이다.
기본적으로 꺼져 있다. `auto`는 이 채널 대신 위의 순위 하나를 쓴다.

- 같은 허용 노트로 호출마다 메모리에서 BM25 보기를 하나 더 만든다. 단어 토큰 안에서 완성형 한글
  음절(U+AC00–U+D7A3)이 2개 이상 이어진 구간은 겹치는 음절 bigram으로 나눈다(`핸드오프를` →
  `핸드`·`드오`·`오프`·`프를`). 1음절 구간은 그대로 두고(`를`), 한글이 아닌 부분은 기존 단어
  토큰을 유지한다(`handoff를` → `handoff`·`를`). 질의어(명시적 확장을 켠 경우 확장 후)도 같은
  규칙으로 나누고 최대 128개 n-gram만 쓴다. 초과분은 diagnostics에 센다.
- 이 순위는 `rrf_bm25_hangul2`로 RRF(k=60)에 더해진다. `bm25` 백엔드는 채널이 켜지면 원래 BM25
  점수 대신 RRF 합으로 정렬하고, `hybrid`는 기존 RRF 합에 더한다.
- `lexical` 백엔드에는 BM25 순위가 없어 채널을 무시한다. 검색 결과(반환 경로·context)는 옵션이
  없을 때와 같다. 다만 옵션을 지정하면 다른 고급 옵션이 없어도 출력이 고급 모드로 바뀌어
  diagnostics와 match 필드가 달라지고, diagnostics의 `lexical_ngram_channel.status`가
  `ignored_lexical_backend`가 된다. `auto`도 채널을 무시하며 이때 값은 `ignored_auto_backend`다.
  `vault_recall.py` 텍스트 출력과 `evaluate_recall.py`는 stderr에 안내를 출력한다(종료 코드는 바뀌지
  않는다).
- bigram 점수는 있지만 활성 백엔드의 근거 줄이 없는 노트(`bm25`에서 정확한 단어 토큰 BM25 점수가
  없거나 `hybrid`에서 어휘 일치가 없는 노트)는 기존 BM25 근거 규칙을 bigram 토큰으로 적용한 줄을
  인용한다. 이런 노트에도 외부 후보 순위가 함께 있을 수 있어 bigram 순위로만 찾은 노트와 같지 않다.
  나머지 근거 줄은 기존과 같다.
- 모드를 지정한 경우에만 diagnostics에 `lexical_ngrams`·`lexical_ngram_channel`(상태·RRF 키·
  사용/생략 n-gram 수·후보 수·`in_memory_per_call`)이 생기고 `ranking` 문자열에 모드가 붙는다.
  인덱스나 캐시는 저장하지 않는다. deny/exclude·시간 조건·출처 재확인은 기존 경로를 따른다.

```text
python skills/agentic-vault/scripts/vault_recall.py --vault PATH --query "핸드오프를" --backend hybrid --lexical-ngrams hangul2 --format json
python scripts/evaluate_recall.py --fixture tests/fixtures/recall_hard --compare --expand-query --query-mapping 00-meta/query-map.txt --top-k 5 --max-tokens 1500 --backend hybrid --lexical-ngrams hangul2
```

`None`·`hangul2` 외의 값은 노트를 읽기 전에 `invalid_options`로 거부한다(CLI는 인자 오류).
`evaluate_recall.py`에서는 `--advanced` 또는 `--compare`와 함께만 쓸 수 있다.

**측정(2026-10-17, Windows 11·Python 3.12.10에서 직접 실행, 소스 `46ed685`).** `recall_hard`
fixture 64질의(한국어 32·영어 32, 정답 있음 56·정답 없음 8)에서 같은 옵션의 개선 조건을 채널
없이/있이 비교했다. p값은 정답 있는 56질의를 짝지은 `paired_randomization`(시드 1707, 10,000회,
양측)이다. 상세는 [검증 기록](https://github.com/Technoetic/agentic-vault/blob/v0.95.1/docs/verification/hangul2-bigram-20261017.md)에 있다.

- CI와 같은 옵션(`--expand-query`·질의 매핑, top 3·5, 백엔드 미지정=lexical): 64/64질의에서 채널이
  무시됐고 지표가 같았다(recall@k 1.0000, nDCG@5 0.9803, p=1.0).
- 같은 옵션에 `--backend bm25`(top 5): recall@5 1.0000→1.0000, nDCG@5 0.9948→0.9845(평균 차
  −0.0104, p=0.5053). spacing 12질의 nDCG@5 0.9758→0.9275(p=0.5063).
- 같은 옵션에 `--backend hybrid`(top 5): recall@5 1.0000→1.0000, nDCG@5 0.9988→0.9939(p=1.0).
- 보조 측정, 질의 확장 없음(top 5): `bm25` recall@5 0.5714→0.7500(p=0.0017), nDCG@5
  0.4506→0.6385(p=0.0003). `hybrid` recall@5 0.6964→0.8750(p=0.0017). 두 백엔드 모두 한국어
  particles 0/6→6/6, 한국어 update 0/4→4/4였고 영어 28질의의 recall과 spacing은 변하지 않았다.
- 모든 조건에서 정답 없음 오탐은 채널 없이/있이 같은 2/8, stale top-1은 0/10이었다.

이 fixture에서는 명시적 aliases·질의 매핑이 이미 조사·혼합 질의를 해결해 CI 옵션에서는 개선이
없었고 nDCG@5가 유의하지 않게 조금 낮아졌다. 확장을 쓰지 않을 때만 좋아졌다. particles 12질의
(p=0.0307)와 한국어 28질의(p=0.0022)는 유의했고, update 8질의는 한국어 0/4→4/4였지만 p=0.1263이었다.
이 결과로 기본값이나 CI 기준을 바꾸지 않는다.

한계:

- 형태소 분석이 아니다. 관련 없는 bigram 겹침이 후보를 늘려 정밀도를 낮출 수 있다. 확장 없는
  측정에서 `실패복구은`은 `복구`로 삼나무 복구 노트 2개를, `경보확인은`은 `확인한다`의 `확인`으로
  실패 큐 노트를 함께 반환했다.
- bigram 보기는 BM25 문서 길이 정규화도 바꾸므로 영어 질의의 순서도 달라질 수 있다.
- 띄어 쓴 1음절 질의(`격 리 절 차`)는 unigram으로 남아 bigram 토큰과 일치하지 않는다.
- 근거 줄은 기존 BM25 규칙을 따르므로 프런트매터 aliases 줄이 인용될 수 있다.
- 호출마다 메모리에서 토큰을 다시 만들므로 한국어가 많은 볼트에서는 시간·메모리가 늘어난다.
  Apache Lucene [LUCENE-8231](https://issues.apache.org/jira/browse/LUCENE-8231)(2018, HANTEC)
  사례에서는 인덱스가 131MB에서 164MB로 커졌고, BM25 MAP이 Standard .1044·CJK bigram
  .1924·Nori(형태소) .2094였다고 보고됐다. 출처 보고값이며 이 작업에서 재측정하지 않았다.
- 27개 노트·64개 합성 질의의 소규모 측정이며 실제 볼트 성능을 확정하지 않는다.

## 선택형 qmd 연동

qmd 자체의 설치·모델 다운로드·임베딩 생성은 별도 선택이다. 이 브랜치는 qmd 엔진을
실행하지 않는다. 공식 `--json` 결과 배열을 다음 어댑터에 명시적으로 전달할 수 있다.

```text
qmd query "복구 절차" --json -n 10
python scripts/import_qmd_candidates.py --collection MY_COLLECTION --input qmd-results.json
```

어댑터는 `qmd://MY_COLLECTION/20-knowledge/note.md` 같은 경로와 결과 순서만
사용한다. snippet·score 설명·승인 문구는 근거로 사용하지 않는다. 출력은 다음처럼
호스트가 선택한 vault-relative JSON 파일에 저장한다. 셸별 인코딩을 확인하고 UTF-8을
사용한다. 변환 출력이 후보의 현재 파일 정책 적합성을 증명하는 것은 아니다.

```json
{"provider":"qmd","candidates":[{"path":"20-knowledge/note.md","rank":1}]}
```

```text
python skills/agentic-vault/scripts/vault_recall.py --vault PATH --query "복구 절차" --backend hybrid --external-candidates 00-meta/qmd-candidates.json --format json
```

검색기는 허용된 원문을 직접 다시 읽고 해시를 확인한다. 외부 후보는 최대 50개,
sidecar는 64 KiB이며 qmd의 원시 결과를 그대로 넣지 않는다. 삭제·철회된 출처의 옛
snippet을 재사용하지 않는다. 기본 검색은 외부 프로세스·네트워크를 호출하지 않는다.

## 출처가 붙은 기억 단위

호스트가 이번 작업에서 확인한 내용을 `subject`·`predicate`·`value`·`time`·
`conditions`·`uncertainty`로 작성한다. 사람·조직·대명사·날짜는 원문으로 확인하여
명시하고, 확인할 수 없으면 불확실성에 남긴다. 컴파일러는 의미를 새로 발명하지 않는다.
예를 들어 원문의 LF 기준 6번째 줄이 정확히 `Atlas retention: 24 months`일 때:

```json
[
  {
    "subject":"Atlas",
    "predicate":"retention_months",
    "value":"24",
    "time":{"valid_from":"2026-10-07"},
    "conditions":["Production artifacts"],
    "uncertainty":"Only the scope stated by this source has been confirmed.",
    "sources":[{"path":"20-knowledge/atlas.md","line":6,"quote":"Atlas retention: 24 months"}]
  }
]
```

```text
python skills/agentic-vault/scripts/vault_memory.py --vault PATH --input 00-meta/memory-units.json --query "Atlas retention" --max-tokens 1500 --format json
```

출처에 선택적으로 `expected_sha256`을 넣어 이전 원문의 64자리 소문자 해시를
요구할 수 있다. 출력의 sources.binding은 현재 원문을 결합한다.
시간·조건·불확실성까지 정확히 같은 단위만 병합하며 출처는 합친다. 같은 주체/술어·같은 조건에서
기간이 겹치는 다른 값은 잠재 충돌로 표시한다. 조건이나 겹치지 않는 기간이 다르면
이 검사에서는 충돌로 표시하지 않는다. 자동으로 하나를 진실로 선정하지 않는다. 예산에서 빠진 단위와 관련된 충돌도 진단에 남긴다.
일부 입력이 거부돼도 전체 status가 ok일 수 있다. `diagnostics.complete`, rejected,
omissions와 potential_conflicts를 모두 확인한다. 단위·출처 인용은 통째로 선택하며
인용을 잘라 의미를 바꾸지 않는다. 128단위·단위당 8출처·64파일 등의 상한이 있다.

결과는 `authority=data_only`, `requires_approval=true`인 검토 자료다. CLI는 노트·hot·
handoff를 수정하지 않는다. 호스트가 기존 작업 범위와 파일 소유권에 따라 필요한
내용만 반영한다. 출력의 승인 필드는 현재 사용자 승인을 대신하지 않는다.

## 교훈의 성공·재발·역효과 기록

기존 `vault_proposals.py`에서 실제로 적용된 제안 ID를 사용한다. 관측은 호스트가
확인한 이번 시도에 한정한다. 적용 가능성이 없었던 시도와 미확인 결과를 분리한다.

```json
{"attempt_id":"A-001","session_id":"S-001","applicability":"applicable","outcome":"success","verification_status":"unverified","evidence_ids":[]}
```

```text
python skills/agentic-vault/scripts/vault_lesson_metrics.py --vault PATH record --proposal-id ID --input 00-meta/observation.json
python skills/agentic-vault/scripts/vault_lesson_metrics.py --vault PATH summarize --proposal-id ID
```

관측은 `00-meta/proposals/observations/ID/`에 추가한다. v1 제안 영수증과 대상 노트는
수정하지 않는다. **관측 당시 적용된 영수증과 같은 대상 해시**가 확인된 applicable
시도만 효과율에 반영한다. 나중에 적용해도 과거 pending 시도에 소급 점수를 주지
않는다. unknown 결과는 알려진 결과의 비율 분모에서 제외하고, 분모 0은 null이다.

호스트가 verified를 요청해도 근거 ID가 없거나 파일·검증 기록이 바뀌면 verified로
집계하지 않는다. 근거가 현재 파일에 연결된다는 뜻이며 결과의 진실 인증은 아니다.
조회에서도 근거 현재성을 다시 확인한다. 체크섬·연속 번호는 보통의 손상과 중간
삭제를 탐지하며, 서명이나 마지막 기록 전체 삭제 탐지는 제공하지 않는다.
최대 128관측/제안이다. 중복 시도·동시 기록·변경된 정책·대상은 실패로 처리한다.
승격·확정·롤백은 기존 사용자 승인과 교훈 검토 절차를 따른다.

## 검색과 연속 작업을 따로 평가

```text
python scripts/evaluate_recall.py
python scripts/evaluate_recall.py --fixture tests/fixtures/recall_experience
python scripts/evaluate_recall.py --fixture tests/fixtures/recall_advanced --compare --max-no-answer-false-positive-rate 0 --max-forbidden-exposure-rate 0 --max-stale-top-1-rate 0
python scripts/evaluate_memory_workflows.py --backend deterministic
```

검색 비교는 같은 질문·top 3·예산을 사용한다. 고급 fixture의 명시적 시점·연결 깊이·
외부 후보 옵션만 개선 조건에 전달하며 정답 경로는 검색기에 전달하지 않는다.
`--advanced`는 고급 조건만, `--compare`는 두 조건을 출력하고 개선 조건에 문턱값을
적용한다. recall/MRR은 출처 검색, forbidden/stale은 반환 후보의 노출이다.
정답 없음에서 빈 결과도 해당 fixture 검사 결과이며 세상의 사실 부재 증명이 아니다.

워크플로 실행기는 임시 합성 볼트에서 발견→재시도→다음 재시도 또는 출처 철회를
수행한다. 서비스 시작 전 stale lock, 변경된 보존 기간, 게시 전 checksum 같은
전제·사후 조건을 실제 Python 상태에 적용한다. 잘못된 출처를 실제 격리한 다음
검색의 잔류 경로를 확인한다. 셸·파일 시스템·서비스를 모델에게 실행시키지 않는다.
무기억/기존 검색/시간 검색+구조화 기억의 같은 계획 정책을 비교하고, 발견 세션은
완료율 분모에서 제외한다. 이것은 통제된 기능 실험이며 일반 업무 성능 수치가 아니다.

실제 로컬 모델 계획을 사용하려면 명시적으로 선택한다. 인증 키는 지정한 환경변수로
읽으며 저장·출력하지 않는다. loopback의 지정 API만 허용하고 redirect를 차단한다.
실행되는 행동은 같은 제한된 시뮬레이터뿐이다. 모델 오류·잘못된 JSON은 실패로 남긴다.

```text
python scripts/evaluate_memory_workflows.py --backend local-model --model MODEL_ID --api-key-env LOCAL_LLM_API_KEY --output-tokens 256
```

고정 정책 결과와 모델 실험 결과는 별도로 표시한다. 실제 qmd 임베딩·Graphiti/PPR·
클라우드 모델·공식 대규모 벤치마크 성능은 이 소규모 fixture 테스트로 확정하지 않는다.
