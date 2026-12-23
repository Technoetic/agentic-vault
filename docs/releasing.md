# 릴리스하기

> [!IMPORTANT]
> 버전을 올리는 PR을 `master`에 병합하면 검사가 끝난 뒤 전체 공개됩니다. 따로 누르는 공개 버튼은 없습니다. 그런 PR은 병합하기 전에 저장소 소유자에게 버전과 릴리스 노트 전문을 보여 주고 답을 받으세요.

[release.yml](../.github/workflows/release.yml)이 병합된 커밋으로 ZIP, `SHA256SUMS`, `verification.json`을 만들고 태그와 릴리스를 만듭니다. 사람이 태그를 올리거나 파일을 첨부하지 않습니다. 독립 검토 통과 기록이 없으면 게시하지 않습니다.

## 버전 PR 만들기

1. [AGENTS.md](../AGENTS.md)의 Release rules에 따라 매니페스트, healthcheck 스탬프, README, SECURITY.md, docs/codex.md의 버전을 함께 올리고 `antigravity/`를 다시 만듭니다. 버전은 `0.84.1`처럼 숫자 세 개만 씁니다.
2. `docs/releases/v<버전>.md`를 씁니다. 이 파일이 그대로 릴리스 본문이 되고, 첫 줄의 `# ` 제목이 릴리스 제목이 됩니다. 제목에는 버전 번호가 들어가야 하고, 본문의 링크는 모두 `https://`로 시작해야 합니다. `docs/verification/v<버전>.md`에는 검증 범위를 영어로 씁니다.
3. 전체 시험을 돌린 뒤, 변경을 작성하지 않은 검토자에게 PR의 마지막 커밋을 검토받습니다. 검토 규약은 [security-audit-protocol.md](security-audit-protocol.md)입니다.
4. 검토가 통과하면 `docs/verification/v<버전>-review.json`에 결과를 적습니다(아래 형식). 이 파일만 더한 커밋을 올립니다.
5. PR의 **Trial Build** 결과를 봅니다. 병합하면 어떤 버전이 공개되는지, 버전 표기가 서로 맞는지, 첨부 파일이 만들어지는지, 검토 기록이 유효한지 나옵니다. 어긋난 것이 있으면 이유를 알려 주고 실패합니다. 이 작업은 읽기 권한만 쓰고 아무것도 공개하지 않습니다. 검토 기록을 올리기 전에는 이 작업이 실패하는 것이 정상입니다.
6. 소유자의 답을 받고 **Create a merge commit**으로 병합합니다. squash나 rebase로 병합해도 공개는 되지만, 검토한 커밋이 `master` 기록에 남지 않아 나중에 `release_receipt.py review`로 다시 확인할 때 실패합니다.

`master`의 버전이 이미 공개된 상태라면, 버전을 바꾸지 않는 PR은 병합해도 릴리스가 나가지 않습니다.

## 독립 검토 기록

```json
{
  "schema": "agentic-vault/release-review/v1",
  "version": "0.84.1",
  "reviewer": "누가 검토했는지 알 수 있는 설명",
  "reviewer_wrote_the_change": false,
  "reviewed_commit": "검토한 커밋의 40자 ID",
  "reviewed_tree": "그 커밋의 트리 ID",
  "verdict": "PASS",
  "rounds": [
    { "round": 1, "commit": "그 회차에 본 커밋", "verdict": "FAIL", "summary": "찾은 문제와 고친 커밋" },
    { "round": 2, "commit": "reviewed_commit과 같은 값", "verdict": "PASS", "summary": "확인한 내용" }
  ],
  "not_run": ["검토자가 실행하지 않은 것"],
  "report": { "schema": "agentic-vault/security-audit-report/v1", "…": "검토 규약 6절의 보고서" }
}
```

`reviewed_tree`는 `git rev-parse "<커밋>^{tree}"`로 얻습니다. 검토를 다시 받아 이전 기록이 이미 들어 있는 커밋이라면 그 기록을 뺀 트리여야 하므로, 아래 명령이 알려 주는 값을 씁니다.

```text
python scripts/release_receipt.py review --version <버전>
```

- 통과하지 못한 회차도 지우지 말고 `rounds`에 그대로 적습니다. 마지막 회차가 `PASS`이고 `reviewed_commit`의 판정이어야 합니다.
- 기록을 뺀 나머지 파일이 검토한 파일과 하나라도 다르면 게시하지 않습니다. 검토 뒤에 고쳤거나 다른 PR이 먼저 병합되었다면, 합쳐진 상태로 다시 검토받아야 합니다.
- PR의 시험 실행은 `reviewed_commit`이 실제로 `reviewed_tree`의 커밋인지도 확인합니다. 병합 뒤의 실행은 공개할 커밋만 내려받으므로 트리만 비교합니다.
- 이 기록은 어떤 검토가 있었는지를 남길 뿐, 검토자가 누구인지 증명하지 않습니다. 저장소에 커밋할 수 있는 사람은 누구나 쓸 수 있습니다.

## 병합한 뒤에 일어나는 일

1. 이미 공개된 버전이면 아무것도 바꾸지 않고 성공으로 끝납니다. 아니라면 버전 표기, 릴리스 노트, 독립 검토 기록을 확인합니다. 하나라도 맞지 않으면 여기서 멈춥니다.
2. 같은 커밋의 `tests.yml`과 `antigravity-verify.yml`이 끝나기를 기다립니다. 모든 작업이 성공하고, 그 뒤로 `master`의 `.claude-plugin/plugin.json` 파일이 바뀌지 않았어야 다음으로 갑니다. 손으로만 돌리는 `Antigravity live API-key E2E` 작업은 건너뛰어도 됩니다.
3. 첨부 파일 3개를 만들어 초안에 올리고, 다시 내려받아 해시와 본문을 비교합니다. 이 저장소의 릴리스는 게시한 뒤 고칠 수 없으므로 게시 전에 비교합니다. 초안은 쓰기 권한이 있는 사람에게만 보입니다.
4. 주석 태그를 붙이고 초안을 공개합니다. 태그 메시지는 릴리스 제목과 같습니다.

워크플로가 만든 태그는 다른 워크플로를 시작하지 않습니다. 그래서 v0.84.0까지 있던 태그 CI 실행은 없고, 같은 커밋의 `master` 실행이 근거입니다.

게시한 뒤에는 [릴리스 무결성 확인](release-integrity.md#사용자-확인선택)의 명령으로 공개된 파일을 따로 확인합니다.

## 병합을 되돌리고 싶을 때

공개되기 전이라면 Actions에서 **Release** 실행을 먼저 취소하고, 버전을 되돌리는 PR을 병합하세요. 되돌린 뒤에는 옛 실행을 다시 돌려도 공개되지 않습니다. 이미 공개되었다면 고친 새 버전을 내세요.

## 실패했을 때

원인을 고친 뒤 Actions에서 실패한 실행의 **Re-run failed jobs**를 누르세요. 앞선 실행이 남긴 초안을 지우고 처음부터 다시 만듭니다. 그 초안을 손으로 고쳤다면 고친 내용도 사라집니다.

`v*` 태그는 저장소 규칙 때문에 옮기거나 지울 수 없습니다. 태그를 붙인 뒤 공개에 실패하면 태그만 남습니다. 워크플로는 그 태그를 지우려 하지 않으며, 같은 실행을 다시 돌리면 그 태그를 그대로 써서 공개를 마칩니다. 그 커밋으로 공개할 수 없게 되었다면 다음 버전 번호로 올리세요.

> [!WARNING]
> `master`에 올린 버전이 실패해서 아직 공개되지 않았다면, 다음에 병합하는 PR이 그 버전을 공개할 수 있습니다. 병합한 뒤의 파일과 맞는 검토 기록이 있을 때만 그렇지만, 버전을 바꾸지 않는 PR이라도 이때는 소유자에게 먼저 물어보세요.

- **`is not released: … does not record a passed independent review`**: 검토 기록이 없거나, 통과가 아니거나, 검토한 뒤 파일이 달라졌습니다. 자세한 이유는 바로 위 `release stopped:` 줄에 있습니다. 검토를 받아 기록을 더한 PR을 병합하세요. 검사를 피하려고 기록만 고치지 마세요.
- **검사 실패**: 검사를 먼저 다시 돌려 통과시키세요. 코드를 고쳐야 하면 고친 뒤 다시 검토받아야 합니다.
- **`without a published release`**: 같은 이름의 태그가 다른 커밋에 있거나, 사람이 만든 태그입니다. 워크플로는 그 태그를 쓰지 않습니다. 태그를 만든 사람이 `github-actions[bot]`이면 그 커밋의 실행을 다시 돌리세요. 그 실행이 `has moved on`으로 멈추거나 사람이 만든 태그라면 다음 버전 번호로 올리세요.
- **`has moved on`**: 버전을 되돌렸거나, 다음 버전을 이미 병합했거나, `.claude-plugin/plugin.json`의 다른 내용을 고쳤습니다. 옛 커밋은 공개하지 않습니다. `master`의 최신 실행이 현재 버전을 맡습니다.
- **`Someone else's draft`**: 같은 태그를 쓰는 초안을 사람이 만들었습니다. 그 초안을 공개하거나 지우세요.
- **`published by hand during this run`**: 실행하는 동안 사람이 같은 버전을 공개했습니다. 다시 돌리면 아무것도 바꾸지 않고 성공으로 끝납니다. 남은 초안이 있으면 지우세요.
- **초안을 만들 때 HTTP 403이나 404**: 병합한 뒤 `master`의 워크플로 파일이 또 바뀌면 GitHub이 옛 커밋의 릴리스를 거절할 수 있습니다. `master`의 최신 실행을 다시 돌리세요. 이 버전의 태그가 이미 있어 그 실행도 멈추면 다음 버전 번호로 올리세요.

다시 돌리기는 첫 실행부터 30일 동안 할 수 있습니다. 커밋 메시지에 `[skip ci]`가 있으면 검사도 릴리스도 실행되지 않습니다.

## 공개 직전 승인 켜기

지금은 꺼져 있습니다. 켜려면 저장소의 **Settings → Environments → release**에서 **Required reviewers**에 승인할 사람을 넣습니다. `release`가 없으면 같은 이름으로 만드세요. 워크플로 파일은 고치지 않습니다. 켜면 검사가 통과한 뒤 그 사람이 승인해야 공개됩니다. 승인자 본인이 병합한 경우에도 승인할 수 있게 하려면 **Prevent self-review**는 꺼 두세요. 끄려면 승인자를 지웁니다. 승인을 기다리는 동안에는 뒤에 병합한 커밋의 릴리스 실행도 차례를 기다립니다.

## 스크립트를 고칠 때

[release.cjs](../.github/release/release.cjs)와 시험은 Technoetic의 여러 저장소가 함께 쓰려고 만든 것입니다. 이 저장소에만 해당하는 내용은 [recipe.cjs](../.github/release/recipe.cjs)와 [release_receipt.py](../scripts/release_receipt.py)에 있습니다. PR의 시험 실행은 `v0.84.0` 태그로 파일을 다시 만들어 공개본과 비교합니다. ZIP과 릴리스 본문은 바이트까지 같아야 합니다. v0.84.0의 `verification.json`은 손으로 썼으므로 커밋, 트리, ZIP, 재빌드, 인증서 값이 같은지 비교합니다. 만드는 방법을 일부러 바꿨다면, 새 방법으로 처음 공개한 버전으로 `recipe.cjs`의 `baseline`을 바꾸세요.
