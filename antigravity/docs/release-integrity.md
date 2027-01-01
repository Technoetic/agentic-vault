# 릴리스 무결성 확인

공개 릴리스에 올리는 파일, v0.23.0부터 적용하는 GitHub 불변 릴리스(immutable release) 게시 절차,
사용자가 선택해서 할 수 있는 확인 방법과 각 확인의 보장 범위를 정리한다. 확인은 선택 사항이다.
건너뛰어도 설치·사용 방법은 같고, 플러그인 런타임은 이 확인을 위해 네트워크나 모델을 호출하지 않는다.

GitHub 기능 설명은 공식 문서 [Immutable releases](https://docs.github.com/en/code-security/supply-chain-security/understanding-your-software-supply-chain/immutable-releases)가
보고한 내용이다. 아래 2026-10-17의 개수·종료 코드·출력은 당시 GitHub API와 GitHub CLI 2.98.0으로
직접 조회·실행한 측정값이며 각 항목에 대상 수를 적는다. 저장소의 현재 불변 릴리스 설정은
2026-10-20 API 조회에서 `"enabled": true`, `"enforced_by_owner": false`였다. v0.23.0과 v0.24.0은
불변 릴리스로 게시됐고(같은 날 `gh release view`의 `isImmutable`이 둘 다 `true`), v0.25.0도 2026-10-19
게시 직후 확인에서 `immutable: true`였다(별도 게시 후 기록). 현재 v0.95.0의 최종 소스·CI·ZIP/blob 대조와
재빌드 명세는 [릴리스 검증](https://github.com/Technoetic/agentic-vault/blob/v0.95.0/docs/verification/v0.95.0.md)과 게시 전 릴리스 자산 `verification.json`에 기록한다. 게시 뒤 릴리스 증명·공개 재다운로드 확인은 별도
`post-publication.json`에 보관한다. 게시 전 대기 상태를 검증 통과로 해석하지 않는다.

## 공개 자산

| 파일 | 내용 |
|---|---|
| `agentic-vault-VERSION.zip` | 태그 커밋의 소스 ZIP. 릴리스에 직접 올린 파일이며 GitHub가 내려받을 때 만드는 "Source code (zip/tar.gz)"와 다르다 |
| `SHA256SUMS` | ZIP과 `verification.json`의 SHA-256 목록 |
| `verification.json` | 최종 Git 소스, 메타데이터 검사, CI, 압축본·blob 대조, 독립 검토를 담은 검증 영수증. v0.26.0부터 재빌드 명세(`rebuild_spec`)도 담는다 |

아래 `TAG`는 확인할 릴리스 태그(예: `v0.27.0`), `VERSION`은 태그에서 앞의 `v`를 뺀 번호다.
2026-10-17 v0.23.0 게시 전 GitHub 릴리스 23개 중 v0.15.0부터 v0.22.1까지 10개가
이 세 파일을 올렸다(당시 측정).
v0.84.1부터 ZIP은 [`release.yml`](https://github.com/Technoetic/agentic-vault/blob/v0.95.0/.github/workflows/release.yml) 워크플로가 `master`에 병합된 커밋에서 `git archive`로 만들어
올린다. `SHA256SUMS`와 `verification.json`도 같은 실행에서 만든다. 독립 검토 통과 기록이 없으면 게시하지 않는다. 버전을 올리고
게시하는 절차는 [릴리스하기](https://github.com/Technoetic/agentic-vault/blob/master/docs/releasing.md)에 있다. v0.84.0까지는 유지관리자가 직접 만들어 올렸고 CI가 만든 파일이 아니다
(v0.22.1 `verification.json` 기록).
v0.48.0부터 ZIP에는 커밋한 Antigravity CLI 생성 패키지 `antigravity/`도 들어 있다. 풀어서 그 폴더를 agy의 로컬
설치 경로로 쓸 수 있다([Antigravity CLI 안내](antigravity.md#설치)).
만드는 명령과 다시 만들어 대조하는 방법은 아래 "ZIP 재현과 재빌드 명세"에 적는다.

## v0.23.0부터: 불변 릴리스

불변 릴리스는 게시한 뒤 자산과 연결된 Git 태그를 바꿀 수 없는 릴리스다. 공식 문서의 내용은 다음과 같다.

- 태그는 특정 커밋에 고정되어 릴리스가 있는 동안 이동·삭제할 수 없다. 릴리스를 지우면 태그도 지울 수 있지만
  같은 태그 이름은 다시 쓸 수 없다.
- 릴리스에 올린 자산은 수정·삭제할 수 없다. 제목·릴리스 노트, pre-release·latest 표시는 바꿀 수 있다.
- 게시할 때 GitHub가 **릴리스 증명**(release attestation)을 자동으로 만든다. 태그, 커밋 SHA, 릴리스 자산을 담은
  서명 기록이다.

불변 설정은 켠 뒤에 게시하는 릴리스에만 적용되고 이미 게시한 릴리스에는 소급되지 않는다. 이 내용은 저장소 설정 안내
[Preventing changes to your releases](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/establish-provenance-and-integrity/prevent-release-changes)가
보고한 것이다.

- **v0.52.0(2026-11-16):** 저장소에 `refs/tags/v*`를 대상으로 하는 태그 규칙 집합(ruleset)을 두었다. 갱신(`update`)과
  삭제(`deletion`)를 막는 규칙을 켜고 생성 규칙은 넣지 않아 태그 생성은 막지 않으며, 우회 주체(bypass actor)는 없다. 불변 릴리스는 설정을 켠 뒤
  게시한 릴리스의 태그만 잠근다. 같은 날 `git ls-remote --tags`와 `gh api repos/Technoetic/agentic-vault/releases`(초안은
  쓰기 권한이 있는 인증 조회에서만 보인다)로 세면 v0.52.0 이전 태그 70개 가운데 41개가 불변 릴리스 밖에 있었다. 불변
  설정 전에 게시한 릴리스 23개, 초안만 있는 태그 4개, 릴리스가 없는 태그 14개다. 규칙 집합은 켜져 있는 동안 이 태그들도
  옮기거나 지우지 못하게 한다. 같은 날 비공개 취약점 제보도 켰다([보안 정책](https://github.com/Technoetic/agentic-vault/blob/v0.95.0/SECURITY.md#reporting-a-vulnerability)).
  v0.52.0은 공개하지 않은 후보다. 그 태그는 릴리스가 없는 태그로 남아 불변 릴리스 밖에 있으며, 규칙 집합이 켜져 있는 동안 옮기거나
  지울 수 없다. v0.52.1은 태그를 push하기 직전에 두 설정을 다시 읽어 그대로 켜져 있는지 확인한다([검증 계약](https://github.com/Technoetic/agentic-vault/blob/v0.95.0/docs/verification/v0.52.1.md)).

v0.84.1부터는 아래 2~4단계를 `release.yml`이 한다. 워크플로는 초안에 올린 파일을 다시 내려받아 해시와 본문을 비교한 뒤에
태그를 만들고 게시한다. 1단계의 설정은 워크플로의 권한으로 읽을 수 없으므로 유지관리자가 확인하고, 게시 결과의 `immutable` 값은
실행 기록에 남긴다. 5단계는 게시 뒤 따로 한다. 아래는 v0.84.0까지 유지관리자가 손으로 한 순서다.

게시 순서(유지관리자, v0.84.0까지):

1. 저장소 Settings의 Releases 섹션에서 **Enable release immutability**가 켜져 있는지 확인한다.
   `GET /repos/Technoetic/agentic-vault/immutable-releases`의 2026-10-20 응답은 `"enabled": true`,
   `"enforced_by_owner": false`였다.
   v0.23.0 게시 전인 2026-10-17 조회의 `"enabled": false`는 당시 관측이며 현재 설정이 아니다.
2. 태그를 push한 뒤 릴리스를 **초안**(draft)으로 만든다. 초안과 그 태그는 아직 잠기지 않는다.
3. 세 자산을 모두 초안에 올리고 이름과 개수를 확인한다.
4. 초안을 게시한다. 게시하면 자산과 태그가 잠기고 릴리스 증명이 생긴다. 이후 자산을 고쳐야 하면 새 태그로 다시
   릴리스한다.
5. 게시 후 아래 사용자 확인을 직접 실행하고 별도 `post-publication.json`에 결과를 남긴다.
   게시 전의 `verification.json`은 이미 잠긴 자산이며 자기 자신의 나중 검증 결과를 추가할 수 없다.
   게시 후 기록은 불변 릴리스 자산 밖에 보관하고 운영 인계에서 경로를 연결한다.

```text
gh release create TAG --draft --verify-tag --title "TAG — 제목" --notes-file NOTES.md -R Technoetic/agentic-vault
gh release upload TAG agentic-vault-VERSION.zip SHA256SUMS verification.json -R Technoetic/agentic-vault
gh release view TAG --json isDraft,assets -R Technoetic/agentic-vault
gh release edit TAG --draft=false -R Technoetic/agentic-vault
gh release view TAG --json isImmutable -R Technoetic/agentic-vault
```

`--verify-tag`는 원격에 태그가 없으면 릴리스를 만들지 않는다. 업로드와 게시를 나눈 것은 되돌릴 수 없는 게시 전에
자산을 확인하기 위해서다.

v0.23.0부터 텍스트 자산 `SHA256SUMS`와 `verification.json`은 LF 바이트로 쓴다(CR 없음). 이전 릴리스는 그렇지 않았다.
v0.14.0부터 v0.22.1까지 올린 `SHA256SUMS` 11개 중 6개가 CRLF였다
(v0.14.0·v0.15.0·v0.18.0·v0.20.0·v0.21.0·v0.22.1, 바이트 단위 측정). GNU coreutils 8.32의 `sha256sum -c`는
줄 끝 CR을 파일 이름의 일부로 읽어 v0.22.1의 두 파일을 찾지 못하고 종료 코드 1을 냈다. LF인 v0.16.0에서는
같은 명령이 통과했다(측정). 불변 릴리스에서는 게시 뒤 이 파일을 고칠 수 없다.

## 사용자 확인(선택)

세 파일을 한 폴더에 내려받는다. 릴리스 페이지에서 받거나 다음 명령을 쓴다.

```text
gh release download TAG -R Technoetic/agentic-vault
```

### 1. SHA256SUMS 대조(모든 릴리스)

v0.22.1까지의 일부 `SHA256SUMS`는 CRLF라서 `sha256sum -c`로 대조하려면 CR을 지워야 한다. 아래 명령은 CR을 지운 뒤
대조하므로 LF로 쓴 v0.23.0 파일과 이전 CRLF 파일에 모두 그대로 쓸 수 있다.

Linux·Git Bash:

```text
tr -d '\r' < SHA256SUMS | sha256sum -c -
```

macOS(실행해 보지 않았다):

```text
tr -d '\r' < SHA256SUMS > SHA256SUMS.lf
shasum -a 256 -c SHA256SUMS.lf
```

Windows PowerShell:

```powershell
Get-Content SHA256SUMS | ForEach-Object {
  $expected, $name = $_ -split '\s+', 2
  $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $name).Hash
  if ($actual -eq $expected) { "OK      $name" } else { "FAILED  $name" }
}
```

모든 줄이 `OK`이면 통과다. CRLF인 v0.22.1과 LF인 v0.16.0의 자산 각 2개로 Git Bash(GNU coreutils 8.32)와
Windows PowerShell 5.1에서 모든 줄이 `OK`였다. 한 바이트를 덧붙인 v0.22.1 사본은 두 방법 모두 `FAILED`로
표시했다(측정).

### 2. 릴리스 증명 확인(v0.23.0부터)

GitHub CLI는 2.81.0부터 아래 두 명령을 제공하고, 2.93.0에서 이 명령들이 TUF 저장소 미러 요청에 인증 헤더를
넣던 취약점(GHSA-8xvp-7hj6-mcj9)을 고쳤다(GitHub CLI 릴리스 노트 보고). 2.93.0 이상을 쓴다.

```text
gh release verify TAG -R Technoetic/agentic-vault
gh release verify-asset TAG agentic-vault-VERSION.zip -R Technoetic/agentic-vault
```

- `gh release verify`는 릴리스 증명이 있고 서명이 유효한지 확인하고, 증명에 담긴 자산의 digest를 출력한다.
- `gh release verify-asset`은 내려받은 파일의 digest가 그 릴리스 증명의 대상(subject)에 있는지 확인한다.
  `SHA256SUMS`와 `verification.json`도 같은 명령으로 확인한다.
- 성공하면 종료 코드 0이다. `verify`는 `✓ Release <태그> verified!`, `verify-asset`은
  `✓ Verification succeeded! <파일> is present in release <태그>`를 출력한다(다른 저장소의 불변 릴리스로 각 1건
  측정: zizmorcore/zizmor-action v0.7.1, zizmorcore/zizmor v1.31.1 자산 1개). 증명이 없거나 파일이 다르면 종료
  코드 1이다. 이 저장소의 v0.22.1 ZIP은 `no attestations found for tag v0.22.1`, 그 릴리스에 없는 파일은
  `does not contain subject`로 실패했다(측정).
- GitHub가 자동으로 만드는 "Source code (zip/tar.gz)"는 내려받을 때 생성되므로 `verify-asset`으로 확인할 수 없다
  (공식 문서). 릴리스에 올린 `agentic-vault-VERSION.zip`을 확인한다.
- 이 확인은 건너뛰어도 된다. 하는 경우 1의 `SHA256SUMS` 대조와 함께 쓴다.

### 3. 빌드 출처 증명 확인(v0.95.0부터)

v0.95.0부터 릴리스를 공개한 뒤 `release.yml`의 별도 작업이 세 파일의 SLSA 빌드 출처 증명(provenance)을 남긴다.

```text
gh attestation verify agentic-vault-VERSION.zip --repo Technoetic/agentic-vault
```

어느 워크플로가 서명했는지까지 정해서 확인하려면 다음처럼 쓴다.

```text
gh attestation verify agentic-vault-VERSION.zip --repo Technoetic/agentic-vault --signer-workflow Technoetic/agentic-vault/.github/workflows/release.yml
```

- 통과하면 그 파일과 SHA-256이 같은 파일을 이 저장소의 워크플로 실행이 만들었다고 서명했다는 뜻이다. 증명에는 저장소,
  워크플로 파일, 커밋, 실행 번호가 들어 있다. `SHA256SUMS`와 `verification.json`도 같은 명령으로 확인한다.
- 서명은 파일을 만든 작업이 아니라 같은 실행의 다음 작업이 한다. 그 실행이 직접 공개한 파일의 해시만 넘겨받으므로,
  이미 공개된 버전의 파일에는 서명하지 않는다.
- v0.94.0까지의 릴리스에는 이 증명이 없어 명령이 실패한다. 2의 릴리스 증명과는 다른 증명이다.
- 공개는 이 작업을 기다리지 않는다. 공개 직후이거나 이 작업이 실패했다면 릴리스는 있는데 증명이 없을 수 있다.
  공개하자마자 끊긴 작업을 다시 돌린 버전과 사람이 직접 공개한 버전에도 증명이 없다.
- 이 저장소에서 명령을 실행해 본 결과는 아직 적지 않았다. 설명은 [`actions/attest`](https://github.com/actions/attest)와
  GitHub CLI 문서를 따른다.

## ZIP 재현과 재빌드 명세

ZIP 항목의 시각 필드에는 시간대가 없다. git은 `git archive`로 ZIP을 만들 때 커밋 시각을 실행 환경의 지역
시간대로 바꿔 적는다(git 소스 `archive-zip.c`의 `localtime_r`). 그래서 같은 태그도 시간대가 다르면 다른 파일이
된다. Reproducible Builds의 [Archive metadata](https://reproducible-builds.org/docs/archives/) 문서는 ZIP 시각에
시간대가 없으니 풀 때 `TZ=UTC`를 쓰라고 권하고, `git archive`가 결정적인 출력을 약속하지 않는다고 적는다(문서 보고).
만들 때 `TZ=UTC0`로 고정하는 근거는 이 권고가 아니라 위 git 소스와 아래 측정이다.

### 만드는 명령(v0.26.0부터)

태그가 있는 저장소에서 다음 명령으로 ZIP을 만든다. v0.84.1부터 워크플로도 같은 명령을 쓴다. `VERSION`은 앞의 `v`를 뺀 번호다.
v0.26.0 ZIP이 이 절차로 만드는 첫 릴리스 자산이다(`TZ=UTC0`, `--prefix agentic-vault-0.26.0/`).

Linux·macOS·Git Bash:

```text
TZ=UTC0 git -c core.autocrlf=false archive --format=zip --prefix=agentic-vault-VERSION/ -o agentic-vault-VERSION.zip vVERSION
```

Windows PowerShell(원래 `$env:TZ`를 저장했다가 끝나면 되돌린다):

```powershell
$savedTz = $env:TZ
try {
  $env:TZ = 'UTC0'
  git -c core.autocrlf=false archive --format=zip --prefix=agentic-vault-VERSION/ -o agentic-vault-VERSION.zip vVERSION
} finally {
  $env:TZ = $savedTz
}
```

- `core.autocrlf=false`: `core.autocrlf=true`인 Windows에서 텍스트 파일이 CRLF로 바뀌어 들어가지 않게 한다.
  변환 속성(`eol`, `text`, `ident`, `filter`, `working-tree-encoding`)이 없는 파일은 ZIP의 파일 바이트가 Git
  blob과 같아진다. 이런 속성이 있는 파일은 이 설정과 상관없이 `git archive`가 바꿔 넣을 수 있다. 예를 들어
  `eol=crlf` 파일은 CRLF로 들어간다.
- `--prefix`: 모든 항목이 `agentic-vault-VERSION/` 폴더 아래에 들어간다. 이것이 빠지면 같은 파일이 나오지 않는다.
- PowerShell 형식은 v0.25.0 태그로 실행해 아래 UTC0 측정과 같은 SHA-256을 얻었고, 실행 뒤 `$env:TZ`는 원래대로
  비어 있었다(2026-10-20, 1회).

같은 일을 하는 선택형 스크립트 [`scripts/release_rebuild.py`](https://github.com/Technoetic/agentic-vault/blob/v0.95.0/scripts/release_rebuild.py)도 있다. 표준
라이브러리만 쓰고 네트워크를 쓰지 않는다. 위 명령을 그대로 실행하되 `TZ`는 git 하위 프로세스의 환경 사본에만
넣고, 이미 있는 출력 파일은 덮어쓰지 않는다. 끝나면 아래 `rebuild_spec` JSON을 출력한다.

```text
python scripts/release_rebuild.py build --tag vVERSION --out agentic-vault-VERSION.zip
```

### verification.json의 rebuild_spec

v0.26.0부터 `verification.json`에 `rebuild_spec` 블록을 넣는다. 위 스크립트의 출력을 그대로 쓴다.
v0.26.0의 블록은 게시 전 영수증에만 적고, 이 문서에 값을 미리 옮겨 적지 않는다.

| 필드 | 내용 |
|---|---|
| `schema` | `agentic-vault/rebuild-spec/v1` |
| `tag`, `commit` | 릴리스 태그와 그 태그가 가리키는 커밋(`TAG^{commit}`) |
| `git_version` | ZIP을 만든 git 버전(`git --version`의 번호, 예: `2.55.0.windows.3`) |
| `tz` | git에 준 `TZ` 값. 기본 `UTC0` |
| `prefix` | `agentic-vault-VERSION/` |
| `core_autocrlf`, `format` | `false`, `zip` |
| `argv` | 실행한 명령의 인자 목록. 출력 경로는 `agentic-vault-VERSION.zip`으로 바꿔 적는다 |
| `expected_sha256` | 만든 ZIP의 SHA-256 |
| `equivalence_levels` | `["L1_bytes", "L2_members_blobs"]`. 아래 두 확인 단계 |

### 재빌드 확인(선택, 보고 전용)

태그가 있는 저장소 사본(`git fetch --tags`)에서 실행한다. `--spec`에는 `rebuild_spec` 블록이 든 `verification.json`이나
그 블록만 담은 JSON 파일을 준다. L2는 `git check-attr --source`를 쓰므로 git 2.40 이상이 필요하다.

```text
python scripts/release_rebuild.py check --tag vVERSION --zip agentic-vault-VERSION.zip
python scripts/release_rebuild.py check --spec verification.json --zip agentic-vault-VERSION.zip
```

- **L1(`L1_bytes`):** 명세의 값(태그·`TZ`·prefix)으로 ZIP을 다시 만들어 주어진 ZIP과 SHA-256을 비교한다. `--tz`로
  `TZ`를 바꿀 수 있다. v0.25.0까지처럼 `TZ` 없이 한국 시간대 PC에서 만든 릴리스는 `--tz KST-9`로 재현한다.
  `--spec`을 주면 주어진 ZIP이 `expected_sha256`과 같은지, 태그 커밋과 git 버전이 명세와 같은지도 함께 보고한다.
- **L2(`L2_members_blobs`):** 주어진 ZIP을 풀지 않고 읽는다. 항목 이름 중복, 절대 경로, `..` 경로, 역슬래시,
  드라이브 문자, 빈 경로 조각과 `.` 조각, 제어 문자(방향 바꿈 같은 서식 문자 포함), prefix 밖 항목, 심볼릭 링크
  항목(`external_attr`)을 위험 항목으로 표시한다. 그다음 prefix를 뗀 파일 항목(폴더 항목은 제외)과
  `git ls-tree -r TAG`의 파일 목록을 비교한다. 경로 집합이 같고, 각 파일 바이트로 계산한 Git blob id
  (`blob <크기>\0` + 바이트의 해시)가 트리의 id와 같으면 일치다.
- **ZIP 구조(`parser_ambiguity`):** ZIP은 끝의 중앙 디렉터리로 읽는 프로그램과 앞에서부터 항목을 읽는
  프로그램이 다른 내용을 볼 수 있다. 그래서 L2는 두 방식이 같은 항목을 보는지 확인한다. 첫 항목은 0바이트에서
  시작해야 하고, 항목들은 빈틈이나 겹침 없이 중앙 디렉터리 앞까지 이어져야 한다(데이터 서술자와 ZIP64 포함).
  각 항목 머리의 이름은 중앙 디렉터리의 이름과 같아야 하고, 끝 레코드 뒤에는 ZIP 주석만 있어야 한다. 앞에 붙은
  데이터, 중앙 디렉터리에 없는 숨은 항목, 뒤에 붙은 데이터가 있으면 `parser_ambiguity`에 사유 코드를 적고 L2를
  `mismatch`로 보고한다. 특정 항목의 문제이면 그 항목을 위험 항목(`parser_ambiguity`)으로도 표시한다.
- **`export-ignore`·`export-subst`:** `git archive`처럼 태그 트리의 속성(`git check-attr --source`)을 읽는다.
  폴더는 `dir/`처럼 끝에 `/`를 붙여 묻고, 값이 설정(`set`)일 때만 적용한다(`export-ignore=no` 같은 문자열 값은
  적용하지 않는다). `export-ignore` 파일과 폴더 아래 파일은 기대 목록에서 뺀다. `export-subst` 파일은 내용이 바뀌어
  들어가므로 있는지만 확인하고 바이트는 대조하지 않는다. 이런 파일이 있으면 L2 상태는 `match`가 아니라
  `partial`이다. v0.25.0 태그는 두 속성을 쓰지 않는다(아래 측정에서 제외 0개).
- **변환 속성(`conversion_unverified`):** `git archive`가 바꿔 넣을 수 있는 파일도 있는지만 확인하고 바이트는
  대조하지 않는다. `ident`, `filter`, `working-tree-encoding`이 있는 파일, `-text`가 아니면서 `eol=crlf`인 파일,
  `eol=lf` 없이 `text`나 `text=auto`인 파일이다(이때는 플랫폼의 `core.eol`이 줄 끝을 정한다). 이런 파일이
  있으면 L2 상태는 `partial`이다. v0.25.0 태그의 `text` 속성은 모두 `eol=lf`와 함께 쓰여 해당 파일이 없다.
- **출력과 종료 코드:** JSON으로 `l1`·`l2` 단계별 상태, 개수, 빠진·남는·다른·위험 항목 이름(각 50개까지)을
  출력한다. 이름 속 제어 문자와 서식 문자는 `\u202e`처럼 바꿔 적는다. 파일 내용은 출력하지 않는다. 기본 호출은 일치든
  불일치든 보고 전용 종료 코드 0이며, v0.81.0부터 `--strict-exit`를 주면 L1/L2·명세 일치 시 `0`(`VERIFIED`), 불일치·거부 시 `1`(`NOT_VERIFIED`)을 반환한다. 사용법 오류, 없는 태그, git 실패 또는 예상 외 내부 예외는 종료 코드 2(`NO_VERDICT`)와 오류 코드만 출력한다.
- **git 2.40 미만:** `git check-attr --source`가 실패하면 L1 결과는 그대로 출력하고, L2는 대조하지 않고
  `refused`(사유 `git_check_attr_failed`)로 보고한다. 종료 코드는 0이다.
- **한도:** ZIP 256 MiB, 항목 20,000개, 압축을 푼 크기 합 512 MiB를 넘으면 L2는 대조하지 않고 `refused`로 보고한다.

### 재현의 한계

- 바이트 재현(L1)은 git 2.55.0.windows.3으로 만든 v0.83.0과 v0.84.0 ZIP을 Linux의 git 2.43.0에서 다시 만들어 같은
  SHA-256을 얻었다(2026-12-22, 각 1회). 그 밖의 git 버전이나 OS에서 같은 바이트가 나오는지는 측정하지 않았다. 다를 때는 L2 blob
  대조를 기준으로 쓴다. L2에는 git 2.40 이상이 필요하다.
- L2는 파일 목록과 내용만 본다. 항목 시각, 실행 권한, 압축 방식, ZIP 주석은 비교하지 않는다(ZIP 주석이 커밋
  id인지는 참고로만 보고한다).
- 재빌드 확인은 ZIP이 태그 소스에서 다시 만들어지는지를 보여 준다. 그 ZIP이 게시된 자산과 같은지는 위의
  `SHA256SUMS` 대조와 릴리스 증명으로 확인한다. 누가 어떤 환경에서 만들었는지(빌드 출처)는 이 확인이 증명하지 않는다.
  v0.95.0부터는 [빌드 출처 증명](#3-빌드-출처-증명-확인v0950부터)으로 확인한다.

### v0.25.0 게시 후 기록(2026-10-20)

v0.25.0 ZIP은 `TZ`를 지정하지 않고 한국 시간대 Windows PC에서 만들었다. 게시된 자산(SHA-256
`d39adcfa0e2b728d913ae001e2d754c9555884050bf6ede08900e1c9e7c88044`)을 git 2.55.0.windows.3으로 오프라인에서 다시
확인했다(측정).

```text
python scripts/release_rebuild.py check --tag v0.25.0 --zip agentic-vault-0.25.0.zip --tz KST-9
python scripts/release_rebuild.py check --tag v0.25.0 --zip agentic-vault-0.25.0.zip
```

- `--tz KST-9`와 prefix로 다시 만든 ZIP은 게시 파일과 바이트 단위로 같았다(L1 일치).
- 기본 `UTC0`로 만든 ZIP은 `b53d4d94a2b9adc1a79c95e63b0386a92e6658b4cce98403940ab6ffd7012627`로 달랐다(L1 불일치).
- 두 경우 모두 L2는 일치였다. 항목 473개(폴더 63개, 파일 410개), 파일 410개 모두 태그 트리의 blob과 같았고 위험
  항목은 0개였다. ZIP 구조 확인(`parser_ambiguity`)과 변환 속성 확인을 더한 뒤 다시 실행해도 두 경우의 L1·L2
  결과는 같았고, 구조 사유와 변환 대상은 0개였다(2026-10-20).
- prefix 없이 만든 ZIP은 `KST-9`와 `UTC0` 모두 게시 파일과 달랐다.
- 게시 전에 잠긴 v0.25.0 `verification.json`은 고치지 않는다. 그 파일에는 `rebuild_spec`이 없으므로 v0.25.0은
  `--tag`와 `--tz KST-9`로 확인한다. 이 기록은 영수증 밖의 게시 후 관측이다.

## 증명하는 것과 증명하지 않는 것

| 확인 | 증명하는 것 | 증명하지 않는 것 |
|---|---|---|
| `SHA256SUMS` 대조 | 내려받은 파일이 같은 릴리스의 `SHA256SUMS` 목록과 같다. 전송 중 손상을 찾는다 | 목록의 진위. 불변이 아닌 릴리스에서는 자산과 목록을 함께 바꿀 수 있다 |
| 재빌드 확인(`release_rebuild.py check`) | L1 일치: 이 git으로 태그에서 다시 만든 ZIP과 바이트가 같다. L2 일치: 파일 목록과 각 파일 바이트가 태그 트리의 blob과 같고 위험한 항목 이름이 없으며 ZIP 구조가 한 가지로만 읽힌다 | 게시된 자산과 같은지, 누가 만들었는지, 다른 git 빌드에서도 같은 바이트가 나오는지, 항목 시각·권한·압축 방식(L2) |
| 릴리스 증명(`verify`·`verify-asset`) | 파일이 GitHub가 그 태그로 게시한 자산과 같고, 태그가 증명에 적힌 커밋을 가리킨다 | 누가 어떤 환경에서 ZIP을 만들었는지(빌드 출처), ZIP이 태그 소스에서 재현되는지, 게시를 승인한 사람의 신원, 내용의 안전성 |
| 빌드 출처 증명(`gh attestation verify`, v0.95.0부터) | 이 저장소의 워크플로 실행이 그 해시의 파일을 만들었다고 서명했다. `--signer-workflow`를 쓰면 그 워크플로가 `release.yml`이다 | 그 파일이 릴리스에 올라 있는 것(2의 `verify-asset`이 확인), 소스의 안전성, 검토 여부, 공개를 승인한 사람. 위 명령은 브랜치를 정하지 않는다 |
| `v*` 태그 규칙 집합(2026-11-16부터) | 규칙 집합이 켜져 있는 동안 `v*` 태그를 다른 커밋으로 옮기거나 지울 수 없다(생성은 허용) | 누가 태그를 만들었는지, 규칙 집합이 꺼져 있던 기간에 일어난 일. 저장소 관리자는 규칙 집합을 끄거나 고칠 수 있다 |

- **SLSA Source 트랙:** [SLSA v1.2 Source 요구사항](https://slsa.dev/spec/v1.2/source-requirements)은 소스 관리 시스템이
  태그를 지원하면 태그를 옮기거나 지우지 못하게 설정하라고 요구한다(L2부터). 그러나 Source 수준은 소스 관리 시스템이
  발급하는 Source VSA로 나타내는데 이 저장소의 리비전에는 Source VSA가 발급되지 않고, 유지관리자가 한 명이라 L4의 두
  사람 검토를 만족할 수 없으므로 Source 수준은 주장하지 않는다.
- **서명 주체:** 다른 저장소의 불변 릴리스 1건(zizmorcore/zizmor-action v0.7.1)을 `--format json`으로 보면 인증서
  발급자는 `CN=Fulcio Intermediate l1,O=GitHub\, Inc.`, 주체 대체 이름은 `https://dotcom.releases.github.com`이다
  (측정). 서명하는 쪽은 GitHub 릴리스 서비스이며 유지관리자나 CI 실행의 신원은 증명에 없다.
- **빌드 출처:** v0.84.1부터 CI가 ZIP을 만들고 `verification.json`의 `built_by`에 실행 번호를 적지만, 이 값은 서명된 증명이 아니다. v0.95.0부터는 [`actions/attest`](https://github.com/actions/attest)로 빌드 출처
  증명(SLSA provenance)을 따로 남긴다([확인 방법](#3-빌드-출처-증명-확인v0950부터)). 이 작업의 쓰기 권한은 `id-token: write`와
  `attestations: write`뿐이라 저장소의 코드, 태그, 릴리스를 바꿀 수 없다. SLSA Build 수준은 주장하지 않는다.
- **승인자 신원:** 릴리스 증명도 `verification.json`의 `verified_by`도 게시를 승인한 사람의 신원을 증명하지 않는다.
- **설치본:** README의 설치 명령은 모두 버전 태그를 적는다(Claude Code는 v0.94.0부터). 불변 릴리스부터 그 태그는
  게시 후 다른 커밋으로 옮겨지지 않지만, 설치된 캐시 파일 자체를 검증하지는 않는다.

## v0.22.1까지의 릴리스

v0.22.1까지 게시한 GitHub 릴리스 23개는 불변 릴리스로 게시되지 않았다. GitHub API는 23개 모두
`"immutable": false`를 반환했고, `gh release verify v0.22.1 -R Technoetic/agentic-vault`는
`No attestations for tag v0.22.1`과 함께 종료 코드 1로 끝났다(2026-10-17 측정). 이 릴리스들은 `SHA256SUMS`
대조만 할 수 있다.

이전 검증 기록([v0.20.0](https://github.com/Technoetic/agentic-vault/blob/v0.95.0/docs/verification/v0.20.0.md)·[v0.21.0](https://github.com/Technoetic/agentic-vault/blob/v0.95.0/docs/verification/v0.21.0.md)·[v0.22.0](https://github.com/Technoetic/agentic-vault/blob/v0.95.0/docs/verification/v0.22.0.md)·[v0.22.1](https://github.com/Technoetic/agentic-vault/blob/v0.95.0/docs/verification/v0.22.1.md))에
쓴 "immutable"은 커밋·트리 해시와 `SHA256SUMS`로 고정한 소스·자산 내용을 뜻한다. GitHub 불변 릴리스
기능을 뜻하지 않는다.

## CI 공급망 점검(경고 전용)

`.github/workflows/tests.yml`의 `supply-chain-audit` 작업은 push·PR·수동 실행마다 zizmor로 GitHub Actions 워크플로를
정적 분석하고, v0.54.1부터 SHA-256으로 고정한 [`rhysd/actionlint`](https://github.com/rhysd/actionlint) `v1.7.12`(MIT, 2026-03-30 게시)로 워크플로 문법·표현식·`shellcheck`를 검사하며, pip-audit으로 `requirements-dev.txt`의 알려진 취약점을 조회한다. 결과는 경고로만 표시한다.
zizmor, actionlint, pip-audit 설치, pip-audit 감사 네 단계와 작업 모두 `continue-on-error: true`라 실패해도 워크플로가 실패하지
않는다. 마지막 보고 단계가 네 단계의 결과를 읽어 성공하지 않은 단계마다 `::warning` 주석을 남긴다. 권한은
`contents: read`뿐이며 SARIF 업로드(`security-events`)와 OIDC 토큰(`id-token`)을 쓰지 않는다. 기존 테스트 작업과
게이트는 바뀌지 않는다. 또한 v0.54.1 릴리스 준비 시점에 GitHub 저장소의 Dependabot 보안 업데이트(`dependabot_security_updates`)를 켜고 API 재조회로 확인했다(`secret_scanning_validity_checks`는 현 저장소 등급에서 활성화되지 않았다).

- **로컬 측정(2026-10-17):** zizmor 1.31.1을 오프라인 모드로 `.github/workflows`(워크플로 1개)에 실행했다.
  기본(regular) persona는 0건이고 1건은 persona 기준으로 숨겨졌다. pedantic·auditor persona는 각 1건(Low,
  `concurrency-limits`: 워크플로에 동시 실행 제한이 없음)이었다. 이 작업을 추가하기 전 v0.22.1 워크플로도
  같은 결과였다. 동시 실행 제한을 넣으면 기존 작업의 실행 방식이 바뀌므로 고치지 않았다.
  같은 날 pip-audit 2.10.1을 Python 3.12에서 `requirements-dev.txt`(고정 의존성 2개)에 실행한 결과는
  `No known vulnerabilities found`였다.
- **로컬 측정(2026-10-19):** CI가 쓰는 버전인 zizmor 1.30.1(PyPI 휠)을 오프라인 모드로, 아래 해시 고정 설치를 넣기
  전(v0.24.0, `d2b9315`)과 넣은 뒤의 `tests.yml`에 각각 실행했다. 두 파일 모두 regular persona 0건(1건 숨김),
  pedantic·auditor persona 각 1건(Low, `concurrency-limits`)으로 같았다. 새 발견은 없었다.
- **v0.50.0 결정(2026-11-15):** 워크플로 수준 `concurrency`를 넣었다. 같은 PR에 새 커밋이 올라오면 그 PR의
  이전 실행만 취소한다. master·태그·후보 분기 push와 수동 실행은 실행마다 자기 그룹(`run-<run_id>`)을 받으므로,
  릴리스 게이트로 쓰는 실행은 취소되지도 다른 실행 뒤에 대기하지도 않는다. 2026-10-17에는 동시 실행 제한이
  기존 작업의 실행 방식을 바꾼다며 넣지 않았다. 이번에는 릴리스 관문인 push·수동 실행은 그대로 두고 풀 리퀘스트
  실행만 취소하도록 그 결정을 바꿨다. 바꾼 이유는 측정한 중복 실행이다. 2026-09-10부터
  2026-11-14까지의 실행 200건에서 커밋 89개 중 71개가 두 번에서 네 번 실행됐고, 그중 31개는 push와
  pull_request 양쪽으로 실행됐다. zizmor 1.30.1(PyPI 휠, 오프라인 모드)로 다시 재면 v0.49.0의 `tests.yml`은
  regular persona 0건, pedantic·auditor persona 각 1건(Low, `concurrency-limits`)이었고, 이 블록을 넣은
  `tests.yml`은 세 persona 모두 0건이었다(2026-11-15 로컬 측정).
- **고정 버전(게시 14일 유예):** zizmor action v0.7.0과 v0.7.1은 둘 다 2026-10-15에 게시되어 2026-10-17 기준
  14일이 지나지 않았다. 그래서 2026-09-09에 게시된 v0.6.4를 커밋 `cc914d7f3750a2d13d75c7f184a1060aa0e9d482`로
  고정한다. v0.6.4는 자기 저장소 `support/versions`에 digest로 고정한 Docker 이미지
  (`ghcr.io/zizmorcore/zizmor:1.30.1@sha256:a2eb396d886c053073405c7a980f2139ba2248ec172243cfa3841e57196e8101`)로
  zizmor를 실행하며, 이 목록의 최신 버전이자 CI가 지정하는 버전은 2026-09-09에 게시된 1.30.1이다. v0.6.4의
  `action.yml`은 사용 중인 `version`·`advanced-security` 입력을 지원한다. 게시일·태그 대상 커밋·`action.yml`·
  `support/versions`는 2026-10-17에 GitHub API로 조회했다(측정). pip-audit은 action 대신 아래 해시 고정 파일로
  설치하며, 그 파일의 유예 기준은 생성 명령의 `--uploaded-prior-to`다.
- **한계:** CI의 zizmor는 GitHub API를 쓰는 온라인 감사도 실행하므로 로컬 오프라인 측정과 결과가 다를 수 있다.
  pip-audit 설치·감사의 한계는 아래 "해시 고정 설치의 한계"에 적는다.

### 고정 커밋의 태그 주석(2026-10-27)

워크플로의 action은 모두 전체 커밋 SHA로 고정하고, 주석에는 그 커밋을 가리키는 정확한 릴리스 태그(`vX.Y.Z`)를
적는다. zizmor의 [`ref-version-mismatch`](https://docs.zizmor.sh/audits/#ref-version-mismatch) 감사는 주석의 태그가
고정한 커밋을 가리키는지 확인한다. `v7` 같은 주 버전 태그는 새 릴리스로 옮겨지므로 주석에 쓰지 않는다.

- **발견:** actions/setup-python의 `v7` 태그는 고정 커밋인 v7.0.0(`5fda3b95…`, 2026-07-20 게시)이 아니라
  v7.1.0(`6d4fd22b20465ccc0f7354476588e8df7c9ca0e0`, 2026-10-22 게시)을 가리킨다. 그래서 세 작업의 `# v7` 주석이
  medium 발견 3건이 됐고, v0.31.0 태그의 CI 실행(작업 121063778587, 2026-10-25)에서 zizmor 단계가 종료 코드 13으로
  끝났다. 경고 전용 작업이라 워크플로는 실패하지 않았다.
- **고침:** 커밋은 바꾸지 않고 주석만 그 커밋의 정확한 태그로 고쳤다. v7.1.0은 게시 14일이 지나지 않았으므로
  (2026-11-05부터) 올리지 않는다. actions/checkout의 `v7`은 아직 고정 커밋과 같은 v7.0.1을 가리켜 발견이 없었지만,
  옮겨지면 같은 발견이 나므로 함께 고쳤다.
- **확인(2026-10-27, 측정):** 세 저장소의 태그 전체를 아래 읽기 전용 조회로 받았다. annotated 태그(setup-python
  2개, checkout 5개)는 `gh api repos/OWNER/REPO/git/tags/SHA`로 대상 커밋을 풀었다. 세 고정 커밋을 가리키는 태그는
  아래 표에 적은 것뿐이었다. 게시일은 `gh api repos/OWNER/REPO/releases/tags/TAG`의 `published_at`이다.
- **테스트:** `tests/test_supply_chain.py`는 워크플로의 모든 `uses:` 줄이 전체 커밋 SHA와 `# vX.Y.Z` 주석을 갖고 그
  쌍이 이 조회 결과와 같은지 검사한다. 고정을 바꿀 때는 같은 조회로 새 커밋의 태그를 확인해 워크플로와 테스트를 함께
  고친다.

```text
gh api --paginate repos/actions/checkout/git/matching-refs/tags --jq '.[] | [.ref, .object.type, .object.sha] | @tsv'
gh api --paginate repos/actions/setup-python/git/matching-refs/tags --jq '.[] | [.ref, .object.type, .object.sha] | @tsv'
gh api --paginate repos/zizmorcore/zizmor-action/git/matching-refs/tags --jq '.[] | [.ref, .object.type, .object.sha] | @tsv'
```

| action | 고정 커밋 | 커밋을 가리키는 태그 | 주석 |
| --- | --- | --- | --- |
| actions/checkout | `3d3c42e5aac5ba805825da76410c181273ba90b1` | `v7`, `v7.0.1`(2026-07-20 게시) | `# v7` → `# v7.0.1` |
| actions/setup-python | `5fda3b95a4ea91299a34e894583c3862153e4b97` | `v7.0.0`(2026-07-20 게시) | `# v7` → `# v7.0.0` |
| zizmorcore/zizmor-action | `cc914d7f3750a2d13d75c7f184a1060aa0e9d482` | `v0.6.4`(2026-09-09 게시) | `# v0.6.4`(그대로) |

### pip-audit 해시 고정 설치

v0.24.0까지 이 작업은 `pypa/gh-action-pip-audit` v1.1.0을 썼다. action 코드는 커밋 SHA로 고정했지만 실행할 때
PyPI에서 pip-audit(`~= 2.0, >= 2.5.6`)을 해시 없이 설치했다(두 action의 고정 커밋 소스를 읽어 확인, 2026-10-17).
지금은 setup-python이 준 작업의 Python 3.12로 다음 두 명령을 실행한다.

```text
python -m pip install --require-hashes --only-binary :all: -r ci/requirements-audit.txt
python -m pip_audit --no-deps --disable-pip --progress-spinner off -r requirements-dev.txt
```

- **해시 확인 설치:** pip 공식 문서 [Secure installs](https://pip.pypa.io/en/stable/topics/secure-installs/)는 pip가
  기본으로는 원격 변조를 확인하지 않고 배포본의 코드를 실행한다고 설명하고, 해시 확인 모드(`--require-hashes`)와
  소스 배포본 금지(`--only-binary :all:`)를 함께 쓰라고 안내한다. 이 모드에서는 모든 요구사항과 의존성에 해시가
  있어야 하고 버전을 `==` 등으로 고정해야 하며, 파일에 적히지 않은 의존성은 오류가 된다(2026-10-19에 읽은 pip 26.2.1
  문서의 설명). [`ci/requirements-audit.txt`](https://github.com/Technoetic/agentic-vault/blob/v0.95.0/ci/requirements-audit.txt)는 pip-audit 2.10.1과 그 의존성을 합친
  29개 패키지를 고정하고, 각 고정 버전에 대해 PyPI에 올라온 파일 전체의 sha256 380개를 담는다. 해시가 맞지 않는
  파일, 목록에 없는 의존성, 소스 배포본은 설치하지 않는다. 설치가 실패하면 감사 단계를 건너뛰고 경고 두 개(설치,
  pip-audit)가 남는다.
- **설치 없는 감사:** `requirements-dev.txt`는 hypothesis 6.168.5와 sortedcontainers 2.4.0을 `==`로 고정한다.
  `--no-deps`와 `--disable-pip`를 함께 주면 pip-audit은 파일을 직접 읽어 적힌 고정값만 감사하고, `==`로 고정하지 않은
  줄은 `is not pinned to an exact version` 오류(종료 코드 1)로 거부한다(2026-10-19 임시 파일로 1회 측정). 설치를
  막는 것은 `--disable-pip`다. pip-audit 2.10.1 README는 `--no-deps`로 의존성 해석을 건너뛸 수 있다고 설명한다(README
  보고). 그러나 하위 프로세스 명령을 기록해 보니 `--disable-pip` 없이 `-r`로 실행하면 `--no-deps`가 있어도 임시
  가상환경을 만들고, 그 안에서 `pip install --upgrade pip wheel setuptools`와
  `pip install --dry-run --report … -r requirements-dev.txt`를 해시 없이 실행했다. `--disable-pip`를 더하면 하위
  프로세스는 `python -m pip --version` 하나였다(2026-10-19 Windows, 세 방식 각 1회 측정). pip-audit 2.10.1 소스
  (`_dependency_source/requirement.py`, `_virtual_env.py`)도 같은 동작이다.
- **감사 범위:** PyPI 메타데이터에서 hypothesis 6.168.5의 의존성은 sortedcontainers와, Python 3.11 미만에서만 필요한
  exceptiongroup이다. Python 3.12에서 새 방식과 `-r`만 준 기본 해석 방식은 같은 두 패키지를 감사했고 결과는 둘 다
  `No known vulnerabilities found`였다(2026-10-19 측정, PyPI 취약점 서비스). `stateful` 작업이 Python 3.10에서
  설치하는 exceptiongroup은 이전처럼 감사 대상이 아니다.

#### 로컬 확인(2026-10-19, Windows 11, CPython 3.12.10)

- **설치:** 저장소 밖 새 가상환경(ensurepip의 pip 25.0.1)에서 위 설치 명령이 종료 코드 0으로 끝났고 29개 패키지가
  설치됐다(pip는 파일의 26.2.1로 바뀜). `pip check`는 `No broken requirements found.`였다.
- **해시 대조:** PyPI JSON API와 비교하면 29개 고정 버전 모두 파일의 해시 집합이 PyPI에 올라온 그 버전의 파일 전체와
  같았다(charset-normalizer 172개, msgpack 91개, tomli 47개, 나머지 26개 패키지는 각 2개). 29개 모두 CPython 3.12의
  manylinux x86_64와 win_amd64에 맞는 휠이 있다. 순수 Python 휠이 없는 것은 msgpack 하나다. 나머지 28개는 순수 Python
  휠이 있고, 그중 charset-normalizer와 tomli는 플랫폼 휠도 함께 올린다.
- **Linux 휠:** 같은 파일을 `pip download --require-hashes --only-binary :all: --no-deps`로 받되 manylinux x86_64
  `--platform` 태그들과 `--python-version 3.12 --implementation cp --abi cp312`를 주자 29개 휠을 모두 받았고 pip가
  각 해시를 확인했다(종료 코드 0, 1회). 플랫폼 휠만 있는 msgpack과, 순수 Python 휠도 있는 charset-normalizer·tomli는
  pip가 cp312 manylinux 플랫폼 휠을 골랐다(태그가 더 구체적인 휠을 우선한다). Linux에서 설치를 실행한 것은 아니다.
- **의존성 범위:** PyPI 메타데이터의 Requires-Dist를 Python 3.12의 Linux·Windows 환경 표지로 평가해 pip-audit 2.10.1부터
  따라간 집합은 두 플랫폼 모두 고정한 29개와 같았다(빠짐 0, 남음 0). 조건이 붙은 의존성은 두 개뿐이다(CacheControl의
  `filecache` 추가 기능이 요구하는 filelock, Python 3.13 미만에서만 필요한 typing-extensions). Windows에서 만든 파일을
  Linux CI에 쓰는 근거다.
- **유예 효과:** 기준 시각 없이 같은 명령을 실행하면 29개 중 3개가 더 새 버전이 됐다. filelock 4.2.2, platformdirs
  4.13.4, tomli 2.5.0이며 PyPI 업로드는 각각 2026-10-18, 2026-10-17, 2026-10-07(UTC)이다.
- **재현:** 같은 기준 시각과 `--upgrade`로 빈 캐시에서 다시 만든 파일은 처음 파일과 바이트 단위로 같았다(1회).
- **감사:** 위 감사 명령은 종료 코드 0, `No known vulnerabilities found`였다(2개 패키지).
- **거부:** mdurl의 해시 2개를 틀린 값으로 바꾼 사본은 `THESE PACKAGES DO NOT MATCH THE HASHES FROM THE REQUIREMENTS FILE`,
  mdurl 항목을 뺀 사본은 `In --require-hashes mode, all requirements must have their versions pinned with ==` 오류로
  종료 코드 1이었고, 두 경우 모두 pip-audit이 설치되지 않았다(각 1회). 보고 단계 스크립트를 bash로 따로 실행해 설치
  `failure`·감사 `skipped`를 주면 경고 두 개를 내고 종료 코드 0으로 끝났다.
- **워크플로 파싱:** 임시 가상환경의 PyYAML 6.0.3으로 `tests.yml`을 읽었다. `unittest`·`stateful` 작업, 최상위 설정,
  감사 작업의 설정과 checkout·setup-python·zizmor 단계는 v0.24.0(`d2b9315`)과 같았다.
- **다시 만든 파일(2026-12-31):** 아래 절차로 29개 가운데 15개의 버전이 올랐다(certifi 2026.11.20, filelock 4.6.1,
  urllib3 2.8.1 등). 새 가상환경에서 해시 확인 설치가 끝까지 됐고, 이 파일의 29개를 감사한 결과는
  `No known vulnerabilities found`였다(PyPI 취약점 서비스, Windows에서 1회). 위 항목들은 2026-10-19의 파일로 잰 것이다.

#### 갱신 절차

유지관리자가 손으로 갱신한다. CI는 이 파일을 만들거나 고치지 않는다.

1. **기준 시각을 정한다.** 갱신하는 날(UTC)의 14일 전 00:00Z를 `CUTOFF`로 쓴다. 지금 파일은 2026-12-31(UTC)에
   만들었고 `CUTOFF`는 `2026-12-17T00:00:00Z`다. 이보다 늦게 PyPI에 올라온 버전은 고르지 않는다(게시 14일 유예).
   pip-audit을 올리려면 PyPI 게시일이 `CUTOFF`보다 앞선 버전으로 [`ci/requirements-audit.in`](https://github.com/Technoetic/agentic-vault/blob/v0.95.0/ci/requirements-audit.in)의
   고정값을 바꾼다.
2. **저장소 밖 새 가상환경에 도구를 설치한다.** `VENV`는 저장소 밖 경로다. Windows에서는 `VENV/bin/` 대신
   `VENV\Scripts\`를 쓴다.

   ```text
   python -m venv VENV
   VENV/bin/python -m pip install pip==26.2.1
   VENV/bin/python -m pip install --uploaded-prior-to CUTOFF --only-binary :all: pip-tools==7.6.1 click==8.4.2
   ```

   pip-tools 7.6.1을 click 8.5.0과 함께 쓰면 머리 주석의 명령에 쓰지 않은 `--no-index`가 적혔다(2026-10-19 측정,
   요구사항 본문은 같았다). 그래서 click 8.4.2를 고정한다. 도구 버전을 바꾸면 머리 주석의 명령을 다시 확인한다.
3. **저장소 루트에서 다시 만든다.** `--upgrade`는 기존 고정값을 버리고 `CUTOFF` 전의 최신 버전을 고른다.
   `--allow-unsafe`는 pip-api가 요구하는 pip까지 해시로 고정한다.

   ```text
   VENV/bin/pip-compile --upgrade --allow-unsafe --generate-hashes --strip-extras --newline lf --uploaded-prior-to CUTOFF --output-file ci/requirements-audit.txt ci/requirements-audit.in
   ```

   pip-compile은 머리 주석을 새로 쓴다. 지금 파일 맨 위 8줄처럼 `Generated <UTC 시각>` 줄, 도구 설치 명령,
   `Tool versions:` 줄을 이번 값으로 고쳐 다시 붙인다. `tests/test_supply_chain.py`가 이 줄들과 생성 명령의 필수
   옵션, 생성 시각과 `CUTOFF`의 간격(14일 이상)을 확인한다.
4. **CI와 같은 명령으로 확인한다.** 새 가상환경에서 위 설치 명령과 감사 명령을 실행한다. 새 가상환경에서 해시 확인
   설치가 끝까지 성공하는지가 파일에 의존성이 빠짐없이 들어 있는지 확인하는 유일한 검사다. `tests/test_supply_chain.py`는
   고정 형식·해시·머리 주석만 보고 빠진 의존성은 찾지 못한다. 이미 패키지가 설치된 환경에서는 빠진 항목이 드러나지 않을 수
   있으므로 기존 환경으로 대신하지 않는다.
5. **diff를 검토한다.** `git diff -- ci/`로 바뀐 버전, 새로 생기거나 빠진 패키지, 버전별 해시 수, 머리 주석의
   `CUTOFF`를 확인하고, 버전이 바뀐 패키지는 변경 기록을 읽는다. 버전이 그대로인데 해시가 바뀌었으면 반영하지 말고
   원인부터 확인한다.
6. **경고 전용을 유지한다.** 갱신 뒤 감사가 실패해도 작업과 단계의 `continue-on-error: true`를 바꾸지 않는다.

#### 해시 고정 설치의 한계

- 위 확인은 모두 로컬 Windows에서 했다. 새 단계를 ubuntu-latest CI에서 처음 실행한 결과는 릴리스 검증 기록에 남긴다.
  GitHub Actions의 `if:`·`outcome` 평가 자체는 로컬에서 실행하지 않았다.
- 파일은 감사 작업의 CPython 3.12에 맞춰 만들었다. 작업의 Python 버전을 바꾸면 조건부 의존성과 휠 유무가 달라질 수
  있으므로 다시 만들고 확인한다.
- 해시는 생성할 때 PyPI가 내준 파일의 값이다. 이후 같은 버전에 다른 파일이 들어오는 것은 막지만, 생성 전에 이미
  악성이던 릴리스는 막지 못한다. 14일 유예는 그 위험을 줄이는 운영 규칙이며 보장이 아니다.
- `--uploaded-prior-to`는 업로드 시각 정보를 주는 인덱스에서만 동작한다(pip 26.2.1 도움말). 이번 생성에서는 PyPI에서
  기준 시각 뒤의 버전 3개가 제외됐다(위 유예 효과).
- 해시 확인 설치를 실행하는 첫 pip는 setup-python이 준 것이며 이 절차로 검증하지 않는다. 설치 중 파일의 pip 26.2.1로
  바뀐다.
- `--disable-pip` 동작은 pip-audit 2.10.1에서 확인했다. pip-audit을 올리면 하위 프로세스 기록으로 다시 확인한다.
- 감사 결과는 실행 시점의 PyPI 취약점 데이터에 따른다. pip-audit README의 보안 모델은 pip-audit이 악성 패키지를
  막아 준다고 가정하지 말라고 적는다.
- 해시 고정은 CI의 pip-audit 설치에만 적용된다. 플러그인 런타임은 계속 표준 라이브러리만 쓰며 새 런타임 의존성은 없다.

## 릴리스 주장·오프라인 검증·경계 인벤토리·호환성 게이트 CLI (v0.63.0–v0.95.0)

게시 전 릴리스 주장과 정확한 번들 트리 소속은 `scripts/verify_release_claims.py`(v0.81.0부터 `verification.json` 중복 JSON 키 거부 및 미포착 예외→`2` 가드 포함)로, 문서↔코드 양방향 CLI·보안 범위 일치와 적대적 감사 보고서 스키마(v0.68.0 선택형 `--forbid-not-read`·`--require-read-clean` 포함)는 `scripts/verify_doc_code_parity.py`([감사 규약](security-audit-protocol.md))로 기계 검증한다. v0.85.0부터는 `scripts/verify_doc_code_parity.py`에 `--check-doc-links`(활성 문서 상대 링크·이미지·GitHub `#heading` 앵커 정적 검증)와 `--write-code-catalog PATH`·`--check-code-catalog [--code-catalog PATH]`(AST 추출 [진단·오류 코드 카탈로그](diagnostic-codes.md) 바이트 패리티)가 추가되었고, `scripts/run_unittest_parallel.py`에 `--manifest ci/test-manifest.json --check-manifest`(전체 `tests/test_*.py` 누락·중복 차단), `--fail-on-skip`, `--allow-skip-module`, `--json` 무음 스킵 차단 게이트가 추가되었다. 볼트 설치 상태 스냅숏은 `vault_install_state.py record --engine-version`으로 엔진 판을 고정한다. v0.94.0부터 `vault_install_state.py copy-check --apply`는 커밋 검사에 필요한 파일만 볼트에 복사하고, `remove-unneeded`는 이전 버전이 더 복사한 엔진 파일을, `uninstall`은 볼트의 엔진 파일 전체를 지운다. 세 명령 모두 `--apply`가 없으면 목록만 보여 준다. 설치 기록이 없어도 번들 원본과 이전 릴리스의 내용에 대조해 판정하며, 내용이 달라진 파일은 `--replace-changed`나 `--remove-changed`로 그 파일을 지정할 때만 바꾸거나 지운다. `copy-check --apply`는 한 파일이라도 쓰지 못하면 바꾼 파일을 되돌리고, 그 파일과 되돌리지 못한 파일을 알리며 종료 코드 `2`로 끝난다. `uninstall`은 저장소 자체의 `core.hooksPath`가 `/vault-init`이 적는 값(`00-meta/scripts/git-hooks`, 하위 폴더 볼트는 그 앞에 볼트 폴더 경로를 붙인 값)과 똑같고 다른 작업 폴더(`git worktree`)가 그 설정으로 훅을 실행하지 않을 때만 지운다. 남길 때는 이유를 알리고, 이 볼트의 훅 폴더를 가리키는 값이거나 이전 버전이 적던 값인데 저장소 맨 위에 그 폴더가 없으면 직접 지우는 명령도 알린다. 볼트의 `.mcp.json`에 이름이 나오는 스크립트는 알리지만 남기지는 않는다. 커밋 검사와 push 차단이 꺼진다는 것과 `CLAUDE.md`에 남는 줄 번호도 알린다. 지우지 못한 파일·설치 기록이나 지우거나 확인하지 못한 git 설정이 있으면 나머지를 마친 뒤 종료 코드 `1`로 끝난다. v0.67.0([CVE-2026-86063](https://nvd.nist.gov/vuln/detail/CVE-2026-86063))부터는 `vault_install_state.py verify-pins --plugins-manifest` 또는 `vault_install_state.py status --plugins-manifest`로 `git` 하위 프로세스 없이 `.git/HEAD`·`packed-refs`·연결 worktree `commondir`를 직접 읽어 설치된 플러그인의 실제 40자 Git 커밋 SHA가 매니페스트의 고정 SHA와 일치하는지 내용 비노출로 검증할 수 있다(`verify-pins` 종료 코드: `0` = `verified`, `1` = `mismatch`/`unverifiable`, `2` = 매니페스트 누락·스키마/경로 오류). v0.84.0부터는 `vault_install_state.py status --check-surface-consistency [--plugin-root DIR]`로 볼트 내 설치 표면 스탬프·설치 상태·플러그인 매니페스트 버전 교차 일관성을 함께 점검할 수 있고, `verify_release_offline.py --readback-dir DIR`로 로컬 릴리스 자산과 별도 내려받은 공개 사본 디렉터리의 2-way 바이트·크기·SHA-256·잉여 파일 동등성을 무네트워크로 대조할 수 있다. 또한 `release_rebuild.py`·`verify_contract_compat.py`·`build_antigravity_package.py`는 `GIT_NO_LAZY_FETCH=1`·`GIT_TERMINAL_PROMPT=0` 및 환경 `GIT_CONFIG_COUNT`·`GIT_CONFIG_PARAMETERS`·`GIT_CONFIG_KEY_*`·`GIT_CONFIG_VALUE_*` 제거로 부분 클론 지연 페치를 차단하며, `scripts/evaluate_verifier_mutations.py`로 핵심 검증기 16종 변이 살상(및 `--control always_pass` 음성 대조군)을, `skills/agentic-vault/scripts/vault_derived_audit.py`로 비신뢰 읽기 보조 파생 뷰(T1–T4)를 감사한다.

v0.81.0부터 아래 오프라인 검증·경계 감사·계약 호환성 CLI 네 종이 더해지며, 모두 네트워크 호출 없이 엄격 3-way 종료 코드(`0=VERIFIED`, `1=NOT_VERIFIED`, `2=NO_VERDICT`)를 따른다.

v0.84.1부터 릴리스 파일은 `scripts/release_receipt.py`가 만든다. `review`는 커밋에 든 독립 검토 기록이 통과이고 기록을 뺀 나머지 파일이 검토한 파일과 모두 같은지 확인하며(`0` 통과, `1` 중단, `2` 사용법·Git 오류), `build`는 세 파일을 만들어 위 오프라인 검증기로 확인한다. `--checks` 없이 만든 파일은 `status`가 `trial`이며 게시용이 아니다. 자동으로 만든 영수증에는 150자 Windows TEMP 시험, 로컬 전체 시험, Codex 설치 확인, 태그 CI의 결과가 없다. 그래서 `verify_release_offline.py`에 `--release-note`까지 주면 v0.82.0~v0.83.0처럼 `release_claims`가 실패한다. 근거가 없는 주장은 영수증의 `release_claims.not_evidenced`에, Codex 설치 확인이 없다는 것은 `limitations`에 적는다.

| 상태 구분 | 이 저장소가 오프라인으로 보장·검증하는 범위 | 대응 명령 |
|---|---|---|
| **현재 보장(오프라인 검증 가능)** | `SHA256SUMS` 대조, 태그 소스 L1/L2 ZIP 재빌드, `verification.json` 주장·필드 diff, 런타임 AST 네트워크 0건·경계 호출 목록 일치, 정준 프로토콜 벡터 일치, 직전 `v*` 태그 대비 공개 계약 비삭제 | `verify_release_offline.py`, `verify_boundary_inventory.py`, `generate_protocol_vectors.py`, `verify_contract_compat.py` |
| **선택형 / 외부 도구 의존** | GitHub 불변 릴리스 증명(`gh release verify`), 외부 비대칭 서명(`cosign`·`minisign`), `--strict-exit`·`--require-lf`·`--require-independent-review`·`--allowlist` | `gh release verify-asset`, 선택 플래그 명시 실행 |
| **보장하지 않음** | 외부 비대칭 서명 자체의 런타임 검증, OS 샌드박스 수준의 실행 격리, 같은 이름의 플래그·스키마 내부 의미 변화 자동 판정 | [보안 정책](https://github.com/Technoetic/agentic-vault/blob/v0.95.0/SECURITY.md) |

```bash
python scripts/release_rebuild.py check --repo . --tag v0.81.0 --zip agentic-vault-0.81.0.zip --spec verification.json --tz UTC0 --strict-exit
python scripts/verify_release_offline.py --tag v0.95.0 --repo . --checksums SHA256SUMS --zip agentic-vault-0.95.0.zip --verification verification.json --release-note docs/releases/v0.95.0.md --envelope release.dsse.json --envelope-subject agentic-vault-0.95.0.zip --envelope-subject-name agentic-vault-0.95.0.zip --hmac-key-file hmac.key --hmac-keyid hmac-sha256 --tz UTC0 --expected-checker-sha256 <SHA256> --require-independent-review --require-lf --readback-dir <READBACK_DIR> --json
python scripts/release_receipt.py review --version 0.95.0 --repo . --commit HEAD
python scripts/release_receipt.py build --version 0.95.0 --repo . --out <EMPTY_DIR>
python scripts/evaluate_verifier_mutations.py --json
python scripts/evaluate_verifier_mutations.py --control always_pass --json
python skills/agentic-vault/scripts/vault_derived_audit.py --vault <VAULT> --view-manifest <VIEW_JSON> --allow-uncovered --max-examples 10 --json
python scripts/verify_boundary_inventory.py --repo . --tsv ci/boundary-access.tsv --check --json
python scripts/generate_protocol_vectors.py --check --out tests/fixtures/protocol_vectors.json --json
python scripts/generate_protocol_vectors.py --write --out tests/fixtures/protocol_vectors.json --json
python scripts/verify_contract_compat.py --repo . --base-ref v0.84.0 --allowlist breaking-changes.json --json
python scripts/verify_release_claims.py --verification verification.json --release-note docs/releases/v0.95.0.md --checksums SHA256SUMS --tag v0.95.0 --expected-checker-sha256 <SHA256> --bundle-dir <DIR> --expected-bundle-file verification.json --required-zero-evidence leaks.json --require-independent-review --out-numbers numbers_index.json --json
python scripts/verify_doc_code_parity.py --repo . --check-doc-links --check-code-catalog --code-catalog docs/diagnostic-codes.md --json
python scripts/verify_doc_code_parity.py --repo . --write-code-catalog docs/diagnostic-codes.md --json
python scripts/verify_doc_code_parity.py --repo . --audit-report audit-report.json --forbid-not-read --require-read-clean skills/agentic-vault/scripts/vault_coverage.py --json
python scripts/run_unittest_parallel.py --manifest ci/test-manifest.json --check-manifest --json
python scripts/run_unittest_parallel.py --workers 4 --timeout 300 --manifest ci/test-manifest.json --fail-on-skip --allow-skip-module test_windows_long_paths --json
python scripts/run_unittest_parallel.py --list
python scripts/run_unittest_parallel.py --workers 2 --modules test_000_environment test_first_handoff
python skills/agentic-vault/scripts/vault_install_state.py record --vault <VAULT> --engine-version 0.95.0
python skills/agentic-vault/scripts/vault_install_state.py status --vault <VAULT> --plugins-manifest <INSTALLED_PLUGINS_JSON> --check-surface-consistency --plugin-root <PLUGIN_ROOT> --format json
python skills/agentic-vault/scripts/vault_install_state.py verify-pins --plugins-manifest <INSTALLED_PLUGINS_JSON> --format json
python skills/agentic-vault/scripts/vault_install_state.py copy-check --vault <VAULT> --replace-changed <VAULT_FILE> --apply --format text
python skills/agentic-vault/scripts/vault_install_state.py remove-unneeded --vault <VAULT> --remove-changed <VAULT_FILE> --apply --format text
python skills/agentic-vault/scripts/vault_install_state.py uninstall --vault <VAULT> --apply
```

## 참고

- [Immutable releases](https://docs.github.com/en/code-security/supply-chain-security/understanding-your-software-supply-chain/immutable-releases):
  보호 범위, 릴리스 증명, 초안 → 자산 → 게시 권장 순서
- [Preventing changes to your releases](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/establish-provenance-and-integrity/prevent-release-changes):
  저장소 설정
- [Verifying the integrity of a release](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/secure-your-dependencies/verify-release-integrity):
  `gh release verify`·`verify-asset`, 자동 생성 소스 압축본 제외
- [About rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets)·[Available rules for rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets):
  태그 규칙 집합, 우회 권한, 활성·비활성 상태, `Restrict updates`·`Restrict deletions`
- [Configuring private vulnerability reporting for a repository](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/configure-vulnerability-reporting/configure-for-a-repository):
  비공개 취약점 제보를 켜는 저장소 설정
- [SLSA v1.2 Source requirements](https://slsa.dev/spec/v1.2/source-requirements): 태그 이동·삭제 금지(L2부터), Source VSA,
  L4의 두 사람 검토
- [GitHub CLI v2.93.0 릴리스 노트](https://github.com/cli/cli/releases/tag/v2.93.0): GHSA-8xvp-7hj6-mcj9
- [Archive metadata](https://reproducible-builds.org/docs/archives/)(Reproducible Builds): ZIP 시각에 시간대가 없음,
  풀 때 `TZ=UTC` 권고, `git archive` 출력의 결정성 미보장
- [Reproducibility is Not Enough](https://arxiv.org/abs/2608.18180)(Solarin 외, 2026-08): 재빌드 검증을 주로 막는 것이
  소스 커밋 복구이고, 빠진 소스·빌드 메타데이터가 검증 가능성을 제한한다고 보고. `rebuild_spec`에 커밋·명령·`TZ`·git
  버전을 적는 이유
- [Secure installs](https://pip.pypa.io/en/stable/topics/secure-installs/): pip 해시 확인 모드(`--require-hashes`)와
  소스 배포본 금지(`--only-binary :all:`)
