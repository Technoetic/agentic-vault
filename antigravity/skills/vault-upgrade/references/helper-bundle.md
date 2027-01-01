# vault-upgrade: 보강 helper bundle과 선택 이행

> 원본은 저장소 `commands/vault-upgrade.md` 2단계의 '보강 helper bundle과 선택 이행' 절이다. Antigravity 스킬 본문 한도 때문에 `scripts/build_antigravity_package.py`가 이 파일로 옮겼다. 이 파일을 직접 고치지 않는다. `<PLUGIN_ROOT>`는 이 플러그인 설치 폴더의 절대 경로로, 이 파일이 있는 폴더의 세 단계 위 폴더다.

### 보강 helper bundle과 선택 이행

볼트에는 커밋 검사가 불러오는 파일만 둔다. 목록과 비교는 3번의 `copy-check`가 맡는다.
v0.93.0 이하는 커밋 검사와 상관없는 스크립트까지 모두 복사했다. `copy-check`의 `unneeded`가 비어 있지 않으면
같은 스크립트의 `vault_install_state.py remove-unneeded --vault . --format text`로 목록을 보여주고 지울지 **한 번만** 묻는다.
직접 만든 예약 작업이나 스크립트가 볼트 안의 이 사본을 부르는지도 함께 묻는다(`.claude/settings*.json`의 훅에 이름이
나오는 스크립트는 명령이 스스로 남긴다). 출력에 `.mcp.json`이 나오면 그 서버가 지울 스크립트를 쓰는 것이니, 경로를 플러그인 폴더의
같은 파일로 먼저 바꿀지 묻는다.
승인하면 같은 명령에 `--apply`를 붙인다. 고친 파일은 남으며, 사용자가 지우라고 한 파일만 `--remove-changed <경로>`로 지운다. 거부하면 그대로 둔다.
의존성이 빠진 단일 검사기는 기존 fatal 게이트를 유지하되 새 경고는 incomplete다. 플러그인 checkpoint hook은 플러그인에
설치되며 이 절차가 Codex trust·전역 설정을 변경하지 않는다.

기존 `.gitignore`에 `00-meta/.agentic-vault/runtime/`나 `__pycache__/`가 없으면 없는 줄만 추가한다.
runtime을 일반 노트 inventory나 백링크 대상으로 넣지 않는다. [시간 대장 템플릿](../../../assets/templates/ssot-ledger.md)은
선택 자료다. 실제 SSOT 이행 요청이 있을 때만 `vault_ssot.py --vault <볼트> prepare --path <실제 대장>`으로
dry-run을 준비하고 값·추가 열·본문의 보존과 diff를 검토한다. 이미 승인된 정확한 안에만
`apply --approve`와 proposal stdin을 사용한다. 업그레이드가 지식/교훈 대장을 자동 이행하지 않는다.
[보강 도구](../../../docs/hardening.md)의 출처·교훈 델타·literal 품질·토큰 보정은 명시적으로 선택한다.
기존 budget 계수·warning severity·aliases는 유지한다.
파일 교체와 정리가 끝나면 `python "<PLUGIN_ROOT>/skills/agentic-vault/scripts/vault_install_state.py" record --vault . --format text`로 엔진 파일의 SHA-256을 `00-meta/.vault-install-state.json`에 적는다. 다음 업그레이드와 `vault_install_state.py uninstall`(기본 dry-run, 사용자 파일·수정본 자동 보존)이 사용자가 고친 파일을 알아보는 기준이고, `/vault-doctor --install-state`로 상태를 볼 수 있다.
