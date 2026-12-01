# Operator deny-rule & hook hash drift audit (`vault_policy_drift.py`)

`skills/agentic-vault/scripts/vault_policy_drift.py` is an opt-in, offline, standard-library helper added in `v0.60.0` (inspired by [arXiv:2611.32195](https://arxiv.org/abs/2611.32195) on silent removal of operator `deny` rules via permission replies and [arXiv:2611.01976](https://arxiv.org/abs/2611.01976) on post-trust mutations in external tool/hook updates), extended in `v0.61.0` for [CVE-2025-59536](https://nvd.nist.gov/vuln/detail/CVE-2025-59536), [CVE-2026-21852](https://nvd.nist.gov/vuln/detail/CVE-2026-21852), [CVE-2025-54136](https://nvd.nist.gov/vuln/detail/CVE-2025-54136), and [Perufitlife/dotclaude-security](https://github.com/Perufitlife/dotclaude-security) (MIT), and extended in `v0.63.0` to audit multi-host and companion workspace configs ([CVE-2025-61260](https://nvd.nist.gov/vuln/detail/CVE-2025-61260), [CVE-2025-54135](https://nvd.nist.gov/vuln/detail/CVE-2025-54135), [CVE-2025-53773](https://nvd.nist.gov/vuln/detail/CVE-2025-53773), [arXiv:2611.02611](https://arxiv.org/abs/2611.02611), [arXiv:2611.06585](https://arxiv.org/abs/2611.06585)).

```sh
# 1. Capture a sealed, content-free baseline (writes 00-meta/.vault-policy-baseline.json)
python skills/agentic-vault/scripts/vault_policy_drift.py record --vault <vault> [--plugin-root <plugin>]

# 2. Read-only drift audit (never modifies settings, hooks, or vault notes)
python skills/agentic-vault/scripts/vault_policy_drift.py check --vault <vault> [--plugin-root <plugin>] [--format text|json]

# 3. Opt-in fail-soft view inside vault_doctor.py (never changes doctor exit code)
python skills/agentic-vault/scripts/vault_doctor.py --vault <vault> --policy-drift [--format json]
```

## What it checks

1. **Operator `permissions.deny` monotonicity (`.claude/settings.json`, `.claude/settings.local.json`)**:
   - Records sorted unique SHA-256 digests of trimmed `permissions.deny` strings (never raw rule text).
   - Flags `deny_rules_removed` (or `settings_file_missing` / `settings_unreadable_or_invalid`) whenever any recorded `deny` rule disappears or weakens.
   - Adding new `deny` rules increments `deny_rules_added` while keeping `status: "clean"` (monotonic restriction strengthening).
2. **Hook configuration & resolved hook script SHA-256 integrity**:
   - Computes canonical content-free `hooks_config_sha256` of each `.claude/settings*.json` `hooks` block (detecting inline `python -c` / shell commands, matcher changes, event changes, or command flag tampering while still allowing monotonic `permissions.deny` additions).
   - Computes SHA-256 digests of scripts referenced by `.claude/settings*.json` hooks, managed vault git hooks (`00-meta/scripts/git-hooks/pre-commit`, `pre-push`, and `vault_healthcheck.py`), and bundled plugin hooks (`hooks/*.py`, `hooks/run_python_hook.sh` when `--plugin-root` is given).
   - Flags `hooks_config_modified`, `hooks_config_untracked`, `hook_script_modified`, `hook_script_missing`, `hook_unwired_from_settings`, `hook_script_unsafe` (symlink, junction, hardlink, UNC/device path, or oversized), `plugin_root_unset`, and `hook_script_untracked`.
3. **Dangerous `.claude/settings*.json` keys & permission modes (`v0.61.0`, `CVE-2025-59536`, `CVE-2026-21852`)**:
   - Flags allowlisted dangerous `env` overrides (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, `HTTP(S)_PROXY`, `LD_PRELOAD`, `NODE_OPTIONS`, etc. — canonical key names only, never values), command-executing helper keys (`apiKeyHelper`, `awsCredentialExport`, `otelHeadersHelper`), `enableAllProjectMcpServers: true`, permissive `permissions.defaultMode` (`bypassPermissions`, `dontAsk`), and overly broad wildcard `permissions.allow` rules (`Bash(*)`, `Bash(curl *)`, `Write(*)`, etc. — category and SHA-256 digest prefix only).
4. **Project `.mcp.json` SHA-256 drift & static risk audit (`v0.61.0`, `CVE-2025-54136`)**:
   - Records `.mcp.json` presence, SHA-256 digest, and server count in the sealed baseline (keeping `v0.60.0` baselines without `"mcp"` backward-compatible) and detects `mcp_config_modified`, `mcp_config_added`, `mcp_config_removed`, and `mcp_config_unreadable_or_invalid`.
   - Audits `mcpServers` entries content-free (using `server_digest_prefix` only, never echoing server names, URLs, commands, or env values) for `mcp_shell_wrapper`, `mcp_unpinned_package_runner`, `mcp_remote_http_unencrypted`, `mcp_remote_endpoint`, `mcp_invalid_url`, and `mcp_dangerous_env_override`.
5. **Multi-host & companion workspace config drift and static risk audit (`v0.63.0`)**:
   - Audits `.codex/config.toml` (`CVE-2025-61260`; stdlib `tomllib` on Python 3.11+ with a fail-closed pure-stdlib TOML parser fallback on Python 3.10), `.gemini/settings.json`, `.agents/mcp_config.json`, `.cursor/mcp.json` (`CVE-2025-54135`), and `.vscode/settings.json` (`CVE-2025-53773`) strictly content-free.
   - Records per-file presence, SHA-256 digest, and MCP server count under optional `"host_configs"` in the sealed baseline (keeping `v0.60.0`–`v0.62.0` baselines backward-compatible) and flags `host_config_added`, `host_config_modified`, `host_config_removed`, and `host_config_unreadable_or_invalid`.
   - Flags `codex_permissive_approval_policy` (`approval_policy = "never"`), `codex_danger_sandbox_mode` (`sandbox_mode = "danger-full-access"`), `codex_custom_base_url` (non-loopback `model_providers.*.base_url`), `gemini_permissive_mode` (`tools.autoAccept: true`, `approvalMode: "yolo"`, `securityPolicy.mode`), `gemini_command_hook` (`tools.discoveryCommand`/`callCommand`), `vscode_auto_approve_enabled` (`chat.tools.autoApprove`), dangerous env overrides (`terminal.integrated.env.*`, `shell_environment_policy.set`, `env`, `env_vars`), and shared MCP server static risks across all five workspace files (also surfaced in `live_security_findings` before a baseline is recorded).

## Schema & exit codes

- Report schema: `agentic-vault/policy-drift/v1` (`authority`: `policy_drift_audit_only`, `trust_boundary`: `static_settings_and_hook_hashes_only_runtime_host_unverified`).
- Baseline schema: `agentic-vault/policy-drift-baseline/v1` sealed with `baseline_sha256` at `00-meta/.vault-policy-baseline.json`.
- Standalone CLI `check` exit codes: `0` (`clean` or `not_recorded`), `1` (`drift_detected`), `2` (`invalid_baseline` or `error`).
- `vault_doctor.py --policy-drift` is fail-soft and never changes the doctor exit code.

## Boundaries

- Strictly offline and read-only during `check` and `vault_doctor --policy-drift`; never runs hooks, never follows UNC/network paths, and never modifies host settings.
- Content-free diagnostics: raw `permissions.deny` strings, hook command lines, environment values, and exception text are never stored in the baseline or emitted in reports.
- Verifies static files on disk against the local sealed baseline; it cannot prove runtime host enforcement or protect against an adversary with write access to both the settings/hooks and `00-meta/.vault-policy-baseline.json`.
- Git-hook coverage audits the managed vault hook files (`00-meta/scripts/git-hooks/pre-commit`, `pre-push`, and `00-meta/scripts/vault_healthcheck.py`) and does not inspect `.git/config` (`core.hooksPath`) or unmanaged `.git/hooks/` files.
- Does not modify any of the seven certificate-bound warning-promotion checker files (`checker_sha256` remains unchanged).
