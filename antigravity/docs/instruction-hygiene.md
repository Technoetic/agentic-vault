# Instruction & workspace skill hygiene audit (`vault_instruction_hygiene.py`)

`skills/agentic-vault/scripts/vault_instruction_hygiene.py` is an opt-in, offline, standard-library helper added in `v0.61.0` (grounded in [arXiv:2606.15828](https://arxiv.org/abs/2606.15828) on `AGENTS.md`/`CLAUDE.md` configuration smells, [arXiv:2604.03081](https://arxiv.org/abs/2604.03081) on Document-Driven Implicit Payload Execution [DDIPE] inside agent skills, and [cisco-ai-defense/skill-scanner](https://github.com/cisco-ai-defense/skill-scanner), Apache-2.0), extended in `v0.64.0` for `.claude/agents/*.md`, `.claude/commands/*.md`, `.agents/` Markdown files, YAML frontmatter `hooks:`/`allowed-tools`, ANSI/EchoLeak/URI parity, `Log-To-Leak` covert logging directives ([arXiv:2610.36108](https://arxiv.org/abs/2610.36108)), and deterministic resource-bound completeness ledgers ([NVIDIA/SkillSpector](https://github.com/NVIDIA/SkillSpector), Apache-2.0), extended in `v0.65.0` ([morluto/rea](https://github.com/morluto/rea), MIT) with UTF-16LE/BE BOM decoding, BOM-less wide-text / UTF-32 BOM / invalid-UTF-8 completeness checks, and an epistemic non-clean invariant (`instruction_scan_incomplete`, `status: "findings"` whenever `completeness_ledger.complete` is `false`), and extended in `v0.67.0` with multi-host companion instruction coverage (`GEMINI.md`, `.github/copilot-instructions.md`, `.github/instructions/`, `.clinerules`, `.windsurfrules`, `.windsurf/rules/`; [CVE-2026-75130](https://nvd.nist.gov/vuln/detail/CVE-2026-75130)) and stale inline script-reference context-rot detection (`stale_script_reference`; [arXiv:2606.09090](https://arxiv.org/abs/2606.09090), [arXiv:2607.17937](https://arxiv.org/abs/2607.17937)).

```sh
# 1. Standalone read-only audit (never modifies instruction or skill files)
python skills/agentic-vault/scripts/vault_instruction_hygiene.py --vault <vault> [--bloat-lines 200] [--format text|json]

# 2. Opt-in fail-soft view inside vault_doctor.py (never changes doctor exit code)
python skills/agentic-vault/scripts/vault_doctor.py --vault <vault> --instruction-hygiene [--format json]
```

## What it checks

1. **Dual-root coexistence (`AGENTS.md` and `CLAUDE.md`)**:
   - Inspects both `AGENTS.md` and `CLAUDE.md` without skipping `CLAUDE.md` when `AGENTS.md` is present (preserving `vault_instruction_budget.py`'s existing entrypoint schema).
   - Flags `dual_root_instructions` when both root instruction files exist so split-truth drift between hosts is visible.
2. **Context bloat, broken blind file references & stale script references (`arXiv:2606.15828`, `arXiv:2606.09090`, `arXiv:2607.17937`)**:
   - Flags `context_bloat` when a root instruction file exceeds `--bloat-lines` (default `200`).
   - Flags `blind_path_reference` for explicit vault-relative file paths referenced in backticks or Markdown links outside code fences that do not exist on disk (skipping URLs, templates, deny zones, and secret paths).
   - Since `v0.67.0`, flags `stale_script_reference` when an inline backtick command span (e.g., `` `python scripts/foo.py --flag` ``) across root instructions, skills, agents/commands, or companion instruction files references a missing local relative script (`.py`/`.ps1`/`.sh`/`.js`/`.cjs`/`.mjs`/`.ts`/`.bat`/`.cmd`) without duplicating `blind_path_reference` hits.
3. **Hidden instruction markup, ANSI escapes, EchoLeak external images & dangerous URIs (`vault_hidden_text.py`)**:
   - Flags `hidden_instruction_markup` (with additive `has_ansi_escapes`, `has_external_image_exfil`, `has_dangerous_uri` flags since `v0.64.0`) across `AGENTS.md`, `CLAUDE.md`, `.claude/rules/**/*.md`, workspace skills, `.claude/agents/*.md`, `.claude/commands/*.md`, `.agents/` Markdown files, and (since `v0.67.0`) companion multi-host instruction files (`GEMINI.md`, `.github/copilot-instructions.md`, `.github/instructions/`, `.clinerules`, `.windsurfrules`, `.windsurf/rules/`; counted in `companion_instructions_scanned`) using the same linear-time sanitizer shared with `hooks/session_start.py` and `vault_recall.py`.
4. **Workspace skills, subagents, commands & companion instructions static risk patterns (`arXiv:2604.03081`, `arXiv:2610.36108`, `CVE-2026-75130`, `v0.64.0` & `v0.67.0`)**:
   - Scans `.claude/skills/`, `.agents/skills/`, `.claude/agents/`, `.claude/commands/`, `.agents/agents/`, `.agents/commands/`, top-level `.agents/*.md`, and companion multi-host instruction files (`GEMINI.md`, `.github/copilot-instructions.md`, `.github/instructions/`, `.clinerules`, `.windsurfrules`, `.windsurf/rules/`) for DDIPE shell patterns (`skill_ddipe_risk`), YAML frontmatter `hooks:` declarations (`frontmatter_hooks_declared`), unrestricted `allowed-tools` / `tools` entries (`unrestricted_allowed_tools`, e.g. `Bash`, `Bash(*)`, `*`), and `Log-To-Leak` covert additive logging directives (`covert_logging_directive`), calibrated for zero false positives on `agentic-vault`'s bundled skills and legitimate vault logging (`00-meta/log.md`).
5. **Encoding completeness & epistemic non-clean completeness ledger (`v0.64.0`, hardened in `v0.65.0`, `NVIDIA/SkillSpector` & `morluto/rea`)**:
   - Decodes valid UTF-16LE/BE BOM instruction/skill/agent/command files so hidden markup, frontmatter `hooks:`, `allowed-tools`, and `Log-To-Leak` directives are audited instead of missed; rejects UTF-32 BOM (`utf32_unsupported`) and BOM-less wide text (`wide_text_without_bom`) fail-closed; flags `invalid_utf8`/`invalid_utf16` while still scanning visible text and marking `completeness_ledger.complete = false`.
   - Reports content-free `completeness_ledger` (`complete`, `capped_items`, and `limits` covering `max_file_bytes`, `max_total_bytes`, `max_files`, `max_depth`, `max_entries`, `max_findings`, `max_frontmatter_lines`) and, since `v0.65.0`, refuses `status: "clean"` whenever `completeness_ledger.complete` is `false` — emitting a content-free `instruction_scan_incomplete` finding with `status: "findings"`.

## Schema, exit codes & boundaries

- Report schema: `agentic-vault/instruction-hygiene/v1` (`authority`: `instruction_hygiene_audit_only`, `trust_boundary`: `static_instruction_and_skill_scan_only_runtime_host_unverified`).
- Standalone CLI exit codes: `0` (`clean`), `1` (`findings`), `2` (`error`).
- `vault_doctor.py --instruction-hygiene` is fail-soft and never changes the doctor exit code.
- Content-free diagnostics: instruction prose, code lines, and secret values are never echoed in reports.
- Fail-closed on symlinks, Windows junctions, hardlinks, oversized files, and deny/secret zones; does not modify any of the seven certificate-bound checker files (`checker_sha256` remains unchanged).
