# Evaluation attribution, sequential transfer, and aggregation integrity (v0.66.0)

Release `v0.66.0` adds three offline, Python 3.10+ standard-library evaluation
controls independently engineered from the published evaluation methodology in
Regan et al., *"Differentiable Plastic Recurrent Neural Networks: A Systematic
Evaluation"* (TMLR, [`SakanaAI/plastic-rnns`](https://github.com/SakanaAI/plastic-rnns),
commit `bbd20a0c`) and Regan et al., *"Continuous Memory Machines"*
([`arXiv:2610.07907`](https://arxiv.org/abs/2610.07907),
[`SakanaAI/continuous-memory-machines`](https://github.com/SakanaAI/continuous-memory-machines),
commit `2bdb6a4d`). **No upstream neural-network, PyTorch, or repository code is
copied**; only deterministic evaluation invariants are authored clean-room in
Python standard library with zero network access, zero external models, and zero
user-vault mutation.

## 1. Paired ablation attribution (`scripts/eval_activation.py`, `scripts/evaluate_lesson_cue_effects.py`)

`scripts/eval_activation.py` adds `audit_paired_ablation_attribution()`
(`schema: "agentic-vault/ablation-attribution/v1"`). While existing
`audit_arm_activation()` checks whether a candidate path fired (`silent_noop`)
and did not leak into controls (`control_leakage`), paired ablation attribution
checks whether a high headline score actually depended on the active memory or
cue path:

- **Post-intervention zero assertion:** Every ablated observation must verify
  `active == False`, `calls == 0`, and `residual_nonzero == 0`. Otherwise the
  pair fails closed with `verdict: "intervention_failed"` and exit code `70`
  (`INACTIVE_EXIT`).
- **Six per-pair verdicts:** `genuine_contribution` (`delta > min_attribution_delta`),
  `negative_contribution` (`delta < -min_attribution_delta`),
  `illusion_of_memory_use` (active path fired, `delta` within
  `[-min_attribution_delta, min_attribution_delta]`, and `ablated.score >=
  high_baseline_threshold`), `ineffectual_low_score` (active path fired,
  `delta` within `[-min_attribution_delta, min_attribution_delta]`, and
  `ablated.score < high_baseline_threshold`), `silent_noop`, and
  `intervention_failed`. Under `require_positive_attribution=True`, any
  `illusion_of_memory_use`, `negative_contribution`, or non-positive mean delta
  fails closed with exit code `70`.
- Duplicate `pair_id`, booleans supplied as numeric scores, out-of-range
  (`|score| > 1e12`) or non-finite floats, and empty pair sequences fail closed.
- `audit_lesson_cue_attribution()` stratifies results strictly by provenance
  (`by_provenance["scripted"]` vs `by_provenance["caller_reported_actual_host"]`)
  so scripted demonstrations are never pooled with caller-reported host runs.

Opt-in CLI integration on `scripts/evaluate_lesson_cue_effects.py`:

```console
python scripts/evaluate_lesson_cue_effects.py --ablation-audit --json
python scripts/evaluate_lesson_cue_effects.py --input local-observations.json --ablation-audit --json
```

Default `evaluate_lesson_cue_effects.py` output without `--ablation-audit` is
unchanged.

## 2. Sequential transfer (`BWT` / `FWT`) and cloned anchor-state probes (`scripts/evaluate_memory_lifecycle.py`)

`scripts/evaluate_memory_lifecycle.py` adds `evaluate_sequential_transfer()`
(`schema: "agentic-vault/sequential-transfer-audit/v1"`) across fresh isolated
subprocesses (`-I -B`, scrubbed environment, bilingual `ascii` and `korean`
cases):

- **Cloned anchor-state probe isolation:** Before every query phase
  (`probe-empty`, `probe-after-a`, `probe-after-b`), the live disposable vault
  is SHA-256 tree-snapshotted and cloned byte-for-byte into a fresh probe
  directory (rejecting symlinks, Windows reparse points, and hardlinks). Queries
  run only against the clone, proving both `anchor_unchanged: true` on the live
  sequential state and `probe_side_effect_free: true` on the clone itself.
- **Sequential Task A -> Task B transfer matrix:** Computes `b_A`, `b_B`,
  `R_AA`, `R_AB`, `R_BA`, `R_BB`, forward transfer `FWT = R_AB - b_B`, and
  backward transfer `BWT = R_BA - R_AA` across three controls:
  - `bounded`: Task A retained after learning Task B (`BWT = 0.0`, `R_BB = 1.0`).
  - `wipe-all`: Destructive negative control deleting Task A when learning B
    (`BWT = -1.0`, `retrieval_bwt = -1.0`, `R_BB = 1.0`).
  - `budget-crowd`: Context-budget crowding control where newer Task B companion
    records crowd older Task A out of compiled context while Task A remains
    retrievable on disk (`BWT = -1.0`, `retrieval_bwt = 0.0`, `R_BB = 1.0`).

```console
python -B scripts/evaluate_memory_lifecycle.py --transfer-audit
python -B scripts/evaluate_memory_lifecycle.py --transfer-audit --transfer-control bounded
python -B scripts/evaluate_memory_lifecycle.py --transfer-audit --transfer-control wipe-all
python -B scripts/evaluate_memory_lifecycle.py --transfer-audit --transfer-control budget-crowd --max-tokens 1500
```

Passing `--transfer-control` without `--transfer-audit` or combining
`--transfer-audit` with a non-default `--control` fails closed with
`{"error":"lifecycle_evaluation_invalid"}` and exit code `1`.

## 3. Multi-run aggregation integrity and synthetic scale-extrapolation (`scripts/eval_integrity.py`)

`scripts/eval_integrity.py` provides two subcommands backed by a fail-closed
bounded JSON loader (`load_json_bounded`, rejecting symlinks, reparse points,
hardlinks, UNC/drive-relative/device paths, duplicate JSON keys, and NaN/Inf):

### `aggregate` (`agentic-vault/eval-aggregation-integrity/v1`)

```console
python scripts/eval_integrity.py aggregate
python scripts/eval_integrity.py aggregate --json
python scripts/eval_integrity.py aggregate --input runs.json --require-complete --json
```

Enforced invariants:

1. **Duplicate seed rejection:** Duplicate `(group_id, seed)` entries at the
   same `precision_tier` fail closed (`eval_integrity_error:duplicate_seed`).
2. **No single-run uncertainty fabrication:** When `n_valid < 2`,
   `sample_std` is `null`, `ddof` is `null`, and `uncertainty_valid` is `false`
   (never reporting `0.0` as an uncertainty estimate). When `n_valid >= 2`,
   unbiased sample standard deviation (`ddof = 1`) is reported.
3. **No surrogate metric inference:** Missing `primary_metric` values stay
   missing and are never back-calculated from secondary metrics; present
   secondary metrics are listed in `ignored_surrogate_metrics` alongside
   `missing_primary_metric_not_inferred`.
4. **Anti-cherry-picking endpoint policy:** Only `checkpoint_policy:
   "final_current"` records are accepted; `peak`, `best`, and `ema` fail closed
   (`eval_integrity_error:cherry_picked_endpoint`).
5. **Full-precision precedence:** When both `full_precision` and
   `rounded_continuation` exist for the same `(group_id, seed)`,
   `full_precision` deterministically supersedes `rounded_continuation`.

### `scale-sweep` (`agentic-vault/eval-scale-extrapolation/v1`)

```console
python scripts/eval_integrity.py scale-sweep
python scripts/eval_integrity.py scale-sweep --counts 8,32,96 --max-tokens 1500 --backend hybrid --json
```

Builds fresh disposable synthetic bilingual vaults of increasing note count
(`1..256` notes per tier, strictly increasing, up to `6` tiers), runs
production `vault_retrieval.retrieve()` on both English and Korean queries,
verifies vault tree SHA-256 immutability before and after probing
(`all_vaults_unchanged`), and reports `max_rank_drift_en`, `max_rank_drift_ko`,
and `extrapolation_degraded`.

## Boundaries

- All three tools evaluate synthetic or caller-supplied observations offline;
  they never run models, mutate user vaults, or establish causal efficacy on
  live agent deployments.
- `scale-sweep` measures synthetic bilingual retrieval rank stability up to 256
  notes per tier and does not replace real-vault capacity diagnostics
  (`vault_doctor.py --capacity`).
