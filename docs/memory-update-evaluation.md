# Memory update evaluation

`scripts/evaluate_memory_updates.py` scores outcomes that a caller supplies for two questions: did a corrected memory or
lesson help beyond what a fresh start already did, and should stale memory be kept or dropped. It runs no host, model or
shell command, makes no network request and needs no credentials. Nothing in the engine calls it, and no default result
changes.

```text
python scripts/evaluate_memory_updates.py fix-transitions --input local-targets.json
python scripts/evaluate_memory_updates.py fix-transitions --input local-targets.json --fixed-at 2031-02-01
python scripts/evaluate_memory_updates.py retention-gate --input local-regimes.json
python -m unittest discover -s tests -p test_v0770_fidelity_origin_updates.py -v
```

Each command reads one named local JSON file of at most 1 MiB through the bounded loader of
`evaluate_lesson_cue_effects.py`: a regular file, no symlink component, no duplicate key, UTF-8 without a byte order
mark, at most 300 items in a list, 64 keys in an object and 20,000 values in the whole file. The last bound is the one a
large `retention-gate` file meets first: each outcome is one value, so 40 regimes of 300 paired outcomes do not fit, and
such a set has to be split over several files. A file over a bound exits with `input_limit`. It prints a JSON report in
ASCII, with any other character in a regime name written as a `\u` escape, and exits 0. Invalid input or arguments exit
2 with `memory_update_eval_error:<code>` on stderr and nothing on stdout. Codes are fixed and never carry input text.

## Corrected against uncorrected and fresh (`fix-transitions`)

```json
{"targets":[{"fresh":1,"before":0,"after":1,"observed_at":"2031-02-03"}]}
```

Each target is one task with its outcome (`0`, `1`, `true` or `false`) under three conditions: `fresh` with no memory,
`before` with the uncorrected memory, and `after` with the corrected memory. The report (`fix_transition_report` in
`scripts/eval_stats.py`, schema `agentic-vault/fix-transitions/v1`) gives, under `all_targets`:

| Field | Meaning |
|---|---|
| `acceptance` | Pass rate under each condition |
| `correction_gain` | Mean of `after - before` |
| `baseline_relative_gain` | Mean of `after - fresh` |
| `transitions` | The eight counts `nFBA`, with the bits in the order fresh, before, after |
| `new_success_beyond_both` | `n001`: passes only with the corrected memory |
| `restored_fresh_start_success` | `n101`: the uncorrected memory broke a task that the fresh start passed, and the correction gave it back |
| `gained_over_before`, `lost_from_before` | `n001 + n101` and `n010 + n110` |
| `before_weaker_than_fresh` | The uncorrected memory passed fewer targets than the fresh start |
| `reading` | `above_both_references`, `above_uncorrected_only`, `above_fresh_start_only` or `above_neither_reference` |
| `paired_tests` | `exact_paired_sign_flip` for `after` against each reference, or a reason when more than 20 pairs differ |

The counts satisfy `targets * correction_gain = n001 + n101 - n010 - n110`. A large `correction_gain` beside
`before_weaker_than_fresh: true` and a small `baseline_relative_gain` means that most of the gain is the fresh start's own
success given back, which `restored_fresh_start_success` counts.

With `--fixed-at YYYY-MM-DD` every target needs `observed_at`, and the report adds `time_split` with the same fields for
targets observed before that day (`before_fix`) and from that day on (`from_fix_on`). Only the later targets were unseen
when the correction was written, so `trusted_split` names `from_fix_on`. A split with no target reports
`{"targets": 0, "reason": "no_targets"}`.

## Keep or drop stale memory (`retention-gate`)

```json
{"regimes":{"low-staleness":{"keep":[1,1,0,1],"drop":[1,1,1,1]}}}
```

Each regime holds two lists of the same length: whether each calibration query was answered correctly when stale items
stayed (`keep`) and when they were dropped (`drop`). The report (`retention_gate`, schema
`agentic-vault/retention-gate/v1`) chooses `drop` for a regime only where its accuracy is above `keep`. A tie, a lower
accuracy and a regime with no outcomes all choose `keep`. It also counts `drop_broke_a_correct_answer` and
`drop_fixed_a_wrong_answer`. The tool makes the choice from calibration outcomes; keeping them apart from the test
queries, and fixing the choice before looking at those, is the caller's part.

## Limits

- Outcomes are supplied by the caller. No task is run and no outcome is checked.
- One outcome per target and condition says nothing about repeat-run noise. Run each cell more than once and use
  `item_variance_components` when that matters.
- The numbers describe the supplied targets. `caveat` says so in each report, and nothing here is a release gate.
- `reading` names which references the corrected memory is above. It is a label for the two gains, not a verdict.
- The time split is only as good as the dates supplied.

## Sources

No code was copied from these sources.

- [After the Fix: Transfer of Corrected Agent Experience (arXiv:2609.34603)](https://arxiv.org/abs/2609.34603): the two
  references, the two gains and the transition counts, including the warning that a gain over a weak uncorrected memory is
  not evidence on its face. The paper's results are retrospective with one run per cell.
- [When Should LLM Agents Forget? Memory Filtering Under Query-Critical Resolver Errors (arXiv:2611.17338)](https://arxiv.org/abs/2611.17338):
  wrongly dropping a fact that is still needed cost more than wrongly keeping a stale one, and the gate that drops only
  where calibration shows a gain and otherwise keeps. Its results are retrospective on one model.
- [BioQ](https://bioq.bio/docs), `potency_model` tool: it scores a model on a random split, a scaffold split and a time
  split that trains on the oldest 80% and tests on the newest 20%, and names the time split as the one to believe when
  years exist. The `--fixed-at` split follows that reporting pattern. No data or code comes from BioQ.
