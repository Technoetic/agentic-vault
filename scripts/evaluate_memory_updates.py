#!/usr/bin/env python3
"""Score supplied outcomes of a memory correction or a stale-memory policy; never run a trial.

fix-transitions compares one target set under no memory, the uncorrected memory
and the corrected memory. retention-gate chooses keep or drop for stale memory
per regime from labelled calibration outcomes. Both read one explicitly named
local JSON file and print a report; nothing in the file is opened or executed.
See docs/memory-update-evaluation.md for the input and the measurement limits.
Python 3.10+ standard library only. Error output contains fixed codes, not input.
"""
from __future__ import annotations

import argparse
import json
import sys

import eval_stats
from evaluate_lesson_cue_effects import load_trials

ERROR_PREFIX = "memory_update_eval_error:"
LIMITS = (
    "Outcomes are caller supplied; no task is run and no outcome is checked.",
    "One outcome per target and condition says nothing about repeat-run noise.",
    "Counts and point estimates describe the supplied targets only; they are not a release gate.",
)
_LOADER_CODES = frozenset({
    "input_limit", "invalid_input", "unsafe_input_path", "input_unreadable", "duplicate_json_key",
    "invalid_json", "input_unreadable_or_invalid_json", "invalid_arguments",
})


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError("invalid_arguments")


def _payload(path, key):
    value = load_trials(path)
    if type(value) is not dict or set(value) != {key}:
        raise ValueError("invalid_input")
    return value[key]


def fix_transitions(path, *, fixed_at=None) -> dict:
    """Report on a file shaped {"targets": [{"fresh": 0, "before": 0, "after": 1, ...}]}."""
    try:
        report = eval_stats.fix_transition_report(_payload(path, "targets"), fixed_at=fixed_at)
    except ValueError as error:
        raise ValueError(str(error) if str(error) in _LOADER_CODES else "invalid_input") from None
    report["limits"] = list(LIMITS)
    return report


def retention_gate(path) -> dict:
    """Report on a file shaped {"regimes": {"name": {"keep": [...], "drop": [...]}}}."""
    try:
        report = eval_stats.retention_gate(_payload(path, "regimes"))
    except ValueError as error:
        raise ValueError(str(error) if str(error) in _LOADER_CODES else "invalid_input") from None
    report["limits"] = list(LIMITS)
    return report


def main(argv=None):
    parser = _Parser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True, parser_class=_Parser)
    transitions = commands.add_parser("fix-transitions")
    transitions.add_argument("--input", required=True, help="explicit local JSON file with targets")
    transitions.add_argument("--fixed-at", help="YYYY-MM-DD day of the correction; adds the time split")
    gate = commands.add_parser("retention-gate")
    gate.add_argument("--input", required=True, help="explicit local JSON file with regimes")
    try:
        args = parser.parse_args(argv)
        report = (fix_transitions(args.input, fixed_at=args.fixed_at) if args.command == "fix-transitions"
                  else retention_gate(args.input))
        print(json.dumps(report, indent=2, ensure_ascii=True, allow_nan=False))
        return 0
    except ValueError as error:
        # Only fixed codes reach stderr, whatever a lower level put in the message.
        code = str(error) if str(error) in _LOADER_CODES else "invalid_input"
        print(ERROR_PREFIX + code, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
