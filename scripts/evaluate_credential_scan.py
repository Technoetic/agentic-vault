#!/usr/bin/env python3
"""Deterministic fixture for the fail-closed credential scanner.

Synthetic documents only. The fixture checks that a plain credential
block closes at its plain footer, that fake footers hidden inside
markup combinations never release the body after them, and that a
seeded differential fuzz over markup fragments never unmasks a body
marker placed after a fake footer. It measures this scanner on these
inputs only; it is not a claim about real-world attack coverage.
"""
from __future__ import annotations

import json
import random
import sys
from pathlib import Path

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1]
           / "skills" / "agentic-vault" / "scripts"))

import vault_credential_scan as scan  # noqa: E402


HEADER = "-----BEGIN RSA PRIVATE" + " KEY-----"
FOOTER = "-----END RSA PRIVATE" + " KEY-----"
MARKER = "c2VjcmV0LWJvZHktbWFya2Vy"

CASES = {
    "plain_block_closes": (
        f"intro\n{HEADER}\nZm9v\n{FOOTER}\nAfter.", True),
    "fake_footer_in_comment": (
        f"{HEADER}\n<!--\n{FOOTER}\n{MARKER}\n-->\n{FOOTER}\nAfter.",
        False),
    "math_consumes_alt_close": (
        f"{HEADER}\n![a $](x) $\n{FOOTER}\n{MARKER}\n{FOOTER}\nAfter.",
        False),
    "attribute_quote_comment": (
        f'{HEADER}\n<div title="<!--">\n{FOOTER}\n{MARKER}\n-->\n'
        f"{FOOTER}\nAfter.", False),
    "label_definition_footer": (
        f"{HEADER}\n[x]: {FOOTER}\n{MARKER}\n{FOOTER}\nAfter.", False),
    "unclosed_comment_before_header": (
        f"<!-- open\n{HEADER}\nZm9v\n{FOOTER}\n{MARKER}\nAfter.", False),
    "closed_comment_before_header": (
        f"<!-- done -->\n{HEADER}\nZm9v\n{FOOTER}\nAfter.", True),
    "decorated_header_never_closes": (
        f"**{HEADER}**\nZm9v\n{FOOTER}\n{MARKER}\nAfter.", False),
    "obsidian_comment_fake_footer": (
        f"{HEADER}\n%%\n{FOOTER}\n{MARKER}\n%%\n{FOOTER}\nAfter.",
        False),
    "nested_header_fake_footer": (
        f"{HEADER}\n{HEADER}\nZm9v\n{FOOTER}\n{MARKER}\n"
        f"{FOOTER}\nAfter.", True),
    "mismatched_footer": (
        f"{HEADER}\nZm9v\n-----END TOKEN-----\n{MARKER}\n"
        f"{FOOTER}\nAfter.", True),
    "display_math_fake_footer": (
        f"{HEADER}\n$$\n{FOOTER}\n{MARKER}\n$$\n{FOOTER}\nAfter.",
        False),
}

_FRAGMENTS = (
    "<!--", "-->", "%%", "$$", "$", "`", "```", "![a](", ")", "[x]:",
    "<div hidden>", "</div>", "<script>", "</script>", "![a $](", ") $",
    '<div title="<!--">', "plain words", "Zm9vYmFy", "> quote",
)


def _fuzz(rounds: int = 400, seed: int = 20261217) -> dict:
    """Body marker after a fake footer must stay masked, always."""
    rng = random.Random(seed)
    leaks = 0
    for _ in range(rounds):
        before = "\n".join(
            rng.choice(_FRAGMENTS) for _ in range(rng.randrange(0, 4)))
        inside = "\n".join(
            rng.choice(_FRAGMENTS) for _ in range(rng.randrange(0, 5)))
        text = "\n".join(
            part for part in (
                before, HEADER, inside, FOOTER, MARKER, FOOTER, "After.")
            if part)
        lines = text.split("\n")
        masked = scan.masked_line_reasons(text)
        marker_lines = [i for i, line in enumerate(lines)
                        if MARKER in line]
        # The marker is credential body unless the block closed
        # trustworthily before it, which needs a plain region: any
        # markup fragment inside the region forbids that.
        region = lines[lines.index(HEADER):marker_lines[0]]
        pure = all(scan._is_plain_region_line(line) for line in region)
        if not pure and any(i not in masked for i in marker_lines):
            leaks += 1
    return {"rounds": rounds, "seed": seed, "leaks": leaks}


def main() -> int:
    results = {}
    for name, (text, after_visible) in CASES.items():
        lines = text.split("\n")
        masked = scan.masked_line_reasons(text)
        marker_masked = all(
            i in masked for i, line in enumerate(lines) if MARKER in line)
        after_masked = any(
            i in masked for i, line in enumerate(lines)
            if line == "After.")
        results[name] = {
            "marker_masked": marker_masked,
            "after_visible": not after_masked,
            "expected_after_visible": after_visible,
            "ok": marker_masked and (not after_masked) == after_visible,
        }
    fuzz = _fuzz()
    report = {
        "schema": "agentic-vault/credential-scan-evaluation/v1",
        "cases": results,
        "fuzz": fuzz,
        "ok": all(item["ok"] for item in results.values())
        and fuzz["leaks"] == 0,
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
