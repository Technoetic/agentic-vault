#!/usr/bin/env python3
"""Offline benchmark for SpannerCG-inspired graph recall controls (stdlib only).

Evaluates three deterministic opt-in graph-recall additions on original bilingual
synthetic Markdown vaults (zero network, zero model calls, zero external code):

  1. Backlink blast radius (``include_blast_radius=True``): surfaces 1-hop and
     2-hop dependent locations (path/line/role, no body) in one recall call.
  2. Multi-term corroboration guard (``corroboration_boost=True``): promotes an
     entry/central note matching >=2 distinct query terms above dense single-term
     clusters without promoting an incidental non-entry/non-central distractor.
  3. Adaptive sibling skeletonization (``skeletonize_siblings=True``): elides
     off-spine sibling bodies in same-folder same-type families (>=3 notes) to
     compress context chars and preserve budget for distinct notes.

Synthetic fixture counts are local regression evidence, not production token
savings guarantees.
"""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "skills" / "agentic-vault" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import vault_recall  # noqa: E402

SCHEMA = "agentic-vault/graph-recall-eval/v1"


def _rate(num: int, den: int) -> float | None:
    return round(num / den, 6) if den else None


def _init_vault(root: Path) -> Path:
    meta = root / "00-meta"
    meta.mkdir(parents=True, exist_ok=True)
    cfg = {
        "schema_version": 2,
        "vault_name": "graph-recall-bench",
        "deny_zones": ["90-private"],
        "exclude_dirs": [".git", "80-archive"],
    }
    (meta / "vault-config.json").write_text(
        json.dumps(cfg, indent=2), encoding="utf-8", newline="\n"
    )
    return root


def _write_note(vault: Path, rel: str, content: str) -> None:
    path = vault / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")


def _bench_blast_radius() -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        v = _init_vault(Path(tmp))
        _write_note(
            v, "20-knowledge/token-policy.md",
            "---\ntitle: Token Policy\ntype: concept\nstatus: active\n---\n"
            "# Token Policy\nCompact token quota rule for vault recall.\n",
        )
        _write_note(
            v, "50-projects/adr-token-cap.md",
            "---\ntitle: ADR Token Cap\ntype: decision\nstatus: active\n---\n"
            "# ADR Token Cap\nDepends on [[token-policy]] for budget sizing.\n",
        )
        _write_note(
            v, "50-projects/rollout-plan.md",
            "---\ntitle: Rollout Plan\ntype: project\nstatus: active\n---\n"
            "# Rollout Plan\nExecutes [[adr-token-cap]] in phase one.\n",
        )
        _write_note(
            v, "90-private/secret-ref.md",
            "---\ntitle: Secret Ref\ntype: reference\nstatus: active\n---\n"
            "# Secret Ref\nPrivate reference to [[token-policy]].\n",
        )
        baseline = vault_recall.recall(v, "token quota", limit=3, max_tokens=600)
        with_br = vault_recall.recall(
            v, "token quota", limit=3, max_tokens=600, include_blast_radius=True
        )
        top = next(m for m in with_br["matches"] if m["path"] == "20-knowledge/token-policy.md")
        dep_paths = [d["path"] for d in top["blast_radius"]]
        expected = ["50-projects/adr-token-cap.md", "50-projects/rollout-plan.md"]
        found_expected = sum(1 for p in expected if p in dep_paths)
        denied_leaked = any("90-private" in p for p in dep_paths)
        return {
            "baseline_has_blast_radius": any("blast_radius" in m for m in baseline["matches"]),
            "expected_dependents": len(expected),
            "dependents_found": found_expected,
            "dependent_recall": _rate(found_expected, len(expected)),
            "denied_leaked": denied_leaked,
            "hops_present": sorted({d["hop"] for d in top["blast_radius"]}),
        }


def _bench_corroboration() -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        v = _init_vault(Path(tmp))
        # Dense single-term cluster: journal notes whose title & body repeat "batch"
        # so naive lexical scoring ranks them above a multi-term central architecture note.
        for i in range(1, 6):
            _write_note(
                v, f"30-journal/day-0{i}.md",
                f"---\ntitle: batch batch status log {i}\ntype: journal\nstatus: active\n---\n"
                f"# batch batch status log {i}\nbatch batch batch daily status note {i}.\n",
            )
        # Central core note (degree >= 2) matching BOTH "batch" and "rollback" in body,
        # without repeating the first term in its title.
        _write_note(
            v, "20-knowledge/recovery-core.md",
            "---\ntitle: Recovery Protocol\ntype: guide\nstatus: active\n---\n"
            "# Recovery Protocol\nDefines safe batch recovery steps.\n"
            "When an import fails, operators trigger an explicit rollback.\n",
        )
        _write_note(
            v, "50-projects/ops-hub-1.md",
            "---\ntitle: Ops Hub One\ntype: project\nstatus: active\n---\n"
            "References [[recovery-core]] during incident drills.\n",
        )
        _write_note(
            v, "50-projects/ops-hub-2.md",
            "---\ntitle: Ops Hub Two\ntype: decision\nstatus: active\n---\n"
            "Adopts [[recovery-core]] for release safety.\n",
        )
        # Incidental distractor: mentions both words in body prose, NOT entry and degree 0.
        _write_note(
            v, "30-journal/side-chat.md",
            "---\ntitle: Coffee Notes\ntype: journal\nstatus: active\n---\n"
            "# Coffee Notes\nSomeone casually mentioned batch and rollback at lunch.\n",
        )
        base = vault_recall.recall(v, "batch rollback", limit=3, max_tokens=800)
        boosted = vault_recall.recall(
            v, "batch rollback", limit=3, max_tokens=800, corroboration_boost=True
        )
        base_top = base["matches"][0]["path"] if base["matches"] else None
        boost_top = boosted["matches"][0]["path"] if boosted["matches"] else None
        distractor = next(
            (m for m in boosted["matches"] if m["path"] == "30-journal/side-chat.md"),
            None,
        )
        return {
            "baseline_top_path": base_top,
            "corroborated_top_path": boost_top,
            "baseline_buried_core_note": base_top != "20-knowledge/recovery-core.md",
            "core_note_promoted_to_top1": boost_top == "20-knowledge/recovery-core.md",
            "incidental_distractor_promoted": bool(distractor and distractor.get("corroborated")),
            "promoted_count": boosted["diagnostics"]["corroboration_boost"]["promoted_count"],
        }


def _bench_skeletonization() -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        v = _init_vault(Path(tmp))
        long_body = (
            "Detailed meeting transcript covering schedule milestones, vendor lead times, "
            "packaging tolerances, audit follow-ups, and warehouse handoff notes for sprint review. "
        ) * 3
        for i in range(1, 5):
            _write_note(
                v, f"30-meetings/sprint-0{i}.md",
                f"---\ntitle: Sprint Review 0{i}\ntype: meeting\nstatus: active\n---\n"
                f"# Sprint Review 0{i}\n## Decisions\n## Action Items\n"
                f"Sprint telemetry summary {i}: {long_body}\n",
            )
        _write_note(
            v, "20-knowledge/telemetry-contract.md",
            "---\ntitle: Telemetry Contract\ntype: decision\nstatus: active\n---\n"
            "# Telemetry Contract\nSprint telemetry contract defines exact schema bounds.\n",
        )
        base = vault_recall.recall(v, "sprint telemetry", limit=5, max_tokens=2000)
        skel = vault_recall.recall(
            v, "sprint telemetry", limit=5, max_tokens=2000, skeletonize_siblings=True
        )
        base_chars = len(base["context"])
        skel_chars = len(skel["context"])
        saved = max(0, base_chars - skel_chars)
        return {
            "baseline_context_chars": base_chars,
            "skeleton_context_chars": skel_chars,
            "chars_saved": saved,
            "char_reduction_ratio": _rate(saved, base_chars),
            "notes_skeletonized": skel["diagnostics"]["sibling_skeletonization"]["notes_skeletonized"],
            "distinct_decision_preserved_full": any(
                m["path"] == "20-knowledge/telemetry-contract.md" and not m.get("skeleton")
                for m in skel["matches"]
            ),
        }


def run_benchmark() -> dict:
    br = _bench_blast_radius()
    corr = _bench_corroboration()
    skel = _bench_skeletonization()
    passed = (
        br["dependent_recall"] == 1.0
        and not br["denied_leaked"]
        and not br["baseline_has_blast_radius"]
        and corr["baseline_buried_core_note"]
        and corr["core_note_promoted_to_top1"]
        and not corr["incidental_distractor_promoted"]
        and skel["chars_saved"] > 0
        and skel["notes_skeletonized"] >= 2
        and skel["distinct_decision_preserved_full"]
    )
    return {
        "schema": SCHEMA,
        "ok": passed,
        "scenarios": {
            "blast_radius": br,
            "corroboration_guard": corr,
            "sibling_skeletonization": skel,
        },
        "note": "Deterministic synthetic benchmark; measures local graph-recall mechanics, not live LLM token bills.",
    }


def main() -> int:
    report = run_benchmark()
    print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
