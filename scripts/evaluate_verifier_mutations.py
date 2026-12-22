#!/usr/bin/env python3
"""Unified mutation-kill evaluation harness for agentic-vault verifiers (stdlib only).

Adapted from the "can-the-tests-fail" mutation check pattern in Andrew Sutherland's
independent MIT verification of Lean exports (``explorer/tests/mutation_check.py``):

- First builds clean synthetic baselines (release bundle + vault + derived view +
  claim ledger + impact/decision manifests) and confirms every verifier passes
  (exit 0, zero failures in the target category).
- Then plants 16 surgical single-defect mutations into isolated copies and checks
  that each verifier:
    (1) returns the exact expected exit code (1 for tamper/violation, 2 for
        malformed/duplicate-key NO_VERDICT), AND
    (2) increases the count of the exact expected failure category relative to
        the unmodified baseline.
- Includes a negative control (``--control always_pass``) that proves a rubber-stamp
  verifier scores 0/16.

Python 3.10+ standard library only; zero network calls; zero model calls; never
touches any user vault. Synthetic benchmark measurement only, not a real-world
safety guarantee.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Callable


REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
ENGINE_DIR = REPO_ROOT / "skills" / "agentic-vault" / "scripts"
for _p in (SCRIPTS_DIR, ENGINE_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import release_rebuild  # noqa: E402
import vault_claim_ledger  # noqa: E402
import vault_derived_audit  # noqa: E402
import vault_impact  # noqa: E402
import vault_transparency  # noqa: E402
import verify_release_offline  # noqa: E402

SCHEMA = "agentic-vault/verifier-mutation-eval/v1"
AUTHORITY = "synthetic_verifier_mutation_eval_not_real_world_safety"
CONTROLS = ("always_pass",)
CHECKER_HEX = "5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f"
TAG = "v0.0.1"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def _git_env_isolated() -> dict[str, str]:
    env = dict(os.environ)
    for k in list(env):
        up = k.upper()
        if up in (
            "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE",
            "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            "GIT_NAMESPACE", "GIT_PREFIX", "GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS",
        ) or up.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_")):
            del env[k]
    env.update({
        "GIT_AUTHOR_NAME": "Eval Bot",
        "GIT_AUTHOR_EMAIL": "eval@example.invalid",
        "GIT_COMMITTER_NAME": "Eval Bot",
        "GIT_COMMITTER_EMAIL": "eval@example.invalid",
        "GIT_AUTHOR_DATE": "2026-12-20T00:00:00Z",
        "GIT_COMMITTER_DATE": "2026-12-20T00:00:00Z",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "TZ": "UTC0",
    })
    return env


def _build_release_baseline(root: Path) -> dict[str, Path]:
    """Create a valid git repo, tag, release ZIP, SHA256SUMS, verification.json, DSSE envelope, and readback copy."""
    git = shutil.which("git")
    if git is None:
        raise RuntimeError("git_missing")
    repo = root / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    env = _git_env_isolated()
    subprocess.run([git, "init", "-q"], cwd=repo, env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run([git, "config", "core.autocrlf", "false"], cwd=repo, env=env, check=True)
    _write_text(repo / "README.md", "# Synthetic Repo\n")
    _write_text(repo / "docs/releases/v0.0.1.md", f"# v0.0.1\n\nchecker_sha256: `{CHECKER_HEX}`\n")
    subprocess.run([git, "add", "."], cwd=repo, env=env, check=True)
    subprocess.run([git, "commit", "-q", "-m", "init"], cwd=repo, env=env, check=True)
    subprocess.run([git, "tag", "-a", TAG, "-m", TAG], cwd=repo, env=env, check=True)
    commit = subprocess.check_output([git, "rev-parse", f"{TAG}^{{commit}}"], cwd=repo, env=env, text=True).strip()

    local_dir = root / "local"
    local_dir.mkdir(parents=True, exist_ok=True)
    zip_path = local_dir / "agentic-vault-0.0.1.zip"
    release_rebuild._archive(repo, TAG, "agentic-vault-0.0.1/", "UTC0", zip_path)
    zip_sha = _sha256_bytes(zip_path.read_bytes())
    spec = release_rebuild.rebuild_spec(repo, TAG, commit, "agentic-vault-0.0.1/", "UTC0", zip_sha)

    def _ci(run_id: int, ts: str) -> dict[str, Any]:
        return {
            "run_id": run_id,
            "conclusion": "success",
            "updated_at": ts,
            "jobs": [{"name": f"j{i}", "conclusion": "success"} for i in range(12)],
        }

    ver_obj = {
        "schema": "agentic-vault/release-verification/v1",
        "tag": TAG,
        "commit": commit,
        "published_at": "2026-12-20T12:00:00Z",
        "review_status": "independent_reviewed",
        "zip_sha256": zip_sha,
        "rebuild_spec": spec,
        "local_checks": {
            "unit_default_temp": {"tests": 100, "returncode": 0},
            "unit_long_temp_150": {
                "tests": 100,
                "returncode": 0,
                "temp_length": 150,
                "tempfile_uses_temp": True,
                "long_paths_enabled": 0,
            },
            "hypothesis_long_temp_150": {"tests": 14, "returncode": 0},
            "offline_smoke": {"passed": 23, "total": 23},
        },
        "ci": {
            "candidate": _ci(1, "2026-12-20T10:00:00Z"),
            "tag": _ci(2, "2026-12-20T10:30:00Z"),
            "master": _ci(3, "2026-12-20T11:00:00Z"),
        },
        "archive_check": {
            "sha256": zip_sha,
            "l1": {"status": "match", "given_sha256": zip_sha},
            "l2": {"status": "match"},
        },
        "certificate": {"checker_sha256": CHECKER_HEX, "false_positives": 0},
    }
    ver_path = local_dir / "verification.json"
    _write_text(ver_path, json.dumps(ver_obj, indent=2, sort_keys=True) + "\n")
    ver_sha = _sha256_bytes(ver_path.read_bytes())

    sums_path = local_dir / "SHA256SUMS"
    _write_text(sums_path, f"{zip_sha}  {zip_path.name}\n{ver_sha}  {ver_path.name}\n")

    hmac_key = root / "hmac.key"
    key_bytes = b"0123456789abcdef0123456789abcdef"
    hmac_key.write_bytes(key_bytes)
    env_obj, _ = vault_transparency.build_envelope(
        zip_path.name,
        zip_sha,
        {"tag": TAG},
        vault_transparency.DEFAULT_PREDICATE_TYPE,
    )
    pae = vault_transparency.dsse_pae(
        vault_transparency.PAYLOAD_TYPE,
        base64.b64decode(env_obj["payload"]),
    )
    sig_b64 = base64.b64encode(hmac.new(key_bytes, pae, hashlib.sha256).digest()).decode("ascii")
    env_obj["signatures"].append({"keyid": "hmac-sha256", "sig": sig_b64})
    env_path = local_dir / "release.dsse.json"
    _write_text(env_path, json.dumps(env_obj, indent=2, sort_keys=True) + "\n")

    rb_dir = root / "readback"
    rb_dir.mkdir(parents=True, exist_ok=True)
    for src in (sums_path, zip_path, ver_path, env_path):
        shutil.copy2(src, rb_dir / src.name)

    return {
        "repo": repo,
        "local_dir": local_dir,
        "readback_dir": rb_dir,
        "checksums": sums_path,
        "zip": zip_path,
        "verification": ver_path,
        "release_note": repo / "docs/releases/v0.0.1.md",
        "envelope": env_path,
        "hmac_key": hmac_key,
    }


def _eval_offline(paths: dict[str, Path], *, include_readback: bool = False) -> tuple[int, dict[str, int]]:
    try:
        report, rc = verify_release_offline.verify_offline(
            tag=TAG,
            repo=paths["repo"],
            checksums_path=paths["checksums"],
            zip_path=paths["zip"],
            verification_path=paths["verification"],
            release_note_path=paths["release_note"],
            envelope_path=paths["envelope"],
            envelope_subject_path=paths["zip"],
            hmac_key_file=paths["hmac_key"],
            expected_checker_sha256=CHECKER_HEX,
            require_independent_review=True,
            require_lf=True,
            readback_dir=paths["readback_dir"] if include_readback else None,
        )
    except verify_release_offline.NoVerdictError as exc:
        return 2, {f"no_verdict:{exc}": 1}
    counts: dict[str, int] = {}
    for cond in report["conditions"]:
        if cond["status"] == "failed":
            counts[f"{cond['condition']}:failed"] = counts.get(f"{cond['condition']}:failed", 0) + 1
            for reason in str(cond["reason"]).split(","):
                reason_key = reason.split(":", 1)[0]
                counts[f"{cond['condition']}:{reason_key}"] = counts.get(f"{cond['condition']}:{reason_key}", 0) + 1
    return rc, counts


def _build_vault_baseline(root: Path) -> dict[str, Path]:
    """Create a valid vault with index, derived-view manifest, claim ledger, impact & decision specs."""
    vault = root / "vault"
    cfg = {
        "vault_name": "eval-vault",
        "deny_zones": ["10-inbox/_processed", "90-assets", ".obsidian"],
        "exclude_dirs": [".git", "node_modules"],
        "index_note": "00-meta/index.md",
        "hot_note": "00-meta/hot.md",
    }
    _write_text(vault / "00-meta/vault-config.json", json.dumps(cfg, indent=2) + "\n")
    _write_text(vault / "00-meta/hot.md", "---\ntitle: Hot\ntype: reference\nstatus: active\n---\n# Hot\nEntry [[alpha]].\n")
    _write_text(
        vault / "20-knowledge/alpha.md",
        "---\ntitle: Alpha Spec\ntype: concept\nstatus: active\n---\n# Alpha Spec\nDistilled alpha rule references [[beta]].\n",
    )
    _write_text(
        vault / "20-knowledge/beta.md",
        "---\ntitle: Beta Spec\ntype: guide\nstatus: active\n---\n# Beta Spec\nDistilled beta rule stands on its own.\n",
    )
    _write_text(
        vault / "20-knowledge/gamma.md",
        "---\ntitle: Gamma Detached\ntype: concept\nstatus: active\n---\n# Gamma Detached\nNot reachable from hot root.\n",
    )
    _write_text(
        vault / "00-meta/index.md",
        "---\ntitle: Index\ntype: reference\nstatus: active\n---\n# Index\n- [[alpha]]\n- [[beta]]\n- [[gamma]]\n",
    )
    _write_text(vault / "10-inbox/raw-email.md", "# Raw Email\nUnverified vendor claim text.\n")

    alpha_sha = _sha256_bytes((vault / "20-knowledge/alpha.md").read_bytes())
    beta_sha = _sha256_bytes((vault / "20-knowledge/beta.md").read_bytes())
    gamma_sha = _sha256_bytes((vault / "20-knowledge/gamma.md").read_bytes())
    view_manifest = {
        "schema": vault_derived_audit.VIEW_MANIFEST_SCHEMA,
        "roots": ["00-meta/hot.md"],
        "declared_counts": {"nodes": 3, "reachable": 2, "in_scope_notes": 3, "covered_in_scope": 3},
        "nodes": [
            {
                "path": "20-knowledge/alpha.md",
                "type": "concept",
                "sha256": alpha_sha,
                "line_range": [5, 6],
                "anchor": "Alpha Spec",
                "out_links": ["beta"],
                "used": True,
            },
            {
                "path": "20-knowledge/beta.md",
                "type": "guide",
                "sha256": beta_sha,
                "line_range": [5, 6],
                "anchor": "Beta Spec",
                "out_links": [],
                "used": True,
            },
            {
                "path": "20-knowledge/gamma.md",
                "type": "concept",
                "sha256": gamma_sha,
                "line_range": [5, 6],
                "anchor": "Gamma Detached",
                "out_links": [],
                "used": False,
            },
        ],
    }
    view_path = root / "derived-view.json"
    _write_text(view_path, json.dumps(view_manifest, indent=2, sort_keys=True) + "\n")

    # Claim ledger baseline
    quote = "Distilled alpha rule references [[beta]]."
    ledger = {
        "schema": vault_claim_ledger.LEDGER_SCHEMA,
        "claims": [
            {
                "id": "cl-1",
                "text": "Alpha references beta",
                "citations": [
                    {
                        "source": "20-knowledge/alpha.md",
                        "source_role": "distilled_note",
                        "span": quote,
                        "span_sha256": vault_claim_ledger.span_sha256(quote),
                    }
                ],
            }
        ],
    }
    ledger_path = root / "claim-ledger.json"
    _write_text(ledger_path, json.dumps(ledger, indent=2) + "\n")

    # Impact inventory baseline
    decl = {
        "schema_version": 1,
        "claims": [
            {"claim_id": "c-mid", "note": "20-knowledge/beta.md", "sources": ["20-knowledge/alpha.md"]},
            {"claim_id": "c-leaf", "note": "20-knowledge/gamma.md", "sources": ["20-knowledge/beta.md"]},
        ],
    }
    impact_inv = vault_impact.capture_inventory(vault, decl)
    impact_path = root / "impact-inventory.json"
    _write_text(impact_path, json.dumps(impact_inv, indent=2) + "\n")

    # Decision guard baseline
    decisions_obj = {
        "schema": vault_impact.DECISION_GUARD_SCHEMA,
        "decisions": {
            "storage": {
                "label": "Storage layer",
                "options": {
                    "markdown": {"label": "Local Markdown", "excluded": False},
                    "cloud_db": {"label": "Remote DB", "excluded": "Offline invariant"},
                },
            }
        },
        "selections": {
            "base": {"choices": {"storage": "markdown"}},
            "child": {"derived_from": "base", "choices": {}},
        },
    }
    decisions_path = root / "decisions.json"
    _write_text(decisions_path, json.dumps(decisions_obj, indent=2) + "\n")

    return {
        "vault": vault,
        "view_manifest": view_path,
        "claim_ledger": ledger_path,
        "impact_inventory": impact_path,
        "decisions": decisions_path,
    }


def _eval_derived(paths: dict[str, Path]) -> tuple[int, dict[str, int]]:
    try:
        report, rc = vault_derived_audit.audit_derived_view(
            paths["vault"], view_manifest_path=paths["view_manifest"],
        )
    except vault_derived_audit.AuditError as exc:
        return 2, {f"no_verdict:{exc}": 1}
    counts: dict[str, int] = {}
    for test_key, test in report["tests"].items():
        for cat, entry in test["failures"].items():
            counts[f"{test_key}:{cat}"] = entry["count"]
    return rc, counts


def _eval_claim_ledger(paths: dict[str, Path]) -> tuple[int, dict[str, int]]:
    ledger = vault_claim_ledger.load_ledger_bytes(paths["claim_ledger"].read_bytes())
    res = vault_claim_ledger.check_claim_ledger(ledger, paths["vault"], require_distilled_sources=True)
    counts: dict[str, int] = {}
    for err in res.get("errors", []):
        code = str(err.get("code") or "failed")
        counts[code] = counts.get(code, 0) + 1
    rc = 0 if res.get("ok") else 1
    return rc, counts


def _eval_impact_transitive(paths: dict[str, Path]) -> tuple[int, dict[str, int]]:
    inv = json.loads(paths["impact_inventory"].read_text(encoding="utf-8"))
    res = vault_impact.check_inventory(paths["vault"], inv, transitive=True)
    counts: dict[str, int] = {}
    for claim in res.get("claims", []):
        prop = claim.get("propagation_status")
        if prop and prop != "current":
            counts[str(prop)] = counts.get(str(prop), 0) + 1
    rc = 0 if res.get("status") == "current" else 1
    return rc, counts


def _eval_impact_decisions(paths: dict[str, Path]) -> tuple[int, dict[str, int]]:
    spec = json.loads(paths["decisions"].read_text(encoding="utf-8"))
    res = vault_impact.check_decisions(spec)
    counts: dict[str, int] = {}
    for viol in res.get("violations", []):
        code = str(viol.get("code") or "violation")
        counts[code] = counts.get(code, 0) + 1
    rc = 0 if res.get("status") == "ok" else 1
    return rc, counts


def _copy_workspace(src: Path, dst: Path, *, skip_repo: bool = False) -> None:
    if skip_repo:
        shutil.copytree(src, dst, ignore=lambda _d, names: {"repo"} if "repo" in names else set())
    else:
        shutil.copytree(src, dst)


# --- Mutation definitions: (name, suite, expected_exit, expected_category, mutator_fn) ---

def _mut_offline_checksum_flip(root: Path) -> str:
    p = root / "local/SHA256SUMS"
    txt = p.read_text(encoding="utf-8")
    first = "0" if txt[0] != "0" else "1"
    _write_text(p, first + txt[1:])
    return "flipped first hex nibble in SHA256SUMS"


def _mut_offline_zip_tamper(root: Path) -> str:
    zp = root / "local/agentic-vault-0.0.1.zip"
    zp.write_bytes(zp.read_bytes() + b"\x00")
    return "appended 1 trailing NUL byte to release ZIP"


def _mut_offline_receipt_split_brain(root: Path) -> str:
    vp = root / "local/verification.json"
    obj = json.loads(vp.read_text(encoding="utf-8"))
    obj["rebuild_spec"]["commit"] = "f" * 40
    _write_text(vp, json.dumps(obj, indent=2, sort_keys=True) + "\n")
    return "planted conflicting commit OID inside rebuild_spec"


def _mut_offline_duplicate_json_key(root: Path) -> str:
    vp = root / "local/verification.json"
    _write_text(vp, '{"tag": "v0.0.1", "tag": "v0.0.2"}\n')
    return "planted duplicate JSON key in verification.json (must exit 2 NO_VERDICT)"


def _mut_offline_dsse_tamper(root: Path) -> str:
    ep = root / "local/release.dsse.json"
    obj = json.loads(ep.read_text(encoding="utf-8"))
    sig = obj["signatures"][0]["sig"]
    obj["signatures"][0]["sig"] = ("A" if sig[0] != "A" else "B") + sig[1:]
    _write_text(ep, json.dumps(obj, indent=2, sort_keys=True) + "\n")
    return "corrupted DSSE HMAC signature byte"


def _mut_offline_readback_mismatch(root: Path) -> str:
    rb_zip = root / "readback/agentic-vault-0.0.1.zip"
    rb_zip.write_bytes(rb_zip.read_bytes() + b"X")
    return "mutated public readback copy of release ZIP"


def _mut_derived_ghost_index(root: Path) -> str:
    idx = root / "vault/00-meta/index.md"
    _write_text(idx, idx.read_text(encoding="utf-8") + "- [[nonexistent-ghost]]\n")
    return "added nonexistent wikilink entry to 00-meta/index.md"


def _mut_derived_uncovered_note(root: Path) -> str:
    _write_text(
        root / "vault/20-knowledge/delta.md",
        "---\ntitle: Delta\ntype: concept\nstatus: active\n---\n# Delta\nUnindexed note.\n",
    )
    return "added active in-scope note missing from 00-meta/index.md"


def _mut_derived_drop_edge(root: Path) -> str:
    mp = root / "derived-view.json"
    obj = json.loads(mp.read_text(encoding="utf-8"))
    obj["nodes"][0]["out_links"] = []
    _write_text(mp, json.dumps(obj, indent=2, sort_keys=True) + "\n")
    return "dropped authoritative alpha -> beta edge from derived-view manifest"


def _mut_derived_add_edge(root: Path) -> str:
    mp = root / "derived-view.json"
    obj = json.loads(mp.read_text(encoding="utf-8"))
    obj["nodes"][1]["out_links"] = ["gamma"]
    _write_text(mp, json.dumps(obj, indent=2, sort_keys=True) + "\n")
    return "invented nonexistent beta -> gamma edge in derived-view manifest"


def _mut_derived_source_tamper(root: Path) -> str:
    ap = root / "vault/20-knowledge/alpha.md"
    _write_text(ap, ap.read_text(encoding="utf-8") + "Silent post-index edit.\n")
    return "modified 20-knowledge/alpha.md without updating derived-view sha256"


def _mut_derived_range_shift(root: Path) -> str:
    mp = root / "derived-view.json"
    obj = json.loads(mp.read_text(encoding="utf-8"))
    obj["nodes"][0]["line_range"] = [1, 1]
    _write_text(mp, json.dumps(obj, indent=2, sort_keys=True) + "\n")
    return "shifted alpha line_range to line 1 where anchor text is absent"


def _mut_derived_wrong_used_mark(root: Path) -> str:
    mp = root / "derived-view.json"
    obj = json.loads(mp.read_text(encoding="utf-8"))
    obj["nodes"][2]["used"] = True
    _write_text(mp, json.dumps(obj, indent=2, sort_keys=True) + "\n")
    return "marked unreachable gamma.md as used=True in derived-view manifest"


def _mut_claim_ledger_raw_input(root: Path) -> str:
    lp = root / "claim-ledger.json"
    quote = "Unverified vendor claim text."
    obj = json.loads(lp.read_text(encoding="utf-8"))
    obj["claims"][0]["citations"][0] = {
        "source": "10-inbox/raw-email.md",
        "source_role": "raw_input",
        "span": quote,
        "span_sha256": vault_claim_ledger.span_sha256(quote),
    }
    _write_text(lp, json.dumps(obj, indent=2) + "\n")
    return "swapped claim citation to 10-inbox raw_input source"


def _mut_impact_transitive_stale(root: Path) -> str:
    ap = root / "vault/20-knowledge/alpha.md"
    _write_text(ap, ap.read_text(encoding="utf-8") + "Root premise changed.\n")
    return "mutated root source alpha.md to trigger transitive staleness on gamma.md"


def _mut_impact_excluded_option(root: Path) -> str:
    dp = root / "decisions.json"
    obj = json.loads(dp.read_text(encoding="utf-8"))
    obj["selections"]["child"]["choices"] = {"storage": "cloud_db"}
    _write_text(dp, json.dumps(obj, indent=2) + "\n")
    return "selected excluded option cloud_db in derived child decision context"


MUTATIONS: tuple[tuple[str, str, int, str, Callable[[Path], str]], ...] = (
    ("offline_checksum_flip", "offline", 1, "checksums_artifacts:digest_mismatch", _mut_offline_checksum_flip),
    ("offline_zip_tamper", "offline", 1, "zip_rebuild:l1_bytes_mismatch", _mut_offline_zip_tamper),
    ("offline_receipt_split_brain", "offline", 1, "receipt_diff:split_brain_commit", _mut_offline_receipt_split_brain),
    ("offline_duplicate_json_key", "offline", 2, "no_verdict:verification_invalid_json", _mut_offline_duplicate_json_key),
    ("offline_dsse_tamper", "offline", 1, "dsse_envelope:hmac_verification_failed", _mut_offline_dsse_tamper),
    ("offline_readback_mismatch", "offline_readback", 1, "readback:readback_sha256_mismatch", _mut_offline_readback_mismatch),
    ("derived_ghost_index_entry", "derived", 1, "T1_names:ghost_index_entry", _mut_derived_ghost_index),
    ("derived_uncovered_in_scope", "derived", 1, "T1_names:uncovered_in_scope_note", _mut_derived_uncovered_note),
    ("derived_drop_edge", "derived", 1, "T2_links:missing_edge", _mut_derived_drop_edge),
    ("derived_add_edge", "derived", 1, "T2_links:invented_edge", _mut_derived_add_edge),
    ("derived_source_tamper", "derived", 1, "T3_source:source_hash_mismatch", _mut_derived_source_tamper),
    ("derived_range_shift", "derived", 1, "T3_source:range_missing_anchor", _mut_derived_range_shift),
    ("derived_wrong_used_mark", "derived", 1, "T4_closure:wrong_used_mark", _mut_derived_wrong_used_mark),
    ("claim_ledger_raw_input", "claim_ledger", 1, "raw_input_citation", _mut_claim_ledger_raw_input),
    ("impact_transitive_stale", "impact_transitive", 1, "transitively_stale", _mut_impact_transitive_stale),
    ("impact_excluded_option", "impact_decisions", 1, "EXCLUDED_OPTION_SELECTED", _mut_impact_excluded_option),
)


def _suite_paths(base_dir: Path, suite: str, *, shared_repo: Path | None = None) -> dict[str, Path]:
    if suite in ("offline", "offline_readback"):
        repo_dir = shared_repo if shared_repo is not None else (base_dir / "repo")
        return {
            "repo": repo_dir,
            "local_dir": base_dir / "local",
            "readback_dir": base_dir / "readback",
            "checksums": base_dir / "local/SHA256SUMS",
            "zip": base_dir / "local/agentic-vault-0.0.1.zip",
            "verification": base_dir / "local/verification.json",
            "release_note": repo_dir / "docs/releases/v0.0.1.md",
            "envelope": base_dir / "local/release.dsse.json",
            "hmac_key": base_dir / "hmac.key",
        }
    return {
        "vault": base_dir / "vault",
        "view_manifest": base_dir / "derived-view.json",
        "claim_ledger": base_dir / "claim-ledger.json",
        "impact_inventory": base_dir / "impact-inventory.json",
        "decisions": base_dir / "decisions.json",
    }


def _run_suite(
    base_dir: Path,
    suite: str,
    *,
    control: str | None = None,
    shared_repo: Path | None = None,
) -> tuple[int, dict[str, int]]:
    if control == "always_pass":
        return 0, {}
    paths = _suite_paths(base_dir, suite, shared_repo=shared_repo)
    if suite == "offline":
        return _eval_offline(paths, include_readback=False)
    if suite == "offline_readback":
        return _eval_offline(paths, include_readback=True)
    if suite == "derived":
        return _eval_derived(paths)
    if suite == "claim_ledger":
        return _eval_claim_ledger(paths)
    if suite == "impact_transitive":
        return _eval_impact_transitive(paths)
    if suite == "impact_decisions":
        return _eval_impact_decisions(paths)
    raise ValueError(f"unknown_suite:{suite}")


def run_evaluation(*, only: set[str] | None = None, control: str | None = None) -> dict[str, Any]:
    if control is not None and control not in CONTROLS:
        raise ValueError(f"unknown_control:{control}")
    selected = [m for m in MUTATIONS if only is None or m[0] in only]
    if only is not None:
        known = {m[0] for m in MUTATIONS}
        unknown = sorted(only - known)
        if unknown:
            raise ValueError(f"unknown_mutations:{','.join(unknown)}")

    with tempfile.TemporaryDirectory(prefix="avm-") as tmp:
        work = Path(tmp)
        rel_base = work / "br"
        vault_base = work / "bv"
        _build_release_baseline(rel_base)
        _build_vault_baseline(vault_base)

        suites_needed = sorted({m[1] for m in selected})
        baselines: dict[str, dict[str, Any]] = {}
        baseline_ok = True
        for suite in suites_needed:
            src_dir = rel_base if suite in ("offline", "offline_readback") else vault_base
            rc0, counts0 = _run_suite(src_dir, suite, control=control)
            baselines[suite] = {"exit_code": rc0, "failure_counts": counts0}
            if rc0 != 0 or counts0:
                baseline_ok = False

        results: list[dict[str, Any]] = []
        detected = 0
        for idx, (name, suite, expected_exit, expected_category, mutator) in enumerate(selected):
            is_offline = suite in ("offline", "offline_readback")
            src_dir = rel_base if is_offline else vault_base
            mut_dir = work / f"m{idx:02d}"
            _copy_workspace(src_dir, mut_dir, skip_repo=is_offline)
            description = mutator(mut_dir)
            rc, counts = _run_suite(
                mut_dir,
                suite,
                control=control,
                shared_repo=(rel_base / "repo") if is_offline else None,
            )
            base_counts = baselines[suite]["failure_counts"]
            delta = counts.get(expected_category, 0) - base_counts.get(expected_category, 0)
            ok = (rc == expected_exit) and (delta > 0)
            if ok:
                detected += 1
            results.append({
                "mutation": name,
                "suite": suite,
                "description": description,
                "expected_exit": expected_exit,
                "actual_exit": rc,
                "expected_category": expected_category,
                "category_delta": delta,
                "detected": ok,
            })

    total = len(results)
    kill_rate = round(detected / total, 4) if total else None
    all_detected = baseline_ok and (detected == total) and (total > 0)
    return {
        "schema": SCHEMA,
        "authority": AUTHORITY,
        "control": control,
        "ok": all_detected if control is None else (baseline_ok and detected == 0 and total > 0),
        "baseline_ok": baseline_ok,
        "detected": detected,
        "total": total,
        "kill_rate": kill_rate,
        "baselines": baselines,
        "results": results,
    }


def _format_text(report: dict[str, Any]) -> str:
    lines = [
        f"verifier_mutation_eval: {'PASS' if report['ok'] else 'FAIL'} "
        f"({report['detected']}/{report['total']} detected, kill_rate={report['kill_rate']})",
        f"authority: {report['authority']}",
    ]
    if report["control"] is not None:
        lines.append(f"control: {report['control']} (expected 0 detections)")
    for row in report["results"]:
        tag = "DETECTED" if row["detected"] else "MISSED  "
        lines.append(
            f"  [{tag}] {row['mutation']} ({row['suite']}): "
            f"exit={row['actual_exit']} (expected {row['expected_exit']}), "
            f"cat={row['expected_category']} delta=+{row['category_delta']}"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    parser = argparse.ArgumentParser(description="Mutation-kill harness for core agentic-vault verifiers.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON report.")
    parser.add_argument("--only", default=None, help="Comma-separated subset of mutation names to run.")
    parser.add_argument("--control", choices=CONTROLS, default=None, help="Run a negative control verifier.")
    args = parser.parse_args(argv)
    only_set = {s.strip() for s in args.only.split(",") if s.strip()} if args.only else None
    try:
        report = run_evaluation(only=only_set, control=args.control)
    except (ValueError, RuntimeError) as exc:
        print(json.dumps({"schema": SCHEMA, "ok": False, "error": str(exc)}, ensure_ascii=False, sort_keys=True))
        return 2
    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(_format_text(report))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
