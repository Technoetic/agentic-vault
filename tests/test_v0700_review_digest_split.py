"""Regression tests for the v0.70.0 split of the review-plan change digest.

``--since-days`` selects files by filesystem mtime, so a checkout or a sync tool that
resets mtime lists claims whose bytes did not change. The split keeps every v0.69.0
key and value of ``change_digest`` and adds, for the claims already listed in
``recently_affected_claims``:

* ``changed_since_capture``: a file of the claim (owning note or source) has the
  direct status ``changed``;
* ``mtime_only_since_capture``: the plan status is ``current`` and the claim is
  listed only because the mtime of one of its files is inside the window.

A listed claim in neither list requires review without a ``changed`` file of its
own: a file is missing or blocked, or the requirement is inherited.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = REPO_ROOT / "skills" / "agentic-vault" / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import vault_evidence
import vault_impact
import vault_review_plan


CONFIG_BYTES = json.dumps(
    {"required_keys": ["title"], "enums": {}, "deny_zones": ["90-assets"]}
).encode("ascii")
REFERENCE = "2026-12-07T12:00:00Z"
WINDOW_DAYS = 7
# One day before REFERENCE, and eleven months before it: inside and outside the window.
INSIDE = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc).timestamp()
OUTSIDE = datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc).timestamp()

V0690_PLAN_KEYS = frozenset({
    "type", "authority", "schema_version", "status", "config_sha256", "inventory_sha256",
    "graph_sha256", "claims", "review_order", "affected_notes", "actions",
})
V0690_DIGEST_KEYS = frozenset({
    "schema", "window_days", "window_start_utc", "window_end_utc",
    "recently_modified_paths", "total_recently_modified", "recently_affected_claims",
})
NEW_DIGEST_KEYS = frozenset({
    "changed_since_capture", "total_changed_since_capture",
    "mtime_only_since_capture", "total_mtime_only_since_capture",
})
# SHA-256 of the canonical JSON that the published v0.69.0 tag prints for the vault of
# DigestSplitTests: without --since-days, and with since_days=7 at REFERENCE. Record them
# again only when a release changes that output on purpose.
V0690_DEFAULT_OUTPUT_SHA256 = "658fec2a484f8a84b197bc76677a15b7f7442d7fc6cfe6ba7c16d60a9884e5ae"
V0690_SINCE_DAYS_OUTPUT_SHA256 = "541dcad20178a0326e0bb9efbff67346ed184546d42e8f4d6bdb5c12863b5c9d"


def _put(path: Path, data: bytes, mtime: float) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    os.utime(path, (mtime, mtime))
    return path


def _touch(path: Path, mtime: float) -> None:
    """Move the mtime only; the bytes stay as they are."""
    os.utime(path, (mtime, mtime))


def _own_statuses(claim: dict) -> list[str]:
    direct = claim["direct"]
    return [direct["note_status"], *(source["status"] for source in direct["sources"])]


def _digest_without_new_keys(result: dict) -> dict:
    trimmed = json.loads(json.dumps(result))
    for key in NEW_DIGEST_KEYS:
        del trimmed["change_digest"][key]
    return trimmed


def _sha256_of_output(result: dict) -> str:
    return hashlib.sha256(vault_evidence.encode(result)).hexdigest()


class DigestSplitTests(unittest.TestCase):
    """One vault with every kind of listed claim."""

    CLAIMS = (
        "bytes-changed", "changed-and-missing", "changed-before-window", "inherits-quiet",
        "inherits-touched", "mtime-touched", "note-changed", "note-touched", "quiet", "reverted",
        "source-blocked", "source-missing", "written-before-capture",
    )

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="av-v0700-rd-")
        self.addCleanup(self.tmp.cleanup)
        self.vault = Path(self.tmp.name).resolve()
        _put(self.vault / "00-meta/vault-config.json", CONFIG_BYTES, OUTSIDE)
        for claim_id in self.CLAIMS:
            _put(self.note(claim_id), f"note of {claim_id}".encode("ascii"), OUTSIDE)
            _put(self.source(claim_id), f"source of {claim_id}".encode("ascii"), OUTSIDE)
        # Last written inside the window, before the capture, and not touched afterwards.
        _touch(self.source("written-before-capture"), INSIDE)
        self.inv = vault_impact.capture_inventory(self.vault, {
            "schema_version": 1,
            "claims": [
                {"claim_id": claim_id, "note": f"notes/{claim_id}.md",
                 "sources": [f"notes/{claim_id}-src.md"]}
                for claim_id in self.CLAIMS
            ],
        })
        self.assertEqual(self.inv["type"], "knowledge_dependency_inventory")
        self.graph = {
            "schema_version": 1,
            "dependencies": [
                {"claim_id": claim_id,
                 "depends_on": ["bytes-changed"] if claim_id.startswith("inherits-") else []}
                for claim_id in self.CLAIMS
            ],
        }
        # After the capture: real changes, mtime-only moves, and files that cannot be compared.
        _put(self.source("bytes-changed"), b"rewritten source", INSIDE)
        _touch(self.source("mtime-touched"), INSIDE)
        _touch(self.note("note-touched"), INSIDE)
        _put(self.note("note-changed"), b"rewritten note", INSIDE)
        _put(self.source("changed-before-window"), b"rewritten long ago", OUTSIDE)
        _put(self.source("reverted"), b"interim bytes", INSIDE - 3600)
        _put(self.source("reverted"), b"source of reverted", INSIDE)
        self.source("source-missing").unlink()
        _put(self.source("source-blocked"), b"\xff", INSIDE)
        _put(self.note("changed-and-missing"), b"rewritten note", INSIDE)
        self.source("changed-and-missing").unlink()
        _touch(self.source("inherits-touched"), INSIDE)

    def note(self, claim_id: str) -> Path:
        return self.vault / "notes" / f"{claim_id}.md"

    def source(self, claim_id: str) -> Path:
        return self.vault / "notes" / f"{claim_id}-src.md"

    def plan(self, **options) -> dict:
        return vault_review_plan.plan_review(self.vault, self.inv, self.graph, **options)

    def windowed_status(self) -> str:
        return self.plan(since_days=WINDOW_DAYS, reference_time=REFERENCE)["status"]

    def windowed(self) -> dict:
        result = self.plan(since_days=WINDOW_DAYS, reference_time=REFERENCE)
        self.assertEqual(result["status"], "review_required")
        return result

    def test_split_separates_changed_files_from_mtime_only_moves(self) -> None:
        result = self.windowed()
        digest_block = result["change_digest"]
        claims = {claim["claim_id"]: claim for claim in result["claims"]}

        self.assertEqual(
            digest_block["changed_since_capture"],
            ["bytes-changed", "changed-and-missing", "changed-before-window", "note-changed"],
        )
        self.assertEqual(digest_block["total_changed_since_capture"], 4)
        self.assertEqual(
            digest_block["mtime_only_since_capture"],
            ["mtime-touched", "note-touched", "reverted", "written-before-capture"],
        )
        self.assertEqual(digest_block["total_mtime_only_since_capture"], 4)

        # The lists repeat what the direct check compared; nothing is guessed from the window.
        self.assertEqual(claims["bytes-changed"]["direct"]["sources"][0]["status"], "changed")
        self.assertEqual(claims["note-changed"]["direct"]["note_status"], "changed")
        self.assertEqual(_own_statuses(claims["changed-and-missing"]), ["changed", "missing"])
        # Same bytes as at inventory capture, not "unchanged within the window": the file of
        # `reverted` changed and changed back, and that of `written-before-capture` was last
        # written before the capture. The inventory holds no capture time and no mtime that
        # could tell these apart from `mtime-touched`.
        bindings = {claim["claim_id"]: claim for claim in self.inv["claims"]}
        for claim_id in digest_block["mtime_only_since_capture"]:
            self.assertEqual(claims[claim_id]["status"], "current")
            self.assertEqual(_own_statuses(claims[claim_id]), ["current", "current"])
            for path, binding in ((self.note(claim_id), bindings[claim_id]["note"]),
                                  (self.source(claim_id), bindings[claim_id]["sources"][0])):
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), binding["sha256"])
                self.assertEqual(set(binding), {"path", "sha256", "size"})
        self.assertEqual(
            set(self.inv), {"type", "schema_version", "config_sha256", "claims", "inventory_sha256"},
        )
        # A changed file is listed whatever its mtime is: the window does not select it.
        self.assertNotIn("notes/changed-before-window-src.md", digest_block["recently_modified_paths"])
        self.assertIn("changed-before-window", digest_block["changed_since_capture"])

    def test_existing_keys_keep_their_values_and_default_output_has_no_new_key(self) -> None:
        base = self.plan()
        self.assertEqual(set(base), V0690_PLAN_KEYS)
        self.assertNotIn("change_digest", base)
        self.assertNotIn("since_capture", vault_evidence.encode(base).decode("ascii"))

        result = self.windowed()
        self.assertEqual({key: value for key, value in result.items() if key != "change_digest"}, base)
        digest_block = result["change_digest"]
        self.assertEqual(set(digest_block), V0690_DIGEST_KEYS | NEW_DIGEST_KEYS)
        self.assertEqual(
            {key: digest_block[key] for key in V0690_DIGEST_KEYS},
            {
                "schema": "agentic-vault/review-change-digest/v1",
                "window_days": 7,
                "window_start_utc": "2026-11-30T12:00:00+00:00",
                "window_end_utc": "2026-12-07T12:00:00+00:00",
                "recently_modified_paths": [
                    "notes/bytes-changed-src.md", "notes/changed-and-missing.md",
                    "notes/inherits-touched-src.md", "notes/mtime-touched-src.md",
                    "notes/note-changed.md", "notes/note-touched.md", "notes/reverted-src.md",
                    "notes/written-before-capture-src.md",
                ],
                "total_recently_modified": 8,
                "recently_affected_claims": [
                    "bytes-changed", "changed-and-missing", "changed-before-window",
                    "inherits-quiet", "inherits-touched", "mtime-touched", "note-changed",
                    "note-touched", "reverted", "source-blocked", "source-missing",
                    "written-before-capture",
                ],
            },
        )

    def test_output_matches_the_published_v0690_bytes_apart_from_the_new_keys(self) -> None:
        base = self.plan()
        self.assertEqual(_sha256_of_output(base), V0690_DEFAULT_OUTPUT_SHA256)

        result = self.windowed()
        self.assertEqual(set(result["change_digest"]) - V0690_DIGEST_KEYS, NEW_DIGEST_KEYS)
        self.assertEqual(
            _sha256_of_output(_digest_without_new_keys(result)), V0690_SINCE_DAYS_OUTPUT_SHA256,
        )

        # The command prints the same bytes: without --since-days nothing differs from v0.69.0.
        (self.vault / "inv.json").write_bytes(vault_evidence.encode(self.inv))
        (self.vault / "graph.json").write_bytes(vault_evidence.encode(self.graph))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = vault_review_plan.main([
                "--vault", str(self.vault), "--inventory", "inv.json", "--graph", "graph.json",
            ])
        self.assertEqual(code, 1)
        self.assertEqual(out.getvalue(), vault_evidence.encode(base).decode("ascii") + "\n")

    def test_relation_between_the_two_lists_and_recently_affected_claims(self) -> None:
        result = self.windowed()
        digest_block = result["change_digest"]
        claims = {claim["claim_id"]: claim for claim in result["claims"]}
        listed = digest_block["recently_affected_claims"]
        changed = digest_block["changed_since_capture"]
        mtime_only = digest_block["mtime_only_since_capture"]

        self.assertEqual(changed, sorted(changed))
        self.assertEqual(mtime_only, sorted(mtime_only))
        self.assertFalse(set(changed) & set(mtime_only))
        self.assertLessEqual(set(changed) | set(mtime_only), set(listed))
        # Without the mtime-only claims the list is exactly the claims that require review.
        self.assertEqual(set(listed) - set(mtime_only), set(result["review_order"]))
        self.assertLessEqual(set(changed), set(result["review_order"]))

        # In neither list: review is required, but no file of the claim itself is `changed`.
        neither = sorted(set(listed) - set(changed) - set(mtime_only))
        self.assertEqual(neither, ["inherits-quiet", "inherits-touched", "source-blocked", "source-missing"])
        for claim_id in neither:
            claim = claims[claim_id]
            self.assertEqual(claim["status"], "review_required")
            self.assertNotIn("changed", _own_statuses(claim))
            not_compared = bool({"missing", "blocked"} & set(_own_statuses(claim)))
            inherited = claim["inherited_status"] == "review_required"
            self.assertTrue(not_compared or inherited, claim_id)
        # No bytes were compared for a missing or blocked file.
        self.assertEqual(_own_statuses(claims["source-missing"]), ["current", "missing"])
        self.assertEqual(_own_statuses(claims["source-blocked"]), ["current", "blocked"])
        self.assertNotIn("notes/source-blocked-src.md", digest_block["recently_modified_paths"])
        # An inherited requirement is never reported as mtime-only, even when the claim's own
        # mtime is inside the window and its own bytes equal the capture.
        self.assertIn("notes/inherits-touched-src.md", digest_block["recently_modified_paths"])
        self.assertEqual(_own_statuses(claims["inherits-touched"]), ["current", "current"])
        self.assertEqual(claims["inherits-touched"]["inherited_status"], "review_required")
        # A claim that is not listed is in neither list.
        self.assertNotIn("quiet", listed)
        self.assertNotIn("quiet", changed + mtime_only)

    def test_new_keys_count_toward_the_existing_output_limit(self) -> None:
        result = self.windowed()
        new_size = len(vault_evidence.encode(result))
        old_size = len(vault_evidence.encode(_digest_without_new_keys(result)))
        self.assertGreater(new_size, old_size)
        self.assertLess(len(vault_evidence.encode(self.inv)), old_size)
        # The limit that the v0.69.0 output of this vault just fits: no partial digest is returned.
        with mock.patch.object(vault_review_plan, "MAX_JSON_BYTES", old_size + 2):
            self.assertEqual(self.plan()["status"], "review_required")
            self.assertEqual(self.windowed_status(), "unavailable")
        with mock.patch.object(vault_review_plan, "MAX_JSON_BYTES", new_size + 2):
            self.assertEqual(self.windowed_status(), "review_required")


STATES = ("untouched", "mtime", "changed", "missing", "blocked")
DIRECT_REVIEW = frozenset({"changed", "missing", "blocked"})


class DigestSplitRelationMatrixTests(unittest.TestCase):
    """A parent claim and a child claim in every pair of states, in one plan."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="av-v0700-rd-")
        self.addCleanup(self.tmp.cleanup)
        self.vault = Path(self.tmp.name).resolve()
        _put(self.vault / "00-meta/vault-config.json", CONFIG_BYTES, OUTSIDE)
        _put(self.vault / "notes/shared-owner.md", b"owning note", OUTSIDE)
        self.pairs = [(parent, child) for parent in STATES for child in STATES]
        declarations, dependencies = [], []
        for parent_state, child_state in self.pairs:
            parent, child = self.ids(parent_state, child_state)
            for claim_id, parents in ((parent, []), (child, [parent])):
                _put(self.vault / "notes" / f"{claim_id}.md", claim_id.encode("ascii"), OUTSIDE)
                declarations.append({"claim_id": claim_id, "note": "notes/shared-owner.md",
                                     "sources": [f"notes/{claim_id}.md"]})
                dependencies.append({"claim_id": claim_id, "depends_on": parents})
        self.inv = vault_impact.capture_inventory(self.vault, {"schema_version": 1, "claims": declarations})
        self.assertEqual(self.inv["type"], "knowledge_dependency_inventory")
        self.graph = {"schema_version": 1, "dependencies": dependencies}
        for parent_state, child_state in self.pairs:
            parent, child = self.ids(parent_state, child_state)
            self.apply(parent, parent_state)
            self.apply(child, child_state)

    @staticmethod
    def ids(parent_state: str, child_state: str) -> tuple[str, str]:
        return f"parent-{parent_state}-{child_state}", f"child-{parent_state}-{child_state}"

    def apply(self, claim_id: str, state: str) -> None:
        path = self.vault / "notes" / f"{claim_id}.md"
        if state == "mtime":
            _touch(path, INSIDE)
        elif state == "changed":
            _put(path, b"rewritten", INSIDE)
        elif state == "missing":
            path.unlink()
        elif state == "blocked":
            _put(path, b"\xff", INSIDE)

    def test_every_state_pair_lands_in_the_documented_list(self) -> None:
        listed, changed, mtime_only, review, recent_paths = set(), set(), set(), set(), set()
        for parent_state, child_state in self.pairs:
            parent, child = self.ids(parent_state, child_state)
            parent_review = parent_state in DIRECT_REVIEW
            child_review = parent_review or child_state in DIRECT_REVIEW
            for claim_id, state, requires_review in (
                (parent, parent_state, parent_review), (child, child_state, child_review),
            ):
                if state in ("mtime", "changed"):
                    recent_paths.add(f"notes/{claim_id}.md")
                if requires_review:
                    review.add(claim_id)
                if requires_review or state == "mtime":
                    listed.add(claim_id)
                if state == "changed":
                    changed.add(claim_id)
                if state == "mtime" and not requires_review:
                    mtime_only.add(claim_id)
        neither = listed - changed - mtime_only
        # The expectation itself covers every group, so no list is compared against nothing.
        self.assertEqual(
            (len(listed), len(changed), len(mtime_only), len(neither), 2 * len(self.pairs) - len(listed)),
            (43, 10, 7, 26, 7),
        )

        result = vault_review_plan.plan_review(
            self.vault, self.inv, self.graph, since_days=WINDOW_DAYS, reference_time=REFERENCE,
        )
        self.assertEqual(result["status"], "review_required")
        digest_block = result["change_digest"]
        self.assertEqual(digest_block["recently_modified_paths"], sorted(recent_paths))
        self.assertEqual(digest_block["total_recently_modified"], len(recent_paths))
        self.assertEqual(digest_block["recently_affected_claims"], sorted(listed))
        self.assertEqual(digest_block["changed_since_capture"], sorted(changed))
        self.assertEqual(digest_block["total_changed_since_capture"], len(changed))
        self.assertEqual(digest_block["mtime_only_since_capture"], sorted(mtime_only))
        self.assertEqual(digest_block["total_mtime_only_since_capture"], len(mtime_only))
        self.assertEqual(set(result["review_order"]), review)
        self.assertEqual(set(digest_block["recently_affected_claims"])
                         - set(digest_block["mtime_only_since_capture"]), set(result["review_order"]))

        claims = {claim["claim_id"]: claim for claim in result["claims"]}
        for claim_id in digest_block["changed_since_capture"]:
            self.assertIn("changed", _own_statuses(claims[claim_id]))
        for claim_id in digest_block["mtime_only_since_capture"]:
            self.assertEqual(claims[claim_id]["status"], "current")
            self.assertEqual(set(_own_statuses(claims[claim_id])), {"current"})
        for claim_id in neither:
            self.assertEqual(claims[claim_id]["status"], "review_required")
            self.assertNotIn("changed", _own_statuses(claims[claim_id]))
            self.assertTrue(
                {"missing", "blocked"} & set(_own_statuses(claims[claim_id]))
                or claims[claim_id]["inherited_status"] == "review_required", claim_id,
            )


_AUDITED_PLAN = """
import json, os, sys
from pathlib import Path
scripts, vault, reference, denied_name = sys.argv[1:5]
sys.path.insert(0, scripts)
import vault_review_plan
opened = []
def hook(event, args):
    if event == "open" and args and isinstance(args[0], (str, bytes, os.PathLike)):
        opened.append(os.path.basename(os.fsdecode(args[0])).casefold())
sys.addaudithook(hook)
root = Path(vault)
inventory = json.loads((root / "inv.json").read_text(encoding="utf-8"))
graph = json.loads((root / "graph.json").read_text(encoding="utf-8"))
result = vault_review_plan.plan_review(root, inventory, graph, since_days=7, reference_time=reference)
during_plan = list(opened)
del opened[:]
with open(root / "90-assets" / denied_name, "rb") as stream:
    stream.read(1)
print(json.dumps({"result": result, "opened_during_plan": during_plan, "opened_by_control": list(opened)}))
"""


class DigestSplitDeniedSourceTests(unittest.TestCase):
    """A source in a deny zone stays unopened and its claim is in neither list."""

    DENIED_NAME = "denied-source.md"
    DENIED_BYTES = b"DENIED-BYTES-SENTINEL"

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="av-v0700-rd-")
        self.addCleanup(self.tmp.cleanup)
        self.vault = Path(self.tmp.name).resolve()
        _put(self.vault / "00-meta/vault-config.json", CONFIG_BYTES, OUTSIDE)
        for name in ("denied-owner", "open-owner", "open-source", "placeholder"):
            _put(self.vault / "notes" / f"{name}.md", name.encode("ascii"), OUTSIDE)
        # Inside the window and equal to its binding: if the planner read it, the claim
        # would be current and would be reported as mtime-only.
        _put(self.vault / "90-assets" / self.DENIED_NAME, self.DENIED_BYTES, INSIDE)
        captured = vault_impact.capture_inventory(self.vault, {
            "schema_version": 1,
            "claims": [
                {"claim_id": "denied-source", "note": "notes/denied-owner.md",
                 "sources": ["notes/placeholder.md"]},
                {"claim_id": "open-touched", "note": "notes/open-owner.md",
                 "sources": ["notes/open-source.md"]},
            ],
        })
        self.assertEqual(captured["type"], "knowledge_dependency_inventory")
        # A capture cannot bind a denied path, so the binding is written by hand.
        inventory = {key: value for key, value in captured.items() if key != "inventory_sha256"}
        rebound = [claim for claim in inventory["claims"] if claim["claim_id"] == "denied-source"]
        self.assertEqual(len(rebound), 1)
        rebound[0]["sources"] = [{
            "path": f"90-assets/{self.DENIED_NAME}",
            "sha256": hashlib.sha256(self.DENIED_BYTES).hexdigest(),
            "size": len(self.DENIED_BYTES),
        }]
        inventory["inventory_sha256"] = vault_evidence.digest(vault_evidence.encode(inventory))
        graph = {"schema_version": 1, "dependencies": [
            {"claim_id": "denied-source", "depends_on": []},
            {"claim_id": "open-touched", "depends_on": []},
        ]}
        (self.vault / "inv.json").write_bytes(vault_evidence.encode(inventory))
        (self.vault / "graph.json").write_bytes(vault_evidence.encode(graph))
        _touch(self.vault / "notes/open-source.md", INSIDE)

    def test_denied_bytes_are_never_opened_and_the_claim_is_in_neither_list(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", "-c", _AUDITED_PLAN, str(SCRIPTS), str(self.vault),
             REFERENCE, self.DENIED_NAME],
            capture_output=True, text=True, encoding="utf-8", check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn(self.DENIED_BYTES.decode("ascii"), proc.stdout)
        payload = json.loads(proc.stdout)

        # The recorder sees the denied file when the control opens it, and it saw the
        # allowed source during the plan, so an empty record would not pass.
        self.assertIn(self.DENIED_NAME, payload["opened_by_control"])
        self.assertGreater(len(payload["opened_during_plan"]), 0)
        self.assertIn("open-source.md", payload["opened_during_plan"])
        self.assertNotIn(self.DENIED_NAME, payload["opened_during_plan"])

        result = payload["result"]
        self.assertEqual(result["status"], "review_required")
        claims = {claim["claim_id"]: claim for claim in result["claims"]}
        self.assertEqual(
            claims["denied-source"]["direct"]["sources"],
            [{"path": f"90-assets/{self.DENIED_NAME}", "status": "blocked"}],
        )
        digest_block = result["change_digest"]
        self.assertEqual(digest_block["recently_modified_paths"], ["notes/open-source.md"])
        self.assertEqual(digest_block["recently_affected_claims"], ["denied-source", "open-touched"])
        self.assertEqual(digest_block["changed_since_capture"], [])
        self.assertEqual(digest_block["total_changed_since_capture"], 0)
        self.assertEqual(digest_block["mtime_only_since_capture"], ["open-touched"])
        self.assertEqual(digest_block["total_mtime_only_since_capture"], 1)


class DigestSplitCommandLineTests(unittest.TestCase):
    """The command reads the clock itself, so the mtimes are set relative to now."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="av-v0700-rd-")
        self.addCleanup(self.tmp.cleanup)
        self.vault = Path(self.tmp.name).resolve()
        now = time.time()
        long_ago, an_hour_ago = now - 400 * 86400, now - 3600
        _put(self.vault / "00-meta/vault-config.json", CONFIG_BYTES, long_ago)
        claims = ("cli-changed", "cli-quiet", "cli-touched")
        for claim_id in claims:
            _put(self.vault / "notes" / f"{claim_id}.md", b"note", long_ago)
            _put(self.vault / "notes" / f"{claim_id}-src.md", b"source", long_ago)
        inventory = vault_impact.capture_inventory(self.vault, {
            "schema_version": 1,
            "claims": [{"claim_id": claim_id, "note": f"notes/{claim_id}.md",
                        "sources": [f"notes/{claim_id}-src.md"]} for claim_id in claims],
        })
        self.assertEqual(inventory["type"], "knowledge_dependency_inventory")
        graph = {"schema_version": 1,
                 "dependencies": [{"claim_id": claim_id, "depends_on": []} for claim_id in claims]}
        (self.vault / "inv.json").write_bytes(vault_evidence.encode(inventory))
        (self.vault / "graph.json").write_bytes(vault_evidence.encode(graph))
        _put(self.vault / "notes/cli-changed-src.md", b"rewritten source", an_hour_ago)
        _touch(self.vault / "notes/cli-touched-src.md", an_hour_ago)

    def run_command(self, *extra: str) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = vault_review_plan.main([
                "--vault", str(self.vault), "--inventory", "inv.json", "--graph", "graph.json", *extra,
            ])
        return code, out.getvalue()

    def test_new_keys_appear_only_with_since_days(self) -> None:
        code, text = self.run_command()
        self.assertEqual(code, 1)
        self.assertNotIn("since_capture", text)
        default = json.loads(text)
        self.assertEqual(set(default), V0690_PLAN_KEYS)

        code, text = self.run_command("--since-days", "7")
        self.assertEqual(code, 1)
        windowed = json.loads(text)
        self.assertEqual({key: value for key, value in windowed.items() if key != "change_digest"}, default)
        digest_block = windowed["change_digest"]
        self.assertEqual(set(digest_block), V0690_DIGEST_KEYS | NEW_DIGEST_KEYS)
        self.assertEqual(digest_block["recently_modified_paths"],
                         ["notes/cli-changed-src.md", "notes/cli-touched-src.md"])
        self.assertEqual(digest_block["recently_affected_claims"], ["cli-changed", "cli-touched"])
        self.assertEqual(digest_block["changed_since_capture"], ["cli-changed"])
        self.assertEqual(digest_block["total_changed_since_capture"], 1)
        self.assertEqual(digest_block["mtime_only_since_capture"], ["cli-touched"])
        self.assertEqual(digest_block["total_mtime_only_since_capture"], 1)


if __name__ == "__main__":
    unittest.main()
