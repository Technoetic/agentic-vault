"""The release gate and the release files that scripts/release_receipt.py makes.

The gate decides whether the release workflow may publish: it has to accept a review only when it
passed and covers exactly the files of the released commit. Everything runs on small synthetic
repositories; nothing is published and no network is used.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import re
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

from tests._git_env import git_environment, isolate_git

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import release_receipt  # noqa: E402

VERSION = "9.8.7"
RECORD = f"docs/verification/v{VERSION}-review.json"
NOTE = f"docs/releases/v{VERSION}.md"
CHECKER = "ab" * 32
CERTIFICATE = {"schema_version": 1, "checker_sha256": CHECKER, "false_positives": 0, "result_sha256": "cd" * 32}
REPORT = {
    "schema": "agentic-vault/security-audit-report/v1",
    "verdict": "PASS",
    "claims_checked": {"forward_checked": True, "reverse_checked": True},
    "coverage": {"read_clean": ["engine.py"], "not_read": [], "out_of_scope": []},
    "findings": [],
}


class _Repository(unittest.TestCase):
    def setUp(self) -> None:
        isolate_git(self)
        folder = tempfile.TemporaryDirectory(prefix="av-release-")
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.git("init", "-q", "-b", "master")
        self.write(".gitattributes", "* -text\n")
        self.write("engine.py", "value = 1\n")
        self.write(NOTE, f"# v{VERSION}\n\nTag v{VERSION}, checker {CHECKER}, [guide](https://example.invalid/guide)\n")
        self.write("skills/agentic-vault/scripts/vault_warning_policy.py", f"print({json.dumps(json.dumps(CERTIFICATE))})\n")
        self.reviewed = self.commit("release candidate")

    def git(self, *args: str) -> str:
        return subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "gc.auto=0",
             "-c", "maintenance.auto=false", *args],
            cwd=self.repo, env=git_environment(), check=True, capture_output=True, stdin=subprocess.DEVNULL).stdout.decode("utf-8").strip()

    def write(self, name: str, text: str) -> None:
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8"))

    def commit(self, message: str) -> str:
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD")

    def record(self, **changes) -> dict:
        value = {
            "schema": "agentic-vault/release-review/v1", "version": VERSION, "reviewer": "a separate reviewer",
            "reviewer_wrote_the_change": False, "reviewed_commit": self.reviewed,
            "reviewed_tree": release_receipt.tree_without_record(self.repo, self.reviewed, VERSION), "verdict": "PASS",
            "rounds": [{"round": 1, "commit": "f" * 40, "verdict": "FAIL", "summary": "one major finding"},
                       {"round": 2, "commit": self.reviewed, "verdict": "PASS", "summary": "fixed"}],
            "not_run": ["macOS"], "report": REPORT,
        }
        value.update(changes)
        return {key: item for key, item in value.items() if item is not None}

    def add_record(self, **changes) -> str:
        self.write(RECORD, json.dumps(self.record(**changes)))
        return self.commit("record the review")

    def stopped(self, reason: str) -> None:
        with self.assertRaisesRegex(release_receipt.GateError, reason):
            release_receipt.check_review(self.repo, VERSION)


class ReviewGateTests(_Repository):
    def test_a_passed_review_of_exactly_these_files_is_accepted(self) -> None:
        self.add_record()
        answer = release_receipt.check_review(self.repo, VERSION)
        self.assertEqual((answer["verdict"], answer["rounds"], answer["round_verdicts"], answer["not_run"]),
                         ("PASS", 2, ["FAIL", "PASS"], ["macOS"]))
        self.assertEqual(answer["reviewed_tree_sha"], self.git("rev-parse", f"{self.reviewed}^{{tree}}"))
        self.assertEqual(answer["record_sha256"], hashlib.sha256((self.repo / RECORD).read_bytes()).hexdigest())
        # The merge commit of the pull request holds the same files.
        head = self.git("rev-parse", "HEAD")
        self.git("checkout", "-q", "-b", "base", f"{self.reviewed}")
        self.git("merge", "-q", "--no-ff", "-m", "merge", head)
        self.assertEqual(release_receipt.check_review(self.repo, VERSION)["verdict"], "PASS")

    def test_a_missing_record_stops_the_release(self) -> None:
        self.stopped("no review record")
        # A record that is only in the working tree is not part of the commit.
        self.write(RECORD, json.dumps(self.record()))
        self.stopped("no review record")

    def test_any_change_after_the_review_stops_the_release(self) -> None:
        for name, text in (("engine.py", "value = 2\n"), ("new.txt", "x\n"), ("docs/verification/v9.8.6-review.json", "{}\n")):
            with self.subTest(changed=name):
                self.add_record()
                self.write(name, text)
                self.commit("one more change")
                self.stopped("something changed after the review")
                self.git("reset", "-q", "--hard", self.reviewed)
        with self.subTest(changed="file mode"):
            self.add_record()
            self.git("update-index", "--chmod=+x", "engine.py")
            self.git("commit", "-q", "-m", "mode")
            self.stopped("something changed after the review")

    def test_a_second_review_of_a_commit_that_already_holds_a_record_is_accepted(self) -> None:
        self.add_record(verdict="FAIL")
        self.write("engine.py", "value = 3\n")
        self.reviewed = self.commit("fix the finding")
        self.stopped("verdict is not PASS")
        self.add_record()
        self.assertEqual(release_receipt.check_review(self.repo, VERSION)["reviewed_commit"], self.reviewed)

    def test_every_other_weak_record_is_refused_with_its_reason(self) -> None:
        good = self.record()["rounds"]
        open_major = {"severity": "major", "status": "open", "adversary_and_input": "a", "guard": "b", "trust_boundary": "c",
                      "broken_goal": "d", "observed_result": "e", "refutation_attempted": True, "refutation_summary": "f",
                      "variant_hunt_paths": ["engine.py"]}
        cases = {
            "verdict is not PASS": {"verdict": "FAIL"},
            "version is not": {"version": "9.8.6"},
            "schema is not": {"schema": "other"},
            "reviewer is missing": {"reviewer": " "},
            "reviewer_wrote_the_change is not false": {"reviewer_wrote_the_change": True},
            "reviewed_commit is not a full commit id": {"reviewed_commit": self.reviewed[:12]},
            "not_run has to list": {"not_run": None},
            "rounds has to list": {"rounds": []},
            "the last round is not a PASS": {"rounds": good[:1]},
            "round 1 needs": {"rounds": good[1:]},
            "round 2 needs": {"rounds": [good[0], {**good[1], "summary": ""}]},
            "report: ": {"report": None},
            "report: pass_with_open_blocking_or_major_finding": {"report": {**REPORT, "findings": [open_major]}},
            "the verdict of the report is not PASS": {"report": {**REPORT, "verdict": "FAIL"}},
            "names a local path": {"not_run": ["/Users/somebody/vault"]},
        }
        for reason, changes in cases.items():
            with self.subTest(reason=reason):
                self.add_record(**changes)
                self.stopped(re.escape(reason))
                self.git("reset", "-q", "--hard", self.reviewed)

    def test_the_named_commit_has_to_be_the_reviewed_one_where_the_history_is_there(self) -> None:
        for commit, reason in (("e" * 40, "reviewed_commit is not in this repository"), (None, "not the tree of reviewed_commit")):
            self.write("engine.py", "value = 7\n")
            other = commit or self.commit("another commit")
            self.git("reset", "-q", "--hard", self.reviewed)
            with self.subTest(reason=reason):
                self.add_record(reviewed_commit=other, rounds=[{"round": 1, "commit": other, "verdict": "PASS", "summary": "x"}])
                self.stopped(reason)
                self.git("reset", "-q", "--hard", self.reviewed)
        # The release jobs check out only the released commit. The tree still binds every file there.
        self.add_record()
        shallow = self.root / "shallow"
        self.git("clone", "-q", "--depth", "1", self.repo.as_uri(), str(shallow))
        self.assertEqual(release_receipt.check_review(shallow, VERSION)["reviewed_commit"], self.reviewed)

    def test_broken_json_and_repeated_keys_are_refused(self) -> None:
        text = json.dumps(self.record())
        for broken in (text[:-1], '{"verdict": "FAIL", ' + text[1:], "[" * 5000):
            with self.subTest(text=broken[:30]):
                self.write(RECORD, broken)
                self.commit("broken record")
                self.stopped("is not valid JSON")
        self.write(RECORD, "[]")
        self.commit("a list")
        self.stopped("not a JSON object")

    def test_the_command_says_pass_stop_or_no_verdict_by_its_exit_code(self) -> None:
        def command(*args: str) -> int:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                return release_receipt.main([*args, "--repo", str(self.repo)])

        self.assertEqual(command("review", "--version", VERSION), 1)
        self.assertEqual(command("review", "--version", "../x"), 2)
        self.assertEqual(command("review", "--version", VERSION, "--commit", "nothing"), 2)
        self.add_record()
        self.assertEqual(command("review", "--version", VERSION), 0)


class ReleaseFilesTests(_Repository):
    def checks(self, head: str, **changes) -> Path:
        run = {"attempt": 1, "url": "https://example.invalid/run", "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T01:00:00Z"}
        facts = {"commit": head, "checks": [
            {**run, "workflow": "tests.yml", "name": "Tests", "id": 5, "jobs": ["one", "two"], "skipped": []},
            {**run, "workflow": "antigravity-verify.yml", "name": "Antigravity", "id": 6, "jobs": ["three"], "skipped": ["by hand"]}]}
        facts.update(changes)
        path = self.root / "checks.json"
        path.write_text(json.dumps(facts), encoding="utf-8")
        return path

    def out(self) -> Path:
        return Path(tempfile.mkdtemp(prefix="out-", dir=self.root))

    def test_a_trial_builds_the_files_and_never_claims_a_review(self) -> None:
        out = self.out()
        answer = release_receipt.build(self.repo, VERSION, out)
        self.assertEqual((answer["status"], answer["review_status"], answer["offline_verdict"]), ("trial", "unchecked", "VERIFIED"))
        names = [f"agentic-vault-{VERSION}.zip", "SHA256SUMS", "verification.json"]
        self.assertEqual({path.name for path in out.iterdir()}, set(names))
        sums = (out / "SHA256SUMS").read_bytes().decode("ascii")
        self.assertEqual(sums, "".join(f"{hashlib.sha256((out / name).read_bytes()).hexdigest()}  {name}\n" for name in (names[0], names[2])))
        with zipfile.ZipFile(out / names[0]) as archive:
            self.assertEqual(archive.read(f"agentic-vault-{VERSION}/engine.py"), b"value = 1\n")
        self.assertEqual(self.git("tag"), "", "the tag that the build needs is taken away again")

    def test_a_release_needs_the_review_and_the_checks_of_this_commit(self) -> None:
        with self.assertRaisesRegex(release_receipt.GateError, "no review record"):
            release_receipt.build(self.repo, VERSION, self.out(), self.checks(self.reviewed))
        commit = self.add_record()
        for reason, checks in (("for another commit", {"commit": self.reviewed}), ("do not cover", {"checks": []})):
            with self.subTest(reason=reason), self.assertRaisesRegex(release_receipt.GateError, reason):
                release_receipt.build(self.repo, VERSION, self.out(), self.checks(commit, **checks))
        out = self.out()
        release_receipt.build(self.repo, VERSION, out, self.checks(commit))
        receipt = json.loads((out / "verification.json").read_text(encoding="utf-8"))
        self.assertEqual((receipt["status"], receipt["review_status"], receipt["commit"], receipt["published_at"]),
                         ("prepublication", "independent_reviewed", commit, None))
        self.assertEqual(receipt["independent_release_review"]["round_verdicts"], ["FAIL", "PASS"])
        self.assertEqual(receipt["ci"]["master"]["jobs_passed"], 2)
        self.assertEqual((receipt["ci"]["master_antigravity"]["jobs_total"], receipt["ci"]["master_antigravity"]["jobs_skipped"]), (2, 1))
        claims = receipt["release_claims"]
        self.assertEqual(claims["not_evidenced"], list(release_receipt.NOT_EVIDENCED))
        self.assertFalse(set(claims["passed"]) & set(claims["not_evidenced"]))
        self.assertIn("independent review status is explicitly independent_reviewed", claims["passed"])
        self.assertIn("no CI run of its own", receipt["limitations"][0])
        self.assertIn("No installation of the plugin with the Codex command line was checked.", receipt["limitations"][1])

    def test_a_note_or_certificate_that_fails_a_claim_stops_the_build(self) -> None:
        note = (self.repo / NOTE).read_text(encoding="utf-8")
        for changed in (note.replace("https://example.invalid/guide", "../guide.md"), note.replace(CHECKER, "none")):
            with self.subTest(note=changed[-60:]):
                self.write(NOTE, changed)
                self.commit("note")
                with self.assertRaisesRegex(release_receipt.GateError, "release note has zero relative links"):
                    release_receipt.build(self.repo, VERSION, self.out())
        self.assertEqual(self.git("tag"), "")

    def test_changed_files_a_foreign_tag_and_a_used_folder_are_refused(self) -> None:
        self.write("engine.py", "value = 9\n")
        with self.assertRaisesRegex(release_receipt.UsageError, "tracked files are changed"):
            release_receipt.build(self.repo, VERSION, self.out())
        self.git("tag", f"v{VERSION}")
        self.commit("later")
        with self.assertRaisesRegex(release_receipt.GateError, "exists here on another commit"):
            release_receipt.build(self.repo, VERSION, self.out())
        self.assertEqual(self.git("rev-parse", f"v{VERSION}"), self.reviewed, "an existing tag is never moved")
        used = self.out()
        (used / "x").write_text("x", encoding="utf-8")
        with self.assertRaisesRegex(release_receipt.UsageError, "empty folder"):
            release_receipt.build(self.repo, VERSION, used)


class ReleaseWorkflowTests(unittest.TestCase):
    """The parts of the workflow that keep an unreviewed version from being published."""

    def test_only_one_job_can_write_to_the_repository_and_every_command_goes_through_the_gate(self) -> None:
        workflow = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8").replace("\r\n", "\n")
        # The job that waits for the checks may restart them, and the job that publishes may not.
        waiting, rest = workflow.split("\n  publish:\n")
        publishing, attesting = rest.split("\n  attest:\n")
        self.assertEqual(re.findall(r"[\w-]+: write", waiting), ["actions: write"])
        self.assertLess(waiting.index("\n  check:\n"), waiting.index("actions: write"))
        self.assertEqual(re.findall(r"[\w-]+: write", publishing), ["contents: write"])
        self.assertEqual(set(re.findall(r"uses: (\S+)", waiting + publishing)),
                         {"actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"})
        # The one job with another action has these two permissions and no others, so it cannot write to the repository.
        granted = attesting.split("\n    permissions:\n")[1].split("\n    steps:\n")[0]
        self.assertEqual(re.findall(r"(?m)^ +([\w-]+: \w+)", granted), ["id-token: write", "attestations: write"])
        self.assertEqual(re.findall(r"uses: (\S+)", attesting), ["actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6"])
        self.assertNotIn("continue-on-error", workflow)
        script = (ROOT / ".github/release/release.cjs").read_text(encoding="utf-8")
        body = script[script.index("async function main("):]
        for command, last in (("check", "inspect("), ("build", "build(recipe"), ("publish", "await publish(")):
            with self.subTest(command=command):
                part = body[body.index(f"command === '{command}'"):]
                self.assertLess(part.index("requireGate("), part.index(last))

    def test_the_recipe_names_the_gate_the_rule_and_the_workflows(self) -> None:
        recipe = (ROOT / ".github/release/recipe.cjs").read_text(encoding="utf-8")
        for literal in ("'review', '--repo'", "keepsTags: true", "workflow: 'tests.yml'", "workflow: 'antigravity-verify.yml'",
                        "branch: 'master'"):
            with self.subTest(literal=literal):
                self.assertIn(literal, recipe)
        self.assertEqual(set(release_receipt.CHECKS), set(re.findall(r"workflow: '([\w.-]+)'", recipe)))


if __name__ == "__main__":
    unittest.main()
