#!/usr/bin/env python3
"""Check the recorded release review and build the three release files (stdlib only, no network calls).

review  The release gate. Reads docs/verification/vVERSION-review.json from a commit and
        accepts it only when it records a PASS of the very files that commit holds: the tree
        of the commit without that one record has to equal the reviewed tree. Any other change
        after the review needs a new review.
build   Makes agentic-vault-VERSION.zip with scripts/release_rebuild.py, rebuilds it to compare
        bytes and blobs, replays the warning certificate, writes verification.json and SHA256SUMS,
        and runs scripts/verify_release_offline.py on the result. Without --checks the receipt says
        "trial" and is not a release file. The release workflow passes the CI results it has read
        from GitHub with --checks, and then the review gate has to pass as well.

The record shows that a review took place and what it covered. It does not prove who wrote it:
anyone who can commit to the repository can write one.

Exit 0 when the gate passes or the files are built, 1 when a check fails, 2 for usage or Git errors.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import release_rebuild  # noqa: E402
import verify_doc_code_parity  # noqa: E402
import verify_release_claims  # noqa: E402
import verify_release_offline  # noqa: E402

RECEIPT_SCHEMA = "agentic-vault/release-verification/v1"
REVIEW_SCHEMA = "agentic-vault/release-review/v1"
CHECKS = {"tests.yml": "master", "antigravity-verify.yml": "master_antigravity"}
MAX_RECORD_BYTES = 1024 * 1024
_VERSION = re.compile(r"(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){2}\Z")
_OID = re.compile(r"[0-9a-f]{40}\Z")
# Claims of scripts/verify_release_claims.py that need evidence this build does not have. Each is listed
# in the receipt as not evidenced, never as passed. Every other claim has to pass.
NOT_EVIDENCED = (
    "default-TEMP unit suite passed with positive test count",
    "150-char Windows TEMP unit suite ran under LongPathsEnabled=0 with identical test count",
    "150-char TEMP Hypothesis stateful suite passed",
    "all offline smoke checks passed",
    "candidate, tag, and master CI runs all succeeded with 100% jobs passing",
)
LIMITATIONS = (
    "Built by the release workflow before it made the tag, so this receipt names the commit and not the tag object. "
    "A tag made by a workflow starts no CI run of its own: the CI evidence is the push run of the same commit on master.",
    "The CI jobs ran the unit suite on Linux, Windows and macOS. No separate local suite run is recorded here, and none "
    "with a 150-character Windows TEMP path and LongPathsEnabled=0; release_claims lists every claim without evidence. "
    "No installation of the plugin with the Codex command line was checked.",
    "The review record is a file in the repository. It shows what was reviewed and the verdicts, not the identity of the reviewer.",
)


class UsageError(Exception):
    """Bad input or a failing command; exit 2."""


class GateError(Exception):
    """A check did not pass; exit 1."""


def _git(repo: Path, *args: str, index: Path | None = None) -> str:
    env = release_rebuild._git_env()
    if index is not None:
        env["GIT_INDEX_FILE"] = str(index)
    done = subprocess.run(["git", *args], cwd=repo, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=600)
    if done.returncode:
        raise UsageError(f"git {args[0]} failed: {done.stderr.decode('utf-8', 'replace').strip()[:300]}")
    return done.stdout.decode("utf-8")


def _version(value: str) -> str:
    if not _VERSION.match(value):
        raise UsageError("the version has to be three numbers, such as 0.84.1")
    return value


def record_path(version: str) -> str:
    return f"docs/verification/v{_version(version)}-review.json"


def tree_without_record(repo: Path, commit: str, version: str) -> str:
    """The tree id of the commit with only the review record left out."""
    with tempfile.TemporaryDirectory(prefix="av-review-") as tmp:
        index = Path(tmp) / "index"
        _git(repo, "read-tree", commit, index=index)
        # -f: the index is a scratch one, so it need not agree with the working tree.
        _git(repo, "rm", "--cached", "-q", "-f", "--ignore-unmatch", "--", record_path(version), index=index)
        return _git(repo, "write-tree", index=index).strip()


def _known(repo: Path, commit: str) -> bool:
    done = subprocess.run(["git", "cat-file", "-e", f"{commit}^{{commit}}"], cwd=repo, env=release_rebuild._git_env(),
                          stdin=subprocess.DEVNULL, capture_output=True, timeout=600)
    return done.returncode == 0


def _text(value) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _problems(record, version: str, tree: str) -> list[str]:
    if not isinstance(record, dict):
        return ["the record is not a JSON object"]
    found: list[str] = []

    def need(ok: bool, problem: str) -> None:
        if not ok:
            found.append(problem)

    need(record.get("schema") == REVIEW_SCHEMA, f"schema is not {REVIEW_SCHEMA}")
    need(record.get("version") == version, f"version is not {version}")
    need(_text(record.get("reviewer")), "reviewer is missing")
    need(record.get("reviewer_wrote_the_change") is False, "reviewer_wrote_the_change is not false")
    need(record.get("verdict") == "PASS", "verdict is not PASS")
    commit = record.get("reviewed_commit")
    need(isinstance(commit, str) and bool(_OID.match(commit)), "reviewed_commit is not a full commit id")
    need(record.get("reviewed_tree") == tree,
         f"the reviewed tree is not the tree of this commit ({tree} without the record): something changed after the review")
    not_run = record.get("not_run")
    need(isinstance(not_run, list) and all(_text(item) for item in not_run), "not_run has to list what was not run, or be empty")
    rounds = record.get("rounds")
    if not isinstance(rounds, list) or not rounds or not all(isinstance(item, dict) for item in rounds):
        found.append("rounds has to list every review round with its verdict")
    else:
        for number, item in enumerate(rounds, 1):
            need(item.get("round") == number and item.get("verdict") in ("PASS", "FAIL")
                 and isinstance(item.get("commit"), str) and bool(_OID.match(item["commit"])) and _text(item.get("summary")),
                 f"round {number} needs its number, a full commit id, PASS or FAIL, and a summary")
        need(rounds[-1].get("verdict") == "PASS" and rounds[-1].get("commit") == commit,
             "the last round is not a PASS of reviewed_commit")
    report = verify_doc_code_parity.validate_audit_report(record.get("report"))
    if not report["ok"]:
        found.append("report: " + ", ".join(report["errors"]))
    need(report.get("verdict") == "PASS", "the verdict of the report is not PASS")
    return found


def check_review(repo: Path, version: str, commit: str = "HEAD") -> dict:
    """Return what the receipt says about the review, or raise GateError with every reason."""
    path = record_path(version)
    commit = _git(repo, "rev-parse", "--verify", f"{commit}^{{commit}}").strip()
    entry = _git(repo, "ls-tree", "-l", commit, "--", path).split()
    if not entry:
        raise GateError(f"no review record: {path} is missing")
    if entry[0] not in ("100644", "100755") or entry[1] != "blob" or int(entry[3]) > MAX_RECORD_BYTES:
        raise GateError(f"{path} is not a regular file of at most {MAX_RECORD_BYTES} bytes")
    raw = _git(repo, "cat-file", "blob", entry[2])
    try:
        record = verify_doc_code_parity._loads_strict_json(raw)
    except (ValueError, RecursionError) as error:
        raise GateError(f"{path} is not valid JSON: {error}") from error
    tree = tree_without_record(repo, commit, version)
    problems = _problems(record, version, tree)
    # The release jobs have only the released commit. The trial job of the pull request has the whole
    # history, so a wrong commit id is found there, before the merge.
    reviewed = record.get("reviewed_commit") if isinstance(record, dict) else None
    if isinstance(reviewed, str) and _OID.match(reviewed):
        if _known(repo, reviewed):
            if tree_without_record(repo, reviewed, version) != record.get("reviewed_tree"):
                problems.append("reviewed_tree is not the tree of reviewed_commit")
        elif _git(repo, "rev-parse", "--is-shallow-repository").strip() != "true":
            problems.append("reviewed_commit is not in this repository")
    if verify_release_claims._find_leaks(raw):
        problems.append("the record names a local path")
    if problems:
        raise GateError(f"{path}: " + "; ".join(problems))
    findings = record["report"]["findings"]
    remaining = {level: sum(item["severity"] == level and item["status"] == "open" for item in findings)
                 for level in ("blocking", "major", "minor")}
    return {
        "reviewer": record["reviewer"],
        "rounds": len(record["rounds"]),
        "round_verdicts": [item["verdict"] for item in record["rounds"]],
        "reviewed_commit": record["reviewed_commit"],
        "reviewed_tree_sha": tree,
        "released_tree_matches_reviewed_tree": True,
        "verdict": "PASS",
        "remaining_blocking": remaining["blocking"],
        "remaining_major": remaining["major"],
        "remaining_minor": remaining["minor"],
        "not_run": record["not_run"],
        "record": path,
        "record_sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
    }


def _tool(repo: Path, *args: str) -> dict:
    """Run a Python tool that prints JSON; the sources it reads are those of repo."""
    env = {**os.environ, "PYTHONUTF8": "1", "PYTHONDONTWRITEBYTECODE": "1"}
    done = subprocess.run([sys.executable, *args], cwd=repo, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=1200)
    try:
        answer = json.loads(done.stdout.decode("utf-8"))
    except ValueError as error:
        raise UsageError(f"{Path(args[0]).name} exited {done.returncode} without JSON") from error
    if done.returncode:
        raise GateError(f"{Path(args[0]).name} exited {done.returncode}: {json.dumps(answer, ensure_ascii=False)[:600]}")
    return answer


def _ci(path: Path, commit: str) -> dict:
    """The passed runs that release.cjs has read from GitHub for this commit, by the labels the claims use."""
    facts = json.loads(path.read_text(encoding="utf-8"))
    if facts.get("commit") != commit:
        raise GateError("the CI results are for another commit")
    found = {CHECKS.get(run["workflow"], run["workflow"]): {
        "label": CHECKS.get(run["workflow"], run["workflow"]),
        "run_id": run["id"], "run_attempt": run["attempt"], "name": run["name"], "event": "push", "head_branch": "master",
        "head_sha": commit, "status": "completed", "conclusion": "success", "created_at": run["created_at"],
        "updated_at": run["updated_at"], "html_url": run["url"], "jobs_total": len(run["jobs"]) + len(run["skipped"]),
        "jobs_passed": len(run["jobs"]), "jobs_skipped": len(run["skipped"]),
        "jobs": [{"name": name, "status": "completed", "conclusion": "success"} for name in run["jobs"]]
        + [{"name": name, "status": "completed", "conclusion": "skipped"} for name in run["skipped"]],
    } for run in facts["checks"]}
    if set(found) != set(CHECKS.values()):
        raise GateError("the CI results do not cover " + " and ".join(CHECKS))
    return found


def _builder() -> dict:
    """The workflow run that makes the files, or a plain statement that there is none."""
    run, repository = os.environ.get("GITHUB_RUN_ID", ""), os.environ.get("GITHUB_REPOSITORY", "")
    if run.isdigit() and re.fullmatch(r"[\w.-]+/[\w.-]+", repository):
        return {"method": "github-actions", "workflow": ".github/workflows/release.yml", "run_id": int(run),
                "run_attempt": int(os.environ.get("GITHUB_RUN_ATTEMPT") or 1), "html_url": f"https://github.com/{repository}/actions/runs/{run}"}
    return {"method": "local"}


def _claims(files: dict[str, Path], note: Path, tag: str, checker: str, trial: bool) -> dict:
    index = verify_release_claims.build_numbers_index(files["receipt"], note, files["sums"], tag=tag,
                                                      expected_checker_sha256=checker, require_independent_review=not trial)
    claims = verify_release_claims.evaluate_claims(index)
    names = [claim["claim"] for claim in claims]
    unknown = [name for name in NOT_EVIDENCED if name not in names]
    if unknown:
        raise GateError("verify_release_claims.py no longer has these claims: " + "; ".join(unknown))
    failed = [claim["claim"] for claim in claims if not claim["passed"] and claim["claim"] not in NOT_EVIDENCED]
    if failed:
        raise GateError("release claims failed: " + "; ".join(failed))
    return {
        "passed": [claim["claim"] for claim in claims if claim["status"] == "passed" and claim["claim"] not in NOT_EVIDENCED],
        "not_checked": [claim["claim"] for claim in claims if claim["status"] == "not_checked"],
        "not_evidenced": list(NOT_EVIDENCED),
    }


def _write_json(path: Path, value: dict) -> None:
    path.write_bytes((json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))


def build(repo: Path, version: str, out: Path, checks: Path | None = None) -> dict:
    tag = f"v{_version(version)}"
    if not out.is_dir() or any(out.iterdir()):
        raise UsageError("--out has to be an empty folder")
    if _git(repo, "status", "--porcelain", "--untracked-files=no").strip():
        raise UsageError("tracked files are changed: the files have to come from a commit")
    commit = _git(repo, "rev-parse", "HEAD").strip()
    note = repo / f"docs/releases/{tag}.md"
    if not note.is_file():
        raise UsageError(f"missing docs/releases/{tag}.md")
    trial = checks is None
    review = None if trial else check_review(repo, version, commit)
    ci = None if trial else _ci(checks, commit)

    ref = f"refs/tags/{tag}"
    tagged = _git(repo, "for-each-ref", "--format=%(objectname)", ref).strip()
    if tagged and _git(repo, "rev-parse", f"{ref}^{{commit}}").strip() != commit:
        raise GateError(f"{tag} exists here on another commit")
    if not tagged:
        # release_rebuild.py works from a tag. This one stays in this checkout and is taken away again.
        _git(repo, "update-ref", ref, commit, "")
    try:
        zip_path = out / f"agentic-vault-{version}.zip"
        rebuild = str(Path(__file__).with_name("release_rebuild.py"))
        spec = _tool(repo, rebuild, "build", "--repo", str(repo), "--tag", tag, "--out", str(zip_path))["rebuild_spec"]
        files = {"zip": zip_path, "receipt": out / "verification.json", "sums": out / "SHA256SUMS"}
        with tempfile.TemporaryDirectory(prefix="av-receipt-") as tmp:
            _write_json(Path(tmp) / "spec.json", spec)
            archive = _tool(repo, rebuild, "check", "--repo", str(repo), "--tag", tag, "--zip", str(zip_path),
                            "--spec", str(Path(tmp) / "spec.json"), "--strict-exit")
        certificate = _tool(repo, "skills/agentic-vault/scripts/vault_warning_policy.py", "--certificate")
        checker = certificate["checker_sha256"]
        parents = _git(repo, "cat-file", "commit", commit).split("\n\n", 1)[0].splitlines()
        parents = [line.split()[1] for line in parents if line.startswith("parent ")]
        receipt = {
            "schema": RECEIPT_SCHEMA, "version": version, "tag": tag, "commit": commit, "source_commit": commit,
            "candidate_commit": parents[1] if len(parents) == 2 else commit,
            "tree_sha": _git(repo, "rev-parse", f"{commit}^{{tree}}").strip(),
            "baseline_commit": parents[0] if parents else None,
            "created_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "published_at": None,
            "status": "trial" if trial else "prepublication",
            "built_by": _builder(),
            "review_status": "unchecked" if trial else "independent_reviewed",
            "independent_release_review": review,
            "zip_sha256": spec["expected_sha256"],
            "rebuild_spec": spec,
            "archive_check": {"sha256": spec["expected_sha256"], "bytes": zip_path.stat().st_size, **archive},
            "checker_sha256": checker,
            "certificate": certificate,
            "ci": ci,
        }
        # The claims read the receipt and the checksums, so they are judged once on a draft of both.
        for final in (False, True):
            if final:
                receipt["release_claims"] = _claims(files, note, tag, checker, trial)
                receipt["limitations"] = list(LIMITATIONS)
                receipt["postpublication"] = (
                    f"Verify immutable=true, gh release verify {tag}, gh release verify-asset and a fresh public download "
                    "(verify_release_offline.py --readback-dir) separately.")
            _write_json(files["receipt"], receipt)
            files["sums"].write_bytes("".join(
                f"{release_rebuild._sha256(files[name])}  {files[name].name}\n" for name in ("zip", "receipt")).encode("ascii"))
        if _claims(files, note, tag, checker, trial) != receipt["release_claims"]:
            raise GateError("the claims changed when they were written into the receipt")
        report, code = verify_release_offline.verify_offline(
            tag=tag, repo=repo, checksums_path=files["sums"], zip_path=zip_path, verification_path=files["receipt"],
            expected_checker_sha256=checker, require_lf=True)
        if code or report["verdict"] != "VERIFIED":
            raise GateError("verify_release_offline.py: " + json.dumps(report["conditions"], ensure_ascii=False))
    finally:
        if not tagged:
            _git(repo, "update-ref", "-d", ref, commit)
    return {"tag": tag, "commit": commit, "status": receipt["status"], "zip_sha256": receipt["zip_sha256"],
            "review_status": receipt["review_status"], "offline_verdict": report["verdict"], "release_claims": receipt["release_claims"]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check the recorded release review and build the release files.")
    commands = parser.add_subparsers(dest="command", required=True)
    for name, text in (("review", "check the review record of a version"), ("build", "build the ZIP, verification.json and SHA256SUMS")):
        command = commands.add_parser(name, help=text)
        command.add_argument("--version", required=True)
        command.add_argument("--repo", default=str(release_rebuild.REPO_ROOT))
        if name == "review":
            command.add_argument("--commit", default="HEAD")
        else:
            command.add_argument("--out", required=True)
            command.add_argument("--checks", help="CI results of this commit, as release.cjs writes them; without it the files are a trial")
    args = parser.parse_args(argv)
    try:
        repo = Path(args.repo).resolve()
        if args.command == "review":
            answer = check_review(repo, args.version, args.commit)
        else:
            answer = build(repo, args.version, Path(args.out).resolve(), Path(args.checks) if args.checks else None)
        print(json.dumps(answer, ensure_ascii=False, indent=2))
        return 0
    except GateError as error:
        print(f"release stopped: {error}", file=sys.stderr)
        return 1
    except (UsageError, release_rebuild.UsageError, verify_release_offline.NoVerdictError, OSError, KeyError, TypeError, ValueError,
            subprocess.SubprocessError) as error:
        print(f"no verdict: {type(error).__name__}: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
