#!/usr/bin/env python3
"""Zero-network single-source offline release verifier with strict 3-way exit contract.

Reuses the exact internal verification functions from ``scripts/release_rebuild.py``,
``scripts/verify_release_claims.py``, and ``skills/agentic-vault/scripts/vault_transparency.py``
so offline verification evaluates the same rules as the release pipeline with zero
network calls and zero external dependencies.

Strict 3-way exit status:
  0  VERIFIED      at least one check executed and every checked condition passed
  1  NOT_VERIFIED  one or more checked conditions failed (mismatch, tamper, failed claim)
  2  NO_VERDICT    usage error, missing/unreadable/symlink/malformed input, zero checks
                   executed, or any unexpected internal exception (never masks a crash as 1)
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import stat
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
ENGINE_SCRIPTS_DIR = REPO_ROOT / "skills" / "agentic-vault" / "scripts"
for _path in (SCRIPTS_DIR, ENGINE_SCRIPTS_DIR):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import release_rebuild  # noqa: E402
import vault_transparency  # noqa: E402
import verify_release_claims  # noqa: E402

SCHEMA = "agentic-vault/offline-release-verify/v1"
EXIT_VERIFIED = 0
EXIT_NOT_VERIFIED = 1
EXIT_NO_VERDICT = 2

MAX_CHECKSUMS_BYTES = 1024 * 1024
MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_NOTE_BYTES = 4 * 1024 * 1024
_SHA256_RE = re.compile(r"[0-9a-fA-F]{64}\Z")
_REPARSE_FLAG = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


class NoVerdictError(Exception):
    """Input, option, or operational failure that prevents a verdict (exit 2)."""


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise NoVerdictError("invalid_options")


def _read_regular_bytes(path: Path, max_bytes: int, label: str) -> bytes:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise NoVerdictError(f"{label}_unreadable") from exc
    if stat.S_ISLNK(st.st_mode) or (getattr(st, "st_file_attributes", 0) & _REPARSE_FLAG):
        raise NoVerdictError(f"{label}_symlink_refused")
    if not stat.S_ISREG(st.st_mode):
        raise NoVerdictError(f"{label}_not_regular_file")
    if st.st_size > max_bytes:
        raise NoVerdictError(f"{label}_too_large")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = -1
    try:
        fd = os.open(os.fspath(path), flags)
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise NoVerdictError(f"{label}_not_regular_file")
        if os.name != "nt" and (fst.st_ino != st.st_ino or fst.st_dev != st.st_dev):
            raise NoVerdictError(f"{label}_changed_during_read")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise NoVerdictError(f"{label}_too_large")
            chunks.append(chunk)
        return b"".join(chunks)
    except NoVerdictError:
        raise
    except OSError as exc:
        raise NoVerdictError(f"{label}_unreadable") from exc
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def _parse_checksums_strict(raw: bytes) -> tuple[dict[str, str], list[str], bool]:
    """Parse SHA256SUMS strictly: detect CRLF, duplicate names, malformed lines."""
    has_crlf = b"\r\n" in raw or b"\r" in raw
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise NoVerdictError("checksums_non_utf8") from exc
    entries: dict[str, str] = {}
    problems: list[str] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split(None, 1)
        if len(parts) != 2 or not _SHA256_RE.fullmatch(parts[0]):
            problems.append(f"malformed_line:{lineno}")
            continue
        digest = parts[0].lower()
        name = parts[1].strip().lstrip("*")
        if not name or "/" in name or "\\" in name or ".." in name:
            problems.append(f"unsafe_entry_name:{lineno}")
            continue
        if name in entries:
            problems.append(f"duplicate_entry:{name}")
            continue
        entries[name] = digest
    if not entries and not problems:
        problems.append("empty_checksums")
    return entries, problems, has_crlf


def _sha256_regular_streaming(path: Path, max_bytes: int, label: str) -> str:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise NoVerdictError(f"{label}_unreadable") from exc
    if stat.S_ISLNK(st.st_mode) or (getattr(st, "st_file_attributes", 0) & _REPARSE_FLAG):
        raise NoVerdictError(f"{label}_symlink_refused")
    if not stat.S_ISREG(st.st_mode):
        raise NoVerdictError(f"{label}_not_regular_file")
    if st.st_size > max_bytes:
        raise NoVerdictError(f"{label}_too_large")
    digest = hashlib.sha256()
    total = 0
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = -1
    try:
        fd = os.open(os.fspath(path), flags)
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise NoVerdictError(f"{label}_not_regular_file")
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise NoVerdictError(f"{label}_too_large")
            digest.update(chunk)
    except NoVerdictError:
        raise
    except OSError as exc:
        raise NoVerdictError(f"{label}_unreadable") from exc
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
    return digest.hexdigest()


def _strict_json_object(raw: bytes, label: str) -> dict:
    try:
        text = raw.decode("utf-8")
        parsed = verify_release_claims._strict_json_loads(text)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise NoVerdictError(f"{label}_invalid_json") from exc
    if not isinstance(parsed, dict):
        raise NoVerdictError(f"{label}_not_json_object")
    return parsed


def _check_rebuild(
    *,
    repo: Path,
    tag: str,
    zip_path: Path,
    spec_path: Path | None,
    tz_override: str | None,
) -> dict:
    spec = release_rebuild._load_spec(spec_path) if spec_path else None
    if spec and tag != spec["tag"]:
        raise NoVerdictError("tag_mismatch_with_spec")
    version = release_rebuild._validate_tag(tag)
    tz = release_rebuild._validate_tz(tz_override or (spec["tz"] if spec else release_rebuild.DEFAULT_TZ))
    prefix = spec["prefix"] if spec else f"{release_rebuild.PROJECT}-{version}/"
    commit = release_rebuild._resolve_tag(repo, tag)
    git_version = release_rebuild._git_version(repo)
    given_sha256 = _sha256_regular_streaming(zip_path, release_rebuild.MAX_ZIP_BYTES, "zip")
    with tempfile.TemporaryDirectory(prefix="av-offline-verify-") as tmp:
        rebuilt = Path(tmp) / release_rebuild._asset_name(version)
        release_rebuild._archive(repo, tag, prefix, tz, rebuilt)
        rebuilt_sha256 = release_rebuild._sha256(rebuilt)
    l1 = {
        "status": "match" if hmac.compare_digest(given_sha256, rebuilt_sha256) else "mismatch",
        "given_sha256": given_sha256,
        "rebuilt_sha256": rebuilt_sha256,
        "tz": tz,
        "prefix": prefix,
        "git_version": git_version,
        "given_matches_spec_sha256": hmac.compare_digest(given_sha256, spec["expected_sha256"]) if spec else None,
        "spec_commit_matches": (commit == spec["commit"]) if spec else None,
    }
    l2 = release_rebuild.check_members(zip_path, repo=repo, commit=commit, prefix=prefix)
    return {"tag": tag, "commit": commit, "l1": l1, "l2": l2}


def verify_offline(
    *,
    tag: str,
    repo: Path | None = None,
    checksums_path: Path | None = None,
    zip_path: Path | None = None,
    verification_path: Path | None = None,
    release_note_path: Path | None = None,
    envelope_path: Path | None = None,
    envelope_subject_path: Path | None = None,
    envelope_subject_name: str | None = None,
    hmac_key_file: Path | None = None,
    hmac_keyid: str | None = None,
    tz: str | None = None,
    expected_checker_sha256: str | None = None,
    require_independent_review: bool = False,
    require_lf: bool = False,
) -> tuple[dict, int]:
    """Evaluate every release verification condition independently and return (report, exit_code)."""
    try:
        version = release_rebuild._validate_tag(tag)
    except release_rebuild.UsageError as exc:
        raise NoVerdictError(str(exc)) from exc
    if tz is not None:
        try:
            release_rebuild._validate_tz(tz)
        except release_rebuild.UsageError as exc:
            raise NoVerdictError(str(exc)) from exc
    if expected_checker_sha256 is not None and not re.fullmatch(r"[0-9a-f]{64}\Z", expected_checker_sha256):
        raise NoVerdictError("invalid_expected_checker_sha256")

    conditions: list[dict[str, object]] = []
    diffs: list[dict[str, object]] = []
    details: dict[str, object] = {}

    # 1. SHA256SUMS format & artifact digest verification
    checksums_map: dict[str, str] | None = None
    if checksums_path is not None:
        raw_sums = _read_regular_bytes(checksums_path, MAX_CHECKSUMS_BYTES, "checksums")
        checksums_map, problems, has_crlf = _parse_checksums_strict(raw_sums)
        if require_lf and has_crlf:
            problems.append("crlf_line_endings")
        details["checksums"] = {
            "entry_count": len(checksums_map),
            "has_crlf": has_crlf,
            "problems": problems,
        }
        if problems:
            conditions.append({
                "condition": "checksums_format",
                "status": "failed",
                "reason": ",".join(problems),
            })
        else:
            conditions.append({
                "condition": "checksums_format",
                "status": "passed",
                "reason": "valid",
            })
    else:
        conditions.append({
            "condition": "checksums_format",
            "status": "not_checked",
            "reason": "no_checksums_file",
        })

    zip_sha256: str | None = None
    ver_sha256: str | None = None
    ver_obj: dict | None = None
    if zip_path is not None:
        zip_sha256 = _sha256_regular_streaming(zip_path, release_rebuild.MAX_ZIP_BYTES, "zip")
    if verification_path is not None:
        ver_raw = _read_regular_bytes(verification_path, MAX_JSON_BYTES, "verification")
        ver_obj = _strict_json_object(ver_raw, "verification")
        ver_sha256 = hashlib.sha256(ver_raw).hexdigest()

    if checksums_map is not None and (zip_path is not None or verification_path is not None):
        art_failures: list[str] = []
        checked_artifacts: list[str] = []
        if zip_path is not None and zip_sha256 is not None:
            expected_zip_name = f"agentic-vault-{version}.zip"
            lookup_name = zip_path.name if zip_path.name in checksums_map else expected_zip_name
            checked_artifacts.append(lookup_name)
            expected_digest = checksums_map.get(lookup_name)
            if expected_digest is None:
                art_failures.append(f"missing_in_checksums:{lookup_name}")
                diffs.append({"field": f"checksums.{lookup_name}", "expected": None, "actual": zip_sha256})
            elif not hmac.compare_digest(expected_digest, zip_sha256):
                art_failures.append(f"digest_mismatch:{lookup_name}")
                diffs.append({"field": f"checksums.{lookup_name}", "expected": expected_digest, "actual": zip_sha256})
        if verification_path is not None and ver_sha256 is not None:
            lookup_ver = verification_path.name
            if lookup_ver in checksums_map:
                checked_artifacts.append(lookup_ver)
                expected_v = checksums_map[lookup_ver]
                if not hmac.compare_digest(expected_v, ver_sha256):
                    art_failures.append(f"digest_mismatch:{lookup_ver}")
                    diffs.append({"field": f"checksums.{lookup_ver}", "expected": expected_v, "actual": ver_sha256})
        if art_failures:
            conditions.append({
                "condition": "checksums_artifacts",
                "status": "failed",
                "reason": ",".join(art_failures),
            })
        elif checked_artifacts:
            conditions.append({
                "condition": "checksums_artifacts",
                "status": "passed",
                "reason": "matched",
            })
        else:
            conditions.append({
                "condition": "checksums_artifacts",
                "status": "not_checked",
                "reason": "no_matching_artifact_in_checksums",
            })
    else:
        conditions.append({
            "condition": "checksums_artifacts",
            "status": "not_checked",
            "reason": "checksums_or_artifact_not_provided",
        })

    # 2. Reproducible ZIP rebuild (L1_bytes + L2_members_blobs)
    rebuild_report: dict | None = None
    if zip_path is not None:
        resolved_repo = release_rebuild._repo(str(repo) if repo is not None else None)
        spec_arg = verification_path if (ver_obj is not None and "rebuild_spec" in ver_obj) else None
        try:
            rebuild_report = _check_rebuild(
                repo=resolved_repo,
                tag=tag,
                zip_path=zip_path,
                spec_path=spec_arg,
                tz_override=tz,
            )
        except release_rebuild.UsageError as exc:
            raise NoVerdictError(str(exc)) from exc
        l1 = rebuild_report["l1"]
        l2 = rebuild_report["l2"]
        details["rebuild"] = {
            "commit": rebuild_report["commit"],
            "l1_status": l1["status"],
            "l2_status": l2["status"],
            "l2_reason": l2.get("reason"),
            "given_sha256": l1["given_sha256"],
            "rebuilt_sha256": l1["rebuilt_sha256"],
        }
        rebuild_failures: list[str] = []
        if l1["status"] != "match":
            rebuild_failures.append("l1_bytes_mismatch")
            diffs.append({
                "field": "rebuild.l1_sha256",
                "expected": l1["rebuilt_sha256"],
                "actual": l1["given_sha256"],
            })
        if l2["status"] != "match":
            rebuild_failures.append(f"l2_{l2['status']}")
        if l1["given_matches_spec_sha256"] is False:
            rebuild_failures.append("spec_sha256_mismatch")
            spec_expected = (ver_obj or {}).get("rebuild_spec", {}).get("expected_sha256")
            diffs.append({
                "field": "rebuild_spec.expected_sha256",
                "expected": spec_expected,
                "actual": l1["given_sha256"],
            })
        if l1["spec_commit_matches"] is False:
            rebuild_failures.append("spec_commit_mismatch")
            spec_commit = (ver_obj or {}).get("rebuild_spec", {}).get("commit")
            diffs.append({
                "field": "rebuild_spec.commit",
                "expected": spec_commit,
                "actual": rebuild_report["commit"],
            })
        if rebuild_failures:
            conditions.append({
                "condition": "zip_rebuild",
                "status": "failed",
                "reason": ",".join(rebuild_failures),
            })
        else:
            conditions.append({
                "condition": "zip_rebuild",
                "status": "passed",
                "reason": "l1_and_l2_matched",
            })
    else:
        conditions.append({
            "condition": "zip_rebuild",
            "status": "not_checked",
            "reason": "no_zip_file",
        })

    # 3. Declarative release claims verification
    claims_index: dict | None = None
    if verification_path is not None and release_note_path is not None and checksums_path is not None:
        _read_regular_bytes(release_note_path, MAX_NOTE_BYTES, "release_note")
        try:
            claims_index = verify_release_claims.build_numbers_index(
                verification_path,
                release_note_path,
                checksums_path,
                tag=tag,
                expected_checker_sha256=expected_checker_sha256,
                require_independent_review=require_independent_review,
            )
        except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
            raise NoVerdictError(f"claims_index_error:{type(exc).__name__}") from exc
        claims = verify_release_claims.evaluate_claims(claims_index)
        failed_claims = [c["claim"] for c in claims if not c["passed"]]
        details["release_claims"] = {
            "total": len(claims),
            "passed": len(claims) - len(failed_claims),
            "failed_claims": failed_claims,
        }
        if failed_claims:
            conditions.append({
                "condition": "release_claims",
                "status": "failed",
                "reason": f"{len(failed_claims)}_claims_failed",
            })
        else:
            conditions.append({
                "condition": "release_claims",
                "status": "passed",
                "reason": "all_claims_passed",
            })
    else:
        conditions.append({
            "condition": "release_claims",
            "status": "not_checked",
            "reason": "verification_release_note_or_checksums_missing",
        })

    # 4. Field-level cross-check between receipt (verification.json) and local measurements
    receipt_checked = False
    receipt_mismatches: list[str] = []
    if ver_obj is not None:
        receipt_tag = ver_obj.get("tag")
        if isinstance(receipt_tag, str):
            receipt_checked = True
            if receipt_tag != tag:
                receipt_mismatches.append("tag_mismatch")
                diffs.append({"field": "verification.tag", "expected": tag, "actual": receipt_tag})
        if rebuild_report is not None:
            receipt_commit = ver_obj.get("commit") or (ver_obj.get("rebuild_spec") or {}).get("commit")
            if isinstance(receipt_commit, str):
                receipt_checked = True
                if receipt_commit != rebuild_report["commit"]:
                    receipt_mismatches.append("commit_mismatch")
                    diffs.append({
                        "field": "verification.commit",
                        "expected": rebuild_report["commit"],
                        "actual": receipt_commit,
                    })
            receipt_zip_sha = (
                ver_obj.get("zip_sha256")
                or (ver_obj.get("archive_check") or {}).get("sha256")
                or ((ver_obj.get("archive_check") or {}).get("l1") or {}).get("given_sha256")
            )
            if isinstance(receipt_zip_sha, str) and zip_sha256 is not None:
                receipt_checked = True
                if not hmac.compare_digest(receipt_zip_sha.lower(), zip_sha256):
                    receipt_mismatches.append("zip_sha256_mismatch")
                    diffs.append({
                        "field": "verification.zip_sha256",
                        "expected": zip_sha256,
                        "actual": receipt_zip_sha.lower(),
                    })
        if expected_checker_sha256 is not None:
            cert = ver_obj.get("certificate") or ver_obj.get("warning_certificate") or {}
            if not cert and isinstance(ver_obj.get("certificate_replay"), dict):
                cert = ver_obj["certificate_replay"].get("source") or {}
            actual_checker = cert.get("checker_sha256") if isinstance(cert, dict) else None
            receipt_checked = True
            if not isinstance(actual_checker, str) or not hmac.compare_digest(actual_checker, expected_checker_sha256):
                receipt_mismatches.append("checker_sha256_mismatch")
                diffs.append({
                    "field": "verification.checker_sha256",
                    "expected": expected_checker_sha256,
                    "actual": actual_checker,
                })
    if not receipt_checked:
        conditions.append({
            "condition": "receipt_diff",
            "status": "not_checked",
            "reason": "no_comparable_receipt_fields",
        })
    elif receipt_mismatches:
        conditions.append({
            "condition": "receipt_diff",
            "status": "failed",
            "reason": ",".join(receipt_mismatches),
        })
    else:
        conditions.append({
            "condition": "receipt_diff",
            "status": "passed",
            "reason": "matched",
        })

    # 5. Optional in-toto/DSSE envelope verification (reuses vault_transparency)
    if envelope_path is not None:
        env_raw = _read_regular_bytes(envelope_path, vault_transparency.MAX_ENVELOPE_BYTES, "envelope")
        env_args = argparse.Namespace(
            envelope=str(envelope_path),
            subject_file=str(envelope_subject_path) if envelope_subject_path is not None else None,
            subject_name=envelope_subject_name,
            hmac_key_file=str(hmac_key_file) if hmac_key_file is not None else None,
            keyid=hmac_keyid,
        )
        # Validate raw envelope upfront via vault_transparency.parse_envelope so symlink/size guards hold.
        _ = env_raw
        try:
            env_report, env_rc = vault_transparency._cmd_verify_envelope(env_args)
        except vault_transparency.TransparencyError as exc:
            raise NoVerdictError(f"envelope_error:{exc}") from exc
        details["dsse_envelope"] = {
            "ok": env_report["ok"],
            "reason": env_report["reason"],
            "integrity_claim": env_report["integrity_claim"],
            "external_signatures_unverified": env_report.get("external_signatures_unverified", 0),
            "conditions": env_report.get("conditions", []),
        }
        conditions.append({
            "condition": "dsse_envelope",
            "status": "passed" if env_rc == 0 else "failed",
            "reason": env_report["reason"],
        })
    else:
        conditions.append({
            "condition": "dsse_envelope",
            "status": "not_checked",
            "reason": "no_envelope_file",
        })

    passed_count = sum(1 for item in conditions if item["status"] == "passed")
    failed_count = sum(1 for item in conditions if item["status"] == "failed")
    not_checked_count = sum(1 for item in conditions if item["status"] == "not_checked")

    if failed_count > 0:
        verdict = "NOT_VERIFIED"
        exit_code = EXIT_NOT_VERIFIED
    elif passed_count == 0:
        verdict = "NO_VERDICT"
        exit_code = EXIT_NO_VERDICT
    else:
        verdict = "VERIFIED"
        exit_code = EXIT_VERIFIED

    report = {
        "schema": SCHEMA,
        "tag": tag,
        "verdict": verdict,
        "exit_code": exit_code,
        "counts": {
            "passed": passed_count,
            "failed": failed_count,
            "not_checked": not_checked_count,
            "total": len(conditions),
        },
        "conditions": conditions,
        "diffs": diffs,
        "details": details,
        "boundary": (
            "offline local verification only; no network calls are made and external "
            "asymmetric signatures are not verified here"
        ),
    }
    return report, exit_code


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    parser = _Parser(description="Zero-network single-source offline release verifier (0/1/2).")
    parser.add_argument("--tag", required=True, help="Release tag to verify (e.g. v0.81.0).")
    parser.add_argument("--repo", type=Path, default=None, help="Local git repository root (default: this checkout).")
    parser.add_argument("--checksums", type=Path, default=None, help="Path to SHA256SUMS.")
    parser.add_argument("--zip", type=Path, default=None, dest="zip_path", help="Path to release ZIP archive.")
    parser.add_argument("--verification", type=Path, default=None, help="Path to verification.json.")
    parser.add_argument("--release-note", type=Path, default=None, help="Path to docs/releases/vX.Y.Z.md.")
    parser.add_argument("--envelope", type=Path, default=None, help="Optional DSSE envelope JSON path.")
    parser.add_argument("--envelope-subject", type=Path, default=None, help="Optional DSSE subject file path.")
    parser.add_argument("--envelope-subject-name", default=None, help="Optional DSSE subject name override.")
    parser.add_argument("--hmac-key-file", type=Path, default=None, help="Optional HMAC key file for DSSE verification.")
    parser.add_argument("--hmac-keyid", default=None, help="Optional HMAC keyid override.")
    parser.add_argument("--tz", default=None, help="Timezone override for L1 ZIP rebuild (default: spec or UTC0).")
    parser.add_argument("--expected-checker-sha256", default=None, help="Expected warning-policy checker_sha256 hex.")
    parser.add_argument("--require-independent-review", action="store_true",
                        help="Require verification.json review_status='independent_reviewed'.")
    parser.add_argument("--require-lf", action="store_true",
                        help="Fail checksums_format if SHA256SUMS contains CRLF line endings.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON report.")
    args = parser.parse_args(argv)

    report, exit_code = verify_offline(
        tag=args.tag,
        repo=args.repo,
        checksums_path=args.checksums,
        zip_path=args.zip_path,
        verification_path=args.verification,
        release_note_path=args.release_note,
        envelope_path=args.envelope,
        envelope_subject_path=args.envelope_subject,
        envelope_subject_name=args.envelope_subject_name,
        hmac_key_file=args.hmac_key_file,
        hmac_keyid=args.hmac_keyid,
        tz=args.tz,
        expected_checker_sha256=args.expected_checker_sha256,
        require_independent_review=args.require_independent_review,
        require_lf=args.require_lf,
    )
    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(f"Verdict: {report['verdict']} (tag={report['tag']})")
        for item in report["conditions"]:
            print(f"  [{item['status'].upper():11s}] {item['condition']}: {item['reason']}")
        if report["diffs"]:
            print("Diffs:")
            for diff in report["diffs"]:
                print(f"  - {diff['field']}: expected={diff['expected']} actual={diff['actual']}")
    return exit_code


def run(argv: list[str] | None = None) -> int:
    """Wrap main so any input/operational or unexpected error exits 2 (NO_VERDICT)."""
    try:
        return main(argv)
    except NoVerdictError as exc:
        print(json.dumps({"schema": SCHEMA, "verdict": "NO_VERDICT", "exit_code": EXIT_NO_VERDICT,
                          "error": str(exc)}, ensure_ascii=False, sort_keys=True))
        return EXIT_NO_VERDICT
    except SystemExit as exc:
        code = exc.code
        return code if isinstance(code, int) else EXIT_NO_VERDICT
    except Exception as exc:  # noqa: BLE001 - unexpected crash must exit 2 (NO_VERDICT), never 1
        print(json.dumps({"schema": SCHEMA, "verdict": "NO_VERDICT", "exit_code": EXIT_NO_VERDICT,
                          "error": f"unexpected:{type(exc).__name__}"}, ensure_ascii=False, sort_keys=True))
        return EXIT_NO_VERDICT


if __name__ == "__main__":
    raise SystemExit(run())
