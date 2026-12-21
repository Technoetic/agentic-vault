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


def _is_symlink_or_reparse(st: os.stat_result) -> bool:
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _REPARSE_FLAG)


def _read_regular_bytes_meta(path: Path, max_bytes: int, label: str) -> tuple[bytes, int, int]:
    """Read a regular non-symlink file and return ``(data, st_dev, st_ino)`` from the open fd."""
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise NoVerdictError(f"{label}_unreadable") from exc
    if _is_symlink_or_reparse(st):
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
        if (os.name != "nt" or (st.st_ino and fst.st_ino)) and (
            fst.st_ino != st.st_ino or fst.st_dev != st.st_dev
        ):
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
        if os.name == "nt" and _is_symlink_or_reparse(os.lstat(path)):
            raise NoVerdictError(f"{label}_symlink_refused")
        return b"".join(chunks), fst.st_dev, fst.st_ino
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


def _read_regular_bytes(path: Path, max_bytes: int, label: str) -> bytes:
    data, _dev, _ino = _read_regular_bytes_meta(path, max_bytes, label)
    return data


def _parse_checksums_strict(raw: bytes) -> tuple[dict[str, str], list[str], bool]:
    """Parse SHA256SUMS strictly: detect CRLF, duplicate names, malformed lines, whitespace in names."""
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
        raw_name = parts[1].strip()
        name = raw_name[1:] if raw_name.startswith("*") else raw_name
        if (
            not name
            or "/" in name
            or "\\" in name
            or ".." in name
            or "*" in name
            or any(ch.isspace() or ord(ch) < 32 for ch in name)
        ):
            problems.append(f"unsafe_entry_name:{lineno}")
            continue
        if name in entries:
            problems.append(f"duplicate_entry:{name}")
            continue
        entries[name] = digest
    if not entries and not problems:
        problems.append("empty_checksums")
    return entries, problems, has_crlf


def _sha256_regular_streaming_meta(path: Path, max_bytes: int, label: str) -> tuple[str, int, int, int]:
    """Stream-hash a regular non-symlink file and return ``(sha256, byte_size, st_dev, st_ino)``."""
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise NoVerdictError(f"{label}_unreadable") from exc
    if _is_symlink_or_reparse(st):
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
        if (os.name != "nt" or (st.st_ino and fst.st_ino)) and (
            fst.st_ino != st.st_ino or fst.st_dev != st.st_dev
        ):
            raise NoVerdictError(f"{label}_changed_during_read")
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise NoVerdictError(f"{label}_too_large")
            digest.update(chunk)
        if os.name == "nt" and _is_symlink_or_reparse(os.lstat(path)):
            raise NoVerdictError(f"{label}_symlink_refused")
        return digest.hexdigest(), total, fst.st_dev, fst.st_ino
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


def _sha256_regular_streaming(path: Path, max_bytes: int, label: str) -> str:
    digest, _size, _dev, _ino = _sha256_regular_streaming_meta(path, max_bytes, label)
    return digest


def _strict_json_object(raw: bytes, label: str) -> dict:
    try:
        text = raw.decode("utf-8")
        parsed = verify_release_claims._strict_json_loads(text)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise NoVerdictError(f"{label}_invalid_json") from exc
    if not isinstance(parsed, dict):
        raise NoVerdictError(f"{label}_not_json_object")
    return parsed


def _extract_valid_rebuild_spec(ver_obj: dict | None) -> dict | None:
    if not isinstance(ver_obj, dict) or "rebuild_spec" not in ver_obj:
        return None
    data = ver_obj["rebuild_spec"]
    if not isinstance(data, dict) or data.get("schema") != release_rebuild.SPEC_SCHEMA:
        raise NoVerdictError("invalid_spec")
    try:
        release_rebuild._validate_tag(data.get("tag"))
        release_rebuild._validate_tz(data.get("tz"))
    except release_rebuild.UsageError as exc:
        raise NoVerdictError("invalid_spec") from exc
    if (
        not isinstance(data.get("prefix"), str)
        or not release_rebuild._PREFIX.fullmatch(data["prefix"])
        or data.get("format") != "zip"
        or data.get("core_autocrlf") != "false"
        or not isinstance(data.get("commit"), str)
        or not release_rebuild._OID.fullmatch(data["commit"])
        or not isinstance(data.get("expected_sha256"), str)
        or not re.fullmatch(r"[0-9a-f]{64}\Z", data["expected_sha256"])
        or not isinstance(data.get("git_version"), str)
    ):
        raise NoVerdictError("invalid_spec")
    return data


def _check_rebuild(
    *,
    repo: Path,
    tag: str,
    zip_path: Path,
    given_sha256: str,
    spec: dict | None,
    tz_override: str | None,
) -> dict:
    if spec and tag != spec["tag"]:
        raise NoVerdictError("tag_mismatch_with_spec")
    version = release_rebuild._validate_tag(tag)
    tz = release_rebuild._validate_tz(tz_override or (spec["tz"] if spec else release_rebuild.DEFAULT_TZ))
    prefix = spec["prefix"] if spec else f"{release_rebuild.PROJECT}-{version}/"
    commit = release_rebuild._resolve_tag(repo, tag)
    git_version = release_rebuild._git_version(repo)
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


def _collect_receipt_fields(ver_obj: dict, zip_name: str) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
    """Collect ALL present zip_sha256, commit, and checker_sha256 fields safely (detecting split-brain)."""
    zip_fields: dict[str, str] = {}
    commit_fields: dict[str, str] = {}
    checker_fields: dict[str, str] = {}

    if isinstance(ver_obj.get("zip_sha256"), str):
        zip_fields["verification.zip_sha256"] = ver_obj["zip_sha256"].lower()
    archive = ver_obj.get("archive_check")
    if isinstance(archive, dict):
        if isinstance(archive.get("sha256"), str):
            zip_fields["verification.archive_check.sha256"] = archive["sha256"].lower()
        l1 = archive.get("l1")
        if isinstance(l1, dict) and isinstance(l1.get("given_sha256"), str):
            zip_fields["verification.archive_check.l1.given_sha256"] = l1["given_sha256"].lower()
    artifacts = ver_obj.get("artifacts")
    if isinstance(artifacts, dict):
        art_entry = artifacts.get(zip_name)
        if isinstance(art_entry, dict) and isinstance(art_entry.get("sha256"), str):
            zip_fields[f"verification.artifacts.{zip_name}.sha256"] = art_entry["sha256"].lower()
    spec = ver_obj.get("rebuild_spec")
    if isinstance(spec, dict):
        if isinstance(spec.get("expected_sha256"), str):
            zip_fields["verification.rebuild_spec.expected_sha256"] = spec["expected_sha256"].lower()
        if isinstance(spec.get("commit"), str):
            commit_fields["verification.rebuild_spec.commit"] = spec["commit"]

    if isinstance(ver_obj.get("commit"), str):
        commit_fields["verification.commit"] = ver_obj["commit"]
    if isinstance(ver_obj.get("source_commit"), str):
        commit_fields["verification.source_commit"] = ver_obj["source_commit"]

    for key in ("certificate", "warning_certificate"):
        blk = ver_obj.get(key)
        if isinstance(blk, dict) and isinstance(blk.get("checker_sha256"), str):
            checker_fields[f"verification.{key}.checker_sha256"] = blk["checker_sha256"].lower()
    replay = ver_obj.get("certificate_replay")
    if isinstance(replay, dict):
        for sub in ("source", "extracted_zip"):
            blk = replay.get(sub)
            if isinstance(blk, dict) and isinstance(blk.get("checker_sha256"), str):
                checker_fields[f"verification.certificate_replay.{sub}.checker_sha256"] = blk["checker_sha256"].lower()

    return zip_fields, commit_fields, checker_fields


def _verify_envelope_bytes(
    *,
    env_raw: bytes,
    subject_path: Path | None,
    subject_name: str | None,
    hmac_key_file: Path | None,
    hmac_keyid: str | None,
) -> tuple[dict, int]:
    """Verify already-read DSSE envelope bytes directly via vault_transparency primitives (no re-open TOCTOU)."""
    try:
        envelope, statement, payload = vault_transparency.parse_envelope(env_raw)
    except vault_transparency.TransparencyError as exc:
        return {
            "ok": False,
            "reason": str(exc),
            "integrity_claim": "none_unsigned",
            "external_signatures_unverified": 0,
            "conditions": [
                {"condition": "envelope_structure", "status": "failed", "reason": str(exc)},
                {"condition": "subject_digest", "status": "not_checked", "reason": "envelope_unparsed"},
                {"condition": "hmac_signature", "status": "not_checked", "reason": "envelope_unparsed"},
                {"condition": "external_signatures", "status": "not_checked", "reason": "envelope_unparsed"},
            ],
        }, EXIT_NOT_VERIFIED

    conditions = [{"condition": "envelope_structure", "status": "passed", "reason": "valid"}]
    ok = True
    reason = "verified"

    if subject_path is not None:
        subj_bytes = _read_regular_bytes(subject_path, vault_transparency.MAX_FILE_BYTES, "envelope_subject")
        digest = hashlib.sha256(subj_bytes).hexdigest()
        name = subject_name or subject_path.name
        matched = [s for s in statement["subject"] if s["name"] == name]
        if not matched or not hmac.compare_digest(matched[0]["digest"]["sha256"], digest):
            ok = False
            if reason == "verified":
                reason = "subject_digest_mismatch"
            conditions.append({"condition": "subject_digest", "status": "failed", "reason": "subject_digest_mismatch"})
        else:
            conditions.append({"condition": "subject_digest", "status": "passed", "reason": "matched"})
    else:
        conditions.append({"condition": "subject_digest", "status": "not_checked", "reason": "no_subject_file"})

    hmac_verified = False
    if hmac_key_file is not None:
        try:
            key = vault_transparency._read_key(str(hmac_key_file))
        except vault_transparency.TransparencyError as exc:
            raise NoVerdictError(f"hmac_key_error:{exc}") from exc
        wanted = hmac_keyid or "hmac-sha256"
        pae = vault_transparency.dsse_pae(vault_transparency.PAYLOAD_TYPE, payload)
        expected = hmac.new(key, pae, hashlib.sha256).digest()
        for signature in envelope["signatures"]:
            try:
                sig_bytes = vault_transparency._b64decode(
                    signature["sig"], "invalid_envelope", vault_transparency.MAX_SIGNATURE_BYTES
                )
            except vault_transparency.TransparencyError:
                continue
            if signature.get("keyid") == wanted and hmac.compare_digest(sig_bytes, expected):
                hmac_verified = True
        if not hmac_verified:
            ok = False
            if reason == "verified":
                reason = "hmac_verification_failed"
            conditions.append({"condition": "hmac_signature", "status": "failed", "reason": "hmac_verification_failed"})
        else:
            conditions.append({"condition": "hmac_signature", "status": "passed", "reason": "verified"})
    else:
        conditions.append({"condition": "hmac_signature", "status": "not_checked", "reason": "no_hmac_key_file"})

    external = max(len(envelope["signatures"]) - (1 if hmac_verified else 0), 0)
    conditions.append({
        "condition": "external_signatures",
        "status": "not_checked",
        "reason": "external_signatures_not_verified_locally" if external > 0 else "no_external_signatures",
    })
    claim = (
        "multiple_signatures" if hmac_verified and external > 0
        else "hmac_shared_secret" if hmac_verified
        else "external_signature_attached_unverified" if envelope["signatures"]
        else "none_unsigned"
    )
    return {
        "ok": ok,
        "reason": reason,
        "integrity_claim": claim,
        "external_signatures_unverified": external,
        "conditions": conditions,
    }, EXIT_VERIFIED if ok else EXIT_NOT_VERIFIED


def _check_readback_dir(
    readback_dir: Path,
    local_artifacts: list[tuple[str, Path, str, int, int, int]],
    checksums_map: dict[str, str] | None,
) -> tuple[dict[str, object], list[str], list[dict[str, object]]]:
    """Compare local release artifacts against an independent public readback directory (zero network)."""
    try:
        dir_st = os.lstat(readback_dir)
    except FileNotFoundError as exc:
        raise NoVerdictError("readback_dir_missing") from exc
    except OSError as exc:
        raise NoVerdictError("readback_dir_unreadable") from exc
    if _is_symlink_or_reparse(dir_st):
        raise NoVerdictError("readback_dir_symlink_refused")
    if not stat.S_ISDIR(dir_st.st_mode):
        raise NoVerdictError("readback_dir_not_directory")
    if not local_artifacts:
        raise NoVerdictError("readback_no_local_artifacts")

    seen_names: set[str] = set()
    resolved_rb = readback_dir.resolve()
    local_identities: set[tuple[int, int]] = set()
    local_paths: list[Path] = []
    for name, local_path, _local_sha, _local_size, local_dev, local_ino in local_artifacts:
        if name in seen_names:
            raise NoVerdictError("readback_duplicate_artifact_name")
        seen_names.add(name)
        local_paths.append(local_path)
        if local_ino:
            local_identities.add((local_dev, local_ino))
        try:
            same_dir = os.path.samefile(local_path.parent, readback_dir)
        except OSError as exc:
            raise NoVerdictError("readback_dir_unreadable") from exc
        if same_dir or local_path.parent.resolve() == resolved_rb:
            raise NoVerdictError("readback_dir_same_as_local")

    # Inspect entries in readback_dir directly; refuse any symlink or reparse point.
    try:
        with os.scandir(readback_dir) as it:
            entries = sorted(it, key=lambda e: e.name)
    except OSError as exc:
        raise NoVerdictError("readback_dir_unreadable") from exc

    present_files: dict[str, Path] = {}
    for entry in entries:
        try:
            est = entry.stat(follow_symlinks=False)
        except OSError as exc:
            raise NoVerdictError("readback_entry_unreadable") from exc
        if _is_symlink_or_reparse(est):
            raise NoVerdictError(f"readback_symlink_refused:{entry.name}")
        if stat.S_ISREG(est.st_mode):
            present_files[entry.name] = Path(entry.path)
        else:
            raise NoVerdictError(f"readback_non_regular_entry:{entry.name}")

    def _assert_not_same_as_local(rb_path: Path, rb_dev: int, rb_ino: int) -> None:
        if rb_ino and (rb_dev, rb_ino) in local_identities:
            raise NoVerdictError("readback_same_file_as_local")
        for lp in local_paths:
            try:
                if os.path.samefile(lp, rb_path):
                    raise NoVerdictError("readback_same_file_as_local")
            except OSError:
                pass

    failures: list[str] = []
    diffs: list[dict[str, object]] = []
    checked_names: list[str] = []

    for name, _local_path, local_sha, local_size, _local_dev, _local_ino in local_artifacts:
        checked_names.append(name)
        rb_path = present_files.get(name)
        if rb_path is None:
            failures.append(f"readback_missing:{name}")
            diffs.append({"field": f"readback.{name}", "expected": local_sha, "actual": None})
            continue
        rb_sha, rb_size, rb_dev, rb_ino = _sha256_regular_streaming_meta(
            rb_path, release_rebuild.MAX_ZIP_BYTES, f"readback_{name}",
        )
        _assert_not_same_as_local(rb_path, rb_dev, rb_ino)
        if rb_size != local_size:
            failures.append(f"readback_size_mismatch:{name}")
            diffs.append({"field": f"readback.{name}.size", "expected": local_size, "actual": rb_size})
        if not hmac.compare_digest(rb_sha, local_sha):
            failures.append(f"readback_sha256_mismatch:{name}")
            diffs.append({"field": f"readback.{name}.sha256", "expected": local_sha, "actual": rb_sha})

    # Verify every additional present file listed in SHA256SUMS so tampered release assets
    # sitting in readback_dir can never pass unverified (even when not passed as a local flag).
    if checksums_map is not None:
        for name in sorted(present_files):
            if name in seen_names or name not in checksums_map:
                continue
            checked_names.append(name)
            rb_path = present_files[name]
            rb_sha, _rb_size, rb_dev, rb_ino = _sha256_regular_streaming_meta(
                rb_path, release_rebuild.MAX_ZIP_BYTES, f"readback_{name}",
            )
            _assert_not_same_as_local(rb_path, rb_dev, rb_ino)
            expected_digest = checksums_map[name]
            if not hmac.compare_digest(rb_sha, expected_digest):
                failures.append(f"readback_sha256_mismatch:{name}")
                diffs.append({"field": f"readback.{name}.sha256", "expected": expected_digest, "actual": rb_sha})

    allowed_names = set(seen_names)
    if checksums_map is not None:
        allowed_names.update(checksums_map.keys())
    unexpected = sorted(set(present_files) - allowed_names)
    for extra_name in unexpected:
        failures.append(f"readback_unexpected_file:{extra_name}")
        diffs.append({"field": f"readback.{extra_name}", "expected": None, "actual": "unexpected_file"})

    detail = {
        "checked_files": sorted(checked_names),
        "present_files": sorted(present_files),
        "unexpected_files": unexpected,
        "failure_count": len(failures),
    }
    return detail, failures, diffs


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
    readback_dir: Path | None = None,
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
    if envelope_path is None and (
        envelope_subject_path is not None or envelope_subject_name is not None or hmac_key_file is not None or hmac_keyid is not None
    ):
        raise NoVerdictError("envelope_required")

    expected_zip_name = f"agentic-vault-{version}.zip"
    conditions: list[dict[str, object]] = []
    diffs: list[dict[str, object]] = []
    details: dict[str, object] = {}

    # Read bounded inputs once upfront.
    raw_sums: bytes | None = None
    sums_meta: tuple[int, int] = (0, 0)
    checksums_map: dict[str, str] | None = None
    if checksums_path is not None:
        raw_sums, sums_dev, sums_ino = _read_regular_bytes_meta(checksums_path, MAX_CHECKSUMS_BYTES, "checksums")
        sums_meta = (sums_dev, sums_ino)
        checksums_map, problems, has_crlf = _parse_checksums_strict(raw_sums)
        if require_lf and has_crlf:
            problems.append("crlf_line_endings")
        details["checksums"] = {
            "entry_count": len(checksums_map),
            "has_crlf": has_crlf,
            "problems": problems,
        }
        conditions.append({
            "condition": "checksums_format",
            "status": "failed" if problems else "passed",
            "reason": ",".join(problems) if problems else "valid",
        })
    else:
        conditions.append({
            "condition": "checksums_format",
            "status": "not_checked",
            "reason": "no_checksums_file",
        })

    zip_sha256: str | None = None
    zip_size: int = 0
    zip_meta: tuple[int, int] = (0, 0)
    ver_sha256: str | None = None
    ver_size: int = 0
    ver_meta: tuple[int, int] = (0, 0)
    ver_obj: dict | None = None
    if zip_path is not None:
        zip_sha256, zip_size, zip_dev, zip_ino = _sha256_regular_streaming_meta(
            zip_path, release_rebuild.MAX_ZIP_BYTES, "zip",
        )
        zip_meta = (zip_dev, zip_ino)
    if verification_path is not None:
        ver_raw, ver_dev, ver_ino = _read_regular_bytes_meta(verification_path, MAX_JSON_BYTES, "verification")
        ver_obj = _strict_json_object(ver_raw, "verification")
        ver_sha256 = hashlib.sha256(ver_raw).hexdigest()
        ver_size = len(ver_raw)
        ver_meta = (ver_dev, ver_ino)

    # 1b. Artifact digests against SHA256SUMS
    if checksums_map is not None and (zip_path is not None or verification_path is not None):
        art_failures: list[str] = []
        checked_artifacts: list[str] = []
        if zip_path is not None and zip_sha256 is not None:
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
            lookup_ver = verification_path.name if verification_path.name in checksums_map else "verification.json"
            checked_artifacts.append(lookup_ver)
            expected_v = checksums_map.get(lookup_ver)
            if expected_v is None:
                art_failures.append(f"missing_in_checksums:{lookup_ver}")
                diffs.append({"field": f"checksums.{lookup_ver}", "expected": None, "actual": ver_sha256})
            elif not hmac.compare_digest(expected_v, ver_sha256):
                art_failures.append(f"digest_mismatch:{lookup_ver}")
                diffs.append({"field": f"checksums.{lookup_ver}", "expected": expected_v, "actual": ver_sha256})
        conditions.append({
            "condition": "checksums_artifacts",
            "status": "failed" if art_failures else "passed",
            "reason": ",".join(art_failures) if art_failures else "matched",
        })
    else:
        conditions.append({
            "condition": "checksums_artifacts",
            "status": "not_checked",
            "reason": "checksums_or_artifact_not_provided",
        })

    # 2. Reproducible ZIP rebuild (L1_bytes + L2_members_blobs)
    rebuild_report: dict | None = None
    if zip_path is not None and zip_sha256 is not None:
        spec_obj = _extract_valid_rebuild_spec(ver_obj)
        try:
            resolved_repo = release_rebuild._repo(str(repo) if repo is not None else None)
            rebuild_report = _check_rebuild(
                repo=resolved_repo,
                tag=tag,
                zip_path=zip_path,
                given_sha256=zip_sha256,
                spec=spec_obj,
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
            diffs.append({
                "field": "rebuild_spec.expected_sha256",
                "expected": spec_obj["expected_sha256"] if spec_obj else None,
                "actual": l1["given_sha256"],
            })
        if l1["spec_commit_matches"] is False:
            rebuild_failures.append("spec_commit_mismatch")
            diffs.append({
                "field": "rebuild_spec.commit",
                "expected": spec_obj["commit"] if spec_obj else None,
                "actual": rebuild_report["commit"],
            })
        conditions.append({
            "condition": "zip_rebuild",
            "status": "failed" if rebuild_failures else "passed",
            "reason": ",".join(rebuild_failures) if rebuild_failures else "l1_and_l2_matched",
        })
    else:
        conditions.append({
            "condition": "zip_rebuild",
            "status": "not_checked",
            "reason": "no_zip_file",
        })

    # 3. Declarative release claims verification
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
        conditions.append({
            "condition": "release_claims",
            "status": "failed" if failed_claims else "passed",
            "reason": f"{len(failed_claims)}_claims_failed" if failed_claims else "all_claims_passed",
        })
    else:
        conditions.append({
            "condition": "release_claims",
            "status": "not_checked",
            "reason": "verification_release_note_or_checksums_missing",
        })

    # 4. Field-level cross-check between receipt (verification.json), checksums, and local measurements
    receipt_mismatches: list[str] = []
    if ver_obj is not None:
        receipt_tag = ver_obj.get("tag")
        if not isinstance(receipt_tag, str) or receipt_tag != tag:
            receipt_mismatches.append("tag_mismatch")
            diffs.append({"field": "verification.tag", "expected": tag, "actual": receipt_tag})

        zip_fields, commit_fields, checker_fields = _collect_receipt_fields(ver_obj, expected_zip_name)

        # Split-brain check: all present ZIP sha256 fields inside verification.json must agree with each other.
        unique_zips = sorted(set(zip_fields.values()))
        if len(unique_zips) > 1:
            receipt_mismatches.append("split_brain_zip_sha256")
            for field_name, value in sorted(zip_fields.items()):
                if value != unique_zips[0]:
                    diffs.append({"field": field_name, "expected": unique_zips[0], "actual": value})

        # Cross-check against measured ZIP sha256 and/or SHA256SUMS zip entry.
        reference_zip_sha = zip_sha256 or (checksums_map.get(expected_zip_name) if checksums_map else None)
        if zip_sha256 is not None and not zip_fields:
            receipt_mismatches.append("zip_sha256_missing")
            diffs.append({"field": "verification.zip_sha256", "expected": zip_sha256, "actual": None})
        elif reference_zip_sha is not None and zip_fields:
            for field_name, value in sorted(zip_fields.items()):
                if not hmac.compare_digest(value, reference_zip_sha):
                    if "zip_sha256_mismatch" not in receipt_mismatches:
                        receipt_mismatches.append("zip_sha256_mismatch")
                    diffs.append({"field": field_name, "expected": reference_zip_sha, "actual": value})

        # Split-brain and measured commit check.
        unique_commits = sorted(set(commit_fields.values()))
        if len(unique_commits) > 1:
            receipt_mismatches.append("split_brain_commit")
            for field_name, value in sorted(commit_fields.items()):
                if value != unique_commits[0]:
                    diffs.append({"field": field_name, "expected": unique_commits[0], "actual": value})
        if rebuild_report is not None and commit_fields:
            for field_name, value in sorted(commit_fields.items()):
                if value != rebuild_report["commit"]:
                    if "commit_mismatch" not in receipt_mismatches:
                        receipt_mismatches.append("commit_mismatch")
                    diffs.append({"field": field_name, "expected": rebuild_report["commit"], "actual": value})

        # Split-brain and expected checker_sha256 check.
        unique_checkers = sorted(set(checker_fields.values()))
        if len(unique_checkers) > 1:
            receipt_mismatches.append("split_brain_checker_sha256")
            for field_name, value in sorted(checker_fields.items()):
                if value != unique_checkers[0]:
                    diffs.append({"field": field_name, "expected": unique_checkers[0], "actual": value})
        if expected_checker_sha256 is not None:
            if not checker_fields:
                receipt_mismatches.append("checker_sha256_missing")
                diffs.append({"field": "verification.checker_sha256", "expected": expected_checker_sha256, "actual": None})
            else:
                for field_name, value in sorted(checker_fields.items()):
                    if not hmac.compare_digest(value, expected_checker_sha256):
                        if "checker_sha256_mismatch" not in receipt_mismatches:
                            receipt_mismatches.append("checker_sha256_mismatch")
                        diffs.append({"field": field_name, "expected": expected_checker_sha256, "actual": value})

        conditions.append({
            "condition": "receipt_diff",
            "status": "failed" if receipt_mismatches else "passed",
            "reason": ",".join(receipt_mismatches) if receipt_mismatches else "matched",
        })
    else:
        conditions.append({
            "condition": "receipt_diff",
            "status": "not_checked",
            "reason": "no_verification_file",
        })

    # 5. Optional in-toto/DSSE envelope verification (direct over already-read bytes)
    env_sha256: str | None = None
    env_size: int = 0
    env_meta: tuple[int, int] = (0, 0)
    if envelope_path is not None:
        env_raw, env_dev, env_ino = _read_regular_bytes_meta(envelope_path, vault_transparency.MAX_ENVELOPE_BYTES, "envelope")
        env_sha256 = hashlib.sha256(env_raw).hexdigest()
        env_size = len(env_raw)
        env_meta = (env_dev, env_ino)
        env_report, env_rc = _verify_envelope_bytes(
            env_raw=env_raw,
            subject_path=envelope_subject_path,
            subject_name=envelope_subject_name,
            hmac_key_file=hmac_key_file,
            hmac_keyid=hmac_keyid,
        )
        details["dsse_envelope"] = env_report
        if env_rc != EXIT_VERIFIED:
            conditions.append({
                "condition": "dsse_envelope",
                "status": "failed",
                "reason": env_report["reason"],
            })
        elif envelope_subject_path is None and hmac_key_file is None:
            # Structure-only parsing (unsigned or unverified external signatures) is not an integrity claim.
            conditions.append({
                "condition": "dsse_envelope",
                "status": "not_checked",
                "reason": "envelope_structure_only_no_subject_or_hmac",
            })
        else:
            conditions.append({
                "condition": "dsse_envelope",
                "status": "passed",
                "reason": env_report["reason"],
            })
    else:
        conditions.append({
            "condition": "dsse_envelope",
            "status": "not_checked",
            "reason": "no_envelope_file",
        })

    # 6. Optional two-way public readback comparison (appended only when --readback-dir is supplied)
    if readback_dir is not None:
        local_artifacts: list[tuple[str, Path, str, int, int, int]] = []
        if checksums_path is not None and raw_sums is not None:
            local_artifacts.append((
                checksums_path.name, checksums_path, hashlib.sha256(raw_sums).hexdigest(),
                len(raw_sums), sums_meta[0], sums_meta[1],
            ))
        if zip_path is not None and zip_sha256 is not None:
            local_artifacts.append((
                zip_path.name, zip_path, zip_sha256, zip_size, zip_meta[0], zip_meta[1],
            ))
        if verification_path is not None and ver_sha256 is not None:
            local_artifacts.append((
                verification_path.name, verification_path, ver_sha256, ver_size, ver_meta[0], ver_meta[1],
            ))
        if envelope_path is not None and env_sha256 is not None:
            local_artifacts.append((
                envelope_path.name, envelope_path, env_sha256, env_size, env_meta[0], env_meta[1],
            ))
        rb_detail, rb_failures, rb_diffs = _check_readback_dir(readback_dir, local_artifacts, checksums_map)
        details["readback"] = rb_detail
        diffs.extend(rb_diffs)
        conditions.append({
            "condition": "readback",
            "status": "failed" if rb_failures else "passed",
            "reason": ",".join(rb_failures) if rb_failures else "matched",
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
    parser.add_argument("--readback-dir", type=Path, default=None,
                        help="Optional separate directory of re-downloaded public release assets for two-way byte/SHA-256 readback comparison.")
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
        readback_dir=args.readback_dir,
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
