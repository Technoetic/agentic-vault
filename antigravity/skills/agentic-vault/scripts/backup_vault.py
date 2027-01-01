"""Independent local snapshots, SHA-256 verification, and new-directory restore.

Preview: backup_vault.py --preview [--vault VAULT] [--target BACKUP_ROOT]
Create:  backup_vault.py [--vault VAULT] [--target BACKUP_ROOT]
Verify:  backup_vault.py --verify SNAPSHOT
Restore: backup_vault.py --restore SNAPSHOT --destination NEW_DIRECTORY

Completed snapshots are never updated or pruned. Failed private staging directories
are retained for inspection; a process killed while holding .backup.lock requires
manual lock removal after confirming that no backup writer is running. Restore
exports working files; history.bundle remains in the snapshot for `git clone`.
Use a quiescent vault: this is a checked file copy, not a filesystem point-in-time
snapshot. Hashes detect accidental corruption, not malicious manifest replacement.
"""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import uuid

if __name__ == "__main__" and "--preview" in sys.argv[1:]:
    sys.dont_write_bytecode = True

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from vault_evidence import fs_path, plain_path, rel_posix  # noqa: E402
from vault_paths import relative_parts, zone_matches  # noqa: E402  shared path and zone rules
from vault_worktrees import WorktreeScope  # noqa: E402  a linked tree is a copy, not more notes
from vault_worktrees import git_executable  # noqa: E402  git on PATH, never the current folder alone


CONFIG_REL = "00-meta/vault-config.json"
DEFAULT_EXCLUDE_DIRS = [
    "node_modules", ".venv", "venv", "__pycache__", ".git", ".trash", "step_archive",
]
EXCLUDE_FILES = ["Thumbs.db", "desktop.ini"]
CHUNK_SIZE = 1024 * 1024
MAX_MANIFEST_BYTES = 32 * 1024 * 1024
# Obsidian's own folder is copied, but a plugin under development is often linked into it.
LINKS_LEFT_OUT = ".obsidian/"
REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
SYNC_FOLDERS = os.name != "nt"


def _sync_dir(path: Path) -> None:
    """Flush directory entry metadata on POSIX so atomic publish survives power loss.

    Windows cannot open a directory with O_RDONLY for os.fsync. On POSIX file
    systems that reject directory fsync (EINVAL, ENOTSUP, EOPNOTSUPP), return
    without failing snapshot publication; real I/O errors still propagate.
    """
    if not SYNC_FOLDERS:
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(fs_path(path), flags)
    try:
        os.fsync(descriptor)
    except OSError as exc:
        unsupported = {errno.EINVAL, errno.ENOTSUP, getattr(errno, "EOPNOTSUPP", errno.ENOTSUP)}
        if exc.errno not in unsupported:
            raise
    finally:
        os.close(descriptor)


class BackupError(ValueError):
    """Unsafe input, changed files, invalid snapshot, or failed Git operation."""


class UnsafeEntry(BackupError):
    """A link or special file among the files to copy; relative is its path in the vault."""

    def __init__(self, message, relative):
        super().__init__(message)
        self.relative = relative


def _is_link(info):
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & REPARSE_POINT)


def _safe_path(raw: Path) -> Path:
    """Check lexical components before resolving so junctions cannot disappear."""
    path = plain_path(Path(raw).expanduser())
    if not path.is_absolute():
        path = plain_path(Path.cwd()) / path
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current = current / part
        try:
            info = fs_path(current).lstat()
        except FileNotFoundError:
            continue
        if _is_link(info):
            raise BackupError(f"symlink or reparse point is not supported: {current}")
    return plain_path(fs_path(path).resolve(strict=False))


def _nonoverlap(first: Path, second: Path):
    p1, p2 = plain_path(first), plain_path(second)
    if p1.is_relative_to(p2) or p2.is_relative_to(p1):
        raise BackupError("source and destination paths overlap")


def _relative_name(value):
    """Accept a snapshot-relative name that vault_paths also accepts.

    Intended difference from vault_paths.relative_parts: a backslash is refused
    instead of read as a separator. Manifest names are stored in POSIX form so a
    snapshot restores the same tree on every OS, and on POSIX a backslash is a
    literal filename character that Windows would split into folders.
    """
    if not isinstance(value, str) or "\\" in value:
        raise BackupError("invalid relative snapshot path")
    try:
        relative_parts(value, "snapshot path")
    except ValueError:
        raise BackupError("invalid relative snapshot path") from None
    return value


def _json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise BackupError("duplicate JSON key")
        result[key] = value
    return result


def _read_json(path, limit):
    path = _safe_path(path)
    io_path = fs_path(path)
    if not stat.S_ISREG(io_path.stat().st_mode):
        raise BackupError("expected a regular JSON file")
    with io_path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise BackupError("JSON file exceeds size limit")
    try:
        return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_json_object)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise BackupError("invalid JSON file") from exc


def load_config(vault: Path) -> dict:
    config = _read_json(vault / CONFIG_REL, 1024 * 1024)
    if not isinstance(config, dict):
        raise BackupError("vault configuration must be an object")
    if "backup_target" in config and not isinstance(config["backup_target"], str):
        raise BackupError("backup_target must be a string")
    excluded = config.get("exclude_dirs", DEFAULT_EXCLUDE_DIRS)
    if not isinstance(excluded, list):
        raise BackupError("exclude_dirs must be a list of directory names")
    for name in excluded:
        _relative_name(name)
        if "/" in name:
            raise BackupError("exclude_dirs entries must be directory names")
    return config


def find_vault(cli_vault: str | None) -> Path | None:
    candidates = ([cli_vault] if cli_vault else
                  [os.environ.get("CLAUDE_PROJECT_DIR", ""), str(Path.cwd())])
    for candidate in candidates:
        if candidate:
            vault = _safe_path(Path(candidate))
            if (vault / CONFIG_REL).exists():
                return vault
    return None


def _fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns)


def _inventory(root: Path, excluded=(), exclude_files=(), *, skipped=None, counts=None, links=None):
    """List the files and directories to copy; never follow a link and refuse one among them.

    With skipped (a list), a linked working tree that git has on record for the
    vault's repository is left out like an excluded directory and its relative
    path is added there. A folder with only a .git file stays in the snapshot.
    With links (a list), a link inside a directory that is left out, or below
    LINKS_LEFT_OUT, is passed over and its relative path is added there.
    """
    files, directories = {}, []
    root = _safe_path(root)
    if not fs_path(root).is_dir():
        raise BackupError("expected a directory")
    worktrees = WorktreeScope(root) if skipped is not None else None
    pending = [(root, False)]
    while pending:
        directory, omitted = pending.pop()
        _safe_path(directory)
        with os.scandir(fs_path(directory)) as entries:
            for entry in sorted(entries, key=lambda item: item.name):
                path = directory / entry.name
                info = entry.stat(follow_symlinks=False)
                rel = rel_posix(path, root)
                if _is_link(info):
                    if links is None or not (omitted or rel.casefold().startswith(LINKS_LEFT_OUT)):
                        raise UnsafeEntry(f"symlink or reparse point is not supported: {path}", rel)
                    links.append(rel)
                elif stat.S_ISDIR(info.st_mode):
                    skip = omitted or entry.name in excluded
                    if not skip and worktrees is not None and worktrees.registered(path):
                        skip = True
                        if rel not in skipped:
                            skipped.append(rel)
                    pending.append((path, skip))
                    if not skip:
                        directories.append(_relative_name(rel))
                elif omitted or stat.S_ISREG(info.st_mode):
                    if not omitted and entry.name not in exclude_files:
                        files[_relative_name(rel)] = _fingerprint(info)
                    elif counts is not None:
                        counts["excluded_files"] += 1
                else:
                    raise UnsafeEntry(f"unsupported non-regular file: {path}", rel)
    return files, sorted(directories)


def _backup_exclusions(config):
    return set(config.get("exclude_dirs", DEFAULT_EXCLUDE_DIRS)) | {".git"}


def preview_backup(vault: Path, config: dict) -> dict:
    """Count working files without opening note bodies or writing a snapshot."""
    from vault_healthcheck import DEFAULT_CONFIG

    zones = config.get("deny_zones", DEFAULT_CONFIG["deny_zones"])
    if not isinstance(zones, list):
        raise BackupError("deny_zones must be a list")
    for zone in zones:
        relative_parts(zone, "deny_zones")
    skipped, links = [], []
    counts = {"excluded_files": 0}
    files, _ = _inventory(vault, _backup_exclusions(config), EXCLUDE_FILES,
                          skipped=skipped, counts=counts, links=links)
    git_dir = vault / ".git"
    if git_dir.exists() and not git_dir.is_dir():
        raise BackupError("Git worktree/submodule .git files are unsupported for history backup")
    worktrees = WorktreeScope(vault)
    denied = 0
    for name in files:
        parts = name.split("/")
        if any(zone_matches(parts, zone) for zone in zones) or worktrees.denied(parts, zones):
            denied += 1
    return {
        "included_files": len(files),
        "included_deny_zone_files": denied,
        "excluded_files": counts["excluded_files"],
        "links_skipped": len(links),
        "linked_worktrees_skipped": len(skipped),
        "git_history": "bundle_all_refs" if git_dir.is_dir() else "none",
    }


def _digest(path: Path):
    path = _safe_path(path)
    io_path = fs_path(path)
    before = io_path.stat()
    if not stat.S_ISREG(before.st_mode):
        raise BackupError("expected a regular file")
    digest, size = hashlib.sha256(), 0
    with io_path.open("rb") as stream:
        if _fingerprint(os.fstat(stream.fileno())) != _fingerprint(before):
            raise BackupError("file changed before reading")
        for block in iter(lambda: stream.read(CHUNK_SIZE), b""):
            digest.update(block)
            size += len(block)
    if _fingerprint(fs_path(_safe_path(path)).stat()) != _fingerprint(before):
        raise BackupError("file changed while reading")
    return {"size": size, "sha256": digest.hexdigest()}


def _copy_file(source: Path, destination: Path):
    source = _safe_path(source)
    destination = _safe_path(destination)
    io_src, io_dst = fs_path(source), fs_path(destination)
    before = io_src.stat()
    if not stat.S_ISREG(before.st_mode):
        raise BackupError("expected a regular source file")
    fs_path(destination.parent).mkdir(parents=True, exist_ok=True)
    digest, size = hashlib.sha256(), 0
    with io_src.open("rb") as src, io_dst.open("xb") as dst:
        if _fingerprint(os.fstat(src.fileno())) != _fingerprint(before):
            raise BackupError("source changed before copying")
        for block in iter(lambda: src.read(CHUNK_SIZE), b""):
            dst.write(block)
            digest.update(block)
            size += len(block)
        dst.flush()
        os.fsync(dst.fileno())
    if _fingerprint(fs_path(_safe_path(source)).stat()) != _fingerprint(before):
        raise BackupError("source changed while copying")
    shutil.copystat(io_src, io_dst, follow_symlinks=False)
    return {"size": size, "sha256": digest.hexdigest()}


@contextmanager
def _writer_lock(target):
    lock = fs_path(target / ".backup.lock")
    try:
        descriptor = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        raise BackupError("backup writer lock exists; confirm no writer is running before manual removal") from exc
    try:
        with os.fdopen(descriptor, "w", encoding="ascii") as stream:
            stream.write(f"pid={os.getpid()}\n")
        yield
    finally:
        lock.unlink()


def _make_bundle(vault, stage):
    git_dir = vault / ".git"
    if not git_dir.exists():
        return None
    if not git_dir.is_dir():
        raise BackupError("Git worktree/submodule .git files are unsupported for history backup")
    git = git_executable()
    if git is None:
        raise BackupError("Git is required to back up this repository's history")
    result = subprocess.run(
        [git, "-C", str(vault), "bundle", "create", str(stage / "history.bundle"), "--all"],
        capture_output=True, check=False,
    )
    if result.returncode:
        raise BackupError(f"Git history bundle failed (exit {result.returncode})")
    return _digest(stage / "history.bundle")


def _record(value):
    if (not isinstance(value, dict) or set(value) != {"size", "sha256"}
            or type(value["size"]) is not int or value["size"] < 0
            or not isinstance(value["sha256"], str)
            or not re.fullmatch("[0-9a-f]{64}", value["sha256"])):
        raise BackupError("invalid manifest file record")


def verify_snapshot(snapshot: Path) -> dict:
    """Return a validated manifest; raise before accepting any corrupt snapshot."""
    snapshot = _safe_path(snapshot)
    manifest = _read_json(snapshot / "manifest.json", MAX_MANIFEST_BYTES)
    if (not isinstance(manifest, dict)
            or set(manifest) != {"version", "created_utc", "files", "directories", "git_bundle"}
            or type(manifest["version"]) is not int or manifest["version"] != 1
            or not isinstance(manifest["created_utc"], str)
            or not isinstance(manifest["files"], dict)
            or not isinstance(manifest["directories"], list)):
        raise BackupError("unsupported or malformed snapshot manifest")
    names = list(manifest["files"]) + manifest["directories"]
    seen = set()
    for name in names:
        _relative_name(name)
        if name.casefold() in seen:
            raise BackupError("duplicate or case-colliding manifest paths")
        seen.add(name.casefold())
    directory_set = set(manifest["directories"])
    for name in names:
        parent = Path(name).parent
        while parent != Path("."):
            if parent.as_posix() not in directory_set:
                raise BackupError("manifest omits a parent directory")
            parent = parent.parent
    expected_top = {"files", "manifest.json"}
    if manifest["git_bundle"] is not None:
        _record(manifest["git_bundle"])
        expected_top.add("history.bundle")
    if {item.name for item in fs_path(snapshot).iterdir()} != expected_top:
        raise BackupError("unexpected or missing snapshot contents")
    files, directories = _inventory(snapshot / "files")
    if set(files) != set(manifest["files"]) or directories != sorted(manifest["directories"]):
        raise BackupError("snapshot inventory does not match manifest")
    for name, record in manifest["files"].items():
        _record(record)
        if _digest(snapshot / "files" / name) != record:
            raise BackupError(f"snapshot file checksum mismatch: {name}")
    if manifest["git_bundle"] is not None:
        if _digest(snapshot / "history.bundle") != manifest["git_bundle"]:
            raise BackupError("Git bundle checksum mismatch")
    return manifest


def create_backup(vault: Path, target: Path, *, skipped=None, links=None) -> Path:
    """Publish one verified snapshot with an exclusive per-target writer lock.

    Linked working trees of the vault's repository are copies of the notes and
    stay out of the snapshot; their relative paths go to skipped, when given,
    and those of the links that were passed over to links.
    """
    left_out = [] if skipped is None else skipped
    passed_over = [] if links is None else links
    vault = _safe_path(vault)
    target = _safe_path(target if Path(target).is_absolute() else vault / target)
    _nonoverlap(vault, target)
    config = load_config(vault)
    excluded = _backup_exclusions(config)
    fs_path(target).mkdir(parents=True, exist_ok=True)
    with _writer_lock(target):
        snapshots = _safe_path(target / "snapshots")
        fs_path(snapshots).mkdir(exist_ok=True)
        identifier = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + "-" + uuid.uuid4().hex
        stage = target / (".staging-" + identifier)
        fs_path(stage).mkdir(mode=0o700)
        fs_path(stage / "files").mkdir()
        before, directories = _inventory(vault, excluded, EXCLUDE_FILES, skipped=left_out, links=passed_over)
        manifest = {"version": 1, "created_utc": datetime.now(timezone.utc).isoformat(),
                    "files": {}, "directories": directories, "git_bundle": None}
        for name in directories:
            fs_path(stage / "files" / name).mkdir(parents=True, exist_ok=True)
        for name in sorted(before):
            source = vault / name
            manifest["files"][name] = _copy_file(source, stage / "files" / name)
            if _digest(source) != manifest["files"][name]:
                raise BackupError("source changed during backup")
        manifest["git_bundle"] = _make_bundle(vault, stage)
        if _inventory(vault, excluded, EXCLUDE_FILES, skipped=left_out, links=[]) != (before, directories):
            raise BackupError("vault changed during backup; retry with a quiescent vault")
        with fs_path(stage / "manifest.json").open("x", encoding="utf-8") as stream:
            json.dump(manifest, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        _sync_dir(stage)
        verify_snapshot(stage)
        published = snapshots / identifier
        if fs_path(published).exists():
            raise BackupError("snapshot identifier collision")
        os.replace(fs_path(stage), fs_path(published))
        _sync_dir(snapshots)
        return published


def restore_snapshot(snapshot: Path, destination: Path) -> Path:
    """Validate completely before creating an exclusive new destination directory.

    I/O failure during export leaves the new directory partially populated for
    inspection. Existing directories are never merged with or overwritten.
    """
    snapshot, destination = _safe_path(snapshot), _safe_path(destination)
    _nonoverlap(snapshot, destination)
    if fs_path(destination).exists():
        raise BackupError("restore destination must be a new directory")
    manifest = verify_snapshot(snapshot)
    fs_path(destination).mkdir(parents=True, exist_ok=False)
    for name in manifest["directories"]:
        fs_path(destination / name).mkdir(parents=True, exist_ok=True)
    for name, record in manifest["files"].items():
        if _copy_file(snapshot / "files" / name, destination / name) != record:
            raise BackupError("snapshot changed during restore")
        if _digest(destination / name) != record:
            raise BackupError("restored file checksum mismatch")
    _sync_dir(destination)
    _sync_dir(destination.parent)
    return destination


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vault", help="vault root (default: CLAUDE_PROJECT_DIR or cwd)")
    parser.add_argument("--target", help="backup root (default: config backup_target)")
    operations = parser.add_mutually_exclusive_group()
    operations.add_argument("--preview", action="store_true",
                            help="print JSON counts only, including deny-zone files copied by backup")
    operations.add_argument("--verify", type=Path, metavar="SNAPSHOT")
    operations.add_argument("--restore", type=Path, metavar="SNAPSHOT")
    parser.add_argument("--destination", type=Path, help="new directory for restored working files")
    args = parser.parse_args()
    if (args.verify or args.restore) and (args.vault or args.target):
        parser.error("--vault and --target apply only to snapshot creation or preview")
    if bool(args.restore) != bool(args.destination):
        parser.error("--restore and --destination must be used together")
    try:
        if args.verify:
            verify_snapshot(args.verify)
            print(f"Verified: {args.verify}")
        elif args.restore:
            print(f"Restored: {restore_snapshot(args.restore, args.destination)}")
        else:
            vault = find_vault(args.vault)
            if vault is None:
                if args.vault or args.preview:
                    raise BackupError("explicit --vault has no vault configuration")
                return 0
            config = load_config(vault)
            target = (args.target or config.get("backup_target", "")).strip()
            if args.preview:
                if target:
                    _nonoverlap(vault, _safe_path(vault / target))
                print(json.dumps(preview_backup(vault, config), sort_keys=True))
                return 0
            if not target:
                print("[agentic-vault] No backup_target configured; backup skipped.")
                return 0
            left_out, links = [], []
            target_path = Path(target)
            resolved_target = target_path if target_path.is_absolute() else vault / target_path
            try:
                from vault_cloud_sync import detect_cloud_sync_path
                sync_info = detect_cloud_sync_path(resolved_target)
                if sync_info.get("detected"):
                    provider = sync_info.get("provider") or "cloud_sync"
                    print(
                        f"[agentic-vault] Warning: backup target appears to be inside a cloud-synced "
                        f"folder ({provider}); review sensitive vault notes before syncing.",
                        file=sys.stderr,
                    )
            except Exception:
                pass
            snapshot = create_backup(vault, target_path, skipped=left_out, links=links)
            for name in left_out:
                print(f"[agentic-vault] Left out linked worktree copy: {name}")
            missing = [name for name in links if name.casefold().startswith(LINKS_LEFT_OUT)]
            for name in missing:
                print(f"[agentic-vault] Left out link, not its contents either: {name}")
            if len(links) > len(missing):
                print(f"[agentic-vault] Passed over {len(links) - len(missing)} link(s) in folders "
                      "that are not copied.")
            print(f"Snapshot: {snapshot}")
        return 0
    except (OSError, ValueError, RuntimeError) as exc:
        if args.preview:
            reason = "check vault configuration, paths and Git layout."
            if isinstance(exc, UnsafeEntry):
                reason = ("a backup refuses this link or special file: "
                          + json.dumps(exc.relative, ensure_ascii=False))
            print(f"[agentic-vault] Preview failed; {reason}", file=sys.stderr)
            return 1
        if isinstance(exc, RuntimeError):
            raise
        print(f"[agentic-vault] Backup failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
