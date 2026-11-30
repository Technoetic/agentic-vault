#!/usr/bin/env python3
"""Crash-safe append-only line and JSONL durability helpers for agentic-vault.

Adapted from the crash-safe ``append_line()`` / ``last_line_end()`` tail-recovery
pattern in ``shirudo-dev/shirudo`` (``util/io.c``, BSD-2-Clause):

1. Validate payloads before opening or mutating disk (reject embedded ``\\n``,
   ``\\r``, ``\\0``, and oversized lines).
2. Refuse symlinks, Windows reparse points, hardlinks (``nlink > 1``), non-regular
   files, UNC paths, and Windows device paths.
3. Scan backward from EOF to the byte right after the last ``\\n``
   (``last_line_end``) and truncate any crash-truncated partial trailing line
   before appending the new complete line.
4. Write the full line frame, call ``os.fsync()``, and on any write/``fsync``
   ``OSError`` roll back to ``clean_end`` via ``os.ftruncate()`` + ``os.fsync()``
   so partial records never persist.
5. On POSIX, perform best-effort parent-directory ``fsync`` when a new file is
   created.

Python standard library only; zero network calls; strictly content-free output.
"""
from __future__ import annotations

import argparse
import errno
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any


SCHEMA = "agentic-vault/append-io/v1"
MAX_LINE_BYTES = 1024 * 1024
_DEFAULT_CHUNK_BYTES = 4096
_REPARSE_FLAG = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "con", "prn", "aux", "nul", "clock$", "conin$", "conout$",
        *(f"com{i}" for i in (*range(1, 10), "¹", "²", "³")),
        *(f"lpt{i}" for i in (*range(1, 10), "¹", "²", "³")),
    }
)
_UNSAFE_WIN_SEGMENT_CHARS = '<>:"|?*'
_DARWIN_SYSTEM_SYMLINKS = {
    "/var": "private/var",
    "/tmp": "private/tmp",
    "/etc": "private/etc",
}
_IGNORABLE_DIR_FSYNC_ERRNOS = frozenset(
    e
    for name in ("EINVAL", "ENOTSUP", "EOPNOTSUPP", "EBADF", "EROFS", "EPERM", "ENOSYS")
    if (e := getattr(errno, name, None)) is not None
)


def _reject_unsafe_path_syntax(path_str: str) -> None:
    if not path_str or "\x00" in path_str:
        raise ValueError("invalid_path_syntax")
    if path_str.startswith(("\\\\", "//")):
        raise ValueError("unc_or_device_path_refused")
    if os.name == "nt":
        p = Path(path_str)
        parts = p.parts[1:] if p.anchor else p.parts
        for part in parts:
            if part in (".", ".."):
                continue
            if part.endswith((".", " ")) or any(
                ord(ch) < 32 or ch in _UNSAFE_WIN_SEGMENT_CHARS for ch in part
            ):
                raise ValueError("windows_unsafe_path_segment")
            stem = part.split(".", 1)[0].rstrip(" ").casefold()
            if stem in _WINDOWS_RESERVED_NAMES:
                raise ValueError("windows_device_name_refused")


def _to_fs_str(abs_raw: str) -> str:
    if os.name == "nt" and len(abs_raw) >= 240 and not abs_raw.startswith("\\\\?\\"):
        return "\\\\?\\" + abs_raw
    return abs_raw


def _fs_str(path: Path) -> str:
    """Return a filesystem path string safe for >260-char Windows paths."""
    raw_in = os.fspath(path)
    _reject_unsafe_path_syntax(raw_in)
    abs_raw = os.path.abspath(raw_in)
    _reject_unsafe_path_syntax(abs_raw)
    return _to_fs_str(abs_raw)


def _stat_is_reparse_or_symlink(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & _REPARSE_FLAG)


def _is_darwin_system_root_alias(candidate: Path) -> bool:
    if sys.platform != "darwin":
        return False
    expected = _DARWIN_SYSTEM_SYMLINKS.get(str(candidate))
    if expected is None:
        return False
    try:
        return os.readlink(str(candidate)) == expected
    except OSError:
        return False


def _validate_ancestors_no_links(abs_raw: str) -> None:
    """Walk every lexical ancestor directory of ``abs_raw`` and refuse symlinks/reparse points."""
    p = Path(abs_raw)
    parent = p.parent
    current = Path(parent.anchor)
    for part in parent.parts[1:]:
        current = current / part
        try:
            st = os.lstat(_to_fs_str(str(current)))
        except OSError as exc:
            raise OSError(exc.errno, "parent_directory_missing") from exc
        if _stat_is_reparse_or_symlink(st):
            if _is_darwin_system_root_alias(current):
                continue
            raise ValueError("unsafe_parent_directory")
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError("unsafe_parent_directory")


def _fsync_dir(directory: Path) -> None:
    """Best-effort POSIX parent-directory fsync (no-op on Windows)."""
    if os.name == "nt":
        return
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    flags = os.O_RDONLY | o_dir | o_nofollow
    fd = -1
    try:
        fd = os.open(_fs_str(directory), flags)
        os.fsync(fd)
    except OSError as exc:
        if exc.errno not in _IGNORABLE_DIR_FSYNC_ERRNOS:
            raise
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def _validate_line_payload(
    line: str | bytes,
    *,
    max_line_bytes: int = MAX_LINE_BYTES,
    allow_empty: bool = False,
) -> bytes:
    if isinstance(line, str):
        raw = line.encode("utf-8")
    elif isinstance(line, (bytes, bytearray)):
        raw = bytes(line)
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("invalid_utf8_payload") from exc
    else:
        raise TypeError("line must be str or bytes")

    if not allow_empty and len(raw) == 0:
        raise ValueError("empty_line_refused")
    if len(raw) > max_line_bytes:
        raise ValueError("line_too_large")
    if b"\n" in raw or b"\r" in raw or b"\x00" in raw:
        raise ValueError("embedded_control_byte")
    return raw


def _read_exact_at(fd: int, offset: int, length: int) -> bytes:
    os.lseek(fd, offset, os.SEEK_SET)
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        chunk = os.read(fd, remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def last_line_end(fd: int, *, chunk_size: int = _DEFAULT_CHUNK_BYTES, size: int | None = None) -> int:
    """Return the byte offset immediately after the last ``\\n`` in ``fd`` (or 0).

    If the file ends cleanly with ``\\n``, this equals its current byte size.
    If a prior write crashed mid-line, this points immediately after the last
    complete newline so callers can ``os.ftruncate(fd, clean_end)`` before
    appending.
    """
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    file_size = os.fstat(fd).st_size if size is None else size
    if file_size <= 0:
        return 0
    pos = file_size
    while pos > 0:
        step = min(chunk_size, pos)
        pos -= step
        buf = _read_exact_at(fd, pos, step)
        idx = buf.rfind(b"\n")
        if idx != -1:
            return pos + idx + 1
    return 0


def _open_checked_regular(
    path: Path,
    *,
    writable: bool,
    create: bool,
    mode: int = 0o644,
    reject_hardlinks: bool = True,
) -> tuple[int, bool]:
    """Open ``path`` fail-closed without following symlinks or reparse points."""
    raw_in = os.fspath(path)
    _reject_unsafe_path_syntax(raw_in)
    abs_raw = os.path.abspath(raw_in)
    _reject_unsafe_path_syntax(abs_raw)
    _validate_ancestors_no_links(abs_raw)
    fs_target = _to_fs_str(abs_raw)

    pre_stat: os.stat_result | None = None
    try:
        pre_stat = os.lstat(fs_target)
    except FileNotFoundError:
        pre_stat = None

    if pre_stat is not None:
        if _stat_is_reparse_or_symlink(pre_stat) or not stat.S_ISREG(pre_stat.st_mode):
            raise ValueError("non_regular_or_symlink_target")
        if reject_hardlinks and pre_stat.st_nlink > 1:
            raise ValueError("hardlink_target_refused")

    created = False
    flags = (os.O_RDWR if writable else os.O_RDONLY) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = -1
    try:
        if create and pre_stat is None:
            try:
                fd = os.open(fs_target, flags | os.O_CREAT | os.O_EXCL, mode)
                created = True
            except FileExistsError:
                pre_stat = os.lstat(fs_target)
                if _stat_is_reparse_or_symlink(pre_stat) or not stat.S_ISREG(pre_stat.st_mode):
                    raise ValueError("non_regular_or_symlink_target")
                if reject_hardlinks and pre_stat.st_nlink > 1:
                    raise ValueError("hardlink_target_refused")
                fd = os.open(fs_target, flags)
        else:
            fd = os.open(fs_target, flags)

        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError("non_regular_or_symlink_target")
        if reject_hardlinks and fst.st_nlink > 1:
            raise ValueError("hardlink_target_refused")
        if pre_stat is not None and os.name != "nt":
            if fst.st_ino != pre_stat.st_ino or fst.st_dev != pre_stat.st_dev:
                raise ValueError("target_changed_during_open")
        if os.name == "nt":
            post_st = os.lstat(fs_target)
            if _stat_is_reparse_or_symlink(post_st) or not stat.S_ISREG(post_st.st_mode):
                raise ValueError("non_regular_or_symlink_target")
            if reject_hardlinks and post_st.st_nlink > 1:
                raise ValueError("hardlink_target_refused")
            if fst.st_ino and post_st.st_ino:
                if fst.st_ino != post_st.st_ino:
                    raise ValueError("target_changed_during_open")
                if fst.st_dev and post_st.st_dev and fst.st_dev != post_st.st_dev:
                    raise ValueError("target_changed_during_open")
        return fd, created
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        raise


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    total = len(data)
    while written < total:
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError(errno.EIO, "short_write")
        written += n


def append_line_durable(
    path: Path,
    line: str | bytes,
    *,
    mode: int = 0o644,
    max_line_bytes: int = MAX_LINE_BYTES,
    allow_empty: bool = False,
    fsync_parent: bool = True,
    reject_hardlinks: bool = True,
) -> dict[str, Any]:
    """Durably append one complete newline-terminated line with crash-tail recovery.

    Any trailing incomplete line left by an earlier crash is truncated to
    ``last_line_end(fd)`` before writing. If writing or ``os.fsync()`` raises
    an ``OSError``, the file is rolled back to ``clean_end`` via ``ftruncate``.
    """
    if not isinstance(path, Path):
        path = Path(path)
    payload = _validate_line_payload(
        line,
        max_line_bytes=max_line_bytes,
        allow_empty=allow_empty,
    )
    frame = payload + b"\n"

    fd, created = _open_checked_regular(
        path,
        writable=True,
        create=True,
        mode=mode,
        reject_hardlinks=reject_hardlinks,
    )
    try:
        size = os.fstat(fd).st_size
        clean_end = last_line_end(fd, size=size)
        truncated_bytes = size - clean_end
        if truncated_bytes > 0:
            os.ftruncate(fd, clean_end)
            os.fsync(fd)
        os.lseek(fd, clean_end, os.SEEK_SET)
        try:
            _write_all(fd, frame)
            os.fsync(fd)
        except OSError:
            try:
                os.ftruncate(fd, clean_end)
                os.fsync(fd)
            except OSError:
                pass
            raise
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    if created and fsync_parent:
        _fsync_dir(path.parent)

    return {
        "schema": SCHEMA,
        "status": "appended",
        "bytes_written": len(frame),
        "clean_end": clean_end,
        "truncated_bytes": truncated_bytes,
        "had_partial_tail": truncated_bytes > 0,
        "new_size": clean_end + len(frame),
        "created": created,
    }


def append_jsonl_durable(
    path: Path,
    record: dict[str, Any],
    *,
    mode: int = 0o644,
    max_line_bytes: int = MAX_LINE_BYTES,
    fsync_parent: bool = True,
    reject_hardlinks: bool = True,
) -> dict[str, Any]:
    """Serialize ``record`` as compact single-line JSON (no NaN/Inf) and append durably."""
    if not isinstance(record, dict):
        raise TypeError("record must be a dict")
    serialized = json.dumps(
        record,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
        allow_nan=False,
    )
    return append_line_durable(
        path,
        serialized,
        mode=mode,
        max_line_bytes=max_line_bytes,
        allow_empty=False,
        fsync_parent=fsync_parent,
        reject_hardlinks=reject_hardlinks,
    )


def inspect_append_log(path: Path, *, reject_hardlinks: bool = True) -> dict[str, Any]:
    """Read-only inspection of trailing crash-truncation state and complete line count."""
    if not isinstance(path, Path):
        path = Path(path)
    fd, _ = _open_checked_regular(
        path,
        writable=False,
        create=False,
        reject_hardlinks=reject_hardlinks,
    )
    try:
        size = os.fstat(fd).st_size
        clean_end = last_line_end(fd, size=size)
        truncated_bytes = size - clean_end
        complete_lines = 0
        os.lseek(fd, 0, os.SEEK_SET)
        remaining = clean_end
        while remaining > 0:
            chunk = os.read(fd, min(_DEFAULT_CHUNK_BYTES, remaining))
            if not chunk:
                break
            complete_lines += chunk.count(b"\n")
            remaining -= len(chunk)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    return {
        "schema": SCHEMA,
        "status": "partial_tail_detected" if truncated_bytes > 0 else "clean",
        "size": size,
        "clean_end": clean_end,
        "truncated_bytes": truncated_bytes,
        "had_partial_tail": truncated_bytes > 0,
        "complete_lines": complete_lines,
    }


def recover_trailing_partial_line(
    path: Path,
    *,
    apply: bool = False,
    reject_hardlinks: bool = True,
) -> dict[str, Any]:
    """Inspect or (with ``apply=True``) truncate a crash-truncated trailing partial line."""
    if not apply:
        report = inspect_append_log(path, reject_hardlinks=reject_hardlinks)
        report["applied"] = False
        return report

    if not isinstance(path, Path):
        path = Path(path)
    fd, _ = _open_checked_regular(
        path,
        writable=True,
        create=False,
        reject_hardlinks=reject_hardlinks,
    )
    try:
        size = os.fstat(fd).st_size
        clean_end = last_line_end(fd, size=size)
        truncated_bytes = size - clean_end
        if truncated_bytes > 0:
            os.ftruncate(fd, clean_end)
            os.fsync(fd)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    return {
        "schema": SCHEMA,
        "status": "recovered" if truncated_bytes > 0 else "clean",
        "applied": True,
        "original_size": size,
        "clean_end": clean_end,
        "truncated_bytes": truncated_bytes,
        "had_partial_tail": truncated_bytes > 0,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Inspect or recover crash-truncated trailing lines in append-only logs (content-free)."
    )
    sub = parser.add_subparsers(dest="command", required=True)
    for cmd_name in ("inspect", "recover"):
        p = sub.add_parser(cmd_name)
        p.add_argument("--path", required=True, type=Path, help="Target append-only log file.")
        p.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON report.")
        if cmd_name == "recover":
            p.add_argument(
                "--apply",
                action="store_true",
                help="Truncate any crash-truncated partial trailing line in place (default is dry-run).",
            )
    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    args = build_parser().parse_args(argv)
    try:
        if args.command == "inspect":
            report = inspect_append_log(args.path)
        else:
            report = recover_trailing_partial_line(args.path, apply=bool(args.apply))
    except (OSError, ValueError, TypeError) as exc:
        err = {"schema": SCHEMA, "status": "error", "error": type(exc).__name__}
        print(json.dumps(err, ensure_ascii=False))
        return 2

    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(
            f"status={report['status']} clean_end={report['clean_end']} "
            f"truncated_bytes={report['truncated_bytes']}"
        )
    if args.command == "inspect" and report["had_partial_tail"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
