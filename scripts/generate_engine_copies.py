#!/usr/bin/env python3
"""Digests of the engine files that releases before v0.94.0 put into vaults.

vault_install_state.py reads the table to tell an untouched file of an older release from a file that
the user edited. Since v0.94.0 a vault records its files right after they are copied, so later releases
need no entry. The table names only files that /vault-init and /vault-upgrade copied.

    python scripts/generate_engine_copies.py --check    compare the table with the release tags
    python scripts/generate_engine_copies.py --write    write the table again

Exit status: 0 the table matches or was written, 1 it differs, 2 the release tags cannot be read.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPTS = "skills/agentic-vault/scripts"
sys.path.insert(0, str(REPO / SCRIPTS))
from vault_commit import _git_environment  # noqa: E402
from vault_install_state import ENGINE_COPIES_RESOURCE, content_digest  # noqa: E402
from vault_worktrees import git_executable  # noqa: E402

SCHEMA = "agentic-vault/engine-copies/v1"
FIRST_RECORDED = (0, 94, 0)
TAG_RE = re.compile(r"v(\d+)\.(\d+)\.(\d+)")
# Repository folder -> vault folder and the names that were copied from it.
FOLDERS = {
    SCRIPTS: ("00-meta/scripts", re.compile(
        r"(?:vault_[a-z0-9_]+|secret_filter|jev_client|jev_ask|bizrouter_client)\.py")),
    f"{SCRIPTS}/resources": ("00-meta/scripts/resources", re.compile(r"lint-benign-v1\.json")),
    "assets/git-hooks": ("00-meta/scripts/git-hooks", re.compile(r"pre-commit|pre-merge-commit|pre-push")),
    "assets/templates/rules": (".claude/rules", re.compile(r"vault-[a-z0-9-]+\.md")),
    "assets/adapters/aside": ("00-meta/scripts", re.compile(r"aside-up\.ps1")),
    "assets/adapters/deny-guard": ("00-meta/scripts", re.compile(r"deny-guard\.py|ps-parse\.ps1")),
    "assets/adapters/lesson-cues": ("00-meta/scripts", re.compile(r"lesson-cues\.py")),
}


def _git(repo: Path, *args: str, stdin: bytes = b"") -> bytes:
    executable = git_executable()
    if executable is None:
        raise OSError("git not found")
    return subprocess.run([executable, *args], cwd=repo, env=_git_environment(), input=stdin,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout


def _objects(repo: Path, names: list[str]) -> list[bytes | None]:
    """The bytes of each named object, in order; None for a path that a release does not have."""
    out = _git(repo, "cat-file", "--batch", stdin="".join(f"{name}\n" for name in names).encode())
    found: list[bytes | None] = []
    start = 0
    for _ in names:
        end = out.index(b"\n", start)
        header = out[start:end]
        if header.endswith(b" missing"):
            found.append(None)
            start = end + 1
            continue
        size = int(header.rsplit(b" ", 1)[1])
        found.append(out[end + 1:end + 1 + size])
        start = end + 1 + size + 1
    return found


def _tree_entries(tree: bytes) -> list[tuple[str, str]]:
    entries = []
    while tree:
        head, _, rest = tree.partition(b"\0")
        entries.append((head.split(b" ", 1)[1].decode("utf-8"), rest[:20].hex()))
        tree = rest[20:]
    return entries


def build_table(repo: Path) -> dict:
    versions = sorted(
        (tuple(map(int, match.groups())), tag)
        for tag in _git(repo, "tag", "--list", "v*").decode().split()
        if (match := TAG_RE.fullmatch(tag)) and tuple(map(int, match.groups())) < FIRST_RECORDED
    )
    if not versions:
        raise ValueError("no release tags")
    wanted = [(tag, folder) for _, tag in versions for folder in FOLDERS]
    blobs: dict[str, set[str]] = {}
    for (_, folder), tree in zip(wanted, _objects(repo, [f"{tag}:{folder}" for tag, folder in wanted])):
        vault_folder, names = FOLDERS[folder]
        for name, oid in _tree_entries(tree or b""):
            if names.fullmatch(name):
                blobs.setdefault(oid, set()).add(f"{vault_folder}/{name}")
    digests: dict[str, set[str]] = {}
    for (_, paths), data in zip(blobs.items(), _objects(repo, list(blobs))):
        for path in paths:
            digests.setdefault(path, set()).add(content_digest(data or b""))
    return {
        "schema": SCHEMA,
        "through": versions[-1][1],
        "sha256": {path: sorted(digests[path]) for path in sorted(digests)},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="Compare the table with the release tags.")
    mode.add_argument("--write", action="store_true", help="Write the table again.")
    parser.add_argument("--repo", type=Path, default=REPO)
    args = parser.parse_args(argv)
    target = args.repo / SCRIPTS / ENGINE_COPIES_RESOURCE
    try:
        text = json.dumps(build_table(args.repo), indent=1) + "\n"
        if args.write:
            target.write_text(text, encoding="utf-8", newline="\n")
        same = args.write or target.is_file() and target.read_text(encoding="utf-8") == text
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        print(f"engine copies: cannot compare ({type(exc).__name__}: {exc})", file=sys.stderr)
        return 2
    print(f"engine copies: {'written' if args.write else 'same' if same else 'different (run --write)'}")
    return 0 if same else 1


if __name__ == "__main__":
    raise SystemExit(main())
