"""What a vault gets from the plugin, and how all of it can be removed again.

`vault_install_state.py copy-check` copies only what the git commit check imports, `remove-unneeded`
clears what earlier releases copied on top, and `uninstall` works with and without a record. A file that
the user edited survives each of them unless the user names it. Vaults and repositories are made up and
live in temporary folders.
"""
from __future__ import annotations

import ast
import contextlib
import hashlib
import inspect
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

try:
    from _git_env import isolate_git
    from _winfs import make_junction
    from test_vault_init_cleanliness import _scaffold_vault
except ImportError:  # run as tests.<module> from the repository root
    from tests._git_env import isolate_git
    from tests._winfs import make_junction
    from tests.test_vault_init_cleanliness import _scaffold_vault

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills/agentic-vault/scripts"
for folder in (SCRIPTS, ROOT / "scripts"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

import generate_engine_copies  # noqa: E402
import vault_install_state as state  # noqa: E402
import vault_warning_policy  # noqa: E402

VAULT_SCRIPTS = "00-meta/scripts"
HOOKS = "00-meta/scripts/git-hooks"
CHECKER = f"{VAULT_SCRIPTS}/vault_healthcheck.py"
WORKFLOW_RULE = ".claude/rules/vault-workflow.md"
RULES = ("architecture", "linking", "frontmatter", "workflow", "collab", "browser")
NEEDED = [f"{VAULT_SCRIPTS}/{name}" for name in state.COMMIT_CHECK_FILES] + [f"{HOOKS}/{name}" for name in state.GIT_HOOKS]
GOOD_NOTE = """---
title: "{title}"
type: concept
status: active
ai_priority: medium
tags: [concept]
created: 2026-12-31
updated: 2026-12-31
---

# {title}

See [[index]].
"""


def lf(path: Path) -> bytes:
    return path.read_bytes().replace(b"\r\n", b"\n")


def tree(vault: Path) -> dict[str, str]:
    """The digest of every file outside .git, so that a test can say what changed."""
    return {
        path.relative_to(vault).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(vault.rglob("*")) if path.is_file() and ".git" not in path.relative_to(vault).parts
    }


def without_clock(text: str) -> str:
    """The text without times, dates and ages in days, so that two runs can be compared at any hour."""
    return re.sub(r"\d\d:\d\d(:\d\d)?|\d{4}-\d\d-\d\d|\d+일", "TIME", text)


def refused(name: str, stopped, error: BaseException | None = None):
    """os.<name> that fails for the target paths for which stopped() is true, as for a file that is in use."""
    real = getattr(os, name)

    def call(*args, **kwargs):
        if stopped(Path(args[-1]).name):
            raise error or PermissionError(13, "in use")
        return real(*args, **kwargs)
    return mock.patch.object(os, name, side_effect=call)


def run_cli(*args: str) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = state.main(list(args))
    return code, out.getvalue()


class VaultCase(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="av-copies-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        isolate_git(self, ceiling=self.root)
        self.vault = self.new_vault("vault")

    def new_vault(self, name: str) -> Path:
        """A vault as /vault-init leaves it before the git part."""
        vault = self.root / name
        vault.mkdir()
        _scaffold_vault(vault)
        parts = [lf(ROOT / "assets/templates/AGENTS-vault-stub.md").decode().replace("{{VAULT_NAME}}", "TestVault").rstrip()]
        for rule in RULES:
            body = lf(ROOT / f"assets/templates/rules/vault-{rule}.md").decode()
            parts.append(re.sub(r"\A<!--.*?-->\s*", "", body, flags=re.DOTALL).rstrip())
        self.write("AGENTS.md", "\n\n".join(parts) + "\n", vault)
        return vault

    def write(self, rel: str, text: str | bytes, vault: Path | None = None) -> Path:
        path = (vault or self.vault) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text if isinstance(text, bytes) else text.encode("utf-8"))
        return path

    def append(self, rel: str, text: str = "# my own line\n") -> Path:
        return self.write(rel, (self.vault / rel).read_bytes() + text.encode("utf-8"))

    def install(self) -> dict:
        return state.copy_commit_check(self.vault, apply=True)

    def install_full_set(self) -> None:
        """What the commands of releases before v0.94.0 told the agent to copy."""
        for source in [*SCRIPTS.glob("vault_*.py"), SCRIPTS / "secret_filter.py", SCRIPTS / "resources/lint-benign-v1.json"]:
            self.write(f"{VAULT_SCRIPTS}/{source.relative_to(SCRIPTS).as_posix()}", lf(source))
        for name in state.GIT_HOOKS:
            self.write(f"{HOOKS}/{name}", lf(ROOT / "assets/git-hooks" / name)).chmod(0o755)

    def engine_files(self) -> set[str]:
        return {rel for rel in tree(self.vault)
                if rel.startswith((f"{VAULT_SCRIPTS}/", ".claude/rules/")) or rel == "AGENTS.md"}

    def move_behind_link(self, folder: str) -> Path:
        """Put the folder outside the vault and leave a link in its place; returns where it is now."""
        target = self.root / f"{self.vault.name}-outside"
        (self.vault / folder).rename(target)
        if os.name == "nt":
            make_junction(self.vault / folder, target)
        else:
            (self.vault / folder).symlink_to(target, target_is_directory=True)
        return target

    def move_back(self, folder: str, target: Path) -> None:
        (os.rmdir if os.name == "nt" else os.unlink)(self.vault / folder)
        target.rename(self.vault / folder)

    def found(self, report: dict) -> dict[str, str]:
        return {item["path"]: item["found"] for item in report["files"]}


class ListTests(unittest.TestCase):
    """The list of needed files follows from the source, so a new import cannot be forgotten."""

    def closure(self) -> set[str]:
        needed: set[str] = set()
        pending = ["vault_healthcheck.py"]
        while pending:
            name = pending.pop()
            if name in needed:
                continue
            needed.add(name)
            if not name.endswith(".py"):
                continue
            for node in ast.walk(ast.parse((SCRIPTS / name).read_text(encoding="utf-8"))):
                modules: list[str] = []
                if isinstance(node, ast.Import):
                    modules = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    modules = [node.module or ""]
                elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                    # importlib.import_module("name"), a script or a resource named in a string
                    text = node.value
                    if re.fullmatch(r"[\w.-]+", text):
                        modules = [text.removesuffix(".py")]
                        if (SCRIPTS / "resources" / text).is_file():
                            pending.append(f"resources/{text}")
                pending += [f"{module}.py" for module in modules if module and (SCRIPTS / f"{module}.py").is_file()]
        return needed

    def test_the_list_is_what_the_commit_check_can_import_or_read(self) -> None:
        self.assertEqual(sorted(state.COMMIT_CHECK_FILES), sorted(self.closure()))

    def test_the_hook_list_is_the_hook_folder(self) -> None:
        self.assertEqual(sorted(state.GIT_HOOKS), sorted(path.name for path in (ROOT / "assets/git-hooks").iterdir()))

    def test_every_needed_file_is_known_as_an_engine_file(self) -> None:
        for rel in NEEDED:
            with self.subTest(path=rel):
                self.assertIsNotNone(state._managed_stamp_pattern(rel))
                self.assertIsNotNone(state._bundled_bytes(rel))

    def test_the_digests_of_earlier_releases_match_the_release_tags(self) -> None:
        errors = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(errors):
            code = generate_engine_copies.main(["--check"])
        if code == 2:
            self.skipTest("release tags are not available")
        self.assertEqual(code, 0, "run scripts/generate_engine_copies.py --write")

    def test_the_readme_and_the_page_on_the_check_state_how_much_is_copied(self) -> None:
        size = sum(len(state._bundled_bytes(rel)) for rel in NEEDED)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        page = (ROOT / "docs/commit-check.md").read_text(encoding="utf-8")
        for text in (readme, page):
            self.assertEqual(text.count(f"커밋 검사에 필요한 파일 {len(NEEDED)}개(약 {size / 1e6:.1f}MB)"), 1)
        self.assertIn(f"검사기 쪽 {len(state.COMMIT_CHECK_FILES)}개와 `assets/git-hooks/`의 훅 {len(state.GIT_HOOKS)}개", page)


class ContentTests(unittest.TestCase):
    def test_only_version_text_and_line_ends_are_ignored(self) -> None:
        text = b"#!/usr/bin/env python3\n# agentic-vault:healthcheck engine=0.92.0\nENGINE_VERSION = \"0.92.0\"\nx = 1\n"
        same = state.content_digest(text)
        for changed in (text.replace(b"0.92.0", b"0.94.0"), text.replace(b"\n", b"\r\n")):
            self.assertEqual(state.content_digest(changed), same)
        for changed in (text.replace(b"x = 1", b"x = 2"), text + b"# engine=1.0.0\n", text.replace(b"ENGINE_VERSION", b"VERSION")):
            self.assertNotEqual(state.content_digest(changed), same)


class CopyCheckTests(VaultCase):
    def test_a_dry_run_writes_nothing_and_apply_writes_the_list(self) -> None:
        before = tree(self.vault)
        planned = state.copy_commit_check(self.vault)
        self.assertEqual((planned["status"], planned["written"]), ("changes_planned", []))
        self.assertEqual(tree(self.vault), before)

        applied = self.install()
        self.assertEqual((applied["status"], applied["written"]), ("applied", NEEDED))
        self.assertEqual({rel for rel in tree(self.vault) if rel.startswith(VAULT_SCRIPTS)}, set(NEEDED))
        for rel in NEEDED:
            self.assertEqual((self.vault / rel).read_bytes(), state._bundled_bytes(rel))
            self.assertNotIn(b"\r", (self.vault / rel).read_bytes())
        if os.name != "nt":
            for name in state.GIT_HOOKS:
                self.assertTrue(os.access(self.vault / HOOKS / name, os.X_OK))

        self.assertEqual(self.install()["status"], "up_to_date")
        self.assertEqual({key: value for key, value in tree(self.vault).items() if key in before}, before)

    def test_a_file_that_differs_only_in_its_stamp_asks_for_nothing(self) -> None:
        self.install()
        state.record_install_state(self.vault, engine_version="0.1.0")
        checker = (self.vault / CHECKER).read_bytes()
        version = re.search(rb"healthcheck engine=(\S+)", checker).group(1)
        self.write(CHECKER, checker.replace(b"engine=" + version, b"engine=0.1.0", 1).replace(
            b'ENGINE_VERSION = "' + version, b'ENGINE_VERSION = "0.1.0', 1))
        rule = (self.vault / WORKFLOW_RULE).read_bytes()
        self.write(WORKFLOW_RULE, re.sub(rb"engine=\S+", b"engine=0.1.0", rule, count=1))
        before = tree(self.vault)

        report = self.install()

        self.assertEqual((report["status"], report["written"]), ("up_to_date", []))
        self.assertEqual({item["found"] for item in report["files"] + report["other_engine_files"]}, {"identical"})
        self.assertEqual(tree(self.vault), before)
        audit = state.check_surface_consistency(self.vault, plugin_root=ROOT, recorded_engine_version=version.decode())
        self.assertEqual((audit["status"], audit["vault_healthcheck_version"]), ("consistent", "0.1.0"))

    def test_an_untouched_older_file_is_replaced_and_so_is_one_with_other_line_ends(self) -> None:
        self.install()
        older = b"# an older release of this helper\n"
        helper, other = f"{VAULT_SCRIPTS}/vault_paths.py", f"{VAULT_SCRIPTS}/vault_ssot.py"
        self.write(helper, older)
        self.write(other, (self.vault / other).read_bytes().replace(b"\n", b"\r\n"))
        table = {**state._published_digests(), helper: frozenset({state.content_digest(older)})}
        with mock.patch.object(state, "_published_digests", return_value=table):
            report = self.install()
        self.assertEqual((report["status"], sorted(report["written"])), ("applied", sorted([helper, other])))
        self.assertEqual(self.found(report)[helper], "older_version")
        self.assertEqual((self.vault / helper).read_bytes(), state._bundled_bytes(helper))
        self.assertEqual((self.vault / other).read_bytes(), state._bundled_bytes(other))

    def test_a_recorded_file_is_replaced_without_a_table_entry(self) -> None:
        self.install()
        helper = f"{VAULT_SCRIPTS}/vault_paths.py"
        later = b"# a release after the table was closed\n"
        self.write(helper, later)
        with mock.patch.object(state, "_known_content", return_value="identical"):
            state.record_install_state(self.vault, engine_version="0.1.0")
        report = self.install()
        self.assertEqual((self.found(report)[helper], report["written"]), ("recorded", [helper]))

    def test_an_edited_engine_file_stops_the_copy_until_it_is_named(self) -> None:
        self.install()
        edited = f"{VAULT_SCRIPTS}/vault_ssot.py"
        self.append(edited)
        (self.vault / CHECKER).unlink()
        before = tree(self.vault)

        report = self.install()
        self.assertEqual((report["status"], report["reason_code"], report["written"]), ("review_needed", "engine_file_kept", []))
        self.assertEqual(tree(self.vault), before)
        self.assertEqual(run_cli("copy-check", "--vault", str(self.vault), "--apply")[0], 1)

        report = state.copy_commit_check(self.vault, apply=True, replace_changed=[edited])
        self.assertEqual((report["status"], sorted(report["written"])), ("applied", sorted([CHECKER, edited])))
        self.assertEqual((self.vault / edited).read_bytes(), state._bundled_bytes(edited))

    def test_a_hook_of_the_user_is_kept_while_the_rest_is_installed(self) -> None:
        own = self.write(f"{HOOKS}/pre-commit", "#!/bin/sh\necho mine\n")
        report = self.install()
        self.assertEqual((report["status"], report["reason_code"]), ("review_needed", "hook_kept"))
        self.assertEqual(self.found(report)[f"{HOOKS}/pre-commit"], "not_ours")
        self.assertEqual(own.read_bytes(), b"#!/bin/sh\necho mine\n")
        self.assertEqual(report["written"], [rel for rel in NEEDED if rel != f"{HOOKS}/pre-commit"])

    def test_a_vault_from_a_newer_plugin_is_left_alone(self) -> None:
        self.install()
        newer = re.sub(rb"engine=\S+", b"engine=99.0.0", (self.vault / CHECKER).read_bytes(), count=1) + b"# newer\n"
        self.write(CHECKER, newer)
        for named in ([], [CHECKER]):
            report = state.copy_commit_check(self.vault, apply=True, replace_changed=named)
            self.assertEqual((report["status"], report["reason_code"]), ("review_needed", "vault_newer_than_plugin"))
            self.assertEqual((self.vault / CHECKER).read_bytes(), newer)

    def test_a_copy_that_breaks_off_leaves_the_vault_as_it_was(self) -> None:
        self.install()
        added, blocked = f"{VAULT_SCRIPTS}/vault_ssot.py", f"{VAULT_SCRIPTS}/vault_evidence.py"
        self.append(CHECKER)
        self.append(blocked)
        (self.vault / added).unlink()
        before = tree(self.vault)
        call = ("copy-check", "--vault", str(self.vault), "--apply", "--replace-changed", CHECKER, "--replace-changed", blocked)
        name = Path(blocked).name

        with refused("replace", lambda target: target == name):
            code, out = run_cli(*call)
            text = run_cli(*call, "--format", "text")[1]
        report = json.loads(out)
        self.assertEqual((code, report["status"], report["written"]), (2, "not_copied", []))
        self.assertEqual(report["failed"], {"path": blocked, "error": "os_error:in use", "not_restored": []})
        self.assertEqual(tree(self.vault), before)  # neither a new file nor a temporary one
        for part in (f"{blocked}에 쓰지 못했습니다", "복사하기 전과 같습니다", "다시 실행하세요"):
            self.assertIn(part, text)

        with refused("replace", lambda target: target == name, KeyboardInterrupt()), self.assertRaises(KeyboardInterrupt):
            run_cli(*call)
        self.assertEqual(tree(self.vault), before)

        seen: list[str] = []

        def in_use_later(target: str) -> bool:
            seen.append(target)
            return target == name or seen.count(Path(CHECKER).name) > 1

        with refused("replace", in_use_later):
            report = json.loads(run_cli(*call)[1])
        self.assertEqual(report["failed"]["not_restored"], [CHECKER])
        self.assertIn("버전이 섞여 있습니다", "\n".join(state.copy_check_text(report)))
        self.assertEqual({rel for rel, digest in tree(self.vault).items() if before.get(rel) != digest}, {CHECKER})

        self.assertEqual(run_cli(*call)[0], 0)
        self.assertEqual((self.vault / blocked).read_bytes(), state._bundled_bytes(blocked))

    def test_a_path_that_is_too_long_is_not_called_a_file_in_use(self) -> None:
        folder = max(len(str(Path(rel).parent)) for rel in NEEDED)
        self.assertEqual(200 + 1 + folder + 1 + len(".vault-install-state-12345678.tmp"), 260)  # the limit in the text
        failed = {"path": CHECKER, "error": "os_error:No such file or directory", "not_restored": [], "path_length": 260}
        report = {**state.copy_commit_check(self.vault), "status": "not_copied", "failed": failed}
        text = "\n".join(state.copy_check_text(report))
        for part in ("260자", "200자보다 짧은 폴더", "LongPathsEnabled", "복사하기 전과 같습니다"):
            self.assertIn(part, text)
        self.assertNotIn("읽기 전용", text)

    @unittest.skipUnless(os.name == "nt", "only Windows has this limit")
    def test_the_length_is_measured_when_windows_refuses_the_path(self) -> None:
        missing = FileNotFoundError(2, "No such file or directory")
        for length, named in ((190, None), (200, 260)):
            with self.subTest(length=length):
                self.vault = self.new_vault("v" * (length - len(str(self.root)) - 1))
                before = tree(self.vault)
                (self.vault / VAULT_SCRIPTS / "resources").mkdir(parents=True)
                real = tempfile.mkstemp

                def refuse(*args, **kwargs):  # as on a computer without long path support
                    if Path(kwargs["dir"]).name == "resources":
                        raise missing
                    return real(*args, **kwargs)
                with mock.patch.object(tempfile, "mkstemp", side_effect=refuse):
                    report = self.install()
                self.assertEqual((report["status"], report["failed"].get("path_length")), ("not_copied", named))
                self.assertEqual("읽기 전용" in "\n".join(state.copy_check_text(report)), named is None)
                self.assertEqual(tree(self.vault), before)

    def test_a_folder_in_place_of_a_file_is_not_replaced(self) -> None:
        (self.vault / CHECKER).mkdir(parents=True)
        report = self.install()
        self.assertEqual((report["status"], self.found(report)[CHECKER], report["written"]), ("review_needed", "unsafe_path", []))

    def test_a_missing_plugin_file_or_a_folder_without_a_vault_is_an_error(self) -> None:
        with mock.patch.object(state, "PLUGIN_DIR", self.root / "nowhere"):
            state._published_digests.cache_clear()
            self.addCleanup(state._published_digests.cache_clear)
            code, out = run_cli("copy-check", "--vault", str(self.vault), "--apply")
        state._published_digests.cache_clear()
        self.assertEqual((code, json.loads(out)["reason_code"]), (2, "plugin_files_not_found"))
        (self.root / "empty").mkdir()
        code, out = run_cli("uninstall", "--vault", str(self.root / "empty"), "--apply")
        self.assertEqual((code, json.loads(out)["reason_code"]), (2, "not_a_vault"))


class RemovalTests(VaultCase):
    def test_everything_goes_with_and_without_a_record(self) -> None:
        for recorded in (True, False):
            with self.subTest(recorded=recorded):
                self.vault = self.new_vault(f"recorded-{recorded}")
                before = {rel: digest for rel, digest in tree(self.vault).items() if rel not in self.engine_files()}
                self.install()
                if recorded:
                    entries = state.record_install_state(self.vault)["entries"]
                    self.assertLessEqual(set(NEEDED), {item["path"] for item in entries if item["ownership"] == "managed"})
                    self.assertEqual(state.diagnose_install_state(self.vault)["status"], "clean")
                for name in ("vault_paths.cpython-312.pyc", "vault_ssot.cpython-312.opt-1.pyc"):
                    self.write(f"{VAULT_SCRIPTS}/__pycache__/{name}", b"byte code")

                planned = state.uninstall_managed(self.vault)
                self.assertEqual((planned["status"], planned["removed"]), ("dry_run", []))
                self.assertEqual(set(planned["removable"]), {rel for rel in self.engine_files() if "__pycache__" not in rel} | (
                    {state.STATE_REL} if recorded else set()))
                report = state.uninstall_managed(self.vault, apply=True)

                self.assertEqual(sorted(report["removed"]), sorted(planned["removable"]))
                self.assertEqual(report["state_removed"], recorded)
                self.assertEqual(tree(self.vault), before)
                self.assertFalse((self.vault / VAULT_SCRIPTS).exists())
                self.assertFalse((self.vault / ".claude").exists())

    def test_an_edited_file_survives_unless_it_is_named(self) -> None:
        self.install()
        edited = [f"{VAULT_SCRIPTS}/vault_ssot.py", f"{HOOKS}/pre-push", WORKFLOW_RULE, "AGENTS.md"]
        for rel in edited:
            self.append(rel)
        mine = self.write(f"{VAULT_SCRIPTS}/my_tool.py", "print('mine')\n")
        for recorded in (False, True):  # a record made after the edits must not turn them into engine files
            with self.subTest(recorded=recorded):
                if recorded:
                    entries = {item["path"]: item for item in state.record_install_state(self.vault)["entries"]}
                    self.assertEqual({entries[rel]["ownership"] for rel in edited}, {"user_owned"})
                kept = {rel: (self.vault / rel).read_bytes() for rel in edited}
                report = state.uninstall_managed(self.vault, apply=True)
                self.assertEqual({rel: self.found(report)[rel] for rel in edited}, dict.fromkeys(edited, "differs"))
                self.assertEqual(self.found(report)[f"{VAULT_SCRIPTS}/my_tool.py"], "not_ours")
                self.assertEqual({rel: (self.vault / rel).read_bytes() for rel in edited}, kept)
                self.assertEqual(self.engine_files(), {*edited, f"{VAULT_SCRIPTS}/my_tool.py"})

        report = state.uninstall_managed(self.vault, apply=True, remove_changed=edited[:3])
        self.assertEqual(sorted(report["removed"]), sorted(edited[:3]))
        self.assertTrue((self.vault / "AGENTS.md").is_file())
        self.assertEqual(mine.read_text(encoding="utf-8"), "print('mine')\n")

    def test_words_in_the_title_or_the_version_text_are_an_edit(self) -> None:
        edits = {
            "AGENTS.md": ("# TestVault ", "# TestVault (담당 가나다, 월요일에는 재고 노트부터) "),
            CHECKER: ('ENGINE_VERSION = "', 'ENGINE_VERSION = "read by the lab, '),
            f"{HOOKS}/pre-push": ("hook engine=", "hook engine=ours-"),
            WORKFLOW_RULE: ("rule engine=", "rule engine=ours-"),
        }
        for recorded in (True, False):
            with self.subTest(recorded=recorded):
                self.vault = self.new_vault(f"words-{recorded}")
                self.install()
                if recorded:
                    state.record_install_state(self.vault)
                for rel, (old, new) in edits.items():
                    before = (self.vault / rel).read_bytes().decode("utf-8")
                    self.assertIn(old, before)
                    self.write(rel, before.replace(old, new, 1))
                expected = dict.fromkeys(edits, "modified_by_user" if recorded else "differs")

                checked = state.copy_commit_check(self.vault)
                found = {item["path"]: item["found"] for item in checked["files"] + checked["other_engine_files"]}
                self.assertEqual({rel: found[rel] for rel in edits}, expected)
                report = state.uninstall_managed(self.vault, apply=True)
                self.assertEqual({rel: self.found(report)[rel] for rel in edits}, expected)
                self.assertEqual(self.engine_files(), set(edits))

    def test_a_changed_number_counts_only_against_a_record_and_line_ends_never(self) -> None:
        self.install()
        state.record_install_state(self.vault)
        helper = f"{VAULT_SCRIPTS}/vault_paths.py"
        self.write(CHECKER, re.sub(rb"engine=\S+", b"engine=0.1.0", (self.vault / CHECKER).read_bytes(), count=1))
        for rel in (helper, "AGENTS.md"):
            self.write(rel, (self.vault / rel).read_bytes().replace(b"\n", b"\r\n"))
        found = self.found(state.uninstall_managed(self.vault))
        self.assertEqual([found[rel] for rel in (CHECKER, helper, "AGENTS.md")], ["modified_by_user", "identical", "identical"])
        (self.vault / state.STATE_REL).unlink()
        self.assertEqual(self.found(state.uninstall_managed(self.vault))[CHECKER], "identical")

    def test_a_clone_with_other_line_ends_is_not_edited(self) -> None:
        self.install()
        older, edited = f"{VAULT_SCRIPTS}/vault_paths.py", f"{VAULT_SCRIPTS}/vault_ssot.py"
        self.write(older, b"# only the record knows\n# this content\n")
        with mock.patch.object(state, "_known_content", return_value="identical"):
            state.record_install_state(self.vault, engine_version="0.1.0")
        managed = self.engine_files()
        for rel in sorted(managed):  # as git writes them with core.autocrlf=true
            self.write(rel, (self.vault / rel).read_bytes().replace(b"\n", b"\r\n"))
        status = state.diagnose_install_state(self.vault)
        self.assertEqual((status["status"], status["managed_intact"], status["managed_modified"]), ("clean", len(managed), 0))
        self.append(edited)
        self.assertEqual(state.diagnose_install_state(self.vault)["near_misses"], [{"path": edited, "mismatch": "sha256_mismatch"}])
        planned = {item["path"]: (item["found"], item["action"]) for item in state.copy_commit_check(self.vault)["files"]}
        self.assertEqual([planned[rel] for rel in (older, edited)], [("recorded", "update"), ("modified_by_user", "keep")])
        report = state.uninstall_managed(self.vault, apply=True)
        self.assertEqual([self.found(report)[rel] for rel in (older, edited)], ["recorded", "modified_by_user"])
        self.assertEqual(self.engine_files(), {edited})

    def test_line_ends_count_in_a_binary_file(self) -> None:
        for recorded, now, same in ((b"a\nb\n", b"a\r\nb\r\n", True), (b"a\r\nb\r\n", b"a\nb\n", True), (b"a\n", b"a\n\n", False),
                                    (b"\0a\n", b"\0a\n", True), (b"\0a\n", b"\0a\r\n", False), (b"\0a\r\n", b"\0a\n", False)):
            with self.subTest(recorded=recorded, now=now):
                self.assertEqual(state._as_recorded(now, hashlib.sha256(recorded).hexdigest()), same)

    def test_agents_md_is_known_by_the_name_of_its_vault(self) -> None:
        def found() -> str:
            return self.found(state.uninstall_managed(self.vault))["AGENTS.md"]

        config = json.loads((self.vault / "00-meta/vault-config.json").read_text(encoding="utf-8"))
        claude_md = (self.vault / "CLAUDE.md").read_bytes()
        self.assertEqual((config["vault_name"], found()), ("TestVault", "identical"))
        self.write("AGENTS.md", (self.vault / "AGENTS.md").read_bytes().replace(b"# TestVault", "# 연구볼트".encode(), 1))
        self.assertEqual(found(), "differs")
        self.write("CLAUDE.md", claude_md.replace(b"# TestVault", "# 연구볼트".encode(), 1))
        self.assertEqual(found(), "identical")
        self.write("CLAUDE.md", claude_md)
        self.write("00-meta/vault-config.json", json.dumps({**config, "vault_name": "연구볼트"}))
        self.assertEqual(found(), "identical")

    def test_every_file_at_an_engine_path_can_be_named(self) -> None:
        named = [f"{HOOKS}/pre-commit", WORKFLOW_RULE, "AGENTS.md"]
        own_rule = ".claude/rules/vault-mine.md"
        for recorded in (True, False):
            with self.subTest(recorded=recorded):
                self.vault = self.new_vault(f"named-{recorded}")
                self.install()
                if recorded:
                    state.record_install_state(self.vault)
                for rel in named:  # the line that marks it as the plugin's file is gone
                    lines = (self.vault / rel).read_bytes().splitlines(keepends=True)
                    self.write(rel, b"".join(line for line in lines if b"agentic-vault:" not in line))
                self.write(own_rule, "# my own rule\n")

                planned = state.uninstall_managed(self.vault)
                self.assertEqual({self.found(planned)[rel] for rel in named}, {"missing_engine_stamp" if recorded else "not_ours"})
                self.assertEqual(sorted(planned["removable_if_named"]), sorted(named))
                hint = next(line for line in state.removal_text(planned) if "--remove-changed" in line)
                self.assertTrue(all(rel in hint for rel in named) and own_rule not in hint)
                with self.assertRaises(state.InstallStateError):
                    state.uninstall_managed(self.vault, apply=True, remove_changed=[own_rule])

                report = state.uninstall_managed(self.vault, apply=True, remove_changed=named)
                self.assertLessEqual(set(named), set(report["removed"]))
                self.assertEqual(self.engine_files(), {own_rule})

    def test_only_changed_engine_files_can_be_named(self) -> None:
        self.install()
        note = self.write("20-knowledge/concepts/Note.md", GOOD_NOTE.format(title="Note"))
        before = tree(self.vault)
        for name in ("20-knowledge/concepts/Note.md", "CLAUDE.md", "../outside.txt", f"{VAULT_SCRIPTS}/my_tool.py"):
            with self.subTest(name=name):
                code, out = run_cli("uninstall", "--vault", str(self.vault), "--apply", "--remove-changed", name)
                self.assertEqual(code, 2)
                self.assertIn("not_a_changed_engine_file", json.loads(out)["reason_code"])
        self.assertTrue(note.is_file())
        self.assertEqual(tree(self.vault), before)

    def test_a_manifest_cannot_add_paths(self) -> None:
        self.install()
        state.record_install_state(self.vault)
        outside = self.root / "outside.txt"
        outside.write_bytes(b"outside")
        note = self.write("20-knowledge/concepts/Note.md", GOOD_NOTE.format(title="Note"))
        tool = self.write(f"{VAULT_SCRIPTS}/my_tool.py", "print('mine')\n")
        path = self.vault / state.STATE_REL
        manifest = json.loads(path.read_text(encoding="utf-8"))
        names = ("20-knowledge/concepts/Note.md", "../outside.txt", "C:/outside.txt", f"{VAULT_SCRIPTS}/my_tool.py",
                 f"{VAULT_SCRIPTS}/../../20-knowledge/concepts/Note.md")
        for name, target in zip(names, (note, outside, outside, tool, note)):
            manifest["entries"].append({"path": name, "ownership": "managed",
                                        "sha256": hashlib.sha256(target.read_bytes()).hexdigest()})
        manifest["manifest_sha256"] = state._canonical_manifest_sha256(manifest)
        path.write_text(json.dumps(manifest), encoding="utf-8")

        report = state.uninstall_managed(self.vault, apply=True)

        self.assertEqual({self.found(report)[name] for name in names}, {"not_managed_surface"})
        self.assertTrue(note.is_file() and outside.is_file() and tool.is_file())
        self.assertFalse((self.vault / CHECKER).exists())

    def test_an_absolute_path_in_a_manifest_deletes_nothing_outside(self) -> None:
        self.install()
        state.record_install_state(self.vault)
        outside = self.root / "outside.txt"
        outside.write_bytes(b"outside")
        name = outside.as_posix()
        path = self.vault / state.STATE_REL
        manifest = json.loads(path.read_text(encoding="utf-8"))
        manifest["entries"].append({"path": name, "ownership": "managed", "sha256": hashlib.sha256(b"outside").hexdigest()})
        manifest["manifest_sha256"] = state._canonical_manifest_sha256(manifest)
        path.write_text(json.dumps(manifest), encoding="utf-8")

        report = state.uninstall_managed(self.vault, apply=True)

        self.assertTrue(outside.is_file())
        if name.startswith("/"):    # No release writes such a path: the record is refused before anything is deleted.
            self.assertEqual(report["removed"], [])
            self.assertTrue((self.vault / CHECKER).is_file())
        else:
            self.assertEqual(self.found(report)[name], "not_managed_surface")
            self.assertFalse((self.vault / CHECKER).exists())

    def test_an_older_record_does_not_vouch_for_an_edited_file(self) -> None:
        self.append(WORKFLOW_RULE)
        with mock.patch.object(state, "_known_content", return_value="identical"):
            state.record_install_state(self.vault)
        path = self.vault / state.STATE_REL
        manifest = json.loads(path.read_text(encoding="utf-8"))
        del manifest["content_checked"]
        manifest["manifest_sha256"] = state._canonical_manifest_sha256(manifest)
        path.write_text(json.dumps(manifest), encoding="utf-8")

        report = state.uninstall_managed(self.vault, apply=True)

        self.assertEqual(self.found(report)[WORKFLOW_RULE], "differs")
        self.assertTrue((self.vault / WORKFLOW_RULE).is_file())
        self.assertTrue(path.is_file())

    def test_a_script_that_a_hook_still_calls_stays(self) -> None:
        guard, parser = f"{VAULT_SCRIPTS}/deny-guard.py", f"{VAULT_SCRIPTS}/ps-parse.ps1"
        for rel in (guard, parser):
            self.write(rel, state._bundled_bytes(rel))
        settings = ".claude/settings.local.json"
        self.write(settings, lf(ROOT / "assets/adapters/deny-guard/settings-hooks.json"))

        report = state.uninstall_managed(self.vault, apply=True)
        self.assertEqual({self.found(report)[rel] for rel in (guard, parser)}, {"called_by_settings"})
        self.assertTrue((self.vault / guard).is_file() and (self.vault / parser).is_file())

        # A permission rule names the script too, but it starts nothing.
        self.write(settings, json.dumps({"permissions": {"allow": [f"Bash(python {guard}*)"]}}))
        self.assertEqual(sorted(state.uninstall_managed(self.vault, apply=True)["removed"]), [guard, parser])
        self.assertTrue((self.vault / settings).is_file())

    def test_a_hook_of_the_user_that_calls_an_engine_copy_keeps_the_scripts(self) -> None:
        self.install_full_set()
        command = "python 00-meta\\scripts\\vault_recall.py"
        self.write(".claude/settings.json", json.dumps({"hooks": {"Stop": [{"hooks": [{"type": "command", "command": command}]}]}}))
        before = {rel for rel in self.engine_files() if rel.endswith(".py")}
        for remove in (state.remove_unneeded, state.uninstall_managed):
            remove(self.vault, apply=True)
            self.assertEqual({rel for rel in self.engine_files() if rel.endswith(".py")}, before)
        self.assertFalse((self.vault / HOOKS / "pre-commit").exists())

    def test_a_hook_that_names_a_script_without_its_folder_keeps_the_scripts(self) -> None:
        self.install_full_set()
        script = f"{VAULT_SCRIPTS}/vault_doctor.py"
        for command, kept in (
            ("cd 00-meta/scripts && python vault_doctor.py --vault ../..", True),
            ("cd 00-meta/scripts\nvault_doctor.py --vault ../..", True),
            ("cd 00-meta\\scripts; python -m Vault_Doctor", True),
            ('python "${CLAUDE_PLUGIN_ROOT}/skills/agentic-vault/scripts/vault_doctor.py" --vault .', False),
            ("python tools/my_vault_doctor.py", False),
        ):
            with self.subTest(command=command):
                hook = {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": command}]}]}}
                self.write(".claude/settings.json", json.dumps(hook))
                for remove in (state.remove_unneeded, state.uninstall_managed):
                    report = remove(self.vault)
                    self.assertEqual(self.found(report)[script], "called_by_settings" if kept else "identical")
                    self.assertEqual(script in report["removable"], not kept)

    def test_a_server_in_mcp_json_that_starts_a_copy_is_named_before_the_list(self) -> None:
        self.install_full_set()
        script = f"{VAULT_SCRIPTS}/vault_mcp_server.py"
        plugin = "/plugins/agentic-vault/skills/agentic-vault/scripts/vault_mcp_server.py"

        def configure(*args: str) -> None:
            server = {"command": "python", "args": [*args, "--vault", "."], "env": {"VAULT_STATE": "1"}}
            self.write(".mcp.json", json.dumps({"mcpServers": {"vault": server}}))

        silent = [lambda: None, lambda: self.write(".mcp.json", "{"), lambda: self.write(".mcp.json", "[]"), lambda: configure(plugin)]
        for number, prepare in enumerate(silent):
            with self.subTest(silent=number):
                prepare()
                for command in ("remove-unneeded", "uninstall"):
                    self.assertNotIn(".mcp.json", run_cli(command, "--vault", str(self.vault), "--format", "text")[1])

        for path in (script, script.replace("/", "\\"), f"{self.vault.as_posix()}/{script}"):
            configure(path)
            before = (self.vault / ".mcp.json").read_bytes()
            for command in ("remove-unneeded", "uninstall"):
                with self.subTest(path=path, command=command):
                    report = json.loads(run_cli(command, "--vault", str(self.vault))[1])
                    self.assertEqual(report["named_in_mcp_json"], [script])
                    self.assertIn(script, report["removable"])
                    first = run_cli(command, "--vault", str(self.vault), "--format", "text")[1].splitlines()[0]
                    self.assertIn(script, first)
                    self.assertIn("지우면 이 파일을 실행하는 MCP 서버가 시작되지 않을 수 있습니다", first)
        first = run_cli("remove-unneeded", "--vault", str(self.vault), "--apply", "--format", "text")[1].splitlines()[0]
        self.assertIn("엔진 파일을 지웠으므로", first)
        self.assertFalse((self.vault / script).exists())
        self.assertEqual((self.vault / ".mcp.json").read_bytes(), before)
        # Nothing that the server needs is left to remove.
        self.assertNotIn(".mcp.json", run_cli("uninstall", "--vault", str(self.vault), "--format", "text")[1])

    def test_the_retired_command_stays_and_is_named(self) -> None:
        self.install()
        rel = state.RETIRED_COMMAND_REL
        self.assertNotIn(rel, run_cli("uninstall", "--vault", str(self.vault), "--format", "text")[1])
        command = self.write(rel, "<!-- agentic-vault:adapter aside-repl engine=0.53.0 -->\nsteps\n")
        for apply in ((), ("--apply",)):
            code, out = run_cli("uninstall", "--vault", str(self.vault), "--format", "text", *apply)
            self.assertEqual(code, 0)
            self.assertIn(f"    - {rel}", out.splitlines())
            self.assertIn("이전 버전이 복사하던 명령 파일", out)
        self.assertTrue(command.is_file())
        self.assertFalse((self.vault / CHECKER).exists())

    def test_an_unreadable_record_is_named_with_the_way_out(self) -> None:
        self.install()
        state.record_install_state(self.vault)
        edited = [CHECKER, WORKFLOW_RULE, "AGENTS.md", f"{HOOKS}/pre-push", f"{VAULT_SCRIPTS}/vault_paths.py"]
        for rel in edited:
            self.append(rel)
        record = self.write(state.STATE_REL, b"<<<<<<< HEAD\n" + (self.vault / state.STATE_REL).read_bytes())
        before = tree(self.vault)
        code, out = run_cli("uninstall", "--vault", str(self.vault), "--apply", "--format", "text")
        self.assertEqual((code, tree(self.vault)), (2, before))
        for part in (state.STATE_REL, "이 기록 파일을 지우고 같은 명령을 다시 실행하세요", "내용을 고친 파일은 남깁니다"):
            self.assertIn(part, out)

        record.unlink()  # what the text says is true
        self.assertEqual(run_cli("uninstall", "--vault", str(self.vault), "--apply")[0], 0)
        self.assertEqual(self.engine_files(), set(edited))
        for rel in edited:
            self.assertEqual(tree(self.vault)[rel], before[rel])

    def test_linked_folders_and_hard_links_are_never_followed(self) -> None:
        for folder in (VAULT_SCRIPTS, ".claude/rules"):
            with self.subTest(folder=folder):
                self.vault = self.new_vault(f"vault-{folder.rpartition('/')[2]}")
                self.install()
                target = self.move_behind_link(folder)
                (target / "vault_paths.py").write_bytes(b"# an edited file\n")
                before = tree(target)
                self.install()
                state.remove_unneeded(self.vault, apply=True)
                state.record_install_state(self.vault)
                report = state.uninstall_managed(self.vault, apply=True)
                self.assertEqual(tree(target), before)
                self.assertFalse([rel for rel in report["removed"] if rel.startswith(folder)])

        self.vault = self.new_vault("hard-link")
        self.install()
        helper = f"{VAULT_SCRIPTS}/vault_paths.py"
        os.link(self.vault / helper, self.root / "second-name.py")
        self.assertEqual(self.found(state.uninstall_managed(self.vault, apply=True))[helper], "unsafe_path")
        self.assertTrue((self.vault / helper).is_file())

    def test_a_linked_folder_is_named_instead_of_files_that_were_not_seen(self) -> None:
        folders = (".claude", ".claude/rules", ".claude/commands", VAULT_SCRIPTS, HOOKS, f"{VAULT_SCRIPTS}/resources")
        for number, (folder, recorded) in enumerate((folder, recorded) for folder in folders for recorded in (True, False)):
            with self.subTest(folder=folder, recorded=recorded):
                self.vault = self.new_vault(f"linked-{number}")
                self.install()
                (self.vault / ".claude/commands").mkdir()
                if folder == ".claude/commands":
                    self.write(state.RETIRED_COMMAND_REL, "steps\n")
                if recorded:
                    state.record_install_state(self.vault)
                target = self.move_behind_link(folder)
                before = tree(target)
                for apply in ((), ("--apply",)):
                    report = json.loads(run_cli("uninstall", "--vault", str(self.vault))[1])
                    self.assertEqual(report["linked_folders"], [folder])
                    self.assertFalse([item["path"] for item in report["files"] if item["path"].startswith(f"{folder}/")])
                    code, out = run_cli("uninstall", "--vault", str(self.vault), "--format", "text", *apply)
                    self.assertEqual(code, 0)
                    self.assertEqual([line for line in out.splitlines() if "링크여서 열지 않은 폴더" in line],
                                     [f"링크여서 열지 않은 폴더: {folder}. 복사한 파일이 남아 있을 수 있으니 직접 확인하세요."])
                    self.assertNotIn(f"{folder}/", out)
                    self.assertNotIn(state.RETIRED_COMMAND_REL, out)
                    self.assertEqual("링크를 없앤 뒤 다시 실행하세요" in out, recorded and folder != ".claude/commands")
                self.assertEqual(tree(target), before)

                self.move_back(folder, target)  # what the text says is true
                out = run_cli("uninstall", "--vault", str(self.vault), "--apply", "--format", "text")[1]
                self.assertNotIn("링크", out)
                self.assertEqual(state.RETIRED_COMMAND_REL in out, folder == ".claude/commands")
                self.assertEqual(self.engine_files(), set())
                self.assertFalse((self.vault / state.STATE_REL).exists())

    def test_a_linked_00_meta_is_named_and_no_record_is_blamed(self) -> None:
        for recorded in (True, False):
            with self.subTest(recorded=recorded):
                self.vault = self.new_vault(f"meta-{recorded}")
                self.install()
                if recorded:
                    state.record_install_state(self.vault)
                target = self.move_behind_link("00-meta")
                before = tree(self.vault), tree(target)
                code, out = run_cli("uninstall", "--vault", str(self.vault), "--apply", "--format", "text")
                self.assertEqual((code, (tree(self.vault), tree(target))), (2, before))
                self.assertIn("00-meta가 링크여서 열지 않았고 아무것도 지우지 않았습니다", out)
                self.assertIn("링크를 실제 폴더로 바꾸고 같은 명령을 다시 실행하세요", out)
                self.assertNotIn("기록 파일", out)

                self.move_back("00-meta", target)  # what the text says is true
                self.assertEqual(run_cli("uninstall", "--vault", str(self.vault), "--apply")[0], 0)
                self.assertEqual(self.engine_files(), set())

    def test_a_record_that_stays_is_named_and_goes_with_the_last_file(self) -> None:
        call = ("uninstall", "--vault", str(self.vault), "--format", "text")
        record = self.vault / state.STATE_REL
        self.install()
        state.record_install_state(self.vault)
        going = f"  설치 기록(이 기록으로 확인할 엔진 파일이 남지 않으므로 함께 지움)\n    - {state.STATE_REL}\n"
        self.assertIn(going, run_cli(*call)[1])
        self.append(WORKFLOW_RULE)
        for apply in ((), ("--apply",)):
            out = run_cli(*call, *apply)[1]
            self.assertEqual([line for line in out.splitlines() if state.STATE_REL in line], [
                f"설치 기록 {state.STATE_REL}도 남습니다. 남는 플러그인 파일까지 모두 지워지면 이 명령이 기록도 지웁니다."])
            self.assertTrue(record.is_file())
        out = run_cli(*call, "--apply", "--remove-changed", WORKFLOW_RULE)[1]
        self.assertTrue(out.startswith("지운 파일 2개\n"), out)
        self.assertIn(going, out)
        self.assertFalse(record.exists())
        removal = (ROOT / "README.md").read_text(encoding="utf-8").split("\n## 제거하기\n", 1)[1].split("\n## ", 1)[0]
        self.assertIn("설치 기록 파일(이 기록으로 확인할 엔진 파일이 하나라도 남으면 함께 남고, 출력이 알려 준다)", removal)

        self.vault = self.new_vault("edited-before")
        call = ("uninstall", "--vault", str(self.vault), "--format", "text")
        self.install()
        self.append(WORKFLOW_RULE)
        state.record_install_state(self.vault)
        out = run_cli(*call, "--apply")[1]
        self.assertIn(going, out)
        self.assertIn(WORKFLOW_RULE, out.split("남는 파일", 1)[1])
        self.assertEqual([(self.vault / rel).exists() for rel in (state.STATE_REL, WORKFLOW_RULE)], [False, True])

    def test_a_temporary_file_of_a_copy_that_was_killed_is_named_as_such(self) -> None:
        self.install()
        left = [Path(state._stage_bytes(self.vault, rel, b"half a file")[0]).name for rel in (CHECKER, f"{HOOKS}/pre-commit")]
        own = self.write(f"{VAULT_SCRIPTS}/own.tmp", "mine\n")
        report = state.uninstall_managed(self.vault, apply=True)
        found = self.found(report)
        rels = [f"{VAULT_SCRIPTS}/{left[0]}", f"{HOOKS}/{left[1]}"]
        self.assertEqual([found[rel] for rel in rels], ["unfinished_copy"] * 2)
        self.assertEqual(found[f"{VAULT_SCRIPTS}/{own.name}"], "not_ours")
        self.assertTrue(all((self.vault / rel).is_file() for rel in rels))
        self.assertIn("  복사하다 끊겨 남은 임시 파일. 직접 지워도 됨\n", "\n".join(state.removal_text(report)) + "\n")

    def test_a_record_with_a_hash_or_a_path_that_cannot_be_counts_as_changed(self) -> None:
        self.install()
        state.record_install_state(self.vault)
        path = self.vault / state.STATE_REL
        record = json.loads(path.read_text(encoding="utf-8"))
        del record["manifest_sha256"]
        for entry in record["entries"]:
            entry["sha256"] = [entry["sha256"]]
        for name in (None, f"{VAULT_SCRIPTS}/a\0b.py", "a\0b/c.py"):
            with self.subTest(path=name):
                if name:
                    record["entries"][0]["path"] = name
                path.write_text(json.dumps(record), encoding="utf-8")
                self.assertEqual(state.diagnose_install_state(self.vault)["status"], "drift_detected")
                self.assertIn(run_cli("uninstall", "--vault", str(self.vault))[0], (0, 2))

    def test_a_file_that_changes_between_the_plan_and_its_deletion_stays(self) -> None:
        self.install()
        real = state._plan_removal

        def plan(*args) -> list[dict]:
            files = real(*args)
            self.append(CHECKER)
            return files
        with mock.patch.object(state, "_plan_removal", side_effect=plan):
            report = state.uninstall_managed(self.vault, apply=True)
        self.assertEqual((self.found(report)[CHECKER], report["reason_code"]), ("changed_before_unlink", "partly_removed"))
        self.assertNotIn(CHECKER, report["removed"])
        self.assertTrue((self.vault / CHECKER).read_bytes().endswith(b"# my own line\n"))

    def test_the_lines_of_claude_md_are_listed_and_not_edited(self) -> None:
        self.append("CLAUDE.md", "\nSee .claude/rules/vault-linking.md first.\nNothing here.\n")
        before = (self.vault / "CLAUDE.md").read_bytes()
        lines = before.decode("utf-8").splitlines()
        report = state.uninstall_managed(self.vault, apply=True)["after_removal"]
        listed = {item["line"]: item["names"] for item in report["claude_md_lines"]}
        self.assertEqual(listed[len(lines) - 1], ["vault-linking.md"])
        self.assertEqual(sorted(listed), [
            number for number, line in enumerate(lines, 1) if ".claude/rules/vault-" in line or "AGENTS.md" in line])
        self.assertEqual((self.vault / "CLAUDE.md").read_bytes(), before)

    def test_the_text_names_what_is_removed_kept_and_switched_off(self) -> None:
        self.install()
        self.append(WORKFLOW_RULE)
        planned = run_cli("uninstall", "--vault", str(self.vault), "--format", "text")[1]
        self.assertIn(CHECKER, planned)
        self.assertIn("아직 지우지 않았습니다", planned)
        self.assertTrue((self.vault / CHECKER).is_file())
        applied = run_cli("uninstall", "--vault", str(self.vault), "--apply", "--format", "text")[1]
        for part in (CHECKER, WORKFLOW_RULE, "--remove-changed", "커밋할 때 노트를 검사하지 않습니다",
                     "원격 push를 막지 않습니다", "CLAUDE.md에서 지운 파일을 가리키는 줄"):
            self.assertIn(part, applied)


class OldVaultTests(VaultCase):
    """A vault that got every helper from an earlier release and no record."""

    def test_the_extra_files_are_offered_and_only_known_content_goes(self) -> None:
        self.install_full_set()
        extra = {rel for rel in self.engine_files() if rel.startswith(VAULT_SCRIPTS)} - set(NEEDED)
        self.assertGreater(len(extra), 50)
        edited, mine = f"{VAULT_SCRIPTS}/vault_recall.py", f"{VAULT_SCRIPTS}/vault_my_own.py"
        self.append(edited)
        self.write(mine, "print('mine')\n")

        checked = self.install()
        self.assertEqual((checked["status"], set(checked["unneeded"])), ("up_to_date", extra))
        planned = state.remove_unneeded(self.vault)
        self.assertEqual((planned["status"], set(planned["removable"])), ("dry_run", extra - {edited}))
        self.assertLessEqual(extra, self.engine_files())

        state.record_install_state(self.vault)
        report = state.remove_unneeded(self.vault, apply=True)
        self.assertEqual(set(report["removed"]), extra - {edited})
        self.assertEqual(report["preserved"], [{"path": edited, "reason": "differs"}])
        self.assertEqual({rel for rel in self.engine_files() if rel.startswith(VAULT_SCRIPTS)}, {*NEEDED, edited, mine})
        self.assertEqual(state.diagnose_install_state(self.vault)["status"], "clean")

        self.assertEqual(state.remove_unneeded(self.vault, apply=True, remove_changed=[edited])["removed"], [edited])
        with self.assertRaises(state.InstallStateError):
            state.remove_unneeded(self.vault, apply=True, remove_changed=[CHECKER])

    def test_a_record_that_could_not_be_changed_is_repaired_by_the_next_run(self) -> None:
        self.install_full_set()
        state.record_install_state(self.vault)
        with refused("replace", lambda target: target == Path(state.STATE_REL).name):
            code, out = run_cli("remove-unneeded", "--vault", str(self.vault), "--apply")
        report = json.loads(out)
        self.assertEqual((code, report["status"], report["reason_code"], report["record"]), (1, "applied", "partly_removed", "failed"))
        self.assertGreater(len(report["removed"]), 50)
        self.assertIn(state.STATE_REL, "\n".join(state.removal_text(report)))
        self.assertEqual(state.diagnose_install_state(self.vault)["status"], "drift_detected")
        code, out = run_cli("remove-unneeded", "--vault", str(self.vault), "--apply")
        self.assertEqual((code, json.loads(out)["record"]), (0, "updated"))
        self.assertEqual(state.diagnose_install_state(self.vault)["status"], "clean")

    def test_an_empty_folder_that_was_not_emptied_here_stays(self) -> None:
        self.install_full_set()
        shutil.rmtree(self.vault / ".claude/rules")
        self.assertGreater(len(state.remove_unneeded(self.vault, apply=True)["removed"]), 50)
        self.assertTrue((self.vault / ".claude").is_dir())

    def test_uninstall_removes_the_whole_old_set(self) -> None:
        self.install_full_set()
        report = state.uninstall_managed(self.vault, apply=True)
        self.assertGreater(len(report["removed"]), 80)
        self.assertEqual(self.engine_files(), set())


@unittest.skipIf(shutil.which("git") is None, "git is not installed")
class GitVaultTests(VaultCase):
    def setUp(self) -> None:
        super().setUp()
        path = os.path.dirname(sys.executable) + os.pathsep + os.environ.get("PATH", "")
        environment = mock.patch.dict(os.environ, {"PATH": path})
        environment.start()
        self.addCleanup(environment.stop)

    def git(self, *args: str, folder: Path | None = None, check: bool = True) -> subprocess.CompletedProcess:
        result = subprocess.run(["git", *args], cwd=folder or self.vault, stdin=subprocess.DEVNULL, capture_output=True,
                                encoding="utf-8", errors="replace", timeout=300, check=False)
        if check:
            self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def init(self, folder: Path) -> None:
        self.git("init", "-q", ".", folder=folder)
        for key, value in (("user.name", "tester"), ("user.email", "t@example.invalid"), ("maintenance.auto", "false"),
                           ("gc.auto", "0"), ("core.autocrlf", "false")):
            self.git("config", key, value, folder=folder)

    def commit_note(self, title: str, text: str) -> subprocess.CompletedProcess:
        self.write(f"20-knowledge/concepts/{title}.md", text)
        self.git("add", "--", f"20-knowledge/concepts/{title}.md")
        return self.git("commit", "-q", "-m", title, check=False)

    def test_the_commit_check_works_with_the_short_list_and_can_be_removed(self) -> None:
        self.init(self.vault)
        text = (ROOT / "commands/vault-init.md").read_text(encoding="utf-8")
        self.write(".gitignore", re.search(r"```gitignore\n(.*?)```", text, re.DOTALL).group(1))
        self.git("add", "--", ".")
        self.git("commit", "-q", "-m", "first files")
        self.assertEqual(run_cli("copy-check", "--vault", str(self.vault), "--apply")[0], 0)
        self.assertEqual(self.git("config", "--get", "core.hooksPath", check=False).stdout, "")
        self.git("config", "core.hooksPath", HOOKS)
        self.assertEqual(run_cli("record", "--vault", str(self.vault))[0], 0)

        good = self.commit_note("Good note", GOOD_NOTE.format(title="Good note"))
        self.assertEqual(good.returncode, 0, good.stderr)
        bad = self.commit_note("Bad note", "# No front matter\n")
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("프런트매터", bad.stdout + bad.stderr)
        self.assertNotIn("__pycache__", self.git("status", "--porcelain", "--ignored", "-uall").stdout)

        report = json.loads(run_cli("uninstall", "--vault", str(self.vault))[1])["after_removal"]
        self.assertEqual((report["hooks_path"]["value"], report["hooks_path"]["action"]), (HOOKS, "would_unset"))
        self.assertEqual(self.git("config", "--local", "--get", "core.hooksPath").stdout.strip(), HOOKS)
        report = json.loads(run_cli("uninstall", "--vault", str(self.vault), "--apply")[1])["after_removal"]
        self.assertEqual((report["hooks_path"]["value"], report["hooks_path"]["action"]), (HOOKS, "unset"))
        self.assertEqual((report["commits_checked"], report["pushes_blocked"]), (False, False))
        self.assertEqual(self.git("config", "--local", "--get", "core.hooksPath", check=False).stdout, "")
        self.assertEqual(self.engine_files(), set())
        self.assertEqual(self.git("commit", "-q", "-m", "unchecked", check=False).returncode, 0)

    def test_another_hooks_path_is_named_and_kept(self) -> None:
        self.init(self.vault)
        self.install()
        for value, points_here, reason in ((".husky", False, "points_elsewhere"), (f"./{HOOKS}", True, "other_value")):
            with self.subTest(value=value):
                self.git("config", "core.hooksPath", value)
                setting = state.uninstall_managed(self.vault)["after_removal"]["hooks_path"]
                self.assertEqual((setting["value"], setting["points_here"], setting["action"], setting["reason"]),
                                 (value, points_here, "kept", reason))
        applied = run_cli("uninstall", "--vault", str(self.vault), "--apply", "--format", "text")[1]
        self.assertIn(f"core.hooksPath(./{HOOKS})", applied)
        self.assertIn("git config --local --unset-all core.hooksPath", applied)
        self.assertEqual(self.git("config", "--get", "core.hooksPath").stdout.strip(), f"./{HOOKS}")

    def test_the_command_for_a_kept_setting_removes_it(self) -> None:
        self.init(self.vault)
        self.install()
        settings, included = self.root / "global.cfg", self.root / "included.cfg"
        environment = mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(settings)})
        environment.start()
        self.addCleanup(environment.stop)
        self.git("config", "extensions.worktreeConfig", "true")
        self.git("config", "include.path", included.as_posix())
        real = state._git_text

        def without_scopes(vault: Path, *args: str) -> str | None:  # git before 2.26
            return None if "--show-scope" in args else real(vault, *args)

        for reason, place, ask in (
            ("global", ("--global",), real), ("worktree", ("--worktree",), real),
            ("other_file", ("--file", str(included)), real), ("other_file", ("--global",), without_scopes),
        ):
            with self.subTest(place=place[0], scopes=ask is real):
                self.git("config", *place, "core.hooksPath", HOOKS)
                with mock.patch.object(state, "_git_text", side_effect=ask):
                    report = state.uninstall_managed(self.vault)
                setting = report["after_removal"]["hooks_path"]
                self.assertEqual((setting["action"], setting["reason"], setting["points_here"]), ("kept", reason, True))
                self.assertIn(setting["command"], "\n".join(state.removal_text(report)))
                self.git(*shlex.split(setting["command"])[1:])
                self.assertEqual(self.git("config", "--get", "core.hooksPath", check=False).stdout, "")

    def test_a_git_that_gives_no_answer_is_named(self) -> None:
        self.init(self.vault)
        self.install()
        self.git("config", "core.hooksPath", HOOKS)
        with mock.patch("vault_commit.git_executable", return_value=None):
            planned = run_cli("uninstall", "--vault", str(self.vault), "--format", "text")
            applied = run_cli("uninstall", "--vault", str(self.vault), "--apply", "--format", "text")
        self.assertEqual((planned[0], applied[0]), (0, 1))
        for out in (planned[1], applied[1]):
            self.assertIn("core.hooksPath를 확인하지 못했습니다", out)
            self.assertIn("git config --local --unset-all core.hooksPath", out)
        self.assertFalse((self.vault / CHECKER).exists())
        self.assertEqual(self.git("config", "--get", "core.hooksPath").stdout.strip(), HOOKS)

    def test_a_record_that_cannot_be_removed_does_not_end_the_uninstall(self) -> None:
        self.init(self.vault)
        self.install()
        self.git("config", "core.hooksPath", HOOKS)
        state.record_install_state(self.vault)
        with refused("unlink", lambda target: target == Path(state.STATE_REL).name):
            code, out = run_cli("uninstall", "--vault", str(self.vault), "--apply")
        report = json.loads(out)
        self.assertEqual((code, report["status"], report["reason_code"], report["record"]), (1, "applied", "partly_removed", "failed"))
        self.assertLessEqual(set(NEEDED), set(report["removed"]))
        self.assertEqual(report["after_removal"]["hooks_path"]["action"], "unset")
        self.assertEqual(self.git("config", "--get", "core.hooksPath", check=False).stdout, "")
        text = "\n".join(state.removal_text(report))
        for part in (CHECKER, state.STATE_REL, "커밋할 때 노트를 검사하지 않습니다"):
            self.assertIn(part, text)

        code, out = run_cli("uninstall", "--vault", str(self.vault), "--apply")
        self.assertEqual((code, json.loads(out)["record"]), (0, "removed"))
        self.assertFalse((self.vault / state.STATE_REL).exists())

    def test_an_edited_hook_that_still_runs_without_its_checker_is_named(self) -> None:
        self.init(self.vault)
        self.install()
        self.append(f"{HOOKS}/pre-commit")
        self.git("config", "core.hooksPath", f"./{HOOKS}")
        report = state.uninstall_managed(self.vault, apply=True)
        self.assertEqual((report["after_removal"]["commits_checked"], report["after_removal"]["commits_may_fail"]), (False, True))
        self.assertIn("모든 커밋이 막힐 수 있습니다", "\n".join(state.removal_text(report)))
        self.assertNotEqual(self.commit_note("Good note", GOOD_NOTE.format(title="Good note")).returncode, 0)

        self.git("config", "core.hooksPath", HOOKS)
        report = state.uninstall_managed(self.vault, apply=True)["after_removal"]
        self.assertEqual((report["hooks_path"]["action"], report["commits_may_fail"]), ("unset", False))
        self.assertEqual(self.git("commit", "-q", "-m", "note", check=False).returncode, 0)

    def test_a_checker_behind_a_link_is_not_called_missing(self) -> None:
        self.init(self.vault)
        self.install()
        self.move_behind_link(VAULT_SCRIPTS)
        self.git("config", "core.hooksPath", f"./{HOOKS}")
        text = "\n".join(state.removal_text(state.uninstall_managed(self.vault, apply=True)))
        for part in ("모든 커밋이 막힐 수 있습니다", "커밋할 때 노트를 검사하지 않습니다", "원격 push를 막지 않습니다"):
            self.assertNotIn(part, text)
        self.assertNotEqual(self.commit_note("Bad note", "# No front matter\n").returncode, 0)  # it still runs
        self.git("config", "core.hooksPath", HOOKS)
        text = "\n".join(state.removal_text(state.uninstall_managed(self.vault, apply=True)))
        self.assertIn("커밋할 때 노트를 검사하지 않습니다", text)
        self.assertNotIn("더는 실행되지 않는 훅", text)

    def test_a_hook_of_the_user_that_stops_running_is_named(self) -> None:
        self.init(self.vault)
        self.install()
        self.git("config", "core.hooksPath", HOOKS)
        self.write(f"{HOOKS}/post-commit", "#!/bin/sh\necho mine\n")
        report = state.uninstall_managed(self.vault, apply=True)["after_removal"]
        self.assertEqual(report["hooks_no_longer_run"], [f"{HOOKS}/post-commit"])
        self.assertTrue((self.vault / HOOKS / "post-commit").is_file())

    def test_a_repository_around_the_vault_gets_its_own_hooks_back(self) -> None:
        project = self.root / "project"
        project.mkdir()
        self.init(project)
        self.vault = self.new_vault("project/notes")
        self.install()
        for value, points_here, action, reason in (
            (HOOKS, False, "kept", "folder_missing"),           # what earlier versions wrote
            (f"./notes/{HOOKS}", True, "kept", "other_value"),
            (f"notes/{HOOKS}", True, "unset", None),            # what /vault-init writes for a vault below the top
        ):
            with self.subTest(value=value):
                self.git("config", "core.hooksPath", value)
                setting = state.uninstall_managed(self.vault, apply=True)["after_removal"]["hooks_path"]
                self.assertEqual((setting["value"], setting["points_here"], setting["action"], setting["reason"]),
                                 (value, points_here, action, reason))
        self.assertEqual(self.git("config", "--get", "core.hooksPath", check=False).stdout, "")

    def test_the_value_of_earlier_versions_gets_a_command_only_when_no_vault_uses_it(self) -> None:
        project = self.root / "project"
        project.mkdir()
        self.init(project)
        self.vault = self.new_vault("project/notes")
        self.install()
        environment = mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(self.root / "global.cfg")})
        environment.start()
        self.addCleanup(environment.stop)

        def answer() -> tuple[dict, str]:
            report = state.uninstall_managed(self.vault)
            return report["after_removal"]["hooks_path"], "\n".join(state.removal_text(report))

        for place in ("--local", "--global"):
            with self.subTest(place=place):
                self.git("config", place, "core.hooksPath", HOOKS)
                setting, text = answer()
                self.assertEqual((setting["action"], setting["reason"]), ("kept", "folder_missing"))
                self.assertEqual(setting["command"], f"git config {place} --unset-all core.hooksPath")
                self.assertIn(setting["command"], text)
                self.assertIn(".git/hooks의 훅이 실행되지 않습니다", text)
                self.assertEqual("다른 저장소에도 적용될 수 있으니" in text, place == "--global")
                self.git(*shlex.split(setting["command"])[1:])
                self.assertEqual(self.git("config", "--get", "core.hooksPath", check=False).stdout, "")

        def kept_without_a_command(value: str) -> str:
            self.git("config", "core.hooksPath", value)
            setting, text = answer()
            self.assertEqual((setting["action"], setting["reason"], setting["command"]), ("kept", "points_elsewhere", None))
            self.assertIn("이 볼트의 훅 폴더를 가리키지 않아 그대로 둡니다", text)
            self.assertNotIn("--unset-all", text)
            return text

        kept_without_a_command(".husky")
        kept_without_a_command("notes/.husky/_")
        self.git("commit", "-q", "--allow-empty", "-m", "first", folder=project)
        self.git("worktree", "add", "-q", "--detach", str(self.root / "linked"), folder=project)
        (self.root / "linked" / HOOKS).mkdir(parents=True)  # a vault at the top of a linked folder
        self.assertIn((self.root / "linked").as_posix(), kept_without_a_command(HOOKS))
        shutil.rmtree(self.root / "linked/00-meta")
        (project / HOOKS).mkdir(parents=True)               # a vault at the top of this repository
        kept_without_a_command(HOOKS)

    def test_an_edited_merge_hook_that_stays_alone_is_named(self) -> None:
        self.init(self.vault)
        self.install()
        self.append(f"{HOOKS}/pre-merge-commit")
        self.git("config", "core.hooksPath", f"./{HOOKS}")
        report = state.uninstall_managed(self.vault, apply=True)
        after = report["after_removal"]
        self.assertEqual((after["commits_checked"], after["commits_may_fail"], after["merges_may_fail"]), (False, False, True))
        self.assertIn("git merge가 만드는 커밋이 막힙니다", "\n".join(state.removal_text(report)))
        self.git("commit", "-q", "--allow-empty", "-m", "a commit passes")
        self.git("branch", "side")
        for branch, name in (("side", "one"), ("-", "two")):
            self.git("checkout", "-q", branch)
            self.assertEqual(self.commit_note(name, GOOD_NOTE.format(title=name)).returncode, 0)
        self.assertNotEqual(self.git("merge", "-q", "--no-edit", "side", check=False).returncode, 0)
        self.git("config", "--unset", "core.hooksPath")
        self.assertFalse(state.uninstall_managed(self.vault)["after_removal"]["merges_may_fail"])

    def test_the_check_of_a_linked_folder_stays_on_until_its_own_removal(self) -> None:
        main, linked = self.vault, self.root / "linked"
        self.init(main)
        self.install()
        self.git("add", "--", ".")
        self.git("commit", "-q", "-m", "first files")
        self.git("config", "core.hooksPath", HOOKS)
        self.git("worktree", "add", "-q", str(linked), "-b", "linked")

        for apply in (False, True):
            report = state.uninstall_managed(main, apply=apply)
            setting = report["after_removal"]["hooks_path"]
            self.assertEqual((setting["action"], setting["reason"]), ("kept", "other_folders"))
            self.assertEqual([Path(folder) for folder in setting["other_folders"]], [linked])
            text = "\n".join(state.removal_text(report))
            self.assertIn(setting["other_folders"][0], text)
            self.assertIn(setting["command"], text)
        self.vault = linked
        self.assertNotEqual(self.commit_note("Bad note", "# No front matter\n").returncode, 0)

        setting = state.uninstall_managed(linked, apply=True)["after_removal"]["hooks_path"]
        self.assertEqual((setting["action"], setting["other_folders"]), ("unset", []))
        self.assertEqual(self.git("config", "--get", "core.hooksPath", folder=main, check=False).stdout, "")

    def test_folders_that_share_the_hook_files_themselves_are_named(self) -> None:
        self.init(self.vault)
        self.install()
        self.git("commit", "-q", "--allow-empty", "-m", "start")
        self.git("config", "core.hooksPath", (self.vault / HOOKS).as_posix())
        self.git("worktree", "add", "-q", str(self.root / "linked"), "-b", "linked")
        report = state.uninstall_managed(self.vault, apply=True)
        setting = report["after_removal"]["hooks_path"]
        self.assertEqual([Path(folder) for folder in setting["other_folders"]], [self.root / "linked"])
        self.assertIn(f"다른 작업 폴더도 커밋을 검사하지 않습니다: {setting['other_folders'][0]}", "\n".join(state.removal_text(report)))

    def test_the_short_list_gives_the_output_of_the_full_set_with_every_option_on(self) -> None:
        self.init(self.vault)
        config_path = self.vault / "00-meta/vault-config.json"
        config = json.loads(config_path.read_text(encoding="utf-8"))
        config.update({
            "stale_days": 1, "checked_at_stale_days": 1, "checked_at_annual_rollover": True, "index_scopes": ["20-knowledge"],
            "ssot_note": "00-meta/facts.md", "ssot_facts": [{"label": "Founded", "pattern": r"Founded: (\d{4})"}],
            "sync_conflict_check": True, "sync_conflict_patterns": ["*(copy)*"], "checkpoint_drift_check": True,
            "anchor_drift_threshold": 1, "staged_growth_check": "warn", "staged_growth_max_tokens": 1,
            "exclude_retired_from_active_checks": True, "handoff_note": "00-meta/handoff.md",
            "warning_policy": {"levels": {"invalid-date": "fatal"},
                               "certificate": vault_warning_policy.build_promotion_certificate()},
        })
        config_path.write_text(json.dumps(config, ensure_ascii=False), encoding="utf-8")
        note = GOOD_NOTE.format(title="Old").replace("2026-12-31", "2020-01-01")
        self.write("00-meta/facts.md", note + "\nFounded: 1999\n")
        self.write("00-meta/handoff.md", note)
        self.write("20-knowledge/concepts/Old.md", note + "\nFounded: 2001\n\n[[Nowhere]]\n")
        self.write("20-knowledge/concepts/Old (copy).md", note)
        self.write("20-knowledge/concepts/Dated.md", note.replace("created: 2020-01-01", "created: 2020-13-01"))
        self.git("add", "--", ".")
        self.install()

        def outputs() -> list[tuple]:
            seen = []
            for args in (["--staged"], ["--worktree-heads", "--json-summary", "--output", "00-meta/health-report.md"]):
                result = subprocess.run([sys.executable, "-B", "-X", "utf8", CHECKER, "--vault", ".", *args], cwd=self.vault,
                                        capture_output=True, encoding="utf-8", timeout=300, check=False)
                seen.append((result.returncode, without_clock(result.stdout), without_clock(result.stderr)))
            seen.append(without_clock((self.vault / "00-meta/health-report.md").read_text(encoding="utf-8")))
            return seen

        short = outputs()
        self.install_full_set()
        self.assertGreater(len(state.remove_unneeded(self.vault)["removable"]), 50)
        self.assertEqual(outputs(), short)
        self.assertEqual([code for code, *_ in short[:2]], [1, 1])  # the promoted warning blocks in both modes
        self.assertIn("invalid-date", short[0][1] + short[0][2])
        self.assertIn("Founded", short[2])
        self.assertIn("(copy)", short[2])
        self.assertNotIn("Traceback", short[0][2] + short[1][2])


class CommandTextTests(VaultCase):
    """The commands and the README name subcommands and options that exist, in the right order."""

    def calls(self, name: str) -> list[list[str]]:
        text = (ROOT / name).read_text(encoding="utf-8")
        return [shlex.split(match.replace('"PATH"', "."))
                for match in re.findall(r"vault_install_state\.py\"? ((?:[a-z-]+) --vault [^`\n]+)", text)]

    def test_the_documented_commands_run(self) -> None:
        for name, wanted in (("commands/vault-init.md", {"copy-check", "record"}),
                             ("commands/vault-upgrade.md", {"copy-check", "remove-unneeded", "record"}),
                             ("commands/vault-doctor.md", {"uninstall"}), ("README.md", {"uninstall"})):
            calls = self.calls(name)
            self.assertEqual({call[0] for call in calls}, wanted, name)
            for call in calls:
                with self.subTest(document=name, call=call):
                    call[call.index("--vault") + 1] = str(self.vault)
                    self.assertEqual(run_cli(*call)[0], 0)

    def test_the_documents_describe_the_comparison_and_the_certificate(self) -> None:
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("스탬프 번호만 보지 않고 내용을 비교한다", readme)
        removal = readme.split("\n## 제거하기\n", 1)[1].split("\n## ", 1)[0]
        guide = (ROOT / "docs/codex.md").read_text(encoding="utf-8")
        for text in (removal, guide):
            self.assertIn("codex plugin list", text)
        self.assertNotIn("남길 때는 이유와 지우는 명령을 알려 준다", removal)  # not for the value of another tool
        self.assertIn("`.mcp.json`", removal)

        bound = re.findall(r"'(\w+\.py)'", inspect.getsource(vault_warning_policy.checker_sha256))
        self.assertNotIn("vault_healthcheck.py", bound)
        upgrade = (ROOT / "commands/vault-upgrade.md").read_text(encoding="utf-8")
        self.assertIn("출력에 `.mcp.json`이 나오면", upgrade)
        self.assertIn(f"인증서는 검사기 파일 {len(bound)}개와\n`resources/lint-benign-v1.json`의 바이트만 묶으므로", upgrade)

        def certificate() -> str:
            result = subprocess.run([sys.executable, "-B", f"{VAULT_SCRIPTS}/vault_warning_policy.py", "--certificate"],
                                    cwd=self.vault, capture_output=True, encoding="utf-8", timeout=300, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            return result.stdout

        self.install()
        before = certificate()
        self.write(CHECKER, re.sub(rb"engine=\S+", b"engine=0.1.0", (self.vault / CHECKER).read_bytes(), count=1))
        self.assertEqual(certificate(), before)

    def test_init_copies_before_the_hooks_are_switched_on_and_then_records(self) -> None:
        text = (ROOT / "commands/vault-init.md").read_text(encoding="utf-8")
        steps = [text.index("copy-check --vault . --apply"), text.index("git config core.hooksPath"),
                 text.index("record --vault .")]
        self.assertEqual(steps, sorted(steps))
        ignored = re.search(r"```gitignore\n(.*?)```", text, re.DOTALL).group(1).splitlines()
        self.assertIn("__pycache__/", ignored)

    def test_the_commit_hook_writes_no_byte_code(self) -> None:
        hook = (ROOT / "assets/git-hooks/pre-commit").read_text(encoding="utf-8")
        starts = [line for line in hook.splitlines() if '"$SCRIPT" --vault' in line]
        self.assertEqual(len(starts), 3)
        for line in starts:
            self.assertIn(' -B "$SCRIPT"', line)


if __name__ == "__main__":
    unittest.main()
