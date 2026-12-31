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

    def test_the_readme_states_how_much_is_copied(self) -> None:
        size = sum(len(state._bundled_bytes(rel)) for rel in NEEDED)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertEqual(readme.count(f"커밋 검사에 필요한 파일 {len(NEEDED)}개(약 {size / 1e6:.1f}MB)"), 2)
        self.assertIn(f"검사기 쪽 {len(state.COMMIT_CHECK_FILES)}개와 `assets/git-hooks/`의 훅 {len(state.GIT_HOOKS)}개", readme)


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
                self.assertEqual(set(planned["removable"]), {rel for rel in self.engine_files() if "__pycache__" not in rel})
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
        names = ("20-knowledge/concepts/Note.md", "../outside.txt", outside.as_posix(), f"{VAULT_SCRIPTS}/my_tool.py",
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

    def test_linked_folders_and_hard_links_are_never_followed(self) -> None:
        for folder in (VAULT_SCRIPTS, ".claude/rules"):
            with self.subTest(folder=folder):
                name = folder.rpartition("/")[2]
                self.vault = self.new_vault(f"vault-{name}")
                self.install()
                target = self.root / f"outside-{name}"
                (self.vault / folder).rename(target)
                if os.name == "nt":
                    make_junction(self.vault / folder, target)
                else:
                    (self.vault / folder).symlink_to(target, target_is_directory=True)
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
        self.assertEqual(report["hooks_path"], {"value": HOOKS, "points_here": True, "action": "would_unset"})
        self.assertEqual(self.git("config", "--local", "--get", "core.hooksPath").stdout.strip(), HOOKS)
        report = json.loads(run_cli("uninstall", "--vault", str(self.vault), "--apply")[1])["after_removal"]
        self.assertEqual(report["hooks_path"], {"value": HOOKS, "points_here": True, "action": "unset"})
        self.assertEqual((report["commits_checked"], report["pushes_blocked"]), (False, False))
        self.assertEqual(self.git("config", "--local", "--get", "core.hooksPath", check=False).stdout, "")
        self.assertEqual(self.engine_files(), set())
        self.assertEqual(self.git("commit", "-q", "-m", "unchecked", check=False).returncode, 0)

    def test_another_hooks_path_is_named_and_kept(self) -> None:
        self.init(self.vault)
        self.install()
        for value, points_here in ((".husky", False), (f"./{HOOKS}", True)):
            with self.subTest(value=value):
                self.git("config", "core.hooksPath", value)
                report = state.uninstall_managed(self.vault)["after_removal"]
                self.assertEqual(report["hooks_path"], {"value": value, "points_here": points_here, "action": "kept"})
        applied = run_cli("uninstall", "--vault", str(self.vault), "--apply", "--format", "text")[1]
        self.assertIn(f"core.hooksPath(./{HOOKS})", applied)
        self.assertIn("git config --local --unset core.hooksPath", applied)
        self.assertEqual(self.git("config", "--get", "core.hooksPath").stdout.strip(), f"./{HOOKS}")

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

    def test_a_hook_of_the_user_that_stops_running_is_named(self) -> None:
        self.init(self.vault)
        self.install()
        self.git("config", "core.hooksPath", HOOKS)
        self.write(f"{HOOKS}/post-commit", "#!/bin/sh\necho mine\n")
        report = state.uninstall_managed(self.vault, apply=True)["after_removal"]
        self.assertEqual(report["hooks_no_longer_run"], [f"{HOOKS}/post-commit"])
        self.assertTrue((self.vault / HOOKS / "post-commit").is_file())

    def test_a_setting_shared_with_other_folders_stays(self) -> None:
        project = self.root / "project"
        project.mkdir()
        self.init(project)
        self.vault = self.new_vault("project/notes")
        self.git("config", "core.hooksPath", f"notes/{HOOKS}")
        self.install()
        report = state.uninstall_managed(self.vault, apply=True)["after_removal"]
        self.assertEqual(report["hooks_path"], {"value": f"notes/{HOOKS}", "points_here": True, "action": "kept"})

        main = self.new_vault("main")
        self.init(main)
        self.git("commit", "-q", "--allow-empty", "-m", "start", folder=main)
        self.git("config", "core.hooksPath", HOOKS, folder=main)
        self.git("worktree", "add", "-q", str(self.root / "linked"), "-b", "linked", folder=main)
        (self.root / "linked/00-meta").mkdir()
        report = state.uninstall_managed(self.root / "linked", apply=True)["after_removal"]
        self.assertEqual(report["hooks_path"], {"value": HOOKS, "points_here": True, "action": "kept"})
        self.assertEqual(self.git("config", "--get", "core.hooksPath", folder=main).stdout.strip(), HOOKS)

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
