"""Snapshot recovery and rejection tests using disposable local vaults."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

try:
    from _winfs import deep_path, make_junction
except ImportError:  # run as tests.<module> from the repository root
    from tests._winfs import deep_path, make_junction


SCRIPT = Path(__file__).resolve().parents[1] / "skills/agentic-vault/scripts/backup_vault.py"
SPEC = importlib.util.spec_from_file_location("backup_vault", SCRIPT)
backup = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(backup)


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.vault = self.root / "vault"
        (self.vault / "00-meta").mkdir(parents=True)
        self.config = self.vault / "00-meta/vault-config.json"
        self.config.write_text('{}', encoding="utf-8")
        self.target = self.root / "backups"
        (self.vault / "90-assets").mkdir()
        self.binary = self.vault / "90-assets/sample.bin"
        self.binary.write_bytes(b"original\x00\xff\x01")

    def create(self):
        self.assertTrue(callable(getattr(backup, "create_backup", None)),
                        "independent snapshot creation is missing")
        return backup.create_backup(self.vault, self.target)

    def cli(self, *args):
        return subprocess.run([sys.executable, str(SCRIPT), *map(str, args)],
                              capture_output=True, text=True, encoding="utf-8")

    def test_deleted_untracked_binary_recovers_from_older_independent_snapshot(self):
        first = self.create()
        self.binary.unlink()
        second = self.create()
        self.assertNotEqual(first, second)
        self.assertFalse(deep_path(second / "files/90-assets/sample.bin").exists())
        restored = self.root / "restored"
        backup.restore_snapshot(first, restored)
        self.assertEqual((restored / "90-assets/sample.bin").read_bytes(),
                         b"original\x00\xff\x01")
        self.assertEqual(len(list((self.target / "snapshots").iterdir())), 2)

    def test_source_mutation_does_not_change_snapshot(self):
        snapshot = self.create()
        self.binary.write_bytes(b"modified")
        backup.verify_snapshot(snapshot)
        self.assertEqual(deep_path(snapshot / "files/90-assets/sample.bin").read_bytes(),
                         b"original\x00\xff\x01")

    def test_source_change_during_copy_prevents_publication(self):
        original = backup._copy_file

        def changed_source(source, destination):
            record = original(source, destination)
            if source == self.binary:
                source.write_bytes(b"changed while backing up")
            return record

        with mock.patch.object(backup, "_copy_file", side_effect=changed_source):
            with self.assertRaises((ValueError, OSError)):
                backup.create_backup(self.vault, self.target)
        self.assertEqual(list((self.target / "snapshots").iterdir()), [])

    def test_empty_directories_and_configured_exclusions_are_preserved(self):
        (self.vault / "empty").mkdir()
        (self.vault / "generated").mkdir()
        (self.vault / "generated/cache.bin").write_bytes(b"excluded")
        self.config.write_text('{"exclude_dirs": ["generated"]}', encoding="utf-8")
        snapshot = self.create()
        restored = self.root / "restored"
        backup.restore_snapshot(snapshot, restored)
        self.assertTrue((restored / "empty").is_dir())
        self.assertFalse((restored / "generated").exists())

    def test_corruption_is_refused_before_restore_side_effects(self):
        snapshot = self.create()
        deep_path(snapshot / "files/90-assets/sample.bin").write_bytes(b"tampered")
        destination = self.root / "new-parent/restored"
        with self.assertRaises((ValueError, OSError)):
            backup.restore_snapshot(snapshot, destination)
        self.assertFalse(destination.parent.exists())
        result = self.cli("--verify", snapshot)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(result.stderr)

    def test_restore_rejects_existing_destination_and_snapshot_overlap(self):
        snapshot = self.create()
        existing = self.root / "existing"
        existing.mkdir()
        for destination in (existing, snapshot / "export"):
            with self.subTest(destination=destination):
                with self.assertRaises((ValueError, OSError)):
                    backup.restore_snapshot(snapshot, destination)
        self.assertEqual(list(existing.iterdir()), [])

    def test_overlap_is_normalized_and_rejected_in_both_directions(self):
        self.assertTrue(callable(getattr(backup, "create_backup", None)))
        for target in (self.vault, self.vault / "child", self.root,
                       self.root / "backups/../vault/child"):
            with self.subTest(target=target):
                with self.assertRaises((ValueError, OSError)):
                    backup.create_backup(self.vault, target)
        self.assertFalse((self.vault / "child").exists())

    def test_malformed_manifest_and_path_traversal_are_refused(self):
        snapshot = self.create()
        manifest_path = snapshot / "manifest.json"
        valid = json.loads(manifest_path.read_text(encoding="utf-8"))
        bad_manifests = [[], {}, {**valid, "version": 999},
                         {**valid, "files": []}]
        for bad_path in ("../outside", "/absolute", "C:/absolute", "a\\b",
                         "files/../../outside", "a//b", "a/./b", "CON", "x:stream",
                         "COM¹", "com².txt", "COM³.md", "LPT¹", "lpt².txt",
                         "LPT³.md", "CONIN$", "conout$.txt"):
            changed = json.loads(json.dumps(valid))
            changed["files"][bad_path] = {"size": 0, "sha256": "0" * 64}
            bad_manifests.append(changed)
        for invalid in bad_manifests:
            manifest_path.write_text(json.dumps(invalid), encoding="utf-8")
            with self.subTest(manifest=invalid):
                with self.assertRaises((ValueError, OSError)):
                    backup.restore_snapshot(snapshot, self.root / "restored")
                self.assertFalse((self.root / "restored").exists())

    def test_portable_snapshot_names_reject_console_device_aliases(self):
        aliases = (
            "COM¹", "com².txt", "COM³.md", "LPT¹", "lpt².txt", "LPT³.md",
            "CONIN$", "conout$.txt",
        )
        for alias in aliases:
            with self.subTest(alias=alias), self.assertRaises(backup.BackupError):
                backup._relative_name(f"notes/{alias}")

        self.assertEqual(
            backup._relative_name("notes/회의 기록 1.md"),
            "notes/회의 기록 1.md",
        )

    def test_unlisted_files_and_missing_files_are_corruption(self):
        snapshot = self.create()
        extra = deep_path(snapshot / "files/extra.txt")
        extra.write_text("extra", encoding="utf-8")
        with self.assertRaises((ValueError, OSError)):
            backup.verify_snapshot(snapshot)
        extra.unlink()
        deep_path(snapshot / "files/90-assets/sample.bin").unlink()
        with self.assertRaises((ValueError, OSError)):
            backup.verify_snapshot(snapshot)

    def test_copy_failure_never_publishes_and_releases_writer_lock(self):
        self.assertTrue(callable(getattr(backup, "create_backup", None)))
        with mock.patch.object(backup, "_copy_file", side_effect=OSError("read failure")):
            with self.assertRaises(OSError):
                backup.create_backup(self.vault, self.target)
        self.assertEqual(list((self.target / "snapshots").iterdir()), [])
        self.assertFalse((self.target / ".backup.lock").exists())
        backup.verify_snapshot(self.create())

    def test_concurrent_writer_is_refused(self):
        self.assertTrue(callable(getattr(backup, "create_backup", None)))
        entered, release = threading.Event(), threading.Event()
        original = backup._copy_file
        failures = []

        def paused_copy(*args, **kwargs):
            entered.set()
            if not release.wait(15):
                raise OSError("test timed out")
            return original(*args, **kwargs)

        def first_writer():
            try:
                backup.create_backup(self.vault, self.target)
            except Exception as exc:
                failures.append(exc)

        with mock.patch.object(backup, "_copy_file", side_effect=paused_copy):
            worker = threading.Thread(target=first_writer)
            worker.start()
            try:
                self.assertTrue(entered.wait(10))
                result = self.cli("--vault", self.vault, "--target", self.target)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("lock", result.stderr.lower())
            finally:
                release.set()
                worker.join(15)
        self.assertFalse(worker.is_alive())
        self.assertEqual(failures, [])
        self.assertEqual(len(list((self.target / "snapshots").iterdir())), 1)

    def test_invalid_backup_configuration_fails_visibly(self):
        self.assertTrue(callable(getattr(backup, "create_backup", None)))
        for config in ('[]', '{', '{"exclude_dirs": "oops"}',
                       '{"exclude_dirs": ["../outside"]}', '{"backup_target": 3}'):
            self.config.write_text(config, encoding="utf-8")
            result = self.cli("--vault", self.vault, "--target", self.target)
            with self.subTest(config=config):
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(result.stderr)
                self.assertFalse((self.target / "snapshots").exists())

    def test_cli_create_verify_and_restore(self):
        result = self.cli("--vault", self.vault, "--target", self.target)
        self.assertEqual(result.returncode, 0, result.stderr)
        snapshots = list((self.target / "snapshots").glob("*")) if (self.target / "snapshots").exists() else []
        self.assertEqual(len(snapshots), 1, "creation must publish an independent snapshot")
        self.assertEqual(self.cli("--verify", snapshots[0]).returncode, 0)
        restored = self.root / "export"
        result = self.cli("--restore", snapshots[0], "--destination", restored)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((restored / "90-assets/sample.bin").read_bytes(), b"original\x00\xff\x01")

    def test_preview_is_read_only_and_agrees_with_snapshot_membership(self):
        (self.vault / "ignored").mkdir()
        (self.vault / "ignored/private-name").write_bytes(b"not included")
        (self.vault / "desktop.ini").write_bytes(b"system file")
        self.config.write_text(json.dumps({
            "deny_zones": ["90-ASSETS", "90-assets/sample.bin", "ignored"],
            "exclude_dirs": ["ignored"], "backup_target": str(self.target),
        }), encoding="utf-8")
        before = set(self.root.rglob("*"))
        result = self.cli("--vault", self.vault, "--preview")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(set(self.root.rglob("*")), before)
        self.assertEqual(result.stderr, "")
        counts = json.loads(result.stdout)
        self.assertEqual(counts, {
            "included_files": 2, "included_deny_zone_files": 1, "excluded_files": 2,
            "links_skipped": 0, "linked_worktrees_skipped": 0, "git_history": "none",
        })
        manifest = backup.verify_snapshot(self.create())
        self.assertEqual(counts["included_files"], len(manifest["files"]))
        self.assertIn("90-assets/sample.bin", manifest["files"])

    def test_preview_uses_default_zones_and_needs_no_backup_target(self):
        result = self.cli("--preview", "--vault", self.vault)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["included_deny_zone_files"], 1)
        self.config.write_text('{"deny_zones": []}', encoding="utf-8")
        result = self.cli("--preview", "--vault", self.vault)
        self.assertEqual(json.loads(result.stdout)["included_deny_zone_files"], 0)

    def test_preview_fails_without_printing_private_paths(self):
        self.config.write_text('{"deny_zones": ["../private-name"]}', encoding="utf-8")
        result = self.cli("--vault", self.vault, "--preview", "--target", self.target)
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("private-name", result.stderr)
        self.assertNotIn(str(self.vault), result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertFalse(self.target.exists())

    def test_preview_does_not_mix_with_restore_or_verify(self):
        for mode in ("--verify", "--restore"):
            self.assertEqual(self.cli("--preview", mode, self.target).returncode, 2)

    def test_preview_checks_overlap_before_creating_any_folders(self):
        target = self.vault / "private-name"
        result = self.cli("--preview", "--vault", self.vault, "--target", target)
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("private-name", result.stderr)
        self.assertFalse(target.exists())

    def make_external_link(self, link, directory=False):
        outside = self.root / "outside"
        if directory:
            outside.mkdir(exist_ok=True)
            (outside / "secret").write_text("outside marker", encoding="utf-8")
        else:
            outside.write_text("outside marker", encoding="utf-8")
        try:
            link.symlink_to(outside, target_is_directory=directory)
        except OSError:
            if os.name != "nt" or not directory:
                self.skipTest("symlink creation unavailable")
            try:
                make_junction(link, outside)
            except OSError:
                self.skipTest("junction creation unavailable")
            self.addCleanup(lambda: os.rmdir(link) if link.exists() else None)
        return outside

    def test_external_directory_link_even_when_excluded_is_rejected(self):
        self.assertTrue(callable(getattr(backup, "create_backup", None)))
        self.make_external_link(self.vault / "node_modules", directory=True)
        preview = self.cli("--preview", "--vault", self.vault)
        self.assertEqual(preview.returncode, 1)
        self.assertIn('"node_modules"', preview.stderr)
        self.assertNotIn(str(self.vault), preview.stderr)
        with self.assertRaises((ValueError, OSError)):
            backup.create_backup(self.vault, self.target)
        self.assertEqual(list((self.target / "snapshots").glob("*")), [])

    def test_linked_backup_target_is_rejected(self):
        self.assertTrue(callable(getattr(backup, "create_backup", None)))
        self.make_external_link(self.target, directory=True)
        with self.assertRaises((ValueError, OSError)):
            backup.create_backup(self.vault, self.target / "backups")

    def test_snapshot_link_is_rejected_before_restore(self):
        snapshot = self.create()
        self.make_external_link(snapshot / "files/external", directory=True)
        destination = self.root / "restored"
        with self.assertRaises((ValueError, OSError)):
            backup.restore_snapshot(snapshot, destination)
        self.assertFalse(destination.exists())

    @unittest.skipUnless(shutil.which("git"), "Git unavailable")
    def test_git_history_bundle_clones_without_source_repository(self):
        subprocess.run(["git", "init", "-q", str(self.vault)], check=True)
        # Keep this disposable repository quiescent while inventory scans .git.
        subprocess.run(["git", "-C", str(self.vault), "config", "--local",
                        "maintenance.auto", "false"], check=True)
        subprocess.run(["git", "-C", str(self.vault), "config", "--local",
                        "gc.auto", "0"], check=True)
        subprocess.run(["git", "-C", str(self.vault), "add", "00-meta"], check=True)
        subprocess.run(["git", "-C", str(self.vault), "-c", "user.name=Test",
                        "-c", "user.email=test@example.invalid", "commit", "-qm", "history"], check=True)
        result = self.cli("--vault", self.vault, "--preview", "--target", self.target)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["git_history"], "bundle_all_refs")
        self.assertFalse(self.target.exists())
        snapshot = self.create()
        moved_source = self.root / "unavailable-source"
        self.assertTrue(self.vault.resolve().is_relative_to(self.root))
        self.assertTrue(moved_source.resolve().is_relative_to(self.root))
        self.vault.rename(moved_source)
        clone = self.root / "history-clone"
        result = subprocess.run(["git", "clone", str(snapshot / "history.bundle"), str(clone)], capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((clone / "00-meta/vault-config.json").exists())
        self.assertFalse(deep_path(snapshot / "files/.git").exists())

    def test_missing_git_is_a_failure_when_history_is_required(self):
        (self.vault / ".git").mkdir()
        with mock.patch.object(backup, "git_executable", return_value=None):
            with self.assertRaisesRegex(ValueError, "Git is required"):
                backup.create_backup(self.vault, self.target)
        self.assertEqual(list((self.target / "snapshots").iterdir()), [])

    @unittest.skipUnless(shutil.which("git"), "Git unavailable")
    def test_git_bundle_failure_is_not_reported_as_success(self):
        self.assertTrue(callable(getattr(backup, "create_backup", None)))
        # Git refuses to bundle an unborn repository: a real command failure.
        subprocess.run(["git", "init", "-q", str(self.vault)], check=True)
        result = self.cli("--vault", self.vault, "--target", self.target)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("git", result.stderr.lower())
        self.assertEqual(list((self.target / "snapshots").glob("*")), [])

    def test_create_backup_and_restore_sync_parent_directories_on_posix(self):
        synced_paths: list[Path] = []
        original_sync = backup._sync_dir

        def record_sync(path: Path) -> None:
            synced_paths.append(Path(path))
            original_sync(path)

        with mock.patch.object(backup, "_sync_dir", side_effect=record_sync):
            snapshot = self.create()
            restored = self.root / "restored-sync"
            backup.restore_snapshot(snapshot, restored)

        self.assertEqual(len(synced_paths), 4)
        self.assertTrue(synced_paths[0].name.startswith(".staging-"))
        self.assertEqual(synced_paths[1], self.target / "snapshots")
        self.assertEqual(synced_paths[2], restored)
        self.assertEqual(synced_paths[3], restored.parent)

    def test_sync_dir_opens_fsyncs_and_ignores_unsupported_errno_on_posix(self):
        import errno as _errno

        folder = self.root / "sync-dir-test"
        folder.mkdir()
        expected_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        calls: list[tuple[str, object]] = []
        with (
            mock.patch.object(backup, "SYNC_FOLDERS", True),
            mock.patch.object(backup.os, "open", side_effect=lambda p, f: (calls.append(("open", f)), 77)[1]),
            mock.patch.object(backup.os, "fsync", side_effect=lambda fd: calls.append(("fsync", fd))),
            mock.patch.object(backup.os, "close", side_effect=lambda fd: calls.append(("close", fd))),
        ):
            backup._sync_dir(folder)
        self.assertEqual([c[0] for c in calls], ["open", "fsync", "close"])
        self.assertEqual(calls[0], ("open", expected_flags))
        self.assertEqual(calls[1], ("fsync", 77))
        self.assertEqual(calls[2], ("close", 77))

        # EINVAL/ENOTSUP/EOPNOTSUPP should be tolerated while closing the descriptor.
        unsupported = sorted({_errno.EINVAL, _errno.ENOTSUP, getattr(_errno, "EOPNOTSUPP", _errno.ENOTSUP)})
        for err_no in unsupported:
            closed: list[int] = []
            with (
                self.subTest(errno=err_no),
                mock.patch.object(backup, "SYNC_FOLDERS", True),
                mock.patch.object(backup.os, "open", return_value=88),
                mock.patch.object(backup.os, "fsync", side_effect=OSError(err_no, "unsupported")),
                mock.patch.object(backup.os, "close", side_effect=closed.append),
            ):
                backup._sync_dir(folder)
                self.assertEqual(closed, [88])

        # Real I/O errors (EIO) must still propagate and close the descriptor.
        closed_eio: list[int] = []
        with (
            mock.patch.object(backup, "SYNC_FOLDERS", True),
            mock.patch.object(backup.os, "open", return_value=99),
            mock.patch.object(backup.os, "fsync", side_effect=OSError(_errno.EIO, "disk error")),
            mock.patch.object(backup.os, "close", side_effect=closed_eio.append),
        ):
            with self.assertRaises(OSError) as ctx:
                backup._sync_dir(folder)
        self.assertEqual(ctx.exception.errno, _errno.EIO)
        self.assertEqual(closed_eio, [99])

        # On Windows (SYNC_FOLDERS=False), _sync_dir is a clean no-op.
        with (
            mock.patch.object(backup, "SYNC_FOLDERS", False),
            mock.patch.object(backup.os, "open", side_effect=AssertionError("must not open on Windows")),
        ):
            backup._sync_dir(folder)


if __name__ == "__main__":
    unittest.main()
