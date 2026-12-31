"""Replay the commands and expected excerpts published in the first-handoff tutorial."""
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs" / "first-handoff.md"


class FirstHandoffTutorialTests(unittest.TestCase):
    def test_published_commands_resume_and_find_the_source(self):
        tutorial = DOC.read_text(encoding="utf-8")
        commands = re.findall(r"^```console\n(.+?)\n```$", tutorial, re.MULTILINE | re.DOTALL)
        expected = re.findall(r"^```text\n(.+?)\n```$", tutorial, re.MULTILINE | re.DOTALL)
        self.assertEqual(len(commands), 3)
        self.assertEqual(len(expected), 2)
        with tempfile.TemporaryDirectory() as temporary:
            # Include a space so the path substitution exercises the tutorial's quotes.
            practice_parent = Path(temporary) / "practice files"
            practice_parent.mkdir()
            env = dict(os.environ, TMP=str(practice_parent), TEMP=str(practice_parent),
                       TMPDIR=str(practice_parent), PYTHONUTF8="1")

            def run(command, folder=None):
                program, *args = shlex.split(command)
                self.assertEqual(program, "python")
                args = [str(folder) if arg == "DEMO_FOLDER" else arg for arg in args]
                result = subprocess.run([sys.executable, *args], cwd=ROOT, env=env,
                                        stdin=subprocess.DEVNULL, capture_output=True,
                                        text=True, encoding="utf-8", timeout=120)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, "")
                return result.stdout.strip()

            folder = Path(run(commands[0]))
            self.assertEqual(folder.parent.resolve(), practice_parent.resolve())
            self.assertTrue(folder.is_dir())
            self.assertIn(expected[0], run(commands[1], folder))
            self.assertEqual(expected[1], run(commands[2], folder))

            source = folder / "notes" / "label-trial.md"
            cited = int(re.search(r":(\d+)\]$", expected[1].splitlines()[0]).group(1))
            self.assertIn(f"line {cited} of the cited note", tutorial)
            self.assertEqual(source.read_text(encoding="utf-8").splitlines()[cited - 1],
                             expected[1].splitlines()[1])
            handoff = folder / "handoff.md"
            old_action = expected[0].splitlines()[-1]
            new_action = "Next: Bring the sample to the shelf."
            handoff.write_text(handoff.read_text(encoding="utf-8").replace(old_action, new_action),
                               encoding="utf-8")
            resumed = run(commands[1], folder)
            self.assertIn(new_action, resumed)
            self.assertNotIn(old_action, resumed)

    def test_help_prints_usage_and_creates_no_temp_folder(self):
        with tempfile.TemporaryDirectory() as temporary:
            env = dict(os.environ, TMP=temporary, TEMP=temporary, TMPDIR=temporary, PYTHONUTF8="1")
            result = subprocess.run(
                [sys.executable, "-B", str(ROOT / "scripts" / "first_handoff.py"), "--help"],
                cwd=ROOT, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                text=True, encoding="utf-8", timeout=120, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("--dir", result.stdout)
            self.assertEqual(list(Path(temporary).iterdir()), [])

    def test_dir_option_creates_vault_and_refuses_nonempty_dir(self):
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "custom-demo"
            first = subprocess.run(
                [sys.executable, "-B", str(ROOT / "scripts" / "first_handoff.py"), "--dir", str(target)],
                cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True,
                text=True, encoding="utf-8", timeout=120, check=False,
            )
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(Path(first.stdout.strip()).resolve(), target.resolve())
            self.assertTrue((target / "handoff.md").is_file())
            self.assertTrue((target / "notes" / "label-trial.md").is_file())

            second = subprocess.run(
                [sys.executable, "-B", str(ROOT / "scripts" / "first_handoff.py"), "--dir", str(target)],
                cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True,
                text=True, encoding="utf-8", timeout=120, check=False,
            )
            self.assertEqual(second.returncode, 2)
            self.assertIn("not empty", second.stderr)
