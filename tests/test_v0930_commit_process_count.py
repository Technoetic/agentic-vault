"""The commit check starts git a fixed number of times, whatever the number of notes, and still says the same.

The --staged vaults here are git objects and an index without working files, so
every file name is possible on every platform.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zlib

try:
    from _git_env import isolate_git
except ImportError:  # run as tests.<module> from the repository root
    from tests._git_env import isolate_git

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'skills' / 'agentic-vault' / 'scripts'
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import vault_healthcheck as health

CONFIG = '00-meta/vault-config.json'
LATIN = 'café\n'.encode('latin-1')
LEFT_OUT = 'omitted unreadable originals'
STOPPED = ('[vault-healthcheck] 검사를 끝내지 못해 커밋을 막았다. 위에 적힌 까닭을 고치고 다시 커밋한다. '
           '검사기 파일이 망가졌으면 /vault-upgrade가 다시 설치한다.\n')
BLOCKED = ('[vault-healthcheck] 커밋을 막았다. 위에 적힌 곳을 고쳐 git add 한 뒤 다시 커밋한다. '
           '여러 곳이면 /vault-lint가 한 번에 고친다.\n')
SETTINGS = '''[user]
\tname = Fixture
\temail = fixture@example.invalid
[core]
\tautocrlf = false
\tprotectNTFS = false
\tprotectHFS = false
[maintenance]
\tauto = false
[gc]
\tauto = 0
'''


def note(title, body='', extra=''):
    return f'---\ntitle: "{title}"\n{extra}---\n\n{body}\n'


def sized(title, size):
    head = note(title).encode()
    return head + b'a' * (size - len(head))


def config(**overrides):
    return json.dumps({'required_keys': ['title'], 'enums': {}, 'deny_zones': ['90-assets'], **overrides})


def blob_id(data):
    return hashlib.sha1(b'blob %d\0' % len(data) + data).hexdigest()


class FakeGit:
    """Answers `git cat-file --batch-check` and `--batch` from memory and keeps the requests."""

    def __init__(self, *contents):
        self.blobs = {blob_id(data): data for data in contents}
        self.requests = []

    def __call__(self, vault, *args, stdin=None, timeout=30, **unused):
        assert args in (('cat-file', '--batch-check', '--buffer'), ('cat-file', '--batch', '--buffer')), args
        ids = stdin.decode('ascii').splitlines()
        self.requests.append((args[1], ids))
        answers = []
        for oid in ids:
            data = self.blobs[oid]
            answers.append(b'%s blob %d\n' % (oid.encode(), len(data)))
            if args[1] == '--batch':
                answers.append(data + b'\n')
        return b''.join(answers)


class BatchAnswerTests(unittest.TestCase):
    """Git's answer is cut by the size it announces, and anything unexpected in it is an error."""

    def ask(self, function, oids, answer):
        with mock.patch.object(health, '_run_git_bytes', return_value=answer) as run:
            return function(Path('vault'), oids), run

    def test_contents_are_cut_by_size_and_asked_for_by_id_on_standard_input(self):
        fake_header = b'%s blob 3\n' % (b'b' * 40)
        contents = [b'', b'\n', b'one\ntwo', fake_header, fake_header + b'abc\n', b'\0\xff\r\n', '가\n'.encode()]
        for width in (40, 64):
            oids = [f'{number:0{width}x}' for number in range(len(contents))]
            answer = b''.join(b'%s blob %d\n%s\n' % (oid.encode(), len(data), data)
                              for oid, data in zip(oids, contents))
            with self.subTest(width=width):
                result, run = self.ask(health._blob_contents, oids, answer)
                self.assertEqual(result, contents)
                self.assertEqual(run.call_args.args, (Path('vault'), 'cat-file', '--batch', '--buffer'))
                self.assertEqual(run.call_args.kwargs['stdin'], ''.join(f'{oid}\n' for oid in oids).encode())
                self.assertGreater(run.call_args.kwargs['timeout'], 30)

    def test_an_answer_that_does_not_fit_the_request_is_an_error(self):
        first, second = 'a' * 40, 'b' * 40
        good = f'{first} blob 3\nabc\n{second} blob 2\nde\n'.encode()
        self.assertEqual(self.ask(health._blob_contents, [first, second], good)[0], [b'abc', b'de'])
        answers = {
            'missing': f'{first} missing\n{second} blob 2\nde\n',
            'not a blob': f'{first} tree 3\nabc\n{second} blob 2\nde\n',
            'another id': f'{second} blob 3\nabc\n{first} blob 2\nde\n',
            'no size': f'{first} blob \nabc\n{second} blob 2\nde\n',
            'negative size': f'{first} blob -3\nabc\n{second} blob 2\nde\n',
            'size too small': f'{first} blob 2\nabc\n{second} blob 2\nde\n',
            'size too large': f'{first} blob 4\nabc\n{second} blob 2\nde\n',
            'second blob absent': f'{first} blob 3\nabc\n',
            'cut off in the content': f'{first} blob 3\nabc\n{second} blob 2\nd',
            'cut off before the line feed': f'{first} blob 3\nabc\n{second} blob 2\nde',
            'more than asked': f'{first} blob 3\nabc\n{second} blob 2\nde\n{first} blob 0\n\n',
            'empty': '',
        }
        for name, answer in answers.items():
            with self.subTest(name), self.assertRaises(health.HealthcheckError) as caught:
                self.ask(health._blob_contents, [first, second], answer.encode())
            self.assertNotIn('abc', str(caught.exception))  # note text never enters a message
        for name, answer in {
            'missing': f'{first} blob 3\n{second} missing\n', 'swapped': f'{second} blob 3\n{first} blob 2\n',
            'one line': f'{first} blob 3\n', 'three lines': f'{first} blob 3\n{second} blob 2\n{first} blob 3\n',
            'cut off': f'{first} blob 3\n{second} blob 2', 'not a number': f'{first} blob 3\n{second} blob x\n',
            'empty': '',
        }.items():
            with self.subTest(sizes=name), self.assertRaises(health.HealthcheckError):
                self.ask(health._blob_sizes, [first, second], answer.encode())

    def test_reads_are_grouped_by_count_and_bytes_and_keep_their_order(self):
        contents = [b'a' * 4, b'b' * 5, b'c' * 2, b'd' * 25, b'e', b'f', b'g', b'h', b'i']
        git = FakeGit(*contents)
        oids = [blob_id(data) for data in contents]
        with mock.patch.object(health, '_run_git_bytes', git), mock.patch.object(health, '_BLOB_GROUP_BYTES', 10), \
                mock.patch.object(health, '_BLOB_GROUP_COUNT', 3):
            blobs = health._IndexBlobs(Path('vault'))
            blobs.keep(oids[-1:])
            texts = list(blobs.texts([(f'{number}.md', oid) for number, oid in enumerate(oids)]))
        self.assertEqual(texts, [data.decode() for data in contents])
        sizes = [ids for mode, ids in git.requests if mode == '--batch-check']
        reads = [ids for mode, ids in git.requests if mode == '--batch']
        self.assertEqual(sizes, [oids[8:], oids[:3], oids[3:6], oids[6:8]])  # each id once, at most three
        # At most 10 bytes and three blobs at a time; a larger blob comes alone; a kept one is not read again.
        self.assertEqual(reads, [oids[8:], oids[:2], oids[2:3], oids[3:4], oids[4:7], oids[7:8]])

    def test_the_lists_of_git_give_full_ids_and_any_other_record_is_an_error(self):
        settings = health.validate_config(json.loads(config()))
        vault, one, two = Path('vault'), '1' * 40, '2' * 40
        place = mock.patch.object(health, '_vault_in_tree', lambda vault: (vault, ''))  # there is no such folder
        place.start()
        self.addCleanup(place.stop)
        for width in (40, 64):
            old, new, none = '1' * width, '2' * width, '0' * width
            changes = (f':100644 100644 {old} {new} R087\0n/a.md\0n/b\n.md\0'
                       f':100644 000000 {old} {none} D\0n/c.md\0').encode()
            entries = f'100644 {old} 0\tn/a\tb.md\x00100644 {new} 2\tn/c.md\0'.encode()
            with self.subTest(width=width):
                with mock.patch.object(health, '_run_git_bytes', return_value=changes):
                    found = health.list_staged_changes(vault, settings)
                self.assertEqual([(x.status, x.old_path, x.path, x.old_oid, x.oid) for x in found],
                                 [('R', 'n/a.md', 'n/b\n.md', old, new), ('D', None, 'n/c.md', old, none)])
                with mock.patch.object(health, '_run_git_bytes', return_value=entries):
                    self.assertEqual(health._index_entries(vault, settings, 'index'),
                                     [('n/a\tb.md', old, '0'), ('n/c.md', new, '2')])
        for record in ('M\0n/a.md\0', ':100644 100644 1111111 2222222 M\0n/a.md\0', f':100644 100644 {one} {two} M\0',
                       f':100644 100644 {one} {two} R087\0n/a.md\0', f':100644 100644 {one} {two} M\0n/a.md',
                       f':100644 100644 {one} {two} U\0n/a.md\0', '\0'):
            with self.subTest(change=record), self.assertRaises(health.HealthcheckError), \
                    mock.patch.object(health, '_run_git_bytes', return_value=record.encode()):
                health.list_staged_changes(vault, settings)
        for record in (f'100644 {one} 0 n/a.md\0', '100644 1111111 0\tn/a.md\0', f'100644 {one}\tn/a.md\0', 'n/a.md\0',
                       f'100644 {one} 0\tn/a.md'):
            with self.subTest(entry=record), self.assertRaises(health.HealthcheckError), \
                    mock.patch.object(health, '_run_git_bytes', return_value=record.encode()):
                health._index_entries(vault, settings, 'index')


class StagedVaultTests(unittest.TestCase):
    """`--staged` on vaults with the notes that are easy to get wrong when many are read at once."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.vault = Path(self.tmp.name).resolve() / 'vault'
        self.vault.mkdir()
        isolate_git(self)
        self.git('init', '-q', '--template=')
        with (self.vault / '.git' / 'config').open('a', encoding='utf-8', newline='\n') as stream:
            stream.write(SETTINGS)

    def git(self, *args, stdin=None):
        result = subprocess.run(['git', *args], cwd=self.vault, input=stdin, capture_output=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def loose(self, oid):
        return self.vault / '.git' / 'objects' / oid[:2] / oid[2:]

    def index(self, files, conflict=None):
        """Put path -> text or bytes into the index (None removes it), all with one git process."""
        lines = []
        entries = [(path, 0, data) for path, data in files.items()]
        for path, stage, data in entries + [(path, stage, f'side {stage}') for path, stage in conflict or ()]:
            if data is None:
                lines.append(f'0 {"0" * 40} 0\t{path}')
                continue
            data = data if isinstance(data, bytes) else data.encode()
            oid = blob_id(data)
            self.loose(oid).parent.mkdir(parents=True, exist_ok=True)
            if not self.loose(oid).exists():
                self.loose(oid).write_bytes(zlib.compress(b'blob %d\0' % len(data) + data, 1))
            lines.append(f'100644 {oid} {stage}\t{path}')
        self.git('update-index', '-z', '--index-info', stdin=''.join(f'{line}\0' for line in lines).encode())

    def seed(self, files, **settings):
        self.index({CONFIG: config(**settings), **files})
        self.git('commit', '-q', '-m', 'seed')

    def staged(self, expected, most=7):
        """Run --staged in process; return its output lines and the ids whose content was read."""
        starts, read = [], []
        real_run = subprocess.run

        def run(command, **kwargs):
            starts.append(command[3:])
            if '--batch' in command:
                read.extend(kwargs['input'].decode().split())
            return real_run(command, **kwargs)

        out, err = io.StringIO(), io.StringIO()
        argv = ['vault_healthcheck.py', '--vault', str(self.vault), '--staged']
        with mock.patch.object(sys, 'argv', argv), mock.patch.object(health.subprocess, 'run', run), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = health.main()
        self.assertEqual((code, out.getvalue()), (expected, ''), err.getvalue())
        self.assertLessEqual(len(starts), most, starts)
        return err.getvalue(), read

    def assert_reported(self, output, *expected):
        """Exactly these (path, code) warnings, in this order."""
        found = [(line.split(': ', 1)[1].split(' [')[0], line.split('[')[1].split(']')[0])
                 for line in output.splitlines() if line.startswith('warning: ')]
        self.assertEqual(found, list(expected))

    def test_warnings_name_changed_notes_and_changed_targets_only(self):
        self.seed({'n/target.md': note('target', '## Old part'), 'n/reader.md': note('reader', '[[target#Old part]]'),
                   'n/old.md': note('old', '[[reader#Nowhere]]'), 'x/twin.md': note('x'), 'y/twin.md': note('y'),
                   **{f'n/plain{number}.md': note(f'plain {number}') for number in range(8)}})
        self.index({'n/target.md': note('target', '## New part'), 'n/new.md': note(
            'new', '[[twin]] [[no/such]] [[reader#Gone]]', 'created: 2026-02-31\n')})
        output, _read = self.staged(0)
        self.assert_reported(
            output, ('n/new.md:3', 'invalid-date'), ('n/new.md:6', 'ambiguous-link'),
            ('n/new.md:6', 'missing-anchor'), ('n/new.md:6', 'missing-link-path'), ('n/reader.md:5', 'missing-anchor'))

    def test_large_notes_are_left_out_by_size_before_they_are_read(self):
        notes = {f'n/{number}.md': sized(f'n{number}', 990_000 - number) for number in range(9)}
        limit = sized('limit', 1_000_000)
        self.seed({**notes, 'a/limit.md': limit, 'a/over.md': limit + b'a', 'z/last.md': note('last'),
                   '90-assets/denied.md': note('denied')})
        self.index({'z/last.md': note('last', '[[limit#Gone]]')})
        output, read = self.staged(0)
        # Not the denied note. In path order: not the one a byte over the limit of a note, and not those that
        # pass 8,000,000 bytes in total.
        expected = [limit, *list(notes.values())[:7], note('last', '[[limit#Gone]]').encode()]
        self.assertEqual(read, [blob_id(data) for data in expected])
        self.assertIn(LEFT_OUT, output)
        self.assertIn('z/last.md', output)

    def test_a_large_staged_note_is_still_checked(self):
        self.seed({f'n/{number}.md': note(f'n{number}') for number in range(8)})
        self.index({'20-knowledge/huge.md': b'no front matter\n' + b'a' * 1_000_000})
        output, _read = self.staged(1)
        self.assertIn('스테이징 차단: 20-knowledge/huge.md — 프런트매터 누락\n', output)
        self.assertIn(LEFT_OUT, output)

    def test_a_note_that_is_not_utf8_stops_the_check_only_when_it_is_staged(self):
        self.seed({'n/old.md': LATIN, **{f'n/{number}.md': note(f'n{number}') for number in range(8)}})
        self.index({'n/3.md': note('n3', 'changed')})
        output, _read = self.staged(0)
        self.assertIn(LEFT_OUT, output)
        self.index({'n/z.md': LATIN + b'z', 'n/b.md': LATIN + b'b', '20-knowledge/a.md': 'no front matter\n'})
        self.assertEqual(self.staged(1)[0], '[vault-healthcheck] staged 오류: UTF-8이 아닌 노트: n/b.md. '
                         f'편집기에서 인코딩을 UTF-8로 바꿔 다시 저장한다\n{STOPPED}')

    def test_a_merge_conflict_entry_makes_the_warnings_incomplete(self):
        self.seed({f'n/{number}.md': note(f'n{number}') for number in range(8)})
        self.index({'n/3.md': note('n3', '[[4#Gone]]')}, conflict=[('n/side.md', stage) for stage in (1, 2, 3)])
        output, read = self.staged(0)
        self.assertIn(LEFT_OUT, output)
        self.assertIn('warning: n/3.md:5 [missing-anchor]', output)
        self.assertNotIn(blob_id(b'side 2'), read)

    def test_any_file_name_is_read_and_reported(self):
        names = ['two words', '한글 노트', 'it\'s "quoted"', 'line\nfeed', 'back\\slash', 'tab\there', ' space ', '-dash',
                 'star*[x]', 'e\u0301']
        self.seed({'n/gone.md': note('gone'), **{f'n/{name}.md': note('odd', '[[gone]]') for name in names}})
        self.index({'n/gone.md': None, **{f'20-knowledge/{name}.md': 'no front matter\n' for name in names}})
        output, _read = self.staged(1)
        for name in names:
            self.assertIn(f'스테이징 차단: 20-knowledge/{name}.md — 프런트매터 누락\n', output)
            self.assertIn(f"스테이징 차단: n/{name}.md:5 — 삭제·개명된 노트 'gone' 백링크가 남아 있음\n", output)
        self.assertEqual(output.count('스테이징 차단: '), 2 * len(names))

    def test_the_users_git_settings_do_not_change_the_backlink_check(self):
        lonely = note('lonely', 'word ' * 50)
        self.seed({'n/gone.md': note('gone'), 'n/lonely.md': lonely, 'n/reader.md': note('reader', '[[gone]]'),
                   '.gitmodules': '[submodule "sub"]\n\tpath = n/sub\n\turl = ./sub\n'})
        submodule = self.vault / 'n' / 'sub'
        submodule.mkdir(parents=True)
        (submodule / 'side.md').write_bytes(note('side', '[[lonely]] [[gone]]').encode())
        self.git('-C', 'n/sub', 'init', '-q', '--template=')
        self.git('-C', 'n/sub', 'add', 'side.md')
        self.git('update-index', '--add', '--cacheinfo', f'160000,{"1" * 40},n/sub')
        settings = self.vault / '.git' / 'config'
        before = settings.read_text(encoding='utf-8') + '[submodule "sub"]\n\tactive = true\n'
        blocked = f"스테이징 차단: n/reader.md:5 — 삭제·개명된 노트 'gone' 백링크가 남아 있음\n{BLOCKED}"
        for change, code, expected in (({'n/lonely.md': None, 'n/renamed.md': lonely}, 0, ''),
                                       ({'n/gone.md': None}, 1, blocked)):
            self.index(change)
            for setting, effect in (('[color]\n\tui = always\n', b'\x1b['), ('[color]\n\tgrep = always\n', b'\x1b['),
                                    ('[submodule]\n\trecurse = true\n', b'n/sub/side.md')):
                with self.subTest(setting=setting, blocks=blocks):
                    settings.write_text(before + setting, encoding='utf-8', newline='\n')
                    self.assertIn(effect, self.git('grep', '--cached', '-l', 'title').stdout)  # the setting is in force
                    output, _read = self.staged(blocks)
                    self.assertEqual(output.count("'gone' 백링크가 남아 있음"), blocks, output)
                    self.assertEqual(output.count('n/reader.md'), blocks, output)  # and not the submodule's note
                    self.assertEqual(bool(output), bool(blocks), output)

    def test_a_note_that_only_the_backlink_search_reports_is_named(self):
        self.seed({'n/gone.md': note('gone')})
        self.index({'n/gone.md': None})
        with mock.patch.object(health, '_grep_index_backlink_paths', return_value=['n/new.md']):
            self.assertEqual(self.staged(1)[0], '[vault-healthcheck] staged 오류: git grep reported a note that '
                                                f'git ls-files did not list: n/new.md\n{STOPPED}')

    def test_a_baseline_is_read_by_its_id_and_a_missing_one_is_reported(self):
        before = note('Hot', 'word ' * 100)
        self.seed({'n/old name.md': before, **{f'n/{number}.md': note(f'n{number}') for number in range(8)}},
                  hot_note='n/hot.md', hot_max_tokens=20, staged_growth_check='warn')
        self.index({'n/old name.md': None, 'n/hot.md': note('Hot', 'word ' * 104)})
        output, read = self.staged(0)
        self.assertIn('[staged-token-growth] A budgeted note grew', output)
        self.assertEqual(read[-1], blob_id(before.encode()))
        self.index({'n/old name.md': before, 'n/hot.md': note('Hot', 'other ' * 300)})
        self.git('commit', '-q', '-m', 'second')
        self.loose(blob_id(note('Hot', 'other ' * 300).encode())).unlink()
        self.index({'n/hot.md': note('Hot', 'word ' * 400)})
        self.assertIn('[staged-token-growth-unverified]', self.staged(0)[0])

    def test_a_blob_that_git_cannot_give_stops_the_commit(self):
        gone = note('n5').encode()
        self.seed({f'n/{number}.md': note(f'n{number}') for number in range(8)})
        self.index({'n/3.md': note('n3', 'changed')})
        self.loose(blob_id(gone)).unlink()
        output, _read = self.staged(1)
        self.assertEqual(output, '[vault-healthcheck] staged 오류: '
                         f'git cat-file gave no blob for {blob_id(gone)}: missing\n{STOPPED}')
        self.loose(blob_id(gone)).write_bytes(b'damaged')
        self.assertTrue(self.staged(1)[0].startswith('[vault-healthcheck] staged 오류: git'))

    def test_the_checker_without_its_helper_files_reads_only_what_it_checks(self):
        changed = note('n3', 'changed')
        self.seed({f'20-knowledge/{number}.md': note(f'n{number}', '[[7]]' if number < 6 else '') for number in range(8)})
        self.index({'20-knowledge/3.md': changed})
        with mock.patch.object(health, '_EXTENSIONS_AVAILABLE', False):
            output, read = self.staged(0, most=4)
            self.assertEqual((read, output.count('\n')), ([blob_id(changed.encode())], 1))
            self.assertIn('확장 경고를 보지 않는다', output)
            self.index({'20-knowledge/7.md': None})
            self.assertEqual(self.staged(1, most=8)[0].count("'7' 백링크가 남아 있음"), 5)


class CommitProcessCountTests(unittest.TestCase):
    """A real `git commit` with the installed hook, counted by git's own trace: one file for each process."""

    SIZES = (30, 120)

    def build(self, count):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        vault = Path(folder.name).resolve() / 'vault'
        installed = vault / '00-meta' / 'scripts'
        (installed / 'git-hooks').mkdir(parents=True)
        for source in (*SCRIPTS.glob('vault_*.py'), SCRIPTS / 'secret_filter.py'):
            shutil.copyfile(source, installed / source.name)
        hook = installed / 'git-hooks' / 'pre-commit'
        shutil.copyfile(ROOT / 'assets' / 'git-hooks' / 'pre-commit', hook)
        hook.chmod(0o755)
        self.git(vault, 'init', '-q')
        with (vault / '.git' / 'config').open('a', encoding='utf-8', newline='\n') as stream:
            stream.write(SETTINGS)
        self.write(vault, {CONFIG: config(), '.gitignore': '00-meta/scripts/\n', 'plan.txt': 'first\n',
                           'n/popular.md': note('popular'), 'n/lonely.md': note('lonely', 'word ' * 50),
                           **{f'n/{number}.md': note(f'n{number}', '[[popular]]') for number in range(count)}})
        self.git(vault, 'add', '-A')
        self.git(vault, 'commit', '-q', '-m', 'seed')
        self.git(vault, 'config', 'core.hooksPath', '00-meta/scripts/git-hooks')
        return vault

    def git(self, vault, *args, expected=0, **variables):
        result = subprocess.run(['git', *args], cwd=vault, capture_output=True, timeout=600,
                                env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1', **variables})
        self.assertEqual(result.returncode, expected, result.stderr.decode('utf-8', 'replace'))
        return result

    def write(self, vault, files):
        for path, text in files.items():
            (vault / path).parent.mkdir(parents=True, exist_ok=True)
            (vault / path).write_bytes(text.encode())

    def commit(self, vault, name, expected=0):
        """The number of git processes that one commit starts, the commit itself included."""
        trace = vault.parent / f'trace {name}'
        trace.mkdir()
        result = self.git(vault, 'commit', '-q', '-m', name, expected=expected, GIT_TRACE2_EVENT=str(trace))
        return len(list(trace.iterdir())), result.stderr.decode('utf-8')

    def counts(self, count):
        """Commit the six kinds of change one after the other; the last one is blocked."""
        vault = self.build(count)
        starts = {}

        def commit(name, *stage):
            self.git(vault, *stage)
            starts[name] = self.commit(vault, name)[0]

        self.write(vault, {'n/3.md': note('n3', 'changed [[popular]]')})
        commit('one changed note', 'add', '--', 'n/3.md')
        self.write(vault, {'plan.txt': 'second\n'})
        commit('only a text file', 'add', '--', 'plan.txt')
        self.write(vault, {f'n/{number}.md': note(f'n{number}', 'again [[popular]]') for number in range(count)})
        commit('every note', 'add', '--', 'n')
        commit('renamed note', 'mv', 'n/lonely.md', 'n/renamed.md')
        commit('deleted note', 'rm', '-q', 'n/renamed.md')
        self.git(vault, 'rm', '-q', 'n/popular.md')
        starts['deleted note with links'], output = self.commit(vault, 'blocked', expected=1)
        self.assertEqual(output.count("삭제·개명된 노트 'popular' 백링크가 남아 있음"), count)
        return starts

    def test_a_commit_starts_the_same_few_git_processes_in_a_vault_four_times_as_large(self):
        isolate_git(self)
        small, large = (self.counts(count) for count in self.SIZES)
        self.assertEqual(small, large)
        self.assertEqual(len(large), 6)
        self.assertLessEqual(max(large.values()), 10, large)


if __name__ == '__main__':
    unittest.main()
