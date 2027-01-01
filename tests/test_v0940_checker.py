"""The checker reads notes as YAML, Obsidian and git do, and says where to repair what.

Front matter, links, log lines, vaults with more notes than the extra checks read, notes that are
not UTF-8, merges, and a vault in a sub-folder of a larger repository.
"""
from __future__ import annotations

import contextlib
from datetime import date
import io
import itertools
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unicodedata
import unittest
from unittest import mock

try:
    from _git_env import isolate_git
except ImportError:  # run as tests.<module> from the repository root
    from tests._git_env import isolate_git

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'skills' / 'agentic-vault' / 'scripts'
TEMPLATES = ROOT / 'assets' / 'templates'
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import vault_healthcheck as health  # noqa: E402

REPORT = '00-meta/health-report.md'
CONFIG = {
    'vault_name': '시험', 'required_keys': ['title', 'type', 'status'],
    'enums': {'type': ['concept', 'reference'], 'status': ['active', 'draft', 'archive']},
    'frontmatter_roots': ['20-knowledge'], 'index_note': '00-meta/index.md', 'log_note': '',
    'hot_note': '', 'handoff_note': '', 'ssot_note': '', 'rules_dir': '', 'health_report': REPORT,
}
GOOD = 'title: "가 노트"\ntype: concept\nstatus: active'


def note(front=GOOD, body='본문\n'):
    return f'---\n{front}\n---\n{body}'


def index(*names):
    return note('title: "목차"\ntype: reference\nstatus: active', ''.join(f'- [[{name}]] 설명\n' for name in names))


def run_main(vault, *args):
    """(exit code, stdout, stderr) of one run in this process."""
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.object(sys, 'argv', ['vault_healthcheck.py', '--vault', str(vault), *args]), \
            contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = health.main()
    return code, out.getvalue(), err.getvalue()


def write(folder, files):
    for path, data in files.items():
        target = folder / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data if isinstance(data, bytes) else data.encode('utf-8'))


def settings(**changes):
    return json.dumps({**CONFIG, **changes}, ensure_ascii=False)


class FullRun:
    """One full check of a made-up vault."""

    def __init__(self, files, **changes):
        with tempfile.TemporaryDirectory() as folder:
            vault = Path(folder).resolve() / 'vault'
            write(vault, {'00-meta/vault-config.json': settings(**changes), **files})
            self.code, out, self.err = run_main(vault, '--json-summary')
            self.report = (vault / REPORT).read_text(encoding='utf-8')
        self.summary = json.loads(out.splitlines()[-1])

    def section(self, number):
        """The list lines of one section of the report."""
        found = re.search(rf'^## {number}\. .*?(?=^## |\Z)', self.report, re.DOTALL | re.MULTILINE)
        return [line for line in (found[0] if found else '').splitlines()
                if line.startswith('- ') and line != '- 없음']


def commit_errors(front, path='20-knowledge/n.md', body='본문\n', **changes):
    return health._staged_schema_errors(path, note(front, body), health.validate_config({**CONFIG, **changes}))


# front matter, line in the note, a part of the message. A YAML 1.1 parser stops at every one of them.
BROKEN = (
    ('title: 새: 둘\ntype: concept\nstatus: active', 2, "': '"),
    ('title: "새 노트\ntype: concept\nstatus: active', 2, '따옴표(")가 닫히지 않았다'),
    ("title: '새 노트\ntype: concept\nstatus: active", 2, "따옴표(')가 닫히지 않았다"),
    ('title: "새" 노트\ntype: concept\nstatus: active', 2, '닫는 따옴표 뒤에 글'),
    ('title: 새\n  둘째: 줄\ntype: concept\nstatus: active', 3, '윗줄에서 이어지는'),
    (f'{GOOD}\ntags: [가, 나', 5, '괄호([)가 닫히지 않았다'),
    (f'{GOOD}\ntags: [가, 나 # 다]\n', 5, '# 뒤는 주석'),
    (f'{GOOD}\ntags: [가, 나] 다', 5, '닫는 괄호 뒤에 글'),
    (f'{GOOD}\ntags: ["가" 나]', 5, '쉼표'),
    (f'{GOOD}\ntags: {{가: [나}}', 5, '짝이 맞지 않다'),
    (f'{GOOD}\ntags:\n\t- 가', 6, '탭으로 들여썼다'),
    (f'{GOOD}\ntags:\n  - "가\n  - 나', 6, '따옴표'),
    # The line that is wrong is named, not the healthy one below it.
    (f'summary:제목\n{GOOD}', 2, '키도 목록 항목도 아닌 줄'),
    ('title: 새\nsummary: 첫 줄\n둘째 줄\n셋째 줄\ntype: concept\nstatus: active', 4, '키도 목록 항목도 아닌 줄'),
    (f'{GOOD}\nsummary: 첫 줄\n둘째 줄', 6, '키도 목록 항목도 아닌 줄'),
    ('title: 새\n"둘째 줄"\ntype: concept\nstatus: active', 3, '키도 목록 항목도 아닌 줄'),
    (f'"머리 글"\n{GOOD}', 2, '키도 목록 항목도 아닌 줄'),
    (f'머리 글 # 메모\n{GOOD}', 2, '키도 목록 항목도 아닌 줄'),
    (f'---\n{GOOD}', 2, '키도 목록 항목도 아닌 줄'),
    (f'{GOOD}\nmeta:\n  author:홍\n  year: 2026', 6, '키도 목록 항목도 아닌 줄'),
    (f'{GOOD}\nmeta:\n  첫 줄\n  둘째: 줄', 7, '윗줄에서 이어지는'),
    (f'{GOOD}\ntags: [가, 나\nrelated: ["다"]\ncreated: 2026-12-31', 5, '괄호([)가 닫히지 않았다'),
    # Characters that YAML keeps for itself.
    (f'{GOOD}\nowner: @홍길동', 5, '@ 로 시작할 수 없다'),
    (f'{GOOD}\ncommand: `git log`', 5, '` 로 시작할 수 없다'),
    (f'{GOOD}\nrate: %50', 5, '% 로 시작할 수 없다'),
    (f'{GOOD}\nsummary: *중요* 표시', 5, '* 로 시작할 수 없다'),
    (f'{GOOD}\nsummary: !중요', 5, '! 로 시작할 수 없다'),
    (f'{GOOD}\nowner: ? 미정', 5, '? 로 시작할 수 없다'),
    (f'{GOOD}\n@owner: 홍길동', 5, '@ 로 시작할 수 없다'),
    (f'{GOOD}\ntags: [가, @나]', 5, '@ 로 시작할 수 없다'),
    (f'{GOOD}\ntags:\n  - 가\n  - `나`', 7, '` 로 시작할 수 없다'),
    (f'{GOOD}\ntags: - 가', 5, "'- '는 다음 줄에"),
)
# Forms that a YAML parser reads and the checker does not follow: it says nothing about them.
NOT_FOLLOWED = (
    '{"title": "가", "type": "concept", "status": "active"}', '{\n  "title": "가",\n  "tags": ["나"]\n}', '{title: 가}',
    '? title\n: 가\ntype: concept\nstatus: active', f'{GOOD}\nrows: [[1, 2], [3, 4]]', f'{GOOD}\nrows:\n- [[1, 2],\n   [3]]',
    f'{GOOD}\n&a: 값', f'{GOOD}\ntags: [가, ?"나{{다}}"]',
)
# front matter and what a YAML 1.1 parser reads from it; a list, a map or a block text is left out.
READ = (
    ('status: active # 진행 중', {'status': 'active'}),
    ('status : active', {'status': 'active'}),
    ('"status": active', {'status': 'active'}),
    ("'status' : 'active'   # 진행 중", {'status': 'active'}),
    ('title: "새: 둘"  # 셋', {'title': '새: 둘'}),
    ("title: 'It''s 새 노트'", {'title': "It's 새 노트"}),
    ('title: "두 줄에\n  걸친 값"\nstatus: active', {'title': '두 줄에 걸친 값', 'status': 'active'}),
    ('title: 두 줄에\n  걸친 값\nstatus: active', {'title': '두 줄에 걸친 값', 'status': 'active'}),
    ('title: https://example.invalid/a:b#c', {'title': 'https://example.invalid/a:b#c'}),
    ('title: C# 정리', {'title': 'C# 정리'}),
    ('title: 가 "나" [다] {라}', {'title': '가 "나" [다] {라}'}),
    ('tags: [가,\n  "나, ]"]  # 다\nstatus: active', {'status': 'active'}),
    ('tags: {가: 1, "나": [다]}\nstatus: active', {'status': 'active'}),
    ('note: |\n  첫 줄: 둘: 셋\n  [닫지 않은 "글\nstatus: active', {'status': 'active'}),
    ("note: >-\n    '닫지 않은 글\n\nstatus: active", {'status': 'active'}),
    ('related:\n- "[[가]]"\n- \'[[나]]\'\nstatus: active', {'status': 'active'}),
    ('more:\n  status: 안쪽\nstatus: active', {'status': 'active'}),
    ('# 처음\n\n  # 들여쓴 주석\nstatus: active', {'status': 'active'}),
    ('owner: "@홍길동"\nmail: a@example.invalid\nrate: 50%', {'owner': '@홍길동', 'mail': 'a@example.invalid', 'rate': '50%'}),
    ('low: -3\nguess: ?아마\nplain: 별표 *하나*\ntext: 첫 줄\n  @둘째 줄', {'low': '-3', 'guess': '?아마', 'plain': '별표 *하나*'}),
    ('first: &a 값\nsecond: *a\nstatus: active', {'status': 'active'}),
)
TITLES = ('title: 노트 {}', 'title: "노트: {}"', "title: '노트 {}: 둘'", 'title: 노트 {} # 임시', 'title : 노트 {}',
          '"title": 노트 {}', 'title: https://example.invalid/{}', 'title: "노트 {}\n  둘째 줄"',
          'title: >-\n  노트 {}: 둘\n  셋째', '# 설명: 처음\ntitle: 10:30 회의 {} C# "인용"')
TYPES = ('type: concept', "type : 'concept'  # 종류", '"type": "concept"')
EXTRAS = ('tags: [가, 나]', 'tags: [가,\n       나]  # 둘', 'tags:\n  - 가\n  - 나', 'tags:\n- "가: 나"\n- 다',
          'related: ["[[가 노트]]", "[[나 노트|둘: 셋]]"]', 'meta:\n  status: 안쪽\n  크기: {가로: 1, 세로: 2}',
          "note: |\n  '닫지 않은 글: 둘\n\n  [셋", 'domain:\ncreated: 2026-12-31', 'aliases: []\nrating: 4.5',
          '# 주석만: 있는 줄\nupdated: 2026-12-31   # 오늘')


def healthy_notes():
    """300 notes, each written in another style."""
    styles = itertools.product(TITLES, TYPES, EXTRAS)
    return {f'20-knowledge/노트 {number:03d}.md': note(f'{title.format(number)}\n{kind}\nstatus: active\n{extra}')
            for number, (title, kind, extra) in enumerate(styles)}


class FrontmatterTests(unittest.TestCase):
    def test_broken_yaml_blocks_the_commit_and_names_the_line(self):
        for front, line, words in BROKEN:
            with self.subTest(front=front):
                errors = commit_errors(front)
                self.assertEqual(len(errors), 1, errors)
                self.assertTrue(errors[0].startswith(
                    f'스테이징 차단: 20-knowledge/n.md:{line} — 프런트매터 YAML 오류: '), errors)
                self.assertIn(words, errors[0])

    def test_broken_yaml_is_fatal_in_the_full_check(self):
        notes = {f'20-knowledge/{number}.md': note(front) for number, (front, _line, _words) in enumerate(BROKEN)}
        run = FullRun({**notes, '00-meta/index.md': index(*range(len(BROKEN)))})
        found = sorted(line.split(' → ')[0] for line in run.section('1b'))
        self.assertEqual(found, sorted(f'- 20-knowledge/{number}.md:{line}'
                                       for number, (_front, line, _words) in enumerate(BROKEN)))
        self.assertEqual((run.code, run.summary['critical']), (1, len(BROKEN)))

    def test_a_form_that_is_not_followed_is_not_called_broken(self):
        for front in NOT_FOLLOWED:
            with self.subTest(front=front):
                self.assertEqual(commit_errors(front), [])
        # `[[1, 2]]` looks like a link, and a key that is missing beside a nested `?` is still missed.
        self.assertIn('따옴표 없는 위키링크', commit_errors(f'{GOOD}\nrows: [[1, 2]]')[0])
        self.assertEqual(len(commit_errors('title: 가\ntype: concept\nmeta:\n  ? 나\n  : 다')), 1)

    def test_values_are_read_as_yaml_reads_them(self):
        for front, expected in READ:
            with self.subTest(front=front):
                reading = health.read_frontmatter(front)
                self.assertEqual(reading.errors, [])
                self.assertEqual({key: reading.values.get(key) for key in expected}, expected)
        self.assertEqual(health.read_frontmatter('more:\n  status: 안쪽').values, {'more': ''})

    def test_three_hundred_healthy_notes_have_no_fatal_finding(self):
        notes = healthy_notes()
        self.assertEqual(len(notes), 300)
        config = health.validate_config(CONFIG)
        self.assertEqual([error for path, text in notes.items()
                          for error in health._staged_schema_errors(path, text, config)], [])
        run = FullRun({**notes, '20-knowledge/가 노트.md': note(), '20-knowledge/나 노트.md': note(),
                       '00-meta/index.md': index('가 노트', '나 노트', *(Path(path).stem for path in notes))})
        self.assertEqual((run.code, run.summary['critical'], run.summary['issues']), (0, 0, 0), run.report[-3000:])

    def test_every_template_passes_with_the_configuration_of_a_new_vault(self):
        config = health.validate_config(json.loads((TEMPLATES / 'vault-config.json').read_text(encoding='utf-8')))
        checked = 0
        for path in sorted(TEMPLATES.rglob('*.md')):
            text = re.sub(r'\{\{DATE\}\}', '2026-12-31', path.read_text(encoding='utf-8'))
            text = re.sub(r'\{\{[^{}]*\}\}', '시험', text)
            if health.split_frontmatter(text)[0] is not None:
                checked += 1
                with self.subTest(template=path.name):
                    self.assertEqual(health._staged_schema_errors('20-knowledge/n.md', text, config), [])
        self.assertGreater(checked, 8)

    def test_a_line_whose_link_needs_quotes_has_that_message_only(self):
        self.assertEqual(commit_errors(f'{GOOD}\nrelated: [[가]] 나'), [
            '스테이징 차단: 20-knowledge/n.md:5 — 프런트매터 내 따옴표 없는 위키링크: related: [[가]] 나'])

    def test_the_readers_do_twice_the_work_for_twice_the_text(self):
        def steps(function, *args):
            count = 0

            def trace(frame, event, _arg):
                nonlocal count
                count += 1
                return trace if frame.f_code.co_filename == health.__file__ else None

            before = sys.gettrace()
            sys.settrace(trace)
            try:
                function(*args)
            finally:
                sys.settrace(before)
            return count

        for repeated in ('tags: [가, "나"]\n', 'title: "열린\n', 'a: [\n', '- "가" 나\n', 'a: 가\n  나\n', '\t- "\n', 'a: 가\n나\n다\n'):
            with self.subTest(front=repeated):
                self.assertLess(steps(health.read_frontmatter, repeated * 800),
                                2.5 * steps(health.read_frontmatter, repeated * 400))
        for shape in (lambda n: ['```', 'x'] * n, lambda n: ['`' * (3 + n - i) for i in range(n)] + ['x'] * n,
                      lambda n: ['~~~', '```'] * n):
            self.assertLess(steps(health._fenced_lines, shape(800)), 2.5 * steps(health._fenced_lines, shape(400)))

    def test_link_lines_and_yaml_errors_are_matched_without_comparing_each_pair(self):
        class Row(int):
            compared = 0
            __hash__ = int.__hash__

            def __eq__(self, other):
                Row.compared += 1
                return int(self) == int(other)

        front = 'k: a: b\nl: [[가]]\n' * 400
        rows = [Row(row) for row in health.unquoted_frontmatter_link_lines(front)]
        with mock.patch.object(health, 'unquoted_frontmatter_link_lines', return_value=rows):
            problems = health._schema_problems(f'---\n{front}---\n', front, health.read_frontmatter(front), [], {})
        self.assertEqual((len(problems['yaml']), len(problems['link'])), (400, 400))
        self.assertLess(Row.compared, 4000)


class MessageTests(unittest.TestCase):
    def test_a_wrong_value_names_the_line_and_the_allowed_values(self):
        self.assertEqual(commit_errors('title: "가"\ntype: concept\nstatus: 진행중'), [
            '스테이징 차단: 20-knowledge/n.md:4 — Enum 위반: status=진행중 (허용: active, draft, archive)'])
        run = FullRun({'20-knowledge/n.md': note('title: "가"\ntype: concept\nstatus: 진행중'),
                       '00-meta/index.md': index('n')})
        self.assertEqual(run.section(3), ['- 20-knowledge/n.md:4 → status: `진행중` (허용: active, draft, archive)'])

    def test_the_marks_of_an_unfinished_merge_get_one_message(self):
        front = ('<<<<<<< HEAD\ntitle: "가"\n||||||| base\ntitle: "다"\n=======\ntitle: "나"\n>>>>>>> side\n'
                 'type: concept\nstatus: active')
        errors = commit_errors(front)
        self.assertEqual(len(errors), 1, errors)
        self.assertTrue(errors[0].startswith(
            '스테이징 차단: 20-knowledge/n.md:2 — 프런트매터 YAML 오류: 끝내지 않은 병합'), errors)
        self.assertTrue(errors[0].endswith('`<<<<<<< HEAD`'), errors)
        # Another fault beside them keeps its own message, and such a line inside a block text is no mark.
        self.assertEqual(['병합' in error for error in commit_errors(f'{front}\nowner: @가')], [True, False])
        self.assertEqual(commit_errors(f'{GOOD}\nsummary: |\n  =======\n  글'), [])

    def test_a_mark_of_an_unfinished_merge_on_the_first_line_gets_the_same_message(self):
        config = health.validate_config(CONFIG)
        torn = f'<<<<<<< HEAD\r\n{note()}=======\r\n{note()}>>>>>>> side\r\n'
        self.assertEqual(health._staged_schema_errors('20-knowledge/n.md', torn, config), [
            f'스테이징 차단: 20-knowledge/n.md:1 — 프런트매터 YAML 오류: 끝내지 않은 병합의 표시다. 두 쪽 가운데 남길 줄만 두고 표시 줄을 모두 지운다: `<<<<<<< HEAD`'])
        for text in ('==========\n글\n', '<<<<<<<< 글\n', '>>>>>>>글\n'):
            with self.subTest(text=text):
                self.assertEqual(health._staged_schema_errors('20-knowledge/n.md', text, config),
                                 ['스테이징 차단: 20-knowledge/n.md — 프런트매터 누락'])
        run = FullRun({'20-knowledge/n.md': torn, '00-meta/index.md': index('n')})
        self.assertEqual((run.section('1'), run.section('1b'), run.summary['critical']), (
            [], [f'- 20-knowledge/n.md:1 → 끝내지 않은 병합의 표시다. 두 쪽 가운데 남길 줄만 두고 표시 줄을 모두 지운다: `<<<<<<< HEAD`'], 1))

    def test_a_forgotten_closing_line_is_asked_for_first_when_a_rule_stands_in_the_body(self):
        first = '마지막 키 아래에 닫는 줄(`---`)이 빠졌는지 먼저 본다'
        body = '\n# 단가 회의\n\n오늘 단가를 정했다.\n\n- [ ] 첫째 일\n\n**둘째** 문단이다.'
        errors = commit_errors(GOOD + '\n' + body)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn(f'n.md:8 — 프런트매터 YAML 오류: {first}', errors[0])
        self.assertTrue(errors[0].endswith('더 들여쓴다: `오늘 단가를 정했다.`'), errors)
        self.assertEqual(commit_errors(GOOD, body=body), [])  # what the message asks for is the repair
        for front, asked in ((f'{GOOD}\n\n둘째 줄', True), (f'{GOOD}\n# 제목\n둘째 줄', True),
                             (f'{GOOD}\ntags:\n  - 가\n\n"인용" 글', True), (f'{GOOD}\n\ntags: [가]\n\n본문', True),
                             (f'{GOOD}\n둘째 줄', False), (f'{GOOD}\n\ntags: [가]\n둘째 줄', False),
                             (f'{GOOD}\n\ntags:\n  - @가', False), (f'{GOOD}\n\ntags: [가, 나', False),
                             ('title: "가"\n\n# 분류\n둘째 줄\ntype: concept\nstatus: active', False),
                             ('title: "가"\ntype: concept\n\nstatus:active', False),
                             (f'{GOOD}\n\n<<<<<<< HEAD\ntags: [가]\n=======\ntags: [나]\n>>>>>>> side', False)):
            with self.subTest(front=front):
                errors = commit_errors(front)
                self.assertTrue(errors)
                self.assertEqual([first in error for error in errors], [asked] + [False] * (len(errors) - 1), errors)

    def test_a_body_that_starts_with_a_rule_has_no_front_matter_to_close(self):
        config = health.validate_config(CONFIG)
        for lines, opened in (('오늘 정한 일은 다음과 같다: 첫째', False), ('10:30 회의', False), ('https://example.invalid 참고', False),
                              ('**참석**: 홍길동', False), ('1. 첫째: 둘', False), ('# 회의\n참석: 홍길동', False), ('글\n\ntitle: 가', False),
                              ('title:가', True), ('# 처음\ntitle: 가', True), ('tags:\n  - 가', True), ('"created" : 2026', True)):
            with self.subTest(lines=lines):
                errors = health._staged_schema_errors('20-knowledge/n.md', f'---\n{lines}\n본문\n', config)
                self.assertEqual(len(errors), 1)
                self.assertTrue(errors[0].endswith('닫는 줄이 없다. 마지막 키 아래에 `---`만 적은 줄을 넣는다' if opened
                                                   else '— 프런트매터 누락'), errors)

    def test_front_matter_without_its_closing_line_is_named_as_such(self):
        opened = ('---\ntitle: "가"\n본문\n', '---\ntitle: "가"\n...\n본문\n', '---\ntitle: "가"\n ---\n본문\n',
                  '---\r\ntitle: "가"\r\n본문\r\n')
        without = ('본문\n', '# 제목\n', '---\n\n본문\n', '---\n- 가\n')
        config = health.validate_config(CONFIG)
        for texts, end in ((opened, '마지막 키 아래에 `---`만 적은 줄을 넣는다'), (without, '프런트매터 누락')):
            for text in texts:
                with self.subTest(text=text):
                    errors = health._staged_schema_errors('20-knowledge/n.md', text, config)
                    self.assertEqual(len(errors), 1)
                    self.assertTrue(errors[0].startswith('스테이징 차단: 20-knowledge/n.md — 프런트매터 누락'), errors)
                    self.assertTrue(errors[0].endswith(end), errors)
        run = FullRun({'20-knowledge/가.md': opened[0], '20-knowledge/나.md': without[0], '00-meta/index.md': index('가', '나')})
        listed = sorted(run.section('1'))
        self.assertEqual([line.split(':')[0] for line in listed], ['- 20-knowledge/가.md', '- 20-knowledge/나.md'])
        self.assertIn('닫는 줄이 없다', listed[0])
        self.assertEqual(run.summary['critical'], 2)

    def test_a_missing_key_says_where_its_name_stands(self):
        self.assertEqual(commit_errors('title: "가"\n  type: concept\nstatus: active')[-1],
                         '스테이징 차단: 20-knowledge/n.md — 필수 키 누락: type (3행에 그 이름이 있지만 맨 위 키로 '
                         '읽히지 않는다. 들여쓰기, 콜론 뒤 빈칸, 앞줄의 닫히지 않은 따옴표를 본다)')
        self.assertEqual(commit_errors('title: "가"\ntype: concept'),
                         ['스테이징 차단: 20-knowledge/n.md — 필수 키 누락: status'])

    def test_lines_are_counted_from_the_start_of_the_file(self):
        text = '---\n\n\ntitle: "가"\r\ntype: concept\r\nstatus: x\n---\n'
        config = health.validate_config(CONFIG)
        self.assertIn('n.md:6 — Enum', health._staged_schema_errors('20-knowledge/n.md', text, config)[0])

    def test_a_character_that_only_python_takes_for_a_line_break_breaks_nothing(self):
        """U+2028, U+2029 and U+0085 come with copied text; Obsidian reads them as part of the value."""
        for sign in '\u2028\u2029\x85':
            front = f'title: 가{sign}노트\ntype: concept\nstatus: active'
            with self.subTest(sign=ascii(sign)):
                self.assertEqual(commit_errors(front), [])
                self.assertEqual(health.read_frontmatter(front).values['title'], f'가{sign}노트')
                self.assertIn('n.md:5 — 프런트매터 YAML 오류', commit_errors(f'{front}\nowner: @a')[0])
                self.assertIn('n.md:5 — 프런트매터 내 따옴표 없는 위키링크', commit_errors(f'{front}\nrelated: [[가]]')[0])

    def test_withdrawn_and_superseded_pass_in_a_new_vault_and_name_the_setting_in_an_old_one(self):
        enums = json.loads((TEMPLATES / 'vault-config.json').read_text(encoding='utf-8'))['enums']
        for status in ('withdrawn', 'superseded'):
            with self.subTest(status=status):
                front = f'title: "가"\ntype: concept\nstatus: {status}'
                self.assertEqual(commit_errors(front, enums=enums), [])
                self.assertIn(f'00-meta/vault-config.json의 enums.status에 {status}를 더한다', commit_errors(front)[0])

    def test_every_warning_code_has_a_korean_explanation(self):
        catalog = (ROOT / 'docs' / 'diagnostic-codes.md').read_text(encoding='utf-8')
        table = catalog.split('## Lint extension warning codes')[1].split('\n## ')[0]
        codes = set(re.findall(r'^\| `([a-z0-9-]+)` \|', table, re.MULTILINE))
        source = Path(health.__file__).read_text(encoding='utf-8')
        codes |= set(re.findall(r'"((?:sync|checkpoint|staged)-[a-z]+(?:-[a-z]+)*)"', source))
        self.assertGreater(len(codes), 30)
        self.assertEqual(codes - health.WARNING_HELP.keys(), set())
        found = {'code': 'missing-anchor', 'issue_id': 'x', 'severity': 'warning'}
        self.assertRegex(health.warning_help_lines([found, found])[0], r'^  \[missing-anchor\] .*[가-힣]')


class LinkTests(unittest.TestCase):
    def linked(self, name, *links):
        """Sections 5, 6, 6b and 6c of a vault whose index links to one note in these ways."""
        table = '| 노트 |\n|---|\n' + ''.join(f'| {link} |\n' for link in links)
        run = FullRun({f'20-knowledge/{name}.md': note(), '00-meta/index.md': note(body=table)})
        return [run.section(number) for number in (5, 6, '6b', '6c')]

    def test_a_link_finds_its_note_as_in_obsidian(self):
        for name, link in (('가 노트', '[[가 노트\\|별칭]]'), ('가 노트', '[[20-knowledge/가 노트\\|별칭]]'),
                           ('가 노트', f'[[{unicodedata.normalize("NFD", "가 노트")}]]'),
                           (unicodedata.normalize('NFD', '가 노트'), '[[가 노트]]'), ('API Guide', '[[api guide#절]]'),
                           ('회의 2026.12.31', '[[회의 2026.12.31]]'), ('v1.2', '[[v1.2|둘째 판]]'),
                           ('그림.png', '[[그림.png]]')):
            with self.subTest(name=name, link=link):
                self.assertEqual(self.linked(name, link), [[], [], [], []])

    def test_a_folder_in_another_letter_case_or_unicode_form_is_no_missing_note(self):
        notes = {'20-knowledge/Guide/API.md': note(), '20-knowledge/가/나 노트.md': note()}
        for link, missing in (('20-knowledge/guide/api', 0), ('20-KNOWLEDGE/Guide/API.md', 0), ('./guide/api#절', 0),
                              ('/20-knowledge/Guide/API', 0), (unicodedata.normalize('NFD', '20-knowledge/가/나 노트'), 0),
                              ('20-knowledge/guide/ap', 1), ('guide/api', 1), ('20-knowledge/가/다 노트', 1), ('../guide/api', 1)):
            for promoted in ([], ['missing-link-path']):
                with self.subTest(link=link, promoted=promoted), mock.patch.object(
                        health, '_validated_warning_policy', return_value={'promoted_codes': promoted}):
                    found = health.extension_warnings({**notes, '20-knowledge/n.md': note(body=f'[[{link}]]\n')}, CONFIG)
                    self.assertEqual([x['severity'] for x in found if x['code'] == 'missing-link-path'],
                                     ['fatal' if promoted else 'warning'] * missing)

    def test_a_missing_heading_is_named_through_a_folder_in_another_letter_case(self):
        notes = {'20-knowledge/Guide/API.md': note(body='## 있는 절\n\n글 ^b1\n\n## 절 `코드`\n'), 'API.md': note(), 'Top.md': note()}
        for links, missing in (('[[20-knowledge/guide/api#없는 절]]', ['없는 절']), ('[[./guide/api#^b2|별칭]]', ['^b2']),
                               ('| [[/20-knowledge/Guide/API#없는 절\\|별칭]] |', ['없는 절']), ('[[../top#없는 절]]', ['없는 절']),
                               ('[[20-knowledge/guide/api#없는 절]] [[20-knowledge/Guide/API#없는 절]]', ['없는 절'] * 2),
                               # Links that work, and links that the check never looked into.
                               ('[[20-knowledge/guide/api#있는 절]] [[./guide/api#^b1]]', []), ('[[20-knowledge/guide/api]] [[#없는 절', []),
                               ('| [[20-knowledge/guide/api#있는 절\\|별칭]] |', []), ('`[[20-knowledge/guide/api#없는 절]]` [[./guide/api]]', []),
                               ('```\n[[20-knowledge/guide/api#없는 절]]\n```\n[[./guide/api#있는 절]] [[API#없는 절]]', []),
                               ('[[./guide/api#절 `코드`]] [[./guide/api#있는 절#아래 절]]', [])):
            with self.subTest(links=links):
                found = health.extension_warnings({**notes, '20-knowledge/n.md': note(body=links + '\n')}, CONFIG)
                found = [x for x in found if x['code'] in ('missing-anchor', 'missing-link-path')]
                self.assertEqual([x['details'].get('anchor') for x in found], missing)
                for x in found:  # the same finding as for the link in the spelling of the note
                    self.assertEqual((x['code'], x['path']), ('missing-anchor', '20-knowledge/n.md'))
                    self.assertIn(x['details']['target'], notes)
        exact, other = ([x for x in health.extension_warnings({**notes, 'n.md': note(body=f'[[{link}#없는 절]]')}, CONFIG)]
                        for link in ('20-knowledge/Guide/API', '20-knowledge/GUIDE/api'))
        self.assertEqual(exact, other)

    def test_only_a_target_that_ends_like_a_file_is_an_attachment(self):
        dead = self.linked('n', '[[n]]', '![[그림.png]]', '[[자료.7z]]', '[[영상.mp4]]', '[[회의 12.31]]', '[[없는 노트\\|별칭]]')[0]
        self.assertEqual(dead, ['- 00-meta/index.md:12 → [[회의 12.31]]', '- 00-meta/index.md:13 → [[없는 노트]]'])


class LogTests(unittest.TestCase):
    def scan(self, *lines):
        """(lines without a tag or with a wrong form, lines with an unknown tag), as line numbers."""
        with tempfile.TemporaryDirectory() as folder:
            vault = Path(folder).resolve()
            write(vault, {'log.md': '---\ntitle: "기록"\n---\n' + '\n'.join(lines) + '\n'})
            found = health.scan_log_tag_gaps(vault, vault / 'log.md', {'ops'}, date(2026, 12, 1))
        return tuple([int(item.split('행')[0]) for item in items] for items in found)

    def test_only_a_list_line_that_starts_with_a_date_is_an_entry(self):
        self.assertEqual(self.scan(
            '- 2026-12-03 10:00 | 도우미 | [ops] 정리', '  - 근거: 2026-12-02 회의', '  - 2026-12-02 들여쓴 줄',
            '- [[2026-12-02 회의]]', '- 참고: 2026-12-02', '~~~', '- 2026-12-02 견본', '~~~', '````', '```',
            '- 2026-12-02 견본', '````', '2026-12-02에 옮겼다', '| 2026-12-02 | 표 |',
            '- 2026-11-30 | 도우미 | 도입 전'), ([], []))

    def test_an_entry_in_another_form_is_broken(self):
        entries = ('- 2026/12/03 | 도우미 | [ops] 가', '- 2026.12.03 | 도우미 | [ops] 가', '- 2026-02-30 | 도우미 | [ops] 가',
                   '- 2026-12-32 | 도우미 | [ops] 가', '2026-12-03 10:00 | 도우미 | [ops] 가', '* 2026-12-03 | 도우미 | [ops] 가',
                   '- **2026-12-03** | 도우미 | [ops] 가', '- 2026-12-03 [ops] 가', '- 2026-12-3 | 도우미 | [ops] 가',
                   '- 2026-12-03 | 도우미 | 태그 없음')
        # 2026-02-30 lies before the day from which tags are asked for.
        self.assertEqual(self.scan(*entries)[0], [4, 5, 7, 8, 9, 10, 11, 12, 13])
        self.assertEqual(self.scan('- 2026-12-03 | 도우미 | [기타] 가'), ([], [4]))

    def test_an_entry_before_the_day_in_the_settings_needs_no_tag(self):
        log = note(body='- 2026-12-02 10:00 | 도우미 | 정리\n- 2026-12-01 10:00 | 도우미 | 정리\n- 2026-11-30 10:00 | 도우미 | 정리\n')
        for day, lines in (('2026-12-01', [6, 7]), ('', [6, 7, 8])):
            with self.subTest(day=day):
                run = FullRun({'00-meta/log.md': log, '00-meta/index.md': index('log')},
                              log_note='00-meta/log.md', log_tags=['ops'], log_tag_epoch=day)
                self.assertEqual([int(re.search(r'(\d+)행', line)[1]) for line in run.section(9)], lines)

    def test_a_fence_that_stays_open_hides_nothing(self):
        self.assertEqual(self.scan('```', '- 2026-12-03 | 도우미 | 가')[0], [5])


class SizeTests(unittest.TestCase):
    def test_a_healthy_vault_larger_than_the_extra_checks_read_has_no_issue(self):
        names = [f'노트 {number}' for number in range(257)]
        run = FullRun({**{f'20-knowledge/{name}.md': note() for name in names}, '00-meta/index.md': index(*names)})
        self.assertEqual((run.code, run.summary['issues']), (0, 0))
        self.assertIn('## 15. 확장 경고 (0)', run.report)
        self.assertIn('비밀 값 검사는 노트 258개 중 256개, 출처 검사는 258개 중 0개를 봤다', run.report)
        self.assertIn('고칠 것은 없다', run.report)

    def test_only_the_size_is_explained_away(self):
        config = health.validate_config(CONFIG)
        many = {f'n/{number}.md': note() for number in range(1000)}
        self.assertEqual([x['severity'] for x in health.extension_warnings(many, config)], ['info'])
        self.assertEqual(health.extension_warnings(dict(list(many.items())[:256]), config), [])
        # A finding of its own, an input that was not read and a promoted code stay visible.
        broken = {**many, 'a.md': note(body='[[n/1#없는 제목]]\n')}
        self.assertIn('missing-anchor', {x['code'] for x in health.extension_warnings(broken, config)})
        self.assertIn('lint-incomplete', {x['code'] for x in health.extension_warnings(
            many, config, input_complete=False) if x['severity'] == 'warning'})
        with mock.patch.object(health, '_validated_warning_policy', return_value={'promoted_codes': ['missing-anchor']}):
            codes = {x['code'] for x in health.extension_warnings(many, config) if x['severity'] == 'warning'}
        self.assertEqual(codes, {'egress-incomplete', 'provenance-incomplete', 'lint-incomplete'})


class SecretInCommitTests(unittest.TestCase):
    """The notes of a commit are read for secrets on their own, wherever they stand in a large vault."""

    CONFIG = health.validate_config(CONFIG)
    SECRET = 'password: hunter2secret\n'

    def staged(self, notes, changed):
        """(path, line) of the secrets, and the remark on the size, for a commit of the changed notes."""
        found = health.staged_extension_warnings(notes, self.CONFIG, [health.StagedChange('M', path) for path in changed],
                                                 incomplete=False)
        self.assertEqual(len({x['issue_id'] for x in found}), len(found))
        self.assertLessEqual({x['severity'] for x in found}, {'info', 'warning'})
        return ([(x['path'], x['line']) for x in found if x['code'] == 'egress-secret'],
                ''.join(x['message'] for x in found if x['severity'] == 'info'))

    def test_a_secret_is_named_at_every_place_of_the_path_order(self):
        for count in (30, 257, 419):
            notes = {f'20-knowledge/{number:03}.md': note() for number in range(count)}
            for path in ('10-inbox/a.md', '20-knowledge/000.md', '20-knowledge/029.md', f'20-knowledge/{count - 1:03}.md',
                         '50-projects/Cafe/Access.md'):
                with self.subTest(count=count, path=path):
                    vault = {**notes, path: note(body=self.SECRET)}
                    self.assertEqual(self.staged(vault, [path])[0], [(path, 6)])
                    self.assertEqual(self.staged(vault, ['20-knowledge/001.md'])[0], [])  # not of this commit

    def test_the_remark_says_how_many_notes_of_the_commit_were_read(self):
        notes = {f'n/{number:03}.md': note() for number in range(419)}
        paths = list(notes)
        for changed, read in ((paths[-1:], '비밀 값 검사는 이 커밋의 노트 1개 중 1개를 봤다. '),
                              (paths[:300], '비밀 값 검사는 이 커밋의 노트 300개 중 256개를 봤다. '), ([], '')):
            with self.subTest(changed=len(changed)):
                self.assertEqual(self.staged(notes, changed), (
                    [], f'노트가 많아 출처 검사는 419개 중 0개만 봤다. {read}검사 크기의 한도이며 고칠 것은 없다.'))
        # The check stops at 127 findings, and a note above 256 KiB is not read.
        found, remark = self.staged({**notes, **dict.fromkeys(paths[-200:], note(body=self.SECRET))}, paths[-200:])
        self.assertEqual(found, [(path, 6) for path in paths[-200:-73]])
        self.assertIn('이 커밋의 노트 200개 중 127개를 봤다', remark)
        found, remark = self.staged({**notes, paths[-1]: '**비밀번호:** hunter2xyz9\n' + 'a' * 262_145}, paths[-2:])
        self.assertEqual(found, [])
        self.assertIn('이 커밋의 노트 2개 중 1개를 봤다', remark)

    def test_a_value_is_named_where_a_session_start_hides_it(self):
        """The value of a label in bold or in a longer name, below its label and in a table."""
        for text, *lines in (('password: hunter2secret', 7), ('ghp_' + 'a1B2' * 9, 7), ('**Password:** hunter2secret', 7),
                             ('DB_PASSWORD=hunter2secret', 7), ('`password`: hunter2secret', 7), ('**API key:** abcd1234efgh', 7),
                             ('**비밀번호:**\n\nhunter2xyz9', 9), ('## 비밀번호\nhunter2xyz9', 8), ('| 비밀번호 | hunter2xyz9 |', 7),
                             ('| 계정 | 비밀번호 |\n|---|---|\n| a | hunter2xyz9 |', 9),
                             ('password: hunter2secret\n\n**비밀번호:**\nhunter2xyz9', 7, 10),
                             # Each line of a note, and one place for one value.
                             ('| 계정 | 비밀번호 |\n|---|---|\n| a | hunter2xyz9 |\n| b | hunter3xyz9 |\n\nDB_PASSWORD=abcd1234y', 9, 10, 12),
                             ('password: hunter2secret\npassword: hunter3secret\n글\n**API key:** abcd1234efgh', 7, 8, 10),
                             ('비밀번호:\n\nhunter2xyz9', 9), ('password:\nhunter2xyz9', 8),
                             # Line 0: a value over two lines that no label gives away stands beside a named one.
                             ('토큰:\nabcdefghijkl\n\n**비밀번호:** hunter2xyz9', 0, 10),
                             ('Authorization:\nBearer abcDEF123456xyz\n\nDB_PASSWORD=abcd1234y', 0, 10),
                             ('password: hunter2secret\n\n토큰:\nabcdefghijkl', 0, 7),
                             # Lines are counted as an editor counts them.
                             ('가\u2028나\x0c다\x85라\npassword: hunter2secret\n**Password:** hunter2secret', 8, 9),
                             # Fields of a form, settings, variables and remarks.
                             ('- `password`: string, required',), ('**Password:** required',), ('reset_password: true',),
                             ('`client_secret`: optional',), ('DB_PASSWORD=${DB_PASS}',), ('DB_PASSWORD=<password>',),
                             ('password_reset=true',), ('`비밀번호`: 관리자에게 묻는다',), ('**Secret:** 없음',),
                             ('**Password:**\n\n비밀번호는 금고에 둔다',), ('900101_1234567',)):
            with self.subTest(text=text):
                notes = {'20-knowledge/n.md': note(body=f'글\n{text}\n')}
                self.assertEqual(self.staged(notes, notes)[0], [('20-knowledge/n.md', line) for line in lines])
        with mock.patch.dict(sys.modules, {'vault_credential_scan': None}):  # a vault with only some files of the check
            self.assertEqual(self.staged({'n.md': note(body=self.SECRET)}, ['n.md'])[0], [('n.md', 6)])
        with mock.patch.dict(sys.modules, {'vault_egress': None}):
            self.assertEqual(health._secrets_in_commit({'n.md': note(body=self.SECRET)}, self.CONFIG), ([], 0))

    def test_a_secret_raised_to_fatal_blocks_the_commit_as_it_blocks_the_full_check(self):
        """The named lines take over the level of the one finding in whose place they stand."""
        notes = {name: note(body=body) for name, body in (
            ('each line.md', 'password: hunter2secret\n\n**비밀번호:** hunter2xyz9\n'), ('below.md', '비밀번호:\n\nhunter2xyz9\n'),
            ('two lines.md', '토큰:\nabcdefghijkl\n\nDB_PASSWORD=abcd1234y\n'), ('no number.md', '토큰:\nabcdefghijkl\n'),
            ('a label only.md', '**비밀번호:** hunter2xyz9\n'), ('harmless.md', '열쇠는 서랍에 있다.\n'), ('a link.md', '[[harmless#없는 절]]\n'))}
        changes = [health.StagedChange('M', path) for path in notes]
        found_by_the_filter = {'each line.md', 'below.md', 'two lines.md', 'no number.md'}
        for raised, fatal in (((), set()), (('egress-secret',), found_by_the_filter), (('missing-anchor',), {'a link.md'}),
                              (('egress-secret', 'missing-anchor'), {*found_by_the_filter, 'a link.md'})):
            with self.subTest(raised=raised), mock.patch.object(
                    health, '_validated_warning_policy', return_value={'promoted_codes': list(raised)}):
                staged = health.staged_extension_warnings(notes, self.CONFIG, changes, incomplete=False)
                full = health.extension_warnings(notes, self.CONFIG)
                for found in (staged, full):
                    self.assertEqual({x['path'] for x in found if x['severity'] == 'fatal'}, fatal)
                self.assertEqual([(x['line'], x['severity']) for x in staged if x['path'] == 'each line.md'],
                                 [(line, 'fatal' if 'egress-secret' in raised else 'warning') for line in (6, 8)])
                # A scan that could not read every note raises nothing, as before.
                staged = health.staged_extension_warnings(notes, self.CONFIG, changes, incomplete=True)
                self.assertNotIn('fatal', {x['severity'] for x in staged})

    def test_the_last_named_line_of_many_says_how_many_there_are_more(self):
        for count, lines, more in ((20, 20, 0), (21, 20, 1), (500, 20, 480)):
            found, read = health._secrets_in_commit({'n.md': note(body=self.SECRET * count)}, self.CONFIG)
            with self.subTest(count=count):
                self.assertEqual(([x['line'] for x in found], read), (list(range(6, 6 + lines)), 1))
                self.assertEqual([x['details'].get('reason') for x in found],
                                 [None] * (lines - 1) + [f'{more} more such lines in this note' if more else None])
        # In a commit with many such notes each one is named.
        found, read = health._secrets_in_commit({f'{number:03}.md': note(body=self.SECRET * 30) for number in range(20)}, self.CONFIG)
        self.assertEqual((read, len(found), len({x['path'] for x in found})), (20, 6 * 20 + 7 + 13, 20))
        self.assertEqual(sum('more such lines' in str(x['details']) for x in found), 20)

    def test_the_notes_of_the_commit_are_read_before_the_size_limit_of_the_vault_is_used_up(self):
        class Blobs:
            kept = {f'{number}': (b'a' * 990_000 if number < 9 else b'last') for number in range(10)}

            def sizes(self, oids):
                return {oid: len(self.kept[oid]) for oid in oids}

            def keep(self, oids):
                pass

        entries = [(f'{number}.md', f'{number}', '0') for number in range(9)]
        notes, incomplete = health._read_warning_notes(self.CONFIG, entries, Blobs(), {'8.md'})
        self.assertEqual((list(notes), incomplete), ([f'{number}.md' for number in (0, 1, 2, 3, 4, 5, 6, 8)], True))
        entries = [(f'{number:05}.md', '9', '0') for number in range(10_002)]
        notes, incomplete = health._read_warning_notes(self.CONFIG, entries, Blobs(), {'10001.md'})
        self.assertEqual((list(notes)[9_998:], incomplete), (['09998.md', '10001.md'], True))

    def test_the_explanation_says_what_a_commit_leaves_behind(self):
        found = {'code': 'egress-secret', 'issue_id': 'x', 'severity': 'warning'}
        self.assertEqual(health.warning_help_lines([found]), [
            '  [egress-secret] 비밀번호나 키처럼 보이는 값이 있다. 노트에서 지워도 이미 커밋한 내용은 Git 기록과 백업에 남는다. '
            '진짜 값이면 새 값으로 바꾼다'])


class EncodingTests(unittest.TestCase):
    def test_a_note_that_is_not_utf8_is_listed_with_the_reason_and_not_read(self):
        run = FullRun({'20-knowledge/옛 노트.md': note(body='본문 [[없는 노트]]\n').encode('cp949'),
                       '20-knowledge/새 노트.md': note(body='바꿈 문자 \ufffd [[다른 노트]]\n'),
                       '00-meta/index.md': index('옛 노트', '새 노트')})
        self.assertEqual(len(run.section(14)), 1)
        self.assertRegex(run.section(14)[0], r'^- 20-knowledge/옛 노트\.md .*UTF-8이 아님')
        self.assertEqual(run.section(5), ['- 20-knowledge/새 노트.md:6 → [[다른 노트]]'])


class GitTests(unittest.TestCase):
    """Real git repositories. The checker stands alone in the vault, as /vault-init installs it."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.top = Path(folder.name).resolve() / 'repo'
        isolate_git(self, ceiling=self.top.parent)
        os.environ['PYTHONDONTWRITEBYTECODE'] = '1'  # isolate_git restores the environment

    def git(self, *args, expected=0, cwd=None):
        result = subprocess.run(['git', *args], cwd=cwd or self.top, capture_output=True, timeout=600)
        output = (result.stdout + result.stderr).decode('utf-8', 'replace')
        self.assertEqual(result.returncode, expected, output)
        return output

    def build(self, vault='', files=None, hooks=None):
        """A repository with a vault in the folder `vault`, its hooks switched on, and one commit."""
        scripts = self.top / vault / '00-meta' / 'scripts'
        shutil.copytree(ROOT / 'assets' / 'git-hooks', scripts / 'git-hooks')
        for hook in (scripts / 'git-hooks').iterdir():
            hook.chmod(0o755)
        shutil.copyfile(SCRIPTS / 'vault_healthcheck.py', scripts / 'vault_healthcheck.py')
        write(self.top, {f'{vault}00-meta/vault-config.json': settings(), **(files or {})})
        self.git('init', '-q', '-b', 'main')
        with (self.top / '.git' / 'config').open('a', encoding='utf-8', newline='\n') as stream:
            stream.write('[user]\n\tname = Fixture\n\temail = fixture@example.invalid\n[core]\n\tautocrlf = false\n'
                         f'\thooksPath = "{hooks or vault + "00-meta/scripts/git-hooks"}"\n'
                         '[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n[commit]\n\tgpgsign = false\n')
        return self.commit(None)

    def commit(self, files, expected=0, cwd=None, folder=None):
        """Write the files (None deletes one), stage everything and commit."""
        folder = folder or self.top
        for path, data in (files or {}).items():
            if data is None:
                (folder / path).unlink()
            else:
                write(folder, {path: data})
        self.git('add', '-A', cwd=folder)
        return self.git('commit', '-q', '-m', 'change', expected=expected, cwd=cwd or folder)

    def test_the_command_refuses_a_secret_in_a_vault_that_raises_it(self):
        from vault_warning_policy import build_promotion_certificate
        policy = {'levels': {'egress-secret': 'fatal'}, 'certificate': build_promotion_certificate()}
        self.build()
        write(self.top, {'00-meta/vault-config.json': settings(warning_policy=policy), '00-meta/index.md': index('n'),
                         '20-knowledge/n.md': note(body='password: hunter2secret\n')})
        self.git('add', '-A')
        for args, line in ((('--staged',), 'fatal: 20-knowledge/n.md:6 [egress-secret]'), ((), '이슈 1건(치명 1건)')):
            code, out, err = run_main(self.top, *args)
            with self.subTest(args=args):
                self.assertEqual((code, line in out + err), (1, True), out + err)
        write(self.top, {'20-knowledge/n.md': note(body='비밀번호는 금고에 있다.\n')})
        self.git('add', '-A')
        self.assertEqual([run_main(self.top, *args)[0] for args in (('--staged',), ())], [0, 0])

    def assert_blocked(self, output, *lines):
        """These findings and no other, then the next step."""
        self.assertEqual([line for line in output.splitlines() if line.startswith('스테이징 차단: ')], list(lines), output)
        self.assertIn('[vault-healthcheck] 커밋을 막았다. 위에 적힌 곳을 고쳐 git add 한 뒤 다시 커밋한다.', output)

    def test_a_clean_merge_that_brings_a_bad_note_is_blocked(self):
        self.build(files={'20-knowledge/가 노트.md': note()})
        self.git('switch', '-q', '-c', 'side')
        write(self.top, {'20-knowledge/나쁜 노트.md': '프런트매터 없음\n'})
        self.git('add', '-A')
        self.git('commit', '-q', '-n', '-m', 'bad')
        self.git('switch', '-q', 'main')
        self.commit({'20-knowledge/나 노트.md': note()})
        self.assert_blocked(self.git('merge', '--no-edit', 'side', expected=1),
                            '스테이징 차단: 20-knowledge/나쁜 노트.md — 프런트매터 누락')
        self.commit({'20-knowledge/나쁜 노트.md': note()})  # the repaired merge can be committed

    def test_a_merge_of_two_good_branches_that_breaks_a_link_is_blocked(self):
        self.build(files={'20-knowledge/가 노트.md': note(), '20-knowledge/나 노트.md': note()})
        self.git('switch', '-q', '-c', 'side')
        self.commit({'20-knowledge/다 노트.md': note(body='첫 줄\n[[가 노트\\|별칭]]\n')})
        self.git('switch', '-q', 'main')
        self.commit({'20-knowledge/가 노트.md': None})
        broken = "스테이징 차단: 20-knowledge/다 노트.md:7 — 삭제·개명된 노트 '가 노트' 백링크가 남아 있음"
        self.assert_blocked(self.git('merge', '--no-edit', 'side', expected=1), broken)
        # git has written MERGE_HEAD now, so the commit that ends the merge knows the other side too.
        self.assert_blocked(self.git('commit', '--no-edit', expected=1), broken)
        self.git('merge', '--abort')
        self.git('switch', '-q', 'side')
        self.assert_blocked(self.git('merge', '--no-edit', 'main', expected=1), broken)
        self.commit({'20-knowledge/다 노트.md': note(body='[[나 노트]]\n')})

    def test_a_good_merge_passes_beside_an_old_dead_link(self):
        self.build(files={'20-knowledge/가 노트.md': note(), '20-knowledge/나 노트.md': note(body='[[가 노트]]\n')})
        self.git('switch', '-q', '-c', 'side')
        self.commit({'20-knowledge/다 노트.md': note(body='[[나 노트]]\n')})
        self.git('switch', '-q', 'main')
        (self.top / '20-knowledge/가 노트.md').unlink()
        self.git('commit', '-q', '-n', '-a', '-m', 'leaves a dead link')
        self.git('merge', '--no-edit', 'side')
        self.assertIn('Merge branch', self.git('log', '-1', '--format=%s'))

    def test_a_note_that_moves_into_the_archive_keeps_its_links(self):
        self.build(files={'00-meta/vault-config.json': settings(deny_zones=['20-knowledge/_archive']),
                          '20-knowledge/가 노트.md': note(), '20-knowledge/나 노트.md': note(body='| [[가 노트\\|별칭]] |\n'),
                          '20-knowledge/_archive/옛 노트.md': '읽지 않는 글\n'.encode('cp949')})
        self.git('switch', '-q', '-c', 'side')
        self.commit({'20-knowledge/다 노트.md': note(body='[[가 노트]]\n')})
        self.git('switch', '-q', 'main')
        self.commit({'20-knowledge/가 노트.md': None, '20-knowledge/_archive/가 노트.md': '프런트매터 없음\n'})
        self.git('merge', '--no-edit', 'side')
        # Under another name the links to it are dead.
        self.git('mv', '20-knowledge/_archive/가 노트.md', '20-knowledge/가 노트.md')
        self.git('commit', '-q', '-n', '-m', 'back')
        self.assert_blocked(
            self.commit({'20-knowledge/가 노트.md': None, '20-knowledge/_archive/가 노트 (옛).md': '글\n'}, 1),
            "스테이징 차단: 20-knowledge/나 노트.md:6 — 삭제·개명된 노트 '가 노트' 백링크가 남아 있음",
            "스테이징 차단: 20-knowledge/다 노트.md:6 — 삭제·개명된 노트 '가 노트' 백링크가 남아 있음")

    def test_a_vault_in_a_sub_folder_is_judged_alone(self):
        vault = '문서 [1]/볼트/'
        self.build(vault, {f'{vault}20-knowledge/가 노트.md': note(), f'{vault}20-knowledge/나 노트.md': note(body='[[가 노트]]\n'),
                           'README.md': '머리말 없음\n', '20-knowledge/밖.md': '머리말 없음 [[가 노트]]\n'})
        output = self.commit({f'{vault}20-knowledge/다 노트.md': note('title: "다"\ntype: concept\nstatus: x'),
                              '20-knowledge/밖.md': '바뀐 글 [[가 노트]]\n', f'{vault}20-knowledge/가 노트.md': None}, expected=1)
        self.assert_blocked(output, "스테이징 차단: 20-knowledge/나 노트.md:6 — 삭제·개명된 노트 '가 노트' 백링크가 남아 있음",
                            '스테이징 차단: 20-knowledge/다 노트.md:4 — Enum 위반: status=x (허용: active, draft, archive)')
        repaired = {f'{vault}20-knowledge/가 노트.md': note(), f'{vault}20-knowledge/다 노트.md': note()}
        self.commit(repaired, cwd=self.top / vault)
        # A linked tree of the repository: git names the repository to the hook there.
        tree = self.top.parent / 'tree'
        self.git('worktree', 'add', '-q', '-b', 'tree', str(tree))
        self.assert_blocked(self.commit({f'{vault}20-knowledge/라 노트.md': '머리말 없음\n', 'plan.md': '밖\n'}, 1, folder=tree),
                            '스테이징 차단: 20-knowledge/라 노트.md — 프런트매터 누락')
        self.commit({f'{vault}20-knowledge/라 노트.md': note()}, folder=tree)

    def test_a_hook_outside_the_working_tree_checks_the_vault_at_the_top_or_blocks(self):
        hooks = self.top / '00-meta' / 'scripts' / 'git-hooks'
        self.build(hooks=hooks.as_posix())
        tree = self.top.parent / 'tree'
        self.git('worktree', 'add', '-q', '-b', 'tree', str(tree))
        self.assert_blocked(self.commit({'20-knowledge/가 노트.md': '머리말 없음\n'}, 1, folder=tree),
                            '스테이징 차단: 20-knowledge/가 노트.md — 프런트매터 누락')
        output = self.commit({'20-knowledge/가 노트.md': note(), '00-meta/vault-config.json': None}, 1, folder=tree)
        self.assertIn('[pre-commit] 검사할 볼트를 찾지 못해 커밋을 막았습니다.', output)
        # A tree below the vault is another tree: the vault around it is not the one to check.
        self.git('commit', '-q', '-n', '-m', 'no settings', cwd=tree)
        self.git('worktree', 'add', '-q', '-b', 'inner', '20-knowledge/inner', 'tree')
        output = self.commit({'20-knowledge/나 노트.md': note()}, 1, folder=self.top / '20-knowledge' / 'inner')
        self.assertIn('[pre-commit] 검사할 볼트를 찾지 못해 커밋을 막았습니다.', output)

    def test_a_hook_that_is_started_inside_the_vault_finds_it(self):
        self.build('볼트/', {'볼트/20-knowledge/가 노트.md': note()})
        top = self.top.as_posix()
        start = (f'!cd "볼트/20-knowledge" && GIT_DIR="{top}/.git" GIT_INDEX_FILE="{top}/.git/index" GIT_WORK_TREE="{top}" '
                 f'"{top}/볼트/00-meta/scripts/git-hooks/pre-commit"')
        write(self.top, {'볼트/20-knowledge/나 노트.md': note()})
        self.git('add', '-A')
        self.git('-c', f'alias.check={start}', 'check')
        write(self.top, {'볼트/20-knowledge/나 노트.md': '머리말 없음\n'})
        self.git('add', '-A')
        self.assert_blocked(self.git('-c', f'alias.check={start}', 'check', expected=1),
                            '스테이징 차단: 20-knowledge/나 노트.md — 프런트매터 누락')

    def test_a_caller_that_names_the_index_itself_may_stand_above_the_repository(self):
        broken = '스테이징 차단: 20-knowledge/가 노트.md — 프런트매터 누락'
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.top.parent)
        for name, vault in (('vault', ''), ('larger', '볼트/')):
            self.top = self.top.with_name(name)
            self.build(vault)
            write(self.top, {f'{vault}20-knowledge/가 노트.md': '머리말 없음\n'})
            self.git('add', '-A')
            with self.subTest(vault=vault), mock.patch.dict(os.environ, GIT_INDEX_FILE=str(self.top / '.git' / 'index')):
                code, _out, err = run_main(self.top / vault, '--staged')
                self.assertEqual(code, 1)
                self.assert_blocked(err, broken)
        # The tree of a repository that is kept elsewhere holds no .git; git names both to the hook.
        store = self.top.with_name('store')
        (self.top / '.git').rename(store)
        self.assert_blocked(self.git(f'--git-dir={store}', '--work-tree=.', 'commit', '-m', 'change', expected=1), broken)

    def test_a_checker_that_is_empty_missing_or_cut_off_blocks_and_says_how_to_restore_it(self):
        self.build(files={'ast.py': 'raise SystemExit\n'})  # a file of the vault is not run in place of Python's own
        checker = self.top / '00-meta' / 'scripts' / 'vault_healthcheck.py'
        whole = checker.read_text(encoding='utf-8')
        cut = whole[:whole.index('def main(')]
        compile(cut, 'cut', 'exec')  # Python reads what is left and does nothing
        for text, words in (('', '비었거나 망가졌습니다'), (None, '검사기 없음'), (cut, '비었거나 망가졌습니다'),
                            (whole.replace('def main(', '<<<<<<< HEAD\ndef main('), '파이썬이 읽지 못합니다')):
            with self.subTest(words=words):
                output = self.commit({'00-meta/scripts/vault_healthcheck.py': text, 'plan.txt': words}, 1)
                self.assertIn(words, output)
                self.assertIn('/vault-upgrade가 다시 설치합니다', output)
        self.commit({'00-meta/scripts/vault_healthcheck.py': whole})

    def staged(self, expected):
        code, out, err = run_main(self.top, '--staged')
        self.assertEqual((code, out), (expected, ''), err)
        return err

    def test_links_to_a_deleted_note_are_found_as_obsidian_finds_them(self):
        nfd = unicodedata.normalize('NFD', '가 노트')
        self.build(files={
            '20-knowledge/가 노트.md': note(), '20-knowledge/API Guide.md': note(), '20-knowledge/회의 2026.12.31.md': note(),
            '20-knowledge/표.md': note(body='| 노트 |\n|---|\n| [[가 노트\\|별칭]] |\n'), '20-knowledge/풀린.md': note(body=f'[[{nfd}]]\n'),
            '20-knowledge/작은.md': note(body='\n[[api guide]]\n'), '20-knowledge/날짜.md': note(body='[[회의 2026.12.31]]\n'),
            '20-knowledge/그림.md': note(body='![[가 노트.png]] [[가 노트.mp4]] `[[가 노트]]`\n')})
        for name in ('가 노트', 'API Guide', '회의 2026.12.31'):
            (self.top / '20-knowledge' / f'{name}.md').unlink()
        self.git('add', '-A')
        found = [line for line in self.staged(1).splitlines() if '백링크가 남아' in line]
        self.assertEqual([line.split(' — ')[0].removeprefix('스테이징 차단: 20-knowledge/') for line in found],
                         ['날짜.md:6', '작은.md:7', '표.md:8', '풀린.md:6'])

    def test_a_commit_in_a_large_healthy_vault_prints_one_line(self):
        self.build(files={**healthy_notes(), '20-knowledge/가 노트.md': note(), '20-knowledge/나 노트.md': note()})
        write(self.top, {'20-knowledge/나 노트.md': note(body='바뀐 글\n')})
        self.git('add', '-A')
        self.assertRegex(self.staged(0), r'\A\[vault-healthcheck\] 참고: 노트가 많아 [^\n]* 고칠 것은 없다\.\n\Z')

    def test_the_check_starts_no_program_that_the_folder_names(self):
        self.build(files={'20-knowledge/가 노트.md': note()})
        marker = self.top.parent / 'started'
        gpg = self.top.parent / 'gpg.sh'
        gpg.write_text(f'#!/bin/sh\necho gpg >> "{marker.as_posix()}"\nexit 1\n', encoding='utf-8', newline='\n')
        gpg.chmod(0o755)
        signed = (self.git('cat-file', 'commit', 'HEAD').replace(
            '\n\n', '\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n AAAA\n -----END PGP SIGNATURE-----\n\n', 1))
        (self.top.parent / 'commit').write_text(signed, encoding='utf-8', newline='\n')
        anchor = self.git('hash-object', '-t', 'commit', '-w', str(self.top.parent / 'commit')).strip()
        write(self.top, {'00-meta/vault-config.json': settings(handoff_note='00-meta/handoff.md'),
                         '00-meta/handoff.md': note(body=f'**기준 커밋(anchor):** `{anchor}`\n')})
        self.git('add', '-A')
        with (self.top / '.git' / 'config').open('a', encoding='utf-8', newline='\n') as stream:
            stream.write(f'[core]\n\tfsmonitor = "echo fsmonitor >> \'{marker.as_posix()}\' #"\n'
                         f'[log]\n\tshowSignature = true\n[gpg]\n\tprogram = "{gpg.as_posix()}"\n')
        self.staged(0)
        run_main(self.top)
        self.assertIn(f'anchor `{anchor}`', (self.top / REPORT).read_text(encoding='utf-8'))
        self.assertFalse(marker.exists(), 'the check started a program that .git/config names')
        self.git('ls-files')
        self.git('log', '-1', '--format=%cs', anchor)
        self.assertEqual(set(marker.read_text(encoding='utf-8').split()), {'fsmonitor', 'gpg'})

    def test_a_commit_that_is_missing_is_not_fetched(self):
        anchor = 'a' * 40
        self.build(files={'20-knowledge/가 노트.md': note()})
        write(self.top, {'00-meta/vault-config.json': settings(handoff_note='00-meta/handoff.md'),
                         '00-meta/handoff.md': note(body=f'**기준 커밋(anchor):** `{anchor}`\n')})
        marker = self.top.parent / 'started'
        with (self.top / '.git' / 'config').open('a', encoding='utf-8', newline='\n') as stream:
            stream.write(f'[core]\n\tsshCommand = "echo ssh >> \'{marker.as_posix()}\' #"\n'
                         '[remote "origin"]\n\turl = ssh://made-up.invalid/a\n\tpromisor = true\n')
        run_main(self.top)
        self.assertIn(f'anchor `{anchor}`', (self.top / REPORT).read_text(encoding='utf-8'))
        self.assertFalse(marker.exists(), 'the check started a program that .git/config names')

    def commit_check_off(self, vault):
        """Whether the full check says so; it may ask git twice at most."""
        with mock.patch.object(health.subprocess, 'run', side_effect=subprocess.run) as run:
            out = run_main(vault)[1]
        self.assertLessEqual(run.call_count, 2)
        report = (vault / REPORT).read_text(encoding='utf-8')
        self.assertEqual('[git-hooks-off] 이 볼트의 커밋 검사가 꺼져 있다.' in report, '이 볼트의 커밋 검사가 꺼져 있다.' in out)
        return '[git-hooks-off]' in report

    def test_a_clone_says_that_its_commit_check_is_off(self):
        self.build(files={'20-knowledge/가 노트.md': note()})
        self.assertFalse(self.commit_check_off(self.top))
        folder = self.top.parent
        self.git('clone', '-q', str(self.top), str(folder / 'clone'), cwd=folder)
        self.git('bundle', 'create', str(folder / 'history.bundle'), '--all')
        self.git('clone', '-q', str(folder / 'history.bundle'), str(folder / 'restored'), cwd=folder)
        for name in ('clone', 'restored'):
            self.assertTrue(self.commit_check_off(folder / name), name)
        with mock.patch.dict(os.environ, {health.HOOK_ENVIRONMENT: '1'}):  # what a session gets to read at its start
            answer = json.loads(run_main(folder / 'clone')[1])['hookSpecificOutput']['additionalContext']
            self.assertEqual(run_main(self.top)[1:], ('', ''))
        self.assertIn('이 볼트의 커밋 검사가 꺼져 있다. 복제하거나 되살린 볼트에는 Git 훅 설정이 따라오지 않는다. '
                      '/vault-upgrade를 실행하면 다시 켜진다. 쓰지 않으려면 00-meta/scripts/git-hooks 폴더를 지운다', answer)
        self.git('config', 'core.hooksPath', '00-meta/scripts/git-hooks', cwd=folder / 'clone')
        self.assertFalse(self.commit_check_off(folder / 'clone'))
        with mock.patch.dict(os.environ, {'PATH': str(folder)}):  # no git, no answer
            self.assertFalse(self.commit_check_off(folder / 'restored'))
        ask = health._git
        with mock.patch.object(health, '_git', lambda vault, *args, **kind: None if args[0] == 'config' else ask(vault, *args, **kind)):
            self.assertFalse(health.commit_check_off(folder / 'restored'))
        self.assertTrue(health.commit_check_off(folder / 'restored'))
        shutil.rmtree(folder / 'restored/00-meta/scripts/git-hooks')  # nothing was copied into this vault
        self.assertFalse(self.commit_check_off(folder / 'restored'))
        shutil.copytree(self.top / '00-meta', folder / 'plain/00-meta')  # a folder without git
        self.assertFalse(self.commit_check_off(folder / 'plain'))

    def test_the_setting_is_read_as_git_reads_it(self):
        hooks = 'notes/00-meta/scripts/git-hooks'
        self.build('notes/', {'notes/20-knowledge/가 노트.md': note()})
        absolute = str(self.top / hooks)
        for value, off in ((hooks, False), (f'./{hooks}/', False), (absolute, False), (Path(absolute).as_posix(), False),
                           ('00-meta/scripts/git-hooks', True), ('.husky', True), ('', True),
                           # Another computer is not asked, and then nothing is said.
                           ('//made-up.invalid/share/git-hooks', os.name != 'nt'),
                           *([(absolute.upper(), False)] if os.name == 'nt' else [])):
            with self.subTest(value=value):
                self.git('config', 'core.hooksPath', value)
                self.assertEqual(self.commit_check_off(self.top / 'notes'), off)
        # In a linked tree a relative value leads to its own hooks, and an absolute one to hooks that check its vault.
        tree = self.top.parent / 'tree'
        self.git('worktree', 'add', '-q', '-b', 'tree', str(tree))
        for value in (hooks, absolute):
            self.git('config', 'core.hooksPath', value)
            self.assertFalse(self.commit_check_off(tree / 'notes'), value)
        self.git('config', '--unset', 'core.hooksPath')
        self.assertTrue(self.commit_check_off(tree / 'notes'))
        # A hook can also stand in the settings themselves.
        for event, off in (('commit-msg', True), ('pre-commit', False)):
            self.git('config', 'hook.vault.event', event)
            self.assertEqual(self.commit_check_off(tree / 'notes'), off, event)
        self.git('config', '--remove-section', 'hook.vault')
        # The hook of another tool may call the check, so nothing is said. Off Windows, git passes over a hook that is
        # not executable.
        for folder in ('.git/hooks', '.husky', hooks):
            write(self.top, {f'{folder}/pre-commit': '#!/bin/sh\n'})
            if folder != '.git/hooks':
                self.git('config', 'core.hooksPath', folder)
            for mode, off in ((0o755, False), (0o644, os.name != 'nt')):
                (self.top / folder / 'pre-commit').chmod(mode)
                with self.subTest(folder=folder, mode=mode):
                    self.assertEqual(self.commit_check_off(self.top / 'notes'), off)
        self.git('config', 'core.hooksPath', '')  # set to nothing is not unset: git runs no hook then
        (self.top / '.git/hooks/pre-commit').chmod(0o755)
        self.assertTrue(self.commit_check_off(self.top / 'notes'))


if __name__ == '__main__':
    unittest.main()
