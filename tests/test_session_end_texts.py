"""Texts of /vault-session-end, its details document and the lessons and mistakes templates.

They tell an agent when a lesson or a mistakes entry may be retired, how a promotion draft states its scope
and reason, who reads the outputs of the session end, when a remote push is allowed, how work a model could not do
is recorded and offered again, and that recall picks its evidence first.
"""
from __future__ import annotations

import importlib
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'skills/agentic-vault/scripts'))

SESSION_END = ROOT / 'commands/vault-session-end.md'
DETAILS = ROOT / 'docs/session-end-details.md'
SESSION_START = ROOT / 'commands/vault-session-start.md'
LESSONS = ROOT / 'assets/templates/lessons.md'
MISTAKES = ROOT / 'assets/templates/mistakes.md'
RETIRED_FORM = 'retired(사유, YYYY-MM-DD)'


def read(path):
    return path.read_text(encoding='utf-8')


def between(text, start, end):
    """The text from the line holding start up to end, which must follow it."""
    first = text.index(start)
    return text[first:text.index(end, first)]


class CautionTextTests(unittest.TestCase):
    def test_mistakes_template_allows_retirement_with_reason_and_date(self):
        text = read(MISTAKES)
        self.assertNotIn('교훈은 만료되지 않는다', text)
        for literal in ('`상태: retired(사유, YYYY-MM-DD)`', '사용자에게 확인받은 뒤', '본문은 그대로 둔다',
                        '사유 없이 은퇴시키지 않는다', '이 줄은 표지 다음 줄에 달고',
                        '사유 없는 RETIRE도 적용해 표지 상태를 retired로 맞춘다'):
            with self.subTest(literal=literal):
                self.assertIn(literal, text)
        # The template describes the lesson marker; it never carries the marker text itself.
        self.assertNotIn('agentic-vault:', text)
        self.assertEqual([line for line in text.splitlines() if line.lstrip().startswith('<!--')], [])

    def test_retired_token_is_the_ledger_token(self):
        for path in (MISTAKES, LESSONS):
            with self.subTest(path=path.name):
                self.assertIn(RETIRED_FORM, read(path))
        cell = '상태: retired(사유, 2026-11-12)'
        cues = importlib.import_module('vault_lesson_cues')
        self.assertTrue(cues.WITHDRAWN.search(cell))
        delta = importlib.import_module('vault_lesson_delta')
        self.assertTrue(delta.RETIRED_CELL.fullmatch(cell))

    def test_promotion_draft_states_scope_reason_source(self):
        lines = [line for line in read(DETAILS).splitlines() if '승격 초안은 실행 가능한 조항으로 써라' in line]
        self.assertEqual(len(lines), 1)
        for literal in ('적용 범위', '이유', '출처', '전에 확인받는다', '의도한 차단'):
            with self.subTest(literal=literal):
                self.assertIn(literal, lines[0])
        # The attitude ban and the effort pointer of v0.46.0 stay.
        self.assertIn("'신중히 생각하라'·'단계별로 검토하라'·'조심한다'", lines[0])
        self.assertIn('호스트의 effort(추론 강도) 설정으로 조절한다', lines[0])

    def test_retire_reason_is_offered_with_approval(self):
        intro = between(read(DETAILS), '## 승격 적용과 은퇴', '## 장기 기억 커밋')
        for literal in ('RETIRE에 선택형 `reason`과 `date`(`YYYY-MM-DD`)를 함께 넘기면',
                        '이번 세션에서 확인했을 때만 제안하고', '사용자 승인 뒤에 적용한다', 'RETIRE는 삭제하지 않는다.'):
            with self.subTest(literal=literal):
                self.assertIn(literal, intro)


class SessionEndTextTests(unittest.TestCase):
    def reader_paragraph(self):
        lines = read(SESSION_END).splitlines()
        found = [index for index, line in enumerate(lines) if line.startswith('**읽는 사람:**')]
        self.assertEqual(len(found), 1, 'exactly one reader paragraph')
        return lines, found[0]

    def test_reader_paragraph_precedes_section_zero(self):
        lines, index = self.reader_paragraph()
        self.assertEqual(lines[index - 2:index], ['세션 종료 프로토콜을 수행하라.', ''])
        self.assertEqual(lines[index + 1:index + 3], ['', '## 0. 볼트 감지 (필수 게이트)'])
        first_section = min(number for number, line in enumerate(lines) if line.startswith('## '))
        self.assertLess(index, first_section)

    def test_reader_paragraph_keeps_required_identifiers(self):
        lines, index = self.reader_paragraph()
        paragraph = lines[index]
        for literal in ('그대로 적고', 'anchor', '상태 값'):
            with self.subTest(literal=literal):
                self.assertIn(literal, paragraph)
        # The values of the rare cases are named where those cases are described.
        details = [line for line in read(DETAILS).splitlines() if '`status`·`reason`·`lock`' in line]
        self.assertEqual(len(details), 1)
        for literal in ('그대로 적고', '`current`', '작업 ID·기록 ID'):
            with self.subTest(literal=literal):
                self.assertIn(literal, details[0])
        self.assertNotIn('내부 ID와 저장소 내부 용어는 쓰지 말고', read(SESSION_END))

    def test_remote_push_bullet_states_the_exception_without_absolute(self):
        text = read(SESSION_END)
        self.assertNotIn('원격 push는 절대 금지', text)
        commit = between(text, '## 7. git 커밋', '## 8. 백업 권고')
        for literal in ('기밀 점검 후 명시 승인한 경우에만', '기밀 포함 여부를 먼저 경고하라'):
            with self.subTest(literal=literal):
                self.assertIn(literal, commit)
        self.assertNotIn('원격 push는 절대 금지', read(DETAILS))
        self.assertIn('pre-push 훅은 로컬 경로 원격은 허용하고', read(DETAILS))

    def test_model_limit_is_recorded_at_the_end_and_offered_at_the_start(self):
        ends = [line for line in read(DETAILS).splitlines() if '`모델 한계: <모델 이름>, <YYYY-MM-DD>`' in line]
        self.assertEqual(len(ends), 1)
        for literal in ('§3의 각 항목에는 중단 사유와 재개 조건을 적어라',
                        '필요한 자료·도구·권한이 있는데도 결과가 완료 기준에 닿지 못한 경우',
                        '추측하지 말고 `미확인`으로', '앞 기록을 지우지 말고',
                        'tasks 노트의 Blocked에도 있으면 그 줄에도 같은 표기를 적어라',
                        '사람의 답·권한·없는 파일을 기다리는 작업에는 붙이지 마라'):
            with self.subTest(literal=literal):
                self.assertIn(literal, ends[0])
        starts = [line for line in read(SESSION_START).splitlines() if line.startswith('- **다시 해 볼 작업**:')]
        self.assertEqual(len(starts), 1)
        for literal in ('`모델 한계:`', '남는 작업이 없으면 이 줄을 생략하라',
                        '③ 지금 모델을 모르거나 그 줄에 `미확인`이 하나라도 있으면 비교할 수 없다고만 알려라. '
                        '④ 그 밖에는 작업과 앞서 실패한 모델·날짜를 밝히고 다시 시도해 보자고 제안하라.',
                        '사용자가 고르기 전에는 시작하지 마라'):
            with self.subTest(literal=literal):
                self.assertIn(literal, starts[0])
        for name in ('handoff.md', 'tasks.md'):
            with self.subTest(template=name):
                template = read(ROOT / 'assets/templates' / name)
                self.assertIn('모델이 해내지 못해 멈췄으면 모델 이름과 날짜도', template)
                # A placeholder with the marker would look like a held task in a new vault.
                self.assertNotIn('모델 한계:', template)

    def test_solved_or_declined_retry_is_not_offered_again(self):
        ends = [line for line in read(DETAILS).splitlines() if '`재시도 거절: <지금 모델 이름>, <YYYY-MM-DD>`' in line]
        self.assertEqual(len(ends), 1)
        for literal in ('**끝났으면** §3에서 빼고 §1에 적어라. tasks 노트의 Blocked에도 있으면 그 줄을 Done으로 옮겨라.',
                        '그 줄의 `모델 한계:` 바로 앞에', '같은 모델로는 다시 제안하지 않게 하라',
                        '답하지 않았거나 다른 일을 먼저 고른 것은 거절이 아니다',
                        '모델 이름을 모를 때, 이어 적을 때, tasks 노트의 Blocked에도 있을 때는 `모델 한계:`와 같은 방식으로 적어라.'):
            with self.subTest(literal=literal):
                self.assertIn(literal, ends[0])
        starts = [line for line in read(SESSION_START).splitlines() if line.startswith('- **다시 해 볼 작업**:')]
        self.assertEqual(len(starts), 1)
        # Solved work and a declined retry leave the list before any notice or suggestion.
        order = [starts[0].index(literal) for literal in (
            '① 읽은 내용에 그 작업이 끝났다는 기록(handoff의 §1, 기준 커밋 이후의 변경 등)이 있으면 빼라. ', '끝났는지 분명하지 않으면 끝난 것으로 보지 마라',
            '② 지금 세션의 모델이 그 줄의 `모델 한계:`나 `재시도 거절:`에 이미 적혀 있으면 제안하지 말고 그 작업은 빼라',
            '지금 모델을 모를 때는 `재시도 거절:`에 `미확인`이 있으면 빼라', '③ ', '④ ')]
        self.assertEqual(order, sorted(order))

    def test_recall_picks_the_matching_sentences_before_it_answers(self):
        step = between(read(ROOT / 'commands/vault-recall.md'), '\n3. ', '\n4. ')
        self.assertIn('답을 쓰기 전에 반환된 `context`에서 질문의 대상·조건·값에 맞는 문장을 출처 경로·행 번호와 함께 먼저 골라라. '
                      '서로 어긋나는 문장은 모두 골라라. 그다음 고른 문장을 근거로 답하라.', ' '.join(step.split()))


if __name__ == '__main__':
    unittest.main()
