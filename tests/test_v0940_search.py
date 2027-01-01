"""Default search: every note is read, found notes are returned, old notes say so.

All notes are made up. Small patched limits stand in for thousands of files.
"""
import contextlib
from datetime import datetime
import errno
import io
import json
import os
from pathlib import Path
import random
import re
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "agentic-vault" / "scripts"
for folder in (SCRIPTS, ROOT / "scripts", ROOT / "tests"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

from _winfs import make_junction
import evaluate_korean_memory
import evaluate_recall
import vault_mcp_server as mcp
import vault_recall as recall
import vault_recall_support as support
import vault_retrieval as retrieval

BACKENDS = ("lexical", "bm25", "hybrid", "auto")


def limits(**values):
    """Patch limits of vault_recall; one that does not exist yet is added, so that old code runs too."""
    stack = contextlib.ExitStack()
    for name, value in values.items():
        stack.enter_context(mock.patch.object(recall, name, value, create=True))
    return stack


class SearchCase(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.vault = Path(folder.name)
        self.configure()

    def configure(self, **settings):
        self.write("00-meta/vault-config.json", json.dumps(
            {"version": 1, "deny_zones": ["90-private"], "exclude_dirs": [".obsidian"], **settings}))

    def write(self, rel, text):
        path = self.vault / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        return path

    def search(self, query, **options):
        options.setdefault("backend", "auto")
        return recall.recall(self.vault, query, **options)

    @staticmethod
    def paths(result):
        return [match["path"] for match in result["matches"]]

    def command(self, *args):
        """Run the command line in this process, so that patched limits apply to it."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = recall.main(["--vault", str(self.vault), *args])
        return code, out.getvalue(), err.getvalue()

    def server_caller(self):
        """One server for many questions; the notes may change between them."""
        server = mcp.VaultMcpServer(self.vault)
        server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": mcp.LATEST_PROTOCOL_VERSION, "capabilities": {},
            "clientInfo": {"name": "test", "version": "1"}}})
        return lambda query, **options: server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "vault_recall", "arguments": {"query": query, **options}}})["result"]["structuredContent"]

    def server_recall(self, query, visible=None):
        server = mcp.VaultMcpServer(self.vault)
        server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": mcp.LATEST_PROTOCOL_VERSION, "capabilities": {},
            "clientInfo": {"name": "test", "version": "1"}}})
        seen = server._visible_notes
        if visible is not None:
            def narrowed(config, **options):
                paths, diagnostics = seen(config, **options)
                return [path for path in paths if visible(path)], diagnostics
            server._visible_notes = narrowed
        answer = server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "vault_recall", "arguments": {"query": query}}})
        self.assertFalse(answer["result"].get("isError"), answer)
        return answer["result"]["structuredContent"]


class FoundNoteTests(SearchCase):
    def test_a_found_note_is_returned_when_the_search_used_up_its_bytes(self):
        notes = [self.write("20-knowledge/a.md", "# 냉각수\n냉각수 교체 주기는 6개월이다.\n"),
                 self.write("20-knowledge/b.md", "# 냉각수\n냉각수 보관 온도는 20도이다.\n")]
        size = sum(note.stat().st_size for note in notes)
        for backend in ("bm25", "hybrid", "auto"):
            with self.subTest(backend=backend), limits(MAX_TOTAL_READ_BYTES=size + 1, MAX_AUTO_READ_BYTES=size + 1):
                result = self.search("냉각수 교체 주기", backend=backend)
                diagnostics = result["diagnostics"]
                self.assertEqual(self.paths(result), ["20-knowledge/a.md", "20-knowledge/b.md"])
                self.assertEqual(diagnostics["omissions"], [])
                self.assertEqual((diagnostics["bytes_read"], diagnostics["verification_bytes_read"]), (size, size))

    def test_a_note_changed_before_it_is_returned_is_still_dropped(self):
        note = self.write("20-knowledge/a.md", "냉각수 교체 주기는 0개월이다.\n")
        self.write("20-knowledge/b.md", "냉각수 교체 담당은 설비팀이다.\n")
        original, turns = retrieval._temporal, iter(range(1, 9))

        def change(doc, *args, **kwargs):
            if doc["path"] == "20-knowledge/a.md":
                note.write_text(f"냉각수 교체 주기는 {next(turns)}개월이다.\n", encoding="utf-8", newline="\n")
            return original(doc, *args, **kwargs)

        for backend in ("bm25", "auto"):
            with self.subTest(backend=backend), mock.patch.object(retrieval, "_temporal", change):
                result = self.search("냉각수 교체 주기", backend=backend)
                self.assertEqual(self.paths(result), ["20-knowledge/b.md"])
                self.assertIn("source_changed", result["diagnostics"]["omissions"])
                self.assertEqual(result["diagnostics"]["omitted_paths_sample"], ["20-knowledge/a.md"])


class LargeVaultTests(SearchCase):
    QUESTIONS = (("압축기 베어링은 언제 바꿨어?", "30-journal/2025/11/2025-11-03.md"),
                 ("사출 금형은 누가 맡아?", "40-people/individuals/윤하늘.md"),
                 ("포장재를 무엇으로 정했어?", "50-projects/alpha/decisions.md"))

    def setUp(self):
        super().setUp()
        for number in range(8):
            self.write(f"20-knowledge/기록 {number}.md", f"설비 점검 기록 {number}번이다.\n" + "가나다라 " * 20)
        self.write("30-journal/2025/11/2025-11-03.md", "압축기 베어링을 새 것으로 바꿨다.\n")
        self.write("40-people/individuals/윤하늘.md", "윤하늘 매니저는 사출 금형을 맡는다.\n")
        self.write("50-projects/alpha/decisions.md", "포장재는 재생 골판지로 정했다.\n")

    def test_journal_people_and_project_notes_are_found_past_the_limits_of_the_other_backends(self):
        with limits(MAX_FILES=4, MAX_TOTAL_READ_BYTES=900):
            for question, expected in self.QUESTIONS:
                with self.subTest(question=question):
                    result = self.search(question)
                    self.assertEqual(self.paths(result)[:1], [expected])
                    self.assertTrue(result["diagnostics"]["search_complete"])
                    self.assertEqual(result["diagnostics"]["files_read"], 11)

    def test_links_are_followed_when_more_notes_match_than_the_other_backends_read(self):
        self.write("20-knowledge/시작.md", "설비 점검 기록 시작 문서. [[중간]]\n")
        self.write("20-knowledge/중간.md", "[[끝]]\n")
        self.write("20-knowledge/끝.md", "마지막 문서\n")
        with limits(MAX_FILES=4):
            result = self.search("설비 점검 기록 시작", expand_links=2, limit=12)
        self.assertIn("20-knowledge/끝.md", self.paths(result))

    def test_a_file_limit_names_the_notes_left_out_and_the_setting(self):
        question, expected = self.QUESTIONS[2]
        with limits(MAX_FILES=4, MAX_AUTO_FILES=4):
            code, _, errors = self.command("--backend", "auto", "--query", question)
            self.assertEqual(code, 0)
            self.assertIn("recall left out: 7 notes were not read (limit 4 notes)", errors)
            self.assertIn("recall.priority_paths", errors)
            result = self.search(question)
            self.assertEqual((result["diagnostics"]["omitted_file_limit"], result["diagnostics"]["scope_state"]),
                             (7, "partial"))
            self.assertNotIn(expected, self.paths(result))
            self.configure(recall={"priority_paths": ["50-projects"]})
            self.assertEqual(self.paths(self.search(question))[:1], [expected])

    def test_a_byte_limit_names_the_notes_left_out_and_the_setting(self):
        for backend in ("lexical", "auto"):
            with self.subTest(backend=backend), limits(MAX_TOTAL_READ_BYTES=900, MAX_AUTO_READ_BYTES=900):
                left_out = self.search(self.QUESTIONS[0][0], backend=backend)["diagnostics"]["omitted_total_byte_limit"]
                _, _, errors = self.command("--backend", backend, "--query", self.QUESTIONS[0][0])
                self.assertGreater(left_out, 0)
                self.assertIn(f"recall left out: {left_out} notes were not read (limit ", errors)
                self.assertIn("raise recall.max_total_read_bytes", errors)
                self.assertEqual("--backend auto reads up to" in errors, backend == "lexical")

    def test_a_stopped_walk_says_that_the_number_is_unknown(self):
        with limits(MAX_DIRECTORY_ENTRIES=5):
            _, _, errors = self.command("--backend", "auto", "--query", "점검")
        self.assertIn("recall left out: the walk stopped after 5 folder entries", errors)

    def test_a_configured_budget_above_the_automatic_limit_applies(self):
        self.configure(recall={"max_total_read_bytes": recall.MAX_FILE_BYTES})
        with limits(MAX_AUTO_READ_BYTES=900):
            raised = self.search("점검")["diagnostics"]
        self.assertEqual((raised["limits"]["total_read_bytes"], raised["search_complete"]), (recall.MAX_FILE_BYTES, True))
        kept = self.search("점검")["diagnostics"]
        self.assertEqual(kept["limits"]["total_read_bytes"], recall.MAX_AUTO_READ_BYTES)


class RankingTests(SearchCase):
    def test_particles_endings_and_spacing_do_not_hide_the_note(self):
        self.write("20-knowledge/주기.md", "# 필터 관리\n공기 필터 교체 주기는 석 달이다.\n")
        for number in range(6):
            self.write(f"20-knowledge/기타 {number}.md",
                       f"# 알려 드림 {number}\n알려줘 요청이 오면 담당이 답한다. 필터를 켜고 검색한다.\n")
        for question in ("공기필터 교체주기를 알려줘", "공기 필터의 교체 주기가 어떻게 되나요?", "공기필터는 언제 교체하나요"):
            with self.subTest(question=question):
                result = self.search(question)
                self.assertEqual(self.paths(result)[0], "20-knowledge/주기.md")
                self.assertEqual(result["matches"][0]["line"], 2)

    def test_the_file_name_and_title_count(self):
        self.write("20-knowledge/은하 필터 단가.md", "개당 4,850원이다.\n")
        self.write("20-knowledge/회의.md", "은하 상사가 단가 이야기를 꺼냈다. 필터 이야기는 없었다.\n")
        result = self.search("은하 필터 단가는 얼마야?")
        self.assertEqual(self.paths(result)[0], "20-knowledge/은하 필터 단가.md")
        self.assertIn("4,850원", result["context"].split("\n\n")[0])

    def test_the_cited_line_holds_most_of_the_question(self):
        self.write("20-knowledge/가동.md", "\n".join((
            "---", "title: 압출기 예열 시간", "---", "# 압출기 예열 시간", "",
            "압출기는 두 대이다.", "", "## 시험 라인", "", "예열 시간은 20분이다.", "",
            "## 본 라인", "", "예열 시간은 45분이다.", "", "```", "압출기 예열 시간 본 라인", "```", "")))
        for question, line in (("본 라인 압출기 예열 시간", 14), ("시험 라인 압출기 예열 시간", 10)):
            with self.subTest(question=question):
                match = self.search(question)["matches"][0]
                self.assertEqual((match["line"], match["source"]["line"]), (line, line))

    def test_a_line_belongs_to_the_headings_above_it_and_to_no_earlier_section(self):
        lines = ("# Ovens", "", "## Bread", "", "Runs on gas.", "", "### Baking", "", "Temperature 230 degrees.", "",
                 "### Cooling", "", "Take the bread out of the oven at a temperature below 40 degrees.", "",
                 "## Stone", "", "Scrubbing temperature 90 degrees.", "", "## Scrubbing", "", "Scrubbing temperature of the grates 60 degrees.", "",
                 "## Drying", "", "    # baking", "", "Temperature 50 degrees, measured in the oven.", "")
        self.write("20-knowledge/ovens.md", "\n".join(lines))
        for number in range(6):  # these words weigh less than the ones that only the first note holds
            self.write(f"30-journal/{number}.md", "The bread and the stone lay beside the oven.\n")
        for question, line in (("oven baking temperature", 9), ("bread baking temperature", 9), ("stone scrubbing temperature", 17),
                               ("drying temperature", 27)):
            with self.subTest(question=question):
                match = self.search(question)["matches"][0]
                self.assertEqual((match["path"], match["line"]), ("20-knowledge/ovens.md", line))

    def test_the_shown_part_of_a_long_line_holds_most_of_the_question(self):
        rest = "담당자가 바뀌어도 그대로 지킨다. 불편한 점은 게시판에 적는다. 급한 일은 먼저 하고 나중에 적는다. " * 4
        facts = {"조명 밝기": "밝기는 40룩스로 맞춘다", "환기 횟수": "환기는 한 시간에 세 번 한다",
                 "바닥 왁스": "왁스는 보름마다 바른다", "야간 순찰": "야간에는 순찰을 네 번 돈다"}
        line = "강당 이야기를 모았다. " + "".join(f"강당에서 {fact}. {rest}" for fact in facts.values())
        self.write("20-knowledge/강당.md", f"# 강당\n{line.strip()}\n")
        for topic, fact in facts.items():
            with self.subTest(topic=topic):
                match = self.search(f"강당 {topic}", full_diagnostics=True)["matches"][0]
                self.assertIn(fact, match["snippet"])
                self.assertLessEqual(len(match["snippet"]), recall.MAX_SNIPPET_CHARS + len("......"))
                self.assertIn(match["source"]["quote"], line)
                if topic in ("환기 횟수", "바닥 왁스"):  # with the text on both sides of it
                    self.assertGreater(min(map(len, match["snippet"].split(fact))), recall.MAX_SNIPPET_CHARS // 4)

    def test_the_server_does_not_show_half_of_a_token(self):
        token, fact = "ghp_" + "Q7w2" * 9, "교정기록 보관은 삼 년이다."
        rest = ("담당자가 바뀌어도 그대로 지킨다. " * 40)[:3 * recall.MAX_SNIPPET_CHARS // 2 - 20] + " "
        for distance in range(0, 480, 12):
            between = " " + "가" * distance + " "
            for line in (rest + token + between + fact + rest, rest + fact + between + token + " " + rest):
                self.write("20-knowledge/a.md", line + "\n")
                shown = self.server_recall("교정기록 보관")["matches"][0]["snippet"]
                self.assertIn(fact, shown)
                self.assertNotIn("Q7w2", shown)

    TOKENS = {"api key": "sk-proj-" + "Q7w2" * 39, "web token": "eyJ" + "Q7w2" * 24 + "." + "Q7w2" * 25 + "." + "Q7w2" * 24,
              "labelled": "api_key=" + "Q7w2" * 50, "wide letters": "\uff53\uff4b-proj-" + "Q7w2" * 39}

    def test_the_server_shows_no_piece_of_a_long_token(self):
        fact, rest = "교정기록 보관은 삼 년이다.", "담당자가 바뀌어도 그대로 지킨다. " * 41
        server = self.server_caller()
        for kind, token in self.TOKENS.items():
            for distance in range(0, 460, 45):
                between = " " + "가" * distance + " "
                for line in (rest + token + between + fact + rest, rest + fact + between + token + " " + rest):
                    self.write("20-knowledge/a.md", line + "\n")
                    result = server("교정기록 보관")
                    shown = result["matches"][0]["snippet"]
                    with self.subTest(kind=kind, distance=distance):
                        self.assertIn(fact, shown)
                        self.assertNotIn("Q7w2", shown + result["context"])
                        self.assertLessEqual(len(shown), recall.MAX_SNIPPET_CHARS + len("......"))
                        # Counted once in the snippet and once in the context.
                        self.assertEqual(result["redactions"], 2 * shown.count(mcp.REDACTION_MARKER))

    def test_the_context_of_the_server_does_not_end_inside_a_token(self):
        server = self.server_caller()
        for kind, token in self.TOKENS.items():
            for length in range(0, 180, 20):
                for number in range(6):
                    self.write(f"20-knowledge/{number}.md", f"교정기록 보관은 삼 년이다. {'가' * length} {token}\n")
                with self.subTest(kind=kind, length=length):
                    self.assertNotIn("Q7w2", server("교정기록 보관", limit=6)["context"])

    def test_the_server_still_shows_a_harmless_long_line_like_the_command(self):
        fact = "교정기록 보관은 삼 년이다."
        for name, rest in (("words", "담당자가 바뀌어도 그대로 지킨다. " * 5000), ("data", "0123456789abcdef" * 6000), ("no space", "가나다라" * 20000)):
            with self.subTest(name=name):
                self.write("20-knowledge/a.md", f"{rest} {fact} {rest}\n")
                shown = self.server_recall("교정기록 보관")
                self.assertIn(fact, shown["matches"][0]["snippet"])
                self.assertEqual(shown["matches"][0]["snippet"], self.search("교정기록 보관")["matches"][0]["snippet"])
                self.assertEqual(shown["redactions"], 0)

    def test_the_end_of_a_long_question_counts(self):
        self.write("20-knowledge/a.md", "굴착기 유압호스 교체는 반년마다 한다.\n")
        self.write("20-knowledge/b.md", "창고 정리를 했다.\n")
        # 26 words of 8 syllables hold 182 pairs, all of them before the words that stand in the note.
        words = ["".join(chr(ord("가") + 28 * (8 * word + index)) for index in range(8)) for word in range(26)]
        question = " ".join(words) + " 굴착기 유압호스 교체"
        self.assertGreater(len(retrieval._question_units(recall._terms(question))), 180)
        for result in (self.search(question), self.server_recall(question)):
            self.assertEqual(self.paths(result), ["20-knowledge/a.md"])
            self.assertTrue(result["diagnostics"]["search_complete"])

    def test_a_question_that_is_cut_does_not_give_a_complete_search(self):
        self.write("20-knowledge/a.md", "굴착기 유압호스 교체는 반년마다 한다.\n")
        words = ["".join(chr(ord("가") + 28 * index + word) for index in range(30)) for word in range(28)]
        for question, paths in ((" ".join(words) + " 굴착기", []), ("굴착기 " + " ".join(words), ["20-knowledge/a.md"])):
            result = self.search(question)
            diagnostics = result["diagnostics"]
            self.assertEqual(self.paths(result), paths)
            self.assertEqual((diagnostics["omissions"], diagnostics["query_truncated"], diagnostics["search_complete"]),
                             (["query_term_limit"], 1, False))
            self.assertEqual(self.server_recall(question)["diagnostics"]["scope_state"], "partial")
        _, _, errors = self.command("--backend", "auto", "--query", " ".join(words) + " 굴착기")
        self.assertIn("recall incomplete: omitted query_term_limit", errors)

    def test_units_of_a_question(self):
        units = [unit for unit, *_ in retrieval._question_units(recall._terms("2024년 점검주기 QRG를 backup 값"))]
        self.assertEqual(units, ["2024", "점검", "검주", "주기", "qrg", "backup", "값"])

    def test_a_latin_word_matches_whole_or_as_the_beginning_of_a_longer_one(self):
        self.write("20-knowledge/a.md", "Nightly backups run at two.\n")
        self.write("20-knowledge/b.md", "The support desk answers, port 80 is closed.\n")
        self.write("20-knowledge/c.md", "Die Prüfungen beginnen um acht.\n")
        self.write("20-knowledge/d.md", "Die Prüfung beginnt gegen acht.\n")
        self.assertEqual(self.paths(self.search("backup")), ["20-knowledge/a.md"])
        self.assertEqual(self.paths(self.search("port")), ["20-knowledge/b.md"])
        scores = [match["score"] for match in self.search("Prüfung")["matches"]]
        self.assertEqual((len(scores), min(scores)), (2, max(scores)))

    def test_a_noun_of_one_syllable_is_found_with_a_particle_behind_it(self):
        facts = {"핀": "핀은 지름이 3 mm이다.", "축": "축을 해마다 바꾼다.", "물": "물을 사흘마다 간다.", "문": "문은 저녁에 잠근다."}
        for number, fact in enumerate(facts.values()):
            self.write(f"20-knowledge/{number}.md", f"# 기준 {number}\n{fact}\n")
        for number, word in enumerate(facts):
            for question in (word, f"{word} 어디에 둬?", f"우리 {word} 기준이 뭐야?"):
                with self.subTest(question=question):
                    result = self.search(question)
                    self.assertEqual(self.paths(result)[:1], [f"20-knowledge/{number}.md"])
                    self.assertEqual(result["matches"][0]["line"], 2)
        for number in range(8):
            self.write(f"30-journal/{number}.md", f"회의 {number}에서 창고 규칙을 말했다.\n")
        self.assertEqual(self.paths(self.search("핀 규칙"))[:1], ["20-knowledge/0.md"])
        server = self.server_recall("물 언제 갈아?")
        self.assertEqual(([match["path"] for match in server["matches"]], server["diagnostics"]["answer_state"]),
                         (["20-knowledge/2.md"], "matches"))

    def test_any_run_of_letters_that_stands_in_a_note_finds_it(self):
        words = ("SLX200B는", "핀셋을", "PO20260315", "APIs", "東京支店の家賃は", "Prüfungen", "18일")
        self.write("20-knowledge/목록.md", " ".join(words) + "\n")
        self.write("20-knowledge/점심.md", "국수\n")
        for word in words:
            missed = [word[begin:end] for begin in range(len(word)) for end in range(begin + 1, len(word) + 1)
                      if self.paths(self.search(word[begin:end])) != ["20-knowledge/목록.md"]]
            self.assertEqual(missed, [], word)

    def test_a_number_before_a_counter_is_not_looked_for_inside_longer_numbers(self):
        self.write("20-knowledge/a.md", "2018 결산\n")
        self.assertEqual(self.paths(self.search("8일")), [])
        self.assertEqual(self.paths(self.search("8")), ["20-knowledge/a.md"])

    def test_a_whole_word_comes_before_longer_words_that_hold_it(self):
        for number in range(8):
            self.write(f"30-journal/{number}.md", "점심을 먹었다.\n")
        for word, longer in (("SLX200", "SLX200B SLX200C "), ("핀", "핀란드 핀셋 ")):
            with self.subTest(word=word):
                self.write("20-knowledge/a.md", longer * 5 + "\n")
                self.write("20-knowledge/b.md", f"창고 이야기를 적는다. {word}, 하나 남았다. 다음 주에 더 산다.\n")
                self.assertEqual(self.paths(self.search(word)), ["20-knowledge/b.md", "20-knowledge/a.md"])


class OldNoteCase(SearchCase):
    BODY = "용접 전류 기준은 {}A이다.\n"

    def setUp(self):
        super().setUp()
        for name, status, value in (("a 철회", "status: withdrawn", 90), ("b 보관", "status: archive", 100),
                                    ("c 이전", 'status: superseded\nsuperseded_by: "[[z 현행]]"', 110),
                                    ("d 링크만", 'superseded_by: "[[z 현행]]"', 115)):
            self.write(f"20-knowledge/{name}.md", f"---\n{status}\n---\n" + self.BODY.format(value))
        self.write("20-knowledge/z 현행.md", "---\nstatus: active\n---\n" + self.BODY.format(120))


class OldNoteTests(OldNoteCase):
    def label(self, result, name):
        return next(line for line in result["context"].splitlines() if line.startswith(f"[Source: 20-knowledge/{name}"))

    def test_the_source_line_says_what_became_of_the_note(self):
        for backend in BACKENDS:
            with self.subTest(backend=backend):
                result = self.search("용접 전류 기준", backend=backend)
                self.assertEqual(self.label(result, "a"), "[Source: 20-knowledge/a 철회.md:4] (철회됨)")
                self.assertEqual(self.label(result, "b"), "[Source: 20-knowledge/b 보관.md:4] (보관)")
                self.assertEqual(self.label(result, "c"), "[Source: 20-knowledge/c 이전.md:5] (대체됨 → z 현행)")
                self.assertEqual(self.label(result, "d"), "[Source: 20-knowledge/d 링크만.md:4] (대체됨 → z 현행)")
                self.assertEqual(self.label(result, "z"), "[Source: 20-knowledge/z 현행.md:4]")

    def test_the_current_note_comes_first_unless_the_question_asks_for_the_past(self):
        self.assertEqual(self.paths(self.search("용접 전류 기준"))[0], "20-knowledge/z 현행.md")

        def scores(result):
            return {match["path"]: round(match["score"], 9) for match in result["matches"]}

        now = scores(self.search("용접 전류 기준"))
        self.assertLess(max(score for path, score in now.items() if "z 현행" not in path), now["20-knowledge/z 현행.md"])
        # Same words, same length: only the state of the note could tell the two apart.
        dated = scores(self.search("2019년 용접 전류 기준"))
        self.assertAlmostEqual(dated["20-knowledge/b 보관.md"] / dated["20-knowledge/z 현행.md"], 1, delta=0.05)
        as_of = scores(self.search("용접 전류 기준", as_of="2030-01-01"))
        self.assertAlmostEqual(as_of["20-knowledge/b 보관.md"] / as_of["20-knowledge/z 현행.md"], 1, delta=0.05)

    def test_a_present_year_or_an_amount_does_not_ask_for_the_past(self):
        note = "---\nstatus: {}\ncreated: 2018-03-01\nupdated: 2021-05-02\n---\n{}\n"
        self.write("30-journal/a.md", note.format("superseded", "보관료는 3,000원이다."))
        # The longer text would put the current note behind an old one that keeps its whole score.
        self.write("30-journal/b.md", note.format("active", "보관료는 4,500원이다. 선불로 낸다."))
        for number in range(6):
            self.write(f"20-knowledge/{number}.md", note.format("active", "식대는 그대로이다."))
        first = {question: self.paths(self.search(question))[0][11:12] for question in (
            "보관료", "2021년 보관료", "2021 보관료", "2030년 보관료", "보관료가 2000원이 맞아?", "보관료 2000 원", "보관료 1950",
            "2018년 보관료", "2018 보관료", "2019년도 보관료", "2020 보관료", "1999년 보관료")}
        self.assertEqual("".join(first.values()), "bbbbbbbaaaaa", first)

    def test_without_dates_in_the_notes_the_clock_gives_the_present_year(self):
        later = datetime.now().year + 1
        undated, ahead = {}, {"a.md": {"text": "---\ncreated: 2099-01-01\n---\n"}}
        for documents in (undated, ahead):
            for phrase, past in (("2019년 단가", True), (f"{later}년 단가", False), ("2019 단가", False)):
                with self.subTest(documents=documents, phrase=phrase):
                    self.assertEqual(retrieval._asks_for_the_past(phrase, documents), past)

    def test_readers_of_the_source_line_accept_the_mark(self):
        result = self.search("용접 전류 기준")
        old = next(match for match in result["matches"] if match["path"].endswith("c 이전.md"))
        contract = {"schema_version": 1, "requirements": [{"id": "old-value", "alternatives": [
            {"path": old["path"], "line": old["line"], "quote": "110A"}]}], "blockers": []}
        self.assertEqual(support.assess_support(result, contract)["observed_requirement_ids"], ["old-value"])
        forged = {**result, "context": result["context"].replace("(철회됨)", "(현행)")}
        with self.assertRaises(support.SupportValidationError):
            support.assess_support(forged, contract)
        found = [evaluate_korean_memory._SOURCE.fullmatch(line) for line in result["context"].splitlines()]
        self.assertEqual([match[1] for match in found if match], self.paths(result))


class SuccessorSpellingTests(SearchCase):
    NOTHING = ("null", "NULL", "~", '""', "''", "null  # 아직 없음", "# 아직 없음", "[]", "\n  - null", "\n# 다음 줄\ntags: x", "")
    NAMED = ('"[[새것]]"', "'[[새것|이름]]'", "새것")
    UNNAMED = ('"[[새것]]" # 교체', "[[새것]]", '["[[새것]]"]', '\n  - "[[새것]]"', '\n- "[[새것]]"', '\n\n  # 교체\n  "[[새것]]"', '"[[20-knowledge/새것]]"')

    def note(self, value, status="active"):
        self.write("20-knowledge/a.md", f"---\nstatus: {status}\nsuperseded_by: {value}\n---\n연삭기 회전수 기준은 9이다.\n".replace(": \n", ":\n"))

    def source_line(self, backend):
        return self.search("연삭기 회전수 기준", backend=backend)["context"].splitlines()[0]

    def test_every_value_gives_the_mark_and_no_value_gives_none(self):
        for values, mark in ((self.NOTHING, ""), (self.NAMED, " (대체됨 → 새것)"), (self.UNNAMED, " (대체됨)")):
            for value in values:
                self.note(value)
                for backend in BACKENDS:
                    with self.subTest(value=value, backend=backend):
                        self.assertRegex(self.source_line(backend), r"\A\[Source: [^]]+\]" + re.escape(mark) + r"\Z")

    def test_the_state_of_the_note_stays_without_a_successor(self):
        for value in ("null", '""', '"[[새것]]" # 교체'):
            self.note(value, status="superseded")
            for backend in BACKENDS:
                with self.subTest(value=value, backend=backend):
                    self.assertTrue(self.source_line(backend).endswith("] (대체됨)"))

    def test_only_a_marked_note_loses_a_part_of_its_score(self):
        for values, share in ((self.NOTHING, 1.0), ((*self.NAMED, *self.UNNAMED), retrieval.RETIRED_SHARE)):
            for value in values:
                self.note(value)
                score = self.search("연삭기 회전수 기준")["matches"][0]["score"]
                with self.subTest(value=value), mock.patch.object(retrieval, "RETIRED_SHARE", 1.0):
                    self.assertAlmostEqual(score / self.search("연삭기 회전수 기준")["matches"][0]["score"], share)

    def test_as_of_judges_the_same_values_as_before(self):
        for value, status in (("null", "supersession_unknown"), ('""', "supersession_unknown"), ("", "invalid"),
                              ('"[[새것]]"', "supersession_unknown"), ('"[[새것]]" # 교체', "invalid")):
            self.write("20-knowledge/a.md", f"---\nsuperseded_by: {value}\n---\n연삭기 회전수 기준은 9이다.\n")
            with self.subTest(value=value):
                result = self.search("연삭기 회전수 기준", as_of="2026-01-01", full_diagnostics=True)
                self.assertEqual((result["matches"], result["diagnostics"]["temporal"][0]["status"]), ([], status))


class ResultSizeTests(SearchCase):
    def setUp(self):
        super().setUp()
        for number in range(40):
            self.write(f"20-knowledge/펌프 {number}.md",
                       f"---\ntitle: 펌프 {number}\nchecked_at: 2025-01-01\n---\n펌프 {number}의 압력 기준은 {number}바이다.\n")

    def test_the_result_lists_what_belongs_to_the_returned_notes(self):
        result = self.search("펌프 압력 기준")
        diagnostics = result["diagnostics"]
        self.assertEqual([entry["path"] for entry in diagnostics["temporal"]], self.paths(result))
        self.assertLess(len(json.dumps(result, ensure_ascii=False, indent=2)), 6000)
        for field in ("literal_query_coverage", "omitted_paths_sample", "answer_state", "limits", "query_expansion"):
            self.assertIn(field, diagnostics)
        for match in result["matches"]:
            self.assertEqual(set(match), {"path", "line", "title", "score", "snippet", "source", "temporal"})
            self.assertEqual(set(match["source"]), {"path", "line", "sha256"})

    def test_full_diagnostics_keep_every_note_and_the_scores(self):
        code, output, _ = self.command("--backend", "auto", "--query", "펌프 압력 기준", "--format", "json", "--diagnostics", "full")
        self.assertEqual(code, 0)
        result = json.loads(output)
        self.assertEqual(len(result["diagnostics"]["temporal"]), 40)
        self.assertEqual(result["diagnostics"]["external_provider_status"], "not_requested")
        for match in result["matches"]:
            self.assertGreater(match["scores"]["bm25"], 0)
            self.assertEqual((match["source"]["quote"], match["graph"]), (match["snippet"], []))

    def test_counters_of_a_used_option_stay(self):
        diagnostics = self.search("펌프 압력 기준", expand_links=1, as_of="2025-06-01")["diagnostics"]
        self.assertEqual((diagnostics["graph_ambiguous"], diagnostics["temporal_rejected"]), (0, 0))

    def test_a_note_with_a_capped_label_is_not_listed(self):
        self.write("20-knowledge/펌프 전달.md", "---\ncontent_origin: forwarded\n---\n펌프 압력 기준 펌프 압력 기준\n")
        result = self.search("펌프 압력 기준", max_untrusted_results=1)
        self.assertIn("20-knowledge/펌프 전달.md", self.paths(result))
        self.assertEqual([entry["path"] for entry in result["diagnostics"]["temporal"]],
                         [path for path in self.paths(result) if path != "20-knowledge/펌프 전달.md"])


class ServerTests(OldNoteCase):
    def test_the_server_ranks_and_cites_like_the_command(self):
        self.write("20-knowledge/점검.md", "# 점검\n점검은 매주 한다.\n\n## 용접기\n전류 측정 점검은 분기마다 한다.\n")
        for question in ("용접 전류 기준", "용접기 전류점검은 언제 하나요?"):
            with self.subTest(question=question):
                command, server = self.search(question), self.server_recall(question)
                self.assertEqual([(match["path"], match["line"]) for match in server["matches"]],
                                 [(match["path"], match["line"]) for match in command["matches"]])
                self.assertEqual(server["context"], command["context"])

    def test_the_server_shows_the_marks_also_when_it_withholds_a_note(self):
        full = self.server_recall("용접 전류 기준")
        marks = {match["path"][13:14]: match.get("mark") for match in full["matches"]}
        self.assertEqual(marks, {"a": "철회됨", "b": "보관", "c": "대체됨 → z 현행", "d": "대체됨 → z 현행", "z": None})
        part = self.server_recall("용접 전류 기준", visible=lambda path: "b 보관" not in path)
        self.assertNotIn("보관", part["context"])
        self.assertIn("20-knowledge/c 이전.md (대체됨 → z 현행): ", part["context"])


class ServerMaskingTests(SearchCase):
    """The search of the server hides in a cited line what vault_read_note hides there. All secrets are made up."""

    TOKEN = "eyJ" + "Q7w2" * 24 + "." + "Q7w2" * 25 + "." + "Q7w2" * 24
    # Name -> (the note, the value, questions that lead to its line)
    NOTES = {
        "below a label": ("# 접속 정보\n\n비밀번호:\natlas2026!pw (감자서버)\n", "atlas2026!pw", ("감자서버", "atlas2026", "atlas 접속")),
        "below a heading": ("# 온실\n\n## 비밀번호\ncarrot88!Zq\n", "carrot88!Zq", ("carrot88", "온실 carrot")),
        "in a column": ("# 장비\n\n| 장비 | 비밀번호 |\n|---|---|\n| 고구마장비 | Winter7sample3 |\n", "Winter7sample3", ("고구마장비", "Winter7sample3")),
        "beside a label": ("# 공유기\n\n| 비밀번호 | Lettuce42!q | 상추공유기 |\n", "Lettuce42!q", ("상추공유기", "Lettuce42")),
        "in a list": ("# 창고\n\n- 비밀번호:\n  - cabbage77!Rt (배추창고)\n", "cabbage77!Rt", ("배추창고", "cabbage77")),
        "below a comment": ("# 자몽\n\n비밀번호:\n<!-- 임시 -->\nGrapef9!ruit (자몽문)\n", "Grapef9!ruit", ("자몽문", "Grapef9")),
        "below an element that is not rendered": ("# 자몽\n\n비밀번호:\n<svg></svg>\nGrapef9!ruit (자몽문)\n", "Grapef9!ruit", ("자몽문", "Grapef9")),
        "key without a header": (f"# 열쇠\n\n{'Zk3Lq9Wm2Xr8Tn5Y' * 4}\n-----END " + "PRIVATE KEY-----\n", "Zk3Lq9Wm2Xr8Tn5Y", ("Zk3Lq9Wm2Xr8Tn5Y",)),
        "on the line of its label": ("# 문\n\n호박문 비밀번호: Pumpkin33!z\n", "Pumpkin33!z", ("호박문", "Pumpkin33")),
        "lines that end otherwise": ("# 문\r\n\r\n첫 줄\u2028둘째 줄\x0c\r\n비밀번호:\r\nMango71!hh (망고문)\r\n", "Mango71!hh", ("망고문", "Mango71")),
    }

    # Notes that vault_read_note withholds whole: (the note, the value, a question that leads to its line).
    WITHHELD = {
        "a remark behind the value": ("# 그룹웨어 연동\n연동 담당은 설비팀이다.\n\n토큰:\nsummer2026 (그룹웨어 연동용)\n", "summer2026", "그룹웨어 연동 토큰"),
        "a word behind the value": ("# 계정 모음\n비밀번호:\nsummer2026 그룹웨어 관리자용\n", "summer2026", "그룹웨어 관리자 계정"),
        "brackets": ("# 계정 모음\n비밀번호:\n(Zx9kq7Lp4mW) 그룹웨어 관리자\n", "Zx9kq7Lp4mW", "그룹웨어 관리자 계정"),
        "digits": ("# 금고\n비밀번호:\n482139 본사 금고\n", "482139", "본사 금고 여는 법"),
        "an invisible sign between": ("# 계정 모음\n비밀번호:\n\u200b\n\u00a0\nhunter-two-x 그룹웨어 관리자용\n", "hunter-two-x", "그룹웨어 관리자 계정"),
        "label, sign and value on three lines": ("# 계정 모음\n비밀번호\n:\n\nsummer2026 그룹웨어 관리자용\n", "summer2026", "그룹웨어 관리자 계정"),
        "four lines": ("# 계정 모음\nauthorization\n:\nbearer\nsummer2026 그룹웨어 관리자용\n", "summer2026", "그룹웨어 관리자 계정"),
        "two labels": ("# 계정 모음\npassword:\npassword:\nsummer2026 그룹웨어 관리자용\n", "summer2026", "그룹웨어 관리자 계정"),
        "a label behind another value": ("# 계정 모음\n기존 비밀번호: winter2025, 새 비밀번호:\nsummer2026 그룹웨어 관리자용\n", "summer2026",
                                         "그룹웨어 관리자 계정"),
    }

    def call(self, tool, **arguments):
        server = mcp.VaultMcpServer(self.vault)
        server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": mcp.LATEST_PROTOCOL_VERSION, "capabilities": {}}})
        answer = server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                        "params": {"name": tool, "arguments": arguments}})["result"]
        self.assertFalse(answer["isError"], answer)
        return answer

    def test_a_value_that_vault_read_note_hides_is_hidden_in_the_search(self):
        for name, (note, value, questions) in self.NOTES.items():
            self.write("20-knowledge/a.md", note)
            read = self.call("vault_read_note", path="20-knowledge/a.md")["structuredContent"]["text"]
            self.assertNotIn(value, read, name)
            for question in questions:
                with self.subTest(note=name, question=question):
                    answer = self.call("vault_recall", query=question)
                    match = answer["structuredContent"]["matches"][0]
                    self.assertNotIn(value, json.dumps(answer, ensure_ascii=False))
                    self.assertEqual(match["snippet"], read.splitlines()[match["line"] - 1].strip())

    def test_a_value_for_which_vault_read_note_withholds_the_note_is_hidden(self):
        for name, (note, value, question) in self.WITHHELD.items():
            with self.subTest(note=name):
                self.write("20-knowledge/a.md", note)
                read = self.call("vault_read_note", path="20-knowledge/a.md")["structuredContent"]["text"]
                self.assertEqual(read, mcp.WITHHELD_TEXT)
                answer = self.call("vault_recall", query=question)
                match = answer["structuredContent"]["matches"][0]
                self.assertNotIn(value, json.dumps(answer, ensure_ascii=False))
                self.assertEqual((value in note.splitlines()[match["line"] - 1], match["snippet"]), (True, mcp.REDACTION_MARKER))

    def test_the_lines_that_the_search_can_show_hold_no_secret_together(self):
        parts = ["비밀번호:", "토큰:", "password:", "비밀번호", ":", "API 키: '", "summer2026 관리자용", "4821자리 번호", "", " ", "\u200b", "\u00a0",
                 "> 비밀번호:", "> hunter-two-x 관리자", "<svg>", "</svg>", "<!--", "-->", "%% 비밀번호: %%", "본문이다.", "비밀번호: abcd1234", "기존 비밀번호: abcd1234, 새 비밀번호:", "창고는 3번이다.", "```", "`x`"]
        hidden = shown = 0
        for seed in range(1500):
            lines = random.Random(seed).choices(parts, k=random.Random(-seed).randint(2, 9))
            masked = [mcp._masked_line(lines, number) for number in range(1, len(lines) + 1)]
            kept = "\n".join("가림" if line == mcp.REDACTION_MARKER else line for line in masked)
            hidden, shown = hidden + masked.count(mcp.REDACTION_MARKER), shown + sum(line == mask for line, mask in zip(lines, masked))
            for text in (kept, "\n".join(mcp._visible_lines(kept, markdown=True)[1])):
                self.assertFalse(mcp._is_sensitive(text), (seed, lines, masked))
        self.assertGreater(min(hidden, shown), 500)

    def test_an_ordinary_note_is_shown_as_the_command_shows_it(self):
        for name, note, question in (
                ("prose below a label", "# 로그인\n\nPassword:\nThe password is asked twice.\n\nThe pumpkin form is orange.\n", "password asked twice"),
                ("a policy below a heading", "# 규정\n\n## 비밀번호\n매달 1일에 바꾼다.\n", "매달 1일 바꾼다"),
                ("a table without values", "# 계정\n\n| 장비 | 비밀번호 |\n|---|---|\n| 고구마장비 | 금고에 보관 |\n", "고구마장비"),
                ("a comment mark in code", "# 주석\n\n주석은 `<!--` 로 연다.\n\n감자 창고는 4도이다.\n", "감자 창고"),
                ("a line below a value", "# 창고\n\n비밀번호:\nsummer2026 관리자용\n감자 창고는 4도이다.\n", "감자 창고"),
                ("a line above a value", "# 창고\n\n감자 창고는 4도이다.\n비밀번호:\nsummer2026 관리자용\n", "감자 창고"),
                ("fenced script", "# 화면\n\n```html\n<script>\nfunction total() {}\n</script>\n```\n", "function total")):
            with self.subTest(note=name):
                self.write("20-knowledge/a.md", note)
                server, command = self.server_recall(question), self.search(question)
                self.assertEqual((server["context"], server["redactions"]), (command["context"], 0))
                self.assertEqual([(match["line"], match["title"], match["snippet"]) for match in server["matches"]],
                                 [(match["line"], match["title"], match["snippet"]) for match in command["matches"]])

    def test_the_whole_note_is_looked_at_once_for_each_cited_note(self):
        for number in range(6):
            self.write(f"20-knowledge/{number}.md", "# 창고\n창고 온도는 4도이다.\n둘째 줄\n")
        original, seen = mcp._scan.values_below_labels, []
        with mock.patch.object(mcp._scan, "values_below_labels",
                               lambda lines, **narrow: seen.append(len(lines)) or original(lines, **narrow)):
            self.call("vault_recall", query="창고 온도", limit=2)
        self.assertEqual(seen.count(3), 2)

    def test_title_headings_and_mark_show_no_piece_of_a_token(self):
        text = "석류밭 물주기 순서는 이렇다. " + "하나둘셋 " * 45
        for name, note, mark in (
                ("title", f"# 석류 {'나무 ' * 160}{self.TOKEN}\n{text}\n", None),
                ("heading", f"# 석류\n{text}\n\n## 석류 {self.TOKEN}\n", None),
                ("mark", f'---\nsuperseded_by: "[[{self.TOKEN}]]"\n---\n# 석류\n{text}\n', "대체됨 → [redacted]")):
            for number in range(4):
                self.write(f"20-knowledge/{number}.md", note)
            for options in ({}, {"skeletonize_siblings": True}):
                with self.subTest(note=name, options=options):
                    answer = self.call("vault_recall", query="석류밭 물주기", **options)
                    matches = answer["structuredContent"]["matches"]
                    self.assertNotIn("Q7w2", json.dumps(answer, ensure_ascii=False))
                    self.assertEqual([match.get("mark") for match in matches], [mark] * 4)
                    self.assertEqual(sum(match.get("skeleton", False) for match in matches), 3 if options else 0)

    def test_the_answer_gives_the_number_of_notes_left_out_for_a_key_block(self):
        self.write("20-knowledge/a.md", "물탱크 청소는 봄에 한다.\n")
        answer = self.call("vault_recall", query="물탱크 청소")
        self.assertNotIn("withheld_notes", answer["structuredContent"]["diagnostics"])
        self.assertTrue(answer["content"][0]["text"].startswith(mcp.TEXT_BOUNDARY_PREFIX + "[Source: "))
        for number in range(2):
            self.write(f"20-knowledge/열쇠 {number}.md", "물탱크 열쇠\n-----BEGIN " + "PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0\n")
        for question, state in (("물탱크 청소", "partial_matches"), ("열쇠", "not_enough_scope")):
            with self.subTest(question=question):
                answer = self.call("vault_recall", query=question, include_blast_radius=True)
                diagnostics = answer["structuredContent"]["diagnostics"]
                self.assertEqual((diagnostics["withheld_notes"], diagnostics["search_complete"], diagnostics["answer_state"]),
                                 (2, False, state))
                self.assertFalse(diagnostics["blast_radius"]["complete"])
                self.assertIn("Notes left out because they seem to hold a key block: 2.", answer["content"][0]["text"])
                self.assertNotIn("열쇠 ", json.dumps(answer, ensure_ascii=False))
        # The command leaves none out, as the scope document says.
        self.assertEqual(len(self.search("열쇠")["matches"]), 2)


class PathCheckTests(SearchCase):
    def calls(self, notes):
        for number in range(notes):
            self.write(f"20-knowledge/펌프 {number:03}.md", f"펌프 {number}의 압력 기준.\n")
        seen = []
        original = recall.resolve_note_path

        def counted(vault, rel, *args, **kwargs):
            seen.append(rel)
            return original(vault, rel, *args, **kwargs)

        with mock.patch.object(recall, "resolve_note_path", counted), \
                mock.patch.object(retrieval, "resolve_note_path", counted):
            for backend in BACKENDS:
                self.assertEqual(len(self.search("펌프 압력", backend=backend, limit=3)["matches"]), 3)
        return seen

    def test_the_number_of_whole_path_checks_does_not_grow_with_the_notes(self):
        few, many = self.calls(10), self.calls(60)
        self.assertEqual(len(few), len(many))
        self.assertIn("20-knowledge", many)

    def test_notes_of_a_folder_that_became_unsafe_are_left_out(self):
        self.write("20-knowledge/a.md", "펌프 압력 기준은 3바이다.\n")
        self.write("30-journal/b.md", "펌프 압력 기준은 4바이다.\n")
        original, checks = retrieval.resolve_note_path, []

        def swapped(vault, rel, *args, **kwargs):
            # The walk accepted the folder; a check after the notes were read finds a link there.
            checks.append(rel)
            if rel.startswith("20-knowledge"):
                raise ValueError("linked folder")
            return original(vault, rel, *args, **kwargs)

        with mock.patch.object(retrieval, "resolve_note_path", swapped):
            result = self.search("펌프 압력 기준")
        self.assertEqual(self.paths(result), ["30-journal/b.md"])
        self.assertIn("20-knowledge", checks)
        self.assertEqual((result["diagnostics"]["skipped_unsafe"], result["diagnostics"]["omissions"]), (1, ["unsafe_path"]))

    def test_notes_read_through_a_folder_that_was_a_link_for_a_moment_are_left_out(self):
        self.write("20-knowledge/a.md", "# 안쪽\n펌프 압력 기준은 3바이다.\n")
        self.write("30-journal/b.md", "펌프 압력 기준은 4바이다.\n")
        folder, kept, outside = self.vault / "20-knowledge", self.vault / "kept", self.vault / "90-private"
        self.write("90-private/a.md", '---\nsuperseded_by: "[[바깥문서 후속]]"\n---\n# 바깥문서 이름\n펌프 압력 기준은 99바이다.\n')
        mark, reader, state = retrieval._stamp, recall._read_markdown, []

        def swap(path):
            # The walk is over; the first note of the folder is about to be read.
            if not state and Path(path).name == "a.md":
                folder.rename(kept)
                if os.name == "nt":
                    make_junction(folder, outside)
                else:
                    folder.symlink_to(outside, target_is_directory=True)
                state.append("link")
            return mark(path)

        def swap_back(path, diagnostics, rel, **options):
            if state == ["link"] and rel == "30-journal/b.md":
                (os.rmdir if os.name == "nt" else os.unlink)(folder)
                kept.rename(folder)
                state.append("folder")
            return reader(path, diagnostics, rel, **options)

        for backend in ("bm25", "hybrid", "auto"):
            for question, found in (("펌프 압력 기준", ["30-journal/b.md"]), ("바깥문저", [])):
                state.clear()
                with self.subTest(backend=backend, question=question), \
                        mock.patch.object(retrieval, "_stamp", swap), mock.patch.object(recall, "_read_markdown", swap_back):
                    result = self.search(question, backend=backend, miss_diagnostics=True, full_diagnostics=True)
                    self.assertEqual(state, ["link", "folder"])
                    self.assertEqual(self.paths(result), found)
                    self.assertNotIn("바깥문서", json.dumps(result, ensure_ascii=False))
                    self.assertFalse(result["diagnostics"]["search_complete"])

    def test_a_folder_that_is_unsafe_after_its_listing_is_not_read(self):
        self.write("20-knowledge/a.md", "펌프 압력 기준은 3바이다.\n")
        self.write("30-journal/b.md", "펌프 압력 기준은 4바이다.\n")
        original = recall.resolve_note_path

        def refuse(vault, rel, *args, **kwargs):
            if rel == "20-knowledge":
                raise ValueError("linked folder")
            return original(vault, rel, *args, **kwargs)

        for backend in BACKENDS:
            with self.subTest(backend=backend), mock.patch.object(recall, "resolve_note_path", refuse):
                result = self.search("펌프 압력 기준", backend=backend)
                self.assertEqual(self.paths(result), ["30-journal/b.md"])
                self.assertIn("unsafe_path", result["diagnostics"]["omissions"])

    def test_a_policy_replaced_during_the_search_returns_nothing(self):
        self.write("20-knowledge/a.md", "펌프 압력 기준은 3바이다.\n")
        original = recall._read_markdown

        def replace(*args, **kwargs):
            text = original(*args, **kwargs)
            self.configure(deny_zones=["20-knowledge"], note="changed while the notes were read")
            return text

        with mock.patch.object(recall, "_read_markdown", replace):
            result = self.search("펌프 압력 기준")
        self.assertEqual((result["matches"], result["context"]), ([], ""))


class HealthReportTests(SearchCase):
    def test_the_report_of_the_health_check_is_no_evidence(self):
        for rel, settings in (("00-meta/health-report.md", {}),
                              ("00-meta/점검/보고.md", {"health_report": "00-meta/점검/보고.md"})):
            self.configure(**settings)
            self.write(rel, "# 점검 결과\n고아 노트: 크레인 와이어 교체 이력\n")
            self.write("20-knowledge/크레인.md", "크레인 와이어는 3월에 교체했다.\n")
            for backend in BACKENDS:
                with self.subTest(report=rel, backend=backend):
                    self.assertEqual(self.paths(self.search("크레인 와이어 교체", backend=backend)), ["20-knowledge/크레인.md"])
            self.assertEqual(self.paths(self.server_recall("크레인 와이어 교체")), ["20-knowledge/크레인.md"])
            (self.vault / rel).unlink()


class InstructionFileTests(SearchCase):
    LEFT_OUT = (".claude/rules/vault-workflow.md", "50-projects/가게/.claude/commands/발주.md", "AGENTS.md", "CLAUDE.md",
                "50-projects/가게/GEMINI.md", ".claude/worktrees/s1/.claude/rules/a.md", "00-meta/schemas/frontmatter.md", "00-meta/templates/daily-template.md")
    # A note about a product may have the name of its instruction file in another spelling.
    SEARCHED = ("00-meta/hot.md", "00-meta/index.md", "00-meta/lessons.md", "00-meta/log.md", "20-knowledge/Claude.md",
                "20-knowledge/Gemini.md", "20-knowledge/schemas/표.md", ".claude/worktrees/s1/20-knowledge/a.md", "50-projects/가게/발주.md")

    def setUp(self):
        super().setUp()
        self.configure(exclude_dirs=[])
        for rel in (*self.LEFT_OUT, *self.SEARCHED):
            self.write(rel, "발주 마감은 금요일이다.\n")

    def test_instructions_and_forms_are_no_evidence(self):
        for backend in BACKENDS:
            with self.subTest(backend=backend):
                result = self.search("발주 마감", backend=backend, limit=20)
                self.assertEqual(sorted(self.paths(result)), sorted(self.SEARCHED))
                self.assertEqual((result["diagnostics"]["omissions"], result["diagnostics"]["search_complete"]), ([], True))
        # A key block in one of them is no note that the search had to leave out.
        self.write("CLAUDE.md", "발주\n-----BEGIN " + "PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0\n")
        server = self.server_caller()("발주 마감", limit=20)
        self.assertEqual(sorted(self.paths(server)), sorted(self.SEARCHED))
        self.assertTrue(server["diagnostics"]["search_complete"])

    def test_the_server_still_lists_and_reads_them(self):
        server = mcp.VaultMcpServer(self.vault)
        self.assertEqual(server._tool_list_notes({})["structuredContent"]["count"], len(self.LEFT_OUT) + len(self.SEARCHED))
        for rel in self.LEFT_OUT:
            self.assertIn("금요일", server._tool_read_note({"path": rel})["structuredContent"]["text"])

    def test_a_priority_path_to_one_of_them_is_as_harmless_as_one_that_matches_nothing(self):
        # Such an entry was right until v0.93.0, and a wrong one stops the search and the whole tool server.
        found = [self.paths(self.search("발주", backend=backend, limit=20)) for backend in BACKENDS]
        for rel in (".claude/rules", ".claude", "AGENTS.md", "50-projects/가게/GEMINI.md", "00-meta/schemas", "00-meta/templates/daily-template.md"):
            self.configure(recall={"priority_paths": [rel]})
            with self.subTest(path=rel):
                self.assertEqual([self.paths(self.search("발주", backend=backend, limit=20)) for backend in BACKENDS], found)
                self.assertEqual(self.paths(self.server_recall("발주")), self.paths(self.search("발주")))
        self.configure(recall={"priority_paths": [".git"]})
        diagnostics = self.search("발주")["diagnostics"]
        self.assertEqual((diagnostics["status"], diagnostics["omissions"]), ("invalid_config", ["recall_config_invalid"]))


class LongPathTests(SearchCase):
    def test_a_path_that_the_system_cannot_open_is_named_as_the_reason(self):
        too_long = mock.Mock(side_effect=OSError(errno.ENAMETOOLONG, "File name too long"))
        for module, name, backends in ((recall, "_read_regular_bytes", BACKENDS), (retrieval, "_stamp", BACKENDS[1:])):
            for backend in backends:
                with self.subTest(function=name, backend=backend), mock.patch.object(module, name, too_long):
                    diagnostics = self.search("점검", backend=backend)["diagnostics"]
                    self.assertEqual((diagnostics["status"], diagnostics["omissions"]),
                                     ("vault_path_too_long", ["config_path_too_long"]))
        with mock.patch.object(recall, "_read_regular_bytes", too_long):
            _, _, errors = self.command("--query", "점검")
        self.assertIn("move the vault to a shorter path", errors)

    def test_a_vault_folder_that_the_system_cannot_open_is_named_as_the_reason_too(self):
        too_long = mock.Mock(side_effect=OSError(errno.ENAMETOOLONG, "File name too long"))
        for backend in BACKENDS:
            with self.subTest(backend=backend), mock.patch.object(recall, "resolve_note_path", too_long), \
                    mock.patch.object(retrieval, "resolve_note_path", too_long):
                diagnostics = self.search("점검", backend=backend)["diagnostics"]
                self.assertEqual((diagnostics["status"], diagnostics["omissions"]),
                                 ("vault_path_too_long", ["config_path_too_long"]))
        self.vault = self.vault / "missing"
        for limit, status in ((recall._WINDOWS_PATH_CHARS + len(str(self.vault)), "invalid_vault"),
                              (1, "vault_path_too_long" if os.name == "nt" else "invalid_vault")):
            for backend in BACKENDS:
                with self.subTest(limit=limit, backend=backend), mock.patch.object(recall, "_WINDOWS_PATH_CHARS", limit):
                    self.assertEqual(self.search("점검", backend=backend)["diagnostics"]["status"], status)

    def test_a_missing_configuration_is_still_no_vault(self):
        (self.vault / "00-meta/vault-config.json").unlink()
        self.assertEqual(self.search("점검", backend="lexical")["diagnostics"]["status"], "not_vault")


class NgramOptionTests(SearchCase):
    def test_auto_names_an_ngram_option_only_when_it_is_given_and_then_as_ignored(self):
        self.write("20-knowledge/a.md", "핸드오프 문서를 남긴다.\n")
        plain, given = self.search("핸드오프를"), self.search("핸드오프를", lexical_ngrams="hangul2")
        self.assertNotIn("lexical_ngrams", plain["diagnostics"])
        self.assertEqual(given["diagnostics"]["lexical_ngram_channel"]["status"], "ignored_auto_backend")
        self.assertEqual((given["matches"], given["context"]), (plain["matches"], plain["context"]))
        _, _, errors = self.command("--backend", "auto", "--query", "핸드오프를", "--lexical-ngrams", "hangul2")
        self.assertIn("--lexical-ngrams is ignored by the auto backend", errors)

    def test_the_help_texts_describe_the_ranking_of_auto(self):
        for module in (recall, evaluate_recall):
            texts = {option: action.help for action in module._parser()._actions for option in action.option_strings}
            with self.subTest(module=module.__name__):
                self.assertIn("ranks by words and Hangul syllable pairs", texts["--backend"])
                self.assertNotIn("or auto", texts["--lexical-ngrams"])


class DocumentTests(SearchCase):
    def scope(self):
        return " ".join((ROOT / "docs/recall-scope.md").read_text(encoding="utf-8").split())

    def test_the_scope_document_names_the_backends_that_read_a_note_again(self):
        self.write("20-knowledge/a.md", "펌프 압력\n")
        original, reads = recall._read_regular_bytes, {}
        for backend in BACKENDS:
            names = []

            def counted(path, limit):
                names.append(path.name)
                return original(path, limit)

            with mock.patch.object(recall, "_read_regular_bytes", counted):
                self.search("펌프 압력", backend=backend)
            reads[backend] = names.count("a.md")
        self.assertEqual(reads, {"lexical": 1, "bm25": 2, "hybrid": 2, "auto": 2})
        self.assertIn("`auto`, `bm25` and `hybrid` read the notes that they return a second time", self.scope())

    def test_the_scope_document_says_that_a_threshold_for_auto_has_to_be_measured_again(self):
        self.assertIn("A floor or margin that was chosen for `auto` with an earlier ranking has to be measured again", self.scope())

    def test_the_scope_document_says_what_the_server_leaves_out(self):
        for number in range(3):
            self.write(f"20-knowledge/{number}.md", "창고 정리를 했다. " * 20)
        self.write("50-projects/a.md", "승강기 적재 한도는 1,200kg이다.\n")
        self.configure(recall={"priority_paths": ["50-projects"]})
        with mock.patch.object(mcp, "MAX_VISIBLE_TOTAL_BYTES", 1000):
            result = self.server_recall("승강기 적재 한도")
        self.assertEqual((result["matches"], result["diagnostics"]["answer_state"]), ([], "not_enough_scope"))
        self.assertEqual(self.paths(self.search("승강기 적재 한도")), ["50-projects/a.md"])
        self.assertIn(f"in the order of their paths until {mcp.MAX_VISIBLE_TOTAL_BYTES // 1024 ** 2} MiB are full, "
                      "and `recall.priority_paths` does not change that", self.scope())
        self.assertIn(f"the first {retrieval.MAX_QUESTION_UNITS} words and syllable pairs", self.scope())

    def test_the_scope_document_names_what_is_not_searched(self):
        for name in (*recall.NOT_SEARCHED, ".claude", "AGENTS.md", "CLAUDE.md", "GEMINI.md"):
            with self.subTest(name=name):
                self.assertIn(f"`{name}`", self.scope())

    def test_the_scope_document_says_what_the_server_hides_and_counts(self):
        self.assertIn("`diagnostics.withheld_notes` gives their number", self.scope())
        self.assertIn("the MCP server hides, as `vault_read_note` does, a value below its label, in a table column "
                      "below a header cell, in a key block or of a known pattern", self.scope())
        self.assertIn("When `vault_read_note` withholds a whole note, the search still cites its other lines", self.scope())

    def test_the_documents_name_the_limits_and_the_marks(self):
        for name in ("commands/vault-recall.md", "docs/recall-scope.md"):
            text = (ROOT / name).read_text(encoding="utf-8")
            for word in (f"{recall.MAX_AUTO_FILES:,}", f"{recall.MAX_AUTO_READ_BYTES // 1024 ** 2} MiB",
                         "recall.priority_paths", "recall.max_total_read_bytes", *recall._RETIRED_MARKS.values()):
                with self.subTest(name=name, word=word):
                    self.assertIn(word, text)


if __name__ == "__main__":
    unittest.main()
