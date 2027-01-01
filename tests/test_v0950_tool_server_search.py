"""The MCP search finds ordinary technical notes and shows no line of a key block."""
from __future__ import annotations

import json
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for folder in (ROOT / "skills" / "agentic-vault" / "scripts", ROOT / "scripts", ROOT):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

import evaluate_credential_scan as evaluation
import vault_credential_scan as scan
import vault_mcp_server as mcp
from tests import test_v0800_security_closure as closure
from tests import test_v0940_masking_backup_push as masking

B, E, KEYS = masking.B, masking.E, [masking.K1, masking.K2, masking.K3]
SHORT_KEYS = ["MIIEowIBAAKCAQEAn", "MIIEvQIBADANBgkqhkiG9w0", "MIIEfakebody"]
ORDINARY = (
    "The login page asks for the password of the shop.",
    "login 페이지에서 비밀번호를 바꾼다.",
    "The plugin reads its token from the environment.",
    "검색 engine은 빠르다.\n\n토큰은 30분마다 바뀐다.",
    "Keep the original file.\n\n| column | key |\n| --- | --- |\n| id | primary |",
    "Beginners start here.\nThe beginning is easy. It begins with a password.",
    "It can be given a token. Push to origin with your key.",
    "nginx 설정을 바꾸고 API key는 환경 변수로 읽는다.",
    "BEGIN; UPDATE t SET a = 1; COMMIT;\n\nThe primary key of the table is id.",
)
DISGUISES = {
    "plain": B,
    "small letters": B.lower(),
    "without dashes": B.strip("-"),
    "split verb": B.replace("BEGIN", "BE GIN"),
    "letter by letter": " ".join(B),
    "sign in the verb": B.replace("BEGIN", "BEG|N"),
    "zero width": B.replace("BEGIN", "BEG\u200bIN"),
    "tag in the verb": B.replace("BEGIN", "BE<b>GIN"),
    "tag with a quoted sign": B.replace("BEGIN", 'BE<b title="a>b">GIN'),
    "comment in the verb": B.replace("BEGIN", "BE<!-- x > y -->GIN"),
    "Obsidian comment": B.replace("BEGIN", "BE%%x%%GIN"),
    "element in the verb": B.replace("BEGIN", "BE<title>junk</title>GIN"),
    "two lines": B.replace(" KEY", "\nKEY"),
    "three lines": B.replace(" ", "\n"),
    "verb over two lines": B.replace("BEGIN", "BEG\nIN"),
    "blank lines": B.replace("BEGIN ", "BEGIN\n\n\n"),
    "blank lines between three parts": B.replace("BEGIN ", "BEGIN\n\nRSA\n\n"),
    "comment over many lines": B.replace("KEY", "<!--\na\nb\nc\nd\n-->KEY"),
    "other words": B.replace("BEGIN", "BEGIN the old server"),
    "glued": B.replace("BEGIN ", "xBEGINx"),
    "entities": B.replace("B", "&#66;").replace("-", "&#45;"),
    "Cyrillic": B.replace("BEGIN", "\u0412\u0415\u0413\u0406\u039d"),
    "flags": B.replace("BEGIN", "".join(chr(0x1F1E6 + ord(char) - ord("A")) for char in "BEGIN")),
    "signs in the last word": "-----BEGIN |<EY-----",
    "ideograph": B.replace("I", "\u5de5"),
    "Chinese": "-----BEGIN \u79c1\u94a5-----",
    "Japanese": "-----BEGIN \u79d8\u5bc6\u9375-----",
    "kana": "-----BEGIN \u30d7\u30e9\u30a4\u30d9\u30fc\u30c8\u30ad\u30fc-----",
}


def samples() -> dict[str, tuple[str, list[str]]]:
    """Name -> a note with a key block, and the key text in it."""
    found = {f"disguise {name}": ("\n".join([header, *SHORT_KEYS[:2]]), SHORT_KEYS) for name, header in DISGUISES.items()}
    for group in (masking.CLOSED_KEYS, masking.OPEN_KEYS):
        for name, lines in group.items():
            found[f"masking {name}"] = ("\n".join(line.removeprefix("=") for line in lines), KEYS)
    for name, broken in masking.BROKEN_UP.items():
        found[f"broken up {name}"] = ("\n".join([B, *broken(KEYS)]), KEYS)
    for name, (text, _shown) in evaluation.CASES.items():
        found[f"evaluation {name}"] = (text, [evaluation.MARKER])
    for inside in ("<!--", "%%", "$$", "<script>", "[x]: y", "![a $](x) $"):
        text = f"{closure.HEADER}\n{inside}\n{closure.FOOTER}\n{closure.MARKER}\n{closure.FOOTER}"
        found[f"closure {inside}"] = (text, [closure.MARKER])
    vectors = json.loads((ROOT / "tests/fixtures/protocol_vectors.json").read_text(encoding="utf-8"))
    for case in vectors["credential_scan_boundaries"]:
        if case["contains_credential_block"]:
            found[f"vector {case['id']}"] = (case["input"], ["LINE1", "still-masked", "INNER", "OUTER", "BODY"])
    for number, text in enumerate(SHORT_KEYS):
        found[f"server test {number}"] = (f"{B}\n{text}\n{E}", [text])
    for name, lines in {"no header": [*KEYS, E], "no header, short lines": ["Qx7" * 4 + "aB3dEf9", "Zt5" * 4 + "aB3dEf9", E]}.items():
        found[f"end line {name}"] = ("\n".join(lines), lines[:-1])
    return found


class SearchCase(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="av-search-")
        self.addCleanup(temporary.cleanup)
        self.vault = Path(temporary.name).resolve()
        self.write("00-meta/vault-config.json", json.dumps({
            "schema_version": 2, "vault_name": "search-test", "deny_zones": [], "exclude_dirs": []}))

    def write(self, name: str, text: str) -> None:
        path = self.vault / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")

    def call(self, tool: str, **arguments) -> dict:
        server = mcp.VaultMcpServer(self.vault)
        server.handle_message({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
            "protocolVersion": mcp.LATEST_PROTOCOL_VERSION, "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}})
        return server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": tool, "arguments": arguments}})["result"]

    def assert_hides(self, answer: dict, keys: list[str], name: str) -> None:
        shown = re.sub(r"[^A-Za-z0-9+/]", "", json.dumps(answer, ensure_ascii=False))
        for key in keys:
            key = re.sub(r"[^A-Za-z0-9+/]", "", key)
            for start in range(max(1, len(key) - 11)):
                self.assertNotIn(key[start:start + 12], shown, name)


class OrdinaryNoteTests(SearchCase):
    def test_ordinary_notes_hold_no_key_block(self) -> None:
        for text in ORDINARY:
            with self.subTest(text=text):
                self.assertTrue(scan.contains_credential_block(text))
                self.assertFalse(scan.holds_key_block(text))

    def test_ordinary_notes_are_searched_with_every_option(self) -> None:
        for number, text in enumerate(ORDINARY):
            self.write(f"notes/{number}.md", f"# 물탱크 {number}\n\n{text}\n\n물탱크 청소는 봄에 한다.\n")
        for options in ({}, {"expand_links": 1}, {"include_blast_radius": True}, {"corroboration_boost": True},
                        {"skeletonize_siblings": True}):
            with self.subTest(options=options):
                answer = self.call("vault_recall", query="물탱크 청소", limit=20, **options)["structuredContent"]
                self.assertEqual(len(answer["matches"]), len(ORDINARY))
                self.assertNotIn("withheld_notes", answer["diagnostics"])
                self.assertTrue(answer["diagnostics"]["search_complete"])

    def test_a_masked_line_hides_no_other_match_in_the_context(self) -> None:
        self.write("notes/a.md", "# 물탱크\n\n물탱크 login 페이지에서 비밀번호를 바꾼다.\n")
        self.write("notes/plugin.md", "# 안내\n\n물탱크 점검표는 창고에 있다. 물탱크 token 수도 적는다.\n")
        self.write("notes/b.md", "# 청소\n\n물탱크 청소는 봄에 한다.\n")
        answer = self.call("vault_recall", query="물탱크")
        context = answer["structuredContent"]["context"]
        for words in ("notes/a.md", "notes/b.md", "notes/plugin.md", "물탱크 청소는 봄에 한다.", "물탱크 점검표는 창고에 있다."):
            self.assertIn(words, context)
        self.assertIn(context, answer["content"][0]["text"])

    def test_long_and_unclosed_text_is_read_in_linear_time(self) -> None:
        # Not a time limit: with a pattern that tries every split, this test would not end.
        for unit in ("gin key ", "begin ", "--gin ", "<", "<\"", "<!--", "<title>", "b|e|g "):
            with self.subTest(unit=unit):
                self.assertFalse(scan.holds_key_block(unit * 20_000))
        for unit in ("a", "a.", "a1", "A-", "/", "a/", "1,", "x=", "&a", "](", "(", "~", "a b1 ", "a@", ":a", ":aaaaaaaaa", "1-", "a/b "):
            with self.subTest(unit=unit):
                self.assertIn(scan.has_value_look(unit * 20_000), (True, False))
        self.assertFalse(scan.holds_key_block("login key, x < y " + "\"a\" 'b' " * 200))


# Put together here, so that the file holds no key-shaped text.
PASSWORD, TOKEN, LOGIN = "Zq7Hunter" + "2024!", "Zq7x9Kw2" + "Lm4Tr8", "Hunter" + "2024"
PLAIN = "물탱크 청소는 봄에 한다."
# A note that was not searched through v0.94.0, and a value in it that no label gives away.
DOUBTFUL = {
    "login and password": ("# Login 과 password\n\n물탱크 서버 접속 값은 {} 이다.", PASSWORD),
    "words in the first line": ("login 페이지의 비밀번호\n\n물탱크 서버 접속 값은 {} 이다.", PASSWORD),
    "nginx and key": ("# nginx key 설정\n\n물탱크 서버 접속 값은 {} 이다.", PASSWORD),
    "beginning": ("# beginning\n\n물탱크 토큰은 {} 이다.", TOKEN),
    "glued to a letter": ("# beginning\n\n물탱크 토큰은 {}이다.", TOKEN),
    "in brackets": ("# beginning\n\n물탱크 토큰({})", TOKEN),
    "a field": ("# login key\n\n물탱크 x={},y", TOKEN),
    "a parameter": ("# login key\n\n물탱크 https://host.example/x?k={}&b=2", TOKEN),
    "a part of an address": ("# login key\n\n물탱크 https://host.example/hooks/{}", TOKEN),
    "before the host": ("# login key\n\n물탱크 저장소 https://{}@host.example/acme/tank.git 로 받는다.", TOKEN),
    "a key of a service before the host": ("# login key\n\n물탱크 오류 수집 https://{}@o123456.host.example/4505", "9f3ab1" * 5 + "7c"),
    "a user and a value before the host": ("# login key\n\n물탱크 ssh://u:{}@host.example", LOGIN),
    "a login pair": ("# Login 과 password\n\n물탱크 서버 접속은 admin/{} 이다.", LOGIN),
    "a link text": ("# login key\n\n물탱크 [[b|{}]]", TOKEN),
    "a title": ("# 물탱크 {}\n\nlogin key", TOKEN),
    "frontmatter": ('---\ntitle: "물탱크 {0}"\naliases: ["{0}"]\n---\n# login key', TOKEN),
    "a successor": ('---\nsuperseded_by: "[[{}]]"\nstatus: superseded\n---\n# 물탱크\n\n물탱크 login key', TOKEN),
    "a heading": ("# 물탱크 login key\n\n## {}\n\n" + PLAIN * 12, TOKEN),
    "a disguised header": ("# 물탱크\n\n- - - " + B.strip("-").replace("I", "!", 1) + " - - -\n{}", "Ab1cD2eF3gH4" + "iJ5k"),
    "a lookalike": ("# 물탱크\n\n" + B.replace("B", "\u00df", 1) + "\n{}", "Ab1cD2eF3gH4" + "iJ5k"),
}


# The two words on one line make the reading tool hide what follows. On two lines they do not.
APART = {"# Login 과 password\n": "# Login 안내\n\npassword는 분기마다 바꾼다.\n", "login 페이지의 비밀번호\n": "login 페이지\n\n비밀번호는 분기마다 바꾼다.\n",
         "# nginx key 설정\n": "# nginx 설정\n\nkey는 분기마다 바꾼다.\n", "# login key\n": "# login 안내\n\nkey는 분기마다 바꾼다.\n"}
# The two words where the lines that are searched do not hold them, or where a line ends for the search only.
UNSEEN = {
    "a comment": "<!-- login 페이지의 password 안내 -->",
    "a comment over lines": "<!--\nlogin 페이지\n\npassword 안내\n-->",
    "an Obsidian comment": "%% login 비밀번호는 분기마다 바꾼다 %%",
    "two comments": "<!-- login 페이지 -->\n\n%% password 안내 %%",
    "one word in a comment": "login 페이지 <!-- password 안내 -->",
    "a line separator": "login 페이지\u2028password 안내",
    "a paragraph separator": "login 페이지\u2029password 안내",
    "a next line": "login 페이지\u0085password 안내",
    "a carriage return": "login 페이지\rpassword 안내",
    "a form feed": "login 페이지\x0cpassword 안내",
    "an invisible sign in both": "log\u200bin 페이지의 pass\u200bword 안내",
}


class DoubtfulNoteTests(SearchCase):
    """A note with a piece of "begin" and a credential word is searched. No line of it shows what looks like a
    value, and none shows what the reading tool hides."""

    OPTIONS = ({}, {"expand_links": 2, "include_blast_radius": True, "corroboration_boost": True, "skeletonize_siblings": True})

    def assert_no_value(self, notes: list[str], plain: bool) -> None:
        for number, note in enumerate(notes):
            self.assertTrue(scan.contains_credential_block(note), note)
            self.assertFalse(scan.holds_key_block(note), note)
            self.write(f"notes/{number:02}.md", note)
        for question in ("물탱크", "물탱크 접속 값 토큰", PASSWORD, TOKEN, LOGIN, "Ab1cD2eF3gH4iJ5k"):
            for options in self.OPTIONS:
                with self.subTest(question=question[:4], options=options):
                    answer = self.call("vault_recall", query=question, limit=20, **options)
                    if question == "물탱크":
                        self.assertEqual(len(answer["structuredContent"]["matches"]), len(notes))
                    text = json.dumps(answer, ensure_ascii=False)
                    for value in (PASSWORD, TOKEN, LOGIN, "9f3ab1", "Ab1cD2eF3gH4"):
                        self.assertNotIn(value, text)
        found = self.call("vault_recall", query="청소는 봄에 한다", limit=20)["structuredContent"]
        self.assertEqual((len(found["matches"]), PLAIN in found["context"]), (len(notes), plain))

    def test_no_answer_shows_a_value_without_a_label(self) -> None:
        self.assert_no_value([text.format(value) + f"\n\n{PLAIN}\n" for text, value in DOUBTFUL.values()], False)

    def test_no_answer_shows_such_a_value_where_the_reading_tool_does(self) -> None:
        notes = []
        for text, value in DOUBTFUL.values():
            for head, apart in APART.items():
                if text.startswith(head):
                    notes.append(text.replace(head, apart, 1).format(value) + f"\n\n{PLAIN}\n")
        self.assertEqual(len(notes), 11)
        self.assert_no_value(notes, True)
        for number in range(len(notes)):
            self.assertIn(PLAIN, self.call("vault_read_note", path=f"notes/{number:02}.md")["structuredContent"]["text"])

    def test_no_answer_shows_what_the_reading_tool_hides(self) -> None:
        # None of these has the look of a value.
        below = ("물탱크 번호는 48291375 이다.", "물탱크 암구호는 correct horse battery 이다.", "물탱크 Ab3x 이다.", "## 물탱크 4711")
        heads = ("# Login 과 password", "login 페이지의 비밀번호", "The plugin reads its token.", "# nginx key 설정", "# login 안내\n\nkey는 분기마다 바꾼다.")
        for number, head in enumerate(heads):
            self.write(f"notes/{number}.md", "\n\n".join([f"# 물탱크 {number}", PLAIN, head, *below * 4]) + "\n")
            self.write(f"notes/{number}-title.md", "\n\n".join([head, *below]) + "\n")
        hidden = 0
        for question in ("물탱크 번호 48291375", "correct horse battery", "물탱크 Ab3x", "4711", "물탱크 청소"):
            for options in self.OPTIONS:
                answer = self.call("vault_recall", query=question, limit=20, **options)["structuredContent"]
                self.assertTrue(answer["matches"], question)
                for match in answer["matches"]:
                    read = self.call("vault_read_note", path=match["path"])["structuredContent"]["text"]
                    for shown in (match["title"], *re.sub(r"\[skeleton[^\]]*\]", "", match["snippet"]).split(" | ")):
                        with self.subTest(question=question, path=match["path"], shown=shown):
                            hidden += shown == mcp.REDACTION_MARKER
                            self.assertTrue(shown in read or shown in match["path"], read)
                self.assertEqual(PLAIN in answer["context"], question == "물탱크 청소")
        self.assertGreater(hidden, 50)

    def assert_shown_by_the_reading_tool(self, notes: dict[str, str], questions: tuple[str, ...], hidden: int) -> None:
        """Every cited line, title, heading and successor stands in what vault_read_note gives of the note."""
        for name, note in notes.items():
            self.assertTrue(scan.contains_credential_block(note), note)
            self.assertFalse(scan.holds_key_block(note), note)
            self.write(f"notes/{name}.md", note)
        for question in questions:
            for options in self.OPTIONS:
                with self.subTest(question=question, options=options):
                    answer = self.call("vault_recall", query=question, limit=20, **options)
                    matches = answer["structuredContent"]["matches"]
                    self.assertEqual(len(matches), len(notes))
                    self.assertNotIn(TOKEN, json.dumps(answer, ensure_ascii=False))
                    for match in matches:
                        read = self.call("vault_read_note", path=match["path"])["structuredContent"]["text"]
                        for shown in (match["title"], *re.split(r" \| |; ", re.sub(r"\[skeleton[^\]]*\]", "", match["snippet"]))):
                            if shown == mcp.REDACTION_MARKER:
                                hidden -= 1
                            else:
                                self.assertTrue(shown.strip(".") in read or shown in match["path"], (match["path"], shown, read))
        self.assertLessEqual(hidden, 0)

    def test_the_words_count_where_the_search_does_not_see_them(self) -> None:
        # The lines that are searched have no comments, and they end at more signs than a line feed.
        for name, words in UNSEEN.items():
            with self.subTest(words=name):
                self.assert_shown_by_the_reading_tool({
                    "line": f"# 물탱크 서버\n\n{words}\n\n물탱크 접속 값은 {TOKEN} 이다.\n\n물탱크 번호는 48291375 이다.\n",
                    "title": f"{words}\n\n# 물탱크 {TOKEN}\n\n{PLAIN}\n",
                    "title-number": f"{words}\n\n# 물탱크 48291375\n\n{PLAIN}\n",
                    "headings": f"# 물탱크\n\n{words}\n\n## {TOKEN}\n\n## 번호 48291375\n\n" + PLAIN * 12,
                    "successor": f'---\nsuperseded_by: "[[{TOKEN}]]"\nstatus: superseded\n---\n# 물탱크\n\n{words}\n',
                }, ("물탱크", "물탱크 접속 값", "물탱크 번호 48291375"), 12)

    def test_the_words_count_in_the_frontmatter_and_behind_a_byte_order_mark(self) -> None:
        for name, head in {"comment": '---\n# login password 안내\ntitle: "물탱크 {}"\n---\n', "field": '---\nlogin: kim\ntitle: "물탱크 {}"\npassword_note: 금고\n---\n'}.items():
            for mark in ("", "\ufeff"):
                for end in ("\n", "\r\n", "\r"):
                    with self.subTest(head=name, mark=mark, end=end):
                        self.assert_shown_by_the_reading_tool({
                            "value": (mark + head.format(TOKEN) + f"\n물탱크 접속 값은 {TOKEN} 이다.\n\n물탱크 번호는 48291375 이다.\n").replace("\n", end),
                            "number": (mark + head.format("48291375") + f"\n{PLAIN}\n").replace("\n", end),
                        }, ("물탱크", "물탱크 접속 값", "물탱크 번호 48291375"), 3)

    def test_a_note_of_one_long_line_is_a_note(self) -> None:
        talk = "오늘 점검한 내용을 그대로 적어 둔다 " * 12
        values = f"물탱크 접속 값은 {TOKEN} 이고 물탱크 번호는 48291375 이다 "
        self.assert_shown_by_the_reading_tool({
            "apart": "login 화면을 열고 " + talk + values + talk + "끝나면 password 를 바꾼다",
            "before": values + talk + "plugin 을 켜고 " + talk + "API key 는 환경 변수로 읽는다",
            "behind": "login password " + talk * 2 + values,
            "with a line feed": "login 화면을 열고 " + talk + values + talk + "끝나면 password 를 바꾼다\n",
        }, ("물탱크", "물탱크 접속 값", "물탱크 번호 48291375"), 12)

    def test_a_heading_goes_without_what_is_not_rendered_in_it(self) -> None:
        for name in "abcd":
            self.write(f"notes/{name}.md", "# 물탱크\n\n## 봄 <textarea>한 줄</textarea> 청소\n\n" + PLAIN * 12)
        matches = self.call("vault_recall", query="물탱크 청소", skeletonize_siblings=True)["structuredContent"]["matches"]
        self.assertEqual([match["snippet"] for match in matches if match["skeleton"]],
                         ["[skeleton | type=untyped] 물탱크; 봄  청소"] * 3)

    def test_a_title_or_heading_hidden_in_part_comes_without_markup(self) -> None:
        line = f"물탱크 password: {LOGIN} 이력"
        self.write("notes/a.md", f"# {line}\n\n{PLAIN}\n")
        self.write("notes/b.md", f'---\ntitle: "{line}"\n---\n\n{PLAIN}\n')
        found = {match["path"]: match["title"] for match in
                 self.call("vault_recall", query="물탱크 청소")["structuredContent"]["matches"]}
        self.assertEqual(found, dict.fromkeys(("notes/a.md", "notes/b.md"), "물탱크 [redacted] 이력"))
        for name in "cdef":
            self.write(f"notes/{name}.md", f"# 펌프\n\n## {line}\n\n" + "펌프 점검은 가을에 한다." * 12)
        matches = self.call("vault_recall", query="펌프 점검", skeletonize_siblings=True)["structuredContent"]["matches"]
        self.assertEqual([match["snippet"] for match in matches if match["skeleton"]],
                         ["[skeleton | type=untyped] 펌프; 물탱크 [redacted] 이력"] * 3)

    def test_a_name_is_judged_by_itself(self) -> None:
        # A note without a title goes by its file name, which vault_read_note does not hide.
        self.write(f"notes/물탱크 {LOGIN}.md", f"login 안내\n\nkey는 분기마다 바꾼다.\n\n{PLAIN}\n")
        match, = self.call("vault_recall", query="물탱크 청소")["structuredContent"]["matches"]
        self.assertEqual((match["title"], match["snippet"]), (f"물탱크 {LOGIN}", PLAIN))

    def test_every_other_note_stays_as_it_was(self) -> None:
        self.write("notes/a.md", "# 물탱크 login key\n\n물탱크 급수 {} 하나\n".format(TOKEN))
        self.write("notes/b.md", "# 물탱크\n\n물탱크 급수 {} 둘\n".format(TOKEN))
        self.write("notes/c.md", "물탱크 급수 {} 셋".format(TOKEN))      # a note of one line
        found = {match["path"]: match["snippet"] for match in
                 self.call("vault_recall", query="물탱크 급수")["structuredContent"]["matches"]}
        self.assertEqual(found, {"notes/a.md": "[redacted]", "notes/b.md": f"물탱크 급수 {TOKEN} 둘", "notes/c.md": f"물탱크 급수 {TOKEN} 셋"})

    def test_the_wide_question_is_asked_once_for_a_note(self) -> None:
        for name in "abcd":
            self.write(f"notes/{name}.md", f"# 물탱크 {name}\n\n## login key\n\n" + PLAIN * 12)
        original, seen = scan.contains_credential_block, []
        with mock.patch.object(scan, "contains_credential_block", lambda text: seen.append(text) or original(text)):
            self.assertEqual(len(self.call("vault_recall", query="물탱크", **self.OPTIONS[1])["structuredContent"]["matches"]), 4)
        self.assertEqual(len(seen), 4)

    def test_what_looks_like_a_value(self) -> None:
        for line in (PASSWORD, TOKEN, f"값은 {TOKEN}.", f"id:{TOKEN}", f"<b>{TOKEN}</b>", TOKEN[:5] + "<b>" + TOKEN[5:] + "</b>", "Hunter:2024", "P@ssword",
                     "sha 3b39f38152fe", "\uff21" + TOKEN,
                     f"https://{TOKEN}@host.example/a.git", f"https://{LOGIN}@host.example/a.git", f"oauth2:{LOGIN}@host.example", f"erp/{LOGIN}@host.example",
                     "https://ab@cd1234" + "@host.example", "https://host.example/Hu@nt24x", "P4ssw0rd" + "@2024.01", f"admin/{LOGIN}", f"`admin/{LOGIN}`를", f"id=admin/{LOGIN}.",
                     f"{LOGIN}/admin", "admin/my.pass" + "2024"):
            with self.subTest(line=line):
                self.assertTrue(scan.has_value_look(line))
        for line in (PLAIN, "The plugin reads its token.", "v0.95.0, 2026-12-31 12:30", "https://host.example/docs/v0.94.0/a.md", "Zq7Hu2!", "12345678",
                     "src/auth/token2.ts", "[note](https://host.example/v0.94.0/)", "C:\\work2024\\a", "a@host.example", "sunflower password", "",
                     "kim2024@host.example", "https://kim@host.example/a", "https://host.example/@kim2024x", "src/page2024.ts", "20-knowledge/policy2024", "`90-assets/`",
                     "../release-2026/", "and/or", "TCP/IP", f"srv/www/{LOGIN}"):
            with self.subTest(line=line):
                self.assertFalse(scan.has_value_look(line))


class KeyBlockTests(SearchCase):
    def test_every_sample_is_left_out_or_shows_no_key_text(self) -> None:
        searched = []
        for name, (text, keys) in samples().items():
            note = f"# 물탱크\n\nlogin key\n\n{text}\n"
            with self.subTest(sample=name):
                if scan.holds_key_block(note):
                    self.assertTrue(scan.contains_credential_block(note))
                else:
                    searched.append((name, note, keys))
        self.assertEqual([name for name, _note, _keys in searched], [])

    def test_no_answer_of_the_server_shows_key_text(self) -> None:
        notes = samples()
        for number, (text, _keys) in enumerate(notes.values()):
            self.write(f"notes/{number:03}.md", f"# 물탱크 {number}\n\nlogin key [[000]]\n\n{text}\n")
        keys = sorted({key for _text, found in notes.values() for key in found})
        for question in ("물탱크 login key", " ".join(KEYS), " ".join(SHORT_KEYS), "private key BEGIN"):
            for options in ({}, {"expand_links": 2, "include_blast_radius": True, "corroboration_boost": True,
                                 "skeletonize_siblings": True}):
                answer = self.call("vault_recall", query=question, limit=20, **options)
                self.assertEqual(answer["structuredContent"]["diagnostics"]["withheld_notes"], len(notes))
                self.assertEqual(answer["structuredContent"]["matches"], [])
                self.assert_hides(answer, keys, question)
        for number, (name, (_text, found)) in enumerate(notes.items()):
            if not name.startswith("broken up"):   # what reading shows did not change
                with self.subTest(read=name):
                    self.assert_hides(self.call("vault_read_note", path=f"notes/{number:03}.md"), found, name)

    def test_a_title_and_a_heading_inside_a_key_are_hidden(self) -> None:
        # The note is searched here whatever it holds: the lines are hidden by themselves.
        lines = [B, *("# " + key for key in KEYS), E]
        for name in "abcd":
            self.write(f"notes/{name}.md", "\n".join([*lines, "", "물탱크 청소는 봄에 한다. " * 12]))
        original = scan.holds_key_block
        self.addCleanup(setattr, scan, "holds_key_block", original)
        scan.holds_key_block = lambda text: False
        for options in ({}, {"skeletonize_siblings": True}):
            answer = self.call("vault_recall", query="물탱크 청소", **options)
            self.assertEqual(len(answer["structuredContent"]["matches"]), 4)
            self.assert_hides(answer, KEYS, str(options))

    def test_a_note_that_was_searched_before_is_not_left_out(self) -> None:
        # Without the inner tag the letters join to the verb of a header; the wide question takes the quoted tag away whole.
        for number, text in enumerate(('<span title="gi<br>n the password">x</span>', '<td title="gi<br/>n and tonic, password">x</td>')):
            with self.subTest(text=text):
                self.assertEqual((scan.contains_credential_block(text), scan.holds_key_block(text)), (False, False))
                self.write(f"notes/{number}.md", f"# 물탱크\n\n{PLAIN}\n\n{text}\n")
                answer = self.call("vault_recall", query="물탱크 청소")["structuredContent"]
                self.assertEqual(len(answer["matches"]), number + 1)

    def test_the_wide_answer_of_the_other_callers_is_kept(self) -> None:
        for text in (*ORDINARY, "begin the private key ceremony", B):
            self.assertTrue(scan.contains_credential_block(text))


class DocumentTests(unittest.TestCase):
    def test_the_documents_say_which_notes_are_left_out(self) -> None:
        for name in ("docs/recall-scope.md", "docs/integrity-interop.md"):
            text = " ".join((ROOT / name).read_text(encoding="utf-8").split())
            for words in (f"at most {scan._HEADER_GAP} letters", f"at most {scan._MARKED_GAP}", "`비밀번호`", "40 characters", "looks like a value"):
                with self.subTest(document=name, words=words):
                    self.assertIn(words, text)


if __name__ == "__main__":
    unittest.main()
