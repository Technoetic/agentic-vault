"""A "<" with many quotation marks and no end behind it no longer stops the credential scan (v0.95.0).

Eight patterns for tags tried 2^k ways for k quotes when the rest of a match was missing, so that an ordinary
sentence such as `5 < 7` with some quoted words behind it kept masked_line_reasons() busy without an end.
A ninth one took a time that grew with the square of the text, and so did those for comments, labels and
pictures: a note of 500 KB with a link in each line took most of a minute.
The functions that took their place have to give the same matches. The old patterns stand here as the
reference, and both are compared on every short text and on random longer ones.
"""
from __future__ import annotations

from itertools import product
import json
from pathlib import Path
import random
import re
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "agentic-vault" / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import vault_credential_scan as scan

# --- the patterns of v0.94.0 ---

OLD_NON_RENDERING = re.compile(
    r"<(script|style|template|noscript|title|dialog|datalist|head|svg"
    r"|math|iframe|object|select|textarea|option|canvas|video|audio"
    r"|progress|meter|noembed|noframes|rp|map|picture|popover)\b"
    r"(?:\"[^\"]*\"|'[^']*'|[^>])*>.*?</\1[^>]*>",
    re.S | re.IGNORECASE)
OLD_TAG_WIDE = re.compile(r"<(?:\"[^\"]*\"|'[^']*'|[^>])*>")
OLD_TAG_STRICT = re.compile(r"<(?:[^>\"']|\"[^\"]*\"|'[^']*')*>")
OLD_HIDDEN_ELEMENT = re.compile(
    r"<(\w+)\b(?:\"[^\"]*\"|'[^']*'|[^>])*"
    r"(?:\bhidden\b|display\s*:\s*none|visibility\s*:\s*hidden"
    r"|\bpopover\b)(?:\"[^\"]*\"|'[^']*'|[^>])*>",
    re.IGNORECASE)
OLD_CLOSED_HIDDEN = re.compile(
    r"<(?!(?:area|base|br|col|embed|hr|img|input|link|meta|source|track|wbr)\b)(\w+)\b(?:\"[^\"]*\"|'[^']*'|[^>])*"
    r"(?:\bhidden\b|display\s*:\s*none"
    r"|visibility\s*:\s*hidden|\bpopover\b)"
    r"(?:\"[^\"]*\"|'[^']*'|[^>])*>.*</\1[^>]*>",
    re.S | re.IGNORECASE)
OLD_OPEN_HIDDEN = re.compile(
    r"<(?!(?:area|base|br|col|embed|hr|img|input|link|meta|source|track|wbr)\b)\w+\b(?:\"[^\"]*\"|'[^']*'|[^>])*"
    r"(?:\bhidden\b|display\s*:\s*none"
    r"|visibility\s*:\s*hidden|\bpopover\b)"
    r"(?:\"[^\"]*\"|'[^']*'|[^>])*>.*",
    re.S | re.IGNORECASE)
OLD_NAMED = {name: (
    re.compile(r"<" + name + r"\b(?:\"[^\"]*\"|'[^']*'|[^>])*>"
               r".*</" + name + r"[^>]*>", re.S | re.IGNORECASE),
    re.compile(r"<" + name + r"\b(?:\"[^\"]*\"|'[^']*'|[^>])*>.*", re.S | re.IGNORECASE))
    for name in scan.NON_RENDERING_NAMES + ("frameset",)}


def old_blank(match: "re.Match[str]") -> str:
    return "\n" * match.group(0).count("\n")


def old_marks(text: str) -> str:
    for pattern in (r"<!--.*-->", r"<\?.*\?>",
                    r"<!\[CDATA\[.*\]\]>", r"%%.*%%",
                    r"\$\$.*\$\$", r"\$\$.*", r"\$[^$]*\$", r"<!.*?>",
                    r"</\s+[^>]*>",
                    r"<!--.*", r"<\?.*", r"<!\[CDATA\[.*",
                    r"%%.*", r"\$\$.*"):
        text = re.sub(pattern, old_blank, text, flags=re.S | re.IGNORECASE)
    return text


def old_brackets(text: str) -> str:
    text = re.sub(r"\[.*\]\s*:", old_blank, text, flags=re.S)
    return re.sub(r"!\[.*\]\([^)]*\)", old_blank, text, flags=re.S)


def old_footer_scan(text: str) -> str:
    text = OLD_CLOSED_HIDDEN.sub(old_blank, old_marks(text))
    text = OLD_OPEN_HIDDEN.sub(old_blank, text)
    for name in OLD_NAMED:
        text = old_named(text, name)
    return old_brackets(OLD_TAG_WIDE.sub(old_blank, text))


def old_named(text: str, name: str) -> str:
    for pattern in OLD_NAMED[name]:
        text = pattern.sub(old_blank, text)
    return text


def spans(pattern: "re.Pattern[str]"):
    return lambda text: [found.span() for found in pattern.finditer(text)]


# What is compared: the old answer, the new one, and the symbols that the short texts are made of.
SIGNS = ("<", ">", '"', "'", "a", " ")
CHECKS = {
    "wide tag": (spans(OLD_TAG_WIDE), lambda text: list(scan._wide_tags(text)), SIGNS),
    "strict tag": (spans(OLD_TAG_STRICT), lambda text: list(scan._strict_tags(text)), SIGNS),
    "element": (spans(OLD_NON_RENDERING), lambda text: list(scan._elements(text)),
                ("<title", "</title", "<", ">", '"', "'", " ")),
    "hidden tag": (lambda text: bool(OLD_HIDDEN_ELEMENT.match(text)), scan._hides,
                   ("<b", "hidden", ">", '"', "'", " ", "a")),
    "closed hidden element": (spans(OLD_CLOSED_HIDDEN), lambda text: list(scan._closed_hidden_elements(text)),
                              ("<b", "</b", " hidden", ">", '"', "'", "a")),
    "open hidden element": (spans(OLD_OPEN_HIDDEN), lambda text: list(scan._open_hidden_element(text)),
                            ("<b", "hidden", ">", '"', "'", " ", "a")),
    "named element": (lambda text: old_named(text, "title"), lambda text: scan._blank_named(text, "title"),
                      ("<title", "</title", "\n", ">", '"', "'", " ")),
    "comment": (old_marks, scan._blank_marks, ("<!--", "-->", "<!", "--", ">", "\n", "a")),
    "instruction": (old_marks, scan._blank_marks, ("<?", "?>", "<![cdata[", "]]>", "</ ", ">", "\n")),
    "mathematics": (old_marks, scan._blank_marks, ("%", "$", "%%", "$$", "\n", "a")),
    "brackets": (old_brackets, scan._blank_brackets, ("[", "]", ":", "!", "(", ")", "\n")),
}
# For the random texts. \u017f and \u0131 are letters that a pattern takes for s and i but a back reference
# does not; \u0130 is the one letter whose small form is longer; \u03a3 has two small forms.
SYMBOLS = (
    "<", ">", ">", "</", "<title", "</title", "<TITLE", "</Title>", "<script", "</SCRIPT", "<\u017fcript", "</\u017fcript",
    "<t\u0131tle", "</t\u0131tle>", "<T\u0130TLE", "</t\u0130tle", "<div", "</div", "</DIV>", "<b", "</b", "</body", "<br", "<img ",
    "<\u03a3x", "</\u03c3x", "</\u03c2x", "<b\u0130", "</bi", "<head", "</header>", "<video", "</video>", "<popover", "<frameset", "</frameset>",
    "hidden", " hidden ", "HIDDEN", "h\u0131dden", "display : none", "display:none", "visibility:\nhidden", "visibility: hiddenx", "popover",
    "a", "x1", "=", "/", " ", "  ", "\n", "\r\n", "\uac12", "\uc228\uae40 ", "<!--", "-->", "$", "[", "]:", "-----", "begin", "private key", "end",
    "<?", "?>", "<![CDATA[", "<![cdata[", "]]>", "%%", "%", "$$", "<!", "</ ", "![", "](", "] :", "]\n:", ")", "]", "[[", "]]",
)
QUOTES = ('"', "'", '"a"', "'b c'", '">"', "'>'")
NAMES = ("title", "script", "head", "video", "popover", "frameset")


def differences(texts, names=tuple(CHECKS)):
    """(text, check, old answer, new answer) where the two differ."""
    return [(text, name, old(text), new(text)) for text in texts for name in names
            for old, new in [CHECKS[name][:2]] if old(text) != new(text)]


def random_text(rng: random.Random, longest: int = 60, most_quotes: int = 12) -> str:
    pieces, quotes = [], 0
    share = rng.choice((0.05, 0.15, 0.3))
    some = rng.sample(SYMBOLS, rng.choice((6, 10, 20, len(SYMBOLS))))
    for _place in range(rng.randint(1, longest)):
        piece = rng.choice(QUOTES if rng.random() < share else some)
        quotes += sum(map(piece.count, "\"'"))
        if quotes > most_quotes:
            break
        pieces.append(piece)
    return "".join(pieces)


def random_differences(seed: int, count: int) -> list:
    rng = random.Random(seed)
    found = []
    for _round in range(count):
        text = random_text(rng)
        found += differences((text,), [name for name in CHECKS if name != "named element"])
        found += [(text, name, old_named(text, name), scan._blank_named(text, name))
                  for name in NAMES if old_named(text, name) != scan._blank_named(text, name)]
        if old_footer_scan(text) != scan._footer_scan(text):
            found.append((text, "footer scan", old_footer_scan(text), scan._footer_scan(text)))
        if OLD_NON_RENDERING.sub(old_blank, text) != scan.blank_elements(text):
            found.append((text, "blank_elements", OLD_NON_RENDERING.sub(old_blank, text), scan.blank_elements(text)))
    return found


class SameAnswerTests(unittest.TestCase):
    def test_every_short_text(self) -> None:
        for name, (_old, _new, symbols) in CHECKS.items():
            with self.subTest(pattern=name):
                texts = ("".join(text) for length in range(7) for text in product(symbols, repeat=length))
                self.assertEqual([], differences(texts, (name,))[:5])

    def test_random_longer_texts(self) -> None:
        self.assertEqual([], random_differences(20270101, 20000)[:5])

    def test_the_small_letters_are_those_of_a_back_reference(self) -> None:
        letters = [chr(code) for code in range(sys.maxunicode + 1)
                   if not 0xD800 <= code < 0xE000 and chr(code).lower() != chr(code)]
        same = re.compile(r"(.)\1", re.S | re.IGNORECASE)
        for letter in letters:
            small = scan._lowered(letter)
            self.assertEqual(1, len(small), hex(ord(letter)))
            self.assertIsNotNone(same.fullmatch(letter + small), hex(ord(letter)))
        self.assertEqual("a\u03c3 i\u03c3", scan._lowered("A\u03a3 \u0130\u03a3"))

    def test_an_ordinary_sentence_hides_nothing_and_a_key_below_it_stays_hidden(self) -> None:
        # The old patterns end on so few quotes as well.
        sentence = '5 < 7 \uc774\uace0 "\uac12 0" "\uac12 1" "\uac12 2" \ub97c \uc4f4\ub2e4.'
        block = ["-----BEGIN RSA PRIVATE" + " KEY-----", "Zm9v", "-----END RSA PRIVATE" + " KEY-----"]
        self.assertEqual({}, scan.masked_line_reasons(sentence))
        self.assertFalse(scan.contains_credential_block(sentence))
        self.assertEqual({1, 2, 3, 4}, set(scan.masked_line_reasons("\n".join([sentence, *block, "after"]))))
        self.assertTrue(scan.contains_credential_block("\n".join([sentence, *block])))


# Run as a program of its own, so that a scan without an end stops the program and not the test run.
MANY_QUOTES = r'''
import json, sys
sys.path.insert(0, sys.argv[1])
import vault_credential_scan as scan
import vault_mcp_server as server
import vault_retrieval as retrieval
words = " ".join(f'"\uac12 {number}"' for number in range(64))
texts = {
    "sentence": f"5 < 7 \uc774\uace0 {words} \ub97c \uc4f4\ub2e4.",
    "no end tag": f'<video src="a.mp4" controls>\n{words}',
    "no end tag, tag not closed": f"<title {words}",
    "hidden": f"<div hidden {words}",
    "hidden, no end tag": f"<div {words}> {words} <p {words}",
    "apostrophes": "x < y, " + "it's " * 64,
    "both": "a < b " + "\"it's\" 'a' " * 32,
    "many tags": '<"a" ' * 20000,
    "one tag": "<" + '"a" ' * 20000,
    "many titles": '<title "a">' * 9000,
    "many names": "".join(f"<x{number} hidden " for number in range(7000)),
    "many names with end tags": "".join(f"<x{number} hidden></x{number}" for number in range(4000)),
    "many links": "- [[\uac12]] \uac12\n" * 20000,
    "many pictures": "![\uac12](a.png) \uac12\n" * 20000,
    "many embedded pictures": "![[a.png]] \uac12\n" * 20000 + ")",
    "many comments without an end": "<!-- \uac12\n\uac12\n" * 20000,
    "many instructions without an end": "<? \uac12\n" * 20000,
    "many declarations without an end": "<!x \uac12\n" * 20000,
    "many end tags without an end": "</ x \uac12\n" * 20000,
}
answers = {}
for name, text in texts.items():
    answers[name] = [scan.masked_line_reasons(text), scan.contains_credential_block(text)]
    server._clean_text(text, markdown=True)
    retrieval._blank_non_rendering(text)
print(json.dumps(answers))
'''


class ManyQuotesTests(unittest.TestCase):
    def test_many_quotes_behind_a_sign_come_to_an_end(self) -> None:
        done = subprocess.run(
            [sys.executable, "-X", "utf8", "-c", MANY_QUOTES, str(SCRIPTS)], stdin=subprocess.DEVNULL,
            capture_output=True, text=True, encoding="utf-8", timeout=120)
        self.assertEqual(0, done.returncode, done.stderr)
        answers = json.loads(done.stdout)
        self.assertEqual(19, len(answers))
        self.assertEqual({name: [{}, False] for name in answers}, answers)


if __name__ == "__main__":
    unittest.main()
