#!/usr/bin/env python3
"""Fail-closed credential-block scanning shared by the MCP server and the
transparency log.

Opening a block is deliberately wide: a begin verb followed anywhere later
by a credential word starts masking, also with lookalike letters: between
dashes all letters can be some, elsewhere a few of each word are real ones.
Closing is the leak point, so it is deliberately narrow and structural
instead of pattern-enumerating. A footer line closes a block only when every
one of these holds:

1. The footer line is plain: boundary characters, whitespace and the end
   header words only, with no markup-significant character at all. A
   footer that needs markup to be written cannot close a block, so no
   hidden construct can be the thing that "contains" it.
2. Every line from the header through the line before the footer is
   plain in the same sense (base64 body characters, PEM header fields
   and boundary runs). If any hidden-syntax opener or closer appears
   inside the region, the region's parses disagree about what is
   hidden, and no footer inside it is trusted.
3. The text before the header leaves no hidden construct possibly open
   at the header: a small precedence lexer tracks comments, CDATA,
   processing instructions, Obsidian comments, math spans, code fences
   and spans, non-rendering or attribute-hidden elements, unclosed
   tags or attribute quotes, and unclosed link brackets. Anything left
   open, or a closer with no opener, makes the context ambiguous and
   the block then runs to the end of the text.
4. The footer also survives the older dual footer scans (original and
   sanitized text with hidden constructs blanked), kept as an
   independent second opinion. Those scans only ever add masking.

The union being masked is therefore: every line that is inside a
credential block under any parse the rules above still admit. Ambiguity
resolves toward masking, with a reason code per line, never toward
release. Over-masking a prose mention or a markup-decorated block is
the accepted cost; the scan is a second line of defence and does not
replace keeping real credentials out of notes.

The Markdown and HTML rules used here are restated in this project's
own words from observed renderer behaviour; no specification text or
examples are copied. Standard library only, no model or network calls.
"""
from __future__ import annotations

from bisect import bisect_left
import html as _html
from itertools import combinations, islice
import re
import unicodedata
from typing import Iterable, Iterator, NamedTuple

import secret_filter


IGNORABLES = dict.fromkeys(
    [0x180B, 0x180C, 0x180D, 0x180F, 0x17B4, 0x17B5, 0x2065]
    + list(range(0xFFF0, 0xFFF9)) + list(range(0xE0000, 0xE1000)))


def fold(text: str) -> str:
    """Entity-decode, normalize and case-fold text for header matching."""
    return secret_filter._normalized(
        _html.unescape(text)).translate(IGNORABLES).casefold()


_CREDENTIAL_WORDS = (
    "private", "secret", "credential", "token", "password", "passwd",
    "passphrase", "mnemonic", "bearer", "key",
    "개인키", "비밀키", "인증키", "토큰", "비밀번호", "패스워드", "시크릿",
    "비밀번호", "액세스키", "api키",
)


def _wildcard(word: str, real: int) -> "re.Pattern[str]":
    """Pattern matching a word with letters replaced by lookalikes.

    Non-ASCII letters squash to "?", so one pattern covers every
    script's confusables without enumerating them. A sentence in another
    script squashes to nothing else, so ``real`` letters have to be there.
    """
    places = range(len(word))
    short = ["".join("[^?]" if place in kept else r"\?" for place in places)
             for count in range(real) for kept in combinations(places, count)]
    return re.compile((f"(?!{'|'.join(short)})" if short else "") + "".join(f"[{char}?]" for char in word))


_CREDENTIAL_PATTERNS = tuple(
    _wildcard(word, 2 if word.isascii() else 1) for word in _CREDENTIAL_WORDS)
_VERB_PATTERNS = {"begin": _wildcard("begin", 3), "end": _wildcard("end", 0)}
# Between dashes, as in the header line of a key file, no letter has to be real.
_DASHES = "-\u2010-\u2015\u2212"    # typographic replacement writes these
_FRAMED = re.compile(f"[{_DASHES}]{{2}}([^{_DASHES}\n]{{8,80}})[{_DASHES}]{{2}}")
_FRAMED_VERB = _wildcard("begin", 0)
_FRAMED_WORDS = (*(_wildcard(word, 0) for word in _CREDENTIAL_WORDS),
                 re.compile("[\u3040-\u9fff]"))      # BEGIN, then the words in Chinese or Japanese
_QUALIFIERS = ("", "rsa", "ec", "dsa", "openssh", "pgp", "ssh", "encrypted")

NON_RENDERING_NAMES = (
    "script", "style", "template", "noscript", "title", "dialog",
    "datalist", "head", "svg", "math", "iframe", "object", "select",
    "textarea", "option", "canvas", "video", "audio", "progress",
    "meter", "noembed", "noframes", "rp", "map", "picture", "popover")

# --- tags and elements -----------------------------------------------------
#
# A tag goes from "<" to a ">". A quoted piece in it is passed over as a whole,
# and when the rest of the tag is not found that way, its quote is one character
# like the others: <(?:"[^"]*"|'[^']*'|[^>])*> as a pattern. Such a pattern tries
# 2^k ways for k quotes when the rest is missing. The functions here give the
# matches of these patterns in a time that grows with the text. They rest on
# this: what has to follow the tag is found behind every ">" up to a last one,
# and from each place before that one some way leads to such a ">", if only
# character by character. So "is the rest found from here" is a comparison with
# the place of that last ">".

_TAG_SIGN = re.compile("[>\"']")
_ELEMENT_HEAD = re.compile(rf"<({'|'.join(NON_RENDERING_NAMES)})\b", re.IGNORECASE)
_HIDING = r"\bhidden\b|display\s*:\s*none|visibility\s*:\s*hidden|\bpopover\b"
_HIDING_WORDS = re.compile(_HIDING, re.IGNORECASE)
# Every place where such words start, also one inside another.
_SIGN_OR_HIDING = re.compile(rf"[>\"']|(?=({_HIDING}))", re.IGNORECASE)
_ANY_HEAD = re.compile(r"<(\w+)\b")
_FOOTER_HEAD = re.compile(
    r"<(?!(?:area|base|br|col|embed|hr|img|input|link|meta|source|track|wbr)\b)(\w+)\b",
    re.IGNORECASE)
_CLOSER_WORD = re.compile(r"</(\w+)")


def _lowered(text: str) -> str:
    """The text in small letters, each in its place, as a back reference compares it."""
    return text.replace("\u0130", "i").replace("\u03a3", "\u03c3").lower()


def _cut(text: str, spans: Iterable[tuple[int, int]], *, line_ends: bool) -> str:
    """The text without the spans, or with nothing but the line ends left of them."""
    kept, place = [], 0
    for start, end in spans:
        kept += text[place:start], "\n" * text.count("\n", start, end) if line_ends else ""
        place = end
    return "".join(kept) + text[place:] if kept else text


def _tag_close(text: str, place: int, last: int) -> int:
    """The ">" that ends the tag read from ``place`` on; ``last``, not before it, is the last one that can."""
    while True:
        sign = _TAG_SIGN.search(text, place)
        if sign[0] == ">":
            return sign.start()
        quote = text.find(sign[0], sign.end(), last)
        place = sign.end() if quote < 0 else quote + 1


def _wide_tags(text: str) -> Iterator[tuple[int, int]]:
    """Every tag, also one with a stray quote in it."""
    last = text.rfind(">")
    start = text.find("<", 0, max(last, 0))
    while start >= 0:
        end = _tag_close(text, start + 1, last) + 1
        yield start, end
        start = text.find("<", end, last)


def _strict_tags(text: str) -> Iterator[tuple[int, int]]:
    """Every tag in which each quote has its partner."""
    start = text.find("<")
    if start < 0 or ">" not in text:
        return
    signs = list(_TAG_SIGN.finditer(text, start))
    ends: list[int | None] = [None] * (len(signs) + 1)    # of the tag that goes on at this sign
    following: dict[str, int] = {}
    for index in range(len(signs) - 1, -1, -1):
        sign = signs[index]
        if sign[0] == ">":
            ends[index] = sign.end()
        else:
            ends[index] = ends[following.get(sign[0], len(signs) - 1) + 1]
            following[sign[0]] = index
    index = 0
    while start >= 0:
        while index < len(signs) and signs[index].start() < start:
            index += 1
        end = ends[index]
        if end is not None:
            yield start, end
        start = text.find("<", end or start + 1)


def _elements(text: str) -> Iterator[tuple[int, int]]:
    """Every element that is not rendered, from its tag to the nearest end tag."""
    if "</" not in text or not _ELEMENT_HEAD.search(text):
        return
    lowered, last = _lowered(text), text.rfind(">")
    last_signs: dict[str, int] = {}     # name -> the last ">" that has an end tag behind it
    place = 0
    for head in _ELEMENT_HEAD.finditer(text):
        if head.start() < place:
            continue
        closer = "</" + lowered[head.start(1):head.end(1)]
        if closer not in last_signs:
            last_signs[closer] = text.rfind(">", 0, max(lowered.rfind(closer, 0, max(last, 0)), 0))
        if head.end() > last_signs[closer]:
            continue
        behind = _tag_close(text, head.end(), last_signs[closer]) + 1
        place = text.find(">", lowered.find(closer, behind)) + 1
        yield head.start(), place


def blank_elements(text: str) -> str:
    """The text with nothing but the line ends left of the elements that are not rendered."""
    return _cut(text, _elements(text), line_ends=True)


class _Hiding:
    """For each place of a text, where words that hide an element first end in the tag read from there on."""

    def __init__(self, text: str) -> None:
        never = len(text) + 1
        signs = list(_SIGN_OR_HIDING.finditer(text))
        self.places = [sign.start() for sign in signs]
        self.ends = [never] * (len(signs) + 1)
        following: dict[str, int] = {}
        for index in range(len(signs) - 1, -1, -1):
            sign = signs[index]
            if sign[0] == ">":
                continue
            other = sign.end(1)
            if sign[0]:
                other = self.ends[following.get(sign[0], len(signs) - 1) + 1]
                following[sign[0]] = index
            self.ends[index] = min(other, self.ends[index + 1])

    def end_from(self, place: int) -> int:
        return self.ends[bisect_left(self.places, place)]


def _hides(tag: str) -> bool:
    """Whether the tag at the start of this text hides its element."""
    head = _ANY_HEAD.match(tag)
    return (head is not None and _HIDING_WORDS.search(tag, head.end()) is not None
            and _Hiding(tag).end_from(head.end()) <= tag.rfind(">"))


def _closed_hidden_elements(text: str) -> Iterator[tuple[int, int]]:
    """Every element that its tag hides, from there to the last end tag of its name."""
    lowered, last = _lowered(text), text.rfind(">")
    closers = sorted((lowered[found.start(1):found.end(1)], found.start())
                     for found in _CLOSER_WORD.finditer(text) if found.start() < last)
    if not closers or not _HIDING_WORDS.search(text):
        return
    hiding = _Hiding(text)
    signs = [place for place in hiding.places if text[place] == ">"]
    spans: dict[str, tuple[int, int]] = {}      # name -> the last ">" before its last end tag, the end of that
    place = 0
    for head in _FOOTER_HEAD.finditer(text):
        if head.start() < place:
            continue
        name = lowered[head.start(1):head.end(1)]
        if name not in spans:
            # An end tag can go on behind the name: </b> and </body> both end <b>.
            found = closers[bisect_left(closers, (name,)):bisect_left(closers, (name + "\U0010ffff",))]
            closer = max((start for _word, start in found), default=-1)
            before = bisect_left(signs, closer)
            spans[name] = (signs[before - 1], signs[before] + 1) if found and before else (-1, -1)
        if hiding.end_from(head.end()) <= spans[name][0]:
            place = spans[name][1]
            yield head.start(), place


def _open_hidden_element(text: str) -> Iterator[tuple[int, int]]:
    """From the first tag that hides its element to the end of the text."""
    if not _HIDING_WORDS.search(text):
        return
    hiding, last = _Hiding(text), text.rfind(">")
    for head in _FOOTER_HEAD.finditer(text):
        if hiding.end_from(head.end()) <= last:
            yield head.start(), len(text)
            return


def _blank_named(text: str, name: str) -> str:
    """The text with the line ends left from the first tag of this name to its last end tag, and of what is
    behind the next one."""
    head = re.search(rf"<{name}\b", text, re.IGNORECASE)
    if head is None:
        return text
    last = text.rfind(">")
    closers = [found.start() for found in re.finditer(f"</{name}", text, re.IGNORECASE) if found.start() < last]
    if closers and head.end() <= text.rfind(">", 0, closers[-1]):
        text = _cut(text, [(head.start(), text.find(">", closers[-1]) + 1)], line_ends=True)
        head = re.search(rf"<{name}\b", text, re.IGNORECASE)
    if head and head.end() <= text.rfind(">"):
        text = _cut(text, [(head.start(), len(text))], line_ends=True)
    return text


_LATIN = re.compile("[A-Za-z]")


def _squash(text: str, wide: bool, framed: bool = False) -> str:
    """The letters and digits of the text, "?" for each possible lookalike.

    An ASCII sign can stand for a letter only inside a word (beg|n) or in a
    framed line; in a table, a formula or a code fence it is a sign. Hangul
    is no lookalike, nor are kana and ideographs, except beside a Latin letter.
    """
    return "".join(
        char if char.isascii() and char.isalnum()
        or "\uac00" <= char <= "\ud7a3"
        or "\u3040" <= char <= "\u9fff"
        and not _LATIN.search(text[max(place - 1, 0):place + 2])
        else "?" if char.isalpha() or wide
        and unicodedata.category(char)[0] in "LMNS"
        and (framed or not char.isascii() or text[place - 1:place].isalnum()
             and text[place + 1:place + 2].isalnum()) else ""
        for place, char in enumerate(text))


def key_block_header(folded: str, verb: str,
                     keep_contents: bool = False) -> bool:
    """A credential block header in folded text, however it is written.

    Separators, boundary runs, padding, decoy words, inline tags,
    non-rendering elements and lookalike letters, marks, numbers or
    letter-shaped symbols from any script are not trusted: tags and
    non-rendering contents are stripped, the line is squashed to
    letters and digits (other characters become wildcards in a
    second pass), and the verb followed anywhere later by a
    credential word opens a block, when three letters of the verb and
    two of the word are real (one of a Korean word) or both stand
    between dashes.
    Closing is narrower, because a
    wide close would leak: the end verb must start the squashed line
    with a credential word immediately after it. Prose that mentions
    both is masked too; over-masking is the fail-closed side.
    """
    if keep_contents:
        variants = (folded,)
    else:
        shown = _cut(folded, _elements(folded), line_ends=False)
        # Both historical tag shapes are stripped: one tolerates a stray quote
        # inside a tag, the other does not. Stripping more only opens blocks
        # wider, which is the fail-closed side for opening.
        variants = (
            _cut(shown, _wide_tags(shown), line_ends=False),
            _cut(shown, _strict_tags(shown), line_ends=False),
        )
    for text in variants:
        for wide in (False, True):
            squashed = _squash(text, wide)
            if verb == "end":
                prefix = re.split(r"e[^a-z0-9]*n[^a-z0-9]*d", text,
                                  maxsplit=1)[0]
                if "[" in prefix:
                    continue
                match = _VERB_PATTERNS[verb].match(squashed)
                if match is not None:
                    rest = squashed[match.end():]
                    for qualifier in _QUALIFIERS:
                        if rest.startswith(qualifier) and any(
                                pattern.match(rest, len(qualifier))
                                for pattern in _CREDENTIAL_PATTERNS):
                            return True
                continue
            match = _VERB_PATTERNS[verb].search(squashed)
            if match is not None and any(
                    pattern.search(squashed, match.end())
                    for pattern in _CREDENTIAL_PATTERNS):
                return True
            for words in _FRAMED.findall(text) if wide else ():
                squashed_words = _squash(words, True, framed=True)
                match = _FRAMED_VERB.search(squashed_words)
                if match is not None and any(
                        pattern.search(squashed_words, match.end())
                        for pattern in _FRAMED_WORDS):
                    return True
            # An unclosed non-rendering element merges its junk into the
            # verb; a verb fragment plus a credential word still counts.
            if any(fragment in squashed
                   for fragment in ("begi", "egin", "beg", "gin")) and any(
                    pattern.search(squashed)
                    for pattern in _CREDENTIAL_PATTERNS):
                return True
    return False


def contains_credential_block(text: str) -> bool:
    """A credential block header anywhere in text, at any nesting."""
    folded = fold(text)
    # The text as it stands first: it answers for most notes, and to take the tags out can take long.
    return (key_block_header(folded, "begin", keep_contents=True)
            or key_block_header(folded, "begin"))


# --- plainness -------------------------------------------------------------
#
# A plain line carries no character that any Markdown or HTML parse
# could treat as syntax. Base64 bodies, PEM header fields and boundary
# runs stay plain; one markup character anywhere in the region makes
# the whole region ambiguous.

_MARKUP_CHARS = frozenset("<>()[]!$%`&;{}|\\^~#*_\"'")
_PLAIN_FOOTER_CHARS = frozenset("-=_ \t\r")


def _is_plain_region_line(line: str) -> bool:
    return not any(char in _MARKUP_CHARS for char in line)


def _is_plain_footer(line: str) -> bool:
    """A footer line that is only boundary runs and the end header.

    The squashed letters must be exactly the end verb, an optional
    qualifier and one credential word, with nothing before or after,
    and the raw line may hold no markup-significant character.
    """
    if any(char in _MARKUP_CHARS for char in line):
        return False
    folded = fold(line)
    for char in folded:
        if char.isascii() and char.isalnum():
            continue
        if "\uac00" <= char <= "\ud7a3":
            continue
        if char in _PLAIN_FOOTER_CHARS:
            continue
        return False
    squashed = _squash(folded, False)
    match = _VERB_PATTERNS["end"].match(squashed)
    if match is None:
        return False
    rest = squashed[match.end():]
    for qualifier in _QUALIFIERS:
        if rest.startswith(qualifier) and _credential_tail(
                rest[len(qualifier):]):
            return True
    return False


def _credential_tail(tail: str) -> bool:
    """One or two credential words exactly covering the tail."""
    if tail.endswith("block"):
        tail = tail[:-len("block")]
    if not tail:
        return False
    for pattern in _CREDENTIAL_PATTERNS:
        head = pattern.match(tail)
        if head is None:
            continue
        if head.end() == len(tail):
            return True
        if any(other.fullmatch(tail[head.end():])
               for other in _CREDENTIAL_PATTERNS):
            return True
    return False


def _canonical_tail(rest: str) -> str | None:
    """Qualifier plus credential words exactly covering rest, or None."""
    for qualifier in _QUALIFIERS:
        if rest.startswith(qualifier) and _credential_tail(
                rest[len(qualifier):]):
            return rest
    return None


def _header_tail(line: str) -> str | None:
    """Canonical tail of a plain begin header line, or None.

    Only a line whose squashed form is exactly the begin verb plus a
    qualifier and credential words has a tail; anything else (prose,
    decoration, decoys) returns None and its block never closes.
    """
    if any(char in _MARKUP_CHARS for char in line):
        return None
    squashed = _squash(fold(line), False)
    match = _VERB_PATTERNS["begin"].match(squashed)
    if match is None:
        return None
    return _canonical_tail(squashed[match.end():])


def _footer_tail(line: str) -> str | None:
    """Canonical tail of a plain end footer line, or None."""
    if not _is_plain_footer(line):
        return None
    squashed = _squash(fold(line), False)
    match = _VERB_PATTERNS["end"].match(squashed)
    if match is None:
        return None
    return _canonical_tail(squashed[match.end():])


# --- prefix ambiguity lexer ------------------------------------------------
#
# A small precedence lexer over the text before a header. It answers one
# question: could a hidden construct still be open where the header
# starts? Inside a construct only its own closer is recognised, which
# is how renderers nest these shapes. A closer with no opener, an
# unclosed tag or quote, or an unclosed link bracket all count as
# ambiguous, because some other parse consumed the matching opener.

_PREFIX_HIDDEN_ELEMENTS = frozenset(NON_RENDERING_NAMES) | {
    "details", "frameset"}
_OPEN_TAG = re.compile(r"<([a-zA-Z][\w-]*)\b")
_CLOSE_TAG = re.compile(r"</\s*([a-zA-Z][\w-]*)\s*>")
_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_LABEL_TITLE = re.compile(
    r"^ {0,3}\[[^\]]*\]:\s*\S+\s+([\"'(])")
_STYLE_HIDES = re.compile(
    r"<style\b[^>]*>.*?(?:display\s*:\s*none|visibility\s*:\s*hidden)",
    re.S | re.IGNORECASE)


def _details_open(tag: str) -> bool:
    """A details element with a real open attribute, not a lookalike.

    Quoted attribute values are blanked first, so data-open or a title
    mentioning open does not count.
    """
    bare = re.sub(r"\"[^\"]*\"|'[^']*'", '""', tag)
    return bool(re.search(r"(?<![\w-])open(?![\w-])", bare,
                          re.IGNORECASE))


def _line_contexts(text: str, lines: list[str]) -> list[bool]:
    """Per line: could a hidden construct be open at that line's start?

    One precedence-lexer pass over the whole text, recording the state
    at every line start, so a note with many blocks stays linear.
    Inside a construct only its own closer is recognised. A closer
    with no opener, an unclosed tag or quote, an unclosed link bracket
    or title, frontmatter, a pending label or footnote definition, or
    a hiding style rule combined with class use all count as
    ambiguous, because some other parse consumed the matching opener.
    """
    offsets = []
    position = 0
    for line in lines:
        offsets.append(position)
        position += len(line) + 1
    contexts: dict[int, bool] = {}
    stack: list[str] = []
    bracket_depth = 0
    paren_dest = False
    poisoned = False        # a closer appeared with no opener
    index = 0
    length = len(text)
    line_start = True
    next_line = 0

    def record(upto: int) -> None:
        nonlocal next_line
        while next_line < len(offsets) and offsets[next_line] <= upto:
            contexts[next_line] = bool(
                poisoned or stack or bracket_depth > 0 or paren_dest)
            next_line += 1

    while index < length:
        record(index)
        char = text[index]
        if stack and stack[-1].startswith("fence:"):
            fence_char, fence_len = stack[-1][6], int(stack[-1][7:])
            end = text.find("\n", index)
            line = text[index:] if end == -1 else text[index:end]
            match = _FENCE.match(line)
            if match and match.group(1)[0] == fence_char \
                    and len(match.group(1)) >= fence_len \
                    and not line[match.end():].strip():
                stack.pop()
            index = length if end == -1 else end + 1
            line_start = True
            continue
        if stack and stack[-1].startswith("code_span:"):
            if char == "`":
                run = len(text[index:]) - len(text[index:].lstrip("`"))
                if run == int(stack[-1].split(":", 1)[1]):
                    stack.pop()
                index += run
            else:
                index += 1
            line_start = char == "\n"
            continue
        if stack and stack[-1].startswith("title:"):
            closer = {"\"": "\"", "'": "'", "(": ")"}[stack[-1][6]]
            if char == closer:
                stack.pop()
            index += 1
            line_start = char == "\n"
            continue
        if stack and stack[-1] in ("comment", "cdata", "pi", "obsidian",
                                   "display_math", "inline_math",
                                   "latex_display", "latex_inline"):
            closer = {
                "comment": "-->", "cdata": "]]>", "pi": "?>",
                "obsidian": "%%", "display_math": "$$",
                "inline_math": "$", "latex_display": "\\]",
                "latex_inline": "\\)",
            }[stack[-1]]
            if text.startswith(closer, index):
                stack.pop()
                index += len(closer)
                line_start = False
                continue
            line_start = char == "\n"
            index += 1
            continue
        if stack and stack[-1].startswith("element:"):
            name = stack[-1].split(":", 1)[1]
            match = _CLOSE_TAG.match(text, index)
            if match and match.group(1).casefold() == name:
                stack.pop()
                index = match.end()
                line_start = False
                continue
            nested = _OPEN_TAG.match(text, index)
            if nested and nested.group(1).casefold() == name:
                end = _tag_end(text, index)
                if end is None:
                    poisoned = True
                    break
                if not text[index:end].rstrip().endswith("/>"):
                    stack.append(stack[-1])
                index = end
                line_start = False
                continue
            line_start = char == "\n"
            index += 1
            continue
        # Normal state.
        if line_start:
            end = text.find("\n", index)
            line = text[index:] if end == -1 else text[index:end]
            match = _FENCE.match(line)
            if match and not (match.group(1)[0] == "`"
                              and "`" in line[match.end():]):
                stack.append(
                    f"fence:{match.group(1)[0]}{len(match.group(1))}")
                index = length if end == -1 else end + 1
                line_start = True
                continue
            title = _LABEL_TITLE.match(line)
            if title:
                stack.append("title:" + title.group(1))
                index += title.end()
                line_start = False
                continue
        if char == "\\" and index + 1 < length:
            following = text[index + 1]
            if following == "[":
                stack.append("latex_display")
                index += 2
            elif following == "(":
                stack.append("latex_inline")
                index += 2
            else:
                index += 2
            line_start = False
            continue
        if text.startswith("<!--", index):
            stack.append("comment")
            index += 4
        elif text.startswith("<![CDATA[", index):
            stack.append("cdata")
            index += 9
        elif text.startswith("<?", index):
            stack.append("pi")
            index += 2
        elif text.startswith("%%", index):
            stack.append("obsidian")
            index += 2
        elif text.startswith("$$", index):
            stack.append("display_math")
            index += 2
        elif char == "$":
            stack.append("inline_math")
            index += 1
        elif char == "`":
            run = len(text[index:]) - len(text[index:].lstrip("`"))
            stack.append(f"code_span:{run}")
            index += run
        elif char == "[":
            bracket_depth += 1
            index += 1
        elif char == "]":
            if bracket_depth:
                bracket_depth -= 1
            if text.startswith("](", index):
                paren_dest = True
                index += 2
            else:
                index += 1
        elif paren_dest and char in "\"'(":
            stack.append("title:" + char)
            index += 1
        elif char == ")" and paren_dest:
            paren_dest = False
            index += 1
        elif char == "<":
            close = _CLOSE_TAG.match(text, index)
            if close:
                if close.group(1).casefold() in _PREFIX_HIDDEN_ELEMENTS:
                    poisoned = True
                index = close.end()
                line_start = False
                continue
            end = _tag_end(text, index)
            if end is None:
                poisoned = True
                break
            tag = text[index:end]
            hidden = _hides(tag)
            opened = _OPEN_TAG.match(tag)
            name = opened.group(1).casefold() if opened else ""
            void = name in ("area", "base", "br", "col", "embed", "hr",
                            "img", "input", "link", "meta", "source",
                            "track", "wbr")
            opened_details = name == "details" and _details_open(tag)
            if (name in _PREFIX_HIDDEN_ELEMENTS or hidden) \
                    and not void and not opened_details \
                    and not tag.rstrip().endswith("/>"):
                stack.append("element:" + (name or "div"))
            index = end
        elif text.startswith(("-->", "]]>", "?>"), index):
            poisoned = True
            index += 3
        else:
            index += 1
        line_start = char == "\n"
    record(length)
    result = [contexts.get(i, True) for i in range(len(lines))]
    # Frontmatter: headers before its closing line are inside it.
    if lines and lines[0].rstrip("\r") == "---":
        for i in range(1, len(lines)):
            if lines[i].rstrip("\r") in ("---", "..."):
                for j in range(1, i + 1):
                    result[j] = True
                break
        else:
            result = [True] * len(lines)
    # Pending label/footnote definitions swallow the next line, and a
    # hiding style rule plus class use can hide any later region.
    style_hides = bool(_STYLE_HIDES.search(text))
    class_seen = False
    previous_nonempty = ""
    for i, line in enumerate(lines):
        if style_hides and class_seen:
            result[i] = True
        if re.fullmatch(r" {0,3}\[[^\]]*\]:\s*", previous_nonempty) \
                or re.match(r" {0,3}\[\^[^\]]+\]:", previous_nonempty):
            result[i] = True
        if "class=" in line or "class =" in line:
            class_seen = True
        if line.strip():
            previous_nonempty = line
    return result


def _tag_end(text: str, start: int) -> int | None:
    """Index just past a tag's closing bracket, honouring quotes."""
    quote = ""
    index = start + 1
    while index < len(text):
        char = text[index]
        if quote:
            if char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
        elif char == ">":
            return index + 1
        elif char == "<":
            return None
        index += 1
    return None


# --- dual footer scan (second opinion) -------------------------------------
#
# The pre-existing footer scan, kept as an independent requirement: a
# footer must also survive blanking of hidden constructs in both the
# original and the sanitized text. It only ever adds masking.

_LABEL_END = re.compile(r"\]\s*:")


def _blank(match: "re.Match[str]") -> str:
    return "\n" * match.group(0).count("\n")


def _blanked(scan: str, start: int, end: int) -> str:
    """The text with only the line ends left from start to end."""
    return scan[:start] + "\n" * scan.count("\n", start, end) + scan[end:]


def _blank_widest(scan: str, opener: str, closer: str) -> str:
    """The text without what stands from the first opener to the last closer behind it.

    The pattern ``opener.*closer`` gives the same, but follows each opener without a
    closer to the end of the text, which can take a minute in a note of 500 KB.
    """
    first = re.search(re.escape(opener), scan, re.IGNORECASE)
    last = scan.rfind(closer, first.end()) if first else -1
    return scan if last < 0 else _blanked(scan, first.start(), last + len(closer))


def _blank_brackets(scan: str) -> str:
    """The same for a label, "[" to "]:", and then for a picture, "![" to "](...)"."""
    first = scan.find("[")
    if first >= 0:
        ends = [found.end() for found in _LABEL_END.finditer(scan, first + 1)]
        scan = _blanked(scan, first, ends[-1]) if ends else scan
    first = scan.find("![")
    last = scan.rfind("](", first + 2, max(scan.rfind(")"), 0)) if first >= 0 else -1
    return scan if last < 0 else _blanked(scan, first, scan.find(")", last) + 1)


def _blank_marks(scan: str) -> str:
    """The text without comments, processing instructions, CDATA, mathematics and other declarations."""
    for opener, closer in (("<!--", "-->"), ("<?", "?>"), ("<![CDATA[", "]]>"), ("%%", "%%"), ("$$", "$$")):
        scan = _blank_widest(scan, opener, closer)
    for pattern in (r"\$\$.*", r"\$[^$]*\$"):
        scan = re.sub(pattern, _blank, scan, flags=re.S)
    for pattern in (r"<!.*?>", r"</\s+[^>]*>"):
        end = scan.rfind(">") + 1    # neither of the two has an end behind it
        scan = re.sub(pattern, _blank, scan[:end], flags=re.S) + scan[end:]
    for pattern in (r"<!--.*", r"<\?.*", r"<!\[CDATA\[.*", r"%%.*", r"\$\$.*"):
        scan = re.sub(pattern, _blank, scan, flags=re.S | re.IGNORECASE)
    return scan


def _footer_scan(scan: str) -> str:
    scan = _blank_marks(scan)
    if "<" in scan:
        scan = _cut(scan, _closed_hidden_elements(scan), line_ends=True)
        scan = _cut(scan, _open_hidden_element(scan), line_ends=True)
        for name in NON_RENDERING_NAMES + ("frameset",):
            scan = _blank_named(scan, name)
        scan = _cut(scan, _wide_tags(scan), line_ends=True)
    return _blank_brackets(scan)


def masked_line_reasons(text: str,
                        cleaned: str | None = None) -> dict[int, str]:
    """Line index -> reason code for every credential-masked line.

    ``text`` is the original; ``cleaned`` is the sanitized form with the
    same line count when available, used only for the second-opinion
    footer scan. Reason codes: ``credential_header``,
    ``credential_body``, ``credential_footer`` and, for lines masked
    because the block could not be closed trustworthily,
    ``credential_unclosed``.

    Closing requires all of: a plain footer whose canonical tail
    exactly matches the innermost open header's tail (nested plain
    headers push, matching footers pop, a mismatched footer closes
    nothing), a plain region, an unambiguous prefix context, and
    survival of the dual footer scans.
    """
    lines = text.split("\n")
    end_lines = _footer_scan(text).split("\n")
    cleaned_lines = _footer_scan(
        cleaned if cleaned is not None else text).split("\n")
    if len(end_lines) != len(lines):
        end_lines = [""] * len(lines)
    if len(cleaned_lines) != len(lines):
        cleaned_lines = [""] * len(lines)
    contexts = _line_contexts(text, lines)
    masked: dict[int, str] = {}
    tails: list[str | None] = []    # open blocks, innermost last
    block_body: list[int] = []
    region_pure = True
    context_ambiguous = False
    for index, line in enumerate(lines):
        if tails:
            footer_tail = _footer_tail(line)
            survives = (
                key_block_header(fold(end_lines[index]), "end")
                and key_block_header(fold(cleaned_lines[index]), "end"))
            if footer_tail is not None and tails[-1] is not None \
                    and footer_tail == tails[-1] and region_pure \
                    and not context_ambiguous and survives:
                tails.pop()
                masked[index] = ("credential_footer" if not tails
                                 else "credential_body")
                if tails:
                    block_body.append(index)
                continue
            masked[index] = "credential_body"
            block_body.append(index)
            nested = _header_tail(line)
            if nested is not None:
                tails.append(nested)
            if not _is_plain_region_line(line):
                region_pure = False
            continue
        folded = fold(line)
        split_header = False
        if index + 1 < len(lines):
            head = _squash(folded, False)
            following = [_squash(fold(lines[index + 1]), False)]
            if index + 2 < len(lines):
                following.append(_squash(fold(lines[index + 2]), False))
            split_header = bool(
                _VERB_PATTERNS["begin"].search(head)
                and any(pattern.search(tail[:128])
                        for tail in following
                        for pattern in _CREDENTIAL_PATTERNS))
        if key_block_header(folded, "begin") or \
                key_block_header(folded, "begin", keep_contents=True) or \
                split_header:
            masked[index] = "credential_header"
            tails = [_header_tail(line)]
            if tails[0] is None and split_header \
                    and index + 1 < len(lines):
                tails = [_header_tail(line + " " + lines[index + 1])]
            block_body = []
            region_pure = _is_plain_region_line(line)
            context_ambiguous = contexts[index]
            # An end header on the same line does not cancel the block:
            # body lines may still follow.
            continue
    if tails:
        # The block never closed trustworthily; say so on its body.
        for index in block_body:
            masked[index] = "credential_unclosed"
    return masked


# --- masking that keeps the other lines ------------------------------------
#
# masked_line_reasons() never releases a doubtful line, so one quoted header
# hides the rest of a note. A session start has to keep that rest, so the two
# functions below follow the lines instead. private_key_blocks() asks two
# rules. Below a header that starts its line, as in a key file, all goes to the
# end line, and without one to the end of the note. Behind a quote, in a list, in
# code or in a sentence most headers are only mentioned, and only what looks like
# key text goes.
# values_below_labels() finds a value below or beside its label, and the keys of
# some more services. The shared filter decides which header and which label
# count; _MORE_LABELS and _SERVICE_KEYS hold only what it does not know.

_DASH_PAIR = re.compile(f"[{_DASHES}\ufe58\ufe63\uff0d]{{2}}")
_BOUNDARY = re.compile(
    f"[{_DASHES}]{{2,5}}[ \t]{{0,3}}(begin|end)[ \t]{{1,3}}"
    f"([^{_DASHES}\n]{{1,60}}?)[ \t]{{0,3}}[{_DASHES}]{{2,5}}", re.IGNORECASE)
_INLINE_TAG = re.compile(r"</?[A-Za-z](?:(?!--)[^<>\n]){0,200}>")
_LINE_MARKS = re.compile(
    r"(?:[\s>|*+#\"'`~_\\-]|[^\w\s\x00-\x7f]"
    r"|(?:\(?(?:\d{1,6}|[ivxIVX]{1,7}|[A-Za-z\uac00-\ud7a3])[.):]|//|[:;])(?=\s)"
    r"|\[[^\]\w]?\]|\[[xX]\]|\[![^\]\n]{1,40}\][+-]?|\[\^[^\]\n]{1,40}\]:)+")
_NUMBERS = re.compile(r"\d+")
_KEY_FIELD = re.compile(r"(?:proc-type|dek-info)\s*:", re.IGNORECASE)
_ARMOR_FIELD = re.compile(
    r"(?:version|comment|hash|charset|messageid)\s*:", re.IGNORECASE)
_LEFT_OUT = re.compile(
    r"[(\[<{]*(?:(?:이하|중간)?생략|중략|snip|truncated|omitted|[.\u22ef]+)[)\]>}]*",
    re.IGNORECASE)
_KEY_TOKEN = re.compile(r"[A-Za-z0-9+/]+={0,3}|(?:[0-9A-Fa-f]{2}:){7,}(?:[0-9A-Fa-f]{2})?")
# A run as long as a line of a key file; behind a "." it is part of an address.
_KEY_RUN = re.compile(r"(?<![A-Za-z0-9+/.])[A-Za-z0-9+/]{40,}")
_PLAIN_WORD = re.compile(r"[a-z]*(?:[A-Z][a-z]+)*|[A-Z]+")
_KEY_GAP = 5    # lines of text that can stand between two parts of a key


def _plain(line: str) -> str:
    """The line as fold() reads it, but with its letter case."""
    return secret_filter._normalized(_html.unescape(line)).translate(IGNORABLES)


def _shown(line: str) -> str:
    """The same line without its tags."""
    return _INLINE_TAG.sub("", _plain(line))


def _unmarked(text: str) -> str:
    """The text without the marks in front of it."""
    marks = _LINE_MARKS.match(text)
    return text[marks.end():] if marks else text


def _bare(text: str) -> str:
    """The text without the marks in front of it and behind it."""
    text = _unmarked(text)
    while True:
        text = text.rstrip(" \t\r\n\"'`|,;*~+\\\u2018\u2019\u201c\u201d")
        if text[-2:] not in ("\\n", "\\r"):
            return text
        text = text[:-2]


def _names_private_key(words: str) -> bool:
    words = " ".join(re.sub(r"[\W\d_]+", " ", words).split())
    words = words.removesuffix(" block")
    return (secret_filter._matches_sensitive(f"-----BEGIN {words}-----")
            or _canonical_tail(_squash(words, False)) is not None)


class _Mark(NamedTuple):
    """A private-key boundary and what stands around it on its line."""

    verb: str
    frame: str | None    # "" behind line marks or key text, ":" behind a label
    #                      or in a later table cell, None in prose
    before: str          # the text around it, which the other lines of the
    after: str           # block can have as well: "0" for a number, no spaces
    told: bool           # set as code or followed by words: an explanation


def _key_marks(line: str) -> list[_Mark]:
    """Every private-key boundary of the line."""
    if not _DASH_PAIR.search(line) and "&" not in line:
        return []
    marks = []
    text = _shown(line)
    start = 0
    for found in _BOUNDARY.finditer(text):
        if not _names_private_key(found[2].casefold()):
            continue
        before, after = text[start:found.start()], text[found.end():found.end() + 80]
        start = found.end()
        rest = _bare(before)
        frame = None
        if not rest or rest.isdigit() or _key_text(rest):
            frame = ""
        elif before.rstrip().endswith("|") or rest.rstrip("([{ ").endswith(
                (":", "=", ">")):
            frame = ":"
        told = (before.endswith("`") and after.startswith("`") or any(
            map(str.isalpha, _bare(re.sub(r"\\[nrt]", " ", after)))))
        before, after = ("".join(_NUMBERS.sub("0", side).split())
                         for side in (_unmarked(before), after))
        marks.append(_Mark(found[1].casefold(), frame, before, after, told))
    return marks


def _between(line: str, mark: _Mark) -> str:
    """The line without the marks that also stand around the boundary."""
    text = _past(_unmarked(_plain(line)), mark.before)
    return _past(text[::-1], mark.after[::-1])[::-1]


def _past(text: str, marks: str) -> str:
    """The text behind such marks, or all of it when others stand there."""
    place = 0
    for char in marks:
        while text[place:place + 1].isspace():
            place += 1
        start = place
        while char == "0" and text[place:place + 1].isdigit():
            place += 1
        place += char != "0" and text[place:place + 1] == char
        if place == start:
            return text
    return text[place:]


def _kinds(token: str) -> int:
    return (any(map(str.isupper, token)) + any(map(str.islower, token))
            + any(map(str.isdigit, token)))


def _has_full_line(text: str) -> bool:
    """Whether a full line of a key stands in the text, whatever is around it."""
    return any(_kinds(run) == 3
               for run in _KEY_RUN.findall(_plain(text).replace("\\", "")))


def _key_text(line: str, least: int = 16, mark: _Mark | None = None) -> bool | None:
    """Whether a line looks like the text of a key.

    None is a line that only counts between two such lines: a blank line, an
    armor field, a remark that something was left out. ``least`` is the
    length from which a word that stands alone counts. ``mark`` is a boundary
    of the block; the marks around it can stand around every line.
    """
    if _has_full_line(line):
        return True
    text = _between(line, mark) if mark else _plain(line)
    kinds = [_key_cell(cell, least)
             for cell in map(_bare, _INLINE_TAG.sub("", text).split("|")) if cell]
    if True in kinds:
        return True
    return False if False in kinds else None


def _key_cell(cell: str, least: int) -> bool | None:
    if _KEY_FIELD.match(cell):
        return True
    if _ARMOR_FIELD.match(cell):
        return None
    if _LEFT_OUT.fullmatch("".join(cell.split())):
        return True if "." in cell or "\u22ef" in cell else None
    words = cell.rstrip(" .\u22ef").split() or [""]
    *label, last = words
    if all(map(str.isdigit, label)):
        label = []      # line numbers
    if label and not label[-1].endswith((":", "=")):
        return _in_groups(words, least)
    token = re.sub(r"\.{2,}|\u22ef", "", last)
    shortened = token != last or cell.endswith((".", "\u22ef"))
    if not _KEY_TOKEN.fullmatch(token):
        return False
    if shortened:
        return len(token) > 1 and (
            token.isupper() or not _PLAIN_WORD.fullmatch(token))
    if len(token) < 16:
        word = token.rstrip("=")
        if label or len(word) < 2:
            return False
        return token.endswith("==") or not _PLAIN_WORD.fullmatch(word) and (
            len(token) >= least and (least < 8 or _kinds(token) > 1)
            or 3 < len(word) < len(token))
    return True if _kinds(token) > 1 else None


def _in_groups(words: list[str], least: int) -> bool:
    """Whether the words are key text in groups of one length (MIIE vQIB ADAN), behind three other words at most."""
    first = len(words) - 1
    while first and len(words[first - 1]) == len(words[-2]) >= len(words[-1]):
        first -= 1
    groups = words[first:]
    text = "".join(groups)
    return (first < 4 and _kinds(text) == 3 and all(map(_KEY_TOKEN.fullmatch, groups))
            and (len(text) >= 32 or least < 8 and (len(groups) > 1 or text.endswith("=")))
            and any(not group.isdigit() and not _PLAIN_WORD.fullmatch(group) for group in groups))


def _starts_with_key(lines: list[str], places: range, mark: _Mark) -> bool:
    """Whether the first of these lines that is not blank or a remark is key text."""
    for place in places:
        kind = _key_text(lines[place], 16, mark)
        if kind is not None:
            return kind
    return False


def private_key_blocks(lines: list[str]) -> dict[int, tuple[int, bool]]:
    """First line -> (last line, has a footer) of every run of private-key lines.

    Below a header that starts its line, as in a key file, all goes to the end
    line, and without one to the end of the note: no rule tells a passphrase in
    words from other text. _blocks_by_form() finds the keys behind marks.
    """
    hidden: dict[int, bool] = {}
    for first, (last, closed) in _blocks_by_form(lines).items():
        hidden.update(dict.fromkeys(range(first, last + 1), closed))
    stop = 0
    for first, line in enumerate(lines):
        if first < stop or not _opens_key(line):
            continue
        last = next((index for index in range(first + 1, len(lines)) if _closes_key(lines[index])), None)
        stop = len(lines) if last is None else last + 1
        hidden.update(dict.fromkeys(range(first, stop), last is not None))
    blocks: dict[int, tuple[int, bool]] = {}
    start = None
    for index in sorted(hidden):
        if start is None or any(map(str.strip, lines[blocks[start][0] + 1:index])):
            start = index
        blocks[start] = index, hidden[index] and blocks.get(start, (0, True))[1]
    return blocks


def _opens_key(line: str) -> bool:
    text = line.lstrip()
    return text.startswith("-----BEGIN ") and "-----END " not in text and secret_filter._matches_sensitive(line)


def _closes_key(line: str) -> bool:
    text = line.strip()
    return text.startswith("-----END ") and text.endswith("-----")


def _blocks_by_form(lines: list[str]) -> dict[int, tuple[int, bool]]:
    """The blocks as far as their lines look like key text, whatever marks stand around them.

    A header closes at the next footer, unless another header comes first:
    when key text touches one of the two, or when both stand alike or as in
    a key file. A note that only explains the two lines loses its header line
    and no more. Without a footer a block goes as far as its lines look like
    key text, and a full line of key text soon after that opens the next part.
    Key text above a footer without a header is a block as well.
    """
    marks = [(index, found) for index, line in enumerate(lines)
             if (found := _key_marks(line))]
    blocks: dict[int, tuple[int, bool]] = {}
    stop = 0
    for position, (first, found) in enumerate(marks):
        if first < stop:
            continue
        if all(mark.verb == "end" for mark in found):
            start, unread = first, False
            for index in range(first - 1, stop - 1, -1):
                kind = _key_text(lines[index], 2 if start == first else 16, found[0])
                if kind:
                    start = index
                elif kind is False:
                    if unread or start < first \
                            or len(_between(lines[index], found[0]).split()) > 2:
                        break
                    unread = True   # can be the short last line of the key
            if any(map(_has_full_line, lines[start:first + 1])):
                blocks[start] = first, True
                stop = first + 1
            continue
        last, mark, below = first, found[-1], None
        place = position + 1
        while place < len(marks) and marks[place][1][0].verb == "end":
            index, following = marks[place]
            place += 1
            if mark.verb == "end":
                continue        # closed; the next header is still to be found
            end = following[0]
            if below is None:
                below = _starts_with_key(lines, range(last + 1, index), mark)
            if below or _starts_with_key(lines, range(index - 1, last, -1), mark) \
                    or not mark.told and (mark.before == end.before
                                          or mark.frame is not None and end.frame == ""):
                last, mark, below = index, following[-1], None
        limit = marks[place][0] if place < len(marks) else len(lines)
        closed = mark.verb == "end"
        start, stop, passed, least = first, last + 1, 0, 16 if closed else 8
        for index in range(stop, limit):
            if not passed:
                kind = _key_text(lines[index], least if index == stop else 16, mark)
                if kind and mark.told and least == 8 and not _has_full_line(lines[index]):
                    # A header that is only mentioned: a name, a path or a commit below it stays.
                    words = _bare(_shown(lines[index])).replace("|", " ").split()
                    kind = _kinds("".join(words)) == 3 and (len(words) == 1 or _in_groups(words, least))
                if kind:
                    stop, least = index + 1, 2
                if kind is not False:
                    continue
            elif _has_full_line(lines[index]):
                blocks[start] = stop - 1, False
                start, stop, passed, least = index, index + 1, 0, 2
                continue
            passed += bool(lines[index].strip(" \t\r\n>"))
            if closed or passed > _KEY_GAP or _BOUNDARY.search(_shown(lines[index])):
                break
        blocks[start] = stop - 1, closed
    return blocks


# Keys that their first letters give away, of services that the shared filter does not know. One more
# form is one more line. What repeats stands last or before a sign that it cannot be: that keeps it linear.
_SERVICE_KEYS = (
    # GitLab: access, deploy, runner, job, trigger, feed, mail, agent, SCIM, OAuth, feature flag and workspace
    # tokens. The newer ones have a dot before their length and checksum.
    r"gl(?:pat|dt|rt|cbt|ptt|ft|imt|agent|soat|oas|ffct|wt)-[A-Za-z0-9_.-]{20,}",
    r"npm_[A-Za-z0-9]{36,}",                                # npm: 36 letters and digits, no second "_"
    r"pypi-Ag[A-Za-z0-9_-]{40,}",                           # PyPI: a macaroon in base64, which always starts so
    r"hf_[A-Za-z0-9]{30,}",                                 # Hugging Face: one piece, unlike hf_hub_download
    r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}",          # SendGrid: the name of the key, a dot, the key
)
# A key starts where no letter or digit stands before it, or behind a line end or a sign in code (\n, %3D).
_SERVICE_KEY = re.compile(
    rf"(?:(?<![A-Za-z0-9])|(?<=\\[nrt])|(?<=%[0-9A-Fa-f]{{2}}))(?:{'|'.join(_SERVICE_KEYS)})")
_KEY_PREFIX = re.compile(r"[A-Za-z]+[_.-]")
_NAME_PART = re.compile(r"(?:[A-Z]?[a-z]*|[A-Z]+)\d*")
# Characters that the normalized text can show in another way; letters of Korean and Chinese are none.
_CHANGED_BY_PLAIN = re.compile("[^\x00-\x7f\u3131-\u3163\u4e00-\u9fff\uac00-\ud7a3]|&")


def _has_service_key(line: str) -> bool:
    """Whether a key of _SERVICE_KEYS stands anywhere in the line."""
    texts = [line]
    if _CHANGED_BY_PLAIN.search(line):
        texts.append(_plain(line))
    if "\\" in line:       # Markdown writes npm\_ as well
        texts.append(texts[-1].replace("\\", ""))
    return any(_is_service_key(found[0]) for text in texts for found in _SERVICE_KEY.finditer(text))


def _is_service_key(key: str) -> bool:
    """Whether such a text is a key, not a name made of words (glpat-your-token-goes-here) or of one character."""
    body = key[_KEY_PREFIX.match(key).end():]
    parts = re.split(r"[_.-]+", body)
    return len(set("".join(parts).casefold())) > 2 and not all(map(_NAME_PART.fullmatch, parts))


# A value that every label pattern of the shared filter accepts.
_LABEL_PROBE = "Bearer Zq7x9Kw2Lm"
_PASSWORD_LABEL = re.compile(
    r"(?:password|passwd|비밀\s?번호|비번|패스워드)\Z", re.IGNORECASE)
# Labels that the shared filter does not know, as the last word of a label or of a name (GITHUB_TOKEN, authToken).
_MORE_LABELS = re.compile(
    r"(?:(?<![A-Za-z0-9])|(?<=(?-i:[a-z]))(?=(?-i:[TPS])))"
    r"(?:(?P<token>token)|pwd|(?P<aws>secret[ _-]?access[ _-]?key))\Z", re.IGNORECASE)
_MORE_PLACES = re.compile(r"(?:token|pwd|access[ _-]?key)[\s\"'`*_~]{0,8}[:=\uff1a\uff1d]", re.IGNORECASE)
# An AWS secret key has 40 such characters; _bare() takes a "+" at its ends for a mark.
_AWS_SECRET = re.compile(r"[A-Za-z0-9/+]{38,40}")
_STATEMENT = re.compile(
    r"(?:if|elif|while|case|def|class|except|unless)\s|for\s.*\sin\s|with\s.*\sas\s")
_RULE_CELL = re.compile(r"\s*:?-+:?\s*")
_CELL_BORDER = re.compile(r"(?<!\\)\|")
_NEW_BLOCK = re.compile(r"[\s>]*(?:#{1,6}\s|[-*+]\s+\[[ xX]\]\s)")
_OPEN_FENCE = re.compile(r"[\s>*+-]*(?:`{3,}|~{3,})[^`]*")
_UNDERLINE = re.compile(r"[\s>]*(?:={2,}|-{2,})\s*")
_NOTE_TAG = re.compile(r"[\s>*+-]*#[^\W\d]")
_MIXERS = frozenset("0123456789!@#$%^&*?~+")
_JUMBLE = re.compile(r"\d[A-Za-z]+\d|[A-Za-z][!@#$%^*?~]+[A-Za-z]")
_SYMBOL = re.compile(r"\w[!@#$%^&*?~+]")
_NUMBER = re.compile(r"[\d!@#$%^&*?~+-]+")
# Written where a value could stand, but none: hidden or open values,
# placeholders and variables, calls, addresses and paths, dates and ranges,
# versions, sizes and identifiers, names of algorithms, and words of a schema
# or a status.
_NO_VALUE = re.compile(
    r"[*x\u2022._?=~#-]+|<.*>|!?\[.*\]|!?\[\[.*|\{.*\}|\(.*\)|[\w.]+\(.*\)"
    r"|\$\{.*\}|\$\(.*\)|(?-i:\$[A-Z_][A-Z0-9_]*)|\$env:\w+|%\w+%"
    r"|(?:process|os|env|secrets|vars|config|settings)\.\S+"
    r"|[a-z_][\w.-]*=[^=].*|[a-z][a-z0-9+.-]*://.*"
    r"|[\w.+-]+@[\w-]+(?:\.[\w-]+)+|(?:\.{1,2}|~)?/.*|[a-z]:[\\/].*|\\\\.*"
    r"|(?:[\w-]+\.)+(?-i:[a-z]{2,10})(?::\d+)?(?:/.*)?"
    r"|(?=[^/]*/)(?-i:(?:[A-Z]?[a-z]+|[A-Z]*)\d*(?:[/._-](?:[A-Z]?[a-z]+|[A-Z]*)\d*)*)"
    r"|[\w./\\-]*[\w-]\.(?:(?-i:[a-z]{2,10})|pdf|docx?|xlsx?|pptx?|hwpx?|png|jpe?g|zip)"
    r"|\d{4}[-./]\d{1,2}[-./]\d{1,2}(?:t.*)?|\d{1,2}:\d{2}(?::\d{2})?"
    r"|(?:19|20)\d{2}-\d{1,2}|\d{1,2}-[a-z]{3}-\d{2,4}|\d{1,2}[-~]\d{1,3}"
    r"|0\d{1,2}-\d{3,4}-\d{4}|(?:\d+[dhms]){2,}|\d+x\d+"
    r"|v?\d+(?:\.\d+)+|v\d+(?:\.\d+)*(?:alpha|beta|rc|dev|pre|post)\d*"
    r"|[~<>]*(?:\d[\d.,]*[kmgtb]?[-~])?\d[\d.,]*"
    r"(?:[kmgtb]|[kmgt]i?b|bits?|bytes?|ms|s|sec|mins?|h"
    r"|hours?|d|days?|weeks?|months?|years?|chars?|tokens?|%|px)(?:/.*)?"
    r"|(?-i:[A-Z]{1,6}(?:-\d{1,5})+|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)"
    r"|(?:pr|mr|gh|issue)#\d{1,6}|(?:ctrl|alt|shift|cmd|win|fn|option)\+.*"
    r"|(?:aes|aria|seed|lea)[-_]?(?:128|192|256)\S*|rsa[-_]?\d{3,4}"
    r"|(?:hmac[-_]?)?sha[-_]?(?:(?:224|256|384|512)\S*|[123](?:[-_/].*)?)|md5"
    r"|[hre]s(?:256|384|512)|p-\d{3}|(?:x|ed)(?:25519|448)\w*|secp\d+[kr]\d\w*"
    r"|pbkdf2\S*|argon2\w*|[bs]crypt(?:-\d+)?|x?(?:chacha|salsa)20\S*|blake[23]\w*|3des"
    r"|tls\S*|wpa\d?\S*"
    r"|oauth\S*|base(?:32|58|64)\S*|utf[-_]?\d+|iso[-_]?\d+\S*|rfc[-_]?\d+"
    r"|1password|bitwarden|dashlane|keepass\w*|lastpass|vaultwarden"
    r"|none|null|nil|n/?a|tbd|todo|unset|empty|blank|undefined|nullable"
    r"|required|optional|string|text|number|integer|boolean|true|false"
    r"|hidden|redacted|masked|hashed|encrypted|unknown|same", re.IGNORECASE)
# The same for _MORE_LABELS alone, which stand in code and price lists as well: a variable, a call or an item
# with a path or an attribute behind it ($PWD/build, Path(x).parent), and prices (US$0.25/1M, $3/$15).
_PRICE = r"(?:(?:[a-z]{2,3})?\$\d[\d.,]*[kmb]?|\d[\d.,]*\$)(?:/\d*[a-z]{1,8})?(?:\([\w ]{1,12}\))?"
_NO_VALUE_IN_CODE = re.compile(
    r"(?:\$(?:env:)?\w+|\$\{.*\}|\$\(.*\)|[\w.]+\(.*\))[\"']?(?:[./\\:\[]|->).*|[\w.]+\[.*\].*"
    rf"|{_PRICE}(?:[/+~-]{_PRICE})*", re.IGNORECASE)


class _Label(NamedTuple):
    sure: bool       # a separator follows it, or it is a header cell
    strong: bool     # names a credential and nothing else
    digits: bool     # a number alone can be its value
    known: bool = True    # to the shared filter; if not, it is one of _MORE_LABELS
    aws: bool = False     # its value can look like a path


_BESIDE = _Label(sure=False, strong=True, digits=True, aws=True)
_ANY_LABEL = _Label(sure=False, strong=False, digits=False)


def _label(text: str, *, cell: bool = False, known_only: bool = False, baseline: bool = False) -> _Label | None:
    """The label that is all of this text, if the shared filter or, without ``known_only``, _MORE_LABELS knows it."""
    text = _shown(text)
    if len(text) > 200:
        return None
    text = _bare(re.sub(r"\s[|>][+-]?\d?\s*$", "", text))
    sure = cell or text.endswith((":", "="))
    text = text.rstrip(":= \t").rstrip(" \t*_~\"'`")
    if not known_only and not baseline:
        text = _WRITTEN_APART_END.sub(r"\1_", text)
    short = len(text.split()) <= 4 and not any(c in ".,;!?" for c in text)
    if not text or not (sure or short) or _STATEMENT.match(text):
        return None
    if not secret_filter._matches_sensitive(f"{text}: {_LABEL_PROBE}"):
        more = None if known_only else _MORE_LABELS.search(text)
        if not more:
            return None
        if more["token"]:       # also counts text, like "토큰"
            return _Label(sure, strong=False, digits=False, known=False)
        return _Label(sure, strong=short, digits=sure or not more["aws"],
                      known=False, aws=more["aws"] is not None)
    strong = secret_filter._CREDENTIAL_LABEL.search(text) is not None
    # "토큰" also counts text, and a number beside an API key is a count.
    return _Label(sure, strong and short, not text.endswith("토큰") and (
        sure or _PASSWORD_LABEL.search(text) is not None))


def _is_jumbled(word: str) -> bool:
    """Letters mixed with digits or symbols, not only a number behind a name."""
    return any(map(str.isalpha, word)) and bool(
        _JUMBLE.search(word) or _has_full_line(word)
        or any(map(str.isdigit, word)) and _SYMBOL.search(word))


def _is_secret(word: str, label: _Label) -> bool:
    """Whether one ASCII word is a value for the label.

    A jumbled word is one below every label, but needs eight characters where
    the label also means something else ("암호" is a cipher, too). All other
    words need more of the label: a number one that takes numbers; letters, or
    a name with a number behind it, one that only names a credential. Without
    a separator that last label takes no more than letters and digits in one
    piece, such as summer2026.
    """
    if label.aws and _AWS_SECRET.fullmatch(word) and _kinds(word) == 3:
        return True
    if len(word) < 4 or not word.isascii() or word.endswith(":") \
            or _NO_VALUE.fullmatch(word) or not label.known and _NO_VALUE_IN_CODE.fullmatch(word):
        return False
    if _is_jumbled(word):
        return label.strong or len(word) >= 8
    digits = sum(map(str.isdigit, word))
    if not any(map(str.isalpha, word)):
        return digits > 3 and _NUMBER.fullmatch(word) is not None and (
            label.digits or label.strong and not word.replace("-", "").isdigit())
    if not label.strong:
        return False
    return label.sure or digits > 0 and len(word) > 5 and word.isalnum() \
        and not word.isupper()


def _words(text: str) -> list[str]:
    """The words of the text without quotes and punctuation around them."""
    return [word.strip("\"'`,;\u2018\u2019\u201c\u201d") for word in _bare(_shown(text)).split()]


def _is_value(text: str, label: _Label, sibling: bool = False) -> bool:
    """Whether this text is a value for the label rather than a remark on it.

    That is one word that _is_secret() takes. In a line of several words it
    has to have eight characters with a digit, and to be a jumbled one of the
    first three, or the one beside a name or a remark in parentheses.
    ``sibling`` marks a line on the level of the label, where "name: value" is
    the next field.
    """
    words = _words(text)
    if not words or not label.sure and _NOTE_TAG.match(text):
        return False
    if len(words) == 1:
        return _is_secret(words[0], label)
    if not label.sure and words[1][:1].isalnum() or sibling and any(
            word.endswith((":", "=")) for word in words[:-1]):
        return False
    alone = ""
    if words[1].startswith("("):
        alone = words[0]
    elif len(words) == 2 and words[0].endswith((":", "=")) \
            or len(words) == 3 and not words[1][:1].isalnum():
        alone = words[-1]
    return any(len(word) >= 8 and any(map(str.isdigit, word))
               and _is_secret(word, label if word == alone else _ANY_LABEL._replace(known=label.known, aws=label.aws))
               for word in words[:3])


def _cells(line: str) -> list[str]:
    """The cells of a table row; none for a line without a border."""
    text = line.lstrip(" \t>").rstrip()
    if "|" not in text:
        return []
    cells = _CELL_BORDER.split(text)
    if not cells[0].strip():
        del cells[0]
    if cells and not cells[-1].strip():
        del cells[-1]
    return cells


def _level(line: str) -> tuple[int, bool]:
    """Indentation and whether the line is a list item, to compare lines."""
    text = line.lstrip(" \t>")
    return len(line) - len(text), text.startswith(("- ", "* ", "+ "))


def values_below_labels(lines: list[str], *, known_only: bool = False, baseline: bool = False) -> dict[int, int]:
    """Value line -> label line of every secret written below or beside its label; a service key -> its own line.

    The label stands alone: as a line, a heading, a list item or a table
    cell. Only the next line that is not blank is looked at (behind an opening
    code fence, the first one inside), in a table the same column of every row
    below a header cell, and the cell beside a label. On the line of the label
    itself the shared filter finds "password: x"; here are the spellings that
    it does not know. ``known_only`` leaves out the service keys and the labels
    of _MORE_LABELS, which it does not know in any spelling. ``baseline`` keeps
    the v0.95.0 verdict so callers can build v0.95.1 additions strictly on top.
    """
    beside = _BESIDE._replace(aws=not known_only)
    found: dict[int, int] = {}
    columns: dict[int, _Label] = {}
    header = 0
    table = False
    for index, line in enumerate(lines):
        cells = _cells(line)
        if cells and all(map(_RULE_CELL.fullmatch, cells)):
            header = max(index - 1, 0)
            table = True
            columns = {position: label
                       for position, cell in enumerate(_cells(lines[header]))
                       if (label := _label(cell, cell=True, known_only=known_only, baseline=baseline))}
            continue
        if not cells:
            columns = {}
            table = False
        for position, label in columns.items():
            if position < len(cells) and _is_value(cells[position], label):
                found.setdefault(index, header)
        # Outside a table "|" is mostly a shell pipe or a pattern.
        is_table = table or line.lstrip(" \t>").startswith("|")
        if is_table:
            for left, right in zip(cells, cells[1:]):
                if not _MIXERS.isdisjoint(right) and _is_value(right, beside) \
                        and (label := _label(left, known_only=known_only, baseline=baseline)) and _is_value(right, label):
                    found.setdefault(index, index)
        if known_only:
            if _value_beside(line, known_only=True):
                found[index] = index
        elif _has_service_key(line) or _value_beside(line):
            found.setdefault(index, index)
        if (len(cells) > 1 and (known_only or baseline or is_table)) or not line.strip(" \t\r\n>"):
            continue
        below = _next_line(lines, index)
        if below and not _NEW_BLOCK.match(lines[below]):
            sibling = _level(lines[below]) <= _level(line)
            if _may_be_label(line, lines[below]) \
                    and (label := _label(line, known_only=known_only, baseline=baseline)) \
                    and _is_value(lines[below], label, sibling):
                found[below] = index
            elif not known_only and not baseline and (index in found or secret_filter._matches_sensitive(line)) \
                    and (label := _trailing_label(line)) \
                    and _is_value(lines[below], label, sibling):
                found.setdefault(below, index)
        if not known_only and not baseline and index + 1 < len(lines):
            next_line = lines[index + 1]
            if not next_line.lstrip(" \t>").startswith("|"):
                blabel, beside_hit = _broken_label(line, next_line)
                if beside_hit:
                    found.setdefault(index + 1, index)
                elif blabel:
                    below2 = _next_line(lines, index + 1)
                    if below2 and not _NEW_BLOCK.match(lines[below2]) \
                            and _is_value(lines[below2], blabel, _level(lines[below2]) <= _level(next_line)):
                        found.setdefault(below2, index + 1)
    return found


_AUTH_VALUE_LABEL = _Label(sure=True, strong=True, digits=True, known=True)
_MD_LIST_NUM = re.compile(r"\d{1,6}[.)][ \t]+")
_YAML_BLOCK_TAIL = re.compile(r"\s*[|>][+-]?\d?\s*\Z")


def _strip_md_lead(text: str) -> str:
    """Strip leading Markdown quote/heading/bullet/numbered-list markers without touching 1-char 'X:' tails."""
    pos = 0
    end = len(text)
    while pos < end:
        while pos < end and text[pos] in " \t":
            pos += 1
        if pos >= end:
            break
        ch = text[pos]
        if ch == ">":
            pos += 1
            continue
        if ch == "#":
            h = pos
            while h < end and text[h] == "#":
                h += 1
            if h < end and text[h] in " \t":
                pos = h + 1
                continue
        if ch in "-*+" and pos + 1 < end and text[pos + 1] in " \t":
            pos += 2
            continue
        match = _MD_LIST_NUM.match(text, pos)
        if match:
            pos = match.end()
            continue
        break
    return text[pos:]


def _fast_shown(line: str) -> str:
    """Return _shown(line) while skipping regex/normalization on plain ASCII/Hangul lines."""
    if "<" not in line and not _CHANGED_BY_PLAIN.search(line):
        return line
    return _shown(line)


def _is_ascii_word_char(ch: str) -> bool:
    return ("A" <= ch <= "Z") or ("a" <= ch <= "z") or ("0" <= ch <= "9") or ch == "_"


def _tail_word(text: str) -> tuple[int, str] | None:
    """Trailing ASCII-word or Hangul-syllable run of 1..24 chars in O(1) time."""
    end = len(text)
    if not end:
        return None
    ch = text[end - 1]
    if _is_ascii_word_char(ch):
        pos = end - 1
        limit = max(0, end - 25)
        while pos > limit and _is_ascii_word_char(text[pos - 1]):
            pos -= 1
        return None if end - pos > 24 else (pos, text[pos:end])
    if "\uac00" <= ch <= "\ud7a3":
        pos = end - 1
        limit = max(0, end - 25)
        while pos > limit and "\uac00" <= text[pos - 1] <= "\ud7a3":
            pos -= 1
        return None if end - pos > 24 else (pos, text[pos:end])
    return None


def _head_word(text: str, ascii_mode: bool) -> str | None:
    """Leading ASCII-word or Hangul-syllable run of 1..24 chars in O(1) time."""
    if not text:
        return None
    end = min(len(text), 25)
    pos = 0
    if ascii_mode:
        while pos < end and _is_ascii_word_char(text[pos]):
            pos += 1
    else:
        while pos < end and "\uac00" <= text[pos] <= "\ud7a3":
            pos += 1
    return None if pos == 0 or pos > 24 else text[:pos]


def _trailing_label(line: str) -> _Label | None:
    """The label standing at the end of a line after an earlier secret and a separator."""
    shown = _fast_shown(line)
    tail_src = shown[-160:] if len(shown) > 160 else shown
    text = _bare(re.sub(r"\s[|>][+-]?\d?\s*$", "", tail_src))
    if not text.endswith((":", "=")):
        return None
    end_sep = text[-1]
    tail = text[-120:-1]
    cut = max((tail.rfind(ch) for ch in "|/,;:="), default=-1)
    chunk = tail[cut + 1:]
    words = [w.strip("*`~\"'\u2018\u2019\u201c\u201d") for w in chunk.split()]
    words = [w for w in words if w]
    if not words:
        return None
    for count in (3, 2, 1):
        if count > len(words):
            continue
        prefix = words[-count:-1]
        if prefix and not all(w.replace("_", "").replace("-", "").isalpha() for w in prefix):
            continue
        label = _label(" ".join(words[-count:]) + end_sep)
        if label is not None:
            return label
    return None


def _broken_label(prev_line: str, cur_line: str) -> tuple[_Label | None, bool]:
    """A label split once mid-word across two adjacent lines, when the joined word is a known label."""
    prev = _fast_shown(prev_line).rstrip(" \t\r\n*_~\"'`")
    tw = _tail_word(prev)
    if tw is None:
        return None, False
    tw_start, tail_word = tw
    cur = _strip_md_lead(_fast_shown(cur_line)).lstrip("*~`").rstrip(" \t\r\n")
    head = _head_word(cur, tail_word.isascii())
    if head is None:
        return None, False
    before = prev[max(0, tw_start - 60):tw_start]
    cut = max((before.rfind(ch) for ch in "|/,;:="), default=-1)
    extra_words = [w.strip("*`~\"'\u2018\u2019\u201c\u201d") for w in before[cut + 1:].split()]
    extra_words = [w for w in extra_words if w]
    prefixes: list[str] = []
    for count in (2, 1):
        if count <= len(extra_words):
            part = extra_words[-count:]
            if all(w.replace("_", "").replace("-", "").isalpha() for w in part):
                prefixes.append(" ".join(part) + " ")
    prefixes.append("")
    rest = cur[len(head):]
    sep_match = _SEPARATOR.search(rest, 0, 40)
    if sep_match is not None:
        between = rest[:sep_match.start()].strip(" \t*_~\"'`")
        after = rest[sep_match.end():]
        between_words = [w.strip("*`~\"'\u2018\u2019\u201c\u201d") for w in between.split()] if between else []
        if len(between_words) <= 2 \
                and all(w.replace("_", "").replace("-", "").isalpha() for w in between_words) \
                and after.strip(" \t\r\n*_~\"'`") \
                and not _YAML_BLOCK_TAIL.fullmatch(after):
            if not (_value_beside(cur_line) or secret_filter._matches_sensitive(cur_line)):
                cur_head = cur[:500]
                for prefix in prefixes:
                    joined = f"{prefix}{tail_word}{cur_head}"
                    if _value_beside(joined) or secret_filter._matches_sensitive(joined):
                        return None, True
            return None, False
    if len(cur) <= 200:
        for prefix in prefixes:
            label = _label(f"{prefix}{tail_word}{cur}")
            if label is not None:
                if _label(cur_line) is not None or _value_beside(cur_line) or secret_filter._matches_sensitive(cur_line):
                    return None, False
                return label, False
    return None, False


def values_below_auth_headers(lines: list[str]) -> set[int]:
    """Value lines below a line ending in an Authorization Bearer/Basic header (used by session start)."""
    found: set[int] = set()
    for index, raw_line in enumerate(lines):
        line = raw_line.rstrip("\r\n")
        low = (line if line.isascii() else secret_filter._normalized(line)).casefold()
        if "bearer" not in low and "basic" not in low:
            continue
        upper = secret_filter.SENSITIVE.sub("-", line)
        if secret_filter._matches_sensitive(upper):
            upper = secret_filter.SENSITIVE.sub("-", secret_filter._normalized(upper))
        if secret_filter._matches_sensitive(upper):
            continue
        below = _next_line(lines, index)
        if not below or _NEW_BLOCK.match(lines[below]):
            continue
        below_text = lines[below].rstrip("\r\n")
        candidate = _bare(_shown(below_text))
        if not candidate:
            continue
        if secret_filter._matches_sensitive(f"{upper}\n{candidate}") \
                and _is_value(below_text, _AUTH_VALUE_LABEL, _level(below_text) <= _level(line)):
            found.add(below)
    return found


# Signs that Markdown puts around words, and "_", which joins them in names.
_WORD_SIGNS = str.maketrans("*_`~", "    ")
_WRITTEN_APART = re.compile(r"\b(api|access|refresh|client) (?=(?:key|token|secret)\b)", re.IGNORECASE)
_WRITTEN_APART_END = re.compile(
    r"\b(api(?= key\Z)|access(?= token\Z)|refresh(?= token\Z)|client(?= secret\Z)) ",
    re.IGNORECASE,
)
_SEPARATOR = re.compile(r"[:=\uff1a\uff1d]")
# The value as far as the next field: "token":"x","id":1 and token=x&page=2.
_FIELD_VALUE = re.compile(r"\s*([\"'])(.*?)\1[,}]|(.*?)(?:&(?:amp;)?[\w.\[\]-]+=|\Z)", re.DOTALL)


def _value_beside(line: str, *, known_only: bool = False) -> bool:
    """Whether the line has a value behind a label that the shared filter does not know, because of its
    spelling (**Password:** x, DB_PASSWORD=x, API key: x) or, without ``known_only``, at all (token: x, PWD=x)."""
    text = _WRITTEN_APART.sub(r"\1_", line.translate(_WORD_SIGNS))
    places = [] if known_only else [found.end() for found in islice(_MORE_PLACES.finditer(line), 32)]
    if text != line:
        places += [found.end() for found in _SEPARATOR.finditer(text, 0, 400)][:8]
    for place in dict.fromkeys(places):
        label, value = _label(text[max(0, place - 200):place], known_only=known_only), text[place:place + 400]
        if label and not label.known:
            # A "_" can belong to the value, and the label can stand behind other fields: Uid=x;Pwd=y.
            label = label._replace(strong=label.digits)
            found = _FIELD_VALUE.match(line[place:place + 400])
            value = found[2] if found[1] else found[3]
            first = (_words(value) or [""])[0]
            # pwd takes a word such as summer2026 also with other words behind it.
            if label.digits and len(first) >= 8 and "(" not in first and any(map(str.isdigit, first)) \
                    and _is_secret(first, label):
                return True
        if label and _is_value(value, label):
            return True
    return False


def _next_line(lines: list[str], index: int) -> int:
    """The next line that is no blank line, heading underline or first fence."""
    fenced = False
    for below in range(index + 1, len(lines)):
        if below == index + 1 and _UNDERLINE.fullmatch(lines[below]):
            continue
        if not fenced and _OPEN_FENCE.fullmatch(lines[below].rstrip()):
            fenced = True
        elif lines[below].strip(" \t\r\n>"):
            return below
    return 0


def _may_be_label(line: str, below: str) -> bool:
    """A cheap test that spares most lines the look at the shared filter."""
    text = line.rstrip(" \t\r\n*_~\"'`|>+-0123456789")
    return text.endswith((":", "=", "\uff1a", "\uff1d")) \
        or len(text) <= 80 and not _MIXERS.isdisjoint(below)


# --- the narrower question of a search -------------------------------------
#
# contains_credential_block() asks the whole text at once, so "login" in one
# paragraph and "password" in another are a header for it, and with a wide
# answer like that most technical notes are never searched. holds_key_block()
# asks each place of the text by itself.

_LETTERS = "\uac00-\ud7a3"
_NOT_A_LETTER = re.compile(f"[^a-z0-9{_LETTERS}]+")
# A word of four Latin letters or more, with no lookalike beside it.
_WHOLE_WORD = re.compile(
    rf"(?<![^\W\d_{_LETTERS}])[a-z]{{4,}}(?![^\W\d_{_LETTERS}])")
_ORDINARY_BEGIN = re.compile(r"begins|beginnings?|beginners?")
# Three letters of the verb in their order, whatever stood between them.
_THREE_OF_BEGIN = re.compile("|".join(map("".join, combinations("begin", 3))))
_BEGIN_PIECE = re.compile(r"(?<![a-z])(?:begi|egin|beg|gin)(?![a-z])")
_SIGN_INSIDE = re.compile(r"(?<=[a-z0-9])[$+<=>^`|~](?=[a-z0-9])")    # can be a lookalike
_ONLY_A_RULE = re.compile(r"[\s|:>=-]*")
_HEADER_GAP = 24      # letters between the verb and the credential word,
_MARKED_GAP = 200     # and where dashes or a tag stand beside them


# Tags as above, but with bounds on what stands in quotes and how often.
_SHORT_TAG = re.compile(r"<[^<>]*>")
_QUOTED_TAG = re.compile(r"<(?:[^<>\"']|\"[^\"]{0,80}\"|'[^']{0,80}'){0,200}>")
_HIDES = re.compile(rf"<(?:!--|({'|'.join(NON_RENDERING_NAMES)})\b[^<>]*>)")


def _without_hidden(text: str) -> str:
    """The text without comments and without elements that are not rendered."""
    kept, place, open_ended = [], 0, set()
    for found in _HIDES.finditer(text):
        closer = f"</{found[1]}" if found[1] else "-->"
        if found.start() < place or closer in open_ended:
            continue
        end = text.find(closer, found.end())
        if end < 0:
            open_ended.add(closer)
            continue
        kept.append(text[place:found.start()])
        place = end if found[1] else end + 3    # what is left of the element is a tag
    return "".join(kept) + text[place:]


def _without_words(text: str) -> str:
    """The text with a zero for each letter of a word that is no piece of "begin".

    The places stay. The short words stay as well: a header can be split into them.
    """
    return _WHOLE_WORD.sub(
        lambda found: found[0] if found[0] in ("begi", "egin")
        or "begin" in found[0] and not _ORDINARY_BEGIN.fullmatch(found[0])
        else "0" * len(found[0]), text)


def _header_in(text: str, bare: str) -> bool:
    """Whether a verb of its own stands shortly before a credential word.

    ``bare`` is the text as _without_words() returns it. Without dashes or a
    tag beside it the verb has to be there, not only a piece of it.
    """
    marked = "<" in text or any(
        _DASH_PAIR.search(line) and not _ONLY_A_RULE.fullmatch(line) for line in text.split("\n"))
    if not marked and bare.isascii() and not _SIGN_INSIDE.search(bare) \
            and "begin" not in _NOT_A_LETTER.sub("", bare):
        return False
    for wide in (False, True):
        verbs = [found.end() for found in _VERB_PATTERNS["begin"].finditer(_squash(bare, wide))]
        if marked and not wide:
            start = length = 0
            for found in _BEGIN_PIECE.finditer(bare):
                length += len(_squash(bare[start:found.end()], False))
                start = found.end()
                verbs.append(length)
        if not verbs:
            continue
        squashed = _squash(text, wide)
        words = sorted(found.start() for pattern in _CREDENTIAL_PATTERNS for found in pattern.finditer(squashed))
        for verb in verbs:
            place = bisect_left(words, verb)
            if place < len(words) and words[place] - verb <= (_MARKED_GAP if marked else _HEADER_GAP):
                return True
    return False


def _wide_header(variants: list[str]) -> bool:
    """Whether a piece of the verb and a credential word stand anywhere in one of these texts."""
    return any(any(piece in squashed for piece in ("beg", "gin"))
               and any(pattern.search(squashed) for pattern in _CREDENTIAL_PATTERNS)
               for squashed in (_squash(variant, wide) for variant in variants for wide in (False, True)))


# What ends a word, and whether letters and a digit in it are enough. A word goes up to the next space or other
# letter, and between the signs in it: "id:x", "(x)"; a ":" before a slash belongs to an address or a drive.
# The parts of an address or a path are mostly names with a number, so there only a jumbled one counts.
_WORD_ENDS = (
    (re.compile(r"[^!-~]+|\]\("), True),
    (re.compile(r"[^!-~]|[\"'`<>()\[\]{},;|=]|:(?![\\/])|&(?=[\w.-]+=)"), True),
    (re.compile(r"[^!-~]|[\"'`<>()\[\]{},;|=:/\\?#&]"), False),
    (re.compile(r"[^!-~]|[\"'`<>()\[\]{},;|=:/\\?#&@]"), False),
)
# The name or the password before the "@" of an address: https://x@host, user:x@host, user/x@db.
_LOGIN_PART = re.compile(r"[:/\\]([!-.0-9;-\[\]-~]{8,})@")
# One slash stands in a login pair (admin/x) as in a path, so each side counts by itself. Not where the first
# side is a folder for sure: "..", or one with a number as in this plugin's vaults, 20-knowledge.
_PAIR = re.compile(r"(?!\.+/|\d+-[a-z]+/)([^/]+)/([^/]+)")


def has_value_look(line: str) -> bool:
    """Whether the line has an ASCII word of eight characters or more that is jumbled or mixes letters and
    digits, and is none of the forms in _NO_VALUE (one of more than 400 characters never is).

    No label has to stand near it, so this is a question only for a note that contains_credential_block()
    names and holds_key_block() does not.
    """
    for text in dict.fromkeys((_plain(line), _shown(line))):
        for ends, mixed in _WORD_ENDS:
            words = [word.strip("\"'`,;()[]{}<>") for word in ends.split(text)]
            if mixed:
                words += [side for pair in map(_PAIR.fullmatch, words) if pair for side in pair.groups()]
                words += _LOGIN_PART.findall(text)
            for word in dict.fromkeys(words):
                if len(word) >= 8 and (_is_jumbled(word) or mixed and any(map(str.isalpha, word))
                                       and any(map(str.isdigit, word))) \
                        and (len(word) > 400 or not _NO_VALUE.fullmatch(word.rstrip(".:!?*"))):
                    return True
    return False


def _holds_key_text(lines: list[str]) -> bool:
    """Whether the note has a full line of key text, a block that private_key_blocks()
    finds, or two lines in a row that look like key text and mix capitals, small
    letters and digits."""
    if any(map(_has_full_line, lines)) or private_key_blocks(lines):
        return True
    before = False
    for line in lines:
        if not line.strip(" \t>"):
            continue
        mixed = _kinds(line) == 3 and _key_text(line) is True
        if mixed and before:
            return True
        before = mixed
    return False


def holds_key_block(text: str) -> bool:
    """Whether a search has to leave the note out because of a key block in it.

    True for a note with a header, however it is written: the verb as a word of
    its own, or split, with lookalikes or with tags between its letters, and a
    credential word shortly behind it, on one line or over three that are not
    blank. Also for a
    note with other signs of a key, as _holds_key_text() lists them, when a
    piece of the verb and a credential word stand anywhere in it. Never true
    where contains_credential_block() is false. Words such as "login" or
    "plugin" are no verb here. A disguised header above text that does not look
    like a key can be missed, so what a search shows of a note goes through the
    masking all the same, and where contains_credential_block() is true, through
    has_value_look() as well.
    """
    folded = fold(text)
    variants, footer = [folded], False
    if "<" in folded:
        shown = _without_hidden(folded)
        variants += dict.fromkeys((_SHORT_TAG.sub("", shown), _QUOTED_TAG.sub("", shown)))
    for variant in variants:
        for words in _FRAMED.findall(variant):
            squashed = _squash(words, True, framed=True)
            footer = footer or squashed.startswith("end") and any(
                pattern.search(squashed, 3) for pattern in _CREDENTIAL_PATTERNS)
            verb = _FRAMED_VERB.search(squashed)
            if verb and any(pattern.search(squashed, verb.end()) for pattern in _FRAMED_WORDS):
                return contains_credential_block(text)
        # Blank lines can stand between the parts of a header.
        lines, bare = ([line for line in form.split("\n") if line.strip()] for form in (variant, _without_words(variant)))
        letters = [_NOT_A_LETTER.sub("", line) for line in bare]
        for index in range(len(lines)):
            if _THREE_OF_BEGIN.search("".join(letters[index:index + 3])) and _header_in(
                    "\n".join(lines[index:index + 3]), "\n".join(bare[index:index + 3])):
                return contains_credential_block(text)
    return (footer or _holds_key_text(text.splitlines())) and _wide_header(variants) and contains_credential_block(text)
