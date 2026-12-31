#!/usr/bin/env python3
"""Lines elsewhere in the vault that a commit may have made untrue.

One fact often stands in several notes. When a commit changes it in one of them, the commit check
shows the closest lines of the others, so that whoever commits can correct them at once. It is a
hint and blocks nothing: a line that is still true, or that records the past, stays as it is.
The comparison is lexical: the same thing in other words is not found, and a line that is shown may
well be right. Pure functions over note texts; nothing is read or written here.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Mapping
import math
import re
from typing import NamedTuple

MAX_NOTES = 60          # a commit with more changed notes is an import, not a changed fact
MAX_CHANGED_LINES = 400
MAX_FACTS = 80
MAX_TERMS = 240
MAX_PER_FACT = 4
MAX_SHOWN = 8
MAX_SHOWN_PER_NOTE = 2
SHOWN_CHARS = 140

_LETTERS = "a-z\u00df-\u024f\u0370-\u03ff\u0400-\u04ff"
_DATE = r"\d{4}[-./]\d{1,2}[-./]\d{1,2}"
# A date, a number with the first letter of its unit (12,000원, 3층, 9:30, 300g), or a word.
_TOKEN_RE = re.compile(
    rf"{_DATE}|\d+(?:[.:]\d+)*[{_LETTERS}가-힣%]?|[가-힣]{{2,}}|[{_LETTERS}][{_LETTERS}0-9-]{{2,}}")
_YEAR_RE = re.compile(r"(?:19|20)\d{2}년?")
_ENTRY_ID_RE = re.compile(r"(?:adr|m)-\d+")
_LINK_RE = re.compile(r"\[\[([^\]|#]*)[^\]]*\]\]")
_THOUSANDS_RE = re.compile(r"(?<=\d),(?=\d{3})")
_PLURAL_RE = re.compile(r"(?:(?<=[xs]|z)es|(?<=[cs]h)es|(?<=[a-rt-z]{3})s)$")
# What follows the stem of a Korean word: particles and the forms of 하다 and 되다.
_ENDINGS = tuple(sorted((
    "에서는 으로는 에게서 이라고 까지는 에서도 으로도 에서 에게 으로 부터 까지 처럼 보다 이나 이며 이고 이다 한테 께서 "
    "마다 밖에 조차 라고 에는 에도 와의 과의 이라 은 는 이 가 을 를 의 에 와 과 도 만 로 나 며 고 "
    "했습니다 합니다 됩니다 습니다 하기로 하도록 한다 했다 하는 하고 하며 하면 된다 됐다 되는 되고 되면 이었다 였다 한 할 해 된 될 다"
).split(), key=len, reverse=True))
# Words that say that something changes, that name the parts of a record, or that stand in any
# sentence. They do not say what a sentence is about.
_COMMON = frozenset((
    "있다 없다 있는 없는 없어 있어 있으 없으 그리고 하지만 그래서 지금 이번 다음 오늘 내일 어제 경우 정도 때문 이제 대신 새로 우리 모두 "
    "바꾸 바꿨 바뀌 바뀐 바꾼 변경 결정 사용 이전 기존 현재 이후 앞으 적용 반영 기록 갱신 내용 노트 이유 확인 관련 기준 상태 "
    "되어 않았 않고 않는 않다 않으 아직 정했 정한 정하 받았 받을 받으 받는 두었 놓았 왔다 왔고 같은 따라 중이 위해 통해 동안 쓰는 쓴다 썼다 쓰고 "
    "제목 맥락 결과 채택 대체됨 배경 조건 완료 "
    "the and for with that this are was were from not has have will use used now new old our its all one two can may but "
    "changed change note since until instead then than them they their there been being "
    "decision tasks handoff mistake context index status accepted superseded"
).split())
_CHANGE_RE = re.compile(
    r"바꾸|바꿨|바뀌|바뀐|바꾼|변경|옮기|옮겼|옮긴|교체|대신|이제|부터|더 이상|않기로|중단|그만|취소|폐지|끝났|끝난|"
    r"종료|인상|인하|올렸|올리|내렸|내리|줄였|줄이|늘렸|늘리|하기로|정했|→|->|"
    r"\b(?:now|no longer|instead|chang\w+|mov\w+|replac\w+|switch\w+|starting|from now on|stopp?\w*|cancel\w*|"
    r"raised|lowered)\b", re.IGNORECASE)
_RECORD_NAME_RE = re.compile(r"(?:19|20)\d{2}[-._ ]?(?:0[1-9]|1[0-2])| decisions$")
_RECORD_FIELD_RE = re.compile(
    r"^(?:type:\s*[\"']?(?:journal|daily|log|meeting|decision|interaction|retrospective)|"
    r"status:\s*[\"']?(?:archive|archived|withdrawn|superseded|completed))\b", re.MULTILINE | re.IGNORECASE)
# "2026-12-30: …" and "2024년: …" tell the past; "2025년 5월부터 …" says what holds since then.
_RECORD_LINE_RE = re.compile(
    rf"[\s*_\[(~`]*(?:{_DATE}|\d{{1,2}}/\d{{1,2}}\b|"
    r"(?:19|20)\d{2}년(?:\s*\d{1,2}월)?(?:\s*\d{1,2}일)?)(?!\s*(?:\d|부터))")
_RECORD_HEADING_RE = re.compile(rf"{_DATE}|(?:19|20)\d{{2}}[-.](?:0[1-9]|1[0-2])|\b[A-Z]{{1,5}}-\d+")
_HEADING_RE = re.compile(r"(#{1,6})\s+(.*)")
_MARKER_RE = re.compile(r"(?:[-*+]\s+|\|\s*|\d+[.)]\s+|\[[ xX]\]\s*)+")
_TABLE_RULE_RE = re.compile(r"\s*\|?\s*:?-{2,}:?\s*(?:\|\s*:?-{2,}:?\s*)*\|?\s*")
_SENTENCE_RE = re.compile(r"(?<=[^\W\d][.!?])\s+")
# Instructions that the templates of /vault-init put into the notes, and their unfilled places.
_TEMPLATE_RE = re.compile(r"`hot_max_tokens`|`- \[|이 볼트는\*\*|이 인덱스의 해당 카테고리|^\(.*\)$")
_FENCE_RE = re.compile(r"\s*(?:```|~~~)")


class Line(NamedTuple):
    number: int
    text: str       # one sentence
    row: str        # the line it stands in
    heading: str
    record: bool    # it tells the past


class Fact(NamedTuple):
    subject: frozenset[str]     # what the changed statement is about
    around: frozenset[str]      # its heading and the name of its note
    gone: frozenset[str]        # what it no longer says
    new: frozenset[str]         # what it says instead


def _plain(text: str) -> str:
    return _THOUSANDS_RE.sub("", text.casefold())


def _stem(word: str) -> str:
    if not "가" <= word[0] <= "힣":
        return _PLURAL_RE.sub("", word)
    for ending in _ENDINGS:
        if word.endswith(ending) and len(word) - len(ending) >= 2:
            return word[:-len(ending)]
    return word


def terms(text: str) -> frozenset[str]:
    """The numbers and words of a text that say what it is about."""
    found = set()
    for token in _TOKEN_RE.findall(_LINK_RE.sub(r"\1", _plain(text))):
        if token[0].isdigit():
            if (len(token) > 2 or not token.isdigit()) and not _YEAR_RE.fullmatch(token):
                found.add(token)
        elif token not in _ENDINGS and token not in _COMMON and not _ENTRY_ID_RE.fullmatch(token):
            stem = _stem(token)
            if stem not in _COMMON:
                found.add(stem)
    return frozenset(found)


def _in(term: str, text: str) -> bool:
    """Whether a plain text has the term: 3번 is not in 13번, and art is not in start."""
    if "가" <= term[0] <= "힣":
        return term in text
    number = term[0].isdigit()
    start = text.find(term)
    while start >= 0:
        end = start + len(term)
        before = text[start - 1] if start else " "
        if not (before in "0123456789.:-/" if number else before.isalpha() and not "가" <= before <= "힣") and not (
                term[-1].isdigit() and text[end:end + 1].isdigit()):
            return True
        start = text.find(term, start + 1)
    return False


def statements(text: str) -> list[Line]:
    """The sentences of a note without front matter, headings, code, quotations and table heads."""
    rows = text.splitlines()
    first = 0
    if rows and rows[0].strip() == "---":
        first = next((i + 1 for i, row in enumerate(rows[1:], 1) if row.strip() == "---"), 0)
    lines: list[Line] = []
    heading, record_level, fenced = "", 0, False
    for index in range(first, len(rows)):
        row = rows[index]
        if _FENCE_RE.match(row):
            fenced = not fenced
            continue
        if fenced or not row.strip():
            continue
        match = _HEADING_RE.match(row)
        if match:
            level, heading = len(match[1]), match[2]
            if level <= record_level:
                record_level = 0
            if not record_level and _RECORD_HEADING_RE.search(heading):
                record_level = level
            continue
        if "|" in row and (_TABLE_RULE_RE.fullmatch(row)
                           or index + 1 < len(rows) and "-" in rows[index + 1] and _TABLE_RULE_RE.fullmatch(rows[index + 1])):
            continue
        row = " ".join(row.split())
        marker = _MARKER_RE.match(row)
        row = row[marker.end():] if marker else row
        if row.startswith(">") or _TEMPLATE_RE.search(row):
            continue
        record = bool(record_level or _RECORD_LINE_RE.match(row))
        lines.extend(Line(index + 1, sentence, row, heading, record) for sentence in _SENTENCE_RE.split(row)
                     if sum(ch.isalnum() for ch in sentence) >= 4)
    return lines


def _name(path: str) -> str:
    return path.rsplit("/", 1)[-1].removesuffix(".md")


def _is_record(path: str, text: str) -> bool:
    """Whether a note tells what happened, by its name, its folder or its front matter."""
    if _RECORD_NAME_RE.search(_name(path)) or any(_YEAR_RE.fullmatch(part) for part in path.split("/")):
        return True
    end = text.find("\n---", 3) if text.startswith("---") else -1
    return end > 0 and _RECORD_FIELD_RE.search(text, 0, end) is not None


def _is_content(path: str, config: Mapping[str, object]) -> bool:
    """Whether a note says what holds in the world, not how the vault or its last session went."""
    if path in (config.get("hot_note"), config.get("index_note")):
        return True
    return ("/" in path and not path.startswith("00-meta/")
            and path not in (config.get("handoff_note"), config.get("log_note"), config.get("health_report"))
            and not _name(path).endswith((" handoff", " mistakes")))


def changed_facts(before: Mapping[str, str], after: Mapping[str, str]) -> tuple[list[Fact], dict[str, set[int]]]:
    """What the changed notes say differently, and the numbers of the lines that they got."""
    old = {path: statements(text) for path, text in before.items()}
    new = {path: statements(text) for path, text in after.items()}
    old_texts = {line.text for lines in old.values() for line in lines}
    new_texts = {line.text for lines in new.values() for line in lines}
    replaced: list[Fact] = []
    stated: list[Fact] = []
    numbers: dict[str, set[int]] = {}
    changed = 0
    for path, lines in new.items():
        added = [(line, terms(line.text)) for line in lines if line.text not in old_texts]
        removed = [line for line in old.get(path, ()) if line.text not in new_texts]
        numbers[path] = {line.number for line, _now in added}
        changed += len(added) + len(removed)
        if changed > MAX_CHANGED_LINES:
            return [], {}
        name = terms(_name(path))
        nothing: frozenset[str] = frozenset()
        for line in removed:
            was = terms(line.text)
            around = name | terms(line.heading)
            now = max((now for _line, now in added), key=lambda now: len(was & now), default=nothing)
            if 3 * len(was & now) < min(len(was), len(now)) or not was & now:
                stated.append(Fact(was, around, nothing, nothing))
            elif was - now:
                replaced.append(Fact(was & now, around, was - now, now - was))
        record = _is_record(path, after[path])
        for line, now in added:
            if record or line.record:
                stated.append(Fact(now, nothing, nothing, nothing))
            elif _CHANGE_RE.search(line.text):
                stated.append(Fact(now, name | terms(line.heading), nothing, nothing))
    return (replaced + stated)[:MAX_FACTS], numbers


def stale_lines(notes: Mapping[str, str], before: Mapping[str, str], changed: Iterable[str],
                config: Mapping[str, object]) -> list[tuple[str, int, str]]:
    """(path, line number, text) of the lines closest to what a commit changes, best first.

    notes holds every note as the commit leaves it, before the changed notes as they were, and
    changed the paths of the changed notes.
    """
    paths = [path for path in changed if path in notes and _is_content(path, config)]
    if not paths or len(paths) > MAX_NOTES:
        return []
    facts, added = changed_facts(before, {path: notes[path] for path in paths})
    ordered = dict.fromkeys(term for fact in facts for group in (fact.gone, fact.subject, fact.around)
                            for term in sorted(group))
    texts = {path: _plain(text) for path, text in notes.items()}
    readable = {path for path, text in notes.items() if _is_content(path, config) and not _is_record(path, text)}
    full = math.log((len(notes) + 1) / 1.5)     # the weight of a term that a single note has
    where: dict[str, set[str]] = {}
    weight: dict[str, float] = {}
    for term in list(ordered)[:MAX_TERMS]:
        having = {path for path, text in texts.items() if _in(term, text)}
        rarity = math.log((len(notes) + 1) / (len(having) + 0.5))
        if rarity > 0.15 * full:                # a word of nearly every note tells nothing
            where[term], weight[term] = having & readable, rarity

    parsed: dict[str, list[tuple[Line, str]]] = {}
    best: dict[tuple[str, int], tuple[float, str]] = {}
    for fact in facts:
        gone, subject = fact.gone & where.keys(), fact.subject & where.keys()
        around = (fact.around & where.keys()) - gone - subject
        # Words that no other note has cannot be met, so they do not raise the bar.
        need = 0.9 * full if gone else max(1.1 * full, 0.35 * sum(
            weight[term] for term in subject if not where[term] <= added.keys()))
        reach: Counter[str] = Counter()
        for term in gone | subject | around:
            for path in where[term]:
                reach[path] += weight[term]
        found: list[tuple[float, str, int, str]] = []
        for path, total in reach.items():
            if total < need:
                continue
            if path not in parsed:
                parsed[path] = [(line, _plain(line.text)) for line in statements(notes[path])]
            here = [term for term in gone | subject | around if path in where[term]]
            title = _plain(_name(path))
            for line, text in parsed[path]:
                if line.record or line.number in added.get(path, ()):
                    continue
                has = {term for term in here if _in(term, text)}
                if not has & gone and len(has & subject) < (1 if gone else 2):
                    continue
                heading = _plain(line.heading)
                near = {term for term in here if term not in has and (_in(term, title) or _in(term, heading))}
                if gone and (not has & gone or not (has | near) - gone
                             or fact.new and all(_in(term, text) for term in fact.new)):
                    continue                    # another matter, or it already says the new value
                score = (sum(weight[term] * (1.5 if term in gone else 1 if term in subject else 0.5) for term in has)
                         + sum(weight[term] for term in near) / 2)
                if score >= need:
                    found.append((score, path, line.number, line.row if len(line.row) <= SHOWN_CHARS else line.text))
        found.sort(key=lambda item: (-item[0], item[1:]))
        for score, path, number, text in found[:MAX_PER_FACT]:
            if 2 * score >= found[0][0] and score > best.get((path, number), (0.0, ""))[0]:
                best[path, number] = (score, text)

    shown: Counter[str] = Counter()
    chosen: list[tuple[str, int, str]] = []
    for (path, number), (_score, text) in sorted(best.items(), key=lambda item: (-item[1][0], item[0])):
        if shown[path] < MAX_SHOWN_PER_NOTE and len(chosen) < MAX_SHOWN:
            shown[path] += 1
            chosen.append((path, number, text))
    return chosen


def message(found: Iterable[tuple[str, int, str]], hidden: Callable[[str], bool]) -> str:
    """The hint that the commit check prints; hidden says whether a line may not be shown."""
    rows = ["이번에 바뀐 내용과 같은 일을 적은 줄이 다른 곳에 남아 있다. 지금 상태를 적은 줄이 틀리게 됐으면 고쳐서 "
            "다시 커밋하고, 아직 맞거나 지난 기록이면 그대로 둔다."]
    for path, number, text in found:
        if hidden(text):
            text = "(비밀 값으로 보이는 글이 있어 싣지 않음)"
        text = "".join(ch if ch.isprintable() else " " for ch in text)
        rows.append(f"  {path}:{number} — {text if len(text) <= SHOWN_CHARS else text[:SHOWN_CHARS - 1] + '…'}")
    return "\n".join(rows)
