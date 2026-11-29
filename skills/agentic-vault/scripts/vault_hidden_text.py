#!/usr/bin/env python3
"""Shared linear-time hidden-markup and invisible-Unicode sanitizer (stdlib only).

Used by ``hooks/session_start.py``, ``vault_doctor.py``, ``vault_recall.py``,
``vault_retrieval.py``, and ``vault_instruction_hygiene.py`` so startup context,
recalled snippets, and instruction hygiene diagnostics enforce the exact same
``O(N)`` defense without mutating any vault file on disk.

Grounded in:
- Trojan Source (USENIX Security 2023), Unicode UTS #39, Bad Characters (IEEE S&P 2022)
- Hidden AI-directed text on GitHub (arXiv:2611.28763v1)
- When Skills Lie: Hidden-Comment Injection in LLM Agents (arXiv:2602.10498v1)
- Cross-Session Attacks via Persistent Artifacts (arXiv:2610.13227),
  Prompt Injection as Role Confusion (arXiv:2603.12277),
  Hidden Prompts in Manuscripts (arXiv:2507.06185)
"""
from __future__ import annotations

from collections import deque
import html
import re


_FENCE_OPEN = re.compile(r" {0,3}(?:(`{3,})[^`]*|(~{3,}).*)")
_FENCE_CLOSE = re.compile(r" {0,3}(`{3,}|~{3,})[ \t]*")

# Invisible smuggling and visual-spoofing code points removed before rendering:
# Unicode Tag block (U+E0000-U+E007F), Variation Selectors Supplement
# (U+E0100-U+E01EF), bidirectional overrides/isolates/marks (U+061C,
# U+200E-U+200F, U+202A-U+202E, U+2066-U+2069), soft hyphen (U+00AD),
# combining grapheme joiner (U+034F), Mongolian vowel separator (U+180E),
# Hangul invisible fillers (U+115F-U+1160, U+3164, U+FFA0), and invisible
# math operators (U+2061-U+2064). Normal emojis (including U+FE0F/U+200D) and
# Hangul syllables are left untouched.
_DANGEROUS_INVISIBLE_RE = re.compile(
    r"[\u00ad\u034f\u061c\u115f\u1160\u180e\u200e\u200f\u202a-\u202e\u2061-\u2064\u2066-\u2069\u3164\uffa0\U000e0000-\U000e007f\U000e0100-\U000e01ef]+"
)
_SAFE_ANCHOR_TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,95}\Z")
_ALWAYS_HIDDEN_TAGS = frozenset({"script", "style", "template"})
_SVG_HIDDEN_META_TAGS = frozenset({"desc", "title", "metadata"})
_SVG_SELF_CLOSING_TAGS = frozenset({"svg"}) | _SVG_HIDDEN_META_TAGS
_HTML_VOID_TAGS = frozenset({
    "area", "base", "br", "col", "embed", "hr", "img",
    "input", "link", "meta", "source", "track", "wbr",
})
_RAW_TEXT_CLOSE_RE = {
    "script": re.compile(r"</script(?=[\s/>])", re.IGNORECASE),
    "style": re.compile(r"</style(?=[\s/>])", re.IGNORECASE),
}
_HTML_TAG_NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,31}")
_HTML_ATTR_RE = re.compile(
    r"""([A-Za-z_:][A-Za-z0-9_.:-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?"""
)
_CSS_ZERO_OPACITY_RE = re.compile(r"(?:0+(?:\.0+)?|\.0+)%?(?:!important)?\Z")
_CSS_ZERO_FONT_RE = re.compile(r"(?:0+(?:\.0+)?|\.0+)(?:[a-z]{1,6}|%)?(?:!important)?\Z")
_HTML_ZERO_DIM_RE = re.compile(r"(?:0+(?:\.0+)?|\.0+)(?:[a-z]{1,6}|%)?\Z")
_BLANK_LINE_RE = re.compile(r"(?:\r\n|\n|\r)[ \t]*(?:\r\n|\n|\r)")
_DELIM_RE = re.compile(r"[<`\\\%]")
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def _strip_invisible_smuggling(text: str) -> str:
    """Remove invisible smuggling and bidi-override characters; leave benign text as the same object."""
    if not text or not _DANGEROUS_INVISIBLE_RE.search(text):
        return text
    return _DANGEROUS_INVISIBLE_RE.sub("", text)


def _unescape_css(value: str) -> str:
    """Decode CSS Syntax Level 3 backslash escapes in guaranteed O(N) time."""
    if "\\" not in value:
        return value
    parts: list[str] = []
    i = 0
    n = len(value)
    while i < n:
        bs = value.find("\\", i)
        if bs == -1:
            parts.append(value[i:])
            break
        parts.append(value[i:bs])
        j = bs + 1
        if j >= n:
            break
        if value[j] in _HEX_DIGITS:
            end_hex = j + 1
            while end_hex < n and end_hex - j < 6 and value[end_hex] in _HEX_DIGITS:
                end_hex += 1
            code = int(value[j:end_hex], 16)
            if 0 < code <= 0x10FFFF and not (0xD800 <= code <= 0xDFFF):
                parts.append(chr(code))
            i = end_hex
            if i < n and value[i] == "\r" and i + 1 < n and value[i + 1] == "\n":
                i += 2
            elif i < n and value[i] in (" ", "\t", "\r", "\n", "\f"):
                i += 1
        elif value[j] in ("\r", "\n", "\f"):
            i = j + 2 if (value[j] == "\r" and j + 1 < n and value[j + 1] == "\n") else j + 1
        else:
            parts.append(value[j])
            i = j + 1
    return "".join(parts)


def _strip_css_comments(value: str) -> str:
    """Strip CSS /* ... */ comments in guaranteed O(N) time; unclosed /* closes at EOF (CSS Syntax L3)."""
    if "/*" not in value:
        return value
    parts: list[str] = []
    i = 0
    n = len(value)
    while i < n:
        start = value.find("/*", i)
        if start == -1:
            parts.append(value[i:])
            break
        parts.append(value[i:start])
        end = value.find("*/", start + 2)
        if end == -1:
            break
        i = end + 2
    return "".join(parts)


def _style_hides_element(style_value: str, *, tag_name: str = "") -> bool:
    """Return True when an inline CSS style hides text (display:none, visibility:hidden/collapse, opacity:0, font-size:0, or zero-size <svg>)."""
    cleaned = _unescape_css(_strip_css_comments(html.unescape(style_value))).lower()
    for decl in cleaned.split(";"):
        if ":" not in decl:
            continue
        prop, raw_val = decl.split(":", 1)
        prop = prop.strip()
        val = "".join(raw_val.split())
        if prop == "display" and (val == "none" or val == "none!important"):
            return True
        if prop == "visibility" and val in ("hidden", "hidden!important", "collapse", "collapse!important"):
            return True
        if prop == "opacity" and _CSS_ZERO_OPACITY_RE.fullmatch(val):
            return True
        if prop == "font-size" and _CSS_ZERO_FONT_RE.fullmatch(val):
            return True
        if tag_name == "svg" and prop in ("width", "height") and _CSS_ZERO_FONT_RE.fullmatch(val):
            return True
    return False


class _TagScanner:
    """Amortized O(N) HTML tag-end scanner using monotonic delimiter cursors and dead-state memoization."""

    __slots__ = ("text", "limit", "dead_states", "dead_until", "next_gt", "next_dq", "next_sq")

    def __init__(self, text: str, limit: int) -> None:
        self.text = text
        self.limit = -1
        self.dead_states: set[tuple[int, str]] = set()
        self.dead_until = -1
        self.next_gt = -1
        self.next_dq = -1
        self.next_sq = -1
        self.set_limit(limit, 0)

    def set_limit(self, limit: int, start: int) -> None:
        if limit == self.limit:
            return
        self.limit = limit
        self.dead_states.clear()
        self.dead_until = -1
        self.next_gt = self.text.find(">", start, limit)
        self.next_dq = self.text.find('"', start, limit)
        self.next_sq = self.text.find("'", start, limit)

    def find_tag_end(self, scan_from: int) -> int:
        if scan_from <= self.dead_until or self.next_gt == -1:
            return -1
        text = self.text
        limit = self.limit
        if self.next_gt < scan_from:
            self.next_gt = text.find(">", scan_from, limit)
            if self.next_gt == -1:
                self.dead_until = limit
                return -1
        gt = self.next_gt
        if self.next_dq != -1 and self.next_dq < scan_from:
            self.next_dq = text.find('"', scan_from, limit)
        if self.next_sq != -1 and self.next_sq < scan_from:
            self.next_sq = text.find("'", scan_from, limit)
        dq = self.next_dq if (self.next_dq != -1 and self.next_dq < gt) else -1
        sq = self.next_sq if (self.next_sq != -1 and self.next_sq < gt) else -1
        if dq == -1 and sq == -1:
            return gt

        if dq != -1 and (sq == -1 or dq < sq):
            first_q, quote = dq, '"'
        else:
            first_q, quote = sq, "'"
        first_state = (first_q, quote)
        if first_state in self.dead_states:
            self.dead_until = first_q
            return -1

        visited: list[tuple[int, str]] = [first_state]
        pos = first_q + 1
        cur_gt = gt
        cur_dq = self.next_dq
        cur_sq = self.next_sq
        while pos < limit:
            if quote:
                if quote == '"':
                    if cur_dq != -1 and cur_dq < pos:
                        cur_dq = text.find('"', pos, limit)
                    q_end = cur_dq
                else:
                    if cur_sq != -1 and cur_sq < pos:
                        cur_sq = text.find("'", pos, limit)
                    q_end = cur_sq
                if q_end == -1:
                    self.dead_states.update(visited)
                    self.dead_until = first_q
                    return -1
                pos = q_end + 1
                quote = ""
            else:
                if cur_gt < pos:
                    cur_gt = text.find(">", pos, limit)
                    if cur_gt == -1:
                        self.dead_states.update(visited)
                        self.dead_until = first_q
                        return -1
                if cur_dq != -1 and cur_dq < pos:
                    cur_dq = text.find('"', pos, limit)
                if cur_sq != -1 and cur_sq < pos:
                    cur_sq = text.find("'", pos, limit)
                dq2 = cur_dq if (cur_dq != -1 and cur_dq < cur_gt) else -1
                sq2 = cur_sq if (cur_sq != -1 and cur_sq < cur_gt) else -1
                if dq2 == -1 and sq2 == -1:
                    return cur_gt
                if dq2 != -1 and (sq2 == -1 or dq2 < sq2):
                    q_state = (dq2, '"')
                    if q_state in self.dead_states:
                        self.dead_states.update(visited)
                        self.dead_until = first_q
                        return -1
                    visited.append(q_state)
                    pos = dq2 + 1
                    quote = '"'
                else:
                    q_state = (sq2, "'")
                    if q_state in self.dead_states:
                        self.dead_states.update(visited)
                        self.dead_until = first_q
                        return -1
                    visited.append(q_state)
                    pos = sq2 + 1
                    quote = "'"
        self.dead_states.update(visited)
        self.dead_until = first_q
        return -1


def _is_html_self_closing(attrs: str) -> bool:
    """Return True iff the trailing '/' in HTML/SVG attributes sets the HTML5 self-closing flag."""
    if not attrs or attrs[-1] != "/":
        return False
    state = 0
    for ch in attrs:
        if state == 0 or state == 8:
            if ch.isspace():
                state = 0
            elif ch == "/":
                state = 8
            else:
                state = 1
        elif state == 1:
            if ch.isspace():
                state = 2
            elif ch == "/":
                state = 8
            elif ch == "=":
                state = 3
        elif state == 2:
            if ch.isspace():
                pass
            elif ch == "/":
                state = 8
            elif ch == "=":
                state = 3
            else:
                state = 1
        elif state == 3:
            if ch.isspace():
                pass
            elif ch == '"':
                state = 4
            elif ch == "'":
                state = 5
            else:
                state = 6
        elif state == 4:
            if ch == '"':
                state = 7
        elif state == 5:
            if ch == "'":
                state = 7
        elif state == 6:
            if ch.isspace():
                state = 0
        else:
            if ch.isspace():
                state = 0
            elif ch == "/":
                state = 8
            else:
                state = 1
    return state == 8


def _is_hidden_open_tag(tag_name: str, attrs: str) -> bool:
    if tag_name in _ALWAYS_HIDDEN_TAGS:
        return True
    stripped_attrs = attrs.rstrip()
    if not stripped_attrs:
        return False
    attrs_end = len(stripped_attrs)
    for match in _HTML_ATTR_RE.finditer(stripped_attrs):
        attr_name = match.group(1).lower()
        if attr_name == "hidden":
            return True
        if attr_name == "style":
            style_val = next((g for g in match.groups()[1:] if g is not None), "")
            if match.group(4) is not None and match.end() == attrs_end:
                style_val = style_val.rstrip("/")
            if _style_hides_element(style_val, tag_name=tag_name):
                return True
        if tag_name == "svg" and attr_name in ("width", "height"):
            dim_val = next((g for g in match.groups()[1:] if g is not None), "")
            if match.group(4) is not None and match.end() == attrs_end:
                dim_val = dim_val.rstrip("/")
            cleaned_dim = "".join(html.unescape(dim_val).lower().split())
            if cleaned_dim and _HTML_ZERO_DIM_RE.fullmatch(cleaned_dim):
                return True
    return False


def _line_end(text: str, pos: int) -> tuple[int, int]:
    """Return (eol_index, next_line_start) for the line containing pos (LF, CRLF, or bare CR)."""
    n = len(text)
    nl = text.find("\n", pos)
    cr = text.find("\r", pos)
    if cr != -1 and (nl == -1 or cr < nl):
        if cr + 1 < n and text[cr + 1] == "\n":
            return cr, cr + 2
        return cr, cr + 1
    if nl == -1:
        return n, n
    return nl, nl + 1


def _count_line_breaks(text: str, start_idx: int, end_idx: int) -> int:
    """Count logical line breaks (LF, CRLF, or bare CR) in text[start_idx:end_idx]."""
    if end_idx <= start_idx:
        return 0
    return (
        text.count("\n", start_idx, end_idx)
        + text.count("\r", start_idx, end_idx)
        - text.count("\r\n", start_idx, end_idx)
    )


def _consume_md_title(text: str, start: int) -> int:
    """Parse a CommonMark §4.7 delimited link title starting at 'start'; return index after closing line or -1."""
    n = len(text)
    if start >= n or text[start] not in ('"', "'", "("):
        return -1
    opener = text[start]
    closer = ")" if opener == "(" else opener
    i = start + 1
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "\n":
            j = i + 1
            while j < n and text[j] in (" ", "\t"):
                j += 1
            if j < n and text[j] in ("\r", "\n"):
                return -1
            i += 1
            continue
        if opener == "(" and ch == "(":
            return -1
        if ch == closer:
            j = i + 1
            while j < n and text[j] in (" ", "\t"):
                j += 1
            if j == n:
                return n
            if text[j] == "\r" and j + 1 < n and text[j + 1] == "\n":
                return j + 2
            if text[j] == "\n":
                return j + 1
            return -1
        i += 1
    return -1


def _consume_hidden_md_ref(text: str, pos: int) -> int:
    """Consume a CommonMark §4.7 link-reference definition with a hidden destination (#, #frag, <>, <#...>)."""
    n = len(text)
    cur = pos
    spaces = 0
    while cur < n and spaces < 3 and text[cur] in (" ", "\t"):
        cur += 1
        spaces += 1
    if cur >= n or text[cur] != "[":
        return -1

    cur += 1
    label_start = cur
    close_bracket = -1
    while cur < n and cur - label_start <= 999:
        ch = text[cur]
        if ch == "\\":
            cur += 2
            continue
        if ch == "[":
            return -1
        if ch == "]":
            close_bracket = cur
            break
        if ch == "\n":
            j = cur + 1
            while j < n and text[j] in (" ", "\t"):
                j += 1
            if j < n and text[j] in ("\r", "\n"):
                return -1
        cur += 1
    if close_bracket == -1 or close_bracket + 1 >= n or text[close_bracket + 1] != ":":
        return -1

    cur = close_bracket + 2
    while cur < n and text[cur] in (" ", "\t"):
        cur += 1
    if cur < n and text[cur] in ("\r", "\n"):
        if text[cur] == "\r" and cur + 1 < n and text[cur + 1] == "\n":
            cur += 2
        else:
            cur += 1
        while cur < n and text[cur] in (" ", "\t"):
            cur += 1
    if cur >= n or text[cur] in ("\r", "\n"):
        return -1

    if text[cur] == "<":
        dest_start = cur + 1
        j = dest_start
        while j < n and text[j] not in (">", "\r", "\n"):
            if text[j] == "\\":
                j += 2
                continue
            if text[j] == "<":
                return -1
            j += 1
        if j >= n or text[j] != ">":
            return -1
        dest = text[dest_start:j]
        if dest != "" and not dest.startswith("#"):
            return -1
        cur = j + 1
    elif text[cur] == "#":
        while cur < n and text[cur] not in (" ", "\t", "\r", "\n"):
            cur += 1
    else:
        return -1

    ws_start = cur
    while cur < n and text[cur] in (" ", "\t"):
        cur += 1
    if cur == n:
        return n
    if text[cur] in ("\r", "\n"):
        next_line = cur + 2 if (text[cur] == "\r" and cur + 1 < n and text[cur + 1] == "\n") else cur + 1
        t_cur = next_line
        while t_cur < n and text[t_cur] in (" ", "\t"):
            t_cur += 1
        if t_cur < n and text[t_cur] in ('"', "'", "("):
            title_end = _consume_md_title(text, t_cur)
            if title_end != -1:
                return title_end
        return next_line

    if cur > ws_start and text[cur] in ('"', "'", "("):
        title_end = _consume_md_title(text, cur)
        if title_end != -1:
            return title_end
    if cur > ws_start:
        _, next_line = _line_end(text, cur)
        return next_line
    return -1


def _consume_hidden_element(
    text: str,
    start: int,
    tname: str,
    hidden_scanner: _TagScanner,
) -> int:
    """Consume the body and matching closing tag of a hidden HTML element in guaranteed O(N) time."""
    n = len(text)
    raw_close = _RAW_TEXT_CLOSE_RE.get(tname)
    if raw_close is not None:
        m = raw_close.search(text, start)
        if m is None:
            return n
        gt = text.find(">", m.end())
        return n if gt == -1 else gt + 1

    depth = 1
    pos = start
    while pos < n and depth > 0:
        lt = text.find("<", pos)
        if lt == -1:
            return n
        if text.startswith("<!--", lt):
            if text.startswith("<!-->", lt):
                pos = lt + 5
                continue
            if text.startswith("<!--->", lt):
                pos = lt + 6
                continue
            cend = text.find("-->", lt + 4)
            if cend == -1:
                return n
            pos = cend + 3
            continue
        if lt + 1 < n and text[lt + 1] == "/":
            m_close = _HTML_TAG_NAME_RE.match(text, lt + 2)
            if (
                m_close is not None
                and m_close.group(0).lower() == tname
                and m_close.end() < n
                and (text[m_close.end()] in ">/" or text[m_close.end()].isspace())
            ):
                gt = text.find(">", m_close.end())
                if gt == -1:
                    return n
                depth -= 1
                pos = gt + 1
                continue
        m_open = _HTML_TAG_NAME_RE.match(text, lt + 1)
        if (
            m_open is not None
            and m_open.end() < n
            and (text[m_open.end()] in ">/" or text[m_open.end()].isspace())
        ):
            tag_end = hidden_scanner.find_tag_end(m_open.end())
            if tag_end != -1:
                nested_name = m_open.group(0).lower()
                nested_raw = _RAW_TEXT_CLOSE_RE.get(nested_name)
                if nested_raw is not None:
                    m_end = nested_raw.search(text, tag_end + 1)
                    if m_end is None:
                        return n
                    gt = text.find(">", m_end.end())
                    pos = n if gt == -1 else gt + 1
                    continue
                if nested_name == tname and nested_name not in _HTML_VOID_TAGS:
                    if not (
                        nested_name in _SVG_SELF_CLOSING_TAGS
                        and _is_html_self_closing(text[m_open.end():tag_end])
                    ):
                        depth += 1
                pos = tag_end + 1
                continue
        pos = lt + 1
    return pos


def _index_line_backticks(text: str, start: int, end: int) -> dict[int, deque[int]]:
    """Pre-index all backtick runs on text[start:end] in a single O(len) pass."""
    runs: dict[int, deque[int]] = {}
    i = start
    while i < end:
        k = text.find("`", i, end)
        if k == -1:
            break
        k2 = k + 1
        while k2 < end and text[k2] == "`":
            k2 += 1
        runs.setdefault(k2 - k, deque()).append(k)
        i = k2
    return runs


def _strip_hidden_markup(text: str, *, preserve_lines: bool = False) -> str:
    """Strip non-rendered HTML/Obsidian comments, hidden Markdown link-ref comments, and hidden HTML/SVG elements.

    Runs in guaranteed O(N) time and never mutates files on disk. When
    ``preserve_lines=True``, stripped spans emit one ``\\n`` per removed newline
    and emptied lines keep their line break so 1-based line numbers remain aligned
    with the source note (used for ``vault_recall.py`` / ``vault_retrieval.py``
    source-line attribution).
    """
    if not text or ("<!--" not in text and "]:" not in text and "<" not in text and "%%" not in text):
        return text

    n = len(text)
    out: list[str] = []
    line_buf: list[str] = []
    line_had_strip = False
    line_orig_nonempty = False
    changed = False
    svg_depth = 0
    close_svg_next_gt = -1
    last_close_svg_gt = -1

    blank_limit = -1
    top_scanner = _TagScanner(text, 0)
    full_scanner = _TagScanner(text, n)

    cur_eol = -1
    bt_line_eol = -1
    bt_runs: dict[int, deque[int]] = {}

    def _flush_line(ending: str) -> None:
        nonlocal line_had_strip, line_orig_nonempty
        rebuilt = "".join(line_buf)
        if line_had_strip and not preserve_lines:
            if not (line_orig_nonempty and not rebuilt.strip()):
                out.append(rebuilt + ending)
        else:
            # Guard against bare CR in previous chunk fusing with a leading LF after stripping.
            if (
                preserve_lines
                and not rebuilt
                and ending.startswith("\n")
                and out
                and out[-1].endswith("\r")
            ):
                out[-1] = out[-1][:-1] + "\n"
            out.append(rebuilt + ending)
        line_buf.clear()
        line_had_strip = False
        line_orig_nonempty = False

    def _preserve_newlines(start_idx: int, end_idx: int) -> None:
        if not preserve_lines or end_idx <= start_idx:
            return
        nl_count = _count_line_breaks(text, start_idx, end_idx)
        if nl_count:
            _flush_line("\n" * nl_count)

    i = 0
    while i < n:
        at_line_start = not line_buf and not line_had_strip and (i == 0 or text[i - 1] in ("\n", "\r"))
        if at_line_start:
            eol, next_line = _line_end(text, i)
            cur_eol = eol
            line = text[i:eol]

            open_m = _FENCE_OPEN.fullmatch(line)
            if open_m:
                token = open_m.group(1) or open_m.group(2)
                fence_char = token[0]
                fence_len = len(token)
                out.append(text[i:next_line])
                i = next_line
                while i < n:
                    f_eol, f_next = _line_end(text, i)
                    f_line = text[i:f_eol]
                    out.append(text[i:f_next])
                    i = f_next
                    close_m = _FENCE_CLOSE.fullmatch(f_line)
                    if close_m and close_m.group(1)[0] == fence_char and len(close_m.group(1)) >= fence_len:
                        break
                continue

            ref_end = _consume_hidden_md_ref(text, i)
            if ref_end != -1:
                changed = True
                if preserve_lines:
                    nl_count = _count_line_breaks(text, i, ref_end)
                    if nl_count:
                        if out and out[-1].endswith("\r"):
                            out[-1] = out[-1][:-1] + "\n"
                        out.append("\n" * nl_count)
                i = ref_end
                continue

        ch = text[i]
        if ch == "\n":
            _flush_line("\n")
            i += 1
            continue
        if ch == "\r":
            if i + 1 < n and text[i + 1] == "\n":
                _flush_line("\r\n")
                i += 2
            else:
                _flush_line("\r")
                i += 1
            continue

        if ch == "\\" and i + 1 < n and text[i + 1] in ("\\", "`", "%"):
            line_buf.append(text[i:i + 2])
            line_orig_nonempty = True
            i += 2
            continue

        if ch == "%" and i + 1 < n and text[i + 1] == "%":
            changed = True
            line_had_strip = True
            line_orig_nonempty = True
            end = text.find("%%", i + 2)
            if end == -1:
                _preserve_newlines(i, n)
                i = n
                break
            _preserve_newlines(i, end + 2)
            i = end + 2
            if i > cur_eol:
                cur_eol, _ = _line_end(text, i)
            continue

        if ch == "`":
            if i > cur_eol:
                cur_eol, _ = _line_end(text, i)
            if cur_eol != bt_line_eol:
                bt_runs = _index_line_backticks(text, i, cur_eol)
                bt_line_eol = cur_eol
            j = i + 1
            while j < cur_eol and text[j] == "`":
                j += 1
            run = j - i
            q = bt_runs.get(run)
            close_start = -1
            if q:
                while q and q[0] < j:
                    q.popleft()
                if q:
                    close_start = q.popleft()
            if close_start != -1:
                close_end = close_start + run
                line_buf.append(text[i:close_end])
                line_orig_nonempty = True
                i = close_end
                continue
            line_buf.append(text[i:j])
            line_orig_nonempty = True
            i = j
            continue

        if ch == "<":
            if text.startswith("<!--", i):
                if text.startswith("<!-->", i):
                    changed = True
                    line_had_strip = True
                    line_orig_nonempty = True
                    i += 5
                    continue
                if text.startswith("<!--->", i):
                    changed = True
                    line_had_strip = True
                    line_orig_nonempty = True
                    i += 6
                    continue
                end = text.find("-->", i + 4)
                if end == -1:
                    changed = True
                    line_had_strip = True
                    line_orig_nonempty = True
                    _preserve_newlines(i, n)
                    i = n
                    break
                raw_comment = text[i:end + 3]
                inner_comment = text[i + 4:end].strip()
                if end + 3 > cur_eol:
                    cur_eol, _ = _line_end(text, end + 3)
                trailing = text[end + 3:cur_eol]
                if (
                    "\n" not in raw_comment
                    and "\r" not in raw_comment
                    and _SAFE_ANCHOR_TOKEN_RE.fullmatch(inner_comment)
                    and not trailing.strip()
                ):
                    line_buf.append(raw_comment)
                    line_orig_nonempty = True
                else:
                    changed = True
                    line_had_strip = True
                    line_orig_nonempty = True
                    _preserve_newlines(i, end + 3)
                i = end + 3
                continue

            if svg_depth > 0 and i + 1 < n and text[i + 1] == "/":
                m_close_svg = _HTML_TAG_NAME_RE.match(text, i + 2)
                if (
                    m_close_svg is not None
                    and m_close_svg.group(0).lower() == "svg"
                    and m_close_svg.end() < n
                    and (text[m_close_svg.end()] in ">/" or text[m_close_svg.end()].isspace())
                ):
                    if close_svg_next_gt != -2:
                        if close_svg_next_gt < m_close_svg.end():
                            close_svg_next_gt = text.find(">", m_close_svg.end())
                            if close_svg_next_gt == -1:
                                close_svg_next_gt = -2
                        if close_svg_next_gt != -2 and close_svg_next_gt > last_close_svg_gt:
                            last_close_svg_gt = close_svg_next_gt
                            svg_depth -= 1

            m_open = _HTML_TAG_NAME_RE.match(text, i + 1)
            if (
                m_open is not None
                and m_open.end() < n
                and (text[m_open.end()] in ">/" or text[m_open.end()].isspace())
            ):
                tname = m_open.group(0).lower()
                if tname in _RAW_TEXT_CLOSE_RE:
                    tag_end = full_scanner.find_tag_end(m_open.end())
                else:
                    if i >= blank_limit:
                        blank_m = _BLANK_LINE_RE.search(text, i)
                        blank_limit = blank_m.start() if blank_m is not None else n
                        top_scanner.set_limit(blank_limit, i)
                    tag_end = top_scanner.find_tag_end(m_open.end())
                if tag_end != -1:
                    attrs = text[m_open.end():tag_end]
                    is_svg_tag = tname == "svg" or (svg_depth > 0 and tname in _SVG_HIDDEN_META_TAGS)
                    is_svg_self_closing = is_svg_tag and _is_html_self_closing(attrs)
                    if _is_hidden_open_tag(tname, attrs) or (
                        svg_depth > 0 and tname in _SVG_HIDDEN_META_TAGS
                    ):
                        changed = True
                        line_had_strip = True
                        line_orig_nonempty = True
                        if tname in _HTML_VOID_TAGS or is_svg_self_closing:
                            end_idx = tag_end + 1
                        else:
                            end_idx = _consume_hidden_element(text, tag_end + 1, tname, full_scanner)
                        _preserve_newlines(i, end_idx)
                        i = end_idx
                        if i > cur_eol:
                            cur_eol, _ = _line_end(text, i)
                        continue
                    if tname == "svg" and not is_svg_self_closing:
                        svg_depth += 1
                    segment = text[i:tag_end + 1]
                    if "\n" not in segment and "\r" not in segment:
                        line_buf.append(segment)
                        line_orig_nonempty = True
                    else:
                        parts = segment.splitlines(keepends=True)
                        for part in parts[:-1]:
                            if part.endswith("\r\n"):
                                line_buf.append(part[:-2])
                                line_orig_nonempty = True
                                _flush_line("\r\n")
                            elif part.endswith("\n"):
                                line_buf.append(part[:-1])
                                line_orig_nonempty = True
                                _flush_line("\n")
                            elif part.endswith("\r"):
                                line_buf.append(part[:-1])
                                line_orig_nonempty = True
                                _flush_line("\r")
                            else:
                                line_buf.append(part)
                                line_orig_nonempty = True
                        last_part = parts[-1]
                        line_buf.append(last_part)
                        if last_part.strip():
                            line_orig_nonempty = True
                    i = tag_end + 1
                    continue

        if i > cur_eol:
            cur_eol, _ = _line_end(text, i)
        m_delim = _DELIM_RE.search(text, i + 1, cur_eol)
        nxt = m_delim.start() if m_delim is not None else cur_eol
        chunk = text[i:nxt]
        line_buf.append(chunk)
        if not line_orig_nonempty and chunk.strip():
            line_orig_nonempty = True
        i = nxt

    if line_buf or line_had_strip:
        _flush_line("")

    return "".join(out) if changed else text


def sanitize_hidden_text(text: str, *, preserve_lines: bool = False) -> str:
    """Strip invisible smuggling characters and non-rendered hidden markup in O(N) time."""
    if not text:
        return text
    cleaned = _strip_invisible_smuggling(text)
    return _strip_hidden_markup(cleaned, preserve_lines=preserve_lines)


def sanitize_markdown_body(text: str, *, preserve_lines: bool = True) -> str:
    """Sanitize invisible smuggling and hidden non-rendered markup across the whole note in O(N) time.

    Applies line-preserving hidden-markup sanitization consistently across both YAML
    frontmatter and Markdown body (matching ``hooks/session_start.py`` and
    ``detect_hidden_text()``) while leaving benign YAML frontmatter and regular
    Markdown prose byte-identical.
    """
    if not text:
        return text
    cleaned = _strip_invisible_smuggling(text)
    return _strip_hidden_markup(cleaned, preserve_lines=preserve_lines)


def detect_hidden_text(text: str) -> dict[str, object]:
    """Content-free check for invisible smuggling characters or hidden non-rendered markup."""
    if not text:
        return {
            "has_invisible_smuggling": False,
            "has_hidden_markup": False,
            "invisible_runs": 0,
        }
    inv_runs = len(_DANGEROUS_INVISIBLE_RE.findall(text))
    stripped_inv = _strip_invisible_smuggling(text)
    stripped_mk = _strip_hidden_markup(stripped_inv, preserve_lines=True)
    return {
        "has_invisible_smuggling": inv_runs > 0,
        "has_hidden_markup": stripped_mk != stripped_inv,
        "invisible_runs": inv_runs,
    }
