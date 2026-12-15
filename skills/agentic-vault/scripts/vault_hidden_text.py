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
# (U+E0100-U+E01EF), BMP Variation Selectors 1-15 (U+FE00-U+FE0E; U+FE0F emoji
# presentation selector preserved), bidirectional overrides/isolates/marks
# (U+061C, U+200E-U+200F, U+202A-U+202E, U+2066-U+2069), soft hyphen (U+00AD),
# combining grapheme joiner (U+034F), Mongolian vowel separator (U+180E), Hangul
# invisible fillers (U+115F-U+1160, U+3164, U+FFA0), and invisible math
# operators (U+2061-U+2064). Normal emojis (U+FE0F/U+200D), Hangul syllables,
# and ordinary line-break controls (U+200B ZWSP, U+2060 Word Joiner; defused
# separately at SessionStart header-line starts) are left untouched.
_DANGEROUS_INVISIBLE_RE = re.compile(
    r"[\u00ad\u034f\u061c\u115f\u1160\u180e\u200e\u200f\u202a-\u202e\u2061-\u2064\u2066-\u2069\u3164\ufe00-\ufe0e\uffa0\U000e0000-\U000e007f\U000e0100-\U000e01ef]+"
)
# Non-whitespace C0 terminal-spoofing controls (NUL..BS, VT, FF, SO..SUB, FS..US, DEL);
# preserves TAB (\x09), LF (\x0a), and CR (\x0d) for CommonMark line-ending compatibility.
_C0_SPOOF_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f]+")
_BARE_CR_RE = re.compile(r"\r(?!\n)")
_C1_CTRL_CHARS = ("\x90", "\x98", "\x9b", "\x9d", "\x9e", "\x9f")
_CM_BS_UNESCAPE_RE = re.compile(r"\\([!\"#$%&'()*+,\-./:;<=>?@\[\\\]^_`{|}~])")
_EXTERNAL_URL_SCHEMES = ("http://", "https://", "//")
_DANGEROUS_URI_SCHEMES = ("javascript:", "vbscript:", "data:")
_SAFE_ANCHOR_TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,95}\Z")
_ALWAYS_HIDDEN_TAGS = frozenset({"script", "style", "template", "noscript"})
_SVG_HIDDEN_META_TAGS = frozenset({"desc", "title", "metadata"})
_SVG_SELF_CLOSING_TAGS = frozenset({"svg"}) | _SVG_HIDDEN_META_TAGS
_FOREIGN_ROOT_TAGS = frozenset({"svg", "math"})
_SVG_HTML_INTEGRATION_TAGS = frozenset({"foreignobject", "desc", "title"})
_MATH_TEXT_INTEGRATION_TAGS = frozenset({"mi", "mo", "mn", "ms", "mtext"})
_MATH_FOREIGN_REENTRY_TAGS = frozenset({"mglyph", "malignmark"})
_HTML5_FOREIGN_BREAKOUT_END_TAGS = frozenset({"br", "p"})
_RCDATA_NON_HIDDEN_TAGS = frozenset({"textarea", "title", "xmp", "iframe", "noembed", "noframes"})
_HTML5_FOREIGN_BREAKOUT_TAGS = frozenset({
    "b", "big", "blockquote", "body", "br", "center", "code", "dd", "div", "dl", "dt",
    "em", "embed", "h1", "h2", "h3", "h4", "h5", "h6", "head", "hr", "i", "img", "li",
    "listing", "menu", "meta", "nobr", "ol", "p", "pre", "ruby", "s", "small", "span",
    "strong", "strike", "sub", "sup", "table", "tt", "u", "ul", "var",
})


def _is_math_integration_point(tname: str, attrs: str) -> bool:
    """True per WHATWG HTML5 §13.2.6.5 for MathML text integration points and HTML-encoded annotation-xml."""
    if tname in _MATH_TEXT_INTEGRATION_TAGS:
        return True
    if tname == "annotation-xml":
        for name, val, unquoted_at_end in _iter_html_attrs(attrs):
            if name == "encoding":
                clean_val = val[:-1] if (unquoted_at_end and val.endswith("/")) else val
                if html.unescape(clean_val).strip().lower() in ("text/html", "application/xhtml+xml"):
                    return True
    return False


def _is_foreign_breakout_start(tname: str, attrs: str) -> bool:
    """True per WHATWG HTML5 §13.2.6.5 for HTML start tags that break out of raw SVG/MathML foreign content."""
    if tname in _HTML5_FOREIGN_BREAKOUT_TAGS:
        return True
    if tname == "font":
        for name, _, _ in _iter_html_attrs(attrs):
            if name in ("color", "face", "size"):
                return True
    return False
_HTML_VOID_TAGS = frozenset({
    "area", "base", "br", "col", "embed", "hr", "img",
    "input", "link", "meta", "source", "track", "wbr",
})
_RAW_TEXT_CLOSE_RE = {
    "script": re.compile(r"</script(?=[\s/>])", re.IGNORECASE),
    "style": re.compile(r"</style(?=[\s/>])", re.IGNORECASE),
    "textarea": re.compile(r"</textarea(?=[\s/>])", re.IGNORECASE),
    "title": re.compile(r"</title(?=[\s/>])", re.IGNORECASE),
    "xmp": re.compile(r"</xmp(?=[\s/>])", re.IGNORECASE),
    "iframe": re.compile(r"</iframe(?=[\s/>])", re.IGNORECASE),
    "noembed": re.compile(r"</noembed(?=[\s/>])", re.IGNORECASE),
    "noframes": re.compile(r"</noframes(?=[\s/>])", re.IGNORECASE),
    "noscript": re.compile(r"</noscript(?=[\s/>])", re.IGNORECASE),
}
_HTML_TAG_NAME_RE = re.compile(r"[A-Za-z][^\t\n\f\r />]*")
_CM_LINE_SPLIT_RE = re.compile(r"[^\r\n]*(?:\r\n|\n|\r)|[^\r\n]+")
_HTML_ATTR_RE = re.compile(
    r"""(=[^\s/=<>]*|[^\s/=<>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?"""
)
_CSS_ZERO_OPACITY_RE = re.compile(r"(?:0+(?:\.0+)?|\.0+)%?(?:!important)?\Z")
_CSS_ZERO_FONT_RE = re.compile(r"(?:0+(?:\.0+)?|\.0+)(?:[a-z]{1,6}|%)?(?:!important)?\Z")
_HTML_ZERO_DIM_RE = re.compile(r"(?:0+(?:\.0+)?|\.0+)(?:[a-z]{1,6}|%)?\Z")
_CSS_NUM_UNIT_RE = re.compile(
    r"([+-]?(?:\d+(?:\.\d+)?|\.\d+)(?:e[+-]?\d+)?)([a-z]{1,6}|%)?(?:!important)?\Z"
)
_CSS_ABS_PX_SCALE = {
    "px": 1.0,
    "in": 96.0,
    "cm": 96.0 / 2.54,
    "mm": 96.0 / 25.4,
    "q": 96.0 / 101.6,
    "pt": 96.0 / 72.0,
    "pc": 16.0,
}
_CSS_COLOR_FUNCS = (
    "rgba(", "hsla(", "rgb(", "hsl(", "hwb(", "lab(", "lch(", "oklab(", "oklch(", "color(",
)
_CSS_ZERO_HEX_ALPHA_RE = re.compile(r"#(?:[0-9a-f]{3}0|[0-9a-f]{6}00)\Z")
_CSS_NEG_INDENT_RE = re.compile(r"-(\d+(?:\.\d+)?)(px|pt|pc|em|rem|vw|vh|ch|%)\Z")
_CSS_PCT_RE = re.compile(r"([+-]?(?:\d+(?:\.\d+)?|\.\d+)(?:e[+-]?\d+)?)%\Z")
_YAML_OPEN_DOC_RE = re.compile(
    r"^---(?:[ \t]+(?:(?:![^\s,\[\]{}]+|&[^\s,\[\]{}]+)(?:[ \t]+|$))*(?:[|>](?:[+-]\d?|\d[+-]?)?(?:[ \t]+#.*|[ \t]*)?|[\[{].*|#.*)?|[ \t]*)\Z"
)
_YAML_CLOSE_DOC_RE = re.compile(r"^(---|\.\.\.)(?:[ \t]+#.*|[ \t]*)\Z")
_YAML_PROP_ONLY_RE = re.compile(r"^[ \t]*(?:(?:![^\s,\[\]{}]+|&[^\s,\[\]{}]+)(?:[ \t]+|$))+\Z")
_YAML_BLOCK_SCALAR_RE = re.compile(
    r"(?:^[ \t]*(?:[-?][ \t]+)+|:[ \t]+)(?:(?:![^\s,\[\]{}]+|&[^\s,\[\]{}]+)[ \t]+)*[|>](?:[+-]\d?|\d[+-]?)?[ \t]*(?:#.*)?\Z"
)
_YAML_SOLO_BLOCK_SCALAR_RE = re.compile(
    r"^[ \t]*(?:(?:![^\s,\[\]{}]+|&[^\s,\[\]{}]+)[ \t]+)*[|>](?:[+-]\d?|\d[+-]?)?[ \t]*(?:#.*)?\Z"
)
_PRE_CLOSE_RE = re.compile(r"</pre(?=[\s/>])", re.IGNORECASE)
_TEXTAREA_CLOSE_RE = re.compile(r"</textarea(?=[\s/>])", re.IGNORECASE)
_CM_TYPE1_TAGS = frozenset({"script", "style", "pre", "textarea"})
_CM_TYPE1_NAME_MAX = max(len(_name) for _name in _CM_TYPE1_TAGS)
# What ends a CommonMark HTML block of types 2 to 5 on the line where it stands.
_CM_BLOCK_CLOSE_MARKS = {2: "-->", 3: "?>", 4: ">", 5: "]]>"}
_CM_TYPE1_START_RE = re.compile(r"<(?:pre|script|style|textarea)(?:[\s>]|$)", re.IGNORECASE)
_CM_TYPE1_END_RE = re.compile(r"</(?:pre|script|style|textarea)>", re.IGNORECASE)
_CM_TYPE4_START_RE = re.compile(r"<![A-Za-z]")
_CM_TYPE6_START_RE = re.compile(
    r"</?(?:address|article|aside|base|basefont|blockquote|body|caption|center|col|colgroup|"
    r"dd|details|dialog|dir|div|dl|dt|fieldset|figcaption|figure|footer|form|frame|frameset|"
    r"h1|h2|h3|h4|h5|h6|head|header|hr|html|iframe|legend|li|link|main|menu|menuitem|"
    r"nav|noframes|ol|optgroup|option|p|param|search|section|summary|table|tbody|td|"
    r"tfoot|th|thead|title|tr|track|ul)(?:[ \t]|/>|>|$)",
    re.IGNORECASE,
)
_CM_ATX_HEADING_RE = re.compile(r"#{1,6}(?:[ \t]|$)")
_CM_THEMATIC_BREAK_RE = re.compile(r"(?:(?:-[ \t]*){3,}|(?:_[ \t]*){3,}|(?:\*[ \t]*){3,})\Z")
_CM_SETEXT_UNDERLINE_RE = re.compile(r"(?:=+|-+)[ \t]*\Z")
_CM_EMPTY_LIST_ITEM_RE = re.compile(r"(?:[*+-]|\d{1,9}[.)])[ \t]*\Z")


def _is_cm_type7_open_or_close(line: str, start: int) -> bool:
    """Return True if line[start:] is a complete CommonMark 4.6 Type-7 open or close tag to EOL in O(len(line))."""
    n = len(line)
    if start + 2 >= n or line[start] != "<":
        return False
    p = start + 1
    is_close = False
    if line[p] == "/":
        is_close = True
        p += 1
    if p >= n or not (line[p].isascii() and line[p].isalpha()):
        return False
    name_start = p
    p += 1
    while p < n and line[p].isascii() and (line[p].isalnum() or line[p] == "-"):
        p += 1
    if line[name_start:p].lower() in _CM_TYPE1_TAGS:
        return False
    if is_close:
        while p < n and line[p] in (" ", "\t"):
            p += 1
        if p >= n or line[p] != ">":
            return False
        p += 1
        while p < n and line[p] in (" ", "\t"):
            p += 1
        return p == n
    # Open tag: zero or more valid CommonMark 6.6 attributes, optional spaces, optional '/', '>', optional spaces to EOL
    while p < n:
        ws_start = p
        while p < n and line[p] in (" ", "\t"):
            p += 1
        if p >= n:
            return False
        if line[p] == ">":
            p += 1
            while p < n and line[p] in (" ", "\t"):
                p += 1
            return p == n
        if line[p] == "/" and p + 1 < n and line[p + 1] == ">":
            p += 2
            while p < n and line[p] in (" ", "\t"):
                p += 1
            return p == n
        if p == ws_start:
            return False
        # Attribute name: [A-Za-z_:][A-Za-z0-9_.:-]*
        c0 = line[p]
        if not (c0.isascii() and (c0.isalpha() or c0 in ("_", ":"))):
            return False
        p += 1
        while p < n and line[p].isascii() and (line[p].isalnum() or line[p] in ("_", ".", ":", "-")):
            p += 1
        # Optional attribute value specification: [ \t]*=[ \t]*(unquoted | 'sq' | "dq")
        q = p
        while q < n and line[q] in (" ", "\t"):
            q += 1
        if q < n and line[q] == "=":
            q += 1
            while q < n and line[q] in (" ", "\t"):
                q += 1
            if q >= n:
                return False
            vq = line[q]
            if vq in ("'", '"'):
                end_q = line.find(vq, q + 1)
                if end_q == -1:
                    return False
                p = end_q + 1
            else:
                v_start = q
                while q < n and not line[q].isspace() and line[q] not in ('"', "'", "=", "<", ">", "`"):
                    q += 1
                if q == v_start:
                    return False
                p = q
    return False
_HTML5_SPECIAL_TAGS = frozenset({
    "address", "applet", "area", "article", "aside", "base", "basefont", "bgsound",
    "blockquote", "body", "br", "button", "caption", "center", "col", "colgroup",
    "dd", "details", "dir", "div", "dl", "dt", "embed", "fieldset", "figcaption",
    "figure", "footer", "form", "frame", "frameset", "h1", "h2", "h3", "h4", "h5",
    "h6", "head", "header", "hgroup", "hr", "html", "iframe", "img", "input",
    "keygen", "li", "link", "listing", "main", "marquee", "menu", "meta", "nav",
    "noembed", "noframes", "noscript", "object", "ol", "p", "param", "plaintext",
    "pre", "script", "search", "section", "select", "source", "style", "summary",
    "table", "tbody", "td", "template", "textarea", "tfoot", "th", "thead",
    "title", "tr", "track", "ul", "wbr", "xmp",
})
_HTML5_SCOPE_BARRIER_TAGS = frozenset({
    "applet", "caption", "html", "marquee", "object", "select", "table", "td", "template", "th",
})
_HTML5_BUTTON_EXTRA_BARRIERS = frozenset({"button"})
_HTML5_LIST_EXTRA_BARRIERS = frozenset({"ol", "ul"})
_HTML5_FORMATTING_TAGS = frozenset({
    "a", "b", "big", "code", "em", "font", "i", "nobr", "s", "small", "strike", "strong", "tt", "u",
})
_HTML5_AFE_MARKERS = frozenset({
    "applet", "caption", "html", "marquee", "object", "td", "template", "th",
})
_HTML5_SELECT_BREAKOUT_TAGS = frozenset({"input", "keygen", "textarea", "select"})
_HTML5_TABLE_INNER_TAGS = frozenset({
    "tbody", "thead", "tfoot", "tr", "td", "th", "caption", "colgroup",
})
_YAML_KEY_LINE_RE = re.compile(r"^[^#\s].*:(?:[ \t]|\Z)")
_MAX_YAML_FRONTMATTER_LINES = 512
_MAX_YAML_FRONTMATTER_CHARS = 65536
_YAML_BLOCK_INDENT_DIGIT_RE = re.compile(r"[|>](?:[+-]?([1-9])|([1-9])[+-]?)[ \t]*(?:#.*)?\Z")
_CM_AUTOLINK_RE = re.compile(
    r"<(?:[A-Za-z][A-Za-z0-9+.-]{1,31}:[^\s<>]*"
    r"|[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*)>"
)
_BLANK_LINE_RE = re.compile(r"(?:\r\n|\n|\r(?!\n))[ \t]*(?:\r\n|\n|\r)")
_DELIM_RE = re.compile(r"[<`\\\%\]]")
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def _strip_terminal_escapes(text: str) -> tuple[str, int]:
    """Strip ANSI CSI/OSC/DCS/APC/PM/SOS/ESC escapes, SGR-8 concealed spans, bare CR, and C0 spoof controls in O(N) time.

    Grounded in CVE-2025-58160 (ANSI escape terminal/log poisoning). Preserves ``\\t``, ``\\n``,
    and Windows CRLF ``\\r\\n`` while normalizing bare ``\\r`` terminal overwrites to ``\\n`` so
    line counts stay aligned.
    """
    if not text:
        return text, 0
    has_bare_cr = ("\r" in text) and (_BARE_CR_RE.search(text) is not None)
    if (
        "\x1b" not in text
        and not any(c1 in text for c1 in _C1_CTRL_CHARS)
        and not has_bare_cr
        and not _C0_SPOOF_RE.search(text)
    ):
        return text, 0

    out: list[str] = []
    n = len(text)
    i = 0
    runs = 0
    concealed = False

    def _sgr_updates_conceal(params: str, current: bool) -> bool:
        if not params:
            return False
        state = current
        toks = params.split(";")
        k = 0
        m_len = len(toks)
        while k < m_len:
            raw_tok = toks[k]
            if ":" in raw_tok:
                head = raw_tok.split(":", 1)[0].lstrip("0") or "0"
                if head in ("38", "48", "58"):
                    k += 1
                    continue
                code = head
            else:
                code = raw_tok.lstrip("0") or "0"
                if code in ("38", "48", "58"):
                    if k + 1 < m_len:
                        mode = toks[k + 1].lstrip("0") or "0"
                        if mode == "5":
                            k += 3
                            continue
                        if mode == "2":
                            k += 5
                            continue
                    k += 1
                    continue
            if code in ("0", "28"):
                state = False
            elif code == "8":
                state = True
            k += 1
        return state

    while i < n:
        ch = text[i]
        if ch == "\n":
            out.append("\n")
            i += 1
            continue
        if ch == "\r":
            if i + 1 < n and text[i + 1] == "\n":
                out.append("\r\n")
                i += 2
            else:
                runs += 1
                out.append("\n")
                i += 1
            continue

        # 7-bit ESC or 8-bit C1 CSI (\x9b), OSC (\x9d), DCS/SOS/PM/APC (\x90/\x98/\x9e/\x9f)
        if ch == "\x1b" or ch in _C1_CTRL_CHARS:
            runs += 1
            if ch == "\x9b" or (ch == "\x1b" and i + 1 < n and text[i + 1] == "["):
                j = i + (1 if ch == "\x9b" else 2)
                p_start = j
                while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                params = text[p_start:j]
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                    final_ch = text[j]
                    j += 1
                    if final_ch == "m":
                        concealed = _sgr_updates_conceal(params, concealed)
                i = j
                continue
            if ch == "\x9d" or (ch == "\x1b" and i + 1 < n and text[i + 1] == "]"):
                j = i + (1 if ch == "\x9d" else 2)
                while j < n and text[j] not in ("\x07", "\x9c", "\r", "\n"):
                    if text[j] == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                        j += 2
                        break
                    j += 1
                else:
                    if j < n and text[j] in ("\x07", "\x9c"):
                        j += 1
                i = j
                continue
            if ch in ("\x90", "\x98", "\x9e", "\x9f") or (
                ch == "\x1b" and i + 1 < n and text[i + 1] in ("P", "X", "^", "_")
            ):
                j = i + (1 if ch != "\x1b" else 2)
                while j < n and text[j] not in ("\x9c", "\r", "\n"):
                    if text[j] == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                        j += 2
                        break
                    j += 1
                else:
                    if j < n and text[j] == "\x9c":
                        j += 1
                i = j
                continue
            if ch == "\x1b" and i + 1 < n and 0x40 <= ord(text[i + 1]) <= 0x5F:
                i += 2
                continue
            i += 1
            continue

        o = ord(ch)
        if (o < 32 and ch not in ("\t", "\n", "\r")) or o == 127:
            runs += 1
            i += 1
            continue

        if not concealed:
            out.append(ch)
        i += 1

    return "".join(out), runs


def _classify_uri_dest(raw_dest: str) -> str:
    """Classify a decoded URI destination as 'dangerous', 'external', or 'safe'."""
    if not raw_dest:
        return "safe"
    trimmed = raw_dest.strip()
    if len(trimmed) >= 2 and trimmed[0] == "<" and trimmed[-1] == ">":
        trimmed = trimmed[1:-1].strip()
    unesc = _CM_BS_UNESCAPE_RE.sub(r"\1", trimmed)
    cleaned = html.unescape(unesc).strip()
    # Strip ASCII control/whitespace before checking scheme to defeat tab/newline splits.
    compact = "".join(ch for ch in cleaned if ord(ch) > 0x20).lower()
    if compact.startswith(_DANGEROUS_URI_SCHEMES):
        return "dangerous"
    if compact.startswith(_EXTERNAL_URL_SCHEMES):
        return "external"
    return "safe"


def _strip_invisible_smuggling(text: str) -> str:
    """Remove invisible smuggling, bidi-override, and ANSI/C0 terminal escape sequences; leave benign text as the same object."""
    if not text:
        return text
    out = _DANGEROUS_INVISIBLE_RE.sub("", text) if _DANGEROUS_INVISIBLE_RE.search(text) else text
    out, _ = _strip_terminal_escapes(out)
    return out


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
    """Strip CSS /* ... */ comments in O(N) time per CSS Syntax L3 (strings, escapes, escaped/bad-url url())."""
    if "/*" not in value:
        return value
    parts: list[str] = []
    ident_buf: list[str] = []
    i = 0
    n = len(value)
    quote = ""
    while i < n:
        ch = value[i]
        if quote:
            if ch == "\\" and i + 1 < n:
                if value[i + 1] == "\r" and i + 2 < n and value[i + 2] == "\n":
                    parts.append(value[i:i + 3])
                    i += 3
                    continue
                parts.append(value[i:i + 2])
                i += 2
                continue
            if ch in ("\n", "\r", "\f"):
                # CSS Syntax L3 §4.3.5: unescaped newline terminates a bad-string token
                quote = ""
                parts.append(ch)
                i += 1
                continue
            if ch == quote:
                quote = ""
            parts.append(ch)
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            # CSS Syntax L3 §4.3.7: decode ident escapes (for \url( / \75rl( / u\rl() while keeping raw bytes)
            j = i + 1
            if value[j] in _HEX_DIGITS:
                end_hex = j + 1
                while end_hex < n and end_hex - j < 6 and value[end_hex] in _HEX_DIGITS:
                    end_hex += 1
                code = int(value[j:end_hex], 16)
                k = end_hex
                if k < n and value[k] == "\r" and k + 1 < n and value[k + 1] == "\n":
                    k += 2
                elif k < n and value[k] in (" ", "\t", "\r", "\n", "\f"):
                    k += 1
                if 0 < code <= 0x10FFFF and not (0xD800 <= code <= 0xDFFF):
                    ident_buf.append(chr(code))
                else:
                    # CSS Syntax L3 §4.3.7: U+0000, surrogates, and >U+10FFFF decode to U+FFFD
                    ident_buf.append("\ufffd")
                if len(ident_buf) > 8:
                    ident_buf = ident_buf[-8:]
                parts.append(value[i:k])
                i = k
                continue
            if value[j] in ("\r", "\n", "\f"):
                # CSS Syntax L3 §4.3.7: backslash + newline is not a valid ident escape
                ident_buf.clear()
            else:
                ident_buf.append(value[j])
                if len(ident_buf) > 8:
                    ident_buf = ident_buf[-8:]
            parts.append(value[i:i + 2])
            i += 2
            continue
        if ch == "(" and "".join(ident_buf).lower() == "url":
            ident_buf.clear()
            parts.append("(")
            k = i + 1
            while k < n and value[k] in (" ", "\t", "\n", "\r", "\f"):
                k += 1
            if k < n and value[k] not in ("'", '"'):
                # CSS Syntax L3 §4.3.6 / §4.3.14: unquoted url(...) and <bad-url-token> consume through unescaped ')'
                while k < n:
                    uc = value[k]
                    if uc == "\\" and k + 1 < n:
                        if value[k + 1] == "\r" and k + 2 < n and value[k + 2] == "\n":
                            k += 3
                        else:
                            k += 2
                        continue
                    if uc == ")":
                        k += 1
                        break
                    k += 1
                parts.append(value[i + 1:k])
                i = k
                continue
            i += 1
            continue
        if ch in ("'", '"'):
            ident_buf.clear()
            quote = ch
            parts.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and value[i + 1] == "*":
            ident_buf.clear()
            end = value.find("*/", i + 2)
            parts.append(" ")
            if end == -1:
                break
            i = end + 2
            continue
        if ch.isalnum() or ch in ("_", "-", "@", "#"):
            ident_buf.append(ch)
            if len(ident_buf) > 8:
                ident_buf = ident_buf[-8:]
        else:
            ident_buf.clear()
        parts.append(ch)
        i += 1
    return "".join(parts)


_CSS_IMPORTANT_SUFFIX_RE = re.compile(r"\s*!\s*important\Z")


def _strip_important(val: str) -> str:
    return val[:-10] if val.endswith("!important") else val


def _strip_important_ws(raw_norm: str) -> str:
    return _CSS_IMPORTANT_SUFFIX_RE.sub("", raw_norm).strip()


def _css_is_zero_opacity(val: str) -> bool:
    """True for CSS3 numeric/percentage opacity <= 0 (0, 0%, -1, 0e0, +0.0, optional !important)."""
    m = _CSS_NUM_UNIT_RE.fullmatch(val)
    if m is None:
        return False
    unit = m.group(2) or ""
    if unit not in ("", "%"):
        return False
    try:
        return float(m.group(1)) <= 0.0
    except ValueError:
        return False


def _css_is_zero_length(val: str) -> bool:
    """True for CSS3 zero length/percentage (0, +0px, -0px, 0e0px, 0%, optional !important)."""
    m = _CSS_NUM_UNIT_RE.fullmatch(val)
    if m is None:
        return False
    try:
        return float(m.group(1)) == 0.0
    except ValueError:
        return False


def _css_color_is_transparent(val_clean: str) -> bool:
    if val_clean == "transparent" or _CSS_ZERO_HEX_ALPHA_RE.fullmatch(val_clean):
        return True
    if val_clean.startswith(_CSS_COLOR_FUNCS) and val_clean.endswith(")"):
        inner = val_clean[val_clean.find("(") + 1:-1]
        if "/" in inner:
            alpha = inner.rsplit("/", 1)[1]
            return _css_is_zero_opacity(alpha)
        parts = inner.split(",")
        if len(parts) == 4 and _css_is_zero_opacity(parts[3]):
            return True
    return False


def _parse_css_clip_length(tok: str) -> tuple[float, str] | None:
    if tok == "auto":
        return None
    m = _CSS_NUM_UNIT_RE.fullmatch(tok)
    if m is None:
        return None
    try:
        val = float(m.group(1))
    except ValueError:
        return None
    unit = m.group(2) or ""
    if val == 0.0:
        return (0.0, "")
    scale = _CSS_ABS_PX_SCALE.get(unit)
    if scale is not None:
        return (val * scale, "px")
    return (val, unit)


def _css_clip_span_empty(start: tuple[float, str] | None, end: tuple[float, str] | None) -> bool:
    if start is None or end is None:
        return False
    v_start, u_start = start
    v_end, u_end = end
    if v_start == 0.0 and v_end == 0.0:
        return True
    if (v_start >= 0.0 and v_end < 0.0) or (v_start > 0.0 and v_end <= 0.0):
        return True
    if u_start == u_end:
        return v_end <= v_start
    return False


def _css_clip_hides(raw_norm: str) -> bool:
    val = _strip_important_ws(raw_norm)
    if not (val.startswith("rect(") and val.endswith(")")):
        return False
    inner = val[5:-1].strip()
    tokens = [tok for tok in re.split(r"[\s,]+", inner) if tok]
    if len(tokens) != 4:
        return False
    # CSS 2.1 §11.1.2: 'auto' for top/left computes to 0; for right/bottom computes to box extent (unknown).
    top = (0.0, "") if tokens[0] == "auto" else _parse_css_clip_length(tokens[0])
    right = _parse_css_clip_length(tokens[1])
    bottom = _parse_css_clip_length(tokens[2])
    left = (0.0, "") if tokens[3] == "auto" else _parse_css_clip_length(tokens[3])
    if all(p == (0.0, "") for p in (top, right, bottom, left)):
        return True
    # CSS 2.1: rect(top, right, bottom, left) is empty when bottom <= top or right <= left
    return _css_clip_span_empty(top, bottom) or _css_clip_span_empty(left, right)


_CSS_CLIP_GEOMETRY_BOXES = frozenset({
    "margin-box",
    "border-box",
    "padding-box",
    "content-box",
    "fill-box",
    "stroke-box",
    "view-box",
})


_SVG_PATH_DRAW_RE = re.compile(r"[lhvcsqta]", re.IGNORECASE)


def _css_clip_path_hides(raw_norm: str) -> bool:
    val = _strip_important_ws(raw_norm)
    # Strip optional leading/trailing CSS Masking L1 <geometry-box> keywords (incl. zero-space inset(100%)border-box)
    while True:
        stripped = False
        parts = val.split(None, 1)
        if len(parts) == 2 and parts[0] in _CSS_CLIP_GEOMETRY_BOXES:
            val = parts[1].strip()
            stripped = True
        else:
            for box in _CSS_CLIP_GEOMETRY_BOXES:
                if val.endswith(box) and len(val) > len(box):
                    prefix = val[:-len(box)]
                    if prefix[-1].isspace() or prefix.rstrip().endswith(")"):
                        val = prefix.strip()
                        stripped = True
                        break
        if not stripped:
            break
    if val.startswith("inset(") and val.endswith(")"):
        inner = val[6:-1].strip()
        head = inner.split("round", 1)[0].strip()
        tokens = head.split()
        if not tokens:
            return False
        pcts: list[float] = []
        for tok in tokens[:4]:
            m = _CSS_PCT_RE.fullmatch(tok)
            pcts.append(float(m.group(1)) if m is not None else 0.0)
        if any(p >= 100.0 for p in pcts):
            return True
        if len(pcts) == 1 and pcts[0] >= 50.0:
            return True
        if len(pcts) == 2 and (pcts[0] >= 50.0 or pcts[1] >= 50.0):
            return True
        if len(pcts) == 3 and (pcts[0] + pcts[2] >= 100.0 or pcts[1] >= 50.0):
            return True
        if len(pcts) == 4 and (pcts[0] + pcts[2] >= 100.0 or pcts[1] + pcts[3] >= 100.0):
            return True
    elif val.startswith("rect(") and val.endswith(")"):
        inner = val[5:-1].strip().split("round", 1)[0].strip()
        tokens = [tok for tok in re.split(r"[\s,]+", inner) if tok]
        if len(tokens) == 4:
            # CSS Shapes L1: rect(top right bottom left) -> auto is 0 for top/left and 100% for right/bottom.
            top = (0.0, "") if tokens[0] == "auto" else _parse_css_clip_length(tokens[0])
            right = (100.0, "%") if tokens[1] == "auto" else _parse_css_clip_length(tokens[1])
            bottom = (100.0, "%") if tokens[2] == "auto" else _parse_css_clip_length(tokens[2])
            left = (0.0, "") if tokens[3] == "auto" else _parse_css_clip_length(tokens[3])
            if all(p == (0.0, "") for p in (top, right, bottom, left)):
                return True
            if _css_clip_span_empty(top, bottom) or _css_clip_span_empty(left, right):
                return True
    elif val.startswith("xywh(") and val.endswith(")"):
        inner = val[5:-1].strip().split("round", 1)[0].strip()
        tokens = inner.split()
        if len(tokens) == 4:
            x = _parse_css_clip_length(tokens[0])
            y = _parse_css_clip_length(tokens[1])
            w = _parse_css_clip_length(tokens[2])
            h = _parse_css_clip_length(tokens[3])
            if (w is not None and w[0] <= 0.0) or (h is not None and h[0] <= 0.0):
                return True
            if (x is not None and x[1] == "%" and x[0] >= 100.0) or (y is not None and y[1] == "%" and y[0] >= 100.0):
                return True
            if (x is not None and w is not None and x[1] == w[1] and x[0] + w[0] <= 0.0):
                return True
            if (y is not None and h is not None and y[1] == h[1] and y[0] + h[0] <= 0.0):
                return True
    elif val.startswith("path(") and val.endswith(")"):
        inner = val[5:-1].strip()
        if "," in inner:
            lead, rest = inner.split(",", 1)
            if lead.strip() in ("nonzero", "evenodd"):
                inner = rest.strip()
        if len(inner) >= 2 and inner[0] in ("'", '"') and inner[-1] == inner[0]:
            d_str = inner[1:-1].strip()
            if not d_str or _SVG_PATH_DRAW_RE.search(d_str) is None:
                return True
    elif val.startswith("circle(") and val.endswith(")"):
        inner = val[7:-1].strip()
        radius = inner.split("at", 1)[0].strip()
        if radius and _css_is_zero_length(radius):
            return True
    elif val.startswith("ellipse(") and val.endswith(")"):
        inner = val[8:-1].strip()
        radii = inner.split("at", 1)[0].strip().split()
        if radii and any(_css_is_zero_length(r) for r in radii[:2]):
            return True
    elif val.startswith("polygon(") and val.endswith(")"):
        inner = val[8:-1].strip()
        pts = [p.strip() for p in inner.split(",") if p.strip()]
        if pts and pts[0] in ("nonzero", "evenodd"):
            pts = pts[1:]
        if not pts:
            return False
        if len(pts) < 3:
            return True
        canon_pts: list[tuple[object, ...]] = []
        parsed_xy: list[tuple[tuple[float, str], tuple[float, str]]] = []
        all_parsed_2d = True
        for pt in pts:
            coords = pt.split()
            canon_coords = []
            for coord in coords:
                parsed = _parse_css_clip_length(coord)
                canon_coords.append(parsed if parsed is not None else coord)
            canon_pts.append(tuple(canon_coords))
            if (
                len(canon_coords) == 2
                and isinstance(canon_coords[0], tuple)
                and isinstance(canon_coords[1], tuple)
            ):
                parsed_xy.append((canon_coords[0], canon_coords[1]))
            else:
                all_parsed_2d = False
        if len(set(canon_pts)) < 3:
            return True
        if all(len(p) == 2 for p in canon_pts):
            if len({p[0] for p in canon_pts}) < 2 or len({p[1] for p in canon_pts}) < 2:
                return True
        if all_parsed_2d and len(parsed_xy) >= 3:
            x_units = {px[1] for px, _ in parsed_xy if px[0] != 0.0}
            y_units = {py[1] for _, py in parsed_xy if py[0] != 0.0}
            if len(x_units) <= 1 and len(y_units) <= 1:
                # Exact O(N) collinearity test (catches degenerate line polygons without false-positiving on bowties)
                x0, y0 = parsed_xy[0][0][0], parsed_xy[0][1][0]
                x1, y1 = x0, y0
                for px_i, py_i in parsed_xy[1:]:
                    if abs(px_i[0] - x0) > 1e-12 or abs(py_i[0] - y0) > 1e-12:
                        x1, y1 = px_i[0], py_i[0]
                        break
                dx, dy = x1 - x0, y1 - y0
                if all(abs((px_i[0] - x0) * dy - (py_i[0] - y0) * dx) <= 1e-12 for px_i, py_i in parsed_xy):
                    return True
    return False


def _css_parse_float(tok: str) -> float | None:
    m = _CSS_NUM_UNIT_RE.fullmatch(tok)
    if m is None or m.group(2):
        return None
    try:
        return float(m.group(1))
    except ValueError:
        return None


def _css_transform_hides(val_clean: str) -> bool:
    # Split chained transforms like "translatex(-10px)scale(0)" on ')' in O(N)
    for part in val_clean.split(")"):
        if "(" not in part:
            continue
        fn, arg_str = part.rsplit("(", 1)
        fn = fn.strip()
        args = [a for a in arg_str.split(",") if a]
        if not args:
            continue
        if fn == "scale" and any(_css_is_zero_opacity(a) and float(_CSS_NUM_UNIT_RE.fullmatch(a).group(1)) == 0.0 for a in args[:2]):
            return True
        if fn in ("scalex", "scaley") and _css_is_zero_opacity(args[0]) and float(_CSS_NUM_UNIT_RE.fullmatch(args[0]).group(1)) == 0.0:
            return True
        if fn == "scale3d" and any(_css_is_zero_opacity(a) and float(_CSS_NUM_UNIT_RE.fullmatch(a).group(1)) == 0.0 for a in args[:2]):
            return True
        if fn == "matrix" and len(args) == 6:
            nums = [_css_parse_float(a) for a in args[:4]]
            if all(v is not None for v in nums):
                det = nums[0] * nums[3] - nums[1] * nums[2]
                if abs(det) <= 1e-12:
                    return True
        if fn == "matrix3d" and len(args) == 16:
            nums = [_css_parse_float(a) for a in args]
            if all(v is not None for v in nums):
                row0_zero = nums[0] == 0.0 and nums[4] == 0.0 and nums[8] == 0.0
                row1_zero = nums[1] == 0.0 and nums[5] == 0.0 and nums[9] == 0.0
                col0_zero = nums[0] == 0.0 and nums[1] == 0.0 and nums[2] == 0.0
                col1_zero = nums[4] == 0.0 and nums[5] == 0.0 and nums[6] == 0.0
                det_xy = nums[0] * nums[5] - nums[1] * nums[4]
                if row0_zero or row1_zero or col0_zero or col1_zero or (
                    nums[3] == 0.0 and nums[7] == 0.0 and abs(det_xy) <= 1e-12
                ):
                    return True
    return False


def _css_filter_hides(val_clean: str) -> bool:
    for part in val_clean.split(")"):
        if "(" not in part:
            continue
        fn, arg_str = part.rsplit("(", 1)
        if fn.strip().endswith("opacity"):
            arg = arg_str.strip()
            if arg and _css_is_zero_opacity(arg):
                return True
    return False


def _css_text_indent_hides(val_clean: str) -> bool:
    m = _CSS_NUM_UNIT_RE.fullmatch(val_clean)
    if m is None:
        return False
    try:
        val = float(m.group(1))
    except ValueError:
        return False
    if val >= 0.0:
        return False
    unit = m.group(2) or ""
    scale = _CSS_ABS_PX_SCALE.get(unit)
    if scale is not None:
        return abs(val) * scale >= 1000.0
    if unit in ("em", "rem", "vw", "vh", "ch", "%"):
        return abs(val) >= 50.0
    return False


def _style_hides_element(style_value: str, *, tag_name: str = "") -> bool:
    """Return True when an inline CSS style hides text in guaranteed O(N) time."""
    cleaned = _unescape_css(_strip_css_comments(html.unescape(style_value))).lower()
    overflow_x_hidden = False
    overflow_y_hidden = False
    overflow_inline_hidden = False
    overflow_block_hidden = False
    zero_w = False
    zero_h = False
    zero_inline = False
    zero_block = False
    vertical_writing = False
    vertical_writing_important = False
    for decl in cleaned.split(";"):
        if ":" not in decl:
            continue
        prop, raw_val = decl.split(":", 1)
        prop = prop.strip()
        raw_norm = " ".join(raw_val.split())
        val = "".join(raw_val.split())
        is_important = val.endswith("!important")
        val_clean = _strip_important(val)
        if prop == "display" and val_clean == "none":
            return True
        if prop == "visibility" and val_clean in ("hidden", "collapse"):
            return True
        if prop == "opacity" and _css_is_zero_opacity(val):
            return True
        if prop == "font-size" and _css_is_zero_length(val):
            return True
        if prop == "font":
            for f_tok in _strip_important_ws(raw_norm).split():
                size_part = f_tok.split("/", 1)[0]
                if size_part and _css_is_zero_length(size_part):
                    return True
        if prop in ("color", "-webkit-text-fill-color") and _css_color_is_transparent(val_clean):
            return True
        if prop == "clip" and _css_clip_hides(raw_norm):
            return True
        if prop == "clip-path" and _css_clip_path_hides(raw_norm):
            return True
        if prop == "transform" and _css_transform_hides(val_clean):
            return True
        if prop == "scale":
            sc_tokens = _strip_important_ws(raw_norm).split()
            for tok in sc_tokens[:2]:
                m_sc = _CSS_NUM_UNIT_RE.fullmatch(tok)
                if m_sc is not None and (m_sc.group(2) in (None, "", "%")):
                    try:
                        if float(m_sc.group(1)) == 0.0:
                            return True
                    except ValueError:
                        pass
        if prop in ("filter", "-webkit-filter") and _css_filter_hides(val_clean):
            return True
        if prop == "content-visibility" and val_clean == "hidden":
            return True
        if prop == "text-indent" and _css_text_indent_hides(val_clean):
            return True
        if prop == "writing-mode":
            if val_clean in ("vertical-rl", "vertical-lr", "sideways-rl", "sideways-lr"):
                if is_important or not vertical_writing_important:
                    vertical_writing = True
                    if is_important:
                        vertical_writing_important = True
            elif val_clean in ("horizontal-tb", "initial", "unset", "revert", "revert-layer"):
                if is_important or not vertical_writing_important:
                    vertical_writing = False
                    if is_important:
                        vertical_writing_important = True
        if prop == "overflow":
            ov_tokens = _strip_important_ws(raw_norm).split()
            if len(ov_tokens) == 1 and ov_tokens[0] in ("hidden", "clip"):
                overflow_x_hidden = True
                overflow_y_hidden = True
            elif len(ov_tokens) >= 2:
                if ov_tokens[0] in ("hidden", "clip"):
                    overflow_x_hidden = True
                if ov_tokens[1] in ("hidden", "clip"):
                    overflow_y_hidden = True
        elif prop == "overflow-x" and val_clean in ("hidden", "clip"):
            overflow_x_hidden = True
        elif prop == "overflow-y" and val_clean in ("hidden", "clip"):
            overflow_y_hidden = True
        elif prop == "overflow-inline" and val_clean in ("hidden", "clip"):
            overflow_inline_hidden = True
        elif prop == "overflow-block" and val_clean in ("hidden", "clip"):
            overflow_block_hidden = True
        if prop in ("width", "max-width") and _css_is_zero_length(val):
            if tag_name == "svg":
                return True
            zero_w = True
        if prop in ("height", "max-height") and _css_is_zero_length(val):
            if tag_name == "svg":
                return True
            zero_h = True
        if prop in ("inline-size", "max-inline-size") and _css_is_zero_length(val):
            if tag_name == "svg":
                return True
            zero_inline = True
        if prop in ("block-size", "max-block-size") and _css_is_zero_length(val):
            if tag_name == "svg":
                return True
            zero_block = True
    if vertical_writing:
        ox = overflow_x_hidden or overflow_block_hidden
        oy = overflow_y_hidden or overflow_inline_hidden
        zw = zero_w or zero_block
        zh = zero_h or zero_inline
    else:
        ox = overflow_x_hidden or overflow_inline_hidden
        oy = overflow_y_hidden or overflow_block_hidden
        zw = zero_w or zero_inline
        zh = zero_h or zero_block
    return (ox and zw) or (oy and zh)


def _scan_yaml_line(
    line: str,
    quote_state: str,
    flow_depth: int,
    *,
    start_can_quote: bool = True,
    expect_next_line_value: bool = False,
) -> tuple[str, bool, str, int, bool, bool, bool]:
    """Scan one YAML frontmatter line in O(len(line)) time with full flow/block plain-scalar tracking.

    Returns ``(cleaned, changed, end_quote, end_flow_depth, end_can_quote, ended_block_plain, open_block_value)``.
    """
    in_single = quote_state == "'"
    in_double = quote_state == '"'
    escaped = False
    can_start_quote = start_can_quote and not (in_single or in_double)
    prev_closed_quote = False
    saw_block_value_indicator = expect_next_line_value
    saw_value_content = False
    in_block_plain = not start_can_quote and flow_depth == 0 and not (in_single or in_double)
    n = len(line)
    i = 0
    while i < n:
        ch = line[i]
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
                can_start_quote = False
                prev_closed_quote = True
        elif in_single:
            if ch == "'":
                if i + 1 < n and line[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
                can_start_quote = False
                prev_closed_quote = True
        else:
            if ch == '"' and can_start_quote:
                in_double = True
                can_start_quote = False
                prev_closed_quote = False
                in_block_plain = False
                saw_value_content = True
            elif ch == "'" and can_start_quote:
                in_single = True
                can_start_quote = False
                prev_closed_quote = False
                in_block_plain = False
                saw_value_content = True
            elif ch == "#" and (i == 0 or line[i - 1] in (" ", "\t")):
                open_val = flow_depth == 0 and saw_block_value_indicator and not saw_value_content
                return line[:i].rstrip(" \t"), True, "", flow_depth, can_start_quote, False, open_val
            elif ch in (" ", "\t"):
                pass
            elif ch in ("[", "{") and (flow_depth > 0 or can_start_quote):
                flow_depth += 1
                can_start_quote = True
                prev_closed_quote = False
                in_block_plain = False
                saw_value_content = True
            elif ch in ("]", "}") and flow_depth > 0:
                flow_depth -= 1
                can_start_quote = False
                prev_closed_quote = False
                in_block_plain = False
                saw_value_content = True
            elif ch == "," and flow_depth > 0:
                can_start_quote = True
                prev_closed_quote = False
            elif ch == ":" and (
                i + 1 == n
                or line[i + 1] in (" ", "\t")
                or (flow_depth > 0 and (prev_closed_quote or line[i + 1] in (",", "]", "}")))
            ):
                can_start_quote = True
                prev_closed_quote = False
                if flow_depth == 0:
                    saw_block_value_indicator = True
                    saw_value_content = False
                    in_block_plain = False
            elif ch in ("-", "?") and flow_depth == 0 and can_start_quote and (i + 1 == n or line[i + 1] in (" ", "\t")):
                can_start_quote = True
                prev_closed_quote = False
                saw_block_value_indicator = True
                saw_value_content = False
                in_block_plain = False
            elif ch in ("!", "&") and can_start_quote:
                # YAML tag (!str) or anchor (&a) before a scalar leaves the following scalar quote-eligible.
                while i + 1 < n and line[i + 1] not in (" ", "\t", ",", "]", "}"):
                    i += 1
                prev_closed_quote = False
            else:
                if flow_depth == 0 and saw_block_value_indicator and can_start_quote:
                    in_block_plain = True
                can_start_quote = False
                prev_closed_quote = False
                saw_value_content = True
        i += 1
    end_state = '"' if in_double else ("'" if in_single else "")
    ended_plain = in_block_plain and flow_depth == 0 and not end_state
    open_val = flow_depth == 0 and not end_state and saw_block_value_indicator and not saw_value_content
    return line, False, end_state, flow_depth, can_start_quote, ended_plain, open_val


def _is_yaml_block_indicator_line(ls: str) -> bool:
    return (
        ls in ("-", "?", ":")
        or ls.startswith(("- ", "-\t", "? ", "?\t", ": ", ":\t", "]", "}", "{", "[", "&", "!"))
        or _YAML_SOLO_BLOCK_SCALAR_RE.match(ls) is not None
    )


def _strip_yaml_frontmatter_comments(text: str, *, preserve_lines: bool) -> str:
    """Strip hidden YAML '#' comments inside a leading frontmatter block in guaranteed O(N) time.

    Leaves documents without a closed leading YAML frontmatter block, YAML comments
    inside quoted strings or block scalars, and benign frontmatter without '#'
    comments as the exact same ``text`` object.
    """
    if not text:
        return text
    start = 1 if text.startswith("\ufeff") else 0
    if not text.startswith("---", start):
        return text
    n = len(text)
    eol0, pos = _line_end(text, start)
    open_line = text[start:eol0]
    if _YAML_OPEN_DOC_RE.match(open_line) is None or pos >= n:
        return text

    fm_lines: list[tuple[int, int, int]] = []
    close_start = -1
    close_eol = -1
    close_marker = ""
    cur = pos
    while cur < n and len(fm_lines) < _MAX_YAML_FRONTMATTER_LINES and (cur - pos) < _MAX_YAML_FRONTMATTER_CHARS:
        eol, nxt = _line_end(text, cur)
        # YAML 1.2 document-end markers must begin at column 0 (indented '---' stays inside block scalars)
        close_m = _YAML_CLOSE_DOC_RE.match(text[cur:eol])
        if close_m is not None:
            close_start = cur
            close_eol = eol
            close_marker = close_m.group(1)
            break
        fm_lines.append((cur, eol, nxt))
        cur = nxt

    if close_start == -1 or ("#" not in open_line and "#" not in text[pos:close_eol]):
        return text

    # Confirm the block is YAML frontmatter (not Markdown prose between two horizontal rules),
    # tracking block scalars, multiline plain scalars (block + flow), quoted scalars, and explicit keys.
    open_tail = open_line[3:]
    open_cleaned_tail, open_changed, quote_state, flow_depth, flow_can_quote, _, _ = _scan_yaml_line(
        open_tail, "", 0
    )
    open_is_doc_block = (
        not quote_state
        and flow_depth == 0
        and _YAML_SOLO_BLOCK_SCALAR_RE.match(open_cleaned_tail) is not None
    )
    open_is_doc_prop = (
        not open_is_doc_block
        and not quote_state
        and flow_depth == 0
        and bool(open_cleaned_tail.strip())
        and _YAML_PROP_ONLY_RE.match(open_cleaned_tail) is not None
    )
    def _yaml_header_indent(line: str, base_indent: int) -> int:
        n_line = len(line)
        idx = base_indent
        last_ind = base_indent
        while idx < n_line and line[idx] in ("-", "?") and (idx + 1 == n_line or line[idx + 1] in (" ", "\t")):
            last_ind = idx
            idx += 1
            while idx < n_line and line[idx] in (" ", "\t"):
                idx += 1
        rem = line[idx:]
        if not rem.strip() or _YAML_SOLO_BLOCK_SCALAR_RE.match(rem) or _YAML_PROP_ONLY_RE.match(rem):
            return last_ind
        return idx

    def _explicit_block_content_indent(cleaned_line: str, header_indent: int) -> int | None:
        m = _YAML_BLOCK_INDENT_DIGIT_RE.search(cleaned_line)
        if m is None:
            return None
        digit = int(m.group(1) or m.group(2))
        return max(0, header_indent) + digit

    val_block_indent: int | None = 0 if open_is_doc_block else None
    val_block_content_indent: int | None = (
        _explicit_block_content_indent(open_cleaned_tail, 0) if open_is_doc_block else None
    )
    val_plain_indent: int | None = None
    val_pending_indent: int | None = -1 if open_is_doc_prop else None
    val_saw_struct = False
    for l_start, l_eol, _ in fm_lines:
        raw_line = text[l_start:l_eol]
        ls = raw_line.lstrip(" \t")
        indent = len(raw_line) - len(ls)
        if val_block_indent is not None:
            if not ls:
                continue
            if val_block_content_indent is None:
                if indent > val_block_indent:
                    val_block_content_indent = indent
                    continue
            elif indent >= val_block_content_indent:
                continue
            val_block_indent = None
            val_block_content_indent = None
        if quote_state:
            _, _, quote_state, flow_depth, flow_can_quote, _, _ = _scan_yaml_line(
                raw_line, quote_state, flow_depth
            )
            continue
        if not ls:
            continue
        if val_plain_indent is not None:
            if indent <= val_plain_indent or ls.startswith("#"):
                val_plain_indent = None
        if val_pending_indent is not None and indent <= val_pending_indent and not ls.startswith("#"):
            val_pending_indent = None
        if ls.startswith("#"):
            continue
        if (
            flow_depth == 0
            and val_plain_indent is None
            and val_pending_indent is None
            and raw_line[0] not in (" ", "\t")
            and not _is_yaml_block_indicator_line(ls)
            and not _YAML_KEY_LINE_RE.match(raw_line)
        ):
            return text
        start_cq = flow_can_quote if flow_depth > 0 else (val_plain_indent is None)
        expect_next = flow_depth == 0 and val_pending_indent is not None and indent > val_pending_indent
        cleaned_v, _, quote_state, flow_depth, flow_can_quote, ended_plain, open_val = _scan_yaml_line(
            raw_line,
            "",
            flow_depth,
            start_can_quote=start_cq,
            expect_next_line_value=expect_next,
        )
        if not quote_state and flow_depth == 0:
            if _YAML_BLOCK_SCALAR_RE.search(cleaned_v):
                hdr_indent = _yaml_header_indent(cleaned_v, indent)
                val_block_indent = hdr_indent
                val_block_content_indent = _explicit_block_content_indent(cleaned_v, hdr_indent)
                val_plain_indent = None
                val_pending_indent = None
                val_saw_struct = True
            elif (
                expect_next or ((indent == 0 or not val_saw_struct) and val_plain_indent is None)
            ) and _YAML_SOLO_BLOCK_SCALAR_RE.match(cleaned_v):
                val_block_indent = val_pending_indent if (expect_next and val_pending_indent is not None and val_pending_indent >= 0) else 0
                val_block_content_indent = _explicit_block_content_indent(cleaned_v, val_block_indent)
                val_plain_indent = None
                val_pending_indent = None
                val_saw_struct = True
            elif open_val:
                if not (expect_next and _YAML_PROP_ONLY_RE.match(cleaned_v)):
                    val_pending_indent = _yaml_header_indent(cleaned_v, indent)
                val_plain_indent = None
                val_saw_struct = True
            elif (indent == 0 or not val_saw_struct) and _YAML_PROP_ONLY_RE.match(cleaned_v):
                val_pending_indent = -1
                val_plain_indent = None
            elif ended_plain:
                if val_plain_indent is None:
                    val_plain_indent = val_pending_indent if expect_next else indent
                val_pending_indent = None
                val_saw_struct = True
            else:
                val_plain_indent = None
                val_pending_indent = None
                val_saw_struct = True

    out_parts: list[str] = (
        [text[:start] + "---" + open_cleaned_tail + text[eol0:pos]] if open_changed else [text[:pos]]
    )
    changed = open_changed
    block_indent: int | None = 0 if open_is_doc_block else None
    block_content_indent: int | None = (
        _explicit_block_content_indent(open_cleaned_tail, 0) if open_is_doc_block else None
    )
    plain_indent: int | None = None
    pending_indent: int | None = -1 if open_is_doc_prop else None
    saw_struct = False
    _, _, strip_quote, strip_flow, strip_flow_can_quote, _, _ = _scan_yaml_line(open_tail, "", 0)
    for l_start, l_eol, l_nxt in fm_lines:
        raw_line = text[l_start:l_eol]
        ending = text[l_eol:l_nxt]
        ls = raw_line.lstrip(" \t")
        indent = len(raw_line) - len(ls)

        if block_indent is not None:
            if not ls:
                out_parts.append(text[l_start:l_nxt])
                continue
            if block_content_indent is None:
                if indent > block_indent:
                    block_content_indent = indent
                    out_parts.append(text[l_start:l_nxt])
                    continue
            elif indent >= block_content_indent:
                out_parts.append(text[l_start:l_nxt])
                continue
            block_indent = None
            block_content_indent = None

        if not strip_quote and not ls:
            out_parts.append(text[l_start:l_nxt])
            continue

        if not strip_quote and plain_indent is not None:
            if indent <= plain_indent or ls.startswith("#"):
                plain_indent = None
        if not strip_quote and pending_indent is not None and indent <= pending_indent and not ls.startswith("#"):
            pending_indent = None

        if not strip_quote and ls.startswith("#"):
            changed = True
            if preserve_lines:
                out_parts.append(ending)
            continue

        start_cq = strip_flow_can_quote if strip_flow > 0 else (plain_indent is None)
        expect_next = (
            not strip_quote
            and strip_flow == 0
            and pending_indent is not None
            and indent > pending_indent
        )
        cleaned, line_changed, strip_quote, strip_flow, strip_flow_can_quote, ended_plain, open_val = _scan_yaml_line(
            raw_line,
            strip_quote,
            strip_flow,
            start_can_quote=start_cq,
            expect_next_line_value=expect_next,
        )
        if line_changed:
            changed = True
            out_parts.append(cleaned + ending)
        else:
            out_parts.append(text[l_start:l_nxt])

        if not strip_quote and strip_flow == 0:
            if _YAML_BLOCK_SCALAR_RE.search(cleaned):
                hdr_indent = _yaml_header_indent(cleaned, indent)
                block_indent = hdr_indent
                block_content_indent = _explicit_block_content_indent(cleaned, hdr_indent)
                plain_indent = None
                pending_indent = None
                saw_struct = True
            elif (
                expect_next or ((indent == 0 or not saw_struct) and plain_indent is None)
            ) and _YAML_SOLO_BLOCK_SCALAR_RE.match(cleaned):
                block_indent = pending_indent if (expect_next and pending_indent is not None and pending_indent >= 0) else 0
                block_content_indent = _explicit_block_content_indent(cleaned, block_indent)
                plain_indent = None
                pending_indent = None
                saw_struct = True
            elif open_val:
                if not (expect_next and _YAML_PROP_ONLY_RE.match(cleaned)):
                    pending_indent = _yaml_header_indent(cleaned, indent)
                plain_indent = None
                saw_struct = True
            elif (indent == 0 or not saw_struct) and _YAML_PROP_ONLY_RE.match(cleaned):
                pending_indent = -1
                plain_indent = None
            elif ended_plain:
                if plain_indent is None:
                    plain_indent = pending_indent if expect_next else indent
                pending_indent = None
                saw_struct = True
            else:
                plain_indent = None
                pending_indent = None
                saw_struct = True

    close_has_comment = "#" in text[close_start:close_eol]
    if close_has_comment:
        changed = True
    if not changed:
        return text
    if close_has_comment:
        out_parts.append(close_marker + text[close_eol:])
    else:
        out_parts.append(text[close_start:])
    return "".join(out_parts)


class _TagNameRuns:
    """Where the tag name that starts at an index ends, as _HTML_TAG_NAME_RE reads it.

    A name runs to the next tab, line break, form feed, space, "/" or ">". Every index inside one
    such run has the same end, so the run is searched once and not again from each "<" inside it.
    One long line of "<a<a<a" was searched to its end from every "<" before.
    """

    __slots__ = ("text", "low", "high")

    def __init__(self, text: str) -> None:
        self.text = text
        self.low = 0
        self.high = 0

    def end(self, at: int) -> int:
        """Return _HTML_TAG_NAME_RE.match(text, at).end(), or -1 where that pattern does not match."""
        if self.low <= at < self.high:
            char = self.text[at]
            return self.high if ("a" <= char <= "z" or "A" <= char <= "Z") else -1
        found = _HTML_TAG_NAME_RE.match(self.text, at)
        if found is None:
            return -1
        self.low = at
        self.high = found.end()
        return self.high


def _only_space(text: str, low: int, high: int) -> bool:
    """Return not text[low:high].strip(), read a piece at a time.

    The answer is known at the first piece that holds something else, so a long line is not copied
    once for each comment on it.
    """
    step = 64
    while low < high:
        upto = min(high, low + step)
        if text[low:upto].strip():
            return False
        low = upto
        step *= 2
    return True


class _TagScanner:
    """Amortized O(N) WHATWG HTML5-compliant tag-end scanner (§13.2.5.32–§13.2.5.40).

    Follows exact HTML5 attribute-name / after-attribute-name / before-attribute-value /
    unquoted-attribute-value states: '=' starts an attribute name (NOT a value delimiter) when
    encountered in Before-attribute-name state (<span =' style="display:none">,
    <span a="1"=' style="display:none">), and quotes inside attribute names or unquoted values
    (<div x' hidden>, <span data-a=x' style="display:none">) are literal characters.
    """

    __slots__ = ("text", "limit", "dead_states", "dead_until", "next_gt", "next_eq", "next_dq", "next_sq")

    def __init__(self, text: str, limit: int) -> None:
        self.text = text
        self.limit = -1
        self.dead_states: set[int] = set()
        self.dead_until = -1
        self.next_gt = -1
        self.next_eq = -1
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
        self.next_eq = self.text.find("=", start, limit)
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
        if self.next_eq != -1 and self.next_eq < scan_from:
            self.next_eq = text.find("=", scan_from, limit)
        if self.next_eq == -1 or self.next_eq > gt:
            return gt
        if self.next_dq != -1 and self.next_dq < scan_from:
            self.next_dq = text.find('"', scan_from, limit)
        if self.next_sq != -1 and self.next_sq < scan_from:
            self.next_sq = text.find("'", scan_from, limit)
        dq = self.next_dq if (self.next_dq != -1 and self.next_dq < gt) else -1
        sq = self.next_sq if (self.next_sq != -1 and self.next_sq < gt) else -1
        if dq == -1 and sq == -1:
            return gt

        # Exact WHATWG HTML5 states:
        # -1: tag name (waiting for first ASCII whitespace or '/')
        #  0: before attribute name (whitespace / after '/' / after quoted attr value)
        #  1: attribute name
        #  2: after attribute name (saw whitespace after attr name)
        #  3: before attribute value (saw '=' from state 1 or 2)
        #  4: unquoted attribute value
        ws = " \t\n\r\f"
        visited: list[int] = []
        dead = self.dead_states
        pos = scan_from
        state = -1
        entered_attr = False
        cur_dq = self.next_dq
        cur_sq = self.next_sq
        while pos < limit:
            if entered_attr:
                st = (pos << 3) | state
                if st in dead:
                    dead.update(visited)
                    return -1
                visited.append(st)
            ch = text[pos]
            if state == -1:
                if pos > scan_from + 1:
                    st = (pos << 3) | 5
                    if st in dead:
                        dead.update(visited)
                        return -1
                    visited.append(st)
                if ch == ">":
                    return pos
                if ch in ws or ch == "/":
                    state = 0
                pos += 1
            elif state == 0:
                if ch == ">":
                    return pos
                if ch not in ws and ch != "/":
                    # HTML5 §13.2.5.32: '=' here begins an attribute name, NOT a value separator!
                    state = 1
                    entered_attr = True
                pos += 1
            elif state == 1:
                if ch == ">":
                    return pos
                if ch == "=":
                    state = 3
                elif ch == "/":
                    state = 0
                elif ch in ws:
                    state = 2
                pos += 1
            elif state == 2:
                if ch == ">":
                    return pos
                if ch == "=":
                    state = 3
                elif ch == "/":
                    state = 0
                elif ch not in ws:
                    state = 1
                pos += 1
            elif state == 3:
                if ch in ws:
                    pos += 1
                    continue
                if ch == ">":
                    return pos
                if ch in ('"', "'"):
                    if ch == '"':
                        if cur_dq != -1 and cur_dq <= pos:
                            cur_dq = text.find('"', pos + 1, limit)
                        q_end = cur_dq
                    else:
                        if cur_sq != -1 and cur_sq <= pos:
                            cur_sq = text.find("'", pos + 1, limit)
                        q_end = cur_sq
                    if q_end == -1:
                        dead.update(visited)
                        return -1
                    # HTML5 §13.2.5.39: after closing quote, next non-space/non-'>' starts a new attr name (state 0)
                    pos = q_end + 1
                    state = 0
                else:
                    state = 4
                    pos += 1
            else:
                # state == 4: HTML5 §13.2.5.38 unquoted attribute value (ends ONLY on ASCII whitespace or '>')
                if ch == ">":
                    return pos
                if ch in ws:
                    state = 0
                pos += 1
        dead.update(visited)
        return -1


_HTML5_WS = frozenset(" \t\n\r\f")


def _is_html_self_closing(attrs: str) -> bool:
    """Return True iff the trailing '/' in HTML/SVG attributes sets the HTML5 self-closing flag."""
    if not attrs or attrs[-1] != "/":
        return False
    state = 0
    for ch in attrs:
        if state == 0 or state == 8:
            if ch in _HTML5_WS:
                state = 0
            elif ch == "/":
                state = 8
            else:
                state = 1
        elif state == 1:
            if ch in _HTML5_WS:
                state = 2
            elif ch == "/":
                state = 8
            elif ch == "=":
                state = 3
        elif state == 2:
            if ch in _HTML5_WS:
                pass
            elif ch == "/":
                state = 8
            elif ch == "=":
                state = 3
            else:
                state = 1
        elif state == 3:
            if ch in _HTML5_WS:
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
            if ch in _HTML5_WS:
                state = 0
        else:
            if ch in _HTML5_WS:
                state = 0
            elif ch == "/":
                state = 8
            else:
                state = 1
    return state == 8


def _iter_html_attrs(attrs: str):
    """Yield (attr_name_lower, attr_value, is_unquoted_at_end) per WHATWG HTML5 §13.2.5.32–§13.2.5.40."""
    n = len(attrs)
    i = 0
    while i < n:
        while i < n and (attrs[i] in _HTML5_WS or attrs[i] == "/"):
            i += 1
        if i >= n:
            break
        # HTML5 §13.2.5.32-33: any non-ws/non-'/' char (incl. '<', '=', '\'', '"') starts an attr name
        name_start = i
        i += 1
        while i < n and attrs[i] not in _HTML5_WS and attrs[i] not in ("/", "="):
            i += 1
        name = attrs[name_start:i].lower()
        while i < n and attrs[i] in _HTML5_WS:
            i += 1
        if i < n and attrs[i] == "=":
            i += 1
            while i < n and attrs[i] in _HTML5_WS:
                i += 1
            if i >= n:
                yield name, "", False
                break
            if attrs[i] in ('"', "'"):
                q = attrs[i]
                i += 1
                val_start = i
                end = attrs.find(q, i)
                if end == -1:
                    yield name, attrs[val_start:], False
                    break
                yield name, attrs[val_start:end], False
                i = end + 1
            else:
                val_start = i
                while i < n and attrs[i] not in _HTML5_WS:
                    i += 1
                yield name, attrs[val_start:i], (i == n)
        else:
            yield name, "", False


def _classify_hidden_open_tag(tag_name: str, attrs: str) -> tuple[bool, bool, bool]:
    """Return ``(is_hidden, is_external_img, is_dangerous_uri)`` for an HTML open tag."""
    if tag_name in _ALWAYS_HIDDEN_TAGS:
        return True, False, False
    stripped_attrs = attrs.rstrip(" \t\n\r\f")
    if not stripped_attrs:
        return False, False, False
    is_hidden = False
    is_ext_img = False
    is_dangerous_uri = False
    for attr_name, val, unquoted_at_end in _iter_html_attrs(stripped_attrs):
        if attr_name == "hidden":
            is_hidden = True
        elif attr_name == "style":
            style_val = val.rstrip("/") if unquoted_at_end else val
            if _style_hides_element(style_val, tag_name=tag_name):
                is_hidden = True
        elif tag_name in ("svg", "img") and attr_name in ("width", "height"):
            dim_val = val.rstrip("/") if unquoted_at_end else val
            cleaned_dim = "".join(html.unescape(dim_val).lower().split())
            if cleaned_dim and _css_is_zero_length(cleaned_dim):
                is_hidden = True
                if tag_name == "img":
                    is_ext_img = True
        elif tag_name in ("a", "area", "link", "form", "button") and attr_name in ("href", "action", "formaction"):
            href_val = val.rstrip("/") if unquoted_at_end else val
            if _classify_uri_dest(href_val) == "dangerous":
                is_hidden = True
                is_dangerous_uri = True
        elif tag_name == "img" and attr_name in ("src", "srcset"):
            src_val = val.rstrip("/") if unquoted_at_end else val
            if attr_name == "src":
                cls = _classify_uri_dest(src_val)
                if cls == "external":
                    is_hidden = True
                    is_ext_img = True
                elif cls == "dangerous":
                    is_hidden = True
                    is_dangerous_uri = True
            else:
                for cand in src_val.split(","):
                    tok = cand.strip().split()[0] if cand.strip() else ""
                    cls = _classify_uri_dest(tok)
                    if cls == "external":
                        is_hidden = True
                        is_ext_img = True
                    elif cls == "dangerous":
                        is_hidden = True
                        is_dangerous_uri = True
    return is_hidden, is_ext_img, is_dangerous_uri


def _is_hidden_open_tag(tag_name: str, attrs: str) -> bool:
    return _classify_hidden_open_tag(tag_name, attrs)[0]


_LINE_BREAK = re.compile(r"[\r\n]")


def _line_end(text: str, pos: int) -> tuple[int, int]:
    """Return (eol_index, next_line_start) for the line containing pos (LF, CRLF, or bare CR).

    One search finds the nearest break of either kind, so a call costs the rest of its line.
    Two separate searches each ran to the end of a text that holds only the other kind.
    """
    n = len(text)
    if pos < 0:
        pos = max(0, n + pos)
    found = _LINE_BREAK.search(text, pos)
    if found is None:
        return n, n
    at = found.start()
    if text[at] == "\r" and at + 1 < n and text[at + 1] == "\n":
        return at, at + 2
    return at, at + 1


def _count_line_breaks(text: str, start_idx: int, end_idx: int) -> int:
    """Count logical line breaks (LF, CRLF, or bare CR) in text[start_idx:end_idx]."""
    if end_idx <= start_idx:
        return 0
    return (
        text.count("\n", start_idx, end_idx)
        + text.count("\r", start_idx, end_idx)
        - text.count("\r\n", start_idx, end_idx)
    )


def _skip_md_container_prefix(text: str, pos: int) -> int:
    """Advance past CommonMark §5.1/§5.2 blockquote ('> ') and list ('- ', '1. ') container prefixes."""
    n = len(text)
    cur = pos
    while cur < n:
        p = cur
        spaces = 0
        while p < n and spaces < 3 and text[p] == " ":
            p += 1
            spaces += 1
        if p >= n:
            break
        ch = text[p]
        if ch == ">":
            p += 1
            if p < n and text[p] in (" ", "\t"):
                p += 1
            cur = p
            continue
        if ch in ("-", "*", "+") and p + 1 < n and text[p + 1] in (" ", "\t"):
            p += 2
            extra = 0
            while p < n and extra < 3 and text[p] == " ":
                p += 1
                extra += 1
            cur = p
            continue
        if ch.isdigit():
            d = p
            while d < n and d - p < 9 and text[d].isdigit():
                d += 1
            if d < n and text[d] in (".", ")") and d + 1 < n and text[d + 1] in (" ", "\t"):
                p = d + 2
                extra = 0
                while p < n and extra < 3 and text[p] == " ":
                    p += 1
                    extra += 1
                cur = p
                continue
        break
    return cur


def _skip_md_quote_prefix(text: str, pos: int) -> int:
    """Advance past optional blockquote '>' prefixes on continuation lines of a link-ref def."""
    n = len(text)
    cur = pos
    while cur < n:
        p = cur
        spaces = 0
        while p < n and spaces < 3 and text[p] == " ":
            p += 1
            spaces += 1
        if p < n and text[p] == ">":
            p += 1
            if p < n and text[p] in (" ", "\t"):
                p += 1
            cur = p
            continue
        break
    return cur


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
        if ch in ("\n", "\r"):
            nxt_line = i + 2 if (ch == "\r" and i + 1 < n and text[i + 1] == "\n") else i + 1
            j = _skip_md_quote_prefix(text, nxt_line)
            while j < n and text[j] in (" ", "\t"):
                j += 1
            if j < n and text[j] in ("\r", "\n"):
                return -1
            i = j
            continue
        if opener == "(" and ch == "(":
            return -1
        if ch == closer:
            j = i + 1
            while j < n and text[j] in (" ", "\t"):
                j += 1
            if j == n:
                return n
            if text[j] == "\r":
                return j + 2 if (j + 1 < n and text[j + 1] == "\n") else j + 1
            if text[j] == "\n":
                return j + 1
            return -1
        i += 1
    return -1


def _parse_inline_link_paren(
    text: str,
    open_p: int,
    dead_dest_runs: set[int],
    cursors: list[int],
    dead_title_starts: dict[str, int] | None = None,
) -> int:
    """Parse a CommonMark §6.3 inline link '(dest [title])' starting at open_p; return index of ')' or -1.

    Uses shared monotonic cursors ``[next_gt, next_nl, next_cr]`` and ``dead_dest_runs`` for worst-case O(N) time.
    """
    n = len(text)
    if open_p >= n or text[open_p] != "(":
        return -1
    if open_p in dead_dest_runs and (
        open_p + 1 >= n or text[open_p + 1] not in ("<", " ", "\t", "\n", "\r")
    ):
        return -1
    p = open_p + 1
    unclosed_opens: list[int] = [open_p]
    while p < n and text[p] in (" ", "\t"):
        p += 1
    if p < n and text[p] == "\r":
        p += 1
    if p < n and text[p] == "\n":
        p += 1
        while p < n and text[p] in (" ", "\t"):
            p += 1
    ok = True
    hit_eof_unclosed = False
    if p < n and text[p] == "<":
        p += 1
        if cursors[0] != -1 and cursors[0] < p:
            cursors[0] = text.find(">", p)
        if cursors[1] != -1 and cursors[1] < p:
            cursors[1] = text.find("\n", p)
        if cursors[2] != -1 and cursors[2] < p:
            cursors[2] = text.find("\r", p)
        eol = n
        if cursors[1] != -1 and cursors[1] < eol:
            eol = cursors[1]
        if cursors[2] != -1 and cursors[2] < eol:
            eol = cursors[2]
        if cursors[0] == -1 or cursors[0] >= eol:
            ok = False
        else:
            while p < eol and text[p] != ">":
                if text[p] == "\\" and p + 1 < eol:
                    p += 2
                elif text[p] == "<":
                    ok = False
                    break
                else:
                    p += 1
            if ok and p < eol and text[p] == ">":
                p += 1
            else:
                ok = False
    else:
        while p < n and text[p] not in (" ", "\t", "\n", "\r"):
            c = text[p]
            if c == "\\" and p + 1 < n:
                p += 2
                continue
            if c == "(":
                if p in dead_dest_runs:
                    ok = False
                    hit_eof_unclosed = True
                    break
                unclosed_opens.append(p)
            elif c == ")":
                if len(unclosed_opens) == 1:
                    break
                unclosed_opens.pop()
            p += 1
        if len(unclosed_opens) > 1:
            ok = False
            if p >= n:
                hit_eof_unclosed = True
    if ok:
        while p < n and text[p] in (" ", "\t"):
            p += 1
        if p < n and text[p] == "\r":
            p += 1
        if p < n and text[p] == "\n":
            p += 1
            while p < n and text[p] in (" ", "\t"):
                p += 1
        if p < n and text[p] in ('"', "'", "("):
            delim = ")" if text[p] == "(" else text[p]
            title_open = p
            if dead_title_starts is not None and title_open >= dead_title_starts.get(delim, n):
                ok = False
            else:
                p += 1
                while p < n and text[p] != delim:
                    if text[p] == "\\" and p + 1 < n:
                        p += 2
                        continue
                    if text[p] in ("\n", "\r"):
                        nxt_ln = p + 2 if (text[p] == "\r" and p + 1 < n and text[p + 1] == "\n") else p + 1
                        q = nxt_ln
                        while q < n and text[q] in (" ", "\t"):
                            q += 1
                        if q < n and text[q] in ("\n", "\r"):
                            ok = False
                            break
                        p = nxt_ln
                        continue
                    if delim == ")" and text[p] == "(":
                        ok = False
                        break
                    p += 1
                if ok and p < n and text[p] == delim:
                    p += 1
                    while p < n and text[p] in (" ", "\t"):
                        p += 1
                    if p < n and text[p] == "\r":
                        p += 1
                    if p < n and text[p] == "\n":
                        p += 1
                        while p < n and text[p] in (" ", "\t"):
                            p += 1
                else:
                    if dead_title_starts is not None and p >= n:
                        dead_title_starts[delim] = min(dead_title_starts.get(delim, n), title_open)
                    ok = False
        if ok and p < n and text[p] == ")":
            return p
    if hit_eof_unclosed or p >= n:
        dead_dest_runs.update(
            u for u in unclosed_opens
            if u == open_p or (u + 1 < n and text[u + 1] not in ("<", " ", "\t", "\n", "\r"))
        )
    elif len(unclosed_opens) > 1:
        dead_dest_runs.update(
            u for u in unclosed_opens[:-1]
            if u == open_p or (u + 1 < n and text[u + 1] not in ("<", " ", "\t", "\n", "\r"))
        )
    else:
        dead_dest_runs.add(open_p)
    return -1


def _expand_md_leading_cols(line: str, start: int = 0, base_col: int = 0) -> tuple[int, int]:
    """Compute CommonMark §2.2 4-column tab-expanded leading indent width; return (visual_cols, first_non_ws_idx)."""
    n = len(line)
    i = start
    col = base_col
    while i < n:
        ch = line[i]
        if ch == " ":
            col += 1
        elif ch == "\t":
            col += 4 - (col % 4)
        else:
            break
        i += 1
    return col - base_col, i


def _update_list_content_col(line: str, active_col: int) -> int:
    """Track active CommonMark §5.2 list-item content column across lines (incl. nested same-line markers)."""
    q_end = _skip_md_quote_prefix(line, 0)
    rest = line[q_end:]
    if not rest.strip():
        return active_col
    sp_cols, sp_idx = _expand_md_leading_cols(rest, 0, 0)
    if active_col > 0 and sp_cols < active_col:
        active_col = 0
    if sp_cols > active_col + 3:
        return active_col

    cur_col = sp_cols
    cur_idx = sp_idx
    n_rest = len(rest)
    while cur_idx < n_rest:
        ch = rest[cur_idx]
        if ch in ("-", "*", "+"):
            marker_end_col = cur_col + 1
            if cur_idx + 1 == n_rest:
                return marker_end_col + 1
            if rest[cur_idx + 1] not in (" ", "\t"):
                break
            ws_cols, after_idx = _expand_md_leading_cols(rest, cur_idx + 1, marker_end_col)
            if after_idx == n_rest or ws_cols >= 5:
                return marker_end_col + 1
            active_col = marker_end_col + max(ws_cols, 1)
            cur_col = active_col
            cur_idx = after_idx
            next_sp_cols, next_sp_idx = _expand_md_leading_cols(rest, cur_idx, cur_col)
            if next_sp_cols > 3:
                break
            cur_col += next_sp_cols
            cur_idx = next_sp_idx
            continue
        if ch.isdigit():
            d = cur_idx
            while d < n_rest and d - cur_idx < 9 and rest[d].isdigit():
                d += 1
            if d < n_rest and rest[d] in (".", ")"):
                marker_end_col = cur_col + (d - cur_idx) + 1
                if d + 1 == n_rest:
                    return marker_end_col + 1
                if rest[d + 1] not in (" ", "\t"):
                    break
                ws_cols, after_idx = _expand_md_leading_cols(rest, d + 1, marker_end_col)
                if after_idx == n_rest or ws_cols >= 5:
                    return marker_end_col + 1
                active_col = marker_end_col + max(ws_cols, 1)
                cur_col = active_col
                cur_idx = after_idx
                next_sp_cols, next_sp_idx = _expand_md_leading_cols(rest, cur_idx, cur_col)
                if next_sp_cols > 3:
                    break
                cur_col += next_sp_cols
                cur_idx = next_sp_idx
                continue
        break
    return active_col


def _is_hidden_md_dest(raw_dest: str, *, allow_empty: bool = False) -> bool:
    """True when a CommonMark §4.7 destination resolves to empty or '#' after backslash/HTML entity decoding."""
    if allow_empty and raw_dest == "":
        return True
    unesc = re.sub(r"\\([!\"#$%&'()*+,\-./:;<=>?@\[\\\]^_`{|}~])", r"\1", raw_dest)
    decoded = html.unescape(unesc)
    if allow_empty and decoded == "":
        return True
    return decoded.startswith("#")


def _consume_hidden_md_ref(text: str, pos: int, *, max_indent: int = 3, any_dest: bool = False) -> int:
    """Consume a CommonMark §4.7 link-reference definition (incl. inside blockquotes/lists)."""
    n = len(text)
    cur = _skip_md_container_prefix(text, pos)
    col = 0
    while cur < n and text[cur] in (" ", "\t"):
        step = (4 - (col % 4)) if text[cur] == "\t" else 1
        if col + step > max_indent:
            break
        col += step
        cur += 1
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
        if ch in ("\n", "\r"):
            nxt_ln = cur + 2 if (ch == "\r" and cur + 1 < n and text[cur + 1] == "\n") else cur + 1
            j = _skip_md_quote_prefix(text, nxt_ln)
            while j < n and text[j] in (" ", "\t"):
                j += 1
            if j < n and text[j] in ("\r", "\n"):
                return -1
            cur = nxt_ln
            continue
        cur += 1
    if close_bracket == -1 or close_bracket + 1 >= n or text[close_bracket + 1] != ":":
        return -1
    if any_dest and not text[label_start:close_bracket].strip():
        return -1

    cur = close_bracket + 2
    while cur < n and text[cur] in (" ", "\t"):
        cur += 1
    if cur < n and text[cur] in ("\r", "\n"):
        if text[cur] == "\r" and cur + 1 < n and text[cur + 1] == "\n":
            cur += 2
        else:
            cur += 1
        cur = _skip_md_quote_prefix(text, cur)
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
        if not any_dest and not _is_hidden_md_dest(dest, allow_empty=True):
            return -1
        cur = j + 1
    else:
        dest_start = cur
        while cur < n and text[cur] not in (" ", "\t", "\r", "\n"):
            cur += 1
        dest = text[dest_start:cur]
        if not dest or (not any_dest and not _is_hidden_md_dest(dest, allow_empty=False)):
            return -1

    ws_start = cur
    while cur < n and text[cur] in (" ", "\t"):
        cur += 1
    if cur == n:
        return n
    if text[cur] in ("\r", "\n"):
        next_line = cur + 2 if (text[cur] == "\r" and cur + 1 < n and text[cur + 1] == "\n") else cur + 1
        t_cur = _skip_md_quote_prefix(text, next_line)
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


class _Html5ContextStack:
    """Amortized O(N) WHATWG HTML5 §13.2.4.2 / §13.2.6.5 foreign & scope-barrier context stack.

    Shared by both ``_strip_hidden_markup()`` and ``_consume_hidden_element()`` so SVG/MathML
    foreign content, HTML/MathML integration points, special-category elements, and scope barriers
    (``template``, ``table``, ``td``, ``th``, ``caption``, ``object``, ``applet``, ``marquee``)
    are enforced consistently with zero quadratic reverse-scan paths.
    """

    __slots__ = (
        "frames",
        "base_len",
        "foreign_scopes",
        "html_scopes",
        "nonspecial_scopes",
        "table_scopes",
        "extra_barriers",
        "html_ip_depth",
    )

    def __init__(
        self,
        initial: list[tuple[str, str]] | None = None,
        *,
        extra_barriers: frozenset[str] = frozenset(),
    ) -> None:
        self.frames: list[tuple[str, str]] = list(initial) if initial else []
        self.base_len: int = len(self.frames)
        self.foreign_scopes: list[dict[str, int]] = [{}]
        self.html_scopes: list[tuple[str, dict[str, int]]] = [("", {})]
        self.nonspecial_scopes: list[dict[str, int]] = [{}]
        self.table_scopes: list[int] = [0]
        self.extra_barriers: frozenset[str] = extra_barriers
        self.html_ip_depth: int = sum(1 for k, _ in self.frames if k == "html_ip")

    def __len__(self) -> int:
        return len(self.frames)

    def above_base(self) -> bool:
        return len(self.frames) > self.base_len

    def top_kind(self) -> str:
        return self.frames[-1][0] if self.frames else "html"

    def top_tag(self) -> str:
        return self.frames[-1][1] if self.frames else ""

    def in_html_ip(self) -> bool:
        """True when an active HTML/MathML integration point encloses the current HTML scope."""
        return self.html_ip_depth > 0 and self.frames[-1][0] in ("html_ip", "html")

    def push(self, kind: str, tag: str) -> None:
        self.frames.append((kind, tag))
        if kind == "html_ip":
            self.html_ip_depth += 1
        if kind == "html":
            self.foreign_scopes.append({})
            if tag in _HTML5_SCOPE_BARRIER_TAGS or tag in self.extra_barriers:
                self.html_scopes.append((tag, {}))
            else:
                sc = self.html_scopes[-1][1]
                sc[tag] = sc.get(tag, 0) + 1
            if tag in _HTML5_SPECIAL_TAGS:
                self.nonspecial_scopes.append({})
            else:
                ns = self.nonspecial_scopes[-1]
                ns[tag] = ns.get(tag, 0) + 1
            if tag in ("template", "select"):
                self.table_scopes.append(0)
            elif tag == "table":
                self.table_scopes[-1] += 1
        else:
            fs = self.foreign_scopes[-1]
            fs[tag] = fs.get(tag, 0) + 1
            self.html_scopes.append(("", {}))
            self.nonspecial_scopes.append({})
            self.table_scopes.append(0)

    def pop(self) -> tuple[str, str]:
        old_kind, old_tag = self.frames.pop()
        if old_kind == "html_ip":
            self.html_ip_depth -= 1
        if old_kind == "html":
            self.foreign_scopes.pop()
            if old_tag in _HTML5_SCOPE_BARRIER_TAGS or old_tag in self.extra_barriers:
                self.html_scopes.pop()
            else:
                sc = self.html_scopes[-1][1]
                sc[old_tag] = sc.get(old_tag, 1) - 1
            if old_tag in _HTML5_SPECIAL_TAGS:
                self.nonspecial_scopes.pop()
            else:
                ns = self.nonspecial_scopes[-1]
                ns[old_tag] = ns.get(old_tag, 1) - 1
            if old_tag in ("template", "select"):
                self.table_scopes.pop()
            elif old_tag == "table":
                self.table_scopes[-1] -= 1
        else:
            fs = self.foreign_scopes[-1]
            fs[old_tag] = fs.get(old_tag, 1) - 1
            self.html_scopes.pop()
            self.nonspecial_scopes.pop()
            self.table_scopes.pop()
        return old_kind, old_tag

    def pop_raw_foreign(self) -> None:
        while len(self.frames) > self.base_len and self.frames[-1][0] in _FOREIGN_ROOT_TAGS:
            self.pop()

    def can_close(self, close_name: str) -> bool:
        if len(self.frames) <= self.base_len:
            return False
        top_k, top_t = self.frames[-1]
        if top_k in _FOREIGN_ROOT_TAGS:
            return (
                close_name in _HTML5_FOREIGN_BREAKOUT_END_TAGS
                or top_t == close_name
                or self.foreign_scopes[-1].get(close_name, 0) > 0
            )
        if top_k == "html_ip":
            return top_t == close_name
        # top_k == "html"
        if close_name == "table":
            return self.table_scopes[-1] > 0
        if close_name not in _HTML5_SPECIAL_TAGS:
            return self.nonspecial_scopes[-1].get(close_name, 0) > 0
        barrier_tag, sc = self.html_scopes[-1]
        return close_name == barrier_tag or sc.get(close_name, 0) > 0

    def handle_end_tag(self, close_name: str) -> bool:
        """Apply an end tag above ``base_len`` in amortized O(1) per pushed frame; return True if matched."""
        if len(self.frames) <= self.base_len:
            return False
        top_k, top_t = self.frames[-1]
        if top_k in _FOREIGN_ROOT_TAGS:
            if close_name in _HTML5_FOREIGN_BREAKOUT_END_TAGS:
                self.pop_raw_foreign()
                return True
            if top_t == close_name:
                self.pop()
                return True
            if self.foreign_scopes[-1].get(close_name, 0) > 0:
                while len(self.frames) > self.base_len and self.frames[-1][0] != "html":
                    _, popped_t = self.pop()
                    if popped_t == close_name:
                        break
                return True
            return False
        if top_k == "html_ip":
            if top_t == close_name:
                self.pop()
                return True
            return False
        # top_k == "html"
        if close_name == "table":
            if self.table_scopes[-1] > 0:
                while len(self.frames) > self.base_len and self.frames[-1][0] == "html":
                    _, popped_t = self.pop()
                    if popped_t == "table":
                        break
                return True
            return False
        if close_name not in _HTML5_SPECIAL_TAGS:
            if self.nonspecial_scopes[-1].get(close_name, 0) > 0:
                while len(self.frames) > self.base_len and self.frames[-1][0] == "html":
                    _, popped_t = self.pop()
                    if popped_t == close_name:
                        break
                return True
            return False
        barrier_tag, sc = self.html_scopes[-1]
        if close_name == barrier_tag or sc.get(close_name, 0) > 0:
            while len(self.frames) > self.base_len and self.frames[-1][0] == "html":
                _, popped_t = self.pop()
                if popped_t == close_name:
                    break
            return True
        return False


def _line_container_shape(text: str, line_start: int, line_eol: int) -> tuple[int, int, int]:
    """Return (quote_depth, content_start_col, content_pos) after CommonMark blockquote/list prefixes."""
    cur = line_start
    col = 0
    quote_depth = 0
    while cur < line_eol:
        p = cur
        c = col
        spaces = 0
        while p < line_eol and spaces < 3 and text[p] == " ":
            p += 1
            c += 1
            spaces += 1
        if p >= line_eol:
            break
        ch = text[p]
        if ch == ">":
            quote_depth += 1
            p += 1
            c += 1
            if p < line_eol and text[p] in (" ", "\t"):
                c += (4 - (c % 4)) if text[p] == "\t" else 1
                p += 1
            cur, col = p, c
            continue
        if ch in ("-", "*", "+") and p + 1 < line_eol and text[p + 1] in (" ", "\t"):
            c += 1 + ((4 - ((c + 1) % 4)) if text[p + 1] == "\t" else 1)
            p += 2
            extra = 0
            while p < line_eol and extra < 3 and text[p] == " ":
                p += 1
                c += 1
                extra += 1
            cur, col = p, c
            continue
        if ch.isdigit():
            d = p
            while d < line_eol and d - p < 9 and text[d].isdigit():
                d += 1
            if d < line_eol and text[d] in (".", ")") and d + 1 < line_eol and text[d + 1] in (" ", "\t"):
                c += (d - p) + 1
                c += (4 - (c % 4)) if text[d + 1] == "\t" else 1
                p = d + 2
                extra = 0
                while p < line_eol and extra < 3 and text[p] == " ":
                    p += 1
                    c += 1
                    extra += 1
                cur, col = p, c
                continue
        break
    return quote_depth, col, cur


def _line_quote_depth_and_indent(text: str, line_start: int, line_eol: int) -> tuple[int, int, bool]:
    """Return (quote_depth, leading_col_indent, is_blank) for CommonMark Type-1 container continuation."""
    cur = line_start
    col = 0
    qdepth = 0
    while cur < line_eol:
        p = cur
        c = col
        spaces = 0
        while p < line_eol and spaces < 3 and text[p] == " ":
            p += 1
            c += 1
            spaces += 1
        if p < line_eol and text[p] == ">":
            qdepth += 1
            p += 1
            c += 1
            if p < line_eol and text[p] in (" ", "\t"):
                c += (4 - (c % 4)) if text[p] == "\t" else 1
                p += 1
            cur, col = p, c
            continue
        break
    while cur < line_eol and text[cur] in (" ", "\t"):
        col += (4 - (col % 4)) if text[cur] == "\t" else 1
        cur += 1
    return qdepth, col, (cur >= line_eol)


def _consume_hidden_element(
    text: str,
    start: int,
    tname: str,
    hidden_scanner: _TagScanner,
    *,
    in_foreign: str = "",
    attrs: str = "",
) -> int:
    """Consume the body and matching closing tag of a hidden HTML/SVG/MathML element in guaranteed amortized O(N) time.

    Models WHATWG HTML5 §13.2.4.2 / §13.2.6.4.7 / §13.2.6.5 foreign content (<svg>/<math>),
    foreign breakout start/end tags, foreign end-tag unwinding, MathML <mglyph>/<malignmark> re-entry,
    HTML/MathML integration points, special-category elements, and scope barriers (template/table/td).
    """
    n = len(text)
    is_root_foreign = bool(in_foreign) or tname in _FOREIGN_ROOT_TAGS
    raw_close = None if is_root_foreign else _RAW_TEXT_CLOSE_RE.get(tname)
    if raw_close is not None:
        m = raw_close.search(text, start)
        if m is None:
            return n
        gt = text.find(">", m.end())
        return n if gt == -1 else gt + 1

    depth = 1
    initial: list[tuple[str, str]] = []
    if tname in _FOREIGN_ROOT_TAGS:
        initial.append((tname, tname))
    elif in_foreign == "svg":
        initial.append(("html_ip" if tname in _SVG_HTML_INTEGRATION_TAGS else "svg", tname))
    elif in_foreign == "math":
        initial.append(("html_ip" if _is_math_integration_point(tname, attrs) else "math", tname))
    root_is_html = not initial
    root_is_special_html = root_is_html and (tname in _HTML5_SPECIAL_TAGS)
    root_is_formatting = root_is_html and (tname in _HTML5_FORMATTING_TAGS)
    root_is_table = root_is_html and (tname == "table")
    if root_is_html and tname == "p":
        extra_barriers = _HTML5_BUTTON_EXTRA_BARRIERS
    elif root_is_html and tname == "li":
        extra_barriers = _HTML5_LIST_EXTRA_BARRIERS
    else:
        extra_barriers = frozenset()
    ctx = _Html5ContextStack(initial, extra_barriers=extra_barriers)
    if root_is_table:
        ctx.table_scopes[0] = 1
    # WHATWG HTML5 §13.2.4.3 / §13.2.6.4.7 Adoption Agency Algorithm: count orphaned same-tag active
    # formatting elements above the last formatting marker (cleared only when popping a marker/foreign/ip).
    afe_orphans: list[int] = [0]

    def _ctx_push_with_afe(kind: str, tag: str) -> None:
        ctx.push(kind, tag)
        if root_is_formatting and (kind != "html" or tag in _HTML5_AFE_MARKERS):
            afe_orphans.append(0)

    def _ctx_pop_with_afe() -> tuple[str, str]:
        old_k, old_t = ctx.pop()
        if root_is_formatting and (old_k != "html" or old_t in _HTML5_AFE_MARKERS) and len(afe_orphans) > 1:
            afe_orphans.pop()
        return old_k, old_t

    def _ctx_handle_end_with_afe(close_name: str) -> bool:
        if not root_is_formatting:
            return ctx.handle_end_tag(close_name)
        if not ctx.can_close(close_name):
            return False
        before_len = len(ctx)
        # Re-run pop loop keeping afe_orphans synchronized on marker/foreign/ip pops and direct same-tag pops
        top_k, top_t = ctx.frames[-1]
        if top_k in _FOREIGN_ROOT_TAGS:
            if close_name in _HTML5_FOREIGN_BREAKOUT_END_TAGS:
                while ctx.above_base() and ctx.frames[-1][0] in _FOREIGN_ROOT_TAGS:
                    _ctx_pop_with_afe()
                return True
            if top_t == close_name:
                _ctx_pop_with_afe()
                return True
            while ctx.above_base() and ctx.frames[-1][0] != "html":
                _, pt = _ctx_pop_with_afe()
                if pt == close_name:
                    break
            return True
        if top_k == "html_ip":
            if top_t == close_name:
                _ctx_pop_with_afe()
                return True
            return False
        if close_name == "table":
            while ctx.above_base() and ctx.frames[-1][0] == "html":
                _, pt = _ctx_pop_with_afe()
                if pt == "table":
                    break
            return True
        while ctx.above_base() and ctx.frames[-1][0] == "html":
            _, pt = _ctx_pop_with_afe()
            if pt == close_name:
                # Direct match of same-tag formatting element removes it from BOTH SOE and AFE
                if close_name == tname and afe_orphans[-1] > 0:
                    afe_orphans[-1] -= 1
                break
        return len(ctx) < before_len

    names = _TagNameRuns(text)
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
                and m_close.end() < n
                and (text[m_close.end()] in ">/" or text[m_close.end()].isspace())
            ):
                close_name = m_close.group(0).lower()
                gt = text.find(">", m_close.end())
                if gt == -1:
                    return n
                if ctx.above_base():
                    # WHATWG §13.2.6.4.15: </table> inside <table hidden><tr><td>... closes inner cells & root table
                    if (
                        root_is_table
                        and close_name == "table"
                        and len(ctx.table_scopes) == 1
                        and ctx.table_scopes[0] == 1
                    ):
                        while ctx.above_base():
                            ctx.pop()
                        depth -= 1
                        pos = gt + 1
                        continue
                    _ctx_handle_end_with_afe(close_name)
                    pos = gt + 1
                    continue
                if close_name == tname:
                    if root_is_formatting and afe_orphans[-1] > 0:
                        # WHATWG §13.2.6.4.7 AAA step 6: consume orphaned active formatting entry without closing root
                        afe_orphans[-1] -= 1
                        pos = gt + 1
                        continue
                    depth -= 1
                    pos = gt + 1
                    continue
                pos = gt + 1
                continue
        name_end = names.end(lt + 1)
        if (
            name_end != -1
            and name_end < n
            and (text[name_end] in ">/" or text[name_end].isspace())
        ):
            tag_end = hidden_scanner.find_tag_end(name_end)
            if tag_end != -1:
                nested_name = text[lt + 1:name_end].lower()
                nested_attrs = text[name_end:tag_end]
                top_kind = ctx.top_kind()
                top_tag = ctx.top_tag()
                in_raw_foreign = top_kind in _FOREIGN_ROOT_TAGS
                if in_raw_foreign and _is_foreign_breakout_start(nested_name, nested_attrs):
                    while ctx.above_base() and ctx.frames[-1][0] in _FOREIGN_ROOT_TAGS:
                        _ctx_pop_with_afe()
                    top_kind = ctx.top_kind()
                    top_tag = ctx.top_tag()
                    in_raw_foreign = top_kind in _FOREIGN_ROOT_TAGS
                is_foreign_sc = (in_raw_foreign or nested_name in _FOREIGN_ROOT_TAGS) and _is_html_self_closing(
                    nested_attrs
                )
                if nested_name in _FOREIGN_ROOT_TAGS:
                    if not is_foreign_sc:
                        if nested_name == tname and not ctx.above_base():
                            depth += 1
                        else:
                            _ctx_push_with_afe(nested_name, nested_name)
                    pos = tag_end + 1
                    continue
                if (
                    top_kind == "html_ip"
                    and top_tag in _MATH_TEXT_INTEGRATION_TAGS
                    and nested_name in _MATH_FOREIGN_REENTRY_TAGS
                ):
                    if not _is_html_self_closing(nested_attrs):
                        _ctx_push_with_afe("math", nested_name)
                    pos = tag_end + 1
                    continue
                if in_raw_foreign:
                    if not is_foreign_sc:
                        if top_kind == "svg" and nested_name in _SVG_HTML_INTEGRATION_TAGS:
                            _ctx_push_with_afe("html_ip", nested_name)
                        elif top_kind == "math" and _is_math_integration_point(nested_name, nested_attrs):
                            _ctx_push_with_afe("html_ip", nested_name)
                        elif nested_name == tname and not ctx.above_base():
                            depth += 1
                    pos = tag_end + 1
                    continue
                # HTML namespace (outer HTML or inside ANY active SVG/MathML integration point)
                # WHATWG §13.2.6.4.16 ("in select"): <input>/<keygen>/<textarea>/<select> pops an open <select>
                if (
                    ctx.above_base()
                    and ctx.html_scopes[-1][0] == "select"
                    and nested_name in _HTML5_SELECT_BREAKOUT_TAGS
                ):
                    _ctx_handle_end_with_afe("select")
                    if nested_name == "select":
                        pos = tag_end + 1
                        continue
                if (
                    in_foreign == "svg"
                    and not ctx.above_base()
                    and nested_name in _SVG_SELF_CLOSING_TAGS
                    and _is_html_self_closing(nested_attrs)
                ):
                    pos = tag_end + 1
                    continue
                nested_raw = _RAW_TEXT_CLOSE_RE.get(nested_name)
                if nested_raw is not None:
                    m_end = nested_raw.search(text, tag_end + 1)
                    if m_end is None:
                        return n
                    gt = text.find(">", m_end.end())
                    pos = n if gt == -1 else gt + 1
                    continue
                if nested_name not in _HTML_VOID_TAGS:
                    if ctx.in_html_ip():
                        # Inside any SVG/MathML HTML integration point (root OR nested): track all HTML children
                        _ctx_push_with_afe("html", nested_name)
                    elif root_is_special_html:
                        # Inside special HTML root: track scope barriers (incl. button for <p>, ol/ul for <li>, select, table)
                        if (
                            nested_name in _HTML5_SCOPE_BARRIER_TAGS
                            or nested_name in extra_barriers
                            or (ctx.table_scopes[-1] > 0 and nested_name in _HTML5_TABLE_INNER_TAGS)
                        ):
                            _ctx_push_with_afe("html", nested_name)
                        elif not ctx.above_base() and nested_name == tname:
                            depth += 1
                    else:
                        # Inside non-special HTML root (e.g. <span hidden>, <b hidden>): track special elements & AFE
                        if nested_name in _HTML5_SPECIAL_TAGS:
                            _ctx_push_with_afe("html", nested_name)
                        elif root_is_formatting and nested_name == tname and ctx.above_base():
                            _ctx_push_with_afe("html", nested_name)
                            afe_orphans[-1] += 1
                        elif not ctx.above_base() and nested_name == tname:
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


def _strip_hidden_markup_once_ex(
    text: str, *, preserve_lines: bool = False
) -> tuple[str, bool, bool]:
    """Single O(N) HTML/Obsidian/ref-comment hidden-markup pass returning (cleaned, html_ext_img, html_dangerous_uri)."""
    text = _strip_yaml_frontmatter_comments(text, preserve_lines=preserve_lines)
    if not text or ("<!--" not in text and "]:" not in text and "<" not in text and "%%" not in text):
        return text, False, False

    n = len(text)
    out: list[str] = []
    html_ext_img = False
    html_dangerous_uri = False
    line_buf: list[str] = []
    line_had_strip = False
    line_orig_nonempty = False
    changed = False
    foreign_ctx = _Html5ContextStack()
    names = _TagNameRuns(text)
    pre_end = -1
    rcdata_end = -1
    html_block_type = 0  # 0=none, 1..5=CM Types 1-5, 6=CM Types 6/7 (blank-line terminated)
    line_is_html_block = False
    html_qdepth = 0
    html_min_indent = 0
    can_start_type7 = True
    cm_link_def_end = -1
    list_content_col = 0
    close_foreign_next_gt = -1
    last_close_foreign_gt = -1
    next_pi_close = -1
    next_cdata_close = -1
    next_decl_gt = -1
    next_end_bogus_gt = -1
    link_dead_runs: set[int] = set()
    link_cursors = [text.find(">"), text.find("\n"), text.find("\r")]
    link_bt_skip_end = -1

    blank_limit = -1
    top_scanner = _TagScanner(text, 0)
    full_scanner = _TagScanner(text, n)

    cur_eol = -1
    bt_line_eol = -1
    bt_runs: dict[int, deque[int]] = {}

    def _flush_line(ending: str) -> None:
        nonlocal line_had_strip, line_orig_nonempty, line_is_html_block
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
        line_is_html_block = False

    # What _sync_type1_after_jump learned on earlier calls. Inside an HTML block it runs after every
    # stripped span, and each run used to search back to the start of the line (and, for the kind
    # of line break the text does not use, back to the start of the text) and on to the end of the
    # line, so one block with many comments cost the square of its length.
    sync_line_low = 0  # a line start, with no line break in text[sync_line_low:sync_line_high]
    sync_line_high = 0
    sync_shape_key = (-1, -1)
    sync_shape = (0, 0, True)
    sync_open_key = (0, -1)  # block type and line end for which no closing mark stands
    sync_open_from = 0  # from this index to that line end

    def _sync_type1_after_jump(jump_start: int, dest_pos: int) -> None:
        """Keep line_is_html_block/html_block_type exact when a multi-line tag or stripped span resumes mid-line."""
        nonlocal html_block_type, line_is_html_block, cur_eol, can_start_type7
        nonlocal sync_line_low, sync_line_high, sync_shape_key, sync_shape, sync_open_key, sync_open_from
        if dest_pos > cur_eol:
            cur_eol, _ = _line_end(text, dest_pos)
        if html_block_type == 0:
            return
        # The start of the line that holds dest_pos: one past the last line break before it.
        if dest_pos >= sync_line_high:
            last_break = max(
                text.rfind("\n", sync_line_high, dest_pos), text.rfind("\r", sync_line_high, dest_pos)
            )
            if last_break != -1:
                sync_line_low = last_break + 1
            sync_line_high = dest_pos
            dest_ln_start = sync_line_low
        elif dest_pos >= sync_line_low:
            dest_ln_start = sync_line_low
        else:
            dest_ln_start = max(text.rfind("\n", 0, dest_pos), text.rfind("\r", 0, dest_pos)) + 1
        if sync_shape_key != (dest_ln_start, cur_eol):
            sync_shape = _line_quote_depth_and_indent(text, dest_ln_start, cur_eol)
            sync_shape_key = (dest_ln_start, cur_eol)
        qd_d, ind_d, blank_d = sync_shape
        if (html_qdepth > 0 and qd_d < html_qdepth) or (
            html_min_indent > 0 and not blank_d and ind_d < html_min_indent
        ):
            html_block_type = 0
            line_is_html_block = False
            can_start_type7 = True
            return
        if html_block_type == 6:
            if blank_d or _BLANK_LINE_RE.search(text, jump_start, dest_pos) is not None:
                html_block_type = 0
                line_is_html_block = False
                can_start_type7 = True
                return
            line_is_html_block = True
            return
        line_is_html_block = True
        if sync_open_key == (html_block_type, cur_eol) and jump_start >= sync_open_from:
            # Looked for from an index at or before this one: no closing mark up to the line end.
            closed_blk = False
        else:
            if html_block_type == 1:
                closed_blk = _CM_TYPE1_END_RE.search(text, jump_start, cur_eol) is not None
            else:
                close_mark = _CM_BLOCK_CLOSE_MARKS.get(html_block_type)
                closed_blk = close_mark is not None and text.find(close_mark, jump_start, cur_eol) != -1
            if not closed_blk:
                sync_open_key = (html_block_type, cur_eol)
                sync_open_from = jump_start
        if closed_blk:
            html_block_type = 0
            can_start_type7 = True

    def _preserve_newlines(start_idx: int, end_idx: int) -> None:
        if preserve_lines and end_idx > start_idx:
            nl_count = _count_line_breaks(text, start_idx, end_idx)
            if nl_count:
                _flush_line("\n" * nl_count)
        _sync_type1_after_jump(start_idx, end_idx)

    i = 0
    while i < n:
        at_line_start = not line_buf and not line_had_strip and (i == 0 or text[i - 1] in ("\n", "\r"))
        if at_line_start:
            eol, next_line = _line_end(text, i)
            cur_eol = eol
            line = text[i:eol]

            qd_cur, ind_cur, blank_cur = _line_quote_depth_and_indent(text, i, eol)
            if html_block_type != 0:
                if html_qdepth > 0 and qd_cur < html_qdepth:
                    html_block_type = 0
                    can_start_type7 = True
                elif html_min_indent > 0 and not blank_cur and ind_cur < html_min_indent:
                    html_block_type = 0
                    can_start_type7 = True
                elif html_block_type == 6 and blank_cur:
                    html_block_type = 0
                    can_start_type7 = True
            line_is_html_block = html_block_type != 0
            p_hb = i
            sp_cols = 0
            qd_open = 0
            cont_col = 0
            cont_pos = i
            if html_block_type == 0:
                qd_open, cont_col, cont_pos = _line_container_shape(text, i, eol)
                p_hb = cont_pos
                while p_hb < eol and text[p_hb] in (" ", "\t"):
                    step = (4 - ((cont_col + sp_cols) % 4)) if text[p_hb] == "\t" else 1
                    if sp_cols + step > 3:
                        sp_cols += step
                        break
                    sp_cols += step
                    p_hb += 1
                if sp_cols <= 3 and p_hb < eol and text[p_hb] == "<":
                    started_t = 0
                    if _CM_TYPE1_START_RE.match(text, p_hb, eol) is not None:
                        started_t = 1
                    elif text.startswith("<!--", p_hb):
                        started_t = 2
                    elif text.startswith("<?", p_hb):
                        started_t = 3
                    elif text.startswith("<![CDATA[", p_hb):
                        started_t = 5
                    elif _CM_TYPE4_START_RE.match(text, p_hb, eol) is not None:
                        started_t = 4
                    elif _CM_TYPE6_START_RE.match(text, p_hb, eol) is not None:
                        started_t = 6
                    elif (can_start_type7 or cont_pos > i) and _is_cm_type7_open_or_close(line, p_hb - i):
                        started_t = 6
                    if started_t != 0:
                        html_block_type = started_t
                        line_is_html_block = True
                        html_qdepth = qd_open
                        html_min_indent = cont_col if (cont_pos > i and qd_open == 0) else 0
            if html_block_type in (1, 2, 3, 4, 5):
                end_hit = (
                    (html_block_type == 1 and _CM_TYPE1_END_RE.search(line) is not None)
                    or (html_block_type == 2 and "-->" in line)
                    or (html_block_type == 3 and "?>" in line)
                    or (html_block_type == 4 and ">" in line)
                    or (html_block_type == 5 and "]]>" in line)
                )
                if end_hit:
                    html_block_type = 0
                    can_start_type7 = True

            if not line_is_html_block:
                bare_after_cont = line[cont_pos - i:]
                open_m = _FENCE_OPEN.fullmatch(bare_after_cont)
                if open_m:
                    token = open_m.group(1) or open_m.group(2)
                    fence_char = token[0]
                    fence_len = len(token)
                    fence_qdepth = qd_open
                    fence_min_indent = cont_col if (cont_pos > i and qd_open == 0) else 0
                    out.append(text[i:next_line])
                    i = next_line
                    while i < n:
                        f_eol, f_next = _line_end(text, i)
                        f_qd, f_ind, f_blank = _line_quote_depth_and_indent(text, i, f_eol)
                        if (fence_qdepth > 0 and f_qd < fence_qdepth) or (
                            fence_min_indent > 0 and not f_blank and f_ind < fence_min_indent
                        ):
                            break
                        _, _, f_cont_pos = _line_container_shape(text, i, f_eol)
                        f_bare = text[f_cont_pos:f_eol]
                        out.append(text[i:f_next])
                        i = f_next
                        close_m = _FENCE_CLOSE.fullmatch(f_bare)
                        if close_m and close_m.group(1)[0] == fence_char and len(close_m.group(1)) >= fence_len:
                            break
                    can_start_type7 = True
                    continue

                if blank_cur:
                    can_start_type7 = True
                elif i < cm_link_def_end:
                    can_start_type7 = True
                elif can_start_type7 and sp_cols >= 4:
                    # CommonMark §4.4 indented code block (cannot interrupt paragraph; keeps non-paragraph state)
                    can_start_type7 = True
                else:
                    bare_tail = line[p_hb - i:] if sp_cols <= 3 else ""
                    if can_start_type7 and bare_tail.startswith("["):
                        any_def_end = _consume_hidden_md_ref(
                            text, i, max_indent=list_content_col + 3, any_dest=True
                        )
                        if any_def_end != -1:
                            cm_link_def_end = any_def_end
                    if i < cm_link_def_end:
                        can_start_type7 = True
                    elif bare_tail and (
                        _CM_ATX_HEADING_RE.match(bare_tail) is not None
                        or _CM_THEMATIC_BREAK_RE.match(bare_tail) is not None
                        or _CM_EMPTY_LIST_ITEM_RE.match(bare_tail) is not None
                        or (not can_start_type7 and _CM_SETEXT_UNDERLINE_RE.match(bare_tail) is not None)
                    ):
                        can_start_type7 = True
                    else:
                        can_start_type7 = False
            else:
                can_start_type7 = html_block_type == 0

            next_list_col = _update_list_content_col(line, list_content_col)
            ref_end = _consume_hidden_md_ref(text, i, max_indent=list_content_col + 3)
            list_content_col = next_list_col
            if ref_end != -1:
                changed = True
                if preserve_lines:
                    nl_count = _count_line_breaks(text, i, ref_end)
                    if nl_count:
                        if out and out[-1].endswith("\r"):
                            out[-1] = out[-1][:-1] + "\n"
                        out.append("\n" * nl_count)
                i = ref_end
                can_start_type7 = True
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

        if ch == "]":
            if i + 1 < n and text[i + 1] == "(":
                paren_end = _parse_inline_link_paren(text, i + 1, link_dead_runs, link_cursors)
                if paren_end != -1 and paren_end + 1 > link_bt_skip_end:
                    link_bt_skip_end = paren_end + 1
            line_buf.append("]")
            line_orig_nonempty = True
            i += 1
            continue

        if ch == "`":
            if i < link_bt_skip_end or i < rcdata_end or line_is_html_block:
                line_buf.append("`")
                line_orig_nonempty = True
                i += 1
                continue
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

        if ch == "<" and i >= rcdata_end:
            m_auto = _CM_AUTOLINK_RE.match(text, i)
            if m_auto is not None:
                if m_auto.end() > link_bt_skip_end:
                    link_bt_skip_end = m_auto.end()
                line_buf.append("<")
                line_orig_nonempty = True
                i += 1
                continue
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
                if (
                    "\n" not in raw_comment
                    and "\r" not in raw_comment
                    and _SAFE_ANCHOR_TOKEN_RE.fullmatch(inner_comment)
                    and _only_space(text, end + 3, cur_eol)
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

            if text.startswith("<?", i):
                if next_pi_close != -2:
                    if next_pi_close < i + 2:
                        next_pi_close = text.find(">", i + 2)
                        if next_pi_close == -1:
                            next_pi_close = -2
                end_pi = next_pi_close + 1 if next_pi_close != -2 else n
                changed = True
                line_had_strip = True
                line_orig_nonempty = True
                _preserve_newlines(i, end_pi)
                i = end_pi
                if i > cur_eol:
                    cur_eol, _ = _line_end(text, i)
                continue

            if text.startswith("<![CDATA[", i):
                if next_cdata_close != -2:
                    if next_cdata_close < i + 9:
                        next_cdata_close = text.find("]]>", i + 9)
                        if next_cdata_close == -1:
                            next_cdata_close = -2
                end_cd = next_cdata_close + 3 if next_cdata_close != -2 else n
                changed = True
                line_had_strip = True
                line_orig_nonempty = True
                _preserve_newlines(i, end_cd)
                i = end_cd
                if i > cur_eol:
                    cur_eol, _ = _line_end(text, i)
                continue

            if text.startswith("<!", i):
                is_cm_type4 = i + 2 < n and text[i + 2].isascii() and text[i + 2].isalpha()
                if next_decl_gt != -2:
                    if next_decl_gt < i + 2:
                        next_decl_gt = text.find(">", i + 2)
                        if next_decl_gt == -1:
                            next_decl_gt = -2
                if is_cm_type4:
                    end_decl = next_decl_gt + 1 if next_decl_gt != -2 else n
                else:
                    if i < pre_end:
                        bogus_limit = pre_end
                    else:
                        if i >= blank_limit:
                            blank_m = _BLANK_LINE_RE.search(text, i)
                            blank_limit = blank_m.start() if blank_m is not None else n
                            top_scanner.set_limit(blank_limit, i)
                        bogus_limit = blank_limit
                    if next_decl_gt != -2 and next_decl_gt < bogus_limit:
                        end_decl = next_decl_gt + 1
                    elif text.startswith("<!-", i):
                        end_decl = bogus_limit
                    else:
                        end_decl = -1
                if end_decl != -1:
                    changed = True
                    line_had_strip = True
                    line_orig_nonempty = True
                    _preserve_newlines(i, end_decl)
                    i = end_decl
                    if i > cur_eol:
                        cur_eol, _ = _line_end(text, i)
                    continue

            if text.startswith("</", i) and (i + 2 >= n or not (text[i + 2].isascii() and text[i + 2].isalpha())):
                if not text.startswith("</>", i):
                    if i < pre_end:
                        bogus_limit = pre_end
                    else:
                        if i >= blank_limit:
                            blank_m = _BLANK_LINE_RE.search(text, i)
                            blank_limit = blank_m.start() if blank_m is not None else n
                            top_scanner.set_limit(blank_limit, i)
                        bogus_limit = blank_limit
                    if next_end_bogus_gt != -2:
                        if next_end_bogus_gt < i + 2:
                            next_end_bogus_gt = text.find(">", i + 2)
                            if next_end_bogus_gt == -1:
                                next_end_bogus_gt = -2
                    if next_end_bogus_gt != -2 and next_end_bogus_gt < bogus_limit:
                        end_bg = next_end_bogus_gt + 1
                        changed = True
                        line_had_strip = True
                        line_orig_nonempty = True
                        _preserve_newlines(i, end_bg)
                        i = end_bg
                        if i > cur_eol:
                            cur_eol, _ = _line_end(text, i)
                        continue

            if foreign_ctx.above_base() and i >= rcdata_end and i + 1 < n and text[i + 1] == "/":
                m_close_f = _HTML_TAG_NAME_RE.match(text, i + 2)
                if (
                    m_close_f is not None
                    and m_close_f.end() < n
                    and (text[m_close_f.end()] in ">/" or text[m_close_f.end()].isspace())
                ):
                    close_f_name = m_close_f.group(0).lower()
                    if foreign_ctx.can_close(close_f_name) and close_foreign_next_gt != -2:
                        if close_foreign_next_gt < m_close_f.end():
                            close_foreign_next_gt = text.find(">", m_close_f.end())
                            if close_foreign_next_gt == -1:
                                close_foreign_next_gt = -2
                        if close_foreign_next_gt != -2 and close_foreign_next_gt > last_close_foreign_gt:
                            last_close_foreign_gt = close_foreign_next_gt
                            foreign_ctx.handle_end_tag(close_f_name)

            name_end = names.end(i + 1) if i >= rcdata_end else -1
            if (
                name_end != -1
                and name_end < n
                and (text[name_end] in ">/" or text[name_end].isspace())
            ):
                # A type-1 name has at most _CM_TYPE1_NAME_MAX characters and lower() never shortens a
                # string, so a longer name is not one of them. The name is copied in full only once its
                # tag end is known, where the read moves past it.
                if i < pre_end or (
                    name_end - i - 1 <= _CM_TYPE1_NAME_MAX and text[i + 1:name_end].lower() in _CM_TYPE1_TAGS
                ):
                    tag_end = full_scanner.find_tag_end(name_end)
                else:
                    if i >= blank_limit:
                        blank_m = _BLANK_LINE_RE.search(text, i)
                        blank_limit = blank_m.start() if blank_m is not None else n
                        top_scanner.set_limit(blank_limit, i)
                    tag_end = top_scanner.find_tag_end(name_end)
                if tag_end != -1:
                    tname = text[i + 1:name_end].lower()
                    if tname in ("pre", "textarea") and tag_end >= pre_end:
                        close_re = _PRE_CLOSE_RE if tname == "pre" else _TEXTAREA_CLOSE_RE
                        m_pre = close_re.search(text, tag_end + 1)
                        if m_pre is not None:
                            gt_pre = text.find(">", m_pre.end())
                            close_end = (gt_pre + 1) if gt_pre != -1 else n
                            if close_end > pre_end:
                                pre_end = close_end
                        else:
                            pre_end = n
                    attrs = text[name_end:tag_end]
                    top_kind = foreign_ctx.top_kind()
                    top_tag = foreign_ctx.top_tag()
                    in_raw_foreign = top_kind in _FOREIGN_ROOT_TAGS
                    # WHATWG HTML5 §13.2.6.5: foreign-content breakout start tags pop raw foreign frames to HTML
                    if in_raw_foreign and _is_foreign_breakout_start(tname, attrs):
                        foreign_ctx.pop_raw_foreign()
                        top_kind = foreign_ctx.top_kind()
                        top_tag = foreign_ctx.top_tag()
                        in_raw_foreign = top_kind in _FOREIGN_ROOT_TAGS
                    is_foreign_sc = (in_raw_foreign or tname in _FOREIGN_ROOT_TAGS) and _is_html_self_closing(attrs)
                    is_html_self_closing_title = (
                        not in_raw_foreign and tname == "title" and _is_html_self_closing(attrs)
                    )
                    is_tag_hidden, tag_ext_img, tag_dangerous_uri = _classify_hidden_open_tag(tname, attrs)
                    if (
                        is_tag_hidden
                        or (top_kind == "svg" and tname in _SVG_HIDDEN_META_TAGS)
                        or is_html_self_closing_title
                    ):
                        if tag_ext_img:
                            html_ext_img = True
                        if tag_dangerous_uri:
                            html_dangerous_uri = True
                        changed = True
                        line_had_strip = True
                        line_orig_nonempty = True
                        if tname in _HTML_VOID_TAGS or is_foreign_sc:
                            end_idx = tag_end + 1
                        else:
                            end_idx = _consume_hidden_element(
                                text,
                                tag_end + 1,
                                tname,
                                full_scanner,
                                in_foreign=top_kind if in_raw_foreign else "",
                                attrs=attrs,
                            )
                        _preserve_newlines(i, end_idx)
                        i = end_idx
                        if i > cur_eol:
                            cur_eol, _ = _line_end(text, i)
                        continue
                    if tname in _FOREIGN_ROOT_TAGS and not is_foreign_sc:
                        foreign_ctx.push(tname, tname)
                    elif (
                        top_kind == "html_ip"
                        and top_tag in _MATH_TEXT_INTEGRATION_TAGS
                        and tname in _MATH_FOREIGN_REENTRY_TAGS
                        and not _is_html_self_closing(attrs)
                    ):
                        foreign_ctx.push("math", tname)
                    elif in_raw_foreign and not is_foreign_sc:
                        if top_kind == "svg" and tname in _SVG_HTML_INTEGRATION_TAGS:
                            foreign_ctx.push("html_ip", tname)
                        elif top_kind == "math" and _is_math_integration_point(tname, attrs):
                            foreign_ctx.push("html_ip", tname)
                    elif not in_raw_foreign and tname in _RCDATA_NON_HIDDEN_TAGS:
                        rc_re = _RAW_TEXT_CLOSE_RE.get(tname)
                        if rc_re is not None:
                            m_rc = rc_re.search(text, tag_end + 1)
                            if m_rc is not None:
                                gt_rc = text.find(">", m_rc.end())
                                rcdata_end = max(rcdata_end, (gt_rc + 1) if gt_rc != -1 else n)
                            else:
                                rcdata_end = n
                    elif not in_raw_foreign and foreign_ctx.in_html_ip() and tname not in _HTML_VOID_TAGS:
                        foreign_ctx.push("html", tname)
                    segment = text[i:tag_end + 1]
                    if "\n" not in segment and "\r" not in segment:
                        line_buf.append(segment)
                        line_orig_nonempty = True
                    else:
                        parts = _CM_LINE_SPLIT_RE.findall(segment)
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
                        _sync_type1_after_jump(i, tag_end + 1)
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

    base = "".join(out) if changed else text
    return base, html_ext_img, html_dangerous_uri


_MD_REF_PREFIX_PAT = r"(?:[ \t]{0,3}(?:>|[-+*]|\d{1,9}[.)])[ \t]?)*[ \t]{0,3}"
_MD_REF_LABEL_PAT = r"(?:[^\[\]\\\r\n]|\\.){1,999}"
_MD_REF_DEF_LINE_RE = re.compile(
    rf"^(?P<prefix>{_MD_REF_PREFIX_PAT})\[(?P<label>{_MD_REF_LABEL_PAT})\]:[ \t]*(?P<dest><[^>\r\n]+>|[^\s\r\n]+)(?:[ \t]+(?:\"[^\r\n]*\"|'[^\r\n]*'|\([^\r\n]*\)))?[ \t]*$"
)
_MD_REF_DEF_HEAD_ONLY_RE = re.compile(
    rf"^(?P<prefix>{_MD_REF_PREFIX_PAT})\[(?P<label>{_MD_REF_LABEL_PAT})\]:[ \t]*$"
)
_MD_REF_DEF_LABEL_OPEN_RE = re.compile(
    rf"^(?P<prefix>{_MD_REF_PREFIX_PAT})\[(?P<label1>(?:[^\[\]\\\r\n]|\\.){{1,500}})$"
)
_MD_REF_DEF_LABEL_CLOSE_LINE_RE = re.compile(
    rf"^(?P<prefix>{_MD_REF_PREFIX_PAT})(?P<label2>(?:[^\[\]\\\r\n]|\\.){{0,500}})\]:[ \t]*(?P<dest><[^>\r\n]+>|[^\s\r\n]+)(?:[ \t]+(?:\"[^\r\n]*\"|'[^\r\n]*'|\([^\r\n]*\)))?[ \t]*$"
)
_MD_REF_DEF_NEXT_DEST_RE = re.compile(
    rf"^(?P<prefix>{_MD_REF_PREFIX_PAT})(?P<dest><[^>\r\n]+>|[^\s\r\n]+)(?:[ \t]+(?:\"[^\r\n]*\"|'[^\r\n]*'|\([^\r\n]*\)))?[ \t]*$"
)


def _norm_md_label(label: str) -> str:
    return " ".join(label.strip().split()).casefold()


def _strip_bq_prefix_with_depth(body: str) -> tuple[int, str]:
    """Strip CommonMark §5.1 blockquote '>' markers, expanding tabs to 4-column stops (§2.2)."""
    depth = 0
    col = 0
    i = 0
    n = len(body)
    while i < n:
        scan_i = i
        scan_col = col
        while scan_i < n and body[scan_i] in (" ", "\t"):
            if body[scan_i] == " ":
                scan_col += 1
            else:
                scan_col += 4 - (scan_col % 4)
            scan_i += 1
        if scan_col - col <= 3 and scan_i < n and body[scan_i] == ">":
            depth += 1
            scan_i += 1
            scan_col += 1
            if scan_i < n and body[scan_i] == " ":
                scan_i += 1
                scan_col += 1
            i = scan_i
            col = scan_col
        else:
            break
    return depth, body[i:]


def _extract_inline_paren_dest(chunk: str, open_p: int, close_p: int) -> str:
    """Extract the destination substring from a validated CommonMark inline link chunk[open_p:close_p+1]."""
    p = open_p + 1
    while p < close_p and chunk[p] in (" ", "\t", "\r", "\n"):
        p += 1
    if p >= close_p:
        return ""
    if chunk[p] == "<":
        end_ang = chunk.find(">", p + 1, close_p)
        return chunk[p : end_ang + 1] if end_ang != -1 else ""
    dest_start = p
    depth = 0
    while p < close_p and chunk[p] not in (" ", "\t", "\r", "\n"):
        if chunk[p] == "\\" and p + 1 < close_p:
            p += 2
            continue
        if chunk[p] == "(":
            depth += 1
        elif chunk[p] == ")":
            if depth == 0:
                break
            depth -= 1
        p += 1
    return chunk[dest_start:p]


def _neutralize_markdown_exfil_and_uris(
    text: str,
    *,
    preserve_lines: bool = False,
) -> tuple[str, bool, bool]:
    """Neutralize EchoLeak external Markdown images/ref-images and dangerous URI schemes in O(N) time.

    Grounded in CVE-2025-32711 / arXiv:2509.10540 (EchoLeak). Strictly skips fenced code blocks
    (respecting CommonMark §5.1 blockquote boundaries) and inline code spans, supports multiline
    ref defs, multiline inline images/links, nested image alt brackets, and backslash/entity
    escapes, while preserving local relative images, Obsidian ``![[...]]`` embeds, and normal
    external ``[text](https://...)`` hyperlinks.

    Returns ``(sanitized_text, found_external_image, found_dangerous_uri)``.
    """
    if not text:
        return text, False, False
    if "![" not in text and "](" not in text and "]:" not in text and "<" not in text:
        return text, False, False

    lines = _CM_LINE_SPLIT_RE.findall(text)
    if not lines:
        return text, False, False

    # Pass 1: Identify fenced code lines (blockquote-bounded) and collect external/dangerous ref defs
    # (including CommonMark §4.7 two-line '[label]:\n dest' definitions).
    in_fence = False
    fence_char = ""
    fence_len = 0
    fence_bq_depth = 0
    line_in_fence: list[bool] = []
    line_bq_depths: list[int] = []
    line_bodies: list[str] = []
    line_eols: list[str] = []

    for raw_line in lines:
        eol = raw_line[len(raw_line.rstrip("\r\n")) :]
        body = raw_line[: len(raw_line) - len(eol)]
        line_bodies.append(body)
        line_eols.append(eol)
        bq_depth, stripped_bq = _strip_bq_prefix_with_depth(body)
        line_bq_depths.append(bq_depth)
        if in_fence and bq_depth < fence_bq_depth:
            in_fence = False
            fence_char = ""
            fence_len = 0
            fence_bq_depth = 0
        if in_fence:
            line_in_fence.append(True)
            m_cl = _FENCE_CLOSE.fullmatch(stripped_bq)
            if m_cl and m_cl.group(1)[0] == fence_char and len(m_cl.group(1)) >= fence_len:
                in_fence = False
                fence_char = ""
                fence_len = 0
                fence_bq_depth = 0
            continue
        m_op = _FENCE_OPEN.fullmatch(stripped_bq)
        if m_op:
            tok = m_op.group(1) or m_op.group(2)
            in_fence = True
            fence_char = tok[0]
            fence_len = len(tok)
            fence_bq_depth = bq_depth
            line_in_fence.append(True)
            continue
        line_in_fence.append(False)

    ref_defs: dict[str, str] = {}
    ref_def_lines: dict[int, tuple[str, str]] = {}
    num_lines = len(lines)
    idx = 0
    while idx < num_lines:
        if line_in_fence[idx]:
            idx += 1
            continue
        body = line_bodies[idx]
        m_ref = _MD_REF_DEF_LINE_RE.match(body)
        if m_ref:
            cls = _classify_uri_dest(m_ref.group("dest"))
            if cls in ("external", "dangerous"):
                norm_lbl = _norm_md_label(m_ref.group("label"))
                if norm_lbl:
                    ref_defs.setdefault(norm_lbl, cls)
                    ref_def_lines[idx] = (norm_lbl, cls)
            idx += 1
            continue
        m_head = _MD_REF_DEF_HEAD_ONLY_RE.match(body)
        if m_head and idx + 1 < num_lines and not line_in_fence[idx + 1] and line_bq_depths[idx + 1] == line_bq_depths[idx]:
            m_next = _MD_REF_DEF_NEXT_DEST_RE.match(line_bodies[idx + 1])
            if m_next:
                cls = _classify_uri_dest(m_next.group("dest"))
                if cls in ("external", "dangerous"):
                    norm_lbl = _norm_md_label(m_head.group("label"))
                    if norm_lbl:
                        ref_defs.setdefault(norm_lbl, cls)
                        ref_def_lines[idx] = (norm_lbl, cls)
                        ref_def_lines[idx + 1] = (norm_lbl, cls)
                idx += 2
                continue
        m_open_lbl = _MD_REF_DEF_LABEL_OPEN_RE.match(body)
        if m_open_lbl and idx + 1 < num_lines and not line_in_fence[idx + 1] and line_bq_depths[idx + 1] == line_bq_depths[idx]:
            m_close_lbl = _MD_REF_DEF_LABEL_CLOSE_LINE_RE.match(line_bodies[idx + 1])
            if m_close_lbl:
                cls = _classify_uri_dest(m_close_lbl.group("dest"))
                if cls in ("external", "dangerous"):
                    norm_lbl = _norm_md_label(f"{m_open_lbl.group('label1')} {m_close_lbl.group('label2')}")
                    if norm_lbl:
                        ref_defs.setdefault(norm_lbl, cls)
                        ref_def_lines[idx] = (norm_lbl, cls)
                        ref_def_lines[idx + 1] = (norm_lbl, cls)
                idx += 2
                continue
        idx += 1

    # Pass 2: Scan maximal non-fenced text spans in guaranteed O(N) time (supports multiline inline
    # images/links, nested brackets, CommonMark autolinks, and arbitrary-depth '!'*K reassembly).
    referenced_img_labels: set[str] = set()
    found_ext_img = False
    found_dangerous_uri = False
    changed = False

    def _scan_inline_chunk(chunk: str) -> str:
        nonlocal found_ext_img, found_dangerous_uri, changed
        if "![" not in chunk and "](" not in chunk and "<" not in chunk:
            return chunk
        n = len(chunk)
        bt_runs = _index_line_backticks(chunk, 0, n)
        dead_dest_runs: set[int] = set()
        dead_title_starts: dict[str, int] = {}
        cursors = [chunk.find(">"), chunk.find("\n"), chunk.find("\r")]
        # Precompute matching '[' -> ']' pairs in a single linear O(N) pass (skipping backslash
        # escapes, inline backtick code spans, and blank-line paragraph breaks) so bracket
        # lookup is strictly O(1) even on adversarial nested inputs like '!['*2000 + ']'*2000.
        matching_close: dict[int, int] = {}
        has_nested_open: set[int] = set()
        br_stack: list[tuple[int, bool]] = []
        p_bt_runs = {k: deque(v) for k, v in bt_runs.items()}
        p_idx = 0
        while p_idx < n:
            pc = chunk[p_idx]
            if pc == "\\" and p_idx + 1 < n:
                p_idx += 2
                continue
            if pc == "`":
                pj = p_idx + 1
                while pj < n and chunk[pj] == "`":
                    pj += 1
                rlen = pj - p_idx
                pq = p_bt_runs.get(rlen)
                pclose = -1
                if pq:
                    while pq and pq[0] < pj:
                        pq.popleft()
                    if pq:
                        pclose = pq.popleft()
                p_idx = (pclose + rlen) if pclose != -1 else pj
                continue
            if (pc == "\n" and p_idx + 1 < n and chunk[p_idx + 1] == "\n") or (
                pc == "\r" and p_idx + 3 < n and chunk[p_idx : p_idx + 4] == "\r\n\r\n"
            ):
                br_stack.clear()
                p_idx += 2 if pc == "\n" else 4
                continue
            if pc == "[":
                if br_stack:
                    br_stack[-1] = (br_stack[-1][0], True)
                br_stack.append((p_idx, False))
            elif pc == "]" and br_stack:
                o_pos, nested = br_stack.pop()
                matching_close[o_pos] = p_idx
                if nested:
                    has_nested_open.add(o_pos)
                    if br_stack:
                        br_stack[-1] = (br_stack[-1][0], True)
            p_idx += 1

        i = 0
        out_parts: list[str] = []
        chunk_changed = False

        while i < n:
            ch = chunk[i]
            if ch == "\\" and i + 1 < n:
                out_parts.append(chunk[i : i + 2])
                i += 2
                continue
            if ch == "`":
                j = i + 1
                while j < n and chunk[j] == "`":
                    j += 1
                run_len = j - i
                q = bt_runs.get(run_len)
                close_start = -1
                if q:
                    while q and q[0] < j:
                        q.popleft()
                    if q:
                        close_start = q.popleft()
                if close_start != -1:
                    close_end = close_start + run_len
                    out_parts.append(chunk[i:close_end])
                    i = close_end
                    continue
                out_parts.append(chunk[i:j])
                i = j
                continue

            if ch == "<":
                # CommonMark §6.5 autolink check (e.g. <javascript:alert(1)>, <data:text/html,...>)
                lim = min(n, i + 512)
                gt_pos = -1
                for k_al in range(i + 1, lim):
                    ck = chunk[k_al]
                    if ck == ">":
                        gt_pos = k_al
                        break
                    if ck in ("<", " ", "\t", "\r", "\n"):
                        break
                if gt_pos != -1 and _classify_uri_dest(chunk[i : gt_pos + 1]) == "dangerous":
                    found_dangerous_uri = True
                    chunk_changed = True
                    changed = True
                    i = gt_pos + 1
                    continue

            fused_bang = False
            is_img = ch == "!" and i + 1 < n and chunk[i + 1] == "["
            if not is_img and ch == "[" and out_parts and out_parts[-1] == "!":
                # Defeat arbitrary-depth '!'*K + '[a](https://...)'*K reassembly in one O(N) pass:
                # stripping the prior image fused an already-emitted '!' with the current '['.
                fused_bang = True
                is_img = True
            if is_img or ch == "[":
                open_br = i if (fused_bang or not is_img) else (i + 1)
                close_br = matching_close.get(open_br, -1)
                # Preserve Obsidian [[wikilink]] and ![[embed]] unless immediately followed by '(' or '['
                if (
                    not fused_bang
                    and open_br + 1 < n
                    and chunk[open_br + 1] == "["
                    and not (close_br != -1 and close_br + 1 < n and chunk[close_br + 1] in ("(", "["))
                ):
                    out_parts.append(chunk[i : open_br + 2])
                    i = open_br + 2
                    continue
                if close_br != -1:
                    label_text = chunk[open_br + 1 : close_br]
                    after = close_br + 1
                    # Case 1: Inline destination (...) via proven O(N) CommonMark parser
                    if after < n and chunk[after] == "(":
                        close_paren = _parse_inline_link_paren(
                            chunk, after, dead_dest_runs, cursors, dead_title_starts
                        )
                        if close_paren != -1:
                            raw_dest = _extract_inline_paren_dest(chunk, after, close_paren)
                            cls = _classify_uri_dest(raw_dest)
                            if is_img and cls in ("external", "dangerous"):
                                if fused_bang:
                                    out_parts.pop()
                                if cls == "external":
                                    found_ext_img = True
                                else:
                                    found_dangerous_uri = True
                                chunk_changed = True
                                changed = True
                                if preserve_lines:
                                    nl_cnt = _count_line_breaks(chunk, i, close_paren + 1)
                                    if nl_cnt:
                                        out_parts.append("\n" * nl_cnt)
                                i = close_paren + 1
                                continue
                            if (not is_img or fused_bang) and cls == "dangerous":
                                found_dangerous_uri = True
                                chunk_changed = True
                                changed = True
                                out_parts.append(f"[{label_text}]")
                                if preserve_lines:
                                    nl_cnt = _count_line_breaks(chunk, after, close_paren + 1)
                                    if nl_cnt:
                                        out_parts.append("\n" * nl_cnt)
                                i = close_paren + 1
                                continue
                    # Case 2: Reference-style image ![alt][ref], ![ref][], or shortcut ![ref]
                    if is_img and ref_defs:
                        ref_end = after
                        ref_key = ""
                        if after < n and chunk[after] == "[":
                            r_close = matching_close.get(after, -1)
                            if r_close != -1 and after not in has_nested_open:
                                inner = chunk[after + 1 : r_close]
                                ref_key = _norm_md_label(inner if inner.strip() else label_text)
                                ref_end = r_close + 1
                        elif after >= n or chunk[after] not in ("(", "["):
                            ref_key = _norm_md_label(label_text)
                            ref_end = after
                        if ref_key and ref_key in ref_defs:
                            if fused_bang:
                                out_parts.pop()
                            cls = ref_defs[ref_key]
                            referenced_img_labels.add(ref_key)
                            if cls == "external":
                                found_ext_img = True
                            else:
                                found_dangerous_uri = True
                            chunk_changed = True
                            changed = True
                            if preserve_lines:
                                nl_cnt = _count_line_breaks(chunk, i, ref_end)
                                if nl_cnt:
                                    out_parts.append("\n" * nl_cnt)
                            i = ref_end
                            continue
            out_parts.append(ch)
            i += 1
        return "".join(out_parts) if chunk_changed else chunk

    # Pass 2: Group contiguous non-fenced lines (excluding ref-def lines) and scan once.
    blocks: list[tuple[str, int, str, str]] = []
    pos = 0
    while pos < num_lines:
        if pos in ref_def_lines:
            blocks.append(("ref", pos, lines[pos], lines[pos]))
            pos += 1
            continue
        if line_in_fence[pos]:
            blocks.append(("fence", pos, lines[pos], lines[pos]))
            pos += 1
            continue
        start_pos = pos
        while pos < num_lines and not line_in_fence[pos] and pos not in ref_def_lines:
            pos += 1
        span_raw = "".join(lines[start_pos:pos])
        span_new = _scan_inline_chunk(span_raw)
        blocks.append(("text", start_pos, span_raw, span_new))

    # Pass 3: Strip dangerous ref-def lines and external ref-def lines referenced by images.
    final_blocks: list[str] = []
    for kind, idx_b, span_raw, span_new in blocks:
        if kind == "ref":
            norm_lbl, cls = ref_def_lines[idx_b]
            if cls == "dangerous" or norm_lbl in referenced_img_labels:
                if cls == "dangerous":
                    found_dangerous_uri = True
                else:
                    found_ext_img = True
                changed = True
                if preserve_lines:
                    final_blocks.append(line_eols[idx_b])
                continue
            final_blocks.append(span_raw)
            continue
        if kind == "fence" or span_new == span_raw:
            final_blocks.append(span_raw)
            continue
        if preserve_lines:
            final_blocks.append(span_new)
        else:
            for ln in _CM_LINE_SPLIT_RE.findall(span_new):
                if ln.strip() or not span_raw.strip():
                    final_blocks.append(ln)

    return ("".join(final_blocks) if changed else text), found_ext_img, found_dangerous_uri


def _strip_hidden_markup_ex(
    text: str, *, preserve_lines: bool = False
) -> tuple[str, bool, bool]:
    """Iterate HTML hidden-markup stripping + EchoLeak/URI neutralization to fixed point (bounded O(N)).

    Defeats single-pass reassembly payloads (e.g. ``!![a](https://a)[b](https://b)``,
    ``<i![a](https://a)mg src="https://b">``, ``[x](jav![a](https://a)ascript:1)``) and
    returns exact ``(cleaned_text, found_external_image, found_dangerous_uri)``.
    """
    if not text:
        return text, False, False
    cur = text
    any_ext_img = False
    any_dangerous_uri = False
    for _ in range(16):
        prev = cur
        cur, h_ext, h_uri = _strip_hidden_markup_once_ex(cur, preserve_lines=preserve_lines)
        cur, m_ext, m_uri = _neutralize_markdown_exfil_and_uris(cur, preserve_lines=preserve_lines)
        any_ext_img = any_ext_img or h_ext or m_ext
        any_dangerous_uri = any_dangerous_uri or h_uri or m_uri
        if cur == prev:
            break
    return cur, any_ext_img, any_dangerous_uri


def _strip_hidden_markup(text: str, *, preserve_lines: bool = False) -> str:
    """Strip non-rendered HTML/Obsidian comments, hidden Markdown link-ref comments, hidden HTML/SVG, and EchoLeak images/URIs in O(N) time."""
    cleaned, _, _ = _strip_hidden_markup_ex(text, preserve_lines=preserve_lines)
    return cleaned


def sanitize_hidden_text(text: str, *, preserve_lines: bool = False) -> str:
    """Strip invisible smuggling, ANSI/C0 escapes, non-rendered hidden markup, and EchoLeak external images in O(N) time."""
    if not text:
        return text
    cleaned = _strip_invisible_smuggling(text)
    return _strip_hidden_markup(cleaned, preserve_lines=preserve_lines)


def sanitize_markdown_body(text: str, *, preserve_lines: bool = True) -> str:
    """Sanitize invisible smuggling, ANSI/C0 escapes, hidden markup, and EchoLeak external images across the whole note in O(N) time.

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
    """Content-free check for invisible smuggling, ANSI/C0 escapes, hidden markup, external images, or dangerous URIs."""
    if not text:
        return {
            "has_invisible_smuggling": False,
            "has_hidden_markup": False,
            "invisible_runs": 0,
            "has_ansi_escapes": False,
            "has_external_image_exfil": False,
            "has_dangerous_uri": False,
        }
    inv_runs = len(_DANGEROUS_INVISIBLE_RE.findall(text))
    no_inv = _DANGEROUS_INVISIBLE_RE.sub("", text) if inv_runs else text
    stripped_inv, ansi_runs = _strip_terminal_escapes(no_inv)
    stripped_final, ext_img, dangerous_uri = _strip_hidden_markup_ex(
        stripped_inv, preserve_lines=True
    )
    return {
        "has_invisible_smuggling": (inv_runs > 0) or (ansi_runs > 0),
        "has_hidden_markup": stripped_final != stripped_inv,
        "invisible_runs": inv_runs + ansi_runs,
        "has_ansi_escapes": ansi_runs > 0,
        "has_external_image_exfil": ext_img,
        "has_dangerous_uri": dangerous_uri,
    }
