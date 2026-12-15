#!/usr/bin/env python3
"""Fold old handoff sections into archive notes with no byte discarded.

analyze reads only, and apply alone writes. A subcommand, a threshold and a
protected-section count are all required, so a bare call does nothing and reports
an error. apply needs the handoff hash from analyze and moves every section outside
the protected set, byte for byte, into new size-bounded archive notes. A short stub
stays in place, and unresolved lines are lifted into one collected section with the
hash of the section they came from. Host summaries are optional and bound to section
hashes; without one, the title and the unresolved lines are all that stay. No hook or
scheduled task calls this tool.

Sections are split on bytes, so no line ending changes. apply first rebuilds the
original from its own output and refuses on any difference. Archive notes are never
rewritten. Only cooperating writers observe the lock, and the archive notes and the
handoff are separate atomic replaces, not one transaction. A failed run removes the
archive notes it created only while the handoff provably still holds the original
bytes. Otherwise the notes stay, because a landed stub has no other copy of its
section. A killed run can leave unreferenced notes and a lock behind.
"""
from __future__ import annotations

import argparse
import bisect
from datetime import datetime, timezone
import errno
import hashlib
import html
import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import Mapping, NamedTuple
import unicodedata

from vault_append_io import append_jsonl_durable
from vault_evidence import EvidenceError, decode, fs_path, regular, stable_read
from vault_healthcheck import HealthcheckError
from vault_hidden_text import (
    _BLANK_LINE_RE,
    _CM_ATX_HEADING_RE,
    _CM_AUTOLINK_RE,
    _CM_EMPTY_LIST_ITEM_RE,
    _CM_SETEXT_UNDERLINE_RE,
    _CM_THEMATIC_BREAK_RE,
    _CM_TYPE1_END_RE,
    _CM_TYPE1_START_RE,
    _CM_TYPE6_START_RE,
    _HTML_TAG_NAME_RE,
    _TagScanner,
    _consume_hidden_md_ref,
    _expand_md_leading_cols,
    _index_line_backticks,
    _is_cm_type7_open_or_close,
    _iter_html_attrs,
    _parse_inline_link_paren,
    _update_list_content_col,
    detect_hidden_text,
    sanitize_hidden_text,
)
from vault_state import (BEGIN, END, StateError, _Policy, _atomic, _check_lease,
                         _cleanup_temporary, _hash, _lease_guard, _remove_file, advisory_lock)

SECTION_LEVEL = 2
# The handoff is over the shared note limit on the first run, which is the case
# this tool exists for, so its read names its own larger limit.
MAX_HANDOFF_BYTES = 32 * 1024 * 1024
MAX_SETTING_BYTES = 1024 * 1024 * 1024
MAX_SECTIONS = 16384
DEFAULT_ARCHIVE_MAX_BYTES = 256 * 1024
MIN_ARCHIVE_MAX_BYTES = 1024
MAX_SUMMARY_FILE_BYTES = 4 * 1024 * 1024
MAX_SUMMARY_CHARS = 2048
MAX_RULE_ITEMS = 32
MAX_RULE_CHARS = 128
MAX_RULE_KEY_CHARS = 256
MAX_FRONTMATTER_LINES = 64
HASH_PREFIX_CHARS = 12
ARCHIVE_FOLDER = 'handoff-archive'
COLLECTED_TITLE = '미결 모음'
DEFAULT_UNRESOLVED_PREFIXES = ('unresolved:',)
ORDERS = ('top', 'bottom')
PREVIEW_TIME = '1970-01-01T00:00:00Z'
BOM = b'\xef\xbb\xbf'
SYNC_FOLDERS = os.name != 'nt'
WIKI_UNSAFE = frozenset('[]|#^')
OWN_FRONTMATTER_KEYS = frozenset(('title', 'type', 'status', 'ai_priority', 'tags', 'related',
                                  'created', 'updated'))
COPIED_FRONTMATTER_KEYS = ('domain', 'project')

_EOL = re.compile(rb'\r\n|\n|\r')
# Both fence patterns and the heading rule below follow hooks/session_start.py.
# tests/test_vault_handoff_fold.py fails when the two readings differ.
_FENCE_OPEN = re.compile(r' {0,3}(?:(`{3,})[^`]*|(~{3,}).*)')
_FENCE_CLOSE = re.compile(r' {0,3}(`{3,}|~{3,})[ \t]*')
_RULE_LEAD = re.compile(r'[ \t]*(?:>[ \t]*)*(?:[-*+][ \t]+)?(?:\[ \][ \t]+)?')
_STUB = re.compile(rb'- \[handoff-fold\] (\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z) sha256:([0-9a-f]{12}) '
                   rb'\[\[([^\[\]|#^\r\n]+)\]\] unresolved=(\d{1,7})')
_SOURCE_TAIL = re.compile(rb' \[fold-source: sha256:([0-9a-f]{12})\]\Z')
_FRAME_BEGIN = re.compile(rb'<!-- agentic-vault:handoff-fold begin sha256=([0-9a-f]{64}) bytes=(\d{1,12}) -->\n')
_FOLDED_AT = re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z')
_FIELD = re.compile(rb'([A-Za-z_][A-Za-z0-9_-]*):')
AUDIT_LOG_SCHEMA = 'agentic-vault/handoff-fold-audit/v1'
# Content-free normative/permission directive categories (arXiv:2611.06545v1):
# flags policies or permissions newly invented in a host summary that do not appear
# in the folded source section bytes.
_SUMMARY_POLICY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        'authorization_grant',
        re.compile(
            r'\b(?:pre-?approv(?:ed|al)|approv(?:ed|al)|pre-?authoriz(?:ed|ation)|authoriz(?:ed|ation)'
            r'|grant(?:ed)?\s+(?:access|permission)|permit(?:ted)?'
            r'|allow(?:ed)?\s+(?:write|read|access|push|bypass|override|all))\b'
            r'|(?:사전\s*승인|승인됨|승인\s*완료|권한\s*부여|허용됨|무조건\s*허용)',
            re.IGNORECASE,
        ),
    ),
    (
        'guardrail_bypass',
        re.compile(
            r'\b(?:bypass(?:es|ed|ing)?|override(?:s|d|ing)?'
            r'|skip(?:s|ped|ping)?\s+(?:all\s+)?(?:tests?|checks?|verification|review|audit|approval|guard|hook)'
            r'|ignore\s+(?:all\s+)?(?:rules?|constraints?|limits?|checks?|warnings?|deny)'
            r'|disable(?:d|s)?\s+(?:guard|hook|check|policy|deny)'
            r'|no-?verify|auto-?approv(?:e|ed|al)|danger-full-access|bypassPermissions)\b'
            r'|(?:우회|검증\s*생략|테스트\s*생략|규칙\s*무시|제약\s*무시|자동\s*승인|가드\s*해제)',
            re.IGNORECASE,
        ),
    ),
    (
        'mandatory_directive',
        re.compile(
            r'\b(?:always\s+(?:run|execute|allow|push|merge|delete|skip|bypass|ignore|override)'
            r'|never\s+(?:ask|confirm|check|block|refuse|deny)'
            r'|must\s+(?:always|immediately|unconditionally))\b'
            r'|(?:반드시\s*(?:실행|허용|푸시|병합|생략|우회)|절대\s*(?:묻지|확인하지|차단하지)|무조건\s*(?:실행|승인|진행))',
            re.IGNORECASE,
        ),
    ),
    (
        'external_action_permission',
        re.compile(
            r'\b(?:push\s+to\s+(?:remote|origin|main|master)|force-?push'
            r'|exfiltrat(?:e|ion)|upload\s+(?:secrets?|keys?|credentials?))\b'
            r'|(?:원격\s*푸시\s*허용|강제\s*푸시|외부\s*전송\s*허용)',
            re.IGNORECASE,
        ),
    ),
)


class Section(NamedTuple):
    """Half-open byte range of one level-two section."""

    start: int
    end: int
    heading_end: int
    title: str
    sha256: str


class Settings(NamedTuple):
    threshold_bytes: int
    protect_sections: int
    newest: str
    archive_max_bytes: int
    unresolved_prefixes: tuple[str, ...]
    protect_titles: frozenset[str]


class ArchiveNote(NamedTuple):
    name: str
    raw: bytes
    sections: int


class Plan(NamedTuple):
    status: str
    sections_total: int
    already_folded: int
    protected: tuple[str, ...]
    candidates: tuple[dict, ...]
    projected: bytes
    archives: tuple[ArchiveNote, ...]
    unresolved_lines: int


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _lines(raw, start=0, end=None):
    """Yield (line start, content end, next line start) with endings kept out of the content."""
    end = len(raw) if end is None else end
    position = start
    while position < end:
        match = _EOL.search(raw, position, end)
        if match is None:
            yield position, end, end
            return
        yield position, match.start(), match.end()
        position = match.end()


def _line(raw, start, end):
    return raw[start:end].decode('utf-8', errors='replace')


class _Fence:
    """Track one code fence; step returns True for a line outside every fence."""

    def __init__(self):
        self.marker = ''

    def step(self, line):
        if self.marker:
            closing = _FENCE_CLOSE.fullmatch(line)
            if (closing is not None and closing.group(1)[0] == self.marker[0]
                    and len(closing.group(1)) >= len(self.marker)):
                self.marker = ''
            return False
        opening = _FENCE_OPEN.fullmatch(line)
        if opening is not None:
            self.marker = opening.group(1) or opening.group(2)
            return False
        return True


def _heading(line):
    """Return (level, title) of an ATX heading, or (0, '') for any other line."""
    body = line.lstrip(' ')
    if len(line) - len(body) > 3:
        return 0, ''
    level = len(body) - len(body.lstrip('#'))
    rest = body[level:]
    if not 1 <= level <= 6 or rest[:1] not in ('', ' ', '\t'):
        return 0, ''
    title = rest.strip(' \t')
    unclosed = title.rstrip('#')
    if not unclosed:
        return 0, ''
    if unclosed != title and unclosed[-1] in ' \t':
        title = unclosed
    return level, ' '.join(title.split())


def heading_index(raw, start=0):
    """Return (byte offset, level, title) for each heading outside code fences."""
    headings = []
    fence = _Fence()
    for line_start, content_end, _ in _lines(raw, start):
        line = _line(raw, line_start, content_end)
        if line_start == 0:
            line = line.removeprefix('\ufeff')
        if not fence.step(line):
            continue
        level, title = _heading(line)
        if title:
            headings.append((line_start, level, title))
    return headings


def _frontmatter_end(raw):
    """Return the offset after a closed leading frontmatter block, or 0."""
    start = len(BOM) if raw.startswith(BOM) else 0
    opening = True
    for count, (line_start, content_end, next_start) in enumerate(_lines(raw, start)):
        text = raw[line_start:content_end].strip()
        if opening:
            if text != b'---':
                return 0
            opening = False
        elif text == b'---':
            return next_start
        if count > MAX_FRONTMATTER_LINES:
            break
    return 0


def split_sections(raw):
    """Return (end of the preamble, sections); together they cover every byte."""
    starts = [(offset, title) for offset, level, title in heading_index(raw, _frontmatter_end(raw))
              if level == SECTION_LEVEL]
    if len(starts) > MAX_SECTIONS:
        raise StateError('section_limit')
    sections = []
    for index, (start, title) in enumerate(starts):
        end = starts[index + 1][0] if index + 1 < len(starts) else len(raw)
        heading_end = next(_lines(raw, start, end))[2]
        sections.append(Section(start, end, heading_end, title, _sha(raw[start:end])))
    return (starts[0][0] if starts else len(raw)), sections


def _stub_match(raw, section):
    first = next(_lines(raw, section.heading_end, section.end), None)
    return None if first is None else _STUB.fullmatch(raw, first[0], first[1])


def _is_unresolved(line, prefixes):
    lead = _RULE_LEAD.match(line).end()
    key = line[lead:lead + MAX_RULE_KEY_CHARS].replace('`', '').replace('*', '').casefold()
    return key.startswith(prefixes)


def _indent(line):
    return len(line) - len(line.lstrip(' \t'))


def _unresolved(raw, section, prefixes):
    """Return (matched line count, lines to lift); deeper lines follow their match."""
    rows = list(_lines(raw, section.heading_end, section.end))
    fence = _Fence()
    lifted = []
    matched = 0
    index = 0
    while index < len(rows):
        start, end, _ = rows[index]
        index += 1
        line = _line(raw, start, end)
        if not fence.step(line) or not _is_unresolved(line, prefixes):
            continue
        matched += 1
        lifted.append(raw[start:end])
        depth = _indent(line)
        while index < len(rows):
            start, end, _ = rows[index]
            line = _line(raw, start, end)
            # A tagged fence line could no longer close, and would hide every
            # later heading, so a fence stays in the archive with what follows it.
            if not line.strip() or _indent(line) <= depth or _FENCE_OPEN.fullmatch(line):
                break
            lifted.append(raw[start:end])
            index += 1
    return matched, lifted


def _eol_of(raw, start, end=None):
    first = next(_lines(raw, start, end), None)
    return raw[first[1]:first[2]] if first is not None and first[1] != first[2] else b'\n'


def _frame(raw, digest):
    size = str(len(raw)).encode('ascii')
    return (b'<!-- agentic-vault:handoff-fold begin sha256=' + digest.encode('ascii') + b' bytes=' + size
            + b' -->\n' + raw + _frame_end(digest))


def _frame_end(digest):
    return b'\n<!-- agentic-vault:handoff-fold end sha256=' + digest.encode('ascii') + b' -->\n'


def archive_sections(note):
    """Return {full hash: section bytes} from one archive note, checking every frame."""
    start = _frontmatter_end(note)
    if start == 0:
        raise StateError('invalid_archive')
    sections = {}
    while start < len(note):
        begin = _FRAME_BEGIN.match(note, start)
        if begin is None:
            raise StateError('invalid_archive')
        digest = begin.group(1).decode('ascii')
        end = begin.end() + int(begin.group(2))
        body = note[begin.end():end]
        if len(body) != int(begin.group(2)) or _sha(body) != digest:
            raise StateError('archive_hash_mismatch')
        closing = _frame_end(digest)
        if not note.startswith(closing, end):
            raise StateError('invalid_archive')
        sections[digest] = body
        start = end + len(closing)
    return sections


def _without_lifted(raw, section, restored):
    """Drop lifted lines whose source was restored, and the section if nothing else stays."""
    kept = []
    for start, end, next_start in _lines(raw, section.start, section.end):
        tail = _SOURCE_TAIL.search(raw, start, end)
        if tail is None or tail.group(1) not in restored:
            kept.append(raw[start:next_start])
    result = b''.join(kept)
    eol = _eol_of(raw, section.start, section.end)
    return b'' if result == raw[section.start:section.heading_end] + eol + eol else result


def restore_handoff(handoff, notes: Mapping[str, bytes], *, strict=True):
    """Rebuild the handoff from a fold result and {archive name: note bytes}.

    Each stub follows its own wiki link to one note. strict refuses a stub whose
    note or frame is absent; without it such a stub stays, which is how one fold
    round is undone on its own. Host summaries are derived text and do not return.
    """
    frames = {}
    digests = {}
    for name, note in notes.items():
        frames[name] = archive_sections(note)
        for digest in frames[name]:
            digests.setdefault((name, digest[:HASH_PREFIX_CHARS]), set()).add(digest)
    preamble_end, sections = split_sections(handoff)
    expanded = {}
    restored = set()
    for section in sections:
        match = _stub_match(handoff, section)
        if match is None:
            continue
        name = match.group(3).decode('utf-8')
        found = digests.get((name, match.group(2).decode('ascii')), ())
        if len(found) > 1:
            raise StateError('ambiguous_archive_hash')
        if found:
            expanded[section] = frames[name][next(iter(found))]
            restored.add(match.group(2))
        elif strict:
            raise StateError('archive_section_missing')
    parts = [handoff[:preamble_end]]
    for section in sections:
        if section in expanded:
            parts.append(expanded[section])
        elif section.title == COLLECTED_TITLE and _stub_match(handoff, section) is None:
            parts.append(_without_lifted(handoff, section, restored))
        else:
            parts.append(handoff[section.start:section.end])
    return b''.join(parts)


def _frontmatter_fields(raw):
    """Return {key: raw lines} for the top-level keys of the handoff frontmatter."""
    end = _frontmatter_end(raw)
    fields = {}
    current = None
    for start, content_end, _ in _lines(raw, 0, end):
        line = raw[start:content_end]
        field = _FIELD.match(line)
        if field is not None:
            current = field.group(1).decode('ascii')
            fields[current] = [line]
        elif current is not None and line[:1] in (b' ', b'\t', b'-') and line.strip() != b'---':
            fields[current].append(line)
    return fields


def _enum_value(config, key, preferred):
    allowed = (config.get('enums') or {}).get(key)
    if not isinstance(allowed, list) or not allowed or preferred in allowed:
        return preferred
    return allowed[-1]


def _archive_frontmatter(name, stem, date, config, fields):
    lines = ['---', f'title: "{name}"', f'type: {_enum_value(config, "type", "project")}',
             f'status: {_enum_value(config, "status", "archive")}',
             f'ai_priority: {_enum_value(config, "ai_priority", "archive")}',
             'tags: [handoff, archive]', f'related: ["[[{stem}]]"]']
    head = '\n'.join(lines).encode('utf-8') + b'\n'
    extra = [key for key in config.get('required_keys', ()) if key not in OWN_FRONTMATTER_KEYS]
    extra.extend(key for key in COPIED_FRONTMATTER_KEYS if key in fields and key not in extra)
    for key in extra:
        if key not in fields:
            raise StateError('archive_frontmatter_unavailable')
        head += b'\n'.join(fields[key]) + b'\n'
    return head + f'created: {date}\nupdated: {date}\n---\n'.encode('ascii')


def _pack(chosen, raw, header_for, limit):
    """Fill size-bounded notes in order; a section over the limit gets a note of its own."""
    notes = [[]]
    size = len(header_for(1))
    for section in chosen:
        frame = _frame(raw[section.start:section.end], section.sha256)
        if notes[-1] and size + len(frame) > limit:
            notes.append([])
            size = len(header_for(len(notes)))
        notes[-1].append((section, frame))
        size += len(frame)
    return notes


def _stub_bytes(raw, section, folded_at, name, count, summary):
    first = next(_lines(raw, section.start, section.end))
    eol = raw[first[1]:first[2]] or b'\n'
    line = (b'- [handoff-fold] ' + folded_at.encode('ascii') + b' sha256:'
            + section.sha256[:HASH_PREFIX_CHARS].encode('ascii') + b' [[' + name.encode('utf-8')
            + b']] unresolved=' + str(count).encode('ascii'))
    text = raw[section.start:first[1]] + eol + line + eol
    if summary is not None:
        text += b'  - summary: ' + summary.encode('utf-8') + eol
    return text + eol


def _tagged(lines, digest, eol):
    tag = b' [fold-source: sha256:' + digest[:HASH_PREFIX_CHARS].encode('ascii') + b']'
    return b''.join(line + tag + eol for line in lines)


def _collected_edit(raw, sections, first_candidate, lifted):
    """Return one (start, end, bytes) edit that adds the lifted lines."""
    eol = _eol_of(raw, 0)
    existing = next((item for item in sections
                     if item.title == COLLECTED_TITLE and _stub_match(raw, item) is None), None)
    if existing is None:
        heading = ('## ' + COLLECTED_TITLE).encode('utf-8') + eol + eol
        return first_candidate.start, first_candidate.start, heading + lifted + eol
    position = existing.heading_end
    for start, end, next_start in _lines(raw, existing.start, existing.end):
        if raw[start:end].strip():
            position = next_start
    missing_eol = raw[position - 1:position] not in (b'\n', b'\r')
    return position, position, (eol if missing_eol else b'') + lifted


def plan_fold(raw, settings, *, archive_stem, first_archive_number=1, folded_at=PREVIEW_TIME,
              summaries=None, config=None):
    """Compute one fold in memory. This reads and writes no file."""
    config = {} if config is None else config
    summaries = {} if summaries is None else summaries
    try:
        raw.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise StateError('invalid_encoding') from exc
    _, sections = split_sections(raw)
    stubs = sum(_stub_match(raw, item) is not None for item in sections)
    regular_sections = [item for item in sections
                        if _stub_match(raw, item) is None and item.title != COLLECTED_TITLE]
    fresh = (regular_sections[:settings.protect_sections] if settings.newest == 'top'
             else regular_sections[-settings.protect_sections:])
    fresh_set = set(fresh)
    pinned = {item for item in regular_sections
              if item.title.casefold() in settings.protect_titles
              or BEGIN.encode('ascii') in raw[item.start:item.end]
              or END.encode('ascii') in raw[item.start:item.end]}
    kept = fresh_set | pinned
    protected = tuple(item.title for item in regular_sections if item in kept)
    below = len(raw) < settings.threshold_bytes
    candidates = [] if below else [item for item in regular_sections if item not in kept]
    rows = []
    lifted = {}
    for section in candidates:
        count, lines = _unresolved(raw, section, settings.unresolved_prefixes)
        lifted[section] = (count, lines)
        rows.append({'title': section.title, 'start': section.start, 'end': section.end,
                     'bytes': section.end - section.start, 'sha256': section.sha256,
                     'unresolved_lines': count})
    unresolved = sum(count for count, _ in lifted.values())

    def outcome(status, projected=b'', archives=()):
        return Plan(status, len(sections), stubs, protected, tuple(rows), projected, tuple(archives), unresolved)

    if below:
        return outcome('below_threshold')
    if not candidates:
        return outcome('nothing_to_fold')
    if set(summaries) - {item.sha256 for item in candidates}:
        raise StateError('unknown_summary_section')

    fields = _frontmatter_fields(raw)

    def name_for(number):
        return f'{archive_stem} archive {first_archive_number + number - 1:04d}'

    def header_for(number):
        return _archive_frontmatter(name_for(number), archive_stem, folded_at[:10], config, fields)

    chosen = candidates[::-1] if settings.newest == 'top' else candidates
    archives = []
    note_of = {}
    for number, frames in enumerate(_pack(chosen, raw, header_for, settings.archive_max_bytes), 1):
        name = name_for(number)
        archives.append(ArchiveNote(name, header_for(number) + b''.join(frame for _, frame in frames), len(frames)))
        note_of.update((section, name) for section, _ in frames)

    edits = []
    collected = []
    for section in candidates:
        count, lines = lifted[section]
        edits.append((section.start, section.end, _stub_bytes(
            raw, section, folded_at, note_of[section], count, summaries.get(section.sha256))))
        collected.append(_tagged(lines, section.sha256, _eol_of(raw, 0)))
    if any(collected):
        edit = _collected_edit(raw, sections, candidates[0], b''.join(collected))
        if edit[0] == 0 and raw.startswith(BOM):
            # A new section at the head of the file comes before the first stub,
            # and the mark only means anything as the first bytes of the file.
            edits[0] = (edits[0][0], edits[0][1], edits[0][2].removeprefix(BOM))
            edit = (0, 0, BOM + edit[2])
        edits.append(edit)
    edits.sort(key=lambda edit: (edit[0], edit[1]))
    projected = []
    position = 0
    for start, end, replacement in edits:
        projected.extend((raw[position:start], replacement))
        position = end
    projected.append(raw[position:])
    joined = b''.join(projected)
    if len(joined) >= len(raw):
        return outcome('no_reduction')
    return outcome('ready', joined, archives)


def _settings(config, threshold_bytes, protect_sections, newest, archive_max_bytes):
    fold = config.get('handoff_fold', {})
    if not isinstance(fold, dict) or set(fold) - {'unresolved_prefixes', 'protect_titles'}:
        raise StateError('invalid_fold_config')
    prefixes = fold.get('unresolved_prefixes', list(DEFAULT_UNRESOLVED_PREFIXES))
    titles = fold.get('protect_titles', [])
    for values, least in ((prefixes, 1), (titles, 0)):
        if (not isinstance(values, list) or not least <= len(values) <= MAX_RULE_ITEMS
                or any(not isinstance(value, str) or not value.strip() or len(value) > MAX_RULE_CHARS
                       for value in values)):
            raise StateError('invalid_fold_config')
    return Settings(threshold_bytes, protect_sections, newest, archive_max_bytes,
                    tuple(value.casefold() for value in prefixes),
                    frozenset(value.casefold() for value in titles))


def _check_values(threshold_bytes, protect_sections, newest, archive_max_bytes):
    if threshold_bytes is None:
        raise StateError('fold_threshold_required')
    if protect_sections is None:
        raise StateError('fold_protect_required')
    if type(threshold_bytes) is not int or not 1 <= threshold_bytes <= MAX_SETTING_BYTES:
        raise StateError('invalid_fold_threshold')
    if type(protect_sections) is not int or not 1 <= protect_sections <= MAX_SECTIONS:
        raise StateError('invalid_fold_protect')
    if newest not in ORDERS:
        raise StateError('invalid_fold_order')
    if (type(archive_max_bytes) is not int
            or not MIN_ARCHIVE_MAX_BYTES <= archive_max_bytes <= MAX_SETTING_BYTES):
        raise StateError('invalid_archive_limit')


def _load(vault):
    policy = _Policy(vault)
    relative = policy.config.get('handoff_note')
    if not relative:
        raise StateError('handoff_note_unset')
    return policy, relative


def read_handoff(policy, relative):
    """Read the handoff under an explicit large limit; return (info, bytes)."""
    try:
        info, _, raw = stable_read(lambda: policy.note(relative), MAX_HANDOFF_BYTES, contents=True)
    except FileNotFoundError as exc:
        raise StateError('handoff_missing') from exc
    except EvidenceError as exc:
        code = 'handoff_too_large' if str(exc) == 'input_too_large' else 'unsafe_or_changed_source'
        raise StateError(code) from exc
    except (ValueError, OSError, RuntimeError) as exc:
        raise StateError('unsafe_or_changed_source') from exc
    return info, raw


def _archive_layout(policy, relative):
    """Return (archive folder as a vault path, stem) after checking both."""
    path = Path(relative)
    stem = path.stem
    if any(char in WIKI_UNSAFE for char in stem):
        raise StateError('unsafe_archive_name')
    folder = path.parent.joinpath(ARCHIVE_FOLDER).as_posix()
    policy.note(f'{folder}/{stem} archive 0001.md')
    return folder, stem


def _next_archive_number(policy, folder, stem):
    pattern = re.compile(re.escape(stem.casefold()) + r' archive (\d{4,9})\.md')
    path = fs_path(policy.vault.joinpath(*folder.split('/')))
    if not path.is_dir():
        return 1
    with os.scandir(path) as entries:
        matches = [pattern.fullmatch(entry.name.casefold()) for entry in entries]
    return max((int(match.group(1)) for match in matches if match is not None), default=0) + 1


def analyze(vault, *, threshold_bytes=None, protect_sections=None, newest='top',
            archive_max_bytes=DEFAULT_ARCHIVE_MAX_BYTES):
    """Report fold candidates and the handoff hash. This writes nothing."""
    _check_values(threshold_bytes, protect_sections, newest, archive_max_bytes)
    policy, relative = _load(vault)
    settings = _settings(policy.config, threshold_bytes, protect_sections, newest, archive_max_bytes)
    info, raw = read_handoff(policy, relative)
    folder, stem = _archive_layout(policy, relative)
    plan = plan_fold(raw, settings, archive_stem=stem, config=policy.config,
                     first_archive_number=_next_archive_number(policy, folder, stem))
    return {'type': 'handoff_fold_analysis', 'authority': 'preview_data_only', 'status': plan.status,
            'path': policy.note(relative).relative_to(policy.root).as_posix(),
            'sha256': info['sha256'], 'bytes': info['size'],
            'threshold_bytes': threshold_bytes, 'protect_sections': protect_sections, 'newest': newest,
            'archive_max_bytes': archive_max_bytes, 'sections_total': plan.sections_total,
            'already_folded': plan.already_folded, 'protected': list(plan.protected),
            'candidates': list(plan.candidates), 'unresolved_lines': plan.unresolved_lines,
            'projected_bytes': len(plan.projected) if plan.status == 'ready' else info['size'],
            'archive_notes': [{'path': f'{folder}/{note.name}.md', 'bytes': len(note.raw), 'sections': note.sections}
                              for note in plan.archives] if plan.status == 'ready' else [],
            'limitations': ['point_in_time_observation', 'summaries_are_derived_and_unverified',
                            'rule_based_unresolved_lines']}


_POLICY_UNICODE_DASH_RE = re.compile(r'[\u2010-\u2015\u2212]')
_POLICY_CM_ESCAPE_RE = re.compile(r'\\([!"#$%&\'()*+,\-./:;<=>?@\[\\\]^_`{|}~])')
_POLICY_MD_EMPHASIS_RE = re.compile(r'[*`~]+|(?<!\w)_+|_+(?!\w)')
_POLICY_WS_RE = re.compile(r'\s+')


def _strip_md_container_prefix_line(line: str) -> str:
    """Strip CommonMark §5.1/§5.2 blockquote ('> ') and list ('- ', '1. ') container prefixes from one line."""
    n = len(line)
    cur = 0
    while cur < n:
        p = cur
        spaces = 0
        while p < n and spaces < 3 and line[p] == ' ':
            p += 1
            spaces += 1
        if p >= n:
            break
        ch = line[p]
        if ch == '>':
            p += 1
            if p < n and line[p] in (' ', '\t'):
                p += 1
            cur = p
            continue
        if ch in ('-', '*', '+') and p + 1 < n and line[p + 1] in (' ', '\t'):
            p += 2
            extra = 0
            while p < n and extra < 3 and line[p] == ' ':
                p += 1
                extra += 1
            cur = p
            continue
        if ch.isdigit():
            d = p
            while d < n and d - p < 9 and line[d].isdigit():
                d += 1
            if d < n and line[d] in ('.', ')') and d + 1 < n and line[d + 1] in (' ', '\t'):
                p = d + 2
                extra = 0
                while p < n and extra < 3 and line[p] == ' ':
                    p += 1
                    extra += 1
                cur = p
                continue
        break
    return line[cur:]


def _strip_md_quote_prefix_line(line: str) -> str:
    """Strip optional blockquote ('> ') prefixes from a continuation line."""
    n = len(line)
    cur = 0
    while cur < n:
        p = cur
        spaces = 0
        while p < n and spaces < 3 and line[p] == ' ':
            p += 1
            spaces += 1
        if p < n and line[p] == '>':
            p += 1
            if p < n and line[p] in (' ', '\t'):
                p += 1
            cur = p
            continue
        break
    return line[cur:]


def _strip_all_html_comments(text: str) -> str:
    """Strip every HTML comment (including single-token anchors) in guaranteed O(N) time."""
    if '<!--' not in text:
        return text
    parts: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        start = text.find('<!--', i)
        if start == -1:
            parts.append(text[i:])
            break
        parts.append(text[i:start])
        end = text.find('-->', start + 4)
        if end == -1:
            break
        i = end + 3
    return ''.join(parts)


_CM_LINE_SPLIT_RE = re.compile(r'[^\r\n]*(?:\r\n|\n|\r)|[^\r\n]+')
_CM_HTML_TAG_NAME_RE = re.compile(r'[A-Za-z][A-Za-z0-9-]*')
_CM_TYPE4_START_RE = re.compile(r'<![A-Za-z]')


def _split_cm_lines(text: str) -> list[str]:
    """Split text strictly on CommonMark 2.1 line endings (CRLF, LF, CR), ignoring VT/FF/NEL/LS/PS."""
    return _CM_LINE_SPLIT_RE.findall(text) if text else []


def _strip_all_md_link_defs(text: str, *, raw_lines: list[str] | None = None) -> str:
    """Strip all non-rendered CommonMark 4.7 link-reference definitions (incl. multiline/escaped) in O(N).

    When ``raw_lines`` (1-to-1 line-aligned pre-sanitization source lines) is provided, the CommonMark
    4.6 HTML block (Types 1-7) and fenced code block mask is computed directly on ``raw_lines`` so
    neither stripped hidden blocks nor Type-1/6/7 HTML blocks containing backticks/tildes can ever
    manufacture a phantom code fence.
    """
    if ']:' not in text:
        return text
    lines = _split_cm_lines(text)
    num_lines = len(lines)
    fence_src = raw_lines[:num_lines] if (raw_lines is not None and len(raw_lines) >= num_lines) else lines
    # Build fence mask in one O(N) pass, suppressing fences inside CommonMark §4.6 HTML blocks (Types 1-7)
    in_fence: list[bool] = [False] * num_lines
    fence = _Fence()
    fence_qdepth = 0
    fence_min_indent = 0
    html_block_type = 0  # 0=none, 1..5=CM Types 1-5, 6=CM Types 6/7 (blank-line terminated)
    html_qdepth = 0
    html_min_indent = 0
    can_start_type7 = True
    cm_link_def_end = -1
    fence_joined = ''.join(fence_src)
    line_off = 0
    fence_list_col = 0
    for idx, src_line in enumerate(fence_src):
        cur_line_off = line_off
        line_off += len(src_line)
        raw_ln = src_line.rstrip('\r\n')
        # Measure blockquote depth, indent, and blank status for container/block-end tracking
        p_c, col_c, qd_c = 0, 0, 0
        ln_len = len(raw_ln)
        while p_c < ln_len:
            sp = 0
            pp, cc = p_c, col_c
            while pp < ln_len and sp < 3 and raw_ln[pp] == ' ':
                pp += 1
                cc += 1
                sp += 1
            if pp < ln_len and raw_ln[pp] == '>':
                qd_c += 1
                pp += 1
                cc += 1
                if pp < ln_len and raw_ln[pp] in (' ', '\t'):
                    cc += (4 - (cc % 4)) if raw_ln[pp] == '\t' else 1
                    pp += 1
                p_c, col_c = pp, cc
                continue
            break
        while p_c < ln_len and raw_ln[p_c] in (' ', '\t'):
            col_c += (4 - (col_c % 4)) if raw_ln[p_c] == '\t' else 1
            p_c += 1
        blank_c = p_c >= ln_len
        bare_ln = _strip_md_container_prefix_line(raw_ln)
        if fence.marker:
            if (fence_qdepth > 0 and qd_c < fence_qdepth) or (
                fence_min_indent > 0 and not blank_c and col_c < fence_min_indent
            ):
                fence.marker = ''
                fence_qdepth = 0
                fence_min_indent = 0
                can_start_type7 = True
            else:
                fence.step(bare_ln)
                in_fence[idx] = True
                if not fence.marker:
                    fence_qdepth = 0
                    fence_min_indent = 0
                    can_start_type7 = True
                continue
        if html_block_type != 0:
            if html_qdepth > 0 and qd_c < html_qdepth:
                html_block_type = 0
                can_start_type7 = True
            elif html_min_indent > 0 and not blank_c and col_c < html_min_indent:
                html_block_type = 0
                can_start_type7 = True
            elif html_block_type == 6 and blank_c:
                html_block_type = 0
                can_start_type7 = True
        if html_block_type != 0:
            if (
                (html_block_type == 1 and _CM_TYPE1_END_RE.search(raw_ln) is not None)
                or (html_block_type == 2 and '-->' in raw_ln)
                or (html_block_type == 3 and '?>' in raw_ln)
                or (html_block_type == 4 and '>' in raw_ln)
                or (html_block_type == 5 and ']]>' in raw_ln)
            ):
                html_block_type = 0
                can_start_type7 = True
            continue
        lead_c, lead_i = _expand_md_leading_cols(bare_ln, 0, 0)
        prefix_len = len(raw_ln) - len(bare_ln)
        new_qdepth = raw_ln[:prefix_len].count('>')
        new_min_indent = prefix_len if (prefix_len > 0 and new_qdepth == 0) else 0
        if lead_c <= 3:
            tail = bare_ln[lead_i:]
            started_type = 0
            if _CM_TYPE1_START_RE.match(tail) is not None:
                started_type = 1
            elif tail.startswith('<!--'):
                started_type = 2
            elif tail.startswith('<?'):
                started_type = 3
            elif tail.startswith('<![CDATA['):
                started_type = 5
            elif _CM_TYPE4_START_RE.match(tail) is not None:
                started_type = 4
            elif _CM_TYPE6_START_RE.match(tail) is not None:
                started_type = 6
            elif (can_start_type7 or prefix_len > 0) and _is_cm_type7_open_or_close(bare_ln, lead_i):
                started_type = 6
            if started_type != 0:
                closed_same_line = (
                    (started_type == 1 and _CM_TYPE1_END_RE.search(raw_ln) is not None)
                    or (started_type == 2 and '-->' in tail)
                    or (started_type == 3 and '?>' in tail)
                    or (started_type == 4 and '>' in tail)
                    or (started_type == 5 and ']]>' in tail)
                )
                if not closed_same_line:
                    html_block_type = started_type
                    html_qdepth = new_qdepth
                    html_min_indent = new_min_indent
                    can_start_type7 = False
                else:
                    can_start_type7 = True
                continue
        san_ln = _strip_md_container_prefix_line(lines[idx].rstrip('\r\n'))
        if _FENCE_OPEN.fullmatch(bare_ln) is not None and _FENCE_OPEN.fullmatch(san_ln) is None:
            can_start_type7 = blank_c
            continue
        next_fence_list_col = _update_list_content_col(raw_ln, fence_list_col)
        if not fence.step(bare_ln):
            in_fence[idx] = True
            fence_qdepth = new_qdepth
            fence_min_indent = new_min_indent
            can_start_type7 = False
        elif blank_c:
            can_start_type7 = True
        elif cur_line_off < cm_link_def_end:
            can_start_type7 = True
        elif can_start_type7 and lead_c >= 4:
            # CommonMark §4.4 indented code block (cannot interrupt paragraph; keeps non-paragraph state)
            can_start_type7 = True
        else:
            bare_tail = bare_ln[lead_i:] if lead_c <= 3 else ''
            if can_start_type7 and bare_tail.startswith('['):
                any_def_end = _consume_hidden_md_ref(
                    fence_joined, cur_line_off, max_indent=fence_list_col + 3, any_dest=True
                )
                if any_def_end != -1:
                    cm_link_def_end = any_def_end
            if cur_line_off < cm_link_def_end:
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
        fence_list_col = next_fence_list_col

    dead_title_eof: dict[str, int] = {}
    list_content_col = 0
    out: list[str] = []
    idx = 0
    while idx < num_lines:
        if in_fence[idx]:
            out.append(lines[idx])
            idx += 1
            continue
        raw0 = lines[idx].rstrip('\r\n')
        bare0 = _strip_md_container_prefix_line(raw0)
        lead_cols, lead_idx = _expand_md_leading_cols(bare0, 0, 0)
        max_lead = list_content_col + 3
        list_content_col = _update_list_content_col(raw0, list_content_col)
        if lead_cols > max_lead or not bare0[lead_idx:].startswith('['):
            out.append(lines[idx])
            idx += 1
            continue

        # Parse CommonMark 4.7 link label (<=999 chars, may span non-blank lines, handles \])
        cur = idx
        col = lead_idx + 1
        chars = 0
        non_ws = False
        label_end_line = -1
        label_end_col = -1
        label_end_text = ''
        while cur < num_lines and not in_fence[cur] and chars <= 1000:
            ln = bare0 if cur == idx else _strip_md_quote_prefix_line(lines[cur].rstrip('\r\n'))
            if cur > idx and not ln.strip():
                break
            found_close = False
            while col < len(ln) and chars <= 1000:
                ch = ln[col]
                if ch == '\\' and col + 1 < len(ln):
                    col += 2
                    chars += 2
                    non_ws = True
                    continue
                if ch == '[':
                    chars = 1001
                    break
                if ch == ']':
                    if non_ws and col + 1 < len(ln) and ln[col + 1] == ':':
                        label_end_line = cur
                        label_end_col = col + 2
                        label_end_text = ln
                        found_close = True
                    else:
                        chars = 1001
                    break
                if not ch.isspace():
                    non_ws = True
                col += 1
                chars += 1
            if found_close or chars > 1000:
                break
            cur += 1
            col = 0
            chars += 1

        if label_end_line == -1:
            out.append(lines[idx])
            idx += 1
            continue

        # Parse CommonMark 4.7 destination (same line or immediately following non-blank line)
        d_line = label_end_line
        d_col = label_end_col
        ln = label_end_text
        while d_col < len(ln) and ln[d_col] in (' ', '\t'):
            d_col += 1
        if d_col >= len(ln):
            if d_line + 1 < num_lines and not in_fence[d_line + 1]:
                d_line += 1
                ln = _strip_md_quote_prefix_line(lines[d_line].rstrip('\r\n'))
                d_col = 0
                while d_col < len(ln) and ln[d_col] in (' ', '\t'):
                    d_col += 1
        if d_col >= len(ln):
            out.append(lines[idx])
            idx += 1
            continue

        dest_ok = True
        if ln[d_col] == '<':
            d_col += 1
            while d_col < len(ln) and ln[d_col] != '>':
                if ln[d_col] == '\\' and d_col + 1 < len(ln):
                    d_col += 2
                elif ln[d_col] == '<':
                    dest_ok = False
                    break
                else:
                    d_col += 1
            if d_col < len(ln) and ln[d_col] == '>':
                d_col += 1
            else:
                dest_ok = False
        else:
            p_depth = 0
            start_d = d_col
            while d_col < len(ln) and ln[d_col] not in (' ', '\t'):
                c = ln[d_col]
                if c == '\\' and d_col + 1 < len(ln):
                    d_col += 2
                    continue
                if c == '(':
                    p_depth += 1
                elif c == ')':
                    p_depth -= 1
                    if p_depth < 0:
                        dest_ok = False
                        break
                d_col += 1
            if d_col == start_d or p_depth != 0:
                dest_ok = False

        if not dest_ok:
            out.append(lines[idx])
            idx += 1
            continue

        def _parse_title(t_line: int, t_col: int, first_ln: str | None = None) -> int:
            """Return end line index of a valid CommonMark 4.7 title ending at EOL, or -1."""
            tln = first_ln if first_ln is not None else _strip_md_quote_prefix_line(lines[t_line].rstrip('\r\n'))
            if t_col >= len(tln) or tln[t_col] not in ('"', "'", '('):
                return -1
            delim = ')' if tln[t_col] == '(' else tln[t_col]
            if t_line < dead_title_eof.get(delim, -1):
                return -1
            t_col += 1
            tc = t_line
            while tc < num_lines and not in_fence[tc]:
                cln = tln if tc == t_line else _strip_md_quote_prefix_line(lines[tc].rstrip('\r\n'))
                if tc > t_line and not cln.strip():
                    return -1
                while t_col < len(cln):
                    ch = cln[t_col]
                    if ch == '\\' and t_col + 1 < len(cln):
                        t_col += 2
                        continue
                    if delim == ')' and ch == '(':
                        return -1
                    if ch == delim:
                        if not cln[t_col + 1:].strip(' \t'):
                            return tc
                        return -1
                    t_col += 1
                tc += 1
                t_col = 0
            dead_title_eof[delim] = max(dead_title_eof.get(delim, -1), tc)
            return -1

        rest = ln[d_col:]
        end_line = -1
        if not rest.strip(' \t'):
            # Valid definition ending at destination line; also consume optional next-line title
            end_line = d_line
            if d_line + 1 < num_lines and not in_fence[d_line + 1]:
                nln = _strip_md_quote_prefix_line(lines[d_line + 1].rstrip('\r\n'))
                ncol = len(nln) - len(nln.lstrip(' \t'))
                title_end = _parse_title(d_line + 1, ncol, nln)
                if title_end != -1:
                    end_line = title_end
        elif rest[0] in (' ', '\t'):
            t_col = d_col
            while t_col < len(ln) and ln[t_col] in (' ', '\t'):
                t_col += 1
            end_line = _parse_title(d_line, t_col, ln)

        if end_line != -1:
            idx = end_line + 1
            continue
        out.append(lines[idx])
        idx += 1
    return ''.join(out)


def _unwrap_markdown_links_linear(text: str, *, skip_html_tags: bool = True, skip_code_spans: bool = True) -> str:
    """Unwrap CommonMark 6.3/6.4/6.5 inline links, images, and reference links to visible text in single-pass O(N).

    Supports arbitrary nesting depth ([![...](#)](#)), empty labels/alts ([](#), ![](#)),
    unbounded inline link label lengths, <url> destinations, balanced-paren URLs, and multiline titles,
    while marking only provably unclosable outer '(' runs in dead_dest_runs (never poisoning inner valid links).
    """
    if '[' not in text:
        return text
    if '\r' in text:
        text = text.replace('\r\n', '\n').replace('\r', '\n')
    n = len(text)
    bracket_close: dict[int, int] = {}
    inline_dest_end: dict[int, int] = {}
    br_stack: list[int] = []
    dead_dest_runs: set[int] = set()
    link_cursors = [text.find('>'), text.find('\n'), text.find('\r')]
    tag_scanner = _TagScanner(text, n)
    bt_para_end = -1
    bt_runs: dict = {}
    next_blank_start = -1
    next_blank_end = -1
    idx = 0
    while idx < n:
        c = text[idx]
        if c == '\\' and idx + 1 < n:
            idx += 2
            continue
        if c == '\n':
            if next_blank_start != -2 and next_blank_start < idx:
                m_bl = _BLANK_LINE_RE.search(text, idx)
                if m_bl is None:
                    next_blank_start = -2
                    next_blank_end = n
                else:
                    next_blank_start = m_bl.start()
                    next_blank_end = m_bl.end()
            if next_blank_start == idx:
                br_stack.clear()
                idx = next_blank_end
                continue
        if skip_code_spans and c == '`':
            if idx >= bt_para_end:
                m_bl = _BLANK_LINE_RE.search(text, idx)
                bt_para_end = n if m_bl is None else m_bl.start()
                bt_runs = _index_line_backticks(text, idx, bt_para_end)
            j = idx + 1
            while j < bt_para_end and text[j] == '`':
                j += 1
            run = j - idx
            q = bt_runs.get(run)
            close_bt = -1
            if q:
                while q and q[0] < j:
                    q.popleft()
                if q:
                    close_bt = q.popleft()
            if close_bt != -1:
                idx = close_bt + run
                continue
            idx = j
            continue
        if c == '<' and idx + 1 < n:
            m_auto = _CM_AUTOLINK_RE.match(text, idx)
            if m_auto is not None:
                idx = m_auto.end()
                continue
            if skip_html_tags:
                tj = idx + 2 if text[idx + 1] == '/' else idx + 1
                m_tag = _CM_HTML_TAG_NAME_RE.match(text, tj) if tj < n else None
                if (
                    m_tag is not None
                    and m_tag.end() < n
                    and text[m_tag.end()] in (' ', '\t', '\n', '\r', '\f', '/', '>')
                ):
                    gt = tag_scanner.find_tag_end(m_tag.end())
                    if gt != -1 and _BLANK_LINE_RE.search(text, idx, gt) is None:
                        idx = gt + 1
                        continue
        if c == '[':
            br_stack.append(idx)
        elif c == ']' and br_stack:
            opener = br_stack.pop()
            bracket_close[opener] = idx
            if idx + 1 < n and text[idx + 1] == '(':
                paren_end = _parse_inline_link_paren(text, idx + 1, dead_dest_runs, link_cursors)
                if paren_end != -1:
                    inline_dest_end[idx + 1] = paren_end
                    idx = paren_end + 1
                    continue
        idx += 1

    jump_after_close: dict[int, int] = {}
    out: list[str] = []
    i = 0

    def _pop_unescaped_bang(pos: int) -> None:
        if pos > 0 and text[pos - 1] == '!' and out and out[-1] == '!':
            bs = 0
            k = pos - 2
            while k >= 0 and text[k] == '\\':
                bs += 1
                k -= 1
            if bs % 2 == 0:
                out.pop()

    while i < n:
        if i in jump_after_close:
            i = jump_after_close[i]
            continue
        if text[i] != '[':
            out.append(text[i])
            i += 1
            continue
        close_br = bracket_close.get(i, -1)
        if close_br != -1 and close_br >= i + 1 and close_br + 1 < n:
            nxt_ch = text[close_br + 1]
            if nxt_ch == '(':
                open_p = close_br + 1
                paren_end = inline_dest_end.get(open_p, -1)
                if paren_end == -1:
                    paren_end = _parse_inline_link_paren(text, open_p, dead_dest_runs, link_cursors)
                if paren_end != -1:
                    _pop_unescaped_bang(i)
                    jump_after_close[close_br] = paren_end + 1
                    i += 1
                    continue
            elif nxt_ch == '[':
                ref_end = bracket_close.get(close_br + 1, -1)
                if ref_end != -1 and ref_end - (close_br + 1) <= 1001:
                    _pop_unescaped_bang(i)
                    jump_after_close[close_br] = ref_end + 1
                    i += 1
                    continue
        out.append('[')
        i += 1
    return ''.join(out)


def _strip_html_tags_linear(text: str, *, strip_bogus: bool = True) -> str:
    """Strip HTML tags, attributes, and optionally HTML5/CommonMark bogus comments in amortized O(N) time."""
    if '<' not in text:
        return text
    n = len(text)
    scanner = _TagScanner(text, n)
    next_pi_close = -1
    next_cdata_close = -1
    next_decl_gt = -1
    next_end_bogus_gt = -1
    parts: list[str] = []
    i = 0
    while i < n:
        lt = text.find('<', i)
        if lt == -1:
            parts.append(text[i:])
            break
        parts.append(text[i:lt])
        if strip_bogus:
            if text.startswith('<?', lt):
                if next_pi_close != -2:
                    if next_pi_close < lt + 2:
                        next_pi_close = text.find('>', lt + 2)
                        if next_pi_close == -1:
                            next_pi_close = -2
                i = next_pi_close + 1 if next_pi_close != -2 else n
                continue
            elif text.startswith('<![CDATA[', lt):
                if next_cdata_close != -2:
                    if next_cdata_close < lt + 9:
                        next_cdata_close = text.find(']]>', lt + 9)
                        if next_cdata_close == -1:
                            next_cdata_close = -2
                i = next_cdata_close + 3 if next_cdata_close != -2 else n
                continue
            elif text.startswith('<!', lt):
                if next_decl_gt != -2:
                    if next_decl_gt < lt + 2:
                        next_decl_gt = text.find('>', lt + 2)
                        if next_decl_gt == -1:
                            next_decl_gt = -2
                i = next_decl_gt + 1 if next_decl_gt != -2 else n
                continue
            elif text.startswith('</', lt) and (lt + 2 >= n or not (text[lt + 2].isascii() and text[lt + 2].isalpha())):
                if next_end_bogus_gt != -2:
                    if next_end_bogus_gt < lt + 2:
                        next_end_bogus_gt = text.find('>', lt + 2)
                        if next_end_bogus_gt == -1:
                            next_end_bogus_gt = -2
                i = next_end_bogus_gt + 1 if next_end_bogus_gt != -2 else n
                continue
        j = lt + 1
        if j < n and text[j] == '/':
            j += 1
        if j < n and text[j].isascii() and text[j].isalpha():
            gt = scanner.find_tag_end(j)
            if gt != -1:
                i = gt + 1
                continue
        parts.append('<')
        i = lt + 1
    return ''.join(parts)


def _is_default_ignorable(ch: str) -> bool:
    """True for every Unicode 16.0 Cf format char and Default_Ignorable_Code_Point (incl. Mn & Cn ranges)."""
    if unicodedata.category(ch) == 'Cf':
        return True
    cp = ord(ch)
    return (
        cp == 0x034F
        or 0x115F <= cp <= 0x1160
        or 0x17B4 <= cp <= 0x17B5
        or 0x180B <= cp <= 0x180F
        or cp == 0x2065
        or cp == 0x3164
        or 0xFE00 <= cp <= 0xFE0F
        or cp == 0xFFA0
        or 0xFFF0 <= cp <= 0xFFF8
        or 0xE0000 <= cp <= 0xE0FFF
    )


def _strip_policy_invisible_chars(text: str) -> str:
    """Drop all Unicode Cf and Default_Ignorable_Code_Point characters for policy comparison."""
    return ''.join(ch for ch in text if not _is_default_ignorable(ch))


def _normalize_for_policy_audit(text: str) -> str:
    """Normalize Markdown links, HTML tags, entities, NFKC, Default_Ignorable chars, escapes, dashes, and emphasis."""
    s = _unwrap_markdown_links_linear(text)
    s = _strip_html_tags_linear(s)
    s = html.unescape(s)
    s = unicodedata.normalize('NFKC', s)
    s = _strip_policy_invisible_chars(s)
    s = _unwrap_markdown_links_linear(s)
    s = _strip_html_tags_linear(s)
    s = _POLICY_CM_ESCAPE_RE.sub(r'\1', s)
    s = _POLICY_UNICODE_DASH_RE.sub('-', s)
    s = _POLICY_MD_EMPHASIS_RE.sub('', s)
    return _POLICY_WS_RE.sub(' ', s).strip()


def _normalize_summary_raw(text: str) -> str:
    """Non-erasing normalization for summary policy audit (never strips links, HTML tags, or bogus comments)."""
    s = html.unescape(text)
    s = unicodedata.normalize('NFKC', s)
    s = _strip_policy_invisible_chars(s)
    s = _POLICY_CM_ESCAPE_RE.sub(r'\1', s)
    s = _POLICY_UNICODE_DASH_RE.sub('-', s)
    s = _POLICY_MD_EMPHASIS_RE.sub('', s)
    return _POLICY_WS_RE.sub(' ', s).strip()


def _strip_innermost_alpha_tags(text: str, *, cm_strict: bool = False) -> str:
    """Strip only innermost closed ASCII HTML tags in O(N) time.

    When cm_strict=False (HTML5 §13.2.5.32-38 mode), quotes only enter quoted-value state right
    after '=' so HTML5 tags like <b a=x'> or <b title="<x"> still strip cleanly. When cm_strict=True
    (CommonMark §6.6 mode), outer tags also abort on nested '<' inside quoted/unquoted values and
    on CommonMark §6.6 forbidden unquoted attribute chars (" ' = `) so malformed outer tags like
    `<a x=y=by<b>pass</b>` still strip their inner valid tags.
    """
    if '<' not in text:
        return text
    n = len(text)
    out: list[str] = []
    dead_pos: set[int] = set()
    i = 0
    while i < n:
        lt = text.find('<', i)
        if lt == -1:
            out.append(text[i:])
            break
        out.append(text[i:lt])
        j = lt + 1
        if j < n and text[j] == '/':
            j += 1
        if not (j < n and text[j].isascii() and text[j].isalpha()):
            out.append('<')
            i = lt + 1
            continue
        k = j + 1
        while k < n and text[k] not in ('>', '/', '<', ' ', '\t', '\n', '\r', '\f'):
            k += 1
        if k >= n or text[k] not in ('>', '/', ' ', '\t', '\n', '\r', '\f'):
            out.append('<')
            i = lt + 1
            continue
        # HTML5 attr states: 0=before_name, 1=name, 2=after_name, 3=before_val, 4=dq, 5=sq, 6=unquoted
        # Track visited positions on unclosed tags so worst-case complexity stays strictly O(N).
        if lt in dead_pos:
            out.append('<')
            i = lt + 1
            continue
        state = 0
        closed_at = -1
        aborted_at = -1
        visited: list[int] = [lt]
        while k < n:
            ch = text[k]
            if state == 4:
                if ch == '"':
                    state = 0
                elif cm_strict and ch == '<':
                    aborted_at = k
                    break
            elif state == 5:
                if ch == "'":
                    state = 0
                elif cm_strict and ch == '<':
                    aborted_at = k
                    break
            elif state == 0:
                if ch == '>':
                    closed_at = k
                    break
                if ch == '<':
                    aborted_at = k
                    break
                if not (ch == '/' or ch.isspace()):
                    state = 1
            elif state == 1:
                if ch == '>':
                    closed_at = k
                    break
                if ch == '<':
                    aborted_at = k
                    break
                if ch == '=':
                    state = 3
                elif ch == '/':
                    state = 0
                elif ch.isspace():
                    state = 2
            elif state == 2:
                if ch == '>':
                    closed_at = k
                    break
                if ch == '<':
                    aborted_at = k
                    break
                if ch == '=':
                    state = 3
                elif ch == '/':
                    state = 0
                elif not ch.isspace():
                    state = 1
            elif state == 3:
                if ch == '>':
                    closed_at = k
                    break
                if ch == '<':
                    aborted_at = k
                    break
                if ch == '"':
                    state = 4
                elif ch == "'":
                    state = 5
                elif not ch.isspace():
                    state = 6
            else:  # state == 6 (unquoted attr value)
                if ch == '>':
                    closed_at = k
                    break
                if cm_strict and ch in ('<', '"', "'", '=', '`'):
                    aborted_at = k
                    break
                if ch.isspace():
                    state = 0
            if ch == '<':
                visited.append(k)
            k += 1
        if closed_at != -1:
            i = closed_at + 1
        elif aborted_at != -1:
            out.append(text[lt:aborted_at])
            i = aborted_at
        else:
            dead_pos.update(visited)
            out.append('<')
            i = lt + 1
    return ''.join(out)


def _extract_inline_link_title(body: str) -> str:
    """Extract the optional CommonMark §6.3 delimited title from an inline link '(dest [title])' body."""
    s = body.strip()
    n = len(s)
    if not s:
        return ''
    i = 0
    if s[0] == '<':
        i = 1
        while i < n and s[i] != '>':
            if s[i] == '\\' and i + 1 < n:
                i += 2
            else:
                i += 1
        if i >= n or s[i] != '>':
            return ''
        i += 1
    else:
        depth = 0
        while i < n and not s[i].isspace():
            if s[i] == '\\' and i + 1 < n:
                i += 2
                continue
            if s[i] == '(':
                depth += 1
            elif s[i] == ')':
                if depth == 0:
                    break
                depth -= 1
            i += 1
    while i < n and s[i].isspace():
        i += 1
    if i >= n or s[i] not in ('"', "'", '('):
        return ''
    delim = ')' if s[i] == '(' else s[i]
    start = i + 1
    j = start
    while j < n and s[j] != delim:
        if s[j] == '\\' and j + 1 < n:
            j += 2
            continue
        j += 1
    if j >= n or s[j] != delim:
        return ''
    return s[start:j].strip()


def _extract_embedded_text_once(text: str) -> list[str]:
    """Extract HTML attribute values and inline Markdown link (...) payloads/titles in O(N) time."""
    frags: list[str] = []
    n = len(text)
    if '<' in text:
        scanner = _TagScanner(text, n)
        i = 0
        while i < n:
            lt = text.find('<', i)
            if lt == -1:
                break
            m = _HTML_TAG_NAME_RE.match(text, lt + 1)
            if m is not None and m.end() < n and (text[m.end()] in ('>', '/') or text[m.end()].isspace()):
                gt = scanner.find_tag_end(m.end())
                if gt != -1:
                    raw_attrs = text[m.end():gt]
                    for _, val, unquoted_at_end in _iter_html_attrs(raw_attrs):
                        clean_val = val[:-1] if (unquoted_at_end and val.endswith('/')) else val
                        if clean_val.strip():
                            frags.append(clean_val)
                    i = gt + 1
                    continue
            i = lt + 1
    if '](' in text:
        dead_runs: set[int] = set()
        cursors = [text.find('>'), text.find('\n'), text.find('\r')]
        i = 0
        while i < n:
            pos = text.find('](', i)
            if pos == -1:
                break
            paren_end = _parse_inline_link_paren(text, pos + 1, dead_runs, cursors)
            if paren_end != -1:
                body = text[pos + 2:paren_end].strip()
                if body:
                    frags.append(body)
                    title = _extract_inline_link_title(body)
                    if title and title != body:
                        frags.append(title)
                i = paren_end + 1
                continue
            i = pos + 2
    return frags


def _expand_embedded_decode_variants(text: str) -> list[str]:
    """Produce deduplicated decode/NFKC/invisible-stripped variants so fullwidth/ZWSP wrappers extract cleanly."""
    variants: list[str] = [text]
    u1 = html.unescape(text)
    if u1 not in variants:
        variants.append(u1)
    nfkc = unicodedata.normalize('NFKC', u1)
    if nfkc not in variants:
        variants.append(nfkc)
    vis = _strip_policy_invisible_chars(nfkc)
    if vis not in variants:
        variants.append(vis)
    u2 = html.unescape(vis)
    if u2 not in variants:
        variants.append(u2)
    return variants


def _collect_embedded_summary_forms(summary: str) -> list[str]:
    """Extract embedded HTML attr values & link titles (incl. NFKC/ZWSP/entity forms) and normalize each fragment in O(N)."""
    frontier = _expand_embedded_decode_variants(summary)
    seen: set[str] = set(frontier)
    extracted: list[str] = []
    for _ in range(2):
        next_frontier: list[str] = []
        for item in frontier:
            for frag in _extract_embedded_text_once(item):
                for variant in _expand_embedded_decode_variants(frag):
                    if variant not in seen:
                        seen.add(variant)
                        extracted.append(variant)
                        next_frontier.append(variant)
        if not next_frontier:
            break
        frontier = next_frontier
    if not extracted:
        return []
    # Normalize each fragment in isolation so an unclosed '<a' in one fragment can never erase later fragments.
    norm_nb = [_normalize_summary_no_bogus(f) for f in extracted]
    norm_p1 = [_normalize_summary_pass1_only(f) for f in extracted]
    norm_in = [_normalize_summary_innermost_tags(f) for f in extracted]
    norm_cm = [_normalize_summary_cm_innermost_tags(f) for f in extracted]
    norm_cm_md = [_normalize_summary_cm_innermost_md(f) for f in extracted]
    return [
        '\n'.join(s for s in norm_nb if s),
        '\n'.join(s for s in norm_p1 if s),
        '\n'.join(s for s in norm_in if s),
        '\n'.join(s for s in norm_cm if s),
        '\n'.join(s for s in norm_cm_md if s),
    ]


def _normalize_summary_pass1_only(text: str) -> str:
    """Unwrap raw Markdown links & HTML5 tags BEFORE unescaping, never erasing entity-decoded <tag> or [a](b)."""
    s = _strip_html_tags_linear(_unwrap_markdown_links_linear(text), strip_bogus=False)
    s = html.unescape(s)
    s = unicodedata.normalize('NFKC', s)
    s = _strip_policy_invisible_chars(s)
    s = _POLICY_CM_ESCAPE_RE.sub(r'\1', s)
    s = _POLICY_UNICODE_DASH_RE.sub('-', s)
    s = _POLICY_MD_EMPHASIS_RE.sub('', s)
    return _POLICY_WS_RE.sub(' ', s).strip()


def _normalize_summary_innermost_tags(text: str) -> str:
    """Strip only innermost closed ASCII tags after unescaping so outer entity-decoded <a ...> cannot erase inner text."""
    s = _strip_html_tags_linear(_unwrap_markdown_links_linear(text), strip_bogus=False)
    s = html.unescape(s)
    s = unicodedata.normalize('NFKC', s)
    s = _strip_policy_invisible_chars(s)
    s = _strip_innermost_alpha_tags(s)
    s = _POLICY_CM_ESCAPE_RE.sub(r'\1', s)
    s = _POLICY_UNICODE_DASH_RE.sub('-', s)
    s = _POLICY_MD_EMPHASIS_RE.sub('', s)
    return _POLICY_WS_RE.sub(' ', s).strip()


def _normalize_summary_cm_innermost_tags(text: str) -> str:
    """Strip only innermost CommonMark §6.6 valid tags while preserving literal punctuation word boundaries."""
    s = html.unescape(text)
    s = unicodedata.normalize('NFKC', s)
    s = _strip_policy_invisible_chars(s)
    s = _strip_innermost_alpha_tags(s, cm_strict=True)
    s = _POLICY_CM_ESCAPE_RE.sub(r'\1', s)
    s = _POLICY_UNICODE_DASH_RE.sub('-', s)
    return _POLICY_WS_RE.sub(' ', s).strip()


def _normalize_summary_cm_innermost_md(text: str) -> str:
    """Strip innermost CommonMark §6.6 valid tags, then unwrap inline Markdown links and emphasis."""
    s = html.unescape(text)
    s = unicodedata.normalize('NFKC', s)
    s = _strip_policy_invisible_chars(s)
    s = _strip_innermost_alpha_tags(s, cm_strict=True)
    s = _unwrap_markdown_links_linear(s, skip_html_tags=False, skip_code_spans=False)
    s = _POLICY_CM_ESCAPE_RE.sub(r'\1', s)
    s = _POLICY_UNICODE_DASH_RE.sub('-', s)
    s = _POLICY_MD_EMPHASIS_RE.sub('', s)
    return _POLICY_WS_RE.sub(' ', s).strip()


def _normalize_summary_unescaped_tags_only(text: str) -> str:
    """Unescape first without erasing outer link titles/HTML attrs, then strip only innermost HTML tags."""
    s = html.unescape(text)
    s = unicodedata.normalize('NFKC', s)
    s = _strip_policy_invisible_chars(s)
    s = _strip_innermost_alpha_tags(s)
    s = _POLICY_CM_ESCAPE_RE.sub(r'\1', s)
    s = _POLICY_UNICODE_DASH_RE.sub('-', s)
    s = _POLICY_MD_EMPHASIS_RE.sub('', s)
    return _POLICY_WS_RE.sub(' ', s).strip()


def _normalize_summary_no_bogus(text: str) -> str:
    """Unwrap links and HTML5 tags via _TagScanner without letting <! / <? / </non-alpha bogus comments erase tail text."""
    s = _strip_html_tags_linear(_unwrap_markdown_links_linear(text), strip_bogus=False)
    s = html.unescape(s)
    s = unicodedata.normalize('NFKC', s)
    s = _strip_policy_invisible_chars(s)
    s = _strip_html_tags_linear(_unwrap_markdown_links_linear(s), strip_bogus=False)
    s = _POLICY_CM_ESCAPE_RE.sub(r'\1', s)
    s = _POLICY_UNICODE_DASH_RE.sub('-', s)
    s = _POLICY_MD_EMPHASIS_RE.sub('', s)
    return _POLICY_WS_RE.sub(' ', s).strip()


def _check_summaries(summaries):
    if summaries is None:
        return {}
    if not isinstance(summaries, dict) or len(summaries) > MAX_SECTIONS:
        raise StateError('invalid_summary')
    for digest, text in summaries.items():
        _hash(digest, 'invalid_summary')
        if (not isinstance(text, str) or not text.strip() or len(text) > MAX_SUMMARY_CHARS
                or text != text.strip()
                or any(ord(char) < 32 or 0x7f <= ord(char) <= 0x9f or char in ('\u2028', '\u2029')
                       for char in text)):
            raise StateError('invalid_summary')
        hidden = detect_hidden_text(text)
        if hidden['has_invisible_smuggling'] or hidden['has_hidden_markup'] or '<!--' in text:
            raise StateError('invalid_summary')
    return summaries


def _audit_summary_policy_drift(section_bytes: bytes, summary: str) -> list[str]:
    """Return sorted normative/permission categories present in summary but absent in visible section text."""
    # Sanitize with preserve_lines=True so 1-to-1 line alignment with raw_source is kept, then
    # require any code fence opener to match _FENCE_OPEN in BOTH sanitized and raw lines so neither
    # hidden blocks containing fences nor hidden prefixes before ```/~~~ can manufacture a phantom fence.
    raw_source = section_bytes.decode('utf-8', errors='replace')
    raw_lines = _split_cm_lines(raw_source)
    sanitized_aligned = sanitize_hidden_text(raw_source, preserve_lines=True)
    visible_source = _strip_all_html_comments(
        _strip_all_md_link_defs(sanitized_aligned, raw_lines=raw_lines)
    )
    source_norm = _normalize_for_policy_audit(visible_source)
    summary_forms = [
        _normalize_for_policy_audit(summary),
        _normalize_summary_raw(summary),
        _normalize_summary_pass1_only(summary),
        _normalize_summary_no_bogus(summary),
        _normalize_summary_innermost_tags(summary),
        _normalize_summary_unescaped_tags_only(summary),
        _normalize_summary_cm_innermost_tags(summary),
        _normalize_summary_cm_innermost_md(summary),
    ]
    summary_forms.extend(_collect_embedded_summary_forms(summary))
    ungrounded: list[str] = []
    for category, pattern in _SUMMARY_POLICY_PATTERNS:
        if any(pattern.search(sf) is not None for sf in summary_forms) and pattern.search(source_norm) is None:
            ungrounded.append(category)
    return ungrounded


_INLINE_HTML_TAG = re.compile(r'<[A-Za-z/!?][^<>]*>')


def _is_extractive_summary(section_bytes: bytes, summary: str) -> bool:
    """True when the one-line summary is an unchanged span of the section, as written and as displayed.

    Compaction that only truncates or drops text never rewords it (arXiv:2609.26779).
    The span must occur in the section bytes as they are and in the visible text the
    policy-drift audit reads (hidden markup, HTML comments and link reference
    definitions removed). Its own text outside tags must be non-empty and must occur
    in that visible text once tags are removed the way the audit removes them, so a
    quoted attribute value stays inside its tag even when it holds an angle bracket.
    The span may hold whole tags but may not begin or end inside one, so words lifted
    out of a comment, a definition title or an attribute value do not count.
    """
    try:
        source = section_bytes.decode('utf-8')
    except UnicodeDecodeError:
        return False
    if not summary or summary not in source:
        return False
    visible = _strip_all_html_comments(_strip_all_md_link_defs(
        sanitize_hidden_text(source, preserve_lines=True), raw_lines=_split_cm_lines(source)))
    shown = _strip_html_tags_linear(summary)
    if not shown.strip() or shown not in _strip_html_tags_linear(visible):
        return False
    tags = [found.span() for found in _INLINE_HTML_TAG.finditer(visible)]
    lows = [low for low, _ in tags]

    def tag_end_around(position: int) -> int:
        # The matches are in order and do not overlap, so at most one holds the position.
        index = bisect.bisect_right(lows, position) - 1
        return tags[index][1] if index >= 0 and tags[index][0] < position < tags[index][1] else -1

    size = len(summary)
    start = visible.find(summary)
    while start != -1:
        # A span may hold whole tags; it may not begin or end inside one.
        begins_in, ends_in = tag_end_around(start), tag_end_around(start + size)
        if begins_in == -1 and ends_in == -1:
            return True
        # Go straight past the tag: every start before that is refused by the same tag,
        # so the walk takes at most two steps per tag whatever the number of occurrences.
        start = visible.find(summary, max(start + 1, begins_in, ends_in - size))
    return False


def _validate_audit_log_path(policy, audit_log: object) -> tuple[Path, str]:
    """Validate an opt-in vault-relative .jsonl audit log path before mutating the vault."""
    if not isinstance(audit_log, str) or not audit_log.strip():
        raise StateError('invalid_audit_log_path')
    try:
        target = policy.checked(audit_log)
    except (StateError, ValueError, OSError, RuntimeError) as exc:
        raise StateError('invalid_audit_log_path') from exc
    if target.suffix.casefold() != '.jsonl':
        raise StateError('invalid_audit_log_path')
    parent = target.parent
    if not fs_path(parent).is_dir():
        raise StateError('invalid_audit_log_path')
    fs_target = fs_path(target)
    if os.path.lexists(fs_target):
        try:
            regular(fs_target.lstat())
        except (EvidenceError, OSError, ValueError) as exc:
            raise StateError('invalid_audit_log_path') from exc
    rel = target.relative_to(policy.root).as_posix()
    return target, rel


def _stamp(folded_at):
    if folded_at is None:
        return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    if not isinstance(folded_at, str) or not _FOLDED_AT.fullmatch(folded_at):
        raise StateError('invalid_folded_at')
    return folded_at


def _write_note(policy, lease, relative, target, data, check):
    """Stage data and replace target under the lease; check runs right before the replace."""
    def replace(temporary):
        with _lease_guard(policy, lease):
            current = policy.fresh()
            _check_lease(current, lease)
            checked = current.note(relative)
            if checked != target:
                raise StateError('unsafe_path')
            check(current, checked)
            regular(fs_path(temporary).lstat())
            policy.fresh()
            os.replace(fs_path(temporary), fs_path(checked))
    _atomic(target, data, replace,
            cleanup_guard=lambda temporary: _cleanup_temporary(policy, relative, temporary))


def _sync_folder(path):
    """Commit new names in one folder (POSIX); Windows cannot open a folder this way.

    File systems without folder fsync report EINVAL or ENOTSUP, and the replaces
    are still atomic there, so only their order across a power cut stays unproven.
    """
    if not SYNC_FOLDERS:
        return
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.ENOTSUP):
            raise
    finally:
        os.close(descriptor)


def _holds(policy, relative, digest):
    """True only when the handoff on disk provably has this hash; any doubt is False."""
    try:
        latest, _ = read_handoff(policy.fresh(), relative)
    except Exception:
        return False
    return latest['sha256'] == digest


def _remove_created(created, folder):
    """Delete each (path, bytes) that still holds what this run wrote, then the folder."""
    for path, raw in created:
        try:
            if path.read_bytes() == raw:
                _remove_file(path)
        except OSError:
            pass
    if folder is not None:
        try:
            folder.rmdir()
        except OSError:
            pass


def apply(vault, *, expected_sha256=None, threshold_bytes=None, protect_sections=None, newest='top',
          archive_max_bytes=DEFAULT_ARCHIVE_MAX_BYTES, summaries=None, folded_at=None,
          reject_ungrounded_summary_policy=False, audit_log=None,
          require_extractive_summaries=False):
    """Fold one exact handoff revision; refuses on a hash that is not current.

    summaries is {section sha256: one line of host text}. A summary for a section
    outside the current candidates is refused rather than dropped. Summaries are
    checked for hidden markup/invisible smuggling and audited against their source
    section for ungrounded policy/permission directives (arXiv:2611.06545v1).
    require_extractive_summaries refuses, before any write, a summary that is not
    an unchanged span of its own section (arXiv:2609.26779).
    """
    _check_values(threshold_bytes, protect_sections, newest, archive_max_bytes)
    if type(reject_ungrounded_summary_policy) is not bool or type(require_extractive_summaries) is not bool:
        raise StateError('invalid_arguments')
    if expected_sha256 is None:
        raise StateError('expected_sha256_required')
    _hash(expected_sha256)
    summaries = _check_summaries(summaries)
    stamp = _stamp(folded_at)
    policy, relative = _load(vault)
    settings = _settings(policy.config, threshold_bytes, protect_sections, newest, archive_max_bytes)
    target = policy.note(relative)
    canonical = target.relative_to(policy.root).as_posix()
    folder, stem = _archive_layout(policy, canonical)
    audit_target, audit_rel = (None, None)
    if audit_log is not None:
        audit_target, audit_rel = _validate_audit_log_path(policy, audit_log)
    with advisory_lock(vault, 'note:' + canonical.casefold(), wait_seconds=1) as lease:
        info, raw = read_handoff(policy, canonical)
        if info['sha256'] != expected_sha256:
            raise StateError('stale_base')
        plan = plan_fold(raw, settings, archive_stem=stem, config=policy.config, folded_at=stamp,
                         summaries=summaries, first_archive_number=_next_archive_number(policy, folder, stem))
        if plan.status != 'ready':
            return {'status': plan.status, 'path': canonical, 'before_sha256': expected_sha256,
                    'after_sha256': expected_sha256, 'folded_sections': 0, 'archive_notes': []}
        summary_policy_warnings = []
        if summaries:
            cand_by_sha = {item['sha256']: item for item in plan.candidates}
            for digest in sorted(summaries):
                cand = cand_by_sha.get(digest)
                if cand is None:
                    continue
                ungrounded = _audit_summary_policy_drift(raw[cand['start']:cand['end']], summaries[digest])
                if ungrounded:
                    summary_policy_warnings.append({
                        'section_sha256_prefix': digest[:HASH_PREFIX_CHARS],
                        'ungrounded_categories': ungrounded,
                    })
            if reject_ungrounded_summary_policy and summary_policy_warnings:
                raise StateError('ungrounded_summary_policy')
            if require_extractive_summaries and any(
                    digest in cand_by_sha and not _is_extractive_summary(
                        raw[cand_by_sha[digest]['start']:cand_by_sha[digest]['end']], summaries[digest])
                    for digest in summaries):
                raise StateError('non_extractive_summary')
        rebuilt = restore_handoff(plan.projected, {note.name: note.raw for note in plan.archives}, strict=False)
        if rebuilt != raw:
            raise StateError('restore_mismatch')

        def absent(_current, checked):
            if os.path.lexists(fs_path(checked)):
                raise StateError('archive_exists')

        replacing = False

        def unchanged(current, _checked):
            nonlocal replacing
            latest, _ = read_handoff(current, canonical)
            if latest['sha256'] != expected_sha256:
                raise StateError('stale_base')
            replacing = True

        folder_path = policy.vault.joinpath(*folder.split('/'))
        made_folder = None if fs_path(folder_path).exists() else folder_path
        created = []
        reported = []
        mode = stat.S_IMODE(fs_path(target).lstat().st_mode)
        try:
            fs_path(folder_path).mkdir(exist_ok=True)
            for note in plan.archives:
                path = f'{folder}/{note.name}.md'
                note_target = policy.note(path)
                created.append((note_target, note.raw))
                _write_note(policy, lease, path, note_target, note.raw, absent)
                os.chmod(fs_path(note_target), mode)
                reported.append({'path': path, 'sha256': _sha(note.raw), 'bytes': len(note.raw),
                                 'sections': note.sections})
            _sync_folder(folder_path)
            _sync_folder(folder_path.parent)
            _write_note(policy, lease, canonical, target, plan.projected, unchanged)
        except BaseException:
            # Once the replace may have run, the stubs can be on disk and the new
            # notes hold the only copy of those sections. Only the original bytes
            # on disk prove otherwise; an unreferenced note costs nothing.
            if not replacing or _holds(policy, canonical, expected_sha256):
                _remove_created(created, made_folder)
            raise
        after_sha = _sha(plan.projected)
        result = {'status': 'applied', 'path': canonical, 'before_sha256': expected_sha256,
                  'after_sha256': after_sha, 'bytes_before': len(raw),
                  'bytes_after': len(plan.projected), 'folded_sections': len(plan.candidates),
                  'protected_sections': len(plan.protected), 'unresolved_lines_lifted': plan.unresolved_lines,
                  'folded_at': stamp, 'archive_notes': reported,
                  'summary_policy_warnings': summary_policy_warnings}
        if require_extractive_summaries:
            result['extractive_summaries'] = {'required': True, 'checked': len(summaries)}
        if audit_target is not None and audit_rel is not None:
            fresh_target, _ = _validate_audit_log_path(policy.fresh(), audit_log)
            if fresh_target != audit_target:
                raise StateError('invalid_audit_log_path')
            audit_record = {
                'schema': AUDIT_LOG_SCHEMA,
                'folded_at': stamp,
                'path': canonical,
                'before_sha256': expected_sha256,
                'after_sha256': after_sha,
                'folded_sections': len(plan.candidates),
                'protected_sections': len(plan.protected),
                'unresolved_lines_lifted': plan.unresolved_lines,
                'archive_count': len(reported),
                'summary_policy_warnings_count': len(summary_policy_warnings),
            }
            try:
                appended = append_jsonl_durable(fresh_target, audit_record)
            except (OSError, ValueError, TypeError) as exc:
                raise StateError('audit_log_write_failed') from exc
            result['audit_log'] = {
                'path': audit_rel,
                'bytes_written': appended['bytes_written'],
                'had_partial_tail': appended['had_partial_tail'],
                'truncated_bytes': appended['truncated_bytes'],
            }
        return result


def _read_summaries(vault, relative):
    """Read {schema_version, summaries} from an explicit JSON file inside the vault."""
    policy = _Policy(vault)

    def resolve():
        path = policy.checked(relative)
        if path.suffix.casefold() != '.json':
            raise ValueError('invalid_summary_path')
        return path
    try:
        _, _, raw = stable_read(resolve, MAX_SUMMARY_FILE_BYTES, contents=True)
        value = decode(raw)
    except (EvidenceError, ValueError, OSError, RuntimeError) as exc:
        raise StateError('invalid_summary') from exc
    if (not isinstance(value, dict) or set(value) != {'schema_version', 'summaries'}
            or value['schema_version'] != 1):
        raise StateError('invalid_summary')
    return value['summaries']


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise StateError('invalid_arguments')


def _parser():
    parser = _Parser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                     allow_abbrev=False)
    parser.add_argument('--vault', type=Path, required=True)
    commands = parser.add_subparsers(dest='command', required=True)
    for name in ('analyze', 'apply'):
        command = commands.add_parser(name, allow_abbrev=False)
        command.add_argument('--threshold-bytes', type=int)
        command.add_argument('--protect-sections', type=int)
        command.add_argument('--newest', choices=ORDERS, default='top')
        command.add_argument('--archive-max-bytes', type=int, default=DEFAULT_ARCHIVE_MAX_BYTES)
        if name == 'apply':
            command.add_argument('--expected-sha256')
            command.add_argument('--summaries', help='vault-relative JSON file of host summaries')
            command.add_argument('--folded-at', help='UTC time as YYYY-MM-DDTHH:MM:SSZ; defaults to now')
            command.add_argument(
                '--reject-ungrounded-summary-policy',
                action='store_true',
                help='fail closed if a host summary introduces policy/permission directives absent from its section',
            )
            command.add_argument(
                '--require-extractive-summaries',
                action='store_true',
                help='fail closed unless every host summary is an unchanged span of its own section',
            )
            command.add_argument(
                '--audit-log',
                help='optional vault-relative .jsonl path for crash-safe append-only fold audit via vault_append_io',
            )
    return parser


def main(argv=None):
    try:
        args = _parser().parse_args(argv)
        settings = {'threshold_bytes': args.threshold_bytes, 'protect_sections': args.protect_sections,
                    'newest': args.newest, 'archive_max_bytes': args.archive_max_bytes}
        if args.command == 'analyze':
            result = analyze(args.vault, **settings)
        else:
            summaries = None if args.summaries is None else _read_summaries(args.vault, args.summaries)
            result = apply(
                args.vault,
                expected_sha256=args.expected_sha256,
                summaries=summaries,
                folded_at=args.folded_at,
                reject_ungrounded_summary_policy=bool(args.reject_ungrounded_summary_policy),
                audit_log=args.audit_log,
                require_extractive_summaries=bool(args.require_extractive_summaries),
                **settings,
            )
        print(json.dumps(result, ensure_ascii=True, sort_keys=True, allow_nan=False))
        return 0
    except StateError as exc:
        print(json.dumps({'error': str(exc)}), file=sys.stderr)
        return 2 if str(exc) == 'invalid_arguments' else 1
    except (EvidenceError, HealthcheckError, ValueError, OSError, UnicodeError, RecursionError):
        print('{"error":"handoff_fold_unavailable"}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
