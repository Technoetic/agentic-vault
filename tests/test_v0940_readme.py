"""README.md and its pages in docs/ against the program (numbers, exit codes, log lines, limits, files),
and README.en.md against the README."""
from __future__ import annotations

import ast
from collections import defaultdict
import functools
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest

try:
    from _git_env import git_environment
except ModuleNotFoundError:
    from tests._git_env import git_environment

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "agentic-vault" / "scripts"
HOOK = ROOT / "hooks" / "session_start.py"
LESSON_HOOK = ROOT / "assets" / "adapters" / "lesson-cues" / "lesson-cues.py"
sys.path.insert(0, str(SCRIPTS))
try:
    import vault_doctor as doctor
    import vault_healthcheck as health
    import vault_install_state as install_state
    import vault_recall as recall
finally:
    sys.path.remove(str(SCRIPTS))
_spec = importlib.util.spec_from_file_location("readme_session_start", HOOK)
hook = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(hook)


def read(*parts: str) -> str:
    return ROOT.joinpath(*parts).read_text(encoding="utf-8")


README = read("README.md")
ENGLISH = read("README.en.md")
CHECK_PAGE = read("docs", "commit-check.md")
# The README and the pages that hold its longer parts: what one of them states is stated once.
MANUAL = "\n".join([README, CHECK_PAGE, *(read("docs", name) for name in (
    "design.md", "configuration.md", "optional-tools.md", "repository-tree.md"))])
PAGES = {"README.md": README, "README.en.md": ENGLISH}
VERSION = json.loads(read(".claude-plugin", "plugin.json"))["version"]
MIB = 1024 * 1024


def one_line(text: str) -> str:
    return " ".join(text.split())


def section(page: str, heading: str) -> str:
    """The text below a heading, up to the next heading of the same or a higher level."""
    level = len(heading) - len(heading.lstrip("#"))
    return re.split(rf"\n#{{2,{level}}} ", page.split(f"\n{heading}\n", 1)[1], maxsplit=1)[0]


def code_pieces(page: str) -> set[str]:
    """Every piece of inline code and every line of a code block."""
    blocks = re.findall(r"(?ms)^```[a-z]*\n(.*?)^```", page)
    prose = re.sub(r"(?ms)^```.*?^```", "", page)
    return {*re.findall(r"`([^`\n]+)`", prose), *(line for block in blocks for line in block.splitlines())}


def options(text: str) -> set[str]:
    return set(re.findall(r"(?<![\w-])--[a-z][a-z-]+", text))


def settings(**changes) -> dict:
    """The settings of a new vault, read from the template."""
    text = read("assets", "templates", "vault-config.json")
    values = json.loads(text.replace("{{VAULT_NAME}}", "Sample").replace("{{DATE}}", "2026-01-01"))
    return {**values, **changes}


@functools.lru_cache(maxsize=None)
def stated_numbers() -> tuple[tuple[str, str, object], ...]:
    """The numbers of README.md and its pages that are compared: name, pattern with one group, value in the program.

    A number without a row is not compared, for example those of other programs (10,000 characters and
    1.5 seconds in Claude Code), section numbers, dates and versions, the 500 words that are only advice,
    and the counts that a picture repeats. tests/test_readme_truth.py checks the commands, templates and
    rules, tests/test_v0940_vault_copies_and_removal.py the files that the commit check needs.
    """
    new = settings()
    folders = ast.literal_eval(re.search(r"for d in (\[[^\]]+\])", read("commands", "vault-init.md"))[1])
    ends = [folder for folder in folders if not any(other.startswith(folder + "/") for other in folders)]
    systems, pythons = re.search(r"\n +os: \[(.+)\]\n +python: \[(.+)\]\n", read(".github", "workflows", "tests.yml")).groups()
    steps = re.search(r'"--expand-links", type=int, choices=\(([\d, ]+)\)', (SCRIPTS / "vault_recall.py").read_text(encoding="utf-8"))[1]
    observed = re.search(r"관찰 기간\(기본 (\d+)세션", read("assets", "templates", "lessons.md"))[1]
    repeat = new["gates"]["lesson_promote"]["repeat"]
    zones = health.DEFAULT_CONFIG["deny_zones"]
    characters = f"{hook.HOST_MAX_OUTPUT_CHARS:,}"
    return (
        ("lines of the frontmatter", r"\| `frontmatter_max_lines` \|[^|\n]* 기본 (\d+)줄 \|", new["frontmatter_max_lines"]),
        ("lines of a rule file", r"\| `rules_max_lines` \|[^|\n]* 기본 (\d+)줄 \|", new["rules_max_lines"]),
        ("hot budget, table", r"\| `hot_max_tokens` \|[^|\n]* 기본 템플릿 ([\d,]+)\(", f"{new['hot_max_tokens']:,}"),
        ("hot budget without the key", r"\| `hot_max_tokens` \|[^|\n]*\(키가 없으면 ([\d,]+)\) \|", f"{health.DEFAULT_CONFIG['hot_max_tokens']:,}"),
        ("handoff budget, table", r"\| `handoff_max_tokens` \|[^|\n]* 기본 ([\d,]+) \|", f"{new['handoff_max_tokens']:,}"),
        ("hot budget, text", r"기본 템플릿의 예산은 hot ([\d,]+)토큰", f"{new['hot_max_tokens']:,}"),
        ("handoff budget, text", r"기본 템플릿의 예산은 hot [\d,]+토큰, handoff ([\d,]+)토큰", f"{new['handoff_max_tokens']:,}"),
        ("tokens of a Korean letter", r"([\d.]+) \\times \\text\{한글 글자 수\}", health.estimate_tokens("가" * 1000) / 1000),
        ("tokens of another character", r"([\d.]+) \\times \\text\{그 밖의 글자 수\}", health.estimate_tokens("a" * 1000) / 1000),
        ("anchor distance, table", r"\| `anchor_drift_threshold` \|[^|\n]* 기본 (\d+)커밋 \|", health.DEFAULT_CONFIG["anchor_drift_threshold"]),
        ("anchor distance, text", r"`anchor_drift_threshold`\(기본 (\d+)\)개", health.DEFAULT_CONFIG["anchor_drift_threshold"]),
        ("patterns for sync conflicts", r"\| `sync_conflict_patterns` \|[^|\n]*최대 (\d+)개", health.MAX_SYNC_CONFLICT_PATTERNS),
        ("constraint lines", r"\| `constraints_note` \|[^|\n]*최대 (\d+)개", hook.MAX_FIXED_ITEMS),
        ("characters of a constraint", r"\| `constraints_note` \|[^|\n]*앞 (\d+)자", hook.MAX_FIXED_LINE_CHARS),
        ("smallest recall budget", r"`max_total_read_bytes`\((\d+) KiB~", recall.MAX_FILE_BYTES // 1024),
        ("largest recall budget", r"`max_total_read_bytes`\(\d+ KiB~(\d+) GiB", recall.MAX_CONFIGURED_TOTAL_READ_BYTES // (1024 * MIB)),
        ("bytes of the default search, table", r"기본 검색 `auto`는 (\d+) MiB, 다른 검색 방식은", recall.MAX_AUTO_READ_BYTES // MIB),
        ("budget that the default search follows", r"`auto`는 (\d+) MiB보다 클 때만 이 값을 쓴다", recall.MAX_AUTO_READ_BYTES // MIB),
        ("bytes of the other searches", r"다른 검색 방식은 (\d+) MiB", recall.MAX_TOTAL_READ_BYTES // MIB),
        ("priority paths", r"`priority_paths`\(볼트 상대 파일·폴더 최대 (\d+)개", recall.MAX_PRIORITY_PATHS),
        ("notes of the default search", r"`/vault-recall`은 노트 ([\d,]+)개", f"{recall.MAX_AUTO_FILES:,}"),
        ("bytes of the default search, limits", r"`/vault-recall`은 노트 [\d,]+개, 합계 (\d+) MiB", recall.MAX_AUTO_READ_BYTES // MIB),
        ("bytes of one note", r"파일 하나에 (\d+) KiB", recall.MAX_FILE_BYTES // 1024),
        ("steps along the links", r"최대 (\d+)단계 위키링크 검색", max(ast.literal_eval(f"({steps})"))),
        ("notes of the secret check", r"비밀 값 검사는 노트 (\d+)개", health.EXTRA_CHECK_NOTES),
        ("bytes of the secret check", r"비밀 값 검사는 노트 \d+개 또는 (\d+) MiB", health.EXTRA_CHECK_BYTES // MIB),
        ("notes of the source check", r"출처 검사는 노트가 (\d+)개를 넘으면", health.EXTRA_CHECK_NOTES),
        ("characters at the start", r"엔진은 ([\d,]+)자로 묶는다", characters),
        ("characters for Antigravity", r"Antigravity CLI에도 같은 ([\d,]+)자 묶음을", characters),
        ("characters that are shared out", r"합친 글이 ([\d,]+)자를 넘으면", characters),
        ("headings named as left out", r"빠진 제목\(최대 (\d+)개\)", hook.MARKER_MAX_HEADINGS),
        ("keys of the template", r"기본 템플릿 설정 키 (\d+)개 전체", len(new)),
        ("example gates", r"기본 템플릿에는 예시 (\d+)개", len(new["gates"])),
        ("default deny zones", r"기본 금지 구역 (\d+)개를 대체하므로", len(zones)),
        ("default deny zones, again", r"기본 금지 구역 \d+개를 대체하므로 그 (\d+)개도", len(zones)),
        ("standard folders of the commit check", r"키가 없을 때 표준 (\d+)개 루트\(", len(health.DEFAULT_FRONTMATTER_ROOTS)),
        ("repeats before a lesson is proposed", r"같은 교훈이 \*\*(\d+)회 반복\*\*", repeat),
        ("repeats, command table", r"같은 교훈이 (\d+)번 되풀이되면 규칙으로", repeat),
        ("sessions that watch a new rule", r"관찰 기간\(기본 (\d+)세션\)", observed),
        ("folders of a new vault, command table", r"표준 폴더\(말단 폴더 (\d+)개\)", len(ends)),
        ("folders of a new vault, tree", r"\(말단 폴더 (\d+)개 · 읽기 금지 구역 \d+곳 포함\)", len(ends)),
        ("deny zones among them", r"\(말단 폴더 \d+개 · 읽기 금지 구역 (\d+)곳 포함\)", len(set(ends) & set(zones))),
        ("recommended version of Claude Code", r"\*\*Claude Code는 ([\d.]+) 이상을 권장한다\.\*\*", doctor.HOST_RECOMMENDED_MIN),
        ("systems of the automatic tests", r"공통 엔진은 OS (\d+)종 × Python", len(systems.split(","))),
        ("Python versions of the automatic tests", r"공통 엔진은 OS \d+종 × Python (\d+)종", len(pythons.split(","))),
    )


def differences(text: str) -> list[str]:
    """Names of the listed numbers that the text states differently from the program, more than once or not at all."""
    return [name for name, pattern, value in stated_numbers() if re.findall(pattern, text) != [str(value)]]


def note(title: str, body: str) -> str:
    return (f"---\ntitle: {title}\ntype: concept\nstatus: active\nai_priority: low\ntags: [sample]\n"
            f"created: 2026-01-02\nupdated: 2026-01-02\n---\n\n# {title}\n\n{body}\n")


def make_vault(folder: Path, notes: dict[str, str], **changes) -> Path:
    files = {"00-meta/vault-config.json": json.dumps(settings(**changes), ensure_ascii=False), **notes}
    for name, text in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return folder


def run(program: Path, *arguments: str, folder: Path, event: dict | None = None, **variables) -> subprocess.CompletedProcess:
    environment = {key: value for key, value in git_environment().items()
                   if key not in ("AGENTIC_VAULT_HOOK", "CLAUDE_PROJECT_DIR")}
    environment.update(PYTHONUTF8="1", GIT_CEILING_DIRECTORIES=str(folder.parent), **variables)
    return subprocess.run([sys.executable, "-B", str(program), *arguments], cwd=folder, env=environment,
                          input=b"" if event is None else json.dumps(event).encode("utf-8"),
                          capture_output=True, timeout=180, check=False)


class TemporaryFolder(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="readme-")
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()

    def check(self, vault: Path, *options: str, **variables) -> tuple[int, str]:
        """Exit code of the health check, and what it printed or wrote into its report."""
        done = run(SCRIPTS / "vault_healthcheck.py", "--vault", str(vault), *options, folder=self.base, **variables)
        report = vault / "00-meta" / "health-report.md"
        text = (done.stdout + done.stderr).decode("utf-8", "replace")
        return done.returncode, text + (report.read_text(encoding="utf-8") if report.is_file() else "")


class StatedNumbersTests(unittest.TestCase):
    def test_the_listed_numbers_are_the_numbers_in_the_program(self) -> None:
        self.assertEqual(differences(MANUAL), [])

    def test_one_changed_number_is_found(self) -> None:
        for name, pattern, _ in stated_numbers():
            with self.subTest(number=name):
                place = re.search(pattern, MANUAL)
                self.assertIsNotNone(place)
                changed = MANUAL[:place.start(1)] + "7" + MANUAL[place.start(1):]
                self.assertEqual(differences(changed), [name])

    def test_how_much_of_the_index_the_commit_check_reads(self) -> None:
        stated = re.search(r"index에서 읽는다\(최대 ([\d,]+)개·노트당 (\d+)MB·합계 (\d+)MB\)", CHECK_PAGE)
        count, one, total = (int(value.replace(",", "")) for value in stated.groups())

        def notes_read(*sizes: int) -> tuple[int, bool]:
            """How many notes of these sizes are read, and whether the reader says that one was left out."""
            entries = [(f"note{number:05}.md", str(number), "0") for number in range(len(sizes))]
            index = SimpleNamespace(sizes=lambda names: {name: sizes[int(name)] for name in names},
                                    keep=lambda names: None, kept=defaultdict(bytes))
            notes, incomplete = health._read_warning_notes(settings(), entries, index)
            return len(notes), incomplete

        self.assertEqual(notes_read(*[1] * count), (count, False))
        self.assertEqual(notes_read(*[1] * (count + 1)), (count, True))
        self.assertEqual(notes_read(one * 10**6), (1, False))
        self.assertEqual(notes_read(one * 10**6 + 1), (0, True))
        self.assertEqual(notes_read(*[10**6] * total), (total, False))
        self.assertEqual(notes_read(*[10**6] * total, 1), (total, True))

    def test_the_search_command_starts_the_search_whose_limits_the_readme_names(self) -> None:
        self.assertIn("기본 인자는 `--backend auto ", read("commands", "vault-recall.md"))


class ExitCodeTests(TemporaryFolder):
    """The codes are read from the page on the check, then the check is run."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.fatal = int(re.search(r"\| \*\*치명\*\* \(exit (\d)\) \|", CHECK_PAGE)[1])
        cls.management = int(re.search(r"\| \*\*관리성\*\* \(exit (\d)\) \|", CHECK_PAGE)[1])
        cls.nothing_read = int(re.search(r"검사 대상 전부가 읽기 실패면 검사 미수행이므로 exit (\d)이다", CHECK_PAGE)[1])
        sentence = re.search(r"`--vault` 경로가 없거나 폴더가 아니면 두 모드 모두 exit (\d)로 끝나고.*"
                             r"폴더는 full 모드에서 \"볼트 아님\"으로 exit (\d)이지만 `--require-vault`를 주면 "
                             r"그 경우도 exit (\d)다", CHECK_PAGE)
        cls.missing, cls.no_vault, cls.required = (int(value) for value in sentence.groups())

    def test_fatal_and_management_findings(self) -> None:
        good = make_vault(self.base / "links", {"20-knowledge/a.md": note("A", "See [[No such note]].")})
        code, text = self.check(good)
        self.assertIn("No such note", text)
        self.assertEqual(code, self.management)
        bad = make_vault(self.base / "bare", {"20-knowledge/bare.md": "# No frontmatter\n"})
        code, text = self.check(bad)
        self.assertIn("bare.md", text)
        self.assertEqual(code, self.fatal)
        self.assertIn("SessionStart 훅으로 돌 때는 리포트를 똑같이 쓰되, 치명 이슈나 설정 오류가 있어도 0으로 끝낸다.", CHECK_PAGE)
        self.assertEqual(self.check(bad, AGENTIC_VAULT_HOOK="1")[0], 0)

    def test_notes_that_cannot_be_read(self) -> None:
        vault = make_vault(self.base / "unreadable", {"20-knowledge/a.md": ""})
        (vault / "20-knowledge" / "a.md").write_bytes(b"\xff\xfe\xff")
        code, text = self.check(vault)
        self.assertIn("검사 대상 전부를 읽지 못했습니다", text)
        self.assertEqual(code, self.nothing_read)
        (vault / "20-knowledge" / "b.md").write_text(note("B", "text"), encoding="utf-8")
        self.assertEqual(self.check(vault)[0], self.management)

    def test_a_folder_that_is_missing_or_no_vault(self) -> None:
        for mode in ((), ("--staged",)):
            with self.subTest(options=mode):
                self.assertEqual(self.check(self.base / "missing", *mode)[0], self.missing)
        plain = self.base / "plain"
        plain.mkdir()
        self.assertEqual(self.check(plain)[0], self.no_vault)
        self.assertEqual(self.check(plain, "--require-vault")[0], self.required)


class LogLineTests(TemporaryFolder):
    def test_what_the_check_says_about_log_lines(self) -> None:
        self.assertIn("날짜로 시작하지 않는 줄, 들여 쓴 줄, `log_tag_epoch`보다 앞선 날짜의 항목은 검사하지 않고 "
                      "아무 말 없이 지나간다.", CHECK_PAGE)
        self.assertIn("로그 항목의 태그 누락, `log_tags`에 없는 태그, 틀린 날짜 형식, 달력에 없는 날짜 |", CHECK_PAGE)
        silent = ("- broken line", "- 12-30 | me | no year", "  - 2026-02-03 | me | indented",
                  "- 2025-12-30 09:00 | me | older than the first day of the tags")
        vault = make_vault(self.base / "silent", {"00-meta/log.md": note("Log", "\n".join(silent))})
        code, text = self.check(vault)
        self.assertEqual(code, 0, text[-600:])
        for line in silent:
            with self.subTest(silent=line):
                self.assertNotIn(line.strip(), text)
        for number, line in enumerate(("- 2026-02-03 09:00 | me | no tag", "- 2026/02/03 09:00 | me | [build] other form",
                                       "- 2026-02-30 09:00 | me | [build] no such day",
                                       "- 2026-02-03 09:00 | me | [other] unknown tag")):
            with self.subTest(fatal=line):
                vault = make_vault(self.base / f"fatal{number}", {"00-meta/log.md": note("Log", line)})
                code, text = self.check(vault)
                self.assertEqual(code, 1)
                self.assertIn(line, text)


class StartTests(TemporaryFolder):
    """What the real start hook puts into a conversation."""

    def start(self, vault: Path) -> str:
        done = run(HOOK, "--vault", str(vault), folder=vault)
        self.assertEqual(done.returncode, 0, done.stderr.decode("utf-8", "replace")[-600:])
        return done.stdout.decode("utf-8").replace("\r\n", "\n")

    def size(self, name: str, line: str, factor: int = 1) -> tuple[int, int]:
        """Characters (UTF-16 units) and estimated tokens of two long notes."""
        body = "\n".join(line.format(number=number) for number in range(1, 901))
        new = settings()
        text = self.start(make_vault(self.base / f"{name}{factor}",
                                     {"00-meta/hot.md": note("Hot", body), "50-projects/handoff.md": note("Handoff", body)},
                                     handoff_note="50-projects/handoff.md",
                                     hot_max_tokens=new["hot_max_tokens"] * factor,
                                     handoff_max_tokens=new["handoff_max_tokens"] * factor))
        self.assertIn("=== SESSION HANDOFF", text)
        self.assertIn("=== HOT CONTEXT", text)
        return len(text.rstrip("\n").encode("utf-16-le")) // 2, health.estimate_tokens(text)

    def test_which_limit_comes_first(self) -> None:
        """Long English notes meet the character limit first, long Korean notes the token budget."""
        self.assertIn("영문 노트는 글자 상한에 먼저 걸리고 한글 노트는 토큰 예산에 먼저 걸린다.", read("docs", "design.md"))
        new = settings()
        budget = new["hot_max_tokens"] + new["handoff_max_tokens"]
        limit = hook.HOST_MAX_OUTPUT_CHARS
        english = "Row {number}: the label on this shelf was checked and it stays where it is."
        korean = "{number}번째 줄: 이 서가의 이름표를 확인했고 지금 있는 자리에 그대로 두기로 했다."

        characters, tokens = self.size("english", english)
        self.assertTrue(limit - 200 <= characters <= limit, characters)
        self.assertLess(tokens, budget * 0.6)
        wider, _ = self.size("english", english, factor=2)
        self.assertTrue(limit - 200 <= wider <= limit, "a larger budget gives English notes no more room")

        characters, tokens = self.size("korean", korean)
        self.assertTrue(budget * 0.9 <= tokens <= budget, tokens)
        self.assertLess(characters, limit - 500)
        wider, _ = self.size("korean", korean, factor=2)
        self.assertGreater(wider, characters + 500, "a larger budget gives Korean notes more room")

    def test_the_examples_of_hidden_and_shown_values(self) -> None:
        labels, strict, beginnings, shown = re.search(
            r"\| \*\*비밀을 가리는 기능은[^|\n]*?\*\* (.+?) 같은 이름표 뒤에 적은 영문·숫자 값\(네 글자 이상, `([^`]+)` 뒤에서는 "
            r"여덟 글자 이상의 뒤섞인 값\)과 (.+?)처럼 알려진 앞머리로 시작하는 키는 가린다\. “(.+?)”처럼 둘 다 없는 값", README).groups()
        hidden = [f"{label} a1b2" for label in re.findall(r"`([^`]+)`", labels)]
        # The rest in three characters or more: two that repeat are a placeholder, not a key.
        hidden += [beginning + ("A1" * 8 if beginning == "AKIA" else "Q7x" * 12) for beginning in re.findall(r"`([^`]+)`", beginnings)]
        hidden.append(f"{strict} q7Rt2mZk")
        self.assertEqual(len(hidden), 9)
        visible = [shown, f"{strict} a1b2"]
        # An ordinary line between them: the line after a hidden one can be hidden as a part of it.
        body = "\n\nAn ordinary line.\n\n".join([*hidden, *visible])
        text = self.start(make_vault(self.base / "secrets", {"00-meta/hot.md": note("Hot", body)}))
        for line in visible:
            self.assertIn(line, text)
        for line in hidden:
            with self.subTest(hidden=line[:6]):
                self.assertNotIn(line, text)


class WrittenFilesTests(TemporaryFolder):
    """Both pages name what the plugin writes, in the vault and outside it."""

    korean = section(README, "### 볼트 만들기 (1회)")
    english = one_line(section(ENGLISH, "## What it writes"))

    def test_the_files_that_vault_init_writes_beside_folders_notes_and_rules(self) -> None:
        texts = {"commands/vault-init.md": read("commands", "vault-init.md"), "README.md": self.korean, "README.en.md": self.english}
        for name in (install_state.STATE_REL, ".gitignore", "core.hooksPath", ".claude/settings.json", ".claude/settings.local.json"):
            for page, text in texts.items():
                with self.subTest(file=name, page=page):
                    self.assertIn(f"`{name}`", text)

    def test_the_marker_files_outside_the_vault(self) -> None:
        self.assertIn("운영체제 임시 폴더의 빈 표시 파일", self.korean)
        self.assertIn("empty marker files in the temporary folder of the system", self.english)
        cue = {"id": "L-1", "count": 3, "kind": "hint", "text": "look twice", "command_contains": ["example"]}
        vault = make_vault(self.base / "vault", {"00-meta/hot.md": note("Hot", "text"),
                                                 "00-meta/lesson-cues.json": json.dumps({"version": 1, "cues": [cue]})})
        start = {"conversationId": "c-1", "cwd": str(vault), "workspacePaths": [str(vault)], "hookEventName": "SessionStart"}
        call = {"session_id": "s-1", "tool_name": "Bash", "tool_input": {"command": "echo example"}}
        for name, made, program, arguments, event, variables in (
                ("Claude Code", 0, HOOK, ("--vault", str(vault)), {"session_id": "s-1", "source": "startup"}, {}),
                ("Antigravity", 1, HOOK, ("--host", "antigravity"), start, {}),
                ("lesson hook", 1, LESSON_HOOK, (), call, {"CLAUDE_PROJECT_DIR": str(vault)})):
            with self.subTest(hook=name):
                temporary = self.base / name
                temporary.mkdir()
                done = run(program, *arguments, folder=self.base, event=event, TEMP=str(temporary), TMP=str(temporary),
                           TMPDIR=str(temporary), **variables)
                self.assertEqual(done.returncode, 0, done.stderr.decode("utf-8", "replace")[-600:])
                files = [path for path in temporary.rglob("*") if path.is_file()]
                self.assertEqual([path.stat().st_size for path in files], [0] * made)


class TextTests(TemporaryFolder):
    def test_the_push_hook_points_to_a_text_that_is_there(self) -> None:
        self.assertIn("로컬 전용 권고 — README '한계' 참조", read("assets", "git-hooks", "pre-push"))
        self.assertIn("(로컬 전용).** git 볼트의 pre-push 훅이 네트워크 원격 push를 막는다.", section(README, "## 한계 (정직성)"))

    def test_the_picture_does_not_call_a_memory_server_read_only(self) -> None:
        for name in ("architecture-layers.svg", "architecture-layers-dark.svg"):
            self.assertNotIn("읽기 전용 도구", read("docs", "art", name))
        self.assertNotIn("읽기 전용 도구: MemoryHub", MANUAL)

    def test_install_and_removal_name_the_commands_of_the_programs(self) -> None:
        for command in ("/plugin marketplace update agentic-vault", "claude plugin update agentic-vault@agentic-vault"):
            self.assertIn(command, README)
        removal = section(README, "## 제거하기")
        codex = json.loads(read(".agents", "plugins", "marketplace.json"))["name"]
        for command in ("claude plugin uninstall agentic-vault@agentic-vault", "claude plugin marketplace remove agentic-vault",
                        f"codex plugin marketplace remove {codex}", "vault_install_state.py uninstall"):
            self.assertIn(command, removal)
        self.assertIn("[제거하기](#제거하기)", README.split("\n## ", 1)[0])

    def test_an_install_from_github_names_this_version_and_one_from_a_folder_takes_what_is_there(self) -> None:
        for page, text in PAGES.items():
            commands = [piece for piece in code_pieces(text) if re.match(
                r"(/plugin|claude plugin|codex plugin|agy plugin) (marketplace add|install) \S*Technoetic/", piece)]
            with self.subTest(page=page):
                self.assertEqual(len(commands), 4, commands)
                for command in commands:
                    self.assertEqual(re.findall(r"v(\d+\.\d+\.\d+)", command), [VERSION], command)
        self.assertIn("/plugin marketplace add C:/path/to/agentic-vault\n", README)
        self.assertRegex(README, rf"GitHub에서 받는 아래 설치 명령은 모두 v{re.escape(VERSION)}[을를] 지정한다\.")
        self.assertIn("폴더 경로로 설치하면(방법 3, Antigravity 로컬 설치) 그 폴더에 든 버전이 설치된다.", README)

    def test_every_option_on_the_pages_is_an_option_of_a_program(self) -> None:
        known = {"--no-verify", "--ref"}  # of git and of Codex
        for path in SCRIPTS.glob("*.py"):
            known.update(re.findall(r"[\"'](--[a-z][a-z-]+)[\"']", path.read_text(encoding="utf-8")))
        for page, text in {**PAGES, "README.md and its pages": MANUAL}.items():
            with self.subTest(page=page):
                self.assertEqual(sorted(options(text) - known), [])
        answer = run(SCRIPTS / "vault_install_state.py", "uninstall", "--help", folder=self.base)
        self.assertEqual(answer.returncode, 0)
        for text in (section(README, "## 제거하기"), section(ENGLISH, "## Remove")):
            self.assertLessEqual(options(text), options(answer.stdout.decode("utf-8", "replace")))

    def test_the_marks_to_delete_are_the_first_and_the_last_line_of_the_template(self) -> None:
        marks = re.search(r"`CLAUDE\.md`에서는 `([^`]+)`부터 `([^`]+)`까지를 직접 지운다", README).groups()
        lines = read("assets", "templates", "CLAUDE-vault-stub.md").splitlines()
        self.assertTrue(lines[0].startswith(f"<!-- {marks[0]} "), lines[0])
        self.assertEqual(lines[-1], f"<!-- {marks[1]} -->")


class EnglishPageTests(unittest.TestCase):
    def test_every_command_and_name_is_in_the_readme(self) -> None:
        # The names of the example differ, and three pieces are only parts of a longer one.
        own = {"MyVault", "Garden", "#", "#v…", "git push"}
        text = ENGLISH.replace("MyVault Garden", "연구볼트 서가")
        self.assertEqual(sorted(code_pieces(text) - code_pieces(README) - own), [])

    def test_the_versions_that_it_asks_for(self) -> None:
        self.assertEqual(re.findall(r"Version ([\d.]+) or newer", one_line(ENGLISH)), [doctor.HOST_RECOMMENDED_MIN])
        self.assertEqual(re.findall(r"Python ([\d.]+) or newer", one_line(ENGLISH)),
                         re.findall(r"Python ([\d.]+)\+ \(표준 라이브러리만 사용", README))

    def test_the_removal_has_the_steps_of_the_readme(self) -> None:
        korean, english = section(README, "## 제거하기"), one_line(section(ENGLISH, "## Remove"))
        for step in ("`/vault-doctor", "`PATH`", "`--apply`", "`.claude/settings*.json`", "`agentic-vault:begin`", "`agentic-vault:end`"):
            with self.subTest(step=step):
                self.assertIn(step, korean)
                self.assertIn(step, english)
        self.assertIn("git 볼트라면 지운 내용을 커밋한다.", korean)
        self.assertIn("commit if the vault uses git", english)

    def test_it_tells_the_comparison_that_speaks_against_the_plugin_like_the_readme(self) -> None:
        self.assertEqual("비용은 더 들었다" in README, "it cost more" in one_line(ENGLISH))

    def test_every_relative_link_resolves_and_the_readme_links_here(self) -> None:
        links = [target for target in re.findall(r"\]\(([^)\s]+)\)", ENGLISH) if "://" not in target]
        self.assertIn("README.md", links)
        for target in links:
            with self.subTest(link=target):
                self.assertTrue((ROOT / target.split("#", 1)[0]).exists())
        self.assertIn("](README.en.md)", README.split("\n## ", 1)[0])

    def test_it_is_short_and_in_english(self) -> None:
        lines = ENGLISH.splitlines()
        self.assertLessEqual(len(lines), 180)
        self.assertEqual(re.findall(r"[ㄱ-ㆎ가-힣]+", ENGLISH), [])
        self.assertIn("**Korean only:**", "\n".join(lines[:10]))

    def test_its_table_names_every_command(self) -> None:
        rows = re.findall(r"(?m)^\| `/(vault-[a-z-]+)` \|", ENGLISH)
        self.assertEqual(sorted(rows), sorted(path.stem for path in (ROOT / "commands").glob("vault-*.md")))


if __name__ == "__main__":
    unittest.main()
