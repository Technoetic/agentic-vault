"""README.md against the program (default values, exit codes, log lines, the two limits) and README.en.md."""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

try:
    from _git_env import git_environment
except ModuleNotFoundError:
    from tests._git_env import git_environment

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "agentic-vault" / "scripts"
HOOK = ROOT / "hooks" / "session_start.py"
sys.path.insert(0, str(SCRIPTS))
try:
    import vault_healthcheck as health
    import vault_recall as recall
finally:
    sys.path.remove(str(SCRIPTS))
_spec = importlib.util.spec_from_file_location("readme_session_start", HOOK)
hook = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(hook)

README = (ROOT / "README.md").read_text(encoding="utf-8")
ENGLISH = ROOT / "README.en.md"
VERSION = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))["version"]
MIB = 1024 * 1024


def settings(**changes) -> dict:
    """The settings of a new vault, read from the template."""
    text = (ROOT / "assets" / "templates" / "vault-config.json").read_text(encoding="utf-8")
    values = json.loads(text.replace("{{VAULT_NAME}}", "Sample").replace("{{DATE}}", "2026-01-01"))
    return {**values, **changes}


def stated_numbers() -> tuple[tuple[str, str, object], ...]:
    """One row for each number that the README states: name, pattern with one group, value in the program."""
    new = settings()
    return (
        ("lines of the frontmatter", r"\| `frontmatter_max_lines` \|[^|\n]* 기본 (\d+)줄 \|", new["frontmatter_max_lines"]),
        ("lines of a rule file", r"\| `rules_max_lines` \|[^|\n]* 기본 (\d+)줄 \|", new["rules_max_lines"]),
        ("hot budget, table", r"\| `hot_max_tokens` \|[^|\n]* 기본 ([\d,]+) \|", f"{new['hot_max_tokens']:,}"),
        ("handoff budget, table", r"\| `handoff_max_tokens` \|[^|\n]* 기본 ([\d,]+) \|", f"{new['handoff_max_tokens']:,}"),
        ("hot budget, text", r"기본 템플릿의 예산은 hot ([\d,]+)토큰", f"{new['hot_max_tokens']:,}"),
        ("handoff budget, text", r"기본 템플릿의 예산은 hot [\d,]+토큰, handoff ([\d,]+)토큰", f"{new['handoff_max_tokens']:,}"),
        ("anchor distance, table", r"\| `anchor_drift_threshold` \|[^|\n]* 기본 (\d+)커밋 \|", health.DEFAULT_CONFIG["anchor_drift_threshold"]),
        ("anchor distance, text", r"`anchor_drift_threshold`\(기본 (\d+)\)개", health.DEFAULT_CONFIG["anchor_drift_threshold"]),
        ("patterns for sync conflicts", r"\| `sync_conflict_patterns` \|[^|\n]*최대 (\d+)개", health.MAX_SYNC_CONFLICT_PATTERNS),
        ("constraint lines", r"\| `constraints_note` \|[^|\n]*최대 (\d+)개", hook.MAX_FIXED_ITEMS),
        ("characters of a constraint", r"\| `constraints_note` \|[^|\n]*앞 (\d+)자", hook.MAX_FIXED_LINE_CHARS),
        ("smallest recall budget", r"`max_total_read_bytes`\((\d+) KiB~", recall.MAX_FILE_BYTES // 1024),
        ("largest recall budget", r"`max_total_read_bytes`\(\d+ KiB~(\d+) GiB", recall.MAX_CONFIGURED_TOTAL_READ_BYTES // (1024 * MIB)),
        ("bytes of the default search, table", r"기본 검색 `auto`는 (\d+) MiB, 다른 검색 방식은", recall.MAX_AUTO_READ_BYTES // MIB),
        ("bytes of the other searches", r"다른 검색 방식은 (\d+) MiB", recall.MAX_TOTAL_READ_BYTES // MIB),
        ("priority paths", r"`priority_paths`\(볼트 상대 파일·폴더 최대 (\d+)개", recall.MAX_PRIORITY_PATHS),
        ("notes of the default search", r"`/vault-recall`은 노트 ([\d,]+)개", f"{recall.MAX_AUTO_FILES:,}"),
        ("bytes of the default search, limits", r"`/vault-recall`은 노트 [\d,]+개, 합계 (\d+) MiB", recall.MAX_AUTO_READ_BYTES // MIB),
        ("bytes of one note", r"파일 하나에 (\d+) KiB", recall.MAX_FILE_BYTES // 1024),
        ("notes of the secret check", r"비밀 값 검사는 노트 (\d+)개", health.EXTRA_CHECK_NOTES),
        ("bytes of the secret check", r"비밀 값 검사는 노트 \d+개 또는 (\d+) MiB", health.EXTRA_CHECK_BYTES // MIB),
        ("characters at the start", r"엔진은 ([\d,]+)자로 묶는다", f"{hook.HOST_MAX_OUTPUT_CHARS:,}"),
        ("headings named as left out", r"빠진 제목\(최대 (\d+)개\)", hook.MARKER_MAX_HEADINGS),
        ("keys of the template", r"기본 템플릿 설정 키 (\d+)개 전체", len(new)),
        ("example gates", r"기본 템플릿에는 예시 (\d+)개", len(new["gates"])),
        ("default deny zones", r"기본 금지 구역 (\d+)개를 대체하므로", len(health.DEFAULT_CONFIG["deny_zones"])),
        ("repeats before a lesson is proposed", r"같은 교훈이 \*\*(\d+)회 반복\*\*", new["gates"]["lesson_promote"]["repeat"]),
    )


def differences(text: str) -> list[str]:
    """Names of the numbers that the text states differently from the program, more than once or not at all."""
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


def run(program: Path, *arguments: str, folder: Path, **variables) -> subprocess.CompletedProcess:
    environment = {key: value for key, value in git_environment().items()
                   if key not in ("AGENTIC_VAULT_HOOK", "CLAUDE_PROJECT_DIR")}
    environment.update(PYTHONUTF8="1", GIT_CEILING_DIRECTORIES=str(folder.parent), **variables)
    return subprocess.run([sys.executable, "-B", str(program), *arguments], cwd=folder, env=environment,
                          stdin=subprocess.DEVNULL, capture_output=True, timeout=180, check=False)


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
    def test_every_number_in_the_readme_is_the_number_in_the_program(self) -> None:
        self.assertEqual(differences(README), [])

    def test_one_changed_number_is_found(self) -> None:
        for name, pattern, _ in stated_numbers():
            with self.subTest(number=name):
                place = re.search(pattern, README)
                self.assertIsNotNone(place)
                changed = README[:place.start(1)] + "7" + README[place.start(1):]
                self.assertEqual(differences(changed), [name])

    def test_the_search_command_starts_the_search_whose_limits_the_readme_names(self) -> None:
        command = (ROOT / "commands" / "vault-recall.md").read_text(encoding="utf-8")
        self.assertIn("기본 인자는 `--backend auto ", command)


class ExitCodeTests(TemporaryFolder):
    """The codes are read from the README, then the check is run."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.fatal = int(re.search(r"\| \*\*치명\*\* \(exit (\d)\) \|", README)[1])
        cls.management = int(re.search(r"\| \*\*관리성\*\* \(exit (\d)\) \|", README)[1])
        sentence = re.search(r"`--vault` 경로가 없거나 폴더가 아니면 두 모드 모두 exit (\d)로 끝나고.*"
                             r"폴더는 full 모드에서 \"볼트 아님\"으로 exit (\d)이지만 `--require-vault`를 주면 "
                             r"그 경우도 exit (\d)다", README)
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
        self.assertIn("SessionStart 훅으로 돌 때는 리포트를 똑같이 쓰되, 치명 이슈나 설정 오류가 있어도 0으로 끝낸다.", README)
        self.assertEqual(self.check(bad, AGENTIC_VAULT_HOOK="1")[0], 0)

    def test_a_folder_that_is_missing_or_no_vault(self) -> None:
        for options in ((), ("--staged",)):
            with self.subTest(options=options):
                self.assertEqual(self.check(self.base / "missing", *options)[0], self.missing)
        plain = self.base / "plain"
        plain.mkdir()
        self.assertEqual(self.check(plain)[0], self.no_vault)
        self.assertEqual(self.check(plain, "--require-vault")[0], self.required)


class LogLineTests(TemporaryFolder):
    def test_what_the_check_says_about_log_lines(self) -> None:
        self.assertIn("날짜로 시작하지 않는 줄, 들여 쓴 줄, `log_tag_epoch`보다 앞선 날짜의 항목은 검사하지 않고 "
                      "아무 말 없이 지나간다.", README)
        self.assertIn("로그 항목의 태그 누락, 틀린 날짜 형식, 달력에 없는 날짜 |", README)
        silent = ("- broken line", "- 12-30 | me | no year", "  - 2026-02-03 | me | indented",
                  "- 2025-12-30 09:00 | me | older than the first day of the tags")
        vault = make_vault(self.base / "silent", {"00-meta/log.md": note("Log", "\n".join(silent))})
        code, text = self.check(vault)
        self.assertEqual(code, 0, text[-600:])
        for line in silent:
            with self.subTest(silent=line):
                self.assertNotIn(line.strip(), text)
        for number, line in enumerate(("- 2026-02-03 09:00 | me | no tag", "- 2026/02/03 09:00 | me | [build] other form",
                                       "- 2026-02-30 09:00 | me | [build] no such day")):
            with self.subTest(fatal=line):
                vault = make_vault(self.base / f"fatal{number}", {"00-meta/log.md": note("Log", line)})
                code, text = self.check(vault)
                self.assertEqual(code, 1)
                self.assertIn(line, text)


class TwoLimitsTests(TemporaryFolder):
    """Long English notes meet the character limit first, long Korean notes the token budget."""

    def start(self, name: str, line: str, factor: int = 1) -> tuple[int, int]:
        """Characters (UTF-16 units) and estimated tokens that the real start hook puts into a conversation."""
        body = "\n".join(line.format(number=number) for number in range(1, 901))
        new = settings()
        vault = make_vault(self.base / f"{name}{factor}",
                           {"00-meta/hot.md": note("Hot", body), "50-projects/handoff.md": note("Handoff", body)},
                           handoff_note="50-projects/handoff.md",
                           hot_max_tokens=new["hot_max_tokens"] * factor,
                           handoff_max_tokens=new["handoff_max_tokens"] * factor)
        done = run(HOOK, "--vault", str(vault), folder=vault)
        self.assertEqual(done.returncode, 0, done.stderr.decode("utf-8", "replace")[-600:])
        text = done.stdout.decode("utf-8").replace("\r\n", "\n")
        self.assertIn("=== SESSION HANDOFF", text)
        self.assertIn("=== HOT CONTEXT", text)
        return len(text.rstrip("\n").encode("utf-16-le")) // 2, health.estimate_tokens(text)

    def test_which_limit_comes_first(self) -> None:
        self.assertIn("영문 노트는 글자 상한에 먼저 걸리고 한글 노트는 토큰 예산에 먼저 걸린다.", README)
        new = settings()
        budget = new["hot_max_tokens"] + new["handoff_max_tokens"]
        limit = hook.HOST_MAX_OUTPUT_CHARS
        english = "Row {number}: the label on this shelf was checked and it stays where it is."
        korean = "{number}번째 줄: 이 서가의 이름표를 확인했고 지금 있는 자리에 그대로 두기로 했다."

        characters, tokens = self.start("english", english)
        self.assertTrue(limit - 200 <= characters <= limit, characters)
        self.assertLess(tokens, budget * 0.6)
        wider, _ = self.start("english", english, factor=2)
        self.assertTrue(limit - 200 <= wider <= limit, "a larger budget gives English notes no more room")

        characters, tokens = self.start("korean", korean)
        self.assertTrue(budget * 0.9 <= tokens <= budget, tokens)
        self.assertLess(characters, limit - 500)
        wider, _ = self.start("korean", korean, factor=2)
        self.assertGreater(wider, characters + 500, "a larger budget gives Korean notes more room")


class TextTests(unittest.TestCase):
    def test_the_push_hook_points_to_a_text_that_is_there(self) -> None:
        hook_text = (ROOT / "assets" / "git-hooks" / "pre-push").read_text(encoding="utf-8")
        self.assertIn("로컬 전용 권고 — README '한계' 참조", hook_text)
        limits = README.split("\n## 한계 (정직성)\n", 1)[1].split("\n## ", 1)[0]
        self.assertIn("(로컬 전용).** git 볼트의 pre-push 훅이 네트워크 원격 push를 막는다.", limits)

    def test_the_picture_does_not_call_a_memory_server_read_only(self) -> None:
        for name in ("architecture-layers.svg", "architecture-layers-dark.svg"):
            self.assertNotIn("읽기 전용 도구", (ROOT / "docs" / "art" / name).read_text(encoding="utf-8"))
        self.assertNotIn("읽기 전용 도구: MemoryHub", README)

    def test_install_and_removal_name_the_commands_of_claude_code(self) -> None:
        for command in (f"/plugin marketplace add Technoetic/agentic-vault#v{VERSION}\n",
                        f"`claude plugin marketplace add Technoetic/agentic-vault#v{VERSION}`",
                        "/plugin marketplace update agentic-vault", "claude plugin update agentic-vault@agentic-vault"):
            self.assertIn(command, README)
        removal = README.split("\n## 제거하기\n", 1)[1].split("\n## ", 1)[0]
        for command in ("claude plugin uninstall agentic-vault@agentic-vault",
                        "claude plugin marketplace remove agentic-vault", "vault_install_state.py uninstall"):
            self.assertIn(command, removal)
        self.assertIn("[제거하기](#제거하기)", README.split("\n## ", 1)[0])


class EnglishPageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = ENGLISH.read_text(encoding="utf-8")

    def test_the_install_commands_name_this_version(self) -> None:
        commands = [line for line in self.text.splitlines()
                    if re.match(r"(/plugin|claude plugin|codex plugin|agy plugin) (marketplace add|install http)", line)]
        self.assertEqual(len(commands), 4, commands)
        for command in commands:
            self.assertEqual(re.findall(r"v(\d+\.\d+\.\d+)", command), [VERSION], command)

    def test_every_relative_link_resolves_and_the_readme_links_here(self) -> None:
        links = [target for target in re.findall(r"\]\(([^)\s]+)\)", self.text) if "://" not in target]
        self.assertIn("README.md", links)
        for target in links:
            with self.subTest(link=target):
                self.assertTrue((ROOT / target.split("#", 1)[0]).exists())
        self.assertIn("](README.en.md)", README.split("\n## ", 1)[0])

    def test_it_is_short_and_in_english(self) -> None:
        lines = self.text.splitlines()
        self.assertLessEqual(len(lines), 170)
        self.assertEqual(re.findall(r"[ㄱ-ㆎ가-힣]+", self.text), [])
        self.assertIn("**Korean only:**", "\n".join(lines[:10]))

    def test_it_names_every_command_and_no_command_that_the_readme_does_not_name(self) -> None:
        rows = re.findall(r"(?m)^\| `/(vault-[a-z-]+)` \|", self.text)
        self.assertEqual(sorted(rows), sorted(path.stem for path in (ROOT / "commands").glob("vault-*.md")))
        for block in re.findall(r"(?ms)^```[a-z]*\n(.*?)^```", self.text):
            for line in block.splitlines():
                with self.subTest(command=line):
                    self.assertIn(line, README)


if __name__ == "__main__":
    unittest.main()
