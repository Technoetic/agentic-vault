"""The documents say what the code does: context guard, memory server, limits, backup and practice vault."""
from __future__ import annotations

import ast
from datetime import date
import importlib
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "agentic-vault" / "scripts"
MANIFEST = json.loads((ROOT / ".codex-plugin" / "plugin.json").read_text(encoding="utf-8"))
VERSION = MANIFEST["version"]
NETWORK_MODULES = {"aiohttp", "ftplib", "http", "httpx", "imaplib", "poplib", "requests", "smtplib",
                   "socket", "ssl", "telnetlib", "urllib.request", "websockets", "xmlrpc"}


def _read(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def _section(text: str, heading: str) -> str:
    """The section under heading, up to the next heading of the same level."""
    level = heading.split(" ", 1)[0]
    body = text[text.index("\n" + heading + "\n") + len(heading) + 2:]
    return re.split(rf"(?m)^{level} ", body, maxsplit=1)[0]


def _folded(text: str) -> str:
    return " ".join(text.split())


def _imports(path: Path) -> set[str]:
    names = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
            names.update(f"{node.module}.{alias.name}" for alias in node.names)
    return names


def _python_files(*folders: str) -> list[Path]:
    return sorted(path for folder in folders for path in (ROOT / folder).rglob("*.py"))


def _engine(name: str):
    sys.path.insert(0, str(SCRIPTS))
    try:
        return importlib.import_module(name)
    finally:
        sys.path.remove(str(SCRIPTS))


def _run(arguments: list[str], cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-B", *arguments], cwd=cwd, stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, encoding="utf-8", timeout=180, check=False)


class ContextGuardTextTests(unittest.TestCase):
    TEXTS = ("docs/revocation-egress.md", "docs/memory-revocation.md", "skills/agentic-vault/SKILL.md")

    def test_only_the_evaluation_program_uses_the_guard(self) -> None:
        users = [path.relative_to(ROOT).as_posix()
                 for path in _python_files("hooks", "scripts", "skills", "assets")
                 if "vault_context_guard" in _imports(path)]
        self.assertEqual(users, ["scripts/evaluate_revocation_egress.py"])
        guide = _folded(_read("docs/revocation-egress.md"))
        self.assertIn("No code of this plugin sends vault text to a judge", guide)
        self.assertIn("only the evaluation program `scripts/evaluate_revocation_egress.py` and its tests use", guide)

    def test_texts_describe_no_removed_judgment_call(self) -> None:
        for relative in self.TEXTS:
            text = _folded(_read(relative))
            for removed in ("judgment adapter", "judgement adapter", "selected provider", "pre-dispatch",
                            "Bytes already sent", "judge guard", "judge preparation", "전송 전후에 재확인",
                            "파일 근거의 전송 경계"):
                with self.subTest(file=relative, removed=removed):
                    self.assertNotIn(removed, text)

    def test_guide_states_the_limits_of_the_code(self) -> None:
        vault_context_guard = _engine("vault_context_guard")
        mebibyte = 1024 * 1024
        guide = _folded(_read("docs/revocation-egress.md"))
        self.assertIn(f"at most {vault_context_guard.MAX_FILE_BYTES // mebibyte} MiB for one note and "
                      f"{vault_context_guard.MAX_BINDING_BYTES // mebibyte} MiB in total", guide)

    def test_guide_names_every_reader_of_the_withdrawal_registry(self) -> None:
        names = {"session_start": "| SessionStart ", "vault_assembly": "`vault_assembly.extract/assemble`",
                 "vault_context_guard": "`ContextGuard`", "vault_links": "`vault_links.propose_links`",
                 "vault_memory": "`vault_memory.compile_units`", "vault_okf": "| New selected OKF exports |",
                 "vault_ontology": "| `vault_ontology` capture and check, `vault_ontology_query` lookups |",
                 "vault_procedures": "`vault_procedures.lookup`", "vault_recall": "| Lexical, BM25, ",
                 "vault_retrieval": "| Lexical, BM25, "}
        readers = {path.stem for path in _python_files("hooks", "scripts", "skills", "assets")
                   if "vault_revocation.RevocationPolicy" in _imports(path)}
        self.assertEqual(readers, set(names))
        guide = _read("docs/memory-revocation.md")
        for module, name in names.items():
            with self.subTest(module=module):
                self.assertIn(name, guide)
        # The skill points at the table and does not call it complete.
        self.assertNotIn("엔진 기능뿐", _read("skills/agentic-vault/SKILL.md"))


class MemoryServerTests(unittest.TestCase):
    def test_session_end_asks_in_the_closing_report_before_it_saves(self) -> None:
        text = _read("commands/vault-session-end.md")
        section = _section(text, "## 6. 장기 기억 커밋 (선택 단계)")
        self.assertNotIn("핵심 결정·교훈·블로커를 커밋하라", section)
        for literal in ("저장하지 마라.** §7·§8을 마친 뒤 §9의 1에 서버 이름과 문장 전부를 적어 물어라",
                        "**예라고 답한 문장만** 그대로 저장하고", "답이 없거나 물을 수 없는 세션이면 저장하지 않는다",
                        "비밀값, 개인정보, 기밀로 표시한 노트의 글", "`gates.external_send`의 `confirm`·`log`"):
            with self.subTest(literal=literal):
                self.assertIn(literal, section)
        # What is worth saving stands in the document that the command names; the question stands in the command.
        details = _folded(_section(_read("docs/session-end-details.md"), "## 장기 기억 커밋"))
        self.assertLess(details.index("확인받은 뒤에만 저장하라"), details.index("**신뢰도 기반 캡처**"))
        self.assertIn("종료 보고에 적는 문장 끝에 `[anchor: <git rev-parse --short HEAD>]`까지 붙여라", details)
        decisions = next(line for line in _section(text, "## 9. 종료 보고").splitlines() if line.startswith("1. "))
        self.assertIn("기억 저장(§6)", decisions)
        self.assertIn("§6의 문장 전부를 요약하지 말고 그대로 붙인다", decisions)
        gate = json.loads(_read("assets/templates/vault-config.json"))["gates"]["external_send"]
        self.assertEqual((gate["confirm"], gate["log"]), (True, True))

    def test_log_line_after_a_save_passes_the_log_check(self) -> None:
        section = _section(_read("commands/vault-session-end.md"), "## 6. 장기 기억 커밋 (선택 단계)")
        summary = re.search(r"`log_note`에 `(\[[^`]+)` 1줄을 남겨 커밋하라", section).group(1)
        for part in ("<서버 이름>", "<n>문장"):
            self.assertIn(part, summary)
        tags = json.loads(_read("assets/templates/vault-config.json"))["log_tags"]
        with tempfile.TemporaryDirectory() as temporary:
            vault = Path(temporary).resolve()
            log = vault / "log.md"
            log.write_text(f"- 2026-01-02 09:30 | Agent | {summary}\n", encoding="utf-8")
            gaps = _engine("vault_healthcheck").scan_log_tag_gaps(vault, log, set(tags), date(2026, 1, 1))
        self.assertEqual(gaps, ([], []))

    def test_no_other_text_tells_the_model_to_save(self) -> None:
        texts = [path for folder in ("commands", "skills", "assets/templates")
                 for path in sorted((ROOT / folder).rglob("*.md"))]
        naming = [path.relative_to(ROOT).as_posix() for path in texts
                  if "`remember`" in path.read_text(encoding="utf-8")]
        self.assertEqual(naming, ["commands/vault-session-end.md"])
        self.assertIn("**외부 메모리 서버에 저장하기 전에 묻는다.**",
                      _read("skills/agentic-vault/references/memory-tiers.md"))

    def test_security_policy_names_the_path_in_both_languages(self) -> None:
        security = _read("SECURITY.md")
        limits = _folded(_section(security, "## Known limitations"))
        summary = _folded(_section(security, "## 한국어 요약"))
        for text, literals in (
                (limits, ("only if you connected such a server", "exact sentences and the server name first",
                          "Without an answer nothing is saved", "The hooks and engine scripts never contact it")),
                (summary, ("장기 기억 서버를 사용자가 연결한 경우에만", "보낼 문장과 서버 이름을 먼저 보여 주고",
                           "답이 없으면 저장하지 않는다", "훅과 엔진 스크립트는 이 서버에 접속하지 않는다"))):
            for literal in literals:
                with self.subTest(literal=literal):
                    self.assertIn(literal, text)

    def test_hooks_and_engine_scripts_import_no_network_module(self) -> None:
        for path in _python_files("hooks", "skills", "assets"):
            found = {name for name in _imports(path)
                     if name in NETWORK_MODULES or name.split(".")[0] in NETWORK_MODULES}
            with self.subTest(file=path.relative_to(ROOT).as_posix()):
                self.assertEqual(found, set())


class SecuritySummaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.security = _read("SECURITY.md")
        cls.summary = _section(cls.security, "## 한국어 요약")

    def test_summary_is_readable(self) -> None:
        self.assertLessEqual(max(map(len, self.summary.splitlines())), 1000)

    def test_first_item_names_the_versions_and_the_place_of_the_fatal_steps(self) -> None:
        first = next(line for line in self.summary.splitlines() if line.startswith("- "))
        self.assertTrue(first.startswith(f"- 보안 수정 대상은 최신 {VERSION} 소스다. "), first[:60])
        self.assertIn("경고를 `fatal`로 올린 볼트는 갱신하기 전에", first)
        target, anchor = re.search(r"\]\((commands/vault-upgrade\.md)#([^)]+)\)", first).groups()
        slugs = [line.lstrip("#").strip().replace(" ", "-") for line in _read(target).splitlines()
                 if line.startswith("#")]
        self.assertIn(anchor, slugs)

    def test_summary_names_the_limits_of_hooks_and_of_the_extractive_check(self) -> None:
        for literal in ("`--no-verify`", "`core.hooksPath`", "--require-extractive-summaries", "그림의 대체 글",
                        "참조 링크의 라벨", "머리글보다 많은 표 칸"):
            with self.subTest(literal=literal):
                self.assertIn(literal, self.summary)

    def test_hidden_text_sentences_match_the_code(self) -> None:
        hidden = _engine("vault_hidden_text")
        item = _folded(self.security).split("**SessionStart text hygiene is not an injection defence.**", 1)[1]
        named = set()
        for first, last in re.findall(r"`U\+([0-9A-F]+)`(?:–`U\+([0-9A-F]+)`)?", item.split("while preserving", 1)[0]):
            named.update(range(int(first, 16), int(last or first, 16) + 1))
        every = "".join(map(chr, range(sys.maxunicode + 1)))
        self.assertEqual(named, set(map(ord, "".join(hidden._DANGEROUS_INVISIBLE_RE.findall(every)))))
        line = next(line for line in self.summary.splitlines() if "보이지 않는 유니코드 문자" in line)
        self.assertIn("위 영어 항목(SessionStart text hygiene)이 지운다고 적은 것만 지운다", line)
        stays = re.findall(r"`U\+([0-9A-F]+)`", line)
        self.assertGreaterEqual(len(stays), 4)
        for code in stays:
            with self.subTest(code=code):
                sample = f"a{chr(int(code, 16))}b"
                self.assertEqual(hidden._strip_invisible_smuggling(sample), sample)
        self.assertIn("글자색이나 CSS 클래스로 가린 글은 남는다", self.summary)
        for markup, shown in (("<!-- MARK -->", False), ('<span style="display:none">MARK</span>', False),
                              ('<span style="color:#ffffff">MARK</span>', True),
                              ('<span class="hidden">MARK</span>', True)):
            with self.subTest(markup=markup):
                self.assertEqual("MARK" in hidden._strip_hidden_markup(f"before {markup} after\n"), shown)

    def test_policy_and_guide_agree_about_the_antigravity_hooks(self) -> None:
        limits = _section(self.security, "## Known limitations")
        guide = _read("docs/antigravity.md")
        for name, text in (("english", limits), ("korean", self.summary),
                           ("guide hooks", _section(guide, "## 훅 동작")),
                           ("guide open points", _section(guide, "## 확인하지 않은 것"))):
            with self.subTest(text=name):
                self.assertIn("`cmd /c`", text)
        for stale in ("undocumented Windows hook shell", "was not checked in a real session",
                      "언제부터 도는지는 실제 세션에서 확인하지 않았다"):
            with self.subTest(stale=stale):
                self.assertNotIn(stale, _folded(self.security))


class MarketplaceTextTests(unittest.TestCase):
    def test_long_description_is_short_and_ends_with_one_release_sentence(self) -> None:
        text = MANIFEST["interface"]["longDescription"]
        self.assertLessEqual(len(text), 900)
        self.assertEqual(re.findall(r"Release v([\d.]+) ", text), [VERSION])
        release = text[text.index(" Release v") + 1:]
        self.assertTrue(release.endswith("."))
        self.assertNotIn(". ", release)
        for fact in ("Claude Code, Codex and Antigravity CLI", "only after you trust it in /hooks",
                     "in Antigravity CLI its effect is unconfirmed", "Python 3.10 or later", "Git Bash on Windows",
                     "no packages", "no network", "pattern-based", "--no-verify", "docs/releases/"):
            with self.subTest(fact=fact):
                self.assertIn(fact, text)

    def test_codex_guide_names_one_install_version(self) -> None:
        guide = _read("docs/codex.md")
        self.assertEqual(set(re.findall(r"marketplace add Technoetic/agentic-vault --ref v([\d.]+)", guide)),
                         {VERSION})
        self.assertNotRegex(guide, r"설치 ref는 v[\d.]+을 가리킨다")

    def test_codex_section_of_this_version_names_what_exists(self) -> None:
        section = _read("docs/codex.md").split(f"\n## v{VERSION} ", 1)[1].split("\n## ", 1)[0]
        for call in re.findall(r"`\$([^`]+)`", section):
            with self.subTest(call=call):
                skill, _, task = call.partition(" ")
                self.assertEqual(skill, "agentic-vault:agentic-vault")
                self.assertTrue((ROOT / "commands" / f"vault-{task.split()[0]}.md").is_file())
        # Only the full health check judges the lines of the log.
        self.assertNotRegex(section, r"commit check[^.]*\blog\b")

    def test_session_picture_leaves_the_full_check_to_vault_lint(self) -> None:
        alternative = re.search(r'<img src="docs/art/session-lifecycle\.svg"[^>]* alt="([^"]+)"', _read("README.md"))[1]
        for name in ("session-lifecycle.svg", "session-lifecycle-dark.svg"):
            with self.subTest(picture=name):
                described = re.search(r"<desc>(.+?)</desc>", _read(f"docs/art/{name}"), re.DOTALL)[1]
                self.assertIn(described.rstrip("."), alternative)
        self.assertNotIn("vault_healthcheck.py", _read("commands/vault-session-end.md"))
        self.assertIn("볼트 전체는 /vault-lint가 vault_healthcheck.py로 점검", alternative)


class CommandTextTests(unittest.TestCase):
    def test_upgrade_names_missing_keys_that_the_template_has(self) -> None:
        vault_healthcheck = _engine("vault_healthcheck")
        template = json.loads(_read("assets/templates/vault-config.json"))
        line = next(line for line in _read("commands/vault-upgrade.md").splitlines()
                    if line.startswith("1. **vault-config 일반 누락 키 보충**"))
        common, optional = line[line.index("대표 누락:"):].split("템플릿에 없는 선택 키", 1)[0].rsplit(". ", 1)
        named = re.findall(r"`(\w+)`", common)
        self.assertGreaterEqual(len(named), 3)
        for key in named:
            with self.subTest(common=key):
                self.assertIn(key, template)
        self.assertEqual(re.findall(r"`(\w+)`", optional), ["stale_days", "index_scopes"])
        for key, default in (("stale_days", 0), ("index_scopes", [])):
            with self.subTest(optional=key):
                self.assertNotIn(key, template)
                self.assertEqual(vault_healthcheck.DEFAULT_CONFIG[key], default)

    def test_reliability_guide_says_that_the_doctor_masks(self) -> None:
        # tests/test_session_header_lines.py compares the lengths of the doctor and the hook for a secret line.
        guide = _folded(_read("docs/reliability.md"))
        self.assertNotIn("비밀 마스킹을 적용하지 않으므로", guide)
        self.assertIn("비밀 줄이나 머리글 줄이 있는 노트에서도 추정 글자 수가 훅 출력과 같다", guide)

    def test_init_asks_once_for_a_backup_place(self) -> None:
        text = _read("commands/vault-init.md")
        headings = [line for line in text.splitlines() if line.startswith("## ")]
        check = next(index for index, line in enumerate(headings) if line.startswith("## 7. "))
        self.assertTrue(headings[check + 1].startswith("## 7-1. 백업 위치"))
        self.assertTrue(headings[check + 2].startswith("## 8. "))
        step = _section(text, headings[check + 1])
        for literal in ("한 번만 물어라", "정하지 않으면 백업은 꺼져 있습니다", "`backup_target`",
                        "볼트 안 폴더와 볼트를 품은 상위 폴더는 쓸 수 없다", "거부하거나 답이 없으면 빈 값으로 두고"):
            with self.subTest(literal=literal):
                self.assertIn(literal, step)
        self.assertIn("사용자 확인이 필요한 단계(4-1·4-2·5·6·7-1)", text)
        self.assertEqual(json.loads(_read("assets/templates/vault-config.json"))["backup_target"], "")

    def test_init_checks_the_folder_with_the_printed_preview(self) -> None:
        step = _section(_read("commands/vault-init.md"), "## 7-1. 백업 위치 (선택 — 답을 받은 뒤에만)")
        self.assertIn("종료 코드가 0이 아니면 백업할 수 없으니 값을 다시 비우고 그 사실을 알려라", step)
        command, = re.findall(r"`(python [^`]+)`를 실행하라", step)
        arguments = self.arguments(command)
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            vault, outside = base / "vault", base / "copies"
            settings = vault / "00-meta" / "vault-config.json"
            settings.parent.mkdir(parents=True)
            for name, target, code in (("outside", outside, 0), ("inside", vault / "copies", 1), ("parent", base, 1)):
                with self.subTest(target=name):
                    settings.write_text(json.dumps({"backup_target": target.as_posix()}), encoding="utf-8")
                    result = _run(arguments, vault)
                    self.assertEqual(result.returncode, code, result.stdout + result.stderr)
                    self.assertEqual(sorted(path.name for path in base.iterdir()), ["vault"])
                    self.assertEqual(sorted(path.name for path in vault.iterdir()), ["00-meta"])

    @staticmethod
    def arguments(command: str) -> list[str]:
        program, *arguments = shlex.split(command.replace("${CLAUDE_PLUGIN_ROOT}", ROOT.as_posix()))
        if program != "python":
            raise AssertionError(command)
        return arguments

    def test_session_end_backup_command_runs_as_printed(self) -> None:
        section = _section(_read("commands/vault-session-end.md"), "## 8. 백업 권고 (backup_target 설정 시)")
        self.assertIn("아래 명령을 §9 보고에 적고 지금 실행할지 물어라. 확인 없이 실행하지 마라.", section)
        self.assertIn("`Snapshot: <폴더>` 줄이 없으면 백업되지 않은 것이니 출력을 그대로 알려라", section)
        commands = re.findall(r"(?m)^python .+$", section)
        self.assertEqual(len(commands), 1)
        arguments = self.arguments(commands[0])
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            vault, target = base / "vault", base / "copies"
            notes = {"00-meta/vault-config.json": json.dumps({"backup_target": target.as_posix()}),
                     "note.md": "# Note\n", "90-assets/scan.txt": "made-up asset\n",
                     "node_modules/skip.txt": "left out\n"}
            for relative, text in notes.items():
                (vault / relative).parent.mkdir(parents=True, exist_ok=True)
                (vault / relative).write_text(text, encoding="utf-8")
            result = _run(arguments, vault)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(result.stdout.startswith("Snapshot: "), result.stdout)
            snapshot = Path(result.stdout[len("Snapshot: "):].strip())
            self.assertEqual(snapshot.parent.resolve(), (target / "snapshots").resolve())
            self.assertEqual(sorted(path.name for path in snapshot.iterdir()), ["files", "manifest.json"])
            copied = json.loads((snapshot / "manifest.json").read_text(encoding="utf-8"))["files"]
            self.assertEqual(sorted(copied), ["00-meta/vault-config.json", "90-assets/scan.txt", "note.md"])
            self.assertEqual(set(copied["note.md"]), {"size", "sha256"})
            for relative, text in notes.items():
                self.assertEqual((vault / relative).read_text(encoding="utf-8"), text)
            for name, unusable, code in (("empty", "", 0), ("inside", (vault / "copies").as_posix(), 1)):
                with self.subTest(target=name):
                    (vault / "00-meta/vault-config.json").write_text(json.dumps({"backup_target": unusable}),
                                                                     encoding="utf-8")
                    result = _run(arguments, vault)
                    self.assertEqual(result.returncode, code, result.stdout + result.stderr)
                    self.assertNotIn("Snapshot: ", result.stdout)


class PracticeVaultTests(unittest.TestCase):
    def test_practice_vault_passes_the_full_check(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            vault = Path(temporary).resolve() / "practice"
            made = _run([str(ROOT / "scripts" / "first_handoff.py"), "--dir", str(vault)], ROOT)
            self.assertEqual(made.returncode, 0, made.stderr)
            checked = _run([str(SCRIPTS / "vault_healthcheck.py"), "--vault", str(vault), "--json-summary"], ROOT)
            summary = json.loads(checked.stdout.splitlines()[-1])
            self.assertEqual((checked.returncode, summary["issues"], summary["critical"], summary["notes_checked"]),
                             (0, 0, 0, 2), checked.stdout)
            self.assertNotIn("⚠️", checked.stdout)


class CopiedHelperTests(unittest.TestCase):
    """Two standalone checkers carry the same four YAML helpers; a fix in one must reach the other."""

    HELPERS = ("_parse_yaml_mapping_kv", "_strip_yaml_inline_comment", "_decode_yaml_dq_escape",
               "_unquote_yaml_scalar")

    @staticmethod
    def functions(name: str) -> dict[str, str]:
        found = {}
        for node in ast.parse((SCRIPTS / name).read_text(encoding="utf-8")).body:
            if isinstance(node, ast.FunctionDef):
                if ast.get_docstring(node, clean=False) is not None:
                    node.body = node.body[1:]
                found[node.name] = ast.dump(node)
        return found

    def test_both_checkers_carry_the_same_yaml_helpers(self) -> None:
        hygiene = self.functions("vault_instruction_hygiene.py")
        drift = self.functions("vault_policy_drift.py")
        for name in self.HELPERS:
            with self.subTest(helper=name):
                self.assertIn(name, hygiene)
                self.assertEqual(hygiene[name], drift.get(name))


if __name__ == "__main__":
    unittest.main()
