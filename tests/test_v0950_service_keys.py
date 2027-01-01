"""Keys of more services and the labels token, pwd and AWS secret access key are hidden (v0.95.0).

A key of GitLab, npm, PyPI, Hugging Face or SendGrid that stood alone in a note, and a value behind
`token:`, `pwd=` or `AWS_SECRET_ACCESS_KEY=`, went into the conversation at the start of a session, and
a commit gave no warning.

Every key here is made up and put together at run time, so that this file holds no key-shaped text.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "agentic-vault" / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import secret_filter
import vault_credential_scan as scan
import vault_healthcheck as health
import vault_mcp_server as server

FIRST, LAST = "The first line stays.", "The last line stays."
MIX = "a1B2c3D4"
KEYS = {
    **{prefix: f"{prefix}-" + MIX + "_x9-" + MIX for prefix in (
        "glpat", "gldt", "glrt", "glcbt", "glptt", "glft", "glimt", "glagent", "glsoat", "gloas", "glffct", "glwt")},
    "glpat with a length": "glpat" + "-" + MIX * 3 + "abc.01." + "0w1a2b3c4",
    "npm": "npm" + "_" + "a1B2" * 9,
    "pypi": "pypi" + "-Ag" + "EIcHlwaS5vcmc" + MIX * 5 + "-_x",
    "hugging face": "hf" + "_" + "aBcDEfgHiJ" * 3 + "kLMn",        # such a key can be without a digit
    "sendgrid": "SG" + "." + MIX * 2 + "-_abcd" + "." + MIX * 5 + "_xy",
}
PLACES = (
    "{}", "`{}`", "**{}**", "__{}__", '"{}"', "- {}", "1. [ ] {}", "> {}", "| gate | {} | note |", "export X={}", "X: '{}'",
    "https://host.example/api?private_token={}&page=2", "//registry.example/:_authToken={}", "the key ({}), keep it", "옛 열쇠는 {}입니다",
    "<b>{}</b>", "a,{},b", "Anything: {} # remark", '{{"text": "one\\n{}"}}', "https://host.example/?next=%2Fa%3Ftoken%3D{}",
)
NAMES = (
    "npm_config_registry", "npm_config_registry_and_more_words_of_a_long_name", "npm_lifecycle_event", "hf_hub_download",
    "hf_transfer", "pypi-attestations", "glpat-", "`glpat-`, `npm_` and `SG.`", "glpat-your-token-goes-here-please",
    "glft-feature-flags-client-v2", "SG.some-name-of-words.another-name-of-words", "MSG." + MIX * 2 + "." + MIX * 2,
    "glpat-" + "x" * 20, "glpat-" + "X" * 20, "npm_" + "x" * 36, "hf_" + "0" * 34, "pypi-Ag" + "x" * 50,
    "SG." + "x" * 22 + "." + "x" * 43, "glpat-<token>", "glpat-...",
)
TOKEN = MIX + "_x9Kd-Lm2Q"
# Forty characters, one that begins like a path and one that reads like the names of folders.
AWS = ("/" + "Ab1+" * 9 + "x/Y", "Abcdef1/" * 5)
LABELLED = (
    *(line.format(TOKEN) for line in (
        "token: {}", "Token = {}", "auth token: {}", "Bot token: {}", "봇 token: {}", "TOKEN={}", "GITHUB_TOKEN={}", "NPM_TOKEN='{}'",
        "export CI_TOKEN={}", "authToken: {}", "X-Auth-Token: {}", "**Token:** {}", "**token**: `{}`", "- `token`: {}",
        '{{"id": 1, "token": "{}", "n": 2}}', '{{"token":"{}","n":"a"}}', "https://host.example/x?page=2&token={}&n=1",
        "https://host.example/x?token={}&amp;page=2", "token: 운영 {}", "x: 1, " * 80 + "token: {}", "token：{}", "token: {} # remark")),
    "pwd: hunter2", "pwd=summer", "PWD=Summer2026!", "DB_PWD=my_pass1", "**pwd:** hunter2", "dbPwd = 'abcd12'", "pwd: 4829", '"pwd": "hunter2"',
    "Server=x;Uid=y;Pwd=hunter2;", "pwd: summer2026 # 운영", "id: admin / pwd: Hunter2024 / port 3306", "id=admin, pwd=summer2026, port=3306",
    '{"pwd": "summer2026", "id": "a"}', '{"pwd":"summer2026","id":"a"}', "pwd: summer2026, 2차 인증 있음", "DB_PWD=summer2026 npm start",
    *(line.format(value) for value in AWS for line in (
        "AWS_SECRET_ACCESS_KEY={}", "export AWS_SECRET_ACCESS_KEY={} # main", "aws_secret_access_key = {}", "Secret access key: {}",
        "**Secret access key:** {}", 'AWS_SECRET_ACCESS_KEY: "{}"', '"secretAccessKey": "{}",')),
)
BELOW = (
    *((*lines, TOKEN) for lines in (("Token:", "{}"), ("## Bot token", "", "{}"), ("token: |", "  {}"), ("Token:", "```", "{}", "```"),
                                    ("| Token |", "|---|", "| {} |"), ("| token | {} |",))),
    *((*lines, "hunter2x") for lines in (("pwd:", "{}"), ("| user | pwd |", "|---|---|", "| a | {} |"), ("| pwd | {} |",))),
    *((*lines, value) for value in AWS for lines in (
        ("Secret access key:", "{}"), ("- AWS_SECRET_ACCESS_KEY", "  {}"), ("| Secret access key |", "|---|", "| {} |"), ("| Secret access key | {} |",))),
)
ORDINARY = (
    "token: 4096", "tokens: 8k", "token: 8k", "max_tokens=8192", "token: 2026-12-31", "token: string", "token: CLS", "token: [CLS]",
    "token: hello", "token: none", "token: gpt-4o-mini", "token: ${TOKEN}", "GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}",
    "GITHUB_TOKEN=$GITHUB_TOKEN", "token = get_token()", "token: <token>", "token: xxxxxxxxxxxx", "token=MAX_ABC_1A2B3C4D",
    "the token: it is renewed after 30 days", "token 예산: 2500",
    "pwd=/home/me", "PWD=C:\\work", "PWD=/home/me/my_work_2024x1a2", "pwd=$(pwd)", "pwd: string", "pwd: ********", "pwd: ${DB_PWD}",
    "`pwd`: 지금 폴더를 보여 준다", "pwd: prints the folder", 'docker run -v "$(pwd):/app" -v $PWD:/src image', "pwd = os.getcwd()",
    "pwd\n/home/me/work", "| Model | Token |\n|---|---|\n| a | 128K |\n| b | 1,234,567 |",
    "AWS_SECRET_ACCESS_KEY=$KEY", "AWS_SECRET_ACCESS_KEY: ${{ secrets.AWS_SECRET_ACCESS_KEY }}", "Secret access key: see the vault",
    "aws_secret_access_key = <key>", "Secret access key: " + "x" * 40,
    "pwd: prints the working directory", "pwd: /srv/app2024 로 이동", "pwd: hunter2 # 운영", "pwd = encrypt_v2(salt, x)",
    "SELECT id FROM users WHERE pwd = SHA2('x', 256);",
    # the next field of an address or of JSON is no part of the value
    'curl "https://api.example.com/v1/items?token=$TOKEN&page=2"', "GET /items?next_token=XYZ&limit=100",
    "GET /v1/files?pageToken=NEXT&pageSize=100", "https://example.com/verify?token=abc&uid=12",
    "https://example.com/verify?token=abc&amp;uid=12", '{"token":"abc","id":"1a2b"}', '{"id":1,"pwd":"string"}',
    # a folder in code
    "pwd = Path(__file__).parent", "pwd = Path(__file__).resolve().parent", "pwd=$PWD/build", "PWD=$HOME/work", 'pwd="$(pwd)/out"',
    'pwd="${PWD}/out"', "pwd=$dir/out", "pwd = $this->pwd;", 'pwd = data["pwd"]',
    # prices
    "입력 token: US$0.25/1M", "| 입력 1M token |\n|---|\n| US$2.50/1M |", "| token | US$0.25/1M |", "token: 0.25$/1K", "token: $3/$15(1M)",
)
# The shared filter hides these, and what is no value behind the new labels alone changes nothing about it.
KNOWN = ("password=$PWD/build", "password: $dir/a1b2", "비밀번호: US$0.25/1M", "access_token=abcd&uid=12", "API_KEY=make(x).y", "비밀번호:\n$X/a1b2c")


def load_hook():
    """Load hooks/session_start.py as a module and leave sys.path as it was."""
    saved = list(sys.path)
    try:
        spec = importlib.util.spec_from_file_location("service_keys_session_hook", ROOT / "hooks" / "session_start.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    finally:
        sys.path[:] = saved
    return module


hook = load_hook()


class ServiceKeyTests(unittest.TestCase):
    """The session start, the tool server and the commit check hide or name the same lines."""

    def hides(self, lines: list[str], *values: str, row: int = 0) -> None:
        """Only the line with the value goes, in a session start and, with its label at most, in the tool server."""
        text = "\n".join([FIRST, "", *lines, "", LAST])
        self.assertEqual(hook._redact_sensitive_lines(text),
                         "\n".join([FIRST, "", *lines[:row], hook.REDACTED_LINE, *lines[row + 1:], "", LAST]))
        cleaned, redactions = server._clean_text(text, markdown=True)
        for value in values:
            self.assertNotIn(value, cleaned)
        self.assertGreater(redactions, 0)
        self.assertTrue(cleaned.startswith(FIRST) and cleaned.endswith(LAST), cleaned)
        self.assertEqual(health._secret_lines(text, False), [row + 3])

    def test_a_key_is_hidden_wherever_it_stands(self) -> None:
        for name, key in KEYS.items():
            self.assertFalse(secret_filter._matches_sensitive(key), name)     # the shared filter does not know it
            for place in PLACES:
                with self.subTest(key=name, place=place):
                    self.hides([place.format(key)], key)

    def test_a_key_is_hidden_when_signs_stand_in_it(self) -> None:
        for name, key in KEYS.items():
            for text in (key.replace("_", "\\_"), key[:12] + "\u200b" + key[12:], key.replace("a", "\uff41"), key.replace("-", "&#45;")):
                with self.subTest(key=name, text=text[:6]):
                    self.assertTrue(scan._has_service_key(text))

    def test_names_and_placeholders_stay(self) -> None:
        for name in NAMES:
            for place in PLACES[:7]:
                with self.subTest(name=name, place=place):
                    text = "\n".join([FIRST, place.format(name), LAST])
                    self.assertEqual(hook._redact_sensitive_lines(text), text)

    def test_a_value_behind_the_new_labels_is_hidden(self) -> None:
        for line in LABELLED:
            with self.subTest(line=line[-60:]):
                self.hides([line], line)

    def test_a_value_below_or_beside_the_new_labels_is_hidden(self) -> None:
        for *lines, value in BELOW:
            row = next(place for place, line in enumerate(lines) if "{}" in line)
            with self.subTest(lines=lines, value=value[:4]):
                self.hides([line.format(value) for line in lines], value, row=row)

    def test_ordinary_lines_with_the_new_labels_stay(self) -> None:
        for line in ORDINARY:
            with self.subTest(line=line):
                text = "\n".join([FIRST, "", line, "", LAST])
                self.assertEqual(hook._redact_sensitive_lines(text), text)
                self.assertEqual(health._secret_lines(text, False), [])

    def test_the_labels_of_the_shared_filter_hide_what_they_hid(self) -> None:
        for line in KNOWN:
            with self.subTest(line=line):
                value = line.split("\n")[-1]
                text = "\n".join([FIRST, "", line, "", LAST])
                for shown in (hook._redact_sensitive_lines(text), server._clean_text(text, markdown=True)[0]):
                    self.assertNotIn(value, shown)
                    self.assertTrue(shown.startswith(FIRST) and shown.endswith(LAST), shown)

    def test_a_key_below_a_known_label_does_not_withhold_the_note(self) -> None:
        """The label row has to stay known: label and mark together read as a secret for the tool server."""
        for key in (KEYS["npm"], "token: " + TOKEN):
            self.assertEqual(scan.values_below_labels(["비밀번호:\n", "  " + key + "\n"]), {1: 0})
            cleaned, _redactions = server._clean_text("\n".join([FIRST, "비밀번호:", "  " + key, LAST]), markdown=True)
            self.assertNotIn(key, cleaned)
            self.assertTrue(cleaned.startswith(FIRST) and cleaned.endswith(LAST), cleaned)

    def test_long_lines_are_read_in_linear_time(self) -> None:
        # Not a time limit: with a pattern that tries every split, this test would not end.
        for unit in ("npm_", "SG.", "glpat-", "hf_", "pypi-Ag", "token:", "token: ", "token" + " " * 9, "pwd=", "secret access key=", "a", "a.", "$1/", "$(", "a(", "&a=", "'"):
            for line in (unit * 50_000, "glpat-" + unit * 50_000 + "!", "SG." + unit * 50_000 + "!", "token: " + unit * 50_000):
                with self.subTest(unit=unit):
                    scan.values_below_labels([line, line[:4_000]])
        with mock.patch.object(scan, "_is_value", return_value=False) as asked:      # a few labels of a line, not each
            scan._value_beside("token:" * 50_000)
        self.assertLessEqual(asked.call_count, 40)


class SecondLabelTests(unittest.TestCase):
    """Two secrets on one line, and the value of the second on the next line.

    The line goes whole for its first value. With it goes the second label, and the last check of the tool
    server, which withholds a note with a secret over two lines, can miss the value below.
    """

    NEW = (f"token: {TOKEN}", f"GITHUB_TOKEN={TOKEN}", "PWD=Summer2026!", f"AWS_SECRET_ACCESS_KEY={AWS[1]}", KEYS["glpat"],
           "PRIVATE-TOKEN: " + KEYS["glpat"], f'curl -H "PRIVATE-TOKEN: {KEYS["glpat"]}')
    OLD = (f"DB_PASSWORD={TOKEN}", f"**Password:** {TOKEN}", f"API key: {TOKEN}")
    GAPS = ("\n", "\n\n", "\n  ", "\n<!-- x -->\n")
    BELOW = "Yg6Ea2" + "Ye4"

    def test_a_note_that_was_withheld_is_withheld(self) -> None:
        """v0.94.0, which did not know the first value, withheld each of these notes."""
        for first in self.NEW:
            for second in ("| password:", "| secret =", '" -H "Authorization: Bearer'):
                for gap in self.GAPS:
                    with self.subTest(first=first[:12], second=second, gap=gap):
                        text = f"{FIRST}\n{first} {second}{gap}{self.BELOW}\n{LAST}"
                        self.assertEqual(server._clean_text(text, markdown=True)[0], server.WITHHELD_TEXT)

    def test_the_line_below_goes_with_a_form_that_was_known(self) -> None:
        for first in (*self.OLD, *self.NEW):
            for second in ("Authorization: Bearer", "; password:", "/ 비밀번호:"):
                for gap in self.GAPS:
                    with self.subTest(first=first[:12], second=second, gap=gap):
                        text = f"{FIRST}\n{first} {second}{gap}{self.BELOW}\n{LAST}"
                        cleaned, _redactions = server._clean_text(text, markdown=True)
                        self.assertNotIn(self.BELOW, cleaned)
                        self.assertNotIn(first[-8:], cleaned)
        for first in self.OLD:      # the rest of the note stays
            cleaned, redactions = server._clean_text("\n".join([FIRST, f"{first} Authorization: Bearer", self.BELOW, LAST]), markdown=True)
            self.assertEqual((cleaned, redactions), ("\n".join([FIRST, *[server.REDACTION_MARKER] * 2, LAST]), 2))

    def test_a_line_that_only_the_normalized_text_gives_away(self) -> None:
        """Such a line goes whole as well: a full-width colon, or a sign that is not seen, in a longer line."""
        for label in ("비밀번호\uff1a ", "password\uff1a ", "pass\u200bword: ", "비밀번호:\u200b "):
            for before in ("", "공용 서버 접속 정보, 지난주에 바꾼 값이며 ", f"token: {TOKEN} 그리고 지난주에 바꾼 "):
                for gap in self.GAPS:
                    with self.subTest(label=label, before=before[:6], gap=gap):
                        text = f"{FIRST}\n{before}{label}{TOKEN} Authorization: Bearer{gap}{self.BELOW}\n{LAST}"
                        cleaned, _redactions = server._clean_text(text, markdown=True)
                        self.assertNotIn(self.BELOW, cleaned)
                        self.assertNotIn(TOKEN, cleaned)
                        lines = text.split("\n")
                        self.assertNotIn(self.BELOW, server._masked_line(lines, lines.index(gap.split("\n")[-1] + self.BELOW) + 1))
            for below in ("the next line", "login: bob", "## 점검", "- 물탱크 청소는 봄에 한다."):
                text = f"{FIRST}\n공용 서버 접속 정보, 지난주에 바꾼 값이며 {label}{TOKEN}\n{below}\n{LAST}"
                self.assertEqual(server._clean_text(text, markdown=True), ("\n".join([FIRST, server.REDACTION_MARKER, below, LAST]), 1))
                self.assertEqual(server._masked_line(text.split("\n"), 3), below)

    def test_a_hidden_value_can_end_with_the_next_label(self) -> None:
        text = "\n".join([FIRST, f"API key: {TOKEN} Authorization: Bearer", f"{self.BELOW} Authorization: Bearer", self.BELOW[::-1], LAST])
        cleaned, _redactions = server._clean_text(text, markdown=True)
        for value in (TOKEN, self.BELOW, self.BELOW[::-1]):
            self.assertNotIn(value, cleaned)

    def test_the_lines_below_a_hidden_line_stay(self) -> None:
        below = ["the next line", "", "user: admin", "login: bob", "password 안내", LAST]
        for first in (*self.OLD, *self.NEW):
            with self.subTest(first=first[:12]):
                cleaned, redactions = server._clean_text("\n".join([FIRST, first, *below]), markdown=True)
                self.assertEqual((cleaned, redactions), ("\n".join([FIRST, server.REDACTION_MARKER, *below]), 1))

    def test_the_narrow_answer_leaves_the_new_forms_out(self) -> None:
        for line in (*KEYS.values(), *LABELLED):
            with self.subTest(line=line[-40:]):
                self.assertEqual(scan.values_below_labels([line, "", "x"], known_only=True), {})
        for *lines, value in BELOW:
            self.assertEqual(scan.values_below_labels([line.format(value) for line in lines], known_only=True), {})
        for lines in (*([line] for line in self.OLD), ["비밀번호:", TOKEN], ["| password |", "|---|", f"| {TOKEN} |"]):
            found = scan.values_below_labels(lines)
            self.assertTrue(found)
            self.assertEqual(scan.values_below_labels(lines, known_only=True), found)

    def test_the_commit_check_says_that_a_second_secret_is_left(self) -> None:
        """Line 0 stands for a secret that only the whole note shows; v0.94.0 gave it, too."""
        config = health.validate_config(CommitCheckTests.CONFIG)
        head = '---\ntitle: "t"\n---\n'
        for first in (*self.NEW, *self.OLD):
            for second, lines in ((" Authorization: Bearer\n", [0, 4]), (" Authorization: Bearer" + "\n" * 7, [0, 4]),
                                  (" password\n\n:\n\n", [0, 4]), ("\n", [4]), ("\n" * 5, [4])):
                with self.subTest(first=first[:12], second=second):
                    note = f"{head}{first}{second}{self.BELOW}\n"
                    found = health.staged_extension_warnings({"a.md": note}, config, [health.StagedChange("M", "a.md")], incomplete=False)
                    self.assertEqual(sorted(x["line"] for x in found if x["code"] == "egress-secret"), lines)


class CommitCheckTests(unittest.TestCase):
    """A commit that holds such a value is warned about and goes through."""

    CONFIG = {"vault_name": "t", "required_keys": ["title"], "enums": {}, "index_note": "", "log_note": "", "hot_note": "",
              "handoff_note": "", "ssot_note": "", "rules_dir": "", "health_report": "00-meta/health-report.md"}

    def test_the_line_is_named_and_only_the_shared_filter_blocks(self) -> None:
        config = health.validate_config(self.CONFIG)
        head = '---\ntitle: "t"\n---\n'
        notes = {"key.md": f"{head}글\n{KEYS['npm']}\n", "token.md": f"{head}\n\ntoken: {TOKEN}\n",
                 "aws.md": f"{head}AWS_SECRET_ACCESS_KEY={AWS[0]}\n", "pwd.md": f"{head}pwd:\nhunter2x\n",
                 "shared.md": f"{head}password: hunter2secret\n{KEYS['glpat']}\n", "plain.md": f"{head}token: 4096\n"}
        changes = [health.StagedChange("M", path) for path in notes]
        for raised in ([], ["egress-secret"]):
            with self.subTest(raised=raised), mock.patch.object(
                    health, "_validated_warning_policy", return_value={"promoted_codes": raised}):
                found = [x for x in health.staged_extension_warnings(notes, config, changes, incomplete=False)
                         if x["code"] == "egress-secret"]
                self.assertEqual(sorted((x["path"], x["line"]) for x in found), [
                    ("aws.md", 4), ("key.md", 5), ("pwd.md", 5), ("shared.md", 4), ("shared.md", 5), ("token.md", 6)])
                self.assertEqual({x["path"] for x in found if x["severity"] == "fatal"}, {"shared.md"} if raised else set())
                for x in found:
                    self.assertNotIn(KEYS["npm"][4:12], str(x))


if __name__ == "__main__":
    unittest.main()
