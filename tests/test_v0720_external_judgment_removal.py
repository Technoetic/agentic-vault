"""v0.72.0 regression: every embedded external judgment API is gone (Jev and
BizRouter), and the secret filter lives in secret_filter.py for local use only."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "agentic-vault" / "scripts"
sys.path.insert(0, str(SCRIPTS))

REMOVED_MODULES = ("jev_client", "jev_ask", "bizrouter_client", "bizrouter_ask",
                   "vault_judge", "vault_connectors")


class V0720ExternalJudgmentRemovalTests(unittest.TestCase):
    def test_jev_and_bizrouter_modules_commands_and_docs_are_deleted(self) -> None:
        for rel in (
            "skills/agentic-vault/scripts/jev_client.py",
            "skills/agentic-vault/scripts/jev_ask.py",
            "skills/agentic-vault/scripts/bizrouter_client.py",
            "skills/agentic-vault/scripts/bizrouter_ask.py",
            "skills/agentic-vault/scripts/vault_judge.py",
            "skills/agentic-vault/scripts/vault_connectors.py",
            "scripts/rerank_candidates.py",
            "commands/jev-ask.md",
            "commands/vault-judge.md",
            "commands/bizrouter-ask.md",
            "docs/jev-judgments.md",
            "docs/jev-first-contract.md",
            "docs/bizrouter-judgments.md",
            "tests/test_jev_ask.py",
            "tests/test_jev_client.py",
            "tests/test_bizrouter_decisions.py",
            "tests/test_vault_judge.py",
            "tests/test_rerank_candidates.py",
            "tests/test_vault_connectors.py",
        ):
            self.assertFalse((ROOT / rel).exists(), rel)
        for skill in ("jev-ask", "bizrouter-ask", "vault-judge"):
            self.assertFalse((ROOT / "skills" / skill).exists(), skill)
            self.assertFalse((ROOT / "antigravity" / "skills" / skill).exists(), skill)

    def test_secret_filter_exists_and_is_the_only_pattern_owner(self) -> None:
        import secret_filter

        self.assertTrue((SCRIPTS / "secret_filter.py").is_file())
        self.assertIs(secret_filter.contains_sensitive("AKIAIOSFODNN7EXAMPLE"), True)
        self.assertIs(secret_filter.contains_sensitive("hello world"), False)

    def test_no_engine_script_imports_a_removed_judgment_module_or_key(self) -> None:
        import re

        pattern = re.compile(
            r"^\s*(?:from\s+(?:jev_client|jev_ask|bizrouter_client|bizrouter_ask|vault_judge|vault_connectors)\s+import"
            r"|import\s+(?:jev_client|jev_ask|bizrouter_client|bizrouter_ask|vault_judge|vault_connectors)\b)"
            r"|TYPESAFE_API_KEY|BIZROUTER_API_KEY",
            re.MULTILINE,
        )
        offenders = []
        for path in sorted(SCRIPTS.glob("*.py")):
            if pattern.search(path.read_text(encoding="utf-8")):
                offenders.append(path.name)
        self.assertEqual(offenders, [])

    def test_local_evidence_preparation_replaces_the_judge_binding(self) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "revocation_egress_eval", ROOT / "scripts" / "evaluate_revocation_egress.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertTrue(callable(module.prepare_evidence))
        self.assertIn("local_evidence.prepare", module.REQUIRED_CONSUMERS)

    def test_certificate_binds_secret_filter_not_jev_client(self) -> None:
        result = subprocess.run(
            [sys.executable, str(SCRIPTS / "vault_warning_policy.py"), "--certificate"],
            capture_output=True, text=True, encoding="utf-8", timeout=120,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        certificate = json.loads(result.stdout)
        self.assertEqual(
            certificate["checker_sha256"],
            "5ef555270da2e294774acec10405a9c27ce06d743897e3b9cb3aa93e36fa600f",
        )
        self.assertEqual(certificate["false_positives"], 0)


if __name__ == "__main__":
    unittest.main()
