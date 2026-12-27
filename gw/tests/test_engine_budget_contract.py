import os
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
COMPOSE_PATH = ROOT / "docker-compose.engine.yml"
CI_PATH = ROOT / ".github" / "workflows" / "ci.yml"
CLI_PATH = ROOT / "scripts" / "control_plane_cli.py"
SMOKE_PATH = ROOT / "scripts" / "budget_smoke.py"
ENV_EXAMPLE = ROOT / ".env.example"


class BudgetContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compose = yaml.safe_load(COMPOSE_PATH.read_text(encoding="utf-8"))
        cls.services = cls.compose["services"]
        cls.control = cls.services["control"]
        cls.ci_text = CI_PATH.read_text(encoding="utf-8")

    def test_compose_budget_gateway_contract(self):
        env = self.control["environment"]
        self.assertEqual(env["ARTEX_CONTROL_BUDGET_LISTEN"], "0.0.0.0:8792")
        self.assertEqual(env["ARTEX_CONTROL_BUDGET_URL"], "http://control:8792")
        self.assertIn("ARTEX_BUDGET_PRICE_INPUT_PER_M", env)
        self.assertIn("ARTEX_BUDGET_PRICE_OUTPUT_PER_M", env)
        self.assertIn("egress-net", self.control["networks"])
        self.assertEqual(self.control["cap_drop"], ["ALL"])
        self.assertEqual(self.control["cap_add"], ["DAC_OVERRIDE"])
        self.assertNotIn("/var/run/docker.sock", " ".join(str(v) for v in self.control["volumes"]))
        env_example = ENV_EXAMPLE.read_text(encoding="utf-8")
        self.assertIn("ARTEX_BUDGET_PRICE_INPUT_PER_M=", env_example)
        self.assertIn("ARTEX_BUDGET_PRICE_OUTPUT_PER_M=", env_example)

    def test_modules_tests_cli_smoke_and_ci_contract(self):
        for name in ("budget_policy.py", "budget_store.py", "budget_gateway.py"):
            self.assertTrue((ROOT / "gw" / "gateway" / name).is_file(), name)
        self.assertTrue((ROOT / "gw" / "tests" / "test_budget_policy.py").is_file())
        self.assertTrue(SMOKE_PATH.is_file())
        self.assertTrue(os.access(SMOKE_PATH, os.X_OK))
        cli = CLI_PATH.read_text(encoding="utf-8")
        for command in ("budget-status", "set-budget", "reset-budget", "assign-project"):
            self.assertIn(f'"{command}"', cli)
        smoke = SMOKE_PATH.read_text(encoding="utf-8")
        for marker in (
            "PASS budgets",
            "alerts=50/80/100",
            "llm_usage_sync=ok",
            "concurrency_limit=ok",
            "retry_idempotent=yes",
            "restart_persist=ok",
            "runner_hard_stop=429",
            "ghcr.io/baarai/artex:v0.7.2@",
            "ghcr.io/baarai/artex-runner:v0.7.2@",
            "postgres:16-alpine@",
        ):
            self.assertIn(marker, smoke)
        self.assertNotIn(":latest", smoke)
        job = self.ci_text.split("runner-sandbox-integration:", 1)[1]
        self.assertIn("scripts/budget_smoke.py", job)
        self.assertIn("scripts/approvals_smoke.py", job)
        self.assertIn("scripts/control_plane_smoke.py", job)
        self.assertIn("timeout-minutes: 40", job)

    def test_docs_cover_budgets(self):
        adr = (ROOT / "docs" / "adr" / "0008-budgets-limits.md").read_text(encoding="utf-8")
        design = (ROOT / "docs" / "design" / "budgets-limits.md").read_text(encoding="utf-8")
        engine = (ROOT / "docs" / "engine.md").read_text(encoding="utf-8")
        ci = (ROOT / "docs" / "ci.md").read_text(encoding="utf-8")
        threat = (ROOT / "docs" / "security" / "threat-model.md").read_text(encoding="utf-8")
        ledger = (ROOT / "docs" / "design" / "audit-ledger.md").read_text(encoding="utf-8")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("ADR-0008", adr)
        self.assertIn("budget_event", adr)
        self.assertIn("cost_estimated", design)
        self.assertIn("budget-status", design)
        self.assertIn("budget_smoke.py", ci)
        self.assertIn("#11", engine)
        self.assertIn("budget_event", ledger)
        self.assertIn("#11", threat)
        self.assertIn("0008-budgets-limits.md", readme)
        self.assertIn("budgets-limits.md", readme)


if __name__ == "__main__":
    unittest.main()
