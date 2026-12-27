import json
import os
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
COMPOSE_PATH = ROOT / "docker-compose.engine.yml"
CI_PATH = ROOT / ".github" / "workflows" / "ci.yml"
CLI_PATH = ROOT / "scripts" / "control_plane_cli.py"
SMOKE_PATH = ROOT / "scripts" / "approvals_smoke.py"
CONTROL_DOCKERFILE = ROOT / "engine" / "control" / "Dockerfile"
EGRESS_DOCKERFILE = ROOT / "engine" / "egress" / "Dockerfile"


class ApprovalContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compose = yaml.safe_load(COMPOSE_PATH.read_text(encoding="utf-8"))
        cls.services = cls.compose["services"]
        cls.control = cls.services["control"]
        cls.panel = cls.services["artex"]
        cls.ci_text = CI_PATH.read_text(encoding="utf-8")

    def _volumes(self, service):
        return [str(item) for item in self.services[service].get("volumes", [])]

    def test_control_runner_proxy_and_egress_state_contract(self):
        env = self.control["environment"]
        self.assertEqual(self.control["cap_drop"], ["ALL"])
        self.assertEqual(self.control["cap_add"], ["DAC_OVERRIDE"])
        self.assertTrue(self.control["read_only"])
        self.assertEqual(self.control["networks"], ["default", "runner-net", "egress-net"])
        self.assertEqual(env["ARTEX_CONTROL_RUNNER_LISTEN"], "0.0.0.0:8790")
        self.assertEqual(env["ARTEX_CONTROL_RUNNER_UPSTREAM"], "http://artex-runner:8789")
        self.assertIn("${ARTEX_ENGINE_RUNNER_TOKEN:?", env["ARTEX_CONTROL_RUNNER_TOKEN"])
        self.assertEqual(env["ARTEX_CONTROL_EGRESS_AUDIT_DIR"], "/app/egress-audit")
        self.assertIn("ARTEX_CONTROL_APPROVAL_TTL", env)
        self.assertEqual(self.panel["environment"]["ARTEX_RUNNER_URL"], "http://control:8790")
        volumes = self._volumes("control")
        self.assertIn("./engine-data/data/egress-audit:/app/egress-audit", volumes)
        self.assertIn("./engine-data/keys:/app/keys:ro", volumes)
        self.assertIn("./engine-data/control:/app/control", volumes)
        self.assertNotIn("/var/run/docker.sock", " ".join(volumes))

    def test_dockerfiles_pin_and_copy_approval_modules(self):
        control = CONTROL_DOCKERFILE.read_text(encoding="utf-8")
        egress = EGRESS_DOCKERFILE.read_text(encoding="utf-8")
        self.assertRegex(control, r"FROM python:3\.12-slim-bookworm@sha256:[0-9a-f]{64}")
        self.assertIn("COPY gw/gateway/ /app/gw/gateway/", control)
        self.assertIn("EXPOSE 8787 8790", control)
        self.assertRegex(egress, r"FROM python:3\.12-slim-bookworm@sha256:[0-9a-f]{64}")
        self.assertIn("gw/gateway/approval_policy.py", egress)
        self.assertIn("gw/gateway/egress_proxy.py", egress)
        for name in ("approval_policy.py", "approval_store.py", "runner_proxy.py", "control_state.py"):
            self.assertTrue((ROOT / "gw" / "gateway" / name).is_file(), name)

    def test_cli_smoke_ci_and_test_contract(self):
        self.assertTrue(SMOKE_PATH.is_file())
        self.assertTrue(os.access(SMOKE_PATH, os.X_OK))
        cli = CLI_PATH.read_text(encoding="utf-8")
        for command in (
            "list-approvals",
            "show-approval",
            "approve",
            "deny",
            "kill-switch",
            "evaluate",
        ):
            self.assertIn(f'"{command}"', cli)
        smoke = SMOKE_PATH.read_text(encoding="utf-8")
        self.assertIn("PASS approvals", smoke)
        self.assertIn("kill_switch_task", smoke)
        self.assertIn("kill_switch_global", smoke)
        self.assertIn("approval_required", smoke)
        self.assertIn("control-state.json", smoke)
        self.assertIn("ghcr.io/baarai/artex:v0.7.2@", smoke)
        self.assertIn("ghcr.io/baarai/artex-runner:v0.7.2@", smoke)
        self.assertIn("postgres:16-alpine@", smoke)
        self.assertNotIn(":latest", smoke)
        job = self.ci_text.split("runner-sandbox-integration:", 1)[1]
        self.assertIn("scripts/approvals_smoke.py", job)
        self.assertIn("scripts/control_plane_smoke.py", job)
        self.assertIn("scripts/engine_integration_smoke.py", job)
        self.assertIn("scripts/engine_auth_security_smoke.py", job)
        self.assertIn("timeout-minutes: 40", job)
        for test_name in (
            "test_approval_policy.py",
            "test_audit_ledger.py",
            "test_egress_proxy.py",
            "test_engine_approval_contract.py",
        ):
            self.assertTrue((ROOT / "gw" / "tests" / test_name).is_file(), test_name)

    def test_docs_and_adr_covering_issue_10(self):
        adr = (ROOT / "docs" / "adr" / "0007-approvals-risk-kill-switch.md").read_text(encoding="utf-8")
        design = (ROOT / "docs" / "design" / "approvals-risk-kill-switch.md").read_text(encoding="utf-8")
        engine = (ROOT / "docs" / "engine.md").read_text(encoding="utf-8")
        ci = (ROOT / "docs" / "ci.md").read_text(encoding="utf-8")
        threat = (ROOT / "docs" / "security" / "threat-model.md").read_text(encoding="utf-8")
        ledger = (ROOT / "docs" / "design" / "audit-ledger.md").read_text(encoding="utf-8")
        rbac = (ROOT / "docs" / "design" / "rbac-service-tokens.md").read_text(encoding="utf-8")
        auth = (ROOT / "docs" / "design" / "auth-secrets.md").read_text(encoding="utf-8")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("ADR-0007", adr)
        self.assertIn("action_hash", adr)
        self.assertIn("DAC_OVERRIDE", adr)
        self.assertIn("dois aprovadores", design)
        self.assertIn("kill_switch", design)
        self.assertIn("approvals_smoke.py", ci)
        self.assertIn("control_plane_decision", engine)
        self.assertIn("approval_decision", threat)
        self.assertIn("action_hash", ledger)
        self.assertIn("/control/approvals", rbac)
        self.assertIn("control-state.json", engine)
        self.assertNotIn("publicado apenas em loopback", auth)
        self.assertIn("0007-approvals-risk-kill-switch.md", readme)
        self.assertIn("approvals-risk-kill-switch.md", readme)


if __name__ == "__main__":
    unittest.main()
