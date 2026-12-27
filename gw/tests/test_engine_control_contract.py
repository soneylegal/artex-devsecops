import json
import os
import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
COMPOSE_PATH = ROOT / "docker-compose.engine.yml"
CI_PATH = ROOT / ".github" / "workflows" / "ci.yml"
CLI_PATH = ROOT / "scripts" / "control_plane_cli.py"
SMOKE_PATH = ROOT / "scripts" / "control_plane_smoke.py"
DOCKERFILE_PATH = ROOT / "engine" / "control" / "Dockerfile"
REQUIREMENTS_PATH = ROOT / "requirements-control.txt"
ROUTES_PATH = ROOT / "engine" / "control" / "routes_v0.7.2.json"


class ControlPlaneContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compose = yaml.safe_load(COMPOSE_PATH.read_text(encoding="utf-8"))
        cls.services = cls.compose["services"]
        cls.control = cls.services["control"]
        cls.panel = cls.services["artex"]
        cls.ci_text = CI_PATH.read_text(encoding="utf-8")

    def _volumes(self, service):
        return [str(item) for item in self.services[service].get("volumes", [])]

    def test_control_service_is_isolated_and_published_on_loopback(self):
        self.assertEqual(self.control["build"]["dockerfile"], "engine/control/Dockerfile")
        self.assertEqual(self.control["image"], "artex-engine-control:0.7.2-policy1")
        self.assertEqual(self.control["user"], "0:0")
        self.assertTrue(self.control["read_only"])
        self.assertEqual(self.control["cap_drop"], ["ALL"])
        self.assertEqual(self.control["security_opt"], ["no-new-privileges:true"])
        self.assertIn("/tmp", self.control["tmpfs"])
        self.assertEqual(self.control["ports"], ["127.0.0.1:${ARTEX_ENGINE_PORT:-8787}:8787"])
        self.assertEqual(self.control["networks"], ["default", "runner-net", "egress-net"])
        volumes = self._volumes("control")
        self.assertIn("./engine-data/keys:/app/keys:ro", volumes)
        self.assertIn("./engine-data/control:/app/control", volumes)
        self.assertIn("./engine-data/data/egress-audit:/app/egress-audit", volumes)
        self.assertNotIn("/var/run/docker.sock", " ".join(volumes))
        depends = self.control["depends_on"]
        self.assertEqual(depends["postgres"]["condition"], "service_healthy")
        self.assertEqual(depends["engine-init"]["condition"], "service_completed_successfully")
        self.assertEqual(depends["artex"]["condition"], "service_healthy")
        env = self.control["environment"]
        self.assertEqual(env["ARTEX_CONTROL_UPSTREAM"], "http://artex:8787")
        self.assertEqual(env["ARTEX_PANEL_JWT_KEY"], "/app/keys/jwt.key")
        self.assertEqual(env["ARTEX_CONTROL_LEDGER_PATH"], "/app/control/audit/control.jsonl")
        self.assertEqual(env["ARTEX_CONTROL_ANCHOR_PATH"], "/app/control/audit/control.head")
        self.assertEqual(env["ARTEX_CONTROL_RUNNER_LISTEN"], "0.0.0.0:8790")
        self.assertEqual(env["ARTEX_CONTROL_RUNNER_UPSTREAM"], "http://artex-runner:8789")
        self.assertIn("${ARTEX_ENGINE_RUNNER_TOKEN:?", env["ARTEX_CONTROL_RUNNER_TOKEN"])
        self.assertEqual(env["ARTEX_CONTROL_EGRESS_AUDIT_DIR"], "/app/egress-audit")
        self.assertIn("${POSTGRES_PASSWORD:?", env["ARTEX_PG_PASSWORD"])
        self.assertNotIn("ARTEX_SECRET_KEY", env)

    def test_panel_has_no_admin_port_on_host_and_control_is_the_entrypoint(self):
        panel_ports = [str(item) for item in self.panel.get("ports", [])]
        self.assertFalse(any(":8787" in port for port in panel_ports), panel_ports)
        self.assertEqual(panel_ports, ["127.0.0.1:${ARTEX_ENGINE_CAPTURE_PORT:-8788}:8788"])
        self.assertIn("healthcheck", self.panel)
        self.assertIn("/api/auth/status", " ".join(self.panel["healthcheck"]["test"]))
        self.assertEqual(self.panel["environment"]["ARTEX_RUNNER_URL"], "http://control:8790")
        init_command = "\n".join(self.services["engine-init"]["command"])
        self.assertIn("/control", init_command)
        self.assertIn("chmod 0700 /keys /control", init_command)
        self.assertIn("./engine-data/control:/control", [str(v) for v in self.services["engine-init"]["volumes"]])
        self.assertIn("artex-runner", self.services)
        self.assertIn("docker.sock:/var/run/docker.sock", " ".join(self._volumes("artex-runner")))

    def test_control_dockerfile_and_dependencies_are_pinned(self):
        dockerfile = DOCKERFILE_PATH.read_text(encoding="utf-8")
        self.assertRegex(
            dockerfile,
            r"FROM python:3\.12-slim-bookworm@sha256:[0-9a-f]{64}",
        )
        self.assertNotIn(":latest", dockerfile)
        self.assertIn("requirements-control.txt", dockerfile)
        self.assertIn("COPY gw/gateway/ /app/gw/gateway/", dockerfile)
        self.assertIn("COPY engine/control/routes_v0.7.2.json", dockerfile)
        self.assertIn("gateway.control_plane", dockerfile)
        requirements = REQUIREMENTS_PATH.read_text(encoding="utf-8")
        self.assertRegex(requirements, r"(?m)^psycopg\[binary\]==3\.2\.10$")
        self.assertRegex(requirements, r"(?m)^bcrypt==4\.3\.0$")
        self.assertNotIn(">=", requirements)
        dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8")
        for ignored in (".env", "secrets", "engine-data"):
            self.assertIn(ignored, dockerignore.splitlines())

    def test_route_inventory_is_pinned(self):
        data = json.loads(ROUTES_PATH.read_text(encoding="utf-8"))
        self.assertEqual(data["version"], "v0.7.2")
        self.assertEqual(data["commit"], "1418228fc374b9df6bcb2fa1dded695571bf7ceb")
        self.assertEqual(data["route_count"], 307)
        self.assertEqual(len(data["routes"]), 307)
        for route in data["routes"]:
            self.assertIn(route["method"], {"GET", "POST", "PUT", "PATCH", "DELETE"})
            self.assertTrue(route["path"].startswith("/api/"), route)

    def test_cli_smoke_and_ci_contract(self):
        for path in (CLI_PATH, SMOKE_PATH):
            self.assertTrue(path.is_file())
            self.assertTrue(os.access(path, os.X_OK))
        cli = CLI_PATH.read_text(encoding="utf-8")
        for command in (
            "login",
            "create-user",
            "assign-role",
            "create-token",
            "list-tokens",
            "rotate-token",
            "revoke-token",
            "audit-verify",
            "audit-query",
            "audit-export",
            "list-approvals",
            "approve",
            "deny",
            "kill-switch",
            "evaluate",
        ):
            self.assertIn(f'"{command}"', cli)
        smoke = SMOKE_PATH.read_text(encoding="utf-8")
        self.assertIn("PASS control plane", smoke)
        self.assertIn("ghcr.io/baarai/artex:v0.7.2@", smoke)
        self.assertIn("0ce5e399e215a98cc071cca93f26eeb44fbcf2636aad65e6566e7b35770e3dae", smoke)
        self.assertIn("postgres:16-alpine@", smoke)
        self.assertIn("f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d", smoke)
        self.assertNotIn(":latest", smoke)
        job = self.ci_text.split("runner-sandbox-integration:", 1)[1]
        self.assertIn("scripts/control_plane_smoke.py", job)
        self.assertIn("scripts/engine_auth_security_smoke.py", job)
        self.assertIn("scripts/approvals_smoke.py", job)
        self.assertIn("timeout-minutes: 40", job)

    def test_docs_and_adr_are_present_and_linked(self):
        adr = (ROOT / "docs" / "adr" / "0006-control-plane-rbac-tokens.md").read_text(encoding="utf-8")
        design = (ROOT / "docs" / "design" / "rbac-service-tokens.md").read_text(encoding="utf-8")
        engine = (ROOT / "docs" / "engine.md").read_text(encoding="utf-8")
        ci = (ROOT / "docs" / "ci.md").read_text(encoding="utf-8")
        threat = (ROOT / "docs" / "security" / "threat-model.md").read_text(encoding="utf-8")
        ledger = (ROOT / "docs" / "design" / "audit-ledger.md").read_text(encoding="utf-8")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("ADR-0006", adr)
        self.assertIn("Opção A", adr)
        self.assertIn("operator", design)
        self.assertIn("approver", design)
        self.assertIn("auditor", design)
        self.assertIn("control_plane_decision", ledger)
        self.assertIn("token_event", ledger)
        self.assertIn("control_plane_cli.py", engine)
        self.assertIn("control_plane_smoke.py", ci)
        self.assertIn("#9", threat)
        self.assertIn("0006-control-plane-rbac-tokens.md", readme)
        self.assertIn("rbac-service-tokens.md", readme)


if __name__ == "__main__":
    unittest.main()
