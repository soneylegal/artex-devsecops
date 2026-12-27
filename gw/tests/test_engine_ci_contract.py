import json
import os
import re
import sys
import unittest
from pathlib import Path

import yaml
from openapi_spec_validator import validate

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "gw"))
from gateway import control_policy

SPEC_PATH = ROOT / "docs" / "api" / "artex-control-v1.yaml"
CLI_PATH = ROOT / "scripts" / "artex_cli.py"
SMOKE_PATH = ROOT / "scripts" / "ci_cli_smoke.py"
CI_PATH = ROOT / ".github" / "workflows" / "ci.yml"
ENV_EXAMPLE = ROOT / ".env.example"
CONTROL_REQS = ROOT / "requirements-control.txt"
DEV_REQS = ROOT / "requirements-dev.txt"
DOCKERFILE = ROOT / "engine" / "control" / "Dockerfile"


class CiCliContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec_text = SPEC_PATH.read_text(encoding="utf-8")
        cls.spec = yaml.safe_load(cls.spec_text)
        cls.ci_text = CI_PATH.read_text(encoding="utf-8")

    def test_openapi_v1_is_valid_versioned_and_covers_contract(self):
        validate(self.spec)
        self.assertEqual(self.spec["openapi"], "3.1.0")
        self.assertEqual(self.spec["info"]["version"], "1.7.0")
        self.assertIn("bearerAuth", self.spec["components"]["securitySchemes"])
        paths = self.spec["paths"]
        for expected in (
            "/control/scans",
            "/control/scans/{scan_id}",
            "/control/scans/{scan_id}/report",
            "/control/scans/{scan_id}/export",
            "/control/evidence/export",
            "/control/audit/export",
            "/control/evidence/executions",
            "/control/evidence/findings",
            "/control/evidence/findings/{finding_id}",
            "/control/evidence/findings/{finding_id}/evidence",
            "/control/evidence/findings/{finding_id}/verify",
            "/control/evidence/findings/{finding_id}/status",
            "/control/evidence/findings/{finding_id}/mapping",
            "/control/evidence/baselines",
            "/control/evidence/baselines/{baseline_id}",
            "/control/notify/channels",
            "/control/notify/channels/{channel_id}/{action}",
            "/control/notify/integrations",
            "/control/notify/integrations/{integration_id}/{action}",
            "/control/notify/outbox",
            "/control/notify/outbox/{outbox_id}/retry",
            "/control/notify/dispatch",
            "/control/notify/sweep",
            "/control/notify/sync",
            "/control/notify/links",
            "/control/notify/links/{link_id}",
            "/control/notify/links/{link_id}/refresh",
            "/control/metrics",
            "/control/observability/alerts",
            "/control/usage/summary",
            "/control/usage/daily",
            "/control/gateway/usage",
            "/control/evidence/bundle",
            "/control/evidence/gc",
            "/control/policy/evaluate",
            "/control/health",
            "/control/me",
        ):
            self.assertIn(expected, paths)
        params = self.spec["components"]["parameters"]
        self.assertTrue(params["IdempotencyKey"]["required"])
        self.assertEqual(params["IdempotencyKey"]["in"], "header")
        self.assertEqual(params["CorrelationId"]["in"], "header")
        scan_post = paths["/control/scans"]["post"]
        param_refs = [p.get("$ref") for p in scan_post["parameters"]]
        self.assertIn("#/components/parameters/IdempotencyKey", param_refs)
        self.assertIn("#/components/parameters/CorrelationId", param_refs)
        req_schema = scan_post["requestBody"]["content"]["application/json"]["schema"]["$ref"]
        self.assertEqual(req_schema, "#/components/schemas/ScanRequest")
        self.assertEqual(self.spec["components"]["schemas"]["ScanReport"]["properties"]["schema_version"]["const"], "artex.scan-report/v1")
        self.assertIn("policy_error", json.dumps(self.spec["components"]["schemas"]["Error"]))
        self.assertEqual(self.spec["components"]["schemas"]["Scan"]["properties"]["exit_code"]["enum"], [0, 1, 3, 4, 5])

    def test_openapi_paths_match_control_policy_and_contract_version(self):
        examples = {
            "/control/scans": "/control/scans",
            "/control/scans/{scan_id}": "/control/scans/scn-0123456789abcdef",
            "/control/scans/{scan_id}/report": "/control/scans/scn-0123456789abcdef/report",
            "/control/scans/{scan_id}/export": "/control/scans/scn-0123456789abcdef/export",
            "/control/evidence/export": "/control/evidence/export",
            "/control/audit/export": "/control/audit/export",
            "/control/evidence/executions": "/control/evidence/executions",
            "/control/evidence/findings": "/control/evidence/findings",
            "/control/evidence/findings/{finding_id}": "/control/evidence/findings/1",
            "/control/evidence/findings/{finding_id}/evidence": "/control/evidence/findings/1/evidence",
            "/control/evidence/findings/{finding_id}/verify": "/control/evidence/findings/1/verify",
            "/control/evidence/findings/{finding_id}/status": "/control/evidence/findings/1/status",
            "/control/evidence/findings/{finding_id}/mapping": "/control/evidence/findings/1/mapping",
            "/control/evidence/baselines": "/control/evidence/baselines",
            "/control/evidence/baselines/{baseline_id}": "/control/evidence/baselines/1",
            "/control/notify/channels": "/control/notify/channels",
            "/control/notify/channels/{channel_id}/{action}": "/control/notify/channels/nch-1/disable",
            "/control/notify/integrations": "/control/notify/integrations",
            "/control/notify/integrations/{integration_id}/{action}": "/control/notify/integrations/nit-1/disable",
            "/control/notify/outbox": "/control/notify/outbox",
            "/control/notify/outbox/{outbox_id}/retry": "/control/notify/outbox/1/retry",
            "/control/notify/dispatch": "/control/notify/dispatch",
            "/control/notify/sweep": "/control/notify/sweep",
            "/control/notify/sync": "/control/notify/sync",
            "/control/notify/links": "/control/notify/links",
            "/control/notify/links/{link_id}": "/control/notify/links/1",
            "/control/notify/links/{link_id}/refresh": "/control/notify/links/1/refresh",
            "/control/metrics": "/control/metrics",
            "/control/observability/alerts": "/control/observability/alerts",
            "/control/usage/summary": "/control/usage/summary",
            "/control/usage/daily": "/control/usage/daily",
            "/control/gateway/usage": "/control/gateway/usage",
            "/control/evidence/bundle": "/control/evidence/bundle",
            "/control/evidence/gc": "/control/evidence/gc",
            "/control/policy/evaluate": "/control/policy/evaluate",
            "/control/health": "/control/health",
            "/control/me": "/control/me",
        }
        for path, item in self.spec["paths"].items():
            concrete = examples[path]
            for method in item:
                if method.lower() not in ("get", "post", "put", "patch", "delete", "head"):
                    continue
                self.assertIsNotNone(
                    control_policy.classify_control_request(method.upper(), concrete),
                    f"{method} {path} not classified",
                )
        self.assertEqual(control_policy.classify_control_request("POST", "/control/scans"), "tasks:write")
        self.assertEqual(control_policy.classify_control_request("GET", "/control/scans/scn-0123456789abcdef"), "tasks:read")
        self.assertEqual(control_policy.classify_control_request("GET", "/control/scans/scn-0123456789abcdef/report"), "tasks:read")
        self.assertEqual(control_policy.classify_control_request("POST", "/control/notify/channels"), "control:admin")
        self.assertEqual(control_policy.classify_control_request("GET", "/control/notify/links"), "tasks:read")
        self.assertEqual(control_policy.classify_control_request("POST", "/control/notify/links/1/refresh"), "control:admin")
        self.assertEqual(control_policy.classify_control_request("GET", "/control/metrics"), "audit:read")
        self.assertEqual(control_policy.classify_control_request("GET", "/control/observability/alerts"), "audit:read")
        self.assertEqual(control_policy.classify_control_request("GET", "/control/usage/summary"), "tasks:read")
        self.assertEqual(control_policy.classify_control_request("POST", "/control/gateway/usage"), "tasks:write")
        self.assertEqual(control_policy.classify_control_request("POST", "/control/evidence/findings/1/mapping"), "tasks:write")
        self.assertEqual(control_policy.classify_control_request("GET", "/control/gateway/usage"), None)
        control_text = (ROOT / "gw" / "gateway" / "control_plane.py").read_text(encoding="utf-8")
        self.assertIn("X-Artex-Contract-Version", control_text)
        self.assertIn("Idempotent-Replay", control_text)
        self.assertIn("X-Correlation-Id", control_text)

    def test_cli_modules_requirements_and_smoke_contract(self):
        for path in (CLI_PATH, SMOKE_PATH, ROOT / "gw" / "gateway" / "scan_service.py"):
            self.assertTrue(path.is_file(), path)
        for path in (CLI_PATH, SMOKE_PATH):
            self.assertTrue(os.access(path, os.X_OK), path)
        cli = CLI_PATH.read_text(encoding="utf-8")
        for command in ('"scan"', '"retest"', '"report"', '"verify"', '"baseline"', '"finding-status"', '"usage"', "Idempotency-Key", "X-Correlation-Id", "--policy", "--target", "--mode", "--output", "--fail-on"):
            self.assertIn(command, cli)
        for code_name in ("EXIT_OK", "EXIT_OPERATIONAL", "EXIT_USAGE", "EXIT_FINDINGS", "EXIT_POLICY", "EXIT_APPROVAL"):
            self.assertIn(code_name, cli)
        smoke = SMOKE_PATH.read_text(encoding="utf-8")
        for marker in (
            "PASS ci-cli",
            "scope_denied=4",
            "invalid_policy=4",
            "bad_token=1",
            "bundle_verify=pass",
            "tamper=fail",
            "harborline",
            "TARGET_IMAGE",
            "artex_cli.py",
            "notify=ok",
            "outbox=ok",
            "issues=ok",
            "notify_mock_server.py",
            "gateway=ok",
            "ARTEX_GATEWAY_PROFILES",
            "source=ok",
            "--diff-patch-file",
            "--openapi-file",
            "--sbom-file",
            "source-context.json",
            "SOURCE_CODE_SENTINEL_22",
            "taxonomy=ok",
            "risk_mapping",
            "CVSS:4.0/",
            "risk_expired",
            "skills=ok",
            "skill_eval.py",
        ):
            self.assertIn(marker, smoke)
        self.assertNotIn(":latest", smoke)
        engine_smoke = (ROOT / "scripts" / "engine_integration_smoke.py").read_text(encoding="utf-8")
        for marker in ("playwright-cli", "BROWSER_OK=1", "browser=playwright"):
            self.assertIn(marker, engine_smoke)
        control_reqs = CONTROL_REQS.read_text(encoding="utf-8")
        for marker in ("PyYAML==", "jsonschema==", "cryptography==", "psycopg", "bcrypt"):
            self.assertIn(marker, control_reqs)
        self.assertIn("openapi-spec-validator==", DEV_REQS.read_text(encoding="utf-8"))
        dockerfile = DOCKERFILE.read_text(encoding="utf-8")
        self.assertIn("COPY schemas/ /app/schemas/", dockerfile)
        worker_dockerfile = (ROOT / "engine" / "worker" / "Dockerfile").read_text(encoding="utf-8")
        for marker in ("ARG INCLUDE_BROWSER=1", "NODE_VERSION=22.23.3", "NODE_SHA256=", "@playwright/cli@", "install-browser chromium", "playwright-cli-wrapper.sh", "artex-exec-wrap-proxy.py"):
            self.assertIn(marker, worker_dockerfile)
        self.assertIn("browser-worker-smoke:", self.ci_text)
        self.assertIn("ARTEX_BROWSER_SMOKE", self.ci_text)
        wrapper = (ROOT / "engine" / "worker" / "playwright-cli-wrapper.sh").read_text(encoding="utf-8")
        for marker in ("XDG_CACHE_HOME", "PLAYWRIGHT_BROWSERS_PATH", "PLAYWRIGHT_MCP_BROWSER", "PLAYWRIGHT_MCP_PROXY_SERVER", "HTTPS_PROXY"):
            self.assertIn(marker, wrapper)
        env_example = ENV_EXAMPLE.read_text(encoding="utf-8")
        self.assertIn("ARTEX_CONTROL_POLICY_TRUSTED_KEYS", env_example)
        self.assertIn("ARTEX_CONTROL_POLICY_TRUSTED_KEYS_FILE", env_example)
        self.assertNotIn("BEGIN PRIVATE KEY", env_example)
        compose = (ROOT / "docker-compose.engine.yml").read_text(encoding="utf-8")
        self.assertIn("ARTEX_CONTROL_POLICY_TRUSTED_KEYS", compose)
        self.assertIn("ARTEX_CONTROL_POLICY_TRUSTED_KEYS_FILE", compose)
        self.assertIn("ARTEX_CONTROL_NOTIFY_KEY_FILE", env_example)
        self.assertIn("ARTEX_CONTROL_NOTIFY_KEY_FILE", compose)
        self.assertIn("ARTEX_CONTROL_NOTIFY_WORKER_ENABLED", compose)
        self.assertNotIn("ARTEX_CONTROL_NOTIFY_KEY=", env_example)

    def test_ci_runs_scan_smoke_and_docs_updated(self):
        job = self.ci_text.split("runner-sandbox-integration:", 1)[1]
        for marker in (
            "scripts/evidence_smoke.py",
            "scripts/backup_restore_smoke.py",
            "scripts/ci_cli_smoke.py",
            "timeout-minutes: 40",
        ):
            self.assertIn(marker, job)
        adr = (ROOT / "docs" / "adr" / "0011-ci-cli-api-contract.md").read_text(encoding="utf-8")
        design = (ROOT / "docs" / "design" / "ci-cli-api.md").read_text(encoding="utf-8")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        roadmap = (ROOT / "docs" / "ROADMAP.md").read_text(encoding="utf-8")
        engine = (ROOT / "docs" / "engine.md").read_text(encoding="utf-8")
        ci = (ROOT / "docs" / "ci.md").read_text(encoding="utf-8")
        threat = (ROOT / "docs" / "security" / "threat-model.md").read_text(encoding="utf-8")
        rbac = (ROOT / "docs" / "design" / "rbac-service-tokens.md").read_text(encoding="utf-8")
        evidence = (ROOT / "docs" / "design" / "evidence-bundle.md").read_text(encoding="utf-8")
        self.assertIn("ADR-0011", adr)
        self.assertIn("Idempotency-Key", adr)
        self.assertIn("artex.scan-report/v1", design)
        self.assertIn("verify", design)
        self.assertIn("exit code", design.lower())
        self.assertIn("Exit codes", design)
        self.assertIn("0011-ci-cli-api-contract.md", readme)
        self.assertIn("ci-cli-api.md", readme)
        self.assertIn("artex-control-v1.yaml", readme)
        self.assertIn("[#14] CLI e contrato de API para execução não interativa (entregue)", roadmap)
        self.assertIn("#14", engine)
        self.assertIn("ci_cli_smoke.py", ci)
        self.assertIn("artex_cli.py", ci)
        self.assertIn("#14", threat)
        self.assertIn("artex_cli.py", rbac)
        self.assertIn("artex_cli.py", evidence)
        for path in (ROOT / "docs" / "api" / "artex-control-v1.yaml", ROOT / "examples" / "ci" / "README.md", ROOT / "examples" / "ci" / "scan-report.example.json"):
            self.assertTrue(path.is_file(), path)
        example = json.loads((ROOT / "examples" / "ci" / "scan-report.example.json").read_text(encoding="utf-8"))
        self.assertEqual(example["schema_version"], "artex.scan-report/v1")
        self.assertNotIn("Authorization", json.dumps(example))
        self.assertNotIn("token", json.dumps(example).lower())


if __name__ == "__main__":
    unittest.main()
