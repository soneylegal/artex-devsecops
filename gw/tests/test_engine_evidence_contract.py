import os
import unittest
from pathlib import Path

import yaml

from gateway import evidence_bundle

ROOT = Path(__file__).resolve().parents[2]
COMPOSE_PATH = ROOT / "docker-compose.engine.yml"
CI_PATH = ROOT / ".github" / "workflows" / "ci.yml"
CLI_PATH = ROOT / "scripts" / "control_plane_cli.py"
VERIFY_PATH = ROOT / "scripts" / "evidence_verify.py"
SMOKE_PATH = ROOT / "scripts" / "evidence_smoke.py"
ENV_EXAMPLE = ROOT / ".env.example"


class EvidenceContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compose = yaml.safe_load(COMPOSE_PATH.read_text(encoding="utf-8"))
        cls.services = cls.compose["services"]
        cls.control = cls.services["control"]
        cls.ci_text = CI_PATH.read_text(encoding="utf-8")

    def test_compose_evidence_contract_and_pinned_images(self):
        env = self.control["environment"]
        self.assertEqual(env["ARTEX_CONTROL_EVIDENCE_DIR"], "/app/control/evidence")
        self.assertIn("ARTEX_EVIDENCE_RETENTION_DAYS", env)
        self.assertIn("${ARTEX_EVIDENCE_RETENTION_DAYS:-90}", env["ARTEX_EVIDENCE_RETENTION_DAYS"])
        self.assertEqual(self.control["cap_drop"], ["ALL"])
        self.assertEqual(self.control["cap_add"], ["DAC_OVERRIDE"])
        self.assertNotIn("/var/run/docker.sock", " ".join(str(v) for v in self.control["volumes"]))
        env_example = ENV_EXAMPLE.read_text(encoding="utf-8")
        self.assertIn("ARTEX_EVIDENCE_RETENTION_DAYS=90", env_example)
        self.assertEqual(evidence_bundle.PINNED_IMAGES["panel"], self.services["artex"]["image"])
        self.assertEqual(evidence_bundle.PINNED_IMAGES["runner"], self.services["artex-runner"]["image"])
        self.assertEqual(evidence_bundle.PINNED_IMAGES["postgres"], self.services["postgres"]["image"])
        self.assertIn("v0.7.2", evidence_bundle.ENGINE_INFO["version"])
        self.assertEqual(
            evidence_bundle.ENGINE_INFO["commit"],
            "1418228fc374b9df6bcb2fa1dded695571bf7ceb",
        )

    def test_modules_cli_offline_verifier_smoke_and_ci_contract(self):
        for name in ("evidence_bundle.py", "evidence_store.py"):
            self.assertTrue((ROOT / "gw" / "gateway" / name).is_file(), name)
        self.assertTrue((ROOT / "gw" / "tests" / "test_evidence_bundle.py").is_file())
        for path in (VERIFY_PATH, SMOKE_PATH):
            self.assertTrue(path.is_file())
            self.assertTrue(os.access(path, os.X_OK))
        cli = CLI_PATH.read_text(encoding="utf-8")
        for command in (
            "evidence-register-execution",
            "evidence-create-finding",
            "evidence-add",
            "evidence-verify",
            "evidence-list",
            "evidence-show",
            "evidence-bundle",
            "evidence-gc",
        ):
            self.assertIn(f'"{command}"', cli)
        verifier = VERIFY_PATH.read_text(encoding="utf-8")
        self.assertIn("verificador", verifier.lower())
        self.assertIn("--sha256", verifier)
        smoke = SMOKE_PATH.read_text(encoding="utf-8")
        for marker in (
            "PASS evidence",
            "offline_verifier=pass",
            "tamper=fail",
            "missing=fail",
            "gc=ok",
            "ghcr.io/baarai/artex:v0.7.2@",
            "postgres:16-alpine@",
        ):
            self.assertIn(marker, smoke)
        self.assertNotIn(":latest", smoke)
        job = self.ci_text.split("runner-sandbox-integration:", 1)[1]
        self.assertIn("scripts/evidence_smoke.py", job)
        self.assertIn("scripts/budget_smoke.py", job)
        self.assertIn("scripts/approvals_smoke.py", job)
        self.assertIn("timeout-minutes: 40", job)

    def test_docs_cover_evidence_bundle(self):
        adr = (ROOT / "docs" / "adr" / "0009-evidence-bundle.md").read_text(encoding="utf-8")
        design = (ROOT / "docs" / "design" / "evidence-bundle.md").read_text(encoding="utf-8")
        engine = (ROOT / "docs" / "engine.md").read_text(encoding="utf-8")
        ci = (ROOT / "docs" / "ci.md").read_text(encoding="utf-8")
        threat = (ROOT / "docs" / "security" / "threat-model.md").read_text(encoding="utf-8")
        ledger = (ROOT / "docs" / "design" / "audit-ledger.md").read_text(encoding="utf-8")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("ADR-0009", adr)
        self.assertIn("artex.evidence-bundle/v1", adr)
        self.assertIn("artex.evidence-ledger/v1", design)
        self.assertIn("evidence-bundle", design)
        self.assertIn("evidence_verify.py", ci)
        self.assertIn("evidence_smoke.py", ci)
        self.assertIn("#12", engine)
        self.assertIn("#12", threat)
        self.assertIn("evidence-bundle", ledger)
        self.assertIn("0009-evidence-bundle.md", readme)
        self.assertIn("evidence-bundle.md", readme)


if __name__ == "__main__":
    unittest.main()
