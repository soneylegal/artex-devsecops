import os
import subprocess
import sys
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
COMPOSE_PATH = ROOT / "docker-compose.engine.yml"
CI_PATH = ROOT / ".github" / "workflows" / "ci.yml"
BACKUP_PATH = ROOT / "scripts" / "backup_engine.py"
RETENTION_PATH = ROOT / "scripts" / "retention_engine.py"
SMOKE_PATH = ROOT / "scripts" / "backup_restore_smoke.py"
ENV_EXAMPLE = ROOT / ".env.example"
GITIGNORE = ROOT / ".gitignore"


class EngineBackupContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compose = yaml.safe_load(COMPOSE_PATH.read_text(encoding="utf-8"))
        cls.services = cls.compose["services"]
        cls.ci_text = CI_PATH.read_text(encoding="utf-8")

    def test_compose_pins_unchanged_and_no_backup_secrets_in_compose(self):
        self.assertEqual(
            self.services["artex"]["image"],
            "ghcr.io/baarai/artex:v0.7.2@sha256:0ce5e399e215a98cc071cca93f26eeb44fbcf2636aad65e6566e7b35770e3dae",
        )
        self.assertEqual(
            self.services["artex-runner"]["image"],
            "ghcr.io/baarai/artex-runner:v0.7.2@sha256:8817f93d55d30b6e2d87da41e1e45be9d0063896c19af8e9676e1f4afaa60cee",
        )
        self.assertEqual(
            self.services["postgres"]["image"],
            "postgres:16-alpine@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d",
        )
        self.assertEqual(self.services["control"]["cap_drop"], ["ALL"])
        self.assertEqual(self.services["control"]["cap_add"], ["DAC_OVERRIDE"])
        compose_text = COMPOSE_PATH.read_text(encoding="utf-8")
        self.assertNotIn("ARTEX_BACKUP_DATA_KEY_FILE", compose_text)
        self.assertNotIn("ARTEX_BACKUP_KEYS_KEY_FILE", compose_text)
        self.assertIn("ARTEX_EVIDENCE_RETENTION_DAYS:-90", compose_text)
        env = ENV_EXAMPLE.read_text(encoding="utf-8")
        for marker in (
            "ARTEX_EVIDENCE_RETENTION_DAYS=90",
            "ARTEX_LOG_RETENTION_DAYS=30",
            "ARTEX_TASK_RETENTION_DAYS=30",
            "ARTEX_AUDIT_RETENTION_DAYS=365",
            "ARTEX_BACKUP_DATA_KEY_FILE",
            "ARTEX_BACKUP_KEYS_KEY_FILE",
        ):
            self.assertIn(marker, env)
        self.assertIn("/backups/", GITIGNORE.read_text(encoding="utf-8"))

    def test_scripts_executable_cli_and_tests_exist(self):
        for path in (BACKUP_PATH, RETENTION_PATH, SMOKE_PATH):
            self.assertTrue(path.is_file())
            self.assertTrue(os.access(path, os.X_OK), path)
        self.assertTrue((ROOT / "gw" / "tests" / "test_backup_engine.py").is_file())
        self.assertTrue((ROOT / "gw" / "tests" / "test_retention_engine.py").is_file())
        help_out = subprocess.run(
            [sys.executable, str(BACKUP_PATH), "--help"], capture_output=True, text=True, timeout=30, check=False
        )
        self.assertEqual(help_out.returncode, 0, help_out.stderr)
        for command in ("init-keys", "backup", "verify", "restore-files", "restore-db", "restore", "prune"):
            self.assertIn(command, help_out.stdout)
        retention_help = subprocess.run(
            [sys.executable, str(RETENTION_PATH), "--help"], capture_output=True, text=True, timeout=30, check=False
        )
        self.assertEqual(retention_help.returncode, 0, retention_help.stderr)
        for marker in ("--apply", "--report-dir", "--task-days", "--audit-days"):
            self.assertIn(marker, retention_help.stdout)
        backup_text = BACKUP_PATH.read_text(encoding="utf-8")
        self.assertIn("AESGCM", backup_text)
        self.assertIn("ARTEXBK1", backup_text)
        self.assertIn("fix-ownership", backup_text)
        self.assertIn("manifest.mac", backup_text)
        retention_text = RETENTION_PATH.read_text(encoding="utf-8")
        self.assertIn("verify_ledger", retention_text)
        self.assertIn("require_anchor=True", retention_text)
        smoke_text = SMOKE_PATH.read_text(encoding="utf-8")
        for marker in (
            "PASS backup/restore/retention",
            "encrypted=yes",
            "separate_keys=yes",
            "evidence_verify=pass",
            "retention_apply=ok",
            "ledger=preserved",
            "report=redacted",
            "PANEL_IMAGE = es.PANEL_IMAGE",
            "POSTGRES_IMAGE = es.POSTGRES_IMAGE",
        ):
            self.assertIn(marker, smoke_text)
        self.assertNotIn(":latest", smoke_text)
        evidence_smoke = (ROOT / "scripts" / "evidence_smoke.py").read_text(encoding="utf-8")
        self.assertIn("ghcr.io/baarai/artex:v0.7.2@", evidence_smoke)
        self.assertIn("postgres:16-alpine@", evidence_smoke)

    def test_ci_runs_backup_smoke_without_regressing_previous_smokes(self):
        job = self.ci_text.split("runner-sandbox-integration:", 1)[1]
        for marker in (
            "scripts/engine_integration_smoke.py",
            "scripts/engine_auth_security_smoke.py",
            "scripts/control_plane_smoke.py",
            "scripts/approvals_smoke.py",
            "scripts/budget_smoke.py",
            "scripts/evidence_smoke.py",
            "scripts/backup_restore_smoke.py",
            "timeout-minutes: 40",
        ):
            self.assertIn(marker, job)

    def test_docs_adr_runbook_and_drill_registration(self):
        adr = (ROOT / "docs" / "adr" / "0010-backup-restore-retention.md").read_text(encoding="utf-8")
        design = (ROOT / "docs" / "design" / "backup-restore-retention.md").read_text(encoding="utf-8")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        roadmap = (ROOT / "docs" / "ROADMAP.md").read_text(encoding="utf-8")
        engine = (ROOT / "docs" / "engine.md").read_text(encoding="utf-8")
        ci = (ROOT / "docs" / "ci.md").read_text(encoding="utf-8")
        threat = (ROOT / "docs" / "security" / "threat-model.md").read_text(encoding="utf-8")
        auth = (ROOT / "docs" / "design" / "auth-secrets.md").read_text(encoding="utf-8")
        ledger = (ROOT / "docs" / "design" / "audit-ledger.md").read_text(encoding="utf-8")
        evidence = (ROOT / "docs" / "design" / "evidence-bundle.md").read_text(encoding="utf-8")
        self.assertIn("ADR-0010", adr)
        self.assertIn("backup-data.key", adr)
        self.assertIn("backup-keys.key", adr)
        self.assertIn("AES-256-GCM", adr)
        self.assertIn("restore-files", design)
        self.assertIn("ARTEX_LOG_RETENTION_DAYS", design)
        self.assertIn("ARTEX_TASK_RETENTION_DAYS", design)
        self.assertIn("ARTEX_AUDIT_RETENTION_DAYS", design)
        self.assertIn("Registro do último drill", design)
        self.assertNotIn("A PREENCHER", design)
        self.assertIn("0009-evidence-bundle.md", readme)
        self.assertIn("0010-backup-restore-retention.md", readme)
        self.assertIn("backup-restore-retention.md", readme)
        self.assertIn("[#13] Backup, restauração e retenção operacional (entregue)", roadmap)
        self.assertIn("G1 aceito formalmente", roadmap)
        self.assertIn("#13", engine)
        self.assertIn("backup_engine.py", engine)
        self.assertIn("backup_restore_smoke.py", ci)
        self.assertIn("#13", threat)
        self.assertIn("AC-10", threat)
        self.assertIn("backup-restore-retention.md", auth)
        self.assertIn("retention_engine.py", ledger)
        self.assertIn("backup-restore-retention.md", evidence)


if __name__ == "__main__":
    unittest.main()
