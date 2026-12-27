import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / "scripts" / "onboard_engagement.py"


class OnboardEngagementTests(unittest.TestCase):
    def test_generates_valid_manifest_signs_outside_repo_and_runs_dry_run(self):
        with tempfile.TemporaryDirectory(prefix="artex-onboard-test-") as tmp:
            tmp_path = Path(tmp)
            cmd = [
                sys.executable, str(HELPER),
                "--name", "prod-test",
                "--domain", "app.example.test",
                "--project", "example-prod",
                "--owner", "alice",
                "--approver", "bob",
                "--ticket", "TEST-2026-12-27",
                "--profile", "smoke",
                "--goal", "Validar apenas leitura a pagina inicial.",
                "--output-root", str(tmp_path / "engagements"),
                "--key-root", str(tmp_path / "keys"),
                "--url", "http://127.0.0.1:18787",
                "--panel-container", "artex-prod-artex-1",
                "--audit-root", str(tmp_path / "audit"),
                "--token-file", str(tmp_path / "admin.token"),
                "--pause-before-approval",
            ]
            proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=120, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr[-2000:] + proc.stdout[-1000:])
            data = json.loads(proc.stdout)
            paths = data["paths"]
            for key in ("manifest", "signed_policy", "trusted_keys", "approval_rules", "summary", "goal_file"):
                self.assertTrue(Path(paths[key]).is_file(), key)
            key_dir = Path(paths["private_key_dir"])
            self.assertNotIn(str(ROOT.resolve()) + os.sep, str(key_dir.resolve()) + os.sep)
            signing_key = key_dir / "signing.key"
            self.assertTrue(signing_key.is_file())
            self.assertEqual(signing_key.stat().st_mode & 0o777, 0o600)
            self.assertFalse((Path(paths["engagement_dir"]) / "keys").exists())
            manifest = yaml.safe_load(Path(paths["manifest"]).read_text(encoding="utf-8"))
            self.assertEqual(manifest["environment"], "production")
            self.assertEqual(manifest["domain"], "app.example.test")
            self.assertEqual(manifest["owner"], "alice")
            self.assertEqual(manifest["approver"], "bob")
            self.assertEqual(manifest["ticket"], "TEST-2026-12-27")
            self.assertEqual(manifest["methods"], ["GET", "HEAD"])
            self.assertEqual(manifest["limits"]["budgets"]["tokens"], 2_000_000)
            self.assertIn("/admin/*", manifest["deny_paths"])
            self.assertEqual(data["dry_run"]["profile"], "smoke")
            self.assertEqual(data["dry_run"]["request"]["task_mode"], "goal")
            self.assertTrue(data["dry_run"]["request"]["target_gate"])
            self.assertEqual(data["dry_run"]["request"]["timeout_seconds"], 900)
            self.assertEqual(data["dry_run"]["session_dir"], None)
            self.assertIn("--profile smoke", data["next_command"])
            self.assertIn("--pause-before-approval", data["next_command"])
            self.assertNotIn("--no-target-gate", data["next_command"])
            self.assertNotIn("--require-capture", data["next_command"])

    def test_refuses_private_key_directory_inside_repository(self):
        with tempfile.TemporaryDirectory(prefix="artex-onboard-badkey-") as tmp:
            cmd = [
                sys.executable, str(HELPER),
                "--name", "prod-badkey",
                "--domain", "bad.example.test",
                "--owner", "alice",
                "--ticket", "TEST-BADKEY",
                "--output-root", str(Path(tmp) / "engagements"),
                "--key-root", str(ROOT / ".artex-test-key-outside"),
            ]
            proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=60, check=False)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("outside the repository", proc.stderr)
            self.assertFalse((ROOT / ".artex-test-key-outside").exists())


if __name__ == "__main__":
    unittest.main()
