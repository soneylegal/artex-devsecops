import os
import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
COMPOSE_PATH = ROOT / "docker-compose.engine.yml"
ENV_EXAMPLE = ROOT / ".env.example"
CI_PATH = ROOT / ".github" / "workflows" / "ci.yml"
ROTATE_SCRIPT = ROOT / "scripts" / "rotate_engine_secrets.py"
AUTH_SMOKE = ROOT / "scripts" / "engine_auth_security_smoke.py"
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}$")


class EngineAuthContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compose = yaml.safe_load(COMPOSE_PATH.read_text(encoding="utf-8"))
        cls.services = cls.compose["services"]
        cls.panel = cls.services["artex"]
        cls.panel_env = cls.panel["environment"]
        cls.init_command = "\n".join(cls.services["engine-init"]["command"])
        cls.env_example = ENV_EXAMPLE.read_text(encoding="utf-8")
        cls.ci_text = CI_PATH.read_text(encoding="utf-8")

    def test_panel_keys_stay_private_and_outside_workspace(self):
        self.assertEqual(self.panel_env["ARTEX_JWT_KEY_DIR"], "/app/keys")
        volumes = [str(item) for item in self.panel["volumes"]]
        self.assertIn("./engine-data/keys:/app/keys", volumes)
        self.assertIn("./engine-data/data:/app/data", volumes)
        self.assertEqual(self.panel_env["ARTEX_TRUSTED_PROXIES"], "${ARTEX_ENGINE_TRUSTED_PROXIES:-}")
        self.assertNotIn("ARTEX_SECRET_KEY", self.panel_env)
        self.assertIn("chmod 0700 /keys", self.init_command)
        self.assertIn("find /keys -maxdepth 1 -type f -name '*.key' -exec chmod 0600 {} +", self.init_command)
        self.assertIn("./engine-data/keys:/keys", [str(v) for v in self.services["engine-init"]["volumes"]])

    def test_no_default_admin_password_or_inline_secret(self):
        secret_suffixes = ("_PASSWORD", "_TOKEN", "_SECRET", "_API_KEY")
        for name, service in self.services.items():
            env = service.get("environment") or {}
            if not isinstance(env, dict):
                continue
            for key, value in env.items():
                if key in ("ARTEX_ADMIN_PASSWORD", "ADMIN_PASSWORD", "ARTEX_SECRET_KEY"):
                    self.fail(f"{name} defines forbidden secret env {key}")
                if key.endswith(secret_suffixes) and isinstance(value, str):
                    self.assertTrue(
                        value.startswith("${") or value == "sk-lab-dummy-not-used-by-gateway",
                        f"{name}.{key} has a literal secret-like value",
                    )
        compose_text = COMPOSE_PATH.read_text(encoding="utf-8")
        for field in ("POSTGRES_PASSWORD", "ARTEX_ENGINE_RUNNER_TOKEN"):
            self.assertIn(f"${{{field}:?", compose_text)
        self.assertIn("ARTEX_ENGINE_TRUSTED_PROXIES=", self.env_example)
        self.assertNotIn("ARTEX_SECRET_KEY=", self.env_example)

    def test_panel_exposure_and_secret_isolation(self):
        for port in self.panel["ports"]:
            self.assertTrue(str(port).startswith("127.0.0.1:"), port)
        self.assertNotIn("/var/run/docker.sock", " ".join(str(v) for v in self.panel["volumes"]))
        self.assertNotIn("deepseek.key", " ".join(str(v) for v in self.panel["volumes"]))
        self.assertEqual(self.panel_env["OPENAI_API_KEY"], "sk-lab-dummy-not-used-by-gateway")
        self.assertEqual(self.panel_env["ARTEX_UPDATE_CHECK"], "0")
        self.assertEqual(self.services["engine-egress-build"]["image"], "artex-engine-egress:0.7.2-policy1")

    def test_rotation_script_contract(self):
        self.assertTrue(ROTATE_SCRIPT.is_file())
        self.assertTrue(os.access(ROTATE_SCRIPT, os.X_OK))
        text = ROTATE_SCRIPT.read_text(encoding="utf-8")
        for needle in (
            "-rotate-secrets",
            "-rotate-old-secret-file",
            "-rotate-new-secret-file",
            "/app/keys",
            "/app/artex",
            "keys_rotated=yes",
        ):
            self.assertIn(needle, text)
        self.assertIn("--container", text)
        self.assertIn("docker", text)

    def test_auth_smoke_contract_and_ci_step(self):
        self.assertTrue(AUTH_SMOKE.is_file())
        self.assertTrue(os.access(AUTH_SMOKE, os.X_OK))
        text = AUTH_SMOKE.read_text(encoding="utf-8")
        digests = re.findall(r"sha256:[0-9a-f]{64}", text)
        self.assertGreaterEqual(len(digests), 2)
        for digest in digests:
            self.assertRegex(digest, DIGEST_RE)
        self.assertNotIn(":latest", text)
        self.assertIn("ghcr.io/baarai/artex:v0.7.2@", text)
        self.assertIn("0ce5e399e215a98cc071cca93f26eeb44fbcf2636aad65e6566e7b35770e3dae", text)
        self.assertIn("postgres:16-alpine@", text)
        self.assertIn("f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d", text)
        for needle in (
            "PASS engine auth security",
            "rate_limit=429",
            "secrets_encrypted=yes",
            "rotation=ok",
            "cleanup=ok",
        ):
            self.assertIn(needle, text)
        job = self.ci_text.split("runner-sandbox-integration:", 1)[1].split("\n  target-smoke:", 1)[0]
        self.assertIn("scripts/engine_auth_security_smoke.py", job)

    def test_auth_design_and_adr_are_documented(self):
        design = ROOT / "docs" / "design" / "auth-secrets.md"
        adr = ROOT / "docs" / "adr" / "0005-auth-sessions-secrets.md"
        self.assertTrue(design.is_file())
        self.assertTrue(adr.is_file())
        design_text = design.read_text(encoding="utf-8")
        adr_text = adr.read_text(encoding="utf-8")
        engine_text = (ROOT / "docs" / "engine.md").read_text(encoding="utf-8")
        self.assertIn("rotate_engine_secrets.py", design_text)
        self.assertIn("rotate_engine_secrets.py", engine_text)
        self.assertIn("ARTEX_ENGINE_TRUSTED_PROXIES", engine_text)
        self.assertIn("AES-256-GCM", design_text)
        self.assertIn("ADR-0005", adr_text)
        self.assertIn("HTTP", design_text)
        self.assertIn("RBAC", design_text)


if __name__ == "__main__":
    unittest.main()
