import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "configure_panel_capture.py"


def load_script():
    spec = importlib.util.spec_from_file_location("configure_panel_capture", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CaptureMitmContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compose = yaml.safe_load((ROOT / "docker-compose.engine.yml").read_text(encoding="utf-8"))
        cls.services = cls.compose["services"]

    def test_compose_has_reproducible_capture_topology(self):
        artex = self.services["artex"]
        runner = self.services["artex-runner"]
        self.assertIn("capture-net", artex["networks"])
        self.assertNotIn("capture-net", self.services["control"]["networks"])
        capture_net = self.compose["networks"]["capture-net"]
        self.assertTrue(capture_net.get("internal"))
        runner_env = runner["environment"]
        self.assertEqual(runner_env["ARTEX_CAPTURE_UPSTREAM"], "${ARTEX_ENGINE_CAPTURE_UPSTREAM:-}")
        self.assertEqual(runner_env["ARTEX_CAPTURE_NET"], "${ARTEX_ENGINE_CAPTURE_NET:-artex-engine-capture}")
        self.assertIn("127.0.0.1:${ARTEX_ENGINE_CAPTURE_PORT:-8788}:8788", artex["ports"])
        env_example = (ROOT / ".env.example").read_text(encoding="utf-8")
        self.assertIn("# ARTEX_ENGINE_CAPTURE_UPSTREAM=artex:8788", env_example)
        self.assertNotIn("\nARTEX_ENGINE_CAPTURE_UPSTREAM=artex:8788\n", env_example)
        wrapper = (ROOT / "engine/worker/playwright-cli-wrapper.sh").read_text(encoding="utf-8")
        self.assertIn("/etc/artex-capture/ca.pem", wrapper)
        self.assertIn("PLAYWRIGHT_MCP_IGNORE_HTTPS_ERRORS", wrapper)

    def test_capture_script_verifies_reproducible_setup(self):
        text = SCRIPT.read_text(encoding="utf-8")
        for marker in ("--verify", "--token-file", "verify_capture_configuration", "ARTEX_CAPTURE_UPSTREAM", "private_ca_mode_0600", "panel_capture_port_loopback"):
            self.assertIn(marker, text)
        adr = (ROOT / "docs/adr/0026-traffic-capture-and-control-ui.md").read_text(encoding="utf-8")
        self.assertIn("configure_panel_capture.py --verify", adr)
        self.assertIn("--disable --binding", adr)

    def test_verify_capture_configuration_checks_without_mutating(self):
        mod = load_script()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cert = tmp_path / "cert.pem"
            key = tmp_path / "key.pem"
            cert.write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", encoding="utf-8")
            key.write_text("private", encoding="utf-8")
            os.chmod(key, 0o600)
            calls = []
            def fake_call(base_url, method, path, *, token=None, body=None):
                calls.append((method, path, body))
                if path == "/api/settings":
                    return 200, {"traffic_capture": True, "agent_traffic_binding": True}
                if path == "/control/health":
                    return 200, {"status": "ok"}
                raise AssertionError(path)
            with mock.patch.object(mod, "call", side_effect=fake_call):
                result = mod.verify_capture_configuration(
                    base_url="http://x", token="t", expected_enabled=True,
                    ca_cert=cert, ca_key=key, use_docker=False,
                )
            self.assertTrue(result["ok"], result)
            self.assertEqual([c[0] for c in calls], ["GET", "GET"])
            self.assertTrue(result["checks"]["public_ca_present"])
            self.assertTrue(result["checks"]["private_ca_mode_0600"])

            os.chmod(key, 0o644)
            with mock.patch.object(mod, "call", side_effect=fake_call):
                bad = mod.verify_capture_configuration(
                    base_url="http://x", token="t", expected_enabled=True,
                    ca_cert=cert, ca_key=key, use_docker=False,
                )
            self.assertFalse(bad["ok"])
            self.assertFalse(bad["checks"]["private_ca_mode_0600"])

            def fake_disabled(base_url, method, path, *, token=None, body=None):
                calls.append((method, path, body))
                if path == "/api/settings":
                    return 200, {"traffic_capture": False, "agent_traffic_binding": False}
                if path == "/control/health":
                    return 200, {"status": "ok"}
                raise AssertionError(path)
            with mock.patch.object(mod, "call", side_effect=fake_disabled):
                disabled = mod.verify_capture_configuration(
                    base_url="http://x", token="t", expected_enabled=False,
                    ca_cert=cert, ca_key=key, use_docker=False,
                )
            self.assertTrue(disabled["ok"], disabled)
            self.assertTrue(disabled["checks"]["capture_disabled_expected"])

            fake_runner = {
                "Config": {"Env": ["ARTEX_CAPTURE_UPSTREAM=", "ARTEX_CAPTURE_NET=artex-engine-capture"]},
                "NetworkSettings": {},
            }
            fake_panel = {
                "Config": {"Env": []},
                "NetworkSettings": {
                    "Networks": {"artex-engine-capture": {}},
                    "Ports": {"8788/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8788"}]},
                },
            }
            calls_no_token = []
            def fake_no_token(base_url, method, path, *, token=None, body=None):
                calls_no_token.append((method, path))
                return 200, {"status": "ok"}
            with mock.patch.object(mod, "call", side_effect=fake_no_token), mock.patch.object(
                mod, "_docker_inspect", side_effect=[(fake_runner, None), (fake_panel, None)]
            ):
                verified = mod.verify_capture_configuration(
                    base_url="http://x", token=None, expected_enabled=False,
                    ca_cert=cert, ca_key=key, use_docker=True,
                )
            self.assertTrue(verified["ok"], verified)
            self.assertTrue(verified["warnings"])
            self.assertIsNone(verified["checks"]["settings_http"])
            self.assertEqual([c[1] for c in calls_no_token], ["/control/health"])


if __name__ == "__main__":
    unittest.main()
