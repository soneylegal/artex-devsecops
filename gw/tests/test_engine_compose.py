import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
COMPOSE_PATH = ROOT / "docker-compose.engine.yml"
ENV_EXAMPLE = ROOT / ".env.example"
DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")


class EngineComposeContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compose = yaml.safe_load(COMPOSE_PATH.read_text(encoding="utf-8"))
        cls.services = cls.compose["services"]
        cls.env_example = ENV_EXAMPLE.read_text(encoding="utf-8")

    def _volumes(self, service: str) -> list[str]:
        return [str(item) for item in self.services[service].get("volumes", [])]

    def _networks(self, service: str) -> list[str]:
        networks = self.services[service].get("networks", [])
        return list(networks) if isinstance(networks, dict) else list(networks)

    def test_required_services_and_images_are_pinned(self):
        self.assertEqual(self.compose["name"], "artex-engine")
        for name in ("engine-init", "postgres", "artex", "artex-runner", "gw-llm", "target"):
            self.assertIn(name, self.services)
        for name in ("engine-init", "postgres", "artex", "artex-runner"):
            image = self.services[name]["image"]
            with self.subTest(service=name):
                self.assertRegex(image, DIGEST_RE)
                self.assertNotIn(":latest", image)
        runner_env = self.services["artex-runner"]["environment"]
        self.assertEqual(runner_env["ARTEX_WORKER_IMAGE"], "artex-engine-worker:0.7.2-policy1")
        self.assertEqual(runner_env["ARTEX_EGRESS_PROXY_IMAGE"], "artex-engine-egress:0.7.2-policy1")
        self.assertEqual(self.services["engine-worker-build"]["image"], "artex-engine-worker:0.7.2-policy1")
        self.assertEqual(self.services["engine-egress-build"]["image"], "artex-engine-egress:0.7.2-policy1")
        worker_dockerfile = (ROOT / "engine" / "worker" / "Dockerfile").read_text(encoding="utf-8")
        egress_dockerfile = (ROOT / "engine" / "egress" / "Dockerfile").read_text(encoding="utf-8")
        self.assertRegex(worker_dockerfile, r"FROM ghcr\.io/baarai/artex-worker:v0\.7\.2@sha256:[0-9a-f]{64}")
        self.assertIn("artex-exec-wrap.real", worker_dockerfile)
        self.assertRegex(egress_dockerfile, r"FROM python:3\.12-slim-bookworm@sha256:[0-9a-f]{64}")
        self.assertIn("gw/gateway/audit_ledger.py", egress_dockerfile)
        self.assertIn("gw/gateway/egress_proxy.py", egress_dockerfile)
        self.assertNotIn(":latest", worker_dockerfile + egress_dockerfile)
        self.assertEqual(self.services["gw-llm"]["build"], "./gw")
        self.assertEqual(self.services["target"]["build"], "./target")

    def test_panel_runs_sandbox_required_without_docker_socket(self):
        panel = self.services["artex"]
        self.assertEqual(panel["environment"]["ARTEX_SANDBOX"], "required")
        self.assertIn("ARTEX_RUNNER_TOKEN", panel["environment"])
        self.assertNotIn(
            "/var/run/docker.sock",
            " ".join(self._volumes("artex")),
        )
        self.assertNotIn("egress-net", self._networks("artex"))
        self.assertEqual(
            set(self._networks("artex")), {"default", "runner-net", "capture-net"}
        )
        for port in panel["ports"]:
            self.assertTrue(str(port).startswith("127.0.0.1:"), port)
        self.assertEqual(panel["environment"]["ARTEX_LLM_PRIVATE_ENDPOINTS"], "gw-llm:8080")
        self.assertEqual(panel["environment"]["ARTEX_LLM_BASE_URL"], "http://gw-llm:8080/v1")
        depends = panel["depends_on"]
        self.assertEqual(depends["engine-init"]["condition"], "service_completed_successfully")
        self.assertEqual(depends["artex-runner"]["condition"], "service_healthy")
        self.assertEqual(depends["postgres"]["condition"], "service_healthy")

    def test_runner_is_the_only_service_with_docker_socket_and_isolated(self):
        runner = self.services["artex-runner"]
        self.assertIn("/var/run/docker.sock:/var/run/docker.sock", self._volumes("artex-runner"))
        self.assertEqual(runner["security_opt"], ["no-new-privileges:true"])
        self.assertEqual(runner["cap_drop"], ["ALL"])
        self.assertEqual(runner["cap_add"], ["CHOWN"])
        self.assertEqual(self._networks("artex-runner"), ["runner-net"])
        self.assertEqual(runner["environment"]["ARTEX_TASK_NET_PREFIX"], "${ARTEX_ENGINE_TASK_NET_PREFIX:-artex-engine-task-}")
        self.assertEqual(runner["environment"]["ARTEX_EGRESS_NET"], "${ARTEX_ENGINE_EGRESS_NET:-artex-engine-egress}")
        self.assertEqual(runner["environment"]["ARTEX_CAPTURE_UPSTREAM"], "${ARTEX_ENGINE_CAPTURE_UPSTREAM:-}")
        self.assertNotIn("artex:8788", runner["environment"]["ARTEX_CAPTURE_UPSTREAM"])
        depends = runner["depends_on"]
        self.assertEqual(depends["engine-init"]["condition"], "service_completed_successfully")
        self.assertEqual(depends["engine-worker-build"]["condition"], "service_completed_successfully")
        self.assertEqual(depends["engine-egress-build"]["condition"], "service_completed_successfully")
        for name in ("postgres", "artex", "gw-llm", "target"):
            self.assertFalse(
                any("/var/run/docker.sock" in volume for volume in self._volumes(name)),
                name,
            )

    def test_init_fixes_runner_directory_ownership_without_network(self):
        init = self.services["engine-init"]
        command = "\n".join(init["command"])
        self.assertIn("chown -R 0:0 /data/tasks /data/egress-audit /keys", command)
        self.assertIn("chmod 0755 /data/tasks /data/egress-audit", command)
        self.assertIn("chmod 0700 /keys", command)
        self.assertEqual(init["network_mode"], "none")
        self.assertEqual(init["cap_drop"], ["ALL"])
        self.assertEqual(set(init["cap_add"]), {"CHOWN", "DAC_OVERRIDE", "FOWNER"})
        self.assertIn("./engine-data/data:/data", self._volumes("engine-init"))
        self.assertIn("./engine-data/keys:/keys", self._volumes("engine-init"))

    def test_network_and_target_boundaries(self):
        networks = self.compose["networks"]
        self.assertTrue(networks["runner-net"]["internal"])
        self.assertTrue(networks["capture-net"]["internal"])
        self.assertFalse(networks["egress-net"].get("internal", False))
        self.assertEqual(self._networks("target"), ["target-net"])
        self.assertEqual(self._networks("gw-llm"), ["default"])
        self.assertEqual(self._networks("postgres"), ["default"])
        target = self.services["target"]
        self.assertEqual(len(target["ports"]), 1)
        self.assertIn("ARTEX_ENGINE_TARGET_HOST_IP", target["ports"][0])
        self.assertFalse(target["ports"][0].startswith("127.0.0.1"))
        self.assertIn("PORTAL_PASSWORD", target["environment"])

    def test_gateway_secret_is_read_only_and_not_exposed_to_panel_or_runner(self):
        gw = self.services["gw-llm"]
        self.assertEqual(
            self._volumes("gw-llm"),
            ["./secrets/deepseek.key:/run/secrets/deepseek_api_key:ro"],
        )
        self.assertNotIn("ports", gw)
        self.assertEqual(gw["environment"]["WEB_PROXY_ENABLED"], "0")
        self.assertEqual(gw["environment"]["DEEPSEEK_API_KEY_FILE"], "/run/secrets/deepseek_api_key")
        for name in ("artex", "artex-runner", "engine-init", "target"):
            volumes = " ".join(self._volumes(name))
            self.assertNotIn("deepseek.key", volumes, name)
        panel_env = self.services["artex"]["environment"]
        self.assertEqual(panel_env["OPENAI_API_KEY"], "sk-lab-dummy-not-used-by-gateway")

    def test_env_example_has_required_engine_variables_and_placeholder_host_ip(self):
        for key in (
            "POSTGRES_PASSWORD",
            "PORTAL_PASSWORD",
            "ARTEX_ENGINE_RUNNER_TOKEN",
            "ARTEX_ENGINE_TARGET_HOST_IP",
            "ARTEX_ENGINE_PORT",
            "ARTEX_ENGINE_CAPTURE_PORT",
            "ARTEX_ENGINE_TARGET_PORT",
        ):
            with self.subTest(key=key):
                self.assertRegex(self.env_example, rf"(?m)^{key}=")
        match = re.search(r"(?m)^ARTEX_ENGINE_TARGET_HOST_IP=(.+)$", self.env_example)
        self.assertIsNotNone(match)
        self.assertNotIn(match.group(1), {"127.0.0.1", "localhost"})


if __name__ == "__main__":
    unittest.main()
