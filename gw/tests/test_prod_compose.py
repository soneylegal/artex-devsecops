import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


class ProductionComposeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.override = yaml.safe_load((ROOT / "docker-compose.prod.yml").read_text(encoding="utf-8"))
        cls.services = cls.override["services"]
        cls.template = yaml.safe_load((ROOT / "templates" / "engagement.prod.yaml").read_text(encoding="utf-8"))

    def test_stack_is_isolated_from_staging_paths(self):
        self.assertEqual(self.override["name"], "artex-prod")
        for name, target in (
            ("engine-init", "/data"), ("artex", "/app/data"), ("control", "/app/control"),
            ("artex-runner", "/app/data/tasks"), ("gw-llm", "/run/secrets/deepseek_api_key"),
        ):
            volumes = self.services[name]["volumes"]
            matched = [item for item in volumes if str(item).endswith(":" + target) or str(item).endswith(":" + target + ":ro")]
            self.assertTrue(matched, f"{name} missing override for {target}")
            self.assertIn("${ARTEX_PROD_", " ".join(str(item) for item in matched))
            self.assertNotIn("./engine-data", " ".join(str(item) for item in volumes))
        self.assertEqual(self.services["target"]["profiles"], ["lab-target"])
        self.assertIn("ARTEX_HOST_WORKSPACE_ROOT", self.services["artex-runner"]["environment"])
        self.assertIn("${ARTEX_PROD_ROOT", self.services["artex-runner"]["environment"]["ARTEX_HOST_WORKSPACE_ROOT"])

    def test_production_template_is_conservative(self):
        self.assertEqual(self.template["environment"], "production")
        self.assertEqual(self.template["methods"], ["GET", "HEAD"])
        self.assertEqual(self.template["ports"], [443])
        self.assertEqual(self.template["window_minutes"], 10)
        self.assertTrue(self.template["auto_approve_read_only"])
        for path in ("/admin/*", "/api/private/*", "/internal/*", "/logout", "/signout"):
            self.assertIn(path, self.template["deny_paths"])
        self.assertEqual(self.template["limits"]["requestsPerSecond"], 1)
        self.assertEqual(self.template["limits"]["budgets"]["tokens"], 2_000_000)
        self.assertEqual(self.template["limits"]["budgets"]["turns"], 100)


if __name__ == "__main__":
    unittest.main()
