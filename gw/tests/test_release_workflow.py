import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"


class ReleaseWorkflowContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = WORKFLOW.read_text(encoding="utf-8")
        cls.data = yaml.safe_load(cls.raw)
        cls.job = cls.data["jobs"]["publish-production-images"]

    def test_trigger_permissions_and_release(self):
        triggers = self.data.get("on") or self.data.get(True)
        self.assertEqual(triggers["push"]["tags"], ["v*"])
        self.assertEqual(self.data["permissions"], {"contents": "write", "packages": "write"})
        self.assertEqual(self.job["timeout-minutes"], 60)
        self.assertIn("docker login ghcr.io", self.raw)
        self.assertIn("gh release create", self.raw)
        self.assertIn("--generate-notes", self.raw)

    def test_only_four_production_images_are_published(self):
        expected = (
            "artex-pentest-lab-control",
            "artex-pentest-lab-worker",
            "artex-pentest-lab-egress",
            "artex-pentest-lab-gw-llm",
        )
        for name in expected:
            self.assertIn(f"publish {name}", self.raw)
        self.assertNotIn("publish target", self.raw)
        self.assertNotIn("target/Dockerfile", self.raw)
        self.assertNotIn("ghcr.io/baarai", self.raw)
        self.assertEqual(self.raw.count("publish artex-pentest-lab-"), 4)
        self.assertIn("org.opencontainers.image.source", self.raw)


if __name__ == "__main__":
    unittest.main()
