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
        self.assertIn("docs/releases/${GITHUB_REF_NAME}.md", self.raw)
        self.assertIn("verify_release_images.py", self.raw)
        self.assertIn("docker pull", self.raw)

    def test_only_four_production_images_are_published(self):
        expected = (
            "artex-devsecops-control",
            "artex-devsecops-worker",
            "artex-devsecops-egress",
            "artex-devsecops-gw-llm",
        )
        for name in expected:
            self.assertIn(f"publish {name}", self.raw)
        self.assertNotIn("publish target", self.raw)
        self.assertNotIn("target/Dockerfile", self.raw)
        self.assertNotIn("ghcr.io/baarai", self.raw)
        self.assertEqual(self.raw.count("publish artex-devsecops-"), 4)
        self.assertIn("org.opencontainers.image.source", self.raw)

    def test_release_notes_and_attribution_files(self):
        notes = (ROOT / "docs" / "releases" / "v0.1.0.md").read_text(encoding="utf-8")
        self.assertIn("BaaRai/ARTEX", notes)
        self.assertIn("horizonl/ARTEX", notes)
        self.assertIn("Original to this repository", notes)
        for name in ("artex-devsecops-control", "artex-devsecops-worker", "artex-devsecops-egress", "artex-devsecops-gw-llm"):
            self.assertIn(name, notes)
        self.assertTrue((ROOT / "LICENSE").is_file())
        self.assertTrue((ROOT / "NOTICE").is_file())
        self.assertTrue((ROOT / "SECURITY.md").is_file())


if __name__ == "__main__":
    unittest.main()
