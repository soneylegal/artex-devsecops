import re
import sys
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "gw"))
import ci_action
import ci_pipeline
import ci_upload_sarif

ACTION = ROOT / "action.yml"
QUICK = ROOT / "examples" / "ci" / "github" / "artex-quick.yml"
DEEP = ROOT / "examples" / "ci" / "github" / "artex-deep.yml"
GITLAB = ROOT / "ci" / "gitlab" / "artex-scan.yml"
GITLAB_EXAMPLE = ROOT / "examples" / "ci" / "gitlab" / ".gitlab-ci.yml"
JENKINS = ROOT / "examples" / "ci" / "jenkins" / "Jenkinsfile"
EXAMPLE_REPO = ROOT / "examples" / "ci" / "example-repo"
PINNED_RE = re.compile(r"@[0-9a-f]{40}\b")
LLM_KEYS = ("DEEPSEEK_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "ARTEX_LLM_API_KEY")


def _load_yaml(path):
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and "on" not in data and True in data:
        data["on"] = data[True]
    return data


class ActionTemplateTests(unittest.TestCase):
    def test_action_yml_composite_contract(self):
        action = _load_yaml(ACTION)
        self.assertEqual(action["name"], "ARTEX Scan")
        self.assertEqual(action["runs"]["using"], "composite")
        inputs = action["inputs"]
        for name in ("control-url", "token", "policy", "target", "mode", "fail-on", "scope-from-diff", "upload-sarif", "artifact-name", "output-dir"):
            self.assertIn(name, inputs)
        self.assertEqual(inputs["mode"]["default"], "quick")
        self.assertEqual(inputs["fail-on"]["default"], "low")
        self.assertEqual(inputs["upload-sarif"]["default"], "true")
        for name in ("scan-id", "exit-code", "status", "findings-count", "sarif-file", "report-file", "summary-file"):
            self.assertIn(name, action["outputs"])
        steps = action["runs"]["steps"]
        ids = [step.get("id") for step in steps]
        self.assertIn("scan", ids)
        self.assertIn("upload_sarif", ids)
        for step in steps:
            if "uses" in step:
                ref = step["uses"]
                if ref.startswith("./"):
                    continue
                self.assertRegex(ref, r"^[^@]+@[0-9a-f]{40}$", ref)
        flattened = "\n".join(str(step) for step in steps)
        for marker in ("scripts/ci_action.py", "scripts/ci_upload_sarif.py", "requirements-cli.txt", "upload-artifact", "ARTEX_EXIT_CODE", "ARTEX_UPLOAD_OUTCOME", "always()"):
            self.assertIn(marker, flattened)
        design = (ROOT / "docs" / "design" / "ci-integrations.md").read_text(encoding="utf-8")
        self.assertIn("security-events: write", design)
        action_text = ACTION.read_text(encoding="utf-8")
        for key in LLM_KEYS:
            self.assertNotIn(key, action_text)

    def test_github_quick_workflow_only_pr_diff_scoped(self):
        workflow = _load_yaml(QUICK)
        triggers = workflow["on"]
        if isinstance(triggers, str):
            triggers = {triggers: {}}
        self.assertEqual(set(triggers), {"pull_request"})
        self.assertEqual(workflow["permissions"], {"contents": "read", "security-events": "write"})
        job = workflow["jobs"]["artex-quick"]
        self.assertEqual(job["timeout-minutes"], 15)
        steps = job["steps"]
        checkout = [s for s in steps if s.get("uses", "").startswith("actions/checkout@")]
        self.assertEqual(len(checkout), 2)
        self.assertEqual(checkout[0]["with"]["fetch-depth"], 0)
        self.assertIn("soneylegal/artex-devsecops", checkout[1]["with"]["repository"])
        self.assertEqual(checkout[1]["with"]["ref"], "${{ vars.ARTEX_TOOL_REF }}")
        action_step = [s for s in steps if s.get("uses") == "./.artex-tool"][0]
        with_inputs = action_step["with"]
        self.assertEqual(with_inputs["mode"], "quick")
        self.assertEqual(with_inputs["scope-from-diff"], "true")
        self.assertEqual(with_inputs["upload-sarif"], "true")
        self.assertEqual(with_inputs["token"], "${{ secrets.ARTEX_CONTROL_TOKEN }}")
        self.assertIn("vars.ARTEX_FAIL_ON", with_inputs["fail-on"])
        text = QUICK.read_text(encoding="utf-8")
        self.assertNotIn("schedule", text)
        self.assertNotIn("workflow_dispatch", text)
        for key in LLM_KEYS:
            self.assertNotIn(key, text)
        for step in steps:
            if "uses" in step and not step["uses"].startswith("./"):
                self.assertRegex(step["uses"], r"^[^@]+@[0-9a-f]{40}$")

    def test_github_deep_workflow_schedule_manual_only(self):
        workflow = _load_yaml(DEEP)
        triggers = workflow["on"]
        self.assertIn("schedule", triggers)
        self.assertIn("workflow_dispatch", triggers)
        self.assertNotIn("pull_request", triggers)
        job = workflow["jobs"]["artex-deep"]
        self.assertEqual(job["timeout-minutes"], 45)
        action_step = [s for s in job["steps"] if s.get("uses") == "./.artex-tool"][0]
        self.assertEqual(action_step["with"]["mode"], "deep")
        self.assertEqual(action_step["with"]["scope-from-diff"], "false")
        self.assertEqual(action_step["with"]["upload-sarif"], "true")
        text = DEEP.read_text(encoding="utf-8")
        for key in LLM_KEYS:
            self.assertNotIn(key, text)
        self.assertIn("cron:", text)

    def test_gitlab_template_jobs_permissions_and_artifacts(self):
        data = _load_yaml(GITLAB)
        base = data[".artex-scan-base"]
        self.assertRegex(base["image"]["name"], r"@sha256:[0-9a-f]{64}$")
        self.assertEqual(base["variables"]["GIT_DEPTH"], "0")
        self.assertEqual(base["timeout"], "20 minutes")
        self.assertEqual(base["artifacts"]["when"], "always")
        self.assertIn("artex-results/", base["artifacts"]["paths"])
        self.assertIn("ci_pipeline.py", "\n".join(base["script"]))
        self.assertIn("--diff-files-file", "\n".join(base["script"]))
        self.assertIn("ARTEX_TOOL_REF", "\n".join(base["before_script"]))
        quick = data["artex:quick"]
        deep = data["artex:deep"]
        self.assertEqual(quick["extends"], ".artex-scan-base")
        self.assertEqual(quick["variables"], {"ARTEX_MODE": "quick", "ARTEX_SCOPE_FROM_DIFF": "true"})
        self.assertEqual(quick["timeout"], "15 minutes")
        self.assertTrue(any("merge_request_event" in rule.get("if", "") for rule in quick["rules"]))
        self.assertFalse(any("schedule" in rule.get("if", "") or "web" in rule.get("if", "") for rule in quick["rules"]))
        self.assertEqual(deep["extends"], ".artex-scan-base")
        self.assertEqual(deep["variables"], {"ARTEX_MODE": "deep", "ARTEX_SCOPE_FROM_DIFF": "false"})
        self.assertEqual(deep["timeout"], "45 minutes")
        deep_rules = " ".join(rule.get("if", "") for rule in deep["rules"])
        self.assertIn("schedule", deep_rules)
        self.assertIn("web", deep_rules)
        self.assertNotIn("merge_request_event", deep_rules)
        text = GITLAB.read_text(encoding="utf-8")
        for key in LLM_KEYS:
            self.assertNotIn(key, text)
        self.assertNotIn('echo "$ARTEX_CONTROL_TOKEN"', text)
        self.assertIn("masked", text.lower())
        self.assertIn("protected", text.lower())
        example = _load_yaml(GITLAB_EXAMPLE)
        self.assertEqual(example["include"][0]["local"], "ci/gitlab/artex-scan.yml")

    def test_jenkinsfile_equivalent_contract(self):
        text = JENKINS.read_text(encoding="utf-8")
        for marker in (
            "pipeline {", "SCAN_MODE", "choices: ['quick', 'deep']", "SCOPE_FROM_DIFF", "FAIL_ON_FINDINGS",
            "TOKEN_CREDENTIALS_ID", "withCredentials", "string(credentialsId:", "ARTEX_CONTROL_TOKEN",
            "ci_pipeline.py", "--diff-files-file", "archiveArtifacts", "timeout(time: 45, unit: 'MINUTES')",
            "exit code=3", "exit 4", "exit 5", "exit ${code}", "artex-results", "ARTEX_TOOL_REF",
        ):
            self.assertIn(marker, text)
        for key in LLM_KEYS:
            self.assertNotIn(key, text)
        self.assertNotIn("ARTEX_CONTROL_TOKEN =", text)

    def test_docs_onboarding_and_roadmap_contract(self):
        adr = (ROOT / "docs" / "adr" / "0013-ci-integrations.md").read_text(encoding="utf-8")
        design = (ROOT / "docs" / "design" / "ci-integrations.md").read_text(encoding="utf-8")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        roadmap = (ROOT / "docs" / "ROADMAP.md").read_text(encoding="utf-8")
        engine = (ROOT / "docs" / "engine.md").read_text(encoding="utf-8")
        ci = (ROOT / "docs" / "ci.md").read_text(encoding="utf-8")
        threat = (ROOT / "docs" / "security" / "threat-model.md").read_text(encoding="utf-8")
        ci_design = (ROOT / "docs" / "design" / "ci-cli-api.md").read_text(encoding="utf-8")
        examples_readme = (ROOT / "examples" / "ci" / "README.md").read_text(encoding="utf-8")
        requirements = (ROOT / "requirements-cli.txt").read_text(encoding="utf-8")
        self.assertIn("ADR-0013", adr)
        for marker in ("GitHub Action", "GitLab", "Jenkins", "diff_files", "OIDC", "exit 3", "fail-closed"):
            self.assertIn(marker, adr)
        for marker in (
            "Onboarding", "actions/upload-artifact", "security-events: write", "masked + protected",
            "withCredentials", "ci_pipeline.py", "ci_action.py", "ci_upload_sarif.py", "artex-results/",
            "scope-from-diff", "fail-closed", "OIDC", "skipped_by_diff",
        ):
            self.assertIn(marker, design)
        self.assertIn("0013-ci-integrations.md", readme)
        self.assertIn("ci-integrations.md", readme)
        self.assertIn("[#16] Integração CI: GitHub Action, GitLab CI e exemplo Jenkins (entregue)", roadmap)
        self.assertIn("#16", engine)
        self.assertIn("ci_pipeline.py", engine)
        self.assertIn("#16", ci)
        self.assertIn("#16", threat)
        self.assertIn("ci-integrations.md", ci_design)
        for marker in ("artex-quick.yml", "artex-deep.yml", "artex-scan.yml", "Jenkinsfile", "example-repo", "ci-integrations.md"):
            self.assertIn(marker, examples_readme)
        for pin in ("PyYAML==", "jsonschema==", "cryptography==", "idna=="):
            self.assertIn(pin, requirements)
        self.assertTrue((ROOT / "docs" / "design" / "ci-integrations.md").is_file())
        self.assertTrue((ROOT / "docs" / "adr" / "0013-ci-integrations.md").is_file())

    def test_example_repo_templates_match_canonical_and_fixture_maps_health(self):
        self.assertEqual((EXAMPLE_REPO / ".github" / "workflows" / "artex-quick.yml").read_text(), QUICK.read_text())
        self.assertEqual((EXAMPLE_REPO / ".github" / "workflows" / "artex-deep.yml").read_text(), DEEP.read_text())
        self.assertEqual((EXAMPLE_REPO / "ci" / "gitlab" / "artex-scan.yml").read_text(), GITLAB.read_text())
        self.assertEqual((EXAMPLE_REPO / ".gitlab-ci.yml").read_text(), GITLAB_EXAMPLE.read_text())
        self.assertEqual((EXAMPLE_REPO / "Jenkinsfile").read_text(), JENKINS.read_text())
        fixture = (EXAMPLE_REPO / "app" / "api" / "health" / "route.js").read_text(encoding="utf-8")
        self.assertIn("GET", fixture)
        self.assertEqual(ci_action._safe_id("x", "gh-")[:3], "gh-")
        sanitized = ci_pipeline.sanitize("Authorization: Bearer SECRET token=abc", ["abc"])
        self.assertNotIn("SECRET", sanitized)
        self.assertNotIn("abc", sanitized)
        self.assertIn("[REDACTED]", sanitized)


if __name__ == "__main__":
    unittest.main()
