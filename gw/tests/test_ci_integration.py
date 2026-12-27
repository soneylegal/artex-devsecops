import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "gw"))
import ci_action
import ci_pipeline
import ci_upload_sarif


def _report(scan_id="scn-0123456789abcdef", findings=None):
    findings = findings if findings is not None else [{
        "id": "1", "title": "Unauthenticated health endpoint discloses service information",
        "severity": "low", "verification_status": "unverified",
        "fingerprint": "sha256:" + "a" * 64, "links": {"self": "/control/evidence/findings/1"},
    }]
    return {
        "schema_version": "artex.scan-report/v1",
        "scan_id": scan_id,
        "task_id": scan_id,
        "status": "completed",
        "exit_code": 3 if findings else 0,
        "mode": "quick",
        "target_url": "http://192.0.2.10:13000",
        "policy_digest": "sha256:" + "b" * 64,
        "scope_digest": "sha256:" + "b" * 64,
        "correlation_id": "corr-1",
        "fail_on": "low",
        "findings": findings,
        "summary": {"findings_count": len(findings), "by_severity": {"low": len(findings)}, "fail_on": "low", "gate_failed": bool(findings), "skipped_by_policy": 0, "skipped_by_diff": 0},
        "probes": [],
        "links": {"self": f"/control/scans/{scan_id}"},
        "bundle_available": False,
        "diff_scope": {"enabled": True, "changed_files_count": 1, "mapped_paths": ["/api/health"]},
    }


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="artex-ci-pipeline-unit-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _fake_runner(self, exit_code=3, token_value="tok-SECRET-PIPE"):
        calls = []
        def fake(args, *, token, env_extra=None, timeout=180):
            calls.append((list(args), token))
            output = Path(args[args.index("--output") + 1])
            if "scan" == args[0]:
                if exit_code == 4:
                    return 4, "", f"HTTP 422 policy_error token={token_value} Authorization: Bearer SECRET"
                output.write_text(json.dumps(_report()), encoding="utf-8")
                return exit_code, json.dumps({"scan_id": "scn-0123456789abcdef"}) + "\n", ""
            if args[0] == "export" and "sarif" in args:
                output.write_text('{"version":"2.1.0","runs":[]}', encoding="utf-8")
            elif args[0] == "export" and "ocsf" in args:
                output.write_text('{"class_uid":6003}\n', encoding="utf-8")
            elif args[0] == "report":
                output.write_text("# ARTEX scan report\n", encoding="utf-8")
            return 0, "", ""
        return calls, fake

    def test_pipeline_findings_gate_artifacts_and_redacted_summary(self):
        calls, fake = self._fake_runner(3)
        diff = self.tmp / "diff.txt"
        diff.write_text("target/portal/app/api/health/route.js\n")
        out = self.tmp / "out"
        stdout = io.StringIO()
        with mock.patch.dict(os.environ, {"ARTEX_CONTROL_TOKEN": "tok-SECRET-PIPE"}, clear=False), \
             mock.patch.object(ci_pipeline, "_run_cli", side_effect=fake):
            with contextlib.redirect_stdout(stdout):
                code = ci_pipeline.run_pipeline([
                    "--control-url", "http://control", "--policy", "signed.yaml", "--target", "http://192.0.2.10:13000",
                    "--mode", "quick", "--fail-on", "low", "--diff-files-file", str(diff),
                    "--output-dir", str(out), "--idempotency-key", "idem-pipe-0001", "--correlation-id", "corr-1",
                ])
        self.assertEqual(code, 3)
        self.assertTrue((out / "scan-report.json").is_file())
        self.assertTrue((out / "findings.sarif").is_file())
        self.assertTrue((out / "scan-report.md").is_file())
        self.assertTrue((out / "egress.ocsf.jsonl").is_file())
        self.assertTrue((out / "summary.md").is_file())
        artifacts = json.loads((out / "artifacts.json").read_text())
        self.assertEqual(artifacts["exit_code"], 3)
        self.assertEqual(artifacts["scan_id"], "scn-0123456789abcdef")
        summary = (out / "summary.md").read_text()
        self.assertIn("Findings at/above policy gate", summary)
        self.assertIn("Unauthenticated health endpoint", summary)
        self.assertIn("Diff scope", summary)
        self.assertNotIn("tok-SECRET-PIPE", summary + stdout.getvalue())
        self.assertNotIn("SECRET", summary + stdout.getvalue())
        for args, token in calls:
            self.assertNotIn("--token", args)
            self.assertNotIn("tok-SECRET-PIPE", args)
            self.assertEqual(token, "tok-SECRET-PIPE")
        self.assertTrue(any(args[0] == "export" and "--diff-files-file" not in args for args, _ in calls))

    def test_pipeline_policy_error_and_missing_token(self):
        calls, fake = self._fake_runner(4)
        out = self.tmp / "policy-out"
        stdout = io.StringIO()
        with mock.patch.dict(os.environ, {"ARTEX_CONTROL_TOKEN": "tok-SECRET-POL"}, clear=False), \
             mock.patch.object(ci_pipeline, "_run_cli", side_effect=fake):
            with contextlib.redirect_stdout(stdout):
                code = ci_pipeline.run_pipeline([
                    "--control-url", "http://control", "--policy", "signed.yaml", "--target", "http://192.0.2.10:13000",
                    "--mode", "quick", "--output-dir", str(out), "--idempotency-key", "idem-pipe-0002",
                ])
        self.assertEqual(code, 4)
        summary = (out / "summary.md").read_text()
        self.assertIn("Policy/scope error", summary)
        self.assertIn("fail-closed", summary)
        self.assertNotIn("tok-SECRET-POL", summary + stdout.getvalue())
        self.assertNotIn("SECRET", summary + stdout.getvalue())
        out2 = self.tmp / "no-token"
        with mock.patch.dict(os.environ, {"ARTEX_CONTROL_TOKEN": ""}, clear=False):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(ci_pipeline.run_pipeline([
                    "--control-url", "http://control", "--policy", "signed.yaml", "--target", "http://192.0.2.10:13000",
                    "--output-dir", str(out2),
                ]), 1)
        self.assertIn("ARTEX_CONTROL_TOKEN is required", (out2 / "summary.md").read_text())


class ActionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="artex-ci-action-unit-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_safe_id_and_git_diff_files(self):
        self.assertRegex(ci_action._safe_id("gh-1-1-job/x", "gh-"), r"^[A-Za-z0-9._:-]{8,127}$")
        repo = self.tmp / "repo"
        repo.mkdir()
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.test", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.test")
        def git(*args):
            return subprocess.run(["git", "-C", str(repo)] + list(args), capture_output=True, text=True, check=True, env=env)
        git("init", "-q")
        (repo / "target" / "portal" / "app" / "api" / "health").mkdir(parents=True)
        (repo / "target/portal/app/api/health/route.js").write_text("export async function GET(){}\n")
        git("add", ".")
        git("commit", "-q", "-m", "base")
        base = git("rev-parse", "HEAD").stdout.strip()
        (repo / "target/portal/app/api/health/route.js").write_text("export async function GET(){ return 1; }\n")
        git("add", ".")
        git("commit", "-q", "-m", "change")
        diff_path = self.tmp / "diff-files.txt"
        lines, error = ci_action._compute_diff_files(base, repo, diff_path)
        self.assertEqual(error, "")
        self.assertEqual(lines, ["target/portal/app/api/health/route.js"])
        self.assertTrue(diff_path.is_file())
        _, error = ci_action._compute_diff_files("no-such-ref", repo, diff_path)
        self.assertIn("diff base unavailable", error)

    def test_action_outputs_step_summary_and_redaction(self):
        diff = self.tmp / "input-diff.txt"
        diff.write_text("target/portal/app/api/health/route.js\n")
        out = self.tmp / "artex-results"
        output_file = self.tmp / "github-output.txt"
        summary_file = self.tmp / "github-step-summary.md"
        token = "tok-SECRET-ACTION"
        calls = []
        def fake_run(cmd, **kwargs):
            calls.append((cmd, kwargs))
            if any("ci_pipeline.py" in str(item) for item in cmd):
                out.mkdir(parents=True, exist_ok=True)
                (out / "scan-report.json").write_text(json.dumps(_report()), encoding="utf-8")
                (out / "findings.sarif").write_text('{"version":"2.1.0","runs":[]}')
                (out / "scan-report.md").write_text("# markdown\n")
                (out / "egress.ocsf.jsonl").write_text('{"class_uid":6003}\n')
                (out / "summary.md").write_text("# ARTEX quick scan\n- **Result:** exit `3` — Findings at/above policy gate\n- **Target:** `http://192.0.2.10:13000`\n| low | unverified | Unauthenticated health endpoint discloses service information | sha256:" + "a" * 64 + " |\n")
                return subprocess.CompletedProcess(cmd, 3, "", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        env = {
            "INPUT_CONTROL_URL": "http://control", "INPUT_TOKEN": token, "INPUT_POLICY": "signed.yaml",
            "INPUT_TARGET": "http://192.0.2.10:13000", "INPUT_MODE": "quick", "INPUT_FAIL_ON": "low",
            "INPUT_SCOPE_FROM_DIFF": "auto", "INPUT_DIFF_FILES_FILE": str(diff), "INPUT_OUTPUT_DIR": str(out),
            "INPUT_UPLOAD_SARIF": "false", "GITHUB_EVENT_NAME": "pull_request", "GITHUB_RUN_ID": "123",
            "GITHUB_RUN_ATTEMPT": "1", "GITHUB_JOB": "artex-quick", "GITHUB_OUTPUT": str(output_file),
            "GITHUB_STEP_SUMMARY": str(summary_file), "GITHUB_WORKSPACE": str(self.tmp),
        }
        stdout = io.StringIO()
        with mock.patch.object(ci_action.subprocess, "run", side_effect=fake_run):
            with contextlib.redirect_stdout(stdout):
                code = ci_action.run_action(env)
        self.assertEqual(code, 0)
        pipeline_cmd = [cmd for cmd, _ in calls if any("ci_pipeline.py" in str(item) for item in cmd)][0]
        self.assertIn("--diff-files-file", pipeline_cmd)
        self.assertNotIn(token, pipeline_cmd)
        self.assertEqual(calls[0][1]["env"]["ARTEX_CONTROL_TOKEN"], token)
        outputs = dict(line.split("=", 1) for line in output_file.read_text().splitlines() if "=" in line)
        self.assertEqual(outputs["exit-code"], "3")
        self.assertEqual(outputs["scan-id"], "scn-0123456789abcdef")
        self.assertEqual(outputs["sarif-available"], "true")
        self.assertEqual(outputs["diff-files-count"], "1")
        summary = summary_file.read_text()
        self.assertIn("Unauthenticated health endpoint", summary)
        self.assertNotIn(token, summary + stdout.getvalue() + output_file.read_text())

    def test_action_source_context_inputs_outputs_and_artifact(self):
        patch = ROOT / "examples" / "source-aware" / "pr.diff"
        openapi = ROOT / "examples" / "source-aware" / "openapi.yaml"
        sbom = ROOT / "examples" / "source-aware" / "sbom.cdx.json"
        out = self.tmp / "source-action-out"
        output_file = self.tmp / "source-output.txt"
        summary_file = self.tmp / "source-summary.md"
        token = "tok-SECRET-SOURCE-ACTION"
        source_context = {
            "enabled": True, "changed_files_count": 2,
            "coverage": {"changed_endpoints": 1, "justified_routes": 1, "probed": 1, "coverage_ratio": 1.0},
            "scope_justification": [{"path": "/claims", "method": "GET", "files": ["app/claims/page.js"], "contracts": ["openapi:GET /claims"], "parameters": []}],
            "llm_context": {"schema_version": "artex.llm-source-context/v1", "privacy": {"source_code_included": False, "raw_diff_included": False}},
            "llm_context_chars": 120,
        }
        report = _report(findings=[])
        report["source_context"] = source_context
        calls = []
        def fake_run(cmd, **kwargs):
            calls.append((cmd, kwargs))
            if any("ci_pipeline.py" in str(item) for item in cmd):
                out.mkdir(parents=True, exist_ok=True)
                (out / "scan-report.json").write_text(json.dumps(report), encoding="utf-8")
                (out / "findings.sarif").write_text('{"version":"2.1.0","runs":[]}', encoding="utf-8")
                (out / "scan-report.md").write_text("# report\n", encoding="utf-8")
                (out / "egress.ocsf.jsonl").write_text('{"class_uid":6003}\n', encoding="utf-8")
                (out / "source-context.json").write_text(json.dumps(source_context["llm_context"]), encoding="utf-8")
                (out / "summary.md").write_text("# summary\n- **Source context:** enabled\n- source_code_included=false\n", encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 0, "", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        env = {
            "INPUT_CONTROL_URL": "http://control", "INPUT_TOKEN": token, "INPUT_POLICY": "signed.yaml",
            "INPUT_TARGET": "http://192.0.2.10:13000", "INPUT_MODE": "quick", "INPUT_FAIL_ON": "none",
            "INPUT_SCOPE_FROM_DIFF": "false", "INPUT_DIFF_PATCH_FILE": str(patch),
            "INPUT_OPENAPI_FILE": str(openapi), "INPUT_SBOM_FILE": str(sbom),
            "INPUT_OUTPUT_DIR": str(out), "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_RUN_ID": "456", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_JOB": "artex-source",
            "GITHUB_OUTPUT": str(output_file), "GITHUB_STEP_SUMMARY": str(summary_file),
            "GITHUB_WORKSPACE": str(self.tmp),
        }
        with mock.patch.object(ci_action.subprocess, "run", side_effect=fake_run):
            self.assertEqual(ci_action.run_action(env), 0)
        pipeline_cmd = [cmd for cmd, _ in calls if any("ci_pipeline.py" in str(item) for item in cmd)][0]
        for flag in ("--diff-patch-file", "--openapi-file", "--sbom-file"):
            self.assertIn(flag, pipeline_cmd)
        self.assertNotIn(token, pipeline_cmd)
        outputs = dict(line.split("=", 1) for line in output_file.read_text().splitlines() if "=" in line)
        self.assertEqual(outputs["source-context-routes"], "1")
        self.assertEqual(outputs["source-context-coverage"], "1.0")
        self.assertTrue(Path(outputs["source-context-file"]).is_file())
        self.assertNotIn(token, summary_file.read_text() + output_file.read_text())

    def test_action_missing_inputs_fails_closed_summary(self):
        out = self.tmp / "out"
        output_file = self.tmp / "out.txt"
        summary_file = self.tmp / "summary.md"
        env = {"INPUT_OUTPUT_DIR": str(out), "GITHUB_OUTPUT": str(output_file), "GITHUB_STEP_SUMMARY": str(summary_file), "GITHUB_EVENT_NAME": "workflow_dispatch"}
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(ci_action.run_action(env), 0)
        outputs = dict(line.split("=", 1) for line in output_file.read_text().splitlines() if "=" in line)
        self.assertEqual(outputs["exit-code"], "1")
        self.assertIn("missing required inputs", summary_file.read_text())


class UploadSarifTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="artex-upload-sarif-unit-"))
        self.sarif = self.tmp / "findings.sarif"
        self.sarif.write_text('{"version":"2.1.0","runs":[]}')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_upload_success_payload_and_redaction(self):
        captured = {}
        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self): return b'{"id":"abc","url":"https://api.github.com/x"}'
        def fake_urlopen(req, timeout=60):
            captured["url"] = req.full_url
            captured["headers"] = dict(req.header_items())
            captured["body"] = json.loads(req.data.decode("utf-8"))
            return Response()
        out = io.StringIO()
        token = "ghs_SECRET_UPLOAD_TOKEN"
        with mock.patch.object(ci_upload_sarif.urllib.request, "urlopen", side_effect=fake_urlopen):
            with contextlib.redirect_stdout(out):
                code = ci_upload_sarif.upload({
                    "ARTEX_SARIF_FILE": str(self.sarif), "GITHUB_REPOSITORY": "owner/repo",
                    "GH_TOKEN": token, "GITHUB_SHA": "a" * 40, "GITHUB_REF": "refs/pull/1/merge",
                })
        self.assertEqual(code, 0)
        self.assertNotIn(token, out.getvalue())
        self.assertEqual(captured["url"], "https://api.github.com/repos/owner/repo/code-scanning/sarifs")
        self.assertIn("Bearer " + token, captured["headers"].get("Authorization", ""))
        self.assertEqual(captured["body"]["commit_sha"], "a" * 40)
        self.assertEqual(captured["body"]["ref"], "refs/pull/1/merge")
        self.assertEqual(captured["body"]["tool_name"], "ARTEX")
        self.assertEqual(json.loads(__import__("base64").b64decode(captured["body"]["sarif"])), {"version": "2.1.0", "runs": []})

    def test_upload_errors_fail_closed_without_token(self):
        class HttpError(urllib.error.HTTPError):
            pass
        token = "ghs_SECRET_UPLOAD_TOKEN"
        def fake_urlopen(req, timeout=60):
            raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", {}, io.BytesIO(f"denied token={token}".encode()))
        err = io.StringIO()
        with mock.patch.object(ci_upload_sarif.urllib.request, "urlopen", side_effect=fake_urlopen):
            with contextlib.redirect_stderr(err):
                code = ci_upload_sarif.upload({
                    "ARTEX_SARIF_FILE": str(self.sarif), "GITHUB_REPOSITORY": "owner/repo",
                    "GH_TOKEN": token, "GITHUB_SHA": "a" * 40, "GITHUB_REF": "refs/heads/main",
                })
        self.assertEqual(code, 1)
        self.assertNotIn(token, err.getvalue())
        self.assertIn("HTTP 403", err.getvalue())
        self.assertEqual(ci_upload_sarif.upload({"ARTEX_SARIF_FILE": str(self.tmp / "missing"), "GITHUB_REPOSITORY": "owner/repo", "GH_TOKEN": "x", "GITHUB_SHA": "a", "GITHUB_REF": "r"}), 1)


if __name__ == "__main__":
    unittest.main()
