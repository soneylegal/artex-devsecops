import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "gw"))
sys.path.insert(0, str(ROOT / "scripts"))
from gateway import model_governance as mg, source_context as sc
import artex_cli
import ci_pipeline

FIXTURES = ROOT / "examples" / "source-aware"


class SourceContextParsingTests(unittest.TestCase):
    def test_unified_diff_metadata_only_route_hints_and_bounds(self):
        patch = (FIXTURES / "pr.diff").read_text(encoding="utf-8")
        parsed = sc.parse_unified_diff(patch)
        self.assertEqual(parsed["changed_files"], ["app/claims/page.js", "package-lock.json"])
        self.assertEqual(parsed["files_count"], 2)
        self.assertGreaterEqual(parsed["added_lines"], 3)
        self.assertGreaterEqual(parsed["removed_lines"], 1)
        self.assertRegex(parsed["patch_sha256"], r"^sha256:[0-9a-f]{64}$")
        dumped = json.dumps(parsed)
        self.assertNotIn("SOURCE_CODE_SENTINEL_22", dumped)
        self.assertNotIn("return <main>", dumped)
        hinted = (
            "diff --git a/src/app.js b/src/app.js\n--- a/src/app.js\n+++ b/src/app.js\n"
            "@@ -1 +1 @@\n+app.get(\"/api/orders\", handler);\n+const route = \"/internal/export\";\n"
        )
        parsed_hint = sc.parse_unified_diff(hinted)
        self.assertIn("/api/orders", parsed_hint["route_hints"])
        self.assertIn("/internal/export", parsed_hint["route_hints"])
        self.assertNotIn("handler", json.dumps(parsed_hint))
        with self.assertRaises(sc.SourceContextError):
            sc.parse_unified_diff("not a diff")
        with self.assertRaises(sc.SourceContextError):
            sc.parse_unified_diff("x" * (sc.MAX_DIFF_BYTES + 1))
        binary = "diff --git a/img.png b/img.png\nBinary files a/img.png and b/img.png differ\n"
        self.assertEqual(sc.parse_unified_diff(binary)["binary_files"], 1)
        with self.assertRaises(sc.SourceContextError):
            sc.normalize_changed_files(["../etc/passwd"])
        with self.assertRaises(sc.SourceContextError):
            sc.normalize_changed_files(["/abs/path"])
        with self.assertRaises(sc.SourceContextError):
            sc.normalize_changed_files(["bad\\path"])

    def test_openapi_yaml_json_refs_swagger_and_privacy(self):
        text = (FIXTURES / "openapi.yaml").read_text(encoding="utf-8")
        parsed = sc.parse_openapi(text)
        self.assertTrue(parsed["provided"])
        self.assertEqual(parsed["source_type"], "openapi")
        self.assertEqual(parsed["version"], "3.0.3")
        self.assertEqual(parsed["title"], "Source-aware Example API")
        self.assertEqual(parsed["paths_count"], 3)
        self.assertEqual(parsed["operations_count"], 3)
        claims = next(op for op in parsed["matched_operations"] if op["path"] == "/claims")
        self.assertEqual(claims["method"], "GET")
        self.assertEqual(claims["operation_id"], "listClaims")
        params = {(p["name"], p["in"], p["type"]) for p in claims["parameters"]}
        self.assertIn(("claim_id", "query", "string"), params)
        self.assertIn(("limit", "query", "integer"), params)
        dumped = json.dumps(parsed)
        for sentinel in ("SECRET_DESCRIPTION_SENTINEL_22", "SECRET_EXAMPLE_SENTINEL_22"):
            self.assertNotIn(sentinel, dumped)
        spec = {
            "openapi": "3.0.1",
            "info": {"title": "Refs"},
            "components": {
                "parameters": {
                    "Trace": {"name": "X-Trace", "in": "header", "required": False, "schema": {"type": "string"}},
                }
            },
            "paths": {
                "/items/{item_id}": {
                    "parameters": [{"$ref": "#/components/parameters/Trace"}],
                    "get": {
                        "operationId": "getItem",
                        "parameters": [
                            {"name": "item_id", "in": "path", "required": True, "schema": {"type": "string"}},
                            {"name": "ignored", "in": "body", "schema": {"type": "string"}},
                        ],
                    },
                }
            },
        }
        refs = sc.parse_openapi(json.dumps(spec))
        self.assertEqual({p["name"] for p in refs["matched_operations"][0]["parameters"]}, {"item_id", "X-Trace"})
        swagger = {
            "swagger": "2.0", "info": {"title": "Swagger"},
            "paths": {"/health": {"get": {"parameters": [{"name": "q", "in": "query", "type": "string"}]}}},
        }
        parsed_swagger = sc.parse_openapi(json.dumps(swagger))
        self.assertEqual(parsed_swagger["source_type"], "swagger")
        self.assertEqual(parsed_swagger["matched_operations"][0]["path"], "/health")
        for bad in (
            {"paths": {}},
            {"openapi": "3.0.0", "paths": {}},
            {"openapi": "3.0.0", "paths": {"../bad": {"get": {}}}},
            "not: [valid",
        ):
            with self.assertRaises(sc.SourceContextError):
                sc.parse_openapi(bad)
        with self.assertRaises(sc.SourceContextError):
            sc.parse_openapi("x" * (sc.MAX_OPENAPI_BYTES + 1))

    def test_cyclonedx_prioritizes_components_without_properties(self):
        sbom = json.loads((FIXTURES / "sbom.cdx.json").read_text(encoding="utf-8"))
        parsed = sc.parse_cyclonedx(sbom, changed_files=["app/claims/page.js", "package-lock.json"])
        self.assertEqual(parsed["component_count"], 3)
        by_name = {item["name"]: item for item in parsed["prioritized_components"]}
        self.assertEqual(by_name["claims"]["priority"], "high")
        self.assertEqual(by_name["claims"]["reason"], "name_match")
        self.assertEqual(by_name["next"]["priority"], "medium")
        self.assertEqual(by_name["next"]["reason"], "changed_manifest")
        self.assertEqual(by_name["react"]["priority"], "low")
        dumped = json.dumps(parsed)
        for sentinel in ("SECRET_SBOM_DESCRIPTION_SENTINEL_22", "SECRET_SBOM_PROPERTY_SENTINEL_22"):
            self.assertNotIn(sentinel, dumped)
        with self.assertRaises(sc.SourceContextError):
            sc.parse_cyclonedx({"bomFormat": "SPDX", "components": []})
        with self.assertRaises(sc.SourceContextError):
            sc.parse_cyclonedx("not-json")
        with self.assertRaises(sc.SourceContextError):
            sc.parse_cyclonedx({"bomFormat": "CycloneDX", "components": [{"name": "x"}] * (sc.MAX_SBOM_COMPONENTS + 1)})

    def test_build_validation_coverage_llm_context_and_contract_mode(self):
        diff = (FIXTURES / "pr.diff").read_text(encoding="utf-8")
        openapi = (FIXTURES / "openapi.yaml").read_text(encoding="utf-8")
        sbom = json.loads((FIXTURES / "sbom.cdx.json").read_text(encoding="utf-8"))
        context = sc.build_source_context(diff_patch=diff, openapi=openapi, sbom=sbom)
        self.assertEqual(context["schema_version"], "artex.source-context/v1")
        self.assertTrue(context["enabled"])
        self.assertTrue(context["diff_provided"])
        self.assertEqual(context["changed_files"], ["app/claims/page.js", "package-lock.json"])
        self.assertEqual(context["mapped_paths"], ["/claims"])
        self.assertEqual(len(context["matched_operations"] if "matched_operations" in context else context["openapi"]["matched_operations"]), 1)
        justification = context["scope_justification"]
        self.assertEqual(justification[0]["path"], "/claims")
        self.assertEqual(justification[0]["method"], "GET")
        self.assertIn("app/claims/page.js", justification[0]["files"])
        self.assertIn("openapi:GET /claims", justification[0]["contracts"])
        self.assertEqual([p["name"] for p in justification[0]["parameters"]], ["claim_id", "limit"])
        llm = context["llm_context"]
        self.assertEqual(llm["schema_version"], "artex.llm-source-context/v1")
        self.assertFalse(llm["privacy"]["source_code_included"])
        self.assertFalse(llm["privacy"]["raw_diff_included"])
        self.assertFalse(llm["privacy"]["openapi_descriptions_included"])
        self.assertLessEqual(context["llm_context_chars"], sc.MAX_LLM_CONTEXT_CHARS)
        dumped = json.dumps(context)
        for sentinel in (
            "SOURCE_CODE_SENTINEL_22", "SECRET_DESCRIPTION_SENTINEL_22", "SECRET_EXAMPLE_SENTINEL_22",
            "SECRET_SBOM_DESCRIPTION_SENTINEL_22", "SECRET_SBOM_PROPERTY_SENTINEL_22",
        ):
            self.assertNotIn(sentinel, dumped)
        validated = sc.validate_source_context(context)
        self.assertEqual(validated["changed_files"], context["changed_files"])
        self.assertEqual(validated["mapped_paths"], context["mapped_paths"])
        self.assertEqual(validated["scope_justification"], context["scope_justification"])
        self.assertEqual(validated["llm_context"], context["llm_context"])
        self.assertEqual(validated["coverage"]["probed"], 0)
        with self.assertRaises(sc.SourceContextError):
            sc.validate_source_context({**context, "schema_version": "bad"})
        allowed = [{"path": "/claims", "method": "GET"}]
        skipped = [{"path": "/api/health", "method": "GET", "outcome": "skipped_by_diff"}]
        covered = sc.compute_coverage(context, allowed, skipped)
        self.assertEqual(covered["coverage"]["probed"], 1)
        self.assertEqual(covered["coverage"]["changed_endpoints"], 1)
        self.assertEqual(covered["coverage"]["coverage_ratio"], 1.0)
        self.assertEqual(covered["coverage"]["probed_paths"], ["/claims"])
        self.assertEqual(covered["coverage"]["skipped_by_diff"], 1)
        contract_only = sc.build_source_context(openapi=openapi)
        self.assertFalse(contract_only["diff_provided"])
        self.assertEqual([route["path"] for route in contract_only["prioritized_routes"]], ["/admin", "/api/health", "/claims"])
        self.assertTrue(all(route["justification"]["files"] == [] for route in contract_only["prioritized_routes"]))
        huge_files = [f"app/route{i}/page.js" for i in range(400)]
        huge_openapi = {
            "openapi": "3.0.0", "paths": {
                f"/route{i}": {"get": {"operationId": f"op{i}", "parameters": [{"name": "q", "in": "query", "schema": {"type": "string"}}]}}
                for i in range(200)
            },
        }
        huge = sc.build_source_context(diff_files=huge_files, openapi=huge_openapi)
        self.assertLessEqual(huge["llm_context_chars"], sc.MAX_LLM_CONTEXT_CHARS)
        self.assertTrue(huge["llm_context"].get("truncated"))
        dynamic = sc.build_source_context(diff_files=["app/quotes/[id]/page.js"], openapi=openapi)
        self.assertEqual(dynamic["mapped_paths"], ["/quotes/[id]"])
        self.assertEqual(dynamic["scope_justification"][0]["path"], "/quotes/[id]")

    def test_llm_context_and_gateway_policy_never_send_source_to_unapproved_provider(self):
        diff = (FIXTURES / "pr.diff").read_text(encoding="utf-8")
        context = sc.build_source_context(diff_patch=diff)
        self.assertNotIn("SOURCE_CODE_SENTINEL_22", json.dumps(context["llm_context"]))
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        key = Path(tmp.name) / "remote.key"
        key.write_text("remote-key\n", encoding="utf-8")
        profiles = mg.load_profiles({"ARTEX_GATEWAY_PROFILES": json.dumps([
            {"name": "remote", "provider": "openai", "base_url": "http://127.0.0.1:9/v1", "model": "m", "api_key_file": str(key), "approved": True, "allowed_classifications": ["public", "internal"]},
            {"name": "local", "provider": "ollama", "base_url": "http://127.0.0.1:8/v1", "model": "m", "local": True},
        ])})
        policy = mg.load_policy({"ARTEX_GATEWAY_POLICY": json.dumps({"classes": {"confidential": {"local_only": True}}, "default_profiles": ["remote", "local"]})})
        route_ctx = policy.resolve_context(classification="confidential")
        candidates = mg.route_candidates(policy, profiles, route_ctx, "m")
        self.assertEqual([candidate.profile.name for candidate in candidates], ["local"])
        self.assertNotIn("remote", [candidate.profile.name for candidate in candidates])
        self.assertIn("llm_context", context)
        self.assertNotIn("SOURCE_CODE_SENTINEL_22", json.dumps(context["llm_context"]))

    def test_git_diff_collection(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        repo = Path(tmp.name) / "repo"
        repo.mkdir()
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.test", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.test")
        def git(*args):
            return subprocess.run(["git", "-C", str(repo)] + list(args), capture_output=True, text=True, check=True, env=env)
        git("init", "-q")
        (repo / "app" / "claims").mkdir(parents=True)
        (repo / "app/claims/page.js").write_text("old\n", encoding="utf-8")
        git("add", ".")
        git("commit", "-q", "-m", "base")
        base = git("rev-parse", "HEAD").stdout.strip()
        (repo / "app/claims/page.js").write_text("new SOURCE_CODE_SENTINEL_22\n", encoding="utf-8")
        git("add", ".")
        git("commit", "-q", "-m", "head")
        files, patch = sc.collect_git_diff(repo, base, "HEAD")
        self.assertEqual(files, ["app/claims/page.js"])
        parsed = sc.parse_unified_diff(patch)
        self.assertEqual(parsed["changed_files"], ["app/claims/page.js"])
        with self.assertRaises(sc.SourceContextError):
            sc.collect_git_diff(repo, "--bad-ref", "HEAD")
        with self.assertRaises(sc.SourceContextError):
            sc.collect_git_diff(repo, "no-such-ref", "HEAD")


class SourceContextCliAndPipelineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="artex-source-cli-"))
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))

    def test_cli_scan_builds_minimal_source_context_payload(self):
        policy = {"apiVersion": "artex.dev/v1", "kind": "ScopePolicy"}
        policy_path = self.tmp / "policy.yaml"
        policy_path.write_text(json.dumps(policy), encoding="utf-8")
        calls = []
        def fake_http(url, token, method, path, **kwargs):
            calls.append((url, token, method, path, kwargs))
            scan = {"id": "scn-0123456789abcdef", "status": "completed", "mode": "quick", "idempotent_replay": False}
            if method == "POST":
                return 201, {}, dict(scan)
            report = {
                "schema_version": "artex.scan-report/v1", "scan_id": scan["id"], "status": "completed",
                "mode": "quick", "exit_code": 0, "summary": {"findings_count": 0}, "bundle_available": False,
                "source_context": sc.build_source_context(diff_patch=(FIXTURES / "pr.diff").read_text()),
            }
            return 200, {}, report
        out = self.tmp / "report.json"
        with mock.patch.object(artex_cli, "_http", side_effect=fake_http), mock.patch.object(artex_cli, "load_policy_document", return_value=policy):
            code = artex_cli.main([
                "scan", "--policy", str(policy_path), "--target", "http://192.0.2.10:13000",
                "--diff-patch-file", str(FIXTURES / "pr.diff"),
                "--openapi-file", str(FIXTURES / "openapi.yaml"),
                "--sbom-file", str(FIXTURES / "sbom.cdx.json"),
                "--output", str(out), "--url", "http://control", "--token", "tok",
            ])
        self.assertEqual(code, 0)
        post = [call for call in calls if call[2] == "POST"][0]
        payload = post[4]["body"]
        self.assertIn("source_context", payload)
        self.assertNotIn("diff_files", payload)
        ctx = payload["source_context"]
        self.assertEqual(ctx["changed_files"], ["app/claims/page.js", "package-lock.json"])
        self.assertIn("openapi:GET /claims", ctx["scope_justification"][0]["contracts"])
        dumped = json.dumps(payload)
        for sentinel in ("SOURCE_CODE_SENTINEL_22", "SECRET_DESCRIPTION_SENTINEL_22", "SECRET_SBOM_PROPERTY_SENTINEL_22"):
            self.assertNotIn(sentinel, dumped)
        self.assertNotIn("diff_patch", payload)
        self.assertEqual(ctx["llm_context"]["privacy"]["source_code_included"], False)

    def test_cli_rejects_invalid_context_and_pipeline_writes_source_context_artifact(self):
        policy_path = self.tmp / "policy.yaml"
        policy_path.write_text("{}", encoding="utf-8")
        bad_openapi = self.tmp / "bad.yaml"
        bad_openapi.write_text("not: [valid", encoding="utf-8")
        with mock.patch.object(artex_cli, "load_policy_document", return_value={}):
            code = artex_cli.main([
                "scan", "--policy", str(policy_path), "--target", "http://192.0.2.10:13000",
                "--openapi-file", str(bad_openapi), "--url", "http://control", "--token", "tok",
            ])
        self.assertEqual(code, 2)
        ctx = sc.build_source_context(diff_patch=(FIXTURES / "pr.diff").read_text(), openapi=(FIXTURES / "openapi.yaml").read_text())
        report = {
            "schema_version": "artex.scan-report/v1", "scan_id": "scn-0123456789abcdef", "task_id": "scn-0123456789abcdef",
            "status": "completed", "exit_code": 0, "mode": "quick", "target_url": "http://192.0.2.10:13000",
            "policy_digest": "sha256:" + "a" * 64, "scope_digest": "sha256:" + "a" * 64, "fail_on": "none",
            "probes": [], "findings": [], "summary": {"findings_count": 0, "by_severity": {}, "fail_on": "none", "gate_failed": False},
            "links": {}, "diff_scope": {"enabled": True, "changed_files_count": 2, "mapped_paths": ["/claims"]},
            "source_context": sc.compute_coverage(ctx, [{"path": "/claims", "method": "GET"}], [{"path": "/api/health", "method": "GET", "outcome": "skipped_by_diff"}]),
        }
        def fake_cli(args, *, token, env_extra=None, timeout=180):
            output = Path(args[args.index("--output") + 1])
            if args[0] == "scan":
                output.write_text(json.dumps(report), encoding="utf-8")
                return 0, json.dumps({"scan_id": report["scan_id"]}) + "\n", ""
            if args[0] == "export" and "sarif" in args:
                output.write_text('{"version":"2.1.0","runs":[]}', encoding="utf-8")
            elif args[0] == "export" and "ocsf" in args:
                output.write_text('{"class_uid":6003}\n', encoding="utf-8")
            elif args[0] == "report":
                output.write_text("# report\n", encoding="utf-8")
            return 0, "", ""
        out = self.tmp / "out"
        with mock.patch.dict(os.environ, {"ARTEX_CONTROL_TOKEN": "tok-SOURCE-PIPE"}, clear=False), mock.patch.object(ci_pipeline, "_run_cli", side_effect=fake_cli):
            code = ci_pipeline.run_pipeline([
                "--control-url", "http://control", "--policy", str(policy_path), "--target", "http://192.0.2.10:13000",
                "--mode", "quick", "--fail-on", "none", "--output-dir", str(out),
                "--diff-patch-file", str(FIXTURES / "pr.diff"), "--openapi-file", str(FIXTURES / "openapi.yaml"),
                "--sbom-file", str(FIXTURES / "sbom.cdx.json"), "--no-print",
            ])
        self.assertEqual(code, 0)
        source_artifact = json.loads((out / "source-context.json").read_text(encoding="utf-8"))
        self.assertEqual(source_artifact["schema_version"], "artex.llm-source-context/v1")
        self.assertFalse(source_artifact["privacy"]["source_code_included"])
        self.assertNotIn("SOURCE_CODE_SENTINEL_22", (out / "source-context.json").read_text())
        artifacts = json.loads((out / "artifacts.json").read_text())
        self.assertIn("source-context.json", artifacts["artifacts"])
        summary = (out / "summary.md").read_text()
        self.assertIn("Source context", summary)
        self.assertIn("Scope justification", summary)
        self.assertIn("source_code_included=false", summary)




class SourceContextContractTests(unittest.TestCase):
    def test_docs_fixtures_action_templates_openapi_and_smoke_contract(self):
        root = ROOT
        adr = (root / "docs" / "adr" / "0019-source-aware-context.md").read_text(encoding="utf-8")
        design = (root / "docs" / "design" / "source-aware-context.md").read_text(encoding="utf-8")
        readme = (root / "README.md").read_text(encoding="utf-8")
        roadmap = (root / "docs" / "ROADMAP.md").read_text(encoding="utf-8")
        engine = (root / "docs" / "engine.md").read_text(encoding="utf-8")
        ci = (root / "docs" / "ci.md").read_text(encoding="utf-8")
        threat = (root / "docs" / "security" / "threat-model.md").read_text(encoding="utf-8")
        ci_api = (root / "docs" / "design" / "ci-cli-api.md").read_text(encoding="utf-8")
        ci_integrations = (root / "docs" / "design" / "ci-integrations.md").read_text(encoding="utf-8")
        action = (root / "action.yml").read_text(encoding="utf-8")
        gitlab = (root / "ci" / "gitlab" / "artex-scan.yml").read_text(encoding="utf-8")
        jenkins = (root / "examples" / "ci" / "jenkins" / "Jenkinsfile").read_text(encoding="utf-8")
        smoke = (root / "scripts" / "ci_cli_smoke.py").read_text(encoding="utf-8")
        spec = (root / "docs" / "api" / "artex-control-v1.yaml").read_text(encoding="utf-8")
        examples_readme = (root / "examples" / "source-aware" / "README.md").read_text(encoding="utf-8")
        for marker in ("ADR-0019", "diff", "patch", "OpenAPI/Swagger", "CycloneDX", "SBOM", "llm_context", "source_code_included=false", "não substitui", "SAST/SCA", "coverage", "scope_justification", "fail-closed", "limitações"):
            self.assertIn(marker, adr)
        for marker in (
            "gw/gateway/source_context.py", "artex.source-context/v1", "artex.llm-source-context/v1",
            "SOURCE_CODE_SENTINEL_22", "diff_patch", "source_context", "scope_justification", "coverage",
            "--diff-patch-file", "--openapi-file", "--sbom-file", "--diff-base", "source-context.json",
            "1.7.0", "SAST/SCA", "CycloneDX JSON", "R-20", "AC-20",
        ):
            self.assertIn(marker, design)
        self.assertIn("0019-source-aware-context.md", readme)
        self.assertIn("source-aware-context.md", readme)
        self.assertIn("examples/source-aware/", readme)
        self.assertIn("[#22] Contexto source-aware: diff de PR, OpenAPI/Swagger e SBOM (entregue)", roadmap)
        self.assertIn("Fase 3 concluída", roadmap)
        self.assertIn("#22", engine)
        self.assertIn("ADR-0019", engine)
        self.assertIn("source_context.py", engine)
        self.assertIn("#22", ci)
        self.assertIn("source=ok", ci)
        self.assertIn("R-20", threat)
        self.assertIn("AC-20", threat)
        self.assertIn("source-aware-context.md", threat)
        self.assertIn("info.version=1.7.0", ci_api)
        self.assertIn("diff_patch", ci_api)
        self.assertIn("source_context", ci_api)
        self.assertIn("source-aware-context.md", ci_api)
        for marker in ("diff-patch-file", "openapi-file", "sbom-file", "source-context-file", "source-context-routes", "source-context-coverage"):
            self.assertIn(marker, action)
        for marker in ("diff-patch-file", "openapi-file", "sbom-file"):
            self.assertIn(marker, ci_integrations)
        self.assertIn("ARTEX_DIFF_PATCH_FILE", gitlab)
        self.assertIn("ARTEX_OPENAPI_FILE", gitlab)
        self.assertIn("ARTEX_SBOM_FILE", gitlab)
        self.assertIn("ARTEX_DIFF_PATCH_FILE", jenkins)
        self.assertIn("ARTEX_OPENAPI_FILE", jenkins)
        self.assertIn("ARTEX_SBOM_FILE", jenkins)
        for marker in ("source=ok", "source-context.json", "SOURCE_CODE_SENTINEL_22", "--diff-patch-file", "--openapi-file", "--sbom-file"):
            self.assertIn(marker, smoke)
        for marker in ("SourceContext", "diff_patch", "source_context", "version: 1.7.0"):
            self.assertIn(marker, spec)
        for marker in ("SOURCE_CODE_SENTINEL_22", "diff-patch-file", "openapi-file", "sbom-file", "source-context.json"):
            self.assertIn(marker, examples_readme)
        self.assertTrue((root / "examples" / "source-aware" / "pr.diff").is_file())
        self.assertTrue((root / "examples" / "source-aware" / "openapi.yaml").is_file())
        self.assertTrue((root / "examples" / "source-aware" / "sbom.cdx.json").is_file())
if __name__ == "__main__":
    unittest.main()
