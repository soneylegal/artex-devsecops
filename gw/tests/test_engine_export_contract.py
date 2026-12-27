import json
import os
import sys
import unittest
from pathlib import Path

import yaml
from openapi_spec_validator import validate

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "gw"))
sys.path.insert(0, str(ROOT / "scripts"))
from gateway import control_policy, export_formats
import artex_cli
import control_plane_cli

SPEC_PATH = ROOT / "docs" / "api" / "artex-control-v1.yaml"
CLI_PATH = ROOT / "scripts" / "artex_cli.py"
SMOKE_PATH = ROOT / "scripts" / "ci_cli_smoke.py"
CI_PATH = ROOT / ".github" / "workflows" / "ci.yml"
SARIF_SCHEMA = ROOT / "schemas" / "sarif-2.1.0.schema.json"
OCSF_PROFILE = ROOT / "schemas" / "ocsf-1.10-artex-profile.schema.json"
OCSF_DIR = ROOT / "schemas" / "ocsf-1.10"


class ExportContractTests(unittest.TestCase):
    def test_vendored_sarif_and_ocsf_schemas_and_official_alignment(self):
        sarif = json.loads(SARIF_SCHEMA.read_text(encoding="utf-8"))
        self.assertEqual(sarif["$schema"], "http://json-schema.org/draft-07/schema#")
        self.assertIn("properties", sarif)
        export_formats._jsonschema().validators.validator_for(sarif).check_schema(sarif)
        profile = json.loads(OCSF_PROFILE.read_text(encoding="utf-8"))
        export_formats._jsonschema().Draft202012Validator.check_schema(profile)
        self.assertEqual(profile["properties"]["class_uid"]["const"], 6003)
        self.assertEqual(profile["properties"]["category_uid"]["const"], 6)
        self.assertEqual(profile["properties"]["metadata"]["properties"]["version"]["const"], "1.10.0")
        version = json.loads((OCSF_DIR / "version.json").read_text(encoding="utf-8"))
        self.assertEqual(version["version"], "1.10.0")
        source = (OCSF_DIR / "SOURCE.md").read_text(encoding="utf-8")
        self.assertIn("2d209039d9c476ab76e83fb58b6f99374d40a994", source)
        self.assertIn("1.10.0", source)
        categories = json.loads((OCSF_DIR / "categories.json").read_text(encoding="utf-8"))
        self.assertEqual(categories["attributes"]["application"]["uid"], 6)
        api = json.loads((OCSF_DIR / "events" / "application" / "api_activity.json").read_text(encoding="utf-8"))
        self.assertEqual(api["uid"], 3)
        self.assertEqual(api["name"], "api_activity")
        self.assertEqual(api["caption"], "API Activity")
        self.assertTrue((OCSF_DIR / "profiles" / "security_control.json").is_file())
        self.assertTrue((OCSF_DIR / "LICENSE").is_file())
        for name in ("metadata", "api", "http_request", "http_response", "network_endpoint", "actor", "user", "url", "product"):
            self.assertTrue((OCSF_DIR / "objects" / f"{name}.json").is_file(), name)

    def test_examples_and_generated_outputs_validate(self):
        sarif = json.loads((ROOT / "examples" / "exports" / "sample.sarif.json").read_text(encoding="utf-8"))
        export_formats.validate_sarif(sarif)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertTrue(sarif["runs"][0]["results"])
        ocsf_lines = (ROOT / "examples" / "exports" / "sample.ocsf.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertTrue(ocsf_lines)
        for line in ocsf_lines:
            event = json.loads(line)
            export_formats.validate_ocsf_event(event)
            self.assertEqual(event["class_uid"], 6003)
            self.assertEqual(event["metadata"]["version"], "1.10.0")
        text = (ROOT / "examples" / "exports" / "sample.sarif.json").read_text(encoding="utf-8") + "\n".join(ocsf_lines)
        for marker in ("Authorization", "Bearer ", "cookie", "Set-Cookie", "token=", "artx_svc_"):
            self.assertNotIn(marker, text)
        for path in (ROOT / "examples" / "exports" / "sample.sarif.json", ROOT / "examples" / "exports" / "sample.ocsf.jsonl"):
            self.assertNotIn("BEGIN PRIVATE KEY", path.read_text(encoding="utf-8"))

    def test_openapi_export_paths_version_and_cli_commands(self):
        spec = yaml.safe_load(SPEC_PATH.read_text(encoding="utf-8"))
        validate(spec)
        self.assertEqual(spec["info"]["version"], "1.7.0")
        for path in ("/control/scans/{scan_id}/export", "/control/evidence/export", "/control/audit/export"):
            self.assertIn(path, spec["paths"])
        examples = {
            "/control/scans/{scan_id}/export": "/control/scans/scn-0123456789abcdef/export",
            "/control/evidence/export": "/control/evidence/export",
            "/control/audit/export": "/control/audit/export",
        }
        for path, concrete in examples.items():
            for method in spec["paths"][path]:
                if method.lower() in ("get", "post"):
                    self.assertIsNotNone(control_policy.classify_control_request(method.upper(), concrete), path)
        self.assertEqual(control_policy.classify_control_request("GET", "/control/scans/scn-0123456789abcdef/export"), "tasks:read")
        self.assertEqual(control_policy.classify_control_request("GET", "/control/evidence/export"), "tasks:read")
        self.assertEqual(control_policy.classify_control_request("GET", "/control/audit/export"), "audit:read")
        cli_text = CLI_PATH.read_text(encoding="utf-8")
        for marker in ('"export"', '"sarif"', '"ocsf"', "--scan-id", "--input", "--anchor", "--source"):
            self.assertIn(marker, cli_text)
        help_text = artex_cli.build_parser().format_help()
        self.assertIn("export", help_text)
        parser = artex_cli.build_parser()
        args = parser.parse_args(["export", "--format", "sarif", "--scan-id", "scn-0123456789abcdef"])
        self.assertEqual(args.func, artex_cli.cmd_export)
        control_cli_text = (ROOT / "scripts" / "control_plane_cli.py").read_text(encoding="utf-8")
        self.assertIn('"ocsf"', control_cli_text)
        audit_text = (ROOT / "gw" / "gateway" / "audit_ledger.py").read_text(encoding="utf-8")
        self.assertIn('"ocsf"', audit_text)
        control_text = (ROOT / "gw" / "gateway" / "control_plane.py").read_text(encoding="utf-8")
        for marker in ("scan.export", "evidence.export", "export_formats.render_sarif_json", "export_formats.render_ocsf_jsonl"):
            self.assertIn(marker, control_text)

    def test_smoke_ci_and_docs_contract(self):
        smoke = SMOKE_PATH.read_text(encoding="utf-8")
        for marker in ("sarif=valid", "ocsf=valid", "fingerprints=stable", "export_formats.validate_sarif", "export_formats.validate_ocsf_event", "audit-export", "tampered-egress.jsonl"):
            self.assertIn(marker, smoke)
        ci_text = CI_PATH.read_text(encoding="utf-8")
        self.assertIn("scripts/ci_cli_smoke.py", ci_text)
        adr = (ROOT / "docs" / "adr" / "0012-sarif-ocsf-export.md").read_text(encoding="utf-8")
        design = (ROOT / "docs" / "design" / "exports-sarif-ocsf.md").read_text(encoding="utf-8")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        roadmap = (ROOT / "docs" / "ROADMAP.md").read_text(encoding="utf-8")
        engine = (ROOT / "docs" / "engine.md").read_text(encoding="utf-8")
        ci = (ROOT / "docs" / "ci.md").read_text(encoding="utf-8")
        threat = (ROOT / "docs" / "security" / "threat-model.md").read_text(encoding="utf-8")
        evidence = (ROOT / "docs" / "design" / "evidence-bundle.md").read_text(encoding="utf-8")
        ci_design = (ROOT / "docs" / "design" / "ci-cli-api.md").read_text(encoding="utf-8")
        ledger = (ROOT / "docs" / "design" / "audit-ledger.md").read_text(encoding="utf-8")
        self.assertIn("ADR-0012", adr)
        self.assertIn("SARIF 2.1.0", adr)
        self.assertIn("OCSF 1.10", adr)
        self.assertIn("artexFindingFingerprint/v1", design)
        self.assertIn("security_control", design)
        self.assertIn("codeql-action/upload-sarif", design)
        self.assertIn("logicalLocations", design)
        self.assertIn("SAST", design)
        self.assertIn("0012-sarif-ocsf-export.md", readme)
        self.assertIn("exports-sarif-ocsf.md", readme)
        self.assertIn("[#15] Export SARIF 2.1.0 e OCSF 1.10 (entregue)", roadmap)
        self.assertIn("#15", engine)
        self.assertIn("export --format sarif", engine)
        self.assertIn("#15", ci)
        self.assertIn("#15", threat)
        self.assertIn("exports-sarif-ocsf.md", evidence)
        self.assertIn("exports-sarif-ocsf.md", ci_design)
        self.assertIn("OCSF", ledger)


if __name__ == "__main__":
    unittest.main()
