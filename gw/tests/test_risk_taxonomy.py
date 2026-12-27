import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "gw"))
sys.path.insert(0, str(ROOT / "scripts"))
from gateway import export_formats, finding_lifecycle, risk_taxonomy
import artex_cli


def _valid_mapping():
    return {
        "status": "user_provided",
        "asvs": {"version": "5.0.0", "ids": ["v5.0.0-13.1.1"], "status": "suggested"},
        "wstg": {"version": "4.2", "ids": ["WSTG-INFO-05"], "status": "suggested"},
        "cwe": {"version": "4.16", "ids": ["CWE-200"], "status": "suggested"},
        "cvss": {"version": "4.0", "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", "status": "proposed"},
        "epss": {"score": 0.12, "percentile": 0.85, "date": "2026-12-23", "source": "fixture"},
        "kev": {"listed": False, "source": "fixture"},
        "notes": "Mapeamento revisado para priorização.",
    }


class RiskTaxonomyTests(unittest.TestCase):
    def test_catalog_versions_vectors_disclaimer_and_unmapped(self):
        health = risk_taxonomy.effective_mapping("artex/health-disclosure")
        self.assertEqual(health["schema_version"], "artex.risk-mapping/v1")
        self.assertEqual(health["status"], "proposed")
        self.assertEqual(health["asvs"]["version"], "5.0.0")
        self.assertEqual(health["wstg"]["version"], "4.2")
        self.assertEqual(health["cwe"]["version"], "4.16")
        self.assertEqual(health["cvss"]["version"], "4.0")
        self.assertTrue(health["cvss"]["vector"].startswith("CVSS:4.0/"))
        for metric in ("AV:N", "AC:L", "AT:N", "PR:N", "UI:N", "VC:L", "VI:N", "VA:N", "SC:N", "SI:N", "SA:N"):
            self.assertIn(metric, health["cvss"]["vector"])
        self.assertIn("não constitui certificação", health["disclaimer"])
        self.assertIn("cobertura completa", health["disclaimer"])
        self.assertEqual(health["framework_versions"], {"asvs": "5.0.0", "wstg": "4.2", "cwe": "4.16", "cvss": "4.0"})
        admin = risk_taxonomy.effective_mapping("artex/admin-exposure")
        self.assertIn("CWE-306", admin["cwe"]["ids"])
        self.assertIn("VC:H", admin["cvss"]["vector"])
        generic = risk_taxonomy.effective_mapping("artex/finding")
        self.assertEqual(generic["status"], "unmapped")
        self.assertEqual(generic["asvs"]["ids"], [])
        self.assertTrue(generic["cvss"]["vector"] == "")

    def test_mapping_validation_bounds_claims_redaction_and_merge(self):
        norm = risk_taxonomy.validate_mapping(_valid_mapping())
        self.assertEqual(norm["asvs"]["ids"], ["v5.0.0-13.1.1"])
        self.assertEqual(norm["cvss"]["vector"], _valid_mapping()["cvss"]["vector"])
        self.assertEqual(norm["epss"]["score"], 0.12)
        self.assertEqual(norm["kev"]["listed"], False)
        self.assertIn("não constitui certificação", norm["disclaimer"])
        merged = risk_taxonomy.effective_mapping("artex/health-disclosure", norm)
        self.assertEqual(merged["cwe"]["ids"], ["CWE-200"])
        self.assertEqual(merged["epss"]["percentile"], 0.85)
        self.assertEqual(merged["kev"]["listed"], False)
        self.assertEqual(merged["framework_versions"]["cvss"], "4.0")
        redacted = risk_taxonomy.validate_mapping({"notes": "contato user@example.com sk-abcdefghijklmnop"})
        self.assertNotIn("user@example.com", redacted["notes"])
        self.assertNotIn("sk-abcdefghijklmnop", redacted["notes"])
        for bad in (
            {"asvs": {"version": "4.0", "ids": ["v5.0.0-1.1.1"]}},
            {"asvs": {"version": "5.0.0", "ids": ["4.0.1"]}},
            {"wstg": {"version": "4.2", "ids": ["INFO-05"]}},
            {"cwe": {"version": "4.16", "ids": ["CWE-X"]}},
            {"cvss": {"version": "4.0", "vector": "CVSS:3.1/AV:N/AC:L"}},
            {"cvss": {"version": "4.0", "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N"}},
            {"cvss": {"version": "4.0", "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", "score": 11}},
            {"cvss": {"version": "4.0", "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", "score": True}},
            {"epss": {"score": 2.0}},
            {"epss": {"score": 0.1, "date": "2026/12/23"}},
            {"kev": {"listed": "yes"}},
            {"notes": "100% coverage certified"},
            {"limitations": ["full coverage guaranteed"]},
            {"unknown": 1},
            {"schema_version": "bad"},
        ):
            with self.assertRaises(risk_taxonomy.MappingError):
                risk_taxonomy.validate_mapping(bad)
        self.assertEqual(risk_taxonomy.validate_mapping({}), {})
        with self.assertRaises(risk_taxonomy.MappingError):
            risk_taxonomy.validate_cvss4_vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N/XX:Y")
        self.assertEqual(risk_taxonomy.mapping_for_finding({"finding_class": "artex/health-disclosure"})["asvs"]["ids"], health_ids := risk_taxonomy.effective_mapping("artex/health-disclosure")["asvs"]["ids"])
        self.assertEqual(risk_taxonomy.mapping_for_finding({"finding_class": "artex/health-disclosure", "risk_mapping": norm})["epss"]["score"], 0.12)

    def test_proof_strength_and_remediation_summary(self):
        self.assertEqual(risk_taxonomy.proof_strength(evidence=[])["level"], "none")
        weak = risk_taxonomy.proof_strength(evidence=[{"role": "proof", "verification_status": "unverified"}])
        self.assertEqual(weak["level"], "weak")
        moderate = risk_taxonomy.proof_strength(evidence=[{"role": "supporting", "verification_status": "verified"}])
        self.assertEqual(moderate["level"], "moderate")
        strong = risk_taxonomy.proof_strength(evidence=[
            {"role": "proof", "verification_status": "verified"},
            {"role": "verification", "verification_status": "verified"},
        ])
        self.assertEqual(strong["level"], "strong")
        self.assertEqual(strong["verified_evidence"], 2)
        self.assertEqual(strong["roles"]["verification"], 1)
        self.assertEqual(risk_taxonomy.proof_strength(evidence_count=1, verified_evidence_count=1, verification_status="verified")["level"], "strong")
        risk_finding = {
            "status": "risk_accepted", "verification_status": "verified",
            "risk_acceptance": {"owner": "sec", "justification": "janela", "compensation": "WAF", "expires_at": "2026-12-31T00:00:00Z"},
            "verification_recipe": {"schema": "artex.verification-recipe/v1"},
        }
        remediation = risk_taxonomy.remediation_summary(risk_finding)
        self.assertTrue(remediation["risk_accepted"])
        self.assertTrue(remediation["retest_available"])
        self.assertIn("reabre automaticamente", remediation["guidance"])
        fixed = risk_taxonomy.remediation_summary({"status": "fixed", "verification_status": "verified", "verification_recipe": {}}, retest={"outcome": "fixed"})
        self.assertTrue(fixed["fixed"])
        self.assertEqual(fixed["retest_outcome"], "fixed")
        self.assertIn("reteste verificada", fixed["guidance"])
        meta = risk_taxonomy.report_metadata()
        self.assertEqual(meta["framework_versions"]["asvs"], "5.0.0")
        self.assertIn("não constitui certificação", meta["disclaimer"])

    def test_sarif_export_carries_mapping_proof_remediation_and_disclaimer(self):
        finding = {
            "id": "1", "task_id": "task-1", "title": "Unauthenticated health endpoint discloses service information",
            "severity": "low", "status": "open", "verification_status": "verified",
            "fingerprint": "sha256:" + "a" * 64, "canonical_fingerprint": "sha256:" + "b" * 64,
            "rule_id": "artex/health-disclosure", "finding_class": "artex/health-disclosure",
            "path": "/api/health", "method": "GET", "parameter": "service", "asset": "health-endpoint",
            "evidence": [{"role": "proof", "verification_status": "verified"}],
        }
        doc = export_formats.sarif_from_findings([finding], task_id="task-1", project="proj-1", target_url="http://192.0.2.10:13000")
        export_formats.validate_sarif(doc)
        result = doc["runs"][0]["results"][0]
        artex_props = result["properties"]["artex"]
        mapping = artex_props["risk_mapping"]
        self.assertEqual(mapping["asvs"]["version"], "5.0.0")
        self.assertEqual(mapping["wstg"]["version"], "4.2")
        self.assertEqual(mapping["cwe"]["version"], "4.16")
        self.assertEqual(mapping["cvss"]["version"], "4.0")
        self.assertIn("CVSS:4.0/", mapping["cvss"]["vector"])
        self.assertEqual(artex_props["proof_strength"]["level"], "strong")
        self.assertIn("reteste", artex_props["remediation"]["guidance"].lower())
        self.assertIn("não constitui certificação", mapping["disclaimer"])
        dumped = json.dumps(doc)
        self.assertNotIn("100% coverage", dumped)
        self.assertNotIn("certified", dumped)
        custom = dict(finding, risk_mapping=_valid_mapping())
        doc2 = export_formats.sarif_from_findings([custom], task_id="task-1", project="proj-1", target_url="http://192.0.2.10:13000")
        result2 = doc2["runs"][0]["results"][0]
        self.assertEqual(result2["properties"]["artex"]["risk_mapping"]["epss"]["score"], 0.12)
        self.assertFalse(result2["properties"]["artex"]["risk_mapping"]["kev"]["listed"])

    def test_cli_mapping_and_finding_status_compensation_payloads(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        mapping_path = Path(tmp.name) / "mapping.json"
        mapping_path.write_text(json.dumps({"risk_mapping": _valid_mapping()}), encoding="utf-8")
        calls = []
        def fake_http(url, token, method, path, **kwargs):
            calls.append((url, token, method, path, kwargs))
            return 200, {}, {"finding": {"id": "7", "risk_mapping": _valid_mapping()}, "mapping": _valid_mapping(), "version": 2}
        out = Path(tmp.name) / "mapping-out.json"
        with mock.patch.object(artex_cli, "_http", side_effect=fake_http):
            code = artex_cli.main(["mapping", "--finding-id", "7", "--file", str(mapping_path), "--output", str(out), "--url", "http://control", "--token", "tok"])
        self.assertEqual(code, 0)
        post = calls[-1]
        self.assertEqual(post[2], "POST")
        self.assertEqual(post[3], "/control/evidence/findings/7/mapping")
        self.assertEqual(post[4]["body"]["risk_mapping"]["cwe"]["ids"], ["CWE-200"])
        self.assertTrue(out.is_file())
        self.assertIn("mapping", artex_cli.build_parser().format_help())
        expires = "2026-12-31T00:00:00Z"
        with mock.patch.object(artex_cli, "_http", side_effect=fake_http):
            code = artex_cli.main([
                "finding-status", "--finding-id", "7", "--status", "risk_accepted", "--owner", "sec",
                "--justification", "janela", "--compensation", "monitoramento", "--expires-at", expires,
                "--output", str(out), "--url", "http://control", "--token", "tok",
            ])
        self.assertEqual(code, 0)
        body = calls[-1][4]["body"]
        self.assertEqual(body["compensation"], "monitoramento")
        self.assertEqual(body["owner"], "sec")


class RiskTaxonomyContractTests(unittest.TestCase):
    def test_docs_roadmap_threat_openapi_and_smoke_contract(self):
        adr = (ROOT / "docs" / "adr" / "0020-risk-taxonomy.md").read_text(encoding="utf-8")
        design = (ROOT / "docs" / "design" / "risk-taxonomy.md").read_text(encoding="utf-8")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        roadmap = (ROOT / "docs" / "ROADMAP.md").read_text(encoding="utf-8")
        engine = (ROOT / "docs" / "engine.md").read_text(encoding="utf-8")
        ci = (ROOT / "docs" / "ci.md").read_text(encoding="utf-8")
        threat = (ROOT / "docs" / "security" / "threat-model.md").read_text(encoding="utf-8")
        ci_api = (ROOT / "docs" / "design" / "ci-cli-api.md").read_text(encoding="utf-8")
        exports = (ROOT / "docs" / "design" / "exports-sarif-ocsf.md").read_text(encoding="utf-8")
        lifecycle = (ROOT / "docs" / "design" / "finding-lifecycle.md").read_text(encoding="utf-8")
        spec = (ROOT / "docs" / "api" / "artex-control-v1.yaml").read_text(encoding="utf-8")
        smoke = (ROOT / "scripts" / "ci_cli_smoke.py").read_text(encoding="utf-8")
        for marker in ("ADR-0020", "ASVS", "5.0.0", "WSTG", "CWE", "CVSS", "4.0", "EPSS", "KEV", "risco aceito", "compensação", "reabertura", "não constitui certificação", "SAST/SCA", "limitações"):
            self.assertIn(marker, adr)
        for marker in (
            "gw/gateway/risk_taxonomy.py", "artex.risk-mapping/v1", "artex.risk-catalog/v1", "v5.0.0-",
            "WSTG-", "CWE-", "CVSS:4.0/", "EPSS/KEV", "proof_strength", "remediation", "compensação",
            "/control/evidence/findings/{id}/mapping", "reabre automaticamente", "R-21", "AC-21", "não constitui certificação",
        ):
            self.assertIn(marker, design)
        self.assertIn("0020-risk-taxonomy.md", readme)
        self.assertIn("risk-taxonomy.md", readme)
        self.assertIn("[#23] Mapeamento de padrões e risco: ASVS 5, WSTG, CWE, CVSS 4, EPSS/KEV (entregue)", roadmap)
        self.assertIn("#23", engine)
        self.assertIn("ADR-0020", engine)
        self.assertIn("risk_taxonomy.py", engine)
        self.assertIn("#23", ci)
        self.assertIn("taxonomy=ok", ci)
        self.assertIn("R-21", threat)
        self.assertIn("AC-21", threat)
        self.assertIn("risk-taxonomy.md", threat)
        self.assertIn("info.version=1.7.0", ci_api)
        self.assertIn("/control/evidence/findings/{id}/mapping", ci_api)
        self.assertIn("compensation", ci_api)
        self.assertIn("risk_mapping", ci_api)
        self.assertIn("risk_mapping", exports)
        self.assertIn("CVSS", exports)
        self.assertIn("compensation", lifecycle)
        self.assertIn("reabre", lifecycle)
        for marker in ("RiskMapping", "FindingMappingUpdate", "RiskTaxonomy", "ProofStrength", "Remediation", "compensation"):
            self.assertIn(marker, spec)
        for marker in ("taxonomy=ok", "risk_mapping", "CVSS:4.0/", "não constitui certificação", "risk_expired"):
            self.assertIn(marker, smoke)


if __name__ == "__main__":
    unittest.main()
