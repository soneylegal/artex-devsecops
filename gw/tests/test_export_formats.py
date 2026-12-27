import json
import os
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "gw"))
sys.path.insert(0, str(ROOT / "scripts"))
from gateway import audit_ledger, export_formats
import artex_cli


def _report(scan_id="scn-0123456789abcdef", target="http://192.0.2.10:13000", status="completed"):
    return {
        "schema_version": "artex.scan-report/v1",
        "scan_id": scan_id,
        "task_id": scan_id,
        "status": status,
        "mode": "quick",
        "target_url": target,
        "project": "ci-project",
        "policy_digest": "sha256:" + "a" * 64,
        "scope_digest": "sha256:" + "a" * 64,
        "fail_on": "low",
        "created_at": "2026-12-22T18:00:00Z",
        "finished_at": "2026-12-22T18:00:01Z",
        "findings": [
            {
                "id": "1",
                "title": "Unauthenticated health endpoint discloses service information",
                "severity": "low",
                "verification_status": "unverified",
                "fingerprint": "sha256:" + "b" * 64,
                "description": "Unauthenticated GET /api/health returned metadata Authorization: Bearer SECRET_SARIF",
                "links": {"self": "/control/evidence/findings/1", "evidence": "/control/evidence/findings/1"},
            },
            {
                "id": "2",
                "title": "Administrative console accessible without authentication",
                "severity": "critical",
                "verification_status": "verified",
                "fingerprint": "sha256:" + "c" * 64,
                "description": "Admin console exposed",
                "links": {"self": "/control/evidence/findings/2"},
            },
        ],
    }


def _event(event_type="egress_decision", **overrides):
    event = {
        "schema_version": "artex.audit/v1",
        "event_type": event_type,
        "seq": 1,
        "ts": "2026-12-22T18:00:00.000000Z",
        "ledger_id": "task-1",
        "task_id": "task-1",
        "run_id": "run-1",
        "actor": "agent",
        "tool": "curl",
        "approval_id": None,
        "prev_hash": "0" * 64,
        "event_hash": "a" * 64,
        "policy_digest": "sha256:" + "b" * 64,
        "decision": "allow",
        "host": "192.0.2.10",
        "port": 13000,
        "resolved_ip": "192.0.2.10",
        "protocol": "http",
        "bytes": 42,
        "method": "GET",
        "path": "/api/health?token=SECRET_QUERY",
        "reason": "target",
        "client_ip": "172.18.0.3",
    }
    event.update(overrides)
    return event


class SarifExportTests(unittest.TestCase):
    def test_sarif_valid_rules_levels_locations_and_redaction(self):
        document = export_formats.sarif_from_report(_report())
        export_formats.validate_sarif(document)
        self.assertEqual(document["version"], "2.1.0")
        run = document["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "ARTEX")
        rule_ids = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
        self.assertEqual(rule_ids, {"artex/admin-exposure", "artex/health-disclosure"})
        by_rule = {item["ruleId"]: item for item in run["results"]}
        health = by_rule["artex/health-disclosure"]
        admin = by_rule["artex/admin-exposure"]
        self.assertEqual((health["level"], health["properties"]["security-severity"]), ("warning", "3.0"))
        self.assertEqual((admin["level"], admin["properties"]["security-severity"]), ("error", "9.5"))
        self.assertNotIn("SECRET_SARIF", json.dumps(document))
        self.assertNotIn("SECRET_QUERY", json.dumps(document))
        self.assertIn("logicalLocations", health["locations"][0])
        self.assertEqual(
            health["locations"][0]["logicalLocations"][0]["fullyQualifiedName"],
            "http://192.0.2.10:13000/api/health",
        )
        self.assertIn("partialFingerprints", health)
        self.assertRegex(health["partialFingerprints"]["artexFindingFingerprint/v1"], r"^[0-9a-f]{64}$")
        self.assertRegex(health["partialFingerprints"]["artexFindingFingerprint/v2"], r"^sha256:[0-9a-f]{64}$")
        self.assertEqual(
            health["partialFingerprints"]["artexFindingFingerprint/v2"],
            health["properties"]["artex"]["canonical_fingerprint"],
        )
        self.assertEqual(health["properties"]["artex"]["scan_id"], "scn-0123456789abcdef")
        self.assertIn("/control/evidence/findings/1", health["properties"]["artex"]["evidence_links"])

    def test_sarif_fingerprint_stable_across_runs_and_source_location(self):
        first = export_formats.sarif_from_report(_report(scan_id="scn-0123456789abcdef"))
        second_report = _report(scan_id="scn-fedcba9876543210")
        second_report["findings"][0]["id"] = "99"
        second_report["findings"][0]["fingerprint"] = "sha256:" + "d" * 64
        second = export_formats.sarif_from_report(second_report)
        def fp(document, rule):
            return [item for item in document["runs"][0]["results"] if item["ruleId"] == rule][0]["partialFingerprints"]["artexFindingFingerprint/v1"]
        self.assertEqual(fp(first, "artex/health-disclosure"), fp(second, "artex/health-disclosure"))
        def fp2(document, rule):
            return [item for item in document["runs"][0]["results"] if item["ruleId"] == rule][0]["partialFingerprints"]["artexFindingFingerprint/v2"]
        self.assertEqual(fp2(first, "artex/health-disclosure"), fp2(second, "artex/health-disclosure"))
        other_target = export_formats.sarif_from_report(_report(target="http://192.0.2.11:13000"))
        self.assertNotEqual(fp(first, "artex/health-disclosure"), fp(other_target, "artex/health-disclosure"))
        self.assertNotEqual(fp2(first, "artex/health-disclosure"), fp2(other_target, "artex/health-disclosure"))
        stored = _report()
        stored["findings"][0]["canonical_fingerprint"] = "sha256:" + "f" * 64
        stored_doc = export_formats.sarif_from_report(stored)
        self.assertEqual(fp2(stored_doc, "artex/health-disclosure"), "sha256:" + "f" * 64)
        with_source = _report()
        with_source["findings"][0]["source_location"] = {"file": "app/routes.py", "line": 42, "column": 3}
        source_doc = export_formats.sarif_from_report(with_source)
        physical = [item for item in source_doc["runs"][0]["results"] if item["ruleId"] == "artex/health-disclosure"][0]["locations"][0]
        self.assertEqual(physical["physicalLocation"]["artifactLocation"]["uri"], "app/routes.py")
        self.assertEqual(physical["physicalLocation"]["region"]["startLine"], 42)
        bad_source = _report()
        bad_source["findings"][0]["source_location"] = {"file": "../etc/passwd", "line": 1}
        bad_doc = export_formats.sarif_from_report(bad_source)
        bad_loc = [item for item in bad_doc["runs"][0]["results"] if item["ruleId"] == "artex/health-disclosure"][0]["locations"][0]
        self.assertIn("logicalLocations", bad_loc)

    def test_sarif_from_generic_findings_and_schema_rejects_invalid(self):
        findings = [{
            "id": "7", "task_id": "task-7", "project": "proj", "title": "Generic finding",
            "severity": "medium", "verification_status": "unverified", "fingerprint": "sha256:" + "e" * 64,
            "description": "desc", "evidence": [{"id": "1", "links": {"self": "/control/evidence/findings/7"}}],
        }]
        doc = export_formats.sarif_from_findings(findings, task_id="task-7", project="proj")
        export_formats.validate_sarif(doc)
        result = doc["runs"][0]["results"][0]
        self.assertEqual(result["ruleId"], "artex/finding")
        self.assertEqual(result["level"], "warning")
        self.assertEqual(result["properties"]["security-severity"], "6.0")
        with self.assertRaises(export_formats.ExportError):
            export_formats.validate_sarif({"version": "2.1.0"})
        empty = export_formats.sarif_from_findings([], task_id="task-empty")
        export_formats.validate_sarif(empty)
        self.assertEqual(empty["runs"][0]["results"], [])


class OcsfExportTests(unittest.TestCase):
    def test_ocsf_event_valid_official_alignment_and_correlation(self):
        event = export_formats.ocsf_from_event(_event(), source="egress")
        export_formats.validate_ocsf_event(event)
        self.assertEqual(event["class_uid"], 6003)
        self.assertEqual(event["class_name"], "API Activity")
        self.assertEqual(event["category_uid"], 6)
        self.assertEqual(event["category_name"], "Application Activity")
        self.assertEqual(event["activity_id"], 2)
        self.assertEqual(event["type_uid"], 600302)
        self.assertEqual(event["type_name"], "API Activity: Read")
        self.assertEqual(event["metadata"]["version"], "1.10.0")
        self.assertEqual(event["metadata"]["profiles"], ["security_control"])
        self.assertEqual(event["metadata"]["product"]["name"], "ARTEX")
        self.assertEqual(event["action_id"], 1)
        self.assertEqual(event["action"], "Allowed")
        self.assertEqual(event["disposition_id"], 1)
        self.assertEqual(event["disposition"], "Allowed")
        self.assertFalse(event["is_alert"])
        self.assertEqual(event["unmapped"]["artex"]["event_hash"], "a" * 64)
        self.assertEqual(event["unmapped"]["artex"]["seq"], 1)
        self.assertEqual(event["unmapped"]["artex"]["ledger_id"], "task-1")
        self.assertEqual(event["unmapped"]["artex"]["task_id"], "task-1")
        self.assertEqual(event["http_request"]["url"]["path"], "/api/health")
        self.assertNotIn("SECRET_QUERY", json.dumps(event))
        version = json.loads((ROOT / "schemas" / "ocsf-1.10" / "version.json").read_text())
        self.assertEqual(version["version"], event["metadata"]["version"])
        api_class = json.loads((ROOT / "schemas" / "ocsf-1.10" / "events" / "application" / "api_activity.json").read_text())
        categories = json.loads((ROOT / "schemas" / "ocsf-1.10" / "categories.json").read_text())
        self.assertEqual(categories["attributes"]["application"]["uid"], event["category_uid"])
        self.assertEqual(api_class["uid"] + event["category_uid"] * 1000, event["class_uid"])
        self.assertEqual(event["type_uid"], event["class_uid"] * 100 + event["activity_id"])
        security = json.loads((ROOT / "schemas" / "ocsf-1.10" / "profiles" / "security_control.json").read_text())
        self.assertIn(str(event["action_id"]), security["attributes"]["action_id"]["enum"])
        self.assertIn(str(event["disposition_id"]), security["attributes"]["disposition_id"]["enum"] if "enum" in security["attributes"]["disposition_id"] else {"0": 1, "1": 1, "2": 1})
        deny = export_formats.ocsf_from_event(_event(decision="deny", method="POST", reason="policy denied token=SECRET_REASON"), source="egress")
        export_formats.validate_ocsf_event(deny)
        self.assertEqual((deny["activity_id"], deny["action_id"], deny["disposition_id"], deny["status_id"]), (1, 2, 2, 2))
        self.assertTrue(deny["is_alert"])
        self.assertNotIn("SECRET_REASON", json.dumps(deny))
        self.assertIn("[REDACTED]", deny["status_detail"])
        error = export_formats.ocsf_from_event(_event(decision="error", protocol="https-connect", method="", host="example.test"), source="egress")
        export_formats.validate_ocsf_event(error)
        self.assertEqual((error["severity_id"], error["action_id"], error["disposition_id"], error["status_id"]), (4, 3, 0, 2))

    def test_ocsf_maps_all_event_types_and_truncates(self):
        cases = [
            ("egress_decision", {"method": "GET"}, 2),
            ("egress_decision", {"method": "POST"}, 1),
            ("egress_decision", {"method": "PATCH"}, 3),
            ("egress_decision", {"method": "DELETE"}, 4),
            ("approval_decision", {"action": "approve"}, 3),
            ("control_plane_decision", {"action": "token.create"}, 1),
            ("control_plane_decision", {"action": "audit.query"}, 2),
            ("control_plane_decision", {"action": "evidence.finding.verify"}, 3),
            ("auth_event", {"action": "login"}, 1),
            ("auth_event", {"action": "logout"}, 3),
            ("token_event", {"action": "token.create"}, 1),
            ("token_event", {"action": "token.rotate"}, 3),
            ("token_event", {"action": "token.revoke"}, 4),
            ("budget_event", {"action": "budget.stop"}, 3),
        ]
        for event_type, overrides, expected_activity in cases:
            event = export_formats.ocsf_from_event(_event(event_type=event_type, reason="x" * 900, **overrides), source="control")
            export_formats.validate_ocsf_event(event)
            self.assertEqual(event["activity_id"], expected_activity, (event_type, overrides))
            self.assertLessEqual(len(event["status_detail"]), 512)
            self.assertTrue(event["status_detail"].endswith("[truncated]"))

    def test_ocsf_rejects_bad_events_and_ledger_export_verifies(self):
        with self.assertRaises(export_formats.ExportError):
            export_formats.ocsf_from_event(_event(event_type="unknown"))
        with self.assertRaises(export_formats.ExportError):
            export_formats.ocsf_from_event(_event(event_hash="bad"))
        with self.assertRaises(export_formats.ExportError):
            export_formats.ocsf_from_event(_event(ts="not-a-time"))
        with self.assertRaises(export_formats.ExportError):
            export_formats.validate_ocsf_event({"class_uid": 6003})
        tmp = Path(tempfile.mkdtemp(prefix="artex-ocsf-unit-"))
        try:
            ledger_path = tmp / "egress.jsonl"
            writer = audit_ledger.AuditLedger(str(ledger_path), "task-1")
            writer.log(host="192.0.2.10", port=13000, resolved_ip="192.0.2.10", protocol="http", decision="allow", byte_count=10, method="GET", path="/api/health", reason="target")
            writer.log_approval(approval_id="apr-1", decision="allow", reason="approved", policy_digest="sha256:" + "c" * 64, actor="alice", action_hash="sha256:" + "d" * 64)
            writer.close()
            payload = audit_ledger.export_events(str(ledger_path), fmt="ocsf")
            events = [json.loads(line) for line in payload.splitlines() if line.strip()]
            self.assertEqual(len(events), 2)
            for event in events:
                export_formats.validate_ocsf_event(event)
            self.assertEqual({e["unmapped"]["artex"]["event_type"] for e in events}, {"egress_decision", "approval_decision"})
            tampered = tmp / "tampered.jsonl"
            tampered.write_text(ledger_path.read_text().replace('"decision":"allow"', '"decision":"deny"'))
            with self.assertRaises(audit_ledger.AuditLedgerCorruptError):
                audit_ledger.export_events(str(tampered), fmt="ocsf", anchor_path=str(tmp / "egress.head"))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class ExportCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="artex-export-cli-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_cli_offline_sarif_and_ocsf_and_errors(self):
        report_path = self.tmp / "report.json"
        report_path.write_text(json.dumps(_report()), encoding="utf-8")
        sarif_path = self.tmp / "out.sarif"
        self.assertEqual(artex_cli.main(["export", "--format", "sarif", "--input", str(report_path), "--output", str(sarif_path)]), 0)
        self.assertEqual(json.loads(sarif_path.read_text())["version"], "2.1.0")
        ledger_path = self.tmp / "egress.jsonl"
        writer = audit_ledger.AuditLedger(str(ledger_path), "task-1")
        writer.log(host="192.0.2.10", port=13000, resolved_ip="192.0.2.10", protocol="http", decision="allow", byte_count=10, method="GET", path="/api/health", reason="target")
        writer.close()
        ocsf_path = self.tmp / "out.ocsf.jsonl"
        self.assertEqual(artex_cli.main([
            "export", "--format", "ocsf", "--input", str(ledger_path), "--anchor", str(self.tmp / "egress.head"),
            "--source", "egress", "--output", str(ocsf_path),
        ]), 0)
        events = [json.loads(line) for line in ocsf_path.read_text().splitlines() if line.strip()]
        self.assertEqual(len(events), 1)
        export_formats.validate_ocsf_event(events[0])
        tampered = self.tmp / "tampered.jsonl"
        tampered.write_text(ledger_path.read_text().replace('"decision":"allow"', '"decision":"deny"'))
        self.assertEqual(artex_cli.main([
            "export", "--format", "ocsf", "--input", str(tampered), "--anchor", str(self.tmp / "egress.head"),
        ]), 1)
        lonely = self.tmp / "lonely.jsonl"
        lonely.write_text(ledger_path.read_text())
        self.assertEqual(artex_cli.main(["export", "--format", "ocsf", "--input", str(lonely)]), 1)
        bad_report = self.tmp / "bad.json"
        bad_report.write_text("{}")
        self.assertEqual(artex_cli.main(["export", "--format", "sarif", "--input", str(bad_report)]), 1)
        self.assertEqual(artex_cli.main(["export", "--format", "sarif"]), 2)
        self.assertEqual(artex_cli.main(["export", "--task-id", "t1", "--format", "ocsf", "--token", "x"]), 2)

    def test_cli_online_export_mock(self):
        calls = []
        def fake_http(url, token, method, path, **kwargs):
            calls.append((url, token, method, path, kwargs))
            if "format=ocsf" in path:
                return 200, {}, b'{"class_uid":6003}\n'
            return 200, {}, b'{"version":"2.1.0","runs":[]}'
        out = self.tmp / "sarif.json"
        with mock.patch.object(artex_cli, "_http", side_effect=fake_http):
            self.assertEqual(artex_cli.main([
                "export", "--format", "sarif", "--scan-id", "scn-0123456789abcdef",
                "--output", str(out), "--url", "http://control", "--token", "tok",
            ]), 0)
        self.assertIn("/control/scans/scn-0123456789abcdef/export?format=sarif", calls[-1][3])
        with mock.patch.object(artex_cli, "_http", side_effect=fake_http):
            self.assertEqual(artex_cli.main([
                "export", "--format", "sarif", "--task-id", "task-1",
                "--url", "http://control", "--token", "tok",
            ]), 0)
        self.assertIn("/control/evidence/export", calls[-1][3])
        self.assertIn("task_id=task-1", calls[-1][3])
        with mock.patch.object(artex_cli, "_http", side_effect=fake_http):
            self.assertEqual(artex_cli.main([
                "export", "--format", "ocsf", "--scan-id", "scn-0123456789abcdef",
                "--output", str(self.tmp / "out.jsonl"), "--url", "http://control", "--token", "tok",
            ]), 0)


if __name__ == "__main__":
    unittest.main()
