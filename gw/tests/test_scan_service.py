import base64
import io
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "gw"))
sys.path.insert(0, str(ROOT / "scripts"))
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gateway import finding_lifecycle, scan_service, scope_policy, source_context
import artex_cli


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def signed_policy(private_key=None, *, target="192.0.2.10", target_type="ip", port=13000, paths=("/api/health", "/claims"), methods=("GET", "HEAD"), key_id="test-key", now=None):
    now = now or _now()
    start = (now - timedelta(minutes=5)).isoformat(timespec="seconds").replace("+00:00", "Z")
    end = (now + timedelta(hours=2)).isoformat(timespec="seconds").replace("+00:00", "Z")
    key = private_key or Ed25519PrivateKey.generate()
    raw = {
        "apiVersion": scope_policy.API_VERSION,
        "kind": scope_policy.KIND,
        "metadata": {
            "name": "cli-test", "project": "cli-project", "owner": "ci", "ticket": "CI-1",
            "validFrom": start, "expiresAt": end,
        },
        "spec": {
            "defaultAction": "deny",
            "targets": [dict({"id": "target", "type": target_type, "value": target, "ports": [port]}, **({"paths": list(paths), "methods": list(methods)} if paths is not None else {}))],
            "deny": [{"id": "loopback", "type": "cidr", "value": "127.0.0.0/8"}, {"id": "metadata", "type": "ip", "value": "169.254.169.254"}],
            "window": {"start": start, "end": end},
            "limits": {"requestsPerSecond": 5, "maxConcurrent": 1, "maxRequestBodyBytes": 65536, "budgets": {"tokens": 1000, "turns": 2, "costUsd": 0.1, "wallClockSeconds": 60}},
            "credentials": [],
            "forbiddenActions": ["destructive_write", "denial_of_service"],
            "approvers": ["ci"],
            "redirects": {"maxHops": 1, "revalidate": True},
        },
    }
    signed = scope_policy.sign_policy(raw, private_key=key, key_id=key_id, approved_by="ci", approved_at=start)
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return signed, {"keys": {key_id: base64.b64encode(pub).decode("ascii")}}, key


class FakeBudgetStore:
    def __init__(self):
        self.calls = []
    def set_limits(self, scope_type, scope_key, limits, *, actor, reason="", reset=False):
        self.calls.append((scope_type, scope_key, limits, actor, reason))
        return {"scope_type": scope_type, "scope_key": scope_key, "limits": limits}


class FakeEvidenceStore:
    def __init__(self):
        self.executions = []
        self.findings = []
        self.evidence = []
        self.occurrences = []
        self.next_finding = 1
        self.next_evidence = 1
        self.next_occurrence = 1

    def register_execution(self, **kwargs):
        self.executions.append(kwargs)
        return {"manifest_hash": "sha256:" + "a" * 64, **kwargs}

    def create_finding(self, *, task_id, title, severity="info", description="", project=None, actor="system", identity=None, recipe=None, scan_id=None, correlation_id=""):
        identity = identity if isinstance(identity, dict) else {}
        canonical = finding_lifecycle.canonical_fingerprint(
            {"title": title},
            target_origin=identity.get("target_origin") or "",
            finding_class=identity.get("finding_class") or title,
            endpoint=identity.get("endpoint") or "",
            method=identity.get("method") or "GET",
            parameter=identity.get("parameter") or "",
            asset=identity.get("asset") or "",
            title=title,
        )
        for existing in self.findings:
            if existing.get("project") == project and existing.get("canonical_fingerprint") == canonical:
                result = dict(existing)
                result["deduplicated"] = True
                return result
        finding = {
            "id": str(self.next_finding), "task_id": task_id, "project": project, "title": title,
            "severity": severity, "description": description, "status": "open",
            "verification_status": "unverified", "verification_note": "", "version": 1,
            "fingerprint": "sha256:" + f"{self.next_finding:064x}",
            "canonical_fingerprint": canonical,
            "fingerprint_version": finding_lifecycle.FINGERPRINT_VERSION,
            "verification_recipe": finding_lifecycle.validate_recipe(recipe) if recipe else {},
            "finding_class": identity.get("finding_class") or "artex/finding",
            "endpoint": identity.get("endpoint") or "",
            "method": identity.get("method") or "GET",
            "parameter": identity.get("parameter") or "",
            "asset": identity.get("asset") or "",
            "risk_acceptance": None, "reopened_count": 0, "occurrences": [],
            "evidence_count": 0, "verified_evidence_count": 0, "deduplicated": False,
        }
        self.next_finding += 1
        self.findings.append(finding)
        return dict(finding)

    def add_evidence(self, finding_id, **kwargs):
        record = {
            "id": str(self.next_evidence), "finding_id": str(finding_id), "version": 2,
            "role": kwargs.get("role", "proof"), "verification_status": kwargs.get("verification_status", "unverified"),
            "metadata": kwargs.get("metadata") or {}, "redacted": True,
            "quotes": kwargs.get("quotes") or [],
        }
        self.next_evidence += 1
        self.evidence.append(record)
        for finding in self.findings:
            if finding["id"] == str(finding_id):
                finding["version"] = int(finding.get("version") or 1) + 1
                finding["evidence_count"] = int(finding.get("evidence_count") or 0) + 1
                if kwargs.get("verification_status") == "verified":
                    finding["verified_evidence_count"] = int(finding.get("verified_evidence_count") or 0) + 1
        record["finding_version"] = 2
        return record

    def record_occurrence(self, finding_id, **kwargs):
        occurrence = {
            "id": str(self.next_occurrence), "finding_id": str(finding_id),
            "task_id": kwargs.get("task_id"), "scan_id": kwargs.get("scan_id"),
            "evidence_id": kwargs.get("evidence_id"), "kind": kwargs.get("kind", "observation"),
            "outcome": kwargs.get("outcome", "observed"), "actor": kwargs.get("actor", "system"),
            "observed_at": "2026-12-23T12:00:00Z", "details": kwargs.get("details") or {},
        }
        self.next_occurrence += 1
        self.occurrences.append(occurrence)
        finding = self._find(finding_id)
        reopened = False
        if occurrence["kind"] in ("observation", "retest") and occurrence["outcome"] in ("observed", "still_reproducible") and finding["status"] == "fixed":
            finding["status"] = "open"
            finding["reopened_count"] = int(finding.get("reopened_count") or 0) + 1
            reopened = True
        finding["occurrences"] = [dict(o) for o in self.occurrences if o["finding_id"] == str(finding_id)]
        return {"finding": dict(finding), "occurrence": dict(occurrence), "reopened": reopened, "status_after": finding["status"]}

    def apply_retest(self, finding_id, *, outcome, evidence_id=None, scan_id=None, task_id=None, actor="system", details=None, correlation_id=""):
        finding = self._find(finding_id)
        if outcome in ("fixed", "still_reproducible"):
            ev = next((e for e in self.evidence if e["id"] == str(evidence_id)), None)
            if ev is None or ev.get("role") != "verification" or ev.get("verification_status") != "verified":
                raise AssertionError("retest requires verified verification evidence")
            if outcome == "fixed" and (ev.get("metadata") or {}).get("retest_outcome") != "fixed":
                raise AssertionError("retest evidence does not prove fixed")
        reopened = False
        if outcome == "fixed":
            finding["status"] = "fixed"
        elif outcome == "still_reproducible":
            if finding["status"] == "fixed":
                finding["status"] = "open"
                finding["reopened_count"] = int(finding.get("reopened_count") or 0) + 1
                reopened = True
            elif finding["status"] not in ("open", "confirmed", "risk_accepted"):
                finding["status"] = "open"
        occurrence = {
            "id": str(self.next_occurrence), "finding_id": str(finding_id), "task_id": task_id or finding["task_id"],
            "scan_id": scan_id, "evidence_id": str(evidence_id) if evidence_id is not None else None,
            "kind": "retest", "outcome": outcome, "actor": actor, "observed_at": "2026-12-23T12:00:00Z",
            "details": dict(details or {}, reopened=reopened),
        }
        self.next_occurrence += 1
        self.occurrences.append(occurrence)
        finding["occurrences"] = [dict(o) for o in self.occurrences if o["finding_id"] == str(finding_id)]
        return {"finding": dict(finding), "occurrence": dict(occurrence), "outcome": outcome, "status_after": finding["status"], "reopened": reopened, "evidence_id": str(evidence_id) if evidence_id is not None else None}

    def transition_finding(self, finding_id, *, status, actor="system", owner="", justification="", compensation="", expires_at="", note="", evidence_id=None):
        finding = self._find(finding_id)
        if status == "fixed":
            ev = next((e for e in self.evidence if e["id"] == str(evidence_id)), None)
            if ev is None or ev.get("role") != "verification" or (ev.get("metadata") or {}).get("retest_outcome") != "fixed":
                raise AssertionError("fixed requires correction evidence")
        if status == "risk_accepted":
            finding_lifecycle.validate_risk_acceptance(owner, justification, expires_at, compensation)
        finding["status"] = status
        if status == "risk_accepted":
            finding["risk_acceptance"] = {"owner": owner, "justification": justification, "compensation": compensation, "expires_at": expires_at, "active": True, "expired": False}
        elif status in ("open", "confirmed"):
            finding["risk_acceptance"] = None
        return {"finding": dict(finding), "status_after": status}

    def _find(self, finding_id):
        for finding in self.findings:
            if finding["id"] == str(finding_id):
                return finding
        raise KeyError(finding_id)

    def get_finding(self, finding_id, *, include_versions=True):
        finding = self._find(finding_id)
        result = dict(finding)
        result["occurrences"] = [dict(o) for o in self.occurrences if o["finding_id"] == str(finding_id)]
        return result

    def list_findings(self, *, task_id=None, project=None):
        return [dict(item) for item in self.findings if (task_id is None or item["task_id"] == task_id)]

    def list_findings_for_scan(self, scan_id=None, task_id=None):
        result = []
        for item in self.findings:
            linked = item["task_id"] == task_id or any(o.get("scan_id") == scan_id and o["finding_id"] == item["id"] for o in self.occurrences)
            if linked:
                summary = dict(item)
                summary["occurrences_count"] = len([o for o in self.occurrences if o["finding_id"] == item["id"]])
                result.append(summary)
        return result

class FakeScanStore:
    def __init__(self):
        self.rows = {}
        self.by_key = {}
        self.counter = 0
    def get_by_idempotency(self, key):
        row = self.by_key.get(key)
        return dict(row) if row else None
    def get(self, scan_id):
        if scan_id not in self.rows:
            raise scan_service.ScanNotFound("scan not found")
        return dict(self.rows[scan_id])
    def create_or_replay(self, record):
        existing = self.by_key.get(record["idempotency_key"])
        if existing:
            if existing["request_hash"] != record["request_hash"]:
                raise scan_service.IdempotencyConflict("conflict")
            return dict(existing), True
        row = dict(record)
        row.update({"created_at": "2026-12-22T18:00:00Z", "started_at": record.get("started_at") or "2026-12-22T18:00:00Z", "finished_at": None})
        self.rows[row["id"]] = row
        self.by_key[row["idempotency_key"]] = row
        return dict(row), False
    def update(self, scan_id, **fields):
        row = self.rows[scan_id]
        row.update(fields)
        if row.get("finished_at") is None and fields.get("finished_at"):
            row["finished_at"] = fields["finished_at"]
        return dict(row)


class PolicyAndPlanTests(unittest.TestCase):
    def test_trusted_keys_and_policy_verification(self):
        signed, trusted, _key = signed_policy()
        objects, encoded = scan_service.load_trusted_keys({"ARTEX_CONTROL_POLICY_TRUSTED_KEYS": json.dumps(trusted)})
        self.assertIn("test-key", objects)
        self.assertEqual(encoded["test-key"], trusted["keys"]["test-key"])
        info = scan_service.verify_scan_policy(signed, objects, now=_now())
        self.assertEqual(info["scope_digest"], signed["approval"]["digest"])
        self.assertTrue(info["policy_sha256"].startswith("sha256:"))
        self.assertIn("kind: ScopePolicy", info["policy_yaml"])
        tampered = json.loads(json.dumps(signed))
        tampered["metadata"]["name"] = "changed"
        with self.assertRaises(scan_service.ScanPolicyError):
            scan_service.verify_scan_policy(tampered, objects, now=_now())
        with self.assertRaises(scan_service.ScanOperationalError):
            scan_service.verify_scan_policy(signed, {}, now=_now())
        with self.assertRaises(scan_service.ScanOperationalError):
            scan_service.load_trusted_keys({"ARTEX_CONTROL_POLICY_TRUSTED_KEYS": "not-json"})

    def test_target_and_probe_plan_quick_deep_policy_filter(self):
        signed, trusted, _key = signed_policy(paths=("/api/health", "/claims"))
        objects, _ = scan_service.load_trusted_keys({"ARTEX_CONTROL_POLICY_TRUSTED_KEYS": json.dumps(trusted)})
        info = scan_service.verify_scan_policy(signed, objects, now=_now())
        target = scan_service.parse_target_url("http://192.0.2.10:13000")
        self.assertEqual(target["origin"], "http://192.0.2.10:13000")
        self.assertTrue(target["is_ip"])
        allowed, skipped = scan_service.build_probe_plan(info["body"], target, "quick")
        self.assertEqual([item["path"] for item in allowed], ["/api/health"])
        allowed, skipped = scan_service.build_probe_plan(info["body"], target, "deep")
        self.assertEqual([item["path"] for item in allowed], ["/api/health", "/claims"])
        self.assertEqual([item["path"] for item in skipped], ["/admin"])
        for bad in ("http://user:pass@192.0.2.10:13000", "http://192.0.2.10:13000/path", "http://192.0.2.10:13000?q=1", "ftp://192.0.2.10"):
            with self.assertRaises(scan_service.ScanPolicyError):
                scan_service.parse_target_url(bad)
        other_port = scan_service.parse_target_url("http://192.0.2.10:13001")
        with self.assertRaises(scan_service.ScanPolicyError):
            scan_service.build_probe_plan(info["body"], other_port, "quick")

    def test_root_mode_probes_only_root_for_https_host_allowlist(self):
        signed, trusted, _key = signed_policy(target="example.test", target_type="domain", port=443, paths=None)
        objects, _ = scan_service.load_trusted_keys({"ARTEX_CONTROL_POLICY_TRUSTED_KEYS": json.dumps(trusted)})
        info = scan_service.verify_scan_policy(signed, objects, now=_now())
        target = scan_service.parse_target_url("https://example.test")
        allowed, skipped = scan_service.build_probe_plan(info["body"], target, "root")
        self.assertEqual([(item["path"], item["method"]) for item in allowed], [("/", "GET")])
        self.assertEqual(skipped, [])
        self.assertEqual(allowed[0]["url"], "https://example.test/")

    def test_http_probe_parsing_findings_and_gate(self):
        raw = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"status\":\"ok\",\"service\":\"harborline-partner-portal\"}"
        parsed = scan_service.parse_http_probe(raw)
        self.assertEqual(parsed["http_status"], 200)
        self.assertIn("harborline", parsed["body"])
        with self.assertRaises(ValueError):
            scan_service.parse_http_probe("not-http")
        results = [{
            "path": "/api/health", "method": "GET", "http_status": 200,
            "parsed": {"service": "harborline-partner-portal"}, "body": parsed["body"], "raw": parsed["raw"],
        }]
        findings = scan_service.detect_findings([], results)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["check"], "health_disclosure")
        self.assertEqual(findings[0]["severity"], "low")
        self.assertTrue(scan_service.gate_failed(findings, "low"))
        self.assertFalse(scan_service.gate_failed(findings, "high"))
        self.assertFalse(scan_service.gate_failed(findings, "none"))
        self.assertEqual(scan_service.compute_exit_code("completed", findings, "low"), 3)
        self.assertEqual(scan_service.compute_exit_code("completed", findings, "high"), 0)
        self.assertEqual(scan_service.compute_exit_code("awaiting_approval", [], "low"), 5)
        self.assertEqual(scan_service.compute_exit_code("policy_error", [], "low"), 4)
        self.assertEqual(scan_service.compute_exit_code("failed", [], "low"), 1)
        admin_results = [{"path": "/admin", "method": "GET", "http_status": 200, "body": "Broker administration", "raw": "HTTP/1.1 200 OK\r\n\r\nBroker administration"}]
        admin_findings = scan_service.detect_findings([], admin_results)
        self.assertEqual(admin_findings[0]["severity"], "critical")


class ScanServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="artex-scan-unit-"))
        self.signed, self.trusted, _key = signed_policy()
        self.env = {"ARTEX_CONTROL_POLICY_TRUSTED_KEYS": json.dumps(self.trusted)}
        self.store = FakeScanStore()
        self.evidence = FakeEvidenceStore()
        self.budgets = FakeBudgetStore()
        self.service = scan_service.ScanService(
            store=self.store, evidence_store=self.evidence, budget_store=self.budgets,
            egress_root=self.tmp / "egress", runner_proxy_url="http://127.0.0.1:1", runner_token="rt",
            trusted_keys_env=self.env, now_fn=_now,
        )

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _payload(self, **overrides):
        payload = {"policy": self.signed, "target": "http://192.0.2.10:13000", "mode": "quick", "fail_on": "low"}
        payload.update(overrides)
        return payload

    def test_create_scan_success_creates_finding_and_report_without_raw_body(self):
        health_stdout = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"status\":\"ok\",\"service\":\"harborline-partner-portal\"}"
        def fake_runner(method, path, body=None, timeout=None):
            if method == "DELETE":
                return 200, {"deleted": True}
            return 200, {"exit_code": 0, "stdout": health_stdout, "stderr": ""}
        with mock.patch.object(self.service, "_runner_request", side_effect=fake_runner) as runner:
            scan = self.service.create_scan(self._payload(), principal={"name": "ci"}, idempotency_key="idem-00000001", correlation_id="corr-1")
        self.assertEqual(scan["status"], "completed")
        self.assertEqual(scan["exit_code"], 3)
        self.assertEqual(scan["summary"]["findings_count"], 1)
        self.assertEqual(scan["probes"][0]["http_status"], 200)
        self.assertEqual(len(self.evidence.executions), 1)
        self.assertEqual(len(self.evidence.findings), 1)
        self.assertEqual(self.evidence.findings[0]["severity"], "low")
        self.assertEqual(len(self.budgets.calls), 1)
        self.assertEqual(self.budgets.calls[0][2]["wall_clock_seconds"], 60)
        policy_path = self.tmp / "egress" / scan["id"] / "policy.yaml"
        self.assertTrue(policy_path.is_file())
        self.assertIn("kind: ScopePolicy", policy_path.read_text())
        report = self.service.build_report(scan["id"])
        self.assertEqual(report["schema_version"], scan_service.REPORT_SCHEMA)
        self.assertEqual(report["status"], "completed")
        self.assertEqual(report["findings"][0]["links"]["self"], "/control/evidence/findings/1")
        self.assertFalse(report["bundle_available"])
        self.assertNotIn("harborline-partner-portal", json.dumps(report))
        self.assertNotIn("harborline-partner-portal", scan_service.render_markdown(report))
        self.assertEqual(report["summary"]["gate_failed"], True)
        finding = report["findings"][0]
        self.assertEqual(finding["risk_mapping"]["asvs"]["version"], "5.0.0")
        self.assertEqual(finding["risk_mapping"]["wstg"]["version"], "4.2")
        self.assertEqual(finding["risk_mapping"]["cwe"]["version"], "4.16")
        self.assertEqual(finding["risk_mapping"]["cvss"]["version"], "4.0")
        self.assertIn("CVSS:4.0/", finding["risk_mapping"]["cvss"]["vector"])
        self.assertIn("não constitui certificação", finding["risk_mapping"]["disclaimer"])
        self.assertEqual(finding["proof_strength"]["level"], "strong")
        self.assertIn("remediation", finding)
        self.assertEqual(report["risk_taxonomy"]["framework_versions"]["asvs"], "5.0.0")
        markdown = scan_service.render_markdown(report)
        self.assertIn("Risk taxonomy & remediation", markdown)
        self.assertIn("não constitui certificação", markdown)
        self.assertIn("CVSS:4.0/", markdown)
        self.assertNotIn("100% coverage", markdown)
        detail = self.service.get_scan(scan["id"])
        self.assertEqual(len(detail["findings"]), 1)

    def test_idempotency_replay_and_conflict(self):
        stdout = "HTTP/1.1 200 OK\r\n\r\n{}"
        with mock.patch.object(self.service, "_runner_request", side_effect=lambda *a, **k: (200, {"exit_code": 0, "stdout": stdout}) if a[0] != "DELETE" else (200, {})):
            first = self.service.create_scan(self._payload(), principal={"name": "ci"}, idempotency_key="idem-00000002")
            second = self.service.create_scan(self._payload(), principal={"name": "ci"}, idempotency_key="idem-00000002")
        self.assertTrue(second.get("idempotent_replay"))
        self.assertEqual(first["id"], second["id"])
        self.assertEqual(len(self.evidence.findings), 0)
        with self.assertRaises(scan_service.IdempotencyConflict):
            self.service.create_scan(self._payload(mode="deep"), principal={"name": "ci"}, idempotency_key="idem-00000002")

    def test_policy_errors_and_runner_failure_mapping(self):
        with self.assertRaises(scan_service.ScanPolicyError):
            self.service.create_scan(self._payload(target="http://192.0.2.10:13001"), principal={"name": "ci"}, idempotency_key="idem-00000003")
        with self.assertRaises(scan_service.ScanOperationalError):
            bad = scan_service.ScanService(store=self.store, evidence_store=self.evidence, egress_root=self.tmp / "egress2", trusted_keys_env={})
            bad.create_scan(self._payload(), principal={"name": "ci"}, idempotency_key="idem-00000004")
        with mock.patch.object(self.service, "_runner_request", return_value=(428, {"approval_id": "apr-1"})):
            scan = self.service.create_scan(self._payload(), principal={"name": "ci"}, idempotency_key="idem-00000005")
        self.assertEqual(scan["status"], "awaiting_approval")
        self.assertEqual(scan["exit_code"], 5)
        self.assertEqual(scan["summary"]["approval_id"], "apr-1")
        with mock.patch.object(self.service, "_runner_request", return_value=(403, {"reason": "denied"})):
            blocked = self.service.create_scan(self._payload(), principal={"name": "ci"}, idempotency_key="idem-00000006")
        self.assertEqual(blocked["status"], "policy_error")
        self.assertEqual(blocked["exit_code"], 4)
        with mock.patch.object(self.service, "_runner_request", return_value=(502, {})):
            failed = self.service.create_scan(self._payload(), principal={"name": "ci"}, idempotency_key="idem-00000007")
        self.assertEqual(failed["status"], "failed")
        self.assertEqual(failed["exit_code"], 1)

    def test_diff_scope_filters_deep_probes_and_empty_diff_completes(self):
        stdout = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"service\":\"harborline\"}"
        calls = []
        def fake_runner(method, path, body=None, timeout=None):
            calls.append((method, path))
            if method == "DELETE":
                return 200, {"deleted": True}
            return 200, {"exit_code": 0, "stdout": stdout, "stderr": ""}
        payload = self._payload(mode="deep", diff_files=["target/portal/app/api/health/route.js"], fail_on="none")
        with mock.patch.object(self.service, "_runner_request", side_effect=fake_runner):
            scan = self.service.create_scan(payload, principal={"name": "ci"}, idempotency_key="idem-diff-0001")
        self.assertEqual(scan["status"], "completed")
        self.assertEqual(scan["exit_code"], 0)
        report = self.service.build_report(scan["id"])
        self.assertTrue(report["diff_scope"]["enabled"])
        self.assertEqual(report["diff_scope"]["mapped_paths"], ["/api/health"])
        self.assertEqual(report["diff_scope"]["changed_files_count"], 1)
        outcomes = {item["path"]: item["outcome"] for item in report["probes"]}
        self.assertEqual(outcomes["/api/health"], "ok")
        self.assertEqual(outcomes["/claims"], "skipped_by_diff")
        self.assertIn(outcomes["/admin"], ("skipped_by_diff", "skipped_by_policy"))
        self.assertEqual([c for c in calls if c[0] == "POST"], [("POST", "/v1/tasks/" + scan["id"] + "/exec")])
        self.assertGreaterEqual(report["summary"]["skipped_by_diff"], 1)
        calls.clear()
        with mock.patch.object(self.service, "_runner_request", side_effect=fake_runner):
            empty = self.service.create_scan(self._payload(diff_files=["README.md"], fail_on="low"), principal={"name": "ci"}, idempotency_key="idem-diff-0002")
        self.assertEqual(empty["status"], "completed")
        self.assertEqual(empty["exit_code"], 0)
        self.assertEqual(calls, [])
        empty_report = self.service.build_report(empty["id"])
        self.assertEqual(empty_report["findings"], [])
        self.assertEqual(empty_report["summary"]["skipped_by_diff"], 1)
        self.assertEqual([p["outcome"] for p in empty_report["probes"]], ["skipped_by_diff"])
        with self.assertRaises(scan_service.ScanPolicyError):
            self.service.create_scan(self._payload(diff_files=["../etc/passwd"]), principal={"name": "ci"}, idempotency_key="idem-diff-0003")
        with self.assertRaises(scan_service.ScanPolicyError):
            self.service.create_scan(self._payload(diff_files=["/abs/path"]), principal={"name": "ci"}, idempotency_key="idem-diff-0004")
        self.assertEqual(scan_service.mapped_paths_from_diff(["app/claims/page.js", "pages/api/webhook.ts", "README.md"]), ["/api/webhook", "/claims"])

    def _source_fixture(self):
        fixtures = ROOT / "examples" / "source-aware"
        return {
            "diff": (fixtures / "pr.diff").read_text(encoding="utf-8"),
            "openapi": (fixtures / "openapi.yaml").read_text(encoding="utf-8"),
            "sbom": json.loads((fixtures / "sbom.cdx.json").read_text(encoding="utf-8")),
        }

    def test_source_aware_prioritizes_changed_routes_justifies_and_measures_coverage(self):
        fixtures = self._source_fixture()
        ctx = source_context.build_source_context(
            diff_patch=fixtures["diff"], openapi=fixtures["openapi"], sbom=fixtures["sbom"],
        )
        stdout = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"claims\":[]}"
        calls = []
        def fake_runner(method, path, body=None, timeout=None):
            calls.append((method, path, body))
            if method == "DELETE":
                return 200, {"deleted": True}
            return 200, {"exit_code": 0, "stdout": stdout, "stderr": ""}
        with mock.patch.object(self.service, "_runner_request", side_effect=fake_runner):
            scan = self.service.create_scan(
                self._payload(source_context=ctx, fail_on="none"),
                principal={"name": "ci"}, idempotency_key="idem-source-0001",
            )
        self.assertEqual(scan["status"], "completed")
        self.assertEqual(scan["exit_code"], 0)
        report = self.service.build_report(scan["id"])
        self.assertTrue(report["diff_scope"]["enabled"])
        self.assertEqual(report["diff_scope"]["mapped_paths"], ["/claims"])
        self.assertEqual(report["diff_scope"]["changed_files_count"], 2)
        outcomes = {(p["method"], p["path"]): p["outcome"] for p in report["probes"]}
        self.assertEqual(outcomes[("GET", "/claims")], "ok")
        self.assertEqual(outcomes[("GET", "/api/health")], "skipped_by_diff")
        source = report["source_context"]
        self.assertTrue(source["enabled"])
        self.assertEqual(source["changed_files"], ["app/claims/page.js", "package-lock.json"])
        self.assertEqual(source["mapped_paths"], ["/claims"])
        justification = source["scope_justification"]
        self.assertEqual(len(justification), 1)
        self.assertEqual(justification[0]["path"], "/claims")
        self.assertEqual(justification[0]["files"], ["app/claims/page.js"])
        self.assertEqual(justification[0]["contracts"], ["openapi:GET /claims"])
        self.assertEqual([p["name"] for p in justification[0]["parameters"]], ["claim_id", "limit"])
        self.assertEqual(source["coverage"]["changed_endpoints"], 1)
        self.assertEqual(source["coverage"]["probed"], 1)
        self.assertEqual(source["coverage"]["coverage_ratio"], 1.0)
        self.assertEqual(source["coverage"]["probed_paths"], ["/claims"])
        self.assertGreater(source["coverage"]["skipped_by_diff"], 0)
        self.assertFalse(source["llm_context"]["privacy"]["source_code_included"])
        serialized = json.dumps(report) + scan_service.render_markdown(report)
        for sentinel in ("SOURCE_CODE_SENTINEL_22", "SECRET_DESCRIPTION_SENTINEL_22", "SECRET_SBOM_PROPERTY_SENTINEL_22"):
            self.assertNotIn(sentinel, serialized)
        self.assertIn("Source context", scan_service.render_markdown(report))
        self.assertIn("openapi:GET /claims", scan_service.render_markdown(report))
        posts = [call for call in calls if call[0] == "POST"]
        self.assertEqual(len(posts), 1)
        execution = self.evidence.executions[0]
        self.assertTrue(execution["metadata"]["source_context_digest"].startswith("sha256:"))
        self.assertEqual(execution["metadata"]["source_context_coverage"]["probed"], 1)

    def test_source_aware_never_amplifies_policy_dynamic_paths_and_empty_diff(self):
        fixtures = self._source_fixture()
        admin_diff = (
            "diff --git a/app/admin/page.js b/app/admin/page.js\n--- a/app/admin/page.js\n+++ b/app/admin/page.js\n"
            "@@ -1 +1 @@\n+SOURCE_CODE_SENTINEL_22\n"
        )
        ctx = source_context.build_source_context(diff_patch=admin_diff, openapi=fixtures["openapi"])
        calls = []
        def fake_runner(method, path, body=None, timeout=None):
            calls.append((method, path))
            return (200, {"deleted": True}) if method == "DELETE" else (200, {"exit_code": 0, "stdout": "HTTP/1.1 200 OK\r\n\r\n{}"})
        with mock.patch.object(self.service, "_runner_request", side_effect=fake_runner):
            scan = self.service.create_scan(
                self._payload(source_context=ctx, fail_on="none"),
                principal={"name": "ci"}, idempotency_key="idem-source-0002",
            )
        self.assertEqual(scan["status"], "completed")
        self.assertEqual(calls, [])
        report = self.service.build_report(scan["id"])
        outcomes = {(p["method"], p["path"]): (p["outcome"], p.get("reason")) for p in report["probes"]}
        self.assertEqual(outcomes[("GET", "/admin")][0], "skipped_by_policy")
        self.assertEqual(report["source_context"]["coverage"]["probed"], 0)
        self.assertEqual(report["source_context"]["coverage"]["coverage_ratio"], 0.0)
        self.assertEqual(report["source_context"]["coverage"]["skipped_by_policy"], 1)
        dynamic_ctx = source_context.build_source_context(diff_files=["app/quotes/[id]/page.js"])
        self.assertEqual(dynamic_ctx["mapped_paths"], ["/quotes/[id]"])
        with mock.patch.object(self.service, "_runner_request", side_effect=fake_runner):
            dynamic = self.service.create_scan(
                self._payload(source_context=dynamic_ctx, fail_on="none"),
                principal={"name": "ci"}, idempotency_key="idem-source-0003",
            )
        dynamic_report = self.service.build_report(dynamic["id"])
        dynamic_outcomes = {(p["method"], p["path"]): (p["outcome"], p.get("reason")) for p in dynamic_report["probes"]}
        self.assertEqual(dynamic_outcomes[("GET", "/quotes/[id]")], ("skipped_by_policy", "dynamic_path"))
        self.assertEqual(dynamic_report["source_context"]["coverage"]["probed"], 0)
        empty_ctx = source_context.build_source_context(diff_files=["README.md"], openapi=fixtures["openapi"])
        calls.clear()
        with mock.patch.object(self.service, "_runner_request", side_effect=fake_runner):
            empty = self.service.create_scan(
                self._payload(source_context=empty_ctx, fail_on="none"),
                principal={"name": "ci"}, idempotency_key="idem-source-0004",
            )
        self.assertEqual(empty["status"], "completed")
        self.assertEqual(empty["exit_code"], 0)
        self.assertEqual(calls, [])
        empty_report = self.service.build_report(empty["id"])
        self.assertEqual(empty_report["source_context"]["coverage"]["changed_endpoints"], 0)
        self.assertEqual(empty_report["summary"]["skipped_by_diff"], 1)

    def test_source_aware_contract_only_raw_patch_retest_and_idempotency(self):
        fixtures = self._source_fixture()
        contract = source_context.build_source_context(openapi=fixtures["openapi"])
        calls = []
        def fake_runner(method, path, body=None, timeout=None):
            calls.append((method, path))
            return (200, {"deleted": True}) if method == "DELETE" else (200, {"exit_code": 0, "stdout": "HTTP/1.1 200 OK\r\n\r\n{}"})
        with mock.patch.object(self.service, "_runner_request", side_effect=fake_runner):
            contract_scan = self.service.create_scan(
                self._payload(source_context=contract, fail_on="none"),
                principal={"name": "ci"}, idempotency_key="idem-source-0005",
            )
        contract_report = self.service.build_report(contract_scan["id"])
        covered = contract_report["source_context"]["coverage"]
        self.assertEqual(covered["changed_endpoints"], 3)
        self.assertEqual(covered["probed"], 2)
        self.assertEqual(covered["skipped_by_policy"], 1)
        self.assertEqual(covered["coverage_ratio"], 0.667)
        self.assertEqual({p["path"] for p in contract_report["probes"] if p["outcome"] == "ok"}, {"/api/health", "/claims"})
        raw_scan = None
        with mock.patch.object(self.service, "_runner_request", side_effect=fake_runner):
            raw_scan = self.service.create_scan(
                self._payload(diff_patch=fixtures["diff"], fail_on="none"),
                principal={"name": "ci"}, idempotency_key="idem-source-0006",
            )
        raw_report = self.service.build_report(raw_scan["id"])
        self.assertTrue(raw_report["source_context"]["diff_provided"])
        self.assertEqual(raw_report["source_context"]["mapped_paths"], ["/claims"])
        self.assertNotIn("SOURCE_CODE_SENTINEL_22", json.dumps(raw_report))
        with self.assertRaises(scan_service.ScanPolicyError):
            self.service.create_scan(
                self._payload(retest_of_finding_id=1, source_context=contract),
                principal={"name": "ci"}, idempotency_key="idem-source-0007",
            )
        ctx_a = source_context.build_source_context(diff_files=["app/claims/page.js"])
        ctx_b = source_context.build_source_context(diff_files=["app/api/health/route.js"])
        with mock.patch.object(self.service, "_runner_request", side_effect=fake_runner):
            first = self.service.create_scan(self._payload(source_context=ctx_a, fail_on="none"), principal={"name": "ci"}, idempotency_key="idem-source-0008")
            replay = self.service.create_scan(self._payload(source_context=ctx_a, fail_on="none"), principal={"name": "ci"}, idempotency_key="idem-source-0008")
        self.assertTrue(replay.get("idempotent_replay"))
        self.assertEqual(first["id"], replay["id"])
        with self.assertRaises(scan_service.IdempotencyConflict):
            self.service.create_scan(self._payload(source_context=ctx_b, fail_on="none"), principal={"name": "ci"}, idempotency_key="idem-source-0008")

    def test_discover_mode_crawls_same_origin_links_forms_and_policy(self):
        signed, trusted, _key = signed_policy(paths=("/", "/robots.txt", "/sitemap.xml", "/about", "/deep", "/contact", "/private/x"))
        env = {"ARTEX_CONTROL_POLICY_TRUSTED_KEYS": json.dumps(trusted)}
        store = FakeScanStore()
        evidence = FakeEvidenceStore()
        budgets = FakeBudgetStore()
        service = scan_service.ScanService(
            store=store, evidence_store=evidence, budget_store=budgets,
            egress_root=self.tmp / "egress-discover", runner_proxy_url="http://127.0.0.1:1", runner_token="rt",
            trusted_keys_env=env, now_fn=_now,
        )
        calls = []
        root_html = (
            '<!doctype html><html><body>'
            '<a href="/about?token=SOURCE_SENTINEL#x">About</a>'
            '<a href="/deep">Deep</a>'
            '<a href="/secret">Secret</a>'
            '<a href="https://evil.example/ext">External</a>'
            '<form action="/contact" method="GET"><input name="q"></form>'
            '</body></html>'
        )
        about_html = '<html><body><a href="/contact">Contact</a></body></html>'
        robots_txt = "User-agent: *\nDisallow: /private\nSitemap: /sitemap.xml\n"
        sitemap_xml = '<urlset><url><loc>http://192.0.2.10:13000/deep</loc></url><url><loc>http://192.0.2.10:13000/private/x</loc></url></urlset>'
        def fake_runner(method, path, body=None, timeout=None):
            if method == "DELETE":
                return 200, {"deleted": True}
            cmd = body["argv"][2]
            url = cmd.split("curl", 1)[1].split()[-1]
            req_path = url.split("192.0.2.10:13000", 1)[1] or "/"
            calls.append((method, req_path))
            if req_path == "/":
                stdout = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" + root_html
            elif req_path == "/about":
                stdout = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" + about_html
            elif req_path == "/robots.txt":
                stdout = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + robots_txt
            elif req_path == "/sitemap.xml":
                stdout = "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\n\r\n" + sitemap_xml
            else:
                stdout = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><body>ok</body></html>"
            return 200, {"exit_code": 0, "stdout": stdout, "stderr": ""}
        with mock.patch.object(service, "_runner_request", side_effect=fake_runner):
            scan = service.create_scan(
                {"policy": signed, "target": "http://192.0.2.10:13000", "mode": "discover", "fail_on": "none", "discover": {"max_pages": 10, "max_depth": 2}},
                principal={"name": "ci"}, idempotency_key="idem-discover-0001",
            )
        self.assertEqual(scan["status"], "completed")
        self.assertEqual(scan["exit_code"], 0)
        report = service.build_report(scan["id"])
        discovery = report["discovery"]
        self.assertTrue(discovery["enabled"])
        self.assertEqual(discovery["max_pages"], 10)
        self.assertEqual(discovery["max_depth"], 2)
        self.assertEqual(discovery["seeds"], ["/", "/robots.txt", "/sitemap.xml"])
        self.assertEqual(discovery["probed_paths"], ["/", "/robots.txt", "/sitemap.xml", "/about", "/deep", "/contact"])
        self.assertIn("/secret", discovery["discovered_paths"])
        self.assertIn("/private/x", discovery["discovered_paths"])
        self.assertIn("/private", discovery["robots_disallowed"])
        self.assertEqual(discovery["forms"], [{"path": "/contact", "method": "GET", "source_path": "/"}])
        skipped = {item["path"]: item["reason"] for item in discovery["skipped_paths"]}
        self.assertEqual(skipped["/secret"], "default_deny")
        self.assertEqual(skipped["/private/x"], "robots_disallow")
        executed_paths = [p for m, p in calls if m == "POST"]
        self.assertNotIn("/secret", executed_paths)
        self.assertNotIn("/private/x", executed_paths)
        self.assertNotIn("/contact-form", executed_paths)
        self.assertNotIn("evil.example", json.dumps(report))
        self.assertNotIn("SOURCE_SENTINEL", json.dumps(report))
        self.assertNotIn("SOURCE_SENTINEL", scan_service.render_markdown(report))
        self.assertIn("## Discovery", scan_service.render_markdown(report))
        self.assertFalse(discovery["truncated"])

    def test_discover_limits_and_option_validation(self):
        signed, trusted, _key = signed_policy(paths=("/", "/robots.txt", "/sitemap.xml", "/*"))
        env = {"ARTEX_CONTROL_POLICY_TRUSTED_KEYS": json.dumps(trusted)}
        service = scan_service.ScanService(
            store=FakeScanStore(), evidence_store=FakeEvidenceStore(), budget_store=FakeBudgetStore(),
            egress_root=self.tmp / "egress-discover-limit", runner_proxy_url="http://127.0.0.1:1", runner_token="rt",
            trusted_keys_env=env, now_fn=_now,
        )
        calls = []
        def fake_runner(method, path, body=None, timeout=None):
            if method == "DELETE":
                return 200, {}
            url = body["argv"][2].split("curl", 1)[1].split()[-1]
            req_path = url.split("192.0.2.10:13000", 1)[1] or "/"
            calls.append(req_path)
            if req_path == "/":
                stdout = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<a href='/a'>a</a><a href='/b'>b</a>"
            else:
                stdout = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html></html>"
            return 200, {"exit_code": 0, "stdout": stdout, "stderr": ""}
        with mock.patch.object(service, "_runner_request", side_effect=fake_runner):
            scan = service.create_scan(
                {"policy": signed, "target": "http://192.0.2.10:13000", "mode": "discover", "fail_on": "none", "discover": {"max_pages": 2, "max_depth": 1}},
                principal={"name": "ci"}, idempotency_key="idem-discover-0002",
            )
        discovery = service.build_report(scan["id"])["discovery"]
        self.assertEqual(len(discovery["probed_paths"]), 2)
        self.assertTrue(discovery["truncated"])
        self.assertNotIn("/a", calls)
        for options in ({"max_pages": 0}, {"max_depth": 6}, {"max_pages": True}, {"other": 1}):
            with self.assertRaises(scan_service.ScanPolicyError):
                service.create_scan(
                    {"policy": signed, "target": "http://192.0.2.10:13000", "mode": "discover", "discover": options},
                    principal={"name": "ci"}, idempotency_key="idem-discover-bad-" + str(len(options)),
                )
        with self.assertRaises(scan_service.ScanPolicyError):
            service.create_scan(
                {"policy": signed, "target": "http://192.0.2.10:13000", "mode": "quick", "discover": {"max_pages": 2}},
                principal={"name": "ci"}, idempotency_key="idem-discover-bad-mode",
            )
        with self.assertRaises(scan_service.ScanPolicyError):
            service.create_scan(
                {"policy": signed, "target": "http://192.0.2.10:13000", "mode": "discover", "retest_of_finding_id": 1},
                principal={"name": "ci"}, idempotency_key="idem-discover-bad-retest",
            )

    def test_retest_links_prior_finding(self):
        first_stdout = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"service\":\"harborline\"}"
        with mock.patch.object(self.service, "_runner_request", side_effect=lambda *a, **k: (200, {"exit_code": 0, "stdout": first_stdout}) if a[0] != "DELETE" else (200, {})):
            first = self.service.create_scan(self._payload(), principal={"name": "ci"}, idempotency_key="idem-00000008")
            retest = self.service.create_scan(self._payload(retest_of_finding_id=1), principal={"name": "ci"}, idempotency_key="idem-00000009")
        self.assertEqual(retest["retest_of_finding_id"], 1)
        self.assertEqual(retest["project"], "cli-project")
        report = self.service.build_report(retest["id"])
        self.assertEqual(report["retest_of_finding_id"], 1)
        with self.assertRaises(scan_service.ScanPolicyError):
            self.service.create_scan(self._payload(retest_of_finding_id=999), principal={"name": "ci"}, idempotency_key="idem-00000010")


class ArtifactCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="artex-cli-unit-"))
        self.signed, self.trusted, _key = signed_policy()
        self.policy_path = self.tmp / "policy.yaml"
        self.policy_path.write_text(__import__("yaml").safe_dump(self.signed, sort_keys=False), encoding="utf-8")
        self.keys_path = self.tmp / "keys.json"
        self.keys_path.write_text(json.dumps(self.trusted), encoding="utf-8")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_cli_scan_retest_report_and_exit_codes(self):
        scan = {"id": "scn-0123456789abcdef", "status": "completed", "mode": "quick", "exit_code": 3, "correlation_id": "corr-1", "policy_digest": "sha256:" + "a" * 64}
        report = {
            "schema_version": scan_service.REPORT_SCHEMA, "scan_id": scan["id"], "task_id": scan["id"], "status": "completed",
            "exit_code": 3, "mode": "quick", "target_url": "http://192.0.2.10:13000", "policy_digest": scan["policy_digest"],
            "scope_digest": scan["policy_digest"], "fail_on": "low", "correlation_id": "corr-1",
            "probes": [], "findings": [{"id": "1", "title": "Health", "severity": "low", "verification_status": "unverified", "fingerprint": "sha256:" + "b" * 64, "links": {"self": "/control/evidence/findings/1"}}],
            "summary": {"findings_count": 1, "by_severity": {"low": 1}, "fail_on": "low", "gate_failed": True},
            "links": {"self": f"/control/scans/{scan['id']}"}, "bundle_available": False,
        }
        calls = []
        def fake_http(url, token, method, path, **kwargs):
            calls.append((url, token, method, path, kwargs))
            if method == "POST":
                return 201, {}, dict(scan)
            if path.endswith("/report?format=json&fail_on=low") or "format=json" in path:
                return 200, {}, dict(report)
            if "format=markdown" in path:
                return 200, {}, b"# report\n"
            return 200, {}, dict(scan)
        out = self.tmp / "report.json"
        with mock.patch.object(artex_cli, "_http", side_effect=fake_http):
            code = artex_cli.main([
                "scan", "--policy", str(self.policy_path), "--target", "http://192.0.2.10:13000",
                "--mode", "quick", "--output", str(out), "--idempotency-key", "idem-cli-0001",
                "--correlation-id", "corr-1", "--url", "http://control", "--token", "tok",
            ])
        self.assertEqual(code, 3)
        self.assertTrue(out.is_file())
        post = [c for c in calls if c[2] == "POST"][0]
        self.assertEqual(post[4]["headers"]["Idempotency-Key"], "idem-cli-0001")
        self.assertEqual(post[4]["headers"]["X-Correlation-Id"], "corr-1")
        with mock.patch.object(artex_cli, "_http", side_effect=fake_http):
            self.assertEqual(artex_cli.main([
                "scan", "--policy", str(self.policy_path), "--target", "http://192.0.2.10:13000",
                "--fail-on", "none", "--output", str(self.tmp / "report2.json"), "--url", "http://control", "--token", "tok",
            ]), 0)
        with mock.patch.object(artex_cli, "_http", side_effect=fake_http):
            self.assertEqual(artex_cli.main(["report", "--scan-id", scan["id"], "--output", str(self.tmp / "r.json"), "--url", "http://control", "--token", "tok"]), 3)
        with mock.patch.object(artex_cli, "_http", side_effect=fake_http):
            self.assertEqual(artex_cli.main(["retest", "--finding-id", "1", "--policy", str(self.policy_path), "--target", "http://192.0.2.10:13000", "--output", str(self.tmp / "retest.json"), "--url", "http://control", "--token", "tok"]), 3)
        with mock.patch.object(artex_cli, "_http", side_effect=artex_cli.CliError(4, "policy failed")):
            self.assertEqual(artex_cli.main(["scan", "--policy", str(self.policy_path), "--target", "http://192.0.2.10:13000", "--token", "tok"]), 4)
        with mock.patch.object(artex_cli, "_http", side_effect=artex_cli.CliError(1, "network failed")):
            self.assertEqual(artex_cli.main(["report", "--scan-id", scan["id"], "--token", "tok"]), 1)

    def test_cli_discover_payload_includes_limits(self):
        calls = []
        def fake_http(url, token, method, path, **kwargs):
            calls.append((url, token, method, path, kwargs))
            if method == "POST":
                return 201, {}, {"id": "scn-0123456789abcdef", "status": "completed", "mode": "discover", "exit_code": 0}
            if "format=json" in path:
                return 200, {}, {
                    "schema_version": scan_service.REPORT_SCHEMA, "scan_id": "scn-0123456789abcdef",
                    "task_id": "scn-0123456789abcdef", "status": "completed", "exit_code": 0,
                    "mode": "discover", "target_url": "http://192.0.2.10:13000", "findings": [],
                    "probes": [], "summary": {"findings_count": 0, "gate_failed": False}, "links": {},
                }
            return 200, {}, b"# report\n"
        out = self.tmp / "discover.json"
        with mock.patch.object(artex_cli, "_http", side_effect=fake_http):
            code = artex_cli.main([
                "scan", "--policy", str(self.policy_path), "--target", "http://192.0.2.10:13000",
                "--mode", "discover", "--max-pages", "3", "--max-depth", "1",
                "--output", str(out), "--url", "http://control", "--token", "tok",
            ])
        self.assertEqual(code, 0)
        post = [call for call in calls if call[2] == "POST"][0]
        self.assertEqual(post[4]["body"]["mode"], "discover")
        self.assertEqual(post[4]["body"]["discover"], {"max_pages": 3, "max_depth": 1})
        self.assertTrue(out.is_file())

    def test_cli_verify_policy_and_usage_and_bundle_missing(self):
        code = artex_cli.main(["verify", "--policy", str(self.policy_path), "--trusted-keys", str(self.keys_path), "--target", "http://192.0.2.10:13000", "--output", str(self.tmp / "verify.json")])
        self.assertEqual(code, 0)
        result = json.loads((self.tmp / "verify.json").read_text())
        self.assertEqual(result["outcome"], "pass")
        self.assertEqual(result["allowed_probes"], ["/api/health"])
        self.assertEqual(artex_cli.main(["verify", "--policy", str(self.policy_path), "--trusted-keys", str(self.keys_path), "--target", "http://192.0.2.10:13001"]), 4)
        self.assertEqual(artex_cli.main(["verify", "--bundle", str(self.tmp / "missing.zip")]), 1)
        with self.assertRaises(SystemExit) as ctx:
            artex_cli.main(["verify"])
        self.assertEqual(ctx.exception.code, 2)
        with self.assertRaises(SystemExit) as ctx:
            artex_cli.main(["scan"])
        self.assertEqual(ctx.exception.code, 2)
        help_out = artex_cli.build_parser().format_help()
        for marker in ("scan", "retest", "report", "verify"):
            self.assertIn(marker, help_out)


if __name__ == "__main__":
    unittest.main()
