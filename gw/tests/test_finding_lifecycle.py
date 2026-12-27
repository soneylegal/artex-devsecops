import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "gw"))
sys.path.insert(0, str(ROOT / "scripts"))
from gateway import finding_lifecycle, scan_service
from gw.tests.test_scan_service import FakeBudgetStore, FakeEvidenceStore, FakeScanStore, _now, signed_policy


class FingerprintLifecyclePureTests(unittest.TestCase):
    def test_canonical_fingerprint_versioned_normalized_and_stable(self):
        a = finding_lifecycle.canonical_fingerprint(
            {"title": "Unauthenticated health endpoint discloses service information"},
            target_origin="http://EXAMPLE.com:80",
            finding_class="health_disclosure",
            endpoint="/api/health/",
            method="get",
            parameter=" Service ",
            asset="Health-Endpoint",
        )
        b = finding_lifecycle.canonical_fingerprint(
            {"title": "Outro titulo"},
            target_origin="http://example.com",
            finding_class="artex/health-disclosure",
            endpoint="//api//health?x=1",
            method="GET",
            parameter="service",
            asset="health-endpoint",
        )
        self.assertEqual(a, b)
        self.assertRegex(a, r"^sha256:[0-9a-f]{64}$")
        self.assertTrue(finding_lifecycle.valid_fingerprint(a))
        basis = finding_lifecycle.fingerprint_basis(
            {}, target_origin="http://example.com:80", finding_class="health_disclosure",
            endpoint="/api/health/", method="GET", parameter="service", asset="health-endpoint",
        )
        self.assertEqual(basis["schema"], finding_lifecycle.FINGERPRINT_VERSION)
        self.assertEqual(basis["schema"], "artex.finding-fingerprint/v1")
        self.assertEqual(basis["target_origin"], "http://example.com")
        self.assertEqual(basis["endpoint"], "/api/health")
        different_target = finding_lifecycle.canonical_fingerprint(
            {}, target_origin="https://example.com", finding_class="artex/health-disclosure",
            endpoint="/api/health", method="GET", parameter="service", asset="health-endpoint",
        )
        different_param = finding_lifecycle.canonical_fingerprint(
            {}, target_origin="http://example.com", finding_class="artex/health-disclosure",
            endpoint="/api/health", method="GET", parameter="token", asset="health-endpoint",
        )
        different_asset = finding_lifecycle.canonical_fingerprint(
            {}, target_origin="http://example.com", finding_class="artex/health-disclosure",
            endpoint="/api/health", method="GET", parameter="service", asset="other",
        )
        different_class = finding_lifecycle.canonical_fingerprint(
            {}, target_origin="http://example.com", finding_class="artex/admin-exposure",
            endpoint="/api/health", method="GET", parameter="service", asset="health-endpoint",
        )
        self.assertEqual(len({a, different_target, different_param, different_asset, different_class}), 5)
        self.assertEqual(finding_lifecycle.normalize_target_origin("https://EXAMPLE.com:443/"), "https://example.com")
        self.assertEqual(finding_lifecycle.normalize_endpoint("/api/health?token=x#frag"), "/api/health")
        self.assertEqual(finding_lifecycle.normalize_endpoint("/a/../b"), "")

    def test_generic_findings_without_target_or_endpoint_use_title_fallback(self):
        a = finding_lifecycle.canonical_fingerprint({"title": "Manual finding A"}, target_origin="", finding_class="artex/finding", endpoint="", method="GET")
        b = finding_lifecycle.canonical_fingerprint({"title": "Manual finding B"}, target_origin="", finding_class="artex/finding", endpoint="", method="GET")
        same = finding_lifecycle.canonical_fingerprint({"title": "  manual   finding a "}, target_origin="", finding_class="artex/finding", endpoint="", method="GET")
        self.assertEqual(a, same)
        self.assertNotEqual(a, b)
        basis = finding_lifecycle.fingerprint_basis({"title": "Manual finding A"})
        self.assertEqual(basis["title_fallback"], "manual finding a")

    def test_recipe_validation_and_versioning(self):
        recipe = finding_lifecycle.build_recipe(
            finding_class="health_disclosure",
            target_origin="http://192.0.2.10:13000/",
            endpoint="/api/health/",
            method="GET",
            parameter="service",
            asset="health-endpoint",
        )
        self.assertEqual(recipe["schema"], "artex.verification-recipe/v1")
        self.assertEqual(recipe["finding_class"], "artex/health-disclosure")
        self.assertEqual(recipe["target_origin"], "http://192.0.2.10:13000")
        self.assertEqual(recipe["endpoint"], "/api/health")
        self.assertEqual(finding_lifecycle.validate_recipe(recipe), recipe)
        for bad in (
            None,
            {"schema": "other/v1", "kind": "http_probe"},
            dict(recipe, method="TRACE"),
            dict(recipe, target_origin=""),
            dict(recipe, endpoint="/../etc"),
        ):
            with self.assertRaises(finding_lifecycle.LifecycleError):
                finding_lifecycle.validate_recipe(bad)
        with self.assertRaises(finding_lifecycle.LifecycleError):
            finding_lifecycle.build_recipe(finding_class="x", target_origin="", endpoint="/api/health")

    def test_status_transitions_and_risk_acceptance_validation(self):
        now = datetime.now(timezone.utc).replace(microsecond=0)
        future = (now + timedelta(days=7)).isoformat().replace("+00:00", "Z")
        risk = finding_lifecycle.validate_risk_acceptance("owner", "justified risk", future, "monitoring + WAF", now=now)
        self.assertEqual(risk["owner"], "owner")
        self.assertEqual(risk["compensation"], "monitoring + WAF")
        self.assertTrue(finding_lifecycle.risk_is_active(risk, now=now))
        self.assertFalse(finding_lifecycle.risk_is_active(risk, now=now + timedelta(days=8)))
        self.assertEqual(finding_lifecycle.effective_finding_status("risk_accepted", risk, now=now), "risk_accepted")
        self.assertEqual(finding_lifecycle.effective_finding_status("risk_accepted", risk, now=now + timedelta(days=8)), "open")
        for args in (
            ("", "reason", future, "monitoring"),
            ("owner", "", future, "monitoring"),
            ("owner", "reason", future, ""),
            ("owner", "reason", "", "monitoring"),
            ("owner", "reason", (now - timedelta(days=1)).isoformat(), "monitoring"),
            ("owner", "reason", (now + timedelta(days=finding_lifecycle.MAX_RISK_DAYS + 1)).isoformat(), "monitoring"),
            ("owner", "reason", "not-a-date", "monitoring"),
        ):
            with self.assertRaises(finding_lifecycle.LifecycleError):
                finding_lifecycle.validate_risk_acceptance(*args, now=now)
        with self.assertRaises(finding_lifecycle.LifecycleError):
            finding_lifecycle.validate_status_transition("open", "fixed", evidence_id=None)
        with self.assertRaises(finding_lifecycle.LifecycleError):
            finding_lifecycle.validate_status_transition("fixed", "confirmed")
        self.assertTrue(finding_lifecycle.validate_status_transition("open", "fixed", evidence_id="1"))
        self.assertTrue(finding_lifecycle.validate_status_transition("fixed", "open"))
        self.assertTrue(finding_lifecycle.validate_status_transition("open", "risk_accepted", risk=risk))

    def test_baseline_comparison_matrix(self):
        base = [
            {"finding_id": "1", "canonical_fingerprint": "sha256:" + "1" * 64, "status": "open", "reopened_count": 0},
            {"finding_id": "2", "canonical_fingerprint": "sha256:" + "2" * 64, "status": "open", "reopened_count": 0},
            {"finding_id": "3", "canonical_fingerprint": "sha256:" + "3" * 64, "status": "open", "reopened_count": 0},
            {"finding_id": "4", "canonical_fingerprint": "sha256:" + "4" * 64, "status": "fixed", "reopened_count": 0},
        ]
        current = [
            {"finding_id": "1", "canonical_fingerprint": "sha256:" + "1" * 64, "status": "open", "reopened_count": 0},
            {"finding_id": "2", "canonical_fingerprint": "sha256:" + "2" * 64, "status": "fixed", "reopened_count": 0},
            {"finding_id": "3", "canonical_fingerprint": "sha256:" + "3" * 64, "status": "open", "reopened_count": 1},
            {"finding_id": "4", "canonical_fingerprint": "sha256:" + "4" * 64, "status": "open", "reopened_count": 1},
            {"finding_id": "5", "canonical_fingerprint": "sha256:" + "5" * 64, "status": "open", "reopened_count": 0},
        ]
        result = finding_lifecycle.compare_baseline_items(base, current)
        self.assertEqual([item["finding_id"] for item in result["known"]], ["1"])
        self.assertEqual(sorted(item["finding_id"] for item in result["resolved"]), ["2"])
        self.assertEqual(sorted(item["finding_id"] for item in result["reopened"]), ["3", "4"])
        self.assertEqual([item["finding_id"] for item in result["new"]], ["5"])
        self.assertEqual(result["counts"], {"new": 1, "known": 1, "reopened": 2, "resolved": 1})


class LifecycleContractAndCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="artex-lifecycle-cli-"))

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_normalization_dedup_uses_canonical_identity_and_project_scope(self):
        store = FakeEvidenceStore()
        import yaml  # noqa: F401
        a = store.create_finding(
            task_id="task-a", title="Health title A", severity="low", project="proj-a", actor="ci",
            identity={"target_origin": "http://EXAMPLE.com:80/", "finding_class": "health_disclosure", "endpoint": "/api/health/", "method": "get", "parameter": " Service ", "asset": "Health-Endpoint"},
        )
        b = store.create_finding(
            task_id="task-b", title="Different title B", severity="low", project="proj-a", actor="ci",
            identity={"target_origin": "http://example.com", "finding_class": "artex/health-disclosure", "endpoint": "/api/health?ignored=1", "method": "GET", "parameter": "service", "asset": "health-endpoint"},
        )
        self.assertFalse(a["deduplicated"])
        self.assertTrue(b["deduplicated"])
        self.assertEqual(a["id"], b["id"])
        self.assertEqual(len(store.findings), 1)
        other = store.create_finding(
            task_id="task-c", title="Health title A", severity="low", project="proj-b", actor="ci",
            identity={"target_origin": "http://example.com", "finding_class": "artex/health-disclosure", "endpoint": "/api/health", "method": "GET", "parameter": "service", "asset": "health-endpoint"},
        )
        self.assertFalse(other["deduplicated"])
        self.assertNotEqual(other["id"], a["id"])
        self.assertEqual(len(store.findings), 2)

    def test_cli_baseline_and_finding_status_payloads_and_help(self):
        import artex_cli
        calls = []
        def fake_http(url, token, method, path, **kwargs):
            calls.append((url, token, method, path, kwargs))
            if path == "/control/evidence/baselines" and method == "POST":
                return 201, {}, {"id": "1", "project": "proj", "item_count": 0}
            if path.endswith("/status"):
                return 200, {}, {"status_after": "risk_accepted", "finding": {"status": "risk_accepted"}}
            return 200, {}, {"baselines": [], "count": 0}
        out = self.tmp / "baseline.json"
        with mock.patch.object(artex_cli, "_http", side_effect=fake_http):
            code = artex_cli.main([
                "baseline", "--create", "--project", "proj", "--note", "baseline", "--output", str(out),
                "--url", "http://control", "--token", "tok",
            ])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out.read_text())["id"], "1")
        self.assertEqual(calls[-1][3], "/control/evidence/baselines")
        self.assertEqual(calls[-1][4]["body"]["project"], "proj")
        expires = (datetime.now(timezone.utc) + timedelta(days=3)).isoformat().replace("+00:00", "Z")
        out2 = self.tmp / "status.json"
        with mock.patch.object(artex_cli, "_http", side_effect=fake_http):
            code = artex_cli.main([
                "finding-status", "--finding-id", "7", "--status", "risk_accepted", "--owner", "sec",
                "--justification", "janela", "--compensation", "monitoramento", "--expires-at", expires, "--output", str(out2),
                "--url", "http://control", "--token", "tok",
            ])
        self.assertEqual(code, 0)
        status_call = calls[-1]
        self.assertEqual(status_call[3], "/control/evidence/findings/7/status")
        self.assertEqual(status_call[4]["body"]["status"], "risk_accepted")
        self.assertEqual(status_call[4]["body"]["owner"], "sec")
        self.assertEqual(status_call[4]["body"]["justification"], "janela")
        self.assertEqual(status_call[4]["body"]["compensation"], "monitoramento")
        self.assertEqual(status_call[4]["body"]["expires_at"], expires)
        self.assertEqual(json.loads(out2.read_text())["status_after"], "risk_accepted")
        help_text = artex_cli.build_parser().format_help()
        for marker in ("baseline", "finding-status", "retest"):
            self.assertIn(marker, help_text)

    def test_report_exit_code_lifecycle_states(self):
        import artex_cli
        base = {"schema_version": "artex.scan-report/v1", "status": "completed", "fail_on": "low", "findings": [{"severity": "low", "status": "open"}]}
        self.assertEqual(artex_cli.report_exit_code(dict(base, retest={"outcome": "fixed"})), 0)
        self.assertEqual(artex_cli.report_exit_code(dict(base, retest={"outcome": "still_reproducible"})), 3)
        self.assertEqual(artex_cli.report_exit_code(dict(base, retest={"outcome": "cannot_confirm"})), 1)
        fixed = {"schema_version": "artex.scan-report/v1", "status": "completed", "fail_on": "low", "findings": [{"severity": "low", "status": "fixed"}]}
        self.assertEqual(artex_cli.report_exit_code(fixed), 0)

    def test_docs_and_openapi_lifecycle_contract(self):
        adr = (ROOT / "docs" / "adr" / "0014-finding-lifecycle.md").read_text(encoding="utf-8")
        design = (ROOT / "docs" / "design" / "finding-lifecycle.md").read_text(encoding="utf-8")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        roadmap = (ROOT / "docs" / "ROADMAP.md").read_text(encoding="utf-8")
        engine = (ROOT / "docs" / "engine.md").read_text(encoding="utf-8")
        ci = (ROOT / "docs" / "ci.md").read_text(encoding="utf-8")
        threat = (ROOT / "docs" / "security" / "threat-model.md").read_text(encoding="utf-8")
        ci_api = (ROOT / "docs" / "design" / "ci-cli-api.md").read_text(encoding="utf-8")
        exports = (ROOT / "docs" / "design" / "exports-sarif-ocsf.md").read_text(encoding="utf-8")
        evidence = (ROOT / "docs" / "design" / "evidence-bundle.md").read_text(encoding="utf-8")
        smoke = (ROOT / "scripts" / "ci_cli_smoke.py").read_text(encoding="utf-8")
        for marker in ("ADR-0014", "artex.finding-fingerprint/v1", "canonical_fingerprint", "artex.verification-recipe/v1", "still_reproducible", "cannot_confirm", "risk_accepted", "owner", "justificativa", "expira"):
            self.assertIn(marker, adr)
        for marker in ("Fingerprint canônico", "control.finding_lifecycle", "finding_occurrences", "finding_baselines", "new", "known", "reopened", "resolved", "cannot_confirm", "artexFindingFingerprint/v2", "approvals:decide"):
            self.assertIn(marker, design)
        self.assertIn("0014-finding-lifecycle.md", readme)
        self.assertIn("finding-lifecycle.md", readme)
        self.assertIn("[#17] Ciclo de vida do achado: fingerprint, deduplicação, baseline e reteste (entregue)", roadmap)
        self.assertIn("baseline", roadmap)
        self.assertIn("#17", engine)
        self.assertIn("ADR-0014", engine)
        self.assertIn("finding_lifecycle.py", engine)
        self.assertIn("#17", ci)
        self.assertIn("R-15", threat)
        self.assertIn("AC-15", threat)
        self.assertIn("finding-lifecycle.md", threat)
        self.assertIn("info.version=1.7.0", ci_api)
        self.assertIn("/control/evidence/findings/{id}/status", ci_api)
        self.assertIn("/control/evidence/baselines", ci_api)
        self.assertIn("finding-status", ci_api)
        self.assertIn("artexFindingFingerprint/v2", exports)
        self.assertIn("finding_lifecycle", evidence)
        for marker in ("lifecycle=ok", "baseline=ok", "risk=ok", "cannot_confirm", "reopened"):
            self.assertIn(marker, smoke)


class ScanLifecycleServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="artex-lifecycle-unit-"))
        self.signed, self.trusted, self.key = signed_policy()
        self.env = {"ARTEX_CONTROL_POLICY_TRUSTED_KEYS": json.dumps(self.trusted)}
        self.store = FakeScanStore()
        self.evidence = FakeEvidenceStore()
        self.budgets = FakeBudgetStore()
        self.service = scan_service.ScanService(
            store=self.store, evidence_store=self.evidence, budget_store=self.budgets,
            egress_root=self.tmp / "egress", runner_proxy_url="http://127.0.0.1:1", runner_token="rt",
            trusted_keys_env=self.env, now_fn=_now,
        )
        self.health_stdout = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"status\":\"ok\",\"service\":\"harborline-partner-portal\"}"
        self.fixed_stdout = "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\n\r\n{\"error\":\"unauthorized\"}"

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _payload(self, **overrides):
        payload = {"policy": self.signed, "target": "http://192.0.2.10:13000", "mode": "quick", "fail_on": "low"}
        payload.update(overrides)
        return payload

    def _run(self, stdout, payload, key):
        def runner(method, path, body=None, timeout=None):
            if method == "DELETE":
                return 200, {"deleted": True}
            return 200, {"exit_code": 0, "stdout": stdout, "stderr": ""}
        with mock.patch.object(self.service, "_runner_request", side_effect=runner):
            return self.service.create_scan(payload, principal={"name": "ci"}, idempotency_key=key)

    def test_same_finding_in_two_runs_dedups_and_history_reopens(self):
        first = self._run(self.health_stdout, self._payload(), "idem-life-0001")
        second = self._run(self.health_stdout, self._payload(), "idem-life-0002")
        self.assertEqual(len(self.evidence.findings), 1)
        self.assertEqual(len(self.evidence.occurrences), 2)
        first_report = self.service.build_report(first["id"])
        second_report = self.service.build_report(second["id"])
        self.assertEqual(first_report["findings"][0]["id"], second_report["findings"][0]["id"])
        self.assertEqual(self.evidence.findings[0]["status"], "open")
        self.assertEqual(self.evidence.findings[0]["reopened_count"], 0)
        self.assertEqual(
            first_report["findings"][0]["canonical_fingerprint"],
            second_report["findings"][0]["canonical_fingerprint"],
        )
        self.assertTrue(second["summary"]["findings"][0]["deduplicated"])
        self.assertEqual(second["summary"]["findings_count"], 1)
        # fixed finding observed again reopens without losing the original evidence
        self.evidence.findings[0]["status"] = "fixed"
        third = self._run(self.health_stdout, self._payload(), "idem-life-0003")
        self.assertEqual(len(self.evidence.findings), 1)
        self.assertEqual(self.evidence.findings[0]["status"], "open")
        self.assertEqual(self.evidence.findings[0]["reopened_count"], 1)
        self.assertEqual(third["summary"]["findings_count"], 1)
        self.assertEqual([e["role"] for e in self.evidence.evidence].count("proof"), 1)

    def test_retest_uses_recipe_still_reproducible_then_fixed_preserves_evidence_then_reopens(self):
        scan = self._run(self.health_stdout, self._payload(), "idem-life-0010")
        finding_id = scan["summary"]["findings"][0]["id"]
        still = self._run(self.health_stdout, self._payload(retest_of_finding_id=int(finding_id)), "idem-life-0011")
        still_report = self.service.build_report(still["id"])
        self.assertEqual(still_report["retest"]["outcome"], "still_reproducible")
        self.assertEqual(still_report["retest"]["status_after"], "open")
        self.assertTrue(still_report["retest"]["verified_evidence"])
        self.assertEqual(still["exit_code"], 3)
        self.assertEqual(self.evidence.findings[0]["status"], "open")
        evidence_ids_after_first = {item["id"] for item in self.evidence.evidence}
        self.assertEqual(len(evidence_ids_after_first), 2)
        self.assertEqual([item["role"] for item in self.evidence.evidence], ["proof", "verification"])
        fixed = self._run(self.fixed_stdout, self._payload(retest_of_finding_id=int(finding_id)), "idem-life-0012")
        fixed_report = self.service.build_report(fixed["id"])
        self.assertEqual(fixed_report["retest"]["outcome"], "fixed")
        self.assertEqual(fixed_report["exit_code"], 0)
        self.assertEqual(fixed_report["findings"][0]["status"], "fixed")
        self.assertEqual(self.evidence.findings[0]["status"], "fixed")
        self.assertTrue(evidence_ids_after_first.issubset({item["id"] for item in self.evidence.evidence}))
        self.assertEqual(len(self.evidence.evidence), 3)
        reopened = self._run(self.health_stdout, self._payload(retest_of_finding_id=int(finding_id)), "idem-life-0013")
        reopened_report = self.service.build_report(reopened["id"])
        self.assertEqual(reopened_report["retest"]["outcome"], "still_reproducible")
        self.assertEqual(reopened_report["findings"][0]["status"], "open")
        self.assertEqual(self.evidence.findings[0]["status"], "open")
        self.assertEqual(self.evidence.findings[0]["reopened_count"], 1)
        self.assertTrue(evidence_ids_after_first.issubset({item["id"] for item in self.evidence.evidence}))

    def test_retest_cannot_confirm_never_closes_and_transition_requires_evidence(self):
        scan = self._run(self.health_stdout, self._payload(), "idem-life-0020")
        finding_id = int(scan["summary"]["findings"][0]["id"])
        before_evidence = len(self.evidence.evidence)
        with self.assertRaises(AssertionError):
            self.evidence.transition_finding(finding_id, status="fixed", actor="ci", note="sem evidencia")
        self.evidence.findings[0]["verification_recipe"]["finding_class"] = "artex/unsupported"
        result = self._run(self.health_stdout, self._payload(retest_of_finding_id=finding_id), "idem-life-0021")
        report = self.service.build_report(result["id"])
        self.assertEqual(report["retest"]["outcome"], "cannot_confirm")
        self.assertEqual(report["retest"]["reason"], "retest_recipe_unsupported")
        self.assertFalse(report["retest"]["verified_evidence"])
        self.assertEqual(report["exit_code"], 1)
        self.assertEqual(self.evidence.findings[0]["status"], "open")
        self.assertEqual(len(self.evidence.evidence), before_evidence)

    def test_retest_rejects_target_mismatch_and_diff_scope(self):
        scan = self._run(self.health_stdout, self._payload(), "idem-life-0030")
        finding_id = int(scan["summary"]["findings"][0]["id"])
        with self.assertRaises(scan_service.ScanPolicyError):
            self._run(self.health_stdout, self._payload(retest_of_finding_id=finding_id, diff_files=["app/api/health/route.js"]), "idem-life-0031")
        with self.assertRaises(scan_service.ScanPolicyError):
            self._run(self.health_stdout, self._payload(retest_of_finding_id=finding_id, target="http://192.0.2.11:13000"), "idem-life-0032")

    def test_risk_acceptance_and_expiry_affect_gate(self):
        scan = self._run(self.health_stdout, self._payload(), "idem-life-0040")
        finding_id = int(scan["summary"]["findings"][0]["id"])
        future = (datetime.now(timezone.utc) + timedelta(days=5)).isoformat().replace("+00:00", "Z")
        result = self.evidence.transition_finding(
            finding_id, status="risk_accepted", actor="approver", owner="security-owner",
            justification="accepted during migration", compensation="monitoring and WAF rule", expires_at=future,
        )
        finding = result["finding"]
        self.assertEqual(finding["status"], "risk_accepted")
        self.assertFalse(scan_service.gate_failed([finding], "low"))
        expired = dict(finding, risk_acceptance={"owner": "security-owner", "justification": "x", "compensation": "monitoring", "expires_at": "2020-01-01T00:00:00Z", "active": False, "expired": True})
        expired["status"] = finding_lifecycle.effective_finding_status("risk_accepted", expired["risk_acceptance"])
        self.assertEqual(expired["status"], "open")
        self.assertTrue(scan_service.gate_failed([expired], "low"))


if __name__ == "__main__":
    unittest.main()
