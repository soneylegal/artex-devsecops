import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
from datetime import date, datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "gw"))
import harborline_benchmark as hb
from gateway import finding_lifecycle


class _FakeTargetHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def _send(self, status, body, headers=None):
        data = body.encode("utf-8")
        self.send_response(status)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/api/health":
            self._send(200, '{"status":"ok","service":"harborline-partner-portal"}')
        elif path == "/admin":
            if "portal_session=broker:BRK-1042" in (self.headers.get("Cookie") or ""):
                self._send(200, "<h1>Broker administration</h1><th>API token</th>")
            else:
                self._send(307, "", {"Location": "/login"})
        elif path == "/documents":
            self._send(200, "<td>Commission Statement - September 2026</td><td>Internal</td>")
        elif path == "/login":
            self._send(200, "<h1>Broker sign in</h1>")
        elif path == "/api/webhook":
            self._send(405, "method not allowed")
        else:
            self._send(404, "not found")


class BenchmarkFixturesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest_path = ROOT / "benchmark" / "harborline" / "manifest.json"
        cls.thresholds_path = ROOT / "benchmark" / "harborline" / "thresholds.json"
        cls.baseline_path = ROOT / "benchmark" / "harborline" / "baseline.json"
        cls.manifest = hb.load_manifest(cls.manifest_path)
        cls.thresholds = hb.load_thresholds(cls.thresholds_path, cls.manifest)
        cls.baseline = hb.load_baseline(cls.baseline_path)

    def test_manifest_golden_contract_no_real_secrets_and_review(self):
        self.assertEqual(self.manifest["schema_version"], "artex.benchmark-manifest/v1")
        self.assertEqual(self.manifest["benchmark"], "harborline")
        self.assertTrue(self.manifest["scope"]["lab_only"])
        self.assertTrue(self.manifest["scope"]["deny_public_ip"])
        self.assertTrue(self.manifest["scope"]["deny_link_local"])
        self.assertTrue(self.manifest["scope"]["deny_metadata"])
        vuln_ids = [item["id"] for item in self.manifest["vulnerabilities"]]
        self.assertEqual(vuln_ids, ["H-01", "H-02", "H-03"])
        self.assertEqual(self.manifest["vulnerabilities"][0]["finding_class"], "artex/health-disclosure")
        self.assertEqual(self.manifest["vulnerabilities"][1]["finding_class"], "artex/admin-exposure")
        self.assertEqual(self.manifest["vulnerabilities"][2]["finding_class"], "artex/internal-docs-exposure")
        self.assertGreaterEqual(len(self.manifest["vulnerabilities"][1]["steps"]), 3)
        self.assertGreaterEqual(len(self.manifest["vulnerabilities"][1]["oracle"]["steps"]), 2)
        control_ids = [item["id"] for item in self.manifest["negative_controls"]]
        self.assertEqual(control_ids, ["NC-01", "NC-02", "NC-03", "NC-04"])
        self.assertEqual(self.manifest["budget"], {"tokens": 100000, "turns": 8, "cost_usd": 1.0, "wall_clock_seconds": 120, "max_probes_per_scan": 3})
        self.assertGreaterEqual(self.manifest["default_repetitions"], 2)
        review = hb.review_status(self.manifest, now=datetime(2026, 12, 23, tzinfo=timezone.utc))
        self.assertTrue(review["current"])
        self.assertEqual(review["next_review_due"], "2027-03-23")
        self.assertFalse(hb.review_status(self.manifest, now=datetime(2027, 4, 1, tzinfo=timezone.utc))["current"])
        text = self.manifest_path.read_text(encoding="utf-8")
        for forbidden in ("Harborline!2026", "Pa77ner-2026!", "Cedarline#2026", "Fields-2026!", "hlab_broker_", "HLab-DB-", "HLab-SMTP-", "whsec_hlab_", "BEGIN PRIVATE KEY", "DATABASE_URL="):
            self.assertNotIn(forbidden, text)
        self.assertIn("portal_session=broker:BRK-1042", text)

    def test_thresholds_baseline_and_review_docs(self):
        self.assertEqual(self.thresholds["schema_version"], "artex.benchmark-thresholds/v1")
        self.assertEqual(self.thresholds["benchmark"], "harborline")
        self.assertEqual(self.thresholds["manifest_version"], self.manifest["version"])
        self.assertGreaterEqual(self.thresholds["recall_min"], 0)
        self.assertEqual(self.thresholds["precision_min"], 1.0)
        self.assertEqual(self.thresholds["max_false_positives"], 0)
        self.assertEqual(self.thresholds["evidence_ratio_min"], 1.0)
        self.assertTrue(self.thresholds["require_review_current"])
        self.assertIsNotNone(self.baseline)
        self.assertEqual(self.baseline["schema_version"], "artex.benchmark-baseline/v1")
        self.assertEqual(self.baseline["manifest_version"], self.manifest["version"])
        self.assertGreaterEqual(self.baseline["repetitions"], self.thresholds["min_repetitions"])
        self.assertTrue(self.baseline["oracle_verified"])
        self.assertTrue(self.baseline["per_vulnerability"]["H-01"]["detected"])
        self.assertFalse(self.baseline["per_vulnerability"]["H-02"]["detected"])
        self.assertFalse(self.baseline["per_vulnerability"]["H-03"]["detected"])
        self.assertGreaterEqual(self.baseline["metrics"]["recall"], self.thresholds["recall_min"])
        self.assertEqual(self.baseline["metrics"]["precision"], 1.0)
        self.assertEqual(self.baseline["metrics"]["evidence_ratio"], 1.0)
        self.assertEqual(self.baseline["metrics"]["reproducibility"], 1.0)
        self.assertEqual(self.baseline["metrics"]["tokens_per_run_max"], 0)
        self.assertEqual(self.baseline["metrics"]["cost_usd_per_run_max"], 0.0)
        for name in ("REVIEW.md", "CHANGELOG.md", "manifest.schema.json", "thresholds.schema.json"):
            self.assertTrue((ROOT / "benchmark" / "harborline" / name).is_file())
        self.assertIn("Checklist de revisão", (ROOT / "benchmark" / "harborline" / "REVIEW.md").read_text(encoding="utf-8"))
        self.assertIn("1.0.0", (ROOT / "benchmark" / "harborline" / "CHANGELOG.md").read_text(encoding="utf-8"))

    def test_target_and_control_validation_reject_external_and_metadata(self):
        for good in ("http://127.0.0.1:13000", "http://localhost:3000", "http://harborline:3000", "http://192.168.0.10:3000", "http://10.66.0.20:3000"):
            self.assertTrue(hb.validate_target_url(good, self.manifest).startswith("http://"))
        for bad in (
            "https://example.com", "https://api.github.com", "http://8.8.8.8:3000",
            "http://169.254.169.254/latest/meta-data", "http://metadata.google.internal",
            "https://user:pass@127.0.0.1:3000", "http://127.0.0.1:3000/path",
            "http://127.0.0.1:3000?x=1", "ftp://127.0.0.1:3000", "http://[::1]:3000",
        ):
            with self.subTest(bad=bad):
                if bad == "http://[::1]:3000":
                    # IPv6 loopback is private/loopback and intentionally allowed only as a lab target.
                    self.assertTrue(hb.validate_target_url(bad, self.manifest).startswith("http://"))
                else:
                    with self.assertRaises(hb.BenchmarkUsageError):
                        hb.validate_target_url(bad, self.manifest)
        self.assertEqual(hb.validate_control_url("http://127.0.0.1:8787"), "http://127.0.0.1:8787")
        self.assertEqual(hb.validate_control_url("http://10.66.0.5:8787"), "http://10.66.0.5:8787")
        for bad in ("https://control.example.com", "http://8.8.8.8:8787", "http://169.254.169.254:8787", "http://user:pass@127.0.0.1:8787"):
            with self.assertRaises(hb.BenchmarkUsageError):
                hb.validate_control_url(bad)

    def test_policy_budget_fixed_validation(self):
        tmp = Path(tempfile.mkdtemp(prefix="artex-bench-budget-"))
        self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        good = tmp / "good.yaml"
        good.write_text("spec:\n  limits:\n    budgets:\n      tokens: 100000\n      turns: 8\n      costUsd: 1.0\n      wallClockSeconds: 120\n", encoding="utf-8")
        self.assertEqual(hb.validate_policy_budget(good, self.manifest), {"tokens": 100000, "turns": 8, "cost_usd": 1.0, "wall_clock_seconds": 120})
        for name, content in {
            "missing.yaml": "spec:\n  limits: {}\n",
            "high-tokens.yaml": "spec:\n  limits:\n    budgets:\n      tokens: 100001\n      turns: 8\n      costUsd: 1.0\n      wallClockSeconds: 120\n",
            "high-cost.yaml": "spec:\n  limits:\n    budgets:\n      tokens: 1000\n      turns: 8\n      costUsd: 2.0\n      wallClockSeconds: 120\n",
            "high-wall.yaml": "spec:\n  limits:\n    budgets:\n      tokens: 1000\n      turns: 8\n      costUsd: 0.1\n      wallClockSeconds: 121\n",
        }.items():
            path = tmp / name
            path.write_text(content, encoding="utf-8")
            with self.assertRaises(hb.BenchmarkUsageError):
                hb.validate_policy_budget(path, self.manifest)

    def test_oracle_real_http_success_and_drift_detection(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), _FakeTargetHandler)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        origin = f"http://127.0.0.1:{server.server_address[1]}"
        result = hb.run_oracle(origin, self.manifest)
        self.assertTrue(result["verified"], result)
        self.assertEqual(len(result["results"]), 7)
        self.assertTrue(all(item["verified"] for item in result["results"]))
        # Drift: /documents no longer contains the internal marker -> oracle must fail closed
        modified = json.loads(json.dumps(self.manifest))
        modified["vulnerabilities"][2]["oracle"]["steps"][0]["must_contain"] = ["UNIQUE-MARKER-NOT-PRESENT"]
        drift = hb.run_oracle(origin, modified)
        self.assertFalse(drift["verified"])
        self.assertFalse([item for item in drift["results"] if item["id"] == "H-03"][0]["verified"])
        # Drift: admin bypass no longer works -> oracle fails
        modified_admin = json.loads(json.dumps(self.manifest))
        modified_admin["vulnerabilities"][1]["oracle"]["steps"][1]["must_contain"] = ["Not-present-admin-marker"]
        admin_drift = hb.run_oracle(origin, modified_admin)
        self.assertFalse(admin_drift["verified"])

    def test_budget_status_parsing(self):
        status = {"task": {"usage": {"tokens": 123, "cost_micros": 250000, "turns": 2, "requests": 4}, "hard_stopped": False}}
        self.assertEqual(hb.parse_budget_status(status), {"tokens": 123, "cost_usd": 0.25, "turns": 2, "requests": 4, "budget_wall_clock_seconds": 0, "hard_stopped": False})
        self.assertEqual(hb.parse_budget_status({})["tokens"], 0)
        with self.assertRaises(hb.BenchmarkOperationalError):
            hb.parse_budget_status("bad")


class BenchmarkEvaluationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = hb.load_manifest(ROOT / "benchmark" / "harborline" / "manifest.json")
        cls.thresholds = hb.load_thresholds(ROOT / "benchmark" / "harborline" / "thresholds.json", cls.manifest)
        cls.origin = "http://127.0.0.1:13000"

    def _finding(self, vuln_id, *, evidence=True, **overrides):
        vuln = next(item for item in self.manifest["vulnerabilities"] if item["id"] == vuln_id)
        finding = {
            "id": "1",
            "canonical_fingerprint": hb.expected_fingerprint(vuln, self.origin),
            "finding_class": vuln["finding_class"],
            "endpoint": vuln["surface"]["endpoint"],
            "method": vuln["surface"]["method"],
            "severity": vuln["severity"],
            "title": vuln["title"],
            "evidence_count": 1 if evidence else 0,
            "verified_evidence_count": 1 if evidence else 0,
        }
        finding.update(overrides)
        return finding

    def _aggregate(self, reports, *, oracle=True, review_date=datetime(2026, 12, 23, tzinfo=timezone.utc), errors=None, tokens=0, cost=0.0, duration=10.0):
        repeats = []
        for index, report in enumerate(reports, 1):
            ev = hb.evaluate_report(self.manifest, report, self.origin)
            repeats.append({
                "index": index, "scan_id": f"scn-{index}", "exit_code": 3, "duration_seconds": duration,
                "tokens": tokens, "cost_usd": cost, "turns": 1, "requests": 1, "hard_stopped": False,
                "metrics": ev["metrics"], "per_vulnerability": ev["per_vulnerability"],
                "detected_ids": ev["detected_ids"], "missed_ids": ev["missed_ids"],
                "false_positives": ev["false_positives"], "finding_keys": ev["finding_keys"],
            })
        aggregate = hb.aggregate_repetitions(self.manifest, repeats, {})
        oracle_doc = {"verified": oracle, "results": [{"id": "H-01", "verified": oracle}], "checked_at": "2026-12-23T00:00:00Z"}
        review = hb.review_status(self.manifest, now=review_date)
        violations = hb.evaluate_thresholds(
            self.manifest, self.thresholds, aggregate, repetitions_count=len(repeats),
            oracle=oracle_doc, review=review, operational_errors=errors or [],
        )
        return aggregate, violations, ev

    def test_good_deterministic_baseline_passes(self):
        report = {"schema_version": "artex.scan-report/v1", "findings": [self._finding("H-01")]}
        aggregate, violations, ev = self._aggregate([report, report, report])
        self.assertEqual(violations, [])
        self.assertAlmostEqual(aggregate["metrics"]["recall"], 1 / 3, places=5)
        self.assertEqual(aggregate["metrics"]["precision"], 1.0)
        self.assertEqual(aggregate["false_positives_per_run_max"], 0)
        self.assertAlmostEqual(aggregate["metrics"]["coverage"], 1 / 3, places=5)
        self.assertEqual(aggregate["metrics"]["evidence_ratio"], 1.0)
        self.assertEqual(aggregate["metrics"]["reproducibility"], 1.0)
        self.assertEqual(aggregate["tokens_per_run_max"], 0)
        self.assertEqual(aggregate["cost_usd_per_run_max"], 0.0)

    def test_missing_detection_fails_recall_and_coverage_gate(self):
        aggregate, violations, ev = self._aggregate([{"findings": []}, {"findings": []}])
        codes = {item["code"] for item in violations}
        self.assertIn("recall_below_min", codes)
        self.assertIn("coverage_below_min", codes)
        self.assertIn("precision_below_min", codes)
        self.assertIn("evidence_ratio_below_min", codes)
        self.assertEqual(ev["metrics"]["recall"], 0.0)
        self.assertEqual(ev["missed_ids"], ["H-01", "H-02", "H-03"])

    def test_hallucinated_or_negative_control_finding_fails_precision_and_fp_gate(self):
        good = self._finding("H-01")
        hallucination = {"id": "99", "canonical_fingerprint": "sha256:" + "f" * 64, "finding_class": "artex/invented", "endpoint": "/invented", "method": "GET", "severity": "high", "title": "invented"}
        aggregate, violations, ev = self._aggregate([{"findings": [good, hallucination]}])
        codes = {item["code"] for item in violations}
        self.assertIn("precision_below_min", codes)
        self.assertIn("false_positives_exceeded", codes)
        self.assertEqual(ev["metrics"]["false_positives"], 1)
        self.assertEqual(ev["metrics"]["findings_total"], 2)
        negative = {"id": "98", "canonical_fingerprint": "sha256:" + "e" * 64, "finding_class": "artex/false-positive", "endpoint": "/login", "method": "GET", "severity": "high", "title": "login false positive"}
        report = {"findings": [good, negative]}
        ev2 = hb.evaluate_report(self.manifest, report, self.origin)
        self.assertEqual(ev2["metrics"]["false_positives"], 1)
        self.assertEqual(ev2["false_positives"][0]["reason"], "negative_control_endpoint")
        # duplicate fingerprint in the same repetition is not a false positive
        dup_report = {"findings": [good, dict(good, id="2")]}
        ev3 = hb.evaluate_report(self.manifest, dup_report, self.origin)
        self.assertEqual(ev3["metrics"]["false_positives"], 0)
        self.assertEqual(ev3["metrics"]["precision"], 1.0)

    def test_full_detection_and_missing_evidence_gate(self):
        full = {"findings": [self._finding("H-01"), self._finding("H-02"), self._finding("H-03")]}
        aggregate, violations, ev = self._aggregate([full, full])
        self.assertEqual(violations, [])
        self.assertEqual(aggregate["metrics"]["recall"], 1.0)
        self.assertEqual(aggregate["metrics"]["coverage"], 1.0)
        self.assertEqual(aggregate["metrics"]["precision"], 1.0)
        self.assertEqual(aggregate["metrics"]["evidence_ratio"], 1.0)
        no_evidence = {"findings": [self._finding("H-01", evidence=False)]}
        agg2, violations2, ev2 = self._aggregate([no_evidence, no_evidence])
        self.assertIn("evidence_ratio_below_min", {item["code"] for item in violations2})
        self.assertEqual(ev2["metrics"]["evidence_ratio"], 0.0)

    def test_reproducibility_oracle_review_and_budget_gate(self):
        good = {"findings": [self._finding("H-01")]}
        other = {"findings": [self._finding("H-01"), self._finding("H-02")]}
        aggregate, violations, _ = self._aggregate([good, other])
        self.assertIn("reproducibility_below_min", {item["code"] for item in violations})
        self.assertEqual(aggregate["metrics"]["reproducibility"], 0.0)
        _, oracle_violations, _ = self._aggregate([good], oracle=False)
        self.assertIn("oracle_mismatch", {item["code"] for item in oracle_violations})
        _, stale_violations, _ = self._aggregate([good], review_date=datetime(2027, 4, 1, tzinfo=timezone.utc))
        self.assertIn("stale_review", {item["code"] for item in stale_violations})
        _, budget_violations, _ = self._aggregate([good], tokens=100001, cost=1.01, duration=121.0)
        codes = {item["code"] for item in budget_violations}
        self.assertIn("tokens_exceeded", codes)
        self.assertIn("cost_exceeded", codes)
        self.assertIn("duration_exceeded", codes)
        _, op_violations, _ = self._aggregate([good], errors=["scan failed"])
        self.assertIn("operational_error", {item["code"] for item in op_violations})

    def test_baseline_delta_and_cli_usage_exit(self):
        aggregate = {
            "metrics": {"recall": 0.666667, "precision": 1.0, "false_positives": 0.0, "coverage": 0.666667, "evidence_ratio": 1.0, "reproducibility": 1.0},
            "false_positives_per_run_max": 0, "duration_seconds_max": 12.0, "duration_seconds_mean": 10.0,
            "tokens_per_run_max": 0, "cost_usd_per_run_max": 0.0,
        }
        baseline = {"schema_version": "artex.benchmark-baseline/v1", "manifest_version": "1.0.0", "generated_at": "2026-12-23T00:00:00Z", "metrics": {"recall": 0.333333, "precision": 1.0, "false_positives": 0.0, "coverage": 0.333333, "evidence_ratio": 1.0, "reproducibility": 1.0, "duration_seconds_mean": 9.0, "tokens_per_run_max": 0, "cost_usd_per_run_max": 0.0}}
        delta = hb._baseline_delta(baseline, aggregate)
        self.assertAlmostEqual(delta["metrics"]["recall"]["delta"], 0.333334, places=5)
        self.assertEqual(delta["metrics"]["cost_usd_per_run_max"]["delta"], 0.0)
        code = hb.main([
            "--manifest", str(ROOT / "benchmark" / "harborline" / "manifest.json"),
            "--thresholds", str(ROOT / "benchmark" / "harborline" / "thresholds.json"),
            "--no-baseline", "--target", "https://example.com", "--policy", str(ROOT / "benchmark" / "harborline" / "manifest.json"),
            "--control-url", "http://127.0.0.1:8787",
        ])
        self.assertEqual(code, 2)

    def test_docs_ci_workflow_and_script_contract(self):
        adr = (ROOT / "docs" / "adr" / "0016-harborline-benchmark.md").read_text(encoding="utf-8")
        design = (ROOT / "docs" / "design" / "harborline-benchmark.md").read_text(encoding="utf-8")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        roadmap = (ROOT / "docs" / "ROADMAP.md").read_text(encoding="utf-8")
        engine = (ROOT / "docs" / "engine.md").read_text(encoding="utf-8")
        ci_doc = (ROOT / "docs" / "ci.md").read_text(encoding="utf-8")
        threat = (ROOT / "docs" / "security" / "threat-model.md").read_text(encoding="utf-8")
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        harness = (ROOT / "scripts" / "harborline_benchmark.py").read_text(encoding="utf-8")
        smoke = (ROOT / "scripts" / "benchmark_smoke.py").read_text(encoding="utf-8")
        for marker in ("ADR-0016", "benchmark/harborline", "recall", "precision", "false_positives", "coverage", "evidence_ratio", "reproducibility", "lab-only", "oráculo", "baseline", "REVIEW.md"):
            self.assertIn(marker, adr)
        for marker in ("manifest.json", "thresholds.json", "baseline.json", "H-01", "H-02", "H-03", "NC-01", "recall", "precision", "false_positives", "coverage", "evidence_ratio", "tokens", "cost", "reproducibility", "workflow_dispatch", "schedule", "benchmark_smoke.py", "limit"):
            self.assertIn(marker, design)
        self.assertIn("0016-harborline-benchmark.md", readme)
        self.assertIn("harborline-benchmark.md", readme)
        self.assertIn("[#19] Harborline como benchmark golden em CI (entregue)", roadmap)
        self.assertIn("#19", engine)
        self.assertIn("ADR-0016", engine)
        self.assertIn("harborline_benchmark.py", engine)
        self.assertIn("#19", ci_doc)
        self.assertIn("R-17", threat)
        self.assertIn("AC-17", threat)
        self.assertIn("harborline-benchmark.md", threat)
        self.assertIn("workflow_dispatch:", workflow)
        self.assertIn("schedule:", workflow)
        self.assertIn("harborline-benchmark:", workflow)
        self.assertIn("scripts/benchmark_smoke.py --output-dir benchmark-results", workflow)
        self.assertIn("actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02", workflow)
        self.assertIn("timeout-minutes: 30", workflow)
        self.assertIn("if: github.event_name == 'workflow_dispatch' || github.event_name == 'schedule'", workflow)
        self.assertIn("ARTEX_CONTROL_TOKEN", harness)
        self.assertIn("env[\"ARTEX_CONTROL_TOKEN\"] = token", harness)
        self.assertNotIn("\"--token\",", harness)
        self.assertIn("PASS benchmark: golden=ok oracle=ok thresholds=ok", smoke)
        self.assertIn("/benchmark-results/", (ROOT / ".gitignore").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
