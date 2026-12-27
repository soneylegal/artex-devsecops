import json
import os
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "gw"))
sys.path.insert(0, str(ROOT / "scripts"))
from gateway import observability, tracing, usage_ledger
import artex_cli


class MetricsRegistryTests(unittest.TestCase):
    def test_prometheus_rendering_labels_whitelist_secret_sanitization_and_histogram(self):
        registry = observability.MetricsRegistry()
        registry.register("artex_test_requests_total", "counter", "test counter")
        registry.register("artex_test_gauge", "gauge", "test gauge")
        registry.register("artex_test_latency_seconds", "histogram", "test histogram")
        registry.inc("artex_test_requests_total", {"method": "GET", "path": "/control/scans/{scan_id}", "model": "deepseek-flash"})
        registry.inc("artex_test_requests_total", {"method": "POST", "model": "sk-SECRET-TOKEN", "email": "alice@example.test", "unknown": "x"})
        registry.set_gauge("artex_test_gauge", {"project": "proj-1", "token": "artx_svc_secret"}, 3)
        registry.observe("artex_test_latency_seconds", {"method": "POST"}, 0.07)
        registry.observe("artex_test_latency_seconds", {"method": "POST"}, 0.75)
        text = registry.render()
        self.assertIn("# TYPE artex_test_requests_total counter", text)
        self.assertIn('artex_test_requests_total{method="GET",model="deepseek-flash",path="/control/scans/{scan_id}"} 1', text)
        self.assertIn('model="other"', text)
        self.assertNotIn("sk-SECRET", text)
        self.assertNotIn("alice@example.test", text)
        self.assertNotIn("email=", text)
        self.assertNotIn("unknown=", text)
        self.assertNotIn("artx_svc_secret", text)
        self.assertNotIn("token=", text)
        self.assertIn("artex_test_latency_seconds_bucket", text)
        self.assertIn('le="0.05"} 0', text)
        self.assertIn('le="0.1"} 1', text)
        self.assertIn('le="1"} 2', text)
        self.assertIn('le="+Inf"} 2', text)
        self.assertIn("artex_test_latency_seconds_sum", text)
        self.assertIn("artex_test_latency_seconds_count", text)
        self.assertEqual(registry.counter_total("artex_test_requests_total"), 2.0)
        registry.reset()
        self.assertEqual(registry.counter_total("artex_test_requests_total"), 0.0)

    def test_gateway_request_metrics_tokens_cost_errors_and_labels(self):
        registry = observability.MetricsRegistry()
        for name, kind, help_text in (
            ("artex_gateway_requests_total", "counter", "requests"),
            ("artex_gateway_request_duration_seconds", "histogram", "latency"),
            ("artex_gateway_tokens_total", "counter", "tokens"),
            ("artex_gateway_cost_usd_total", "counter", "cost"),
            ("artex_gateway_errors_total", "counter", "errors"),
            ("artex_gateway_requests_in_flight", "gauge", "in flight"),
        ):
            registry.register(name, kind, help_text)
        observability.record_gateway_request(
            method="POST", path="/v1/chat/completions", status=200, model="deepseek-flash",
            duration_seconds=0.42, usage={"prompt_tokens": 100, "completion_tokens": 50}, registry=registry,
        )
        observability.record_gateway_request(
            method="GET", path="/v1/models", status=500, model="sk-secret-key",
            duration_seconds=0.2, error_kind="upstream_error", client_disconnected=True, registry=registry,
        )
        text = registry.render()
        self.assertIn('artex_gateway_requests_total{method="POST",model="deepseek-flash",path="/chat/completions",status="200"} 1', text)
        self.assertIn('artex_gateway_requests_total{method="GET",model="other",path="/models",status="500"} 1', text)
        self.assertIn('artex_gateway_tokens_total{direction="input",model="deepseek-flash"} 100', text)
        self.assertIn('artex_gateway_tokens_total{direction="output",model="deepseek-flash"} 50', text)
        self.assertIn('artex_gateway_cost_usd_total{estimated="true",model="deepseek-flash"}', text)
        cost = 0.0001 * 0.27 + 0.00005 * 1.10
        self.assertIn('artex_gateway_cost_usd_total{estimated="true",model="deepseek-flash"} 0.000082', text)
        self.assertIn('artex_gateway_errors_total{kind="http_5xx"} 1', text)
        self.assertIn('artex_gateway_errors_total{kind="upstream_error"} 1', text)
        self.assertIn('artex_gateway_errors_total{kind="client_disconnect"} 1', text)
        self.assertNotIn("sk-secret", text)
        self.assertNotIn("prompt", text.lower())

    def test_metrics_allowed_token_and_private_remote(self):
        self.assertTrue(observability.metrics_allowed("127.0.0.1", {}, env={}))
        self.assertTrue(observability.metrics_allowed("172.18.0.5", {}, env={}))
        self.assertFalse(observability.metrics_allowed("8.8.8.8", {}, env={}))
        self.assertFalse(observability.metrics_allowed("127.0.0.1", {}, env={"ARTEX_GATEWAY_METRICS_TOKEN": "tok"}))
        self.assertFalse(observability.metrics_allowed("8.8.8.8", {"Authorization": "Bearer bad"}, env={"ARTEX_GATEWAY_METRICS_TOKEN": "tok"}))
        self.assertTrue(observability.metrics_allowed("8.8.8.8", {"Authorization": "Bearer tok"}, env={"ARTEX_GATEWAY_METRICS_TOKEN": "tok"}))
        self.assertTrue(observability.metrics_allowed("127.0.0.1", {"X-Metrics-Token": "tok"}, env={"ARTEX_GATEWAY_METRICS_TOKEN": "tok"}))


class AlertTests(unittest.TestCase):
    def test_alert_evaluation_budget_error_rate_worker_stuck_and_unexpected_deny(self):
        thresholds = {"error_rate": 0.1, "min_requests": 10, "worker_stuck_seconds": 300, "max_deny_per_minute": 5}
        clean = observability.evaluate_alerts({
            "requests_total": 20, "errors_5xx": 0, "hard_stopped_tasks": 0, "budget_alerts": 0,
            "scans_running_stuck": 0, "egress_denies_total": 2, "egress_reason_classes": {"policy_deny": 2}, "unexpected_deny_reasons": 0,
        }, thresholds)
        self.assertEqual(clean["active"], [])
        self.assertEqual(clean["count"], 0)
        budget = observability.evaluate_alerts({"hard_stopped_tasks": 1, "budget_alerts": 0}, thresholds)
        self.assertTrue(budget["alerts"]["budget_hard_stop"]["active"])
        budget_alert = observability.evaluate_alerts({"hard_stopped_tasks": 0, "budget_alerts": 2}, thresholds)
        self.assertTrue(budget_alert["alerts"]["budget_hard_stop"]["active"])
        below_min = observability.evaluate_alerts({"requests_total": 3, "errors_5xx": 3}, thresholds)
        self.assertFalse(below_min["alerts"]["error_rate"]["active"])
        error_rate = observability.evaluate_alerts({"requests_total": 20, "errors_5xx": 3}, thresholds)
        self.assertTrue(error_rate["alerts"]["error_rate"]["active"])
        self.assertEqual(error_rate["alerts"]["error_rate"]["value"], 0.15)
        stuck = observability.evaluate_alerts({"scans_running_stuck": 1}, thresholds)
        self.assertTrue(stuck["alerts"]["worker_stuck"]["active"])
        unexpected = observability.evaluate_alerts({"egress_denies_total": 1, "egress_reason_classes": {"auth_error": 1}, "unexpected_deny_reasons": 1}, thresholds)
        self.assertTrue(unexpected["alerts"]["unexpected_deny"]["active"])
        excessive = observability.evaluate_alerts({"egress_denies_total": 6, "egress_reason_classes": {"policy_deny": 6}}, thresholds)
        self.assertTrue(excessive["alerts"]["unexpected_deny"]["active"])
        combined = observability.evaluate_alerts({
            "requests_total": 20, "errors_5xx": 5, "hard_stopped_tasks": 1, "scans_running_stuck": 1,
            "egress_denies_total": 6, "egress_reason_classes": {"policy_deny": 6}, "unexpected_deny_reasons": 0,
        }, thresholds)
        self.assertEqual(set(combined["active"]), {"budget_hard_stop", "error_rate", "worker_stuck", "unexpected_deny"})


class EgressCollectorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="artex-observability-"))
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))
        self.env = {
            "ARTEX_PG_HOST": "127.0.0.1", "ARTEX_PG_PORT": "1", "ARTEX_PG_USER": "artex",
            "ARTEX_PG_PASSWORD": "", "ARTEX_PG_DBNAME": "artex", "ARTEX_PG_SSLMODE": "disable",
        }
        self.collector = observability.ObservabilityCollector(egress_root=self.tmp, env=self.env)

    def test_egress_aggregation_delta_no_high_cardinality_and_alerts(self):
        task_dir = self.tmp / "task-123-secret-task-id"
        task_dir.mkdir()
        ledger = task_dir / "egress.jsonl"
        events = [
            {"event_type": "egress_decision", "decision": "allow", "protocol": "http", "reason": "target", "host": "10.66.0.20", "path": "/claims?token=super-secret"},
            {"event_type": "egress_decision", "decision": "deny", "protocol": "https", "reason": "default_deny", "host": "evil.example", "path": "/"},
            {"event_type": "egress_decision", "decision": "deny", "protocol": "http", "reason": "proxy_auth_failed", "host": "target", "path": "/secret"},
            {"event_type": "egress_decision", "decision": "deny", "protocol": "http", "reason": "budget_exhausted", "host": "target", "path": "/api/health"},
        ]
        ledger.write_text("\n".join(json.dumps(item) for item in events) + "\n", encoding="utf-8")
        result = self.collector.refresh(sync_usage=False)
        text = result["metrics"]
        self.assertIn('artex_egress_decisions_total{decision="allow",protocol="http",reason_class="allowed_target"} 1', text)
        self.assertIn('artex_egress_decisions_total{decision="deny",protocol="https",reason_class="policy_deny"} 1', text)
        self.assertIn('artex_egress_decisions_total{decision="deny",protocol="http",reason_class="auth_error"} 1', text)
        self.assertIn('artex_egress_decisions_total{decision="deny",protocol="http",reason_class="budget_stop"} 1', text)
        for forbidden in ("10.66.0.20", "evil.example", "/claims", "super-secret", "task-123-secret-task-id", "token="):
            self.assertNotIn(forbidden, text)
        self.assertTrue(result["alerts"]["alerts"]["unexpected_deny"]["active"])
        # same file unchanged -> no double counting
        self.collector.refresh(sync_usage=False)
        snap = self.collector.metrics.snapshot()["counters"]["artex_egress_decisions_total"]
        allow_key = tuple(sorted({"decision": "allow", "protocol": "http", "reason_class": "allowed_target"}.items()))
        self.assertEqual(snap[allow_key], 1.0)
        # append a new event -> delta only
        with ledger.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"event_type": "egress_decision", "decision": "allow", "protocol": "http", "reason": "target"}) + "\n")
        self.collector.refresh(sync_usage=False)
        snap = self.collector.metrics.snapshot()["counters"]["artex_egress_decisions_total"]
        self.assertEqual(snap[allow_key], 2.0)
        alerts = self.collector.alerts(refresh=False)
        self.assertIn("evaluated_at", alerts)
        self.assertIn("unexpected_deny", alerts["active"])

    def test_control_route_templates_and_request_metrics(self):
        self.assertEqual(observability.normalize_control_route("/control/scans/scn-0123456789abcdef/report"), "/control/scans/{scan_id}/report")
        self.assertEqual(observability.normalize_control_route("/control/evidence/findings/42/status"), "/control/evidence/findings/{finding_id}/status")
        self.assertEqual(observability.normalize_control_route("/control/notify/channels/nch-abc/disable"), "/control/notify/channels/{channel_id}/disable")
        self.assertEqual(observability.normalize_control_route("/control/metrics"), "/control/metrics")
        self.collector.record_control_request("GET", "/control/scans/scn-0123456789abcdef", 200, 0.25)
        self.collector.record_control_request("POST", "/control/scans", 500, 0.5)
        text = self.collector.metrics.render()
        self.assertIn('route="/control/scans/{scan_id}"', text)
        self.assertNotIn("scn-0123456789abcdef", text)
        self.assertIn('status="500"', text)
        # 2 requests with 1 5xx but below min samples -> no error_rate alert
        self.assertFalse(observability.evaluate_alerts(self.collector._snapshot(), {"min_requests": 5})["alerts"]["error_rate"]["active"])


class TracingTests(unittest.TestCase):
    def test_noop_disabled_and_otlp_export_sanitized_with_propagation(self):
        disabled = tracing.Tracer(env={})
        with disabled.span("artex.test", attributes={"artex.task_id": "task-1"}) as span:
            span.set_attribute("prompt", "SECRET_PROMPT_SHOULD_NOT_EXPORT")
        self.assertEqual(disabled.exported, [])
        calls = []
        tr = tracing.Tracer(env={"ARTEX_OTEL_ENABLED": "1", "ARTEX_OTEL_ENDPOINT": "http://collector:4318/v1/traces"}, transport=lambda **kw: calls.append(kw), service_name="artex-test")
        parent = "00-" + "a" * 32 + "-" + "b" * 16 + "-01"
        with tr.span("artex.scan", attributes={"artex.operation": "scan", "artex.task_id": "task-1", "artex.model": "deepseek-flash", "prompt": "SECRET_PROMPT", "authorization": "Bearer SECRET"}) as span:
            span.set_attribute("artex.status", "completed")
            span.set_attribute("prompt_text", "SECRET_PROMPT")
            span.set_attribute("artex.model", "sk-secret-token")
            with tr.span("gen_ai.chat", kind=tracing.CLIENT_SPAN_KIND, attributes={"gen_ai.system": "deepseek"}) as child:
                child.set_attribute("gen_ai.usage.input_tokens", 12)
        self.assertEqual(len(calls), 2)
        endpoint = calls[0]["endpoint"]
        self.assertEqual(endpoint, "http://collector:4318/v1/traces")
        by_name = {}
        for call in calls:
            doc_span = call["payload"]["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
            by_name[doc_span["name"]] = doc_span
        self.assertEqual(calls[0]["payload"]["resourceSpans"][0]["resource"]["attributes"][0]["value"]["stringValue"], "artex-test")
        parent_span = by_name["artex.scan"]
        attributes = {item["key"]: item["value"] for item in parent_span["attributes"]}
        self.assertEqual(attributes["artex.operation"]["stringValue"], "scan")
        self.assertEqual(attributes["artex.task_id"]["stringValue"], "task-1")
        self.assertEqual(attributes["artex.model"]["stringValue"], "redacted")
        self.assertNotIn("prompt", attributes)
        self.assertNotIn("authorization", attributes)
        dumped = json.dumps(calls)
        self.assertNotIn("SECRET_PROMPT", dumped)
        self.assertNotIn("SECRET", dumped)
        child_span = by_name["gen_ai.chat"]
        self.assertEqual(child_span["traceId"], span.trace_id)
        self.assertEqual(child_span["parentSpanId"], span.span_id)
        with tr.span("root", traceparent=parent) as rooted:
            pass
        rooted_payload = calls[-1]["payload"]["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
        self.assertEqual(rooted_payload["traceId"], "a" * 32)
        self.assertEqual(rooted_payload["parentSpanId"], "b" * 16)

    def test_tracing_transport_failure_never_raises(self):
        def fail(**kwargs):
            raise OSError("collector down")
        tr = tracing.Tracer(env={"ARTEX_OTEL_ENABLED": "1"}, transport=fail)
        with tr.span("artex.test", attributes={"artex.task_id": "task-1"}):
            pass
        self.assertEqual(tr.failed, 1)
        with tr.span("artex.test2", attributes={"artex.task_id": "task-1"}):
            pass
        self.assertEqual(tr.failed, 2)


class UsageLedgerAndCliTests(unittest.TestCase):
    def test_validation_helpers_and_cli_usage(self):
        self.assertIsNone(usage_ledger._clean_task(None))
        self.assertEqual(usage_ledger._clean_project("proj-1"), "proj-1")
        self.assertEqual(str(usage_ledger._clean_day("2026-12-23")), "2026-12-23")
        for bad in ("../x", "a b", "x" * 200):
            with self.assertRaises(usage_ledger.UsageValidationError):
                usage_ledger._clean_day(bad)
        with self.assertRaises(usage_ledger.UsageValidationError):
            usage_ledger._clean_project("../bad")
        tmp = Path(tempfile.mkdtemp(prefix="artex-usage-cli-"))
        self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        calls = []
        def fake_http(url, token, method, path, **kwargs):
            calls.append((url, token, method, path, kwargs))
            return 200, {}, {"schema_version": "artex.usage-ledger/v1", "totals": {"tokens": 0, "cost_micros": 0}}
        out = tmp / "usage.json"
        with mock.patch.object(artex_cli, "_http", side_effect=fake_http):
            code = artex_cli.main(["usage", "--task-id", "scan-1", "--project", "proj", "--day-from", "2026-12-23", "--output", str(out), "--url", "http://control", "--token", "tok"])
        self.assertEqual(code, 0)
        self.assertEqual(calls[-1][3].split("?", 1)[0], "/control/usage/summary")
        self.assertIn("task_id=scan-1", calls[-1][3])
        self.assertIn("project=proj", calls[-1][3])
        self.assertIn("day_from=2026-12-23", calls[-1][3])
        self.assertIn("usage", artex_cli.build_parser().format_help())
        with mock.patch.object(artex_cli, "_http", side_effect=fake_http):
            code = artex_cli.main(["usage", "--daily", "--project", "proj", "--output", str(out), "--url", "http://control", "--token", "tok"])
        self.assertEqual(code, 0)
        self.assertEqual(calls[-1][3].split("?", 1)[0], "/control/usage/daily")



    def test_gateway_governance_metrics_and_usage_validation(self):
        registry = observability.MetricsRegistry()
        for name, kind, help_text in (
            ("artex_gateway_route_decisions_total", "counter", "route"),
            ("artex_gateway_redactions_total", "counter", "redaction"),
            ("artex_gateway_failover_total", "counter", "failover"),
            ("artex_gateway_budget_denied_total", "counter", "budget"),
            ("artex_gateway_provider_health", "gauge", "health"),
            ("artex_gateway_governance_tokens_total", "counter", "tokens"),
            ("artex_gateway_governance_cost_usd_total", "counter", "cost"),
            ("artex_gateway_usage_sync_failures_total", "counter", "sync"),
        ):
            registry.register(name, kind, help_text)
        observability.record_gateway_governance(
            decision="allow", provider="ollama", profile="local", classification="confidential",
            project="proj-1", model="local-model", usage={"prompt_tokens": 10, "completion_tokens": 5},
            cost_micros=20, redaction_report={"categories": {"email": 1, "secrets": 2}}, registry=registry,
        )
        observability.record_gateway_failover("openai", "http_5xx", registry=registry)
        observability.record_gateway_budget_denied("budget_hard_stop", registry=registry)
        observability.set_gateway_provider_health("ollama", "local", False, registry=registry)
        observability.record_gateway_usage_sync_failure("unavailable", registry=registry)
        text = registry.render()
        self.assertIn('artex_gateway_route_decisions_total{classification="confidential",decision="allow",project="proj-1",provider="ollama"} 1', text)
        self.assertIn('artex_gateway_redactions_total{category="email"} 1', text)
        self.assertIn('artex_gateway_redactions_total{category="secrets"} 2', text)
        self.assertIn('artex_gateway_failover_total{provider="openai",reason="http_5xx"} 1', text)
        self.assertIn('artex_gateway_budget_denied_total{kind="budget_hard_stop"} 1', text)
        self.assertIn('artex_gateway_provider_health{profile="local",provider="ollama"} 0', text)
        self.assertIn('artex_gateway_governance_cost_usd_total{model="local-model",project="proj-1",provider="ollama"} 0.00002', text)
        self.assertIn('artex_gateway_usage_sync_failures_total{kind="unavailable"} 1', text)
        self.assertIn("provider", observability.ALLOWED_LABELS)
        self.assertIn("classification", observability.ALLOWED_LABELS)
        self.assertIn("category", observability.ALLOWED_LABELS)
        self.assertIn("reason", observability.ALLOWED_LABELS)
        self.assertIn("gateway", usage_ledger.VALID_SOURCES)
        self.assertEqual(usage_ledger._clean_call_id("gw-call-123"), "gw-call-123")
        with self.assertRaises(usage_ledger.UsageValidationError):
            usage_ledger._clean_call_id("../bad")
        metadata = usage_ledger._gateway_metadata({"provider": "ollama", "prompt": "SECRET-PROMPT", "token": "raw", "status": 200})
        self.assertEqual(metadata, {"provider": "ollama", "status": 200})
        self.assertNotIn("SECRET-PROMPT", json.dumps(metadata))



class ObservabilityContractTests(unittest.TestCase):
    def test_docs_alerts_dashboard_openapi_env_and_smoke_contract(self):
        adr = (ROOT / "docs" / "adr" / "0017-observability-cost.md").read_text(encoding="utf-8")
        design = (ROOT / "docs" / "design" / "observability-cost.md").read_text(encoding="utf-8")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        roadmap = (ROOT / "docs" / "ROADMAP.md").read_text(encoding="utf-8")
        engine = (ROOT / "docs" / "engine.md").read_text(encoding="utf-8")
        ci = (ROOT / "docs" / "ci.md").read_text(encoding="utf-8")
        threat = (ROOT / "docs" / "security" / "threat-model.md").read_text(encoding="utf-8")
        ci_api = (ROOT / "docs" / "design" / "ci-cli-api.md").read_text(encoding="utf-8")
        env = (ROOT / ".env.example").read_text(encoding="utf-8")
        compose = (ROOT / "docker-compose.engine.yml").read_text(encoding="utf-8")
        legacy = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        smoke = (ROOT / "scripts" / "ci_cli_smoke.py").read_text(encoding="utf-8")
        rules = yaml.safe_load((ROOT / "observability" / "alerts.yml").read_text(encoding="utf-8"))
        dashboard = json.loads((ROOT / "observability" / "grafana-dashboard.json").read_text(encoding="utf-8"))
        for marker in ("ADR-0017", "Prometheus", "usage_ledger", "usage_daily", "OTel", "OTLP", "labels", "budget_hard_stop", "unexpected_deny", "sanitiza", "sem dados sensíveis", "dashboard"):
            self.assertIn(marker, adr)
        for marker in ("artex_gateway_requests_total", "artex_gateway_tokens_total", "artex_gateway_cost_usd_total", "artex_control_requests_total", "artex_scans_stuck", "artex_worker_exec_total", "artex_egress_decisions_total", "artex_notification_outbox", "artex_usage_cost_usd", "artex_alerts_active", "/control/metrics", "/control/usage/summary", "ARTEX_OTEL_ENABLED", "usage_daily", "grafana-dashboard.json", "alerts.yml"):
            self.assertIn(marker, design)
        self.assertIn("0017-observability-cost.md", readme)
        self.assertIn("observability-cost.md", readme)
        self.assertIn("observability/alerts.yml", readme)
        self.assertIn("[#20] Observabilidade e custo: métricas, OTel e ledger de uso (entregue)", roadmap)
        self.assertIn("#20", engine)
        self.assertIn("ADR-0017", engine)
        self.assertIn("usage_ledger.py", engine)
        self.assertIn("#20", ci)
        self.assertIn("R-18", threat)
        self.assertIn("AC-18", threat)
        self.assertIn("observability-cost.md", threat)
        self.assertIn("info.version=1.7.0", ci_api)
        self.assertIn("/control/metrics", ci_api)
        self.assertIn("/control/usage/summary", ci_api)
        self.assertIn("/control/gateway/usage", ci_api)
        for marker in ("ARTEX_GATEWAY_METRICS_TOKEN", "ARTEX_OTEL_ENABLED", "ARTEX_OTEL_ENDPOINT", "ARTEX_ALERT_ERROR_RATE", "ARTEX_ALERT_WORKER_STUCK_SECONDS", "ARTEX_ALERT_DENY_PER_MINUTE"):
            self.assertIn(marker, env)
            self.assertIn(marker, compose)
        self.assertIn("ARTEX_GATEWAY_METRICS_TOKEN", legacy)
        self.assertIn("ARTEX_OTEL_ENABLED", legacy)
        for marker in ("obs=ok", "usage=ok", "alerts=ok", "/control/metrics", "/control/usage/summary", "/control/observability/alerts"):
            self.assertIn(marker, smoke)
        alerts = rules["groups"][0]["rules"]
        names = {item["alert"] for item in alerts}
        for expected in ("ArtexBudgetHardStop", "ArtexControlErrorRateHigh", "ArtexGatewayErrorRateHigh", "ArtexWorkerStuck", "ArtexUnexpectedEgressDeny"):
            self.assertIn(expected, names)
        self.assertGreaterEqual(len(dashboard.get("panels") or []), 8)
        self.assertNotIn("ARTEX_GATEWAY_METRICS_TOKEN", json.dumps(dashboard))


if __name__ == "__main__":
    unittest.main()
