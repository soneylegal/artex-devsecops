import http.client
import json
import logging
import os
import socket
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from gateway import config, llm, observability, tracing


class LogCapture(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.INFO)
        self.records = []
        self._condition = threading.Condition()

    def emit(self, record):
        with self._condition:
            self.records.append(record)
            self._condition.notify_all()

    def wait_for(self, needle, timeout=5.0):
        with self._condition:
            return self._condition.wait_for(
                lambda: any(needle in record.getMessage() for record in self.records),
                timeout=timeout,
            )

    def messages(self):
        with self._condition:
            return [record.getMessage() for record in self.records]


class FakeUpstreamHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    last_headers = {}
    requests_seen = 0

    def log_message(self, fmt, *args):
        pass

    def _send_json(self, status, payload):
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)
        self.wfile.flush()

    def do_GET(self):
        type(self).requests_seen += 1
        type(self).last_headers = dict(self.headers.items())
        if self.path == "/v1/models":
            self._send_json(200, {"object": "list", "data": [{"id": "deepseek-flash"}]})
        else:
            self._send_json(404, {"error": "not found"})

    def do_POST(self):
        type(self).requests_seen += 1
        type(self).last_headers = dict(self.headers.items())
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length else b"{}"
        if self.path != "/v1/chat/completions":
            self._send_json(404, {"error": "not found"})
            return
        request = json.loads(body.decode("utf-8"))
        if request.get("stream"):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Connection", "close")
            self.end_headers()
            for chunk in (
                b'data: {"model":"deepseek-flash","choices":[{"delta":{"content":"O"}}]}\n\n',
                b'data: {"model":"deepseek-flash","choices":[],"usage":{"prompt_tokens":5,"completion_tokens":2,"total_tokens":7}}\n\n',
                b"data: [DONE]\n\n",
            ):
                self.wfile.write(chunk)
                self.wfile.flush()
            self.close_connection = True
            return
        self._send_json(
            200,
            {
                "id": "chatcmpl-test",
                "model": "deepseek-flash",
                "choices": [{"message": {"role": "assistant", "content": "ok"}}],
                "usage": {"prompt_tokens": 3, "completion_tokens": 1, "total_tokens": 4},
            },
        )


class UsageAndMetadataTests(unittest.TestCase):
    def test_usage_fields_filters_non_integer_values(self):
        usage = {
            "prompt_tokens": 3,
            "completion_tokens": 2,
            "total_tokens": "not-int",
            "extra": 99,
        }
        self.assertEqual(llm._usage_fields(usage), {"prompt_tokens": 3, "completion_tokens": 2})
        self.assertEqual(llm._usage_fields(None), {})

    def test_request_metadata(self):
        self.assertEqual(
            llm._request_metadata(b'{"model":"deepseek-flash","stream":true}'),
            ("deepseek-flash", True),
        )
        self.assertEqual(llm._request_metadata(b"not json"), ("", False))
        self.assertEqual(llm._request_metadata(b"[]"), ("", False))


class LLMGatewayTests(unittest.TestCase):
    def setUp(self):
        FakeUpstreamHandler.last_headers = {}
        FakeUpstreamHandler.requests_seen = 0
        self.upstream = ThreadingHTTPServer(("127.0.0.1", 0), FakeUpstreamHandler)
        self.upstream_port = self.upstream.server_address[1]
        self.upstream_thread = threading.Thread(target=self.upstream.serve_forever, daemon=True)
        self.upstream_thread.start()
        self.addCleanup(self._stop_upstream)

        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.key_path = Path(self.tmp.name) / "key"
        self.key_path.write_text("unit-test-key-not-real\n", encoding="utf-8")

        self.patches = [
            mock.patch.object(
                config, "DEEPSEEK_API_BASE", f"http://127.0.0.1:{self.upstream_port}/v1"
            ),
            mock.patch.object(config, "DEEPSEEK_API_KEY_FILE", str(self.key_path)),
            mock.patch.object(config, "LLM_HOST", "127.0.0.1"),
            mock.patch.object(config, "LLM_PORT", 0),
            mock.patch.object(config, "WEB_PROXY_ALLOW", ("example.com",)),
            mock.patch.object(config, "WEB_PROXY_ENABLED", True),
        ]
        for patcher in self.patches:
            patcher.start()
            self.addCleanup(patcher.stop)

        self.server = llm.create_server()
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop_gateway)

        self.log_capture = LogCapture()
        previous_level = llm.log.level
        llm.log.setLevel(logging.INFO)
        llm.log.addHandler(self.log_capture)

        def cleanup_logging():
            llm.log.removeHandler(self.log_capture)
            llm.log.setLevel(previous_level)

        self.addCleanup(cleanup_logging)

    def _stop_upstream(self):
        self.upstream.shutdown()
        self.upstream.server_close()
        self.upstream_thread.join(timeout=5)

    def _stop_gateway(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def _request(self, method, path, body=None, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            payload = response.read()
            return response.status, dict(response.getheaders()), payload
        finally:
            connection.close()

    def test_healthz_reports_key_and_allowlist(self):
        status, _, payload = self._request("GET", "/healthz")
        self.assertEqual(status, 200)
        self.assertEqual(
            json.loads(payload),
            {
                "status": "ok",
                "key_configured": True,
                "web_proxy_enabled": True,
                "allowlist_size": 1,
            },
        )

    def test_models_get_is_proxied_and_authorization_replaced(self):
        status, _, payload = self._request(
            "GET", "/v1/models", headers={"Authorization": "Bearer client-fake"}
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(payload)["data"][0]["id"], "deepseek-flash")
        self.assertEqual(
            FakeUpstreamHandler.last_headers.get("Authorization"),
            "Bearer unit-test-key-not-real",
        )

    def test_metrics_endpoint_is_secure_and_exposes_requests_tokens_cost_latency_without_secrets(self):
        observability.GATEWAY_METRICS.reset()
        body = json.dumps({"model": "deepseek-flash", "messages": [{"role": "user", "content": "PROMPT-SECRET"}]})
        status, _, _ = self._request("POST", "/v1/chat/completions", body=body, headers={"Content-Type": "application/json"})
        self.assertEqual(status, 200)
        status, _, _ = self._request("GET", "/v1/unknown", headers={"Authorization": "Bearer client-secret"})
        self.assertEqual(status, 404)
        upstream_before = FakeUpstreamHandler.requests_seen
        with mock.patch.dict(os.environ, {"ARTEX_GATEWAY_METRICS_TOKEN": "metrics-token-123"}, clear=False):
            status, _, _ = self._request("GET", "/metrics")
            self.assertEqual(status, 403)
            status, _, _ = self._request("GET", "/metrics", headers={"Authorization": "Bearer wrong"})
            self.assertEqual(status, 403)
            status, headers, payload = self._request("GET", "/metrics", headers={"Authorization": "Bearer metrics-token-123"})
            self.assertEqual(status, 200)
            self.assertIn("text/plain", headers.get("Content-Type", ""))
            text = payload.decode("utf-8")
            status2, _, payload2 = self._request("GET", "/metrics", headers={"X-Metrics-Token": "metrics-token-123"})
            self.assertEqual(status2, 200)
            self.assertIn("artex_gateway_tokens_total", payload2.decode("utf-8"))
        self.assertEqual(FakeUpstreamHandler.requests_seen, upstream_before)
        self.assertIn("artex_gateway_requests_total", text)
        self.assertIn('method="POST",model="deepseek-flash",path="/chat/completions",status="200"', text)
        self.assertIn('artex_gateway_tokens_total{direction="input",model="deepseek-flash"} 3', text)
        self.assertIn('artex_gateway_tokens_total{direction="output",model="deepseek-flash"} 1', text)
        self.assertIn('artex_gateway_cost_usd_total{estimated="true",model="deepseek-flash"}', text)
        self.assertIn("artex_gateway_request_duration_seconds_bucket", text)
        self.assertIn('artex_gateway_errors_total{kind="http_4xx"} 1', text)
        for forbidden in ("unit-test-key-not-real", "PROMPT-SECRET", "client-secret", "metrics-token-123", "Authorization", "deepseek_api_key"):
            self.assertNotIn(forbidden, text)

    def test_chat_completion_emits_sanitized_otel_span_when_enabled(self):
        calls = []
        tracer = tracing.Tracer(env={"ARTEX_OTEL_ENABLED": "1"}, transport=lambda **kw: calls.append(kw))
        parent = "00-" + "c" * 32 + "-" + "d" * 16 + "-01"
        body = json.dumps({"model": "deepseek-flash", "messages": [{"role": "user", "content": "PROMPT-SECRET"}]})
        with mock.patch.object(tracing, "TRACER", tracer):
            status, _, _ = self._request(
                "POST", "/v1/chat/completions", body=body,
                headers={"Content-Type": "application/json", "traceparent": parent},
            )
        self.assertEqual(status, 200)
        self.assertEqual(len(calls), 1)
        span = calls[0]["payload"]["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
        self.assertEqual(span["name"], "gen_ai.chat")
        self.assertEqual(span["traceId"], "c" * 32)
        self.assertEqual(span["parentSpanId"], "d" * 16)
        attrs = {item["key"]: item["value"] for item in span["attributes"]}
        self.assertEqual(attrs["gen_ai.response.model"]["stringValue"], "deepseek-flash")
        self.assertEqual(attrs["gen_ai.usage.input_tokens"]["intValue"], "3")
        self.assertEqual(attrs["artex.http.status_code"]["intValue"], "200")
        dumped = json.dumps(calls)
        for forbidden in ("PROMPT-SECRET", "unit-test-key-not-real", "Authorization"):
            self.assertNotIn(forbidden, dumped)

    def test_chat_completion_usage_is_logged(self):
        body = json.dumps({"model": "deepseek-flash", "messages": []})
        status, _, payload = self._request(
            "POST",
            "/v1/chat/completions",
            body=body,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(payload)["usage"]["total_tokens"], 4)
        self.assertTrue(self.log_capture.wait_for("total_tokens=4"), self.log_capture.messages())
        joined = "\n".join(self.log_capture.messages())
        self.assertIn("path=/v1/chat/completions", joined)
        self.assertIn("status=200", joined)
        self.assertIn("model=deepseek-flash", joined)
        self.assertIn("total_tokens=4", joined)
        self.assertNotIn("unit-test-key-not-real", joined)
        self.assertNotIn("client-fake", joined)

    def test_chat_completion_stream_sse_usage_is_logged(self):
        body = json.dumps({"model": "deepseek-flash", "messages": [], "stream": True})
        status, headers, payload = self._request(
            "POST",
            "/v1/chat/completions",
            body=body,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 200)
        self.assertIn("text/event-stream", headers.get("Content-Type", ""))
        self.assertIn(b'"content":"O"', payload)
        self.assertIn(b"[DONE]", payload)
        self.assertTrue(self.log_capture.wait_for("total_tokens=7"), self.log_capture.messages())
        joined = "\n".join(self.log_capture.messages())
        self.assertIn("stream=1", joined)
        self.assertIn("total_tokens=7", joined)

    def test_upstream_error_does_not_leak_key_in_response_or_logs(self):
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        closed_port = probe.getsockname()[1]
        probe.close()
        with mock.patch.object(
            config, "DEEPSEEK_API_BASE", f"http://127.0.0.1:{closed_port}/v1"
        ):
            status, _, payload = self._request(
                "POST",
                "/v1/chat/completions",
                body="{}",
                headers={"Content-Type": "application/json", "Authorization": "Bearer client-fake"},
            )
        self.assertEqual(status, 502)
        self.assertNotIn(b"unit-test-key-not-real", payload)
        self.assertNotIn(b"client-fake", payload)
        joined = "\n".join(self.log_capture.messages())
        self.assertNotIn("unit-test-key-not-real", joined)
        self.assertNotIn("client-fake", joined)

    def test_missing_key_returns_503_without_calling_upstream(self):
        with mock.patch.object(config, "DEEPSEEK_API_KEY_FILE", str(Path(self.tmp.name) / "missing")):
            status, _, payload = self._request(
                "POST",
                "/v1/chat/completions",
                body="{}",
                headers={"Content-Type": "application/json"},
            )
        self.assertEqual(status, 503)
        self.assertIn("gateway_config_error", payload.decode("utf-8"))
        self.assertEqual(FakeUpstreamHandler.requests_seen, 0)

    def test_request_body_over_limit_returns_413(self):
        with mock.patch.object(llm, "MAX_REQUEST_BODY", 8):
            status, _, payload = self._request(
                "POST",
                "/v1/chat/completions",
                body='{"model":"deepseek-flash"}',
                headers={"Content-Type": "application/json"},
            )
        self.assertEqual(status, 413)
        self.assertIn("request body too large", payload.decode("utf-8"))

    def test_unsupported_path_returns_404(self):
        status, _, payload = self._request("GET", "/v1/embeddings")
        self.assertEqual(status, 404)
        self.assertIn("unsupported gateway path", payload.decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
