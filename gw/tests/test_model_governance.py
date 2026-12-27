import contextlib
import hashlib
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

from gateway import config, llm, model_governance as mg, observability, redaction


class FakeProviderServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), FakeProviderHandler)
        self.records = []
        self.mode = "ok"
        self.status = 503
        self.model = "model-x"
        self.usage = {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150}
        self.stream = False


class FakeProviderHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _send(self, status, payload):
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)
        self.wfile.flush()
        self.close_connection = True

    def do_GET(self):
        self.server.records.append({"method": "GET", "path": self.path, "headers": dict(self.headers.items())})
        self._send(200, {"object": "list", "data": [{"id": self.server.model}]})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length else b"{}"
        try:
            parsed = json.loads(body.decode("utf-8"))
        except Exception:
            parsed = None
        self.server.records.append({
            "method": "POST",
            "path": self.path,
            "headers": dict(self.headers.items()),
            "body": body,
            "json": parsed,
        })
        if self.server.mode == "close":
            self.close_connection = True
            return
        if self.server.mode == "status":
            self._send(self.server.status, {"error": {"message": "provider error SECRET-PROVIDER-BODY"}})
            return
        request = parsed if isinstance(parsed, dict) else {}
        if request.get("stream") or self.server.stream:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b'data: {"model":"' + self.server.model.encode() + b'","choices":[{"delta":{"content":"ok"}}]}\n\n')
            self.wfile.write(b"data: [DONE]\n\n")
            self.wfile.flush()
            self.close_connection = True
            return
        self._send(200, {
            "id": "chatcmpl-test",
            "model": self.server.model,
            "choices": [{"message": {"role": "assistant", "content": "ok"}}],
            "usage": self.server.usage,
        })


class FakeControl:
    def __init__(self):
        self.requests = []
        self.usage_payloads = []
        self.tokens = {
            "svc-valid-token": {
                "principal_type": "service",
                "principal": "gateway-client",
                "role": "operator",
                "scopes": ["tasks:read", "tasks:write"],
            },
            "svc-read-token": {
                "principal_type": "service",
                "principal": "readonly-client",
                "role": "operator",
                "scopes": ["tasks:read"],
            },
        }
        self.budget = {"hard_stopped": False, "stop_reason": ""}
        self.unavailable = False
        self.usage_status = 201

    def __call__(self, method, url, headers, body, timeout):
        self.requests.append({"method": method, "url": url, "headers": dict(headers), "body": body})
        if self.unavailable:
            raise OSError("control unavailable")
        if url.endswith("/control/me"):
            auth = headers.get("Authorization") or ""
            token = auth[len("Bearer "):] if auth.startswith("Bearer ") else ""
            entry = self.tokens.get(token)
            if not entry:
                return 401, {}, b'{"error":{"message":"Unauthorized"}}'
            return 200, {}, json.dumps(entry).encode("utf-8")
        if "/control/budgets/status" in url:
            return 200, {}, json.dumps(self.budget).encode("utf-8")
        if url.endswith("/control/gateway/usage"):
            payload = json.loads((body or b"{}").decode("utf-8"))
            self.usage_payloads.append(payload)
            result = {
                "schema_version": "artex.usage-ledger/v1",
                "recorded": self.usage_status == 201,
                "duplicate": self.usage_status == 200,
                "source": "gateway",
                "source_id": "gateway:" + str(payload.get("call_id")),
                "call_id": payload.get("call_id"),
                "tokens": int(payload.get("input_tokens") or 0) + int(payload.get("output_tokens") or 0),
                "cost_micros": int(payload.get("cost_micros") or 0),
            }
            return self.usage_status, {}, json.dumps(result).encode("utf-8")
        return 404, {}, b'{"error":{"message":"not found"}}'


class LogCapture(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.INFO)
        self.messages = []

    def emit(self, record):
        self.messages.append(record.getMessage())


BASE_ENV = {
    "ARTEX_GATEWAY_PROFILES": "",
    "ARTEX_GATEWAY_PROFILES_FILE": "",
    "ARTEX_GATEWAY_POLICY": "",
    "ARTEX_GATEWAY_POLICY_FILE": "",
    "ARTEX_GATEWAY_REQUIRE_CLIENT_TOKEN": "0",
    "ARTEX_GATEWAY_CLIENT_TOKENS": "",
    "ARTEX_GATEWAY_CLIENT_TOKENS_FILE": "",
    "ARTEX_GATEWAY_CONTROL_URL": "",
    "ARTEX_GATEWAY_CONTROL_TOKEN": "",
    "ARTEX_GATEWAY_BUDGET_FAIL_CLOSED": "1",
    "ARTEX_GATEWAY_DECISION_LEDGER_PATH": "",
    "ARTEX_GATEWAY_HEALTH_COOLDOWN": "15",
    "ARTEX_GATEWAY_AUTH_CACHE_TTL": "0",
    "ARTEX_OTEL_ENABLED": "0",
}


class RedactionTests(unittest.TestCase):
    def test_secret_and_pii_corpus_is_redacted_without_losing_structure(self):
        payload = {
            "model": "deepseek-flash",
            "stream": False,
            "temperature": 0.2,
            "messages": [
                {
                    "role": "user",
                    "content": (
                        "Email jane@example.com phone +55 11 98765-4321 cpf 529.982.247-25 "
                        "card 4111 1111 1111 1111 key sk-abcdefghijklmnop "
                        "password=Sup3rSecret123 Bearer abcdefghijklmnop "
                        "-----BEGIN PRIVATE KEY-----abc123-----END PRIVATE KEY-----"
                    ),
                    "name": "user@example.com",
                },
                {
                    "role": "assistant",
                    "tool_calls": [{"function": {"arguments": json.dumps({"token": "tool-secret-value", "target": "/api", "password": "p@ss"})}}],
                },
            ],
            "tools": [{"type": "function", "function": {"name": "probe", "arguments": "{\"secret\":\"raw-value-1234\"}"}}],
            "api_key": "custom-api-key-value",
            "unknown": "contact@corp.example",
        }
        cleaned, report = redaction.redact_payload(payload)
        dumped = json.dumps(cleaned)
        for forbidden in (
            "jane@example.com", "98765-4321", "529.982.247-25", "4111 1111 1111 1111",
            "sk-abcdefghijklmnop", "Sup3rSecret123", "abcdefghijklmnop", "PRIVATE KEY",
            "tool-secret-value", "p@ss", "raw-value-1234", "custom-api-key-value", "contact@corp.example",
        ):
            self.assertNotIn(forbidden, dumped)
        self.assertEqual(cleaned["model"], "deepseek-flash")
        self.assertIs(cleaned["stream"], False)
        self.assertEqual(cleaned["temperature"], 0.2)
        self.assertEqual(cleaned["messages"][1]["role"], "assistant")
        self.assertEqual(cleaned["messages"][1]["tool_calls"][0]["function"]["arguments"], json.dumps({"token": "[REDACTED:SECRET]", "target": "/api", "password": "[REDACTED:SECRET]"}, separators=(",", ":")))
        self.assertEqual(cleaned["tools"][0]["function"]["name"], "probe")
        self.assertEqual(report["schema_version"], "artex.redaction/v1")
        self.assertTrue(report["changed"])
        for category in ("secrets", "email", "cpf", "phone", "credit_card"):
            self.assertIn(category, report["categories"])
        self.assertIn("messages[0].content", report["fields"])
        self.assertIn("tools[0].function.arguments", report["fields"])
        self.assertNotIn("jane@example.com", json.dumps(report))
        self.assertNotIn("Sup3rSecret123", json.dumps(report))

    def test_policy_allowlist_custom_patterns_and_disable_categories(self):
        config_obj = redaction.RedactionConfig(
            categories=["secrets", "email"],
            fields=["content"],
            allowlist=["support@example\\.com"],
            custom_patterns=[r"INTERNAL-[0-9]{4}"],
        )
        payload = {"model": "m", "messages": [{"role": "user", "content": "support@example.com a@b.com INTERNAL-1234"}], "extra": "x@y.com"}
        cleaned, report = redaction.redact_payload(payload, config_obj)
        self.assertIn("support@example.com", cleaned["messages"][0]["content"])
        self.assertIn("[REDACTED:EMAIL]", cleaned["messages"][0]["content"])
        self.assertIn("[REDACTED:SECRET]", cleaned["messages"][0]["content"])
        self.assertEqual(cleaned["extra"], "x@y.com")
        self.assertEqual(report["categories"], {"secrets": 1, "email": 1})
        disabled = redaction.RedactionConfig(categories=["email"])
        cleaned2, report2 = redaction.redact_payload({"content": "sk-abcdefghijklmnop a@b.com"}, disabled)
        self.assertEqual(cleaned2["content"], "sk-abcdefghijklmnop [REDACTED:EMAIL]")
        self.assertEqual(report2["categories"], {"email": 1})
        self.assertEqual(cleaned["model"], "m")
        self.assertIn("messages[0].content", report["fields"])

    def test_invalid_redaction_policy_fails(self):
        with self.assertRaises(ValueError):
            redaction.RedactionConfig(categories=["unknown"])
        with self.assertRaises(ValueError):
            redaction.RedactionConfig(custom_patterns=["([bad"])

    def test_luhn_and_phone_false_positives_are_not_redacted(self):
        text = "target http://192.0.2.10:8080/api and version 1.2.3 and id 12345678901"
        cleaned, report = redaction.redact_text(text)
        self.assertEqual(cleaned, text)
        self.assertEqual(report, {})
        text = "traffic 1798313966-0498 and 1798313966-0001"
        cleaned, report = redaction.redact_text(text)
        self.assertEqual(cleaned, text)
        self.assertEqual(report, {})


class PolicyAndProfileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.key = Path(self.tmp.name) / "remote.key"
        self.key.write_text("remote-secret-key\n", encoding="utf-8")

    def _profiles(self):
        return {
            "cloud": {
                "name": "cloud", "provider": "openai", "base_url": "http://127.0.0.1:9/v1", "model": "cloud-model",
                "api_key_file": str(self.key), "approved": True, "allowed_classifications": ["public", "internal", "confidential"],
                "priority": 10, "price_input_per_m": 1.0, "price_output_per_m": 2.0,
            },
            "local": {
                "name": "local", "provider": "ollama", "base_url": "http://127.0.0.1:8/v1", "model": "local-model",
                "models": ["local-model", "cloud-model"], "local": True, "priority": 20,
                "price_input_per_m": 0.5, "price_output_per_m": 1.0,
            },
            "unapproved": {
                "name": "unapproved", "provider": "openai", "base_url": "http://127.0.0.1:7/v1", "model": "cloud-model",
                "api_key_file": str(self.key), "approved": False, "allowed_classifications": ["public", "internal", "confidential"],
                "priority": 1,
            },
        }

    def test_profiles_parse_validate_defaults_and_secret_files(self):
        env = {"ARTEX_GATEWAY_PROFILES": json.dumps({"profiles": list(self._profiles().values())})}
        profiles = mg.load_profiles(env)
        self.assertEqual(set(profiles), {"cloud", "local", "unapproved"})
        self.assertTrue(profiles["local"].local)
        self.assertFalse(profiles["local"].requires_key)
        self.assertEqual(profiles["local"].read_key(), "")
        self.assertEqual(profiles["cloud"].read_key(), "remote-secret-key")
        self.assertEqual(profiles["cloud"].health_url(), "http://127.0.0.1:9/v1/models")
        self.assertEqual(profiles["cloud"].chat_url_path("/v1/chat/completions"), "/v1/chat/completions")
        self.assertFalse(profiles["unapproved"].approved)
        with self.assertRaises(mg.ConfigError):
            mg.load_profiles({"ARTEX_GATEWAY_PROFILES": "[]"})
        with self.assertRaises(mg.ConfigError):
            mg.load_profiles({"ARTEX_GATEWAY_PROFILES": "not-json"})
        with self.assertRaises(mg.ConfigError):
            mg.load_profiles({"ARTEX_GATEWAY_PROFILES": json.dumps([{"name": "x", "provider": "bad", "model": "m", "local": True}])})
        with self.assertRaises(mg.ConfigError):
            mg.load_profiles({"ARTEX_GATEWAY_PROFILES": json.dumps([{"name": "x", "provider": "openai", "base_url": "http://u:p@host/v1", "model": "m"}])})
        with self.assertRaises(mg.ConfigError):
            mg.load_profiles({"ARTEX_GATEWAY_PROFILES": json.dumps([{"name": "x", "provider": "openai", "model": "m"}])})
        legacy = mg.load_profiles({})
        self.assertIn("deepseek-default", legacy)
        self.assertTrue(legacy["deepseek-default"].approved)
        self.assertEqual(legacy["deepseek-default"].allowed_classifications, frozenset({"public", "internal"}))

    def test_routing_sensitive_defaults_local_or_approved_and_project_task_precedence(self):
        profiles = mg.load_profiles({"ARTEX_GATEWAY_PROFILES": json.dumps(list(self._profiles().values()))})
        policy = mg.load_policy({"ARTEX_GATEWAY_POLICY": json.dumps({
            "default_classification": "internal",
            "classes": {"confidential": {"allowed_profiles": ["cloud", "local"]}},
            "projects": {"harborline": {"classification": "internal", "profiles": ["local", "cloud"]}},
            "tasks": {"task-restricted": {"classification": "restricted", "default_profile": "local"}},
            "default_profiles": ["cloud", "local"],
        })})
        context = policy.resolve_context(project="harborline", task_id="t1", classification="confidential")
        candidates = mg.route_candidates(policy, profiles, context, "cloud-model")
        self.assertEqual([item.profile.name for item in candidates], ["local", "cloud"])
        self.assertNotIn("unapproved", [item.profile.name for item in candidates])
        restricted = policy.resolve_context(project="", task_id="task-restricted", classification="public")
        self.assertEqual(restricted["classification"], "restricted")
        restricted_candidates = mg.route_candidates(policy, profiles, restricted, "local-model")
        self.assertEqual([item.profile.name for item in restricted_candidates], ["local"])
        local_only = mg.load_policy({"ARTEX_GATEWAY_POLICY": json.dumps({"classes": {"restricted": {"local_only": True}}})})
        restricted_ctx = local_only.resolve_context(classification="restricted")
        self.assertEqual([c.profile.name for c in mg.route_candidates(local_only, profiles, restricted_ctx, "local-model")], ["local"])
        cloud_data = dict(self._profiles()["cloud"])
        cloud_data["models"] = ["cloud-model", "remote-only"]
        local_data = dict(self._profiles()["local"])
        profiles_remote = mg.load_profiles({"ARTEX_GATEWAY_PROFILES": json.dumps([cloud_data, local_data])})
        with self.assertRaises(mg.RouteDenied):
            mg.route_candidates(local_only, profiles_remote, restricted_ctx, "remote-only")
        with self.assertRaises(mg.ModelNotFound):
            mg.route_candidates(policy, profiles, context, "missing-model")
        legacy_ctx = mg.load_policy({}).resolve_context(classification="confidential")
        with self.assertRaises(mg.RouteDenied):
            mg.route_candidates(mg.load_policy({}), mg.load_profiles({}), legacy_ctx, "deepseek-flash")

    def test_model_map_moves_target_profile_first_and_rewrites_model(self):
        profiles = mg.load_profiles({"ARTEX_GATEWAY_PROFILES": json.dumps(list(self._profiles().values()))})
        policy = mg.load_policy({"ARTEX_GATEWAY_POLICY": json.dumps({
            "default_profiles": ["cloud", "local"],
            "model_map": {"alias-model": {"profile": "local", "model": "local-model"}},
        })})
        context = policy.resolve_context(classification="internal")
        candidates = mg.route_candidates(policy, profiles, context, "alias-model")
        self.assertEqual(candidates[0].profile.name, "local")
        self.assertEqual(candidates[0].target_model, "local-model")
        self.assertEqual(candidates[0].route_reason, "model_map")

    def test_health_state_cooldown_and_auth_cache(self):
        now = [100.0]
        health = mg.HealthState(cooldown_seconds=10, now_fn=lambda: now[0])
        self.assertTrue(health.available("p"))
        health.mark_failure("p", "http_503")
        self.assertFalse(health.available("p"))
        now[0] = 111.0
        self.assertTrue(health.available("p"))
        health.mark_success("p")
        self.assertTrue(health.available("p"))
        cache = mg.AuthCache(ttl_seconds=5, now_fn=lambda: now[0])
        cache.put("secret-token", {"name": "svc"})
        self.assertEqual(cache.get("secret-token"), {"name": "svc"})
        now[0] = 117.0
        self.assertIsNone(cache.get("secret-token"))

    def test_static_tokens_support_plaintext_and_sha256(self):
        token = "static-secret-token"
        env = {"ARTEX_GATEWAY_CLIENT_TOKENS": json.dumps([
            {"sha256": hashlib.sha256(token.encode()).hexdigest(), "name": "hashed", "project": "proj", "scopes": ["tasks:read", "tasks:write"]},
        ])}
        entries = mg.load_static_tokens(env)
        self.assertEqual(entries[0]["name"], "hashed")
        self.assertEqual(entries[0]["project"], "proj")
        with self.assertRaises(mg.ConfigError):
            mg.load_static_tokens({"ARTEX_GATEWAY_CLIENT_TOKENS": json.dumps([{"sha256": "bad"}])})


class GatewayGovernanceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.key = Path(self.tmp.name) / "provider.key"
        self.key.write_text("provider-secret-key-one\n", encoding="utf-8")
        self.decision_path = Path(self.tmp.name) / "decisions.jsonl"
        self.primary = FakeProviderServer()
        self.local = FakeProviderServer()
        self.remote = FakeProviderServer()
        self.primary.model = "gov-model"
        self.local.model = "gov-model"
        self.remote.model = "gov-model"
        self.providers = [self.primary, self.local, self.remote]
        self.threads = []
        for provider in self.providers:
            thread = threading.Thread(target=provider.serve_forever, daemon=True)
            thread.start()
            self.threads.append(thread)
        self.addCleanup(self._stop_providers)
        self.patches = [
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
        self.server_thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.server_thread.start()
        self.addCleanup(self._stop_gateway)
        self.log_capture = LogCapture()
        self.previous_log_level = llm.log.level
        llm.log.setLevel(logging.INFO)
        llm.log.addHandler(self.log_capture)

        def cleanup_logging():
            llm.log.removeHandler(self.log_capture)
            llm.log.setLevel(self.previous_log_level)

        self.addCleanup(cleanup_logging)

    def _stop_providers(self):
        for provider in self.providers:
            provider.shutdown()
            provider.server_close()
        for thread in self.threads:
            thread.join(timeout=5)

    def _stop_gateway(self):
        self.server.shutdown()
        self.server.server_close()
        self.server_thread.join(timeout=5)

    def _profile(self, name, provider, model="model-x", *, local=False, approved=True, key_file="", priority=100, classes=None, prices=(1.0, 2.0)):
        data = {
            "name": name,
            "provider": "ollama",
            "base_url": f"http://127.0.0.1:{provider.server_address[1]}/v1",
            "model": model,
            "local": True,
            "approved": approved,
            "priority": priority,
            "price_input_per_m": prices[0],
            "price_output_per_m": prices[1],
        }
        if classes is not None:
            data["allowed_classifications"] = classes
        return data

    def _provider_port_profile(self, name, port, model="model-x", *, local=False, approved=True, key_file="", priority=100, classes=None, prices=(1.0, 2.0)):
        data = {
            "name": name,
            "provider": "ollama" if local else "openai",
            "base_url": f"http://127.0.0.1:{port}/v1",
            "model": model,
            "local": local,
            "approved": approved,
            "priority": priority,
            "price_input_per_m": prices[0],
            "price_output_per_m": prices[1],
        }
        if not local:
            data["api_key_file"] = str(key_file or self.key)
        if classes is not None:
            data["allowed_classifications"] = classes
        return data

    def _env(self, **overrides):
        env = dict(BASE_ENV)
        env["ARTEX_GATEWAY_DECISION_LEDGER_PATH"] = str(self.decision_path)
        env.update(overrides)
        return env

    @contextlib.contextmanager
    def _with_env(self, **overrides):
        self.server.governance_health.reset()
        self.server.auth_cache.reset()
        observability.GATEWAY_METRICS.reset()
        self.log_capture.messages.clear()
        if self.decision_path.exists():
            self.decision_path.unlink()
        for provider in self.providers:
            provider.records.clear()
            provider.mode = "ok"
            provider.stream = False
            provider.usage = {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150}
        with mock.patch.dict(os.environ, self._env(**overrides), clear=False):
            yield

    def _request(self, method, path, body=None, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            payload = response.read()
            return response.status, {name.lower(): value for name, value in response.getheaders()}, payload
        finally:
            connection.close()

    def _chat(self, model="gov-model", messages=None, extra=None, headers=None):
        body = {"model": model, "messages": messages or [{"role": "user", "content": "hello"}], "stream": False}
        if extra:
            body.update(extra)
        return self._request(
            "POST", "/v1/chat/completions", json.dumps(body),
            {"Content-Type": "application/json", **(headers or {})},
        )

    def test_confidential_routes_local_redacts_and_records_control_usage(self):
        control = FakeControl()
        self.server.control_transport = control
        profiles = [
            self._provider_port_profile("cloud", self.primary.server_address[1], model="gov-model", classes=["public", "internal"], priority=1),
            self._profile("local", self.local, model="gov-model", local=True, priority=2, prices=(1.0, 2.0)),
        ]
        policy = {
            "default_classification": "internal",
            "projects": {"harborline": {"classification": "internal"}},
            "default_profiles": ["cloud", "local"],
        }
        secret_body = (
            "Email jane@example.com password=Sup3rSecret123 cpf 529.982.247-25 "
            "card 4111 1111 1111 1111 sk-abcdefghijklmnop"
        )
        with self._with_env(
            ARTEX_GATEWAY_PROFILES=json.dumps(profiles),
            ARTEX_GATEWAY_POLICY=json.dumps(policy),
            ARTEX_GATEWAY_CONTROL_URL="http://control.test",
            ARTEX_GATEWAY_CONTROL_TOKEN="control-svc-token",
        ):
            status, headers, payload = self._chat(
                messages=[{"role": "user", "content": secret_body}],
                extra={"tools": [{"type": "function", "function": {"name": "probe", "arguments": "{\"token\":\"tool-secret-1234\",\"target\":\"/api\"}"}}]},
                headers={
                    "X-Artex-Project": "harborline",
                    "X-Artex-Task-Id": "task-123",
                    "X-Artex-Data-Classification": "confidential",
                    "Authorization": "Bearer client-static-secret",
                    "Cookie": "session=should-not-forward",
                },
            )
            self.assertEqual(status, 200, payload)
            self.assertEqual(len(self.primary.records), 0)
            self.assertEqual(len(self.local.records), 1)
            local_request = self.local.records[0]
            dumped = json.dumps(local_request["json"])
            for forbidden in ("jane@example.com", "Sup3rSecret123", "529.982.247-25", "4111 1111 1111 1111", "sk-abcdefghijklmnop", "tool-secret-1234"):
                self.assertNotIn(forbidden, dumped)
            self.assertIn("[REDACTED:EMAIL]", dumped)
            self.assertIn("[REDACTED:SECRET]", dumped)
            self.assertIn("[REDACTED:CPF]", dumped)
            self.assertIn("[REDACTED:CARD]", dumped)
            upstream_headers = {key.lower(): value for key, value in local_request["headers"].items()}
            self.assertNotIn("x-artex-project", upstream_headers)
            self.assertNotIn("x-artex-task-id", upstream_headers)
            self.assertNotIn("authorization", upstream_headers)
            self.assertNotIn("cookie", upstream_headers)
            self.assertEqual(headers.get("x-artex-model-profile"), "local")
            self.assertEqual(headers.get("x-artex-provider"), "ollama")
            self.assertIn("secrets:", headers.get("x-artex-redacted-categories", ""))
            self.assertNotIn("jane@example.com", json.dumps(headers))
            self.assertEqual(len(control.usage_payloads), 1)
            usage = control.usage_payloads[0]
            self.assertEqual(usage["task_id"], "task-123")
            self.assertEqual(usage["project"], "harborline")
            self.assertEqual(usage["model"], "gov-model")
            self.assertEqual(usage["input_tokens"], 100)
            self.assertEqual(usage["output_tokens"], 50)
            self.assertEqual(usage["cost_micros"], 200)
            self.assertEqual(usage["metadata"]["provider"], "ollama")
            self.assertEqual(usage["metadata"]["profile"], "local")
            self.assertEqual(usage["metadata"]["classification"], "confidential")
            dumped_usage = json.dumps(usage)
            for forbidden in ("jane@example.com", "Sup3rSecret123", "sk-abcdefghijklmnop", "client-static-secret", "provider-secret-key-one"):
                self.assertNotIn(forbidden, dumped_usage)
            self.assertTrue(self.decision_path.exists())
            decision_text = self.decision_path.read_text(encoding="utf-8")
            decision = json.loads(decision_text.strip().splitlines()[-1])
            self.assertEqual(decision["provider"], "ollama")
            self.assertEqual(decision["profile"], "local")
            self.assertEqual(decision["classification"], "confidential")
            self.assertGreaterEqual(decision["redaction"]["total"], 5)
            self.assertNotIn("jane@example.com", decision_text)
            self.assertNotIn("Sup3rSecret123", decision_text)
            self.assertNotIn("task-123", decision_text)
            self.assertNotIn("provider-secret-key-one", decision_text)
            joined_logs = "\n".join(self.log_capture.messages)
            for forbidden in ("jane@example.com", "Sup3rSecret123", "sk-abcdefghijklmnop", "client-static-secret", "provider-secret-key-one", "tool-secret-1234"):
                self.assertNotIn(forbidden, joined_logs)
            self.assertIn("provider=ollama", joined_logs)
            status_m, _, metrics_payload = self._request("GET", "/metrics")
            self.assertEqual(status_m, 200)
            metrics_text = metrics_payload.decode("utf-8")
            self.assertIn("artex_gateway_route_decisions_total", metrics_text)
            self.assertIn("artex_gateway_redactions_total", metrics_text)
            self.assertIn('artex_gateway_governance_cost_usd_total{model="gov-model",project="harborline",provider="ollama"} 0.0002', metrics_text)
            self.assertIn('artex_gateway_governance_tokens_total{direction="input",model="gov-model",project="harborline",provider="ollama"} 100', metrics_text)
            for forbidden in ("jane@example.com", "Sup3rSecret123", "sk-abcdefghijklmnop", "provider-secret-key-one", "client-static-secret"):
                self.assertNotIn(forbidden, metrics_text)

    def test_provider_failover_health_cooldown_and_all_failed_sanitized(self):
        profiles = [
            self._provider_port_profile("primary", self.primary.server_address[1], model="gov-model", priority=1),
            self._profile("local", self.local, model="gov-model", local=True, priority=2),
        ]
        policy = {"default_profiles": ["primary", "local"]}
        with self._with_env(ARTEX_GATEWAY_PROFILES=json.dumps(profiles), ARTEX_GATEWAY_POLICY=json.dumps(policy)):
            self.primary.mode = "status"
            self.primary.status = 503
            status, headers, payload = self._chat()
            self.assertEqual(status, 200, payload)
            self.assertEqual(len(self.primary.records), 1)
            self.assertEqual(len(self.local.records), 1)
            self.assertEqual(headers.get("x-artex-model-profile"), "local")
            self.assertEqual(headers.get("x-artex-fallback-count"), "1")
            self.assertNotIn(b"provider-secret-key-one", payload)
            self.assertNotIn(b"SECRET-PROVIDER-BODY", payload)
            metrics = observability.GATEWAY_METRICS.render()
            self.assertIn('artex_gateway_failover_total{provider="openai",reason="http_5xx"} 1', metrics)
            self.assertIn('artex_gateway_provider_health{profile="primary",provider="openai"} 0', metrics)
            self.assertEqual(self._chat()[0], 200)
            self.assertEqual(len(self.primary.records), 1)
            self.assertEqual(len(self.local.records), 2)
            self.server.governance_health.cooldown_seconds = 0
            self.server.governance_health.mark_success("primary")
            self.primary.mode = "ok"
            status, headers, _ = self._chat()
            self.assertEqual(status, 200)
            self.assertEqual(headers.get("x-artex-model-profile"), "primary")
            self.assertEqual(len(self.primary.records), 2)
            self.assertEqual(headers.get("x-artex-fallback-count"), "0")
            self.primary.mode = "status"
            self.primary.status = 503
            self.local.mode = "status"
            self.local.status = 429
            self.server.governance_health.cooldown_seconds = 15
            self.server.governance_health.reset()
            status, _, payload = self._chat()
            self.assertEqual(status, 502)
            body = payload.decode("utf-8")
            self.assertIn("all approved model providers failed", body)
            self.assertNotIn("provider-secret-key-one", body)
            self.assertNotIn("SECRET-PROVIDER-BODY", body)

    def test_key_rotation_and_missing_key(self):
        profiles = [self._provider_port_profile("primary", self.primary.server_address[1], model="gov-model")]
        with self._with_env(ARTEX_GATEWAY_PROFILES=json.dumps(profiles)):
            status, _, _ = self._chat()
            self.assertEqual(status, 200)
            headers = {key.lower(): value for key, value in self.primary.records[-1]["headers"].items()}
            self.assertEqual(headers["authorization"], "Bearer provider-secret-key-one")
            self.key.write_text("provider-secret-key-two\n", encoding="utf-8")
            status, _, payload = self._chat()
            self.assertEqual(status, 200)
            self.assertNotIn(b"provider-secret-key", payload)
            headers = {key.lower(): value for key, value in self.primary.records[-1]["headers"].items()}
            self.assertEqual(headers["authorization"], "Bearer provider-secret-key-two")
            count = len(self.primary.records)
            self.key.unlink()
            status, _, payload = self._chat()
            self.assertEqual(status, 503)
            self.assertIn("gateway_config_error", payload.decode("utf-8"))
            self.assertEqual(len(self.primary.records), count)
            self.assertNotIn(b"provider-secret-key", payload)

    def test_service_token_auth_introspection_scopes_revocation_and_static_token(self):
        control = FakeControl()
        self.server.control_transport = control
        profiles = [self._provider_port_profile("primary", self.primary.server_address[1], model="gov-model")]
        static_token = "static-client-token-123"
        env = dict(
            ARTEX_GATEWAY_PROFILES=json.dumps(profiles),
            ARTEX_GATEWAY_REQUIRE_CLIENT_TOKEN="1",
            ARTEX_GATEWAY_CONTROL_URL="http://control.test",
            ARTEX_GATEWAY_CONTROL_TOKEN="control-token-not-for-client",
            ARTEX_GATEWAY_CLIENT_TOKENS=json.dumps([{
                "sha256": hashlib.sha256(static_token.encode()).hexdigest(),
                "name": "static-client", "project": "static-proj",
                "scopes": ["tasks:read", "tasks:write"],
            }]),
        )
        with self._with_env(**env):
            self.assertEqual(self._chat()[0], 401)
            self.assertEqual(self._chat(headers={"Authorization": "Bearer invalid-token"})[0], 401)
            self.assertEqual(self._chat(headers={"Authorization": "Bearer svc-read-token"})[0], 403)
            status, headers, payload = self._chat(headers={"Authorization": "Bearer svc-valid-token", "X-Artex-Task-Id": "task-auth"})
            self.assertEqual(status, 200, payload)
            upstream_headers = {key.lower(): value for key, value in self.primary.records[-1]["headers"].items()}
            self.assertEqual(upstream_headers.get("authorization"), "Bearer provider-secret-key-one")
            record_json = json.dumps({k: (v.decode("utf-8", "replace") if isinstance(v, bytes) else v) for k, v in self.primary.records[-1].items()})
            self.assertNotIn("svc-valid-token", record_json)
            self.assertNotIn("svc-valid-token", "\n".join(self.log_capture.messages))
            status, _, _ = self._chat(headers={"Authorization": f"Bearer {static_token}"})
            self.assertEqual(status, 200)
            self.assertEqual(len(control.usage_payloads), 2)
            self.assertEqual(control.usage_payloads[-1]["project"], "static-proj")
            control.tokens.pop("svc-valid-token")
            self.assertEqual(self._chat(headers={"Authorization": "Bearer svc-valid-token"})[0], 401)
            control.tokens["svc-valid-token"] = {"principal_type": "service", "principal": "gateway-client", "role": "operator", "scopes": ["tasks:read", "tasks:write"]}
            control.unavailable = True
            self.assertEqual(self._chat(headers={"Authorization": "Bearer svc-valid-token"})[0], 503)

    def test_budget_hard_stop_and_control_unavailable_fail_closed(self):
        control = FakeControl()
        self.server.control_transport = control
        profiles = [self._provider_port_profile("primary", self.primary.server_address[1], model="gov-model")]
        env = dict(
            ARTEX_GATEWAY_PROFILES=json.dumps(profiles),
            ARTEX_GATEWAY_CONTROL_URL="http://control.test",
            ARTEX_GATEWAY_CONTROL_TOKEN="control-svc-token",
        )
        with self._with_env(**env):
            control.budget = {"hard_stopped": True, "stop_reason": "task:task-budget:tokens_exhausted"}
            status, _, payload = self._chat(headers={"X-Artex-Task-Id": "task-budget"})
            self.assertEqual(status, 429)
            parsed = json.loads(payload)
            self.assertEqual(parsed["error"]["type"], "budget_exhausted")
            self.assertIn("tokens_exhausted", parsed["error"]["stop_reason"])
            self.assertEqual(len(self.primary.records), 0)
            self.assertIn('artex_gateway_budget_denied_total{kind="budget_hard_stop"} 1', observability.GATEWAY_METRICS.render())
        with self._with_env(**env, ARTEX_GATEWAY_BUDGET_FAIL_CLOSED="1"):
            control.budget = {"hard_stopped": False}
            control.unavailable = True
            status, _, payload = self._chat(headers={"X-Artex-Task-Id": "task-budget"})
            self.assertEqual(status, 503)
            self.assertEqual(len(self.primary.records), 0)
            self.assertIn("gateway_control_unavailable", payload.decode("utf-8"))
        with self._with_env(**env, ARTEX_GATEWAY_BUDGET_FAIL_CLOSED="0"):
            control.unavailable = True
            status, _, payload = self._chat(headers={"X-Artex-Task-Id": "task-budget"})
            self.assertEqual(status, 200, payload)
            self.assertEqual(len(self.primary.records), 1)
            self.assertIn("artex_gateway_usage_sync_failures_total", observability.GATEWAY_METRICS.render())

    def test_routing_denial_model_map_rewrite_health_endpoint_and_governance_metrics(self):
        static_token = "static-token-xyz"
        profiles = [
            self._provider_port_profile("cloud", self.primary.server_address[1], model="gov-model", classes=["public", "internal"], priority=1),
            self._profile("local", self.local, model="actual-local-model", local=True, priority=2),
        ]
        policy = {
            "default_classification": "internal",
            "model_map": {"alias-model": {"profile": "local", "model": "actual-local-model"}},
            "classes": {"restricted": {"local_only": True}},
        }
        env = dict(
            ARTEX_GATEWAY_PROFILES=json.dumps(profiles),
            ARTEX_GATEWAY_POLICY=json.dumps(policy),
            ARTEX_GATEWAY_REQUIRE_CLIENT_TOKEN="1",
            ARTEX_GATEWAY_CLIENT_TOKENS=json.dumps([{
                "sha256": hashlib.sha256(static_token.encode()).hexdigest(),
                "name": "static", "project": "proj", "scopes": ["tasks:read", "tasks:write"],
            }]),
        )
        with self._with_env(**env):
            status, _, payload = self._chat(
                model="alias-model",
                headers={"Authorization": f"Bearer {static_token}", "X-Artex-Data-Classification": "confidential"},
            )
            self.assertEqual(status, 200, payload)
            self.assertEqual(len(self.local.records), 1)
            self.assertEqual(self.local.records[0]["json"]["model"], "actual-local-model")
            status, _, payload = self._chat(
                model="gov-model",
                headers={"Authorization": f"Bearer {static_token}", "X-Artex-Data-Classification": "restricted"},
            )
            self.assertEqual(status, 403)
            self.assertIn("no_approved_route", payload.decode("utf-8"))
            self.assertEqual(len(self.primary.records), 0)
            status, _, payload = self._request("GET", "/gateway/health")
            self.assertEqual(status, 200)
            health = json.loads(payload)
            self.assertIn("profiles", health)
            self.assertIn("local", health["profiles"])
            self.assertNotIn("provider-secret-key-one", payload.decode("utf-8"))
            status, _, payload = self._request("GET", "/gateway/health?probe=1")
            self.assertEqual(status, 200)
            self.assertGreaterEqual(len([r for r in self.primary.records + self.local.records if r["method"] == "GET"]), 2)
            self.assertIn("artex_gateway_provider_health", observability.GATEWAY_METRICS.render())
            self.assertTrue(self.decision_path.exists())
            decisions = [json.loads(line) for line in self.decision_path.read_text(encoding="utf-8").splitlines() if line.strip()]
            denied = [item for item in decisions if item["decision"] == "deny"]
            self.assertTrue(denied)
            self.assertEqual(denied[-1]["classification"], "restricted")
            self.assertNotIn("hello", json.dumps(decisions))

    def test_streaming_and_models_still_work_through_governance(self):
        self.local.stream = True
        profiles = [self._profile("local", self.local, model="gov-model", local=True)]
        with self._with_env(ARTEX_GATEWAY_PROFILES=json.dumps(profiles)):
            body = {"model": "gov-model", "messages": [{"role": "user", "content": "mail a@b.com"}], "stream": True}
            status, headers, payload = self._request("POST", "/v1/chat/completions", json.dumps(body), {"Content-Type": "application/json"})
            self.assertEqual(status, 200)
            self.assertIn("text/event-stream", headers.get("content-type", ""))
            self.assertIn(b"[DONE]", payload)
            self.assertNotIn("a@b.com", json.dumps(self.local.records[0]["json"]))
            self.assertIn("[REDACTED:EMAIL]", json.dumps(self.local.records[0]["json"]))
            status, _, payload = self._request("GET", "/v1/models", headers={"Authorization": "Bearer legacy-dummy"})
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(payload)["data"][0]["id"], "gov-model")





class GovernanceContractTests(unittest.TestCase):
    def test_docs_env_compose_openapi_and_smoke_contract(self):
        root = Path(__file__).resolve().parents[2]
        adr = (root / "docs" / "adr" / "0018-governed-model-gateway.md").read_text(encoding="utf-8")
        design = (root / "docs" / "design" / "model-gateway-governance.md").read_text(encoding="utf-8")
        readme = (root / "README.md").read_text(encoding="utf-8")
        roadmap = (root / "docs" / "ROADMAP.md").read_text(encoding="utf-8")
        engine = (root / "docs" / "engine.md").read_text(encoding="utf-8")
        ci = (root / "docs" / "ci.md").read_text(encoding="utf-8")
        threat = (root / "docs" / "security" / "threat-model.md").read_text(encoding="utf-8")
        ci_api = (root / "docs" / "design" / "ci-cli-api.md").read_text(encoding="utf-8")
        env = (root / ".env.example").read_text(encoding="utf-8")
        legacy = (root / "docker-compose.yml").read_text(encoding="utf-8")
        compose = (root / "docker-compose.engine.yml").read_text(encoding="utf-8")
        smoke = (root / "scripts" / "ci_cli_smoke.py").read_text(encoding="utf-8")
        spec = (root / "docs" / "api" / "artex-control-v1.yaml").read_text(encoding="utf-8")
        for marker in ("ADR-0018", "DeepSeek", "OpenAI-compatible", "Ollama", "vLLM", "redaction", "allowlist", "roteamento", "classificação", "sensíveis", "failover", "health", "service token", "budget", "ledger", "rotação", "chave", "decisão", "limitações"):
            self.assertIn(marker, adr)
        for marker in ("gw/gateway/redaction.py", "gw/gateway/model_governance.py", "ARTEX_GATEWAY_PROFILES", "ARTEX_GATEWAY_POLICY", "artex_gateway_route_decisions_total", "artex_gateway_redactions_total", "artex_gateway_failover_total", "artex_gateway_provider_health", "artex_gateway_governance_cost_usd_total", "/control/gateway/usage", "source=gateway", "local_only", "approved", "fail-closed", "X-Artex-*", "trust boundary"):
            self.assertIn(marker, design)
        self.assertIn("0018-governed-model-gateway.md", readme)
        self.assertIn("model-gateway-governance.md", readme)
        self.assertIn("[#21] Gateway de modelos governado: perfis, redaction, roteamento e fallback local (entregue)", roadmap)
        self.assertIn("G2", roadmap)
        self.assertIn("#21", engine)
        self.assertIn("ADR-0018", engine)
        self.assertIn("model_governance.py", engine)
        self.assertIn("#21", ci)
        self.assertIn("R-19", threat)
        self.assertIn("AC-19", threat)
        self.assertIn("B5", threat)
        self.assertIn("model-gateway-governance.md", threat)
        self.assertIn("info.version=1.7.0", ci_api)
        self.assertIn("/control/gateway/usage", ci_api)
        self.assertIn("source `gateway`", ci_api)
        for marker in (
            "ARTEX_GATEWAY_PROFILES", "ARTEX_GATEWAY_POLICY", "ARTEX_GATEWAY_REQUIRE_CLIENT_TOKEN",
            "ARTEX_GATEWAY_CLIENT_TOKENS", "ARTEX_GATEWAY_CONTROL_URL", "ARTEX_GATEWAY_CONTROL_TOKEN",
            "ARTEX_GATEWAY_BUDGET_FAIL_CLOSED", "ARTEX_GATEWAY_DECISION_LEDGER_PATH",
            "ARTEX_GATEWAY_HEALTH_COOLDOWN", "ARTEX_GATEWAY_AUTH_CACHE_TTL",
        ):
            self.assertIn(marker, env)
            self.assertIn(marker, legacy)
            if marker in ("ARTEX_GATEWAY_PROFILES", "ARTEX_GATEWAY_POLICY", "ARTEX_GATEWAY_REQUIRE_CLIENT_TOKEN", "ARTEX_GATEWAY_CLIENT_TOKENS", "ARTEX_GATEWAY_CONTROL_URL", "ARTEX_GATEWAY_CONTROL_TOKEN", "ARTEX_GATEWAY_BUDGET_FAIL_CLOSED", "ARTEX_GATEWAY_DECISION_LEDGER_PATH", "ARTEX_GATEWAY_HEALTH_COOLDOWN", "ARTEX_GATEWAY_AUTH_CACHE_TTL"):
                self.assertIn(marker, compose)
        for marker in ("version: 1.7.0", "/control/gateway/usage", "enum: [llm, scan, gateway]", "GatewayUsageRecord"):
            self.assertIn(marker, spec)
        for marker in ("gateway=ok", "ARTEX_GATEWAY_PROFILES", "ARTEX_GATEWAY_POLICY", "/control/gateway/usage", "artex_gateway_redactions_total", "artex_gateway_failover_total"):
            self.assertIn(marker, smoke)
        self.assertEqual(mg.load_policy({}).default_classification, "internal")
        self.assertIn("confidential", mg.load_policy({}).classes)
        self.assertEqual(mg.load_profiles({})["deepseek-default"].provider, "deepseek")



class G2GateRecordTests(unittest.TestCase):
    def test_g2_gate_record_evidence_scope_and_links(self):
        root = Path(__file__).resolve().parents[2]
        gate = (root / "docs" / "gates" / "G2-devsecops-mvp.md").read_text(encoding="utf-8")
        roadmap = (root / "docs" / "ROADMAP.md").read_text(encoding="utf-8")
        threat = (root / "docs" / "security" / "threat-model.md").read_text(encoding="utf-8")
        readme = (root / "README.md").read_text(encoding="utf-8")
        rbac = (root / "docs" / "design" / "rbac-service-tokens.md").read_text(encoding="utf-8")
        for marker in (
            "G2 — DevSecOps MVP", "Status | **ACEITO**", "2026-12-24", "soneylegal",
            "5e4ba24579cd1c03381de47d034104b1b1ab0b09", "258 testes", "51551132101", "51553315726",
            "4/4", "5/5", "harborline-benchmark", "Passed: yes", "0.333333", "revisão humana",
            "Riscos residuais aceitos explicitamente", "Escopo autorizado", "Condições e gatilhos de revisão", "G3",
        ):
            self.assertIn(marker, gate)
        self.assertIn("G2 — DevSecOps MVP", roadmap)
        self.assertIn("ACEITO em 2026-12-24", roadmap)
        self.assertIn("gates/G2-devsecops-mvp.md", roadmap)
        self.assertIn("G2 aceito em 2026-12-24", threat)
        self.assertIn("../gates/G2-devsecops-mvp.md", threat)
        self.assertIn("docs/gates/G2-devsecops-mvp.md", readme)
        self.assertNotIn("../ci-cli-api.md", rbac)
        self.assertIn("](ci-cli-api.md)", rbac)


if __name__ == "__main__":
    unittest.main()
