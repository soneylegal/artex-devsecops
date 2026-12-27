import hashlib
import http.client
import json
import logging
import os
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from . import budget_policy, config, model_governance as governance, observability, redaction, tracing

log = logging.getLogger("gateway.llm")

MAX_REQUEST_BODY = 16 * 1024 * 1024
MAX_SSE_LINE_BUFFER = 1024 * 1024
HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "trailers",
    "transfer-encoding",
    "upgrade",
}
UPSTREAM_HEADER_ALLOWLIST = {
    "content-type",
    "accept",
    "openai-organization",
    "openai-project",
    "openai-beta",
}
SUPPORTED_MODEL_PATHS = ("/chat/completions", "/models")


class BodyTooLarge(Exception):
    pass


class BadBody(Exception):
    pass


def _read_body(handler: BaseHTTPRequestHandler) -> bytes:
    transfer_encoding = handler.headers.get("Transfer-Encoding", "").lower()
    if "chunked" in transfer_encoding:
        buffer = bytearray()
        while True:
            line = handler.rfile.readline(65537)
            if not line:
                raise BadBody("unexpected EOF in chunked body")
            size_text = line.split(b";", 1)[0].strip()
            try:
                size = int(size_text, 16)
            except ValueError as exc:
                raise BadBody("invalid chunk size") from exc
            if size == 0:
                while True:
                    trailer = handler.rfile.readline(65537)
                    if trailer in (b"\r\n", b"\n", b""):
                        break
                break
            if size < 0 or len(buffer) + size > MAX_REQUEST_BODY:
                raise BodyTooLarge()
            chunk = handler.rfile.read(size)
            if len(chunk) != size:
                raise BadBody("truncated chunk")
            buffer.extend(chunk)
            if handler.rfile.read(2) != b"\r\n":
                raise BadBody("missing chunk terminator")
        return bytes(buffer)

    raw_length = handler.headers.get("Content-Length")
    if not raw_length:
        return b""
    try:
        length = int(raw_length)
    except ValueError as exc:
        raise BadBody("invalid Content-Length") from exc
    if length < 0:
        raise BadBody("negative Content-Length")
    if length > MAX_REQUEST_BODY:
        raise BodyTooLarge()
    body = handler.rfile.read(length)
    if len(body) != length:
        raise BadBody("truncated request body")
    return body


def _request_metadata(body: bytes) -> tuple[str, bool]:
    try:
        parsed = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return "", False
    if not isinstance(parsed, dict):
        return "", False
    model = parsed.get("model") if isinstance(parsed.get("model"), str) else ""
    stream = bool(parsed.get("stream"))
    return model, stream


def _usage_fields(usage) -> dict:
    if not isinstance(usage, dict):
        return {}
    keys = (
        "prompt_tokens",
        "completion_tokens",
        "total_tokens",
        "prompt_cache_hit_tokens",
        "prompt_cache_miss_tokens",
    )
    return {key: usage.get(key) for key in keys if isinstance(usage.get(key), int)}


def _normalized_model_path(raw_path):
    parsed = urlsplit(raw_path)
    path = parsed.path or "/"
    if path == "/v1":
        path = "/"
    elif path.startswith("/v1/"):
        path = path[3:]
    if path == "/chat/completions" or path == "/models" or path.startswith("/models/"):
        return path
    return None


def _upstream_error_payload(kind, message):
    return {"error": {"message": message, "type": kind}}


class LLMHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "artex-lab-gw"
    sys_version = ""

    def log_message(self, fmt, *args):
        log.debug("http %s", fmt % args)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/metrics":
            if not observability.metrics_allowed(self.client_address[0], self.headers, env=os.environ):
                self._send_json(403, {"error": {"message": "forbidden", "type": "metrics_forbidden"}}, log_it=False)
                return
            observability.GATEWAY_METRICS.inc("artex_gateway_metrics_scrapes_total")
            data = observability.GATEWAY_METRICS.render().encode("utf-8")
            try:
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(data)
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            self.close_connection = True
            return
        if path == "/gateway/health":
            self._gateway_health()
            return
        if path in ("/healthz", "/health"):
            self._send_json(
                200,
                {
                    "status": "ok",
                    "key_configured": bool(config.read_api_key()),
                    "web_proxy_enabled": config.WEB_PROXY_ENABLED,
                    "allowlist_size": len(config.WEB_PROXY_ALLOW),
                },
                log_it=False,
            )
            return
        self._proxy("GET")

    def do_POST(self):
        self._proxy("POST")

    def _gateway_health(self):
        if not observability.metrics_allowed(self.client_address[0], self.headers, env=os.environ):
            self._send_json(403, {"error": {"message": "forbidden", "type": "metrics_forbidden"}}, log_it=False)
            return
        governor = self._governor()
        try:
            profiles, policy = governor.load()
        except governance.GovernanceError as exc:
            self._send_json(exc.status, _upstream_error_payload(exc.kind, exc.message), log_it=False)
            return
        query = urlsplit(self.path).query
        if "probe=1" in query:
            for profile in profiles.values():
                self._probe_profile(governor, profile)
        snapshot = governor.health.snapshot(profiles)
        self._send_json(200, {
            "schema_version": governance.SCHEMA,
            "profiles": snapshot,
            "policy": {
                "default_classification": policy.default_classification,
                "classes": {name: {"local_only": bool(rule.get("local_only")), "allowed_profiles": list(rule.get("allowed_profiles") or [])} for name, rule in policy.classes.items()},
                "default_profiles": list(policy.default_profiles),
            },
            "auth_required": governance.env_bool(os.environ, "ARTEX_GATEWAY_REQUIRE_CLIENT_TOKEN", False),
            "redaction_categories": list(governor.redaction_config.categories) if governor.redaction_config else list(redaction.DEFAULT_CATEGORIES),
        }, log_it=False)

    def _probe_profile(self, governor, profile):
        key = profile.read_key()
        if profile.requires_key and not key:
            governor.health.mark_failure(profile.name, "config_error")
            observability.set_gateway_provider_health(profile.provider, profile.name, False)
            return False
        target = urlsplit(profile.health_url())
        headers = {"Accept": "application/json", "Connection": "close"}
        if key:
            headers["Authorization"] = f"Bearer {key}"
        connection = None
        try:
            if target.scheme == "https":
                connection = http.client.HTTPSConnection(target.hostname, target.port or 443, timeout=min(profile.timeout, 5), context=ssl.create_default_context())
            else:
                connection = http.client.HTTPConnection(target.hostname, target.port or 80, timeout=min(profile.timeout, 5))
            path = target.path or "/"
            if target.query:
                path += "?" + target.query
            connection.request("GET", path, headers=headers)
            response = connection.getresponse()
            response.read(65536)
            ok = 200 <= response.status < 400
            if ok:
                governor.health.mark_success(profile.name)
            else:
                governor.health.mark_failure(profile.name, f"http_{response.status}")
            observability.set_gateway_provider_health(profile.provider, profile.name, ok)
            return ok
        except (OSError, http.client.HTTPException, TimeoutError):
            governor.health.mark_failure(profile.name, "health_probe_error")
            observability.set_gateway_provider_health(profile.provider, profile.name, False)
            return False
        finally:
            if connection is not None:
                try:
                    connection.close()
                except Exception:
                    pass

    def _governor(self):
        return governance.GatewayGovernor(
            env=os.environ,
            health=getattr(self.server, "governance_health", None),
            auth_cache=getattr(self.server, "auth_cache", None),
            transport=getattr(self.server, "control_transport", None),
        )

    def _send_json(self, status: int, payload: dict, log_it: bool = True):
        if getattr(self, "_buffering_response", False):
            self._pending_response = {"kind": "json", "status": status, "payload": payload, "log_it": log_it}
            return
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        self.close_connection = True
        if log_it:
            log.info("LLM response status=%s bytes=%s", status, len(data))

    def _send_error_json(self, status: int, message: str, kind: str = "gateway_error"):
        self._send_json(status, _upstream_error_payload(kind, message))

    def _flush_pending_response(self, pending, meta):
        if pending.get("kind") == "json":
            data = json.dumps(pending.get("payload"), separators=(",", ":")).encode("utf-8")
            try:
                self.send_response(int(pending.get("status") or 200))
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(data)
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            self.close_connection = True
            if pending.get("log_it", True):
                log.info("LLM response status=%s bytes=%s", pending.get("status"), len(data))
            return
        headers = pending.get("headers") or []
        payload = pending.get("payload") or b""
        try:
            self.send_response(int(pending.get("status") or 200), pending.get("reason") or "")
            for name, value in headers:
                lower = name.lower()
                if lower in HOP_BY_HOP or lower in ("content-length", "server", "date", "set-cookie"):
                    continue
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self._write_governance_headers(meta)
            self.end_headers()
            self.wfile.write(payload)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            meta["client_disconnected"] = True
        self.close_connection = True

    def _proxy(self, method: str):
        started = time.monotonic()
        meta = {
            "status": 0,
            "model": "",
            "requested_model": "",
            "usage": {},
            "error_kind": "",
            "client_disconnected": False,
            "provider": "",
            "profile": "",
            "classification": "",
            "project": "",
            "task_id": "",
            "route_reason": "",
            "fallback_count": 0,
            "redaction_report": {},
            "cost_micros": None,
            "budget_decision": "",
            "budget_denied": "",
            "decision": "",
            "call_id": governance.make_call_id(),
            "stream": False,
            "bytes": 0,
        }
        governor = self._governor()
        traceparent = self.headers.get("traceparent") if getattr(self, "headers", None) is not None else None
        span_name = "gen_ai.chat" if method == "POST" else "gen_ai.models"
        self._pending_response = None
        self._buffering_response = True
        pending = None
        with tracing.TRACER.span(
            span_name, kind=tracing.CLIENT_SPAN_KIND,
            attributes={"artex.operation": "gateway_proxy"},
            traceparent=traceparent,
        ) as span:
            try:
                try:
                    self._proxy_inner(method, meta, governor)
                except Exception as exc:
                    log.error("LLM gateway internal error type=%s", type(exc).__name__)
                    if not meta.get("status"):
                        meta.update({"status": 500, "error_kind": "gateway_internal_error"})
                        try:
                            self._send_error_json(500, "gateway internal error", "gateway_error")
                        except Exception:
                            pass
                usage = meta.get("usage") if isinstance(meta.get("usage"), dict) else {}
                self._record_control_usage(governor, meta)
                self._append_decision(meta, method, started)
                status_value = int(meta.get("status") or 0)
                span.set_attribute("gen_ai.system", meta.get("provider") or "deepseek")
                span.set_attribute("gen_ai.response.model", meta.get("model") or meta.get("requested_model") or config.DEEPSEEK_MODEL)
                span.set_attribute("artex.provider", meta.get("provider") or "other")
                span.set_attribute("artex.profile", meta.get("profile") or "other")
                span.set_attribute("artex.classification", meta.get("classification") or "other")
                span.set_attribute("artex.route_reason", meta.get("route_reason") or "other")
                span.set_attribute("artex.http.status_code", status_value)
                span.set_attribute("artex.tokens", int((usage.get("prompt_tokens") or 0) + (usage.get("completion_tokens") or 0)))
                span.set_attribute("gen_ai.usage.input_tokens", int(usage.get("prompt_tokens") or 0))
                span.set_attribute("gen_ai.usage.output_tokens", int(usage.get("completion_tokens") or 0))
                span.set_status(ok=200 <= status_value < 400, message=meta.get("error_kind") or "")
                observability.record_gateway_request(
                    method=method, path=urlsplit(self.path).path, status=status_value,
                    model=meta.get("model") or meta.get("requested_model") or config.DEEPSEEK_MODEL,
                    duration_seconds=max(time.monotonic() - started, 0.0),
                    usage=usage, error_kind=meta.get("error_kind") or "",
                    client_disconnected=bool(meta.get("client_disconnected")),
                    cost_micros=meta.get("cost_micros"),
                )
                decision = meta.get("decision") or ("allow" if 200 <= status_value < 400 else "error")
                if meta.get("budget_denied"):
                    observability.record_gateway_budget_denied("budget_hard_stop")
                observability.record_gateway_governance(
                    decision=decision,
                    reason=meta.get("error_kind") or meta.get("route_reason") or "",
                    provider=meta.get("provider") or "",
                    profile=meta.get("profile") or "",
                    classification=meta.get("classification") or "",
                    project=meta.get("project") or "",
                    model=meta.get("model") or meta.get("requested_model") or config.DEEPSEEK_MODEL,
                    usage=usage,
                    cost_micros=meta.get("cost_micros"),
                    redaction_report=meta.get("redaction_report") or {},
                    status=status_value,
                )
                self._log_decision(meta, method, started)
            finally:
                pending = self._pending_response
                self._buffering_response = False
                self._pending_response = None
        if pending is not None:
            self._flush_pending_response(pending, meta)

    def _append_decision(self, meta, method, started):
        path = (os.environ.get("ARTEX_GATEWAY_DECISION_LEDGER_PATH") or "").strip()
        if not path:
            return
        record = governance.decision_record(
            call_id=meta.get("call_id") or "",
            method=method,
            path=_normalized_model_path(self.path) or "/other",
            context={"project": meta.get("project") or "", "task_id": meta.get("task_id") or "", "classification": meta.get("classification") or ""},
            decision=meta.get("decision") or ("allow" if 200 <= int(meta.get("status") or 0) < 400 else "error"),
            reason=meta.get("error_kind") or meta.get("route_reason") or "",
            provider=meta.get("provider") or "",
            profile=meta.get("profile") or "",
            model=meta.get("model") or "",
            requested_model=meta.get("requested_model") or "",
            redaction_report=meta.get("redaction_report") or {},
            fallback_count=meta.get("fallback_count") or 0,
            status=meta.get("status") or 0,
            duration_ms=int((time.monotonic() - started) * 1000),
            budget_decision=meta.get("budget_decision") or meta.get("budget_denied") or "",
        )
        lock = getattr(self.server, "decision_lock", None)
        line = json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
        try:
            if lock is not None:
                with lock:
                    with open(path, "a", encoding="utf-8") as handle:
                        handle.write(line)
            else:
                with open(path, "a", encoding="utf-8") as handle:
                    handle.write(line)
        except OSError:
            log.warning("decision ledger write failed")

    def _log_decision(self, meta, method, started):
        usage = meta.get("usage") if isinstance(meta.get("usage"), dict) else {}
        report = meta.get("redaction_report") if isinstance(meta.get("redaction_report"), dict) else {}
        redaction_categories = ",".join(f"{key}:{value}" for key, value in sorted((report.get("categories") or {}).items())) or "none"
        response_model = meta.get("model") or meta.get("requested_model") or config.DEEPSEEK_MODEL
        fields = [
            f"path={urlsplit(self.path).path}",
            f"method={method}",
            f"status={meta.get('status')}",
            f"stream={int(bool(meta.get('stream')))}",
            f"model={response_model}",
            f"provider={meta.get('provider') or '-'}",
            f"profile={meta.get('profile') or '-'}",
            f"classification={meta.get('classification') or '-'}",
            f"project={meta.get('project') or '-'}",
            f"route_reason={meta.get('route_reason') or '-'}",
            f"fallback_count={int(meta.get('fallback_count') or 0)}",
            f"redaction={redaction_categories}",
            f"duration_ms={int((time.monotonic() - started) * 1000)}",
            f"bytes={meta.get('bytes') or 0}",
        ]
        if meta.get("task_id"):
            fields.append("task_ref=" + hashlib.sha256(str(meta["task_id"]).encode("utf-8")).hexdigest()[:12])
        requested_model = meta.get("requested_model")
        if requested_model and requested_model != response_model:
            fields.append(f"requested_model={requested_model}")
        for key in ("prompt_tokens", "completion_tokens", "total_tokens", "prompt_cache_hit_tokens", "prompt_cache_miss_tokens"):
            if key in usage:
                fields.append(f"{key}={usage[key]}")
        if meta.get("client_disconnected"):
            fields.append("client_disconnected=1")
        if meta.get("error_kind"):
            fields.append(f"error_kind={meta.get('error_kind')}")
        log.info("LLM %s", " ".join(fields))

    def _record_control_usage(self, governor, meta):
        if not (meta.get("task_id") or meta.get("project")):
            return
        usage = meta.get("usage") if isinstance(meta.get("usage"), dict) else {}
        input_tokens = max(int(usage.get("prompt_tokens") or 0), 0)
        output_tokens = max(int(usage.get("completion_tokens") or 0), 0)
        if not input_tokens and not output_tokens:
            return
        if not governor.control_client():
            return
        report = meta.get("redaction_report") if isinstance(meta.get("redaction_report"), dict) else {}
        payload = {
            "call_id": meta.get("call_id") or governance.make_call_id(),
            "task_id": meta.get("task_id") or None,
            "project": meta.get("project") or "",
            "model": meta.get("model") or meta.get("requested_model") or "unknown",
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "turns": 1,
            "requests": 0,
            "cost_micros": int(meta.get("cost_micros") or 0),
            "cost_estimated": True,
            "metadata": {
                "provider": meta.get("provider") or "",
                "profile": meta.get("profile") or "",
                "classification": meta.get("classification") or "",
                "route_reason": meta.get("route_reason") or "",
                "fallback_count": int(meta.get("fallback_count") or 0),
                "redaction_total": int(report.get("total") or 0),
                "redaction_categories": ",".join(sorted((report.get("categories") or {}).keys())),
                "status": int(meta.get("status") or 0),
            },
        }
        try:
            governor.record_usage(payload)
        except governance.ControlUnavailable:
            observability.record_gateway_usage_sync_failure("unavailable")
            log.warning("gateway usage sync failed")
        except Exception as exc:
            observability.record_gateway_usage_sync_failure(type(exc).__name__[:32])
            log.warning("gateway usage sync failed type=%s", type(exc).__name__)

    def _send_json_error_from_governance(self, meta, exc):
        meta.update({"status": exc.status, "error_kind": exc.kind, "decision": "deny" if exc.status in (400, 401, 403, 404, 429) else "error"})
        self._send_error_json(exc.status, exc.message, exc.kind)

    def _proxy_inner(self, method: str, meta: dict, governor):
        self.close_connection = True
        path = urlsplit(self.path).path
        normalized = _normalized_model_path(self.path)
        if normalized is None:
            meta.update({"status": 404, "error_kind": "unsupported_path", "decision": "deny"})
            self._send_error_json(404, f"unsupported gateway path: {path}", "invalid_request_error")
            return
        try:
            profiles, policy = governor.load()
        except governance.GovernanceError as exc:
            self._send_json_error_from_governance(meta, exc)
            return
        try:
            principal = governor.authenticate(self.headers.get("Authorization") or "")
            governor.authorize_request(principal, method)
            context = governor.request_context(self.headers, principal)
        except governance.GovernanceError as exc:
            self._send_json_error_from_governance(meta, exc)
            return

        try:
            body = _read_body(self) if method in ("POST", "PUT", "PATCH") else b""
        except BodyTooLarge:
            meta.update({"status": 413, "error_kind": "body_too_large", "decision": "deny"})
            self._send_error_json(413, "request body too large", "invalid_request_error")
            return
        except BadBody as exc:
            meta.update({"status": 400, "error_kind": "bad_body", "decision": "deny"})
            self._send_error_json(400, f"bad request body: {exc}", "invalid_request_error")
            return

        requested_model = ""
        stream_requested = False
        payload = None
        if method in ("POST", "PUT", "PATCH"):
            try:
                payload = json.loads(body.decode("utf-8")) if body else {}
            except (UnicodeDecodeError, json.JSONDecodeError):
                meta.update({"status": 400, "error_kind": "bad_body", "decision": "deny"})
                self._send_error_json(400, "request body must be valid JSON", "invalid_request_error")
                return
            if not isinstance(payload, dict):
                meta.update({"status": 400, "error_kind": "bad_body", "decision": "deny"})
                self._send_error_json(400, "request body must be a JSON object", "invalid_request_error")
                return
            requested_model = payload.get("model") if isinstance(payload.get("model"), str) else ""
            stream_requested = bool(payload.get("stream"))
            redactor = redaction.Redactor(governor.redaction_config)
            cleaned, report = redactor.redact_payload(payload)
            meta["redaction_report"] = report
            meta["requested_model"] = requested_model
            meta["stream"] = stream_requested
            if report.get("changed"):
                payload = cleaned
                body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        else:
            meta["requested_model"] = ""

        try:
            resolved = governor.resolve(policy, context, requested_model=requested_model)
            meta.update({
                "project": resolved.get("project") or "",
                "task_id": resolved.get("task_id") or "",
                "classification": resolved.get("classification") or "",
            })
            candidates = governance.route_candidates(policy, profiles, resolved, requested_model)
        except governance.GovernanceError as exc:
            self._send_json_error_from_governance(meta, exc)
            return

        if meta.get("task_id"):
            try:
                governor.check_budget(meta["task_id"])
                meta["budget_decision"] = "allow"
            except governance.BudgetDenied as exc:
                meta.update({"status": 429, "error_kind": "budget_exhausted", "decision": "deny", "budget_denied": exc.reason, "budget_decision": "deny"})
                self._send_json(429, {"error": {"message": exc.message, "type": exc.kind, "stop_reason": exc.reason}})
                return
            except governance.ControlUnavailable as exc:
                self._send_json_error_from_governance(meta, exc)
                return

        available_candidates = [candidate for candidate in candidates if governor.health.available(candidate.profile.name)]
        if not available_candidates:
            meta.update({"status": 503, "error_kind": "providers_unavailable", "decision": "error"})
            self._send_error_json(503, "all approved model providers are temporarily unavailable", "gateway_providers_unavailable")
            return

        fallback_count = 0
        processed = 0
        last_error_kind = ""
        last_status = 0
        previous_provider = ""
        previous_error = ""
        for candidate in available_candidates:
            profile = candidate.profile
            if processed > 0:
                fallback_count = processed
                if previous_provider:
                    observability.record_gateway_failover(previous_provider, previous_error or "upstream_error")
            processed += 1
            key = profile.read_key()
            if profile.requires_key and not key:
                last_error_kind = "config_error"
                last_status = 503
                previous_provider = profile.provider
                previous_error = "config_error"
                continue
            meta.update({
                "provider": profile.provider,
                "profile": profile.name,
                "route_reason": candidate.route_reason,
                "fallback_count": fallback_count,
                "model": requested_model or profile.model,
            })
            result = self._attempt_profile(
                method=method,
                profile=profile,
                candidate=candidate,
                payload=payload,
                body=body,
                requested_model=requested_model,
                meta=meta,
                governor=governor,
            )
            if result.get("ok") and result.get("forwarded"):
                meta["decision"] = "allow"
                return
            last_error_kind = result.get("error_kind") or "upstream_error"
            last_status = result.get("status") or 502
            previous_provider = profile.provider
            previous_error = last_error_kind
            if result.get("failover"):
                continue
            meta.update({"status": last_status, "error_kind": last_error_kind, "decision": "error"})
            return

        if last_error_kind == "upstream_timeout":
            final_status, final_type, final_message = 504, "upstream_timeout", "model providers timed out"
        elif last_error_kind == "config_error":
            final_status, final_type, final_message = 503, "gateway_config_error", "model provider key is not configured"
        else:
            final_status, final_type, final_message = 502, "upstream_error", "all approved model providers failed"
        meta.update({
            "status": final_status,
            "error_kind": last_error_kind or final_type,
            "decision": "error",
        })
        self._send_error_json(final_status, final_message, final_type)

    def _attempt_profile(self, *, method, profile, candidate, payload, body, requested_model, meta, governor):
        upstream = urlsplit(profile.base_url)
        if not upstream.hostname:
            return {"ok": False, "failover": True, "error_kind": "upstream_config", "status": 500}
        key = profile.read_key()
        headers = {}
        for name, value in self.headers.items():
            if name.lower() in UPSTREAM_HEADER_ALLOWLIST:
                headers[name] = value
        headers["Accept-Encoding"] = "identity"
        headers["Connection"] = "close"
        headers["User-Agent"] = "artex-lab-gateway/1.0"
        if method in ("POST", "PUT", "PATCH") and "Content-Type" not in headers:
            headers["Content-Type"] = "application/json"
        if key:
            headers["Authorization"] = f"Bearer {key}"
        traceparent = self.headers.get("traceparent") or tracing.current_traceparent()
        if traceparent:
            headers["traceparent"] = traceparent
        send_body = None
        if method in ("POST", "PUT", "PATCH"):
            out_payload = payload
            if isinstance(payload, dict) and candidate.target_model and payload.get("model") != candidate.target_model:
                out_payload = dict(payload)
                out_payload["model"] = candidate.target_model
            send_body = json.dumps(out_payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8") if out_payload is not None else body
        upstream_path = profile.chat_url_path(self.path)
        connection = None
        status = 502
        is_stream = False
        response_model = requested_model or profile.model
        usage = {}
        streamed_bytes = 0
        client_disconnected = False
        started = time.monotonic()
        try:
            if upstream.scheme == "https":
                connection = http.client.HTTPSConnection(upstream.hostname, upstream.port or 443, timeout=profile.timeout, context=ssl.create_default_context())
            else:
                connection = http.client.HTTPConnection(upstream.hostname, upstream.port or 80, timeout=profile.timeout)
            connection.request(method, upstream_path, body=send_body if send_body else None, headers=headers)
            response = connection.getresponse()
            status = response.status
            content_type = response.getheader("Content-Type", "") or ""
            if status in (401, 403, 408, 429, 500, 502, 503, 504):
                try:
                    response.read(65536)
                except Exception:
                    pass
                response.close()
                kind = "http_429" if status == 429 else "http_5xx" if status >= 500 else "http_4xx"
                governor.health.mark_failure(profile.name, kind)
                observability.set_gateway_provider_health(profile.provider, profile.name, False)
                return {"ok": False, "failover": True, "error_kind": kind, "status": status}
            governor.health.mark_success(profile.name)
            observability.set_gateway_provider_health(profile.provider, profile.name, True)
            is_stream = "text/event-stream" in content_type.lower()
            meta["stream"] = bool(is_stream)
            if is_stream:
                self.send_response(status, response.reason)
                self._copy_response_headers(response, skip_content_type=True)
                self.send_header("Content-Type", content_type or "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "close")
                self._write_governance_headers(meta)
                self.end_headers()
                self.wfile.flush()
                pending = b""
                sse_usage = {}
                while True:
                    read_size = 8192
                    try:
                        chunk = response.read1(read_size) if hasattr(response, "read1") else response.read(read_size)
                    except (socket.timeout, TimeoutError, OSError, http.client.HTTPException):
                        meta["error_kind"] = "stream_error"
                        break
                    if not chunk:
                        break
                    try:
                        self.wfile.write(chunk)
                        self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        client_disconnected = True
                        meta["client_disconnected"] = True
                        break
                    streamed_bytes += len(chunk)
                    pending += chunk
                    while b"\n" in pending:
                        line, pending = pending.split(b"\n", 1)
                        line = line.strip()
                        if not line.startswith(b"data:"):
                            continue
                        payload_bytes = line[5:].strip()
                        if not payload_bytes or payload_bytes == b"[DONE]":
                            continue
                        try:
                            event = json.loads(payload_bytes.decode("utf-8"))
                        except (UnicodeDecodeError, json.JSONDecodeError):
                            continue
                        if isinstance(event, dict):
                            if isinstance(event.get("model"), str) and event["model"]:
                                response_model = event["model"]
                            if isinstance(event.get("usage"), dict) and event["usage"]:
                                sse_usage = _usage_fields(event["usage"])
                    if len(pending) > MAX_SSE_LINE_BUFFER:
                        pending = b""
                usage = sse_usage
            else:
                payload_bytes = response.read()
                streamed_bytes = len(payload_bytes)
                try:
                    parsed = json.loads(payload_bytes.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    parsed = None
                if isinstance(parsed, dict):
                    if isinstance(parsed.get("model"), str) and parsed["model"]:
                        response_model = parsed["model"]
                    if isinstance(parsed.get("usage"), dict):
                        usage = _usage_fields(parsed["usage"])
                if getattr(self, "_buffering_response", False):
                    self._pending_response = {
                        "kind": "raw",
                        "status": status,
                        "reason": response.reason,
                        "headers": list(response.getheaders()),
                        "payload": payload_bytes,
                    }
                else:
                    try:
                        self.send_response(status, response.reason)
                        self._copy_response_headers(response, skip_content_type=False)
                        self.send_header("Content-Length", str(len(payload_bytes)))
                        self.send_header("Connection", "close")
                        self._write_governance_headers(meta)
                        self.end_headers()
                        self.wfile.write(payload_bytes)
                        self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        client_disconnected = True
                        meta["client_disconnected"] = True
        except (socket.timeout, TimeoutError):
            kind = "upstream_timeout"
            governor.health.mark_failure(profile.name, kind)
            observability.set_gateway_provider_health(profile.provider, profile.name, False)
            return {"ok": False, "failover": True, "error_kind": kind, "status": 504}
        except (OSError, http.client.HTTPException):
            kind = "upstream_error"
            governor.health.mark_failure(profile.name, kind)
            observability.set_gateway_provider_health(profile.provider, profile.name, False)
            return {"ok": False, "failover": True, "error_kind": kind, "status": 502}
        finally:
            if connection is not None:
                try:
                    connection.close()
                except Exception:
                    pass
        input_tokens = max(int(usage.get("prompt_tokens") or 0), 0)
        output_tokens = max(int(usage.get("completion_tokens") or 0), 0)
        cost_micros = budget_policy.estimate_cost_micros(input_tokens, output_tokens, profile.price_input_per_m, profile.price_output_per_m)
        meta.update({
            "status": status,
            "model": response_model or requested_model or profile.model,
            "usage": usage,
            "cost_micros": cost_micros,
            "bytes": streamed_bytes,
            "client_disconnected": bool(client_disconnected),
            "duration_ms": int((time.monotonic() - started) * 1000),
        })
        return {"ok": True, "forwarded": True, "status": status}

    def _copy_response_headers(self, response, *, skip_content_type):
        for name, value in response.getheaders():
            lower = name.lower()
            if lower in HOP_BY_HOP or lower in ("content-length", "server", "date", "set-cookie"):
                continue
            if skip_content_type and lower == "content-type":
                continue
            self.send_header(name, value)

    def _write_governance_headers(self, meta):
        report = meta.get("redaction_report") if isinstance(meta.get("redaction_report"), dict) else {}
        categories = ",".join(f"{key}:{value}" for key, value in sorted((report.get("categories") or {}).items())) or "none"
        self.send_header("X-Artex-Model-Profile", str(meta.get("profile") or "none")[:64])
        self.send_header("X-Artex-Provider", str(meta.get("provider") or "none")[:32])
        self.send_header("X-Artex-Route-Reason", str(meta.get("route_reason") or "none")[:128])
        self.send_header("X-Artex-Fallback-Count", str(int(meta.get("fallback_count") or 0)))
        self.send_header("X-Artex-Redacted-Categories", categories[:256])


class LLMServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler=None):
        super().__init__(address, handler or LLMHandler)
        self.governance_health = governance.HealthState(
            governance.env_float(os.environ, "ARTEX_GATEWAY_HEALTH_COOLDOWN", governance.DEFAULT_HEALTH_COOLDOWN)
        )
        self.auth_cache = governance.AuthCache(
            governance.env_float(os.environ, "ARTEX_GATEWAY_AUTH_CACHE_TTL", governance.DEFAULT_AUTH_CACHE_TTL)
        )
        self.decision_lock = threading.Lock()
        self.control_transport = None


def create_server() -> LLMServer:
    return LLMServer((config.LLM_HOST, config.LLM_PORT), LLMHandler)
