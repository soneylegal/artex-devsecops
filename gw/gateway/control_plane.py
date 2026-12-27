import base64
import gzip
import http.client
import json
import logging
import os
import re
import signal
import socketserver
import threading
import time
import urllib.parse
import zlib
from datetime import timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from gateway import (
    approval_policy,
    approval_store,
    audit_ledger,
    budget_gateway,
    budget_store,
    control_policy,
    control_state,
    control_ui,
    control_store,
    evidence_bundle,
    evidence_store,
    export_formats,
    notification_security,
    notification_service,
    notification_store,
    observability,
    runner_proxy,
    scan_service,
    task_summary,
    tracing,
    usage_ledger,
)

log = logging.getLogger("gateway.control_plane")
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
BODY_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
MAX_REQUEST_BODY = int(os.environ.get("ARTEX_CONTROL_MAX_BODY", str(64 * 1024 * 1024)))
UPSTREAM_TIMEOUT = int(os.environ.get("ARTEX_CONTROL_UPSTREAM_TIMEOUT", "300"))
AUTH_TIMEOUT = int(os.environ.get("ARTEX_CONTROL_AUTH_TIMEOUT", "10"))
TASK_PATH_RE = re.compile(r"^/api/tasks/([^/]+)(?:/|$)")
TASK_RESERVED_IDS = {"control", "category", "categories", "archive", "archives"}
INTERCEPT_TASK_RE = re.compile(r"^/api/intercept/task/([^/]+)(?:/|$)")


def _truthy(value):
    return str(value or "").strip().lower() in ("1", "true", "yes", "on")


class AuthFailure(Exception):
    def __init__(self, status: int, reason: str, *, principal=None, message=None):
        super().__init__(reason)
        self.status = status
        self.reason = reason
        self.principal = principal or {
            "type": "anonymous",
            "name": "anonymous",
            "role": None,
            "token_id": None,
            "scopes": None,
        }
        self.message = message or "Unauthorized"


def _split_bind(raw: str, default_port: int):
    raw = raw.strip()
    if not raw:
        return "0.0.0.0", default_port
    host, sep, port = raw.rpartition(":")
    if not sep:
        return raw, default_port
    return host or "0.0.0.0", int(port)


def _parse_upstream(raw: str):
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme != "http" or not parsed.hostname:
        raise ValueError("ARTEX_CONTROL_UPSTREAM must be an http://host:port URL")
    return parsed.hostname, parsed.port or 80


def _clean_headers(items):
    cleaned = []
    for name, value in items:
        if name.lower() in HOP_BY_HOP or name.lower() in ("content-length", "host"):
            continue
        cleaned.append((name, value))
    return cleaned


def _looks_like_html(raw):
    head = bytes(raw[:1024]).lstrip().lower()
    return head.startswith(b"<!doctype html") or head.startswith(b"<html") or b"<html" in head[:512]


def _decode_html_body(raw, encoding):
    """Decode an upstream HTML body using declared encoding and safe magic sniffing.

    Returns (plain_bytes, encoding_was_removed) or (None, False) when the payload is
    opaque/unsupported and must be passed through untouched. Inconsistent upstream
    headers (plain HTML labelled gzip, gzip without Content-Encoding, etc.) must not
    turn the panel into binary garbage.
    """
    encoding = (encoding or "").strip().lower()
    if not raw:
        return raw, False
    if encoding in ("", "identity"):
        if raw[:2] == b"\x1f\x8b":
            try:
                return gzip.decompress(raw), True
            except (OSError, EOFError):
                return None, False
        if _looks_like_html(raw):
            return raw, False
        return raw, False
    if "gzip" in encoding:
        try:
            return gzip.decompress(raw), True
        except (OSError, EOFError):
            pass
    if "deflate" in encoding:
        try:
            return zlib.decompress(raw), True
        except zlib.error:
            try:
                return zlib.decompress(raw, -zlib.MAX_WBITS), True
            except zlib.error:
                pass
    if raw[:2] == b"\x1f\x8b":
        try:
            return gzip.decompress(raw), True
        except (OSError, EOFError):
            pass
    if _looks_like_html(raw):
        return raw, True
    return None, False


class ControlServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, store, audit, upstream_host, upstream_port, approval_store=None, egress_root="", approval_policy_obj=None, budget_store_obj=None, evidence_store_obj=None, scan_service_obj=None, notification_service_obj=None, metrics_collector_obj=None, usage_ledger_obj=None, task_summary_store_obj=None):
        self.store = store
        self.audit = audit
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.approval_store = approval_store
        self.egress_root = egress_root
        self.budget_store = budget_store_obj
        self.evidence_store = evidence_store_obj
        self.scan_service = scan_service_obj
        self.notification_service = notification_service_obj
        self.metrics_collector = metrics_collector_obj
        self.usage_ledger = usage_ledger_obj
        self.task_summary_store = task_summary_store_obj
        self.approval_policy = approval_policy_obj or approval_policy.ApprovalPolicy()
        self.approval_policy_ttl = approval_policy.parse_approval_ttl_env(
            os.environ.get("ARTEX_CONTROL_APPROVAL_TTL"), approval_policy.DEFAULT_APPROVAL_TTL_SECONDS
        )
        super().__init__(address, ControlHandler)


class ControlHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "artex-control-plane"

    def log_message(self, fmt, *args):
        log.debug("http %s", fmt % args)

    def do_GET(self):
        self._handle()

    def do_HEAD(self):
        self._handle()

    def do_POST(self):
        self._handle()

    def do_PUT(self):
        self._handle()

    def do_PATCH(self):
        self._handle()

    def do_DELETE(self):
        self._handle()

    def do_OPTIONS(self):
        self._handle()

    def _record_metrics(self, status):
        collector = getattr(self.server, "metrics_collector", None)
        if collector is None or getattr(self, "_metrics_recorded", True):
            return
        try:
            started = getattr(self, "_metrics_started", None)
            if started is None:
                return
            path = urllib.parse.urlsplit(getattr(self, "path", "") or "").path or "/"
            collector.record_control_request(getattr(self, "command", "GET"), path, status, time.monotonic() - started)
            self._metrics_recorded = True
        except Exception:
            pass

    def _json(self, status: int, payload, *, headers=None, close=True):
        self._record_metrics(status)
        data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            for name, value in headers or []:
                self.send_header(name, value)
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        self.close_connection = close

    def _send_binary(self, status: int, data: bytes, *, content_type: str, headers=None):
        self._record_metrics(status)
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            for name, value in headers or []:
                self.send_header(name, value)
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        self.close_connection = True

    def _send_text(self, status: int, text: str, *, content_type: str, headers=None):
        self._record_metrics(status)
        data = text.encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            for name, value in headers or []:
                self.send_header(name, value)
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        self.close_connection = True

    def _error(self, status: int, message: str, kind: str = "control_plane_error"):
        self._json(status, {"error": {"message": message, "type": kind}})

    def _read_body(self):
        if self.command in ("GET", "HEAD", "OPTIONS"):
            return b""
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            raise ValueError("chunked request bodies are not supported")
        raw_length = self.headers.get("Content-Length")
        if not raw_length:
            return b""
        try:
            length = int(raw_length)
        except ValueError as exc:
            raise ValueError("invalid Content-Length") from exc
        if length < 0:
            raise ValueError("invalid Content-Length")
        if length > MAX_REQUEST_BODY:
            raise OverflowError("request body too large")
        body = self.rfile.read(length)
        if len(body) != length:
            raise ValueError("truncated request body")
        return body

    def _audit(self, *, event_type=audit_ledger.CONTROL_DECISION_EVENT, principal, permission,
               action, resource, http_status, decision, reason, token_id=None, approval_id=None,
               action_hash=None):
        if not self.server.audit.healthy:
            return False
        principal_type = principal.get("type", "anonymous") if principal else "anonymous"
        principal_name = (principal.get("name") if principal else None) or "anonymous"
        role = principal.get("role") if principal else None
        token_id = token_id if token_id is not None else (principal.get("token_id") if principal else None)
        try:
            self.server.audit.log_control(
                event_type=event_type,
                principal_type=principal_type,
                principal=principal_name,
                role=role,
                token_id=token_id,
                permission=permission or "",
                action=action,
                resource=resource,
                http_status=int(http_status),
                decision=decision,
                reason=reason,
                approval_id=approval_id,
                action_hash=action_hash,
            )
            return True
        except audit_ledger.AuditLedgerError as exc:
            log.error("control audit append failed: %s", exc)
            return False

    def _upstream_json(self, method, path, headers, body=None, override_auth=None):
        conn = http.client.HTTPConnection(
            self.server.upstream_host, self.server.upstream_port, timeout=AUTH_TIMEOUT
        )
        request_headers = _clean_headers(headers)
        request_headers = [(k, v) for k, v in request_headers if k.lower() != "accept-encoding"]
        # Keep the proxy's rewrite/compression contract deterministic: gzip/deflate
        # are decoded before HTML injection; unexpected brotli is never passed as
        # an identity body.
        request_headers.append(("Accept-Encoding", "gzip, deflate"))
        request_headers.append(("Host", self.headers.get("Host") or f"{self.server.upstream_host}:{self.server.upstream_port}"))
        if override_auth is not None:
            request_headers = [(k, v) for k, v in request_headers if k.lower() != "authorization"]
            request_headers.append(("Authorization", f"Bearer {override_auth}"))
        if body is not None and method in ("POST", "PUT", "PATCH"):
            request_headers.append(("Content-Length", str(len(body))))
        try:
            conn.request(method, path, body=body if body else None, headers=dict(request_headers))
            response = conn.getresponse()
            raw = response.read(1024 * 1024)
            parsed = None
            try:
                parsed = json.loads(raw.decode("utf-8")) if raw else None
            except (UnicodeDecodeError, json.JSONDecodeError):
                parsed = None
            return response.status, parsed
        finally:
            conn.close()

    def _authenticate(self, method: str, path: str):
        auth_header = self.headers.get("Authorization") or ""
        if not auth_header.startswith("Bearer "):
            raise AuthFailure(401, "missing_token", message="Unauthorized")
        token = auth_header[len("Bearer "):].strip()
        if not token:
            raise AuthFailure(401, "missing_token", message="Unauthorized")
        if token.startswith(control_policy.TOKEN_PREFIX):
            try:
                row = self.server.store.authenticate_service_token(token)
            except control_store.TokenAuthError as exc:
                principal = {
                    "type": "service",
                    "name": exc.token_name or "anonymous",
                    "role": exc.role,
                    "token_id": exc.token_id,
                    "scopes": None,
                }
                raise AuthFailure(401, exc.reason, principal=principal, message="token is invalid or expired") from exc
            except control_store.StoreError as exc:
                raise AuthFailure(503, "store_unavailable", message="control store unavailable") from exc
            expires_at = row["expires_at"]
            if hasattr(expires_at, "astimezone"):
                expires_at = expires_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
            return {
                "type": "service",
                "name": row["name"],
                "role": row["role"],
                "token_id": row["id"],
                "scopes": list(row["scopes"] or []),
                "expires_at": expires_at,
                "token_row": row,
            }
        try:
            status, data = self._upstream_json(
                "GET", "/api/me", [("Authorization", auth_header)], override_auth=None
            )
        except (OSError, http.client.HTTPException) as exc:
            raise AuthFailure(503, "upstream_unavailable", message="panel unavailable") from exc
        if status != 200 or not isinstance(data, dict) or not isinstance(data.get("username"), str):
            raise AuthFailure(401, "invalid_session", message="token is invalid or expired")
        username = data["username"]
        try:
            role = self.server.store.get_user_role(username)
        except control_store.StoreError as exc:
            raise AuthFailure(503, "store_unavailable", message="control store unavailable") from exc
        principal = {"type": "user", "name": username, "role": role, "token_id": None, "scopes": None}
        if not role:
            raise AuthFailure(403, "role_unassigned", principal=principal, message="user has no assigned role")
        return principal

    def _authorize(self, principal, permission):
        if permission is None:
            raise AuthFailure(403, "route_not_classified", principal=principal, message="Forbidden")
        if permission == control_policy.PUBLIC_PERMISSION:
            return
        role = principal.get("role")
        if not role:
            raise AuthFailure(403, "role_unassigned", principal=principal, message="Forbidden")
        allowed = control_policy.role_permissions(role)
        if permission not in allowed:
            raise AuthFailure(403, "permission_denied", principal=principal, message="Forbidden")
        if principal.get("type") == "service":
            if permission == "self:read":
                return
            scopes = principal.get("scopes") or []
            if permission not in scopes:
                raise AuthFailure(403, "scope_denied", principal=principal, message="Forbidden")

    def _forward(self, method, raw_path, headers, body, *, override_auth=None, audit_callback=None):
        conn = http.client.HTTPConnection(
            self.server.upstream_host, self.server.upstream_port, timeout=UPSTREAM_TIMEOUT
        )
        request_headers = _clean_headers(headers)
        request_headers = [(k, v) for k, v in request_headers if k.lower() != "accept-encoding"]
        request_headers.append(("Accept-Encoding", "gzip, deflate"))
        request_headers.append(("Host", self.headers.get("Host") or f"{self.server.upstream_host}:{self.server.upstream_port}"))
        if override_auth is not None:
            request_headers = [(k, v) for k, v in request_headers if k.lower() != "authorization"]
            request_headers.append(("Authorization", f"Bearer {override_auth}"))
        if method in ("POST", "PUT", "PATCH", "DELETE"):
            request_headers.append(("Content-Length", str(len(body or b""))))
        request_headers.append(("Connection", "close"))
        status = 502
        try:
            conn.request(method, raw_path, body=body if body else None, headers=dict(request_headers))
            response = conn.getresponse()
            status = response.status
            if audit_callback is not None:
                if not audit_callback(status):
                    response.close()
                    self._error(503, "audit ledger unavailable")
                    return
            try:
                content_type = (response.getheader("Content-Type") or "").lower()
                inject_html = (
                    method == "GET"
                    and "text/html" in content_type
                    and status == 200
                )
                body_bytes = None
                injected_ok = False
                encoding_removed = False
                if inject_html:
                    raw_html = response.read(8 * 1024 * 1024)
                    encoding = response.getheader("Content-Encoding") or ""
                    decoded_html, encoding_removed = _decode_html_body(raw_html, encoding)
                    if decoded_html is not None:
                        text = decoded_html.decode("utf-8", errors="replace")
                        body_bytes = control_ui.inject_widget(text).encode("utf-8")
                        injected_ok = True
                    else:
                        body_bytes = raw_html
                        encoding_removed = False
                self.send_response(status, response.reason)
                for name, value in response.getheaders():
                    lower = name.lower()
                    if lower in HOP_BY_HOP or lower == "content-length":
                        continue
                    if (injected_ok or encoding_removed) and lower in ("content-encoding", "etag"):
                        continue
                    if injected_ok and lower == "cache-control":
                        continue
                    self.send_header(name, value)
                if injected_ok:
                    self.send_header("Cache-Control", "no-store")
                if body_bytes is not None:
                    self.send_header("Content-Length", str(len(body_bytes)))
                else:
                    content_length = response.getheader("Content-Length")
                    if content_length is not None:
                        self.send_header("Content-Length", content_length)
                self.send_header("Connection", "close")
                self.end_headers()
                if method != "HEAD" and status not in (204, 304):
                    if body_bytes is not None:
                        self.wfile.write(body_bytes)
                        self.wfile.flush()
                    else:
                        while True:
                            chunk = response.read(65536)
                            if not chunk:
                                break
                            self.wfile.write(chunk)
                            self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            finally:
                response.close()
        except (OSError, http.client.HTTPException):
            if audit_callback is not None:
                audit_callback(502)
            self._error(502, "panel unavailable")
        finally:
            conn.close()
            self.close_connection = True

    def _task_id_from_request(self, method, path, body):
        match = TASK_PATH_RE.match(path)
        if match:
            task_id = urllib.parse.unquote(match.group(1))
            if task_id not in TASK_RESERVED_IDS:
                return task_id
        match = INTERCEPT_TASK_RE.match(path)
        if match:
            return urllib.parse.unquote(match.group(1))
        if path == "/api/tasks/control/batch" and method == "POST" and body:
            try:
                payload = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return None
            ids = payload.get("task_ids") if isinstance(payload, dict) else None
            if isinstance(ids, list) and len(ids) == 1 and isinstance(ids[0], str):
                return ids[0]
            if isinstance(ids, list) and len(ids) > 1:
                return ("batch", [str(item) for item in ids if isinstance(item, str)])
        return None

    def _kill_status_for_request(self, method, path, body):
        if self.server.approval_store is None:
            return {"killed": False}
        task_ref = self._task_id_from_request(method, path, body)
        if isinstance(task_ref, tuple):
            for item in task_ref[1]:
                status = self.server.approval_store.kill_status(item)
                if status.get("killed"):
                    return status
            return {"killed": False}
        try:
            return self.server.approval_store.kill_status(task_ref)
        except approval_store.ValidationError:
            return {"killed": False}

    def _handle(self):
        self._metrics_started = time.monotonic()
        self._metrics_recorded = False
        try:
            body = self._read_body()
        except OverflowError:
            self._error(413, "request body too large")
            return
        except ValueError as exc:
            self._error(400, str(exc))
            return

        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path or "/"
        method = self.command.upper()
        headers = list(self.headers.items())
        raw_path = self.path
        try:
            if path == "/control/health" and method in ("GET", "HEAD"):
                self._json(200, {"status": "ok"})
                return
            if method == "OPTIONS" and path.startswith("/api/"):
                self._forward(method, raw_path, headers, b"")
                return
            if path in ("/api/health", "/api/ready") and method in ("GET", "HEAD"):
                self._forward(method, raw_path, headers, b"")
                return
            if path == "/api/auth/status" and method in ("GET", "HEAD"):
                self._forward(method, raw_path, headers, b"")
                return
            if path in ("/api/auth/login", "/api/auth/init") and method == "POST":
                self._handle_public_auth(method, path, raw_path, headers, body)
                return
            if path.startswith("/control/ui"):
                self._handle_control_ui(method, path)
                return
            if path.startswith("/control/"):
                self._handle_control(method, path, headers, body)
                return
            if path.startswith("/api/"):
                self._handle_api(method, path, raw_path, headers, body)
                return
            if method in ("GET", "HEAD", "OPTIONS"):
                self._forward(method, raw_path, headers, body)
                return
            self._error(405, "Method Not Allowed")
        except AuthFailure as exc:
            self._audit(
                principal=exc.principal,
                permission=None,
                action="http_request",
                resource=f"{method} {path}",
                http_status=exc.status,
                decision="deny",
                reason=exc.reason,
            )
            self._error(exc.status, exc.message)

    def _handle_control_ui(self, method, path):
        if method not in ("GET", "HEAD"):
            self._error(405, "Method Not Allowed")
            return
        asset = control_ui.asset_for_path(path)
        if asset is None:
            self._error(404, "Not Found")
            return
        content_type, body = asset
        self._send_text(200, body, content_type=content_type, headers=[("Cache-Control", "no-store")])

    def _handle_public_auth(self, method, path, raw_path, headers, body):
        username = "anonymous"
        try:
            parsed_body = json.loads(body.decode("utf-8")) if body else {}
            if isinstance(parsed_body, dict) and isinstance(parsed_body.get("username"), str):
                username = control_store_clean(parsed_body["username"]) or "anonymous"
        except (UnicodeDecodeError, json.JSONDecodeError):
            pass
        action = "login" if path == "/api/auth/login" else "setup"
        resource = path

        def callback(status):
            decision = "allow" if 200 <= status < 300 else "deny"
            return self._audit(
                event_type=audit_ledger.AUTH_EVENT,
                principal={"type": "anonymous", "name": username, "role": None, "token_id": None},
                permission=control_policy.PUBLIC_PERMISSION,
                action=action,
                resource=resource,
                http_status=status,
                decision=decision,
                reason="ok" if decision == "allow" else "auth_failed",
            )

        self._forward(method, raw_path, headers, body, audit_callback=callback)

    def _handle_api(self, method, path, raw_path, headers, body):
        if path in ("/api/auth/logout", "/api/auth/change-password"):
            self._handle_session_self(method, path, raw_path, headers, body)
            return
        try:
            principal = self._authenticate(method, path)
        except AuthFailure as exc:
            self._audit(
                principal=exc.principal,
                permission=None,
                action="http_request",
                resource=f"{method} {path}",
                http_status=exc.status,
                decision="deny",
                reason=exc.reason,
            )
            self._error(exc.status, exc.message)
            return
        permission, route_pattern = control_policy.permission_for_panel_request(method, path)
        if route_pattern is None:
            self._audit(
                principal=principal,
                permission=None,
                action="http_request",
                resource=f"{method} {path}",
                http_status=403,
                decision="deny",
                reason="route_not_classified",
            )
            self._error(403, "Forbidden")
            return
        if permission == control_policy.PUBLIC_PERMISSION:
            self._forward(method, raw_path, headers, body)
            return
        try:
            self._authorize(principal, permission)
        except AuthFailure as exc:
            self._audit(
                principal=exc.principal,
                permission=permission,
                action="http_request",
                resource=f"{method} {path}",
                http_status=exc.status,
                decision="deny",
                reason=exc.reason,
            )
            self._error(exc.status, exc.message)
            return
        try:
            kill = self._kill_status_for_request(method, path, body)
        except approval_store.StoreError:
            self._audit(
                principal=principal,
                permission=permission,
                action="http_request",
                resource=f"{method} {path}",
                http_status=503,
                decision="error",
                reason="store_unavailable",
            )
            self._error(503, "control store unavailable")
            return
        if kill.get("killed"):
            reason = "kill_switch_global" if kill.get("scope") == "global" else "kill_switch_task"
            self._audit(
                principal=principal,
                permission=permission,
                action="http_request",
                resource=f"{method} {path}",
                http_status=423,
                decision="deny",
                reason=reason,
            )
            self._error(423, "kill switch active", kind="kill_switch")
            return
        if self.server.budget_store is not None and method in ("POST", "PUT", "PATCH"):
            budget_task = self._task_id_from_request(method, path, body)
            budget_task_id = budget_task if isinstance(budget_task, str) else None
            if budget_task_id:
                try:
                    enabled = self.server.budget_store.task_budget_enabled(budget_task_id)
                    stopped = False
                    if enabled:
                        result, events = self.server.budget_store.check_task(
                            budget_task_id,
                            actor=principal["name"],
                            source="control_gateway",
                            start_clock=False,
                        )
                        if not budget_gateway.emit_budget_events(
                            self.server.audit, events, actor=principal["name"]
                        ):
                            self._error(503, "audit ledger unavailable")
                            return
                        stopped = (not result["allowed"]) or bool(result.get("hard_stopped"))
                except budget_store.StoreError:
                    stopped = False
                if stopped:
                    self._audit(
                        principal=principal,
                        permission=permission,
                        action="http_request",
                        resource=f"{method} {path}",
                        http_status=429,
                        decision="deny",
                        reason="budget_exhausted",
                    )
                    self._error(429, "task budget exhausted", kind="budget_exhausted")
                    return
        if principal["type"] == "service" and path == "/api/me":
            payload = {
                "id": 0,
                "username": principal["name"],
                "auth_method": "service_token",
                "role": principal["role"],
                "scopes": principal["scopes"],
                "token_id": principal["token_id"],
                "expires_at": principal.get("expires_at"),
            }
            if not self._audit(
                principal=principal,
                permission=permission,
                action="http_request",
                resource=f"{method} {path}",
                http_status=200,
                decision="allow",
                reason="allowed",
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(200, payload, headers=[("Cache-Control", "no-store")])
            return
        if principal["type"] == "service":
            try:
                upstream_token = self.server.store.mint_panel_jwt(principal["token_row"])
            except control_store.StoreError as exc:
                self._audit(
                    principal=principal,
                    permission=permission,
                    action="http_request",
                    resource=f"{method} {path}",
                    http_status=503,
                    decision="error",
                    reason="panel_session_failed",
                )
                self._error(503, "panel session unavailable")
                return
            except control_store.TokenAuthError as exc:
                self._audit(
                    principal=principal,
                    permission=permission,
                    action="http_request",
                    resource=f"{method} {path}",
                    http_status=401,
                    decision="deny",
                    reason=exc.reason,
                )
                self._error(401, "token is invalid or expired")
                return
            def callback(status):
                decision = "allow" if status < 500 else "error"
                reason = "allowed" if status < 500 else "upstream_error"
                return self._audit(
                    principal=principal,
                    permission=permission,
                    action="http_request",
                    resource=f"{method} {path}",
                    http_status=status,
                    decision=decision,
                    reason=reason,
                )

            self._forward(
                method, raw_path, headers, body, override_auth=upstream_token, audit_callback=callback
            )
            return
        should_audit = method not in ("GET", "HEAD")

        def callback(status):
            if not should_audit:
                return True
            decision = "allow" if status < 500 else "error"
            reason = "allowed" if status < 500 else "upstream_error"
            return self._audit(
                principal=principal,
                permission=permission,
                action="http_request",
                resource=f"{method} {path}",
                http_status=status,
                decision=decision,
                reason=reason,
            )

        self._forward(method, raw_path, headers, body, audit_callback=callback)

    def _handle_session_self(self, method, path, raw_path, headers, body):
        auth_header = self.headers.get("Authorization") or ""
        if not auth_header.startswith("Bearer ") or auth_header[len("Bearer "):].strip().startswith(control_policy.TOKEN_PREFIX):
            principal = {"type": "anonymous", "name": "anonymous", "role": None, "token_id": None}
            self._audit(
                principal=principal,
                permission="session:self",
                action="logout" if "logout" in path else "change_password",
                resource=path,
                http_status=401,
                decision="deny",
                reason="session_required",
            )
            self._error(401, "Unauthorized")
            return
        try:
            principal = self._authenticate(method, path)
        except AuthFailure as exc:
            self._audit(
                principal=exc.principal,
                permission="session:self",
                action="logout" if "logout" in path else "change_password",
                resource=path,
                http_status=exc.status,
                decision="deny",
                reason=exc.reason,
            )
            self._error(exc.status, exc.message)
            return
        if principal["type"] != "user":
            self._audit(
                principal=principal,
                permission="session:self",
                action="logout" if "logout" in path else "change_password",
                resource=path,
                http_status=403,
                decision="deny",
                reason="human_session_required",
            )
            self._error(403, "Forbidden")
            return
        action = "logout" if "logout" in path else "change_password"

        def callback(status):
            decision = "allow" if status < 400 else ("deny" if status < 500 else "error")
            return self._audit(
                event_type=audit_ledger.AUTH_EVENT,
                principal=principal,
                permission="session:self",
                action=action,
                resource=path,
                http_status=status,
                decision=decision,
                reason="ok" if decision == "allow" else "failed",
            )

        self._forward(method, raw_path, headers, body, audit_callback=callback)

    def _handle_control(self, method, path, headers, body):
        permission = control_policy.classify_control_request(method, path)
        if permission is None:
            self._error(404, "Not Found")
            return
        try:
            principal = self._authenticate(method, path)
        except AuthFailure as exc:
            self._audit(
                principal=exc.principal,
                permission=permission,
                action="control.request",
                resource=path,
                http_status=exc.status,
                decision="deny",
                reason=exc.reason,
            )
            self._error(exc.status, exc.message)
            return
        try:
            self._authorize(principal, permission)
        except AuthFailure as exc:
            self._audit(
                principal=exc.principal,
                permission=permission,
                action="control.request",
                resource=path,
                http_status=exc.status,
                decision="deny",
                reason=exc.reason,
            )
            self._error(exc.status, exc.message)
            return
        resource = f"{method} {path}"
        if path == "/control/tasks" or re.match(r"^/control/tasks/[^/]+/(summary|findings|report)$", path):
            self._handle_task_summary_endpoint(method, path, principal, permission, resource)
            return
        if path == "/control/me" and method in ("GET", "HEAD"):
            payload = {
                "principal_type": principal["type"],
                "principal": principal["name"],
                "role": principal["role"],
                "token_id": principal.get("token_id"),
                "scopes": principal.get("scopes"),
            }
            if not self._audit(
                principal=principal,
                permission=permission,
                action="control.me",
                resource=resource,
                http_status=200,
                decision="allow",
                reason="allowed",
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(200, payload)
            return
        collector = getattr(self.server, "metrics_collector", None)
        if path == "/control/metrics" and method in ("GET", "HEAD"):
            if collector is None:
                self._error(503, "observability unavailable", kind="metrics_unavailable")
                return
            try:
                result = collector.refresh()
            except Exception:
                self._error(503, "metrics collection failed", kind="metrics_unavailable")
                return
            if not self._audit(
                principal=principal, permission=permission, action="metrics.read",
                resource=resource, http_status=200, decision="allow", reason="prometheus",
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._send_text(200, result["metrics"], content_type="text/plain; version=0.0.4; charset=utf-8", headers=[("Cache-Control", "no-store")])
            return
        if path == "/control/observability/alerts" and method in ("GET", "HEAD"):
            if collector is None:
                self._error(503, "observability unavailable", kind="metrics_unavailable")
                return
            try:
                result = collector.alerts()
            except Exception:
                self._error(503, "alert evaluation failed", kind="metrics_unavailable")
                return
            if not self._audit(
                principal=principal, permission=permission, action="observability.alerts",
                resource=resource, http_status=200, decision="allow", reason="evaluated",
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(200, result)
            return
        if path in ("/control/usage/summary", "/control/usage/daily") and method in ("GET", "HEAD"):
            ledger = getattr(self.server, "usage_ledger", None)
            if ledger is None:
                self._error(503, "usage ledger unavailable", kind="usage_unavailable")
                return
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            def q(name):
                value = (query.get(name) or [None])[0]
                return value if value not in ("", None) else None
            try:
                ledger.sync_all()
                if path == "/control/usage/summary":
                    result = ledger.summary(task_id=q("task_id"), project=q("project"), model=q("model"), source=q("source"), day_from=q("day_from"), day_to=q("day_to"))
                else:
                    result = ledger.daily(project=q("project"), model=q("model"), source=q("source"), day_from=q("day_from"), day_to=q("day_to"))
            except usage_ledger.UsageValidationError as exc:
                self._error(400, str(exc)[:200], kind="policy_error")
                return
            except usage_ledger.UsageStoreError:
                self._error(503, "usage ledger unavailable", kind="usage_unavailable")
                return
            if not self._audit(
                principal=principal, permission=permission,
                action="usage.summary" if path.endswith("summary") else "usage.daily",
                resource=resource, http_status=200, decision="allow", reason="allowed",
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(200, result)
            return
        if path.startswith("/control/audit/"):
            try:
                self._handle_audit_endpoint(method, path, principal, permission)
            except (audit_ledger.AuditLedgerError, export_formats.ExportError, ValueError) as exc:
                self._audit(
                    principal=principal,
                    permission=permission,
                    action="audit.read",
                    resource=resource,
                    http_status=400,
                    decision="deny",
                    reason="invalid_audit_request",
                )
                self._error(400, str(exc)[:200])
            return
        try:
            payload = json.loads(body.decode("utf-8")) if body else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._error(400, "invalid JSON body")
            return
        if not isinstance(payload, dict):
            self._error(400, "JSON body must be an object")
            return
        if path.startswith("/control/scans"):
            self._handle_scan_endpoint(method, path, headers, payload, principal, permission, resource)
            return
        try:
            self._handle_control_mutation(method, path, payload, principal, permission, resource)
        except (control_store.ValidationError, approval_store.ValidationError, budget_store.ValidationError, evidence_store.ValidationError, notification_store.ValidationError, notification_security.NotificationSecurityError, control_policy.PolicyError, approval_policy.ApprovalPolicyError, ValueError, TypeError) as exc:
            self._audit(
                principal=principal,
                permission=permission,
                action="control.mutation",
                resource=resource,
                http_status=400,
                decision="deny",
                reason="validation_error",
            )
            self._error(400, str(exc))
        except (control_store.NotFoundError, approval_store.NotFoundError, budget_store.NotFoundError, evidence_store.NotFoundError, notification_store.NotFoundError) as exc:
            self._audit(
                principal=principal,
                permission=permission,
                action="control.mutation",
                resource=resource,
                http_status=404,
                decision="deny",
                reason="not_found",
            )
            self._error(404, str(exc))
        except (control_store.ConflictError, approval_store.ConflictError, budget_store.ConflictError, evidence_store.ConflictError, notification_store.ConflictError) as exc:
            self._audit(
                principal=principal,
                permission=permission,
                action="control.mutation",
                resource=resource,
                http_status=409,
                decision="deny",
                reason="conflict",
            )
            self._error(409, str(exc))
        except (control_store.StoreError, approval_store.StoreError, budget_store.StoreError, evidence_store.StoreError, notification_store.StoreError):
            self._audit(
                principal=principal,
                permission=permission,
                action="control.mutation",
                resource=resource,
                http_status=503,
                decision="error",
                reason="store_unavailable",
            )
            self._error(503, "control store unavailable")

    def _handle_task_summary_endpoint(self, method, path, principal, permission, resource):
        store = getattr(self.server, "task_summary_store", None)
        if store is None:
            self._error(503, "task summary store unavailable", kind="task_summary_unavailable")
            return
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        def q(name, default=None):
            value = (query.get(name) or [default])[0]
            return value if value not in ("", None) else default
        try:
            if path == "/control/tasks":
                result = store.list_tasks(
                    limit=q("limit", "100"), include_archived=_truthy(q("include_archived", "0")), status=q("status")
                )
                action = "task.list"
            elif re.fullmatch(r"/control/tasks/[^/]+/findings", path):
                task_id = path.split("/")[3]
                result = store.task_findings(task_id)
                action = "task.findings"
            elif re.fullmatch(r"/control/tasks/[^/]+/report", path):
                task_id = path.split("/")[3]
                fmt = q("format", "json").lower()
                result = store.build_report(task_id, fmt)
                action = "task.report"
                if not self._audit(principal=principal, permission=permission, action=action, resource=resource, http_status=200, decision="allow", reason="allowed"):
                    self._error(503, "audit ledger unavailable")
                    return
                if fmt == "markdown":
                    self._send_text(200, result, content_type="text/markdown; charset=utf-8", headers=[("Cache-Control", "no-store")])
                else:
                    self._json(200, result, headers=[("Cache-Control", "no-store")])
                return
            else:
                task_id = path.split("/")[3]
                result = store.task_summary(task_id)
                action = "task.summary"
        except task_summary.ValidationError as exc:
            self._error(400, str(exc), kind="validation_error")
            return
        except task_summary.NotFoundError:
            self._error(404, "task not found", kind="not_found")
            return
        except task_summary.TaskSummaryError:
            self._error(503, "task summary store unavailable", kind="task_summary_unavailable")
            return
        if not self._audit(principal=principal, permission=permission, action=action, resource=resource, http_status=200, decision="allow", reason="allowed"):
            self._error(503, "audit ledger unavailable")
            return
        self._json(200, result, headers=[("Cache-Control", "no-store")])

    def _handle_audit_endpoint(self, method, path, principal, permission):
        ledger_path = str(self.server.audit.path)
        anchor_path = str(self.server.audit.anchor_path)
        route = path.rsplit("/", 1)[-1]
        if method not in ("GET", "HEAD"):
            self._audit(
                principal=principal,
                permission=permission,
                action=f"audit.{route}",
                resource=f"{method} {path}",
                http_status=405,
                decision="deny",
                reason="read_only",
            )
            self._error(405, "audit endpoints are read-only")
            return
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        if route == "verify":
            result = audit_ledger.verify_ledger(ledger_path, anchor_path=anchor_path)
            payload = result.to_dict()
            status = 200 if result.ok else 409
            action = "audit.verify"
            body_out = payload
        elif route in ("query", "export"):
            filters = {}
            for key in (
                "task_id",
                "decision",
                "host",
                "principal",
                "token_id",
                "role",
                "event_type",
                "action",
                "permission",
                "since",
                "until",
            ):
                value = query.get(key)
                if value:
                    filters[key] = value[0]
            if query.get("after_seq"):
                filters["after_seq"] = int(query["after_seq"][0])
            if route == "query":
                events = audit_ledger.query_events(
                    ledger_path,
                    anchor_path=anchor_path,
                    verify=True,
                    redact=True,
                    **filters,
                )
                body_out = {"events": events, "count": len(events)}
                action = "audit.query"
            else:
                fmt = (query.get("format") or ["jsonl"])[0]
                if fmt not in ("jsonl", "json", "ocsf"):
                    raise ValueError("format must be jsonl, json or ocsf")
                if fmt == "ocsf":
                    events = audit_ledger.query_events(
                        ledger_path, anchor_path=anchor_path, verify=True, redact=True, **filters
                    )
                    body_out = export_formats.render_ocsf_jsonl(events, source="control")
                else:
                    body_out = audit_ledger.export_events(
                        ledger_path,
                        fmt=fmt,
                        filters=filters,
                        verify=True,
                        anchor_path=anchor_path,
                    )
                action = "audit.export"
            status = 200
        else:
            raise audit_ledger.AuditLedgerError("unknown audit endpoint")
        self._audit(
            principal=principal,
            permission=permission,
            action=action,
            resource=f"{method} {path}",
            http_status=status,
            decision="allow" if status == 200 else "error",
            reason="ok" if status == 200 else "verification_failed",
        )
        if route == "export":
            try:
                data = body_out.encode("utf-8")
                self.send_response(200)
                audit_fmt = (query.get("format") or ["jsonl"])[0]
                self.send_header(
                    "Content-Type",
                    "application/json" if audit_fmt == "json" else "application/x-ndjson",
                )
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)
            except (BrokenPipeError, OSError):
                pass
            self.close_connection = True
            return
        self._json(status, body_out)

    def _handle_scan_endpoint(self, method, path, headers, payload, principal, permission, resource):
        svc = getattr(self.server, "scan_service", None)
        if svc is None:
            self._error(503, "scan service unavailable", kind="scan_unavailable")
            return
        if path == "/control/scans" and method == "POST":
            idem = self.headers.get("Idempotency-Key", "").strip()
            corr = self.headers.get("X-Correlation-Id", "").strip() or None
            try:
                with tracing.TRACER.span(
                    "artex.scan", kind=tracing.INTERNAL_SPAN_KIND,
                    attributes={"artex.operation": "scan", "artex.run_id": idem or "none"},
                    traceparent=self.headers.get("traceparent") if getattr(self, "headers", None) is not None else None,
                ) as span:
                    result = svc.create_scan(payload, principal=principal, idempotency_key=idem, correlation_id=corr)
                    if isinstance(result, dict):
                        span.set_attribute("artex.scan_id", result.get("id") or "none")
                        span.set_attribute("artex.status", result.get("status") or "unknown")
                        span.set_attribute("artex.operation", "retest" if result.get("retest_of_finding_id") else "scan")
                        span.set_status(ok=result.get("status") in ("completed", "awaiting_approval"), message="scan_failed")
            except scan_service.ScanPolicyError as exc:
                self._audit(
                    principal=principal, permission=permission, action="scan.create", resource=path,
                    http_status=422, decision="deny", reason=str(exc)[:160],
                )
                self._error(422, "policy or request validation failed", kind="policy_error")
                return
            except scan_service.IdempotencyConflict:
                self._error(409, "idempotency key reused with different request", kind="idempotency_conflict")
                return
            except scan_service.ScanOperationalError as exc:
                self._audit(
                    principal=principal, permission=permission, action="scan.create", resource=path,
                    http_status=503, decision="error", reason=str(exc)[:160],
                )
                self._error(503, "scan execution unavailable", kind="operational_error")
                return
            except scan_service.ScanStoreError:
                self._error(503, "scan store unavailable", kind="operational_error")
                return
            scan_id = result.get("id", "")
            action = "scan.retest" if result.get("retest_of_finding_id") else "scan.create"
            replay = bool(result.get("idempotent_replay"))
            status = result.get("status")
            audit_status = 200 if replay else 201
            if not self._audit(
                principal=principal,
                permission=permission,
                action=action,
                resource=scan_id,
                http_status=audit_status,
                decision="allow" if status in ("completed", "awaiting_approval") else "error",
                reason=f"status:{status}"[:160],
                action_hash=result.get("policy_digest") or None,
            ):
                self._error(503, "audit ledger unavailable")
                return
            headers_out = [
                ("X-Correlation-Id", result.get("correlation_id") or ""),
                ("X-Artex-Contract-Version", "1"),
            ]
            if replay:
                headers_out.append(("Idempotent-Replay", "true"))
            self._json(audit_status, result, headers=headers_out)
            return
        export_match = re.match(r"^/control/scans/([^/]+)/export$", path)
        if export_match and method in ("GET", "HEAD"):
            scan_id = urllib.parse.unquote(export_match.group(1))
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            fmt = (query.get("format") or ["sarif"])[0]
            if fmt not in ("sarif", "ocsf"):
                self._error(422, "format must be sarif or ocsf", kind="validation_error")
                return
            try:
                report = svc.build_report(scan_id)
                if fmt == "sarif":
                    details = []
                    if self.server.evidence_store is not None:
                        for finding in report.get("findings") or []:
                            try:
                                details.append(self.server.evidence_store.get_finding(finding["id"]))
                            except Exception:
                                continue
                    body = export_formats.render_sarif_json(export_formats.sarif_from_report(report, findings_details=details)).encode("utf-8")
                    content_type = "application/sarif+json"
                else:
                    ledger = Path(self.server.egress_root) / scan_id / "egress.jsonl"
                    anchor = Path(self.server.egress_root) / scan_id / "egress.head"
                    if not ledger.is_file() or not anchor.is_file():
                        raise export_formats.ExportError("egress ledger unavailable")
                    verification = audit_ledger.verify_ledger(str(ledger), anchor_path=str(anchor), require_anchor=True)
                    if not verification.ok:
                        raise export_formats.ExportError("egress ledger verification failed")
                    events = audit_ledger.query_events(str(ledger), anchor_path=str(anchor), verify=True, redact=True)
                    body = export_formats.render_ocsf_jsonl(events, source="egress").encode("utf-8")
                    content_type = "application/x-ndjson"
                action_hash = report.get("policy_digest") or None
            except scan_service.ScanNotFound:
                self._error(404, "scan not found", kind="not_found")
                return
            except export_formats.ExportError:
                self._error(409, "export unavailable or invalid", kind="export_error")
                return
            except scan_service.ScanStoreError:
                self._error(503, "scan store unavailable", kind="operational_error")
                return
            if not self._audit(
                principal=principal, permission=permission, action="scan.export", resource=scan_id,
                http_status=200, decision="allow", reason=f"format:{fmt}", action_hash=action_hash,
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._send_binary(
                200, body, content_type=content_type,
                headers=[
                    ("X-Artex-Contract-Version", "1"),
                    ("X-Correlation-Id", report.get("correlation_id") or ""),
                    ("Cache-Control", "no-store"),
                ],
            )
            return
        match = re.match(r"^/control/scans/([^/]+)/report$", path)
        if match and method in ("GET", "HEAD"):
            scan_id = urllib.parse.unquote(match.group(1))
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            fmt = (query.get("format") or ["json"])[0]
            fail_on = (query.get("fail_on") or [None])[0]
            try:
                report = svc.build_report(scan_id, fail_on=fail_on)
            except scan_service.ScanNotFound:
                self._error(404, "scan not found", kind="not_found")
                return
            except scan_service.ScanPolicyError:
                self._error(422, "invalid report options", kind="policy_error")
                return
            except scan_service.ScanStoreError:
                self._error(503, "scan store unavailable", kind="operational_error")
                return
            if not self._audit(
                principal=principal, permission=permission, action="scan.report", resource=scan_id,
                http_status=200, decision="allow", reason=f"format:{fmt}",
                action_hash=report.get("policy_digest") or None,
            ):
                self._error(503, "audit ledger unavailable")
                return
            if fmt == "markdown":
                data = scan_service.render_markdown(report).encode("utf-8")
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/markdown; charset=utf-8")
                    self.send_header("Content-Length", str(len(data)))
                    self.send_header("X-Correlation-Id", report.get("correlation_id") or "")
                    self.send_header("X-Artex-Contract-Version", "1")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    if self.command != "HEAD":
                        self.wfile.write(data)
                except (BrokenPipeError, OSError):
                    pass
                self.close_connection = True
                return
            self._json(200, report, headers=[("X-Correlation-Id", report.get("correlation_id") or ""), ("X-Artex-Contract-Version", "1")])
            return
        match = re.match(r"^/control/scans/([^/]+)$", path)
        if match and method in ("GET", "HEAD"):
            scan_id = urllib.parse.unquote(match.group(1))
            try:
                result = svc.get_scan(scan_id)
            except scan_service.ScanNotFound:
                self._error(404, "scan not found", kind="not_found")
                return
            except scan_service.ScanStoreError:
                self._error(503, "scan store unavailable", kind="operational_error")
                return
            if not self._audit(
                principal=principal, permission=permission, action="scan.get", resource=scan_id,
                http_status=200, decision="allow", reason=f"status:{result.get('status')}",
                action_hash=result.get("policy_digest") or None,
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(200, result, headers=[("X-Correlation-Id", result.get("correlation_id") or ""), ("X-Artex-Contract-Version", "1")])
            return
        self._error(404, "Not Found")

    def _handle_control_mutation(self, method, path, payload, principal, permission, resource):
        if path == "/control/gateway/usage" and method == "POST":
            ledger = getattr(self.server, "usage_ledger", None)
            if ledger is None:
                self._error(503, "usage ledger unavailable", kind="usage_unavailable")
                return
            call_id = str(payload.get("call_id") or "")[:128] if isinstance(payload.get("call_id"), str) else "invalid"
            try:
                result = ledger.record_gateway_usage(payload)
            except usage_ledger.UsageValidationError as exc:
                self._audit(
                    principal=principal, permission=permission, action="gateway.usage.record",
                    resource=f"gateway:{call_id}", http_status=400, decision="deny", reason="validation_error",
                )
                self._error(400, str(exc)[:200], kind="policy_error")
                return
            except usage_ledger.UsageStoreError:
                self._audit(
                    principal=principal, permission=permission, action="gateway.usage.record",
                    resource=f"gateway:{call_id}", http_status=503, decision="error", reason="usage_unavailable",
                )
                self._error(503, "usage ledger unavailable", kind="usage_unavailable")
                return
            status = 201 if result.get("recorded") else 200
            if not self._audit(
                principal=principal, permission=permission, action="gateway.usage.record",
                resource=result["source_id"], http_status=status, decision="allow",
                reason="recorded" if result.get("recorded") else "duplicate",
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(status, result)
            return
        if path.startswith("/control/notify/"):
            self._handle_notify_endpoint(method, path, payload, principal, permission, resource)
            return
        actor = principal["name"]
        if path.startswith("/control/evidence"):
            self._handle_evidence_mutation(method, path, payload, principal, permission, resource)
            return
        if path.startswith("/control/budgets"):
            self._handle_budget_mutation(method, path, payload, principal, permission, resource)
            return
        if path.startswith("/control/approvals") or path == "/control/kill-switch" or path == "/control/policy/evaluate":
            self._handle_approval_mutation(method, path, payload, principal, permission, resource)
            return
        if path == "/control/users" and method == "POST":
            username = payload.get("username")
            password = payload.get("password")
            role = payload.get("role", "operator")
            created = self.server.store.create_user(
                username,
                password,
                role,
                display_name=payload.get("display_name", ""),
                created_by=actor,
            )
            self._audit(
                principal=principal,
                permission=permission,
                action="user.create",
                resource=created["username"],
                http_status=201,
                decision="allow",
                reason="created",
            )
            self._json(201, created)
            return
        if path == "/control/users" and method == "GET":
            users = self.server.store.list_users()
            self._audit(
                principal=principal,
                permission=permission,
                action="user.list",
                resource=resource,
                http_status=200,
                decision="allow",
                reason="allowed",
            )
            self._json(200, {"users": users})
            return
        if path.startswith("/control/users/") and path.endswith("/role") and method in ("PUT", "POST"):
            username = urllib.parse.unquote(path[len("/control/users/"):-len("/role")])
            role = payload.get("role")
            updated = self.server.store.set_user_role(username, role)
            self._audit(
                principal=principal,
                permission=permission,
                action="user.role.assign",
                resource=updated["username"],
                http_status=200,
                decision="allow",
                reason="role_assigned",
            )
            self._json(200, updated)
            return
        if path == "/control/tokens" and method == "POST":
            expires_in = payload.get("expires_in_seconds")
            if expires_in is None and "expires_in_days" in payload:
                expires_in = int(payload["expires_in_days"]) * 86400
            if expires_in is None:
                expires_in = 7 * 86400
            created = self.server.store.create_service_token(
                name=payload.get("name", ""),
                role=payload.get("role", "operator"),
                scopes=payload.get("scopes"),
                expires_in_seconds=expires_in,
                created_by=actor,
            )
            ok = self._audit(
                event_type=audit_ledger.TOKEN_EVENT,
                principal=principal,
                permission=permission,
                action="token.create",
                resource=created["name"],
                http_status=201,
                decision="allow",
                reason="created",
                token_id=created["id"],
            )
            if not ok:
                self._error(503, "audit ledger unavailable")
                return
            self._json(201, created)
            return
        if path == "/control/tokens" and method == "GET":
            tokens = self.server.store.list_tokens()
            self._audit(
                principal=principal,
                permission=permission,
                action="token.list",
                resource=resource,
                http_status=200,
                decision="allow",
                reason="allowed",
            )
            self._json(200, {"tokens": tokens})
            return
        if path.startswith("/control/tokens/") and path.endswith("/rotate") and method == "POST":
            token_id = urllib.parse.unquote(path[len("/control/tokens/"):-len("/rotate")])
            expires_in = payload.get("expires_in_seconds")
            if expires_in is None and "expires_in_days" in payload:
                expires_in = int(payload["expires_in_days"]) * 86400
            rotated = self.server.store.rotate_token(token_id, expires_in_seconds=expires_in)
            ok = self._audit(
                event_type=audit_ledger.TOKEN_EVENT,
                principal=principal,
                permission=permission,
                action="token.rotate",
                resource=rotated["name"],
                http_status=200,
                decision="allow",
                reason="rotated",
                token_id=token_id,
            )
            if not ok:
                self._error(503, "audit ledger unavailable")
                return
            self._json(200, rotated)
            return
        if path.startswith("/control/tokens/") and path.endswith("/revoke") and method == "POST":
            token_id = urllib.parse.unquote(path[len("/control/tokens/"):-len("/revoke")])
            revoked = self.server.store.revoke_token(token_id)
            ok = self._audit(
                event_type=audit_ledger.TOKEN_EVENT,
                principal=principal,
                permission=permission,
                action="token.revoke",
                resource=revoked["name"],
                http_status=200,
                decision="allow",
                reason="revoked",
                token_id=token_id,
            )
            if not ok:
                self._error(503, "audit ledger unavailable")
                return
            self._json(200, revoked)
            return
        self._error(404, "Not Found")

    def _decode_artifact_payload(self, payload, key):
        b64_key = key + "_b64"
        if payload.get(b64_key) is not None:
            raw = payload.get(b64_key)
            if not isinstance(raw, str):
                raise evidence_store.ValidationError(f"{b64_key} must be base64 text")
            try:
                return base64.b64decode(raw, validate=True)
            except Exception as exc:
                raise evidence_store.ValidationError(f"{b64_key} is not valid base64") from exc
        value = payload.get(key, "")
        if value is None:
            return b""
        if not isinstance(value, str):
            raise evidence_store.ValidationError(f"{key} must be a string")
        return value.encode("utf-8")

    def _handle_notify_endpoint(self, method, path, payload, principal, permission, resource):
        svc = getattr(self.server, "notification_service", None)
        if svc is None:
            self._error(503, "notification service unavailable", kind="notify_unavailable")
            return
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        if path == "/control/notify/channels" and method == "POST":
            result = svc.create_channel(payload, actor=principal["name"])
            if not self._audit(
                principal=principal, permission=permission, action="notify.channel.create",
                resource=result["id"], http_status=201, decision="allow",
                reason=f"kind:{result['kind']}",
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(201, result)
            return
        if path == "/control/notify/channels" and method in ("GET", "HEAD"):
            channels = svc.list_channels()
            if not self._audit(
                principal=principal, permission=permission, action="notify.channel.list",
                resource="channels", http_status=200, decision="allow", reason="allowed",
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(200, {"channels": channels, "count": len(channels)})
            return
        channel_action = re.match(r"^/control/notify/channels/([^/]+)/(enable|disable)$", path)
        if channel_action and method == "POST":
            channel_id = urllib.parse.unquote(channel_action.group(1))
            result = svc.set_channel_enabled(channel_id, channel_action.group(2) == "enable")
            if not self._audit(
                principal=principal, permission=permission, action=f"notify.channel.{channel_action.group(2)}",
                resource=channel_id, http_status=200, decision="allow", reason=channel_action.group(2),
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(200, result)
            return
        if path == "/control/notify/integrations" and method == "POST":
            result = svc.create_integration(payload, actor=principal["name"])
            if not self._audit(
                principal=principal, permission=permission, action="notify.integration.create",
                resource=result["id"], http_status=201, decision="allow",
                reason=f"provider:{result['provider']}",
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(201, result)
            return
        if path == "/control/notify/integrations" and method in ("GET", "HEAD"):
            integrations = svc.list_integrations()
            if not self._audit(
                principal=principal, permission=permission, action="notify.integration.list",
                resource="integrations", http_status=200, decision="allow", reason="allowed",
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(200, {"integrations": integrations, "count": len(integrations)})
            return
        integration_action = re.match(r"^/control/notify/integrations/([^/]+)/(enable|disable)$", path)
        if integration_action and method == "POST":
            integration_id = urllib.parse.unquote(integration_action.group(1))
            result = svc.set_integration_enabled(integration_id, integration_action.group(2) == "enable")
            if not self._audit(
                principal=principal, permission=permission, action=f"notify.integration.{integration_action.group(2)}",
                resource=integration_id, http_status=200, decision="allow", reason=integration_action.group(2),
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(200, result)
            return
        if path == "/control/notify/outbox" and method in ("GET", "HEAD"):
            status_filter = (query.get("status") or [None])[0]
            kind_filter = (query.get("kind") or [None])[0]
            target_filter = (query.get("target_id") or [None])[0]
            try:
                limit = int((query.get("limit") or ["100"])[0])
            except ValueError:
                limit = 100
            events = svc.store.list_outbox(status=status_filter, kind=kind_filter, target_id=target_filter, limit=limit)
            if not self._audit(
                principal=principal, permission=permission, action="notify.outbox.list",
                resource="outbox", http_status=200, decision="allow", reason="allowed",
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(200, {"events": events, "count": len(events)})
            return
        retry_match = re.match(r"^/control/notify/outbox/([^/]+)/retry$", path)
        if retry_match and method == "POST":
            outbox_id = urllib.parse.unquote(retry_match.group(1))
            result = svc.retry_outbox(outbox_id)
            if not self._audit(
                principal=principal, permission=permission, action="notify.outbox.retry",
                resource=outbox_id, http_status=200, decision="allow", reason="requeued",
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(200, result)
            return
        if path == "/control/notify/dispatch" and method == "POST":
            limit = payload.get("limit", 20)
            if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
                raise notification_store.ValidationError("limit must be between 1 and 100")
            result = svc.dispatch_pending(limit=limit)
            if not self._audit(
                principal=principal, permission=permission, action="notify.dispatch",
                resource="outbox", http_status=200, decision="allow",
                reason=f"claimed:{result['claimed']}:delivered:{result['delivered']}",
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(200, result)
            return
        if path == "/control/notify/sweep" and method == "POST":
            result = svc.sweep(project=payload.get("project"))
            if not self._audit(
                principal=principal, permission=permission, action="notify.sweep",
                resource=payload.get("project") or "all", http_status=200, decision="allow",
                reason=f"outbox:{result.get('outbox', 0)}",
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(200, result)
            return
        if path == "/control/notify/sync" and method == "POST":
            result = svc.sync_findings(payload, actor=principal["name"])
            if not self._audit(
                principal=principal, permission=permission, action="notify.sync",
                resource=str(payload.get("finding_id") or payload.get("project") or "all"),
                http_status=200, decision="allow", reason=f"outbox:{result.get('outbox', 0)}",
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(200, result)
            return
        if path == "/control/notify/links" and method in ("GET", "HEAD"):
            finding_id = (query.get("finding_id") or [None])[0]
            links = svc.store.list_links(finding_id=finding_id) if finding_id else svc.store.list_links()
            if not self._audit(
                principal=principal, permission=permission, action="notify.link.list",
                resource=str(finding_id or "all"), http_status=200, decision="allow", reason="allowed",
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(200, {"links": links, "count": len(links)})
            return
        refresh_match = re.match(r"^/control/notify/links/([^/]+)/refresh$", path)
        if refresh_match and method == "POST":
            link_id = urllib.parse.unquote(refresh_match.group(1))
            try:
                result = svc.refresh_link(link_id)
            except (notification_security.NotificationTransportError, notification_security.NotificationSecurityError) as exc:
                reason = exc.reason if isinstance(exc, notification_security.NotificationTransportError) else "notify_config_invalid"
                self._audit(
                    principal=principal, permission=permission, action="notify.link.refresh",
                    resource=link_id, http_status=503, decision="error", reason=reason,
                )
                self._error(503, "notification transport failed", kind="notify_error")
                return
            if not self._audit(
                principal=principal, permission=permission, action="notify.link.refresh",
                resource=link_id, http_status=200, decision="allow", reason=f"state:{result['state']}",
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(200, result)
            return
        link_match = re.match(r"^/control/notify/links/([^/]+)$", path)
        if link_match and method in ("GET", "HEAD"):
            link_id = urllib.parse.unquote(link_match.group(1))
            result = svc.store.get_link(link_id)
            if not self._audit(
                principal=principal, permission=permission, action="notify.link.get",
                resource=link_id, http_status=200, decision="allow", reason="allowed",
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(200, result)
            return
        self._error(404, "Not Found")

    def _handle_evidence_mutation(self, method, path, payload, principal, permission, resource):
        store = self.server.evidence_store
        if store is None:
            self._error(503, "evidence store unavailable")
            return
        if not self.server.audit.healthy:
            self._error(503, "audit ledger unavailable")
            return
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        if path == "/control/evidence/export" and method in ("GET", "HEAD"):
            fmt = (query.get("format") or ["sarif"])[0]
            task_id = (query.get("task_id") or [None])[0]
            project = (query.get("project") or [None])[0]
            if fmt != "sarif":
                self._error(422, "format must be sarif", kind="validation_error")
                return
            if not task_id and not project:
                self._error(422, "task_id or project is required", kind="validation_error")
                return
            try:
                findings = store.list_findings(task_id=task_id, project=project)
                details = []
                for finding in findings:
                    try:
                        details.append(store.get_finding(finding["id"]))
                    except Exception:
                        continue
                document = export_formats.sarif_from_findings(details, task_id=task_id, project=project)
                body = export_formats.render_sarif_json(document).encode("utf-8")
            except export_formats.ExportError:
                self._error(409, "export validation failed", kind="export_error")
                return
            except Exception:
                self._error(422, "invalid export filters", kind="validation_error")
                return
            resource = task_id or project or "evidence"
            if not self._audit(
                principal=principal, permission=permission, action="evidence.export", resource=resource,
                http_status=200, decision="allow", reason="format:sarif",
                action_hash=evidence_bundle.sha256_digest(body),
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._send_binary(
                200, body, content_type="application/sarif+json",
                headers=[("X-Artex-Contract-Version", "1"), ("Cache-Control", "no-store")],
            )
            return
        if path == "/control/evidence/executions" and method == "POST":
            prompt = payload.get("prompt")
            result = store.register_execution(
                task_id=payload.get("task_id"),
                project=payload.get("project"),
                run_ids=payload.get("run_ids"),
                provider=payload.get("provider", "openai"),
                model=payload.get("model", ""),
                prompt=prompt if isinstance(prompt, str) else None,
                prompt_hash=payload.get("prompt_hash"),
                scope_digest=payload.get("scope_digest"),
                tool_versions=payload.get("tool_versions"),
                started_at=payload.get("started_at"),
                finished_at=payload.get("finished_at"),
                actor=principal["name"],
                metadata=payload.get("metadata"),
            )
            if not self._audit(
                principal=principal,
                permission=permission,
                action="evidence.execution.register",
                resource=result["task_id"],
                http_status=201,
                decision="allow",
                reason="execution_registered",
                action_hash=result["manifest_hash"],
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(201, result)
            return
        if path == "/control/evidence/findings" and method == "POST":
            identity = {
                "target_origin": payload.get("target_origin") or payload.get("target_url") or "",
                "finding_class": payload.get("finding_class") or payload.get("rule_id") or payload.get("class") or "",
                "endpoint": payload.get("endpoint") or payload.get("path") or "",
                "method": payload.get("method") or "GET",
                "parameter": payload.get("parameter") or "",
                "asset": payload.get("asset") or "",
                "expected_http_status": payload.get("expected_http_status", 200),
            }
            result = store.create_finding(
                task_id=payload.get("task_id"),
                title=payload.get("title"),
                severity=payload.get("severity", "info"),
                description=payload.get("description", ""),
                project=payload.get("project"),
                actor=principal["name"],
                identity=identity,
                recipe=payload.get("verification_recipe"),
                risk_mapping=payload.get("risk_mapping") if payload.get("risk_mapping") is not None else payload.get("mapping"),
            )
            if not result.get("deduplicated") and self.server.notification_service is not None:
                event_type = "finding.critical" if result.get("severity") == "critical" else "finding.created"
                self.server.notification_service.emit_event_safe(
                    event_type, result, actor=principal["name"], details={"source": "api"},
                )
            if not self._audit(
                principal=principal,
                permission=permission,
                action="evidence.finding.create",
                resource=result["id"],
                http_status=201,
                decision="allow",
                reason="finding_created",
            ):
                self._error(503, "audit ledger unavailable")
                return
            if self.server.notification_service is not None:
                result["issue_links"] = self.server.notification_service.links_for_finding(result["id"])
            self._json(201, result)
            return
        if path == "/control/evidence/findings" and method in ("GET", "HEAD"):
            task_id = (query.get("task_id") or [None])[0]
            project = (query.get("project") or [None])[0]
            findings = store.list_findings(task_id=task_id, project=project)
            if not self._audit(
                principal=principal,
                permission=permission,
                action="evidence.finding.list",
                resource=resource,
                http_status=200,
                decision="allow",
                reason="allowed",
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(200, {"findings": findings, "count": len(findings)})
            return
        evidence_match = re.match(r"^/control/evidence/findings/([^/]+)/evidence$", path)
        if evidence_match and method == "POST":
            finding_id = urllib.parse.unquote(evidence_match.group(1))
            request_bytes = self._decode_artifact_payload(payload, "request")
            response_bytes = self._decode_artifact_payload(payload, "response")
            result = store.add_evidence(
                finding_id,
                role=payload.get("role", "proof"),
                request=request_bytes,
                response=response_bytes,
                quotes=payload.get("quotes") or [],
                verification_status=payload.get("verification_status", "unverified"),
                verification_note=payload.get("verification_note", ""),
                metadata=payload.get("metadata"),
                actor=principal["name"],
            )
            if not self._audit(
                principal=principal,
                permission=permission,
                action="evidence.record.create",
                resource=f"finding:{finding_id}:evidence:{result['id']}",
                http_status=201,
                decision="allow",
                reason="evidence_recorded",
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(201, result)
            return
        verify_match = re.match(r"^/control/evidence/findings/([^/]+)/verify$", path)
        if verify_match and method == "POST":
            finding_id = urllib.parse.unquote(verify_match.group(1))
            status_value = payload.get("verification_status") or payload.get("status")
            result = store.verify_finding(
                finding_id,
                verification_status=status_value,
                note=payload.get("note") or payload.get("verification_note") or "",
                actor=principal["name"],
            )
            if not self._audit(
                principal=principal,
                permission=permission,
                action="evidence.finding.verify",
                resource=result["id"],
                http_status=200,
                decision="allow",
                reason=result.get("verification_status") or "verified",
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(200, result)
            return
        status_match = re.match(r"^/control/evidence/findings/([^/]+)/status$", path)
        if status_match and method == "POST":
            finding_id = urllib.parse.unquote(status_match.group(1))
            result = store.transition_finding(
                finding_id,
                status=payload.get("status"),
                actor=principal["name"],
                owner=payload.get("owner") or "",
                justification=payload.get("justification") or "",
                compensation=payload.get("compensation") or "",
                expires_at=payload.get("expires_at") or "",
                note=payload.get("note") or "",
                evidence_id=payload.get("evidence_id"),
            )
            if self.server.notification_service is not None:
                updated = result.get("finding") or {}
                details = (result.get("occurrence") or {}).get("details") or {}
                from_status = details.get("from_status")
                if from_status is None and isinstance(payload, dict):
                    from_status = payload.get("from_status")
                self.server.notification_service.emit_event_safe(
                    "finding.status_changed", updated,
                    from_status=from_status, to_status=updated.get("status"),
                    actor=principal["name"],
                    dedup_suffix=f"status:{updated.get('version')}:{updated.get('status')}",
                    details={"source": "status_transition"},
                )
                if updated.get("status") == "risk_accepted":
                    self.server.notification_service.emit_event_safe(
                        "finding.risk_accepted", updated,
                        from_status=from_status, to_status="risk_accepted",
                        actor=principal["name"],
                        dedup_suffix=f"risk_accepted:{updated.get('version')}",
                        details={"source": "risk_acceptance"},
                    )
            if not self._audit(
                principal=principal,
                permission=permission,
                action="evidence.finding.status",
                resource=str(finding_id),
                http_status=200,
                decision="allow",
                reason=f"status:{result.get('status_after')}"[:160],
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(200, result)
            return
        mapping_match = re.match(r"^/control/evidence/findings/([^/]+)/mapping$", path)
        if mapping_match and method == "POST":
            finding_id = urllib.parse.unquote(mapping_match.group(1))
            mapping_payload = payload.get("risk_mapping") if isinstance(payload.get("risk_mapping"), dict) else payload
            result = store.update_finding_mapping(finding_id, mapping_payload, actor=principal["name"])
            if not self._audit(
                principal=principal,
                permission=permission,
                action="evidence.finding.mapping",
                resource=str(finding_id),
                http_status=200,
                decision="allow",
                reason="mapping_updated",
            ):
                self._error(503, "audit ledger unavailable")
                return
            if self.server.notification_service is not None:
                result["issue_links"] = self.server.notification_service.links_for_finding(result["finding"]["id"])
            self._json(200, result)
            return
        finding_match = re.match(r"^/control/evidence/findings/([^/]+)$", path)
        if finding_match and method in ("GET", "HEAD"):
            finding_id = urllib.parse.unquote(finding_match.group(1))
            result = store.get_finding(finding_id)
            if self.server.notification_service is not None:
                result["issue_links"] = self.server.notification_service.links_for_finding(result["id"])
            if not self._audit(
                principal=principal,
                permission=permission,
                action="evidence.finding.get",
                resource=result["id"],
                http_status=200,
                decision="allow",
                reason="allowed",
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(200, result)
            return
        if path == "/control/evidence/baselines" and method == "POST":
            result = store.create_baseline(
                project=payload.get("project"),
                actor=principal["name"],
                note=payload.get("note") or "",
            )
            if not self._audit(
                principal=principal,
                permission=permission,
                action="evidence.baseline.create",
                resource=f"project:{result['project']}:baseline:{result['id']}",
                http_status=201,
                decision="allow",
                reason="baseline_created",
                action_hash=result.get("baseline_sha256"),
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(201, result)
            return
        if path == "/control/evidence/baselines" and method in ("GET", "HEAD"):
            project = (query.get("project") or [None])[0]
            baselines = store.list_baselines(project=project)
            active = store.active_baseline(project=project) if project and baselines else None
            if not self._audit(
                principal=principal,
                permission=permission,
                action="evidence.baseline.list",
                resource=project or "baselines",
                http_status=200,
                decision="allow",
                reason="allowed",
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(200, {"baselines": baselines, "count": len(baselines), "active": active})
            return
        baseline_match = re.match(r"^/control/evidence/baselines/([^/]+)$", path)
        if baseline_match and method in ("GET", "HEAD"):
            baseline_id = urllib.parse.unquote(baseline_match.group(1))
            result = store.get_baseline(baseline_id)
            if not self._audit(
                principal=principal,
                permission=permission,
                action="evidence.baseline.get",
                resource=f"baseline:{baseline_id}",
                http_status=200,
                decision="allow",
                reason="allowed",
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(200, result)
            return
        if path == "/control/evidence/bundle" and method in ("GET", "HEAD"):
            task_id = (query.get("task_id") or [None])[0]
            if not task_id:
                raise evidence_store.ValidationError("task_id is required")
            raw_bundle, manifest, manifest_hash = store.build_bundle(task_id, actor=principal["name"])
            if not self._audit(
                principal=principal,
                permission=permission,
                action="evidence.bundle.export",
                resource=manifest["task_id"],
                http_status=200,
                decision="allow",
                reason=f"bundle:{manifest['bundle_id']}",
                action_hash=manifest_hash,
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._send_binary(
                200,
                raw_bundle,
                content_type="application/zip",
                headers=[
                    ("Content-Disposition", f'attachment; filename="{manifest["bundle_id"]}.zip"'),
                    ("X-Artex-Bundle-Id", manifest["bundle_id"]),
                    ("X-Artex-Bundle-Sha256", manifest_hash),
                    ("Cache-Control", "no-store"),
                ],
            )
            return
        if path == "/control/evidence/gc" and method == "POST":
            result = store.gc(
                retention_days=payload.get("retention_days"),
                dry_run=bool(payload.get("dry_run", False)),
                task_id=payload.get("task_id"),
                actor=principal["name"],
            )
            if not self._audit(
                principal=principal,
                permission=permission,
                action="evidence.gc",
                resource=payload.get("task_id") or "evidence",
                http_status=200,
                decision="allow",
                reason="dry_run" if result.get("dry_run") else "gc_completed",
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(200, result)
            return
        self._error(404, "Not Found")

    def _handle_budget_mutation(self, method, path, payload, principal, permission, resource):
        store = self.server.budget_store
        if store is None:
            self._error(503, "budget store unavailable")
            return
        if not self.server.audit.healthy:
            self._error(503, "audit ledger unavailable")
            return
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        if path == "/control/budgets/status" and method in ("GET", "HEAD"):
            task_id = (query.get("task_id") or [None])[0]
            project = (query.get("project") or [None])[0]
            status, events = store.refresh_status(task_id=task_id, project=project)
            if not budget_gateway.emit_budget_events(self.server.audit, events, actor=principal["name"]):
                self._error(503, "audit ledger unavailable")
                return
            self._audit(
                principal=principal,
                permission=permission,
                action="budget.status",
                resource=resource,
                http_status=200,
                decision="allow",
                reason="allowed",
            )
            self._json(200, status)
            return
        if path == "/control/budgets/limits" and method == "POST":
            scope = payload.get("scope")
            if scope == "task":
                scope_key = payload.get("task_id")
            elif scope == "project":
                scope_key = payload.get("project")
            else:
                raise budget_store.ValidationError("scope must be task or project")
            limits_payload = payload.get("limits")
            if limits_payload is None:
                limits_payload = {
                    key: value for key, value in payload.items() if key in set(budget_policy.DIMENSIONS) | {"cost_usd"}
                }
            status, events = store.set_limits(
                scope,
                scope_key,
                limits_payload,
                actor=principal["name"],
                reason=payload.get("reason", ""),
                reset=bool(payload.get("reset", False)),
            )
            if not budget_gateway.emit_budget_events(self.server.audit, events, actor=principal["name"]):
                self._error(503, "audit ledger unavailable")
                return
            self._sync_egress_states()
            self._audit(
                principal=principal,
                permission=permission,
                action="budget.limit.set",
                resource=f"{scope}:{scope_key}",
                http_status=200,
                decision="allow",
                reason=payload.get("reason") or "limits_updated",
            )
            self._json(200, status)
            return
        if path == "/control/budgets/reset" and method == "POST":
            scope = payload.get("scope")
            scope_key = payload.get("task_id") if scope == "task" else payload.get("project")
            status, events = store.reset_budget(
                scope,
                scope_key,
                actor=principal["name"],
                reason=payload.get("reason", ""),
                limits=payload.get("limits"),
            )
            if not budget_gateway.emit_budget_events(self.server.audit, events, actor=principal["name"]):
                self._error(503, "audit ledger unavailable")
                return
            self._sync_egress_states()
            self._audit(
                principal=principal,
                permission=permission,
                action="budget.reset",
                resource=f"{scope}:{scope_key}",
                http_status=200,
                decision="allow",
                reason=payload.get("reason") or "reset",
            )
            self._json(200, status)
            return
        if path == "/control/budgets/reserve" and method == "POST":
            result, events = store.reserve_usage(
                payload.get("task_id"),
                payload.get("dimensions") or {},
                idempotency_key=payload.get("idempotency_key"),
                source=payload.get("source") or "control_api",
                actor=principal["name"],
            )
            if not budget_gateway.emit_budget_events(self.server.audit, events, actor=principal["name"]):
                self._error(503, "audit ledger unavailable")
                return
            status = 200 if result.get("allowed") else 429
            self._audit(
                principal=principal,
                permission=permission,
                action="budget.reserve",
                resource=str(payload.get("task_id") or resource),
                http_status=status,
                decision="allow" if result.get("allowed") else "deny",
                reason=result.get("stop_reason") or result.get("reason") or "reserved",
            )
            self._json(status, result)
            return
        if path == "/control/budgets/projects/assign" and method == "POST":
            status, events = store.assign_project(
                payload.get("task_id"),
                payload.get("project"),
                actor=principal["name"],
                reason=payload.get("reason", ""),
            )
            if not budget_gateway.emit_budget_events(self.server.audit, events, actor=principal["name"]):
                self._error(503, "audit ledger unavailable")
                return
            self._sync_egress_states()
            self._audit(
                principal=principal,
                permission=permission,
                action="budget.project.assign",
                resource=payload.get("task_id") or resource,
                http_status=200,
                decision="allow",
                reason=payload.get("reason") or "project_assigned",
            )
            self._json(200, status)
            return
        self._error(404, "Not Found")

    def _sync_egress_states(self):
        if self.server.approval_store is None:
            return
        control_state.sync_all_task_states(
            self.server.egress_root,
            self.server.approval_store,
            budget_store=self.server.budget_store,
        )

    def _approval_store_or_error(self):
        store = self.server.approval_store
        if store is None:
            self._error(503, "approval store unavailable")
            return None
        return store

    def _audit_approval_decision(self, principal, *, approval_id, action_hash, decision, reason, action):
        if not self.server.audit.healthy:
            return False
        try:
            self.server.audit.log_approval(
                approval_id=approval_id,
                decision=decision,
                reason=reason,
                policy_digest=action_hash,
                action_hash=action_hash,
                actor=principal["name"],
                tool="control_plane",
            )
        except audit_ledger.AuditLedgerError as exc:
            log.error("approval audit append failed: %s", exc)
            return False
        return self._audit(
            principal=principal,
            permission="approvals:decide",
            action=action,
            resource=approval_id,
            http_status=200 if decision == "allow" else 403,
            decision=decision,
            reason=reason,
            approval_id=approval_id,
            action_hash=action_hash,
        )

    def _handle_approval_mutation(self, method, path, payload, principal, permission, resource):
        store = self._approval_store_or_error()
        if store is None:
            return
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        if path == "/control/approvals" and method in ("GET", "HEAD"):
            status = (query.get("status") or [None])[0]
            task_id = (query.get("task_id") or [None])[0]
            limit = (query.get("limit") or ["200"])[0]
            try:
                limit = max(1, min(int(limit), 500))
            except ValueError as exc:
                raise ValueError("limit must be an integer") from exc
            requests = store.list_requests(status=status, task_id=task_id, limit=limit)
            if not self._audit(
                principal=principal,
                permission=permission,
                action="approval.list",
                resource=resource,
                http_status=200,
                decision="allow",
                reason="allowed",
            ):
                self._error(503, "audit ledger unavailable")
                return
            try:
                pending_count = len(store.list_requests(status="pending", task_id=task_id, limit=500))
            except approval_store.StoreError:
                pending_count = 0
            self._json(200, {"approvals": requests, "count": len(requests), "pending_count": pending_count})
            return
        if path == "/control/approvals" and method == "POST":
            action_type = payload.get("action_type")
            task_id = payload.get("task_id")
            ttl = payload.get("expires_in_seconds", self.server.approval_policy_ttl)
            if action_type == "shell":
                argv = payload.get("argv")
                if not isinstance(argv, list) or not argv or not all(isinstance(item, str) for item in argv):
                    raise approval_store.ValidationError("argv must be a non-empty array of strings")
                workdir = payload.get("workdir") or ""
                env = payload.get("env") if isinstance(payload.get("env"), dict) else {}
                scope_domains = payload.get("scope_domains") if isinstance(payload.get("scope_domains"), list) else []
                scope_cidrs = payload.get("scope_cidrs") if isinstance(payload.get("scope_cidrs"), list) else []
                deny_rules = payload.get("deny_rules") if isinstance(payload.get("deny_rules"), list) else []
                assessment = self.server.approval_policy.evaluate_shell(
                    argv,
                    workdir=str(workdir),
                    env={str(k): str(v) for k, v in env.items()},
                    task_id=str(task_id or ""),
                    scope_domains=scope_domains,
                    scope_cidrs=scope_cidrs,
                    deny_rules=deny_rules,
                )
                scope_digest = approval_policy.canonical_digest(
                    {
                        "scope_domains": sorted({str(item).lower() for item in scope_domains}),
                        "scope_cidrs": sorted({str(item) for item in scope_cidrs}),
                        "deny_rules": sorted(approval_policy.canonical_json(item) for item in deny_rules),
                    }
                )
            elif action_type == "http":
                host = payload.get("host")
                port = payload.get("port", 0)
                http_method = payload.get("method", "GET")
                http_path = payload.get("path", "/")
                policy_digest = payload.get("policy_digest", "")
                if not isinstance(host, str) or not host:
                    raise approval_store.ValidationError("host is required")
                if isinstance(port, bool) or not isinstance(port, int):
                    raise approval_store.ValidationError("port must be an integer")
                if not isinstance(http_method, str) or not isinstance(http_path, str):
                    raise approval_store.ValidationError("method/path must be strings")
                if not isinstance(policy_digest, str):
                    raise approval_store.ValidationError("policy_digest must be a string")
                assessment = self.server.approval_policy.evaluate_http(
                    task_id=str(task_id or ""),
                    host=host,
                    port=port,
                    method=http_method,
                    path=http_path,
                    policy_digest=policy_digest,
                )
                scope_digest = policy_digest
            else:
                raise approval_store.ValidationError("action_type must be shell or http")
            if assessment.decision != "ask":
                raise approval_store.ValidationError(f"action does not require approval (policy decision: {assessment.decision})")
            request = store.create_or_get_request(
                action_hash=assessment.action_hash,
                task_id=task_id,
                action_type=action_type,
                action_class=assessment.action_class,
                risk=assessment.risk,
                required_approvers=assessment.approvals_required,
                summary=assessment.summary,
                target=assessment.target,
                scope_digest=scope_digest,
                requested_by=principal["name"],
                ttl_seconds=ttl,
            )
            if not self._audit(
                principal=principal,
                permission=permission,
                action="approval.request",
                resource=request["id"],
                http_status=201,
                decision="allow",
                reason=assessment.reason,
                approval_id=request["id"],
                action_hash=assessment.action_hash,
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(201, request)
            return
        approve_match = re.match(r"^/control/approvals/([^/]+)/decide$", path)
        if approve_match and method == "POST":
            request_id = urllib.parse.unquote(approve_match.group(1))
            if principal.get("type") != "user":
                if self.server.audit.healthy:
                    self._audit(
                        principal=principal,
                        permission=permission,
                        action="approval.decide",
                        resource=request_id,
                        http_status=403,
                        decision="deny",
                        reason="human_session_required",
                    )
                self._error(403, "human session required for approvals")
                return
            if not self.server.audit.healthy:
                self._error(503, "audit ledger unavailable")
                return
            before = store.get_request(request_id)
            decision = payload.get("decision")
            reason = payload.get("reason", "")
            updated = store.decide(
                request_id,
                approver=principal["name"],
                role=principal["role"] or "",
                decision=decision,
                reason=reason,
            )
            control_state.sync_task_state(self.server.egress_root, store, updated["task_id"], budget_store=self.server.budget_store)
            if not self._audit_approval_decision(
                principal,
                approval_id=updated["id"],
                action_hash=updated["action_hash"],
                decision=decision,
                reason=reason or updated.get("decision_reason") or decision,
                action="approval.decide",
            ):
                self._json(200, updated)
                return
            updated["status_before"] = before["status"]
            self._json(200, updated)
            return
        request_match = re.match(r"^/control/approvals/([^/]+)$", path)
        if request_match and method in ("GET", "HEAD"):
            request_id = urllib.parse.unquote(request_match.group(1))
            request = store.get_request(request_id)
            if not self._audit(
                principal=principal,
                permission=permission,
                action="approval.get",
                resource=request_id,
                http_status=200,
                decision="allow",
                reason="allowed",
                approval_id=request_id,
                action_hash=request["action_hash"],
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(200, request)
            return
        if path == "/control/kill-switch" and method in ("GET", "HEAD"):
            switches = store.list_kill_switches()
            if not self._audit(
                principal=principal,
                permission=permission,
                action="kill_switch.list",
                resource=resource,
                http_status=200,
                decision="allow",
                reason="allowed",
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(200, {"switches": switches, "count": len(switches)})
            return
        if path == "/control/kill-switch" and method == "POST":
            if principal.get("type") != "user":
                if self.server.audit.healthy:
                    self._audit(
                        principal=principal,
                        permission=permission,
                        action="kill_switch.change",
                        resource=resource,
                        http_status=403,
                        decision="deny",
                        reason="human_session_required",
                    )
                self._error(403, "human session required for kill switch")
                return
            scope = payload.get("scope")
            task_id = payload.get("task_id")
            enabled = payload.get("enabled")
            reason = payload.get("reason", "")
            state = store.set_kill_switch(
                scope=scope,
                task_id=task_id,
                enabled=enabled,
                reason=reason,
                actor=principal["name"],
            )
            runner_result = {"enabled": False, "killed": [], "failed": []}
            if enabled:
                runner_host = os.environ.get("ARTEX_CONTROL_RUNNER_HOST", "").strip()
                runner_port = int(os.environ.get("ARTEX_CONTROL_RUNNER_PORT", "8789"))
                runner_token = os.environ.get("ARTEX_CONTROL_RUNNER_TOKEN", "").strip()
                if not runner_host:
                    upstream = os.environ.get("ARTEX_CONTROL_RUNNER_UPSTREAM", "").strip()
                    if upstream:
                        try:
                            parsed = urllib.parse.urlsplit(upstream)
                            runner_host = parsed.hostname or ""
                            runner_port = parsed.port or 80
                        except ValueError:
                            pass
                if runner_host and runner_token:
                    runner_result = runner_proxy.kill_runner_tasks(
                        runner_host, runner_port, runner_token, task_id=task_id if scope == "task" else None
                    )
            if scope == "global":
                control_state.sync_all_task_states(self.server.egress_root, store, budget_store=self.server.budget_store)
            else:
                control_state.sync_task_state(self.server.egress_root, store, task_id, budget_store=self.server.budget_store)
            action = "kill_switch.enable" if enabled else "kill_switch.disable"
            ok = self._audit(
                principal=principal,
                permission=permission,
                action=action,
                resource=f"{scope}:{task_id or ''}".rstrip(":"),
                http_status=200,
                decision="allow",
                reason=reason or action,
            )
            if not ok:
                self._error(503, "audit ledger unavailable")
                return
            payload_out = {"switch": state, "runner": runner_result}
            self._json(200, payload_out)
            return
        if path == "/control/policy/evaluate" and method == "POST":
            action_type = payload.get("action_type", "shell")
            if action_type == "shell":
                argv = payload.get("argv")
                if not isinstance(argv, list) or not argv or not all(isinstance(item, str) for item in argv):
                    raise approval_store.ValidationError("argv must be a non-empty array of strings")
                workdir = payload.get("workdir") or ""
                env = payload.get("env") if isinstance(payload.get("env"), dict) else {}
                assessment = self.server.approval_policy.evaluate_shell(
                    argv,
                    workdir=str(workdir),
                    env={str(k): str(v) for k, v in env.items()},
                    task_id=str(payload.get("task_id") or ""),
                    scope_domains=payload.get("scope_domains") if isinstance(payload.get("scope_domains"), list) else [],
                    scope_cidrs=payload.get("scope_cidrs") if isinstance(payload.get("scope_cidrs"), list) else [],
                    deny_rules=payload.get("deny_rules") if isinstance(payload.get("deny_rules"), list) else [],
                )
            elif action_type == "http":
                host = payload.get("host")
                if not isinstance(host, str) or not host:
                    raise approval_store.ValidationError("host is required")
                port = payload.get("port", 0)
                if isinstance(port, bool) or not isinstance(port, int):
                    raise approval_store.ValidationError("port must be an integer")
                http_method = payload.get("method", "GET")
                http_path = payload.get("path", "/")
                policy_digest = payload.get("policy_digest", "")
                if not all(isinstance(item, str) for item in (http_method, http_path, policy_digest)):
                    raise approval_store.ValidationError("method/path/policy_digest must be strings")
                assessment = self.server.approval_policy.evaluate_http(
                    task_id=str(payload.get("task_id") or ""),
                    host=host,
                    port=port,
                    method=http_method,
                    path=http_path,
                    policy_digest=policy_digest,
                )
            else:
                raise approval_store.ValidationError("action_type must be shell or http")
            if not self._audit(
                principal=principal,
                permission=permission,
                action="policy.evaluate",
                resource=action_type,
                http_status=200,
                decision="allow",
                reason=assessment.decision,
                action_hash=assessment.action_hash,
            ):
                self._error(503, "audit ledger unavailable")
                return
            self._json(200, assessment.to_dict())
            return
        self._error(404, "Not Found")


def control_store_clean(value: str) -> str:
    return "".join(ch for ch in str(value) if 32 <= ord(ch) < 127).strip()[:128]


def create_server(store=None, audit=None, approval_store_obj=None, budget_store_obj=None, evidence_store_obj=None, scan_service_obj=None, notification_service_obj=None, metrics_collector_obj=None, usage_ledger_obj=None, task_summary_store_obj=None):
    if store is None:
        store = control_store.ControlStore()
    if audit is None:
        audit = audit_ledger.AuditLedger(
            os.environ.get("ARTEX_CONTROL_LEDGER_PATH", "/app/control/audit/control.jsonl"),
            "control-plane",
            ledger_id="control",
            anchor_path=os.environ.get("ARTEX_CONTROL_ANCHOR_PATH") or None,
        )
    host, port = _split_bind(os.environ.get("ARTEX_CONTROL_LISTEN", "0.0.0.0:8787"), 8787)
    upstream_host, upstream_port = _parse_upstream(
        os.environ.get("ARTEX_CONTROL_UPSTREAM", "http://artex:8787")
    )
    rules_file = os.environ.get("ARTEX_APPROVAL_RULES_FILE", "").strip() or "/app/control/approval-rules.json"
    policy = approval_policy.ReloadingApprovalPolicy(rules_file)
    return ControlServer(
        (host, port),
        store,
        audit,
        upstream_host,
        upstream_port,
        approval_store=approval_store_obj,
        egress_root=os.environ.get("ARTEX_CONTROL_EGRESS_AUDIT_DIR", "/app/egress-audit"),
        approval_policy_obj=policy,
        budget_store_obj=budget_store_obj,
        evidence_store_obj=evidence_store_obj,
        scan_service_obj=scan_service_obj,
        notification_service_obj=notification_service_obj,
        metrics_collector_obj=metrics_collector_obj,
        usage_ledger_obj=usage_ledger_obj,
        task_summary_store_obj=task_summary_store_obj,
    )


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)sZ %(levelname)s %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
        stream=logging.StreamHandler(),
        force=True,
    )
    logging.Formatter.converter = time.gmtime
    runner_server = None
    budget_server = None
    try:
        store = control_store.ControlStore()
        store.initialize()
        approvals = approval_store.ApprovalStore()
        approvals.initialize()
        budgets = budget_store.BudgetStore()
        budgets.initialize()
        evidence = evidence_store.EvidenceStore()
        evidence.initialize()
        scans = scan_service.ScanStore()
        scans.initialize()
        notify_store = notification_store.NotificationStore()
        notify_store.initialize()
        notifier = notification_service.NotificationService(store=notify_store, evidence_store=evidence)
        usage = usage_ledger.UsageLedger()
        usage.initialize()
        task_summaries = task_summary.TaskSummaryStore()
        collector = observability.ObservabilityCollector(
            egress_root=os.environ.get("ARTEX_CONTROL_EGRESS_AUDIT_DIR", "/app/egress-audit"),
            usage_ledger=usage,
        )
        server = create_server(
            store=store,
            approval_store_obj=approvals,
            budget_store_obj=budgets,
            evidence_store_obj=evidence,
            notification_service_obj=notifier,
            metrics_collector_obj=collector,
            usage_ledger_obj=usage,
            task_summary_store_obj=task_summaries,
        )
        server.scan_service = scan_service.ScanService(
            store=scans,
            evidence_store=evidence,
            budget_store=budgets,
            approval_store=approvals,
            egress_root=server.egress_root,
            notifier=notifier,
            metrics=collector,
        )
        runner_server = runner_proxy.create_runner_proxy(
            approval_store=approvals,
            audit=server.audit,
            policy=server.approval_policy,
            budget_store_obj=budgets,
            metrics_collector=collector,
        )
        budget_server = budget_gateway.create_budget_server(budgets, server.audit)
    except Exception as exc:
        log.error("failed to start control plane: %s", type(exc).__name__)
        return 1
    stop = threading.Event()
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True)
    thread.start()
    if runner_server is not None:
        runner_thread = threading.Thread(
            target=runner_server.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True
        )
        runner_thread.start()
        log.info(
            "control-plane runner proxy ready listen=%s:%d upstream=%s:%d",
            runner_server.server_address[0],
            runner_server.server_address[1],
            runner_server.upstream_host,
            runner_server.upstream_port,
        )
    if budget_server is not None:
        budget_thread = threading.Thread(
            target=budget_server.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True
        )
        budget_thread.start()
        log.info(
            "control-plane budget gateway ready listen=%s:%d",
            budget_server.server_address[0],
            budget_server.server_address[1],
        )
    if server.notification_service is not None and os.environ.get("ARTEX_CONTROL_NOTIFY_WORKER_ENABLED", "1") != "0":
        def _notify_worker():
            try:
                interval = max(float(os.environ.get("ARTEX_CONTROL_NOTIFY_POLL_SECONDS", "15")), 0.2)
            except ValueError:
                interval = 15.0
            while not stop.is_set():
                try:
                    server.notification_service.run_once()
                except Exception as exc:
                    log.warning("notification worker failed: %s", type(exc).__name__)
                if stop.wait(interval):
                    break
        threading.Thread(target=_notify_worker, daemon=True).start()
    log.info(
        "control-plane ready listen=%s:%d upstream=%s:%d ledger=%s",
        server.server_address[0],
        server.server_address[1],
        server.upstream_host,
        server.upstream_port,
        server.audit.path,
    )
    def _stop(signum, frame):
        stop.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    while not stop.wait(1.0):
        pass
    if budget_server is not None:
        budget_server.shutdown()
        budget_server.server_close()
    if runner_server is not None:
        runner_server.shutdown()
        runner_server.server_close()
    server.shutdown()
    server.server_close()
    server.audit.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
