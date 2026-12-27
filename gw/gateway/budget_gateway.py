import json
import logging
import os
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from gateway import audit_ledger, budget_store

log = logging.getLogger("gateway.budget_gateway")
MAX_BODY_BYTES = 64 * 1024


def _split_bind(raw: str, default_port: int):
    raw = (raw or "").strip()
    if not raw:
        return "0.0.0.0", default_port
    host, sep, port = raw.rpartition(":")
    if not sep:
        return raw, default_port
    return host or "0.0.0.0", int(port)


def emit_budget_events(audit, events, *, actor="system"):
    if not events:
        return True
    if not audit.healthy:
        return False
    try:
        for event in events:
            audit.log_budget(
                scope=event.get("scope") or "",
                dimension=event.get("dimension") or "tokens",
                action=event.get("action") or "budget.event",
                decision=event.get("decision") or "allow",
                reason=event.get("reason") or "",
                threshold=event.get("threshold") or 0,
                used=event.get("used") or 0,
                limit=event.get("limit") or 0,
                unit=event.get("unit") or "",
                cycle=event.get("cycle") or 1,
                actor=event.get("actor") or actor,
            )
        return True
    except audit_ledger.AuditLedgerError as exc:
        log.error("budget audit append failed: %s", exc)
        return False


class BudgetReserveServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, budget_store_obj, audit):
        self.budget_store = budget_store_obj
        self.audit = audit
        super().__init__(address, BudgetReserveHandler)


class BudgetReserveHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "artex-budget-gateway"

    def log_message(self, fmt, *args):
        log.debug("http %s", fmt % args)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/budget/health":
            self._json(200, {"status": "ok"})
            return
        self._error(404, "Not Found")

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path != "/budget/reserve":
            self._error(404, "Not Found")
            return
        try:
            raw_length = self.headers.get("Content-Length") or "0"
            length = int(raw_length)
            if length < 0 or length > MAX_BODY_BYTES:
                raise ValueError("invalid body size")
            raw = self.rfile.read(length) if length else b""
            payload = json.loads(raw.decode("utf-8")) if raw else {}
            if not isinstance(payload, dict):
                raise ValueError("JSON body must be an object")
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._error(400, str(exc))
            return
        task_id = payload.get("task_id")
        token = self.headers.get("X-Artex-Budget-Token") or ""
        try:
            valid = self.server.budget_store.validate_egress_token(task_id, token)
        except budget_store.StoreError:
            self._error(503, "budget store unavailable")
            return
        if not valid:
            self._json(401, {"allowed": False, "error": "invalid budget token"})
            return
        if not self.server.audit.healthy:
            self._json(503, {"allowed": False, "error": "audit ledger unavailable"})
            return
        dimensions = payload.get("dimensions") or {"requests": 1}
        idempotency_key = payload.get("idempotency_key")
        if idempotency_key is None:
            idempotency_key = "egress-" + secrets.token_hex(16)
        source = payload.get("source") or "egress"
        try:
            result, events = self.server.budget_store.reserve_usage(
                task_id,
                dimensions,
                idempotency_key=idempotency_key,
                source=source,
                actor="egress-proxy",
            )
        except (budget_store.ValidationError, budget_store.ConflictError) as exc:
            self._error(400, str(exc))
            return
        except budget_store.StoreError:
            self._error(503, "budget store unavailable")
            return
        if not emit_budget_events(self.server.audit, events, actor="egress-proxy"):
            self._json(503, {"allowed": False, "error": "audit ledger unavailable"})
            return
        body = {
            "allowed": bool(result.get("allowed")),
            "task_id": task_id,
            "reason": result.get("reason") or "",
            "stop_reason": result.get("stop_reason") or "",
            "hard_stopped": bool(result.get("hard_stopped")),
            "idempotent_replay": bool(result.get("idempotent_replay")),
            "usage": ((result.get("status") or {}).get("task") or {}).get("usage", {}),
            "alerts": events,
        }
        self._json(200 if result.get("allowed") else 429, body)

    def _json(self, status, payload):
        data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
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

    def _error(self, status, message):
        self._json(status, {"allowed": False, "error": message})


def create_budget_server(budget_store_obj, audit):
    listen = os.environ.get("ARTEX_CONTROL_BUDGET_LISTEN", "").strip()
    if not listen:
        return None
    host, port = _split_bind(listen, 8792)
    return BudgetReserveServer((host, port), budget_store_obj, audit)
