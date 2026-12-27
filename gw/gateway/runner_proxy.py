import hmac
import http.client
import json
import logging
import os
import re
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from gateway import approval_policy, approval_store, audit_ledger, budget_gateway, budget_store, control_state, tracing

log = logging.getLogger("gateway.runner_proxy")
MAX_BODY_BYTES = 1024 * 1024
UPSTREAM_TIMEOUT = int(os.environ.get("ARTEX_CONTROL_RUNNER_TIMEOUT", "600"))
TASK_PATH_RE = re.compile(r"^/v1/tasks/([A-Za-z0-9][A-Za-z0-9._-]{0,127})(/.*)?$")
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


def _split_bind(raw: str, default_port: int):
    raw = (raw or "").strip()
    if not raw:
        return "0.0.0.0", default_port
    host, sep, port = raw.rpartition(":")
    if not sep:
        return raw, default_port
    return host or "0.0.0.0", int(port)


def _parse_upstream(raw: str):
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme != "http" or not parsed.hostname:
        raise ValueError("ARTEX_CONTROL_RUNNER_UPSTREAM must be an http://host:port URL")
    return parsed.hostname, parsed.port or 80


def _clean_headers(items, *, host, method, length=None):
    cleaned = []
    for name, value in items:
        lower = name.lower()
        if lower in HOP_BY_HOP or lower in ("host", "content-length"):
            continue
        cleaned.append((name, value))
    cleaned.append(("Host", host))
    if length is not None:
        cleaned.append(("Content-Length", str(length)))
    cleaned.append(("Connection", "close"))
    return cleaned


def _scope_digest(scope_domains, scope_cidrs, deny_rules):
    return approval_policy.canonical_digest(
        {
            "scope_domains": sorted({str(item).lower() for item in (scope_domains or [])}),
            "scope_cidrs": sorted({str(item) for item in (scope_cidrs or [])}),
            "deny_rules": sorted(approval_policy.canonical_json(item) for item in (deny_rules or [])),
        }
    )


def runner_json_request(host, port, token, method, path, body=None, timeout=30):
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Host": f"{host}:{port}",
        "Connection": "close",
    }
    raw = None
    if body is not None:
        raw = json.dumps(body, separators=(",", ":")).encode("utf-8")
        headers["Content-Length"] = str(len(raw))
    try:
        conn.request(method, path, body=raw, headers=headers)
        response = conn.getresponse()
        payload = response.read(2 * 1024 * 1024)
        parsed = None
        try:
            parsed = json.loads(payload.decode("utf-8")) if payload else None
        except (UnicodeDecodeError, json.JSONDecodeError):
            parsed = None
        return response.status, parsed
    finally:
        conn.close()


def kill_runner_tasks(host, port, token, *, task_id=None):
    result = {"enabled": bool(host and token), "killed": [], "failed": []}
    if not host or not token:
        return result
    try:
        status, health = runner_json_request(host, port, token, "GET", "/v1/health", timeout=10)
    except (OSError, http.client.HTTPException) as exc:
        result["error"] = type(exc).__name__
        return result
    if status != 200 or not isinstance(health, dict):
        result["error"] = f"health_status_{status}"
        return result
    task_ids = health.get("task_ids") or []
    if not isinstance(task_ids, list):
        task_ids = []
    targets = [task_id] if task_id is not None else task_ids
    for target in targets:
        if not isinstance(target, str) or not target:
            continue
        if task_id is None and target not in task_ids:
            continue
        try:
            kill_status, payload = runner_json_request(
                host, port, token, "POST", f"/v1/tasks/{urllib.parse.quote(target, safe='')}/kill", body={}, timeout=20
            )
            if kill_status == 200 and isinstance(payload, dict) and payload.get("killed"):
                result["killed"].append(target)
            elif kill_status == 404:
                continue
            else:
                result["failed"].append({"task_id": target, "status": kill_status})
        except (OSError, http.client.HTTPException) as exc:
            result["failed"].append({"task_id": target, "error": type(exc).__name__})
    return result


def default_task_budget_limits():
    """Per-task fallback when a task was created outside provision_task.py.

    Uses the runtime token/turn budgets as the per-task envelope with an explicit
    5% reserve kept outside the hard limit. Returns None when no budgets are set.
    """
    try:
        tokens = int(os.environ.get("ARTEX_TASK_BUDGET_TOKENS", "0") or 0)
        turns = int(os.environ.get("ARTEX_TASK_BUDGET_TURNS", "0") or 0)
    except ValueError:
        return None
    limits = {}
    if tokens > 0:
        limits["tokens"] = max(tokens - int(tokens * 0.05), 1)
    if turns > 0:
        limits["turns"] = max(turns - int(turns * 0.05), 1)
    return limits or None


class RunnerProxyServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        address,
        *,
        upstream_host,
        upstream_port,
        runner_token,
        approval_store,
        audit,
        egress_root="",
        policy=None,
        budget_store_obj=None,
        metrics_collector=None,
    ):
        self.metrics_collector = metrics_collector
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.runner_token = runner_token
        self.approval_store = approval_store
        self.audit = audit
        self.egress_root = egress_root or os.environ.get("ARTEX_CONTROL_EGRESS_AUDIT_DIR", "/app/egress-audit")
        self.policy = policy or approval_policy.ApprovalPolicy()
        self.budget_store = budget_store_obj
        self.approval_contract = os.environ.get("ARTEX_RUNNER_APPROVAL_CONTRACT", "http").strip().lower()
        super().__init__(address, RunnerProxyHandler)


class RunnerProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "artex-control-runner-proxy"

    def log_message(self, fmt, *args):
        log.debug("http %s", fmt % args)

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()

    def do_DELETE(self):
        self._handle()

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

    def _error(self, status, message, **extra):
        payload = {"error": message}
        payload.update(extra)
        self._json(status, payload)

    def _read_body(self):
        raw_length = self.headers.get("Content-Length")
        if not raw_length:
            return b""
        try:
            length = int(raw_length)
        except ValueError as exc:
            raise ValueError("invalid Content-Length") from exc
        if length < 0 or length > MAX_BODY_BYTES:
            raise OverflowError("request body too large")
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise ValueError("truncated request body")
        return raw

    def _authorized(self):
        header = self.headers.get("Authorization") or ""
        if not header.startswith("Bearer "):
            return False
        provided = header[len("Bearer "):].strip()
        expected = self.server.runner_token or ""
        if not provided or not expected:
            return False
        return hmac.compare_digest(provided, expected)

    def _audit_control(self, *, task_id, http_status, decision, reason, action_hash="", approval_id=None, resource=None):
        if not self.server.audit.healthy:
            return False
        try:
            self.server.audit.log_control(
                event_type=audit_ledger.CONTROL_DECISION_EVENT,
                principal_type="system",
                principal="artex-control-runner",
                role=None,
                token_id=None,
                permission="tasks:write",
                action="runner.exec",
                resource=resource or f"POST /v1/tasks/{task_id}/exec",
                http_status=int(http_status),
                decision=decision,
                reason=reason,
                approval_id=approval_id,
                action_hash=action_hash or None,
            )
            return True
        except audit_ledger.AuditLedgerError as exc:
            log.error("runner proxy audit append failed: %s", exc)
            return False

    def _audit_approval(self, *, approval_id, decision, reason, action_hash, actor, tool="runner_proxy"):
        if not self.server.audit.healthy:
            return False
        try:
            self.server.audit.log_approval(
                approval_id=approval_id,
                decision=decision,
                reason=reason,
                policy_digest=action_hash,
                action_hash=action_hash,
                actor=actor,
                tool=tool,
            )
            return True
        except audit_ledger.AuditLedgerError as exc:
            log.error("runner proxy approval audit append failed: %s", exc)
            return False

    def _forward(self, method, raw_path, body, **kwargs):
        started = time.monotonic()
        traceparent = self.headers.get("traceparent") if getattr(self, "headers", None) is not None else None
        reason = kwargs.get("reason") or "runner"
        task_id = kwargs.get("task_id") or ""
        with tracing.TRACER.span(
            "artex.tool", kind=tracing.TOOL_SPAN_KIND,
            attributes={"artex.operation": reason, "artex.task_id": task_id or "none"},
            traceparent=traceparent,
        ) as span:
            outcome, status = self._forward_inner(method, raw_path, body, **kwargs)
            span.set_attribute("artex.status", outcome)
            span.set_attribute("artex.http.status_code", status)
            span.set_status(ok=status < 400, message="runner_forward_error" if status >= 400 else "")
        collector = getattr(self.server, "metrics_collector", None)
        if collector is not None and reason != "health":
            try:
                collector.record_worker_exec(outcome, time.monotonic() - started)
            except Exception:
                pass

    def _forward_inner(self, method, raw_path, body, *, task_id="", http_status=200, decision="allow", reason="allowed",
                 action_hash="", approval_id=None):
        outcome = "allow"
        status = 502
        headers = _clean_headers(
            list(self.headers.items()),
            host=f"{self.server.upstream_host}:{self.server.upstream_port}",
            method=method,
            length=len(body) if method in ("POST", "PUT", "PATCH") else None,
        )
        attempts = 3 if method == "POST" and raw_path.split("?", 1)[0].endswith("/exec") else 1
        conn = None
        last_connect_exc = None
        for attempt in range(attempts):
            conn = http.client.HTTPConnection(
                self.server.upstream_host, self.server.upstream_port, timeout=UPSTREAM_TIMEOUT
            )
            try:
                conn.connect()
                break
            except (OSError, http.client.HTTPException) as exc:
                last_connect_exc = exc
                conn.close()
                conn = None
                if attempt + 1 < attempts:
                    time.sleep(0.25 * (attempt + 1))
        try:
            if conn is None:
                raise last_connect_exc or OSError("runner connect failed")
            conn.request(method, raw_path, body=body if body else None, headers=dict(headers))
            response = conn.getresponse()
            raw = response.read(8 * 1024 * 1024)
            status = response.status
            outcome = "allow" if status < 500 else "error"
            if self.server.audit.healthy:
                self._audit_control(
                    task_id=task_id,
                    http_status=status,
                    decision="allow" if status < 500 else "error",
                    reason=reason if status < 500 else "upstream_error",
                    action_hash=action_hash,
                    approval_id=approval_id,
                )
            try:
                self.send_response(status, response.reason)
                for name, value in response.getheaders():
                    lower = name.lower()
                    if lower in HOP_BY_HOP or lower == "content-length":
                        continue
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                self.end_headers()
                if method != "HEAD":
                    self.wfile.write(raw)
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            return outcome, status
        except (OSError, http.client.HTTPException):
            outcome = "error"
            status = 502
            self._audit_control(
                task_id=task_id,
                http_status=502,
                decision="error",
                reason="runner_unavailable",
                action_hash=action_hash,
                approval_id=approval_id,
            )
            self._error(502, "runner unavailable")
            return outcome, status
        finally:
            if conn is not None:
                conn.close()
            self.close_connection = True

    def _handle(self):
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
        if not self._authorized():
            self._error(401, "missing or invalid runner token")
            return
        if method == "GET" and path == "/v1/health":
            self._forward("GET", self.path, b"", task_id="", reason="health")
            return
        match = TASK_PATH_RE.match(path)
        if not match:
            self._error(404, "Not Found")
            return
        task_id = match.group(1)
        action = match.group(2) or ""
        if method == "POST" and action == "/exec":
            self._handle_exec(task_id, path, body)
            return
        if method == "POST" and re.fullmatch(r"/exec/[0-9a-f]{16,64}/cancel", action):
            self._forward(method, self.path, body, task_id=task_id, reason="cancel_exec")
            return
        if method == "POST" and action == "/kill":
            self._forward(method, self.path, body, task_id=task_id, reason="kill")
            return
        if method == "DELETE" and action == "":
            self._forward(method, self.path, body, task_id=task_id, reason="delete")
            return
        self._error(404, "Not Found")

    def _deny_exec(self, task_id, status, reason, *, action_hash="", approval_id=None, extra=None):
        collector = getattr(self.server, "metrics_collector", None)
        if collector is not None:
            try:
                if status == 428 or "approval" in str(reason):
                    outcome = "approval_required"
                elif status == 429 or "budget" in str(reason):
                    outcome = "budget_stop"
                elif status in (400, 403, 423):
                    outcome = "denied"
                else:
                    outcome = "error"
                collector.record_worker_exec(outcome, None)
            except Exception:
                pass
        if self.server.audit.healthy:
            self._audit_control(
                task_id=task_id,
                http_status=status,
                decision="deny",
                reason=reason,
                action_hash=action_hash,
                approval_id=approval_id,
            )
        payload = {"error": reason}
        if extra:
            payload.update(extra)
        self._json(status, payload)

    def _handle_exec(self, task_id, path, body):
        try:
            request = json.loads(body.decode("utf-8")) if body else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._error(400, "invalid JSON body")
            return
        if not isinstance(request, dict):
            self._error(400, "JSON body must be an object")
            return
        argv = request.get("argv")
        if not isinstance(argv, list) or not argv or not all(isinstance(item, str) for item in argv):
            self._error(400, "argv must be a non-empty array of strings")
            return
        if not self.server.audit.healthy:
            self._error(503, "audit ledger unavailable")
            return
        try:
            kill = self.server.approval_store.kill_status(task_id)
        except approval_store.StoreError:
            self._deny_exec(task_id, 503, "store_unavailable")
            return
        if kill.get("killed"):
            reason = "kill_switch_global" if kill.get("scope") == "global" else "kill_switch_task"
            self._deny_exec(
                task_id,
                423,
                reason,
                extra={"kill_scope": kill.get("scope"), "kill_reason": kill.get("reason")},
            )
            return
        if self.server.budget_store is not None:
            try:
                budget_enabled = self.server.budget_store.task_budget_enabled(task_id)
                if not budget_enabled:
                    defaults = default_task_budget_limits()
                    if defaults:
                        _, default_events = self.server.budget_store.set_limits(
                            "task",
                            task_id,
                            defaults,
                            actor="artex-control-runner",
                            reason="default per-task budget reserve=5%",
                        )
                        if not budget_gateway.emit_budget_events(
                            self.server.audit, default_events, actor="artex-control-runner"
                        ):
                            self._deny_exec(task_id, 503, "audit_unavailable")
                            return
                        budget_enabled = True
                if budget_enabled:
                    budget_result, budget_events = self.server.budget_store.check_task(
                        task_id,
                        actor="artex-control-runner",
                        source="runner_proxy",
                        start_clock=True,
                    )
                    if not budget_gateway.emit_budget_events(
                        self.server.audit, budget_events, actor="artex-control-runner"
                    ):
                        self._deny_exec(task_id, 503, "audit_unavailable")
                        return
                    if not budget_result.get("allowed") or budget_result.get("hard_stopped"):
                        kill_runner_tasks(
                            self.server.upstream_host,
                            self.server.upstream_port,
                            self.server.runner_token,
                            task_id=task_id,
                        )
                        self._deny_exec(
                            task_id,
                            429,
                            "budget_exhausted",
                            extra={
                                "reason": budget_result.get("stop_reason") or budget_result.get("reason"),
                                "stop_reason": budget_result.get("stop_reason") or "",
                                "budget": budget_result.get("status") or {},
                            },
                        )
                        return
                    control_state.ensure_task_dir(self.server.egress_root, task_id)
                    control_state.sync_task_state(
                        self.server.egress_root,
                        self.server.approval_store,
                        task_id,
                        budget_store=self.server.budget_store,
                    )
            except budget_store.StoreError:
                self._deny_exec(task_id, 503, "budget_store_unavailable")
                return
        workdir = request.get("workdir") or ""
        if not isinstance(workdir, str):
            workdir = ""
        env = request.get("env") if isinstance(request.get("env"), dict) else {}
        if self.server.approval_contract == "baa-rai" and not task_id.startswith("scn-"):
            # BaaRai workers inherit these image/runtime defaults without sending them in
            # the exec request; provide them to the policy analyzer so read-only shell
            # expansions (e.g. $HOME, $WORDLISTS_DIR) are resolved like in the worker.
            defaults = {"HOME": "/home/exec", "WORDLISTS_DIR": "/app/skills/api-recon/wordlists", "FFUF_WORDLISTS_DIR": "/opt/wordlists", "PLAYWRIGHT_BROWSERS_PATH": "/ms-playwright"}
            raw_defaults = os.environ.get("ARTEX_RUNNER_POLICY_ENV_DEFAULTS", "").strip()
            if raw_defaults:
                try:
                    parsed_defaults = json.loads(raw_defaults)
                    if isinstance(parsed_defaults, dict):
                        defaults.update({str(k): str(v) for k, v in parsed_defaults.items()})
                except (ValueError, TypeError):
                    pass
            defaults.update({str(k): str(v) for k, v in env.items()})
            env = defaults
        scope_domains = request.get("scope_domains") if isinstance(request.get("scope_domains"), list) else []
        scope_cidrs = request.get("scope_cidrs") if isinstance(request.get("scope_cidrs"), list) else []
        deny_rules = request.get("deny_rules") if isinstance(request.get("deny_rules"), list) else []
        try:
            assessment = self.server.policy.evaluate_shell(
                argv,
                workdir=workdir,
                env={str(k): str(v) for k, v in env.items()},
                task_id=task_id,
                scope_domains=scope_domains,
                scope_cidrs=scope_cidrs,
                deny_rules=deny_rules,
            )
        except approval_policy.ApprovalPolicyError as exc:
            self._deny_exec(task_id, 400, f"policy_error:{type(exc).__name__}")
            return
        action_hash = assessment.action_hash
        if assessment.decision == "deny":
            self._deny_exec(
                task_id,
                403,
                assessment.reason,
                action_hash=action_hash,
                extra={
                    "reason": assessment.reason,
                    "rule_id": assessment.rule_id,
                    "risk": assessment.risk,
                    "action_hash": action_hash,
                    "decision": "deny",
                },
            )
            return
        approval_id = None
        if assessment.decision == "ask":
            try:
                pending = self.server.approval_store.create_or_get_request(
                    action_hash=action_hash,
                    task_id=task_id,
                    action_type="shell",
                    action_class=assessment.action_class,
                    risk=assessment.risk,
                    required_approvers=assessment.approvals_required,
                    summary=assessment.summary,
                    target=assessment.target,
                    scope_digest=_scope_digest(scope_domains, scope_cidrs, deny_rules),
                    requested_by=f"task:{task_id}",
                )
                consumed = None
                if pending.get("status") == "approved":
                    consumed = self.server.approval_store.consume_approved(
                        action_hash=action_hash,
                        task_id=task_id,
                        consumer=f"task:{task_id}",
                    )
            except approval_store.ValidationError as exc:
                self._deny_exec(task_id, 400, f"approval_error:{exc}", action_hash=action_hash)
                return
            except approval_store.StoreError:
                self._deny_exec(task_id, 503, "store_unavailable", action_hash=action_hash)
                return
            if consumed is None:
                if not self._audit_approval(
                    approval_id=pending["id"],
                    decision="deny",
                    reason="approval_required",
                    action_hash=action_hash,
                    actor=f"task:{task_id}",
                ):
                    self._deny_exec(task_id, 503, "audit_unavailable", action_hash=action_hash)
                    return
                if self.server.approval_contract == "baa-rai" and not task_id.startswith("scn-"):
                    # BaaRai v0.7.2 treats a non-2xx /exec response as sandbox_unavailable and
                    # pauses/kills the task. Return a normal tool failure with the approval id
                    # so the task stays alive and the agent can continue/ask the operator.
                    if self.server.metrics_collector is not None:
                        try:
                            self.server.metrics_collector.record_worker_exec("approval_required", None)
                        except Exception:
                            pass
                    if self.server.audit.healthy:
                        self._audit_control(
                            task_id=task_id,
                            http_status=200,
                            decision="deny",
                            reason="approval_required_tool_error",
                            action_hash=action_hash,
                            approval_id=pending["id"],
                        )
                    self._json(200, {
                        "exit_code": 126,
                        "stdout": "",
                        "stderr": (
                            f"approval_required: approval {pending['id']} is pending operator decision; "
                            "command was not executed. Do not retry this same command; continue other work or wait for approval."
                        ),
                        "approval_required": True,
                        "reason": "approval_required",
                        "approval_id": pending["id"],
                        "status": "awaiting_approval",
                        "retryable": False,
                        "do_not_retry": True,
                        "action_hash": action_hash,
                        "risk": assessment.risk,
                        "action_class": assessment.action_class,
                        "summary": assessment.summary,
                        "required_approvers": assessment.approvals_required,
                        "approvals_count": pending.get("approvals_count", 0),
                        "expires_at": pending.get("expires_at"),
                    })
                    return
                self._deny_exec(
                    task_id,
                    428,
                    "approval_required",
                    action_hash=action_hash,
                    approval_id=pending["id"],
                    extra={
                        "reason": "approval_required",
                        "approval_id": pending["id"],
                        "status": pending["status"],
                        "action_hash": action_hash,
                        "risk": assessment.risk,
                        "action_class": assessment.action_class,
                        "summary": assessment.summary,
                        "required_approvers": assessment.approvals_required,
                        "approvals_count": pending.get("approvals_count", 0),
                        "expires_at": pending.get("expires_at"),
                    },
                )
                return
            approval_id = consumed["id"]
            if not self._audit_approval(
                approval_id=approval_id,
                decision="allow",
                reason="consumed",
                action_hash=action_hash,
                actor=f"task:{task_id}",
            ):
                self._error(503, "audit ledger unavailable")
                return
            control_state.sync_task_state(self.server.egress_root, self.server.approval_store, task_id)
        self._forward(
            "POST",
            self.path,
            body,
            task_id=task_id,
            reason=assessment.reason,
            action_hash=action_hash,
            approval_id=approval_id,
        )


def create_runner_proxy(*, approval_store, audit, policy=None, budget_store_obj=None, metrics_collector=None):
    upstream = os.environ.get("ARTEX_CONTROL_RUNNER_UPSTREAM", "").strip()
    if not upstream:
        return None
    token = os.environ.get("ARTEX_CONTROL_RUNNER_TOKEN", "").strip()
    if not token:
        raise ValueError("ARTEX_CONTROL_RUNNER_TOKEN is required when runner proxy is enabled")
    host, port = _parse_upstream(upstream)
    listen_host, listen_port = _split_bind(os.environ.get("ARTEX_CONTROL_RUNNER_LISTEN", "0.0.0.0:8790"), 8790)
    egress_root = os.environ.get("ARTEX_CONTROL_EGRESS_AUDIT_DIR", "/app/egress-audit")
    return RunnerProxyServer(
        (listen_host, listen_port),
        upstream_host=host,
        upstream_port=port,
        runner_token=token,
        approval_store=approval_store,
        audit=audit,
        egress_root=egress_root,
        policy=policy,
        budget_store_obj=budget_store_obj,
        metrics_collector=metrics_collector,
    )
