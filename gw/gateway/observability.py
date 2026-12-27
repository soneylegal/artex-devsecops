import hmac
import json
import os
import re
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from gateway import budget_policy

DEFAULT_PRICE_INPUT_PER_M = 0.27
DEFAULT_PRICE_OUTPUT_PER_M = 1.10
ALLOWED_LABELS = frozenset({
    "method", "path", "route", "status", "model", "direction", "estimated", "kind", "outcome",
    "status", "decision", "protocol", "reason_class", "project", "source", "alert",
    "provider", "profile", "classification", "category", "reason",
})
VALUE_RE = re.compile(r"^[A-Za-z0-9._:{}/*+\-]{1,64}$")
MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/\-]{0,63}$")
SECRET_VALUE_RE = re.compile(r"(?i)(sk-|bearer|artx_svc_|token|secret|password|authorization|ghp_|glpat_|whsec_)")
HISTOGRAM_BUCKETS = (0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,10.0, 30.0, 60.0)
DEFAULT_ALERT_THRESHOLDS = {
    "error_rate": 0.1,
    "min_requests": 5,
    "max_tokens": 0,
    "worker_stuck_seconds": 300,
    "max_deny_per_minute": 100,
}


def sanitize_label(value, *, max_len=64):
    text = str(value if value is not None else "")
    if not text or len(text) > max_len or not VALUE_RE.match(text) or SECRET_VALUE_RE.search(text):
        return "other"
    return text


def sanitize_model(value):
    text = str(value if value is not None else "").strip()
    if not text or len(text) > 64 or not MODEL_RE.match(text) or SECRET_VALUE_RE.search(text):
        return "other"
    return text


def normalize_gateway_path(path):
    value = str(path or "").split("?", 1)[0]
    if value in ("/v1/chat/completions", "/chat/completions"):
        return "/chat/completions"
    if value in ("/v1/models", "/models") or value.startswith("/v1/models/"):
        return "/models"
    return "/other"


def normalize_control_route(path):
    value = str(path or "").split("?", 1)[0]
    patterns = (
        (r"^/control/scans/[^/]+/report$", "/control/scans/{scan_id}/report"),
        (r"^/control/scans/[^/]+/export$", "/control/scans/{scan_id}/export"),
        (r"^/control/scans/[^/]+$", "/control/scans/{scan_id}"),
        (r"^/control/evidence/findings/[^/]+/(evidence|verify|status)$", r"/control/evidence/findings/{finding_id}/\1"),
        (r"^/control/evidence/findings/[^/]+$", "/control/evidence/findings/{finding_id}"),
        (r"^/control/evidence/baselines/[^/]+$", "/control/evidence/baselines/{baseline_id}"),
        (r"^/control/tokens/[^/]+/(rotate|revoke)$", r"/control/tokens/{token_id}/\1"),
        (r"^/control/users/[^/]+/role$", "/control/users/{username}/role"),
        (r"^/control/approvals/[^/]+/decide$", "/control/approvals/{approval_id}/decide"),
        (r"^/control/approvals/[^/]+$", "/control/approvals/{approval_id}"),
        (r"^/control/notify/channels/[^/]+/(enable|disable)$", r"/control/notify/channels/{channel_id}/\1"),
        (r"^/control/notify/integrations/[^/]+/(enable|disable)$", r"/control/notify/integrations/{integration_id}/\1"),
        (r"^/control/notify/outbox/[^/]+/retry$", "/control/notify/outbox/{outbox_id}/retry"),
        (r"^/control/notify/links/[^/]+/refresh$", "/control/notify/links/{link_id}/refresh"),
        (r"^/control/notify/links/[^/]+$", "/control/notify/links/{link_id}"),
        (r"^/control/audit/query$", "/control/audit/query"),
    )
    for pattern, replacement in patterns:
        if re.match(pattern, value):
            return re.sub(pattern, replacement, value, count=1)
    if value.startswith("/control/"):
        return value[:128]
    if value.startswith("/api/"):
        return "/api/*"
    return "/other"


class MetricsRegistry:
    def __init__(self):
        self._lock = threading.Lock()
        self._meta = {}
        self._counters = {}
        self._gauges = {}
        self._histograms = {}

    def register(self, name, kind, help_text):
        with self._lock:
            if name not in self._meta:
                self._meta[name] = (kind, help_text)
                if kind == "counter":
                    self._counters[name] = {}
                elif kind == "gauge":
                    self._gauges[name] = {}
                elif kind == "histogram":
                    self._histograms[name] = {}

    def _labels_key(self, labels):
        pairs = []
        for key, value in sorted((labels or {}).items()):
            if key not in ALLOWED_LABELS:
                continue
            pairs.append((key, normalize_label_value(key, value)))
        return tuple(pairs)

    def inc(self, name, labels=None, amount=1.0):
        with self._lock:
            if name not in self._counters:
                return
            key = self._labels_key(labels)
            self._counters[name][key] = self._counters[name].get(key, 0.0) + float(amount)

    def set_gauge(self, name, labels=None, value=0.0):
        with self._lock:
            if name not in self._gauges:
                return
            self._gauges[name][self._labels_key(labels)] = float(value)

    def observe(self, name, labels=None, value=0.0):
        with self._lock:
            if name not in self._histograms:
                return
            value = float(value)
            key = self._labels_key(labels)
            item = self._histograms[name].get(key)
            if item is None:
                item = {"buckets": [0 for _ in HISTOGRAM_BUCKETS], "sum": 0.0, "count": 0}
                self._histograms[name][key] = item
            for index, bound in enumerate(HISTOGRAM_BUCKETS):
                if value <= bound:
                    item["buckets"][index] += 1
            item["sum"] += value
            item["count"] += 1

    def reset(self):
        with self._lock:
            for collection in (self._counters, self._gauges, self._histograms):
                for name in collection:
                    collection[name] = {}

    def snapshot(self):
        with self._lock:
            return {
                "counters": {name: dict(values) for name, values in self._counters.items()},
                "gauges": {name: dict(values) for name, values in self._gauges.items()},
                "histograms": {name: {key: dict(value) for key, value in values.items()} for name, values in self._histograms.items()},
            }

    def counter_total(self, name, predicate=None):
        with self._lock:
            total = 0.0
            for key, value in self._counters.get(name, {}).items():
                labels = dict(key)
                if predicate is None or predicate(labels):
                    total += value
            return total

    def render(self):
        lines = []
        with self._lock:
            for name in sorted(self._meta):
                kind, help_text = self._meta[name]
                if kind == "counter":
                    values = self._counters.get(name, {})
                    lines.append(f"# HELP {name} {help_text}")
                    lines.append(f"# TYPE {name} counter")
                    for key, value in sorted(values.items()):
                        lines.append(f"{name}{_format_labels(key)} {_format_number(value)}")
                elif kind == "gauge":
                    values = self._gauges.get(name, {})
                    lines.append(f"# HELP {name} {help_text}")
                    lines.append(f"# TYPE {name} gauge")
                    for key, value in sorted(values.items()):
                        lines.append(f"{name}{_format_labels(key)} {_format_number(value)}")
                elif kind == "histogram":
                    values = self._histograms.get(name, {})
                    lines.append(f"# HELP {name} {help_text}")
                    lines.append(f"# TYPE {name} histogram")
                    for key, item in sorted(values.items()):
                        base_labels = list(key)
                        for bound, count in zip(HISTOGRAM_BUCKETS, item["buckets"]):
                            lines.append(f"{name}_bucket{_format_labels(tuple(base_labels) + (('le', _format_number(bound)),))} {int(count)}")
                        lines.append(f"{name}_bucket{_format_labels(tuple(base_labels) + (('le', '+Inf'),))} {int(item['count'])}")
                        lines.append(f"{name}_sum{_format_labels(key)} {_format_number(item['sum'])}")
                        lines.append(f"{name}_count{_format_labels(key)} {int(item['count'])}")
        return "\n".join(lines) + ("\n" if lines else "")


def normalize_label_value(key, value):
    if key == "model":
        return sanitize_model(value)
    if key in ("status", "method"):
        return sanitize_label(str(value).upper() if key == "method" else str(value), max_len=32)
    if key == "estimated":
        return "true" if str(value).lower() in ("1", "true", "yes") else "false"
    if key == "category":
        text = str(value or "")
        return text if text in ("secrets", "email", "cpf", "phone", "credit_card") else "other"
    if key in ("path", "route"):
        return sanitize_label(value, max_len=128)
    return sanitize_label(value)


def _format_number(value):
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if value.is_integer():
            return str(int(value))
        return f"{value:.6f}".rstrip("0").rstrip(".")
    return str(value)


def _format_labels(labels):
    if not labels:
        return ""
    parts = []
    for key, value in labels:
        escaped = str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')
        parts.append(f'{key}="{escaped}"')
    return "{" + ",".join(parts) + "}"


GATEWAY_METRICS = MetricsRegistry()
GATEWAY_METRICS.register("artex_gateway_requests_total", "counter", "Gateway LLM requests by method/path/status/model")
GATEWAY_METRICS.register("artex_gateway_request_duration_seconds", "histogram", "Gateway LLM request latency in seconds")
GATEWAY_METRICS.register("artex_gateway_tokens_total", "counter", "Gateway LLM tokens by direction and model")
GATEWAY_METRICS.register("artex_gateway_cost_usd_total", "counter", "Estimated gateway LLM cost in USD")
GATEWAY_METRICS.register("artex_gateway_errors_total", "counter", "Gateway LLM errors by sanitized kind")
GATEWAY_METRICS.register("artex_gateway_requests_in_flight", "gauge", "Gateway LLM requests currently in flight")
GATEWAY_METRICS.register("artex_gateway_metrics_scrapes_total", "counter", "Gateway metrics endpoint scrapes")
GATEWAY_METRICS.register("artex_gateway_route_decisions_total", "counter", "Gateway routing decisions by decision/provider/classification/project")
GATEWAY_METRICS.register("artex_gateway_redactions_total", "counter", "Gateway redaction actions by category")
GATEWAY_METRICS.register("artex_gateway_failover_total", "counter", "Gateway provider failover attempts by provider/reason")
GATEWAY_METRICS.register("artex_gateway_budget_denied_total", "counter", "Gateway budget denials by reason")
GATEWAY_METRICS.register("artex_gateway_provider_health", "gauge", "Gateway provider health by provider/profile")
GATEWAY_METRICS.register("artex_gateway_governance_tokens_total", "counter", "Gateway governed tokens by direction/project/model/provider")
GATEWAY_METRICS.register("artex_gateway_governance_cost_usd_total", "counter", "Gateway governed estimated cost in USD by project/model/provider")
GATEWAY_METRICS.register("artex_gateway_usage_sync_failures_total", "counter", "Gateway control usage sync failures by kind")


def gateway_prices(env=None):
    env = os.environ if env is None else env
    try:
        pin = float(env.get("ARTEX_GATEWAY_PRICE_INPUT_PER_M", env.get("ARTEX_BUDGET_PRICE_INPUT_PER_M", DEFAULT_PRICE_INPUT_PER_M)))
    except (TypeError, ValueError):
        pin = DEFAULT_PRICE_INPUT_PER_M
    try:
        pout = float(env.get("ARTEX_GATEWAY_PRICE_OUTPUT_PER_M", env.get("ARTEX_BUDGET_PRICE_OUTPUT_PER_M", DEFAULT_PRICE_OUTPUT_PER_M)))
    except (TypeError, ValueError):
        pout = DEFAULT_PRICE_OUTPUT_PER_M
    return max(pin, 0.0), max(pout, 0.0)


def gateway_cost_micros(input_tokens, output_tokens, env=None):
    pin, pout = gateway_prices(env)
    return budget_policy.estimate_cost_micros(input_tokens, output_tokens, pin, pout)


def record_gateway_error(kind, registry=None):
    (registry or GATEWAY_METRICS).inc("artex_gateway_errors_total", {"kind": sanitize_label(kind or "unknown")})


def record_gateway_request(*, method, path, status, model="", duration_seconds=0.0, usage=None, error_kind="", client_disconnected=False, registry=None, cost_micros=None):
    registry = registry or GATEWAY_METRICS
    method_label = sanitize_label(str(method or "OTHER").upper(), max_len=16)
    if method_label not in ("GET", "POST", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS"):
        method_label = "OTHER"
    path_label = normalize_gateway_path(path)
    model_label = sanitize_model(model or "other")
    status_value = int(status) if isinstance(status, int) and 100 <= status <= 599 else 0
    status_label = str(status_value) if status_value else "other"
    labels = {"method": method_label, "path": path_label, "status": status_label, "model": model_label}
    registry.inc("artex_gateway_requests_total", labels)
    registry.observe("artex_gateway_request_duration_seconds", {"method": method_label, "path": path_label}, max(float(duration_seconds), 0.0))
    if error_kind:
        registry.inc("artex_gateway_errors_total", {"kind": sanitize_label(error_kind)})
    if status_value >= 500:
        registry.inc("artex_gateway_errors_total", {"kind": "http_5xx"})
    elif status_value >= 400:
        registry.inc("artex_gateway_errors_total", {"kind": "http_4xx"})
    if client_disconnected:
        registry.inc("artex_gateway_errors_total", {"kind": "client_disconnect"})
    usage = usage if isinstance(usage, dict) else {}
    input_tokens = max(int(usage.get("prompt_tokens") or 0), 0)
    output_tokens = max(int(usage.get("completion_tokens") or 0), 0)
    if input_tokens:
        registry.inc("artex_gateway_tokens_total", {"direction": "input", "model": model_label}, input_tokens)
    if output_tokens:
        registry.inc("artex_gateway_tokens_total", {"direction": "output", "model": model_label}, output_tokens)
    if input_tokens or output_tokens:
        if cost_micros is None:
            cost_micros = gateway_cost_micros(input_tokens, output_tokens)
        cost_usd = max(float(cost_micros), 0.0) / 1_000_000.0
        registry.inc("artex_gateway_cost_usd_total", {"model": model_label, "estimated": "true"}, cost_usd)


def record_gateway_governance(*, decision, reason="", provider="", profile="", classification="", project="", model="", usage=None, cost_micros=None, redaction_report=None, status=0, registry=None):
    registry = registry or GATEWAY_METRICS
    project_label = sanitize_label(project or "none")
    provider_label = sanitize_label(provider or "other")
    profile_label = sanitize_label(profile or "other")
    classification_label = sanitize_label(classification or "other")
    model_label = sanitize_model(model or "other")
    decision_label = sanitize_label(decision or "other")
    registry.inc("artex_gateway_route_decisions_total", {
        "decision": decision_label,
        "provider": provider_label,
        "classification": classification_label,
        "project": project_label,
    })
    report = redaction_report if isinstance(redaction_report, dict) else {}
    for category, count in sorted((report.get("categories") or {}).items()):
        if isinstance(count, int) and count > 0:
            category_label = category if category in ("secrets", "email", "cpf", "phone", "credit_card") else "other"
            registry.inc("artex_gateway_redactions_total", {"category": category_label}, count)
    usage = usage if isinstance(usage, dict) else {}
    input_tokens = max(int(usage.get("prompt_tokens") or 0), 0)
    output_tokens = max(int(usage.get("completion_tokens") or 0), 0)
    labels = {"project": project_label, "model": model_label, "provider": provider_label}
    if input_tokens:
        registry.inc("artex_gateway_governance_tokens_total", dict(labels, direction="input"), input_tokens)
    if output_tokens:
        registry.inc("artex_gateway_governance_tokens_total", dict(labels, direction="output"), output_tokens)
    if cost_micros is not None and (input_tokens or output_tokens):
        registry.inc("artex_gateway_governance_cost_usd_total", labels, max(float(cost_micros), 0.0) / 1_000_000.0)


def record_gateway_failover(provider, reason="upstream_error", registry=None):
    (registry or GATEWAY_METRICS).inc("artex_gateway_failover_total", {
        "provider": sanitize_label(provider or "other"),
        "reason": sanitize_label(reason or "upstream_error"),
    })


def record_gateway_budget_denied(reason="budget_exhausted", registry=None):
    (registry or GATEWAY_METRICS).inc("artex_gateway_budget_denied_total", {"kind": sanitize_label(reason or "budget_exhausted")})


def record_gateway_usage_sync_failure(kind="control", registry=None):
    (registry or GATEWAY_METRICS).inc("artex_gateway_usage_sync_failures_total", {"kind": sanitize_label(kind or "control")})


def set_gateway_provider_health(provider, profile, healthy, registry=None):
    (registry or GATEWAY_METRICS).set_gauge("artex_gateway_provider_health", {
        "provider": sanitize_label(provider or "other"),
        "profile": sanitize_label(profile or "other"),
    }, 1 if healthy else 0)


def metrics_allowed(remote_host, headers, env=None, token_env="ARTEX_GATEWAY_METRICS_TOKEN"):
    env = os.environ if env is None else env
    token = (env.get(token_env) or "").strip()
    if token:
        auth = headers.get("Authorization") or ""
        provided = auth[len("Bearer "):].strip() if auth.startswith("Bearer ") else (headers.get("X-Metrics-Token") or "").strip()
        return bool(provided) and hmac.compare_digest(provided, token)
    try:
        host = str(remote_host or "").strip()
        if host == "localhost":
            return True
        import ipaddress
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or ip.is_private
    except ValueError:
        return False


def reason_class(reason, decision="deny"):
    text = str(reason or "").strip().lower()
    if decision == "allow":
        return "allowed_target" if text in ("target", "allowlist", "lab") else "allowed_other"
    if "budget" in text:
        return "budget_stop"
    if "kill" in text:
        return "kill_switch"
    if "proxy_auth" in text or "auth_failed" in text or "unauthorized" in text:
        return "auth_error"
    if any(word in text for word in ("control_state_invalid", "control_state_unavailable", "control_state_unreadable", "state_invalid", "unavailable")):
        return "config_error"
    if "hard_deny" in text or "metadata" in text or "private" in text:
        return "hard_deny"
    if "approval" in text:
        return "approval"
    if "deny" in text or "scope" in text or "allowed" in text or "rule" in text:
        return "policy_deny"
    return "other"


def protocol_class(value):
    text = str(value or "").lower()
    if text in ("http", "https", "https-connect", "socks5"):
        return text
    return "other"


class ObservabilityCollector:
    def __init__(self, *, egress_root=None, env=None, now_fn=None, usage_ledger=None):
        self.env = dict(os.environ) if env is None else dict(env)
        self.egress_root = Path(egress_root or self.env.get("ARTEX_CONTROL_EGRESS_AUDIT_DIR", "/app/egress-audit"))
        self.now_fn = now_fn or (lambda: datetime.now(timezone.utc))
        self.usage_ledger = usage_ledger
        self.metrics = MetricsRegistry()
        self._register_metrics()
        self._egress_counts = {}
        self._egress_cache = {}
        self._last_alerts = {"active": [], "alerts": {}}
        self._last_snapshot = {}
        try:
            self.error_rate = float(self.env.get("ARTEX_ALERT_ERROR_RATE", str(DEFAULT_ALERT_THRESHOLDS["error_rate"])))
        except ValueError:
            self.error_rate = DEFAULT_ALERT_THRESHOLDS["error_rate"]
        try:
            self.min_requests = int(self.env.get("ARTEX_ALERT_MIN_REQUESTS", str(DEFAULT_ALERT_THRESHOLDS["min_requests"])))
        except ValueError:
            self.min_requests = DEFAULT_ALERT_THRESHOLDS["min_requests"]
        try:
            self.worker_stuck_seconds = int(self.env.get("ARTEX_ALERT_WORKER_STUCK_SECONDS", str(DEFAULT_ALERT_THRESHOLDS["worker_stuck_seconds"])))
        except ValueError:
            self.worker_stuck_seconds = DEFAULT_ALERT_THRESHOLDS["worker_stuck_seconds"]
        try:
            self.max_deny_per_minute = int(self.env.get("ARTEX_ALERT_DENY_PER_MINUTE", str(DEFAULT_ALERT_THRESHOLDS["max_deny_per_minute"])))
        except ValueError:
            self.max_deny_per_minute = DEFAULT_ALERT_THRESHOLDS["max_deny_per_minute"]

    def _register_metrics(self):
        m = self.metrics
        for name, kind, help_text in (
            ("artex_control_requests_total", "counter", "Control-plane requests by method/template/status"),
            ("artex_control_request_duration_seconds", "histogram", "Control-plane request latency in seconds"),
            ("artex_scans_by_status", "gauge", "Scans by current status"),
            ("artex_scans_in_progress", "gauge", "Scans currently running"),
            ("artex_scans_stuck", "gauge", "Scans running longer than the stuck threshold"),
            ("artex_scan_duration_seconds", "histogram", "Scan duration in seconds by outcome"),
            ("artex_scan_events_total", "counter", "Scan lifecycle events by event/status"),
            ("artex_worker_exec_total", "counter", "Worker executions by outcome"),
            ("artex_worker_exec_duration_seconds", "histogram", "Worker execution duration in seconds by outcome"),
            ("artex_notification_outbox", "gauge", "Notification outbox events by status"),
            ("artex_notification_outbox_pending", "gauge", "Notification outbox pending events"),
            ("artex_budget_hard_stopped", "gauge", "Budget subjects currently hard stopped"),
            ("artex_budget_alerts", "gauge", "Budget alert records"),
            ("artex_egress_decisions_total", "counter", "Egress decisions by decision/protocol/reason class"),
            ("artex_usage_tokens", "gauge", "Usage ledger tokens by project/model/source/direction"),
            ("artex_usage_cost_usd", "gauge", "Usage ledger estimated cost in USD by project/model/source"),
            ("artex_usage_ledger_rows", "gauge", "Usage ledger rows by source"),
            ("artex_alerts_active", "gauge", "Active observability alerts"),
            ("artex_metrics_scrapes_total", "counter", "Metrics endpoint scrapes"),
        ):
            m.register(name, kind, help_text)

    def record_control_request(self, method, path, status, duration_seconds):
        route = normalize_control_route(path)
        method_label = sanitize_label(str(method or "OTHER").upper(), max_len=16)
        if method_label not in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
            method_label = "OTHER"
        status_value = int(status) if isinstance(status, int) and 100 <= status <= 599 else 0
        labels = {"method": method_label, "route": route, "status": str(status_value) if status_value else "other"}
        self.metrics.inc("artex_control_requests_total", labels)
        self.metrics.observe("artex_control_request_duration_seconds", {"method": method_label, "route": route}, max(float(duration_seconds), 0.0))

    def record_scan_started(self, status="running"):
        self.metrics.inc("artex_scan_events_total", {"event": "started", "status": sanitize_label(status)})

    def record_scan_finished(self, outcome, duration_seconds=None):
        outcome_label = sanitize_label(outcome or "unknown")
        self.metrics.inc("artex_scan_events_total", {"event": "finished", "status": outcome_label})
        if duration_seconds is not None:
            self.metrics.observe("artex_scan_duration_seconds", {"outcome": outcome_label}, max(float(duration_seconds), 0.0))

    def record_worker_exec(self, outcome, duration_seconds=None):
        outcome_label = sanitize_label(outcome or "unknown")
        self.metrics.inc("artex_worker_exec_total", {"outcome": outcome_label})
        if duration_seconds is not None:
            self.metrics.observe("artex_worker_exec_duration_seconds", {"outcome": outcome_label}, max(float(duration_seconds), 0.0))

    def _connect(self):
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError:
            return None
        try:
            return psycopg.connect(
                host=self.env.get("ARTEX_PG_HOST", "postgres"), port=int(self.env.get("ARTEX_PG_PORT", "5432")),
                user=self.env.get("ARTEX_PG_USER", "artex"), password=self.env.get("ARTEX_PG_PASSWORD", ""),
                dbname=self.env.get("ARTEX_PG_DBNAME", "artex"), sslmode=self.env.get("ARTEX_PG_SSLMODE", "disable"),
                connect_timeout=5, row_factory=dict_row,
            )
        except Exception:
            return None

    def _refresh_db(self):
        conn = self._connect()
        if conn is None:
            return
        now = self.now_fn()
        try:
            with conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT to_regclass('control.scans') AS t")
                    if (cur.fetchone() or {}).get("t"):
                        cur.execute("SELECT status, count(*) AS n FROM control.scans GROUP BY status")
                        seen = set()
                        for row in cur.fetchall():
                            status = sanitize_label(row["status"] or "unknown", max_len=32)
                            seen.add(status)
                            self.metrics.set_gauge("artex_scans_by_status", {"status": status}, int(row["n"]))
                        for status in ("running", "completed", "failed", "awaiting_approval", "policy_error"):
                            if status not in seen:
                                self.metrics.set_gauge("artex_scans_by_status", {"status": status}, 0)
                        cur.execute(
                            "SELECT count(*) AS n FROM control.scans WHERE status='running' AND started_at IS NOT NULL AND started_at < %s - (%s * interval '1 second')",
                            (now, self.worker_stuck_seconds),
                        )
                        stuck = int((cur.fetchone() or {}).get("n") or 0)
                        cur.execute("SELECT count(*) AS n FROM control.scans WHERE status='running'")
                        running = int((cur.fetchone() or {}).get("n") or 0)
                        self.metrics.set_gauge("artex_scans_in_progress", None, running)
                        self.metrics.set_gauge("artex_scans_stuck", None, stuck)
                    cur.execute("SELECT to_regclass('control.notification_outbox') AS t")
                    if (cur.fetchone() or {}).get("t"):
                        cur.execute("SELECT status, count(*) AS n FROM control.notification_outbox GROUP BY status")
                        seen = set()
                        pending = 0
                        for row in cur.fetchall():
                            status = sanitize_label(row["status"] or "unknown")
                            seen.add(status)
                            count = int(row["n"])
                            self.metrics.set_gauge("artex_notification_outbox", {"status": status}, count)
                            if status == "pending":
                                pending = count
                        for status in ("pending", "delivered", "dead_letter"):
                            if status not in seen:
                                self.metrics.set_gauge("artex_notification_outbox", {"status": status}, 0)
                        self.metrics.set_gauge("artex_notification_outbox_pending", None, pending)
                    cur.execute("SELECT to_regclass('control.budget_states') AS t")
                    if (cur.fetchone() or {}).get("t"):
                        cur.execute("SELECT count(*) AS n FROM control.budget_states WHERE hard_stopped=TRUE")
                        self.metrics.set_gauge("artex_budget_hard_stopped", None, int((cur.fetchone() or {}).get("n") or 0))
                    cur.execute("SELECT to_regclass('control.budget_alerts') AS t")
                    if (cur.fetchone() or {}).get("t"):
                        cur.execute("SELECT count(*) AS n FROM control.budget_alerts")
                        self.metrics.set_gauge("artex_budget_alerts", None, int((cur.fetchone() or {}).get("n") or 0))
                    cur.execute("SELECT to_regclass('control.usage_ledger') AS t")
                    if (cur.fetchone() or {}).get("t"):
                        cur.execute("SELECT source, count(*) AS n FROM control.usage_ledger GROUP BY source")
                        seen = set()
                        for row in cur.fetchall():
                            source = sanitize_label(row["source"] or "unknown")
                            seen.add(source)
                            self.metrics.set_gauge("artex_usage_ledger_rows", {"source": source}, int(row["n"]))
                        for source in ("llm", "scan", "gateway"):
                            if source not in seen:
                                self.metrics.set_gauge("artex_usage_ledger_rows", {"source": source}, 0)
                        cur.execute(
                            """SELECT COALESCE(project,'') AS project, COALESCE(model,'') AS model, source,
                                      COALESCE(SUM(input_tokens),0) AS input_tokens, COALESCE(SUM(output_tokens),0) AS output_tokens,
                                      COALESCE(SUM(cost_micros),0) AS cost_micros
                               FROM control.usage_ledger GROUP BY project, model, source"""
                        )
                        for row in cur.fetchall():
                            labels = {
                                "project": sanitize_label(row["project"] or "none"),
                                "model": sanitize_model(row["model"] or "other"),
                                "source": sanitize_label(row["source"] or "unknown"),
                            }
                            self.metrics.set_gauge("artex_usage_tokens", dict(labels, direction="input"), int(row["input_tokens"] or 0))
                            self.metrics.set_gauge("artex_usage_tokens", dict(labels, direction="output"), int(row["output_tokens"] or 0))
                            self.metrics.set_gauge("artex_usage_cost_usd", labels, round(int(row["cost_micros"] or 0) / 1_000_000.0, 6))
        except Exception:
            return
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def _refresh_egress(self):
        if not self.egress_root.is_dir():
            return
        files = list(self.egress_root.glob("*/egress.jsonl"))
        if len(files) > 2000:
            files = files[:2000]
        for path in files:
            try:
                stat = path.stat()
            except OSError:
                continue
            signature = (getattr(stat, "st_size", 0), getattr(stat, "st_mtime_ns", 0))
            cached = self._egress_cache.get(str(path))
            if cached and cached.get("signature") == signature:
                continue
            counts = {}
            try:
                with path.open("r", encoding="utf-8", errors="replace") as handle:
                    for line in handle:
                        if not line.strip():
                            continue
                        try:
                            event = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        if not isinstance(event, dict) or event.get("event_type") != "egress_decision":
                            continue
                        decision = sanitize_label(event.get("decision") or "deny", max_len=16)
                        if decision not in ("allow", "deny", "error"):
                            decision = "other"
                        protocol = protocol_class(event.get("protocol"))
                        rc = reason_class(event.get("reason"), decision)
                        key = (decision, protocol, rc)
                        counts[key] = counts.get(key, 0) + 1
            except OSError:
                continue
            previous = cached.get("counts", {}) if cached else {}
            for key, value in counts.items():
                delta = value - previous.get(key, 0)
                if delta > 0:
                    labels = {"decision": key[0], "protocol": key[1], "reason_class": key[2]}
                    self.metrics.inc("artex_egress_decisions_total", labels, delta)
                    self._egress_counts[key] = self._egress_counts.get(key, 0) + delta
            self._egress_cache[str(path)] = {"signature": signature, "counts": counts}

    def _sync_usage(self):
        if self.usage_ledger is None:
            return
        try:
            self.usage_ledger.sync_llm_usage()
        except Exception:
            return

    def _request_totals(self):
        snap = self.metrics.snapshot()
        total = 0
        errors_5xx = 0
        for key, value in snap["counters"].get("artex_control_requests_total", {}).items():
            labels = dict(key)
            total += value
            try:
                if int(labels.get("status", "0")) >= 500:
                    errors_5xx += value
            except ValueError:
                pass
        return int(total), int(errors_5xx)

    def _snapshot(self):
        requests, errors_5xx = self._request_totals()
        snap = self.metrics.snapshot()["gauges"]
        def gauge(name):
            values = snap.get(name, {})
            return sum(values.values()) if values else 0.0
        hard_stopped = int(gauge("artex_budget_hard_stopped"))
        budget_alerts = int(gauge("artex_budget_alerts"))
        stuck = int(gauge("artex_scans_stuck"))
        reason_counts = {}
        for (decision, protocol, rc), count in self._egress_counts.items():
            if decision in ("deny", "error"):
                reason_counts[rc] = reason_counts.get(rc, 0) + count
        denies = sum(reason_counts.values())
        return {
            "requests_total": requests,
            "errors_5xx": errors_5xx,
            "hard_stopped_tasks": hard_stopped,
            "budget_alerts": budget_alerts,
            "scans_running_stuck": stuck,
            "egress_denies_total": denies,
            "egress_reason_classes": reason_counts,
            "unexpected_deny_reasons": sum(reason_counts.get(name, 0) for name in ("auth_error", "config_error")),
        }

    def _alert_thresholds(self):
        return {
            "error_rate": self.error_rate,
            "min_requests": self.min_requests,
            "worker_stuck_seconds": self.worker_stuck_seconds,
            "max_deny_per_minute": self.max_deny_per_minute,
        }

    def refresh(self, *, sync_usage=True):
        if sync_usage:
            self._sync_usage()
        self._refresh_db()
        self._refresh_egress()
        snapshot = self._snapshot()
        alert_result = evaluate_alerts(snapshot, self._alert_thresholds())
        self._last_snapshot = snapshot
        self._last_alerts = alert_result
        for alert in ("budget_hard_stop", "error_rate", "worker_stuck", "unexpected_deny"):
            active = bool((alert_result.get("alerts") or {}).get(alert, {}).get("active"))
            self.metrics.set_gauge("artex_alerts_active", {"alert": alert}, 1 if active else 0)
        self.metrics.inc("artex_metrics_scrapes_total", None, 1)
        return {
            "metrics": self.metrics.render(),
            "snapshot": snapshot,
            "alerts": alert_result,
        }

    def alerts(self, *, refresh=True):
        if refresh:
            self.refresh()
        return {"evaluated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"), **self._last_alerts, "snapshot": self._last_snapshot}


def evaluate_alerts(snapshot, thresholds=None):
    thresholds = dict(DEFAULT_ALERT_THRESHOLDS if thresholds is None else thresholds)
    snapshot = snapshot if isinstance(snapshot, dict) else {}
    alerts = {}
    hard_stopped = int(snapshot.get("hard_stopped_tasks") or 0)
    budget_alerts = int(snapshot.get("budget_alerts") or 0)
    alerts["budget_hard_stop"] = {
        "active": hard_stopped > 0 or budget_alerts > 0,
        "value": hard_stopped + budget_alerts,
        "threshold": 0,
        "reason": "budget hard stop or alert present" if hard_stopped > 0 or budget_alerts > 0 else "ok",
    }
    requests = int(snapshot.get("requests_total") or 0)
    errors = int(snapshot.get("errors_5xx") or 0)
    min_requests = int(thresholds.get("min_requests", DEFAULT_ALERT_THRESHOLDS["min_requests"]))
    error_rate = (errors / requests) if requests >= min_requests and requests > 0 else 0.0
    max_rate = float(thresholds.get("error_rate", DEFAULT_ALERT_THRESHOLDS["error_rate"]))
    alerts["error_rate"] = {
        "active": requests >= min_requests and error_rate > max_rate,
        "value": round(error_rate, 6),
        "threshold": max_rate,
        "samples": requests,
        "reason": "error rate above threshold" if requests >= min_requests and error_rate > max_rate else "ok",
    }
    stuck = int(snapshot.get("scans_running_stuck") or 0)
    alerts["worker_stuck"] = {
        "active": stuck > 0,
        "value": stuck,
        "threshold": 0,
        "reason": "running scans exceed stuck threshold" if stuck > 0 else "ok",
    }
    reason_counts = snapshot.get("egress_reason_classes") if isinstance(snapshot.get("egress_reason_classes"), dict) else {}
    unexpected = int(snapshot.get("unexpected_deny_reasons") or 0)
    denies = int(snapshot.get("egress_denies_total") or 0)
    max_deny = int(thresholds.get("max_deny_per_minute", DEFAULT_ALERT_THRESHOLDS["max_deny_per_minute"]))
    unexpected_active = unexpected > 0 or denies > max_deny
    alerts["unexpected_deny"] = {
        "active": unexpected_active,
        "value": denies,
        "unexpected_reasons": {key: int(value) for key, value in reason_counts.items() if key in ("auth_error", "config_error")},
        "threshold": max_deny,
        "reason": "unexpected or excessive egress denials" if unexpected_active else "ok",
    }
    active = sorted(name for name, item in alerts.items() if item["active"])
    return {"active": active, "alerts": alerts, "count": len(active)}
