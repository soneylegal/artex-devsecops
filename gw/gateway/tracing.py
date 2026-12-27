import contextlib
import contextvars
import json
import os
import re
import secrets
import urllib.request
from datetime import datetime, timezone

TRACE_HEADER_RE = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
SAFE_ATTRS = frozenset({
    "artex.task_id", "artex.run_id", "artex.scan_id", "artex.operation", "artex.status",
    "artex.model", "artex.http.status_code", "artex.cost_usd", "artex.tokens",
    "artex.finding_id", "artex.retest_of_finding_id", "artex.probes", "artex.duration_ms",
    "gen_ai.request.model", "gen_ai.response.model", "gen_ai.usage.input_tokens",
    "gen_ai.usage.output_tokens", "gen_ai.system", "gen_ai.operation.name",
    "artex.provider", "artex.profile", "artex.classification", "artex.route_reason",
})
SECRET_RE = re.compile(r"(?i)(bearer\s+|authorization\s*[:=]|artx_svc_|ghp_|glpat_|whsec_|sk-[A-Za-z0-9_-]{6,}|password\s*[:=]|secret\s*[:=]|token\s*[:=])")
TOOL_SPAN_KIND = 1
CLIENT_SPAN_KIND = 3
INTERNAL_SPAN_KIND = 1
STATUS_OK = 1
STATUS_ERROR = 2
_CURRENT_CONTEXT = contextvars.ContextVar("artex_trace_context", default=None)


def enabled(env=None):
    env = os.environ if env is None else env
    return str(env.get("ARTEX_OTEL_ENABLED", "0")).strip().lower() in ("1", "true", "yes", "on")


def sanitize_value(value, *, key=""):
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, (int, float)):
        return value
    text = str(value if value is not None else "")
    text = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in text).strip()
    if len(text) > 128 or SECRET_RE.search(text):
        return "redacted"
    if key.endswith("_id") or key in ("artex.operation", "artex.status", "artex.model", "gen_ai.request.model", "gen_ai.response.model"):
        return text if ID_RE.match(text) else "other"
    return text[:128]


def parse_traceparent(value):
    if not isinstance(value, str):
        return None
    match = TRACE_HEADER_RE.match(value.strip())
    if not match:
        return None
    trace_id, parent_id, flags = match.groups()
    if trace_id == "0" * 32 or parent_id == "0" * 16:
        return None
    return trace_id, parent_id, flags


def current_traceparent():
    ctx = _CURRENT_CONTEXT.get()
    if not ctx:
        return None
    return f"00-{ctx['trace_id']}-{ctx['span_id']}-01"


def attributes_to_otlp(attributes):
    result = []
    for key, value in sorted((attributes or {}).items()):
        if key not in SAFE_ATTRS:
            continue
        clean = sanitize_value(value, key=key)
        if isinstance(clean, bool):
            result.append({"key": key, "value": {"boolValue": clean}})
        elif isinstance(clean, int):
            result.append({"key": key, "value": {"intValue": str(clean)}})
        elif isinstance(clean, float):
            result.append({"key": key, "value": {"doubleValue": clean}})
        else:
            result.append({"key": key, "value": {"stringValue": clean}})
    return result


class Span:
    def __init__(self, tracer, name, *, kind=INTERNAL_SPAN_KIND, attributes=None, traceparent=None):
        self.tracer = tracer
        self.name = str(name)[:128]
        self.kind = kind
        self.attributes = {}
        self.status = STATUS_OK
        self.start_time = datetime.now(timezone.utc)
        parsed = parse_traceparent(traceparent)
        if parsed:
            self.trace_id, self.parent_span_id, _ = parsed
        else:
            self.trace_id = secrets.token_hex(16)
            self.parent_span_id = None
        self.span_id = secrets.token_hex(8)
        self._token = None
        for key, value in (attributes or {}).items():
            self.set_attribute(key, value)

    def set_attribute(self, key, value):
        if key in SAFE_ATTRS:
            self.attributes[key] = sanitize_value(value, key=key)
        return self

    def set_status(self, ok=True, message=""):
        self.status = STATUS_OK if ok else STATUS_ERROR
        if not ok and message:
            self.attributes["artex.status"] = sanitize_value(message)
        return self

    def __enter__(self):
        self.start_time = datetime.now(timezone.utc)
        self._token = _CURRENT_CONTEXT.set({"trace_id": self.trace_id, "span_id": self.span_id})
        return self

    def __exit__(self, exc_type, exc, tb):
        end = datetime.now(timezone.utc)
        if exc is not None:
            self.status = STATUS_ERROR
            self.attributes["artex.status"] = "error"
        if self._token is not None:
            _CURRENT_CONTEXT.reset(self._token)
            self._token = None
        self.tracer.export(self, self.start_time, end)
        return False


class Tracer:
    def __init__(self, *, env=None, transport=None, service_name="artex"):
        self.env = dict(os.environ) if env is None else dict(env)
        self.transport = transport
        self.service_name = service_name
        self.exported = []
        self.failed = 0

    def is_enabled(self):
        return enabled(self.env)

    def endpoint(self):
        return (self.env.get("ARTEX_OTEL_ENDPOINT") or "http://otel-collector:4318/v1/traces").strip()

    def timeout(self):
        try:
            return max(0.1, min(float(self.env.get("ARTEX_OTEL_TIMEOUT", "2")), 10.0))
        except ValueError:
            return 2.0

    def start_span(self, name, *, kind=INTERNAL_SPAN_KIND, attributes=None, traceparent=None):
        if traceparent is None:
            traceparent = current_traceparent()
        return Span(self, name, kind=kind, attributes=attributes, traceparent=traceparent)

    def span(self, name, *, kind=INTERNAL_SPAN_KIND, attributes=None, traceparent=None):
        return self.start_span(name, kind=kind, attributes=attributes, traceparent=traceparent)

    def build_payload(self, span, start, end):
        span_doc = {
            "traceId": span.trace_id,
            "spanId": span.span_id,
            "name": span.name,
            "kind": span.kind,
            "startTimeUnixNano": str(int(start.timestamp() * 1_000_000_000)),
            "endTimeUnixNano": str(int(end.timestamp() * 1_000_000_000)),
            "attributes": attributes_to_otlp(span.attributes),
            "status": {"code": span.status},
        }
        if span.parent_span_id:
            span_doc["parentSpanId"] = span.parent_span_id
        return {
            "resourceSpans": [{
                "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": self.service_name}}]},
                "scopeSpans": [{"scope": {"name": "artex.observability", "version": "1"}, "spans": [span_doc]}],
            }]
        }

    def export(self, span, start, end):
        if not self.is_enabled():
            return False
        payload = self.build_payload(span, start, end)
        self.exported.append(payload)
        if len(self.exported) > 200:
            self.exported = self.exported[-200:]
        try:
            if self.transport is not None:
                self.transport(endpoint=self.endpoint(), payload=payload, timeout=self.timeout())
            else:
                data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                request = urllib.request.Request(
                    self.endpoint(), data=data, method="POST",
                    headers={"Content-Type": "application/json", "User-Agent": "ARTEX-otel/1"},
                )
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                with opener.open(request, timeout=self.timeout()) as response:
                    response.read(4096)
            return True
        except Exception:
            self.failed += 1
            return False


TRACER = Tracer()
