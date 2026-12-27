import base64
import hashlib
import html
import ipaddress
import json
import os
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path

import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from gateway import control_state, evidence_bundle, finding_lifecycle, risk_taxonomy, scope_policy, source_context

REPORT_SCHEMA = "artex.scan-report/v1"
SCAN_ID_RE = re.compile(r"^scn-[0-9a-f]{16}$")
IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$")
CORRELATION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:=-]{0,127}$")
PROJECT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
MODES = ("quick", "deep", "root", "discover")
FAIL_ON = ("none", "info", "low", "medium", "high", "critical")
SEVERITY_SCORE = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
DISCOVERY_DEFAULT_MAX_PAGES = 25
DISCOVERY_DEFAULT_MAX_DEPTH = 2
DISCOVERY_MAX_PAGES_LIMIT = 100
DISCOVERY_MAX_DEPTH_LIMIT = 5
DISCOVERY_MAX_CANDIDATES = 500
DISCOVERY_MAX_FORMS = 200
DISCOVERY_SEEDS = ["/", "/robots.txt", "/sitemap.xml"]
MODE_PROBES = {
    "quick": ["/api/health"],
    "deep": ["/api/health", "/claims", "/admin"],
    "root": ["/"],
    "discover": list(DISCOVERY_SEEDS),
}
PROBE_TIMEOUT_SECONDS = 10
MAX_PROBE_BYTES = 262144
RUNNER_PROXY_TIMEOUT = int(os.environ.get("ARTEX_CONTROL_SCAN_TIMEOUT", "180"))
SCHEMA_STATEMENTS = (
    "CREATE SCHEMA IF NOT EXISTS control",
    """CREATE TABLE IF NOT EXISTS control.scans (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL UNIQUE,
    idempotency_key TEXT NOT NULL UNIQUE,
    request_hash TEXT NOT NULL,
    correlation_id TEXT NOT NULL,
    project TEXT,
    target_url TEXT NOT NULL,
    target_host TEXT NOT NULL,
    target_port INTEGER NOT NULL,
    mode TEXT NOT NULL,
    fail_on TEXT NOT NULL,
    policy_digest TEXT NOT NULL,
    policy_sha256 TEXT NOT NULL,
    scope_digest TEXT NOT NULL,
    status TEXT NOT NULL,
    exit_code INTEGER NOT NULL DEFAULT 1,
    retest_of_finding_id BIGINT,
    probes JSONB NOT NULL DEFAULT '[]'::jsonb,
    summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    error TEXT NOT NULL DEFAULT '',
    requested_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ
)""",
    "CREATE INDEX IF NOT EXISTS control_scans_created ON control.scans (created_at DESC, id DESC)",
)


class ScanError(Exception):
    pass


class ScanPolicyError(ScanError):
    pass


class ScanNotFound(ScanError):
    pass


class ScanOperationalError(ScanError):
    pass


class IdempotencyConflict(ScanError):
    pass


class ScanStoreError(ScanError):
    pass


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _iso(value):
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    return value


def canonical_json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def load_trusted_keys(env=None):
    env = os.environ if env is None else env
    raw = (env.get("ARTEX_CONTROL_POLICY_TRUSTED_KEYS") or "").strip()
    if not raw:
        path = (env.get("ARTEX_CONTROL_POLICY_TRUSTED_KEYS_FILE") or "").strip()
        if path:
            try:
                raw = Path(path).read_text(encoding="utf-8")
            except OSError as exc:
                raise ScanOperationalError("policy trusted keys file unavailable") from exc
    if not raw:
        default_keys_file = Path("/app/control/trusted_keys.json")
        if default_keys_file.is_file():
            try:
                raw = default_keys_file.read_text(encoding="utf-8")
            except OSError as exc:
                raise ScanOperationalError("policy trusted keys file unavailable") from exc
    if not raw:
        return {}, {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ScanOperationalError("policy trusted keys are not valid JSON") from exc
    if isinstance(parsed, dict) and isinstance(parsed.get("keys"), dict):
        parsed = parsed["keys"]
    if not isinstance(parsed, dict) or not parsed:
        raise ScanOperationalError("policy trusted keys must be a non-empty mapping")
    objects = {}
    encoded = {}
    for key_id, value in parsed.items():
        if not isinstance(key_id, str) or not key_id or not isinstance(value, str):
            raise ScanOperationalError("policy trusted key entries must map key ids to base64 strings")
        try:
            raw_key = base64.b64decode(value, validate=True)
        except Exception as exc:
            raise ScanOperationalError("policy trusted key is not valid base64") from exc
        if len(raw_key) != 32:
            raise ScanOperationalError("policy trusted key must decode to 32 bytes")
        try:
            objects[key_id] = Ed25519PublicKey.from_public_bytes(raw_key)
        except Exception as exc:
            raise ScanOperationalError("policy trusted key is not a valid Ed25519 public key") from exc
        encoded[key_id] = base64.b64encode(raw_key).decode("ascii")
    return objects, encoded


def parse_policy_input(value):
    if isinstance(value, dict):
        doc = value
    elif isinstance(value, str):
        try:
            doc = yaml.safe_load(value)
        except yaml.YAMLError as exc:
            raise ScanPolicyError("invalid_policy_yaml") from exc
    else:
        raise ScanPolicyError("policy must be an object or YAML string")
    if not isinstance(doc, dict):
        raise ScanPolicyError("policy must be a mapping")
    return doc


def verify_scan_policy(value, trusted_key_objects, *, now=None):
    if not trusted_key_objects:
        raise ScanOperationalError("trusted policy keys are not configured")
    doc = parse_policy_input(value)
    try:
        body = scope_policy.verify_policy(
            doc,
            trusted_keys=trusted_key_objects,
            require_signature=True,
            check_time=True,
            schema_check=True,
            now=now,
        )
    except scope_policy.ScopePolicyError as exc:
        raise ScanPolicyError("policy_validation_failed") from exc
    approval = doc.get("approval")
    if not isinstance(approval, dict):
        raise ScanPolicyError("policy_approval_missing")
    scope_digest = scope_policy.policy_digest(body)
    if approval.get("digest") != scope_digest:
        raise ScanPolicyError("policy_digest_mismatch")
    policy_yaml = yaml.safe_dump(doc, sort_keys=False, allow_unicode=True)
    policy_sha256 = "sha256:" + sha256_hex(policy_yaml.encode("utf-8"))
    return {
        "document": doc,
        "body": body,
        "policy_yaml": policy_yaml,
        "policy_sha256": policy_sha256,
        "scope_digest": scope_digest,
        "policy_digest": scope_digest,
    }


def parse_target_url(value):
    if not isinstance(value, str) or not value or len(value) > 2048:
        raise ScanPolicyError("invalid_target")
    if any(ord(ch) < 33 or ord(ch) == 127 for ch in value) or "\\" in value:
        raise ScanPolicyError("invalid_target")
    try:
        parsed = urllib.parse.urlsplit(value)
    except ValueError as exc:
        raise ScanPolicyError("invalid_target") from exc
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ScanPolicyError("target_scheme_not_allowed")
    if parsed.username or parsed.password:
        raise ScanPolicyError("target_credentials_not_allowed")
    if parsed.query or parsed.fragment or parsed.path not in ("", "/"):
        raise ScanPolicyError("target_must_be_origin")
    host = parsed.hostname
    if not host:
        raise ScanPolicyError("invalid_target_host")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise ScanPolicyError("invalid_target_port") from exc
    if port < 1 or port > 65535:
        raise ScanPolicyError("invalid_target_port")
    host_lower = host.lower().rstrip(".")
    if not host_lower or len(host_lower) > 255:
        raise ScanPolicyError("invalid_target_host")
    is_ip = False
    try:
        ip = ipaddress.ip_address(host_lower)
        host_lower = str(ip)
        is_ip = True
    except ValueError:
        if any(ch in host_lower for ch in " /@[]"):
            raise ScanPolicyError("invalid_target_host")
    host_fmt = f"[{host_lower}]" if ":" in host_lower else host_lower
    default_port = 443 if scheme == "https" else 80
    netloc = host_fmt if port == default_port else f"{host_fmt}:{port}"
    return {
        "scheme": scheme,
        "host": host_lower,
        "port": port,
        "is_ip": is_ip,
        "origin": f"{scheme}://{netloc}",
    }


def normalize_diff_files(value):
    if value is None:
        return None
    try:
        return source_context.normalize_changed_files(value)
    except source_context.SourceContextError as exc:
        raise ScanPolicyError(str(exc)) from exc


def mapped_paths_from_diff(diff_files):
    return source_context.mapped_paths_from_diff(diff_files)


def normalize_discover_options(payload, mode):
    raw = payload.get("discover") if isinstance(payload, dict) else None
    if raw is not None and mode != "discover":
        raise ScanPolicyError("discover_options_require_discover_mode")
    if mode != "discover":
        return None
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ScanPolicyError("invalid_discover_options")
    if set(raw) - {"max_pages", "max_depth"}:
        raise ScanPolicyError("invalid_discover_options")
    max_pages = raw.get("max_pages", DISCOVERY_DEFAULT_MAX_PAGES)
    max_depth = raw.get("max_depth", DISCOVERY_DEFAULT_MAX_DEPTH)
    if isinstance(max_pages, bool) or not isinstance(max_pages, int) or not (1 <= max_pages <= DISCOVERY_MAX_PAGES_LIMIT):
        raise ScanPolicyError("invalid_discover_max_pages")
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or not (0 <= max_depth <= DISCOVERY_MAX_DEPTH_LIMIT):
        raise ScanPolicyError("invalid_discover_max_depth")
    return {"max_pages": max_pages, "max_depth": max_depth}


class _DiscoveryHTMLParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.forms = []

    def handle_starttag(self, tag, attrs):
        values = {str(name).lower(): (value if value is not None else "") for name, value in attrs}
        if tag in ("a", "area"):
            href = values.get("href", "").strip()
            if href and len(self.links) < DISCOVERY_MAX_CANDIDATES * 2:
                self.links.append(href[:2048])
        elif tag == "form" and len(self.forms) < DISCOVERY_MAX_FORMS:
            self.forms.append({
                "action": values.get("action", "").strip()[:2048],
                "method": (values.get("method") or "GET").strip().upper()[:16],
            })


def _discovered_candidate_path(target, current_path, value):
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw or raw.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
        return None
    current_url = target["origin"] + (current_path or "/")
    try:
        parsed = urllib.parse.urlsplit(urllib.parse.urljoin(current_url, raw))
        target_scheme = urllib.parse.urlsplit(target["origin"]).scheme
        host = (parsed.hostname or "").lower()
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        return None
    if parsed.scheme != target_scheme or host != target["host"].lower() or port != target["port"]:
        return None
    path = parsed.path or "/"
    try:
        path = scope_policy.normalize_request_path(path)
    except scope_policy.ScopePolicyError:
        return None
    if not path.startswith("/"):
        return None
    return path


def extract_discovery_candidates(target, current_path, result):
    out = {"links": [], "forms": [], "robots_disallowed": []}
    if result.get("outcome") != "ok":
        return out
    headers = result.get("headers") if isinstance(result.get("headers"), dict) else {}
    location = headers.get("location")
    if location:
        path = _discovered_candidate_path(target, current_path, location)
        if path:
            out["links"].append(path)
    body = result.get("body") or ""
    status = result.get("http_status")
    if current_path == "/robots.txt" and status == 200:
        for line in body.splitlines()[:500]:
            text = line.strip()
            lower = text.lower()
            if lower.startswith("disallow:"):
                value = text.split(":", 1)[1].strip()
                if value.startswith("/"):
                    out["robots_disallowed"].append(value[:512])
            elif lower.startswith("sitemap:"):
                value = text.split(":", 1)[1].strip()
                path = _discovered_candidate_path(target, current_path, value)
                if path:
                    out["links"].append(path)
    if current_path == "/sitemap.xml" and status == 200:
        for loc in re.findall(r"<loc[^>]*>\s*(.*?)\s*</loc>", body[:262144], flags=re.I | re.S)[:DISCOVERY_MAX_CANDIDATES]:
            path = _discovered_candidate_path(target, current_path, html.unescape(loc))
            if path:
                out["links"].append(path)
    content_type = str(headers.get("content-type") or "").lower()
    if "html" in content_type or body.lstrip().lower().startswith("<!doctype html") or "<html" in body[:1000].lower():
        parser = _DiscoveryHTMLParser()
        try:
            parser.feed(body[:262144])
        except Exception:
            return out
        for href in parser.links:
            path = _discovered_candidate_path(target, current_path, href)
            if path:
                out["links"].append(path)
        for form in parser.forms:
            action = form.get("action") or current_path
            path = _discovered_candidate_path(target, current_path, action) if action else scope_policy.normalize_request_path(current_path)
            if path:
                out["forms"].append({
                    "path": path,
                    "method": form.get("method") or "GET",
                    "source_path": current_path,
                })
    return out


def build_probe_plan(policy_body, target, mode, diff_files=None, source_ctx=None):
    if mode not in MODES:
        raise ScanPolicyError("unsupported_mode")
    if diff_files is not None:
        diff_files = normalize_diff_files(diff_files)
    if source_ctx is None and diff_files is not None:
        try:
            source_ctx = source_context.build_source_context(diff_files=diff_files)
        except source_context.SourceContextError as exc:
            raise ScanPolicyError(str(exc)) from exc
    diff_mode = bool(source_ctx and source_ctx.get("diff_provided"))
    context_routes = []
    if source_ctx:
        for route in source_ctx.get("prioritized_routes") or []:
            if not isinstance(route, dict):
                continue
            try:
                path = source_context.normalize_route_path(route.get("path"))
            except source_context.SourceContextError:
                continue
            method = str(route.get("method") or "GET").upper()
            if method not in source_context.HTTP_METHODS:
                continue
            context_routes.append({
                "path": path,
                "method": method,
                "parameters": route.get("parameters") if isinstance(route.get("parameters"), list) else [],
            })
    candidates = []
    seen = set()
    for route in context_routes:
        key = (route["path"], route["method"])
        if key not in seen:
            seen.add(key)
            candidates.append(route)
    for path in MODE_PROBES[mode]:
        key = (path, "GET")
        if key not in seen:
            seen.add(key)
            candidates.append({"path": path, "method": "GET"})
    changed_keys = {(route["path"], route["method"]) for route in context_routes}
    resolved = [target["host"]] if target["is_ip"] else None
    policy_allowed = []
    policy_allowed_any = False
    skipped = []
    for candidate in candidates:
        path = candidate["path"]
        method = candidate["method"]
        if method not in ("GET", "HEAD"):
            skipped.append({"path": path, "method": method, "reason": "method_not_supported", "outcome": "skipped_by_policy"})
            continue
        if source_context.is_dynamic_route(path):
            skipped.append({"path": path, "method": method, "reason": "dynamic_path", "outcome": "skipped_by_policy"})
            continue
        decision = scope_policy.evaluate_policy(
            policy_body,
            host=target["host"],
            port=target["port"],
            path=path,
            method=method,
            resolved_ips=resolved,
        )
        if not decision.allowed:
            skipped.append({"path": path, "method": method, "reason": decision.reason, "outcome": "skipped_by_policy"})
            continue
        policy_allowed_any = True
        if diff_mode and (path, method) not in changed_keys:
            skipped.append({"path": path, "method": method, "reason": "not_in_diff_scope", "outcome": "skipped_by_diff"})
            continue
        item = {
            "path": path,
            "method": method,
            "url": target["origin"] + path,
            "rule": decision.reason,
        }
        if candidate.get("parameters"):
            item["parameters"] = candidate["parameters"]
        policy_allowed.append(item)
    if not policy_allowed_any:
        raise ScanPolicyError("target_out_of_scope")
    skipped.sort(key=lambda item: (item["path"], item["method"]))
    return policy_allowed, skipped


def probe_argv(url, method="GET"):
    verb = (method or "GET").upper()
    mode = "-I" if verb == "HEAD" else "-i"
    return ["/bin/bash", "-lc", f"curl -sS --max-time {PROBE_TIMEOUT_SECONDS} --max-filesize {MAX_PROBE_BYTES} {mode} {url}"]


def build_recipe_probe_plan(policy_body, target, recipe):
    try:
        recipe_doc = finding_lifecycle.validate_recipe(recipe)
    except finding_lifecycle.LifecycleError as exc:
        raise ScanPolicyError("retest_recipe_unavailable") from exc
    if recipe_doc["method"] not in ("GET", "HEAD"):
        raise ScanPolicyError("retest_recipe_method_unsupported")
    if target["origin"] != recipe_doc["target_origin"]:
        raise ScanPolicyError("retest_target_mismatch")
    decision = scope_policy.evaluate_policy(
        policy_body,
        host=target["host"],
        port=target["port"],
        path=recipe_doc["endpoint"],
        method=recipe_doc["method"],
        resolved_ips=[target["host"]] if target["is_ip"] else None,
    )
    if not decision.allowed:
        raise ScanPolicyError("target_out_of_scope")
    return [{
        "path": recipe_doc["endpoint"],
        "method": recipe_doc["method"],
        "url": target["origin"] + recipe_doc["endpoint"],
        "rule": decision.reason,
        "recipe": recipe_doc,
    }], []


def parse_http_probe(stdout):
    if not isinstance(stdout, str):
        raise ValueError("probe output must be text")
    text = stdout.replace("\r\n", "\n")
    lines = text.split("\n")
    status = None
    header_end = None
    status_re = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})\b")
    for index, line in enumerate(lines):
        match = status_re.match(line)
        if match:
            status = int(match.group(1))
            continue
        if status is not None and line.strip() == "":
            header_end = index
            break
    if status is None or header_end is None:
        raise ValueError("probe output has no valid HTTP response")
    headers = {}
    for line in lines[1:header_end]:
        if ":" in line:
            name, value = line.split(":", 1)
            key = name.strip().lower()
            val = value.strip()
            if key and key not in headers:
                headers[key] = val[:512]
    body = "\n".join(lines[header_end + 1:])
    if len(body.encode("utf-8", "replace")) > MAX_PROBE_BYTES:
        body = body.encode("utf-8", "replace")[:MAX_PROBE_BYTES].decode("utf-8", "replace")
    response_crlf = f"HTTP/1.1 {status}\n" + "\n".join(
        f"{k.title()}: {v}" for k, v in headers.items()
    ) + "\n\n" + body
    return {"http_status": status, "headers": headers, "body": body, "raw": response_crlf}


def detect_findings(probes, results):
    findings = []
    by_path = {}
    for result in results:
        key = (result.get("path"), result.get("method", "GET"))
        by_path[key] = result
    health = by_path.get(("/api/health", "GET"))
    if health and health.get("http_status") == 200:
        parsed_body = health.get("parsed")
        service_value = None
        if isinstance(parsed_body, dict):
            value = parsed_body.get("service")
            if isinstance(value, str) and value:
                service_value = value[:200]
        if service_value:
            findings.append({
                "check": "health_disclosure",
                "rule_id": "artex/health-disclosure",
                "title": "Unauthenticated health endpoint discloses service information",
                "severity": "low",
                "description": "Unauthenticated GET /api/health returned HTTP 200 with service metadata.",
                "path": "/api/health",
                "method": "GET",
                "parameter": "service",
                "asset": "health-endpoint",
                "expected_http_status": 200,
                "quote": f"service={service_value}",
            })
    admin = by_path.get(("/admin", "GET"))
    if admin and admin.get("http_status") == 200 and "Broker administration" in (admin.get("body") or ""):
        findings.append({
            "check": "admin_exposure",
            "title": "Administrative console accessible without authentication",
            "severity": "critical",
            "description": "Unauthenticated GET /admin returned the broker administration console.",
            "path": "/admin",
            "method": "GET",
            "quote": "Broker administration",
        })
    return findings


def normalize_fail_on(value):
    if value is None or value == "":
        return "low"
    if not isinstance(value, str) or value not in FAIL_ON:
        raise ScanPolicyError("invalid_fail_on")
    return value


def gate_failed(findings, fail_on):
    threshold = SEVERITY_SCORE.get(fail_on)
    if threshold is None:
        return False
    for finding in findings or []:
        status = finding.get("effective_status") or finding.get("status")
        if status == "fixed":
            continue
        risk = finding.get("risk_acceptance") if isinstance(finding.get("risk_acceptance"), dict) else {}
        if status == "risk_accepted" and risk.get("active", True):
            continue
        severity = finding.get("severity")
        if SEVERITY_SCORE.get(severity, 0) >= threshold:
            return True
    return False


def compute_exit_code(status, findings, fail_on):
    if status == "completed":
        return 3 if gate_failed(findings, fail_on) else 0
    if status == "awaiting_approval":
        return 5
    if status == "policy_error":
        return 4
    return 1


def _severity_counts(findings):
    counts = {key: 0 for key in SEVERITY_SCORE}
    for finding in findings or []:
        severity = finding.get("severity")
        if severity in counts:
            counts[severity] += 1
    return counts


def render_markdown(report):
    def clean(value, limit=300):
        return str(value if value is not None else "").replace("|", "\\|").replace("\n", " ")[:limit]

    lines = [
        f"# ARTEX scan report — {clean(report.get('scan_id'))}",
        "",
        f"- **Status:** {clean(report.get('status'))}",
        f"- **Mode:** {clean(report.get('mode'))}",
        f"- **Target:** {clean(report.get('target_url'))}",
        f"- **Policy digest:** {clean(report.get('policy_digest'))}",
        f"- **Scope digest:** {clean(report.get('scope_digest'))}",
        f"- **Created:** {clean(report.get('created_at'))}",
        f"- **Fail on:** {clean(report.get('fail_on'))}",
        f"- **Diff scope:** {'enabled' if (report.get('diff_scope') or {}).get('enabled') else 'disabled'} "
        f"(files={(report.get('diff_scope') or {}).get('changed_files_count', 0)}, "
        f"paths={', '.join((report.get('diff_scope') or {}).get('mapped_paths') or []) or 'none'})",
        "",
    ]
    source_ctx = report.get("source_context") if isinstance(report.get("source_context"), dict) else {}
    if source_ctx.get("enabled"):
        coverage = source_ctx.get("coverage") or {}
        lines.append(f"- **Source context:** enabled (changed_files={source_ctx.get('changed_files_count', 0)}, "
                     f"routes={coverage.get('justified_routes', 0)}, probed={coverage.get('probed', 0)}, "
                     f"coverage={coverage.get('coverage_ratio', 0)})")
    lines.extend(["", "## Summary", ""])
    summary = report.get("summary") or {}
    lines.append(f"- Findings: {summary.get('findings_count', 0)}")
    lines.append(f"- Gate failed: {'yes' if summary.get('gate_failed') else 'no'}")
    if source_ctx.get("enabled"):
        coverage = source_ctx.get("coverage") or {}
        lines.extend(["", "## Source context", "", f"- **Coverage:** {coverage.get('probed', 0)}/{coverage.get('changed_endpoints', 0)} endpoints alterados (ratio={coverage.get('coverage_ratio', 0)}; skipped_by_policy={coverage.get('skipped_by_policy', 0)}; skipped_by_diff={coverage.get('skipped_by_diff', 0)}; unsupported_methods={coverage.get('unsupported_methods', 0)})"])
        lines.append(f"- **OpenAPI:** {source_ctx.get('openapi', {}).get('source_type', 'none')} {source_ctx.get('openapi', {}).get('version', '')} matched={source_ctx.get('openapi', {}).get('matched_count', 0)}")
        lines.append(f"- **SBOM:** components={source_ctx.get('sbom', {}).get('component_count', 0)} prioritized={len(source_ctx.get('sbom', {}).get('prioritized_components') or [])}")
        lines.extend(["", "| Method | Path | Files | Contracts | Parameters |", "|---|---|---|---|---|"])
        for item in (source_ctx.get("scope_justification") or [])[:100]:
            files = ", ".join(item.get("files") or []) or "-"
            contracts = ", ".join(item.get("contracts") or []) or "-"
            params = ", ".join(str(param.get("name")) for param in (item.get("parameters") or []) if isinstance(param, dict)) or "-"
            lines.append(f"| {clean(item.get('method'))} | {clean(item.get('path'))} | {clean(files)} | {clean(contracts)} | {clean(params)} |")
        if not source_ctx.get("scope_justification"):
            lines.append("| - | - | - | - | - |")
        lines.append("")
        lines.append(f"- **LLM context:** {source_ctx.get('llm_context_chars', 0)} chars (minimal metadata; source_code_included=false, raw_diff_included=false)")
    discovery = report.get("discovery") if isinstance(report.get("discovery"), dict) else {}
    if discovery.get("enabled"):
        lines.extend([
            "", "## Discovery", "",
            f"- **Limits:** max_pages={discovery.get('max_pages', 0)}, max_depth={discovery.get('max_depth', 0)}, truncated={'yes' if discovery.get('truncated') else 'no'}",
            f"- **Probed paths:** {len(discovery.get('probed_paths') or [])}",
            f"- **Discovered paths:** {', '.join(clean(path) for path in (discovery.get('discovered_paths') or [])[:100]) or 'none'}",
            f"- **Forms observed (not submitted):** {len(discovery.get('forms') or [])}",
            f"- **Robots disallowed (not probed):** {', '.join(clean(path) for path in (discovery.get('robots_disallowed') or [])[:50]) or 'none'}",
        ])
    lines.extend(["", "## Probes", "", "| Method | Path | HTTP | Outcome |", "|---|---|---|---|"])
    for probe in report.get("probes") or []:
        lines.append(
            f"| {clean(probe.get('method'))} | {clean(probe.get('path'))} | {clean(probe.get('http_status', '-'))} | {clean(probe.get('outcome'))} |"
        )
    if not report.get("probes"):
        lines.append("| - | - | - | - |")
    lines.extend(["", "## Findings", "", "| ID | Severity | Verification | Title | Fingerprint |", "|---|---|---|---|---|"])
    for finding in report.get("findings") or []:
        lines.append(
            f"| {clean(finding.get('id'))} | {clean(finding.get('severity'))} | {clean(finding.get('verification_status'))} | "
            f"{clean(finding.get('title'))} | {clean(finding.get('fingerprint'))} |"
        )
    if not report.get("findings"):
        lines.append("| - | - | - | - | - |")
    taxonomy = report.get("risk_taxonomy") if isinstance(report.get("risk_taxonomy"), dict) else risk_taxonomy.report_metadata()
    lines.extend(["", "## Risk taxonomy & remediation", "", f"- **Disclaimer:** {clean(taxonomy.get('disclaimer'))}"])
    versions = taxonomy.get("framework_versions") or {}
    lines.append(f"- **Framework versions:** ASVS {clean(versions.get('asvs'))}; WSTG {clean(versions.get('wstg'))}; CWE {clean(versions.get('cwe'))}; CVSS {clean(versions.get('cvss'))}; EPSS/KEV opcionais (data/fonte obrigatórias)")
    lines.append(f"- **Limitations:** {'; '.join(clean(item) for item in (taxonomy.get('limitations') or [])[:4])}")
    lines.extend(["", "| ID | Status | Verification | Proof | Remediation/retest | ASVS | WSTG | CWE | CVSS 4.0 | EPSS/KEV |", "|---|---|---|---|---|---|---|---|---|---|"])
    for finding in report.get("findings") or []:
        mapping = finding.get("risk_mapping") if isinstance(finding.get("risk_mapping"), dict) else {}
        asvs = ",".join((mapping.get("asvs") or {}).get("ids") or []) or "-"
        wstg = ",".join((mapping.get("wstg") or {}).get("ids") or []) or "-"
        cwe = ",".join((mapping.get("cwe") or {}).get("ids") or []) or "-"
        cvss = (mapping.get("cvss") or {}).get("vector") or "-"
        epss = mapping.get("epss") if isinstance(mapping.get("epss"), dict) else None
        kev = mapping.get("kev") if isinstance(mapping.get("kev"), dict) else None
        extra = []
        if epss:
            extra.append(f"EPSS={epss.get('score')}")
        if kev:
            extra.append(f"KEV={str(bool(kev.get('listed'))).lower()}")
        remediation = finding.get("remediation") if isinstance(finding.get("remediation"), dict) else {}
        proof = finding.get("proof_strength") if isinstance(finding.get("proof_strength"), dict) else {}
        lines.append(
            f"| {clean(finding.get('id'))} | {clean(finding.get('status'))} | {clean(finding.get('verification_status'))} | "
            f"{clean(proof.get('level'))} | {clean(remediation.get('guidance'))} (outcome={clean(remediation.get('retest_outcome') or 'none')}) | "
            f"{clean(asvs, 200)} | {clean(wstg, 200)} | {clean(cwe, 200)} | {clean(cvss, 200)} | {clean(','.join(extra) or '-', 200)} |"
        )
    if not report.get("findings"):
        lines.append("| - | - | - | - | - | - | - | - | - | - |")
    links = report.get("links") or {}
    lines.extend(["", "## Links", ""])
    for name, value in sorted(links.items()):
        lines.append(f"- {clean(name)}: `{clean(value)}`")
    lines.append("")
    return "\n".join(lines)


class ScanStore:
    def __init__(self, env=None):
        env = os.environ if env is None else env
        self.host = env.get("ARTEX_PG_HOST", "postgres")
        self.port = int(env.get("ARTEX_PG_PORT", "5432"))
        self.user = env.get("ARTEX_PG_USER", "artex")
        self.password = env.get("ARTEX_PG_PASSWORD", "")
        self.dbname = env.get("ARTEX_PG_DBNAME", "artex")
        self.sslmode = env.get("ARTEX_PG_SSLMODE", "disable")

    def _connect(self):
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as exc:
            raise ScanStoreError("psycopg dependency is not installed") from exc
        try:
            return psycopg.connect(
                host=self.host,
                port=self.port,
                user=self.user,
                password=self.password,
                dbname=self.dbname,
                sslmode=self.sslmode,
                connect_timeout=5,
                row_factory=dict_row,
            )
        except Exception as exc:
            raise ScanStoreError(f"database unavailable: {type(exc).__name__}") from exc

    def initialize(self, *, retries=30, delay=1.0):
        last_error = None
        for _ in range(retries):
            try:
                with self._connect() as conn:
                    with conn.cursor() as cur:
                        for statement in SCHEMA_STATEMENTS:
                            cur.execute(statement)
                    conn.commit()
                return
            except Exception as exc:
                last_error = exc
                time.sleep(delay)
        raise ScanStoreError(f"scan store initialization failed: {type(last_error).__name__}") from last_error

    def _public(self, row):
        if not row:
            return None
        result = dict(row)
        for key in ("created_at", "started_at", "finished_at"):
            if result.get(key) is not None:
                result[key] = _iso(result[key])
        result["probes"] = result.get("probes") or []
        result["summary"] = result.get("summary") or {}
        return result

    def get_by_idempotency(self, key):
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM control.scans WHERE idempotency_key=%s", (key,))
                row = cur.fetchone()
        return self._public(row)

    def get(self, scan_id):
        if not isinstance(scan_id, str) or not SCAN_ID_RE.match(scan_id):
            raise ScanNotFound("scan not found")
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM control.scans WHERE id=%s", (scan_id,))
                row = cur.fetchone()
        if not row:
            raise ScanNotFound("scan not found")
        return self._public(row)

    def create_or_replay(self, record):
        try:
            with self._connect() as conn:
                try:
                    with conn.cursor() as cur:
                        cur.execute(
                            """INSERT INTO control.scans
                               (id, task_id, idempotency_key, request_hash, correlation_id, project,
                                target_url, target_host, target_port, mode, fail_on, policy_digest, policy_sha256,
                                scope_digest, status, exit_code, retest_of_finding_id, probes, summary, error,
                                requested_by, started_at)
                               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s::jsonb,%s,%s,%s)
                               RETURNING *""",
                            (
                                record["id"], record["id"], record["idempotency_key"], record["request_hash"],
                                record["correlation_id"], record.get("project"), record["target_url"],
                                record["target_host"], record["target_port"], record["mode"], record["fail_on"],
                                record["policy_digest"], record["policy_sha256"], record["scope_digest"],
                                record["status"], record["exit_code"], record.get("retest_of_finding_id"),
                                json.dumps(record.get("probes") or []), json.dumps(record.get("summary") or {}),
                                record.get("error") or "", record["requested_by"], record.get("started_at") or utc_now(),
                            ),
                        )
                        row = cur.fetchone()
                    conn.commit()
                except Exception as exc:
                    conn.rollback()
                    if exc.__class__.__name__ in ("UniqueViolation", "UniqueViolationError") or "duplicate key" in str(exc):
                        with conn.cursor() as cur:
                            cur.execute("SELECT * FROM control.scans WHERE idempotency_key=%s", (record["idempotency_key"],))
                            existing = cur.fetchone()
                        if existing:
                            if existing["request_hash"] != record["request_hash"]:
                                raise IdempotencyConflict("idempotency key reused with different request") from exc
                            return self._public(existing), True
                    raise
        except IdempotencyConflict:
            raise
        except ScanStoreError:
            raise
        except Exception as exc:
            raise ScanStoreError(f"could not create scan: {type(exc).__name__}") from exc
        return self._public(row), False

    def update(self, scan_id, **fields):
        allowed = {
            "status", "exit_code", "probes", "summary", "error", "finished_at",
        }
        sets = []
        params = []
        for key, value in fields.items():
            if key not in allowed:
                continue
            if key in ("probes", "summary"):
                sets.append(f"{key}=%s::jsonb")
                params.append(json.dumps(value or [] if key == "probes" else value or {}))
            else:
                sets.append(f"{key}=%s")
                params.append(value)
        if not sets:
            return self.get(scan_id)
        params.append(scan_id)
        try:
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(f"UPDATE control.scans SET {', '.join(sets)} WHERE id=%s RETURNING *", params)
                    row = cur.fetchone()
                conn.commit()
        except Exception as exc:
            raise ScanStoreError(f"could not update scan: {type(exc).__name__}") from exc
        if not row:
            raise ScanNotFound("scan not found")
        return self._public(row)


class ScanService:
    def __init__(
        self,
        *,
        store,
        evidence_store,
        budget_store=None,
        approval_store=None,
        egress_root=None,
        runner_proxy_url=None,
        runner_token=None,
        trusted_keys_env=None,
        now_fn=None,
        notifier=None,
        metrics=None,
    ):
        self.store = store
        self.evidence_store = evidence_store
        self.budget_store = budget_store
        self.approval_store = approval_store
        self.egress_root = Path(egress_root or os.environ.get("ARTEX_CONTROL_EGRESS_AUDIT_DIR", "/app/egress-audit"))
        self.runner_proxy_url = (runner_proxy_url or os.environ.get("ARTEX_CONTROL_SCAN_RUNNER_PROXY_URL", "http://127.0.0.1:8790")).rstrip("/")
        self.runner_token = runner_token if runner_token is not None else os.environ.get("ARTEX_CONTROL_RUNNER_TOKEN", "")
        self.trusted_keys_env = dict(os.environ) if trusted_keys_env is None else dict(trusted_keys_env)
        self.now_fn = now_fn or (lambda: datetime.now(timezone.utc))
        self.notifier = notifier
        self.metrics = metrics

    def _notify_safe(self, event_type, finding, **kwargs):
        if self.notifier is None:
            return None
        method = getattr(self.notifier, "emit_event_safe", None)
        if method is None:
            method = getattr(self.notifier, "emit_event", None)
        if method is None:
            return None
        try:
            return method(event_type, finding, **kwargs)
        except Exception:
            return None

    def _trusted_keys(self):
        return load_trusted_keys(self.trusted_keys_env)

    def _runner_request(self, method, path, body=None, timeout=None):
        if not self.runner_token:
            raise ScanOperationalError("runner_proxy_not_configured")
        url = self.runner_proxy_url + path
        data = json.dumps(body, separators=(",", ":")).encode("utf-8") if body is not None else None
        headers = {"Authorization": f"Bearer {self.runner_token}"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=timeout or RUNNER_PROXY_TIMEOUT) as response:
                raw = response.read()
                try:
                    parsed = json.loads(raw.decode("utf-8")) if raw else {}
                except (UnicodeDecodeError, json.JSONDecodeError):
                    parsed = {}
                return response.status, parsed
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                parsed = json.loads(raw.decode("utf-8")) if raw else {}
            except (UnicodeDecodeError, json.JSONDecodeError):
                parsed = {}
            return exc.code, parsed
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            raise ScanOperationalError("runner_proxy_unavailable") from exc

    def _install_policy(self, task_id, policy_yaml, encoded_keys):
        if not control_state.ensure_task_dir(self.egress_root, task_id):
            raise ScanOperationalError("egress_audit_dir_unavailable")
        task_dir = self.egress_root / task_id
        try:
            os.chmod(task_dir, 0o777)
            policy_path = task_dir / "policy.yaml"
            policy_path.write_text(policy_yaml, encoding="utf-8")
            os.chmod(policy_path, 0o644)
            keys_path = task_dir / "trusted_keys.json"
            keys_path.write_text(json.dumps({"keys": encoded_keys}, sort_keys=True) + "\n", encoding="utf-8")
            os.chmod(keys_path, 0o644)
        except OSError as exc:
            raise ScanOperationalError("policy_install_failed") from exc

    def _set_policy_budget(self, task_id, policy_body, actor):
        if self.budget_store is None:
            return
        budgets = ((policy_body.get("spec") or {}).get("limits") or {}).get("budgets") or {}
        limits = {}
        if budgets.get("tokens"):
            limits["tokens"] = budgets["tokens"]
        if budgets.get("turns"):
            limits["turns"] = budgets["turns"]
        if budgets.get("costUsd") is not None:
            limits["cost_usd"] = budgets["costUsd"]
        if budgets.get("wallClockSeconds"):
            limits["wall_clock_seconds"] = budgets["wallClockSeconds"]
        if not limits:
            return
        try:
            self.budget_store.set_limits("task", task_id, limits, actor=actor, reason="ci scan policy budget")
        except Exception as exc:
            raise ScanOperationalError("budget_configuration_failed") from exc

    def _run_probe(self, task_id, probe, target):
        body = {
            "argv": probe_argv(probe["url"], probe.get("method", "GET")),
            "timeout_ms": (PROBE_TIMEOUT_SECONDS + 5) * 1000,
            "scope_domains": [] if target["is_ip"] else [target["host"]],
            "scope_cidrs": [f"{target['host']}/32"] if target["is_ip"] else [],
            "deny_rules": [],
        }
        status, parsed = self._runner_request("POST", f"/v1/tasks/{task_id}/exec", body, timeout=PROBE_TIMEOUT_SECONDS + 30)
        if status == 200:
            if not isinstance(parsed, dict):
                return {"outcome": "error", "error": "runner_invalid_response"}, None
            exit_code = parsed.get("exit_code")
            if exit_code != 0:
                return {"outcome": "error", "error": "probe_transport_error", "exit_code": exit_code}, None
            try:
                response = parse_http_probe(parsed.get("stdout", ""))
            except ValueError:
                return {"outcome": "error", "error": "probe_invalid_http_response"}, None
            return {"outcome": "ok", **response}, None
        if status == 428:
            approval_id = parsed.get("approval_id") or (parsed.get("extra") or {}).get("approval_id") if isinstance(parsed, dict) else None
            return {"outcome": "awaiting_approval", "approval_id": approval_id}, ("awaiting_approval", approval_id)
        if status in (400, 403, 423, 429):
            reason = ""
            if isinstance(parsed, dict):
                reason = str(parsed.get("reason") or parsed.get("error") or f"runner_policy_http_{status}")[:160]
            return {"outcome": "policy_blocked", "reason": reason, "runner_status": status}, ("policy_error", reason)
        if status >= 500 or status in (401, 404):
            return {"outcome": "error", "error": f"runner_proxy_http_{status}"}, ("failed", f"runner_proxy_http_{status}")
        return {"outcome": "error", "error": f"runner_proxy_unexpected_{status}"}, ("failed", f"runner_proxy_unexpected_{status}")

    def create_scan(self, payload, *, principal, idempotency_key, correlation_id=None):
        if not isinstance(idempotency_key, str) or not IDEMPOTENCY_RE.match(idempotency_key.strip()):
            raise ScanPolicyError("invalid_idempotency_key")
        idempotency_key = idempotency_key.strip()
        correlation = correlation_id or f"corr-{secrets.token_hex(8)}"
        if not isinstance(correlation, str) or not CORRELATION_RE.match(correlation):
            raise ScanPolicyError("invalid_correlation_id")
        if not isinstance(payload, dict):
            raise ScanPolicyError("invalid_request_body")
        mode = payload.get("mode", "quick")
        if mode not in MODES:
            raise ScanPolicyError("unsupported_mode")
        discover_options = normalize_discover_options(payload, mode)
        fail_on = normalize_fail_on(payload.get("fail_on"))
        retest_of = payload.get("retest_of_finding_id")
        if retest_of is not None:
            if isinstance(retest_of, bool) or not isinstance(retest_of, int) or retest_of <= 0:
                raise ScanPolicyError("invalid_retest_of_finding_id")
            if mode == "discover":
                raise ScanPolicyError("discover_not_supported_for_retest")
        project = payload.get("project")
        if project is not None:
            if not isinstance(project, str) or not PROJECT_RE.match(project):
                raise ScanPolicyError("invalid_project")
        metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
        target_value = payload.get("target")
        diff_files = normalize_diff_files(payload.get("diff_files")) if "diff_files" in payload else None
        raw_diff_patch = payload.get("diff_patch") if "diff_patch" in payload else None
        raw_source_context = payload.get("source_context") if "source_context" in payload else None
        try:
            if mode == "discover" and (raw_source_context is not None or raw_diff_patch is not None or diff_files is not None):
                raise ScanPolicyError("discover_not_supported_with_source_context")
            if raw_source_context is not None:
                source_ctx = source_context.validate_source_context(raw_source_context)
                if diff_files is not None and diff_files != (source_ctx.get("changed_files") or []):
                    raise ScanPolicyError("source_context_diff_mismatch")
                if raw_diff_patch is not None:
                    patch_ctx = source_context.build_source_context(diff_patch=raw_diff_patch)
                    if patch_ctx.get("changed_files") != (source_ctx.get("changed_files") or []):
                        raise ScanPolicyError("source_context_diff_mismatch")
            elif raw_diff_patch is not None or diff_files is not None:
                source_ctx = source_context.build_source_context(diff_files=diff_files, diff_patch=raw_diff_patch)
            else:
                source_ctx = None
        except source_context.SourceContextError as exc:
            raise ScanPolicyError(str(exc)) from exc
        if source_ctx is not None:
            diff_scope = {
                "enabled": bool(source_ctx.get("enabled")),
                "changed_files_count": len(source_ctx.get("changed_files") or []),
                "mapped_paths": list(source_ctx.get("mapped_paths") or []),
            }
        else:
            diff_scope = {
                "enabled": False,
                "changed_files_count": 0,
                "mapped_paths": [],
            }
        policy_input = payload.get("policy", payload.get("policy_yaml"))
        try:
            target_info = parse_target_url(target_value)
        except ScanPolicyError:
            raise
        request_fingerprint = {
            "policy": policy_input,
            "target": target_value,
            "mode": mode,
            "fail_on": fail_on,
            "discover": discover_options,
            "retest_of_finding_id": retest_of,
            "project": project,
            "metadata": metadata,
            "diff_files": diff_files,
            "diff_patch_sha256": ((source_ctx or {}).get("diff_summary") or {}).get("patch_sha256", ""),
            "source_context": canonical_json(source_ctx) if source_ctx is not None else None,
        }
        try:
            request_hash = "sha256:" + sha256_hex(canonical_json(request_fingerprint).encode("utf-8"))
        except (TypeError, ValueError) as exc:
            raise ScanPolicyError("invalid_request_body") from exc
        existing = self.store.get_by_idempotency(idempotency_key)
        if existing:
            if existing["request_hash"] != request_hash:
                raise IdempotencyConflict("idempotency key reused with different request")
            existing["idempotent_replay"] = True
            return existing
        trusted_objects, encoded_keys = self._trusted_keys()
        policy = verify_scan_policy(policy_input, trusted_objects, now=self.now_fn())
        finding_ref = None
        if retest_of is not None:
            if diff_files is not None or raw_diff_patch is not None or raw_source_context is not None or source_ctx is not None:
                raise ScanPolicyError("diff_scope_not_supported_for_retest")
            try:
                finding_ref = self.evidence_store.get_finding(retest_of)
            except Exception as exc:
                raise ScanPolicyError("retest_finding_not_found") from exc
            recipe = finding_ref.get("verification_recipe") or finding_ref.get("recipe")
            probes_allowed, probes_skipped = build_recipe_probe_plan(policy["body"], target_info, recipe)
            if project is None:
                project = finding_ref.get("project")
        else:
            probes_allowed, probes_skipped = build_probe_plan(policy["body"], target_info, mode, diff_files=diff_files, source_ctx=source_ctx)
        if source_ctx is not None:
            source_ctx = source_context.compute_coverage(source_ctx, probes_allowed, probes_skipped)
            diff_scope = {
                "enabled": bool(source_ctx.get("enabled")),
                "changed_files_count": len(source_ctx.get("changed_files") or []),
                "mapped_paths": list(source_ctx.get("mapped_paths") or []),
            }
        if project is None:
            policy_project = (policy["body"].get("metadata") or {}).get("project")
            if isinstance(policy_project, str) and PROJECT_RE.match(policy_project):
                project = policy_project
        if project is not None and (not isinstance(project, str) or not PROJECT_RE.match(project)):
            raise ScanPolicyError("invalid_project")
        scan_id = f"scn-{secrets.token_hex(8)}"
        while True:
            try:
                self.store.get(scan_id)
            except ScanNotFound:
                break
            scan_id = f"scn-{secrets.token_hex(8)}"
        record = {
            "id": scan_id,
            "task_id": scan_id,
            "idempotency_key": idempotency_key,
            "request_hash": request_hash,
            "correlation_id": correlation,
            "project": project,
            "target_url": target_info["origin"],
            "target_host": target_info["host"],
            "target_port": target_info["port"],
            "mode": mode,
            "fail_on": fail_on,
            "policy_digest": policy["policy_digest"],
            "policy_sha256": policy["policy_sha256"],
            "scope_digest": policy["scope_digest"],
            "status": "running",
            "exit_code": 1,
            "retest_of_finding_id": retest_of,
            "probes": probes_skipped,
            "summary": {
                "skipped_by_policy": len([p for p in probes_skipped if p.get("outcome") != "skipped_by_diff"]),
                "skipped_by_diff": len([p for p in probes_skipped if p.get("outcome") == "skipped_by_diff"]),
                "diff_scope": diff_scope,
                "source_context": source_ctx,
                "retest_of_finding_id": str(retest_of) if retest_of is not None else None,
            },
            "error": "",
            "requested_by": principal.get("name") or "unknown",
        }
        scan, replay = self.store.create_or_replay(record)
        if replay:
            scan["idempotent_replay"] = True
            return scan
        return self._execute_scan(scan, payload=payload, policy=policy, target_info=target_info, probes_allowed=probes_allowed, probes_skipped=probes_skipped, encoded_keys=encoded_keys, finding_ref=finding_ref, actor=principal.get("name") or "unknown", diff_scope=diff_scope, discover_options=discover_options)

    def _execute_scan(self, scan, *, payload, policy, target_info, probes_allowed, probes_skipped, encoded_keys, finding_ref, actor, diff_scope=None, discover_options=None):
        started = time.monotonic()
        outcome = "unknown"
        if self.metrics is not None:
            try:
                self.metrics.record_scan_started("running")
            except Exception:
                pass
        try:
            result = self._execute_scan_inner(
                scan, payload=payload, policy=policy, target_info=target_info,
                probes_allowed=probes_allowed, probes_skipped=probes_skipped,
                encoded_keys=encoded_keys, finding_ref=finding_ref, actor=actor, diff_scope=diff_scope,
                discover_options=discover_options,
            )
            outcome = str((result or {}).get("status") or "unknown")
            return result
        except Exception:
            outcome = "error"
            raise
        finally:
            if self.metrics is not None:
                try:
                    self.metrics.record_scan_finished(outcome, time.monotonic() - started)
                except Exception:
                    pass

    def _execute_scan_inner(self, scan, *, payload, policy, target_info, probes_allowed, probes_skipped, encoded_keys, finding_ref, actor, diff_scope=None, discover_options=None):
        scan_id = scan["id"]
        try:
            self._install_policy(scan_id, policy["policy_yaml"], encoded_keys)
            self._set_policy_budget(scan_id, policy["body"], actor)
        except ScanOperationalError as exc:
            try:
                self.store.update(
                    scan_id,
                    status="failed",
                    exit_code=1,
                    error=str(exc)[:160],
                    finished_at=utc_now(),
                )
            except ScanError:
                pass
            raise
        started_at = utc_now()
        results = []
        probes_allowed = list(probes_allowed)
        probes_skipped = list(probes_skipped)
        probe_records = [{"path": item["path"], "method": item["method"], "outcome": item.get("outcome", "skipped_by_policy"), "reason": item["reason"]} for item in probes_skipped]
        diff_scope = diff_scope or {"enabled": False, "changed_files_count": 0, "mapped_paths": []}
        source_ctx = (scan.get("summary") or {}).get("source_context")
        status = "running"
        error = ""
        approval_id = None
        executed = False
        discovery_enabled = scan.get("mode") == "discover"
        discovery_doc = None
        discovery_seed_paths = []
        discovery_depth = {}
        discovery_seen = set()
        discovery_link_keys = set()
        discovery_probed = []
        discovery_discovered = []
        discovery_skipped = []
        discovery_forms = []
        discovery_robots = []
        discovery_truncated = False
        discovery_executed = 0
        if discovery_enabled:
            discover_options = discover_options or {"max_pages": DISCOVERY_DEFAULT_MAX_PAGES, "max_depth": DISCOVERY_DEFAULT_MAX_DEPTH}
            discovery_seed_paths = [item["path"] for item in probes_allowed]
            for item in probes_allowed:
                key = (item["path"], item["method"])
                discovery_depth[key] = 0
                discovery_seen.add(key)
                if item["path"] not in discovery_discovered:
                    discovery_discovered.append(item["path"])
            for item in probes_skipped:
                discovery_skipped.append({"path": item.get("path", ""), "method": item.get("method", "GET"), "reason": item.get("reason", "")})
        try:
            if not probes_allowed:
                summary = {
                    "findings_count": 0,
                    "by_severity": {key: 0 for key in SEVERITY_SCORE},
                    "fail_on": scan["fail_on"],
                    "gate_failed": False,
                    "skipped_by_policy": len([p for p in probes_skipped if p.get("outcome") != "skipped_by_diff"]),
                    "skipped_by_diff": len([p for p in probes_skipped if p.get("outcome") == "skipped_by_diff"]),
                    "diff_scope": diff_scope,
                    "source_context": source_ctx,
                    "discovery": discovery_doc,
                }
                return self.store.update(
                    scan_id,
                    status="completed",
                    exit_code=0,
                    probes=probe_records,
                    summary=summary,
                    error="",
                    finished_at=utc_now(),
                )
            for probe in probes_allowed:
                if discovery_enabled:
                    if discovery_executed >= discover_options["max_pages"]:
                        discovery_truncated = True
                        break
                    probe_key = (probe["path"], probe["method"])
                    if probe_key in discovery_link_keys and any(probe["path"].startswith(prefix) for prefix in discovery_robots):
                        skip_reason = "robots_disallow"
                        probes_skipped.append({"path": probe["path"], "method": probe["method"], "reason": skip_reason, "outcome": "skipped_by_policy"})
                        probe_records.append({"path": probe["path"], "method": probe["method"], "outcome": "skipped_by_policy", "reason": skip_reason})
                        discovery_skipped.append({"path": probe["path"], "method": probe["method"], "reason": skip_reason})
                        continue
                executed = True
                result, terminal = self._run_probe(scan_id, probe, target_info)
                if terminal is not None:
                    status, error = terminal
                    if status == "awaiting_approval":
                        approval_id = terminal[1] if isinstance(terminal, tuple) else None
                        error = ""
                    probe_records.append({"path": probe["path"], "method": probe["method"], "outcome": result.get("outcome"), "reason": error})
                    break
                raw = result.pop("raw", "") if result.get("outcome") == "ok" else ""
                parsed_body = None
                if result.get("outcome") == "ok":
                    try:
                        parsed_body = json.loads(result.get("body") or "")
                    except (ValueError, TypeError):
                        parsed_body = None
                record = {
                    "path": probe["path"],
                    "method": probe["method"],
                    "http_status": result.get("http_status"),
                    "bytes": len((result.get("body") or "").encode("utf-8", "replace")) if result.get("outcome") == "ok" else 0,
                    "sha256": "sha256:" + sha256_hex((result.get("body") or "").encode("utf-8", "replace")) if result.get("outcome") == "ok" else "",
                    "outcome": result.get("outcome"),
                    "error": result.get("error", ""),
                }
                probe_records.append(record)
                enriched = dict(result)
                enriched.update({"path": probe["path"], "method": probe["method"], "parsed": parsed_body, "raw": raw})
                results.append(enriched)
                if discovery_enabled:
                    discovery_executed += 1
                    discovery_probed.append(probe["path"])
                    depth = discovery_depth.get((probe["path"], probe["method"]), 0)
                    extracted = extract_discovery_candidates(target_info, probe["path"], result)
                    for prefix in extracted["robots_disallowed"]:
                        if prefix not in discovery_robots:
                            discovery_robots.append(prefix)
                    for form in extracted["forms"]:
                        if len(discovery_forms) < DISCOVERY_MAX_FORMS and form not in discovery_forms:
                            discovery_forms.append(form)
                    if depth < discover_options["max_depth"]:
                        for link_path in extracted["links"]:
                            link_key = (link_path, "GET")
                            if link_key in discovery_seen:
                                continue
                            if len(discovery_seen) >= DISCOVERY_MAX_CANDIDATES:
                                discovery_truncated = True
                                break
                            discovery_seen.add(link_key)
                            if link_path not in discovery_discovered:
                                discovery_discovered.append(link_path)
                            try:
                                decision = scope_policy.evaluate_policy(
                                    policy["body"], host=target_info["host"], port=target_info["port"],
                                    path=link_path, method="GET",
                                    resolved_ips=[target_info["host"]] if target_info["is_ip"] else None,
                                )
                            except scope_policy.ScopePolicyError:
                                decision = None
                            if decision is None or not decision.allowed:
                                reason = getattr(decision, "reason", None) or "policy_evaluation_error"
                                probes_skipped.append({"path": link_path, "method": "GET", "reason": reason, "outcome": "skipped_by_policy"})
                                probe_records.append({"path": link_path, "method": "GET", "outcome": "skipped_by_policy", "reason": reason})
                                discovery_skipped.append({"path": link_path, "method": "GET", "reason": reason})
                                continue
                            discovery_depth[link_key] = depth + 1
                            discovery_link_keys.add(link_key)
                            probes_allowed.append({"path": link_path, "method": "GET", "url": target_info["origin"] + link_path, "rule": decision.reason})
            if discovery_enabled:
                discovery_doc = {
                    "enabled": True,
                    "max_pages": discover_options["max_pages"],
                    "max_depth": discover_options["max_depth"],
                    "seeds": discovery_seed_paths,
                    "discovered_paths": sorted(set(discovery_discovered)),
                    "probed_paths": list(discovery_probed),
                    "skipped_paths": list(discovery_skipped),
                    "forms": list(discovery_forms),
                    "robots_disallowed": sorted(set(discovery_robots)),
                    "truncated": bool(discovery_truncated),
                }
            if scan.get("retest_of_finding_id") is not None:
                return self._finish_retest(
                    scan,
                    finding_ref=finding_ref,
                    probes_allowed=probes_allowed,
                    results=results,
                    probe_records=probe_records,
                    probes_skipped=probes_skipped,
                    target_info=target_info,
                    policy=policy,
                    actor=actor,
                    status=status,
                    error=error,
                    approval_id=approval_id,
                    started_at=started_at,
                    diff_scope=diff_scope,
                )
            if status == "running":
                ok_results = [item for item in results if item.get("outcome") == "ok"]
                if not ok_results:
                    status = "failed"
                    error = "all_probes_failed"
                else:
                    finished_at = utc_now()
                    try:
                        self.evidence_store.register_execution(
                            task_id=scan_id,
                            project=scan.get("project"),
                            run_ids=[scan_id],
                            provider="artex-scan",
                            model="deterministic-probe-v1",
                            prompt=canonical_json({
                                "mode": scan["mode"],
                                "target": target_info["origin"],
                                "probes": [p["path"] for p in probes_allowed],
                                "scope_digest": policy["scope_digest"],
                                "source_context_digest": sha256_hex(canonical_json(source_ctx).encode("utf-8")) if source_ctx else "",
                            }),
                            tool_versions={"artex-scan": "1", "curl": "worker"},
                            started_at=started_at,
                            finished_at=finished_at,
                            actor=actor,
                            metadata={
                                "scan_id": scan_id,
                                "retest_of": scan.get("retest_of_finding_id"),
                                "source_context_digest": "sha256:" + sha256_hex(canonical_json(source_ctx).encode("utf-8")) if source_ctx else "",
                                "source_context_coverage": (source_ctx or {}).get("coverage") or {},
                            },
                        )
                        findings = detect_findings(probes_allowed, results)
                        created = []
                        result_by_path = {item["path"]: item for item in results}
                        for finding in findings:
                            probe_result = result_by_path.get(finding["path"])
                            rule_id = finding.get("rule_id") or finding.get("check") or "artex/finding"
                            identity = {
                                "target_origin": target_info["origin"],
                                "finding_class": rule_id,
                                "endpoint": finding["path"],
                                "method": finding.get("method", "GET"),
                                "parameter": finding.get("parameter", ""),
                                "asset": finding.get("asset", ""),
                                "expected_http_status": finding.get("expected_http_status", 200),
                            }
                            recipe_doc = finding_lifecycle.build_recipe(
                                finding_class=rule_id,
                                target_origin=target_info["origin"],
                                endpoint=finding["path"],
                                method=finding.get("method", "GET"),
                                parameter=finding.get("parameter", ""),
                                asset=finding.get("asset", ""),
                                expected_http_status=finding.get("expected_http_status", 200),
                            )
                            create_args = {
                                "task_id": scan_id,
                                "title": finding["title"],
                                "severity": finding["severity"],
                                "description": finding["description"],
                                "project": scan.get("project"),
                                "actor": actor,
                            }
                            try:
                                created_finding = self.evidence_store.create_finding(
                                    **create_args,
                                    identity=identity,
                                    recipe=recipe_doc,
                                    scan_id=scan_id,
                                    correlation_id=scan.get("correlation_id") or "",
                                )
                            except TypeError:
                                created_finding = self.evidence_store.create_finding(**create_args)
                            deduplicated = bool(created_finding.get("deduplicated"))
                            canonical_fp = created_finding.get("canonical_fingerprint") or finding_lifecycle.canonical_fingerprint(
                                finding,
                                target_origin=target_info["origin"],
                                finding_class=rule_id,
                                endpoint=finding["path"],
                                method=finding.get("method", "GET"),
                                parameter=finding.get("parameter", ""),
                                asset=finding.get("asset", ""),
                            )
                            request_text = f"{finding['method']} {finding['path']} HTTP/1.1\nHost: {target_info['host']}:{target_info['port']}\nConnection: close\n\n"
                            response_text = (probe_result or {}).get("raw", "")
                            evidence = self.evidence_store.add_evidence(
                                created_finding["id"],
                                role="supporting" if deduplicated else "proof",
                                request=request_text,
                                response=response_text,
                                quotes=[finding["quote"]],
                                verification_status="verified",
                                verification_note="captured and parsed by deterministic scan probe",
                                metadata={
                                    "scan_id": scan_id,
                                    "check": finding["check"],
                                    "probe_path": finding["path"],
                                    "canonical_fingerprint": canonical_fp,
                                    "deduplicated": deduplicated,
                                },
                                actor=actor,
                            )
                            occurrence = None
                            reopened = False
                            if hasattr(self.evidence_store, "record_occurrence"):
                                recorded = self.evidence_store.record_occurrence(
                                    created_finding["id"],
                                    task_id=scan_id,
                                    scan_id=scan_id,
                                    evidence_id=evidence["id"],
                                    kind="observation",
                                    outcome="observed",
                                    scan_mode=scan["mode"],
                                    correlation_id=scan.get("correlation_id") or "",
                                    actor=actor,
                                    details={
                                        "check": finding["check"],
                                        "probe_path": finding["path"],
                                        "probe_status": (probe_result or {}).get("http_status"),
                                        "deduplicated": deduplicated,
                                        "finding_version": evidence.get("finding_version"),
                                    },
                                )
                                occurrence = recorded.get("occurrence")
                                reopened = bool(recorded.get("reopened"))
                                created_finding = recorded.get("finding") or created_finding
                            created.append({
                                "finding": created_finding,
                                "evidence": evidence,
                                "occurrence": occurrence,
                                "deduplicated": deduplicated,
                                "reopened": reopened,
                            })
                        for item in created:
                            finding_doc = item["finding"]
                            if not item["deduplicated"]:
                                event_type = "finding.critical" if finding_doc.get("severity") == "critical" else "finding.created"
                                self._notify_safe(
                                    event_type, finding_doc, actor=actor,
                                    details={"scan_id": scan_id},
                                    dedup_suffix=f"created:{finding_doc.get('id')}",
                                )
                            elif item.get("reopened"):
                                self._notify_safe(
                                    "finding.status_changed", finding_doc,
                                    from_status="fixed", to_status=finding_doc.get("status") or "open",
                                    actor=actor, details={"scan_id": scan_id, "reopened": True},
                                    dedup_suffix=f"reopen:{finding_doc.get('id')}:{finding_doc.get('version')}:{finding_doc.get('status')}",
                                )
                        finding_fps = [str(item["finding"].get("canonical_fingerprint") or "") for item in created]
                        baseline = self._baseline_context(scan.get("project"), finding_fps)
                        summary = {
                            "findings_count": len(created),
                            "by_severity": _severity_counts([item["finding"] for item in created]),
                            "fail_on": scan["fail_on"],
                            "gate_failed": gate_failed([item["finding"] for item in created], scan["fail_on"]),
                            "skipped_by_policy": len([p for p in probes_skipped if p.get("outcome") != "skipped_by_diff"]),
                            "skipped_by_diff": len([p for p in probes_skipped if p.get("outcome") == "skipped_by_diff"]),
                            "diff_scope": diff_scope,
                            "source_context": source_ctx,
                            "discovery": discovery_doc,
                            "baseline": baseline,
                            "findings": [
                                {
                                    "id": item["finding"]["id"],
                                    "severity": item["finding"]["severity"],
                                    "status": item["finding"].get("status", "open"),
                                    "verification_status": item["finding"]["verification_status"],
                                    "fingerprint": item["finding"].get("fingerprint", ""),
                                    "canonical_fingerprint": item["finding"].get("canonical_fingerprint", ""),
                                    "evidence_id": item["evidence"]["id"],
                                    "occurrence_id": (item["occurrence"] or {}).get("id"),
                                    "deduplicated": bool(item["deduplicated"]),
                                }
                                for item in created
                            ],
                        }
                        status = "completed"
                        exit_code = compute_exit_code(status, [item["finding"] for item in created], scan["fail_on"])
                        updated = self.store.update(
                            scan_id,
                            status=status,
                            exit_code=exit_code,
                            probes=probe_records,
                            summary=summary,
                            error="",
                            finished_at=utc_now(),
                        )
                        return updated
                    except ScanStoreError:
                        raise
                    except Exception as exc:
                        try:
                            self.store.update(
                                scan_id,
                                status="failed",
                                exit_code=1,
                                probes=probe_records,
                                error="scan_evidence_persistence_failed",
                                finished_at=utc_now(),
                            )
                        except ScanError:
                            pass
                        raise ScanOperationalError("scan_evidence_persistence_failed") from exc
        finally:
            if executed:
                try:
                    self._runner_request("DELETE", f"/v1/tasks/{scan_id}", timeout=30)
                except Exception:
                    pass
        if status == "awaiting_approval":
            exit_code = 5
            summary = {"approval_id": approval_id, "skipped_by_policy": len([p for p in probes_skipped if p.get("outcome") != "skipped_by_diff"]), "skipped_by_diff": len([p for p in probes_skipped if p.get("outcome") == "skipped_by_diff"]), "diff_scope": diff_scope, "source_context": source_ctx, "fail_on": scan["fail_on"], "gate_failed": False, "findings_count": 0}
        else:
            exit_code = compute_exit_code(status, [], scan["fail_on"])
            summary = {"skipped_by_policy": len([p for p in probes_skipped if p.get("outcome") != "skipped_by_diff"]), "skipped_by_diff": len([p for p in probes_skipped if p.get("outcome") == "skipped_by_diff"]), "diff_scope": diff_scope, "source_context": source_ctx, "fail_on": scan["fail_on"], "gate_failed": False, "findings_count": 0}
        if discovery_doc is not None:
            summary["discovery"] = discovery_doc
        return self.store.update(
            scan_id,
            status=status,
            exit_code=exit_code,
            probes=probe_records,
            summary=summary,
            error=error,
            finished_at=utc_now(),
        )

    def _baseline_context(self, project, fingerprints):
        if not project:
            return {"enabled": False, "states": {}, "counts": {"new": 0, "known": 0, "reopened": 0, "resolved": 0}}
        method = getattr(self.evidence_store, "baseline_state_for", None)
        if method is None:
            return {"enabled": False, "project": project, "states": {}, "counts": {"new": 0, "known": 0, "reopened": 0, "resolved": 0}}
        try:
            return method(project, [fp for fp in fingerprints if fp])
        except Exception:
            return {"enabled": False, "project": project, "states": {}, "counts": {"new": 0, "known": 0, "reopened": 0, "resolved": 0}}

    def _finish_retest(
        self, scan, *, finding_ref, probes_allowed, results, probe_records, probes_skipped,
        target_info, policy, actor, status, error, approval_id, started_at, diff_scope,
    ):
        scan_id = scan["id"]
        finding_id = scan["retest_of_finding_id"]
        fail_on = scan["fail_on"]
        raw_recipe = (finding_ref or {}).get("verification_recipe") or (finding_ref or {}).get("recipe")
        try:
            recipe = finding_lifecycle.validate_recipe(raw_recipe)
        except finding_lifecycle.LifecycleError:
            recipe = None
        reason = error or ""
        outcome = "cannot_confirm"
        evidence_id = None
        updated_finding = dict(finding_ref or {})
        previous_status = (finding_ref or {}).get("status") or "open"
        applied = None
        supported_classes = ("artex/health-disclosure", "artex/admin-exposure")
        endpoint = recipe["endpoint"] if recipe else (finding_ref or {}).get("endpoint", "")
        method = recipe["method"] if recipe else (finding_ref or {}).get("method", "GET")
        ok_results = [item for item in results if item.get("outcome") == "ok"]
        matched_result = next(
            (item for item in ok_results if item.get("path") == endpoint and (item.get("method") or "GET").upper() == method),
            None,
        )
        if status == "running" and matched_result and recipe:
            if recipe["finding_class"] not in supported_classes:
                reason = "retest_recipe_unsupported"
                status = "completed"
            else:
                detected = [
                    item for item in detect_findings(probes_allowed, results)
                    if item.get("rule_id") == recipe["finding_class"]
                    and item.get("path") == recipe["endpoint"]
                    and (item.get("method") or "GET").upper() == recipe["method"]
                ]
                outcome = "still_reproducible" if detected else "fixed"
                reason = ""
        elif status == "running":
            status = "failed"
            reason = "retest_probe_not_confirmed"
            error = "retest_probe_not_confirmed"
        elif status == "awaiting_approval":
            reason = "awaiting_approval"
        elif not reason:
            reason = f"retest_status_{status}"
        if outcome in ("still_reproducible", "fixed") and matched_result and recipe:
            try:
                finished_at = utc_now()
                self.evidence_store.register_execution(
                    task_id=scan_id,
                    project=scan.get("project"),
                    run_ids=[scan_id],
                    provider="artex-retest",
                    model="deterministic-retest-v1",
                    prompt=canonical_json({
                        "retest_of_finding_id": str(finding_id),
                        "recipe": recipe,
                        "scope_digest": policy["scope_digest"],
                    }),
                    tool_versions={"artex-scan": "1", "retest-recipe": "1", "curl": "worker"},
                    started_at=started_at,
                    finished_at=finished_at,
                    actor=actor,
                    metadata={"scan_id": scan_id, "retest_of": finding_id},
                )
                detected_item = None
                if outcome == "still_reproducible":
                    detected_item = next(
                        (
                            item for item in detect_findings(probes_allowed, results)
                            if item.get("rule_id") == recipe["finding_class"]
                            and item.get("path") == recipe["endpoint"]
                        ),
                        None,
                    )
                request_text = f"{method} {endpoint} HTTP/1.1\nHost: {target_info['host']}:{target_info['port']}\nConnection: close\n\n"
                response_text = matched_result.get("raw") or ""
                if outcome == "fixed":
                    quote = f"HTTP {matched_result.get('http_status')} {endpoint}"
                    note = "retest did not reproduce the finding; captured response verifies correction"
                    details = {"probe_path": endpoint, "http_status": matched_result.get("http_status")}
                else:
                    quote = (detected_item or {}).get("quote") or f"HTTP {matched_result.get('http_status')} {endpoint}"
                    note = "retest reproduced the finding with verified evidence"
                    details = {"probe_path": endpoint, "http_status": matched_result.get("http_status"), "reproduced": True}
                evidence = self.evidence_store.add_evidence(
                    finding_id,
                    role="verification",
                    request=request_text,
                    response=response_text,
                    quotes=[quote],
                    verification_status="verified",
                    verification_note=note,
                    metadata={
                        "scan_id": scan_id,
                        "retest_of_finding_id": str(finding_id),
                        "retest_outcome": outcome,
                        "finding_class": recipe["finding_class"],
                        "recipe_version": finding_lifecycle.RECIPE_SCHEMA,
                    },
                    actor=actor,
                )
                evidence_id = evidence["id"]
                if hasattr(self.evidence_store, "apply_retest"):
                    applied = self.evidence_store.apply_retest(
                        finding_id,
                        outcome=outcome,
                        evidence_id=evidence_id,
                        scan_id=scan_id,
                        task_id=scan_id,
                        actor=actor,
                        details=details,
                        correlation_id=scan.get("correlation_id") or "",
                    )
                    updated_finding = applied.get("finding") or updated_finding
                elif outcome == "fixed":
                    updated_finding = dict(updated_finding, status="fixed")
                else:
                    updated_finding = dict(updated_finding, status="open")
            except Exception as exc:
                try:
                    self.store.update(
                        scan_id, status="failed", exit_code=1, probes=probe_records,
                        error="retest_evidence_persistence_failed", finished_at=utc_now(),
                    )
                except ScanError:
                    pass
                raise ScanOperationalError("retest_evidence_persistence_failed") from exc
        else:
            outcome = "cannot_confirm"
            if hasattr(self.evidence_store, "apply_retest"):
                try:
                    applied = self.evidence_store.apply_retest(
                        finding_id,
                        outcome="cannot_confirm",
                        evidence_id=None,
                        scan_id=scan_id,
                        task_id=scan_id,
                        actor=actor,
                        details={"reason": reason[:160], "probe_path": endpoint},
                        correlation_id=scan.get("correlation_id") or "",
                    )
                    updated_finding = applied.get("finding") or updated_finding
                except Exception as exc:
                    raise ScanOperationalError("retest_evidence_persistence_failed") from exc
        if outcome in ("fixed", "still_reproducible"):
            status = "completed"
        if outcome in ("fixed", "still_reproducible") and self.notifier is not None:
            new_status = updated_finding.get("status") or previous_status
            reopened_flag = bool(applied.get("reopened")) if isinstance(applied, dict) else False
            if new_status != previous_status or reopened_flag:
                self._notify_safe(
                    "finding.status_changed", updated_finding,
                    from_status=previous_status, to_status=new_status,
                    actor=actor,
                    details={"scan_id": scan_id, "retest_outcome": outcome, "reopened": reopened_flag},
                    dedup_suffix=f"retest:{finding_id}:{updated_finding.get('version')}:{new_status}",
                )
        findings_list = [updated_finding] if updated_finding else []
        gate = outcome == "still_reproducible" and gate_failed(findings_list, fail_on)
        if outcome == "fixed":
            exit_code = 0
        elif outcome == "still_reproducible":
            exit_code = 3 if gate else 0
        elif status == "awaiting_approval":
            exit_code = 5
        elif status == "policy_error":
            exit_code = 4
        else:
            exit_code = 1
        summary = {
            "findings_count": len(findings_list),
            "by_severity": _severity_counts(findings_list),
            "fail_on": fail_on,
            "gate_failed": gate,
            "skipped_by_policy": len([p for p in probes_skipped if p.get("outcome") != "skipped_by_diff"]),
            "skipped_by_diff": len([p for p in probes_skipped if p.get("outcome") == "skipped_by_diff"]),
            "diff_scope": diff_scope,
            "approval_id": approval_id,
            "retest": {
                "finding_id": str(finding_id),
                "outcome": outcome,
                "status_after": updated_finding.get("status", ""),
                "evidence_id": str(evidence_id) if evidence_id is not None else None,
                "recipe_version": finding_lifecycle.RECIPE_SCHEMA if recipe else "",
                "reason": reason[:160],
                "verified_evidence": evidence_id is not None,
            },
            "findings": [
                {
                    "id": str(updated_finding.get("id", finding_id)),
                    "severity": updated_finding.get("severity", "info"),
                    "status": updated_finding.get("status", "open"),
                    "verification_status": updated_finding.get("verification_status", "unverified"),
                    "fingerprint": updated_finding.get("fingerprint", ""),
                    "canonical_fingerprint": updated_finding.get("canonical_fingerprint", ""),
                    "evidence_id": str(evidence_id) if evidence_id is not None else None,
                }
            ] if updated_finding else [],
        }
        return self.store.update(
            scan_id,
            status=status,
            exit_code=exit_code,
            probes=probe_records,
            summary=summary,
            error=error,
            finished_at=utc_now(),
        )

    def _findings_for_scan(self, scan):
        if hasattr(self.evidence_store, "list_findings_for_scan"):
            return self.evidence_store.list_findings_for_scan(scan_id=scan["id"], task_id=scan["task_id"])
        return self.evidence_store.list_findings(task_id=scan["task_id"])

    def get_scan(self, scan_id):
        scan = self.store.get(scan_id)
        findings = self._findings_for_scan(scan)
        baseline = self._baseline_context(
            scan.get("project"),
            [str(item.get("canonical_fingerprint") or "") for item in findings],
        )
        summaries = []
        for item in findings:
            summary = self._finding_summary(item, scan)
            fp = summary.get("canonical_fingerprint") or ""
            summary["baseline_state"] = (baseline.get("states") or {}).get(fp) if baseline.get("enabled") else None
            summaries.append(summary)
        scan["findings"] = summaries
        scan["baseline"] = baseline
        return scan

    def _finding_summary(self, finding, scan):
        summary = {
            "id": str(finding["id"]),
            "title": finding.get("title", ""),
            "severity": finding.get("severity", "info"),
            "status": finding.get("status", "open"),
            "verification_status": finding.get("verification_status", "unverified"),
            "fingerprint": finding.get("fingerprint", ""),
            "canonical_fingerprint": finding.get("canonical_fingerprint", ""),
            "fingerprint_version": finding.get("fingerprint_version", finding_lifecycle.FINGERPRINT_VERSION),
            "version": int(finding.get("version") or 1),
            "evidence_count": int(finding.get("evidence_count") or 0),
            "verified_evidence_count": int(finding.get("verified_evidence_count") or 0),
            "links": {
                "self": f"/control/evidence/findings/{finding['id']}",
                "evidence": f"/control/evidence/findings/{finding['id']}",
            },
        }
        if finding.get("risk_acceptance"):
            summary["risk_acceptance"] = finding.get("risk_acceptance")
        if finding.get("endpoint"):
            summary["endpoint"] = finding.get("endpoint")
        if finding.get("method"):
            summary["method"] = finding.get("method")
        if finding.get("finding_class"):
            summary["finding_class"] = finding.get("finding_class")
        class_value = finding.get("finding_class") or finding_lifecycle.normalize_class(finding, title=finding.get("title", ""))
        stored_mapping = finding.get("risk_mapping") if isinstance(finding.get("risk_mapping"), dict) else None
        summary["risk_mapping"] = risk_taxonomy.effective_mapping(class_value, stored_mapping)
        summary["proof_strength"] = finding.get("proof_strength") if isinstance(finding.get("proof_strength"), dict) else risk_taxonomy.proof_strength(
            evidence=finding.get("evidence") if isinstance(finding.get("evidence"), list) else None,
            evidence_count=finding.get("evidence_count", 0),
            verified_evidence_count=finding.get("verified_evidence_count", 0),
            verification_status=finding.get("verification_status", "unverified"),
        )
        summary["remediation"] = finding.get("remediation") if isinstance(finding.get("remediation"), dict) else risk_taxonomy.remediation_summary(summary)
        return summary

    def build_report(self, scan_id, *, fail_on=None):
        scan = self.store.get(scan_id)
        raw_findings = self._findings_for_scan(scan)
        effective_fail_on = normalize_fail_on(fail_on if fail_on is not None else scan.get("fail_on"))
        bundle_available = bool(raw_findings) and all(
            item.get("verification_status") == "verified"
            and int(item.get("verified_evidence_count") or 0) > 0
            for item in raw_findings
        )
        baseline = self._baseline_context(
            scan.get("project"),
            [str(item.get("canonical_fingerprint") or "") for item in raw_findings],
        )
        findings = []
        for item in raw_findings:
            summary = self._finding_summary(item, scan)
            summary["fingerprint"] = item.get("fingerprint") or self._fingerprint(scan["task_id"], item)
            if not summary.get("canonical_fingerprint"):
                summary["canonical_fingerprint"] = finding_lifecycle.canonical_fingerprint(
                    item,
                    target_origin=scan.get("target_url") or "",
                    finding_class=item.get("finding_class") or item.get("rule_id") or item.get("title") or "",
                    endpoint=item.get("endpoint") or item.get("path") or "",
                    method=item.get("method") or "GET",
                    parameter=item.get("parameter") or "",
                    asset=item.get("asset") or "",
                    title=item.get("title") or "",
                )
            fp = summary.get("canonical_fingerprint") or ""
            summary["baseline_state"] = (baseline.get("states") or {}).get(fp) if baseline.get("enabled") else None
            findings.append(summary)
        retest = (scan.get("summary") or {}).get("retest")
        gate = gate_failed(findings, effective_fail_on)
        if retest:
            outcome = retest.get("outcome")
            if outcome == "fixed":
                gate = False
                exit_code = 0 if scan.get("status") == "completed" else compute_exit_code(scan.get("status"), [], effective_fail_on)
            elif outcome == "still_reproducible":
                gate = bool(gate)
                exit_code = 3 if gate else 0
            elif scan.get("status") == "awaiting_approval":
                gate = False
                exit_code = 5
            elif scan.get("status") == "policy_error":
                gate = False
                exit_code = 4
            else:
                gate = False
                exit_code = 1
        else:
            exit_code = compute_exit_code(scan.get("status"), findings, effective_fail_on)
        summary = {
            "findings_count": len(findings),
            "by_severity": _severity_counts(findings),
            "fail_on": effective_fail_on,
            "gate_failed": gate,
            "skipped_by_policy": int((scan.get("summary") or {}).get("skipped_by_policy") or 0),
            "skipped_by_diff": int((scan.get("summary") or {}).get("skipped_by_diff") or 0),
            "approval_id": (scan.get("summary") or {}).get("approval_id"),
            "diff_scope": (scan.get("summary") or {}).get("diff_scope") or {"enabled": False, "changed_files_count": 0, "mapped_paths": []},
            "source_context": (scan.get("summary") or {}).get("source_context"),
            "discovery": (scan.get("summary") or {}).get("discovery"),
            "baseline": baseline,
        }
        if retest:
            summary["retest"] = retest
        links = {
            "self": f"/control/scans/{scan['id']}",
            "report": f"/control/scans/{scan['id']}/report",
            "findings": "/control/evidence/findings?task_id=" + urllib.parse.quote(scan["task_id"], safe=""),
        }
        if bundle_available:
            links["bundle"] = "/control/evidence/bundle?task_id=" + urllib.parse.quote(scan["task_id"], safe="")
        if baseline.get("enabled") and baseline.get("baseline_id"):
            links["baseline"] = f"/control/evidence/baselines/{baseline['baseline_id']}"
        report = {
            "schema_version": REPORT_SCHEMA,
            "scan_id": scan["id"],
            "task_id": scan["task_id"],
            "status": scan.get("status"),
            "exit_code": exit_code,
            "mode": scan.get("mode"),
            "target_url": scan.get("target_url"),
            "project": scan.get("project"),
            "fail_on": effective_fail_on,
            "policy_digest": scan.get("policy_digest"),
            "policy_sha256": scan.get("policy_sha256"),
            "scope_digest": scan.get("scope_digest"),
            "retest_of_finding_id": scan.get("retest_of_finding_id"),
            "retest": retest,
            "baseline": baseline,
            "correlation_id": scan.get("correlation_id"),
            "idempotency_key": scan.get("idempotency_key"),
            "requested_by": scan.get("requested_by"),
            "created_at": scan.get("created_at"),
            "started_at": scan.get("started_at"),
            "finished_at": scan.get("finished_at"),
            "probes": scan.get("probes") or [],
            "findings": findings,
            "summary": summary,
            "links": links,
            "bundle_available": bundle_available,
            "diff_scope": (scan.get("summary") or {}).get("diff_scope") or {"enabled": False, "changed_files_count": 0, "mapped_paths": []},
            "source_context": (scan.get("summary") or {}).get("source_context"),
            "discovery": (scan.get("summary") or {}).get("discovery"),
            "risk_taxonomy": risk_taxonomy.report_metadata(),
            "error": scan.get("error") or "",
        }
        return report

    def _fingerprint(self, task_id, finding):
        try:
            return evidence_bundle.finding_fingerprint(task_id, str(finding["id"]), finding.get("title", ""))
        except Exception:
            return ""
