"""Engagement profiles: manifest -> signed scope policy + read-only approval rules."""

import base64
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gateway import scope_policy

ENGAGEMENT_API_VERSION = "artex.engagement/v1"
ENGAGEMENT_KIND = "Engagement"
APPROVAL_RULES_SCHEMA = "artex.approval/v1"
DEFAULT_METHODS = ["GET", "HEAD"]
READ_ONLY_METHODS = {"GET", "HEAD", "OPTIONS"}
MUTATING_METHODS = ["POST", "PUT", "PATCH", "DELETE"]
DEFAULT_DENY_PATHS = ["/logout", "/signout", "/api/auth/*", "/api/session/*"]
DEFAULT_LIMITS = {
    "requestsPerSecond": 1,
    "maxConcurrent": 1,
    "maxRequestBodyBytes": 65536,
    "budgets": {"tokens": 1000, "turns": 1, "costUsd": 0.1, "wallClockSeconds": 180},
}
DEFAULT_PRODUCTION_WINDOW_MINUTES = 10
DEFAULT_STAGING_WINDOW_MINUTES = 30 * 24 * 60
MAX_WINDOW_MINUTES = 365 * 24 * 60
_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_TICKET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")


class EngagementError(Exception):
    pass


def _now_utc(now=None):
    value = now or datetime.now(timezone.utc)
    return value.astimezone(timezone.utc).replace(microsecond=0)


def _fmt(value):
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _require_string(value, field, *, pattern=None, max_len=256):
    if not isinstance(value, str) or not value.strip():
        raise EngagementError(f"{field} must be a non-empty string")
    value = value.strip()
    if len(value) > max_len:
        raise EngagementError(f"{field} is too long")
    if pattern is not None and not pattern.match(value):
        raise EngagementError(f"{field} has invalid format")
    return value


def _validate_path_pattern(value, field):
    try:
        return scope_policy.normalize_path_pattern(value, field)
    except scope_policy.ScopePolicyError as exc:
        raise EngagementError(str(exc)) from exc


def _normalize_deny_paths(values):
    if values is None:
        values = list(DEFAULT_DENY_PATHS)
    if not isinstance(values, list):
        raise EngagementError("deny_paths must be an array")
    merged = []
    for index, item in enumerate(list(DEFAULT_DENY_PATHS) + list(values)):
        path = _validate_path_pattern(item, f"deny_paths[{index}]")
        if path not in merged:
            merged.append(path)
    return merged


def _normalize_limits(raw):
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise EngagementError("limits must be an object")
    unknown = set(raw) - set(DEFAULT_LIMITS)
    if unknown:
        raise EngagementError("limits contains unknown keys")
    limits = {
        "requestsPerSecond": raw.get("requestsPerSecond", DEFAULT_LIMITS["requestsPerSecond"]),
        "maxConcurrent": raw.get("maxConcurrent", DEFAULT_LIMITS["maxConcurrent"]),
        "maxRequestBodyBytes": raw.get("maxRequestBodyBytes", DEFAULT_LIMITS["maxRequestBodyBytes"]),
        "budgets": dict(DEFAULT_LIMITS["budgets"]),
    }
    budgets = raw.get("budgets")
    if budgets is not None:
        if not isinstance(budgets, dict):
            raise EngagementError("limits.budgets must be an object")
        unknown = set(budgets) - set(DEFAULT_LIMITS["budgets"])
        if unknown:
            raise EngagementError("limits.budgets contains unknown keys")
        limits["budgets"].update(budgets)
    if isinstance(limits["requestsPerSecond"], bool) or not isinstance(limits["requestsPerSecond"], (int, float)) or not (0 < limits["requestsPerSecond"] <= 1000):
        raise EngagementError("limits.requestsPerSecond must be > 0 and <= 1000")
    if isinstance(limits["maxConcurrent"], bool) or not isinstance(limits["maxConcurrent"], int) or not (1 <= limits["maxConcurrent"] <= 1024):
        raise EngagementError("limits.maxConcurrent must be 1..1024")
    if isinstance(limits["maxRequestBodyBytes"], bool) or not isinstance(limits["maxRequestBodyBytes"], int) or not (1 <= limits["maxRequestBodyBytes"] <= 1073741824):
        raise EngagementError("limits.maxRequestBodyBytes is invalid")
    for key in ("tokens", "turns", "wallClockSeconds"):
        value = limits["budgets"].get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise EngagementError(f"limits.budgets.{key} must be a positive integer")
    cost = limits["budgets"].get("costUsd")
    if isinstance(cost, bool) or not isinstance(cost, (int, float)) or cost < 0:
        raise EngagementError("limits.budgets.costUsd must be >= 0")
    return limits


def load_manifest(path):
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise EngagementError("manifest file unavailable") from exc
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise EngagementError("manifest YAML is invalid") from exc
    return validate_manifest(raw)


def validate_manifest(raw):
    if not isinstance(raw, dict):
        raise EngagementError("manifest must be a mapping")
    if raw.get("apiVersion") != ENGAGEMENT_API_VERSION or raw.get("kind") != ENGAGEMENT_KIND:
        raise EngagementError(f"manifest must be {ENGAGEMENT_API_VERSION} / {ENGAGEMENT_KIND}")
    allowed = {
        "apiVersion", "kind", "name", "project", "environment", "domain", "extra_domains", "ports",
        "methods", "deny_paths", "owner", "approver", "ticket", "description",
        "window_minutes", "limits", "auto_approve_read_only",
    }
    unknown = set(raw) - allowed
    if unknown:
        raise EngagementError("manifest contains unknown keys")
    name = _require_string(raw.get("name"), "name", pattern=_NAME_RE, max_len=64)
    project = _require_string(raw.get("project"), "project", pattern=_NAME_RE, max_len=64)
    environment = raw.get("environment")
    if environment not in ("staging", "production"):
        raise EngagementError("environment must be staging or production")
    domain = _require_string(raw.get("domain"), "domain", max_len=253).lower().rstrip(".")
    if not _DOMAIN_RE.match(domain):
        raise EngagementError("domain must be a hostname (no URL, path or wildcard)")
    try:
        scope_policy.normalize_hostname(domain, "domain")
    except scope_policy.ScopePolicyError as exc:
        raise EngagementError(str(exc)) from exc
    extra_raw = raw.get("extra_domains", [])
    if not isinstance(extra_raw, list) or len(extra_raw) > 10:
        raise EngagementError("extra_domains must be an array of at most 10 domains")
    extra_domains = []
    for index, item in enumerate(extra_raw):
        if not isinstance(item, str) or not item.strip():
            raise EngagementError(f"extra_domains[{index}] must be a non-empty string")
        value = item.strip().lower().rstrip(".")
        if value == "*" or value.startswith("*.") or "://" in value or "/" in value or not _DOMAIN_RE.match(value):
            raise EngagementError(f"extra_domains[{index}] must be a hostname (no URL, path or wildcard)")
        try:
            scope_policy.normalize_hostname(value, f"extra_domains[{index}]")
        except scope_policy.ScopePolicyError as exc:
            raise EngagementError(str(exc)) from exc
        if value == domain or value in extra_domains:
            raise EngagementError(f"extra_domains[{index}] duplicates another domain")
        extra_domains.append(value)
    ports = raw.get("ports", [443])
    if not isinstance(ports, list) or not ports:
        raise EngagementError("ports must be a non-empty array")
    normalized_ports = []
    for index, port in enumerate(ports):
        if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
            raise EngagementError(f"ports[{index}] must be 1..65535")
        if port not in normalized_ports:
            normalized_ports.append(port)
    methods = raw.get("methods", DEFAULT_METHODS)
    if not isinstance(methods, list) or not methods:
        raise EngagementError("methods must be a non-empty array")
    normalized_methods = []
    for index, method in enumerate(methods):
        if not isinstance(method, str) or method.strip().upper() not in READ_ONLY_METHODS:
            raise EngagementError(f"methods[{index}] must be read-only (GET, HEAD or OPTIONS)")
        method_value = method.strip().upper()
        if method_value not in normalized_methods:
            normalized_methods.append(method_value)
    if "GET" not in normalized_methods:
        raise EngagementError("methods must include GET")
    deny_paths = _normalize_deny_paths(raw.get("deny_paths"))
    owner = _require_string(raw.get("owner"), "owner")
    approver = _require_string(raw.get("approver"), "approver")
    ticket = _require_string(raw.get("ticket"), "ticket", pattern=_TICKET_RE, max_len=128)
    description = raw.get("description", "")
    if not isinstance(description, str) or len(description) > 1024:
        raise EngagementError("description must be a string up to 1024 chars")
    window_minutes = raw.get("window_minutes")
    if window_minutes is None:
        window_minutes = DEFAULT_PRODUCTION_WINDOW_MINUTES if environment == "production" else DEFAULT_STAGING_WINDOW_MINUTES
    if isinstance(window_minutes, bool) or not isinstance(window_minutes, int) or not (1 <= window_minutes <= MAX_WINDOW_MINUTES):
        raise EngagementError("window_minutes must be an integer between 1 and 525600")
    limits = _normalize_limits(raw.get("limits"))
    auto_approve = raw.get("auto_approve_read_only", True)
    if auto_approve is not True:
        raise EngagementError("auto_approve_read_only must be true for read-only engagement profiles")
    return {
        "apiVersion": ENGAGEMENT_API_VERSION,
        "kind": ENGAGEMENT_KIND,
        "name": name,
        "project": project,
        "environment": environment,
        "domain": domain,
        "extra_domains": sorted(extra_domains),
        "ports": sorted(normalized_ports),
        "methods": sorted(normalized_methods),
        "deny_paths": deny_paths,
        "owner": owner,
        "approver": approver,
        "ticket": ticket,
        "description": description,
        "window_minutes": window_minutes,
        "limits": limits,
        "auto_approve_read_only": True,
    }


def _window(manifest, now=None):
    start = _now_utc(now) - timedelta(seconds=5)
    end = start + timedelta(minutes=manifest["window_minutes"])
    return start, end


def build_policy_document(manifest, now=None):
    start, end = _window(manifest, now)
    start_s, end_s = _fmt(start), _fmt(end)
    deny = [
        {"id": "metadata-v4", "type": "ip", "value": "169.254.169.254", "reason": "metadata"},
        {"id": "metadata-v6", "type": "ip", "value": "fd00:ec2::254", "reason": "metadata IPv6"},
        {"id": "link-local", "type": "cidr", "value": "169.254.0.0/16", "reason": "link-local"},
        {"id": "loopback", "type": "cidr", "value": "127.0.0.0/8", "reason": "loopback"},
        {"id": "no-mutations", "type": "path", "value": "/*", "methods": MUTATING_METHODS, "reason": "perfil read-only: mutacoes exigem outro escopo/aprovacao"},
    ]
    for index, path in enumerate(manifest["deny_paths"]):
        deny.append({"id": f"engagement-deny-{index}", "type": "path", "value": path, "reason": "deny_path do engagement"})
    return {
        "apiVersion": scope_policy.API_VERSION,
        "kind": scope_policy.KIND,
        "metadata": {
            "name": f"{manifest['name']}-engagement"[:64],
            "project": manifest["project"],
            "owner": manifest["owner"],
            "ticket": manifest["ticket"],
            "description": manifest["description"] or f"Engagement {manifest['environment']} read-only para {manifest['domain']}",
            "validFrom": start_s,
            "expiresAt": end_s,
        },
        "spec": {
            "defaultAction": "deny",
            "targets": [
                {
                    "id": (f"{manifest['name']}-target" if index == 0 else f"{manifest['name']}-target-{index}")[:64],
                    "type": "domain",
                    "value": value,
                    "ports": list(manifest["ports"]),
                }
                for index, value in enumerate([manifest["domain"], *manifest.get("extra_domains", [])])
            ],
            "deny": deny,
            "window": {"start": start_s, "end": end_s},
            "limits": manifest["limits"],
            "credentials": [],
            "forbiddenActions": [
                "destructive_write", "denial_of_service", "persistence",
                "lateral_movement", "data_exfiltration", "credential_harvesting", "evasion",
            ],
            "approvers": [manifest["approver"]],
            "redirects": {"maxHops": 0, "revalidate": True},
        },
    }


def _approval_path_match(path):
    if path.endswith("/*"):
        return "prefix", path[:-1]
    return "exact", path


def build_approval_rules(manifest):
    rules = [{
        "id": "allow-read-http",
        "action": "allow",
        "match": {"type": "http_method", "values": ["GET", "HEAD", "OPTIONS"]},
        "reason": "engagement read-only: autoaprovacao de HTTP GET/HEAD/OPTIONS dentro da politica assinada",
        "risk": "low",
    }]
    for index, path in enumerate(manifest["deny_paths"]):
        match_type, value = _approval_path_match(path)
        rules.append({
            "id": f"deny-engagement-path-{index}",
            "action": "deny",
            "match": {"type": "http_path_prefix" if match_type == "prefix" else "http_path_exact", "values": [value]},
            "reason": "deny_path do engagement",
            "risk": "critical",
        })
    return {"apiVersion": APPROVAL_RULES_SCHEMA, "kind": "ApprovalPolicy", "rules": rules}


def _load_or_create_key(key_dir, key_id):
    key_dir = Path(key_dir).expanduser()
    key_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(key_dir, 0o700)
    except OSError:
        pass
    key_path = key_dir / "signing.key"
    key_id_path = key_dir / "key_id.txt"
    if key_path.exists():
        private_key = Ed25519PrivateKey.from_private_bytes(key_path.read_bytes())
        stored_id = key_id_path.read_text(encoding="utf-8").strip() if key_id_path.exists() else key_id
        return private_key, stored_id
    private_key = Ed25519PrivateKey.generate()
    key_path.write_bytes(private_key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    ))
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    if not key_id_path.exists():
        key_id_path.write_text(key_id + "\n", encoding="utf-8")
        try:
            os.chmod(key_id_path, 0o600)
        except OSError:
            pass
    return private_key, key_id


def prepare_engagement(manifest, output_dir, *, key_dir=None, now=None, control_dir=None):
    output_dir = Path(output_dir).expanduser()
    output_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(output_dir, 0o700)
    except OSError:
        pass
    key_dir = Path(key_dir).expanduser() if key_dir else output_dir / "keys"
    today = _now_utc(now).strftime("%Y%m%d")
    key_id = f"{manifest['name']}-{today}"
    private_key, key_id = _load_or_create_key(key_dir, key_id)
    raw_policy = build_policy_document(manifest, now=now)
    try:
        signed = scope_policy.sign_policy(
            raw_policy, private_key=private_key, key_id=key_id, approved_by=manifest["approver"],
            approved_at=_fmt(_window(manifest, now)[0]),
        )
    except scope_policy.ScopePolicyError as exc:
        raise EngagementError(str(exc)) from exc
    public_raw = private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    trusted = {"keys": {key_id: base64.b64encode(public_raw).decode("ascii")}}
    policy_path = output_dir / "signed-policy.yaml"
    trusted_path = output_dir / "trusted_keys.json"
    approval_path = output_dir / "approval-rules.json"
    summary_path = output_dir / "engagement-summary.json"
    policy_text = yaml.safe_dump(signed, sort_keys=False)
    policy_path.write_text(policy_text, encoding="utf-8")
    trusted_text = json.dumps(trusted, indent=2, sort_keys=True) + "\n"
    trusted_path.write_text(trusted_text, encoding="utf-8")
    rules = build_approval_rules(manifest)
    approval_text = json.dumps(rules, indent=2, sort_keys=True) + "\n"
    approval_path.write_text(approval_text, encoding="utf-8")
    for item in (policy_path, trusted_path, approval_path):
        try:
            os.chmod(item, 0o644)
        except OSError:
            pass
    start, end = _window(manifest, now)
    summary = {
        "schema_version": "artex.engagement-summary/v1",
        "name": manifest["name"],
        "project": manifest["project"],
        "environment": manifest["environment"],
        "domain": manifest["domain"],
        "extra_domains": manifest.get("extra_domains", []),
        "ports": manifest["ports"],
        "methods": manifest["methods"],
        "deny_paths": manifest["deny_paths"],
        "owner": manifest["owner"],
        "approver": manifest["approver"],
        "ticket": manifest["ticket"],
        "window_start": _fmt(start),
        "window_end": _fmt(end),
        "window_minutes": manifest["window_minutes"],
        "auto_approve_read_only": True,
        "policy_path": str(policy_path),
        "trusted_keys_path": str(trusted_path),
        "approval_rules_path": str(approval_path),
        "policy_sha256": "sha256:" + hashlib.sha256(policy_text.encode("utf-8")).hexdigest(),
        "approval_rules_sha256": "sha256:" + hashlib.sha256(approval_text.encode("utf-8")).hexdigest(),
        "key_id": key_id,
    }
    if control_dir is not None:
        control_dir = Path(control_dir).expanduser()
        control_dir.mkdir(parents=True, exist_ok=True)
        target = control_dir / "approval-rules.json"
        target.write_text(approval_text, encoding="utf-8")
        try:
            os.chmod(target, 0o644)
        except OSError:
            pass
        summary["control_approval_rules_path"] = str(target)
        summary["control_env"] = {
            "ARTEX_APPROVAL_RULES_FILE": "/app/control/approval-rules.json",
            "ARTEX_CONTROL_POLICY_TRUSTED_KEYS": json.dumps(trusted, sort_keys=True, separators=(",", ":")),
        }
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    try:
        os.chmod(summary_path, 0o644)
    except OSError:
        pass
    summary["summary_path"] = str(summary_path)
    return summary
