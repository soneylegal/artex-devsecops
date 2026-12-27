import base64
import hashlib
import ipaddress
import json
import math
import re
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

API_VERSION = "artex.security/v1"
KIND = "ScopePolicy"
SCHEMA_PATH = Path(__file__).resolve().parents[2] / "schemas" / "artex-scope.schema.json"
NAT64_WKP = ipaddress.ip_network("64:ff9b::/96")
SIX_TO_FOUR = ipaddress.ip_network("2002::/16")

HARD_DENIED_V4 = tuple(
    ipaddress.ip_network(value)
    for value in (
        "0.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "168.63.129.16/32",
    )
)
HARD_DENIED_V6 = tuple(
    ipaddress.ip_network(value)
    for value in (
        "::/128",
        "::1/128",
        "fe80::/10",
        "fd00:ec2::254/128",
        "fd20:ce::254/128",
        "ff00::/8",
    )
)
PRIVATE_NETS = tuple(
    ipaddress.ip_network(value)
    for value in (
        "10.0.0.0/8",
        "100.64.0.0/10",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "fc00::/7",
    )
)
FORBIDDEN_ACTIONS = {
    "destructive_write",
    "denial_of_service",
    "persistence",
    "lateral_movement",
    "data_exfiltration",
    "credential_harvesting",
    "evasion",
}
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_METHOD_RE = re.compile(r"^[A-Z][A-Z0-9-]{0,15}$")
_CREDENTIAL_REF_RE = re.compile(r"^(vault|env|secret)://[A-Za-z0-9._/-]+$")


class ScopePolicyError(Exception):
    """Base error for scope policy parsing, validation or evaluation."""


class SchemaValidationError(ScopePolicyError):
    """Raised when a policy document violates the JSON Schema."""


class SignatureError(ScopePolicyError):
    """Raised when approval digest/signature verification fails."""


class PolicyTimeError(ScopePolicyError):
    """Raised when a policy is outside its validity or execution window."""


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    reason: str
    target_id: str | None = None
    deny_id: str | None = None


def _nfc(value: str) -> str:
    return unicodedata.normalize("NFC", value)


def _require_mapping(value, field: str) -> dict:
    if not isinstance(value, dict):
        raise ScopePolicyError(f"{field} must be an object")
    return value


def _check_keys(mapping: dict, required: tuple[str, ...], optional: tuple[str, ...], field: str) -> None:
    missing = [key for key in required if key not in mapping]
    if missing:
        raise ScopePolicyError(f"{field}: missing required field(s): {', '.join(missing)}")
    unknown = sorted(set(mapping) - set(required) - set(optional))
    if unknown:
        raise ScopePolicyError(f"{field}: unknown field(s): {', '.join(unknown)}")


def _require_string(value, field: str, max_length: int | None = None) -> str:
    if not isinstance(value, str):
        raise ScopePolicyError(f"{field} must be a string")
    cleaned = _nfc(value.strip())
    if not cleaned:
        raise ScopePolicyError(f"{field} must not be empty")
    if max_length is not None and len(cleaned) > max_length:
        raise ScopePolicyError(f"{field} exceeds {max_length} characters")
    return cleaned


def _require_int(value, field: str, minimum: int | None = None, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ScopePolicyError(f"{field} must be an integer")
    if minimum is not None and value < minimum:
        raise ScopePolicyError(f"{field} must be >= {minimum}")
    if maximum is not None and value > maximum:
        raise ScopePolicyError(f"{field} must be <= {maximum}")
    return value


def _require_number(value, field: str, minimum: float | None = None, exclusive_minimum: float | None = None) -> int | float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ScopePolicyError(f"{field} must be a number")
    if isinstance(value, float) and not math.isfinite(value):
        raise ScopePolicyError(f"{field} must be finite")
    if minimum is not None and value < minimum:
        raise ScopePolicyError(f"{field} must be >= {minimum}")
    if exclusive_minimum is not None and value <= exclusive_minimum:
        raise ScopePolicyError(f"{field} must be > {exclusive_minimum}")
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return value


def _normalize_timestamp(value, field: str) -> str:
    raw = _require_string(value, field)
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00") if raw.endswith("Z") else raw)
    except ValueError as exc:
        raise ScopePolicyError(f"{field} must be an RFC3339 date-time") from exc
    if parsed.tzinfo is None:
        raise ScopePolicyError(f"{field} must include a timezone")
    parsed = parsed.astimezone(timezone.utc)
    if parsed.microsecond:
        return parsed.isoformat(timespec="microseconds").replace("+00:00", "Z")
    return parsed.isoformat(timespec="seconds").replace("+00:00", "Z")


def _parse_timestamp(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _normalize_slug(value, field: str) -> str:
    cleaned = _require_string(value, field)
    if not _SLUG_RE.match(cleaned):
        raise ScopePolicyError(f"{field} must match ^[a-z0-9][a-z0-9._-]{{0,63}}$")
    return cleaned


def normalize_hostname(value, field: str = "host", *, wildcard: bool = False) -> str:
    raw = _require_string(value, field)
    prefix = ""
    if raw.startswith("*."):
        if not wildcard:
            raise ScopePolicyError(f"{field}: wildcard not allowed here")
        prefix = "*."
        raw = raw[2:]
    elif "*" in raw:
        raise ScopePolicyError(f"{field}: invalid wildcard; use *.example.test")
    host = raw.rstrip(".")
    if not host or host.startswith(".") or ".." in host:
        raise ScopePolicyError(f"{field}: invalid hostname")
    if host.startswith("[") or "]" in host:
        raise ScopePolicyError(f"{field}: brackets are not allowed in domain names")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ScopePolicyError(f"{field}: IP literal must use type ip or cidr")
    try:
        import idna
    except ImportError as exc:
        raise ScopePolicyError("idna dependency is required to normalize hostnames") from exc
    try:
        ascii_host = idna.encode(host, uts46=True).decode("ascii").lower()
    except Exception as exc:
        raise ScopePolicyError(f"{field}: invalid IDNA hostname: {exc}") from exc
    if len(ascii_host) > 253:
        raise ScopePolicyError(f"{field}: hostname exceeds 253 characters")
    for label in ascii_host.split("."):
        if not (1 <= len(label) <= 63) or label.startswith("-") or label.endswith("-"):
            raise ScopePolicyError(f"{field}: invalid DNS label in hostname")
        if not re.match(r"^[a-z0-9-]+$", label):
            raise ScopePolicyError(f"{field}: invalid characters in hostname")
    return prefix + ascii_host


def _normalize_ip(value, field: str):
    raw = _require_string(value, field)
    try:
        addr = ipaddress.ip_address(raw.strip("[]"))
    except ValueError as exc:
        raise ScopePolicyError(f"{field}: invalid IP address") from exc
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _normalize_cidr(value, field: str):
    raw = _require_string(value, field)
    try:
        return ipaddress.ip_network(raw, strict=True)
    except ValueError as exc:
        raise ScopePolicyError(f"{field}: invalid CIDR (network address required): {exc}") from exc


def embedded_ipv4(addr):
    addr = ipaddress.ip_address(addr) if isinstance(addr, str) else addr
    if isinstance(addr, ipaddress.IPv4Address):
        return addr
    if addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    if addr in NAT64_WKP:
        return ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    if addr in SIX_TO_FOUR:
        return ipaddress.IPv4Address((int(addr) >> 80) & 0xFFFFFFFF)
    return None


def _ip_forms(addr) -> set:
    forms = {addr}
    v4 = embedded_ipv4(addr)
    if v4 is not None:
        forms.add(v4)
    return forms


def is_hard_denied_ip(addr) -> bool:
    addr = ipaddress.ip_address(addr) if isinstance(addr, str) else addr
    forms = _ip_forms(addr)
    for form in forms:
        if isinstance(form, ipaddress.IPv4Address):
            if any(form in network for network in HARD_DENIED_V4):
                return True
        else:
            if any(form in network for network in HARD_DENIED_V6):
                return True
    return False


def is_private_ip(addr) -> bool:
    addr = ipaddress.ip_address(addr) if isinstance(addr, str) else addr
    for form in _ip_forms(addr):
        for network in PRIVATE_NETS:
            if form.version == network.version and form in network:
                return True
    return False


def normalize_path_pattern(value, field: str = "path") -> str:
    raw = _require_string(value, field, max_length=1024)
    if not raw.startswith("/"):
        raise ScopePolicyError(f"{field} must start with /")
    if "?" in raw or "#" in raw:
        raise ScopePolicyError(f"{field} must not contain query or fragment")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch in " \t\\" for ch in raw):
        raise ScopePolicyError(f"{field} contains forbidden characters")
    if ".." in raw.split("/"):
        raise ScopePolicyError(f"{field} must not contain '..' segments")
    if raw.endswith("/*"):
        prefix = raw[:-2]
        if "*" in prefix:
            raise ScopePolicyError(f"{field}: wildcard only allowed as trailing /*")
        return raw
    if "*" in raw:
        raise ScopePolicyError(f"{field}: wildcard only allowed as trailing /*")
    return raw


def _normalize_methods(values, field: str) -> list[str]:
    if not isinstance(values, list) or not values:
        raise ScopePolicyError(f"{field} must be a non-empty array")
    methods = []
    for index, raw in enumerate(values):
        method = _require_string(raw, f"{field}[{index}]").upper()
        if not _METHOD_RE.match(method):
            raise ScopePolicyError(f"{field}[{index}] is not a valid HTTP method")
        methods.append(method)
    if len(set(methods)) != len(methods):
        raise ScopePolicyError(f"{field} must not contain duplicates")
    return sorted(methods)


def _normalize_ports(values, field: str) -> list[int]:
    if not isinstance(values, list) or not values:
        raise ScopePolicyError(f"{field} must be a non-empty array")
    ports = [_require_int(raw, f"{field}[{index}]", 1, 65535) for index, raw in enumerate(values)]
    if len(set(ports)) != len(ports):
        raise ScopePolicyError(f"{field} must not contain duplicates")
    return sorted(ports)


def _normalize_paths(values, field: str) -> list[str]:
    if not isinstance(values, list) or not values:
        raise ScopePolicyError(f"{field} must be a non-empty array")
    paths = [normalize_path_pattern(raw, f"{field}[{index}]") for index, raw in enumerate(values)]
    if len(set(paths)) != len(paths):
        raise ScopePolicyError(f"{field} must not contain duplicates")
    return sorted(paths)


def _normalize_method_value(value, field: str) -> str:
    method = _require_string(value, field).upper()
    if not _METHOD_RE.match(method):
        raise ScopePolicyError(f"{field} is not a valid HTTP method")
    return method


def normalize_policy(doc: dict) -> dict:
    doc = _require_mapping(doc, "policy")
    _check_keys(doc, ("apiVersion", "kind", "metadata", "spec"), ("approval",), "policy")
    if doc["apiVersion"] != API_VERSION:
        raise ScopePolicyError(f"apiVersion must be {API_VERSION}")
    if doc["kind"] != KIND:
        raise ScopePolicyError(f"kind must be {KIND}")

    metadata = _require_mapping(doc["metadata"], "metadata")
    _check_keys(
        metadata,
        ("name", "project", "owner", "ticket", "validFrom", "expiresAt"),
        ("description",),
        "metadata",
    )
    valid_from = _normalize_timestamp(metadata["validFrom"], "metadata.validFrom")
    expires_at = _normalize_timestamp(metadata["expiresAt"], "metadata.expiresAt")
    if _parse_timestamp(valid_from) >= _parse_timestamp(expires_at):
        raise ScopePolicyError("metadata.validFrom must be earlier than metadata.expiresAt")
    normalized_metadata = {
        "name": _normalize_slug(metadata["name"], "metadata.name"),
        "project": _require_string(metadata["project"], "metadata.project", 512),
        "owner": _require_string(metadata["owner"], "metadata.owner", 512),
        "ticket": _require_string(metadata["ticket"], "metadata.ticket", 512),
        "validFrom": valid_from,
        "expiresAt": expires_at,
    }
    if "description" in metadata:
        description = metadata["description"]
        if not isinstance(description, str) or len(_nfc(description)) > 1024:
            raise ScopePolicyError("metadata.description must be a string up to 1024 characters")
        normalized_metadata["description"] = _nfc(description)

    spec = _require_mapping(doc["spec"], "spec")
    _check_keys(
        spec,
        ("defaultAction", "targets", "window", "limits", "approvers", "forbiddenActions", "redirects"),
        ("deny", "credentials"),
        "spec",
    )
    if spec["defaultAction"] != "deny":
        raise ScopePolicyError("spec.defaultAction must be deny")

    targets_raw = spec["targets"]
    if not isinstance(targets_raw, list) or not targets_raw:
        raise ScopePolicyError("spec.targets must be a non-empty array")
    targets = []
    seen_ids = set()
    for index, raw in enumerate(targets_raw):
        field = f"spec.targets[{index}]"
        target = _require_mapping(raw, field)
        _check_keys(target, ("id", "type", "value", "ports"), ("paths", "methods"), field)
        target_id = _normalize_slug(target["id"], f"{field}.id")
        if target_id in seen_ids:
            raise ScopePolicyError(f"duplicate target id: {target_id}")
        seen_ids.add(target_id)
        target_type = target["type"]
        if target_type not in ("ip", "cidr", "domain", "wildcard_domain"):
            raise ScopePolicyError(f"{field}.type is invalid")
        if target_type == "ip":
            normalized_value = str(_normalize_ip(target["value"], f"{field}.value"))
        elif target_type == "cidr":
            normalized_value = str(_normalize_cidr(target["value"], f"{field}.value"))
        elif target_type == "domain":
            normalized_value = normalize_hostname(target["value"], f"{field}.value")
        else:
            normalized_value = normalize_hostname(target["value"], f"{field}.value", wildcard=True)
            if not normalized_value.startswith("*."):
                raise ScopePolicyError(f"{field}.value must start with *. for wildcard_domain")
        entry = {
            "id": target_id,
            "type": target_type,
            "value": normalized_value,
            "ports": _normalize_ports(target["ports"], f"{field}.ports"),
        }
        if "paths" in target:
            entry["paths"] = _normalize_paths(target["paths"], f"{field}.paths")
        if "methods" in target:
            entry["methods"] = _normalize_methods(target["methods"], f"{field}.methods")
        if "paths" in entry and "methods" not in entry:
            raise ScopePolicyError(f"{field}: paths requires methods")
        targets.append(entry)
    targets.sort(key=lambda item: item["id"])

    normalized_deny = []
    deny_raw = spec.get("deny", [])
    if not isinstance(deny_raw, list):
        raise ScopePolicyError("spec.deny must be an array")
    seen_deny_ids = set()
    for index, raw in enumerate(deny_raw):
        field = f"spec.deny[{index}]"
        rule = _require_mapping(raw, field)
        _check_keys(rule, ("type", "value"), ("id", "ports", "paths", "methods", "reason"), field)
        rule_type = rule["type"]
        if rule_type not in ("ip", "cidr", "domain", "wildcard_domain", "domain_suffix", "path", "port"):
            raise ScopePolicyError(f"{field}.type is invalid")
        entry = {"type": rule_type}
        if "id" in rule:
            rule_id = _normalize_slug(rule["id"], f"{field}.id")
            if rule_id in seen_deny_ids:
                raise ScopePolicyError(f"duplicate deny id: {rule_id}")
            seen_deny_ids.add(rule_id)
            entry["id"] = rule_id
        if rule_type == "port":
            entry["value"] = _require_int(rule["value"], f"{field}.value", 1, 65535)
        else:
            if rule_type == "ip":
                entry["value"] = str(_normalize_ip(rule["value"], f"{field}.value"))
            elif rule_type == "cidr":
                entry["value"] = str(_normalize_cidr(rule["value"], f"{field}.value"))
            elif rule_type == "domain":
                entry["value"] = normalize_hostname(rule["value"], f"{field}.value")
            elif rule_type == "wildcard_domain":
                entry["value"] = normalize_hostname(rule["value"], f"{field}.value", wildcard=True)
                if not entry["value"].startswith("*."):
                    raise ScopePolicyError(f"{field}.value must start with *. for wildcard_domain")
            elif rule_type == "domain_suffix":
                entry["value"] = normalize_hostname(rule["value"], f"{field}.value")
            else:
                entry["value"] = normalize_path_pattern(rule["value"], f"{field}.value")
        if "ports" in rule:
            entry["ports"] = _normalize_ports(rule["ports"], f"{field}.ports")
        if "paths" in rule:
            entry["paths"] = _normalize_paths(rule["paths"], f"{field}.paths")
        if "methods" in rule:
            entry["methods"] = _normalize_methods(rule["methods"], f"{field}.methods")
        if "reason" in rule:
            reason = rule["reason"]
            if not isinstance(reason, str) or len(_nfc(reason)) > 512:
                raise ScopePolicyError(f"{field}.reason must be a string up to 512 characters")
            entry["reason"] = _nfc(reason)
        normalized_deny.append(entry)
    normalized_deny.sort(key=lambda item: canonical_json(item))

    window = _require_mapping(spec["window"], "spec.window")
    _check_keys(window, ("start", "end"), (), "spec.window")
    window_start = _normalize_timestamp(window["start"], "spec.window.start")
    window_end = _normalize_timestamp(window["end"], "spec.window.end")
    if _parse_timestamp(window_start) >= _parse_timestamp(window_end):
        raise ScopePolicyError("spec.window.start must be earlier than spec.window.end")
    if _parse_timestamp(window_start) < _parse_timestamp(valid_from) or _parse_timestamp(window_end) > _parse_timestamp(expires_at):
        raise ScopePolicyError("spec.window must be contained in metadata validity")
    normalized_window = {"start": window_start, "end": window_end}

    limits = _require_mapping(spec["limits"], "spec.limits")
    _check_keys(
        limits,
        ("requestsPerSecond", "maxConcurrent", "maxRequestBodyBytes", "budgets"),
        (),
        "spec.limits",
    )
    budgets = _require_mapping(limits["budgets"], "spec.limits.budgets")
    _check_keys(budgets, ("tokens", "turns", "costUsd", "wallClockSeconds"), (), "spec.limits.budgets")
    normalized_limits = {
        "requestsPerSecond": _require_number(limits["requestsPerSecond"], "spec.limits.requestsPerSecond", exclusive_minimum=0),
        "maxConcurrent": _require_int(limits["maxConcurrent"], "spec.limits.maxConcurrent", 1, 1024),
        "maxRequestBodyBytes": _require_int(limits["maxRequestBodyBytes"], "spec.limits.maxRequestBodyBytes", 1, 1073741824),
        "budgets": {
            "tokens": _require_int(budgets["tokens"], "spec.limits.budgets.tokens", 1),
            "turns": _require_int(budgets["turns"], "spec.limits.budgets.turns", 1),
            "costUsd": _require_number(budgets["costUsd"], "spec.limits.budgets.costUsd", minimum=0),
            "wallClockSeconds": _require_int(budgets["wallClockSeconds"], "spec.limits.budgets.wallClockSeconds", 1),
        },
    }
    if normalized_limits["requestsPerSecond"] > 1000:
        raise ScopePolicyError("spec.limits.requestsPerSecond must be <= 1000")
    if normalized_limits["requestsPerSecond"] <= 0:
        raise ScopePolicyError("spec.limits.requestsPerSecond must be > 0")

    credentials = []
    credentials_raw = spec.get("credentials", [])
    if not isinstance(credentials_raw, list):
        raise ScopePolicyError("spec.credentials must be an array")
    seen_credential_names = set()
    for index, raw in enumerate(credentials_raw):
        field = f"spec.credentials[{index}]"
        credential = _require_mapping(raw, field)
        _check_keys(credential, ("name", "ref"), (), field)
        name = _normalize_slug(credential["name"], f"{field}.name")
        if name in seen_credential_names:
            raise ScopePolicyError(f"duplicate credential name: {name}")
        seen_credential_names.add(name)
        ref = _require_string(credential["ref"], f"{field}.ref", 512)
        if not _CREDENTIAL_REF_RE.match(ref):
            raise ScopePolicyError(f"{field}.ref must use vault://, env:// or secret:// without inline secret")
        credentials.append({"name": name, "ref": ref})
    credentials.sort(key=lambda item: (item["name"], item["ref"]))

    forbidden_raw = spec["forbiddenActions"]
    if not isinstance(forbidden_raw, list):
        raise ScopePolicyError("spec.forbiddenActions must be an array")
    forbidden = []
    for index, raw in enumerate(forbidden_raw):
        action = _require_string(raw, f"spec.forbiddenActions[{index}]")
        if action not in FORBIDDEN_ACTIONS:
            raise ScopePolicyError(f"spec.forbiddenActions[{index}] is invalid")
        forbidden.append(action)
    if len(set(forbidden)) != len(forbidden):
        raise ScopePolicyError("spec.forbiddenActions must not contain duplicates")
    forbidden.sort()

    approvers_raw = spec["approvers"]
    if not isinstance(approvers_raw, list) or not approvers_raw:
        raise ScopePolicyError("spec.approvers must be a non-empty array")
    approvers = [_require_string(raw, f"spec.approvers[{index}]", 512) for index, raw in enumerate(approvers_raw)]
    if len(set(approvers)) != len(approvers):
        raise ScopePolicyError("spec.approvers must not contain duplicates")
    approvers.sort()

    redirects = _require_mapping(spec["redirects"], "spec.redirects")
    _check_keys(redirects, ("maxHops", "revalidate"), (), "spec.redirects")
    max_hops = _require_int(redirects["maxHops"], "spec.redirects.maxHops", 0, 10)
    if redirects["revalidate"] is not True:
        raise ScopePolicyError("spec.redirects.revalidate must be true")

    normalized_spec = {
        "defaultAction": "deny",
        "targets": targets,
        "deny": normalized_deny,
        "window": normalized_window,
        "limits": normalized_limits,
        "credentials": credentials,
        "forbiddenActions": forbidden,
        "approvers": approvers,
        "redirects": {"maxHops": max_hops, "revalidate": True},
    }
    return {
        "apiVersion": API_VERSION,
        "kind": KIND,
        "metadata": normalized_metadata,
        "spec": normalized_spec,
    }


def _canonical_value(value):
    if isinstance(value, dict):
        return {str(key): _canonical_value(item) for key, item in sorted(value.items())}
    if isinstance(value, (list, tuple)):
        return [_canonical_value(item) for item in value]
    if isinstance(value, str):
        return _nfc(value)
    if value is None or isinstance(value, bool) or isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ScopePolicyError("non-finite float cannot be canonicalized")
        return value
    raise ScopePolicyError(f"unsupported canonical value: {type(value).__name__}")


def canonical_json(value) -> str:
    return json.dumps(
        _canonical_value(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def canonical_policy_bytes(doc: dict) -> bytes:
    return canonical_json(normalize_policy(doc)).encode("utf-8")


def policy_digest(doc: dict) -> str:
    return "sha256:" + hashlib.sha256(canonical_policy_bytes(doc)).hexdigest()


def _signing_payload(body: dict, approved_by: str, approved_at: str, digest: str, key_id: str) -> bytes:
    return canonical_json(
        {
            "approval": {
                "approvedBy": approved_by,
                "approvedAt": approved_at,
                "digest": digest,
                "signature": {"algorithm": "ed25519", "keyId": key_id},
            },
            "policy": body,
        }
    ).encode("utf-8")


def sign_policy(
    doc: dict,
    *,
    private_key,
    key_id: str,
    approved_by: str,
    approved_at=None,
) -> dict:
    validate_schema(doc)
    body = normalize_policy(doc)
    digest = "sha256:" + hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
    approver = _require_string(approved_by, "approval.approvedBy", 512)
    key_id_norm = _require_string(key_id, "approval.signature.keyId", 512)
    if approved_at is None:
        approved_dt = datetime.now(timezone.utc)
        approved_at_norm = approved_dt.isoformat(timespec="seconds").replace("+00:00", "Z")
    else:
        approved_at_norm = _normalize_timestamp(approved_at, "approval.approvedAt")
    payload = _signing_payload(body, approver, approved_at_norm, digest, key_id_norm)
    signature = private_key.sign(payload)
    if len(signature) != 64:
        raise SignatureError("unexpected Ed25519 signature length")
    signed = dict(body)
    signed["approval"] = {
        "approvedBy": approver,
        "approvedAt": approved_at_norm,
        "digest": digest,
        "signature": {
            "algorithm": "ed25519",
            "keyId": key_id_norm,
            "value": base64.b64encode(signature).decode("ascii"),
        },
    }
    return signed


def _coerce_now(now) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if isinstance(now, datetime):
        if now.tzinfo is None:
            raise PolicyTimeError("now must be timezone-aware")
        return now.astimezone(timezone.utc)
    if isinstance(now, str):
        return _parse_timestamp(_normalize_timestamp(now, "now"))
    raise PolicyTimeError("now must be a datetime or RFC3339 string")


def _verify_approval(doc: dict, body: dict, trusted_keys: dict) -> None:
    approval = _require_mapping(doc.get("approval"), "approval")
    _check_keys(approval, ("approvedBy", "approvedAt", "digest", "signature"), (), "approval")
    signature = _require_mapping(approval["signature"], "approval.signature")
    _check_keys(signature, ("algorithm", "keyId", "value"), (), "approval.signature")
    if signature["algorithm"] != "ed25519":
        raise SignatureError("approval.signature.algorithm must be ed25519")
    if not isinstance(approval["digest"], str) or not re.match(r"^sha256:[0-9a-f]{64}$", approval["digest"]):
        raise SignatureError("approval.digest must match sha256:<64 hex>")
    approver = _require_string(approval["approvedBy"], "approval.approvedBy", 512)
    approved_at = _normalize_timestamp(approval["approvedAt"], "approval.approvedAt")
    key_id = _require_string(signature["keyId"], "approval.signature.keyId", 512)
    expected_digest = "sha256:" + hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
    if approval["digest"] != expected_digest:
        raise SignatureError("policy digest does not match approval.digest")
    key = trusted_keys.get(key_id)
    if key is None:
        raise SignatureError(f"unknown approval keyId: {key_id}")
    try:
        sig_bytes = base64.b64decode(signature["value"], validate=True)
    except Exception as exc:
        raise SignatureError("approval.signature.value is not valid base64") from exc
    if len(sig_bytes) != 64:
        raise SignatureError("approval.signature.value must decode to 64 bytes")
    payload = _signing_payload(body, approver, approved_at, approval["digest"], key_id)
    try:
        key.verify(sig_bytes, payload)
    except Exception as exc:
        raise SignatureError("policy signature verification failed") from exc


def _check_time(doc: dict, now) -> None:
    now_dt = _coerce_now(now)
    metadata = doc["metadata"]
    valid_from = _parse_timestamp(metadata["validFrom"])
    expires_at = _parse_timestamp(metadata["expiresAt"])
    if now_dt < valid_from:
        raise PolicyTimeError("policy is not valid yet (metadata.validFrom)")
    if now_dt > expires_at:
        raise PolicyTimeError("policy is expired (metadata.expiresAt)")
    window = doc["spec"]["window"]
    start = _parse_timestamp(window["start"])
    end = _parse_timestamp(window["end"])
    if now_dt < start:
        raise PolicyTimeError("execution window has not started")
    if now_dt > end:
        raise PolicyTimeError("execution window has ended")


def verify_policy(
    doc: dict,
    *,
    trusted_keys: dict | None = None,
    now=None,
    require_signature: bool = True,
    check_time: bool = True,
    schema_check: bool = True,
) -> dict:
    if schema_check:
        validate_schema(doc)
    body = normalize_policy(doc)
    if check_time:
        _check_time(body, now)
    if "approval" in doc and doc["approval"] is not None:
        _verify_approval(doc, body, trusted_keys or {})
    elif require_signature:
        raise SignatureError("policy approval/signature is required")
    return body


def validate_schema(doc: dict) -> None:
    try:
        import jsonschema
    except ImportError as exc:
        raise ScopePolicyError("jsonschema dependency is required for schema validation") from exc
    try:
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ScopePolicyError(f"cannot read schema {SCHEMA_PATH}: {exc}") from exc
    validator = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
    errors = sorted(validator.iter_errors(doc), key=lambda item: list(item.path))
    if errors:
        details = []
        for error in errors[:5]:
            location = "/".join(str(part) for part in error.path) or "<root>"
            details.append(f"{location}: {error.message}")
        raise SchemaValidationError("; ".join(details))


def load_policy_file(
    path,
    *,
    trusted_keys: dict | None = None,
    require_signature: bool = False,
    now=None,
    check_time: bool = True,
    schema_check: bool = True,
) -> dict:
    try:
        import yaml
    except ImportError as exc:
        raise ScopePolicyError("PyYAML dependency is required to load YAML policies") from exc

    class UniqueKeyLoader(yaml.SafeLoader):
        pass

    def construct_mapping(loader, node, deep=False):
        mapping = {}
        for key_node, value_node in node.value:
            key = loader.construct_object(key_node, deep=deep)
            if key in mapping:
                raise ScopePolicyError(f"duplicate YAML key: {key}")
            mapping[key] = loader.construct_object(value_node, deep=deep)
        return mapping

    UniqueKeyLoader.add_constructor(
        yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, construct_mapping
    )
    try:
        doc = yaml.load(Path(path).read_text(encoding="utf-8"), Loader=UniqueKeyLoader)
    except ScopePolicyError:
        raise
    except Exception as exc:
        raise ScopePolicyError(f"cannot parse YAML policy: {exc}") from exc
    return verify_policy(
        doc,
        trusted_keys=trusted_keys,
        now=now,
        require_signature=require_signature,
        check_time=check_time,
        schema_check=schema_check,
    )


def _normalize_request_host(host: str):
    if not isinstance(host, str):
        raise ScopePolicyError("host must be a string")
    raw = _nfc(host.strip())
    if not raw:
        raise ScopePolicyError("host must not be empty")
    bracketed = raw.startswith("[") and raw.endswith("]")
    if bracketed:
        raw = raw[1:-1]
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        hostname = normalize_hostname(raw, "request.host")
        return hostname, None, set()
    normalized = addr.ipv4_mapped if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None else addr
    return str(normalized), normalized, _ip_forms(normalized)


def normalize_request_path(path: str) -> str:
    if not isinstance(path, str):
        raise ScopePolicyError("request path must be a string")
    raw = _nfc(path.split("#", 1)[0].split("?", 1)[0])
    if not raw.startswith("/"):
        raise ScopePolicyError("request path must start with /")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch in " \t\\" for ch in raw):
        raise ScopePolicyError("request path contains forbidden characters")
    if ".." in raw.split("/"):
        raise ScopePolicyError("request path must not contain '..' segments")
    return raw


def _path_matches(pattern: str, path: str) -> bool:
    if pattern.endswith("/*"):
        prefix = pattern[:-2]
        if prefix == "":
            return path.startswith("/")
        return path.startswith(prefix + "/")
    return path == pattern


def _wildcard_matches(pattern: str, hostname: str) -> bool:
    if not pattern.startswith("*."):
        return False
    suffix = pattern[2:]
    return hostname.endswith("." + suffix) and hostname != suffix


def _selector_matches(rule_type: str, value, hostname: str, ips: set) -> bool:
    if rule_type == "ip":
        target = ipaddress.ip_address(value)
        return any(form == target for form in ips)
    if rule_type == "cidr":
        network = ipaddress.ip_network(value, strict=True)
        return any(form.version == network.version and form in network for form in ips)
    if rule_type == "domain":
        return hostname == value
    if rule_type == "wildcard_domain":
        return _wildcard_matches(value, hostname)
    if rule_type == "domain_suffix":
        return hostname == value or hostname.endswith("." + value)
    if rule_type == "path":
        return value
    if rule_type == "port":
        return value
    raise ScopePolicyError(f"unsupported selector type: {rule_type}")


def _constraints_match(rule: dict, port: int, path: str | None, method: str | None) -> bool:
    if "ports" in rule and port not in rule["ports"]:
        return False
    if "paths" in rule:
        if path is None or not any(_path_matches(pattern, path) for pattern in rule["paths"]):
            return False
    if "methods" in rule:
        if method is None or method not in rule["methods"]:
            return False
    return True


def _deny_matches(rule: dict, hostname: str, ips: set, port: int, path: str | None, method: str | None) -> bool:
    if not _constraints_match(rule, port, path, method):
        return False
    rule_type = rule["type"]
    if rule_type == "path":
        return path is not None and _path_matches(rule["value"], path)
    if rule_type == "port":
        return port == rule["value"]
    return _selector_matches(rule_type, rule["value"], hostname, ips)


def _target_matches(target: dict, hostname: str, ips: set, port: int, path: str | None, method: str | None) -> bool:
    if port not in target["ports"]:
        return False
    if "paths" in target:
        if path is None or not any(_path_matches(pattern, path) for pattern in target["paths"]):
            return False
    if "methods" in target:
        if method is None or method not in target["methods"]:
            return False
    return _selector_matches(target["type"], target["value"], hostname, ips)


def _normalize_resolved_ips(resolved_ips) -> list:
    if resolved_ips is None:
        return []
    addrs = []
    for raw in resolved_ips:
        addr = ipaddress.ip_address(str(raw).strip("[]"))
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        addrs.append(addr)
    return addrs


def _addr_covered_by_target(addr, target: dict) -> bool:
    forms = _ip_forms(addr)
    if target["type"] == "ip":
        wanted = ipaddress.ip_address(target["value"])
        return any(form == wanted for form in forms)
    if target["type"] == "cidr":
        network = ipaddress.ip_network(target["value"], strict=True)
        return any(form.version == network.version and form in network for form in forms)
    return False


def evaluate_policy(
    doc: dict,
    *,
    host: str,
    port: int,
    path: str | None = None,
    method: str | None = None,
    resolved_ips=None,
) -> PolicyDecision:
    body = doc if doc.get("apiVersion") is None else normalize_policy(doc)
    port = _require_int(port, "port", 1, 65535)
    hostname, ip_addr, ips = _normalize_request_host(host)
    resolved_addrs = _normalize_resolved_ips(resolved_ips)
    addresses = []
    if ip_addr is not None:
        addresses.append(ip_addr)
    addresses.extend(resolved_addrs)
    if resolved_ips is not None and ip_addr is None and not resolved_addrs:
        return PolicyDecision(False, "resolve_empty")
    for addr in addresses:
        if is_hard_denied_ip(addr):
            return PolicyDecision(False, "hard_deny_special_ip")
        ips |= _ip_forms(addr)
    private_addrs = [addr for addr in addresses if is_private_ip(addr)]
    path_norm = normalize_request_path(path) if path is not None else None
    method_norm = _normalize_method_value(method, "method") if method is not None else None
    for rule in body["spec"]["deny"]:
        if _deny_matches(rule, hostname, ips, port, path_norm, method_norm):
            return PolicyDecision(False, f"deny:{rule.get('id', rule['type'])}", deny_id=rule.get("id"))
    for target in body["spec"]["targets"]:
        if not _target_matches(target, hostname, ips, port, path_norm, method_norm):
            continue
        if target["type"] in ("ip", "cidr"):
            if addresses and not all(_addr_covered_by_target(addr, target) for addr in addresses):
                continue
        elif private_addrs:
            covered = False
            for other in body["spec"]["targets"]:
                if other["type"] not in ("ip", "cidr"):
                    continue
                if port not in other["ports"]:
                    continue
                if "paths" in other and (path_norm is None or not any(_path_matches(p, path_norm) for p in other["paths"])):
                    continue
                if "methods" in other and (method_norm is None or method_norm not in other["methods"]):
                    continue
                if all(_addr_covered_by_target(addr, other) for addr in addresses):
                    covered = True
                    break
            if not covered:
                continue
        return PolicyDecision(True, f"allow:{target['id']}", target_id=target["id"])
    return PolicyDecision(False, "default_deny")
