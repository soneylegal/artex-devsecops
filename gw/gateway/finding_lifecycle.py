import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

FINGERPRINT_VERSION = "artex.finding-fingerprint/v1"
RECIPE_SCHEMA = "artex.verification-recipe/v1"
BASELINE_SCHEMA = "artex.finding-baseline/v1"
FINGERPRINT_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
CLASS_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,127}$")
FINDING_STATUSES = ("open", "confirmed", "fixed", "risk_accepted")
RETEST_OUTCOMES = ("fixed", "still_reproducible", "cannot_confirm")
TRANSITIONS = {
    "open": {"open", "confirmed", "fixed", "risk_accepted"},
    "confirmed": {"open", "confirmed", "fixed", "risk_accepted"},
    "risk_accepted": {"open", "confirmed", "risk_accepted", "fixed"},
    "fixed": {"open"},
}
TITLE_CLASS_MAP = {
    "unauthenticated health endpoint discloses service information": "artex/health-disclosure",
    "administrative console accessible without authentication": "artex/admin-exposure",
}
CHECK_CLASS_MAP = {
    "health_disclosure": "artex/health-disclosure",
    "admin_exposure": "artex/admin-exposure",
}
MAX_RISK_DAYS = 366
MAX_RISK_COMPENSATION = 2048


class LifecycleError(Exception):
    pass


def canonical_json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def sha256_json(value):
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def utc_now():
    return datetime.now(timezone.utc)


def iso(value):
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    return value


def normalize_target_origin(value):
    if not isinstance(value, str) or not value or len(value) > 2048:
        return ""
    if any(ord(ch) < 33 or ord(ch) == 127 for ch in value) or "\\" in value:
        return ""
    try:
        parsed = urlsplit(value)
    except ValueError:
        return ""
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https") or parsed.username or parsed.password or not parsed.hostname:
        return ""
    host = parsed.hostname.lower().rstrip(".")
    try:
        port = parsed.port
    except ValueError:
        return ""
    default = 443 if scheme == "https" else 80
    netloc = f"[{host}]" if ":" in host else host
    if port and port != default:
        netloc = f"{netloc}:{port}"
    return f"{scheme}://{netloc}"


def normalize_endpoint(value):
    if not isinstance(value, str):
        return ""
    text = value.split("#", 1)[0].split("?", 1)[0].strip()
    if not text or len(text) > 1024:
        return ""
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text) or "\\" in text:
        return ""
    if not text.startswith("/"):
        text = "/" + text
    text = re.sub(r"/{2,}", "/", text)
    parts = []
    for part in text.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            return ""
        parts.append(part)
    return "/" + "/".join(parts) if parts else "/"


def normalize_method(value):
    if not isinstance(value, str) or not value.strip():
        return "GET"
    method = value.strip().upper()
    return method if re.fullmatch(r"[A-Z]{1,16}", method) else "GET"


def normalize_token(value, pattern=r"[a-z0-9._:/-]+", limit=128):
    if not isinstance(value, str):
        return ""
    text = value.strip().lower()
    if not text or len(text) > limit or not re.fullmatch(pattern, text):
        return ""
    return text


def normalize_class(finding=None, *, explicit=None, title=""):
    value = explicit
    if not value and isinstance(finding, dict):
        value = finding.get("rule_id") or finding.get("class") or finding.get("check")
    if isinstance(value, str) and value.strip():
        text = value.strip().lower()
        text = CHECK_CLASS_MAP.get(text, text)
        if CLASS_RE.match(text):
            return text
    title_norm = " ".join(str(title or (finding or {}).get("title", "")).lower().split())
    if title_norm in TITLE_CLASS_MAP:
        return TITLE_CLASS_MAP[title_norm]
    return "artex/finding"


def normalize_parameter(value):
    if value is None:
        return ""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        value = str(value)
    if not isinstance(value, str):
        return ""
    text = value.strip().lower()
    text = re.sub(r"\s+", " ", text)
    return text[:256]


def normalize_asset(value):
    if value is None:
        return ""
    if not isinstance(value, str):
        return ""
    text = value.strip().lower()
    text = re.sub(r"\s+", "-", text)
    if not re.fullmatch(r"[a-z0-9._/-]{1,256}", text):
        return ""
    return text


def fingerprint_basis(
    finding=None,
    *,
    target_origin="",
    finding_class=None,
    endpoint="",
    method="GET",
    parameter="",
    asset="",
    title="",
):
    finding = finding if isinstance(finding, dict) else {}
    target = normalize_target_origin(target_origin or finding.get("target_url") or finding.get("target") or "")
    cls = normalize_class(finding, explicit=finding_class, title=title or finding.get("title", ""))
    path = normalize_endpoint(endpoint or finding.get("path") or finding.get("endpoint") or "")
    verb = normalize_method(method or finding.get("method") or "GET")
    param = normalize_parameter(parameter if parameter not in (None, "") else finding.get("parameter"))
    asset_value = normalize_asset(asset if asset not in (None, "") else finding.get("asset"))
    basis = {
        "schema": FINGERPRINT_VERSION,
        "target_origin": target,
        "class": cls,
        "endpoint": path,
        "method": verb,
        "parameter": param,
        "asset": asset_value,
    }
    if not target and not path:
        basis["title_fallback"] = " ".join(str(title or finding.get("title", "")).lower().split())[:256]
    return basis


def canonical_fingerprint(finding=None, **kwargs):
    return "sha256:" + sha256_json(fingerprint_basis(finding, **kwargs))


def valid_fingerprint(value):
    return isinstance(value, str) and bool(FINGERPRINT_RE.match(value))


def build_recipe(
    *,
    finding_class,
    target_origin,
    endpoint,
    method="GET",
    parameter="",
    asset="",
    expected_http_status=200,
):
    cls = normalize_class(explicit=finding_class)
    target = normalize_target_origin(target_origin)
    path = normalize_endpoint(endpoint)
    verb = normalize_method(method)
    if not target or not path or verb not in ("GET", "HEAD"):
        raise LifecycleError("verification recipe requires target, endpoint and GET/HEAD method")
    status = expected_http_status if isinstance(expected_http_status, int) and not isinstance(expected_http_status, bool) and 100 <= expected_http_status <= 599 else 200
    return {
        "schema": RECIPE_SCHEMA,
        "fingerprint_version": FINGERPRINT_VERSION,
        "kind": "http_probe",
        "finding_class": cls,
        "target_origin": target,
        "endpoint": path,
        "method": verb,
        "parameter": normalize_parameter(parameter),
        "asset": normalize_asset(asset),
        "expected_http_status": status,
    }


def validate_recipe(recipe):
    if not isinstance(recipe, dict):
        raise LifecycleError("verification recipe missing")
    if recipe.get("schema") != RECIPE_SCHEMA or recipe.get("kind") != "http_probe":
        raise LifecycleError("unsupported verification recipe")
    target = normalize_target_origin(recipe.get("target_origin"))
    endpoint = normalize_endpoint(recipe.get("endpoint"))
    method = normalize_method(recipe.get("method"))
    if not target or not endpoint or method not in ("GET", "HEAD"):
        raise LifecycleError("invalid verification recipe")
    return {
        "schema": RECIPE_SCHEMA,
        "fingerprint_version": FINGERPRINT_VERSION,
        "kind": "http_probe",
        "finding_class": normalize_class(explicit=recipe.get("finding_class")),
        "target_origin": target,
        "endpoint": endpoint,
        "method": method,
        "parameter": normalize_parameter(recipe.get("parameter")),
        "asset": normalize_asset(recipe.get("asset")),
        "expected_http_status": recipe.get("expected_http_status") if isinstance(recipe.get("expected_http_status"), int) and not isinstance(recipe.get("expected_http_status"), bool) else 200,
    }


def validate_status_transition(current, target, *, evidence_id=None, risk=None):
    if target not in FINDING_STATUSES:
        raise LifecycleError("invalid finding status")
    if current not in FINDING_STATUSES:
        current = "open"
    if target not in TRANSITIONS.get(current, set()):
        raise LifecycleError(f"invalid status transition: {current} -> {target}")
    if target == "fixed":
        if evidence_id is None:
            raise LifecycleError("fixed status requires verified retest evidence")
    if target == "risk_accepted":
        if not isinstance(risk, dict) or not risk.get("owner") or not risk.get("justification") or not risk.get("compensation") or not risk.get("expires_at"):
            raise LifecycleError("risk acceptance requires owner, justification, compensation and expires_at")
    return True


def validate_risk_acceptance(owner, justification, expires_at, compensation=None, *, now=None):
    now = now or utc_now()
    if not isinstance(owner, str) or not owner.strip() or len(owner.strip()) > 128:
        raise LifecycleError("risk owner is required")
    if not isinstance(justification, str) or not justification.strip() or len(justification.strip()) > 2048:
        raise LifecycleError("risk justification is required")
    if not isinstance(compensation, str) or not compensation.strip() or len(compensation.strip()) > MAX_RISK_COMPENSATION:
        raise LifecycleError("risk compensation is required")
    if not isinstance(expires_at, str) or not expires_at.strip():
        raise LifecycleError("risk expires_at is required")
    try:
        text = expires_at.strip()
        parsed = datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith("Z") else text)
    except ValueError as exc:
        raise LifecycleError("risk expires_at must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise LifecycleError("risk expires_at must include timezone")
    parsed = parsed.astimezone(timezone.utc)
    if parsed <= now:
        raise LifecycleError("risk expires_at must be in the future")
    if parsed > now + timedelta(days=MAX_RISK_DAYS):
        raise LifecycleError("risk expires_at exceeds maximum acceptance window")
    return {
        "owner": owner.strip(),
        "justification": justification.strip(),
        "compensation": compensation.strip(),
        "expires_at": iso(parsed),
    }


def risk_is_active(risk, *, now=None):
    if not isinstance(risk, dict) or not risk.get("owner") or not risk.get("justification") or not risk.get("expires_at"):
        return False
    now = now or utc_now()
    try:
        text = str(risk["expires_at"])
        expires = datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith("Z") else text)
    except ValueError:
        return False
    if expires.tzinfo is None:
        return False
    return expires.astimezone(timezone.utc) > now


def effective_finding_status(stored_status, risk=None, *, now=None):
    status = stored_status if stored_status in FINDING_STATUSES else "open"
    if status == "risk_accepted" and not risk_is_active(risk, now=now):
        return "open"
    return status


def compare_baseline_items(baseline_items, current_items):
    base_map = {item["canonical_fingerprint"]: item for item in baseline_items or [] if isinstance(item, dict) and item.get("canonical_fingerprint")}
    current_map = {}
    for item in current_items or []:
        if isinstance(item, dict) and item.get("canonical_fingerprint"):
            current_map[item["canonical_fingerprint"]] = item
    new_items, known_items, reopened_items, resolved_items = [], [], [], []
    for fp, current in current_map.items():
        if fp not in base_map:
            new_items.append({"finding_id": str(current.get("finding_id", "")), "canonical_fingerprint": fp, "status": current.get("status", "")})
            continue
        base = base_map[fp]
        base_status = base.get("status") or ""
        current_status = current.get("status") or ""
        if (base_status == "fixed" and current_status != "fixed") or int(current.get("reopened_count") or 0) > int(base.get("reopened_count") or 0):
            reopened_items.append({"finding_id": str(current.get("finding_id", "")), "canonical_fingerprint": fp, "status": current_status})
        elif current_status == "fixed" and base_status != "fixed":
            resolved_items.append({"finding_id": str(current.get("finding_id", "")), "canonical_fingerprint": fp, "status": "fixed"})
        else:
            known_items.append({"finding_id": str(current.get("finding_id", "")), "canonical_fingerprint": fp, "status": current_status})
    for fp, item in base_map.items():
        if fp not in current_map:
            resolved_items.append({"finding_id": str(item.get("finding_id", "")), "canonical_fingerprint": fp, "status": "resolved"})
    return {
        "new": new_items,
        "known": known_items,
        "reopened": reopened_items,
        "resolved": resolved_items,
        "counts": {
            "new": len(new_items),
            "known": len(known_items),
            "reopened": len(reopened_items),
            "resolved": len(resolved_items),
        },
    }


def retest_exit_code(outcome, findings, fail_on, gate_fn):
    if outcome == "fixed":
        return 0
    if outcome == "still_reproducible":
        return 3 if gate_fn(findings, fail_on) else 0
    return 1
