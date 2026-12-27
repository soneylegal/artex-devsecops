import hashlib
import json
import re
import secrets
from pathlib import Path

ROUTES_PATH = Path(__file__).resolve().parents[2] / "engine" / "control" / "routes_v0.7.2.json"
TOKEN_PREFIX = "artx_svc_"
ROLE_NAMES = ("admin", "operator", "approver", "auditor")
ALL_PERMISSIONS = frozenset(
    {
        "tasks:read",
        "tasks:write",
        "approvals:read",
        "approvals:decide",
        "audit:read",
        "admin:read",
        "admin:write",
        "control:admin",
        "self:read",
        "session:self",
    }
)
ROLE_PERMISSIONS = {
    "admin": ALL_PERMISSIONS,
    "operator": frozenset(
        {"tasks:read", "tasks:write", "approvals:read", "self:read", "session:self"}
    ),
    "approver": frozenset(
        {
            "tasks:read",
            "approvals:read",
            "approvals:decide",
            "audit:read",
            "self:read",
            "session:self",
        }
    ),
    "auditor": frozenset(
        {"tasks:read", "approvals:read", "audit:read", "self:read", "session:self"}
    ),
}
PUBLIC_PERMISSION = "public"
ADMIN_PREFIXES = (
    "/api/settings",
    "/api/llm",
    "/api/logs",
    "/api/mcp",
    "/api/notify",
    "/api/chat-bridges",
    "/api/agents",
    "/api/triggers",
    "/api/tools",
    "/api/skills",
    "/api/proxy-pool",
    "/api/sync/scopesentry",
    "/api/traffic/rewrite-rules",
    "/api/traffic/hooks",
    "/api/traffic/retention",
    "/api/gc",
)
TASK_READ_PREFIXES = (
    "/api/tasks",
    "/api/task-",
    "/api/exploration",
    "/api/assets",
    "/api/companies",
    "/api/report",
    "/api/stats",
    "/api/commands",
    "/api/workspace",
    "/api/chat",
    "/api/conversations",
    "/api/skill-gaps",
    "/api/tokens",
    "/api/traffic",
    "/api/active",
    "/api/visibility",
)
_CONTROL_ROUTE_RE = re.compile(r"^/control/(?:me|tokens(?:/[^/]+/(?:rotate|revoke))?|users(?:/[^/]+/role)?|tasks(?:/[^/]+(?:/(?:summary|findings|report))?)?|approvals(?:/[^/]+(?:/decide)?)?|kill-switch|policy/evaluate|budgets/(?:status|limits|reset|reserve|projects/assign)|evidence/(?:executions|findings(?:/[^/]+(?:/(?:evidence|verify|status|mapping))?)?|baselines(?:/[^/]+)?|bundle|gc|export)|notify/(?:channels(?:/[^/]+(?:/(?:enable|disable))?)?|integrations(?:/[^/]+(?:/(?:enable|disable))?)?|outbox(?:/[^/]+/retry)?|dispatch|sweep|sync|links(?:/[^/]+(?:/refresh)?)?)|metrics|observability/alerts|usage/(?:summary|daily)|gateway/usage|scans(?:/[^/]+(?:/(?:report|export))?)?|audit/(?:verify|query|export)|health)$")
_ROUTES_CACHE = None
_MATCHERS_CACHE = None


class PolicyError(Exception):
    pass


def _route_regex(pattern: str) -> re.Pattern:
    segments = pattern.split("/")
    parts = []
    for segment in segments:
        if segment.startswith("{") and segment.endswith("...}"):
            parts.append(".*")
        elif segment.startswith("{") and segment.endswith("}"):
            parts.append("[^/]+")
        else:
            parts.append(re.escape(segment))
    body = "/".join(parts)
    if pattern.endswith("/") and pattern != "/":
        return re.compile("^" + body + ".*$")
    return re.compile("^" + body + "$")


def load_routes(path: Path | str | None = None) -> dict:
    global _ROUTES_CACHE
    if path is None and _ROUTES_CACHE is not None:
        return _ROUTES_CACHE
    route_path = Path(path) if path else ROUTES_PATH
    data = json.loads(route_path.read_text(encoding="utf-8"))
    routes = data.get("routes")
    if not isinstance(routes, list) or not routes:
        raise PolicyError("route inventory is empty or invalid")
    data["_compiled"] = [
        (entry["method"], entry["path"], _route_regex(entry["path"]))
        for entry in routes
    ]
    if path is None:
        _ROUTES_CACHE = data
    return data


def _specificity(pattern: str) -> tuple[int, int, int]:
    segments = pattern.split("/")
    literals = sum(1 for segment in segments if not segment.startswith("{"))
    variable = sum(1 for segment in segments if segment.endswith("...}"))
    return (literals, len(segments), -variable)


def match_route(method: str, path: str, routes_data: dict | None = None):
    method = method.upper()
    data = routes_data or load_routes()
    candidates = []
    for route_method, route_path, regex in data["_compiled"]:
        if not (route_method == method or (route_method == "GET" and method == "HEAD")):
            continue
        if regex.match(path):
            candidates.append((_specificity(route_path), route_method, route_path))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    _, route_method, route_path = candidates[0]
    return {"method": route_method, "path": route_path}


def classify_route(method: str, pattern: str) -> str | None:
    method = method.upper()
    readonly = method in ("GET", "HEAD")
    if method == "GET" and pattern in ("/api/health", "/api/ready"):
        return PUBLIC_PERMISSION
    if method == "GET" and pattern == "/api/auth/status":
        return PUBLIC_PERMISSION
    if method == "POST" and pattern in ("/api/auth/init", "/api/auth/login"):
        return PUBLIC_PERMISSION
    if method == "POST" and pattern in ("/api/auth/logout", "/api/auth/change-password"):
        return "session:self"
    if method in ("GET", "HEAD") and pattern == "/api/me":
        return "self:read"
    if pattern.startswith("/api/auth/"):
        return None
    if method in ("GET", "HEAD") and pattern == "/api/audit":
        return "audit:read"
    if pattern.startswith("/api/tasks/") and "/credentials" in pattern:
        return "admin:read" if readonly else "admin:write"
    if (
        pattern.startswith("/api/intercept/")
        or pattern.startswith("/api/asset-intercept/")
        or pattern.startswith("/api/target-gate/")
    ):
        return "approvals:read" if readonly else "approvals:decide"
    if "/intercept-rules" in pattern:
        return "approvals:read" if readonly else "approvals:decide"
    if "/scope" in pattern and not readonly:
        return "approvals:decide"
    if pattern.startswith("/api/tasks/") and pattern.endswith("/target-pins/{pid}/revoke") and not readonly:
        return "approvals:decide"
    for prefix in ADMIN_PREFIXES:
        if pattern == prefix or pattern.startswith(prefix + "/"):
            return "admin:read" if readonly else "admin:write"
    if pattern.startswith("/api/traffic/rewrite-rules") or pattern.startswith("/api/traffic/hooks"):
        return "admin:read" if readonly else "admin:write"
    for prefix in TASK_READ_PREFIXES:
        if pattern == prefix or pattern.startswith(prefix + "/") or (prefix.endswith("-") and pattern.startswith(prefix)):
            return "tasks:read" if readonly else "tasks:write"
    if pattern.startswith("/api/"):
        return "admin:read" if readonly else "admin:write"
    return None


def classify_inventory(routes_data: dict | None = None) -> dict:
    data = routes_data or load_routes()
    classified = {}
    unclassified = []
    for entry in data["routes"]:
        key = (entry["method"], entry["path"])
        permission = classify_route(entry["method"], entry["path"])
        if permission is None:
            unclassified.append(key)
        classified[key] = permission
    if unclassified:
        raise PolicyError(f"unclassified panel routes: {unclassified[:5]}")
    return classified


def permission_for_panel_request(method: str, path: str) -> tuple[str | None, str | None]:
    route = match_route(method, path)
    if route is None:
        return None, None
    return classify_route(route["method"], route["path"]), route["path"]


def classify_control_request(method: str, path: str) -> str | None:
    method = method.upper()
    if method == "GET" and path == "/control/health":
        return PUBLIC_PERMISSION
    if method in ("GET", "HEAD") and path == "/control/me":
        return "self:read"
    if method in ("GET", "HEAD") and path in (
        "/control/audit/verify",
        "/control/audit/query",
        "/control/audit/export",
    ):
        return "audit:read"
    if path == "/control/tokens" and method in ("GET", "POST"):
        return "control:admin"
    if re.match(r"^/control/tokens/[^/]+/(rotate|revoke)$", path) and method == "POST":
        return "control:admin"
    if path == "/control/users" and method in ("GET", "POST"):
        return "control:admin"
    if re.match(r"^/control/users/[^/]+/role$", path) and method in ("PUT", "POST"):
        return "control:admin"
    if path == "/control/tasks" and method in ("GET", "HEAD"):
        return "tasks:read"
    if re.match(r"^/control/tasks/[^/]+/(summary|findings|report)$", path) and method in ("GET", "HEAD"):
        return "tasks:read"
    if path == "/control/approvals" and method in ("GET", "HEAD"):
        return "approvals:read"
    if path == "/control/approvals" and method == "POST":
        return "tasks:write"
    if re.match(r"^/control/approvals/[^/]+$", path) and method in ("GET", "HEAD"):
        return "approvals:read"
    if re.match(r"^/control/approvals/[^/]+/decide$", path) and method == "POST":
        return "approvals:decide"
    if path == "/control/kill-switch" and method in ("GET", "HEAD"):
        return "approvals:read"
    if path == "/control/kill-switch" and method == "POST":
        return "approvals:decide"
    if path == "/control/policy/evaluate" and method == "POST":
        return "approvals:read"
    if path == "/control/budgets/status" and method in ("GET", "HEAD"):
        return "tasks:read"
    if path == "/control/budgets/limits" and method == "POST":
        return "control:admin"
    if path == "/control/budgets/reset" and method == "POST":
        return "control:admin"
    if path == "/control/budgets/projects/assign" and method == "POST":
        return "control:admin"
    if path == "/control/budgets/reserve" and method == "POST":
        return "control:admin"
    if path == "/control/evidence/executions" and method == "POST":
        return "tasks:write"
    if path == "/control/evidence/findings" and method in ("GET", "HEAD"):
        return "tasks:read"
    if path == "/control/evidence/findings" and method == "POST":
        return "tasks:write"
    if re.match(r"^/control/evidence/findings/[^/]+$", path) and method in ("GET", "HEAD"):
        return "tasks:read"
    if re.match(r"^/control/evidence/findings/[^/]+/evidence$", path) and method == "POST":
        return "tasks:write"
    if re.match(r"^/control/evidence/findings/[^/]+/verify$", path) and method == "POST":
        return "approvals:decide"
    if re.match(r"^/control/evidence/findings/[^/]+/status$", path) and method == "POST":
        return "approvals:decide"
    if re.match(r"^/control/evidence/findings/[^/]+/mapping$", path) and method == "POST":
        return "tasks:write"
    if path == "/control/evidence/baselines" and method in ("GET", "HEAD"):
        return "tasks:read"
    if path == "/control/evidence/baselines" and method == "POST":
        return "tasks:write"
    if re.match(r"^/control/evidence/baselines/[^/]+$", path) and method in ("GET", "HEAD"):
        return "tasks:read"
    if path == "/control/evidence/bundle" and method in ("GET", "HEAD"):
        return "tasks:read"
    if path == "/control/evidence/gc" and method == "POST":
        return "control:admin"
    if path == "/control/scans" and method == "POST":
        return "tasks:write"
    if re.match(r"^/control/scans/[^/]+(?:/(?:report|export))?$", path) and method in ("GET", "HEAD"):
        return "tasks:read"
    if path == "/control/evidence/export" and method in ("GET", "HEAD"):
        return "tasks:read"
    if path in ("/control/notify/channels", "/control/notify/integrations") and method in ("GET", "HEAD", "POST"):
        return "control:admin"
    if re.match(r"^/control/notify/(?:channels|integrations)/[^/]+(?:/(?:enable|disable))?$", path) and method in ("GET", "HEAD", "POST"):
        return "control:admin"
    if path == "/control/notify/outbox" and method in ("GET", "HEAD"):
        return "control:admin"
    if re.match(r"^/control/notify/outbox/[^/]+/retry$", path) and method == "POST":
        return "control:admin"
    if path in ("/control/notify/dispatch", "/control/notify/sweep", "/control/notify/sync") and method == "POST":
        return "control:admin"
    if path == "/control/notify/links" and method in ("GET", "HEAD"):
        return "tasks:read"
    if re.match(r"^/control/notify/links/[^/]+$", path) and method in ("GET", "HEAD"):
        return "tasks:read"
    if re.match(r"^/control/notify/links/[^/]+/refresh$", path) and method == "POST":
        return "control:admin"
    if path == "/control/metrics" and method in ("GET", "HEAD"):
        return "audit:read"
    if path == "/control/observability/alerts" and method in ("GET", "HEAD"):
        return "audit:read"
    if path in ("/control/usage/summary", "/control/usage/daily") and method in ("GET", "HEAD"):
        return "tasks:read"
    if path == "/control/gateway/usage" and method == "POST":
        return "tasks:write"
    return None


def role_permissions(role: str) -> frozenset:
    if role not in ROLE_PERMISSIONS:
        raise PolicyError(f"unknown role: {role}")
    return ROLE_PERMISSIONS[role]


def validate_role(role: str) -> str:
    if role not in ROLE_PERMISSIONS:
        raise PolicyError(f"unknown role: {role}")
    return role


def validate_scopes(role: str, scopes) -> list[str]:
    validate_role(role)
    if not isinstance(scopes, list) or not scopes:
        raise PolicyError("service tokens require an explicit non-empty scope list")
    cleaned = []
    allowed = ROLE_PERMISSIONS[role]
    for scope in scopes:
        if not isinstance(scope, str) or not scope:
            raise PolicyError("scopes must be non-empty strings")
        if scope not in allowed:
            raise PolicyError(f"scope {scope!r} is not allowed for role {role}")
        if scope not in cleaned:
            cleaned.append(scope)
    return sorted(cleaned)


def principal_permissions(role: str, scopes=None) -> frozenset:
    allowed = role_permissions(role)
    if scopes is None:
        return allowed
    return frozenset(scope for scope in scopes if scope in allowed)


def is_allowed(role: str, scopes, permission: str) -> bool:
    if permission == PUBLIC_PERMISSION:
        return True
    return permission in principal_permissions(role, scopes)


def generate_service_token() -> tuple[str, str, str]:
    token_id = secrets.token_hex(8)
    secret = secrets.token_urlsafe(32)
    raw = f"{TOKEN_PREFIX}{token_id}_{secret}"
    prefix = f"{TOKEN_PREFIX}{token_id}_{secret[:4]}"
    return token_id, raw, prefix


def parse_service_token(raw: str) -> tuple[str, str] | None:
    if not isinstance(raw, str) or not raw.startswith(TOKEN_PREFIX):
        return None
    remainder = raw[len(TOKEN_PREFIX):]
    if "_" not in remainder:
        return None
    token_id, secret = remainder.split("_", 1)
    if not re.fullmatch(r"[0-9a-f]{16}", token_id):
        return None
    if len(secret) < 24:
        return None
    return token_id, secret


def hash_service_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()
