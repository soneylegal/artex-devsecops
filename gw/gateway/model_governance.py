import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import ssl
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from gateway import config, redaction

PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
PROJECT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
TASK_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/\-]{0,127}$")
CLASS_RE = re.compile(r"^[a-z][a-z0-9_\-]{1,31}$")
PROVIDERS = frozenset({"deepseek", "openai", "ollama", "vllm"})
DEFAULT_CLASS_ORDER = ("public", "internal", "confidential", "restricted", "sensitive")
DEFAULT_CLASS_ALLOWED = ("public", "internal")
SENSITIVE_CLASSES = frozenset({"confidential", "restricted", "sensitive"})
DEFAULT_TIMEOUT = 300
DEFAULT_HEALTH_COOLDOWN = 15.0
DEFAULT_AUTH_CACHE_TTL = 5.0
SCHEMA = "artex.model-governance/v1"


class GovernanceError(Exception):
    def __init__(self, status, kind, message):
        super().__init__(message)
        self.status = status
        self.kind = kind
        self.message = message


class ConfigError(GovernanceError):
    def __init__(self, message="gateway model configuration is invalid"):
        super().__init__(503, "gateway_config_error", message)


class AuthError(GovernanceError):
    def __init__(self, status=401, kind="gateway_auth_required", message="gateway authentication failed"):
        super().__init__(status, kind, message)


class RouteDenied(GovernanceError):
    def __init__(self, message="no approved model route for this data classification"):
        super().__init__(403, "no_approved_route", message)


class ModelNotFound(GovernanceError):
    def __init__(self, message="requested model is not configured"):
        super().__init__(404, "model_not_found", message)


class BudgetDenied(GovernanceError):
    def __init__(self, message="task or project budget is hard stopped", reason="budget_exhausted"):
        super().__init__(429, "budget_exhausted", message)
        self.reason = reason


class ControlUnavailable(GovernanceError):
    def __init__(self, message="model governance control plane is unavailable"):
        super().__init__(503, "gateway_control_unavailable", message)


def env_bool(env, name, default=False):
    raw = env.get(name)
    if raw is None:
        return default
    return str(raw).strip().lower() in ("1", "true", "yes", "on")


def env_float(env, name, default):
    try:
        return float(env.get(name, default))
    except (TypeError, ValueError):
        return float(default)


def _clean_project(value):
    if value in (None, ""):
        return ""
    text = str(value).strip()
    if not PROJECT_RE.match(text):
        raise GovernanceError(400, "invalid_project", "invalid project identifier")
    return text


def _clean_task(value):
    if value in (None, ""):
        return ""
    text = str(value).strip()
    if not TASK_RE.match(text):
        raise GovernanceError(400, "invalid_task_id", "invalid task identifier")
    return text


def _clean_class(value):
    if value in (None, ""):
        return ""
    text = str(value).strip().lower()
    if not CLASS_RE.match(text):
        raise GovernanceError(400, "invalid_classification", "invalid data classification")
    return text


def _clean_model(value):
    text = str(value or "").strip()
    if not text:
        return ""
    if len(text) > 128 or not MODEL_RE.match(text):
        raise ConfigError("invalid model identifier")
    return text


def _validate_base_url(value):
    parsed = urlsplit(str(value or "").strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ConfigError("profile base_url must be an http/https URL")
    if parsed.username or parsed.password:
        raise ConfigError("profile base_url must not contain credentials")
    if parsed.query or parsed.fragment:
        raise ConfigError("profile base_url must not contain query or fragment")
    try:
        parsed.port
    except ValueError as exc:
        raise ConfigError("profile base_url has an invalid port") from exc
    return str(value).strip().rstrip("/")


@dataclass(frozen=True)
class Profile:
    name: str
    provider: str
    base_url: str
    model: str
    models: tuple = ()
    api_key_file: str = ""
    local: bool = False
    approved: bool = True
    allowed_classifications: frozenset = field(default_factory=lambda: frozenset(DEFAULT_CLASS_ALLOWED))
    priority: int = 100
    timeout: int = DEFAULT_TIMEOUT
    health_path: str = "/models"
    price_input_per_m: float = 0.27
    price_output_per_m: float = 1.10
    enabled: bool = True
    requires_key: bool = True

    def accepts_model(self, model):
        if not model:
            return True
        return model == self.model or model in self.models

    def read_key(self):
        if not self.api_key_file:
            return ""
        try:
            return Path(self.api_key_file).read_text(encoding="utf-8").strip()
        except OSError:
            return ""

    def key_sources_configured(self):
        return bool(self.api_key_file)

    def health_url(self):
        base = urlsplit(self.base_url)
        path = self.health_path if self.health_path.startswith("/") else "/" + self.health_path
        base_path = base.path.rstrip("/")
        if base_path.endswith("/v1") and path.startswith("/v1/"):
            path = path[3:]
        return f"{base.scheme}://{base.netloc}{base_path}{path}"

    def chat_url_path(self, raw_path):
        parsed = urlsplit(raw_path)
        path = parsed.path or "/"
        if path == "/v1":
            path = "/"
        elif path.startswith("/v1/"):
            path = path[3:]
        base_path = urlsplit(self.base_url).path.rstrip("/")
        target = base_path + path
        if parsed.query:
            target += "?" + parsed.query
        return target

    def to_public(self):
        return {
            "name": self.name,
            "provider": self.provider,
            "model": self.model,
            "models": list(self.models),
            "local": self.local,
            "approved": self.approved,
            "allowed_classifications": sorted(self.allowed_classifications),
            "priority": self.priority,
            "enabled": self.enabled,
            "requires_key": self.requires_key,
            "key_configured": bool(self.read_key()) if self.requires_key else True,
        }


def _profile_from_dict(data, *, legacy=False):
    if not isinstance(data, dict):
        raise ConfigError("profile must be an object")
    name = str(data.get("name") or "").strip()
    if not PROFILE_NAME_RE.match(name):
        raise ConfigError("invalid profile name")
    provider = str(data.get("provider") or ("deepseek" if legacy else "")).strip().lower()
    if provider not in PROVIDERS:
        raise ConfigError("unsupported profile provider")
    defaults = {
        "deepseek": "https://api.deepseek.com/v1",
        "openai": "https://api.openai.com/v1",
        "ollama": "http://ollama:11434/v1",
        "vllm": "http://vllm:8000/v1",
    }
    base_url = _validate_base_url(data.get("base_url") or (config.DEEPSEEK_API_BASE if legacy else defaults[provider]))
    model = str(data.get("model") or (config.DEEPSEEK_MODEL if legacy else "")).strip()
    if not model or not MODEL_RE.match(model):
        raise ConfigError("profile model is invalid")
    raw_models = data.get("models")
    models = []
    if raw_models is not None:
        if not isinstance(raw_models, list):
            raise ConfigError("profile models must be a list")
        for item in raw_models:
            cleaned = _clean_model(item)
            if cleaned and cleaned not in models:
                models.append(cleaned)
    if model not in models:
        models.insert(0, model)
    local = bool(data.get("local", False))
    approved = bool(data.get("approved", True))
    raw_classes = data.get("allowed_classifications")
    if raw_classes is None:
        allowed = frozenset(DEFAULT_CLASS_ORDER if local else DEFAULT_CLASS_ALLOWED)
    else:
        if not isinstance(raw_classes, list) or not raw_classes:
            raise ConfigError("profile allowed_classifications must be a non-empty list")
        allowed = frozenset(_clean_class(item) for item in raw_classes if _clean_class(item))
    api_key_file = str(data.get("api_key_file") or "").strip()
    if legacy:
        api_key_file = config.DEEPSEEK_API_KEY_FILE
    requires_key = bool(data.get("requires_key", (not local) or bool(api_key_file)))
    if not local and not api_key_file and requires_key:
        raise ConfigError("remote profile requires api_key_file")
    if local and not api_key_file:
        requires_key = False
    try:
        priority = int(data.get("priority", 100))
        timeout = int(data.get("timeout", DEFAULT_TIMEOUT))
    except (TypeError, ValueError) as exc:
        raise ConfigError("profile priority/timeout must be integers") from exc
    if timeout < 1 or timeout > 3600:
        raise ConfigError("profile timeout must be between 1 and 3600 seconds")
    health_path = str(data.get("health_path") or "/models")
    if not health_path.startswith("/") or len(health_path) > 128:
        raise ConfigError("profile health_path must start with /")
    try:
        price_in = max(float(data.get("price_input_per_m", 0.27)), 0.0)
        price_out = max(float(data.get("price_output_per_m", 1.10)), 0.0)
    except (TypeError, ValueError) as exc:
        raise ConfigError("profile prices must be numbers") from exc
    return Profile(
        name=name,
        provider=provider,
        base_url=base_url,
        model=model,
        models=tuple(models),
        api_key_file=api_key_file,
        local=local,
        approved=approved,
        allowed_classifications=allowed,
        priority=priority,
        timeout=timeout,
        health_path=health_path,
        price_input_per_m=price_in,
        price_output_per_m=price_out,
        enabled=bool(data.get("enabled", True)),
        requires_key=bool(requires_key),
    )


def _read_json_env(env, inline_name, file_name):
    file_path = (env.get(file_name) or "").strip()
    if file_path:
        try:
            raw = Path(file_path).read_text(encoding="utf-8")
        except OSError as exc:
            raise ConfigError(f"cannot read {file_name}") from exc
        try:
            return json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ConfigError(f"{file_name} contains invalid JSON") from exc
    inline = (env.get(inline_name) or "").strip()
    if not inline:
        return None
    try:
        return json.loads(inline)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"{inline_name} contains invalid JSON") from exc


def load_profiles(env=None):
    env = os.environ if env is None else env
    data = _read_json_env(env, "ARTEX_GATEWAY_PROFILES", "ARTEX_GATEWAY_PROFILES_FILE")
    if data is None:
        legacy = _profile_from_dict({
            "name": "deepseek-default",
            "provider": "deepseek",
            "base_url": config.DEEPSEEK_API_BASE,
            "model": config.DEEPSEEK_MODEL,
            "local": False,
            "approved": True,
            "allowed_classifications": list(DEFAULT_CLASS_ALLOWED),
            "priority": 100,
            "timeout": config.UPSTREAM_TIMEOUT,
            "price_input_per_m": _price_env(env, "INPUT"),
            "price_output_per_m": _price_env(env, "OUTPUT"),
        }, legacy=True)
        return {legacy.name: legacy}
    if isinstance(data, dict):
        raw_profiles = data.get("profiles", data.get("model_profiles"))
    else:
        raw_profiles = data
    if not isinstance(raw_profiles, list) or not raw_profiles:
        raise ConfigError("profiles must be a non-empty list")
    profiles = {}
    for item in raw_profiles:
        profile = _profile_from_dict(item)
        if profile.name in profiles:
            raise ConfigError("duplicate profile name")
        profiles[profile.name] = profile
    return profiles


def _price_env(env, which):
    gateway_key = f"ARTEX_GATEWAY_PRICE_{which}_PER_M"
    budget_key = f"ARTEX_BUDGET_PRICE_{which}_PER_M"
    default = 0.27 if which == "INPUT" else 1.10
    raw = env.get(gateway_key, env.get(budget_key, default))
    try:
        return max(float(raw), 0.0)
    except (TypeError, ValueError):
        return default


def _validate_names(value, field_name):
    if value is None:
        return []
    if not isinstance(value, list):
        raise ConfigError(f"{field_name} must be a list")
    cleaned = []
    for item in value:
        name = str(item or "").strip()
        if not PROFILE_NAME_RE.match(name):
            raise ConfigError(f"{field_name} contains invalid profile name")
        if name not in cleaned:
            cleaned.append(name)
    return cleaned


def _validate_model_map(value):
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError("model_map must be an object")
    cleaned = {}
    for requested, target in value.items():
        source = _clean_model(requested)
        if isinstance(target, str):
            profile = str(target).strip()
            if not PROFILE_NAME_RE.match(profile):
                raise ConfigError("model_map target profile is invalid")
            cleaned[source] = {"profile": profile, "model": ""}
        elif isinstance(target, dict):
            profile = str(target.get("profile") or "").strip()
            model = _clean_model(target.get("model") or "")
            if profile and not PROFILE_NAME_RE.match(profile):
                raise ConfigError("model_map target profile is invalid")
            if not profile and not model:
                raise ConfigError("model_map target must set profile and/or model")
            cleaned[source] = {"profile": profile, "model": model}
        else:
            raise ConfigError("model_map target must be a string or object")
    return cleaned


def _validate_scope_rule(value):
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError("project/task policy must be an object")
    rule = {}
    if value.get("classification") not in (None, ""):
        rule["classification"] = _clean_class(value.get("classification"))
    if value.get("project") not in (None, ""):
        rule["project"] = _clean_project(value.get("project"))
    if "allowed_profiles" in value:
        rule["allowed_profiles"] = _validate_names(value.get("allowed_profiles"), "allowed_profiles")
    if "profiles" in value:
        rule["profiles"] = _validate_names(value.get("profiles"), "profiles")
    if "default_profile" in value:
        names = _validate_names([value.get("default_profile")], "default_profile")
        rule["default_profile"] = names[0] if names else ""
    if "model_map" in value:
        rule["model_map"] = _validate_model_map(value.get("model_map"))
    return rule


class RoutingPolicy:
    def __init__(self, data=None):
        data = data if isinstance(data, dict) else {}
        self.classes = {name: {"local_only": False, "allowed_profiles": [], "severity": index} for index, name in enumerate(DEFAULT_CLASS_ORDER)}
        raw_classes = data.get("classes")
        if raw_classes is not None:
            if not isinstance(raw_classes, dict):
                raise ConfigError("policy classes must be an object")
            for name, rule in raw_classes.items():
                clean_name = _clean_class(name)
                if not isinstance(rule, dict):
                    raise ConfigError("policy class rule must be an object")
                base = dict(self.classes.get(clean_name, {"local_only": False, "allowed_profiles": [], "severity": 10}))
                if "local_only" in rule:
                    base["local_only"] = bool(rule["local_only"])
                if "allowed_profiles" in rule:
                    base["allowed_profiles"] = _validate_names(rule["allowed_profiles"], "allowed_profiles")
                if "severity" in rule:
                    try:
                        base["severity"] = int(rule["severity"])
                    except (TypeError, ValueError) as exc:
                        raise ConfigError("class severity must be an integer") from exc
                self.classes[clean_name] = base
        default_class = _clean_class(data.get("default_classification") or "internal")
        if default_class not in self.classes:
            raise ConfigError("default_classification is not defined")
        self.default_classification = default_class
        self.default_profiles = _validate_names(data.get("default_profiles"), "default_profiles")
        self.model_map = _validate_model_map(data.get("model_map"))
        self.projects = {}
        for key, rule in (data.get("projects") or {}).items():
            self.projects[_clean_project(key)] = _validate_scope_rule(rule)
        self.tasks = {}
        for key, rule in (data.get("tasks") or {}).items():
            self.tasks[_clean_task(key)] = _validate_scope_rule(rule)

    def class_rule(self, classification):
        if classification not in self.classes:
            raise GovernanceError(400, "invalid_classification", "unknown data classification")
        return self.classes[classification]

    def severity(self, classification):
        return int(self.class_rule(classification).get("severity", 10))

    def resolve_context(self, *, project="", task_id="", classification="", token_defaults=None):
        token_defaults = token_defaults if isinstance(token_defaults, dict) else {}
        project = _clean_project(project or token_defaults.get("project") or "")
        task_id = _clean_task(task_id or token_defaults.get("task_id") or "")
        task_rule = self.tasks.get(task_id, {}) if task_id else {}
        if not project and task_rule.get("project"):
            project = task_rule["project"]
        project_rule = self.projects.get(project, {}) if project else {}
        candidates = [
            classification or token_defaults.get("classification") or "",
            task_rule.get("classification", ""),
            project_rule.get("classification", ""),
            self.default_classification,
        ]
        valid = []
        for item in candidates:
            if item:
                clean = _clean_class(item)
                if clean not in self.classes:
                    raise GovernanceError(400, "invalid_classification", "unknown data classification")
                valid.append(clean)
        effective = max(valid, key=self.severity)
        profile_order = []
        for name in list(task_rule.get("profiles") or []) + list(project_rule.get("profiles") or []) + list(self.default_profiles):
            if name not in profile_order:
                profile_order.append(name)
        default_profile = task_rule.get("default_profile") or project_rule.get("default_profile") or ""
        if default_profile and default_profile not in profile_order:
            profile_order.insert(0, default_profile)
        if default_profile:
            order_override = [default_profile] + [name for name in profile_order if name != default_profile]
        else:
            order_override = profile_order
        allowed_sets = []
        for source in (self.class_rule(effective).get("allowed_profiles"), project_rule.get("allowed_profiles"), task_rule.get("allowed_profiles")):
            if source:
                allowed_sets.append(set(source))
        allowed_profiles = set.intersection(*allowed_sets) if allowed_sets else None
        model_map = dict(self.model_map)
        model_map.update(project_rule.get("model_map") or {})
        model_map.update(task_rule.get("model_map") or {})
        return {
            "project": project,
            "task_id": task_id,
            "classification": effective,
            "allowed_profiles": allowed_profiles,
            "profile_order": order_override,
            "model_map": model_map,
            "task_rule": task_rule,
            "project_rule": project_rule,
            "class_rule": self.class_rule(effective),
        }


def load_policy(env=None):
    env = os.environ if env is None else env
    data = _read_json_env(env, "ARTEX_GATEWAY_POLICY", "ARTEX_GATEWAY_POLICY_FILE")
    return RoutingPolicy(data or {})


def model_compatible(profile, requested_model, target_model=""):
    if not requested_model:
        return True
    if target_model:
        return profile.accepts_model(target_model) or profile.accepts_model(requested_model)
    return profile.accepts_model(requested_model)


def candidate_allowed(profile, context):
    if not profile.enabled:
        return False
    class_rule = context["class_rule"]
    if class_rule.get("local_only") and not profile.local:
        return False
    if not profile.local and not profile.approved:
        return False
    if context["classification"] not in profile.allowed_classifications:
        return False
    if context["allowed_profiles"] is not None and profile.name not in context["allowed_profiles"]:
        return False
    class_allowed = class_rule.get("allowed_profiles") or []
    if class_allowed and profile.name not in class_allowed:
        return False
    return True


@dataclass
class RouteCandidate:
    profile: Profile
    target_model: str
    route_reason: str


def route_candidates(policy, profiles, context, requested_model=""):
    requested_model = _clean_model(requested_model)
    mapped = context["model_map"].get(requested_model) if requested_model else None
    mapped_profile = (mapped or {}).get("profile") if mapped else ""
    mapped_model = (mapped or {}).get("model") if mapped else ""
    effective_target = mapped_model or requested_model
    compatible = []
    for profile in profiles.values():
        if not profile.enabled or not model_compatible(profile, requested_model, effective_target if mapped_profile == profile.name else ""):
            continue
        compatible.append(profile)
    if requested_model and not compatible:
        raise ModelNotFound()
    ordered_names = list(context["profile_order"])
    if mapped_profile:
        ordered_names = [mapped_profile] + [name for name in ordered_names if name != mapped_profile]
    remaining = sorted(profiles, key=lambda name: (profiles[name].priority, name))
    for name in remaining:
        if name not in ordered_names:
            ordered_names.append(name)
    candidates = []
    for name in ordered_names:
        profile = profiles.get(name)
        if profile is None or profile not in compatible:
            continue
        if not candidate_allowed(profile, context):
            continue
        target_model = ""
        reason = "default"
        if context["task_rule"].get("classification") or context["task_rule"].get("profiles") or context["task_rule"].get("allowed_profiles"):
            reason = "policy_task"
        elif context["project_rule"].get("classification") or context["project_rule"].get("profiles") or context["project_rule"].get("allowed_profiles"):
            reason = "policy_project"
        if mapped_profile == profile.name:
            reason = "model_map"
            target_model = mapped_model or profile.model
        elif requested_model:
            target_model = profile.model if requested_model != profile.model else ""
        if context["classification"] in SENSITIVE_CLASSES:
            reason = reason + "+sensitive_local" if profile.local else reason + "+sensitive_approved"
        candidates.append(RouteCandidate(profile=profile, target_model=target_model, route_reason=reason))
    if not candidates:
        raise RouteDenied()
    return candidates


class HealthState:
    def __init__(self, cooldown_seconds=DEFAULT_HEALTH_COOLDOWN, now_fn=None):
        self.cooldown_seconds = float(cooldown_seconds)
        self.now_fn = now_fn or time.monotonic
        self._lock = threading.Lock()
        self._entries = {}

    def available(self, name):
        now = self.now_fn()
        with self._lock:
            entry = self._entries.get(name)
            if not entry or entry.get("healthy", True):
                return True
            return now >= float(entry.get("cooldown_until") or 0.0)

    def mark_failure(self, name, kind="upstream_error"):
        now = self.now_fn()
        with self._lock:
            entry = self._entries.setdefault(name, {"healthy": True, "failures": 0})
            entry["healthy"] = False
            entry["failures"] = int(entry.get("failures", 0)) + 1
            entry["last_error_kind"] = str(kind or "upstream_error")[:64]
            entry["last_failure_at"] = now
            entry["cooldown_until"] = now + self.cooldown_seconds

    def mark_success(self, name):
        now = self.now_fn()
        with self._lock:
            entry = self._entries.setdefault(name, {"healthy": True, "failures": 0})
            entry["healthy"] = True
            entry["failures"] = 0
            entry["last_error_kind"] = ""
            entry["cooldown_until"] = 0.0
            entry["last_success_at"] = now

    def snapshot(self, profiles):
        now = self.now_fn()
        with self._lock:
            result = {}
            for name, profile in sorted(profiles.items()):
                entry = dict(self._entries.get(name, {}))
                healthy = bool(entry.get("healthy", True)) or now >= float(entry.get("cooldown_until") or 0.0)
                result[name] = {
                    **profile.to_public(),
                    "healthy": healthy,
                    "failures": int(entry.get("failures", 0)),
                    "last_error_kind": entry.get("last_error_kind", ""),
                    "cooldown_remaining_seconds": max(round(float(entry.get("cooldown_until") or 0.0) - now, 3), 0.0) if not healthy else 0.0,
                }
            return result

    def reset(self):
        with self._lock:
            self._entries = {}


class AuthCache:
    def __init__(self, ttl_seconds=DEFAULT_AUTH_CACHE_TTL, now_fn=None):
        self.ttl_seconds = float(ttl_seconds)
        self.now_fn = now_fn or time.monotonic
        self._lock = threading.Lock()
        self._entries = {}

    def _key(self, token):
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def get(self, token):
        if self.ttl_seconds <= 0:
            return None
        key = self._key(token)
        now = self.now_fn()
        with self._lock:
            entry = self._entries.get(key)
            if not entry:
                return None
            if now >= entry["expires_at"]:
                self._entries.pop(key, None)
                return None
            return dict(entry["principal"])

    def put(self, token, principal):
        if self.ttl_seconds <= 0:
            return
        key = self._key(token)
        with self._lock:
            self._entries[key] = {"expires_at": self.now_fn() + self.ttl_seconds, "principal": dict(principal)}
            if len(self._entries) > 1000:
                now = self.now_fn()
                self._entries = {k: v for k, v in self._entries.items() if v["expires_at"] > now}

    def reset(self):
        with self._lock:
            self._entries = {}


def load_static_tokens(env=None):
    env = os.environ if env is None else env
    data = _read_json_env(env, "ARTEX_GATEWAY_CLIENT_TOKENS", "ARTEX_GATEWAY_CLIENT_TOKENS_FILE")
    if data is None:
        data = {}
    if isinstance(data, dict):
        entries = []
        for token, meta in data.items():
            if not isinstance(meta, dict):
                meta = {}
            entries.append({"token": token, **meta})
    elif isinstance(data, list):
        entries = data
    else:
        raise ConfigError("client tokens must be an object or list")
    cleaned = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise ConfigError("client token entry must be an object")
        token = entry.get("token")
        digest = entry.get("sha256")
        if not token and not digest:
            raise ConfigError("client token entry needs token or sha256")
        if digest and not re.fullmatch(r"[0-9a-f]{64}", str(digest).strip().lower()):
            raise ConfigError("client token sha256 is invalid")
        scopes = entry.get("scopes")
        if scopes is not None:
            if not isinstance(scopes, list) or not all(isinstance(scope, str) and scope for scope in scopes):
                raise ConfigError("client token scopes must be strings")
        cleaned.append({
            "token": str(token) if token is not None else "",
            "sha256": str(digest).strip().lower() if digest else "",
            "name": str(entry.get("name") or "client")[:64],
            "project": _clean_project(entry.get("project") or ""),
            "task_id": _clean_task(entry.get("task_id") or ""),
            "classification": _clean_class(entry.get("classification") or ""),
            "scopes": list(scopes or ["tasks:write", "tasks:read"]),
            "enabled": bool(entry.get("enabled", True)),
        })
    return cleaned


def _transport_http(method, url, headers, body, timeout):
    parsed = urlsplit(url)
    if parsed.scheme == "https":
        conn = http.client.HTTPSConnection(parsed.hostname, parsed.port or 443, timeout=timeout, context=ssl.create_default_context())
    elif parsed.scheme == "http":
        conn = http.client.HTTPConnection(parsed.hostname, parsed.port or 80, timeout=timeout)
    else:
        raise OSError("unsupported control URL scheme")
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    try:
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        payload = response.read(1024 * 1024)
        return response.status, {name.lower(): value for name, value in response.getheaders()}, payload
    finally:
        conn.close()


class ControlClient:
    def __init__(self, url, token, *, timeout=5, transport=None):
        self.url = str(url or "").rstrip("/")
        self.token = str(token or "")
        self.timeout = timeout
        self.transport = transport or _transport_http

    def configured(self):
        return bool(self.url and self.token)

    def _request(self, method, path, payload=None):
        if not self.configured():
            raise ControlUnavailable()
        headers = {"Authorization": f"Bearer {self.token}", "Accept": "application/json", "Connection": "close"}
        body = None
        if payload is not None:
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
        try:
            status, _, raw = self.transport(method, self.url + path, headers, body, self.timeout)
        except (OSError, http.client.HTTPException, TimeoutError) as exc:
            raise ControlUnavailable() from exc
        parsed = None
        if raw:
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                parsed = None
        return status, parsed

    def introspect(self, token):
        client = ControlClient(self.url, token, timeout=self.timeout, transport=self.transport)
        return client._request("GET", "/control/me")

    def check_budget(self, task_id):
        status, data = self._request("GET", f"/control/budgets/status?task_id={task_id}")
        if status != 200 or not isinstance(data, dict):
            raise ControlUnavailable()
        if data.get("hard_stopped"):
            raise BudgetDenied(reason=str(data.get("stop_reason") or "budget_exhausted")[:128])
        return True

    def record_usage(self, payload):
        status, data = self._request("POST", "/control/gateway/usage", payload)
        if status not in (200, 201):
            raise ControlUnavailable()
        return data


class GatewayGovernor:
    def __init__(self, *, env=None, health=None, auth_cache=None, transport=None, now_fn=None):
        self.env = os.environ if env is None else env
        self.health = health or HealthState(env_float(self.env, "ARTEX_GATEWAY_HEALTH_COOLDOWN", DEFAULT_HEALTH_COOLDOWN), now_fn=now_fn)
        ttl = env_float(self.env, "ARTEX_GATEWAY_AUTH_CACHE_TTL", DEFAULT_AUTH_CACHE_TTL)
        self.auth_cache = auth_cache or AuthCache(ttl, now_fn=now_fn)
        self.auth_cache.ttl_seconds = ttl
        self.transport = transport
        self.now_fn = now_fn
        self.redaction_config = None

    def load(self):
        profiles = load_profiles(self.env)
        policy = load_policy(self.env)
        if not profiles:
            raise ConfigError("no model profiles configured")
        try:
            policy_data = _read_json_env(self.env, "ARTEX_GATEWAY_POLICY", "ARTEX_GATEWAY_POLICY_FILE") or {}
            self.redaction_config = redaction.RedactionConfig.from_policy(policy_data.get("redaction"))
        except ValueError as exc:
            raise ConfigError("invalid redaction policy") from exc
        return profiles, policy

    def control_client(self):
        url = str(self.env.get("ARTEX_GATEWAY_CONTROL_URL") or "").strip()
        token = str(self.env.get("ARTEX_GATEWAY_CONTROL_TOKEN") or "").strip()
        if not url or not token:
            return None
        return ControlClient(url, token, transport=self.transport)

    def authenticate(self, authorization):
        require = env_bool(self.env, "ARTEX_GATEWAY_REQUIRE_CLIENT_TOKEN", False)
        token = ""
        if isinstance(authorization, str) and authorization.startswith("Bearer "):
            token = authorization[len("Bearer "):].strip()
        if not token:
            if require:
                raise AuthError(401, "gateway_auth_required", "gateway client token is required")
            return {"principal_type": "anonymous", "name": "anonymous", "role": None, "scopes": [], "project": "", "task_id": "", "classification": "", "source": "anonymous"}
        static = load_static_tokens(self.env)
        for entry in static:
            if not entry["enabled"]:
                continue
            provided_digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
            if entry["sha256"]:
                matched = hmac.compare_digest(provided_digest, entry["sha256"])
            else:
                matched = hmac.compare_digest(token, entry["token"])
            if matched:
                return {
                    "principal_type": "service",
                    "name": entry["name"],
                    "role": "service",
                    "scopes": list(entry["scopes"]),
                    "project": entry["project"],
                    "task_id": entry["task_id"],
                    "classification": entry["classification"],
                    "source": "static_token",
                }
        if not require and not token.startswith("artx_svc_"):
            return {"principal_type": "anonymous", "name": "anonymous", "role": None, "scopes": [], "project": "", "task_id": "", "classification": "", "source": "anonymous"}
        cached = self.auth_cache.get(token)
        if cached is not None:
            return cached
        url = str(self.env.get("ARTEX_GATEWAY_CONTROL_URL") or "").strip()
        if not url:
            if require or token.startswith("artx_svc_"):
                raise AuthError(401, "gateway_auth_invalid", "gateway client token is invalid")
            return {"principal_type": "anonymous", "name": "anonymous", "role": None, "scopes": [], "project": "", "task_id": "", "classification": "", "source": "anonymous"}
        client = ControlClient(url, token, transport=self.transport)
        try:
            status, data = client.introspect(token)
        except ControlUnavailable:
            raise ControlUnavailable("gateway auth control plane is unavailable")
        if status != 200 or not isinstance(data, dict) or data.get("principal_type") != "service":
            raise AuthError(401, "gateway_auth_invalid", "gateway client service token is invalid or expired")
        scopes = data.get("scopes") if isinstance(data.get("scopes"), list) else []
        principal = {
            "principal_type": "service",
            "name": str(data.get("principal") or "service")[:64],
            "role": str(data.get("role") or "")[:32],
            "scopes": [str(item) for item in scopes if isinstance(item, str)],
            "project": "",
            "task_id": "",
            "classification": "",
            "source": "control_service_token",
        }
        self.auth_cache.put(token, principal)
        return principal

    def authorize_request(self, principal, method):
        if principal.get("principal_type") != "service":
            if env_bool(self.env, "ARTEX_GATEWAY_REQUIRE_CLIENT_TOKEN", False):
                raise AuthError(401, "gateway_auth_required", "gateway client token is required")
            return
        scopes = set(principal.get("scopes") or [])
        if method == "POST" and "tasks:write" not in scopes:
            raise AuthError(403, "gateway_scope_denied", "service token lacks tasks:write scope")
        if method != "POST" and not ({"tasks:read", "tasks:write"} & scopes):
            raise AuthError(403, "gateway_scope_denied", "service token lacks tasks:read scope")

    def request_context(self, headers, principal):
        project = headers.get("X-Artex-Project") or ""
        task_id = headers.get("X-Artex-Task-Id") or ""
        classification = headers.get("X-Artex-Data-Classification") or ""
        return {
            "project": _clean_project(project or principal.get("project") or ""),
            "task_id": _clean_task(task_id or principal.get("task_id") or ""),
            "classification": _clean_class(classification or principal.get("classification") or ""),
        }

    def resolve(self, policy, context, *, requested_model=""):
        resolved = policy.resolve_context(
            project=context.get("project", ""),
            task_id=context.get("task_id", ""),
            classification=context.get("classification", ""),
            token_defaults={},
        )
        return resolved

    def check_budget(self, task_id):
        if not task_id:
            return True
        client = self.control_client()
        if client is None:
            return True
        try:
            return client.check_budget(task_id)
        except ControlUnavailable:
            if env_bool(self.env, "ARTEX_GATEWAY_BUDGET_FAIL_CLOSED", True):
                raise
            return True

    def record_usage(self, payload):
        client = self.control_client()
        if client is None:
            return {"recorded": False, "skipped": True}
        return client.record_usage(payload)


def make_call_id():
    return "gw-" + uuid.uuid4().hex[:20]


def decision_record(*, call_id, method, path, context, decision, reason, provider="", profile="", model="", requested_model="", redaction_report=None, fallback_count=0, status=0, duration_ms=0, budget_decision=""):
    record = {
        "schema_version": SCHEMA,
        "call_id": call_id,
        "method": str(method or "")[:8],
        "path": str(path or "/chat/completions")[:64],
        "project": context.get("project", "") if isinstance(context, dict) else "",
        "task_ref": hashlib.sha256(str(context.get("task_id", "")).encode("utf-8")).hexdigest()[:12] if isinstance(context, dict) and context.get("task_id") else "",
        "classification": context.get("classification", "") if isinstance(context, dict) else "",
        "decision": decision,
        "reason": str(reason or "")[:128],
        "provider": str(provider or "")[:32],
        "profile": str(profile or "")[:64],
        "model": str(model or "")[:128],
        "requested_model": str(requested_model or "")[:128],
        "fallback_count": int(fallback_count or 0),
        "status": int(status or 0),
        "duration_ms": int(duration_ms or 0),
        "budget_decision": str(budget_decision or "")[:64],
    }
    report = redaction_report if isinstance(redaction_report, dict) else {}
    record["redaction"] = {
        "changed": bool(report.get("changed")),
        "categories": dict(report.get("categories") or {}),
        "total": int(report.get("total") or 0),
        "fields": list(report.get("fields") or []),
    }
    return record
