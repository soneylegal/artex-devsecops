import ipaddress
import logging
import os
import sys
import time
from pathlib import Path


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except ValueError:
        return default


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _split_bind(raw: str, default_port: int) -> tuple[str, int]:
    raw = raw.strip()
    if not raw:
        return "0.0.0.0", default_port
    host, sep, port = raw.rpartition(":")
    if not sep:
        return raw, default_port
    return host or "0.0.0.0", int(port)


def _clean_host(raw: str) -> str:
    value = raw.strip().lower().rstrip(".")
    if value.startswith("*."):
        value = value[2:]
    return value


DEEPSEEK_API_BASE = os.environ.get("DEEPSEEK_API_BASE", "https://api.deepseek.com").strip().rstrip("/")
DEEPSEEK_API_KEY_FILE = os.environ.get("DEEPSEEK_API_KEY_FILE", "/run/secrets/deepseek_api_key")
DEEPSEEK_MODEL = os.environ.get("DEEPSEEK_MODEL", "deepseek-flash").strip() or "deepseek-flash"

LLM_HOST, LLM_PORT = _split_bind(os.environ.get("LLM_LISTEN", "0.0.0.0:8080"), 8080)
WEB_HOST, WEB_PORT = _split_bind(os.environ.get("WEB_PROXY_LISTEN", "0.0.0.0:3128"), 3128)

WEB_PROXY_ENABLED = _env_bool("WEB_PROXY_ENABLED", True)
MAX_UPLOAD_BYTES = _env_int("MAX_UPLOAD_BYTES", 65536)
UPSTREAM_TIMEOUT = _env_int("UPSTREAM_TIMEOUT", 300)
PROXY_IDLE_TIMEOUT = _env_int("PROXY_IDLE_TIMEOUT", 120)

WEB_PROXY_ALLOW = tuple(
    cleaned
    for cleaned in (_clean_host(part) for part in os.environ.get("WEB_PROXY_ALLOW", "").split(","))
    if cleaned
)

LAB_CIDR = ipaddress.ip_network(os.environ.get("LAB_CIDR", "10.66.0.0/24"))
LAB_HOSTS = frozenset(
    _clean_host(part)
    for part in os.environ.get(
        "LAB_HOSTS", "target,elasticsearch,kibana,postgres,artex,gw-llm"
    ).split(",")
    if part.strip()
)


def is_lab_host(host: str) -> bool:
    candidate = _clean_host(host)
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        return ipaddress.ip_address(candidate) in LAB_CIDR
    except ValueError:
        return candidate in LAB_HOSTS


def public_host_allowed(host: str) -> bool:
    candidate = _clean_host(host)
    if not candidate:
        return False
    return any(candidate == entry or candidate.endswith("." + entry) for entry in WEB_PROXY_ALLOW)


def host_allowed(host: str) -> tuple[bool, str]:
    if is_lab_host(host):
        return True, "lab"
    if not WEB_PROXY_ENABLED:
        return False, "web_disabled"
    if public_host_allowed(host):
        return True, "allowlist"
    return False, "not_allowlisted"


def read_api_key() -> str:
    try:
        return Path(DEEPSEEK_API_KEY_FILE).read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def setup_logging() -> None:
    logging.Formatter.converter = time.gmtime
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)sZ %(levelname)s %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
        stream=sys.stdout,
        force=True,
    )
