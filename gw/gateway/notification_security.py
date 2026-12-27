import base64
import hashlib
import html
import ipaddress
import json
import os
import re
import secrets
import smtplib
import socket
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

CIPHER_PREFIX = "enc:v1:"
DEFAULT_KEY_PATH = "/app/control/notify.key"
EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


class NotificationSecurityError(Exception):
    pass


class NotificationTransportError(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _env_flag(name, env=None):
    env = os.environ if env is None else env
    return str(env.get(name, "")).strip().lower() in ("1", "true", "yes", "on")


def allow_http(env=None):
    return _env_flag("ARTEX_CONTROL_NOTIFY_ALLOW_HTTP", env)


def allow_local(env=None):
    return _env_flag("ARTEX_CONTROL_NOTIFY_ALLOW_LOCAL", env)


def canonical_json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


class SecretBox:
    def __init__(self, key_path=None, key_value=None, env=None):
        env = os.environ if env is None else env
        self.key_path = Path(
            key_path
            or env.get("ARTEX_CONTROL_NOTIFY_KEY_FILE")
            or DEFAULT_KEY_PATH
        )
        self.key_value = key_value if key_value is not None else env.get("ARTEX_CONTROL_NOTIFY_KEY")
        self._key = None

    def _key_bytes(self):
        if self._key is not None:
            return self._key
        if self.key_value:
            raw = self.key_value.strip()
            try:
                key = base64.b64decode(raw, validate=True)
            except Exception as exc:
                raise NotificationSecurityError("notification key env is invalid base64") from exc
            if len(key) != 32:
                raise NotificationSecurityError("notification key must decode to 32 bytes")
            self._key = key
            return key
        try:
            if self.key_path.is_file():
                mode = self.key_path.stat().st_mode & 0o777
                if mode & 0o077:
                    try:
                        os.chmod(self.key_path, 0o600)
                    except OSError as exc:
                        raise NotificationSecurityError("notification key permissions are too open") from exc
                key = self.key_path.read_bytes()
                if len(key) != 32:
                    raise NotificationSecurityError("notification key file must contain 32 bytes")
                self._key = key
                return key
            self.key_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            key = secrets.token_bytes(32)
            temp = self.key_path.parent / f".{self.key_path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
            try:
                fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as handle:
                    handle.write(key)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.chmod(temp, 0o600)
                os.replace(temp, self.key_path)
            finally:
                try:
                    if temp.exists():
                        temp.unlink()
                except OSError:
                    pass
            self._key = key
            return key
        except NotificationSecurityError:
            raise
        except OSError as exc:
            raise NotificationSecurityError("notification key unavailable") from exc

    def encrypt_json(self, value, *, aad=""):
        key = self._key_bytes()
        plaintext = canonical_json(value).encode("utf-8")
        nonce = secrets.token_bytes(12)
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, str(aad).encode("utf-8"))
        return CIPHER_PREFIX + base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")

    def decrypt_json(self, token, *, aad=""):
        if not isinstance(token, str) or not token.startswith(CIPHER_PREFIX):
            raise NotificationSecurityError("encrypted notification config is invalid")
        try:
            raw = base64.urlsafe_b64decode(token[len(CIPHER_PREFIX):].encode("ascii"))
            if len(raw) < 29:
                raise ValueError("short ciphertext")
            nonce, ciphertext = raw[:12], raw[12:]
            plaintext = AESGCM(self._key_bytes()).decrypt(nonce, ciphertext, str(aad).encode("utf-8"))
            parsed = json.loads(plaintext.decode("utf-8"))
        except NotificationSecurityError:
            raise
        except Exception as exc:
            raise NotificationSecurityError("encrypted notification config cannot be decrypted") from exc
        if not isinstance(parsed, dict):
            raise NotificationSecurityError("notification config must be an object")
        return parsed


def _clean_text(value, limit=512):
    if value is None:
        return ""
    text = str(value)
    text = "".join(ch if ch in "\t\n\r" or ord(ch) >= 32 else " " for ch in text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    if len(text) > limit:
        text = text[:max(limit - 12, 0)] + " [truncated]"
    return text.strip()


def escape_markdown(value, limit=512):
    text = _clean_text(value, limit)
    text = text.replace("\n", " ")
    replacements = {
        "\\": "\\\\", "`": "\\`", "*": "\\*", "_": "\\_", "{": "\\{", "}": "\\}",
        "[": "\\[", "]": "\\]", "(": "\\(", ")": "\\)", "#": "\\#", "+": "\\+",
        "-": "\\-", "!": "\\!", "|": "\\|", ">": "\\>", "<": "\\<",
    }
    out = []
    for ch in text:
        if ch == "@":
            out.append("@\u200b")
        elif ch in ("&",):
            out.append("&amp;")
        else:
            out.append(replacements.get(ch, ch))
    return "".join(out)[:limit]


def escape_slack(value, limit=512):
    text = escape_markdown(value, limit)
    return text.replace("&amp;", "&amp;").replace("<", "&lt;").replace(">", "&gt;")[:limit]


def escape_html(value, limit=512):
    text = _clean_text(value, limit)
    text = text.replace("@", "@\u200b")
    escaped = html.escape(text, quote=True).replace("\n", "<br>")
    for char, entity in (("[", "&#91;"), ("]", "&#93;"), ("(", "&#40;"), (")", "&#41;")):
        escaped = escaped.replace(char, entity)
    return escaped[: limit * 2]


def sanitize_header(value, limit=200):
    text = "".join(" " if ord(ch) < 32 or ord(ch) == 127 else ch for ch in str(value or ""))
    text = " ".join(text.split()).strip()
    return text[:limit]


def email_address(value, field="email"):
    if not isinstance(value, str):
        raise NotificationSecurityError(f"{field} must be a string")
    cleaned = value.strip()
    if not cleaned or len(cleaned) > 254 or "\n" in cleaned or "\r" in cleaned or not EMAIL_RE.match(cleaned):
        raise NotificationSecurityError(f"{field} is not a valid email address")
    return cleaned


def mask_url(value):
    if not isinstance(value, str) or not value:
        return "***"
    try:
        parsed = urllib.parse.urlsplit(value)
        scheme = parsed.scheme if parsed.scheme in ("http", "https") else ""
    except ValueError:
        scheme = ""
    return f"{scheme}://***" if scheme else "***"


def mask_email(value):
    if not isinstance(value, str) or "@" not in value:
        return "***"
    local, _, domain = value.partition("@")
    return f"{local[:1]}***@{domain}" if local and domain else "***"


def mask_config(kind, config):
    if kind in ("webhook", "slack", "teams"):
        return {
            "url": mask_url(config.get("url")),
            "signing_secret": "***" if config.get("signing_secret") else "",
            "timeout_seconds": config.get("timeout_seconds", 10),
        }
    if kind == "email":
        return {
            "host": config.get("host", ""),
            "port": config.get("port", 587),
            "security": config.get("security", "starttls"),
            "from": mask_email(config.get("from", "")),
            "to": [mask_email(item) for item in (config.get("to") or [])],
            "username": "***" if config.get("username") else "",
            "password": "***" if config.get("password") else "",
        }
    return {"masked": True}


def mask_integration_config(provider, config):
    if provider in ("github", "gitlab"):
        return {
            "token": "***" if config.get("token") else "",
            "base_url": config.get("base_url", ""),
            "labels": list(config.get("labels") or []),
            "timeout_seconds": config.get("timeout_seconds", 10),
            "issue_type": config.get("issue_type", "issue"),
        }
    return {"masked": True}


def _hard_denied_ip(ip):
    return bool(
        ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_reserved
        or (ip.version == 4 and ip == ipaddress.ip_address("169.254.169.254"))
    )


def validate_outbound_url(url, *, env=None, field="url"):
    if not isinstance(url, str) or not url or len(url) > 2048:
        raise NotificationSecurityError(f"{field} must be a non-empty URL up to 2048 characters")
    if any(ord(ch) < 33 or ord(ch) == 127 for ch in url) or "\\" in url:
        raise NotificationSecurityError(f"{field} contains invalid characters")
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise NotificationSecurityError(f"{field} is invalid") from exc
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("https", "http"):
        raise NotificationSecurityError(f"{field} must use https")
    if scheme == "http" and not allow_http(env):
        raise NotificationSecurityError(f"{field} must use https (http disabled)")
    if parsed.username or parsed.password or not parsed.hostname:
        raise NotificationSecurityError(f"{field} must not include credentials or be empty")
    if parsed.fragment:
        raise NotificationSecurityError(f"{field} must not include a fragment")
    host = parsed.hostname.lower().rstrip(".")
    if not host or host in ("localhost", "localhost.localdomain", "metadata.google.internal"):
        if not (allow_local(env) and host not in ("metadata.google.internal",)):
            raise NotificationSecurityError(f"{field} host is not allowed")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
        resolved = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (ValueError, OSError) as exc:
        raise NotificationSecurityError(f"{field} host cannot be resolved") from exc
    if not resolved:
        raise NotificationSecurityError(f"{field} host cannot be resolved")
    local_ok = allow_local(env)
    for entry in resolved:
        try:
            ip = ipaddress.ip_address(entry[4][0])
        except ValueError as exc:
            raise NotificationSecurityError(f"{field} resolved to invalid address") from exc
        if _hard_denied_ip(ip) or ip.is_loopback and not local_ok:
            raise NotificationSecurityError(f"{field} resolves to a blocked address")
        if (ip.is_private or ip.is_loopback) and not local_ok:
            raise NotificationSecurityError(f"{field} resolves to a private address")
    return url


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def safe_http_json(url, *, method="POST", payload=None, raw_body=None, headers=None, timeout=10, max_response=256 * 1024, env=None):
    validate_outbound_url(url, env=env)
    data = raw_body
    request_headers = dict(headers or {})
    if raw_body is not None:
        if not isinstance(raw_body, (bytes, bytearray)):
            raise NotificationSecurityError("raw_body must be bytes")
        data = bytes(raw_body)
        request_headers.setdefault("Content-Type", "application/json")
    elif payload is not None:
        data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        request_headers.setdefault("Content-Type", "application/json")
    request = urllib.request.Request(url, data=data, method=method, headers=request_headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            body = response.read(max_response + 1)
            if len(body) > max_response:
                raise NotificationTransportError("notify_response_too_large")
            return response.status, dict(response.headers.items()), body
    except NotificationTransportError:
        raise
    except urllib.error.HTTPError as exc:
        try:
            exc.read(4096)
        except Exception:
            pass
        raise NotificationTransportError(f"notify_http_{int(exc.code)}") from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        if isinstance(reason, (TimeoutError, socket.timeout)) or "timed out" in str(reason).lower():
            raise NotificationTransportError("notify_network_timeout") from None
        raise NotificationTransportError("notify_network_error") from None


def validate_smtp_config(config):
    host = config.get("host")
    if not isinstance(host, str) or not host.strip() or len(host) > 253 or CONTROL_RE.search(host) or " " in host:
        raise NotificationSecurityError("smtp host is invalid")
    port = config.get("port", 587)
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise NotificationSecurityError("smtp port is invalid")
    security = config.get("security", "starttls")
    if security not in ("starttls", "ssl", "none"):
        raise NotificationSecurityError("smtp security must be starttls, ssl or none")
    sender = email_address(config.get("from"), "from")
    recipients = config.get("to")
    if not isinstance(recipients, list) or not recipients or len(recipients) > 20:
        raise NotificationSecurityError("smtp to must be a non-empty list up to 20 addresses")
    to = [email_address(item, "to") for item in recipients]
    username = config.get("username") or ""
    password = config.get("password") or ""
    if username and not isinstance(username, str):
        raise NotificationSecurityError("smtp username must be a string")
    if password and not isinstance(password, str):
        raise NotificationSecurityError("smtp password must be a string")
    return {
        "host": host.strip(),
        "port": port,
        "security": security,
        "from": sender,
        "to": to,
        "username": username,
        "password": password,
        "timeout_seconds": config.get("timeout_seconds", 10),
    }


def send_email(config, subject, body, *, timeout=None):
    cfg = validate_smtp_config(config)
    message = EmailMessage()
    message["Subject"] = sanitize_header(subject, 200)
    message["From"] = cfg["from"]
    message["To"] = ", ".join(cfg["to"])
    message.set_content(_clean_text(body, 20000))
    timeout_value = timeout or cfg.get("timeout_seconds") or 10
    try:
        timeout_value = max(1, min(int(timeout_value), 60))
    except (TypeError, ValueError):
        timeout_value = 10
    server = None
    try:
        if cfg["security"] == "ssl":
            server = smtplib.SMTP_SSL(cfg["host"], cfg["port"], timeout=timeout_value)
        else:
            server = smtplib.SMTP(cfg["host"], cfg["port"], timeout=timeout_value)
            if cfg["security"] == "starttls":
                server.starttls()
        if cfg["username"]:
            server.login(cfg["username"], cfg["password"])
        server.send_message(message)
    except (smtplib.SMTPException, OSError, TimeoutError) as exc:
        if isinstance(exc, (TimeoutError, socket.timeout)):
            raise NotificationTransportError("notify_email_timeout") from None
        if isinstance(exc, smtplib.SMTPResponseException):
            raise NotificationTransportError(f"notify_email_smtp_{int(exc.smtp_code)}") from None
        raise NotificationTransportError("notify_email_error") from None
    finally:
        if server is not None:
            try:
                server.quit()
            except Exception:
                pass
    return True


def sign_payload(secret, body):
    if not secret:
        return ""
    raw = body if isinstance(body, (bytes, bytearray)) else str(body).encode("utf-8")
    digest = hashlib.sha256(str(secret).encode("utf-8") + b":" + bytes(raw)).hexdigest()
    return f"sha256={digest}"
