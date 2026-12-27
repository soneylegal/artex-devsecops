import base64
import fcntl
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import select
import secrets
import signal
import socket
import socketserver
import struct
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from gateway import approval_policy, scope_policy
from gateway.audit_ledger import AuditLedger as AuditLogger, AuditLedgerError

log = logging.getLogger("gateway.egress_proxy")

MAX_HEADER_BYTES = 32768
UPSTREAM_TIMEOUT = 20
IDLE_TIMEOUT = 120
MAX_BODY_BYTES_DEFAULT = 65536
PROXY_USER = "worker"
HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "trailers",
    "transfer-encoding",
    "upgrade",
}


@dataclass
class ProxyConfig:
    task_id: str
    http_port: int = 3128
    socks_port: int = 1080
    bootstrap_port: int = 8088
    bind_host: str = "0.0.0.0"
    bootstrap_bind: str | None = None
    audit_path: str = "/audit/egress.jsonl"
    audit_anchor_path: str | None = None
    run_id: str | None = None
    actor: str | None = None
    tool: str | None = None
    policy_file: str = "/audit/policy.yaml"
    trusted_keys_file: str = "/audit/trusted_keys.json"
    control_state_file: str = "/audit/control-state.json"
    blocked_networks: list[str] | None = None
    capture_upstream: str = ""
    capture_token: str = ""
    capture_direct_port: int = 3129
    log_prefix: str = ""


class PolicyStore:
    def __init__(self, policy_file: str, trusted_keys_file: str):
        self.policy_file = Path(policy_file)
        self.trusted_keys_file = Path(trusted_keys_file)
        self._lock = threading.Lock()
        self._cache_key = None
        self.body = None
        self.digest = ""
        self.error = "policy_not_loaded"
        self._last_error_logged = ""

    def _stat_key(self):
        parts = []
        for path in (self.policy_file, self.trusted_keys_file):
            try:
                st = path.stat()
                parts.append((str(path), st.st_mtime_ns, st.st_size))
            except OSError:
                parts.append((str(path), None, None))
        return tuple(parts)

    def _load_keys(self) -> dict:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        raw = json.loads(self.trusted_keys_file.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise scope_policy.ScopePolicyError("trusted keys file must be an object")
        keys_raw = raw.get("keys")
        if not isinstance(keys_raw, dict) or not keys_raw:
            raise scope_policy.ScopePolicyError("trusted keys file must contain a non-empty 'keys' object")
        keys = {}
        for key_id, encoded in keys_raw.items():
            if not isinstance(key_id, str) or not key_id or not isinstance(encoded, str):
                raise scope_policy.ScopePolicyError("invalid trusted key entry")
            try:
                raw_key = base64.b64decode(encoded, validate=True)
                if len(raw_key) != 32:
                    raise ValueError("expected 32 bytes")
                keys[key_id] = Ed25519PublicKey.from_public_bytes(raw_key)
            except Exception as exc:
                raise scope_policy.ScopePolicyError(f"invalid trusted key {key_id!r}") from exc
        return keys

    def _load(self) -> None:
        key = self._stat_key()
        if key == self._cache_key:
            return
        self._cache_key = key
        try:
            if not self.policy_file.exists():
                raise scope_policy.ScopePolicyError("policy file is missing")
            if not self.trusted_keys_file.exists():
                raise scope_policy.ScopePolicyError("trusted keys file is missing")
            keys = self._load_keys()
            body = scope_policy.load_policy_file(
                self.policy_file,
                trusted_keys=keys,
                require_signature=True,
                now=datetime.now(timezone.utc),
                schema_check=True,
            )
            digest = scope_policy.policy_digest(body)
            self.body = body
            self.digest = digest
            self.error = ""
            self._last_error_logged = ""
            log.info(
                "policy loaded task=%s name=%s digest=%s targets=%d deny=%d",
                os.environ.get("ARTEX_TASK_ID", ""),
                body["metadata"]["name"],
                digest,
                len(body["spec"]["targets"]),
                len(body["spec"]["deny"]),
            )
        except Exception as exc:
            self.body = None
            self.digest = ""
            self.error = "policy_invalid"
            message = f"{type(exc).__name__}: {str(exc)[:200]}"
            if message != self._last_error_logged:
                log.warning("policy unavailable: %s", message)
                self._last_error_logged = message

    def get(self):
        with self._lock:
            self._load()
            if self.body is None:
                return None, "", self.error
            return self.body, self.digest, ""


class RateLimiter:
    def __init__(self):
        self._lock = threading.Lock()
        self._tokens = 0.0
        self._last = time.monotonic()
        self._rps = 0.0
        self._burst = 1.0

    def allow(self, rps: float) -> bool:
        with self._lock:
            now = time.monotonic()
            if rps != self._rps:
                self._rps = max(0.01, float(rps))
                self._burst = max(1.0, min(10.0, self._rps + 1.0))
                self._tokens = self._burst
                self._last = now
            self._tokens = min(self._burst, self._tokens + (now - self._last) * self._rps)
            self._last = now
            if self._tokens < 1.0:
                return False
            self._tokens -= 1.0
            return True


class ConcurrencyGate:
    def __init__(self):
        self._lock = threading.Lock()
        self._active = 0

    def acquire(self, limit: int) -> bool:
        with self._lock:
            if self._active >= limit:
                return False
            self._active += 1
            return True

    def release(self) -> None:
        with self._lock:
            self._active = max(0, self._active - 1)


def _iface_ipv4(name: str):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            packed = struct.pack("256s", name.encode("utf-8")[:15])
            addr = fcntl.ioctl(sock.fileno(), 0x8915, packed)[20:24]
            mask = fcntl.ioctl(sock.fileno(), 0x891B, packed)[20:24]
            return ipaddress.IPv4Interface((socket.inet_ntoa(addr), socket.inet_ntoa(mask)))
        finally:
            sock.close()
    except OSError:
        return None


def _select_task_interface():
    default_iface = ""
    try:
        for line in Path("/proc/net/route").read_text(encoding="utf-8").splitlines()[1:]:
            fields = line.split()
            if len(fields) >= 8 and fields[1] == "00000000" and fields[7] == "00000000":
                default_iface = fields[0]
                break
    except OSError:
        pass
    candidates = []
    for _, name in socket.if_nameindex():
        if name == "lo" or name == default_iface:
            continue
        iface = _iface_ipv4(name)
        if iface is not None:
            candidates.append(iface)
    if candidates:
        return candidates[0]
    iface = _iface_ipv4("eth0")
    if iface is not None:
        return iface
    raise RuntimeError("cannot determine task-network interface (no non-default route interface)")


def _interface_networks(blocked_networks) -> list:
    networks = []
    if blocked_networks is not None:
        for value in blocked_networks:
            networks.append(ipaddress.ip_network(value, strict=False))
        return networks
    for _, name in socket.if_nameindex():
        iface = _iface_ipv4(name)
        if iface is not None:
            networks.append(iface.network)
    try:
        for line in Path("/proc/net/if_inet6").read_text(encoding="utf-8").splitlines():
            fields = line.split()
            if len(fields) < 6:
                continue
            addr_hex, prefix_hex = fields[0], fields[1]
            addr = ipaddress.IPv6Address(int(addr_hex, 16))
            prefix = int(prefix_hex, 16)
            networks.append(ipaddress.IPv6Network((addr, prefix), strict=False))
    except OSError:
        pass
    return networks


def _parse_headers(lines):
    parsed = []
    for raw in lines:
        if b":" not in raw:
            continue
        name_raw, value_raw = raw.split(b":", 1)
        name = name_raw.decode("latin1").strip()
        value = value_raw.decode("latin1").strip()
        if not name or any(ord(ch) < 33 for ch in name):
            continue
        if any((ord(ch) < 32 and ch != "\t") or ord(ch) == 127 for ch in value):
            continue
        parsed.append((name, value))
    return parsed


def _header(headers, name: str):
    target = name.lower()
    for key, value in headers:
        if key.lower() == target:
            return value
    return None


def _recv_head(sock: socket.socket):
    buffer = b""
    while b"\r\n\r\n" not in buffer and b"\n\n" not in buffer:
        chunk = sock.recv(4096)
        if not chunk:
            return [], b""
        buffer += chunk
        if len(buffer) > MAX_HEADER_BYTES:
            raise ValueError("header too large")
    if b"\r\n\r\n" in buffer:
        head, rest = buffer.split(b"\r\n\r\n", 1)
        lines = head.split(b"\r\n")
    else:
        head, rest = buffer.split(b"\n\n", 1)
        lines = head.split(b"\n")
    return lines, rest


def _send_http(sock: socket.socket, status: int, reason: str, body: str, extra_headers=None) -> None:
    payload = (body + "\n").encode("utf-8")
    lines = [
        f"HTTP/1.1 {status} {reason}",
        "Content-Type: text/plain; charset=utf-8",
        f"Content-Length: {len(payload)}",
        "Connection: close",
    ]
    for name, value in extra_headers or []:
        lines.append(f"{name}: {value}")
    raw = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + payload
    try:
        sock.sendall(raw)
    except OSError:
        pass


def _parse_host_port(raw: str, default_port: int):
    value = raw.strip()
    if not value or any(ch.isspace() or ord(ch) < 32 for ch in value):
        raise ValueError("invalid target")
    if value.startswith("["):
        end = value.find("]")
        if end < 0:
            raise ValueError("invalid IPv6 target")
        host = value[1:end]
        remainder = value[end + 1 :]
        if remainder.startswith(":"):
            port = int(remainder[1:])
        elif remainder:
            raise ValueError("invalid target")
        else:
            port = default_port
    elif value.count(":") == 1:
        host, port_text = value.rsplit(":", 1)
        port = int(port_text) if port_text else default_port
    elif ":" in value:
        raise ValueError("invalid target")
    else:
        host, port = value, default_port
    if not host or not (0 < port < 65536):
        raise ValueError("invalid host or port")
    return host, port


def _parse_basic_auth(value: str | None):
    if not value:
        return None
    parts = value.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "basic":
        return None
    try:
        decoded = base64.b64decode(parts[1], validate=True).decode("utf-8")
    except Exception:
        return None
    if ":" not in decoded:
        return None
    return decoded.split(":", 1)


def _relay(client: socket.socket, upstream: socket.socket, idle_timeout: int) -> tuple[int, int]:
    total_up = 0
    total_down = 0
    try:
        while True:
            readable, _, _ = select.select([client, upstream], [], [], idle_timeout)
            if not readable:
                break
            if client in readable:
                data = client.recv(65536)
                if not data:
                    break
                upstream.sendall(data)
                total_up += len(data)
            if upstream in readable:
                data = upstream.recv(65536)
                if not data:
                    break
                client.sendall(data)
                total_down += len(data)
    except (OSError, ValueError):
        pass
    return total_up, total_down



class BootstrapHandler(BaseHTTPRequestHandler):
    server_version = "artex-egress-auth"

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        ctx = self.server.egress
        if self.path.split("?", 1)[0] != "/bootstrap":
            self.send_response(404)
            self.end_headers()
            return
        try:
            peer = ipaddress.ip_address(self.client_address[0])
            if ctx.task_network is not None and peer not in ctx.task_network:
                self.send_response(403)
                self.end_headers()
                return
        except ValueError:
            self.send_response(403)
            self.end_headers()
            return
        payload = json.dumps(
            {
                "token": ctx.token,
                "task_id": ctx.config.task_id,
                "proxy_port": ctx.config.http_port,
                "socks_port": ctx.config.socks_port,
            }
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)
        self.close_connection = True


class ProxyTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler, egress):
        self.egress = egress
        super().__init__(address, handler)


class EgressProxy:
    def __init__(self, config: ProxyConfig, *, shared_audit=None, shared_policy_store=None, direct_leg: bool = False, log_prefix: str = ""):
        self.config = config
        self.token = secrets.token_urlsafe(32)
        self.policy_store = shared_policy_store or PolicyStore(config.policy_file, config.trusted_keys_file)
        self.approval_policy = approval_policy.ApprovalPolicy()
        self.control_state_file = Path(config.control_state_file)
        self.direct_leg = direct_leg
        self.log_prefix = log_prefix or config.log_prefix
        self.capture_upstream = "" if direct_leg else (config.capture_upstream or "").strip()
        self.capture_token = "" if direct_leg else (config.capture_token or "").strip()
        self.capture_direct_port = int(config.capture_direct_port or 3129)
        if shared_audit is not None:
            self.audit = shared_audit
            self._owns_audit = False
        else:
            try:
                self.audit = AuditLogger(
                    config.audit_path,
                    config.task_id,
                    anchor_path=config.audit_anchor_path,
                    run_id=config.run_id,
                    actor=config.actor,
                    tool=config.tool,
                )
            except AuditLedgerError as exc:
                raise RuntimeError(f"audit ledger unavailable: {exc}") from exc
            self._owns_audit = True
        self.rate_limiter = RateLimiter()
        self.gate = ConcurrencyGate()
        self.blocked_networks = _interface_networks(config.blocked_networks)
        if direct_leg:
            self.bootstrap_bind = ""
            self.task_network = None
        elif config.bootstrap_bind is None:
            iface = _select_task_interface()
            self.bootstrap_bind = str(iface.ip)
            self.task_network = iface.network
        else:
            self.bootstrap_bind = config.bootstrap_bind
            self.task_network = None
        self.http_server = None
        self.socks_server = None
        self.bootstrap_server = None
        self.direct_server = None
        self.direct = None
        self.direct_http_server = None

    def _load_control_state(self):
        path = self.control_state_file
        try:
            if not path.exists():
                return {"killed": False, "approvals": []}
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, json.JSONDecodeError):
            return None
        if not isinstance(raw, dict):
            return None
        approvals = raw.get("approvals", [])
        if approvals is None:
            approvals = []
        if not isinstance(approvals, list):
            return None
        budget = raw.get("budget")
        if budget is not None:
            if not isinstance(budget, dict):
                return None
            if budget.get("enabled"):
                if not isinstance(budget.get("url"), str) or not budget.get("url"):
                    return None
                if not isinstance(budget.get("token"), str) or not budget.get("token"):
                    return None
                budget = {"enabled": True, "url": budget["url"], "token": budget["token"]}
            else:
                budget = None
        return {
            "killed": bool(raw.get("killed", False)),
            "kill_reason": str(raw.get("kill_reason") or ""),
            "approvals": approvals,
            "budget": budget,
        }

    def _reserve_budget(self, state: dict):
        budget = state.get("budget")
        if not budget or not budget.get("enabled"):
            return True, ""
        url = str(budget.get("url") or "").rstrip("/") + "/budget/reserve"
        token = str(budget.get("token") or "")
        body = json.dumps(
            {
                "task_id": self.config.task_id,
                "dimensions": {"requests": 1},
                "idempotency_key": "egress-" + secrets.token_hex(16),
                "source": "egress",
            },
            separators=(",", ":"),
        ).encode("utf-8")
        request = urllib.request.Request(
            url,
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-Artex-Budget-Token": token,
                "Connection": "close",
            },
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(request, timeout=3) as response:
                payload = json.loads(response.read().decode("utf-8") or "{}")
            if response.status == 200 and isinstance(payload, dict) and payload.get("allowed") is True:
                return True, ""
            return False, "budget_unavailable"
        except urllib.error.HTTPError as exc:
            try:
                payload = json.loads(exc.read().decode("utf-8") or "{}")
            except Exception:
                payload = {}
            finally:
                exc.close()
            if exc.code == 429:
                return False, "budget_exhausted"
            if exc.code == 401:
                return False, "budget_auth_failed"
            return False, "budget_unavailable"
        except (urllib.error.URLError, OSError, ValueError, json.JSONDecodeError, UnicodeDecodeError):
            return False, "budget_unavailable"

    def _consume_egress_approval(self, approval_id: str, action_hash: str) -> bool:
        if not isinstance(approval_id, str) or not re.fullmatch(r"apr-[0-9a-f]{16}", approval_id):
            return False
        base = Path(self.config.audit_path).parent
        marker_dir = base / ".approval-used"
        try:
            marker_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            marker = marker_dir / f"{approval_id}.used"
            fd = os.open(str(marker), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                os.write(
                    fd,
                    json.dumps(
                        {
                            "approval_id": approval_id,
                            "action_hash": action_hash,
                            "task_id": self.config.task_id,
                            "ts": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                        },
                        sort_keys=True,
                        separators=(",", ":"),
                    ).encode("utf-8"),
                )
            finally:
                os.close(fd)
            return True
        except FileExistsError:
            return False
        except OSError:
            return False

    def _approval_for_http(self, state: dict, action_hash: str, rejected: list):
        now = datetime.now(timezone.utc)
        for item in state.get("approvals", []):
            if not isinstance(item, dict):
                continue
            if item.get("action_hash") != action_hash:
                continue
            task_id = item.get("task_id")
            if task_id not in (None, self.config.task_id):
                continue
            approval_id = item.get("id")
            if not isinstance(approval_id, str):
                rejected.append("approval_invalid")
                continue
            expires_raw = item.get("expires_at")
            try:
                expires = datetime.fromisoformat(str(expires_raw).replace("Z", "+00:00"))
            except (TypeError, ValueError):
                rejected.append("approval_invalid")
                continue
            if expires.tzinfo is None or expires <= now:
                rejected.append("approval_expired")
                continue
            if not self._consume_egress_approval(approval_id, action_hash):
                rejected.append("approval_used")
                continue
            return approval_id
        return None

    def _authorize(self, host: str, port: int, *, method: str = "", path: str = "", protocol: str = "http"):
        if not getattr(self.audit, "healthy", False):
            return False, "audit_unavailable", [], None, "", "", "", "", None
        resolved_ips = None
        addrs = []
        try:
            raw = host.strip().strip("[]")
            try:
                literal = ipaddress.ip_address(raw)
                if isinstance(literal, ipaddress.IPv6Address) and literal.ipv4_mapped is not None:
                    literal = literal.ipv4_mapped
                addrs = [literal]
                resolved_ips = [str(literal)]
            except ValueError:
                infos = socket.getaddrinfo(raw, port, type=socket.SOCK_STREAM)
                seen = set()
                for info in infos:
                    addr = ipaddress.ip_address(info[4][0])
                    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                        addr = addr.ipv4_mapped
                    if addr not in seen:
                        seen.add(addr)
                        addrs.append(addr)
                resolved_ips = [str(addr) for addr in addrs]
                if not addrs:
                    return False, "dns_no_addresses", [], None, "", "", "", "", None
        except OSError:
            return False, "dns_resolution_failed", [], None, "", "", "", "", None

        for addr in addrs:
            if any(addr.version == net.version and addr in net for net in self.blocked_networks):
                return False, "platform_network", addrs, None, "", "", "", "", None
        body, digest, error = self.policy_store.get()
        if body is None:
            return False, error or "policy_unavailable", addrs, None, "", "", "", "", None
        try:
            decision = scope_policy.evaluate_policy(
                body,
                host=host,
                port=port,
                path=path if path else None,
                method=method if method else None,
                resolved_ips=resolved_ips,
            )
        except scope_policy.ScopePolicyError as exc:
            return False, f"policy_evaluation_error:{type(exc).__name__}", addrs, None, body, digest, "", "", None
        if not decision.allowed:
            return False, decision.reason, addrs, None, body, digest, "", "", None
        state = self._load_control_state()
        if state is None:
            return False, "control_state_invalid", addrs, None, body, digest, decision.target_id or "", "", None
        if state.get("killed"):
            return False, "kill_switch", addrs, None, body, digest, decision.target_id or "", "", None
        budget_ok, budget_reason = self._reserve_budget(state)
        if not budget_ok:
            return False, budget_reason, addrs, None, body, digest, decision.target_id or "", "", None
        assessment = self.approval_policy.evaluate_http(
            task_id=self.config.task_id,
            host=host,
            port=port,
            method=method or ("CONNECT" if protocol in ("https-connect", "socks5") else "GET"),
            path=path or "/",
            policy_digest=digest,
            protocol=protocol,
        )
        action_hash = assessment.action_hash
        approval_id = None
        if assessment.decision == "deny":
            rule_id = assessment.rule_id or assessment.reason
            return False, f"policy_rule:{rule_id}", addrs, None, body, digest, decision.target_id or "", action_hash, None
        if assessment.decision == "ask":
            rejected = []
            approval_id = self._approval_for_http(state, action_hash, rejected)
            if approval_id is None:
                reason = rejected[-1] if rejected else "approval_required"
                return False, reason, addrs, None, body, digest, decision.target_id or "", action_hash, None
        return True, decision.reason, addrs, addrs[0], body, digest, decision.target_id or "", action_hash, approval_id

    def _capture_auth(self) -> str:
        password = f"{self.capture_direct_port}:{self.capture_token}"
        task_id = str(self.config.task_id or "")
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", task_id) and ".." not in task_id:
            password += ":" + task_id
        encoded = base64.b64encode(f"artex-capture:{password}".encode("utf-8")).decode("ascii")
        return "Basic " + encoded

    def _capture_upstream_addr(self):
        raw = self.capture_upstream.strip()
        if not raw:
            raise OSError("capture upstream is empty")
        if "://" in raw:
            parsed = urllib.parse.urlsplit(raw)
            host = parsed.hostname or ""
            port = parsed.port or 8788
        else:
            try:
                host, port = _parse_host_port(raw, 8788)
            except ValueError as exc:
                raise OSError("invalid capture upstream") from exc
        if not host or not (0 < int(port) < 65536):
            raise OSError("invalid capture upstream")
        return host, int(port)

    def _capture_connect(self, host: str, port: int):
        up_host, up_port = self._capture_upstream_addr()
        sock = socket.create_connection((up_host, up_port), timeout=UPSTREAM_TIMEOUT)
        sock.settimeout(UPSTREAM_TIMEOUT)
        target = f"[{host}]:{port}" if ":" in host and not host.startswith("[") else f"{host}:{port}"
        try:
            req = (
                f"CONNECT {target} HTTP/1.1\r\n"
                f"Host: {target}\r\n"
                f"Proxy-Authorization: {self._capture_auth()}\r\n"
                "Proxy-Connection: keep-alive\r\n\r\n"
            ).encode("latin1")
            sock.sendall(req)
            lines, rest = _recv_head(sock)
            if not lines:
                raise OSError("capture upstream closed connection")
            parts = lines[0].decode("latin1", errors="replace").split(" ", 2)
            if len(parts) < 2 or not parts[1].isdigit() or int(parts[1]) != 200:
                status = lines[0].decode("latin1", errors="replace")[:120]
                raise OSError(f"capture upstream CONNECT failed: {status}")
            sock.settimeout(None)
            return sock, rest
        except OSError:
            try:
                sock.close()
            except OSError:
                pass
            raise
        except Exception as exc:
            try:
                sock.close()
            except OSError:
                pass
            raise OSError(f"capture upstream error: {type(exc).__name__}") from exc

    def _connect(self, addrs, port: int):
        last_error = None
        for addr in addrs:
            for attempt in range(2):
                try:
                    sock = socket.create_connection((str(addr), port), timeout=UPSTREAM_TIMEOUT)
                    sock.settimeout(None)
                    return sock, addr
                except OSError as exc:
                    last_error = exc
                    if attempt == 0:
                        time.sleep(0.15)
        raise last_error or OSError("no address")

    def _audit(self, **fields):
        if self.log_prefix and isinstance(fields.get("protocol"), str) and not fields["protocol"].startswith(self.log_prefix):
            fields["protocol"] = self.log_prefix + fields["protocol"]
        try:
            return self.audit.log(**fields)
        except AuditLedgerError as exc:
            log.error("audit append failed: %s", exc)
            return None

    def _limits(self, body: dict):
        limits = body["spec"]["limits"]
        return limits["requestsPerSecond"], limits["maxConcurrent"], limits["maxRequestBodyBytes"]

    def _check_rate_and_limits(
        self,
        body: dict,
        client_ip: str,
        host: str,
        port: int,
        protocol: str,
        policy_digest: str = "",
        resolved_ip: str = "",
    ):
        rps, max_concurrent, _ = self._limits(body)
        if not self.rate_limiter.allow(rps):
            self._audit(
                host=host,
                port=port,
                resolved_ip=resolved_ip,
                protocol=protocol,
                decision="deny",
                reason="rate_limited",
                policy_digest=policy_digest,
                client_ip=client_ip,
            )
            return None, "rate_limited"
        if not self.gate.acquire(max_concurrent):
            self._audit(
                host=host,
                port=port,
                resolved_ip=resolved_ip,
                protocol=protocol,
                decision="deny",
                reason="max_concurrent",
                policy_digest=policy_digest,
                client_ip=client_ip,
            )
            return None, "max_concurrent"
        return body, ""

    def handle_http_connection(self, client: socket.socket, client_ip: str) -> None:
        started = time.monotonic()
        body = None
        try:
            try:
                lines, rest = _recv_head(client)
            except ValueError:
                _send_http(client, 431, "Request Header Fields Too Large", "header too large")
                return
            if not lines:
                return
            try:
                request_line = lines[0].decode("latin1").strip()
            except UnicodeDecodeError:
                _send_http(client, 400, "Bad Request", "malformed request")
                return
            parts = request_line.split(" ")
            if len(parts) != 3:
                _send_http(client, 400, "Bad Request", "malformed request")
                return
            method, target, version = parts[0].upper(), parts[1], parts[2]
            headers = _parse_headers(lines[1:])
            if not self.direct_leg:
                raw_proxy_auth = _header(headers, "Proxy-Authorization")
                auth = _parse_basic_auth(raw_proxy_auth)
                if not auth or auth[0] != PROXY_USER or not hmac.compare_digest(auth[1], self.token):
                    # A missing header is the normal first leg of Chromium's 407
                    # proxy-auth challenge; only an actually presented credential
                    # that fails is an authentication failure worth auditing.
                    if raw_proxy_auth:
                        self._audit(
                            host="",
                            port=0,
                            resolved_ip="",
                            protocol="http",
                            decision="deny",
                            reason="proxy_auth_failed",
                            client_ip=client_ip,
                        )
                    else:
                        log.debug("proxy challenge issued without credentials client=%s", client_ip)
                    _send_http(
                        client,
                        407,
                        "Proxy Authentication Required",
                        "proxy authentication required",
                        [("Proxy-Authenticate", 'Basic realm="artex-egress"')],
                    )
                    return
            if method == "CONNECT":
                try:
                    host, port = _parse_host_port(target, 443)
                except (ValueError, TypeError):
                    _send_http(client, 400, "Bad Request", "invalid CONNECT target")
                    return
                allowed, reason, addrs, chosen, policy_body, digest, target_id, action_hash, approval_id = self._authorize(
                    host, port, protocol="https-connect"
                )
                if not allowed:
                    if reason == "budget_exhausted":
                        status = 429
                    elif reason in ("budget_unavailable", "budget_state_invalid", "budget_auth_failed") or reason in ("policy_invalid", "policy_unavailable") or reason.startswith("policy_evaluation_error"):
                        status = 503
                    else:
                        status = 403
                    _send_http(client, status, "Forbidden" if status == 403 else "Service Unavailable", f"egress denied: {reason}")
                    extra = {"action_hash": action_hash} if action_hash else {}
                    if approval_id:
                        extra["approval_id"] = approval_id
                    self._audit(
                        host=host,
                        port=port,
                        resolved_ip=",".join(str(a) for a in addrs[:3]),
                        protocol="https-connect",
                        decision="deny",
                        reason=reason,
                        policy_digest=digest,
                        client_ip=client_ip,
                        **extra,
                    )
                    return
                body, err = self._check_rate_and_limits(
                    policy_body,
                    client_ip,
                    host,
                    port,
                    "https-connect",
                    policy_digest=digest,
                    resolved_ip=",".join(str(a) for a in addrs[:3]),
                )
                if body is None:
                    _send_http(client, 429, "Too Many Requests", f"egress denied: {err}")
                    return
                capture_rest = b""
                try:
                    if self.capture_upstream:
                        upstream, capture_rest = self._capture_connect(host, port)
                        chosen = addrs[0] if addrs else None
                    else:
                        upstream, chosen = self._connect(addrs, port)
                except OSError:
                    err_reason = "capture_upstream_unavailable" if self.capture_upstream else "connect_error"
                    _send_http(client, 502, "Bad Gateway", "could not connect to target")
                    self._audit(
                        host=host,
                        port=port,
                        resolved_ip=str(addrs[0]) if addrs else "",
                        protocol="https-connect",
                        decision="error",
                        reason=err_reason,
                        policy_digest=digest,
                        client_ip=client_ip,
                    )
                    self.gate.release()
                    return
                try:
                    client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    if capture_rest:
                        client.sendall(capture_rest)
                    if rest:
                        upstream.sendall(rest)
                    up, down = _relay(client, upstream, IDLE_TIMEOUT)
                    self._audit(
                        host=host,
                        port=port,
                        resolved_ip=str(chosen),
                        protocol="https-connect",
                        decision="allow",
                        byte_count=up + down,
                        reason=target_id,
                        policy_digest=digest,
                        client_ip=client_ip,
                        **({"action_hash": action_hash} if action_hash else {}),
                    )
                finally:
                    upstream.close()
                    self.gate.release()
                return

            if not target.lower().startswith("http://"):
                _send_http(client, 400, "Bad Request", "use CONNECT for https or absolute http:// URL")
                return
            parsed = urllib.parse.urlsplit(target)
            try:
                host = parsed.hostname or ""
                port = parsed.port or 80
            except ValueError:
                _send_http(client, 400, "Bad Request", "invalid target URL")
                return
            if not host:
                _send_http(client, 400, "Bad Request", "missing target host")
                return
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            try:
                path = scope_policy.normalize_request_path(path)
            except scope_policy.ScopePolicyError:
                _send_http(client, 400, "Bad Request", "invalid request path")
                return
            allowed, reason, addrs, chosen, policy_body, digest, target_id, action_hash, approval_id = self._authorize(
                host,
                port,
                method=method,
                path=path,
                protocol="http",
            )
            if not allowed:
                if reason == "budget_exhausted":
                    status = 429
                elif reason in ("budget_unavailable", "budget_state_invalid", "budget_auth_failed") or reason in ("policy_invalid", "policy_unavailable") or reason.startswith("policy_evaluation_error"):
                    status = 503
                else:
                    status = 403
                _send_http(client, status, "Forbidden" if status == 403 else "Service Unavailable", f"egress denied: {reason}")
                extra = {"action_hash": action_hash} if action_hash else {}
                self._audit(
                    host=host,
                    port=port,
                    resolved_ip=",".join(str(a) for a in addrs[:3]),
                    protocol="http",
                    decision="deny",
                    method=method,
                    path=path,
                    reason=reason,
                    policy_digest=digest,
                    client_ip=client_ip,
                    **extra,
                )
                return
            rps, max_concurrent, max_body = self._limits(policy_body)
            content_length = 0
            chunked = False
            for name, value in headers:
                lower = name.lower()
                if lower == "transfer-encoding" and "chunked" in value.lower():
                    chunked = True
                if lower == "content-length":
                    try:
                        content_length = int(value)
                    except ValueError:
                        _send_http(client, 400, "Bad Request", "invalid content-length")
                        return
            if chunked:
                _send_http(client, 411, "Length Required", "chunked proxy uploads are not supported")
                return
            if content_length < 0 or content_length > max_body or len(rest) > max_body:
                _send_http(client, 413, "Payload Too Large", "upload exceeds policy limit")
                self._audit(
                    host=host,
                    port=port,
                    resolved_ip=str(addrs[0]) if addrs else "",
                    protocol="http",
                    decision="deny",
                    method=method,
                    path=path,
                    reason="body_too_large",
                    policy_digest=digest,
                    client_ip=client_ip,
                )
                return
            body, err = self._check_rate_and_limits(
                policy_body,
                client_ip,
                host,
                port,
                "http",
                policy_digest=digest,
                resolved_ip=",".join(str(a) for a in addrs[:3]),
            )
            if body is None:
                _send_http(client, 429, "Too Many Requests", f"egress denied: {err}")
                return
            capture_plain = bool(self.capture_upstream and not self.direct_leg)
            try:
                payload = rest[:content_length] if content_length else b""
                remaining = content_length - len(payload)
                while remaining > 0:
                    chunk = client.recv(min(65536, remaining))
                    if not chunk:
                        raise ValueError("truncated body")
                    payload += chunk
                    remaining -= len(chunk)
                if capture_plain:
                    up_host, up_port = self._capture_upstream_addr()
                    upstream = socket.create_connection((up_host, up_port), timeout=UPSTREAM_TIMEOUT)
                    upstream.settimeout(None)
                    chosen = addrs[0] if addrs else None
                else:
                    upstream, chosen = self._connect(addrs, port)
            except (OSError, ValueError):
                _send_http(client, 400, "Bad Request", "incomplete request body")
                self._audit(
                    host=host,
                    port=port,
                    resolved_ip=str(addrs[0]) if addrs else "",
                    protocol="http",
                    decision="error",
                    method=method,
                    path=path,
                    reason="capture_upstream_unavailable" if capture_plain else "request_body_or_connect_error",
                    policy_digest=digest,
                    client_ip=client_ip,
                )
                self.gate.release()
                return
            try:
                request_target = target if capture_plain else path
                request_headers = [f"{method} {request_target} {version}"]
                has_host = False
                for name, value in headers:
                    lower = name.lower()
                    if lower in HOP_BY_HOP or lower in ("content-length", "host"):
                        continue
                    request_headers.append(f"{name}: {value}")
                host_header = _header(headers, "Host") or (host if port == 80 else f"{host}:{port}")
                has_host = True
                if has_host:
                    request_headers.append(f"Host: {host_header}")
                if content_length > 0 or method in ("POST", "PUT", "PATCH"):
                    request_headers.append(f"Content-Length: {content_length}")
                if capture_plain:
                    request_headers.append(f"Proxy-Authorization: {self._capture_auth()}")
                request_headers.append("Connection: close")
                raw_request = ("\r\n".join(request_headers) + "\r\n\r\n").encode("latin1") + payload
                upstream.sendall(raw_request)
                down = 0
                while True:
                    data = upstream.recv(65536)
                    if not data:
                        break
                    client.sendall(data)
                    down += len(data)
                extra = {"action_hash": action_hash} if action_hash else {}
                if approval_id:
                    extra["approval_id"] = approval_id
                self._audit(
                    host=host,
                    port=port,
                    resolved_ip=str(chosen),
                    protocol="http",
                    decision="allow",
                    byte_count=len(payload) + down,
                    method=method,
                    path=path,
                    reason=target_id,
                    policy_digest=digest,
                    client_ip=client_ip,
                    **extra,
                )
            except (OSError, ValueError):
                self._audit(
                    host=host,
                    port=port,
                    resolved_ip=str(chosen) if chosen else "",
                    protocol="http",
                    decision="error",
                    method=method,
                    path=path,
                    reason="upstream_error",
                    policy_digest=digest,
                    client_ip=client_ip,
                )
            finally:
                upstream.close()
                self.gate.release()
        finally:
            try:
                client.close()
            except OSError:
                pass

    def handle_socks_connection(self, client: socket.socket, client_ip: str) -> None:
        upstream = None
        try:
            client.settimeout(UPSTREAM_TIMEOUT)
            greeting = client.recv(2)
            if len(greeting) != 2 or greeting[0] != 5:
                return
            methods = client.recv(greeting[1])
            if 0x02 not in methods:
                self._audit(
                    host="",
                    port=0,
                    resolved_ip="",
                    protocol="socks5",
                    decision="deny",
                    reason="proxy_auth_failed",
                    client_ip=client_ip,
                )
                client.sendall(b"\x05\xff")
                return
            client.sendall(b"\x05\x02")
            auth_header = client.recv(2)
            if len(auth_header) != 2 or auth_header[0] != 1:
                return
            uname = client.recv(auth_header[1]).decode("utf-8", errors="replace")
            plen = client.recv(1)
            if not plen:
                return
            passwd = client.recv(plen[0]).decode("utf-8", errors="replace")
            if uname != PROXY_USER or not hmac.compare_digest(passwd, self.token):
                self._audit(
                    host="",
                    port=0,
                    resolved_ip="",
                    protocol="socks5",
                    decision="deny",
                    reason="proxy_auth_failed",
                    client_ip=client_ip,
                )
                client.sendall(b"\x01\x01")
                return
            client.sendall(b"\x01\x00")
            header = client.recv(4)
            if len(header) != 4 or header[0] != 5 or header[1] != 1:
                client.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            atyp = header[3]
            if atyp == 1:
                raw = client.recv(4)
                host = str(ipaddress.IPv4Address(raw))
            elif atyp == 4:
                raw = client.recv(16)
                host = str(ipaddress.IPv6Address(raw))
            elif atyp == 3:
                length = client.recv(1)
                if not length:
                    return
                host = client.recv(length[0]).decode("idna")
            else:
                client.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            port_raw = client.recv(2)
            if len(port_raw) != 2:
                return
            port = int.from_bytes(port_raw, "big")
            allowed, reason, addrs, chosen, policy_body, digest, target_id, action_hash, approval_id = self._authorize(
                host, port, protocol="socks5"
            )
            if not allowed:
                client.sendall(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
                self._audit(
                    host=host,
                    port=port,
                    resolved_ip=",".join(str(a) for a in addrs[:3]),
                    protocol="socks5",
                    decision="deny",
                    reason=reason,
                    policy_digest=digest,
                    client_ip=client_ip,
                    **({"action_hash": action_hash} if action_hash else {}),
                )
                return
            body, err = self._check_rate_and_limits(
                policy_body,
                client_ip,
                host,
                port,
                "socks5",
                policy_digest=digest,
                resolved_ip=",".join(str(a) for a in addrs[:3]),
            )
            if body is None:
                client.sendall(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            try:
                upstream, chosen = self._connect(addrs, port)
            except OSError:
                client.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                self._audit(
                    host=host,
                    port=port,
                    resolved_ip=str(addrs[0]) if addrs else "",
                    protocol="socks5",
                    decision="error",
                    reason="connect_error",
                    policy_digest=digest,
                    client_ip=client_ip,
                )
                self.gate.release()
                return
            try:
                client.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                client.settimeout(None)
                up, down = _relay(client, upstream, IDLE_TIMEOUT)
                self._audit(
                    host=host,
                    port=port,
                    resolved_ip=str(chosen),
                    protocol="socks5",
                    decision="allow",
                    byte_count=up + down,
                    reason=target_id,
                    policy_digest=digest,
                    client_ip=client_ip,
                    **({"action_hash": action_hash} if action_hash else {}),
                )
            finally:
                if upstream is not None:
                    upstream.close()
                self.gate.release()
        except (OSError, UnicodeDecodeError, ValueError):
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass


class HTTPProxyHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.egress.handle_http_connection(self.request, self.client_address[0])


class SOCKSProxyHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.egress.handle_socks_connection(self.request, self.client_address[0])


def start_proxy(config: ProxyConfig) -> EgressProxy:
    if config.capture_upstream and not config.capture_token:
        raise RuntimeError("ARTEX_CAPTURE_UPSTREAM requires ARTEX_CAPTURE_TOKEN")
    egress = EgressProxy(config)
    egress.http_server = ProxyTCPServer((config.bind_host, config.http_port), HTTPProxyHandler, egress)
    egress.socks_server = ProxyTCPServer((config.bind_host, config.socks_port), SOCKSProxyHandler, egress)
    egress.bootstrap_server = ThreadingHTTPServer((egress.bootstrap_bind, config.bootstrap_port), BootstrapHandler)
    egress.bootstrap_server.egress = egress
    servers = [egress.http_server, egress.socks_server, egress.bootstrap_server]
    if config.capture_upstream:
        direct = EgressProxy(
            config,
            shared_audit=egress.audit,
            shared_policy_store=egress.policy_store,
            direct_leg=True,
            log_prefix="capture-",
        )
        direct.http_server = ProxyTCPServer((config.bind_host, config.capture_direct_port), HTTPProxyHandler, direct)
        egress.direct = direct
        egress.direct_http_server = direct.http_server
        servers.append(direct.http_server)
    for server in servers:
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True).start()
    log.info(
        "egress-proxy ready task=%s http=%s:%d socks=%s:%d bootstrap=%s:%d policy=%s capture_upstream=%s direct_port=%d",
        config.task_id,
        config.bind_host,
        egress.http_server.server_address[1],
        config.bind_host,
        egress.socks_server.server_address[1],
        egress.bootstrap_bind,
        egress.bootstrap_server.server_address[1],
        config.policy_file,
        config.capture_upstream or "-",
        config.capture_direct_port,
    )
    return egress


def stop_proxy(egress: EgressProxy) -> None:
    for server in (egress.http_server, egress.socks_server, egress.bootstrap_server, egress.direct_http_server):
        if server is not None:
            try:
                server.shutdown()
                server.server_close()
            except Exception:
                pass
    if getattr(egress, "_owns_audit", True):
        egress.audit.close()


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)sZ %(levelname)s %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
        stream=sys.stderr,
        force=True,
    )
    logging.Formatter.converter = time.gmtime
    config = ProxyConfig(
        task_id=os.environ.get("ARTEX_TASK_ID", "unknown").strip() or "unknown",
        http_port=int(os.environ.get("ARTEX_PROXY_PORT", "3128")),
        socks_port=int(os.environ.get("ARTEX_SOCKS_PORT", "1080")),
        bootstrap_port=int(os.environ.get("ARTEX_PROXY_BOOTSTRAP_PORT", "8088")),
        bootstrap_bind=os.environ.get("ARTEX_PROXY_BOOTSTRAP_BIND") or None,
        audit_path=os.environ.get("ARTEX_EGRESS_LOG_PATH", "/audit/egress.jsonl"),
        audit_anchor_path=os.environ.get("ARTEX_EGRESS_ANCHOR_PATH") or None,
        run_id=os.environ.get("ARTEX_RUN_ID") or None,
        actor=(os.environ.get("ARTEX_AGENT") or os.environ.get("ARTEX_ACTOR")) or None,
        tool=os.environ.get("ARTEX_TOOL") or None,
        policy_file=os.environ.get("ARTEX_PROXY_POLICY_FILE", "/audit/policy.yaml"),
        trusted_keys_file=os.environ.get("ARTEX_PROXY_TRUSTED_KEYS", "/audit/trusted_keys.json"),
        control_state_file=os.environ.get("ARTEX_PROXY_CONTROL_STATE", "/audit/control-state.json"),
        capture_upstream=os.environ.get("ARTEX_CAPTURE_UPSTREAM", "").strip(),
        capture_token=os.environ.get("ARTEX_CAPTURE_TOKEN", "").strip(),
        capture_direct_port=int(os.environ.get("ARTEX_CAPTURE_DIRECT_PORT", "3129")),
    )
    try:
        egress = start_proxy(config)
    except Exception as exc:
        log.error("failed to start egress proxy: %s", exc)
        return 1
    stop = threading.Event()

    def _stop(signum, frame):
        stop.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    while not stop.wait(1.0):
        pass
    stop_proxy(egress)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
