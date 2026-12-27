import logging
import select
import socket
import socketserver
import time
from urllib.parse import urlsplit

from . import config

log = logging.getLogger("gateway.webproxy")

MAX_HEADER_BYTES = 32768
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


class HeaderTooLarge(Exception):
    pass


def _recv_request_head(sock: socket.socket) -> tuple[list[bytes], bytes]:
    buffer = b""
    while b"\r\n\r\n" not in buffer and b"\n\n" not in buffer:
        chunk = sock.recv(4096)
        if not chunk:
            return [], b""
        buffer += chunk
        if len(buffer) > MAX_HEADER_BYTES:
            raise HeaderTooLarge()
    if b"\r\n\r\n" in buffer:
        head, rest = buffer.split(b"\r\n\r\n", 1)
        lines = head.split(b"\r\n")
    else:
        head, rest = buffer.split(b"\n\n", 1)
        lines = head.split(b"\n")
    return lines, rest


def _send_error(sock: socket.socket, status: int, reason: str, message: str) -> None:
    body = (message + "\n").encode("utf-8")
    response = (
        f"HTTP/1.1 {status} {reason}\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii") + body
    try:
        sock.sendall(response)
    except OSError:
        pass


def _parse_headers(lines: list[bytes]) -> list[tuple[str, str]]:
    parsed: list[tuple[str, str]] = []
    for raw in lines:
        if b":" not in raw:
            continue
        name_raw, value_raw = raw.split(b":", 1)
        name = name_raw.decode("latin1").strip()
        value = value_raw.decode("latin1").strip()
        if not name or any(ord(char) < 33 for char in name):
            continue
        if any((ord(char) < 32 and char != "\t") or ord(char) == 127 for char in value):
            continue
        parsed.append((name, value))
    return parsed


def _parse_connect_target(raw: str) -> tuple[str, int]:
    value = raw.strip()
    if not value or any(ch.isspace() or ord(ch) < 32 for ch in value):
        raise ValueError("invalid CONNECT target")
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
            port = 443
    elif value.count(":") == 1:
        host, port_text = value.rsplit(":", 1)
        port = int(port_text) if port_text else 443
    elif ":" in value:
        raise ValueError("invalid target")
    else:
        host, port = value, 443
    if not host or not (0 < port < 65536):
        raise ValueError("invalid host or port")
    return host, port


def _read_exact(sock: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        piece = sock.recv(size - len(chunks))
        if not piece:
            raise ConnectionError("unexpected EOF from client")
        chunks.extend(piece)
    return bytes(chunks)


def _safe_path_for_log(path: str) -> str:
    base = path.split("#", 1)[0].split("?", 1)[0]
    cleaned = "".join(ch if 32 <= ord(ch) < 127 and ch != " " else "_" for ch in base)
    return cleaned[:300] or "/"


class WebProxyHandler(socketserver.BaseRequestHandler):
    def handle(self):
        client: socket.socket = self.request
        client.settimeout(20)
        started = time.monotonic()
        try:
            lines, rest = _recv_request_head(client)
            if not lines:
                return
            request_line = lines[0].decode("latin1").strip()
            parts = request_line.split(" ")
            if len(parts) != 3:
                _send_error(client, 400, "Bad Request", "malformed proxy request")
                log.info("WEB action=deny reason=malformed_request duration_ms=%d", self._elapsed(started))
                return
            method, target, version = parts
            method = method.upper()
            headers = _parse_headers(lines[1:])

            if method == "CONNECT":
                self._handle_connect(client, target, rest, started)
            elif target.lower().startswith("http://"):
                self._handle_http(client, method, target, version, headers, rest, started)
            elif target.lower().startswith("https://"):
                _send_error(client, 400, "Bad Request", "use CONNECT for https")
                log.info("WEB action=deny reason=use_connect_for_https duration_ms=%d", self._elapsed(started))
            else:
                _send_error(client, 400, "Bad Request", "proxy accepts absolute http:// URLs or CONNECT")
                log.info("WEB action=deny reason=invalid_target duration_ms=%d", self._elapsed(started))
        except HeaderTooLarge:
            _send_error(client, 431, "Request Header Fields Too Large", "proxy header too large")
            log.info("WEB action=deny reason=header_too_large duration_ms=%d", self._elapsed(started))
        except (BrokenPipeError, ConnectionResetError):
            log.info("WEB action=closed reason=client_closed duration_ms=%d", self._elapsed(started))
        except socket.timeout:
            log.info("WEB action=closed reason=client_timeout duration_ms=%d", self._elapsed(started))
        except Exception as exc:
            log.warning("WEB action=error reason=%s duration_ms=%d", type(exc).__name__, self._elapsed(started))

    @staticmethod
    def _elapsed(started: float) -> int:
        return int((time.monotonic() - started) * 1000)

    def _handle_connect(self, client: socket.socket, target: str, rest: bytes, started: float) -> None:
        try:
            host, port = _parse_connect_target(target)
        except (ValueError, TypeError):
            _send_error(client, 400, "Bad Request", "invalid CONNECT target")
            log.info("WEB CONNECT action=deny reason=invalid_target duration_ms=%d", self._elapsed(started))
            return

        allowed, policy = config.host_allowed(host)
        if not allowed:
            _send_error(client, 403, "Forbidden", "destination blocked by lab egress policy")
            log.info(
                "WEB CONNECT host=%s port=%d action=deny policy=%s reason=%s duration_ms=%d",
                host,
                port,
                policy,
                policy,
                self._elapsed(started),
            )
            return

        if len(rest) > config.MAX_UPLOAD_BYTES:
            _send_error(client, 413, "Payload Too Large", "upload exceeds per-connection limit")
            log.info(
                "WEB CONNECT host=%s port=%d policy=%s action=upload_limit up=%d duration_ms=%d",
                host,
                port,
                policy,
                len(rest),
                self._elapsed(started),
            )
            return

        try:
            upstream = socket.create_connection((host, port), timeout=15)
        except OSError as exc:
            _send_error(client, 502, "Bad Gateway", "could not connect to upstream")
            log.info(
                "WEB CONNECT host=%s port=%d policy=%s action=connect_error error=%s duration_ms=%d",
                host,
                port,
                policy,
                exc,
                self._elapsed(started),
            )
            return

        upload = 0
        download = 0
        outcome = "allow"
        try:
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            if rest:
                upstream.sendall(rest)
                upload += len(rest)
            upstream.settimeout(None)
            client.settimeout(None)
            while True:
                readable, _, _ = select.select(
                    [client, upstream], [], [], config.PROXY_IDLE_TIMEOUT
                )
                if not readable:
                    outcome = "idle_timeout"
                    break
                if client in readable:
                    data = client.recv(65536)
                    if not data:
                        break
                    if upload + len(data) > config.MAX_UPLOAD_BYTES:
                        outcome = "upload_limit"
                        break
                    upload += len(data)
                    upstream.sendall(data)
                if upstream in readable:
                    data = upstream.recv(65536)
                    if not data:
                        break
                    download += len(data)
                    client.sendall(data)
        except (BrokenPipeError, ConnectionResetError):
            outcome = "reset"
        except OSError as exc:
            outcome = f"io_error:{type(exc).__name__}"
        finally:
            try:
                upstream.close()
            except OSError:
                pass

        log.info(
            "WEB CONNECT host=%s port=%d policy=%s action=%s up=%d down=%d duration_ms=%d",
            host,
            port,
            policy,
            outcome,
            upload,
            download,
            self._elapsed(started),
        )

    def _handle_http(
        self,
        client: socket.socket,
        method: str,
        target: str,
        version: str,
        headers: list[tuple[str, str]],
        rest: bytes,
        started: float,
    ) -> None:
        parsed = urlsplit(target)
        try:
            host = parsed.hostname or ""
            port = parsed.port or 80
        except ValueError:
            _send_error(client, 400, "Bad Request", "invalid target URL")
            log.info("WEB HTTP action=deny reason=invalid_url duration_ms=%d", self._elapsed(started))
            return
        if not host:
            _send_error(client, 400, "Bad Request", "missing host in URL")
            log.info("WEB HTTP action=deny reason=missing_host duration_ms=%d", self._elapsed(started))
            return

        path = parsed.path or "/"
        if parsed.query:
            path = path + "?" + parsed.query
        if any(ord(ch) < 32 for ch in path) or any(ord(ch) < 32 for ch in host):
            _send_error(client, 400, "Bad Request", "control characters in target")
            log.info("WEB HTTP action=deny reason=invalid_target duration_ms=%d", self._elapsed(started))
            return

        allowed, policy = config.host_allowed(host)
        log_path = _safe_path_for_log(path)
        if not allowed:
            _send_error(client, 403, "Forbidden", "destination blocked by lab egress policy")
            log.info(
                "WEB HTTP %s host=%s port=%d path=%s action=deny policy=%s duration_ms=%d",
                method,
                host,
                port,
                log_path,
                policy,
                self._elapsed(started),
            )
            return

        content_length = 0
        for name, value in headers:
            lower = name.lower()
            if lower == "transfer-encoding":
                _send_error(client, 411, "Length Required", "chunked proxy uploads are not supported")
                log.info(
                    "WEB HTTP %s host=%s port=%d path=%s action=deny reason=chunked_upload policy=%s duration_ms=%d",
                    method,
                    host,
                    port,
                    log_path,
                    policy,
                    self._elapsed(started),
                )
                return
            if lower == "content-length":
                try:
                    content_length = int(value)
                except ValueError:
                    _send_error(client, 400, "Bad Request", "invalid Content-Length")
                    log.info("WEB HTTP action=deny reason=invalid_content_length duration_ms=%d", self._elapsed(started))
                    return
        if content_length < 0:
            _send_error(client, 400, "Bad Request", "invalid Content-Length")
            log.info("WEB HTTP action=deny reason=invalid_content_length duration_ms=%d", self._elapsed(started))
            return
        if content_length > config.MAX_UPLOAD_BYTES or len(rest) > config.MAX_UPLOAD_BYTES:
            _send_error(client, 413, "Payload Too Large", "upload exceeds per-connection limit")
            log.info(
                "WEB HTTP %s host=%s port=%d path=%s policy=%s action=upload_limit up=%d duration_ms=%d",
                method,
                host,
                port,
                log_path,
                policy,
                content_length,
                self._elapsed(started),
            )
            return

        try:
            body = rest[:content_length] if content_length else b""
            remaining = content_length - len(body)
            if remaining > 0:
                body += _read_exact(client, remaining)
        except (ConnectionError, socket.timeout, OSError):
            _send_error(client, 400, "Bad Request", "incomplete request body")
            log.info("WEB HTTP %s host=%s port=%d path=%s action=deny reason=incomplete_body duration_ms=%d", method, host, port, log_path, self._elapsed(started))
            return

        header_lines = [f"{method} {path} {version}"]
        saw_host = False
        for name, value in headers:
            lower = name.lower()
            if lower in HOP_BY_HOP or lower in ("content-length", "host"):
                continue
            header_lines.append(f"{name}: {value}")
        upstream_host = host if port == 80 else f"{host}:{port}"
        header_lines.append(f"Host: {upstream_host}")
        if content_length > 0 or method in ("POST", "PUT", "PATCH"):
            header_lines.append(f"Content-Length: {content_length}")
        header_lines.append("Connection: close")
        raw_request = ("\r\n".join(header_lines) + "\r\n\r\n").encode("latin1") + body

        try:
            upstream = socket.create_connection((host, port), timeout=15)
        except OSError as exc:
            _send_error(client, 502, "Bad Gateway", "could not connect to upstream")
            log.info(
                "WEB HTTP %s host=%s port=%d path=%s policy=%s action=connect_error error=%s duration_ms=%d",
                method,
                host,
                port,
                log_path,
                policy,
                exc,
                self._elapsed(started),
            )
            return

        download = 0
        outcome = "allow"
        try:
            upstream.sendall(raw_request)
            upstream.settimeout(None)
            while True:
                readable, _, _ = select.select([upstream], [], [], config.PROXY_IDLE_TIMEOUT)
                if not readable:
                    outcome = "idle_timeout"
                    break
                data = upstream.recv(65536)
                if not data:
                    break
                download += len(data)
                try:
                    client.sendall(data)
                except (BrokenPipeError, ConnectionResetError):
                    outcome = "reset"
                    break
        except OSError as exc:
            outcome = f"io_error:{type(exc).__name__}"
        finally:
            try:
                upstream.close()
            except OSError:
                pass

        log.info(
            "WEB HTTP %s host=%s port=%d path=%s policy=%s action=%s up=%d down=%d duration_ms=%d",
            method,
            host,
            port,
            log_path,
            policy,
            outcome,
            content_length,
            download,
            self._elapsed(started),
        )


class WebProxyServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True


def create_server() -> WebProxyServer:
    return WebProxyServer((config.WEB_HOST, config.WEB_PORT), WebProxyHandler)
