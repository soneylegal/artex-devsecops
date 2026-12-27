import logging
import os
import select
import signal
import socket
import socketserver
import threading
import time

from . import config

log = logging.getLogger("gateway.forwarder")


def _parse_endpoint(value: str) -> tuple[str, int]:
    raw = value.strip()
    if raw.startswith("["):
        end = raw.find("]")
        host = raw[1:end]
        port = int(raw[end + 2 :])
        return host, port
    host, _, port_text = raw.rpartition(":")
    if not host:
        raise ValueError(f"invalid endpoint: {value}")
    return host, int(port_text)


def _parse_map(value: str) -> list[tuple[tuple[str, int], tuple[str, int]]]:
    pairs = []
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        listen_raw, separator, upstream_raw = part.partition("=")
        if not separator:
            raise ValueError(f"invalid forward mapping: {part}")
        pairs.append((_parse_endpoint(listen_raw), _parse_endpoint(upstream_raw)))
    if not pairs:
        raise ValueError("FORWARD_MAP is empty")
    return pairs


class ForwardHandler(socketserver.BaseRequestHandler):
    def handle(self):
        client: socket.socket = self.request
        upstream_target = self.server.upstream
        listen_target = self.server.server_address
        client.settimeout(10)
        try:
            upstream = socket.create_connection(upstream_target, timeout=10)
        except OSError as exc:
            log.warning(
                "FORWARD listen=%s:%d upstream=%s:%d action=connect_error error=%s",
                listen_target[0],
                listen_target[1],
                upstream_target[0],
                upstream_target[1],
                exc,
            )
            return

        client.settimeout(None)
        upstream.settimeout(None)
        upload = 0
        download = 0
        started = time.monotonic()
        try:
            while True:
                readable, _, _ = select.select([client, upstream], [], [], 300)
                if not readable:
                    break
                if client in readable:
                    data = client.recv(65536)
                    if not data:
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
            pass
        except OSError as exc:
            log.warning("FORWARD action=io_error error=%s", exc)
        finally:
            for sock in (client, upstream):
                try:
                    sock.close()
                except OSError:
                    pass
        log.info(
            "FORWARD listen=%s:%d upstream=%s:%d up=%d down=%d duration_ms=%d",
            listen_target[0],
            listen_target[1],
            upstream_target[0],
            upstream_target[1],
            upload,
            download,
            int((time.monotonic() - started) * 1000),
        )


class ForwardServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, listen: tuple[str, int], upstream: tuple[str, int]):
        self.upstream = upstream
        super().__init__(listen, ForwardHandler)


def main() -> None:
    config.setup_logging()
    pairs = _parse_map(os.environ.get("FORWARD_MAP", "127.0.0.1:8787=10.66.0.10:8787"))
    servers = []
    for listen, upstream in pairs:
        server = ForwardServer(listen, upstream)
        servers.append(server)
        log.info("forwarding %s:%d -> %s:%d", listen[0], listen[1], upstream[0], upstream[1])

    stop = threading.Event()

    def _request_stop(signum, frame):
        stop.set()

    signal.signal(signal.SIGTERM, _request_stop)
    signal.signal(signal.SIGINT, _request_stop)

    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()

    try:
        while not stop.wait(1.0):
            pass
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    main()
