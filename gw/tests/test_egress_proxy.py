import base64
import json
import socket
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gateway import approval_policy, audit_ledger, egress_proxy, scope_policy


def _ts(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def write_policy(directory: Path, *, target_ip: str, target_port: int, paths=None, methods=None):
    now = datetime.now(timezone.utc)
    start, end = _ts(now - timedelta(minutes=5)), _ts(now + timedelta(hours=2))
    target = {"id": "target", "type": "ip", "value": target_ip, "ports": [target_port]}
    if paths is not None:
        target["paths"] = list(paths)
    if methods is not None:
        target["methods"] = list(methods)
    raw = {
        "apiVersion": scope_policy.API_VERSION,
        "kind": scope_policy.KIND,
        "metadata": {
            "name": "proxy-test",
            "project": "artex-test",
            "owner": "tester",
            "ticket": "T-1",
            "validFrom": start,
            "expiresAt": end,
        },
        "spec": {
            "defaultAction": "deny",
            "targets": [target],
            "deny": [{"id": "metadata", "type": "ip", "value": "169.254.169.254"}],
            "window": {"start": start, "end": end},
            "limits": {
                "requestsPerSecond": 100,
                "maxConcurrent": 4,
                "maxRequestBodyBytes": 4096,
                "budgets": {"tokens": 1000, "turns": 2, "costUsd": 0.1, "wallClockSeconds": 60},
            },
            "credentials": [],
            "forbiddenActions": ["destructive_write"],
            "approvers": ["tester"],
            "redirects": {"maxHops": 1, "revalidate": True},
        },
    }
    key = Ed25519PrivateKey.generate()
    signed = scope_policy.sign_policy(
        raw, private_key=key, key_id="test-key", approved_by="tester", approved_at=start
    )
    raw_pub = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    (directory / "policy.yaml").write_text(yaml.safe_dump(signed, sort_keys=False), encoding="utf-8")
    (directory / "trusted_keys.json").write_text(
        json.dumps({"keys": {"test-key": base64.b64encode(raw_pub).decode("ascii")}}) + "\n",
        encoding="utf-8",
    )


class FakeUpstreamHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    paths = []

    def log_message(self, fmt, *args):
        pass

    def _respond(self, status, body):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)
        self.close_connection = True

    def do_GET(self):
        type(self).paths.append(("GET", self.path))
        if self.path == "/api/health":
            self._respond(200, '{"status":"ok","service":"proxy-test-target"}')
        else:
            self._respond(200, '{"admin":true}')

    def do_POST(self):
        type(self).paths.append(("POST", self.path))
        self._respond(200, '{"posted":true}')


class ProxyPolicyStoreTests(unittest.TestCase):
    def test_missing_valid_and_tampered_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            store = egress_proxy.PolicyStore(
                str(directory / "policy.yaml"), str(directory / "trusted_keys.json")
            )
            body, digest, error = store.get()
            self.assertIsNone(body)
            self.assertEqual(error, "policy_invalid")
            write_policy(directory, target_ip="192.0.2.10", target_port=13000)
            body, digest, error = store.get()
            self.assertIsNotNone(body)
            self.assertTrue(digest.startswith("sha256:"))
            self.assertEqual(error, "")
            tampered = yaml.safe_load((directory / "policy.yaml").read_text(encoding="utf-8"))
            tampered["spec"]["targets"][0]["ports"] = [13001]
            (directory / "policy.yaml").write_text(yaml.safe_dump(tampered), encoding="utf-8")
            body, digest, error = store.get()
            self.assertIsNone(body)
            self.assertEqual(error, "policy_invalid")


class EgressProxyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        FakeUpstreamHandler.paths = []
        self.upstream = ThreadingHTTPServer(("127.0.0.1", 0), FakeUpstreamHandler)
        self.upstream_port = self.upstream.server_address[1]
        self.upstream_thread = threading.Thread(target=self.upstream.serve_forever, daemon=True)
        self.upstream_thread.start()
        self.addCleanup(self._stop_upstream)
        write_policy(
            self.dir,
            target_ip="127.0.0.1",
            target_port=self.upstream_port,
            paths=["/api/health"],
            methods=["GET", "HEAD"],
        )
        hard_patch = mock.patch.object(
            scope_policy,
            "HARD_DENIED_V4",
            tuple(net for net in scope_policy.HARD_DENIED_V4 if str(net) != "127.0.0.0/8"),
        )
        hard_patch.start()
        self.addCleanup(hard_patch.stop)
        config = egress_proxy.ProxyConfig(
            task_id="unit-task",
            http_port=0,
            socks_port=0,
            bootstrap_port=0,
            bind_host="127.0.0.1",
            bootstrap_bind="127.0.0.1",
            audit_path=str(self.dir / "egress.jsonl"),
            policy_file=str(self.dir / "policy.yaml"),
            trusted_keys_file=str(self.dir / "trusted_keys.json"),
            control_state_file=str(self.dir / "control-state.json"),
            blocked_networks=[],
        )
        self.proxy = egress_proxy.start_proxy(config)
        self.addCleanup(egress_proxy.stop_proxy, self.proxy)
        self.http_port = self.proxy.http_server.server_address[1]
        self.socks_port = self.proxy.socks_server.server_address[1]
        self.bootstrap_port = self.proxy.bootstrap_server.server_address[1]
        self.auth = "Basic " + base64.b64encode(
            f"{egress_proxy.PROXY_USER}:{self.proxy.token}".encode("utf-8")
        ).decode("ascii")

    def _stop_upstream(self):
        self.upstream.shutdown()
        self.upstream.server_close()
        self.upstream_thread.join(timeout=5)

    def _raw_http(self, request: bytes) -> bytes:
        with socket.create_connection(("127.0.0.1", self.http_port), timeout=5) as sock:
            sock.settimeout(5)
            sock.sendall(request)
            chunks = []
            while True:
                try:
                    data = sock.recv(65536)
                except socket.timeout:
                    break
                if not data:
                    break
                chunks.append(data)
        return b"".join(chunks)

    def _proxy_request(self, method: str, url: str, *, auth=None, body: bytes = b"") -> bytes:
        lines = [f"{method} {url} HTTP/1.1", f"Host: {url.split('/')[2]}"]
        if auth is not None:
            lines.append(f"Proxy-Authorization: {auth}")
        if body:
            lines.append(f"Content-Length: {len(body)}")
        lines.append("Connection: close")
        header = ("\r\n".join(lines) + "\r\n\r\n").encode("latin1")
        return self._raw_http(header + body)

    def _status(self, response: bytes) -> int:
        return int(response.split(b" ", 2)[1])

    def _get_token(self) -> str:
        with socket.create_connection(("127.0.0.1", self.bootstrap_port), timeout=5) as sock:
            sock.sendall(b"GET /bootstrap HTTP/1.1\r\nHost: bootstrap\r\nConnection: close\r\n\r\n")
            chunks = []
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
        payload = b"".join(chunks).split(b"\r\n\r\n", 1)[1]
        return json.loads(payload)["token"]

    def test_bootstrap_issues_task_token(self):
        self.assertEqual(self._get_token(), self.proxy.token)

    def test_http_auth_and_policy_enforcement(self):
        target = f"127.0.0.1:{self.upstream_port}"
        no_auth = self._raw_http(
            f"GET http://{target}/api/health HTTP/1.1\r\nHost: {target}\r\n\r\n".encode()
        )
        self.assertEqual(self._status(no_auth), 407)
        wrong = self._proxy_request(
            "GET", f"http://{target}/api/health", auth="Basic " + base64.b64encode(b"worker:wrong").decode()
        )
        self.assertEqual(self._status(wrong), 407)
        allowed = self._proxy_request("GET", f"http://{target}/api/health", auth=self.auth)
        self.assertEqual(self._status(allowed), 200)
        self.assertIn(b"proxy-test-target", allowed)
        denied_path = self._proxy_request("GET", f"http://{target}/admin", auth=self.auth)
        self.assertEqual(self._status(denied_path), 403)
        denied_method = self._proxy_request("POST", f"http://{target}/api/health", auth=self.auth, body=b"x=1")
        self.assertEqual(self._status(denied_method), 403)
        denied_host = self._proxy_request("GET", "http://192.0.2.1/", auth=self.auth)
        self.assertEqual(self._status(denied_host), 403)
        denied_meta = self._proxy_request("GET", "http://169.254.169.254/latest/meta-data/", auth=self.auth)
        self.assertEqual(self._status(denied_meta), 403)
        query = self._proxy_request(
            "GET", f"http://{target}/api/health?token=supersecret", auth=self.auth
        )
        self.assertIn(self._status(query), (200, 403))
        self.assertNotIn(("GET", "/admin"), FakeUpstreamHandler.paths)
        self.assertNotIn(("POST", "/api/health"), FakeUpstreamHandler.paths)
        audit = (self.dir / "egress.jsonl").read_text(encoding="utf-8")
        self.assertIn('"decision":"allow"', audit)
        self.assertIn('"decision":"deny"', audit)
        self.assertNotIn("worker:", audit)
        self.assertNotIn("Proxy-Authorization", audit)
        self.assertNotIn(self.proxy.token, audit)
        self.assertNotIn("supersecret", audit)
        result = audit_ledger.verify_ledger(
            str(self.dir / "egress.jsonl"), anchor_path=str(self.dir / "egress.head")
        )
        self.assertTrue(result.ok, result.errors)
        entries = [json.loads(line) for line in audit.splitlines()]
        self.assertTrue(all(entry["event_type"] == "egress_decision" for entry in entries))
        self.assertTrue(all("approval_id" in entry and "policy_digest" in entry for entry in entries))
        auth_failures = [entry for entry in entries if entry["reason"] == "proxy_auth_failed"]
        # A missing header is the normal HTTP 407 challenge; only the wrong credential is audited.
        self.assertEqual(len(auth_failures), 1)
        allow_entries = [entry for entry in entries if entry["decision"] == "allow"]
        self.assertTrue(allow_entries)
        self.assertTrue(allow_entries[0]["policy_digest"].startswith("sha256:"))
        self.assertEqual(allow_entries[0]["path"], "/api/health")

    def test_control_state_kill_switch_denies_immediately(self):
        target = f"127.0.0.1:{self.upstream_port}"
        state_path = self.dir / "control-state.json"
        state_path.write_text(json.dumps({"task_id": "unit-task", "killed": True, "approvals": []}), encoding="utf-8")
        denied = self._proxy_request("GET", f"http://{target}/api/health", auth=self.auth)
        self.assertEqual(self._status(denied), 403)
        state_path.write_text(json.dumps({"task_id": "unit-task", "killed": False, "approvals": []}), encoding="utf-8")
        allowed = self._proxy_request("GET", f"http://{target}/api/health", auth=self.auth)
        self.assertEqual(self._status(allowed), 200)
        state_path.write_text("not-json", encoding="utf-8")
        invalid = self._proxy_request("GET", f"http://{target}/api/health", auth=self.auth)
        self.assertEqual(self._status(invalid), 403)
        audit = [json.loads(line) for line in (self.dir / "egress.jsonl").read_text(encoding="utf-8").splitlines()]
        self.assertTrue(any(e.get("reason") == "kill_switch" for e in audit))
        self.assertTrue(any(e.get("reason") == "control_state_invalid" for e in audit))

    def test_mutating_http_requires_bound_single_use_approval(self):
        write_policy(
            self.dir,
            target_ip="127.0.0.1",
            target_port=self.upstream_port,
            paths=["/api/health"],
            methods=["GET", "HEAD", "POST"],
        )
        target = f"127.0.0.1:{self.upstream_port}"
        body = b"x=1"
        denied = self._proxy_request("POST", f"http://{target}/api/health", auth=self.auth, body=body)
        self.assertEqual(self._status(denied), 403)
        body_obj, digest, error = self.proxy.policy_store.get()
        self.assertEqual(error, "")
        action_hash = approval_policy.http_action_hash(
            task_id="unit-task",
            host="127.0.0.1",
            port=self.upstream_port,
            method="POST",
            path="/api/health",
            policy_digest=digest,
        )
        state_path = self.dir / "control-state.json"
        approval = {
            "id": "apr-0123456789abcdef",
            "action_hash": action_hash,
            "task_id": "unit-task",
            "expires_at": _ts(datetime.now(timezone.utc) + timedelta(minutes=5)),
        }
        state_path.write_text(
            json.dumps({"task_id": "unit-task", "killed": False, "approvals": [approval]}), encoding="utf-8"
        )
        allowed = self._proxy_request("POST", f"http://{target}/api/health", auth=self.auth, body=body)
        self.assertEqual(self._status(allowed), 200)
        reused = self._proxy_request("POST", f"http://{target}/api/health", auth=self.auth, body=body)
        self.assertEqual(self._status(reused), 403)
        state_path.write_text(
            json.dumps(
                {
                    "task_id": "unit-task",
                    "killed": False,
                    "approvals": [
                        {
                            **approval,
                            "id": "apr-fedcba9876543210",
                            "expires_at": _ts(datetime.now(timezone.utc) - timedelta(seconds=5)),
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        expired = self._proxy_request("POST", f"http://{target}/api/health", auth=self.auth, body=body)
        self.assertEqual(self._status(expired), 403)
        audit = [json.loads(line) for line in (self.dir / "egress.jsonl").read_text(encoding="utf-8").splitlines()]
        self.assertTrue(any(e.get("reason") == "approval_required" for e in audit))
        self.assertTrue(any(e.get("reason") == "approval_used" for e in audit))
        self.assertTrue(any(e.get("reason") == "approval_expired" for e in audit))
        allow = [e for e in audit if e.get("decision") == "allow" and e.get("method") == "POST"]
        self.assertEqual(len(allow), 1)
        self.assertEqual(allow[0]["approval_id"], "apr-0123456789abcdef")
        self.assertEqual(allow[0]["action_hash"], action_hash)
        result = audit_ledger.verify_ledger(
            str(self.dir / "egress.jsonl"), anchor_path=str(self.dir / "egress.head")
        )
        self.assertTrue(result.ok, result.errors)

    def test_budget_reserve_endpoint_enforces_request_limit_fail_closed(self):
        calls = {"count": 0}
        allowed = threading.Event()
        allowed.set()

        class BudgetHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_POST(self):
                if not allowed.is_set():
                    self.send_response(503)
                    self.end_headers()
                    return
                length = int(self.headers.get("Content-Length") or "0")
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                if self.headers.get("X-Artex-Budget-Token") != "budget-secret":
                    self.send_response(401)
                    self.end_headers()
                    return
                calls["count"] += 1
                status = 200 if calls["count"] <= 2 else 429
                body = json.dumps({"allowed": status == 200, "reason": "" if status == 200 else "task_budget_exhausted:t1:requests"}).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        budget_server = ThreadingHTTPServer(("127.0.0.1", 0), BudgetHandler)
        thread = threading.Thread(target=budget_server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(lambda: (budget_server.shutdown(), budget_server.server_close(), thread.join(timeout=5)))
        target = f"127.0.0.1:{self.upstream_port}"
        state_path = self.dir / "control-state.json"
        state_path.write_text(
            json.dumps(
                {
                    "task_id": "unit-task",
                    "killed": False,
                    "approvals": [],
                    "budget": {
                        "enabled": True,
                        "url": f"http://127.0.0.1:{budget_server.server_address[1]}",
                        "token": "budget-secret",
                    },
                }
            ),
            encoding="utf-8",
        )
        for _ in range(2):
            response = self._proxy_request("GET", f"http://{target}/api/health", auth=self.auth)
            self.assertEqual(self._status(response), 200)
        denied = self._proxy_request("GET", f"http://{target}/api/health", auth=self.auth)
        self.assertEqual(self._status(denied), 429)
        allowed.clear()
        unavailable = self._proxy_request("GET", f"http://{target}/api/health", auth=self.auth)
        self.assertEqual(self._status(unavailable), 503)
        self.assertEqual(calls["count"], 3)
        audit = [json.loads(line) for line in (self.dir / "egress.jsonl").read_text(encoding="utf-8").splitlines()]
        self.assertTrue(any(e.get("reason") == "budget_exhausted" for e in audit))
        self.assertTrue(any(e.get("reason") == "budget_unavailable" for e in audit))

    def test_proxy_fails_closed_when_ledger_unavailable(self):
        blocker = self.dir / "blocker"
        blocker.write_text("x", encoding="utf-8")
        config = egress_proxy.ProxyConfig(
            task_id="unit-task",
            http_port=0,
            socks_port=0,
            bootstrap_port=0,
            bind_host="127.0.0.1",
            bootstrap_bind="127.0.0.1",
            audit_path=str(blocker / "egress.jsonl"),
            policy_file=str(self.dir / "policy.yaml"),
            trusted_keys_file=str(self.dir / "trusted_keys.json"),
            control_state_file=str(self.dir / "control-state.json"),
            blocked_networks=[],
        )
        with self.assertRaises(RuntimeError):
            egress_proxy.start_proxy(config)

    def test_connect_is_fail_closed_for_l7_restricted_targets(self):
        target = f"127.0.0.1:{self.upstream_port}"
        response = self._raw_http(
            (
                f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
                f"Proxy-Authorization: {self.auth}\r\n\r\n"
            ).encode()
        )
        self.assertEqual(self._status(response), 403)

    def test_socks5_auth_and_allow_without_l7_restrictions(self):
        write_policy(self.dir, target_ip="127.0.0.1", target_port=self.upstream_port)
        with socket.create_connection(("127.0.0.1", self.socks_port), timeout=5) as sock:
            sock.settimeout(5)
            sock.sendall(b"\x05\x01\x02")
            self.assertEqual(sock.recv(2), b"\x05\x02")
            user = egress_proxy.PROXY_USER.encode()
            password = self.proxy.token.encode()
            sock.sendall(b"\x01" + bytes([len(user)]) + user + bytes([len(password)]) + password)
            self.assertEqual(sock.recv(2), b"\x01\x00")
            sock.sendall(
                b"\x05\x01\x00\x01"
                + socket.inet_aton("127.0.0.1")
                + self.upstream_port.to_bytes(2, "big")
            )
            reply = sock.recv(10)
            self.assertEqual(reply[:2], b"\x05\x00")
            sock.sendall(
                f"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{self.upstream_port}\r\nConnection: close\r\n\r\n".encode()
            )
            chunks = []
            while True:
                data = sock.recv(65536)
                if not data:
                    break
                chunks.append(data)
        self.assertIn(b"200 OK", b"".join(chunks))
        self.assertIn(b"proxy-test-target", b"".join(chunks))


if __name__ == "__main__":
    unittest.main()


class _FakeCaptureProxy:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.requests = []
        self._stop = False
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            conn.settimeout(5)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            self.requests.append(data.decode("latin1", errors="replace"))
            first = data.split(b"\r\n", 1)[0].decode("latin1", errors="replace")
            if first.startswith("CONNECT "):
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\ncaptured-ok")
            else:
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass


class EgressCaptureChainTests(unittest.TestCase):
    def _free_port(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        return port

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        FakeUpstreamHandler.paths = []
        self.upstream = ThreadingHTTPServer(("127.0.0.1", 0), FakeUpstreamHandler)
        self.upstream_port = self.upstream.server_address[1]
        self.upstream_thread = threading.Thread(target=self.upstream.serve_forever, daemon=True)
        self.upstream_thread.start()
        self.addCleanup(self._stop_upstream)
        write_policy(self.dir, target_ip="127.0.0.1", target_port=self.upstream_port)
        hard_patch = mock.patch.object(
            scope_policy,
            "HARD_DENIED_V4",
            tuple(net for net in scope_policy.HARD_DENIED_V4 if str(net) != "127.0.0.0/8"),
        )
        hard_patch.start()
        self.addCleanup(hard_patch.stop)
        self.capture = _FakeCaptureProxy()
        self.addCleanup(self.capture.close)
        self.direct_port = self._free_port()
        config = egress_proxy.ProxyConfig(
            task_id="unit-task",
            http_port=0,
            socks_port=0,
            bootstrap_port=0,
            bind_host="127.0.0.1",
            bootstrap_bind="127.0.0.1",
            audit_path=str(self.dir / "capture-egress.jsonl"),
            policy_file=str(self.dir / "policy.yaml"),
            trusted_keys_file=str(self.dir / "trusted_keys.json"),
            control_state_file=str(self.dir / "control-state.json"),
            blocked_networks=[],
            capture_upstream=f"127.0.0.1:{self.capture.port}",
            capture_token="capture-token",
            capture_direct_port=self.direct_port,
        )
        self.proxy = egress_proxy.start_proxy(config)
        self.addCleanup(egress_proxy.stop_proxy, self.proxy)
        self.http_port = self.proxy.http_server.server_address[1]
        self.auth = "Basic " + base64.b64encode(
            f"{egress_proxy.PROXY_USER}:{self.proxy.token}".encode("utf-8")
        ).decode("ascii")

    def _stop_upstream(self):
        self.upstream.shutdown()
        self.upstream.server_close()
        self.upstream_thread.join(timeout=5)

    def test_connect_chains_to_capture_with_marker(self):
        marker = base64.b64encode(f"artex-capture:{self.direct_port}:capture-token:unit-task".encode()).decode()
        with socket.create_connection(("127.0.0.1", self.http_port), timeout=5) as sock:
            sock.settimeout(5)
            sock.sendall((f"CONNECT 127.0.0.1:{self.upstream_port} HTTP/1.1\r\nHost: 127.0.0.1:{self.upstream_port}\r\nProxy-Authorization: {self.auth}\r\n\r\n").encode())
            data = b""
            while b"captured-ok" not in data:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
        self.assertIn(b"200 Connection Established", data)
        self.assertIn(b"captured-ok", data)
        self.assertTrue(self.capture.requests)
        req = self.capture.requests[0]
        self.assertIn(f"CONNECT 127.0.0.1:{self.upstream_port} HTTP/1.1", req)
        self.assertIn(f"Proxy-Authorization: Basic {marker}", req)

    def test_plain_http_chains_with_absolute_target_and_marker(self):
        marker = base64.b64encode(f"artex-capture:{self.direct_port}:capture-token:unit-task".encode()).decode()
        with socket.create_connection(("127.0.0.1", self.http_port), timeout=5) as sock:
            sock.settimeout(5)
            sock.sendall((f"GET http://127.0.0.1:{self.upstream_port}/api/health HTTP/1.1\r\nHost: 127.0.0.1:{self.upstream_port}\r\nProxy-Authorization: {self.auth}\r\nConnection: close\r\n\r\n").encode())
            chunks = []
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
        self.assertIn(b"200 OK", b"".join(chunks))
        self.assertTrue(self.capture.requests)
        req = self.capture.requests[0]
        self.assertIn(f"GET http://127.0.0.1:{self.upstream_port}/api/health HTTP/1.1", req)
        self.assertIn(f"Proxy-Authorization: Basic {marker}", req)

    def test_direct_leg_accepts_capture_proxy_without_worker_auth_and_logs_prefix(self):
        with socket.create_connection(("127.0.0.1", self.direct_port), timeout=5) as sock:
            sock.settimeout(5)
            sock.sendall((f"GET http://127.0.0.1:{self.upstream_port}/api/health HTTP/1.1\r\nHost: 127.0.0.1:{self.upstream_port}\r\nConnection: close\r\n\r\n").encode())
            chunks = []
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
        self.assertIn(b"200 OK", b"".join(chunks))
        self.assertIn(("GET", "/api/health"), FakeUpstreamHandler.paths)
        ledger = (self.dir / "capture-egress.jsonl").read_text(encoding="utf-8")
        self.assertIn('"protocol":"capture-http"', ledger)
        self.assertIn('"decision":"allow"', ledger)
