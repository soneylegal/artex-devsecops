#!/usr/bin/env python3
import http.client
import json
import re
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PANEL_IMAGE = (
    "ghcr.io/baarai/artex:v0.7.2@"
    "sha256:0ce5e399e215a98cc071cca93f26eeb44fbcf2636aad65e6566e7b35770e3dae"
)
POSTGRES_IMAGE = (
    "postgres:16-alpine@"
    "sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d"
)
CONTROL_IMAGE = "artex-engine-control:control-it"
SETUP_TOKEN_RE = re.compile(r"Setup token for the /setup page:\s*([0-9a-f]{32})")


def run(cmd, *, timeout=120, check=True, capture=True, input_text=None):
    proc = subprocess.run(
        cmd,
        input=input_text,
        capture_output=capture,
        text=True,
        timeout=timeout,
        check=False,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(f"command failed ({proc.returncode}): {' '.join(map(str, cmd[:8]))}")
    return proc


def ensure_image(ref):
    proc = run(["docker", "image", "inspect", ref], check=False)
    if proc.returncode == 0:
        return
    print(f"pulling {ref}", flush=True)
    run(["docker", "pull", ref], timeout=1800)


def build_control_image():
    print("building control-plane image", flush=True)
    run(
        [
            "docker",
            "build",
            "-f",
            "engine/control/Dockerfile",
            "-t",
            CONTROL_IMAGE,
            ".",
        ],
        timeout=900,
    )


def free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def sanitize(text, markers):
    cleaned = SETUP_TOKEN_RE.sub("Setup token for the /setup page: <redacted>", text or "")
    for label, value in markers.items():
        if value:
            cleaned = cleaned.replace(value, f"<redacted:{label}>")
    return cleaned


class Api:
    def __init__(self, port):
        self.port = port

    def request(self, method, path, body=None, token=None, headers=None, timeout=30, raw=False):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        request_headers = {}
        if token:
            request_headers["Authorization"] = f"Bearer {token}"
        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            request_headers["Content-Type"] = "application/json"
        if headers:
            request_headers.update(headers)
        try:
            connection.request(method, path, body=payload, headers=request_headers)
            response = connection.getresponse()
            data = response.read()
            response_headers = {name.lower(): value for name, value in response.getheaders()}
            text = data.decode("utf-8", errors="replace")
            if raw:
                return response.status, response_headers, text
            try:
                parsed = json.loads(text) if text else None
            except json.JSONDecodeError:
                parsed = None
            return response.status, response_headers, parsed, text
        finally:
            connection.close()


def wait_control(api, control_name, markers, timeout=60):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            status, _, _, _ = api.request("GET", "/control/health", timeout=3)
            if status == 200:
                return
        except (OSError, http.client.HTTPException):
            pass
        running = run(["docker", "inspect", "--format", "{{.State.Running}}", control_name], check=False)
        if running.returncode == 0 and running.stdout.strip() != "true":
            logs = sanitize(run(["docker", "logs", control_name], check=False).stdout or "", markers)
            raise AssertionError(f"control container exited: {logs[-1500:]}")
        time.sleep(0.5)
    raise AssertionError("control-plane did not become ready")


def wait_panel(panel_name, markers, timeout=90):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        proc = run(
            ["docker", "exec", panel_name, "curl", "-fsS", "http://127.0.0.1:8787/api/auth/status"],
            check=False,
            timeout=10,
        )
        if proc.returncode == 0:
            try:
                parsed = json.loads(proc.stdout)
                if isinstance(parsed, dict) and "initialized" in parsed:
                    return
            except json.JSONDecodeError:
                pass
        running = run(["docker", "inspect", "--format", "{{.State.Running}}", panel_name], check=False)
        if running.returncode == 0 and running.stdout.strip() != "true":
            logs = sanitize(run(["docker", "logs", panel_name], check=False).stdout or "", markers)
            raise AssertionError(f"panel exited before ready: {logs[-1500:]}")
        time.sleep(0.5)
    raise AssertionError("panel did not become ready")


def psql(pg_name, sql):
    proc = run(
        ["docker", "exec", pg_name, "psql", "-U", "artex", "-d", "artex", "-tA", "-c", sql],
        timeout=30,
    )
    return proc.stdout.strip()


def main():
    ensure_image(POSTGRES_IMAGE)
    ensure_image(PANEL_IMAGE)
    build_control_image()
    run_id = secrets.token_hex(5)
    network = f"artex-control-it-{run_id}-net"
    pg_name = f"artex-control-it-{run_id}-pg"
    panel_name = f"artex-control-it-{run_id}-panel"
    control_name = f"artex-control-it-{run_id}-control"
    data_volume = f"artex-control-it-{run_id}-data"
    keys_volume = f"artex-control-it-{run_id}-keys"
    control_volume = f"artex-control-it-{run_id}-control"
    port = free_port()
    api = Api(port)
    postgres_password = secrets.token_urlsafe(24)
    runner_token = secrets.token_urlsafe(24)
    admin_password = secrets.token_urlsafe(24)
    user_passwords = {
        "operator": secrets.token_urlsafe(24),
        "approver": secrets.token_urlsafe(24),
        "auditor": secrets.token_urlsafe(24),
    }
    markers = {
        "pg_password": postgres_password,
        "runner_token": runner_token,
        "admin_password": admin_password,
        "setup_token": "",
    }
    for name, value in user_passwords.items():
        markers[f"password_{name}"] = value
    raw_tokens = {}
    sessions = {}
    network_created = False
    try:
        run(["docker", "network", "create", network])
        network_created = True
        for volume in (data_volume, keys_volume, control_volume):
            run(["docker", "volume", "create", volume])
        run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                pg_name,
                "--network",
                network,
                "-e",
                "POSTGRES_USER=artex",
                "-e",
                f"POSTGRES_PASSWORD={postgres_password}",
                "-e",
                "POSTGRES_DB=artex",
                POSTGRES_IMAGE,
            ]
        )
        for _ in range(60):
            proc = run(["docker", "exec", pg_name, "pg_isready", "-U", "artex", "-d", "artex"], check=False)
            if proc.returncode == 0:
                break
            time.sleep(0.5)
        else:
            raise AssertionError("postgres did not become ready")
        run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                panel_name,
                "--network",
                network,
                "--network-alias",
                "panel",
                "-v",
                f"{data_volume}:/app/data",
                "-v",
                f"{keys_volume}:/app/keys",
                "-e",
                f"ARTEX_PG_HOST={pg_name}",
                "-e",
                "ARTEX_PG_PORT=5432",
                "-e",
                "ARTEX_PG_USER=artex",
                "-e",
                f"ARTEX_PG_PASSWORD={postgres_password}",
                "-e",
                "ARTEX_PG_DBNAME=artex",
                "-e",
                "ARTEX_PG_SSLMODE=disable",
                "-e",
                "ARTEX_JWT_KEY_DIR=/app/keys",
                "-e",
                "ARTEX_TRUSTED_PROXIES=",
                "-e",
                "ARTEX_LLM_PROVIDER=openai",
                "-e",
                "ARTEX_LLM_MODEL=deepseek-flash",
                "-e",
                "ARTEX_LLM_BASE_URL=http://127.0.0.1:1/v1",
                "-e",
                "OPENAI_API_KEY=sk-lab-dummy-not-used-by-gateway",
                "-e",
                "ARTEX_SANDBOX=required",
                "-e",
                "ARTEX_RUNNER_URL=http://127.0.0.1:1",
                "-e",
                f"ARTEX_RUNNER_TOKEN={runner_token}",
                "-e",
                "ARTEX_UPDATE_CHECK=0",
                PANEL_IMAGE,
            ]
        )
        wait_panel(panel_name, markers)
        raw_panel_logs = run(["docker", "logs", panel_name], check=False)
        panel_logs = (raw_panel_logs.stdout or "") + (raw_panel_logs.stderr or "")
        setup_matches = SETUP_TOKEN_RE.findall(panel_logs)
        if len(setup_matches) != 1:
            raise AssertionError(f"expected one setup token in panel stderr, got {len(setup_matches)}")
        setup_token = setup_matches[0]
        markers["setup_token"] = setup_token
        run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                control_name,
                "--network",
                network,
                "-p",
                f"127.0.0.1:{port}:8787",
                "--user",
                "0:0",
                "--read-only",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges:true",
                "--tmpfs",
                "/tmp",
                "-v",
                f"{keys_volume}:/app/keys:ro",
                "-v",
                f"{control_volume}:/app/control",
                "-e",
                f"ARTEX_PG_HOST={pg_name}",
                "-e",
                "ARTEX_PG_PORT=5432",
                "-e",
                "ARTEX_PG_USER=artex",
                "-e",
                f"ARTEX_PG_PASSWORD={postgres_password}",
                "-e",
                "ARTEX_PG_DBNAME=artex",
                "-e",
                "ARTEX_PG_SSLMODE=disable",
                "-e",
                "ARTEX_CONTROL_LISTEN=0.0.0.0:8787",
                "-e",
                "ARTEX_CONTROL_UPSTREAM=http://panel:8787",
                "-e",
                "ARTEX_PANEL_JWT_KEY=/app/keys/jwt.key",
                "-e",
                "ARTEX_CONTROL_LEDGER_PATH=/app/control/audit/control.jsonl",
                "-e",
                "ARTEX_CONTROL_ANCHOR_PATH=/app/control/audit/control.head",
                "-e",
                "ARTEX_CONTROL_BOOTSTRAP_ADMIN=ARTEX",
                CONTROL_IMAGE,
            ]
        )
        wait_control(api, control_name, markers)

        panel_ports_raw = run(["docker", "inspect", "--format", "{{json .NetworkSettings.Ports}}", panel_name]).stdout.strip()
        panel_ports = json.loads(panel_ports_raw) if panel_ports_raw else {}
        published_ports = [key for key, bindings in (panel_ports or {}).items() if bindings]
        if published_ports:
            raise AssertionError(f"panel publishes host ports: {published_ports}")

        for path in ("/api/me", "/api/tasks", "/api/logs", "/api/settings", "/control/me", "/control/tokens"):
            status, _, _, _ = api.request("GET", path)
            if status not in (401, 403):
                raise AssertionError(f"unauthenticated {path} returned {status}")
        status, _, _, _ = api.request("GET", "/api/health")
        if status != 200:
            raise AssertionError(f"public health returned {status}")

        status, _, parsed, _ = api.request(
            "POST", "/api/auth/init", {"password": admin_password, "setup_token": setup_token}
        )
        if status != 200 or not parsed or not parsed.get("token"):
            raise AssertionError(f"setup through control gateway returned {status}")
        sessions["admin"] = parsed["token"]
        markers["admin_session"] = sessions["admin"]
        status, _, parsed, _ = api.request(
            "POST", "/api/auth/login", {"username": "ARTEX", "password": admin_password}
        )
        if status != 200 or not parsed or not parsed.get("token"):
            raise AssertionError(f"admin login returned {status}")
        sessions["admin"] = parsed["token"]
        markers["admin_session"] = sessions["admin"]
        admin = sessions["admin"]
        status, _, parsed, _ = api.request("GET", "/control/me", token=admin)
        if status != 200 or parsed.get("role") != "admin" or parsed.get("principal") != "ARTEX":
            raise AssertionError("admin /control/me did not report admin role")
        status, _, _, _ = api.request("GET", "/api/settings", token=admin)
        if status != 200:
            raise AssertionError(f"admin GET /api/settings returned {status}")
        status, _, _, _ = api.request("GET", "/api/tasks", token=admin)
        if status != 200:
            raise AssertionError(f"admin GET /api/tasks returned {status}")

        for username, role in (("operator", "operator"), ("approver", "approver"), ("auditor", "auditor")):
            status, _, parsed, _ = api.request(
                "POST",
                "/control/users",
                {
                    "username": f"{username}-user",
                    "password": user_passwords[username],
                    "role": role,
                    "display_name": username.title(),
                },
                token=admin,
            )
            if status != 201 or parsed.get("role") != role:
                raise AssertionError(f"create user {username} returned {status}")
            status, _, parsed, _ = api.request(
                "POST",
                "/api/auth/login",
                {"username": f"{username}-user", "password": user_passwords[username]},
            )
            if status != 200 or not parsed or not parsed.get("token"):
                raise AssertionError(f"login {username} returned {status}")
            sessions[username] = parsed["token"]
            markers[f"session_{username}"] = sessions[username]

        operator = sessions["operator"]
        approver = sessions["approver"]
        auditor = sessions["auditor"]

        def is_denied(status):
            return status in (403, 404, 405)

        status, _, _, _ = api.request("GET", "/api/tasks", token=operator)
        if status != 200:
            raise AssertionError(f"operator GET /api/tasks returned {status}")
        status, _, _, _ = api.request(
            "POST", "/api/intercept/pending/batch-decide", {"decisions": []}, token=operator
        )
        if status != 403:
            raise AssertionError(f"operator approval write returned {status}, expected 403")
        status, _, _, _ = api.request("GET", "/api/settings", token=operator)
        if status != 403:
            raise AssertionError(f"operator GET /api/settings returned {status}, expected 403")
        status, _, _, _ = api.request("GET", "/control/tokens", token=operator)
        if status != 403:
            raise AssertionError(f"operator token management returned {status}, expected 403")

        status, _, _, _ = api.request("GET", "/api/intercept/pending", token=approver)
        if status != 200:
            raise AssertionError(f"approver GET pending returned {status}")
        status, _, _, _ = api.request(
            "POST", "/api/intercept/pending/999/decide", {"decision": "allowed"}, token=approver
        )
        if status == 403:
            raise AssertionError("approver was denied on intercept decide")
        status, _, _, _ = api.request("POST", "/api/tasks", {}, token=approver)
        if status != 403:
            raise AssertionError(f"approver POST /api/tasks returned {status}, expected 403")
        status, _, _, _ = api.request("POST", "/control/tokens", {}, token=approver)
        if status != 403:
            raise AssertionError(f"approver token management returned {status}, expected 403")

        status, _, parsed, _ = api.request("GET", "/control/audit/query", token=auditor)
        if status != 200 or not isinstance(parsed, dict):
            raise AssertionError(f"auditor audit query returned {status}")
        status, _, _, _ = api.request("GET", "/api/tasks", token=auditor)
        if status != 200:
            raise AssertionError(f"auditor GET /api/tasks returned {status}")
        status, _, _, _ = api.request("POST", "/api/tasks", {}, token=auditor)
        if status != 403:
            raise AssertionError(f"auditor POST /api/tasks returned {status}, expected 403")
        status, _, _, _ = api.request("POST", "/control/tokens", {}, token=auditor)
        if status != 403:
            raise AssertionError(f"auditor token management returned {status}, expected 403")

        status, _, parsed, _ = api.request(
            "POST",
            "/control/tokens",
            {
                "name": "ci-operator",
                "role": "operator",
                "scopes": ["tasks:read"],
                "expires_in_seconds": 3600,
            },
            token=admin,
        )
        if status != 201 or not parsed or not parsed.get("token"):
            raise AssertionError(f"create operator token returned {status}")
        op_token = parsed["token"]
        op_token_id = parsed["id"]
        raw_tokens["ci-operator"] = op_token

        status, _, parsed, _ = api.request(
            "POST",
            "/control/tokens",
            {
                "name": "ci-approver",
                "role": "approver",
                "scopes": ["approvals:decide", "tasks:read"],
                "expires_in_seconds": 3600,
            },
            token=admin,
        )
        if status != 201 or not parsed or not parsed.get("token"):
            raise AssertionError(f"create approver token returned {status}")
        app_token = parsed["token"]
        raw_tokens["ci-approver"] = app_token

        status, _, parsed, _ = api.request(
            "POST",
            "/control/tokens",
            {
                "name": "ci-auditor",
                "role": "auditor",
                "scopes": ["audit:read", "tasks:read"],
                "expires_in_seconds": 3600,
            },
            token=admin,
        )
        if status != 201 or not parsed or not parsed.get("token"):
            raise AssertionError(f"create auditor token returned {status}")
        aud_token = parsed["token"]
        raw_tokens["ci-auditor"] = aud_token

        status, _, _, _ = api.request(
            "POST",
            "/control/tokens",
            {"name": "bad-scope", "role": "operator", "scopes": ["admin:write"], "expires_in_seconds": 60},
            token=admin,
        )
        if status != 400:
            raise AssertionError(f"invalid scope creation returned {status}, expected 400")

        status, _, parsed, _ = api.request("GET", "/control/me", token=op_token)
        if status != 200 or parsed.get("principal_type") != "service" or parsed.get("role") != "operator":
            raise AssertionError("operator token /control/me failed")
        status, _, _, _ = api.request("GET", "/api/tasks", token=op_token)
        if status != 200:
            raise AssertionError(f"operator token GET /api/tasks returned {status}")
        status, _, _, _ = api.request("POST", "/api/tasks", {}, token=op_token)
        if status != 403:
            raise AssertionError(f"operator token POST /api/tasks returned {status}, expected 403")
        status, _, _, _ = api.request(
            "POST", "/api/intercept/pending/999/decide", {"decision": "allowed"}, token=op_token
        )
        if status != 403:
            raise AssertionError(f"operator token approval write returned {status}, expected 403")
        status, _, _, _ = api.request("GET", "/api/settings", token=op_token)
        if status != 403:
            raise AssertionError(f"operator token GET /api/settings returned {status}, expected 403")
        status, _, _, _ = api.request("POST", "/control/tokens", {}, token=op_token)
        if status != 403:
            raise AssertionError(f"operator token token management returned {status}, expected 403")

        status, _, _, _ = api.request(
            "POST", "/api/intercept/pending/999/decide", {"decision": "allowed"}, token=app_token
        )
        if status == 403:
            raise AssertionError("approver token was denied on intercept decide")
        status, _, _, _ = api.request("POST", "/api/tasks", {}, token=app_token)
        if status != 403:
            raise AssertionError(f"approver token POST /api/tasks returned {status}, expected 403")

        status, _, parsed, _ = api.request("GET", "/control/audit/query", token=aud_token)
        if status != 200:
            raise AssertionError(f"auditor token audit query returned {status}")
        status, _, _, _ = api.request("GET", "/api/tasks", token=aud_token)
        if status != 200:
            raise AssertionError(f"auditor token GET /api/tasks returned {status}")
        status, _, _, _ = api.request("POST", "/api/tasks", {}, token=aud_token)
        if status != 403:
            raise AssertionError(f"auditor token POST /api/tasks returned {status}, expected 403")
        status, _, _, _ = api.request("POST", "/control/tokens", {}, token=aud_token)
        if status != 403:
            raise AssertionError(f"auditor token token management returned {status}, expected 403")

        status, _, parsed, _ = api.request("GET", "/control/audit/query?action=token.create", token=admin)
        if status != 200 or not any(
            event.get("action") == "token.create" and event.get("principal") == "ARTEX"
            for event in parsed.get("events", [])
        ):
            raise AssertionError("token creation audit event missing")
        status, _, parsed, _ = api.request(
            "GET", f"/control/audit/query?token_id={op_token_id}&event_type=control_plane_decision", token=admin
        )
        if status != 200:
            raise AssertionError(f"token usage audit query returned {status}")
        usage_events = parsed.get("events", [])
        if not any(e.get("decision") == "allow" for e in usage_events) or not any(
            e.get("decision") == "deny" and e.get("reason") in ("permission_denied", "scope_denied")
            for e in usage_events
        ):
            raise AssertionError("token usage audit events missing allow/deny")
        status, _, verify, _ = api.request("GET", "/control/audit/verify", token=admin)
        if status != 200 or not verify.get("ok"):
            raise AssertionError("control audit verification failed")

        status, _, parsed, _ = api.request(
            "POST",
            "/control/tokens",
            {
                "name": "ci-rotate",
                "role": "operator",
                "scopes": ["tasks:read"],
                "expires_in_seconds": 3600,
            },
            token=admin,
        )
        rotate_id = parsed["id"]
        old_rotate_token = parsed["token"]
        raw_tokens["ci-rotate-old"] = old_rotate_token
        status, _, parsed, _ = api.request("GET", "/api/tasks", token=old_rotate_token)
        if status != 200:
            raise AssertionError(f"token before rotation returned {status}")
        status, _, parsed, _ = api.request(
            "POST", f"/control/tokens/{rotate_id}/rotate", {"expires_in_seconds": 3600}, token=admin
        )
        if status != 200 or not parsed or not parsed.get("token"):
            raise AssertionError(f"token rotation returned {status}")
        new_rotate_token = parsed["token"]
        raw_tokens["ci-rotate-new"] = new_rotate_token
        status, _, _, _ = api.request("GET", "/api/tasks", token=old_rotate_token)
        if status != 401:
            raise AssertionError(f"old token after rotation returned {status}, expected 401")
        status, _, _, _ = api.request("GET", "/api/tasks", token=new_rotate_token)
        if status != 200:
            raise AssertionError(f"new token after rotation returned {status}")

        status, _, parsed, _ = api.request(
            "POST",
            "/control/tokens",
            {
                "name": "ci-expire",
                "role": "operator",
                "scopes": ["tasks:read"],
                "expires_in_seconds": 2,
            },
            token=admin,
        )
        expire_token = parsed["token"]
        raw_tokens["ci-expire"] = expire_token
        status, _, _, _ = api.request("GET", "/api/tasks", token=expire_token)
        if status != 200:
            raise AssertionError(f"short-lived token before expiry returned {status}")
        time.sleep(2.2)
        status, _, _, _ = api.request("GET", "/api/tasks", token=expire_token)
        if status != 401:
            raise AssertionError(f"expired token returned {status}, expected 401")

        status, _, _, _ = api.request("POST", f"/control/tokens/{op_token_id}/revoke", {}, token=admin)
        if status != 200:
            raise AssertionError(f"token revoke returned {status}")
        status, _, _, _ = api.request("GET", "/api/tasks", token=op_token)
        if status != 401:
            raise AssertionError(f"revoked token returned {status}, expected 401")
        status, _, parsed, _ = api.request("GET", "/control/tokens", token=admin)
        if status != 200:
            raise AssertionError(f"token list returned {status}")
        listed = {item["id"]: item for item in parsed.get("tokens", [])}
        if not listed.get(op_token_id, {}).get("revoked_at") or not listed.get(op_token_id, {}).get("last_used_at"):
            raise AssertionError("token list lacks revoked_at/last_used_at")

        status, _, _, _ = api.request(
            "PUT", "/control/users/auditor-user/role", {"role": "operator"}, token=admin
        )
        if status != 200:
            raise AssertionError(f"role change returned {status}")
        status, _, _, _ = api.request("GET", "/control/audit/query", token=auditor)
        if status != 403:
            raise AssertionError("role change did not take effect immediately")

        status, _, export_text = api.request(
            "GET", "/control/audit/export?format=jsonl", token=aud_token, raw=True
        )
        if status != 200 or not export_text.strip():
            raise AssertionError(f"audit export returned {status}")
        leak_markers = dict(markers)
        for index, value in enumerate(raw_tokens.values()):
            leak_markers[f"raw_token_{index}"] = value
        for label, value in leak_markers.items():
            if value and value in export_text:
                raise AssertionError(f"audit export leaked {label}")
        for line in export_text.splitlines():
            event = json.loads(line)
            if "token_hash" in event:
                raise AssertionError("audit export includes token_hash")
        control_logs = sanitize(
            (run(["docker", "logs", control_name], check=False).stdout or "")
            + (run(["docker", "logs", control_name], check=False).stderr or ""),
            leak_markers,
        )
        for label, value in leak_markers.items():
            if value and value in control_logs:
                raise AssertionError(f"control logs leaked {label}")

        token_hash = psql(
            pg_name,
            f"SELECT token_hash FROM control.service_tokens WHERE id='{op_token_id}';",
        )
        if not re.fullmatch(r"[0-9a-f]{64}", token_hash):
            raise AssertionError("service token hash is not SHA-256 hex")
        password_hash = psql(pg_name, "SELECT password_hash FROM public.users WHERE username='operator-user';")
        if not password_hash.startswith("$2"):
            raise AssertionError("created user password is not bcrypt")

        status, _, _, _ = api.request("GET", "/control/me", headers={"Cookie": "artex_token=1"})
        if status != 401:
            raise AssertionError("cookie-only control auth was accepted")
        status, _, _, _ = api.request("GET", f"/api/tasks?token={admin}")
        if status != 401:
            raise AssertionError("query-token auth was accepted")

        print(
            "PASS control plane: unauth=401 roles_matrix=ok operator_denied_approval=yes "
            "approver_write_denied=yes auditor_readonly=yes tokens=hashed scopes=enforced "
            "expiry=401 rotation=ok revocation=immediate last_used=ok role_change=immediate "
            "audit=verified usage_audited=yes export_redacted=yes cleanup=ok",
            flush=True,
        )
    finally:
        for name in (control_name, panel_name, pg_name):
            run(["docker", "rm", "-f", name], check=False)
        run(["docker", "volume", "rm", "-f", data_volume, keys_volume, control_volume], check=False)
        if network_created:
            run(["docker", "network", "rm", network], check=False)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        message = SETUP_TOKEN_RE.sub("Setup token for the /setup page: <redacted>", str(exc))
        print(f"FAIL control plane: {message}", file=sys.stderr)
        sys.exit(1)
