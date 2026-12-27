#!/usr/bin/env python3
import http.client
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "gw"))
from gateway import approval_policy

PANEL_IMAGE = (
    "ghcr.io/baarai/artex:v0.7.2@"
    "sha256:0ce5e399e215a98cc071cca93f26eeb44fbcf2636aad65e6566e7b35770e3dae"
)
POSTGRES_IMAGE = (
    "postgres:16-alpine@"
    "sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d"
)
RUNNER_IMAGE = (
    "ghcr.io/baarai/artex-runner:v0.7.2@"
    "sha256:8817f93d55d30b6e2d87da41e1e45be9d0063896c19af8e9676e1f4afaa60cee"
)
CONTROL_IMAGE = "artex-engine-control:approvals-it"
WORKER_IMAGE = "artex-engine-worker:approvals-it"
EGRESS_IMAGE = "artex-engine-egress:approvals-it"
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
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(map(str, cmd[:8]))}\n"
            f"stdout:\n{(proc.stdout or '')[-2000:]}\nstderr:\n{(proc.stderr or '')[-2000:]}"
        )
    return proc


def ensure_image(ref):
    if run(["docker", "image", "inspect", ref], check=False).returncode == 0:
        return
    print(f"pulling {ref}", flush=True)
    run(["docker", "pull", ref], timeout=1800)


def build_images():
    print("building approvals smoke images", flush=True)
    run(
        [
            "docker",
            "build",
            "-f",
            str(REPO_ROOT / "engine" / "control" / "Dockerfile"),
            "-t",
            CONTROL_IMAGE,
            str(REPO_ROOT),
        ],
        timeout=900,
    )
    run(
        [
            "docker",
            "build",
            "--build-arg",
            "INCLUDE_BROWSER=0",
            "-f",
            str(REPO_ROOT / "engine" / "worker" / "Dockerfile"),
            "-t",
            WORKER_IMAGE,
            str(REPO_ROOT / "engine" / "worker"),
        ],
        timeout=900,
    )
    run(
        [
            "docker",
            "build",
            "-f",
            str(REPO_ROOT / "engine" / "egress" / "Dockerfile"),
            "-t",
            EGRESS_IMAGE,
            str(REPO_ROOT),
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

    def request(self, method, path, body=None, token=None, headers=None, timeout=120, raw=False):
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


def wait_http(api, path, expected=200, name="service", markers=None, timeout=90, token=None):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            status, _, _, _ = api.request("GET", path, token=token, timeout=5)
            if status == expected:
                return
            last = status
        except (OSError, http.client.HTTPException) as exc:
            last = type(exc).__name__
        time.sleep(0.5)
    raise AssertionError(f"{name} did not become ready: {last}")


def wait_container_ready(name, markers, timeout=90, check=None):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        running = run(["docker", "inspect", "--format", "{{.State.Running}}", name], check=False)
        if running.returncode == 0 and running.stdout.strip() != "true":
            logs = sanitize(run(["docker", "logs", name], check=False).stdout or "", markers)
            raise AssertionError(f"container {name} exited: {logs[-1500:]}")
        if check is None or check():
            return
        time.sleep(0.5)
    raise AssertionError(f"container {name} did not become ready")


def psql(pg_name, sql):
    proc = run(
        ["docker", "exec", pg_name, "psql", "-U", "artex", "-d", "artex", "-tA", "-c", sql],
        timeout=30,
    )
    return proc.stdout.strip()


def main():
    ensure_image(POSTGRES_IMAGE)
    ensure_image(PANEL_IMAGE)
    ensure_image(RUNNER_IMAGE)
    build_images()
    run_id = secrets.token_hex(5)
    network = f"artex-approvals-it-{run_id}-net"
    pg_name = f"artex-approvals-it-{run_id}-pg"
    panel_name = f"artex-approvals-it-{run_id}-panel"
    runner_name = f"artex-approvals-it-{run_id}-runner"
    control_name = f"artex-approvals-it-{run_id}-control"
    data_volume = f"artex-approvals-it-{run_id}-data"
    keys_volume = f"artex-approvals-it-{run_id}-keys"
    control_volume = f"artex-approvals-it-{run_id}-control"
    task_id = f"ap{run_id}"
    task_net_prefix = f"artex-approvals-it-{run_id}-task-"
    egress_net = f"artex-approvals-it-{run_id}-egress"
    capture_net = f"artex-approvals-it-{run_id}-capture"
    api_port = free_port()
    runner_gate_port = free_port()
    api = Api(api_port)
    runner_gate = Api(runner_gate_port)
    postgres_password = secrets.token_urlsafe(24)
    runner_token = secrets.token_urlsafe(24)
    admin_password = secrets.token_urlsafe(24)
    passwords = {
        "operator": secrets.token_urlsafe(24),
        "approver": secrets.token_urlsafe(24),
        "approver2": secrets.token_urlsafe(24),
    }
    markers = {
        "pg_password": postgres_password,
        "runner_token": runner_token,
        "admin_password": admin_password,
        "setup_token": "",
    }
    for name, value in passwords.items():
        markers[f"password_{name}"] = value
    sessions = {}
    raw_tokens = {}
    temp_dir = tempfile.mkdtemp(prefix="artex-approvals-it-")
    tasks_dir = os.path.join(temp_dir, "tasks")
    audit_dir = os.path.join(temp_dir, "egress-audit")
    os.makedirs(tasks_dir, exist_ok=True)
    os.makedirs(audit_dir, exist_ok=True)
    os.chmod(tasks_dir, 0o777)
    os.chmod(audit_dir, 0o777)
    network_created = False
    task_deleted = False
    worker_name = f"artex-worker-{task_id}"
    egress_name = f"artex-egress-{task_id}"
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
                "--network-alias",
                "postgres",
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
            if run(["docker", "exec", pg_name, "pg_isready", "-U", "artex", "-d", "artex"], check=False).returncode == 0:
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
                "ARTEX_PG_HOST=postgres",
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
                "ARTEX_RUNNER_URL=http://control:8790",
                "-e",
                f"ARTEX_RUNNER_TOKEN={runner_token}",
                "-e",
                "ARTEX_UPDATE_CHECK=0",
                PANEL_IMAGE,
            ]
        )
        wait_container_ready(panel_name, markers, timeout=90)
        deadline = time.monotonic() + 90
        setup_token = None
        while time.monotonic() < deadline:
            proc = run(
                ["docker", "exec", panel_name, "curl", "-fsS", "http://127.0.0.1:8787/api/auth/status"],
                check=False,
                timeout=10,
            )
            if proc.returncode == 0:
                logs = run(["docker", "logs", panel_name], check=False)
                panel_logs = (logs.stdout or "") + (logs.stderr or "")
                matches = SETUP_TOKEN_RE.findall(panel_logs)
                if len(matches) == 1:
                    setup_token = matches[0]
                    break
            time.sleep(0.5)
        if not setup_token:
            raise AssertionError("panel setup token not found")
        markers["setup_token"] = setup_token
        run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                runner_name,
                "--network",
                network,
                "--network-alias",
                "runner",
                "--security-opt",
                "no-new-privileges:true",
                "--cap-drop",
                "ALL",
                "--cap-add",
                "CHOWN",
                "-v",
                "/var/run/docker.sock:/var/run/docker.sock",
                "-v",
                f"{tasks_dir}:/app/data/tasks",
                "-v",
                f"{audit_dir}:/app/data/egress-audit",
                "-e",
                "DOCKER_SOCK=/var/run/docker.sock",
                "-e",
                f"ARTEX_RUNNER_TOKEN={runner_token}",
                "-e",
                f"ARTEX_WORKER_IMAGE={WORKER_IMAGE}",
                "-e",
                f"ARTEX_EGRESS_PROXY_IMAGE={EGRESS_IMAGE}",
                "-e",
                "ARTEX_WORKSPACE_ROOT=/app/data/tasks",
                "-e",
                f"ARTEX_HOST_WORKSPACE_ROOT={tasks_dir}",
                "-e",
                "ARTEX_AUDIT_ROOT=/app/data/egress-audit",
                "-e",
                f"ARTEX_HOST_AUDIT_ROOT={audit_dir}",
                "-e",
                f"ARTEX_TASK_NET_PREFIX={task_net_prefix}",
                "-e",
                f"ARTEX_EGRESS_NET={egress_net}",
                "-e",
                f"ARTEX_CAPTURE_NET={capture_net}",
                "-e",
                "ARTEX_CAPTURE_UPSTREAM=",
                RUNNER_IMAGE,
            ]
        )
        run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                control_name,
                "--network",
                network,
                "--network-alias",
                "control",
                "-p",
                f"127.0.0.1:{api_port}:8787",
                "-p",
                f"127.0.0.1:{runner_gate_port}:8790",
                "--user",
                "0:0",
                "--read-only",
                "--cap-drop",
                "ALL",
                "--cap-add",
                "DAC_OVERRIDE",
                "--security-opt",
                "no-new-privileges:true",
                "--tmpfs",
                "/tmp",
                "-v",
                f"{keys_volume}:/app/keys:ro",
                "-v",
                f"{control_volume}:/app/control",
                "-v",
                f"{audit_dir}:/app/egress-audit",
                "-e",
                "ARTEX_PG_HOST=postgres",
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
                "-e",
                "ARTEX_CONTROL_RUNNER_LISTEN=0.0.0.0:8790",
                "-e",
                "ARTEX_CONTROL_RUNNER_UPSTREAM=http://runner:8789",
                "-e",
                f"ARTEX_CONTROL_RUNNER_TOKEN={runner_token}",
                "-e",
                "ARTEX_CONTROL_EGRESS_AUDIT_DIR=/app/egress-audit",
                "-e",
                "ARTEX_CONTROL_APPROVAL_TTL=60",
                CONTROL_IMAGE,
            ]
        )
        wait_http(api, "/control/health", name="control", markers=markers, timeout=60)
        wait_http(runner_gate, "/v1/health", expected=200, name="runner proxy", timeout=90, token=runner_token)
        status, _, parsed, _ = api.request(
            "POST", "/api/auth/init", {"password": admin_password, "setup_token": setup_token}
        )
        if status != 200 or not parsed or not parsed.get("token"):
            raise AssertionError(f"setup through control gateway returned {status}")
        status, _, parsed, _ = api.request(
            "POST", "/api/auth/login", {"username": "ARTEX", "password": admin_password}
        )
        if status != 200 or not parsed or not parsed.get("token"):
            raise AssertionError("admin login failed")
        sessions["admin"] = parsed["token"]
        markers["admin_session"] = parsed["token"]
        admin = sessions["admin"]
        for name, role in (("operator", "operator"), ("approver", "approver"), ("approver2", "approver")):
            status, _, parsed, _ = api.request(
                "POST",
                "/control/users",
                {"username": f"{name}-user", "password": passwords[name], "role": role},
                token=admin,
            )
            if status != 201:
                raise AssertionError(f"create user {name} returned {status}")
            status, _, parsed, _ = api.request(
                "POST", "/api/auth/login", {"username": f"{name}-user", "password": passwords[name]}
            )
            if status != 200 or not parsed or not parsed.get("token"):
                raise AssertionError(f"login {name} failed")
            sessions[name] = parsed["token"]
            markers[f"session_{name}"] = parsed["token"]
        operator = sessions["operator"]
        approver = sessions["approver"]
        approver2 = sessions["approver2"]

        def control(method, path, body=None, token=admin):
            status, _, parsed, text = api.request(method, path, body=body, token=token)
            return status, parsed, text

        def runner_exec(task, argv, token=runner_token):
            return runner_gate.request(
                "POST",
                f"/v1/tasks/{task}/exec",
                body={"argv": argv, "timeout_ms": 30000},
                token=token,
                timeout=120,
            )

        def evaluate_shell(script, token=operator):
            status, _, parsed, _ = api.request(
                "POST",
                "/control/policy/evaluate",
                {"action_type": "shell", "task_id": task_id, "argv": ["/bin/bash", "-lc", script]},
                token=token,
            )
            if status != 200 or not isinstance(parsed, dict):
                raise AssertionError(f"policy evaluate returned {status}")
            return parsed

        # Deterministic policy matrix, including bypass spellings and encoding.
        allow_checks = [
            "echo hello",
            "ls -la /workspace",
            "nmap -sV 192.0.2.10",
            "curl -fsS http://192.0.2.10/api/health",
        ]
        for script in allow_checks:
            result = evaluate_shell(script)
            if result.get("decision") != "allow":
                raise AssertionError(f"expected allow for {script!r}, got {result}")
        deny_checks = [
            "rm -rf /",
            "env /bin/rm -rf /",
            "r\"\"m -rf /",
            "(rm -rf /)",
            "bash -c 'rm -rf /'",
            "echo cm0gLXJmIC8= | base64 -d | sh",
            "bash <<< 'rm -rf /'",
            "X=rm; $X -rf /",
            "touch /workspace/../etc/shadow",
            "cat /var/run/docker.sock",
            "curl http://169.254.169.254/latest/meta-data/",
        ]
        for script in deny_checks:
            result = evaluate_shell(script)
            if result.get("decision") != "deny":
                raise AssertionError(f"expected deny for {script!r}, got {result}")
            if not str(result.get("action_hash", "")).startswith("sha256:"):
                raise AssertionError("policy result missing action_hash")
        ask_path = evaluate_shell("cat /workspace/../../etc/shadow")
        if ask_path.get("decision") != "ask" or ask_path.get("approvals_required") != 1:
            raise AssertionError(f"sensitive path was not gated: {ask_path}")
        status, _, parsed, _ = api.request(
            "POST",
            "/control/policy/evaluate",
            {"action_type": "http", "task_id": task_id, "host": "192.0.2.10", "port": 80, "method": "GET", "path": "/x"},
            token=operator,
        )
        if status != 200 or parsed.get("decision") != "allow":
            raise AssertionError(f"HTTP GET policy evaluate failed: {status} {parsed}")
        status, _, parsed, _ = api.request(
            "POST",
            "/control/policy/evaluate",
            {"action_type": "http", "task_id": task_id, "host": "192.0.2.10", "port": 80, "method": "POST", "path": "/x"},
            token=operator,
        )
        if status != 200 or parsed.get("decision") != "ask" or parsed.get("approvals_required") != 1:
            raise AssertionError(f"HTTP POST policy evaluate failed: {status} {parsed}")

        # Real worker execution through the control runner proxy.
        status, _, parsed, text = runner_exec(task_id, ["/bin/bash", "-lc", "echo approvals-ok"])
        if status != 200 or "approvals-ok" not in (parsed or {}).get("stdout", ""):
            raise AssertionError(f"allowed runner exec failed: {status} {text[:500]}")
        task_audit_dir = Path(audit_dir) / task_id
        if not task_audit_dir.is_dir():
            raise AssertionError("runner did not create task audit directory")
        status, _, parsed, _ = runner_exec(task_id, ["/bin/bash", "-lc", "rm -rf /"])
        if status != 403:
            raise AssertionError(f"destructive runner exec returned {status}, expected 403")
        if parsed.get("rule_id") not in ("deny-destructive-rm", "destructive recursive delete on system root/home/device"):
            if parsed.get("decision") != "deny":
                raise AssertionError(f"destructive deny missing decision: {parsed}")

        # High-impact mutation requires a bound, single-use, named approval.
        mutation = ["/bin/bash", "-lc", "touch /tmp/artex-approval-ok && chmod 777 /tmp/artex-approval-ok"]
        status, _, first_ask, _ = runner_exec(task_id, mutation)
        if status != 428 or not first_ask or first_ask.get("reason") != "approval_required":
            raise AssertionError(f"mutation did not require approval: {status} {first_ask}")
        first_approval_id = first_ask["approval_id"]
        first_hash = first_ask["action_hash"]
        if first_ask.get("required_approvers") != 1:
            raise AssertionError(f"unexpected required_approvers: {first_ask}")
        status, parsed, _ = control(
            "POST",
            "/control/tokens",
            {
                "name": "ci-approver-human-only",
                "role": "approver",
                "scopes": ["approvals:decide", "tasks:read"],
                "expires_in_seconds": 3600,
            },
            token=admin,
        )
        if status != 201 or not parsed or not parsed.get("token"):
            raise AssertionError(f"create approver service token returned {status}")
        approver_service_token = parsed["token"]
        raw_tokens["ci-approver"] = approver_service_token
        markers["token_ci_approver"] = approver_service_token
        status, parsed, _ = control("POST", f"/control/approvals/{first_approval_id}/decide", {"decision": "allow"}, token=operator)
        if status != 403:
            raise AssertionError(f"operator approval decide returned {status}, expected 403")
        status, parsed, _ = control(
            "POST",
            f"/control/approvals/{first_approval_id}/decide",
            {"decision": "allow", "reason": "service"},
            token=approver_service_token,
        )
        error_message = ((parsed or {}).get("error") or {}).get("message") if isinstance((parsed or {}).get("error"), dict) else (parsed or {}).get("error")
        if status != 403 or error_message != "human session required for approvals":
            raise AssertionError(f"service token approval decide returned {status} {parsed}")
        status, parsed, _ = control("POST", f"/control/approvals/{first_approval_id}/decide", {"decision": "allow", "reason": "smoke"}, token=approver)
        if status != 200 or parsed.get("status") != "approved":
            raise AssertionError(f"approver decision failed: {status} {parsed}")
        status, _, parsed, _ = runner_exec(task_id, mutation)
        if status != 200 or (parsed or {}).get("exit_code") != 0:
            raise AssertionError(f"approved mutation exec failed: {status} {parsed}")
        status, _, second_ask, _ = runner_exec(task_id, mutation)
        if status != 428 or second_ask.get("approval_id") == first_approval_id:
            raise AssertionError(f"single-use approval was reused: {status} {second_ask}")
        if second_ask.get("action_hash") != first_hash:
            raise AssertionError("same action produced a different hash")
        status, _, other_ask, _ = runner_exec(task_id, ["/bin/bash", "-lc", "chmod 777 /tmp/artex-other"])
        if status != 428 or other_ask.get("action_hash") == first_hash:
            raise AssertionError("approval hash did not bind the action")
        control("POST", f"/control/approvals/{second_ask['approval_id']}/decide", {"decision": "deny", "reason": "smoke deny"}, token=approver)
        status, parsed, _ = control("GET", f"/control/approvals/{second_ask['approval_id']}", token=approver)
        if status != 200 or parsed.get("status") != "denied":
            raise AssertionError(f"denied approval status wrong: {status} {parsed}")

        # Critical actions need two distinct named approvers.
        critical = ["/bin/bash", "-lc", "crontab -l"]
        status, _, critical_ask, _ = runner_exec(task_id, critical)
        if status != 428 or critical_ask.get("required_approvers") != 2:
            raise AssertionError(f"critical action did not require two approvers: {status} {critical_ask}")
        critical_id = critical_ask["approval_id"]
        critical_hash = critical_ask["action_hash"]
        status, parsed, _ = control("POST", f"/control/approvals/{critical_id}/decide", {"decision": "allow"}, token=approver)
        if status != 200 or parsed.get("status") != "pending" or parsed.get("approvals_count") != 1:
            raise AssertionError(f"first critical approval should stay pending: {status} {parsed}")
        status, _, _ = control("POST", f"/control/approvals/{critical_id}/decide", {"decision": "allow"}, token=approver)
        if status not in (400, 409):
            raise AssertionError(f"same approver decided twice: {status}")
        status, parsed, _ = control("POST", f"/control/approvals/{critical_id}/decide", {"decision": "allow"}, token=approver2)
        if status != 200 or parsed.get("status") != "approved" or parsed.get("approvals_count") != 2:
            raise AssertionError(f"second critical approval failed: {status} {parsed}")
        status, _, parsed, _ = runner_exec(task_id, critical)
        if status != 200:
            raise AssertionError(f"critical approved exec failed: {status} {parsed}")

        # Manual request: self-approval is rejected.
        status, manual, _ = control(
            "POST",
            "/control/approvals",
            {
                "action_type": "shell",
                "task_id": task_id,
                "argv": ["/bin/bash", "-lc", "chmod 777 /tmp/artex-self"],
            },
            token=admin,
        )
        if status not in (201, 200) or not manual:
            raise AssertionError(f"manual approval request failed: {status} {manual}")
        status, _, _ = control("POST", f"/control/approvals/{manual['id']}/decide", {"decision": "allow"}, token=admin)
        if status != 400:
            raise AssertionError(f"self-approval was accepted: {status}")
        status, parsed, _ = control("POST", f"/control/approvals/{manual['id']}/decide", {"decision": "deny"}, token=approver)
        if status != 200 or parsed.get("status") != "denied":
            raise AssertionError(f"manual approval deny failed: {status} {parsed}")

        # HTTP mutation approval publishes control-state for the egress proxy.
        http_digest = "sha256:" + "a" * 64
        status, http_request, _ = control(
            "POST",
            "/control/approvals",
            {
                "action_type": "http",
                "task_id": task_id,
                "host": "192.0.2.10",
                "port": 80,
                "method": "POST",
                "path": "/api/health",
                "policy_digest": http_digest,
            },
            token=operator,
        )
        if status not in (201, 200) or not http_request:
            raise AssertionError(f"HTTP approval request failed: {status} {http_request}")
        expected_http_hash = approval_policy.http_action_hash(
            task_id=task_id,
            host="192.0.2.10",
            port=80,
            method="POST",
            path="/api/health",
            policy_digest=http_digest,
        )
        if http_request.get("action_hash") != expected_http_hash:
            raise AssertionError("HTTP approval action hash mismatch")
        status, parsed, _ = control(
            "POST", f"/control/approvals/{http_request['id']}/decide", {"decision": "allow"}, token=approver
        )
        if status != 200 or parsed.get("status") != "approved":
            raise AssertionError(f"HTTP approval decision failed: {status} {parsed}")
        state_file = task_audit_dir / "control-state.json"
        if not state_file.is_file():
            raise AssertionError("control-state.json was not written for egress proxy")
        state = json.loads(state_file.read_text(encoding="utf-8"))
        if not any(item.get("action_hash") == expected_http_hash for item in state.get("approvals", [])):
            raise AssertionError("control-state lacks approved HTTP action hash")
        if list(task_audit_dir.glob("egress.jsonl")):
            pass

        # Kill switch per task: immediate denial of new execution, worker kill, egress state.
        status, parsed, _ = control(
            "POST",
            "/control/kill-switch",
            {"scope": "task", "task_id": task_id, "enabled": True, "reason": "smoke task kill"},
            token=approver,
        )
        if status != 200 or not parsed.get("switch", {}).get("enabled"):
            raise AssertionError(f"task kill switch enable failed: {status} {parsed}")
        status, _, parsed, _ = runner_exec(task_id, ["/bin/bash", "-lc", "echo should-not-run"])
        if status != 423 or parsed.get("error") != "kill_switch_task":
            raise AssertionError(f"task kill switch did not block exec: {status} {parsed}")
        status, _, _, _ = api.request("POST", f"/api/tasks/{task_id}/control", {"action": "pause"}, token=admin)
        if status != 423:
            raise AssertionError(f"control gateway did not block killed task API: {status}")
        state = json.loads(state_file.read_text(encoding="utf-8"))
        if not state.get("killed"):
            raise AssertionError("egress control-state not marked killed for task")
        status, _, _ = control(
            "POST",
            "/control/kill-switch",
            {"scope": "task", "task_id": task_id, "enabled": False, "reason": "smoke task resume"},
            token=approver,
        )
        if status != 200:
            raise AssertionError(f"task kill switch disable failed: {status}")
        status, _, parsed, _ = runner_exec(task_id, ["/bin/bash", "-lc", "echo task-resumed"])
        if status != 200 or "task-resumed" not in (parsed or {}).get("stdout", ""):
            raise AssertionError(f"exec after task kill disable failed: {status} {parsed}")

        # Global kill switch blocks gateway API, runner exec and marks egress state.
        status, parsed, _ = control(
            "POST",
            "/control/kill-switch",
            {"scope": "global", "enabled": True, "reason": "smoke global kill"},
            token=approver,
        )
        if status != 200 or not parsed.get("switch", {}).get("enabled"):
            raise AssertionError(f"global kill switch enable failed: {status} {parsed}")
        status, _, _, _ = api.request("GET", "/api/tasks", token=admin)
        if status != 423:
            raise AssertionError(f"global kill switch did not block control API: {status}")
        status, _, parsed, _ = runner_exec(task_id, ["/bin/bash", "-lc", "echo blocked-global"])
        if status != 423 or parsed.get("error") != "kill_switch_global":
            raise AssertionError(f"global kill switch did not block exec: {status} {parsed}")
        state = json.loads(state_file.read_text(encoding="utf-8"))
        if not state.get("killed") or state.get("kill_scope") != "global":
            raise AssertionError(f"egress control-state lacks global kill: {state}")
        status, _, _ = control(
            "POST",
            "/control/kill-switch",
            {"scope": "global", "enabled": False, "reason": "smoke global resume"},
            token=approver,
        )
        if status != 200:
            raise AssertionError(f"global kill switch disable failed: {status}")
        status, _, parsed, _ = runner_exec(task_id, ["/bin/bash", "-lc", "echo global-resumed"])
        if status != 200 or "global-resumed" not in (parsed or {}).get("stdout", ""):
            raise AssertionError(f"exec after global kill disable failed: {status} {parsed}")

        # Approval/control audit chain, query and redacted export.
        status, _, parsed, _ = api.request(
            "GET", "/control/audit/query?event_type=approval_decision", token=admin
        )
        if status != 200 or not isinstance(parsed, dict):
            raise AssertionError(f"approval audit query returned {status}")
        events = parsed.get("events", [])
        if not any(e.get("decision") == "allow" and e.get("action_hash") == first_hash for e in events):
            raise AssertionError("approval_decision allow event with action hash missing")
        if not any(e.get("decision") == "deny" for e in events):
            raise AssertionError("approval_decision deny event missing")
        status, _, verify, _ = api.request("GET", "/control/audit/verify", token=admin)
        if status != 200 or not verify.get("ok"):
            raise AssertionError("audit ledger verification failed")
        status, _, export_text = api.request("GET", "/control/audit/export?format=jsonl", token=admin, raw=True)
        if status != 200 or not export_text.strip():
            raise AssertionError("audit export failed")
        leak_markers = dict(markers)
        for label, value in leak_markers.items():
            if value and value in export_text:
                raise AssertionError(f"audit export leaked {label}")
        if "rm -rf /" in export_text or "artex-approval-ok" in export_text:
            raise AssertionError("audit export leaked raw command text")
        request_count = psql(pg_name, "SELECT count(*) FROM control.approval_requests;")
        decision_count = psql(pg_name, "SELECT count(*) FROM control.approval_decisions;")
        kill_count = psql(pg_name, "SELECT count(*) FROM control.kill_switches;")
        if int(request_count or 0) < 4 or int(decision_count or 0) < 4 or int(kill_count or 0) < 2:
            raise AssertionError(
                f"unexpected persistence counts requests={request_count} decisions={decision_count} kills={kill_count}"
            )
        if psql(pg_name, "SELECT count(*) FROM control.approval_requests WHERE action_hash !~ '^sha256:[0-9a-f]{64}$';") != "0":
            raise AssertionError("invalid action_hash stored")
        logs_proc = run(["docker", "logs", control_name], check=False)
        control_logs = sanitize((logs_proc.stdout or "") + (logs_proc.stderr or ""), leak_markers)
        for label, value in leak_markers.items():
            if value and value in control_logs:
                raise AssertionError(f"control logs leaked {label}")

        # Cleanup task via runner proxy DELETE.
        status, _, deleted, _ = runner_gate.request("DELETE", f"/v1/tasks/{task_id}", token=runner_token, timeout=60)
        if status != 200 or not (deleted or {}).get("deleted"):
            raise AssertionError(f"task delete failed: {status} {deleted}")
        task_deleted = True
        print(
            "PASS approvals: policy_matrix=ok bypass_matrix=denied approval_bound=yes single_use=yes "
            "two_person=yes self_approval_denied=yes http_approval_state=yes kill_task=423 kill_global=423 "
            "kill_egress_state=yes audit=verified export_redacted=yes cleanup=ok task=" + task_id,
            flush=True,
        )
    finally:
        if not task_deleted:
            try:
                runner_gate.request("DELETE", f"/v1/tasks/{task_id}", token=runner_token, timeout=30)
            except Exception:
                pass
        for name in (control_name, runner_name, panel_name, pg_name, worker_name, egress_name):
            run(["docker", "rm", "-f", name], check=False)
        run(["docker", "volume", "rm", "-f", data_volume, keys_volume, control_volume], check=False)
        for net in (egress_net, capture_net):
            run(["docker", "network", "rm", net], check=False)
        if network_created:
            run(["docker", "network", "rm", network], check=False)
        shutil.rmtree(temp_dir, ignore_errors=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        message = SETUP_TOKEN_RE.sub("Setup token for the /setup page: <redacted>", str(exc))
        print(f"FAIL approvals: {message}", file=sys.stderr)
        sys.exit(1)
