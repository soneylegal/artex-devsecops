#!/usr/bin/env python3
import base64
import concurrent.futures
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
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "gw"))

import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gateway import scope_policy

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
CONTROL_IMAGE = "artex-engine-control:budget-it"
WORKER_IMAGE = "artex-engine-worker:budget-it"
EGRESS_IMAGE = "artex-engine-egress:budget-it"
SETUP_TOKEN_RE = re.compile(r"Setup token for the /setup page:\s*([0-9a-f]{32})")


def run(cmd, *, timeout=120, check=True, capture=True):
    proc = subprocess.run(cmd, capture_output=capture, text=True, timeout=timeout, check=False)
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
    print("building budget smoke images", flush=True)
    for args in (
        ["docker", "build", "-f", str(REPO_ROOT / "engine" / "control" / "Dockerfile"), "-t", CONTROL_IMAGE, str(REPO_ROOT)],
        ["docker", "build", "--build-arg", "INCLUDE_BROWSER=0", "-f", str(REPO_ROOT / "engine" / "worker" / "Dockerfile"), "-t", WORKER_IMAGE, str(REPO_ROOT / "engine" / "worker")],
        ["docker", "build", "-f", str(REPO_ROOT / "engine" / "egress" / "Dockerfile"), "-t", EGRESS_IMAGE, str(REPO_ROOT)],
    ):
        run(args, timeout=900)


def free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def host_ip():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("192.0.2.1", 9))
        address = sock.getsockname()[0]
    finally:
        sock.close()
    if not address or address.startswith("127."):
        raise RuntimeError(f"host has no non-loopback IPv4 address: {address}")
    return address


def sanitize(text, markers):
    cleaned = SETUP_TOKEN_RE.sub("Setup token for the /setup page: <redacted>", text or "")
    for label, value in markers.items():
        if value:
            cleaned = cleaned.replace(value, f"<redacted:{label}>")
    return cleaned


def _ts(value):
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def write_signed_policy(audit_dir, task_id, host, port):
    now = datetime.now(timezone.utc)
    start = _ts(now - timedelta(minutes=5))
    end = _ts(now + timedelta(hours=2))
    raw = {
        "apiVersion": scope_policy.API_VERSION,
        "kind": scope_policy.KIND,
        "metadata": {
            "name": "budget-smoke",
            "project": "budget-project",
            "owner": "ci",
            "ticket": "BUD-1",
            "validFrom": start,
            "expiresAt": end,
        },
        "spec": {
            "defaultAction": "deny",
            "targets": [
                {"id": "budget-target", "type": "ip", "value": host, "ports": [port], "paths": ["/api/health"], "methods": ["GET", "HEAD"]}
            ],
            "deny": [
                {"id": "loopback", "type": "cidr", "value": "127.0.0.0/8"},
                {"id": "metadata-v4", "type": "ip", "value": "169.254.169.254"},
            ],
            "window": {"start": start, "end": end},
            "limits": {
                "requestsPerSecond": 100,
                "maxConcurrent": 8,
                "maxRequestBodyBytes": 65536,
                "budgets": {"tokens": 100000, "turns": 8, "costUsd": 1.0, "wallClockSeconds": 300},
            },
            "credentials": [],
            "forbiddenActions": ["destructive_write", "denial_of_service"],
            "approvers": ["budget-ci"],
            "redirects": {"maxHops": 2, "revalidate": True},
        },
    }
    key = Ed25519PrivateKey.generate()
    signed = scope_policy.sign_policy(raw, private_key=key, key_id="budget-key", approved_by="budget-ci", approved_at=start)
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    task_dir = Path(audit_dir) / task_id
    task_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(task_dir, 0o777)
    (task_dir / "policy.yaml").write_text(yaml.safe_dump(signed, sort_keys=False), encoding="utf-8")
    (task_dir / "trusted_keys.json").write_text(
        json.dumps({"keys": {"budget-key": base64.b64encode(pub).decode("ascii")}}) + "\n", encoding="utf-8"
    )
    os.chmod(task_dir / "policy.yaml", 0o644)
    os.chmod(task_dir / "trusted_keys.json", 0o644)


class TargetHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        if self.path.split("?", 1)[0] == "/api/health":
            payload = json.dumps({"status": "ok", "service": "budget-target"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        self.send_response(404)
        self.end_headers()


class Api:
    def __init__(self, port):
        self.port = port

    def request(self, method, path, body=None, token=None, timeout=60, raw=False):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        headers = {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        try:
            conn.request(method, path, body=payload, headers=headers)
            response = conn.getresponse()
            data = response.read()
            text = data.decode("utf-8", errors="replace")
            if raw:
                return response.status, text
            try:
                parsed = json.loads(text) if text else None
            except json.JSONDecodeError:
                parsed = None
            return response.status, parsed, text
        finally:
            conn.close()


def wait_http(api, path, expected=200, timeout=90, token=None, name="service"):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            status, _, _ = api.request("GET", path, token=token, timeout=5)
            if status == expected:
                return
            last = status
        except (OSError, http.client.HTTPException) as exc:
            last = type(exc).__name__
        time.sleep(0.5)
    raise AssertionError(f"{name} did not become ready: {last}")


def wait_panel(panel_name, markers, timeout=90):
    deadline = time.monotonic() + timeout
    setup_token = None
    while time.monotonic() < deadline:
        running = run(["docker", "inspect", "--format", "{{.State.Running}}", panel_name], check=False)
        if running.returncode == 0 and running.stdout.strip() != "true":
            logs = sanitize(run(["docker", "logs", panel_name], check=False).stdout or "", markers)
            raise AssertionError(f"panel exited before ready: {logs[-1500:]}")
        proc = run(
            ["docker", "exec", panel_name, "curl", "-fsS", "http://127.0.0.1:8787/api/auth/status"],
            check=False,
            timeout=10,
        )
        if proc.returncode == 0:
            logs = run(["docker", "logs", panel_name], check=False)
            matches = SETUP_TOKEN_RE.findall((logs.stdout or "") + (logs.stderr or ""))
            if len(matches) == 1:
                setup_token = matches[0]
                break
        time.sleep(0.5)
    if not setup_token:
        raise AssertionError("panel setup token not found")
    return setup_token


def psql(pg_name, sql):
    proc = run(["docker", "exec", pg_name, "psql", "-U", "artex", "-d", "artex", "-tA", "-c", sql], timeout=30)
    return proc.stdout.strip()


def main():
    ensure_image(POSTGRES_IMAGE)
    ensure_image(PANEL_IMAGE)
    ensure_image(RUNNER_IMAGE)
    build_images()
    run_id = secrets.token_hex(5)
    network = f"artex-budget-it-{run_id}-net"
    pg_name = f"artex-budget-it-{run_id}-pg"
    panel_name = f"artex-budget-it-{run_id}-panel"
    runner_name = f"artex-budget-it-{run_id}-runner"
    control_name = f"artex-budget-it-{run_id}-control"
    data_volume = f"artex-budget-it-{run_id}-data"
    keys_volume = f"artex-budget-it-{run_id}-keys"
    control_volume = f"artex-budget-it-{run_id}-control"
    task_real = f"bd{run_id}"
    worker_name = f"artex-worker-{task_real}"
    egress_name = f"artex-egress-{task_real}"
    task_net_prefix = f"artex-budget-it-{run_id}-task-"
    capture_net = f"artex-budget-it-{run_id}-capture"
    api_port = free_port()
    runner_gate_port = free_port()
    api = Api(api_port)
    runner_gate = Api(runner_gate_port)
    postgres_password = secrets.token_urlsafe(24)
    runner_token = secrets.token_urlsafe(24)
    admin_password = secrets.token_urlsafe(24)
    user_passwords = {"operator": secrets.token_urlsafe(24), "auditor": secrets.token_urlsafe(24)}
    markers = {
        "pg_password": postgres_password,
        "runner_token": runner_token,
        "admin_password": admin_password,
        "setup_token": "",
    }
    for name, value in user_passwords.items():
        markers[f"password_{name}"] = value
    sessions = {}
    temp_dir = tempfile.mkdtemp(prefix="artex-budget-it-")
    tasks_dir = os.path.join(temp_dir, "tasks")
    audit_dir = os.path.join(temp_dir, "egress-audit")
    os.makedirs(tasks_dir, exist_ok=True)
    os.makedirs(audit_dir, exist_ok=True)
    os.chmod(tasks_dir, 0o777)
    os.chmod(audit_dir, 0o777)
    network_created = False
    task_deleted = False
    target_server = ThreadingHTTPServer(("0.0.0.0", 0), TargetHandler)
    threading.Thread(target=target_server.serve_forever, daemon=True).start()
    target_port = target_server.server_address[1]
    target_host = host_ip()
    try:
        run(["docker", "network", "create", network])
        network_created = True
        for volume in (data_volume, keys_volume, control_volume):
            run(["docker", "volume", "create", volume])
        run(
            [
                "docker", "run", "-d", "--name", pg_name, "--network", network, "--network-alias", "postgres",
                "-e", "POSTGRES_USER=artex", "-e", f"POSTGRES_PASSWORD={postgres_password}", "-e", "POSTGRES_DB=artex",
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
                "docker", "run", "-d", "--name", panel_name, "--network", network, "--network-alias", "panel",
                "-v", f"{data_volume}:/app/data", "-v", f"{keys_volume}:/app/keys",
                "-e", "ARTEX_PG_HOST=postgres", "-e", "ARTEX_PG_PORT=5432", "-e", "ARTEX_PG_USER=artex",
                "-e", f"ARTEX_PG_PASSWORD={postgres_password}", "-e", "ARTEX_PG_DBNAME=artex", "-e", "ARTEX_PG_SSLMODE=disable",
                "-e", "ARTEX_JWT_KEY_DIR=/app/keys", "-e", "ARTEX_TRUSTED_PROXIES=",
                "-e", "ARTEX_LLM_PROVIDER=openai", "-e", "ARTEX_LLM_MODEL=deepseek-flash",
                "-e", "ARTEX_LLM_BASE_URL=http://127.0.0.1:1/v1", "-e", "OPENAI_API_KEY=sk-lab-dummy-not-used-by-gateway",
                "-e", "ARTEX_SANDBOX=required", "-e", "ARTEX_RUNNER_URL=http://control:8790",
                "-e", f"ARTEX_RUNNER_TOKEN={runner_token}", "-e", "ARTEX_UPDATE_CHECK=0", PANEL_IMAGE,
            ]
        )
        setup_token = wait_panel(panel_name, markers)
        markers["setup_token"] = setup_token
        run(
            [
                "docker", "run", "-d", "--name", runner_name, "--network", network, "--network-alias", "runner",
                "--security-opt", "no-new-privileges:true", "--cap-drop", "ALL", "--cap-add", "CHOWN",
                "-v", "/var/run/docker.sock:/var/run/docker.sock", "-v", f"{tasks_dir}:/app/data/tasks",
                "-v", f"{audit_dir}:/app/data/egress-audit",
                "-e", "DOCKER_SOCK=/var/run/docker.sock", "-e", f"ARTEX_RUNNER_TOKEN={runner_token}",
                "-e", f"ARTEX_WORKER_IMAGE={WORKER_IMAGE}", "-e", f"ARTEX_EGRESS_PROXY_IMAGE={EGRESS_IMAGE}",
                "-e", "ARTEX_WORKSPACE_ROOT=/app/data/tasks", "-e", f"ARTEX_HOST_WORKSPACE_ROOT={tasks_dir}",
                "-e", "ARTEX_AUDIT_ROOT=/app/data/egress-audit", "-e", f"ARTEX_HOST_AUDIT_ROOT={audit_dir}",
                "-e", f"ARTEX_TASK_NET_PREFIX={task_net_prefix}", "-e", f"ARTEX_EGRESS_NET={network}",
                "-e", f"ARTEX_CAPTURE_NET={capture_net}", "-e", "ARTEX_CAPTURE_UPSTREAM=", RUNNER_IMAGE,
            ]
        )
        run(
            [
                "docker", "run", "-d", "--name", control_name, "--network", network, "--network-alias", "control",
                "-p", f"127.0.0.1:{api_port}:8787", "-p", f"127.0.0.1:{runner_gate_port}:8790",
                "--user", "0:0", "--read-only", "--cap-drop", "ALL", "--cap-add", "DAC_OVERRIDE",
                "--security-opt", "no-new-privileges:true", "--tmpfs", "/tmp",
                "-v", f"{keys_volume}:/app/keys:ro", "-v", f"{control_volume}:/app/control",
                "-v", f"{audit_dir}:/app/egress-audit",
                "-e", "ARTEX_PG_HOST=postgres", "-e", "ARTEX_PG_PORT=5432", "-e", "ARTEX_PG_USER=artex",
                "-e", f"ARTEX_PG_PASSWORD={postgres_password}", "-e", "ARTEX_PG_DBNAME=artex", "-e", "ARTEX_PG_SSLMODE=disable",
                "-e", "ARTEX_CONTROL_LISTEN=0.0.0.0:8787", "-e", "ARTEX_CONTROL_UPSTREAM=http://panel:8787",
                "-e", "ARTEX_PANEL_JWT_KEY=/app/keys/jwt.key", "-e", "ARTEX_CONTROL_LEDGER_PATH=/app/control/audit/control.jsonl",
                "-e", "ARTEX_CONTROL_ANCHOR_PATH=/app/control/audit/control.head", "-e", "ARTEX_CONTROL_BOOTSTRAP_ADMIN=ARTEX",
                "-e", "ARTEX_CONTROL_RUNNER_LISTEN=0.0.0.0:8790", "-e", "ARTEX_CONTROL_RUNNER_UPSTREAM=http://runner:8789",
                "-e", f"ARTEX_CONTROL_RUNNER_TOKEN={runner_token}", "-e", "ARTEX_CONTROL_EGRESS_AUDIT_DIR=/app/egress-audit",
                "-e", "ARTEX_CONTROL_APPROVAL_TTL=60", "-e", "ARTEX_CONTROL_BUDGET_LISTEN=0.0.0.0:8792",
                "-e", "ARTEX_CONTROL_BUDGET_URL=http://control:8792",
                "-e", "ARTEX_BUDGET_PRICE_INPUT_PER_M=1", "-e", "ARTEX_BUDGET_PRICE_OUTPUT_PER_M=1",
                CONTROL_IMAGE,
            ]
        )
        wait_http(api, "/control/health", name="control", timeout=60)
        wait_http(runner_gate, "/v1/health", timeout=90, token=runner_token, name="runner proxy")
        status, parsed, _ = api.request("POST", "/api/auth/init", {"password": admin_password, "setup_token": setup_token})
        if status != 200:
            raise AssertionError(f"setup failed: {status} {parsed}")
        status, parsed, _ = api.request("POST", "/api/auth/login", {"username": "ARTEX", "password": admin_password})
        if status != 200 or not parsed or not parsed.get("token"):
            raise AssertionError("admin login failed")
        admin = parsed["token"]
        sessions["admin"] = admin
        markers["admin_session"] = admin
        for name, role in (("operator", "operator"), ("auditor", "auditor")):
            status, parsed, _ = api.request(
                "POST", "/control/users", {"username": f"{name}-user", "password": user_passwords[name], "role": role}, token=admin
            )
            if status != 201:
                raise AssertionError(f"create {name} failed: {status} {parsed}")
            status, parsed, _ = api.request("POST", "/api/auth/login", {"username": f"{name}-user", "password": user_passwords[name]})
            if status != 200 or not parsed or not parsed.get("token"):
                raise AssertionError(f"login {name} failed")
            sessions[name] = parsed["token"]
            markers[f"session_{name}"] = parsed["token"]
        operator = sessions["operator"]
        auditor = sessions["auditor"]

        def control(method, path, body=None, token=admin):
            return api.request(method, path, body=body, token=token)

        def set_task_budget(task_id, limits, *, reset=False, reason="smoke"):
            status, parsed, _ = control(
                "POST", "/control/budgets/limits",
                {"scope": "task", "task_id": task_id, "limits": limits, "reset": reset, "reason": reason},
            )
            if status != 200:
                raise AssertionError(f"set budget {task_id} failed: {status} {parsed}")
            return parsed

        def reserve(task_id, dimensions, key=None, source="smoke", token=admin):
            payload = {"task_id": task_id, "dimensions": dimensions, "source": source}
            if key is not None:
                payload["idempotency_key"] = key
            status, parsed, _ = control("POST", "/control/budgets/reserve", payload, token=token)
            return status, parsed

        def budget_status(task_id=None, project=None, token=admin):
            params = []
            if task_id:
                params.append(f"task_id={task_id}")
            if project:
                params.append(f"project={project}")
            path = "/control/budgets/status" + (("?" + "&".join(params)) if params else "")
            status, parsed, _ = control("GET", path, token=token)
            if status != 200 or not isinstance(parsed, dict):
                raise AssertionError(f"budget status failed: {status} {parsed}")
            return parsed

        # RBAC: operator cannot mutate budgets, auditor/operator can read status; admin sets limits.
        status, parsed, _ = control("POST", "/control/budgets/limits", {"scope": "task", "task_id": "t_rbac", "limits": {"tokens": 10}}, token=operator)
        if status != 403:
            raise AssertionError(f"operator budget mutation returned {status}, expected 403")
        status, parsed, _ = control("GET", "/control/budgets/status?task_id=t_rbac", token=auditor)
        if status != 200:
            raise AssertionError(f"auditor budget status returned {status}")

        # Alerts 50/80/100, exact limit, hard stop and idempotent replay.
        set_task_budget("t_alert", {"tokens": 1000})
        status, parsed = reserve("t_alert", {"tokens": 500}, key="k1")
        if status != 200 or not parsed.get("allowed"):
            raise AssertionError(f"reserve 500 failed: {status} {parsed}")
        st = budget_status("t_alert")
        if [a["threshold"] for a in st["task"]["alerts"]] != [50]:
            raise AssertionError(f"expected 50% alert: {st['task']['alerts']}")
        status, parsed = reserve("t_alert", {"tokens": 300}, key="k2")
        if status != 200:
            raise AssertionError(f"reserve 300 failed: {status} {parsed}")
        st = budget_status("t_alert")
        if [a["threshold"] for a in st["task"]["alerts"]] != [50, 80]:
            raise AssertionError(f"expected 50/80 alerts: {st['task']['alerts']}")
        status, parsed = reserve("t_alert", {"tokens": 200}, key="k3")
        if status != 200 or not parsed.get("allowed"):
            raise AssertionError(f"reserve to exact limit failed: {status} {parsed}")
        st = budget_status("t_alert")
        thresholds = [a["threshold"] for a in st["task"]["alerts"]]
        if thresholds != [50, 80, 100]:
            raise AssertionError(f"expected 50/80/100 alerts: {thresholds}")
        if not st["hard_stopped"] or st["stop_reason"] != "task_budget_exhausted:t_alert:tokens":
            raise AssertionError(f"hard stop missing: {st}")
        if st["task"]["usage"]["tokens"] != 1000 or st["task"]["limits"]["tokens"] != 1000:
            raise AssertionError("token accounting mismatch")
        status, parsed = reserve("t_alert", {"tokens": 1}, key="k4")
        if status != 429 or parsed.get("stop_reason") != "task_budget_exhausted:t_alert:tokens":
            raise AssertionError(f"over-limit reserve was not denied: {status} {parsed}")
        status, parsed = reserve("t_alert", {"tokens": 500}, key="k1")
        if status != 200 or not parsed.get("allowed") or not parsed.get("idempotent_replay"):
            raise AssertionError(f"idempotent replay failed: {status} {parsed}")
        if budget_status("t_alert")["task"]["usage"]["tokens"] != 1000:
            raise AssertionError("idempotent replay double counted usage")

        # Concurrent reservations on a shared project never exceed the limit.
        status, parsed, _ = control(
            "POST", "/control/budgets/limits", {"scope": "project", "project": "proj_conc", "limits": {"requests": 3}, "reason": "smoke"}
        )
        if status != 200:
            raise AssertionError(f"set project budget failed: {status} {parsed}")
        for tid in ("t_ca", "t_cb"):
            status, parsed, _ = control(
                "POST", "/control/budgets/projects/assign", {"task_id": tid, "project": "proj_conc", "reason": "smoke"}
            )
            if status != 200:
                raise AssertionError(f"assign project failed: {status} {parsed}")

        def _reserve_one(index):
            if index % 2 == 0:
                return reserve("t_ca", {"requests": 1}, key=f"conc-{index}")
            return reserve("t_cb", {"requests": 1}, key=f"conc-{index}")

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(_reserve_one, range(8)))
        allowed = sum(1 for status, parsed in results if status == 200 and parsed.get("allowed"))
        denied = sum(1 for status, parsed in results if status == 429 and not parsed.get("allowed"))
        if allowed != 3 or denied != 5:
            raise AssertionError(f"concurrency limit mismatch allowed={allowed} denied={denied}")
        project_status = budget_status("t_ca")["project"]
        if project_status["usage"]["requests"] != 3 or project_status["percent"]["requests"] != 100:
            raise AssertionError(f"project usage exceeded or wrong: {project_status}")
        # Same idempotency key in parallel: exactly one consumption.
        status, parsed, _ = control(
            "POST", "/control/budgets/limits", {"scope": "task", "task_id": "t_retry", "limits": {"requests": 5}, "reason": "smoke"}
        )
        if status != 200:
            raise AssertionError("set t_retry budget failed")
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
            replay_results = list(pool.map(lambda _: reserve("t_retry", {"requests": 1}, key="same-key"), range(5)))
        if not all(st == 200 and body.get("allowed") for st, body in replay_results):
            raise AssertionError(f"parallel idempotent retries failed: {replay_results}")
        if budget_status("t_retry")["task"]["usage"]["requests"] != 1:
            raise AssertionError("parallel idempotent key double counted")

        # Gateway usage sync (public.llm_usage), cost estimate, alerts and hard stop.
        set_task_budget("t_llm", {"tokens": 1000, "turns": 2, "cost_usd": "0.002"})
        psql(
            pg_name,
            "INSERT INTO public.llm_usage (task_id, worker, model, input_tokens, output_tokens, status) "
            "VALUES ('t_llm', 'worker', 'deepseek-flash', 400, 200, 'ok');",
        )
        st = budget_status("t_llm")
        if st["task"]["usage"]["tokens"] != 600 or st["task"]["usage"]["turns"] != 1 or st["task"]["usage"]["cost_micros"] != 600:
            raise AssertionError(f"llm usage sync mismatch: {st['task']['usage']}")
        if not st["cost_estimated"]:
            raise AssertionError("cost_estimated flag missing")
        psql(
            pg_name,
            "INSERT INTO public.llm_usage (task_id, worker, model, input_tokens, output_tokens, status) "
            "VALUES ('t_llm', 'worker', 'deepseek-flash', 200, 250, 'ok');",
        )
        st = budget_status("t_llm")
        if st["task"]["usage"]["tokens"] != 1050 or st["task"]["usage"]["turns"] != 2 or st["task"]["usage"]["cost_micros"] != 1050:
            raise AssertionError(f"second llm usage sync mismatch: {st['task']['usage']}")
        if not st["hard_stopped"] or "tokens" not in st["stop_reason"]:
            raise AssertionError(f"llm budget did not hard stop: {st}")
        thresholds = {(a["dimension"], a["threshold"]) for a in st["task"]["alerts"]}
        for expected in (("tokens", 50), ("tokens", 80), ("tokens", 100), ("turns", 50), ("turns", 100), ("cost_micros", 50)):
            if expected not in thresholds:
                raise AssertionError(f"missing alert {expected}: {thresholds}")
        # Re-reading status must not double import llm_usage.
        st2 = budget_status("t_llm")
        if st2["task"]["usage"]["tokens"] != 1050 or st2["task"]["usage"]["turns"] != 2:
            raise AssertionError("llm usage import was not idempotent")
        # Cost-only stop.
        set_task_budget("t_cost", {"cost_usd": "0.0005"})
        psql(
            pg_name,
            "INSERT INTO public.llm_usage (task_id, worker, model, input_tokens, output_tokens, status) "
            "VALUES ('t_cost', 'worker', 'deepseek-flash', 800, 200, 'ok');",
        )
        st_cost = budget_status("t_cost")
        if not st_cost["hard_stopped"] or st_cost["stop_reason"] != "task_budget_exhausted:t_cost:cost_micros":
            raise AssertionError(f"cost budget did not stop: {st_cost}")
        if not st_cost["cost_estimated"]:
            raise AssertionError("cost estimate flag missing on cost budget")

        # Wall-clock budget starts on first action and stops after the deadline.
        set_task_budget("t_wall", {"wall_clock_seconds": 1})
        status, parsed = reserve("t_wall", {"requests": 1}, key="wall-start")
        if status != 200:
            raise AssertionError(f"wall start failed: {status} {parsed}")
        time.sleep(1.2)
        st_wall = budget_status("t_wall")
        if not st_wall["hard_stopped"] or "wall_clock_seconds" not in st_wall["stop_reason"]:
            raise AssertionError(f"wall-clock budget did not stop: {st_wall}")
        if not any(a["dimension"] == "wall_clock_seconds" and a["threshold"] == 100 for a in st_wall["task"]["alerts"]):
            raise AssertionError("wall-clock 100% alert missing")
        status, parsed = reserve("t_wall", {"requests": 1}, key="wall-next")
        if status != 429:
            raise AssertionError(f"wall-clock stopped task allowed action: {status}")

        # Restart control: budget state/stop/alerts persist and reset is explicit/audited.
        before_restart = budget_status("t_llm")
        run(["docker", "restart", control_name], timeout=60)
        wait_http(api, "/control/health", name="control-restarted", timeout=60)
        after_restart = budget_status("t_llm")
        if (
            after_restart["task"]["usage"]["tokens"] != before_restart["task"]["usage"]["tokens"]
            or after_restart["task"]["usage"]["turns"] != before_restart["task"]["usage"]["turns"]
            or after_restart["hard_stopped"] != before_restart["hard_stopped"]
            or after_restart["stop_reason"] != before_restart["stop_reason"]
        ):
            raise AssertionError(f"budget state did not survive restart: {before_restart} -> {after_restart}")
        status, parsed, _ = control(
            "POST", "/control/budgets/reset", {"scope": "task", "task_id": "t_llm", "reason": "smoke-resume"}
        )
        if status != 200 or parsed["task"]["usage"]["tokens"] != 0 or parsed["hard_stopped"]:
            raise AssertionError(f"budget reset failed: {status} {parsed}")
        if parsed["task"]["cycle"] != before_restart["task"]["cycle"] + 1:
            raise AssertionError("budget reset did not advance cycle")
        status, parsed = reserve("t_llm", {"tokens": 10}, key="after-reset")
        if status != 200 or not parsed.get("allowed"):
            raise AssertionError(f"reserve after reset failed: {status} {parsed}")

        # Real runner/proxy/egress request limit against the local target.
        status, parsed, _ = control(
            "POST", "/control/budgets/limits",
            {"scope": "task", "task_id": task_real, "limits": {"requests": 2, "wall_clock_seconds": 120}, "reason": "smoke-real"},
        )
        if status != 200:
            raise AssertionError(f"set real task budget failed: {status} {parsed}")
        write_signed_policy(audit_dir, task_real, target_host, target_port)
        target_url = f"http://{target_host}:{target_port}"
        script = "\n".join(
            [
                f"curl -sS -o /tmp/b1 -w 'C1=%{{http_code}}\\n' --max-time 10 '{target_url}/api/health'",
                f"curl -sS -o /tmp/b2 -w 'C2=%{{http_code}}\\n' --max-time 10 '{target_url}/api/health'",
                f"curl -sS -o /tmp/b3 -w 'C3=%{{http_code}}\\n' --max-time 10 '{target_url}/api/health'",
            ]
        )
        status, parsed, text = runner_gate.request(
            "POST",
            f"/v1/tasks/{task_real}/exec",
            body={"argv": ["/bin/bash", "-lc", script], "timeout_ms": 60000},
            token=runner_token,
            timeout=120,
        )
        if status != 200 or not isinstance(parsed, dict):
            raise AssertionError(f"real exec failed: {status} {text[:600]}")
        stdout = parsed.get("stdout", "")
        values = {}
        for line in stdout.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip()
        if values.get("C1") != "200" or values.get("C2") != "200" or values.get("C3") != "429":
            raise AssertionError(f"egress request budget not enforced: {values} stderr={parsed.get('stderr')}")
        st_real = budget_status(task_real)
        if st_real["task"]["usage"]["requests"] != 2 or not st_real["hard_stopped"]:
            raise AssertionError(f"real request budget status wrong: {st_real}")
        if st_real["stop_reason"] != f"task_budget_exhausted:{task_real}:requests":
            raise AssertionError(f"real stop reason wrong: {st_real['stop_reason']}")
        egress_ledger = Path(audit_dir) / task_real / "egress.jsonl"
        if not egress_ledger.is_file():
            raise AssertionError("egress ledger missing")
        if "budget_exhausted" not in egress_ledger.read_text(encoding="utf-8"):
            raise AssertionError("egress ledger lacks budget_exhausted denial")
        # Runner proxy hard-stops new exec and kills the task while budget is exhausted.
        status, parsed, _ = runner_gate.request(
            "POST", f"/v1/tasks/{task_real}/exec",
            body={"argv": ["/bin/bash", "-lc", "echo denied"], "timeout_ms": 30000},
            token=runner_token, timeout=30,
        )
        if status != 429 or not isinstance(parsed, dict) or parsed.get("error") != "budget_exhausted":
            raise AssertionError(f"runner proxy did not hard-stop budgeted task: {status} {parsed}")
        status, _, _ = api.request("POST", f"/api/tasks/{task_real}/control", {"action": "pause"}, token=admin)
        if status != 429:
            raise AssertionError(f"control gateway did not block budget-stopped task mutation: {status}")
        status, parsed, _ = control("POST", "/control/budgets/reset", {"scope": "task", "task_id": task_real, "reason": "smoke-resume-real"})
        if status != 200:
            raise AssertionError(f"reset real task budget failed: {status} {parsed}")
        status, parsed, _ = runner_gate.request(
            "POST", f"/v1/tasks/{task_real}/exec",
            body={"argv": ["/bin/bash", "-lc", "echo resumed-after-budget"], "timeout_ms": 30000},
            token=runner_token, timeout=90,
        )
        if status != 200 or "resumed-after-budget" not in (parsed or {}).get("stdout", ""):
            raise AssertionError(f"exec after budget reset failed: {status} {parsed}")

        # Audit: budget_event alerts/stops/config, verify and redacted export.
        status, parsed, _ = control("GET", "/control/audit/query?event_type=budget_event", token=admin)
        if status != 200 or not isinstance(parsed, dict):
            raise AssertionError(f"budget audit query failed: {status}")
        events = parsed.get("events", [])
        alert_keys = {(e.get("budget_scope"), e.get("budget_dimension"), e.get("budget_threshold")) for e in events}
        for expected in (
            ("task:t_alert", "tokens", 50),
            ("task:t_alert", "tokens", 80),
            ("task:t_alert", "tokens", 100),
            ("task:t_llm", "tokens", 100),
        ):
            if expected not in alert_keys:
                raise AssertionError(f"audit missing budget alert {expected}")
        if not any(e.get("action") == "budget.stop" and e.get("decision") == "deny" for e in events):
            raise AssertionError("audit missing budget stop event")
        if not any(e.get("action") == "budget.reset" for e in events):
            raise AssertionError("audit missing budget reset event")
        status, parsed, _ = control("GET", "/control/audit/verify", token=admin)
        if status != 200 or not parsed.get("ok"):
            raise AssertionError("audit verification failed")
        status, export_text = api.request("GET", "/control/audit/export?format=jsonl", token=admin, raw=True)
        if status != 200 or not export_text.strip():
            raise AssertionError("audit export failed")
        for label, value in markers.items():
            if value and value in export_text:
                raise AssertionError(f"audit export leaked {label}")
        if not any(e.get("action") == "budget.stop" for e in (json.loads(line) for line in export_text.splitlines())):
            raise AssertionError("audit export lacks budget stop")
        counts = psql(
            pg_name,
            "SELECT (SELECT count(*) FROM control.budget_limits),"
            "(SELECT count(*) FROM control.budget_states),"
            "(SELECT count(*) FROM control.budget_llm_usage),"
            "(SELECT count(*) FROM control.budget_alerts),"
            "(SELECT count(*) FROM control.budget_reservations);",
        ).split("|")
        if any(int(value or 0) <= 0 for value in counts):
            raise AssertionError(f"budget tables missing persisted rows: {counts}")

        status, parsed, _ = runner_gate.request("DELETE", f"/v1/tasks/{task_real}", token=runner_token, timeout=60)
        if status != 200 or not (parsed or {}).get("deleted"):
            raise AssertionError(f"task delete failed: {status} {parsed}")
        task_deleted = True
        print(
            "PASS budgets: alerts=50/80/100 llm_usage_sync=ok cost_estimated=yes concurrency_limit=ok "
            "retry_idempotent=yes restart_persist=ok reset_audited=yes wall_clock=stop egress_requests=200/200/429 "
            "runner_hard_stop=429 audit=verified export_redacted=yes cleanup=ok task=" + task_real,
            flush=True,
        )
    finally:
        if not task_deleted:
            try:
                runner_gate.request("DELETE", f"/v1/tasks/{task_real}", token=runner_token, timeout=30)
            except Exception:
                pass
        for name in (control_name, runner_name, panel_name, pg_name, worker_name, egress_name):
            run(["docker", "rm", "-f", name], check=False)
        run(["docker", "volume", "rm", "-f", data_volume, keys_volume, control_volume], check=False)
        run(["docker", "network", "rm", capture_net], check=False)
        if network_created:
            run(["docker", "network", "rm", network], check=False)
        target_server.shutdown()
        target_server.server_close()
        shutil.rmtree(temp_dir, ignore_errors=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        message = SETUP_TOKEN_RE.sub("Setup token for the /setup page: <redacted>", str(exc))
        print(f"FAIL budgets: {message}", file=sys.stderr)
        sys.exit(1)
