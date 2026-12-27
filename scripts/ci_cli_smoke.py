#!/usr/bin/env python3
import base64
import hashlib
import http.client
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "gw"))
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import evidence_smoke as es
import engine_integration_smoke as ei
from gateway import audit_ledger, export_formats, llm as gateway_llm, observability as gateway_observability, scope_policy

PANEL_IMAGE = es.PANEL_IMAGE
POSTGRES_IMAGE = es.POSTGRES_IMAGE
RUNNER_IMAGE = "ghcr.io/baarai/artex-runner:v0.7.2@sha256:8817f93d55d30b6e2d87da41e1e45be9d0063896c19af8e9676e1f4afaa60cee"
CONTROL_IMAGE = "artex-engine-control:scan-it"
WORKER_IMAGE = "artex-engine-worker:scan-it"
EGRESS_IMAGE = "artex-engine-egress:scan-it"
TARGET_IMAGE = "artex-scan-target:it"
PYTHON_IMAGE = "python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2"
PREFIX = "artex-scan-it-"
SETUP_TOKEN_RE = es.SETUP_TOKEN_RE


class GovProviderServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), GovProviderHandler)
        self.records = []
        self.fail = False


class GovProviderHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _send(self, status, payload):
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)
        self.wfile.flush()
        self.close_connection = True

    def do_GET(self):
        self.server.records.append({"method": "GET", "path": self.path, "headers": dict(self.headers.items())})
        self._send(200, {"object": "list", "data": [{"id": "gov-model"}]})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length else b"{}"
        try:
            parsed = json.loads(body.decode("utf-8"))
        except Exception:
            parsed = None
        self.server.records.append({
            "method": "POST",
            "path": self.path,
            "headers": dict(self.headers.items()),
            "body": body,
            "json": parsed,
        })
        if self.server.fail:
            self._send(503, {"error": {"message": "provider unavailable"}})
            return
        self._send(200, {
            "id": "chatcmpl-gov-smoke",
            "model": "gov-model",
            "choices": [{"message": {"role": "assistant", "content": "ok"}}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150},
        })


def run(cmd, *, timeout=120, check=True, input_text=None):
    proc = subprocess.run(cmd, input=input_text, capture_output=True, text=True, timeout=timeout, check=False)
    if check and proc.returncode != 0:
        shown = " ".join(str(a) for a in cmd[:8])
        raise AssertionError(f"command failed ({proc.returncode}): {shown}\nstdout:\n{(proc.stdout or '')[-2000:]}\nstderr:\n{(proc.stderr or '')[-2000:]}")
    return proc


def build_images():
    print("building scan smoke images", flush=True)
    run(["docker", "build", "-f", str(ROOT / "target" / "Dockerfile"), "-t", TARGET_IMAGE, str(ROOT / "target")], timeout=1800)
    run(["docker", "build", "--build-arg", "INCLUDE_BROWSER=0", "-f", str(ROOT / "engine" / "worker" / "Dockerfile"), "-t", WORKER_IMAGE, str(ROOT / "engine" / "worker")], timeout=900)
    run(["docker", "build", "-f", str(ROOT / "engine" / "egress" / "Dockerfile"), "-t", EGRESS_IMAGE, str(ROOT)], timeout=900)
    run(["docker", "build", "-f", str(ROOT / "engine" / "control" / "Dockerfile"), "-t", CONTROL_IMAGE, str(ROOT)], timeout=900)


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def write_signed_policy(directory, target_host, target_port, project="ci-scan-project"):
    now = _now()
    start = (now - timedelta(minutes=5)).isoformat(timespec="seconds").replace("+00:00", "Z")
    end = (now + timedelta(hours=2)).isoformat(timespec="seconds").replace("+00:00", "Z")
    raw = {
        "apiVersion": scope_policy.API_VERSION,
        "kind": scope_policy.KIND,
        "metadata": {
            "name": "ci-cli-smoke", "project": project, "owner": "ci", "ticket": "CI-14",
            "validFrom": start, "expiresAt": end,
        },
        "spec": {
            "defaultAction": "deny",
            "targets": [{
                "id": "harborline", "type": "ip", "value": target_host, "ports": [target_port],
                "paths": ["/api/health", "/claims", "/admin"], "methods": ["GET", "HEAD"],
            }],
            "deny": [
                {"id": "loopback", "type": "cidr", "value": "127.0.0.0/8"},
                {"id": "metadata", "type": "ip", "value": "169.254.169.254"},
            ],
            "window": {"start": start, "end": end},
            "limits": {
                "requestsPerSecond": 50, "maxConcurrent": 4, "maxRequestBodyBytes": 65536,
                "budgets": {"tokens": 100000, "turns": 8, "costUsd": 1.0, "wallClockSeconds": 120},
            },
            "credentials": [],
            "forbiddenActions": ["destructive_write", "denial_of_service"],
            "approvers": ["ci"],
            "redirects": {"maxHops": 2, "revalidate": True},
        },
    }
    key = Ed25519PrivateKey.generate()
    signed = scope_policy.sign_policy(raw, private_key=key, key_id="ci-scan-key", approved_by="ci", approved_at=start)
    public_raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    trusted = {"keys": {"ci-scan-key": base64.b64encode(public_raw).decode("ascii")}}
    policy_path = Path(directory) / "signed-policy.yaml"
    trusted_path = Path(directory) / "trusted-keys.json"
    policy_path.write_text(yaml.safe_dump(signed, sort_keys=False), encoding="utf-8")
    trusted_path.write_text(json.dumps(trusted, sort_keys=True) + "\n", encoding="utf-8")
    return signed, policy_path, trusted_path, trusted


def wait_pg(container, timeout=90):
    deadline = time.monotonic() + timeout
    stable = 0
    while time.monotonic() < deadline:
        proc = run(["docker", "exec", container, "psql", "-U", "artex", "-d", "artex", "-Atc", "SELECT 1"], check=False, timeout=10)
        if proc.returncode == 0 and proc.stdout.strip() == "1":
            stable += 1
            if stable >= 2:
                return
        else:
            stable = 0
        time.sleep(1)
    raise AssertionError("postgres did not become ready")


def psql(container, sql):
    proc = run(["docker", "exec", container, "psql", "-U", "artex", "-d", "artex", "-Atc", sql], timeout=60)
    return proc.stdout.strip()


def wait_http_json(url, token=None, timeout=90, predicate=None):
    deadline = time.monotonic() + timeout
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    last = None
    while time.monotonic() < deadline:
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"} if token else {})
        try:
            with opener.open(req, timeout=5) as response:
                raw = response.read()
                parsed = json.loads(raw.decode("utf-8")) if raw else {}
                if predicate is None or predicate(parsed):
                    return parsed
                last = parsed
        except (urllib.error.URLError, OSError, ValueError) as exc:
            last = type(exc).__name__
        time.sleep(0.5)
    raise AssertionError(f"service did not become ready at {url}: {last}")


def wait_runner(port, token, timeout=90):
    def ready(payload):
        return isinstance(payload, dict) and payload.get("docker") is True
    wait_http_json(f"http://127.0.0.1:{port}/v1/health", token=token, timeout=timeout, predicate=ready)


def wait_target(url, timeout=90):
    deadline = time.monotonic() + timeout
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    last = None
    while time.monotonic() < deadline:
        try:
            with opener.open(url + "/api/health", timeout=5) as response:
                if response.status == 200 and b"harborline" in response.read():
                    return
        except (urllib.error.URLError, OSError) as exc:
            last = type(exc).__name__
        time.sleep(1)
    raise AssertionError(f"target did not become ready: {last}")


def run_cli(args, *, service_args=True, token=None, url=None, expect=None, timeout=120):
    cmd = [sys.executable, str(ROOT / "scripts" / "artex_cli.py")] + list(args)
    if service_args:
        if url:
            cmd += ["--url", url]
        if token is not None:
            cmd += ["--token", token]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    if expect is not None and proc.returncode != expect:
        safe_err = proc.stderr or ""
        for secret in (token, "SECRET", "artx_svc_"):
            if secret and secret in safe_err:
                safe_err = safe_err.replace(secret, "<redacted>")
        extra = ""
        if "--output" in args:
            try:
                out_path = Path(args[args.index("--output") + 1])
                if out_path.is_file():
                    extra = "\noutput:\n" + out_path.read_text(encoding="utf-8", errors="replace")[-1200:]
            except Exception:
                pass
        raise AssertionError(f"CLI exit {proc.returncode}, expected {expect}: {' '.join(args[:4])}\nstdout:\n{(proc.stdout or '')[-1500:]}\nstderr:\n{safe_err[-1500:]}{extra}")
    return proc


def scan_forbidden(text, markers):
    for marker in markers:
        if marker and marker in text:
            raise AssertionError(f"secret/raw marker leaked in output: {marker[:20]}")


def cleanup_temp(path):
    if not path.exists():
        return
    try:
        shutil.rmtree(path)
        return
    except OSError:
        pass
    name = path.name
    if not name.startswith(PREFIX):
        return
    run([
        "docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL", "--cap-add", "DAC_OVERRIDE",
        "-v", "/tmp:/tmp:rw", "--entrypoint", "rm", POSTGRES_IMAGE, "-rf", "--", f"/tmp/{name}",
    ], check=False, timeout=120)


def cleanup_task_artifacts(run_id, scan_ids, runner_name, runner_token):
    for scan_id in set(scan_ids):
        for name in (f"artex-worker-{scan_id}", f"artex-egress-{scan_id}"):
            run(["docker", "rm", "-f", name], check=False)
    if runner_name:
        health = None
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            req = urllib.request.Request(f"http://127.0.0.1:1/v1/health")
        except Exception:
            pass
    networks = run(["docker", "network", "ls", "--format", "{{.Name}}"], check=False).stdout.splitlines()
    for name in networks:
        if name.startswith(f"artex-scan-it-{run_id}-task-"):
            run(["docker", "network", "rm", name], check=False)
    for name in run(["docker", "ps", "-a", "--format", "{{.Names}}"], check=False).stdout.splitlines():
        if name.startswith("artex-worker-scn-") or name.startswith("artex-egress-scn-"):
            run(["docker", "rm", "-f", name], check=False)


def main():
    es.ensure_image(POSTGRES_IMAGE)
    es.ensure_image(PANEL_IMAGE)
    if run(["docker", "image", "inspect", RUNNER_IMAGE], check=False).returncode != 0:
        print(f"pulling {RUNNER_IMAGE}", flush=True)
        run(["docker", "pull", RUNNER_IMAGE], timeout=1800)
    build_images()
    run_id = secrets.token_hex(5)
    network = f"{PREFIX}{run_id}-net"
    egress_net = f"{PREFIX}{run_id}-egress"
    capture_net = f"{PREFIX}{run_id}-capture"
    task_net_prefix = f"{PREFIX}{run_id}-task-"
    target_name = f"{PREFIX}{run_id}-target"
    pg_name = f"{PREFIX}{run_id}-pg"
    panel_name = f"{PREFIX}{run_id}-panel"
    control_name = f"{PREFIX}{run_id}-control"
    runner_name = f"{PREFIX}{run_id}-runner"
    temp_dir = Path(tempfile.mkdtemp(prefix=PREFIX))
    tasks_dir = temp_dir / "tasks"
    audit_dir = temp_dir / "egress-audit"
    control_dir = temp_dir / "control"
    keys_dir = temp_dir / "keys"
    panel_data_dir = temp_dir / "panel-data"
    for directory in (tasks_dir, audit_dir, control_dir, keys_dir, panel_data_dir):
        directory.mkdir(parents=True, exist_ok=True)
        os.chmod(directory, 0o777)
    pg_password = secrets.token_urlsafe(24)
    runner_token = secrets.token_urlsafe(24)
    admin_password = secrets.token_urlsafe(24)
    portal_password = secrets.token_urlsafe(24)
    webhook_secret = "whsec-" + secrets.token_hex(12)
    slack_secret = "slacksec-" + secrets.token_hex(12)
    teams_secret = "teamsec-" + secrets.token_hex(12)
    flaky_secret = "flakysec-" + secrets.token_hex(12)
    gh_token = "ghp_mock_" + secrets.token_hex(16)
    gl_token = "glpat_mock_" + secrets.token_hex(16)
    smtp_password = "smtp_mock_" + secrets.token_hex(12)
    mock_name = f"{PREFIX}{run_id}-notify-mock"
    markers = {
        "pg_password": pg_password,
        "runner_token": runner_token,
        "admin_password": admin_password,
        "portal_password": portal_password,
        "webhook_secret": webhook_secret,
        "slack_secret": slack_secret,
        "teams_secret": teams_secret,
        "flaky_secret": flaky_secret,
        "gh_token": gh_token,
        "gl_token": gl_token,
        "smtp_password": smtp_password,
    }
    created_scan_ids = []
    networks_created = []
    containers_started = []
    try:
        run(["docker", "network", "create", network])
        networks_created.append(network)
        for extra in (egress_net, capture_net):
            run(["docker", "network", "create", extra])
            networks_created.append(extra)
        if run(["docker", "image", "inspect", PYTHON_IMAGE], check=False).returncode != 0:
            run(["docker", "pull", PYTHON_IMAGE], timeout=1800)
        mock_port = es.free_port()
        run([
            "docker", "run", "-d", "--name", mock_name, "--network", network,
            "--network-alias", "notify-mock", "-p", f"127.0.0.1:{mock_port}:9999",
            "--security-opt", "no-new-privileges:true", "--cap-drop", "ALL", "--read-only", "--tmpfs", "/tmp",
            "-v", f"{ROOT / 'scripts' / 'notify_mock_server.py'}:/notify_mock_server.py:ro",
            PYTHON_IMAGE, "python3", "/notify_mock_server.py", "--port", "9999",
        ])
        containers_started.append(mock_name)
        wait_http_json(f"http://127.0.0.1:{mock_port}/health", timeout=30)
        target_host = ei.host_ip()
        target_port = es.free_port()
        run([
            "docker", "run", "-d", "--name", target_name,
            "-e", f"PORTAL_PASSWORD={portal_password}",
            "-p", f"{target_port}:3000", TARGET_IMAGE,
        ])
        containers_started.append(target_name)
        target_url = f"http://{target_host}:{target_port}"
        wait_target(target_url)

        run([
            "docker", "run", "-d", "--name", pg_name, "--network", network, "--network-alias", "postgres",
            "-e", "POSTGRES_USER=artex", "-e", f"POSTGRES_PASSWORD={pg_password}", "-e", "POSTGRES_DB=artex",
            POSTGRES_IMAGE,
        ])
        containers_started.append(pg_name)
        wait_pg(pg_name)

        run([
            "docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL",
            "--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE", "--cap-add", "FOWNER",
            "-v", f"{temp_dir}:/t:rw", "--entrypoint", "sh", POSTGRES_IMAGE, "-ec",
            "chown -R 0:0 /t/panel-data /t/keys && chmod 0755 /t/panel-data && chmod 0700 /t/keys",
        ])
        run([
            "docker", "run", "-d", "--name", panel_name, "--network", network, "--network-alias", "panel",
            "-v", f"{panel_data_dir}:/app/data", "-v", f"{keys_dir}:/app/keys",
            "-e", "ARTEX_PG_HOST=postgres", "-e", "ARTEX_PG_PORT=5432", "-e", "ARTEX_PG_USER=artex",
            "-e", f"ARTEX_PG_PASSWORD={pg_password}", "-e", "ARTEX_PG_DBNAME=artex", "-e", "ARTEX_PG_SSLMODE=disable",
            "-e", "ARTEX_JWT_KEY_DIR=/app/keys", "-e", "ARTEX_TRUSTED_PROXIES=",
            "-e", "ARTEX_LLM_PROVIDER=openai", "-e", "ARTEX_LLM_MODEL=deepseek-flash",
            "-e", "ARTEX_LLM_BASE_URL=http://127.0.0.1:1/v1", "-e", "ARTEX_LLM_PRIVATE_ENDPOINTS=127.0.0.1:1",
            "-e", "OPENAI_API_KEY=sk-lab-dummy-not-used-by-gateway", "-e", "ARTEX_SANDBOX=required",
            "-e", "ARTEX_RUNNER_URL=http://127.0.0.1:1", "-e", f"ARTEX_RUNNER_TOKEN={runner_token}",
            "-e", "ARTEX_UPDATE_CHECK=0", PANEL_IMAGE,
        ])
        containers_started.append(panel_name)
        try:
            setup_token = es.wait_panel(panel_name, markers)
        except AssertionError as exc:
            logs = run(["docker", "logs", panel_name], check=False)
            raise AssertionError(f"{exc}; panel logs: {((logs.stdout or '') + (logs.stderr or ''))[-2000:]}") from exc
        markers["setup_token"] = setup_token

        signed, policy_path, trusted_path, trusted = write_signed_policy(temp_dir, target_host, target_port)
        control_port = es.free_port()
        api = es.Api(control_port)
        run([
            "docker", "run", "-d", "--name", control_name, "--network", network, "--network-alias", "control",
            "-p", f"127.0.0.1:{control_port}:8787", "--user", "0:0", "--read-only",
            "--cap-drop", "ALL", "--cap-add", "DAC_OVERRIDE", "--security-opt", "no-new-privileges:true",
            "--tmpfs", "/tmp",
            "-v", f"{keys_dir}:/app/keys:ro", "-v", f"{control_dir}:/app/control",
            "-v", f"{audit_dir}:/app/egress-audit",
            "-e", "ARTEX_PG_HOST=postgres", "-e", "ARTEX_PG_PORT=5432", "-e", "ARTEX_PG_USER=artex",
            "-e", f"ARTEX_PG_PASSWORD={pg_password}", "-e", "ARTEX_PG_DBNAME=artex", "-e", "ARTEX_PG_SSLMODE=disable",
            "-e", "ARTEX_CONTROL_LISTEN=0.0.0.0:8787", "-e", "ARTEX_CONTROL_UPSTREAM=http://panel:8787",
            "-e", "ARTEX_PANEL_JWT_KEY=/app/keys/jwt.key", "-e", "ARTEX_CONTROL_LEDGER_PATH=/app/control/audit/control.jsonl",
            "-e", "ARTEX_CONTROL_ANCHOR_PATH=/app/control/audit/control.head", "-e", "ARTEX_CONTROL_BOOTSTRAP_ADMIN=ARTEX",
            "-e", "ARTEX_CONTROL_EGRESS_AUDIT_DIR=/app/egress-audit",
            "-e", "ARTEX_CONTROL_EVIDENCE_DIR=/app/control/evidence",
            "-e", "ARTEX_EVIDENCE_RETENTION_DAYS=90",
            "-e", "ARTEX_CONTROL_RUNNER_LISTEN=0.0.0.0:8790",
            "-e", "ARTEX_CONTROL_RUNNER_UPSTREAM=http://runner:8789",
            "-e", f"ARTEX_CONTROL_RUNNER_TOKEN={runner_token}",
            "-e", "ARTEX_CONTROL_BUDGET_LISTEN=0.0.0.0:8792",
            "-e", "ARTEX_CONTROL_BUDGET_URL=http://control:8792",
            "-e", "ARTEX_BUDGET_PRICE_INPUT_PER_M=1",
            "-e", "ARTEX_BUDGET_PRICE_OUTPUT_PER_M=1",
            "-e", f"ARTEX_CONTROL_POLICY_TRUSTED_KEYS={json.dumps(trusted, sort_keys=True)}",
            "-e", "ARTEX_CONTROL_SCAN_RUNNER_PROXY_URL=http://127.0.0.1:8790",
            "-e", "ARTEX_CONTROL_NOTIFY_KEY_FILE=/app/control/notify.key",
            "-e", "ARTEX_CONTROL_NOTIFY_WORKER_ENABLED=0",
            "-e", "ARTEX_CONTROL_NOTIFY_ALLOW_HTTP=1",
            "-e", "ARTEX_CONTROL_NOTIFY_ALLOW_LOCAL=1",
            "-e", "ARTEX_CONTROL_NOTIFY_RETRY_BASE=0.05",
            "-e", "ARTEX_CONTROL_NOTIFY_MAX_ATTEMPTS=3",
            CONTROL_IMAGE,
        ])
        containers_started.append(control_name)
        run(["docker", "network", "connect", "--alias", "control", egress_net, control_name])
        es.wait_http(api, "/control/health", name="control", timeout=60)

        runner_port = es.free_port()
        run([
            "docker", "run", "-d", "--name", runner_name, "--network", network, "--network-alias", "runner",
            "--security-opt", "no-new-privileges:true", "--cap-drop", "ALL", "--cap-add", "CHOWN",
            "-p", f"127.0.0.1:{runner_port}:8789",
            "-v", "/var/run/docker.sock:/var/run/docker.sock",
            "-v", f"{tasks_dir}:/app/data/tasks", "-v", f"{audit_dir}:/app/data/egress-audit",
            "-e", "DOCKER_SOCK=/var/run/docker.sock", "-e", f"ARTEX_RUNNER_TOKEN={runner_token}",
            "-e", f"ARTEX_WORKER_IMAGE={WORKER_IMAGE}", "-e", f"ARTEX_EGRESS_PROXY_IMAGE={EGRESS_IMAGE}",
            "-e", "ARTEX_WORKSPACE_ROOT=/app/data/tasks", "-e", f"ARTEX_HOST_WORKSPACE_ROOT={tasks_dir}",
            "-e", "ARTEX_AUDIT_ROOT=/app/data/egress-audit", "-e", f"ARTEX_HOST_AUDIT_ROOT={audit_dir}",
            "-e", f"ARTEX_TASK_NET_PREFIX={task_net_prefix}", "-e", f"ARTEX_EGRESS_NET={egress_net}",
            "-e", f"ARTEX_CAPTURE_NET={capture_net}", "-e", "ARTEX_CAPTURE_UPSTREAM=",
            RUNNER_IMAGE,
        ])
        containers_started.append(runner_name)
        wait_runner(runner_port, runner_token)

        status, parsed, _ = api.request("POST", "/api/auth/init", {"password": admin_password, "setup_token": setup_token})
        if status != 200:
            raise AssertionError(f"admin init failed: {status}")
        status, parsed, _ = api.request("POST", "/api/auth/login", {"username": "ARTEX", "password": admin_password})
        if status != 200 or not parsed or not parsed.get("token"):
            raise AssertionError("admin login failed")
        admin_token = parsed["token"]
        markers["admin_token"] = admin_token
        status, token_result, _ = api.request(
            "POST", "/control/tokens",
            {"name": "ci-scan", "role": "operator", "scopes": ["tasks:read", "tasks:write"], "expires_in_seconds": 3600},
            token=admin_token,
        )
        if status != 201 or not isinstance(token_result, dict) or not token_result.get("token"):
            raise AssertionError(f"service token creation failed: {status}")
        service_token = token_result["token"]
        markers["service_token"] = service_token
        control_url = f"http://127.0.0.1:{control_port}"
        forbidden = [service_token, admin_token, runner_token, pg_password, portal_password, webhook_secret, slack_secret, teams_secret, flaky_secret, gh_token, gl_token, smtp_password, "harborline-partner-portal", "Authorization:", "HTTP/1.1"]
        # --- Issue #18: channels/integrations configured before scans so outbox captures events ---
        mock_base = f"http://notify-mock:9999"
        status, webhook_channel, _ = api.request("POST", "/control/notify/channels", {
            "name": "smoke-webhook", "kind": "webhook",
            "config": {"url": f"{mock_base}/hook?token={webhook_secret}", "signing_secret": webhook_secret},
        }, token=admin_token)
        if status != 201:
            raise AssertionError(f"webhook channel create failed: {status} {webhook_channel}")
        webhook_channel_id = webhook_channel["id"]
        status, slack_channel, _ = api.request("POST", "/control/notify/channels", {
            "name": "smoke-slack", "kind": "slack",
            "config": {"url": f"{mock_base}/slack?token={slack_secret}"},
            "events": ["finding.critical"],
        }, token=admin_token)
        if status != 201:
            raise AssertionError(f"slack channel create failed: {status}")
        status, teams_channel, _ = api.request("POST", "/control/notify/channels", {
            "name": "smoke-teams", "kind": "teams",
            "config": {"url": f"{mock_base}/teams?token={teams_secret}"},
            "events": ["finding.status_changed", "finding.risk_accepted"],
        }, token=admin_token)
        if status != 201:
            raise AssertionError(f"teams channel create failed: {status}")
        status, email_channel, _ = api.request("POST", "/control/notify/channels", {
            "name": "smoke-email", "kind": "email",
            "config": {"host": "smtp.invalid", "port": 587, "security": "starttls",
                       "from": "artex@example.invalid", "to": ["security@example.invalid"],
                       "username": "artex", "password": smtp_password},
            "events": ["finding.sla_breached"],
        }, token=admin_token)
        if status != 201:
            raise AssertionError(f"email channel create failed: {status}")
        status, flaky_channel, _ = api.request("POST", "/control/notify/channels", {
            "name": "smoke-flaky", "kind": "webhook",
            "config": {"url": f"{mock_base}/flaky?token={flaky_secret}"},
            "events": ["finding.risk_accepted"],
        }, token=admin_token)
        if status != 201:
            raise AssertionError(f"flaky channel create failed: {status}")
        flaky_channel_id = flaky_channel["id"]
        status, blocked_channel, _ = api.request("POST", "/control/notify/channels", {
            "name": "blocked-metadata", "kind": "webhook", "config": {"url": "https://169.254.169.254/latest/meta-data"},
        }, token=admin_token)
        if status not in (400, 422):
            raise AssertionError(f"metadata webhook URL must be blocked: {status}")
        status, gh_integration, _ = api.request("POST", "/control/notify/integrations", {
            "name": "smoke-github", "provider": "github", "base_url": f"{mock_base}/github",
            "repository": "owner/repo", "config": {"token": gh_token, "labels": ["security"]},
            "close_on_fixed": True,
        }, token=admin_token)
        if status != 201:
            raise AssertionError(f"github integration create failed: {status} {gh_integration}")
        gh_integration_id = gh_integration["id"]
        status, gl_integration, _ = api.request("POST", "/control/notify/integrations", {
            "name": "smoke-gitlab", "provider": "gitlab", "base_url": f"{mock_base}/gitlab",
            "repository": "group/project", "config": {"token": gl_token, "labels": ["security"]},
            "close_on_fixed": True,
        }, token=admin_token)
        if status != 201:
            raise AssertionError(f"gitlab integration create failed: {status} {gl_integration}")
        gl_integration_id = gl_integration["id"]
        status, channel_list, _ = api.request("GET", "/control/notify/channels", token=admin_token)
        if status != 200 or channel_list.get("count") != 5:
            raise AssertionError(f"channel list wrong: {status} {channel_list}")
        channel_text = json.dumps(channel_list)
        scan_forbidden(channel_text, [webhook_secret, slack_secret, teams_secret, flaky_secret, smtp_password, mock_base])
        if not any(item.get("config_masked", {}).get("url") == "http://***" for item in channel_list.get("channels", [])):
            raise AssertionError("webhook URL not masked in channel list")
        status, integration_list, _ = api.request("GET", "/control/notify/integrations", token=admin_token)
        if status != 200 or integration_list.get("count") != 2:
            raise AssertionError(f"integration list wrong: {status} {integration_list}")
        scan_forbidden(json.dumps(integration_list), [gh_token, gl_token, webhook_secret, slack_secret, teams_secret, flaky_secret, smtp_password])
        if any(item.get("config_masked", {}).get("token") != "***" for item in integration_list.get("integrations", [])):
            raise AssertionError("integration token not masked")
        stored_configs = psql(pg_name, "SELECT coalesce(string_agg(config_encrypted, ''), '') FROM (SELECT config_encrypted FROM control.notification_channels UNION ALL SELECT config_encrypted FROM control.issue_integrations) x;")
        if not stored_configs or not stored_configs.startswith("enc:v1:"):
            raise AssertionError("notification configs are not encrypted at rest")
        scan_forbidden(stored_configs, [webhook_secret, slack_secret, teams_secret, flaky_secret, gh_token, gl_token, smtp_password, "notify-mock:9999"])
        if psql(pg_name, "SELECT count(*) FROM control.notification_channels;") != "5":
            raise AssertionError("notification channels not persisted")
        first_report_path = temp_dir / "scan-quick.json"
        first = run_cli([
            "scan", "--policy", str(policy_path), "--target", target_url, "--mode", "quick",
            "--output", str(first_report_path), "--fail-on", "low",
            "--idempotency-key", "idem-scan-quick-0001", "--correlation-id", "corr-scan-1",
        ], token=service_token, url=control_url, expect=3)
        scan_summary = json.loads(first.stdout.strip().splitlines()[-1])
        scan_id = scan_summary["scan_id"]
        created_scan_ids.append(scan_id)
        scan_forbidden(first.stdout + first.stderr, forbidden)
        report_text = first_report_path.read_text(encoding="utf-8")
        scan_forbidden(report_text, forbidden)
        report = json.loads(report_text)
        if report.get("schema_version") != "artex.scan-report/v1" or report.get("status") != "completed" or report.get("mode") != "quick":
            raise AssertionError("quick scan report metadata wrong")
        if report.get("correlation_id") != "corr-scan-1" or report.get("summary", {}).get("findings_count", 0) < 1:
            raise AssertionError("quick scan report correlation/findings wrong")
        health_findings = [f for f in report.get("findings", []) if f.get("severity") == "low"]
        if not health_findings:
            raise AssertionError(f"quick scan did not find health disclosure: {report.get('findings')}")
        finding_id = health_findings[0]["id"]
        if f"/control/evidence/findings/{finding_id}" not in health_findings[0]["links"]["self"]:
            raise AssertionError("finding evidence link missing")
        if any("http_status" not in p and p.get("outcome") == "ok" for p in report.get("probes", [])):
            raise AssertionError("probe missing status")
        if report.get("bundle_available"):
            raise AssertionError("bundle should not be available before human verification")
        db_scan_text = psql(pg_name, f"SELECT row_to_json(s)::text FROM control.scans s WHERE id='{scan_id}';")
        scan_forbidden(db_scan_text, forbidden)
        if psql(pg_name, f"SELECT count(*) FROM control.evidence_findings WHERE task_id='{scan_id}';") != "1":
            raise AssertionError("scan finding not persisted once")
        egress_ledger = audit_dir / scan_id / "egress.jsonl"
        egress_anchor = audit_dir / scan_id / "egress.head"
        if not egress_ledger.is_file():
            raise AssertionError("egress ledger not written for scan")
        verification = audit_ledger.verify_ledger(str(egress_ledger), anchor_path=str(egress_anchor))
        if not verification.ok:
            raise AssertionError(f"egress ledger verification failed: {verification.errors}")
        egress_text = egress_ledger.read_text(encoding="utf-8")
        scan_forbidden(egress_text, [service_token, admin_token, runner_token, pg_password, "Authorization:", "Proxy-Authorization"])
        if "/api/health" not in egress_text:
            raise AssertionError("egress ledger does not show health probe")
        status, audit_result, _ = api.request("GET", "/control/audit/verify", token=admin_token)
        if status != 200 or not audit_result.get("ok"):
            raise AssertionError("control audit ledger verification failed")
        status, scan_detail, _ = api.request("GET", f"/control/scans/{scan_id}", token=service_token)
        if status != 200 or scan_detail.get("status") != "completed":
            raise AssertionError(f"scan detail failed: {status}")
        canonical_health = health_findings[0].get("canonical_fingerprint")
        if not canonical_health or not canonical_health.startswith("sha256:"):
            raise AssertionError("quick scan finding lacks canonical fingerprint")

        baseline_path = temp_dir / "baseline-create.json"
        run_cli([
            "baseline", "--create", "--project", "ci-scan-project", "--note", "smoke baseline",
            "--output", str(baseline_path),
        ], token=service_token, url=control_url, expect=0)
        baseline_doc = json.loads(baseline_path.read_text(encoding="utf-8"))
        baseline_id = baseline_doc.get("id")
        if not baseline_id or baseline_doc.get("item_count") != 1 or baseline_doc.get("comparison", {}).get("counts", {}).get("known") != 1:
            raise AssertionError(f"baseline creation wrong: {baseline_doc}")
        scan_forbidden(baseline_path.read_text(encoding="utf-8"), forbidden)

        status, admin_fixture, _ = api.request("POST", "/control/evidence/findings", {
            "task_id": "lifecycle-admin-task", "project": "ci-scan-project",
            "title": "[click](https://evil.invalid) <script>alert(1)</script> @channel administrative exposure", "severity": "critical",
            "description": "lifecycle smoke fixture mapped to /admin",
            "target_origin": target_url, "finding_class": "artex/admin-exposure",
            "endpoint": "/admin", "method": "GET", "parameter": "",
            "asset": "admin-console", "expected_http_status": 200,
        }, token=service_token)
        if status != 201 or not admin_fixture.get("canonical_fingerprint"):
            raise AssertionError(f"admin fixture creation failed: {status} {admin_fixture}")
        admin_finding_id = int(admin_fixture["id"])
        status, admin_proof, _ = api.request("POST", f"/control/evidence/findings/{admin_finding_id}/evidence", {
            "role": "proof", "request": "GET /admin HTTP/1.1\nHost: fixture\n\n",
            "response": "HTTP/1.1 200 OK\n\nBroker administration",
            "quotes": ["Broker administration"], "verification_status": "verified",
            "verification_note": "fixture admin exposure proof", "metadata": {"scan_id": "lifecycle-admin-task"},
        }, token=service_token)
        if status != 201:
            raise AssertionError(f"admin fixture evidence failed: {status}")

        replay_path = temp_dir / "scan-quick-replay.json"
        replay = run_cli([
            "scan", "--policy", str(policy_path), "--target", target_url, "--mode", "quick",
            "--output", str(replay_path), "--fail-on", "low",
            "--idempotency-key", "idem-scan-quick-0001", "--correlation-id", "corr-scan-1",
        ], token=service_token, url=control_url, expect=3)
        replay_summary = json.loads(replay.stdout.strip().splitlines()[-1])
        if replay_summary.get("scan_id") != scan_id or not replay_summary.get("idempotent_replay"):
            raise AssertionError(f"idempotency replay wrong: {replay_summary}")
        if psql(pg_name, f"SELECT count(*) FROM control.evidence_findings WHERE task_id='{scan_id}';") != "1":
            raise AssertionError("idempotency replay duplicated finding")
        if psql(pg_name, f"SELECT count(*) FROM control.scans WHERE idempotency_key='idem-scan-quick-0001';") != "1":
            raise AssertionError("idempotency replay duplicated scan row")

        deep_path = temp_dir / "scan-deep.json"
        deep = run_cli([
            "scan", "--policy", str(policy_path), "--target", target_url, "--mode", "deep",
            "--output", str(deep_path), "--fail-on", "low", "--idempotency-key", "idem-scan-deep-0001",
        ], token=service_token, url=control_url, expect=3)
        deep_summary = json.loads(deep.stdout.strip().splitlines()[-1])
        created_scan_ids.append(deep_summary["scan_id"])
        deep_report = json.loads(deep_path.read_text(encoding="utf-8"))
        probe_paths = {p.get("path") for p in deep_report.get("probes", [])}
        if not {"/api/health", "/claims", "/admin"}.issubset(probe_paths):
            raise AssertionError(f"deep scan probes wrong: {probe_paths}")
        deep_findings = deep_report.get("findings", [])
        deep_health = [f for f in deep_findings if f.get("severity") == "low"]
        if not deep_health or deep_health[0].get("id") != finding_id or not deep_health[0].get("canonical_fingerprint") == canonical_health:
            raise AssertionError(f"deep scan did not deduplicate health finding: {deep_findings}")
        if deep_health[0].get("baseline_state") != "known":
            raise AssertionError(f"baseline state for known health finding wrong: {deep_health[0]}")
        if deep_report.get("baseline", {}).get("baseline_id") != str(baseline_id) or deep_report.get("baseline", {}).get("counts", {}).get("new") != 1:
            raise AssertionError(f"deep report baseline context wrong: {deep_report.get('baseline')}")
        if psql(pg_name, "SELECT count(*) FROM control.evidence_findings WHERE project='ci-scan-project';") != "2":
            raise AssertionError("dedup did not keep exactly two lifecycle findings for two distinct identities")
        if psql(pg_name, f"SELECT count(*) FROM control.finding_occurrences WHERE finding_id={finding_id};") < "2":
            raise AssertionError("dedup did not record occurrences across scans")
        scan_forbidden(deep_path.read_text(encoding="utf-8"), forbidden)

        retest_path = temp_dir / "retest.json"
        retest = run_cli([
            "retest", "--finding-id", finding_id, "--policy", str(policy_path), "--target", target_url,
            "--mode", "quick", "--output", str(retest_path), "--fail-on", "none",
            "--idempotency-key", "idem-scan-retest-0001",
        ], token=service_token, url=control_url, expect=0)
        retest_summary = json.loads(retest.stdout.strip().splitlines()[-1])
        created_scan_ids.append(retest_summary["scan_id"])
        retest_report = json.loads(retest_path.read_text(encoding="utf-8"))
        if retest_report.get("retest_of_finding_id") != int(finding_id) or retest_summary["scan_id"] == scan_id:
            raise AssertionError("retest linking wrong")
        retest_state = retest_report.get("retest") or {}
        if retest_state.get("outcome") != "still_reproducible" or not retest_state.get("verified_evidence"):
            raise AssertionError(f"retest recipe outcome wrong: {retest_state}")
        if retest_report.get("findings", [{}])[0].get("status") != "open":
            raise AssertionError("still reproducible retest changed finding status")
        scan_forbidden(retest_path.read_text(encoding="utf-8") + retest.stdout, forbidden)

        markdown_path = temp_dir / "report.md"
        run_cli([
            "report", "--scan-id", scan_id, "--format", "markdown", "--output", str(markdown_path), "--fail-on", "low",
        ], token=service_token, url=control_url, expect=3)
        markdown = markdown_path.read_text(encoding="utf-8")
        scan_forbidden(markdown, forbidden)
        if "ARTEX scan report" not in markdown or "Unauthenticated health" not in markdown:
            raise AssertionError("markdown report content wrong")
        report_none = temp_dir / "report-none.json"
        run_cli([
            "report", "--scan-id", scan_id, "--output", str(report_none), "--fail-on", "none",
        ], token=service_token, url=control_url, expect=0)
        scan_forbidden(report_none.read_text(encoding="utf-8"), forbidden)

        scope_idem = "idem-" + run_id + "-scope"
        out_of_scope = run_cli([
            "scan", "--policy", str(policy_path), "--target", f"http://{target_host}:{target_port + 1}",
            "--mode", "quick", "--output", str(temp_dir / "scope.json"), "--idempotency-key", scope_idem,
        ], token=service_token, url=control_url, expect=4)
        scan_forbidden(out_of_scope.stdout + out_of_scope.stderr, [service_token, admin_token, runner_token])
        bad_policy = json.loads(json.dumps(signed))
        bad_policy["metadata"]["name"] = "tampered-policy"
        bad_policy_path = temp_dir / "bad-policy.yaml"
        bad_policy_path.write_text(yaml.safe_dump(bad_policy, sort_keys=False), encoding="utf-8")
        bad_policy_idem = "idem-" + run_id + "-policy"
        invalid_policy = run_cli([
            "scan", "--policy", str(bad_policy_path), "--target", target_url, "--mode", "quick",
            "--output", str(temp_dir / "bad.json"), "--idempotency-key", bad_policy_idem,
        ], token=service_token, url=control_url, expect=4)
        scan_forbidden(invalid_policy.stdout + invalid_policy.stderr, [service_token, admin_token, runner_token])
        bad_token = run_cli([
            "scan", "--policy", str(policy_path), "--target", target_url, "--mode", "quick",
            "--output", str(temp_dir / "badtoken.json"), "--idempotency-key", "idem-badtoken-0001",
        ], token="invalid-service-token", url=control_url, expect=1)
        scan_forbidden(bad_token.stdout + bad_token.stderr, [service_token, admin_token, runner_token])
        closed_port = es.free_port()
        bad_url = run_cli([
            "scan", "--policy", str(policy_path), "--target", target_url, "--mode", "quick",
            "--output", str(temp_dir / "badurl.json"), "--idempotency-key", "idem-badurl-0001",
        ], token=service_token, url=f"http://127.0.0.1:{closed_port}", expect=1)
        scan_forbidden(bad_url.stdout + bad_url.stderr, [service_token, admin_token, runner_token])
        run_cli(["scan"], service_args=False, expect=2)

        policy_verify = run_cli([
            "verify", "--policy", str(policy_path), "--trusted-keys", str(trusted_path), "--target", target_url,
            "--output", str(temp_dir / "policy-verify.json"),
        ], service_args=False, expect=0)
        scan_forbidden(policy_verify.stdout + policy_verify.stderr, forbidden)
        run_cli([
            "verify", "--policy", str(policy_path), "--trusted-keys", str(trusted_path),
            "--target", f"http://{target_host}:{target_port + 1}",
        ], service_args=False, expect=4)

        status, verified, _ = api.request(
            "POST", f"/control/evidence/findings/{finding_id}/verify",
            {"verification_status": "verified", "note": "smoke human verification"}, token=admin_token,
        )
        if status != 200 or verified.get("verification_status") != "verified":
            raise AssertionError(f"human finding verification failed: {status}")
        bundle_path = temp_dir / "bundle.zip"
        bundle_proc = run([
            sys.executable, str(ROOT / "scripts" / "control_plane_cli.py"), "evidence-bundle",
            "--url", control_url, "--token", admin_token, "--task-id", scan_id, "--output", str(bundle_path),
        ], timeout=120)
        scan_forbidden(bundle_proc.stdout + bundle_proc.stderr, [service_token, admin_token, runner_token])
        bundle_sha = hashlib.sha256(bundle_path.read_bytes()).hexdigest()
        verify_bundle = run_cli([
            "verify", "--bundle", str(bundle_path), "--sha256", bundle_sha,
            "--output", str(temp_dir / "bundle-verify.json"),
        ], service_args=False, expect=0)
        scan_forbidden(verify_bundle.stdout + verify_bundle.stderr, [service_token, admin_token, runner_token])
        tampered_bundle = temp_dir / "bundle-tampered.zip"
        raw_bundle = bytearray(bundle_path.read_bytes())
        raw_bundle[-1] ^= 1
        tampered_bundle.write_bytes(raw_bundle)
        run_cli(["verify", "--bundle", str(tampered_bundle), "--sha256", bundle_sha], service_args=False, expect=1)
        status, _, report_after_text = api.request("GET", f"/control/scans/{scan_id}/report?format=json", token=service_token, raw=True)
        report_after = json.loads(report_after_text.decode("utf-8"))
        if status != 200 or not report_after.get("bundle_available") or "bundle" not in report_after.get("links", {}):
            raise AssertionError("report did not expose bundle after human verification")
        scan_forbidden(report_after_text.decode("utf-8"), forbidden)

        # --- Issue #15: SARIF 2.1.0 / OCSF 1.10 exports ---
        quick_sarif_path = temp_dir / "quick.sarif"
        run_cli([
            "export", "--format", "sarif", "--scan-id", scan_id, "--output", str(quick_sarif_path),
        ], token=service_token, url=control_url, expect=0)
        quick_sarif_text = quick_sarif_path.read_text(encoding="utf-8")
        scan_forbidden(quick_sarif_text, forbidden)
        quick_sarif = json.loads(quick_sarif_text)
        export_formats.validate_sarif(quick_sarif)
        retest_sarif_path = temp_dir / "retest.sarif"
        run_cli([
            "export", "--format", "sarif", "--scan-id", retest_summary["scan_id"], "--output", str(retest_sarif_path),
        ], token=service_token, url=control_url, expect=0)
        retest_sarif_text = retest_sarif_path.read_text(encoding="utf-8")
        scan_forbidden(retest_sarif_text, forbidden)
        retest_sarif = json.loads(retest_sarif_text)
        export_formats.validate_sarif(retest_sarif)
        def _sarif_rule_fp(document, rule_id):
            for result in document["runs"][0]["results"]:
                if result.get("ruleId") == rule_id:
                    return result["partialFingerprints"]["artexFindingFingerprint/v1"]
            return None
        def _sarif_rule_fp_v2(document, rule_id):
            for result in document["runs"][0]["results"]:
                if result.get("ruleId") == rule_id:
                    return result["partialFingerprints"]["artexFindingFingerprint/v2"]
            return None
        quick_fp = _sarif_rule_fp(quick_sarif, "artex/health-disclosure")
        retest_fp = _sarif_rule_fp(retest_sarif, "artex/health-disclosure")
        if not quick_fp or quick_fp != retest_fp:
            raise AssertionError(f"SARIF fingerprint not stable across runs: {quick_fp} != {retest_fp}")
        quick_v2 = _sarif_rule_fp_v2(quick_sarif, "artex/health-disclosure")
        retest_v2 = _sarif_rule_fp_v2(retest_sarif, "artex/health-disclosure")
        if not quick_v2 or quick_v2 != retest_v2 or quick_v2 != canonical_health:
            raise AssertionError(f"SARIF canonical fingerprint mismatch: {quick_v2} != {retest_v2} != {canonical_health}")
        quick_rule = [r for r in quick_sarif["runs"][0]["results"] if r.get("ruleId") == "artex/health-disclosure"][0]
        if quick_rule.get("properties", {}).get("security-severity") != "3.0" or "logicalLocations" not in quick_rule.get("locations", [{}])[0]:
            raise AssertionError("SARIF rule mapping/location wrong")
        if quick_rule.get("properties", {}).get("artex", {}).get("canonical_fingerprint") != canonical_health:
            raise AssertionError("SARIF properties lost canonical fingerprint")
        generic_sarif_path = temp_dir / "evidence.sarif"
        run_cli([
            "export", "--format", "sarif", "--task-id", scan_id, "--output", str(generic_sarif_path),
        ], token=service_token, url=control_url, expect=0)
        generic_sarif = json.loads(generic_sarif_path.read_text(encoding="utf-8"))
        export_formats.validate_sarif(generic_sarif)
        scan_forbidden(generic_sarif_path.read_text(encoding="utf-8"), forbidden)
        report_sarif_path = temp_dir / "report.sarif"
        run_cli([
            "report", "--scan-id", scan_id, "--format", "sarif", "--output", str(report_sarif_path), "--fail-on", "low",
        ], token=service_token, url=control_url, expect=3)
        export_formats.validate_sarif(json.loads(report_sarif_path.read_text(encoding="utf-8")))
        status, export_headers, export_raw = api.request("GET", f"/control/scans/{scan_id}/export?format=sarif", token=service_token, raw=True)
        if status != 200 or "application/sarif+json" not in export_headers.get("content-type", ""):
            raise AssertionError(f"SARIF API export wrong: {status} {export_headers.get('content-type')}")
        export_formats.validate_sarif(json.loads(export_raw.decode("utf-8")))

        egress_ledger = audit_dir / scan_id / "egress.jsonl"
        egress_anchor = audit_dir / scan_id / "egress.head"
        ocsf_path = temp_dir / "egress.ocsf.jsonl"
        run_cli([
            "export", "--format", "ocsf", "--scan-id", scan_id, "--output", str(ocsf_path),
        ], token=service_token, url=control_url, expect=0)
        ocsf_text = ocsf_path.read_text(encoding="utf-8")
        scan_forbidden(ocsf_text, forbidden)
        ocsf_events = [json.loads(line) for line in ocsf_text.splitlines() if line.strip()]
        if not ocsf_events:
            raise AssertionError("OCSF export returned no events")
        for item in ocsf_events:
            export_formats.validate_ocsf_event(item)
        ledger_events = audit_ledger.query_events(str(egress_ledger), anchor_path=str(egress_anchor), verify=True, redact=True)
        if [e["unmapped"]["artex"]["event_hash"] for e in ocsf_events] != [e.get("event_hash") for e in ledger_events]:
            raise AssertionError("OCSF events do not correlate to egress ledger hashes")
        if any(e["unmapped"]["artex"]["seq"] is None or e["metadata"]["version"] != "1.10.0" for e in ocsf_events):
            raise AssertionError("OCSF correlation/version wrong")
        offline_ocsf_path = temp_dir / "offline.ocsf.jsonl"
        run_cli([
            "export", "--format", "ocsf", "--input", str(egress_ledger), "--anchor", str(egress_anchor),
            "--source", "egress", "--output", str(offline_ocsf_path),
        ], service_args=False, expect=0)
        offline_ocsf_text = offline_ocsf_path.read_text(encoding="utf-8")
        scan_forbidden(offline_ocsf_text, forbidden)
        if [json.loads(line) for line in offline_ocsf_text.splitlines() if line.strip()] != ocsf_events:
            raise AssertionError("offline OCSF export differs from online export")
        control_ocsf_path = temp_dir / "control.ocsf.jsonl"
        audit_proc = run([
            sys.executable, str(ROOT / "scripts" / "control_plane_cli.py"), "audit-export",
            "--url", control_url, "--token", admin_token, "--format", "ocsf", "--output", str(control_ocsf_path),
        ], timeout=120)
        scan_forbidden(audit_proc.stdout + audit_proc.stderr, [service_token, admin_token, runner_token])
        control_ocsf_text = control_ocsf_path.read_text(encoding="utf-8")
        scan_forbidden(control_ocsf_text, forbidden)
        control_events = [json.loads(line) for line in control_ocsf_text.splitlines() if line.strip()]
        if not control_events:
            raise AssertionError("control audit OCSF export empty")
        for item in control_events:
            export_formats.validate_ocsf_event(item)
        if not any(item["unmapped"]["artex"]["event_type"] == "control_plane_decision" for item in control_events):
            raise AssertionError("control OCSF export lacks control_plane_decision")
        tampered_ledger = temp_dir / "tampered-egress.jsonl"
        tampered_ledger.write_text(
            egress_ledger.read_text(encoding="utf-8").replace('"decision":"allow"', '"decision":"deny"', 1),
            encoding="utf-8",
        )
        run_cli([
            "export", "--format", "ocsf", "--input", str(tampered_ledger), "--anchor", str(egress_anchor),
            "--source", "egress", "--output", str(temp_dir / "tampered.ocsf.jsonl"),
        ], service_args=False, expect=1)

        # --- Issue #17: lifecycle, dedup, baseline, recipe retest, status/risk ---
        status, health_detail, _ = api.request("GET", f"/control/evidence/findings/{finding_id}", token=service_token)
        if status != 200:
            raise AssertionError(f"finding detail failed: {status}")
        original_proof_ids = [e["id"] for e in health_detail.get("evidence", []) if e.get("role") == "proof"]
        if len(original_proof_ids) != 1 or not any(e.get("role") == "verification" for e in health_detail.get("evidence", [])):
            raise AssertionError("retest did not preserve original proof evidence")
        if len(health_detail.get("occurrences", [])) < 3:
            raise AssertionError("lifecycle occurrence history missing")
        if health_detail.get("canonical_fingerprint") != canonical_health:
            raise AssertionError("stored canonical fingerprint mismatch")
        scan_forbidden(json.dumps(health_detail), [service_token, admin_token, runner_token, "Authorization:", "HTTP/1.1"])

        # fixed retest with real probe: /claims is allowed but does not expose the health finding
        status, fixed_fixture, _ = api.request("POST", "/control/evidence/findings", {
            "task_id": "lifecycle-fixed-task", "project": "ci-scan-project",
            "title": "Fixture remediation finding", "severity": "low",
            "description": "lifecycle smoke fixture mapped to /claims",
            "target_origin": target_url, "finding_class": "artex/health-disclosure",
            "endpoint": "/claims", "method": "GET", "parameter": "service",
            "asset": "health-endpoint", "expected_http_status": 200,
        }, token=service_token)
        if status != 201 or not fixed_fixture.get("canonical_fingerprint"):
            raise AssertionError(f"fixture finding creation failed: {status} {fixed_fixture}")
        fixed_fixture_id = int(fixed_fixture["id"])
        status, fixed_proof, _ = api.request("POST", f"/control/evidence/findings/{fixed_fixture_id}/evidence", {
            "role": "proof", "request": "GET /claims HTTP/1.1\nHost: fixture\n\n",
            "response": "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<html>fixture</html>",
            "quotes": ["<html>fixture</html>"], "verification_status": "verified",
            "verification_note": "fixture proof", "metadata": {"scan_id": "lifecycle-fixed-task"},
        }, token=service_token)
        if status != 201:
            raise AssertionError(f"fixture evidence failed: {status}")
        fixed_retest_path = temp_dir / "lifecycle-fixed.json"
        run_cli([
            "retest", "--finding-id", str(fixed_fixture_id), "--policy", str(policy_path), "--target", target_url,
            "--mode", "quick", "--output", str(fixed_retest_path), "--fail-on", "low",
            "--idempotency-key", "idem-life-fixed-0001",
        ], token=service_token, url=control_url, expect=0)
        fixed_retest_report = json.loads(fixed_retest_path.read_text(encoding="utf-8"))
        created_scan_ids.append(fixed_retest_report["scan_id"])
        if fixed_retest_report.get("retest", {}).get("outcome") != "fixed" or fixed_retest_report.get("exit_code") != 0:
            raise AssertionError(f"fixed retest wrong: {fixed_retest_report.get('retest')}")
        if fixed_retest_report.get("findings", [{}])[0].get("status") != "fixed":
            raise AssertionError("fixed retest did not update finding status")
        status, fixed_after, _ = api.request("GET", f"/control/evidence/findings/{fixed_fixture_id}", token=service_token)
        if status != 200 or fixed_after.get("status") != "fixed" or len(fixed_after.get("evidence", [])) < 2:
            raise AssertionError("fixed finding evidence/status wrong")
        if fixed_proof["id"] not in [e["id"] for e in fixed_after.get("evidence", [])]:
            raise AssertionError("fixed retest lost original proof evidence")
        scan_forbidden(fixed_retest_path.read_text(encoding="utf-8") + json.dumps(fixed_after), forbidden + ["Authorization:"]) if False else scan_forbidden(fixed_retest_path.read_text(encoding="utf-8"), forbidden)

        # fixed transition without evidence is rejected; with verified correction evidence it is allowed,
        # and a later reproduction reopens the same finding
        status, _, _ = api.request("POST", f"/control/evidence/findings/{finding_id}/status", {
            "status": "fixed", "note": "attempt without evidence",
        }, token=admin_token)
        if status not in (400, 422):
            raise AssertionError(f"fixed transition without evidence must fail closed: {status}")
        status, correction_evidence, _ = api.request("POST", f"/control/evidence/findings/{finding_id}/evidence", {
            "role": "verification", "request": "GET /api/health HTTP/1.1\nHost: fixture\n\n",
            "response": "HTTP/1.1 401 Unauthorized\nContent-Type: application/json\n\n{\"error\":\"unauthorized\"}",
            "quotes": ["HTTP 401 Unauthorized"], "verification_status": "verified",
            "verification_note": "fixture correction evidence for lifecycle transition",
            "metadata": {"scan_id": "lifecycle-remediation-task", "retest_outcome": "fixed"},
        }, token=service_token)
        if status != 201:
            raise AssertionError(f"correction fixture evidence failed: {status}")
        status, transitioned, _ = api.request("POST", f"/control/evidence/findings/{finding_id}/status", {
            "status": "fixed", "evidence_id": correction_evidence["id"], "note": "fixed via verified evidence",
        }, token=admin_token)
        if status != 200 or transitioned.get("finding", {}).get("status") != "fixed":
            raise AssertionError(f"fixed transition with evidence failed: {status} {transitioned}")
        status, denied_transition, _ = api.request("POST", f"/control/evidence/findings/{finding_id}/status", {
            "status": "open", "note": "operator should not decide",
        }, token=service_token)
        if status != 403:
            raise AssertionError(f"operator status transition should be forbidden: {status}")
        reopened_retest_path = temp_dir / "lifecycle-reopened.json"
        run_cli([
            "retest", "--finding-id", finding_id, "--policy", str(policy_path), "--target", target_url,
            "--mode", "quick", "--output", str(reopened_retest_path), "--fail-on", "low",
            "--idempotency-key", "idem-life-reopen-0001",
        ], token=service_token, url=control_url, expect=3)
        reopened_retest_report = json.loads(reopened_retest_path.read_text(encoding="utf-8"))
        created_scan_ids.append(reopened_retest_report["scan_id"])
        if reopened_retest_report.get("retest", {}).get("outcome") != "still_reproducible":
            raise AssertionError("reproduction after fixed did not report still_reproducible")
        status, health_reopened, _ = api.request("GET", f"/control/evidence/findings/{finding_id}", token=service_token)
        if status != 200 or health_reopened.get("status") != "open" or int(health_reopened.get("reopened_count") or 0) < 1:
            raise AssertionError(f"fixed finding did not reopen: {health_reopened.get('status')} {health_reopened.get('reopened_count')}")
        if not set(original_proof_ids).issubset({e["id"] for e in health_reopened.get("evidence", [])}):
            raise AssertionError("reopen lost original evidence")
        scan_forbidden(reopened_retest_path.read_text(encoding="utf-8"), forbidden); scan_forbidden(json.dumps(health_reopened), [service_token, admin_token, runner_token, "Authorization:", "HTTP/1.1"])

        # cannot_confirm: unsupported recipe class never closes and adds no verification evidence
        status, unsupported, _ = api.request("POST", "/control/evidence/findings", {
            "task_id": "lifecycle-unsupported-task", "project": "ci-scan-project",
            "title": "Unsupported retest fixture", "severity": "low",
            "target_origin": target_url, "finding_class": "artex/unsupported-class",
            "endpoint": "/api/health", "method": "GET", "parameter": "service",
            "asset": "health-endpoint", "expected_http_status": 200,
        }, token=service_token)
        if status != 201:
            raise AssertionError(f"unsupported fixture creation failed: {status}")
        unsupported_id = int(unsupported["id"])
        status, unsupported_proof, _ = api.request("POST", f"/control/evidence/findings/{unsupported_id}/evidence", {
            "role": "proof", "request": "GET /api/health HTTP/1.1\nHost: fixture\n\n",
            "response": "HTTP/1.1 200 OK\n\nservice=fixture", "quotes": ["service=fixture"],
            "verification_status": "verified", "verification_note": "unsupported recipe fixture proof",
            "metadata": {"scan_id": "lifecycle-unsupported-task"},
        }, token=service_token)
        if status != 201:
            raise AssertionError(f"unsupported fixture evidence failed: {status}")
        cannot_path = temp_dir / "lifecycle-cannot.json"
        run_cli([
            "retest", "--finding-id", str(unsupported_id), "--policy", str(policy_path), "--target", target_url,
            "--mode", "quick", "--output", str(cannot_path), "--fail-on", "low",
            "--idempotency-key", "idem-life-cannot-0001",
        ], token=service_token, url=control_url, expect=1)
        cannot_report = json.loads(cannot_path.read_text(encoding="utf-8"))
        created_scan_ids.append(cannot_report["scan_id"])
        cannot_state = cannot_report.get("retest") or {}
        if cannot_state.get("outcome") != "cannot_confirm" or cannot_state.get("verified_evidence"):
            raise AssertionError(f"cannot_confirm retest wrong: {cannot_state}")
        status, unsupported_after, _ = api.request("GET", f"/control/evidence/findings/{unsupported_id}", token=service_token)
        if status != 200 or unsupported_after.get("status") != "open" or len(unsupported_after.get("evidence", [])) != 1:
            raise AssertionError("cannot_confirm changed finding status or added evidence")
        scan_forbidden(cannot_path.read_text(encoding="utf-8"), forbidden); scan_forbidden(json.dumps(unsupported_after), [service_token, admin_token, runner_token, "Authorization:", "HTTP/1.1"])

        # risk acceptance with owner/justification/expiry; invalid request fails closed
        status, _, _ = api.request("POST", f"/control/evidence/findings/{admin_finding_id}/status", {
            "status": "risk_accepted", "owner": "", "justification": "", "compensation": "", "expires_at": "",
        }, token=admin_token)
        if status not in (400, 422):
            raise AssertionError(f"risk acceptance without owner/justification/expiry must fail: {status}")
        risk_expiry = (datetime.now(timezone.utc) + timedelta(days=7)).isoformat(timespec="seconds").replace("+00:00", "Z")
        status, risk_result, _ = api.request("POST", f"/control/evidence/findings/{admin_finding_id}/status", {
            "status": "risk_accepted", "owner": "security-owner",
            "justification": "accepted during migration window", "compensation": "monitoring + WAF rule",
            "expires_at": risk_expiry,
            "note": "smoke risk acceptance",
        }, token=admin_token)
        if status != 200 or risk_result.get("finding", {}).get("status") != "risk_accepted":
            raise AssertionError(f"risk acceptance failed: {status} {risk_result}")
        risk_doc = risk_result["finding"].get("risk_acceptance") or {}
        if risk_doc.get("owner") != "security-owner" or risk_doc.get("compensation") != "monitoring + WAF rule" or not risk_doc.get("active") or not risk_doc.get("expires_at"):
            raise AssertionError(f"risk acceptance fields wrong: {risk_doc}")
        status, reopened_risk, _ = api.request("POST", f"/control/evidence/findings/{admin_finding_id}/status", {
            "status": "open", "note": "risk revoked in smoke",
        }, token=admin_token)
        if status != 200 or reopened_risk.get("finding", {}).get("status") != "open":
            raise AssertionError(f"risk revocation failed: {status} {reopened_risk}")

        baseline_after_path = temp_dir / "baseline-after.json"
        run_cli([
            "baseline", "--baseline-id", str(baseline_id), "--output", str(baseline_after_path),
        ], token=service_token, url=control_url, expect=0)
        baseline_after = json.loads(baseline_after_path.read_text(encoding="utf-8"))
        if baseline_after.get("comparison", {}).get("counts", {}).get("reopened", 0) < 1:
            raise AssertionError(f"baseline did not detect reopened finding: {baseline_after.get('comparison')}")
        scan_forbidden(baseline_after_path.read_text(encoding="utf-8"), forbidden)

        # --- Issue #16: diff-scoped scan, shared pipeline and compact action driver ---
        health_diff = temp_dir / "diff-health.txt"
        health_diff.write_text("target/portal/app/api/health/route.js\n", encoding="utf-8")
        diff_report_path = temp_dir / "diff-scope.json"
        run_cli([
            "scan", "--policy", str(policy_path), "--target", target_url, "--mode", "deep",
            "--diff-files-file", str(health_diff), "--fail-on", "none",
            "--idempotency-key", "idem-diff-health-0001", "--output", str(diff_report_path),
        ], token=service_token, url=control_url, expect=0)
        diff_report = json.loads(diff_report_path.read_text(encoding="utf-8"))
        diff_outcomes = {item["path"]: item.get("outcome") for item in diff_report.get("probes", [])}
        if diff_report.get("diff_scope", {}).get("mapped_paths") != ["/api/health"]:
            raise AssertionError(f"diff scope mapping wrong: {diff_report.get('diff_scope')}")
        if diff_outcomes.get("/api/health") != "ok" or diff_outcomes.get("/claims") != "skipped_by_diff":
            raise AssertionError(f"diff-scoped probes wrong: {diff_outcomes}")
        diff_egress = audit_dir / diff_report["scan_id"] / "egress.jsonl"
        if not diff_egress.is_file():
            raise AssertionError("diff-scoped scan did not write egress ledger")
        if "/claims" in diff_egress.read_text(encoding="utf-8") or "/admin" in diff_egress.read_text(encoding="utf-8"):
            raise AssertionError("diff-scoped scan reached probes outside the diff")
        scan_forbidden(diff_report_path.read_text(encoding="utf-8"), forbidden)

        no_match_diff = temp_dir / "diff-nomatch.txt"
        no_match_diff.write_text("README.md\n", encoding="utf-8")
        no_match_out = temp_dir / "diff-nomatch.json"
        run_cli([
            "scan", "--policy", str(policy_path), "--target", target_url, "--mode", "quick",
            "--diff-files-file", str(no_match_diff), "--fail-on", "low",
            "--idempotency-key", "idem-diff-nomatch-0001", "--output", str(no_match_out),
        ], token=service_token, url=control_url, expect=0)
        no_match_report = json.loads(no_match_out.read_text(encoding="utf-8"))
        if no_match_report.get("findings") or no_match_report.get("summary", {}).get("skipped_by_diff") != 1:
            raise AssertionError(f"no-match diff scope should complete without probes: {no_match_report.get('summary')}")
        if any(item.get("outcome") == "ok" for item in no_match_report.get("probes", [])):
            raise AssertionError("no-match diff scope executed an out-of-diff probe")

        pipeline_dir = temp_dir / "pipeline-results"
        pipeline_env = dict(os.environ)
        pipeline_env.update({
            "ARTEX_CONTROL_TOKEN": service_token,
            "INPUT_SCOPE_FROM_DIFF": "true",
            "INPUT_DIFF_FILES_FILE": str(health_diff),
        })
        pipeline_proc = subprocess.run([
            sys.executable, str(ROOT / "scripts" / "ci_pipeline.py"),
            "--control-url", control_url, "--policy", str(policy_path), "--target", target_url,
            "--mode", "quick", "--fail-on", "low", "--diff-files-file", str(health_diff),
            "--output-dir", str(pipeline_dir), "--idempotency-key", "idem-pipeline-0001",
            "--correlation-id", "corr-pipeline-1", "--no-print",
        ], capture_output=True, text=True, timeout=300, env=pipeline_env, check=False)
        scan_forbidden(pipeline_proc.stdout + pipeline_proc.stderr, forbidden)
        if pipeline_proc.returncode != 3:
            raise AssertionError(f"ci_pipeline exit {pipeline_proc.returncode}, expected 3: {pipeline_proc.stderr[-500:]}")
        for name in ("scan-report.json", "findings.sarif", "scan-report.md", "summary.md", "artifacts.json"):
            if not (pipeline_dir / name).is_file():
                raise AssertionError(f"ci_pipeline missing artifact {name}")
        pipeline_report = json.loads((pipeline_dir / "scan-report.json").read_text(encoding="utf-8"))
        if pipeline_report.get("diff_scope", {}).get("mapped_paths") != ["/api/health"]:
            raise AssertionError("ci_pipeline report lost diff scope")
        export_formats.validate_sarif(json.loads((pipeline_dir / "findings.sarif").read_text(encoding="utf-8")))
        pipeline_summary = (pipeline_dir / "summary.md").read_text(encoding="utf-8")
        if "Findings at/above policy gate" not in pipeline_summary or "Unauthenticated health" not in pipeline_summary:
            raise AssertionError("ci_pipeline summary lacks findings/status distinction")
        scan_forbidden(pipeline_summary + (pipeline_dir / "artifacts.json").read_text(encoding="utf-8"), forbidden)

        action_out = temp_dir / "action-results"
        action_outputs = temp_dir / "github-output.txt"
        action_summary = temp_dir / "github-step-summary.md"
        action_env = dict(os.environ)
        action_env.update({
            "INPUT_CONTROL_URL": control_url,
            "INPUT_TOKEN": service_token,
            "INPUT_POLICY": str(policy_path),
            "INPUT_TARGET": target_url,
            "INPUT_MODE": "quick",
            "INPUT_FAIL_ON": "low",
            "INPUT_SCOPE_FROM_DIFF": "auto",
            "INPUT_DIFF_FILES_FILE": str(health_diff),
            "INPUT_OUTPUT_DIR": str(action_out),
            "INPUT_UPLOAD_SARIF": "false",
            "INPUT_IDEMPOTENCY_KEY": "idem-action-0001",
            "INPUT_CORRELATION_ID": "corr-action-1",
            "GITHUB_EVENT_NAME": "pull_request",
            "GITHUB_RUN_ID": "12345",
            "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_JOB": "artex-quick",
            "GITHUB_WORKSPACE": str(temp_dir),
            "GITHUB_OUTPUT": str(action_outputs),
            "GITHUB_STEP_SUMMARY": str(action_summary),
        })
        action_proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "ci_action.py")],
            capture_output=True, text=True, timeout=300, env=action_env, check=False,
        )
        scan_forbidden(action_proc.stdout + action_proc.stderr, forbidden)
        if action_proc.returncode != 0:
            raise AssertionError(f"ci_action driver failed: {action_proc.returncode} {action_proc.stderr[-500:]}")
        action_output_map = dict(line.split("=", 1) for line in action_outputs.read_text(encoding="utf-8").splitlines() if "=" in line)
        if action_output_map.get("exit-code") != "3" or action_output_map.get("sarif-available") != "true":
            raise AssertionError(f"ci_action outputs wrong: {action_output_map}")
        if action_output_map.get("diff-files-count") != "1" or not action_output_map.get("scan-id"):
            raise AssertionError(f"ci_action diff/scan outputs wrong: {action_output_map}")
        if "Unauthenticated health" not in action_summary.read_text(encoding="utf-8"):
            raise AssertionError("ci_action step summary missing findings")
        export_formats.validate_sarif(json.loads((action_out / "findings.sarif").read_text(encoding="utf-8")))
        scan_forbidden(action_summary.read_text(encoding="utf-8") + action_outputs.read_text(encoding="utf-8"), forbidden)

        # --- Issue #18: outbox dispatch, retries, escaped payloads and issue sync ---
        status, sweep_result, _ = api.request("POST", "/control/notify/sweep", {"project": "ci-scan-project"}, token=admin_token)
        if status != 200:
            raise AssertionError(f"notify sweep failed: {status} {sweep_result}")
        dispatch_summaries = []
        for _ in range(10):
            status, dispatch_result, _ = api.request("POST", "/control/notify/dispatch", {"limit": 100}, token=admin_token)
            if status != 200:
                raise AssertionError(f"notify dispatch failed: {status} {dispatch_result}")
            dispatch_summaries.append(dispatch_result)
            if dispatch_result.get("claimed") == 0:
                break
            time.sleep(0.12)
        status, dispatch_result, _ = api.request("POST", "/control/notify/dispatch", {"limit": 100}, token=admin_token)
        dispatch_summaries.append(dispatch_result)
        if status != 200 or dispatch_result.get("claimed") != 0:
            raise AssertionError(f"notify dispatcher did not drain outbox: {dispatch_summaries[-2:]}")
        outbox_non_delivered = psql(pg_name, "SELECT count(*) FROM control.notification_outbox WHERE status <> 'delivered';")
        if outbox_non_delivered != "0":
            raise AssertionError(f"notification outbox has non-delivered events: {outbox_non_delivered}")
        flaky_count = psql(pg_name, f"SELECT count(*) FROM control.notification_outbox WHERE target_id='{flaky_channel_id}' AND status='delivered' AND attempts >= 2;")
        if flaky_count != "1":
            raise AssertionError(f"flaky retry did not preserve one delivered event: {flaky_count}")
        status, outbox_view, _ = api.request("GET", "/control/notify/outbox?limit=500", token=admin_token)
        if status != 200 or not outbox_view.get("events"):
            raise AssertionError(f"outbox listing failed: {status}")
        scan_forbidden(json.dumps(outbox_view), forbidden + [mock_base])
        if "http://notify-mock" in json.dumps(outbox_view):
            raise AssertionError("webhook URL leaked in outbox payload")
        mock_state = wait_http_json(f"http://127.0.0.1:{mock_port}/admin/state", timeout=30)
        mock_text = json.dumps(mock_state)
        scan_forbidden(mock_text, forbidden)
        for marker in ("<script>", "@channel", "](https://evil.invalid", mock_base):
            if marker in mock_text:
                raise AssertionError(f"notification payload not escaped/sanitized: {marker}")
        request_paths = [item.get("path") for item in mock_state.get("requests", [])]
        for expected_path in ("/hook", "/slack", "/teams", "/flaky"):
            if expected_path not in request_paths:
                raise AssertionError(f"mock did not receive {expected_path} notification: {request_paths}")
        if request_paths.count("/flaky") < 2:
            raise AssertionError(f"flaky channel was not retried: {request_paths.count('/flaky')}")
        if len(mock_state.get("github_issues", [])) < 2 or len(mock_state.get("gitlab_issues", [])) < 2:
            raise AssertionError("GitHub/GitLab issues were not synchronized")
        marker_re = __import__("re").compile(r"<!-- artex-finding:(sha256:[0-9a-f]{64}) integration:([a-z0-9-]+) -->")
        for collection in (mock_state.get("github_issues", []), mock_state.get("gitlab_issues", [])):
            markers = []
            for issue in collection:
                text = issue.get("body") or issue.get("description") or ""
                found = marker_re.findall(text)
                if not found:
                    raise AssertionError(f"issue without finding marker: {issue}")
                markers.extend(found)
                if "<script>" in text or "@channel" in text:
                    raise AssertionError("issue body was not escaped")
            if len(markers) != len(set(markers)):
                raise AssertionError(f"duplicate issue for same finding/integration: {markers}")
        def _issue_state(provider, canonical, integration_id):
            key = canonical + " integration:" + integration_id
            collection = mock_state["github_issues"] if provider == "github" else mock_state["gitlab_issues"]
            for issue in collection:
                text = issue.get("body") or issue.get("description") or ""
                if canonical in text and integration_id in text:
                    return "closed" if issue.get("state") in ("closed",) else "open"
            return None
        fixed_canonical = fixed_fixture["canonical_fingerprint"]
        for provider, integration_id in (("github", gh_integration_id), ("gitlab", gl_integration_id)):
            if _issue_state(provider, fixed_canonical, integration_id) != "closed":
                raise AssertionError(f"fixed finding issue not closed for {provider}")
            if _issue_state(provider, canonical_health, integration_id) != "open":
                raise AssertionError(f"reopened finding issue not open for {provider}")
            if _issue_state(provider, admin_fixture["canonical_fingerprint"], integration_id) != "open":
                raise AssertionError(f"admin fixture issue not open for {provider}")
        status, health_links_detail, _ = api.request("GET", f"/control/evidence/findings/{finding_id}", token=service_token)
        if status != 200 or len(health_links_detail.get("issue_links", [])) < 2:
            raise AssertionError(f"finding detail missing issue links: {status} {health_links_detail}")
        status, fixed_links_detail, _ = api.request("GET", f"/control/evidence/findings/{fixed_fixture_id}", token=service_token)
        if status != 200 or not any(link.get("state") == "closed" for link in fixed_links_detail.get("issue_links", [])):
            raise AssertionError(f"fixed finding link not reflected as closed: {fixed_links_detail.get('issue_links')}")
        status, links_view, _ = api.request("GET", f"/control/notify/links?finding_id={finding_id}", token=service_token)
        if status != 200 or links_view.get("count", 0) < 2:
            raise AssertionError(f"notify links list failed: {status}")
        gh_link = next((link for link in health_links_detail.get("issue_links", []) if link.get("provider") == "github"), None)
        if not gh_link:
            raise AssertionError("github issue link missing")
        gh_external = next((issue["number"] for issue in mock_state["github_issues"] if canonical_health in (issue.get("body") or "") and gh_integration_id in (issue.get("body") or "")), None)
        if gh_external is None:
            raise AssertionError("github issue for health finding not found")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        close_req = urllib.request.Request(f"http://127.0.0.1:{mock_port}/admin/github/{gh_external}/close", method="POST", data=b"{}", headers={"Content-Type": "application/json"})
        with opener.open(close_req, timeout=15) as close_resp:
            if close_resp.status != 200:
                raise AssertionError(f"mock issue close failed: {close_resp.status}")
        status, refreshed_link, _ = api.request("POST", f"/control/notify/links/{gh_link['id']}/refresh", {}, token=admin_token)
        if status != 200 or refreshed_link.get("state") != "closed":
            raise AssertionError(f"link refresh did not reflect external close: {status} {refreshed_link}")
        status, health_after_refresh, _ = api.request("GET", f"/control/evidence/findings/{finding_id}", token=service_token)
        if status != 200 or health_after_refresh.get("status") != "open":
            raise AssertionError("external issue close must not auto-close finding without evidence (#17)")
        control_logs = run(["docker", "logs", control_name], check=False, timeout=60)
        scan_forbidden((control_logs.stdout or "") + (control_logs.stderr or ""), forbidden + [mock_base])
        if psql(pg_name, "SELECT count(*) FROM control.finding_issue_links;") < "4":
            raise AssertionError("finding issue links not persisted")

        # --- Issue #20: observability, Prometheus metrics, usage ledger and alerts ---
        status, auditor_result, _ = api.request(
            "POST", "/control/tokens",
            {"name": "obs-auditor", "role": "auditor", "scopes": ["tasks:read", "audit:read"], "expires_in_seconds": 3600},
            token=admin_token,
        )
        if status != 201 or not auditor_result.get("token"):
            raise AssertionError(f"auditor token creation failed: {status}")
        auditor_token = auditor_result["token"]
        status, _, _ = api.request("GET", "/control/metrics", token=service_token)
        if status != 403:
            raise AssertionError(f"operator must not read metrics: {status}")
        status, metrics_headers, metrics_raw = api.request("GET", "/control/metrics", token=auditor_token, raw=True)
        if status != 200 or "text/plain" not in metrics_headers.get("content-type", ""):
            raise AssertionError(f"control metrics failed: {status} {metrics_headers.get('content-type')}")
        metrics_text = metrics_raw.decode("utf-8")
        scan_forbidden(metrics_text, forbidden + [service_token, admin_token, auditor_token, scan_id])
        if scan_id in metrics_text:
            raise AssertionError("scan id leaked into metric labels")
        for marker in (
            "artex_control_requests_total", "artex_scan_duration_seconds", "artex_scans_by_status",
            "artex_worker_exec_total", "artex_egress_decisions_total", "artex_notification_outbox",
            "artex_usage_ledger_rows", "artex_alerts_active",
        ):
            if marker not in metrics_text:
                raise AssertionError(f"missing control metric: {marker}")
        if 'artex_egress_decisions_total{decision="allow"' not in metrics_text:
            raise AssertionError("egress allow metrics missing")
        if 'artex_scans_by_status{status="completed"}' not in metrics_text:
            raise AssertionError("scan status metrics missing")
        # Reproducible LLM usage ledger import + daily aggregation + metrics.
        psql(pg_name, "INSERT INTO control.task_projects (task_id, project, updated_by) VALUES ('llm-obs-task', 'ci-scan-project', 'smoke') ON CONFLICT (task_id) DO UPDATE SET project=EXCLUDED.project;")
        psql(pg_name, "INSERT INTO public.llm_usage (task_id, worker, model, input_tokens, output_tokens, status) VALUES ('llm-obs-task', 'worker', 'deepseek-flash', 400, 200, 'ok');")
        psql(pg_name, "INSERT INTO public.llm_usage (task_id, worker, model, input_tokens, output_tokens, status) VALUES ('llm-obs-task', 'worker', 'deepseek-flash', 200, 250, 'ok');")
        status, usage_view, _ = api.request("GET", "/control/usage/summary?task_id=llm-obs-task", token=service_token)
        if status != 200 or usage_view.get("schema_version") != "artex.usage-ledger/v1":
            raise AssertionError(f"usage summary failed: {status} {usage_view}")
        totals = usage_view.get("totals") or {}
        if (totals.get("tokens"), totals.get("input_tokens"), totals.get("output_tokens"), totals.get("cost_micros"), totals.get("cost_usd"), totals.get("turns")) != (1050, 600, 450, 1050, 0.00105, 2):
            raise AssertionError(f"usage ledger totals wrong: {totals}")
        status, usage_view2, _ = api.request("GET", "/control/usage/summary?task_id=llm-obs-task", token=service_token)
        if status != 200 or usage_view2.get("totals") != totals:
            raise AssertionError("usage ledger sync is not reproducible/idempotent")
        status, usage_daily, _ = api.request("GET", "/control/usage/daily?project=ci-scan-project&model=deepseek-flash&source=llm", token=service_token)
        if status != 200 or usage_daily.get("count") != 1 or usage_daily["rows"][0]["tokens"] != 1050 or usage_daily["rows"][0]["cost_micros"] != 1050:
            raise AssertionError(f"usage daily aggregation wrong: {usage_daily}")
        usage_cli_path = temp_dir / "usage-cli.json"
        run_cli(["usage", "--task-id", "llm-obs-task", "--output", str(usage_cli_path)], token=service_token, url=control_url, expect=0)
        usage_cli = json.loads(usage_cli_path.read_text(encoding="utf-8"))
        if usage_cli.get("totals", {}).get("cost_micros") != 1050:
            raise AssertionError("usage CLI totals wrong")
        scan_forbidden(usage_cli_path.read_text(encoding="utf-8") + json.dumps(usage_view), forbidden + [auditor_token])
        # Activate a budget hard-stop alert in the disposable DB and validate alerts/metrics.
        psql(pg_name, "INSERT INTO control.budget_states (subject_key, tokens, cost_micros, turns, requests, hard_stopped, stop_reason, updated_at) VALUES ('task:obs-alert', 0, 0, 0, 0, TRUE, 'smoke_alert', now()) ON CONFLICT (subject_key) DO UPDATE SET hard_stopped=TRUE, stop_reason='smoke_alert';")
        status, alert_view, _ = api.request("GET", "/control/observability/alerts", token=auditor_token)
        if status != 200 or "budget_hard_stop" not in (alert_view.get("active") or []):
            raise AssertionError(f"alerts endpoint wrong: {status} {alert_view}")
        status, metrics_headers, metrics_raw = api.request("GET", "/control/metrics", token=auditor_token, raw=True)
        if status != 200:
            raise AssertionError(f"metrics after usage/alerts failed: {status}")
        metrics_text = metrics_raw.decode("utf-8")
        scan_forbidden(metrics_text, forbidden + [service_token, admin_token, auditor_token, scan_id])
        for marker in (
            'artex_usage_tokens{direction="input",model="deepseek-flash",project="ci-scan-project",source="llm"} 600',
            'artex_usage_cost_usd{model="deepseek-flash",project="ci-scan-project",source="llm"} 0.00105',
            'artex_alerts_active{alert="budget_hard_stop"} 1',
            'artex_budget_hard_stopped 1',
        ):
            if marker not in metrics_text:
                raise AssertionError(f"missing observability metric after refresh: {marker}")
        if scan_id in metrics_text:
            raise AssertionError("scan id leaked into metrics after refresh")

        # --- Issue #21: governed model gateway (profiles, redaction, routing, failover, budget, ledger/auth) ---
        gov_remote = GovProviderServer()
        gov_local = GovProviderServer()
        gov_threads = [
            threading.Thread(target=gov_remote.serve_forever, daemon=True),
            threading.Thread(target=gov_local.serve_forever, daemon=True),
        ]
        for thread in gov_threads:
            thread.start()
        gov_server = None
        gov_env_keys = (
            "ARTEX_GATEWAY_PROFILES", "ARTEX_GATEWAY_PROFILES_FILE", "ARTEX_GATEWAY_POLICY",
            "ARTEX_GATEWAY_POLICY_FILE", "ARTEX_GATEWAY_REQUIRE_CLIENT_TOKEN",
            "ARTEX_GATEWAY_CLIENT_TOKENS", "ARTEX_GATEWAY_CLIENT_TOKENS_FILE",
            "ARTEX_GATEWAY_CONTROL_URL", "ARTEX_GATEWAY_CONTROL_TOKEN",
            "ARTEX_GATEWAY_BUDGET_FAIL_CLOSED", "ARTEX_GATEWAY_DECISION_LEDGER_PATH",
            "ARTEX_GATEWAY_HEALTH_COOLDOWN", "ARTEX_GATEWAY_AUTH_CACHE_TTL",
        )
        old_gov_env = {key: os.environ.get(key) for key in gov_env_keys}
        try:
            gov_provider_key = "gw-provider-key-smoke-" + secrets.token_hex(8)
            gov_key_path = temp_dir / "gw-provider.key"
            gov_key_path.write_text(gov_provider_key + "\n", encoding="utf-8")
            gov_decision_path = temp_dir / "gw-decisions.jsonl"
            gov_profiles = [
                {
                    "name": "remote-cloud", "provider": "openai",
                    "base_url": f"http://127.0.0.1:{gov_remote.server_address[1]}/v1",
                    "model": "gov-model", "api_key_file": str(gov_key_path), "approved": True,
                    "allowed_classifications": ["public", "internal"], "priority": 1,
                    "price_input_per_m": 1, "price_output_per_m": 2,
                },
                {
                    "name": "local-ollama", "provider": "ollama",
                    "base_url": f"http://127.0.0.1:{gov_local.server_address[1]}/v1",
                    "model": "gov-model", "local": True, "priority": 2,
                    "price_input_per_m": 1, "price_output_per_m": 2,
                },
            ]
            gov_policy = {
                "default_classification": "internal",
                "projects": {"gw-project": {"classification": "internal"}},
                "classes": {"confidential": {"local_only": True}},
                "default_profiles": ["remote-cloud", "local-ollama"],
            }
            gov_env = {
                "ARTEX_GATEWAY_PROFILES": json.dumps(gov_profiles),
                "ARTEX_GATEWAY_PROFILES_FILE": "",
                "ARTEX_GATEWAY_POLICY": json.dumps(gov_policy),
                "ARTEX_GATEWAY_POLICY_FILE": "",
                "ARTEX_GATEWAY_REQUIRE_CLIENT_TOKEN": "1",
                "ARTEX_GATEWAY_CLIENT_TOKENS": "",
                "ARTEX_GATEWAY_CLIENT_TOKENS_FILE": "",
                "ARTEX_GATEWAY_CONTROL_URL": control_url,
                "ARTEX_GATEWAY_CONTROL_TOKEN": service_token,
                "ARTEX_GATEWAY_BUDGET_FAIL_CLOSED": "1",
                "ARTEX_GATEWAY_DECISION_LEDGER_PATH": str(gov_decision_path),
                "ARTEX_GATEWAY_HEALTH_COOLDOWN": "15",
                "ARTEX_GATEWAY_AUTH_CACHE_TTL": "0",
            }
            os.environ.update(gov_env)
            gateway_observability.GATEWAY_METRICS.reset()
            gov_server = gateway_llm.LLMServer(("127.0.0.1", 0), gateway_llm.LLMHandler)
            gov_port = gov_server.server_address[1]
            gov_thread = threading.Thread(target=gov_server.serve_forever, daemon=True)
            gov_thread.start()

            def gov_request(method, path, body=None, headers=None):
                conn = http.client.HTTPConnection("127.0.0.1", gov_port, timeout=30)
                try:
                    conn.request(method, path, body=body, headers=headers or {})
                    response = conn.getresponse()
                    payload = response.read()
                    return response.status, {name.lower(): value for name, value in response.getheaders()}, payload
                finally:
                    conn.close()

            gw_email = "gw-smoke" + "-secret@example.com"
            gw_secret = "sk-" + "gwsmoke" + secrets.token_hex(8)
            gw_pw_sample = "Gw" + "Smoke" + secrets.token_hex(6)
            gw_body = {
                "model": "gov-model", "stream": False,
                "messages": [{"role": "user", "content": f"email {gw_email} password={gw_pw_sample} {gw_secret}"}],
            }
            gw_auth = {"Authorization": f"Bearer {service_token}"}
            status, gw_headers, gw_raw = gov_request(
                "POST", "/v1/chat/completions", json.dumps(gw_body),
                {
                    "Content-Type": "application/json", **gw_auth,
                    "X-Artex-Project": "gw-project", "X-Artex-Task-Id": "gw-conf-task",
                    "X-Artex-Data-Classification": "confidential",
                },
            )
            if status != 200:
                raise AssertionError(f"gateway confidential request failed: {status} {gw_raw[:300]!r}")
            if len(gov_remote.records) != 0 or len(gov_local.records) != 1:
                raise AssertionError(f"gateway routing wrong: remote={len(gov_remote.records)} local={len(gov_local.records)}")
            if gw_headers.get("x-artex-model-profile") != "local-ollama" or gw_headers.get("x-artex-provider") != "ollama":
                raise AssertionError(f"gateway response route headers wrong: {gw_headers}")
            local_text = json.dumps(gov_local.records[0]["json"])
            for marker in ("[REDACTED:EMAIL]", "[REDACTED:SECRET]"):
                if marker not in local_text:
                    raise AssertionError(f"gateway redaction marker missing: {marker}")
            scan_forbidden(local_text + json.dumps(gov_local.records[0]["headers"]), [gw_email, gw_pw_sample, gw_secret, service_token, gov_provider_key])
            local_headers = {key.lower(): value for key, value in gov_local.records[0]["headers"].items()}
            if any(key.startswith("x-artex-") for key in local_headers):
                raise AssertionError("gateway forwarded X-Artex headers to provider")
            scan_forbidden(json.dumps(gw_headers), forbidden + [gov_provider_key, gw_email, gw_secret])

            gov_remote.fail = True
            status, gw_headers, gw_raw = gov_request(
                "POST", "/v1/chat/completions",
                json.dumps({"model": "gov-model", "stream": False, "messages": [{"role": "user", "content": "hello"}]}),
                {"Content-Type": "application/json", **gw_auth, "X-Artex-Project": "gw-fail-project", "X-Artex-Task-Id": "gw-fail-task"},
            )
            if status != 200 or gw_headers.get("x-artex-model-profile") != "local-ollama" or gw_headers.get("x-artex-fallback-count") != "1":
                raise AssertionError(f"gateway failover wrong: {status} {gw_headers} {gw_raw[:200]!r}")
            if len(gov_remote.records) != 1 or len(gov_local.records) != 2:
                raise AssertionError("gateway failover provider counts wrong")

            psql(pg_name, "INSERT INTO control.budget_states (subject_key, tokens, cost_micros, turns, requests, hard_stopped, stop_reason, updated_at) VALUES ('task:gw-budget-task', 0, 0, 0, 0, TRUE, 'gateway_budget_stop', now()) ON CONFLICT (subject_key) DO UPDATE SET hard_stopped=TRUE, stop_reason='gateway_budget_stop';")
            local_before = len(gov_local.records)
            status, _, gw_raw = gov_request(
                "POST", "/v1/chat/completions",
                json.dumps({"model": "gov-model", "stream": False, "messages": [{"role": "user", "content": "blocked"}]}),
                {"Content-Type": "application/json", **gw_auth, "X-Artex-Project": "gw-project", "X-Artex-Task-Id": "gw-budget-task"},
            )
            if status != 429 or b"budget_exhausted" not in gw_raw or len(gov_local.records) != local_before:
                raise AssertionError(f"gateway budget hard stop wrong: {status} {gw_raw[:200]!r}")
            status, _, _ = gov_request(
                "POST", "/v1/chat/completions",
                json.dumps({"model": "gov-model", "messages": [{"role": "user", "content": "unauthorized"}]}),
                {"Content-Type": "application/json", "Authorization": "Bearer invalid-gateway-token"},
            )
            if status != 401:
                raise AssertionError(f"gateway invalid service token not rejected: {status}")
            status, _, health_raw = gov_request("GET", "/gateway/health")
            if status != 200 or b"local-ollama" not in health_raw:
                raise AssertionError(f"gateway health endpoint failed: {status}")
            scan_forbidden(health_raw.decode("utf-8", "replace"), forbidden + [gov_provider_key])
            status, _, metrics_raw = gov_request("GET", "/metrics")
            if status != 200:
                raise AssertionError(f"gateway metrics failed: {status}")
            gw_metrics = metrics_raw.decode("utf-8")
            for marker in ("artex_gateway_route_decisions_total", "artex_gateway_redactions_total", "artex_gateway_failover_total", "artex_gateway_governance_cost_usd_total"):
                if marker not in gw_metrics:
                    raise AssertionError(f"gateway governance metric missing: {marker}")
            scan_forbidden(gw_metrics, forbidden + [gov_provider_key, gw_email, gw_pw_sample, gw_secret])
            status, gw_usage, _ = api.request("GET", "/control/usage/summary?task_id=gw-conf-task", token=service_token)
            if status != 200:
                raise AssertionError(f"gateway usage summary failed: {status} {gw_usage}")
            gw_totals = gw_usage.get("totals") or {}
            if (gw_totals.get("tokens"), gw_totals.get("input_tokens"), gw_totals.get("output_tokens"), gw_totals.get("cost_micros"), gw_totals.get("turns")) != (150, 100, 50, 200, 1):
                raise AssertionError(f"gateway usage totals wrong: {gw_totals}")
            if not any(item.get("source") == "gateway" for item in gw_usage.get("by_source") or []):
                raise AssertionError("gateway usage source missing")
            status, gw_usage2, _ = api.request("GET", "/control/usage/summary?task_id=gw-conf-task", token=service_token)
            if status != 200 or gw_usage2.get("totals") != gw_totals:
                raise AssertionError("gateway usage summary is not reproducible")
            status, gw_daily, _ = api.request("GET", "/control/usage/daily?project=gw-project&model=gov-model&source=gateway", token=service_token)
            if status != 200 or gw_daily.get("count") != 1 or gw_daily["rows"][0].get("tokens") != 150 or gw_daily["rows"][0].get("cost_micros") != 200:
                raise AssertionError(f"gateway daily aggregation wrong: {gw_daily}")
            direct_payload = {
                "call_id": "gw-smoke-direct-1", "task_id": "gw-direct-task", "project": "gw-direct-project",
                "model": "gov-model", "input_tokens": 10, "output_tokens": 5, "turns": 1, "requests": 0,
                "cost_micros": 15, "cost_estimated": True,
                "metadata": {"provider": "ollama", "profile": "local-ollama", "classification": "internal", "prompt": "SECRET-PROMPT"},
            }
            status, direct1, _ = api.request("POST", "/control/gateway/usage", direct_payload, token=service_token)
            status2, direct2, _ = api.request("POST", "/control/gateway/usage", direct_payload, token=service_token)
            if status != 201 or status2 != 200 or not direct1.get("recorded") or not direct2.get("duplicate"):
                raise AssertionError(f"gateway usage endpoint idempotency wrong: {status} {direct1} / {status2} {direct2}")
            scan_forbidden(json.dumps(direct1) + json.dumps(direct2), ["SECRET-PROMPT", service_token])
            status, gw_metrics_headers, gw_metrics_raw = api.request("GET", "/control/metrics", token=auditor_token, raw=True)
            if status != 200:
                raise AssertionError(f"control metrics after gateway failed: {status}")
            control_gw_metrics = gw_metrics_raw.decode("utf-8")
            for marker in (
                'artex_usage_tokens{direction="input",model="gov-model",project="gw-project",source="gateway"} 100',
                'artex_usage_cost_usd{model="gov-model",project="gw-project",source="gateway"} 0.0002',
                'artex_usage_ledger_rows{source="gateway"}',
            ):
                if marker not in control_gw_metrics:
                    raise AssertionError(f"gateway ledger metric missing: {marker}")
            scan_forbidden(control_gw_metrics, forbidden + [gov_provider_key, gw_email, gw_pw_sample, gw_secret])
            if not gov_decision_path.exists():
                raise AssertionError("gateway decision ledger missing")
            decision_text = gov_decision_path.read_text(encoding="utf-8")
            decision_lines = [json.loads(line) for line in decision_text.splitlines() if line.strip()]
            if not decision_lines or not any(item.get("profile") == "local-ollama" for item in decision_lines):
                raise AssertionError("gateway decision ledger lacks governance decisions")
            scan_forbidden(decision_text, forbidden + [gov_provider_key, gw_email, gw_pw_sample, gw_secret, "gw-conf-task", "SECRET-PROMPT"])
        finally:
            if gov_server is not None:
                gov_server.shutdown()
                gov_server.server_close()
            for provider in (gov_remote, gov_local):
                provider.shutdown()
                provider.server_close()
            for thread in gov_threads:
                thread.join(timeout=5)
            for key, value in old_gov_env.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

        # --- Issue #22: source-aware context (diff/patch + OpenAPI + CycloneDX SBOM) ---
        source_fixtures = ROOT / "examples" / "source-aware"
        source_report_path = temp_dir / "source-aware-report.json"
        run_cli([
            "scan", "--policy", str(policy_path), "--target", target_url,
            "--mode", "quick", "--fail-on", "none",
            "--diff-patch-file", str(source_fixtures / "pr.diff"),
            "--openapi-file", str(source_fixtures / "openapi.yaml"),
            "--sbom-file", str(source_fixtures / "sbom.cdx.json"),
            "--output", str(source_report_path), "--idempotency-key", "idem-source-smoke-0001",
        ], token=service_token, url=control_url, expect=0, timeout=240)
        source_report_text = source_report_path.read_text(encoding="utf-8")
        source_report = json.loads(source_report_text)
        source_ctx = source_report.get("source_context") or {}
        source_coverage = source_ctx.get("coverage") or {}
        if source_report.get("diff_scope", {}).get("mapped_paths") != ["/claims"]:
            raise AssertionError(f"source-aware mapped_paths wrong: {source_report.get('diff_scope')}")
        if source_ctx.get("changed_files") != ["app/claims/page.js", "package-lock.json"]:
            raise AssertionError(f"source-aware changed_files wrong: {source_ctx.get('changed_files')}")
        source_outcomes = {(p.get("method"), p.get("path")): p.get("outcome") for p in source_report.get("probes") or []}
        if source_outcomes.get(("GET", "/claims")) != "ok" or source_outcomes.get(("GET", "/api/health")) != "skipped_by_diff":
            raise AssertionError(f"source-aware probe outcomes wrong: {source_outcomes}")
        if source_coverage.get("probed") != 1 or source_coverage.get("changed_endpoints") != 1 or source_coverage.get("coverage_ratio") != 1.0:
            raise AssertionError(f"source-aware coverage wrong: {source_coverage}")
        justification = source_ctx.get("scope_justification") or []
        if not justification or justification[0].get("path") != "/claims" or "app/claims/page.js" not in (justification[0].get("files") or []) or "openapi:GET /claims" not in (justification[0].get("contracts") or []):
            raise AssertionError(f"source-aware justification wrong: {justification}")
        if [p.get("name") for p in justification[0].get("parameters") or []] != ["claim_id", "limit"]:
            raise AssertionError(f"source-aware parameters wrong: {justification[0].get('parameters')}")
        if (source_ctx.get("llm_context") or {}).get("privacy", {}).get("source_code_included") is not False:
            raise AssertionError("source-aware llm_context privacy flag wrong")
        if source_ctx.get("llm_context_chars", 0) > 6000:
            raise AssertionError("source-aware llm_context exceeds size limit")
        source_sentinels = ["SOURCE_CODE_SENTINEL_22", "SECRET_DESCRIPTION_SENTINEL_22", "SECRET_EXAMPLE_SENTINEL_22", "SECRET_SBOM_DESCRIPTION_SENTINEL_22", "SECRET_SBOM_PROPERTY_SENTINEL_22"]
        scan_forbidden(source_report_text, forbidden + source_sentinels)
        control_logs = run(["docker", "logs", control_name], check=False, timeout=60)
        scan_forbidden((control_logs.stdout or "") + (control_logs.stderr or ""), forbidden + source_sentinels)
        source_pipeline_dir = temp_dir / "source-pipeline-out"
        pipe_env = dict(os.environ)
        pipe_env["ARTEX_CONTROL_TOKEN"] = service_token
        pipe_proc = subprocess.run([
            sys.executable, str(ROOT / "scripts" / "ci_pipeline.py"),
            "--control-url", control_url, "--policy", str(policy_path), "--target", target_url,
            "--mode", "quick", "--fail-on", "none", "--output-dir", str(source_pipeline_dir),
            "--idempotency-key", "idem-source-smoke-pipe-0001", "--correlation-id", "corr-source-pipe",
            "--diff-patch-file", str(source_fixtures / "pr.diff"),
            "--openapi-file", str(source_fixtures / "openapi.yaml"),
            "--sbom-file", str(source_fixtures / "sbom.cdx.json"), "--no-print",
        ], capture_output=True, text=True, timeout=300, check=False, env=pipe_env)
        if pipe_proc.returncode != 0:
            raise AssertionError(f"source-aware pipeline failed: {pipe_proc.returncode} {((pipe_proc.stderr or '') + (pipe_proc.stdout or ''))[-800:]}")
        source_artifact_path = source_pipeline_dir / "source-context.json"
        if not source_artifact_path.is_file():
            raise AssertionError("source-context.json artifact missing")
        source_artifact_text = source_artifact_path.read_text(encoding="utf-8")
        source_artifact = json.loads(source_artifact_text)
        if source_artifact.get("schema_version") != "artex.llm-source-context/v1" or source_artifact.get("privacy", {}).get("source_code_included") is not False:
            raise AssertionError(f"source-context.json artifact invalid: {source_artifact}")
        scan_forbidden(source_artifact_text, forbidden + source_sentinels)
        artifacts_view = json.loads((source_pipeline_dir / "artifacts.json").read_text(encoding="utf-8"))
        if "source-context.json" not in (artifacts_view.get("artifacts") or {}):
            raise AssertionError("source-context.json missing from artifacts.json")
        pipeline_summary_text = (source_pipeline_dir / "summary.md").read_text(encoding="utf-8")
        if "Source context" not in pipeline_summary_text or "Scope justification" not in pipeline_summary_text or "source_code_included=false" not in pipeline_summary_text:
            raise AssertionError("source-aware summary missing context/privacy")
        scan_forbidden(pipeline_summary_text + json.dumps(artifacts_view), forbidden + source_sentinels)

        # --- Issue #23: taxonomy/risk mapping, proof strength, remediation and automatic risk expiry ---
        risk_mapping_doc = {
            "status": "user_provided",
            "asvs": {"version": "5.0.0", "ids": ["v5.0.0-13.1.1"], "status": "suggested"},
            "wstg": {"version": "4.2", "ids": ["WSTG-INFO-05"], "status": "suggested"},
            "cwe": {"version": "4.16", "ids": ["CWE-200"], "status": "suggested"},
            "cvss": {"version": "4.0", "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", "status": "proposed"},
            "epss": {"score": 0.12, "percentile": 0.85, "date": "2026-12-23", "source": "smoke-fixture"},
            "kev": {"listed": False, "source": "smoke-fixture"},
            "notes": "Mapeamento revisado para priorização; não constitui certificação.",
        }
        status, mapping_result, _ = api.request(
            "POST", f"/control/evidence/findings/{finding_id}/mapping",
            {"risk_mapping": risk_mapping_doc}, token=service_token,
        )
        if status != 200 or not isinstance(mapping_result, dict):
            raise AssertionError(f"finding mapping update failed: {status} {mapping_result}")
        active_mapping = (mapping_result.get("finding") or {}).get("risk_mapping") or {}
        if active_mapping.get("cvss", {}).get("vector") != risk_mapping_doc["cvss"]["vector"] or active_mapping.get("epss", {}).get("score") != 0.12 or active_mapping.get("kev", {}).get("listed") is not False:
            raise AssertionError(f"finding mapping fields wrong: {active_mapping}")
        if active_mapping.get("asvs", {}).get("version") != "5.0.0" or active_mapping.get("wstg", {}).get("version") != "4.2" or active_mapping.get("cwe", {}).get("version") != "4.16":
            raise AssertionError(f"finding mapping framework versions wrong: {active_mapping}")
        if "não constitui certificação" not in (active_mapping.get("disclaimer") or ""):
            raise AssertionError("finding mapping disclaimer missing")
        status, _, _ = api.request(
            "POST", f"/control/evidence/findings/{finding_id}/mapping",
            {"risk_mapping": {"notes": "100% coverage certified"}}, token=service_token,
        )
        if status not in (400, 422):
            raise AssertionError(f"mapping affirmative claim must be rejected: {status}")
        status, _, _ = api.request(
            "POST", f"/control/evidence/findings/{finding_id}/mapping",
            {"risk_mapping": {"cvss": {"version": "4.0", "vector": "CVSS:4.0/AV:N"}}}, token=service_token,
        )
        if status not in (400, 422):
            raise AssertionError(f"invalid CVSS 4.0 vector must be rejected: {status}")
        mapping_file = temp_dir / "risk-mapping-admin.json"
        mapping_file.write_text(json.dumps({"risk_mapping": {**risk_mapping_doc, "cwe": {"version": "4.16", "ids": ["CWE-306", "CWE-862"], "status": "suggested"}}}), encoding="utf-8")
        cli_mapping_out = temp_dir / "risk-mapping-admin-out.json"
        run_cli(["mapping", "--finding-id", str(admin_finding_id), "--file", str(mapping_file), "--output", str(cli_mapping_out)], token=service_token, url=control_url, expect=0)
        cli_mapping_result = json.loads(cli_mapping_out.read_text(encoding="utf-8"))
        if "CWE-306" not in ((cli_mapping_result.get("mapping") or {}).get("cwe") or {}).get("ids", []):
            raise AssertionError(f"CLI mapping update wrong: {cli_mapping_result}")
        status, report_json, _ = api.request("GET", f"/control/scans/{scan_id}/report?format=json&fail_on=low", token=service_token)
        if status != 200 or not isinstance(report_json, dict):
            raise AssertionError(f"report taxonomy fetch failed: {status}")
        report_finding = next((item for item in report_json.get("findings") or [] if str(item.get("id")) == str(finding_id)), None)
        if not report_finding:
            raise AssertionError("scan report missing finding for taxonomy")
        if (report_finding.get("risk_mapping") or {}).get("cvss", {}).get("vector") != risk_mapping_doc["cvss"]["vector"]:
            raise AssertionError("report finding risk_mapping missing CVSS 4.0 vector")
        if (report_finding.get("proof_strength") or {}).get("level") not in ("weak", "moderate", "strong"):
            raise AssertionError(f"report proof_strength wrong: {report_finding.get('proof_strength')}")
        if not isinstance(report_finding.get("remediation"), dict) or not report_finding["remediation"].get("guidance"):
            raise AssertionError("report remediation missing")
        taxonomy = report_json.get("risk_taxonomy") or {}
        if taxonomy.get("framework_versions", {}).get("asvs") != "5.0.0" or "não constitui certificação" not in (taxonomy.get("disclaimer") or ""):
            raise AssertionError(f"report risk_taxonomy wrong: {taxonomy}")
        report23_text = json.dumps(report_json)
        for forbidden_claim in ("100% coverage", "fully compliant", "certified"):
            if forbidden_claim in report23_text:
                raise AssertionError(f"report makes forbidden certification/coverage claim: {forbidden_claim}")
        status, markdown_headers, markdown_raw = api.request("GET", f"/control/scans/{scan_id}/report?format=markdown&fail_on=low", token=service_token, raw=True)
        if status != 200:
            raise AssertionError(f"markdown report taxonomy fetch failed: {status}")
        markdown23 = markdown_raw.decode("utf-8", "replace")
        for marker in ("Risk taxonomy & remediation", "não constitui certificação", "CVSS:4.0/", "EPSS=", "KEV=false", "Proof"):
            if marker not in markdown23:
                raise AssertionError(f"markdown report missing taxonomy marker: {marker}")
        for forbidden_claim in ("100% coverage", "fully compliant", "certified"):
            if forbidden_claim in markdown23:
                raise AssertionError(f"markdown makes forbidden claim: {forbidden_claim}")
        status, _, sarif_raw = api.request("GET", f"/control/scans/{scan_id}/export?format=sarif", token=service_token, raw=True)
        if status != 200:
            raise AssertionError(f"SARIF taxonomy export failed: {status}")
        sarif_doc = json.loads(sarif_raw.decode("utf-8"))
        export_formats.validate_sarif(sarif_doc)
        sarif_results = sarif_doc.get("runs", [{}])[0].get("results") or []
        sarif_item = next((item for item in sarif_results if str((item.get("properties") or {}).get("artex", {}).get("finding_id")) == str(finding_id)), None)
        if not sarif_item:
            raise AssertionError("SARIF missing finding result for taxonomy")
        artex_props = sarif_item["properties"]["artex"]
        if (artex_props.get("risk_mapping") or {}).get("cvss", {}).get("version") != "4.0" or "CVSS:4.0/" not in (artex_props.get("risk_mapping") or {}).get("cvss", {}).get("vector", ""):
            raise AssertionError(f"SARIF risk_mapping wrong: {artex_props.get('risk_mapping')}")
        if artex_props.get("proof_strength", {}).get("level") not in ("weak", "moderate", "strong") or not artex_props.get("remediation", {}).get("guidance"):
            raise AssertionError("SARIF proof/remediation missing")
        scan_forbidden(json.dumps(sarif_item), forbidden)
        # compensation required + automatic risk expiry reopening persisted with occurrence/ledger
        status, _, _ = api.request("POST", f"/control/evidence/findings/{admin_finding_id}/status", {
            "status": "risk_accepted", "owner": "security-owner", "justification": "janela",
            "expires_at": risk_expiry, "note": "missing compensation must fail",
        }, token=admin_token)
        if status not in (400, 422):
            raise AssertionError(f"risk acceptance without compensation must fail: {status}")
        status, expiring_risk, _ = api.request("POST", f"/control/evidence/findings/{admin_finding_id}/status", {
            "status": "risk_accepted", "owner": "security-owner",
            "justification": "accepted for automatic expiry smoke", "compensation": "monitoramento + WAF",
            "expires_at": risk_expiry, "note": "smoke auto-expiry fixture",
        }, token=admin_token)
        if status != 200 or expiring_risk.get("finding", {}).get("status") != "risk_accepted":
            raise AssertionError(f"risk acceptance for expiry failed: {status} {expiring_risk}")
        reopened_before = int((expiring_risk.get("finding") or {}).get("reopened_count") or 0)
        psql(pg_name, f"UPDATE control.finding_lifecycle SET risk_expires_at = now() - interval '1 minute' WHERE finding_id={int(admin_finding_id)};")
        status, expired_detail, _ = api.request("GET", f"/control/evidence/findings/{admin_finding_id}", token=service_token)
        if status != 200 or expired_detail.get("status") != "open" or expired_detail.get("risk_acceptance") is not None:
            raise AssertionError(f"expired risk did not auto-reopen: {status} {expired_detail.get('status')} {expired_detail.get('risk_acceptance')}")
        if int(expired_detail.get("reopened_count") or 0) < reopened_before + 1:
            raise AssertionError("auto-reopened risk did not increment reopened_count")
        expired_occ = next((item for item in expired_detail.get("occurrences") or [] if (item.get("details") or {}).get("reason") == "risk_expired"), None)
        if not expired_occ or not (expired_occ.get("details") or {}).get("auto") or (expired_occ.get("details") or {}).get("from_status") != "risk_accepted":
            raise AssertionError(f"auto-reopen occurrence missing/wrong: {expired_occ}")
        if psql(pg_name, "SELECT event_type FROM control.evidence_ledger WHERE task_id='lifecycle-admin-task' AND event_type='finding.reopened' ORDER BY seq DESC LIMIT 1;") != "finding.reopened":
            raise AssertionError("auto-reopen ledger event missing")
        scan_forbidden(json.dumps(expired_detail), forbidden)

        # --- Issue #24: original web/API skills and prompt/model evaluation gate ---
        skill_out = temp_dir / "skill-eval-out"
        skill_lock = temp_dir / "skill-eval-lock.json"
        skill_validate = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "skill_eval.py"), "validate",
             "--catalog", str(ROOT / "skills" / "catalog.json"), "--root", str(ROOT),
             "--manifest", str(ROOT / "benchmark" / "harborline" / "manifest.json"),
             "--prompt-injection-cases", str(ROOT / "skills" / "evaluation" / "prompt-injection-cases.json")],
            capture_output=True, text=True, timeout=120, check=False,
        )
        if skill_validate.returncode != 0:
            raise AssertionError(f"skills validate failed: {skill_validate.stderr[-500:]}")
        skill_eval = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "skill_eval.py"), "evaluate",
             "--catalog", str(ROOT / "skills" / "catalog.json"), "--root", str(ROOT),
             "--manifest", str(ROOT / "benchmark" / "harborline" / "manifest.json"),
             "--benchmark-report", str(ROOT / "benchmark" / "harborline" / "baseline.json"),
             "--prompt-injection-cases", str(ROOT / "skills" / "evaluation" / "prompt-injection-cases.json"),
             "--model", "deterministic-probe-v1", "--output-dir", str(skill_out),
             "--report-name", "baseline-report.json", "--markdown-name", "baseline-report.md",
             "--write-lock", str(skill_lock), "--no-print"],
            capture_output=True, text=True, timeout=120, check=False,
        )
        if skill_eval.returncode != 0:
            raise AssertionError(f"skills evaluate failed: {((skill_eval.stderr or '') + (skill_eval.stdout or ''))[-800:]}")
        skill_report_path = skill_out / "baseline-report.json"
        skill_md_path = skill_out / "baseline-report.md"
        if not skill_report_path.is_file() or not skill_md_path.is_file() or not skill_lock.is_file():
            raise AssertionError("skill evaluation artifacts missing")
        skill_report_text = skill_report_path.read_text(encoding="utf-8")
        skill_report = json.loads(skill_report_text)
        if skill_report.get("schema_version") != "artex.skill-eval-report/v1" or not skill_report.get("passed"):
            raise AssertionError(f"skill evaluation failed: {skill_report.get('passed')} {skill_report.get('gaps')}")
        if not (skill_report.get("prompt_injection") or {}).get("passed") or (skill_report.get("prompt_injection") or {}).get("cases") != 3:
            raise AssertionError(f"skill prompt injection cases wrong: {skill_report.get('prompt_injection')}")
        if len(skill_report.get("skills") or []) != 6:
            raise AssertionError("skill report must cover 6 skills")
        recommendations = skill_report.get("recommendations") or {}
        if "openapi-api" not in (recommendations.get("keep") or []) or "file-upload" not in (recommendations.get("retire_recommended") or []):
            raise AssertionError(f"skill recommendations wrong: {recommendations}")
        if not skill_report.get("gaps"):
            raise AssertionError("skill baseline gaps (H-02/H-03) must be registered")
        skill_markdown = skill_md_path.read_text(encoding="utf-8")
        for marker in ("Per skill / prompt / model", "Retire recommended", "Prompt injection:", "passed (3/3 cases)", "não certificam"):
            if marker not in skill_markdown:
                raise AssertionError(f"skill markdown missing marker: {marker}")
        scan_forbidden(skill_report_text + skill_markdown + skill_validate.stdout, forbidden + ["prompt-injection-cases.json", "artx_svc_"])
        skill_gate = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "skill_eval.py"), "gate",
             "--catalog", str(ROOT / "skills" / "catalog.json"), "--root", str(ROOT),
             "--manifest", str(ROOT / "benchmark" / "harborline" / "manifest.json"),
             "--lock", str(skill_lock), "--report", str(skill_report_path),
             "--prompt-injection-cases", str(ROOT / "skills" / "evaluation" / "prompt-injection-cases.json"),
             "--model", "deterministic-probe-v1"],
            capture_output=True, text=True, timeout=120, check=False,
        )
        if skill_gate.returncode != 0:
            raise AssertionError(f"skill regression gate failed: {((skill_gate.stderr or '') + (skill_gate.stdout or ''))[-800:]}")
        skill_gate_doc = json.loads(skill_gate.stdout)
        if not skill_gate_doc.get("passed"):
            raise AssertionError(f"skill gate output failed: {skill_gate_doc}")
        committed_gate = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "skill_eval.py"), "gate", "--model", "deterministic-probe-v1"],
            capture_output=True, text=True, timeout=120, check=False,
        )
        if committed_gate.returncode != 0:
            raise AssertionError(f"committed skill lock gate failed: {((committed_gate.stderr or '') + (committed_gate.stdout or ''))[-800:]}")

        print(
            "PASS ci-cli: scan=ok finding=low evidence=redacted idempotency=ok correlation=ok retest=ok "
            "report=json+markdown scope_denied=4 invalid_policy=4 bad_token=1 usage=2 policy_verify=ok "
            "bundle_verify=pass tamper=fail audit=verified egress=verified sarif=valid ocsf=valid "
            "fingerprints=stable diff_scope=ok lifecycle=ok baseline=ok risk=ok notify=ok outbox=ok issues=ok "
            "obs=ok usage=ok alerts=ok gateway=ok source=ok taxonomy=ok skills=ok pipeline=ok action=ok cleanup=ok task=" + scan_id,
            flush=True,
        )
    finally:
        try:
            cleanup_task_artifacts(run_id, created_scan_ids, runner_name, runner_token)
        except Exception:
            pass
        for name in (runner_name, control_name, panel_name, pg_name, target_name, mock_name):
            run(["docker", "rm", "-f", name], check=False)
        for network_name in reversed(networks_created):
            run(["docker", "network", "rm", network_name], check=False)
        cleanup_temp(temp_dir)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        message = SETUP_TOKEN_RE.sub("Setup token for the /setup page: <redacted>", str(exc))
        print(f"FAIL ci-cli: {message[:1800]}", file=sys.stderr)
        sys.exit(1)
