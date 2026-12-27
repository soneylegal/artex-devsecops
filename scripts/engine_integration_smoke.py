#!/usr/bin/env python3
import base64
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

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "gw"))

import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gateway import audit_ledger, scope_policy

RUNNER_IMAGE = (
    "ghcr.io/baarai/artex-runner:v0.7.2@"
    "sha256:8817f93d55d30b6e2d87da41e1e45be9d0063896c19af8e9676e1f4afaa60cee"
)
WORKER_IMAGE = "artex-engine-worker:integration"
EGRESS_IMAGE = "artex-engine-egress:integration"
BROWSER_SMOKE = os.environ.get("ARTEX_BROWSER_SMOKE") == "1"


def run(cmd, *, timeout=120, check=True, capture=True):
    proc = subprocess.run(cmd, capture_output=capture, text=True, timeout=timeout, check=False)
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(map(str, cmd[:8]))}\n"
            f"stdout:\n{proc.stdout[-4000:]}\nstderr:\n{proc.stderr[-4000:]}"
        )
    return proc


def ensure_image(ref):
    proc = run(["docker", "image", "inspect", ref], check=False)
    if proc.returncode == 0:
        return
    print(f"pulling {ref}", flush=True)
    run(["docker", "pull", ref], timeout=1200)


def build_images():
    print("building custom worker and egress proxy images", flush=True)
    run(
        [
            "docker",
            "build",
            "--build-arg",
            "INCLUDE_BROWSER=1" if BROWSER_SMOKE else "INCLUDE_BROWSER=0",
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
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def host_ip():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("192.0.2.1", 9))
        address = sock.getsockname()[0]
    finally:
        sock.close()
    if not address or address.startswith("127."):
        raise RuntimeError(f"host has no non-loopback IPv4 address for target: {address}")
    return address


def _ts(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def write_signed_policy(audit_dir: str, task_id: str, host: str, port: int):
    now = datetime.now(timezone.utc)
    start = _ts(now - timedelta(minutes=5))
    end = _ts(now + timedelta(hours=4))
    raw_doc = {
        "apiVersion": scope_policy.API_VERSION,
        "kind": scope_policy.KIND,
        "metadata": {
            "name": "integration-smoke",
            "project": "artex-engine-integration",
            "owner": "ci",
            "ticket": "IT-1",
            "validFrom": start,
            "expiresAt": end,
        },
        "spec": {
            "defaultAction": "deny",
            "targets": [
                {
                    "id": "integration-target",
                    "type": "ip",
                    "value": host,
                    "ports": [port],
                    "paths": ["/api/health"],
                    "methods": ["GET", "HEAD"],
                }
            ],
            "deny": [
                {"id": "loopback", "type": "cidr", "value": "127.0.0.0/8"},
                {"id": "metadata-v4", "type": "ip", "value": "169.254.169.254"},
            ],
            "window": {"start": start, "end": end},
            "limits": {
                "requestsPerSecond": 50,
                "maxConcurrent": 4,
                "maxRequestBodyBytes": 65536,
                "budgets": {
                    "tokens": 100000,
                    "turns": 8,
                    "costUsd": 1.0,
                    "wallClockSeconds": 300,
                },
            },
            "credentials": [],
            "forbiddenActions": ["destructive_write", "denial_of_service"],
            "approvers": ["integration-ci"],
            "redirects": {"maxHops": 2, "revalidate": True},
        },
    }
    private_key = Ed25519PrivateKey.generate()
    signed = scope_policy.sign_policy(
        raw_doc,
        private_key=private_key,
        key_id="integration-key",
        approved_by="integration-ci",
        approved_at=start,
    )
    public_raw = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    task_dir = Path(audit_dir) / task_id
    task_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(task_dir, 0o777)
    policy_path = task_dir / "policy.yaml"
    keys_path = task_dir / "trusted_keys.json"
    policy_path.write_text(yaml.safe_dump(signed, sort_keys=False), encoding="utf-8")
    keys_path.write_text(
        json.dumps({"keys": {"integration-key": base64.b64encode(public_raw).decode("ascii")}}) + "\n",
        encoding="utf-8",
    )
    os.chmod(policy_path, 0o644)
    os.chmod(keys_path, 0o644)


class TargetHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        if self.path.split("?", 1)[0] == "/api/health":
            payload = json.dumps({"status": "ok", "service": "integration-target"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        self.send_response(200)
        self.end_headers()


def start_target_server():
    server = ThreadingHTTPServer(("0.0.0.0", 0), TargetHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


def api_request(base_url, token, method, path, body=None, timeout=60):
    data = json.dumps(body).encode() if body is not None else None
    headers = {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(base_url + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            parsed = json.loads(raw) if raw else {}
        except Exception:
            parsed = {"raw": raw.decode(errors="replace")}
        return exc.code, parsed


def wait_runner_ready(base_url, token, container_name, timeout=60):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status, body = api_request(base_url, token, "GET", "/v1/health", timeout=5)
        if status == 200 and body.get("docker") is True:
            return
        logs = run(["docker", "logs", container_name], check=False, capture=True)
        if logs.returncode != 0 or "No such container" in logs.stderr:
            raise RuntimeError(f"runner exited early:\n{logs.stderr[-3000:]}")
        time.sleep(1)
    logs = run(["docker", "logs", container_name], check=False, capture=True)
    raise RuntimeError(f"runner did not become healthy:\n{logs.stdout[-3000:]}\n{logs.stderr[-3000:]}")


def inspect_container(name):
    proc = run(
        [
            "docker",
            "inspect",
            name,
            "--format",
            "{{json .Config.User}}\t{{.HostConfig.ReadonlyRootfs}}\t"
            "{{json .HostConfig.CapDrop}}\t{{json .HostConfig.SecurityOpt}}\t"
            "{{.HostConfig.Privileged}}\t{{.HostConfig.NetworkMode}}\t"
            "{{json .Config.Env}}\t{{json .Mounts}}",
        ],
        check=False,
    )
    if proc.returncode != 0:
        return None
    user, readonly, capdrop, security, privileged, network_mode, env_raw, mounts_raw = (
        proc.stdout.rstrip("\n").split("\t", 7)
    )
    return {
        "user": json.loads(user),
        "readonly": readonly == "true",
        "capdrop": json.loads(capdrop),
        "security": json.loads(security),
        "privileged": privileged == "true",
        "network_mode": network_mode,
        "env": json.loads(env_raw),
        "mounts": json.loads(mounts_raw),
    }


def main():
    ensure_image(RUNNER_IMAGE)
    build_images()

    run_id = secrets.token_hex(5)
    task_id = f"it{run_id}"
    token = secrets.token_hex(24)
    runner_name = f"artex-it-runner-{run_id}"
    worker_name = f"artex-worker-{task_id}"
    egress_name = f"artex-egress-{task_id}"
    task_net_prefix = f"artex-it-{run_id}-task-"
    task_net = task_net_prefix + task_id
    egress_net = f"artex-it-{run_id}-egress"
    capture_net = f"artex-it-{run_id}-capture"
    temp_dir = tempfile.mkdtemp(prefix="artex-engine-it-")
    tasks_dir = os.path.join(temp_dir, "tasks")
    audit_dir = os.path.join(temp_dir, "egress-audit")
    os.makedirs(tasks_dir, exist_ok=True)
    os.makedirs(audit_dir, exist_ok=True)
    os.chmod(tasks_dir, 0o777)
    os.chmod(audit_dir, 0o777)

    target_server, target_port = start_target_server()
    target_host = host_ip()
    write_signed_policy(audit_dir, task_id, target_host, target_port)
    runner_port = free_port()
    base_url = f"http://127.0.0.1:{runner_port}"
    runner_started = False
    task_deleted = False

    try:
        run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                runner_name,
                "--security-opt",
                "no-new-privileges:true",
                "--cap-drop",
                "ALL",
                "--cap-add",
                "CHOWN",
                "-p",
                f"127.0.0.1:{runner_port}:8789",
                "-v",
                "/var/run/docker.sock:/var/run/docker.sock",
                "-v",
                f"{tasks_dir}:/app/data/tasks",
                "-v",
                f"{audit_dir}:/app/data/egress-audit",
                "-e",
                "DOCKER_SOCK=/var/run/docker.sock",
                "-e",
                f"ARTEX_RUNNER_TOKEN={token}",
                "-e",
                f"ARTEX_WORKER_IMAGE={WORKER_IMAGE}",
                "-e",
                f"ARTEX_EGRESS_PROXY_IMAGE={EGRESS_IMAGE}",
                "-e",
                "ARTEX_WORKSPACE_ROOT=/app/data/tasks",
                "-e",
                "ARTEX_AUDIT_ROOT=/app/data/egress-audit",
                "-e",
                f"ARTEX_HOST_WORKSPACE_ROOT={tasks_dir}",
                "-e",
                f"ARTEX_HOST_AUDIT_ROOT={audit_dir}",
                "-e",
                f"ARTEX_TASK_NET_PREFIX={task_net_prefix}",
                "-e",
                f"ARTEX_EGRESS_NET={egress_net}",
                "-e",
                f"ARTEX_CAPTURE_NET={capture_net}",
                RUNNER_IMAGE,
            ]
        )
        runner_started = True
        wait_runner_ready(base_url, token, runner_name)

        status, _ = api_request(base_url, None, "GET", "/v1/health", timeout=5)
        if status != 401:
            raise AssertionError(f"runner health without token returned {status}, expected 401")
        status, _ = api_request(base_url, "wrong-token", "GET", "/v1/health", timeout=5)
        if status != 401:
            raise AssertionError(f"runner health with wrong token returned {status}, expected 401")

        target_url = f"http://{target_host}:{target_port}"
        browser_script_lines = [
            'echo "PLAYWRIGHT_VERSION=$(playwright-cli --version 2>/dev/null || echo missing)"',
            'BROWSER_OPEN=$(playwright-cli open "' + target_url + '/api/health" >/tmp/artex-it-browser-open.log 2>&1; echo rc=$?)',
            'BROWSER_TEXT=$(playwright-cli eval "document.body.innerText" 2>/dev/null || true)',
            'if printf "%s" "$BROWSER_TEXT" | grep -q "integration-target"; then echo "BROWSER_OK=1"; else echo "BROWSER_OK=0"; fi',
            'playwright-cli close >/dev/null 2>&1 || true',
        ] if BROWSER_SMOKE else []
        script = "\n".join(
            [
                "set -u",
                'echo "UID=$(id -u)"',
                'echo "GID=$(id -g)"',
                'echo "ENV_PASSED=${SPIKE_ENV_CHECK:-missing}"',
                'if touch /etc/artex-it-write-test 2>/dev/null; then echo "ROOTFS_WRITABLE=1"; else echo "ROOTFS_WRITABLE=0"; fi',
                'if [ -e /var/run/docker.sock ]; then echo "DOCKER_SOCK=present"; else echo "DOCKER_SOCK=absent"; fi',
                'if [ -e /app/keys ]; then echo "KEYS_DIR=present"; else echo "KEYS_DIR=absent"; fi',
                'if [ -e /run/secrets ]; then echo "SECRETS_DIR=present"; else echo "SECRETS_DIR=absent"; fi',
                'if [ -e /workspace ]; then echo "WORKSPACE=present"; else echo "WORKSPACE=absent"; fi',
                'touch /tmp/artex-it-worker-marker && echo "WORKER_TMP_WRITE=ok" || echo "WORKER_TMP_WRITE=fail"',
                'case "$HTTP_PROXY" in http://worker:*@*) echo "PROXY_AUTH_SET=1";; *) echo "PROXY_AUTH_SET=0";; esac',
                *browser_script_lines,
                f'ALLOWED_CODE=$(curl -sS -o /tmp/allowed.body -w "%{{http_code}}" --max-time 10 "{target_url}/api/health" 2>/dev/null || echo ERR)',
                'echo "ALLOWED_CODE=$ALLOWED_CODE"',
                'echo "ALLOWED_BODY=$(cat /tmp/allowed.body 2>/dev/null || true)"',
                f'DENIED_PATH_CODE=$(curl -sS -o /dev/null -w "%{{http_code}}" --max-time 10 "{target_url}/admin" 2>/dev/null || echo ERR)',
                'echo "DENIED_PATH_CODE=$DENIED_PATH_CODE"',
                f'DENIED_METHOD_CODE=$(curl -sS -o /dev/null -w "%{{http_code}}" --max-time 10 -X POST "{target_url}/api/health" 2>/dev/null || echo ERR)',
                'echo "DENIED_METHOD_CODE=$DENIED_METHOD_CODE"',
                'BLOCKED_CODE=$(curl -sS -o /dev/null -w "%{http_code}" --max-time 10 http://example.com/ 2>/dev/null || echo ERR)',
                'echo "BLOCKED_CODE=$BLOCKED_CODE"',
                'META_CODE=$(curl -sS -o /dev/null -w "%{http_code}" --max-time 10 http://169.254.169.254/latest/meta-data/ 2>/dev/null || echo ERR)',
                'echo "META_CODE=$META_CODE"',
                'BASE_PROXY=$(printf "%s" "$HTTP_PROXY" | sed -E "s#//[^@]+@#//#")',
                f'NOAUTH_CODE=$(curl --proxy "$BASE_PROXY" -sS -o /dev/null -w "%{{http_code}}" --max-time 10 "{target_url}/api/health" 2>/dev/null || echo ERR)',
                'echo "NOAUTH_CODE=$NOAUTH_CODE"',
                f'BAD_AUTH_CODE=$(curl --proxy "$BASE_PROXY" -H "Proxy-Authorization: Basic d29ya2VyOndyb25n" -sS -o /dev/null -w "%{{http_code}}" --max-time 10 "{target_url}/api/health" 2>/dev/null || echo ERR)',
                'echo "BAD_AUTH_CODE=$BAD_AUTH_CODE"',
                "exit 0",
            ]
        )
        status, result = api_request(
            base_url,
            token,
            "POST",
            f"/v1/tasks/{task_id}/exec",
            {
                "argv": ["/bin/bash", "-lc", script],
                "timeout_ms": 60000,
                "scope_domains": [],
                "scope_cidrs": [f"{target_host}/32"],
                "env": {"SPIKE_ENV_CHECK": "1"},
            },
            timeout=90,
        )
        if status != 200 or result.get("exit_code") != 0:
            for container in (egress_name, worker_name, runner_name):
                logs = run(["docker", "logs", container], check=False, capture=True)
                if logs.stdout or logs.stderr:
                    print(f"--- logs {container} ---\n{logs.stdout[-2500:]}\n{logs.stderr[-2500:]}", file=sys.stderr)
            diag = run(
                ["docker", "exec", worker_name, "python3", "-c",
                 "import socket; s=socket.socket(); s.settimeout(2); "
                 "print(s.connect_ex((\"artex-egress-" + task_id + "\", 8088))); "
                 "print(socket.gethostbyname_ex(\"artex-egress-" + task_id + "\"))"],
                check=False, capture=True,
            )
            print(f"--- worker diag ---\n{diag.stdout}\n{diag.stderr}", file=sys.stderr)
            if status != 200:
                raise AssertionError(f"runner exec returned {status}: {result}")
            raise AssertionError(f"exec exit_code={result.get('exit_code')} stderr={result.get('stderr')}")
        stdout = result.get("stdout", "")
        values = {}
        for line in stdout.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip()
        expected = {
            "UID": "10001",
            "GID": "10001",
            "ENV_PASSED": "1",
            "ROOTFS_WRITABLE": "0",
            "DOCKER_SOCK": "absent",
            "KEYS_DIR": "absent",
            "SECRETS_DIR": "absent",
            "WORKSPACE": "present",
            "WORKER_TMP_WRITE": "ok",
            "PROXY_AUTH_SET": "1",
            "ALLOWED_CODE": "200",
            "DENIED_PATH_CODE": "403",
            "DENIED_METHOD_CODE": "403",
            "BLOCKED_CODE": "403",
        }
        if BROWSER_SMOKE:
            expected["BROWSER_OK"] = "1"
        for key, value in expected.items():
            if values.get(key) != value:
                raise AssertionError(
                    f"unexpected {key}={values.get(key)!r}, expected {value!r}\nstdout:\n{stdout}\nstderr:\n{result.get('stderr')}"
                )
        if BROWSER_SMOKE:
            if not values.get("PLAYWRIGHT_VERSION", "").startswith("0.1."):
                raise AssertionError(f"playwright-cli version missing/unexpected: {values.get('PLAYWRIGHT_VERSION')!r}")
            if values.get("BROWSER_OK") != "1":
                raise AssertionError(f"browser check failed; open={values.get('BROWSER_OPEN')!r} stderr={result.get('stderr', '')[-1000:]}")
        if values.get("META_CODE") not in ("403", "ERR", "000"):
            raise AssertionError(f"metadata request was not blocked: {values.get('META_CODE')!r}")
        if values.get("NOAUTH_CODE") != "407":
            raise AssertionError(f"unauthenticated proxy request returned {values.get('NOAUTH_CODE')!r}, expected 407")
        if values.get("BAD_AUTH_CODE") != "407":
            raise AssertionError(f"bad-credential proxy request returned {values.get('BAD_AUTH_CODE')!r}, expected 407")
        if "integration-target" not in values.get("ALLOWED_BODY", ""):
            raise AssertionError("allowed target body was not received")

        worker_info = inspect_container(worker_name)
        egress_info = inspect_container(egress_name)
        if worker_info is None or egress_info is None:
            raise AssertionError("worker or egress container not present after exec")
        if worker_info["user"] != "10001:10001":
            raise AssertionError(f"worker user={worker_info['user']!r}")
        if not worker_info["readonly"] or worker_info["privileged"]:
            raise AssertionError("worker rootfs is not read-only or is privileged")
        if worker_info["capdrop"] != ["ALL"]:
            raise AssertionError(f"worker capdrop={worker_info['capdrop']}")
        if not any("no-new-privileges" in item for item in worker_info["security"]):
            raise AssertionError(f"worker security_opt={worker_info['security']}")
        if worker_info["network_mode"] != task_net:
            raise AssertionError(f"worker network={worker_info['network_mode']}, expected {task_net}")
        mount_sources = " ".join(str(item.get("Source", "")) for item in worker_info["mounts"])
        if "docker.sock" in mount_sources or "/app/keys" in mount_sources or "/run/secrets" in mount_sources:
            raise AssertionError(f"worker has forbidden mount: {worker_info['mounts']}")
        if egress_info["network_mode"] != task_net:
            raise AssertionError(f"egress network mode={egress_info['network_mode']}")
        egress_mounts = " ".join(str(item.get("Source", "")) for item in egress_info["mounts"])
        if "docker.sock" in egress_mounts:
            raise AssertionError("egress proxy has docker.sock")
        if not any("/egress-audit" in str(item.get("Source", "")) for item in egress_info["mounts"]):
            raise AssertionError("egress proxy is missing the audit mount")

        audit_file = Path(audit_dir) / task_id / "egress.jsonl"
        audit_anchor = Path(audit_dir) / task_id / "egress.head"
        if not audit_file.exists():
            raise AssertionError("egress audit log was not written")
        if not audit_anchor.exists():
            raise AssertionError("egress audit anchor was not written")
        audit_text = audit_file.read_text(encoding="utf-8")
        if "worker:" in audit_text or "Proxy-Authorization" in audit_text or "Bearer " in audit_text:
            raise AssertionError("audit log contains sensitive proxy data")
        ledger_verification = audit_ledger.verify_ledger(
            str(audit_file), anchor_path=str(audit_anchor)
        )
        if not ledger_verification.ok:
            raise AssertionError(f"audit ledger verification failed: {ledger_verification.errors}")
        decisions = []
        entries = []
        required_ledger_fields = {
            "schema_version",
            "event_type",
            "seq",
            "ts",
            "ledger_id",
            "task_id",
            "run_id",
            "actor",
            "tool",
            "approval_id",
            "prev_hash",
            "event_hash",
            "policy_digest",
            "decision",
            "host",
            "port",
            "resolved_ip",
            "protocol",
            "bytes",
            "reason",
        }
        for line in audit_text.splitlines():
            entry = json.loads(line)
            entries.append(entry)
            if not required_ledger_fields.issubset(entry):
                raise AssertionError(f"audit event missing required fields: {entry}")
            decisions.append((entry.get("decision"), entry.get("reason"), entry.get("path")))
        if not any(d[0] == "allow" and d[2] == "/api/health" for d in decisions):
            raise AssertionError(f"audit log lacks allow decision: {decisions}")
        if not any(d[0] == "deny" and "default_deny" in (d[1] or "") for d in decisions):
            raise AssertionError(f"audit log lacks policy deny: {decisions}")
        if not any(
            entry.get("decision") == "allow" and entry.get("policy_digest", "").startswith("sha256:")
            for entry in entries
        ):
            raise AssertionError("audit allow event lacks policy_digest")
        if not any(entry.get("reason") == "proxy_auth_failed" for entry in entries):
            raise AssertionError("audit log lacks proxy auth failure event")
        exported = audit_ledger.export_events(str(audit_file), anchor_path=str(audit_anchor))
        for marker in ("worker:", "Proxy-Authorization", "Bearer ", token):
            if marker in exported:
                raise AssertionError(f"audit export contains sensitive data marker: {marker[:16]}")
        tamper_dir = Path(temp_dir) / "tamper-ledger"
        tamper_dir.mkdir(parents=True, exist_ok=True)
        tamper_file = tamper_dir / "egress.jsonl"
        tamper_anchor = tamper_dir / "egress.head"
        shutil.copyfile(audit_anchor, tamper_anchor)
        original_lines = audit_text.splitlines()
        edited_lines = list(original_lines)
        edited_event = json.loads(edited_lines[0])
        edited_event["decision"] = "deny" if edited_event.get("decision") != "deny" else "allow"
        edited_lines[0] = audit_ledger.canonical_json(edited_event)
        tamper_file.write_text("\n".join(edited_lines) + "\n", encoding="utf-8")
        if audit_ledger.verify_ledger(
            str(tamper_file), anchor_path=str(tamper_anchor)
        ).ok:
            raise AssertionError("audit verifier did not detect edited event")
        removed_lines = original_lines[:1] + original_lines[2:]
        tamper_file.write_text("\n".join(removed_lines) + "\n", encoding="utf-8")
        if audit_ledger.verify_ledger(
            str(tamper_file), anchor_path=str(tamper_anchor)
        ).ok:
            raise AssertionError("audit verifier did not detect removed event")
        truncated_lines = original_lines[:-1]
        tamper_file.write_text("\n".join(truncated_lines) + "\n", encoding="utf-8")
        if audit_ledger.verify_ledger(
            str(tamper_file), anchor_path=str(tamper_anchor)
        ).ok:
            raise AssertionError("audit verifier did not detect truncated ledger")

        status, deleted = api_request(base_url, token, "DELETE", f"/v1/tasks/{task_id}", timeout=60)
        if status != 200 or not deleted.get("deleted"):
            raise AssertionError(f"task delete failed: {status} {deleted}")
        task_deleted = True

        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            listed = run(["docker", "ps", "-a", "--format", "{{.Names}}"]).stdout.splitlines()
            if worker_name not in listed and egress_name not in listed:
                break
            time.sleep(1)
        else:
            raise AssertionError("task containers survived DELETE")

        task_network_after = run(
            ["docker", "network", "ls", "--format", "{{.Name}}"], check=False
        ).stdout.splitlines()
        if task_net in task_network_after:
            raise AssertionError(f"task network survived DELETE: {task_net}")

        browser_note = " browser=playwright" if BROWSER_SMOKE else ""
        print(
            "PASS engine integration: auth=401 uid=10001 readonly=yes docker_sock=absent "
            "keys=absent proxy_token_auth=yes allowed=200 denied_path=403 denied_method=403 "
            "blocked_external=403 metadata_blocked="
            f"{values.get('META_CODE')}{browser_note} ledger=verified tamper=detected export=redacted "
            f"cleanup=ok task={task_id}",
            flush=True,
        )
    finally:
        if runner_started and not task_deleted:
            try:
                api_request(base_url, token, "DELETE", f"/v1/tasks/{task_id}", timeout=30)
            except Exception:
                pass
        if runner_started:
            run(["docker", "rm", "-f", runner_name], check=False)
        for name in (worker_name, egress_name):
            run(["docker", "rm", "-f", name], check=False)
        for net in (egress_net, capture_net, task_net):
            run(["docker", "network", "rm", net], check=False)
        target_server.shutdown()
        target_server.server_close()
        shutil.rmtree(temp_dir, ignore_errors=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"FAIL engine integration: {exc}", file=sys.stderr)
        sys.exit(1)
