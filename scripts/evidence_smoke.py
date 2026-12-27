#!/usr/bin/env python3
import base64
import hashlib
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
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "gw"))

import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gateway import evidence_bundle, scope_policy

PANEL_IMAGE = (
    "ghcr.io/baarai/artex:v0.7.2@"
    "sha256:0ce5e399e215a98cc071cca93f26eeb44fbcf2636aad65e6566e7b35770e3dae"
)
POSTGRES_IMAGE = (
    "postgres:16-alpine@"
    "sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d"
)
CONTROL_IMAGE = "artex-engine-control:evidence-it"
SETUP_TOKEN_RE = re.compile(r"Setup token for the /setup page:\s*([0-9a-f]{32})")


def run(cmd, *, timeout=120, check=True, input_text=None):
    proc = subprocess.run(cmd, input=input_text, capture_output=True, text=True, timeout=timeout, check=False)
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


def build_control_image():
    print("building evidence smoke images", flush=True)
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


def _ts(value):
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def write_signed_policy(audit_dir, task_id):
    now = datetime.now(timezone.utc)
    start = _ts(now - timedelta(minutes=5))
    end = _ts(now + timedelta(hours=2))
    raw = {
        "apiVersion": scope_policy.API_VERSION,
        "kind": scope_policy.KIND,
        "metadata": {
            "name": "evidence-smoke",
            "project": "evidence-project",
            "owner": "ci",
            "ticket": "EV-1",
            "validFrom": start,
            "expiresAt": end,
        },
        "spec": {
            "defaultAction": "deny",
            "targets": [
                {"id": "evidence-target", "type": "ip", "value": "192.0.2.10", "ports": [13000], "paths": ["/api/health"], "methods": ["GET", "HEAD"]}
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
                "budgets": {"tokens": 100000, "turns": 8, "costUsd": 1.0, "wallClockSeconds": 300},
            },
            "credentials": [],
            "forbiddenActions": ["destructive_write", "denial_of_service"],
            "approvers": ["evidence-ci"],
            "redirects": {"maxHops": 2, "revalidate": True},
        },
    }
    key = Ed25519PrivateKey.generate()
    signed = scope_policy.sign_policy(raw, private_key=key, key_id="evidence-key", approved_by="evidence-ci", approved_at=start)
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    task_dir = Path(audit_dir) / task_id
    task_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(task_dir, 0o777)
    policy_path = task_dir / "policy.yaml"
    policy_path.write_text(yaml.safe_dump(signed, sort_keys=False), encoding="utf-8")
    (task_dir / "trusted_keys.json").write_text(
        json.dumps({"keys": {"evidence-key": base64.b64encode(pub).decode("ascii")}}) + "\n", encoding="utf-8"
    )
    os.chmod(policy_path, 0o644)
    os.chmod(task_dir / "trusted_keys.json", 0o644)
    digest = signed["approval"]["digest"]
    return hashlib.sha256(policy_path.read_bytes()).hexdigest(), digest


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
            response_headers = {name.lower(): value for name, value in response.getheaders()}
            if raw:
                return response.status, response_headers, data
            text = data.decode("utf-8", errors="replace")
            try:
                parsed = json.loads(text) if text else None
            except json.JSONDecodeError:
                parsed = None
            return response.status, parsed, text
        finally:
            conn.close()


def wait_container_ready(name, markers, timeout=90):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        running = run(["docker", "inspect", "--format", "{{.State.Running}}", name], check=False)
        if running.returncode == 0 and running.stdout.strip() != "true":
            logs = sanitize(run(["docker", "logs", name], check=False).stdout or "", markers)
            raise AssertionError(f"container {name} exited: {logs[-1500:]}")
        time.sleep(0.5)
        return
    raise AssertionError(f"container {name} not ready")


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
            raise AssertionError(f"panel exited: {logs[-1500:]}")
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


def rewrite_zip_entries(source_path, target_path, *, replace=None, remove=None, extra=None):
    replace = replace or {}
    remove = set(remove or [])
    extra = extra or {}
    with zipfile.ZipFile(source_path, "r") as source, zipfile.ZipFile(target_path, "w", zipfile.ZIP_DEFLATED) as dest:
        for name in source.namelist():
            if name in remove:
                continue
            dest.writestr(name, replace.get(name, source.read(name)))
        for name, data in extra.items():
            dest.writestr(name, data)


def main():
    ensure_image(POSTGRES_IMAGE)
    ensure_image(PANEL_IMAGE)
    build_control_image()
    run_id = secrets.token_hex(5)
    network = f"artex-evidence-it-{run_id}-net"
    pg_name = f"artex-evidence-it-{run_id}-pg"
    panel_name = f"artex-evidence-it-{run_id}-panel"
    control_name = f"artex-evidence-it-{run_id}-control"
    data_volume = f"artex-evidence-it-{run_id}-data"
    keys_volume = f"artex-evidence-it-{run_id}-keys"
    control_volume = f"artex-evidence-it-{run_id}-control"
    api_port = free_port()
    api = Api(api_port)
    task_id = f"ev{run_id}"
    task_bad = f"eb{run_id}"
    postgres_password = secrets.token_urlsafe(24)
    runner_token = secrets.token_urlsafe(24)
    admin_password = secrets.token_urlsafe(24)
    passwords = {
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
    for name, value in passwords.items():
        markers[f"password_{name}"] = value
    sessions = {}
    temp_dir = tempfile.mkdtemp(prefix="artex-evidence-it-")
    audit_dir = os.path.join(temp_dir, "egress-audit")
    evidence_dir = os.path.join(temp_dir, "evidence")
    os.makedirs(audit_dir, exist_ok=True)
    os.makedirs(evidence_dir, exist_ok=True)
    os.chmod(audit_dir, 0o777)
    os.chmod(evidence_dir, 0o777)
    network_created = False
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
                "-e", "ARTEX_SANDBOX=required", "-e", "ARTEX_RUNNER_URL=http://127.0.0.1:1",
                "-e", f"ARTEX_RUNNER_TOKEN={runner_token}", "-e", "ARTEX_UPDATE_CHECK=0", PANEL_IMAGE,
            ]
        )
        setup_token = wait_panel(panel_name, markers)
        markers["setup_token"] = setup_token
        run(
            [
                "docker", "run", "-d", "--name", control_name, "--network", network, "--network-alias", "control",
                "-p", f"127.0.0.1:{api_port}:8787", "--user", "0:0", "--read-only",
                "--cap-drop", "ALL", "--cap-add", "DAC_OVERRIDE", "--security-opt", "no-new-privileges:true",
                "--tmpfs", "/tmp",
                "-v", f"{keys_volume}:/app/keys:ro", "-v", f"{control_volume}:/app/control",
                "-v", f"{evidence_dir}:/evidence",
                "-v", f"{audit_dir}:/app/egress-audit",
                "-e", "ARTEX_PG_HOST=postgres", "-e", "ARTEX_PG_PORT=5432", "-e", "ARTEX_PG_USER=artex",
                "-e", f"ARTEX_PG_PASSWORD={postgres_password}", "-e", "ARTEX_PG_DBNAME=artex", "-e", "ARTEX_PG_SSLMODE=disable",
                "-e", "ARTEX_CONTROL_LISTEN=0.0.0.0:8787", "-e", "ARTEX_CONTROL_UPSTREAM=http://panel:8787",
                "-e", "ARTEX_PANEL_JWT_KEY=/app/keys/jwt.key", "-e", "ARTEX_CONTROL_LEDGER_PATH=/app/control/audit/control.jsonl",
                "-e", "ARTEX_CONTROL_ANCHOR_PATH=/app/control/audit/control.head", "-e", "ARTEX_CONTROL_BOOTSTRAP_ADMIN=ARTEX",
                "-e", "ARTEX_CONTROL_EGRESS_AUDIT_DIR=/app/egress-audit",
                "-e", "ARTEX_CONTROL_EVIDENCE_DIR=/evidence",
                "-e", "ARTEX_EVIDENCE_RETENTION_DAYS=90", CONTROL_IMAGE,
            ]
        )
        wait_http(api, "/control/health", name="control", timeout=60)
        status, parsed, _ = api.request("POST", "/api/auth/init", {"password": admin_password, "setup_token": setup_token})
        if status != 200:
            raise AssertionError(f"setup failed: {status}")
        status, parsed, _ = api.request("POST", "/api/auth/login", {"username": "ARTEX", "password": admin_password})
        if status != 200 or not parsed or not parsed.get("token"):
            raise AssertionError("admin login failed")
        admin = parsed["token"]
        sessions["admin"] = admin
        markers["admin_session"] = admin
        for name, role in (("operator", "operator"), ("approver", "approver"), ("auditor", "auditor")):
            status, parsed, _ = api.request(
                "POST", "/control/users", {"username": f"{name}-user", "password": passwords[name], "role": role}, token=admin
            )
            if status != 201:
                raise AssertionError(f"create {name} failed: {status}")
            status, parsed, _ = api.request("POST", "/api/auth/login", {"username": f"{name}-user", "password": passwords[name]})
            if status != 200 or not parsed or not parsed.get("token"):
                raise AssertionError(f"login {name} failed")
            sessions[name] = parsed["token"]
            markers[f"session_{name}"] = parsed["token"]
        operator = sessions["operator"]
        approver = sessions["approver"]
        auditor = sessions["auditor"]

        def control(method, path, body=None, token=admin):
            return api.request(method, path, body=body, token=token)

        policy_sha, scope_digest = write_signed_policy(audit_dir, task_id)
        write_signed_policy(audit_dir, task_bad)
        (Path(audit_dir) / task_id / "egress.head").write_text(
            json.dumps({"seq": 2, "event_hash": "a" * 64, "task_id": task_id, "ledger_id": task_id}) + "\n", encoding="utf-8"
        )

        prompt_secret = "prompt token=SECRET_PROMPT"
        status, execution, _ = control(
            "POST",
            "/control/evidence/executions",
            {
                "task_id": task_id,
                "run_ids": ["run-1", "run-2"],
                "provider": "openai",
                "model": "deepseek-flash",
                "prompt": prompt_secret,
                "tool_versions": {"curl": "8.10.1", "python": "3.12", "nmap": "7.95"},
            },
            token=operator,
        )
        if status != 201 or not execution:
            raise AssertionError(f"register execution failed: {status} {execution}")
        manifest = execution["manifest"]
        if (
            manifest["engine"]["commit"] != "1418228fc374b9df6bcb2fa1dded695571bf7ceb"
            or manifest["images"]["panel"] != PANEL_IMAGE
            or manifest["prompt_hash"] != evidence_bundle.sha256_digest(prompt_secret.encode())
            or manifest["policy_sha256"] != "sha256:" + policy_sha
            or manifest["scope_digest"] != scope_digest
            or manifest["tool_versions"].get("curl") != "8.10.1"
        ):
            raise AssertionError(f"execution manifest fields wrong: {manifest}")
        if prompt_secret in json.dumps(execution) or "SECRET_PROMPT" in json.dumps(execution):
            raise AssertionError("raw prompt leaked in execution response")
        status, _, _ = control(
            "POST",
            "/control/evidence/executions",
            {
                "task_id": task_id,
                "run_ids": ["run-3"],
                "provider": "openai",
                "model": "deepseek-flash",
                "prompt": "other prompt",
                "scope_digest": "sha256:" + "f" * 64,
                "tool_versions": {"curl": "8.10.1"},
            },
            token=operator,
        )
        if status != 400:
            raise AssertionError(f"mismatched scope_digest was accepted: {status}")

        status, finding, _ = control(
            "POST",
            "/control/evidence/findings",
            {
                "task_id": task_id,
                "title": "Synthetic auth bypass token=SECRET_TITLE",
                "severity": "high",
                "description": "finding description Authorization: Bearer SECRET_DESC",
            },
            token=operator,
        )
        if status != 201 or not finding:
            raise AssertionError(f"create finding failed: {status} {finding}")
        finding_id = finding["id"]
        if "SECRET_TITLE" in json.dumps(finding) or "SECRET_DESC" in json.dumps(finding):
            raise AssertionError("secret leaked in finding metadata")
        request_text = (
            "GET /api/health?token=SECRET_QUERY HTTP/1.1\r\n"
            "Host: 192.0.2.10:13000\r\n"
            "Authorization: Bearer SECRET_REQ\r\n"
            "Cookie: session=SECRET_COOKIE\r\n"
            "\r\n"
        )
        response_text = (
            "HTTP/1.1 200 OK\r\n"
            "Set-Cookie: sid=SECRET_RESP\r\n"
            "Content-Type: application/json\r\n"
            "\r\n"
            '{"token":"SECRET_BODY","ok":true}'
        )
        status, evidence, _ = control(
            "POST",
            f"/control/evidence/findings/{finding_id}/evidence",
            {
                "role": "proof",
                "request": request_text,
                "response": response_text,
                "quotes": ["Authorization: Bearer SECRET_QUOTE", "normal quote"],
                "verification_status": "verified",
                "verification_note": "reproduced password=SECRET_NOTE",
            },
            token=operator,
        )
        if status != 201 or not evidence:
            raise AssertionError(f"add evidence failed: {status} {evidence}")
        if evidence["finding_version"] != 2 or not evidence["redacted"]:
            raise AssertionError(f"evidence version/redaction wrong: {evidence}")
        if not evidence.get("request_redaction_applied") or not evidence.get("response_redaction_applied"):
            raise AssertionError(f"redaction not applied: {evidence}")
        if any(marker in json.dumps(evidence) for marker in ("SECRET_REQ", "SECRET_RESP", "SECRET_QUERY", "SECRET_COOKIE", "SECRET_BODY", "SECRET_QUOTE", "SECRET_NOTE")):
            raise AssertionError(f"secret leaked in evidence metadata: {evidence}")
        evidence_id = evidence["id"]
        status, _, _ = control("POST", f"/control/evidence/findings/{finding_id}/verify", {"verification_status": "verified", "note": "ok"}, token=operator)
        if status != 403:
            raise AssertionError(f"operator verify returned {status}, expected 403")
        status, verified, _ = control(
            "POST", f"/control/evidence/findings/{finding_id}/verify",
            {"verification_status": "verified", "note": "confirmed token=SECRET_VERIFY"}, token=approver,
        )
        if status != 200 or verified.get("verification_status") != "verified" or verified.get("version") != 3:
            raise AssertionError(f"approver verify failed: {status} {verified}")
        if "SECRET_VERIFY" in json.dumps(verified):
            raise AssertionError("verification note secret leaked")
        status, detail, _ = control("GET", f"/control/evidence/findings/{finding_id}", token=auditor)
        if status != 200 or len(detail.get("versions", [])) != 3 or detail.get("version") != 3:
            raise AssertionError(f"finding detail/versions wrong: {status} {detail}")

        # Unverified finding blocks bundle export.
        status, _, _ = control(
            "POST",
            "/control/evidence/executions",
            {
                "task_id": task_bad,
                "run_ids": ["run-bad"],
                "provider": "openai",
                "model": "deepseek-flash",
                "prompt": "bad task prompt",
                "tool_versions": {"curl": "8.10.1"},
            },
            token=operator,
        )
        if status != 201:
            raise AssertionError(f"bad task execution failed: {status}")
        status, bad_finding, _ = control(
            "POST", "/control/evidence/findings",
            {"task_id": task_bad, "title": "Unverified finding", "severity": "low"}, token=operator,
        )
        if status != 201:
            raise AssertionError("bad task finding failed")
        status, _, _ = control("GET", f"/control/evidence/bundle?task_id={task_bad}", token=auditor)
        if status != 409:
            raise AssertionError(f"unverified finding bundle returned {status}, expected 409")
        status, _, _ = control(
            "POST", f"/control/evidence/findings/{bad_finding['id']}/verify",
            {"verification_status": "verified", "note": "no evidence"}, token=approver,
        )
        if status != 400:
            raise AssertionError(f"verified finding without evidence returned {status}")
        status, bad_evidence, _ = control(
            "POST", f"/control/evidence/findings/{bad_finding['id']}/evidence",
            {
                "role": "proof",
                "request": "GET /?token=SECRET_OLD HTTP/1.1\r\nHost: x\r\n\r\n",
                "response": "HTTP/1.1 200 OK\r\n\r\nold secret body SECRET_OLD_BODY",
                "quotes": ["old quote"],
                "verification_status": "unverified",
            },
            token=operator,
        )
        if status != 201:
            raise AssertionError(f"bad task evidence failed: {status}")

        # Export bundle via control CLI.
        bundle_path = Path(temp_dir) / "evidence-bundle.zip"
        cli = [
            sys.executable,
            str(REPO_ROOT / "scripts" / "control_plane_cli.py"),
            "evidence-bundle",
            "--url",
            f"http://127.0.0.1:{api_port}",
            "--token",
            admin,
            "--task-id",
            task_id,
            "--output",
            str(bundle_path),
        ]
        proc = run(cli, timeout=120)
        cli_info = json.loads(proc.stdout)
        if not bundle_path.is_file() or cli_info.get("bytes") != bundle_path.stat().st_size:
            raise AssertionError(f"CLI bundle output wrong: {cli_info}")
        bundle_sha = cli_info["sha256"].removeprefix("sha256:")
        with zipfile.ZipFile(bundle_path, "r") as archive:
            names = archive.namelist()
            bundle_manifest = json.loads(archive.read("manifest.json"))
            for name in names:
                data = archive.read(name).decode("latin1")
                for marker in ("SECRET_TITLE", "SECRET_DESC", "SECRET_REQ", "SECRET_RESP", "SECRET_QUERY", "SECRET_COOKIE", "SECRET_BODY", "SECRET_QUOTE", "SECRET_NOTE", "SECRET_VERIFY", "SECRET_PROMPT", prompt_secret):
                    if marker in data:
                        raise AssertionError(f"secret {marker} leaked in bundle entry {name}")
        if (
            bundle_manifest["executions"][0]["prompt_hash"] != evidence_bundle.sha256_digest(prompt_secret.encode())
            or bundle_manifest["executions"][0]["policy_sha256"] != "sha256:" + policy_sha
            or bundle_manifest["executions"][0]["scope_digest"] != scope_digest
            or bundle_manifest["artifacts"]["egress_ledger_head"]["seq"] != 2
        ):
            raise AssertionError(f"bundle manifest execution fields wrong: {bundle_manifest['executions']}")
        verify_script = str(REPO_ROOT / "scripts" / "evidence_verify.py")
        proc = run([sys.executable, verify_script, str(bundle_path), "--json"], timeout=60)
        verify_result = json.loads(proc.stdout)
        if verify_result["outcome"] != "pass" or verify_result["findings_checked"] != 1 or verify_result["evidence_checked"] != 1:
            raise AssertionError(f"offline verifier failed: {verify_result}")
        run([sys.executable, verify_script, str(bundle_path), "--sha256", bundle_sha], timeout=60)
        pin_bad = run([sys.executable, verify_script, str(bundle_path), "--sha256", "0" * 64], timeout=60, check=False)
        if pin_bad.returncode != 1:
            raise AssertionError("wrong pin did not fail verifier")

        # Tamper, missing file and extra file must fail offline verification.
        tampered = Path(temp_dir) / "tampered.zip"
        request_path = f"evidence/{finding_id}/{evidence_id}/request.bin"
        response_path = f"evidence/{finding_id}/{evidence_id}/response.bin"
        with zipfile.ZipFile(bundle_path, "r") as archive:
            original_response = archive.read(response_path)
        rewrite_zip_entries(bundle_path, tampered, replace={response_path: original_response + b"tampered"})
        proc = run([sys.executable, verify_script, str(tampered)], timeout=60, check=False)
        if proc.returncode != 1 or "fail" not in proc.stdout:
            raise AssertionError(f"tampered bundle did not fail: {proc.returncode} {proc.stdout}")
        missing = Path(temp_dir) / "missing.zip"
        rewrite_zip_entries(bundle_path, missing, remove=[request_path])
        proc = run([sys.executable, verify_script, str(missing)], timeout=60, check=False)
        if proc.returncode != 1:
            raise AssertionError(f"missing-file bundle did not fail: {proc.returncode}\n{proc.stdout}")
        extra = Path(temp_dir) / "extra.zip"
        rewrite_zip_entries(bundle_path, extra, extra={"evil.txt": b"extra"})
        proc = run([sys.executable, verify_script, str(extra)], timeout=60, check=False)
        if proc.returncode != 1:
            raise AssertionError(f"extra-file bundle did not fail: {proc.returncode}\n{proc.stdout}")

        # Retention/GC: dry-run then delete old finding/evidence/blob, keep ledger + append gc event.
        def count_blobs():
            proc = run(
                [
                    "docker", "exec", control_name, "python3", "-c",
                    "import pathlib; print(sum(1 for p in pathlib.Path('/evidence').rglob('*') if p.is_file()))",
                ],
                timeout=30,
            )
            return int(proc.stdout.strip())

        blobs_before = count_blobs()
        if blobs_before != 4:
            raise AssertionError(f"expected 4 evidence blobs before gc, got {blobs_before}")
        psql(pg_name, f"UPDATE control.evidence_findings SET created_at=now()-interval '200 days' WHERE task_id='{task_bad}';")
        status, dry, _ = control("POST", "/control/evidence/gc", {"retention_days": 90, "dry_run": True, "task_id": task_bad}, token=admin)
        if status != 200 or dry.get("findings_deleted") != 1 or dry.get("evidence_deleted") != 1:
            raise AssertionError(f"gc dry-run wrong: {status} {dry}")
        if psql(pg_name, f"SELECT count(*) FROM control.evidence_findings WHERE task_id='{task_bad}';") != "1":
            raise AssertionError("gc dry-run deleted rows")
        status, gc_result, _ = control("POST", "/control/evidence/gc", {"retention_days": 90, "task_id": task_bad}, token=admin)
        if status != 200 or gc_result.get("findings_deleted") != 1 or gc_result.get("blobs_deleted", 0) < 1:
            raise AssertionError(f"gc failed: {status} {gc_result}")
        if psql(pg_name, f"SELECT count(*) FROM control.evidence_findings WHERE task_id='{task_bad}';") != "0":
            raise AssertionError("gc did not delete old finding")
        if psql(pg_name, f"SELECT count(*) FROM control.evidence_ledger WHERE task_id='{task_bad}' AND event_type='evidence.gc';") != "1":
            raise AssertionError("gc ledger event missing")
        blobs_after = count_blobs()
        if blobs_after != 2:
            raise AssertionError(f"gc did not remove unreferenced blobs: {blobs_after} remaining")

        # RBAC/audit checks.
        status, _, _ = control("POST", "/control/evidence/gc", {"retention_days": 90, "dry_run": True}, token=auditor)
        if status != 403:
            raise AssertionError(f"auditor gc returned {status}, expected 403")
        status, audit, _ = control("GET", "/control/audit/query?event_type=control_plane_decision&action=evidence.bundle.export", token=admin)
        if status != 200 or not audit.get("events"):
            raise AssertionError("evidence bundle export not audited")
        status, verify_audit, _ = control("GET", "/control/audit/verify", token=admin)
        if status != 200 or not verify_audit.get("ok"):
            raise AssertionError("control audit verification failed")
        status, _, export_bytes = api.request("GET", "/control/audit/export?format=jsonl", token=admin, raw=True)
        export_text = export_bytes.decode("utf-8", errors="replace")
        for label, value in markers.items():
            if value and value in export_text:
                raise AssertionError(f"audit export leaked {label}")

        print(
            "PASS evidence: execution=pinned finding=versioned evidence=redacted verify=human bundle=ok "
            "offline_verifier=pass pin=ok tamper=fail missing=fail extra=fail gc=ok ledger=preserved "
            "audit=verified export_redacted=yes cleanup=ok task=" + task_id,
            flush=True,
        )
    finally:
        for name in (control_name, panel_name, pg_name):
            run(["docker", "rm", "-f", name], check=False)
        run(["docker", "volume", "rm", "-f", data_volume, keys_volume, control_volume], check=False)
        if network_created:
            run(["docker", "network", "rm", network], check=False)
        shutil.rmtree(temp_dir, ignore_errors=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        message = SETUP_TOKEN_RE.sub("Setup token for the /setup page: <redacted>", str(exc))
        print(f"FAIL evidence: {message}", file=sys.stderr)
        sys.exit(1)
