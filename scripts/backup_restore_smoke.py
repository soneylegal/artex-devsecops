#!/usr/bin/env python3
import argparse
import contextlib
import io
import json
import os
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "gw"))
import backup_engine as be  # noqa: E402
import evidence_smoke as es  # noqa: E402
import retention_engine as re_mod  # noqa: E402
from gateway import audit_ledger  # noqa: E402

PANEL_IMAGE = es.PANEL_IMAGE
POSTGRES_IMAGE = es.POSTGRES_IMAGE
CONTROL_IMAGE = "artex-engine-control:backup-it"
PREFIX = "artex-backup-it-"


def _display_cmd(cmd):
    out = []
    redact_next = False
    for item in cmd:
        text = str(item)
        if redact_next:
            out.append("<redacted>")
            redact_next = False
        elif text == "--token":
            out.append(text)
            redact_next = True
        else:
            out.append(text[:300])
    return " ".join(out[:12])


def run(cmd, *, timeout=120, check=True, input_text=None, env=None):
    proc = subprocess.run(cmd, input=input_text, capture_output=True, text=True, timeout=timeout, check=False, env=env)
    if check and proc.returncode != 0:
        raise AssertionError(
            f"command failed ({proc.returncode}): {_display_cmd(cmd)}\n"
            f"stdout:\n{(proc.stdout or '')[-1600:]}\nstderr:\n{(proc.stderr or '')[-1600:]}"
        )
    return proc


def ensure_image(ref):
    if run(["docker", "image", "inspect", ref], check=False).returncode == 0:
        return
    print(f"pulling {ref}", flush=True)
    run(["docker", "pull", ref], timeout=1800)


def build_control():
    print("building backup smoke control image", flush=True)
    run(["docker", "build", "-f", str(ROOT / "engine" / "control" / "Dockerfile"), "-t", CONTROL_IMAGE, str(ROOT)], timeout=900)


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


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
    raise AssertionError(f"postgres container did not become ready: {container}")


def psql(container, sql):
    proc = run(["docker", "exec", container, "psql", "-U", "artex", "-d", "artex", "-Atc", sql], timeout=45)
    return proc.stdout.strip()


def wait_panel_initialized(container, timeout=90):
    deadline = time.monotonic() + timeout
    last = ""
    while time.monotonic() < deadline:
        state = run(["docker", "inspect", "--format", "{{.State.Running}}", container], check=False)
        if state.returncode == 0 and state.stdout.strip() != "true":
            logs = run(["docker", "logs", container], check=False)
            raise AssertionError(f"restored panel exited: {((logs.stdout or '') + (logs.stderr or ''))[-1200:]}")
        proc = run(["docker", "exec", container, "curl", "-fsS", "http://127.0.0.1:8787/api/auth/status"], check=False, timeout=10)
        last = (proc.stdout or proc.stderr or "").strip()[:200]
        if proc.returncode == 0 and '"initialized":true' in (proc.stdout or "").replace(" ", ""):
            return
        time.sleep(0.5)
    logs = run(["docker", "logs", container], check=False)
    raise AssertionError(f"restored panel did not become initialized: {last} logs={((logs.stdout or '') + (logs.stderr or ''))[-1000:]}")


def start_pg(name, network):
    run([
        "docker", "run", "-d", "--name", name, "--network", network, "--network-alias", "postgres",
        "-e", "POSTGRES_USER=artex", "-e", f"POSTGRES_PASSWORD={PG_PASSWORD}", "-e", "POSTGRES_DB=artex",
        POSTGRES_IMAGE,
    ])
    wait_pg(name)


def start_panel(name, network, data_dir, keys_dir, markers):
    run([
        "docker", "run", "-d", "--name", name, "--network", network, "--network-alias", "panel",
        "-v", f"{data_dir}:/app/data", "-v", f"{keys_dir}:/app/keys",
        "-e", "ARTEX_PG_HOST=postgres", "-e", "ARTEX_PG_PORT=5432", "-e", "ARTEX_PG_USER=artex",
        "-e", f"ARTEX_PG_PASSWORD={PG_PASSWORD}", "-e", "ARTEX_PG_DBNAME=artex", "-e", "ARTEX_PG_SSLMODE=disable",
        "-e", "ARTEX_JWT_KEY_DIR=/app/keys", "-e", "ARTEX_TRUSTED_PROXIES=",
        "-e", "ARTEX_LLM_PROVIDER=openai", "-e", "ARTEX_LLM_MODEL=deepseek-flash",
        "-e", "ARTEX_LLM_BASE_URL=http://127.0.0.1:1/v1", "-e", "ARTEX_LLM_PRIVATE_ENDPOINTS=127.0.0.1:1", "-e", "OPENAI_API_KEY=sk-lab-dummy-not-used-by-gateway",
        "-e", "ARTEX_SANDBOX=required", "-e", "ARTEX_RUNNER_URL=http://127.0.0.1:1",
        "-e", f"ARTEX_RUNNER_TOKEN={RUNNER_TOKEN}", "-e", "ARTEX_UPDATE_CHECK=0", PANEL_IMAGE,
    ])


def start_control(name, network, port, keys_dir, control_dir, egress_dir):
    run([
        "docker", "run", "-d", "--name", name, "--network", network, "--network-alias", "control",
        "-p", f"127.0.0.1:{port}:8787", "--user", "0:0", "--read-only",
        "--cap-drop", "ALL", "--cap-add", "DAC_OVERRIDE", "--security-opt", "no-new-privileges:true",
        "--tmpfs", "/tmp",
        "-v", f"{keys_dir}:/app/keys:ro", "-v", f"{control_dir}:/app/control",
        "-v", f"{egress_dir}:/app/egress-audit",
        "-e", "ARTEX_PG_HOST=postgres", "-e", "ARTEX_PG_PORT=5432", "-e", "ARTEX_PG_USER=artex",
        "-e", f"ARTEX_PG_PASSWORD={PG_PASSWORD}", "-e", "ARTEX_PG_DBNAME=artex", "-e", "ARTEX_PG_SSLMODE=disable",
        "-e", "ARTEX_CONTROL_LISTEN=0.0.0.0:8787", "-e", "ARTEX_CONTROL_UPSTREAM=http://panel:8787",
        "-e", "ARTEX_PANEL_JWT_KEY=/app/keys/jwt.key", "-e", "ARTEX_CONTROL_LEDGER_PATH=/app/control/audit/control.jsonl",
        "-e", "ARTEX_CONTROL_ANCHOR_PATH=/app/control/audit/control.head", "-e", "ARTEX_CONTROL_BOOTSTRAP_ADMIN=ARTEX",
        "-e", "ARTEX_CONTROL_EGRESS_AUDIT_DIR=/app/egress-audit",
        "-e", "ARTEX_CONTROL_EVIDENCE_DIR=/app/control/evidence",
        "-e", "ARTEX_EVIDENCE_RETENTION_DAYS=90", CONTROL_IMAGE,
    ])


def create_valid_ledger(audit_root, task_id, when, *, corrupt=False):
    path = audit_root / task_id
    path.mkdir(parents=True)
    sink = io.StringIO()
    with contextlib.redirect_stdout(sink):
        writer = audit_ledger.AuditLedger(str(path / "egress.jsonl"), task_id)
        writer.log(host="192.0.2.10", port=13000, resolved_ip="192.0.2.10", protocol="http", decision="allow", byte_count=13, method="GET", path="/api/health", reason="target")
        writer.close()
    (path / "policy.yaml").write_text("kind: ScopePolicy\n", encoding="utf-8")
    if corrupt:
        text = (path / "egress.jsonl").read_text(encoding="utf-8").replace('"decision":"allow"', '"decision":"deny"')
        (path / "egress.jsonl").write_text(text, encoding="utf-8")
    ts = when.timestamp()
    for item in [path / "egress.jsonl", path / "egress.head", path / "policy.yaml", path]:
        os.utime(item, (ts, ts))
    return path


def set_tree_mtime(path, ts):
    for root, dirs, files in os.walk(path, topdown=False):
        for name in files:
            os.utime(os.path.join(root, name), (ts, ts))
        for name in dirs:
            os.utime(os.path.join(root, name), (ts, ts))
        os.utime(root, (ts, ts))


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


def scan_for_markers(root, markers):
    for path in Path(root).rglob("*"):
        if path.is_file():
            raw = path.read_bytes()
            for marker in markers:
                if marker.encode() in raw:
                    raise AssertionError(f"secret marker leaked in {path.relative_to(root)}")


def cli(args):
    return [sys.executable, str(ROOT / "scripts" / "backup_engine.py")] + args


def main(argv=None):
    global PG_PASSWORD, RUNNER_TOKEN
    parser = argparse.ArgumentParser(description="ARTEX backup/restore/retention real drill")
    parser.add_argument("--report", type=Path, help="write redacted drill report JSON")
    args = parser.parse_args(argv)
    started = time.monotonic()
    ensure_image(POSTGRES_IMAGE)
    ensure_image(PANEL_IMAGE)
    build_control()
    run_id = secrets.token_hex(5)
    network_src = f"{PREFIX}{run_id}-src-net"
    network_restore = f"{PREFIX}{run_id}-restore-net"
    pg_src = f"{PREFIX}{run_id}-pg-src"
    pg_restore = f"{PREFIX}{run_id}-pg-restore"
    panel_src = f"{PREFIX}{run_id}-panel-src"
    control_src = f"{PREFIX}{run_id}-control-src"
    panel_restore = f"{PREFIX}{run_id}-panel-restored"
    control_restore = f"{PREFIX}{run_id}-control-restored"
    PG_PASSWORD = secrets.token_urlsafe(24)
    RUNNER_TOKEN = secrets.token_urlsafe(24)
    admin_password = secrets.token_urlsafe(24)
    temp_dir = Path(tempfile.mkdtemp(prefix=PREFIX))
    source = temp_dir / "source"
    source_engine = source / "engine-data"
    source_data = source_engine / "data"
    source_control = source_engine / "control"
    source_keys = source_engine / "keys"
    source_egress = source_data / "egress-audit"
    source_tasks = source_data / "tasks"
    source_secrets = source / "secrets"
    for path in (source_tasks, source_egress, source_control, source_keys, source_secrets):
        path.mkdir(parents=True)
        os.chmod(path, 0o777)
    (source / ".env").write_text(
        f"POSTGRES_PASSWORD={PG_PASSWORD}\nARTEX_ENGINE_RUNNER_TOKEN={RUNNER_TOKEN}\nSECRET_CONFIG_MARKER=SECRET_ENV_VALUE\n",
        encoding="utf-8",
    )
    os.chmod(source / ".env", 0o644)
    (source_secrets / "deepseek.key").write_text("sk-SECRET_SMOKE_DEEPSEEK\n", encoding="utf-8")
    os.chmod(source_secrets / "deepseek.key", 0o644)
    old_task_dir = source_tasks / "task-old"
    (old_task_dir / "nested").mkdir(parents=True)
    (old_task_dir / "nested" / "artifact.bin").write_text("SECRET_TASK_OLD", encoding="utf-8")
    old_ts = (datetime.now(timezone.utc) - timedelta(days=400)).timestamp()
    set_tree_mtime(old_task_dir, old_ts)
    recent_task_dir = source_tasks / "task-recent"
    recent_task_dir.mkdir(parents=True)
    (recent_task_dir / "artifact.bin").write_text("SECRET_TASK_NEW", encoding="utf-8")
    audit_old = create_valid_ledger(source_egress, "audit-old", datetime.now(timezone.utc) - timedelta(days=400))
    audit_invalid = create_valid_ledger(source_egress, "audit-invalid", datetime.now(timezone.utc) - timedelta(days=400), corrupt=True)
    audit_recent = create_valid_ledger(source_egress, "audit-recent", datetime.now(timezone.utc))
    masters = temp_dir / "masters"
    backups = temp_dir / "backups"
    tampered_root = temp_dir / "tampered"
    restored = temp_dir / "restored"
    reports = temp_dir / "reports"
    network_src_created = network_restore_created = False
    markers = {
        "pg_password": PG_PASSWORD,
        "runner_token": RUNNER_TOKEN,
        "admin_password": admin_password,
        "profile_secret": "SECRET_PROFILE_API_KEY",
        "env_marker": "SECRET_ENV_VALUE",
        "deepseek": "sk-SECRET_SMOKE_DEEPSEEK",
        "task_old": "SECRET_TASK_OLD",
        "task_new": "SECRET_TASK_NEW",
    }
    checks = {}
    drill_report = {}
    try:
        run(["docker", "network", "create", network_src])
        network_src_created = True
        start_pg(pg_src, network_src)
        start_panel(panel_src, network_src, source_data, source_keys, markers)
        setup_token = es.wait_panel(panel_src, markers)
        markers["setup_token"] = setup_token
        src_port = es.free_port()
        src_api = es.Api(src_port)
        start_control(control_src, network_src, src_port, source_keys, source_control, source_egress)
        es.wait_http(src_api, "/control/health", name="source control", timeout=60)
        status, parsed, _ = src_api.request("POST", "/api/auth/init", {"password": admin_password, "setup_token": setup_token})
        if status != 200:
            raise AssertionError(f"source setup failed: {status}")
        status, parsed, _ = src_api.request("POST", "/api/auth/login", {"username": "ARTEX", "password": admin_password})
        if status != 200 or not parsed or not parsed.get("token"):
            raise AssertionError("source admin login failed")
        src_admin = parsed["token"]
        markers["src_admin_token"] = src_admin
        status, profile, profile_text = src_api.request(
            "POST", "/api/llm/profiles",
            {"name": "backup-it-profile", "format": "openai", "model": "deepseek-flash", "base_url": "http://127.0.0.1:1/v1", "api_key": "SECRET_PROFILE_API_KEY", "streaming": True},
            token=src_admin,
        )
        if status not in (200, 201) or "SECRET_PROFILE_API_KEY" in (profile_text or ""):
            raise AssertionError(f"source encrypted profile creation failed: {status}")
        ciphertext = psql(pg_src, "SELECT api_key FROM public.llm_profiles WHERE name='backup-it-profile' ORDER BY id DESC LIMIT 1;")
        if not ciphertext.startswith("enc:v1:") or "SECRET_PROFILE_API_KEY" in ciphertext:
            raise AssertionError("source profile secret is not encrypted in database")
        psql(pg_src, "INSERT INTO public.server_logs(created_at, level, tag, text) VALUES (now()-interval '100 days','info','backup-it','SECRET_OLD_LOG');")
        psql(pg_src, "INSERT INTO public.server_logs(created_at, level, tag, text) VALUES (now(),'info','backup-it','SECRET_NEW_LOG');")

        task_id = f"bk{run_id}"
        gc_task = f"bg{run_id}"
        policy_sha, scope_digest = es.write_signed_policy(str(source_egress), task_id)
        es.write_signed_policy(str(source_egress), gc_task)
        status, execution, _ = src_api.request(
            "POST", "/control/evidence/executions",
            {"task_id": task_id, "run_ids": ["run-1"], "provider": "openai", "model": "deepseek-flash",
             "prompt": "backup smoke prompt secret", "tool_versions": {"curl": "8.10.1", "python": "3.12"}},
            token=src_admin,
        )
        if status != 201:
            raise AssertionError(f"source execution registration failed: {status} {execution}")
        status, finding, _ = src_api.request(
            "POST", "/control/evidence/findings",
            {"task_id": task_id, "title": "Backup restore finding", "severity": "high", "description": "finding for restore drill"},
            token=src_admin,
        )
        if status != 201:
            raise AssertionError(f"source finding creation failed: {status}")
        finding_id = finding["id"]
        status, evidence, _ = src_api.request(
            "POST", f"/control/evidence/findings/{finding_id}/evidence",
            {"role": "proof", "request": "GET /api/health HTTP/1.1\r\nHost: target\r\nAuthorization: Bearer SECRET_REQ\r\n\r\n",
             "response": "HTTP/1.1 200 OK\r\n\r\n{\"ok\":true}", "quotes": ["normal quote"],
             "verification_status": "verified", "verification_note": "reproduced"},
            token=src_admin,
        )
        if status != 201:
            raise AssertionError(f"source evidence creation failed: {status}")
        status, verified, _ = src_api.request(
            "POST", f"/control/evidence/findings/{finding_id}/verify",
            {"verification_status": "verified", "note": "confirmed"}, token=src_admin,
        )
        if status != 200 or verified.get("verification_status") != "verified":
            raise AssertionError(f"source finding verification failed: {status}")
        status, _, _ = src_api.request(
            "POST", "/control/evidence/executions",
            {"task_id": gc_task, "run_ids": ["run-gc"], "provider": "openai", "model": "deepseek-flash",
             "prompt": "gc task", "tool_versions": {"curl": "8.10.1"}},
            token=src_admin,
        )
        if status != 201:
            raise AssertionError(f"gc execution registration failed: {status}")
        status, gc_finding, _ = src_api.request(
            "POST", "/control/evidence/findings",
            {"task_id": gc_task, "title": "Old finding", "severity": "low"}, token=src_admin,
        )
        if status != 201:
            raise AssertionError("gc finding creation failed")
        status, _, _ = src_api.request(
            "POST", f"/control/evidence/findings/{gc_finding['id']}/evidence",
            {"role": "proof", "request": "GET / HTTP/1.1\r\n\r\n", "response": "HTTP/1.1 200 OK\r\n\r\nold",
             "quotes": [], "verification_status": "unverified"},
            token=src_admin,
        )
        if status != 201:
            raise AssertionError("gc evidence creation failed")
        psql(pg_src, f"UPDATE control.evidence_findings SET created_at=now()-interval '200 days' WHERE task_id='{gc_task}';")
        pre_bundle = temp_dir / "pre-bundle.zip"
        proc = run([sys.executable, str(ROOT / "scripts" / "control_plane_cli.py"), "evidence-bundle",
                    "--url", f"http://127.0.0.1:{src_port}", "--token", src_admin, "--task-id", task_id,
                    "--output", str(pre_bundle)], timeout=120)
        pre_verify = run([sys.executable, str(ROOT / "scripts" / "evidence_verify.py"), str(pre_bundle), "--json"], timeout=60)
        if json.loads(pre_verify.stdout).get("outcome") != "pass":
            raise AssertionError("pre-backup bundle failed offline verification")

        run(["docker", "stop", panel_src, control_src], timeout=120)
        init_result = json.loads(run(cli(["init-keys", "--output-dir", str(masters)])).stdout)
        data_key_file = Path(init_result["data_key"])
        keys_key_file = Path(init_result["keys_key"])
        backup_args = [
            "backup", "--output-dir", str(backups), "--engine-data-dir", str(source_engine),
            "--env-file", str(source / ".env"), "--secrets-dir", str(source_secrets),
            "--repo-root", str(source), "--data-key-file", str(data_key_file),
            "--keys-key-file", str(keys_key_file), "--db-container", pg_src, "--live",
        ]
        first = json.loads(run(cli(backup_args), timeout=300).stdout)
        time.sleep(1.1)
        second = json.loads(run(cli(backup_args), timeout=300).stdout)
        newest_id = second["backup_id"]
        newest_dir = backups / newest_id
        first_id = first["backup_id"]
        if newest_id == first_id:
            raise AssertionError("backup ids collided")
        verified = json.loads(run(cli(["verify", "--backup-dir", str(newest_dir), "--data-key-file", str(data_key_file), "--keys-key-file", str(keys_key_file)])).stdout)
        if not verified.get("ok"):
            raise AssertionError("backup verification failed")
        prune_dry = json.loads(run(cli(["prune", "--output-dir", str(backups), "--keep", "1", "--dry-run", "--data-key-file", str(data_key_file), "--keys-key-file", str(keys_key_file)])).stdout)
        if prune_dry["pruned"] != [first_id] or not (backups / first_id).exists():
            raise AssertionError(f"prune dry-run wrong: {prune_dry}")
        scanned_markers = [PG_PASSWORD, RUNNER_TOKEN, admin_password, "SECRET_PROFILE_API_KEY", "SECRET_ENV_VALUE", "sk-SECRET_SMOKE_DEEPSEEK", "SECRET_TASK_OLD", "SECRET_TASK_NEW"]
        scan_for_markers(newest_dir, scanned_markers)
        if list(newest_dir.glob("*.key")):
            raise AssertionError("master key file present inside backup")
        tampered = tampered_root / "tampered" / newest_id
        tampered.parent.mkdir(parents=True)
        shutil.copytree(newest_dir, tampered)
        raw = bytearray((tampered / "db.dump.enc").read_bytes())
        raw[-1] ^= 1
        (tampered / "db.dump.enc").write_bytes(raw)
        if run(cli(["verify", "--backup-dir", str(tampered), "--data-key-file", str(data_key_file), "--keys-key-file", str(keys_key_file)]), check=False).returncode == 0:
            raise AssertionError("tampered backup verified")
        missing = tampered_root / "missing" / newest_id
        missing.parent.mkdir(parents=True)
        shutil.copytree(newest_dir, missing)
        (missing / "files.tar.enc").unlink()
        if run(cli(["verify", "--backup-dir", str(missing), "--data-key-file", str(data_key_file), "--keys-key-file", str(keys_key_file)]), check=False).returncode == 0:
            raise AssertionError("missing-artifact backup verified")
        wrong_key = temp_dir / "wrong.key"
        be.write_private_file(wrong_key, os.urandom(32), 0o600)
        if run(cli(["verify", "--backup-dir", str(newest_dir), "--data-key-file", str(wrong_key), "--keys-key-file", str(keys_key_file)]), check=False).returncode == 0:
            raise AssertionError("wrong-key backup verified")
        run(cli(["prune", "--output-dir", str(backups), "--keep", "1", "--data-key-file", str(data_key_file), "--keys-key-file", str(keys_key_file)]))
        if (backups / first_id).exists() or not newest_dir.exists():
            raise AssertionError("prune apply did not rotate backups")
        checks["encrypted_separate_keys"] = True
        checks["verify_and_tamper_fail"] = True
        checks["prune_rotation"] = True

        # Restore into completely new containers/directories/network/port.
        run(["docker", "network", "create", network_restore])
        network_restore_created = True
        start_pg(pg_restore, network_restore)
        run(cli(["restore-db", "--backup-dir", str(newest_dir), "--db-container", pg_restore, "--data-key-file", str(data_key_file), "--keys-key-file", str(keys_key_file)]), timeout=300)
        restored_files = json.loads(run(cli(["restore-files", "--backup-dir", str(newest_dir), "--target-root", str(restored), "--data-key-file", str(data_key_file), "--keys-key-file", str(keys_key_file)]), timeout=300).stdout)
        if not restored_files.get("restored"):
            raise AssertionError("restore-files did not report success")
        restored_engine = restored / "engine-data"
        restored_data = restored_engine / "data"
        restored_control = restored_engine / "control"
        restored_keys = restored_engine / "keys"
        restored_egress = restored_data / "egress-audit"
        if stat.S_IMODE(restored_keys.stat().st_mode) != 0o700 or stat.S_IMODE((restored_keys / "jwt.key").stat().st_mode) != 0o600:
            raise AssertionError("restored key modes are wrong")
        if stat.S_IMODE((restored / ".env").stat().st_mode) != 0o600:
            raise AssertionError("restored .env mode is wrong")
        if "SECRET_ENV_VALUE" not in (restored / ".env").read_text(encoding="utf-8"):
            raise AssertionError("config backup did not restore .env")
        if (restored / "secrets" / "deepseek.key").read_text(encoding="utf-8") != "sk-SECRET_SMOKE_DEEPSEEK\n":
            raise AssertionError("config backup did not restore deepseek key")
        be.normalize_engine_data_ownership(restored)
        start_panel(panel_restore, network_restore, restored_data, restored_keys, markers)
        wait_panel_initialized(panel_restore)
        restore_port = es.free_port()
        restore_api = es.Api(restore_port)
        start_control(control_restore, network_restore, restore_port, restored_keys, restored_control, restored_egress)
        es.wait_http(restore_api, "/control/health", name="restored control", timeout=60)
        status, parsed, _ = restore_api.request("POST", "/api/auth/login", {"username": "ARTEX", "password": admin_password})
        if status != 200 or not parsed or not parsed.get("token"):
            raise AssertionError("restored admin login failed (JWT key/database mismatch)")
        restored_admin = parsed["token"]
        markers["restored_admin_token"] = restored_admin
        status, _, profiles_text = restore_api.request("GET", "/api/llm/profiles", token=restored_admin)
        if status != 200 or "SECRET_PROFILE_API_KEY" in (profiles_text or ""):
            raise AssertionError(f"restored panel profile listing failed: {status}")
        profile_count = psql(pg_restore, "SELECT count(*) FROM public.llm_profiles WHERE name='backup-it-profile' AND api_key LIKE 'enc:v1:%';")
        if profile_count != "1":
            raise AssertionError("restored encrypted profile missing")
        status, detail, _ = restore_api.request("GET", f"/control/evidence/findings/{finding_id}", token=restored_admin)
        if status != 200 or detail.get("verification_status") != "verified" or len(detail.get("versions", [])) != 3:
            raise AssertionError(f"restored evidence finding wrong: {status} {detail}")
        status, audit_verify, _ = restore_api.request("GET", "/control/audit/verify", token=restored_admin)
        if status != 200 or not audit_verify.get("ok"):
            raise AssertionError("restored control audit ledger verification failed")
        restored_bundle = temp_dir / "restored-bundle.zip"
        run([sys.executable, str(ROOT / "scripts" / "control_plane_cli.py"), "evidence-bundle",
             "--url", f"http://127.0.0.1:{restore_port}", "--token", restored_admin, "--task-id", task_id,
             "--output", str(restored_bundle)], timeout=120)
        restored_verify = json.loads(run([sys.executable, str(ROOT / "scripts" / "evidence_verify.py"), str(restored_bundle), "--json"], timeout=60).stdout)
        if restored_verify.get("outcome") != "pass":
            raise AssertionError("restored evidence bundle failed offline verification")
        checks["clean_restore_login_secret"] = True
        checks["restored_evidence_bundle"] = True
        checks["restored_audit_ledger"] = True

        # Retention dry-run/apply on restored environment.
        retention_base = [
            sys.executable, str(ROOT / "scripts" / "retention_engine.py"),
            "--engine-data-dir", str(restored_engine), "--postgres-container", pg_restore,
            "--control-url", f"http://127.0.0.1:{restore_port}", "--token", restored_admin,
            "--report-dir", str(reports), "--log-days", "30", "--task-days", "30",
            "--audit-days", "365", "--evidence-days", "90",
        ]
        dry_proc = run(retention_base, timeout=180)
        dry_report = json.loads(dry_proc.stdout)
        if not dry_report.get("dry_run"):
            raise AssertionError("retention dry-run mutated mode")
        dry_tasks = dry_report["categories"]["tasks"]
        dry_audit = dry_report["categories"]["audit"]
        dry_logs = dry_report["categories"]["logs"]
        dry_evidence = dry_report["categories"]["evidence"]
        if "task-old" not in [item["task_id"] for item in dry_tasks.get("eligible", [])]:
            raise AssertionError(f"old task not eligible: {dry_tasks}")
        if "audit-old" not in [item["task_id"] for item in dry_audit.get("eligible", [])]:
            raise AssertionError(f"old audit not eligible: {dry_audit}")
        if not dry_audit.get("invalid") or dry_logs.get("eligible", 0) < 1 or dry_evidence.get("findings_deleted", 0) < 1:
            raise AssertionError(f"retention dry-run wrong: {dry_report}")
        if not old_task_dir.exists() or not audit_old.exists():
            raise AssertionError("retention dry-run deleted source-like files")
        if not (restored_data / "tasks" / "task-old").exists() or not (restored_egress / "audit-old").exists():
            raise AssertionError("retention dry-run deleted restored files")
        apply_proc = run(retention_base + ["--apply"], timeout=180)
        applied = json.loads(apply_proc.stdout)
        if applied.get("dry_run"):
            raise AssertionError("retention apply reported dry-run")
        if (restored_data / "tasks" / "task-old").exists() or not (restored_data / "tasks" / "task-recent").exists():
            raise AssertionError("task retention apply wrong")
        if (restored_egress / "audit-old").exists() or not (restored_egress / "audit-invalid").exists() or not (restored_egress / "audit-recent").exists():
            raise AssertionError("audit retention apply wrong")
        old_logs = psql(pg_restore, "SELECT count(*) FROM public.server_logs WHERE tag='backup-it' AND text='SECRET_OLD_LOG';")
        new_logs = psql(pg_restore, "SELECT count(*) FROM public.server_logs WHERE tag='backup-it' AND text='SECRET_NEW_LOG';")
        if old_logs != "0" or new_logs != "1":
            raise AssertionError(f"log retention apply wrong: old={old_logs} new={new_logs}")
        old_finding_count = psql(pg_restore, f"SELECT count(*) FROM control.evidence_findings WHERE task_id='{gc_task}';")
        main_finding_count = psql(pg_restore, f"SELECT count(*) FROM control.evidence_findings WHERE task_id='{task_id}';")
        gc_ledger = psql(pg_restore, f"SELECT count(*) FROM control.evidence_ledger WHERE task_id='{gc_task}' AND event_type='evidence.gc';")
        if old_finding_count != "0" or main_finding_count != "1" or gc_ledger != "1":
            raise AssertionError(f"evidence retention apply wrong: old={old_finding_count} main={main_finding_count} gc={gc_ledger}")
        report_files = sorted(reports.glob("purge-*.json"))
        if len(report_files) < 2:
            raise AssertionError("retention reports missing")
        for report_file in report_files:
            if stat.S_IMODE(report_file.stat().st_mode) != 0o600:
                raise AssertionError("retention report mode is not 0600")
            scan_for_markers(report_file.parent, scanned_markers)
        post_bundle = temp_dir / "post-bundle.zip"
        run([sys.executable, str(ROOT / "scripts" / "control_plane_cli.py"), "evidence-bundle",
             "--url", f"http://127.0.0.1:{restore_port}", "--token", restored_admin, "--task-id", task_id,
             "--output", str(post_bundle)], timeout=120)
        if json.loads(run([sys.executable, str(ROOT / "scripts" / "evidence_verify.py"), str(post_bundle), "--json"], timeout=60).stdout).get("outcome") != "pass":
            raise AssertionError("evidence bundle after retention failed verify")
        checks["retention_dry_run_apply"] = True
        checks["retention_evidence_ledger_preserved"] = True
        checks["retention_report_redacted"] = True

        duration = round(time.monotonic() - started, 2)
        drill_report = {
            "schema_version": "artex.backup-drill/v1",
            "timestamp": utc_now(),
            "result": "PASS",
            "duration_seconds": duration,
            "backup_id": newest_id,
            "task_id": task_id,
            "checks": checks,
        }
        if args.report:
            created_parent = not args.report.parent.exists()
            args.report.parent.mkdir(parents=True, exist_ok=True)
            if created_parent:
                os.chmod(args.report.parent, 0o700)
            be.write_private_file(args.report, (json.dumps(drill_report, indent=2, sort_keys=True) + "\n").encode("utf-8"), 0o600)
        print(
            "PASS backup/restore/retention: encrypted=yes separate_keys=yes verify=ok tamper=fail missing=fail wrong_key=fail "
            "prune=ok restore_clean=ok login=ok secret_decrypt=ok evidence_verify=pass audit=verified "
            "retention_dry_run=ok retention_apply=ok logs=ok tasks=ok audit=ok evidence_gc=ok ledger=preserved report=redacted cleanup=ok",
            flush=True,
        )
    finally:
        for name in (control_restore, panel_restore, control_src, panel_src, pg_restore, pg_src):
            run(["docker", "rm", "-f", name], check=False)
        if network_restore_created:
            run(["docker", "network", "rm", network_restore], check=False)
        if network_src_created:
            run(["docker", "network", "rm", network_src], check=False)
        cleanup_temp(temp_dir)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"FAIL backup/restore/retention: {str(exc)[:1200]}", file=sys.stderr)
        sys.exit(1)
