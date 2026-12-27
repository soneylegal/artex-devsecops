#!/usr/bin/env python3
"""Isolated Harborline golden benchmark smoke for CI manual/scheduled job (Issue #19)."""
import argparse
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "gw"))
import evidence_smoke as es
import engine_integration_smoke as ei
import ci_cli_smoke as cs


def cleanup_network_task_prefix(network_base, task_prefix):
    for name in cs.run(["docker", "network", "ls", "--format", "{{.Name}}"], check=False).stdout.splitlines():
        if name == network_base or name.startswith(task_prefix):
            cs.run(["docker", "network", "rm", name], check=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run isolated Harborline golden benchmark")
    parser.add_argument("--output-dir", default=str(ROOT / "benchmark-results"))
    parser.add_argument("--write-baseline", default=None, help="Optional path to publish the measured baseline JSON")
    parser.add_argument("--repetitions", type=int, default=None)
    parser.add_argument("--manifest", default=str(ROOT / "benchmark" / "harborline" / "manifest.json"))
    parser.add_argument("--thresholds", default=str(ROOT / "benchmark" / "harborline" / "thresholds.json"))
    parser.add_argument("--baseline", default=str(ROOT / "benchmark" / "harborline" / "baseline.json"))
    args = parser.parse_args(argv)

    es.ensure_image(cs.POSTGRES_IMAGE)
    es.ensure_image(cs.PANEL_IMAGE)
    if cs.run(["docker", "image", "inspect", cs.RUNNER_IMAGE], check=False).returncode != 0:
        print(f"pulling {cs.RUNNER_IMAGE}", flush=True)
        cs.run(["docker", "pull", cs.RUNNER_IMAGE], timeout=1800)
    cs.build_images()

    run_id = "bench-" + secrets.token_hex(4)
    prefix = cs.PREFIX
    network = f"{prefix}{run_id}-net"
    egress_net = f"{prefix}{run_id}-egress"
    capture_net = f"{prefix}{run_id}-capture"
    task_net_prefix = f"{prefix}{run_id}-task-"
    target_name = f"{prefix}{run_id}-target"
    pg_name = f"{prefix}{run_id}-pg"
    panel_name = f"{prefix}{run_id}-panel"
    control_name = f"{prefix}{run_id}-control"
    runner_name = f"{prefix}{run_id}-runner"
    temp_dir = Path(tempfile.mkdtemp(prefix=prefix))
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
    markers = {
        "pg_password": pg_password,
        "runner_token": runner_token,
        "admin_password": admin_password,
        "portal_password": portal_password,
    }
    networks_created = []
    containers_started = []
    scan_ids = []
    output_dir = Path(args.output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    try:
        cs.run(["docker", "network", "create", network])
        networks_created.append(network)
        for extra in (egress_net, capture_net):
            cs.run(["docker", "network", "create", extra])
            networks_created.append(extra)
        target_host = ei.host_ip()
        target_port = es.free_port()
        cs.run([
            "docker", "run", "-d", "--name", target_name,
            "-e", f"PORTAL_PASSWORD={portal_password}",
            "-p", f"{target_port}:3000", cs.TARGET_IMAGE,
        ])
        containers_started.append(target_name)
        target_url = f"http://{target_host}:{target_port}"
        cs.wait_target(target_url)

        cs.run([
            "docker", "run", "-d", "--name", pg_name, "--network", network, "--network-alias", "postgres",
            "-e", "POSTGRES_USER=artex", "-e", f"POSTGRES_PASSWORD={pg_password}", "-e", "POSTGRES_DB=artex",
            cs.POSTGRES_IMAGE,
        ])
        containers_started.append(pg_name)
        cs.wait_pg(pg_name)

        cs.run([
            "docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL",
            "--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE", "--cap-add", "FOWNER",
            "-v", f"{temp_dir}:/t:rw", "--entrypoint", "sh", cs.POSTGRES_IMAGE, "-ec",
            "chown -R 0:0 /t/panel-data /t/keys && chmod 0755 /t/panel-data && chmod 0700 /t/keys",
        ])
        cs.run([
            "docker", "run", "-d", "--name", panel_name, "--network", network, "--network-alias", "panel",
            "-v", f"{panel_data_dir}:/app/data", "-v", f"{keys_dir}:/app/keys",
            "-e", "ARTEX_PG_HOST=postgres", "-e", "ARTEX_PG_PORT=5432", "-e", "ARTEX_PG_USER=artex",
            "-e", f"ARTEX_PG_PASSWORD={pg_password}", "-e", "ARTEX_PG_DBNAME=artex", "-e", "ARTEX_PG_SSLMODE=disable",
            "-e", "ARTEX_JWT_KEY_DIR=/app/keys", "-e", "ARTEX_TRUSTED_PROXIES=",
            "-e", "ARTEX_LLM_PROVIDER=openai", "-e", "ARTEX_LLM_MODEL=deepseek-flash",
            "-e", "ARTEX_LLM_BASE_URL=http://127.0.0.1:1/v1", "-e", "ARTEX_LLM_PRIVATE_ENDPOINTS=127.0.0.1:1",
            "-e", "OPENAI_API_KEY=sk-lab-dummy-not-used-by-gateway", "-e", "ARTEX_SANDBOX=required",
            "-e", "ARTEX_RUNNER_URL=http://127.0.0.1:1", "-e", f"ARTEX_RUNNER_TOKEN={runner_token}",
            "-e", "ARTEX_UPDATE_CHECK=0", cs.PANEL_IMAGE,
        ])
        containers_started.append(panel_name)
        setup_token = es.wait_panel(panel_name, markers)
        markers["setup_token"] = setup_token

        signed, policy_path, trusted_path, trusted = cs.write_signed_policy(
            temp_dir, target_host, target_port, project="benchmark-harborline"
        )
        control_port = es.free_port()
        api = es.Api(control_port)
        cs.run([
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
            "-e", f"ARTEX_CONTROL_POLICY_TRUSTED_KEYS={json.dumps(trusted, sort_keys=True)}",
            "-e", "ARTEX_CONTROL_SCAN_RUNNER_PROXY_URL=http://127.0.0.1:8790",
            "-e", "ARTEX_CONTROL_NOTIFY_WORKER_ENABLED=0",
            "-e", "ARTEX_CONTROL_NOTIFY_KEY_FILE=/app/control/notify.key",
            cs.CONTROL_IMAGE,
        ])
        containers_started.append(control_name)
        cs.run(["docker", "network", "connect", "--alias", "control", egress_net, control_name])
        es.wait_http(api, "/control/health", name="control", timeout=60)

        runner_port = es.free_port()
        cs.run([
            "docker", "run", "-d", "--name", runner_name, "--network", network, "--network-alias", "runner",
            "--security-opt", "no-new-privileges:true", "--cap-drop", "ALL", "--cap-add", "CHOWN",
            "-p", f"127.0.0.1:{runner_port}:8789",
            "-v", "/var/run/docker.sock:/var/run/docker.sock",
            "-v", f"{tasks_dir}:/app/data/tasks", "-v", f"{audit_dir}:/app/data/egress-audit",
            "-e", "DOCKER_SOCK=/var/run/docker.sock", "-e", f"ARTEX_RUNNER_TOKEN={runner_token}",
            "-e", f"ARTEX_WORKER_IMAGE={cs.WORKER_IMAGE}", "-e", f"ARTEX_EGRESS_PROXY_IMAGE={cs.EGRESS_IMAGE}",
            "-e", "ARTEX_WORKSPACE_ROOT=/app/data/tasks", "-e", f"ARTEX_HOST_WORKSPACE_ROOT={tasks_dir}",
            "-e", "ARTEX_AUDIT_ROOT=/app/data/egress-audit", "-e", f"ARTEX_HOST_AUDIT_ROOT={audit_dir}",
            "-e", f"ARTEX_TASK_NET_PREFIX={task_net_prefix}", "-e", f"ARTEX_EGRESS_NET={egress_net}",
            "-e", f"ARTEX_CAPTURE_NET={capture_net}", "-e", "ARTEX_CAPTURE_UPSTREAM=",
            cs.RUNNER_IMAGE,
        ])
        containers_started.append(runner_name)
        cs.wait_runner(runner_port, runner_token)

        status, _, _ = api.request("POST", "/api/auth/init", {"password": admin_password, "setup_token": setup_token})
        if status != 200:
            raise AssertionError(f"admin init failed: {status}")
        status, parsed, _ = api.request("POST", "/api/auth/login", {"username": "ARTEX", "password": admin_password})
        if status != 200 or not parsed or not parsed.get("token"):
            raise AssertionError("admin login failed")
        admin_token = parsed["token"]
        markers["admin_token"] = admin_token
        status, token_result, _ = api.request(
            "POST", "/control/tokens",
            {"name": "benchmark-operator", "role": "operator", "scopes": ["tasks:read", "tasks:write"], "expires_in_seconds": 3600},
            token=admin_token,
        )
        if status != 201 or not token_result.get("token"):
            raise AssertionError(f"service token creation failed: {status}")
        service_token = token_result["token"]
        markers["service_token"] = service_token
        control_url = f"http://127.0.0.1:{control_port}"
        env = dict(os.environ)
        env["ARTEX_CONTROL_TOKEN"] = service_token
        cmd = [
            sys.executable, str(ROOT / "scripts" / "harborline_benchmark.py"),
            "--manifest", str(Path(args.manifest).resolve()),
            "--thresholds", str(Path(args.thresholds).resolve()),
            "--target", target_url,
            "--policy", str(policy_path),
            "--control-url", control_url,
            "--output-dir", str(output_dir),
        ]
        if args.baseline and Path(args.baseline).is_file():
            cmd += ["--baseline", str(Path(args.baseline).resolve())]
        if args.repetitions is not None:
            cmd += ["--repetitions", str(args.repetitions)]
        if args.write_baseline:
            cmd += ["--baseline-output", str(Path(args.write_baseline).resolve())]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=900, env=env, check=False)
        forbidden = [service_token, admin_token, runner_token, pg_password, portal_password, "Authorization:", "Bearer "]
        cs.scan_forbidden(proc.stdout + proc.stderr, forbidden)
        report_path = output_dir / "report.json"
        markdown_path = output_dir / "report.md"
        if proc.returncode != 0:
            raise AssertionError(f"benchmark harness failed exit {proc.returncode}: {(proc.stderr or '')[-800:]}")
        if not report_path.is_file() or not markdown_path.is_file():
            raise AssertionError("benchmark report JSON/MD missing")
        report_text = report_path.read_text(encoding="utf-8")
        markdown_text = markdown_path.read_text(encoding="utf-8")
        cs.scan_forbidden(report_text + markdown_text, forbidden)
        report = json.loads(report_text)
        if report.get("schema_version") != "artex.benchmark-report/v1" or not report.get("passed"):
            raise AssertionError(f"benchmark did not pass: {report.get('violations')}")
        if not report.get("oracle", {}).get("verified"):
            raise AssertionError("golden oracle not verified")
        metrics = report.get("metrics") or {}
        if abs(float(metrics.get("recall", 0)) - 1.0 / 3.0) > 0.01:
            raise AssertionError(f"unexpected initial recall: {metrics}")
        if float(metrics.get("precision", 0)) != 1.0 or float(metrics.get("evidence_ratio", 0)) != 1.0:
            raise AssertionError(f"unexpected precision/evidence: {metrics}")
        if int(report.get("aggregate", {}).get("false_positives_per_run_max", -1)) != 0:
            raise AssertionError(f"unexpected false positives: {report.get('aggregate')}")
        if float(metrics.get("coverage", 0)) != round(1.0 / 3.0, 6) and abs(float(metrics.get("coverage", 0)) - 1.0 / 3.0) > 0.01:
            raise AssertionError(f"unexpected coverage: {metrics}")
        if float(metrics.get("reproducibility", 0)) != 1.0:
            raise AssertionError(f"unexpected reproducibility: {metrics}")
        if int(report.get("aggregate", {}).get("tokens_per_run_max", -1)) != 0 or float(report.get("aggregate", {}).get("cost_usd_per_run_max", -1)) != 0.0:
            raise AssertionError("deterministic baseline must report zero tokens/cost")
        per_vuln = report.get("per_vulnerability") or {}
        if not per_vuln.get("H-01", {}).get("detected") or per_vuln.get("H-02", {}).get("detected") or per_vuln.get("H-03", {}).get("detected"):
            raise AssertionError(f"unexpected initial golden detection: {per_vuln}")
        reps = report.get("repetitions") or []
        expected_reps = args.repetitions if args.repetitions is not None else int(report.get("thresholds", {}).get("min_repetitions") or 2)
        if len(reps) < expected_reps:
            raise AssertionError(f"benchmark ran {len(reps)} repetitions, expected >= {expected_reps}")
        scan_ids.extend(item.get("scan_id") for item in reps if item.get("scan_id"))
        for index in range(1, len(reps) + 1):
            scan_report_path = output_dir / "reports" / f"repeat-{index}.json"
            if not scan_report_path.is_file():
                raise AssertionError(f"scan report missing: {scan_report_path.name}")
            cs.scan_forbidden(scan_report_path.read_text(encoding="utf-8"), forbidden)
        for marker in ("# Harborline golden benchmark", "## Metrics", "Golden vulnerabilities", "Oracle"):
            if marker not in markdown_text:
                raise AssertionError(f"benchmark markdown missing section: {marker}")
        summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
        if summary_path:
            with open(summary_path, "a", encoding="utf-8") as handle:
                handle.write(markdown_text + "\n")
        print(
            "PASS benchmark: golden=ok oracle=ok thresholds=ok "
            f"recall={metrics['recall']} precision={metrics['precision']} fp={metrics['false_positives']} "
            f"coverage={metrics['coverage']} evidence={metrics['evidence_ratio']} reproducibility={metrics['reproducibility']} "
            f"tokens={report['aggregate']['tokens_per_run_max']} cost_usd={report['aggregate']['cost_usd_per_run_max']} "
            f"reps={len(reps)} output={output_dir}",
            flush=True,
        )
    finally:
        for name in containers_started:
            cs.run(["docker", "rm", "-f", name], check=False)
        for network_name in reversed(networks_created):
            cs.run(["docker", "network", "rm", network_name], check=False)
        cleanup_network_task_prefix(network, task_net_prefix)
        cs.cleanup_task_artifacts(run_id, scan_ids, "", "")
        cs.cleanup_temp(temp_dir)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        message = str(exc)
        for secret_name in ("ARTEX_CONTROL_TOKEN",):
            value = os.environ.get(secret_name)
            if value:
                message = message.replace(value, "<redacted>")
        print(f"FAIL benchmark: {message[:1800]}", file=sys.stderr)
        sys.exit(1)
