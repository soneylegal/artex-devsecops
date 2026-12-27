#!/usr/bin/env python3
"""Enable/disable panel traffic capture and automatic traffic binding.

Enabling/disabling requires a human admin session token (--token, --token-file
or ARTEX_CONTROL_TOKEN) accepted by the control-plane gateway. Read-only --verify
may run without a token but then skips the authenticated API settings check
(emits a warning) and requires Docker checks for runner/panel configuration.
The traffic capture switch causes the panel to inject its recording proxy and
CA into agent runs; the runner then chains the task egress proxy to
artex:8788 and mounts the public CA into the worker.
"""
import argparse
import json
import os
import stat
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def call(base_url, method, path, *, token=None, body=None):
    headers = {"Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(base_url.rstrip("/") + path, data=data, method=method, headers=headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=30) as response:
            payload = response.read().decode("utf-8")
            return response.status, json.loads(payload) if payload else None
    except urllib.error.HTTPError as exc:
        payload = exc.read().decode("utf-8", errors="replace")
        raise SystemExit(f"HTTP {exc.code}: {payload[:400]}") from exc


def _docker_inspect(container, docker_bin="docker"):
    try:
        proc = subprocess.run([docker_bin, "inspect", container], capture_output=True, text=True, timeout=20, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None, f"docker inspect failed for {container}"
    if proc.returncode != 0:
        return None, f"container not found: {container}"
    try:
        data = json.loads(proc.stdout)
        return data[0] if isinstance(data, list) and data else None, None
    except (ValueError, IndexError):
        return None, f"invalid docker inspect output for {container}"


def verify_capture_configuration(
    *,
    base_url,
    token,
    expected_enabled=True,
    runner_container="artex-panel-artex-runner-1",
    panel_container="artex-panel-artex-1",
    capture_upstream="artex:8788",
    capture_net="artex-engine-capture",
    ca_cert=ROOT / "engine-data/data/traffic/_ca/mitmproxy-ca-cert.pem",
    ca_key=ROOT / "engine-data/data/traffic/_ca/mitmproxy-ca.pem",
    use_docker=True,
    docker_bin="docker",
):
    checks = {}
    errors = []
    warnings = []
    if token:
        status, settings = call(base_url, "GET", "/api/settings", token=token)
        checks["settings_http"] = status == 200
        if status != 200 or not isinstance(settings, dict):
            errors.append(f"settings HTTP {status}")
        else:
            checks["traffic_capture"] = bool(settings.get("traffic_capture")) == bool(expected_enabled)
            checks["agent_traffic_binding"] = bool(settings.get("agent_traffic_binding")) == bool(expected_enabled)
            if not checks["traffic_capture"]:
                errors.append(f"traffic_capture={settings.get('traffic_capture')} expected={bool(expected_enabled)}")
            if not checks["agent_traffic_binding"]:
                errors.append(f"agent_traffic_binding={settings.get('agent_traffic_binding')} expected={bool(expected_enabled)}")
    else:
        checks["settings_http"] = None
        warnings.append("settings check skipped: no token/ARTEX_CONTROL_TOKEN provided")
    status, health = call(base_url, "GET", "/control/health", token=None)
    checks["control_health"] = status == 200 and isinstance(health, dict) and health.get("status") == "ok"
    if not checks["control_health"]:
        errors.append(f"control health HTTP {status}")
    if not use_docker and not token:
        errors.append("cannot verify without a token when Docker checks are disabled")
    if use_docker:
        runner, err = _docker_inspect(runner_container, docker_bin)
        checks["runner_container"] = runner is not None
        if err:
            errors.append(err)
        runner_env = {}
        if runner:
            runner_env = {str(item).split("=", 1)[0]: str(item).split("=", 1)[1] for item in (runner.get("Config", {}).get("Env") or []) if "=" in str(item)}
            expected_upstream = capture_upstream if expected_enabled else ""
            checks["runner_capture_upstream"] = runner_env.get("ARTEX_CAPTURE_UPSTREAM", "") == expected_upstream
            checks["runner_capture_net"] = runner_env.get("ARTEX_CAPTURE_NET", "") == capture_net
            if not checks["runner_capture_upstream"]:
                errors.append(f"runner ARTEX_CAPTURE_UPSTREAM={runner_env.get('ARTEX_CAPTURE_UPSTREAM', '')!r} expected={expected_upstream!r}")
            if not checks["runner_capture_net"]:
                errors.append(f"runner ARTEX_CAPTURE_NET={runner_env.get('ARTEX_CAPTURE_NET', '')!r} expected={capture_net!r}")
        panel, err = _docker_inspect(panel_container, docker_bin)
        checks["panel_container"] = panel is not None
        if err:
            errors.append(err)
        if panel:
            networks = (panel.get("NetworkSettings", {}).get("Networks") or {})
            checks["panel_on_capture_net"] = any(name == capture_net or (cfg or {}).get("Aliases") and capture_net in str((cfg or {}).get("NetworkID", "")) for name, cfg in networks.items()) or capture_net in networks
            ports = panel.get("NetworkSettings", {}).get("Ports") or {}
            bindings = ports.get("8788/tcp") or []
            checks["panel_capture_port_loopback"] = any(str(b.get("HostIp", "")) == "127.0.0.1" for b in bindings if isinstance(b, dict))
            if not checks["panel_on_capture_net"]:
                errors.append(f"panel not attached to {capture_net}")
            if not checks["panel_capture_port_loopback"]:
                errors.append("panel recording port 8788/tcp is not bound to 127.0.0.1")
    if expected_enabled:
        try:
            cert_text = Path(ca_cert).read_text(encoding="utf-8", errors="replace")[:128]
            checks["public_ca_present"] = "BEGIN CERTIFICATE" in cert_text
        except OSError:
            checks["public_ca_present"] = False
        if not checks["public_ca_present"]:
            errors.append(f"public capture CA missing/unreadable: {ca_cert}")
        try:
            mode = stat.S_IMODE(Path(ca_key).stat().st_mode)
            checks["private_ca_mode_0600"] = mode == 0o600
        except OSError:
            checks["private_ca_mode_0600"] = False
        if not checks["private_ca_mode_0600"]:
            errors.append(f"private capture CA must be mode 0600: {ca_key}")
        checks["public_ca_not_world_writable"] = False
        try:
            checks["public_ca_not_world_writable"] = (Path(ca_cert).stat().st_mode & 0o002) == 0
        except OSError:
            pass
        if not checks["public_ca_not_world_writable"]:
            errors.append("public capture CA is world-writable")
    else:
        checks["capture_disabled_expected"] = True
    return {"ok": not errors, "enabled": bool(expected_enabled), "checks": checks, "errors": errors, "warnings": warnings}


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default=f"http://127.0.0.1:{os.environ.get('ARTEX_ENGINE_PORT', '8787')}")
    parser.add_argument("--token", default=os.environ.get("ARTEX_CONTROL_TOKEN"))
    parser.add_argument("--token-file", default=os.environ.get("ARTEX_CONTROL_TOKEN_FILE"))
    parser.add_argument("--disable", action="store_true")
    parser.add_argument("--binding", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--verify", action="store_true", help="verify capture/MITM configuration without changing panel settings")
    parser.add_argument("--verify-only", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--runner-container", default=os.environ.get("ARTEX_CAPTURE_RUNNER_CONTAINER", "artex-panel-artex-runner-1"))
    parser.add_argument("--panel-container", default=os.environ.get("ARTEX_CAPTURE_PANEL_CONTAINER", "artex-panel-artex-1"))
    parser.add_argument("--capture-upstream", default=os.environ.get("ARTEX_ENGINE_CAPTURE_UPSTREAM", "artex:8788"))
    parser.add_argument("--capture-net", default=os.environ.get("ARTEX_ENGINE_CAPTURE_NET", "artex-engine-capture"))
    parser.add_argument("--ca-cert", type=Path, default=ROOT / "engine-data/data/traffic/_ca/mitmproxy-ca-cert.pem")
    parser.add_argument("--ca-key", type=Path, default=ROOT / "engine-data/data/traffic/_ca/mitmproxy-ca.pem")
    parser.add_argument("--no-docker", action="store_true", help="skip Docker/network checks in verification")
    args = parser.parse_args(argv)
    token = args.token
    if not token and args.token_file:
        try:
            token = Path(args.token_file).expanduser().read_text(encoding="utf-8").strip()
        except OSError as exc:
            print(f"error: could not read --token-file: {exc}", file=sys.stderr)
            return 2
    enabled = not args.disable
    verify_only = bool(args.verify or args.verify_only)
    if not token and not verify_only:
        print("error: provide --token, --token-file or ARTEX_CONTROL_TOKEN (human admin/approver session)", file=sys.stderr)
        return 2
    status = None
    result = None
    if not verify_only:
        status, result = call(
            args.url,
            "PUT",
            "/api/settings",
            token=token,
            body={"traffic_capture": enabled, "agent_traffic_binding": bool(args.binding) and enabled},
        )
    verification = verify_capture_configuration(
        base_url=args.url,
        token=token,
        expected_enabled=enabled,
        runner_container=args.runner_container,
        panel_container=args.panel_container,
        capture_upstream=args.capture_upstream,
        capture_net=args.capture_net,
        ca_cert=args.ca_cert,
        ca_key=args.ca_key,
        use_docker=not args.no_docker,
    )
    output = {
        "mode": "verify" if verify_only else ("disable" if args.disable else "enable"),
        "status": status,
        "traffic_capture": enabled,
        "agent_traffic_binding": bool(args.binding) and enabled,
        "verification": verification,
    }
    if not verify_only:
        output["response"] = result
    print(json.dumps(output, ensure_ascii=False, indent=2))
    return 0 if verification["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
