#!/usr/bin/env python3
"""Prepare/run read-only engagement profiles: signed policy + approval rules + scan."""

import argparse
import contextlib
import io
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "gw"))
sys.path.insert(0, str(ROOT / "scripts"))

from gateway import engagement, scan_service


def cmd_validate(args):
    manifest = engagement.load_manifest(args.manifest)
    print(json.dumps({"valid": True, "manifest": manifest}, ensure_ascii=False, sort_keys=True, indent=2))
    return 0


def cmd_prepare(args):
    manifest = engagement.load_manifest(args.manifest)
    summary = engagement.prepare_engagement(
        manifest, args.output_dir, key_dir=args.key_dir, control_dir=args.control_dir,
    )
    print(json.dumps(summary, ensure_ascii=False, sort_keys=True, indent=2))
    return 0


def _resolve_manifest(path):
    if path:
        candidate = Path(path).expanduser()
        if not candidate.is_file():
            raise engagement.EngagementError(f"manifest file unavailable: {path}")
        return candidate
    for name in ("engagement.yaml", "manifest.yaml"):
        candidate = Path(name)
        if candidate.is_file():
            return candidate
    raise engagement.EngagementError("manifest file unavailable; use --manifest <file>")


def _find_control_container(explicit=None):
    if explicit:
        return explicit
    try:
        proc = subprocess.run(
            ["docker", "ps", "--filter", "label=com.docker.compose.service=control", "--format", "{{.Names}}"],
            capture_output=True, text=True, timeout=15, check=False,
        )
    except OSError as exc:
        raise engagement.EngagementError("docker unavailable to locate control container") from exc
    if proc.returncode != 0:
        raise engagement.EngagementError("could not inspect docker containers")
    names = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not names:
        raise engagement.EngagementError("control container not found; suba o stack do engine antes de rodar")
    if len(names) > 1:
        raise engagement.EngagementError("multiple control containers found; use --control-container")
    return names[0]


def _install_control_files(container, *, trusted_path, rules_path):
    for source, destination in (
        (Path(trusted_path), "/app/control/trusted_keys.json"),
        (Path(rules_path), "/app/control/approval-rules.json"),
    ):
        try:
            proc = subprocess.run(
                ["docker", "cp", str(source), f"{container}:{destination}"],
                capture_output=True, text=True, timeout=60, check=False,
            )
        except OSError as exc:
            raise engagement.EngagementError("docker unavailable to install control files") from exc
        if proc.returncode != 0:
            raise engagement.EngagementError(f"could not install {source.name} in control container")


def _default_target(manifest):
    ports = manifest["ports"]
    if 443 in ports:
        return f"https://{manifest['domain']}"
    if 80 in ports:
        return f"http://{manifest['domain']}"
    raise engagement.EngagementError("provide --target for non-standard ports")


def cmd_run(args):
    manifest_path = _resolve_manifest(args.manifest)
    manifest = engagement.load_manifest(manifest_path)
    output_dir = Path(args.output_dir).expanduser() if args.output_dir else Path(".artex") / "engagements" / manifest["name"]
    key_dir = Path(args.key_dir).expanduser() if args.key_dir else Path.home() / ".artex" / "engagements" / manifest["name"] / "keys"
    summary = engagement.prepare_engagement(manifest, output_dir, key_dir=key_dir)
    target = args.target or _default_target(manifest)
    try:
        target_info = scan_service.parse_target_url(target)
    except scan_service.ScanPolicyError as exc:
        raise engagement.EngagementError("invalid target URL") from exc
    if target_info["host"] != manifest["domain"] or target_info["port"] not in manifest["ports"]:
        raise engagement.EngagementError("target origin must match manifest domain and ports")
    token = args.token or os.environ.get("ARTEX_CONTROL_TOKEN")
    if not token:
        raise engagement.EngagementError("provide --token or ARTEX_CONTROL_TOKEN")
    url = args.url or os.environ.get("ARTEX_CONTROL_URL") or f"http://127.0.0.1:{os.environ.get('ARTEX_ENGINE_PORT', '8787')}"
    container = args.control_container or os.environ.get("ARTEX_CONTROL_CONTAINER") or _find_control_container()
    _install_control_files(container, trusted_path=summary["trusted_keys_path"], rules_path=summary["approval_rules_path"])
    import artex_cli
    verify_args = [
        "verify", "--policy", summary["policy_path"], "--trusted-keys", summary["trusted_keys_path"],
        "--target", target, "--mode", args.mode,
    ]
    verify_buf = io.StringIO()
    with contextlib.redirect_stdout(verify_buf):
        verify_code = artex_cli.main(verify_args)
    if verify_code != 0:
        raise engagement.EngagementError("generated policy failed verification for target/mode")
    report_path = Path(args.report).expanduser() if args.report else Path(summary["policy_path"]).parent / "scan-report.json"
    scan_args = [
        "scan", "--policy", summary["policy_path"], "--target", target, "--mode", args.mode,
        "--fail-on", args.fail_on, "--output", str(report_path), "--wait-seconds", str(args.wait_seconds),
        "--url", url, "--token", token,
    ]
    if args.mode == "discover":
        max_pages = args.max_pages if args.max_pages is not None else scan_service.DISCOVERY_DEFAULT_MAX_PAGES
        max_depth = args.max_depth if args.max_depth is not None else scan_service.DISCOVERY_DEFAULT_MAX_DEPTH
        scan_args.extend(["--max-pages", str(max_pages), "--max-depth", str(max_depth)])
    if args.idempotency_key:
        scan_args.extend(["--idempotency-key", args.idempotency_key])
    if args.correlation_id:
        scan_args.extend(["--correlation-id", args.correlation_id])
    scan_buf = io.StringIO()
    with contextlib.redirect_stdout(scan_buf):
        scan_code = artex_cli.main(scan_args)
    scan_summary = None
    for line in reversed(scan_buf.getvalue().splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                scan_summary = json.loads(line)
            except json.JSONDecodeError:
                pass
            break
    print(json.dumps({
        "schema_version": "artex.engagement-run/v1",
        "name": manifest["name"],
        "environment": manifest["environment"],
        "domain": manifest["domain"],
        "target": target,
        "mode": args.mode,
        "control_container": container,
        "policy_path": summary["policy_path"],
        "trusted_keys_path": summary["trusted_keys_path"],
        "approval_rules_path": summary["approval_rules_path"],
        "scan_exit_code": scan_code,
        "report_path": str(report_path),
        "scan_summary": scan_summary,
    }, ensure_ascii=False, sort_keys=True, indent=2))
    return int(scan_code)


def build_parser():
    parser = argparse.ArgumentParser(description="ARTEX engagement profiles (signed read-only scope policy + approval rules)")
    sub = parser.add_subparsers(dest="command", required=True)
    validate = sub.add_parser("validate", help="validate an engagement manifest")
    validate.add_argument("--manifest", required=True)
    validate.set_defaults(func=cmd_validate)
    prepare = sub.add_parser("prepare", help="generate signed policy, trusted keys, approval rules and summary")
    prepare.add_argument("--manifest", required=True)
    prepare.add_argument("--output-dir", required=True)
    prepare.add_argument("--key-dir", default=None)
    prepare.add_argument("--control-dir", default=None, help="optional engine-data/control dir to install approval-rules.json")
    prepare.set_defaults(func=cmd_prepare)
    run = sub.add_parser("run", help="prepare, install rules/keys in local control and run read-only scan")
    run.add_argument("--manifest", default=None, help="manifest path (default: engagement.yaml or manifest.yaml)")
    run.add_argument("--output-dir", default=None)
    run.add_argument("--key-dir", default=None)
    run.add_argument("--control-container", default=None)
    run.add_argument("--url", default=None, help="control URL (default: ARTEX_CONTROL_URL or http://127.0.0.1:8787)")
    run.add_argument("--token", default=None, help="service token (default: ARTEX_CONTROL_TOKEN; prefer env)")
    run.add_argument("--target", default=None, help="explicit target origin; must match manifest domain/ports")
    run.add_argument("--mode", choices=("discover", "root", "quick", "deep"), default="discover")
    run.add_argument("--max-pages", type=int, default=None)
    run.add_argument("--max-depth", type=int, default=None)
    run.add_argument("--fail-on", choices=("none", "info", "low", "medium", "high", "critical"), default="none")
    run.add_argument("--report", default=None)
    run.add_argument("--idempotency-key", default=None)
    run.add_argument("--correlation-id", default=None)
    run.add_argument("--wait-seconds", type=float, default=180.0)
    run.set_defaults(func=cmd_run)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except engagement.EngagementError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
