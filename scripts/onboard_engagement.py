#!/usr/bin/env python3
"""Onboard a production domain into the shared artex-prod stack.

Generates a production manifest from templates/engagement.prod.yaml, validates
it, prepares/signs the policy (private key kept outside the repository), and
runs provision_task.py --dry-run. It never approves target-gate/scope/control
requests and never executes a task.
"""
import argparse
import copy
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TEMPLATE = ROOT / "templates" / "engagement.prod.yaml"
DEFAULT_OUTPUT_ROOT = ROOT / ".artex" / "engagements"
DEFAULT_PROD_ROOT = Path(os.environ.get("ARTEX_PROD_ROOT", "~/.artex-prod")).expanduser()
DEFAULT_KEY_ROOT = Path(os.environ.get("ARTEX_PROD_ENGAGEMENT_KEY_ROOT", str(DEFAULT_PROD_ROOT / "secrets" / "engagement-keys")))
DEFAULT_URL = "http://127.0.0.1:18787"
DEFAULT_PANEL_CONTAINER = "artex-prod-artex-1"
DEFAULT_AUDIT_ROOT = Path(os.environ.get("ARTEX_PROD_AUDIT_ROOT", str(DEFAULT_PROD_ROOT / "data" / "egress-audit")))
DEFAULT_TOKEN_FILE = Path(os.environ.get("ARTEX_PROD_TOKEN_FILE", str(DEFAULT_PROD_ROOT / "secrets" / "admin.token")))

PROFILE_LIMITS = {
    "smoke": {
        "requestsPerSecond": 1,
        "maxConcurrent": 2,
        "maxRequestBodyBytes": 65536,
        "budgets": {"tokens": 2_000_000, "turns": 100, "costUsd": 1.0, "wallClockSeconds": 900},
    },
    "standard": {
        "requestsPerSecond": 2,
        "maxConcurrent": 4,
        "maxRequestBodyBytes": 65536,
        "budgets": {"tokens": 20_000_000, "turns": 500, "costUsd": 10.0, "wallClockSeconds": 5400},
    },
    "deep": {
        "requestsPerSecond": 5,
        "maxConcurrent": 10,
        "maxRequestBodyBytes": 65536,
        "budgets": {"tokens": 50_000_000, "turns": 2000, "costUsd": 25.0, "wallClockSeconds": 7200},
    },
}


def _derive_name(domain):
    label = domain.strip().lower().split(".", 1)[0]
    clean = "".join(ch if ch.isalnum() or ch in "._-" else "-" for ch in label).strip("-")
    return f"prod-{clean or 'target'}"[:64]


def _csv(value):
    return [item.strip() for item in str(value or "").split(",") if item.strip()]


def _run_json(cmd):
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()[-1200:]
        raise SystemExit(f"command failed ({proc.returncode}): {' '.join(shlex.quote(str(x)) for x in cmd[:5])}: {detail}")
    text = (proc.stdout or "").strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise SystemExit(f"command returned non-JSON output: {exc}") from exc


def build_parser():
    parser = argparse.ArgumentParser(description="Onboard a production domain (manifest + signed policy + provisioning dry-run)")
    parser.add_argument("--domain", required=True)
    parser.add_argument("--name", default=None, help="engagement name (default: prod-<domain label>)")
    parser.add_argument("--project", default=None, help="project name (default: <name>-prod)")
    parser.add_argument("--owner", required=True)
    parser.add_argument("--approver", default=None, help="approver name (default: owner)")
    parser.add_argument("--ticket", required=True)
    parser.add_argument("--profile", choices=tuple(PROFILE_LIMITS), default="smoke")
    parser.add_argument("--description", default="Engajamento production read-only")
    parser.add_argument("--template", type=Path, default=DEFAULT_TEMPLATE)
    parser.add_argument("--extra-domain", action="append", default=[])
    parser.add_argument("--ports", default="443")
    parser.add_argument("--methods", default="GET,HEAD")
    parser.add_argument("--deny-path", action="append", default=[])
    parser.add_argument("--window-minutes", type=int, default=10)
    parser.add_argument("--goal", default=None, help="short read-only goal stored as goal.txt")
    parser.add_argument("--goal-file", type=Path, default=None)
    parser.add_argument("--output-root", type=Path, default=DEFAULT_OUTPUT_ROOT)
    parser.add_argument("--key-root", type=Path, default=Path(os.environ.get("ARTEX_PROD_ENGAGEMENT_KEY_ROOT", str(DEFAULT_KEY_ROOT))))
    parser.add_argument("--url", default=os.environ.get("ARTEX_CONTROL_URL") or DEFAULT_URL)
    parser.add_argument("--panel-container", default=os.environ.get("ARTEX_PROD_PANEL_CONTAINER") or DEFAULT_PANEL_CONTAINER)
    parser.add_argument("--audit-root", type=Path, default=Path(os.environ.get("ARTEX_PROD_AUDIT_ROOT", str(DEFAULT_AUDIT_ROOT))))
    parser.add_argument("--token-file", type=Path, default=Path(os.environ.get("ARTEX_PROD_TOKEN_FILE", str(DEFAULT_TOKEN_FILE))))
    parser.add_argument("--pause-before-approval", action="store_true", help="pass --pause-before-approval to provision_task (recommended for production onboarding)")
    parser.add_argument("--session-dir", type=Path, default=None)
    parser.add_argument("--no-session", action="store_true", default=True, help=argparse.SUPPRESS)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    domain = args.domain.strip().lower().rstrip(".")
    if not domain or "://" in domain or "/" in domain or "*" in domain:
        raise SystemExit("--domain must be a hostname without scheme/path/wildcard")
    name = args.name or _derive_name(domain)
    project = args.project or f"{name}-prod"
    approver = args.approver or args.owner
    if not args.template.is_file():
        raise SystemExit(f"template not found: {args.template}")
    template = yaml.safe_load(args.template.read_text(encoding="utf-8"))
    if not isinstance(template, dict):
        raise SystemExit("template must be a YAML mapping")
    manifest = copy.deepcopy(template)
    manifest.update({
        "name": name,
        "project": project,
        "environment": "production",
        "domain": domain,
        "extra_domains": sorted({item.strip().lower().rstrip(".") for item in args.extra_domain if item.strip()}),
        "ports": sorted({int(item) for item in _csv(args.ports)}),
        "methods": sorted({item.upper() for item in _csv(args.methods)}),
        "owner": args.owner,
        "approver": approver,
        "ticket": args.ticket,
        "description": args.description,
        "window_minutes": int(args.window_minutes),
        "auto_approve_read_only": True,
        "limits": copy.deepcopy(PROFILE_LIMITS[args.profile]),
    })
    deny_paths = list(template.get("deny_paths") or [])
    for path in args.deny_path:
        if path not in deny_paths:
            deny_paths.append(path)
    manifest["deny_paths"] = deny_paths

    output_root = args.output_root.expanduser()
    if not output_root.is_absolute():
        output_root = (ROOT / output_root).resolve()
    engagement_dir = output_root / name
    key_dir = (args.key_root.expanduser() / name / "keys").resolve()
    repo_resolved = ROOT.resolve()
    try:
        key_dir.relative_to(repo_resolved)
    except ValueError:
        pass
    else:
        raise SystemExit(f"private key directory must be outside the repository: {key_dir}")
    engagement_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    manifest_path = engagement_dir / "manifest.yaml"
    manifest_path.write_text(yaml.safe_dump(manifest, sort_keys=False), encoding="utf-8")
    os.chmod(manifest_path, 0o644)

    goal_path = args.goal_file.expanduser() if args.goal_file else None
    if goal_path is not None and not goal_path.is_absolute():
        goal_path = (Path.cwd() / goal_path).resolve()
    if goal_path is None and args.goal:
        goal_path = engagement_dir / "goal.txt"
        goal_path.write_text(args.goal.strip() + "\n", encoding="utf-8")
        os.chmod(goal_path, 0o644)
    if goal_path is not None and not goal_path.is_file():
        raise SystemExit(f"goal file not found: {goal_path}")

    python = sys.executable
    engagement_cli = str(ROOT / "scripts" / "engagement_cli.py")
    validate_cmd = [python, engagement_cli, "validate", "--manifest", str(manifest_path)]
    validation = _run_json(validate_cmd)
    prepare_cmd = [
        python, engagement_cli, "prepare", "--manifest", str(manifest_path),
        "--output-dir", str(engagement_dir), "--key-dir", str(key_dir),
    ]
    prepared = _run_json(prepare_cmd)
    try:
        os.chmod(key_dir, 0o700)
        os.chmod(key_dir.parent, 0o700)
    except OSError:
        pass

    provision_script = str(ROOT / "scripts" / "provision_task.py")
    base_cmd = [
        python, provision_script,
        "--manifest", str(manifest_path),
        "--policy", str(engagement_dir / "signed-policy.yaml"),
        "--trusted-keys", str(engagement_dir / "trusted_keys.json"),
        "--url", args.url,
        "--panel-container", args.panel_container,
        "--audit-root", str(args.audit_root),
        "--profile", args.profile,
    ]
    if args.session_dir:
        session_dir = args.session_dir.expanduser()
        if not session_dir.is_absolute():
            session_dir = (Path.cwd() / session_dir).resolve()
        base_cmd += ["--session-dir", str(session_dir)]
    else:
        base_cmd += ["--no-session"]
    if goal_path is not None:
        base_cmd += ["--goal-file", str(goal_path)]
    if args.pause_before_approval:
        base_cmd += ["--pause-before-approval"]
    dry_run_cmd = base_cmd + ["--dry-run"]
    dry_run = _run_json(dry_run_cmd)

    real_argv = [python, provision_script] + base_cmd[2:]
    env_prefix = f"ARTEX_CONTROL_TOKEN=\"$(cat {shlex.quote(str(args.token_file.expanduser()))})\""
    shell_command = env_prefix + " " + " ".join(shlex.quote(item) for item in real_argv)
    result = {
        "schema_version": "artex.production-onboard/v1",
        "name": name,
        "domain": domain,
        "profile": args.profile,
        "shared_stack": "artex-prod",
        "paths": {
            "engagement_dir": str(engagement_dir),
            "manifest": str(manifest_path),
            "signed_policy": str(engagement_dir / "signed-policy.yaml"),
            "trusted_keys": str(engagement_dir / "trusted_keys.json"),
            "approval_rules": str(engagement_dir / "approval-rules.json"),
            "summary": str(engagement_dir / "engagement-summary.json"),
            "goal_file": str(goal_path) if goal_path else None,
            "private_key_dir": str(key_dir),
        },
        "validation": validation,
        "prepare": prepared,
        "dry_run": dry_run,
        "next_command": shell_command,
        "approval_mode": "manual-human-required: target gate/scope/control are never auto-approved",
    }
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
