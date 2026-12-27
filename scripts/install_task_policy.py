#!/usr/bin/env python3
import argparse
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
DEFAULT_IMAGE = "artex-engine-egress:0.7.2-policy1"
PROXY_UID = 10001
PROXY_GID = 10001


def validate_inputs(task_id: str, policy: Path, trusted_keys: Path) -> None:
    if not TASK_ID_RE.match(task_id):
        raise SystemExit(f"invalid task id: {task_id!r}")
    if not policy.is_file():
        raise SystemExit(f"policy file not found: {policy}")
    if not trusted_keys.is_file():
        raise SystemExit(f"trusted keys file not found: {trusted_keys}")
    if policy.stat().st_size == 0:
        raise SystemExit("policy file is empty")
    try:
        data = json.loads(trusted_keys.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"trusted keys file is not valid JSON: {exc}") from exc
    keys = data.get("keys") if isinstance(data, dict) else None
    if not isinstance(keys, dict) or not keys:
        raise SystemExit("trusted keys JSON must contain a non-empty 'keys' object")
    for key_id, encoded in keys.items():
        if not isinstance(key_id, str) or not key_id or not isinstance(encoded, str):
            raise SystemExit("trusted keys entries must map non-empty key ids to base64 strings")
        try:
            raw = base64.b64decode(encoded, validate=True)
        except Exception as exc:
            raise SystemExit(f"trusted key {key_id!r} is not valid base64") from exc
        if len(raw) != 32:
            raise SystemExit(f"trusted key {key_id!r} must decode to 32 bytes (Ed25519 public key)")


def _prepare_task_dir(target: Path) -> None:
    target.mkdir(parents=True, exist_ok=True)
    if os.geteuid() == 0:
        os.chown(target, PROXY_UID, PROXY_GID)
        os.chmod(target, 0o755)
        return
    st = target.stat()
    if st.st_uid == PROXY_UID:
        os.chmod(target, 0o755)
        return
    os.chmod(target, 0o777)


def install_direct(audit_root: Path, task_id: str, policy: Path, trusted_keys: Path) -> None:
    target = audit_root / task_id
    _prepare_task_dir(target)
    tmp_dir = Path(tempfile.mkdtemp(prefix=f".{task_id}.", dir=str(target)))
    try:
        for source, name in ((policy, "policy.yaml"), (trusted_keys, "trusted_keys.json")):
            dest = tmp_dir / name
            shutil.copyfile(source, dest)
            os.chmod(dest, 0o644)
            os.replace(dest, target / name)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def install_via_docker(image: str, audit_root: Path, task_id: str, policy: Path, trusted_keys: Path) -> None:
    audit_root.mkdir(parents=True, exist_ok=True)
    script = (
        'set -eu; '
        'mkdir -p "/audit/$TASK_ID"; '
        'cp /src/policy.yaml "/audit/$TASK_ID/policy.yaml"; '
        'cp /src/trusted_keys.json "/audit/$TASK_ID/trusted_keys.json"; '
        'chown 10001:10001 "/audit/$TASK_ID"; '
        'chmod 0755 "/audit/$TASK_ID"; '
        'chmod 0644 "/audit/$TASK_ID/policy.yaml" "/audit/$TASK_ID/trusted_keys.json"'
    )
    cmd = [
        "docker",
        "run",
        "--rm",
        "--user",
        "0:0",
        "--entrypoint",
        "/bin/sh",
        "-e",
        f"TASK_ID={task_id}",
        "-v",
        f"{policy.resolve()}:/src/policy.yaml:ro",
        "-v",
        f"{trusted_keys.resolve()}:/src/trusted_keys.json:ro",
        "-v",
        f"{audit_root.resolve()}:/audit",
        image,
        "-c",
        script,
    ]
    proc = subprocess.run(cmd, text=True, capture_output=True, check=False)
    if proc.returncode != 0:
        raise SystemExit(f"docker install failed:\n{proc.stdout}\n{proc.stderr}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Install a signed scope policy for a BaaRai task in the engine audit directory.")
    parser.add_argument("--task-id", required=True)
    parser.add_argument("--policy", required=True, type=Path)
    parser.add_argument("--trusted-keys", required=True, type=Path)
    parser.add_argument("--audit-root", default="engine-data/data/egress-audit", type=Path)
    parser.add_argument("--via-docker", action="store_true", help="copy as root using the custom egress proxy image")
    parser.add_argument("--image", default=DEFAULT_IMAGE)
    args = parser.parse_args()
    validate_inputs(args.task_id, args.policy, args.trusted_keys)
    if args.via_docker:
        install_via_docker(args.image, args.audit_root, args.task_id, args.policy, args.trusted_keys)
        mode = "docker"
    else:
        try:
            install_direct(args.audit_root, args.task_id, args.policy, args.trusted_keys)
        except PermissionError as exc:
            raise SystemExit(
                f"permission denied writing {exc.filename}; use --via-docker (image {args.image}) "
                "or ensure the audit directory is writable by the operator"
            ) from exc
        mode = "direct"
    print(f"installed signed policy for task {args.task_id} via {mode}: {args.audit_root / args.task_id}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
