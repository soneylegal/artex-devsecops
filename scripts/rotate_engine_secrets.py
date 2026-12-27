#!/usr/bin/env python3
import argparse
import json
import os
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_COMPOSE_FILE = REPO_ROOT / "docker-compose.engine.yml"
SECRET_KEY_NAME = "secret.key"

HELPER_INSPECT = r'''
import hashlib, json, os, stat, sys
key_dir = sys.argv[1]
jwt_path = os.path.join(key_dir, "jwt.key")
secret_path = os.path.join(key_dir, "secret.key")
result = {"key_dir_exists": os.path.isdir(key_dir), "jwt_exists": os.path.isfile(jwt_path), "secret_exists": os.path.isfile(secret_path)}
if result["key_dir_exists"]:
    result["key_dir_mode"] = stat.S_IMODE(os.stat(key_dir).st_mode)
    result["key_dir_uid"] = os.stat(key_dir).st_uid
for name, path in (("jwt", jwt_path), ("secret", secret_path)):
    if os.path.isfile(path):
        st = os.stat(path)
        result[name + "_mode"] = stat.S_IMODE(st.st_mode)
        data = open(path, "rb").read()
        result[name + "_sha256"] = hashlib.sha256(data).hexdigest()
print(json.dumps(result, sort_keys=True))
'''

HELPER_GENERATE = r'''
import base64, json, os, secrets, sys
jwt_tmp, secret_tmp = sys.argv[1], sys.argv[2]
def write_new(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(data)
            handle.flush()
            os.fchmod(handle.fileno(), 0o600)
            os.fsync(handle.fileno())
    except Exception:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
write_new(jwt_tmp, secrets.token_hex(32) + "\n")
write_new(secret_tmp, base64.b64encode(os.urandom(32)).decode("ascii") + "\n")
print(json.dumps({"staged": True}))
'''

HELPER_COMMIT = r'''
import hashlib, json, os, stat, sys
key_dir, jwt_tmp, secret_tmp = sys.argv[1], sys.argv[2], sys.argv[3]
jwt_path = os.path.join(key_dir, "jwt.key")
secret_path = os.path.join(key_dir, "secret.key")
def digest(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()
before = {"jwt": digest(jwt_path), "secret": digest(secret_path)}
os.replace(secret_tmp, secret_path)
os.replace(jwt_tmp, jwt_path)
for path in (secret_path, jwt_path):
    os.chmod(path, 0o600)
os.chmod(key_dir, 0o700)
try:
    fd = os.open(key_dir, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
except OSError:
    pass
after = {"jwt": digest(jwt_path), "secret": digest(secret_path)}
print(json.dumps({
    "keys_changed": before["jwt"] != after["jwt"] and before["secret"] != after["secret"],
    "jwt_mode": stat.S_IMODE(os.stat(jwt_path).st_mode),
    "secret_mode": stat.S_IMODE(os.stat(secret_path).st_mode),
    "key_dir_mode": stat.S_IMODE(os.stat(key_dir).st_mode),
}, sort_keys=True))
'''

HELPER_CLEANUP = r'''
import os, sys
for path in sys.argv[1:]:
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    except OSError:
        pass
'''


class RotationError(Exception):
    pass


def run(cmd, *, input_text=None, capture=True, timeout=120):
    return subprocess.run(
        cmd,
        input=input_text,
        text=True,
        capture_output=capture,
        timeout=timeout,
        check=False,
    )


def docker_exec(container, args, *, input_text=None, timeout=120):
    return run(["docker", "exec", "-i", container] + list(args), input_text=input_text, timeout=timeout)


def run_helper(container, script, args, timeout=60):
    proc = docker_exec(container, ["python3", "-"] + list(args), input_text=script, timeout=timeout)
    if proc.returncode != 0:
        raise RotationError("container helper failed")
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    if not lines:
        raise RotationError("container helper returned no output")
    try:
        return json.loads(lines[-1])
    except json.JSONDecodeError as exc:
        raise RotationError("container helper returned invalid JSON") from exc


def resolve_container(args):
    if args.container:
        return args.container
    cmd = ["docker", "compose", "-f", str(Path(args.compose_file).resolve())]
    if args.project:
        cmd.extend(["-p", args.project])
    cmd.extend(["ps", "--status", "running", "-q", args.service])
    proc = run(cmd, timeout=30)
    if proc.returncode != 0:
        raise RotationError("could not query compose service container")
    names = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not names:
        raise RotationError(f"no running container found for service {args.service}")
    return names[0]


def container_running(container):
    proc = run(["docker", "inspect", "--format", "{{.State.Running}}", container], timeout=30)
    return proc.returncode == 0 and proc.stdout.strip() == "true"


def wait_ready(url, timeout):
    base = url.rstrip("/") + "/api/auth/status"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + timeout
    last_error = ""
    while time.monotonic() < deadline:
        try:
            with opener.open(base, timeout=3) as response:
                status = response.status
                payload = json.loads(response.read().decode("utf-8"))
            if status == 200 and isinstance(payload, dict) and "initialized" in payload:
                return status
        except (urllib.error.URLError, OSError, ValueError, json.JSONDecodeError) as exc:
            last_error = type(exc).__name__
        time.sleep(0.5)
    raise RotationError(f"panel did not become ready at {base}: {last_error or 'timeout'}")


def rotate(args):
    container = resolve_container(args)
    if not container_running(container):
        raise RotationError(f"container is not running: {container}")
    key_dir = args.key_dir.rstrip("/") or "/app/keys"
    inspect = run_helper(container, HELPER_INSPECT, [key_dir])
    if not inspect.get("key_dir_exists") or not inspect.get("jwt_exists") or not inspect.get("secret_exists"):
        raise RotationError(f"key files missing in {key_dir}; start the stack before rotating")
    suffix = secrets.token_hex(8)
    jwt_tmp = f"{key_dir}/.jwt.key.new.{suffix}"
    secret_tmp = f"{key_dir}/.secret.key.new.{suffix}"
    try:
        run_helper(container, HELPER_GENERATE, [jwt_tmp, secret_tmp])
        rotate_proc = docker_exec(
            container,
            [
                args.artex_bin,
                "-rotate-secrets",
                "-rotate-old-secret-file",
                f"{key_dir}/{SECRET_KEY_NAME}",
                "-rotate-new-secret-file",
                secret_tmp,
            ],
            timeout=args.rotate_timeout,
        )
        if rotate_proc.returncode != 0:
            detail = (rotate_proc.stderr or rotate_proc.stdout or "").strip().splitlines()
            message = detail[-1][:240] if detail else "unknown error"
            raise RotationError(f"database secret rotation failed: {message}")
        commit = run_helper(container, HELPER_COMMIT, [key_dir, jwt_tmp, secret_tmp])
        if not commit.get("keys_changed"):
            raise RotationError("key files were not replaced")
        modes_ok = (
            commit.get("jwt_mode") == 0o600
            and commit.get("secret_mode") == 0o600
            and commit.get("key_dir_mode") == 0o700
        )
        if not modes_ok:
            raise RotationError("unexpected key file permissions after rotation")
    finally:
        cleanup = run(
            ["docker", "exec", "-i", container, "python3", "-", jwt_tmp, secret_tmp],
            input_text=HELPER_CLEANUP,
            timeout=30,
        )
    restart = run(["docker", "restart", container], timeout=args.restart_timeout)
    if restart.returncode != 0:
        raise RotationError("container restart failed")
    status = wait_ready(args.url, args.wait_timeout)
    after = run_helper(container, HELPER_INSPECT, [key_dir])
    changed = (
        after.get("jwt_sha256") != inspect.get("jwt_sha256")
        and after.get("secret_sha256") != inspect.get("secret_sha256")
    )
    if not changed:
        raise RotationError("key hashes did not change after restart")
    modes_ok = (
        after.get("jwt_mode") == 0o600
        and after.get("secret_mode") == 0o600
        and after.get("key_dir_mode") == 0o700
    )
    if not modes_ok:
        raise RotationError("key permissions changed after restart")
    print(
        f"rotated=yes keys_rotated=yes modes=ok restarted=yes status={status}",
        flush=True,
    )
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Rotate ARTEX JWT/secret keys, re-encrypt DB secrets and invalidate sessions."
    )
    parser.add_argument("--container", help="panel container name (defaults to compose service lookup)")
    parser.add_argument("--compose-file", default=str(DEFAULT_COMPOSE_FILE))
    parser.add_argument("--project", help="compose project name when resolving the service container")
    parser.add_argument("--service", default="artex")
    parser.add_argument("--url", default=f"http://127.0.0.1:{os.environ.get('ARTEX_ENGINE_PORT', '8787')}")
    parser.add_argument("--key-dir", default="/app/keys")
    parser.add_argument("--artex-bin", default="/app/artex")
    parser.add_argument("--rotate-timeout", type=int, default=180)
    parser.add_argument("--restart-timeout", type=int, default=120)
    parser.add_argument("--wait-timeout", type=int, default=90)
    args = parser.parse_args(argv)
    try:
        return rotate(args)
    except (RotationError, subprocess.TimeoutExpired, OSError) as exc:
        print(f"rotation failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
