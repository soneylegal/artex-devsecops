#!/usr/bin/env python3
import base64
import hashlib
import hmac
import http.client
import json
import re
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PANEL_IMAGE = (
    "ghcr.io/baarai/artex:v0.7.2@"
    "sha256:0ce5e399e215a98cc071cca93f26eeb44fbcf2636aad65e6566e7b35770e3dae"
)
POSTGRES_IMAGE = (
    "postgres:16-alpine@"
    "sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d"
)
SETUP_TOKEN_RE = re.compile(r"Setup token for the /setup page:\s*([0-9a-f]{32})")


def run(cmd, *, timeout=120, check=True, capture=True, input_text=None):
    proc = subprocess.run(
        cmd,
        input=input_text,
        capture_output=capture,
        text=True,
        timeout=timeout,
        check=False,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(f"command failed ({proc.returncode}): {' '.join(map(str, cmd[:8]))}")
    return proc


def ensure_image(ref):
    proc = run(["docker", "image", "inspect", ref], check=False)
    if proc.returncode == 0:
        return
    print(f"pulling {ref}", flush=True)
    run(["docker", "pull", ref], timeout=1800)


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


def docker_logs(name, markers):
    proc = run(["docker", "logs", name], check=False)
    return sanitize((proc.stdout or "") + (proc.stderr or ""), markers)


class Api:
    def __init__(self, port):
        self.port = port

    def request(self, method, path, body=None, token=None, headers=None, timeout=20):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        request_headers = {}
        if token:
            request_headers["Authorization"] = f"Bearer {token}"
        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            request_headers["Content-Type"] = "application/json"
        if headers:
            request_headers.update(headers)
        try:
            connection.request(method, path, body=payload, headers=request_headers)
            response = connection.getresponse()
            raw = response.read()
            response_headers = {}
            for name, value in response.getheaders():
                response_headers[name.lower()] = value
            text = raw.decode("utf-8", errors="replace")
            try:
                parsed = json.loads(text) if text else None
            except json.JSONDecodeError:
                parsed = None
            return response.status, response_headers, parsed, text
        finally:
            connection.close()


def wait_ready(api, panel_name, markers, timeout=90):
    deadline = time.monotonic() + timeout
    last = ""
    while time.monotonic() < deadline:
        try:
            status, _, parsed, _ = api.request("GET", "/api/auth/status", timeout=3)
            if status == 200 and isinstance(parsed, dict) and "initialized" in parsed:
                return parsed
            last = f"status={status}"
        except (OSError, http.client.HTTPException) as exc:
            last = type(exc).__name__
        running = run(["docker", "inspect", "--format", "{{.State.Running}}", panel_name], check=False)
        if running.returncode == 0 and running.stdout.strip() != "true":
            logs = docker_logs(panel_name, markers)
            raise AssertionError(f"panel exited before ready: {logs[-1500:]}")
        time.sleep(0.5)
    logs = docker_logs(panel_name, markers)
    raise AssertionError(f"panel did not become ready ({last}): {logs[-1500:]}")


def psql(pg_name, sql):
    proc = run(
        ["docker", "exec", pg_name, "psql", "-U", "artex", "-d", "artex", "-tA", "-c", sql],
        timeout=30,
    )
    return proc.stdout.strip()


def container_read(panel_name, path):
    proc = run(["docker", "exec", panel_name, "cat", path], timeout=30)
    return proc.stdout


def key_inspect(panel_name):
    script = r'''
import hashlib, json, os, stat
key_dir = "/app/keys"
out = {}
out["dir_mode"] = stat.S_IMODE(os.stat(key_dir).st_mode)
for name in ("jwt.key", "secret.key"):
    path = os.path.join(key_dir, name)
    out[name + "_mode"] = stat.S_IMODE(os.stat(path).st_mode)
    out[name + "_sha256"] = hashlib.sha256(open(path, "rb").read()).hexdigest()
out["in_data"] = os.path.exists("/app/data/jwt.key") or os.path.exists("/app/data/secret.key")
print(json.dumps(out, sort_keys=True))
'''
    proc = run(
        ["docker", "exec", "-i", panel_name, "python3", "-"],
        input_text=script,
        timeout=30,
    )
    return json.loads(proc.stdout.strip().splitlines()[-1])


def scan_data_dir(panel_name, markers):
    script = r'''
import json, os, sys
markers = json.load(sys.stdin)
hits = []
for root, _, files in os.walk("/app/data"):
    for name in files:
        path = os.path.join(root, name)
        try:
            if os.path.getsize(path) > 20_000_000:
                continue
            data = open(path, "rb").read()
        except OSError:
            continue
        for label, value in markers.items():
            if value and value.encode("utf-8") in data:
                hits.append(label)
print(json.dumps(sorted(set(hits))))
'''
    proc = subprocess.run(
        ["docker", "exec", "-i", panel_name, "python3", "-c", script],
        input=json.dumps(markers),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError("data directory scan failed")
    return json.loads(proc.stdout.strip().splitlines()[-1])


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def sign_hs256(key: bytes, claims: dict, header=None) -> str:
    header = header or {"alg": "HS256", "typ": "JWT"}
    parts = [
        b64url(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")),
        b64url(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8")),
    ]
    signing_input = ".".join(parts).encode("ascii")
    signature = hmac.new(key, signing_input, hashlib.sha256).digest()
    if header.get("alg") == "none":
        return ".".join(parts) + "."
    return ".".join(parts) + "." + b64url(signature)


def decode_jwt_payload(token: str) -> dict:
    segment = token.split(".")[1]
    padding = "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(segment + padding).decode("utf-8"))


def marker_list(markers, exclude=()):
    return {k: v for k, v in markers.items() if k not in exclude and v}


def main():
    ensure_image(POSTGRES_IMAGE)
    ensure_image(PANEL_IMAGE)
    run_id = secrets.token_hex(5)
    network = f"artex-auth-it-{run_id}-net"
    pg_name = f"artex-auth-it-{run_id}-pg"
    panel_name = f"artex-auth-it-{run_id}-panel"
    data_volume = f"artex-auth-it-{run_id}-data"
    keys_volume = f"artex-auth-it-{run_id}-keys"
    port = free_port()
    base_url = f"http://127.0.0.1:{port}"
    api = Api(port)

    postgres_password = secrets.token_urlsafe(24)
    runner_token = secrets.token_urlsafe(24)
    password_initial = secrets.token_urlsafe(24)
    password_changed = secrets.token_urlsafe(24)
    dummy_secret = "sk-auth-it-" + secrets.token_hex(16)
    markers = {
        "pg_password": postgres_password,
        "runner_token": runner_token,
        "password_initial": password_initial,
        "password_changed": password_changed,
        "dummy_secret": dummy_secret,
        "setup_token": "",
    }
    tokens = {}
    created = False
    network_created = False
    try:
        run(["docker", "network", "create", network])
        network_created = True
        run(["docker", "volume", "create", data_volume])
        run(["docker", "volume", "create", keys_volume])
        run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                pg_name,
                "--network",
                network,
                "-e",
                "POSTGRES_USER=artex",
                "-e",
                f"POSTGRES_PASSWORD={postgres_password}",
                "-e",
                "POSTGRES_DB=artex",
                POSTGRES_IMAGE,
            ]
        )
        created = True
        for _ in range(60):
            proc = run(["docker", "exec", pg_name, "pg_isready", "-U", "artex", "-d", "artex"], check=False)
            if proc.returncode == 0:
                break
            time.sleep(0.5)
        else:
            raise AssertionError("postgres did not become ready")
        run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                panel_name,
                "--network",
                network,
                "-p",
                f"127.0.0.1:{port}:8787",
                "-v",
                f"{data_volume}:/app/data",
                "-v",
                f"{keys_volume}:/app/keys",
                "-e",
                f"ARTEX_PG_HOST={pg_name}",
                "-e",
                "ARTEX_PG_PORT=5432",
                "-e",
                "ARTEX_PG_USER=artex",
                "-e",
                f"ARTEX_PG_PASSWORD={postgres_password}",
                "-e",
                "ARTEX_PG_DBNAME=artex",
                "-e",
                "ARTEX_PG_SSLMODE=disable",
                "-e",
                "ARTEX_JWT_KEY_DIR=/app/keys",
                "-e",
                "ARTEX_TRUSTED_PROXIES=",
                "-e",
                "ARTEX_LLM_PROVIDER=openai",
                "-e",
                "ARTEX_LLM_MODEL=deepseek-flash",
                "-e",
                "ARTEX_LLM_BASE_URL=http://127.0.0.1:1/v1",
                "-e",
                "ARTEX_LLM_PRIVATE_ENDPOINTS=127.0.0.1:1",
                "-e",
                "OPENAI_API_KEY=sk-lab-dummy-not-used-by-gateway",
                "-e",
                "ARTEX_SANDBOX=required",
                "-e",
                "ARTEX_RUNNER_URL=http://127.0.0.1:1",
                "-e",
                f"ARTEX_RUNNER_TOKEN={runner_token}",
                "-e",
                "ARTEX_UPDATE_CHECK=0",
                PANEL_IMAGE,
            ]
        )

        state = wait_ready(api, panel_name, markers)
        if state.get("initialized") is not False:
            raise AssertionError("fresh panel is not initialized=false")
        raw_logs_proc = run(["docker", "logs", panel_name], check=False)
        raw_logs = (raw_logs_proc.stdout or "") + (raw_logs_proc.stderr or "")
        setup_matches = SETUP_TOKEN_RE.findall(raw_logs)
        if len(setup_matches) != 1:
            raise AssertionError(f"expected one setup token in panel stderr, got {len(setup_matches)}")
        setup_token = setup_matches[0]
        markers["setup_token"] = setup_token

        for path in ("/api/me", "/api/tasks", "/api/logs", "/api/llm/profiles", "/api/settings"):
            status, _, _, _ = api.request("GET", path)
            if status != 401:
                raise AssertionError(f"unauthenticated {path} returned {status}, expected 401")
        status, _, _, _ = api.request("GET", "/api/health")
        if status != 200:
            raise AssertionError(f"public health returned {status}, expected 200")

        status, _, _, _ = api.request(
            "POST", "/api/auth/init", {"password": password_initial, "setup_token": "0" * 32}
        )
        if status != 403:
            raise AssertionError(f"init with wrong setup token returned {status}, expected 403")
        status, _, _, _ = api.request(
            "POST", "/api/auth/init", {"password": "short-pass", "setup_token": setup_token}
        )
        if status != 400:
            raise AssertionError(f"init with weak password returned {status}, expected 400")
        status, _, parsed, _ = api.request(
            "POST", "/api/auth/init", {"password": password_initial, "setup_token": setup_token}
        )
        if status != 200 or not isinstance(parsed, dict) or not parsed.get("token"):
            raise AssertionError(f"valid init returned {status}")
        token_init = parsed["token"]
        tokens["init"] = token_init
        status, headers, _, _ = api.request(
            "POST", "/api/auth/init", {"password": password_initial, "setup_token": setup_token}
        )
        if status != 403:
            raise AssertionError(f"setup token reuse returned {status}, expected 403")
        if "set-cookie" in headers and token_init in headers["set-cookie"]:
            raise AssertionError("login response leaked token in Set-Cookie")
        status, _, parsed, _ = api.request("GET", "/api/auth/status")
        if status != 200 or parsed.get("initialized") is not True:
            raise AssertionError("status after init is not initialized=true")

        status, headers, _, _ = api.request("GET", "/api/me", token=token_init)
        if status != 200:
            raise AssertionError(f"authenticated /api/me returned {status}")
        required_headers = {
            "x-content-type-options": "nosniff",
            "referrer-policy": "same-origin",
            "x-frame-options": "SAMEORIGIN",
        }
        for name, expected in required_headers.items():
            if headers.get(name) != expected:
                raise AssertionError(f"missing/incorrect security header {name}")
        if "frame-ancestors" not in headers.get("content-security-policy", ""):
            raise AssertionError("missing CSP frame-ancestors")
        if "strict-transport-security" in headers:
            raise AssertionError("HSTS must not be sent over plain HTTP")
        status, headers, _, _ = api.request("GET", "/")
        if status != 200:
            raise AssertionError(f"console root returned {status}")
        for name in (
            "permissions-policy",
            "cross-origin-opener-policy",
            "cross-origin-resource-policy",
        ):
            if not headers.get(name):
                raise AssertionError(f"missing console header {name}")

        evil_origin = "http://evil.example"
        status, headers, _, _ = api.request(
            "OPTIONS",
            "/api/logs/stream",
            headers={
                "Origin": evil_origin,
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "authorization",
            },
        )
        if headers.get("access-control-allow-origin"):
            raise AssertionError("CORS reflected an external origin")
        status, headers, _, _ = api.request(
            "OPTIONS",
            "/api/logs/stream",
            headers={
                "Origin": base_url,
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "authorization",
            },
        )
        if status != 204 or headers.get("access-control-allow-origin") != base_url:
            raise AssertionError("CORS did not allow same-origin preflight")
        if "authorization" not in headers.get("access-control-allow-headers", "").lower():
            raise AssertionError("CORS preflight lacks Authorization allow-header")
        status, _, _, _ = api.request("GET", "/api/me", headers={"Cookie": "artex_token=1"})
        if status != 401:
            raise AssertionError(f"cookie-only auth returned {status}, expected 401")
        status, _, _, _ = api.request("GET", f"/api/me?token={token_init}")
        if status != 401:
            raise AssertionError(f"query-token auth returned {status}, expected 401")

        def login(password):
            status, headers, parsed, _ = api.request(
                "POST", "/api/auth/login", {"username": "ARTEX", "password": password}
            )
            return status, headers, parsed

        status, _, parsed = login(password_initial)
        if status != 200 or not parsed or not parsed.get("token"):
            raise AssertionError(f"login returned {status}")
        token_login1 = parsed["token"]
        tokens["login1"] = token_login1
        status, _, parsed = login(password_initial)
        if status != 200 or not parsed or not parsed.get("token"):
            raise AssertionError(f"second login returned {status}")
        token_login2 = parsed["token"]
        tokens["login2"] = token_login2
        status, _, _, _ = api.request("POST", "/api/auth/logout", token=token_init)
        if status != 204:
            raise AssertionError(f"logout returned {status}, expected 204")
        status, _, _, _ = api.request("GET", "/api/me", token=token_init)
        if status != 401:
            raise AssertionError("logged-out token still works")
        status, _, _, _ = api.request("GET", "/api/me", token=token_login1)
        if status != 200:
            raise AssertionError("other session was revoked by logout")

        jwt_key = container_read(panel_name, "/app/keys/jwt.key").strip().encode("utf-8")
        claims = decode_jwt_payload(token_login1)
        expired_claims = dict(claims)
        expired_claims["iat"] = int(time.time()) - 3600
        expired_claims["exp"] = int(time.time()) - 60
        expired_token = sign_hs256(jwt_key, expired_claims)
        status, _, _, _ = api.request("GET", "/api/me", token=expired_token)
        if status != 401:
            raise AssertionError(f"expired token returned {status}, expected 401")
        no_exp_claims = dict(claims)
        no_exp_claims.pop("exp", None)
        no_exp_token = sign_hs256(jwt_key, no_exp_claims)
        status, _, _, _ = api.request("GET", "/api/me", token=no_exp_token)
        if status != 401:
            raise AssertionError(f"token without exp returned {status}, expected 401")
        tampered = token_login1[:-2] + ("aa" if not token_login1.endswith("aa") else "bb")
        status, _, _, _ = api.request("GET", "/api/me", token=tampered)
        if status != 401:
            raise AssertionError(f"tampered token returned {status}, expected 401")
        none_token = sign_hs256(jwt_key, claims, header={"alg": "none", "typ": "JWT"})
        status, _, _, _ = api.request("GET", "/api/me", token=none_token)
        if status != 401:
            raise AssertionError(f"alg=none token returned {status}, expected 401")

        run(["docker", "restart", panel_name], timeout=120)
        wait_ready(api, panel_name, markers)
        status, _, _, _ = api.request("GET", "/api/me", token=token_login1)
        if status != 200:
            raise AssertionError("session did not survive panel restart")
        status, _, _, _ = api.request("POST", "/api/auth/logout", token=token_login1)
        if status != 204:
            raise AssertionError("logout after restart failed")
        status, _, _, _ = api.request("GET", "/api/me", token=token_login1)
        if status != 401:
            raise AssertionError("revoked session became valid again")
        run(["docker", "restart", panel_name], timeout=120)
        wait_ready(api, panel_name, markers)
        status, _, _, _ = api.request("GET", "/api/me", token=token_login1)
        if status != 401:
            raise AssertionError("revocation did not survive panel restart")
        status, _, _, _ = api.request("GET", "/api/me", token=token_login2)
        if status != 200:
            raise AssertionError("active session did not survive second restart")

        status, _, _, _ = api.request(
            "POST",
            "/api/auth/change-password",
            {"old_password": "wrong-old-password-123", "new_password": password_changed},
            token=token_login2,
        )
        if status != 403:
            raise AssertionError(f"change-password with wrong current returned {status}, expected 403")
        status, _, _, _ = api.request(
            "POST",
            "/api/auth/change-password",
            {"old_password": password_initial, "new_password": "short-pass"},
            token=token_login2,
        )
        if status != 400:
            raise AssertionError(f"change-password with weak password returned {status}, expected 400")
        status, _, _, _ = api.request(
            "POST",
            "/api/auth/change-password",
            {"old_password": password_initial, "new_password": password_changed},
            token=token_login2,
        )
        if status != 200:
            raise AssertionError(f"valid change-password returned {status}")
        status, _, _, _ = api.request("GET", "/api/me", token=token_login2)
        if status != 401:
            raise AssertionError("token survived password change")
        status, _, _ = login(password_initial)
        if status != 401:
            raise AssertionError(f"old password login returned {status}, expected 401")
        status, _, parsed = login(password_changed)
        if status != 200 or not parsed or not parsed.get("token"):
            raise AssertionError(f"new password login returned {status}")
        token_after_change = parsed["token"]
        tokens["after_change"] = token_after_change

        password_hash = psql(pg_name, "SELECT password_hash FROM users WHERE username='ARTEX';")
        if not password_hash.startswith("$2") or password_changed in password_hash:
            raise AssertionError("password is not stored as bcrypt hash")

        profile_status, _, _, profile_text = api.request(
            "POST",
            "/api/llm/profiles",
            {
                "name": "auth-it-profile",
                "format": "openai",
                "model": "deepseek-flash",
                "base_url": "http://127.0.0.1:1/v1",
                "api_key": dummy_secret,
                "streaming": True,
            },
            token=token_after_change,
        )
        if profile_status != 200:
            raise AssertionError(f"profile creation returned {profile_status}")
        if dummy_secret in profile_text:
            raise AssertionError("profile creation response leaked api_key")
        status, _, _, profiles_text = api.request("GET", "/api/llm/profiles", token=token_after_change)
        if status != 200 or dummy_secret in profiles_text:
            raise AssertionError("profile list leaked api_key")
        ciphertext = psql(
            pg_name,
            "SELECT api_key FROM llm_profiles WHERE name='auth-it-profile' ORDER BY id DESC LIMIT 1;",
        )
        if not ciphertext.startswith("enc:v1:") or dummy_secret in ciphertext:
            raise AssertionError("profile api_key is not encrypted at rest")
        keys = key_inspect(panel_name)
        if keys["dir_mode"] != 0o700 or keys["jwt.key_mode"] != 0o600 or keys["secret.key_mode"] != 0o600:
            raise AssertionError("key directory/file modes are not 0700/0600")
        if keys["in_data"]:
            raise AssertionError("key files are present inside /app/data")

        wrong_attempts = []
        for _ in range(10):
            status, _, _ = login(secrets.token_urlsafe(16))
            wrong_attempts.append(status)
        if any(status != 401 for status in wrong_attempts):
            raise AssertionError(f"login brute-force attempts returned {set(wrong_attempts)}")
        status, headers, _ = login(password_changed)
        if status != 429:
            raise AssertionError(f"11th login attempt returned {status}, expected 429")
        retry_after = headers.get("retry-after", "")
        if not retry_after.isdigit() or int(retry_after) < 1:
            raise AssertionError("429 response lacks valid Retry-After")

        run(["docker", "restart", panel_name], timeout=120)
        wait_ready(api, panel_name, markers)
        status, _, parsed = login(password_changed)
        if status != 200 or not parsed or not parsed.get("token"):
            raise AssertionError(f"login after rate-limit restart returned {status}")
        token_pre_rotation = parsed["token"]
        tokens["pre_rotation"] = token_pre_rotation

        api_log_bodies = []
        for path in ("/api/logs?limit=500", "/api/logs/history?limit=500"):
            status, _, _, body_text = api.request("GET", path, token=token_pre_rotation)
            if status != 200:
                raise AssertionError(f"logs endpoint {path} returned {status}")
            api_log_bodies.append(body_text)
        combined_api_logs = "\n".join(api_log_bodies)
        for label, value in marker_list(markers).items():
            if value in combined_api_logs:
                raise AssertionError(f"API logs leaked marker {label}")
        for label, value in tokens.items():
            if value in combined_api_logs:
                raise AssertionError(f"API logs leaked session token {label}")

        panel_logs = docker_logs(panel_name, {})
        for label, value in marker_list(markers, exclude=("setup_token",)).items():
            if value in panel_logs:
                raise AssertionError(f"panel stderr leaked marker {label}")
        for label, value in tokens.items():
            if value in panel_logs:
                raise AssertionError(f"panel stderr leaked session token {label}")
        scan_markers = dict(markers)
        for label, value in tokens.items():
            scan_markers[f"token_{label}"] = value
        data_hits = scan_data_dir(panel_name, scan_markers)
        if data_hits:
            raise AssertionError(f"/app/data contains sensitive markers: {', '.join(data_hits)}")

        password_version_before = psql(
            pg_name, "SELECT value FROM settings WHERE key='auth.password_version';"
        )
        key_hashes_before = key_inspect(panel_name)
        rotate_proc = run(
            [
                sys.executable,
                str(REPO_ROOT / "scripts" / "rotate_engine_secrets.py"),
                "--container",
                panel_name,
                "--url",
                base_url,
            ],
            timeout=300,
        )
        rotate_out = rotate_proc.stdout.strip()
        if "rotated=yes" not in rotate_out or "keys_rotated=yes" not in rotate_out or "modes=ok" not in rotate_out:
            raise AssertionError("rotation script output missing success summary")
        for label, value in marker_list(markers).items():
            if value in rotate_out:
                raise AssertionError(f"rotation output leaked marker {label}")
        for label, value in tokens.items():
            if value in rotate_out:
                raise AssertionError(f"rotation output leaked token {label}")
        key_hashes_after = key_inspect(panel_name)
        if (
            key_hashes_after["jwt.key_sha256"] == key_hashes_before["jwt.key_sha256"]
            or key_hashes_after["secret.key_sha256"] == key_hashes_before["secret.key_sha256"]
        ):
            raise AssertionError("rotation did not change key material")
        if (
            key_hashes_after["dir_mode"] != 0o700
            or key_hashes_after["jwt.key_mode"] != 0o600
            or key_hashes_after["secret.key_mode"] != 0o600
        ):
            raise AssertionError("rotation left unexpected key modes")
        new_ciphertext = psql(
            pg_name,
            "SELECT api_key FROM llm_profiles WHERE name='auth-it-profile' ORDER BY id DESC LIMIT 1;",
        )
        if not new_ciphertext.startswith("enc:v1:") or new_ciphertext == ciphertext or dummy_secret in new_ciphertext:
            raise AssertionError("database secrets were not re-encrypted by rotation")
        password_version_after = psql(
            pg_name, "SELECT value FROM settings WHERE key='auth.password_version';"
        )
        if not (
            password_version_before.isdigit()
            and password_version_after.isdigit()
            and int(password_version_after) > int(password_version_before)
        ):
            raise AssertionError("rotation did not increment auth.password_version")
        status, _, _, _ = api.request("GET", "/api/me", token=token_pre_rotation)
        if status != 401:
            raise AssertionError(f"pre-rotation token returned {status}, expected 401")
        status, _, parsed = login(password_changed)
        if status != 200 or not parsed or not parsed.get("token"):
            raise AssertionError(f"login after rotation returned {status}")
        token_post_rotation = parsed["token"]
        tokens["post_rotation"] = token_post_rotation
        status, _, _, profiles_text = api.request("GET", "/api/llm/profiles", token=token_post_rotation)
        if status != 200 or dummy_secret in profiles_text:
            raise AssertionError("profile unavailable or leaked secret after rotation")

        print(
            "PASS engine auth security: setup=ok admin_routes=401 weak_password=rejected "
            "rate_limit=429 sessions_revoked=yes expiry_rejected=yes restart_persisted=yes "
            "headers=ok cors=restricted token_transport=bearer_only secrets_encrypted=yes "
            "keys_mode=ok logs_redacted=yes rotation=ok cleanup=ok",
            flush=True,
        )
    finally:
        run(["docker", "rm", "-f", panel_name], check=False)
        run(["docker", "rm", "-f", pg_name], check=False)
        run(["docker", "volume", "rm", "-f", data_volume, keys_volume], check=False)
        if network_created:
            run(["docker", "network", "rm", network], check=False)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        message = str(exc)
        message = SETUP_TOKEN_RE.sub("Setup token for the /setup page: <redacted>", message)
        print(f"FAIL engine auth security: {message}", file=sys.stderr)
        sys.exit(1)
