#!/usr/bin/env python3
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

REAL_WRAP = "/usr/local/bin/artex-exec-wrap.real"
BOOTSTRAP_PORT = 8088


def _bootstrap(host: str):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    url = f"http://{host}:{BOOTSTRAP_PORT}/bootstrap"
    last_error = None
    started = time.monotonic()
    for attempt in range(40):
        try:
            with opener.open(url, timeout=2) as response:
                payload = json.loads(response.read().decode("utf-8"))
            token = payload.get("token")
            if not isinstance(token, str) or not token:
                raise ValueError("bootstrap response missing token")
            return payload
        except (urllib.error.URLError, OSError, ValueError, json.JSONDecodeError) as exc:
            last_error = exc
            time.sleep(0.5)
    raise RuntimeError(f"proxy bootstrap failed after {attempt + 1} attempts in {time.monotonic() - started:.1f}s at {host}:{BOOTSTRAP_PORT}: {type(last_error).__name__}: {str(last_error)[:120]}")


def _with_credentials(host: str, port: int, token: str, scheme: str) -> str:
    token_q = urllib.parse.quote(token, safe="")
    return f"{scheme}://worker:{token_q}@{host}:{port}"


def main() -> int:
    args = sys.argv[1:]
    if args and args[0] in ("--init", "--kill-uid"):
        os.execv(REAL_WRAP, [REAL_WRAP] + args)
    env = os.environ.copy()
    proxy_raw = (
        env.get("HTTPS_PROXY")
        or env.get("HTTP_PROXY")
        or env.get("https_proxy")
        or env.get("http_proxy")
    )
    if not proxy_raw:
        print("egress proxy environment is missing", file=sys.stderr)
        return 1
    try:
        parsed = urllib.parse.urlsplit(proxy_raw)
        host = parsed.hostname
        port = parsed.port or 3128
    except ValueError:
        print("invalid egress proxy URL", file=sys.stderr)
        return 1
    if parsed.scheme != "http" or not host:
        print("unsupported egress proxy URL", file=sys.stderr)
        return 1
    try:
        payload = _bootstrap(host)
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        return 1
    token = payload["token"]
    http_url = _with_credentials(host, port, token, "http")
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        env[key] = http_url
    all_proxy = env.get("ALL_PROXY") or env.get("all_proxy")
    if all_proxy:
        try:
            ap = urllib.parse.urlsplit(all_proxy)
            if ap.hostname:
                socks_url = _with_credentials(
                    ap.hostname, ap.port or 1080, token, "socks5h"
                )
                env["ALL_PROXY"] = socks_url
                env["all_proxy"] = socks_url
        except ValueError:
            pass
    os.execve(REAL_WRAP, [REAL_WRAP] + args, env)


if __name__ == "__main__":
    raise SystemExit(main())
