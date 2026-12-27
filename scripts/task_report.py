#!/usr/bin/env python3
"""Download a sanitized task report from the control console API."""
import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

DEFAULT_URL = f"http://127.0.0.1:{os.environ.get('ARTEX_ENGINE_PORT', '8787')}"


def main(argv=None):
    parser = argparse.ArgumentParser(description="Fetch a sanitized ARTEX panel task report")
    parser.add_argument("--task-id", required=True)
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--output", default=None)
    parser.add_argument("--url", default=os.environ.get("ARTEX_CONTROL_URL") or DEFAULT_URL)
    parser.add_argument("--token", default=os.environ.get("ARTEX_CONTROL_TOKEN"))
    args = parser.parse_args(argv)
    if not args.token:
        print("error: provide --token or ARTEX_CONTROL_TOKEN", file=sys.stderr)
        return 2
    url = args.url.rstrip("/") + f"/control/tasks/{args.task_id}/report?format={args.format}"
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {args.token}", "Accept": "application/json, text/markdown"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=60) as response:
            data = response.read()
    except urllib.error.HTTPError as exc:
        print(f"error: HTTP {exc.code}: {exc.read().decode('utf-8', errors='replace')[:400]}", file=sys.stderr)
        return 1
    except (urllib.error.URLError, OSError) as exc:
        print(f"error: {type(exc).__name__}", file=sys.stderr)
        return 1
    if args.output:
        target = Path(args.output).expanduser()
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        info = {"task_id": args.task_id, "format": args.format, "output": str(target), "bytes": len(data)}
        if args.format == "json":
            try:
                parsed = json.loads(data.decode("utf-8"))
                info["status"] = (parsed.get("task") or {}).get("status")
                info["findings_count"] = len(parsed.get("findings") or [])
            except Exception:
                pass
        print(json.dumps(info, ensure_ascii=False))
    else:
        sys.stdout.write(data.decode("utf-8", errors="replace"))
        if data and not data.endswith(b"\n"):
            sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
