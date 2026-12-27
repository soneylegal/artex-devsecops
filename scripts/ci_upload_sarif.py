#!/usr/bin/env python3
"""Upload a SARIF file to GitHub Code Scanning using the REST API."""
import base64
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "gw"))
try:
    from gateway import evidence_bundle
except Exception:
    evidence_bundle = None


def sanitize(text, token):
    text = "" if text is None else str(text)
    if token:
        text = text.replace(token, "<redacted>")
    if evidence_bundle is not None:
        try:
            text, _ = evidence_bundle.redact_text(text)
        except Exception:
            pass
    return "".join(ch if ch in ("\n", "\t") or ord(ch) >= 32 else " " for ch in text)[:500]


def upload(env=None):
    env = dict(os.environ if env is None else env)
    sarif_file = env.get("ARTEX_SARIF_FILE") or env.get("INPUT_SARIF_FILE", "")
    repo = env.get("GITHUB_REPOSITORY", "")
    token = env.get("GH_TOKEN") or env.get("GITHUB_TOKEN", "")
    commit_sha = (env.get("INPUT_COMMIT_SHA") or env.get("GITHUB_SHA", "")).strip()
    ref = (env.get("INPUT_REF") or env.get("GITHUB_REF", "")).strip()
    if not sarif_file or not Path(sarif_file).is_file():
        print("error: SARIF file unavailable for upload", file=sys.stderr)
        return 1
    if not token or not repo or "/" not in repo or not commit_sha or not ref:
        print("error: missing GitHub upload context/token", file=sys.stderr)
        return 1
    data = Path(sarif_file).read_bytes()
    if len(data) > 10 * 1024 * 1024:
        print("error: SARIF file exceeds GitHub 10 MB upload limit", file=sys.stderr)
        return 1
    payload = json.dumps({
        "commit_sha": commit_sha,
        "ref": ref,
        "sarif": base64.b64encode(data).decode("ascii"),
        "tool_name": "ARTEX",
    }).encode("utf-8")
    req = urllib.request.Request(
        f"https://api.github.com/repos/{repo}/code-scanning/sarifs",
        data=payload,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as response:
            raw = response.read()
            parsed = json.loads(raw.decode("utf-8")) if raw else {}
            print(json.dumps({"uploaded": True, "id": parsed.get("id"), "url": parsed.get("url")}, sort_keys=True))
            return 0
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")
        print(f"error: GitHub SARIF upload failed: HTTP {exc.code} {sanitize(detail, token)}", file=sys.stderr)
        return 1
    except (urllib.error.URLError, OSError, ValueError) as exc:
        print(f"error: GitHub SARIF upload failed: {type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(upload())
