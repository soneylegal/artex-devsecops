#!/usr/bin/env python3
"""Verify production image labels, environment variables and layer paths."""
import argparse
import json
import re
import subprocess
import sys

ALLOWED_ENV = {
    "PATH", "LANG", "GPG_KEY", "PYTHON_VERSION", "PYTHON_SHA256",
    "PYTHONDONTWRITEBYTECODE", "PYTHONUNBUFFERED", "TZ", "PYTHONPATH",
    "HOME", "TERM", "WORDLISTS_DIR", "FFUF_WORDLISTS_DIR",
    "PLAYWRIGHT_BROWSERS_PATH", "NO_UPDATE_NOTIFIER", "CI",
}
ENV_VALUE_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_-]{12,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"postgres(?:ql)?://[^\s:/]+:[^\s@]+@"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"Bearer\s+[A-Za-z0-9._-]{12,}"),
]
SENSITIVE_LAYER = re.compile(
    r"(?i)(^|/)(\.env($|\.)|[^/]*\.key$|signing\.key|deepseek\.key|[^/]*(secret|credential|password)[^/]*)"
)


def _inspect(image):
    proc = subprocess.run(
        ["docker", "image", "inspect", image], capture_output=True, text=True, check=False
    )
    if proc.returncode != 0:
        raise RuntimeError(f"docker image inspect failed for {image}: {proc.stderr[-300:]}")
    data = json.loads(proc.stdout)
    if not isinstance(data, list) or not data:
        raise RuntimeError(f"no inspect data for {image}")
    return data[0]


def _layer_paths(image):
    saver = subprocess.Popen(
        ["docker", "save", image], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
    )
    lister = subprocess.Popen(
        ["tar", "-tf", "-"], stdin=saver.stdout, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, text=True,
    )
    if saver.stdout is not None:
        saver.stdout.close()
    suspicious = []
    count = 0
    assert lister.stdout is not None
    for line in lister.stdout:
        count += 1
        path = line.strip()
        if path and SENSITIVE_LAYER.search(path):
            suspicious.append(path[:240])
    lister.wait()
    saver.wait()
    if saver.returncode != 0:
        raise RuntimeError(f"docker save failed for {image}")
    return count, suspicious


def verify_image(image, expected_source):
    config = _inspect(image).get("Config", {}) or {}
    labels = config.get("Labels", {}) or {}
    env = config.get("Env", []) or []
    errors = []
    warnings = []
    source = labels.get("org.opencontainers.image.source", "")
    if source != expected_source:
        errors.append(f"unexpected source label: {source!r}")
    env_keys = []
    for item in env:
        key, _, value = str(item).partition("=")
        env_keys.append(key)
        if key not in ALLOWED_ENV:
            errors.append(f"unexpected env variable: {key}")
        for pat in ENV_VALUE_PATTERNS:
            if pat.search(value):
                errors.append(f"sensitive pattern in env {key}")
    for key, value in labels.items():
        if re.search(r"(?i)(secret|token|password|credential)", str(key)) and str(value).strip():
            warnings.append(f"label {key} looks sensitive")
        for pat in ENV_VALUE_PATTERNS:
            if pat.search(str(value)):
                errors.append(f"sensitive pattern in label {key}")
    layer_count, suspicious = _layer_paths(image)
    if suspicious:
        errors.append(f"sensitive layer path(s): {suspicious[:5]}")
    return {
        "image": image,
        "source": source,
        "env_keys": env_keys,
        "labels_checked": sorted(labels),
        "layer_entries": layer_count,
        "suspicious_layers": suspicious[:5],
        "warnings": warnings,
        "errors": errors,
        "ok": not errors,
    }


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("images", nargs="+")
    parser.add_argument("--expected-source", default="https://github.com/soneylegal/artex-devsecops")
    args = parser.parse_args(argv)
    results = []
    failed = False
    for image in args.images:
        try:
            result = verify_image(image, args.expected_source)
        except Exception as exc:
            result = {"image": image, "ok": False, "errors": [str(exc)]}
        results.append(result)
        failed = failed or not result["ok"]
    print(json.dumps({"ok": not failed, "images": results}, indent=2, ensure_ascii=False))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
