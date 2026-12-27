#!/usr/bin/env bash
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

failed=0

if git ls-files --error-unmatch -- .env >/dev/null 2>&1; then
  echo "ERROR: .env is tracked by git" >&2
  failed=1
fi

if git ls-files --error-unmatch -- secrets/deepseek.key >/dev/null 2>&1; then
  echo "ERROR: secrets/deepseek.key is tracked by git" >&2
  failed=1
fi

while IFS= read -r path; do
  if [ -n "$path" ] && [ "$path" != "secrets/.gitkeep" ]; then
    echo "ERROR: unexpected tracked file under secrets/: $path" >&2
    failed=1
  fi
done < <(git ls-files -- secrets)

while IFS= read -r path; do
  if [ -n "$path" ] && [ "$path" != "target/portal/.env" ]; then
    echo "ERROR: unexpected tracked .env file: $path" >&2
    failed=1
  fi
done < <(git ls-files | grep -E '(^|/)\.env$' || true)

if [ "$failed" -ne 0 ]; then
  exit 1
fi

echo "OK: real secret files are not tracked; only target/portal/.env (fictitious) is allowed"
