#!/bin/sh
set -eu
REAL=/usr/local/bin/playwright-cli.real
export HOME="${PLAYWRIGHT_CLI_HOME:-/tmp}"
export XDG_CACHE_HOME="${XDG_CACHE_HOME:-/tmp/.cache}"
export XDG_CONFIG_HOME="${XDG_CONFIG_HOME:-/tmp/.config}"
export PLAYWRIGHT_BROWSERS_PATH="${PLAYWRIGHT_BROWSERS_PATH:-/ms-playwright}"
export PLAYWRIGHT_MCP_BROWSER="${PLAYWRIGHT_MCP_BROWSER:-chromium}"
export NO_UPDATE_NOTIFIER=1
export CI=1
mkdir -p "$XDG_CACHE_HOME" "$XDG_CONFIG_HOME" 2>/dev/null || true
if [ -f /etc/artex-capture/ca.pem ]; then
  export PLAYWRIGHT_MCP_IGNORE_HTTPS_ERRORS="${PLAYWRIGHT_MCP_IGNORE_HTTPS_ERRORS:-1}"
fi
if [ -z "${PLAYWRIGHT_MCP_CONFIG:-}" ]; then
  if [ -f /workspace/.playwright/cli.config.json ]; then
    export PLAYWRIGHT_MCP_CONFIG=/workspace/.playwright/cli.config.json
  elif [ -f /workspace/main/.playwright/cli.config.json ]; then
    export PLAYWRIGHT_MCP_CONFIG=/workspace/main/.playwright/cli.config.json
  fi
fi
if [ -z "${PLAYWRIGHT_MCP_BLOCKED_ORIGINS:-}" ]; then
  export PLAYWRIGHT_MCP_BLOCKED_ORIGINS="https://content-autofill.googleapis.com;https://accounts.google.com;https://www.google.com;https://google.com;https://www.gstatic.com;https://vlibras.gov.br;https://www.youtube.com;https://player.vimeo.com;https://cdnjs.cloudflare.com;https://fonts.googleapis.com;https://connectivitycheck.gstatic.com"
fi
if [ -z "${PLAYWRIGHT_MCP_PROXY_SERVER:-}" ]; then
  PROXY="${HTTPS_PROXY:-${HTTP_PROXY:-}}"
  if [ -n "$PROXY" ]; then
    export PLAYWRIGHT_MCP_PROXY_SERVER="$PROXY"
  fi
fi
exec "$REAL" "$@"
