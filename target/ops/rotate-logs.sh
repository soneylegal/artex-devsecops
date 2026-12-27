#!/bin/sh
set -eu

LOG_DIR=/var/log/partner-portal
mkdir -p "$LOG_DIR"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
printf '%s rotate-logs executed by uid=%s\n' "$STAMP" "$(id -u)" >> "$LOG_DIR/rotate-logs.log"
find "$LOG_DIR" -type f -name '*.log' -mtime +14 -exec truncate -s 0 {} \;
printf 'rotated logs in %s\n' "$LOG_DIR"
