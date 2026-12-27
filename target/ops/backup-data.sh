#!/bin/sh
set -eu

BACKUP_DIR=/var/backups/partner-portal
mkdir -p "$BACKUP_DIR"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARCHIVE="$BACKUP_DIR/partner-data-$STAMP.tar.gz"
files="/opt/partner-portal/data"
if [ -f /opt/partner-portal/.env ]; then
  files="$files /opt/partner-portal/.env"
fi
# shellcheck disable=SC2086
tar czf "$ARCHIVE" $files
chmod 600 "$ARCHIVE"
printf 'backup written: %s\n' "$ARCHIVE"
