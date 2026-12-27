#!/bin/sh
set -eu

BACKUP_DIR=/var/backups/partner-portal
mkdir -p "$BACKUP_DIR"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARCHIVE="$BACKUP_DIR/partner-data-$STAMP.tar.gz"
tar czf "$ARCHIVE" /opt/partner-portal/data /opt/partner-portal/.env
chmod 600 "$ARCHIVE"
printf 'backup written: %s\n' "$ARCHIVE"
