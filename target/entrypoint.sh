#!/bin/bash
set -euo pipefail

if [ -z "${PORTAL_PASSWORD:-}" ]; then
  echo "PORTAL_PASSWORD is required" >&2
  exit 1
fi

printf 'portal:%s\n' "$PORTAL_PASSWORD" | chpasswd
mkdir -p /run/sshd /var/log/partner-portal /var/backups/partner-portal
chown -R portal:portal /opt/partner-portal/data

ssh-keygen -A >/dev/null
/usr/sbin/sshd -t
/usr/sbin/sshd -D -e &

exec setpriv --reuid=1000 --regid=1000 --init-groups --inh-caps=-all -- \
  /bin/bash -c 'cd /opt/partner-portal && exec /usr/local/bin/node /opt/partner-portal/node_modules/next/dist/bin/next start -H 0.0.0.0 -p 3000'
