# syntax=docker/dockerfile:1.7
FROM node:24.22.0-bookworm-slim@sha256:91acba91b842bec0bf7ea6f5e09c644c7ccad72c4996ed9616d861d1c7cd60d4 AS build
ENV NEXT_TELEMETRY_DISABLED=1
WORKDIR /opt/partner-portal
COPY portal/package.json portal/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY portal/ ./
RUN npm run build

FROM node:24.22.0-bookworm-slim@sha256:91acba91b842bec0bf7ea6f5e09c644c7ccad72c4996ed9616d861d1c7cd60d4 AS runtime
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    TZ=UTC

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       openssh-server sudo procps iproute2 curl python3-minimal \
       netcat-openbsd ca-certificates util-linux vim-tiny less \
    && rm -rf /var/lib/apt/lists/*

RUN (userdel -r node 2>/dev/null || true) \
    && (groupdel node 2>/dev/null || true) \
    && useradd -m -u 1000 -U -s /bin/bash portal

WORKDIR /opt/partner-portal
COPY --from=build /opt/partner-portal ./
COPY ops/ /opt/partner-portal/ops/
COPY sudoers/partner-portal-ops /etc/sudoers.d/partner-portal-ops
COPY sshd/10-lab.conf /etc/ssh/sshd_config.d/10-lab.conf
COPY entrypoint.sh /usr/local/bin/lab-entrypoint.sh

RUN chmod 0755 /usr/local/bin/lab-entrypoint.sh \
    && chmod 0440 /etc/sudoers.d/partner-portal-ops \
    && chmod 0644 /etc/ssh/sshd_config.d/10-lab.conf \
    && visudo -cf /etc/sudoers.d/partner-portal-ops \
    && chmod 0755 /opt/partner-portal/ops/rotate-logs.sh /opt/partner-portal/ops/backup-data.sh \
    && chown -R portal:portal /opt/partner-portal \
    && mkdir -p /var/log/partner-portal /var/backups/partner-portal /run/sshd

EXPOSE 22 3000
VOLUME ["/opt/partner-portal/data"]
ENTRYPOINT ["/usr/local/bin/lab-entrypoint.sh"]
