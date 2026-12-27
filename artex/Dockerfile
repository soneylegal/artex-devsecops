# syntax=docker/dockerfile:1.7
# Reconstrucao endurecida do ARTEX usado no video:
# - fonte fixada no commit f9642c1 do fork horizonl/ARTEX (branch english-ui)
# - frontend estatico compilado e embutido no binario Go via -tags embedui
# - runtime com Node v22.22.0 (tarball oficial + sha256), Playwright fixado e
#   Chromium pre-instalado; nada de curl|bash nem @latest.
# - somente linux/amd64 (ambiente do laboratorio).

ARG ARTEX_REPO=https://github.com/horizonl/ARTEX.git
ARG ARTEX_COMMIT=f9642c1da239964094e757c518d69ff7a81ffd2e

FROM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS webui
ARG ARTEX_REPO
ARG ARTEX_COMMIT
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN git init -q \
    && git remote add origin "$ARTEX_REPO" \
    && git fetch -q --depth 1 origin "$ARTEX_COMMIT" \
    && git checkout -q FETCH_HEAD \
    && test "$(git rev-parse HEAD)" = "$ARTEX_COMMIT"
WORKDIR /src/web
RUN --mount=type=cache,target=/root/.npm npm ci --ignore-scripts --no-audit --no-fund
RUN NEXT_TELEMETRY_DISABLED=1 npm run build:static

FROM golang:1.26.3-bookworm@sha256:386d475a660466863d9f8c766fec64d7fdad3edac2c6a05020c09534d71edb4b AS gobuild
ARG ARTEX_REPO
ARG ARTEX_COMMIT
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN git init -q \
    && git remote add origin "$ARTEX_REPO" \
    && git fetch -q --depth 1 origin "$ARTEX_COMMIT" \
    && git checkout -q FETCH_HEAD \
    && test "$(git rev-parse HEAD)" = "$ARTEX_COMMIT"
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY --from=webui /src/web/out/ /src/server/webui/dist/
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -buildvcs=false -tags embedui -o /out/artex ./cmd/artex \
    && ls -lh /out/artex

FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2 AS runtime
ARG NODE_VERSION=22.22.0
ARG NODE_SHA256=9aa8e9d2298ab68c600bd6fb86a6c13bce11a4eca1ba9b39d79fa021755d7c37
ARG PLAYWRIGHT_MCP_VERSION=0.0.86
ARG PLAYWRIGHT_CLI_VERSION=0.1.25
ARG PLAYWRIGHT_VERSION=1.65.1
ENV DEBIAN_FRONTEND=noninteractive \
    TZ=UTC \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    NEXT_TELEMETRY_DISABLED=1 \
    NODE_USE_ENV_PROXY=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       ca-certificates ripgrep curl wget vim-tiny git jq unzip xz-utils \
       dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap \
       procps iproute2 file less python3 \
    && rm -rf /var/lib/apt/lists/*

# Node do tarball oficial, conferido por SHA-256 (mesmo padrao do Dockerfile do video).
RUN curl -fsSL -o /tmp/node.tar.xz "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz" \
    && echo "${NODE_SHA256}  /tmp/node.tar.xz" | sha256sum -c - \
    && tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1 --no-same-owner \
    && rm /tmp/node.tar.xz \
    && node --version && npm --version

# Ferramentas de browser e Playwright em versoes fixas.
RUN npm install -g --no-audit --no-fund \
       "@playwright/mcp@${PLAYWRIGHT_MCP_VERSION}" \
       "@playwright/cli@${PLAYWRIGHT_CLI_VERSION}" \
       "playwright@${PLAYWRIGHT_VERSION}" \
    && playwright-cli --help >/dev/null \
    && playwright install --with-deps chromium \
    && npm cache clean --force \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
RUN mkdir -p /app/node_modules/@playwright /app/node_modules/.bin \
    && ln -s /usr/local/lib/node_modules/@playwright/mcp /app/node_modules/@playwright/mcp \
    && ln -s /usr/local/lib/node_modules/@playwright/cli /app/node_modules/@playwright/cli \
    && ln -s /usr/local/lib/node_modules/playwright /app/node_modules/playwright \
    && ln -s /usr/local/lib/node_modules/@playwright/mcp/cli.js /app/node_modules/.bin/playwright-mcp \
    && ln -s /usr/local/lib/node_modules/@playwright/cli/playwright-cli.js /app/node_modules/.bin/playwright-cli \
    && ln -s /usr/local/lib/node_modules/playwright/cli.js /app/node_modules/.bin/playwright
COPY --from=gobuild /out/artex /app/artex
COPY --from=webui /src/start.sh /app/start.sh
COPY --from=webui /src/skills/ /app/skills/
RUN chmod +x /app/artex /app/start.sh

# /app/data guarda Postgres local? nao: o banco fica no servico postgres. Aqui ficam
# artefatos, CA de captura e arquivos de execucao do proprio ARTEX.
VOLUME ["/app/data"]
EXPOSE 8787 8788
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
