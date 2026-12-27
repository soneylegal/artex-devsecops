FROM ghcr.io/baarai/artex-worker:v0.7.2@sha256:a245e0c91c412c9bfdd0f19052f7f6a212775a9ab752344a97e852eaf0dd78b8

ARG INCLUDE_BROWSER=1
ARG NODE_VERSION=22.23.3
ARG NODE_SHA256=df450af89261115ef9f9e3830c3eeb2cc9213b63c720b1af623cb5dcbe2e02de
ARG PLAYWRIGHT_CLI_VERSION=0.1.27

USER 0:0
RUN if [ "${INCLUDE_BROWSER}" = "1" ]; then \
      apt-get update \
      && apt-get install -y --no-install-recommends ca-certificates curl xz-utils \
      && rm -rf /var/lib/apt/lists/* \
      && curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz" -o /tmp/node.tar.xz \
      && echo "${NODE_SHA256}  /tmp/node.tar.xz" | sha256sum -c - \
      && tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1 --no-same-owner \
      && rm -f /tmp/node.tar.xz \
      && node --version \
      && npm --version; \
    fi
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    NO_UPDATE_NOTIFIER=1 \
    CI=1 \
    WORDLISTS_DIR=/app/skills/api-recon/wordlists
RUN if [ "${INCLUDE_BROWSER}" = "1" ]; then \
      npm install -g "@playwright/cli@${PLAYWRIGHT_CLI_VERSION}" \
      && playwright-cli install-browser chromium --with-deps \
      && rm -rf /var/lib/apt/lists/* \
      && chmod -R a+rX /ms-playwright \
      && mv /usr/local/bin/playwright-cli /usr/local/bin/playwright-cli.real; \
    fi

RUN mv /usr/local/bin/artex-exec-wrap /usr/local/bin/artex-exec-wrap.real
COPY artex-exec-wrap-proxy.py /usr/local/bin/artex-exec-wrap
COPY playwright-cli-wrapper.sh /usr/local/bin/playwright-cli
RUN chmod 0755 /usr/local/bin/artex-exec-wrap /usr/local/bin/playwright-cli
USER 10001:10001
