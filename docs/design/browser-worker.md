# Worker com browser (Node 22 + Playwright CLI + Chromium)

Implementa o [ADR-0025](../adr/0025-browser-worker.md). Objetivo: permitir que o agente/worker abra SPAs, execute JavaScript e navegue em rotas autenticadas no runner, mantendo o egress proxy autenticado, o escopo assinado e o sandbox read-only.

## 1. Imagem

`engine/worker/Dockerfile` (base pinada `ghcr.io/baarai/artex-worker:v0.7.2@sha256:a245e0c9...`; `ARG INCLUDE_BROWSER=1` por padrão no compose, `0` nos smokes não-browser):

- Node `v22.23.3` oficial (`sha256` pinado) em `/usr/local`;
- `@playwright/cli@0.1.27` global;
- Chromium completo + headless shell em `/ms-playwright` (`--with-deps`), leitura liberada para UID 10001;
- wrapper de egress (`artex-exec-wrap`) preservado e wrapper `playwright-cli` que define:
  - `HOME=/tmp`, `XDG_CACHE_HOME=/tmp/.cache`, `XDG_CONFIG_HOME=/tmp/.config` (rootfs read-only; `/tmp` é o único estado);
  - `PLAYWRIGHT_BROWSERS_PATH=/ms-playwright`, `PLAYWRIGHT_MCP_BROWSER=chromium`;
  - `PLAYWRIGHT_MCP_PROXY_SERVER` a partir de `HTTPS_PROXY`/`HTTP_PROXY` (credenciais do token efêmero do worker; nunca em argv);
  - `NO_UPDATE_NOTIFIER=1`, `CI=1`.

## 2. Uso/validação no runner

- Job CI dedicado `browser-worker-smoke` (`ARTEX_BROWSER_SMOKE=1`) roda em runner limpo para evitar disco cheio; `scripts/engine_integration_smoke.py` executa no worker real: `playwright-cli --version`, `playwright-cli open <target>/api/health` via proxy autenticado, `playwright-cli eval "document.body.innerText"` e confirma `integration-target` (`BROWSER_OK=1`); depois fecha o browser.
- Para SPA/JS o engajamento precisa de limites compatíveis com múltiplas conexões simultâneas de assets/API: ex. `limits: {requestsPerSecond: 5, maxConcurrent: 10}`. O default `1/1` do perfil read-only é para probes determinísticos e bloqueia chamadas concorrentes do browser (`max_concurrent`).
- Sessão autenticada: injetar o JWT de teste via cookie (`playwright-cli cookie-set strapi_jwt <jwt> --domain=... --path=/ --secure --sameSite=Lax`) ou storage state; não usar senha real/colar segredo em logs. O cookie `strapi_jwt` funciona com Nuxt/Strapi do `hmg`.
- Exemplo validado em `hmg.example.test`: browser abriu `/register` (formulário Nome completo/E-mail/CPF/Avançar), `/login`, injetou o JWT de teste e carregou a área autenticada (`MY AREA`, `/courses/me`, `/projects/me`); `api.example.test` permitido pelo `extra_domains`; hosts externos (vlibras/Google/autofill) negados pelo egress.
- `playwright-cli` está em `VALIDATION_COMMANDS` (autoaprovação de validação); egress/escopo/deny-list continuam aplicando a fronteira de rede. Mutações de browser (login/form/upload/clique que grava) devem ser tratadas com escopo/conta de teste e, em produção, aprovação explícita.

## 3. Limitações

- Build da imagem cresce (~Node + Chromium + deps) e fica mais lento; CI compila a imagem no job de integração (timeout 40m).
- HTTPS continua sem inspeção L7 no egress proxy: o proxy autoriza CONNECT por host/porta; o escopo de paths/métodos é aplicado por CLI determinístico/regras, não ao browser. Para produção, browser/agente exige controles compensatórios e aprovação.
- Playwright CLI é autoaprovado como ferramenta de validação; clicks/type/upload podem gerar mutações/estado no alvo — usar apenas em alvos autorizados e com conta de teste; não executar contra produção sem gate específico.
- O browser pode tentar hosts externos (fontes/plugins/login social); o egress nega fora do escopo e o app pode registrar erros de console; não permitir esses hosts sem decisão explícita.
- Logs de console/snapshots podem conter dados da página; não versionar; preservar somente evidências redigidas.
