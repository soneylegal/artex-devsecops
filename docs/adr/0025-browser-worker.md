# ADR-0025 — Worker com Node 22, Playwright CLI e Chromium

- **Status:** Aceito (2026-12-25)
- **Relacionados:** [ADR-0001](0001-engine-baseline.md), [ADR-0003](0003-engine-sandbox-egress.md), [ADR-0007](0007-approvals-risk-kill-switch.md), [ADR-0023](0023-discover-read-only.md), [ADR-0024](0024-engagement-profiles.md), [`docs/design/browser-worker.md`](../design/browser-worker.md), [`docs/engine.md`](../engine.md), [`docs/security/threat-model.md`](../security/threat-model.md)

## Contexto

O `discover` determinístico não executa JavaScript; o `hmg.example.test` é uma SPA Nuxt/Strapi e retorna a mesma página sem links/formulários HTML, bloqueando a validação de `/register`, `/login` e rotas autenticadas. A imagem base do worker (`ghcr.io/baarai/artex-worker:v0.7.2`) tem Debian 12, Python e ferramentas de rede, mas **não tem Chromium/Playwright nem Node ≥20**; a skill `playwright-cli` existe apenas como documentação em `/app/skills`. O worker roda com UID 10001, rootfs read-only, `cap_drop ALL`, `no-new-privileges`, `/tmp` gravável e egress obrigatório pelo proxy autenticado.

## Decisão

1. **Imagem de worker customizada** (`engine/worker/Dockerfile`): baixa Node `v22.23.3` oficial com SHA-256 pinado, instala `@playwright/cli@0.1.27` e Chromium completo (`playwright-cli install-browser chromium --with-deps`) em `/ms-playwright` legível pelo UID 10001; remove listas apt; mantém o wrapper de egress existente (`artex-exec-wrap`) e o `artex-exec-wrap.real`.
2. **Wrapper `playwright-cli`** (`engine/worker/playwright-cli-wrapper.sh`): fixa `HOME=/tmp`, `XDG_CACHE_HOME=/tmp/.cache`, `XDG_CONFIG_HOME=/tmp/.config`, `PLAYWRIGHT_BROWSERS_PATH=/ms-playwright`, `PLAYWRIGHT_MCP_BROWSER=chromium`, `NO_UPDATE_NOTIFIER=1`/`CI=1`; propaga `HTTPS_PROXY`/`HTTP_PROXY` para `PLAYWRIGHT_MCP_PROXY_SERVER` (credenciais do worker sem aparecer em argv) e delega ao binário real.
3. **Proxy/sandbox**: o Chromium é iniciado pelo Playwright com o proxy autenticado do egress (`CONNECT`/HTTP) e sem sandbox privilegiado do Chromium (comportamento padrão do Playwright; worker já é não-root/read-only/cap-drop); `/tmp` é o único diretório de estado/cache. Hosts fora do escopo continuam negados pelo egress proxy (ex.: vlibras, Google, autofill).
4. **Autoaprovação**: `playwright-cli` entra em `VALIDATION_COMMANDS` (ferramenta de validação, como `nmap`/`curl`/`nuclei`); egress/escopo/deny-list continuam sendo a fronteira de rede e ações de risco seguem regras embutidas (metadata/exfil/privilegio). Para SPA/browser o engajamento deve usar `limits.maxConcurrent` maior (ex.: `10`) porque a página abre múltiplas conexões de assets/API; o default 1/1 do perfil read-only bloqueia chamadas concorrentes.
5. **Validação**: `scripts/engine_integration_smoke.py` aceita `ARTEX_BROWSER_SMOKE=1` (job dedicado `browser-worker-smoke`, runner limpo para não estourar disco) e exige `playwright-cli --version`, abrir o alvo pelo browser via proxy e obter o texto da página (`BROWSER_OK=1`), além dos checks existentes; mantém `browser=playwright` no PASS. Demais smokes constroem o worker com `INCLUDE_BROWSER=0` para manter tamanho/CI enxutos.

## Alternativas consideradas

- **Manter só `curl`/HTML**: rejeitado; não executa JS/SPA nem autentica.
- **Instalar Node do Debian 12 (v18)**: rejeitado; Playwright CLI exige Node ≥20.
- **Chromium só headless shell**: insuficiente para o CLI atual, que procura o Chromium completo (`chrome-for-testing`).
- **Remover read-only/cap-drop ou rodar sandbox do Chromium**: rejeitado; manter isolamento do worker e deixar o Playwright usar `--no-sandbox` por padrão.
- **Bypass de allowlist/proxy**: rejeitado; o browser usa o mesmo egress autenticado e escopo assinado da política.

## Consequências

- Positivas: SPA/JS e rotas autenticadas passam a ser navegáveis no runner; validação real em `hmg` (register/login/dashboard/links) com egress default-deny; sessão JWT/teste podem ser injetados via cookie no browser; sem alterar a fronteira de rede.
- Limitações/riscos: imagem maior e build mais lento; `playwright-cli` autoaprovado como ferramenta de validação (ações de browser podem gerar mutações/estado; usar escopo/credenciais de teste e aprovação para produção; HTTPS L7 continua sem inspeção); dependência de download de Node/Chromium no build (checksum Node pinado; versão Playwright pinada); logs/console do browser podem conter dados da página (não versionar; revisar redaction).
- Reversão: remover as camadas Node/Playwright/Chromium e o wrapper; o worker volta ao comportamento anterior e o smoke de browser deve ser removido junto.

## Licença

Node.js (MIT), Playwright/Chromium (Apache-2.0/BSD conforme distribuição) e pacotes Debian existentes; sem novas licenças no código do repositório.
