# ADR-0026 — Captura de tráfego MITM/CA e console de aprovações do control

## Contexto

Os pilotos no hmg mostraram dois bloqueios estruturais:

1. aprovações do runner/control (`apr-*`) não apareciam no painel upstream e o operador só conseguia decidi-las via CLI; o agente recebia `exit 126` e entrava em loops de diagnóstico;
2. a captura de tráfego do recording proxy estava desligada, então achados HTTP não podiam ser vinculados a snapshots e `prove_goal` não fechava os goals;
3. o redaction do gateway LLM mascarava IDs técnicos do traffic store (`<timestamp>-<contador>`) como telefone/cartão, impedindo o agente de usar `traffic_search`/`traffic_get`.

## Decisão

### UI de aprovações (sem fork do painel upstream)

- O `control` publica `/control/ui/approvals` (console estático com login via `/api/auth/login`, token em `sessionStorage`, decisões usando `approvals:decide` e sessão humana) e `/control/ui/widget.js`.
- O proxy HTML do `control` injeta o widget nas páginas `/function/tasks*`; para HTML injetado o control descompacta `gzip`/`deflate`, remove `ETag`/`Content-Encoding` e envia `Cache-Control: no-store`; respostas normais preservam compressão e cache.
- `GET /control/approvals` retorna `pending_count`; `ApprovalStore.expire_stale()` expira pedidos vencidos antes de listar.
- O runner proxy continua retornando HTTP 428 para tasks `scn-*`, mas para tasks do painel devolve `exit_code=126` com `status="awaiting_approval"`, `approval_id`, `expires_at`, `retryable=false` e `do_not_retry=true`, evitando que o ARTEX pause como `sandbox_unavailable`.

### Captura de tráfego com CA/MITM

- O `control` mantém o egress proxy próprio como fronteira de política; quando `traffic_capture` está ativo no painel e o runner recebe `ARTEX_CAPTURE_UPSTREAM=artex:8788`, o proxy da tarefa encadeia conexões permitidas ao recording proxy do ARTEX upstream usando o marcador `Proxy-Authorization: Basic artex-capture:<direct_port>:<capture_token>:<task_id>`.
- O proxy sobe uma **direct leg** HTTP na porta `3129` (mesma política, sem autenticação de worker) para onde o recording proxy envia cada conexão de upstream; a política de escopo, DNS pinning, limites, aprovações e auditoria são aplicados tanto antes do encadeamento quanto na direct leg. `capture-http`/`capture-https-connect` ficam no ledger da tarefa.
- O runner monta somente o certificado público da CA em `/etc/artex-capture/ca.pem` (somente leitura); a chave privada nunca entra no worker. O wrapper do worker usa `PLAYWRIGHT_MCP_IGNORE_HTTPS_ERRORS=1` quando a CA está montada; Node/Python recebem `NODE_EXTRA_CA_CERTS`/`SSL_CERT_FILE`/etc. do runner.
- Se o recording proxy estiver indisponível, o egress proxy falha fechado (`502`/`capture_upstream_unavailable`), sem cair para conexão direta fora da captura.
- `scripts/configure_panel_capture.py` habilita/desabilita `traffic_capture` e `agent_traffic_binding` via API do painel e oferece `--verify` para checar a configuração reprodutível sem alterar settings (settings do painel, `/control/health`, `ARTEX_CAPTURE_UPSTREAM=artex:8788`, `ARTEX_CAPTURE_NET=artex-engine-capture`, painel na `capture-net` e porta de gravação `8788` em loopback, CA pública presente, CA privada `0600`, CA pública não world-writable). Por padrão o compose não encadeia captura (`ARTEX_CAPTURE_UPSTREAM` vazio em produção); staging/hmg só habilita com `ARTEX_ENGINE_CAPTURE_UPSTREAM=artex:8788` explícito no `.env` e `traffic_capture`/`agent_traffic_binding` ativos no painel, seguido de `configure_panel_capture.py --verify` (ou `--verify --disable` em produção).
- **Configuração reprodutível (staging):** `docker compose -p artex-panel --env-file .env -f docker-compose.engine.yml up -d --build control artex artex-runner`; `ARTEX_ENGINE_CAPTURE_UPSTREAM=artex:8788` no `.env` de staging; `python3 scripts/configure_panel_capture.py --token "$ARTEX_CONTROL_TOKEN"` (habilita e valida); `python3 scripts/configure_panel_capture.py --verify --token "$ARTEX_CONTROL_TOKEN"` (somente leitura, exit 0/1). O painel gera `/app/data/traffic/_ca/mitmproxy-ca-cert.pem` (público) e `mitmproxy-ca.pem` (privado, `0600`); o runner publica o diretório da CA por task em `engine-data/data/egress-audit/_capture-ca/<task>/ca.pem` e o worker recebe somente a CA pública em `/etc/artex-capture/ca.pem`. Em produção mantenha `ARTEX_ENGINE_CAPTURE_UPSTREAM` vazio (default do compose), use `--disable --binding` e valide com `--verify --disable` (espera settings falsos quando há token/`--token-file`/`ARTEX_CONTROL_TOKEN`, e runner sem upstream de captura; sem token, o `--verify` somente leitura ignora a checagem autenticada de settings, emite warning e exige Docker para validar o perfil).
- `PLAYWRIGHT_MCP_BLOCKED_ORIGINS` bloqueia no browser hosts de ruído já negados pela política (autofill, accounts.google, vlibras, youtube/vimeo, CDNs/fontes), evitando centenas de denies e timeouts.
- O redaction do gw-llm isenta IDs técnicos no formato `^\d{9,13}-\d{1,6}$` (ex.: `1798313966-0498`) de phone/card, mantendo CPF/telefone/cartão/segredos reais redigidos.

## Validação

- Task 9 (smoke de captura): 498 exchanges HTTPS atribuídos à task 9 em `GET /api/traffic?task_id=9`.
- Task 10 (smoke de captura + prova): 995 exchanges capturados; finding low `#23` com 2 bindings (`1798314485-0499` proof e `1798313931-0001` baseline); `prove_goal` fechou o goal `#233`; task terminou `done`; `GET /api/traffic` e `traffic_search` entregaram IDs reais ao modelo (sem redaction indevida).
- Testes: `RedactionTests` cobre preservação de IDs técnicos; `test_control_ui.py` cobre assets/injeção; smoke live confirmou console/widget e decisão de aprovação.

## Limitações/riscos

- MITM só existe com captura habilitada; a CA privada fica no painel/egress e a pública no worker. A direct leg é alcançável pela rede da task e aplica a mesma política; o isolamento de rede continua sendo parte do limite de confiança.
- SOCKS5 não é encadeado (mesmo comportamento do upstream); o caminho de captura é o proxy HTTP/HTTPS autenticado do worker.
- O recording proxy upstream tem acesso de rede próprio para o upstream via direct leg; a política do nosso proxy é reaplicada na direct leg, mas a topologia deve manter o painel fora de `egress-net` e usar apenas `capture-net`.
- A UI de aprovações do control é uma camada companheira; não altera as telas nativas do painel upstream.


## Addendum (controle/sidebar e robustez HTML)

- **Causa real do item ausente em anônimo:** `/function/tasks` é uma rota autenticada do painel; sem token a SPA redireciona para `/login`, onde não existe `[data-sidebar="sidebar"]`. O `nav.js` agora mantém um `MutationObserver` ativo durante redirect/hydration e, quando não há sidebar mas a página é `/login` (ou contém formulário de senha), injeta um link visível “ARTEX Control” → `/control/ui/tasks` (`data-artex-control-nav-fallback`); em páginas autenticadas ele clona o item nativo “Tasks” (`data-artex-control-nav`) e remove o fallback.
- O proxy do `control` (`_forward`) força `Accept-Encoding: gzip, deflate`, decodifica gzip/deflate antes da injeção e usa detecção segura de magic/HTML para cobrir headers inconsistentes (HTML puro rotulado como gzip, gzip sem `Content-Encoding`); respostas opacas/`br` e assets não-HTML passam intactos com o encoding original. HTML injetado remove `Content-Encoding`/`ETag` e recebe `Cache-Control: no-store`.
- Regressão: `gw/tests/test_panel_proxy_encoding.py` cobre gzip, deflate, HTML rotulado gzip, gzip sem header, brotli opaco e asset comprimido não-HTML; `gw/tests/test_control_ui.py` cobre `nav.js`/fallback. Verificação Playwright live: anônimo em `/function/tasks` termina em `/login` com link visível `href=/control/ui/tasks`; autenticado tem “ARTEX Control” na sidebar sem duplicar fallback.
- O login do console sincroniza `artex_token` no `localStorage` para o link “Painel” abrir autenticado no painel.
