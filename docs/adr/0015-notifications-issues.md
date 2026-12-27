# ADR-0015 — Notificações mínimas e sincronização com GitHub/GitLab Issues

- **Status:** Aceito (Issue [#18](https://github.com/soneylegal/artex-devsecops/issues/18), 2026-12-23)
- **Relacionados:** [ADR-0005](0005-auth-sessions-secrets.md), [ADR-0006](0006-control-plane-rbac-tokens.md), [ADR-0009](0009-evidence-bundle.md), [ADR-0014](0014-finding-lifecycle.md), [`docs/design/notifications-issues.md`](../design/notifications-issues.md), [`docs/security/threat-model.md`](../security/threat-model.md), [#8](https://github.com/soneylegal/artex-devsecops/issues/8), [#17](https://github.com/soneylegal/artex-devsecops/issues/17), [#18](https://github.com/soneylegal/artex-devsecops/issues/18), [#25](https://github.com/soneylegal/artex-devsecops/issues/25)

## Contexto

O BaaRai possui oito canais de saída e chat bridge Telegram, mas não sincroniza achados com Jira/GitHub/GitLab Issues. Para uso em DevSecOps, o achado precisa chegar ao backlog de engenharia e refletir o fechamento/reabertura do ciclo de vida (#17) sem multiplicar canais, vazar segredos ou bloquear scans quando uma API externa falha. A Issue #18 pede canais mínimos (webhook genérico, Slack, Teams e e-mail), segredos cifrados/mascarados, rate limit, sincronização idempotente com GitHub/GitLab Issues (criar/atualizar/fechar) com vínculo bidirecional, eventos definidos (novo/crítico, status, SLA/risco aceito), escaping contra injeção Markdown e outbox/retry.

## Decisão

1. **Configuração e segredos** (`gw/gateway/notification_store.py`, `notification_security.py`):
   - Tabelas `control.notification_channels` e `control.issue_integrations` guardam somente `config_encrypted` (`enc:v1:`, AES-256-GCM com nonce aleatório e AAD por tipo/id). Chave mestra dedicada em `ARTEX_CONTROL_NOTIFY_KEY_FILE` (default `/app/control/notify.key`, 32 bytes, modo 0600, criada lazily; `ARTEX_CONTROL_NOTIFY_KEY` base64 opcional).
   - URLs de webhook/Slack/Teams são tratadas como segredo: nunca retornam em claro, são mascaradas (`https://***`) em APIs/listagens e não entram em payloads/logs/erros. Tokens de GitHub/GitLab e senha SMTP são mascarados; e-mails têm parte local mascarada; erros de transporte são reduzidos a códigos sanitizados (`notify_http_500`, `notify_network_timeout`, `notify_email_error` etc.).
   - Validação anti-SSRF: HTTPS por padrão, sem credenciais/fragmento, resolução DNS com bloqueio de loopback/private/link-local/multicast/reservado/metadata e sem seguir redirects. `http`/private só são liberados explicitamente para testes locais via `ARTEX_CONTROL_NOTIFY_ALLOW_HTTP=1`/`ARTEX_CONTROL_NOTIFY_ALLOW_LOCAL=1`; metadata/link-local permanecem bloqueados. Risco residual de DNS rebinding entre validação e conexão é documentado.
2. **Canais mínimos**: `webhook` (JSON genérico com HMAC opcional `X-Artex-Signature`), `slack` (mrkdwn escapado), `teams` (MessageCard com HTML escapado) e `email` (SMTP_SSL/STARTTLS, headers sanitizados contra CRLF). Todos usam timeout limitado, resposta limitada, sem proxy/redirect; falha não levanta para o scan.
3. **Eventos definidos**: `finding.created` (novo não crítico), `finding.critical` (novo crítico; mutuamente exclusivo com `finding.created` para evitar duplicata), `finding.status_changed`, `finding.risk_accepted`, `finding.risk_expiring`, `finding.risk_expired` e `finding.sla_breached` (limiares por severidade, configuráveis por env; sweep idempotente). Assinaturas por evento/projeto; payload é snapshot sanitizado do finding (sem corpo bruto, quotes, URL de webhook ou token). Todo texto é escapado por canal (Markdown/HTML/Slack/headers; menções `@channel`/`@here` neutralizadas com zero-width space; CRLF removido de subject/headers).
4. **Outbox e entrega** (`control.notification_outbox`):
   - `emit_event` apenas enfileira (não faz rede, não bloqueia scan/tarefa); hooks são fail-safe e não quebram o fluxo principal. `dedup_key` único por canal/integração + `event_id` determinístico torna reenvio/sweep idempotentes.
   - Worker em background (thread best-effort no control; `ARTEX_CONTROL_NOTIFY_WORKER_ENABLED=0` desliga) e endpoint admin `POST /control/notify/dispatch` processam o outbox com claim/lease (`FOR UPDATE SKIP LOCKED`), retry exponencial (`ARTEX_CONTROL_NOTIFY_RETRY_BASE`, `ARTEX_CONTROL_NOTIFY_MAX_ATTEMPTS`), dead-letter, retry manual (`/outbox/{id}/retry`) e rate limit por minuto por alvo (DB-backed; excedente é adiado sem perder evento).
   - Falha de canal/API deixa o evento no outbox (pending/failed ou dead_letter), nunca o descarta nem bloqueia a tarefa; payload do evento permanece seguro para auditoria.
5. **Sincronização de issues** (`issue_integrations`, `finding_issue_links`):
   - GitHub REST Issues e GitLab Issues API via HTTPS/HTTP permitido; criar/atualizar/fechar/reabrir com token cifrado, labels configuráveis, timeout e rate limit.
   - Idempotência: marcador oculto `<!-- artex-finding:<canonical_fingerprint> integration:<id> -->` no corpo; antes de criar, o adapter procura o marcador na lista de issues (GitHub/GitLab). Se uma criação remota tiver sucesso mas o vínculo local falhar, o retry encontra o marcador e atualiza em vez de duplicar.
   - `close_on_fixed=true` fecha a issue quando o finding fica `fixed`; `false` mantém aberta. Reabertura do finding reabre a issue. `finding_issue_links` guarda provider/external_id/issue_url/state/last_synced_at e é exposto em `GET /control/evidence/findings/{id}` (`issue_links`) e `/control/notify/links`.
   - Bidirecional: `POST /control/notify/links/{id}/refresh` consulta a issue remota e atualiza estado/URL do vínculo; fechamento externo **não** fecha o finding automaticamente (regra de evidência do #17). `POST /control/notify/sync` enfileira sincronização idempotente de findings existentes.
6. **RBAC/auditoria/contrato**: endpoints `/control/notify/*` exigem `control:admin` (config/outbox/dispatch/sweep/sync/refresh; links GET `tasks:read`), auditados no ledger sem segredos; OpenAPI `1.3.0`; CLI administrativo permanece `control_plane_cli.py`/API. Nenhum canal adicional (Telegram, chat bridge, Jira/ServiceNow) entra agora; Jira/ServiceNow ficam para avaliação sob demanda/F3.

## Alternativas consideradas

- **Enviar notificação sincronamente no scan/finding:** rejeitado; falha/latência de terceiros bloquearia tarefas e perderia eventos. Outbox + worker desacopla e garante retry.
- **Guardar URL/token em claro ou retornar em GET:** rejeitado; URL de webhook é credencial. Cifrado com chave dedicada + máscara.
- **Criar issue sem marcador e confiar só no vínculo local:** rejeitado; falha entre POST remoto e gravação local duplicaria issue no retry. O marcador + busca prévia dá idempotência ponta a ponta.
- **Fechar finding quando issue externa fecha:** rejeitado; viola “nunca fechar sem evidência” do #17. O vínculo reflete o estado externo, mas a transição do finding continua exigindo evidência/governança.
- **Muitos canais/Telegram/Jira já:** rejeitado por escopo; mínimo útil primeiro.

## Consequências

- Positivas: backlog sincronizado de forma idempotente; fechamento/reabertura refletidos; eventos relevantes sem spam de canais; falha externa não perde evento nem bloqueia scan; segredos cifrados/mascarados; conteúdo escapado; testes unitários e smoke real com mock HTTP.
- Riscos/limitações: APIs de terceiros podem mudar (adapters mínimos GitHub/GitLab); rate limit/backoff e poll worker são best-effort (sem garantia exactly-once de efeito externo, mas idempotência por marcador/estado); busca de marcador usa primeira página/configurável limitada (100 itens) — issues antigas além disso exigem sync manual; DNS rebinding residual entre validação e conexão; e-mail SMTP sem DKIM/SPF próprio; Jira/ServiceNow/Telegram/chat bridge fora de escopo; outbox não substitui fila durável externa (Postgres é a fila); payload de evento não inclui evidência bruta (somente referência ao finding).

## Segurança e privacidade

- Sem URL/token/senha em logs, payloads, outbox ou respostas de API; mascaramento testado; erros sanitizados.
- SSRF: HTTPS default, bloqueio de private/metadata/link-local, sem redirect/proxy; flags de teste explícitas documentadas como não usar em produção.
- Conteúdo não confiável (título/justificativa) escapado por canal contra Markdown/HTML/Slack/header injection e menções.
- RBAC `control:admin` para config/dispatch; links leitura `tasks:read`; refresh admin; auditoria de cada ação sem segredo; worker loga só classe de erro.
- Chave mestra de notificação deve ser protegida/custodiada como as demais chaves do control (`/app/control/notify.key` 0600; backup/restore do diretório control deve incluí-la).

## Licença e reversão

Sem dependências/licenças novas (stdlib + cryptography já usada). Reversão: desabilitar worker/env e canais/integrações via endpoints `disable`; remover hooks e manter tabelas/outbox para auditoria; OpenAPI/rotas podem ser desativadas sem alterar dados de findings/evidence.
