# Notificações e sincronização com issues (#18)

Implementa a Issue #18 e o [ADR-0015](../adr/0015-notifications-issues.md). Objetivo: eventos relevantes do ciclo de vida (#17) em canais mínimos e issues GitHub/GitLab de forma idempotente, segura e não bloqueante.

## 1. Canais e segredos

- Canais: `webhook` (JSON genérico), `slack` (mrkdwn), `teams` (MessageCard HTML), `email` (SMTP_SSL/STARTTLS).
- Configuração inteira cifrada em repouso (`enc:v1:` AES-256-GCM, nonce aleatório, AAD `artex-notify/v1:channel:<id>` / `...:integration:<id>`); chave mestra em `ARTEX_CONTROL_NOTIFY_KEY_FILE` (default `/app/control/notify.key`, 32 bytes, 0600, gerada lazily) ou `ARTEX_CONTROL_NOTIFY_KEY` (base64).
- APIs/listagens retornam somente `config_masked`: URL de webhook/Slack/Teams → `https://***`/`http://***`; tokens/senhas → `***`; e-mail parcial (`a***@dominio`). URL de webhook é tratada como segredo; nunca aparece em payload, log, erro ou outbox.
- Validação: HTTPS por padrão; sem userinfo/fragmento/controle; DNS resolvido e IPs bloqueados (loopback, private, link-local, multicast, reservado, metadata `169.254.169.254`); redirects HTTP não são seguidos; sem proxy. `http`/private apenas com `ARTEX_CONTROL_NOTIFY_ALLOW_HTTP=1`/`ARTEX_CONTROL_NOTIFY_ALLOW_LOCAL=1` (testes locais; metadata/link-local continuam bloqueados). DNS rebinding entre validação e conexão é risco residual documentado.
- E-mail: `EmailMessage`, subject/headers sanitizados (sem CRLF), corpo limitado, timeout; SMTP config validado. Webhook/Slack/Teams: timeout 1–60s, resposta limitada, status 2xx = sucesso; `signing_secret` opcional gera `X-Artex-Signature: sha256=<hmac>`.

## 2. Eventos

- `finding.created`: novo finding não crítico (scan ou API).
- `finding.critical`: novo finding crítico (mutuamente exclusivo com `finding.created` para evitar duas notificações).
- `finding.status_changed`: transições/retest que mudam status (inclui reabertura `fixed -> open`).
- `finding.risk_accepted`: risco aceito aprovado com owner/justificativa/expiração.
- `finding.risk_expiring` / `finding.risk_expired`: sweep quando `expires_at` entra na janela (`ARTEX_CONTROL_RISK_EXPIRY_WINDOW_DAYS`, default 3) ou expira.
- `finding.sla_breached`: sweep para findings ativos acima do limiar por severidade (`ARTEX_CONTROL_SLA_<SEV>_DAYS`; defaults critical 1, high 3, medium 7, low 14, info 30).
- `issue.sync`: evento interno de sincronização manual/backfill (não é assinado por canais por default).
- Assinatura por canal/integração (`events`, default todos os eventos de canal; `project_filter` opcional). Eventos são enfileirados no outbox com `event_id` determinístico e `dedup_key` único; enqueue repetido não cria linha nova.
- Payload seguro: snapshot do finding (id, canonical_fingerprint, título, severidade, status, classe, endpoint/método, projeto, risco, versão/timestamps) + detalhes sanitizados; sem corpo bruto, quotes, token ou URL de webhook. Renderização escapa por canal: Markdown (`\` escapes + entidades + `@` zero-width), Slack (`&<>`/menções), Teams HTML (`html.escape` + colchetes/parênteses), e-mail (`sanitize_header`/CRLF). Títulos de issue também são escapados/sanitizados.

## 3. Outbox, retry, rate limit e worker

Schema `control`:

- `notification_channels`, `issue_integrations`, `finding_issue_links`, `notification_outbox` (PK id, kind `channel|issue`, target_id, event_id, dedup_key UNIQUE, event_type, finding_id, payload JSONB, status `pending|delivered|dead_letter`, attempts/max_attempts, next_attempt_at, lease_until, last_error sanitizado, timestamps).
- Enqueue é local e rápido; hooks de scan/control usam `emit_event_safe` e nunca propagam falha para a tarefa/finding. Não perde evento: qualquer falha de canal/API deixa a linha no outbox.
- Dispatch (`POST /control/notify/dispatch` ou worker thread best-effort): claim com lease/`FOR UPDATE SKIP LOCKED`; rate limit por alvo/minuto (`rate_limit_per_minute` 1–600) consulta entregas recentes; excedente é adiado (`next_attempt_at + 60s`, `last_error=rate_limited`, attempts não incrementa). Sucesso marca `delivered` (attempts++). Falha sanitizada (`notify_http_500`, `notify_network_timeout`, `notify_network_error`, `notify_config_invalid`, ...) incrementa attempts, agenda backoff exponencial (`ARTEX_CONTROL_NOTIFY_RETRY_BASE`, default 5s, teto 3600s) e vira `dead_letter` ao atingir `ARTEX_CONTROL_NOTIFY_MAX_ATTEMPTS` (default 8). `POST /control/notify/outbox/{id}/retry` reabre pending/dead_letter (delivered não é retentável). Alvo desabilitado é marcado delivered (skip) para não reprocessar indefinidamente; configuração pode ser reabilitada e sync manual reenfileira.
- Worker: `ARTEX_CONTROL_NOTIFY_WORKER_ENABLED=0` desliga; `ARTEX_CONTROL_NOTIFY_POLL_SECONDS` default 15; executa `sweep` + `dispatch_pending` e loga apenas classe de erro. Em smoke/testes de dispatch determinístico o worker fica desligado e os endpoints são chamados explicitamente.

## 4. Sincronização GitHub/GitLab Issues

- `issue_integrations`: provider `github|gitlab`, `base_url` (API base; GitHub default path `/repos/{owner}/{repo}`, GitLab `/projects/{urlencoded_project}`), `repository`, token cifrado + labels/timeout, `close_on_fixed` (default true), events/project/rate/enabled.
- `finding_issue_links`: finding_id + integration_id únicos, provider, external_id (número/iid), issue_url, state `open|closed`, last_synced_at. Exposto em `GET /control/evidence/findings/{id}` → `issue_links`, `GET /control/notify/links?finding_id=`, `GET /control/notify/links/{id}`.
- Idempotência:
  1. Existe link → PATCH/PUT atualiza título/corpo/estado (GitHub `state`; GitLab `state_event` close/reopen quando necessário).
  2. Sem link → busca marcador `<!-- artex-finding:<canonical_fingerprint> integration:<id> -->` na lista de issues (`state=all`, até 100; GitLab `search=artex-finding:<fp>`); se achado, adota link e atualiza sem POST.
  3. Sem marcador → POST cria issue com título seguro e corpo Markdown escapado + marcador; resposta fornece external_id/URL/state; grava link. Se o POST tiver sucesso mas a gravação local falhar, o retry encontra o marcador e não duplica.
- Estados: finding `fixed` + `close_on_fixed=true` → issue fechada (GitHub state closed/GitLab close); `fixed` + `close_on_fixed=false` → permanece aberta; finding reaberto/ativo → issue reaberta (`open`/`reopen`). Risk accepted atualiza corpo/estado sem fechar por default.
- Bidirecional: `POST /control/notify/links/{id}/refresh` consulta a issue remota, atualiza state/URL/last_synced e nunca altera o status do finding (fechamento externo não fecha finding sem evidência — regra #17). `POST /control/notify/sync` (`finding_id` ou `project`) enfileira sincronização idempotente para findings existentes (útil ao ativar integração depois).
- Conteúdo: corpo inclui status/severidade/classe/endpoint/fingerprint/risco e link de referência ao finding; sem corpo bruto/quotes/token. Título é sanitizado e escapado; labels são configuradas e validadas.

## 5. API/RBAC/OpenAPI

OpenAPI `1.3.0`; todos os endpoints novos exigem `control:admin` exceto leitura de links (`tasks:read`), auditados no ledger sem segredos:

| Método/path | Permissão | Descrição |
|---|---|---|
| `POST/GET /control/notify/channels` | `control:admin` | Cria/lista canais (config mascarada; URL/token cifrados) |
| `POST /control/notify/channels/{id}/enable\|disable` | `control:admin` | Liga/desliga canal |
| `POST/GET /control/notify/integrations` | `control:admin` | Cria/lista integrações de issues (token mascarado) |
| `POST /control/notify/integrations/{id}/enable\|disable` | `control:admin` | Liga/desliga integração |
| `GET /control/notify/outbox?status=&kind=&target_id=&limit=` | `control:admin` | Lista outbox (payload sanitizado) |
| `POST /control/notify/outbox/{id}/retry` | `control:admin` | Reenfileira pending/dead_letter |
| `POST /control/notify/dispatch` | `control:admin` | Executa claim/entrega/retry/rate-limit |
| `POST /control/notify/sweep` | `control:admin` | Sweep SLA/risco (idempotente) |
| `POST /control/notify/sync` | `control:admin` | Enfileira sync de finding(s) com issues |
| `GET /control/notify/links?finding_id=` / `GET /links/{id}` | `tasks:read` | Vínculos finding↔issue |
| `POST /control/notify/links/{id}/refresh` | `control:admin` | Atualiza estado/URL remoto do vínculo (não fecha finding) |

- Configuração: `ARTEX_CONTROL_NOTIFY_KEY_FILE`, `ARTEX_CONTROL_NOTIFY_KEY` (base64 opcional), `ARTEX_CONTROL_NOTIFY_WORKER_ENABLED`, `ARTEX_CONTROL_NOTIFY_POLL_SECONDS`, `ARTEX_CONTROL_NOTIFY_RETRY_BASE`, `ARTEX_CONTROL_NOTIFY_MAX_ATTEMPTS`, `ARTEX_CONTROL_NOTIFY_ALLOW_HTTP`, `ARTEX_CONTROL_NOTIFY_ALLOW_LOCAL`, `ARTEX_CONTROL_RISK_EXPIRY_WINDOW_DAYS`, `ARTEX_CONTROL_SLA_<SEV>_DAYS`.
- Segurança: chave de notificação em `/app/control/notify.key` (0600) no volume do control; backup/restore do diretório control deve preservá-la; flags `ALLOW_HTTP/LOCAL` são apenas para testes locais e nunca devem ser ativadas em produção. Logs/erros/outbox/API não contêm URL/token/senha.

## 6. Testes e limitações

- `gw/tests/test_notifications.py`: criptografia em repouso/AAD/chave 0600, máscaras, escaping Markdown/HTML/Slack/header, bloqueio SSRF/metadata/http default, payloads sem URL/segredo, outbox dedup/retry/backoff/dead-letter/rate-limit/retry manual/falha de rede sem perda/duplicata, GitHub/GitLab fake API create/update/close/reopen/marker fallback/`close_on_fixed=false`/refresh externo sem fechar finding, sweep SLA/risco idempotente e hooks do ScanService (`finding.created`/`finding.critical` sem duplicar em dedup).
- `scripts/notify_mock_server.py` + `scripts/ci_cli_smoke.py` (stack real): mock container `python:3.12-slim-bookworm` pinado na rede do smoke; canais webhook/Slack/Teams/e-mail e integrações GitHub/GitLab criados via API admin; DB `enc:v1:` sem plaintext/URL/token; API mascarada; bloqueio metadata; eventos reais (critical, status, risk, fixed/reopen) despachados; payloads escapados/sem segredos; issues criadas/atualizadas/fechadas/reabertas sem duplicar; links no finding; refresh externo não fecha finding; `/flaky` 500→200 com attempts 2 e um único evento; logs do control sem segredos; cleanup inclui mock.
- Limitações: busca de marcador limitada à primeira página (100 issues) — issues muito antigas exigem intervenção manual/sync dedicado; workers/poll e rate limit não garantem exactly-once de efeito externo (idempotência por marcador/estado); DNS rebinding residual; SMTP sem DKIM/SPF; sem Jira/ServiceNow/Telegram/chat bridge (avaliar sob demanda/F3 #25); anexos de evidência não são enviados por e-mail/issue (somente referência ao finding); `notification_outbox` é durável no Postgres do control (sem fila externa).
