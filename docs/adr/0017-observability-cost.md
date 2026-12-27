# ADR-0017 — Observabilidade, tracing OTel e ledger de uso/custo

- **Status:** Aceito (Issue [#20](https://github.com/soneylegal/artex-devsecops/issues/20), 2026-12-23)
- **Relacionados:** [ADR-0004](0004-audit-ledger.md), [ADR-0008](0008-budgets-limits.md), [ADR-0015](0015-notifications-issues.md), [`docs/design/observability-cost.md`](../design/observability-cost.md), [`observability/alerts.yml`](../../observability/alerts.yml), [`observability/grafana-dashboard.json`](../../observability/grafana-dashboard.json), [`docs/security/threat-model.md`](../security/threat-model.md), [#8](https://github.com/soneylegal/artex-devsecops/issues/8), [#11](https://github.com/soneylegal/artex-devsecops/issues/11), [#20](https://github.com/soneylegal/artex-devsecops/issues/20), [#21](https://github.com/soneylegal/artex-devsecops/issues/21)

## Contexto

O BaaRai tinha OTel opt-in de chamadas LLM e um ledger de uso bruto (`public.llm_usage`), mas não métricas Prometheus operacionais nem contabilização reproduzível de custo por task/projeto/modelo. Para operar em trabalho é preciso saber se gateway, scans, workers, egress e fila estão saudáveis, quanto cada task/projeto custa, onde falha e alertar sem vazar segredos/PII em labels.

## Decisão

1. **Métricas Prometheus com labels limitadas** (`gw/gateway/observability.py`):
   - `MetricsRegistry` thread-safe com contadores/gauges/histogramas (buckets fixos), render Prometheus 0.0.4 e whitelist de labels (`method`, `path`/`route` template, `status`, `model`, `direction`, `estimated`, `kind`, `outcome`, `decision`, `protocol`, `reason_class`, `project`, `source`, `alert`). Valores são sanitizados (`other` para inválido/secreto/PII); nunca entram task/scan/finding id, path de scan, host, query, prompt, headers ou token em labels.
   - **Gateway LLM** (`llm.py`): `/metrics` seguro, métricas `artex_gateway_requests_total`, `artex_gateway_request_duration_seconds`, `artex_gateway_tokens_total`, `artex_gateway_cost_usd_total` (estimado por preços env), `artex_gateway_errors_total`, `artex_gateway_requests_in_flight`, `artex_gateway_metrics_scrapes_total`. O endpoint exige token (`ARTEX_GATEWAY_METRICS_TOKEN`) quando configurado (Bearer/`X-Metrics-Token`) e restringe remote IP a loopback/private.
   - **Control plane** (`/control/metrics`, `audit:read`): métricas de requisições/rotas template, scans por status/em andamento/stuck/duração/eventos, worker exec (runner proxy), fila de notificações (outbox), budget hard-stop/alertas, egress agregado por decisão/protocolo/classe de razão (lido dos ledgers sem host/path), ledger de uso (tokens/custo por projeto/modelo/fonte) e alertas ativos.
   - **Worker/egress**: runner proxy registra execuções (allow/deny/approval/budget/error) e duração sem task id em label; egress é agregado dos ledgers `egress.jsonl` por decisão/classe de razão (auth/config error, budget, kill switch, policy, hard deny), sem PII.
2. **Ledger de uso e custo reproduzível** (`gw/gateway/usage_ledger.py`, schema `control.usage_ledger`/`control.usage_daily`):
   - Ledger append-only/idempotente (`UNIQUE(source, source_id)`) com fonte `llm` (importa `public.llm_usage` de planner/worker/judge/compactor com preços de `public.llm_profiles` ou env via `budget_policy.estimate_cost_micros`, custo em micro-USD estimado, tokens input/output, turns) e `scan` (modelo `deterministic-probe-v1`, tokens/custo 0, requests=probes executados), por task/projeto/modelo/dia.
   - `usage_daily` agrega por `(day, project, model, source)` de forma idempotente a partir do ledger; sync repetido não duplica. Custo por task é reproduzível da soma do ledger; `cost_estimated=true`, sem prompt/PII/segredos.
   - API `GET /control/usage/summary` (`tasks:read`) com filtros task/project/model/source/day_from/day_to e totais + `by_task`/`by_project`/`by_model`/`by_source`/`daily`; `GET /control/usage/daily`; CLI `artex_cli.py usage [--daily]`. `summary`/`daily`/`/control/metrics` sincronizam LLM/scans de forma idempotente.
3. **Tracing OTel opt-in** (`gw/gateway/tracing.py`):
   - Desligado por default (`ARTEX_OTEL_ENABLED=0`, `ARTEX_OTEL_ENDPOINT=http://otel-collector:4318/v1/traces`, timeout 2s). Exporta OTLP/HTTP JSON best-effort por span sem bloquear request (falha só incrementa contador interno); nenhuma dependência obrigatória nova.
   - Spans `gen_ai.chat`/`gen_ai.models` no gateway (cliente, `traceparent` W3C propagado, modelo/status/tokens sem prompt/chave), `artex.scan` no control (scan_id/status/operação/run_id) e `artex.tool` no runner proxy (operação/task/status). Atributos passam por whitelist e sanitização (prompt/headers/token/PII descartados ou `redacted`).
   - Correlação por task/run/trace via `traceparent` e contexto de trace; nenhum segredo em span/JSON OTLP.
4. **Alertas mínimos**: `evaluate_alerts` puro (budget_hard_stop, error_rate com amostra mínima, worker_stuck, unexpected_deny por auth/config error ou excesso de denies), exposto em `GET /control/observability/alerts` (`audit:read`) e gauge `artex_alerts_active`; regras Prometheus em `observability/alerts.yml` (budget hard stop, control/gateway error rate, worker stuck, unexpected deny) e dashboard Grafana de exemplo em `observability/grafana-dashboard.json`.
5. **Contrato/config**: OpenAPI `1.4.0` com `/control/metrics`, `/control/observability/alerts`, `/control/usage/summary`, `/control/usage/daily`; rotas `audit:read`/`tasks:read`; envs em `.env.example`/Compose (`ARTEX_GATEWAY_METRICS_TOKEN`, `ARTEX_OTEL_ENABLED/ENDPOINT/TIMEOUT`, `ARTEX_ALERT_*`). Documentação de operação/dashboard em [`docs/design/observability-cost.md`](../design/observability-cost.md).

## Alternativas consideradas

- **Usar apenas logs/audit ledger:** rejeitado; não dá séries temporais, taxa/erro/latência nem scrape Prometheus.
- **Labels ricas (task/scan id, host, path, modelo livre):** rejeitado por alta cardinalidade e risco de vazamento de PII/segredos. Labels limitadas/templates; identificadores ficam em traces/ledger.
- **Exportar custo direto do provedor:** rejeitado nesta fase; custo é estimado deterministicamente (micro-USD) a partir de tokens/preços; divergência do provedor segue risco documentado (#21 consolidação/roteamento).
- **OTel obrigatório/dependência pesada:** rejeitado; exporter OTLP/HTTP mínimo opt-in sem bloquear requests e sem SDK obrigatório.
- **Alertas só em arquivo de regras:** insuficiente; além do `alerts.yml`/dashboard, o control avalia alertas localmente (`/control/observability/alerts`) com testes unitários e smoke.

## Consequências

- Positivas: `/metrics` seguro sem dados sensíveis; custo por task reproduzível do ledger (micro-USD, daily); tracing opt-in correlacionado task/run com sanitização; alertas operacionais mínimos testados; dashboard e regras documentados; fila/egress/worker/scans observáveis; testes de labels/segredos.
- Riscos/limitações: custo é estimado (preços env/perfil; provider pode divergir); métricas in-process do gateway reiniciam no restart (Prometheus acumula via scrape); agregação de egress lê ledgers (limite de 2000 arquivos por scrape); labels `project`/`model` podem crescer com muitos projetos (valores sanitizados/limitados); OTel é OTLP/HTTP best-effort sem sampling avançado; `usage_ledger.sync` recalcula agregados diários em transação (ok para o lab/pequeno volume); alertas locais avaliam snapshot do control (gateway error rate fica nas regras Prometheus); sem integração de UI/alertmanager dedicada nesta issue.

## Licença e reversão

Sem dependências/licenças novas (stdlib + cryptography/psycopg já usados). Reversão: desligar `ARTEX_OTEL_ENABLED`/worker e remover rotas de métricas/alertas; ledger/tabelas permanecem auditáveis sem alterar findings/evidence; regras/dashboard são arquivos versionados.
