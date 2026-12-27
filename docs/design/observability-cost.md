# Observabilidade, tracing OTel e ledger de uso/custo (#20)

Implementa a Issue #20 e o [ADR-0017](../adr/0017-observability-cost.md). Objetivo: medir saúde, falhas e custo de gateway, scans, workers, fila e egress com métricas Prometheus seguras, tracing OTel opt-in e ledger reproduzível por task/projeto/modelo.

## 1. Métricas Prometheus (labels limitadas, sem PII/segredos)

- Registry em `gw/gateway/observability.py`: contadores/gauges/histogramas thread-safe, render Prometheus `text/plain; version=0.0.4`; whitelist de labels (`method`, `path`/`route`, `status`, `model`, `direction`, `estimated`, `kind`, `outcome`, `decision`, `protocol`, `reason_class`, `project`, `source`, `alert`, `provider`, `profile`, `classification`, `category`, `reason`); valores inválidos/secreto-like/PII viram `other`/`redacted`; histogramas com buckets fixos `[0.05,0.1,0.25,0.5,1,2.5,5,10,30,60]`.
- **Gateway (`gw-llm`, porta LLM `/metrics`)**: `GET /metrics` exige `ARTEX_GATEWAY_METRICS_TOKEN` (Bearer ou `X-Metrics-Token`) quando configurado e remote IP loopback/private; nunca faz proxy ao upstream. Métricas:
  - `artex_gateway_requests_total{method,path,status,model}` (path normalizado `/chat/completions`, `/models`, `/other`; model sanitizado/`other`);
  - `artex_gateway_request_duration_seconds{method,path}` histograma;
  - `artex_gateway_tokens_total{direction="input|output",model}`;
  - `artex_gateway_cost_usd_total{model,estimated="true"}` (estimativa por `ARTEX_GATEWAY_PRICE_*`/`ARTEX_BUDGET_PRICE_*`, default 0.27/1.10 por 1M);
  - `artex_gateway_errors_total{kind}` (`config_error`, `body_too_large`, `bad_body`, `unsupported_path`, `upstream_config`, `upstream_timeout`, `upstream_error`, `http_4xx`, `http_5xx`, `client_disconnect`);
  - `artex_gateway_requests_in_flight`, `artex_gateway_metrics_scrapes_total`;
  - governança (#21): `artex_gateway_route_decisions_total{decision,provider,classification,project}`, `artex_gateway_redactions_total{category}`, `artex_gateway_failover_total{provider,reason}`, `artex_gateway_budget_denied_total{kind}`, `artex_gateway_provider_health{provider,profile}`, `artex_gateway_governance_tokens_total{direction,project,model,provider}`, `artex_gateway_governance_cost_usd_total{project,model,provider}`, `artex_gateway_usage_sync_failures_total{kind}`.
  - Nunca inclui prompt, headers, chave, query ou Authorization; testes verificam ausência de segredos.
- **Control (`/control/metrics`, `audit:read`)**: `artex_control_requests_total{method,route,status}` e histograma de duração (rotas template como `/control/scans/{scan_id}`, nunca ID bruto); `artex_scans_by_status{status}`, `artex_scans_in_progress`, `artex_scans_stuck`, `artex_scan_duration_seconds{outcome}`; `artex_scan_events_total{event,status}`; `artex_worker_exec_total{outcome}`, `artex_worker_exec_duration_seconds{outcome}` (runner proxy); `artex_notification_outbox{status}`, `artex_notification_outbox_pending`; `artex_budget_hard_stopped`, `artex_budget_alerts`; `artex_egress_decisions_total{decision,protocol,reason_class}` (agregado dos ledgers de egress sem host/path); `artex_usage_tokens{direction,project,model,source}`, `artex_usage_cost_usd{project,model,source}`, `artex_usage_ledger_rows{source}`; `artex_alerts_active{alert}`, `artex_metrics_scrapes_total`.
- **Egress/worker/fila**: egress agregado por decisão/protocolo/classe de razão (`allowed_target`, `allowed_other`, `policy_deny`, `budget_stop`, `kill_switch`, `approval`, `auth_error`, `config_error`, `hard_deny`, `other`), delta por arquivo cacheado para não contar duas vezes; worker via runner proxy (sem task id em label); fila = outbox de notificações pendente/por status.

## 2. Ledger de uso e custo reproduzível

Schema `control` (`gw/gateway/usage_ledger.py`, `artex.usage-ledger/v1`):

- `control.usage_ledger`: append-only/idempotente `UNIQUE(source, source_id)` com `task_id`, `project`, `model`, `day`, `input_tokens`, `output_tokens`, `tokens`, `turns`, `requests`, `cost_micros`, `cost_estimated`, `metadata` sanitizada (sem prompt/PII/segredos), `created_at`.
  - Fonte `llm`: importa `public.llm_usage` (workers `planner`/`worker`/`judge`/`compactor`) com preços de `public.llm_profiles` (quando disponíveis) ou `ARTEX_BUDGET_PRICE_*` via `budget_policy.estimate_cost_micros`; `turns=1` por linha; custo em micro-USD estimado; idempotente por `llm:<usage_id>`.
  - Fonte `scan`: scans terminais (`completed`/`failed`/`policy_error`/`awaiting_approval`) com modelo `deterministic-probe-v1`, tokens/custo 0, `requests` = probes executados; idempotente por `scan:<scan_id>`.
  - Fonte `gateway` (#21): chamadas atribuídas do gateway governado via `POST /control/gateway/usage` (`tasks:write`, idempotente por `gateway:<call_id>`) com tokens/custo estimado pelos preços do perfil e metadata sanitizada (`provider`, `profile`, `classification`, `route_reason`, `fallback_count`, `redaction_*`, `status`); `source=gateway` aparece em `/control/usage/*` e métricas (`artex_usage_*`).
- `control.usage_daily`: agregado por `(day, project, model, source)` com tokens/turns/requests/cost_micros, recalculado idempotentemente a partir do ledger.
- Custo por task é reproduzível: `GET /control/usage/summary?task_id=...` retorna `totals.cost_micros`/`cost_usd` idênticos em chamadas repetidas (sync idempotente); agregações `by_task`, `by_project`, `by_model`, `by_source`, `daily`.
- API: `GET /control/usage/summary` (`tasks:read`; filtros task_id/project/model/source/day_from/day_to) e `GET /control/usage/daily`; CLI `artex_cli.py usage [--daily] [--task-id ...] [--output ...]`; `/control/metrics` também sincroniza e expõe totais. Sem segredos/PII; modelo/projeto/task validados/sanitizados.

## 3. Alertas mínimos e dashboard

- Avaliador puro `evaluate_alerts(snapshot)` e `GET /control/observability/alerts` (`audit:read`):
  - `budget_hard_stop`: hard stops >0 ou alertas de budget >0;
  - `error_rate`: 5xx/total > `ARTEX_ALERT_ERROR_RATE` (default 0.1) com mínimo de `ARTEX_ALERT_MIN_REQUESTS` (5);
  - `worker_stuck`: scans running acima de `ARTEX_ALERT_WORKER_STUCK_SECONDS` (300s);
  - `unexpected_deny`: denies com `reason_class` `auth_error`/`config_error` >0 ou total de denies > `ARTEX_ALERT_DENY_PER_MINUTE` (100).
  - Resultado inclui `active`, `alerts` e `snapshot`; gauge `artex_alerts_active{alert}`.
- Regras Prometheus em `observability/alerts.yml` (budget hard stop, control/gateway error rate, worker stuck, unexpected deny) e dashboard Grafana de exemplo em `observability/grafana-dashboard.json` (alertas ativos, scans/stuck, budget, custo, requisições control/gateway, tokens/custo gateway, duração scans, egress por razão, fila, custo por projeto/modelo).
- Operação: scrape `/control/metrics` com token de service `auditor` (`audit:read`) nos endpoints 8787; scrape `/metrics` do gw-llm na rede interna com `ARTEX_GATEWAY_METRICS_TOKEN`; Prometheus envia Bearer; alertas via Alertmanager/evaluator do control; sem credenciais em labels/URLs de scrape (usar secrets de Prometheus).

## 4. Tracing OTel opt-in

- `gw/gateway/tracing.py`: sem SDK obrigatório; exporter OTLP/HTTP JSON (`ARTEX_OTEL_ENABLED=1`, `ARTEX_OTEL_ENDPOINT`, `ARTEX_OTEL_TIMEOUT=2s`) best-effort — falha incrementa `failed` e nunca bloqueia request; contexto `traceparent` W3C propagado e spans aninhados.
- Spans: `gen_ai.chat`/`gen_ai.models` no gateway (`gen_ai.system=deepseek`, response model, `gen_ai.usage.*`, `artex.http.status_code`, status; prompt/chave/headers descartados), `artex.scan` no control (`artex.scan_id`, `artex.status`, `artex.operation=scan|retest`, `artex.run_id` idempotência) e `artex.tool` no runner proxy (`artex.operation`, `artex.task_id`, `artex.status`).
- Atributos passam por whitelist `SAFE_ATTRS`; strings secret-like/PII viram `redacted`/`other`; mesmo com tracing ligado, nenhum prompt/token/header vai ao coletor.

## 5. Configuração e operação

- `.env.example`/Compose: `ARTEX_GATEWAY_METRICS_TOKEN`, `ARTEX_GATEWAY_PRICE_INPUT_PER_M`/`OUTPUT` (fallback budget), `ARTEX_OTEL_ENABLED=0`, `ARTEX_OTEL_ENDPOINT=http://otel-collector:4318/v1/traces`, `ARTEX_OTEL_TIMEOUT=2`, `ARTEX_ALERT_ERROR_RATE=0.1`, `ARTEX_ALERT_MIN_REQUESTS=5`, `ARTEX_ALERT_WORKER_STUCK_SECONDS=300`, `ARTEX_ALERT_DENY_PER_MINUTE=100`; `control` monta audit dir/egress ledger e ledger de uso no mesmo Postgres; `gw-llm` recebe env de métricas/OTel.
- Prometheus (exemplo): scrape `http://control:8787/control/metrics` com `authorization: {credentials: <auditor token>}`; scrape `http://gw-llm:8080/metrics` com token de métricas do gateway; regras `observability/alerts.yml`; Grafana importa `observability/grafana-dashboard.json`. Não publicar `/metrics` na internet; tokens/custos ficam fora de labels/relatórios.
- Alertas: `ArtexBudgetHardStop`, `ArtexControlErrorRateHigh`, `ArtexGatewayErrorRateHigh`, `ArtexWorkerStuck`, `ArtexUnexpectedEgressDeny`; o control também responde `/control/observability/alerts` para smoke/checagem local.

## 6. Testes e limitações

- `gw/tests/test_observability.py`: render Prometheus/whitelist de labels/sanitização de segredos/PII/histogramas, métricas e custo do gateway, endpoint `/metrics` (token/private/403), alertas (budget, error rate com amostra mínima, worker stuck, unexpected deny), agregação de egress por delta sem host/path/task id, rotas template, tracing noop/OTLP/sanitização/propagação/falha sem bloquear, validação do ledger/CLI usage; `gw/tests/test_llm.py`: `/metrics` seguro + tokens/custo/latência/erros sem segredos e span OTel sanitizado; contratos OpenAPI `1.5.0` (inclui `/control/gateway/usage` e `source=gateway`).
- `scripts/ci_cli_smoke.py` real: token auditor, `/control/metrics` (operator 403, auditor 200), labels sem scan id/segredos/PII, métricas de control/scans/worker/egress/outbox/alerts; ledger de uso com scans + `public.llm_usage` (400/200 + 200/250 → tokens 1050/custo 1050 micros/turns 2), sync idempotente/reproduzível, `usage/summary`/`usage/daily`, CLI `usage`, alerta de budget hard stop ativo em `/control/observability/alerts` e métricas de custo/alerta (`artex_usage_cost_usd` 0.00105, `artex_alerts_active{budget_hard_stop}=1`), sem vazamentos.
- Limitações: custo é estimado (preços configuráveis; preços por perfil do gateway na #21, ainda sujeitos a divergência do provedor); métricas in-process do gateway reiniciam no restart (Prometheus agrega via scrape); agregação de egress lê ledgers (limite 2000 arquivos/scrape); labels `project`/`model` sanitizadas mas podem crescer com muitos projetos; OTLP best-effort sem sampling avançado; alertas locais avaliam snapshot do control e gateway error rate fica nas regras Prometheus; `usage_ledger` recalcula `usage_daily` em transação (volume do lab); sem UI/Alertmanager dedicada nesta issue.
