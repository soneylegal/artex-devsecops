# Gateway de modelos governado — perfis, redaction, roteamento e fallback (#21)

Implementa a Issue #21 e o [ADR-0018](../adr/0018-governed-model-gateway.md). Objetivo: transformar o `gw-llm` em gateway de modelos governado por projeto/tarefa/classificação, com perfis (DeepSeek, OpenAI-compatible, Ollama/vLLM local), redaction de segredos/PII, roteamento default-safe, health/failover, integração com budgets/ledger/service tokens e chaves somente no gateway.

## 1. Componentes e fluxo

```text
cliente (engine/CI/operador)
  Authorization: Bearer <service token/dummy> + X-Artex-Project/Task-Id/Data-Classification
        │
        ▼
gw-llm: auth/contexto → redaction (gw/gateway/redaction.py) → política/rota (gw/gateway/model_governance.py)
        │                         │
        │                         ├─ budget check (control /control/budgets/status) → 429 hard stop
        │                         └─ candidatos (local/approved, classification, model_map, health)
        ▼
provedor selecionado (DeepSeek/OpenAI-compatible/Ollama/vLLM) — chave lida do arquivo a cada chamada
        │ falha/timeout/429/5xx → failover antes de enviar resposta
        ▼
resposta + headers X-Artex-* seguros → métricas/log/decisão → POST /control/gateway/usage (source=gateway)
```

Arquivos: `gw/gateway/redaction.py`, `gw/gateway/model_governance.py`, `gw/gateway/llm.py`, `gw/gateway/usage_ledger.py`, `gw/gateway/observability.py`, `gw/gateway/control_plane.py`, `gw/gateway/control_policy.py`.

## 2. Perfis e Política

- **Perfis** via `ARTEX_GATEWAY_PROFILES` (JSON inline) ou `ARTEX_GATEWAY_PROFILES_FILE`:
  - campos: `name`, `provider` (`deepseek`, `openai`, `ollama`, `vllm`), `base_url` (http/https sem userinfo/query/fragment), `model`, `models[]`/aliases, `api_key_file` (obrigatório em remoto; local opcional), `local`, `approved`, `allowed_classifications` (default remoto `public/internal`; local todas), `priority` (menor primeiro), `timeout`, `health_path` (default `/models`), `price_input_per_m`/`price_output_per_m`, `enabled`, `requires_key`.
  - sem env, o perfil legado `deepseek-default` é construído de `DEEPSEEK_API_BASE`/`DEEPSEEK_API_KEY_FILE`/`DEEPSEEK_MODEL` (compatibilidade com o lab e testes existentes).
  - chave é lida do arquivo em cada tentativa (`Profile.read_key`), permitindo rotação sem restart; nenhuma chave vai para engine/worker/painel/argv/log.
- **Política** via `ARTEX_GATEWAY_POLICY`/`ARTEX_GATEWAY_POLICY_FILE`:
  - `default_classification` (default `internal`), `classes` (`public`, `internal`, `confidential`, `restricted`, `sensitive`; regras `local_only`, `allowed_profiles`, `severity`), `projects`, `tasks` (`classification`, `profiles`/ordem, `default_profile`, `allowed_profiles`, `model_map`), `default_profiles`, `model_map` e `redaction`.
  - **classificação efetiva** é a mais restritiva entre header/token/regra de tarefa/regra de projeto/default (não permite downgrade por header).
  - dados **sensíveis** (`confidential`/`restricted`/`sensitive`) só usam perfil `local=true` ou remoto explicitamente `approved=true` com a classe em `allowed_classifications`/`allowed_profiles`; `local_only` elimina remotos; perfil remoto `approved=false` nunca recebe tráfego; sem rota => 403 `no_approved_route` sem chamar upstream.
  - `model_map` pode fixar perfil/modelo de destino; requisições a modelos não configurados => 404 `model_not_found`.
- **Contexto/autenticação**:
  - headers `X-Artex-Project`, `X-Artex-Task-Id`, `X-Artex-Data-Classification` validados por regex e removidos antes do provedor (`X-Artex-*` nunca saem do gateway).
  - `ARTEX_GATEWAY_REQUIRE_CLIENT_TOKEN=1` exige token; tokens estáticos em `ARTEX_GATEWAY_CLIENT_TOKENS`/`_FILE` (lista/objeto; `token` ou `sha256`, `project`, `task_id`, `classification`, `scopes`) ou service token do control (`artx_svc_...`) introspecionado em `GET /control/me` com `tasks:write` (POST) / `tasks:read` (GET). Cache curto (`ARTEX_GATEWAY_AUTH_CACHE_TTL`) reflete revogação/expiração; control indisponível => 503 fail-closed. Token do cliente não é logado nem encaminhado.
  - `trust boundary`: sem autenticação obrigatória (default legado), headers de classificação são aceitos apenas na rede interna confiável do lab; classificação sensível ainda é filtrada pela política. Engine BaaRai legado sem headers usa classificação default e continua registrando uso via `public.llm_usage`; atribuição por task/projeto no ledger do gateway requer contexto confiável (header/token).

## 3. Redaction de segredos/PII

- `RedactionConfig` (`categories`, `fields`, `allowlist`, `patterns`) aplica:
  - `secrets`: chaves `sk-`, Bearer, JWT, AWS `AKIA`, GitHub/GitLab, Slack, `whsec_`, `artx_svc_`, Google `AIza`, bloco de chave privada, credenciais em URL, atribuições `password/token/secret/api_key/...` e chaves JSON sensíveis em tool calls/objetos; padrões customizados.
  - `email`, `cpf` (dígitos verificadores), `phone` (formatos com DDD/+55), `credit_card` (Luhn 13–19 dígitos).
- Allowlist de campos: por default inspeciona strings de conteúdo e ignora campos estruturais (`model`, `stream`, `temperature`, `role`, `name`, `response_format`, etc.); `fields` explícito restringe a allowlist. `allowlist` de padrões preserva valores aprovados (ex.: e-mails de suporte). IPs/URLs de alvo do pentest são preservados (não são PII por default).
- Marcadores `[REDACTED:SECRET|EMAIL|CPF|PHONE|CARD]`; relatório `artex.redaction/v1` traz `categories`, `total`, `fields` e `changed` sem valores originais. Chat com JSON inválido retorna 400.
- Aplicada antes de qualquer provedor (inclusive local), com defesa em profundidade; `issues` de redaction vão para métricas/log/decisão apenas como contagens/categorias.

## 4. Health, failover e rotação de chave

- `HealthState`: falha de conexão/timeout/429/5xx/401/403 de provedor marca perfil unhealthy por cooldown (`ARTEX_GATEWAY_HEALTH_COOLDOWN`, default 15s); sucesso reseta; após cooldown o perfil volta a ser tentado (half-open). `GET /gateway/health` (mesma proteção do `/metrics`: token/private) retorna perfis sem chaves (`key_configured` booleano) e `?probe=1` executa probe best-effort em `/models`.
- Seleção ordenada pela política/prioridade/model_map; perfis unhealthy são pulados; failover ocorre antes de enviar headers ao cliente (streaming só antes do primeiro byte). Se todos falharem: 502 `upstream_error`, 504 `upstream_timeout` ou 503 `gateway_config_error`, sempre sanitizado sem chave/corpo do provedor.
- Cabeçalhos de resposta seguros: `X-Artex-Model-Profile`, `X-Artex-Provider`, `X-Artex-Route-Reason`, `X-Artex-Fallback-Count`, `X-Artex-Redacted-Categories`.
- Requisição ao provedor usa allowlist de headers (`Content-Type`, `Accept`, `OpenAI-*`), substitui `Authorization` pela chave do perfil (se houver), injeta `traceparent` e descarta cookies/headers do cliente/`X-Artex-*`.
- Rotação de chave: alterar o arquivo de `api_key_file` passa a valer na próxima chamada (teste verifica duas chaves distintas sem restart); arquivo ausente em perfil remoto => 503 `gateway_config_error` sem chamar upstream.

## 5. Budgets, ledger e métricas

- **Budget**: com `ARTEX_GATEWAY_CONTROL_URL` + `ARTEX_GATEWAY_CONTROL_TOKEN` (service token operator com `tasks:read`/`tasks:write`), antes da chamada com `task_id` consulta `GET /control/budgets/status?task_id=...`; `hard_stopped` => 429 `budget_exhausted` (`stop_reason`) sem chamar provedor; control indisponível => 503 `gateway_control_unavailable` quando `ARTEX_GATEWAY_BUDGET_FAIL_CLOSED=1` (default); com `0` segue e registra falha de sync.
- **Ledger**: após chamada com tokens e task/projeto atribuível, `POST /control/gateway/usage` (`tasks:write`, audit `gateway.usage.record`, idempotente por `call_id`/`UNIQUE(source,source_id)`) grava `control.usage_ledger` fonte `gateway` (`source=gateway`) e recalcula `usage_daily`. Payload/campos: `call_id`, `task_id`, `project`, `model`, `input_tokens`, `output_tokens`, `turns`, `requests`, `cost_micros` (preços do perfil), `cost_estimated`, metadata allowlist (`provider`, `profile`, `classification`, `route_reason`, `fallback_count`, `redaction_total`, `redaction_categories`, `status`). Nunca prompt/chave/header; falha de sync não bloqueia resposta e incrementa `artex_gateway_usage_sync_failures_total`.
- **Métricas** (`gw/gateway/observability.py`, `/metrics` seguro): `artex_gateway_route_decisions_total{decision,provider,classification,project}`, `artex_gateway_redactions_total{category}`, `artex_gateway_failover_total{provider,reason}`, `artex_gateway_budget_denied_total{kind}`, `artex_gateway_provider_health{provider,profile}`, `artex_gateway_governance_tokens_total{direction,project,model,provider}`, `artex_gateway_governance_cost_usd_total{project,model,provider}`, `artex_gateway_usage_sync_failures_total{kind}`, além das métricas de requests/tokens/custo/latência/erros da #20. Labels whitelist/sanitizadas (`provider`, `profile`, `classification`, `category`, `reason` adicionados), sem prompt/PII/token/task/scan id.
- **Control metrics/usage**: `ObservabilityCollector` inclui `source="gateway"` em `artex_usage_ledger_rows`, `artex_usage_tokens`/`artex_usage_cost_usd`; `/control/usage/summary` e `/control/usage/daily` aceitam filtro `source=gateway` e retornam `by_source`/agregados reproduzíveis. `usage_ledger.record_gateway_usage` valida `call_id`, tokens/custo não negativos, metadata allowlist e é idempotente (`200 duplicate=true`).
- **Log/decisão**: `LLM ...` inclui `provider/profile/classification/project/route_reason/fallback_count/redaction` e `task_ref` hash curto (sem task id bruto, prompt, chave ou headers). `ARTEX_GATEWAY_DECISION_LEDGER_PATH` opcional grava JSONL `artex.model-governance/v1` com a decisão sanitizada (sem conteúdo sensível).

## 6. Configuração/operação e contrato

- Envs em `.env.example` e Compose (legado/engine): `ARTEX_GATEWAY_PROFILES`/`_FILE`, `ARTEX_GATEWAY_POLICY`/`_FILE`, `ARTEX_GATEWAY_REQUIRE_CLIENT_TOKEN`, `ARTEX_GATEWAY_CLIENT_TOKENS`/`_FILE`, `ARTEX_GATEWAY_CONTROL_URL`, `ARTEX_GATEWAY_CONTROL_TOKEN`, `ARTEX_GATEWAY_BUDGET_FAIL_CLOSED`, `ARTEX_GATEWAY_DECISION_LEDGER_PATH`, `ARTEX_GATEWAY_HEALTH_COOLDOWN`, `ARTEX_GATEWAY_AUTH_CACHE_TTL`. No engine, `gw-llm` recebe `ARTEX_GATEWAY_CONTROL_URL=http://control:8787` e token opcional; configure o token operator via control (`/control/tokens`) sem colocá-lo em painel/worker.
- OpenAPI `1.5.0` adiciona `POST /control/gateway/usage` (`GatewayUsageRecord`/`GatewayUsageResult`, `tasks:write`) e `gateway` no enum de `source` de `/control/usage/*`; `control_policy` classifica a rota (`tasks:write`) e `_CONTROL_ROUTE_RE` a inclui.
- Rotação/revogação: chave de provedor = trocar arquivo; service token = revogar/rotacionar no control (gateway reflete após cache curto `ARTEX_GATEWAY_AUTH_CACHE_TTL`); cache 0 em testes.
- Operação: `/gateway/health` para saúde dos perfis; `/metrics` com `ARTEX_GATEWAY_METRICS_TOKEN`/private; Prometheus/alerts/dashboard da #20 devem incluir métricas de governança; não publicar `/metrics`/`/gateway/health` na internet.

## 7. Testes e limitações

- `gw/tests/test_model_governance.py`: redaction (corpus secrets/PII, allowlist/estrutura, tool calls/JSON por chave, custom/disable, relatório sem original, falsos positivos), perfis/política (parsing/validação/fail-closed, roteamento projeto/tarefa/classificação, sensível negado a remoto não aprovado, `local_only`, `model_map`), health/cooldown/cache, tokens estáticos/SHA-256, auth por service token do control (escopo/revogação/indisponibilidade), failover/health/cooldown, rotação de chave/chave ausente, budget hard stop/fail-closed, redaction real no upstream, headers `X-Artex-*` removidos, métricas/log/decisão/control usage sem prompt/chave/token, `/gateway/health`, `/metrics` governança, streaming/SSE/`/models` e contrato de docs/OpenAPI/env/CI.
- `gw/tests/test_llm.py`: compatibilidade do perfil legado DeepSeek, `/metrics`, OTel, body limit/404/503/502 e ausência de chave/logs.
- `gw/tests/test_observability.py`: métricas de governança/usage validation; contratos e demais testes atualizados para OpenAPI `1.5.0`.
- `scripts/ci_cli_smoke.py` real (stack completo + gateway em processo + provedores fake locais): service token operator real, confidencial roteado para local com redaction no upstream (remoto intocado), headers `X-Artex-*`/Authorization removidos, failover 503→local, budget hard stop 429 sem upstream, token inválido 401, `/gateway/health`/`/metrics` sem segredos, `POST /control/gateway/usage` idempotente (201/200 duplicate), `/control/usage/summary|daily` fonte gateway reproduzível (tokens 150/custo 200 micros), `/control/metrics` com tokens/custo/source gateway, decisão sem conteúdo.
- Limitações: redaction é baseada em campos/padrões conhecidos (formatos binários/opacos ou PII customizada exigem política/revisão periódica do corpus); a classificação depende de headers/token confiáveis (sem header, vale o default/política; engine legado continua via `public.llm_usage`); custo é estimado por preços de perfil e pode divergir do provedor; health é passivo/cooldown (probe ativo é opt-in/best-effort); métricas do gateway reiniciam no restart; failover não repete streaming já iniciado; orçamento/ledger remotos dependem do control disponível; chamadas sem task/projeto ou sem tokens retornados não geram linha no ledger `gateway`; sem DLP semântico/classificador ML nesta issue.
