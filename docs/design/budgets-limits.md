# Budgets e limites de execução por tarefa/projeto

- **Issue:** [#11](https://github.com/soneylegal/artex-devsecops/issues/11)
- **ADR:** [ADR-0008](../adr/0008-budgets-limits.md)
- **Implementação:** `gw/gateway/budget_policy.py`, `gw/gateway/budget_store.py`, `gw/gateway/budget_gateway.py`, `gw/gateway/control_plane.py`, `gw/gateway/runner_proxy.py`, `gw/gateway/egress_proxy.py`, `gw/gateway/control_state.py`, `scripts/control_plane_cli.py`
- **Testes:** `gw/tests/test_budget_policy.py`, `gw/tests/test_audit_ledger.py`, `gw/tests/test_egress_proxy.py`, `gw/tests/test_engine_budget_contract.py`, `scripts/budget_smoke.py`

## 1. Modelo e dimensões

Limites são configurados por escopo no schema `control` (`control.budget_limits`) e aplicados por tarefa/projeto:

| Dimensão | Unidade | Fonte de uso | Garantia |
|---|---|---|---|
| `tokens` | tokens | importação idempotente de `public.llm_usage` (`input_tokens + output_tokens` de planner/worker/judge/compactor) + reservas explícitas | hard stop no próximo ponto de controle; reservas atômicas nunca excedem |
| `cost_usd` / `cost_micros` | USD estimado (micro-USD) | `tokens × preço_por_1M` (preços de `llm_profiles` quando disponíveis, senão `ARTEX_BUDGET_PRICE_INPUT_PER_M`/`ARTEX_BUDGET_PRICE_OUTPUT_PER_M`) | estimativa declarada (`cost_estimated: true`); mesma garantia de tokens |
| `turns` | turnos LLM | uma linha de `public.llm_usage` por chamada lógica = 1 turno (mesma convenção do `agent/budget.go` do BaaRai) | hard stop no próximo ponto de controle |
| `requests` | requisições ao alvo | cada requisição HTTP/CONNECT/SOCKS admitida no egress proxy reserva 1 via budget gateway interno | reserva atômica transacional: nunca excede, inclusive concorrência/retry |
| `wall_clock_seconds` | segundos | relógio persistido `clock_started_at` (tarefa: desde a primeira ação orçada; projeto: desde a primeira atividade de qualquer tarefa do projeto) | hard stop quando `now - clock_started_at >= limite`; persiste em restart |

- Sem limites configurados na tarefa/projeto, o orçamento é ilimitado e o fluxo anterior (#6/#10) permanece inalterado.
- Qualquer limite na tarefa ou no projeto ativa o enforcement da tarefa. Projeto é atribuído explicitamente (`control.task_projects`).
- `used == limit` é permitido; a próxima ação é negada; o uso nunca ultrapassa o limite em reservas. Ao atingir o limite, o estado fica `hard_stopped` com `stop_reason` estável e alerta 100%.

## 2. Estado, transações e retomada

Tabelas no schema `control`:

- `budget_limits(scope_type, scope_key, tokens, cost_micros, turns, requests, wall_clock_seconds, updated_at, updated_by)`
- `task_projects(task_id, project, updated_at, updated_by)`
- `budget_states(subject_key, tokens, cost_micros, turns, requests, clock_started_at, hard_stopped, stop_reason, stopped_at, egress_token, cycle, updated_at)`
- `budget_llm_usage(usage_id, task_id, tokens, cost_micros, input_tokens, output_tokens, worker, profile_name, imported_at)` — idempotência da importação de `public.llm_usage`.
- `budget_alerts(subject_key, task_id, project, dimension, threshold, used, limit_value, percent, cycle, created_at)` — unique por `(subject_key, dimension, threshold, cycle)`.
- `budget_reservations(idempotency_key, task_id, project, source, request, response, created_at)` — retry/idempotência.

Regras:

- Toda operação (`check_task`, `reserve_usage`, `set_limits`, `reset`, `assign_project`, `status`) roda em transação Postgres; sujeitos (tarefa e projeto) são bloqueados com `SELECT ... FOR UPDATE` em ordem determinística (`ORDER BY subject_key`).
- `reserve_usage(task_id, dimensions, idempotency_key)` reivindica a chave de idempotência com `INSERT ... ON CONFLICT DO NOTHING`; chamadas concorrentes com a mesma chave aguardam e retornam a resposta persistida (`idempotent_replay: true`) sem novo incremento. Chaves diferentes incrementam atomicamente até o limite; acima dele a reserva é negada (429) e o stop é registrado.
- `public.llm_usage` é sincronizada por `usage_id` com `ON CONFLICT DO NOTHING RETURNING`: reler status/reiniciar não reimporta nem duplica tokens/turnos/custo. Linhas sem preço usam os preços de env (estimativa).
- `wall_clock_seconds` usa `clock_started_at` persistido (não é reiniciado por restart do control). Projeto compartilha o relógio entre tarefas; tarefas concorrentes não ganham orçamento de tempo separado no projeto.
- **Restart:** limites, uso, relógio, `hard_stopped`, `stop_reason`, alertas e tokens de egress persistem no Postgres; após reiniciar o control o estado é o mesmo e o hard stop continua valendo.
- **Reset/retomada:** `POST /control/budgets/reset` (ou `set-budget --reset`) por admin zera contadores/relógio, limpa `hard_stopped`/`stop_reason`, incrementa `cycle` (alertas antigos permanecem no ciclo anterior) e emite `budget.reset`. Aumentar limites sem reset não limpa o hard stop. Toda retomada é explícita e auditada.
- `assign_project` migra o uso histórico da tarefa para o projeto na primeira atribuição (tarefa não pode trocar de projeto; conflito 409).

## 3. Pontos de enforcement

### Runner proxy (`control:8790`)

Antes de encaminhar `POST /v1/tasks/{id}/exec`:

1. Se a tarefa tem budget (`task_budget_enabled`), chama `check_task(task_id, source="runner_proxy")`: importa `public.llm_usage`, atualiza relógio, avalia limites/alertas/stop.
2. Se `hard_stopped`/não permitido: responde **429** `{"error":"budget_exhausted","reason":<stop_reason>,"budget":<status>}`, tenta `kill` da tarefa no runner (best-effort) e audita `budget_event`/`control_plane_decision`. O agente ainda pode fazer write-back interno de findings/facts (wrap-up seguro), mas não abre nova execução no worker; o budget nativo do BaaRai permanece como defesa em profundidade.
3. Se permitido: garante o diretório de auditoria da tarefa e grava `control-state.json` (com seção `budget` url/token) antes de o egress ser criado, para que a primeira requisição já seja contada; encaminha ao runner.

O control gateway também bloqueia mutações `/api/tasks/{id}/*` (POST/PUT/PATCH) com **429** `budget_exhausted` quando a tarefa está parada (leituras, auditoria e `DELETE` continuam permitidos; kill switch #10 tem precedência).

### Egress proxy + budget gateway interno (`control:8792`)

- O `control` escuta `0.0.0.0:8792` (sem publicação no host) e entra na rede `egress-net`; o endpoint `POST /budget/reserve` autentica `X-Artex-Budget-Token` (token aleatório por tarefa em `budget_states`, projetado em `control-state.json` junto com `url` e `enabled`).
- Quando `control-state.json` tem `budget.enabled=true`, o egress proxy chama o budget gateway antes de conectar ao alvo, reservando `{"requests":1}` com `idempotency_key` único por requisição:
  * `200 allowed=true` → prossegue;
  * `429` → nega com `budget_exhausted` (HTTP 429 / SOCKS failure) e auditado no ledger de egress;
  * erro/timeout/token inválido/estado inválido → fail-closed (`budget_unavailable`/`budget_auth_failed`/`budget_state_invalid`, 503).
- Contagem: HTTP conta cada requisição; CONNECT/SOCKS conta cada conexão/túnel (sub-requisições dentro de TLS opaco não são contadas individualmente).
- Sem seção `budget`, o proxy mantém o comportamento anterior (nenhuma chamada extra).

## 4. API, RBAC e CLI

| Rota | Permissão | Descrição |
|---|---|---|
| `GET /control/budgets/status` | `tasks:read` | status por `task_id`/`project` ou lista de orçamentos configurados; inclui limites, uso, restante, %, alertas, `hard_stopped`, `stop_reason`, ciclo, preços e `cost_estimated` |
| `POST /control/budgets/limits` | `control:admin` | define limites por tarefa/projeto (`scope`, `task_id`/`project`, `limits` ou campos diretos, `reset`, `reason`) |
| `POST /control/budgets/reset` | `control:admin` | limpa uso/relógio/stop e incrementa ciclo; opcionalmente define novos limites |
| `POST /control/budgets/projects/assign` | `control:admin` | atribui tarefa a projeto (`task_id`, `project`, `reason`) |
| `POST /control/budgets/reserve` | `control:admin` | reserva/consome dimensões com idempotência (usado por testes/integrações; 200 allow, 429 deny) |

```bash
# configurar orçamento de tarefa e projeto
python3 scripts/control_plane_cli.py set-budget --scope task --task-id 42 \
  --tokens 100000 --cost-usd 1.50 --turns 20 --requests 50 --wall-clock-seconds 900 --reason "piloto"
python3 scripts/control_plane_cli.py set-budget --scope project --project harborline \
  --tokens 500000 --cost-usd 5.00 --requests 200 --wall-clock-seconds 3600
python3 scripts/control_plane_cli.py assign-project --task-id 42 --project harborline
python3 scripts/control_plane_cli.py budget-status --task-id 42
# retomada explícita após hard stop/restart
python3 scripts/control_plane_cli.py reset-budget --scope task --task-id 42 --reason "revisado"
```

- `GET status` é permitido a todos os papéis (`tasks:read`); mutações e reservas exigem `control:admin` (admin). Negação/erro seguem RBAC/fail-closed do #9.
- `cost_usd` aceita decimal (string/número) convertido para micro-USD; `limits` exigem ao menos uma dimensão > 0; `0`/vazio em uma dimensão significa ilimitado para aquela dimensão.

## 5. Alertas e auditoria (`artex.audit/v1`)

- Novo `event_type=budget_event` com campos opcionais: `budget_scope` (`task:<id>`/`project:<nome>`), `budget_dimension`, `budget_threshold` (50/80/100), `budget_used`, `budget_limit`, `budget_unit`, `budget_cycle`; `action` (`budget.alert`, `budget.stop`, `budget.limit.set`, `budget.reset`, `budget.project.assign`), `decision`, `reason` (inclui `stop_reason` em stop).
- Alertas de 50/80/100% são emitidos uma vez por `(subject, dimension, threshold, cycle)`; saltos (ex.: 0→100%) emitem os três thresholds. Parada (`used >= limit`) marca `hard_stopped` e emite `budget.stop` (`decision=deny`) com `stop_reason`.
- Eventos `budget_event` são gravados no ledger de controle (`engine-data/control/audit/control.jsonl` + `control.head`), encadeados/verificáveis por `/control/audit/verify` e exportáveis redigidos por `/control/audit/export`; `query` aceita `--event-type budget_event`. Nenhum token/senha/segredo é gravado; `status`/CLI exibem alertas e motivo de parada.

## 6. Integração com gateway LLM e #20

- O painel grava `public.llm_usage` com tokens de entrada/saída reportados pelo gateway/provedor; o control importa essas linhas de forma idempotente para tokens/turnos/custo estimado. A contabilização de tokens do gateway é a base; consolidação de perfis/roteamento/preços por chamada e métricas no gateway ficam em #20/#21.
- Preços: usa `llm_profiles.price_input_per_m`/`price_output_per_m` quando existirem e positivos; senão `ARTEX_BUDGET_PRICE_INPUT_PER_M`/`ARTEX_BUDGET_PRICE_OUTPUT_PER_M` (compose defaults 0.27/1.10). O custo é sempre estimado (`cost_estimated: true`) e pode divergir da fatura real.
- Uma chamada LLM em voo pode ultrapassar o teto antes do próximo ponto de controle; o hard stop atua no próximo exec/egress/API e nas reservas atômicas. O teto estrito de concorrência/retry é garantido para reservas atômicas (`/control/budgets/reserve`, budget gateway do egress).

## 7. Validação e testes

- `gw/tests/test_budget_policy.py`: parsing de limites (tokens/custo/turnos/requests/tempo), custo estimado em micro-USD, percentuais 50/80/100, restante e motivos de parada.
- `gw/tests/test_audit_ledger.py`: `budget_event` com alert/stop, validação, filtro por event_type, export redigido.
- `gw/tests/test_egress_proxy.py`: orçamento habilitado no `control-state.json`, reserva por requisição via endpoint, 429 `budget_exhausted`, 503 fail-closed quando budget endpoint/token falha, auditoria de egress.
- `gw/tests/test_engine_budget_contract.py`: compose (budget listen 8792/url/token/preços/rede egress-net, `DAC_OVERRIDE`/sem docker.sock), CLI, smoke, CI, docs, módulos.
- `scripts/budget_smoke.py` (real: Postgres + painel v0.7.2 + control + runner + worker + egress + alvo HTTP): RBAC operator/auditor/admin, alertas 50/80/100 e limite exato/estouro, idempotência em retries paralelos, concorrência em projeto compartilhado (3 admissões de 8), importação idempotente de `public.llm_usage` (tokens/turnos/custo), stop por custo, wall-clock, restart do control com persistência + reset auditado, limite real de 2 requisições no egress (200/200/429) com ledger, hard stop no runner proxy (429 + kill), reset e execução retomada, ledger verify/export redigido e cleanup.

```bash
PYTHONPATH=gw /tmp/opencode/artex-venv/bin/python -m unittest discover -s gw/tests -v
python3 scripts/budget_smoke.py
python3 scripts/control_plane_cli.py --help
```

## 8. Limitações e relação com #12/#13/#20/#25

- Tetos de tokens/custo/turnos são aplicados a partir de uso LLM já metrado (`public.llm_usage`) nos pontos de controle; chamadas em voo podem exceder o limite antes da sincronização. Reservas atômicas garantem teto estrito para requisições/egress e para dimensões reportadas via `/control/budgets/reserve`; a consolidação de contabilização por chamada no gateway é #20.
- Custo é estimativa configurável (perfil ou env), sujeita a divergência de preços/cache do provedor.
- `control` passa a integrar `egress-net` para o budget gateway interno autenticado por token de tarefa; superfície de rede adicional documentada no threat model; isolamento em rede dedicada é evolução possível.
- Requisições contadas no egress são por requisição HTTP ou conexão CONNECT/SOCKS; tráfego dentro de túnel TLS opaco não é inspecionado/subdividido.
- Persistência/backup/retenção do schema `control` (budgets/aprovações/kill switches/evidence) em #13; ledger de evidências/bundle reproduzível entregues em #12 (ADR-0009/`evidence-bundle.md`); WORM/head externo em #15; métricas/OTel/Prometheus e custo consolidado em #20/#21; SSO/MFA/SCIM em #25.
