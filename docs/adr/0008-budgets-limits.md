# ADR-0008 — Budgets e limites de execução por tarefa/projeto

- **Status:** Aceito
- **Data:** 2026-12-22
- **Decisores:** soneylegal
- **Relacionados:** [ADR-0001](0001-engine-baseline.md), [ADR-0003](0003-engine-sandbox-egress.md), [ADR-0004](0004-audit-ledger.md), [ADR-0006](0006-control-plane-rbac-tokens.md), [ADR-0007](0007-approvals-risk-kill-switch.md), [`docs/design/budgets-limits.md`](../design/budgets-limits.md), [`docs/security/threat-model.md`](../security/threat-model.md), [Issue #11](https://github.com/soneylegal/artex-devsecops/issues/11), [#6](https://github.com/soneylegal/artex-devsecops/issues/6), [#12](https://github.com/soneylegal/artex-devsecops/issues/12), [#13](https://github.com/soneylegal/artex-devsecops/issues/13), [#20](https://github.com/soneylegal/artex-devsecops/issues/20)

## Contexto

Uma tarefa autônoma pode entrar em loop, gerar ruído e consumir tokens/custo/tempo além do planejado. O BaaRai `v0.7.2` tem budgets por variáveis de ambiente (`ARTEX_TASK_BUDGET_*`/`ARTEX_INTENT_BUDGET_*`) e registra uso por chamada em `public.llm_usage` (tokens de entrada/saída e turnos por worker/planner/judge/compactor), mas isso é global por processo, não é configurável por tarefa/projeto via nosso plano de controle e não limita requisições ao alvo no egress proxy próprio (#6) nem integra o ledger `artex.audit/v1` (#7).

A Issue #11 exige limites explícitos por tarefa e projeto para tokens, custo estimado, tempo de parede, turnos e requisições ao alvo; enforcement fora do prompt no gateway/control plane; hard stop com wrap-up seguro e registro; alertas em 50/80/100%; comportamento definido para retry/fila/concorrência e retomada após restart; e testes automatizados provando que o limite não é ultrapassado. A contabilização de tokens do gateway é a base e será consolidada em #20; divergência de estimativa de custo deve ser registrada como estimativa.

Restrições: manter o BaaRai pinado por digest e sem fork, o control-plane gateway (#9) e o runner proxy/egress state (#10), `control` read-only com `cap_drop ALL` + `DAC_OVERRIDE` e sem `docker.sock`, fail-closed em indisponibilidade, sem confiar em instrução de prompt e sem expor segredos no ledger/CLI.

## Decisão

Adicionar um subsistema de budgets no plano de controle, persistido no schema `control` do Postgres e aplicado nos pontos reais de execução/egress:

1. **Dimensões e semântica (`gw/gateway/budget_policy.py`).**
   - Limites por escopo `task:<id>` e `project:<nome>`: `tokens`, `cost_usd` (armazenado em micro-USD; `cost_micros`), `wall_clock_seconds`, `turns` e `requests`.
   - **Tokens/custo/turnos LLM:** importados de forma idempotente de `public.llm_usage` (linhas de `planner`/`worker`/`judge`/`compactor`), que é escrita pelo painel a partir do uso reportado pelo gateway LLM. `tokens = input_tokens + output_tokens`; `turns += 1` por linha importada; custo estimado = `input_tokens * preço_input_por_1M + output_tokens * preço_output_por_1M` em micro-USD, usando preços do `llm_profiles` quando disponíveis ou `ARTEX_BUDGET_PRICE_INPUT_PER_M`/`ARTEX_BUDGET_PRICE_OUTPUT_PER_M` (defaults de compose 0.27/1.10). Todo status traz `cost_estimated: true`; divergência do provedor é risco residual documentado (#20 consolida contabilização/roteamento de gateway).
   - **Requisições ao alvo:** cada requisição HTTP/CONNECT/SOCKS autorizada no egress proxy reserva 1 request atomicamente no control plane (endpoint interno autenticado por token de tarefa).
   - **Tempo de parede:** relógio persistido em `clock_started_at`; para tarefa começa na primeira ação orçada e não reinicia em restart do control; para projeto começa na primeira atividade de qualquer tarefa do projeto e é compartilhado pelas tarefas concorrentes. Reset explícito reinicia o relógio/uso e incrementa o ciclo.
   - **Default:** sem limites configurados não há bloqueio (orçamento ilimitado); a existência de qualquer limite na tarefa ou no projeto ativa o enforcement para a tarefa.

2. **Estado e atomicidade (`gw/gateway/budget_store.py`).**
   - Schema próprio `control` (sem tocar migrações do BaaRai): `budget_limits`, `task_projects`, `budget_states` (contadores, `clock_started_at`, `hard_stopped`, `stop_reason`, `egress_token`, `cycle`), `budget_llm_usage` (idempotência por `usage_id`), `budget_alerts` (unique por sujeito/dimensão/threshold/ciclo) e `budget_reservations` (idempotência por `idempotency_key` com resposta persistida).
   - Reservas e checks usam transação Postgres com linhas de estado bloqueadas (`FOR UPDATE`, ordem determinística de sujeitos) e incremento/checagem na mesma transação: `used + amount > limit` é negado antes de incrementar; retries com a mesma `idempotency_key` retornam a resposta original sem contar duas vezes; chamadas concorrentes não ultrapassam o limite (tarefa ou projeto).
   - Limite atingido (`used >= limit`) emite alerta 100% e marca `hard_stopped` com `stop_reason` estável (`task_budget_exhausted:<id>:<dim>`/`project_budget_exhausted:<project>:<dim>`). O estado/contadores/alertas/stop persistem no Postgres entre reinícios do control. Ações que levam o uso exatamente ao limite são admitidas; a próxima é negada; não há incremento além do limite.
   - **Reset/retomada:** `hard_stopped` não é limpo por restart; retomada exige `POST /control/budgets/reset` ou `set-budget --reset` por admin, que zera contadores/relógio, limpa stop e incrementa `cycle` (histórico de alertas preservado por ciclo), com `budget_event` auditado. Aumentar limite sem reset não apaga o stop.

3. **Enforcement no caminho real.**
   - **Runner proxy (`control:8790`)**: antes de encaminhar `/v1/tasks/{id}/exec`, se a tarefa tem budget, sincroniza `public.llm_usage`, avalia limites/relógio e, se parada/limite, responde **429 `budget_exhausted`** com `stop_reason`/status, tenta `kill` da tarefa no runner e audita; caso contrário, garante o diretório de estado da tarefa e grava `control-state.json` com a seção `budget` (url/token) antes de o egress iniciar. O agente pode continuar fazendo write-back interno do painel (findings/facts) para wrap-up seguro, mas não abre nova execução/egress; o budget nativo do BaaRai segue como defesa em profundidade.
   - **Control gateway**: quando a tarefa está `hard_stopped`, mutações `/api/tasks/{id}/*` (POST/PUT/PATCH) retornam **429** `budget_exhausted` (leituras/auditoria e `DELETE` continuam permitidos para inspeção/limpeza); o kill switch #10 continua precedente.
   - **Egress proxy + budget gateway interno (`control:8792`)**: o `control` escuta também `0.0.0.0:8792` (não publicado no host) e entra na rede `egress-net` para ser alcançado pelos egress proxies; o endpoint `POST /budget/reserve` exige `X-Artex-Budget-Token` (token aleatório por tarefa persistido em `budget_states` e projetado em `control-state.json`). O egress proxy reserva 1 request antes de conectar; `429` do budget vira `budget_exhausted` (HTTP 429) e falha/estado inválido vira `budget_unavailable`/`budget_state_invalid` (503, fail-closed), com decisão no ledger de egress. Sem seção `budget` no estado (tarefa sem orçamento), o comportamento anterior é preservado.

4. **API, RBAC e CLI.**
   - `GET /control/budgets/status?task_id=|project=` (`tasks:read`, todos os papéis) retorna limites/uso/restante/percentuais/alertas/stop/`cost_estimated`/preço estimado; sem filtro lista orçamentos configurados.
   - `POST /control/budgets/limits`, `/reset`, `/projects/assign` e `/reserve` exigem `control:admin` (admin); mutações são auditadas (`budget.limit.set`, `budget.reset`, `budget.project.assign`, `budget.reserve`). Erros de validação/conflito/not-found distinguem 400/409/404/503.
   - CLI `scripts/control_plane_cli.py`: `budget-status`, `set-budget --scope task|project ... [--tokens --cost-usd --turns --requests --wall-clock-seconds --reset]`, `reset-budget`, `assign-project`.

5. **Alertas e auditoria (`artex.audit/v1`).**
   - Novo `event_type` `budget_event` e campos opcionais `budget_scope`, `budget_dimension`, `budget_threshold` (0–100), `budget_used`, `budget_limit`, `budget_unit`, `budget_cycle`; validação/export/redaction estendidos de forma compatível.
   - Alertas de 50/80/100% são emitidos uma vez por sujeito/dimensão/threshold/ciclo (`budget.alert`); paradas emitem `budget.stop` (decision deny); configuração/reset/assign emitem eventos próprios; o ledger de controle (`control.jsonl` + `control.head`) permanece hash-chained/verificável e o export é redigido (sem tokens/senhas). A resposta de status/CLI mostra alertas e `stop_reason`.

6. **Validação real em CI.**
   - `gw/tests/test_budget_policy.py`, extensões em `test_audit_ledger.py` e `test_egress_proxy.py` (reserva/limite/falha fechada) e contrato `test_engine_budget_contract.py`.
   - Novo `scripts/budget_smoke.py` sobe Postgres + painel v0.7.2 + control + runner + worker + egress + alvo HTTP local: valida RBAC, alertas 50/80/100, limite exato/estouro, idempotência em retry paralelo, concorrência em projeto compartilhado (3 de 8 admissões), sincronização idempotente de `public.llm_usage` (tokens/turnos/custo estimado/stop), limite por custo, wall-clock, persistência após restart do control + reset auditado, limite real de requisições no egress (200/200/429), hard stop no runner proxy (429 + kill), auditoria verificada/export redigida e cleanup. Roda em `runner-sandbox-integration` mantendo os checks e o timeout de 40 min.

## Alternativas consideradas

- **Usar apenas `ARTEX_TASK_BUDGET_*` do BaaRai:** rejeitado como única solução; é global por processo, não define orçamento por tarefa/projeto via control plane, não cobre requisições ao alvo no nosso egress proxy nem alertas/ledger próprios.
- **Forkar o painel para budgets nativos por projeto:** rejeitado (imagem AGPL de 7,4 GB, manutenção de patch e revalidação; mesmo motivo do ADR-0006/0007).
- **Aplicar limite apenas no prompt/agente:** rejeitado; o critério exige controle fora do prompt e prova automatizada.
- **Contar requisições só localmente no egress proxy:** rejeitado para limites de projeto; múltiplas tarefas concorrentes no mesmo projeto precisam de contabilidade atômica compartilhada no Postgres. A opção escolhida usa reserva por requisição no budget gateway interno com token de tarefa.
- **Reiniciar contadores no restart/recuperar do zero:** rejeitado; permitiria bypass por crash/restart. Estado/relógio/stop persistem; retomada é reset explícito auditado.
- **Estimar custo por tarifa fixa sem configurar preço:** rejeitado; preços são configuráveis (perfil ou env) e o status marca `cost_estimated: true`, com consolidação no #20.

## Consequências e limitações

- Limites de tarefa/projeto passam a ser impostos fora do prompt para tokens/custo/turnos (uso LLM importado de `public.llm_usage`), requisições ao alvo (egress proxy + reserva atômica) e tempo de parede (relógio persistente); retry/idempotência/concorrência não ultrapassam os limites testados; estado e stop sobrevivem a restart.
- O enforcement de tokens/custo/turnos é aplicado nos pontos de controle (runner proxy/API/egress) a partir do uso já registrado pelo painel/gateway; uma chamada LLM já em voo pode ultrapassar o limite antes da próxima sincronização — o hard stop ocorre no próximo ponto de controle e o teto estrito de concorrência é garantido para reservas atômicas (`/control/budgets/reserve` e requisições no egress). Consolidação de contabilização/roteamento por chamada no gateway e budgets por intenção ficam para #20/#21.
- A estimativa de custo depende de preços configurados (perfil ou env) e pode divergir da fatura do provedor; `cost_estimated=true` é explícito e a divergência é risco aceito/registrado.
- `control` passa a participar também da rede `egress-net` para oferecer o budget gateway interno `:8792`; o endpoint exige token por tarefa, mas a superfície de rede do control aumenta (o gateway 8787 continua autenticado; egress-net é a rede não-interna já usada pelos proxies de egress e pelo tráfego de saída). Isolar o budget gateway em rede dedicada é evolução possível.
- O limite de requisições conta conexões/requisições no proxy (HTTP por requisição; CONNECT/SOCKS por conexão/túnel), não sub-requisições dentro de um túnel TLS opaco; corpo/tamanho continuam limitados pela política de egress.
- Budgets nativos do BaaRai (env) continuam válidos como defesa em profundidade; o reset/retomada é explícito e auditado. Backup/restore/retenção do schema `control` (incluindo tabelas de budget) ficam em #13; WORM/head externo do ledger em #12/#15; SSO/MFA/SCIM em #25.
- Observabilidade de métricas/OTel/Prometheus e custo consolidado por perfil ficam em #20; este ADR entrega o controle e a auditabilidade exigidos pela Fase 1/G1.

## Referências

- [`docs/design/budgets-limits.md`](../design/budgets-limits.md), [`docs/design/audit-ledger.md`](../design/audit-ledger.md), [`docs/design/approvals-risk-kill-switch.md`](../design/approvals-risk-kill-switch.md), [`docs/engine.md`](../engine.md), [`docs/ci.md`](../ci.md), [`docs/security/threat-model.md`](../security/threat-model.md)
- `gw/gateway/budget_policy.py`, `gw/gateway/budget_store.py`, `gw/gateway/budget_gateway.py`, `gw/gateway/control_plane.py`, `gw/gateway/runner_proxy.py`, `gw/gateway/egress_proxy.py`, `gw/gateway/control_state.py`, `gw/gateway/audit_ledger.py`
- `scripts/control_plane_cli.py`, `scripts/budget_smoke.py`
- BaaRai `v0.7.2` (`agent/budget.go`, `agent/budget_ledger` via `agent/budget.go`, `server/engine_budget.go`, `db/llm_usage.go`, `db/migrations/0002_llm_usage.sql`)
- Issues [#11](https://github.com/soneylegal/artex-devsecops/issues/11), [#6](https://github.com/soneylegal/artex-devsecops/issues/6), [#12](https://github.com/soneylegal/artex-devsecops/issues/12), [#13](https://github.com/soneylegal/artex-devsecops/issues/13), [#20](https://github.com/soneylegal/artex-devsecops/issues/20)
