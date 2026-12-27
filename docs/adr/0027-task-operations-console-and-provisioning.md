# ADR-0027 — Console operacional de tasks, provisionamento e relatório

## Contexto

Depois do ADR-0026, a captura e a prova de goals passaram a funcionar, mas o operador ainda precisava de CLI/SQL para descobrir orçamento, deadline, motivo real de encerramento, achados vinculados e pendências de aprovação. Também era necessário eliminar a dependência do watcher temporário em `/tmp` para injetar `.playwright` e a política assinada.

## Decisões

1. **Fonte de verdade:** tasks, findings, tráfego, verificação e relatório de tasks autônomas permanecem no ARTEX upstream. O `control` não espelha achados no schema `control.evidence` nem escreve no banco do painel; expõe leitura/adaptação e relatório sanitizado.
2. **Resumo read-only:** `TaskSummaryStore` (`gw/gateway/task_summary.py`) lê `public.tasks`, `llm_usage`, `exploration_nodes`, `findings`, `settings` e `control.approval_requests` apenas para apresentação. `GET /control/tasks` e `GET /control/tasks/{id}/summary` exigem `tasks:read`; `GET /control/tasks/{id}/findings` mostra achados e bindings de tráfego; `GET /control/tasks/{id}/report?format=json|markdown` gera relatório sanitizado.
3. **Orçamento/deadline explícitos:** o resumo combina uso de tokens/turns, limites do runtime (`ARTEX_TASK_BUDGET_*` espelhados no `control`), reserva de 5%, deadline, `end_reason` bruto e `limit_hit` (`tokens_reserve`, `turns_reserve`, `deadline`, etc.). A UI `/control/ui/tasks` e `/control/ui/tasks/{id}` mostra o motivo real em vez do rótulo genérico “Tempo esgotado”; o widget da página de task exibe status/resumo resumido.
4. **Provisionamento:** `scripts/provision_task.py` cria a task com `target_gate=true`, injeta `.playwright` (opcional, nunca imprime segredos) e a política assinada antes das aprovações, verifica captura/binding quando exigido e imprime as aprovações pendentes. **Não existe autoaprovação:** target/scope/control dependem de decisão humana explícita; `--wait-approvals` apenas aguarda a decisão do operador.
   - **Perfis previsíveis:** `--profile smoke|standard|deep` define timeout padrão (900s/5400s/7200s), mínimo de runtime budget e constraints operacionais padrão (`allow`/`deny`) injetadas na task via `POST /api/tasks/{id}/constraints` com `origin=human` antes de qualquer execução. O preflight lê `runtime_limits` do `/control/tasks` e recusa criar a task se o budget estiver abaixo do perfil, salvo `--allow-low-budget`. Constraints extras podem ser passadas por `--constraint allow:TEXT`/`deny:TEXT`; `--no-default-constraints` desliga as padrão.
   - As constraints orientam o planejador/worker (injeção `constraints_inject_planner/worker=true`) a parar ao provar todos os goals, consolidar evidência antes do orçamento acabar, usar apenas `traffic_refs` reais e não criar loops/scripts; não substituem a allowlist/deny-list de segurança nem aprovações.
   - **Hard stop real por task:** após criar a task, o provisionamento calcula o plano do perfil com reserva explícita de 5% (`allocated_tokens/turns`, `reserve_tokens/turns`, `hard_limit_tokens/turns`, `wall_clock_seconds`) e aplica via `POST /control/budgets/limits` (`scope=task`), antes de sessão/política/approvals. O runner proxy consulta `BudgetStore.check_task` a cada `/exec`, devolve 429 `budget_exhausted`, mata o worker e bloqueia mutações da task no control gateway. Tasks criadas fora do provisionamento recebem fallback per-task na primeira execução a partir de `ARTEX_TASK_BUDGET_TOKENS/TURNS` com a mesma reserva explícita de 5% (50M/2000 → 47,5M/1900), em vez de ficarem sem limite próprio. O preflight continua exigindo o mínimo do perfil contra `runtime_limits` (`smoke` 2M/100, `standard` 20M/500, `deep` 50M/2000 tokens/turns); os limites efetivos são: smoke 1,9M/95, standard 19M/475, deep 47,5M/1900 (reserva de 100k/1M/2,5M tokens e 5/25/100 turns).
5. **Relatório:** `scripts/task_report.py` consulta `/control/tasks/{id}/report`, grava Markdown/JSON sanitizado e não inclui cookies/JWT/segredos; bindings de tráfego aparecem apenas por `source_traffic_id`/`snapshot_id`/papel.
6. **Ações de findings:** o console é read-only para verificação; alterações usam apenas rotas suportadas do ARTEX upstream e ficam para o operador na tela nativa, sem SQL direto.

## Validação

- `GET /control/tasks/8/summary`: `status=timeout`, `end_reason=budget`, `limit_hit=tokens_reserve`, `tokens.used=47.650.110/50.000.000`, restante `2.349.890`, reserva `2.500.000`, 13 achados pendentes.
- `GET /control/tasks/10/summary` e `/findings`: task `done`, goal `1/1`, finding low `#23` com 2 bindings (`1798314485-0499` proof e `1798313931-0001` baseline).
- `/control/ui/tasks`, `/control/ui/tasks/10`, `/control/ui/tasks/8/findings`: carregam sem erros de console; tabela de 13 achados e cartões de orçamento/deadline.
- `provision_task.py`: smoke de criação/injeção (task #11) confirmou `.playwright` e política instalados antes da aprovação; task foi arquivada sem autoaprovação. Validação dos perfis: `--dry-run --profile smoke` gera timeout 900, constraints allow/deny e mínimo 2M tokens/100 turns; preflight ao vivo aceita `smoke`/`standard`/`deep` com o runtime atual `50M tokens/2000 turns`; `POST /api/tasks/{id}/constraints` classificado como `tasks:write` e testado com mock; `scripts/budget_smoke.py` (integração real) passou com hard stop `429` no runner proxy, reset auditado, egress 200/200/429 e cleanup.
- **Constraints em task real:** validação live na task de staging #7 com service token operator `tasks:write` (POST 200, `origin=human`, readback OK), token auditor `tasks:read` negado 403, sem token 401, remoção pelo próprio endpoint e restauração das 8 constraints originais; `pending_count` de aprovações permaneceu 0 antes/durante/depois e tokens temporários foram revogados.
- `task_report.py`: gerou relatório Markdown da task #10 com status, orçamento, achado e bindings.

## Limites

- O resumo lê tabelas públicas do ARTEX upstream (somente SELECT); mudanças de schema em upgrades futuros exigem revisão deste adaptador.
- Verificação/relatório não substituem a UI nativa para transições de estado ainda não expostas pela API upstream.
- Captura/MITM continua condicionada ao toggle do painel; em produção deve permanecer desligada por padrão.
