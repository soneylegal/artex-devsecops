# RBAC mínimo, API tokens de CI e auditoria do plano de controle

- **Issue:** [#9](https://github.com/soneylegal/artex-devsecops/issues/9)
- **ADR:** [ADR-0006](../adr/0006-control-plane-rbac-tokens.md)
- **Implementação:** `gw/gateway/control_policy.py`, `gw/gateway/control_store.py`, `gw/gateway/control_plane.py`, `engine/control/routes_v0.7.2.json`, `engine/control/Dockerfile`, `scripts/control_plane_cli.py`
- **Testes:** `scripts/control_plane_smoke.py`, `gw/tests/test_control_policy.py`, `gw/tests/test_audit_ledger.py`, `gw/tests/test_engine_control_contract.py`

## 1. Arquitetura

O painel BaaRai v0.7.2 continua pinado por digest e sem fork, mas deixa de ser publicado no host. Um novo serviço `control` (`artex-engine-control:0.7.2-policy1`) publica `127.0.0.1:${ARTEX_ENGINE_PORT:-8787}` e encaminha ao painel interno `http://artex:8787` somente requisições autenticadas e autorizadas. O serviço `control` roda como root com `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges`, `tmpfs /tmp`, sem `docker.sock`; monta `./engine-data/keys:/app/keys:ro` (lê apenas `jwt.key` para assinar sessões sintéticas de service token) e `./engine-data/control:/app/control` (ledger/anchor de controle). `engine-init` cria `/control` em `0700`. O painel mantém somente a porta `:8788` de captura em loopback e expõe healthcheck interno `/api/auth/status`; `control` depende de Postgres healthy, `engine-init` concluído e painel healthy.

O gateway é o ponto único de autenticação/autorização do plano de controle. Ele usa o mesmo PostgreSQL do engine em um **schema próprio `control`** (sem tocar migrações do BaaRai) para papéis, service tokens e mapeamento de usuários.

## 2. Papéis e matriz de permissões

| Permissão | Descrição | admin | operator | approver | auditor |
|---|---|:---:|:---:|:---:|:---:|
| `tasks:read` | leitura de tarefas, achados, tráfego, relatórios, workspaces, uso de tokens | sim | sim | sim | sim |
| `tasks:write` | criar/controlar tarefas, findings, tráfego, conversas, chat, workspace | sim | sim | não | não |
| `approvals:read` | ler pendências/histórico/regras de intercept, target-gate, escopos, aprovações de ação e estado do kill switch | sim | sim | sim | sim |
| `approvals:decide` | decidir intercept/escopos/target-gate/regras, decidir aprovações de ação e mudar kill switch (usuários humanos; service tokens só nas rotas de intercept existentes) | sim | não | sim | não |
| `audit:read` | consultar/verificar/exportar auditoria e ler `/api/audit` | sim | não | sim | sim |
| `admin:read` | ler configurações/LLM/logs/MCP/notify/agents/tools/skills/proxy-pool/sync | sim | não | não | não |
| `admin:write` | alterar configurações/LLM/MCP/agents/tools/skills/proxy-pool/sync/gc/rewrite/hooks/retention/credenciais | sim | não | não | não |
| `control:admin` | criar/rotacionar/revogar tokens e criar/atribuir papéis de usuários | sim | não | não | não |
| `self:read` | ler o próprio principal (`/api/me` ou `/control/me`) | sim | sim | sim | sim |
| `session:self` | logout/troca da própria senha (somente sessão humana) | sim | sim | sim | sim |

- `admin` tem todas as permissões; `operator` executa mas não aprova ações de alto risco; `approver` aprova e lê, mas não escreve/executa tarefas; `auditor` é estritamente leitura (inclusive auditoria) e não pode criar/decidir/administrar nada.
- Service tokens exigem **escopos explícitos não vazios**, subconjunto das permissões do papel; o escopo efetivo é papel ∩ escopos. `self:read` é sempre permitido para o próprio token (identidade). `approvals:decide` só é concedido a service token se o papel permitir **e** o escopo incluir `approvals:decide`; `control:admin` só com papel `admin` e escopo explícito `control:admin`. No fluxo de aprovações de ação/kill switch do #10, a decisão exige sessão humana (`principal_type=user`) mesmo com `approvals:decide`; service tokens continuam podendo decidir rotas de intercept do BaaRai no #9.
- Usuários humanos não têm escopos; usam todas as permissões do papel. Papel é lido do banco a cada requisição, então mudança de papel tem efeito imediato.

### Classificação das rotas

`engine/control/routes_v0.7.2.json` contém as 307 rotas de `git show v0.7.2:server/server.go` (commit `1418228fc374b9df6bcb2fa1dded695571bf7ceb`). `control_policy.py` casa método/path no estilo `ServeMux` (`{id}` casa um segmento, `{file...}` casa o restante; GET casa HEAD) e classifica cada padrão; **rotas fora do inventário são negadas** (default deny). Regras principais:

- Públicas: `GET /api/health`, `GET /api/ready`, `GET /api/auth/status`, `POST /api/auth/login`, `POST /api/auth/init`, `GET /control/health`; assets/UI não-API (GET/HEAD) são passthrough para o login do console.
- Sessão humana apenas: `POST /api/auth/logout`, `POST /api/auth/change-password`.
- `approvals:read/decide`: `/api/intercept/*` (pending é leitura; `/decide`, `/batch-decide`, `/always-allow`, regras/tool-config/judge são escrita), `/api/asset-intercept/rules*`, `/api/target-gate/*`, `…/intercept-rules*` de task, writes de `/scope` em task/company, `POST /api/tasks/{id}/target-pins/{pid}/revoke`.
- **UI estática do control:** `/control/ui`, `/control/ui/approvals` e `/control/ui/widget.js` são servidas sem autenticação (shell/login/script), mas não expõem dados; todas as chamadas de dados continuam exigindo token e permissões `approvals:read`/`approvals:decide`. O proxy HTML injeta apenas o `<script>` do widget nas páginas de task.
- Rotas `/control/approvals*`, `/control/kill-switch` e `/control/policy/evaluate` do #10: listar/ver/avaliar = `approvals:read`; criar pedido manual = `tasks:write`; decidir/mudar kill switch = `approvals:decide` + sessão humana.
- Rotas `/control/budgets/status` (`tasks:read`) e `/control/budgets/{limits,reset,projects/assign,reserve}` (`control:admin`, admin) do #11; o endpoint interno de reserva do egress (`:8792`, rede `egress-net`) usa token de tarefa separado do RBAC.
- `audit:read`: `GET /api/audit`, `GET /control/audit/verify|query|export`.
- `admin:read/write`: `/api/tasks/{id}/credentials*`, `/api/settings*`, `/api/llm*`, `/api/logs*`, `/api/mcp*`, `/api/notify*`, `/api/chat-bridges*`, `/api/agents*`, `/api/triggers*`, `/api/tools*`, `/api/skills*`, `/api/proxy-pool*`, `/api/sync/scopesentry*`, `/api/traffic/rewrite-rules*`, `/api/traffic/hooks*`, `/api/traffic/retention*`, `/api/gc`.
- `tasks:read/write`: tarefas, categorias/templates/arquivos, exploration/findings, assets/companies, traffic, workspace, chat/conversas, relatórios/estatísticas, comandos, tokens de uso, visibilidade; leitura para GET/HEAD, escrita para mutações.
- Rotas conhecidas que não casem regra específicas caem em `admin:read/admin:write` (nunca liberam para não-admin); `control_policy` falha ao carregar se o inventário tiver rota não classificada.

## 3. Usuários, papéis e sessões humanas

- Bootstrap: quando `control.user_roles` está vazio, o usuário break-glass `ARTEX` (criado pela migração 0029 do BaaRai) é mapeado para `admin`. Outros usuários sem papel recebem 403 `role_unassigned` até receberem papel.
- Criação mínima de usuário humano via `POST /control/users` (admin): valida username `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, senha de 12 runas a 72 bytes, hash bcrypt (`$2...`, custo 12) em `public.users` e papel em `control.user_roles`. O login continua sendo o do BaaRai (`/api/auth/login` proxyado), com sessões revogáveis/expiração/rate limit do #8.
- O gateway valida a sessão humana chamando `GET /api/me` no painel com o Bearer original e resolve o papel no store. Logout/troca de senha são encaminhados ao painel (com `session:self`), nunca aceitos para service token.
- O console/UI do BaaRai continua acessível pelo gateway (assets públicos; API autorizada por papel); a CLI cobre o mínimo de administração de usuários/tokens/auditoria. Não há UI dedicada de RBAC nesta entrega.

## 4. Service tokens de CI

- Formato: `artx_svc_<id>_<secret>` (`id` = 16 hex; `secret` = 32 bytes urlsafe). O token completo aparece **uma única vez** na resposta de criação/rotação; o store grava apenas `sha256(token)` em `token_hash` e um prefixo seguro `token_prefix` (id + 4 chars do segredo) para exibição. Comparação em tempo constante.
- Campos em `control.service_tokens`: `id`, `name` único, `token_hash`, `token_prefix`, `role`, `scopes TEXT[]`, `expires_at` (1 s a 90 dias), `created_by`, `created_at`, `rotated_at`, `rotated_from`, `last_used_at`, `revoked_at`, `upstream_username`, `upstream_jti`.
- Ciclo de vida:
  * **Criar:** `POST /control/tokens` (ou CLI `create-token`); valida papel/escopos; cria usuário BaaRai sintético `svc-<id>` sem senha em `public.users` e sessão em `public.user_sessions` com `jti` próprio e expiração do token; auditado como `token_event`/`token.create` (sem token/hash).
  * **Usar:** `Authorization: Bearer artx_svc_...`; gateway autentica, atualiza `last_used_at`, resolve permissão da rota, checa papel+escopo, e encaminha ao painel com JWT HS256 sintético assinado por `jwt.key` (`sub=svc-<id>`, `jti`, `pwd` = `auth.password_version`, `exp`, `iss`, `aud`). O token não herda sessão de operador. Toda requisição (allow/deny) gera `control_plane_decision` com `token_id`, `principal`, `role`, `permission`, `resource`, `http_status`, `decision`, `reason`.
  * **Rotacionar:** `POST /control/tokens/{id}/rotate` (CLI `rotate-token`); gera novo secret mantendo id/nome/papel/escopos, atualiza hash/prefixo/`rotated_at`/`rotated_from` e expiração opcional; o secret antigo passa a 401 imediatamente. A sessão sintética do painel é mantida/atualizada.
  * **Revogar:** `POST /control/tokens/{id}/revoke`; marca `revoked_at`, desabilita o usuário sintético no painel e revoga a sessão; o token passa a 401 imediatamente no gateway. Idempotente.
  * **Expirar:** token após `expires_at` retorna 401 no gateway (mesmo antes de chegar ao painel).
- `GET /control/tokens` lista apenas metadados (nunca hash/token). `GET /control/me`/`/api/me` para service token retorna identidade, papel, escopos, `token_id`, expiração.
- CLI: `scripts/control_plane_cli.py` (`login --username ... --password-stdin`, `me`, `create-user`, `assign-role`, `list-users`, `create-token --name --role --scope ... --expires-in-days`, `list-tokens`, `rotate-token`, `revoke-token`, `audit-verify`, `audit-query`, `audit-export`). Use `--token` ou `ARTEX_CONTROL_TOKEN`; senhas por stdin/env/getpass (nunca em argv nem logs).

### Exemplo de fluxo CI

```bash
export ARTEX_CONTROL_TOKEN="$(printf '%s' "$ADMIN_PASSWORD" | python3 scripts/control_plane_cli.py login --username ARTEX --password-stdin)"
python3 scripts/control_plane_cli.py create-token --name ci-scan --role operator \
  --scope tasks:read --scope tasks:write --expires-in-days 7
# guarde o "token" retornado em segredo do CI; use como Bearer nas chamadas ao gateway
python3 scripts/control_plane_cli.py create-user --username alice --role approver --password-stdin
```

## 5. Endpoints do control plane

| Método/path | Permissão | Descrição |
|---|---|---|
| `GET /control/health` | pública | liveness do gateway |
| `GET /control/me` | `self:read` | principal autenticado (humano ou service) |
| `POST /control/users` | `control:admin` | cria usuário humano + papel |
| `GET /control/users` | `control:admin` | lista usuários/papéis (sem hashes) |
| `PUT /control/users/{username}/role` | `control:admin` | atribui/altera papel (efeito imediato) |
| `POST /control/tokens` | `control:admin` | cria service token (retorna segredo uma vez) |
| `GET /control/tokens` | `control:admin` | lista metadados de tokens |
| `POST /control/tokens/{id}/rotate` | `control:admin` | rotaciona segredo |
| `POST /control/tokens/{id}/revoke` | `control:admin` | revoga imediatamente |
| `GET /control/audit/verify` | `audit:read` | verifica hash chain/âncora do ledger de controle |
| `GET /control/audit/query` | `audit:read` | consulta redigida com filtros (`principal`, `token_id`, `role`, `event_type`, `action`, `permission`, `decision`, `since`, `until`, `after_seq`) |
| `GET /control/audit/export` | `audit:read` | exporta JSON/JSONL redigido (sem segredos) |
| `GET /control/approvals` | `approvals:read` | lista pedidos de aprovação (`status`, `task_id`, `limit`) |
| `POST /control/approvals` | `tasks:write` | cria pedido manual shell/http (ação que exige aprovação) |
| `GET /control/approvals/{id}` | `approvals:read` | detalhe e decisões do pedido |
| `POST /control/approvals/{id}/decide` | `approvals:decide` + humano | `allow`/`deny` nomeado; dois aprovadores para crítico; sem autoaprovação |
| `GET /control/kill-switch` | `approvals:read` | estado global/tarefa |
| `POST /control/kill-switch` | `approvals:decide` + humano | liga/desliga kill switch global ou por tarefa |
| `POST /control/policy/evaluate` | `approvals:read` | avaliação seca determinística de ação shell/http |
| `GET /control/budgets/status` | `tasks:read` | status de limites/uso/alertas/stop por tarefa/projeto |
| `POST /control/budgets/limits` | `control:admin` | define limites por tarefa/projeto (admin) |
| `POST /control/budgets/reset` | `control:admin` | reset/retomada auditada de orçamento |
| `POST /control/budgets/projects/assign` | `control:admin` | atribui tarefa a projeto |
| `POST /control/budgets/reserve` | `control:admin` | reserva/consome dimensões com idempotência |
| `POST /control/scans` | `tasks:write` | cria/executa scan CI (`Idempotency-Key`; service token operator permitido) |
| `GET /control/scans/{id}` e `/report` | `tasks:read` | estado/relatório redigido do scan (links de evidência) |

`/control/audit/*` são somente GET (POST/DELETE negados); o auditor não consegue mutar estado.

### CLI de CI (#14)

`scripts/artex_cli.py` (`scan`/`retest`/`report`/`verify`) usa `Authorization: Bearer artx_svc_...` com escopos `tasks:read`/`tasks:write` para submeter scans e ler relatórios; verificação humana de findings continua exigindo `approvals:decide` + sessão humana. O contrato OpenAPI v1 está em [`docs/api/artex-control-v1.yaml`](../../docs/api/artex-control-v1.yaml) e o detalhamento em [`docs/design/ci-cli-api.md`](ci-cli-api.md).

## 6. Auditoria de controle (extensão do ledger #7)

O ledger `artex.audit/v1` foi estendido de forma compatível: novos `event_type` `control_plane_decision`, `auth_event`, `token_event` e novos campos `principal_type` (`user`/`service`/`system`/`anonymous`), `principal`, `token_id`, `role`, `permission`, `action`, `resource`, `http_status`. Campos/validação/redaction/CLI existentes foram preservados para `egress_decision`/`approval_decision` e logs antigos.

Eventos emitidos pelo gateway em `/app/control/audit/control.jsonl` (+ `control.head`, hash chain/âncora do #7):

- **Service tokens:** toda requisição autenticada gera `control_plane_decision` allow/deny com token/role/permission/method+path sanitizado (`?query#frag` removidos)/status; negações por token inválido/expirado/revogado, papel ausente, `permission_denied`, `scope_denied`, rota não classificada e falhas de store/auditoria.
- **Tokens:** `token_event` `token.create`, `token.rotate`, `token.revoke` (com `token_id`/nome, nunca segredo/hash).
- **Usuários/papéis:** `control_plane_decision` `user.create`, `user.role.assign`, `user.list`, `control.me`, `audit.query/verify/export`.
- **Auth:** `auth_event` `login`/`setup` (só username/status, sem senha/setup token), `logout`, `change_password` (sessão humana).
- **Mutações humanas:** requisições humanas não-GET/HEAD e todas as negações de autorização.
- O gateway falha fechado (503) se o ledger não estiver saudável; export/query/verify usam a mesma verificação de cadeia/âncora do #7 e redaction por allowlist. A âncora local continua tamper-evident (não tamper-proof); WORM/SIEM/head externo ficam para #12/#15.

## 7. Segurança, limites e operação

- **Sem bypass:** o painel não publica 8787 no host; só o gateway na rede interna `default` alcança `artex:8787`. A partir do #10 o painel usa `ARTEX_RUNNER_URL=http://control:8790` (proxy interno na `runner-net`) e o `control` precisa de `DAC_OVERRIDE` para publicar `control-state.json` no audit dir da tarefa (ver ADR-0007). O gateway não usa `docker.sock`.
- **Trust boundary:** `control` roda como root em container read-only/`cap_drop ALL` (+`DAC_OVERRIDE` no #10) para ler `jwt.key` do mount `keys:ro`; `secret.key` também está visível nesse mount, mas o código não o lê. Comprometimento do gateway/Docker/host está fora da fronteira protegida; separar diretório de chaves ou forkar o painel é evolução futura.
- **Sessões sintéticas:** cada service token tem usuário/sessão BaaRai próprios (`svc-<id>`) e JWT curto assinado por requisição; não há uso de sessão de operador. Mudanças de `auth.password_version`/rotação de `jwt.key` são lidas em runtime pelo gateway; service tokens continuam válidos até expirar/revogar/rotacionar (rotacione tokens em incidentes). `logout`/`change-password` não são aceitos de service tokens.
- **Limites de escopo:** escopos são categorias de permissão (não por objeto/tarefa); não há SSO/MFA/SCIM (ficam para #25/evolução) nem UI dedicada de RBAC (CLI + console proxyado). Aprovações por risco vinculadas à ação, política determinística e kill switch por tarefa/global foram entregues no #10 (ADR-0007/`approvals-risk-kill-switch.md`); budgets/limites por tarefa/projeto foram entregues no #11 (ADR-0008/`budgets-limits.md`), com leitura em `tasks:read` e mutações/reservas em `control:admin`; decisões de aprovação/kill switch exigem sessão humana nomeada, e service tokens com `approvals:decide` ficam restritos às rotas de intercept do BaaRai. Auditoria continua local (WORM/head externo em #12/#15); backup/restore/retenção do schema `control` (incluindo tabelas de aprovações/kill switch/budgets) e chaves em #13. TLS/reverse proxy continua obrigatório antes de expor o gateway em rede; o gateway encaminha Host/CORS do painel para o console na mesma origem.
- **Rate limit/DoS:** o gateway não adiciona rate limit próprio nesta entrega; login continua limitado pelo painel (por IP do gateway no loopback), service tokens têm escopo/expiração/revogação; limites de execução/budget ficam em #11.

## 8. Testes e verificação

- `gw/tests/test_control_policy.py`: inventário 307 rotas v0.7.2 100% classificado, matcher/method/HEAD/`{file...}`, matriz de papéis, escopos, default deny, classificação de `/control/*`, formato/hash de token.
- `gw/tests/test_audit_ledger.py`: eventos de controle, campos novos, filtros, redaction/export, compatibilidade com egress/approval, adulteração.
- `gw/tests/test_engine_control_contract.py`: compose/Dockerfile/CI/CLI/docs/rotas.
- `scripts/control_plane_smoke.py`: Postgres + painel v0.7.2 + control descartáveis; setup/login via gateway; usuários/papéis; matriz operator/approver/auditor; tokens com escopo/expiração/rotação/revogação/último uso; uso auditado; auditoria verificada/exportada sem segredos; painel sem porta publicada; cleanup.

```bash
PYTHONPATH=gw /tmp/opencode/artex-venv/bin/python -m unittest discover -s gw/tests -v
python3 scripts/control_plane_smoke.py
python3 scripts/control_plane_cli.py --help
```
