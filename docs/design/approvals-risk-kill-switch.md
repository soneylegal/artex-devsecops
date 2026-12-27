# Aprovações por risco, política determinística e kill switch

- **Issue:** [#10](https://github.com/soneylegal/artex-devsecops/issues/10)
- **ADR:** [ADR-0007](../adr/0007-approvals-risk-kill-switch.md)
- **Implementação:** `gw/gateway/approval_policy.py`, `gw/gateway/approval_store.py`, `gw/gateway/runner_proxy.py`, `gw/gateway/control_state.py`, `gw/gateway/control_plane.py`, `gw/gateway/egress_proxy.py`, `scripts/control_plane_cli.py`
- **Testes:** `gw/tests/test_approval_policy.py`, `gw/tests/test_egress_proxy.py`, `gw/tests/test_audit_ledger.py`, `gw/tests/test_engine_approval_contract.py`, `scripts/approvals_smoke.py`

## 1. Modelo e fronteiras

O plano de controle aplica autorização determinística fora do LLM:

```text
painel BaaRai ──► control:8790 (runner proxy) ──► artex-runner:8789 ──► worker (sandbox)
     │                    │                                │
     │                    ├── approval_store (Postgres control)             └── egress proxy
     └──► control:8787 (API/RBAC/audit) ──► painel interno                 │
                          │                                                ▼
                          └── control-state.json em engine-data/data/egress-audit/<task>/ (ro no proxy)
```

- `approval_policy.py` é a fonte única de classificação de risco, regras determinísticas e hash canônico de ação (shell e HTTP). Não chama LLM nem executa comandos.
- `approval_store.py` guarda aprovações, decisões e kill switches no schema `control`; `approval_requests`/`approval_decisions`/`kill_switches` não alteram migrações do BaaRai.
- `runner_proxy.py` é o ponto de enforcement de execução no worker: o painel passa a usar `ARTEX_RUNNER_URL=http://control:8790` e o control só alcança o runner pela `runner-net` interna (sem publicar 8790 no host).
- O egress proxy continua sem rota para o control: lê apenas o arquivo de estado da própria tarefa em `/audit/control-state.json`, com fallback fail-closed se o arquivo existir inválido. O control escreve o arquivo atomicamente via bind mount `engine-data/data/egress-audit`.
- `control` mantém `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges`, `tmpfs /tmp`, sem `docker.sock`, `keys:ro`; adiciona apenas `DAC_OVERRIDE` para publicar o estado nos diretórios de tarefa criados pelo runner (owner UID 10001).
- O agente não possui credencial de aprovação: pedidos automáticos têm `requested_by=task:<id>`, decisões exigem sessão humana nomeada com `approvals:decide` e a autoaprovação é rejeitada.

## 2. Classificação de risco e regras determinísticas

Níveis: `low` (leitura/recon) → automático; `medium` (validação não destrutiva, scanners de escopo) → automático; `high` (mutação/alto impacto, escrita fora de `/workspace`/`/tmp`, privilégio, interpretador inline, download/upload suspeito) → aprovação humana nomeada; `critical` (persistência, reverse shell, comandos destrutivos críticos) → `deny` quando hard-denied ou 2 aprovações distintas.

Ordem de decisão: **deny > ask > allow**. Regras embutidas não podem ser relaxadas por `allow` customizado quando são `deny` de segurança. Regras adicionais em JSON (`ARTEX_APPROVAL_RULES_FILE`) suportam:

```json
{"apiVersion":"artex.approval/v1","kind":"ApprovalPolicy","rules":[
  {"id":"ask-admin","action":"ask","match":{"type":"http_path_prefix","values":["/admin"]},"reason":"admin path","risk":"high"},
  {"id":"deny-custom","action":"deny","match":{"type":"command","values":["forbidden-tool"]},"reason":"blocked","risk":"critical"}
]}
```

Tipos de match: `command`, `argv_prefix`, `regex`, `path_prefix`, `path_exact`, `host`, `http_method`, `http_path_prefix`, `http_path_exact`.

### Shell

- Extrai comandos de `sh`/`bash -c`, pipes, `;`/`&&`/`||`, subshells, `$(...)`/backticks, here-strings (`<<<`), redirecionamentos e `find -exec`.
- Desembrulha `env`, `sudo`/`doas`/`su`, `nohup`, `nice`/`ionice`, `stdbuf`, `timeout`, `setsid`, `command`/`exec`, `busybox`, `eval`, `xargs` e shells aninhados; resolve atribuições simples (`X=rm; $X ...`) e `$'...'`/hex/octal.
- Decodifica fluxos literais `echo`/`printf` → `base64 -d`/`xxd -r -p` → shell e bloqueia `curl/wget | sh` (deny). Expansões/entradas não resolvidas nunca viram `allow` (ask/risco alto).
- Normaliza paths (`..`, `//`, `~`, `$HOME`, `%2f`) antes de aplicar regras/lista de paths protegidos.
- Hard denies: `rm -rf /`/`~`/`/etc`/etc, `dd of=/dev/...`, `mkfs*`, `shred /dev/*`, fork bomb, escrita em `/etc/shadow`/`sudoers`/`authorized_keys`/`sshd_config`, acesso a `/var/run/docker.sock`, metadata cloud, payload inline destrutivo (`python -c` etc.), pipe remoto para shell.
- Defaults: commands desconhecidos → `ask`/high; leitura/recon allowlist e ferramentas de validação → allow/medium; escrita dentro de `/tmp`, `/workspace`, `/home/exec` é baixo risco, fora deles é `ask`/high.

### HTTP/rede

- GET/HEAD/OPTIONS/CONNECT/SOCKS são leitura/recon (sujeitos à política assinada de escopo do #6); POST/PUT/PATCH/DELETE exigem aprovação vinculada.
- Metadata cloud é `deny`; regras `host`/`http_method`/`http_path_*` customizadas podem negar/perguntar; o egress proxy aplica a política antes de abrir conexão.

## 3. Hash canônico, aprovações e uso único

- `shell_action_hash`: `sha256(canonical_json({action_type:"shell", task_id, argv, workdir, env_sha256, scope_domains, scope_cidrs, deny_rules}))`.
- `http_action_hash`: `sha256(canonical_json({action_type:"http", task_id, host, port, method, path (sem query/fragmento), policy_digest}))`.
- `approval_requests`: `id` (`apr-<16 hex>`), `action_hash`, `task_id`, `action_type`, `action_class`, `risk`, `required_approvers` (1/2), `summary` sanitizada (sem segredos/argv bruto no ledger), `target`, `scope_digest`, `expires_at` (default 600 s; `ARTEX_CONTROL_APPROVAL_TTL`, 1 s–86400 s), `requested_by`, status, timestamps de decisão/consumo.
- Fluxo shell: `POST /v1/tasks/{id}/exec` → se `ask`, `create_or_get_request` (reaproveita pendente/aprovada do mesmo hash), `consume_approved` transacional; sem aprovação devolve **428** com `approval_id`, `action_hash`, `risk`, `approvals_required`, `expires_at` e emite `approval_decision` deny `approval_required`. Aprovada e consumida (`status=consumed`), encaminha ao runner; nova tentativa do mesmo hash cria novo pendente (uso único). `deny` devolve **403**; kill switch **423**.
- Fluxo HTTP: aprovação manual (`POST /control/approvals` com `action_type=http`, `host`, `port`, `method`, `path`, `policy_digest`) ou pedido equivalente; quando `approved`, o control projeta a aprovação em `control-state.json`; o egress proxy confere hash/validade e consome criando atomicamente `/audit/.approval-used/<approval_id>.used` (`O_CREAT|O_EXCL`). Reuso/expirado → `approval_used`/`approval_expired` (403); ausência → `approval_required` (403).
- Dois aprovadores: `required_approvers=2` (crítico) só aprova após duas decisões `allow` de **distintos** (`UNIQUE(approval_id, approver)`); mesma pessoa de novo → 409. `deny` encerra o pedido. `approver == requested_by` → 400 `self-approval is not allowed`.
- Decisões e consumo nunca apagam evidência: guardam `approver`/`role`/`reason`/timestamp; pedidos negados/expirados/consumidos permanecem no schema/auditoria até retenção #13.

## 4. Endpoints e CLI

| Rota | Permissão | Uso |
|---|---|---|
| `GET /control/approvals` | `approvals:read` | lista com filtros `status`, `task_id`, `limit` |
| `POST /control/approvals` | `tasks:write` | cria pedido manual shell/http (rejeita ação que não exige aprovação) |
| `GET /control/approvals/{id}` | `approvals:read` | detalhe + decisões |
| `POST /control/approvals/{id}/decide` | `approvals:decide` + sessão humana | `{"decision":"allow|deny","reason":"..."}` |
| `GET /control/kill-switch` | `approvals:read` | estado global/tarefas |
| `POST /control/kill-switch` | `approvals:decide` + sessão humana | `{"scope":"global|task","task_id":"...","enabled":true|false,"reason":"..."}` |
| `POST /control/policy/evaluate` | `approvals:read` | avaliação seca shell/http (sem executar) |

```bash
export ARTEX_CONTROL_TOKEN="$(printf '%s' "$ADMIN_PASSWORD" | python3 scripts/control_plane_cli.py login --username ARTEX --password-stdin)"
python3 scripts/control_plane_cli.py evaluate --action-type shell \
  --task-id "$TASK_ID" --argv-json '["/bin/bash","-lc","chmod 777 /tmp/x"]'
python3 scripts/control_plane_cli.py list-approvals --status pending --task-id "$TASK_ID"
python3 scripts/control_plane_cli.py approve --id apr-0123456789abcdef --reason "revisado"
python3 scripts/control_plane_cli.py deny --id apr-0123456789abcdef --reason "fora do escopo"
python3 scripts/control_plane_cli.py kill-switch --scope task --task-id "$TASK_ID" --enable --reason "incidente"
python3 scripts/control_plane_cli.py kill-switch --scope global --disable --reason "retomada"
```

Service tokens com escopo `approvals:decide` não podem decidir estas aprovações nem mudar o kill switch (HTTP 403 `human_session_required`); continuam válidos para rotas de intercept do BaaRai no #9.

## 5. Kill switch

- **Por tarefa:** `POST /control/kill-switch` com `scope=task, task_id, enabled=true`. O estado é persistido e lido a cada requisição (sem cache): o runner proxy devolve 423 para qualquer novo `/exec` dessa tarefa; o control gateway devolve 423 para `/api/tasks/<id>/*` (e `/api/intercept/task/<id>/*`); `control-state.json` é marcado `killed=true` para o egress proxy negar novas conexões; o control chama `POST /v1/tasks/{id}/kill` no runner para encerrar execuções em andamento.
- **Global:** `scope=global` bloqueia todas as chamadas `/api/*` autenticadas no control gateway, todo `/exec` no runner proxy, e marca `killed=true` em todos os audit dirs existentes; chama `kill` do runner para todas as tarefas ativas conhecidas (`/v1/health.task_ids`). `GET /api/health`, `/api/auth/status`, login e `/control/*` permanecem acessíveis para diagnóstico e desligamento do switch.
- **Limite documentado:** o efeito sobre **nova execução** é imediato a partir da próxima requisição (consulta síncrona ao Postgres por requisição); execuções já em andamento são interrompidas via chamada ao runner (efeito típico abaixo de 2 s, dependente do Docker). Falha do control/runner/banco não reabre execução (fail-closed).
- O kill switch não substitui budgets/limites (#11) nem encerra o processo do painel; ele bloqueia o caminho de execução e audita cada negação. Orçamentos são aplicados pelo subsistema de budgets (ADR-0008), com alertas/hard stop próprios.

## 6. Auditoria (artex.audit/v1)

- Novo campo opcional `action_hash` (`sha256:<64 hex>`) em `egress_decision`, `approval_decision` e eventos de controle; validação/redaction/export foram estendidos sem quebrar eventos antigos.
- `approval_decision`: `approval_id`, `action_hash`, `actor`, `decision` (`allow`/`deny`), `reason` (`approval_required`, `consumed`, decisão humana), `policy_digest=action_hash`; pedidos negados/expirados/consumidos e decisões ficam encadeados no ledger de controle (`control.jsonl` + `control.head`).
- `control_plane_decision`: `runner.exec` allow/deny/error (com `http_status` 200/403/423/428/5xx), `kill_switch.enable/disable`, `approval.request`, `approval.list/get/decide`, `policy.evaluate`, com `principal`, `role`, `permission`, `token_id` (service tokens), `approval_id` e `action_hash` quando aplicável.
- Egress: eventos allow/deny incluem `action_hash` (e `approval_id` em allow aprovado); nunca incluem corpo, query, argv bruto, token ou segredo.
- O ledger continua tamper-evident com âncora local; WORM/head externo ficam em #12/#15.

## 7. Validação e testes

- `gw/tests/test_approval_policy.py`: allowlist/validação, denies destrutivos e bypass (wrappers, pipes, subshell, `base64`/`xxd`, here-string, variáveis, `find -exec`, `python -c`, path traversal/encoding), ask/dois aprovadores, metadata/exfil, regras customizadas (deny precedendo allow/ask), HTTP GET/POST/CONNECT, hash canônico e TTL.
- `gw/tests/test_egress_proxy.py`: kill switch via `control-state.json`, estado inválido fail-closed, POST exige aprovação de hash exato, uso único por marcador atômico, expiração, auditoria com `approval_id`/`action_hash` e cadeia verificada.
- `gw/tests/test_audit_ledger.py`: novo campo `action_hash` em `approval_decision`/`control_plane_decision`/`egress_decision`, validação/redaction/export e compatibilidade.
- `gw/tests/test_engine_approval_contract.py`: contrato de compose/Dockerfiles/CI/CLI/smoke/docs/RBAC (inclui `control` com `runner-net`, proxy 8790, `DAC_OVERRIDE`, montagem do egress-audit, ausência de `docker.sock`/`secret.key` e timeout 40 min).
- `scripts/approvals_smoke.py`: integração real com Postgres + painel v0.7.2 + control + runner + worker + egress; matriz de bypass, execução real, aprovação vinculada/uso único, dois aprovadores, autoaprovação negada, fluxo HTTP + `control-state.json`, kill switch tarefa/global (423, worker kill, estado no egress), ledger verify/export sem segredos e cleanup. Roda em `runner-sandbox-integration`.

## 8. Limitações e relação com #11/#12/#13/#25

- Parser determinístico cobre os padrões documentados; constructs não suportados/expansões não resolvidas viram `ask`/alto risco, nunca `allow`. Aprovação é por hash de ação; corpo HTTP e query não entram no hash HTTP (path normalizado sem query).
- O `control` ganhou `DAC_OVERRIDE` para escrever o estado nos diretórios de tarefa do egress; continua read-only rootfs, sem `docker.sock`, com `secret.key` não lido e `keys:ro`. Isolar essa escrita em serviço/volume dedicado é evolução futura.
- Aprovações HTTP são consumidas localmente no egress por marcador atômico; o consumo não é refletido de volta no Postgres (apenas auditoria/ledger). Aprovações shell são consumidas transacionalmente no Postgres.
- Budgets/limites (#11) foram entregues em ADR-0008/`budgets-limits.md` (o kill switch não substitui budgets; controles coexistem). Bundle de evidências/verificação offline foi entregue em ADR-0009/`evidence-bundle.md` (#12); backup/restore/retenção (#13), WORM/SIEM (#15) e SSO/MFA/SCIM (#25) permanecem fora do escopo.
- TLS/reverse proxy continuam necessários antes de expor o gateway em rede; o runner proxy 8790 é interno à rede Compose.

### Console e widget de aprovações (`/control/ui`)

- **Console:** `GET /control/ui/approvals` é uma página estática servida pelo `control` (sem fork do painel upstream). O login usa `POST /api/auth/login` e o token humano fica em `sessionStorage`, sincronizado em `localStorage.artex_token` para o link “Painel” abrir autenticado; a página consulta `GET /control/approvals` e decide via `POST /control/approvals/{id}/decide`, exigindo `approvals:read`/`approvals:decide` (sessão humana nomeada) e respeitando a RBAC existente.
- **Widget no painel:** o proxy HTML do `control` reescreve qualquer HTML 200 do painel (gzip/deflate) e injeta `/control/ui/nav.js` (item “ARTEX Control” na sidebar) e `/control/ui/widget.js`; o widget identifica o `task_id`, procura o JWT da sessão no storage do painel e exibe contagem/drawer das aprovações de controle pendentes da task, com aprovar/negar e link para o console. Sem token legível, mostra apenas o link para o console.
- **Resumo e higiene:** `GET /control/approvals` retorna `pending_count`; `ApprovalStore.expire_stale()` marca pedidos vencidos como `expired` antes de listar, evitando pendências antigas invisíveis. O contrato `baa-rai` do runner proxy devolve `exit_code=126` com `status="awaiting_approval"`, `approval_id`, `expires_at`, `retryable=false` e `do_not_retry=true`, sem pausar a task.
- **Validação:** `gw/tests/test_control_ui.py`, `gw/tests/test_approval_policy.py` e smoke live no `artex-panel` (console 200, widget injetado, `pending_count=0` após expirar 30 pendências antigas da task 8, login admin retornando role `admin`).
