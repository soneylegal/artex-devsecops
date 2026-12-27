# Ledger de auditoria tamper-evident de egress e decisões

- **Issue:** [#7](https://github.com/soneylegal/artex-devsecops/issues/7)
- **ADR:** [ADR-0004](../adr/0004-audit-ledger.md)
- **Implementação:** [`gw/gateway/audit_ledger.py`](../../gw/gateway/audit_ledger.py), [`gw/gateway/egress_proxy.py`](../../gw/gateway/egress_proxy.py)
- **Testes:** [`gw/tests/test_audit_ledger.py`](../../gw/tests/test_audit_ledger.py), [`gw/tests/test_egress_proxy.py`](../../gw/tests/test_egress_proxy.py), [`scripts/engine_integration_smoke.py`](../../scripts/engine_integration_smoke.py)

## 1. Objetivo e escopo

Registrar decisões de egress do worker e eventos de aprovação em um ledger append-only com integridade verificável, permitindo responder qual tarefa/run pediu, qual política estava vigente (`policy_digest`), o que foi permitido/negado, para qual host/porta/IP, com qual motivo, bytes transferidos e (quando houver) qual aprovação foi usada.

O ledger é gravado pelo egress proxy próprio (Opção C do #6) em `/audit/egress.jsonl` (host: `engine-data/data/egress-audit/<task>/egress.jsonl`), com âncora `/audit/egress.head`. O arquivo continua compatível com o parser JSONL do painel BaaRai (`/api/tasks/{id}/egress`): os campos legados permanecem no nível superior e os campos de integridade/identidade foram adicionados ao mesmo objeto.

## 2. Formato do evento (`artex.audit/v1`)

Cada linha é um objeto JSON canônico, UTF-8, sem floats/NaN. Campos:

| Campo | Obrigatório | Descrição |
|---|---|---|
| `schema_version` | sim | `artex.audit/v1` |
| `event_type` | sim | `egress_decision`, `approval_decision`, `budget_event`, `control_plane_decision`, `auth_event` ou `token_event` |
| `seq` | sim | inteiro positivo, contíguo a partir de 1 |
| `ts` | sim | timestamp UTC ISO-8601 com microssegundos e sufixo `Z` |
| `ledger_id` | sim | identificador do ledger (default: `task_id`) |
| `task_id` | sim | ID da tarefa |
| `run_id` | sim (pode ser `null`) | ID de run quando fornecido pelo control plane; nunca inventado |
| `actor` | sim (pode ser `null`) | agente/operador ator quando disponível |
| `tool` | sim (pode ser `null`) | ferramenta quando disponível |
| `approval_id` | sim (pode ser `null`) | vínculo com aprovação; obrigatório em `approval_decision` |
| `prev_hash` | sim | `event_hash` do evento anterior (gênese: 64 zeros) |
| `event_hash` | sim | SHA-256 hex do evento |
| `policy_digest` | sim | digest da política vigente (`sha256:...`) ou vazio se indisponível |
| `decision` | sim | `allow`, `deny` ou `error` |
| `host` | sim | hostname/IP solicitado (sanitizado, máx. 255) |
| `port` | sim | porta 0–65535 (0 quando não aplicável, ex.: falha de auth) |
| `resolved_ip` | sim | IP(s) resolvido(s) e fixados pelo proxy |
| `protocol` | sim | `http`, `https-connect`, `socks5`, `approval` |
| `bytes` | sim | bytes transferidos (inteiro >= 0) |
| `reason` | sim | motivo estável da decisão (`default_deny`, `proxy_auth_failed`, `target-1`, limite, erro etc.) |
| `method` | opcional | método HTTP normalizado |
| `path` | opcional | caminho HTTP sem query string/fragmento |
| `client_ip` | opcional | IP do cliente na task-net |
| `principal_type` | controle | `user`, `service`, `system` ou `anonymous` (obrigatório em eventos de controle) |
| `principal` | controle | username/nome do service token/ator (obrigatório em eventos de controle) |
| `token_id` | opcional | id do service token em eventos de controle (#9) |
| `role` | opcional | papel do principal (`admin`/`operator`/`approver`/`auditor`) |
| `permission` | opcional | permissão avaliada (ex.: `tasks:read`, `approvals:decide`, `audit:read`) |
| `action` | controle | ação (`http_request`, `token.create`, `token.rotate`, `token.revoke`, `user.create`, `login` etc.) |
| `resource` | controle | recurso sanitizado (ex.: `GET /api/tasks`, nome do token/usuário; query/fragmento removidos) |
| `http_status` | controle | status HTTP resultante (0–599; obrigatório em eventos de controle) |
| `action_hash` | opcional (#10) | hash canônico `sha256:<64 hex>` da ação aprovada/decidida (argv/workdir/env/escopo ou host/porta/método/path/policy_digest); validado e exportado redigido |
| `budget_scope`, `budget_dimension`, `budget_threshold`, `budget_used`, `budget_limit`, `budget_unit`, `budget_cycle` | opcional (#11) | evento `budget_event` (alerta 50/80/100, stop, limite/reset/assign): sujeito (`task:<id>`/`project:<nome>`), dimensão, threshold, uso/limite, unidade e ciclo; validado/exportado redigido |

Os campos top-level legados (`task_id`, `ts`, `host`, `port`, `resolved_ip`, `protocol`, `decision`, `bytes`, `method`, `path`, `reason`, `policy_digest`, `client_ip`) são preservados para o painel.

**Identidade:** o proxy conhece com veracidade `task_id`, `client_ip`, `policy_digest`, alvo/IP/porta e decisão. `run_id`/`actor`/`tool` são preenchidos quando o control plane os disponibiliza via ambiente do proxy (`ARTEX_RUN_ID`, `ARTEX_AGENT`/`ARTEX_ACTOR`, `ARTEX_TOOL`) e ficam `null` quando ausentes; o wrapper/runner atual não fornece identidade por execução. A partir do #10, `approval_id` e `action_hash` são preenchidos quando há aprovação (egress allow/deny por aprovação) e `approval_decision` é emitido pelo control plane/runner proxy para pedidos (`approval_required`), decisões humanas e consumo; o schema segue compatível com eventos antigos sem esses campos.

## 3. Canonicalização e cadeia de hashes

1. O evento é montado sem `event_hash`; `prev_hash` é o `event_hash` anterior (ou `GENESIS_HASH = "0" * 64`).
2. A forma canônica é `json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)` em UTF-8.
3. `event_hash = SHA-256(b"artex.audit/v1\n" + prev_hash_ascii + b"\n" + canonical_event_sem_event_hash)`.
4. A linha gravada é o JSON canônico do evento completo (incluindo `event_hash`) + `\n`.
5. O verificador checa schema/campos permitidos, `seq` contíguo, `prev_hash` encadeado, `event_hash` recomputado, timestamp/porta/bytes válidos e presença da âncora/head esperado.

Alterar qualquer campo sem recomputar o hash, remover/duplicar/reordenar linhas, inserir linha em branco ou corromper o JSON é detectado. Se um atacante reescrever toda a cadeia e a âncora local, a detecção depende de uma âncora/head confiável externa (`--expected-head` ou cópia da âncora fora do controle do escritor) — ver seção 4.

## 4. Âncora (head), continuidade e trust boundary

- Após cada append (linha gravada + `flush` + `fsync`), o writer atualiza atomicamente `egress.head` (arquivo irmão; `ARTEX_EGRESS_ANCHOR_PATH` pode sobrescrever) contendo `schema_version`, `seq`, `event_hash`, `task_id`, `ledger_id`, via arquivo temporário + `fsync` + `os.replace` + `fsync` do diretório.
- O verificador, quando encontra a âncora irmã (ou `--anchor`), exige que `anchor.seq <= ledger.seq` e que o evento naquela `seq` tenha exatamente `anchor.event_hash`. Assim, truncamento do final/remoção das últimas linhas é detectado porque a âncora fica à frente do ledger; adulteração de linha coberta pela âncora também falha.
- `--expected-head SEQ:HASH` (ou só o hash) ancora o tail em um valor obtido por um canal externo (por exemplo, o head exportado no fechamento da tarefa/evidência). É o mecanismo recomendado para provar que o ledger não foi truncado até uma âncora antiga e depois reescrito.
- **Trust boundary:** hash chain + âncora detectam alteração/remoção **em relação a uma âncora confiável**. Se o atacante controlar o ledger e a âncora e não houver head externo, a reescrita completa não é distinguível. O ledger é tamper-evident, não tamper-proof; envio do head/âncora para sink imutável/SIEM/ledger de evidências fica para #12/#15.
- **Restart/crash:** ao abrir um ledger existente, o writer valida a cadeia (e a âncora, se presente) antes de continuar; ledger corrompido, âncora à frente do ledger ou âncora sem ledger fazem o proxy falhar fechado no startup. Se a âncora ficar atrás do ledger por crash entre append e troca da âncora, o writer valida a cadeia e recupera a âncora para o último evento. O ledger é sempre aberto em append, nunca truncado.
- **Concorrência:** um lock de thread serializa appends no processo do proxy; `seq`/`prev_hash` são atualizados somente após a escrita bem-sucedida.
- **Falha de escrita:** erro de append/âncora marca o ledger como não saudável; o proxy nega novas autorizações com `audit_unavailable` (fail-closed). Uma requisição já autorizada cujo append falhe após o relay é o único caso residual em que o tráfego pode ter ocorrido sem evento persistido; o proxy fica fail-closed para as seguintes e registra o erro em stderr.

## 5. Redaction e minimização

- O writer só aceita campos da allowlist (`ALLOWED_FIELDS`); campos desconhecidos (ex.: `authorization`) são rejeitados e não gravados.
- Nunca são gravados tokens, `Proxy-Authorization`/`Authorization`, cookies, headers crus, corpos, segredos de política ou credenciais.
- `path` é gravado sem query string e sem fragmento (`?token=...` é removido antes da persistência).
- `host`, `resolved_ip`, `reason`, `client_ip` e identidades são limitados em tamanho e têm caracteres de controle neutralizados.
- `query`/`export` e `redact_event()` aplicam allowlist adicional de campos de exportação e sanitização, mesmo se um evento contiver campos inesperados.

## 6. CLI e API Python

```bash
# verificar cadeia + âncora irmã
PYTHONPATH=gw python3 -m gateway.audit_ledger verify \
  engine-data/data/egress-audit/<task>/egress.jsonl

# verificar com âncora explícita e head confiável, saída JSON
PYTHONPATH=gw python3 -m gateway.audit_ledger verify <ledger> \
  --anchor <egress.head> --expected-head "<seq>:<event_hash>" --json

# consultar decisões negadas de um host
PYTHONPATH=gw python3 -m gateway.audit_ledger query <ledger> \
  --decision deny --host example.com --since 2026-12-22T00:00:00Z --format json

# exportar JSONL redigido (falha se o ledger estiver adulterado)
PYTHONPATH=gw python3 -m gateway.audit_ledger export <ledger> --output /tmp/egress-export.jsonl
```

Códigos de saída: `0` sucesso; `1` ledger/âncora/head inválido, erro de leitura/escrita ou filtro inválido; `2` uso incorreto. `query`/`export` verificam cadeia e âncora por padrão (`--no-verify` apenas para diagnóstico).

API Python relevante: `AuditLedger` (`log`, `log_approval`, `log_control`, `append_event`, `close`), `verify_ledger`, `read_anchor`, `query_events`, `export_events`, `redact_event`, `validate_event`, `compute_event_hash`, `canonical_json`.

## 7. Retenção

- O ledger é append-only e não deve ser podado por prefixo/trecho: remover eventos do meio quebraria a cadeia. Retenção é gerenciada por **ledger completo por tarefa** (`egress.jsonl` + `egress.head`).
- Desde a #13 (`scripts/retention_engine.py`, [ADR-0010](../adr/0010-backup-restore-retention.md)), a retenção de egress é feita por **ledger completo de task** (`engine-data/data/egress-audit/<task>`), com default `ARTEX_AUDIT_RETENTION_DAYS=365`, dry-run por padrão e `--apply` explícito. Antes de remover, o script exige `verify_ledger(require_anchor=True)` (hash chain + âncora); ledger inválido/ausente/symlink é recusado e registrado no relatório, nunca há poda parcial. Ledgers `control`/`evidence` não são podados automaticamente; bundles/âncoras externos e WORM/head externo ficam com o operador/#15.
- Para sobreviver ao purge, exporte o JSONL redigido e guarde o head/âncora junto da evidência/backup antes do `--apply`; o relatório `artex.retention-report/v1` (`0600`) registra elegíveis/removidos/inválidos sem segredos. Backup/restore dos ledgers é feito pelo `scripts/backup_engine.py` (`files.tar.enc`, cifrado).
- Exportações são redigidas por padrão e nunca incluem segredos.

## 7.0 Export OCSF 1.10 (#15)

Os ledgers `artex.audit/v1` podem ser exportados como eventos OCSF 1.10 API Activity (6003) + `security_control` via `python -m gateway.audit_ledger export <ledger> --format ocsf`, `scripts/artex_cli.py export --format ocsf --input <ledger> --anchor <head> --source egress`, `GET /control/audit/export?format=ocsf` (ledger de controle) ou `GET /control/scans/{id}/export?format=ocsf` (egress ledger da task, com âncora obrigatória). Cada evento OCSF preserva correlação em `unmapped.artex` (`event_hash`/`seq`/`ledger_id`/`task_id`) e é redigido/truncado. Ver [`exports-sarif-ocsf.md`](exports-sarif-ocsf.md).

## 7.1 Eventos de controle (#9)

A partir da #9 o mesmo ledger `artex.audit/v1` registra decisões do control-plane gateway (`control_plane_decision`), eventos de autenticação (`auth_event`) e ciclo de vida de service tokens (`token_event`), com os campos `principal_type`, `principal`, `token_id`, `role`, `permission`, `action`, `resource` e `http_status`. O ledger de controle vive em `engine-data/control/audit/control.jsonl` (+ `control.head`) e cobre uso de tokens (allow/deny), criação/rotação/revogação, usuários/papéis, login/logout/change-password e mutações humanas. A partir do #10 (ADR-0007), o mesmo ledger recebe `action_hash` opcional (schema `artex.audit/v1` compatível), eventos `approval_decision` com `approval_id`/`action_hash`/ator para pedidos (`approval_required`), decisões humanas e consumo, e eventos de controle do runner proxy (`runner.exec`), kill switch (`kill_switch.enable/disable`), pedidos/consulta de aprovação e avaliação de política. O egress proxy grava `approval_id`/`action_hash` no ledger da tarefa quando uma aprovação HTTP é consumida e `action_hash` nas negações por política/aprovação. Eventos antigos de egresso/aprovação continuam válidos; export/query redigem os campos por allowlist e nunca incluem token/hash/senha/body/query/argv bruto. `query`/`export` aceitam filtros adicionais `principal`, `token_id`, `role`, `event_type`, `action`, `permission`. A âncora local continua tamper-evident; WORM/head externo ficam para #12/#15.

## 7.2 Eventos de budget (#11)

A partir do #11 o ledger registra `budget_event` para alertas de 50/80/100%, parada (`budget.stop` com `reason`/`stop_reason`), definição de limites (`budget.limit.set`), reset (`budget.reset`) e atribuição a projeto (`budget.project.assign`), com `budget_scope`, `budget_dimension`, `budget_threshold`, `budget_used`, `budget_limit`, `budget_unit` e `budget_cycle`. Eventos são emitidos pelo control/budget gateway em `control.jsonl` (+ `control.head`); o status/CLI (`budget-status`) expõe alertas e motivo de parada. O export redigido por allowlist inclui os campos de budget e não grava tokens/senhas/payloads.

## 7.3 Relação com o ledger de evidências (#12)

O ledger de auditoria `artex.audit/v1` (egress/controle) e o ledger de evidências `artex.evidence-ledger/v1` (findings/evidências/verificações/GC por task) são complementares: o primeiro registra decisões de execução/rede/controle; o segundo registra a proveniência imutável de achados e evidências e é embutido (junto com manifesto de execução e artifacts redigidos) no bundle `artex.evidence-bundle/v1`, verificável offline por `scripts/evidence_verify.py`. O control gateway audita operações de evidência/bundle/GC no ledger de controle (`control_plane_decision`, `action=evidence.*`, `action_hash=manifest_hash` no export). Ver [`docs/design/evidence-bundle.md`](evidence-bundle.md) e [ADR-0009](../adr/0009-evidence-bundle.md).

## 8. Matriz de cobertura

| Caminho | Coberto? | Evidência/Limitação |
|---|---|---|
| Egress do worker via proxy próprio (HTTP/CONNECT/SOCKS5) | Sim | todas as decisões allow/deny/error, limites, rate/concurrency, auth 407/SOCKS e erros de conexão geram eventos encadeados com `policy_digest` quando há política |
| Falhas de autenticação do proxy | Sim | `proxy_auth_failed` auditado quando uma credencial foi apresentada e rejeitada (HTTP/SOCKS5); o desafio HTTP 407 sem header é handshake normal do browser e fica apenas em debug |
| Aprovações humanas/risco | Sim (#10) | `approval_decision` + `approval_id` + `action_hash` emitidos pelo control plane/runner proxy/egress proxy; decisões, consumo, expiração/negação e kill switch cobertos por `test_audit_ledger.py`, `test_egress_proxy.py` e `approvals_smoke.py` |
| Budgets/limites/alertas | Sim (#11) | `budget_event` para alertas 50/80/100%, stop/limite/reset/assign e decisões 429 no runner/control/egress; coberto por `test_budget_policy.py`, `test_audit_ledger.py`, `test_egress_proxy.py` e `budget_smoke.py` |
| Plano de controle (auth, tokens, papéis, autorização de rotas) | Sim (#9) | `control_plane_decision`/`auth_event`/`token_event` emitidos pelo control-plane gateway; auditoria somente leitura via `/control/audit/*` |
| Painel / browser / MCP (egress) | Não neste proxy | não há caminho de egress pelo proxy próprio nesta entrega; registrar cobertura futura quando roteados (o acesso ao painel é autorizado/auditado pelo control gateway #9) |
| Captura de tráfego BaaRai | Sim (staging, ADR-0026) | Encadeamento via recording proxy com direct leg `:3129`; `ARTEX_CAPTURE_UPSTREAM=artex:8788`, CA pública no worker; eventos `capture-http`/`capture-https-connect` no ledger |
| Identidade por run/ferramenta | Parcial | `task_id`, `client_ip`, `policy_digest` e alvo são reais; `run_id`/`actor`/`tool` só quando o control plane fornecer via ambiente; sem atribuição fabricada |
| Auditoria tamper-evident | Sim (com trust boundary) | hash chain + âncora/head; envio da âncora a sink externo fica para #12/#15 |
| Ledger de evidências/bundle reproduzível | Sim (#12) | ledger `artex.evidence-ledger/v1` por task + manifest `artex.evidence-bundle/v1` + verificador offline (`scripts/evidence_verify.py`); coberto por `test_evidence_bundle.py` e `evidence_smoke.py`; pin SHA-256 externo opcional |

## 9. Testes

- `gw/tests/test_audit_ledger.py`: criação/verificação, campos obrigatórios, canonicalização/hash, reabertura/continuidade e recuperação de âncora atrasada, adulteração/remoção/truncamento/reordenação/duplicação/JSON inválido, expected head contra reescrita re-hasheada, falha fechada de escrita, concurrency, validação/redaction, `approval_decision` com `action_hash`, eventos de controle, `budget_event` e query/export/CLI.
- `gw/tests/test_egress_proxy.py`: cadeia válida para tráfego real do proxy, 407/SOCKS auditados, path sem query, ausência de token/segredos, proxy falha no startup sem ledger gravável, kill switch via `control-state.json`, aprovação de hash exato/uso único/expiração para HTTP mutante e `approval_id`/`action_hash` auditados.
- `scripts/engine_integration_smoke.py`: ledger real da tarefa verificado com âncora, campos obrigatórios presentes, export redigido sem marcadores sensíveis, detecção de edição/remoção/truncamento em cópias adulteradas, além do cleanup e isolamento já cobertos.
- `scripts/approvals_smoke.py`: ledger de controle real verificado/exportado redigido com eventos de aprovação (`approval_decision`) e decisões de runner/kill switch, sem segredos/argv bruto.
- `scripts/budget_smoke.py`: ledger de controle real com `budget_event` de alertas 50/80/100/stop/reset, verificação de cadeia/âncora e export redigido sem segredos.
- `scripts/evidence_smoke.py`: ledger de controle com eventos `evidence.*` e ledger de evidências por task (`artex.evidence-ledger/v1`) verificado via bundle/ZIP e verificador offline; export redigido sem segredos.
