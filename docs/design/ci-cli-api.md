# CLI não interativa e contrato OpenAPI para CI

- **Issue:** [#14](https://github.com/soneylegal/artex-devsecops/issues/14)
- **ADR:** [ADR-0011](../adr/0011-ci-cli-api-contract.md)
- **Contrato:** [`docs/api/artex-control-v1.yaml`](../api/artex-control-v1.yaml) (OpenAPI 3.1.0, `info.version=1.7.0`)
- **Implementação:** `scripts/artex_cli.py`, `gw/gateway/scan_service.py`, `gw/gateway/evidence_store.py`, `gw/gateway/finding_lifecycle.py`, `gw/gateway/control_plane.py`, `gw/gateway/control_policy.py`
- **Testes:** `gw/tests/test_scan_service.py`, `gw/tests/test_finding_lifecycle.py`, `gw/tests/test_engine_ci_contract.py`, `scripts/ci_cli_smoke.py`

## 1. Fluxo

```text
CI/pipeline
  └─ scripts/artex_cli.py scan/retest/report/verify
       └─ Authorization: Bearer artx_svc_... (service token; escopos tasks:read/tasks:write)
            └─ control gateway (RBAC/auditoria, valida política assinada, idempotência/correlação)
                 └─ control.scans (schema control) + evidence store (schema control)
                      └─ runner proxy interno (kill switch/budget/aprovação de ação)
                           └─ runner → worker efêmero → egress proxy (política assinada/DNS pin/audit)
                                └─ alvo Harborline/autorizado (probes GET fixos)
```

O `control` não acessa Docker nem a rede do alvo; ele apenas orquestra o runner proxy já existente e registra evidências/achados no schema `control`. O worker/egress reais continuam aplicando isolamento (#5), política de escopo/egress (#6) e ledger tamper-evident (#7). Findings/evidências passam pelo modelo imutável/redigido (#12); budgets da política são configurados no `BudgetStore` (#11) e o kill switch/runner proxy (#10) precede a execução.

## 2. API (resumo; detalhes no OpenAPI)

| Método/path | Permissão | Descrição |
|---|---|---|
| `POST /control/scans` | `tasks:write` | Cria/executa scan (`Idempotency-Key` obrigatório; `X-Correlation-Id` opcional) |
| `GET /control/scans/{scan_id}` | `tasks:read` | Estado, probes e achados resumidos (sem corpos) |
| `GET /control/scans/{scan_id}/report?format=json\|markdown&fail_on=...` | `tasks:read` | Relatório redigido `artex.scan-report/v1` ou Markdown com links de evidência |
| `POST /control/evidence/executions` | `tasks:write` | Manifesto de execução reproduzível (#12) |
| `POST/GET /control/evidence/findings` | `tasks:write`/`tasks:read` | Criação/listagem de findings |
| `GET /control/evidence/findings/{id}` | `tasks:read` | Detalhe/evidências/versões (links de evidência) |
| `POST /control/evidence/findings/{id}/evidence` | `tasks:write` | Evidência imutável redigida |
| `POST /control/evidence/findings/{id}/verify` | `approvals:decide` | Verificação humana do finding |
| `POST /control/evidence/findings/{id}/status` | `approvals:decide` | Transição de status/risco aceito (owner/justificativa/compensação/expiração; evidência obrigatória para `fixed`; risco expirado reabre automaticamente) |
| `POST /control/evidence/findings/{id}/mapping` | `tasks:write` | Define/substitui/limpa mapeamento opcional versionado ASVS 5.0.0/WSTG/CWE/CVSS 4.0/EPSS/KEV (`RiskMapping`, disclaimer/limitações) |
| `POST/GET /control/evidence/baselines` | `tasks:write`/`tasks:read` | Cria/lista baseline por projeto com comparação (`new`/`known`/`reopened`/`resolved`) |
| `GET /control/evidence/baselines/{id}` | `tasks:read` | Detalhe/comparação de baseline |
| `GET /control/notify/channels`, `POST /control/notify/channels` | `control:admin` | Canais de notificação (webhook/Slack/Teams/e-mail) com config cifrada/mascarada |
| `POST /control/notify/integrations` | `control:admin` | Integração GitHub/GitLab Issues (token cifrado/mascarado) |
| `GET /control/notify/outbox`, `POST /control/notify/dispatch`, `POST /control/notify/sweep`, `POST /control/notify/sync` | `control:admin` | Outbox/retry/rate-limit/sweep/sync de issues |
| `GET /control/notify/links` | `tasks:read` | Vínculos finding↔issue |
| `GET /control/metrics` | `audit:read` | Métricas Prometheus (labels limitadas, sem PII/segredos) |
| `GET /control/observability/alerts` | `audit:read` | Alertas mínimos avaliados (budget/error/worker/deny) |
| `GET /control/usage/summary`, `/control/usage/daily` | `tasks:read` | Ledger de uso/custo por task/projeto/modelo e agregados diários (fontes `llm`, `scan` e `gateway`; source `gateway` para chamadas do gateway governado) |
| `POST /control/gateway/usage` | `tasks:write` | Registro idempotente de uso/custo do gateway governado (`source=gateway`, metadata sanitizada, sem prompt/chave) |
| `GET /control/evidence/bundle?task_id=...` | `tasks:read` | Bundle ZIP `artex.evidence-bundle/v1` (fail-closed) |
| `POST /control/evidence/gc` | `control:admin` | GC/retenção de evidências |
| `POST /control/policy/evaluate` | `approvals:read` | Avaliação seca determinística de ação shell/HTTP |
| `GET /control/health`, `GET /control/me` | público/`self:read` | Liveness/identidade |

- Service token formato `artx_svc_<id>_<secret>` com papel e escopos; `operator` com `tasks:read`/`tasks:write` executa scans; `approver`/`admin` humano verifica findings; `auditor` lê relatórios/findings.
- `POST /control/scans` corpo: `policy` (objeto assinado ou `policy_yaml`), `target` (origem `http/https` sem userinfo/query/fragment/path), `mode` (`quick|deep|root|discover`), `fail_on` (`none|info|low|medium|high|critical`, default `low`), `retest_of_finding_id?`, `project?`, `metadata?`, `diff_files?` (interseção com política; não aceito em reteste), `diff_patch?` (unified diff opcional parseado sem persistir bruto) e `source_context?` (contexto source-aware `artex.source-context/v1` validado/allowlist com `scope_justification`, `coverage`, `openapi`, `sbom`, `llm_context` mínimo sem código-fonte; não aceito em reteste). Detalhes em [`source-aware-context.md`](source-aware-context.md) e [ADR-0019](../adr/0019-source-aware-context.md).
- Idempotência: mesma `Idempotency-Key` + mesmo payload canônico devolve o scan existente (`Idempotent-Replay: true`); payload diferente -> `409`. `X-Correlation-Id` é ecoado e persistido. Respostas incluem `X-Artex-Contract-Version: 1`.
- Erros: `{ "error": { "message": "...", "type": "..." } }`; `policy_error` cobre validação/escopo/política (HTTP 422), `operational_error` cobre store/runner/auditoria (503), `not_found` (404), `idempotency_conflict` (409).

### Validação de política e escopo

- Chaves públicas Ed25519 confiáveis vêm de `ARTEX_CONTROL_POLICY_TRUSTED_KEYS` (JSON `{"keys": {"keyId": "<base64 32 bytes>"}}` ou mapa direto) ou `ARTEX_CONTROL_POLICY_TRUSTED_KEYS_FILE` (arquivo JSON). Sem chaves configuradas, scans falham fechado.
- O servidor valida JSON Schema, `scope_policy.verify_policy(require_signature=True, check_time=True)`, digest/assinatura/janela e grava `policy.yaml` assinado + `trusted_keys.json` (somente públicas) no audit dir da task.
- `target` é validado como origem; probes candidatos (`quick`: `/api/health`; `deep`: `/api/health`, `/claims`, `/admin`; `root`: `/`; `discover`: crawl read-only same-origin com seeds `/`, `/robots.txt` e `/sitemap.xml`, links HTML e `Location`, sem submeter formulários) são filtrados por `scope_policy.evaluate_policy` (IP com `resolved_ips`; domínio sem DNS no control). Se nenhum probe for permitido -> `422 policy_error` (exit 4). Rotas não permitidas ficam `skipped_by_policy` e não são executadas.

### Execução determinística e checks

- Instala política/chaves; configura budget de tarefa a partir de `spec.limits.budgets` (`tokens`, `turns`, `costUsd`, `wallClockSeconds` via `BudgetStore.set_limits`, se disponível); chama o runner proxy (`ARTEX_CONTROL_SCAN_RUNNER_PROXY_URL`, default `http://127.0.0.1:8790`, `ARTEX_CONTROL_RUNNER_TOKEN`) para `POST /v1/tasks/<scan_id>/exec` com `["/bin/bash","-lc","curl -sS --max-time 10 --max-filesize 262144 -i <url>"]` e `scope_cidrs`/`scope_domains` coerentes; apaga a task no runner (`DELETE /v1/tasks/<scan_id>`, best-effort).
- `curl -i` retorna status/headers/body; o control faz parsing e nunca persiste o corpo bruto no scan record (só status/tamanho/sha256); request/response vão para a evidência redigida do evidence store.
- Checks atuais:
  * `GET /api/health` com HTTP 200 e JSON contendo `service` -> finding `low` **“Unauthenticated health endpoint discloses service information”**, evidência `proof` `verified` (captura determinística), finding `unverified` até verificação humana.
  * `GET /admin` com HTTP 200 contendo “Broker administration” -> finding `critical` **“Administrative console accessible without authentication”**.
- Mapeamento de runner proxy: `428` -> `awaiting_approval` (exit 5, `approval_id` no summary sem segredo); `400/403/423/429` -> `policy_error` (exit 4); `5xx`/rede -> `failed` (exit 1). Se todos os probes falharem por transporte -> `failed`/exit 1.
- Registro de execução (`register_execution`) usa `provider=artex-scan`, `model=deterministic-probe-v1`, `run_ids=[scan_id]`, `prompt_hash` do plano, `tool_versions={"artex-scan":"1","curl":"worker"}`; findings são deduplicados por `(project, artex.finding-fingerprint/v1)` com ocorrências/evidência append-only (#17).
- `retest_of_finding_id` usa a receita `artex.verification-recipe/v1` armazenada e revalida a política assinada (origem/endpoint/método); resultados `fixed` (exit 0, só com evidência de correção), `still_reproducible` (exit 3/0 conforme gate) e `cannot_confirm` (exit 1/4/5, nunca fecha). Detalhes em [`finding-lifecycle.md`](finding-lifecycle.md).
- O gateway de modelos governado (#21) registra uso/custo das chamadas atribuídas com `POST /control/gateway/usage` (`source=gateway`, idempotente por `call_id`), integra budget hard stop (`/control/budgets/status`) e service tokens (`/control/me`); o ledger mantém também as fontes `llm` (`public.llm_usage`) e `scan`. Detalhes em [`model-gateway-governance.md`](model-gateway-governance.md) e [ADR-0018](../adr/0018-governed-model-gateway.md).
- O scan é determinístico e não usa LLM; o benchmark golden do Harborline foi entregue na #19 ([`harborline-benchmark.md`](harborline-benchmark.md)) e não substitui o agente completo/benchmark público (#24). Dedup/baseline/reteste/lifecycle entregues na #17 ([`finding-lifecycle.md`](finding-lifecycle.md)); export SARIF 2.1.0/OCSF 1.10 entregue na #15 ([`exports-sarif-ocsf.md`](exports-sarif-ocsf.md)); integração CI (GitHub Action/GitLab/Jenkins, diff scope, quick PR × deep) entregue na #16 ([`ci-integrations.md`](ci-integrations.md)).

## 3. CLI `scripts/artex_cli.py`

```bash
export ARTEX_CONTROL_URL=http://127.0.0.1:8787
export ARTEX_CONTROL_TOKEN=artx_svc_...   # service token operator com tasks:read/tasks:write

# scan quick (gate default low); grava relatório JSON e imprime resumo
python3 scripts/artex_cli.py scan \
  --policy signed-policy.yaml --target http://192.0.2.10:13000 --mode quick \
  --output report.json --idempotency-key pr-123-run-1 --correlation-id pr-123

# scan deep em Markdown
python3 scripts/artex_cli.py scan --policy signed-policy.yaml --target http://192.0.2.10:13000 \
  --mode deep --format markdown --output report.md --idempotency-key pr-123-deep

# reteste automático pela receita armazenada do finding
python3 scripts/artex_cli.py retest --finding-id 1 --policy signed-policy.yaml \
  --target http://192.0.2.10:13000 --output retest.json --fail-on low

# ledger de uso/custo reproduzível por task/projeto
python3 scripts/artex_cli.py usage --task-id scn-0123456789abcdef --output usage.json

# baseline do projeto e transição/risco aceito (este último exige approver/admin)
python3 scripts/artex_cli.py baseline --create --project harborline --output baseline.json
python3 scripts/artex_cli.py finding-status --finding-id 1 --status risk_accepted \
  --owner security-owner --justification "janela de migração" --compensation "monitoramento + WAF" \
  --expires-at 2026-12-31T00:00:00Z

# mapeamento opcional versionado (ASVS/WSTG/CWE/CVSS 4.0/EPSS/KEV) revisado
python3 scripts/artex_cli.py mapping --finding-id 1 --file risk-mapping.json --output mapping-result.json

# relatório de um scan existente
python3 scripts/artex_cli.py report --scan-id scn-0123456789abcdef --format markdown --output report.md

# verificação offline de política e de bundle de evidências
python3 scripts/artex_cli.py verify --policy signed-policy.yaml --trusted-keys trusted_keys.json \
  --target http://192.0.2.10:13000 --output policy-verify.json
python3 scripts/artex_cli.py verify --bundle bundle.zip --sha256 "$(sha256sum bundle.zip | cut -d' ' -f1)"
```

- `scan`/`retest` sem `--output` (ou `--output -`) imprimem o relatório no stdout; com `--output FILE` gravam o relatório (JSON/Markdown) e imprimem um resumo JSON curto (scan_id/status/exit_code/findings_count/bundle_available/output/correlation_id). `baseline` e `finding-status` imprimem o JSON retornado pelo control.
- `report` busca o relatório existente; `--fail-on` default é o `fail_on` do scan (normalmente `low`); `none` nunca reprova por achado.
- `verify --bundle` usa o verificador offline `scripts/evidence_verify.py` (sem rede/Docker; `0` pass, `1` falha/operacional, `2` uso); `verify --policy --trusted-keys [--target]` valida assinatura/janela/escopo offline (`0` pass, `4` política/escopo inválido).
- Dependências: Python 3.10+ com `requirements-dev.txt` (`PyYAML`, `cryptography`, `jsonschema`); o CLI não precisa de Docker nem de chave LLM.

### Export SARIF/OCSF (#15)

`artex_cli.py export --format sarif|ocsf` exporta online (`--scan-id`, SARIF `--task-id/--project`) ou offline (`--input`, `--anchor`), além dos endpoints `/control/scans/{id}/export`, `/control/evidence/export` e `/control/audit/export?format=ocsf`. Detalhes de mapeamento/validação em [`exports-sarif-ocsf.md`](exports-sarif-ocsf.md).

### Exit codes

| Código | Significado | Quando ocorre |
|---|---|---|
| `0` | Sucesso | scan/retest/report sem achados >= `fail_on`; reteste `fixed`; verify pass; política válida |
| `1` | Erro operacional / auth / transporte / verificação | token inválido/ausente, URL inacessível, 5xx, timeout, scan `failed`, reteste `cannot_confirm`, verify bundle falhou, arquivo ausente |
| `2` | Uso incorreto | argparse/opções inválidas, finding-id inválido, verificador exit 2 |
| `3` | Achados conforme gate | `scan`/`retest`/`report` com finding ativo de severidade >= `--fail-on` (fixed/risco aceito ativo não reprovam) |
| `4` | Erro de escopo/política | política inválida/expirada/assinatura inválida, alvo fora do escopo, bloqueio de política/kill switch/budget, finding de retest inexistente |
| `5` | Aprovação humana pendente | runner proxy retorna `428 awaiting_approval` (decisão humana exigida por política) |

## 4. Relatório redigido (`artex.scan-report/v1`)

Campos: `scan_id`, `task_id`, `status`, `exit_code`, `mode`, `target_url` (origem sem credenciais/query), `project`, `fail_on`, `policy_digest`, `policy_sha256`, `scope_digest`, `retest_of_finding_id`, `retest` (`outcome`/`status_after`/`evidence_id`/`verified_evidence`/`reason`), `baseline` (`baseline_id`/`states`/`counts`), `correlation_id`, `idempotency_key`, `requested_by`, timestamps, `probes` (path/method/http_status/bytes/sha256/outcome/error/reason), `findings` (id/title/severity/status/verification_status/fingerprint/canonical_fingerprint/fingerprint_version/baseline_state/risk_acceptance/version/evidence_count/verified_evidence_count/risk_mapping/proof_strength/remediation/links), `summary` (contagem por severidade, `gate_failed`, `skipped_by_policy`, `approval_id`, `baseline`, `retest`), `risk_taxonomy` (versões/disclaimer/limitações/fontes), `links` (`self`, `report`, `findings`; `baseline`; `bundle` somente se `bundle_available=true`), `bundle_available`, `error`.

- Nunca contém headers/body bruto, tokens, senhas, PII ou query com credenciais. Markdown é renderizado a partir do mesmo JSON com tabelas de probes/findings e links.
- `bundle_available=true` somente quando todos os findings da task estão `verified` e têm evidência `verified`; o operador/approver verifica o finding (`/control/evidence/findings/{id}/verify`) e exporta o bundle (`/control/evidence/bundle?task_id=...`), verificável offline por `artex_cli.py verify --bundle`.

## 5. Testes

- `gw/tests/test_scan_service.py`: validação de chaves/política/assinatura, target/probe plan quick/deep filtrado, parsing HTTP, checks/findings, gate/exit codes, FakeStore/FakeEvidence/FakeBudget (scan completed/awaiting/policy_blocked/failed, idempotência, retest, relatório/Markdown sem vazamento), CLI scan/retest/report/verify e exit codes; `gw/tests/test_finding_lifecycle.py`: fingerprint canônico/versionado/normalização, receita, dedup entre runs/tasks, reabertura, retest still/fixed/cannot_confirm, evidência preservada, transições/risco/expiração, baseline e gate.
- `gw/tests/test_engine_ci_contract.py`: OpenAPI validado (`openapi-spec-validator`), paths/métodos classificados no `control_policy`, schemas/headers/versão, requirements-control/Dockerfile/schemas, CLI/smoke/CI/docs/ADR/ROADMAP/exemplos, `.env.example` sem segredos.
- `scripts/ci_cli_smoke.py` (real em CI, stack descartável `artex-scan-it-*`, incluindo mock container de notificações/issues): Postgres + painel + control com trusted keys + runner real + worker/egress customizados + **Harborline real**; service token operator; policy Ed25519 assinada; `scan quick` exit 3 com finding low/health, evidência redigida, relatório/links, audit/egress ledgers verificados, sem segredos; idempotência/correlação; baseline/dedup cross-scan; `scan deep`; `retest` por receita (`still_reproducible`/`fixed`/`cannot_confirm`), transições/risco/reabertura/RBAC; `report` JSON/Markdown e `--fail-on none`; alvo fora do escopo/assinatura inválida exit 4; token inválido/URL inacessível exit 1; uso inválido exit 2; notificações/issues (canais webhook/Slack/Teams/e-mail + integrações GitHub/GitLab, DB cifrado/API mascarada, dispatch/retry flaky, payloads escapados sem segredos, issues sem duplicata/fechadas/reabertas, links/refresh externo sem fechar finding, logs sem segredos); verificação humana + bundle + `artex_cli.py verify` pass/tamper; cleanup.

## 6. Limitações

- Scan determinístico sem LLM (apenas checks implementados); não cobre todo o ciclo de pentest autônomo/benchmark (#19).
- Reteste automático cobre os checks determinísticos atuais (`health-disclosure`/`admin-exposure`) e receitas GET/HEAD; `cannot_confirm` não fecha nem adiciona evidência de correção; normalização/fingerprint v1 exige nova versão/fixtures se mudar; baseline não suprime gate/achados; risco aceito expira de forma lazy. Detalhes/limitações em [`finding-lifecycle.md`](finding-lifecycle.md). SARIF/OCSF entregue na #15 ([`exports-sarif-ocsf.md`](exports-sarif-ocsf.md)); Action/GitLab/Jenkins entregues na #16 ([`ci-integrations.md`](ci-integrations.md)); métricas/custo (#20) ficam para as próximas issues.
- Chaves públicas confiáveis precisam ser provisionadas no control; ausência falha fechado. O scan depende de runner/worker/egress saudáveis e respeita aprovações/kill switch/budgets.
- O contrato cobre o subconjunto CI (scans/findings/evidence/policy/identidade); operações administrativas de tokens/usuários permanecem no CLI administrativo (`control_plane_cli.py`).
