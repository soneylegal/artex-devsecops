# ADR-0011 — CLI não interativa e contrato OpenAPI versionado para CI

- **Status:** Aceito
- **Data:** 2026-12-22
- **Decisores:** soneylegal
- **Relacionados:** [ADR-0002](0002-scope-policy.md), [ADR-0004](0004-audit-ledger.md), [ADR-0006](0006-control-plane-rbac-tokens.md), [ADR-0007](0007-approvals-risk-kill-switch.md), [ADR-0008](0008-budgets-limits.md), [ADR-0009](0009-evidence-bundle.md), [ADR-0010](0010-backup-restore-retention.md), [`docs/api/artex-control-v1.yaml`](../api/artex-control-v1.yaml), [`docs/design/ci-cli-api.md`](../design/ci-cli-api.md), [Issue #14](https://github.com/soneylegal/artex-devsecops/issues/14), [#15](https://github.com/soneylegal/artex-devsecops/issues/15), [#16](https://github.com/soneylegal/artex-devsecops/issues/16), [#17](https://github.com/soneylegal/artex-devsecops/issues/17)

## Contexto

A Fase 2 exige um ponto de entrada determinístico para CI, autenticado por service token, que execute uma verificação sem interação humana (exceto aprovações exigidas por política), retorne status e artefatos e tenha contrato de API versionado. Antes da #14 o fluxo dependia do console/UI e de rotas do painel sem contrato público próprio; o CLI administrativo (`control_plane_cli.py`) cobria RBAC/tokens/aprovações/budgets/evidências, mas não `scan`/`retest`/`report`/`verify` nem exit codes de gate.

Restrições: manter o contrato no nosso plano de controle (não acoplar à UI/banco do BaaRai), preservar #5–#13 (sandbox/egress/ledger/RBAC/aprovações/budgets/evidence/backup), validar política assinada server-side, não colocar segredos/PII em saídas, rodar em CI sem chave LLM real e usar alvos controlados/autorizados (G1).

## Decisão

1. **CLI própria `scripts/artex_cli.py`** com comandos `scan`, `retest`, `report`, `verify`, autenticação por `Authorization: Bearer` (service token `artx_svc_...`, escopos `tasks:read`/`tasks:write`), `--url`/`ARTEX_CONTROL_URL` e `--token`/`ARTEX_CONTROL_TOKEN`. `scan`/`retest` aceitam `--policy`, `--target`, `--mode quick|deep`, `--output`, `--format json|markdown`, `--fail-on`, `--idempotency-key`, `--correlation-id`, `--wait-seconds`; `report` busca relatório por `--scan-id`; `verify` valida offline bundle de evidências (`--bundle`, `--sha256`) ou política assinada/alvo (`--policy`, `--trusted-keys`, `--target`).
2. **Exit codes estáveis:** `0` sucesso/sem achados acima do gate ou `verify` pass; `1` erro operacional/autenticação/transporte ou falha de verificação; `2` uso incorreto; `3` achados conforme gate (`scan`/`retest`/`report`); `4` erro de escopo/política (assinatura/schema/janela, alvo fora do escopo, bloqueio de política/kill switch/budget); `5` aprovação humana pendente. O gate default é `--fail-on low`; `none` nunca reprova por achado.
3. **API de scans no control plane** (`gw/gateway/scan_store.py`, `gw/gateway/scan_service.py`, schema `control.scans`):
   - `POST /control/scans` (`tasks:write`; service token permitido): `Idempotency-Key` obrigatório (mesmo payload devolve o mesmo scan com `Idempotent-Replay: true`; payload diferente 409), `X-Correlation-Id` opcional ecoado; corpo `{policy, target, mode, fail_on?, retest_of_finding_id?, project?, metadata?}`.
   - Política assinada validada no servidor com chaves Ed25519 confiáveis configuradas em `ARTEX_CONTROL_POLICY_TRUSTED_KEYS` (JSON `keyId->base64`) ou `ARTEX_CONTROL_POLICY_TRUSTED_KEYS_FILE`: JSON Schema, `scope_policy.verify_policy(..., require_signature=True, check_time=True)`, digest/assinatura/janela; sem chaves confiáveis falha fechado. `target` é origem `http/https` sem userinfo/query/fragment/path; probes candidatos são filtrados por `scope_policy.evaluate_policy` (IP com `resolved_ips`, domínio sem DNS no control); nenhum probe permitido/alvo fora do escopo -> 422 `policy_error`.
   - Execução determinística via engine real: instala `policy.yaml` + `trusted_keys.json` (públicas) no audit dir da task, configura budget de tarefa a partir de `spec.limits.budgets` (`BudgetStore.set_limits`, se disponível) e chama o runner proxy interno (`ARTEX_CONTROL_SCAN_RUNNER_PROXY_URL`, default `http://127.0.0.1:8790`, token do runner) para `POST /v1/tasks/<scan_id>/exec` de cada probe (`curl` fixo, timeout/limite de bytes, `scope_cidrs/domains` coerentes), com `DELETE /v1/tasks/<scan_id>` no cleanup. O control não usa Docker/rede diretamente; runner/worker/egress reais aplicam sandbox, política assinada, audit ledger e budgets. `quick` prova `GET /api/health`; `deep` prova `/api/health`, `/claims`, `/admin` (só os permitidos; demais `skipped_by_policy`).
   - Mapeamento: 428 -> `awaiting_approval`/exit 5 (approval_id sem segredo); 400/403/423/429 -> `policy_error`/exit 4; 5xx/rede -> `failed`/exit 1. Checks de finding: `/api/health` 200 JSON com `service` -> finding `low` “Unauthenticated health endpoint discloses service information”; `/admin` 200 com “Broker administration” -> finding `critical` “Administrative console accessible without authentication”. Evidência `proof` request/response é redigida pelo evidence store (#12); finding permanece `unverified` até verificação humana (`approvals:decide`). Execução é registrada no manifesto de evidências (`artex-scan`, `deterministic-probe-v1`, prompt=hash do plano, tool_versions).
   - `GET /control/scans/{id}` (`tasks:read`) e `GET /control/scans/{id}/report?format=json|markdown&fail_on=...` (`tasks:read`) retornam relatório `artex.scan-report/v1` redigido: IDs/status/severidades/fingerprints/hashes/contagem e links `/control/evidence/findings/<id>` e bundle somente quando `bundle_available=true`; nunca headers/body bruto, tokens ou PII. Operações auditadas (`scan.create`/`scan.retest`/`scan.get`/`scan.report`) no ledger de controle com `action_hash=policy_digest`.
   - `retest` cria novo scan com `retest_of_finding_id` validado no evidence store e project herdado; sem dedup/baseline/lifecycle (#17) e sem alterar o finding original.
4. **OpenAPI 3.1 versionado** em `docs/api/artex-control-v1.yaml` (`info.version` 1.0.0, `bearerAuth`, `Idempotency-Key`, `X-Correlation-Id`, schemas de erro/scan/report/finding/evidence/policy). Validado em CI por `openapi-spec-validator` + testes de contrato que conferem paths/métodos contra `control_policy`/handlers; mudanças breaking exigem novo major/arquivo. Respostas de scan incluem `X-Artex-Contract-Version: 1`.
5. **Saídas e segurança:** JSON/Markdown sem PII/segredos; alvo normalizado (sem credenciais/query); resposta bruta redigida e só armazenada em blob de evidência; relatório referencia IDs/hashes/links; `verify` offline não usa rede/Docker. Token nunca é impresso/logado; erros retornam mensagens sanitizadas.

## Alternativas consideradas

- **Só usar o console/rotas internas do painel:** rejeitado; acopla CI à UI/banco do BaaRai e não tem contrato/exit codes próprios.
- **Executar o agente LLM completo no scan de CI:** rejeitado nesta entrega; exigiria chave real/custo imprevisível e tornaria o gate não determinístico. O scan é determinístico via runner/worker/egress contra o alvo; agente/reteste inteligente e benchmark ficam em #17/#19; o contrato permite evoluir o executor.
- **Scan dentro do control usando Docker/socket:** rejeitado; violaria trust boundary do #9/#10. O control apenas chama o runner proxy já existente.
- **Aceitar política sem verificar assinatura no servidor:** rejeitado; validação server-side com chaves confiáveis evita bypass de escopo por cliente.
- **SARIF/OCSF já na #14:** rejeitado; formatos de máquina são #15; o relatório `artex.scan-report/v1` e fingerprints preparam o mapeamento.
- **Reteste com dedup/baseline:** adiado para #17; #14 só vincula o novo scan ao finding de origem.

## Consequências e limitações

- O scan é um verificador determinístico de superfície (sem raciocínio/LLM): encontra apenas os checks implementados (`health_disclosure`, `admin_exposure`) e não substitui o pentest autônomo completo nem o benchmark Harborline (#19).
- Chaves públicas confiáveis de política precisam ser configuradas no control (`ARTEX_CONTROL_POLICY_TRUSTED_KEYS`/`_FILE`); ausência falha fechado. A chave privada de assinatura permanece no operador/CI secreto.
- `retest` não faz deduplicação, baseline, fechamento ou comparação de variação; lifecycle/risco ficam em #17/#23. Relatórios SARIF/OCSF, Action/GitLab/Jenkins e métricas ficam em #15/#16/#20.
- O scan depende de runner/worker/egress/imagens e políticas disponíveis; se o runner proxy/upstream estiver indisponível, retorna status `failed`/exit 1. Aprovações exigidas pela política de ações interrompem o scan com `awaiting_approval`/exit 5 e exigem decisão humana.
- O contrato OpenAPI cobre o subconjunto CI/controle (scans, findings/evidence, policy evaluate, identidade); rotas administrativas legadas de tokens/usuários permanecem no CLI administrativo e podem ser adicionadas em versões compatíveis futuras.

## Referências

- [`docs/api/artex-control-v1.yaml`](../api/artex-control-v1.yaml), [`docs/design/ci-cli-api.md`](../design/ci-cli-api.md), [`docs/design/evidence-bundle.md`](../design/evidence-bundle.md), [`docs/design/rbac-service-tokens.md`](../design/rbac-service-tokens.md), [`docs/gates/G1-operacao-segura.md`](../gates/G1-operacao-segura.md), [`examples/ci/`](../../examples/ci/)
