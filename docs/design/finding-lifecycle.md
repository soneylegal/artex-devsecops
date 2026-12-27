# Ciclo de vida do achado — fingerprint, dedup, baseline e reteste (#17)

Implementa a Issue #17 e o [ADR-0014](../adr/0014-finding-lifecycle.md). Objetivo: identidade canônica estável entre execuções, menos ruído no CI, histórico/reabertura, baseline por projeto e reteste automático com evidência.

## 1. Fingerprint canônico

- Schema/versão: `artex.finding-fingerprint/v1` (`gw/gateway/finding_lifecycle.py`, `FINGERPRINT_VERSION`).
- Valor: `sha256:<64 hex>` de `canonical_json({schema, target_origin, class, endpoint, method, parameter, asset})`.
- Campos:
  - `target_origin`: `http(s)://host[:port]`, host lowercase/IP canônico, porta default omitida, sem credenciais/query/fragment/path.
  - `class`: `rule_id`/`check` normalizado (ex.: `health_disclosure` → `artex/health-disclosure`; `admin_exposure` → `artex/admin-exposure`; fallback `artex/finding`).
  - `endpoint`: path normalizado (leading slash, sem query/fragment, sem barras duplicadas, sem trailing slash, sem `..`); vazio/inválido falha para normalização segura.
  - `method`: uppercase (`GET` default).
  - `parameter`/`asset`: normalizados e limitados; usados para distinguir achados no mesmo endpoint (ex.: `parameter=service`, `asset=health-endpoint`).
- **Não entram:** título, descrição, severidade, `scan_id`, `task_id`, `finding_id` e o fingerprint legado do bundle. Exceção documentada: findings genéricos/manuais sem `target_origin` **e** sem `endpoint` usam `title_fallback` normalizado para não colapsar registros manuais não relacionados no mesmo projeto.
- Mudança de normalização equivalente (host maiúsculo/porta default/trailing slash/alias de classe) não duplica; mudança de alvo/classe/endpoint/método/parâmetro/asset gera nova identidade.
- **Versionamento:** qualquer mudança de fórmula/normalização deve criar nova versão (`FINGERPRINT_VERSION`/chave SARIF) e novas fixtures; nunca alterar `artex.finding-fingerprint/v1` silenciosamente. Fixtures unitárias estão em `gw/tests/test_finding_lifecycle.py`.
- **Campos no finding:** `fingerprint` legado (bundle offline #12, task/finding/título), `canonical_fingerprint` (lifecycle/SARIF), `fingerprint_version`, `finding_class`, `endpoint`, `method`, `parameter`, `asset`.

## 2. Persistência e deduplicação

Schema `control` (criado por `EvidenceStore.initialize`, com backfill de findings legados):

- `control.finding_lifecycle`: PK `finding_id`, `project_key`, `fingerprint_version`, `canonical_fingerprint`, `target_origin`, `finding_class`, `endpoint`, `method`, `parameter`, `asset`, `verification_recipe`, `status`, campos de risco aceito, `reopened_count`, `first_seen_at`, `last_seen_at`, `last_retest_at`; `UNIQUE(project_key, fingerprint_version, canonical_fingerprint)`.
- `control.finding_occurrences`: histórico append-only por finding (`task_id`, `scan_id`, `evidence_id`, `kind` ∈ `observation|retest|status_transition`, `outcome`, `scan_mode`, `correlation_id`, ator, `details`, `observed_at`).
- `control.finding_baselines`: snapshot por projeto (`schema_version=artex.finding-baseline/v1`, `fingerprint_version`, `items JSONB`, `item_count`, `baseline_sha256`, `note`, ator, `created_at`).

Fluxo de scan normal:

1. `detect_findings` fornece classe/regra, endpoint, método, parâmetro, asset e receita.
2. `create_finding` normaliza a identidade, adquire advisory lock por `(project, version, fingerprint)` e procura lifecycle existente. Se existir, retorna o finding existente (`deduplicated=true`) sem inserir outro; se não, cria finding + lifecycle + snapshot + evento `finding.created`.
3. A evidência da nova observação é adicionada (append-only, redigida, versionada) com papel `proof` (primeira) ou `supporting` (observações posteriores).
4. `record_occurrence` grava a ocorrência e atualiza `last_seen_at`. Se o finding estava `fixed`, reabre (`open`, `reopened_count++`, novo snapshot/version e evento `finding.reopened`); risco aceito expirado também vira `open`.
5. `ScanService.get_scan`/`build_report` listam findings por ocorrências do scan/task, então runs deduplicados continuam mostrando o mesmo finding e o histórico.

Dedup é **por projeto** (`project_key`; sem projeto usa chave vazia) e entre tarefas/execuções. O finding mantém o `task_id` original e todas as evidências; ocorrências ligam novos scans/tasks.

## 3. Baseline por projeto

- `POST /control/evidence/baselines` (`tasks:write`) cria um snapshot dos findings lifecycle do projeto (fingerprints, status efetivo, severidade, classe, endpoint, etc.), com `baseline_sha256` e comparação atual.
- `GET /control/evidence/baselines?project=...` lista e devolve a baseline ativa (mais recente); `GET /control/evidence/baselines/{id}` detalha itens e comparação.
- Classificação (`finding_lifecycle.compare_baseline_items`):
  - `new`: fingerprint atual fora da baseline;
  - `known`: presente na baseline e sem reabertura;
  - `reopened`: baseline tinha `fixed` e atual não está `fixed`, ou `reopened_count` aumentou desde o snapshot;
  - `resolved`: atual `fixed` (baseline não `fixed`) ou fingerprint da baseline ausente do projeto.
- No scan (`summary.baseline`/`report.baseline`): `baseline_id`, `baseline_sha256`, `states` por fingerprint e contagens; cada finding recebe `baseline_state`. Baseline é contexto de regressão e **não** suprime achados/gate automaticamente.
- CLI: `artex_cli.py baseline --create --project <p> [--note ...]`, `baseline --project <p>`, `baseline --baseline-id <id>`.

## 4. Reteste automático por receita

- `artex.verification-recipe/v1`: `{schema, fingerprint_version, kind=http_probe, finding_class, target_origin, endpoint, method(GET|HEAD), parameter, asset, expected_http_status}`; criada no `create_finding` a partir da identidade ou validada quando enviada na API.
- `POST /control/scans` com `retest_of_finding_id` (CLI `artex_cli.py retest --finding-id ...`):
  1. carrega o finding e a receita armazenada; receita ausente/inválida → erro de política (`422`/exit 4);
  2. exige `target_origin` igual ao alvo do reteste (`retest_target_mismatch`) e revalida a política assinada para host/porta/path/método via `scope_policy.evaluate_policy`; negação → `target_out_of_scope`; `diff_files` não é aceito em reteste;
  3. executa **somente** o probe da receita (nunca os probes de `mode`), registra execução `artex-retest/deterministic-retest-v1` e resposta capturada.
- Resultados (`retest.outcome` no summary/report):
  - `still_reproducible`: detector encontrou a mesma classe/endpoint; adiciona evidência `verification` `verified` (`metadata.retest_outcome=still_reproducible`), status ativo (se `fixed`, reabre `open`); exit 3 se `fail_on` for atingido, senão 0.
  - `fixed`: probe OK + resposta HTTP capturada e detector não encontrou a classe; adiciona evidência `verification` `verified` (`metadata.retest_outcome=fixed`) e só então `apply_retest` muda status para `fixed`; exit 0. A evidência original (proof/versões) permanece intacta.
  - `cannot_confirm`: probe bloqueado/erro de transporte, receita sem suporte no detector, ou status não executável; não muda status para `fixed`, não adiciona evidência de correção, registra ocorrência `cannot_confirm`; exit 1 (ou 4/5 para política/aprovação).
- `cannot_confirm` nunca fecha o finding; `fixed` só é aceito com evidência de verificação `verified` provando a correção. `apply_retest`/`transition_finding` validam papel/status/metadata da evidência.
- Checks suportados pelo reteste automático atual: `artex/health-disclosure` (`/api/health`) e `artex/admin-exposure` (`/admin`); outros exigem evolução do detector/receita.

## 5. Status, risco aceito e histórico

- Status: `open`, `confirmed`, `fixed`, `risk_accepted` (mais `effective_status`; risco aceito expirado é efetivo `open`).
- Transições (`finding_lifecycle.TRANSITIONS`):
  - `open`/`confirmed` → `open`, `confirmed`, `fixed`, `risk_accepted`;
  - `risk_accepted` → `open`, `confirmed`, `risk_accepted` (renovação), `fixed`;
  - `fixed` → `open` (reabertura; `fixed → confirmed` exige passar por `open`).
- `fixed` exige `evidence_id` de evidência `verification` `verified` com `metadata.retest_outcome=fixed` do próprio finding; tentativa sem evidência retorna 422/erro e não altera status.
- `risk_accepted` exige owner, justificativa, compensação, `expires_at` ISO-8601 com timezone no futuro (máx. 366 dias), aprovação humana (`approvals:decide`) e pelo menos uma evidência verificada; guarda `owner`, `justification`, `compensation`, `expires_at`, `accepted_by`, `accepted_at`, `active`, `expired`. Risco expirado reabre automaticamente no banco (`status=open`, `risk_*` limpos, `reopened_count++`, snapshot, ocorrência `risk_expired` e ledger `finding.reopened`) ao ser lido/listado/exportado em bundle (#23).
- Endpoints: `POST /control/evidence/findings/{id}/status` exige `approvals:decide` (operator recebe 403); CLI `artex_cli.py finding-status --finding-id ... --status ... [--owner --justification --expires-at --evidence-id]`.
- Cada transição incrementa versão/snapshot, grava ocorrência `status_transition` e audita no ledger (`finding.status_changed`, `finding.risk_accepted`, `finding.fixed`); retestes geram `finding.retested`/`finding.reopened`; evidências originais nunca são removidas.
- Ocorrências e versões ficam disponíveis em `GET /control/evidence/findings/{id}` (`occurrences`, `versions`, `reopened_count`, `first_seen_at`, `last_seen_at`, `last_retest_at`, `risk_acceptance`).

## 6. SARIF

- `export_formats.py` preenche `partialFingerprints["artexFindingFingerprint/v2"] = canonical_fingerprint` (`sha256:<hex>`) e `properties.artex.canonical_fingerprint`/`fingerprint_version`; se o finding já possui `canonical_fingerprint` válido, usa exatamente esse valor; senão calcula pela mesma base canônica.
- `partialFingerprints["artexFindingFingerprint/v1"]` legado é preservado para compatibilidade (#15); consumidores novos devem usar `v2`/`canonical_fingerprint`. O smoke real verifica `v2` igual entre quick/retest e igual ao `canonical_fingerprint` da API, além do schema SARIF oficial.

## 7. Segurança, limites e testes

- Segurança: sem nova chave/segredo; fingerprints são hashes de metadados normalizados (sem query/segredo); receitas são revalidadas contra política assinada e origem; transições/risco exigem `approvals:decide`, auditados; evidência append-only/redigida; baseline não esconde achados; status/risco expiram fail-closed. Ameaças `AC-15`/`R-15` no threat model.
- Testes:
  - `gw/tests/test_finding_lifecycle.py`: fingerprint/versionamento/normalização, receita, transições/risco/expiração, baseline (`new/known/reopened/resolved`), dedup entre runs/tasks, reabertura, reteste still/fixed/cannot_confirm, preservação de evidência original, target mismatch/diff rejeitados, gate com risco.
  - `gw/tests/test_scan_service.py`: scan/retest fake com lifecycle; `gw/tests/test_export_formats.py`: SARIF `v2` = canônico/estável.
  - `scripts/ci_cli_smoke.py`: stack real Harborline com baseline, dedup cross-scan em DB, reteste still/fixed/cannot_confirm, transição fixed sem/com evidência, reopen, risco aceito/revogação, RBAC 403, SARIF `v2` igual ao canônico, varredura de vazamentos.
  - Contratos: `test_engine_ci_contract.py`/`test_engine_export_contract.py` validam OpenAPI `1.2.0`, rotas/classificação, CLI e docs.
- Limitações: detectores/reteste automáticos limitados aos checks determinísticos atuais e receitas HTTP GET/HEAD; reabertura de risco expirado é lazy persistida em leitura/lista/bundle (sem scheduler); baseline não é waiver; fingerprint v1 exige nova versão/fixtures se a normalização mudar; mapeamento de risco/ASVS/CVSS/EPSS/KEV, força de prova e remediação entregue na #23 ([`risk-taxonomy.md`](risk-taxonomy.md));
