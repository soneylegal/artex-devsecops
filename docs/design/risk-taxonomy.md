# Taxonomia de risco, força de prova e remediação (#23)

Implementa a Issue #23 e o [ADR-0020](../adr/0020-risk-taxonomy.md). Objetivo: modelo interno versionado para mapear achados a ASVS 5.0.0, WSTG, CWE, vetor CVSS 4.0 e EPSS/KEV opcionais, fluxo de risco aceito com compensação/aprovação/expiração/reabertura automática, relatórios com força de prova/remediação/reteste e limitações explícitas (sem alegar certificação/cobertura completa).

## 1. Catálogo e modelo (`artex.risk-mapping/v1`)

- `gw/gateway/risk_taxonomy.py` define `artex.risk-catalog/v1` com mapeamento **proposto** para classes conhecidas:
  - `artex/health-disclosure`: ASVS `v5.0.0-13.1.1`/`v5.0.0-14.2.1` (5.0.0), WSTG `WSTG-INFO-05`/`WSTG-CONF-02` (4.2), CWE `CWE-200` (4.16), CVSS 4.0 `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N` (score não calculado localmente).
  - `artex/admin-exposure`: ASVS 5.0.0, WSTG `WSTG-ATHZ-02`, CWE `CWE-306`/`CWE-862`, CVSS 4.0 `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N`.
  - Classes sem catálogo usam `status=unmapped` com versões de framework e IDs vazios (podem receber mapping revisado).
- Cada mapeamento contém: `schema_version`, `status` (`proposed|suggested|curated|user_provided|unmapped`), `framework_versions` (asvs `5.0.0`, wstg `4.2`, cwe `4.16`, cvss `4.0`), objetos `asvs`/`wstg`/`cwe` (`version`, `ids[]`, `status`, `note`), `cvss` (`version=4.0`, `vector` obrigatório, `score` opcional 0–10, `score_note`), `epss` (`score` 0–1, `percentile`, `date`, `source`), `kev` (`listed` bool, `date_added`/`due_date`, `source`), `notes`, `limitations`, `sources` oficiais e `disclaimer`.
- `disclaimer` obrigatório: **“Mapeamento sugestivo/proposto ... não constitui certificação, conformidade ou cobertura completa. Requer revisão por especialista.”** `validate_mapping` rejeita campos desconhecidos, versões/IDs/vetor inválidos, scores fora de faixa, datas inválidas e textos que afirmem certificação/100% coverage/cobertura completa sem negação; aplica redaction/limites/allowlist. `effective_mapping` mescla catálogo + mapping do usuário preservando versões/disclaimer/sources/limitations.
- `proof_strength` deriva de evidências: `none` (sem evidências), `weak` (não verificada), `moderate` (verificação sem proof/verification forte), `strong` (evidência `proof`/`verification` verificada), com totais/roles. `remediation_summary` traz status, verificação, `retest_available`, `retest_required_for_fixed`, `last_retest_at`, `retest_outcome` e orientação factual (fix exige reteste verificado; risco aceito reabre no vencimento).

## 2. Persistência, API e CLI

- `control.evidence_findings.risk_mapping JSONB NOT NULL DEFAULT '{}'` e `control.finding_lifecycle.risk_compensation TEXT NOT NULL DEFAULT ''` (migrações `ALTER TABLE ... ADD COLUMN IF NOT EXISTS`).
- `POST /control/evidence/findings` aceita `risk_mapping` opcional (validado/redigido; ledger `finding.created` inclui mapping efetivo). `POST /control/evidence/findings/{id}/mapping` (`tasks:write`, audit `evidence.finding.mapping`, `finding.mapping_updated` no ledger de evidências, versão/snapshot) define/substitui ou limpa (`{}`) o mapeamento; `GET`/lista/detalhe retornam `risk_mapping`, `proof_strength` e `remediation`.
- CLI `artex_cli.py mapping --finding-id <id> --file mapping.json [--output ...]` envia `{risk_mapping: ...}`; `finding-status` aceita `--compensation` (obrigatório para `risk_accepted`).
- `risk_accepted` agora exige owner, justificativa, **compensação**, `expires_at` futuro (máx. 366 dias), aprovação humana (`approvals:decide`) e evidência verificada; persiste `risk_compensation`; resposta/relatório/notificações incluem `risk_acceptance.compensation`.

## 3. Reabertura automática no vencimento (reabre automaticamente)

- `EvidenceStore.expire_risk_acceptances` (executado em `get_finding`, `list_findings`, `list_findings_for_scan` e `build_bundle`) encontra `risk_accepted` com `risk_expires_at <= now` (ou nulo legado) e, no banco: status `open`, limpa owner/justificativa/compensação/expiração/aceite, incrementa `reopened_count` e versão, grava snapshot, ocorrência `status_transition` (`from=risk_accepted`, `to=open`, `reason=risk_expired`, `auto=true`, `reopened=true`, risco antigo preservado) e evento `finding.reopened` no ledger de evidências. O achado volta a `open` automaticamente na primeira leitura/lista/bundle após o vencimento, com trilha auditável (sem scheduler; efetivação lazy persistida).

## 4. Relatórios e exports

- `GET /control/scans/{id}/report` (JSON/Markdown) inclui em cada finding `risk_mapping` (versões/IDs/vetor/EPSS/KEV/disclaimer), `proof_strength`, `remediation` e exibe status/verificação; no topo inclui `risk_taxonomy` (`framework_versions`, `disclaimer`, `limitations`, `sources`, `epss_kev_optional`). Markdown tem seção **Risk taxonomy & remediation** com disclaimer, versões, limitações e tabela por finding (status/verificação/prova/remediação/ASVS/WSTG/CWE/CVSS/EPSS-KEV).
- SARIF 2.1.0: `properties.artex` inclui `status`, `risk_mapping`, `proof_strength`, `remediation` (validado pelo schema oficial); bundle/snapshots incluem mapping/prova/remediação. OCSF permanece eventos de auditoria/egress correlacionados ao ledger.
- Nenhum texto afirma certificação/compliance/cobertura completa sem evidência; o disclaimer é sempre incluído e textos de mapping com claims positivos são rejeitados.

## 5. Configuração, contrato e testes

- Sem env nova obrigatória; `EPSS/KEV` são fornecidos opcionalmente via mapping (data/fonte obrigatórias no objeto). OpenAPI `1.7.0` (37 paths) adiciona `/control/evidence/findings/{finding_id}/mapping`, `RiskMapping`, `FindingMappingUpdate/Result`, `ProofStrength`, `Remediation`, `RiskTaxonomy`, `risk_mapping` em finding/report e `compensation` em `RiskAcceptance`/`FindingStatusRequest`.
- `gw/tests/test_risk_taxonomy.py`: catálogo/versões/vetores/disclaimer/unmapped, validação/bounds/claims/redaction/merge, proof/remediation, SARIF mapping/prova/remediação, CLI mapping/compensation e contrato docs/OpenAPI/smoke.
- `gw/tests/test_scan_service.py`: relatório inclui mapping/prova/remediação/disclaimer/versões e Markdown sem claims; `test_finding_lifecycle.py` valida compensação e expiração; `scripts/ci_cli_smoke.py` real (Harborline) cobre mapping API/CLI, relatório/SARIF, EPSS/KEV, claim inválido e expiração persistida com `taxonomy=ok`.
- Limitações/posicionamento: mapeamento é proposto/sugerido e requer revisão por especialista; complementa, não substitui, SAST/SCA/DAST; CVSS 4.0 sem cálculo local de score; EPSS/KEV snapshots opcionais sem fetch automático; IDs do catálogo podem exigir ajuste; reabertura é lazy persistida sem scheduler; mapping não altera severidade/gate automaticamente; sem cobertura completa de classes futuras (genérico `unmapped`). Riscos/controles `R-21`/`AC-21` no [`threat model`](../security/threat-model.md).
