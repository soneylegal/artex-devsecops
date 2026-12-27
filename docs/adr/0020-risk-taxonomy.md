# ADR-0020 — Taxonomia versionada e fluxo de risco aceito

- **Status:** Aceito (Issue [#23](https://github.com/soneylegal/artex-devsecops/issues/23), 2026-12-24)
- **Relacionados:** [ADR-0012](0012-sarif-ocsf-export.md), [ADR-0014](0014-finding-lifecycle.md), [ADR-0019](0019-source-aware-context.md), [`docs/design/risk-taxonomy.md`](../design/risk-taxonomy.md), [`docs/security/threat-model.md`](../security/threat-model.md), [#15](https://github.com/soneylegal/artex-devsecops/issues/15), [#17](https://github.com/soneylegal/artex-devsecops/issues/17), [#23](https://github.com/soneylegal/artex-devsecops/issues/23)

## Contexto

Relatórios de pentest precisam dialogar com frameworks de segurança e priorização sem alegar certificação. ASVS 5.0.0 usa IDs versionados (`v5.0.0-...`), WSTG e CWE possuem IDs próprios, CVSS 4.0 exige o vetor (não só o score) e EPSS/KEV ajudam a priorizar. O modelo anterior tinha severidade/status e risco aceito sem compensação obrigatória e sem mapeamento estruturado; a expiração de risco era apenas efetiva em leitura, sem reabertura persistida/auditada automática no banco.

## Decisão

1. **Modelo interno versionado** (`gw/gateway/risk_taxonomy.py`, `artex.risk-mapping/v1`, catálogo `artex.risk-catalog/v1`):
   - Catálogo `proposed` para `artex/health-disclosure` e `artex/admin-exposure` e fallback `unmapped` para genéricos; cada mapeamento carrega versões explícitas: ASVS `5.0.0`, WSTG `4.2`, CWE `4.16`, CVSS `4.0`, além de fontes oficiais (`sources`), `framework_versions`, `limitations` e `disclaimer`: **“não constitui certificação, conformidade ou cobertura completa”**.
   - ASVS IDs `v5.0.0-...`, WSTG `WSTG-<ÁREA>-NN`, CWE `CWE-NNN`; CVSS 4.0 validado estruturalmente (métricas base obrigatórias + opcionais, vetor obrigatório, `score` opcional 0–10, sem cálculo local); EPSS/KEV opcionais com score/percentile/data/fonte/listed/datas, não consultados automaticamente.
   - `validate_mapping` aplica allowlist/limites/redaction, rejeita campos desconhecidos, versões/IDs/vetor inválidos e textos que afirmem certificação/cobertura completa; `effective_mapping` mescla catálogo + mapeamento do usuário mantendo versões/disclaimer.
   - `proof_strength` (`none`/`weak`/`moderate`/`strong`, contagem/roles) e `remediation_summary` (status, reteste disponível/resultado, orientação) derivam de evidências/reteste sem conteúdo bruto.
2. **Persistência/API/CLI**:
   - `control.evidence_findings.risk_mapping JSONB` (com migração idempotente) permite mapeamento opcional por finding; `POST /control/evidence/findings/{id}/mapping` (`tasks:write`, audit `evidence.finding.mapping`, versão/snapshot/ledger `finding.mapping_updated`) substitui ou limpa (`{}`). `POST /control/evidence/findings` aceita `risk_mapping` opcional; `GET`/lista/detalhe retornam `risk_mapping` efetivo, `proof_strength` e `remediation`.
   - CLI `artex_cli.py mapping --finding-id ... --file mapping.json` envia o mapeamento; `finding-status` aceita `--compensation`.
3. **Risco aceito com compensação/aprovação/expiração e reabertura automática**:
   - `validate_risk_acceptance` exige owner, justificativa, **compensação** e `expires_at` futuro (máx. 366 dias); `control.finding_lifecycle.risk_compensation` persiste o campo; status `risk_accepted` continua exigindo `approvals:decide` (sessão humana) + evidência verificada e é auditado (`finding.risk_accepted`).
   - `EvidenceStore.expire_risk_acceptances` (chamado em leitura/lista/bundle) reabre automaticamente no vencimento no banco: `status=open`, limpa owner/justificativa/compensação/expiração, incrementa `reopened_count`/versão, cria snapshot, ocorrência `status_transition` (`reason=risk_expired`) e evento `finding.reopened` no ledger de evidências; a API/relatório refletem `open` e o histórico preserva o risco expirado na ocorrência/ledger.
4. **Relatórios/exports**:
   - Relatório JSON/Markdown (`artex.scan-report/v1`) inclui por finding `risk_mapping`, `proof_strength`, `remediation` e, no topo, `risk_taxonomy` (versões, fontes, disclaimer, limitações, EPSS/KEV opcionais); exibe status de verificação, força de prova, remediação/reteste e mapeamento; nunca afirma certificação/cobertura completa sem evidência.
   - SARIF 2.1.0 inclui em `properties.artex` `risk_mapping`, `proof_strength`, `remediation` (schema oficial validado); bundle de evidências/snapshots incluem `risk_mapping`/`proof_strength`/`remediation`; OpenAPI `1.7.0` adiciona `RiskMapping`, `FindingMappingUpdate/Result`, `ProofStrength`, `Remediation`, `RiskTaxonomy`, `risk_mapping` em finding/report e `compensation` em risco/status.
5. **Documentação/limitações**: relatórios declaram IDs/versões usados, fontes e limitações; mapeamento é **proposto/sugerido** e exige revisão por especialista; complementa (não substitui) SAST/SCA/DAST e não é certificação/compliance. Mapeamentos imprecisos são mitigados por versão explícita, disclaimer, revisão e possibilidade de sobrescrita/expansão via API/CLI.

## Alternativas consideradas

- **Só score CVSS/severidade:** rejeitado; CVSS 4.0 exige vetor e contexto de frameworks/versões; score local poderia dar falsa precisão.
- **Mapeamento automático sem disclaimer:** rejeitado; mapeamentos são sugestivos e não podem ser apresentados como certificação/cobertura completa.
- **Expiração apenas calculada em leitura (sem persistir):** rejeitado; a issue exige reabertura automática testável/auditável no vencimento, com incremento de histórico/ledger.
- **Compensação opcional:** rejeitado; risco aceito sem mitigação/compensação explícita não é auditável; o campo passou a ser obrigatório no aceite.

## Consequências

- Positivas: todo finding pode carregar mapeamento versionado opcional (ASVS/WSTG/CWE/CVSS/EPSS/KEV); relatório/export mostram mapeamento, força de prova, remediação/reteste e limitações; risco aceito exige compensação/aprovação/expiração e reabre automaticamente com trilha; nenhum texto afirma certificação/cobertura completa.
- Limitações: IDs propostos do catálogo exigem revisão especialista; CVSS 4.0 é vetor sem cálculo de score local; EPSS/KEV são snapshots fornecidos pelo usuário (sem consulta online automática); reabertura automática é lazy em leitura/lista/bundle (sem scheduler) e atualiza banco/ledger no primeiro acesso; mapeamento não altera severidade/gate automaticamente; sem mapeamento específico para todas as classes futuras (genérico `unmapped`); fontes externas podem mudar de versão.

## Licença e reversão

Sem dependências/licenças novas (stdlib). Reversão: colunas `risk_mapping`/`risk_compensation` têm defaults e podem ser ignoradas por versões antigas; remover rota/CLI mapping mantém findings e relatórios compatíveis (campos opcionais); expiração persistida continua benéfica e auditável.
