# ADR-0012 — Export SARIF 2.1.0 e OCSF 1.10

- **Status:** Aceito
- **Data:** 2026-12-22
- **Decisores:** soneylegal
- **Relacionados:** [ADR-0004](0004-audit-ledger.md), [ADR-0009](0009-evidence-bundle.md), [ADR-0011](0011-ci-cli-api-contract.md), [`docs/design/exports-sarif-ocsf.md`](../design/exports-sarif-ocsf.md), [`docs/api/artex-control-v1.yaml`](../api/artex-control-v1.yaml), [Issue #15](https://github.com/soneylegal/artex-devsecops/issues/15), [#17](https://github.com/soneylegal/artex-devsecops/issues/17), [#20](https://github.com/soneylegal/artex-devsecops/issues/20)

## Contexto

O BaaRai exporta MD/CSV/JSON/HAR, mas não SARIF, e nosso control plane já possui findings/evidências com fingerprint (`artex.finding-fingerprint/v1`), bundle reproduzível (#12), CLI/OpenAPI (#14) e ledger de auditoria `artex.audit/v1` (#7/#9/#10/#11). Para DevSecOps, achados precisam ser consumíveis por GitHub Code Scanning/pipelines (SARIF 2.1.0) e decisões de auditoria/egress precisam de um formato comum de eventos (OCSF 1.10), sem vazar segredos e com validação de schema em CI.

Restrições: manter o contrato no control plane (sem acoplar à UI/banco do BaaRai), preservar #5–#14, saídas sem PII/segredos/body bruto, black-box findings sem localização de código, sem quebrar o contrato v1 existente e sem dependência externa pesada. O GitHub Code Scanning é um consumidor importante; outros SIEM/consumidores OCSF também.

## Decisão

1. **SARIF 2.1.0** gerado por `gw/gateway/export_formats.py`:
   - `tool.driver` ARTEX (`name`, `version`, `semanticVersion`, `informationUri`, `rules`), catálogo de regras (`artex/health-disclosure`, `artex/admin-exposure`, `artex/finding` genérica) com `defaultConfiguration.level`, `helpUri`, `properties.security-severity` e `tags`.
   - `results` com `ruleId`/`ruleIndex`, `level` (`critical/high→error`, `medium/low→warning`, `info→note`), `message.text` redigida/truncada, `properties.security-severity` (`info 0.0`, `low 3.0`, `medium 6.0`, `high 8.0`, `critical 9.5`) e `properties.artex` (IDs, severidade, verificação, fingerprint original, links de evidência).
   - `locations`: `physicalLocation` (artifactLocation/region) **somente** quando houver código/fonte com caminho relativo seguro, sem traversal/absoluto/symlink; para achados black-box (nosso scanner), `logicalLocations` com o recurso web alvo (`target_origin + path`, `kind=resource`, `fullyQualifiedName`). Documentar explicitamente que SARIF é artefato/gate de achados black-box, não substituto de SAST.
   - `partialFingerprints["artexFindingFingerprint/v1"] = sha256(canonical_json({schema:"artex.sarif-fingerprint/v1", rule_id, target_origin, path, method, title_normalized}))`; para scans do mesmo alvo/regra é estável entre runs mesmo com `scan_id`/`finding_id`/fingerprint de finding diferentes. Fallback para findings sem alvo/scan inclui o fingerprint existente/projeto até o lifecycle do #17.
   - Validado contra o schema oficial OASIS/SARIF 2.1.0 vendorizado em `schemas/sarif-2.1.0.schema.json` (Draft-07) via `jsonschema` antes de retornar.
2. **OCSF 1.10** para eventos `artex.audit/v1` (egress/controle/aprovação/auth/token/budget):
   - Perfil documentado **API Activity** (`class_uid=6003`, `category_uid=6` Application Activity, `class_name="API Activity"`, `category_name="Application Activity"`) + perfil **`security_control`** (`metadata.profiles=["security_control"]`, `action_id` 1 Allowed/2 Denied/3 Observed, `disposition_id` 1 Allowed/2 Blocked/0 Unknown, `action`/`disposition`, `is_alert`). `activity_id` 1..5 (Create/Read/Update/Delete/List) mapeado por método/ação; `type_uid=6003*100+activity_id`, `type_name`; `metadata.version="1.10.0"`, `metadata.product` ARTEX, `time` epoch ms, `severity_id`/`status_id`/`status`/`status_detail`, `actor.user.name`, `api` (`operation`/`service`/`version`), `src_endpoint`, `dst_endpoint` (quando houver), `http_request`/`http_response` (método/url sem query/body e código HTTP), `unmapped.artex` com correlação (`profile_schema`, `ledger_schema=artex.audit/v1`, `event_type`, `ledger_id`, `task_id`, `seq`, `event_hash`, `prev_hash`, `decision`, `policy_digest?`, `action_hash?`).
   - Subconjunto oficial OCSF 1.10 vendorizado em `schemas/ocsf-1.10/` (tag `1.10`, commit `2d209039d9c476ab76e83fb58b6f99374d40a994`, `version.json=1.10.0`, licença Apache-2.0) + perfil formal `schemas/ocsf-1.10-artex-profile.schema.json` (JSON Schema 2020-12, `additionalProperties:false` para evitar campos/segredos inesperados). Testes conferem class/category/action/type_uid/version contra os arquivos oficiais.
   - Mapeamento allowlist + `evidence_bundle.redact_text` + truncamento; nunca copia headers/cookies/query/body/token; mesmo que o evento de origem contenha padrão secreto em reason/ator, o export aplica redaction. Correlação direta ao ledger por `event_hash`/`seq`/`ledger_id`/`task_id` e `metadata.correlation_uid`.
3. **API/CLI**:
   - `GET /control/scans/{scan_id}/export?format=sarif|ocsf` (`tasks:read`) -> SARIF dos findings do scan (com detalhes/links redigidos) ou OCSF JSONL do ledger de egress da task (verificado com âncora obrigatória), auditado como `scan.export`.
   - `GET /control/evidence/export?format=sarif&task_id|project` (`tasks:read`) -> SARIF genérico do evidence store; auditado `evidence.export`.
   - `GET /control/audit/export?format=ocsf` (`audit:read`) -> OCSF JSONL do ledger de controle (filtros existentes aplicáveis); `json`/`jsonl` preservados; `audit_ledger.export_events(fmt="ocsf")` e `python -m gateway.audit_ledger export --format ocsf`/`control_plane_cli.py audit-export --format ocsf` para ledgers de egress offline.
   - `scripts/artex_cli.py export --format sarif|ocsf`: online (`--scan-id ID`; SARIF também `--task-id/--project`), offline (`--input report.json` SARIF ou `--input ledger.jsonl --anchor egress.head --source egress` OCSF, verificando o ledger); `--output FILE/-`; preserva exit codes #14 (`0` ok, `1` operacional/validação/ledger inválido, `2` uso, `4` política/escopo). `scan`/`report` também aceitam `--format sarif`.
   - OpenAPI `docs/api/artex-control-v1.yaml` evolui compatível para `1.1.0` com os novos paths/formatos/headers.
4. **Segurança/limitações:** exports não incluem request/response bruto, quotes sensíveis, headers, cookies, tokens, query ou corpo de resposta do alvo; `message`/descrições e campos OCSF são redigidos/truncados; schemas são validados em CI e no runtime de export; erros falham fechado. SARIF black-box não tem localização de código física; Findings/Locations lógicas apontam o recurso web. Fingerprint estável entre runs de scan no mesmo alvo/regra; cross-run dedup/baseline/lifecycle e mapeamento ASVS/CVSS completos ficam em #17/#23.

## Alternativas consideradas

- **Usar export nativo do BaaRai (MD/CSV/JSON/HAR):** rejeitado; não é SARIF/OCSF e não carrega nossos fingerprints/ledger.
- **SARIF com `physicalLocation` apontando URL do alvo:** rejeitado; polui Code Scanning com caminhos inexistentes e pode falhar importação; usamos `logicalLocations` para black-box e `physicalLocation` apenas com fonte real.
- **Usar `finding.fingerprint` existente como `partialFingerprints`:** rejeitado como único identificador; inclui `task_id`/`finding_id` e muda entre runs; criamos fingerprint estável baseado em regra/alvo/recurso/título.
- **OCSF Base Event genérico (class 0):** rejeitado; API Activity 6003 + security_control dá semântica de operação/decisão e ainda preserva correlação em `unmapped.artex`.
- **Vendorizar todo o schema OCSF (incluindo dicionário/objetos pesados):** rejeitado; mantemos subconjunto oficial usado + perfil JSON Schema estrito, versionado e testado contra os arquivos oficiais.
- **OCSF sem validação formal:** rejeitado pelo critério de aceite; validamos com JSON Schema 2020-12 e conferência de versão/classes oficiais.

## Consequências

- Pipelines podem publicar SARIF 2.1.0 em GitHub Code Scanning/outros consumidores e exportar OCSF 1.10 para SIEM/OCSF; eventos OCSF são correlacionáveis ao ledger por hash/seq.
- Exports são derivados e não alteram o ledger/findings; `scan.export`/`evidence.export`/`audit.export` são auditados.
- Limitações: black-box sem código; SARIF não substitui SAST; OCSF cobre o perfil API Activity/security_control (não todos os classes/profiles OCSF); dedup/baseline/reteste e mapeamento de risco ficam em #17/#23; logs/uso multi-consumidor e retenção ficam em #15/#20.
