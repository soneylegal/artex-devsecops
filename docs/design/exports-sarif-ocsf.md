# Export SARIF 2.1.0 e OCSF 1.10

- **Issue:** [#15](https://github.com/soneylegal/artex-devsecops/issues/15)
- **ADR:** [ADR-0012](../adr/0012-sarif-ocsf-export.md)
- **Implementação:** `gw/gateway/export_formats.py`, `gw/gateway/control_plane.py`, `gw/gateway/audit_ledger.py`, `scripts/artex_cli.py`, `scripts/control_plane_cli.py`
- **Schemas:** `schemas/sarif-2.1.0.schema.json` (OASIS/SARIF 2.1.0), `schemas/ocsf-1.10-artex-profile.schema.json` (perfil ARTEX OCSF 1.10), `schemas/ocsf-1.10/` (subconjunto oficial tag `1.10` / commit `2d209039d9c476ab76e83fb58b6f99374d40a994`, Apache-2.0)
- **Testes:** `gw/tests/test_export_formats.py`, `gw/tests/test_engine_export_contract.py`, `scripts/ci_cli_smoke.py`

## 1. SARIF 2.1.0

### Estrutura

```json
{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [{
    "tool": {"driver": {"name": "ARTEX", "version": "1.0.0", "semanticVersion": "1.0.0",
      "informationUri": "https://github.com/soneylegal/artex-devsecops", "rules": []}},
    "automationDetails": {"id": "artex/scan/scn-..."},
    "invocations": [{"executionSuccessful": true}],
    "results": [{
      "ruleId": "artex/health-disclosure", "ruleIndex": 0, "level": "warning",
      "message": {"text": "Unauthenticated health endpoint discloses service information"},
      "locations": [{"logicalLocations": [{"name": "...", "kind": "resource",
        "fullyQualifiedName": "http://192.0.2.10:13000/api/health"}]}],
      "partialFingerprints": {"artexFindingFingerprint/v1": "<64 hex legado>", "artexFindingFingerprint/v2": "sha256:<64 hex canônico>"},
      "properties": {"security-severity": "3.0", "tags": ["security", "black-box"],
        "artex": {"severity": "low", "verification_status": "verified", "finding_id": "1",
          "finding_fingerprint": "sha256:...", "scan_id": "scn-...", "task_id": "scn-...",
          "evidence_links": ["/control/evidence/findings/1"]}}
    }]
  }]
}
```

- `rules` é ordenado por id e contém apenas regras usadas; `results` ordenados por `(ruleId, partialFingerprint, finding_id)` para saída determinística.
- Catálogo: `artex/health-disclosure` (warning, security-severity 3.0), `artex/admin-exposure` (error, 9.5) e `artex/finding` genérico (default note; `level`/`security-severity` do result refletem a severidade real). `properties.artex` inclui `risk_mapping` versionado (ASVS 5.0.0/WSTG/CWE/CVSS 4.0/EPSS/KEV opcionais, disclaimer), `proof_strength` e `remediation` (status/verificação/reteste) para cada resultado (#23). Severidade: `info→note/0.0`, `low→warning/3.0`, `medium→warning/6.0`, `high→error/8.0`, `critical→error/9.5`.
- **Localizações:** `physicalLocation` (`artifactLocation.uri` + `region`) apenas se houver `source_location`/`file` com caminho relativo seguro (sem `/`, `..`, `~`, `:`, caracteres fora de `[A-Za-z0-9._/@+-]`; linha/coluna 1-based limitadas). Caso contrário (black-box), `logicalLocations` com `name`/`kind=resource`/`fullyQualifiedName` = origem do alvo + path da regra/probe. Isso é explicitamente um artefato/gate de achados black-box, **não substitui SAST**; achados sem código não têm linha/arquivo físico.
- **Fingerprint estável:** `partialFingerprints["artexFindingFingerprint/v2"]` é o `canonical_fingerprint` (`sha256:<hex>`) do ciclo de vida (#17, `artex.finding-fingerprint/v1`: alvo normalizado + classe + endpoint + método + parâmetro + asset, sem título/IDs); `properties.artex.canonical_fingerprint`/`fingerprint_version` expõem o mesmo valor. Dois scans/retestes do mesmo alvo/regra geram o mesmo `v2`/canônico mesmo com `scan_id`/`finding_id`/fingerprint legado diferentes. A chave `partialFingerprints["artexFindingFingerprint/v1"]` legada (`sha256(canonical_json({schema:"artex.sarif-fingerprint/v1", rule_id, target_origin, path, method, title_normalized}))`) é mantida para compatibilidade com consumidores do #15; novos consumidores devem usar `v2`/`canonical_fingerprint`. Se o finding já traz `canonical_fingerprint` válido, o export usa exatamente esse valor; senão recalcula pela mesma base canônica (fallback de findings sem scan/alvo incluído na base).
- **Redaction:** `message.text` combina título/descrição após `evidence_bundle.redact_text` e truncamento (máx. ~4096); nunca inclui request/response bruto, headers, cookies, query ou tokens. `properties.artex` só IDs/severidade/status/fingerprint/links internos.
- Validação: `export_formats.validate_sarif` usa `jsonschema` (Draft-07) contra o schema oficial vendorizado; qualquer violação falha fechado.

### Uso

```bash
# online por scan (SARIF dos findings do scan)
python3 scripts/artex_cli.py export --format sarif --scan-id scn-0123456789abcdef --output findings.sarif

# online genérico do evidence store
python3 scripts/artex_cli.py export --format sarif --task-id <task-id> --output findings.sarif
python3 scripts/artex_cli.py export --format sarif --project harborline --output findings.sarif

# offline a partir de um relatório salvo (artex.scan-report/v1)
python3 scripts/artex_cli.py export --format sarif --input scan-report.json --output findings.sarif

# também disponível em scan/report
python3 scripts/artex_cli.py scan --policy signed-policy.yaml --target http://192.0.2.10:13000 --format sarif --output findings.sarif
```

API: `GET /control/scans/{scan_id}/export?format=sarif` e `GET /control/evidence/export?format=sarif&task_id=...|project=...` (`tasks:read`; `Content-Type: application/sarif+json`, `X-Artex-Contract-Version: 1`).

### Upload no GitHub Code Scanning e outros consumidores

Em repositório de teste, salve o SARIF (ex.: `findings.sarif`) e publique com o CodeQL Action (permissões `security-events: write` no workflow; não é necessário no nosso CI atual, que apenas valida o schema):

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@<sha>
  - run: python3 scripts/artex_cli.py export --format sarif --scan-id "$SCAN_ID" --output findings.sarif
  - uses: github/codeql-action/upload-sarif@<sha>
    with:
      sarif_file: findings.sarif
      category: artex
```

Alternativa manual via API REST `POST /repos/{owner}/{repo}/code-scanning/sarifs` com `commit_sha`, `ref`, `sarif` (base64) e `tool_name: ARTEX`. Requisitos práticos: `version=2.1.0`, `runs[].tool.driver.name`, `results[].ruleId` presente em `rules`, `partialFingerprints` para correlação entre uploads, `level`/`security-severity` válidos; para alertas com arquivo/linha, use findings com `source_location` relativo válido (black-box aparecem como localização lógica/recurso). Outros consumidores (Azure DevOps, DefectDojo, Splunk, etc.) importam SARIF 2.1.0 padrão; valide com o schema oficial/ferramenta do consumidor antes de promover.

## 2. OCSF 1.10

### Perfil e classes

- **OCSF versão:** `1.10.0` (tag `1.10`, commit `2d209039d9c476ab76e83fb58b6f99374d40a994`).
- **Classe:** `API Activity` — `class_uid=6003`, `class_name="API Activity"`, `category_uid=6` (Application Activity), `category_name="Application Activity"`.
- **Perfil:** `security_control` (`metadata.profiles=["security_control"]`), com `action_id`/`action` (1 Allowed, 2 Denied, 3 Observed; 0 Unknown/99 Other), `disposition_id`/`disposition` (1 Allowed, 2 Blocked, 0 Unknown), `is_alert` (true para deny/error).
- **Tipo:** `type_uid = 6003*100 + activity_id` (`600301` Create, `600302` Read, `600303` Update, `600304` Delete, `600305` List), `type_name = "API Activity: <Activity>"`.
- **Metadata:** `version="1.10.0"`, `product={name:"ARTEX", vendor_name:"ARTEX", version:"1.0.0"}`, `log_name="artex.audit/v1"`, `log_source` (`control|egress|ledger|audit`), `correlation_uid=event_hash`, `sequence=seq`.
- **Tempo/status:** `time` = epoch ms UTC do `ts` do ledger; `severity_id` 1 Informational (allow), 3 Medium (deny), 4 High (error); `status_id` 1 Success (allow), 2 Failure (deny/error); `status_detail` = reason redigido/truncado (≤512).
- **Atores/API/rede:** `actor.user.name` (`actor`/`principal`/`anonymous`); `api={operation, service, version:"v1"}` (`service` = `artex.egress`/`artex.control`/`artex.auth`/`artex.tokens`/`artex.budgets`); `src_endpoint` `{ip: client_ip}` ou `{svc_name}`; `dst_endpoint` (`ip`/`hostname`/`port`) quando houver host/porta/IP resolvido; `http_request` (`http_method`, `url={scheme?,hostname?,port?,path?}` sem query/fragment/body) e `http_response={code}` quando aplicável.
- **Correlação:** `unmapped.artex` = `{profile_schema:"artex.ocsf-profile/v1", ledger_schema:"artex.audit/v1", event_type, ledger_id, task_id, seq, event_hash, prev_hash, decision, policy_digest?, action_hash?}`; `metadata.correlation_uid=event_hash` permite reconciliar 1:1 com `egress.jsonl`/`control.jsonl`.

### Mapeamento de activity_id por event_type

| event_type | activity_id | Regra |
|---|---|---|
| `egress_decision` | 2 Read / 1 Create / 3 Update / 4 Delete / 5 List | GET/HEAD/OPTIONS→2; POST→1; PUT/PATCH→3; DELETE→4; outro método→5; CONNECT/SOCKS/sem método→2 |
| `approval_decision` | 3 Update | decisão/consumo de aprovação |
| `control_plane_decision` | 1 Create / 2 Read / 4 Delete / 3 Update | action com `create`/`register`→1; `delete`/`revoke`/`gc`→4; `audit.query|verify|export`/`control.me` ou sufixo `.list|.get|.query|.evaluate|.report`→2; demais→3 |
| `auth_event` | 1 Create / 3 Update | `login`/`setup`→1; `logout`/`change_password`/demais→3 |
| `token_event` | 1 Create / 3 Update / 4 Delete | `.create`→1; `.revoke`→4; `.rotate`/demais→3 |
| `budget_event` | 3 Update | alertas/stop/limite/reset/assign |

### Redaction e validação

- O exportador seleciona apenas campos allowlist do evento `artex.audit/v1` já redigido; aplica `evidence_bundle.redact_text` e truncamento em todos os textos exportados (inclusive se `reason`/`actor` contiverem `Authorization: Bearer ...`, `token=...`, `cookie=...`, `sk-...`); remove query/fragment de `path`; nunca inclui headers, cookies, body, argv, token ou senha.
- Validação runtime/CI: cada evento é validado contra `schemas/ocsf-1.10-artex-profile.schema.json` (JSON Schema 2020-12, `additionalProperties:false`); testes conferem `version.json` oficial (`1.10.0`), `categories.json` (application uid 6), `api_activity.json` (uid 3 → class 6003), `profiles/security_control.json` (action_id/disposition_id) e `type_uid`/`class_uid`/`category_uid`.
- Ledgers de egress offline exigem âncora (`egress.head`/`--anchor`) e verificação de hash chain; ledger ausente/adulterado falha fechado (exit 1/HTTP 409).

### Uso

```bash
# OCSF do ledger de egress de um scan (online; ledger verificado com âncora)
python3 scripts/artex_cli.py export --format ocsf --scan-id scn-0123456789abcdef --output egress.ocsf.jsonl

# OCSF offline de ledger de egress + âncora
python3 scripts/artex_cli.py export --format ocsf --input engine-data/data/egress-audit/<task>/egress.jsonl \
  --anchor engine-data/data/egress-audit/<task>/egress.head --source egress --output egress.ocsf.jsonl

# OCSF do ledger de controle via API/CLI administrativo
python3 scripts/control_plane_cli.py audit-export --url http://127.0.0.1:8787 --token "$ADMIN_TOKEN" \
  --format ocsf --output control.ocsf.jsonl
PYTHONPATH=gw python3 -m gateway.audit_ledger export <egress.jsonl> --anchor <egress.head> --format ocsf --output egress.ocsf.jsonl
```

API: `GET /control/scans/{scan_id}/export?format=ocsf` (`tasks:read`; egress ledger da task, âncora obrigatória) e `GET /control/audit/export?format=ocsf` (`audit:read`; ledger de controle, filtros existentes). `Content-Type: application/x-ndjson`; cada linha é um evento OCSF JSON.

### Consumidores

- **SIEM/OCSF:** cada linha JSONL pode ser enviada a coletores/plataformas que aceitem OCSF 1.10 API Activity; preserve `metadata.correlation_uid`/`unmapped.artex` para reconciliar com o ledger original e `seq`/`event_hash`.
- **Reconciliação:** para cada evento, conferir `unmapped.artex.event_hash`/`seq`/`ledger_id`/`task_id` contra `egress.jsonl`/`control.jsonl`; `metadata.correlation_uid` repete o event_hash. Export é derivado e não altera o ledger.
- **Limitações:** cobre API Activity + security_control (não todos os classes/profiles OCSF); não há mapeamento para Detection Finding/vulnerabilidades (fora do escopo; findings vão em SARIF com lifecycle/dedup #17); logs de egress de CONNECT/SOCKS não têm L7 (path/método) por design.

## 3. Testes e validação em CI

- `gw/tests/test_export_formats.py`: SARIF validado pelo schema oficial; regras/levels/security-severity/localizações (black-box vs source location/traversal); fingerprints estáveis entre runs e diferentes por alvo/regra; OCSF validado pelo perfil e alinhado aos arquivos oficiais 1.10; mapeamento de todos os event_types; truncamento/redaction; correlação ledger; erros/ledger adulterado; CLI offline/online/exit codes.
- `gw/tests/test_engine_export_contract.py`: OpenAPI 1.2.0 validado (`openapi-spec-validator`) e paths/métodos classificados; schemas vendorizados oficiais/perfil presentes e válidos; docs/ADR/ROADMAP/README/engine/ci/threat/design; exemplos sem segredos; smoke/CLI/endpoints/CI.
- `scripts/ci_cli_smoke.py` (stack real descartável com Harborline): exporta SARIF via CLI/API e valida no schema; fingerprints `v1` e `v2` estáveis entre `quick` e `retest`, com `v2` igual ao `canonical_fingerprint` da API; SARIF genérico do evidence store; OCSF do ledger de egress online/offline e do ledger de controle, validados e correlacionados por `event_hash`/`seq`; ledger adulterado falha; nenhum token/senha/Authorization/Bearer/body bruto nos artefatos; audit/egress ledgers íntegros; cleanup.
- `openapi-spec-validator`, `check-no-secrets`, `gitleaks`, suíte completa e 8 smokes no CI.
