# Contexto source-aware — diff de PR, OpenAPI/Swagger e SBOM (#22)

Implementa a Issue #22 e o [ADR-0019](../adr/0019-source-aware-context.md). Objetivo: permitir que CLI/CI/control forneçam contexto source-aware para priorizar e validar mudanças de PR/MR — diff/patch/refs, OpenAPI/Swagger e CycloneDX SBOM — sem ampliar o escopo assinado e sem enviar código-fonte ao LLM/provedor.

## 1. Fluxo

```text
PR/MR checkout (caller CI)
  ├─ diff/patch ou refs base/head (git local)
  ├─ OpenAPI/Swagger JSON/YAML
  └─ CycloneDX JSON (opcional)
        │  parse local no CLI/CI (gw/gateway/source_context.py)
        ▼
POST /control/scans { policy, target, mode, source_context (allowlist) }  [ou diff_patch p/ API direta]
        │  control valida/recomputa source_context, intersecta com política assinada
        ▼
probes GET/HEAD priorizados (rotas alteradas/contratos) → findings/evidências/ledger
        │
        ├─ report/summary: diff_scope + source_context.scope_justification + coverage + llm_context mínimo
        └─ ci_pipeline: source-context.json (artefato LLM-safe, sem código-fonte)
```

Arquivos: `gw/gateway/source_context.py`, `gw/gateway/scan_service.py`, `scripts/artex_cli.py`, `scripts/ci_pipeline.py`, `scripts/ci_action.py`, `action.yml`, `ci/gitlab/artex-scan.yml`, `examples/ci/jenkins/Jenkinsfile`, `examples/source-aware/`.

## 2. Ingestão e formato (`artex.source-context/v1`)

- **Diff/patch** (`parse_unified_diff`, ≤2MB/2000 arquivos): deriva `changed_files` normalizados, contagens `added_lines`/`removed_lines`, `binary_files`, `patch_sha256` e `route_hints` (padrões allowlist de Express/FastAPI/Flask/route em linhas adicionadas). Nunca guarda linhas ou conteúdo do patch; inválido/oversize falha fechado.
- **Refs base/head** (`collect_git_diff`): CLI `--diff-base/--diff-head/--repo-dir` roda `git diff --name-only` e `git diff --unified=0` localmente, parseia para metadados e envia apenas `source_context`; o control nunca recebe o patch bruto nesse caminho.
- **OpenAPI/Swagger** (`parse_openapi`, JSON/YAML; OpenAPI 3.x/Swagger 2.x; ≤2MB): resolve `$ref` local de parâmetros/path itens, deriva `matched_operations` `{path, method, operation_id, parameters(name,in,required,type,format)}`; descrições/exemplos/defaults/valores são descartados; `spec_sha256`/versão/título sanitizado. Limita paths/operations/params e falha fechado em inválido/oversize.
- **SBOM CycloneDX JSON** (`parse_cyclonedx`): allowlist `{name,version,type,purl}` (sem properties/descrições/hashes); prioriza por `name_match` (nome do componente em arquivo alterado), `changed_manifest` (lockfile/manifest compatível com o ecossistema do purl) e `listed`; bounds e dedupe. SBOM só prioriza/contextualiza, não amplia escopo de rede.
- **Mapeamento de rotas**: padrões Next.js (`app/api/**/route.*`, `pages/api/**`, `app/**/page.*`, `pages/**`) + `routes/`, `src/routes/`, `handlers/` e route hints; segmentos dinâmicos (`[id]`/`{id}`) normalizados para casar com OpenAPI e nunca sondados com placeholder (`skipped_by_policy`/`dynamic_path`). Correspondência conservadora OpenAPI↔arquivo por segmentos literais quando não há mapeamento direto.
- **Justificativa/cobertura**: `scope_justification` lista `{path, method, files, contracts, parameters}` (ex.: arquivo `app/claims/page.js` + contrato `openapi:GET /claims`); `coverage` mede `changed_endpoints`, `justified_routes`, `probed`, `skipped_by_policy`, `skipped_by_diff`, `unsupported_methods`, `coverage_ratio`, `probed_paths`.
- **Contexto mínimo LLM** (`artex.llm-source-context/v1`): apenas `changed_files`, `route_hints`, `prioritized_routes` (path/method/nomes de parâmetros/justificativa por arquivo/contrato) e `sbom_prioritized` (top componentes), com `privacy.source_code_included=false`, `raw_diff_included=false`, `openapi_descriptions_included=false`; `llm_context_chars` limitado a 6000 (trunca listas e marca `truncated`). Nunca inclui código-fonte, diff bruto, descrições/exemplos OpenAPI, properties SBOM ou segredos.

## 3. Scan, priorização e cobertura

- `POST /control/scans` aceita `diff_files` (legado), `diff_patch` (≤2MB; parseado sem persistir bruto) e `source_context` (validado/recomputado por allowlist). `request_hash` inclui hash do patch/contexto (idempotência); retest rejeita diff/source context.
- `build_probe_plan`:
  - **com diff/patch**: candidatos são rotas justificadas (`scope_justification`, GET/HEAD priorizados) + baseline probes; somente rotas alteradas/contratos passam pelo filtro `diff_mode`; probes baseline fora do diff ficam `skipped_by_diff`; rota fora da política fica `skipped_by_policy` (contexto nunca amplia escopo); diff vazio mantém 0 probes/exit 0.
  - **contract-only (OpenAPI sem diff)**: endpoints GET/HEAD do OpenAPI + baseline, sempre interseção com a política assinada.
  - **métodos não-GET/HEAD**: `skipped_by_policy`/`method_not_supported`; dinâmicos: `skipped_by_policy`/`dynamic_path`.
- `coverage` é incluída no resumo/relatório: ex. Harborline fixture com diff `app/claims/page.js` + OpenAPI `/claims` → `changed_files=2`, `mapped_paths=["/claims"]`, probe `/claims` ok, `/api/health` `skipped_by_diff`, `coverage=1/1 (1.0)`, justificativa arquivo+contrato+parâmetros `claim_id`/`limit`.
- Findings atuais permanecem (`artex/health-disclosure`, `artex/admin-exposure`); a issue mede cobertura/priorização sem inventar novos checks (H-02/H-03 e checks adicionais ficam em #24). O relatório/Markdown mostram `Source context` com justificativa e cobertura, sem código/segredos; execução registra digest/coverage sem conteúdo.

## 4. CLI/CI/Action

- `artex_cli.py scan`:
  - novos: `--diff-patch-file`, `--openapi-file`, `--sbom-file`, `--diff-base`, `--diff-head`, `--repo-dir`; parse local → envia apenas `source_context` (sem `diff_patch`/OpenAPI/SBOM bruto); `--diff-files-file` legado preservado.
  - entradas inválidas/oversize => exit 2/uso; arquivo/ref indisponível => exit 1; retest com contexto => erro de política (exit 4) do control.
- `ci_pipeline.py`: aceita `--diff-patch-file`, `--openapi-file`, `--sbom-file`, `--diff-base/--diff-head/--repo-dir`; grava `source-context.json` (llm_context mínimo) em `output-dir`, inclui em `artifacts.json` e no summary (`Source context`, `Scope justification`, `LLM context privacy`, cobertura).
- `ci_action.py`/`action.yml`: inputs `diff-patch-file`, `openapi-file`, `sbom-file`; outputs `source-context-file`, `source-context-routes`, `source-context-coverage`; repassa ao pipeline e mantém redaction/SARIF/artefatos. Templates GitLab/Jenkins aceitam `ARTEX_DIFF_PATCH_FILE`/`ARTEX_OPENAPI_FILE`/`ARTEX_SBOM_FILE` opcionais; `diff-base`/`--diff-base` já cobrem refs base/head.
- Contrato: OpenAPI `1.7.0` com `ScanRequest.diff_patch?`, `ScanRequest.source_context?` (`SourceContext`) e `ScanReport.source_context`; `diff_scope` existente preservado; `POST /control/scans` não muda permissões (`tasks:write`).

## 5. Privacidade, escopo e gateway

- Nenhum código-fonte/diff bruto/descrição/exemplo/propriedade SBOM entra em `source_context`, relatório, artefatos, logs ou `llm_context`; a fixture `examples/source-aware/pr.diff` contém `SOURCE_CODE_SENTINEL_22` e os testes/smoke verificam sua ausência.
- O scan determinístico não chama LLM; o contexto mínimo existe para consumo por agente/LLM via gateway governado (#21), onde redaction/roteamento/classificação garantem que dados confidenciais só vão para perfil local ou provedor aprovado. O control só recebe metadados allowlist e a política assinada continua autoritativa para probes (interseção estrita, sem ampliação).
- SBOM/OpenAPI/route hints não concedem novos paths/métodos: `scope_policy.evaluate_policy` decide cada probe; métodos não suportados/dinâmicos são pulados; findings/evidências continuam com redaction/hashes. Riscos/controles correspondentes: `R-20`/`AC-20` no [`threat model`](../security/threat-model.md).

## 6. Limitações e posicionamento

- **Complementa, não substitui, SAST/SCA/DAST:** o scan é determinístico (GET/HEAD, checks atuais); cobertura mede apenas endpoints priorizados/probados permitidos pela política, não qualidade semântica nem todas as vulnerabilidades.
- Mapeamento de rotas é best-effort: Next.js e rotas comuns + route hints + OpenAPI; apps customizados podem precisar de hints explícitos/route map ou OpenAPI completo; segmentos dinâmicos não são sondados com placeholders.
- OpenAPI JSON/YAML com `$ref` local limitado (sem validação completa de schemas, sem Swagger XML, sem exemplos/defaults); CycloneDX apenas JSON (sem XML/properties/descrições); SBOM não afeta rede; coverage_ratio inclui endpoints priorizados negados pela política (transparência; skipped_by_policy visível).
- Diff/patch/refs vêm do checkout confiável do caller; CI SaaS depende de permissões/rede/segredos do ambiente; `source_context` não é assinado (o control valida allowlist e a política assinada é a fronteira de escopo); falsa sensação de cobertura é mitigada por `limitations`, `coverage`, checks explícitos e documentação.

## 7. Testes

- `gw/tests/test_source_context.py`: parse diff/patch/route hints/bounds/binários, OpenAPI JSON/YAML/refs/Swagger/limites/descrições omitidas, CycloneDX priorização/allowlist/limites, build/validate/coverage/llm_context mínimo/truncado/privacidade, contract-only/dinâmico, git refs, gateway policy (confidencial local), CLI payload sem sentinelas, pipeline `source-context.json`/summary/artifacts.
- `gw/tests/test_scan_service.py`: source-aware prioriza `/claims` justificado com fixtures PR+OpenAPI+SBOM, cobertura 1/1, policy não ampliada (`/admin` skipped_by_policy), dynamic_path, empty diff, contract-only (2/3, skipped policy), raw `diff_patch`, retest rejeita, idempotência inclui contexto; report/Markdown sem `SOURCE_CODE_SENTINEL_22`.
- `scripts/ci_cli_smoke.py`: Harborline real + fixtures source-aware via CLI (`--diff-patch-file/--openapi-file/--sbom-file`) e pipeline; `source=ok` com `/claims` priorizado/justificado/coberto, `/api/health` skipped_by_diff, `source-context.json` mínimo, sem sentinelas/segredos no relatório/artifacts/logs do control.
- `gw/tests/test_ci_integration.py`, `test_engine_ci_templates.py`, contratos docs/OpenAPI `1.7.0` e demais suítes atualizados.
