# ADR-0019 — Contexto source-aware: diff de PR, OpenAPI/Swagger e SBOM

- **Status:** Aceito (Issue [#22](https://github.com/soneylegal/artex-devsecops/issues/22), 2026-12-24)
- **Relacionados:** [ADR-0011](0011-ci-cli-api-contract.md), [ADR-0013](0013-ci-integrations.md), [ADR-0018](0018-governed-model-gateway.md), [`docs/design/source-aware-context.md`](../design/source-aware-context.md), [`docs/security/threat-model.md`](../security/threat-model.md), [#14](https://github.com/soneylegal/artex-devsecops/issues/14), [#16](https://github.com/soneylegal/artex-devsecops/issues/16), [#21](https://github.com/soneylegal/artex-devsecops/issues/21), [#22](https://github.com/soneylegal/artex-devsecops/issues/22)

## Contexto

O fluxo de PR/diff do BaaRai era apenas um desenho (`docs/ai-pr-review-technology.md`). Nosso CI já enviava `diff_files` e mapeava padrões Next.js para `/api/health`, mas não havia ingestão de patch/refs, OpenAPI/Swagger ou SBOM, nem registro explícito de quais arquivos/contratos justificaram o escopo ou medição da cobertura de endpoints alterados. Também era necessário garantir que nenhum código-fonte saísse para o LLM/provedor e que o contexto não ampliasse o escopo assinado.

## Decisão

1. **Módulo `gw/gateway/source_context.py`** (`artex.source-context/v1` e `artex.llm-source-context/v1`):
   - `parse_unified_diff` (≤2MB/2000 arquivos): extrai apenas metadados normalizados (arquivos alterados, contagens added/removed, `patch_sha256`, route hints de linhas adicionadas via regex allowlist); nunca persiste linhas/conteúdo bruto no contexto, relatório ou LLM. Binários são contados sem conteúdo; inválido/oversize falha fechado.
   - `parse_openapi` (JSON/YAML; OpenAPI 3.x/Swagger 2.x; ≤2MB, ≤1000 paths/5000 operations/params): resolve `$ref` local de parâmetros/path itens e deriva operations `{path,method,operation_id,parameters(name,in,required,type,format)}`; descrições/exemplos/defaults/valores são descartados para não vazar segredos; inválido/oversize falha fechado.
   - `parse_cyclonedx` (JSON CycloneDX; bounds): extrai apenas `{name,version,type,purl}` sem properties/descrições/hashes e prioriza componentes por `name_match`/`changed_manifest`/`listed`; SBOM contextualiza prioridade, nunca amplia escopo de rede.
   - `build_source_context`: normaliza/mescla diff/patch/refs, OpenAPI/Swagger e SBOM; mapeia arquivos Next.js/rotas + route hints + OpenAPI para `mapped_paths`/`prioritized_routes`/`scope_justification` `{path,method,files,contracts,parameters}`; calcula `coverage` (`changed_endpoints`, `probed`, `skipped_by_policy`, `skipped_by_diff`, `unsupported_methods`, `coverage_ratio`, `probed_paths`); gera `llm_context` mínimo (metadados/rotas/params/componentes, ≤6000 chars, `privacy.source_code_included=false`, `raw_diff_included=false`, `openapi_descriptions_included=false`).
   - `validate_source_context` aplica allowlist/recomputação no control (nunca confia em campos arbitrários); `collect_git_diff` deriva refs base/head localmente no CLI/CI (nada de conteúdo vai ao control).
2. **Integração no scan/control** (`gw/gateway/scan_service.py`, `POST /control/scans`):
   - Aceita `diff_files`, `diff_patch` (≤2MB; parseado sem persistir bruto) e `source_context` validado; `request_hash` inclui hash do patch/contexto para idempotência; retest continua rejeitando diff/source context.
   - `build_probe_plan` prioriza rotas alteradas/contratos OpenAPI GET/HEAD com interseção estrita com a política assinada (nunca amplia escopo; rota fora da política = `skipped_by_policy`; dinâmica = `dynamic_path`; método não-GET/HEAD = `method_not_supported`). Diff vazio mantém 0 probes/exit 0; OpenAPI sem diff opera em modo contract-only; baseline probes fora do diff ficam `skipped_by_diff`.
   - `source_context` (justificativa/cobertura/`llm_context`/privacidade) entra no summary/report e no Markdown; registro de execução guarda digest/coverage/contagem, sem conteúdo; findings existentes permanecem (H-01/health e admin), sem inventar findings.
3. **CLI/CI**:
   - `artex_cli.py` ganha `--diff-patch-file`, `--openapi-file`, `--sbom-file`, `--diff-base`, `--diff-head`, `--repo-dir`; parseia localmente e envia apenas `source_context` mínimo (nunca patch/OpenAPI/SBOM bruto); `--diff-files-file` legado preservado.
   - `ci_pipeline.py` grava `source-context.json` (llm_context mínimo) e inclui em `artifacts.json`/summary; `ci_action.py`/`action.yml` aceitam `diff-patch-file`, `openapi-file`, `sbom-file` e expõem `source-context-file`, `source-context-routes`, `source-context-coverage`; templates GitLab/Jenkins aceitam `ARTEX_DIFF_PATCH_FILE`/`ARTEX_OPENAPI_FILE`/`ARTEX_SBOM_FILE` opcionais.
4. **Privacidade/LLM**: o scan determinístico não chama LLM; o `llm_context` é apenas metadados mínimos e qualquer chamada a LLM continua passando pelo gateway governado (#21), com redaction/roteamento/classificação (dados sensíveis só local ou provedor aprovado). Nenhum código-fonte, diff bruto, descrição/exemplo OpenAPI ou propriedade SBOM entra no contexto/relatório.
5. **Contrato/docs/testes**: OpenAPI `1.6.0` adiciona `ScanRequest.diff_patch`/`source_context` e `SourceContext` em `ScanReport`; ADR-0019/design; fixtures `examples/source-aware/`; testes unitários/CLI/pipeline/scan/action e smoke real Harborline (`source=ok`) com fixture PR+OpenAPI+SBOM e sentinela `SOURCE_CODE_SENTINEL_22`.

## Alternativas consideradas

- **Enviar o patch/repositório inteiro ao control/LLM:** rejeitado por privacidade e custo; CLI/CI parseia localmente e o control só recebe metadados allowlist; o LLM recebe apenas contexto mínimo sem código-fonte.
- **Usar OpenAPI/diff para ampliar probes fora da política:** rejeitado; a política assinada continua autoritativa e a interseção é estrita; contexto apenas prioriza/explica o escopo.
- **Criar novos findings genéricos para qualquer rota alterada:** rejeitado nesta issue; cobertura mede endpoints priorizados/probados e os checks determinísticos atuais permanecem explícitos (sem falsa sensação de cobertura).
- **Usar diff bruto para mapear rotas apenas por nomes de arquivo:** insuficiente para apps fora do padrão Next.js; combinamos route hints do patch, OpenAPI/Swagger e correspondência conservadora de segmentos, com limitações documentadas.

## Consequências

- Positivas: quick scan prioriza rotas alteradas e registra arquivos/contratos/parâmetros que justificaram o escopo; cobertura de endpoints alterados mensurável; nenhum código-fonte sai para provedor/LLM; CLI/CI/action/pipeline integrados; privacidade e policy fail-closed; testes reais com Harborline e fixture de PR/OpenAPI/SBOM.
- Riscos/limitações: complementa, mas **não substitui**, SAST/SCA/DAST; cobertura restrita a probes determinísticos GET/HEAD permitidos pela política e aos checks implementados (H-02/H-03/outros checks em #24); mapeamento de rotas é best-effort (Next.js/rotas comuns + OpenAPI/route hints; apps customizados podem exigir hints ou contrato); OpenAPI JSON/YAML com `$ref` local limitado (sem validação completa de schemas/exemplos, sem Swagger XML); CycloneDX JSON apenas (sem XML/properties); SBOM não altera escopo de rede; diff/patch/env de CI continuam confiáveis no caller; coverage não mede qualidade semântica dos testes.

## Licença e reversão

Sem dependências/licenças novas (stdlib + PyYAML já usados). Reversão: remover `diff_patch`/`source_context` do payload/CLI/action retorna ao diff_files legado; o campo `source_context` é opcional e o relatório continua compatível com `diff_scope`; nenhum dado bruto é persistido para migração.
