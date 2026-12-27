# Source-aware context fixtures (#22)

Fixtures pequenas para exercitar o fluxo source-aware do CLI/CI/control sem repositório real:

- `example-app/`: app Next.js fictício com rotas `/api/health`, `/claims` e `/quotes/[id]`.
- `openapi.yaml`: contrato OpenAPI 3.0.3 de exemplo (endpoints/parâmetros; descrições/exemplos não são copiados para o contexto).
- `sbom.cdx.json`: CycloneDX JSON de exemplo para priorização de componentes (properties/descrições não são copiadas).
- `pr.diff`: patch de exemplo alterando `app/claims/page.js` e `package-lock.json`; contém a sentinela `SOURCE_CODE_SENTINEL_22` para provar que código-fonte não sai no contexto/relatório/LLM.

Uso local (sem Docker):

```bash
python3 scripts/artex_cli.py scan --policy signed-policy.yaml --target http://192.0.2.10:13000 \
  --mode quick --fail-on none --diff-patch-file examples/source-aware/pr.diff \
  --openapi-file examples/source-aware/openapi.yaml --sbom-file examples/source-aware/sbom.cdx.json \
  --output scan-report.json
```

O `ci_pipeline.py` grava o contexto mínimo como `source-context.json` (artefato LLM-safe) e o scan report inclui `source_context` com justificativa/cobertura. O scan continua limitado à política assinada: o contexto prioriza rotas alteradas/contratos, nunca amplia escopo. O contexto mínimo para LLM (`artex.llm-source-context/v1`) contém apenas metadados (arquivos/rotas/parâmetros justificados e componentes SBOM priorizados), sem código-fonte, diff bruto, descrições/exemplos OpenAPI ou propriedades de SBOM. Isso complementa, mas não substitui, SAST/SCA/DAST.
