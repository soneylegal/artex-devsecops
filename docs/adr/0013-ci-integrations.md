# ADR-0013 — Integração CI: GitHub Action, templates GitLab CI e Jenkins

- **Status:** Aceito
- **Data:** 2026-12-22
- **Decisores:** soneylegal
- **Relacionados:** [ADR-0011](0011-ci-cli-api-contract.md), [ADR-0012](0012-sarif-ocsf-export.md), [`docs/design/ci-integrations.md`](../design/ci-integrations.md), [`examples/ci/`](../../examples/ci/), [Issue #16](https://github.com/soneylegal/artex-devsecops/issues/16), [#17](https://github.com/soneylegal/artex-devsecops/issues/17), [#19](https://github.com/soneylegal/artex-devsecops/issues/19)

## Contexto

O BaaRai não tem gatilho de CI nem integração nativa com GitHub/GitLab/Jenkins. As Issues #14/#15 entregaram CLI não interativa (`scripts/artex_cli.py`), contrato OpenAPI v1, scan determinístico via control/runner/worker/egress, export SARIF 2.1.0/OCSF 1.10 e exit codes estáveis. Falta empacotar isso em integrações de referência usáveis em pipelines reais: quick scan em PR com escopo seguro por diff, deep scan agendado/manual, autenticação por service token (sem chave LLM no runner), orçamentos/timeouts, artefatos/SARIF/summary e comportamento inequívoco entre achado (gate) e falha operacional/política.

Restrições: manter autenticação/escopo no control plane (não expor chave LLM nem Docker ao runner de CI), preservar #5–#15, templates pinados, sem segredos em logs/artefatos, e validar os templates sem depender de SaaS externo no CI do repositório.

## Decisão

1. **Runner compartilhado `scripts/ci_pipeline.py`** usado por todas as integrações:
   - Executa `artex_cli.py scan` com token apenas em ambiente (`ARTEX_CONTROL_TOKEN`; nunca em argv/log), gera `scan-report.json`, `findings.sarif`, `scan-report.md`, `egress.ocsf.jsonl` (quando há ledger), `summary.md` e `artifacts.json`, com redaction/sanitização de erros e resumo Markdown sem segredos/body bruto.
   - Preserva exit codes #14: `0` ok, `1` operacional/artefato, `2` uso, `3` achados >= `--fail-on`, `4` política/escopo fail-closed, `5` aprovação humana pendente. `3` é gate de achados (execução operacional OK); `1/4/5` falham o pipeline independentemente de `--fail-on`.
   - `--fail-on none` transforma achados em sucesso operacional; padrão `low` reprova achados low+.
2. **GitHub Action composta reutilizável (`action.yml`)**:
   - Inputs: `control-url`, `token` (service token), `policy`, `target`, `mode` (default quick), `fail-on` (low), `scope-from-diff` (`auto` = true em pull_request; true/false), `diff-base`, `diff-files-file`, `upload-sarif`, `artifact-name`, `retention-days`, `output-dir`, idempotência/correlação/wait.
   - Usa `scripts/ci_action.py`: em PR/`scope-from-diff=true`, calcula `git diff --name-only base...HEAD` (fail-closed se base indisponível) e envia `diff_files` ao scan; escreve resumo no `GITHUB_STEP_SUMMARY` e outputs (`scan-id`, `exit-code`, `status`, `findings-count`, `sarif-file`, `report-file`, `summary-file`, `diff-scope`); publica artefatos via `actions/upload-artifact` pinado; envia SARIF ao Code Scanning via REST (`scripts/ci_upload_sarif.py`, `github.token`, permissão `security-events: write`) quando `upload-sarif=true`; etapa final propaga o exit code (achado vs operacional/política/upload).
   - Workflows de referência: `examples/ci/github/artex-quick.yml` só `pull_request` (mode quick, diff-scoped, timeout 15 min, permissões mínimas `contents: read` + `security-events: write`), `examples/ci/github/artex-deep.yml` só `schedule`/`workflow_dispatch` (mode deep, escopo completo, timeout 45 min). Ferramenta fixada por SHA completo (`vars.ARTEX_TOOL_REF` validado como 40 hex); token em `secrets.ARTEX_CONTROL_TOKEN`; sem chave LLM.
3. **GitLab CI template (`ci/gitlab/artex-scan.yml` + exemplo `.gitlab-ci.yml`)**:
   - `artex:quick` só em `merge_request_event` (mode quick, diff-scoped via `CI_MERGE_REQUEST_DIFF_BASE_SHA...CI_COMMIT_SHA`, fail-closed se base ausente, timeout 15 min); `artex:deep` só em `schedule`/`web` (mode deep, escopo completo, timeout 45 min).
   - Imagem Python pinada por digest, `GIT_DEPTH=0`, checkout da ferramenta por SHA completo, dependências via `requirements-cli.txt`, token em variável masked+protected, artefatos `artex-results/` sempre, sem chave LLM; mesma semântica de exit codes do runner compartilhado.
4. **Jenkinsfile de referência (`examples/ci/jenkins/Jenkinsfile`)**:
   - Pipeline declarativo com parâmetros `SCAN_MODE` (`quick|deep`), `SCOPE_FROM_DIFF`, `FAIL_ON_FINDINGS`, `FAIL_ON`, URL/target/policy/tool ref/diff base/credentials ID; token via `withCredentials(string(credentialsId..., variable:'ARTEX_CONTROL_TOKEN'))`; timeout 45 min; checkout da ferramenta por SHA; chama `ci_pipeline.py`; arquiva `artex-results/**` em `post { always }`.
   - Distinção explícita: exit 3 com `FAIL_ON_FINDINGS=true` falha com mensagem de gate de achados; `false` não reprova; exit 4 política/escopo fail-closed; exit 5 aprovação humana; exit 1/2/outros erro operacional/uso (não é achado).
5. **Escopo seguro por diff (`diff_files`)**:
   - `POST /control/scans` aceita `diff_files` (≤2000 caminhos relativos, sem absoluto/`..`/controle; `OpenAPI` atualizado). O servidor mapeia padrões Next.js (`app/api/**/route.*`, `app/**/page.*`, `pages/api/**`, `pages/**`) para paths URL, faz interseção com probes permitidos pela política assinada e marca os demais `skipped_by_diff`. Diff **nunca amplia** escopo; alvo fora da política continua erro; sem match o scan completa com 0 probes/0 achados/exit 0. `diff_scope` redigido (contagem/mapped paths, sem nomes de arquivo) aparece no relatório/summary.
   - PR quick nunca executa deep por padrão (workflows separados, `mode: quick`, `scope-from-diff: true`); deep só schedule/manual.
6. **Autenticação/segredos/permissões:** service token `operator` com escopos `tasks:read`/`tasks:write` é o método suportado (OIDC federation não é implementado nesta issue; documentado como evolução). A chave LLM permanece somente no gateway/control; nenhum template define chave de LLM; token só em secret/variável masked/protected, sempre passado por ambiente, nunca ecoado/logado/artefatado; resumos/artefatos passam por redaction. GitHub: permissões mínimas `contents: read` + `security-events: write` (somente quando upload SARIF); GitLab: variável masked+protected; Jenkins: credencial Secret text.
7. **Orçamentos/timeouts:** orçamento do scan vem de `spec.limits.budgets` na política assinada (aplicado pelo control/`BudgetStore`); templates impõem timeout de job (15 min quick / 45 min deep) e o runner CLI `--wait-seconds`; falha de budget/kill switch/runner é exit 4/1 fail-closed, nunca sucesso silencioso.
8. **Validação:** `gw/tests/test_ci_integration.py` (pipeline/action/upload SARIF/diff scope/redaction/exit codes), `gw/tests/test_engine_ci_templates.py` (YAML/shell/Jenkins/GitHub templates, pins, permissões, triggers, no LLM keys, example-repo), `gw/tests/test_scan_service.py` (diff scope), `scripts/ci_cli_smoke.py` (Harborline real: diff-scoped scan não toca probes fora do diff, pipeline quick exit 3 com artefatos/SARIF/summary redigidos, action driver com outputs/step summary/diff count, sem vazamentos).

## Alternativas consideradas

- **Action chamando o painel diretamente ou embutindo chave LLM:** rejeitado; quebra trust boundary do gateway/control e expõe segredo no runner.
- **Quick em PR rodando deep ou escopo completo:** rejeitado por custo/ruído e pelo critério de aceite; quick é diff-scoped e deep só agendado/manual.
- **Action publicando SARIF com `github/codeql-action/upload-sarif`:** evitado para não adicionar mais uma dependência de terceiros; usamos a API REST oficial do Code Scanning com `github.token` e permissão mínima. O uso do CodeQL Action continua documentado como alternativa.
- **Templates GitLab/Jenkins com lógica própria divergente:** rejeitado; todos usam `scripts/ci_pipeline.py` e o mesmo CLI/contrato.
- **Diff gerando política nova/assinada:** rejeitado; diff só restringe os probes dentro da política assinada (não amplia escopo e não exige chave privada no CI).
- **OIDC agora:** adiado; o critério aceita token de serviço e OIDC exigiria JWKS/issuer/audience trust no control (evolução futura/#25).

## Consequências e limitações

- Templates GitHub/GitLab/Jenkins são referências operacionais; o pipeline compartilhado e o driver da Action são exercitados contra Harborline real no CI. A execução real em GitHub/GitLab/Jenkins depende do ambiente do caller (control acessível, secret/variável configurada, política assinada no repo, alvo autorizado) e não é executada como SaaS neste repositório.
- Mapeamento diff→path cobre padrões Next.js App/Pages Router; arquivos fora desses padrões resultam em `skipped_by_diff` (sem probes) até o contexto source-aware da #22. Diff nunca amplia escopo.
- OIDC não implementado (service token é o método suportado); rotação/expiração de tokens via `control_plane_cli.py`; tokens não devem ir para logs/artefatos.
- O scan continua determinístico/sem LLM (#14); dedup/baseline/lifecycle (#17), benchmark Harborline (#19), observabilidade (#20) e gateway governado (#21) ficam para as próximas issues.
