# Integração CI — GitHub Action, GitLab CI e Jenkins

- **Issue:** [#16](https://github.com/soneylegal/artex-devsecops/issues/16)
- **ADR:** [ADR-0013](../adr/0013-ci-integrations.md)
- **CLI/contrato:** [`scripts/artex_cli.py`](../../scripts/artex_cli.py), [`docs/api/artex-control-v1.yaml`](../api/artex-control-v1.yaml), [`docs/design/ci-cli-api.md`](ci-cli-api.md)
- **Exports:** [`docs/design/exports-sarif-ocsf.md`](exports-sarif-ocsf.md)
- **Implementação:** `scripts/ci_pipeline.py`, `scripts/ci_action.py`, `scripts/ci_upload_sarif.py`, `action.yml`, `ci/gitlab/artex-scan.yml`, `requirements-cli.txt`, `examples/ci/`
- **Testes:** `gw/tests/test_ci_integration.py`, `gw/tests/test_engine_ci_templates.py`, `scripts/ci_cli_smoke.py`, `examples/ci/example-repo/`

## 1. Arquitetura

```text
GitHub PR/schedule · GitLab MR/schedule · Jenkins job
  └─ action.yml / ci/gitlab/artex-scan.yml / Jenkinsfile
       └─ scripts/ci_action.py (GitHub) ou scripts/ci_pipeline.py (todos)
            ├─ diff scope seguro (PR quick): git diff --name-only base...head → diff-files.txt
            └─ scripts/artex_cli.py scan --diff-files-file ... (token somente em ARTEX_CONTROL_TOKEN)
                 └─ control gateway (/control/scans) → runner proxy → runner/worker/egress → alvo autorizado
                 └─ artefatos: scan-report.json, findings.sarif, scan-report.md, egress.ocsf.jsonl, summary.md, artifacts.json
       └─ GitHub: GITHUB_STEP_SUMMARY, outputs, artifact upload, SARIF via REST Code Scanning
       └─ GitLab: job log summary + artifacts:always
       └─ Jenkins: log summary + archiveArtifacts + gate/erro distinção
```

O runner de CI **não** recebe chave LLM, não fala com o alvo diretamente e não monta Docker; apenas autentica no control com service token (`tasks:read`, `tasks:write`) e baixa artefatos redigidos. O gateway/control continua sendo a única fronteira de LLM/escopo/runner.

## 2. Escopo seguro por diff (PR quick)

- Em `pull_request` (ou `scope-from-diff=true`), o wrapper calcula `git diff --name-only <base>...HEAD` (base `origin/GITHUB_BASE_REF` no GitHub, `CI_MERGE_REQUEST_DIFF_BASE_SHA...CI_COMMIT_SHA` no GitLab, `DIFF_BASE...HEAD` no Jenkins). Se a base não estiver disponível, o job falha fechado (exit 4) em vez de rodar escopo completo.
- `--diff-files-file` envia `diff_files` ao `POST /control/scans`; o servidor valida caminhos relativos (sem `/`, `..`, `~`, controles; ≤2000), mapeia padrões Next.js:
  - `app/api/<rota>/route.*` / `pages/api/<rota>.*` → `/api/<rota>`
  - `app/<rota>/page.*` / `pages/<rota>.*` → `/<rota>`
  - arquivos fora dos padrões não mapeiam.
- O scan faz **interseção** entre probes candidatos permitidos pela política assinada (`quick`: `/api/health`; `deep`: `/api/health`, `/claims`, `/admin`) e os paths mapeados do diff; probes fora do diff ficam `skipped_by_diff`; diff nunca amplia escopo (política continua obrigatória e autoritativa). Sem match, o scan completa com `status=completed`, 0 probes, 0 achados, exit `0`, e `diff_scope.mapped_paths=[]`.
- O relatório/summary mostram `diff_scope` redigido (`enabled`, `changed_files_count`, `mapped_paths`, `skipped_by_diff`) sem listar conteúdo/segredos de arquivos. PR quick (`mode=quick`, `scope-from-diff=true`) nunca executa deep; deep só em `schedule`/`workflow_dispatch`/`web`/manual com `mode=deep` e `scope-from-diff=false`.

## 3. GitHub Action reutilizável (`action.yml`)

Uso em workflow do repositório caller (o exemplo completo está em [`examples/ci/github/`](../../examples/ci/github/)):

```yaml
permissions:
  contents: read
  security-events: write   # necessário apenas se upload-sarif=true; remova se false
steps:
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
    with: { fetch-depth: 0 }   # histórico completo para diff scope
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
    with:
      repository: soneylegal/artex-devsecops
      ref: ${{ vars.ARTEX_TOOL_REF }}   # SHA completo de 40 hex (validado)
      path: .artex-tool
  - uses: ./.artex-tool
    with:
      control-url: ${{ vars.ARTEX_CONTROL_URL }}
      token: ${{ secrets.ARTEX_CONTROL_TOKEN }}   # service token; nunca chave LLM
      policy: ${{ vars.ARTEX_POLICY || '.artex/signed-policy.yaml' }}
      target: ${{ vars.ARTEX_TARGET_URL }}
      mode: quick
      fail-on: ${{ vars.ARTEX_FAIL_ON || 'low' }}
      scope-from-diff: "true"
      upload-sarif: "true"
      artifact-name: artex-quick
```

Inputs principais:

| Input | Default | Descrição |
|---|---|---|
| `control-url` | — | URL do control gateway acessível pelo runner |
| `token` | — | Service token `artx_svc_...` (`tasks:read`,`tasks:write`) |
| `policy` | — | Política `.artex-scope.yaml` assinada no repo |
| `target` | — | Origem http/https autorizada (sem credenciais/query/path) |
| `mode` | `quick` | `quick` (PR) ou `deep` (schedule/manual) |
| `fail-on` | `low` | `none`/`info`/`low`/`medium`/`high`/`critical` |
| `scope-from-diff` | `auto` | `auto` = true em `pull_request`; true/false |
| `diff-base` | vazio | Override da base git (default `origin/GITHUB_BASE_REF`) |
| `diff-files-file` | vazio | Arquivo de caminhos alterados (testes/avançado; substitui git diff) |
| `diff-patch-file` | vazio | Unified diff/patch para metadados/rotas (parse local; sem código-fonte no control/LLM) |
| `openapi-file` | vazio | OpenAPI/Swagger JSON/YAML para derivar endpoints/parâmetros priorizados |
| `sbom-file` | vazio | CycloneDX JSON para priorizar componentes afetados |
| `upload-sarif` | `true` | Envia SARIF ao Code Scanning via REST (`github.token`; requer `security-events: write`) |
| `artifact-name` / `retention-days` / `output-dir` | `artex-scan` / `14` / `artex-results` | Artefatos/retensão/diretório |
| `idempotency-key` / `correlation-id` / `wait-seconds` | gerados / gerado / `120` | Idempotência/correlação/timeout |

Outputs: `scan-id`, `exit-code`, `status`, `findings-count`, `sarif-file`, `report-file`, `summary-file`, `source-context-file`, `source-context-routes`, `source-context-coverage`.
Etapas da action composta: setup Python pinado → instala `requirements-cli.txt` → `scripts/ci_action.py` (diff/git, scan, artefatos, `GITHUB_STEP_SUMMARY`, outputs) → upload SARIF REST (`ci_upload_sarif.py`, apenas se `sarif-available=true` e `upload-sarif=true`) → `actions/upload-artifact` pinado (report JSON, SARIF, Markdown, OCSF, summary, artifacts.json) → etapa final propaga o exit code. Falha de upload SARIF é tratada como operacional (exit 1) e não mascara achados.

Workflows de referência (copie para o repo caller):

- [`examples/ci/github/artex-quick.yml`](../../examples/ci/github/artex-quick.yml): gatilho **apenas `pull_request`**, `mode: quick`, `scope-from-diff: "true"`, timeout 15 min, permissões `contents: read` + `security-events: write`.
- [`examples/ci/github/artex-deep.yml`](../../examples/ci/github/artex-deep.yml): gatilhos **`schedule` e `workflow_dispatch`**, `mode: deep`, `scope-from-diff: "false"`, timeout 45 min.

Variáveis/segredos no GitHub: repositório variables `ARTEX_TOOL_REF` (SHA 40 hex completo), `ARTEX_CONTROL_URL`, `ARTEX_TARGET_URL`; opcionais `ARTEX_POLICY` (default `.artex/signed-policy.yaml`) e `ARTEX_FAIL_ON`; secret `ARTEX_CONTROL_TOKEN`. Não configure `DEEPSEEK_API_KEY`/`OPENAI_API_KEY` no repositório/runner.

## 4. GitLab CI (`ci/gitlab/artex-scan.yml`)

Copie [`ci/gitlab/artex-scan.yml`](../../ci/gitlab/artex-scan.yml) para o repositório do caller (exemplo em [`examples/ci/gitlab/.gitlab-ci.yml`](../../examples/ci/gitlab/.gitlab-ci.yml)) e configure CI/CD Variables:

- `ARTEX_CONTROL_URL`, `ARTEX_TARGET`, `ARTEX_POLICY` (default `.artex/signed-policy.yaml`), `ARTEX_TOOL_REF` (SHA 40 hex completo; protegida).
- `ARTEX_CONTROL_TOKEN` **masked + protected** (service token; nunca chave LLM).
- `GIT_DEPTH: "0"` já definido no template (histórico necessário para diff). O job instala `git` se ausente, clona a ferramenta no SHA fixado, instala `requirements-cli.txt` e executa `scripts/ci_pipeline.py`.
- Jobs: `artex:quick` (`rules: merge_request_event`, mode quick, diff-scoped via `CI_MERGE_REQUEST_DIFF_BASE_SHA...CI_COMMIT_SHA`, timeout 15 min); `artex:deep` (`rules: schedule` ou `web`, mode deep, escopo completo, timeout 45 min). Artefatos `artex-results/` sempre (`when: always`, 14 dias). Falta de base do MR/diff falha fechado com exit 4.

## 5. Jenkins (`examples/ci/jenkins/Jenkinsfile`)

Requisitos do agente: Python 3.10+, git, acesso de rede ao control/target e credencial Jenkins **Secret text** (ex. `artex-control-token`) com o service token. Parâmetros: `SCAN_MODE` (`quick|deep`), `SCOPE_FROM_DIFF`, `FAIL_ON_FINDINGS`, `FAIL_ON`, `ARTEX_CONTROL_URL`, `ARTEX_TARGET`, `POLICY_PATH`, `ARTEX_TOOL_REPO`, `ARTEX_TOOL_REF` (SHA 40 hex), `DIFF_BASE`, `TOKEN_CREDENTIALS_ID`.

O pipeline valida o SHA da ferramenta, clona no commit fixado, executa `ci_pipeline.py` com o token injetado por `withCredentials` (nunca em env global/argv), arquiva `artex-results/**` em `post { always }` e diferencia resultados:

| Exit | Significado | Jenkins (`FAIL_ON_FINDINGS` default true) |
|---|---|---|
| `0` | Sem achados >= `FAIL_ON`; operacional OK | Sucesso |
| `3` | Achados >= `FAIL_ON` (execução operacional OK) | Falha com mensagem de gate de achados; se `FAIL_ON_FINDINGS=false`, não reprova |
| `4` | Política/escopo inválido, alvo fora do escopo, kill switch/budget | Falha fail-closed (sempre, independente de `FAIL_ON_FINDINGS`) |
| `5` | Aprovação humana exigida pela política | Falha (requer decisão humana) |
| `1`/`2`/outro | Erro operacional/auth/transporte/uso/artefato | Falha (não é achado) |

## 6. Autenticação, segredos e permissões mínimas

- Método suportado: **service token** `artx_svc_...` com papel `operator` e escopos `tasks:read`/`tasks:write` (crie/rotacione/revogue com `scripts/control_plane_cli.py`). OIDC federation não está implementado no control nesta issue; quando existir, será um método adicional sem substituir o token de serviço.
- **Nunca** coloque chave de LLM no runner/repo/action; o gateway/control é o único detentor. Templates não definem `DEEPSEEK_API_KEY`/`OPENAI_API_KEY`.
- Token em GitHub secret, GitLab masked+protected, Jenkins credential; passado por ambiente (`ARTEX_CONTROL_TOKEN`), nunca em argv/echo/log/artefato; `ci_pipeline.py`/`ci_action.py`/`ci_upload_sarif.py` sanitizam erros/resumos e redigem padrões sensíveis.
- GitHub: `contents: read` + `security-events: write` (este último só necessário com `upload-sarif: true`); `github.token` é usado apenas no upload REST do SARIF. GitLab/Jenkins: permissões do runner/agente limitadas ao necessário (rede ao control/alvo, git, Python).
- Artefatos são redigidos (report JSON/SARIF/Markdown/OCSF/summary/artifacts.json), sem request/response bruto, headers, cookies, query ou token; `artex-results/` e `.artex-tool/` são ignorados no Git do nosso repo.

## 7. Timeouts, budgets e falha fechada

- Orçamento do scan: `spec.limits.budgets` da política assinada (tokens/turnos/custo/tempo) é configurado no `BudgetStore` pelo control; kill switch/budget/runner proxy podem negar a execução (exit 4/5/1, fail-closed).
- Timeouts: quick 15 min / deep 45 min nos templates; `--wait-seconds` (default 120) no CLI; timeout total do job limita o runner. O pipeline gera resumo/artefatos mesmo em falha operacional/política quando possível.
- PR quick nunca roda deep por padrão; deep só schedule/manual. `fail-on none` é opt-in explícito para não reprovar por achado.

## 8. Testes e repositório de exemplo

- `examples/ci/example-repo/`: repositório fixture com workflows GitHub quick/deep, `.gitlab-ci.yml` + `ci/gitlab/artex-scan.yml`, `Jenkinsfile` e `app/api/health/route.js` (path que mapeia para `/api/health` no diff scope). Os arquivos são cópias verificadas dos templates canônicos.
- `gw/tests/test_ci_integration.py`: pipeline (artefatos, resumo/redaction, exit codes 0/1/3/4, token nunca em argv/stdout), action (diff git, outputs/step summary, fail-closed por inputs ausentes), upload SARIF REST (payload/token redigido/erros).
- `gw/tests/test_engine_ci_templates.py`: valida YAML/estrutura/pins/permissões/triggers dos templates GitHub/GitLab/Jenkins, proibição de chaves LLM, exemplo de repo e diff fixture.
- `gw/tests/test_scan_service.py`: interseção diff→probes, `skipped_by_diff`, diff sem match (0 probes/exit 0), rejeição de path inválido, diff nunca amplia política.
- `scripts/ci_cli_smoke.py` (Harborline real): diff-scoped deep scan só atinge `/api/health` e não `/claims`/`/admin`; diff sem match completa sem probes; `ci_pipeline.py` quick gera artefatos/SARIF/summary redigidos e exit 3; `ci_action.py` gera outputs/`GITHUB_STEP_SUMMARY`/SARIF/artifacts sem vazamentos; upload SARIF REST é testado com mock; bloco source-aware (#22) com fixtures `examples/source-aware` valida `/claims` priorizado/justificado/coberto, `source-context.json` mínimo, `source=ok` e ausência de `SOURCE_CODE_SENTINEL_22`/segredos.
- Limitações: execução real em GitHub/GitLab/Jenkins SaaS depende do ambiente do caller (control acessível, secrets, política assinada, alvo autorizado); o CI do repositório valida templates estaticamente e exercita o pipeline/action compartilhados contra Harborline. OIDC não implementado; mapeamento diff cobre Next.js App/Pages Router + rotas comuns/route hints + OpenAPI, com priorização/justificativa/coverage e `source-context.json` mínimo (source-aware #22; complementa, não substitui, SAST/SCA).

## 9. Onboarding rápido

1. **Publique a política assinada** em `.artex/signed-policy.yaml` no repo (chave privada fora do CI; chaves públicas confiáveis no control em `ARTEX_CONTROL_POLICY_TRUSTED_KEYS`/`_FILE`) e defina target/URL de origem autorizados.
2. **Crie o service token** `operator` com escopos `tasks:read`/`tasks:write` e guarde no secret/variável do CI.
3. **Fixe o SHA da ferramenta** (`ARTEX_TOOL_REF` = commit completo de 40 hex deste repositório) e copie o template do seu CI (`examples/ci/github/*`, `ci/gitlab/artex-scan.yml`, `Jenkinsfile`).
4. **Configure permissões mínimas** (`contents: read`, `security-events: write` no GitHub; masked+protected no GitLab; credencial Secret text no Jenkins) e rode um PR de teste alterando `app/api/health/route.js` para validar o diff scope/artefatos; depois agende/execute `deep` manualmente.
