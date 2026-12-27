# Exemplos de CI (Issues #14, #15, #16 e #22)

Fluxo mínimo com service token `operator` (`tasks:read`, `tasks:write`) e política `.artex-scope.yaml` assinada por chave Ed25519 confiável configurada no control (`ARTEX_CONTROL_POLICY_TRUSTED_KEYS`/`_FILE`):

```bash
export ARTEX_CONTROL_URL=http://127.0.0.1:8787
export ARTEX_CONTROL_TOKEN=artx_svc_...   # segredo do CI; nunca versionar/imprimir

python3 scripts/artex_cli.py scan \
  --policy signed-policy.yaml \
  --target http://192.0.2.10:13000 \
  --mode quick \
  --output scan-report.json \
  --idempotency-key "$CI_PIPELINE_ID-$CI_JOB_ID"

python3 scripts/artex_cli.py report --scan-id "$SCAN_ID" --format markdown --output scan-report.md
python3 scripts/artex_cli.py retest --finding-id "$FINDING_ID" --policy signed-policy.yaml \
  --target http://192.0.2.10:13000 --output retest.json --fail-on none

# após verificação humana do finding e export do bundle:
python3 scripts/artex_cli.py verify --bundle bundle.zip --sha256 "$(sha256sum bundle.zip | cut -d' ' -f1)"
python3 scripts/artex_cli.py verify --policy signed-policy.yaml --trusted-keys trusted_keys.json \
  --target http://192.0.2.10:13000
```

Exit codes: `0` ok, `1` erro operacional/verificação, `2` uso, `3` achados conforme `--fail-on`, `4` política/escopo, `5` aprovação humana pendente. Veja [`docs/design/ci-cli-api.md`](../../docs/design/ci-cli-api.md) e [`docs/api/artex-control-v1.yaml`](../../docs/api/artex-control-v1.yaml). O relatório de exemplo está em [`scan-report.example.json`](scan-report.example.json) (dados fictícios, sem segredos).

## Templates de pipeline (Issue #16)

- GitHub: [`github/artex-quick.yml`](github/artex-quick.yml) (somente `pull_request`, mode quick diff-scoped, timeout 15 min) e [`github/artex-deep.yml`](github/artex-deep.yml) (somente `schedule`/`workflow_dispatch`, mode deep, timeout 45 min); usam a action composta na raiz [`action.yml`](../../action.yml), com SARIF/artefatos/summary e service token sem chave LLM.
- GitLab: [`../ci/gitlab/artex-scan.yml`](../../ci/gitlab/artex-scan.yml) + exemplo [`.gitlab-ci.yml`](gitlab/.gitlab-ci.yml) (jobs `artex:quick` em merge request e `artex:deep` em schedule/web).
- Jenkins: [`jenkins/Jenkinsfile`](jenkins/Jenkinsfile) (parâmetros quick/deep, credencial de service token, archive de artefatos e distinção gate de achados × erro operacional/política).
- Repositório de exemplo com todos os templates + fixture de diff: [`example-repo/`](example-repo/README.md).
- Source-aware (#22): inputs opcionais `diff-patch-file`, `openapi-file` e `sbom-file` (GitLab/Jenkins: `ARTEX_DIFF_PATCH_FILE`, `ARTEX_OPENAPI_FILE`, `ARTEX_SBOM_FILE`) priorizam rotas alteradas/contratos e geram `source-context.json` mínimo (sem código-fonte); veja [`examples/source-aware/`](../source-aware/README.md), [`docs/design/source-aware-context.md`](../../docs/design/source-aware-context.md) e [ADR-0019](../../docs/adr/0019-source-aware-context.md).
- Onboarding, permissões mínimas, escopo por diff e solução de problemas: [`docs/design/ci-integrations.md`](../../docs/design/ci-integrations.md) e [ADR-0013](../../docs/adr/0013-ci-integrations.md).
