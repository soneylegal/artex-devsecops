# ARTEX example repository (CI integration fixture)

Este diretório representa um repositório de exemplo com os templates das Issues #14–#16:

- `.github/workflows/artex-quick.yml` — quick scan em `pull_request`, diff-scoped, SARIF/summary/artefatos.
- `.github/workflows/artex-deep.yml` — deep scan em `schedule`/`workflow_dispatch`, escopo completo da política.
- `.gitlab-ci.yml` + `ci/gitlab/artex-scan.yml` — jobs `artex:quick` (MR) e `artex:deep` (schedule/web).
- `Jenkinsfile` — pipeline declarativo equivalente com credencial de service token e archive de artefatos.
- `app/api/health/route.js` — arquivo fixture cujo diff mapeia para `/api/health` (escopo seguro por diff).

O pipeline real compartilhado (`scripts/ci_pipeline.py`) é exercitado contra o alvo Harborline no smoke `scripts/ci_cli_smoke.py`; os templates são validados em `gw/tests/test_engine_ci_templates.py`. Configure no repositório/runner:

- `ARTEX_CONTROL_URL` (variável) — endpoint do control gateway acessível pelo runner.
- `ARTEX_CONTROL_TOKEN` (segredo/credencial, escopos `tasks:read`, `tasks:write`) — service token `artx_svc_...`; **nunca** chave de LLM.
- `ARTEX_TARGET_URL`/`ARTEX_TARGET` — origem http/https autorizada (sem credenciais/query/path).
- `ARTEX_POLICY`/`POLICY_PATH` — política `.artex-scope.yaml` assinada no repositório.
- `ARTEX_TOOL_REF` — SHA completo de 40 hex do commit do repositório da ferramenta (não use branch/tag móvel).
- `ARTEX_FAIL_ON`/`FAIL_ON` — gate de severidade (`low` default; `none` não reprova por achado).
- GitHub: permissões `contents: read` e `security-events: write`; repositório variable `ARTEX_TOOL_REF`; secret `ARTEX_CONTROL_TOKEN`.
- GitLab: `ARTEX_CONTROL_TOKEN` masked+protected; `GIT_DEPTH=0` no template; jobs quick só em `merge_request_event` e deep só em `schedule`/`web`.
