# CI — checks locais e do GitHub Actions

O workflow [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) roda em `push` para `main`, em todo `pull_request`, e também em `workflow_dispatch` e `schedule` semanal para o job `harborline-benchmark` (benchmark golden, #19). Os quatro jobs de push/PR também são os checks exigidos na branch `main`:

| Job | O que valida |
|---|---|
| `gateway-tests` | Testes unitários/integração do gateway e da política de escopo (`unittest`, dependências de `requirements-dev.txt`) |
| `compose-and-secrets` | Sintaxe Python/shell, guarda de arquivos secretos, `docker compose config` (legado, `elastic` e engine) e gitleaks |
| `target-smoke` | Build da imagem do alvo Harborline e verificação do endpoint `/api/health` |
| `runner-sandbox-integration` | Runner real BaaRai v0.7.2 + worker/egress customizados (token/auth, política assinada, egress, metadata, ledger tamper-evident/cleanup), painel/Postgres reais para auth/sessões/segredos/rotação, control plane real (RBAC, service tokens, auditoria), aprovações por risco/política determinística/kill switch (runner proxy real + egress state), budgets/limites (alertas 50/80/100, concorrência/retry, wall-clock/restart, hard stop no runner/egress) evidências/bundle reproduzível com verificador offline (redaction, versionamento, tamper/faltante/pin, GC/retenção) backup cifrado/restore limpo/retensão (chaves separadas, tamper/chave errada/rotação, login/segredo/evidência/bundle pós-restore, purge) CLI/OpenAPI não interativa (scan/retest/report/verify reais contra Harborline, idempotência/correlação, exit codes, política/escopo, bundle verify) export SARIF 2.1.0/OCSF 1.10 (schemas oficiais/perfil, fingerprints estáveis, correlação com ledgers, redaction) integração CI (#16: diff-scoped quick, pipeline/action compartilhados, templates GitHub/GitLab/Jenkins validados) e ciclo de vida do achado (#17: fingerprint canônico/dedup cross-scan, baseline por projeto, reteste por receita `fixed`/`still_reproducible`/`cannot_confirm`, transições/risco aceito, SARIF `v2` canônico) |

Os jobs usam apenas valores fictícios e temporários; nenhuma chave real é necessária. Actions de terceiros são fixadas por SHA completo e o token do workflow tem permissão somente de leitura (`contents: read`).

## Rodando localmente

### 1. Testes do gateway e da política de escopo

Requer Python 3.10+ (o CI usa 3.12). Instale as dependências de teste pinadas (sem Docker; a instalação do pip precisa de rede):

```bash
python3 -m pip install --requirement requirements-dev.txt
PYTHONPATH=gw python3 -m unittest discover -s gw/tests -v
```

Os testes cobrem allowlist/negação do proxy, parsing de headers e `CONNECT`, limites de corpo, health check, proxy de modelos, streaming SSE, uso de tokens, body limit do gateway e ausência de chave, redaction de URL/segredos no proxy web e no gateway LLM, a política de escopo (JSON Schema, normalização IDNA/IP, deny precedendo allow, NAT64/metadata, validade/janela e assinatura Ed25519 com chaves efêmeras), o ledger de auditoria tamper-evident (`test_audit_ledger.py`, agora também com eventos de controle `control_plane_decision`/`auth_event`/`token_event` e `action_hash`), a política de RBAC/rotas v0.7.2 (`test_control_policy.py`: 307 rotas classificadas, matriz de papéis/escopos, default deny, tokens), a política determinística de risco/aprovações/kill switch (`test_approval_policy.py`, `test_egress_proxy.py`), budgets/limites (`test_budget_policy.py`: parsing, custo estimado, percentuais 50/80/100), evidências/bundle/verificador offline (`test_evidence_bundle.py`: redaction, hash chain, tamper/faltante/extra, pin, exit codes) e os contratos do stack (`test_engine_auth_contract.py`, `test_engine_control_contract.py`, `test_engine_approval_contract.py`, `test_engine_budget_contract.py`, `test_engine_evidence_contract.py`, `test_engine_backup_contract.py`, `test_engine_ci_contract.py`, `test_export_formats.py`, `test_engine_export_contract.py`, `test_ci_integration.py`, `test_engine_ci_templates.py`: chaves 0700/0600, sem senha/segredo inline, `ARTEX_TRUSTED_PROXIES`, serviço control/read-only/runner proxy/portas/keys ro/DAC_OVERRIDE, scripts CLI/smoke, backup/restore/retensão, OpenAPI/CLI/scan, docs/CI). Os testes de backup/restore/retensão incluem `test_backup_engine.py` (criptografia/Manifest MAC/tar seguro/restore/prune) e `test_retention_engine.py` (dry-run/apply/ledger/relatório); os de CI incluem `test_scan_service.py` (política/assinatura/plano/findings/gate/exit codes/idempotência/retest/relatório/CLI) e validam o OpenAPI com `openapi-spec-validator`. O job de integração executa também `scripts/backup_restore_smoke.py` e `scripts/ci_cli_smoke.py` (Harborline real, service token, `artex_cli.py`, exports SARIF/OCSF validados e correlacionados aos ledgers, diff-scoped scan, `ci_pipeline.py`/`ci_action.py` com artefatos/summary redigidos). Templates GitHub/GitLab/Jenkins e exemplo de repositório ficam em `examples/ci/`/`ci/gitlab/` com onboarding em [`docs/design/ci-integrations.md`](design/ci-integrations.md) (#16). O benchmark golden do Harborline (#19) tem manifesto/oráculo em `benchmark/harborline/`, harness `scripts/harborline_benchmark.py`, smoke isolado `scripts/benchmark_smoke.py` e testes `gw/tests/test_benchmark.py` (manifesto/schema/revisão sem segredos reais, escopo lab-only, orçamento fixo, oráculo HTTP real e drift, avaliação de recall/precisão/FP/cobertura/evidência/reprodutibilidade/tokens/custo/baseline, gate/exit codes); o job manual/agendado `harborline-benchmark` roda 3 repetições reais contra o Harborline em stack descartável e publica `benchmark-results/report.json`/`report.md` + baseline inicial (H-01 detectado, H-02/H-03 alvos futuros, 0 FP/0 tokens). O ciclo de vida do achado é coberto por `gw/tests/test_finding_lifecycle.py` (fingerprint/versionamento/normalização, baseline, transições/risco/expiração, dedup entre runs, retest still/fixed/cannot_confirm, preservação de evidência, gate com risco) e pelo `scripts/ci_cli_smoke.py` real (baseline, dedup cross-scan em Postgres, retest por receita, transição fixa sem/com evidência, reabertura, risco aceito/revogação, RBAC 403, SARIF `v2` igual ao canônico) (#17). Notificações/issues são cobertos por `gw/tests/test_notifications.py` (criptografia/máscara/SSRF/escaping/outbox/retry/rate-limit/dead-letter/issue sync/idempotência/sweep/hooks) e pelo `scripts/ci_cli_smoke.py` real com `scripts/notify_mock_server.py` (5 canais+2 integrações, DB `enc:v1:` sem plaintext, API mascarada, dispatch/retry flaky, payloads escapados sem segredos, issues sem duplicata/fechadas/reabertas, refresh externo não fecha finding) (#18). Observabilidade/custo (#20) é validada por `gw/tests/test_observability.py` (registry/Prometheus/labels/segredos, gateway metrics, alertas, egress delta, tracing OTLP/sanitização, ledger/CLI usage) e por `scripts/ci_cli_smoke.py` real (`/control/metrics` auditor/operator 403, labels sem scan id/segredos, scans/worker/egress/outbox, uso LLM+scan reproduzível `tokens=1050/cost_micros=1050`, `usage/summary|daily`, alertas/metrics de budget hard stop). O gateway de modelos governado (#21) é coberto por `gw/tests/test_model_governance.py` (redaction/corpus/allowlist, perfis/política/roteamento/sensíveis, health/failover, rotação de chave, service tokens/revogação, budget hard stop, ledger/control usage, métricas/log/decisão sem conteúdo sensível, contrato docs/OpenAPI 1.5.0) e pelo `ci_cli_smoke.py` real (`gateway=ok`: provedores fake remoto/local, confidencial→local redigido, failover 503→local, 429 budget, 401 token inválido, `/gateway/health`/`/metrics` seguros, `POST /control/gateway/usage` idempotente, ledger/metrics `source=gateway` reproduzíveis). Contexto source-aware (#22) é coberto por `gw/tests/test_source_context.py`, `gw/tests/test_scan_service.py` (diff/OpenAPI/SBOM, priorização/justificativa/coverage, contract-only, política não ampliada, `llm_context` sem código-fonte/sentinelas, CLI/pipeline) e pelo `ci_cli_smoke.py` real (`source=ok`: Harborline + fixtures `examples/source-aware`, `/claims` priorizado/justificado/coberto, `source-context.json` mínimo, sem `SOURCE_CODE_SENTINEL_22`/segredos em report/artifacts/logs). Taxonomia/risco (#23) é coberto por `gw/tests/test_risk_taxonomy.py` (catálogo/versões/vetor CVSS 4.0/EPSS/KEV/disclaimer, validação/claims/redaction, proof/remediation, SARIF mapping, CLI mapping/compensation) e pelo `ci_cli_smoke.py` real (`taxonomy=ok`: mapping API/CLI, relatório/SARIF com ASVS/WSTG/CWE/CVSS/EPSS/KEV, claim inválido rejeitado, risco aceito com compensação expirado reaberto automaticamente com ocorrência/ledger). Skills e avaliação de prompts/modelos (#24) são cobertos por `gw/tests/test_skill_eval.py` (catálogo/prompts/hash/autoria/licença, Harborline tests, prompt injection/dados não confiáveis, benchmark/candidates, regressão, retirada, CLI/gate) e pelo `ci_cli_smoke.py` real (`skills=ok`: validate/evaluate contra baseline Harborline, prompt injection bloqueado, recomendação de retirada, relatório/lock); o job `gateway-tests` executa `skill_eval.py validate` e `skill_eval.py gate` para exigir relatório de regressão antes do merge.

### 2. Sintaxe e scripts

```bash
python3 -m compileall -q gw
while IFS= read -r -d '' script; do
  bash -n "$script"
done < <(find scripts target -type f -name '*.sh' -print0)
```

### 3. Segredos rastreados

O script [`scripts/check-no-secrets.sh`](../scripts/check-no-secrets.sh) falha se `/.env`, `secrets/deepseek.key` ou qualquer outro arquivo de `secrets/` além de `.gitkeep` estiver rastreado. Nenhum arquivo `.env` deve ser rastreado; o alvo Harborline não versiona mais esse fixture.

```bash
bash scripts/check-no-secrets.sh
```

### 4. Compose

No GitHub Actions, o job cria `.env` e `secrets/deepseek.key` dummy, valida os arquivos Compose (legado, perfil elastic e operacional) e remove os temporários ao final. Localmente:

- Se você já tem `.env` e `secrets/deepseek.key` reais no lab, rode apenas `docker compose config --quiet`, `docker compose --profile elastic config --quiet` e `docker compose -f docker-compose.engine.yml config --quiet`. Não sobrescreva seus arquivos.
- Em um clone limpo/sem segredos, copie o conteúdo versionado para um diretório temporário e use valores descartáveis:

```bash
tmp_dir="$(mktemp -d)"
cleanup() {
  rm -rf "$tmp_dir"
}
trap cleanup EXIT
git archive HEAD | tar -x -C "$tmp_dir"
cp "$tmp_dir/.env.example" "$tmp_dir/.env"
printf 'local-placeholder-not-a-secret\n' > "$tmp_dir/secrets/deepseek.key"
(cd "$tmp_dir" && docker compose config --quiet && docker compose --profile elastic config --quiet && docker compose --env-file .env -f docker-compose.engine.yml config --quiet)
```

Esse bloco não altera `.env` nem `secrets/deepseek.key` do seu diretório de trabalho.

### 5. Gitleaks

O CI instala o binário `gitleaks v8.30.1` com verificação SHA-256 e executa:

```bash
gitleaks detect --source . --redact --no-banner
```

Se você tiver o gitleaks instalado localmente, pode rodar o mesmo comando (ou usar o da versão do seu sistema). A varredura em modo git examina os commits rastreados; arquivos ignorados como `secrets/deepseek.key` não são enviados ao CI. Não há achados esperados no histórico atual.

### 6. Smoke do alvo

O job `target-smoke` constrói a imagem do alvo e testa `/api/health` em `http://127.0.0.1:13000`. Para reproduzir:

```bash
docker build -t artex-target-ci:ci target
container_id="$(docker run -d -e PORTAL_PASSWORD=ci-placeholder-password -p 127.0.0.1:13000:3000 artex-target-ci:ci)"
for attempt in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:13000/api/health; then
    break
  fi
  sleep 2
done
docker rm -f "$container_id"
```

### 7. Integração real runner/worker/egress, auth/segredos, control plane, aprovações/kill switch, budgets e evidências/bundle

O job `runner-sandbox-integration` executa smokes reais com imagens fixadas por digest (incluindo, desde #12–#15, evidências/bundle, backup/restore/retensão, CLI/OpenAPI e export SARIF 2.1.0/OCSF 1.10 no `scripts/ci_cli_smoke.py`):

1. [`scripts/engine_integration_smoke.py`](../scripts/engine_integration_smoke.py): constrói as imagens customizadas de worker (`engine/worker`) e egress proxy (`engine/egress`) a partir das bases fixadas, gera uma política Ed25519 efêmera, sobe o `artex-runner` v0.7.2 real e executa comandos via API autenticada. Verifica: 401 sem token; worker UID 10001/rootfs read-only/sem `docker.sock`/chaves/segredos; token de proxy aceito; alvo permitido 200; path e método fora do escopo 403; host externo e metadata 403; requisição sem credencial 407; auditoria JSONL sem segredos; ledger real verificado com âncora (`artex.audit/v1`), allow com `policy_digest`, falha de auth auditada, detecção de edição/remoção/truncamento em cópia adulterada e export redigido; inspeção de containers/redes e cleanup com `DELETE /v1/tasks/{id}`.
2. [`scripts/engine_auth_security_smoke.py`](../scripts/engine_auth_security_smoke.py): sobe Postgres + painel v0.7.2 descartáveis e valida setup token/senha mínima, 401 em rotas administrativas, brute force (10 erros → 429 com `Retry-After`), sessões revogáveis/logout/expiração/JWT adulterado/alg none, persistência e revogação após restart, headers de segurança/CORS/bearer-only, troca de senha com bcrypt no banco, perfil LLM cifrado em repouso (`enc:v1:...`), permissões `0700`/`0600` de `/app/keys`, ausência de segredos em `/api/logs`, `/api/logs/history`, stderr e `/app/data`, rotação via `scripts/rotate_engine_secrets.py` (hashes/ciphertext mudam, `auth.password_version` incrementa, tokens antigos 401, login/perfil funcionam) e cleanup de containers/rede/volumes temporários.
3. [`scripts/control_plane_smoke.py`](../scripts/control_plane_smoke.py): constrói a imagem `engine/control` e sobe Postgres + painel v0.7.2 (sem porta publicada) + `control` descartáveis; valida setup/login pelo gateway, matriz de papéis operator/approver/auditor, criação/alteração de usuário/papel com efeito imediato, service tokens com escopo/expiração/rotação/revogação/`last_used_at` e uso via JWT sintético no painel real, auditoria (`/control/audit/verify|query|export`) com eventos de uso/negação e export redigido sem segredos, cookie/query sem Bearer rejeitados, cleanup total de containers/rede/volumes.
4. [`scripts/approvals_smoke.py`](../scripts/approvals_smoke.py): constrói control/worker/egress e sobe Postgres + painel v0.7.2 + `control` + `artex-runner` v0.7.2 + worker/egress descartáveis; valida via `/control/policy/evaluate` a matriz de bypass (wrappers, pipes, subshell, `base64`/`xxd`, here-string, variáveis, `find -exec`, `python -c`, path traversal/encoding, metadata) e execução real pelo runner proxy: allow (200), deny destrutivo (403), mutação/alto impacto exigindo aprovação vinculada ao `action_hash` (428), uso único, dois aprovadores distintos para crítico, autoaprovação negada, decisão de `operator` negada, fluxo HTTP com `control-state.json` no audit dir, kill switch por tarefa/global (423 imediato, kill do worker, estado `killed` no egress), auditoria verificada/export redigida sem segredos/argv bruto e cleanup total.
5. [`scripts/budget_smoke.py`](../scripts/budget_smoke.py): constrói control/worker/egress e sobe Postgres + painel v0.7.2 + `control` + `artex-runner` v0.7.2 + worker/egress + alvo HTTP local; valida RBAC de budgets, alertas 50/80/100 e limite exato/estouro, retry idempotente paralelo, concorrência em projeto compartilhado (3 de 8 admissões), importação idempotente de `public.llm_usage` (tokens/turnos/custo estimado/stop), stop por custo, wall-clock, persistência após restart do control + reset auditado, limite real de requisições no egress (200/200/429), hard stop no runner proxy (429 + kill), auditoria `budget_event` verificada/export redigida e cleanup.
6. [`scripts/evidence_smoke.py`](../scripts/evidence_smoke.py): sobe Postgres + painel v0.7.2 + `control` com policy assinada; registra manifesto de execução (prompt só hash, pins engine/imagens/ferramentas/policy/scope), cria finding e evidência com segredos em headers/query/body/quotes (redigidos), valida versionamento imutável e verificação humana/RBAC, bloqueia bundle com finding não verificado, exporta ZIP via CLI, roda `scripts/evidence_verify.py` (pass + pin matched/mismatched), testa ZIP adulterado/faltante/extra, GC dry-run/real removendo blob antigo e preservando ledger/evento `evidence.gc`, auditoria verificada/export redigida e cleanup.

O job instala `requirements-dev.txt` (o primeiro smoke usa PyYAML/cryptography e `gateway.scope_policy`), requer Docker, constrói as imagens (incluindo `control`, que instala `requirements-control.txt` com psycopg/bcrypt) e puxa a imagem do painel (~7,4 GB descompactada; o timeout do job é 40 minutos). Para reproduzir localmente:

```bash
python3 scripts/engine_integration_smoke.py
python3 scripts/engine_auth_security_smoke.py
python3 scripts/control_plane_smoke.py
python3 scripts/approvals_smoke.py
python3 scripts/budget_smoke.py
python3 scripts/evidence_smoke.py
python3 scripts/evidence_verify.py --help
```

Nenhum dos scripts imprime segredos, chaves, tokens ou setup tokens; falhas de diagnóstico são redigidas.

## Branch protection

O workflow define os checks `gateway-tests`, `compose-and-secrets`, `target-smoke` e `runner-sandbox-integration`. A branch `main` exige todos eles antes de merge. Se o plano do GitHub impedir configurar a proteção via API, isso deve ser registrado em comentário na issue [#4](https://github.com/soneylegal/artex-devsecops/issues/4).
