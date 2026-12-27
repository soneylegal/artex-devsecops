# Gate G2 — DevSecOps MVP (aceite formal)

| Campo | Valor |
|---|---|
| Gate | **G2 — DevSecOps MVP** |
| Status | **ACEITO** |
| Data do aceite | 2026-12-24 |
| Aprovador | soneylegal |
| Base técnica | `main` `5e4ba24579cd1c03381de47d034104b1b1ab0b09` (PR #48 / Issue #21); CI push `51551132101` **4/4** verde; `workflow_dispatch` `51553315726` **5/5** verde incluindo `harborline-benchmark` (5m33s); **258 testes**; 8 smokes reais; benchmark golden 3 repetições `passed=yes` |
| Escopo autorizado | **Uso em pipelines de trabalho como gate/assistente, com revisão humana**, e manutenção dos pilotos com alvos controlados e autorizados do G1; não autoriza produção/alvos reais livres, SaaS multi-tenant, Kubernetes/Helm ou SSO/MFA/SCIM (#25) |
| Documentos relacionados | [`docs/ROADMAP.md`](../ROADMAP.md), [`docs/security/threat-model.md`](../security/threat-model.md), [`G1-operacao-segura.md`](G1-operacao-segura.md), [`docs/design/observability-cost.md`](../design/observability-cost.md), [`docs/design/model-gateway-governance.md`](../design/model-gateway-governance.md), [`docs/design/harborline-benchmark.md`](../design/harborline-benchmark.md), [`docs/design/ci-cli-api.md`](../design/ci-cli-api.md) |

## Critério de saída verificado

- **Fase 2 concluída**: Issues **#14–#21** entregues, mescladas e fechadas no GitHub (2026-12-22 a 2026-12-24); nenhum P0/P1 aberto (issues abertas restantes são #22–#25 da Fase 3/4).
- **CLI/CI e contrato**: `artex_cli.py` não interativo (#14), OpenAPI `1.5.0` com 36 paths validado, GitHub Action/GitLab/Jenkins com escopo por diff e gate/erro fail-closed (#16), SARIF 2.1.0 e OCSF 1.10 validados com fingerprints estáveis (#15).
- **Ciclo do achado**: fingerprint canônico versionado, dedup/baseline/reabertura e reteste por receita sem fechar sem evidência (#17); notificações/issues com outbox/retry e sync idempotente (#18).
- **Benchmark e observabilidade**: Harborline golden lab-only com oráculo, orçamento fixo, N repetições, thresholds/baseline e CI manual/agendado (#19); métricas Prometheus seguras, ledger de uso/custo reproduzível (`source=llm|scan|gateway`), OTel opt-in, alertas e dashboard (#20); gateway de modelos governado com perfis (DeepSeek/OpenAI-compatible/Ollama/vLLM), redaction de segredos/PII, roteamento por projeto/tarefa/classificação, fallback local, health/failover, rotação de chave, budget hard stop, service tokens e ledger `source=gateway` (#21).

## Validação independente (2026-12-24)

- **Unidade/contrato**: `PYTHONPATH=gw python -m unittest discover -s gw/tests` → **258 testes OK** (37,959s) em `main` `5e4ba24`.
- **CI obrigatória (`main`, push `51551132101`)**: `gateway-tests`, `compose-and-secrets`, `target-smoke` e `runner-sandbox-integration` **4/4 success**; `runner-sandbox-integration` executou os 8 smokes reais (runner/worker/egress, auth/segredos, control-plane/RBAC, aprovações/kill switch, budgets/hard stop, evidências/bundle, backup/restore/retensão, CLI/OpenAPI com `gateway=ok`).
- **Benchmark atualizado (`workflow_dispatch` `51553315726`, ref `main` `5e4ba24`)**: **5/5 jobs success**, incluindo `harborline-benchmark` (5m33s) e artefato `harborline-benchmark-report`. Relatório gerado em `2026-12-24T09:20:01Z`: **Passed: yes**, 3 repetições, oráculo verificado, review current (due `2027-03-23`), violações `none`; recall `0.333333` (≥0,3), precision `1.0` (≥1,0), FP `0` (≤0), coverage `0.333333` (≥0,3), evidence ratio `1.0` (≥1,0), reproducibility `1.0` (≥1,0), duração máxima `2,578s` (≤120), tokens `0` (≤100000), custo `0.0` (≤1,0); H-01 detectado nas 3 repetições com evidência, H-02/H-03 ainda não detectáveis (baseline honesto); delta vs baseline zero nas métricas de qualidade/custo e `-7,734s` em duração média.
- **Regressões locais**: `control_plane_smoke.py` e `budget_smoke.py` PASS; `ci_cli_smoke.py` real PASS (`gateway=ok`) coberto também no job de integração.
- **Estáticos/segurança**: `compileall`, `py_compile`, `check-no-secrets.sh`, Compose legado/elastic/engine, `git diff --check`, links de todos os docs (corrigido link obsoleto em `docs/design/rbac-service-tokens.md` neste PR), OpenAPI `1.5.0` (36 paths), YAML/JSON de alertas/dashboard, `gitleaks` sem vazamentos.
- **Ambiente**: `.env` e `secrets/deepseek.key` em `644` e não rastreados; containers do lab legado preservados (7 containers existentes, não removidos; atualmente parados no host); sem containers/temps residuais dos smokes.

## Riscos residuais aceitos explicitamente

1. **Identidade e privilégio**: SSO/MFA/SCIM ausentes e escopos por categoria (não por objeto) permanecem em #25; `control` é trusted boundary root read-only com `keys:ro`, `DAC_OVERRIDE` para `control-state.json`, participação na `egress-net` para budgets internos e `secret.key` visível no mount sem uso; service tokens têm ciclo próprio fora da rotação de chaves do painel; rate limit de login em memória.
2. **Dados/LLM e redaction**: redaction cobre campos/padrões conhecidos (formatos binários/opacos, PII não prevista e padrões customizados exigem política/revisão periódica do corpus); classificação depende de headers/token confiáveis (engine legado sem headers usa default/política e o uso segue via `public.llm_usage`; chamadas sem task/projeto/tokens não geram linha `source=gateway`); sem DLP semântico/classificador ML; custo estimado por preço de perfil pode divergir da fatura; health é passivo/cooldown (probe ativo opt-in); métricas do gateway são in-process e reiniciam; failover não repete streaming iniciado; budget/ledger remotos dependem do control (fail-closed default).
3. **Observabilidade**: agregação de egress limitada a 2000 ledgers/scrape; OTel OTLP/HTTP best-effort sem sampling avançado; alertas locais avaliam snapshot do control (gateway error rate nas regras Prometheus); sem UI/Alertmanager dedicada; labels `project`/`model` sanitizadas mas podem crescer.
4. **Evidência/ledgers/backup**: âncoras locais são tamper-evident, não tamper-proof contra reescrita completa sem head externo/WORM/SIEM; bundle sem pin externo prova consistência interna; retenção/purge é lógico/auditável; chaves mestras de backup sem KMS/HSM (custódia/descarte do operador); redaction de evidências cobre padrões conhecidos; `tool_versions` declarado no manifesto.
5. **Engine/execução**: parser determinístico não é interpretador shell completo (constructs não resolvidos viram ask/alto risco, nunca allow); HTTPS com restrições L7 é fail-closed sem MITM; captura do recording proxy desabilitada; aprovação HTTP consumida localmente no egress; bootstrap do token confia no isolamento da task-net; uso LLM em voo pode exceder o teto antes do próximo ponto de controle; TLS/reverse proxy obrigatórios antes de expor rede.
6. **Benchmark e CI**: gabarito Harborline cobre 3 vulnerabilidades fictícias (recall baseline 1/3; H-02/H-03 alvos futuros); oráculo cobre passos do lab, não substitui agente/LLM completo nem benchmark público independente (#24); resultados são indicativos, não certificação; job de benchmark é manual/agendado (não bloqueia push/PR); templates CI são validados estaticamente e o pipeline compartilhado é exercitado contra Harborline — execução em SaaS depende do ambiente do caller (control acessível, secrets, política assinada, alvo autorizado); OIDC não implementado (service token); diff mapping cobre Next.js (#22).
7. **Notificações/source-aware/risco**: busca de marcador limitada à primeira página; retry/worker/rate-limit best-effort (sem exactly-once externo); DNS rebinding residual; SMTP sem DKIM/SPF; Jira/ServiceNow/Telegram fora de escopo; contexto source-aware (diff/OpenAPI/SBOM) e mapeamento ASVS/WSTG/CWE/CVSS/EPSS/KEV ficam em #22/#23 e ainda não existem nesta base.
8. **Escopo não autorizado**: produção/alvos reais livres, uso sem autorização/escopo assinado, autoaprovação por LLM, SaaS multi-tenant, Kubernetes/Helm, SSO/MFA/SCIM e marketplace MCP permanecem fora do G2 até revisão/G3/#25.

## Condições e gatilhos de revisão

- O aceite vale para a base `5e4ba24` e controles/evidências acima; qualquer mudança de arquitetura/engine, novo tipo de alvo, integração de terceiros/MCP/browser, multi-tenant/SSO, incidente de segurança ou antes do gate **G3** exige revisão e novo aceite formal.
- Uso em pipeline exige **revisão humana** dos achados/risco, política assinada e escopo/autorização por alvo; G2 não altera a regra de autorização explícita nem autoriza alvos de produção livres.
- O benchmark golden deve ser revisto antes de `2027-03-23` (`review.current`); regressões de recall/precisão/FP/evidência/reprodutibilidade/orçamento ou mudança de gabarito exigem revisão dos thresholds/baseline antes de novo uso como gate.
- Próxima fase: **Fase 3 — Diferenciação (P2, gate G3)**, começando pela Issue **#22** (contexto source-aware), seguida de #23 (padrões/risco) e #24 (skills/avaliação de prompts/modelos).
