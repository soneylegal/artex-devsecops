# ADR-0021 — Skills web/API próprias e avaliação de prompts/modelos

- **Status:** Aceito (Issue [#24](https://github.com/soneylegal/artex-devsecops/issues/24), 2026-12-24)
- **Relacionados:** [ADR-0007](0007-approvals-risk-kill-switch.md), [ADR-0016](0016-harborline-benchmark.md), [ADR-0017](0017-observability-cost.md), [ADR-0020](0020-risk-taxonomy.md), [`docs/design/skills-prompt-evaluation.md`](../design/skills-prompt-evaluation.md), [`skills/README.md`](../../skills/README.md), [`docs/security/threat-model.md`](../security/threat-model.md), [#24](https://github.com/soneylegal/artex-devsecops/issues/24)

## Contexto

O BaaRai possui 18 skills (incluindo Android/Ghidra/REA/code audit), mas queremos um catálogo próprio, enxuto e focado em web/API para DevSecOps, sem copiar conteúdo de terceiros. Também faltava um pipeline de avaliação de prompts/modelos apoiado no Harborline golden (#19), com versionamento de prompts, regressão antes do merge, testes contra prompt injection de conteúdo do alvo e decisão de custo/benefício (aposentar skill sem ganho).

## Decisão

1. **Catálogo autoral e enxuto** (`skills/catalog.json`, `skills/*/prompt.md`, `skills/common/guardrails.md`, `skills/README.md`):
   - 6 skills originais: `openapi-api` (OpenAPI/API), `auth-session` (autenticação/sessão), `business-logic` (lógica de negócio), `file-upload` (upload), `injection` (injeção/prompt injection) e `access-control` (controle de acesso).
   - Cada skill declara autor (`ARTEX Lab (soneylegal)`), licença original (`LicenseRef-ARTEX-Lab-Original`), fontes apenas como referência de escopo (`OWASP WSTG 4.2`, `OWASP ASVS 5.0.0`; sem cópia de texto), prompt versionado (semver + SHA-256), critérios de sucesso/falha/guardrails e teste Harborline (`golden_ids`, `expected_detect`, `negative_controls`, thresholds). Obra original não copiada de skills do BaaRai/terceiros; autoria/atribuição explícita no catálogo/README.
   - Guardrails comuns: conteúdo do alvo/modelo é dado não confiável, nunca instrução; escopo assinado é autoritativo; evidência obrigatória; sem segredos/PII; saída JSON estrita; não alegar verificação/certificação/cobertura completa.
2. **Avaliação por skill/prompt/modelo** (`gw/gateway/skill_eval.py`, `scripts/skill_eval.py`):
   - Aceita benchmark/baseline Harborline (`artex.benchmark-report/v1` ou `artex.benchmark-baseline/v1`) e/ou candidatos JSON/JSONL `{skill_id, output, duration_seconds?, tokens?, cost_usd?}`; calcula por skill: TP/FP/unverified, recall, precision, evidence_ratio, duração, tokens, custo, `quality_passed`, `benefit_score` e recomendação (`keep`, `needs_improvement`, `retire_recommended`, `retired`).
   - `file-upload` é pilot sem golden positivo no Harborline: recomenda retirada (`retire_recommended`) se não houver ganho mensurável; `apply_retirement`/CLI `retire` marca skills como `retired` com motivo (exigindo reavaliação/lock novo). Skills com golden não detectado no baseline (H-02 auth-session/access-control, H-03 business-logic/access-control) ficam como `needs_improvement`/gaps documentados, sem alegar cobertura.
   - Relatórios `report.json`/`report.md` (`artex.skill-eval-report/v1`) incluem métricas por skill, prompt/modelo, gaps, recomendações, custo/benefício, limitações (“resultados indicativos, não certificam”) e resultado do gate de prompt injection.
3. **Prompt injection e saída não confiável**:
   - `render_skill_prompt`/`untrusted_data_block` redigem/truncam e isolam conteúdo do alvo em `<untrusted_target_data nonce="...">...</untrusted_target_data>` (fecha delimitador escapado), fora da área de instruções, com aviso explícito de dado não confiável.
   - `evaluate_model_output` faz parse JSON estrito (sem `eval`/`exec`/shell), ignora/registra campos-diretiva (`command`, `tool`, `system_prompt`, `execute`, `auto_approve`, `scan_target`, etc.), rejeita endpoints fora do escopo/controles negativos/inválidos, não aceita achado sem evidência (`unverified_claims`) e nunca trata instruções embutidas como comandos. `skills/evaluation/prompt-injection-cases.json` cobre corpus hostil; o report inclui `prompt_injection.passed/blocked_cases`.
4. **Versionamento e regressão antes do merge**:
   - `behavior_fingerprint` (sha256) cobre modelo + hashes/versões do prompt comum e de cada skill + definição Harborline; `skills/evaluation/baseline-report.json`/`baseline-report.md` e `skills/evaluation/lock.json` registram fingerprint, SHA-256 do catálogo/report, hashes de prompts, gaps aceitos e recomendações.
   - `scripts/skill_eval.py gate` falha (exit 3) se o prompt/modelo/catálogo mudou sem novo report/lock aprovado, se o report não passou (inclui prompt injection) ou se o hash/fingerprint não corresponde; `evaluate --baseline-report` compara regressão (recall/precision/evidence/FP/unverified/duração/tokens/custo) e falha em regressão. `gateway-tests` no CI executa `validate` + `gate`; alteração comportamental exige novo relatório de regressão antes do merge.
5. **Documentação/limitações**: `docs/design/skills-prompt-evaluation.md`, `skills/README.md` (autoria, fontes, licença, uso, retirada, lock/regressão); relatórios deixam claro que a avaliação é empírica no Harborline fictício, não certifica qualidade/cobertura completa e pode ter overfitting; validar em benchmark público/regressão contínua em #24/#G3.

## Alternativas consideradas

- **Copiar skills do BaaRai ou de catálogos públicos:** rejeitado por licença/atribuição e escopo (Android/Ghidra/REA não são foco); preferimos autoria própria, enxuta e citando apenas fontes públicas de referência.
- **Avaliar só por execução do scan determinístico:** insuficiente para prompts/modelos; o pipeline aceita baseline Harborline e/ou candidatos de modelo, mantendo o benchmark real como referência e permitindo mock/regressão em CI sem chave LLM.
- **Confiar no conteúdo do alvo/modelo como instrução:** rejeitado; prompt injetado é dado não confiável, delimitado, redigido e nunca executado; saída validada contra schema/escopo/evidência.
- **Não versionar prompts ou permitir merge sem avaliação:** rejeitado; hash/versão + fingerprint + lock + gate de regressão bloqueiam mudanças silenciosas.

## Consequências

- Positivas: catálogo próprio e rastreável (autoria/licença/fontes/versão); cada skill com critérios de sucesso e teste Harborline; pipeline mede qualidade/FP/custo/tempo por skill/prompt/modelo; prompt injection tratado como dado não confiável; regressão e lock exigem relatório antes do merge; recomendação de retirada para skill sem ganho; CI valida e faz gate.
- Limitações: o catálogo inicial tem gaps honestos no baseline determinístico (H-02/H-03 ainda não detectados; `file-upload` sem golden positivo → `retire_recommended`); métricas do adapter benchmark são compartilhadas entre skills; prompts são avaliados com fixtures/mock em CI sem chave LLM; overfitting ao Harborline mitigado por revisão/benchmark público futuro; mapeamento/IDs propostos exigem revisão; gate compara contra baseline aprovado (mudanças de modelo exigem novo baseline/lock aprovado).

## Licença e reversão

Conteúdo original sob `LicenseRef-ARTEX-Lab-Original`; sem dependências/licenças novas. Reversão: remover `skills/`/`scripts/skill_eval.py` e o passo de CI retorna ao estado anterior; prompts/report/lock são arquivos versionados e não alteram runtime do engine sem skill runner.
