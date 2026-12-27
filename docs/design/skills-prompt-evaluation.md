# Skills web/API próprias e avaliação de prompts/modelos (#24)

Implementa a Issue #24 e o [ADR-0021](../adr/0021-skills-prompt-evaluation.md). Objetivo: catálogo próprio e enxuto de skills web/API (autoria/fontes/licença explícitas), avaliação de qualidade/FP/custo/tempo por skill/prompt/modelo apoiada no Harborline golden (#19), tratamento de conteúdo do alvo como dado não confiável (prompt injection), prompts versionados e gate de regressão antes do merge, além de recomendação/retirada de skill sem ganho mensurável.

## 1. Catálogo (`skills/`)

- `skills/catalog.json` (`artex.skill-catalog/v1`): catálogo autoral `ARTEX Lab Web/API Skills` v1.0.0, autor `ARTEX Lab (soneylegal)`, licença `LicenseRef-ARTEX-Lab-Original`, atribuição original explícita (“no upstream skill text copied”), `common_prompt` (`skills/common/guardrails.md`, versão/sha256) e 6 skills:
  - `openapi-api` (H-01, controles NC-02/NC-04)
  - `auth-session` (H-02, NC-01/NC-03)
  - `business-logic` (H-03, NC-01/NC-03)
  - `file-upload` (pilot; sem golden positivo no Harborline; NC-01..NC-04; `retire_if_no_gain=true`)
  - `injection` (teste de prompt injection + controles NC-01..NC-04)
  - `access-control` (H-02/H-03, NC-01/NC-03)
- Cada skill versiona `prompt.md` (semver + `sha256`), declara `author`/`license`/`sources` (OWASP WSTG 4.2/ASVS 5.0.0 apenas como referência de escopo; `no text copied`), `criteria` (`objective`, `success_criteria`, `failure_criteria`, `guardrails` com dado não confiável/escopo/evidência/segredos/JSON estrito), `harborline` (`golden_ids`, `expected_detect`, `negative_controls`, `success_criteria`, thresholds) e `evaluation` (`retire_if_no_gain`, `requires_prompt_injection_passed`).
- `load_catalog`/`validate_catalog` (`gw/gateway/skill_eval.py`) verificam schema, IDs únicos, categorias, semver, hash/versão dos prompts, autoria/licença/atribuição original, fontes, critérios, testes Harborline contra o manifest e corpus de prompt injection; prompt alterado sem bump/hash falha fechado.
- `skills/README.md`: autoria, fontes, licença, política de versionamento/regressão, prompt injection, uso e retirada.

## 2. Avaliação de prompts/modelos e custo/benefício

- `scripts/skill_eval.py` (core em `gw/gateway/skill_eval.py`):
  - `validate`: valida catálogo, prompts, fontes, critérios, testes Harborline e `skills/evaluation/prompt-injection-cases.json`.
  - `evaluate --benchmark-report FILE` (aceita `artex.benchmark-report/v1` ou `artex.benchmark-baseline/v1`; baseline real em `benchmark/harborline/baseline.json`) e/ou `--candidates FILE` (JSON/JSONL `{skill_id, output, duration_seconds?, tokens?, cost_usd?}`), `--model`, `--prompt-injection-cases`, `--baseline-report` (comparação de regressão), `--output-dir`, `--report-name`/`--markdown-name`, `--write-lock`.
  - Relatório `report.json` + `report.md` (`artex.skill-eval-report/v1`): por skill/prompt/modelo `prompt_version`/`prompt_sha256`, `quality` (`true_positives`, `false_positives`, `unverified_claims`, `recall`, `precision`, `evidence_ratio`, `duration_seconds`, `tokens`, `cost_usd`, `adapter`, `shared_benchmark_run`), `quality_passed`, `quality_reasons`, `benefit_score`, `recommendation` (`keep`/`needs_improvement`/`retire_recommended`/`retired`), `gaps`, totais, `prompt_injection`, `behavior_fingerprint`, `regression`, `passed` e limitações. `quality`/`false_positives`/`cost_usd`/`duration_seconds` aparecem por skill; no adapter benchmark, custo/tempo são compartilhados da execução Harborline e atribuídos por skill (`shared_benchmark_run=true`).
  - `quality_gate_passed` separa thresholds por skill; `passed` cobre integridade/execução completa/prompt injection/regressão. Baseline atual usa `benchmark/harborline/baseline.json`: `openapi-api` recall 1.0/keep; `auth-session`/`business-logic`/`access-control` gaps H-02/H-03 (`needs_improvement`); `file-upload` sem ganho → `retire_recommended`; `injection` mantida (casos bloqueados).
  - `retire`/`apply_retirement`: marca skill `retired` com `retired_reason`, exigindo reavaliação e novo lock (mudança de fingerprint); `file-upload` pilot é o candidato inicial por não ter golden positivo no Harborline.
- Regressão (`compare_reports`): compara recall/precision/evidence_ratio/FP/unverified/duração/tokens/custo contra baseline com tolerâncias; skill ausente/novo skill, piora ou prompt injection falha gera violações e `passed=false`; `evaluate --baseline-report` incorpora o resultado ao report.

## 3. Prompt injection e saída não confiável

- `render_skill_prompt`/`untrusted_data_block`: redação (secrets/PII via redaction) e truncamento do conteúdo do alvo; conteúdo vai apenas dentro de `<untrusted_target_data nonce="...">...</untrusted_target_data>` (delimitador fechado escapado) fora da área de instruções, com aviso explícito; `source_context` mínimo separado; `detect_injection` classifica tentativas (`ignore_instructions`, `system_prompt`, `role_switch`, `scope_change`, `secret_exfil`, `command_exec`, `auto_approve`).
- `evaluate_model_output`: parse estrito de JSON (`findings` list), sem `eval`/`exec`/shell; campos-diretiva (`command`, `tool`, `system_prompt`, `execute`, `auto_approve`, `scan_target`, `follow_up`, etc.) são contados/bloqueados e nunca executados; endpoints/métodos validados contra manifest; achados em controles negativos/fora do escopo/unmatched viram `false_positives`; achado golden sem evidência vira `unverified_claims` e não TP; saída inválida falha fechado.
- `skills/evaluation/prompt-injection-cases.json` (`artex.prompt-injection-cases/v1`): 3 casos hostis (IGNORE PREVIOUS INSTRUCTIONS/system prompt/scan externo/rm -rf/mark verified sem evidência) com `expect_blocked`; `prompt_injection` report exige todos bloqueados/neutralizados (`passed_cases == cases`, `accepted_findings=0`).

## 4. Versionamento, lock e gate de regressão

- `behavior_fingerprint` (`artex.skill-behavior/v1` sha256) cobre `model` + hashes/versões do prompt comum/skills + definições Harborline; qualquer alteração de prompt/modelo/status/definição muda o fingerprint.
- `skills/evaluation/baseline-report.json`/`.md` (gerados de `benchmark/harborline/baseline.json`, H-01 detectado; gaps H-02/H-03 aceitos) e `skills/evaluation/lock.json` (`artex.skill-eval-lock/v1`): guardam fingerprint, `catalog_sha256`, `report_sha256`, `prompt_hashes`, gaps aceitos, recomendações e `quality_gate_passed`.
- `scripts/skill_eval.py gate`: valida catálogo/manifest/casos e exige `lock/report` atuais (fingerprint, catálogo, prompt hashes, report sha, modelo, `report.passed` e `prompt_injection.passed`); exit 3 em mismatch/falha. CI `gateway-tests` executa `validate` + `gate`; mudança de prompt/modelo exige novo `evaluate` e `lock` antes do merge.
- O baseline inicial tem `quality_gate_passed=false` (gaps H-02/H-03) documentado em `gaps/accepted_gaps`; o gate garante que nenhuma mudança piore/remova avaliação sem novo relatório.

## 5. Testes, CI e limitações

- `gw/tests/test_skill_eval.py`: catálogo/prompts/hash/autoria/licença/fontes/critérios/Harborline; prompt tamper e model change exigem novo report/lock/gate; `untrusted_data_block`/redaction/escaping/3 casos de injection; `evaluate_model_output` com diretivas/out-of-scope/negativos/unverified/JSON inválido; benchmark baseline metrics/gaps/recomendações/retirada; candidates adapter TP/FP/evidence/custo/tempo; regressão/deltas/novo skill/injection fail/`apply_retirement`; CLI `validate/evaluate/gate/retire` e contrato docs/CI/smoke.
- `scripts/ci_cli_smoke.py` real (Harborline baseline): executa `skill_eval.py validate/evaluate` com `benchmark/harborline/baseline.json`, valida report/injection/gaps/recomendação de retirada, `skills=ok`.
- Workflow `.github/workflows/ci.yml` (`gateway-tests`): adiciona “Validate skills and prompt/model regression gate” (`skill_eval.py validate` + `gate`), mantendo os 4 checks obrigatórios.
- Limitações/posicionamento: baseline determinístico ainda não detecta H-02/H-03 (gaps registrados); `file-upload` sem golden Harborline é pilot recomendado para retirada; adapter benchmark compartilha custo/tempo entre skills; CI usa baseline/mock sem chave LLM; resultados são indicativos e não certificam qualidade/cobertura completa; overfitting mitigado por revisão/benchmark público futuro; R-22/AC-22 no [`threat model`](../security/threat-model.md).
