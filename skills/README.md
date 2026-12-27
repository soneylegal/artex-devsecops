# ARTEX Lab Skills (web/API)

Catálogo autoral e enxuto de skills web/API para o plano de controle ARTEX Lab.

## Autoria, licença e fontes

- **Autor:** ARTEX Lab (soneylegal)
- **Licença do conteúdo:** `LicenseRef-ARTEX-Lab-Original` (conteúdo original escrito para este repositório)
- **Atribuição:** nenhum texto de skill do BaaRai/ARTEX ou de terceiros foi copiado; OWASP WSTG 4.2 e ASVS 5.0.0 são citados apenas como referência de escopo (`no text copied`). Fontes por skill em `skills/catalog.json` (`sources`).
- Skills: `openapi-api`, `auth-session`, `business-logic`, `file-upload` (pilot), `injection`, `access-control`.

## Estrutura e versionamento de prompts

- `skills/catalog.json` (`artex.skill-catalog/v1`): metadados, autoria/licença/fontes, critérios de sucesso/falha/guardrails, versão + SHA-256 do prompt, teste Harborline (`golden_ids`, `negative_controls`, thresholds) e política de retirada.
- `skills/common/guardrails.md` e `skills/<id>/prompt.md`: prompts versionados (semver). Alterou o texto? Atualize `prompt.version`/`prompt.sha256` no catálogo e gere novo relatório/lock de avaliação antes do merge.
- `skills/evaluation/prompt-injection-cases.json`: corpus hostil de prompt injection; conteúdo do alvo/modelo é sempre dado não confiável (`<untrusted_target_data nonce=...>`), nunca instrução.
- `skills/evaluation/baseline-report.json`/`.md` e `skills/evaluation/lock.json`: baseline aprovado para `deterministic-probe-v1` (Harborline golden `benchmark/harborline/baseline.json`), com gaps H-02/H-03 aceitos e recomendação de retirada do `file-upload` pilot.

## Uso

```bash
# validar catálogo, prompts, fontes, testes Harborline e casos de prompt injection
python3 scripts/skill_eval.py validate

# avaliar qualidade/FP/custo/tempo por skill/prompt/modelo usando o baseline Harborline
python3 scripts/skill_eval.py evaluate --benchmark-report benchmark/harborline/baseline.json \
  --model deterministic-probe-v1 --output-dir /tmp/skill-eval --report-name report.json --no-print

# avaliar saídas de modelo/prompt (JSON/JSONL com skill_id/output/cost/time) e comparar regressão
python3 scripts/skill_eval.py evaluate --candidates candidates.jsonl \
  --baseline-report skills/evaluation/baseline-report.json --output-dir /tmp/skill-eval-reg

# gate de regressão (CI): falha se prompt/modelo/catálogo mudou sem novo relatório/lock
python3 scripts/skill_eval.py gate

# gerar novo lock após avaliação aprovada
python3 scripts/skill_eval.py evaluate --benchmark-report benchmark/harborline/baseline.json \
  --output-dir skills/evaluation --report-name baseline-report.json --markdown-name baseline-report.md \
  --write-lock skills/evaluation/lock.json

# aposentar skill sem ganho (exige reavaliação/lock novo)
python3 scripts/skill_eval.py retire --skill file-upload --reason "no Harborline upload golden"
```

## Política de custo/benefício e retirada

- O relatório mede `quality` (recall/precision/FP/evidence), `duration_seconds`, `tokens`, `cost_usd` e `benefit_score` por skill/prompt/modelo.
- `retire_recommended` é emitido para skill sem ganho mensurável (ex.: `file-upload` pilot sem golden positivo no Harborline); `retire`/`apply_retirement` marca `status=retired` com motivo e exige novo fingerprint/lock/avaliação.
- O baseline atual não detecta H-02/H-03 (gaps `auth-session`/`business-logic`/`access-control`); isso é registrado como `needs_improvement`, sem alegar cobertura completa.

## Regressão (regression gate) antes do merge

`scripts/skill_eval.py gate` (executado em `gateway-tests`) exige que `skills/evaluation/lock.json` e `baseline-report.json` correspondam ao `behavior_fingerprint` atual (prompts+versões+definições+modelo). Mudança de prompt/modelo/catálogo sem novo relatório/lock aprovado falha o gate. `--baseline-report` compara recall/precision/evidence/FP/unverified/duração/tokens/custo e bloqueia regressões.

Resultados são medições empíricas no Harborline fictício; não constituem certificação, conformidade ou cobertura completa. Ver [`docs/design/skills-prompt-evaluation.md`](../docs/design/skills-prompt-evaluation.md) e [ADR-0021](../docs/adr/0021-skills-prompt-evaluation.md).
