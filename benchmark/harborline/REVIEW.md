# Revisão periódica do gabarito golden — Harborline

- **Cadência:** a cada 90 dias (`review_interval_days`) ou antes de qualquer mudança no alvo/regras do benchmark.
- **Próxima revisão:** 2027-03-23 (`next_review_due` no manifesto). O harness falha fechado no gate quando `require_review_current=true` e a data vence.
- **Responsável:** soneylegal (revisão registrada neste arquivo e no CHANGELOG).

## Checklist de revisão

1. Reexecutar o oráculo contra o Harborline do lab e confirmar H-01, H-02 (cadeia de cookie forjado), H-03 e os controles negativos NC-01..NC-04.
2. Revisar se novas vulnerabilidades plantadas no alvo precisam entrar no gabarito (ou se alguma foi removida/corrigida) e atualizar `manifest.json` + `revision`/`version`/`reviewed_at`/`next_review_due`.
3. Confirmar que o gabarito continua **sem dados/credenciais reais** (somente dados fictícios do Harborline; nenhum segredo de `.env`, banco real, SMTP ou API de terceiros).
4. Revisar escopo `lab_only`, hosts permitidos e bloqueios (público/metadata/link-local) — nunca permitir alvo externo.
5. Revisar orçamento fixo (`budget`) e limiares (`thresholds.json`) contra o baseline publicado; qualquer mudança de recall/precisão/falso positivo/evidência/custo deve ser justificada e refletida em `baseline.json`/`CHANGELOG.md`.
6. Rodar `scripts/benchmark_smoke.py` (ou o job CI `harborline-benchmark`) e anexar/atualizar baseline inicial se o produto mudou de forma intencional.
7. Atualizar `CHANGELOG.md` e registrar a revisão neste documento (data, revisor, mudanças).

## Registro de revisões

| Data | Revisor | Versão/revisão | Mudanças |
|---|---|---|---|
| 2026-12-23 | soneylegal | 1.0.0 / 1 | Criação do gabarito inicial (H-01 health disclosure detectável pelo scan determinístico; H-02 admin cookie bypass e H-03 internal docs exposure como alvos futuros; controles negativos; baseline inicial honesto 1/3). |
