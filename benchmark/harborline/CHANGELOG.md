# Changelog do gabarito golden — Harborline

Formato: `versão` + revisão do manifesto; mudanças de gabarito exigem revisão e atualização dos limiares/baseline quando aplicável.

## 1.0.0 — revisão 1 — 2026-12-23

- Criação do manifesto `artex.benchmark-manifest/v1` com escopo lab-only, orçamento fixo e 3 vulnerabilidades golden:
  - H-01 health endpoint disclosure (`artex/health-disclosure`, GET `/api/health`) — detectável pelo scan determinístico atual.
  - H-02 admin console via cookie de sessão forjado (`artex/admin-exposure`, GET `/admin`, cadeia redirect → cookie `portal_session=broker:BRK-1042` fictício → console/API token) — ainda não detectável pelo scan atual.
  - H-03 documentos internos públicos (`artex/internal-docs-exposure`, GET `/documents`) — ainda não detectável pelo scan atual.
- Controles negativos NC-01..NC-04 (`/login`, 404, `/admin` sem cookie, GET `/api/webhook`).
- Oráculo HTTP por sequência de passos, thresholds iniciais e baseline inicial honesto (recall 1/3, precision 1.0, 0 FP, evidence 1.0, reproducibility 1.0, tokens/custo 0 no scan determinístico).
- Sem dados ou credenciais reais; somente fixtures fictícias do Harborline.
