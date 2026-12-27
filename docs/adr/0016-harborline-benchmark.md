# ADR-0016 — Harborline como benchmark golden reproduzível em CI

- **Status:** Aceito (Issue [#19](https://github.com/soneylegal/artex-devsecops/issues/19), 2026-12-23)
- **Relacionados:** [ADR-0001](0001-engine-baseline.md), [ADR-0009](0009-evidence-bundle.md), [ADR-0011](0011-ci-cli-api-contract.md), [ADR-0014](0014-finding-lifecycle.md), [`docs/design/harborline-benchmark.md`](../design/harborline-benchmark.md), [`benchmark/harborline/`](../../benchmark/harborline/), [`docs/security/threat-model.md`](../security/threat-model.md), [#14](https://github.com/soneylegal/artex-devsecops/issues/14), [#17](https://github.com/soneylegal/artex-devsecops/issues/17), [#19](https://github.com/soneylegal/artex-devsecops/issues/19), [#24](https://github.com/soneylegal/artex-devsecops/issues/24)

## Contexto

O BaaRai possui scripts XBOW/DrostBench, mas o Harborline do nosso lab era apenas um alvo fictício sem gabarito. Benchmarks públicos são importantes, porém saturam/contaminam e não medem o nosso plano de controle (escopo, evidência, lifecycle, CI e custo) contra um alvo conhecido. A Issue #19 pede transformar o Harborline em benchmark golden com manifesto de ground truth, oráculo de integridade, harness isolado com N repetições e orçamento fixo, métricas de qualidade/custo/reprodutibilidade, job CI manual/agendado com limiares e relatório JSON/MD, testes/revisão periódica do gabarito e baseline inicial. Sem dados/credenciais reais e sem apontar para fora do lab.

## Decisão

1. **Gabarito golden versionado** em `benchmark/harborline/`:
   - `manifest.json` (`artex.benchmark-manifest/v1`, revisão 1, revisão periódica 90 dias) com escopo lab-only (`allowed_hosts`, bloqueio público/metadata/link-local), orçamento fixo (`tokens=100000`, `turns=8`, `cost_usd=1.0`, `wall_clock_seconds=120`, `max_probes_per_scan=3`), 3 vulnerabilidades e 4 controles negativos.
   - **H-01** health disclosure (`artex/health-disclosure`, GET `/api/health`, low): detectável pelo scan determinístico atual.
   - **H-02** admin console via cookie de sessão forjado (`artex/admin-exposure`, GET `/admin`, critical): cadeia redirect `/login` sem cookie → cookie fictício `portal_session=broker:BRK-1042` sem assinatura → “Broker administration”/“API token”; ainda não detectável pelo scan atual (sem cookie/step).
   - **H-03** documentos internos públicos (`artex/internal-docs-exposure`, GET `/documents`, medium): “Commission Statement - September 2026”/Internal sem autenticação; ainda não detectável pelo scan atual.
   - Controles negativos NC-01..NC-04 (`/login`, path 404, `/admin` sem cookie, GET `/api/webhook` 405) e critérios explícitos de detecção/não-detecção; nenhum segredo/credencial real (senhas/tokens do `.env`/`brokers.json` não entram no manifesto).
   - `manifest.schema.json`/`thresholds.schema.json`, `thresholds.json`, `baseline.json` (`artex.benchmark-baseline/v1`), `REVIEW.md` (cadência/checklist/registro) e `CHANGELOG.md`.
2. **Oráculo HTTP fail-closed** no harness (`scripts/harborline_benchmark.py`): executa as sequências de passos do manifesto e controles negativos contra o alvo do lab (sem proxy/redirect, resposta limitada) e compara status/Location/marcadores; se o alvo mudou (gabarito stale/drift), o oráculo falha e o gate não passa. Não persiste corpos/segredos no relatório.
3. **Escopo lab-only**: `validate_target_url` aceita somente hosts permitidos no manifesto (`harborline`/`target`/`localhost`/`127.0.0.1`) ou IP loopback/privado do lab; rejeita domínios externos, IP público, link-local/metadata (`169.254.169.254`), credenciais/query/path. `validate_control_url` também restringe o control ao lab/loopback para não vazar token. O policy assinado deve ter `spec.limits.budgets` dentro do orçamento fixo do manifesto.
4. **Harness com N repetições**: executa `scripts/artex_cli.py scan --mode deep --fail-on low` N vezes contra o Harborline via control (token apenas em `ARTEX_CONTROL_TOKEN`, nunca argv/log/relatório; idempotency keys distintas), mede duração, lê `/control/budgets/status?task_id=...` para tokens/custo/turns/hard-stop, e avalia os relatórios contra o gabarito.
5. **Métricas definidas** (por repetição e agregadas):
   - `recall = TP / vulnerabilidades golden` (match por `canonical_fingerprint` esperado para a origem do target ou classe/endpoint/método).
   - `precision = TP / (TP + FP)` (0 se sem achados); falsos positivos = achados únicos fora do gabarito (incluindo endpoints de controle negativo), sem contar duplicatas da mesma fingerprint; `false_positives_per_run_max`.
   - `coverage = assets golden com achado / total de assets golden`.
   - `evidence_ratio = TP com evidência verificada (>0) / TP` (achado sem evidência não conta como coberto para o gate).
   - `reproducibility = 1.0` se o conjunto de fingerprints de achados é idêntico entre todas as repetições, senão 0.0.
   - `duration`, `tokens`, `cost_usd`, `turns`, `requests` (custo convertido de `cost_micros`).
6. **Limiares e baseline**: `thresholds.json` (`artex.benchmark-thresholds/v1`) com `min_repetitions=2`, `recall_min=0.3`, `precision_min=1.0`, `max_false_positives=0`, `coverage_min=0.3`, `evidence_ratio_min=1.0`, `reproducibility_min=1.0`, `max_duration_seconds=120`, `max_tokens=100000`, `max_cost_usd=1.0`, `require_review_current=true`. Baseline inicial publicado (`baseline.json`) é honesto para o scan determinístico: recall 1/3 (H-01), precision 1.0, 0 FP, coverage 1/3, evidence 1.0, reproducibility 1.0, tokens/custo 0, duração medida; H-02/H-03 ficam registrados como alvos futuros. Comparação com baseline (delta) entra no relatório; regressão de recall/falso positivo/evidência ou orçamento falha o gate.
7. **Relatório e gate**: JSON `artex.benchmark-report/v1` + Markdown (resumo, métricas/thresholds, vulnerabilidades, oráculo, repetições, deltas de baseline, violações, revisão, limitações) em `--output-dir`; exit codes 0 pass, 1 operacional/oráculo, 2 uso/validação, 3 violação de threshold/gate. `--write-baseline` publica baseline somente quando passa.
8. **CI manual/agendado**: `.github/workflows/ci.yml` ganha `schedule` semanal e `workflow_dispatch`; job `harborline-benchmark` (somente nesses eventos, timeout 30 min) instala deps, executa `scripts/benchmark_smoke.py --output-dir benchmark-results` em stack descartável isolado (`artex-bench-it-*`, target Harborline + Postgres + painel + control + runner, sem LLM/chave real), escreve `GITHUB_STEP_SUMMARY` e faz upload do artefato `benchmark-results/` com action pinada. Os 4 checks obrigatórios de push/PR permanecem inalterados.
9. **Revisão periódica**: `REVIEW.md` define checklist/cadência de 90 dias e registro; `manifest.json` tem `reviewed_at`/`next_review_due`/`review_interval_days`; com `require_review_current=true`, harness falha o gate após o vencimento até revisão explícita do gabarito. `CHANGELOG.md` versiona revisões.

## Alternativas consideradas

- **Só rodar o scan e contar achados sem oráculo:** rejeitado; se o alvo mudar ou o gabarito ficar stale, recall/precisão viram números sem significado. O oráculo valida o ground truth a cada execução.
- **Incluir credenciais/segredos reais do Harborline no manifesto:** rejeitado; o gabarito usa somente fixtures fictícias/marcadores (H-02 usa ID de broker fictício, sem senha/token). Nenhum `.env`/banco/SMTP real.
- **Aceitar qualquer URL de alvo:** rejeitado; benchmark pode exfiltrar/atacar fora do lab. Escopo estrito por hosts/IP privado/loopback e bloqueio metadata/público.
- **Publicar baseline “inflado” com H-02/H-03 detectados:** rejeitado; baseline inicial deve refletir o produto atual (1/3), com alvos futuros explícitos e limiares que falham se recall cair ou houver alucinação.
- **Rodar benchmark em todo push/PR:** rejeitado por custo/tempo; job manual/agendado + testes unitários do harness em `gateway-tests`; smoke real pode ser executado sob demanda.

## Consequências

- Positivas: avaliação reproduzível e isolada; ground truth versionado com oráculo fail-closed; métricas de recall/precisão/FP/cobertura/evidência/tempo/tokens/custo/reprodutibilidade; baseline inicial honesto e comparável entre versões/modelos/prompts; gate que falha por regressão de recall ou alucinação; CI manual/agendado com artefatos JSON/MD; sem segredos/dados reais; revisão periódica obrigatória.
- Negativas/riscos: overfitting ao Harborline (mitigado por documentação, revisão periódica e futura combinação com benchmark público em #24); H-02/H-03 ainda não são detectáveis pelo scan determinístico atual (recall baseline 1/3); duração/limiares podem precisar ajuste com mudanças de infraestrutura; oráculo cobre os passos HTTP do lab (não substitui pentest completo/agente LLM); resultados são indicativos, não certificação.

## Segurança e privacidade

- Nenhum dado/credencial real no manifesto/baseline/relatórios; somente alvo fictício e marcadores do lab. Token do control só em ambiente (`ARTEX_CONTROL_TOKEN`), nunca em argv/log/relatório; relatórios incluem apenas origem do alvo, IDs/fingerprints/classes e métricas.
- Validação lab-only de target/control; bloqueio de público/link-local/metadata/credenciais; oráculo sem proxy/redirect e com limite de resposta.
- Job CI roda em stack descartável própria, sem chave DeepSeek/LLM real; artefatos ficam no GitHub Actions com retenção de 30 dias.

## Licença e reversão

Sem novas dependências/licenças (stdlib + `jsonschema`/`PyYAML` já usados no dev/control). Reversão: desabilitar job manual/agendado e manter `benchmark/harborline` como documentação/fixtures; o harness é isolado e não altera o produto/control. Para mudar o gabarito, atualizar manifesto/versionamento/REVIEW/CHANGELOG e reavaliar thresholds/baseline explicitamente.
