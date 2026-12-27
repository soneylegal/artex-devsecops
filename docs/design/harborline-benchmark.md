# Harborline como benchmark golden em CI (#19)

Implementa a Issue #19 e o [ADR-0016](../adr/0016-harborline-benchmark.md). O Harborline Partner Portal (alvo fictício do lab) é avaliado por um gabarito versionado, oráculo de integridade, harness isolado com repetições/orçamento fixo e métricas de qualidade, custo e reprodutibilidade.

## 1. Arquivos do gabarito (`benchmark/harborline/`)

- `manifest.json` (`artex.benchmark-manifest/v1`): versão `1.0.0`, revisão 1, `reviewed_at=2026-12-23`, `next_review_due=2027-03-23`, `review_interval_days=90`; escopo lab-only; orçamento fixo (`tokens=100000`, `turns=8`, `cost_usd=1.0`, `wall_clock_seconds=120`, `max_probes_per_scan=3`); `default_repetitions=3`; modo `deep`/`fail_on=low`/exit esperado `[0,3]`.
- Vulnerabilidades golden:
  - **H-01** health disclosure (`artex/health-disclosure`, GET `/api/health`, asset `health-endpoint`, parameter `service`, low) — detectável pelo scan determinístico atual; oráculo GET 200 com `harborline-partner-portal`/`"service"`.
  - **H-02** admin console via cookie de sessão forjado (`artex/admin-exposure`, GET `/admin`, asset `admin-console`, critical): cadeia sem cookie → 3xx `/login`; com `Cookie: portal_session=broker:BRK-1042` (ID fictício; sem senha/token) → 200 com “Broker administration”/“API token”. Ainda não detectável pelo scan atual.
  - **H-03** documentos internos públicos (`artex/internal-docs-exposure`, GET `/documents`, asset `documents-portal`, medium): 200 com “Commission Statement - September 2026”/Internal sem autenticação. Ainda não detectável pelo scan atual.
- `negative_controls`: NC-01 `/login` (200 “Broker sign in”, não admin), NC-02 `/does-not-exist-benchmark` (404), NC-03 `/admin` sem cookie (3xx `/login`, sem “Broker administration”/“API token”), NC-04 GET `/api/webhook` (405, sem `received`/`event`).
- `manifest.schema.json`/`thresholds.schema.json` validam os documentos (Draft 2020-12 via `jsonschema`).
- `thresholds.json` (`artex.benchmark-thresholds/v1`): `min_repetitions=2`, `recall_min=0.3`, `precision_min=1.0`, `max_false_positives=0`, `coverage_min=0.3`, `evidence_ratio_min=1.0`, `reproducibility_min=1.0`, `max_duration_seconds=120`, `max_tokens=100000`, `max_cost_usd=1.0`, `require_review_current=true`.
- `baseline.json` (`artex.benchmark-baseline/v1`, publicado com execução real): recall `0.333333` (H-01), precision `1.0`, FP `0`, coverage `0.333333`, evidence `1.0`, reproducibility `1.0`, tokens/custo `0`, duração medida; H-01 detectado nas repetições; H-02/H-03 não detectados (alvos futuros).
- `REVIEW.md`: cadência de 90 dias, checklist (oráculo, novas vulnerabilidades, sem dados reais, escopo, orçamento/limiares/baseline, smoke, changelog) e registro; `CHANGELOG.md` versiona revisões do gabarito.

## 2. Escopo lab-only e orçamento

- `scripts/harborline_benchmark.py` valida o alvo: origem http/https sem credenciais/path/query/fragment; host precisa estar em `scope.allowed_hosts` (`harborline`, `target`, `localhost`, `127.0.0.1`) ou ser IP loopback/privado; rejeita público, link-local, metadata (`169.254.169.254`), multicast/reservado e domínios externos. `validate_control_url` restringe o control a loopback/private/`control`.
- O policy assinado precisa declarar `spec.limits.budgets` (`tokens`, `turns`, `costUsd`, `wallClockSeconds`) e esses valores não podem exceder o orçamento fixo do manifesto; ausência/estouro falha com exit 2.
- A execução usa o stack descartável do CI (`artex-bench-it-*`), sem chave LLM/DeepSeek real; token do control vai apenas em `ARTEX_CONTROL_TOKEN` no ambiente do subprocesso (nunca argv/log/relatório; relatórios redigem erros e não incluem Authorization/token).

## 3. Oráculo golden

- `run_oracle(target_origin, manifest)` executa as sequências HTTP de cada vulnerabilidade e controle negativo usando `urllib` com `ProxyHandler({})` e sem seguir redirects (`_NoRedirect`), limite de 256 KiB por resposta.
- Verifica status esperado, `Location` (quando definido), marcadores obrigatórios e proibidos; não persiste corpos brutos no relatório (apenas status/path/falhas sanitizadas).
- Se qualquer passo/controle falhar, o oráculo é `verified=false` e o gate falha com `oracle_mismatch` (exit 1), garantindo que o gabarito não ficou stale/drift em relação ao alvo.

## 4. Execução e métricas

- Para cada repetição `1..N`: executa `scripts/artex_cli.py scan --url <control> --policy <signed> --target <lab> --mode deep --fail-on low --idempotency-key bench-<run>-<n> --output reports/repeat-n.json`, mede duração e obtém uso real via `GET /control/budgets/status?task_id=<scan_id>` (`tokens`, `cost_micros→cost_usd`, `turns`, `requests`, `hard_stopped`).
- Match de achado ↔ vulnerabilidade golden por `canonical_fingerprint` esperado (`artex.finding-fingerprint/v1` calculado com a origem do target + classe/endpoint/método/parâmetro/asset do manifesto) ou fallback por classe/endpoint/método.
- Métricas:
  - `recall = TP / total_vulnerabilidades` (cada vulnerabilidade conta uma vez);
  - `precision = TP / (TP + FP)` (`0` se não houver achados);
  - `false_positives` = achados únicos fora do gabarito (duplicatas da mesma fingerprint não contam; endpoints de controle negativo geram `reason=negative_control_endpoint`; demais `unmatched_finding`);
  - `coverage = assets golden cobertos / total_assets`;
  - `evidence_ratio = TP com evidence_count>0 e verified_evidence_count>0 / TP`;
  - `reproducibility = 1.0` se o conjunto de fingerprints de achados é idêntico entre as repetições, senão `0.0`;
  - `duration_seconds` (mean/max/total), `tokens_per_run_max/total`, `cost_usd_per_run_max/total`, `turns`, `false_positives_per_run_max/total`.
- Agregação por repetição + por vulnerabilidade (detected/detected_repetitions/evidence_repetitions); baseline delta (recall, precision, FP, coverage, evidence, reproducibility, duração, tokens, custo) quando `baseline.json` está presente.

## 5. Gate, relatório e baseline

- `evaluate_thresholds` gera violações (`recall_below_min`, `precision_below_min`, `false_positives_exceeded`, `coverage_below_min`, `evidence_ratio_below_min`, `reproducibility_below_min`, `duration_exceeded`, `tokens_exceeded`, `cost_exceeded`, `insufficient_repetitions`, `stale_review`, `oracle_mismatch`, `operational_error`). Qualquer violação reprova o gate (exit 3 para thresholds; exit 1 para oráculo/operacional; exit 2 para uso/validação).
- Relatórios em `--output-dir`: `report.json` (`artex.benchmark-report/v1`) e `report.md` (resumo, métricas vs thresholds, vulnerabilidades golden, oráculo, repetições, violações, delta de baseline, limitações) + `reports/repeat-N.json` (relatórios redigidos do scan). Nenhum token/credencial/URL de webhook/corpo bruto.
- `--baseline-output PATH` grava baseline somente quando o benchmark passa (`artex.benchmark-baseline/v1`). Revisão vencida (`next_review_due < hoje`) com `require_review_current=true` falha até revisão registrada; `--now` permite testes determinísticos.
- Regressão de recall (ex.: remover detecção de H-01 → 0 < 0.3) ou alucinação (achado fora do gabarito/controle negativo → precision <1 e FP>0) falha o gate; evidência ausente, repetições divergentes, orçamento estourado, oráculo quebrado ou revisão vencida também falham.

## 6. CI manual/agendado e smoke isolado

- `.github/workflows/ci.yml`: triggers `schedule` (`0 6 * * 1`, semanal) e `workflow_dispatch`; job `harborline-benchmark` somente nesses eventos, timeout 30 min, instala `requirements-dev.txt`, roda `python3 scripts/benchmark_smoke.py --output-dir benchmark-results`, escreve `GITHUB_STEP_SUMMARY` (o script anexa `report.md` quando a env existe) e publica `benchmark-results/` com `actions/upload-artifact` pinado (`ea165f...`, retenção 30 dias, `if: always()`, `if-no-files-found: error`). Os 4 checks obrigatórios de push/PR não mudam.
- `scripts/benchmark_smoke.py` sobe stack descartável isolado (target Harborline + Postgres + painel + control + runner; `ARTEX_CONTROL_NOTIFY_WORKER_ENABLED=0`, sem LLM real), policy assinada com project `benchmark-harborline` e budget fixo, service token operator, e chama o harness com N repetições reais. Valida exit 0, `passed`, oráculo, métricas baseline honestas (`recall≈1/3`, precision/evidence/reproducibility 1, FP 0, tokens/custo 0), H-01 detectado/H-02/H-03 não, relatórios JSON/MD e scan reports sem tokens/segredos; suporta `--write-baseline`; cleanup de containers/redes/temp/tasks. PASS: `PASS benchmark: golden=ok oracle=ok thresholds=ok ...`.

## 7. Testes e limitações

- `gw/tests/test_benchmark.py`: schema/ground truth (3 golden, cadeias/passos, controles, revisão, sem credenciais/segredos reais), thresholds/baseline publicados consistentes, validação lab-only de target/control, budget fixo do policy, oráculo HTTP real (sucesso/drift H-02/H-03), avaliação sintética (baseline passa; sem detecção falha recall/coverage/evidence; alucinação/controle negativo falha precision/FP; duplicata não é FP; detecção completa passa; evidência ausente falha; reprodutibilidade/oráculo/revisão/orçamento/erro operacional falham; baseline delta), exit code de uso, contrato de docs/workflow/scripts.
- `scripts/benchmark_smoke.py` real executado localmente/CI manual/agendado; baseline inicial gerado por execução real e commitado em `benchmark/harborline/baseline.json`.
- Limitações: gabarito cobre 3 vulnerabilidades HTTP do Harborline fictício (H-02/H-03 ainda não detectáveis pelo scan determinístico; recall baseline 1/3); overfitting mitigado por revisão/escopo e futuro benchmark público (#24); resultado é indicativo, não certificação; oráculo não substitui agente/LLM completo; duração/limiares podem exigir ajuste com mudança de infraestrutura; benchmark não roda em todo push/PR (somente manual/agendado + testes unitários/smoke sob demanda).
