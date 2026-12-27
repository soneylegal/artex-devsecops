# ADR-0014 — Ciclo de vida do achado: fingerprint canônico, dedup, baseline e reteste

- **Status:** Aceito (Issue [#17](https://github.com/soneylegal/artex-devsecops/issues/17), 2026-12-23)
- **Relacionados:** [ADR-0009](0009-evidence-bundle.md), [ADR-0011](0011-ci-cli-api-contract.md), [ADR-0012](0012-sarif-ocsf-export.md), [ADR-0013](0013-ci-integrations.md), [`docs/design/finding-lifecycle.md`](../design/finding-lifecycle.md), [`docs/design/exports-sarif-ocsf.md`](../design/exports-sarif-ocsf.md), [`docs/security/threat-model.md`](../security/threat-model.md), [#12](https://github.com/soneylegal/artex-devsecops/issues/12), [#14](https://github.com/soneylegal/artex-devsecops/issues/14), [#15](https://github.com/soneylegal/artex-devsecops/issues/15), [#16](https://github.com/soneylegal/artex-devsecops/issues/16), [#17](https://github.com/soneylegal/artex-devsecops/issues/17), [#23](https://github.com/soneylegal/artex-devsecops/issues/23)

## Contexto

Cada execução de scan criava um finding novo ligado ao `task_id` do scan. Sem identidade estável entre runs, o mesmo problema em PRs/execuções diferentes gerava ruído, duplicava alertas SARIF e impedia saber o que é novo, regredido, corrigido ou aceito. O reteste apenas abria outro scan vinculado ao finding, sem usar uma receita armazenada, sem atualizar status e sem garantir evidência de correção. A Issue #17 exige fingerprint canônico versionado, deduplicação entre execuções/tarefas, baseline por projeto, histórico com reabertura, reteste automático (`fixed`, `still_reproducible`, `cannot_confirm`), transições de status/risco aceito com owner/justificativa/expiração e SARIF usando o mesmo fingerprint.

## Decisão

1. **Fingerprint canônico versionado** (`artex.finding-fingerprint/v1`) em `gw/gateway/finding_lifecycle.py`:
   - `sha256:<hex>` de `canonical_json({schema, target_origin, class, endpoint, method, parameter, asset})`.
   - Normalização: esquema/host lowercase, IP canônico, porta default omitida, endpoint sem query/fragment/trailing slash/barras duplicadas e sem `..`; `parameter`/`asset` normalizados; classe usa `rule_id`/`check`/título mapeado.
   - Título, descrição, `scan_id`, `task_id`, `finding_id` e fingerprint legado **não** entram no cálculo; mudanças de texto ou de normalização equivalente não duplicam o achado. Fallback documentado: findings genéricos/manuais sem `target_origin` e sem `endpoint` incluem `title_fallback` normalizado para evitar colisão entre registros manuais distintos.
   - O fingerprint legado `fingerprint` (`artex.finding-fingerprint` do bundle, baseado em task/finding/título) é preservado para verificação offline de bundles já emitidos; `canonical_fingerprint` é a identidade de ciclo de vida e de SARIF.
2. **Persistência e dedup por projeto** em `control.finding_lifecycle`, `control.finding_occurrences` e `control.finding_baselines`:
   - `(project_key, fingerprint_version, canonical_fingerprint)` é único; `create_finding` usa advisory lock/unique e retorna o finding existente (`deduplicated=true`) sem criar duplicata.
   - Cada observação/reteste/transição gera ocorrência imutável (task, scan, evidence, kind, outcome, ator, detalhes); ocorrências de runs diferentes apontam para o mesmo finding.
   - Evidência continua append-only/versionada; snapshots de versão preservam todo o histórico, inclusive as evidências originais.
   - Finding `fixed` observado/retestado como reproduzido reabre (`open`, `reopened_count++`, evento `finding.reopened`); risco aceito expirado é tratado como `open` e não suprime gate.
3. **Baseline por projeto** (`control.finding_baselines`): snapshot explícito de fingerprints/status do projeto com hash SHA-256; a baseline ativa é a mais recente. A comparação classifica `new`, `known`, `reopened` e `resolved` e entra no relatório/summary do scan, sem esconder achados nem alterar o gate automaticamente.
4. **Receita de verificação e reteste** (`artex.verification-recipe/v1`, `http_probe` GET/HEAD): armazenada no finding no primeiro scan determinístico. `retest_of_finding_id` exige origem igual à receita, revalida a política assinada e executa somente o endpoint/método da receita (nunca amplia escopo; diff scope não é aceito em reteste).
   - Reproduzido → `still_reproducible`, evidência `verification` `verified`, status ativo (reabre se `fixed`), exit 3 quando `fail_on` for atingido.
   - Não reproduzido com probe OK + resposta capturada → `fixed` **somente** com evidência `verification` `verified` provando a correção (`retest_outcome=fixed`), exit 0; a evidência original é preservada.
   - Probe bloqueado/erro, receita sem suporte ou confirmação impossível → `cannot_confirm`, sem fechar o finding e sem adicionar evidência de correção; exit 1/4/5 conforme o caso (fail-closed).
5. **Transições de status e risco aceito** (`open`, `confirmed`, `fixed`, `risk_accepted`): matriz explícita; `fixed` só com evidência `verification` `verified` de correção; `risk_accepted` exige owner, justificativa e `expires_at` futuro (máx. 366 dias), finding com evidência verificada e expira automaticamente. Transições exigem `approvals:decide` (`approver`/`admin`), são auditadas no ledger e registradas em snapshots/histórico.
6. **SARIF** (`export_formats.py`): `partialFingerprints["artexFindingFingerprint/v2"]` recebe o `canonical_fingerprint` (`sha256:...`), igual ao armazenado/propagado pela API; `properties.artex.canonical_fingerprint`/`fingerprint_version` expõem a mesma identidade. A chave `artexFindingFingerprint/v1` legada é mantida para compatibilidade com consumidores já existentes do #15.
7. **API/CLI**: OpenAPI `1.2.0` adiciona `POST /control/evidence/findings/{id}/status`, `POST/GET /control/evidence/baselines`, `GET /control/evidence/baselines/{id}` e campos de lifecycle em findings/relatórios; `artex_cli.py` ganha `baseline` e `finding-status` e mantém `retest`.

## Alternativas consideradas

- **Fingerprint baseado em título/descrição:** rejeitado; muda texto e duplica alertas, e não distingue endpoints/parâmetros.
- **Dedup por `finding_id`/task:** rejeitado; cada scan tem task própria e não resolve identidade entre execuções.
- **Fechar automaticamente quando o probe não detecta:** rejeitado sem evidência capturada/verificada e receita suportada; falha de transporte/política viraria falso fechamento.
- **Reescrever o fingerprint legado do bundle:** rejeitado; quebraria verificadores offline de bundles #12. Mantemos os dois campos com propósitos documentados.
- **Baseline suprimindo achados/gate silenciosamente:** rejeitado nesta fase; baseline é contexto de regressão (`new/known/reopened/resolved`), não waiver oculto.

## Consequências

- Positivas: um achado por identidade/projeto; histórico de ocorrências/reabertura; ruído de CI reduzido; SARIF deduplicável pelo mesmo fingerprint; reteste reproduzível e fail-closed; risco aceito governado com expiração; testes determinísticos.
- Negativas/limitações: identidade depende da qualidade da normalização/receita (mudanças de normalização exigem nova versão de fingerprint e fixture; não se altera a versão silenciosamente); reteste automático cobre os checks determinísticos atuais (`health-disclosure`, `admin-exposure`) e receitas HTTP GET/HEAD; `cannot_confirm` continua como estado operacional mesmo sem fechar; baseline não substitui triagem humana/waiver; risco aceito expirado só é efetivado como `open` na leitura/mutação seguinte (sem scheduler); evidência de correção depende do probe ter resposta válida capturada.

## Segurança e privacidade

- Fingerprint é hash de metadados normalizados (sem título/segredo/query); `parameter`/`asset` são validados/limitados.
- Receitas são validadas (schema/kind/origem/endpoint/método) e sempre revalidadas contra a política assinada no reteste; alvo divergente ou endpoint fora da política falham fechado.
- Evidências/quotes passam pela redaction existente; endpoints de status/risco exigem `approvals:decide` e auditam no ledger (`finding.status_changed`, `finding.risk_accepted`, `finding.fixed`, `finding.retested`, `finding.reopened`).
- Risco aceito não fecha nem apaga o finding; owner/justificativa/expiração ficam no snapshot; expirado não suprime gate.

## Licença e reversão

Sem nova dependência/licença de terceiros; usa apenas biblioteca padrão e módulos já existentes (ADR-0001). Reversão: desabilitar a deduplicação/lifecycle mantendo as tabelas (feature flag de código no `ScanService`/`EvidenceStore`) e voltar o SARIF a usar somente `artexFindingFingerprint/v1`; os dados de lifecycle/ocorrências/baselines permanecem auditáveis e não alteram bundles antigos.
