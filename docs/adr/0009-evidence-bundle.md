# ADR-0009 — Ledger de evidências e bundle reproduzível com verificação offline

- **Status:** Aceito
- **Data:** 2026-12-22
- **Decisores:** soneylegal
- **Relacionados:** [ADR-0001](0001-engine-baseline.md), [ADR-0002](0002-scope-policy.md), [ADR-0004](0004-audit-ledger.md), [ADR-0006](0006-control-plane-rbac-tokens.md), [ADR-0008](0008-budgets-limits.md), [`docs/design/evidence-bundle.md`](../design/evidence-bundle.md), [`docs/security/threat-model.md`](../security/threat-model.md), [Issue #12](https://github.com/soneylegal/artex-devsecops/issues/12), [#13](https://github.com/soneylegal/artex-devsecops/issues/13), [#15](https://github.com/soneylegal/artex-devsecops/issues/15), [#17](https://github.com/soneylegal/artex-devsecops/issues/17)

## Contexto

A Issue #12 exige um ledger de evidências com modelo finding ↔ evidência (request/response, hashes, tamanho, quotes, status de verificação e versionamento imutável), um bundle reproduzível de execução (commit/digest do engine, image digests, versões de ferramentas, provedor/modelo, hash de prompt/política, digest do escopo, timestamps e IDs de task/run) e um verificador offline (hash chain, arquivos referenciados, manifesto e códigos de saída documentados), com retenção configurável, export seguro sem segredos e testes de adulteração em CI.

O BaaRai `v0.7.2` tem um modelo forte de evidência de tráfego (POE, quotes, contra-evidência, bindings versionados, blobs por hash e `exportverify` offline de ZIP), mas o export dele não pina a execução completa (imagem/commit do engine, ferramentas, modelo, prompt, política/escopo) e depende do layout de export do painel. Nosso stack já tem ledger tamper-evident de egress/controle (#7/#9/#10/#11), policy assinada (#2/#6) e control-plane gateway (#9) com schema próprio `control` e volume persistente.

Restrições: sem fork do BaaRai, sem `docker.sock` no control, `control` read-only + `cap_drop ALL` + `DAC_OVERRIDE` + `keys:ro`, fail-closed, nenhum segredo em claro no ledger/bundle/export, formato versionado e compatível com futuro SARIF (#15)/OCSF, retenção e GC definidos desde o início.

## Decisão

Adicionar um subsistema de evidências e bundle de execução no plano de controle (`control`), independente do export do painel e complementar ao ledger de auditoria (#7):

1. **Modelo de finding ↔ evidência (schema `control`).**
   - `control.evidence_findings`: task/project, título, severidade, descrição, status, `verification_status`/`verification_note`, `version` e timestamps. Título/descrição/notas passam por redaction.
   - `control.evidence_records`: append-only/imutável; cada registro tem `finding_id`, `version` (versão do finding no momento), `role` (`baseline`/`proof`/`verification`/`supporting`), request/response com `sha256:<hex>` + tamanho, `quotes` redigidas + `quotes_hash`, `verification_status`, nota, `redacted=true`, metadata sanitizada e ator/timestamp. Registros não têm update/delete; correções criam novo registro/versão.
   - `control.evidence_finding_versions`: snapshot canônico append-only por versão (`snapshot`, `snapshot_hash`); toda criação/evidência/verificação incrementa a versão e grava snapshot + evento no ledger de evidências.
   - `control.evidence_ledger`: ledger append-only hash-chained por tarefa (`artex.evidence-ledger/v1`, `seq` contíguo, `prev_hash`, `event_hash = SHA-256("artex.evidence-ledger/v1\n" + prev_hash + "\n" + canonical(evento sem event_hash))`, gênese `0*64`), eventos `finding.created`, `evidence.recorded`, `finding.verified`, `evidence.gc`. O ledger não é truncado pelo GC.
   - Blobs de request/response são content-addressed em `engine-data/control/evidence/blobs/<prefix>/<sha256>` (modo 0600/diretório 0700), deduplicados, lidos/verificados por hash na montagem do bundle.
   - **Redaction na ingestão:** request/response e quotes são normalizados antes de hash/armazenamento; headers sensíveis (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, tokens etc.), `Bearer`/`Basic`, chaves `sk-...`, assignments/JSON de password/token/secret e query params sensíveis viram `[REDACTED]`. O hash/tamanho referem-se ao artefato redigido; binários não-UTF8 passam por redaction latin1 byte-preserving. Nenhum segredo em claro é persistido/exportado.
   - Status de finding (`verified`/`rejected`/`inconclusive`) só é alterado via endpoint de verificação com permissão `approvals:decide`; `verified` exige ao menos uma evidência com `verification_status=verified`.

2. **Manifesto de execução reproduzível (`control.evidence_executions`).**
   - Registro por task/run com: `task_id`, `run_ids`, project, provider, model, `prompt_hash` (SHA-256 calculado na hora a partir de prompt enviado; prompt bruto não é armazenado), `policy_sha256` (hash do `policy.yaml` assinado instalado no audit dir da task), `scope_digest` (digest extraído da assinatura da política ou fornecido, obrigatoriamente igual ao da política instalada), `tool_versions` não vazio, `started_at`/`finished_at`, ator/timestamp e `execution_manifest_hash` canônico.
   - `engine` e `images` são preenchidos com os pins fixados do stack `v0.7.2`: nome/versão/commit `1418228fc374b9df6bcb2fa1dded695571bf7ceb`, digest da imagem do painel e digests fixados de runner, worker base, egress/control base e Postgres. O verificador rejeita divergência de engine/images.
   - Múltiplas execuções/runs da mesma task podem ser registradas; o bundle inclui a lista ordenada de execuções e valida cada `execution_manifest_hash`.

3. **Bundle versionado (`artex.evidence-bundle/v1`).**
   - ZIP clássico com layout fixo: `manifest.json`, `evidence-ledger.jsonl`, `evidence-ledger.head` e `evidence/<finding_id>/<evidence_id>/request.bin|response.bin`. `manifest.json` inclui schema/kind, `bundle_id`, `generated_at`, `task_id`/`project`, `executions`, `findings` (fingerprint estável, versão, status, verificação, evidências com paths/hashes/tamanhos/quotes redigidas), metadados do ledger (sha256, head seq/hash, contagem de eventos), hashes opcionais de âncoras de auditoria (`artifacts.egress_ledger_head`) e a lista `files` (path/sha256/size de todo arquivo não-manifesto). Os arquivos são ordenados e o ZIP usa datas fixas para determinismo estrutural.
   - **Export fail-closed:** o bundle só é gerado se a task tem manifesto de execução, ao menos um finding, todos os findings da task estão `verified` e cada um referencia ao menos uma evidência `verified`; qualquer finding não verificado/ sem evidência verificável bloqueia o export (409). Blobs são relidos e conferidos por hash/tamanho antes de entrar no ZIP.
   - Formato normalizado (IDs, severidade, status, fingerprint, evidência referenciada e hashes) preparado para export futuro SARIF/OCSF (#15): o bundle é a fonte de evidência e os exporters futuros mapeiam findings sem alterar o ledger.

4. **Verificador offline (`scripts/evidence_verify.py` + `gw/gateway/evidence_bundle.py`).**
   - Somente stdlib; não abre banco/rede nem extrai o ZIP em disco; lê em memória com limites (ZIP 1 GiB, 10.000 entradas, manifesto 16 MiB, 2 GiB expandido; configuráveis).
   - Rejeita ZIP inválido/corrompido, entradas duplicadas/criptografadas, path traversal/absoluto/backslash/controle, entradas fora do layout permitido, tamanho/limite excedido e `manifest.json` ausente/inválido.
   - Verifica: schema/kind/IDs/timestamps; `files` listado == arquivos reais do ZIP e hashes/tamanhos; manifesto de execução (engine/images pinned, provider/model, prompt/policy/scope hash, tool versions, run IDs, timestamps, `execution_manifest_hash`); hash e cadeia do ledger de evidências + head; correspondência entre cada finding/evidência do manifesto e eventos do ledger (`finding.created`, `evidence.recorded`, `finding.verified`); finding `verified` com evidência verificada; hashes/tamanhos dos arquivos de request/response; `quotes_hash`; `redacted=true`; fingerprint; ausência de arquivos de evidência não referenciados.
   - `--sha256 <hex|sha256:hex>` opcional ancora o ZIP inteiro a um digest obtido por canal confiável (`pin=matched/mismatched/absent`); sem pin, o verificador prova consistência interna, não autenticidade contra reescrita completa (mesmo trust boundary do exportverify do BaaRai).
   - **Exit codes:** `0` pass; `1` falha de verificação/recusa (arquivo inválido, adulterado, faltante, pin divergente, schema/limite); `2` erro de uso (argparse). Saída humana ou `--json`, apenas IDs/digests/metadados, nunca headers/bodies/segredos.

5. **API, RBAC e CLI.**
   - Endpoints no control gateway: `POST /control/evidence/executions`, `POST/GET /control/evidence/findings`, `GET /control/evidence/findings/{id}`, `POST /control/evidence/findings/{id}/evidence`, `POST /control/evidence/findings/{id}/verify`, `GET /control/evidence/bundle?task_id=...` (ZIP binário), `POST /control/evidence/gc`.
   - Permissões: `tasks:write` para registrar execução/finding/evidência; `tasks:read` para listar/mostrar/exportar bundle; `approvals:decide` para marcar verificação; `control:admin` para GC. Operações auditadas no ledger de controle (`evidence.*`), export de bundle registra `action_hash=manifest_hash` e cabeçalho `X-Artex-Bundle-Sha256`.
   - CLI `scripts/control_plane_cli.py`: `evidence-register-execution`, `evidence-create-finding`, `evidence-add`, `evidence-verify`, `evidence-list`, `evidence-show`, `evidence-bundle --output`, `evidence-gc`; CLI offline dedicado `scripts/evidence_verify.py` com os exit codes acima.

6. **Retenção e GC.**
   - Retenção configurável por `ARTEX_EVIDENCE_RETENTION_DAYS` (default 90 no compose) ou por `POST /control/evidence/gc` (`retention_days` 1–36500, `dry_run`, filtro opcional `task_id`).
   - `dry_run` apenas contabiliza; a execução apaga findings/evidências/versões mais antigos que o cutoff (CASCADE), remove blobs sem referência restante, preserva o ledger de evidências (append de evento `evidence.gc` com cutoff/contagens) e registra evento de controle. Bundles exportados são arquivos externos; o schema não os apaga. Metadados de bundles ficam em `control.evidence_bundles` para rastreabilidade.

7. **Validação real em CI.**
   - `gw/tests/test_evidence_bundle.py` cobre redaction, hash chain, bundle válido, pin matched/mismatched, arquivo adulterado/faltante/extra, ZIP inválido/limites, finding não verificado/engine divergente e exit codes 0/1/2 do CLI offline.
   - `gw/tests/test_engine_evidence_contract.py` cobre compose/env/CLI/verificador/smoke/CI/docs/pins de imagens.
   - `scripts/evidence_smoke.py` sobe Postgres + painel v0.7.2 + `control` reais com policy assinada, registra execução, cria finding/evidência com segredos em headers/body/quotes, valida redaction/versionamento imutável/verificação humana/RBAC, exporta bundle via CLI, roda `evidence_verify.py` (pass + pin), testa adulteração/arquivo faltante/extra, GC dry-run/real com remoção de blob e preservação do ledger/evento `evidence.gc`, auditoria verificada/export redigida e cleanup. Roda em `runner-sandbox-integration` mantendo os checks e o timeout de 40 min.

## Alternativas consideradas

- **Usar somente o export `md-zip` do BaaRai:** rejeitado como fonte única; ele verifica bindings de tráfego, mas não pina execução (imagem/engine/ferramentas/modelo/prompt/escopo) nem entrega nosso ledger de evidências/versionamento próprio no schema `control`.
- **Forkar o painel para emitir bundle assinado:** rejeitado (AGPL, imagem 7,4 GB, manutenção de patch; ADR-0001/0006/0007).
- **Guardar evidências só no Postgres (bytea):** rejeitado por volume/backup e por já usarmos blobs content-addressed no volume de controle; blobs deduplicados por hash facilitam GC e verificação.
- **Assinatura Ed25519 do manifesto com chave privada no control:** aumentaria resistência a reescrita completa, mas exige gestão/distribuição de chave de evidência e HSM/rotação; adiado para evolução/#13. O verificador usa pin SHA-256 externo opcional e cadeia/âncoras locais (tamper-evident).
- **Exportar segredos originais para permitir replay byte-a-byte:** rejeitado; viola “nenhum segredo em claro”. A redaction ocorre na ingestão e os hashes referem-se ao artefato redigido; replay autenticado exige credencial fora do bundle.
- **Deletar ledger no GC:** rejeitado; quebraria a cadeia de evidências. O GC apaga dados antigos e mantém o ledger append-only com eventos de GC.

## Consequências e limitações

- Achados só são exportados com verificação humana (`approvals:decide`) e evidência `verified`; bundle, ledger de evidências e arquivos de request/response (redigidos) são verificáveis offline com exit codes claros e pin opcional; adulteração/remoção/arquivo extra/engine divergente falham.
- A redaction na ingestão remove segredos conhecidos (headers/Authorization/Cookie/tokens/senhas/queries/JSON), mas não substitui revisão de conteúdo nem impede segredos em formato binário opaco/codificações não reconhecidas; artifacts são hashes de bytes redigidos, não do tráfego bruto.
- O verificador sem `--sha256` prova consistência interna do ZIP; um atacante que reescreva bundle+manifesto+ledger de forma coerente não é detectado sem pin/digest externo confiável (tamper-evident com trust boundary explícito). O envio do digest/head para WORM/SIEM/OCSF fica em #15/#12 futuro.
- A política assinada precisa estar instalada no audit dir da task (`scope_digest`/`policy_sha256`); prompt não é armazenado (apenas hash), ferramentas são um mapa declarado no registro de execução (coleta automática de versões por imagem fica como evolução).
- GC remove evidências antigas por idade, mas bundles exportados fora do control não são rastreados/apagados; backup/restore/retenção do schema `control` e blobs ficam em #13; quota/volume de armazenamento e coleta automática de versões de ferramentas ficam para evolução/#20.
- O bundle é compatível com export SARIF/OCSF futuro (#15) por manter IDs, severidade, status, fingerprints, evidências e hashes normalizados; a conversão para esses formatos não faz parte desta entrega. Análise de risco/POE mais profunda e lifecycle de finding ficam em #17/#23.

## Referências

- [`docs/design/evidence-bundle.md`](../design/evidence-bundle.md), [`docs/design/audit-ledger.md`](../design/audit-ledger.md), [`docs/engine.md`](../engine.md), [`docs/ci.md`](../ci.md), [`docs/security/threat-model.md`](../security/threat-model.md)
- `gw/gateway/evidence_bundle.py`, `gw/gateway/evidence_store.py`, `scripts/evidence_verify.py`, `scripts/evidence_smoke.py`, `scripts/control_plane_cli.py`
- BaaRai `v0.7.2` (`docs/vulnerability-traffic-evidence.md`, `evidence/exportverify/verify.go`, `evidence/store.go`, `db/schema.sql`)
- OCSF 1.10; ARVO (reprodutibilidade); Issues [#12](https://github.com/soneylegal/artex-devsecops/issues/12), [#13](https://github.com/soneylegal/artex-devsecops/issues/13), [#15](https://github.com/soneylegal/artex-devsecops/issues/15), [#17](https://github.com/soneylegal/artex-devsecops/issues/17)
