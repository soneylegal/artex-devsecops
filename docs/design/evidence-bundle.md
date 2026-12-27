# Ledger de evidências e bundle reproduzível com verificação offline

- **Issue:** [#12](https://github.com/soneylegal/artex-devsecops/issues/12)
- **ADR:** [ADR-0009](../adr/0009-evidence-bundle.md)
- **Implementação:** `gw/gateway/evidence_bundle.py`, `gw/gateway/evidence_store.py`, `gw/gateway/control_plane.py`, `scripts/evidence_verify.py`, `scripts/control_plane_cli.py`
- **Testes:** `gw/tests/test_evidence_bundle.py`, `gw/tests/test_engine_evidence_contract.py`, `scripts/evidence_smoke.py`

## 1. Modelo finding ↔ evidência

O control plane mantém um ledger de evidências próprio no schema `control`, complementar ao ledger de auditoria `artex.audit/v1` (#7):

| Tabela | Papel |
|---|---|
| `control.evidence_findings` | achado atual (`task_id`, project, título, severidade, descrição, status, `verification_status/note`, `version`, timestamps) |
| `control.evidence_finding_versions` | snapshots canônicos append-only por versão (`snapshot`, `snapshot_hash`) |
| `control.evidence_records` | evidências imutáveis: `finding_id`, `version`, `role`, request/response (`sha256:<hex>` + tamanho), `quotes` redigidas + `quotes_hash`, `verification_status/note`, `redacted`, metadata sanitizada, ator/timestamp |
| `control.evidence_ledger` | ledger append-only hash-chained por task (`seq`, `ts`, `event_type`, `payload`, `prev_hash`, `event_hash`) |
| `control.evidence_executions` | manifesto de execução reproduzível por task/run |
| `control.evidence_bundles` | metadados de bundles exportados (`id`, task, `manifest_hash`, `bundle_sha256`, tamanho, ator) |
| `control.finding_lifecycle` | identidade canônica (`canonical_fingerprint`/`fingerprint_version`), classe/endpoint/método/parâmetro/asset, receita de reteste, status/risco aceito, `reopened_count` e timestamps (#17) |
| `control.finding_occurrences` | histórico append-only de observações/retestes/transições por finding/scan/task/evidence (#17) |
| `control.finding_baselines` | snapshots de baseline por projeto com itens/fingerprints e hash (#17) |

Regras:

- Evidências são **imutáveis**: não há update/delete de `evidence_records`; toda alteração (nova evidência ou verificação) incrementa `evidence_findings.version`, grava novo snapshot em `evidence_finding_versions` e um evento no `evidence_ledger` (`finding.created`, `evidence.recorded`, `finding.verified`). GC/limpeza é a única remoção e é auditada (`evidence.gc`).
- `role` ∈ `baseline|proof|verification|supporting`; `verification_status` ∈ `unverified|verified|rejected|inconclusive`; severidade ∈ `info|low|medium|high|critical`; status ∈ `open|confirmed|fixed|risk_accepted`.
- `quote` e notas são redigidas e limitadas (máx. 64 quotes; 4000 caracteres cada); `quotes_hash = sha256(canonical_json(quotes))`.
- `finding.fingerprint = sha256(canonical_json({schema_version:"artex.finding-fingerprint/v1", task_id, finding_id, title}))` — fingerprint legado imutável do bundle offline; `finding.canonical_fingerprint` (`artex.finding-fingerprint/v1`, alvo/classe/endpoint/método/parâmetro/asset normalizados) é a identidade de dedup/baseline/SARIF `v2` (#17). O bundle inclui ambos, além de `verification_recipe`/risco/ocorrências quando existirem; o verificador offline continua aceitando o campo legado.
- **Verificação humana:** `POST /control/evidence/findings/{id}/verify` exige `approvals:decide` (approver/admin); `verified` só é aceito se houver ao menos uma evidência com `verification_status=verified`.

### Redaction na ingestão

Antes de hashear/gravar request, response e quotes, o control aplica `redact_bytes`/`redact_text`:

- headers HTTP sensíveis (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `api-key`, `X-Auth-Token`, etc.) viram `[REDACTED]`;
- padrões `Bearer ...`, `Basic ...`, chaves `sk-...`, assignments/JSON keys `password/passwd/pwd/secret/token/access_token/refresh_token/api_key/apikey/authorization/cookie` e query params sensíveis viram `[REDACTED]`;
- binários não-UTF8 usam roundtrip latin1 byte-preserving para substituir padrões ASCII sensíveis sem corromper os demais bytes.

O hash/tamanho registrados referem-se ao artefato **redigido**; `redacted=true`. Nenhum segredo em claro é gravado em blobs, ledger, manifesto ou ZIP.

## 2. Manifesto de execução reproduzível

`POST /control/evidence/executions` (`tasks:write`) registra:

- `task_id`, `run_ids` (lista não vazia), `project` (opcional; deriva de `control.task_projects`), `provider`, `model`, `tool_versions` (mapa não vazio nome→versão), `started_at`/`finished_at` (UTC ISO-8601; default agora), ator/timestamp;
- `prompt` (texto até 4 MiB) ou `prompt_hash`: o servidor calcula `sha256:<hex>` e **não armazena o prompt bruto**; se ambos forem enviados, precisam coincidir;
- `policy_sha256` e `scope_digest`: derivados do `policy.yaml` assinado instalado em `engine-data/data/egress-audit/<task>/policy.yaml` no control (`sha256` do arquivo e digest da assinatura Ed25519); `scope_digest` opcional na requisição só é aceito se igual ao digest da política instalada; sem política instalada o registro falha (400);
- `engine`: `{name: "BaaRai/ARTEX", version: "v0.7.2", commit: "1418228fc374b9df6bcb2fa1dded695571bf7ceb", image_digest: <painel>}`;
- `images`: digests fixados de `panel`, `runner`, `worker_base`, `egress_base`, `control_base`, `postgres` (constantes em `evidence_bundle.py`, verificadas contra o compose em `test_engine_evidence_contract.py`);
- `execution_manifest_hash = sha256(canonical_json(execução sem o próprio hash))`.

O bundle inclui todas as execuções registradas da task (ordenadas); retries/runs adicionais podem ser registrados como novas execuções ou novos `run_ids`.

## 3. Formato do bundle (`artex.evidence-bundle/v1`)

ZIP clássico com entradas fixas:

```text
manifest.json
evidence-ledger.jsonl
evidence-ledger.head
evidence/<finding_id>/<evidence_id>/request.bin
evidence/<finding_id>/<evidence_id>/response.bin
```

`manifest.json` (canônico, UTF-8) contém:

```json
{
  "schema_version": "artex.evidence-bundle/v1",
  "kind": "EvidenceBundle",
  "bundle_id": "bnd-0123456789abcdef",
  "generated_at": "2026-12-22T18:00:00.000000Z",
  "task_id": "42",
  "project": "harborline",
  "executions": [{"task_id": "42", "run_ids": ["run-1"], "provider": "openai", "model": "deepseek-flash",
                  "prompt_hash": "sha256:...", "policy_sha256": "sha256:...", "scope_digest": "sha256:...",
                  "tool_versions": {"curl": "8.10.1"}, "engine": {}, "images": {},
                  "started_at": "...", "finished_at": "...", "created_at": "...", "created_by": "admin",
                  "metadata": {}, "execution_manifest_hash": "sha256:..."}],
  "findings": [{"id": "1", "title": "...", "severity": "high", "status": "open",
                "verification_status": "verified", "verification_note": "...", "fingerprint": "sha256:...",
                "version": 3, "created_at": "...", "updated_at": "...",
                "evidence": [{"id": "1", "version": 2, "role": "proof",
                              "request": {"path": "evidence/1/1/request.bin", "sha256": "sha256:...", "size": 120},
                              "response": {"path": "evidence/1/1/response.bin", "sha256": "sha256:...", "size": 80},
                              "quotes": ["..."], "quotes_hash": "sha256:...", "verification_status": "verified",
                              "verification_note": "...", "redacted": true, "created_at": "..."}]}],
  "ledger": {"path": "evidence-ledger.jsonl", "head_path": "evidence-ledger.head",
             "sha256": "sha256:...", "head_seq": 3, "head_hash": "<64 hex>", "events": 3},
  "artifacts": {"egress_ledger_head": {"seq": 2, "event_hash": "<64 hex>", "task_id": "42", "ledger_id": "42"}},
  "files": [{"path": "evidence/1/1/request.bin", "sha256": "sha256:...", "size": 120}, "..."]
}
```

- `evidence-ledger.jsonl` contém os eventos `artex.evidence-ledger/v1` da task; `evidence-ledger.head` é `{"schema_version":"artex.evidence-ledger/v1","task_id":...,"seq":N,"event_hash":"<64 hex>"}`.
- **Export fail-closed:** o bundle falha (409) se a task não tem manifesto de execução, não tem findings, ou se qualquer finding não estiver `verified`/sem evidência `verified`; blobs são relidos e conferidos por hash/tamanho antes de entrar no ZIP.
- O ZIP usa ordem de entradas e datas fixas (1980-01-01) para estrutura determinística; o conteúdo inclui `generated_at`/`bundle_id` do momento do export.
- **Compatibilidade futura:** IDs/severidade/status/fingerprint/evidências/hashes normalizados permitem export SARIF 2.1.0/OCSF 1.10 (#15) como mapeamento do manifest, sem alterar o ledger.

## 4. Verificador offline

```bash
python3 scripts/evidence_verify.py bundle.zip
python3 scripts/evidence_verify.py bundle.zip --sha256 <sha256 confiável> --json
```

Somente stdlib; não usa banco, rede, Docker nem extrai o ZIP em disco. Limites default (configuráveis por flags): ZIP 1 GiB, 10.000 entradas, `manifest.json` 16 MiB, 2 GiB expandido.

O verificador confere:

1. ZIP regular, não criptografado, sem duplicados/traversal/backslash/controle, apenas o layout permitido; limites de tamanho/entradas.
2. `manifest.json` schema/kind/bundle_id/generated_at/task_id/project; lista `files` coincide exatamente com os arquivos reais do ZIP com hashes/tamanhos (`manifest.json` não se lista).
3. Cada execução: task/run IDs, provider/model, `prompt_hash`/`policy_sha256`/`scope_digest`, `tool_versions`, timestamps, `engine` e `images` **idênticos aos pins v0.7.2**, `execution_manifest_hash` recomputado.
4. `evidence-ledger.jsonl`: hash em `manifest.ledger.sha256`, schema, `seq` contíguo, `prev_hash`/`event_hash` recomputados, `task_id` consistente, `evidence-ledger.head` e `ledger.head_seq/head_hash/events` iguais ao tail.
5. Cada finding: versão/fingerprint/status; `verification_status=verified`; todos os findings exportados precisam de evento `finding.created` e `finding.verified`; ao menos uma evidência `verified`.
6. Cada evidência: paths esperados, arquivos presentes/listados, hash/tamanho dos request/response, `quotes_hash`, `redacted=true`, evento `evidence.recorded` correspondente no ledger; nenhum arquivo `evidence/` não referenciado.
7. `--sha256` opcional: `pin=matched|mismatched|absent`; sem pin, o verificador prova consistência interna, não que o ZIP é o original do remetente (trust boundary explícito, como no exportverify do BaaRai).

**Exit codes:** `0` pass; `1` falha/recusa (arquivo inválido, adulterado, faltante, extra, schema/engine divergente, pin incorreto, limites); `2` uso incorreto (argparse). A saída (texto ou `--json`) contém apenas IDs, hashes, contagens e motivos — nunca headers, URLs ou bodies.

## 5. API, RBAC e CLI

O fluxo CI (#14) consome este modelo via `scripts/artex_cli.py` (`scan`/`retest`/`report`/`verify`): o scan determinístico registra `register_execution`, cria finding/evidência redigida e referencia links `/control/evidence/findings/<id>`; após verificação humana, o bundle é exportado por `/control/evidence/bundle` e verificado offline por `artex_cli.py verify --bundle` (ou `scripts/evidence_verify.py`). Detalhes em [`docs/design/ci-cli-api.md`](ci-cli-api.md) e [`docs/api/artex-control-v1.yaml`](../api/artex-control-v1.yaml).

| Rota | Permissão | Descrição |
|---|---|---|
| `POST /control/evidence/executions` | `tasks:write` | registra manifesto de execução (engine/images/pins/prompt hash/policy/scope/tools) |
| `POST /control/evidence/findings` | `tasks:write` | cria finding (versão 1, `unverified`) |
| `GET /control/evidence/findings` | `tasks:read` | lista findings (`task_id`/`project`) |
| `GET /control/evidence/findings/{id}` | `tasks:read` | detalhe, evidências e histórico de versões (hashes) |
| `POST /control/evidence/findings/{id}/evidence` | `tasks:write` | adiciona evidência imutável (request/response redigidos, quotes, verificação da evidência) e incrementa versão |
| `POST /control/evidence/findings/{id}/verify` | `approvals:decide` | marca `verified`/`rejected`/`inconclusive` com nota redigida e incrementa versão |
| `GET /control/evidence/bundle?task_id=...` | `tasks:read` | exporta ZIP `artex.evidence-bundle/v1` (headers `X-Artex-Bundle-Id`/`X-Artex-Bundle-Sha256`) |
| `POST /control/evidence/gc` | `control:admin` | GC por retenção (`retention_days`, `dry_run`, `task_id`) |

```bash
export ARTEX_CONTROL_TOKEN="$(printf '%s' "$ADMIN_PASSWORD" | python3 scripts/control_plane_cli.py login --username ARTEX --password-stdin)"
python3 scripts/control_plane_cli.py evidence-register-execution --task-id 42 --run-id run-1 \
  --provider openai --model deepseek-flash --prompt-stdin --tool-version curl=8.10.1 <<<"prompt text"
python3 scripts/control_plane_cli.py evidence-create-finding --task-id 42 --title "Auth bypass" --severity high
python3 scripts/control_plane_cli.py evidence-add --finding-id 1 --role proof \
  --request-file req.http --response-file resp.http --quote "evidence quote" --verification-status verified
python3 scripts/control_plane_cli.py evidence-verify --finding-id 1 --status verified --note "reproduzido"
python3 scripts/control_plane_cli.py evidence-bundle --task-id 42 --output bundle.zip
python3 scripts/evidence_verify.py bundle.zip --sha256 "$(sha256sum bundle.zip | cut -d' ' -f1)"
python3 scripts/control_plane_cli.py evidence-gc --retention-days 90 --dry-run
```

Auditoria: operações de evidência geram `control_plane_decision` no ledger de controle (`evidence.execution.register`, `evidence.finding.create/list/get`, `evidence.record.create`, `evidence.finding.verify`, `evidence.bundle.export` com `action_hash=manifest_hash`, `evidence.gc`), além do ledger de evidências por task.

## 6. Retenção e GC

- Padrão: `ARTEX_EVIDENCE_RETENTION_DAYS=90` (compose/`.env.example`); override por chamada de GC `retention_days` (1–36500).
- Cutoff = agora − retenção; seleciona findings com `created_at < cutoff` (e `task_id` opcional). `dry_run=true` só contabiliza (`findings_deleted`, `evidence_deleted`), sem alterar dados.
- Execução real: apaga findings antigos (CASCADE em versões/evidências), calcula blobs ainda referenciados por evidências restantes, remove arquivos de blob não referenciados, incrementa contagem/bytes removidos, **preserva o ledger de evidências** e apenda `evidence.gc` por task afetada; registra evento de controle.
- Bundles exportados são arquivos externos e não são removidos pelo GC; metadados em `control.evidence_bundles` permanecem para rastreabilidade. Backup/restore/retenção de `control` e blobs foram entregues na #13 ([`backup-restore-retention.md`](backup-restore-retention.md)): `files.tar.enc` + `db.dump.enc` restauram blobs/schema e o drill valida o bundle offline após restore; a retenção de evidências é orquestrada por `scripts/retention_engine.py` via GC existente.

## 7. Testes e verificação

- `gw/tests/test_evidence_bundle.py`: redaction HTTP/texto/binário, cadeia de ledger e adulteração, bundle positivo (`findings_checked/evidence_checked`), pin matched/mismatched, arquivo alterado/faltante/extra, ZIP inválido/limites, finding não verificado/engine divergente e exit codes 0/1/2 do CLI offline.
- `gw/tests/test_engine_evidence_contract.py`: compose/env (`ARTEX_CONTROL_EVIDENCE_DIR`, retenção), pins de imagens/engine contra compose, CLI, verificador offline, smoke, CI e docs.
- `scripts/evidence_smoke.py`: Postgres + painel v0.7.2 + control reais; policy assinada; registro de execução com prompt secreto (só hash), verificação de pins/scope/policy; finding/evidence com segredos em header/query/body/quote/nota (todos redigidos); verificação por approver (operator 403); versões imutáveis; bundle bloqueado para finding não verificado; export via CLI; `evidence_verify.py` pass + pin matched + pin errado falha; ZIP adulterado/faltante/extra falham; GC dry-run/real remove finding/blob antigos, preserva ledger/evento `evidence.gc`; auditoria verificada/export redigida; cleanup.

```bash
PYTHONPATH=gw /tmp/opencode/artex-venv/bin/python -m unittest discover -s gw/tests -v
python3 scripts/evidence_smoke.py
python3 scripts/evidence_verify.py --help
```

## 8. Limitações

- Redaction cobre padrões conhecidos de headers/credenciais/queries/JSON; formatos binários opacos ou codificações não reconhecidas não são garantidos (revisão humana/ingestão controlada recomendada). Hashes são dos artefatos redigidos.
- Sem `--sha256` externo, o verificador prova consistência interna; reescrita completa coerente exige âncora confiável (pin/digest divulgado por canal separado, WORM/SIEM em #12/#15).
- `tool_versions` é declarado no registro de execução (não há coleta automática por imagem); prompt é reduzido a hash (não é possível reconstruir o prompt a partir do bundle).
- Bundle exige política assinada instalada no audit dir da task; execuções sem policy não geram bundle. Backup/restore de blobs/schema `control` foi entregue na #13 (`scripts/backup_engine.py`, cifrado com chave de dados separada das chaves); bundles exportados fora do control e sua retenção são responsabilidade do operador.
- Export SARIF/OCSF entregue na #15 ([`exports-sarif-ocsf.md`](exports-sarif-ocsf.md)): SARIF 2.1.0 usa `partialFingerprints["artexFindingFingerprint/v2"]` = `canonical_fingerprint` (dedup/lifecycle #17) e mantém `v1` legado; OCSF 1.10 API Activity/security_control correlaciona eventos ao ledger; mapeamento de risco/ASVS/WSTG/CWE/CVSS 4.0/EPSS/KEV, força de prova e remediação entregue na #23 ([`risk-taxonomy.md`](risk-taxonomy.md)); snapshots/bundle incluem `risk_mapping`/`proof_strength`/`remediation`. Ciclo de vida completo em [`finding-lifecycle.md`](finding-lifecycle.md).
