# Backup, restauração e retenção operacional

- **Issue:** [#13](https://github.com/soneylegal/artex-devsecops/issues/13)
- **ADR:** [ADR-0010](../adr/0010-backup-restore-retention.md)
- **Implementação:** `scripts/backup_engine.py`, `scripts/retention_engine.py`, `docker-compose.engine.yml`, `.env.example`, `.gitignore`
- **Testes:** `gw/tests/test_backup_engine.py`, `gw/tests/test_retention_engine.py`, `gw/tests/test_engine_backup_contract.py`, `scripts/backup_restore_smoke.py`

## 1. Inventário de dados críticos

| Dado | Local | Conteúdo | Backup | Retenção/purge |
|---|---|---|---|---|
| PostgreSQL | serviço `postgres` (schemas `public` + `control`) | usuários/sessões/segredos cifrados, tarefas, transcrições, logs, evidências, budgets, aprovações, tokens, auditoria | `db.dump.enc` (`pg_dump -Fc` consistente) | logs `public.server_logs` 30 d; demais tabelas preservadas/backup; evidências via GC 90 d |
| Dados de tarefas/artefatos | `engine-data/data` | workspaces `tasks/`, transcrições, tráfego, índices do painel | `files.tar.enc` | workspaces terminais/inativos em `data/tasks` 30 d |
| Auditoria de egress | `engine-data/data/egress-audit/<task>` | `egress.jsonl` + `egress.head` + policy | `files.tar.enc` | ledger inteiro por task 365 d, somente após `verify_ledger` com âncora |
| Control plane/evidências | `engine-data/control` | `audit/control.jsonl`+head, `evidence/` (blobs/manifestos/bundles), estado | `files.tar.enc` | evidências via GC 90 d com ledger preservado; ledger de controle/evidências não é podado |
| Chaves de criptografia | `engine-data/keys` | `jwt.key`, `secret.key` (0700/0600) | `keys.tar.enc` (**chave de backup separada**) | preservadas; nunca incluídas no backup do banco/dados |
| Configuração e chave LLM | `.env`, `secrets/` | senhas do compose, tokens, `deepseek.key` | `config.tar.enc` (**chave de backup separada**) | preservadas; fora do Git; `.env` restaurado 0600 |
| Logs de container/host | Docker/journald | stdout/stderr dos serviços | não persistidos pelo stack | rotação externa (`logrotate`/Docker `max-size`/`max-file`); não há purge automático do host |

Dependências de integridade: `control/evidence` e o banco devem ser restaurados em conjunto (blobs referenciam hashes no banco); `keys` devem casar com os segredos `enc:v1:` do dump; `control/audit` e `egress-audit` têm âncoras locais preservadas com os ledgers.

## 2. Chaves e criptografia do backup

```bash
# Fora do repositório e do diretório de backups, ex. /etc/artex/backup-keys (0700)
python3 scripts/backup_engine.py init-keys --output-dir /etc/artex/backup-keys
# exporte os caminhos no ambiente de operação (nunca no .env versionado)
export ARTEX_BACKUP_DATA_KEY_FILE=/etc/artex/backup-keys/backup-data.key
export ARTEX_BACKUP_KEYS_KEY_FILE=/etc/artex/backup-keys/backup-keys.key
```

- `init-keys` gera dois arquivos de 32 bytes aleatórios (`0600`, diretório `0700`) e recusa sobrescrever, usar a mesma chave, ou gravar dentro do repositório/backups.
- `backup-data.key` cifra `db.dump.enc` + `files.tar.enc`; `backup-keys.key` cifra `keys.tar.enc` + `config.tar.enc`. Guarde-as em custódia separada do backup e do host (ex.: cofre/HSM futuro); perder ambas torna o backup inútil.
- Formato de artefato `ARTEXBK1`: AES-256-GCM (`cryptography`) por chunks de 1 MiB, chave derivada por HKDF-SHA256 com salt/domínio `backup_id|kind`, nonce único por chunk, AAD = header canônico, flag final autenticada; truncamento/trailing/adulteração falham. O dump/arquivos nunca são gravados em claro.
- Layout de um backup (`<output>/<YYYYMMDDTHHMMSSZ>-<8hex>/`, `0700`/arquivos `0600`):

| Arquivo | Conteúdo | Chave |
|---|---|---|
| `db.dump.enc` | `pg_dump -Fc` de `artex` (schemas `public` e `control`) | dados |
| `files.tar.enc` | `data/` + `control/` de `engine-data` (sem `keys`, `.env`, `secrets`) | dados |
| `keys.tar.enc` | somente `engine-data/keys` | chaves |
| `config.tar.enc` | `.env` + `secrets/` | chaves |
| `manifest.json` | schema `artex.backup/v1`, `backup_id`, timestamps, commit, pins de engine/imagens, componentes (sha256/tamanho/chave/schema), `drill_required` | metadados |
| `manifest.mac` | HMAC-SHA256 do manifesto canônico com chave derivada das duas chaves de backup | metadados |

## 3. Criando backups e rotação

```bash
# Padrão: quiesce control/artex/artex-runner via Compose, recusa workers/egress ativos, reinicia no fim
python3 scripts/backup_engine.py backup \
  --output-dir /var/backups/artex \
  --data-key-file "$ARTEX_BACKUP_DATA_KEY_FILE" \
  --keys-key-file "$ARTEX_BACKUP_KEYS_KEY_FILE"

# Verificação offline (MAC, hashes, AEAD, PGDMP, tar sem traversal/symlink)
python3 scripts/backup_engine.py verify \
  --backup-dir /var/backups/artex/<backup_id> \
  --data-key-file "$ARTEX_BACKUP_DATA_KEY_FILE" \
  --keys-key-file "$ARTEX_BACKUP_KEYS_KEY_FILE"

# Rotação: mantém os N completos mais novos (default 14); dry-run primeiro
python3 scripts/backup_engine.py prune --output-dir /var/backups/artex --keep 14 --dry-run \
  --data-key-file "$ARTEX_BACKUP_DATA_KEY_FILE" --keys-key-file "$ARTEX_BACKUP_KEYS_KEY_FILE"
python3 scripts/backup_engine.py prune --output-dir /var/backups/artex --keep 14 \
  --data-key-file "$ARTEX_BACKUP_DATA_KEY_FILE" --keys-key-file "$ARTEX_BACKUP_KEYS_KEY_FILE"
```

- Overrides para testes/ambientes alternativos: `--engine-data-dir`, `--env-file`, `--secrets-dir`, `--repo-root`, `--compose-file`, `--project`, `--db-container`, `--no-docker-helper`.
- Em stack real `control`/`keys` podem ser root-owned; o arquivamento usa helper Docker pinned (`postgres:16-alpine` por digest) somente-leitura, sem rede, `cap_drop ALL` + `DAC_OVERRIDE`, para ler os bind mounts.
- `--live` pula o quiesce (melhor esforço); não use com workers ativos se precisar de consistência estrita.
- Antes de rotação de chaves (`scripts/rotate_engine_secrets.py`), faça backup do banco + `engine-data/keys`; o backup antigo só restaura com as chaves antigas, e o novo com as novas. Nunca misture dump de um momento com chaves de outro.
- Backups fora do repositório (`/backups/` é ignorado no Git); proteja o diretório e replique para mídia/destino cifrado conforme política. A retenção de backups remove ciphertext antigo; descarte de chaves mestras antigas é crypto-erase.

## 4. Runbook de restauração em ambiente limpo

Pré-requisitos: chaves de backup corretas, backup verificado, Docker/Compose, imagens/digests do stack, porta livre e diretório de destino novo/vazio.

1. **Verifique o backup** com `backup_engine.py verify` (falha obriga parar; nunca restaurar artefato inválido).
2. **Restaure o banco** em um PostgreSQL limpo (mesmo usuário/banco `artex`/`artex`, sem tabelas):
   ```bash
   # postgres recém-criado, vazio, na rede do novo stack
   python3 scripts/backup_engine.py restore-db \
     --backup-dir /var/backups/artex/<backup_id> --db-container <postgres_container> \
     --data-key-file "$ARTEX_BACKUP_DATA_KEY_FILE" --keys-key-file "$ARTEX_BACKUP_KEYS_KEY_FILE"
   ```
3. **Restaure arquivos/chaves/configs** em diretório novo/vazio:
   ```bash
   python3 scripts/backup_engine.py restore-files \
     --backup-dir /var/backups/artex/<backup_id> --target-root /caminho/novo \
     --data-key-file "$ARTEX_BACKUP_DATA_KEY_FILE" --keys-key-file "$ARTEX_BACKUP_KEYS_KEY_FILE" \
     --fix-ownership
   ```
   `--fix-ownership` faz `chown -R 0:0` de `engine-data/{data,control,keys}` via helper Docker pinned (o painel exige dados root-owned/read-only; `keys` voltam a `0700`/`0600`). Sem ele, o operador deve normalizar ownership antes de subir o painel. O destino recebe `engine-data/data`, `engine-data/control`, `engine-data/keys`, `.env` (0600) e `secrets/`.
4. **Monte o stack limpo** apontando `engine-data`/`.env` restaurados (uma cópia do repo/repo root com os arquivos restaurados ou binds equivalentes), suba `postgres`, `artex` e `control` (e depois runner/worker/egress/target conforme necessidade) e aguarde healthchecks.
   - Em compose normal, `engine-init` também ajusta permissões; se restaurar diretamente em `./engine-data` do repo, prefira `--fix-ownership`/`engine-init` e valide que `control`/`keys` estão `0700` e arquivos `*.key` `0600`.
5. **Valide** (critérios de sucesso do drill):
   - login humano com senha preservada funciona e perfil/segredo cifrado (`enc:v1:`) continua decifrável (prova `secret.key` + banco coerentes);
   - `GET /control/audit/verify` retorna `ok` (ledger de controle + âncora);
   - finding/evidência restaurados mantêm versões/status e o bundle da task é exportado via CLI;
   - `python3 scripts/evidence_verify.py bundle.zip --json` retorna `outcome=pass` (prova banco + blobs + ledger de evidências + pins);
   - ledgers de egress antigos verificam com âncora; artefatos de workspace existem; `.env`/secrets restaurados estão corretos e não rastreados;
   - o ambiente de origem permaneceu intacto e o novo stack não compartilha volumes/redes com ele.
6. Em falha: não misture artefatos de backups/chaves diferentes; descarte o ambiente parcial e repita em destino limpo. O `restore` combinado executa banco + arquivos em sequência; não é uma transação distribuída.
7. Registre data/hora UTC, commit, backup_id, duração e resultado na seção 7.

## 5. Política de retenção, purge seguro e relatórios

```bash
# Dry-run (padrão; não altera nada) — requires token admin/sessão para GC de evidências
python3 scripts/retention_engine.py \
  --engine-data-dir ./engine-data --postgres-container <postgres_container> \
  --control-url http://127.0.0.1:8787 --token "$ARTEX_CONTROL_TOKEN" \
  --report-dir ./backups/purge-reports

# Aplicar após revisar o plano (explícito)
python3 scripts/retention_engine.py --apply ... --report-dir ./backups/purge-reports
```

| Categoria | Variável (default) | Ação | Garantias |
|---|---|---|---|
| Evidências | `ARTEX_EVIDENCE_RETENTION_DAYS=90` | `POST /control/evidence/gc` (findings/evidências/blobs antigos) | ledger de evidências preservado + evento `evidence.gc`; bundles externos não são apagados |
| Logs | `ARTEX_LOG_RETENTION_DAYS=30` | `DELETE` transacional em `public.server_logs` com `created_at` antigo | não toca outras tabelas nem logs de auditoria; rotação de logs Docker/host é externa |
| Tarefas/artefatos/tráfego | `ARTEX_TASK_RETENTION_DAYS=30` | remove diretórios antigos em `engine-data/data/tasks` | somente terminais/inativos (sem `artex-worker-<id>`/`artex-egress-<id>`), sem symlink/special; captura de tráfego (quando habilitada) fica no traffic store do painel, com retenção configurável |
| Auditoria de egress | `ARTEX_AUDIT_RETENTION_DAYS=365` | remove diretório inteiro `data/egress-audit/<task>` antigo | verifica hash chain + âncora (`verify_ledger(require_anchor=True)`) antes; nunca poda parcial; ledger inválido/ausente é recusado/registrado; ledgers `control`/`evidence` não são podados |
| Backups | `prune --keep 14` | remove backups completos mais antigos | validação estrutural/criptográfica; nunca toca chaves mestras ou diretórios não-backup |

- `retention_engine.py` recusa dias fora de `1..36500`, categorias inválidas, symlink/special dentro de candidatos e ausência de token/URL/container exigidos; erros retornam código `1` sem fingir sucesso.
- Relatórios JSON (`artex.retention-report/v1`) são gravados em `backups/purge-reports/` (`0700`/`0600`), com modo `dry_run`/`apply`, parâmetros, contagens/bytes, listas de tarefas elegíveis/removidas/ativas/inválidas e resultado — nunca incluem tokens, URLs com credenciais ou conteúdo de logs/artefatos. O `--apply` também imprime o relatório em stdout.
- **Purge seguro (limite físico):** o expurgo é lógico e auditável (validação, dry-run, `--apply` explícito, remoção completa do diretório/linhas, relatório). Em SSD/COW/backups não há garantia de sobrescrita física; para crypto-erase, descarte as chaves de criptografia (backup/segredo) e aplique sanitização de mídia conforme política. Exporte ledgers/evidências que precisem sobreviver antes de removê-los; WORM/head externo ficam em #15.

## 6. Testes e operação

- `gw/tests/test_backup_engine.py` (sem Docker): ida/volta AES-256-GCM, manifesto/MAC/artefato adulterado/faltante/extra, chave errada, separação de chaves, tar traversal/symlink/prefixo inesperado, restore atômico/modos/recusa de destino não vazio, prune keep/dry-run/invalid dirs, `init-keys`.
- `gw/tests/test_retention_engine.py` (sem Docker): cutoffs, dry-run sem mutação, apply tasks/audit, ativos/symlinks, validação de ledger/âncora, logs SQL, relatório redigido/modos, validação de parâmetros.
- `gw/tests/test_engine_backup_contract.py`: scripts executáveis/CLI, `.gitignore /backups/`, envs/defaults, pins/Compose, CI/docs/ADR/README/ROADMAP, ausência de segredos inline.
- `scripts/backup_restore_smoke.py` (Docker real, descartável `artex-backup-it-*`): cria admin/segredo `enc:v1:`/execução/finding/evidência/bundle/logs antigos e novos/ledgers/workspaces, executa backup cifrado com chaves separadas, valida ausência de marcadores em claro, testa adulteração/faltante/chave errada/`prune`, restaura em Postgres+painel+control novos (login, segredo, finding, bundle + `evidence_verify.py`, auditoria), testa retenção dry-run/apply para evidências/logs/tasks/auditoria com ledger preservado e relatório redigido, e limpa tudo. CI roda em `runner-sandbox-integration` junto dos smokes #5–#12.

```bash
PYTHONPATH=gw /tmp/opencode/artex-venv/bin/python -m unittest discover -s gw/tests -v
/tmp/opencode/artex-venv/bin/python scripts/backup_restore_smoke.py
python3 scripts/backup_engine.py --help
python3 scripts/retention_engine.py --help
```

## 7. Registro do último drill

| Campo | Valor |
|---|---|
| Data/hora (UTC) | 2026-12-22T19:04:31Z |
| Commit | `4c40317` (base `main`) + alterações da branch `feat/13-backup-restore-retention` |
| Ambiente | Host local Linux/Docker, stack descartável `artex-backup-it-*` (imagens fixadas por digest), sem tocar lab legado/`engine-data` reais |
| Resultado | PASS |
| Duração | 80.39 s |
| backup_id | `20261222T190349Z-355d34ef` |
| Evidência verificada | task `bk472410e91a`: finding verificado (3 versões), segredo `enc:v1:` restaurado, bundle exportado/verificado offline, auditoria e ledgers íntegros |
| Relatório | [`docs/drills/backup-restore-2026-12-22.json`](../drills/backup-restore-2026-12-22.json) |
| Observações | Drill cobre backup cifrado com chaves separadas, `verify`/tamper/faltante/chave errada, `prune`, restore limpo com login/segredo `enc:v1:`/finding/bundle offline/ledger de controle, retenção dry-run/apply (evidências, logs, tasks, auditoria) e cleanup; execução registrada em `backup_restore_smoke.py --report` |

## 8. Limitações e riscos residuais

- Chaves mestras fora de KMS/HSM; custódia/rotação/descarte são responsabilidade do operador. Perder as chaves perde o backup; expor ambas compromete-os.
- Backup padrão exige janela de manutenção; `--live` é melhor esforço. Restore de banco aceita apenas alvo vazio; `restore` não é atômico entre banco e arquivos.
- Ownership restaurado precisa de `--fix-ownership`/runbook para o painel isolado; `secrets/deepseek.key` restaurado em `0644` por requisito do gateway UID 10001.
- Retenção de logs Docker/host, bundles exportados, WORM/SIEM/head externo e retenção de logs de aplicação além de `public.server_logs` não são automatizados nesta entrega (#15/#20).
- Comprometimento do host com Docker/root ou das chaves mestras carregadas está fora da fronteira; criptografia de disco/KMS/HSM e multi-site ficam para evolução.
