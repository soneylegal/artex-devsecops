# ADR-0010 — Backup, restauração, retenção e purge operacional

- **Status:** Aceito
- **Data:** 2026-12-22
- **Decisores:** soneylegal
- **Relacionados:** [ADR-0001](0001-engine-baseline.md), [ADR-0004](0004-audit-ledger.md), [ADR-0005](0005-auth-sessions-secrets.md), [ADR-0006](0006-control-plane-rbac-tokens.md), [ADR-0009](0009-evidence-bundle.md), [`docs/design/backup-restore-retention.md`](../design/backup-restore-retention.md), [`docs/security/threat-model.md`](../security/threat-model.md), [Issue #13](https://github.com/soneylegal/artex-devsecops/issues/13), [#14](https://github.com/soneylegal/artex-devsecops/issues/14), [#15](https://github.com/soneylegal/artex-devsecops/issues/15)

## Contexto

O stack operacional guarda estado crítico em dois lugares: PostgreSQL (`public` do painel e `control` do nosso plano de controle) e `engine-data/` (workspaces/artefatos de tarefas, evidências content-addressed, ledgers de egress/controle/evidências, chaves `jwt.key`/`secret.key`). Configurações sensíveis vivem ainda em `.env` e `secrets/deepseek.key`. Sem backup testado, um incidente ou erro de operador perde histórico de tarefas, provas e segredos; sem retenção, o disco cresce indefinidamente e dados antigos permanecem expostos.

O BaaRai `v0.7.2` documenta `backup.sh` (dump `pg_dump` + tar opcional de `data/`) e rotação de chaves via `rotate-secrets.sh`, mas não criptografa o backup, não separa chaves do banco em artefatos/chaves distintas, não tem restore drill automatizado nem política de retenção/purge para as nossas evidências, workspaces, logs e ledgers. A Issue #13 exige backup consistente com rotação, restore em ambiente limpo reproduzindo stack funcional com verificação de evidência, chaves fora do backup do banco (ou cifradas com chave separada) e retenção/purge testados e documentados.

## Decisão

Implementar operação de backup/restore/retenção própria, fora do motor e sem fork, com scripts Python auditáveis e dependências já fixadas (`cryptography` de `requirements-dev.txt`, Docker/Compose existentes):

1. **Dois segredos de backup independentes.** `scripts/backup_engine.py init-keys` gera `backup-data.key` e `backup-keys.key` (32 bytes aleatórios, `0600` em diretório `0700`) fora do repositório e do destino de backups. A chave de dados protege `db.dump.enc` e `files.tar.enc`; a chave de chaves protege `keys.tar.enc` e `config.tar.enc`. O script recusa chaves iguais, sobrescrita, arquivos com permissão frouxa e chaves dentro do repositório/destino. Nenhuma chave mestra entra em backup, log ou manifesto.
2. **Backup cifrado em streaming.** Cada artefato usa AES-256-GCM por chunks (`ARTEXBK1`, header versionado com `backup_id`/`kind`/`schema`/salt/nonce prefix; HKDF-SHA256 por artefato; nonce único por chunk; AAD = header canônico). O dump `pg_dump -Fc` (schemas `public` + `control`) é coletado do container `postgres` e flui direto para o cifrador; nunca há dump em claro em disco. `files.tar.enc` cobre `engine-data/data` + `engine-data/control` (tarefas/artefatos/tráfego, evidências/blobs/ledgers/estado); `keys.tar.enc` cobre apenas `engine-data/keys`; `config.tar.enc` cobre `.env` + `secrets/`. `manifest.json` registra backup_id/timestamp/commit/pins/componentes (sha256/tamanho/tipo/chave) e `manifest.mac` é HMAC-SHA256 com chave derivada das duas chaves de backup. Qualquer alteração/remoção/artefato extra falha.
3. **Consistência e rotação.** Por padrão o backup faz quiesce dos escritores da aplicação via Compose (`control`, `artex`, `artex-runner`), recusando containers ativos `artex-worker-*`/`artex-egress-*` e reiniciando os serviços que estavam rodando em `trap`; `--live` é opt-in documentado como melhor esforço. Saída atômica em staging + `rename`, lock exclusivo, diretórios `0700`/arquivos `0600`; `prune --keep N` (default 14) mantém os N backups completos mais novos, com `--dry-run` e validação estrutural ou criptográfica opcional. Backups ficam fora do Git (`/backups/` ignorado).
4. **Restore verificado e limpo.** `verify` valida MAC, hashes, AEAD, `PGDMP`, inventário tar (sem traversal/absoluto/symlink/hardlink/especial/duplicado) e prefixos esperados por artefato. `restore-files` restaura em staging e renomeia atomicamente para um destino novo/vazio (`engine-data/{data,control,keys}`, `.env`, `secrets/`), preservando mtime e aplicando modos seguros (`.env 0600`, `keys/ 0700`/arquivos `0600`, `secrets/deepseek.key 0644`); `--fix-ownership` normaliza `engine-data/{data,control,keys}` para `root:root` via helper Docker pinned, requisito do isolamento do painel no Compose. `restore-db` exige PostgreSQL alvo vazio e executa `pg_restore --exit-on-error --no-owner --no-privileges` via container. Chave errada, adulteração ou tar inseguro falham sem alterar o destino.
5. **Retenção e purge.** `scripts/retention_engine.py` opera em dry-run por padrão e exige `--apply` para apagar, com relatório JSON redigido (`0600`) por execução: evidências via GC existente (`/control/evidence/gc`, ledger preservado, default 90 dias); logs via `DELETE` transacional em `public.server_logs` (default 30 dias); workspaces/artefatos antigos em `engine-data/data/tasks` apenas terminais/inativos e sem symlink (default 30 dias); ledger de auditoria de egress por task inteira apenas após `verify_ledger` com âncora, nunca poda parcial (default 365 dias; inválido é recusado/registrado). Ledgers `control`/`evidence` não são podados automaticamente. O purge é lógico/auditável; destruição física em SSD/COW não é prometida — usar criptografia em repouso, expiração de backups/descarte de chaves (crypto-erase) e sanitização de mídia.
6. **Drill obrigatório e registro.** `scripts/backup_restore_smoke.py` sobe stack real descartável, cria estado/segredo cifrado/evidência/bundle/logs/ledgers, faz backup, testa adulteração/faltante/chave errada/rotação, restaura em containers/volume/rede/porta novos, valida login/segredo/evidência/bundle offline/ledger, executa retenção dry-run/apply e emite relatório de drill redigido; roda no CI (`runner-sandbox-integration`). O runbook registra data/hora UTC, commit e resultado do último drill.

## Alternativas consideradas

- **Reutilizar apenas `backup.sh` do BaaRai:** rejeitado; não inclui schema `control`/evidências de forma versionada, não cifra, não separa chaves, não tem restore drill nem retenção/purge das categorias operacionais.
- **Backup único com chaves dentro:** rejeitado pelo critério de aceite (comprometer o backup compromete DB e chaves) e por dificultar rotação.
- **Criptografia via GPG/age/ferramenta externa:** rejeitado para manter dependências mínimas e determinismo; `cryptography` já está fixado e permite streaming/AEAD/HKDF/HMAC.
- **Segurar arquivos de snapshot em claro para copiar depois:** rejeitado; o streaming direto para o cifrador evita plaintext persistido.
- **Purge por prefixo em ledgers ou remoção automática de tabelas do painel:** rejeitado; quebraria cadeias tamper-evident e contratos do BaaRai.
- **Prometer `shred`/overwrite seguro em qualquer mídia:** rejeitado como garantia; documentos e relatórios declaram o limite físico (SSD/COW/backups).

## Consequências e limitações

- Perder as duas chaves de backup torna os backups irrecuperáveis; perdê-las junto com o backup anula a separação. Chaves mestras precisam de custódia separada (fora do host/backups), com rotação/descarte documentados.
- A chave de chaves protege tanto as chaves do painel quanto `.env`/`secrets`; um comprometimento dessa chave expõe esses artefatos, mas não o dump/arquivos de aplicação (chave de dados distinta).
- O backup por padrão requer janela de manutenção (quiesce) e nenhum worker/egress ativo; `--live` pode capturar arquivos e banco em instantes ligeiramente diferentes.
- O restore de banco é destrutivo apenas em banco alvo vazio (recusa não vazio); `restore` é composto por duas fases (DB e arquivos), não uma transação distribuída. Em falha, o operador repete em ambiente limpo.
- Ownership dos dados restaurados precisa ser normalizado (`--fix-ownership`/`engine-init`) antes de subir o painel em modo isolado; `.env`/`secrets` restaurados ficam no host e não devem ser versionados.
- Retenção de bundles exportados fora do control, WORM/SIEM/head externo, coleta automática de versões e retenção de logs do Docker/host continuam responsabilidade operacional ou de issues futuras (#15/#20).
- Sem criptografia de disco/KMS/HSM, a proteção em repouso é a cifragem dos artefatos de backup; comprometimento do host com as chaves mestras carregadas é fora da fronteira protegida.

## Referências

- [`docs/design/backup-restore-retention.md`](../design/backup-restore-retention.md), [`docs/engine.md`](../engine.md), [`docs/ci.md`](../ci.md), [`docs/security/threat-model.md`](../security/threat-model.md), [`docs/design/auth-secrets.md`](../design/auth-secrets.md), [`docs/design/audit-ledger.md`](../design/audit-ledger.md), [`docs/design/evidence-bundle.md`](../design/evidence-bundle.md)
- BaaRai `v0.7.2`: `docs/OPS.md`, `scripts/backup.sh`, `scripts/rotate-secrets.sh`.
