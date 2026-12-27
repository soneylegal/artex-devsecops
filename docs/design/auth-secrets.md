# Autenticação, sessões e segredos do plano de controle

- **Issue:** [#8](https://github.com/soneylegal/artex-devsecops/issues/8)
- **ADR:** [ADR-0005](../adr/0005-auth-sessions-secrets.md)
- **Implementação:** BaaRai `v0.7.2` pinado + `docker-compose.engine.yml`, `scripts/rotate_engine_secrets.py`, `gw/gateway/webproxy.py`, `gw/gateway/llm.py`
- **Testes:** `scripts/engine_auth_security_smoke.py`, `gw/tests/test_engine_auth_contract.py`, `gw/tests/test_llm.py`, `gw/tests/test_webproxy.py`

## 1. Modelo e fronteiras

O painel/API do BaaRai v0.7.2 é o plano de controle de identidade. O `gw-llm` continua sendo o único detentor da chave DeepSeek real (montada read-only); o worker/egress por tarefa não recebe chaves do painel nem de modelo. O painel não é publicado no host: fica acessível apenas na rede interna (`http://artex:8787`) atrás do `control`, que publica `127.0.0.1:${ARTEX_ENGINE_PORT:-8787}` (ADR-0006); o painel mantém apenas `:8788` de captura em loopback e não tem `docker.sock`. A chave de assinatura JWT (`jwt.key`) e a chave de ciframento de segredos (`secret.key`) ficam em `engine-data/keys` (bind mount `/app/keys`), fora do workspace `/app/data` e do PostgreSQL.

## 2. Setup inicial, senha e rate limit

- `POST /api/auth/init` exige o `setup_token` efêmero de 16 bytes (32 hex) gerado no startup quando não há senha de admin. O token é impresso **somente em stderr** do container, não vai para o log sink persistido (`/api/logs`); reiniciar o painel antes do setup gera outro token. Trate os logs do container como sensíveis até o setup e nunca os compartilhe sem redigir a linha `Setup token for the /setup page`.
- Não existe senha padrão. A senha de admin é definida no `/setup`/`POST /api/auth/init`; a API valida **mínimo de 12 runas e máximo de 72 bytes** (limite do bcrypt) e armazena apenas hash bcrypt (`$2...`) na tabela `users`.
- Login (`POST /api/auth/login`, usuário `ARTEX`) usa comparação bcrypt com hash dummy para usuário inexistente/sem senha (tempo uniforme), responde 401 genérico para credenciais inválidas e 403 para conta desabilitada/senha não inicializada.
- Rate limit de login **por IP** (não por conta, para evitar lockout de admin por terceiros): 10 tentativas por janela de 1 minuto; a partir daí bloqueio progressivo de 1 minuto, dobrando até 15 minutos, com HTTP 429 e `Retry-After`. O estado é em memória e reinicia com o processo; sucesso de login limpa o bucket do IP. `change-password` tem limitador separado por IP e por token.
- `ARTEX_TRUSTED_PROXIES` (compose: `ARTEX_ENGINE_TRUSTED_PROXIES`, default vazio) lista CIDRs/IPs de reverse proxies confiáveis para ler `X-Forwarded-For`/`X-Forwarded-Proto` da direita para a esquerda. Sem proxy confiável, esses headers são ignorados; configurar errado permite escolher bucket de rate limit ou forjar HTTPS.
- O painel emite headers de segurança em todas as respostas (`X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, `X-Frame-Options: SAMEORIGIN` ou CSP `frame-ancestors` configurado, `Content-Security-Policy` com `frame-ancestors`/`img-src`) e, no console, `Permissions-Policy`, `Cross-Origin-Opener-Policy: same-origin` e `Cross-Origin-Resource-Policy: same-origin`. HSTS (`Strict-Transport-Security`) só é enviado quando a requisição chega por HTTPS direto ou via proxy confiável com `X-Forwarded-Proto: https`; em HTTP loopback não há HSTS. Antes de expor em rede, coloque TLS na frente e configure o proxy em `ARTEX_ENGINE_TRUSTED_PROXIES`.

## 3. Sessões, logout e CORS

- Autenticação é exclusivamente `Authorization: Bearer <JWT HS256>`; `jwt.key` tem 32+ bytes, modo `0600` em diretório `0700`. Claims incluem `iss=artex`, `aud=artex-api`, `sub`, `jti`, `pwd`, `iat` e `exp` (TTL de 7 dias); `exp` é obrigatório e `alg` só aceita HS256 (sem `none`/troca de algoritmo).
- Toda sessão tem linha em `user_sessions`; `GET /api/me` e rotas administrativas exigem sessão ativa (não revogada, não expirada, usuário habilitado), com revalidação em cache de ~2 s para mudanças feitas por outro processo.
- `POST /api/auth/logout` revoga a sessão e responde 204; o token passa a 401 permanentemente (inclusive após restart do painel, porque a revogação está no banco). Outras sessões do mesmo usuário continuam válidas até logout/expiração.
- `POST /api/auth/change-password` exige sessão válida + senha atual (403 se incorreta), valida a nova senha (>=12 runas), incrementa `auth.password_version` e revoga todas as sessões do usuário na mesma transação; tokens antigos passam a 401 e o login com a senha antiga falha.
- Cookie `artex_token` do console é apenas sinal de navegação do frontend e **não autentica** a API; token em query string/URL também não é aceito. Respostas de login retornam o token no JSON, sem `Set-Cookie` com a sessão.
- CORS só reflete `Origin` da mesma origem da requisição ou loopback em desenvolvimento (`next dev`); origens externas não recebem `Access-Control-Allow-Origin`; não há wildcard. Preflight permite `Content-Type, Authorization, Last-Event-ID`.
- Rotas administrativas (`/api/me`, `/api/tasks`, `/api/logs`, `/api/llm/profiles`, `/api/settings`, etc.) sem token retornam 401; `/api/health` e `/api/ready` são as únicas rotas públicas de liveness/readiness (e `/api/health` não expõe versão/serviço sem sessão).

## 4. Segredos em repouso e diretório de chaves

- Segredos do banco (chave de perfil LLM, headers customizados, proxy, credenciais de tarefa, env de MCP, settings secretos, snapshots de auth capturados, hooks etc.) são cifrados com **AES-256-GCM** (`enc:v1:` + base64 de nonce+ciphertext), nonce aleatório por valor e AAD por tabela/coluna (`settings.<key>` para settings). Valores vazios permanecem vazios; valor que não decripta é erro, nunca devolvido como texto.
- A chave de ciframento (`secret.key`, 32 bytes em base64 ou hex) e a chave JWT (`jwt.key`, >=32 bytes) ficam em `ARTEX_JWT_KEY_DIR=/app/keys` → bind mount `./engine-data/keys:/app/keys`, fora do PostgreSQL e do workspace `/app/data`. `engine-init` força `/keys` em `0700` e arquivos `*.key` em `0600`; o próprio painel também aperta permissões no startup e nunca sobrescreve chave existente.
- Startup com segredos cifrados no banco e chave ausente/errada falha fechado (não gera nova chave sobre dados cifrados). O `gw-llm` continua com `secrets/deepseek.key` somente-leitura em `/run/secrets/deepseek_api_key` (modo `644` no host para leitura pelo UID do gateway), fora do painel/worker/runner; o compose não define `ARTEX_SECRET_KEY` nem senha de admin.

## 5. Rotação de chaves (runbook)

A imagem runtime do BaaRai v0.7.2 não inclui `/app/scripts/rotate-secrets.sh`; use o script do repositório, que chama o contrato suportado do binário (`/app/artex -rotate-secrets`) dentro do container:

```bash
# stack do engine em execução (docker-compose.engine.yml, serviço artex)
python3 scripts/rotate_engine_secrets.py

# opções: --container <nome>, --url http://127.0.0.1:8787, --key-dir /app/keys, --artex-bin /app/artex
python3 scripts/rotate_engine_secrets.py --container artex-engine-artex-1 --url http://127.0.0.1:8787
```

Procedimento:

1. Faça backup do banco e de `engine-data/keys` com `scripts/backup_engine.py` (artefatos `db.dump.enc`/`files.tar.enc` com chave de dados e `keys.tar.enc`/`config.tar.enc` com chave de chaves separada; ver [`backup-restore-retention.md`](backup-restore-retention.md)). Sem a chave antiga, segredos cifrados não são recuperáveis; o backup antigo só restaura com as chaves antigas.
2. Prefira uma janela de manutenção: a rotação re-encripta todos os valores cifrados e incrementa `auth.password_version`, invalidando **todas** as sessões.
3. Execute `scripts/rotate_engine_secrets.py`. O script:
   - valida que o container está rodando e que `jwt.key`/`secret.key` existem em `/app/keys` (falha fechado se ausentes);
   - gera novas chaves em staging `0600` dentro de `/app/keys` via helper Python no container, sem imprimir/retornar material de chave;
   - executa `/app/artex -rotate-secrets -rotate-old-secret-file /app/keys/secret.key -rotate-new-secret-file <staged>` (re-encripta o banco e incrementa a versão de senha atomicamente; em erro, staging é limpo e as chaves atuais permanecem);
   - troca `secret.key`/`jwt.key` atomicamente (`os.replace` + `fsync`), mantém `0600`/`0700`, reinicia o container e aguarda `GET /api/auth/status` 200;
   - verifica que os hashes das chaves mudaram e os modos estão corretos, imprimindo apenas `rotated=yes keys_rotated=yes modes=ok restarted=yes status=200`.
4. Após a rotação, faça login novamente com a senha atual; tokens antigos retornam 401 e os perfis/segredos continuam decifráveis (o startup valida todas as colunas cifradas). Se o painel não subir, restaure banco + chaves do backup em conjunto; nunca misture banco novo com chave antiga nem o contrário.
5. Em caso de suspeita de vazamento de `jwt.key`, a rotação invalida sessões; em caso de vazamento de `secret.key`, re-encripte com a rotação e reentre com credenciais confiáveis.

## 6. Redaction em logs, erros e artefatos

- O setup token é impresso no stderr do processo, não no log sink persistido; `/api/logs` e `/api/logs/history` registram apenas o aviso de que o token foi emitido no console.
- O gateway `gw-llm` não loga a chave DeepSeek nem o header `Authorization` (substitui o header do cliente pela chave real apenas no upstream; testes verificam ausência da chave em logs/respostas de erro). O `gw-llm` também não devolve a chave em `/healthz` (apenas `key_configured` booleano).
- O proxy web do gateway (`gw/gateway/webproxy.py`) remove query string/fragmento do path antes de logar (`/search?token=...` vira `/search`), além de sanitizar caracteres de controle; o ledger de egresso (#7) já remove query/segredos e exporta apenas allowlist redigida.
- Snapshot de configuração do painel redige DSN/senha; o painel usa `maskedSecret` para proxies/chaves em respostas da API e nunca serializa `api_key`/`custom_headers` em leitura (`json:"-"`).
- Testes reais varrem `/api/logs`, `/api/logs/history`, stderr do painel e `/app/data` procurando senhas, setup token (fora do stderr esperado), JWTs, chave de modelo dummy, senha do Postgres e token do runner; qualquer vazamento falha o CI.

## 7. Matriz de controles × evidências

| Controle da Issue #8 | Implementação/operação | Evidência/teste |
|---|---|---|
| Setup com token único, sem senha padrão, senha mínima | `POST /api/auth/init` + setup token em stderr; validação 12 runas/72 bytes; compose sem senha padrão | `engine_auth_security_smoke.py` (token errado 403, senha curta 400, reuso 403); `test_engine_auth_contract.py` |
| Rate limit de login e bloqueio progressivo | limiter por IP 10/min, bloqueio 1→15 min, `Retry-After`; `ARTEX_TRUSTED_PROXIES` opcional | smoke: 10 erros 401, 11ª 429 + `Retry-After`; restart limpa limiter |
| Sessões server-side revogáveis, logout, expiração, troca de senha | JWT HS256 com `jti`/`pwd`/`exp`, linha `user_sessions`, logout revoga, troca de senha incrementa versão e revoga todas | smoke: logout 401, JWT expirado/sem exp/adulterado/alg none 401, persistência e revogação após restart, troca de senha invalida tokens |
| Cookies/headers seguros e CORS restrito | Bearer-only; cookie/query não autenticam; headers nosniff/Referrer/X-Frame/CSP/COOP/CORP/Permissions; CORS same-origin/loopback; HSTS só HTTPS | smoke: headers, CORS externo bloqueado, preflight same-origin, cookie/query 401 |
| Segredos em repouso cifrados com chave fora do banco | AES-256-GCM `enc:v1:`; `jwt.key`/`secret.key` em `/app/keys` 0700/0600 fora de `/app/data`; compose sem chave inline | smoke: DB `enc:v1:` sem plaintext, GET de perfis sem chave, modos de chaves, startup pós-rotação |
| Rotação documentada e testada | `scripts/rotate_engine_secrets.py` via `/app/artex -rotate-secrets` + troca atômica + restart/healthcheck | smoke: hashes mudam, ciphertext muda, `auth.password_version` incrementa, sessões antigas 401, login/perfil funcionam; docs/ADR-0005 |
| Redaction em logs/erros/snapshots | logs do painel sem segredos; gateway sem chave; webproxy sem query; audit ledger #7 sem query/segredos | `test_llm.py`, `test_webproxy.py`, `test_audit_ledger.py`; smoke varre API logs/stderr/data |
| Rotas administrativas exigem sessão/token | `requireAuth`/`requirePerm` no BaaRai; health/ready públicos mínimos | smoke: `/api/me`, `/api/tasks`, `/api/logs`, `/api/llm/profiles`, `/api/settings` sem token 401 |

## 8. Limitações e riscos residuais

- **RBAC/service tokens entregues no #9:** papéis, escopos e tokens de serviço são impostos pelo control-plane gateway ([ADR-0006](../adr/0006-control-plane-rbac-tokens.md), [`docs/design/rbac-service-tokens.md`](rbac-service-tokens.md)); o painel não é publicado no host. Aprovações por risco vinculadas à ação, política determinística e kill switch (tarefa/global) foram entregues no #10 ([ADR-0007](../adr/0007-approvals-risk-kill-switch.md), [`docs/design/approvals-risk-kill-switch.md`](approvals-risk-kill-switch.md)), com decisões exigindo sessão humana nomeada. SSO/MFA/SCIM ficam para #25; o restante desta seção descreve os controles de auth do painel atrás do gateway e continua válido.
- **Rate limit em memória e por IP:** reinicia com o processo e não substitui proteção de rede/reverse proxy; clientes atrás do mesmo NAT compartilham bucket; `ARTEX_TRUSTED_PROXIES` mal configurado permite forjar IP/proto.
- **HTTP em loopback:** TLS termination e HSTS dependem de reverse proxy confiável antes de qualquer exposição de rede; não exponha a porta do painel publicamente.
- **Chaves de criptografia:** perder `engine-data/keys` inutiliza segredos cifrados; backup separado (`keys.tar.enc` com chave de backup distinta), restore drill e retenção foram entregues na #13 ([ADR-0010](../adr/0010-backup-restore-retention.md)); as chaves mestras de backup ficam fora do repositório/backups, mas não estão em KMS/HSM/WORM nesta fase.
- **Segredos de deploy em variáveis de ambiente:** `POSTGRES_PASSWORD` e `ARTEX_ENGINE_RUNNER_TOKEN` continuam em env do compose (visíveis a quem controla Docker/host); a cifragem em repouso cobre os segredos do banco do painel, não o env do host.
- **Logs de container:** o setup token aparece no stderr do painel por design até o setup; restrinja acesso a `docker logs` e não compartilhe logs sem redigir. O token não é persistido no log sink nem em `/app/data`.
- **Rotação exige Docker/root no host:** o script opera no container do painel via `docker exec`/`docker restart`; comprometimento do host/Docker já está fora da fronteira protegida.
- **Cobertura de testes:** o smoke usa segredos efêmeros e imagem pinada; pull da imagem do painel (~7,4 GB descompactada) deixa o job `runner-sandbox-integration` mais lento no CI. Testes não substituem revisão de upgrade do BaaRai (novo ADR/validação).

## 9. Verificação local

```bash
PYTHONPATH=gw /tmp/opencode/artex-venv/bin/python -m unittest discover -s gw/tests -v
python3 scripts/engine_auth_security_smoke.py
python3 scripts/rotate_engine_secrets.py --help
```

O smoke imprime apenas fatos booleanos (`PASS engine auth security: ...`) sem segredos e faz cleanup de containers, rede e volumes temporários (`artex-auth-it-*`).
