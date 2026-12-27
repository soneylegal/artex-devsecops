# ADR-0005 — Autenticação, sessões e segredos do plano de controle

- **Status:** Aceito
- **Data:** 2026-12-22
- **Decisores:** soneylegal
- **Relacionados:** [ADR-0001](0001-engine-baseline.md), [`docs/design/auth-secrets.md`](../design/auth-secrets.md), [`docs/engine.md`](../engine.md), [`docs/security/threat-model.md`](../security/threat-model.md), [Issue #8](https://github.com/soneylegal/artex-devsecops/issues/8), [#9](https://github.com/soneylegal/artex-devsecops/issues/9), [#13](https://github.com/soneylegal/artex-devsecops/issues/13)

## Contexto

A Issue #8 exige uma base sólida de identidade e proteção de segredos antes de qualquer uso em rede: setup com token único e sem senha padrão, senha mínima, rate limit de login com bloqueio progressivo, sessões server-side revogáveis com logout/expiração/invalidação em troca de senha, cookies/headers seguros e CORS restrito, segredos em repouso cifrados com chave fora do banco + rotação documentada/testada, redaction em logs/erros/snapshots e testes de segurança em CI.

O BaaRai `v0.7.2` (verificado em `server/auth.go`, `server/login_limit.go`, `db/users.go`, `db/secrets.go`, `server/security_headers.go`, `server/server.go`, `cmd/artex/main.go` e `docs/OPS.md` do clone read-only) já implementa a maior parte desses controles:

- setup token efêmero de 16 bytes impresso apenas em stderr (não persiste no log sink), sem senha padrão; senha de 12 runas a 72 bytes com bcrypt; comparação com hash dummy para usuário inexistente/sem senha;
- JWT HS256 com `jti`, `sub`, `pwd`, `iss`, `aud`, `iat`, `exp` (7 dias), sessão correspondente em `user_sessions`, logout que revoga a linha, troca de senha que revoga sessões e incrementa `auth.password_version`, extração exclusiva por `Authorization: Bearer` (cookie/query não autenticam) e cache de sessão revalidado a cada ~2 s;
- rate limit de login por IP (10 tentativas/min; bloqueio progressivo 1→15 min com `Retry-After`, em memória) e limite de troca de senha por IP+token; `ARTEX_TRUSTED_PROXIES` para `X-Forwarded-For`/`X-Forwarded-Proto`;
- CORS restrito à mesma origem (ou loopback de desenvolvimento), sem wildcard; headers `nosniff`, `Referrer-Policy: same-origin`, `X-Frame-Options: SAMEORIGIN`, CSP `frame-ancestors`, `Permissions-Policy`/COOP/CORP no console; HSTS apenas sob HTTPS (direto ou proxy confiável);
- segredos em repouso com AES-256-GCM (`enc:v1:...`, nonce por valor, AAD por tabela/coluna) usando `secret.key` (32 bytes base64/hex) em `ARTEX_JWT_KEY_DIR` (`/app/keys/secret.key`, modo `0600`, diretório `0700`) ou `ARTEX_SECRET_KEY`; o startup falha se houver cifrados sem chave correta e faz backfill de plaintext legado;
- binário `/app/artex` com `-rotate-secrets -rotate-old-secret-file ... -rotate-new-secret-file ...` para re-encriptar segredos e incrementar `auth.password_version` atomicamente no banco.

Restrições do nosso stack: imagens fixadas por digest (não há fork do engine), painel exposto apenas em loopback, `engine-data/keys` é bind mount fora do workspace/banco, `secrets/deepseek.key` permanece exclusivo do `gw-llm`, e a imagem runtime do painel **não** contém o script `scripts/rotate-secrets.sh` do upstream.

## Decisão

1. **Usar os controles nativos do BaaRai v0.7.2 sem fork**, integrando-os ao nosso compose, runbook, testes e documentação; não criar uma camada concorrente de autenticação no gateway.
2. **Hardening do deploy:** `engine-init` garante `/keys` em `0700` e arquivos `*.key` em `0600`; `ARTEX_TRUSTED_PROXIES` é configurável via `ARTEX_ENGINE_TRUSTED_PROXIES` (default vazio = nenhum proxy confiável); portas do painel continuam só em loopback (a partir do #9 o `control` publica 8787 em loopback e o painel fica interno, ADR-0006); nenhum `ARTEX_SECRET_KEY` ou senha de admin entra no compose/`.env.example`; `POSTGRES_PASSWORD` e `ARTEX_ENGINE_RUNNER_TOKEN` permanecem obrigatórios por `${...:?}`; chaves ficam em `engine-data/keys` e nunca no workspace/banco.
3. **Rotação operacional própria:** `scripts/rotate_engine_secrets.py` orquestra a rotação via `docker exec` no container do painel: gera novo `jwt.key` e `secret.key` em staging `0600` dentro de `/app/keys` (sem imprimir/retornar material), executa `/app/artex -rotate-secrets` com a chave antiga e a nova, troca os arquivos atomicamente (`os.replace` + `fsync` + `chmod 0600`), reinicia o painel, aguarda `/api/auth/status` 200 e verifica que os hashes/modos mudaram, imprimindo apenas resumo booleano. Em falha antes da troca, os arquivos atuais permanecem e o staging é limpo.
4. **Redaction no nosso gateway:** `webproxy._safe_path_for_log` remove query string/fragmento antes de logar; `llm.py` continua sem logar a chave/Authorization (coberto por teste); o ledger de egresso (#7) já remove query/segredos.
5. **Validação real em CI:** novo `scripts/engine_auth_security_smoke.py` sobe Postgres + painel v0.7.2 descartáveis e testa setup token/força de senha, rotas administrativas 401, rate limit progressivo 429, sessões/revogação/expiração/JWT adulterado/alg none, persistência e revogação após restart, headers/CORS/bearer-only, troca de senha, bcrypt no banco, cifragem `enc:v1:` de perfil LLM, permissões de chaves, redaction em API logs/stderr/data, rotação de chaves com o script e invalidação de sessões. O script roda no job obrigatório `runner-sandbox-integration`.
6. **Testes estáticos/unitários:** `gw/tests/test_engine_auth_contract.py` fixa o contrato do compose/CI/scripts/docs; `gw/tests/test_webproxy.py` e `gw/tests/test_llm.py` cobrem redaction de URL/segredos.
7. **Limites explícitos:** RBAC/API tokens de CI foram entregues no #9 ([ADR-0006](0006-control-plane-rbac-tokens.md)); SSO/MFA permanecem para #25; backup/restore de chaves e retenção para #13; TLS termination antes de exposição em rede continua obrigatório (painel fala HTTP em loopback e só emite HSTS atrás de proxy confiável); rate limit em memória por IP reinicia com o processo; chave de criptografia perdida inutiliza segredos (backup separado obrigatório); setup token continua aparecendo no stderr do container por design.

## Alternativas consideradas

- **Forkar/patchar o BaaRai para mudar auth/sessões:** rejeitado; os controles já existem no v0.7.2, o custo de manutenção AGPL/patch é alto e o risco de regressão é maior. Correções upstream devem entrar por upgrade pinado com novo ADR/validação.
- **Camada própria de login/sessões no gateway:** rejeitado; duplicaria identidade e criaria dois planos de autenticação concorrentes, contrariando o ADR-0001/0003.
- **Usar `/app/scripts/rotate-secrets.sh` do upstream:** indisponível na imagem runtime v0.7.2; o script próprio usa o contrato suportado (`-rotate-secrets` do binário) com as mesmas garantias de ordem (banco antes da troca das chaves) e verificação pós-restart.
- **Cofre externo/KMS/HSM para `secret.key`/`jwt.key`:** desejável para produção, mas adiciona infraestrutura fora do escopo do lab; pode ser adicionado em #13/#25 mantendo o mesmo contrato de arquivo ou `ARTEX_SECRET_KEY`.
- **Substituir o rate limit por lockout por conta:** rejeitado; o upstream evita lockout de admin por terceiros e limita por IP com bloqueio progressivo, que é o comportamento desejado.

## Consequências

- O stack operacional herda controles fortes de autenticação/sessões/segredos sem divergir do engine pinado, com rotação testada e documentada e testes reais em CI.
- O job `runner-sandbox-integration` passa a puxar a imagem do painel (7,4 GB descompactada) e executar o smoke de auth/segredos; o timeout do job sobe para acomodar a validação.
- Riscos residuais ficam registrados no threat model: SSO/MFA (#25) e trust boundary do control plane (#9/ADR-0006), rate limit em memória por IP, dependência de TLS/reverse proxy para rede, backup/restore e retenção de chaves (#13), logs de container com setup token inicial (operador deve restringir acesso e rotacionar/restart antes do setup em ambiente compartilhado).
- Qualquer upgrade do BaaRai exige revalidar este ADR e o smoke de auth/segredos com a nova imagem pinada.

## Referências

- [`docs/design/auth-secrets.md`](../design/auth-secrets.md), [`docs/engine.md`](../engine.md), [`docs/ci.md`](../ci.md), [`docs/security/threat-model.md`](../security/threat-model.md)
- `scripts/rotate_engine_secrets.py`, `scripts/engine_auth_security_smoke.py`, `gw/tests/test_engine_auth_contract.py`
- BaaRai `v0.7.2`: `server/auth.go`, `server/login_limit.go`, `db/users.go`, `db/secrets.go`, `server/security_headers.go`, `server/server.go`, `cmd/artex/main.go`, `docs/OPS.md`
- Issue [#8](https://github.com/soneylegal/artex-devsecops/issues/8), [#9](https://github.com/soneylegal/artex-devsecops/issues/9), [#13](https://github.com/soneylegal/artex-devsecops/issues/13)
