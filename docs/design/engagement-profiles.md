# Perfis de engagement e autoaprovação read-only

Implementa [ADR-0024](../adr/0024-engagement-profiles.md). Objetivo: reduzir burocracia operacional — um manifesto curto gera política assinada, chaves e regras de autoaprovação read-only, sem lista explícita de rotas.

## 1. Manifesto (`artex.engagement/v1`)

```yaml
apiVersion: artex.engagement/v1
kind: Engagement
name: hmg-projeto
project: projeto-hmg
environment: staging          # staging (default 30 dias) ou production (default 10 min)
domain: hmg.example.test
extra_domains: [api.example.test]  # opcional (até 10; ex.: API/WS do SPA)
ports: [443]
methods: [GET, HEAD]         # somente GET/HEAD/OPTIONS
deny_paths: ["/admin/*", "/api/private/*"]
owner: soneylegal
approver: soneylegal
ticket: HMG-2026-12-24
window_minutes: 10           # opcional; default por ambiente
auto_approve_read_only: true
limits:
  requestsPerSecond: 1
  maxConcurrent: 1
  maxRequestBodyBytes: 65536
  budgets: {tokens: 1000, turns: 1, costUsd: 0.1, wallClockSeconds: 180}
```

- Defaults de `deny_paths`: `/logout`, `/signout`, `/api/auth/*`, `/api/session/*` (sempre mesclados com os informados).
- `methods` aceita apenas `GET`/`HEAD`/`OPTIONS` (perfil read-only; mutações exigem outro escopo/ADR).
- Escopo por domínio/portas, sem lista obrigatória de rotas; `discover` (ADR-0023) faz a descoberta dentro da política.
- Produção: janela curta (10 min default); staging: perfil contínuo (30 dias default). Ajuste `window_minutes` se necessário.
- Validação: domínio hostname (sem URL/path/wildcard), portas 1–65535, ticket/owner/approver obrigatórios, sem chaves desconhecidas, limites/budgets válidos.

## 2. CLI

```bash
python3 scripts/engagement_cli.py validate --manifest engagement.yaml
python3 scripts/engagement_cli.py prepare --manifest engagement.yaml \
  --output-dir .artex/engagements/hmg [--key-dir ~/.artex/engagements/hmg/keys] \
  [--control-dir engine-data/control]

python3 scripts/artex_cli.py verify --policy .artex/engagements/hmg/signed-policy.yaml \
  --trusted-keys .artex/engagements/hmg/trusted_keys.json --target https://hmg.example.test --mode discover

python3 scripts/artex_cli.py scan --policy .artex/engagements/hmg/signed-policy.yaml \
  --target https://hmg.example.test --mode discover --max-pages 15 --max-depth 2 --fail-on none --output report.json
```

Arquivos gerados em `--output-dir`:

- `signed-policy.yaml`: `ScopePolicy` assinado (validade/janela, target domínio/portas, deny list, limites, redirects `maxHops: 0`, default deny);
- `trusted_keys.json`: somente chaves públicas;
- `approval-rules.json`: `artex.approval/v1` com `allow-read-http` (`GET`/`HEAD`/`OPTIONS`) e denies dos `deny_paths`;
- `engagement-summary.json`: resumo sem segredo privado (com `policy_sha256`, janela, `approval_rules_sha256`, key id).
- Chave privada em `--key-dir` (default `<output-dir>/keys`), arquivo `signing.key` modo `0600`; nunca deve ir para o Git/logs.

## 3. Autoaprovação read-only

- O `control` já autoaprova HTTP `GET`/`HEAD`/`OPTIONS`/`CONNECT` e comandos de leitura/validação; o arquivo gerado torna a regra explícita e adiciona `deny` dos `deny_paths`.
- `engagement_cli.py run` instala `trusted_keys.json` e `approval-rules.json` em `/app/control` do container `control` local (`docker cp`, detectado por label compose; `--control-container` para escolher). O `control` lê `/app/control/trusted_keys.json` a cada scan e recarrega `/app/control/approval-rules.json` automaticamente quando muda — **sem recriar o container**.
- Defaults do compose: `ARTEX_CONTROL_POLICY_TRUSTED_KEYS_FILE=/app/control/trusted_keys.json` e `ARTEX_APPROVAL_RULES_FILE=/app/control/approval-rules.json`; ambos podem ser sobrescritos no `.env`.
- Regras embutidas continuam: `deny` (metadata) > `ask` (mutações, exfil, privilégio, interpretadores) > `allow` (GET/HEAD/OPTIONS, leitura). POST/PUT/PATCH/DELETE continuam exigindo aprovação humana; `deny_paths` e metadata/loopback continuam bloqueados.
- `prepare --control-dir` continua disponível para copiar `approval-rules.json` para um diretório gravável; `run` usa o container ativo (a stack do engine precisa estar no ar e o token de serviço em `ARTEX_CONTROL_TOKEN`/`--token`).

## 4. Limitações/posicionamento

- Perfil read-only: não executa mutações, login, formulários, força bruta, upload ou exploração; para isso é necessário escopo/ADR específico e aprovação.
- HTTPS sem inspeção L7: allowlist por host/porta; o escopo de métodos/paths é aplicado por regras de probe/approval/deny e não por MITM TLS.
- A autoaprovação cobre HTTP read-only e ferramentas de leitura/validação; comandos desconhecidos/interpretadores continuam `ask`; sem bypass de hard denies.
- `staging` contínuo é um perfil de 30 dias, não eterno; renovação exige reemitir/assinar nova política. `production` deve ser janela curta e revisada após execução.
- O perfil não integra ainda skills/LLM/browser por padrão; para browser/SPA use `limits.maxConcurrent` maior (ex.: 10) e `requestsPerSecond` compatível (ex.: 5), pois páginas abrem múltiplas conexões de assets/API; o browser roda pelo worker customizado (ADR-0025) e usa o mesmo egress proxy autenticado.
- `extra_domains` permite incluir hosts de API/WS do SPA (ex.: `api.example.test`); para produção/browser continuam exigidos gate e controles próprios.

## 5. Testes

`gw/tests/test_engagement.py`: defaults staging/produção, validação de manifesto/limites/métodos/domínio, geração/assinatura/verificação de política, `approval-rules` (GET allow, POST ask, deny paths, metadata deny), arquivos sem chave privada, permissões `0600` da chave e CLI `validate`/`prepare`. `gateway-tests` roda a suíte.
