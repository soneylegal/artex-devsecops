# ADR-0024 — Perfis de engagement e autoaprovação read-only

- **Status:** Aceito (2026-12-24)
- **Relacionados:** [ADR-0002](0002-scope-policy.md), [ADR-0007](0007-approvals-risk-kill-switch.md), [ADR-0023](0023-discover-read-only.md), [`docs/design/engagement-profiles.md`](../design/engagement-profiles.md), [`docs/design/approvals-risk-kill-switch.md`](../design/approvals-risk-kill-switch.md), [`docs/security/threat-model.md`](../security/threat-model.md)

## Contexto

O fluxo manual de criar política YAML, gerar/gerenciar chave Ed25519, assinar, configurar chaves públicas e repetir aprovações por alvo/rota criava fricção excessiva sem ganho proporcional de segurança. O escopo de pentest deve ser por engajamento (domínio + ambiente + janela + deny-list + limites), com descoberta/testes read-only autoaprovados dentro do escopo e aprovação humana concentrada em ações mutantes, exploratórias ou de alto impacto.

## Decisão

1. **Manifesto simples de engagement** (`artex.engagement/v1`/`Engagement`, `gw/gateway/engagement.py`): `name`, `project`, `environment` (`staging|production`), `domain`, `extra_domains` opcional (até 10 hosts, ex.: API do SPA), `ports`, `methods` (somente `GET`/`HEAD`/`OPTIONS`), `deny_paths`, `owner`, `approver`, `ticket`, `window_minutes` e `limits`; defaults seguros: `requestsPerSecond: 1`, `maxConcurrent: 1`, `maxRequestBodyBytes: 65536`, budgets baixos, `redirects.maxHops: 0`, deny de metadata/loopback/link-local e métodos mutantes, deny paths padrão (`/logout`, `/signout`, `/api/auth/*`, `/api/session/*`).
2. **Geração automática e assinada** (`scripts/engagement_cli.py prepare`): valida o manifesto, gera/reutiliza chave Ed25519 fora do repositório (`--key-dir`, privada `0600`), produz `signed-policy.yaml`, `trusted_keys.json` (público), `approval-rules.json`, `engagement-summary.json` e, opcionalmente, instala as regras em `engine-data/control/approval-rules.json` (`--control-dir`). O resumo não contém segredo privado.
3. **Execução em comando único** (`scripts/engagement_cli.py run`): gera/assina a política, instala `trusted_keys.json` e `approval-rules.json` no container `control` local via `docker cp` e executa `artex_cli.py verify` + `scan` no alvo explícito (default `https://<domínio>` para 443). O `control` lê `/app/control/trusted_keys.json` e recarrega `/app/control/approval-rules.json` dinamicamente (fallback embutido), sem recriar container por regra; compose usa esses caminhos por padrão.
4. **Janela por ambiente**: `production` usa default de 10 minutos (janela única/curta); `staging` usa perfil contínuo de 30 dias por padrão; ambos configuráveis. O escopo é por domínio/portas (sem lista obrigatória de rotas) e apoiado pelo modo `discover` (ADR-0023).
5. **Autoaprovação read-only**: regras adicionais (`artex.approval/v1`) aprovam automaticamente `GET`/`HEAD`/`OPTIONS` dentro da política assinada e negam os `deny_paths`; ações mutantes continuam exigindo aprovação humana (regra embutida `ask`) e metadata/loopback/deny continuam bloqueados. O `control` aceita `ARTEX_APPROVAL_RULES_FILE` (ex.: `/app/control/approval-rules.json`) via compose/env; defaults embutidos continuam valendo (deny > ask > allow).
6. **Limites**: o perfil é exclusivamente read-only nesta versão (métodos mutantes rejeitados no manifesto); escrita/exploração exigem outro escopo/ADR e aprovação. Sem login/credenciais, sem LLM no CLI determinístico; HTTPS sem L7 continua com allowlist host/porta e descoberta limitada (ver ADR-0023).

## Alternativas consideradas

- **Manter política/assinatura manual por alvo/rota:** rejeitado; burocracia sem ganho.
- **Autoaprovar tudo (incluindo POST/exploração):** rejeitado; risco de impacto e perda de controle; aprovação humana fica para mutações/risco alto.
- **Remover deny-list/limites:** rejeitado; o perfil preserva escopo, taxa, budgets e kill switch como invariantes.

## Consequências

- Positivas: onboarding de alvo próprio em um comando; política/chaves/regras consistentes e auditáveis; menos fricção para descoberta/read-only; aprovação humana onde importa; `staging` contínuo e `production` curto.
- Limitações: não cobre exploração/mutações/autenticação; `window_minutes` e chaves precisam ser gerenciados (rotação/expiração); `ARTEX_APPROVAL_RULES_FILE` precisa ser configurado no `control`; HTTPS L7 e cobertura de achados continuam conforme ADR-0023/limitações atuais.
- Reversão: remover script/módulo/docs e as variáveis de compose; políticas assinadas continuam válidas/verificáveis independentemente.

## Licença

Implementação original sob `LicenseRef-ARTEX-Lab-Original`; sem novas dependências (stdlib + PyYAML/cryptography já usados).
