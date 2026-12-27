# ADR-0022 — Produção supervisionada (piloto read-only determinístico)

- **Status:** Aceito (2026-12-24; escopo limitado a um piloto único read-only `GET /` em produção por 10 minutos; riscos sem WAF/monitoramento aceitos por `soneylegal`)
- **Relacionados:** [ADR-0003](0003-engine-sandbox-egress.md), [ADR-0007](0007-approvals-risk-kill-switch.md), [ADR-0011](0011-ci-cli-api-contract.md), [ADR-0016](0016-harborline-benchmark.md), [`docs/ROADMAP.md`](../ROADMAP.md), [`docs/security/threat-model.md`](../security/threat-model.md), [`docs/gates/G3-diferenciacao.md`](../gates/G3-diferenciacao.md), [`docs/gates/G4-producao-supervisionada.md`](../gates/G4-producao-supervisionada.md), [`roadmap.md`](../../roadmap.md)

## Contexto

Os gates G1, G2 e G3 foram aceitos em 2026-12-22/2026-12-24. O G3 autoriza a expansão da Fase 3 em **alvos controlados e autorizados**, mas exclui explicitamente **produção/alvos reais livres** e qualquer novo tipo de alvo sem revisão e novo aceite formal ([`G3-diferenciacao.md`](../gates/G3-diferenciacao.md)). O roadmap inicial também mantém `#25` (Kubernetes/Helm, SSO/multi-tenant e ecossistema) parqueado sob demanda; autorizar produção supervisionada não é iniciar `#25`.

O usuário forneceu o alvo candidato `https://example.test/` (host `example.test`, IP informado `192.0.2.10`) e confirmou em 2026-12-24 que é **produção** (chatbot de projeto antigo), indicando `soneylegal` como contato de emergência/aprovador e informando que o alvo **não tem WAF/allowlist de IP/monitoramento**. O usuário não soube informar as rotas/métodos e pediu para “testar as possibilidades”; porém descoberta ativa de rotas em produção sem escopo/aceite viola o default-deny e o próprio G4, e a URL raiz `/` não é uma sonda padrão do scan determinístico atual (`quick`: `GET /api/health`; `deep`: adiciona `GET /claims` e `GET /admin`). Ainda faltam: rota/método específico autorizado (ou fonte/OpenAPI/replica controlada), ticket/janela, limites e evidência de piloto staging/replica; sem isso não há execução.

## Decisão proposta

1. **Escopo inicial mínimo (aceito em 2026-12-24)**: autorizar somente um piloto **read-only determinístico** no alvo de produção `https://example.test`, com **`GET /` pelo modo dedicado `root`** (probe único `/`, sem fallback `/api/health`), janela de **10 minutos**, `requestsPerSecond: 1`, `maxConcurrent: 1`, sem LLM/agente autônomo, sem `--mode deep`, sem `/claims`/`/admin`, sem `POST/PUT/PATCH/DELETE` e sem ações de exploração/DoS/exfiltração/persistência/movimento lateral. O modo `root` foi adicionado em `gw/gateway/scan_service.py`/CLI/OpenAPI com teste unitário; não há cobertura genérica de rotas.
2. **Aditamento formal de gate**: autorização registrada em [`docs/gates/G4-producao-supervisionada.md`](../gates/G4-producao-supervisionada.md) (**ACEITO** em 2026-12-24 por `soneylegal`), com base `main`, escopo exato, janela de 10 minutos, limites, riscos residuais aceitos e gatilhos de revisão; `docs/ROADMAP.md`, `docs/security/threat-model.md` e este ADR atualizados para refletir o aceite limitado.
3. **Autorização e rastreabilidade**: ticket/autorização do owner do alvo, janela curta (`validFrom`/`expiresAt` e `window`), contato de emergência, política YAML assinada com Ed25519 (chave privada fora do repositório; somente chave pública no control), service token `operator` de curta duração com `tasks:read`/`tasks:write`, aprovação humana quando exigida.
4. **Controles de execução**:
   - limites conservadores (`requestsPerSecond: 1`, `maxConcurrent: 1`, `maxRequestBodyBytes` baixo, budgets e `wallClockSeconds` curtos), `redirects.maxHops: 0` (ou revalidação), deny de metadata/loopback/link-local/RFC1918 não autorizado e métodos mutantes;
   - política default deny, allowlist explícita do host/porta e, em HTTP controlado, paths/methods; **HTTPS sem MITM TLS**: o proxy atual nega L7 restrito em CONNECT, então o piloto de produção só pode usar allowlist por host/porta com scan determinístico read-only, WAF/allowlist de IP de saída e monitoramento do alvo;
   - control publicado apenas em loopback, TLS/reverse proxy antes de acesso remoto, `ARTEX_ENGINE_TRUSTED_PROXIES` configurado se houver proxy, segredos fora do Git, logs/evidências redigidos, kill switch testado (global e por task) e cleanup sem leftovers.
5. **Evidência**: não há staging/replica do chatbot antigo; a validação do probe `root` foi feita por teste unitário/contrato e CI 4/4 (290 testes), com política verificada offline, execução única `GET /`, revisão humana, kill switch pronto e verificação manual de disponibilidade; o risco de produção sem staging/WAF/monitoramento foi aceito explicitamente pelo aprovador em 2026-12-24.
6. **Operação e revisão**: executar somente na janela autorizada, com monitoramento do alvo/WAF e plano de parada; após o piloto, revisar achados/evidências, revogar token, preservar ledgers/relatórios redigidos e não ampliar domínio/rotas/métodos automaticamente. Qualquer expansão exige novo aceite.

## Alternativas consideradas

- **Usar apenas staging/homologação**: mais seguro e recomendado como primeiro passo; não atende ao pedido de produção, mas gera a evidência necessária para o G4.
- **Liberar produção ampla/agente autônomo/`deep` de imediato**: rejeitado; HTTPS sem inspeção L7, ausência de SSO/MFA, riscos de impacto/data leak/scope creep e limites do scan determinístico tornam o risco desproporcional.
- **Implementar MITM TLS/L7 antes de qualquer produção**: reduziria a limitação de HTTPS, mas aumenta complexidade, custo e superfície de confiança (certificados/CA, privacidade); pode ser tratado como evolução futura se o piloto read-only não bastar.
- **Tratar produção como `#25`**: rejeitado; `#25` cobre Kubernetes/Helm, SSO/multi-tenant e ecossistema, não a autorização de alvo de produção.

## Consequências

- Positivas: trilha formal e rastreável para testar um alvo próprio em produção com escopo mínimo; reutiliza controles existentes (política assinada, egress proxy, budgets, kill switch, ledger/evidências, SARIF/OCSF); mantém G3 e `#25` intactos.
- Limitações/riscos: o probe `root` testa apenas `GET /` e não detecta vulnerabilidades por si só (é reconhecimento read-only; `/api/health`, `/claims` e `/admin` continuam específicos do Harborline/`quick`/`deep`); HTTPS sem L7 limita allowlist a host/porta e o escopo `/` é imposto pelo plano de probes/CLI, não pelo proxy; scan determinístico não é agente completo e pode gerar achados limitados/falsos positivos; o alvo de produção não tem WAF/allowlist/monitoramento, elevando o risco de impacto não observado — aceito explicitamente para uma execução única de 10 min, com verificação manual de disponibilidade/contato e parada imediata; redaction cobre padrões conhecidos; sem SSO/MFA; riscos herdados de G1/G2/G3 continuam válidos.
- Este aceite é **específico e temporário**: vale apenas para `https://example.test` + `GET /` na janela única de 10 minutos; qualquer outra produção/rota/método continua não autorizada até novo ADR/gate.

## Licença e reversão

Documento e código do modo `root` sem novas dependências/licenças. Reversão: desabilitar/remover o modo `root` e revogar o aceite no `G4-producao-supervisionada.md`; o G3 permanece o gate geral anterior e nenhuma outra produção é autorizada por este piloto.
