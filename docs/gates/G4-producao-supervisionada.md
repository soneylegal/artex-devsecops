# Gate G4 — Produção supervisionada (aceite formal)

| Campo | Valor |
|---|---|
| Gate | **G4 — Produção supervisionada** |
| Status | **ACEITO** |
| Data do aceite | 2026-12-24 |
| Aprovador | soneylegal |
| Base técnica | `main` `2cea3a7c74454ca2ddc755eb273aa7f4c20b195a` (G3 aceito) + PR #54 (modo `root` de probe único `/`, atualização deste registro); CI do PR **4/4**; **290 testes**; `check-no-secrets`/links/`gitleaks` OK |
| Alvo autorizado | `https://example.test/` (host `example.test`; IP informado/resolvido `192.0.2.10`) — **produção** (chatbot de projeto antigo) |
| Escopo autorizado | **Piloto único read-only determinístico**: origem HTTPS acima, path **`GET /`** pelo modo `root` (probe único, sem fallback `/api/health`), janela de **10 minutos**, `requestsPerSecond: 1`, `maxConcurrent: 1`, sem LLM/agente autônomo, sem `deep`, sem `/claims`/`/admin`, sem métodos mutantes/exploração/DoS/exfiltração; contato de emergência/aprovador `soneylegal`; WAF/allowlist/monitoramento ausentes no alvo — risco aceito explicitamente pelo aprovador |
| Documentos relacionados | [`roadmap.md`](../../roadmap.md), [`docs/adr/0022-producao-supervisionada.md`](../adr/0022-producao-supervisionada.md), [`docs/ROADMAP.md`](../ROADMAP.md), [`docs/security/threat-model.md`](../security/threat-model.md), [`docs/design/ci-cli-api.md`](../design/ci-cli-api.md), [`G1-operacao-segura.md`](G1-operacao-segura.md), [`G2-devsecops-mvp.md`](G2-devsecops-mvp.md), [`G3-diferenciacao.md`](G3-diferenciacao.md) |

## Dados confirmados e escopo

- **Ambiente:** produção (chatbot de projeto antigo), informado pelo usuário em 2026-12-24.
- **Aprovador/contato de emergência:** `soneylegal`, indicado explicitamente pelo usuário; aceite explícito dos riscos do G4 sem WAF/monitoramento registrado em 2026-12-24.
- **Rota/método:** `GET /` (raiz), confirmada pelo usuário; 10 minutos de janela. O modo `root` foi adicionado ao scan determinístico para executar **somente** `/` e não herdar o probe `/api/health` do modo `quick`.
- **Superfície do alvo:** sem WAF/allowlist/monitoramento (informado pelo usuário); risco mitigado por taxa/concorrência mínimas, execução única, janela curta, verificação manual de disponibilidade antes/depois e parada imediata ao menor sinal de impacto.
- **Fora do escopo:** qualquer outro path/host/subdomínio, `deep`, `/claims`, `/admin`, POST/PUT/PATCH/DELETE, agente LLM/autônomo, exploração, força bruta, coleta de dados/segredos, SaaS multi-tenant, Kubernetes/Helm, SSO/MFA/SCIM, browser/MCP/marketplace e `#25`.

## Critério de saída verificado

- [x] ADR-0022 aceito com escopo de produção mínimo (piloto único read-only `GET /`, janela de 10 min, sem WAF/monitoramento aceito).
- [x] `roadmap.md` atualizado com domínio/ambiente/rota/contato e dados do engajamento.
- [x] Modo `root` implementado em `gw/gateway/scan_service.py`, CLI/OpenAPI/design atualizados e coberto por teste unitário (`build_probe_plan` só produz `GET /` para política HTTPS por host/porta) + suíte completa/CI.
- [x] Evidência controlada: o alvo é um chatbot antigo sem staging/replica disponível; a validação do probe é feita por teste unitário/contrato e CI 4/4, com execução única limitada a `GET /` e verificação manual de disponibilidade; o risco de produção sem staging foi aceito explicitamente no aceite do G4.
- [x] Política de produção com chave Ed25519 privada fora do repositório, chave pública no control (`ARTEX_CONTROL_POLICY_TRUSTED_KEYS`), service token `operator` de curta duração, default deny, deny de metadata/loopback/link-local/RFC1918 não autorizado e métodos mutantes, `redirects.maxHops=0`, limites/budgets baixos e janela de 10 min.
- [x] HTTPS sem inspeção L7 aceita explicitamente: allowlist por host/porta (`443`) + **apenas** CLI determinístico read-only `root` (`GET /`), sem agente LLM/`deep`/métodos mutantes.
- [x] Validação independente: **290 testes OK**, CI do PR **4/4**, `check-no-secrets`, Compose legado/elastic/engine, links, OpenAPI 1.7.0 (37 paths), `gitleaks` sem vazamentos, lab legado preservado/sem leftovers.
- [x] `docs/ROADMAP.md`, `docs/security/threat-model.md`, `README.md` e teste de contrato do gate atualizados.
- [x] Aceite explícito de `soneylegal` registrado neste arquivo; PR #54 mergeado em `main` com CI 4/4.

## Riscos residuais aceitos explicitamente

1. **HTTPS sem L7:** o egress proxy não inspeciona TLS; o CONNECT é autorizado por host/porta (`example.test:443`). O escopo `GET /` é imposto pelo plano de probes/CLI determinístico e pelo control, não por inspeção L7 no proxy; risco aceito para um único GET read-only.
2. **Cobertura determinística limitada:** `GET /` é um probe de reconhecimento read-only; o resultado pode ser apenas status/tamanho/hash da resposta, sem achado de vulnerabilidade. Não é agente completo, não descobre rotas, não testa autenticação/lógica/injeção e não certifica segurança; falsos positivos/negativos são possíveis.
3. **Impacto no alvo sem WAF/monitoramento:** o alvo é produção e não tem WAF/allowlist/monitoramento; risco de impacto não observado é aceito explicitamente por `soneylegal`. Exige janela mínima de 10 min, taxa `1 req/s`, concorrência `1`, execução única, verificação manual de disponibilidade antes/depois, contato de emergência e parada imediata ao menor sinal de impacto.
4. **Dados/segredos:** relatórios/evidências usam redaction por padrões/campos conhecidos; o probe é `GET /` sem credenciais; revisão humana obrigatória; não incluir dados reais/credenciais no escopo; logs/artefatos não podem conter segredos.
5. **Plataforma:** riscos herdados de G1/G2/G3 (sem SSO/MFA/SCIM, control trusted boundary, âncoras locais sem WORM/SIEM, redaction por padrões conhecidos, limites do gateway/runner, dependência do ambiente do operador, revisão de benchmark antes de `2027-03-23`).
6. **Validação em produção:** não há staging/replica do chatbot antigo; a validação é unitária/CI + execução única read-only. Qualquer resultado inesperado (erro, indisponibilidade, redirect, TLS inválido, resposta anômala) interrompe o piloto e exige revisão antes de qualquer nova tentativa.

## Resultado da execução (2026-12-24)

- Janela autorizada da política: `2026-12-24T14:51:23Z`–`2026-12-24T15:01:23Z`; origem `https://example.test`; modo `root` (`GET /`), `fail-on=none`.
- **Tentativa 1** `scn-d2a4b289486f5d8a`: `status=failed`, `exit_code=1`, `error=all_probes_failed`/`probe_transport_error`; não houve evento no `egress.jsonl` (falha antes de qualquer egress ao alvo). Causa operacional provável: caminhos relativos de `ARTEX_HOST_AUDIT_ROOT`/`ARTEX_HOST_WORKSPACE_ROOT` no runner do compose; após definir `ARTEX_ENGINE_DATA_DIR` absoluto e recriar o runner, a tentativa 2 concluiu.
- **Tentativa 2** `scn-c4d9cca7099d2541` (mesma política/janela): `status=completed`, `exit_code=0`; probe único `GET /` → `http_status=200`, `bytes=148903`, `sha256=sha256:f4d064b24a6ad87396ef4d771976cd5f12ac48b18305735e8c67aff114ba31af`; **0 findings** (`fail_on=none`, `findings_count=0`, `skipped_by_policy=0`); `policy_digest`/`scope_digest` `sha256:0b78ccd56d9b512c775b8c8053edc375a4dffbafdbd9f74eccec4fe41ee7abaf`.
- **Egress ledger** (`scn-c4d9cca7099d2541/egress.jsonl`): 1 evento `egress_decision allow`, `protocol=https-connect`, host `example.test`, porta `443`, `resolved_ip=192.0.2.10`, `reason=example-prod`; nenhuma outra rota/método foi executado.
- **Encerramento:** service token `g4-prod-root` revogado; stack `docker compose ... down` (sem `-v`; volume `artex-engine_engine-pgdata` e `engine-data` preservados); 7 containers do lab legado intactos/parados; nenhum container/temp residual do piloto; relatórios/política/ledger preservados em `/tmp/opencode/g4-run` e `engine-data/data/egress-audit/scn-c4d9cca7099d2541`.
- **Resultado de segurança:** apenas reconhecimento read-only da raiz (HTTP 200, sem achado determinístico); **não** constitui varredura completa nem certificação; nenhum outro path/host/método foi testado; nova execução exige novo aceite.

## Condições e gatilhos de revisão

- O aceite vale apenas para a origem `https://example.test` e `GET /`, janela única de **10 minutos** na data de 2026-12-24, com uma execução `root`; qualquer novo host/subdomínio, rota, método, ambiente, integração ou nova execução exige novo aceite.
- O G4 não altera G1/G2/G3 nem inicia `#25`; não autoriza agentes autônomos/LLM, `deep`, `/claims`, `/admin`, ações mutantes ou coleta de dados/segredos em produção.
- Qualquer incidente de segurança, mudança de arquitetura/engine, alteração de DNS/IP/certificado, resposta inesperada, regressão de testes/CI ou mudança de escopo interrompe o piloto e exige revisão antes de retomar.
- Após a execução: preservar relatório/ledgers redigidos, revogar o service token, parar o stack sem apagar volumes/evidências (`down`, nunca `down -v`) e registrar o resultado; produção além deste piloto continua não autorizada.
