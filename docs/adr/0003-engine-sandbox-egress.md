# ADR-0003 — Stack operacional BaaRai v0.7.2 e ponto de enforcement do egress

- **Status:** Aceito para #5 e para #6 (Opção C implementada, com limitações registradas)
- **Data:** 2026-12-22
- **Decisores:** soneylegal
- **Relacionados:** [ADR-0001](0001-engine-baseline.md), [ADR-0002](0002-scope-policy.md), [ADR-0004](0004-audit-ledger.md), [`docs/engine.md`](../engine.md), [Issue #5](https://github.com/soneylegal/artex-devsecops/issues/5), [Issue #6](https://github.com/soneylegal/artex-devsecops/issues/6), [Spike 0001](../spikes/0001-engine-baseline-spike.md)

## Contexto

O ADR-0001 aceitou o BaaRai/ARTEX `v0.7.2` como engine upstream e manteve nosso plano de controle (gateway, política, CLI/CI, evidência e benchmark) como camada própria. O ADR-0002 definiu `.artex-scope.yaml` como fonte única de escopo, com portas/paths/métodos, deny precedence, credenciais referenciadas e assinatura Ed25519.

A Issue #5 pede worker isolado por tarefa e limpeza determinística. A Issue #6 pede que cada tarefa/run aplique a política de escopo no egress, com identidade por tarefa/run (token efêmero/autenticação no proxy), bloqueio de portas/paths/métodos fora do escopo, DNS pinning, proteção SSRF e auditoria.

A implementação do BaaRai `v0.7.2` (verificada em `sandbox/docker.go`, `sandbox/policy.go`, `sandbox/proxy.go`, `cmd/artex-egress-proxy/main.go`, `sandbox/types.go`) oferece:

- por tarefa, worker + egress proxy dedicados, redes isoladas, `ARTEX_SCOPE_DOMAINS`, `ARTEX_SCOPE_CIDRS`, `ARTEX_DENY_RULES`, `ARTEX_NEVER_CIDRS`, DNS pinning, bloqueio de loopback/link-local/metadata/NAT64/gateway de bridge e log JSONL;
- porém **não** oferece: autenticação de cliente do worker com token no proxy (a identidade é o container/rede isolados por tarefa); allowlist de portas; filtragem de path/método HTTP; nem carregamento direto de `.artex-scope.yaml`. O `ExecRequest` do runner também não tem campo para token de proxy do worker.

## Decisão para #5 (aceita)

Adotar o stack [`docker-compose.engine.yml`](../../docker-compose.engine.yml) com:

- imagens do BaaRai `v0.7.2` fixadas por digest (painel, runner, worker, egress proxy) e Postgres fixado por digest;
- `engine-init` one-shot sem rede para ajustar ownership de `engine-data/data/{tasks,egress-audit}` e `engine-data/keys`, resolvendo o atrito de permissão do runner sem `CAP_DAC_OVERRIDE`;
- `ARTEX_SANDBOX=required`, painel sem `docker.sock`/chave LLM, runner como único serviço com `docker.sock`, worker/egress por tarefa, `gw-llm` como único detentor da chave e `target` em rede própria publicada no IP LAN do host;
- preservação do lab legado (`docker-compose.yml`) e validação por testes estáticos do contrato do compose + integração real do runner com imagens fixadas (`scripts/engine_integration_smoke.py`, CI `runner-sandbox-integration`);
- decisão de que o egress proxy do BaaRai é o ponto de enforcement real de rede para o worker, com seus controles suportados; o `gw-llm` deste stack fica em modo LLM-only (`WEB_PROXY_ENABLED=0`).

## Decisão para #6 (Opção C implementada)

Após o bloqueio arquitetural do egress proxy do BaaRai v0.7.2, foi escolhida a **Opção C**: construir um egress proxy próprio compatível com o contrato de container do runner, que carrega a política assinada e autentica o worker. Implementação:

- **`gw/gateway/egress_proxy.py`**: proxy HTTP/CONNECT (`3128`) e SOCKS5 (`1080`), autenticação Basic/SOCKS5 com token efêmero por tarefa, bootstrap de token restrito ao IP da task-net (interface sem rota default; captura desabilitada), carregamento fail-closed de `/audit/policy.yaml` com validação Ed25519 via `/audit/trusted_keys.json` (recarrega quando o arquivo muda), resolução/fixação de DNS, bloqueio de sub-redes locais/loopback/link-local/metadata/RFC1918 não autorizadas/NAT64, default deny e deny precedence, portas, paths/métodos HTTP, limites de taxa/concorrência/corpo, timeouts, auditoria JSONL em `/audit/egress.jsonl` sem segredos e fail-closed se a política estiver ausente/adulterada/expirada.
- **`engine/worker/artex-exec-wrap-proxy.py`** (imagem derivada da base worker fixada): wrapper que obtém o token do proxy na task-net e injeta `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` autenticados em cada execução; `--init` e `--kill-uid` continuam delegando ao binário original.
- **`docker-compose.engine.yml`**: `ARTEX_WORKER_IMAGE=artex-engine-worker:0.7.2-policy1`, `ARTEX_EGRESS_PROXY_IMAGE=artex-engine-egress:0.7.2-policy1`; imagens construídas por one-shots `engine-worker-build`/`engine-egress-build` a partir de bases fixadas; `ARTEX_CAPTURE_UPSTREAM=""` (captura do recording proxy do BaaRai desabilitada).
- **`scripts/install_task_policy.py`** (direto ou `--via-docker`): instala `policy.yaml` e `trusted_keys.json` assinados no diretório de auditoria da task; o operador/control plane deve instalá-los antes de aprovar o escopo que libera egress.
- **Validação:** `gw/tests/test_egress_proxy.py` (unidade) e `scripts/engine_integration_smoke.py` (runner real: 407 sem token, token aceito, permitido 200, path/método/externo/metadata 403, auditoria sem segredos, cleanup), executado no CI `runner-sandbox-integration`.

**Limitações aceitas nesta entrega:** (1) CONNECT/HTTPS para alvo com `paths`/`methods` declarados é negado por falta de MITM TLS (fail-closed); HTTPS com política apenas de host/IP/porta funciona por túnel com DNS pinning; (2) a cadeia de captura para o recording proxy do BaaRai não foi implementada, logo o tráfego do worker não é gravado no traffic store do BaaRai (a auditoria fica no ledger do proxy; evolução em #12); (3) a política é provisionada por tarefa no audit dir, sem atribuição automática via UI do painel; (4) bootstrap confia no isolamento da task-net; (5) a auditoria tamper-evident foi entregue na #7 ([ADR-0004](0004-audit-ledger.md): hash chain + âncora `egress.head` + CLI/export; trust boundary de âncora externa e cobertura documentados). A alternativa de modificar/forkar runner+egress proxy ou restringir o escopo v1 permanece disponível para uma futura revisão, mas não é necessária para a operação atual do lab.

## Consequências

- #5 e #6 podem ser usados no laboratório com isolamento forte, egress default-deny real do nosso proxy e política assinada; o worker não consegue contornar o proxy via porta auxiliar porque o proxy do BaaRai foi substituído (não há segundo proxy exposto).
- As limitações de HTTPS L7, captura de tráfego e provisionamento manual estão documentadas em [`docs/engine.md`](../engine.md) e no threat model; a auditoria tamper-evident está em [`docs/design/audit-ledger.md`](../design/audit-ledger.md) e no [ADR-0004](0004-audit-ledger.md); qualquer uso contra alvos reais continua condicionado ao gate G1 e às issues abertas (#10, #11, #12, #17).
- Mudanças futuras no contrato de proxy do runner exigem revisão deste ADR e testes de compatibilidade; o proxy próprio deve evoluir com testes de segurança para cada nova capacidade.

## Referências

- [`docs/engine.md`](../engine.md), [`docs/design/scope-policy.md`](../design/scope-policy.md), [`docs/security/threat-model.md`](../security/threat-model.md)
- BaaRai/ARTEX `v0.7.2` (`sandbox/validate.go`, `sandbox/runner.go`, `sandbox/client.go`, `sandbox/docker.go`, `sandbox/policy.go`, `sandbox/proxy.go`, `cmd/artex-egress-proxy/main.go`, `docs/SANDBOX.md`)
- [`scripts/engine_integration_smoke.py`](../../scripts/engine_integration_smoke.py), [`gw/tests/test_engine_compose.py`](../../gw/tests/test_engine_compose.py)
- Issues [#5](https://github.com/soneylegal/artex-devsecops/issues/5) e [#6](https://github.com/soneylegal/artex-devsecops/issues/6)


> Evolução posterior: a captura de tráfego foi habilitada com CA/MITM e direct leg na tarefa pelo ADR-0026 (`docs/adr/0026-traffic-capture-and-control-ui.md`). A API de política e as limitações de bootstrap/HTTPS L7 continuam válidas para o modo sem captura.
