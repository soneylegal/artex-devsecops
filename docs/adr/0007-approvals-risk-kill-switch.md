# ADR-0007 — Aprovações vinculadas à ação, política determinística e kill switch

- **Status:** Aceito
- **Data:** 2026-12-22
- **Decisores:** soneylegal
- **Relacionados:** [ADR-0001](0001-engine-baseline.md), [ADR-0002](0002-scope-policy.md), [ADR-0004](0004-audit-ledger.md), [ADR-0006](0006-control-plane-rbac-tokens.md), [`docs/design/approvals-risk-kill-switch.md`](../design/approvals-risk-kill-switch.md), [`docs/security/threat-model.md`](../security/threat-model.md), [Issue #10](https://github.com/soneylegal/artex-devsecops/issues/10), [#11](https://github.com/soneylegal/artex-devsecops/issues/11), [#12](https://github.com/soneylegal/artex-devsecops/issues/12), [#13](https://github.com/soneylegal/artex-devsecops/issues/13), [#25](https://github.com/soneylegal/artex-devsecops/issues/25)

## Contexto

A Issue #10 exige que ações sensíveis não dependam do LLM como aprovador final nem de autoaprovação: leitura/recon deve ser automática, validação não destrutiva permitida, mutação/alto impacto exige aprovação humana nomeada (com dois aprovadores opcionais para crítico), regras determinísticas de permitir/perguntar/negar para argv/rede/paths com deny precedendo allow, kill switch por tarefa e global com efeito imediato, e registro de decisões/aprovações no ledger tamper-evident (#7).

O BaaRai `v0.7.2` pinado já possui intercept rules, risk scoring determinístico em `intercept/risk.go`, target gate e controles de tarefa (`server/task_control.go`), mas seu fluxo de aprovação fica no painel/agentes, aceita Turbo/autoaprovação opcional e não fornece o vínculo criptográfico de aprovação por hash canônico da ação + alvo + escopo + validade exigido pelo nosso plano de controle. Nosso stack já tem o control-plane gateway (#9) à frente do painel, ledger `artex.audit/v1` (#7) e egress proxy com política assinada (#6), porém sem emissor de `approval_decision`, sem noção de aprovação de ação e sem kill switch aplicado no caminho real de execução.

Restrições: manter o BaaRai pinado por digest e sem fork (ADR-0001/ADR-0006), não confiar no LLM/agente como fronteira de segurança, manter `control` sem `docker.sock` e com rootfs read-only, preservar o ledger e a auditoria existentes, e validar em CI com containers reais.

## Decisão

Implementar uma camada própria de política determinística, aprovações vinculadas e kill switch no plano de controle, aplicada no caminho real de execução do worker e no egress proxy, sem alterar a imagem do BaaRai:

1. **Política determinística (`gw/gateway/approval_policy.py`).**
   - Classifica ações `shell` e `http` em risco `low`/`medium`/`high`/`critical`, com decisão `allow`/`ask`/`deny` e `approvals_required` 1 (alto) ou 2 (crítico). Leitura/recon é `allow`; validação não destrutiva é `allow`/`medium`; mutação/alto impacto é `ask`/`high`; persistência, reverse shell e comandos destrutivos críticos exigem 2 aprovações ou são `deny`.
   - Regras embutidas e regras adicionais opcionais em JSON (`ARTEX_APPROVAL_RULES_FILE`) suportam match determinístico por comando, prefixo de argv, regex, path (`path_prefix`/`path_exact`), host/rede e método/path HTTP. **Deny sempre precede ask e allow**; regras `deny` de segurança embutidas (root/device/metadata/runtime socket/arquivos de credencial) não podem ser relaxadas por regras `allow`.
   - Parser de shell próprio, sem executar nada: extrai comandos simples de scripts `sh`/`bash -c`, pipes, listas `;`/`&&`/`||`, subshells `( )`, command substitution `$(...)`/backticks, here-strings (`<<<`), redirecionamentos, wrappers (`env`, `sudo`, `su`, `nohup`, `nice`, `timeout`, `xargs`, `find -exec`, `eval`, `busybox`), atribuições simples de variáveis, operadores compostos, codificações (`$'...'`, `base64 -d`, `xxd -r -p`) e normalização de paths (`..`, `~`, `$HOME`, `%2f`). Payloads inline de interpretadores (`python -c`, `perl -e`, etc.) são inspecionados e classificados como alto risco/ask quando não há padrão destrutivo (que vira deny).
   - Hash canônico da ação (`sha256:...`) vincula tipo de ação, `task_id`, argv normalizado (ou host/porta/método/path), workdir, hash do env, domínios/CIDRs/deny rules de escopo e `policy_digest` da política assinada de egress. Qualquer mudança de contexto invalida a aprovação.

2. **Aprovações e kill switch persistentes (`gw/gateway/approval_store.py`).**
   - Schema Postgres próprio `control` (sem tocar migrações do BaaRai): `control.approval_requests`, `control.approval_decisions`, `control.kill_switches`.
   - Aprovação tem `action_hash`, `task_id`, risco/classe, `summary` redigida sem segredos, alvo, `scope_digest`, `required_approvers` (1 ou 2), `requested_by`, validade (`expires_at`; default 600 s, configurável `ARTEX_CONTROL_APPROVAL_TTL`, faixa 1 s–24 h), status `pending`/`approved`/`denied`/`consumed`/`expired`, decisões nomeadas (`approver`, `role`, `decision`, `reason`, timestamp) e consumo (`consumed_by`, `consumed_at`).
   - **Uso único:** `consume_approved` marca a aprovação como `consumed` em transação com `FOR UPDATE`; duas execuções concorrentes não reutilizam a mesma aprovação. Aprovações expiradas/negadas/consumidas não são reutilizáveis e uma nova tentativa cria novo pedido pendente.
   - **Anti-autoaprovação:** `approver` não pode ser igual a `requested_by`; aprovações automáticas de execução usam `requested_by=task:<id>` (o agente não tem credencial de aprovação) e cada aprovador só decide uma vez (dois aprovadores distintos obrigatórios para crítico).
   - **Humanos nomeados:** decisões de aprovação (`/control/approvals/{id}/decide`) e mudanças de kill switch (`/control/kill-switch`) exigem sessão humana (`principal_type=user`) com permissão `approvals:decide`; service tokens com escopo `approvals:decide` continuam restritos às rotas de intercept existentes do #9 e não aprovam ações deste fluxo.
   - **Kill switch:** estado por tarefa (`task:<id>`) e global (`global`), persistido com ator/motivo/timestamp, consultado a cada requisição (sem cache). Habilitar chama best-effort `/v1/health` + `/v1/tasks/{id}/kill` no runner para tarefas ativas; a negação de novas execuções é imediata e independente do resultado desse kill.

3. **Enforcement no caminho real (`gw/gateway/runner_proxy.py`, `gw/gateway/control_plane.py`, `gw/gateway/egress_proxy.py`).**
   - O `control` passa a escutar também `0.0.0.0:8790` na `runner-net` e o painel aponta `ARTEX_RUNNER_URL=http://control:8790`. O proxy do runner autentica o bearer token do runner, encaminha `/v1/health`, `exec`, `cancel`, `kill`, `DELETE` e aplica a política em `POST /v1/tasks/{id}/exec`: `deny` → 403; `ask` → cria/reaproveita pedido pendente e retorna 428 com `approval_id`, `action_hash`, risco e `approvals_required`; aprovação válida é consumida atomicamente e a requisição é encaminhada; kill switch → 423 `kill_switch_task`/`kill_switch_global`. Store/ledger indisponíveis falham fechado (503).
   - O control gateway bloqueia requisições `/api/*` autenticadas com 423 quando o kill switch está ativo (global ou da tarefa extraída do path/batch), mantendo `/control/*` para auditoria e administração do próprio kill switch.
   - O `control` publica atomicamente `control-state.json` em `engine-data/data/egress-audit/<task>/` (montado rw no control) com `killed`/motivo e aprovações HTTP aprovadas. Para escrever nesse diretório de tarefa criado pelo runner (owner UID 10001, modo típico 0755), o `control` mantém rootfs read-only, `cap_drop: [ALL]` e adiciona apenas `DAC_OVERRIDE`; não monta `docker.sock` e `keys` continua `:ro`.
   - O egress proxy lê `/audit/control-state.json` (falha fechado se existir e estiver inválido): kill switch nega com `kill_switch`; HTTP mutante (POST/PUT/PATCH/DELETE, etc.) exige aprovação de hash idêntico e não expirada, consumida com marcador atômico `O_CREAT|O_EXCL` em `/audit/.approval-used/`, com auditoria de `approval_id` e `action_hash`; GET/HEAD/CONNECT/SOCKS seguem a política assinada de escopo; metadata e regras de path/host determinísticas negam antes.
   - O egress proxy continua sem acesso à rede default/control; a entrega de estado é unidirecional via arquivo no audit dir da tarefa. Comprometimento do control/Docker/host permanece fora da fronteira confiável.

4. **API/CLI e RBAC (#9 preservado).**
   - Novas rotas no control gateway: `GET/POST /control/approvals`, `GET /control/approvals/{id}`, `POST /control/approvals/{id}/decide`, `GET/POST /control/kill-switch`, `POST /control/policy/evaluate`. Permissões: listar/avaliar = `approvals:read`; pedir aprovação manual = `tasks:write`; decidir e mudar kill switch = `approvals:decide` + sessão humana; toda negação/erro é auditada.
   - CLI `scripts/control_plane_cli.py` ganha `list-approvals`, `show-approval`, `approve`, `deny`, `kill-switch` (status/enable/disable) e `evaluate` (shell/http). Senhas/tokens continuam fora de argv/logs.

5. **Auditoria estendida de forma compatível (`artex.audit/v1`).**
   - Novo campo opcional `action_hash` (`sha256:<64 hex>`) no schema, export/redaction e validação; eventos antigos continuam válidos.
   - `approval_decision` passa a ser emitido para pedido bloqueado (`approval_required`), decisões humanas (`allow`/`deny`) e consumo (`consumed`), com `approval_id`, `action_hash`, ator e motivo. `control_plane_decision` cobre decisões do runner proxy (`runner.exec`), kill switch, requests e avaliação de política. Nenhum token/senha/argv bruto é gravado; `summary` é sanitizada e o export é redigido.

6. **Validação real em CI.**
   - Novo `scripts/approvals_smoke.py` sobe Postgres + painel v0.7.2 + control + runner + worker + egress reais (imagens pinadas/builds locais), testa matriz de bypass (wrappers, pipes, subshell, encoding, path traversal, variáveis), execução real permitida/negada, aprovação nomeada de uso único vinculada ao hash, dois aprovadores para crítico, anti-autoaprovação, fluxo HTTP com `control-state.json`, kill switch por tarefa/global (423 imediato + kill do worker + estado no egress), auditoria verificada/export redigida e cleanup. Roda no job obrigatório `runner-sandbox-integration` junto aos smokes existentes, mantendo o timeout de 40 min e os nomes dos checks.

## Alternativas consideradas

- **Usar somente intercept/Turbo/risk judge do BaaRai:** rejeitado; o fluxo upstream não vincula aprovação a hash canônico de ação/escopo/validade com uso único e dois aprovadores, aceita autoaprovação/Turbo e não integra o ledger `artex.audit/v1` ou o egress proxy próprio. Também não queremos LLM como autorizador final.
- **Forkar o painel Go para RBAC/aprovações nativas:** rejeitado pelo mesmo motivo do ADR-0006 (imagem de 7,4 GB, AGPL, manutenção de patch e revalidação completa).
- **Apenas API de aprovação sem enforcement no caminho de execução:** rejeitado; o agente poderia executar sem passar pelo gate. O runner proxy + egress proxy garantem que toda execução/egress do worker passe pela política.
- **Aprovações só em arquivo/assíncronas sem transação:** rejeitado; uso único e dois aprovadores concorrentes exigem atomicidade no Postgres. O arquivo `control-state.json` é apenas projeção de leitura para o egress proxy, com marcador atômico local para uso único.
- **Kill switch apenas no control gateway:** rejeitado; um agente já em execução continuaria chamando o runner. O proxy do runner na frente de `ARTEX_RUNNER_URL` e o estado no egress fecham esse caminho.
- **Montar o control na rede de egress ou dar-lhe `docker.sock`:** rejeitado; ampliaria a superfície e quebraria o isolamento. A opção escolhida usa montagem de estado via audit dir com apenas `DAC_OVERRIDE`.

## Consequências e limitações

- Ações de alta criticidade deixam de ser autoaprovadas por LLM; aprovações são nomeadas, vinculadas por hash, de uso único, com validade e dois aprovadores para crítico, e todo o fluxo é auditado.
- O `control` continua trusted boundary root read-only; a capability extra `DAC_OVERRIDE` é limitada aos mounts graváveis (`control` e `egress-audit`), mas permite escrever em diretórios de tarefa mesmo sem posse; `keys:ro` e ausência de `docker.sock` permanecem. Isolar totalmente o estado em volume/serviço separado ou mover a escrita para o runner exigiria fork/upgrade do BaaRai ou novo componente, registrado como evolução.
- Aprovações são por ação/hash de categoria (não por objeto estruturado além do payload canônico); o resumo exibido é sanitizado, e o aprovador deve conferir `summary`/`target`/risco antes de decidir. Aprovações HTTP vinculam método/host/porta/path sem query/fragmento e `policy_digest`; corpo da requisição não entra no hash nesta fase.
- O parser cobre os padrões documentados e falha para `ask`/`high` em expansões/shells não resolvidos; não pretende ser um interpretador shell completo. Comandos desconhecidos exigem aprovação (sem fadiga para reads/validations allowlisted; regras JSON podem fazer allow explícito).
- A validação de aprovação HTTP no egress é local ao proxy (marcador atômico em `/audit/.approval-used`); o Postgres registra a aprovação e o ledger registra o uso, mas não há confirmação de consumo de volta ao schema `control` para HTTP (o consumo de shell é transacional no Postgres). Expiração/revogação de aprovação HTTP dependem da projeção `control-state.json` e da validade.
- Service tokens com `approvals:decide` não decidem aprovações de ações nem mudam kill switch (exigem sessão humana nomeada); continuam podendo decidir rotas de intercept do BaaRai conforme #9. SSO/MFA/SCIM ficam em #25.
- Budgets/limites de execução (#11), ledger de evidências/bundle offline (#12), backup/restauração/retenção (#13) e WORM/SIEM da âncora continuam em suas issues; o kill switch não substitui budgets e o ledger de controle continua tamper-evident com âncora local.
- TLS/reverse proxy continuam obrigatórios antes de expor o gateway em rede; o bind do runner proxy é interno à rede Compose (`control:8790`, sem publicação no host).

## Referências

- [`docs/design/approvals-risk-kill-switch.md`](../design/approvals-risk-kill-switch.md), [`docs/design/audit-ledger.md`](../design/audit-ledger.md), [`docs/design/rbac-service-tokens.md`](../design/rbac-service-tokens.md), [`docs/engine.md`](../engine.md), [`docs/ci.md`](../ci.md), [`docs/security/threat-model.md`](../security/threat-model.md)
- `gw/gateway/approval_policy.py`, `gw/gateway/approval_store.py`, `gw/gateway/runner_proxy.py`, `gw/gateway/control_state.py`, `gw/gateway/control_plane.py`, `gw/gateway/egress_proxy.py`, `gw/gateway/audit_ledger.py`
- `scripts/control_plane_cli.py`, `scripts/approvals_smoke.py`
- BaaRai `v0.7.2` (`intercept/risk.go`, `intercept/argv.go`, `guard/guard.go`, `server/task_control.go`, `sandbox/runner.go`)
- Issues [#10](https://github.com/soneylegal/artex-devsecops/issues/10), [#11](https://github.com/soneylegal/artex-devsecops/issues/11), [#12](https://github.com/soneylegal/artex-devsecops/issues/12), [#13](https://github.com/soneylegal/artex-devsecops/issues/13), [#25](https://github.com/soneylegal/artex-devsecops/issues/25)
