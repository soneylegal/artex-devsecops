# ADR-0001 — Baseline do motor: BaaRai pinado como upstream x engine próprio

- **Status:** Aceito (spike da issue [#1](https://github.com/soneylegal/artex-devsecops/issues/1) concluído em 2026-12-22; ver [relatório do spike](../spikes/0001-engine-baseline-spike.md))
- **Data:** 2026-12-21 (proposta) · 2026-12-22 (aceite)
- **Decisores:** soneylegal (aceite com base nas evidências do spike #1)
- **Documentos relacionados:** [`docs/ROADMAP.md`](../ROADMAP.md), [`docs/spikes/0001-engine-baseline-spike.md`](../spikes/0001-engine-baseline-spike.md)

## Contexto

O nosso laboratório usa o ARTEX no commit `f9642c1da239964094e757c518d69ff7a81ffd2e` (`horizonl/ARTEX`, branch `english-ui`, 07/10/2026). Ele atende à reprodução do vídeo, mas não tem os controles necessários para uso operacional contra alvos reais: não há sandbox por tarefa, target gate, egress por escopo, orçamento de execução nem as defesas de evidência mais recentes.

O BaaRai/ARTEX, auditado em `b4449376` (`v0.7.2-207-gb4449376`, 21/12/2026), passou a oferecer runner/sandbox (Docker e Kubernetes), proxy de egress por tarefa, target gate, regras de aprovação mais fortes, evidência verificável, backend PostgreSQL com 44 migrações versionadas e uma base de segurança aplicada por padrão (`ARTEX_SANDBOX=required`). Ele também traz custo de complexidade: stack maior, vários overlays, mais serviços, 3.141 commits de história e licença AGPL-3.0.

Ao mesmo tempo, o objetivo do nosso projeto é diferente de “ter o BaaRai”. Queremos uma **ferramenta operacional de pentest para DevSecOps**, com:

- política e escopo como código, aplicados fora do modelo;
- evidência reproduzível e auditável;
- integração CI/CD nativa com SARIF/OCSF, deduplicação e reteste;
- gateway de modelos com governança de chaves, custo, privacidade e roteamento;
- simplicidade operacional suficiente para uma equipe pequena.

A decisão sobre o motor condiciona as fases 1 e 2 do roadmap.

## Decisão

**Aceitar a opção A** — usar o BaaRai/ARTEX como *engine* upstream pinado, inicialmente na release **`v0.7.2`** (commit `1418228fc374b9df6bcb2fa1dded695571bf7ceb`, imagens GHCR fixadas por digest), enquanto nossos diferenciais ficam em componentes próprios (gateway/egress, policy engine, CLI/CI, evidência e benchmark Harborline).

O aceite ocorreu em 2026-12-22, após o spike da issue [#1]. O relatório completo, as medições, as imagens/digests e as evidências estão em [`docs/spikes/0001-engine-baseline-spike.md`](../spikes/0001-engine-baseline-spike.md). O spike usou a release `v0.7.2`; o `main` auditado em `b4449376` tem 207 commits posteriores, que não foram exercitados neste aceite.

### Condições do aceite

1. Fixar as imagens do motor por digest (ou tag imutável); upgrades passam por PR/ADR e nova validação, nunca `latest` flutuante.
2. Documentar e automatizar no nosso compose os requisitos de permissão de diretórios bind-mounted (`data/tasks`, `data/egress-audit`) e o padrão de rede do alvo (sem loopback/gateway de bridge).
3. Resolver nas issues de Fase 1/2 os atritos observados: conclusão de task/goals e orçamento (#11, #17), consistência de vínculo de evidência e verification de POE (#12).
4. A chave real do LLM permanece somente no nosso gateway; o BaaRai usa chave dummy e `ARTEX_LLM_PRIVATE_ENDPOINTS` para o gateway interno.
5. Fazer revisão jurídica da AGPL-3.0 e dos termos adicionais do BaaRai antes de oferta como serviço de rede ou comercialização; manter atribuição e código correspondente.
6. Reavaliar o delta pós-`v0.7.2` antes de habilitar novas features; a auditoria de `main` não equivale automaticamente à release pinada.

## Alternativas consideradas

### A. BaaRai pinado como engine upstream (recomendada)

**Prós**

- Traz sandbox por tarefa, egress por escopo, target gate, sessões e evidência já maduros.
- O upstream continua recebendo correções de segurança; podemos pinar tag/commit e atualizar de forma controlada.
- Reduz o tempo até um MVP operacional e permite concentrar nosso esforço em CI/CD, política, evidência e gateway — onde o BaaRai é fraco.

**Contras**

- Aumenta o número de serviços e imagens (painel, runner, worker, egress proxy).
- Exige banco novo, setup token, configuração de escopo/runner e validação do nosso gateway como provedor OpenAI-compatible.
- A base é grande e tem muitas opções que não queremos expor de início.
- Licença AGPL-3.0: distribuição e oferta como serviço de rede têm obrigações de disponibilizar o código correspondente; validar juridicamente antes de comercializar.

### B. Manter `f9642c1` e construir runner/egress/controles próprios

**Prós**

- Controle total sobre a arquitetura e o código do engine.
- Nenhuma dependência nova de runtime do BaaRai.

**Contras**

- Muito mais trabalho para chegar a sandbox, target gate, aprovações e evidência robustos.
- O snapshot está sem manutenção e acumula risco de segurança; teríamos de sustentar um fork antigo.
- Atrasa a validação do produto no trabalho de DevSecOps.

### C. Copiar features do BaaRai para o nosso fork

**Prós**

- Aparente velocidade em funcionalidades específicas.

**Contras**

- Herda código e manutenção sem resolver a fronteira de segurança de execução.
- Aumenta o risco de licença e de divergência; “cópia” não é estratégia de produto.
- **Rejeitada**: preferimos compor com upstream ou construir componentes próprios com escopo claro.

## Critérios de avaliação do spike

| Critério | Como verificar | Condição desejável |
|---|---|---|
| Funcional | Subir BaaRai pinado com banco limpo + nosso `gw-llm` + Harborline; criar task e ver o fluxo completo | Task executa contra o Harborline usando o gateway, com evidência e relatório acessíveis |
| Segurança de execução | Inspecionar containers, redes, mounts e permissões; revisar `docs/SANDBOX.md` e config | Sem docker.sock no painel, worker isolado, egress único via proxy, fail-closed sem runner |
| Escopo e aprovações | Testar escopo de tarefa, target gate, aprovação e negação de host fora do escopo | Agente não amplia escopo; ações de risco param para aprovação; decisões auditáveis |
| Evidência | Exportar achado e verificar prova/HTTP; testar verificador offline se disponível | Achado só é “verificado” com evidência vinculada; export não contém segredos |
| Operabilidade | Medir tempo de build, memória, número de serviços, complexidade de configuração e upgrade | Executável em um host de laboratório com procedimento documentado e reversível |
| Observabilidade e custo | Ver logs, uso de tokens e métricas disponíveis | Uso rastreável por task/modelo; custo estimável |
| Licença e manutenção | Revisar `LICENSE`, termos adicionais, obrigações e estratégia de pinning | Decisão registrada com riscos jurídicos e plano de atualização |

## Resultado do spike (2026-12-22)

| Critério | Resultado |
|---|---|
| Funcional | Atendido com ressalva: BaaRai v0.7.2 + nosso gateway + Harborline; perfil LLM testado (`ok=true`, 167 tokens), duas tarefas executadas, findings e relatório gerados; ambas as tarefas terminaram em `timeout` após o intent `done` (ciclo de conclusão/orçamento a ajustar) |
| Segurança de execução | Atendido: worker `uid=10001`, rootfs read-only, `CapDrop=[ALL]`, `no-new-privileges`, memória/PIDs limitados, sem `docker.sock`/chaves/segredos; falha do runner pausou a task sem fallback local |
| Escopo e aprovações | Atendido: escopo operador `192.0.2.10/32`; aprovação humana de `target_fingerprint` registrada (`decided_by=human`); Turbo registrado (`decided_by=turbo`); egress `curl http://example.com/` → 403 e auditado como deny |
| Evidência | Atendido parcialmente: finding 1 com `traffic_count=1`, snapshot vinculado (request/response hashes), POE L1 e status `unverified`; finding 2 ficou sem vínculo automático (`traffic_count=0`); relatório não contém segredos |
| Operabilidade | Atendido com ressalvas: stack base ~214 MiB; `up` em 39 s após imagens; painel com 7,4 GB; foi necessário ajustar permissão de `data/egress-audit`; compose e procedimento reversíveis |
| Observabilidade e custo | Atendido: 30 chamadas no gateway, 402.928 prompt + 12.644 completion tokens (294.528 cache hits); BaaRai contabiliza uso por tarefa/modelo; preço não é calculado pelo gateway |
| Licença e manutenção | Registrado: AGPL-3.0 + termos adicionais no README; pinning por digest recomendado; revisão jurídica é condição antes de oferta externa |

Evidências sanitizadas: [`docs/spikes/evidence/`](../spikes/evidence/). O lab original permaneceu intacto e o ambiente de spike foi removido.

## Consequências se aceita

- O compose do lab ganhará serviços de execução do engine (runner/worker/egress) e um procedimento de banco limpo.
- Nossas issues de sandbox, autenticação e parte de evidência passam a ser de **integração/validação** e adaptação, não de implementação do zero.
- O nosso repositório mantém o papel de laboratório + plano de controle; o engine é tratado como dependência versionada e atribuída.
- O gateway atual continua sendo o ponto de integração com LLM (`DEEPSEEK_API_BASE`, modelo e chave), com endpoint OpenAI-compatible e controles próprios de egress/custo.
- Ficam registrados como pendências de integração: empacotamento pesado (painel 7,4 GB), permissões de bind mounts, término em `timeout` com goals abertos e vínculo automático de evidência inconsistente.

## Consequências se rejeitada

- A Fase 1 precisa de um runner/sandbox próprio e de um plano detalhado para egress e aprovações antes de qualquer uso real.
- O risco e o prazo da Fase 1 aumentam; será necessário um novo ADR técnico para o runtime de execução.

## Plano de reversão

- O spike foi executado em compose e banco separados (`artex-spike`, porta 18787, redes próprias), sem migrar nem apagar os volumes do lab original.
- O ambiente de spike foi removido ao final; se a integração futura não atender aos critérios, o lab atual permanece intacto e podemos voltar à opção B (engine próprio) sem alterar os dados do laboratório.
- Upgrades do motor devem ser reversíveis por pinning de digest/tag e restauração do banco conforme o runbook.

## Referências

- [`docs/ROADMAP.md`](../ROADMAP.md), seções 5 (arquitetura alvo) e 7 (fases).
- [`docs/spikes/0001-engine-baseline-spike.md`](../spikes/0001-engine-baseline-spike.md) e [`docs/spikes/evidence/`](../spikes/evidence/).
- Issue [#1](https://github.com/soneylegal/artex-devsecops/issues/1).
- BaaRai/ARTEX `v0.7.2` (commit `1418228fc374b9df6bcb2fa1dded695571bf7ceb`) e `main` auditado `b4449376`: `README.md`, `docs/SANDBOX.md`, `docs/OPS.md`, `docs/managed-execution-scope-and-audit.md`, `LICENSE`.
- Imagens fixadas no spike: `ghcr.io/baarai/artex:v0.7.2@sha256:0ce5e399e215a98cc071cca93f26eeb44fbcf2636aad65e6566e7b35770e3dae`; `artex-runner@sha256:8817f93d55d30b6e2d87da41e1e45be9d0063896c19af8e9676e1f4afaa60cee`; `artex-worker@sha256:a245e0c91c412c9bfdd0f19052f7f6a212775a9ab752344a97e852eaf0dd78b8`; `artex-egress-proxy@sha256:dfbdeed180e0cbf67d42f95c02927eb2efbb1a1ceccc83e1826301bdb1393540`.
- ARTEX @ `f9642c1`: `README.md`, `artex/Dockerfile` do nosso repositório.
- OWASP Top 10 for Agentic Applications 2026; MCP Security Best Practices (spec 2026-07-28).
