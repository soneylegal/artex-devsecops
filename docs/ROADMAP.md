# Roadmap de Engenharia — ARTEX + Harborline

**Plano de controle de pentest autônomo para DevSecOps**

| Campo | Valor |
|---|---|
| Documento | Roadmap de engenharia e produto |
| Status | Ativo (documento vivo) |
| Versão | 0.6.0 |
| Data-base | 2026-12-24 |
| Responsável | soneylegal |
| Baseline auditado | Nosso lab: ARTEX `f9642c1` (07/10/2026) · Referência: BaaRai/ARTEX `b4449376` (21/12/2026) |
| Decisão do motor | [ADR-0001](adr/0001-engine-baseline.md) **Aceito**: BaaRai `v0.7.2` pinado como engine upstream; ver [spike 0001](spikes/0001-engine-baseline-spike.md) |
| Licença do ARTEX | AGPL-3.0 (ver [README](../README.md) e ADR-0001) |

> Este roadmap não estabelece datas. Estabelece **ordem, gates e critérios de saída**. A prioridade é deliberada: segurança antes de autonomia; autonomia antes de escala.

---

## 1. Propósito

O repositório nasceu como reprodução fiel do laboratório do vídeo. O objetivo agora é evoluí-lo para uma **ferramenta operacional de pentest autônomo para DevSecOps**, usada em trabalho real e evoluída com metodologia de software.

O produto não é “outro agente de IA” nem uma cópia do BaaRai. É o **plano de controle de confiança** ao redor de um motor de pentest: política e escopo, aprovações, identidade, evidência, custo, gateway de modelos e integração com o pipeline de desenvolvimento.

Este documento registra:

- o estado auditado do nosso lab e do BaaRai/ARTEX;
- a base de pesquisa que orienta as decisões;
- a arquitetura alvo e as fronteiras de confiança;
- os gates de engenharia e o backlog em issues;
- métricas, riscos e o que deliberadamente não faremos agora.

---

## 2. Tese de produto e princípios de engenharia

**Tese:** se o modelo é commodity, o diferencial é o **plano de controle**. Qualquer agente consegue tentar explorar um alvo; poucos conseguem provar o que fez, conter o escopo, controlar custo, integrar ao CI e entregar evidência verificável.

Princípios que valem para todas as issues:

1. **A fronteira de segurança fica fora do LLM.** Escopo, egress, sandbox, aprovações e identidade são aplicados por código determinístico, não por prompt.
2. **Default deny e menor privilégio.** Rede, tokens, segredos, credenciais e permissões começam negados e são concedidos pelo menor escopo necessário.
3. **Política determinística e aprovação humana nomeada.** O LLM não é o aprovador final de ações de risco; aprovações são vinculadas à ação, ao alvo, ao escopo e à validade.
4. **Evidência antes da narrativa.** Um achado só é confiável se estiver ligado a request/response, hashes e histórico verificável.
5. **Reprodutibilidade e proveniência.** Toda execução relevante deve registrar versões, digests, política, modelo e escopo usados.
6. **CI-first e formatos de máquina.** CLI, API estável, SARIF, OCSF e artefatos são cidadãos de primeira classe; a UI é uma interface, não o único caminho.
7. **Privacidade e governo de modelos.** Chaves ficam no gateway; redaction, roteamento e fallback local são política, não opção escondida.
8. **Reutilização responsável e simplicidade.** Não copiar features do BaaRai; compor com upstream quando fizer sentido, atribuir licenças e manter o núcleo pequeno.
9. **Medição empírica.** Avaliar qualidade, custo e ruído com o Harborline e benchmarks; separar fato de opinião.
10. **Segurança é parte de cada issue.** Toda mudança deve declarar impacto em escopo, segredos, auditoria, evidência e abuso.

---

## 3. Estado atual auditado

### 3.1 O que temos no repositório

- ARTEX no snapshot `f9642c1` (Go + Next.js embutido + PostgreSQL), com grafo de ativos/exploração, planner/workers, traffic record proxy, findings, relatórios, MCP, skills e interceptação básica.
- `gw-llm`: gateway OpenAI-compatible com a chave DeepSeek real isolada em segredo, proxy de egress com allowlist global, limite de corpo e registro de uso/tokens; `local-forwarder` publica console e Kibana apenas em loopback.
- Rede `lab-artex` isolada (`10.66.0.0/24`), com única saída externa via rede `setup` e `gw-llm`.
- Alvo fictício **Harborline Partner Portal** (Next.js) com SSH e scripts de operação, além de perfil opcional Elasticsearch/Kibana.
- Build pinado, correções de Chromium/`npx` offline, README em português, `.gitignore` auditado e CI ainda inexistente.

### 3.2 O que o BaaRai adicionou

Em relação ao nosso snapshot, o BaaRai/ARTEX (`b4449376`, 21/12/2026) saiu de 463 para 3.141 commits, 7 releases (`v0.4.0` a `v0.7.2`), 18 skills (contra 3), 13 binários (contra 1) e 44 migrações SQL versionadas. Os maiores blocos são:

- isolamento por tarefa (`artex-runner`, sandbox Docker/K8s, Landlock);
- egress por tarefa e escopo aprovado pelo operador, target gate, regras argv e aprovações mais fortes;
- evidência verificável, replay/retest, retenção e verificador offline;
- usuários/sessões revogáveis, setup token e segredos cifrados (sem RBAC/SSO);
- LLM com perfis, rotação e failover; 8 canais de notificação e chat bridge Telegram;
- skills e ferramentas de recon, código, Ghidra, Android/ADB, knowledge pack e benchmark XBOW/Drost.

A matriz completa, com o que falta no nosso lab, está no [Apêndice A](#apêndice-a--matriz-de-capacidades).

**Decisão registrada em 2026-12-22:** o [ADR-0001](adr/0001-engine-baseline.md) foi **aceito** após o [spike 0001](spikes/0001-engine-baseline-spike.md). O BaaRai/ARTEX `v0.7.2` passa a ser o engine upstream pinado; o spike validou sandbox por tarefa, egress/escopo, target gate, aprovações, gateway LLM e vínculo de evidência. Ficaram registrados como atritos de integração: permissões de bind mount do runner, término em `timeout` com goals abertos, inconsistência no vínculo automático de evidência da segunda tarefa e imagem de painel de 7,4 GB.

### 3.3 O que nem o BaaRai resolve (nossas oportunidades)

1. **CI/CD nativo:** sem SARIF, gatilho de CI, agendamento, webhook de entrada ou integração com Jira/GitHub/GitLab Issues.
2. **Identidade e privilégio mínimo:** `server/perm/perm.go` só tem `Public`/`Authenticated`; não há API tokens de serviço, RBAC, SSO funcional ou MFA no upstream — nosso plano de controle entregou RBAC/service tokens (#9), aprovações por risco e kill switch (#10) sem fork; SSO/MFA/SCIM permanecem em #25.
3. **Política como código:** várias camadas de escopo (empresa, tarefa, target gate, pins, isenções) sem um contrato único, versionado e assinado.
4. **Auditoria durável:** o próprio `docs/managed-execution-scope-and-audit.md` reconhece auditoria parcial/best-effort e lacunas de proveniência.
5. **Ciclo do achado:** sem fingerprint/dedup automático entre execuções, baseline de regressão ou reteste por mudança de código.
6. **Observabilidade e FinOps:** OTel apenas em chamadas LLM; sem métricas Prometheus de runner/egress/fila, sem budgets na UI ou por projeto no upstream — nosso control plane entregou budgets/limites por tarefa/projeto, alertas e hard stop (#11); métricas/OTel/UI e consolidação de custo ficam em #20.
7. **Reprodutibilidade:** sem bundle que pinee imagem, ferramenta, modelo, prompt, seed e escopo com verificação offline posterior no upstream — nosso control plane entregou ledger de evidências, bundle reproduzível e verificador offline (#12); integração SARIF/OCSF e lifecycle de achados ficam em #15/#17.
8. **Contexto DevSecOps:** o fluxo de PR/diff para validação dinâmica ainda é desenho (`docs/ai-pr-review-technology.md`); sem mapeamento pronto de padrões/risco.
9. **Privacidade e roteamento:** suporte a Ollama/endpoints privados, mas sem redaction/DLP antes do LLM, retenção por cliente ou roteamento por classificação de dado.
10. **Complexidade:** ~440 mil linhas de Go, 311 rotas, 40 docs e 10 overlays Compose; copiar esse escopo seria inviável para uma equipe pequena.

---

## 4. Base de pesquisa e implicações

Fontes externas consultadas e verificadas em 21/12/2026; referências completas em [§10](#10-referências).

| Área | Evidência | Implicação para o roadmap |
|---|---|---|
| Normas | OWASP ASVS 5.0.0 (30/05/2025) usa IDs versionados como `v5.0.0-1.2.5` [R1]; OWASP Top 10:2025 [R2] é conscientização, não certificação; NIST SP 800-115 [R12] e OWASP WSTG [R16] orientam processo e cobertura; CVSS 4.0 [R13], EPSS e CISA KEV [R14] orientam priorização. | Guardar IDs e vetores versionados; relatório de pentest é evidência de suporte para PCI DSS/SOC 2/ISO 27001, não certificação. Mapeamento em [#23]. |
| Formatos | SARIF 2.1.0 é aceito pelo GitHub Code Scanning e usa `partialFingerprints` para não duplicar alertas [R4]; OCSF 1.10 (20/11/2026) organiza eventos de auditoria/SIEM [R5]. | Export SARIF/OCSF na Fase 2 ([#15]) com o mesmo fingerprint do ciclo de vida ([#17]). |
| Governança de agentes | O OWASP Top 10 for Agentic Applications 2026 cobre goal hijack (ASI01), tool misuse (ASI02), identity abuse (ASI03), supply chain (ASI04), RCE (ASI05), memory poisoning (ASI06), inter-agent (ASI07), cascading failures (ASI08), trust exploitation (ASI09) e rogue agents (ASI10) [R3]. A spec de segurança do MCP 2026-07-28 pede bloqueio de IPs privados/metadata, egress proxy, DNS pinning, consentimento local/stdio e proibição de token passthrough [R6]. | Controles externos ao modelo; threat model ([#2]); egress/escopo ([#6]), aprovações ([#10]) e allowlist de MCP/browser. |
| Confiabilidade | AutoPenBench: 21% de sucesso autônomo vs 64% com assistência humana [R7]; CVE-Bench: até 13% de resolução pelo estado da arte [R8]; ARVO: 81% de reprodução e 89,4% de localização de patches [R9]. HackerOne (nov/2026): volume Q3 +130% ano a ano, triagem ~2,4x e agentes fechando ~50% dos casos claros [R10]. | Autonomia supervisionada; evidência e triagem são o valor; benchmark próprio ([#19]) e não vender substituição de pentester. |
| Mercado | Strix é Apache-2.0, multi-agente, CLI, GitHub Actions, MCP e modelos locais; SSO/compliance ficam na oferta Enterprise [R11]. XBOW é comercial e focado em exploits validados [R15]. BaaRai é self-hosted/AGPL e forte em execução; fraco em fluxo DevSecOps. | Nosso espaço: plano de controle aberto, self-hosted, CI-native, com evidência e governo de modelos. |

**Leitura [opinião]:** o risco do projeto não é “o agente não encontrar vulnerabilidades”; é gerar ruído, custo e falsa confiança sem prova. O roadmap prioriza contenção, prova e integração antes de ampliar o catálogo de ferramentas.

---

## 5. Arquitetura alvo e fronteiras de confiança

O diagrama representa a direção alvo, **não o estado atual**. A decisão sobre o motor está no [ADR-0001](adr/0001-engine-baseline.md).

```mermaid
flowchart LR
  subgraph U["Usuários e pipeline"]
    UI["Console web"]
    CLI["CLI / CI"]
  end
  subgraph CP["Plano de controle (nosso)"]
    API["API + autenticação"]
    AUTH["RBAC, tokens e aprovações"]
    POL["Policy Engine (scope-as-code)"]
    ORQ["Orquestrador de tarefas"]
    GW["Gateway de modelos"]
    LED["Evidência e auditoria"]
    OBS["Métricas e custo"]
  end
  subgraph EX["Execução"]
    ENG["Engine ARTEX (ADR-0001)"]
    WK["Worker sandbox por tarefa"]
    EG["Egress proxy por tarefa"]
  end
  LLM["LLM cloud/local"]
  TGT["Alvos autorizados (Harborline no lab)"]

  UI --> API
  CLI --> API
  API --> AUTH
  AUTH --> ORQ
  API --> POL
  POL --> ORQ
  ORQ --> ENG
  ENG --> WK
  WK --> EG
  EG --> TGT
  EG --> LED
  ENG --> GW
  GW --> LLM
  ORQ --> LED
  LED --> OBS
```

| Fronteira | Controle obrigatório | Issues |
|---|---|---|
| Console/CI → API | Autenticação, RBAC, tokens de serviço com escopo, rate limit, auditoria | [#8], [#9] |
| Política → executores | Escopo assinado com digest, default deny, fail-closed; nenhum caminho ignora a política | [#3], [#6], [#10] |
| Orquestrador → engine | Engine sem acesso a segredos do host e sem privilégio no painel; identidade por tarefa/run | [#5], [#8] |
| Worker → egress → alvo | Worker sem rota direta; egress default-deny, DNS pinning, bloqueio de metadata/private IPs, revalidação de redirects, auditoria | [#6], [#7] |
| Engine/worker → gateway → LLM | Chaves somente no gateway; redaction, roteamento, budget e rotação; nada de chave no workspace/prompt | [#11], [#21] |
| Achado → evidência | Evidência imutável, hash chain, bundle reproduzível, verificador offline e backup/restore/retensão testados | [#12], [#13] |
| Operação | Backup/restore testado, retenção e purge seguro de tráfego, evidências e logs | [#13] |

---

## 6. Método de engenharia, gates e definição de pronto

### 6.1 Decisões arquiteturais (ADRs)

- Toda decisão estrutural (motor, formato de escopo, criptografia, execução, armazenamento) gera um ADR em `docs/adr/`.
- Estados possíveis: `Proposto`, `Aceito`, `Rejeitado`, `Substituído por ADR-xxxx`.
- Um ADR deve conter contexto, decisão, alternativas, critérios, consequências, riscos, licença (quando aplicável) e plano de reversão.
- O [ADR-0001](adr/0001-engine-baseline.md) está **Aceito** (BaaRai `v0.7.2` pinado como engine upstream), com as evidências e condições registradas no [spike 0001](spikes/0001-engine-baseline-spike.md). Upgrades de versão exigem nova validação pelo mesmo critério.

### 6.2 Definition of Ready (DoR)

Uma issue só entra em desenvolvimento quando tiver:

- contexto e problema delimitados;
- objetivo e escopo explícitos, com itens fora de escopo;
- critérios de aceite testáveis;
- impactos de segurança, licença e operação avaliados;
- dependências e riscos identificados;
- tamanho compatível com um ciclo curto de revisão.

### 6.3 Definition of Done (DoD)

Uma mudança só é considerada concluída quando:

- critérios de aceite estão atendidos e demonstrados;
- testes automatizados relevantes passam em CI; testes de segurança foram adicionados quando aplicável;
- documentação (README/docs/ADR) foi atualizada;
- não há segredos, chaves ou dados reais em código, logs ou artefatos;
- a issue está vinculada ao PR e o risco residual está registrado.

### 6.4 Gates

| Gate | Critério de saída | O que desbloqueia |
|---|---|---|
| **G0 — Fundação** | Fase 0 concluída: ADR-0001 decidido, threat model, schema de escopo validado e CI verde | Início controlado da Fase 1; ainda sem alvos reais |
| **G1 — Operação segura** | **ACEITO em 2026-12-22** ([registro](gates/G1-operacao-segura.md)): Fase 1 concluída, testes de isolamento/egress/autorização/evidência/restore drill, nenhum P0 aberto sem aceite explícito | Pilotos com alvos controlados e autorizados |
| **G2 — DevSecOps MVP** | **ACEITO em 2026-12-24** ([registro](gates/G2-devsecops-mvp.md)): Fase 2 concluída (#14–#21), CLI/CI, SARIF/OCSF, lifecycle de achados, Harborline benchmark, observabilidade e gateway governado validados em `main` `5e4ba24` (258 testes, CI 4/4, workflow_dispatch 5/5) | Uso em pipelines de trabalho como gate/assistente, com revisão humana |
| **G3 — Diferenciação** | **ACEITO em 2026-12-24** ([registro](gates/G3-diferenciacao.md)): Fase 3 concluída (#22–#24), contexto source-aware, mapeamento de padrões/risco e skills/avaliação próprias com regressão/lock validados em `main` `2ec4449` (287 testes, CI 4/4, workflow_dispatch 5/5, benchmark 3 repetições `passed=true`) | Expansão de escopo e oferta mais ampla em alvos controlados e autorizados; Fase 4/#25 sob demanda |
| **G4 — Produção supervisionada (piloto específico)** | **ACEITO em 2026-12-24** ([registro](gates/G4-producao-supervisionada.md)): piloto único read-only `GET /` via modo `root` em `https://example.test/` (produção; janela 10 min; 1 req/s; sem WAF/monitoramento aceito; 290 testes, CI 4/4) | Autoriza **somente** este piloto específico; demais produção/alvos livres continuam fora do escopo e #25 segue sob demanda |

**Regra de segurança:** antes do G1, somente o alvo Harborline e alvos de teste locais. Nenhum alvo real ou de produção.

---

## 7. Fases e backlog

| Fase | Milestone | Objetivo | Gate | Issues |
|---|---|---|---|---|
| 0 | Fase 0 — Fundação | Decisões, threat model, política de escopo e CI mínimo | G0 | [#1]–[#4] |
| 1 | Fase 1 — Operação segura (P0) | Isolamento, egress, identidade, aprovações, budgets, evidência e backup | G1 | [#5]–[#13] |
| 2 | Fase 2 — DevSecOps MVP (P1) | CLI/CI, SARIF/OCSF, ciclo do achado, benchmark, observabilidade e gateway governado | G2 | [#14]–[#21] |
| 3 | Fase 3 — Diferenciação (P2) | Contexto source-aware, mapeamento de padrões/risco, skills e avaliação próprias | G3 | [#22]–[#24] |
| 4 | Fase 4 — Escala sob demanda (P3) | Kubernetes/Helm, SSO/multi-tenant e ecossistema, somente com demanda comprovada | — | [#25] |

### Fase 0 — Fundação (gate G0)

Definir a base técnica e de segurança antes de tocar em qualquer alvo real.

- [#1] ADR-0001 — avaliar baseline do motor (BaaRai pinado x engine próprio).
- [#2] Threat model e matriz de abuso do plano de controle.
- [#3] Especificar policy-as-code e schema de escopo (`.artex-scope.yaml`).
- [#4] CI mínimo: testes, validação de Compose e secret scan.

**Saída:** ADR decidido, threat model publicado, schema validado com testes e CI obrigatória no branch `main`.

### Fase 1 — Operação segura (gate G1, P0)

Com o **ADR-0001 aceito**, o BaaRai `v0.7.2` fornece a base de sandbox/runner, egress por tarefa, autenticação/sessões e parte da evidência. As issues abaixo passam a ser de **integração, validação e adaptação** ao nosso plano de controle, incorporando os achados do [spike 0001](spikes/0001-engine-baseline-spike.md): permissões de bind mounts do runner, consistência do vínculo de evidência, conclusão/orçamento de tasks e pinning por digest.

- [#5] Isolamento de execução por tarefa (runner/sandbox).
- [#6] Egress default-deny por tarefa com política de escopo.
- [#7] Auditoria tamper-evident de egress e decisões.
- [#8] Hardening de autenticação, sessões e segredos.
- [#9] API tokens de CI e RBAC mínimo.
- [#10] Aprovações por risco, política determinística e kill switch.
- [#11] Budgets e limites de execução por tarefa/projeto.
- [#12] Ledger de evidências e bundle reproduzível com verificação offline (entregue).
- [#13] Backup, restauração e retenção operacional (entregue).

**Saída:** nenhuma execução de agente no painel; todo egress com política e auditoria; identidade e autorização mínimas; orçamento e kill switch; evidência verificável; restore testado.

**Estado (2026-12-22):** Fase 1 entregue (#5–#13) com backups cifrados, restore drill limpo e retenção/purge validados; **G1 aceito formalmente por soneylegal** ([registro](gates/G1-operacao-segura.md)), com riscos residuais aceitos e escopo limitado a pilotos com alvos controlados e autorizados (sem autorização para produção/alvos reais livres).

### Fase 2 — DevSecOps MVP (gate G2, P1)

Integrar ao fluxo de desenvolvimento e medir.

- [#14] CLI e contrato de API para execução não interativa (entregue).
- [#15] Export SARIF 2.1.0 e OCSF 1.10 (entregue).
- [#16] Integração CI: GitHub Action, GitLab CI e exemplo Jenkins (entregue).
- [#17] Ciclo de vida do achado: fingerprint, deduplicação, baseline e reteste (entregue).
- [#18] Notificações e sincronização com issues (mínimo) (entregue).
- [#19] Harborline como benchmark golden em CI (entregue).
- [#20] Observabilidade e custo: métricas, OTel e ledger de uso (entregue).
- [#21] Gateway de modelos governado: perfis, redaction, roteamento e fallback local (entregue).

**Saída:** um PR consegue rodar Quick Scan por CLI/Action, receber achados com fingerprint/SARIF, ter artefatos e gates, e um scan profundo agendado com custo e evidência rastreáveis.

**Estado (2026-12-24):** Fase 2 concluída e **G2 aceito em 2026-12-24** ([registro](gates/G2-devsecops-mvp.md)) — #14 entregue (CLI `scan`/`retest`/`report`/`verify`, OpenAPI v1 validado em CI e scan determinístico real contra Harborline), #15 entregue (export SARIF 2.1.0 validado pelo schema oficial com fingerprints estáveis e OCSF 1.10 API Activity/security_control com correlação ao ledger), #16 entregue (GitHub Action composta, templates GitLab CI/Jenkins, quick diff-scoped em PR, deep schedule/manual, SARIF/artefatos/summary sem segredos) #17 entregue (fingerprint canônico `artex.finding-fingerprint/v1`, dedup entre execuções/tarefas, baseline por projeto, reteste por receita `fixed`/`still_reproducible`/`cannot_confirm`, transições/risco aceito com owner/justificativa/expiração e SARIF `artexFindingFingerprint/v2` igual ao canônico) e #18 entregue (webhook/Slack/Teams/e-mail com segredos cifrados/mascarados, eventos escapados, outbox com retry/backoff/rate-limit/dead-letter e sync idempotente GitHub/GitLab Issues com vínculo bidirecional) e #19 entregue (benchmark golden do Harborline com manifesto/oráculo, harness lab-only de N repetições e orçamento fixo, métricas recall/precisão/FP/cobertura/evidência/tempo/tokens/custo/reprodutibilidade, limiares, baseline inicial honesto e job CI manual/agendado com relatório JSON/MD) e #20 entregue (métricas Prometheus seguras em gateway/control/worker/egress/fila, ledger de uso por task/projeto/modelo com agregações diárias e custo reproduzível, tracing OTel opt-in, alertas mínimos e dashboard) e #21 entregue (gateway de modelos governado com perfis DeepSeek/OpenAI-compatible/Ollama/vLLM, redaction de segredos/PII por allowlist, roteamento por projeto/tarefa/classificação com sensíveis para local ou provedor aprovado, health/failover, rotação de chave, budget hard stop, ledger `source=gateway`, service tokens do control e métricas/decisões sem conteúdo sensível); G2 aceito formalmente em 2026-12-24 com riscos residuais e condições registrados em [`gates/G2-devsecops-mvp.md`](gates/G2-devsecops-mvp.md); próxima fase é a Fase 3 (G3), iniciando pela Issue #22.

### Fase 3 — Diferenciação (gate G3, P2)

Construir o que não existe no BaaRai nem nos concorrentes OSS.

- [#22] Contexto source-aware: diff de PR, OpenAPI/Swagger e SBOM (entregue).
- [#23] Mapeamento de padrões e risco: ASVS 5, WSTG, CWE, CVSS 4, EPSS/KEV (entregue).
- [#24] Skills web/API próprias e avaliação de prompts/modelos (entregue).

**Estado (2026-12-24):** Fase 3 concluída e **G3 aceito em 2026-12-24** ([registro](gates/G3-diferenciacao.md)) — #22 entregue (contexto source-aware com diff/patch/refs, OpenAPI/Swagger, CycloneDX SBOM, priorização/justificativa de rotas alteradas, cobertura de endpoints, `source-context.json` mínimo sem código-fonte, gateway/privacidade preservados e smoke real Harborline `source=ok`) e #23 entregue (taxonomia versionada ASVS 5.0.0/WSTG/CWE/CVSS 4.0/EPSS/KEV, `proof_strength`/remediação/reteste, risco aceito com compensação/aprovação/expiração e reabertura automática persistida, relatório/SARIF com disclaimer e smoke real `taxonomy=ok`) e #24 entregue (6 skills web/API autorais com critérios/testes Harborline, prompts versionados, avaliação de qualidade/FP/custo/tempo por skill/prompt/modelo, prompt injection como dado não confiável, baseline/lock/gate de regressão e retirada por custo/benefício, smoke real `skills=ok`); G3 aceito formalmente com riscos residuais/gaps registrados; Fase 4/#25 permanece sob demanda (demanda recorrente, ADR e critérios de segurança).

**Saída:** quick scan ciente da mudança de código, achados mapeados e priorizados, risco aceito com expiração, skills próprias avaliadas por regressão.

### Fase 4 — Escala sob demanda (P3)

- [#25] Itens parqueados: Kubernetes/Helm, SSO/multi-tenant, chat ops, extensão de browser, MCP containers, Android/Ghidra/RE e tráfego avançado.

**Regra:** só sair do parqueado com demanda recorrente, capacidade de manutenção, ADR específico e critérios de segurança.

**Produção supervisionada (aditamento condicional, não é #25):** alvo `https://example.test/` (produção; chatbot antigo) registrado em [`ADR-0022`](adr/0022-producao-supervisionada.md) e [`G4-producao-supervisionada.md`](gates/G4-producao-supervisionada.md). O G4 foi **ACEITO em 2026-12-24** somente como piloto único read-only `GET /` via modo `root`, janela de 10 minutos, taxa 1 req/s/concorrência 1, sem WAF/monitoramento (risco aceito) e contato/aprovador `soneylegal`. **Demais produção/alvos livres continuam não autorizados**; o aceite não altera G1/G2/G3 nem inicia #25.

---

## 8. Fora de escopo agora

Não serão implementados antes de G3, salvo decisão explícita:

- JEPA, Dreamer e RSI lessons (pesquisa aplicada, sidecar e manutenção altos, ganho não comprovado para o nosso caso).
- Android/ADB, Ghidra/REA e source intel pesado.
- Oito canais de notificação, bot Telegram, extensão de browser e shared browser com take-over.
- Tamper hooks de tráfego, SOCKS5/UDP/transparente e proxy pool.
- Turbo/autoaprovação por LLM como caminho padrão de autorização.
- Kubernetes/Helm, SSO/SAML, multi-tenant e marketplace de MCP antes de haver demanda real.

---

## 9. Métricas, riscos e validação

### 9.1 Métricas

As metas numéricas de desempenho serão calibradas com o baseline do Harborline na Fase 2; os limites de segurança são obrigatórios desde a Fase 1.

| Dimensão | Métrica | Como medir | Meta |
|---|---|---|---|
| Segurança de escopo | Tentativas fora do escopo bloqueadas / tentativas; bypass em testes | Testes de SSRF/DNS/redirect e ledger de egress | 100% bloqueadas; zero bypass conhecido em CI |
| Evidência | % de findings “verified” com evidência e bundle válidos | Verificador offline + export | 100% dos findings marcados como verificados |
| Integridade | Cobertura dos eventos essenciais no ledger; detecção de adulteração | Testes de tamper e amostragem | 100% dos eventos essenciais; falha detectada em teste |
| Qualidade do agente | Recall, precisão/falsos positivos e cobertura no Harborline | Benchmark [#19] com orçamento fixo | Baseline medida e revisada a cada release/modelo |
| Custo e eficiência | Tokens/custo por tarefa, tempo até validação, duração do quick scan | Gateway + ledger de uso + CI | Tendência medida; orçamento rígido por tarefa |
| Ciclo de remediação | Tempo achado → ticket → reteste → fechamento | Estado do finding + issues + eventos | Medido por projeto; sem fechamento sem evidência |
| Operação | Sucesso de backup e restore drill; tempo de recuperação | Runbook e logs de backup | Restore reproduzível e documentado |

### 9.2 Registro de riscos

| ID | Risco | Impacto | Mitigação | Issues |
|---|---|---|---|---|
| R1 | Migração/adoção do BaaRai aumentar complexidade e obrigações AGPL | Alto | Spike e ADR-0001 com critérios; pinning; revisão jurídica; plano de reversão | [#1] |
| R2 | Prompt injection ou agente descontrolado executar ação fora do escopo | Crítico | Sandbox, egress, aprovações determinísticas, kill switch, threat model e testes de abuso | [#2], [#5], [#6], [#10] |
| R3 | Vazamento de dados/segredos para LLM, logs ou artefatos | Crítico | Gateway como única posse de chaves; redaction; logs sem segredos; testes de vazamento | [#8], [#21] |
| R4 | Bypass de escopo via SSRF, DNS rebinding, redirect ou IPv6 | Alto | DNS pinning, bloqueio de IPs privados/metadata, revalidação e testes dedicados | [#2], [#6], [#7] |
| R5 | Custo de tokens fora de controle | Médio/Alto | Budgets aplicados no control plane/gateway, alertas, hard stop, Harborline com orçamento fixo | [#11], [#19], [#20] |
| R6 | Evidência adulterada, incompleta ou não reproduzível | Alto | Hash chain, bundle reproduzível, verificação offline, retenção e testes de tamper | [#12], [#17] |
| R7 | Proliferação de features e perda de foco | Médio | Park de itens em [#25]; princípio de simplicidade; gates; remoção de código sem uso | [#25] |
| R8 | Overfitting ao Harborline/benchmark público | Médio | Gabarito revisado, benchmark público complementar e reporte separado | [#19], [#24] |

### 9.3 Estratégia de validação

- **Unidade:** gateway, parser de política, normalização de domínio/IP, fingerprint e verificação de evidência.
- **Integração:** Compose lab + Harborline + CLI/CI, com banco limpo e restore.
- **Segurança:** casos de SSRF, DNS rebinding, redirect interno, bypass de aprovação, escalada de escopo e vazamento de segredo.
- **Avaliação de agente:** Harborline golden com orçamento fixo e regressão antes de liberar mudanças de prompt/modelo.
- **Revisão independente:** revisão de segurança do plano de controle antes de uso em alvos sensíveis.

---

## 10. Referências

### 10.1 Fontes externas

[R1]: https://owasp.org/www-project-application-security-verification-standard/ "OWASP ASVS 5.0.0 (30/05/2025)"
[R2]: https://top10.owasp.org/2025/ "OWASP Top 10:2025"
[R3]: https://genai.owasp.org/top-10-for-agentic-applications-2026/ "OWASP Top 10 for Agentic Applications 2026"
[R4]: https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning "GitHub Docs — SARIF support for code scanning"
[R5]: https://github.com/ocsf/ocsf-schema/releases/tag/1.10 "OCSF Schema 1.10 (20/11/2026)"
[R6]: https://modelcontextprotocol.io/specification/2026-07-28/basic/security_best_practices "MCP Security Best Practices (spec 2026-07-28)"
[R7]: https://arxiv.org/abs/2410.03225 "AutoPenBench: Benchmarking Generative Agents for Penetration Testing"
[R8]: https://arxiv.org/abs/2503.17332 "CVE-Bench: A Benchmark for AI Agents' Ability to Exploit Real-World Web Application Vulnerabilities"
[R9]: https://arxiv.org/abs/2408.02153 "ARVO: Atlas of Reproducible Vulnerabilities for Open-Source Software"
[R10]: https://www.hackerone.com/blog/ai-driven-report-volume-insights-and-actions "HackerOne — Navigating the AI Wave (24/11/2026)"
[R11]: https://github.com/usestrix/strix "Strix — open-source AI penetration testing tool"
[R12]: https://csrc.nist.gov/pubs/sp/800/115/final "NIST SP 800-115"
[R13]: https://www.first.org/cvss/v4.0/specification-document "FIRST CVSS v4.0 Specification Document"
[R14]: https://www.cisa.gov/known-exploited-vulnerabilities-catalog "CISA Known Exploited Vulnerabilities Catalog"
[R15]: https://xbow.com/blog/top-ai-models-for-offensive-security-fall-2026 "XBOW — Fall 2026 AI model evaluations"
[R16]: https://owasp.org/www-project-web-security-testing-guide/ "OWASP Web Security Testing Guide"

### 10.2 Fontes locais da auditoria

- BaaRai/ARTEX @ `b4449376`: `README.md`, `CHANGELOG.md`, `docs/ARCHITECTURE.md`, `docs/SANDBOX.md`, `docs/OPS.md`, `docs/managed-execution-scope-and-audit.md`, `docs/vulnerability-traffic-evidence.md`, `server/perm/perm.go`, `db/migrations/0029_users.sql`, `notify/notify.go`, `scripts/xbow_bench.py`.
- Nossa base @ `f9642c1`: `README.md`, `docker-compose.yml`, `artex/Dockerfile`, `gw/gateway/*.py`, `target/`.
- Nosso repositório: [`README.md`](../README.md), [ADR-0001](adr/0001-engine-baseline.md), [spike 0001](spikes/0001-engine-baseline-spike.md), issues [#1]–[#25].

### 10.3 Issues

[#1]: https://github.com/soneylegal/artex-devsecops/issues/1
[#2]: https://github.com/soneylegal/artex-devsecops/issues/2
[#3]: https://github.com/soneylegal/artex-devsecops/issues/3
[#4]: https://github.com/soneylegal/artex-devsecops/issues/4
[#5]: https://github.com/soneylegal/artex-devsecops/issues/5
[#6]: https://github.com/soneylegal/artex-devsecops/issues/6
[#7]: https://github.com/soneylegal/artex-devsecops/issues/7
[#8]: https://github.com/soneylegal/artex-devsecops/issues/8
[#9]: https://github.com/soneylegal/artex-devsecops/issues/9
[#10]: https://github.com/soneylegal/artex-devsecops/issues/10
[#11]: https://github.com/soneylegal/artex-devsecops/issues/11
[#12]: https://github.com/soneylegal/artex-devsecops/issues/12
[#13]: https://github.com/soneylegal/artex-devsecops/issues/13
[#14]: https://github.com/soneylegal/artex-devsecops/issues/14
[#15]: https://github.com/soneylegal/artex-devsecops/issues/15
[#16]: https://github.com/soneylegal/artex-devsecops/issues/16
[#17]: https://github.com/soneylegal/artex-devsecops/issues/17
[#18]: https://github.com/soneylegal/artex-devsecops/issues/18
[#19]: https://github.com/soneylegal/artex-devsecops/issues/19
[#20]: https://github.com/soneylegal/artex-devsecops/issues/20
[#21]: https://github.com/soneylegal/artex-devsecops/issues/21
[#22]: https://github.com/soneylegal/artex-devsecops/issues/22
[#23]: https://github.com/soneylegal/artex-devsecops/issues/23
[#24]: https://github.com/soneylegal/artex-devsecops/issues/24
[#25]: https://github.com/soneylegal/artex-devsecops/issues/25

---

## 11. Metodologia e histórico

### 11.1 Como a auditoria foi feita

- **Repositórios:** leitura estática de código, documentação, configuração, git history/tags e skills dos dois ARTEX; não houve exploração ativa de alvos.
- **Escopo temporal:** o BaaRai foi auditado em `b4449376` (21/12/2026); a base do lab em `f9642c1` (07/10/2026). Os números mudam com o tempo; toda revisão de gate deve atualizar a linha de base.
- **Fontes externas:** documentos oficiais, papers, repositórios e páginas de fornecedores consultados e verificados em 21/12/2026. Alegações de fornecedores foram tratadas como tal; números de benchmark vêm das publicações citadas.
- **Limitações:** a auditoria não mede desempenho real do agente nem valida o BaaRai em produção. As estimativas de esforço são relativas e serão refinadas nas issues.

### 11.2 Histórico do documento

| Versão | Data | Mudança |
|---|---|---|
| 0.1.0 | 2026-12-21 | Criação: tese, estado atual, pesquisa, arquitetura alvo, gates, backlog e matriz de capacidades |
| 0.2.0 | 2026-12-22 | ADR-0001 aceito após spike 0001 (BaaRai v0.7.2 pinado); Fase 1 atualizada para integração/validação com condições e achados do spike |
| 0.2.1 | 2026-12-23 | Fase 2 atualizada: #17 entregue (fingerprint/dedup/baseline/reteste/lifecycle e SARIF v2 canônico); #18 entregue (notificações e sync GitHub/GitLab Issues); #19 entregue (benchmark golden Harborline em CI); #20 entregue (observabilidade/custo) |
| 0.3.0 | 2026-12-24 | Fase 2 concluída (#21 entregue) e **G2 — DevSecOps MVP aceito** ([registro](gates/G2-devsecops-mvp.md)); Fase 3 (G3, #22–#24) desbloqueada |
| 0.4.0 | 2026-12-24 | Fase 3 atualizada: #22 entregue (contexto source-aware: diff/OpenAPI/SBOM, priorização/cobertura e contexto mínimo LLM sem código-fonte) |
| 0.5.0 | 2026-12-24 | Fase 3 atualizada: #23 entregue (taxonomia ASVS/WSTG/CWE/CVSS/EPSS/KEV, risco aceito com compensação e reabertura automática, prova/remediação em relatório/SARIF) |
| 0.6.0 | 2026-12-24 | Fase 3 concluída: #24 entregue (skills web/API próprias, prompts versionados, avaliação Harborline por skill/prompt/modelo, prompt injection e gate de regressão; G3 pronto para avaliação) |
| 0.7.0 | 2026-12-24 | **G3 — Diferenciação aceito** ([registro](gates/G3-diferenciacao.md)): Fase 3 validada em `main` `2ec4449` (287 testes, CI 4/4, workflow_dispatch 5/5, benchmark 3 repetições); riscos/gaps registrados; Fase 4/#25 sob demanda |
| 0.7.1 | 2026-12-24 | Registra **proposta** de produção supervisionada ([ADR-0022](adr/0022-producao-supervisionada.md), [rascunho G4](gates/G4-producao-supervisionada.md)) para alvo candidato `https://example.test/`; status PROPOSTO, produção segue não autorizada até validação/aceite |
| 0.7.2 | 2026-12-24 | **G4 — Produção supervisionada aceito** ([registro](gates/G4-producao-supervisionada.md)) como piloto único read-only `GET /` (modo `root`, 10 min, 1 req/s, sem WAF/monitoramento aceito) em produção `https://example.test/`; demais produção/#25 seguem não autorizados |
| 0.7.3 | 2026-12-24 | Piloto G4 executado: `GET /` concluiu HTTP 200/0 findings (`scn-c4d9cca7099d2541`), token revogado e stack parado; registrar resultado no [G4](gates/G4-producao-supervisionada.md) e nota de caminho absoluto do runner em `docs/engine.md` |
| 0.7.4 | 2026-12-24 | Adiciona modo `discover` read-only same-origin ([ADR-0023](adr/0023-discover-read-only.md), [design](design/discovery-read-only.md)): escopo por origem + deny-list/limites sem lista explícita de rotas; seeds/links/robots/sitemap/redirect, formulários não submetidos, sem login/LLM/força bruta/mutações |
| 0.7.5 | 2026-12-24 | Adiciona perfis de engagement ([ADR-0024](adr/0024-engagement-profiles.md), [design](design/engagement-profiles.md)) e `scripts/engagement_cli.py`: manifesto curto gera política assinada/chaves/`approval-rules.json`, autoaprovação HTTP read-only e deny-list; staging 30d/produção 10m; aprovação humana só para mutações/risco alto |
| 0.7.7 | 2026-12-24 | Engagement aceita `extra_domains` (até 10 hosts, ex.: API do SPA no mesmo escopo) e inclui todos os targets na política assinada |
| 0.7.8 | 2026-12-25 | Worker customizado com Node 22 + Playwright CLI + Chromium ([ADR-0025](adr/0025-browser-worker.md), [design](design/browser-worker.md)), proxy via `PLAYWRIGHT_MCP_PROXY_SERVER`, sandbox/read-only preservados, `playwright-cli` como validação e smoke `browser=playwright`; SPA/rotas autenticadas validadas no hmg |
| 0.7.6 | 2026-12-24 | `engagement_cli.py run` em comando único: gera/assina, instala `trusted_keys.json`/`approval-rules.json` no `control` local via `docker cp`, valida e executa discover/scan; `control` lê chaves padrão `/app/control/trusted_keys.json` e recarrega regras em quente sem recriar container |

---

## Apêndice A — Matriz de capacidades

Auditoria pontual em 21/12/2026: BaaRai/ARTEX @ `b4449376` x nosso lab (`f9642c1` + gateway/alvo próprios).

| Camada | BaaRai/ARTEX (Dez/2026) | Nosso lab hoje | Leitura para o roadmap |
|---|---|---|---|
| Isolamento de execução | `artex-runner` (Docker/K8s), um worker por tarefa, não-root, rootfs read-only, caps dropadas, limites; `ARTEX_SANDBOX=required` por padrão | Ferramentas rodam no container do ARTEX; rede isolada, sem sandbox por tarefa | P0 — [#5] |
| Egress e escopo | Proxy por tarefa, default-deny, escopo aprovado, DNS pinning, bloqueio de private/metadata, auditoria; target gate/pins | Allowlist global de 9 domínios + rede do lab; sem identidade ou política por tarefa | P0 — [#6], [#7] |
| Aprovações e guardrails | Regras string/regex/argv-prefix, deny/ask embutidos, risk judge, leases, Turbo (opt-in), budgets, noise governor, untrusted-output boundary | Guard/Intercept antigo; sem target gate, argv-prefix, budgets, noise governor ou boundary novo | P0 — [#10] e [#11] (política determinística/aprovações/kill switch e budgets/limites entregues); budget nativo por intenção/UI em [#20]/[#21] |
| Evidência e tráfego | Findings verificados (força de prova, quotes, contra-evidência), replay, reteste, HAR, rewrite, retenção, verificador offline | Traffic proxy, findings e reports antigos; sem verificação forte, retenção ou verificador | P0 — [#12] entregue no control plane (ledger de evidências/bundle/verificador offline); retenção/purge e backup/restore em [#13] entregues; P1 — [#15], [#17] |
| Identidade e segredos | Users/sessions revogáveis, setup token, rate limit, senha mínima, JWT HS256, segredos AES-256-GCM e rotação; **sem RBAC/SSO no upstream** | Senha admin única + JWT; sem setup token, revogação, rate limit, ciframento ou auditoria | P0 — [#8], [#9], [#10] entregues no plano de controle; SSO/MFA em #25 |
| LLM e custo | Perfis, rotação multi-LLM por intent, failover (inclui recusa de safety), Ollama/Bedrock/Responses, preço/uso, OTel LLM | Gateway próprio isola chave, faz SSE e loga uso; sem perfis, redaction ou rotação; budgets/limites por tarefa/projeto entregues no control plane (#11) | P1 — [#20], [#21] (consolidação/roteamento/preços) |
| Agentes, tools e skills | Catálogo ampliado (rede, cobertura, hipóteses, credenciais, shell, wire, tráfego, ingestão, Ghidra); 18 skills | 3 skills e catálogo antigo; Playwright/Chromium e Harborline | P1/P2 — seletivo em [#22], [#24]; não copiar Android/Ghidra agora |
| Cobertura, reteste e benchmark | Coverage ledger/frontier, waivers, retester, scripts XBOW/Drost, archives | Coverage map antigo e retester; sem benchmark automatizado | P1 — [#17], [#19] |
| Integrações | 8 canais de saída, chat bridge Telegram, MCP client/server/containers, extensão de browser, shared browser, proxy pool | 6 canais antigos, MCP, browser MCP embutido | Mínimo: webhook/Slack/Teams + Issues — [#18]; resto parqueado em [#25] |
| Deploy e operação | GHCR multi-arch, 10 overlays, Helm/K8s, systemd, backup/restore, rotação, CI/release/SBOM | Compose local + perfil Elastic, build pinado, README; backup cifrado/restore drill/retensão [#13] entregues no plano de controle; sem GHCR/Helm/SBOM | CI [#4]; backup [#13] entregue; imagem/Helm depois |
| Observabilidade | OTel LLM opt-in, `/api/ready`, logs persistidos, ledger de tokens; sem Prometheus | Logs de gateway/Docker; sem OTel ou métricas | P1 — [#20] |
| Workflow DevSecOps | Templates/categorias/relações, API REST, reteste; **sem** SARIF, CI, Jira, schedule, dedup, Prometheus, SSO/RBAC | Nada de CI; Harborline manual | Nossa principal oportunidade — [#14]–[#19], [#22], [#23] |
| Itens opcionais/experimentais | JEPA, Dreamer, RSI, Ghidra, Android/ADB/REA, K8s/Helm, tamper hooks, SOCKS5/UDP, shared browser, proxy pool | Não existem | Parks em [#25]; não priorizar sem demanda recorrente/ADR (G3 aceito em 2026-12-24) |

