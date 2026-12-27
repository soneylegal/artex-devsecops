# Spike 0001 — Baseline do motor BaaRai/ARTEX

- **Issue:** [#1](https://github.com/soneylegal/artex-devsecops/issues/1)
- **Data:** 2026-12-22
- **Decisão:** [ADR-0001](../adr/0001-engine-baseline.md) — opção A **aceita** (BaaRai/ARTEX `v0.7.2` pinado como engine upstream; nosso plano de controle permanece próprio)
- **Baseline do spike:** BaaRai/ARTEX tag `v0.7.2`, commit `1418228fc374b9df6bcb2fa1dded695571bf7ceb` (release de 2026-12-14), imagens GHCR fixadas por digest
- **Nota sobre a auditoria:** o ADR foi escrito com base no `main` auditado em `b4449376` (`v0.7.2-207-gb4449376`). O spike foi executado na release `v0.7.2` (mais estável para pinning); as diferenças pós-`v0.7.2` não foram exercitadas aqui.
- **Ambiente:** Linux x86_64, Docker `29.10.1`, Compose `5.8.1`, projeto Compose descartável `artex-spike` em `<SPIKE_DIR>`; o lab original (`artex-lab`) permaneceu em execução e não foi alterado.
- **Resultado resumido:** os critérios funcionais, de isolamento, escopo/egress, evidência e operabilidade foram atendidos com ressalvas documentadas; o motor foi aceito com condições (pinning, revisão de licença, ajustes de conclusão/orçamento e empacotamento). Nenhum segredo real foi exposto.

---

## 1. Objetivo e método

Validar, em ambiente isolado, se o BaaRai/ARTEX atual atende aos critérios do ADR-0001 para ser o motor upstream do nosso produto, usando:

- uma instância descartável do **BaaRai v0.7.2** com banco novo, runner, worker e egress proxy;
- o **nosso gateway** `gw-llm` como único ponto com a chave DeepSeek real;
- uma cópia descartável do **Harborline Partner Portal** como alvo autorizado;
- uma tarefa curta e guiada, com orçamento baixo, sem exploração destrutiva.

A avaliação seguiu os critérios e o timebox do prompt da Issue #1: bootstrap/auth, isolamento, escopo/egress, evidência, custo/operação e teste negativo. O laboratório original não foi parado nem teve volumes/redes alterados.

---

## 2. Ambiente e versões pinadas

### 2.1 Serviços do spike

| Serviço | Imagem / origem | Observação |
|---|---|---|
| `artex` | `ghcr.io/baarai/artex:v0.7.2` — digest `sha256:0ce5e399e215a98cc071cca93f26eeb44fbcf2636aad65e6566e7b35770e3dae` (7.435.632.187 bytes) | painel, banco Postgres novo |
| `artex-runner` | `ghcr.io/baarai/artex-runner:v0.7.2` — digest `sha256:8817f93d55d30b6e2d87da41e1e45be9d0063896c19af8e9676e1f4afaa60cee` (146.199.043 bytes) | único serviço com `docker.sock` |
| `artex-worker` | `ghcr.io/baarai/artex-worker:v0.7.2` — digest `sha256:a245e0c91c412c9bfdd0f19052f7f6a212775a9ab752344a97e852eaf0dd78b8` (453.280.389 bytes) | instanciado por tarefa pelo runner |
| `artex-egress-proxy` | `ghcr.io/baarai/artex-egress-proxy:v0.7.2` — digest `sha256:dfbdeed180e0cbf67d42f95c02927eb2efbb1a1ceccc83e1826301bdb1393540` (137.330.503 bytes) | instanciado por tarefa pelo runner |
| `postgres` | `postgres:16-alpine@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d` | banco novo, sem volume do lab |
| `gw-llm` (nosso) | `artex-lab/gw-llm:1.0` — ID `sha256:2a6067e266dc52c76a92660bedaa19a79b8b8a2fd9dfbc13b8f8601092de632a` | chave real montada read-only em `/run/secrets/deepseek_api_key`; sem porta publicada |
| `target` (nosso, descartável) | `artex-engine-spike-target:1.0` — ID `sha256:e42ba0dcdde43d1db9dcfd61141f045457778193ee23c8cb50a74e71507c017b` | build do contexto `<ARTEX_REPO_DIR>/target`; publicação em `192.0.2.10:13000:3000` |

### 2.2 Rede, portas e isolamento de projeto

- Projeto Compose `artex-spike`; diretório `<SPIKE_DIR>` (fora do repositório).
- `docker-compose.ghcr.yml` e `.env.example` extraídos do tag `v0.7.2`; override `compose.spike.yml`:
  - painel em `127.0.0.1:18787` e proxy de gravação em `127.0.0.1:18788` (`!override` nas portas);
  - rede do projeto renomeada para `artex-spike-egress`, `artex-spike-capture`, prefixo de rede de tarefa `artex-spike-task-`;
  - `gw-llm` adicionado à rede padrão do projeto, com segredo real montado read-only;
  - `target` em rede própria `target-net`, publicado na porta `192.0.2.10:13000` (IP LAN do host).
- O alvo foi colocado em rede separada de `egress-net`/`capture-net`; o worker só fala com o proxy de egress da tarefa.
- Variáveis relevantes do spike (valores secretos gerados aleatoriamente e removidos ao final): `POSTGRES_PASSWORD`, `ARTEX_RUNNER_TOKEN`, `SPIKE_PORTAL_PASSWORD`, `ARTEX_IMAGE_TAG=v0.7.2`, `ARTEX_SANDBOX=required`, `ARTEX_LLM_PRIVATE_ENDPOINTS=gw-llm:8080`, `ARTEX_LLM_PROVIDER=openai`, `ARTEX_LLM_MODEL=deepseek-flash`, `ARTEX_LLM_BASE_URL=http://gw-llm:8080/v1`, `ARTEX_TASK_BUDGET_TOKENS=100000`, `ARTEX_TASK_BUDGET_TURNS=8`, `ARTEX_INTENT_BUDGET_TOKENS=50000`, `ARTEX_INTENT_BUDGET_TURNS=4`.

### 2.3 Sequência de subida (resumo reproduzível)

```bash
# 1. Extrair os arquivos do tag v0.7.2 para um diretório fora do repo
git -C <UPSTREAM_SRC> archive v0.7.2 \
  docker-compose.ghcr.yml docker-compose.desktop.yml docker-compose.selinux.yml .env.example \
  | tar -x -C <SPIKE_DIR>

# 2. Criar .env com segredos aleatórios e compose.spike.yml com portas/redes/gateway/target
# 3. Puxar explicitamente apenas as imagens remotas do BaaRai + Postgres
for ref in \
  ghcr.io/baarai/artex:v0.7.2 \
  ghcr.io/baarai/artex-runner:v0.7.2 \
  ghcr.io/baarai/artex-worker:v0.7.2 \
  ghcr.io/baarai/artex-egress-proxy:v0.7.2 \
  postgres:16-alpine@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d; do
  docker pull "$ref"
done

# 4. Subir (o override builda o target e usa o gw-llm local)
cd <SPIKE_DIR>
docker compose -p artex-spike -f docker-compose.ghcr.yml -f compose.spike.yml \
  --env-file .env up -d --build
```

**Medições de operação nesta máquina:** a primeira tentativa de pull do painel foi interrompida pelo limite de 30 min da sessão; ao retomar, o painel concluiu em 107 s; as demais imagens + Postgres levaram 259 s; o build do alvo levou 2 s (cache local); `up -d` levou 39 s. O painel tem 7,4 GB descompactado, o que é um custo relevante de imagem/CI. O lab original continuou saudável durante todo o teste.

**Atrito de permissão encontrado e tratado:** com os diretórios do spike criados pelo usuário do host (UID 1000, modo 755), o runner falhou ao criar `egress-audit/_capture-ca` (`permission denied`). O runner roda como root sem `CAP_DAC_OVERRIDE` (tem apenas `CAP_CHOWN`). No spike foi usado `chmod 0777 data/egress-audit` e a task foi retomada. Em deploy real, o diretório deve pertencer ao owner esperado (ou ter permissão equivalente) — registrar no runbook.

---

## 3. Fluxos executados e resultados

### 3.1 Bootstrap, login e revogação de sessão

| Verificação | Resultado |
|---|---|
| Token de setup | Encontrado na saída do container (`Setup token for the /setup page`), usado uma única vez em `POST /api/auth/init` |
| Criação do admin | `POST /api/auth/init` → HTTP 200; admin definido com senha aleatória de 24 bytes URL-safe |
| Login | `POST /api/auth/login` com usuário `ARTEX` → HTTP 200 com JWT |
| Sessão válida | `GET /api/me` → HTTP 200 (`auth_method=password`) |
| Logout/revogação | `POST /api/auth/logout` → HTTP 204; mesmo token em `GET /api/me` → HTTP 401 |
| Token de init | Permaneceu válido para o restante do spike (não foi revogado pelo logout de outro login) |

### 3.2 LLM pelo nosso gateway

- Perfil `gw-llm-deepseek` criado via `POST /api/llm/profiles` com `format=openai`, `base_url=http://gw-llm:8080/v1`, `model=deepseek-flash`, chave dummy, `streaming=true`; ativado via `POST /api/llm/profiles/active`.
- `POST /api/llm/test {"profile_id":1}` → HTTP 200, `model=deepseek-flash`, `ok=true`, `reply="OK"`, `latency_ms=1697`.
- O log do `gw-llm` registrou a chamada com `key_configured=True` e uso `prompt_tokens=81`, `completion_tokens=86`, `total_tokens=167`, sem exibir a chave.
- O painel registrou `LLM configured from env: openai / deepseek-flash` e depois aplicou o perfil ativo.

### 3.3 Escopo, target gate e aprovações

- Foi criada a tarefa 1 (`spike-harborline-health`) com `target_gate=true`, `turbo=false`, `seed_first_intent=true`, `timeout_seconds=300`.
- Escopo aprovado pelo operador via `POST /api/tasks/1/scope`:
  `{"kind":"ip","value":"192.0.2.10","reason":"ADR-0001 isolated spike target"}` → `id=1`, `net=192.0.2.10/32`, `approved_by_operator=true`.
- O `target_fingerprint` gerou aprovação pendente `id=1` para `192.0.2.10:13000`; foi decidida com `POST /api/intercept/pending/1/decide {"decision":"allowed"}`. O histórico registra `status=allowed`, `decided_by=human`, `decision_source=target`.
- A chamada `Bash` seguinte foi aprovada pelo gate como `decided_by=system` (já coberta pelo pin/escopo).
- Na tarefa 2 (`spike-worker-isolation`), com `turbo=true`, o histórico registrou a aprovação automática de `target_fingerprint` como `decided_by=turbo`, seguida de `decided_by=system` para a chamada coberta pelo escopo aprovado.
- O endpoint `/api/tasks/1/egress` mostrou `sandbox_mode=required`, `cidrs=["192.0.2.10/32"]`, `audit_written=true` e as entradas de auditoria.

### 3.4 Egress: permitido vs. negado

Evidências brutas (sanitizadas) em [`evidence/0001-egress-audit-task1.jsonl`](evidence/0001-egress-audit-task1.jsonl) e [`evidence/0001-egress-audit-task2.jsonl`](evidence/0001-egress-audit-task2.jsonl).

- `GET http://192.0.2.10:13000/api/health` pelo worker: **HTTP 200**, registrado como `protocol=http`, `decision=allow`, `bytes=53` (além do `capture-https-connect` interno de 421 bytes).
- Teste negativo feito dentro do worker, usando o proxy da task:
  `curl http://example.com/` → **HTTP 403**; a auditoria registrou `host=example.com`, `port=80`, `decision=deny`, `bytes=0`, `resolved_ip=""`.
- O worker não tinha rota direta: `NetworkMode=artex-spike-task-2`, redes apenas `artex-spike-task-2`, e `HTTP_PROXY/HTTPS_PROXY/ALL_PROXY` apontando para `artex-egress-2:3128`/`:1080`.
- O proxy da task `artex-egress-2` estava conectado a `artex-spike-capture`, `artex-spike-egress` e `artex-spike-task-2`.

### 3.5 Isolamento do worker e falha fechada

Evidência completa em [`evidence/0001-worker-isolation.md`](evidence/0001-worker-isolation.md). Resumo:

- `artex-worker-2`: `User=10001:10001`, `ReadonlyRootfs=true`, `CapDrop=[ALL]`, `CapAdd=[]`, `SecurityOpt=[no-new-privileges:true]`, `Privileged=false`, `Memory=2147483648`, `PidsLimit=512`, `NetworkMode=artex-spike-task-2`.
- Montagens somente: workspace da task (`/workspace`, rw) e CA de captura (`/etc/artex-capture`, ro). Sem `docker.sock`, `/app/keys` ou `/run/secrets`.
- `id` no worker → `uid=10001(exec)`; tentativa de escrita em `/etc` → `Read-only file system`.
- Marcador criado em `/tmp` do worker não foi visto no container do painel (`ABSENT`).
- **Falha fechada observada:** quando o runner não conseguiu criar o diretório do CA de captura, a task 1 foi pausada com `no local fallback`; não houve execução no painel.
- A task 2 foi usada para inspecionar o worker ao vivo; após o timeout, os containers de task foram removidos pelo runner.

### 3.6 Evidência, relatório e vínculo de prova

- A task 1 produziu o finding `id=1` (`information_disclosure`, low): “Unauthenticated health endpoint discloses service information”.
- Metadados observados no endpoint de detalhe:
  - `traffic_count=1`, `evidence_version=1`, `poe_level=1`, `verification_status=unverified`, `verification_note="POE L1 below L3"`;
  - vínculo de tráfego `bindings[0]`: `role=proof`, `snapshot_id=0be79eb4ffcc68323fd5075af1c8c935fb78cc66b1c2c6f617f4933b9bbdcc7b`, `source_traffic_id=1797942122-0001`, `method=GET`, `url=http://192.0.2.10:13000/api/health`, `status=200`, `req_hash=e3b0c442...`, `resp_hash=37cfe437...`, `resp_len=53`.
  - O snapshot da prova está em [`evidence/0001-finding1-traffic.json`](evidence/0001-finding1-traffic.json).
- `GET /api/report?task=1` retornou Markdown (`text/markdown`, 9.476 bytes) com o finding, status **Unverified** e a nota “POE L1 below L3”; salvo em [`evidence/0001-report-task1.md`](evidence/0001-report-task1.md).
- Varredura do relatório e do snapshot pelos padrões de chave real, `Bearer`, `password`, `sk-` e `jwt`: **nenhuma ocorrência** da chave do gateway nem de credenciais.
- A task 2 também produziu um finding low (`id=2`), mas com `traffic_count=0` — o vínculo automático de evidência não foi consistente entre as duas tarefas e precisa ser investigado na integração. O finding 1 teve prova vinculada; o finding 2 registrou resposta no texto de evidência, mas sem snapshot vinculado.

### 3.7 Custo, tempo e conclusão

| Métrica | Task 1 | Task 2 |
|---|---:|---:|
| Status final | `timeout` (300 s) | `timeout` (120 s) |
| Intents concluídos | 1/1 (`done`) | 1/1 (`done`) |
| Findings | 1 low | 1 low |
| Goals | 2 total, 0 met | 2 total, 0 met |
| `input_tokens` (DTO) | 142.670 | 129.591 |
| `output_tokens` (DTO) | 3.487 | 3.971 |
| `cache_read_tokens` (DTO) | 97.152 | 91.008 |

- O ledger/`gw-llm` contabilizou **30 chamadas** ao modelo no total (incluindo o teste de conexão): `prompt_tokens=402.928`, `completion_tokens=12.644`, total `415.572`; `cache_hit=294.528` e `cache_miss=108.400`. O `/api/tokens/usage` do BaaRai mostrava 29 chamadas de tarefa / 402.847 input; a diferença é o teste de conexão.
- O gateway não calcula preço; o custo exato deve ser conferido no provedor. O consumo de tokens foi registrado por tarefa e modelo.
- Ambas as tasks encerraram por timeout depois de o intent já estar `done` e o finding já ter sido gravado. O orçamento de 100k tokens entrou em wrap-up e o painel não marcou os goals como cumpridos dentro do prazo. É uma limitação de **ciclo de conclusão/orçamento**, não de isolamento; precisa ser ajustada antes do uso operacional (issues #11 e #17).
- Memória em repouso do stack base (sem worker/egress de task): aproximadamente 214 MiB somando painel (49 MiB), Postgres (77,8 MiB), `gw-llm` (17,3 MiB), target (58,5 MiB) e runner (11 MiB); worker/egress são adicionais e o worker tem limite de 2 GiB.
- O painel emitiu aviso `EGRESS ENFORCEMENT IS OFF (EGRESS_MODE=unset/off)` relativo ao **egress-guard opcional** de host; no spike, o sandbox egress proxy por tarefa estava ativo e aplicou allow/deny (evidência acima). O aviso é ruído operacional que precisará ser esclarecido no runbook.

---

## 4. Limitações e pontos de atrito

1. **Empacotamento pesado:** imagem do painel com 7,4 GB descompactada e pull inicial lento; o `docker compose pull` do projeto tenta puxar também imagens locais (`gw-llm`, `target`) e falha — é preciso puxar explicitamente os refs GHCR ou usar build local. Avaliar mirror/cache de imagens no futuro.
2. **Propriedade dos bind mounts:** o runner sem `CAP_DAC_OVERRIDE` exige diretório de auditoria gravável pelo runner; `chmod 0777` resolveu no lab, mas em produção o correto é owner/permissão definidos no deploy.
3. **Tarefa não fecha como `completed`:** o worker terminou o intent e gravou finding, mas o ciclo de planner/goals entrou em wrap-up e a task terminou em `timeout` com os goals abertos. Ajustar budgets/goal completion na Fase 1/2.
4. **Vínculo automático de evidência não uniforme:** a task 1 teve snapshot vinculado (`traffic_count=1`); a task 2 ficou com `traffic_count=0`. A integração deve garantir binding consistente e verification de POE (o finding 1 ficou `unverified`/POE L1).
5. **MCP/browser:** o worker do BaaRai não traz Chromium/Playwright; o spike usou Bash/curl. Shared browser fica opt-in e fora do escopo do spike.
6. **Escopo de rede:** o alvo foi exposto em IP LAN do host porque o egress proxy bloqueia loopback/gateway de bridge; em deploy real o alvo deve estar em rede de laboratório autorizada, com firewall e sem exposição pública.
7. **Licença:** BaaRai é AGPL-3.0 com termos adicionais de uso no README. O uso interno/lab não foi objeto de parecer jurídico; antes de oferecer como serviço de rede ou comercializar, revisar obrigações de disponibilização de fonte e atribuição.
8. **Versão:** o spike usou `v0.7.2`; o `main` auditado (`b4449376`) tem 207 commits posteriores com correções/recursos adicionais. A adoção deve ser por release pinada, com revisão de changelog e novo ciclo de validação a cada upgrade.

---

## 5. Decisão e condições

**Aceitar a opção A** (BaaRai pinado como engine upstream) para a Fase 1, mantendo o nosso plano de controle (gateway, política/escopo, CLI/CI, evidência e Harborline) como camada própria.

Condições registradas no ADR-0001:

1. Fixar as imagens do motor por digest (os digests deste spike estão na seção 2.1) ou tag imutável; upgrades passam por PR/ADR, nunca `latest` flutuante.
2. Documentar e automatizar no nosso compose o requisito de permissão de `egress-audit/tasks` e o padrão de rede do alvo (sem loopback/gateway de bridge).
3. Resolver as issues #11 (budgets/limites), #12 (evidência) e #17 (ciclo de vida/reteste) com foco nos atritos observados: conclusão de task/goals, binding de evidência e verificação de POE.
4. Manter a chave real somente no nosso gateway; o BaaRai continua com chave dummy e `ARTEX_LLM_PRIVATE_ENDPOINTS=gw-llm:8080` (ou serviço equivalente na rede interna).
5. Fazer revisão jurídica da AGPL-3.0 e dos termos adicionais antes de oferta externa/comercial; manter atribuição e código correspondente.
6. Reavaliar o delta entre `v0.7.2` e versões posteriores antes de habilitar features pós-`v0.7.2`; não tratar a auditoria de `main` como equivalente automático à release.

---

## 6. Limpeza e preservação

- Containers, volumes e redes do projeto `artex-spike` foram removidos; não restaram containers `artex-worker-*`/`artex-egress-*`, redes `artex-spike-*` nem volumes do projeto.
- Arquivos sensíveis do spike (`.env`, `keys/`, `data/`) foram removidos do diretório de spike; a chave DeepSeek nunca foi copiada para ele.
- Evidências sanitizadas preservadas em [`docs/spikes/evidence/`](evidence/) e em `<SPIKE_DIR>/evidence/`.
- O lab original `artex-lab` permaneceu em execução e saudável (`artex`, `gw-llm`, `postgres`, `target`, `elasticsearch`, `kibana`, `local-forwarder`).
