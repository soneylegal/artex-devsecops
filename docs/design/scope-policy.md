# Política de escopo como código (`.artex-scope.yaml`)

| Campo | Valor |
|---|---|
| Status | Especificação ativa (v1) |
| Data | 2026-12-22 |
| Relacionados | [ADR-0002](../adr/0002-scope-policy.md), [`schemas/artex-scope.schema.json`](../../schemas/artex-scope.schema.json), [Issue #3](https://github.com/soneylegal/artex-devsecops/issues/3), [Issue #6](https://github.com/soneylegal/artex-devsecops/issues/6) |

Este documento define o contrato único de escopo autorizado para tarefas do ARTEX + Harborline. A política é um arquivo YAML versionado, validado por JSON Schema, normalizado de forma determinística e assinado com Ed25519. **Default deny** e **deny prevalece sobre allow** são invariantes do contrato.

Exemplos:
- [`examples/scope-harborline.yaml`](../../examples/scope-harborline.yaml)
- [`examples/scope-fictional-web.yaml`](../../examples/scope-fictional-web.yaml)

Os exemplos são documentos estruturais **não assinados**; para executar, o operador gera uma versão assinada com uma chave privada que nunca é versionada.

## 1. Estrutura do documento

```yaml
apiVersion: artex.security/v1
kind: ScopePolicy
metadata:
  name: harborline-lab-spike
  project: artex-harborline-lab
  owner: security-engineering
  ticket: LAB-0001
  validFrom: "2026-12-22T00:00:00Z"
  expiresAt: "2026-12-31T23:59:59Z"
spec:
  defaultAction: deny
  targets: [...]
  deny: [...]
  window: {start: "...", end: "..."}
  limits:
    requestsPerSecond: 5
    maxConcurrent: 2
    maxRequestBodyBytes: 65536
    budgets: {tokens: 100000, turns: 8, costUsd: 1.0, wallClockSeconds: 300}
  credentials: [{name: demo-user, ref: "secret://lab/demo-user"}]
  forbiddenActions: [destructive_write, denial_of_service]
  approvers: [soneylegal]
  redirects: {maxHops: 3, revalidate: true}
approval: {...}  # bloco opcional no arquivo; obrigatório no carregamento assinado
```

### 1.1 Metadata

| Campo | Regra |
|---|---|
| `name` | slug `^[a-z0-9][a-z0-9._-]{0,63}$` |
| `project`, `owner`, `ticket` | texto não vazio; rastreabilidade operacional |
| `description` | opcional, até 1024 caracteres |
| `validFrom`, `expiresAt` | RFC3339 com timezone, em UTC normalizado; `validFrom < expiresAt` |

A janela de execução (`spec.window`) precisa estar contida em `[validFrom, expiresAt]`; o verificador recusa política fora da validade ou fora da janela.

### 1.2 Targets (allowlist explícita)

Cada item de `spec.targets` exige `id`, `type`, `value` e `ports`:

| `type` | `value` | Observações |
|---|---|---|
| `ip` | IPv4 ou IPv6 | normalizado; IPv4 mapeado (`::ffff:a.b.c.d`) vira IPv4 |
| `cidr` | rede CIDR canônica | bits de host são rejeitados (`strict=True`) |
| `domain` | hostname IDNA/ASCII | minúsculo, sem ponto final; unicode é convertido para punycode |
| `wildcard_domain` | `*.example.test` | casa apenas subdomínios (não o apex) |

Campos opcionais: `paths` (exato ou `/*` como prefixo) e `methods` (método HTTP em maiúsculas). Quando `paths` é declarado, `methods` é obrigatório. Se `paths`/`methods` existirem, a avaliação exige que path/método sejam fornecidos; não há fallback silencioso para “qualquer path/método”.

### 1.3 Deny

Cada item de `spec.deny` tem `type` (`ip`, `cidr`, `domain`, `wildcard_domain`, `domain_suffix`, `path` ou `port`) e `value`. Campos opcionais `ports`, `paths`, `methods`, `id` e `reason` restringem o escopo da regra. Regras de deny são avaliadas **antes** de qualquer allow e vencem sempre, mesmo que o host/porta/path/método esteja em um target.

`domain_suffix` casa o domínio e seus subdomínios em fronteira de rótulo (`example.test` e `a.example.test`, mas não `badexample.test`).

### 1.4 Limites, credenciais e ações proibidas

- `limits`: rate (`requestsPerSecond`), concorrência, tamanho máximo de corpo e budgets de tokens/turnos/custo/tempo.
- `credentials`: somente referências (`vault://`, `env://`, `secret://`); segredo inline é rejeitado.
- `forbiddenActions`: enum de ações que exigem bloqueio/aprovação fora do egress (`destructive_write`, `denial_of_service`, `persistence`, `lateral_movement`, `data_exfiltration`, `credential_harvesting`, `evasion`).
- `redirects`: `revalidate` deve ser `true`; `maxHops` entre 0 e 10. Cada salto é reavaliado contra a política.
- `approvers`: ao menos um; a aprovação assinada registra `approvedBy` e `keyId` fora da lista de campos não assinados.

## 2. Normalização e semântica de conflitos

A normalização é executada antes do cálculo do digest:

- hostnames: NFC, trim, minúsculas, ponto final removido, IDNA/UTS46 para ASCII; wildcard só como prefixo `*.`; IP literal em campo de domínio é rejeitado;
- IPs/CIDRs: `ipaddress` canônico; IPv4 mapeado normalizado para IPv4; CIDR exige endereço de rede;
- métodos: maiúsculos, ordenados; paths: NFC, exigem `/`, sem query/fragment/`..`/controles/barra invertida; `/*` só no final;
- listas de portas/métodos/paths/approvers/forbiddenActions/credentials/deny/targets são ordenadas para um digest estável;
- timestamps são normalizados para UTC (`Z`).

**Resolução de endereços e bloqueios duros:** a avaliação de política bloqueia sempre loopback, link-local, metadata conhecidos, multicast, `0.0.0.0/8`, `100.64.0.0/10`, faixas reservadas e formulários NAT64/6to4/IPv4 mapeados que embutam esses endereços. Redes privadas RFC1918/ULA não são liberadas por padrão; só passam se um target explícito as cobrir. Resolver nomes e aplicar a política ao(s) IP(s) resolvido(s) com DNS pinning é responsabilidade do ponto de enforcement de rede (#6).

## 3. Digest canônico e assinatura Ed25519

1. O carregador valida o JSON Schema, normaliza o documento e remove o bloco `approval`.
2. `canonical_json` serializa o corpo normalizado com chaves ordenadas, sem espaços, UTF-8 (NFC) e rejeitando `NaN`/`Infinity`. O digest é `sha256(canonical_json)` no formato `sha256:<64 hex>`.
3. O bloco `approval` assinado contém:
   - `approvedBy`, `approvedAt` (UTC RFC3339), `digest`;
   - `signature`: `{algorithm: ed25519, keyId, value}` (base64 de 64 bytes).
4. A mensagem assinada é `canonical_json({"approval": approval_sem_value, "policy": corpo_normalizado})`, onde `approval_sem_value` contém `approvedBy`, `approvedAt`, `digest`, `algorithm` e `keyId`. Alterar qualquer campo do corpo, do digest ou dos metadados de aprovação invalida a verificação.
5. As chaves públicas confiáveis são fornecidas ao verificador em um mapa `keyId -> Ed25519PublicKey`, fora do documento. Chave privada nunca é versionada; rotação é feita adicionando um novo `keyId`. `keyId` desconhecido, assinatura inválida, digest divergente ou `approval` ausente (quando exigido) causam falha fechada.

**Gestão de chaves:** para o laboratório, a chave privada de aprovação fica em arquivo/segredo fora do repositório (ex.: cofre), com acesso restrito; em automação futura, a assinatura pode ser feita por um passo de aprovação dedicado. HMAC não é adotado na v1 porque exigiria compartilhar o mesmo segredo com todos os verificadores; Ed25519 permite que apenas o aprovador detenha a chave privada.

## 4. Matriz de enforcement

| Controle da política | Gateway/proxy de política (#6) | Engine/runner/sandbox (BaaRai v0.7.2) | Aprovações / control plane | Evidência / auditoria |
|---|---|---|---|---|
| Default deny / allowlist de domínios e CIDRs | Decide e registra allow/deny | Egress proxy do BaaRai aplica domínio sufixo/CIDR e `never` list; escopo por tarefa aprovado pelo operador | Exige escopo de operador; agente não amplia | Log JSONL de decisão + relatório |
| Deny prevalece | Avaliação antes do allow; registro do `deny_id` | `ARTEX_DENY_RULES` aplicado antes da allowlist | Regras de bloqueio e escopo precisam estar aprovados | Auditoria deve mostrar motivo |
| Portas | Aplicada no nosso egress proxy (`egress_proxy.py`) em HTTP/CONNECT/SOCKS5; porta fora da allowlist é negada antes do connect | Egress proxy do BaaRai v0.7.2 não tem allowlist de porta nativa; o stack operacional usa o nosso proxy (#6) | Alvo/porta declarados e aprovados; painel mantém target gate/scope | Audit JSONL registra porta e decisão |
| Paths/métodos | Aplicada no nosso egress proxy para HTTP; para HTTPS/CONNECT com L7 restrito o proxy nega fail-closed (sem MITM TLS nesta versão); SOCKS5 não tem L7 | Proxy de rede BaaRai v0.7.2 não inspeciona L7; o stack operacional usa o nosso proxy (#6) | Regras de target gate/intercept como defesa adicional | Audit registra path/método no HTTP; HTTPS L7 negado e auditado |
| DNS pinning / metadata / NAT64 / redirects | Nosso proxy resolve e fixa todos os IPs, valida cada endereço (incluindo RFC1918/ULA só com target explícito), bloqueia faixas locais/hard-deny e revalida cada nova conexão/redirect; HTTPS L7 direto é fail-closed | O stack usa o nosso proxy no lugar do egress proxy nativo (#6); com captura habilitada (ADR-0026) o tráfego permitido é encadeado ao recording proxy/CA/MITM e a direct leg reaplica a política | Aprovação de pinos/escopo; negar host fora do escopo; exceção L7 via captura autorizada | Log de `resolved_ip`, host, porta, bytes e decisão no JSONL do proxy; `capture-http`/`capture-https-connect` na direct leg |
| Identidade por tarefa/run | Token efêmero por proxy/tarefa; worker wrapper autentica HTTP/CONNECT/SOCKS5; bootstrap restrito ao IP da task-net; sem credencial compartilhada | Isolamento por rede/container por tarefa; stack usa nosso proxy em vez do egress proxy nativo | Escopo/identidade por tarefa no banco do engine | Audit JSONL registra `task_id`, `client_ip` e decisão; token nunca é logado |
| Limites e budgets | Rate (requestsPerSecond), concorrência, corpo máximo e timeouts aplicados no proxy; budgets declarados no schema | Limites de container (worker/egress) e orçamentos do engine; budgets por tarefa/projeto (#11) são definidos explicitamente no control (`/control/budgets/*`/CLI) e aplicados no runner proxy/egress; campos `spec.limits.budgets` seguem declarativos | Aprovações e kill switch (#10); budgets/alertas/hard stop (#11) | Uso por tarefa/modelo, importação de `public.llm_usage` e auditoria `budget_event` |
| Credenciais | Referências nunca viram segredo no YAML | Credenciais de task isoladas no engine | Aprovação humana para uso de credencial | Evidência sem segredo |
| Ações proibidas | Bloqueio no proxy quando traduzível em rede/HTTP | Aprovações/target gate limitam ações fora do escopo | Aprovação nomeada; kill switch | Decisão auditada |
| Assinatura, validade e janela | Só carrega política verificada; fail-closed | Só recebe escopo compilado após aprovação | Exige digest/assinatura; mudança exige nova assinatura | Manifesto do digest no registro da tarefa |

**Evidência/reprodutibilidade (#12):** o `policy.yaml` assinado instalado no audit dir da task é lido pelo control para compor o bundle de execução (`policy_sha256` e `scope_digest` da assinatura), junto com os pins de engine/imagens/ferramentas/modelo/prompt e evidências redigidas; ver [`docs/design/evidence-bundle.md`](evidence-bundle.md) e [ADR-0009](../adr/0009-evidence-bundle.md).

**Estado do enforcement (#6, Opção C):** o stack operacional substitui o egress proxy nativo do BaaRai pelo nosso proxy (`gw/gateway/egress_proxy.py` + `engine/worker/artex-exec-wrap-proxy.py`), que aplica portas/paths/métodos HTTP, token por tarefa, DNS pinning, bloqueios duros/privados e limites, com ledger de auditoria tamper-evident (`artex.audit/v1`, hash chain + âncora `egress.head`, `verify`/`query`/`export`; ver [`docs/design/audit-ledger.md`](audit-ledger.md)). **Limitações aceitas:** sem captura, HTTPS com L7 restrito é negado fail-closed sem MITM TLS; com captura (ADR-0026) o recording proxy faz MITM/CA e o worker recebe somente a CA pública; o provisionamento da política é por tarefa via `scripts/install_task_policy.py`; a âncora local é tamper-evident (não tamper-proof) e o head deve ser preservado externamente; cobertura de auditoria restrita ao egress via proxy próprio (aprovações ficam para #10). O egress proxy nativo v0.7.2 continua sem allowlist de porta/L7/token de cliente, mas não é o caminho usado pelo stack operacional. Nenhum controle não suportado é declarado como imposto: a política é a fonte única para o proxy nosso.

## 5. API Python (módulo `gateway.scope_policy`)

Dependências de desenvolvimento/teste (pinadas em `requirements-dev.txt`): PyYAML, jsonschema, idna, cryptography.

```python
from gateway.scope_policy import (
    evaluate_policy,
    load_policy_file,
    policy_digest,
    sign_policy,
    verify_policy,
)

# Exemplos não assinados (draft) — checks de schema/normalização:
body = load_policy_file("examples/scope-harborline.yaml", require_signature=False, now=...)

# Avaliação (default deny, deny prevalece, hard deny de metadata/loopback):
decision = evaluate_policy(body, host="192.0.2.10", port=13000, path="/api/health", method="GET")

# Assinatura (chave privada Ed25519 fora do repositório):
signed = sign_policy(raw_doc, private_key=priv, key_id="approver-2026", approved_by="operator")
body = verify_policy(signed, trusted_keys={"approver-2026": pub}, now=...)
```

Funções: `validate_schema`, `normalize_policy`, `canonical_json`, `canonical_policy_bytes`, `policy_digest`, `sign_policy`, `verify_policy`, `load_policy_file`, `evaluate_policy`, `is_hard_denied_ip`, `embedded_ipv4`, `normalize_hostname`, `normalize_path_pattern`, `normalize_request_path`.

## 6. Testes

`gw/tests/test_scope_policy.py` cobre: exemplos válidos, erros de schema com caminho do campo, normalização IDNA/IP/CIDR/paths, estabilidade do digest, erros semânticos, rejeição de chaves YAML duplicadas, deny precedendo allow, wildcard/path/método, IPv4 mapeado/NAT64/hard-deny, validade/janela, assinatura Ed25519 válida/adulterada/chave errada e carregamento assinado. O CI executa os testes no check `gateway-tests`.

## 7. Referências

- [`docs/adr/0002-scope-policy.md`](../adr/0002-scope-policy.md)
- [JSON Schema](../../schemas/artex-scope.schema.json)
- [Issue #3](https://github.com/soneylegal/artex-devsecops/issues/3) e [Issue #6](https://github.com/soneylegal/artex-devsecops/issues/6)
- OWASP ASVS 5.0.0; NIST SP 800-115; MCP Security Best Practices (spec 2026-07-28); [Threat model](../security/threat-model.md)
