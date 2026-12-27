# ADR-0002 — Política de escopo como código: formato, canonicalização e assinatura

- **Status:** Aceito
- **Data:** 2026-12-22
- **Decisores:** soneylegal
- **Relacionados:** [Issue #3](https://github.com/soneylegal/artex-devsecops/issues/3), [Issue #6](https://github.com/soneylegal/artex-devsecops/issues/6), [`docs/design/scope-policy.md`](../design/scope-policy.md), [`schemas/artex-scope.schema.json`](../../schemas/artex-scope.schema.json), [ADR-0001](0001-engine-baseline.md)

## Contexto

O laboratório evoluirá para uma ferramenta operacional de pentest para DevSecOps. Hoje o gateway tem uma allowlist global de domínios e a rede do lab; o BaaRai `v0.7.2` tem escopo por tarefa (domínio/CIDR, aprovado pelo operador) e target gate, mas não um contrato único, portátil, versionado e assinado que possamos validar antes de compilar para o runtime. Sem isso, #5/#6 correriam o risco de criar políticas concorrentes e aprovações inconsistentes.

## Decisão

Adotar um arquivo YAML `.artex-scope.yaml` versionado como **fonte única de verdade** de escopo, com:

1. **JSON Schema Draft 2020-12** em `schemas/artex-scope.schema.json`, com `additionalProperties: false` e campos obrigatórios de metadata, targets, deny, janela, limites, credenciais referenciadas, ações proibidas, aprovadores e redirects.
2. **Semântica fechada:** `defaultAction: deny`; deny prevalece sobre allow; allowlist explícita de IP/CIDR/domínio/wildcard; portas obrigatórias por target; paths/métodos opcionais com `paths → methods` obrigatório; credenciais apenas por referência (`vault://`, `env://`, `secret://`); redirects sempre revalidados.
3. **Normalização determinística** antes do digest: NFC, hostnames em minúsculas/IDNA/UTS46, IPs e CIDRs canônicos, IPv4 mapeado desmapeado, listas ordenadas, timestamps UTC. O digest é `sha256` do JSON canônico (chaves ordenadas, sem espaços, UTF-8, sem NaN/Infinity).
4. **Aprovação com Ed25519:** `approval` contém `approvedBy`, `approvedAt`, `digest` e assinatura Ed25519 sobre o JSON canônico de `{approval sem value, policy normalizada}`; chaves públicas confiáveis são configuradas fora do documento por `keyId`; verificador falha fechado em chave desconhecida, digest divergente, assinatura inválida, ausência de aprovação quando exigida, expiração ou janela inválida.
5. **Adaptação ao runtime** em #6: a política é validada/assinada e compilada para o ponto de enforcement real. O proxy de egress do BaaRai `v0.7.2` aplica domínio/CIDR/deny/DNS pinning/never-list; portas/paths/métodos e identidade de cliente por token não são nativos dele e devem ser aplicados onde houver suporte ou explicitamente rejeitados/não declarados executáveis. Nenhum componente pode “arredondar” um controle não suportado para permitir a execução.
6. **Implementação de referência** em `gw/gateway/scope_policy.py`, com testes em `gw/tests/test_scope_policy.py` e exemplos em `examples/`.

## Alternativas consideradas

| Alternativa | Por que não |
|---|---|
| Texto livre/prompt de escopo | Não é validável, assinável nem aplicável de forma determinística; contraria o princípio de que o modelo não é a fronteira de segurança. |
| Só JSON | Funciona, mas YAML é mais legível para operadores e revisores; a canonicalização converte para JSON antes do digest. |
| HMAC-SHA256 | Simples e sem dependência criptográfica extra, mas exige compartilhar o segredo de aprovação com todos os verificadores; Ed25519 separa a chave privada do aprovador das chaves públicas de verificação. |
| OPA/Rego ou linguagem de política externa | Poderoso, porém adiciona engine/serviço e semântica maior do que o necessário para o lab e para o MVP; pode ser avaliado depois para políticas multi-serviço. |
| Sem normalização (assinar o texto YAML) | Qualquer whitespace/ordenação quebraria o digest ou permitiria divergência de interpretação; a normalização garante canonicalização independente de formatação. |

## Consequências

- **Positivas:** contrato único entre aprovação, engine e nosso gateway; digest/assinatura auditáveis; validação com erros úteis; testes de conflito/normalização; base para #6 e para o ledger de evidência (#12).
- **Negativas/limitações:** o schema v1 não cobre políticas multi-serviço nem OPA; path/método dependem de camada HTTP (HTTPS com inspeção/CA) e não são nativos no egress proxy de rede do BaaRai v0.7.2; portas/paths/métodos e token de cliente precisam de adaptação/limitação documentada em #6. Alterações estruturais exigem nova versão (`apiVersion`) e novo ADR.
- **Operação:** a chave privada de aprovação deve ficar em cofre/arquivo fora do repositório; rotação adiciona novo `keyId`; o verificador precisa receber o mapa de chaves públicas confiáveis. Exemplos versionados são drafts sem assinatura e não autorizam execução.

## Referências

- [`docs/design/scope-policy.md`](../design/scope-policy.md)
- [`schemas/artex-scope.schema.json`](../../schemas/artex-scope.schema.json)
- [`gw/gateway/scope_policy.py`](../../gw/gateway/scope_policy.py), [`gw/tests/test_scope_policy.py`](../../gw/tests/test_scope_policy.py)
- [`docs/security/threat-model.md`](../security/threat-model.md), [ADR-0001](0001-engine-baseline.md)
- OWASP ASVS 5.0.0; NIST SP 800-115; MCP Security Best Practices (spec 2026-07-28)
