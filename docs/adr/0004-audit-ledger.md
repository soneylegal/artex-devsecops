# ADR-0004 — Ledger de auditoria tamper-evident de egress e decisões

- **Status:** Aceito
- **Data:** 2026-12-22
- **Decisores:** soneylegal
- **Relacionados:** [ADR-0003](0003-engine-sandbox-egress.md), [`docs/design/audit-ledger.md`](../design/audit-ledger.md), [`docs/engine.md`](../engine.md), [`docs/security/threat-model.md`](../security/threat-model.md), [Issue #7](https://github.com/soneylegal/artex-devsecops/issues/7), [#10](https://github.com/soneylegal/artex-devsecops/issues/10), [#12](https://github.com/soneylegal/artex-devsecops/issues/12), [#15](https://github.com/soneylegal/artex-devsecops/issues/15)

## Contexto

A Issue #6 (Opção C do ADR-0003) substituiu o egress proxy do BaaRai por um proxy próprio com token por tarefa, política assinada e auditoria JSONL em `/audit/egress.jsonl`. Essa auditoria registrava decisões allow/deny/error sem encadeamento de hashes nem âncora, portanto não permitia detectar alteração, remoção ou truncamento de eventos. A Issue #7 exige um ledger append-only com integridade verificável, redaction, consulta/export, retenção documentada e cobertura explícita das lacunas, preparando também o vínculo com aprovações (#10) e evidências (#12).

Restrições relevantes:

- O ledger é escrito pelo egress proxy (UID 10001) em um diretório de auditoria da tarefa; o worker não monta esse diretório e não pode contornar o proxy.
- O JSONL precisa continuar compatível com o painel BaaRai (`/api/tasks/{id}/egress`).
- Não há ainda servidor de chaves/HSM, WORM ou SIEM no lab; a política é provisionada manualmente por tarefa e o bootstrap confia no isolamento da task-net.
- A identidade por execução (run/agente/ferramenta) não está disponível no contrato atual do runner/wrapper; não se deve fabricar atribuição.

## Decisão

1. **Formato:** JSONL versionado `artex.audit/v1`, com envelope de integridade (`seq`, `ts` UTC, `ledger_id`, `prev_hash`, `event_hash`) e campos de decisão/identidade (`task_id`, `run_id`, `actor`, `tool`, `approval_id`, `policy_digest`, `decision`, `host`, `port`, `resolved_ip`, `protocol`, `bytes`, `reason`, `method`, `path`, `client_ip`). Os campos legados permanecem top-level para compatibilidade com o painel.
2. **Cadeia:** canonicalização JSON determinística e `event_hash = SHA-256(domínio + prev_hash + canonical(evento sem event_hash))`, com `seq` contíguo e gênese `0*64`.
3. **Âncora:** arquivo irmão `egress.head` atualizado atomicamente após cada append (linha com `fsync` antes da troca atômica da âncora); verificação aceita âncora irmã, `--anchor` e `--expected-head SEQ:HASH`. Truncamento do final é detectado pela âncora à frente do ledger; reescrita completa da cadeia + âncora só é detectável com head externo confiável — o ledger é tamper-evident, não tamper-proof.
4. **Falha fechada:** ledger existente é verificado no startup antes de continuar; corrupção/âncora inconsistente impedem o proxy de iniciar. Erro de append marca o ledger como não saudável e novas autorizações são negadas (`audit_unavailable`). O caso residual de append falhar depois de um relay já autorizado é documentado.
5. **Redaction:** allowlist rígida de campos; rejeição de campos desconhecidos; `path` sem query/fragmento; sem tokens, headers, cookies, corpos ou credenciais; export redigido por padrão.
6. **Operação:** CLI `python3 -m gateway.audit_ledger` com `verify`, `query` e `export`; `query`/`export` verificam integridade por padrão; `approval_decision`/`approval_id` no schema para #10; retenção por ledger completo de tarefa (sem poda parcial), com export verificado antes de exclusão explícita; cobertura do worker pelo proxy e lacunas de painel/browser/MCP/captura/identidade registradas.
7. **Integração:** proxy usa o novo `AuditLedger` no lugar do logger JSONL simples; `scripts/install_task_policy.py` garante que o diretório da tarefa seja gravável pelo UID 10001; imagem customizada de egress copia o novo módulo; testes unitários e smoke real verificam cadeia, âncora, redaction e detecção de adulteração/remoção/truncamento.

## Alternativas consideradas

- **Manter apenas JSONL do proxy (#6):** rejeitado; não detecta edição/remoção/truncamento e não atende ao critério de auditoria tamper-evident.
- **Ledger WORM/SIEM externo (ex.: S3 Object Lock, Loki/WORM, OCSF):** desejável para produção e para o gate G1, mas adiciona infraestrutura e integração fora do escopo do lab; fica para #12/#15. O head/âncora do ledger atual pode ser enviado a esse sink no futuro.
- **Checkpoints assinados com Ed25519 por tarefa:** aumentaria a resistência contra reescrita local, mas exige distribuição/gestão de chave privada de auditoria no proxy (ou assinatura pelo control plane) e ainda depende de âncora externa contra rollback completo; adiado até haver requisito/HSM (#12).
- **Rotação/poda por prefixo do JSONL:** rejeitada como padrão porque quebra a cadeia verificável; retenção por ledger completo + export verificado é mais simples e auditável. Rotação com novo segmento/âncora pode ser adicionada em #12.
- **Registrar identidade fabricada (`actor`/`tool` defaults):** rejeitado; campos ficam `null` quando indisponíveis, com env opcional para o control plane fornecer dados reais.

## Consequências

- Todas as decisões de egress do worker via proxy próprio passam a gerar eventos encadeados e verificáveis offline; o painel continua lendo o JSONL.
- Operação ganha `verify`/`query`/`export` e um procedimento de retenção; integração real e unidade cobrem adulteração, lacuna e redaction.
- Limitações residuais explícitas: trust boundary da âncora local (tamper-evident ≠ tamper-proof), cobertura só do caminho do proxy do worker, aprovações ainda sem emissor (#10), identidade por run/ferramenta parcial, captura BaaRai desabilitada e ausência de WORM/SIEM (#12/#15).
- Exigências operacionais: o diretório de auditoria da task precisa ser gravável pelo UID 10001 (ajustado em `scripts/install_task_policy.py`); o proxy falha no startup se o ledger estiver indisponível/corrompido.

## Referências

- [`docs/design/audit-ledger.md`](../design/audit-ledger.md), [`docs/engine.md`](../engine.md), [`docs/design/scope-policy.md`](../design/scope-policy.md), [`docs/security/threat-model.md`](../security/threat-model.md)
- [`gw/gateway/audit_ledger.py`](../../gw/gateway/audit_ledger.py), [`gw/gateway/egress_proxy.py`](../../gw/gateway/egress_proxy.py), [`gw/tests/test_audit_ledger.py`](../../gw/tests/test_audit_ledger.py), [`scripts/engine_integration_smoke.py`](../../scripts/engine_integration_smoke.py), [`scripts/install_task_policy.py`](../../scripts/install_task_policy.py)
- Issue [#7](https://github.com/soneylegal/artex-devsecops/issues/7), [#10](https://github.com/soneylegal/artex-devsecops/issues/10), [#12](https://github.com/soneylegal/artex-devsecops/issues/12), [#15](https://github.com/soneylegal/artex-devsecops/issues/15)
