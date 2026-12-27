# Gate G1 — Operação segura (aceite formal)

| Campo | Valor |
|---|---|
| Gate | **G1 — Operação segura** |
| Status | **ACEITO** |
| Data do aceite | 2026-12-22 |
| Aprovador | soneylegal |
| Base técnica | `main` `d3cfde5` (PR #39 / Issue #13); CI `51148261228` 4/4 verde; 147 testes; 7 smokes reais; drill de restore `2026-12-22T19:04:31Z` |
| Escopo autorizado | **Pilotos com alvos controlados e autorizados**, com escopo/aprovação por alvo; não autoriza alvos de produção nem uso sem autorização explícita |
| Documentos relacionados | [`docs/ROADMAP.md`](../ROADMAP.md), [`docs/security/threat-model.md`](../security/threat-model.md), [`docs/design/backup-restore-retention.md`](../design/backup-restore-retention.md), [ADR-0010](../adr/0010-backup-restore-retention.md) |

## Critério de saída verificado

- Fase 1 concluída: Issues #5–#13 entregues e fechadas; nenhum P0 aberto; Fase 0 (#1–#4) previamente concluída.
- Testes de isolamento, egress, autorização, aprovações/kill switch, budgets, evidência/bundle, backup/restore/retensão e restore drill em ambiente limpo aprovados (detalhados em `docs/ROADMAP.md`, `docs/security/threat-model.md` e `docs/design/backup-restore-retention.md`).
- Validação manual independente em 2026-12-22: 147 testes OK, checks estáticos/segredos/Compose/gitleaks OK, 7 smokes reais PASS, lab legado intacto, sem leftovers, `.env`/`secrets/deepseek.key` em `644` não rastreados.
- Nenhum risco P0 aberto sem aceite explícito: riscos residuais abaixo aceitos formalmente pelo aprovador para o escopo autorizado.

## Riscos residuais aceitos explicitamente

1. **SSO/MFA ausentes** (e escopos por categoria, não por objeto): autenticação humana/serviço limitada ao RBAC/tokens do #8/#9; MFA/SSO/SCIM permanecem em #25.
2. **Trust boundary do `control`**: gateway trusted root read-only com `keys:ro`, `DAC_OVERRIDE` para projetar `control-state.json` e participação na `egress-net` para o endpoint interno de budgets autenticado por token de tarefa; `secret.key` visível no mount sem uso; service tokens com ciclo próprio fora da rotação de chaves do painel.
3. **Limites L7/captura**: HTTPS com restrições L7 é fail-closed sem MITM; captura do recording proxy do BaaRai desabilitada; bootstrap do token de egress confia no isolamento da task-net; aprovação HTTP é consumida localmente no egress (sem confirmação de volta ao Postgres).
4. **Âncoras locais**: ledgers de auditoria/controle/evidências são tamper-evident com âncora local, não tamper-proof contra reescrita completa sem head externo/WORM/SIEM (previsto para #15).
5. **Chaves mestras de backup sem KMS/HSM**: custódia, rotação e descarte das chaves de backup (`backup-data.key`/`backup-keys.key`) são responsabilidade do operador; perda/comprometimento das chaves está fora da fronteira protegida; `secrets/deepseek.key` restaurado em `0644` por requisito do gateway UID 10001.
6. **Parser determinístico incompleto**: não é interpretador shell completo; constructs/expansões não resolvidos viram ask/alto risco, nunca allow; demais limitações de semântica de conclusão/wrap-up e lifecycle/achado ficam em #17/#23.
7. **Purge lógico**: retenção/purge é lógico/auditável (dry-run/apply + relatório), sem garantia de sobrescrita física em SSD/COW; crypto-erase/sanitização de mídia, logs Docker/host e bundles externos ficam com o operador (#15/#20).
8. **Demais limitações documentadas**: rate limit de login em memória/por IP; TLS/reverse proxy obrigatório antes de expor rede; uso LLM em voo pode exceder teto até o próximo ponto de controle (consolidação #20); custo estimado; redaction de binários opacos/pin externo do bundle; sem carga/scale, multi-tenant, Kubernetes/Helm ou alvos reais nesta fase.

## Condições e gatilhos de revisão

- O aceite vale para o commit/base e controles acima; qualquer mudança de arquitetura/engine, novo tipo de alvo, integração de terceiros/MCP/browser, multi-tenant/SSO, incidente de segurança ou antes do gate G2 exige revisão e novo aceite formal.
- Pilotos exigem autorização e escopo aprovados por alvo; o agente continua sujeito a política assinada, egress default-deny, aprovações humanas quando exigidas e budgets/kill switch.
- A Fase 2 (DevSecOps MVP, Issues #14–#21) inicia após este registro; o gate G2 continua obrigatório para uso em pipelines como gate/assistente com revisão humana.
