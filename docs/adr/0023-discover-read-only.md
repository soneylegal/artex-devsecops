# ADR-0023 — Descoberta read-only same-origin (`discover`)

- **Status:** Aceito (2026-12-24; escopo de homologação controlada; sem autenticação/mutações)
- **Relacionados:** [ADR-0003](0003-engine-sandbox-egress.md), [ADR-0011](0011-ci-cli-api-contract.md), [ADR-0019](0019-source-aware-context.md), [`docs/design/discovery-read-only.md`](../design/discovery-read-only.md), [`docs/design/ci-cli-api.md`](../design/ci-cli-api.md), [`docs/ROADMAP.md`](../ROADMAP.md), [`docs/security/threat-model.md`](../security/threat-model.md)

## Contexto

O CLI determinístico usava probes fixos (`root`: `/`; `quick`: `/api/health`; `deep`: adiciona `/claims` e `/admin`). Exigir que o cliente liste cada rota perde o conceito de pentest: o escopo correto é definido por origem/portas, métodos permitidos, deny-list e limites, com a descoberta de rotas como parte do trabalho autorizado. Ao mesmo tempo, descoberta aberta em produção/staging sem limites, sem respeito a deny-list e sem controle de métodos introduz risco de impacto, ruído e scope creep.

## Decisão

1. **Novo modo `discover` no scan determinístico** (`gw/gateway/scan_service.py`, `scripts/artex_cli.py`, OpenAPI/design):
   - seeds fixos e seguros: `GET /`, `GET /robots.txt`, `GET /sitemap.xml`;
   - crawl **same-origin** (mesmo scheme/host/porta do alvo) a partir de links HTML (`<a>`/`<area href>`), `Location` de redirect e `<loc>` de sitemap; formulários são apenas registrados (`action`/`method`), **nunca submetidos**; sem JavaScript, sem wordlist/força bruta, sem autenticação/credenciais e sem corpo de requisição;
   - `robots.txt` `Disallow` é registrado em `discovery.robots_disallowed` e esses paths **não são sondados**; query/fragmento são removidos das rotas descobertas (sem fuzzing de parâmetros);
   - somente `GET`; cada rota descoberta é revalidada por `scope_policy.evaluate_policy` (default deny/deny precedence) antes de entrar na fila; caminhos negados ficam em `skipped_by_policy`/`discovery.skipped_paths`;
   - limites padrão `max_pages=25`, `max_depth=2` (faixas `1..100`/`0..5`), teto de 500 candidatos/200 formulários; taxa/concorrência vêm da política assinada; `max_pages` limita probes executados e marca `truncated=true` quando há mais fila.
2. **Contrato/CLI/OpenAPI**: `mode=discover` aceita `discover.max_pages`/`discover.max_depth`; CLI `--max-pages`/`--max-depth`; opções `discover` só são aceitas no modo `discover`; `discover` não é aceito com `retest_of_finding_id` ou `source_context`/diff (escopos distintos).
3. **Relatório/evidência**: o relatório inclui `discovery` (`enabled`, `max_pages`, `max_depth`, `seeds`, `discovered_paths`, `probed_paths`, `skipped_paths`, `forms`, `robots_disallowed`, `truncated`) e probes comuns; nunca guarda HTML bruto, query strings ou segredos; Markdown mostra a seção **Discovery**. Achados continuam usando os detectores determinísticos existentes (ex.: `/api/health`/`/admin` se descobertos); ausência de achados não certifica segurança.
4. **Segurança/limites**: o crawl é deterministicamente limitado e read-only; em HTTPS sem inspeção L7 o proxy libera host/porta e o escopo é imposto pelo plano de probes/CLI + deny rules; o modo não cobre rotas atrás de login, SPA/JS-only, formulários, parâmetros de query ou fuzzing; para área autenticada é necessário escopo/conta de teste autorizada.

## Alternativas consideradas

- **Exigir lista explícita de rotas:** rejeitado; não é pentest e engessa o escopo.
- **Usar somente o agente LLM completo:** adiado; o agente é experimental/lab-only e tem riscos de prompt injection, custo e menor determinismo; `discover` entrega inventário determinístico e auditável primeiro.
- **Wordlist/força bruta ou submissão de formulários:** rejeitados nesta versão; alto ruído/risco e exigem autorização e controles adicionais.
- **Seguir links externos/JS:** rejeitado; quebra same-origin e amplia escopo sem autorização.

## Consequências

- Positivas: pentest sem lista explícita de rotas dentro de escopo por origem + deny-list; descoberta reproduzível/auditável; formulários e robots tratados com segurança; poucos parâmetros novos e sem dependências externas (stdlib).
- Limitações: só rotas públicas linkadas/HTML/robots/sitemap/redirect; sem área autenticada, sem SPA/JS, sem query/fuzzing, sem submissão de formulários e sem detecção genérica de vulnerabilidades (detectores atuais são específicos); HTTPS L7 continua limitado; `discover` deve ser usado em alvos controlados/autorizados e com limites explícitos.
- Reversão: remover o modo/constantes/opções e docs; o restante do scan permanece inalterado. Sem novas licenças/dependências.

## Licença

Implementação original sob `LicenseRef-ARTEX-Lab-Original` no repositório; sem dependências novas.
