# Descoberta read-only same-origin (`discover`)

Implementa o [ADR-0023](../adr/0023-discover-read-only.md). Objetivo: permitir testar rotas sem que o cliente liste cada path, mantendo escopo por origem/portas, métodos permitidos, deny-list, limites e auditoria. É um crawl determinístico **read-only** para alvos controlados/autorizados; não é o agente LLM.

## 1. Escopo e segurança

- **Same-origin estrito**: apenas mesmo scheme/host/porta do `target`; links externos, `mailto:`, `tel:`, `javascript:`, `data:` e fragmentos são ignorados.
- **Somente GET**: nenhum POST/PUT/PATCH/DELETE, corpo de requisição, submissão de formulário, login, cookie/credencial ou execução de JavaScript.
- **Seeds**: `GET /`, `GET /robots.txt`, `GET /sitemap.xml`.
- **Descoberta**:
  - HTML: `<a href>` e `<area href>`; formulários apenas registrados (`action`/`method`/`source_path`), nunca submetidos;
  - redirecionamentos: `Location` (mesmo-origin);
  - `robots.txt`: `Disallow` é registrado em `robots_disallowed` e esses prefixos **não são sondados**; `Sitemap:` é usado como link;
  - `sitemap.xml`: `<loc>` same-origin.
- **Normalização**: query string e fragmento são removidos; paths são normalizados por `scope_policy.normalize_request_path`; qualquer link que não passe é ignorado.
- **Política**: cada path descoberto é revalidado por `scope_policy.evaluate_policy` (default deny; deny vence); negados vão para `skipped_paths`/`skipped_by_policy`. Em HTTPS sem L7 o proxy libera host/porta, mas o plano determinístico só executa os GETs descobertos permitidos.
- **Limites**: `max_pages` default `25` (1–100), `max_depth` default `2` (0–5), teto de 500 candidatos e 200 formulários; fila truncada marca `truncated=true`; taxa/concorrência vêm da política assinada (ex.: `requestsPerSecond: 1`, `maxConcurrent: 1`).

## 2. Contrato/CLI/API

```bash
python3 scripts/artex_cli.py scan \
  --policy signed-policy.yaml --target https://staging.example.test \
  --mode discover --max-pages 25 --max-depth 2 --fail-on none --output report.json
```

- `POST /control/scans`: `mode=discover`; campo opcional `discover: {max_pages, max_depth}`; OpenAPI atualizado.
- `discover` não é aceito com `retest_of_finding_id` nem com `source_context`/diff; opções `discover` só valem no modo `discover`.
- `verify --mode discover --target ...` valida os seeds contra a política (`allowed_probes` mostra os seeds permitidos).

## 3. Relatório

O relatório JSON inclui `discovery`:

- `enabled`, `max_pages`, `max_depth`, `seeds`, `truncated`;
- `discovered_paths` (paths normalizados descobertos, incluindo negados/robots);
- `probed_paths` (executados), `skipped_paths` (`{path, method, reason}`);
- `forms` (`{path, method, source_path}` — nunca valores de campos nem submissão);
- `robots_disallowed`.

`probes`/`findings` seguem o contrato normal; Markdown inclui `## Discovery`. Não guarda HTML bruto, query string ou segredos. Detectores atuais continuam específicos (`/api/health`, `/admin`); descoberta de rotas não certifica segurança.

## 4. Limitações/posicionamento

- Não descobre rotas atrás de login, SPA/JS-only, GraphQL, APIs sem links HTML ou parâmetros de query; não faz wordlist/força bruta, fuzzing, submissão de formulários, upload, autenticação ou testes de lógica/injeção.
- `robots.txt Disallow` é respeitado por padrão (registrado, não sondado); para testar path bloqueado por robots é necessário escopo/aceite específico e política explícita.
- HTTPS sem MITM TLS continua com allowlist host/porta; usar somente scan determinístico read-only e limites baixos.
- Para área autenticada: escopo adicional + conta de teste autorizada (e cuidado com lockout/rate-limit); não usar credenciais reais.

## 5. Testes

`gw/tests/test_scan_service.py`: crawl same-origin com links/forms/robots/sitemap/Location, bloqueio externo, query removida, deny-list/política, robots_disallow não sondado, `max_pages`/truncated, validação de opções, CLI payload. CI `gateway-tests` executa a suíte; `runner-sandbox-integration` continua cobrindo o stack real.
