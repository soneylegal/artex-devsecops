# Roadmap — teste em alvo próprio (staging controlado → produção)

> **Estado formal:** G1, G2 e G3 estão aceitos. O G3 autoriza a expansão da Fase 3 **em alvos controlados e autorizados**, mas **não autoriza produção/alvos reais livres**, SaaS multi-tenant, Kubernetes/Helm ou SSO/MFA/SCIM. Este roadmap separa:
>
> - **Trilha A (permitida agora):** ambiente controlado/autorizado no seu domínio (staging/homologação isolado, sem dados/tráfego de produção).
> - **Trilha B (bloqueada até aceite específico):** produção. Exige aditamento formal de escopo/gate (ADR + registro de aceite + atualização do threat model/ROADMAP) e os controles da seção 8.
>
> Substitua os campos entre `<...>`. O roadmap oficial do ARTEX continua em [`docs/ROADMAP.md`](docs/ROADMAP.md).

## Alvo candidato registrado

| Campo | Valor |
|---|---|
| URL fornecida | `https://example.test/` |
| Origem para `--target` | `https://example.test` (sem path) |
| Host/domínio | `example.test` |
| IP informado | `192.0.2.10` (`sslip.io`; confirmar DNS/TLS antes de qualquer execução) |
| Ambiente | **PRODUÇÃO** — chatbot de um projeto antigo, informado pelo usuário em 2026-12-24 |
| Rotas/métodos | **PENDENTE** — usuário não soube informar; a URL raiz `/` não é uma sonda padrão do scan determinístico (`quick`: `/api/health`; `deep`: adiciona `/claims` e `/admin`). Descoberta ativa de rotas em produção não está autorizada sem escopo/aceite; obter rotas via fonte/OpenAPI/staging local ou definir uma rota/método específico |
| Autorização/ticket/janela | **PENDENTE** — owner/contato de emergência/aprovador informado: `soneylegal`; ticket/contrato, janela e limites ainda precisam ser definidos |
| WAF/allowlist/monitoramento | **AUSENTES** no alvo (informado pelo usuário) — risco residual maior; exige controle compensatório por limites do egress proxy, janela curta, verificação manual de disponibilidade e critério de parada imediata |
| Status | **EXECUTADO (G4, 2026-12-24)** — `GET /` via modo `root` concluiu `completed`/exit 0 (`scn-c4d9cca7099d2541`, HTTP 200, 0 findings); primeira tentativa falhou antes do egress por caminho relativo no runner; token revogado, stack parado, evidências preservadas; nova execução exige novo aceite; demais escopos de produção continuam não autorizados |

## 0. Portão de autorização (obrigatório antes de qualquer scan)

1. Defina o alvo exato: `<dominio>`, ambiente (`staging` ou `producao`), IPs/CIDRs resolvidos, portas, paths e métodos permitidos.
2. Registre rastreabilidade: projeto, owner, ticket/autorização, janela (`validFrom`/`expiresAt` e `window`), contato de emergência e kill switch.
3. **Se o alvo for produção:** pare aqui até aprovar um aditamento formal (seção 8). Posse do domínio não substitui o aceite de escopo do ARTEX; produção está explicitamente fora do G3.
4. Se o alvo for staging/homologação controlado: prossiga com política assinada, limites baixos, somente GET/HEAD e revisão humana.
5. Nunca teste alvo de terceiro, produção de cliente, dados reais, credenciais reais, nem execute ações destrutivas/DoS/exfiltração.

## 1. Preparar o repositório e o ambiente

```bash
cd <ARTEX_REPO_DIR>
git pull --ff-only origin main

python3 -m venv /tmp/artex-cli-venv
/tmp/artex-cli-venv/bin/python -m pip install --requirement requirements-dev.txt
export PATH="/tmp/artex-cli-venv/bin:$PATH"
```

Requisitos: Linux x86_64, Docker Engine + Compose v2, domínio com DNS/TLS resolvendo para o alvo, e `secrets/deepseek.key` fora do Git (modo `644`, exigido pelo container do gateway). O scan determinístico via CLI não chama LLM; a chave só é necessária para o gateway LLM do stack.

Crie/edite `.env` sem sobrescrever um arquivo existente:

```bash
cp -n .env.example .env
chmod 600 .env
```

Edite pelo menos:

- `POSTGRES_PASSWORD` e `PORTAL_PASSWORD` fortes;
- `ARTEX_ENGINE_RUNNER_TOKEN` (`openssl rand -hex 32`);
- `ARTEX_ENGINE_TARGET_HOST_IP`: IP LAN do host (não loopback), usado pelo serviço local de target do compose; mesmo sem usar o Harborline, o compose exige a variável;
- portas próprias se o lab legado estiver ativo: `ARTEX_ENGINE_PORT=18787`, `ARTEX_ENGINE_CAPTURE_PORT=18788`;
- **não** coloque chave privada de assinatura no `.env`.

Coloque a chave do provedor em `secrets/deepseek.key` via editor/secret manager, nunca em argv/histórico/log:

```bash
mkdir -p secrets
# crie/edite secrets/deepseek.key com a chave; exemplo de permissão:
chmod 644 secrets/deepseek.key
```

O stack operacional é separado do lab legado. Para evitar publicar o Harborline vulnerável na rede durante um teste externo, suba apenas os serviços necessários (sem `target`):

```bash
docker compose --env-file .env -f docker-compose.engine.yml config --quiet
docker compose --env-file .env -f docker-compose.engine.yml up -d --build \
  postgres engine-init engine-worker-build engine-egress-build artex-runner gw-llm control artex
docker compose --env-file .env -f docker-compose.engine.yml ps
```

Não exponha o painel/control/Kibana na internet; o control publica apenas `127.0.0.1:${ARTEX_ENGINE_PORT:-8787}`.

## 2. Subir o control plane e criar credenciais

```bash
docker compose --env-file .env -f docker-compose.engine.yml logs artex | grep "Setup token"
```

Abra `http://127.0.0.1:${ARTEX_ENGINE_PORT:-8787}/setup`, crie a senha de administrador (mínimo 12 caracteres) e faça login. Depois crie um service token de escopo mínimo para o scan (guarde o token somente em secret manager; não copie para logs/arquivos versionados):

```bash
export ARTEX_CONTROL_URL="http://127.0.0.1:${ARTEX_ENGINE_PORT:-8787}"
export ARTEX_CONTROL_TOKEN="$(printf '%s' "$ADMIN_PASSWORD" | \
  /tmp/artex-cli-venv/bin/python scripts/control_plane_cli.py login --username ARTEX --password-stdin)"

/tmp/artex-cli-venv/bin/python scripts/control_plane_cli.py create-token \
  --name "scan-<projeto>-<janela>" --role operator \
  --scope tasks:read --scope tasks:write --expires-in-days 1
```

Se o scan retornar `awaiting_approval`/exit `5`, use um usuário humano com papel `approver` no painel/CLI (`list-approvals`, `approve`, `show-approval`) antes de continuar.

## 3. Criar e assinar a política de escopo

O formato completo está em [`docs/design/scope-policy.md`](docs/design/scope-policy.md); exemplos em `examples/scope-harborline.yaml` e `examples/scope-fictional-web.yaml`. Gere uma chave Ed25519 **fora do repositório** e mantenha a privada com permissão restrita:

```bash
mkdir -p "$HOME/.artex/keys"
chmod 700 "$HOME/.artex/keys"
```

Crie `policy-unsigned.yaml` (staging HTTP com restrição L7; ajuste ao seu ambiente):

```yaml
apiVersion: artex.security/v1
kind: ScopePolicy
metadata:
  name: <projeto>-staging
  project: <projeto>
  owner: <owner>
  ticket: <TICKET-AUTORIZACAO>
  description: Piloto controlado e autorizado em staging do dominio <dominio>
  validFrom: "2026-12-24T00:00:00Z"
  expiresAt: "2026-12-31T23:59:59Z"
spec:
  defaultAction: deny
  targets:
    - id: app-staging
      type: domain
      value: staging.<dominio>
      ports: [80, 443]
      # HTTPS com paths/methods restritos e negado fail-closed sem MITM TLS.
      # Para staging HTTP use paths/methods; para HTTPS leia a secao 4.
      paths: ["/api/health"]
      methods: [GET, HEAD]
  deny:
    - id: metadata-v4
      type: ip
      value: 169.254.169.254
      reason: metadata
    - id: metadata-v6
      type: ip
      value: fd00:ec2::254
      reason: metadata IPv6
    - id: link-local
      type: cidr
      value: 169.254.0.0/16
      reason: link-local
    - id: loopback
      type: cidr
      value: 127.0.0.0/8
      reason: loopback nunca permitido
    - id: no-mutations
      type: path
      value: "/*"
      methods: [POST, PUT, PATCH, DELETE]
      reason: piloto somente leitura
    - id: no-management-ports
      type: port
      value: 22
      reason: SSH fora do escopo
  window:
    start: "2026-12-24T00:00:00Z"
    end: "2026-12-24T23:59:59Z"
  limits:
    requestsPerSecond: 1
    maxConcurrent: 1
    maxRequestBodyBytes: 65536
    budgets:
      tokens: 100000
      turns: 4
      costUsd: 0.50
      wallClockSeconds: 300
  credentials: []
  forbiddenActions:
    - destructive_write
    - denial_of_service
    - persistence
    - lateral_movement
    - data_exfiltration
    - credential_harvesting
    - evasion
  approvers:
    - <aprovador>
  redirects:
    maxHops: 0
    revalidate: true
```

Gere a chave pública/privada e assine. A chave privada fica fora do repositório; só a pública vai para o control. O script abaixo cria a chave se ainda não existir; ajuste `KEY_ID` diretamente:

```bash
KEY_ID="<projeto>-staging-2026-12" /tmp/artex-cli-venv/bin/python - <<'PY'
import base64, json, os, pathlib
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

key_id = os.environ["KEY_ID"]
keys_dir = pathlib.Path.home() / ".artex" / "keys"
keys_dir.mkdir(parents=True, exist_ok=True)
priv_path = keys_dir / "policy-signing.key"
pub_path = keys_dir / "policy-signing.pub"
if priv_path.exists():
    priv = Ed25519PrivateKey.from_private_bytes(priv_path.read_bytes())
else:
    priv = Ed25519PrivateKey.generate()
    priv_path.write_bytes(priv.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    ))
    os.chmod(priv_path, 0o600)
pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
pub_b64 = base64.b64encode(pub).decode()
trusted = {"keys": {key_id: pub_b64}}
(keys_dir / "trusted_keys.json").write_text(json.dumps(trusted, indent=2) + "\n")
pub_path.write_text(pub_b64 + "\n")
print("trusted_keys.json criado em", keys_dir / "trusted_keys.json")
print("JSON publico para o control:", json.dumps(trusted, sort_keys=True))
PY

/tmp/artex-cli-venv/bin/python - <<'PY'
import os, pathlib, sys, yaml
sys.path.insert(0, "gw")
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from gateway import scope_policy

keys_dir = pathlib.Path.home() / ".artex" / "keys"
key_id = "<projeto>-staging-2026-12"
priv = Ed25519PrivateKey.from_private_bytes((keys_dir / "policy-signing.key").read_bytes())
raw = yaml.safe_load(pathlib.Path("policy-unsigned.yaml").read_text(encoding="utf-8"))
signed = scope_policy.sign_policy(raw, private_key=priv, key_id=key_id, approved_by="<aprovador>")
pathlib.Path("signed-policy.yaml").write_text(yaml.safe_dump(signed, sort_keys=False), encoding="utf-8")
print("signed-policy.yaml gerado")
PY
```

Configure a chave **pública** no control e recrie o serviço (nunca coloque a privada no `.env`). Adicione ao `.env` uma linha com o JSON público, por exemplo:

```dotenv
ARTEX_CONTROL_POLICY_TRUSTED_KEYS={"keys":{"<projeto>-staging-2026-12":"<PUBLIC_B64>"}}
```

Depois:

```bash
docker compose --env-file .env -f docker-compose.engine.yml up -d --force-recreate control
docker compose --env-file .env -f docker-compose.engine.yml exec -T control printenv ARTEX_CONTROL_POLICY_TRUSTED_KEYS
```

Valide a assinatura/janela/escopo offline antes de tocar no alvo:

```bash
/tmp/artex-cli-venv/bin/python scripts/artex_cli.py verify \
  --policy signed-policy.yaml --trusted-keys "$HOME/.artex/keys/trusted_keys.json" \
  --target http://staging.<dominio> --output policy-verify.json
# exit 0 = valido; exit 4 = politica/escopo invalido
```

## 4. Limitações importantes para HTTPS e rotas do seu projeto

- O egress proxy atual não faz MITM TLS: **HTTPS com `paths`/`methods` restritos é negado fail-closed**. Para HTTPS, a política deve liberar o alvo por host/porta sem restrição L7 (remova `paths`/`methods` do target), o que reduz a granularidade de allowlist; por isso, em produção use apenas o scan determinístico read-only e monitore no alvo/WAF.
- Para HTTP de staging (ou HTTP interno isolado), use `paths`/`methods` e mantenha `deny` de métodos mutantes.
- O scan determinístico atual (`artex_cli.py scan`) prova rotas fixas: `quick` faz `GET /api/health`; `deep` adiciona `GET /claims` e `GET /admin`. Se o seu projeto não tiver essas rotas, o resultado pode ser vazio ou `skipped_by_policy`; não é um scan genérico de todas as rotas. Para rotas do seu projeto, use os recursos source-aware (`--diff-patch-file`, `--openapi-file`, `--sbom-file`) e valide os paths permitidos na política, ou adapte o catálogo de probes em código com teste/regressão antes.
- Não use o agente LLM/engine completo em produção nesta fase; o caminho autorizado para piloto é CLI determinístico com política assinada, aprovação/humana quando exigida, budgets e kill switch.

## 5. Executar o primeiro scan controlado

Use o service token `operator` com escopo mínimo; para staging, comece por `quick` e `--fail-on none` para revisar antes de usar como gate:

```bash
export ARTEX_CONTROL_URL="http://127.0.0.1:${ARTEX_ENGINE_PORT:-8787}"
export ARTEX_CONTROL_TOKEN="<artx_svc_...>"  # secret manager; nunca versionar

/tmp/artex-cli-venv/bin/python scripts/artex_cli.py scan \
  --policy signed-policy.yaml \
  --target http://staging.<dominio> \
  --mode quick --fail-on none \
  --idempotency-key "<projeto>-staging-$(date -u +%Y%m%dT%H%M%SZ)-1" \
  --correlation-id "<TICKET-AUTORIZACAO>" \
  --output report.json
```

Exit codes: `0` ok, `1` erro operacional/verificação, `2` uso, `3` achados conforme `--fail-on`, `4` política/escopo, `5` aprovação pendente. Gere relatório Markdown/SARIF/OCSF e revise com humano:

```bash
/tmp/artex-cli-venv/bin/python scripts/artex_cli.py report \
  --scan-id "<scan_id>" --format markdown --output report.md
/tmp/artex-cli-venv/bin/python scripts/artex_cli.py export \
  --format sarif --scan-id "<scan_id>" --output findings.sarif
/tmp/artex-cli-venv/bin/python scripts/artex_cli.py export \
  --format ocsf --scan-id "<scan_id>" --output egress.ocsf.jsonl
```

Só avance para `--mode deep`, `--fail-on low` ou source-aware depois de revisar o primeiro relatório, validar que não houve negativa inesperada/bloqueio de escopo e confirmar janela/limites. Para mapeamento ASVS/WSTG/CWE/CVSS/EPSS/KEV opcional, use `scripts/artex_cli.py mapping` com arquivo revisado por especialista.

## 6. Matar/parar e limpar com segurança

Ao primeiro sinal de impacto, erro de escopo, pico de tráfego ou alerta do alvo:

```bash
python3 scripts/control_plane_cli.py kill-switch --scope global --enable --reason "emergencia: piloto <TICKET>"
python3 scripts/control_plane_cli.py kill-switch --scope task --task-id "<task_id>" --enable --reason "emergencia"
# retomada somente apos revisao:
python3 scripts/control_plane_cli.py kill-switch --scope global --disable --reason "retomada autorizada"
```

Ao encerrar a janela: verifique relatórios/ledgers, revogue o service token, mantenha evidências/artefatos redigidos, pare o stack **sem apagar volumes/evidências** (`docker compose ... down`, nunca `down -v`). Preserve `~/.artex/keys` fora do repositório e faça rotação/descarte conforme política.

## 7. Critérios para considerar o piloto controlado bem-sucedido

- Política assinada válida, alvo correto e nenhum acesso fora do escopo; `policy-verify` exit `0`.
- Scan concluído com limites/budgets respeitados, logs/ledgers verificados e relatório revisado por humano.
- Nenhum segredo/dado sensível em relatórios/artefatos; redaction revisada.
- Kill switch testado e cleanup sem containers/temps residuais; tokens revogados.
- Aprendizados registrados (rotas, achados, falsos positivos, custo/tempo) antes de ampliar escopo.

## 8. Trilha B — aditamento formal para produção

> **Atualização 2026-12-24:** o piloto específico `GET /` em `https://example.test` foi aceito no [G4](docs/gates/G4-producao-supervisionada.md) (janela única de 10 min, read-only, sem WAF/monitoramento aceito). As regras abaixo continuam valendo para qualquer outro alvo/rota/método ou nova execução de produção.

Antes de qualquer scan em produção, inclusive domínio próprio, é obrigatório:

1. **ADR específico** (ex.: `docs/adr/0022-producao-supervisionada.md`) definindo: motivação, alvo/domínio, janela, modo read-only, `quick` determinístico inicialmente, ausência de LLM/agente completo, limites de taxa/concorrência, tratamento de dados/PII/DPO/legal, WAF/allowlist de IP de saída, observabilidade do alvo, contato de emergência, rollback, kill switch e critérios de parada.
2. **Aditamento/novo registro de gate** (ex.: `docs/gates/G4-producao-supervisionada.md`, ou aditamento explícito ao G3) aprovado por `soneylegal`/responsável do alvo, com riscos residuais aceitos: HTTPS sem L7 inspecionado, scan determinístico limitado às rotas fixas/source-aware, sem SSO/MFA/K8s, redaction por padrões/campos conhecidos, runner local, dependência do ambiente do caller e revisão humana obrigatória.
3. **Atualização de `docs/ROADMAP.md`, `docs/security/threat-model.md` e `docs/gates/G3-diferenciacao.md`** (ou novo gate) antes do merge; testes de contrato do registro e CI 4/4.
4. **Evidência de staging**: piloto controlado concluído nos critérios da seção 7, com relatório e aceite humano; se possível, começar por endpoint público de health/readiness e taxa extremamente baixa (`requestsPerSecond: 1`, `maxConcurrent: 1`), janela curta e monitoramento do alvo/WAF.
5. **Produção sem L7 em HTTPS**: como o proxy nega `paths`/`methods` em HTTPS sem MITM, limitar o risco por allowlist de host/porta, egress IP, WAF e execução **somente** do CLI determinístico `quick` read-only; não usar `deep`, `POST` ou agente autônomo em produção até existir controle equivalente aprovado.
6. Só então executar com token de curta duração, logs/ledgers preservados, revisão humana e kill switch pronto; registrar o resultado e encerrar/revogar acessos ao fim da janela.

Enquanto os itens 1–3 não estiverem mergeados em `main`, a resposta operacional é: **produção não autorizada; use apenas staging/homologação controlado e autorizado**.
