# Produção compartilhada (`artex-prod`) e onboarding de domínios

O stack de produção é um único conjunto de containers, banco, chaves, audit e budgets (`artex-prod`). Cada alvo/cliente tem apenas o seu `manifest.yaml` (escopo/política assinada) e a sua task; não se cria um stack novo por domínio.

## Arquivos

Execute os comandos a partir de `<ARTEX_REPO_DIR>` (raiz do repositório); `<ENGAGEMENT_DIR>` é `.artex/engagements/<nome>`.

- `docker-compose.prod.yml`: override do `docker-compose.engine.yml`; isola mounts em `${ARTEX_PROD_ROOT}` (data/keys/control/audit), monta a chave LLM de produção fora do repositório e deixa o `target` local fora do start padrão (`--profile lab-target`).
- `.env.prod` (local, ignorado, `0600`): segredos novos, portas/redes próprias, `ARTEX_ENGINE_CAPTURE_UPSTREAM` vazio e budgets de runtime (20M tokens/500 turns; `smoke`/`standard` permitidos, `deep` exige orçamento explícito maior).
- `templates/engagement.prod.yaml`: manifesto base production read-only com `GET/HEAD`, porta 443, deny paths conservadores, janela de 10 min e limites pequenos.
- `scripts/onboard_engagement.py`: helper de onboarding; gera o manifesto a partir do template, valida, assina via `engagement_cli.py` com chave privada fora do repositório e executa `provision_task.py --dry-run`.
- `.artex/engagements/<nome>/`: manifesto, política assinada, `trusted_keys.json`, `approval-rules.json`, resumo e goal local (ignorado pelo Git). Chave privada em `<ARTEX_PROD_ROOT>/secrets/engagement-keys/<nome>/keys/signing.key` (`0600`).

## Subir o stack

```bash
docker compose -p artex-prod --env-file .env.prod \
  -f docker-compose.engine.yml -f docker-compose.prod.yml up -d --build
curl -fsS http://127.0.0.1:18787/control/health
python3 scripts/configure_panel_capture.py \
  --url http://127.0.0.1:18787 \
  --runner-container artex-prod-artex-runner-1 \
  --panel-container artex-prod-artex-1 \
  --capture-net artex-prod-capture \
  --verify --disable \
  --token-file <ARTEX_PROD_ROOT>/secrets/admin.token
```

Captura/MITM fica desligada por padrão. Para usar captura em um engajamento específico, é necessário habilitar explicitamente e validar antes; o onboarding padrão não usa `--require-capture`.

## Adicionar um domínio

```bash
python3 scripts/onboard_engagement.py \
  --name prod-exemplo \
  --domain exemplo.com \
  --project exemplo-prod \
  --owner soneylegal \
  --approver soneylegal \
  --ticket PROD-EXEMPLO-2026-12-27 \
  --profile smoke \
  --goal-file /caminho/goal.txt \
  --pause-before-approval
```

O comando imprime os caminhos gerados, o resultado do `--dry-run` e o comando exato para criar a task real com `target_gate` (sem aprovar). Com `--pause-before-approval`, a task fica pausada após a criação até o operador aprovar o target gate/escopo e decidir retomar; nenhuma aprovação é automática. A aprovação do target gate/escopo e das aprovações de controle é sempre humana.
