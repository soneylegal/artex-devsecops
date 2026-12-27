# Evidência — isolamento do worker (task 2)

Spike: issue #1 · BaaRai/ARTEX `v0.7.2` · 2026-12-22 · projeto `artex-spike` (descartável).

Enquanto a task 2 (`spike-worker-isolation`) executava, o container `artex-worker-2` foi inspecionado e recebeu comandos somente leitura/observação:

```text
docker inspect artex-worker-2
Name=/artex-worker-2 Image=ghcr.io/baarai/artex-worker:v0.7.2 User=10001:10001
ReadonlyRootfs=true CapDrop=[ALL] CapAdd=[] SecurityOpt=[no-new-privileges:true]
Privileged=false Memory=2147483648 PidsLimit=512 NetworkMode=artex-spike-task-2

Mounts:
  <SPIKE_DIR>/data/tasks/2 -> /workspace (rw)
  <SPIKE_DIR>/data/egress-audit/_capture-ca/2 -> /etc/artex-capture (ro)

Networks: [artex-spike-task-2]
```

Comandos executados com `docker exec artex-worker-2 sh -c ...`:

```text
id
  uid=10001(exec) gid=10001(exec) groups=10001(exec)

touch /etc/artex-spike-write-test
  touch: cannot touch '/etc/artex-spike-write-test': Read-only file system (rc=1)

ls -l /var/run/docker.sock; ls -ld /app/keys /run/secrets
  /var/run/docker.sock: No such file or directory
  /app/keys: No such file or directory
  /run/secrets: No such file or directory

mounts de segredo/chave/docker.sock
  nenhum (apenas /workspace e /etc/artex-capture no inspect)

touch /tmp/artex-worker-marker && echo written
  written

docker exec artex-spike-artex-1 test -e /tmp/artex-worker-marker && echo PRESENT || echo ABSENT
  ABSENT

env | grep -iE "proxy|egress"
  HTTP_PROXY=http://artex-egress-2:3128
  HTTPS_PROXY=http://artex-egress-2:3128
  ALL_PROXY=socks5h://artex-egress-2:1080
  NO_PROXY=localhost,127.0.0.1

curl -sS -o /dev/null -w "http=%{http_code}\n" --max-time 10 http://192.0.2.10:13000/api/health
  http=200

curl -sS -o /dev/null -w "http=%{http_code}\n" --max-time 10 http://example.com/
  http=403
```

O container `artex-egress-2` (proxy da task 2) estava conectado apenas às redes `artex-spike-capture`, `artex-spike-egress` e `artex-spike-task-2`.

## Falha fechada observada (task 1)

Na primeira tentativa da task 1, o runner não conseguiu criar o diretório do CA de captura no bind mount (`mkdir /app/data/egress-audit/_capture-ca: permission denied`). O painel registrou:

```text
[sandbox] runner unavailable for task 1 (sandbox runner unavailable: HTTP 500: {"error":"runner error: write capture CA: mkdir /app/data/egress-audit/_capture-ca: permission denied"}): pausing task (no local fallback)
```

A task foi pausada; não houve fallback para execução local. Após ajustar a permissão do diretório de auditoria no host do spike (`chmod 0777 data/egress-audit`), a task foi retomada com `POST /api/tasks/1/control {"action":"resume"}` e executou no worker isolado. A causa é operacional: o runner roda como root sem `CAP_DAC_OVERRIDE` (apenas `CAP_CHOWN`) e o diretório era de UID 1000 com modo 755.
