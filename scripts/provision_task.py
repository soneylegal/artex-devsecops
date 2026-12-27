#!/usr/bin/env python3
"""Create a panel task with an engagement policy/session injected before approvals.

This script never approves target-gate/scope/control requests. It creates the
task with target_gate enabled, installs the signed policy and optional
Playwright session, and prints the pending approvals for a human operator.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_URL = f"http://127.0.0.1:{os.environ.get('ARTEX_ENGINE_PORT', '8787')}"

PROFILES = {
    "smoke": {
        "timeout": 900,
        "min_tokens": 2_000_000,
        "min_turns": 100,
        "task_tokens": 2_000_000,
        "task_turns": 100,
        "reserve_percent": 5,
        "constraints": [
            ("allow", "Executar apenas 1-2 goals pequenos e bem delimitados; usar playwright-cli via Bash; provar cada goal com evidencia e parar assim que todos os goals forem provados."),
            ("deny", "Nao criar scripts/funcoes auxiliares; nao repetir comando que falhou mais de uma vez; nao expandir escopo."),
        ],
    },
    "standard": {
        "timeout": 5400,
        "min_tokens": 20_000_000,
        "min_turns": 500,
        "task_tokens": 20_000_000,
        "task_turns": 500,
        "reserve_percent": 5,
        "constraints": [
            ("allow", "Usar playwright-cli via Bash; registrar achados com traffic_refs reais obtidos por traffic_search/traffic_get; provar goals com evidencia e parar assim que todos os goals forem provados."),
            ("deny", "Nao reabrir exploracao ou criar novos intents depois que todos os goals estiverem provados; nao repetir comando que falhou mais de uma vez; nao criar scripts/funcoes auxiliares; nao ampliar escopo."),
            ("deny", "Nao solicitar, ler ou exibir cookies/arquivos de sessao; nao alterar dados da conta; nao repetir probes ja respondidos."),
        ],
    },
    "deep": {
        "timeout": 7200,
        "min_tokens": 50_000_000,
        "min_turns": 1000,
        "task_tokens": 50_000_000,
        "task_turns": 2000,
        "reserve_percent": 5,
        "constraints": [
            ("allow", "Usar playwright-cli via Bash; consolidar achados e evidencias antes de consumir o orcamento; registrar achados com traffic_refs reais via traffic_search/traffic_get; provar goals e parar assim que todos estiverem provados."),
            ("deny", "Nao reabrir exploracao ou criar novos intents depois que todos os goals estiverem provados; nao repetir comando que falhou mais de uma vez; nao criar scripts/funcoes auxiliares; nao ampliar escopo."),
            ("deny", "Nao solicitar, ler ou exibir cookies/arquivos de sessao; nao alterar dados da conta; nao manter loops de reconhecimento sem novo goal."),
        ],
    },
}


def _load_manifest(path: Path):
    try:
        import yaml
    except ImportError as exc:
        raise SystemExit("PyYAML is required to read the manifest") from exc
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise SystemExit(f"could not read manifest: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("name"), str) or not isinstance(data.get("domain"), str):
        raise SystemExit("manifest must contain name and domain")
    return data


def _request(base_url, method, path, *, token=None, body=None, raw=False, timeout=60):
    headers = {"Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(base_url.rstrip("/") + path, data=data, method=method, headers=headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as response:
            payload = response.read()
            if raw:
                return payload.decode("utf-8", errors="replace")
            return json.loads(payload.decode("utf-8")) if payload else None
    except urllib.error.HTTPError as exc:
        text = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(text)
            message = parsed.get("error", {}).get("message") if isinstance(parsed.get("error"), dict) else parsed.get("error") or text
        except Exception:
            message = text
        raise SystemExit(f"HTTP {exc.code} {method} {path}: {str(message)[:400]}") from exc
    except (urllib.error.URLError, OSError) as exc:
        raise SystemExit(f"request failed {method} {path}: {type(exc).__name__}") from exc


def _docker_exec(container, script, *, timeout=60):
    proc = subprocess.run(["docker", "exec", container, "sh", "-c", script], capture_output=True, text=True, timeout=timeout, check=False)
    if proc.returncode != 0:
        raise SystemExit(f"docker exec failed: {proc.stderr[-300:]}")
    return proc.stdout.strip()


def _inject_session(container, task_id, session_dir: Path):
    if not session_dir.is_dir():
        raise SystemExit(f"session directory not found: {session_dir}")
    files = [item for item in session_dir.iterdir() if item.is_file()]
    if not files:
        raise SystemExit(f"session directory is empty: {session_dir}")
    for dest in (f"/app/data/tasks/{task_id}/main/.playwright", f"/app/data/tasks/{task_id}/.playwright"):
        _docker_exec(container, f"mkdir -p '{dest}' && chmod 755 '{dest}'")
        for source in files:
            proc = subprocess.run(
                ["docker", "cp", str(source), f"{container}:{dest}/{source.name}"],
                capture_output=True, text=True, timeout=60, check=False,
            )
            if proc.returncode != 0:
                raise SystemExit(f"docker cp failed for {source.name}: {proc.stderr[-200:]}")
        _docker_exec(container, f"chmod 644 '{dest}'/* 2>/dev/null || true")


def _install_policy(task_id, policy: Path, trusted_keys: Path, image: str, audit_root: Path):
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "install_task_policy.py"), "--task-id", task_id,
         "--policy", str(policy), "--trusted-keys", str(trusted_keys), "--via-docker", "--image", image,
         "--audit-root", str(audit_root)],
        cwd=str(ROOT), capture_output=True, text=True, timeout=180, check=False,
    )
    if proc.returncode != 0:
        raise SystemExit(f"policy install failed: {(proc.stdout + proc.stderr)[-400:]}")
    return proc.stdout.strip()


def _pause_task(base_url, token, task_id):
    return _request(
        base_url,
        "POST",
        f"/api/tasks/{urllib.parse.quote(task_id)}/control",
        token=token,
        body={"action": "pause"},
    )


def _pending_approvals(base_url, token, task_id):
    result = {"control": [], "intercept": []}
    try:
        data = _request(base_url, "GET", f"/control/approvals?status=pending&task_id={urllib.parse.quote(task_id)}&limit=100", token=token)
        result["control"] = [
            {"id": item.get("id"), "summary": item.get("summary"), "task_id": item.get("task_id"), "expires_at": item.get("expires_at")}
            for item in (data or {}).get("approvals", []) if item.get("id")
        ]
    except SystemExit:
        pass
    try:
        data = _request(base_url, "GET", f"/api/intercept/task/{urllib.parse.quote(task_id)}", token=token)
        items = data.get("items") if isinstance(data, dict) else (data if isinstance(data, list) else [])
        result["intercept"] = [
            {"id": item.get("id"), "tool_name": item.get("tool_name"), "target_key": item.get("target_key"),
             "decision_source": item.get("decision_source"), "status": item.get("status"), "reason": (item.get("reason") or "")[:240]}
            for item in (items or []) if isinstance(item, dict) and item.get("status") == "pending"
        ]
    except SystemExit:
        try:
            data = _request(base_url, "GET", f"/api/intercept/task/{urllib.parse.quote(task_id)}/pending-summary", token=token)
            total = int((data or {}).get("total") or 0) if isinstance(data, dict) else 0
            result["intercept"] = [{"count": total}] if total else []
        except SystemExit:
            pass
    return result


def _runtime_budget(base_url, token):
    data = _request(base_url, "GET", "/control/tasks?limit=1", token=token)
    limits = (data or {}).get("runtime_limits") if isinstance(data, dict) else None
    return limits if isinstance(limits, dict) else {}


def _task_budget_plan(profile_name, runtime_budget, timeout):
    profile = PROFILES[profile_name]
    limits = runtime_budget if isinstance(runtime_budget, dict) else {}
    runtime_tokens = int(limits.get("tokens") or 0)
    runtime_turns = int(limits.get("turns") or 0)
    pct = int(profile.get("reserve_percent") or 0)
    def allocate(profile_total, runtime_total):
        allocated = min(int(profile_total), runtime_total) if runtime_total > 0 else int(profile_total)
        reserve = (allocated * pct) // 100
        return allocated, reserve, max(allocated - reserve, 0)
    alloc_tokens, reserve_tokens, hard_tokens = allocate(profile["task_tokens"], runtime_tokens)
    alloc_turns, reserve_turns, hard_turns = allocate(profile["task_turns"], runtime_turns)
    return {
        "profile": profile_name,
        "reserve_percent": pct,
        "allocated_tokens": alloc_tokens,
        "reserve_tokens": reserve_tokens,
        "hard_limit_tokens": hard_tokens,
        "allocated_turns": alloc_turns,
        "reserve_turns": reserve_turns,
        "hard_limit_turns": hard_turns,
        "wall_clock_seconds": int(timeout),
    }


def _configure_task_budget(base_url, token, task_id, plan):
    payload = {
        "scope": "task",
        "task_id": str(task_id),
        "limits": {
            "tokens": int(plan["hard_limit_tokens"]),
            "turns": int(plan["hard_limit_turns"]),
            "wall_clock_seconds": int(plan["wall_clock_seconds"]),
        },
        "reason": (
            f"provision profile={plan['profile']} reserve={plan['reserve_tokens']}tokens/"
            f"{plan['reserve_turns']}turns ({plan['reserve_percent']}%)"
        ),
    }
    return _request(base_url, "POST", "/control/budgets/limits", token=token, body=payload)


def _check_profile_budget(profile_name, runtime_budget, allow_low_budget=False):
    profile = PROFILES[profile_name]
    limits = runtime_budget if isinstance(runtime_budget, dict) else {}
    short = {
        "tokens": int(profile["min_tokens"] - int(limits.get("tokens") or 0)),
        "turns": int(profile["min_turns"] - int(limits.get("turns") or 0)),
    }
    if (short["tokens"] > 0 or short["turns"] > 0) and not allow_low_budget:
        raise SystemExit(
            f"runtime budget {limits} is below profile {profile_name} minimum "
            f"(tokens={profile['min_tokens']}, turns={profile['min_turns']}); adjust .env budgets or use --allow-low-budget"
        )
    return short


def _add_constraints(base_url, token, task_id, constraints):
    added = []
    for kind, text in constraints:
        result = _request(base_url, "POST", f"/api/tasks/{urllib.parse.quote(task_id)}/constraints", token=token, body={"kind": kind, "text": text})
        added.append({"id": (result or {}).get("id"), "kind": kind, "text": text})
    return added


def _build_parser():
    parser = argparse.ArgumentParser(description="Provision a panel task with policy/session injection and explicit human approvals")
    parser.add_argument("--manifest", default="manifest.yaml", type=Path)
    parser.add_argument("--url", default=os.environ.get("ARTEX_CONTROL_URL") or DEFAULT_URL)
    parser.add_argument("--token", default=os.environ.get("ARTEX_CONTROL_TOKEN"))
    parser.add_argument("--name", default=None)
    parser.add_argument("--goal", default=None)
    parser.add_argument("--goal-file", type=Path, default=None)
    parser.add_argument("--description", default=None)
    parser.add_argument("--description-file", type=Path, default=None)
    parser.add_argument("--profile", choices=sorted(PROFILES), default="standard", help="predictable timeout/budget/constraint profile")
    parser.add_argument("--timeout", type=int, default=None, help="task wall-clock timeout in seconds (defaults to profile)")
    parser.add_argument("--constraint", action="append", default=[], metavar="KIND:TEXT", help="extra operational constraint (repeatable)")
    parser.add_argument("--no-default-constraints", action="store_true")
    parser.add_argument("--allow-low-budget", action="store_true", help="proceed even if runtime budget is below profile minimum")
    parser.add_argument("--heartbeat", type=int, default=10)
    parser.add_argument("--no-target-gate", action="store_true")
    parser.add_argument("--no-coverage", action="store_true")
    parser.add_argument("--session-dir", type=Path, default=None)
    parser.add_argument("--no-session", action="store_true")
    parser.add_argument("--policy", type=Path, default=None)
    parser.add_argument("--trusted-keys", type=Path, default=None)
    parser.add_argument("--panel-container", default=os.environ.get("ARTEX_PANEL_CONTAINER", "artex-panel-artex-1"))
    parser.add_argument("--egress-image", default="artex-engine-egress:0.7.2-policy1")
    parser.add_argument("--audit-root", type=Path, default=ROOT / "engine-data" / "data" / "egress-audit")
    parser.add_argument("--require-capture", action="store_true")
    parser.add_argument("--pause-before-approval", action="store_true", help="pause the task immediately after creation so no model/tool runs until an operator approves and resumes it")
    parser.add_argument("--wait-approvals", action="store_true", help="poll until a human approves all pending target/scope/control requests")
    parser.add_argument("--wait-timeout", type=float, default=600.0)
    parser.add_argument("--dry-run", action="store_true")
    return parser


def main(argv=None):
    args = _build_parser().parse_args(argv)
    token = args.token
    if not token and not args.dry_run:
        raise SystemExit("provide --token or ARTEX_CONTROL_TOKEN (human admin/approver session)")
    manifest_path = args.manifest if args.manifest.is_absolute() else (Path.cwd() / args.manifest)
    if not manifest_path.is_file():
        raise SystemExit(f"manifest not found: {manifest_path}")
    manifest = _load_manifest(manifest_path)
    name = manifest["name"]
    engagement_dir = ROOT / ".artex" / "engagements" / name
    policy = args.policy or (engagement_dir / "signed-policy.yaml")
    trusted = args.trusted_keys or (engagement_dir / "trusted_keys.json")
    if not policy.is_file() or not trusted.is_file():
        raise SystemExit(f"signed policy/trusted keys not found in {engagement_dir}; run engagement_cli.py prepare first")
    session_dir = args.session_dir or (engagement_dir / ".playwright")
    if not args.no_session and not session_dir.is_dir():
        raise SystemExit(f"session directory not found: {session_dir}; use --session-dir or --no-session")
    domain = str(manifest["domain"]).strip()
    extra = manifest.get("extra_domains") or []
    ports = manifest.get("ports") or [443]
    hosts = ", ".join(str(item) for item in [domain, *extra])
    scheme = "https" if 443 in ports else "http"
    default_goal = (
        f"Validar o fluxo autenticado com playwright-cli em {scheme}://{domain} e mapear rotas publicas/autenticadas "
        f"e endpoints observados em {hosts}, registrando evidencias e achados de autenticacao/sessao, controle de acesso/IDOR, "
        "logica e injecao para correcao. Nao ler/exibir cookies ou arquivos de sessao; usar playwright-cli via Bash; "
        "nao usar python3 -c/node -e; nao criar scripts/funcoes auxiliares; nao alterar dados da conta; "
        "usar traffic_search(host=...) para obter IDs reais antes de registrar achados."
    )
    default_description = (
        f"Alvo autorizado: {scheme}://{domain} ({manifest.get('environment', 'staging')}). Escopo permitido: {hosts}, porta(s) {ports}. "
        "Sessao autenticada pre-configurada em .playwright quando aplicavel; nao solicitar/exibir/ler cookies ou arquivos de sessao. "
        "Usar playwright-cli via Bash diretamente; nao usar python3 -c/node -e; nao criar scripts/funcoes auxiliares; "
        "nao usar regex com dominio escapado; acoes mutantes exigem aprovacao; respeitar a politica assinada e limites."
    )
    goal = args.goal_file.read_text(encoding="utf-8").strip() if args.goal_file else (args.goal or default_goal)
    description = args.description_file.read_text(encoding="utf-8").strip() if args.description_file else (args.description or default_description)
    task_name = args.name or f"{domain} - execucao via control"
    profile = PROFILES[args.profile]
    timeout = args.timeout if args.timeout is not None else profile["timeout"]
    constraints = [] if args.no_default_constraints else list(profile["constraints"])
    for raw in args.constraint:
        kind, sep, text = raw.partition(":")
        kind = kind.strip().lower()
        text = text.strip()
        if sep != ":" or kind not in ("allow", "deny") or not text:
            raise SystemExit(f"invalid --constraint (use allow:TEXT or deny:TEXT): {raw}")
        constraints.append((kind, text))
    body = {
        "name": task_name,
        "description": description,
        "goal": goal,
        "target_gate": not args.no_target_gate,
        "turbo": False,
        "timeout_seconds": max(int(timeout), 60),
        "plan_heartbeat_seconds": max(int(args.heartbeat), 1),
        "coverage_enabled": not args.no_coverage,
        "task_mode": "goal",
    }
    if args.dry_run:
        print(json.dumps({
            "dry_run": True, "request": body, "profile": args.profile, "constraints": constraints,
            "profile_min_budget": {"tokens": profile["min_tokens"], "turns": profile["min_turns"]},
            "budget_plan": _task_budget_plan(args.profile, {}, timeout),
            "policy": str(policy), "trusted_keys": str(trusted),
            "session_dir": None if args.no_session else str(session_dir), "manifest": str(manifest_path),
            "approval_mode": "manual-human-required",
        }, ensure_ascii=False, indent=2))
        return 0
    me = _request(args.url, "GET", "/control/me", token=token)
    runtime_budget = _runtime_budget(args.url, token)
    _check_profile_budget(args.profile, runtime_budget, allow_low_budget=args.allow_low_budget)
    budget_plan = _task_budget_plan(args.profile, runtime_budget, timeout)
    settings = _request(args.url, "GET", "/api/settings", token=token)
    capture = {"traffic_capture": bool(settings.get("traffic_capture")), "agent_traffic_binding": bool(settings.get("agent_traffic_binding"))}
    if args.require_capture and not (capture["traffic_capture"] and capture["agent_traffic_binding"]):
        raise SystemExit("capture/binding disabled; run scripts/configure_panel_capture.py --token ... first")
    created = _request(args.url, "POST", "/api/tasks", token=token, body=body)
    if not isinstance(created, dict) or not str(created.get("id", "")).isdigit():
        raise SystemExit("task creation did not return a numeric id")
    task_id = str(created["id"])
    paused_before_approval = False
    if args.pause_before_approval:
        _pause_task(args.url, token, task_id)
        paused_before_approval = True
        print(f"created task {task_id}; paused before approval", file=sys.stderr)
    print(f"created task {task_id}; configuring per-task hard budget", file=sys.stderr)
    budget_status = _configure_task_budget(args.url, token, task_id, budget_plan)
    print(f"created task {task_id}; injecting session/policy", file=sys.stderr)
    if not args.no_session:
        _inject_session(args.panel_container, task_id, session_dir)
    policy_out = _install_policy(task_id, policy, trusted, args.egress_image, args.audit_root)
    added_constraints = _add_constraints(args.url, token, task_id, constraints)
    approvals = _pending_approvals(args.url, token, task_id)
    # The target gate request is created asynchronously after task creation.
    observe_until = time.monotonic() + min(max(args.wait_timeout, 1.0), 10.0)
    while not approvals.get("control") and not approvals.get("intercept") and time.monotonic() < observe_until:
        time.sleep(1.0)
        approvals = _pending_approvals(args.url, token, task_id)
    if args.wait_approvals:
        deadline = time.monotonic() + max(args.wait_timeout, 1.0)
        while time.monotonic() < deadline:
            approvals = _pending_approvals(args.url, token, task_id)
            if not approvals.get("control") and not approvals.get("intercept"):
                break
            time.sleep(2.0)
    summary = {
        "task_id": task_id,
        "panel_url": f"/function/tasks/detail/?id={task_id}",
        "control_console_url": f"/control/ui/tasks/{task_id}",
        "approvals_url": f"/control/ui/approvals?task_id={task_id}",
        "policy_installed": policy_out,
        "session_injected": not args.no_session,
        "session_dir": None if args.no_session else str(session_dir),
        "capture": capture,
        "profile": args.profile,
        "runtime_budget": runtime_budget,
        "task_budget_plan": budget_plan,
        "task_budget_status": budget_status,
        "constraints": added_constraints,
        "operator": {"principal": me.get("principal"), "role": me.get("role")},
        "paused_before_approval": paused_before_approval,
        "pending_approvals": approvals,
        "resume_command": (
            f"curl --noproxy '*' -sS -X POST -H \"Authorization: Bearer $ARTEX_CONTROL_TOKEN\" "
            f"-H 'Content-Type: application/json' -d '{{\"action\":\"resume\"}}' "
            f"{args.url.rstrip('/')}/api/tasks/{task_id}/control"
        ),
        "approval_mode": "manual-human-required: approve target/scope in the panel and control approvals in the console; this script never auto-approves",
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
