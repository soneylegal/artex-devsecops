#!/usr/bin/env python3
import argparse
import getpass
import hashlib
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

DEFAULT_URL = f"http://127.0.0.1:{os.environ.get('ARTEX_ENGINE_PORT', '8787')}"


class CliError(Exception):
    pass


def request(base_url, method, path, *, body=None, token=None, raw=False):
    url = base_url.rstrip("/") + path
    data = json.dumps(body, separators=(",", ":")).encode("utf-8") if body is not None else None
    headers = {}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=30) as response:
            payload = response.read()
            if raw:
                return payload.decode("utf-8", errors="replace")
            try:
                return json.loads(payload.decode("utf-8")) if payload else None
            except (UnicodeDecodeError, json.JSONDecodeError):
                return payload.decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        payload = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(payload)
            message = parsed.get("error", {}).get("message") or parsed.get("error") or payload
        except (json.JSONDecodeError, AttributeError):
            message = payload
        raise CliError(f"HTTP {exc.code}: {str(message)[:300]}") from exc
    except (urllib.error.URLError, OSError) as exc:
        raise CliError(f"request failed: {type(exc).__name__}") from exc


def request_binary(base_url, path, *, token=None):
    url = base_url.rstrip("/") + path
    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, method="GET", headers=headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=60) as response:
            return response.read()
    except urllib.error.HTTPError as exc:
        payload = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(payload)
            message = parsed.get("error", {}).get("message") or parsed.get("error") or payload
        except (json.JSONDecodeError, AttributeError):
            message = payload
        raise CliError(f"HTTP {exc.code}: {str(message)[:300]}") from exc
    except (urllib.error.URLError, OSError) as exc:
        raise CliError(f"request failed: {type(exc).__name__}") from exc


def read_password(args):
    if getattr(args, "password_stdin", False):
        return sys.stdin.read().strip()
    if os.environ.get("ARTEX_CONTROL_PASSWORD"):
        return os.environ["ARTEX_CONTROL_PASSWORD"]
    if sys.stdin.isatty():
        return getpass.getpass("Password: ")
    raise CliError("provide --password-stdin or ARTEX_CONTROL_PASSWORD")


def token_for(args):
    token = getattr(args, "token", None) or os.environ.get("ARTEX_CONTROL_TOKEN")
    if not token:
        raise CliError("provide --token or ARTEX_CONTROL_TOKEN (use the login command to obtain one)")
    return token


def add_common(parser):
    parser.add_argument("--url", default=DEFAULT_URL)
    parser.add_argument("--token", default=None)


def add_audit_filters(parser):
    for name in ("principal", "token-id", "role", "event-type", "action", "permission", "decision", "since", "until"):
        parser.add_argument(f"--{name}", dest=name.replace("-", "_"))
    parser.add_argument("--after-seq", type=int)


def print_result(value, raw=False):
    if raw:
        sys.stdout.write(value)
        if value and not value.endswith("\n"):
            sys.stdout.write("\n")
        return
    json.dump(value, sys.stdout, ensure_ascii=False, sort_keys=True, indent=2)
    sys.stdout.write("\n")


def main(argv=None):
    parser = argparse.ArgumentParser(description="ARTEX control-plane RBAC/service-token/approval/budget/evidence/kill-switch/audit CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    login = sub.add_parser("login", help="authenticate a human user and print the session token")
    login.add_argument("--url", default=DEFAULT_URL)
    login.add_argument("--username", required=True)
    login.add_argument("--password-stdin", action="store_true")

    me = sub.add_parser("me")
    add_common(me)

    create_user = sub.add_parser("create-user")
    add_common(create_user)
    create_user.add_argument("--username", required=True)
    create_user.add_argument("--role", required=True)
    create_user.add_argument("--display-name", default="")
    create_user.add_argument("--password-stdin", action="store_true")

    assign_role = sub.add_parser("assign-role")
    add_common(assign_role)
    assign_role.add_argument("--username", required=True)
    assign_role.add_argument("--role", required=True)

    list_users = sub.add_parser("list-users")
    add_common(list_users)

    create_token = sub.add_parser("create-token")
    add_common(create_token)
    create_token.add_argument("--name", required=True)
    create_token.add_argument("--role", required=True)
    create_token.add_argument("--scope", action="append", default=[])
    create_token.add_argument("--expires-in-days", type=int, default=7)

    list_tokens = sub.add_parser("list-tokens")
    add_common(list_tokens)

    rotate = sub.add_parser("rotate-token")
    add_common(rotate)
    rotate.add_argument("--id", required=True)
    rotate.add_argument("--expires-in-days", type=int, default=None)

    revoke = sub.add_parser("revoke-token")
    add_common(revoke)
    revoke.add_argument("--id", required=True)

    verify = sub.add_parser("audit-verify")
    add_common(verify)

    query = sub.add_parser("audit-query")
    add_common(query)
    add_audit_filters(query)

    export = sub.add_parser("audit-export")
    add_common(export)
    add_audit_filters(export)
    export.add_argument("--format", choices=("jsonl", "json", "ocsf"), default="jsonl")
    export.add_argument("--output", type=Path)

    list_approvals = sub.add_parser("list-approvals")
    add_common(list_approvals)
    list_approvals.add_argument("--status", choices=("pending", "approved", "denied", "consumed", "expired"))
    list_approvals.add_argument("--task-id")
    list_approvals.add_argument("--limit", type=int, default=200)

    show_approval = sub.add_parser("show-approval")
    add_common(show_approval)
    show_approval.add_argument("--id", required=True)

    approve = sub.add_parser("approve")
    add_common(approve)
    approve.add_argument("--id", required=True)
    approve.add_argument("--reason", default="")

    deny = sub.add_parser("deny")
    add_common(deny)
    deny.add_argument("--id", required=True)
    deny.add_argument("--reason", default="")

    kill_switch = sub.add_parser("kill-switch")
    add_common(kill_switch)
    kill_switch.add_argument("--scope", choices=("global", "task"), default="global")
    kill_switch.add_argument("--task-id")
    kill_switch.add_argument("--reason", default="")
    group = kill_switch.add_mutually_exclusive_group()
    group.add_argument("--enable", action="store_true")
    group.add_argument("--disable", action="store_true")

    evaluate = sub.add_parser("evaluate")
    add_common(evaluate)
    evaluate.add_argument("--action-type", choices=("shell", "http"), default="shell")
    evaluate.add_argument("--task-id", default="")
    evaluate.add_argument("--argv-json", default="[]")
    evaluate.add_argument("--workdir", default="")
    evaluate.add_argument("--host", default="")
    evaluate.add_argument("--port", type=int, default=0)
    evaluate.add_argument("--method", default="GET")
    evaluate.add_argument("--path", default="/")
    evaluate.add_argument("--policy-digest", default="")

    budget_status = sub.add_parser("budget-status")
    add_common(budget_status)
    budget_status.add_argument("--task-id")
    budget_status.add_argument("--project")

    set_budget = sub.add_parser("set-budget")
    add_common(set_budget)
    set_budget.add_argument("--scope", choices=("task", "project"), required=True)
    set_budget.add_argument("--task-id")
    set_budget.add_argument("--project")
    set_budget.add_argument("--tokens", type=int)
    set_budget.add_argument("--cost-usd")
    set_budget.add_argument("--turns", type=int)
    set_budget.add_argument("--requests", type=int)
    set_budget.add_argument("--wall-clock-seconds", type=int)
    set_budget.add_argument("--reset", action="store_true")
    set_budget.add_argument("--reason", default="")

    reset_budget = sub.add_parser("reset-budget")
    add_common(reset_budget)
    reset_budget.add_argument("--scope", choices=("task", "project"), required=True)
    reset_budget.add_argument("--task-id")
    reset_budget.add_argument("--project")
    reset_budget.add_argument("--reason", default="")

    assign_project = sub.add_parser("assign-project")
    add_common(assign_project)
    assign_project.add_argument("--task-id", required=True)
    assign_project.add_argument("--project", required=True)
    assign_project.add_argument("--reason", default="")

    ev_exec = sub.add_parser("evidence-register-execution")
    add_common(ev_exec)
    ev_exec.add_argument("--task-id", required=True)
    ev_exec.add_argument("--project")
    ev_exec.add_argument("--run-id", action="append", default=[])
    ev_exec.add_argument("--provider", default="openai")
    ev_exec.add_argument("--model", required=True)
    ev_exec.add_argument("--prompt-stdin", action="store_true")
    ev_exec.add_argument("--prompt-hash")
    ev_exec.add_argument("--scope-digest")
    ev_exec.add_argument("--tool-version", action="append", default=[])
    ev_exec.add_argument("--started-at")
    ev_exec.add_argument("--finished-at")

    ev_find = sub.add_parser("evidence-create-finding")
    add_common(ev_find)
    ev_find.add_argument("--task-id", required=True)
    ev_find.add_argument("--project")
    ev_find.add_argument("--title", required=True)
    ev_find.add_argument("--severity", default="info")
    ev_find.add_argument("--description", default="")

    ev_add = sub.add_parser("evidence-add")
    add_common(ev_add)
    ev_add.add_argument("--finding-id", required=True)
    ev_add.add_argument("--role", default="proof")
    ev_add.add_argument("--request-file", type=Path)
    ev_add.add_argument("--response-file", type=Path)
    ev_add.add_argument("--request-text")
    ev_add.add_argument("--response-text")
    ev_add.add_argument("--quote", action="append", default=[])
    ev_add.add_argument("--verification-status", default="unverified")
    ev_add.add_argument("--verification-note", default="")

    ev_verify = sub.add_parser("evidence-verify")
    add_common(ev_verify)
    ev_verify.add_argument("--finding-id", required=True)
    ev_verify.add_argument("--status", choices=("verified", "rejected", "inconclusive"), required=True)
    ev_verify.add_argument("--note", default="")

    ev_list = sub.add_parser("evidence-list")
    add_common(ev_list)
    ev_list.add_argument("--task-id")
    ev_list.add_argument("--project")

    ev_show = sub.add_parser("evidence-show")
    add_common(ev_show)
    ev_show.add_argument("--finding-id", required=True)

    ev_bundle = sub.add_parser("evidence-bundle")
    add_common(ev_bundle)
    ev_bundle.add_argument("--task-id", required=True)
    ev_bundle.add_argument("--output", type=Path, required=True)

    ev_gc = sub.add_parser("evidence-gc")
    add_common(ev_gc)
    ev_gc.add_argument("--retention-days", type=int)
    ev_gc.add_argument("--task-id")
    ev_gc.add_argument("--dry-run", action="store_true")

    args = parser.parse_args(argv)
    try:
        if args.command == "login":
            password = read_password(args)
            result = request(
                args.url,
                "POST",
                "/api/auth/login",
                body={"username": args.username, "password": password},
            )
            if not isinstance(result, dict) or not result.get("token"):
                raise CliError("login did not return a token")
            print(result["token"])
            return 0
        token = token_for(args)
        if args.command == "me":
            print_result(request(args.url, "GET", "/control/me", token=token))
        elif args.command == "create-user":
            password = read_password(args)
            payload = {
                "username": args.username,
                "password": password,
                "role": args.role,
                "display_name": args.display_name,
            }
            print_result(request(args.url, "POST", "/control/users", body=payload, token=token))
        elif args.command == "assign-role":
            print_result(
                request(
                    args.url,
                    "PUT",
                    f"/control/users/{urllib.parse.quote(args.username, safe='')}/role",
                    body={"role": args.role},
                    token=token,
                )
            )
        elif args.command == "list-users":
            print_result(request(args.url, "GET", "/control/users", token=token))
        elif args.command == "create-token":
            payload = {
                "name": args.name,
                "role": args.role,
                "scopes": args.scope,
                "expires_in_days": args.expires_in_days,
            }
            print_result(request(args.url, "POST", "/control/tokens", body=payload, token=token))
        elif args.command == "list-tokens":
            print_result(request(args.url, "GET", "/control/tokens", token=token))
        elif args.command == "rotate-token":
            payload = {}
            if args.expires_in_days is not None:
                payload["expires_in_days"] = args.expires_in_days
            print_result(
                request(
                    args.url,
                    "POST",
                    f"/control/tokens/{urllib.parse.quote(args.id, safe='')}/rotate",
                    body=payload,
                    token=token,
                )
            )
        elif args.command == "revoke-token":
            print_result(
                request(
                    args.url,
                    "POST",
                    f"/control/tokens/{urllib.parse.quote(args.id, safe='')}/revoke",
                    body={},
                    token=token,
                )
            )
        elif args.command == "audit-verify":
            print_result(request(args.url, "GET", "/control/audit/verify", token=token))
        elif args.command in ("audit-query", "audit-export"):
            params = {}
            for key in ("principal", "token_id", "role", "event_type", "action", "permission", "decision", "since", "until", "after_seq"):
                value = getattr(args, key)
                if value is not None:
                    params[key] = value
            if args.command == "audit-query":
                query_string = urllib.parse.urlencode(params)
                path = "/control/audit/query" + (f"?{query_string}" if query_string else "")
                print_result(request(args.url, "GET", path, token=token))
            else:
                params["format"] = args.format
                query_string = urllib.parse.urlencode(params)
                path = "/control/audit/export" + (f"?{query_string}" if query_string else "")
                text = request(args.url, "GET", path, token=token, raw=True)
                if args.output:
                    args.output.write_text(text, encoding="utf-8")
                else:
                    print_result(text, raw=True)
        elif args.command == "list-approvals":
            params = {"limit": str(args.limit)}
            if args.status:
                params["status"] = args.status
            if args.task_id:
                params["task_id"] = args.task_id
            path = "/control/approvals?" + urllib.parse.urlencode(params)
            print_result(request(args.url, "GET", path, token=token))
        elif args.command == "show-approval":
            path = "/control/approvals/" + urllib.parse.quote(args.id, safe="")
            print_result(request(args.url, "GET", path, token=token))
        elif args.command in ("approve", "deny"):
            path = f"/control/approvals/{urllib.parse.quote(args.id, safe='')}/decide"
            payload = {"decision": "allow" if args.command == "approve" else "deny", "reason": args.reason}
            print_result(request(args.url, "POST", path, body=payload, token=token))
        elif args.command == "kill-switch":
            if not args.enable and not args.disable:
                print_result(request(args.url, "GET", "/control/kill-switch", token=token))
            else:
                payload = {
                    "scope": args.scope,
                    "task_id": args.task_id,
                    "enabled": bool(args.enable),
                    "reason": args.reason,
                }
                print_result(request(args.url, "POST", "/control/kill-switch", body=payload, token=token))
        elif args.command == "evaluate":
            if args.action_type == "shell":
                try:
                    argv = json.loads(args.argv_json)
                except json.JSONDecodeError as exc:
                    raise CliError(f"--argv-json must be a JSON array: {exc}") from exc
                if not isinstance(argv, list):
                    raise CliError("--argv-json must be a JSON array")
                payload = {
                    "action_type": "shell",
                    "task_id": args.task_id,
                    "argv": argv,
                    "workdir": args.workdir,
                }
            else:
                payload = {
                    "action_type": "http",
                    "task_id": args.task_id,
                    "host": args.host,
                    "port": args.port,
                    "method": args.method,
                    "path": args.path,
                    "policy_digest": args.policy_digest,
                }
            print_result(request(args.url, "POST", "/control/policy/evaluate", body=payload, token=token))
        elif args.command == "budget-status":
            params = {}
            if args.task_id:
                params["task_id"] = args.task_id
            if args.project:
                params["project"] = args.project
            query_string = urllib.parse.urlencode(params)
            path = "/control/budgets/status" + (f"?{query_string}" if query_string else "")
            print_result(request(args.url, "GET", path, token=token))
        elif args.command == "set-budget":
            limits = {}
            for key, value in (
                ("tokens", args.tokens),
                ("cost_usd", args.cost_usd),
                ("turns", args.turns),
                ("requests", args.requests),
                ("wall_clock_seconds", args.wall_clock_seconds),
            ):
                if value is not None:
                    limits[key] = value
            payload = {
                "scope": args.scope,
                "task_id": args.task_id,
                "project": args.project,
                "limits": limits,
                "reset": bool(args.reset),
                "reason": args.reason,
            }
            print_result(request(args.url, "POST", "/control/budgets/limits", body=payload, token=token))
        elif args.command == "reset-budget":
            payload = {
                "scope": args.scope,
                "task_id": args.task_id,
                "project": args.project,
                "reason": args.reason,
            }
            print_result(request(args.url, "POST", "/control/budgets/reset", body=payload, token=token))
        elif args.command == "assign-project":
            payload = {"task_id": args.task_id, "project": args.project, "reason": args.reason}
            print_result(
                request(args.url, "POST", "/control/budgets/projects/assign", body=payload, token=token)
            )
        elif args.command == "evidence-register-execution":
            tools = {}
            for item in args.tool_version:
                if "=" not in item or not item.split("=", 1)[0].strip():
                    raise CliError("--tool-version must be name=version")
                name, version = item.split("=", 1)
                tools[name.strip()] = version.strip()
            payload = {
                "task_id": args.task_id,
                "project": args.project,
                "run_ids": args.run_id,
                "provider": args.provider,
                "model": args.model,
                "prompt_hash": args.prompt_hash,
                "scope_digest": args.scope_digest,
                "tool_versions": tools,
                "started_at": args.started_at,
                "finished_at": args.finished_at,
            }
            if args.prompt_stdin:
                payload["prompt"] = sys.stdin.read()
            print_result(
                request(args.url, "POST", "/control/evidence/executions", body=payload, token=token)
            )
        elif args.command == "evidence-create-finding":
            payload = {
                "task_id": args.task_id,
                "project": args.project,
                "title": args.title,
                "severity": args.severity,
                "description": args.description,
            }
            print_result(
                request(args.url, "POST", "/control/evidence/findings", body=payload, token=token)
            )
        elif args.command == "evidence-add":
            if args.request_file and args.request_text is not None:
                raise CliError("use --request-file or --request-text, not both")
            if args.response_file and args.response_text is not None:
                raise CliError("use --response-file or --response-text, not both")
            request_value = args.request_text
            response_value = args.response_text
            if args.request_file:
                request_value = args.request_file.read_text(encoding="utf-8", errors="replace")
            if args.response_file:
                response_value = args.response_file.read_text(encoding="utf-8", errors="replace")
            payload = {
                "role": args.role,
                "request": request_value if request_value is not None else "",
                "response": response_value if response_value is not None else "",
                "quotes": args.quote,
                "verification_status": args.verification_status,
                "verification_note": args.verification_note,
            }
            path = f"/control/evidence/findings/{urllib.parse.quote(args.finding_id, safe='')}/evidence"
            print_result(request(args.url, "POST", path, body=payload, token=token))
        elif args.command == "evidence-verify":
            path = f"/control/evidence/findings/{urllib.parse.quote(args.finding_id, safe='')}/verify"
            payload = {"verification_status": args.status, "note": args.note}
            print_result(request(args.url, "POST", path, body=payload, token=token))
        elif args.command == "evidence-list":
            params = {}
            if args.task_id:
                params["task_id"] = args.task_id
            if args.project:
                params["project"] = args.project
            query_string = urllib.parse.urlencode(params)
            path = "/control/evidence/findings" + (f"?{query_string}" if query_string else "")
            print_result(request(args.url, "GET", path, token=token))
        elif args.command == "evidence-show":
            path = f"/control/evidence/findings/{urllib.parse.quote(args.finding_id, safe='')}"
            print_result(request(args.url, "GET", path, token=token))
        elif args.command == "evidence-bundle":
            query_string = urllib.parse.urlencode({"task_id": args.task_id})
            data = request_binary(args.url, f"/control/evidence/bundle?{query_string}", token=token)
            args.output.write_bytes(data)
            print_result({"output": str(args.output), "bytes": len(data), "sha256": "sha256:" + hashlib.sha256(data).hexdigest()})
        elif args.command == "evidence-gc":
            payload = {"retention_days": args.retention_days, "task_id": args.task_id, "dry_run": bool(args.dry_run)}
            print_result(request(args.url, "POST", "/control/evidence/gc", body=payload, token=token))
        return 0
    except CliError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
