"""Read-only task/budget/deadline/finding summary adapter for the control console.

Panel tasks and their findings/traffic live in the upstream ARTEX database; this
module only reads them through the same PostgreSQL connection used by the
control plane. It never writes BaaRai tables and never exposes cookies or
session files.
"""
import os
import re
from datetime import datetime, timezone

TASK_ID_RE = re.compile(r"^[0-9]+$")
TERMINAL_STATUSES = {"done", "completed", "timeout", "failed", "cancelled", "canceled", "archived"}
SEVERITIES = ("critical", "high", "medium", "low", "info")
STATUS_LABELS = {
    "created": "criada",
    "running": "em execução",
    "paused": "pausada",
    "done": "concluída",
    "completed": "concluída",
    "timeout": "encerrada",
    "failed": "falhou",
    "cancelled": "cancelada",
    "canceled": "cancelada",
    "archived": "arquivada",
}


class TaskSummaryError(Exception):
    pass


class NotFoundError(TaskSummaryError):
    pass


class ValidationError(TaskSummaryError):
    pass


def _iso(value):
    if value is None:
        return None
    if hasattr(value, "astimezone"):
        return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    return str(value)


def _int_env(name, default):
    try:
        value = int(os.environ.get(name, str(default)))
        return max(0, value)
    except (TypeError, ValueError):
        return default


def _as_bool(value):
    return str(value or "").strip().lower() in ("1", "true", "yes", "on")


def _safe_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


class TaskSummaryStore:
    def __init__(self, *, host=None, port=None, user=None, password=None, dbname=None, sslmode=None):
        self.host = host if host is not None else os.environ.get("ARTEX_PG_HOST", "postgres")
        self.port = int(port if port is not None else os.environ.get("ARTEX_PG_PORT", "5432"))
        self.user = user if user is not None else os.environ.get("ARTEX_PG_USER", "artex")
        self.password = password if password is not None else os.environ.get("ARTEX_PG_PASSWORD", "")
        self.dbname = dbname if dbname is not None else os.environ.get("ARTEX_PG_DBNAME", "artex")
        self.sslmode = sslmode if sslmode is not None else os.environ.get("ARTEX_PG_SSLMODE", "disable")

    def _connect(self):
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as exc:
            raise TaskSummaryError("psycopg dependency is not installed") from exc
        try:
            return psycopg.connect(
                host=self.host, port=self.port, user=self.user, password=self.password,
                dbname=self.dbname, sslmode=self.sslmode, connect_timeout=5, row_factory=dict_row,
            )
        except Exception as exc:
            raise TaskSummaryError(f"task summary store unavailable: {type(exc).__name__}") from exc

    def _runtime_limits(self):
        return {
            "tokens": _int_env("ARTEX_TASK_BUDGET_TOKENS", 0),
            "turns": _int_env("ARTEX_TASK_BUDGET_TURNS", 0),
            "reserve_tokens": 0,
            "reserve_turns": 0,
            "intent_tokens": _int_env("ARTEX_INTENT_BUDGET_TOKENS", 0),
            "intent_turns": _int_env("ARTEX_INTENT_BUDGET_TURNS", 0),
        }

    def _limits_with_reserve(self):
        limits = self._runtime_limits()
        if limits["tokens"]:
            limits["reserve_tokens"] = max(int(limits["tokens"] * 0.05), 0)
        if limits["turns"]:
            limits["reserve_turns"] = max(int(limits["turns"] * 0.05), 0)
        return limits

    def _capture_settings(self, cur):
        values = {}
        try:
            cur.execute("SELECT key, value FROM settings WHERE key IN ('traffic_capture','agent_traffic_binding')")
            for row in cur.fetchall():
                values[row["key"]] = _as_bool(row["value"])
        except Exception:
            pass
        return {
            "traffic_capture": bool(values.get("traffic_capture", False)),
            "agent_traffic_binding": bool(values.get("agent_traffic_binding", False)),
        }

    def _validate_task_id(self, task_id):
        raw = str(task_id or "").strip()
        if not TASK_ID_RE.fullmatch(raw):
            raise ValidationError("invalid task id")
        return raw

    def _task_row(self, cur, task_id):
        cur.execute(
            """SELECT id, name, description, goal, exploration_id, status, paused, paused_at, queued,
                      timeout_seconds, plan_heartbeat_seconds, coverage_enabled, target_gate, turbo,
                      task_mode, created_at, first_run_at, deadline_at, completed_at, archived_at,
                      updated_at, end_reason
               FROM tasks WHERE id=%s AND deleted_at IS NULL""",
            (int(task_id),),
        )
        row = cur.fetchone()
        if not row:
            raise NotFoundError("task not found")
        return row

    def _usage(self, cur, task_ids):
        if not task_ids:
            return {}
        try:
            cur.execute(
                """SELECT task_id,
                          COALESCE(SUM(input_tokens),0)::bigint AS input_tokens,
                          COALESCE(SUM(output_tokens),0)::bigint AS output_tokens,
                          COALESCE(SUM(cache_read),0)::bigint AS cache_read_tokens,
                          COALESCE(SUM(cache_write),0)::bigint AS cache_write_tokens,
                          COUNT(*)::bigint AS turns
                   FROM llm_usage WHERE task_id = ANY(%s) GROUP BY task_id""",
                ([str(item) for item in task_ids],),
            )
            return {str(row["task_id"]): row for row in cur.fetchall()}
        except Exception:
            return {}

    def _goal_counts(self, cur, exploration_ids):
        ids = sorted({int(item) for item in exploration_ids if item is not None})
        if not ids:
            return {}
        try:
            cur.execute(
                """SELECT exploration_id,
                          COUNT(*) FILTER (WHERE kind='goal')::int AS total,
                          COUNT(*) FILTER (WHERE kind='goal' AND state='met')::int AS met
                   FROM exploration_nodes WHERE exploration_id = ANY(%s) GROUP BY exploration_id""",
                (ids,),
            )
            return {int(row["exploration_id"]): row for row in cur.fetchall()}
        except Exception:
            return {}

    def _finding_counts(self, cur, task_ids):
        ids = [int(item) for item in task_ids if str(item).isdigit()]
        if not ids:
            return {}
        try:
            cur.execute(
                """SELECT task_id, severity, verification_status, COUNT(*)::int AS n
                   FROM findings WHERE task_id = ANY(%s)
                   GROUP BY task_id, severity, verification_status""",
                (ids,),
            )
            result = {}
            for row in cur.fetchall():
                item = result.setdefault(int(row["task_id"]), {sev: 0 for sev in SEVERITIES})
                sev = str(row["severity"] or "info").lower()
                item[sev] = item.get(sev, 0) + int(row["n"])
                item["_total"] = item.get("_total", 0) + int(row["n"])
                item["_verified"] = item.get("_verified", 0) + (int(row["n"]) if str(row.get("verification_status") or "") == "verified" else 0)
            return result
        except Exception:
            return {}

    def _approval_counts(self, cur, task_ids):
        if not task_ids:
            return {}
        try:
            cur.execute(
                """SELECT task_id, COUNT(*)::int AS n
                   FROM control.approval_requests
                   WHERE task_id = ANY(%s) AND status='pending' AND expires_at > now()
                   GROUP BY task_id""",
                ([str(item) for item in task_ids],),
            )
            return {str(row["task_id"]): int(row["n"]) for row in cur.fetchall()}
        except Exception:
            return {}

    def _summarize(self, row, *, usage, goals, findings, approvals, capture, limits, now):
        task_id = str(row["id"])
        tokens = usage or {}
        input_tokens = _safe_int(tokens.get("input_tokens"))
        output_tokens = _safe_int(tokens.get("output_tokens"))
        cache_read = _safe_int(tokens.get("cache_read_tokens"))
        cache_write = _safe_int(tokens.get("cache_write_tokens"))
        tokens_used = input_tokens + output_tokens
        turns_used = _safe_int(tokens.get("turns"))
        goal_info = goals or {}
        finding_info = {sev: _safe_int((findings or {}).get(sev)) for sev in SEVERITIES}
        finding_info["total"] = _safe_int((findings or {}).get("_total"))
        finding_info["verified"] = _safe_int((findings or {}).get("_verified"))
        finding_info["pending_verification"] = max(finding_info["total"] - finding_info["verified"], 0)
        if not finding_info["total"]:
            finding_info["total"] = sum(finding_info[sev] for sev in SEVERITIES)
        status = str(row.get("status") or "")
        end_reason = str(row.get("end_reason") or "")
        terminal = status in TERMINAL_STATUSES or row.get("completed_at") is not None
        limit_hit = None
        if not terminal:
            limit_hit = None
        elif end_reason == "budget":
            if limits["tokens"] and tokens_used >= limits["tokens"] - limits["reserve_tokens"]:
                limit_hit = "tokens_reserve"
            elif limits["turns"] and turns_used >= limits["turns"] - limits["reserve_turns"]:
                limit_hit = "turns_reserve"
            else:
                limit_hit = "budget"
        elif end_reason:
            limit_hit = end_reason
        elif status in ("timeout", "failed"):
            limit_hit = "deadline" if status == "timeout" else "runtime_failure"
        created = row.get("created_at")
        completed = row.get("completed_at")
        elapsed = None
        try:
            if created is not None:
                end = completed or now
                elapsed = max(int((end - created).total_seconds()), 0)
        except (TypeError, AttributeError):
            elapsed = None
        deadline = row.get("deadline_at")
        deadline_remaining = None
        try:
            if deadline is not None:
                deadline_remaining = int((deadline - now).total_seconds())
        except (TypeError, AttributeError):
            deadline_remaining = None
        if limit_hit == "tokens_reserve":
            status_label = "encerrada por orçamento (tokens)"
        elif limit_hit == "turns_reserve":
            status_label = "encerrada por orçamento (turns)"
        elif limit_hit == "budget":
            status_label = "encerrada por orçamento (limite histórico)"
        elif limit_hit == "deadline":
            status_label = "encerrada por deadline"
        elif row.get("paused"):
            status_label = "pausada"
        elif terminal:
            status_label = STATUS_LABELS.get(status, status or "encerrada")
        else:
            status_label = "em execução"
        warnings = []
        if row.get("paused"):
            warnings.append("paused")
        if not terminal:
            if limits["tokens"] and tokens_used >= max(limits["tokens"] - limits["reserve_tokens"], 0):
                warnings.append("tokens_reserve")
            elif limits["tokens"] and tokens_used >= int(limits["tokens"] * 0.8):
                warnings.append("tokens_80")
            if limits["turns"] and turns_used >= max(limits["turns"] - limits["reserve_turns"], 0):
                warnings.append("turns_reserve")
            if deadline_remaining is not None and deadline_remaining <= 600:
                warnings.append("deadline_soon")
        if not capture.get("traffic_capture"):
            warnings.append("capture_off")
        remaining_tokens = max(limits["tokens"] - tokens_used, 0) if limits["tokens"] else None
        remaining_turns = max(limits["turns"] - turns_used, 0) if limits["turns"] else None
        return {
            "id": task_id,
            "name": row.get("name") or "",
            "goal": row.get("goal") or "",
            "status": status,
            "status_label": status_label,
            "terminal": terminal,
            "paused": bool(row.get("paused")),
            "paused_at": _iso(row.get("paused_at")),
            "queued": bool(row.get("queued")),
            "end_reason": end_reason or None,
            "limit_hit": limit_hit,
            "created_at": _iso(created),
            "completed_at": _iso(completed),
            "deadline_at": _iso(deadline),
            "timeout_seconds": _safe_int(row.get("timeout_seconds")),
            "elapsed_seconds": elapsed,
            "deadline_remaining_seconds": deadline_remaining,
            "goals": {"total": _safe_int(goal_info.get("total")), "met": _safe_int(goal_info.get("met"))},
            "findings": finding_info,
            "approvals_pending": _safe_int(approvals),
            "capture": capture,
            "tokens": {
                "input": input_tokens,
                "output": output_tokens,
                "cache_read": cache_read,
                "cache_write": cache_write,
                "used": tokens_used,
                "limit": limits["tokens"] or None,
                "remaining": remaining_tokens,
                "reserve": limits["reserve_tokens"] or None,
            },
            "turns": {
                "used": turns_used,
                "limit": limits["turns"] or None,
                "remaining": remaining_turns,
                "reserve": limits["reserve_turns"] or None,
            },
            "warnings": warnings,
            "panel_url": f"/function/tasks/detail/?id={task_id}",
            "control_budget_url": f"/control/budgets/status?task_id={task_id}",
        }

    def list_tasks(self, *, limit=100, include_archived=False, status=None):
        try:
            limit = max(1, min(int(limit or 100), 200))
        except (TypeError, ValueError) as exc:
            raise ValidationError("limit must be an integer") from exc
        clauses = ["deleted_at IS NULL"]
        params = []
        if not include_archived:
            clauses.append("archived_at IS NULL")
        if status:
            clauses.append("status=%s")
            params.append(str(status))
        where = " AND ".join(clauses)
        now = datetime.now(timezone.utc)
        limits = self._limits_with_reserve()
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""SELECT id, name, description, goal, exploration_id, status, paused, paused_at, queued,
                               timeout_seconds, plan_heartbeat_seconds, coverage_enabled, target_gate, turbo,
                               task_mode, created_at, first_run_at, deadline_at, completed_at, archived_at,
                               updated_at, end_reason
                        FROM tasks WHERE {where} ORDER BY id DESC LIMIT %s""",
                    (*params, limit),
                )
                rows = cur.fetchall()
                ids = [str(row["id"]) for row in rows]
                usage = self._usage(cur, ids)
                goals = self._goal_counts(cur, [row.get("exploration_id") for row in rows])
                findings = self._finding_counts(cur, ids)
                approvals = self._approval_counts(cur, ids)
                capture = self._capture_settings(cur)
        tasks = [
            self._summarize(
                row,
                usage=usage.get(str(row["id"])),
                goals=goals.get(row.get("exploration_id")) if row.get("exploration_id") is not None else None,
                findings=findings.get(int(row["id"])),
                approvals=approvals.get(str(row["id"]), 0),
                capture=capture,
                limits=limits,
                now=now,
            )
            for row in rows
        ]
        return {"tasks": tasks, "count": len(tasks), "runtime_limits": limits, "capture": capture}

    def task_summary(self, task_id):
        task_id = self._validate_task_id(task_id)
        now = datetime.now(timezone.utc)
        limits = self._limits_with_reserve()
        with self._connect() as conn:
            with conn.cursor() as cur:
                row = self._task_row(cur, task_id)
                usage = self._usage(cur, [task_id]).get(task_id)
                goals = self._goal_counts(cur, [row.get("exploration_id")]).get(row.get("exploration_id"))
                findings = self._finding_counts(cur, [task_id]).get(int(task_id))
                approvals = self._approval_counts(cur, [task_id]).get(task_id, 0)
                capture = self._capture_settings(cur)
        return self._summarize(
            row, usage=usage, goals=goals, findings=findings, approvals=approvals,
            capture=capture, limits=limits, now=now,
        )

    def task_findings(self, task_id):
        task_id = self._validate_task_id(task_id)
        with self._connect() as conn:
            with self._cursor_to_task(conn, task_id):
                with conn.cursor() as cur:
                    cur.execute(
                        """SELECT f.id, f.node_id, f.vulnclass, f.name, f.severity, f.status, f.summary,
                                  f.worker, f.created_at, f.verification_status, f.verification_note,
                                  f.poe_level, f.report_state, f.evidence_version, f.report_evidence_version,
                                  length(COALESCE(f.report,''))::int AS report_length,
                                  COALESCE(json_agg(json_build_object(
                                      'snapshot_id', b.snapshot_id,
                                      'source_traffic_id', s.source_traffic_id,
                                      'role', b.role,
                                      'note', b.note,
                                      'position', b.position
                                  ) ORDER BY b.position, b.id) FILTER (WHERE b.id IS NOT NULL), '[]'::json) AS bindings
                           FROM findings f
                           LEFT JOIN finding_traffic_bindings b ON b.finding_id=f.id
                           LEFT JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id
                           WHERE f.task_id=%s
                           GROUP BY f.id
                           ORDER BY CASE lower(f.severity) WHEN 'critical' THEN 0 WHEN 'high' THEN 1
                                    WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, f.id""",
                        (int(task_id),),
                    )
                    rows = cur.fetchall()
        findings = []
        for row in rows:
            bindings = row.get("bindings")
            if isinstance(bindings, str):
                try:
                    import json
                    bindings = json.loads(bindings)
                except Exception:
                    bindings = []
            findings.append({
                "id": str(row["id"]),
                "node_id": row.get("node_id"),
                "vulnclass": row.get("vulnclass") or "",
                "name": row.get("name") or "",
                "severity": str(row.get("severity") or "info").lower(),
                "status": row.get("status") or "",
                "summary": (row.get("summary") or "")[:8000],
                "worker": row.get("worker") or "",
                "created_at": _iso(row.get("created_at")),
                "verification_status": row.get("verification_status") or "",
                "verification_note": (row.get("verification_note") or "")[:2000],
                "poe_level": row.get("poe_level"),
                "report_state": row.get("report_state") or "",
                "evidence_version": row.get("evidence_version"),
                "report_evidence_version": row.get("report_evidence_version"),
                "report_length": _safe_int(row.get("report_length")),
                "bindings": bindings or [],
                "binding_count": len(bindings or []),
            })
        return {"task_id": task_id, "findings": findings, "count": len(findings)}

    def _cursor_to_task(self, conn, task_id):
        # Context manager that verifies the task exists before querying findings.
        class _Ctx:
            def __enter__(self_inner):
                with conn.cursor() as cur:
                    self._task_row(cur, task_id)
                return self_inner

            def __exit__(self_inner, exc_type, exc, tb):
                return False
        return _Ctx()

    def build_report(self, task_id, fmt="json"):
        task_id = self._validate_task_id(task_id)
        summary = self.task_summary(task_id)
        findings = self.task_findings(task_id)["findings"]
        report = {
            "schema_version": "artex.task-report/v1",
            "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "source_of_truth": "ARTEX upstream task/findings/traffic",
            "task": summary,
            "findings": findings,
            "limitations": [
                "Read-only adapter over the ARTEX upstream task database; no control evidence mirror.",
                "Traffic bodies are not included; bindings reference captured snapshots in the traffic store.",
                "Findings with verification_status not verified remain pending verification.",
            ],
        }
        if str(fmt or "json").lower() != "markdown":
            return report
        lines = [
            f"# Relatório da task #{summary['id']} — {summary['name']}",
            "",
            f"- Status: **{summary['status_label']}** (`{summary['status']}`)"
            + (f"; motivo: `{summary['limit_hit']}`" if summary.get("limit_hit") else ""),
            f"- Criada em: {summary.get('created_at') or '—'}",
            f"- Concluída em: {summary.get('completed_at') or '—'}",
            f"- Deadline: {summary.get('deadline_at') or '—'} (restante: {summary.get('deadline_remaining_seconds')}s)",
            f"- Objetivo: {summary.get('goal') or '—'}",
            f"- Goals: {summary['goals']['met']}/{summary['goals']['total']}",
            f"- Achados: {summary['findings']['total']} "
            f"(critical={summary['findings']['critical']}, high={summary['findings']['high']}, "
            f"medium={summary['findings']['medium']}, low={summary['findings']['low']}; "
            f"verified={summary['findings']['verified']}, pending={summary['findings']['pending_verification']})",
            f"- Captura de tráfego: {summary['capture']['traffic_capture']} "
            f"(binding automático: {summary['capture']['agent_traffic_binding']})",
            f"- Orçamento runtime: tokens {summary['tokens']['used']}/{summary['tokens']['limit']} "
            f"(restante {summary['tokens']['remaining']}, reserva {summary['tokens']['reserve']}); "
            f"turns {summary['turns']['used']}/{summary['turns']['limit']} "
            f"(restante {summary['turns']['remaining']}, reserva {summary['turns']['reserve']})",
            f"- Aprovações de controle pendentes: {summary['approvals_pending']}",
            "",
            "## Achados",
            "",
        ]
        if not findings:
            lines.append("_Nenhum achado registrado._")
        for item in findings:
            lines.extend([
                f"### [{item['severity'].upper()}] #{item['id']} — {item['name'] or item['vulnclass'] or 'finding'}",
                f"- Status: `{item['status']}`; verificação: `{item['verification_status']}`; "
                f"PoE: `{item['poe_level']}`; report_state: `{item['report_state']}`; "
                f"bindings de tráfego: `{item['binding_count']}`",
                "",
                item.get("summary") or "",
                "",
            ])
            if item.get("bindings"):
                lines.append("Bindings: " + ", ".join(
                    f"{b.get('role') or 'proof'}:{b.get('source_traffic_id') or b.get('snapshot_id')}"
                    for b in item["bindings"]
                ))
                lines.append("")
        lines.extend([
            "## Limitações",
            "",
            *[f"- {item}" for item in report["limitations"]],
            "",
        ])
        return "\n".join(lines)
