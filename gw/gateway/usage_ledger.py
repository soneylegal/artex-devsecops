import json
import os
import re
import time
from datetime import date, datetime, timezone

from gateway import budget_policy

TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
PROJECT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/\-]{0,63}$")
DAY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
CALL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$")
LLM_WORKERS = ("planner", "worker", "judge", "compactor")
VALID_SOURCES = ("llm", "scan", "gateway")
GATEWAY_METADATA_KEYS = frozenset({
    "provider", "profile", "classification", "route_reason", "fallback_count",
    "redaction_total", "redaction_categories", "status", "worker", "profile_name",
})
SCHEMA = "artex.usage-ledger/v1"

SCHEMA_STATEMENTS = (
    "CREATE SCHEMA IF NOT EXISTS control",
    """CREATE TABLE IF NOT EXISTS control.usage_ledger (
    id BIGSERIAL PRIMARY KEY,
    source TEXT NOT NULL,
    source_id TEXT NOT NULL,
    task_id TEXT,
    project TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT 'unknown',
    day DATE NOT NULL,
    input_tokens BIGINT NOT NULL DEFAULT 0,
    output_tokens BIGINT NOT NULL DEFAULT 0,
    tokens BIGINT NOT NULL DEFAULT 0,
    turns INTEGER NOT NULL DEFAULT 0,
    requests BIGINT NOT NULL DEFAULT 0,
    cost_micros BIGINT NOT NULL DEFAULT 0,
    cost_estimated BOOLEAN NOT NULL DEFAULT TRUE,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (source, source_id)
)""",
    """CREATE INDEX IF NOT EXISTS control_usage_ledger_task
    ON control.usage_ledger (task_id, day)""",
    """CREATE INDEX IF NOT EXISTS control_usage_ledger_project
    ON control.usage_ledger (project, day, model)""",
    """CREATE TABLE IF NOT EXISTS control.usage_daily (
    day DATE NOT NULL,
    project TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT 'unknown',
    source TEXT NOT NULL,
    input_tokens BIGINT NOT NULL DEFAULT 0,
    output_tokens BIGINT NOT NULL DEFAULT 0,
    tokens BIGINT NOT NULL DEFAULT 0,
    turns BIGINT NOT NULL DEFAULT 0,
    requests BIGINT NOT NULL DEFAULT 0,
    cost_micros BIGINT NOT NULL DEFAULT 0,
    cost_estimated BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (day, project, model, source)
)""",
    """CREATE INDEX IF NOT EXISTS control_usage_daily_project
    ON control.usage_daily (project, day)""",
)


class UsageLedgerError(Exception):
    pass


class UsageValidationError(UsageLedgerError):
    pass


class UsageStoreError(UsageLedgerError):
    pass


def _iso(value):
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    return str(value)


def _clean_task(value):
    if value is None or value == "":
        return None
    if not isinstance(value, str) or not TASK_ID_RE.match(value.strip()):
        raise UsageValidationError("invalid task_id")
    return value.strip()


def _clean_project(value):
    if value is None or value == "":
        return ""
    if not isinstance(value, str) or not PROJECT_RE.match(value.strip()):
        raise UsageValidationError("invalid project")
    return value.strip()


def _clean_model(value):
    text = str(value or "unknown").strip()
    if not text or len(text) > 64 or not MODEL_RE.match(text):
        return "unknown"
    return text


def _clean_day(value, field="day"):
    if isinstance(value, date):
        return value
    if not isinstance(value, str) or not DAY_RE.match(value):
        raise UsageValidationError(f"{field} must be YYYY-MM-DD")
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise UsageValidationError(f"{field} is invalid") from exc


def _clean_call_id(value):
    if not isinstance(value, str) or not CALL_ID_RE.match(value.strip()):
        raise UsageValidationError("invalid call_id")
    return value.strip()


def _nonnegative_int(value, field, *, default=0, maximum=10**15):
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > maximum:
        raise UsageValidationError(f"{field} must be a non-negative integer")
    return value


def _gateway_metadata(value):
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise UsageValidationError("metadata must be an object")
    cleaned = {}
    for key in sorted(GATEWAY_METADATA_KEYS & set(value)):
        item = value.get(key)
        if isinstance(item, bool):
            cleaned[key] = item
        elif isinstance(item, int):
            cleaned[key] = max(min(item, 10**12), -(10**12))
        elif isinstance(item, str):
            cleaned[key] = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in item).strip()[:128]
        else:
            continue
    return cleaned


def _day_from_ts(value):
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).date()
    if isinstance(value, date):
        return value
    if isinstance(value, str) and value:
        try:
            parsed = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc).date()
        except ValueError:
            pass
    return datetime.now(timezone.utc).date()


class UsageLedger:
    def __init__(self, *, host=None, port=None, user=None, password=None, dbname=None, sslmode=None, price_input_per_m=None, price_output_per_m=None):
        self.host = host if host is not None else os.environ.get("ARTEX_PG_HOST", "postgres")
        self.port = int(port if port is not None else os.environ.get("ARTEX_PG_PORT", "5432"))
        self.user = user if user is not None else os.environ.get("ARTEX_PG_USER", "artex")
        self.password = password if password is not None else os.environ.get("ARTEX_PG_PASSWORD", "")
        self.dbname = dbname if dbname is not None else os.environ.get("ARTEX_PG_DBNAME", "artex")
        self.sslmode = sslmode if sslmode is not None else os.environ.get("ARTEX_PG_SSLMODE", "disable")
        env_in, env_out = budget_policy.price_from_env()
        self.price_input_per_m = float(env_in if price_input_per_m is None else price_input_per_m)
        self.price_output_per_m = float(env_out if price_output_per_m is None else price_output_per_m)

    def _connect(self):
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as exc:
            raise UsageStoreError("psycopg dependency is not installed") from exc
        try:
            return psycopg.connect(
                host=self.host, port=self.port, user=self.user, password=self.password,
                dbname=self.dbname, sslmode=self.sslmode, connect_timeout=5, row_factory=dict_row,
            )
        except Exception as exc:
            raise UsageStoreError(f"database unavailable: {type(exc).__name__}") from exc

    def initialize(self, *, retries=30, delay=1.0):
        last_error = None
        for _ in range(retries):
            try:
                with self._connect() as conn:
                    with conn.cursor() as cur:
                        for statement in SCHEMA_STATEMENTS:
                            cur.execute(statement)
                    conn.commit()
                return
            except Exception as exc:
                last_error = exc
                time.sleep(delay)
        raise UsageStoreError(f"usage ledger initialization failed: {type(last_error).__name__}") from last_error

    def _price_for_profile(self, cur, profile_name, table_exists, columns):
        if profile_name and table_exists and {"price_input_per_m", "price_output_per_m"} <= columns:
            cur.execute("SELECT price_input_per_m, price_output_per_m FROM public.llm_profiles WHERE name=%s ORDER BY id LIMIT 1", (profile_name,))
            row = cur.fetchone()
            if row:
                pin = float(row.get("price_input_per_m") or 0)
                pout = float(row.get("price_output_per_m") or 0)
                if pin > 0 or pout > 0:
                    return pin, pout
        return self.price_input_per_m, self.price_output_per_m

    def _task_project(self, cur, task_id):
        cur.execute("SELECT to_regclass('control.task_projects') AS t")
        if not (cur.fetchone() or {}).get("t"):
            return ""
        cur.execute("SELECT project FROM control.task_projects WHERE task_id=%s", (task_id,))
        row = cur.fetchone()
        return (row or {}).get("project") or ""

    def _recompute_daily(self, cur, now=None):
        now = now or datetime.now(timezone.utc)
        cur.execute("DELETE FROM control.usage_daily")
        cur.execute(
            """INSERT INTO control.usage_daily
               (day, project, model, source, input_tokens, output_tokens, tokens, turns, requests,
                cost_micros, cost_estimated, updated_at)
               SELECT day, project, model, source,
                      SUM(input_tokens), SUM(output_tokens), SUM(tokens), SUM(turns), SUM(requests),
                      SUM(cost_micros), BOOL_AND(cost_estimated), %s
               FROM control.usage_ledger
               GROUP BY day, project, model, source""",
            (now,),
        )

    def sync_llm_usage(self, *, task_id=None):
        task_id = _clean_task(task_id) if task_id is not None else None
        now = datetime.now(timezone.utc)
        inserted = 0
        with self._connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT to_regclass('public.llm_usage') AS t")
                    if not (cur.fetchone() or {}).get("t"):
                        return 0
                    cur.execute("SELECT column_name FROM information_schema.columns WHERE table_schema='public' AND table_name='llm_usage'")
                    columns = {row["column_name"] for row in cur.fetchall()}
                    cur.execute("SELECT to_regclass('public.llm_profiles') AS t")
                    profiles_exists = bool((cur.fetchone() or {}).get("t"))
                    profile_columns = set()
                    if profiles_exists:
                        cur.execute("SELECT column_name FROM information_schema.columns WHERE table_schema='public' AND table_name='llm_profiles'")
                        profile_columns = {row["column_name"] for row in cur.fetchall()}
                    query = "SELECT * FROM public.llm_usage"
                    params = []
                    if task_id:
                        query += " WHERE task_id=%s"
                        params.append(task_id)
                    query += " ORDER BY id"
                    cur.execute(query, params)
                    rows = cur.fetchall()
                    price_cache = {}
                    for row in rows:
                        if row.get("worker") not in LLM_WORKERS:
                            continue
                        row_task = row.get("task_id")
                        if not row_task or (task_id and row_task != task_id):
                            continue
                        try:
                            clean_task = _clean_task(row_task)
                        except UsageValidationError:
                            continue
                        input_tokens = max(int(row.get("input_tokens") or 0), 0)
                        output_tokens = max(int(row.get("output_tokens") or 0), 0)
                        tokens = input_tokens + output_tokens
                        profile = str(row.get("profile_name") or "")
                        if profile not in price_cache:
                            price_cache[profile] = self._price_for_profile(cur, profile, profiles_exists, profile_columns)
                        pin, pout = price_cache[profile]
                        cost_micros = budget_policy.estimate_cost_micros(input_tokens, output_tokens, pin, pout)
                        model = _clean_model(row.get("model") or profile or "unknown")
                        project = _clean_project(self._task_project(cur, clean_task))
                        day = _day_from_ts(row.get("created_at") or row.get("ts") or row.get("time") or now)
                        metadata = {"worker": str(row.get("worker") or "")[:32], "profile_name": profile[:64]}
                        cur.execute(
                            """INSERT INTO control.usage_ledger
                               (source, source_id, task_id, project, model, day, input_tokens, output_tokens,
                                tokens, turns, requests, cost_micros, cost_estimated, metadata, created_at)
                               VALUES ('llm', %s, %s, %s, %s, %s, %s, %s, %s, 1, 0, %s, TRUE, %s::jsonb, %s)
                               ON CONFLICT (source, source_id) DO NOTHING RETURNING id""",
                            (f"llm:{row['id']}", clean_task, project, model, day, input_tokens, output_tokens,
                             tokens, cost_micros, json.dumps(metadata, sort_keys=True), now),
                        )
                        if cur.fetchone():
                            inserted += 1
                    self._recompute_daily(cur, now)
                conn.commit()
            except UsageLedgerError:
                conn.rollback()
                raise
            except Exception as exc:
                conn.rollback()
                raise UsageStoreError(f"could not sync llm usage: {type(exc).__name__}") from exc
        return inserted

    def sync_scans(self):
        now = datetime.now(timezone.utc)
        inserted = 0
        with self._connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT to_regclass('control.scans') AS t")
                    if not (cur.fetchone() or {}).get("t"):
                        return 0
                    cur.execute(
                        """SELECT id, project, mode, status, probes, created_at, finished_at
                           FROM control.scans WHERE status IN ('completed','failed','policy_error','awaiting_approval')
                           ORDER BY created_at, id"""
                    )
                    for row in cur.fetchall():
                        probes = row.get("probes") or []
                        executed = 0
                        if isinstance(probes, list):
                            for probe in probes:
                                if isinstance(probe, dict) and probe.get("outcome") not in ("skipped_by_policy", "skipped_by_diff"):
                                    executed += 1
                        project = _clean_project(row.get("project") or "")
                        day = _day_from_ts(row.get("finished_at") or row.get("created_at") or now)
                        metadata = {"mode": str(row.get("mode") or "")[:16], "status": str(row.get("status") or "")[:32], "probes": executed}
                        cur.execute(
                            """INSERT INTO control.usage_ledger
                               (source, source_id, task_id, project, model, day, input_tokens, output_tokens,
                                tokens, turns, requests, cost_micros, cost_estimated, metadata, created_at)
                               VALUES ('scan', %s, %s, %s, 'deterministic-probe-v1', %s, 0, 0, 0, 0, %s, 0, TRUE, %s::jsonb, %s)
                               ON CONFLICT (source, source_id) DO NOTHING RETURNING id""",
                            (f"scan:{row['id']}", row["id"], project, day, executed, json.dumps(metadata, sort_keys=True), now),
                        )
                        if cur.fetchone():
                            inserted += 1
                    self._recompute_daily(cur, now)
                conn.commit()
            except UsageLedgerError:
                conn.rollback()
                raise
            except Exception as exc:
                conn.rollback()
                raise UsageStoreError(f"could not sync scan usage: {type(exc).__name__}") from exc
        return inserted

    def record_gateway_usage(self, payload):
        if not isinstance(payload, dict):
            raise UsageValidationError("gateway usage payload must be an object")
        call_id = _clean_call_id(payload.get("call_id"))
        task_id = _clean_task(payload.get("task_id"))
        project = _clean_project(payload.get("project") or "")
        model = _clean_model(payload.get("model") or "unknown")
        input_tokens = _nonnegative_int(payload.get("input_tokens"), "input_tokens")
        output_tokens = _nonnegative_int(payload.get("output_tokens"), "output_tokens")
        tokens = input_tokens + output_tokens
        turns = _nonnegative_int(payload.get("turns"), "turns", default=1 if tokens else 0, maximum=1000)
        requests = _nonnegative_int(payload.get("requests"), "requests", default=0, maximum=10**9)
        cost_micros = _nonnegative_int(payload.get("cost_micros"), "cost_micros")
        if "cost_estimated" in payload and not isinstance(payload.get("cost_estimated"), bool):
            raise UsageValidationError("cost_estimated must be a boolean")
        cost_estimated = bool(payload.get("cost_estimated", True))
        metadata = _gateway_metadata(payload.get("metadata"))
        day = _day_from_ts(payload.get("created_at") or datetime.now(timezone.utc))
        now = datetime.now(timezone.utc)
        source_id = f"gateway:{call_id}"
        with self._connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        """INSERT INTO control.usage_ledger
                           (source, source_id, task_id, project, model, day, input_tokens, output_tokens,
                            tokens, turns, requests, cost_micros, cost_estimated, metadata, created_at)
                           VALUES ('gateway', %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s)
                           ON CONFLICT (source, source_id) DO NOTHING RETURNING id""",
                        (source_id, task_id, project, model, day, input_tokens, output_tokens, tokens,
                         turns, requests, cost_micros, cost_estimated, json.dumps(metadata, sort_keys=True), now),
                    )
                    inserted = bool(cur.fetchone())
                    if inserted:
                        self._recompute_daily(cur, now)
                conn.commit()
            except UsageLedgerError:
                conn.rollback()
                raise
            except Exception as exc:
                conn.rollback()
                raise UsageStoreError(f"could not record gateway usage: {type(exc).__name__}") from exc
        return {
            "schema_version": SCHEMA,
            "recorded": inserted,
            "duplicate": not inserted,
            "source": "gateway",
            "source_id": source_id,
            "call_id": call_id,
            "task_id": task_id,
            "project": project,
            "model": model,
            "tokens": tokens,
            "cost_micros": cost_micros,
            "metadata": metadata,
        }

    def sync_all(self, *, task_id=None):
        return {"llm": self.sync_llm_usage(task_id=task_id), "scans": self.sync_scans()}

    def _filters(self, *, task_id=None, project=None, day_from=None, day_to=None, model=None, source=None):
        clauses, params = [], []
        if task_id is not None:
            clauses.append("task_id=%s")
            params.append(_clean_task(task_id))
        if project is not None:
            clauses.append("project=%s")
            params.append(_clean_project(project))
        if model is not None:
            clauses.append("model=%s")
            params.append(_clean_model(model))
        if source is not None:
            if source not in VALID_SOURCES:
                raise UsageValidationError("invalid source")
            clauses.append("source=%s")
            params.append(source)
        if day_from is not None:
            clauses.append("day >= %s")
            params.append(_clean_day(day_from, "day_from"))
        if day_to is not None:
            clauses.append("day <= %s")
            params.append(_clean_day(day_to, "day_to"))
        return (" WHERE " + " AND ".join(clauses)) if clauses else "", params

    def summary(self, *, task_id=None, project=None, day_from=None, day_to=None, model=None, source=None):
        where, params = self._filters(task_id=task_id, project=project, day_from=day_from, day_to=day_to, model=model, source=source)
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""SELECT COALESCE(SUM(input_tokens),0) AS input_tokens, COALESCE(SUM(output_tokens),0) AS output_tokens,
                               COALESCE(SUM(tokens),0) AS tokens, COALESCE(SUM(turns),0) AS turns,
                               COALESCE(SUM(requests),0) AS requests, COALESCE(SUM(cost_micros),0) AS cost_micros,
                               count(*) AS rows, COALESCE(BOOL_AND(cost_estimated), TRUE) AS cost_estimated
                        FROM control.usage_ledger{where}""",
                    params,
                )
                totals_row = cur.fetchone() or {}
                totals = {
                    "input_tokens": int(totals_row.get("input_tokens") or 0),
                    "output_tokens": int(totals_row.get("output_tokens") or 0),
                    "tokens": int(totals_row.get("tokens") or 0),
                    "turns": int(totals_row.get("turns") or 0),
                    "requests": int(totals_row.get("requests") or 0),
                    "cost_micros": int(totals_row.get("cost_micros") or 0),
                    "cost_usd": round(int(totals_row.get("cost_micros") or 0) / 1_000_000.0, 6),
                    "rows": int(totals_row.get("rows") or 0),
                    "cost_estimated": bool(totals_row.get("cost_estimated", True)),
                }
                def grouped(columns, group_expr):
                    cur.execute(
                        f"""SELECT {group_expr}, COALESCE(SUM(input_tokens),0) AS input_tokens,
                                   COALESCE(SUM(output_tokens),0) AS output_tokens, COALESCE(SUM(tokens),0) AS tokens,
                                   COALESCE(SUM(turns),0) AS turns, COALESCE(SUM(requests),0) AS requests,
                                   COALESCE(SUM(cost_micros),0) AS cost_micros
                            FROM control.usage_ledger{where} GROUP BY {group_expr} ORDER BY {group_expr}""",
                        params,
                    )
                    out = []
                    for row in cur.fetchall():
                        item = {col: (row.get(col) or "") for col in columns}
                        item.update({
                            "input_tokens": int(row.get("input_tokens") or 0),
                            "output_tokens": int(row.get("output_tokens") or 0),
                            "tokens": int(row.get("tokens") or 0),
                            "turns": int(row.get("turns") or 0),
                            "requests": int(row.get("requests") or 0),
                            "cost_micros": int(row.get("cost_micros") or 0),
                            "cost_usd": round(int(row.get("cost_micros") or 0) / 1_000_000.0, 6),
                        })
                        out.append(item)
                    return out
                by_task = grouped(["task_id", "project"], "task_id, project")
                by_project = grouped(["project"], "project")
                by_model = grouped(["model"], "model")
                by_source = grouped(["source"], "source")
                daily = grouped(["day", "project", "model", "source"], "day, project, model, source")
        for item in daily:
            item["day"] = _iso(item["day"])[:10] if item.get("day") else ""
        return {
            "schema_version": SCHEMA,
            "filters": {"task_id": task_id, "project": project, "model": model, "source": source, "day_from": day_from, "day_to": day_to},
            "totals": totals,
            "by_task": by_task,
            "by_project": by_project,
            "by_model": by_model,
            "by_source": by_source,
            "daily": daily,
        }

    def daily(self, *, project=None, model=None, source=None, day_from=None, day_to=None):
        clauses, params = [], []
        if project is not None:
            clauses.append("project=%s")
            params.append(_clean_project(project))
        if model is not None:
            clauses.append("model=%s")
            params.append(_clean_model(model))
        if source is not None:
            if source not in VALID_SOURCES:
                raise UsageValidationError("invalid source")
            clauses.append("source=%s")
            params.append(source)
        if day_from is not None:
            clauses.append("day >= %s")
            params.append(_clean_day(day_from, "day_from"))
        if day_to is not None:
            clauses.append("day <= %s")
            params.append(_clean_day(day_to, "day_to"))
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""SELECT day, project, model, source, input_tokens, output_tokens, tokens, turns,
                               requests, cost_micros, cost_estimated, updated_at
                        FROM control.usage_daily{where} ORDER BY day, project, model, source""",
                    params,
                )
                rows = []
                for row in cur.fetchall():
                    rows.append({
                        "day": _iso(row["day"])[:10],
                        "project": row["project"] or "",
                        "model": row["model"] or "unknown",
                        "source": row["source"],
                        "input_tokens": int(row["input_tokens"] or 0),
                        "output_tokens": int(row["output_tokens"] or 0),
                        "tokens": int(row["tokens"] or 0),
                        "turns": int(row["turns"] or 0),
                        "requests": int(row["requests"] or 0),
                        "cost_micros": int(row["cost_micros"] or 0),
                        "cost_usd": round(int(row["cost_micros"] or 0) / 1_000_000.0, 6),
                        "cost_estimated": bool(row["cost_estimated"]),
                        "updated_at": _iso(row["updated_at"]),
                    })
        return {"schema_version": SCHEMA, "rows": rows, "count": len(rows), "filters": {"project": project, "model": model, "source": source, "day_from": day_from, "day_to": day_to}}
