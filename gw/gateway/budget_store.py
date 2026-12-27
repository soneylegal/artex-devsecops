import hmac
import json
import os
import re
import secrets
import time
from datetime import datetime, timezone

from gateway import budget_policy

TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
PROJECT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9._:-]{1,160}$")
MAX_TEXT = 512

SCHEMA_STATEMENTS = (
    "CREATE SCHEMA IF NOT EXISTS control",
    """CREATE TABLE IF NOT EXISTS control.budget_limits (
    scope_type TEXT NOT NULL CHECK (scope_type IN ('task', 'project')),
    scope_key TEXT NOT NULL,
    tokens BIGINT,
    cost_micros BIGINT,
    turns BIGINT,
    requests BIGINT,
    wall_clock_seconds BIGINT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (scope_type, scope_key)
)""",
    """CREATE TABLE IF NOT EXISTS control.task_projects (
    task_id TEXT PRIMARY KEY,
    project TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by TEXT NOT NULL DEFAULT ''
)""",
    """CREATE TABLE IF NOT EXISTS control.budget_states (
    subject_key TEXT PRIMARY KEY,
    tokens BIGINT NOT NULL DEFAULT 0,
    cost_micros BIGINT NOT NULL DEFAULT 0,
    turns BIGINT NOT NULL DEFAULT 0,
    requests BIGINT NOT NULL DEFAULT 0,
    clock_started_at TIMESTAMPTZ,
    hard_stopped BOOLEAN NOT NULL DEFAULT FALSE,
    stop_reason TEXT NOT NULL DEFAULT '',
    stopped_at TIMESTAMPTZ,
    egress_token TEXT,
    cycle BIGINT NOT NULL DEFAULT 1,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
)""",
    """CREATE TABLE IF NOT EXISTS control.budget_llm_usage (
    usage_id BIGINT PRIMARY KEY,
    task_id TEXT NOT NULL,
    tokens BIGINT NOT NULL,
    cost_micros BIGINT NOT NULL,
    input_tokens BIGINT NOT NULL,
    output_tokens BIGINT NOT NULL,
    worker TEXT NOT NULL DEFAULT '',
    profile_name TEXT NOT NULL DEFAULT '',
    imported_at TIMESTAMPTZ NOT NULL DEFAULT now()
)""",
    """CREATE TABLE IF NOT EXISTS control.budget_alerts (
    id BIGSERIAL PRIMARY KEY,
    subject_key TEXT NOT NULL,
    task_id TEXT,
    project TEXT,
    dimension TEXT NOT NULL,
    threshold INTEGER NOT NULL,
    used BIGINT NOT NULL,
    limit_value BIGINT NOT NULL,
    percent INTEGER NOT NULL,
    cycle BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (subject_key, dimension, threshold, cycle)
)""",
    """CREATE TABLE IF NOT EXISTS control.budget_reservations (
    idempotency_key TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    project TEXT,
    source TEXT NOT NULL DEFAULT '',
    request JSONB NOT NULL DEFAULT '{}'::jsonb,
    response JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
)""",
    """CREATE INDEX IF NOT EXISTS control_budget_llm_usage_task
    ON control.budget_llm_usage (task_id, usage_id)""",
    """CREATE INDEX IF NOT EXISTS control_budget_alerts_subject
    ON control.budget_alerts (subject_key, cycle, id)""",
)


class StoreError(Exception):
    pass


class NotFoundError(StoreError):
    pass


class ConflictError(StoreError):
    pass


class ValidationError(StoreError):
    pass


def _iso(value):
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    return value


def _clean_text(value, field, max_length=MAX_TEXT):
    if value is None:
        return ""
    cleaned = "".join(ch if ch == "\t" or ord(ch) >= 32 else " " for ch in str(value)).strip()
    if len(cleaned) > max_length:
        raise ValidationError(f"{field} exceeds {max_length} characters")
    return cleaned


def _validate_task_id(task_id):
    if not isinstance(task_id, str) or not TASK_ID_RE.match(task_id.strip()):
        raise ValidationError("invalid task_id")
    return task_id.strip()


def _validate_project(project):
    if not isinstance(project, str) or not PROJECT_RE.match(project.strip()):
        raise ValidationError("invalid project")
    return project.strip()


def _validate_scope(scope_type, key):
    if scope_type == "task":
        return "task", _validate_task_id(key)
    if scope_type == "project":
        return "project", _validate_project(key)
    raise ValidationError("scope_type must be task or project")


def _validate_dimensions(dimensions, *, allow_empty=False):
    if not isinstance(dimensions, dict):
        raise ValidationError("dimensions must be an object")
    unknown = sorted(set(dimensions) - set(budget_policy.USAGE_DIMENSIONS))
    if unknown:
        raise ValidationError(f"unsupported budget dimension(s): {', '.join(unknown)}")
    cleaned = {}
    for key, value in dimensions.items():
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValidationError(f"{key} must be an integer")
        if value < 0:
            raise ValidationError(f"{key} must not be negative")
        if value > 0:
            cleaned[key] = value
    if not cleaned and not allow_empty:
        raise ValidationError("at least one positive dimension is required")
    return cleaned


def _subject_key(scope_type, key):
    return f"{scope_type}:{key}"


def _limits_from_row(row):
    if not row:
        return {}
    limits = {}
    for dimension in budget_policy.DIMENSIONS:
        value = row.get(dimension)
        if value is not None:
            limits[dimension] = int(value)
    return limits


class BudgetStore:
    def __init__(
        self,
        *,
        host=None,
        port=None,
        user=None,
        password=None,
        dbname=None,
        sslmode=None,
        price_input_per_m=None,
        price_output_per_m=None,
    ):
        self.host = host if host is not None else os.environ.get("ARTEX_PG_HOST", "postgres")
        self.port = int(port if port is not None else os.environ.get("ARTEX_PG_PORT", "5432"))
        self.user = user if user is not None else os.environ.get("ARTEX_PG_USER", "artex")
        self.password = password if password is not None else os.environ.get("ARTEX_PG_PASSWORD", "")
        self.dbname = dbname if dbname is not None else os.environ.get("ARTEX_PG_DBNAME", "artex")
        self.sslmode = sslmode if sslmode is not None else os.environ.get("ARTEX_PG_SSLMODE", "disable")
        if price_input_per_m is None or price_output_per_m is None:
            env_in, env_out = budget_policy.price_from_env()
            price_input_per_m = env_in if price_input_per_m is None else price_input_per_m
            price_output_per_m = env_out if price_output_per_m is None else price_output_per_m
        self.price_input_per_m = float(price_input_per_m)
        self.price_output_per_m = float(price_output_per_m)

    def _connect(self):
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as exc:
            raise StoreError("psycopg dependency is not installed") from exc
        try:
            return psycopg.connect(
                host=self.host,
                port=self.port,
                user=self.user,
                password=self.password,
                dbname=self.dbname,
                sslmode=self.sslmode,
                connect_timeout=5,
                row_factory=dict_row,
            )
        except Exception as exc:
            raise StoreError(f"database unavailable: {type(exc).__name__}") from exc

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
        raise StoreError(f"budget store initialization failed: {type(last_error).__name__}") from last_error

    def _task_project(self, cur, task_id):
        cur.execute("SELECT project FROM control.task_projects WHERE task_id=%s", (task_id,))
        row = cur.fetchone()
        return row["project"] if row else None

    def _ensure_state_rows(self, cur, subjects, now):
        for subject_type, subject_id in subjects:
            cur.execute(
                """INSERT INTO control.budget_states (subject_key, updated_at)
                   VALUES (%s, %s) ON CONFLICT (subject_key) DO NOTHING""",
                (_subject_key(subject_type, subject_id), now),
            )
        keys = sorted(_subject_key(scope_type, key) for scope_type, key in subjects)
        cur.execute(
            "SELECT * FROM control.budget_states WHERE subject_key = ANY(%s) ORDER BY subject_key FOR UPDATE",
            (keys,),
        )
        states = {row["subject_key"]: dict(row) for row in cur.fetchall()}
        for subject_type, subject_id in subjects:
            key = _subject_key(subject_type, subject_id)
            states[key]["_subject_type"] = subject_type
            states[key]["_subject_id"] = subject_id
        return states

    def _limits_locked(self, cur, task_id, project):
        result = {_subject_key("task", task_id): {}, _subject_key("project", project): {}} if project else {
            _subject_key("task", task_id): {}
        }
        cur.execute(
            """SELECT * FROM control.budget_limits
               WHERE (scope_type='task' AND scope_key=%s)
                  OR (scope_type='project' AND scope_key=%s)""",
            (task_id, project or ""),
        )
        for row in cur.fetchall():
            result[_subject_key(row["scope_type"], row["scope_key"])] = _limits_from_row(row)
        return result

    def _price_for_profile(self, cur, profile_name, table_exists):
        if profile_name and table_exists:
            cur.execute(
                """SELECT price_input_per_m, price_output_per_m FROM public.llm_profiles
                   WHERE name=%s ORDER BY id LIMIT 1""",
                (profile_name,),
            )
            row = cur.fetchone()
            if row:
                pin = float(row.get("price_input_per_m") or 0)
                pout = float(row.get("price_output_per_m") or 0)
                if pin > 0 or pout > 0:
                    return pin, pout
        return self.price_input_per_m, self.price_output_per_m

    def _sync_llm_usage_locked(self, cur, task_id):
        cur.execute(
            """SELECT to_regclass('public.llm_usage') AS usage_table,
                      to_regclass('public.llm_profiles') AS profiles_table"""
        )
        tables = cur.fetchone() or {}
        if not tables.get("usage_table"):
            return 0, 0, 0
        profiles_exists = bool(tables.get("profiles_table"))
        profiles_prices = False
        if profiles_exists:
            cur.execute(
                """SELECT count(*) AS n FROM information_schema.columns
                   WHERE table_schema='public' AND table_name='llm_profiles'
                     AND column_name IN ('price_input_per_m', 'price_output_per_m')"""
            )
            profiles_prices = int((cur.fetchone() or {}).get("n") or 0) == 2
        cur.execute(
            """SELECT u.id, u.input_tokens, u.output_tokens, COALESCE(u.worker, '') AS worker,
                      COALESCE(u.profile_name, '') AS profile_name
               FROM public.llm_usage u
               WHERE u.task_id=%s AND u.worker IN ('planner', 'worker', 'judge', 'compactor')
                 AND NOT EXISTS (SELECT 1 FROM control.budget_llm_usage c WHERE c.usage_id=u.id)
               ORDER BY u.id""",
            (task_id,),
        )
        rows = cur.fetchall()
        total_tokens = 0
        total_cost = 0
        turns = 0
        price_cache = {}
        for row in rows:
            input_tokens = max(int(row.get("input_tokens") or 0), 0)
            output_tokens = max(int(row.get("output_tokens") or 0), 0)
            tokens = input_tokens + output_tokens
            profile = row.get("profile_name") or ""
            if profile not in price_cache:
                price_cache[profile] = self._price_for_profile(cur, profile, profiles_prices)
            pin, pout = price_cache[profile]
            cost = budget_policy.estimate_cost_micros(input_tokens, output_tokens, pin, pout)
            cur.execute(
                """INSERT INTO control.budget_llm_usage
                   (usage_id, task_id, tokens, cost_micros, input_tokens, output_tokens, worker, profile_name)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                   ON CONFLICT (usage_id) DO NOTHING
                   RETURNING usage_id""",
                (
                    int(row["id"]),
                    task_id,
                    tokens,
                    cost,
                    input_tokens,
                    output_tokens,
                    row.get("worker") or "",
                    profile,
                ),
            )
            inserted = cur.fetchone()
            if inserted:
                total_tokens += tokens
                total_cost += cost
                turns += 1
        return total_tokens, total_cost, turns

    def _event(self, events, *, action, decision, scope, dimension, used, limit, threshold=0, reason="", actor="", cycle=1, stop_reason=""):
        events.append(
            {
                "action": action,
                "decision": decision,
                "scope": scope,
                "dimension": dimension,
                "threshold": int(threshold),
                "used": int(used),
                "limit": int(limit),
                "unit": budget_policy.LIMIT_UNITS.get(dimension, ""),
                "reason": reason,
                "actor": actor,
                "cycle": int(cycle),
                "stop_reason": stop_reason,
            }
        )

    def _used_value(self, state, dimension, now):
        if dimension == "wall_clock_seconds":
            started = state.get("clock_started_at")
            if started is None:
                return 0
            if isinstance(started, str):
                started = datetime.fromisoformat(started.replace("Z", "+00:00"))
            if started.tzinfo is None:
                started = started.replace(tzinfo=timezone.utc)
            return max(int((now - started).total_seconds()), 0)
        return max(int(state.get(dimension) or 0), 0)

    def _evaluate_state(self, cur, state, limits, now, *, actor, project, events, emit_stop=True):
        subject_key = state["subject_key"]
        subject_type = state["_subject_type"]
        subject_id = state["_subject_id"]
        cycle = int(state.get("cycle") or 1)
        alert_task_id = subject_id if subject_type == "task" else None
        alert_project = subject_id if subject_type == "project" else project
        newly_stopped = False
        for dimension in budget_policy.DIMENSIONS:
            limit = limits.get(dimension)
            if limit is None:
                continue
            used = self._used_value(state, dimension, now)
            percent = budget_policy.percent_used(used, limit)
            for threshold in budget_policy.crossed_thresholds(used, limit):
                cur.execute(
                    """INSERT INTO control.budget_alerts
                       (subject_key, task_id, project, dimension, threshold, used, limit_value, percent, cycle)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                       ON CONFLICT (subject_key, dimension, threshold, cycle) DO NOTHING
                       RETURNING id""",
                    (
                        subject_key,
                        alert_task_id,
                        alert_project,
                        dimension,
                        threshold,
                        used,
                        limit,
                        percent,
                        cycle,
                    ),
                )
                if cur.fetchone():
                    self._event(
                        events,
                        action="budget.alert",
                        decision="allow",
                        scope=subject_key,
                        dimension=dimension,
                        used=used,
                        limit=limit,
                        threshold=threshold,
                        reason=f"threshold_{threshold}",
                        actor=actor,
                        cycle=cycle,
                    )
            if used >= limit and not state.get("hard_stopped"):
                state["hard_stopped"] = True
                state["stop_reason"] = budget_policy.stop_reason_for(subject_type, subject_id, dimension)
                state["stopped_at"] = now
                newly_stopped = True
                if emit_stop:
                    self._event(
                        events,
                        action="budget.stop",
                        decision="deny",
                        scope=subject_key,
                        dimension=dimension,
                        used=used,
                        limit=limit,
                        threshold=100,
                        reason=state["stop_reason"],
                        actor=actor,
                        cycle=cycle,
                        stop_reason=state["stop_reason"],
                    )
        return newly_stopped

    def _persist_state(self, cur, state, now):
        cur.execute(
            """UPDATE control.budget_states
               SET tokens=%s, cost_micros=%s, turns=%s, requests=%s,
                   clock_started_at=%s, hard_stopped=%s, stop_reason=%s,
                   stopped_at=%s, cycle=%s, updated_at=%s
               WHERE subject_key=%s""",
            (
                int(state.get("tokens") or 0),
                int(state.get("cost_micros") or 0),
                int(state.get("turns") or 0),
                int(state.get("requests") or 0),
                state.get("clock_started_at"),
                bool(state.get("hard_stopped")),
                state.get("stop_reason") or "",
                state.get("stopped_at"),
                int(state.get("cycle") or 1),
                now,
                state["subject_key"],
            ),
        )

    def _state_usage(self, state, now):
        usage = {}
        for dimension in budget_policy.USAGE_DIMENSIONS:
            usage[dimension] = max(int(state.get(dimension) or 0), 0)
        usage["wall_clock_seconds"] = self._used_value(state, "wall_clock_seconds", now)
        usage["cost_usd"] = budget_policy.format_usd(usage["cost_micros"])
        return usage

    def _state_public(self, state, limits, now, alerts):
        usage = self._state_usage(state, now)
        remaining = {}
        percent = {}
        for dimension in budget_policy.DIMENSIONS:
            limit = limits.get(dimension)
            if limit is None:
                continue
            used = usage.get(dimension, 0)
            remaining[dimension] = budget_policy.remaining(used, limit)
            percent[dimension] = budget_policy.percent_used(used, limit)
            if dimension == "cost_micros":
                remaining["cost_usd"] = budget_policy.format_usd(remaining[dimension] or 0)
                percent["cost_usd"] = percent[dimension]
        public = {
            "subject": state["subject_key"],
            "scope_type": state["_subject_type"],
            "scope_id": state["_subject_id"],
            "limits": budget_policy.limits_to_public(limits),
            "usage": usage,
            "remaining": remaining,
            "percent": percent,
            "hard_stopped": bool(state.get("hard_stopped")),
            "stop_reason": state.get("stop_reason") or "",
            "stopped_at": _iso(state.get("stopped_at")),
            "started_at": _iso(state.get("clock_started_at")),
            "cycle": int(state.get("cycle") or 1),
            "alerts": alerts,
        }
        return public

    def _alerts_for(self, cur, subject_key, cycle):
        cur.execute(
            """SELECT dimension, threshold, used, limit_value, percent, created_at
               FROM control.budget_alerts
               WHERE subject_key=%s AND cycle=%s ORDER BY id""",
            (subject_key, cycle),
        )
        return [
            {
                "dimension": row["dimension"],
                "threshold": row["threshold"],
                "used": row["used"],
                "limit": row["limit_value"],
                "percent": row["percent"],
                "created_at": _iso(row["created_at"]),
            }
            for row in cur.fetchall()
        ]

    def _status_locked(self, cur, task_id, project, states, limits, now):
        task_key = _subject_key("task", task_id)
        task_state = states[task_key]
        task_alerts = self._alerts_for(cur, task_key, int(task_state.get("cycle") or 1))
        result = {
            "task_id": task_id,
            "project": project,
            "cost_estimated": True,
            "price_input_per_m": self.price_input_per_m,
            "price_output_per_m": self.price_output_per_m,
            "task": self._state_public(task_state, limits.get(task_key, {}), now, task_alerts),
            "project": None,
            "hard_stopped": bool(task_state.get("hard_stopped")),
            "stop_reason": task_state.get("stop_reason") or "",
        }
        if project:
            project_key = _subject_key("project", project)
            project_state = states[project_key]
            project_alerts = self._alerts_for(cur, project_key, int(project_state.get("cycle") or 1))
            project_public = self._state_public(
                project_state, limits.get(project_key, {}), now, project_alerts
            )
            result["project"] = project_public
            if project_state.get("hard_stopped"):
                result["hard_stopped"] = True
                if not result["stop_reason"]:
                    result["stop_reason"] = project_state.get("stop_reason") or ""
        return result

    def _core_mutate_locked(
        self,
        cur,
        task_id,
        project,
        *,
        now,
        actor,
        events,
        increments=None,
        start_clock=True,
    ):
        subjects = [("task", task_id)]
        if project:
            subjects.append(("project", project))
        states = self._ensure_state_rows(cur, subjects, now)
        limits = self._limits_locked(cur, task_id, project)
        tokens, cost, turns = self._sync_llm_usage_locked(cur, task_id)
        if tokens or cost or turns:
            for scope_type, scope_id in subjects:
                state = states[_subject_key(scope_type, scope_id)]
                state["tokens"] = int(state.get("tokens") or 0) + tokens
                state["cost_micros"] = int(state.get("cost_micros") or 0) + cost
                state["turns"] = int(state.get("turns") or 0) + turns
        if start_clock:
            for scope_type, scope_id in subjects:
                state = states[_subject_key(scope_type, scope_id)]
                if state.get("clock_started_at") is None:
                    state["clock_started_at"] = now
        for scope_type, scope_id in subjects:
            state = states[_subject_key(scope_type, scope_id)]
            self._evaluate_state(
                cur,
                state,
                limits.get(state["subject_key"], {}),
                now,
                actor=actor,
                project=project,
                events=events,
            )
        task_key = _subject_key("task", task_id)
        project_key = _subject_key("project", project) if project else None
        stopped_by = None
        if states[task_key].get("hard_stopped"):
            stopped_by = states[task_key].get("stop_reason") or "task_budget_exhausted"
        elif project_key and states[project_key].get("hard_stopped"):
            stopped_by = states[project_key].get("stop_reason") or "project_budget_exhausted"
        allowed = stopped_by is None
        if increments and allowed:
            for dimension, amount in increments.items():
                for scope_type, scope_id in subjects:
                    state = states[_subject_key(scope_type, scope_id)]
                    limit = (limits.get(state["subject_key"]) or {}).get(dimension)
                    if limit is not None:
                        current = int(state.get(dimension) or 0)
                        if current + amount > limit:
                            state["hard_stopped"] = True
                            state["stop_reason"] = budget_policy.stop_reason_for(
                                scope_type, scope_id, dimension
                            )
                            state["stopped_at"] = now
                            stopped_by = state["stop_reason"]
                            allowed = False
                            self._event(
                                events,
                                action="budget.stop",
                                decision="deny",
                                scope=state["subject_key"],
                                dimension=dimension,
                                used=current + amount,
                                limit=limit,
                                threshold=100,
                                reason=state["stop_reason"],
                                actor=actor,
                                cycle=int(state.get("cycle") or 1),
                                stop_reason=state["stop_reason"],
                            )
                            break
                if not allowed:
                    break
            if allowed:
                for dimension, amount in increments.items():
                    for scope_type, scope_id in subjects:
                        state = states[_subject_key(scope_type, scope_id)]
                        state[dimension] = int(state.get(dimension) or 0) + amount
                for scope_type, scope_id in subjects:
                    state = states[_subject_key(scope_type, scope_id)]
                    self._evaluate_state(
                        cur,
                        state,
                        limits.get(state["subject_key"], {}),
                        now,
                        actor=actor,
                        project=project,
                        events=events,
                    )
                if states[task_key].get("hard_stopped"):
                    stopped_by = states[task_key].get("stop_reason")
                elif project_key and states[project_key].get("hard_stopped"):
                    stopped_by = states[project_key].get("stop_reason")
        for state in states.values():
            self._persist_state(cur, state, now)
        status = self._status_locked(cur, task_id, project, states, limits, now)
        result = {
            "allowed": allowed,
            "task_id": task_id,
            "project": project,
            "reason": stopped_by or "",
            "hard_stopped": not allowed or bool(status.get("hard_stopped")),
            "stop_reason": stopped_by or status.get("stop_reason") or "",
            "status": status,
        }
        return result

    def reserve_usage(
        self,
        task_id,
        dimensions,
        *,
        idempotency_key=None,
        source="api",
        actor="system",
    ):
        task_id = _validate_task_id(task_id)
        increments = _validate_dimensions(dimensions)
        if idempotency_key is None:
            idempotency_key = f"{source}-{secrets.token_hex(16)}"
        if not isinstance(idempotency_key, str) or not IDEMPOTENCY_RE.match(idempotency_key):
            raise ValidationError("invalid idempotency_key")
        source = _clean_text(source, "source", 64) or "api"
        actor = _clean_text(actor, "actor", 128) or "system"
        now = datetime.now(timezone.utc)
        events = []
        with self._connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        """INSERT INTO control.budget_reservations
                           (idempotency_key, task_id, source, request, response, created_at)
                           VALUES (%s, %s, %s, %s::jsonb, '{}'::jsonb, %s)
                           ON CONFLICT (idempotency_key) DO NOTHING
                           RETURNING idempotency_key""",
                        (
                            idempotency_key,
                            task_id,
                            source,
                            json.dumps({"dimensions": increments}),
                            now,
                        ),
                    )
                    claimed = cur.fetchone()
                    if not claimed:
                        cur.execute(
                            "SELECT * FROM control.budget_reservations WHERE idempotency_key=%s",
                            (idempotency_key,),
                        )
                        existing = cur.fetchone()
                        if not existing:
                            raise ConflictError("idempotency reservation not found")
                        if existing.get("task_id") != task_id:
                            raise ConflictError("idempotency_key belongs to another task")
                        response = existing.get("response") or {}
                        if not response:
                            raise ConflictError("idempotent reservation is still in progress")
                        response = dict(response)
                        response["idempotent_replay"] = True
                        conn.commit()
                        return response, []
                    project = self._task_project(cur, task_id)
                    cur.execute(
                        "UPDATE control.budget_reservations SET project=%s WHERE idempotency_key=%s",
                        (project, idempotency_key),
                    )
                    result = self._core_mutate_locked(
                        cur,
                        task_id,
                        project,
                        now=now,
                        actor=actor,
                        events=events,
                        increments=increments,
                        start_clock=True,
                    )
                    result["source"] = source
                    result["idempotency_key"] = idempotency_key
                    result["dimensions"] = increments
                    cur.execute(
                        "UPDATE control.budget_reservations SET response=%s::jsonb WHERE idempotency_key=%s",
                        (json.dumps(result), idempotency_key),
                    )
                conn.commit()
            except (ValidationError, NotFoundError, ConflictError):
                conn.rollback()
                raise
            except Exception as exc:
                conn.rollback()
                raise StoreError(f"could not reserve budget: {type(exc).__name__}") from exc
        return result, events

    def check_task(self, task_id, *, actor="system", source="runner_proxy", start_clock=True):
        task_id = _validate_task_id(task_id)
        actor = _clean_text(actor, "actor", 128) or "system"
        now = datetime.now(timezone.utc)
        events = []
        with self._connect() as conn:
            try:
                with conn.cursor() as cur:
                    project = self._task_project(cur, task_id)
                    result = self._core_mutate_locked(
                        cur,
                        task_id,
                        project,
                        now=now,
                        actor=actor,
                        events=events,
                        increments=None,
                        start_clock=start_clock,
                    )
                    result["source"] = _clean_text(source, "source", 64) or "runner_proxy"
                conn.commit()
            except (ValidationError, NotFoundError, ConflictError):
                conn.rollback()
                raise
            except Exception as exc:
                conn.rollback()
                raise StoreError(f"could not check budget: {type(exc).__name__}") from exc
        return result, events

    def _status_unlocked(self, cur, task_id, project, now):
        subjects = [("task", task_id)]
        if project:
            subjects.append(("project", project))
        keys = [_subject_key(scope_type, key) for scope_type, key in subjects]
        states = {}
        for scope_type, key in subjects:
            subject_key = _subject_key(scope_type, key)
            cur.execute("SELECT * FROM control.budget_states WHERE subject_key=%s", (subject_key,))
            row = cur.fetchone()
            if row is None:
                row = {
                    "subject_key": subject_key,
                    "tokens": 0,
                    "cost_micros": 0,
                    "turns": 0,
                    "requests": 0,
                    "clock_started_at": None,
                    "hard_stopped": False,
                    "stop_reason": "",
                    "stopped_at": None,
                    "egress_token": None,
                    "cycle": 1,
                    "updated_at": now,
                }
            row = dict(row)
            row["_subject_type"] = scope_type
            row["_subject_id"] = key
            states[subject_key] = row
        limits = self._limits_locked(cur, task_id, project)
        return self._status_locked(cur, task_id, project, states, limits, now)

    def refresh_status(self, *, task_id=None, project=None):
        events = []
        now = datetime.now(timezone.utc)
        if task_id is not None:
            task_id = _validate_task_id(task_id)
            with self._connect() as conn:
                try:
                    with conn.cursor() as cur:
                        result = self._core_mutate_locked(
                            cur,
                            task_id,
                            self._task_project(cur, task_id),
                            now=now,
                            actor="system",
                            events=events,
                            increments=None,
                            start_clock=False,
                        )
                        status = result["status"]
                    conn.commit()
                except Exception as exc:
                    conn.rollback()
                    raise StoreError(f"could not read budget status: {type(exc).__name__}") from exc
            return status, events
        if project is not None:
            project = _validate_project(project)
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT task_id FROM control.task_projects WHERE project=%s ORDER BY task_id", (project,))
                    task_ids = [row["task_id"] for row in cur.fetchall()]
            for tid in task_ids:
                _, task_events = self.refresh_status(task_id=tid)
                events.extend(task_events)
            now = datetime.now(timezone.utc)
            with self._connect() as conn:
                with conn.cursor() as cur:
                    key = _subject_key("project", project)
                    cur.execute("SELECT * FROM control.budget_states WHERE subject_key=%s", (key,))
                    row = cur.fetchone()
                    if row is None:
                        row = {
                            "subject_key": key,
                            "tokens": 0,
                            "cost_micros": 0,
                            "turns": 0,
                            "requests": 0,
                            "clock_started_at": None,
                            "hard_stopped": False,
                            "stop_reason": "",
                            "stopped_at": None,
                            "egress_token": None,
                            "cycle": 1,
                            "updated_at": now,
                        }
                    row = dict(row)
                    row["_subject_type"] = "project"
                    row["_subject_id"] = project
                    cur.execute(
                        "SELECT * FROM control.budget_limits WHERE scope_type='project' AND scope_key=%s",
                        (project,),
                    )
                    limits = _limits_from_row(cur.fetchone())
                    alerts = self._alerts_for(cur, key, int(row.get("cycle") or 1))
                    status = {
                        "task_id": None,
                        "project": project,
                        "cost_estimated": True,
                        "price_input_per_m": self.price_input_per_m,
                        "price_output_per_m": self.price_output_per_m,
                        "task": None,
                        "project": self._state_public(row, limits, now, alerts),
                        "hard_stopped": bool(row.get("hard_stopped")),
                        "stop_reason": row.get("stop_reason") or "",
                    }
            return status, events
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT scope_type, scope_key FROM control.budget_limits ORDER BY scope_type, scope_key")
                limits_rows = cur.fetchall()
                cur.execute("SELECT subject_key FROM control.budget_states ORDER BY subject_key")
                state_keys = [row["subject_key"] for row in cur.fetchall()]
        items = []
        for row in limits_rows:
            scope_type, scope_key = row["scope_type"], row["scope_key"]
            if scope_type == "task":
                status, ev = self.refresh_status(task_id=scope_key)
                events.extend(ev)
                items.append(status)
            else:
                status, ev = self.refresh_status(project=scope_key)
                events.extend(ev)
                items.append(status)
        return {"budgets": items, "count": len(items)}, events

    def set_limits(self, scope_type, scope_key, limits, *, actor, reason="", reset=False):
        scope_type, scope_key = _validate_scope(scope_type, scope_key)
        try:
            parsed_limits = budget_policy.limits_from_payload(limits)
        except budget_policy.BudgetPolicyError as exc:
            raise ValidationError(str(exc)) from exc
        actor = _clean_text(actor, "actor", 128) or "system"
        reason = _clean_text(reason, "reason", MAX_TEXT)
        now = datetime.now(timezone.utc)
        events = []
        subject_key = _subject_key(scope_type, scope_key)
        with self._connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        """INSERT INTO control.budget_limits
                           (scope_type, scope_key, tokens, cost_micros, turns, requests, wall_clock_seconds, updated_at, updated_by)
                           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                           ON CONFLICT (scope_type, scope_key) DO UPDATE SET
                             tokens=EXCLUDED.tokens, cost_micros=EXCLUDED.cost_micros,
                             turns=EXCLUDED.turns, requests=EXCLUDED.requests,
                             wall_clock_seconds=EXCLUDED.wall_clock_seconds,
                             updated_at=EXCLUDED.updated_at, updated_by=EXCLUDED.updated_by""",
                        (
                            scope_type,
                            scope_key,
                            parsed_limits["tokens"],
                            parsed_limits["cost_micros"],
                            parsed_limits["turns"],
                            parsed_limits["requests"],
                            parsed_limits["wall_clock_seconds"],
                            now,
                            actor,
                        ),
                    )
                    self._ensure_state_rows(cur, [(scope_type, scope_key)], now)
                    cur.execute(
                        "SELECT * FROM control.budget_states WHERE subject_key=%s FOR UPDATE",
                        (subject_key,),
                    )
                    state = dict(cur.fetchone())
                    state["_subject_type"] = scope_type
                    state["_subject_id"] = scope_key
                    if reset:
                        cycle = int(state.get("cycle") or 1) + 1
                        state.update(
                            {
                                "tokens": 0,
                                "cost_micros": 0,
                                "turns": 0,
                                "requests": 0,
                                "clock_started_at": None,
                                "hard_stopped": False,
                                "stop_reason": "",
                                "stopped_at": None,
                                "cycle": cycle,
                            }
                        )
                        self._event(
                            events,
                            action="budget.reset",
                            decision="allow",
                            scope=subject_key,
                            dimension="tokens",
                            used=0,
                            limit=parsed_limits.get("tokens") or 0,
                            reason=reason or "reset",
                            actor=actor,
                            cycle=cycle,
                        )
                    self._event(
                        events,
                        action="budget.limit.set",
                        decision="allow",
                        scope=subject_key,
                        dimension="tokens",
                        used=0,
                        limit=parsed_limits.get("tokens") or 0,
                        reason=reason or "limits_updated",
                        actor=actor,
                        cycle=int(state.get("cycle") or 1),
                    )
                    for dimension, value in parsed_limits.items():
                        if value is not None and dimension != "tokens":
                            self._event(
                                events,
                                action="budget.limit.set",
                                decision="allow",
                                scope=subject_key,
                                dimension=dimension,
                                used=0,
                                limit=value,
                                reason=reason or "limits_updated",
                                actor=actor,
                                cycle=int(state.get("cycle") or 1),
                            )
                    if not reset:
                        project = None
                        task_id = scope_key if scope_type == "task" else ""
                        if scope_type == "task":
                            project = self._task_project(cur, scope_key)
                        limits_map = {subject_key: parsed_limits}
                        self._evaluate_state(
                            cur,
                            state,
                            limits_map.get(subject_key, {}),
                            now,
                            actor=actor,
                            project=project,
                            events=events,
                        )
                    self._persist_state(cur, state, now)
                    status = self._status_for_subject_locked(cur, scope_type, scope_key, now)
                conn.commit()
            except (ValidationError, NotFoundError, ConflictError):
                conn.rollback()
                raise
            except Exception as exc:
                conn.rollback()
                raise StoreError(f"could not set budget limits: {type(exc).__name__}") from exc
        return status, events

    def _status_for_subject_locked(self, cur, scope_type, scope_key, now):
        if scope_type == "task":
            project = self._task_project(cur, scope_key)
            return self._status_unlocked(cur, scope_key, project, now)
        cur.execute("SELECT * FROM control.budget_states WHERE subject_key=%s", (_subject_key("project", scope_key),))
        row = cur.fetchone()
        if row is None:
            row = {
                "subject_key": _subject_key("project", scope_key),
                "tokens": 0,
                "cost_micros": 0,
                "turns": 0,
                "requests": 0,
                "clock_started_at": None,
                "hard_stopped": False,
                "stop_reason": "",
                "stopped_at": None,
                "egress_token": None,
                "cycle": 1,
                "updated_at": now,
            }
        row = dict(row)
        row["_subject_type"] = "project"
        row["_subject_id"] = scope_key
        cur.execute(
            "SELECT * FROM control.budget_limits WHERE scope_type='project' AND scope_key=%s",
            (scope_key,),
        )
        limits = _limits_from_row(cur.fetchone())
        alerts = self._alerts_for(cur, row["subject_key"], int(row.get("cycle") or 1))
        return {
            "task_id": None,
            "project": scope_key,
            "cost_estimated": True,
            "price_input_per_m": self.price_input_per_m,
            "price_output_per_m": self.price_output_per_m,
            "task": None,
            "project": self._state_public(row, limits, now, alerts),
            "hard_stopped": bool(row.get("hard_stopped")),
            "stop_reason": row.get("stop_reason") or "",
        }

    def reset_budget(self, scope_type, scope_key, *, actor, reason="", limits=None):
        if limits is not None:
            return self.set_limits(scope_type, scope_key, limits, actor=actor, reason=reason, reset=True)
        scope_type, scope_key = _validate_scope(scope_type, scope_key)
        actor = _clean_text(actor, "actor", 128) or "system"
        reason = _clean_text(reason, "reason", MAX_TEXT)
        now = datetime.now(timezone.utc)
        events = []
        subject_key = _subject_key(scope_type, scope_key)
        with self._connect() as conn:
            try:
                with conn.cursor() as cur:
                    self._ensure_state_rows(cur, [(scope_type, scope_key)], now)
                    cur.execute(
                        "SELECT * FROM control.budget_states WHERE subject_key=%s FOR UPDATE",
                        (subject_key,),
                    )
                    state = dict(cur.fetchone())
                    state["_subject_type"] = scope_type
                    state["_subject_id"] = scope_key
                    cycle = int(state.get("cycle") or 1) + 1
                    state.update(
                        {
                            "tokens": 0,
                            "cost_micros": 0,
                            "turns": 0,
                            "requests": 0,
                            "clock_started_at": None,
                            "hard_stopped": False,
                            "stop_reason": "",
                            "stopped_at": None,
                            "cycle": cycle,
                        }
                    )
                    self._persist_state(cur, state, now)
                    self._event(
                        events,
                        action="budget.reset",
                        decision="allow",
                        scope=subject_key,
                        dimension="tokens",
                        used=0,
                        limit=0,
                        reason=reason or "reset",
                        actor=actor,
                        cycle=cycle,
                    )
                    status = self._status_for_subject_locked(cur, scope_type, scope_key, now)
                conn.commit()
            except Exception as exc:
                conn.rollback()
                raise StoreError(f"could not reset budget: {type(exc).__name__}") from exc
        return status, events

    def assign_project(self, task_id, project, *, actor, reason=""):
        task_id = _validate_task_id(task_id)
        project = _validate_project(project)
        actor = _clean_text(actor, "actor", 128) or "system"
        reason = _clean_text(reason, "reason", MAX_TEXT)
        now = datetime.now(timezone.utc)
        events = []
        with self._connect() as conn:
            try:
                with conn.cursor() as cur:
                    self._ensure_state_rows(cur, [("task", task_id), ("project", project)], now)
                    cur.execute(
                        """SELECT subject_key, tokens, cost_micros, turns, requests, hard_stopped, stop_reason, stopped_at, clock_started_at, cycle, egress_token, updated_at
                           FROM control.budget_states WHERE subject_key = ANY(%s) ORDER BY subject_key FOR UPDATE""",
                        ([_subject_key("task", task_id), _subject_key("project", project)],),
                    )
                    states = {row["subject_key"]: dict(row) for row in cur.fetchall()}
                    cur.execute("SELECT project FROM control.task_projects WHERE task_id=%s FOR UPDATE", (task_id,))
                    existing = cur.fetchone()
                    if existing and existing["project"] != project:
                        raise ConflictError(f"task already assigned to project {existing['project']}")
                    if existing:
                        status = self._status_unlocked(cur, task_id, project, now)
                        conn.commit()
                        return status, events
                    task_state = states[_subject_key("task", task_id)]
                    project_state = states[_subject_key("project", project)]
                    migrated = False
                    if int(task_state.get("tokens") or 0) or int(task_state.get("cost_micros") or 0) or int(task_state.get("turns") or 0) or int(task_state.get("requests") or 0):
                        project_state["tokens"] = int(project_state.get("tokens") or 0) + int(task_state.get("tokens") or 0)
                        project_state["cost_micros"] = int(project_state.get("cost_micros") or 0) + int(task_state.get("cost_micros") or 0)
                        project_state["turns"] = int(project_state.get("turns") or 0) + int(task_state.get("turns") or 0)
                        project_state["requests"] = int(project_state.get("requests") or 0) + int(task_state.get("requests") or 0)
                        migrated = True
                    if task_state.get("clock_started_at") and not project_state.get("clock_started_at"):
                        project_state["clock_started_at"] = task_state.get("clock_started_at")
                        migrated = True
                    if migrated:
                        project_state["_subject_type"] = "project"
                        project_state["_subject_id"] = project
                        project_state["subject_key"] = _subject_key("project", project)
                        project_limits = self._limits_locked(cur, task_id, project).get(
                            project_state["subject_key"], {}
                        )
                        self._evaluate_state(
                            cur,
                            project_state,
                            project_limits,
                            now,
                            actor=actor,
                            project=project,
                            events=events,
                        )
                        self._persist_state(cur, project_state, now)
                    cur.execute(
                        """INSERT INTO control.task_projects (task_id, project, updated_at, updated_by)
                           VALUES (%s, %s, %s, %s)
                           ON CONFLICT (task_id) DO UPDATE SET project=EXCLUDED.project, updated_at=EXCLUDED.updated_at, updated_by=EXCLUDED.updated_by""",
                        (task_id, project, now, actor),
                    )
                    self._event(
                        events,
                        action="budget.project.assign",
                        decision="allow",
                        scope=_subject_key("task", task_id),
                        dimension="tokens",
                        used=0,
                        limit=0,
                        reason=reason or f"project:{project}",
                        actor=actor,
                        cycle=int(task_state.get("cycle") or 1),
                    )
                    status = self._status_unlocked(cur, task_id, project, now)
                conn.commit()
            except (ValidationError, ConflictError):
                conn.rollback()
                raise
            except Exception as exc:
                conn.rollback()
                raise StoreError(f"could not assign project: {type(exc).__name__}") from exc
        return status, events

    def egress_budget_token(self, task_id):
        task_id = _validate_task_id(task_id)
        now = datetime.now(timezone.utc)
        with self._connect() as conn:
            try:
                with conn.cursor() as cur:
                    project = self._task_project(cur, task_id)
                    limits = self._limits_locked(cur, task_id, project)
                    if not any(limits.values()):
                        conn.commit()
                        return None
                    subjects = [("task", task_id)]
                    if project:
                        subjects.append(("project", project))
                    states = self._ensure_state_rows(cur, subjects, now)
                    state = states[_subject_key("task", task_id)]
                    token = state.get("egress_token")
                    if not token:
                        token = secrets.token_urlsafe(24)
                        cur.execute(
                            "UPDATE control.budget_states SET egress_token=%s, updated_at=%s WHERE subject_key=%s",
                            (token, now, _subject_key("task", task_id)),
                        )
                conn.commit()
            except Exception as exc:
                conn.rollback()
                raise StoreError(f"could not issue egress budget token: {type(exc).__name__}") from exc
        return token

    def validate_egress_token(self, task_id, token):
        try:
            task_id = _validate_task_id(task_id)
        except ValidationError:
            return False
        if not isinstance(token, str) or not token:
            return False
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT egress_token FROM control.budget_states WHERE subject_key=%s",
                    (_subject_key("task", task_id),),
                )
                row = cur.fetchone()
        stored = row.get("egress_token") if row else None
        return bool(stored) and hmac.compare_digest(str(stored), token)

    def task_budget_enabled(self, task_id):
        task_id = _validate_task_id(task_id)
        with self._connect() as conn:
            with conn.cursor() as cur:
                project = self._task_project(cur, task_id)
                limits = self._limits_locked(cur, task_id, project)
        return any(limits.values())

    def task_is_stopped(self, task_id):
        try:
            if not self.task_budget_enabled(task_id):
                return False
            result, _ = self.check_task(task_id, actor="system", source="control_gate", start_clock=False)
            return (not result["allowed"]) or bool(result.get("hard_stopped"))
        except Exception:
            return True
