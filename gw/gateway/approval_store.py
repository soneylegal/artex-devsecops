import os
import re
import secrets
import time
from datetime import datetime, timedelta, timezone

from gateway import approval_policy

TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
ACTION_HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
REQUEST_ID_RE = re.compile(r"^apr-[0-9a-f]{16}$")
MAX_REASON_LENGTH = 512
MAX_SUMMARY_LENGTH = 512
MAX_TARGET_LENGTH = 512

SCHEMA_STATEMENTS = (
    "CREATE SCHEMA IF NOT EXISTS control",
    """CREATE TABLE IF NOT EXISTS control.approval_requests (
    id TEXT PRIMARY KEY,
    action_hash TEXT NOT NULL,
    task_id TEXT NOT NULL,
    action_type TEXT NOT NULL CHECK (action_type IN ('shell', 'http')),
    action_class TEXT NOT NULL,
    risk TEXT NOT NULL CHECK (risk IN ('low', 'medium', 'high', 'critical')),
    required_approvers INTEGER NOT NULL CHECK (required_approvers BETWEEN 1 AND 2),
    summary TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    scope_digest TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'consumed', 'expired')),
    requested_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    decided_at TIMESTAMPTZ,
    consumed_at TIMESTAMPTZ,
    consumed_by TEXT,
    decision_reason TEXT NOT NULL DEFAULT ''
)""",
    """CREATE UNIQUE INDEX IF NOT EXISTS control_approval_requests_active_hash
    ON control.approval_requests (action_hash)
    WHERE status IN ('pending', 'approved')""",
    """CREATE INDEX IF NOT EXISTS control_approval_requests_task
    ON control.approval_requests (task_id, status, created_at DESC)""",
    """CREATE TABLE IF NOT EXISTS control.approval_decisions (
    id BIGSERIAL PRIMARY KEY,
    approval_id TEXT NOT NULL REFERENCES control.approval_requests(id) ON DELETE CASCADE,
    approver TEXT NOT NULL,
    role TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('allow', 'deny')),
    reason TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (approval_id, approver)
)""",
    """CREATE TABLE IF NOT EXISTS control.kill_switches (
    scope_key TEXT PRIMARY KEY,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    reason TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
)""",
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


def _clean_text(value, field, max_length=MAX_REASON_LENGTH):
    if value is None:
        return ""
    cleaned = "".join(ch if ch in "\t" else (ch if ord(ch) >= 32 else " ") for ch in str(value))
    cleaned = cleaned.strip()
    if len(cleaned) > max_length:
        raise ValidationError(f"{field} exceeds {max_length} characters")
    return cleaned


def _validate_task_id(task_id):
    if not isinstance(task_id, str) or not TASK_ID_RE.match(task_id.strip()):
        raise ValidationError("invalid task_id")
    return task_id.strip()


def _validate_action_hash(action_hash):
    if not isinstance(action_hash, str) or not ACTION_HASH_RE.match(action_hash):
        raise ValidationError("invalid action_hash")
    return action_hash


def _validate_request_id(request_id):
    if not isinstance(request_id, str) or not REQUEST_ID_RE.match(request_id):
        raise ValidationError("invalid approval id")
    return request_id


def _validate_principal(value, field):
    cleaned = _clean_text(value, field, 128)
    if not cleaned:
        raise ValidationError(f"{field} must not be empty")
    return cleaned


def _request_public(row, decisions=None):
    public = {
        "id": row["id"],
        "action_hash": row["action_hash"],
        "task_id": row["task_id"],
        "action_type": row["action_type"],
        "action_class": row["action_class"],
        "risk": row["risk"],
        "required_approvers": row["required_approvers"],
        "summary": row["summary"],
        "target": row["target"],
        "scope_digest": row["scope_digest"],
        "status": row["status"],
        "requested_by": row["requested_by"],
        "created_at": _iso(row["created_at"]),
        "expires_at": _iso(row["expires_at"]),
        "decided_at": _iso(row.get("decided_at")),
        "consumed_at": _iso(row.get("consumed_at")),
        "consumed_by": row.get("consumed_by"),
        "decision_reason": row.get("decision_reason") or "",
    }
    if decisions is not None:
        public["decisions"] = [
            {
                "approver": item["approver"],
                "role": item["role"],
                "decision": item["decision"],
                "reason": item.get("reason") or "",
                "created_at": _iso(item["created_at"]),
            }
            for item in decisions
        ]
        public["approvals_count"] = sum(1 for item in decisions if item["decision"] == "allow")
    return public


def _kill_public(row):
    return {
        "scope": "global" if row["scope_key"] == "global" else "task",
        "task_id": None if row["scope_key"] == "global" else row["scope_key"].split(":", 1)[1],
        "enabled": bool(row["enabled"]),
        "reason": row["reason"],
        "actor": row["actor"],
        "updated_at": _iso(row["updated_at"]),
    }


class ApprovalStore:
    def __init__(
        self,
        *,
        host=None,
        port=None,
        user=None,
        password=None,
        dbname=None,
        sslmode=None,
    ):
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
        raise StoreError(f"approval store initialization failed: {type(last_error).__name__}") from last_error

    def _decisions_for(self, cur, request_id):
        cur.execute(
            "SELECT * FROM control.approval_decisions WHERE approval_id=%s ORDER BY created_at, id",
            (request_id,),
        )
        return cur.fetchall()

    def _get_request_row(self, cur, request_id):
        cur.execute("SELECT * FROM control.approval_requests WHERE id=%s", (request_id,))
        return cur.fetchone()

    def create_or_get_request(
        self,
        *,
        action_hash,
        task_id,
        action_type,
        action_class,
        risk,
        required_approvers,
        summary,
        target="",
        scope_digest="",
        requested_by,
        ttl_seconds=approval_policy.DEFAULT_APPROVAL_TTL_SECONDS,
    ):
        action_hash = _validate_action_hash(action_hash)
        task_id = _validate_task_id(task_id)
        if action_type not in approval_policy.ACTION_TYPES:
            raise ValidationError("invalid action_type")
        if risk not in approval_policy.RISK_LEVELS:
            raise ValidationError("invalid risk")
        if required_approvers not in (1, 2):
            raise ValidationError("required_approvers must be 1 or 2")
        try:
            ttl = approval_policy.validate_approval_ttl(int(ttl_seconds))
        except (TypeError, ValueError, approval_policy.ApprovalPolicyError) as exc:
            raise ValidationError(str(exc)) from exc
        summary = _clean_text(summary, "summary", MAX_SUMMARY_LENGTH)
        if not summary:
            summary = action_type
        target = _clean_text(target, "target", MAX_TARGET_LENGTH)
        scope_digest = _clean_text(scope_digest, "scope_digest", 255)
        requested_by = _validate_principal(requested_by, "requested_by")
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(seconds=ttl)
        with self._connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        """UPDATE control.approval_requests
                           SET status='expired'
                           WHERE action_hash=%s AND status IN ('pending', 'approved') AND expires_at <= %s""",
                        (action_hash, now),
                    )
                    cur.execute(
                        """SELECT * FROM control.approval_requests
                           WHERE action_hash=%s AND status IN ('pending', 'approved')
                           ORDER BY created_at DESC LIMIT 1 FOR UPDATE""",
                        (action_hash,),
                    )
                    row = cur.fetchone()
                    if row is not None and row["status"] == "pending":
                        decisions = self._decisions_for(cur, row["id"])
                        conn.commit()
                        return _request_public(row, decisions)
                    if row is not None and row["status"] == "approved":
                        decisions = self._decisions_for(cur, row["id"])
                        conn.commit()
                        return _request_public(row, decisions)
                    request_id = "apr-" + secrets.token_hex(8)
                    cur.execute(
                        """INSERT INTO control.approval_requests
                           (id, action_hash, task_id, action_type, action_class, risk, required_approvers,
                            summary, target, scope_digest, status, requested_by, created_at, expires_at)
                           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'pending', %s, %s, %s)
                           RETURNING *""",
                        (
                            request_id,
                            action_hash,
                            task_id,
                            action_type,
                            action_class,
                            risk,
                            required_approvers,
                            summary,
                            target,
                            scope_digest,
                            requested_by,
                            now,
                            expires_at,
                        ),
                    )
                    row = cur.fetchone()
                    decisions = self._decisions_for(cur, row["id"])
                conn.commit()
            except Exception as exc:
                conn.rollback()
                if type(exc).__name__ == "UniqueViolation":
                    with conn.cursor() as cur:
                        cur.execute(
                            """SELECT * FROM control.approval_requests
                               WHERE action_hash=%s AND status IN ('pending', 'approved')
                               ORDER BY created_at DESC LIMIT 1""",
                            (action_hash,),
                        )
                        row = cur.fetchone()
                        if row is not None:
                            decisions = self._decisions_for(cur, row["id"])
                            return _request_public(row, decisions)
                    raise ConflictError("approval request already exists") from exc
                raise StoreError(f"could not create approval request: {type(exc).__name__}") from exc
        return _request_public(row, decisions)

    def get_request(self, request_id):
        request_id = _validate_request_id(request_id)
        with self._connect() as conn:
            with conn.cursor() as cur:
                row = self._get_request_row(cur, request_id)
                if not row:
                    raise NotFoundError("approval request not found")
                decisions = self._decisions_for(cur, request_id)
        return _request_public(row, decisions)

    def expire_stale(self):
        """Mark overdue pending/approved requests as expired so old approvals do not linger."""
        now = datetime.now(timezone.utc)
        try:
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """UPDATE control.approval_requests
                           SET status='expired'
                           WHERE status IN ('pending', 'approved') AND expires_at <= %s""",
                        (now,),
                    )
                conn.commit()
        except StoreError:
            raise
        except Exception as exc:
            raise StoreError(f"could not expire stale approvals: {type(exc).__name__}") from exc
        return self

    def list_requests(self, *, status=None, task_id=None, limit=200):
        if status is not None and status not in ("pending", "approved", "denied", "consumed", "expired"):
            raise ValidationError("invalid status filter")
        if task_id is not None:
            task_id = _validate_task_id(task_id)
        limit = max(1, min(int(limit or 200), 500))
        clauses = []
        params = []
        if status:
            clauses.append("status=%s")
            params.append(status)
        if task_id:
            clauses.append("task_id=%s")
            params.append(task_id)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        try:
            self.expire_stale()
        except StoreError:
            raise
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"SELECT * FROM control.approval_requests{where} ORDER BY created_at DESC, id DESC LIMIT %s",
                    (*params, limit),
                )
                rows = cur.fetchall()
                results = []
                for row in rows:
                    decisions = self._decisions_for(cur, row["id"])
                    results.append(_request_public(row, decisions))
        return results

    def decide(self, request_ref, *, approver, role, decision, reason=""):
        request_ref = request_ref.strip() if isinstance(request_ref, str) else request_ref
        if not isinstance(request_ref, str) or not request_ref:
            raise ValidationError("invalid approval id")
        if decision not in ("allow", "deny"):
            raise ValidationError("decision must be allow or deny")
        approver = _validate_principal(approver, "approver")
        role = _validate_principal(role, "role")
        reason = _clean_text(reason, "reason", MAX_REASON_LENGTH)
        now = datetime.now(timezone.utc)
        with self._connect() as conn:
            try:
                with conn.cursor() as cur:
                    if REQUEST_ID_RE.match(request_ref):
                        cur.execute(
                            "SELECT * FROM control.approval_requests WHERE id=%s FOR UPDATE",
                            (request_ref,),
                        )
                    elif ACTION_HASH_RE.match(request_ref):
                        cur.execute(
                            """SELECT * FROM control.approval_requests
                               WHERE action_hash=%s AND status IN ('pending', 'approved')
                               ORDER BY created_at DESC LIMIT 1 FOR UPDATE""",
                            (request_ref,),
                        )
                    else:
                        raise ValidationError("invalid approval id or action hash")
                    row = cur.fetchone()
                    if not row:
                        raise NotFoundError("approval request not found")
                    if row["status"] in ("denied", "consumed"):
                        raise ConflictError(f"approval is already {row['status']}")
                    if row["status"] == "approved":
                        raise ConflictError("approval is already approved")
                    if row["expires_at"] <= now:
                        cur.execute(
                            "UPDATE control.approval_requests SET status='expired' WHERE id=%s",
                            (row["id"],),
                        )
                        conn.commit()
                        raise ConflictError("approval expired")
                    if approver == row["requested_by"]:
                        raise ValidationError("self-approval is not allowed")
                    existing = self._decisions_for(cur, row["id"])
                    if any(item["approver"] == approver for item in existing):
                        raise ConflictError("approver already decided this request")
                    if row["status"] == "denied":
                        raise ConflictError("approval request was denied")
                    cur.execute(
                        """INSERT INTO control.approval_decisions
                           (approval_id, approver, role, decision, reason, created_at)
                           VALUES (%s, %s, %s, %s, %s, %s)""",
                        (row["id"], approver, role, decision, reason, now),
                    )
                    if decision == "deny":
                        cur.execute(
                            """UPDATE control.approval_requests
                               SET status='denied', decided_at=%s, decision_reason=%s
                               WHERE id=%s RETURNING *""",
                            (now, reason or f"denied by {approver}", row["id"]),
                        )
                    else:
                        allow_count = sum(1 for item in existing if item["decision"] == "allow") + 1
                        if allow_count >= row["required_approvers"]:
                            cur.execute(
                                """UPDATE control.approval_requests
                                   SET status='approved', decided_at=%s, decision_reason=%s
                                   WHERE id=%s RETURNING *""",
                                (now, reason or f"approved by {approver}", row["id"]),
                            )
                        else:
                            cur.execute(
                                "SELECT * FROM control.approval_requests WHERE id=%s",
                                (row["id"],),
                            )
                    updated = cur.fetchone()
                    decisions = self._decisions_for(cur, row["id"])
                conn.commit()
            except (ValidationError, NotFoundError, ConflictError):
                conn.rollback()
                raise
            except Exception as exc:
                conn.rollback()
                if type(exc).__name__ == "UniqueViolation":
                    raise ConflictError("approver already decided this request") from exc
                raise StoreError(f"could not decide approval: {type(exc).__name__}") from exc
        return _request_public(updated, decisions)

    def consume_approved(self, *, action_hash, task_id, consumer):
        action_hash = _validate_action_hash(action_hash)
        task_id = _validate_task_id(task_id)
        consumer = _validate_principal(consumer, "consumer")
        now = datetime.now(timezone.utc)
        with self._connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        """SELECT * FROM control.approval_requests
                           WHERE action_hash=%s AND task_id=%s AND status='approved' AND expires_at > %s
                           ORDER BY decided_at DESC NULLS LAST, created_at DESC LIMIT 1 FOR UPDATE""",
                        (action_hash, task_id, now),
                    )
                    row = cur.fetchone()
                    if not row:
                        cur.execute(
                            """UPDATE control.approval_requests SET status='expired'
                               WHERE action_hash=%s AND status='approved' AND expires_at <= %s""",
                            (action_hash, now),
                        )
                        conn.commit()
                        return None
                    cur.execute(
                        """UPDATE control.approval_requests
                           SET status='consumed', consumed_at=%s, consumed_by=%s
                           WHERE id=%s RETURNING *""",
                        (now, consumer, row["id"]),
                    )
                    updated = cur.fetchone()
                    decisions = self._decisions_for(cur, row["id"])
                conn.commit()
            except Exception as exc:
                conn.rollback()
                raise StoreError(f"could not consume approval: {type(exc).__name__}") from exc
        return _request_public(updated, decisions)

    def usable_approvals_for_task(self, task_id):
        task_id = _validate_task_id(task_id)
        now = datetime.now(timezone.utc)
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT * FROM control.approval_requests
                       WHERE task_id=%s AND status='approved' AND expires_at > %s
                       ORDER BY decided_at NULLS LAST, created_at""",
                    (task_id, now),
                )
                rows = cur.fetchall()
                results = []
                for row in rows:
                    decisions = self._decisions_for(cur, row["id"])
                    public = _request_public(row, decisions)
                    results.append(
                        {
                            "id": public["id"],
                            "action_hash": public["action_hash"],
                            "action_type": public["action_type"],
                            "expires_at": public["expires_at"],
                            "summary": public["summary"],
                            "target": public["target"],
                            "required_approvers": public["required_approvers"],
                            "approvers": [
                                item["approver"]
                                for item in public["decisions"]
                                if item["decision"] == "allow"
                            ],
                        }
                    )
        return results

    def set_kill_switch(self, *, scope, enabled, reason, actor, task_id=None):
        if scope not in ("global", "task"):
            raise ValidationError("scope must be global or task")
        if scope == "global":
            scope_key = "global"
        else:
            task_id = _validate_task_id(task_id)
            scope_key = f"task:{task_id}"
        if not isinstance(enabled, bool):
            raise ValidationError("enabled must be a boolean")
        reason = _clean_text(reason, "reason", MAX_REASON_LENGTH)
        actor = _validate_principal(actor, "actor")
        now = datetime.now(timezone.utc)
        with self._connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        """INSERT INTO control.kill_switches (scope_key, enabled, reason, actor, updated_at)
                           VALUES (%s, %s, %s, %s, %s)
                           ON CONFLICT (scope_key) DO UPDATE
                           SET enabled=EXCLUDED.enabled, reason=EXCLUDED.reason,
                               actor=EXCLUDED.actor, updated_at=EXCLUDED.updated_at
                           RETURNING *""",
                        (scope_key, enabled, reason, actor, now),
                    )
                    row = cur.fetchone()
                conn.commit()
            except Exception as exc:
                conn.rollback()
                raise StoreError(f"could not update kill switch: {type(exc).__name__}") from exc
        result = _kill_public(row)
        if scope == "task":
            result["task_id"] = task_id
        return result

    def list_kill_switches(self):
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM control.kill_switches ORDER BY scope_key")
                return [_kill_public(row) for row in cur.fetchall()]

    def get_kill_switch(self, scope_key):
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM control.kill_switches WHERE scope_key=%s", (scope_key,))
                row = cur.fetchone()
        return _kill_public(row) if row else None

    def kill_status(self, task_id=None):
        keys = ["global"]
        if task_id is not None:
            task_id = _validate_task_id(task_id)
            keys.insert(0, f"task:{task_id}")
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT * FROM control.kill_switches WHERE scope_key = ANY(%s) AND enabled=TRUE",
                    (keys,),
                )
                rows = cur.fetchall()
        by_key = {row["scope_key"]: _kill_public(row) for row in rows}
        for key in keys:
            if key in by_key:
                state = by_key[key]
                return {
                    "killed": True,
                    "scope": state["scope"],
                    "task_id": state["task_id"],
                    "reason": state["reason"],
                    "actor": state["actor"],
                    "updated_at": state["updated_at"],
                }
        return {"killed": False, "scope": None, "task_id": None, "reason": "", "actor": "", "updated_at": None}
