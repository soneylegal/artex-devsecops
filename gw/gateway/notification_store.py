import json
import os
import time
from datetime import datetime, timezone

from gateway import notification_security

CHANNEL_KINDS = ("webhook", "slack", "teams", "email")
INTEGRATION_PROVIDERS = ("github", "gitlab")
OUTBOX_STATUSES = ("pending", "delivered", "dead_letter")
EVENT_TYPES = (
    "finding.created",
    "finding.critical",
    "finding.status_changed",
    "finding.risk_accepted",
    "finding.risk_expiring",
    "finding.risk_expired",
    "finding.sla_breached",
)

SCHEMA_STATEMENTS = (
    "CREATE SCHEMA IF NOT EXISTS control",
    """CREATE TABLE IF NOT EXISTS control.notification_channels (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL CHECK (kind IN ('webhook', 'slack', 'teams', 'email')),
    config_encrypted TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    events JSONB NOT NULL DEFAULT '[]'::jsonb,
    project_filter TEXT,
    rate_limit_per_minute INTEGER NOT NULL DEFAULT 30,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
)""",
    """CREATE TABLE IF NOT EXISTS control.issue_integrations (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    provider TEXT NOT NULL CHECK (provider IN ('github', 'gitlab')),
    base_url TEXT NOT NULL,
    repository TEXT NOT NULL,
    config_encrypted TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    events JSONB NOT NULL DEFAULT '[]'::jsonb,
    project_filter TEXT,
    close_on_fixed BOOLEAN NOT NULL DEFAULT TRUE,
    rate_limit_per_minute INTEGER NOT NULL DEFAULT 30,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
)""",
    """CREATE TABLE IF NOT EXISTS control.finding_issue_links (
    id BIGSERIAL PRIMARY KEY,
    finding_id BIGINT NOT NULL REFERENCES control.evidence_findings(id) ON DELETE CASCADE,
    integration_id TEXT NOT NULL REFERENCES control.issue_integrations(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    external_id TEXT NOT NULL,
    issue_url TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'open',
    last_synced_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (finding_id, integration_id),
    UNIQUE (integration_id, external_id)
)""",
    """CREATE INDEX IF NOT EXISTS control_finding_issue_links_finding
    ON control.finding_issue_links (finding_id, id)""",
    """CREATE TABLE IF NOT EXISTS control.notification_outbox (
    id BIGSERIAL PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('channel', 'issue')),
    target_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    dedup_key TEXT NOT NULL UNIQUE,
    event_type TEXT NOT NULL,
    finding_id BIGINT REFERENCES control.evidence_findings(id) ON DELETE SET NULL,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'delivered', 'dead_letter')),
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 8,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    lease_until TIMESTAMPTZ,
    last_error TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    delivered_at TIMESTAMPTZ
)""",
    """CREATE INDEX IF NOT EXISTS control_notification_outbox_due
    ON control.notification_outbox (status, next_attempt_at, id)""",
    """CREATE INDEX IF NOT EXISTS control_notification_outbox_target
    ON control.notification_outbox (kind, target_id, delivered_at DESC)""",
    """CREATE INDEX IF NOT EXISTS control_notification_outbox_finding
    ON control.notification_outbox (finding_id, id DESC)""",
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
        return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    return value


class NotificationStore:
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
            raise StoreError("psycopg dependency is not installed") from exc
        try:
            return psycopg.connect(
                host=self.host, port=self.port, user=self.user, password=self.password,
                dbname=self.dbname, sslmode=self.sslmode, connect_timeout=5, row_factory=dict_row,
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
        raise StoreError(f"notification store initialization failed: {type(last_error).__name__}") from last_error

    def _channel_public(self, row):
        if not row:
            return None
        return {
            "id": row["id"],
            "name": row["name"],
            "kind": row["kind"],
            "enabled": bool(row["enabled"]),
            "events": list(row["events"] or []),
            "project_filter": row["project_filter"],
            "rate_limit_per_minute": int(row["rate_limit_per_minute"]),
            "config_masked": notification_security.mask_config(row["kind"], {}),
            "config_encrypted": row["config_encrypted"],
            "created_by": row["created_by"],
            "created_at": _iso(row["created_at"]),
            "updated_at": _iso(row["updated_at"]),
        }

    def _channel_doc(self, row):
        if not row:
            return None
        return {
            "id": row["id"],
            "name": row["name"],
            "kind": row["kind"],
            "enabled": bool(row["enabled"]),
            "events": list(row["events"] or []),
            "project_filter": row["project_filter"],
            "rate_limit_per_minute": int(row["rate_limit_per_minute"]),
            "config_masked": notification_security.mask_config(row["kind"], {}),
            "created_by": row["created_by"],
            "created_at": _iso(row["created_at"]),
            "updated_at": _iso(row["updated_at"]),
        }

    def create_channel(self, *, channel_id, name, kind, config_encrypted, enabled=True, events=None, project_filter=None, rate_limit_per_minute=30, actor="system"):
        if kind not in CHANNEL_KINDS:
            raise ValidationError("invalid channel kind")
        try:
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """INSERT INTO control.notification_channels
                           (id, name, kind, config_encrypted, enabled, events, project_filter,
                            rate_limit_per_minute, created_by)
                           VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s) RETURNING *""",
                        (
                            channel_id, name, kind, config_encrypted, bool(enabled),
                            json.dumps(list(events or []), separators=(",", ":")),
                            project_filter, int(rate_limit_per_minute), actor,
                        ),
                    )
                    row = cur.fetchone()
                conn.commit()
            return self._channel_doc(row)
        except Exception as exc:
            if type(exc).__name__ == "UniqueViolation":
                raise ConflictError("channel name already exists") from exc
            raise StoreError(f"could not create channel: {type(exc).__name__}") from exc

    def list_channels(self):
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM control.notification_channels ORDER BY created_at, id")
                return [self._channel_doc(row) for row in cur.fetchall()]

    def get_channel_record(self, channel_id):
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM control.notification_channels WHERE id=%s", (channel_id,))
                row = cur.fetchone()
                if not row:
                    raise NotFoundError("channel not found")
                return self._channel_public(row)

    def set_channel_enabled(self, channel_id, enabled):
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE control.notification_channels SET enabled=%s, updated_at=now() WHERE id=%s RETURNING *",
                    (bool(enabled), channel_id),
                )
                row = cur.fetchone()
                if not row:
                    raise NotFoundError("channel not found")
            conn.commit()
        return self._channel_doc(row)

    def update_channel(self, channel_id, *, config_encrypted=None, events=None, enabled=None, rate_limit_per_minute=None, project_filter=None):
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM control.notification_channels WHERE id=%s FOR UPDATE", (channel_id,))
                row = cur.fetchone()
                if not row:
                    raise NotFoundError("channel not found")
                cur.execute(
                    """UPDATE control.notification_channels
                       SET config_encrypted=%s, events=%s::jsonb, enabled=%s,
                           rate_limit_per_minute=%s, project_filter=%s, updated_at=now()
                       WHERE id=%s RETURNING *""",
                    (
                        config_encrypted if config_encrypted is not None else row["config_encrypted"],
                        json.dumps(list(events if events is not None else (row["events"] or [])), separators=(",", ":")),
                        bool(row["enabled"]) if enabled is None else bool(enabled),
                        int(rate_limit_per_minute if rate_limit_per_minute is not None else row["rate_limit_per_minute"]),
                        project_filter if project_filter is not None else row["project_filter"],
                        channel_id,
                    ),
                )
                updated = cur.fetchone()
            conn.commit()
        return self._channel_doc(updated)

    def _integration_doc(self, row):
        if not row:
            return None
        return {
            "id": row["id"],
            "name": row["name"],
            "provider": row["provider"],
            "base_url": row["base_url"],
            "repository": row["repository"],
            "enabled": bool(row["enabled"]),
            "events": list(row["events"] or []),
            "project_filter": row["project_filter"],
            "close_on_fixed": bool(row["close_on_fixed"]),
            "rate_limit_per_minute": int(row["rate_limit_per_minute"]),
            "config_masked": notification_security.mask_integration_config(row["provider"], {"token": row["config_encrypted"]}),
            "created_by": row["created_by"],
            "created_at": _iso(row["created_at"]),
            "updated_at": _iso(row["updated_at"]),
        }

    def _integration_internal(self, row):
        if not row:
            return None
        return {
            "id": row["id"], "name": row["name"], "provider": row["provider"],
            "base_url": row["base_url"], "repository": row["repository"],
            "config_encrypted": row["config_encrypted"], "enabled": bool(row["enabled"]),
            "events": list(row["events"] or []), "project_filter": row["project_filter"],
            "close_on_fixed": bool(row["close_on_fixed"]),
            "rate_limit_per_minute": int(row["rate_limit_per_minute"]),
            "created_by": row["created_by"], "created_at": _iso(row["created_at"]),
            "updated_at": _iso(row["updated_at"]),
        }

    def create_integration(self, *, integration_id, name, provider, base_url, repository, config_encrypted, enabled=True, events=None, project_filter=None, close_on_fixed=True, rate_limit_per_minute=30, actor="system"):
        if provider not in INTEGRATION_PROVIDERS:
            raise ValidationError("invalid issue integration provider")
        try:
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """INSERT INTO control.issue_integrations
                           (id, name, provider, base_url, repository, config_encrypted, enabled, events,
                            project_filter, close_on_fixed, rate_limit_per_minute, created_by)
                           VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s) RETURNING *""",
                        (
                            integration_id, name, provider, base_url, repository, config_encrypted,
                            bool(enabled), json.dumps(list(events or []), separators=(",", ":")),
                            project_filter, bool(close_on_fixed), int(rate_limit_per_minute), actor,
                        ),
                    )
                    row = cur.fetchone()
                conn.commit()
            return self._integration_doc(row)
        except Exception as exc:
            if type(exc).__name__ == "UniqueViolation":
                raise ConflictError("integration name already exists") from exc
            raise StoreError(f"could not create integration: {type(exc).__name__}") from exc

    def list_integrations(self):
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM control.issue_integrations ORDER BY created_at, id")
                return [self._integration_doc(row) for row in cur.fetchall()]

    def get_integration_record(self, integration_id):
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM control.issue_integrations WHERE id=%s", (integration_id,))
                row = cur.fetchone()
                if not row:
                    raise NotFoundError("integration not found")
                return self._integration_internal(row)

    def set_integration_enabled(self, integration_id, enabled):
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE control.issue_integrations SET enabled=%s, updated_at=now() WHERE id=%s RETURNING *",
                    (bool(enabled), integration_id),
                )
                row = cur.fetchone()
                if not row:
                    raise NotFoundError("integration not found")
            conn.commit()
        return self._integration_doc(row)

    def list_channel_records(self):
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM control.notification_channels ORDER BY created_at, id")
                return [self._channel_public(row) for row in cur.fetchall()]

    def list_integration_records(self):
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM control.issue_integrations ORDER BY created_at, id")
                return [self._integration_internal(row) for row in cur.fetchall()]

    def list_enabled_channels(self):
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM control.notification_channels WHERE enabled=TRUE ORDER BY id")
                return [self._channel_public(row) for row in cur.fetchall()]

    def list_enabled_integrations(self):
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM control.issue_integrations WHERE enabled=TRUE ORDER BY id")
                return [self._integration_internal(row) for row in cur.fetchall()]

    def _link_doc(self, row, integration_name=None):
        if not row:
            return None
        return {
            "id": str(row["id"]),
            "finding_id": str(row["finding_id"]),
            "integration_id": row["integration_id"],
            "integration_name": integration_name or row.get("integration_name") or "",
            "provider": row["provider"],
            "external_id": row["external_id"],
            "issue_url": row["issue_url"],
            "state": row["state"],
            "last_synced_at": _iso(row["last_synced_at"]),
            "created_at": _iso(row["created_at"]),
            "updated_at": _iso(row["updated_at"]),
        }

    def list_links(self, *, finding_id=None, integration_id=None):
        clauses, params = [], []
        if finding_id is not None:
            clauses.append("l.finding_id=%s")
            params.append(int(finding_id))
        if integration_id is not None:
            clauses.append("l.integration_id=%s")
            params.append(integration_id)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""SELECT l.*, i.name AS integration_name
                        FROM control.finding_issue_links l
                        JOIN control.issue_integrations i ON i.id=l.integration_id{where}
                        ORDER BY l.id""",
                    params,
                )
                return [self._link_doc(row) for row in cur.fetchall()]

    def get_link(self, link_id):
        try:
            link_num = int(link_id)
        except (TypeError, ValueError) as exc:
            raise ValidationError("invalid link id") from exc
        if link_num <= 0:
            raise ValidationError("invalid link id")
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT l.*, i.name AS integration_name
                       FROM control.finding_issue_links l
                       JOIN control.issue_integrations i ON i.id=l.integration_id
                       WHERE l.id=%s""",
                    (link_num,),
                )
                row = cur.fetchone()
                if not row:
                    raise NotFoundError("issue link not found")
                return self._link_doc(row)

    def get_link_for_finding(self, finding_id, integration_id):
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT * FROM control.finding_issue_links WHERE finding_id=%s AND integration_id=%s",
                    (int(finding_id), integration_id),
                )
                row = cur.fetchone()
                return self._link_doc(row) if row else None

    def upsert_link(self, *, finding_id, integration_id, provider, external_id, issue_url, state="open", now=None):
        now = now or datetime.now(timezone.utc)
        try:
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """INSERT INTO control.finding_issue_links
                           (finding_id, integration_id, provider, external_id, issue_url, state,
                            last_synced_at, created_at, updated_at)
                           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                           ON CONFLICT (finding_id, integration_id) DO UPDATE SET
                             provider=EXCLUDED.provider, external_id=EXCLUDED.external_id,
                             issue_url=EXCLUDED.issue_url, state=EXCLUDED.state,
                             last_synced_at=EXCLUDED.last_synced_at, updated_at=EXCLUDED.updated_at
                           RETURNING *""",
                        (int(finding_id), integration_id, provider, str(external_id), issue_url, state, now, now, now),
                    )
                    row = cur.fetchone()
                conn.commit()
            return self._link_doc(row)
        except Exception as exc:
            if type(exc).__name__ == "UniqueViolation":
                raise ConflictError("issue link already assigned to another finding") from exc
            raise StoreError(f"could not store issue link: {type(exc).__name__}") from exc

    def update_link_state(self, link_id, *, state, issue_url=None, last_synced_at=None):
        now = datetime.now(timezone.utc)
        try:
            link_num = int(link_id)
        except (TypeError, ValueError) as exc:
            raise ValidationError("invalid link id") from exc
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """UPDATE control.finding_issue_links
                       SET state=%s, issue_url=COALESCE(%s, issue_url), last_synced_at=%s, updated_at=%s
                       WHERE id=%s RETURNING *""",
                    (state, issue_url, last_synced_at or now, now, link_num),
                )
                row = cur.fetchone()
                if not row:
                    raise NotFoundError("issue link not found")
            conn.commit()
        return self._link_doc(row)

    def enqueue(self, *, kind, target_id, event_id, dedup_key, event_type, finding_id, payload, max_attempts=8, now=None):
        now = now or datetime.now(timezone.utc)
        try:
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """INSERT INTO control.notification_outbox
                           (kind, target_id, event_id, dedup_key, event_type, finding_id, payload,
                            max_attempts, next_attempt_at, created_at, updated_at)
                           VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s)
                           ON CONFLICT (dedup_key) DO NOTHING RETURNING *""",
                        (
                            kind, target_id, event_id, dedup_key, event_type,
                            int(finding_id) if finding_id is not None else None,
                            json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
                            int(max_attempts), now, now, now,
                        ),
                    )
                    row = cur.fetchone()
                    created = row is not None
                    if row is None:
                        cur.execute("SELECT * FROM control.notification_outbox WHERE dedup_key=%s", (dedup_key,))
                        row = cur.fetchone()
                conn.commit()
        except Exception as exc:
            raise StoreError(f"could not enqueue notification: {type(exc).__name__}") from exc
        public = self._outbox_doc(row)
        public["created"] = created
        return public

    def _outbox_doc(self, row):
        if not row:
            return None
        payload = row.get("payload") or {}
        return {
            "id": str(row["id"]),
            "kind": row["kind"],
            "target_id": row["target_id"],
            "event_id": row["event_id"],
            "event_type": row["event_type"],
            "finding_id": str(row["finding_id"]) if row.get("finding_id") is not None else None,
            "payload": payload,
            "status": row["status"],
            "attempts": int(row["attempts"]),
            "max_attempts": int(row["max_attempts"]),
            "next_attempt_at": _iso(row["next_attempt_at"]),
            "last_error": row["last_error"] or "",
            "created_at": _iso(row["created_at"]),
            "updated_at": _iso(row["updated_at"]),
            "delivered_at": _iso(row["delivered_at"]),
        }

    def claim_due(self, *, limit=20, lease_seconds=60, now=None):
        now = now or datetime.now(timezone.utc)
        try:
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """WITH due AS (
                             SELECT id FROM control.notification_outbox
                             WHERE status='pending'
                               AND next_attempt_at <= %s
                               AND (lease_until IS NULL OR lease_until <= %s)
                             ORDER BY next_attempt_at, id
                             LIMIT %s
                             FOR UPDATE SKIP LOCKED
                           )
                           UPDATE control.notification_outbox o
                           SET lease_until = %s + (%s * interval '1 second'), updated_at=%s
                           FROM due WHERE o.id=due.id RETURNING o.*""",
                        (now, now, int(limit), now, int(lease_seconds), now),
                    )
                    rows = cur.fetchall()
                conn.commit()
        except Exception as exc:
            raise StoreError(f"could not claim outbox: {type(exc).__name__}") from exc
        return [self._outbox_doc(row) for row in rows]

    def recent_deliveries(self, target_id, *, kind, window_seconds=60, now=None):
        now = now or datetime.now(timezone.utc)
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT count(*) AS n FROM control.notification_outbox
                       WHERE kind=%s AND target_id=%s AND status='delivered'
                         AND delivered_at >= %s - (%s * interval '1 second')""",
                    (kind, target_id, now, int(window_seconds)),
                )
                return int(cur.fetchone()["n"])

    def mark_delivered(self, outbox_id, *, now=None):
        now = now or datetime.now(timezone.utc)
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """UPDATE control.notification_outbox
                       SET status='delivered', attempts=attempts+1, last_error='', next_attempt_at=%s,
                           lease_until=NULL, delivered_at=%s, updated_at=%s
                       WHERE id=%s RETURNING *""",
                    (now, now, now, int(outbox_id)),
                )
                row = cur.fetchone()
                if not row:
                    raise NotFoundError("outbox event not found")
            conn.commit()
        return self._outbox_doc(row)

    def mark_failed(self, outbox_id, *, error, next_attempt_at, dead_letter=False, now=None):
        now = now or datetime.now(timezone.utc)
        error = str(error or "notify_error")[:160]
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """UPDATE control.notification_outbox
                       SET status=%s, attempts=attempts+1, last_error=%s, next_attempt_at=%s,
                           lease_until=NULL, updated_at=%s
                       WHERE id=%s RETURNING *""",
                    ("dead_letter" if dead_letter else "pending", error, next_attempt_at, now, int(outbox_id)),
                )
                row = cur.fetchone()
                if not row:
                    raise NotFoundError("outbox event not found")
            conn.commit()
        return self._outbox_doc(row)

    def defer(self, outbox_id, *, next_attempt_at, reason="rate_limited", now=None):
        now = now or datetime.now(timezone.utc)
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """UPDATE control.notification_outbox
                       SET last_error=%s, next_attempt_at=%s, lease_until=NULL, updated_at=%s
                       WHERE id=%s RETURNING *""",
                    (str(reason)[:160], next_attempt_at, now, int(outbox_id)),
                )
                row = cur.fetchone()
                if not row:
                    raise NotFoundError("outbox event not found")
            conn.commit()
        return self._outbox_doc(row)

    def list_outbox(self, *, status=None, kind=None, target_id=None, limit=100):
        clauses, params = [], []
        if status:
            clauses.append("status=%s")
            params.append(status)
        if kind:
            clauses.append("kind=%s")
            params.append(kind)
        if target_id:
            clauses.append("target_id=%s")
            params.append(target_id)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(max(1, min(int(limit), 500)))
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(f"SELECT * FROM control.notification_outbox{where} ORDER BY id DESC LIMIT %s", params)
                return [self._outbox_doc(row) for row in cur.fetchall()]

    def reset_outbox(self, outbox_id, *, now=None):
        now = now or datetime.now(timezone.utc)
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM control.notification_outbox WHERE id=%s FOR UPDATE", (int(outbox_id),))
                row = cur.fetchone()
                if not row:
                    raise NotFoundError("outbox event not found")
                if row["status"] == "delivered":
                    raise ConflictError("delivered outbox event cannot be retried")
                cur.execute(
                    """UPDATE control.notification_outbox
                       SET status='pending', attempts=0, next_attempt_at=%s, lease_until=NULL,
                           last_error='', updated_at=%s WHERE id=%s RETURNING *""",
                    (now, now, int(outbox_id)),
                )
                updated = cur.fetchone()
            conn.commit()
        return self._outbox_doc(updated)

    def outbox_for_finding(self, finding_id, limit=100):
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT * FROM control.notification_outbox WHERE finding_id=%s ORDER BY id DESC LIMIT %s",
                    (int(finding_id), max(1, min(int(limit), 500))),
                )
                return [self._outbox_doc(row) for row in cur.fetchall()]
