import hmac
import json
import os
import re
import secrets
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from gateway import audit_ledger, evidence_bundle, finding_lifecycle, risk_taxonomy

TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
PROJECT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
MAX_TITLE = 512
MAX_DESCRIPTION = 8192
MAX_NOTE = 4096
MAX_QUOTES = 64
MAX_METADATA_BYTES = 8192
DEFAULT_RETENTION_DAYS = 90

SCHEMA_STATEMENTS = (
    "CREATE SCHEMA IF NOT EXISTS control",
    """CREATE TABLE IF NOT EXISTS control.evidence_executions (
    id BIGSERIAL PRIMARY KEY,
    task_id TEXT NOT NULL,
    project TEXT,
    run_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    prompt_hash TEXT NOT NULL,
    scope_digest TEXT NOT NULL,
    policy_sha256 TEXT NOT NULL,
    tool_versions JSONB NOT NULL DEFAULT '{}'::jsonb,
    engine JSONB NOT NULL DEFAULT '{}'::jsonb,
    images JSONB NOT NULL DEFAULT '{}'::jsonb,
    started_at TIMESTAMPTZ NOT NULL,
    finished_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by TEXT NOT NULL,
    manifest JSONB NOT NULL,
    manifest_hash TEXT NOT NULL,
    UNIQUE (task_id, manifest_hash)
)""",
    """CREATE INDEX IF NOT EXISTS control_evidence_executions_task
    ON control.evidence_executions (task_id, id)""",
    """CREATE TABLE IF NOT EXISTS control.evidence_findings (
    id BIGSERIAL PRIMARY KEY,
    task_id TEXT NOT NULL,
    project TEXT,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open',
    verification_status TEXT NOT NULL DEFAULT 'unverified',
    verification_note TEXT NOT NULL DEFAULT '',
    risk_mapping JSONB NOT NULL DEFAULT '{}'::jsonb,
    version BIGINT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by TEXT NOT NULL
)""",
    """CREATE INDEX IF NOT EXISTS control_evidence_findings_task
    ON control.evidence_findings (task_id, id)""",
    """CREATE TABLE IF NOT EXISTS control.evidence_finding_versions (
    finding_id BIGINT NOT NULL REFERENCES control.evidence_findings(id) ON DELETE CASCADE,
    version BIGINT NOT NULL,
    snapshot JSONB NOT NULL,
    snapshot_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (finding_id, version)
)""",
    """CREATE TABLE IF NOT EXISTS control.evidence_records (
    id BIGSERIAL PRIMARY KEY,
    finding_id BIGINT NOT NULL REFERENCES control.evidence_findings(id) ON DELETE CASCADE,
    task_id TEXT NOT NULL,
    version BIGINT NOT NULL,
    role TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    request_size BIGINT NOT NULL,
    response_hash TEXT NOT NULL,
    response_size BIGINT NOT NULL,
    quotes JSONB NOT NULL DEFAULT '[]'::jsonb,
    quotes_hash TEXT NOT NULL,
    verification_status TEXT NOT NULL,
    verification_note TEXT NOT NULL DEFAULT '',
    redacted BOOLEAN NOT NULL DEFAULT TRUE,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by TEXT NOT NULL
)""",
    """CREATE INDEX IF NOT EXISTS control_evidence_records_finding
    ON control.evidence_records (finding_id, id)""",
    """CREATE TABLE IF NOT EXISTS control.evidence_ledger (
    task_id TEXT NOT NULL,
    seq BIGINT NOT NULL,
    ts TEXT NOT NULL,
    event_type TEXT NOT NULL,
    payload JSONB NOT NULL,
    prev_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (task_id, seq)
)""",
    """CREATE TABLE IF NOT EXISTS control.evidence_bundles (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    manifest_hash TEXT NOT NULL,
    bundle_sha256 TEXT NOT NULL,
    bundle_size BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by TEXT NOT NULL
)""",
    """CREATE TABLE IF NOT EXISTS control.finding_lifecycle (
    finding_id BIGINT PRIMARY KEY REFERENCES control.evidence_findings(id) ON DELETE CASCADE,
    project_key TEXT NOT NULL DEFAULT '',
    fingerprint_version TEXT NOT NULL,
    canonical_fingerprint TEXT NOT NULL,
    target_origin TEXT NOT NULL DEFAULT '',
    finding_class TEXT NOT NULL DEFAULT 'artex/finding',
    endpoint TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL DEFAULT 'GET',
    parameter TEXT NOT NULL DEFAULT '',
    asset TEXT NOT NULL DEFAULT '',
    verification_recipe JSONB NOT NULL DEFAULT '{}'::jsonb,
    status TEXT NOT NULL DEFAULT 'open',
    risk_owner TEXT NOT NULL DEFAULT '',
    risk_justification TEXT NOT NULL DEFAULT '',
    risk_compensation TEXT NOT NULL DEFAULT '',
    risk_expires_at TIMESTAMPTZ,
    risk_accepted_by TEXT NOT NULL DEFAULT '',
    risk_accepted_at TIMESTAMPTZ,
    reopened_count INTEGER NOT NULL DEFAULT 0,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_retest_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_key, fingerprint_version, canonical_fingerprint)
)""",
    """ALTER TABLE control.evidence_findings
    ADD COLUMN IF NOT EXISTS risk_mapping JSONB NOT NULL DEFAULT '{}'::jsonb""",
    """ALTER TABLE control.finding_lifecycle
    ADD COLUMN IF NOT EXISTS risk_compensation TEXT NOT NULL DEFAULT ''""",
    """CREATE INDEX IF NOT EXISTS control_finding_lifecycle_project
    ON control.finding_lifecycle (project_key, status)""",
    """CREATE TABLE IF NOT EXISTS control.finding_occurrences (
    id BIGSERIAL PRIMARY KEY,
    finding_id BIGINT NOT NULL REFERENCES control.evidence_findings(id) ON DELETE CASCADE,
    task_id TEXT NOT NULL,
    scan_id TEXT,
    evidence_id BIGINT REFERENCES control.evidence_records(id) ON DELETE SET NULL,
    kind TEXT NOT NULL,
    outcome TEXT NOT NULL,
    scan_mode TEXT NOT NULL DEFAULT '',
    correlation_id TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    observed_at TIMESTAMPTZ NOT NULL DEFAULT now()
)""",
    """CREATE INDEX IF NOT EXISTS control_finding_occurrences_finding
    ON control.finding_occurrences (finding_id, id)""",
    """CREATE INDEX IF NOT EXISTS control_finding_occurrences_scan
    ON control.finding_occurrences (scan_id, finding_id)""",
    """CREATE TABLE IF NOT EXISTS control.finding_baselines (
    id BIGSERIAL PRIMARY KEY,
    project TEXT NOT NULL,
    schema_version TEXT NOT NULL,
    fingerprint_version TEXT NOT NULL,
    items JSONB NOT NULL DEFAULT '[]'::jsonb,
    item_count INTEGER NOT NULL,
    baseline_sha256 TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by TEXT NOT NULL
)""",
    """CREATE INDEX IF NOT EXISTS control_finding_baselines_project
    ON control.finding_baselines (project, id DESC)""",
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


def _parse_timestamp(value, field):
    if value is None or value == "":
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00") if str(value).endswith("Z") else str(value))
    except ValueError as exc:
        raise ValidationError(f"{field} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise ValidationError(f"{field} must include timezone")
    return parsed.astimezone(timezone.utc)


def _validate_task_id(task_id):
    if not isinstance(task_id, str) or not TASK_ID_RE.match(task_id.strip()):
        raise ValidationError("invalid task_id")
    return task_id.strip()


def _validate_project(project):
    if project is None or project == "":
        return None
    if not isinstance(project, str) or not PROJECT_RE.match(project.strip()):
        raise ValidationError("invalid project")
    return project.strip()


def _clean_text(value, field, max_length, *, allow_empty=True):
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be a string")
    cleaned = "".join(ch if ch in "\t\n\r" or ord(ch) >= 32 else " " for ch in value).strip()
    if not allow_empty and not cleaned:
        raise ValidationError(f"{field} must not be empty")
    if len(cleaned) > max_length:
        raise ValidationError(f"{field} exceeds {max_length} characters")
    return cleaned


def _digest_hex(digest):
    if isinstance(digest, str) and digest.startswith("sha256:"):
        return digest[7:]
    return digest


def _sanitize_metadata(value, depth=0):
    if depth > 8:
        raise ValidationError("metadata is too deeply nested")
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        cleaned, _ = evidence_bundle.redact_text(value[:4096])
        return cleaned[:4096]
    if isinstance(value, list):
        if len(value) > 128:
            raise ValidationError("metadata list is too large")
        return [_sanitize_metadata(item, depth + 1) for item in value]
    if isinstance(value, dict):
        if len(value) > 128:
            raise ValidationError("metadata object is too large")
        cleaned = {}
        for key, item in value.items():
            key_s = str(key)
            if not key_s or len(key_s) > 128:
                raise ValidationError("metadata key is invalid")
            cleaned[key_s] = _sanitize_metadata(item, depth + 1)
        return cleaned
    raise ValidationError("metadata contains unsupported value")


class EvidenceStore:
    def __init__(
        self,
        *,
        host=None,
        port=None,
        user=None,
        password=None,
        dbname=None,
        sslmode=None,
        evidence_dir=None,
        egress_root=None,
        retention_days=None,
    ):
        self.host = host if host is not None else os.environ.get("ARTEX_PG_HOST", "postgres")
        self.port = int(port if port is not None else os.environ.get("ARTEX_PG_PORT", "5432"))
        self.user = user if user is not None else os.environ.get("ARTEX_PG_USER", "artex")
        self.password = password if password is not None else os.environ.get("ARTEX_PG_PASSWORD", "")
        self.dbname = dbname if dbname is not None else os.environ.get("ARTEX_PG_DBNAME", "artex")
        self.sslmode = sslmode if sslmode is not None else os.environ.get("ARTEX_PG_SSLMODE", "disable")
        self.evidence_dir = Path(evidence_dir or os.environ.get("ARTEX_CONTROL_EVIDENCE_DIR", "/app/control/evidence"))
        self.blob_root = self.evidence_dir / "blobs"
        self.egress_root = Path(egress_root or os.environ.get("ARTEX_CONTROL_EGRESS_AUDIT_DIR", "/app/egress-audit"))
        if retention_days is None:
            raw = os.environ.get("ARTEX_EVIDENCE_RETENTION_DAYS", str(DEFAULT_RETENTION_DAYS))
            try:
                retention_days = int(raw)
            except ValueError:
                retention_days = DEFAULT_RETENTION_DAYS
        self.retention_days = max(int(retention_days), 1)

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
                self.blob_root.mkdir(mode=0o700, parents=True, exist_ok=True)
                with self._connect() as conn:
                    with conn.cursor() as cur:
                        for statement in SCHEMA_STATEMENTS:
                            cur.execute(statement)
                    self._backfill_lifecycles(conn)
                    conn.commit()
                return
            except Exception as exc:
                last_error = exc
                time.sleep(delay)
        raise StoreError(f"evidence store initialization failed: {type(last_error).__name__}") from last_error

    def _write_blob(self, data: bytes):
        digest = evidence_bundle.sha256_digest(data)
        hexdigest = _digest_hex(digest)
        path = self.blob_root / hexdigest[:2] / hexdigest
        try:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            if path.exists():
                existing = path.read_bytes()
                if evidence_bundle.sha256_digest(existing) != digest:
                    raise StoreError(f"corrupt blob for {digest}")
            else:
                temp = path.parent / f".{hexdigest}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
                with open(temp, "wb") as handle:
                    handle.write(data)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.chmod(temp, 0o600)
                os.replace(temp, path)
        except OSError as exc:
            raise StoreError(f"could not write evidence blob: {type(exc).__name__}") from exc
        return digest, len(data)

    def _read_blob(self, digest):
        if not isinstance(digest, str) or not SHA256_RE.match(digest):
            raise StoreError("invalid blob digest")
        hexdigest = _digest_hex(digest)
        path = self.blob_root / hexdigest[:2] / hexdigest
        try:
            data = path.read_bytes()
        except OSError as exc:
            raise StoreError(f"evidence blob unavailable: {digest}") from exc
        if evidence_bundle.sha256_digest(data) != digest:
            raise StoreError(f"evidence blob hash mismatch: {digest}")
        return data

    def _append_ledger(self, cur, task_id, event_type, payload, now):
        lock_key = f"artex-evidence:{task_id}"
        cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (lock_key,))
        cur.execute(
            "SELECT seq, event_hash FROM control.evidence_ledger WHERE task_id=%s ORDER BY seq DESC LIMIT 1",
            (task_id,),
        )
        last = cur.fetchone()
        seq = int(last["seq"]) + 1 if last else 1
        prev_hash = last["event_hash"] if last else evidence_bundle.GENESIS_HASH
        ts = _iso(now)
        entry = evidence_bundle.make_ledger_entry(
            task_id=task_id,
            seq=seq,
            ts=ts,
            event_type=event_type,
            payload=payload,
            prev_hash=prev_hash,
        )
        cur.execute(
            """INSERT INTO control.evidence_ledger
               (task_id, seq, ts, event_type, payload, prev_hash, event_hash, created_at)
               VALUES (%s, %s, %s, %s, %s::jsonb, %s, %s, %s)""",
            (
                task_id,
                seq,
                ts,
                event_type,
                json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
                prev_hash,
                entry["event_hash"],
                now,
            ),
        )
        return entry

    def _backfill_lifecycles(self, conn):
        with conn.cursor() as cur:
            cur.execute(
                """SELECT f.* FROM control.evidence_findings f
                   LEFT JOIN control.finding_lifecycle l ON l.finding_id=f.id
                   WHERE l.finding_id IS NULL ORDER BY f.id"""
            )
            for row in cur.fetchall():
                basis = finding_lifecycle.fingerprint_basis({"title": row["title"]})
                fp = "sha256:" + finding_lifecycle.sha256_json(basis)
                cur.execute(
                    """INSERT INTO control.finding_lifecycle
                       (finding_id, project_key, fingerprint_version, canonical_fingerprint,
                        finding_class, first_seen_at, last_seen_at, created_at, updated_at)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                       ON CONFLICT DO NOTHING""",
                    (
                        row["id"], row["project"] or "", finding_lifecycle.FINGERPRINT_VERSION, fp,
                        basis["class"], row["created_at"], row["updated_at"], row["created_at"], row["updated_at"],
                    ),
                )

    def _lifecycle_row(self, cur, finding_id):
        cur.execute("SELECT * FROM control.finding_lifecycle WHERE finding_id=%s", (finding_id,))
        return cur.fetchone()

    def _reopen_expired_risks_cur(self, cur, *, now, finding_id=None, project=None, task_id=None):
        clauses = ["l.status='risk_accepted'", "(l.risk_expires_at IS NULL OR l.risk_expires_at <= %s)"]
        params = [now]
        if finding_id is not None:
            clauses.append("l.finding_id=%s")
            params.append(finding_id)
        if project is not None:
            clauses.append("l.project_key=%s")
            params.append(project)
        if task_id is not None:
            clauses.append("f.task_id=%s")
            params.append(task_id)
        cur.execute(
            f"""SELECT l.*, f.task_id AS finding_task_id, f.version AS finding_version
                FROM control.finding_lifecycle l
                JOIN control.evidence_findings f ON f.id=l.finding_id
                WHERE {' AND '.join(clauses)} ORDER BY l.finding_id FOR UPDATE OF l, f""",
            params,
        )
        count = 0
        for row in cur.fetchall():
            fnum = int(row["finding_id"])
            old_risk = {
                "owner": row.get("risk_owner") or "",
                "justification": row.get("risk_justification") or "",
                "compensation": row.get("risk_compensation") or "",
                "expires_at": _iso(row["risk_expires_at"]) if row.get("risk_expires_at") else None,
                "accepted_by": row.get("risk_accepted_by") or "",
                "accepted_at": _iso(row["risk_accepted_at"]) if row.get("risk_accepted_at") else None,
                "active": False,
                "expired": True,
            }
            new_version = int(row.get("finding_version") or 1) + 1
            reopened_count = int(row.get("reopened_count") or 0) + 1
            cur.execute(
                "UPDATE control.evidence_findings SET status='open', version=%s, updated_at=%s WHERE id=%s RETURNING *",
                (new_version, now, fnum),
            )
            finding = cur.fetchone()
            cur.execute(
                """UPDATE control.finding_lifecycle
                   SET status='open', risk_owner='', risk_justification='', risk_compensation='',
                       risk_expires_at=NULL, risk_accepted_by='', risk_accepted_at=NULL,
                       reopened_count=%s, updated_at=%s
                   WHERE finding_id=%s RETURNING *""",
                (reopened_count, now, fnum),
            )
            lifecycle = cur.fetchone()
            snapshot, snapshot_hash = self._insert_snapshot(cur, finding, new_version, now)
            occurrence = self._insert_occurrence_cur(
                cur, fnum, task_id=row["finding_task_id"], kind="status_transition", outcome="open",
                actor="system",
                details={
                    "from_status": "risk_accepted", "to_status": "open", "reason": "risk_expired",
                    "risk_acceptance": old_risk, "auto": True, "reopened": True, "reopened_count": reopened_count,
                },
                now=now,
            )
            self._append_ledger(
                cur, row["finding_task_id"], "finding.reopened",
                {
                    "finding_id": str(fnum), "version": new_version,
                    "from_status": "risk_accepted", "to_status": "open", "reason": "risk_expired",
                    "risk_acceptance": old_risk, "reopened": True, "auto": True,
                    "occurrence_id": str(occurrence["id"]) if occurrence else None,
                    "snapshot_hash": snapshot_hash,
                },
                now,
            )
            count += 1
        return count

    def expire_risk_acceptances(self, *, finding_id=None, project=None, task_id=None, now=None):
        now = now or datetime.now(timezone.utc)
        fnum = self._validate_finding_id(finding_id) if finding_id is not None else None
        project_value = _validate_project(project) if project is not None else None
        task_value = _validate_task_id(task_id) if task_id is not None else None
        with self._connect() as conn:
            with conn.cursor() as cur:
                changed = self._reopen_expired_risks_cur(cur, now=now, finding_id=fnum, project=project_value, task_id=task_value)
            conn.commit()
        return changed

    def update_finding_mapping(self, finding_id, mapping, *, actor="system"):
        finding_num = self._validate_finding_id(finding_id)
        actor = _clean_text(actor, "actor", 128, allow_empty=False)
        try:
            mapping_doc = risk_taxonomy.validate_mapping(mapping)
        except risk_taxonomy.MappingError as exc:
            raise ValidationError(str(exc)) from exc
        now = datetime.now(timezone.utc)
        with self._connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT * FROM control.evidence_findings WHERE id=%s FOR UPDATE", (finding_num,))
                    finding = cur.fetchone()
                    if not finding:
                        raise NotFoundError("finding not found")
                    cur.execute("SELECT * FROM control.finding_lifecycle WHERE finding_id=%s FOR UPDATE", (finding_num,))
                    lifecycle = cur.fetchone()
                    if not lifecycle:
                        raise NotFoundError("finding lifecycle not found")
                    new_version = int(finding["version"]) + 1
                    cur.execute(
                        """UPDATE control.evidence_findings
                           SET risk_mapping=%s::jsonb, version=%s, updated_at=%s WHERE id=%s RETURNING *""",
                        (json.dumps(mapping_doc, sort_keys=True, separators=(",", ":")), new_version, now, finding_num),
                    )
                    finding = cur.fetchone()
                    snapshot, snapshot_hash = self._insert_snapshot(cur, finding, new_version, now)
                    effective = risk_taxonomy.effective_mapping(lifecycle.get("finding_class") or "artex/finding", mapping_doc)
                    self._append_ledger(
                        cur, finding["task_id"], "finding.mapping_updated",
                        {
                            "finding_id": str(finding_num), "version": new_version,
                            "risk_mapping": effective, "snapshot_hash": snapshot_hash,
                        },
                        now,
                    )
                    evidence_rows = self._evidence_rows(cur, finding_num)
                    public = self._finding_public_cur(cur, finding, evidence_rows, include_occurrences=True, now=now)
                conn.commit()
            except (ValidationError, NotFoundError):
                conn.rollback()
                raise
            except Exception as exc:
                conn.rollback()
                raise StoreError(f"could not update finding mapping: {type(exc).__name__}") from exc
        return {"finding": public, "mapping": public.get("risk_mapping"), "version": new_version, "snapshot_hash": snapshot_hash}

    def _occurrence_public(self, row):
        if not row:
            return None
        return {
            "id": str(row["id"]),
            "finding_id": str(row["finding_id"]),
            "task_id": row["task_id"],
            "scan_id": row["scan_id"],
            "evidence_id": str(row["evidence_id"]) if row.get("evidence_id") is not None else None,
            "kind": row["kind"],
            "outcome": row["outcome"],
            "scan_mode": row.get("scan_mode") or "",
            "correlation_id": row.get("correlation_id") or "",
            "actor": row["actor"],
            "details": row.get("details") or {},
            "observed_at": _iso(row["observed_at"]),
        }

    def _occurrences_rows(self, cur, finding_id, limit=200):
        cur.execute(
            """SELECT * FROM control.finding_occurrences
               WHERE finding_id=%s ORDER BY id DESC LIMIT %s""",
            (finding_id, max(int(limit), 1)),
        )
        return cur.fetchall()

    def _lifecycle_public(self, row, *, now=None, occurrences=None):
        if not row:
            return None
        now = now or datetime.now(timezone.utc)
        risk_doc = None
        stored_status = row["status"] if row["status"] in finding_lifecycle.FINDING_STATUSES else "open"
        effective = stored_status
        if row["risk_owner"] or row["risk_expires_at"]:
            risk_doc = {
                "owner": row["risk_owner"] or "",
                "justification": row["risk_justification"] or "",
                "compensation": row.get("risk_compensation", "") if hasattr(row, "get") else "",
                "expires_at": _iso(row["risk_expires_at"]) if row["risk_expires_at"] else None,
                "accepted_by": row["risk_accepted_by"] or "",
                "accepted_at": _iso(row["risk_accepted_at"]) if row["risk_accepted_at"] else None,
            }
            risk_doc["active"] = finding_lifecycle.risk_is_active(risk_doc, now=now)
            risk_doc["expired"] = bool(risk_doc["expires_at"]) and not risk_doc["active"]
        if stored_status == "risk_accepted" and not (risk_doc and risk_doc["active"]):
            effective = "open"
        public = {
            "fingerprint_version": row["fingerprint_version"],
            "canonical_fingerprint": row["canonical_fingerprint"],
            "target_origin": row["target_origin"] or "",
            "finding_class": row["finding_class"] or "artex/finding",
            "endpoint": row["endpoint"] or "",
            "method": row["method"] or "GET",
            "parameter": row["parameter"] or "",
            "asset": row["asset"] or "",
            "verification_recipe": row["verification_recipe"] or {},
            "status": stored_status,
            "effective_status": effective,
            "risk_acceptance": risk_doc,
            "reopened_count": int(row["reopened_count"] or 0),
            "first_seen_at": _iso(row["first_seen_at"]),
            "last_seen_at": _iso(row["last_seen_at"]),
            "last_retest_at": _iso(row["last_retest_at"]) if row["last_retest_at"] else None,
        }
        if occurrences is not None:
            public["occurrences"] = [self._occurrence_public(item) for item in occurrences]
        return public

    def _lifecycle_public_for_cur(self, cur, finding_id, *, include_occurrences=True, now=None):
        row = self._lifecycle_row(cur, finding_id)
        if not row:
            return None
        occurrences = self._occurrences_rows(cur, finding_id) if include_occurrences else None
        return self._lifecycle_public(row, now=now, occurrences=occurrences)

    def _finding_public_cur(self, cur, row, evidence_rows, versions=None, *, include_occurrences=False, now=None):
        lifecycle = self._lifecycle_public_for_cur(cur, row["id"], include_occurrences=include_occurrences, now=now)
        return self._finding_public(row, evidence_rows, versions=versions, lifecycle=lifecycle)

    def _evidence_public(self, row, finding_id):
        return {
            "id": str(row["id"]),
            "finding_id": str(finding_id),
            "version": int(row["version"]),
            "role": row["role"],
            "request": {
                "path": f"evidence/{finding_id}/{row['id']}/request.bin",
                "sha256": row["request_hash"],
                "size": int(row["request_size"]),
            },
            "response": {
                "path": f"evidence/{finding_id}/{row['id']}/response.bin",
                "sha256": row["response_hash"],
                "size": int(row["response_size"]),
            },
            "quotes": list(row["quotes"] or []),
            "quotes_hash": row["quotes_hash"],
            "verification_status": row["verification_status"],
            "verification_note": row["verification_note"] or "",
            "redacted": bool(row["redacted"]),
            "created_at": _iso(row["created_at"]),
        }

    def _evidence_rows(self, cur, finding_id):
        cur.execute(
            "SELECT * FROM control.evidence_records WHERE finding_id=%s ORDER BY id",
            (finding_id,),
        )
        return cur.fetchall()

    def _snapshot(self, finding_row, evidence_rows, version, updated_at, lifecycle=None):
        evidence_list = [self._evidence_public(row, finding_row["id"]) for row in evidence_rows]
        snapshot = {
            "schema_version": "artex.evidence-finding/v1",
            "finding_id": str(finding_row["id"]),
            "task_id": finding_row["task_id"],
            "project": finding_row["project"],
            "title": finding_row["title"],
            "severity": finding_row["severity"],
            "description": finding_row["description"],
            "status": finding_row["status"],
            "verification_status": finding_row["verification_status"],
            "verification_note": finding_row["verification_note"] or "",
            "fingerprint": evidence_bundle.finding_fingerprint(
                finding_row["task_id"], finding_row["id"], finding_row["title"]
            ),
            "version": int(version),
            "updated_at": _iso(updated_at),
            "evidence": evidence_list,
        }
        if lifecycle:
            lifecycle_public = self._lifecycle_public(lifecycle, now=updated_at if isinstance(updated_at, datetime) else None)
            for key in (
                "fingerprint_version", "canonical_fingerprint", "target_origin", "finding_class",
                "endpoint", "method", "parameter", "asset", "verification_recipe", "effective_status",
                "risk_acceptance", "reopened_count", "first_seen_at", "last_seen_at", "last_retest_at",
            ):
                snapshot[key] = lifecycle_public.get(key)
            class_value = lifecycle_public.get("finding_class") or "artex/finding"
            stored_mapping = finding_row.get("risk_mapping") if hasattr(finding_row, "get") else None
            snapshot["risk_mapping"] = risk_taxonomy.effective_mapping(class_value, stored_mapping if isinstance(stored_mapping, dict) else None)
        else:
            snapshot["risk_mapping"] = risk_taxonomy.effective_mapping(
                finding_row.get("rule_id") if hasattr(finding_row, "get") else "artex/finding",
                finding_row.get("risk_mapping") if hasattr(finding_row, "get") else None,
            )
        snapshot["proof_strength"] = risk_taxonomy.proof_strength(
            evidence=evidence_list, verification_status=finding_row["verification_status"],
        )
        snapshot["remediation"] = risk_taxonomy.remediation_summary(snapshot)
        return snapshot, evidence_bundle.sha256_json(snapshot)

    def _insert_snapshot(self, cur, finding_row, version, now):
        evidence_rows = self._evidence_rows(cur, finding_row["id"])
        lifecycle = self._lifecycle_row(cur, finding_row["id"])
        snapshot, snapshot_hash = self._snapshot(finding_row, evidence_rows, version, now, lifecycle=lifecycle)
        cur.execute(
            """INSERT INTO control.evidence_finding_versions
               (finding_id, version, snapshot, snapshot_hash, created_at)
               VALUES (%s, %s, %s::jsonb, %s, %s)""",
            (
                finding_row["id"],
                version,
                json.dumps(snapshot, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
                snapshot_hash,
                now,
            ),
        )
        return snapshot, snapshot_hash

    def _finding_public(self, row, evidence_rows, versions=None, lifecycle=None):
        status = row["status"]
        if lifecycle:
            status = lifecycle.get("effective_status") or status
        public = {
            "id": str(row["id"]),
            "task_id": row["task_id"],
            "project": row["project"],
            "title": row["title"],
            "severity": row["severity"],
            "description": row["description"],
            "status": status,
            "verification_status": row["verification_status"],
            "verification_note": row["verification_note"] or "",
            "fingerprint": evidence_bundle.finding_fingerprint(row["task_id"], row["id"], row["title"]),
            "version": int(row["version"]),
            "created_at": _iso(row["created_at"]),
            "updated_at": _iso(row["updated_at"]),
            "evidence": [self._evidence_public(item, row["id"]) for item in evidence_rows],
        }
        if lifecycle:
            for key in (
                "fingerprint_version", "canonical_fingerprint", "target_origin", "finding_class",
                "endpoint", "method", "parameter", "asset", "verification_recipe", "effective_status",
                "risk_acceptance", "reopened_count", "first_seen_at", "last_seen_at", "last_retest_at",
                "occurrences",
            ):
                if key in lifecycle:
                    public[key] = lifecycle[key]
            if "effective_status" in public:
                public["status"] = public["effective_status"]
            public["occurrences_count"] = len(public.get("occurrences") or [])
        class_value = (lifecycle or {}).get("finding_class") or public.get("finding_class") or "artex/finding"
        stored_mapping = row.get("risk_mapping") if hasattr(row, "get") else None
        public["risk_mapping"] = risk_taxonomy.effective_mapping(class_value, stored_mapping if isinstance(stored_mapping, dict) else None)
        public["proof_strength"] = risk_taxonomy.proof_strength(
            evidence=[self._evidence_public(item, row["id"]) for item in evidence_rows],
            verification_status=row["verification_status"],
        )
        public["remediation"] = risk_taxonomy.remediation_summary(public)
        if versions is not None:
            public["versions"] = versions
        return public

    def _task_project(self, cur, task_id):
        cur.execute("SELECT to_regclass('control.task_projects') AS t")
        if not (cur.fetchone() or {}).get("t"):
            return None
        cur.execute("SELECT project FROM control.task_projects WHERE task_id=%s", (task_id,))
        row = cur.fetchone()
        return row["project"] if row else None

    def _policy_info(self, task_id):
        path = self.egress_root / task_id / "policy.yaml"
        if not path.is_file():
            return "", ""
        try:
            raw = path.read_bytes()
        except OSError:
            return "", ""
        policy_sha = evidence_bundle.sha256_digest(raw)
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return policy_sha, ""
        import re as _re

        match = _re.search(r"(?:digest|scopeDigest|scope_digest)\s*:\s*['\"]?(sha256:[0-9a-f]{64})", text)
        if not match:
            match = _re.search(r"(sha256:[0-9a-f]{64})", text)
        return policy_sha, match.group(1) if match else ""

    def register_execution(
        self,
        *,
        task_id,
        project=None,
        run_ids=None,
        provider="openai",
        model="",
        prompt=None,
        prompt_hash=None,
        scope_digest=None,
        tool_versions=None,
        started_at=None,
        finished_at=None,
        actor="system",
        metadata=None,
    ):
        task_id = _validate_task_id(task_id)
        project = _validate_project(project)
        if not isinstance(run_ids, list) or not run_ids or not all(isinstance(item, str) and 0 < len(item) <= 128 for item in run_ids):
            raise ValidationError("run_ids must be a non-empty string list")
        cleaned_run_ids = [item.strip() for item in run_ids if item.strip()]
        if not cleaned_run_ids:
            raise ValidationError("run_ids must be a non-empty string list")
        provider = _clean_text(provider, "provider", 64, allow_empty=False)
        model = _clean_text(model, "model", 128, allow_empty=False)
        if prompt is not None and prompt != "":
            if not isinstance(prompt, str) or len(prompt.encode("utf-8")) > 4 * 1024 * 1024:
                raise ValidationError("prompt must be a string up to 4 MiB")
            computed = evidence_bundle.sha256_digest(prompt.encode("utf-8"))
            if prompt_hash and prompt_hash != computed:
                raise ValidationError("prompt_hash does not match prompt")
            prompt_hash = computed
        elif prompt_hash:
            if not isinstance(prompt_hash, str) or not SHA256_RE.match(prompt_hash):
                raise ValidationError("prompt_hash must be sha256:<64 hex>")
        else:
            raise ValidationError("prompt or prompt_hash is required")
        if tool_versions is None:
            tool_versions = {}
        if not isinstance(tool_versions, dict) or not tool_versions or not all(
            isinstance(k, str) and k and isinstance(v, str) and v for k, v in tool_versions.items()
        ):
            raise ValidationError("tool_versions must be a non-empty string mapping")
        policy_sha, derived_scope = self._policy_info(task_id)
        if scope_digest:
            if not isinstance(scope_digest, str) or not SHA256_RE.match(scope_digest):
                raise ValidationError("scope_digest must be sha256:<64 hex>")
            if derived_scope and scope_digest != derived_scope:
                raise ValidationError("scope_digest does not match installed signed policy")
            scope = scope_digest
        else:
            if not derived_scope:
                raise ValidationError("scope_digest is required when no installed signed policy is available")
            scope = derived_scope
        if not policy_sha:
            raise ValidationError("installed signed policy is required for execution bundle")
        started = _parse_timestamp(started_at, "started_at") if started_at else datetime.now(timezone.utc)
        finished = _parse_timestamp(finished_at, "finished_at") if finished_at else None
        if finished is not None and finished < started:
            raise ValidationError("finished_at must not be before started_at")
        clean_metadata = _sanitize_metadata(metadata or {})
        actor = _clean_text(actor, "actor", 128, allow_empty=False)
        now = datetime.now(timezone.utc)
        execution = {
            "task_id": task_id,
            "project": project,
            "run_ids": cleaned_run_ids,
            "provider": provider,
            "model": model,
            "prompt_hash": prompt_hash,
            "scope_digest": scope,
            "policy_sha256": policy_sha,
            "tool_versions": {str(k): str(v) for k, v in tool_versions.items()},
            "engine": dict(evidence_bundle.ENGINE_INFO),
            "images": dict(evidence_bundle.PINNED_IMAGES),
            "started_at": evidence_bundle.utc_now_iso() if started is None else _iso(started),
            "finished_at": _iso(finished) if finished is not None else None,
            "created_at": _iso(now),
            "created_by": actor,
            "metadata": clean_metadata,
        }
        execution["execution_manifest_hash"] = evidence_bundle.execution_manifest_hash(execution)
        with self._connect() as conn:
            try:
                with conn.cursor() as cur:
                    if project is None:
                        project = self._task_project(cur, task_id)
                        execution["project"] = project
                        execution["execution_manifest_hash"] = evidence_bundle.execution_manifest_hash(execution)
                    manifest_json = json.dumps(execution, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                    cur.execute(
                        """INSERT INTO control.evidence_executions
                           (task_id, project, run_ids, provider, model, prompt_hash, scope_digest, policy_sha256,
                            tool_versions, engine, images, started_at, finished_at, created_at, created_by,
                            manifest, manifest_hash)
                           VALUES (%s, %s, %s::jsonb, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s::jsonb,
                                   %s, %s, %s, %s, %s::jsonb, %s)
                           RETURNING *""",
                        (
                            task_id,
                            project,
                            json.dumps(cleaned_run_ids),
                            provider,
                            model,
                            prompt_hash,
                            scope,
                            policy_sha,
                            json.dumps(execution["tool_versions"], sort_keys=True),
                            json.dumps(execution["engine"], sort_keys=True),
                            json.dumps(execution["images"], sort_keys=True),
                            started,
                            finished,
                            now,
                            actor,
                            manifest_json,
                            execution["execution_manifest_hash"],
                        ),
                    )
                    row = cur.fetchone()
                conn.commit()
            except Exception as exc:
                conn.rollback()
                if type(exc).__name__ == "UniqueViolation":
                    raise ConflictError("execution manifest already registered") from exc
                raise StoreError(f"could not register execution: {type(exc).__name__}") from exc
        return {
            "id": str(row["id"]),
            "task_id": task_id,
            "project": project,
            "manifest_hash": execution["execution_manifest_hash"],
            "manifest": execution,
            "created_at": _iso(row["created_at"]),
        }

    def create_finding(
        self,
        *,
        task_id,
        title,
        severity="info",
        description="",
        project=None,
        actor="system",
        identity=None,
        recipe=None,
        scan_id=None,
        correlation_id="",
        risk_mapping=None,
    ):
        task_id = _validate_task_id(task_id)
        project = _validate_project(project)
        title, _ = evidence_bundle.redact_quote(_clean_text(title, "title", MAX_TITLE, allow_empty=False), MAX_TITLE)
        if not title:
            raise ValidationError("title must not be empty")
        description, _ = evidence_bundle.redact_text(_clean_text(description, "description", MAX_DESCRIPTION))
        if severity not in evidence_bundle.FINDING_SEVERITIES:
            raise ValidationError("invalid severity")
        actor = _clean_text(actor, "actor", 128, allow_empty=False)
        identity = identity if isinstance(identity, dict) else {}
        target_origin = identity.get("target_origin") or identity.get("target_url") or ""
        finding_class = identity.get("finding_class") or identity.get("rule_id") or identity.get("class") or identity.get("check")
        endpoint = identity.get("endpoint") or identity.get("path") or ""
        method = identity.get("method") or "GET"
        parameter = identity.get("parameter") or ""
        asset = identity.get("asset") or ""
        normalized_target = finding_lifecycle.normalize_target_origin(target_origin)
        normalized_endpoint = finding_lifecycle.normalize_endpoint(endpoint)
        normalized_class = finding_lifecycle.normalize_class({"title": title}, explicit=finding_class, title=title)
        normalized_method = finding_lifecycle.normalize_method(method)
        normalized_parameter = finding_lifecycle.normalize_parameter(parameter)
        normalized_asset = finding_lifecycle.normalize_asset(asset)
        basis = finding_lifecycle.fingerprint_basis(
            {"title": title},
            target_origin=normalized_target,
            finding_class=normalized_class,
            endpoint=normalized_endpoint,
            method=normalized_method,
            parameter=normalized_parameter,
            asset=normalized_asset,
            title=title,
        )
        canonical = "sha256:" + finding_lifecycle.sha256_json(basis)
        if recipe is not None:
            try:
                recipe_doc = finding_lifecycle.validate_recipe(recipe)
            except finding_lifecycle.LifecycleError as exc:
                raise ValidationError(str(exc)) from exc
        elif normalized_target and normalized_endpoint and normalized_class != "artex/finding":
            recipe_doc = finding_lifecycle.build_recipe(
                finding_class=normalized_class,
                target_origin=normalized_target,
                endpoint=normalized_endpoint,
                method=normalized_method,
                parameter=normalized_parameter,
                asset=normalized_asset,
                expected_http_status=identity.get("expected_http_status", 200),
            )
        else:
            recipe_doc = {}
        try:
            mapping_doc = risk_taxonomy.validate_mapping(risk_mapping, finding_class=normalized_class) if risk_mapping else {}
        except risk_taxonomy.MappingError as exc:
            raise ValidationError(str(exc)) from exc
        now = datetime.now(timezone.utc)
        project_key = project or ""
        with self._connect() as conn:
            try:
                with conn.cursor() as cur:
                    if project is None:
                        project = self._task_project(cur, task_id)
                        project_key = project or ""
                    cur.execute(
                        "SELECT pg_advisory_xact_lock(hashtext(%s))",
                        (f"artex-lifecycle:{project_key}:{finding_lifecycle.FINGERPRINT_VERSION}:{canonical}",),
                    )
                    cur.execute(
                        """SELECT f.* FROM control.evidence_findings f
                           JOIN control.finding_lifecycle l ON l.finding_id=f.id
                           WHERE l.project_key=%s AND l.fingerprint_version=%s AND l.canonical_fingerprint=%s""",
                        (project_key, finding_lifecycle.FINGERPRINT_VERSION, canonical),
                    )
                    existing = cur.fetchone()
                    if existing:
                        evidence_rows = self._evidence_rows(cur, existing["id"])
                        public = self._finding_public_cur(cur, existing, evidence_rows, include_occurrences=True)
                        public["deduplicated"] = True
                        public["occurrence_recorded"] = False
                        conn.commit()
                        return public
                    cur.execute(
                        """INSERT INTO control.evidence_findings
                           (task_id, project, title, severity, description, status, verification_status,
                            verification_note, risk_mapping, version, created_at, updated_at, created_by)
                           VALUES (%s, %s, %s, %s, %s, 'open', 'unverified', '', %s::jsonb, 1, %s, %s, %s)
                           RETURNING *""",
                        (task_id, project, title, severity, description, json.dumps(mapping_doc, sort_keys=True, separators=(",", ":")), now, now, actor),
                    )
                    row = cur.fetchone()
                    cur.execute(
                        """INSERT INTO control.finding_lifecycle
                           (finding_id, project_key, fingerprint_version, canonical_fingerprint,
                            target_origin, finding_class, endpoint, method, parameter, asset,
                            verification_recipe, status, first_seen_at, last_seen_at, created_at, updated_at)
                           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, 'open', %s, %s, %s, %s)""",
                        (
                            row["id"], project_key, finding_lifecycle.FINGERPRINT_VERSION, canonical,
                            normalized_target, normalized_class, normalized_endpoint, normalized_method,
                            normalized_parameter, normalized_asset,
                            json.dumps(recipe_doc, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
                            now, now, now, now,
                        ),
                    )
                    snapshot, snapshot_hash = self._insert_snapshot(cur, row, 1, now)
                    payload = {
                        "finding_id": str(row["id"]),
                        "version": 1,
                        "title": title,
                        "severity": severity,
                        "fingerprint": snapshot["fingerprint"],
                        "canonical_fingerprint": canonical,
                        "fingerprint_version": finding_lifecycle.FINGERPRINT_VERSION,
                        "finding_class": normalized_class,
                        "endpoint": normalized_endpoint,
                        "method": normalized_method,
                        "risk_mapping": risk_taxonomy.effective_mapping(normalized_class, mapping_doc),
                        "snapshot_hash": snapshot_hash,
                    }
                    self._append_ledger(cur, task_id, "finding.created", payload, now)
                    evidence_rows = self._evidence_rows(cur, row["id"])
                    public = self._finding_public_cur(cur, row, evidence_rows, versions=[{"version": 1, "snapshot_hash": snapshot_hash, "created_at": _iso(now)}], include_occurrences=True)
                    public["deduplicated"] = False
                    public["occurrence_recorded"] = False
                conn.commit()
            except (ValidationError, ConflictError):
                conn.rollback()
                raise
            except Exception as exc:
                conn.rollback()
                raise StoreError(f"could not create finding: {type(exc).__name__}") from exc
        return public

    def add_evidence(
        self,
        finding_id,
        *,
        role="proof",
        request=b"",
        response=b"",
        quotes=None,
        verification_status="unverified",
        verification_note="",
        metadata=None,
        actor="system",
    ):
        if isinstance(finding_id, bool):
            raise ValidationError("invalid finding id")
        try:
            finding_num = int(finding_id)
        except (TypeError, ValueError) as exc:
            raise ValidationError("invalid finding id") from exc
        if finding_num <= 0:
            raise ValidationError("invalid finding id")
        if role not in evidence_bundle.EVIDENCE_ROLES:
            raise ValidationError("invalid evidence role")
        if verification_status not in evidence_bundle.VERIFICATION_STATUSES:
            raise ValidationError("invalid verification_status")
        if not isinstance(quotes, list):
            quotes = []
        if len(quotes) > MAX_QUOTES:
            raise ValidationError(f"quotes exceeds {MAX_QUOTES} entries")
        cleaned_quotes = []
        for quote in quotes:
            cleaned, _ = evidence_bundle.redact_quote(quote)
            cleaned_quotes.append(cleaned)
        quotes_hash = evidence_bundle.sha256_json(cleaned_quotes)
        note, _ = evidence_bundle.redact_text(_clean_text(verification_note, "verification_note", MAX_NOTE))
        if request is None:
            request = b""
        if response is None:
            response = b""
        if not isinstance(request, (bytes, bytearray, str)):
            raise ValidationError("request must be text or bytes")
        if not isinstance(response, (bytes, bytearray, str)):
            raise ValidationError("response must be text or bytes")
        request_raw = request.encode("utf-8") if isinstance(request, str) else bytes(request)
        response_raw = response.encode("utf-8") if isinstance(response, str) else bytes(response)
        redacted_request, request_changed = evidence_bundle.redact_bytes(request_raw)
        redacted_response, response_changed = evidence_bundle.redact_bytes(response_raw)
        clean_metadata = _sanitize_metadata(metadata or {})
        metadata_json = json.dumps(clean_metadata, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        if len(metadata_json.encode("utf-8")) > MAX_METADATA_BYTES:
            raise ValidationError("metadata is too large")
        request_hash, request_size = self._write_blob(redacted_request)
        response_hash, response_size = self._write_blob(redacted_response)
        actor = _clean_text(actor, "actor", 128, allow_empty=False)
        now = datetime.now(timezone.utc)
        with self._connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT * FROM control.evidence_findings WHERE id=%s FOR UPDATE", (finding_num,))
                    finding = cur.fetchone()
                    if not finding:
                        raise NotFoundError("finding not found")
                    new_version = int(finding["version"]) + 1
                    cur.execute(
                        """INSERT INTO control.evidence_records
                           (finding_id, task_id, version, role, request_hash, request_size, response_hash, response_size,
                            quotes, quotes_hash, verification_status, verification_note, redacted, metadata, created_at, created_by)
                           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s::jsonb, %s, %s)
                           RETURNING *""",
                        (
                            finding_num,
                            finding["task_id"],
                            new_version,
                            role,
                            request_hash,
                            request_size,
                            response_hash,
                            response_size,
                            json.dumps(cleaned_quotes, ensure_ascii=False),
                            quotes_hash,
                            verification_status,
                            note,
                            True,
                            metadata_json,
                            now,
                            actor,
                        ),
                    )
                    evidence_row = cur.fetchone()
                    cur.execute(
                        """UPDATE control.evidence_findings
                           SET version=%s, updated_at=%s WHERE id=%s RETURNING *""",
                        (new_version, now, finding_num),
                    )
                    finding = cur.fetchone()
                    snapshot, snapshot_hash = self._insert_snapshot(cur, finding, new_version, now)
                    payload = {
                        "finding_id": str(finding_num),
                        "evidence_id": str(evidence_row["id"]),
                        "version": new_version,
                        "role": role,
                        "verification_status": verification_status,
                        "quotes_hash": quotes_hash,
                        "request": {"sha256": request_hash, "size": request_size},
                        "response": {"sha256": response_hash, "size": response_size},
                        "redacted": True,
                        "snapshot_hash": snapshot_hash,
                    }
                    self._append_ledger(cur, finding["task_id"], "evidence.recorded", payload, now)
                    evidence_rows = self._evidence_rows(cur, finding_num)
                conn.commit()
            except (ValidationError, NotFoundError, ConflictError):
                conn.rollback()
                raise
            except Exception as exc:
                conn.rollback()
                raise StoreError(f"could not add evidence: {type(exc).__name__}") from exc
        public = self._evidence_public(evidence_row, finding_num)
        public["request_redaction_applied"] = bool(request_changed)
        public["response_redaction_applied"] = bool(response_changed)
        public["finding_version"] = new_version
        return public

    def verify_finding(self, finding_id, *, verification_status, note="", actor="system"):
        if isinstance(finding_id, bool):
            raise ValidationError("invalid finding id")
        try:
            finding_num = int(finding_id)
        except (TypeError, ValueError) as exc:
            raise ValidationError("invalid finding id") from exc
        if finding_num <= 0:
            raise ValidationError("invalid finding id")
        if verification_status not in ("verified", "rejected", "inconclusive"):
            raise ValidationError("verification_status must be verified, rejected or inconclusive")
        note, _ = evidence_bundle.redact_text(_clean_text(note, "verification_note", MAX_NOTE))
        actor = _clean_text(actor, "actor", 128, allow_empty=False)
        now = datetime.now(timezone.utc)
        with self._connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT * FROM control.evidence_findings WHERE id=%s FOR UPDATE", (finding_num,))
                    finding = cur.fetchone()
                    if not finding:
                        raise NotFoundError("finding not found")
                    evidence_rows = self._evidence_rows(cur, finding_num)
                    if verification_status == "verified" and not any(
                        row["verification_status"] == "verified" for row in evidence_rows
                    ):
                        raise ValidationError("finding cannot be verified without at least one verified evidence record")
                    new_version = int(finding["version"]) + 1
                    cur.execute(
                        """UPDATE control.evidence_findings
                           SET version=%s, verification_status=%s, verification_note=%s, updated_at=%s
                           WHERE id=%s RETURNING *""",
                        (new_version, verification_status, note, now, finding_num),
                    )
                    finding = cur.fetchone()
                    snapshot, snapshot_hash = self._insert_snapshot(cur, finding, new_version, now)
                    payload = {
                        "finding_id": str(finding_num),
                        "version": new_version,
                        "verification_status": verification_status,
                        "verification_note": note,
                        "fingerprint": snapshot["fingerprint"],
                        "snapshot_hash": snapshot_hash,
                    }
                    self._append_ledger(cur, finding["task_id"], "finding.verified", payload, now)
                    evidence_rows = self._evidence_rows(cur, finding_num)
                    public = self._finding_public_cur(cur, finding, evidence_rows, include_occurrences=True)
                conn.commit()
            except (ValidationError, NotFoundError, ConflictError):
                conn.rollback()
                raise
            except Exception as exc:
                conn.rollback()
                raise StoreError(f"could not verify finding: {type(exc).__name__}") from exc
        return public

    def get_finding(self, finding_id, *, include_versions=True):
        if isinstance(finding_id, bool):
            raise ValidationError("invalid finding id")
        try:
            finding_num = int(finding_id)
        except (TypeError, ValueError) as exc:
            raise ValidationError("invalid finding id") from exc
        if finding_num <= 0:
            raise ValidationError("invalid finding id")
        self.expire_risk_acceptances(finding_id=finding_num)
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM control.evidence_findings WHERE id=%s", (finding_num,))
                finding = cur.fetchone()
                if not finding:
                    raise NotFoundError("finding not found")
                evidence_rows = self._evidence_rows(cur, finding_num)
                versions = None
                if include_versions:
                    cur.execute(
                        "SELECT version, snapshot_hash, created_at FROM control.evidence_finding_versions WHERE finding_id=%s ORDER BY version",
                        (finding_num,),
                    )
                    versions = [
                        {"version": int(row["version"]), "snapshot_hash": row["snapshot_hash"], "created_at": _iso(row["created_at"])}
                        for row in cur.fetchall()
                    ]
                    public = self._finding_public_cur(cur, finding, evidence_rows, versions=versions, include_occurrences=True)
        return public

    def list_findings(self, *, task_id=None, project=None):
        if task_id is not None:
            task_id = _validate_task_id(task_id)
        if project is not None:
            project = _validate_project(project)
        clauses = []
        params = []
        if task_id:
            clauses.append("task_id=%s")
            params.append(task_id)
        if project:
            clauses.append("project=%s")
            params.append(project)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        self.expire_risk_acceptances(project=project, task_id=task_id)
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""SELECT f.*, (SELECT count(*) FROM control.evidence_records r WHERE r.finding_id=f.id) AS evidence_count,
                               (SELECT count(*) FROM control.evidence_records r WHERE r.finding_id=f.id AND r.verification_status='verified') AS verified_evidence_count
                        FROM control.evidence_findings f{where} ORDER BY f.id""",
                    params,
                )
                rows = cur.fetchall()
                results = []
                for row in rows:
                    evidence_rows = self._evidence_rows(cur, row["id"])
                    public = self._finding_public_cur(cur, row, evidence_rows, include_occurrences=False)
                    public["evidence_count"] = int(row["evidence_count"])
                    public["verified_evidence_count"] = int(row["verified_evidence_count"])
                    public.pop("evidence", None)
                    results.append(public)
        return results

    def _validate_finding_id(self, finding_id):
        if isinstance(finding_id, bool):
            raise ValidationError("invalid finding id")
        try:
            finding_num = int(finding_id)
        except (TypeError, ValueError) as exc:
            raise ValidationError("invalid finding id") from exc
        if finding_num <= 0:
            raise ValidationError("invalid finding id")
        return finding_num

    def _insert_occurrence_cur(
        self, cur, finding_id, *, task_id, scan_id=None, evidence_id=None, kind="observation",
        outcome="observed", scan_mode="", correlation_id="", actor="system", details=None, now=None,
    ):
        now = now or datetime.now(timezone.utc)
        cur.execute(
            """INSERT INTO control.finding_occurrences
               (finding_id, task_id, scan_id, evidence_id, kind, outcome, scan_mode, correlation_id,
                actor, details, observed_at)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s)
               RETURNING *""",
            (
                finding_id, task_id, scan_id, evidence_id, kind, outcome, scan_mode or "",
                correlation_id or "", actor,
                json.dumps(_sanitize_metadata(details or {}), ensure_ascii=False, sort_keys=True, separators=(",", ":")),
                now,
            ),
        )
        return cur.fetchone()

    def record_occurrence(
        self,
        finding_id,
        *,
        task_id=None,
        scan_id=None,
        evidence_id=None,
        kind="observation",
        outcome="observed",
        scan_mode="",
        correlation_id="",
        actor="system",
        details=None,
        reopen=True,
    ):
        finding_num = self._validate_finding_id(finding_id)
        if kind not in ("observation", "retest", "status_transition"):
            raise ValidationError("invalid occurrence kind")
        actor = _clean_text(actor, "actor", 128, allow_empty=False)
        now = datetime.now(timezone.utc)
        with self._connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT * FROM control.evidence_findings WHERE id=%s FOR UPDATE", (finding_num,))
                    finding = cur.fetchone()
                    if not finding:
                        raise NotFoundError("finding not found")
                    cur.execute("SELECT * FROM control.finding_lifecycle WHERE finding_id=%s FOR UPDATE", (finding_num,))
                    lifecycle = cur.fetchone()
                    if not lifecycle:
                        raise NotFoundError("finding lifecycle not found")
                    task_value = _validate_task_id(task_id or finding["task_id"])
                    if evidence_id is not None:
                        ev_num = self._validate_finding_id(evidence_id)
                        cur.execute("SELECT * FROM control.evidence_records WHERE id=%s AND finding_id=%s", (ev_num, finding_num))
                        if not cur.fetchone():
                            raise ValidationError("evidence does not belong to finding")
                    else:
                        ev_num = None
                    reopened = False
                    status_after = lifecycle["status"]
                    effective = self._lifecycle_public(lifecycle, now=now)["effective_status"]
                    should_reopen = (
                        reopen
                        and kind in ("observation", "retest")
                        and outcome in ("observed", "still_reproducible")
                        and lifecycle["status"] == "fixed"
                    )
                    expired_risk = (
                        kind in ("observation", "retest")
                        and outcome in ("observed", "still_reproducible")
                        and lifecycle["status"] == "risk_accepted"
                        and effective == "open"
                    )
                    if should_reopen or expired_risk:
                        reopened = should_reopen
                        status_after = "open"
                        new_version = int(finding["version"]) + 1
                        reopened_count = int(lifecycle["reopened_count"] or 0) + (1 if reopened else 0)
                        cur.execute(
                            """UPDATE control.evidence_findings
                               SET status='open', version=%s, updated_at=%s WHERE id=%s RETURNING *""",
                            (new_version, now, finding_num),
                        )
                        finding = cur.fetchone()
                        cur.execute(
                            """UPDATE control.finding_lifecycle
                               SET status='open', risk_owner='', risk_justification='', risk_compensation='', risk_expires_at=NULL,
                                   risk_accepted_by='', risk_accepted_at=NULL, reopened_count=%s,
                                   last_seen_at=%s, updated_at=%s
                               WHERE finding_id=%s RETURNING *""",
                            (reopened_count, now, now, finding_num),
                        )
                        lifecycle = cur.fetchone()
                        snapshot, snapshot_hash = self._insert_snapshot(cur, finding, new_version, now)
                        self._append_ledger(
                            cur, finding["task_id"], "finding.reopened",
                            {
                                "finding_id": str(finding_num),
                                "version": new_version,
                                "from_status": "fixed" if reopened else "risk_accepted",
                                "to_status": "open",
                                "scan_id": scan_id,
                                "evidence_id": str(ev_num) if ev_num is not None else None,
                                "reopened_count": reopened_count,
                                "snapshot_hash": snapshot_hash,
                            },
                            now,
                        )
                    else:
                        cur.execute(
                            "UPDATE control.finding_lifecycle SET last_seen_at=%s, updated_at=%s WHERE finding_id=%s",
                            (now, now, finding_num),
                        )
                    occurrence = self._insert_occurrence_cur(
                        cur, finding_num, task_id=task_value, scan_id=scan_id, evidence_id=ev_num,
                        kind=kind, outcome=outcome, scan_mode=scan_mode, correlation_id=correlation_id,
                        actor=actor, details=details, now=now,
                    )
                    evidence_rows = self._evidence_rows(cur, finding_num)
                    public = self._finding_public_cur(cur, finding, evidence_rows, include_occurrences=True, now=now)
                    result = {
                        "finding": public,
                        "occurrence": self._occurrence_public(occurrence),
                        "reopened": reopened,
                        "status_after": public.get("status", status_after),
                    }
                conn.commit()
            except (ValidationError, NotFoundError):
                conn.rollback()
                raise
            except Exception as exc:
                conn.rollback()
                raise StoreError(f"could not record occurrence: {type(exc).__name__}") from exc
        return result

    def apply_retest(
        self,
        finding_id,
        *,
        outcome,
        evidence_id=None,
        scan_id=None,
        task_id=None,
        actor="system",
        details=None,
        correlation_id="",
    ):
        finding_num = self._validate_finding_id(finding_id)
        if outcome not in finding_lifecycle.RETEST_OUTCOMES:
            raise ValidationError("invalid retest outcome")
        actor = _clean_text(actor, "actor", 128, allow_empty=False)
        now = datetime.now(timezone.utc)
        with self._connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT * FROM control.evidence_findings WHERE id=%s FOR UPDATE", (finding_num,))
                    finding = cur.fetchone()
                    if not finding:
                        raise NotFoundError("finding not found")
                    cur.execute("SELECT * FROM control.finding_lifecycle WHERE finding_id=%s FOR UPDATE", (finding_num,))
                    lifecycle = cur.fetchone()
                    if not lifecycle:
                        raise NotFoundError("finding lifecycle not found")
                    task_value = _validate_task_id(task_id or finding["task_id"])
                    evidence_row = None
                    ev_num = None
                    if evidence_id is not None:
                        ev_num = self._validate_finding_id(evidence_id)
                        cur.execute(
                            "SELECT * FROM control.evidence_records WHERE id=%s AND finding_id=%s",
                            (ev_num, finding_num),
                        )
                        evidence_row = cur.fetchone()
                        if not evidence_row:
                            raise ValidationError("evidence does not belong to finding")
                    if outcome in ("fixed", "still_reproducible"):
                        if not evidence_row or evidence_row["role"] != "verification" or evidence_row["verification_status"] != "verified":
                            raise ValidationError("retest outcome requires verified verification evidence")
                        meta = evidence_row.get("metadata") or {}
                        if meta.get("retest_outcome") not in (None, outcome) or (outcome == "fixed" and meta.get("retest_outcome") != "fixed"):
                            raise ValidationError("verification evidence does not prove the retest outcome")
                    effective = self._lifecycle_public(lifecycle, now=now)["effective_status"]
                    current = effective
                    new_status = current
                    reopened = False
                    if outcome == "fixed":
                        new_status = "fixed"
                    elif outcome == "still_reproducible":
                        if current == "fixed":
                            new_status = "open"
                            reopened = True
                        elif lifecycle["status"] == "risk_accepted" and effective == "open":
                            new_status = "open"
                        elif current == "risk_accepted":
                            new_status = "risk_accepted"
                        else:
                            new_status = current if current in ("open", "confirmed") else "open"
                    snapshot_hash = None
                    if outcome == "fixed" or new_status != lifecycle["status"] or (outcome == "still_reproducible" and effective != lifecycle["status"]):
                        new_version = int(finding["version"]) + 1
                        reopened_count = int(lifecycle["reopened_count"] or 0) + (1 if reopened else 0)
                        cur.execute(
                            """UPDATE control.evidence_findings
                               SET status=%s, version=%s, updated_at=%s WHERE id=%s RETURNING *""",
                            (new_status, new_version, now, finding_num),
                        )
                        finding = cur.fetchone()
                        if new_status == "risk_accepted":
                            cur.execute(
                                """UPDATE control.finding_lifecycle
                                   SET status=%s, last_seen_at=%s, last_retest_at=%s, updated_at=%s
                                   WHERE finding_id=%s RETURNING *""",
                                (new_status, now, now, now, finding_num),
                            )
                        else:
                            cur.execute(
                                """UPDATE control.finding_lifecycle
                                   SET status=%s, risk_owner='', risk_justification='', risk_compensation='', risk_expires_at=NULL,
                                       risk_accepted_by='', risk_accepted_at=NULL, reopened_count=%s,
                                       last_seen_at=%s, last_retest_at=%s, updated_at=%s
                                   WHERE finding_id=%s RETURNING *""",
                                (new_status, reopened_count, now, now, now, finding_num),
                            )
                        lifecycle = cur.fetchone()
                        snapshot, snapshot_hash = self._insert_snapshot(cur, finding, new_version, now)
                    else:
                        cur.execute(
                            """UPDATE control.finding_lifecycle
                               SET last_seen_at=%s, last_retest_at=%s, updated_at=%s
                               WHERE finding_id=%s RETURNING *""",
                            (now, now, now, finding_num),
                        )
                        lifecycle = cur.fetchone()
                    occurrence = self._insert_occurrence_cur(
                        cur, finding_num, task_id=task_value, scan_id=scan_id, evidence_id=ev_num,
                        kind="retest", outcome=outcome, correlation_id=correlation_id, actor=actor,
                        details=dict(details or {}, reopened=reopened), now=now,
                    )
                    event_type = "finding.reopened" if reopened else "finding.retested"
                    self._append_ledger(
                        cur, finding["task_id"], event_type,
                        {
                            "finding_id": str(finding_num),
                            "outcome": outcome,
                            "status_after": new_status,
                            "scan_id": scan_id,
                            "evidence_id": str(ev_num) if ev_num is not None else None,
                            "reopened": reopened,
                            "snapshot_hash": snapshot_hash,
                        },
                        now,
                    )
                    evidence_rows = self._evidence_rows(cur, finding_num)
                    public = self._finding_public_cur(cur, finding, evidence_rows, include_occurrences=True, now=now)
                    result = {
                        "finding": public,
                        "occurrence": self._occurrence_public(occurrence),
                        "outcome": outcome,
                        "status_after": public.get("status", new_status),
                        "reopened": reopened,
                        "evidence_id": str(ev_num) if ev_num is not None else None,
                    }
                conn.commit()
            except (ValidationError, NotFoundError):
                conn.rollback()
                raise
            except Exception as exc:
                conn.rollback()
                raise StoreError(f"could not apply retest: {type(exc).__name__}") from exc
        return result

    def transition_finding(
        self,
        finding_id,
        *,
        status,
        actor="system",
        owner="",
        justification="",
        compensation="",
        expires_at="",
        note="",
        evidence_id=None,
    ):
        finding_num = self._validate_finding_id(finding_id)
        actor = _clean_text(actor, "actor", 128, allow_empty=False)
        note_clean, _ = evidence_bundle.redact_text(_clean_text(note, "note", MAX_NOTE))
        now = datetime.now(timezone.utc)
        with self._connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT * FROM control.evidence_findings WHERE id=%s FOR UPDATE", (finding_num,))
                    finding = cur.fetchone()
                    if not finding:
                        raise NotFoundError("finding not found")
                    cur.execute("SELECT * FROM control.finding_lifecycle WHERE finding_id=%s FOR UPDATE", (finding_num,))
                    lifecycle = cur.fetchone()
                    if not lifecycle:
                        raise NotFoundError("finding lifecycle not found")
                    current_effective = self._lifecycle_public(lifecycle, now=now)["effective_status"]
                    risk_doc = None
                    ev_num = None
                    if status == "fixed":
                        if evidence_id is None:
                            raise ValidationError("fixed status requires verified retest evidence")
                        ev_num = self._validate_finding_id(evidence_id)
                        cur.execute("SELECT * FROM control.evidence_records WHERE id=%s AND finding_id=%s", (ev_num, finding_num))
                        evidence_row = cur.fetchone()
                        if not evidence_row or evidence_row["role"] != "verification" or evidence_row["verification_status"] != "verified":
                            raise ValidationError("fixed status requires verified verification evidence")
                        if (evidence_row.get("metadata") or {}).get("retest_outcome") != "fixed":
                            raise ValidationError("evidence does not prove correction")
                    if status == "risk_accepted":
                        try:
                            risk_doc = finding_lifecycle.validate_risk_acceptance(owner, justification, expires_at, compensation, now=now)
                        except finding_lifecycle.LifecycleError as exc:
                            raise ValidationError(str(exc)) from exc
                        cur.execute("SELECT count(*) AS n FROM control.evidence_records WHERE finding_id=%s AND verification_status='verified'", (finding_num,))
                        if int(cur.fetchone()["n"]) < 1:
                            raise ValidationError("risk acceptance requires verified evidence")
                        risk_doc["owner"], _ = evidence_bundle.redact_text(risk_doc["owner"][:128])
                        risk_doc["justification"], _ = evidence_bundle.redact_text(risk_doc["justification"][:2048])
                        risk_doc["compensation"], _ = evidence_bundle.redact_text(risk_doc["compensation"][:2048])
                    try:
                        finding_lifecycle.validate_status_transition(
                            current_effective, status, evidence_id=ev_num if status == "fixed" else None, risk=risk_doc
                        )
                    except finding_lifecycle.LifecycleError as exc:
                        raise ValidationError(str(exc)) from exc
                    if status == "risk_accepted" and current_effective == "risk_accepted":
                        pass
                    elif current_effective == status and status in ("open", "confirmed"):
                        pass
                    new_version = int(finding["version"]) + 1
                    cur.execute(
                        """UPDATE control.evidence_findings
                           SET status=%s, version=%s, updated_at=%s WHERE id=%s RETURNING *""",
                        (status, new_version, now, finding_num),
                    )
                    finding = cur.fetchone()
                    if status == "risk_accepted":
                        cur.execute(
                            """UPDATE control.finding_lifecycle
                               SET status='risk_accepted', risk_owner=%s, risk_justification=%s,
                                   risk_compensation=%s, risk_expires_at=%s, risk_accepted_by=%s,
                                   risk_accepted_at=%s, updated_at=%s
                               WHERE finding_id=%s RETURNING *""",
                            (risk_doc["owner"], risk_doc["justification"], risk_doc["compensation"], risk_doc["expires_at"], actor, now, now, finding_num),
                        )
                    else:
                        cur.execute(
                            """UPDATE control.finding_lifecycle
                               SET status=%s, risk_owner='', risk_justification='', risk_compensation='', risk_expires_at=NULL,
                                   risk_accepted_by='', risk_accepted_at=NULL, updated_at=%s
                               WHERE finding_id=%s RETURNING *""",
                            (status, now, finding_num),
                        )
                    lifecycle = cur.fetchone()
                    snapshot, snapshot_hash = self._insert_snapshot(cur, finding, new_version, now)
                    occurrence = self._insert_occurrence_cur(
                        cur, finding_num, task_id=finding["task_id"], evidence_id=ev_num,
                        kind="status_transition", outcome=status, actor=actor,
                        details={"from_status": current_effective, "to_status": status, "note": note_clean,
                                 "risk_acceptance": risk_doc}, now=now,
                    )
                    event_type = "finding.risk_accepted" if status == "risk_accepted" else (
                        "finding.fixed" if status == "fixed" else "finding.status_changed"
                    )
                    self._append_ledger(
                        cur, finding["task_id"], event_type,
                        {
                            "finding_id": str(finding_num),
                            "version": new_version,
                            "from_status": current_effective,
                            "to_status": status,
                            "risk_acceptance": risk_doc,
                            "evidence_id": str(ev_num) if ev_num is not None else None,
                            "note": note_clean,
                            "snapshot_hash": snapshot_hash,
                        },
                        now,
                    )
                    evidence_rows = self._evidence_rows(cur, finding_num)
                    public = self._finding_public_cur(cur, finding, evidence_rows, include_occurrences=True, now=now)
                    result = {"finding": public, "occurrence": self._occurrence_public(occurrence), "status_after": public.get("status", status)}
                conn.commit()
            except (ValidationError, NotFoundError):
                conn.rollback()
                raise
            except Exception as exc:
                conn.rollback()
                raise StoreError(f"could not transition finding: {type(exc).__name__}") from exc
        return result

    def _current_lifecycle_rows_cur(self, cur, project=None):
        clauses = []
        params = []
        if project is not None:
            clauses.append("l.project_key=%s")
            params.append(project)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        cur.execute(
            f"""SELECT f.id, f.title, f.severity, f.verification_status, l.*
                FROM control.evidence_findings f
                JOIN control.finding_lifecycle l ON l.finding_id=f.id{where}
                ORDER BY l.canonical_fingerprint, f.id""",
            params,
        )
        return cur.fetchall()

    def _baseline_item(self, row, now=None):
        lifecycle = self._lifecycle_public(row, now=now)
        return {
            "finding_id": str(row["id"]),
            "canonical_fingerprint": lifecycle["canonical_fingerprint"],
            "fingerprint_version": lifecycle["fingerprint_version"],
            "finding_class": lifecycle["finding_class"],
            "endpoint": lifecycle["endpoint"],
            "method": lifecycle["method"],
            "severity": row["severity"],
            "status": lifecycle["effective_status"],
            "verification_status": row["verification_status"],
            "reopened_count": lifecycle["reopened_count"],
            "first_seen_at": lifecycle["first_seen_at"],
            "last_seen_at": lifecycle["last_seen_at"],
        }

    def _baseline_public(self, row, cur, *, include_comparison=True, now=None):
        if not row:
            return None
        now = now or datetime.now(timezone.utc)
        items = row["items"] or []
        public = {
            "id": str(row["id"]),
            "project": row["project"],
            "schema_version": row["schema_version"],
            "fingerprint_version": row["fingerprint_version"],
            "items": items,
            "item_count": int(row["item_count"]),
            "baseline_sha256": row["baseline_sha256"],
            "note": row["note"] or "",
            "created_at": _iso(row["created_at"]),
            "created_by": row["created_by"],
        }
        if include_comparison:
            current_rows = self._current_lifecycle_rows_cur(cur, project=row["project"])
            current_items = []
            for current in current_rows:
                lifecycle = self._lifecycle_public(current, now=now)
                current_items.append({
                    "finding_id": str(current["id"]),
                    "canonical_fingerprint": lifecycle["canonical_fingerprint"],
                    "status": lifecycle["effective_status"],
                    "reopened_count": lifecycle["reopened_count"],
                })
            public["comparison"] = finding_lifecycle.compare_baseline_items(items, current_items)
        return public

    def create_baseline(self, *, project, actor="system", note=""):
        project = _validate_project(project)
        if not project:
            raise ValidationError("project is required for baseline")
        actor = _clean_text(actor, "actor", 128, allow_empty=False)
        note_clean, _ = evidence_bundle.redact_text(_clean_text(note, "note", 512, allow_empty=True))
        now = datetime.now(timezone.utc)
        with self._connect() as conn:
            try:
                with conn.cursor() as cur:
                    rows = self._current_lifecycle_rows_cur(cur, project=project)
                    items = [self._baseline_item(row, now=now) for row in rows]
                    items.sort(key=lambda item: (item["canonical_fingerprint"], item["finding_id"]))
                    baseline_sha = evidence_bundle.sha256_json({
                        "schema": finding_lifecycle.BASELINE_SCHEMA,
                        "project": project,
                        "fingerprint_version": finding_lifecycle.FINGERPRINT_VERSION,
                        "items": items,
                    })
                    cur.execute(
                        """INSERT INTO control.finding_baselines
                           (project, schema_version, fingerprint_version, items, item_count,
                            baseline_sha256, note, created_at, created_by)
                           VALUES (%s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s) RETURNING *""",
                        (
                            project, finding_lifecycle.BASELINE_SCHEMA, finding_lifecycle.FINGERPRINT_VERSION,
                            json.dumps(items, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
                            len(items), baseline_sha, note_clean, now, actor,
                        ),
                    )
                    row = cur.fetchone()
                    public = self._baseline_public(row, cur, include_comparison=True, now=now)
                conn.commit()
            except (ValidationError, NotFoundError):
                conn.rollback()
                raise
            except Exception as exc:
                conn.rollback()
                raise StoreError(f"could not create baseline: {type(exc).__name__}") from exc
        return public

    def get_baseline(self, baseline_id, *, include_comparison=True):
        baseline_num = self._validate_finding_id(baseline_id)
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM control.finding_baselines WHERE id=%s", (baseline_num,))
                row = cur.fetchone()
                if not row:
                    raise NotFoundError("baseline not found")
                public = self._baseline_public(row, cur, include_comparison=include_comparison)
        return public

    def list_baselines(self, *, project=None):
        project = _validate_project(project)
        with self._connect() as conn:
            with conn.cursor() as cur:
                if project:
                    cur.execute("SELECT * FROM control.finding_baselines WHERE project=%s ORDER BY id DESC", (project,))
                else:
                    cur.execute("SELECT * FROM control.finding_baselines ORDER BY id DESC")
                rows = cur.fetchall()
                items = [self._baseline_public(row, cur, include_comparison=False) for row in rows]
        return items

    def active_baseline(self, *, project, include_comparison=True):
        project = _validate_project(project)
        if not project:
            return None
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM control.finding_baselines WHERE project=%s ORDER BY id DESC LIMIT 1", (project,))
                row = cur.fetchone()
                if not row:
                    return None
                return self._baseline_public(row, cur, include_comparison=include_comparison)

    def baseline_state_for(self, project, fingerprints, *, baseline_id=None):
        if not project:
            return {"enabled": False, "states": {}, "counts": {"new": 0, "known": 0, "reopened": 0, "resolved": 0}}
        with self._connect() as conn:
            with conn.cursor() as cur:
                if baseline_id is not None:
                    baseline_num = self._validate_finding_id(baseline_id)
                    cur.execute("SELECT * FROM control.finding_baselines WHERE id=%s AND project=%s", (baseline_num, project))
                else:
                    cur.execute("SELECT * FROM control.finding_baselines WHERE project=%s ORDER BY id DESC LIMIT 1", (project,))
                baseline = cur.fetchone()
                if not baseline:
                    return {"enabled": False, "project": project, "states": {}, "counts": {"new": 0, "known": 0, "reopened": 0, "resolved": 0}}
                baseline = self._baseline_public(baseline, cur, include_comparison=True)
                items = {item["canonical_fingerprint"]: item for item in baseline["items"]}
                states = {}
                for fp in fingerprints or []:
                    if fp not in items:
                        states[fp] = "new"
                        continue
                    base_item = items[fp]
                    current = next((x for x in baseline["comparison"]["reopened"] + baseline["comparison"]["known"] + baseline["comparison"]["resolved"] if x["canonical_fingerprint"] == fp), None)
                    if current and (
                        base_item.get("status") == "fixed" and current.get("status") != "fixed"
                    ):
                        states[fp] = "reopened"
                    elif current and any(x["canonical_fingerprint"] == fp for x in baseline["comparison"]["reopened"]):
                        states[fp] = "reopened"
                    else:
                        states[fp] = "known"
                counts = baseline["comparison"]["counts"]
                return {
                    "enabled": True,
                    "project": project,
                    "baseline_id": baseline["id"],
                    "baseline_sha256": baseline["baseline_sha256"],
                    "created_at": baseline["created_at"],
                    "states": states,
                    "counts": counts,
                }

    def list_findings_for_scan(self, scan_id=None, task_id=None):
        if not scan_id and not task_id:
            raise ValidationError("scan_id or task_id is required")
        clauses = []
        params = []
        if scan_id:
            clauses.append("o.scan_id=%s")
            params.append(scan_id)
        if task_id:
            clauses.append("f.task_id=%s")
            params.append(task_id)
        self.expire_risk_acceptances(task_id=task_id)
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""SELECT DISTINCT f.* FROM control.evidence_findings f
                        LEFT JOIN control.finding_occurrences o ON o.finding_id=f.id
                        WHERE {' OR '.join(clauses)} ORDER BY f.id""",
                    params,
                )
                rows = cur.fetchall()
                results = []
                for row in rows:
                    cur.execute(
                        "SELECT count(*) AS n FROM control.evidence_records WHERE finding_id=%s",
                        (row["id"],),
                    )
                    evidence_count = int(cur.fetchone()["n"])
                    cur.execute(
                        "SELECT count(*) AS n FROM control.evidence_records WHERE finding_id=%s AND verification_status='verified'",
                        (row["id"],),
                    )
                    verified_count = int(cur.fetchone()["n"])
                    evidence_rows = self._evidence_rows(cur, row["id"])
                    public = self._finding_public_cur(cur, row, evidence_rows, include_occurrences=False)
                    public["evidence_count"] = evidence_count
                    public["verified_evidence_count"] = verified_count
                    public.pop("evidence", None)
                    results.append(public)
        return results

    def _read_anchor(self, path):
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        if not isinstance(raw, dict):
            return None
        return {
            "seq": raw.get("seq"),
            "event_hash": raw.get("event_hash"),
            "task_id": raw.get("task_id"),
            "ledger_id": raw.get("ledger_id"),
        }

    def build_bundle(self, task_id, *, actor="system"):
        task_id = _validate_task_id(task_id)
        actor = _clean_text(actor, "actor", 128, allow_empty=False)
        now = datetime.now(timezone.utc)
        self.expire_risk_acceptances(task_id=task_id)
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM control.evidence_executions WHERE task_id=%s ORDER BY id", (task_id,))
                execution_rows = cur.fetchall()
                if not execution_rows:
                    raise ConflictError("task has no registered execution manifest")
                cur.execute("SELECT * FROM control.evidence_findings WHERE task_id=%s ORDER BY id", (task_id,))
                finding_rows = cur.fetchall()
                if not finding_rows:
                    raise ConflictError("task has no findings to export")
                findings = []
                files = {}
                for finding in finding_rows:
                    if finding["verification_status"] != "verified":
                        raise ConflictError(f"finding {finding['id']} is not verified")
                    evidence_rows = self._evidence_rows(cur, finding["id"])
                    if not any(row["verification_status"] == "verified" for row in evidence_rows):
                        raise ConflictError(f"finding {finding['id']} has no verified evidence")
                    evidence_public = []
                    for row in evidence_rows:
                        request_bytes = self._read_blob(row["request_hash"])
                        response_bytes = self._read_blob(row["response_hash"])
                        public = self._evidence_public(row, finding["id"])
                        public_paths = []
                        for side, data in (("request", request_bytes), ("response", response_bytes)):
                            path = public[side]["path"]
                            if evidence_bundle.sha256_digest(data) != public[side]["sha256"] or len(data) != public[side]["size"]:
                                raise StoreError(f"evidence blob mismatch for {path}")
                            files[path] = data
                            public_paths.append(path)
                        evidence_public.append(public)
                    lifecycle_public = self._lifecycle_public_for_cur(cur, finding["id"], include_occurrences=True)
                    finding_doc = {
                        "id": str(finding["id"]),
                        "task_id": finding["task_id"],
                        "project": finding["project"],
                        "title": finding["title"],
                        "severity": finding["severity"],
                        "description": finding["description"],
                        "status": lifecycle_public["effective_status"] if lifecycle_public else finding["status"],
                        "verification_status": finding["verification_status"],
                        "verification_note": finding["verification_note"] or "",
                        "fingerprint": evidence_bundle.finding_fingerprint(finding["task_id"], finding["id"], finding["title"]),
                        "version": int(finding["version"]),
                        "created_at": _iso(finding["created_at"]),
                        "updated_at": _iso(finding["updated_at"]),
                        "evidence": evidence_public,
                    }
                    if lifecycle_public:
                        for key in (
                            "fingerprint_version", "canonical_fingerprint", "finding_class", "endpoint",
                            "method", "parameter", "asset", "verification_recipe", "risk_acceptance",
                            "reopened_count", "occurrences",
                        ):
                            finding_doc[key] = lifecycle_public.get(key)
                        finding_doc["risk_mapping"] = risk_taxonomy.effective_mapping(
                            lifecycle_public.get("finding_class") or "artex/finding",
                            finding.get("risk_mapping") if hasattr(finding, "get") else None,
                        )
                        finding_doc["proof_strength"] = risk_taxonomy.proof_strength(
                            evidence=evidence_public, verification_status=finding["verification_status"],
                        )
                        finding_doc["remediation"] = risk_taxonomy.remediation_summary(finding_doc)
                    findings.append(finding_doc)
                cur.execute(
                    "SELECT * FROM control.evidence_ledger WHERE task_id=%s ORDER BY seq",
                    (task_id,),
                )
                ledger_entries = []
                for row in cur.fetchall():
                    ledger_entries.append(
                        {
                            "schema_version": evidence_bundle.LEDGER_SCHEMA,
                            "task_id": row["task_id"],
                            "seq": int(row["seq"]),
                            "ts": row["ts"],
                            "event_type": row["event_type"],
                            "payload": row["payload"],
                            "prev_hash": row["prev_hash"],
                            "event_hash": row["event_hash"],
                        }
                    )
                executions = [dict(row["manifest"]) for row in execution_rows]
                project = execution_rows[-1]["project"]
        if not ledger_entries:
            raise ConflictError("evidence ledger is empty")
        ledger_bytes = evidence_bundle.serialize_ledger(ledger_entries)
        head = {
            "schema_version": evidence_bundle.LEDGER_SCHEMA,
            "task_id": task_id,
            "seq": int(ledger_entries[-1]["seq"]),
            "event_hash": ledger_entries[-1]["event_hash"],
        }
        head_bytes = (evidence_bundle.canonical_json(head) + "\n").encode("utf-8")
        files["evidence-ledger.jsonl"] = ledger_bytes
        files["evidence-ledger.head"] = head_bytes
        bundle_id = "bnd-" + secrets.token_hex(8)
        manifest = {
            "schema_version": evidence_bundle.BUNDLE_SCHEMA,
            "kind": evidence_bundle.KIND,
            "bundle_id": bundle_id,
            "generated_at": _iso(now),
            "task_id": task_id,
            "project": project,
            "executions": executions,
            "findings": findings,
            "ledger": {
                "path": "evidence-ledger.jsonl",
                "head_path": "evidence-ledger.head",
                "sha256": evidence_bundle.sha256_digest(ledger_bytes),
                "head_seq": int(ledger_entries[-1]["seq"]),
                "head_hash": ledger_entries[-1]["event_hash"],
                "events": len(ledger_entries),
            },
            "artifacts": {
                "egress_ledger_head": self._read_anchor(self.egress_root / task_id / "egress.head"),
            },
        }
        raw_bundle, manifest, _ = evidence_bundle.create_bundle_archive(manifest, files)
        manifest_hash = evidence_bundle.sha256_json(manifest)
        bundle_sha256 = evidence_bundle.sha256_digest(raw_bundle)
        with self._connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        """INSERT INTO control.evidence_bundles
                           (id, task_id, manifest_hash, bundle_sha256, bundle_size, created_at, created_by)
                           VALUES (%s, %s, %s, %s, %s, %s, %s)""",
                        (bundle_id, task_id, manifest_hash, bundle_sha256, len(raw_bundle), now, actor),
                    )
                conn.commit()
            except Exception as exc:
                conn.rollback()
                raise StoreError(f"could not record bundle: {type(exc).__name__}") from exc
        return raw_bundle, manifest, manifest_hash

    def gc(self, *, retention_days=None, dry_run=False, task_id=None, actor="system"):
        days = self.retention_days if retention_days is None else retention_days
        if isinstance(days, bool) or not isinstance(days, int) or days < 1 or days > 36500:
            raise ValidationError("retention_days must be between 1 and 36500")
        if task_id is not None:
            task_id = _validate_task_id(task_id)
        actor = _clean_text(actor, "actor", 128, allow_empty=False)
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
        now = datetime.now(timezone.utc)
        summary = {"retention_days": days, "cutoff": _iso(cutoff), "dry_run": bool(dry_run), "findings_deleted": 0, "evidence_deleted": 0, "blobs_deleted": 0, "bytes_deleted": 0, "tasks": []}
        with self._connect() as conn:
            try:
                with conn.cursor() as cur:
                    clauses = ["created_at < %s"]
                    params = [cutoff]
                    if task_id:
                        clauses.append("task_id=%s")
                        params.append(task_id)
                    cur.execute(
                        f"SELECT * FROM control.evidence_findings WHERE {' AND '.join(clauses)} ORDER BY id FOR UPDATE",
                        params,
                    )
                    findings = cur.fetchall()
                    if dry_run:
                        evidence_count = 0
                        hashes = set()
                        for finding in findings:
                            cur.execute("SELECT count(*) AS n FROM control.evidence_records WHERE finding_id=%s", (finding["id"],))
                            evidence_count += int(cur.fetchone()["n"])
                            cur.execute("SELECT request_hash, response_hash FROM control.evidence_records WHERE finding_id=%s", (finding["id"],))
                            for row in cur.fetchall():
                                hashes.add(row["request_hash"])
                                hashes.add(row["response_hash"])
                        summary["findings_deleted"] = len(findings)
                        summary["evidence_deleted"] = evidence_count
                        conn.commit()
                        return summary
                    affected_tasks = {}
                    all_hashes = set()
                    for finding in findings:
                        cur.execute("SELECT count(*) AS n FROM control.evidence_records WHERE finding_id=%s", (finding["id"],))
                        count = int(cur.fetchone()["n"])
                        cur.execute("SELECT request_hash, response_hash FROM control.evidence_records WHERE finding_id=%s", (finding["id"],))
                        for row in cur.fetchall():
                            all_hashes.add(row["request_hash"])
                            all_hashes.add(row["response_hash"])
                        cur.execute("DELETE FROM control.evidence_findings WHERE id=%s", (finding["id"],))
                        entry = affected_tasks.setdefault(finding["task_id"], {"findings": 0, "evidence": 0})
                        entry["findings"] += 1
                        entry["evidence"] += count
                        summary["findings_deleted"] += 1
                        summary["evidence_deleted"] += count
                    cur.execute("SELECT request_hash, response_hash FROM control.evidence_records")
                    still_referenced = set()
                    for row in cur.fetchall():
                        still_referenced.add(row["request_hash"])
                        still_referenced.add(row["response_hash"])
                    unreferenced = sorted(all_hashes - still_referenced)
                    summary["blobs_deleted"] = len(unreferenced)
                    for task, counts in sorted(affected_tasks.items()):
                        payload = {
                            "retention_days": days,
                            "cutoff": _iso(cutoff),
                            "findings_deleted": counts["findings"],
                            "evidence_deleted": counts["evidence"],
                            "blobs_deleted": len(unreferenced),
                        }
                        self._append_ledger(cur, task, "evidence.gc", payload, now)
                        summary["tasks"].append({"task_id": task, **counts})
                conn.commit()
            except Exception as exc:
                conn.rollback()
                raise StoreError(f"could not run evidence gc: {type(exc).__name__}") from exc
        for digest in unreferenced:
            hexdigest = _digest_hex(digest)
            path = self.blob_root / hexdigest[:2] / hexdigest
            try:
                size = path.stat().st_size
                path.unlink()
                summary["bytes_deleted"] += size
            except OSError:
                pass
        return summary
