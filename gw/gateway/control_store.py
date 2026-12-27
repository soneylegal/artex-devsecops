import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
import unicodedata
from datetime import datetime, timedelta, timezone
from pathlib import Path

from gateway import control_policy

USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
TOKEN_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
MIN_PASSWORD_RUNES = 12
MAX_PASSWORD_BYTES = 72
MAX_TOKEN_TTL_SECONDS = 90 * 24 * 3600
SCHEMA_STATEMENTS = (
    "CREATE SCHEMA IF NOT EXISTS control",
    """CREATE TABLE IF NOT EXISTS control.user_roles (
    username TEXT PRIMARY KEY,
    role TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'approver', 'auditor')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
)""",
    """CREATE TABLE IF NOT EXISTS control.service_tokens (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    token_hash TEXT NOT NULL,
    token_prefix TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'approver', 'auditor')),
    scopes TEXT[] NOT NULL DEFAULT '{}',
    expires_at TIMESTAMPTZ NOT NULL,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    rotated_at TIMESTAMPTZ,
    rotated_from TEXT,
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    upstream_username TEXT NOT NULL UNIQUE,
    upstream_jti TEXT NOT NULL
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


class TokenAuthError(StoreError):
    def __init__(self, reason, *, token_id=None, token_name=None, role=None):
        super().__init__(reason)
        self.reason = reason
        self.token_id = token_id
        self.token_name = token_name
        self.role = role


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def validate_password(password: str) -> str:
    if not isinstance(password, str):
        raise ValidationError("password must be a string")
    if len(unicodedata.normalize("NFC", password)) < MIN_PASSWORD_RUNES:
        raise ValidationError(f"password must be at least {MIN_PASSWORD_RUNES} characters")
    if len(password.encode("utf-8")) > MAX_PASSWORD_BYTES:
        raise ValidationError(f"password must not exceed {MAX_PASSWORD_BYTES} bytes")
    return password


def validate_username(username: str) -> str:
    if not isinstance(username, str):
        raise ValidationError("username must be a string")
    cleaned = username.strip()
    if not USERNAME_RE.match(cleaned):
        raise ValidationError("username must match [A-Za-z0-9][A-Za-z0-9._-]{0,63}")
    return cleaned


def validate_token_name(name: str) -> str:
    if not isinstance(name, str):
        raise ValidationError("token name must be a string")
    cleaned = name.strip()
    if not TOKEN_NAME_RE.match(cleaned):
        raise ValidationError("token name must match [A-Za-z0-9][A-Za-z0-9._-]{0,63}")
    return cleaned


def validate_ttl(seconds) -> int:
    if isinstance(seconds, bool) or not isinstance(seconds, int):
        raise ValidationError("expiry must be an integer number of seconds")
    if seconds < 1 or seconds > MAX_TOKEN_TTL_SECONDS:
        raise ValidationError(f"expiry must be between 1 and {MAX_TOKEN_TTL_SECONDS} seconds")
    return seconds


def _iso(value):
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    return value


def _token_public(row: dict) -> dict:
    return {
        "id": row["id"],
        "name": row["name"],
        "token_prefix": row["token_prefix"],
        "role": row["role"],
        "scopes": list(row["scopes"] or []),
        "expires_at": _iso(row["expires_at"]),
        "created_by": row["created_by"],
        "created_at": _iso(row["created_at"]),
        "rotated_at": _iso(row.get("rotated_at")),
        "rotated_from": row.get("rotated_from"),
        "last_used_at": _iso(row.get("last_used_at")),
        "revoked_at": _iso(row.get("revoked_at")),
    }


class ControlStore:
    def __init__(
        self,
        *,
        host=None,
        port=None,
        user=None,
        password=None,
        dbname=None,
        sslmode=None,
        jwt_key_path=None,
        bootstrap_admin=None,
    ):
        self.host = host if host is not None else os.environ.get("ARTEX_PG_HOST", "postgres")
        self.port = int(port if port is not None else os.environ.get("ARTEX_PG_PORT", "5432"))
        self.user = user if user is not None else os.environ.get("ARTEX_PG_USER", "artex")
        self.password = password if password is not None else os.environ.get("ARTEX_PG_PASSWORD", "")
        self.dbname = dbname if dbname is not None else os.environ.get("ARTEX_PG_DBNAME", "artex")
        self.sslmode = sslmode if sslmode is not None else os.environ.get("ARTEX_PG_SSLMODE", "disable")
        self.jwt_key_path = Path(
            jwt_key_path
            or os.environ.get("ARTEX_PANEL_JWT_KEY", "/app/keys/jwt.key")
        )
        self.bootstrap_admin = (
            bootstrap_admin
            if bootstrap_admin is not None
            else os.environ.get("ARTEX_CONTROL_BOOTSTRAP_ADMIN", "ARTEX")
        ).strip() or "ARTEX"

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
        for attempt in range(retries):
            try:
                with self._connect() as conn:
                    with conn.cursor() as cur:
                        cur.execute("SELECT to_regclass('public.users') AS users, to_regclass('public.settings') AS settings")
                        row = cur.fetchone()
                        if not row or row["users"] is None or row["settings"] is None:
                            raise StoreError("panel schema not ready")
                        for statement in SCHEMA_STATEMENTS:
                            cur.execute(statement)
                        cur.execute("SELECT count(*) AS n FROM control.user_roles")
                        if cur.fetchone()["n"] == 0:
                            cur.execute("SELECT username FROM public.users WHERE lower(username)=lower(%s)", (self.bootstrap_admin,))
                            admin = cur.fetchone()
                            if admin:
                                cur.execute(
                                    "INSERT INTO control.user_roles (username, role) VALUES (%s, 'admin') ON CONFLICT DO NOTHING",
                                    (admin["username"],),
                                )
                    conn.commit()
                if not self.jwt_key_path.is_file():
                    raise StoreError("panel jwt key is not available")
                return
            except Exception as exc:
                last_error = exc
                time.sleep(delay)
        raise StoreError(f"control store initialization failed: {type(last_error).__name__}") from last_error

    def _hash_password(self, password: str) -> str:
        try:
            import bcrypt
        except ImportError as exc:
            raise StoreError("bcrypt dependency is not installed") from exc
        return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("ascii")

    def get_user_role(self, username: str):
        with self._connect() as conn:
            cur = conn.cursor()
            cur.execute("SELECT role FROM control.user_roles WHERE username=%s", (username,))
            row = cur.fetchone()
            return row["role"] if row else None

    def list_users(self):
        with self._connect() as conn:
            cur = conn.cursor()
            cur.execute(
                """SELECT u.username, u.display_name, u.source, u.disabled_at IS NOT NULL AS disabled,
                          r.role
                   FROM public.users u
                   LEFT JOIN control.user_roles r ON r.username = u.username
                   ORDER BY lower(u.username)"""
            )
            results = []
            for row in cur.fetchall():
                results.append(
                    {
                        "username": row["username"],
                        "display_name": row["display_name"],
                        "source": row["source"],
                        "disabled": row["disabled"],
                        "role": row["role"],
                    }
                )
            return results

    def create_user(self, username, password, role, display_name="", created_by="system"):
        username = validate_username(username)
        validate_password(password)
        try:
            role = control_policy.validate_role(role)
        except control_policy.PolicyError as exc:
            raise ValidationError(str(exc)) from exc
        password_hash = self._hash_password(password)
        display_name = (display_name or username).strip()[:128] or username
        with self._connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        """INSERT INTO public.users (username, display_name, source, password_hash)
                           VALUES (%s, %s, 'local', %s) RETURNING id, username""",
                        (username, display_name, password_hash),
                    )
                    created = cur.fetchone()
                    cur.execute(
                        """INSERT INTO control.user_roles (username, role) VALUES (%s, %s)""",
                        (created["username"], role),
                    )
                conn.commit()
            except Exception as exc:
                conn.rollback()
                if type(exc).__name__ == "UniqueViolation":
                    raise ConflictError("username already exists") from exc
                raise StoreError(f"could not create user: {type(exc).__name__}") from exc
        return {"username": username, "display_name": display_name, "role": role, "disabled": False, "source": "local"}

    def set_user_role(self, username, role):
        try:
            role = control_policy.validate_role(role)
        except control_policy.PolicyError as exc:
            raise ValidationError(str(exc)) from exc
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT username FROM public.users WHERE lower(username)=lower(%s)", (username.strip(),))
                row = cur.fetchone()
                if not row:
                    raise NotFoundError("user not found")
                canonical = row["username"]
                cur.execute(
                    """INSERT INTO control.user_roles (username, role) VALUES (%s, %s)
                       ON CONFLICT (username) DO UPDATE SET role=EXCLUDED.role, updated_at=now()""",
                    (canonical, role),
                )
            conn.commit()
        return {"username": canonical, "role": role}

    def create_service_token(self, *, name, role, scopes, expires_in_seconds, created_by):
        name = validate_token_name(name)
        try:
            role = control_policy.validate_role(role)
            scopes = control_policy.validate_scopes(role, scopes)
        except control_policy.PolicyError as exc:
            raise ValidationError(str(exc)) from exc
        ttl = validate_ttl(expires_in_seconds)
        token_id, raw_token, prefix = control_policy.generate_service_token()
        token_hash = control_policy.hash_service_token(raw_token)
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(seconds=ttl)
        upstream_username = f"svc-{token_id}"
        jti = secrets.token_urlsafe(16)
        with self._connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        """INSERT INTO public.users (username, display_name, source)
                           VALUES (%s, %s, 'local') RETURNING id""",
                        (upstream_username, f"service token {name}"),
                    )
                    user_id = cur.fetchone()["id"]
                    cur.execute(
                        """INSERT INTO public.user_sessions (id, user_id, expires_at, user_agent, client_ip)
                           VALUES (%s, %s, %s, 'artex-control', '')""",
                        (jti, user_id, expires_at),
                    )
                    cur.execute(
                        """INSERT INTO control.service_tokens
                           (id, name, token_hash, token_prefix, role, scopes, expires_at, created_by,
                            upstream_username, upstream_jti)
                           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                           RETURNING *""",
                        (
                            token_id,
                            name,
                            token_hash,
                            prefix,
                            role,
                            scopes,
                            expires_at,
                            created_by,
                            upstream_username,
                            jti,
                        ),
                    )
                    row = cur.fetchone()
                conn.commit()
            except Exception as exc:
                conn.rollback()
                if type(exc).__name__ == "UniqueViolation":
                    raise ConflictError("token name or id already exists") from exc
                raise StoreError(f"could not create token: {type(exc).__name__}") from exc
        public = _token_public(row)
        public["token"] = raw_token
        return public

    def list_tokens(self):
        with self._connect() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM control.service_tokens ORDER BY created_at, id")
            return [_token_public(row) for row in cur.fetchall()]

    def _get_token_for_update(self, cur, token_id):
        cur.execute("SELECT * FROM control.service_tokens WHERE id=%s FOR UPDATE", (token_id,))
        row = cur.fetchone()
        if not row:
            raise NotFoundError("token not found")
        return row

    def rotate_token(self, token_id, *, expires_in_seconds=None):
        now = datetime.now(timezone.utc)
        with self._connect() as conn:
            try:
                with conn.cursor() as cur:
                    row = self._get_token_for_update(cur, token_id)
                    if row["revoked_at"] is not None:
                        raise ConflictError("revoked token cannot be rotated")
                    if expires_in_seconds is not None:
                        ttl = validate_ttl(expires_in_seconds)
                        expires_at = now + timedelta(seconds=ttl)
                    else:
                        expires_at = row["expires_at"]
                    secret = secrets.token_urlsafe(32)
                    raw_token = f"{control_policy.TOKEN_PREFIX}{token_id}_{secret}"
                    prefix = f"{control_policy.TOKEN_PREFIX}{token_id}_{secret[:4]}"
                    cur.execute(
                        """UPDATE control.service_tokens
                           SET token_hash=%s, token_prefix=%s, rotated_at=%s, rotated_from=%s, expires_at=%s
                           WHERE id=%s RETURNING *""",
                        (
                            control_policy.hash_service_token(raw_token),
                            prefix,
                            now,
                            row["token_prefix"],
                            expires_at,
                            token_id,
                        ),
                    )
                    updated = cur.fetchone()
                    cur.execute(
                        """UPDATE public.user_sessions
                           SET expires_at=%s
                           WHERE id=%s AND revoked_at IS NULL""",
                        (expires_at, row["upstream_jti"]),
                    )
                conn.commit()
            except (NotFoundError, ConflictError):
                conn.rollback()
                raise
            except Exception as exc:
                conn.rollback()
                raise StoreError(f"could not rotate token: {type(exc).__name__}") from exc
        public = _token_public(updated)
        public["token"] = raw_token
        return public

    def revoke_token(self, token_id):
        now = datetime.now(timezone.utc)
        with self._connect() as conn:
            try:
                with conn.cursor() as cur:
                    row = self._get_token_for_update(cur, token_id)
                    if row["revoked_at"] is None:
                        cur.execute(
                            "UPDATE control.service_tokens SET revoked_at=%s WHERE id=%s RETURNING *",
                            (now, token_id),
                        )
                        row = cur.fetchone()
                        cur.execute(
                            """UPDATE public.user_sessions
                               SET revoked_at=COALESCE(revoked_at, %s)
                               WHERE user_id=(SELECT id FROM public.users WHERE username=%s)
                                 AND revoked_at IS NULL""",
                            (now, row["upstream_username"]),
                        )
                        cur.execute(
                            """UPDATE public.users
                               SET disabled_at=COALESCE(disabled_at, %s), updated_at=now()
                               WHERE username=%s""",
                            (now, row["upstream_username"]),
                        )
                conn.commit()
            except (NotFoundError, ConflictError):
                conn.rollback()
                raise
            except Exception as exc:
                conn.rollback()
                raise StoreError(f"could not revoke token: {type(exc).__name__}") from exc
        return _token_public(row)

    def authenticate_service_token(self, raw_token: str):
        parsed = control_policy.parse_service_token(raw_token)
        if parsed is None:
            raise TokenAuthError("invalid_token")
        token_id, _ = parsed
        token_hash = control_policy.hash_service_token(raw_token)
        now = datetime.now(timezone.utc)
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM control.service_tokens WHERE id=%s", (token_id,))
                row = cur.fetchone()
                if not row:
                    raise TokenAuthError("invalid_token")
                if not hmac.compare_digest(row["token_hash"], token_hash):
                    raise TokenAuthError("invalid_token")
                if row["revoked_at"] is not None:
                    raise TokenAuthError(
                        "revoked_token",
                        token_id=row["id"],
                        token_name=row["name"],
                        role=row["role"],
                    )
                if row["expires_at"] <= now:
                    raise TokenAuthError(
                        "expired_token",
                        token_id=row["id"],
                        token_name=row["name"],
                        role=row["role"],
                    )
                cur.execute(
                    "UPDATE control.service_tokens SET last_used_at=%s WHERE id=%s RETURNING *",
                    (now, token_id),
                )
                updated = cur.fetchone()
            conn.commit()
        return updated

    def get_password_version(self, conn=None):
        if conn is not None:
            with conn.cursor() as cur:
                cur.execute("SELECT value FROM public.settings WHERE key='auth.password_version'")
                row = cur.fetchone()
                raw = row["value"] if row else ""
                try:
                    return int(raw) if raw not in (None, "") else 0
                except (TypeError, ValueError):
                    return 0
        with self._connect() as own:
            return self.get_password_version(own)

    def mint_panel_jwt(self, token_row: dict) -> str:
        try:
            key = self.jwt_key_path.read_text(encoding="utf-8").strip().encode("utf-8")
        except OSError as exc:
            raise StoreError("panel jwt key unavailable") from exc
        if len(key) < 32:
            raise StoreError("panel jwt key is invalid")
        version = self.get_password_version()
        now = int(time.time())
        expires_at = token_row["expires_at"]
        if isinstance(expires_at, str):
            expires_at = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
        exp = int(expires_at.timestamp())
        if exp <= now:
            raise TokenAuthError("expired_token", token_id=token_row["id"], token_name=token_row["name"], role=token_row["role"])
        claims = {
            "iss": "artex",
            "aud": ["artex-api"],
            "sub": token_row["upstream_username"],
            "jti": token_row["upstream_jti"],
            "pwd": version,
            "iat": now,
            "exp": exp,
        }
        header = {"alg": "HS256", "typ": "JWT"}
        segments = [
            _b64url(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")),
            _b64url(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8")),
        ]
        signing_input = ".".join(segments).encode("ascii")
        signature = hmac.new(key, signing_input, hashlib.sha256).digest()
        return ".".join(segments) + "." + _b64url(signature)
