import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_VERSION = "artex.audit/v1"
HASH_DOMAIN = b"artex.audit/v1\n"
GENESIS_HASH = "0" * 64
EGRESS_EVENT = "egress_decision"
APPROVAL_EVENT = "approval_decision"
CONTROL_DECISION_EVENT = "control_plane_decision"
AUTH_EVENT = "auth_event"
TOKEN_EVENT = "token_event"
BUDGET_EVENT = "budget_event"
CONTROL_EVENT_TYPES = (CONTROL_DECISION_EVENT, AUTH_EVENT, TOKEN_EVENT)
EVENT_TYPES = (EGRESS_EVENT, APPROVAL_EVENT, BUDGET_EVENT) + CONTROL_EVENT_TYPES
BUDGET_DIMENSIONS = ("tokens", "cost_micros", "turns", "requests", "wall_clock_seconds")
DECISIONS = ("allow", "deny", "error")
PRINCIPAL_TYPES = ("user", "service", "system", "anonymous")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_SEQ = 2**63 - 1
MAX_TEXT = 512

ALLOWED_FIELDS = frozenset(
    {
        "schema_version",
        "event_type",
        "seq",
        "ts",
        "ledger_id",
        "task_id",
        "run_id",
        "actor",
        "tool",
        "approval_id",
        "prev_hash",
        "event_hash",
        "policy_digest",
        "decision",
        "host",
        "port",
        "resolved_ip",
        "protocol",
        "bytes",
        "method",
        "path",
        "reason",
        "client_ip",
        "principal_type",
        "principal",
        "token_id",
        "role",
        "permission",
        "action",
        "resource",
        "http_status",
        "action_hash",
        "budget_scope",
        "budget_dimension",
        "budget_threshold",
        "budget_used",
        "budget_limit",
        "budget_unit",
        "budget_cycle",
    }
)
REQUIRED_FIELDS = (
    "schema_version",
    "event_type",
    "seq",
    "ts",
    "ledger_id",
    "task_id",
    "run_id",
    "actor",
    "tool",
    "approval_id",
    "prev_hash",
    "event_hash",
    "policy_digest",
    "decision",
    "host",
    "port",
    "resolved_ip",
    "protocol",
    "bytes",
    "reason",
)
EXPORT_FIELDS = (
    "schema_version",
    "event_type",
    "seq",
    "ts",
    "ledger_id",
    "task_id",
    "run_id",
    "actor",
    "tool",
    "approval_id",
    "prev_hash",
    "event_hash",
    "policy_digest",
    "decision",
    "host",
    "port",
    "resolved_ip",
    "protocol",
    "bytes",
    "method",
    "path",
    "reason",
    "client_ip",
    "principal_type",
    "principal",
    "token_id",
    "role",
    "permission",
    "action",
    "resource",
    "http_status",
    "action_hash",
    "budget_scope",
    "budget_dimension",
    "budget_threshold",
    "budget_used",
    "budget_limit",
    "budget_unit",
    "budget_cycle",
)
ANCHOR_FIELDS = frozenset({"schema_version", "seq", "event_hash", "task_id", "ledger_id"})


class AuditLedgerError(Exception):
    pass


class AuditLedgerWriteError(AuditLedgerError):
    pass


class AuditLedgerCorruptError(AuditLedgerError):
    pass


@dataclass
class VerifyResult:
    ok: bool
    ledger_path: str
    events: int = 0
    last_seq: int = 0
    last_hash: str = GENESIS_HASH
    anchor_used: bool = False
    anchor_path: str = ""
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "ledger_path": self.ledger_path,
            "events": self.events,
            "last_seq": self.last_seq,
            "last_hash": self.last_hash,
            "anchor_used": self.anchor_used,
            "anchor_path": self.anchor_path,
            "errors": list(self.errors),
        }


def clean_text(value, max_length: int = MAX_TEXT) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        value = str(value)
    cleaned = "".join(ch if ch == "\t" or ord(ch) >= 32 else " " for ch in value)
    cleaned = cleaned.strip()
    if len(cleaned) > max_length:
        cleaned = cleaned[:max_length]
    return cleaned


def clean_optional_text(value, max_length: int = MAX_TEXT):
    if value is None:
        return None
    cleaned = clean_text(value, max_length)
    return cleaned or None


def sanitize_path(value, max_length: int = MAX_TEXT) -> str:
    if value is None:
        return ""
    text = str(value)
    text = text.split("#", 1)[0].split("?", 1)[0]
    return clean_text(text, max_length)


def format_timestamp(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _parse_timestamp(value: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise ValueError("timestamp must be UTC ISO-8601 with Z suffix")
    parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    if parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise ValueError("timestamp is not UTC")
    return parsed.astimezone(timezone.utc)


def canonical_json(value) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def canonical_bytes(value) -> bytes:
    return canonical_json(value).encode("utf-8")


def compute_event_hash(prev_hash: str, event: dict) -> str:
    if not isinstance(prev_hash, str) or not HEX64_RE.match(prev_hash):
        raise AuditLedgerError("invalid previous hash")
    body = {key: value for key, value in event.items() if key != "event_hash"}
    digest = hashlib.sha256()
    digest.update(HASH_DOMAIN)
    digest.update(prev_hash.encode("ascii"))
    digest.update(b"\n")
    digest.update(canonical_bytes(body))
    return digest.hexdigest()


def default_anchor_path(ledger_path: str) -> str:
    path = Path(ledger_path)
    if path.suffix:
        return str(path.with_suffix(".head"))
    return f"{path}.head"


def validate_event(event, *, expected_seq=None, prev_hash=None) -> list[str]:
    errors: list[str] = []
    if not isinstance(event, dict):
        return ["event must be a JSON object"]
    unknown = sorted(set(event) - ALLOWED_FIELDS)
    if unknown:
        errors.append(f"unknown field(s): {', '.join(unknown)}")
    missing = [key for key in REQUIRED_FIELDS if key not in event]
    if missing:
        errors.append(f"missing required field(s): {', '.join(missing)}")
        return errors
    if event.get("schema_version") != SCHEMA_VERSION:
        errors.append("unsupported schema_version")
    event_type = event.get("event_type")
    if event_type not in EVENT_TYPES:
        errors.append("invalid event_type")
    seq = event.get("seq")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1 or seq > MAX_SEQ:
        errors.append("seq must be a positive integer")
    elif expected_seq is not None and seq != expected_seq:
        errors.append(f"seq mismatch: expected {expected_seq}, got {seq}")
    try:
        _parse_timestamp(event.get("ts"))
    except (TypeError, ValueError) as exc:
        errors.append(f"invalid ts: {exc}")
    for field_name in ("ledger_id", "task_id"):
        value = event.get(field_name)
        if not isinstance(value, str) or not value or len(value) > 255:
            errors.append(f"{field_name} must be a non-empty string")
    action_hash = event.get("action_hash")
    if action_hash is not None:
        if not isinstance(action_hash, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", action_hash):
            errors.append("action_hash must be sha256:<64 hex>")
    for field_name in ("run_id", "actor", "tool", "approval_id"):
        value = event.get(field_name)
        if value is not None and (not isinstance(value, str) or len(value) > 255):
            errors.append(f"{field_name} must be null or a string")
    if event_type == APPROVAL_EVENT:
        approval_id = event.get("approval_id")
        if not isinstance(approval_id, str) or not approval_id:
            errors.append("approval_decision requires approval_id")
    for field_name, limit in (
        ("principal_type", 32),
        ("principal", 255),
        ("token_id", 255),
        ("role", 32),
        ("permission", 64),
        ("action", 64),
        ("resource", 1024),
    ):
        if field_name in event:
            value = event.get(field_name)
            if value is not None and (not isinstance(value, str) or len(value) > limit):
                errors.append(f"{field_name} must be null or a string")
    if "http_status" in event:
        http_status = event.get("http_status")
        if http_status is not None and (
            isinstance(http_status, bool)
            or not isinstance(http_status, int)
            or not (0 <= http_status <= 599)
        ):
            errors.append("http_status must be an integer between 0 and 599")
    for field_name, limit in (
        ("budget_scope", 255),
        ("budget_dimension", 64),
        ("budget_unit", 32),
    ):
        if field_name in event:
            value = event.get(field_name)
            if value is not None and (not isinstance(value, str) or len(value) > limit):
                errors.append(f"{field_name} must be null or a string")
    for field_name, minimum, maximum in (
        ("budget_threshold", 0, 100),
        ("budget_used", 0, None),
        ("budget_limit", 0, None),
        ("budget_cycle", 1, None),
    ):
        if field_name in event:
            value = event.get(field_name)
            if value is not None and (
                isinstance(value, bool)
                or not isinstance(value, int)
                or value < minimum
                or (maximum is not None and value > maximum)
            ):
                errors.append(f"{field_name} is invalid")
    if event_type == BUDGET_EVENT:
        for field_name in ("budget_scope", "budget_dimension", "action"):
            value = event.get(field_name)
            if not isinstance(value, str) or not value:
                errors.append(f"budget event requires {field_name}")
        if event.get("budget_dimension") not in BUDGET_DIMENSIONS:
            errors.append("budget event has invalid budget_dimension")
    if event_type in CONTROL_EVENT_TYPES:
        if event.get("principal_type") not in PRINCIPAL_TYPES:
            errors.append("control event requires valid principal_type")
        for field_name in ("principal", "action", "resource"):
            value = event.get(field_name)
            if not isinstance(value, str) or not value:
                errors.append(f"control event requires {field_name}")
        http_status = event.get("http_status")
        if isinstance(http_status, bool) or not isinstance(http_status, int) or not (0 <= http_status <= 599):
            errors.append("control event requires http_status")
    decision = event.get("decision")
    if decision not in DECISIONS:
        errors.append("invalid decision")
    policy_digest = event.get("policy_digest")
    if not isinstance(policy_digest, str) or len(policy_digest) > 255:
        errors.append("policy_digest must be a string")
    host = event.get("host")
    if not isinstance(host, str) or len(host) > 255:
        errors.append("host must be a string")
    port = event.get("port")
    if isinstance(port, bool) or not isinstance(port, int) or not (0 <= port <= 65535):
        errors.append("port must be an integer between 0 and 65535")
    resolved_ip = event.get("resolved_ip")
    if not isinstance(resolved_ip, str) or len(resolved_ip) > 255:
        errors.append("resolved_ip must be a string")
    protocol = event.get("protocol")
    if not isinstance(protocol, str) or len(protocol) > 32:
        errors.append("protocol must be a string")
    byte_count = event.get("bytes")
    if isinstance(byte_count, bool) or not isinstance(byte_count, int) or byte_count < 0:
        errors.append("bytes must be a non-negative integer")
    reason = event.get("reason")
    if not isinstance(reason, str) or len(reason) > 512:
        errors.append("reason must be a string")
    for field_name, limit in (("method", 32), ("path", 1024), ("client_ip", 128)):
        if field_name in event:
            value = event.get(field_name)
            if not isinstance(value, str) or len(value) > limit:
                errors.append(f"{field_name} must be a string")
    event_prev = event.get("prev_hash")
    if not isinstance(event_prev, str) or not HEX64_RE.match(event_prev):
        errors.append("invalid prev_hash")
    elif prev_hash is not None and event_prev != prev_hash:
        errors.append("prev_hash does not match previous event")
    event_hash = event.get("event_hash")
    if not isinstance(event_hash, str) or not HEX64_RE.match(event_hash):
        errors.append("invalid event_hash")
    elif isinstance(event_prev, str) and HEX64_RE.match(event_prev):
        try:
            expected = compute_event_hash(event_prev, event)
            if event_hash != expected:
                errors.append("event_hash mismatch")
        except (AuditLedgerError, TypeError, ValueError) as exc:
            errors.append(f"cannot compute event_hash: {exc}")
    return errors


def parse_expected_head(value) -> tuple[int | None, str]:
    if value is None:
        return None, ""
    if isinstance(value, dict):
        seq = value.get("seq")
        digest = value.get("event_hash") or value.get("hash") or ""
    elif isinstance(value, (tuple, list)) and len(value) == 2:
        seq, digest = value
    elif isinstance(value, str):
        text = value.strip()
        if ":" in text:
            seq_text, digest = text.split(":", 1)
            seq = int(seq_text)
        else:
            seq, digest = None, text
    else:
        raise ValueError("expected head must be 'seq:hash', a hash, or a mapping")
    if seq is not None and (isinstance(seq, bool) or not isinstance(seq, int) or seq < 0 or seq > MAX_SEQ):
        raise ValueError("expected head seq is invalid")
    if not isinstance(digest, str) or not HEX64_RE.match(digest):
        raise ValueError("expected head hash must be 64 lowercase hex characters")
    return seq, digest


def read_anchor(anchor_path: str) -> dict:
    path = Path(anchor_path)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise AuditLedgerCorruptError(f"anchor unavailable: {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise AuditLedgerCorruptError(f"anchor is not valid JSON: {path}") from exc
    if not isinstance(raw, dict):
        raise AuditLedgerCorruptError("anchor must be a JSON object")
    unknown = sorted(set(raw) - ANCHOR_FIELDS)
    if unknown:
        raise AuditLedgerCorruptError(f"anchor has unknown field(s): {', '.join(unknown)}")
    if "schema_version" in raw and raw["schema_version"] != SCHEMA_VERSION:
        raise AuditLedgerCorruptError("anchor has unsupported schema_version")
    seq = raw.get("seq")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1 or seq > MAX_SEQ:
        raise AuditLedgerCorruptError("anchor seq is invalid")
    event_hash = raw.get("event_hash")
    if not isinstance(event_hash, str) or not HEX64_RE.match(event_hash):
        raise AuditLedgerCorruptError("anchor event_hash is invalid")
    for field_name in ("task_id", "ledger_id"):
        if field_name in raw and (not isinstance(raw[field_name], str) or not raw[field_name]):
            raise AuditLedgerCorruptError(f"anchor {field_name} is invalid")
    return raw


def write_anchor_atomic(anchor_path: str, anchor: dict) -> None:
    path = Path(anchor_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = canonical_json(anchor) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".anchor.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fchmod(handle.fileno(), 0o644)
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
        try:
            dir_fd = os.open(str(path.parent), os.O_RDONLY)
        except OSError:
            dir_fd = None
        if dir_fd is not None:
            try:
                try:
                    os.fsync(dir_fd)
                except OSError:
                    pass
            finally:
                os.close(dir_fd)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _resolve_anchor_path(ledger_path: str, anchor_path: str | None, require_anchor: bool) -> Path | None:
    if anchor_path is not None:
        return Path(anchor_path)
    default = Path(default_anchor_path(ledger_path))
    if default.exists() or require_anchor:
        return default
    return None


def verify_ledger(
    ledger_path: str,
    *,
    anchor_path: str | None = None,
    expected_head=None,
    require_anchor: bool = False,
) -> VerifyResult:
    path = Path(ledger_path)
    result = VerifyResult(ok=False, ledger_path=str(path))
    if not path.exists():
        result.errors.append(f"ledger file not found: {path}")
        return result
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        result.errors.append(f"cannot read ledger: {exc}")
        return result
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        result.errors.append(f"ledger is not valid UTF-8: {exc}")
        return result
    lines = text.splitlines()
    prev = GENESIS_HASH
    expected_seq = 1
    hashes: dict[int, str] = {}
    event_count = 0
    last_seq = 0
    last_hash = GENESIS_HASH
    for index, raw_line in enumerate(lines, 1):
        if not raw_line.strip():
            result.errors.append(f"line {index}: blank line")
            continue
        try:
            event = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            result.errors.append(f"line {index}: invalid JSON: {exc.msg}")
            continue
        line_errors = validate_event(event, expected_seq=expected_seq, prev_hash=prev)
        for message in line_errors:
            result.errors.append(f"line {index}: {message}")
        if isinstance(event, dict):
            seq = event.get("seq")
            event_hash = event.get("event_hash")
            if isinstance(seq, int) and not isinstance(seq, bool) and seq > 0:
                if isinstance(event_hash, str) and HEX64_RE.match(event_hash):
                    hashes[seq] = event_hash
                expected_seq = seq + 1
                last_seq = seq
            else:
                expected_seq += 1
            if isinstance(event_hash, str) and HEX64_RE.match(event_hash):
                prev = event_hash
                last_hash = event_hash
            elif isinstance(event.get("prev_hash"), str):
                prev = event["prev_hash"]
            event_count += 1
        else:
            expected_seq += 1
            event_count += 1
    result.events = event_count
    result.last_seq = last_seq
    result.last_hash = last_hash
    resolved_anchor = _resolve_anchor_path(str(path), anchor_path, require_anchor)
    if resolved_anchor is not None:
        result.anchor_path = str(resolved_anchor)
        if not resolved_anchor.exists():
            result.errors.append(f"anchor file not found: {resolved_anchor}")
        else:
            try:
                anchor = read_anchor(str(resolved_anchor))
            except AuditLedgerCorruptError as exc:
                result.errors.append(str(exc))
            else:
                result.anchor_used = True
                anchor_seq = anchor["seq"]
                anchor_hash = anchor["event_hash"]
                if anchor_seq > last_seq:
                    result.errors.append(
                        f"anchor seq {anchor_seq} is ahead of ledger seq {last_seq} (truncation or missing events)"
                    )
                elif hashes.get(anchor_seq) != anchor_hash:
                    result.errors.append(
                        f"anchor seq {anchor_seq} hash does not match ledger event"
                    )
    if expected_head is not None:
        try:
            expected_seq_value, expected_hash = parse_expected_head(expected_head)
        except ValueError as exc:
            result.errors.append(str(exc))
        else:
            if expected_seq_value is not None and last_seq != expected_seq_value:
                result.errors.append(
                    f"expected head seq {expected_seq_value}, got {last_seq}"
                )
            if last_hash != expected_hash:
                result.errors.append("expected head hash does not match ledger tail")
    result.ok = not result.errors
    return result


def _build_anchor(event: dict) -> dict:
    anchor = {
        "schema_version": SCHEMA_VERSION,
        "seq": event["seq"],
        "event_hash": event["event_hash"],
        "task_id": event.get("task_id", ""),
        "ledger_id": event.get("ledger_id", ""),
    }
    return anchor


class AuditLedger:
    def __init__(
        self,
        path: str,
        task_id: str,
        *,
        anchor_path: str | None = None,
        ledger_id: str | None = None,
        run_id: str | None = None,
        actor: str | None = None,
        tool: str | None = None,
        approval_id: str | None = None,
        now_fn=None,
    ):
        self.path = Path(path)
        self.anchor_path = Path(anchor_path) if anchor_path else Path(default_anchor_path(path))
        self.task_id = clean_text(task_id, 255) or "unknown"
        self.ledger_id = clean_text(ledger_id, 255) or self.task_id
        self.run_id = clean_optional_text(run_id, 255)
        self.actor = clean_optional_text(actor, 255)
        self.tool = clean_optional_text(tool, 255)
        self.approval_id = clean_optional_text(approval_id, 255)
        self._now_fn = now_fn or (lambda: datetime.now(timezone.utc))
        self._lock = threading.Lock()
        self._file = None
        self._seq = 0
        self._head_hash = GENESIS_HASH
        self.healthy = False
        self._open()

    def _open(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.anchor_path.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise AuditLedgerWriteError(f"audit directory unavailable: {exc}") from exc
        if self.path.exists():
            anchor_arg = str(self.anchor_path) if self.anchor_path.exists() else None
            verification = verify_ledger(
                str(self.path),
                anchor_path=anchor_arg,
                require_anchor=anchor_arg is not None,
            )
            if not verification.ok:
                raise AuditLedgerCorruptError(
                    "existing ledger failed verification: " + "; ".join(verification.errors[:5])
                )
            self._seq = verification.last_seq
            self._head_hash = verification.last_hash
            if verification.events > 0:
                anchor = {
                    "schema_version": SCHEMA_VERSION,
                    "seq": verification.last_seq,
                    "event_hash": verification.last_hash,
                    "task_id": self.task_id,
                    "ledger_id": self.ledger_id,
                }
                try:
                    write_anchor_atomic(str(self.anchor_path), anchor)
                except OSError as exc:
                    raise AuditLedgerWriteError(f"anchor unavailable: {exc}") from exc
        elif self.anchor_path.exists():
            raise AuditLedgerCorruptError("anchor exists but ledger file is missing")
        try:
            self._file = open(self.path, "a", encoding="utf-8")
        except OSError as exc:
            raise AuditLedgerWriteError(f"audit ledger unavailable: {self.path}: {exc}") from exc
        self.healthy = True

    @property
    def seq(self) -> int:
        return self._seq

    @property
    def head_hash(self) -> str:
        return self._head_hash

    def append_event(self, event_type: str, fields: dict) -> dict:
        if event_type not in EVENT_TYPES:
            raise AuditLedgerError(f"unsupported event_type: {event_type}")
        payload = {key: value for key, value in fields.items() if key not in {
            "schema_version",
            "event_type",
            "seq",
            "ts",
            "ledger_id",
            "task_id",
            "prev_hash",
            "event_hash",
        }}
        with self._lock:
            if not self.healthy or self._file is None:
                raise AuditLedgerWriteError("audit ledger is not writable")
            seq = self._seq + 1
            event = {
                "schema_version": SCHEMA_VERSION,
                "event_type": event_type,
                "seq": seq,
                "ts": format_timestamp(self._now_fn()),
                "ledger_id": self.ledger_id,
                "task_id": self.task_id,
                "run_id": clean_optional_text(payload.pop("run_id", self.run_id), 255),
                "actor": clean_optional_text(payload.pop("actor", self.actor), 255),
                "tool": clean_optional_text(payload.pop("tool", self.tool), 255),
                "approval_id": clean_optional_text(payload.pop("approval_id", self.approval_id), 255),
                "prev_hash": self._head_hash,
            }
            event.update(payload)
            event_hash = compute_event_hash(self._head_hash, event)
            event["event_hash"] = event_hash
            errors = validate_event(event, expected_seq=seq, prev_hash=self._head_hash)
            if errors:
                raise AuditLedgerError("invalid audit event: " + "; ".join(errors))
            line = canonical_json(event)
            try:
                self._file.write(line + "\n")
                self._file.flush()
                os.fsync(self._file.fileno())
                write_anchor_atomic(str(self.anchor_path), _build_anchor(event))
            except OSError as exc:
                self.healthy = False
                raise AuditLedgerWriteError(f"failed to append audit event: {exc}") from exc
            self._seq = seq
            self._head_hash = event_hash
            try:
                print(line, flush=True)
            except OSError:
                pass
            return event

    def log(
        self,
        *,
        host: str = "",
        port: int = 0,
        resolved_ip: str = "",
        protocol: str = "",
        decision: str,
        byte_count: int = 0,
        method: str = "",
        path: str = "",
        reason: str = "",
        policy_digest: str = "",
        client_ip: str = "",
        run_id: str | None = None,
        actor: str | None = None,
        tool: str | None = None,
        approval_id: str | None = None,
        action_hash: str | None = None,
    ) -> dict:
        fields = {
            "host": clean_text(host, 255),
            "port": int(port),
            "resolved_ip": clean_text(resolved_ip, 255),
            "protocol": clean_text(protocol, 32),
            "decision": clean_text(decision, 32),
            "bytes": int(byte_count),
            "reason": clean_text(reason, 512),
            "policy_digest": clean_text(policy_digest, 255),
        }
        if method:
            fields["method"] = clean_text(method, 32).upper()
        if path:
            fields["path"] = sanitize_path(path, 1024)
        if client_ip:
            fields["client_ip"] = clean_text(client_ip, 128)
        if run_id is not None:
            fields["run_id"] = clean_optional_text(run_id, 255)
        if actor is not None:
            fields["actor"] = clean_optional_text(actor, 255)
        if tool is not None:
            fields["tool"] = clean_optional_text(tool, 255)
        if approval_id is not None:
            fields["approval_id"] = clean_optional_text(approval_id, 255)
        if action_hash is not None:
            fields["action_hash"] = clean_optional_text(action_hash, 128)
        return self.append_event(EGRESS_EVENT, fields)

    def log_approval(
        self,
        *,
        approval_id: str,
        decision: str,
        reason: str = "",
        policy_digest: str = "",
        run_id: str | None = None,
        actor: str | None = None,
        tool: str | None = None,
        action_hash: str | None = None,
    ) -> dict:
        fields = {
            "host": "",
            "port": 0,
            "resolved_ip": "",
            "protocol": "approval",
            "decision": clean_text(decision, 32),
            "bytes": 0,
            "reason": clean_text(reason, 512),
            "policy_digest": clean_text(policy_digest, 255),
            "approval_id": clean_optional_text(approval_id, 255),
        }
        if decision != "error" and not fields["approval_id"]:
            raise AuditLedgerError("approval event requires approval_id")
        if run_id is not None:
            fields["run_id"] = clean_optional_text(run_id, 255)
        if actor is not None:
            fields["actor"] = clean_optional_text(actor, 255)
        if tool is not None:
            fields["tool"] = clean_optional_text(tool, 255)
        if action_hash is not None:
            fields["action_hash"] = clean_optional_text(action_hash, 128)
        return self.append_event(APPROVAL_EVENT, fields)

    def log_budget(
        self,
        *,
        scope: str,
        dimension: str,
        action: str,
        decision: str = "allow",
        reason: str = "",
        threshold: int = 0,
        used: int = 0,
        limit: int = 0,
        unit: str = "",
        cycle: int = 1,
        actor: str | None = None,
    ) -> dict:
        if dimension not in BUDGET_DIMENSIONS:
            raise AuditLedgerError(f"unsupported budget dimension: {dimension}")
        fields = {
            "host": "",
            "port": 0,
            "resolved_ip": "",
            "protocol": "budget",
            "decision": clean_text(decision, 32),
            "bytes": 0,
            "reason": clean_text(reason, 512),
            "policy_digest": "",
            "action": clean_text(action, 64),
            "resource": clean_text(scope, 1024),
            "budget_scope": clean_text(scope, 255),
            "budget_dimension": clean_text(dimension, 64),
            "budget_threshold": max(0, min(int(threshold), 100)),
            "budget_used": max(0, int(used)),
            "budget_limit": max(0, int(limit)),
            "budget_unit": clean_text(unit, 32),
            "budget_cycle": max(1, int(cycle)),
        }
        if actor is not None:
            fields["actor"] = clean_optional_text(actor, 255)
        return self.append_event(BUDGET_EVENT, fields)

    def log_control(
        self,
        *,
        event_type: str = CONTROL_DECISION_EVENT,
        principal_type: str,
        principal: str,
        action: str,
        resource: str,
        http_status: int,
        decision: str,
        reason: str = "",
        role: str | None = None,
        token_id: str | None = None,
        permission: str = "",
        approval_id: str | None = None,
        action_hash: str | None = None,
        run_id: str | None = None,
        actor: str | None = None,
        tool: str | None = None,
    ) -> dict:
        if event_type not in CONTROL_EVENT_TYPES:
            raise AuditLedgerError(f"unsupported control event_type: {event_type}")
        resource_clean = clean_text(str(resource).split("#", 1)[0].split("?", 1)[0], 1024)
        fields = {
            "host": "",
            "port": 0,
            "resolved_ip": "",
            "protocol": "control",
            "decision": clean_text(decision, 32),
            "bytes": 0,
            "reason": clean_text(reason, 512),
            "policy_digest": "",
            "principal_type": clean_text(principal_type, 32),
            "principal": clean_text(principal, 255),
            "role": clean_optional_text(role, 32),
            "token_id": clean_optional_text(token_id, 255),
            "permission": clean_optional_text(permission, 64),
            "action": clean_text(action, 64),
            "resource": resource_clean,
            "http_status": int(http_status),
        }
        if approval_id is not None:
            fields["approval_id"] = clean_optional_text(approval_id, 255)
        if action_hash is not None:
            fields["action_hash"] = clean_optional_text(action_hash, 128)
        if run_id is not None:
            fields["run_id"] = clean_optional_text(run_id, 255)
        if actor is not None:
            fields["actor"] = clean_optional_text(actor, 255)
        if tool is not None:
            fields["tool"] = clean_optional_text(tool, 255)
        return self.append_event(event_type, fields)

    def close(self) -> None:
        with self._lock:
            self.healthy = False
            if self._file is not None:
                try:
                    self._file.close()
                finally:
                    self._file = None


def load_events(ledger_path: str, *, verify: bool = True, anchor_path: str | None = None) -> list[dict]:
    if verify:
        result = verify_ledger(ledger_path, anchor_path=anchor_path)
        if not result.ok:
            raise AuditLedgerCorruptError("; ".join(result.errors[:10]))
    path = Path(ledger_path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise AuditLedgerError(f"cannot read ledger: {exc}") from exc
    events = []
    for index, raw_line in enumerate(text.splitlines(), 1):
        if not raw_line.strip():
            continue
        try:
            event = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            raise AuditLedgerCorruptError(f"line {index}: invalid JSON: {exc.msg}") from exc
        if not isinstance(event, dict):
            raise AuditLedgerCorruptError(f"line {index}: event must be an object")
        events.append(event)
    return events


def redact_event(event: dict) -> dict:
    if not isinstance(event, dict):
        return {}
    redacted = {}
    for field_name in EXPORT_FIELDS:
        if field_name not in event:
            continue
        value = event[field_name]
        if field_name == "path":
            redacted[field_name] = sanitize_path(value, 1024)
        elif isinstance(value, str):
            redacted[field_name] = clean_text(value, 1024 if field_name == "reason" else 512)
        elif isinstance(value, (int, type(None))) and not isinstance(value, bool):
            redacted[field_name] = value
        else:
            redacted[field_name] = clean_text(str(value), 512)
    return redacted


def query_events(
    ledger_path: str,
    *,
    task_id: str | None = None,
    decision: str | None = None,
    host: str | None = None,
    since: str | None = None,
    until: str | None = None,
    after_seq: int | None = None,
    principal: str | None = None,
    token_id: str | None = None,
    role: str | None = None,
    event_type: str | None = None,
    action: str | None = None,
    permission: str | None = None,
    verify: bool = True,
    anchor_path: str | None = None,
    redact: bool = True,
) -> list[dict]:
    events = load_events(ledger_path, verify=verify, anchor_path=anchor_path)
    since_dt = _parse_timestamp(since) if since else None
    until_dt = _parse_timestamp(until) if until else None
    selected = []
    for event in events:
        if task_id and event.get("task_id") != task_id:
            continue
        if decision and event.get("decision") != decision:
            continue
        if host and event.get("host") != host:
            continue
        if principal and event.get("principal") != principal:
            continue
        if token_id and event.get("token_id") != token_id:
            continue
        if role and event.get("role") != role:
            continue
        if event_type and event.get("event_type") != event_type:
            continue
        if action and event.get("action") != action:
            continue
        if permission and event.get("permission") != permission:
            continue
        seq = event.get("seq")
        if after_seq is not None and (not isinstance(seq, int) or seq <= after_seq):
            continue
        try:
            event_dt = _parse_timestamp(event.get("ts"))
        except (TypeError, ValueError):
            if since_dt or until_dt:
                continue
            event_dt = None
        if since_dt is not None and (event_dt is None or event_dt < since_dt):
            continue
        if until_dt is not None and (event_dt is None or event_dt > until_dt):
            continue
        selected.append(redact_event(event) if redact else event)
    return selected


def export_events(
    ledger_path: str,
    *,
    output: str | None = None,
    fmt: str = "jsonl",
    filters: dict | None = None,
    verify: bool = True,
    anchor_path: str | None = None,
) -> str:
    events = query_events(
        ledger_path,
        verify=verify,
        anchor_path=anchor_path,
        redact=True,
        **(filters or {}),
    )
    if fmt == "json":
        payload = json.dumps(events, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    elif fmt == "jsonl":
        payload = "".join(canonical_json(event) + "\n" for event in events)
    elif fmt == "ocsf":
        from gateway import export_formats
        payload = export_formats.render_ocsf_jsonl(events, source="ledger")
    else:
        raise AuditLedgerError(f"unsupported export format: {fmt}")
    if output:
        try:
            Path(output).write_text(payload, encoding="utf-8")
        except OSError as exc:
            raise AuditLedgerWriteError(f"cannot write export: {exc}") from exc
    return payload


def _add_filter_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--task-id")
    parser.add_argument("--decision")
    parser.add_argument("--host")
    parser.add_argument("--principal")
    parser.add_argument("--token-id")
    parser.add_argument("--role")
    parser.add_argument("--event-type")
    parser.add_argument("--action")
    parser.add_argument("--permission")
    parser.add_argument("--since", help="UTC ISO-8601 timestamp (e.g. 2026-12-22T12:00:00Z)")
    parser.add_argument("--until", help="UTC ISO-8601 timestamp")
    parser.add_argument("--after-seq", type=int)
    parser.add_argument("--anchor", help="anchor/head file path (defaults to sibling .head if present)")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m gateway.audit_ledger", description="Tamper-evident ARTEX audit ledger tools")
    subparsers = parser.add_subparsers(dest="command", required=True)
    verify_parser = subparsers.add_parser("verify", help="verify ledger hash chain, anchor and optional expected head")
    verify_parser.add_argument("ledger")
    verify_parser.add_argument("--anchor")
    verify_parser.add_argument("--expected-head", help="SEQ:HASH or HASH expected at ledger tail")
    verify_parser.add_argument("--require-anchor", action="store_true")
    verify_parser.add_argument("--json", action="store_true")
    query_parser = subparsers.add_parser("query", help="query verified ledger events")
    query_parser.add_argument("ledger")
    _add_filter_arguments(query_parser)
    query_parser.add_argument("--format", choices=("json", "jsonl"), default="jsonl")
    query_parser.add_argument("--no-verify", action="store_true")
    export_parser = subparsers.add_parser("export", help="export redacted verified ledger events")
    export_parser.add_argument("ledger")
    _add_filter_arguments(export_parser)
    export_parser.add_argument("--format", choices=("json", "jsonl", "ocsf"), default="jsonl")
    export_parser.add_argument("--output")
    export_parser.add_argument("--no-verify", action="store_true")
    args = parser.parse_args(argv)

    if args.command == "verify":
        result = verify_ledger(
            args.ledger,
            anchor_path=args.anchor,
            expected_head=args.expected_head,
            require_anchor=args.require_anchor,
        )
        if args.json:
            print(json.dumps(result.to_dict(), ensure_ascii=False, sort_keys=True, indent=2))
        elif result.ok:
            anchor_note = result.anchor_path if result.anchor_used else "none"
            print(
                f"OK events={result.events} last_seq={result.last_seq} "
                f"head={result.last_hash} anchor={anchor_note}"
            )
        else:
            print(
                f"FAIL errors={len(result.errors)} events={result.events} "
                f"last_seq={result.last_seq}",
                file=sys.stderr,
            )
            for message in result.errors:
                print(f"- {message}", file=sys.stderr)
        return 0 if result.ok else 1

    filters = {
        "task_id": args.task_id,
        "decision": args.decision,
        "host": args.host,
        "since": args.since,
        "until": args.until,
        "after_seq": args.after_seq,
        "principal": args.principal,
        "token_id": args.token_id,
        "role": args.role,
        "event_type": args.event_type,
        "action": args.action,
        "permission": args.permission,
    }
    try:
        if args.command == "query":
            events = query_events(
                args.ledger,
                verify=not args.no_verify,
                anchor_path=args.anchor,
                redact=True,
                **filters,
            )
            if args.format == "json":
                print(json.dumps(events, ensure_ascii=False, sort_keys=True, indent=2))
            else:
                for event in events:
                    print(canonical_json(event))
        else:
            payload = export_events(
                args.ledger,
                output=args.output,
                fmt=args.format,
                filters=filters,
                verify=not args.no_verify,
                anchor_path=args.anchor,
            )
            if not args.output:
                sys.stdout.write(payload)
    except (AuditLedgerError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
