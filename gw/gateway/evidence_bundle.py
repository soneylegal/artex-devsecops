import hashlib
import io
import json
import re
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

BUNDLE_SCHEMA = "artex.evidence-bundle/v1"
LEDGER_SCHEMA = "artex.evidence-ledger/v1"
KIND = "EvidenceBundle"
LEDGER_KIND = "EvidenceLedger"
LEDGER_HASH_DOMAIN = b"artex.evidence-ledger/v1\n"
GENESIS_HASH = "0" * 64
EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_USAGE = 2
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
PROJECT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
BUNDLE_ID_RE = re.compile(r"^bnd-[0-9a-f]{16}$")
ALLOWED_EVIDENCE_PATH_RE = re.compile(r"^evidence/(\d+)/(\d+)/(request|response)\.bin$")
MAX_TEXT = 1024

ENGINE_INFO = {
    "name": "BaaRai/ARTEX",
    "version": "v0.7.2",
    "commit": "1418228fc374b9df6bcb2fa1dded695571bf7ceb",
    "image_digest": "ghcr.io/baarai/artex:v0.7.2@sha256:0ce5e399e215a98cc071cca93f26eeb44fbcf2636aad65e6566e7b35770e3dae",
}
PINNED_IMAGES = {
    "panel": ENGINE_INFO["image_digest"],
    "runner": "ghcr.io/baarai/artex-runner:v0.7.2@sha256:8817f93d55d30b6e2d87da41e1e45be9d0063896c19af8e9676e1f4afaa60cee",
    "worker_base": "ghcr.io/baarai/artex-worker:v0.7.2@sha256:a245e0c91c412c9bfdd0f19052f7f6a212775a9ab752344a97e852eaf0dd78b8",
    "egress_base": "python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2",
    "control_base": "python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2",
    "postgres": "postgres:16-alpine@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d",
}
REQUIRED_IMAGE_NAMES = tuple(PINNED_IMAGES.keys())
EVIDENCE_ROLES = ("baseline", "proof", "verification", "supporting")
VERIFICATION_STATUSES = ("unverified", "verified", "rejected", "inconclusive")
FINDING_SEVERITIES = ("info", "low", "medium", "high", "critical")
FINDING_STATUSES = ("open", "confirmed", "fixed", "risk_accepted")

SENSITIVE_HEADER_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "x-session-token",
    }
)
SENSITIVE_HEADER_PARTS = ("authorization", "cookie", "token", "secret", "password", "api-key", "apikey", "credential")
_SECRET_KEYWORDS = (
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "apikey",
    "api-key",
    "x-api-key",
    "x-auth-token",
)
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(" + "|".join(re.escape(word) for word in _SECRET_KEYWORDS) + r")\b(\s*[:=]\s*)([^\s\"',;]+)"
)
_SECRET_JSON_RE = re.compile(
    r"(?i)([\"'](?:" + "|".join(re.escape(word) for word in _SECRET_KEYWORDS) + r")[\"']\s*:\s*[\"'])([^\"']*)([\"'])"
)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*")
_BASIC_RE = re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/=]{6,}")
_SK_KEY_RE = re.compile(r"(?i)\bsk-[A-Za-z0-9_-]{12,}\b")
_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:token|access_token|refresh_token|api_key|apikey|password|passwd|secret|key)=)([^&#\s]+)"
)
_HEADER_LINE_RE = re.compile(r"^([A-Za-z0-9!#'$%&'*+\-.^_`|~]+):(.*)$")
_HTTP_START_RE = re.compile(r"^(?:HTTP/\d(?:\.\d)?\s+\d{3}|[A-Z]+\s+\S+\s+HTTP/\d(?:\.\d)?)")
_REDACTED = "[REDACTED]"


@dataclass
class BundleLimits:
    max_archive_bytes: int = 1 << 30
    max_entries: int = 10000
    max_manifest_bytes: int = 16 << 20
    max_expanded_bytes: int = 2 << 30

    def validate(self):
        if self.max_archive_bytes <= 0 or self.max_archive_bytes > (1 << 32) - 2:
            raise ValueError("max_archive_bytes must be between 1 and 4294967294")
        if self.max_entries <= 0 or self.max_entries > 60000:
            raise ValueError("max_entries must be between 1 and 60000")
        if self.max_manifest_bytes <= 0 or self.max_expanded_bytes <= 0:
            raise ValueError("manifest/expanded limits must be positive")


@dataclass
class BundleVerifyResult:
    ok: bool
    outcome: str
    sha256: str = ""
    archive_bytes: int = 0
    pin: str = "absent"
    entries: int = 0
    bundle_id: str = ""
    task_id: str = ""
    manifest_hash: str = ""
    findings_checked: int = 0
    evidence_checked: int = 0
    errors: list = field(default_factory=list)
    refusal: str = ""

    def to_dict(self):
        return {
            "ok": self.ok,
            "outcome": self.outcome,
            "sha256": self.sha256,
            "archive_bytes": self.archive_bytes,
            "pin": self.pin,
            "entries": self.entries,
            "bundle_id": self.bundle_id,
            "task_id": self.task_id,
            "manifest_hash": self.manifest_hash,
            "findings_checked": self.findings_checked,
            "evidence_checked": self.evidence_checked,
            "errors": list(self.errors),
            "refusal": self.refusal,
        }


def canonical_json(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_digest(data: bytes) -> str:
    return "sha256:" + sha256_bytes(data)


def sha256_json(value) -> str:
    return sha256_digest(canonical_json(value).encode("utf-8"))


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _redact_line(line: str, *, http_headers: bool) -> tuple[str, bool]:
    changed = False
    if http_headers:
        match = _HEADER_LINE_RE.match(line)
        if match:
            name, value = match.group(1), match.group(2)
            lower = name.lower()
            if lower in SENSITIVE_HEADER_NAMES or any(part in lower for part in SENSITIVE_HEADER_PARTS):
                if value.strip() != _REDACTED:
                    return f"{name}: {_REDACTED}", True
                return line, False
    result = _BEARER_RE.sub("Bearer " + _REDACTED, line)
    if result != line:
        changed = True
        line = result
    result = _BASIC_RE.sub("Basic " + _REDACTED, line)
    if result != line:
        changed = True
        line = result
    result = _SK_KEY_RE.sub(_REDACTED, line)
    if result != line:
        changed = True
        line = result
    result = _QUERY_SECRET_RE.sub(lambda m: m.group(1) + _REDACTED, line)
    if result != line:
        changed = True
        line = result
    result = _SECRET_JSON_RE.sub(lambda m: m.group(1) + _REDACTED + m.group(3), line)
    if result != line:
        changed = True
        line = result
    result = _SECRET_ASSIGN_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{_REDACTED}", line)
    if result != line:
        changed = True
        line = result
    return line, changed


def redact_text(text: str) -> tuple[str, bool]:
    lines = text.splitlines(keepends=True)
    changed_any = False
    if lines:
        first = lines[0].rstrip("\r\n")
        http_message = bool(_HTTP_START_RE.match(first))
        in_headers = http_message
        out = []
        for line in lines:
            body = line.rstrip("\r\n")
            ending = line[len(body):]
            if in_headers:
                if body == "":
                    in_headers = False
                    out.append(line)
                    continue
                cleaned, changed = _redact_line(body, http_headers=True)
                changed_any = changed_any or changed
                out.append(cleaned + ending)
                continue
            cleaned, changed = _redact_line(body, http_headers=False)
            changed_any = changed_any or changed
            out.append(cleaned + ending)
        return "".join(out), changed_any
    return text, False


def redact_bytes(data: bytes) -> tuple[bytes, bool]:
    if data is None:
        return b"", False
    if not isinstance(data, (bytes, bytearray)):
        data = str(data).encode("utf-8")
    raw = bytes(data)
    try:
        text = raw.decode("utf-8")
        cleaned, changed = redact_text(text)
        return cleaned.encode("utf-8"), changed
    except UnicodeDecodeError:
        text = raw.decode("latin1")
        cleaned, changed = redact_text(text)
        return cleaned.encode("latin1"), changed


def redact_quote(value, max_length: int = 4000) -> tuple[str, bool]:
    if value is None:
        return "", False
    text = str(value)
    cleaned, changed = redact_text(text)
    if len(cleaned) > max_length:
        cleaned = cleaned[: max_length - 3] + "..."
        changed = True
    return cleaned, changed


def validate_timestamp(value, field="timestamp"):
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field} must be a non-empty UTC ISO-8601 string")
    raw = value
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00") if raw.endswith("Z") else raw)
    except ValueError as exc:
        raise ValueError(f"{field} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{field} must include timezone")
    return raw


def _ledger_event_hash(prev_hash: str, event: dict) -> str:
    body = {key: value for key, value in event.items() if key != "event_hash"}
    digest = hashlib.sha256()
    digest.update(LEDGER_HASH_DOMAIN)
    digest.update(prev_hash.encode("ascii"))
    digest.update(b"\n")
    digest.update(canonical_json(body).encode("utf-8"))
    return digest.hexdigest()


def make_ledger_entry(*, task_id: str, seq: int, ts: str, event_type: str, payload: dict, prev_hash: str) -> dict:
    if not TASK_ID_RE.match(str(task_id or "")):
        raise ValueError("invalid task_id")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
        raise ValueError("seq must be a positive integer")
    if not HEX64_RE.match(str(prev_hash or "")):
        raise ValueError("invalid prev_hash")
    validate_timestamp(ts, "ts")
    if not isinstance(event_type, str) or not event_type:
        raise ValueError("event_type is required")
    if not isinstance(payload, dict):
        raise ValueError("payload must be an object")
    event = {
        "schema_version": LEDGER_SCHEMA,
        "task_id": task_id,
        "seq": seq,
        "ts": ts,
        "event_type": event_type,
        "payload": payload,
        "prev_hash": prev_hash,
    }
    event["event_hash"] = _ledger_event_hash(prev_hash, event)
    return event


def serialize_ledger(entries: list) -> bytes:
    return "".join(canonical_json(entry) + "\n" for entry in entries).encode("utf-8")


def parse_and_verify_ledger(data: bytes, *, expected_task_id: str | None = None):
    errors = []
    entries = []
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return [], None, ["evidence-ledger.jsonl is not UTF-8"]
    for line_no, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            errors.append(f"evidence-ledger.jsonl line {line_no}: blank line")
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            errors.append(f"evidence-ledger.jsonl line {line_no}: invalid JSON")
            continue
        if not isinstance(event, dict):
            errors.append(f"evidence-ledger.jsonl line {line_no}: event must be an object")
            continue
        allowed = {
            "schema_version",
            "task_id",
            "seq",
            "ts",
            "event_type",
            "payload",
            "prev_hash",
            "event_hash",
        }
        unknown = sorted(set(event) - allowed)
        missing = sorted(allowed - set(event))
        if unknown:
            errors.append(f"line {line_no}: unknown field(s): {', '.join(unknown)}")
        if missing:
            errors.append(f"line {line_no}: missing field(s): {', '.join(missing)}")
            continue
        if event.get("schema_version") != LEDGER_SCHEMA:
            errors.append(f"line {line_no}: unsupported schema_version")
        task_id = event.get("task_id")
        if not isinstance(task_id, str) or not TASK_ID_RE.match(task_id):
            errors.append(f"line {line_no}: invalid task_id")
        if expected_task_id is not None and task_id != expected_task_id:
            errors.append(f"line {line_no}: task_id mismatch")
        expected_seq = len(entries) + 1
        if event.get("seq") != expected_seq:
            errors.append(f"line {line_no}: seq mismatch (expected {expected_seq})")
        try:
            validate_timestamp(event.get("ts"), "ts")
        except ValueError as exc:
            errors.append(f"line {line_no}: {exc}")
        if not isinstance(event.get("event_type"), str) or not event.get("event_type"):
            errors.append(f"line {line_no}: invalid event_type")
        if not isinstance(event.get("payload"), dict):
            errors.append(f"line {line_no}: payload must be an object")
        prev = event.get("prev_hash")
        expected_prev = entries[-1]["event_hash"] if entries else GENESIS_HASH
        if prev != expected_prev:
            errors.append(f"line {line_no}: prev_hash mismatch")
        event_hash = event.get("event_hash")
        if not isinstance(event_hash, str) or not HEX64_RE.match(event_hash):
            errors.append(f"line {line_no}: invalid event_hash")
        else:
            try:
                expected_hash = _ledger_event_hash(prev if isinstance(prev, str) else "", event)
                if event_hash != expected_hash:
                    errors.append(f"line {line_no}: event_hash mismatch")
            except (TypeError, ValueError):
                errors.append(f"line {line_no}: cannot recompute event_hash")
        entries.append(event)
    if expected_task_id is not None and not entries:
        errors.append("evidence ledger is empty")
    head = None
    if entries and not errors:
        head = {
            "schema_version": LEDGER_SCHEMA,
            "task_id": entries[-1]["task_id"],
            "seq": entries[-1]["seq"],
            "event_hash": entries[-1]["event_hash"],
        }
    return entries, head, errors


def execution_manifest_hash(execution: dict) -> str:
    body = {key: value for key, value in execution.items() if key != "execution_manifest_hash"}
    return sha256_json(body)


def finding_fingerprint(task_id: str, finding_id, title: str) -> str:
    return sha256_json({"schema_version": "artex.finding-fingerprint/v1", "task_id": task_id, "finding_id": str(finding_id), "title": title})


def _safe_entry_name(name: str) -> bool:
    if not isinstance(name, str) or not name or "\\" in name or "\x00" in name:
        return False
    if name.startswith("/") or any(ord(ch) < 32 for ch in name):
        return False
    parts = name.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return False
    if name in ("manifest.json", "evidence-ledger.jsonl", "evidence-ledger.head"):
        return True
    return ALLOWED_EVIDENCE_PATH_RE.match(name) is not None


def create_bundle_archive(manifest: dict, files: dict) -> tuple[bytes, dict, str]:
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be an object")
    if not isinstance(files, dict):
        raise ValueError("files must be an object")
    for path, data in files.items():
        if not _safe_entry_name(path) or path == "manifest.json":
            raise ValueError(f"invalid bundle file path: {path}")
        if not isinstance(data, (bytes, bytearray)):
            raise ValueError(f"file {path} must be bytes")
    if "evidence-ledger.jsonl" not in files or "evidence-ledger.head" not in files:
        raise ValueError("ledger files are required")
    manifest = json.loads(canonical_json(manifest))
    manifest["files"] = [
        {"path": path, "sha256": sha256_digest(bytes(files[path])), "size": len(files[path])}
        for path in sorted(files)
    ]
    manifest_bytes = canonical_json(manifest).encode("utf-8")
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        info = zipfile.ZipInfo("manifest.json", date_time=(1980, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = 0o100644 << 16
        archive.writestr(info, manifest_bytes)
        for path in sorted(files):
            info = zipfile.ZipInfo(path, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, bytes(files[path]))
    raw = buffer.getvalue()
    return raw, manifest, sha256_digest(raw)


def parse_pin(value) -> str | None:
    if value is None or value == "":
        return None
    text = str(value).strip().lower()
    if text.startswith("sha256:"):
        text = text[7:]
    if not HEX64_RE.match(text):
        raise ValueError("expected SHA-256 must be sha256:<64 hex> or 64 hex")
    return text


def _fail(result: BundleVerifyResult, message: str):
    result.ok = False
    result.outcome = "fail"
    if len(result.errors) < 100:
        result.errors.append(message)


def _refuse(result: BundleVerifyResult, message: str):
    result.ok = False
    result.outcome = "refused"
    result.refusal = message


def _read_zip_entries(path: Path, limits: BundleLimits, result: BundleVerifyResult):
    try:
        info = path.stat()
    except OSError:
        return None, "cannot stat bundle"
    if not path.is_file():
        return None, "bundle must be a regular file"
    if info.st_size > limits.max_archive_bytes:
        return None, f"bundle is {info.st_size} bytes, over limit"
    try:
        raw_bytes = path.read_bytes()
    except OSError:
        return None, "cannot read bundle"
    digest = sha256_bytes(raw_bytes)
    result.sha256 = digest
    result.archive_bytes = len(raw_bytes)
    try:
        archive = zipfile.ZipFile(io.BytesIO(raw_bytes), "r")
    except (zipfile.BadZipFile, OSError):
        return None, "not a readable ZIP archive"
    try:
        infos = archive.infolist()
        if len(infos) > limits.max_entries:
            archive.close()
            return None, f"bundle has {len(infos)} entries, over limit"
        result.entries = len(infos)
        seen = set()
        expanded = 0
        entries = {}
        for item in infos:
            name = item.filename
            if name in seen:
                archive.close()
                return None, f"duplicate ZIP entry: {name}"
            seen.add(name)
            if not _safe_entry_name(name):
                archive.close()
                return None, f"unsafe or unexpected ZIP entry: {name}"
            if item.flag_bits & 0x1:
                archive.close()
                return None, "encrypted ZIP entries are not supported"
            if item.file_size < 0:
                archive.close()
                return None, "invalid ZIP entry size"
            expanded += item.file_size
            if expanded > limits.max_expanded_bytes:
                archive.close()
                return None, "bundle expands past limit"
            if name == "manifest.json" and item.file_size > limits.max_manifest_bytes:
                archive.close()
                return None, "manifest.json over limit"
            try:
                data = archive.read(item)
            except (zipfile.BadZipFile, RuntimeError, OSError):
                archive.close()
                return None, f"corrupt ZIP entry: {name}"
            if len(data) != item.file_size:
                archive.close()
                return None, f"ZIP entry size mismatch: {name}"
            entries[name] = data
        archive.close()
        if "manifest.json" not in entries:
            return None, "manifest.json is missing"
        return entries, ""
    except Exception:
        try:
            archive.close()
        except Exception:
            pass
        return None, "invalid ZIP archive"


def _require_string(mapping, key, errors, *, max_length=4096, nonempty=True):
    value = mapping.get(key)
    if not isinstance(value, str) or (nonempty and not value) or len(value) > max_length:
        errors.append(f"{key} is missing or invalid")
        return ""
    return value


def verify_bundle_files(entries: dict, *, expected_sha256=None, archive_sha256: str = ""):
    result = BundleVerifyResult(ok=False, outcome="fail")
    if expected_sha256:
        try:
            pin = parse_pin(expected_sha256)
        except ValueError as exc:
            _refuse(result, str(exc))
            return result
        result.pin = "matched" if pin == archive_sha256 else "mismatched"
    manifest_bytes = entries.get("manifest.json")
    if manifest_bytes is None:
        _fail(result, "manifest.json is missing")
        return result
    result.manifest_hash = sha256_digest(manifest_bytes)
    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        _fail(result, "manifest.json is not valid UTF-8 JSON")
        return result
    if not isinstance(manifest, dict):
        _fail(result, "manifest must be an object")
        return result
    if manifest.get("schema_version") != BUNDLE_SCHEMA:
        _fail(result, "unsupported bundle schema_version")
    if manifest.get("kind") != KIND:
        _fail(result, "manifest kind must be EvidenceBundle")
    bundle_id = manifest.get("bundle_id")
    if not isinstance(bundle_id, str) or not BUNDLE_ID_RE.match(bundle_id):
        _fail(result, "invalid bundle_id")
    else:
        result.bundle_id = bundle_id
    try:
        validate_timestamp(manifest.get("generated_at"), "generated_at")
    except ValueError as exc:
        _fail(result, str(exc))
    task_id = manifest.get("task_id")
    if not isinstance(task_id, str) or not TASK_ID_RE.match(task_id):
        _fail(result, "invalid task_id")
        task_id = ""
    else:
        result.task_id = task_id
    project = manifest.get("project")
    if project is not None and (not isinstance(project, str) or not PROJECT_RE.match(project)):
        _fail(result, "invalid project")
    executions = manifest.get("executions")
    if not isinstance(executions, list) or not executions:
        _fail(result, "manifest executions must be a non-empty list")
        executions = []
    for index, execution in enumerate(executions):
        if not isinstance(execution, dict):
            _fail(result, f"execution[{index}] must be an object")
            continue
        _verify_execution(execution, task_id, index, result)
    ledger_meta = manifest.get("ledger")
    ledger_entries = []
    if not isinstance(ledger_meta, dict):
        _fail(result, "manifest ledger metadata is missing")
    else:
        if ledger_meta.get("path") != "evidence-ledger.jsonl":
            _fail(result, "ledger.path must be evidence-ledger.jsonl")
        if not isinstance(ledger_meta.get("sha256"), str) or not SHA256_RE.match(ledger_meta.get("sha256") or ""):
            _fail(result, "ledger.sha256 is invalid")
        if not isinstance(ledger_meta.get("head_hash"), str) or not HEX64_RE.match(ledger_meta.get("head_hash") or ""):
            _fail(result, "ledger.head_hash is invalid")
        if not isinstance(ledger_meta.get("head_seq"), int) or ledger_meta.get("head_seq") < 0:
            _fail(result, "ledger.head_seq is invalid")
        if not isinstance(ledger_meta.get("events"), int) or ledger_meta.get("events") < 0:
            _fail(result, "ledger.events is invalid")
    ledger_bytes = entries.get("evidence-ledger.jsonl")
    head_bytes = entries.get("evidence-ledger.head")
    if ledger_bytes is None:
        _fail(result, "evidence-ledger.jsonl is missing")
    else:
        if isinstance(ledger_meta, dict) and ledger_meta.get("sha256") != sha256_digest(ledger_bytes):
            _fail(result, "evidence-ledger.jsonl hash does not match manifest")
        ledger_entries, computed_head, ledger_errors = parse_and_verify_ledger(
            ledger_bytes, expected_task_id=task_id or None
        )
        result.errors.extend(f"ledger: {error}" for error in ledger_errors[:20])
        if ledger_meta and isinstance(ledger_meta, dict):
            if ledger_meta.get("events") != len(ledger_entries):
                _fail(result, "manifest ledger.events mismatch")
            if computed_head is None:
                _fail(result, "evidence ledger has no valid head")
            else:
                if ledger_meta.get("head_seq") != computed_head["seq"]:
                    _fail(result, "manifest ledger.head_seq mismatch")
                if ledger_meta.get("head_hash") != computed_head["event_hash"]:
                    _fail(result, "manifest ledger.head_hash mismatch")
                if head_bytes is None:
                    _fail(result, "evidence-ledger.head is missing")
                else:
                    try:
                        head_obj = json.loads(head_bytes.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        head_obj = None
                    if head_obj != computed_head:
                        _fail(result, "evidence-ledger.head does not match ledger tail")
    ledger_map = {}
    for event in ledger_entries:
        payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}
        key = (event.get("event_type"), str(payload.get("finding_id")), str(payload.get("evidence_id", "")))
        ledger_map.setdefault(key, []).append(payload)
    files_meta = manifest.get("files")
    listed_files = {}
    if not isinstance(files_meta, list) or not files_meta:
        _fail(result, "manifest files list is missing or empty")
    else:
        for item in files_meta:
            if not isinstance(item, dict):
                _fail(result, "invalid manifest files entry")
                continue
            fpath = item.get("path")
            if not _safe_entry_name(fpath) or fpath == "manifest.json" or fpath in listed_files:
                _fail(result, f"invalid or duplicate manifest file path: {fpath}")
                continue
            fhash = item.get("sha256")
            fsize = item.get("size")
            if not isinstance(fhash, str) or not SHA256_RE.match(fhash):
                _fail(result, f"invalid file hash for {fpath}")
                continue
            if isinstance(fsize, bool) or not isinstance(fsize, int) or fsize < 0:
                _fail(result, f"invalid file size for {fpath}")
                continue
            listed_files[fpath] = {"sha256": fhash, "size": fsize}
    actual_files = set(entries) - {"manifest.json"}
    if set(listed_files) != actual_files:
        missing = sorted(set(listed_files) - actual_files)
        extra = sorted(actual_files - set(listed_files))
        if missing:
            _fail(result, "missing bundle file(s): " + ", ".join(missing[:10]))
        if extra:
            _fail(result, "unexpected bundle file(s): " + ", ".join(extra[:10]))
    for fpath, meta in listed_files.items():
        data = entries.get(fpath)
        if data is None:
            continue
        if sha256_digest(data) != meta["sha256"]:
            _fail(result, f"file hash mismatch: {fpath}")
        if len(data) != meta["size"]:
            _fail(result, f"file size mismatch: {fpath}")
    if "evidence-ledger.jsonl" not in listed_files:
        _fail(result, "ledger file must be listed in manifest files")
    if "evidence-ledger.head" not in listed_files:
        _fail(result, "ledger head must be listed in manifest files")
    findings = manifest.get("findings")
    if not isinstance(findings, list):
        _fail(result, "manifest findings must be a list")
        findings = []
    referenced_evidence_files = set()
    for finding in findings:
        _verify_finding(finding, task_id, entries, listed_files, ledger_map, referenced_evidence_files, result)
    for path in sorted(p for p in actual_files if p.startswith("evidence/")):
        if path not in referenced_evidence_files:
            _fail(result, f"unreferenced evidence file: {path}")
    if result.pin == "mismatched":
        _fail(result, "archive sha256 does not match expected pin")
    if not result.errors and result.outcome != "refused":
        result.ok = True
        result.outcome = "pass"
    return result


def _verify_execution(execution: dict, expected_task_id: str, index: int, result: BundleVerifyResult):
    task_id = execution.get("task_id")
    if not task_id or task_id != expected_task_id:
        _fail(result, f"execution[{index}].task_id mismatch")
    run_ids = execution.get("run_ids")
    if not isinstance(run_ids, list) or not run_ids or not all(isinstance(item, str) and item for item in run_ids):
        _fail(result, f"execution[{index}].run_ids must be a non-empty string list")
    _require_string(execution, "provider", result.errors)
    _require_string(execution, "model", result.errors)
    for field_name in ("prompt_hash", "policy_sha256", "scope_digest", "execution_manifest_hash"):
        value = execution.get(field_name)
        if not isinstance(value, str) or not SHA256_RE.match(value):
            _fail(result, f"execution[{index}].{field_name} must be sha256:<64 hex>")
    try:
        validate_timestamp(execution.get("started_at"), "started_at")
    except ValueError as exc:
        _fail(result, f"execution[{index}].{exc}")
    if execution.get("finished_at") is not None:
        try:
            validate_timestamp(execution.get("finished_at"), "finished_at")
        except ValueError as exc:
            _fail(result, f"execution[{index}].{exc}")
    tools = execution.get("tool_versions")
    if not isinstance(tools, dict) or not tools or not all(isinstance(k, str) and k and isinstance(v, str) and v for k, v in tools.items()):
        _fail(result, f"execution[{index}].tool_versions must be a non-empty mapping")
    engine = execution.get("engine")
    if not isinstance(engine, dict):
        _fail(result, f"execution[{index}].engine is missing")
    else:
        if engine.get("name") != ENGINE_INFO["name"] or engine.get("version") != ENGINE_INFO["version"] or engine.get("commit") != ENGINE_INFO["commit"]:
            _fail(result, f"execution[{index}].engine does not match pinned BaaRai v0.7.2 baseline")
        if engine.get("image_digest") != ENGINE_INFO["image_digest"]:
            _fail(result, f"execution[{index}].engine.image_digest mismatch")
    images = execution.get("images")
    if not isinstance(images, dict):
        _fail(result, f"execution[{index}].images is missing")
    else:
        for name in REQUIRED_IMAGE_NAMES:
            if images.get(name) != PINNED_IMAGES[name]:
                _fail(result, f"execution[{index}].images.{name} mismatch")
    if all(isinstance(execution.get(field), str) for field in ("provider", "model", "prompt_hash", "policy_sha256", "scope_digest")):
        expected_hash = execution_manifest_hash(execution)
        if execution.get("execution_manifest_hash") != expected_hash:
            _fail(result, f"execution[{index}].execution_manifest_hash mismatch")


def _verify_finding(finding, task_id, entries, listed_files, ledger_map, referenced, result):
    if not isinstance(finding, dict):
        _fail(result, "finding must be an object")
        return
    fid = finding.get("id")
    if not isinstance(fid, (int, str)) or isinstance(fid, bool) or not str(fid).isdigit() or int(str(fid)) <= 0:
        _fail(result, "finding id is invalid")
        return
    fid_s = str(int(str(fid)))
    title = _require_string(finding, "title", result.errors)
    severity = finding.get("severity")
    if severity not in FINDING_SEVERITIES:
        _fail(result, f"finding {fid_s}: invalid severity")
    status = finding.get("status")
    if status not in FINDING_STATUSES:
        _fail(result, f"finding {fid_s}: invalid status")
    version = finding.get("version")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        _fail(result, f"finding {fid_s}: invalid version")
    if finding.get("verification_status") != "verified":
        _fail(result, f"finding {fid_s}: exported findings must be verified")
    _require_string(finding, "verification_note", result.errors, nonempty=False)
    fingerprint = finding.get("fingerprint")
    if not isinstance(fingerprint, str) or not SHA256_RE.match(fingerprint):
        _fail(result, f"finding {fid_s}: invalid fingerprint")
    elif task_id and title and fingerprint != finding_fingerprint(task_id, fid_s, title):
        _fail(result, f"finding {fid_s}: fingerprint mismatch")
    created = finding.get("created_at")
    updated = finding.get("updated_at")
    try:
        validate_timestamp(created, "created_at")
        validate_timestamp(updated, "updated_at")
    except ValueError as exc:
        _fail(result, f"finding {fid_s}: {exc}")
    created_events = ledger_map.get(("finding.created", fid_s, ""), [])
    if not created_events:
        _fail(result, f"finding {fid_s}: missing finding.created ledger event")
    verified_events = ledger_map.get(("finding.verified", fid_s, ""), [])
    if not any(ev.get("verification_status") == "verified" for ev in verified_events):
        _fail(result, f"finding {fid_s}: missing finding.verified ledger event")
    evidence_list = finding.get("evidence")
    if not isinstance(evidence_list, list) or not evidence_list:
        _fail(result, f"finding {fid_s}: references no evidence")
        return
    verified_evidence = 0
    for evidence in evidence_list:
        if not isinstance(evidence, dict):
            _fail(result, f"finding {fid_s}: invalid evidence entry")
            continue
        eid = evidence.get("id")
        if not isinstance(eid, (int, str)) or isinstance(eid, bool) or not str(eid).isdigit() or int(str(eid)) <= 0:
            _fail(result, f"finding {fid_s}: invalid evidence id")
            continue
        eid_s = str(int(str(eid)))
        role = evidence.get("role")
        if role not in EVIDENCE_ROLES:
            _fail(result, f"finding {fid_s} evidence {eid_s}: invalid role")
        ev_status = evidence.get("verification_status")
        if ev_status not in VERIFICATION_STATUSES:
            _fail(result, f"finding {fid_s} evidence {eid_s}: invalid verification_status")
        elif ev_status == "verified":
            verified_evidence += 1
        ev_version = evidence.get("version")
        if isinstance(ev_version, bool) or not isinstance(ev_version, int) or ev_version < 1:
            _fail(result, f"finding {fid_s} evidence {eid_s}: invalid version")
        if evidence.get("redacted") is not True:
            _fail(result, f"finding {fid_s} evidence {eid_s}: redacted must be true")
        quotes = evidence.get("quotes")
        if not isinstance(quotes, list) or not all(isinstance(item, str) for item in quotes):
            _fail(result, f"finding {fid_s} evidence {eid_s}: quotes must be a string list")
            quotes = []
        quotes_hash = evidence.get("quotes_hash")
        if not isinstance(quotes_hash, str) or not SHA256_RE.match(quotes_hash):
            _fail(result, f"finding {fid_s} evidence {eid_s}: invalid quotes_hash")
        elif quotes_hash != sha256_json(quotes):
            _fail(result, f"finding {fid_s} evidence {eid_s}: quotes_hash mismatch")
        for side in ("request", "response"):
            meta = evidence.get(side)
            if not isinstance(meta, dict):
                _fail(result, f"finding {fid_s} evidence {eid_s}: missing {side}")
                continue
            expected_path = f"evidence/{fid_s}/{eid_s}/{side}.bin"
            if meta.get("path") != expected_path:
                _fail(result, f"finding {fid_s} evidence {eid_s}: {side} path invalid")
                continue
            referenced.add(expected_path)
            if expected_path not in listed_files:
                _fail(result, f"finding {fid_s} evidence {eid_s}: {side} file not listed")
            fhash = meta.get("sha256")
            fsize = meta.get("size")
            if not isinstance(fhash, str) or not SHA256_RE.match(fhash):
                _fail(result, f"finding {fid_s} evidence {eid_s}: invalid {side} sha256")
            if isinstance(fsize, bool) or not isinstance(fsize, int) or fsize < 0:
                _fail(result, f"finding {fid_s} evidence {eid_s}: invalid {side} size")
            data = entries.get(expected_path)
            if data is None:
                _fail(result, f"finding {fid_s} evidence {eid_s}: missing {side} file")
            else:
                if sha256_digest(data) != fhash:
                    _fail(result, f"finding {fid_s} evidence {eid_s}: {side} hash mismatch")
                if len(data) != fsize:
                    _fail(result, f"finding {fid_s} evidence {eid_s}: {side} size mismatch")
        ledger_events = ledger_map.get(("evidence.recorded", fid_s, eid_s), [])
        if not any(
            str(ev.get("version")) == str(ev_version)
            and ev.get("role") == role
            and ev.get("verification_status") == ev_status
            and ev.get("quotes_hash") == quotes_hash
            and isinstance(ev.get("request"), dict)
            and ev["request"].get("sha256") == (evidence.get("request") or {}).get("sha256")
            and ev["request"].get("size") == (evidence.get("request") or {}).get("size")
            and isinstance(ev.get("response"), dict)
            and ev["response"].get("sha256") == (evidence.get("response") or {}).get("sha256")
            and ev["response"].get("size") == (evidence.get("response") or {}).get("size")
            for ev in ledger_events
        ):
            _fail(result, f"finding {fid_s} evidence {eid_s}: no matching evidence.recorded ledger event")
        result.evidence_checked += 1
    if verified_evidence < 1:
        _fail(result, f"finding {fid_s}: no verified evidence")
    result.findings_checked += 1


def verify_bundle(path, *, expected_sha256=None, limits: BundleLimits | None = None) -> BundleVerifyResult:
    limits = limits or BundleLimits()
    result = BundleVerifyResult(ok=False, outcome="refused")
    try:
        limits.validate()
    except ValueError as exc:
        _refuse(result, str(exc))
        return result
    if expected_sha256:
        try:
            parse_pin(expected_sha256)
        except ValueError as exc:
            _refuse(result, str(exc))
            return result
    bundle_path = Path(path)
    entries, error = _read_zip_entries(bundle_path, limits, result)
    if entries is None:
        _refuse(result, error)
        return result
    result = verify_bundle_files(entries, expected_sha256=expected_sha256, archive_sha256=result.sha256)
    result.archive_bytes = bundle_path.stat().st_size if bundle_path.exists() else 0
    result.entries = len(entries)
    result.sha256 = sha256_bytes(bundle_path.read_bytes())
    return result
