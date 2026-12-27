#!/usr/bin/env python3
"""ARTEX encrypted backup, verification, restore and rotation tool."""
import argparse
import base64
import fcntl
import hashlib
import hmac
import json
import os
import posixpath
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_VERSION = "artex.backup/v1"
MAGIC = b"ARTEXBK1"
CHUNK_SIZE = 1024 * 1024
MAX_HEADER = 65536
MAX_CHUNK = CHUNK_SIZE + 16
BACKUP_ID_RE = re.compile(r"^\d{8}T\d{6}Z-[0-9a-f]{8}$")
ARTIFACT_SPECS = (
    ("db.dump.enc", "db.dump", "postgresql-pg_dump-custom", "data"),
    ("files.tar.enc", "files.tar", "tar", "data"),
    ("keys.tar.enc", "keys.tar", "tar", "keys"),
    ("config.tar.enc", "config.tar", "tar", "keys"),
)
KEY_NAMES = ("backup-data.key", "backup-keys.key")
PANEL_IMAGE = "ghcr.io/baarai/artex:v0.7.2@sha256:0ce5e399e215a98cc071cca93f26eeb44fbcf2636aad65e6566e7b35770e3dae"
POSTGRES_IMAGE = "postgres:16-alpine@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d"
ENGINE_VERSION = "BaaRai v0.7.2"
ENGINE_COMMIT = "1418228fc374b9df6bcb2fa1dded695571bf7ceb"


class BackupError(Exception):
    pass


class BackupAuthError(BackupError):
    pass


class BackupFormatError(BackupError):
    pass


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def canonical_json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def canonical_bytes(value):
    return canonical_json(value).encode("utf-8")


def fsync_dir(path):
    try:
        fd = os.open(str(path), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def write_private_file(path, data, mode=0o600):
    path = Path(path)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
            os.fchmod(handle.fileno(), mode)
    except Exception:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise


def read_key_file(path, label="backup key"):
    path = Path(path)
    try:
        st = path.stat()
        data = path.read_bytes()
    except OSError as exc:
        raise BackupError(f"cannot read {label}: {type(exc).__name__}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise BackupError(f"{label} must be a regular file")
    if stat.S_IMODE(st.st_mode) & 0o077:
        raise BackupError(f"{label} must not be accessible by group/other (mode 0600)")
    if len(data) != 32:
        raise BackupError(f"{label} must contain exactly 32 raw bytes")
    return data


def ensure_distinct_keys(data_key, keys_key):
    if hmac.compare_digest(data_key, keys_key):
        raise BackupError("data backup key and keys backup key must be different")


def derive_artifact_key(master_key, salt, backup_id, kind):
    info = f"artex.backup/v1\0{kind}\0{backup_id}".encode("utf-8")
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info)
    return hkdf.derive(master_key)


def derive_mac_key(data_key, keys_key):
    ensure_distinct_keys(data_key, keys_key)
    return hashlib.sha256(b"artex.backup.mac/v1\n" + data_key + keys_key).digest()


def manifest_mac(manifest, data_key, keys_key):
    return hmac.new(derive_mac_key(data_key, keys_key), canonical_bytes(manifest), hashlib.sha256).hexdigest()


def _build_header(backup_id, kind, schema, created_at):
    salt = os.urandom(16)
    nonce_prefix = os.urandom(7)
    header = {
        "schema_version": 1,
        "backup_id": backup_id,
        "kind": kind,
        "schema": schema,
        "cursor": 0,
        "created_at": created_at,
        "chunk_size": CHUNK_SIZE,
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce_prefix": base64.b64encode(nonce_prefix).decode("ascii"),
    }
    header_bytes = canonical_bytes(header)
    return header, header_bytes, salt, nonce_prefix


class EncryptingWriter:
    def __init__(self, raw_file, master_key, *, backup_id, kind, schema, created_at):
        self._file = raw_file
        self._key = master_key
        self._backup_id = backup_id
        self._kind = kind
        self._header, self._header_bytes, self._salt, self._nonce_prefix = _build_header(
            backup_id, kind, schema, created_at
        )
        self._artifact_key = derive_artifact_key(master_key, self._salt, backup_id, kind)
        self._aes = AESGCM(self._artifact_key)
        self._counter = 0
        self._buffer = bytearray()
        self._closed = False
        self.cipher_sha256 = hashlib.sha256()
        self.cipher_size = 0
        self.plaintext_size = 0
        self.chunks = 0
        self._write_raw(MAGIC)
        self._write_raw(struct.pack(">I", len(self._header_bytes)))
        self._write_raw(self._header_bytes)

    def _write_raw(self, data):
        if data:
            self._file.write(data)
            self.cipher_sha256.update(data)
            self.cipher_size += len(data)

    def _emit(self, chunk, final):
        nonce = self._nonce_prefix + struct.pack(">I", self._counter) + (b"\x01" if final else b"\x00")
        ciphertext = self._aes.encrypt(nonce, bytes(chunk), self._header_bytes)
        self._write_raw(struct.pack(">I", len(ciphertext)))
        self._write_raw(b"\x01" if final else b"\x00")
        self._write_raw(ciphertext)
        self._counter += 1
        self.chunks += 1
        if self._counter > 0xFFFFFFFF:
            raise BackupError("artifact too large")

    def write(self, data):
        if self._closed:
            raise BackupError("writer is closed")
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("data must be bytes-like")
        data = bytes(data)
        self._buffer.extend(data)
        while len(self._buffer) > CHUNK_SIZE:
            chunk = bytes(self._buffer[:CHUNK_SIZE])
            del self._buffer[:CHUNK_SIZE]
            self._emit(chunk, False)
            self.plaintext_size += len(chunk)
        return len(data)

    def flush(self):
        pass

    def close(self):
        if self._closed:
            return
        try:
            self._emit(bytes(self._buffer), True)
            self.plaintext_size += len(self._buffer)
            self._buffer.clear()
            self._file.flush()
            os.fsync(self._file.fileno())
        finally:
            self._closed = True


class DecryptingReader:
    def __init__(self, raw_file, master_key, *, expected_backup_id=None, expected_kind=None):
        self._file = raw_file
        self._key = master_key
        self._pending = bytearray()
        self._final_seen = False
        self._trailing_checked = False
        self._counter = 0
        self._buffer = bytearray()
        magic = self._read_exact(8)
        if magic != MAGIC:
            raise BackupFormatError("invalid backup magic")
        length_bytes = self._read_exact(4)
        header_len = struct.unpack(">I", length_bytes)[0]
        if header_len == 0 or header_len > MAX_HEADER:
            raise BackupFormatError("invalid backup header length")
        self._header_bytes = self._read_exact(header_len)
        try:
            header = json.loads(self._header_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise BackupFormatError("invalid backup header JSON") from exc
        if not isinstance(header, dict) or header.get("schema_version") != 1:
            raise BackupFormatError("unsupported backup header")
        backup_id = header.get("backup_id")
        kind = header.get("kind")
        schema = header.get("schema")
        if not isinstance(backup_id, str) or not backup_id or not isinstance(kind, str) or not schema:
            raise BackupFormatError("missing backup header fields")
        if header.get("cursor") != 0 or header.get("chunk_size") != CHUNK_SIZE:
            raise BackupFormatError("unsupported backup cursor/chunk size")
        if expected_backup_id is not None and backup_id != expected_backup_id:
            raise BackupFormatError("backup id mismatch")
        if expected_kind is not None and kind != expected_kind:
            raise BackupFormatError("artifact kind mismatch")
        try:
            salt = base64.b64decode(header["salt"], validate=True)
            nonce_prefix = base64.b64decode(header["nonce_prefix"], validate=True)
        except (KeyError, ValueError) as exc:
            raise BackupFormatError("invalid backup nonce material") from exc
        if len(salt) != 16 or len(nonce_prefix) != 7:
            raise BackupFormatError("invalid backup nonce length")
        self.header = header
        self._nonce_prefix = nonce_prefix
        self._artifact_key = derive_artifact_key(master_key, salt, backup_id, kind)
        self._aes = AESGCM(self._artifact_key)

    def _read_exact(self, size):
        chunks = []
        remaining = size
        while remaining > 0:
            data = self._file.read(remaining)
            if not data:
                raise BackupFormatError("unexpected end of encrypted artifact")
            chunks.append(data)
            remaining -= len(data)
        return b"".join(chunks)

    def _load_next(self):
        if self._final_seen:
            self._pending.clear()
            return False
        length_bytes = self._file.read(4)
        if not length_bytes:
            raise BackupFormatError("encrypted artifact truncated before final chunk")
        if len(length_bytes) != 4:
            length_bytes += self._read_exact(4 - len(length_bytes))
        length = struct.unpack(">I", length_bytes)[0]
        if length < 16 or length > MAX_CHUNK:
            raise BackupFormatError("invalid encrypted chunk length")
        flag = self._read_exact(1)
        if flag not in (b"\x00", b"\x01"):
            raise BackupFormatError("invalid encrypted chunk flag")
        ciphertext = self._read_exact(length)
        nonce = self._nonce_prefix + struct.pack(">I", self._counter) + flag
        try:
            plaintext = self._aes.decrypt(nonce, ciphertext, self._header_bytes)
        except Exception as exc:
            raise BackupAuthError("artifact authentication failed (wrong key or tampered data)") from exc
        self._counter += 1
        if self._counter > 0xFFFFFFFF:
            raise BackupFormatError("artifact counter overflow")
        self._pending = bytearray(plaintext)
        if flag == b"\x01":
            self._final_seen = True
        return True

    def read(self, size=-1):
        if size == 0:
            return b""
        while True:
            if size < 0:
                if self._pending:
                    data = bytes(self._pending)
                    self._pending.clear()
                    return data
                if self._final_seen:
                    self._check_trailing()
                    return b""
                self._load_next()
                if not self._pending and self._final_seen:
                    continue
                continue
            if len(self._pending) >= size:
                data = bytes(self._pending[:size])
                del self._pending[:size]
                return data
            if self._pending:
                data = bytes(self._pending)
                self._pending.clear()
                remaining = size - len(data)
                if self._final_seen:
                    self._check_trailing()
                    return data
                self._load_next()
                if self._pending:
                    self._pending = bytearray(data + bytes(self._pending))
                    continue
                return data
            if self._final_seen:
                self._check_trailing()
                return b""
            self._load_next()
            if not self._pending and self._final_seen:
                self._check_trailing()
                return b""

    def _check_trailing(self):
        if self._trailing_checked:
            return
        self._trailing_checked = True
        if self._file.read(1):
            raise BackupFormatError("trailing data after final encrypted chunk")

    def drain(self):
        while self.read(CHUNK_SIZE):
            pass


def validate_tar_member(member, kind):
    name = member.name
    if not isinstance(name, str) or not name or "\x00" in name or "\\" in name:
        raise BackupFormatError("invalid tar member name")
    if name.startswith("/") or name.startswith("~"):
        raise BackupFormatError("absolute tar member name refused")
    parts = [part for part in name.split("/") if part not in ("", ".")]
    if not parts or any(part == ".." for part in parts):
        raise BackupFormatError("path traversal in tar member refused")
    normalized = "/".join(parts)
    if member.issym() or member.islnk() or member.ischr() or member.isblk() or member.isfifo():
        raise BackupFormatError("links/special files in tar are refused")
    if not (member.isfile() or member.isdir()):
        raise BackupFormatError("unsupported tar member type")
    if kind == "files.tar":
        if parts[0] not in ("data", "control"):
            raise BackupFormatError("unexpected top-level path in files archive")
    elif kind == "keys.tar":
        if parts[0] != "keys":
            raise BackupFormatError("unexpected top-level path in keys archive")
    elif kind == "config.tar":
        if parts[0] == ".env":
            if len(parts) != 1 or not member.isfile():
                raise BackupFormatError("invalid .env entry in config archive")
        elif parts[0] == "secrets":
            if len(parts) < 2 and not member.isdir():
                raise BackupFormatError("invalid secrets entry in config archive")
        else:
            raise BackupFormatError("unexpected top-level path in config archive")
    else:
        raise BackupFormatError("unknown archive kind")
    return normalized


def inspect_plaintext_artifact(reader, kind):
    if kind == "db.dump":
        first = reader.read(5)
        if first != b"PGDMP":
            raise BackupFormatError("database dump is not pg_dump custom format")
        reader.drain()
        return {"bytes": 5}
    if kind not in ("files.tar", "keys.tar", "config.tar"):
        raise BackupFormatError("unknown artifact kind")
    counts = {"entries": 0, "files": 0, "dirs": 0, "bytes": 0}
    try:
        with tarfile.open(fileobj=reader, mode="r|") as archive:
            for member in archive:
                validate_tar_member(member, kind)
                counts["entries"] += 1
                if member.isfile():
                    counts["files"] += 1
                    counts["bytes"] += member.size
                elif member.isdir():
                    counts["dirs"] += 1
    except BackupFormatError:
        raise
    except (tarfile.TarError, EOFError, OSError, ValueError) as exc:
        raise BackupFormatError("invalid tar archive in backup") from exc
    remainder = reader.read(CHUNK_SIZE)
    while remainder:
        if any(byte not in (0,) for byte in remainder):
            raise BackupFormatError("non-padding data after tar end marker")
        remainder = reader.read(CHUNK_SIZE)
    return counts


def _read_manifest(backup_dir):
    backup_dir = Path(backup_dir)
    manifest_path = backup_dir / "manifest.json"
    mac_path = backup_dir / "manifest.mac"
    try:
        raw = manifest_path.read_bytes()
        mac_value = mac_path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise BackupFormatError("backup manifest unavailable") from exc
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BackupFormatError("backup manifest is invalid JSON") from exc
    if not isinstance(manifest, dict):
        raise BackupFormatError("backup manifest must be an object")
    if not re.fullmatch(r"[0-9a-f]{64}", mac_value):
        raise BackupFormatError("backup manifest MAC is malformed")
    return manifest, mac_value


def _validate_manifest_structure(manifest, backup_id=None):
    if manifest.get("schema_version") != SCHEMA_VERSION:
        raise BackupFormatError("unsupported backup manifest schema")
    bid = manifest.get("backup_id")
    if not isinstance(bid, str) or not BACKUP_ID_RE.match(bid):
        raise BackupFormatError("invalid backup_id in manifest")
    if backup_id is not None and bid != backup_id:
        raise BackupFormatError("backup directory id does not match manifest")
    components = manifest.get("components")
    if not isinstance(components, list):
        raise BackupFormatError("manifest components missing")
    expected = {name: (kind, schema, key) for name, kind, schema, key in ARTIFACT_SPECS}
    seen = {}
    for item in components:
        if not isinstance(item, dict):
            raise BackupFormatError("invalid manifest component")
        name = item.get("name")
        if name not in expected or name in seen:
            raise BackupFormatError("unexpected or duplicate manifest component")
        kind, schema, key = expected[name]
        if item.get("kind") != kind or item.get("schema") != schema or item.get("key") != key:
            raise BackupFormatError("manifest component metadata mismatch")
        sha = item.get("sha256")
        size = item.get("size")
        if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise BackupFormatError("invalid component sha256")
        if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
            raise BackupFormatError("invalid component size")
        seen[name] = item
    if set(seen) != set(expected):
        raise BackupFormatError("manifest is missing required components")
    return bid, seen


def verify_backup(backup_dir, data_key, keys_key, *, check_hmac=True):
    ensure_distinct_keys(data_key, keys_key)
    backup_dir = Path(backup_dir)
    manifest, mac_value = _read_manifest(backup_dir)
    bid, components = _validate_manifest_structure(manifest, backup_id=backup_dir.name)
    if check_hmac:
        expected_mac = manifest_mac(manifest, data_key, keys_key)
        if not hmac.compare_digest(mac_value, expected_mac):
            raise BackupAuthError("manifest MAC verification failed")
    allowed_entries = {"manifest.json", "manifest.mac", *(name for name, _k, _s, _key in ARTIFACT_SPECS)}
    for entry in backup_dir.iterdir():
        if entry.name not in allowed_entries or entry.is_symlink() or not entry.is_file():
            raise BackupFormatError("unexpected entry in backup directory")
    report = {"ok": True, "backup_id": bid, "components": {}}
    for name, kind, schema, key_kind in ARTIFACT_SPECS:
        path = backup_dir / name
        if not path.is_file() or path.is_symlink():
            raise BackupFormatError(f"missing or invalid backup artifact: {name}")
        item = components[name]
        digest = hashlib.sha256()
        size = 0
        try:
            with path.open("rb") as handle:
                while True:
                    chunk = handle.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    digest.update(chunk)
                    size += len(chunk)
        except OSError as exc:
            raise BackupFormatError(f"cannot read artifact {name}") from exc
        if size != item["size"] or not hmac.compare_digest(digest.hexdigest(), item["sha256"]):
            raise BackupAuthError(f"artifact hash/size mismatch: {name}")
        master = data_key if key_kind == "data" else keys_key
        with path.open("rb") as handle:
            reader = DecryptingReader(handle, master, expected_backup_id=bid, expected_kind=kind)
            counts = inspect_plaintext_artifact(reader, kind)
        report["components"][name] = {
            "kind": kind,
            "sha256": item["sha256"],
            "size": size,
            "entries": counts.get("entries"),
            "files": counts.get("files"),
        }
    return report


def _hashing_file_writer(raw_file, writer, chunk_reader):
    while True:
        chunk = chunk_reader(CHUNK_SIZE)
        if not chunk:
            break
        writer.write(chunk)
        raw_file.update(len(chunk))


def _read_exact_or_eof(handle, size):
    return handle.read(size)


def _encrypt_db_dump(target_path, data_key, backup_id, created_at, *, db_dump_bytes=None, db_dump_command=None):
    with target_path.open("xb") as raw:
        os.fchmod(raw.fileno(), 0o600)
        writer = EncryptingWriter(raw, data_key, backup_id=backup_id, kind="db.dump", schema="postgresql-pg_dump-custom", created_at=created_at)
        if db_dump_bytes is not None:
            writer.write(db_dump_bytes)
        else:
            if not db_dump_command:
                raise BackupError("no database dump source configured")
            proc = subprocess.Popen(db_dump_command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                while True:
                    chunk = proc.stdout.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    writer.write(chunk)
            finally:
                try:
                    proc.stdout.close()
                except OSError:
                    pass
                stderr = proc.stderr.read() if proc.stderr else b""
                try:
                    proc.stderr.close()
                except OSError:
                    pass
                rc = proc.wait()
            if rc != 0:
                raise BackupError(f"database dump failed (exit {rc}): {stderr.decode('utf-8', 'replace')[-300:]}")
        writer.close()
        return {
            "sha256": writer.cipher_sha256.hexdigest(),
            "size": writer.cipher_size,
            "plaintext_bytes": writer.plaintext_size,
        }


def _validate_source_tree(source):
    source = Path(source)
    if source.is_symlink():
        raise BackupError("symlink in backup source refused")
    if source.is_file():
        return
    if not source.is_dir():
        raise BackupError("unsupported special file in backup source")
    stack = [source]
    while stack:
        current = stack.pop()
        for entry in current.iterdir():
            if entry.is_symlink():
                raise BackupError("symlink in backup source refused")
            if entry.is_dir():
                stack.append(entry)
            elif not entry.is_file():
                raise BackupError("special file in backup source refused")


def _encrypt_local_tar(target_path, master_key, backup_id, created_at, kind, schema, base_dir, entries, *, filter_prefix=None):
    base_dir = Path(base_dir)
    for entry in entries:
        if not (base_dir / entry).exists():
            raise BackupError(f"backup source missing: {entry}")
        _validate_source_tree(base_dir / entry)
    with target_path.open("xb") as raw:
        os.fchmod(raw.fileno(), 0o600)
        writer = EncryptingWriter(raw, master_key, backup_id=backup_id, kind=kind, schema=schema, created_at=created_at)
        try:
            with tarfile.open(fileobj=writer, mode="w|", format=tarfile.PAX_FORMAT) as archive:
                for entry in entries:
                    source = base_dir / entry
                    arcname = entry if filter_prefix is None else filter_prefix(entry)
                    archive.add(str(source), arcname=arcname, recursive=True)
        finally:
            writer.close()
        return {
            "sha256": writer.cipher_sha256.hexdigest(),
            "size": writer.cipher_size,
            "plaintext_bytes": writer.plaintext_size,
        }


def _encrypt_docker_tar(target_path, master_key, backup_id, created_at, kind, schema, engine_data_dir, entries, image=POSTGRES_IMAGE):
    engine_data_dir = str(Path(engine_data_dir).resolve())
    command = [
        "docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--cap-add", "DAC_OVERRIDE",
        "-v", f"{engine_data_dir}:/src:ro", "--entrypoint", "tar", image, "-C", "/src", "-cf", "-", *entries,
    ]
    errfile = tempfile.TemporaryFile()
    try:
        proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=errfile)
        with target_path.open("xb") as raw:
            os.fchmod(raw.fileno(), 0o600)
            writer = EncryptingWriter(raw, master_key, backup_id=backup_id, kind=kind, schema=schema, created_at=created_at)
            try:
                while True:
                    chunk = proc.stdout.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    writer.write(chunk)
            finally:
                try:
                    proc.stdout.close()
                except OSError:
                    pass
                rc = proc.wait()
                writer.close()
        if rc != 0:
            errfile.seek(0)
            detail = errfile.read(500).decode("utf-8", "replace").strip()
            raise BackupError(f"docker tar helper failed (exit {rc}): {detail}")
        return {
            "sha256": writer.cipher_sha256.hexdigest(),
            "size": writer.cipher_size,
            "plaintext_bytes": writer.plaintext_size,
        }
    finally:
        errfile.close()


def _git_commit(repo_root):
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=15, check=False,
        )
        if proc.returncode == 0 and len(proc.stdout.strip()) == 40:
            return proc.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return "unknown"


class BackupLock:
    def __init__(self, output_dir):
        self.output_dir = Path(output_dir)
        self._fd = None

    def __enter__(self):
        self.output_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.output_dir, 0o700)
        path = self.output_dir / ".backup.lock"
        self._fd = os.open(str(path), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(self._fd)
            self._fd = None
            raise BackupError("another backup operation is already running") from exc
        return self

    def __exit__(self, exc_type, exc, tb):
        if self._fd is not None:
            try:
                fcntl.flock(self._fd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(self._fd)
            self._fd = None
        return False


def create_backup(
    *,
    output_dir,
    engine_data_dir,
    env_file,
    secrets_dir,
    data_key_file,
    keys_key_file,
    use_docker_tar=True,
    db_dump_bytes=None,
    db_dump_command=None,
    backup_id=None,
    repo_root=REPO_ROOT,
    quiesced=False,
):
    data_key = read_key_file(data_key_file, "data backup key")
    keys_key = read_key_file(keys_key_file, "keys backup key")
    ensure_distinct_keys(data_key, keys_key)
    output_dir = Path(output_dir)
    engine_data_dir = Path(engine_data_dir)
    env_file = Path(env_file)
    secrets_dir = Path(secrets_dir)
    if not env_file.is_file() or env_file.is_symlink() or env_file.name != ".env":
        raise BackupError("configuration .env file missing")
    if not secrets_dir.is_dir() or secrets_dir.is_symlink():
        raise BackupError("secrets directory missing")
    config_root = env_file.parent.resolve()
    if secrets_dir.resolve() != (config_root / "secrets").resolve():
        raise BackupError("secrets directory must be next to .env as secrets/")
    for required in ("data", "control", "keys"):
        if not (engine_data_dir / required).is_dir():
            raise BackupError(f"engine-data/{required} directory missing")
    created_at = utc_now()
    if backup_id is None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup_id = f"{stamp}-{os.urandom(4).hex()}"
    if not BACKUP_ID_RE.match(backup_id):
        raise BackupError("invalid backup_id")
    with BackupLock(output_dir):
        final_dir = output_dir / backup_id
        if final_dir.exists():
            raise BackupError("backup already exists")
        staging = output_dir / f".tmp-{backup_id}-{os.urandom(4).hex()}"
        staging.mkdir(mode=0o700)
        try:
            components = []
            db_info = _encrypt_db_dump(
                staging / "db.dump.enc",
                data_key,
                backup_id,
                created_at,
                db_dump_bytes=db_dump_bytes,
                db_dump_command=db_dump_command,
            )
            components.append({
                "name": "db.dump.enc", "kind": "db.dump", "schema": "postgresql-pg_dump-custom",
                "key": "data", "encryption": "AES-256-GCM", "format": "ARTEXBK1",
                "sha256": db_info["sha256"], "size": db_info["size"],
            })
            if use_docker_tar:
                files_info = _encrypt_docker_tar(
                    staging / "files.tar.enc", data_key, backup_id, created_at,
                    "files.tar", "tar", engine_data_dir, ["data", "control"],
                )
                keys_info = _encrypt_docker_tar(
                    staging / "keys.tar.enc", keys_key, backup_id, created_at,
                    "keys.tar", "tar", engine_data_dir, ["keys"],
                )
            else:
                files_info = _encrypt_local_tar(
                    staging / "files.tar.enc", data_key, backup_id, created_at,
                    "files.tar", "tar", engine_data_dir, ["data", "control"],
                )
                keys_info = _encrypt_local_tar(
                    staging / "keys.tar.enc", keys_key, backup_id, created_at,
                    "keys.tar", "tar", engine_data_dir, ["keys"],
                )
            components.append({
                "name": "files.tar.enc", "kind": "files.tar", "schema": "tar", "key": "data",
                "encryption": "AES-256-GCM", "format": "ARTEXBK1",
                "sha256": files_info["sha256"], "size": files_info["size"],
            })
            components.append({
                "name": "keys.tar.enc", "kind": "keys.tar", "schema": "tar", "key": "keys",
                "encryption": "AES-256-GCM", "format": "ARTEXBK1",
                "sha256": keys_info["sha256"], "size": keys_info["size"],
            })
            config_info = _encrypt_local_tar(
                staging / "config.tar.enc", keys_key, backup_id, created_at,
                "config.tar", "tar", config_root, [".env", "secrets"],
            )
            components.append({
                "name": "config.tar.enc", "kind": "config.tar", "schema": "tar", "key": "keys",
                "encryption": "AES-256-GCM", "format": "ARTEXBK1",
                "sha256": config_info["sha256"], "size": config_info["size"],
            })
            manifest = {
                "schema_version": SCHEMA_VERSION,
                "backup_id": backup_id,
                "created_at": created_at,
                "completed_at": utc_now(),
                "git_commit": _git_commit(repo_root),
                "engine": {"version": ENGINE_VERSION, "commit": ENGINE_COMMIT, "panel_image": PANEL_IMAGE, "postgres_image": POSTGRES_IMAGE},
                "quiesced": bool(quiesced),
                "encryption": "AES-256-GCM",
                "components": components,
                "drill_required": True,
            }
            mac = manifest_mac(manifest, data_key, keys_key)
            write_private_file(staging / "manifest.json", (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8"))
            write_private_file(staging / "manifest.mac", (mac + "\n").encode("utf-8"))
            os.chmod(staging, 0o700)
            fsync_dir(staging)
            os.replace(staging, final_dir)
            fsync_dir(output_dir)
            return manifest
        except Exception:
            shutil.rmtree(staging, ignore_errors=True)
            raise


def init_keys(output_dir, *, repo_root=REPO_ROOT):
    output_dir = Path(output_dir).resolve()
    repo_root = Path(repo_root).resolve()
    if output_dir == repo_root or repo_root in output_dir.parents:
        raise BackupError("backup master keys must be stored outside the repository")
    data_path = output_dir / KEY_NAMES[0]
    keys_path = output_dir / KEY_NAMES[1]
    if data_path.exists() or keys_path.exists():
        raise BackupError("key files already exist; refusing to overwrite")
    output_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(output_dir, 0o700)
    data_key = os.urandom(32)
    keys_key = os.urandom(32)
    while hmac.compare_digest(data_key, keys_key):
        keys_key = os.urandom(32)
    try:
        write_private_file(data_path, data_key, 0o600)
        write_private_file(keys_path, keys_key, 0o600)
    except Exception:
        for path in (data_path, keys_path):
            try:
                path.unlink()
            except OSError:
                pass
        raise
    return {"data_key": str(data_path), "keys_key": str(keys_path), "mode": "0600"}


def _safe_dest(staging, relative):
    dest = (staging / relative).resolve()
    base = staging.resolve()
    if dest != base and base not in dest.parents:
        raise BackupFormatError("tar member escapes restore target")
    return dest


def _secure_makedirs(path, root, mode=0o755):
    path = Path(path)
    root = Path(root).resolve()
    target = path.resolve()
    if target != root and root not in target.parents:
        raise BackupFormatError("tar directory escapes restore target")
    current = root
    for part in target.relative_to(root).parts:
        current = current / part
        if current.is_symlink():
            raise BackupFormatError("symlink in restore path refused")
        if not current.exists():
            current.mkdir(mode=mode)
        elif not current.is_dir():
            raise BackupFormatError("restore path parent is not a directory")


def _extract_tar_reader(reader, kind, staging):
    staging = Path(staging)
    seen = set()
    dir_mtimes = []
    with tarfile.open(fileobj=reader, mode="r|") as archive:
        for member in archive:
            normalized = validate_tar_member(member, kind)
            if normalized in seen:
                raise BackupFormatError("duplicate tar member refused")
            seen.add(normalized)
            if kind == "files.tar":
                relative = Path("engine-data") / normalized
            elif kind == "keys.tar":
                relative = Path("engine-data") / normalized
            else:
                relative = Path(normalized)
            dest = _safe_dest(staging, relative)
            if member.isdir():
                mode = 0o700 if kind == "keys.tar" else (0o755 & 0o777)
                _secure_makedirs(dest, staging, mode=mode)
                if kind == "keys.tar":
                    os.chmod(dest, 0o700)
                dir_mtimes.append((dest, member.mtime))
                continue
            parent = dest.parent
            _secure_makedirs(parent, staging, mode=0o700 if kind == "keys.tar" else 0o755)
            if kind == "keys.tar":
                mode = 0o600
            elif kind == "config.tar":
                if normalized == ".env":
                    mode = 0o600
                else:
                    mode = member.mode & 0o777
                    if stat.S_ISUID & mode or stat.S_ISGID & mode:
                        mode = 0o600
                    elif normalized == "secrets/deepseek.key":
                        mode = 0o644
                    elif stat.S_IMODE(mode) & 0o077:
                        mode = 0o600
            else:
                mode = member.mode & 0o777
                if mode & 0o6000:
                    mode &= 0o777
            if dest.is_symlink():
                raise BackupFormatError("symlink in restore target refused")
            source = archive.extractfile(member)
            if source is None:
                raise BackupFormatError("cannot read tar member")
            fd = os.open(str(dest), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
            try:
                with os.fdopen(fd, "wb") as handle:
                    while True:
                        chunk = source.read(CHUNK_SIZE)
                        if not chunk:
                            break
                        handle.write(chunk)
                    handle.flush()
                    os.fsync(handle.fileno())
                    os.fchmod(handle.fileno(), mode)
            finally:
                source.close()
            os.utime(dest, (member.mtime, member.mtime))
    remainder = reader.read(CHUNK_SIZE)
    while remainder:
        if any(byte not in (0,) for byte in remainder):
            raise BackupFormatError("non-padding data after tar end marker")
        remainder = reader.read(CHUNK_SIZE)
    for path, mtime in reversed(dir_mtimes):
        try:
            os.utime(path, (mtime, mtime))
        except OSError:
            pass
    return len(seen)


def restore_files(backup_dir, target_root, data_key, keys_key, *, fix_ownership=False):
    ensure_distinct_keys(data_key, keys_key)
    backup_dir = Path(backup_dir)
    target_root = Path(target_root)
    if target_root.exists():
        if target_root.is_symlink() or not target_root.is_dir() or any(target_root.iterdir()):
            raise BackupError("restore target must be a new or empty directory")
    verify_backup(backup_dir, data_key, keys_key)
    manifest, _ = _read_manifest(backup_dir)
    target_root.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".restore-", dir=str(target_root.parent)))
    os.chmod(staging, 0o700)
    summary = {"backup_id": manifest["backup_id"], "target_root": str(target_root), "archives": {}}
    try:
        for name, kind, schema, key_kind in ARTIFACT_SPECS:
            if kind not in ("files.tar", "keys.tar", "config.tar"):
                continue
            master = data_key if key_kind == "data" else keys_key
            with (backup_dir / name).open("rb") as handle:
                reader = DecryptingReader(handle, master, expected_backup_id=manifest["backup_id"], expected_kind=kind)
                summary["archives"][name] = _extract_tar_reader(reader, kind, staging)
        fsync_dir(staging)
        if target_root.exists():
            target_root.rmdir()
        os.replace(staging, target_root)
        fsync_dir(target_root.parent)
        if fix_ownership:
            summary["ownership"] = normalize_engine_data_ownership(target_root)
        summary["restored"] = True
        return summary
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise


def normalize_engine_data_ownership(target_root, *, image=POSTGRES_IMAGE):
    target_root = Path(target_root)
    engine_data = target_root / "engine-data"
    for name in ("data", "control", "keys"):
        path = engine_data / name
        if not path.is_dir() or path.is_symlink():
            raise BackupError(f"cannot normalize ownership: missing engine-data/{name}")
    command = [
        "docker", "run", "--rm", "--network", "none", "--read-only",
        "--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE", "--cap-add", "FOWNER",
        "-v", f"{engine_data.resolve()}:/target:rw", "--entrypoint", "sh", image, "-ec",
        "chown -R 0:0 /target/data /target/control /target/keys "
        "&& chmod 0700 /target/keys "
        "&& find /target/keys -type f -exec chmod 0600 {} +",
    ]
    proc = subprocess.run(command, capture_output=True, text=True, timeout=180, check=False)
    if proc.returncode != 0:
        raise BackupError(f"ownership normalization failed: {(proc.stderr or proc.stdout)[-300:]}")
    return {"engine_data_dir": str(engine_data), "owner": "0:0"}


def _psql_scalar(container, user, dbname, sql):
    proc = subprocess.run(
        ["docker", "exec", container, "psql", "-U", user, "-d", dbname, "-Atc", sql],
        capture_output=True, text=True, timeout=60, check=False,
    )
    if proc.returncode != 0:
        raise BackupError(f"target database check failed: {(proc.stderr or proc.stdout)[-300:]}")
    return proc.stdout.strip()


def restore_db(backup_dir, db_container, data_key, keys_key, *, db_user="artex", db_name="artex"):
    ensure_distinct_keys(data_key, keys_key)
    backup_dir = Path(backup_dir)
    verify_backup(backup_dir, data_key, keys_key)
    manifest, _ = _read_manifest(backup_dir)
    existing = _psql_scalar(
        db_container, db_user, db_name,
        "SELECT count(*) FROM pg_tables WHERE schemaname NOT IN ('pg_catalog','information_schema');",
    )
    if existing != "0":
        raise BackupError("restore-db requires an empty target database")
    with (backup_dir / "db.dump.enc").open("rb") as handle:
        reader = DecryptingReader(handle, data_key, expected_backup_id=manifest["backup_id"], expected_kind="db.dump")
        errfile = tempfile.TemporaryFile()
        try:
            proc = subprocess.Popen(
                ["docker", "exec", "-i", db_container, "pg_restore", "-U", db_user, "-d", db_name,
                 "--no-owner", "--no-privileges", "--exit-on-error"],
                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=errfile,
            )
            try:
                while True:
                    chunk = reader.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    proc.stdin.write(chunk)
            finally:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
                rc = proc.wait()
            if rc != 0:
                errfile.seek(0)
                detail = errfile.read(500).decode("utf-8", "replace").strip()
                raise BackupError(f"pg_restore failed (exit {rc}): {detail}")
        finally:
            errfile.close()
    return {"backup_id": manifest["backup_id"], "restored": True, "database": db_name, "container": db_container}


def prune_backups(output_dir, keep, *, dry_run=True, data_key=None, keys_key=None):
    if isinstance(keep, bool) or not isinstance(keep, int) or keep < 1:
        raise BackupError("keep must be a positive integer")
    output_dir = Path(output_dir)
    if not output_dir.is_dir():
        return {"dry_run": bool(dry_run), "kept": [], "pruned": [], "skipped": []}
    with BackupLock(output_dir):
        candidates = []
        skipped = []
        for entry in output_dir.iterdir():
            if not entry.is_dir() or entry.is_symlink() or not BACKUP_ID_RE.match(entry.name):
                continue
            try:
                manifest, mac_value = _read_manifest(entry)
                _validate_manifest_structure(manifest, backup_id=entry.name)
                for name, _kind, _schema, _key in ARTIFACT_SPECS:
                    artifact = entry / name
                    if not artifact.is_file() or artifact.is_symlink():
                        raise BackupFormatError("artifact missing")
                if data_key is not None and keys_key is not None:
                    verify_backup(entry, data_key, keys_key)
                elif data_key is not None or keys_key is not None:
                    raise BackupError("provide both data and keys key files for verified prune")
                candidates.append((entry.name, entry))
            except BackupError:
                skipped.append(entry.name)
        candidates.sort(key=lambda item: item[0], reverse=True)
        kept = [name for name, _ in candidates[:keep]]
        pruned = []
        for name, path in candidates[keep:]:
            if not dry_run:
                shutil.rmtree(path)
            pruned.append(name)
        if not dry_run:
            fsync_dir(output_dir)
        return {"dry_run": bool(dry_run), "kept": kept, "pruned": pruned, "skipped": sorted(skipped)}


def _compose_base(compose_file, project):
    cmd = ["docker", "compose", "-f", str(Path(compose_file).resolve())]
    if project:
        cmd.extend(["-p", project])
    return cmd


def _compose_ps_container(compose_file, project, service):
    proc = subprocess.run(
        _compose_base(compose_file, project) + ["ps", "-q", service],
        capture_output=True, text=True, timeout=30, check=False,
    )
    if proc.returncode != 0:
        raise BackupError("could not query compose service")
    lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not lines:
        raise BackupError(f"running container not found for service {service}")
    return lines[0]


def _active_task_containers():
    proc = subprocess.run(["docker", "ps", "--format", "{{.Names}}"], capture_output=True, text=True, timeout=30, check=False)
    if proc.returncode != 0:
        raise BackupError("could not inspect running containers")
    names = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    return [name for name in names if name.startswith("artex-worker-") or name.startswith("artex-egress-")]


def quiesce_compose(compose_file, project):
    active = _active_task_containers()
    if active:
        raise BackupError("active worker/egress task containers found; stop them before backup")
    base = _compose_base(compose_file, project)
    proc = subprocess.run(base + ["ps", "--services", "--filter", "status=running"], capture_output=True, text=True, timeout=30, check=False)
    if proc.returncode != 0:
        raise BackupError("could not query running compose services")
    running = {line.strip() for line in proc.stdout.splitlines() if line.strip()}
    stopped = []
    for service in ("control", "artex", "artex-runner"):
        if service in running:
            stop = subprocess.run(base + ["stop", service], capture_output=True, text=True, timeout=120, check=False)
            if stop.returncode != 0:
                for name in reversed(stopped):
                    subprocess.run(base + ["start", name], capture_output=True, timeout=120, check=False)
                raise BackupError(f"failed to quiesce service {service}")
            stopped.append(service)
    return stopped


def resume_compose(compose_file, project, stopped):
    base = _compose_base(compose_file, project)
    for service in reversed(stopped):
        subprocess.run(base + ["start", service], capture_output=True, timeout=120, check=False)


def _cmd_init_keys(args):
    result = init_keys(args.output_dir, repo_root=REPO_ROOT)
    print(json.dumps(result, sort_keys=True))
    return 0


def _cmd_backup(args):
    data_key_file = args.data_key_file or os.environ.get("ARTEX_BACKUP_DATA_KEY_FILE")
    keys_key_file = args.keys_key_file or os.environ.get("ARTEX_BACKUP_KEYS_KEY_FILE")
    if not data_key_file or not keys_key_file:
        raise BackupError("provide --data-key-file/--keys-key-file or ARTEX_BACKUP_DATA_KEY_FILE/ARTEX_BACKUP_KEYS_KEY_FILE")
    compose_file = Path(args.compose_file or (REPO_ROOT / "docker-compose.engine.yml"))
    stopped = []
    try:
        if not args.live:
            stopped = quiesce_compose(compose_file, args.project)
        db_container = args.db_container or _compose_ps_container(compose_file, args.project, "postgres")
        db_command = [
            "docker", "exec", db_container, "pg_dump", "-U", args.db_user, "-d", args.db_name, "--format=custom",
        ]
        manifest = create_backup(
            output_dir=args.output_dir,
            engine_data_dir=args.engine_data_dir,
            env_file=args.env_file,
            secrets_dir=args.secrets_dir,
            data_key_file=data_key_file,
            keys_key_file=keys_key_file,
            use_docker_tar=not args.no_docker_helper,
            db_dump_command=db_command,
            repo_root=Path(args.repo_root),
            quiesced=not args.live,
        )
    finally:
        if stopped:
            resume_compose(compose_file, args.project, stopped)
    print(json.dumps({
        "backup_id": manifest["backup_id"],
        "path": str(Path(args.output_dir) / manifest["backup_id"]),
        "components": [c["name"] for c in manifest["components"]],
        "quiesced": manifest["quiesced"],
        "result": "ok",
    }, sort_keys=True))
    return 0


def _keys_for_args(args):
    data_key = read_key_file(args.data_key_file, "data backup key")
    keys_key = read_key_file(args.keys_key_file, "keys backup key")
    return data_key, keys_key


def main(argv=None):
    parser = argparse.ArgumentParser(description="ARTEX encrypted backup, restore, verification and pruning")
    sub = parser.add_subparsers(dest="command", required=True)

    init_p = sub.add_parser("init-keys", help="generate separate data and keys backup master keys")
    init_p.add_argument("--output-dir", required=True)
    init_p.set_defaults(func=_cmd_init_keys)

    backup_p = sub.add_parser("backup", help="create an encrypted consistent backup")
    backup_p.add_argument("--output-dir", default=str(REPO_ROOT / "backups"))
    backup_p.add_argument("--engine-data-dir", default=str(REPO_ROOT / "engine-data"))
    backup_p.add_argument("--env-file", default=str(REPO_ROOT / ".env"))
    backup_p.add_argument("--secrets-dir", default=str(REPO_ROOT / "secrets"))
    backup_p.add_argument("--data-key-file")
    backup_p.add_argument("--keys-key-file")
    backup_p.add_argument("--repo-root", default=str(REPO_ROOT))
    backup_p.add_argument("--compose-file")
    backup_p.add_argument("--project")
    backup_p.add_argument("--db-container")
    backup_p.add_argument("--db-user", default="artex")
    backup_p.add_argument("--db-name", default="artex")
    backup_p.add_argument("--live", action="store_true", help="do not quiesce application writers (best effort)")
    backup_p.add_argument("--no-docker-helper", action="store_true", help="archive local paths instead of pinned Docker helper")
    backup_p.set_defaults(func=_cmd_backup)

    verify_p = sub.add_parser("verify", help="verify manifest, encryption and archive structure offline")
    verify_p.add_argument("--backup-dir", required=True)
    verify_p.add_argument("--data-key-file", required=True)
    verify_p.add_argument("--keys-key-file", required=True)
    def cmd_verify(args):
        data_key, keys_key = _keys_for_args(args)
        report = verify_backup(args.backup_dir, data_key, keys_key)
        print(json.dumps({"ok": report["ok"], "backup_id": report["backup_id"], "components": len(report["components"])}, sort_keys=True))
        return 0
    verify_p.set_defaults(func=cmd_verify)

    rf_p = sub.add_parser("restore-files", help="restore data, control, keys and config into a clean target root")
    rf_p.add_argument("--backup-dir", required=True)
    rf_p.add_argument("--target-root", required=True)
    rf_p.add_argument("--data-key-file", required=True)
    rf_p.add_argument("--keys-key-file", required=True)
    rf_p.add_argument("--fix-ownership", action="store_true", help="chown restored engine-data to root:root for the Compose stack")
    def cmd_restore_files(args):
        data_key, keys_key = _keys_for_args(args)
        summary = restore_files(args.backup_dir, args.target_root, data_key, keys_key, fix_ownership=args.fix_ownership)
        print(json.dumps(summary, sort_keys=True))
        return 0
    rf_p.set_defaults(func=cmd_restore_files)

    rd_p = sub.add_parser("restore-db", help="restore database into a clean empty PostgreSQL container")
    rd_p.add_argument("--backup-dir", required=True)
    rd_p.add_argument("--db-container", required=True)
    rd_p.add_argument("--data-key-file", required=True)
    rd_p.add_argument("--keys-key-file", required=True)
    rd_p.add_argument("--db-user", default="artex")
    rd_p.add_argument("--db-name", default="artex")
    def cmd_restore_db(args):
        data_key, keys_key = _keys_for_args(args)
        summary = restore_db(args.backup_dir, args.db_container, data_key, keys_key, db_user=args.db_user, db_name=args.db_name)
        print(json.dumps(summary, sort_keys=True))
        return 0
    rd_p.set_defaults(func=cmd_restore_db)

    restore_p = sub.add_parser("restore", help="restore database and files into clean targets")
    restore_p.add_argument("--backup-dir", required=True)
    restore_p.add_argument("--target-root", required=True)
    restore_p.add_argument("--db-container", required=True)
    restore_p.add_argument("--data-key-file", required=True)
    restore_p.add_argument("--keys-key-file", required=True)
    restore_p.add_argument("--db-user", default="artex")
    restore_p.add_argument("--db-name", default="artex")
    restore_p.add_argument("--fix-ownership", action="store_true")
    def cmd_restore(args):
        data_key, keys_key = _keys_for_args(args)
        db_summary = restore_db(args.backup_dir, args.db_container, data_key, keys_key, db_user=args.db_user, db_name=args.db_name)
        file_summary = restore_files(args.backup_dir, args.target_root, data_key, keys_key, fix_ownership=args.fix_ownership)
        print(json.dumps({"database": db_summary, "files": file_summary}, sort_keys=True))
        return 0
    restore_p.set_defaults(func=cmd_restore)

    prune_p = sub.add_parser("prune", help="rotate complete backups, keeping the newest N")
    prune_p.add_argument("--output-dir", default=str(REPO_ROOT / "backups"))
    prune_p.add_argument("--keep", type=int, default=14)
    prune_p.add_argument("--dry-run", action="store_true")
    prune_p.add_argument("--data-key-file")
    prune_p.add_argument("--keys-key-file")
    def cmd_prune(args):
        data_key = keys_key = None
        if args.data_key_file or args.keys_key_file:
            if not args.data_key_file or not args.keys_key_file:
                raise BackupError("provide both data and keys key files for verified prune")
            data_key = read_key_file(args.data_key_file, "data backup key")
            keys_key = read_key_file(args.keys_key_file, "keys backup key")
        report = prune_backups(args.output_dir, args.keep, dry_run=args.dry_run, data_key=data_key, keys_key=keys_key)
        print(json.dumps(report, sort_keys=True))
        return 0
    prune_p.set_defaults(func=cmd_prune)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except BackupError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
