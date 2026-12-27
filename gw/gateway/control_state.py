import json
import os
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_VERSION = "artex.control-state/v1"
TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def _iso_now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _write_atomic(path: Path, payload: dict) -> bool:
    temp = path.parent / f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    try:
        data = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
        with open(temp, "w", encoding="utf-8") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp, 0o644)
        os.replace(temp, path)
        return True
    except OSError:
        try:
            temp.unlink()
        except OSError:
            pass
        return False


def ensure_task_dir(egress_root: str | Path | None, task_id: str) -> bool:
    if not egress_root or not isinstance(task_id, str) or not TASK_ID_RE.match(task_id):
        return False
    root = Path(egress_root)
    try:
        root.mkdir(mode=0o755, parents=True, exist_ok=True)
        task_dir = root / task_id
        if not task_dir.exists():
            task_dir.mkdir(mode=0o777, parents=True, exist_ok=True)
            os.chmod(task_dir, 0o777)
        return task_dir.is_dir()
    except OSError:
        return False


def sync_task_state(egress_root: str | Path | None, store, task_id: str, budget_store=None) -> bool:
    if not egress_root or not isinstance(task_id, str) or not TASK_ID_RE.match(task_id):
        return False
    root = Path(egress_root)
    task_dir = root / task_id
    if not task_dir.is_dir():
        return False
    try:
        kill = store.kill_status(task_id)
        approvals = store.usable_approvals_for_task(task_id)
    except Exception:
        return False
    payload = {
        "schema_version": SCHEMA_VERSION,
        "task_id": task_id,
        "killed": bool(kill.get("killed")),
        "kill_reason": kill.get("reason") or "",
        "kill_scope": kill.get("scope") or "",
        "kill_actor": kill.get("actor") or "",
        "approvals": approvals,
        "updated_at": _iso_now(),
    }
    if budget_store is not None:
        try:
            token = budget_store.egress_budget_token(task_id)
        except Exception:
            token = None
        if token:
            url = os.environ.get("ARTEX_CONTROL_BUDGET_URL", "http://control:8792").strip() or "http://control:8792"
            payload["budget"] = {
                "enabled": True,
                "url": url,
                "token": token,
                "cost_estimated": True,
            }
    return _write_atomic(task_dir / "control-state.json", payload)


def sync_all_task_states(egress_root: str | Path | None, store, budget_store=None) -> int:
    if not egress_root:
        return 0
    root = Path(egress_root)
    if not root.is_dir():
        return 0
    written = 0
    try:
        entries = list(root.iterdir())
    except OSError:
        return 0
    for entry in entries:
        name = entry.name
        if name.startswith(".") or name.startswith("_") or not TASK_ID_RE.match(name):
            continue
        if not entry.is_dir():
            continue
        if sync_task_state(root, store, name, budget_store=budget_store):
            written += 1
    return written
