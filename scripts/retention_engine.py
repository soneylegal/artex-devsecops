#!/usr/bin/env python3
"""ARTEX retention and safe purge tool (dry-run by default)."""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "gw"))
from gateway import audit_ledger  # noqa: E402

REPORT_SCHEMA = "artex.retention-report/v1"
TASK_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
POSTGRES_IMAGE = "postgres:16-alpine@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d"
DEFAULT_EVIDENCE_DAYS = 90
DEFAULT_LOG_DAYS = 30
DEFAULT_TASK_DAYS = 30
DEFAULT_AUDIT_DAYS = 365


class RetentionError(Exception):
    pass


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def validate_days(value, label):
    if isinstance(value, bool) or not isinstance(value, int) or not (1 <= value <= 36500):
        raise RetentionError(f"{label} must be an integer between 1 and 36500")
    return value


def _container_task_ids():
    proc = subprocess.run(
        ["docker", "ps", "--format", "{{.Names}}"], capture_output=True, text=True, timeout=30, check=False
    )
    if proc.returncode != 0:
        raise RetentionError("could not inspect running containers for active tasks")
    active = set()
    for raw in proc.stdout.splitlines():
        name = raw.strip()
        for prefix in ("artex-worker-", "artex-egress-"):
            if name.startswith(prefix):
                active.add(name[len(prefix):])
    return active


def _newest_mtime(root):
    root = Path(root)
    newest = root.lstat().st_mtime
    stack = [root]
    total = 0
    while stack:
        current = stack.pop()
        for entry in current.iterdir():
            if entry.is_symlink():
                raise RetentionError("symlink inside retention candidate refused")
            st = entry.lstat()
            newest = max(newest, st.st_mtime)
            if entry.is_dir():
                stack.append(entry)
            elif entry.is_file():
                total += st.st_size
            else:
                raise RetentionError("special file inside retention candidate refused")
    return newest, total


def _remove_candidate(path, *, engine_data_root, active_task=None, use_docker=True, image=POSTGRES_IMAGE):
    if use_docker:
        root = Path(engine_data_root).resolve()
        target = Path(path).resolve()
        if root not in target.parents:
            raise RetentionError("refusing to delete outside engine-data root")
        rel = target.relative_to(root)
        command = [
            "docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--cap-add", "DAC_OVERRIDE",
            "-v", f"{root}:/src:rw", "--entrypoint", "rm", image, "-rf", "--", f"/src/{rel.as_posix()}",
        ]
        proc = subprocess.run(command, capture_output=True, text=True, timeout=120, check=False)
        if proc.returncode != 0:
            raise RetentionError("docker purge helper failed")
    else:
        target = Path(path)
        if target.is_symlink():
            raise RetentionError("refusing to delete symlink")
        shutil.rmtree(target)


def collect_task_candidates(tasks_root, retention_days, *, now=None, active_ids=None, use_docker=True, apply=False, engine_data_root=None):
    validate_days(retention_days, "task retention days")
    tasks_root = Path(tasks_root)
    if not tasks_root.exists():
        return {"eligible": [], "deleted": [], "skipped_active": [], "skipped_invalid": [], "deleted_count": 0, "bytes": 0}
    if tasks_root.is_symlink() or not tasks_root.is_dir():
        raise RetentionError("tasks root must be a real directory")
    now = now or datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=retention_days)).timestamp()
    active_ids = set(active_ids if active_ids is not None else _container_task_ids())
    result = {"eligible": [], "deleted": [], "skipped_active": [], "skipped_invalid": [], "deleted_count": 0, "bytes": 0}
    for entry in sorted(tasks_root.iterdir(), key=lambda p: p.name):
        if entry.is_symlink() or not entry.is_dir() or not TASK_NAME_RE.match(entry.name):
            result["skipped_invalid"].append(entry.name)
            continue
        if entry.name in active_ids:
            result["skipped_active"].append(entry.name)
            continue
        try:
            newest, size = _newest_mtime(entry)
        except (OSError, RetentionError):
            result["skipped_invalid"].append(entry.name)
            continue
        if newest >= cutoff:
            continue
        result["eligible"].append({"task_id": entry.name, "bytes": size})
        result["bytes"] += size
        if apply:
            if engine_data_root is None:
                engine_data_root = tasks_root.parents[1] if len(tasks_root.parents) > 1 else tasks_root
            _remove_candidate(entry, engine_data_root=engine_data_root, use_docker=use_docker)
            result["deleted"].append(entry.name)
    result["deleted_count"] = len(result["deleted"])
    return result


def purge_audit_ledgers(audit_root, retention_days, *, now=None, active_ids=None, use_docker=True, apply=False, engine_data_root=None):
    validate_days(retention_days, "audit retention days")
    audit_root = Path(audit_root)
    if not audit_root.exists():
        return {"eligible": [], "deleted": [], "skipped_active": [], "invalid": [], "skipped_recent": 0, "deleted_count": 0, "bytes": 0}
    if audit_root.is_symlink() or not audit_root.is_dir():
        raise RetentionError("audit root must be a real directory")
    now = now or datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=retention_days)).timestamp()
    active_ids = set(active_ids if active_ids is not None else _container_task_ids())
    result = {"eligible": [], "deleted": [], "skipped_active": [], "invalid": [], "skipped_recent": 0, "deleted_count": 0, "bytes": 0}
    for entry in sorted(audit_root.iterdir(), key=lambda p: p.name):
        if entry.is_symlink() or not entry.is_dir() or not TASK_NAME_RE.match(entry.name):
            result["invalid"].append({"task_id": entry.name, "reason": "invalid_path"})
            continue
        if entry.name in active_ids:
            result["skipped_active"].append(entry.name)
            continue
        ledger_path = entry / "egress.jsonl"
        anchor_path = entry / "egress.head"
        if ledger_path.is_symlink() or anchor_path.is_symlink() or not ledger_path.is_file() or not anchor_path.is_file():
            result["invalid"].append({"task_id": entry.name, "reason": "missing_or_unsafe_ledger"})
            continue
        try:
            verification = audit_ledger.verify_ledger(str(ledger_path), anchor_path=str(anchor_path), require_anchor=True)
        except Exception:
            verification = None
        if verification is None or not verification.ok:
            result["invalid"].append({"task_id": entry.name, "reason": "ledger_verification_failed"})
            continue
        try:
            newest, size = _newest_mtime(entry)
        except (OSError, RetentionError):
            result["invalid"].append({"task_id": entry.name, "reason": "unsafe_tree"})
            continue
        if newest >= cutoff:
            result["skipped_recent"] += 1
            continue
        result["eligible"].append({"task_id": entry.name, "events": verification.events, "bytes": size})
        result["bytes"] += size
        if apply:
            if engine_data_root is None:
                engine_data_root = audit_root.parents[1] if len(audit_root.parents) > 1 else audit_root
            _remove_candidate(entry, engine_data_root=engine_data_root, use_docker=use_docker)
            result["deleted"].append(entry.name)
    result["deleted_count"] = len(result["deleted"])
    return result


def purge_logs(pg_container, retention_days, *, apply=False, runner=None):
    validate_days(retention_days, "log retention days")
    interval = f"{retention_days} days"
    if apply:
        sql = (
            f"WITH deleted AS (DELETE FROM public.server_logs "
            f"WHERE created_at < now() - interval '{interval}' RETURNING 1) SELECT count(*) FROM deleted;"
        )
    else:
        sql = f"SELECT count(*) FROM public.server_logs WHERE created_at < now() - interval '{interval}';"
    if runner is None:
        def runner(cmd):
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=False)
            if proc.returncode != 0:
                raise RetentionError(f"log purge query failed: {(proc.stderr or proc.stdout).strip()[-300:]}")
            return proc.stdout
    output = runner(["docker", "exec", pg_container, "psql", "-U", "artex", "-d", "artex", "-v", "ON_ERROR_STOP=1", "-Atc", sql])
    try:
        count = int(str(output).strip().splitlines()[-1])
    except (ValueError, IndexError) as exc:
        raise RetentionError("could not parse deleted log count") from exc
    return {"eligible": count, "count": count, "deleted": count if apply else 0, "applied": bool(apply)}


def gc_evidence(control_url, token, retention_days, *, dry_run=True, timeout=120):
    validate_days(retention_days, "evidence retention days")
    if not token:
        raise RetentionError("control token is required for evidence GC")
    url = control_url.rstrip("/") + "/control/evidence/gc"
    body = json.dumps({"retention_days": retention_days, "dry_run": bool(dry_run)}, separators=(",", ":")).encode("utf-8")
    request = urllib.request.Request(
        url, data=body, method="POST", headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"}
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:300]
        raise RetentionError(f"evidence GC failed: HTTP {exc.code} {detail}") from exc
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise RetentionError(f"evidence GC request failed: {type(exc).__name__}") from exc
    if not isinstance(payload, dict):
        raise RetentionError("evidence GC returned invalid response")
    keys = ("findings_deleted", "evidence_deleted", "blobs_deleted", "bytes_deleted", "dry_run", "retention_days")
    return {key: payload.get(key) for key in keys if key in payload}


def write_report(report_dir, report, *, prefix="purge"):
    report_dir = Path(report_dir)
    report_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(report_dir, 0o700)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    name = f"{prefix}-{stamp}-{os.urandom(3).hex()}.json"
    final = report_dir / name
    fd, tmp = tempfile.mkstemp(prefix=f".{prefix}.", dir=str(report_dir))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(report, handle, ensure_ascii=False, sort_keys=True, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
            os.fchmod(handle.fileno(), 0o600)
        os.replace(tmp, final)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return str(final)


def run_retention(
    *,
    categories,
    apply=False,
    evidence_days=DEFAULT_EVIDENCE_DAYS,
    log_days=DEFAULT_LOG_DAYS,
    task_days=DEFAULT_TASK_DAYS,
    audit_days=DEFAULT_AUDIT_DAYS,
    engine_data_dir,
    control_url=None,
    token=None,
    pg_container=None,
    report_dir=None,
    use_docker=True,
    now=None,
):
    valid_categories = ("evidence", "logs", "tasks", "audit")
    selected = [c.strip() for c in categories if c.strip()]
    if not selected or any(c not in valid_categories for c in selected):
        raise RetentionError("invalid retention categories")
    if "evidence" in selected:
        validate_days(evidence_days, "evidence retention days")
        if not control_url or not token:
            raise RetentionError("evidence GC requires control URL and token")
    if "logs" in selected:
        validate_days(log_days, "log retention days")
        if not pg_container:
            raise RetentionError("log retention requires a PostgreSQL container")
    if "tasks" in selected:
        validate_days(task_days, "task retention days")
    if "audit" in selected:
        validate_days(audit_days, "audit retention days")
    engine_data_dir = Path(engine_data_dir)
    now = now or datetime.now(timezone.utc)
    report = {
        "schema_version": REPORT_SCHEMA,
        "created_at": utc_now(),
        "dry_run": not apply,
        "apply": bool(apply),
        "parameters": {
            "categories": selected,
            "evidence_days": evidence_days,
            "log_days": log_days,
            "task_days": task_days,
            "audit_days": audit_days,
        },
        "categories": {},
        "result": "ok",
    }
    active_ids = None
    if "tasks" in selected or "audit" in selected:
        active_ids = _container_task_ids()
    if "evidence" in selected:
        report["categories"]["evidence"] = gc_evidence(control_url, token, evidence_days, dry_run=not apply)
    if "logs" in selected:
        report["categories"]["logs"] = purge_logs(pg_container, log_days, apply=apply)
    if "tasks" in selected:
        report["categories"]["tasks"] = collect_task_candidates(
            engine_data_dir / "data" / "tasks", task_days, now=now, active_ids=active_ids,
            use_docker=use_docker, apply=apply, engine_data_root=engine_data_dir,
        )
    if "audit" in selected:
        report["categories"]["audit"] = purge_audit_ledgers(
            engine_data_dir / "data" / "egress-audit", audit_days, now=now, active_ids=active_ids,
            use_docker=use_docker, apply=apply, engine_data_root=engine_data_dir,
        )
    if report_dir:
        report["report_path"] = write_report(report_dir, report)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description="ARTEX retention planner/purger (dry-run by default)")
    parser.add_argument("--categories", default="evidence,logs,tasks,audit")
    parser.add_argument("--apply", action="store_true", help="perform deletions (default is dry-run)")
    parser.add_argument("--evidence-days", type=int, default=int(os.environ.get("ARTEX_EVIDENCE_RETENTION_DAYS", DEFAULT_EVIDENCE_DAYS)))
    parser.add_argument("--log-days", type=int, default=int(os.environ.get("ARTEX_LOG_RETENTION_DAYS", DEFAULT_LOG_DAYS)))
    parser.add_argument("--task-days", type=int, default=int(os.environ.get("ARTEX_TASK_RETENTION_DAYS", DEFAULT_TASK_DAYS)))
    parser.add_argument("--audit-days", type=int, default=int(os.environ.get("ARTEX_AUDIT_RETENTION_DAYS", DEFAULT_AUDIT_DAYS)))
    parser.add_argument("--engine-data-dir", default=str(REPO_ROOT / "engine-data"))
    parser.add_argument("--control-url", default=f"http://127.0.0.1:{os.environ.get('ARTEX_ENGINE_PORT', '8787')}")
    parser.add_argument("--token", default=os.environ.get("ARTEX_CONTROL_TOKEN"))
    parser.add_argument("--postgres-container")
    parser.add_argument("--report-dir", default=str(REPO_ROOT / "backups" / "purge-reports"))
    parser.add_argument("--no-docker-helper", action="store_true")
    args = parser.parse_args(argv)
    try:
        pg_container = args.postgres_container
        if "logs" in [c.strip() for c in args.categories.split(",")] and not pg_container:
            compose = ["docker", "compose", "-f", str(REPO_ROOT / "docker-compose.engine.yml")]
            proc = subprocess.run(compose + ["ps", "-q", "postgres"], capture_output=True, text=True, timeout=30, check=False)
            lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
            if proc.returncode == 0 and lines:
                pg_container = lines[0]
        report = run_retention(
            categories=args.categories.split(","),
            apply=args.apply,
            evidence_days=args.evidence_days,
            log_days=args.log_days,
            task_days=args.task_days,
            audit_days=args.audit_days,
            engine_data_dir=args.engine_data_dir,
            control_url=args.control_url,
            token=args.token,
            pg_container=pg_container,
            report_dir=args.report_dir,
            use_docker=not args.no_docker_helper,
        )
        print(json.dumps(report, ensure_ascii=False, sort_keys=True))
        return 0
    except RetentionError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
