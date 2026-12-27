#!/usr/bin/env python3
"""ARTEX non-interactive CI CLI: scan, retest, report, verify."""
import argparse
import base64
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "gw"))
try:
    import yaml
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from gateway import audit_ledger, export_formats, scan_service, scope_policy, source_context
except ImportError as exc:
    print(f"error: missing CLI dependency ({exc.name}); install requirements-dev.txt", file=sys.stderr)
    raise SystemExit(1)

EXIT_OK = 0
EXIT_OPERATIONAL = 1
EXIT_USAGE = 2
EXIT_FINDINGS = 3
EXIT_POLICY = 4
EXIT_APPROVAL = 5
DEFAULT_URL = f"http://127.0.0.1:{os.environ.get('ARTEX_ENGINE_PORT', '8787')}"
DEFAULT_TIMEOUT = 120


class CliError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def _http(client_url, token, method, path, *, body=None, headers=None, timeout=90, raw=False):
    url = client_url.rstrip("/") + path
    data = json.dumps(body, separators=(",", ":")).encode("utf-8") if body is not None else None
    request_headers = dict(headers or {})
    if data is not None:
        request_headers["Content-Type"] = "application/json"
    if token:
        request_headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, method=method, headers=request_headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as response:
            payload = response.read()
            response_headers = {name.lower(): value for name, value in response.getheaders()}
            if raw:
                return response.status, response_headers, payload
            if not payload:
                return response.status, response_headers, {}
            if "json" in response_headers.get("content-type", ""):
                try:
                    return response.status, response_headers, json.loads(payload.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    return response.status, response_headers, {}
            return response.status, response_headers, payload.decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        payload = exc.read()
        error_type = "http_error"
        message = ""
        try:
            parsed = json.loads(payload.decode("utf-8")) if payload else {}
            error = parsed.get("error") if isinstance(parsed, dict) else None
            if isinstance(error, dict):
                error_type = str(error.get("type") or error_type)
                message = str(error.get("message") or "")
            elif isinstance(error, str):
                message = error
        except (UnicodeDecodeError, json.JSONDecodeError):
            pass
        if exc.code in (400, 422) or error_type in ("policy_error", "policy_scope_error"):
            code = EXIT_POLICY
        elif exc.code == 409:
            code = EXIT_OPERATIONAL
        elif exc.code in (401, 403, 404, 429) or exc.code >= 500:
            code = EXIT_OPERATIONAL
        else:
            code = EXIT_OPERATIONAL
        raise CliError(code, f"HTTP {exc.code} {error_type}: {message[:200]}") from exc
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise CliError(EXIT_OPERATIONAL, f"request failed: {type(exc).__name__}") from exc


def _auth(args):
    token = getattr(args, "token", None) or os.environ.get("ARTEX_CONTROL_TOKEN")
    if not token:
        raise CliError(EXIT_OPERATIONAL, "provide --token or ARTEX_CONTROL_TOKEN")
    return token


def _base_url(args):
    return getattr(args, "url", None) or os.environ.get("ARTEX_CONTROL_URL") or DEFAULT_URL


def load_policy_document(path):
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise CliError(EXIT_OPERATIONAL, "policy file unavailable") from exc
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise CliError(EXIT_POLICY, "invalid policy YAML") from exc
    if not isinstance(doc, dict):
        raise CliError(EXIT_POLICY, "policy must be a YAML mapping")
    return doc


def load_trusted_keys_file(path):
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CliError(EXIT_POLICY, "trusted keys file is invalid") from exc
    if isinstance(raw, dict) and isinstance(raw.get("keys"), dict):
        raw = raw["keys"]
    if not isinstance(raw, dict) or not raw:
        raise CliError(EXIT_POLICY, "trusted keys must be a non-empty mapping")
    keys = {}
    for key_id, value in raw.items():
        if not isinstance(key_id, str) or not key_id or not isinstance(value, str):
            raise CliError(EXIT_POLICY, "invalid trusted key entry")
        try:
            raw_key = base64.b64decode(value, validate=True)
            if len(raw_key) != 32:
                raise ValueError("invalid key length")
            keys[key_id] = Ed25519PublicKey.from_public_bytes(raw_key)
        except Exception as exc:
            raise CliError(EXIT_POLICY, "invalid trusted Ed25519 key") from exc
    return keys


def report_exit_code(report, fail_on=None):
    status = report.get("status")
    if status == "awaiting_approval":
        return EXIT_APPROVAL
    if status == "policy_error":
        return EXIT_POLICY
    if status != "completed":
        return EXIT_OPERATIONAL
    retest = report.get("retest") if isinstance(report.get("retest"), dict) else None
    if retest:
        outcome = retest.get("outcome")
        if outcome == "fixed":
            return EXIT_OK
        if outcome == "still_reproducible":
            effective_fail_on = fail_on or report.get("fail_on") or "low"
            return EXIT_FINDINGS if scan_service.gate_failed(report.get("findings") or [], effective_fail_on) else EXIT_OK
        return EXIT_OPERATIONAL
    effective_fail_on = fail_on or report.get("fail_on") or "low"
    if scan_service.gate_failed(report.get("findings") or [], effective_fail_on):
        return EXIT_FINDINGS
    return EXIT_OK


def _write_output(path, content, *, binary=False):
    if path in (None, "-"):
        if binary:
            sys.stdout.buffer.write(content)
        else:
            sys.stdout.write(content)
            if content and not content.endswith("\n"):
                sys.stdout.write("\n")
        return None
    target = Path(path)
    if target.parent and not target.parent.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
    if binary:
        target.write_bytes(content)
    else:
        target.write_text(content, encoding="utf-8")
    return str(target)


def _submit_scan(args, *, retest_of=None):
    token = _auth(args)
    base_url = _base_url(args)
    policy = load_policy_document(args.policy)
    payload = {
        "policy": policy,
        "target": args.target,
        "mode": args.mode,
        "fail_on": args.fail_on,
    }
    if args.mode == "discover":
        payload["discover"] = {
            "max_pages": getattr(args, "max_pages", None) or scan_service.DISCOVERY_DEFAULT_MAX_PAGES,
            "max_depth": scan_service.DISCOVERY_DEFAULT_MAX_DEPTH if getattr(args, "max_depth", None) is None else args.max_depth,
        }
    if retest_of is not None:
        payload["retest_of_finding_id"] = retest_of
    diff_files_file = getattr(args, "diff_files_file", None)
    diff_patch_file = getattr(args, "diff_patch_file", None)
    openapi_file = getattr(args, "openapi_file", None)
    sbom_file = getattr(args, "sbom_file", None)
    diff_base = getattr(args, "diff_base", None)
    diff_head = getattr(args, "diff_head", None) or "HEAD"
    repo_dir = getattr(args, "repo_dir", None) or "."
    diff_lines = None
    if diff_files_file:
        try:
            diff_lines = [line.strip() for line in Path(diff_files_file).read_text(encoding="utf-8").splitlines() if line.strip()]
        except OSError as exc:
            raise CliError(EXIT_OPERATIONAL, "diff files input unavailable") from exc
    source_requested = bool(diff_patch_file or openapi_file or sbom_file or diff_base)
    if source_requested:
        def _read_input(path_value, label, max_bytes):
            try:
                raw = Path(path_value).read_bytes()
            except OSError as exc:
                raise CliError(EXIT_OPERATIONAL, f"{label} input unavailable") from exc
            if len(raw) > max_bytes:
                raise CliError(EXIT_USAGE, f"{label} input exceeds size limit")
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise CliError(EXIT_USAGE, f"{label} input must be UTF-8") from exc
        diff_patch = _read_input(diff_patch_file, "diff patch", source_context.MAX_DIFF_BYTES) if diff_patch_file else None
        openapi_text = _read_input(openapi_file, "openapi", source_context.MAX_OPENAPI_BYTES) if openapi_file else None
        sbom_text = _read_input(sbom_file, "sbom", source_context.MAX_SBOM_BYTES) if sbom_file else None
        if diff_base:
            try:
                git_files, git_patch = source_context.collect_git_diff(repo_dir, diff_base, diff_head)
            except source_context.SourceContextError as exc:
                raise CliError(EXIT_OPERATIONAL, "git diff base/head unavailable") from exc
            diff_lines = sorted(set(diff_lines or []) | set(git_files))
            if diff_patch is None:
                diff_patch = git_patch
        try:
            payload["source_context"] = source_context.build_source_context(
                diff_files=diff_lines,
                diff_patch=diff_patch,
                openapi=openapi_text,
                sbom=sbom_text,
            )
        except source_context.SourceContextError as exc:
            raise CliError(EXIT_USAGE, f"invalid source context: {exc}") from exc
    elif diff_lines is not None:
        payload["diff_files"] = diff_lines
    idempotency_key = args.idempotency_key or f"ci-{uuid.uuid4().hex}"
    headers = {"Idempotency-Key": idempotency_key}
    if getattr(args, "correlation_id", None):
        headers["X-Correlation-Id"] = args.correlation_id
    status, response_headers, scan = _http(base_url, token, "POST", "/control/scans", body=payload, headers=headers, timeout=args.wait_seconds + 30)
    if not isinstance(scan, dict) or not scan.get("id"):
        raise CliError(EXIT_OPERATIONAL, "control returned an invalid scan response")
    replay = bool(scan.get("idempotent_replay"))
    scan_id = scan["id"]
    deadline = time.monotonic() + max(float(args.wait_seconds), 0.0)
    while scan.get("status") in ("queued", "running") and time.monotonic() < deadline:
        time.sleep(0.5)
        _, _, scan = _http(base_url, token, "GET", f"/control/scans/{urllib.parse.quote(scan_id, safe='')}", timeout=30)
    if scan.get("status") in ("queued", "running"):
        raise CliError(EXIT_OPERATIONAL, "scan wait timeout")
    report_query = urllib.parse.urlencode({"format": "json", "fail_on": args.fail_on})
    _, _, report = _http(base_url, token, "GET", f"/control/scans/{urllib.parse.quote(scan_id, safe='')}/report?{report_query}", timeout=60)
    if not isinstance(report, dict):
        raise CliError(EXIT_OPERATIONAL, "control returned an invalid report")
    exit_code = report_exit_code(report, args.fail_on)
    output = args.output
    report_format = args.format
    if report_format == "markdown":
        _, _, body = _http(base_url, token, "GET", f"/control/scans/{urllib.parse.quote(scan_id, safe='')}/report?{urllib.parse.urlencode({'format': 'markdown', 'fail_on': args.fail_on})}", timeout=60, raw=True)
        report_content = body.decode("utf-8", "replace")
    elif report_format == "sarif":
        _, _, body = _http(base_url, token, "GET", f"/control/scans/{urllib.parse.quote(scan_id, safe='')}/export?format=sarif", timeout=60, raw=True)
        report_content = body.decode("utf-8", "replace")
    else:
        report_content = json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    if output is None or output == "-":
        _write_output(output, report_content)
    else:
        written = _write_output(output, report_content)
        summary = {
            "scan_id": report.get("scan_id"),
            "status": report.get("status"),
            "mode": report.get("mode"),
            "exit_code": exit_code,
            "findings_count": (report.get("summary") or {}).get("findings_count", 0),
            "bundle_available": bool(report.get("bundle_available")),
            "output": written,
            "correlation_id": report.get("correlation_id"),
            "idempotent_replay": replay or bool(scan.get("idempotent_replay")),
        }
        print(json.dumps(summary, ensure_ascii=False, sort_keys=True))
    return exit_code


def cmd_scan(args):
    return _submit_scan(args)


def cmd_retest(args):
    try:
        finding_id = int(args.finding_id)
    except (TypeError, ValueError) as exc:
        raise CliError(EXIT_USAGE, "--finding-id must be a positive integer") from exc
    if isinstance(args.finding_id, bool) or finding_id <= 0:
        raise CliError(EXIT_USAGE, "--finding-id must be a positive integer")
    return _submit_scan(args, retest_of=finding_id)


def cmd_report(args):
    token = _auth(args)
    base_url = _base_url(args)
    scan_id = args.scan_id
    params = {"format": "json"}
    if args.fail_on:
        params["fail_on"] = args.fail_on
    _, _, report = _http(base_url, token, "GET", f"/control/scans/{urllib.parse.quote(scan_id, safe='')}/report?{urllib.parse.urlencode(params)}", timeout=60)
    if not isinstance(report, dict):
        raise CliError(EXIT_OPERATIONAL, "control returned an invalid report")
    effective_fail_on = args.fail_on or report.get("fail_on") or "low"
    exit_code = report_exit_code(report, effective_fail_on)
    if args.format == "markdown":
        md_params = {"format": "markdown", "fail_on": effective_fail_on}
        _, _, body = _http(base_url, token, "GET", f"/control/scans/{urllib.parse.quote(scan_id, safe='')}/report?{urllib.parse.urlencode(md_params)}", timeout=60, raw=True)
        content = body.decode("utf-8", "replace")
    elif args.format == "sarif":
        _, _, body = _http(base_url, token, "GET", f"/control/scans/{urllib.parse.quote(scan_id, safe='')}/export?format=sarif", timeout=60, raw=True)
        content = body.decode("utf-8", "replace")
    else:
        content = json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    output = args.output
    if output is None or output == "-":
        _write_output(output, content)
    else:
        written = _write_output(output, content)
        print(json.dumps({
            "scan_id": report.get("scan_id"),
            "status": report.get("status"),
            "exit_code": exit_code,
            "findings_count": (report.get("summary") or {}).get("findings_count", 0),
            "output": written,
            "correlation_id": report.get("correlation_id"),
        }, ensure_ascii=False, sort_keys=True))
    return exit_code


def _verify_bundle(args):
    bundle = Path(args.bundle)
    if not bundle.is_file():
        raise CliError(EXIT_OPERATIONAL, "bundle file not found")
    cmd = [sys.executable, str(ROOT / "scripts" / "evidence_verify.py"), str(bundle), "--json"]
    if args.sha256:
        cmd.extend(["--sha256", args.sha256])
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=False)
    if proc.returncode == 2:
        raise CliError(EXIT_USAGE, "invalid verify usage")
    content = proc.stdout
    try:
        parsed = json.loads(content) if content.strip() else {"outcome": "fail" if proc.returncode else "pass"}
    except json.JSONDecodeError:
        parsed = {"outcome": "fail" if proc.returncode else "pass", "error": "invalid verifier output"}
    rendered = json.dumps(parsed, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    if args.output:
        _write_output(args.output, rendered)
    else:
        _write_output("-", rendered)
    return EXIT_OK if proc.returncode == 0 else EXIT_OPERATIONAL


def _verify_policy(args):
    if not args.trusted_keys:
        raise CliError(EXIT_USAGE, "--trusted-keys is required with --policy")
    doc = load_policy_document(args.policy)
    keys = load_trusted_keys_file(args.trusted_keys)
    try:
        body = scope_policy.verify_policy(doc, trusted_keys=keys, require_signature=True, check_time=True, schema_check=True)
        digest = scope_policy.policy_digest(body)
        result = {
            "schema_version": "artex.policy-verify/v1",
            "outcome": "pass",
            "policy_digest": digest,
            "policy_name": body["metadata"]["name"],
            "target_checked": False,
        }
        if args.target:
            target = scan_service.parse_target_url(args.target)
            mode = args.mode or "quick"
            allowed, skipped = scan_service.build_probe_plan(body, target, mode)
            result.update({
                "target_checked": True,
                "target_url": target["origin"],
                "mode": mode,
                "allowed_probes": [item["path"] for item in allowed],
                "skipped_by_policy": [item["path"] for item in skipped],
            })
    except (scan_service.ScanPolicyError, scope_policy.ScopePolicyError):
        raise CliError(EXIT_POLICY, "policy or target validation failed")
    rendered = json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    if args.output:
        _write_output(args.output, rendered)
    else:
        _write_output("-", rendered)
    return EXIT_OK


def cmd_export(args):
    fmt = args.format
    modes = sum([
        bool(args.scan_id),
        bool(args.input),
        bool(args.task_id or args.project),
    ])
    if modes != 1:
        raise CliError(EXIT_USAGE, "use exactly one of --scan-id, --input or --task-id/--project")
    try:
        if args.input:
            input_path = Path(args.input)
            if not input_path.is_file():
                raise CliError(EXIT_OPERATIONAL, "input file not found")
            try:
                if fmt == "sarif":
                    report = json.loads(input_path.read_text(encoding="utf-8"))
                    if not isinstance(report, dict) or report.get("schema_version") != scan_service.REPORT_SCHEMA:
                        raise CliError(EXIT_OPERATIONAL, "input is not an artex.scan-report/v1 JSON")
                    content = export_formats.render_sarif_json(export_formats.sarif_from_report(report))
                else:
                    anchor_value = args.anchor
                    if not anchor_value:
                        sibling = input_path.with_suffix(".head")
                        if sibling.is_file():
                            anchor_value = str(sibling)
                    if not anchor_value or not Path(anchor_value).is_file():
                        raise CliError(EXIT_OPERATIONAL, "anchor file is required for offline OCSF export")
                    verification = audit_ledger.verify_ledger(str(input_path), anchor_path=str(anchor_value), require_anchor=True)
                    if not verification.ok:
                        raise CliError(EXIT_OPERATIONAL, "ledger verification failed")
                    events = audit_ledger.query_events(
                        str(input_path), anchor_path=str(anchor_value), verify=True, redact=True
                    )
                    content = export_formats.render_ocsf_jsonl(events, source=args.source)
            except export_formats.ExportError as exc:
                raise CliError(EXIT_OPERATIONAL, str(exc)) from exc
            except (OSError, json.JSONDecodeError) as exc:
                raise CliError(EXIT_OPERATIONAL, "invalid export input") from exc
            _write_output(args.output, content)
            return EXIT_OK
        token = _auth(args)
        base_url = _base_url(args)
        if args.scan_id:
            path = f"/control/scans/{urllib.parse.quote(args.scan_id, safe='')}/export?format={fmt}"
        else:
            if fmt != "sarif":
                raise CliError(EXIT_USAGE, "online --task-id/--project export supports only --format sarif")
            params = {"format": "sarif"}
            if args.task_id:
                params["task_id"] = args.task_id
            if args.project:
                params["project"] = args.project
            path = "/control/evidence/export?" + urllib.parse.urlencode(params)
        _, _, body = _http(base_url, token, "GET", path, timeout=120, raw=True)
        _write_output(args.output, body, binary=True)
        return EXIT_OK
    except export_formats.ExportError as exc:
        raise CliError(EXIT_OPERATIONAL, str(exc)) from exc


def cmd_verify(args):
    if args.bundle:
        return _verify_bundle(args)
    if args.policy:
        return _verify_policy(args)
    raise CliError(EXIT_USAGE, "provide --bundle or --policy")


def _add_common_http(parser):
    parser.add_argument("--url", default=None, help="control gateway base URL (or ARTEX_CONTROL_URL)")
    parser.add_argument("--token", default=None, help="service token (or ARTEX_CONTROL_TOKEN)")


def cmd_baseline(args):
    token = _auth(args)
    base_url = _base_url(args)
    if args.baseline_id:
        status, _, body = _http(base_url, token, "GET", f"/control/evidence/baselines/{urllib.parse.quote(str(args.baseline_id), safe='')}", timeout=60)
    elif args.create:
        if not args.project:
            raise CliError(EXIT_USAGE, "--project is required with --create")
        status, _, body = _http(base_url, token, "POST", "/control/evidence/baselines", body={"project": args.project, "note": args.note or ""}, timeout=60)
    else:
        query = urllib.parse.urlencode({"project": args.project}) if args.project else ""
        status, _, body = _http(base_url, token, "GET", "/control/evidence/baselines" + ("?" + query if query else ""), timeout=60)
    _write_output(args.output, json.dumps(body, ensure_ascii=False, indent=2, sort_keys=True))
    return EXIT_OK


def cmd_finding_status(args):
    token = _auth(args)
    base_url = _base_url(args)
    try:
        finding_id = int(args.finding_id)
    except (TypeError, ValueError) as exc:
        raise CliError(EXIT_USAGE, "--finding-id must be a positive integer") from exc
    if isinstance(args.finding_id, bool) or finding_id <= 0:
        raise CliError(EXIT_USAGE, "--finding-id must be a positive integer")
    payload = {"status": args.status, "note": args.note or ""}
    if args.status == "risk_accepted":
        payload.update({
            "owner": args.owner or "",
            "justification": args.justification or "",
            "compensation": args.compensation or "",
            "expires_at": args.expires_at or "",
        })
    if args.evidence_id is not None:
        payload["evidence_id"] = args.evidence_id
    _, _, body = _http(base_url, token, "POST", f"/control/evidence/findings/{finding_id}/status", body=payload, timeout=60)
    _write_output(args.output, json.dumps(body, ensure_ascii=False, indent=2, sort_keys=True))
    return EXIT_OK


def cmd_mapping(args):
    token = _auth(args)
    base_url = _base_url(args)
    try:
        raw = Path(args.file).read_text(encoding="utf-8")
    except OSError as exc:
        raise CliError(EXIT_OPERATIONAL, "mapping input unavailable") from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise CliError(EXIT_USAGE, "mapping input must be valid JSON") from exc
    if not isinstance(doc, dict):
        raise CliError(EXIT_USAGE, "mapping input must be a JSON object")
    mapping_doc = doc.get("risk_mapping") if isinstance(doc.get("risk_mapping"), dict) else doc
    _, _, body = _http(
        base_url, token, "POST", f"/control/evidence/findings/{urllib.parse.quote(str(args.finding_id), safe='')}/mapping",
        body={"risk_mapping": mapping_doc}, timeout=60,
    )
    _write_output(args.output, json.dumps(body, ensure_ascii=False, indent=2, sort_keys=True))
    return EXIT_OK


def cmd_usage(args):
    token = _auth(args)
    base_url = _base_url(args)
    path = "/control/usage/daily" if args.daily else "/control/usage/summary"
    params = {}
    for key in ("project", "model", "source", "day_from", "day_to"):
        value = getattr(args, key, None)
        if value:
            params[key] = value
    if not args.daily and getattr(args, "task_id", None):
        params["task_id"] = args.task_id
    query = urllib.parse.urlencode(params)
    _, _, body = _http(base_url, token, "GET", path + ("?" + query if query else ""), timeout=60)
    _write_output(args.output, json.dumps(body, ensure_ascii=False, indent=2, sort_keys=True))
    return EXIT_OK


def add_usage_options(parser):
    _add_common_http(parser)
    parser.add_argument("--task-id", default=None)
    parser.add_argument("--project", default=None)
    parser.add_argument("--model", default=None)
    parser.add_argument("--source", choices=("llm", "scan"), default=None)
    parser.add_argument("--day-from", default=None)
    parser.add_argument("--day-to", default=None)
    parser.add_argument("--daily", action="store_true")
    parser.add_argument("--output", default=None)


def add_scan_options(parser):
    _add_common_http(parser)
    parser.add_argument("--policy", required=True, help="signed .artex-scope.yaml policy file")
    parser.add_argument("--target", required=True, help="target origin URL (http/https, no path/query/userinfo)")
    parser.add_argument("--mode", choices=("quick", "deep", "root", "discover"), default="quick")
    parser.add_argument("--max-pages", type=int, default=None, help="discover mode: max allowed pages/probes (1-100, default 25)")
    parser.add_argument("--max-depth", type=int, default=None, help="discover mode: max link depth (0-5, default 2)")
    parser.add_argument("--output", default=None, help="report output file or '-' for stdout")
    parser.add_argument("--format", choices=("json", "markdown", "sarif"), default="json")
    parser.add_argument("--fail-on", choices=("none", "info", "low", "medium", "high", "critical"), default="low")
    parser.add_argument("--idempotency-key", default=None)
    parser.add_argument("--correlation-id", default=None)
    parser.add_argument("--diff-files-file", default=None, help="newline-separated changed repo files for safe diff-scoped probes")
    parser.add_argument("--diff-patch-file", default=None, help="unified diff/patch file (parsed locally; only minimal metadata is sent)")
    parser.add_argument("--openapi-file", default=None, help="OpenAPI/Swagger JSON/YAML file to derive endpoints/parameters")
    parser.add_argument("--sbom-file", default=None, help="CycloneDX JSON SBOM to prioritize components")
    parser.add_argument("--diff-base", default=None, help="base git ref for local diff metadata (with --diff-head)")
    parser.add_argument("--diff-head", default="HEAD", help="head git ref for --diff-base (default HEAD)")
    parser.add_argument("--repo-dir", default=".", help="local git repository for --diff-base/--diff-head")
    parser.add_argument("--wait-seconds", type=float, default=DEFAULT_TIMEOUT)


def build_parser():
    parser = argparse.ArgumentParser(description="ARTEX CI CLI — non-interactive scans, reports and verification")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="run a deterministic quick/deep/root/discover scan through the engine")
    add_scan_options(scan)
    scan.set_defaults(func=cmd_scan)

    retest = sub.add_parser("retest", help="rerun a stored verification recipe for a prior finding")
    add_scan_options(retest)
    retest.add_argument("--finding-id", required=True)
    retest.set_defaults(func=cmd_retest)

    baseline = sub.add_parser("baseline", help="create/list/show finding baselines per project")
    _add_common_http(baseline)
    baseline.add_argument("--project", default=None)
    baseline.add_argument("--create", action="store_true")
    baseline.add_argument("--note", default="")
    baseline.add_argument("--baseline-id", default=None)
    baseline.add_argument("--output", default=None)
    baseline.set_defaults(func=cmd_baseline)

    usage = sub.add_parser("usage", help="query reproducible usage/cost ledger summary or daily aggregates")
    add_usage_options(usage)
    usage.set_defaults(func=cmd_usage)

    finding_status = sub.add_parser("finding-status", help="transition finding status or accept risk with owner/expiry")
    _add_common_http(finding_status)
    finding_status.add_argument("--finding-id", required=True)
    finding_status.add_argument("--status", choices=("open", "confirmed", "fixed", "risk_accepted"), required=True)
    finding_status.add_argument("--owner", default="")
    finding_status.add_argument("--justification", default="")
    finding_status.add_argument("--compensation", default="")
    finding_status.add_argument("--expires-at", default="")
    finding_status.add_argument("--evidence-id", default=None)
    finding_status.add_argument("--note", default="")
    finding_status.add_argument("--output", default=None)
    finding_status.set_defaults(func=cmd_finding_status)

    mapping = sub.add_parser("mapping", help="set/replace optional risk mapping (ASVS/WSTG/CWE/CVSS/EPSS/KEV) for a finding")
    _add_common_http(mapping)
    mapping.add_argument("--finding-id", required=True)
    mapping.add_argument("--file", required=True, help="JSON file with risk_mapping (or wrapper {risk_mapping: {...}})")
    mapping.add_argument("--output", default=None)
    mapping.set_defaults(func=cmd_mapping)

    report = sub.add_parser("report", help="fetch a scan report as JSON or Markdown")
    _add_common_http(report)
    report.add_argument("--scan-id", required=True)
    report.add_argument("--output", default=None)
    report.add_argument("--format", choices=("json", "markdown", "sarif"), default="json")
    report.add_argument("--fail-on", choices=("none", "info", "low", "medium", "high", "critical"), default=None)
    report.set_defaults(func=cmd_report)

    export = sub.add_parser("export", help="export findings as SARIF 2.1.0 or audit/egress events as OCSF 1.10")
    _add_common_http(export)
    export.add_argument("--format", choices=("sarif", "ocsf"), required=True)
    export.add_argument("--scan-id", default=None)
    export.add_argument("--task-id", default=None)
    export.add_argument("--project", default=None)
    export.add_argument("--input", default=None)
    export.add_argument("--anchor", default=None)
    export.add_argument("--source", choices=("control", "egress", "ledger", "audit"), default="ledger")
    export.add_argument("--output", default=None)
    export.set_defaults(func=cmd_export)

    verify = sub.add_parser("verify", help="verify an offline evidence bundle or signed policy")
    group = verify.add_mutually_exclusive_group(required=True)
    group.add_argument("--bundle", help="evidence bundle ZIP")
    group.add_argument("--policy", help="signed scope policy YAML")
    verify.add_argument("--trusted-keys", default=None, help="trusted Ed25519 keys JSON (required with --policy)")
    verify.add_argument("--sha256", default=None, help="optional expected bundle SHA-256")
    verify.add_argument("--target", default=None, help="optional target origin to validate against policy")
    verify.add_argument("--mode", choices=("quick", "deep", "root", "discover"), default="quick")
    verify.add_argument("--output", default=None)
    verify.set_defaults(func=cmd_verify)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except CliError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return exc.code


if __name__ == "__main__":
    raise SystemExit(main())
