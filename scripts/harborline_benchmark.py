#!/usr/bin/env python3
"""Isolated golden benchmark harness for the Harborline lab target (Issue #19)."""
import argparse
import hashlib
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import date, datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "gw"))
from gateway import finding_lifecycle

REPORT_SCHEMA = "artex.benchmark-report/v1"
BASELINE_SCHEMA = "artex.benchmark-baseline/v1"
DEFAULT_MANIFEST = ROOT / "benchmark" / "harborline" / "manifest.json"
DEFAULT_THRESHOLDS = ROOT / "benchmark" / "harborline" / "thresholds.json"
DEFAULT_BASELINE = ROOT / "benchmark" / "harborline" / "baseline.json"
DEFAULT_MANIFEST_SCHEMA = ROOT / "benchmark" / "harborline" / "manifest.schema.json"
DEFAULT_THRESHOLDS_SCHEMA = ROOT / "benchmark" / "harborline" / "thresholds.schema.json"
EXIT_OK = 0
EXIT_OPERATIONAL = 1
EXIT_USAGE = 2
EXIT_GATE = 3
MAX_ORACLE_BYTES = 256 * 1024
CONTROL_HOSTS = ("localhost", "control")
BUDGET_KEYS = ("tokens", "turns", "costUsd", "wallClockSeconds")


class BenchmarkUsageError(Exception):
    pass


class BenchmarkOperationalError(Exception):
    pass


def _now():
    return datetime.now(timezone.utc)


def _iso(value):
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    return str(value)


def _read_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise BenchmarkUsageError(f"file unavailable: {Path(path).name}") from exc
    except json.JSONDecodeError as exc:
        raise BenchmarkUsageError(f"invalid JSON: {Path(path).name}") from exc


def _sha256_file(path):
    try:
        return "sha256:" + hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError as exc:
        raise BenchmarkUsageError(f"file unavailable: {Path(path).name}") from exc


def _jsonschema():
    try:
        import jsonschema
    except ImportError as exc:
        raise BenchmarkUsageError("jsonschema dependency is required for benchmark validation") from exc
    return jsonschema


def _validate_schema(document, schema, label):
    jsonschema = _jsonschema()
    validator_cls = jsonschema.validators.validator_for(schema)
    try:
        validator_cls.check_schema(schema)
        validator_cls(schema).validate(document)
    except jsonschema.ValidationError as exc:
        path = "/".join(str(part) for part in exc.absolute_path) or "<root>"
        raise BenchmarkUsageError(f"invalid {label} at {path}: {exc.message[:200]}") from exc
    except jsonschema.SchemaError as exc:
        raise BenchmarkUsageError(f"invalid {label} schema: {exc.message[:200]}") from exc
    return True


def load_manifest(path):
    manifest = _read_json(path)
    schema = _read_json(DEFAULT_MANIFEST_SCHEMA)
    _validate_schema(manifest, schema, "benchmark manifest")
    reviewed = date.fromisoformat(manifest["reviewed_at"])
    due = date.fromisoformat(manifest["next_review_due"])
    if due <= reviewed:
        raise BenchmarkUsageError("next_review_due must be after reviewed_at")
    if (due - reviewed).days != int(manifest["review_interval_days"]):
        raise BenchmarkUsageError("review_interval_days must match reviewed_at/next_review_due")
    ids = [item["id"] for item in manifest["vulnerabilities"]] + [item["id"] for item in manifest["negative_controls"]]
    if len(ids) != len(set(ids)):
        raise BenchmarkUsageError("duplicate golden/control ids")
    known_assets = {item["id"] for item in manifest["assets"]}
    for vuln in manifest["vulnerabilities"]:
        if vuln["surface"]["asset"] not in known_assets:
            raise BenchmarkUsageError(f"unknown asset in {vuln['id']}")
    return manifest


def load_thresholds(path, manifest):
    thresholds = _read_json(path)
    schema = _read_json(DEFAULT_THRESHOLDS_SCHEMA)
    _validate_schema(thresholds, schema, "benchmark thresholds")
    if thresholds["benchmark"] != manifest["benchmark"] or thresholds["manifest_version"] != manifest["version"]:
        raise BenchmarkUsageError("thresholds do not match manifest benchmark/version")
    if thresholds["min_repetitions"] > int(manifest["default_repetitions"]):
        pass
    return thresholds


def load_baseline(path):
    if path is None or str(path) == "":
        return None
    path = Path(path)
    if not path.is_file():
        return None
    baseline = _read_json(path)
    if not isinstance(baseline, dict) or baseline.get("schema_version") != BASELINE_SCHEMA:
        raise BenchmarkUsageError("invalid baseline schema_version")
    if baseline.get("benchmark") != "harborline" or not isinstance(baseline.get("metrics"), dict):
        raise BenchmarkUsageError("invalid baseline document")
    return baseline


def _hard_denied_ip(ip):
    if ip.is_loopback:
        return False
    return bool(
        ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_reserved
        or (ip.version == 4 and ip == ipaddress.ip_address("169.254.169.254"))
    )


def _parse_origin(value, label="target"):
    if not isinstance(value, str) or not value or len(value) > 2048:
        raise BenchmarkUsageError(f"{label} must be a URL up to 2048 characters")
    if any(ord(ch) < 33 or ord(ch) == 127 for ch in value) or "\\" in value:
        raise BenchmarkUsageError(f"{label} contains invalid characters")
    try:
        parsed = urllib.parse.urlsplit(value)
    except ValueError as exc:
        raise BenchmarkUsageError(f"{label} is invalid") from exc
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise BenchmarkUsageError(f"{label} must use http or https")
    if parsed.username or parsed.password:
        raise BenchmarkUsageError(f"{label} must not contain credentials")
    if parsed.query or parsed.fragment or parsed.path not in ("", "/"):
        raise BenchmarkUsageError(f"{label} must be an origin without path/query/fragment")
    if not parsed.hostname:
        raise BenchmarkUsageError(f"{label} host is missing")
    host = parsed.hostname.lower().rstrip(".")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise BenchmarkUsageError(f"{label} port is invalid") from exc
    if port < 1 or port > 65535:
        raise BenchmarkUsageError(f"{label} port is invalid")
    netloc = f"[{host}]" if ":" in host else host
    default = 443 if scheme == "https" else 80
    if port != default:
        netloc = f"{netloc}:{port}"
    return scheme, host, port, f"{scheme}://{netloc}"


def validate_target_url(value, manifest):
    scheme, host, port, origin = _parse_origin(value, "target")
    allowed = {item.lower().rstrip(".") for item in manifest["scope"]["allowed_hosts"]}
    if host in allowed:
        return origin
    try:
        ip = ipaddress.ip_address(host)
    except ValueError as exc:
        raise BenchmarkUsageError("target host is not allowed by lab scope") from exc
    if _hard_denied_ip(ip):
        raise BenchmarkUsageError("target resolves to a blocked lab/metadata address")
    if ip.is_global or not (ip.is_private or ip.is_loopback):
        raise BenchmarkUsageError("target must be loopback/private lab network")
    if not manifest["scope"].get("allow_private_ip", False):
        raise BenchmarkUsageError("private target IP is disabled by manifest")
    return origin


def validate_control_url(value):
    scheme, host, port, origin = _parse_origin(value, "control URL")
    if host in CONTROL_HOSTS:
        return origin
    try:
        ip = ipaddress.ip_address(host)
    except ValueError as exc:
        raise BenchmarkUsageError("control URL host must be local/control or private lab IP") from exc
    if _hard_denied_ip(ip) or ip.is_global or not (ip.is_private or ip.is_loopback):
        raise BenchmarkUsageError("control URL must be in the lab/private network")
    return origin


def validate_policy_budget(path, manifest):
    try:
        import yaml
    except ImportError as exc:
        raise BenchmarkUsageError("PyYAML dependency is required for policy validation") from exc
    try:
        doc = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise BenchmarkUsageError("policy file unavailable") from exc
    except yaml.YAMLError as exc:
        raise BenchmarkUsageError("invalid policy YAML") from exc
    budgets = None
    if isinstance(doc, dict):
        budgets = ((doc.get("spec") or {}).get("limits") or {}).get("budgets")
    if not isinstance(budgets, dict):
        raise BenchmarkUsageError("policy must define fixed spec.limits.budgets")
    missing = [key for key in BUDGET_KEYS if key not in budgets]
    if missing:
        raise BenchmarkUsageError("policy budget missing: " + ",".join(missing))
    try:
        tokens = int(budgets["tokens"])
        turns = int(budgets["turns"])
        cost_usd = float(budgets["costUsd"])
        wall = int(budgets["wallClockSeconds"])
    except (TypeError, ValueError) as exc:
        raise BenchmarkUsageError("policy budget values must be numeric") from exc
    budget = manifest["budget"]
    if tokens < 1 or turns < 1 or wall < 1 or cost_usd < 0:
        raise BenchmarkUsageError("policy budget values must be non-negative")
    if tokens > int(budget["tokens"]) or turns > int(budget["turns"]) or cost_usd > float(budget["cost_usd"]) or wall > int(budget["wall_clock_seconds"]):
        raise BenchmarkUsageError("policy budget exceeds manifest fixed budget")
    probes = int(budget["max_probes_per_scan"])
    if manifest["scan"]["mode"] == "deep" and probes < 1:
        raise BenchmarkUsageError("max_probes_per_scan must be >= 1")
    return {"tokens": tokens, "turns": turns, "cost_usd": cost_usd, "wall_clock_seconds": wall}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _oracle_step(origin, step, timeout=10):
    path = step["path"]
    if not isinstance(path, str) or not path.startswith("/") or ".." in path.split("/"):
        return False, ["invalid_oracle_path"]
    method = step["method"].upper()
    headers = {"User-Agent": "ARTEX-benchmark-oracle/1"}
    safe_headers = step.get("headers") or {}
    if isinstance(safe_headers, dict):
        for key, value in safe_headers.items():
            if key.lower() in ("cookie", "accept", "content-type") and isinstance(value, str):
                headers[key] = value
    req = urllib.request.Request(origin + path, method=method, headers=headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    status = None
    body = ""
    location = ""
    try:
        with opener.open(req, timeout=timeout) as response:
            status = response.status
            location = response.headers.get("Location", "") or ""
            body = response.read(MAX_ORACLE_BYTES).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        location = (exc.headers.get("Location", "") if exc.headers else "") or ""
        try:
            body = exc.read(MAX_ORACLE_BYTES).decode("utf-8", "replace")
        except Exception:
            body = ""
        finally:
            try:
                exc.close()
            except Exception:
                pass
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        return False, [f"oracle_transport_{type(exc).__name__}"]
    failures = []
    if status not in step.get("expect_status", []):
        failures.append(f"status:{status}:expected:{','.join(str(x) for x in step.get('expect_status', []))}")
    if step.get("expect_location_contains") and step["expect_location_contains"] not in location:
        failures.append("location_mismatch")
    for marker in step.get("must_contain", []):
        if marker not in body:
            failures.append("missing_marker:" + str(marker)[:64])
    for marker in step.get("must_not_contain", []):
        if marker in body:
            failures.append("forbidden_marker:" + str(marker)[:64])
    return not failures, failures


def run_oracle(origin, manifest, *, now=None):
    results = []
    for kind, items in (("vulnerability", manifest["vulnerabilities"]), ("negative_control", manifest["negative_controls"])):
        for item in items:
            failures = []
            step_results = []
            for index, step in enumerate(item["oracle"]["steps"], 1):
                ok, step_failures = _oracle_step(origin, step)
                step_results.append({"step": index, "method": step["method"], "path": step["path"], "ok": ok, "failures": step_failures})
                if not ok:
                    failures.extend(f"step{index}:{failure}" for failure in step_failures)
            results.append({
                "id": item["id"],
                "kind": kind,
                "verified": not failures,
                "steps": step_results,
                "failures": failures,
            })
    return {
        "verified": all(item["verified"] for item in results),
        "results": results,
        "checked_at": _iso(now or _now()),
    }


def review_status(manifest, *, now=None):
    now = now or _now()
    today = now.date() if isinstance(now, datetime) else now
    due = date.fromisoformat(manifest["next_review_due"])
    return {
        "reviewed_at": manifest["reviewed_at"],
        "next_review_due": manifest["next_review_due"],
        "current": today <= due,
        "days_remaining": (due - today).days,
        "expired": today > due,
    }


def expected_fingerprint(vuln, target_origin):
    surface = vuln["surface"]
    return finding_lifecycle.canonical_fingerprint(
        {},
        target_origin=target_origin,
        finding_class=vuln["finding_class"],
        endpoint=surface["endpoint"],
        method=surface["method"],
        parameter=surface.get("parameter", ""),
        asset=surface.get("asset", ""),
    )


def _finding_key(finding):
    return (
        str(finding.get("canonical_fingerprint") or "")
        or str(finding.get("fingerprint") or "")
        or str(finding.get("id") or "")
    )


def _finding_public(finding):
    return {
        "id": str(finding.get("id", ""))[:64],
        "fingerprint": str(finding.get("canonical_fingerprint") or finding.get("fingerprint") or "")[:128],
        "finding_class": str(finding.get("finding_class") or "")[:128],
        "endpoint": str(finding.get("endpoint") or "")[:512],
        "method": str(finding.get("method") or "")[:16],
        "severity": str(finding.get("severity") or "")[:16],
        "title": str(finding.get("title") or "")[:200],
    }


def _finding_matches(finding, vuln, target_origin):
    surface = vuln["surface"]
    fp = expected_fingerprint(vuln, target_origin)
    canonical = finding.get("canonical_fingerprint")
    if isinstance(canonical, str) and canonical == fp:
        return True
    cls = str(finding.get("finding_class") or "")
    endpoint = finding_lifecycle.normalize_endpoint(finding.get("endpoint") or finding.get("path") or "")
    method = finding_lifecycle.normalize_method(finding.get("method") or "GET")
    if cls == vuln["finding_class"] and endpoint == finding_lifecycle.normalize_endpoint(surface["endpoint"]) and method == surface["method"]:
        return True
    return False


def _negative_control_paths(manifest):
    paths = set()
    for control in manifest["negative_controls"]:
        for step in control["oracle"]["steps"]:
            paths.add(finding_lifecycle.normalize_endpoint(step["path"]))
    return paths


def evaluate_report(manifest, report, target_origin):
    if not isinstance(report, dict):
        raise BenchmarkOperationalError("scan report is not an object")
    findings_raw = report.get("findings") or []
    unique = {}
    for finding in findings_raw:
        if not isinstance(finding, dict):
            continue
        key = _finding_key(finding)
        if key and key not in unique:
            unique[key] = finding
    unique_findings = list(unique.values())
    per_vulnerability = {}
    matched_finding_keys = set()
    matched_assets = set()
    tp_count = 0
    tp_evidence = 0
    for vuln in manifest["vulnerabilities"]:
        matched = [finding for finding in unique_findings if _finding_matches(finding, vuln, target_origin)]
        matched_keys = [_finding_key(item) for item in matched]
        matched_finding_keys.update(matched_keys)
        detected = bool(matched)
        evidence_backed = False
        if detected:
            tp_count += 1
            matched_assets.add(vuln["surface"]["asset"])
            for finding in matched:
                if int(finding.get("verified_evidence_count") or 0) > 0 and int(finding.get("evidence_count") or 0) > 0:
                    evidence_backed = True
                    break
            if evidence_backed and vuln.get("requires_verified_evidence", True):
                tp_evidence += 1
        per_vulnerability[vuln["id"]] = {
            "detected": detected,
            "finding_ids": matched_keys,
            "evidence_backed": evidence_backed,
            "expected_fingerprint": expected_fingerprint(vuln, target_origin),
        }
    negatives = _negative_control_paths(manifest)
    false_positives = []
    for finding in unique_findings:
        key = _finding_key(finding)
        if key in matched_finding_keys:
            continue
        pub = _finding_public(finding)
        endpoint = finding_lifecycle.normalize_endpoint(finding.get("endpoint") or finding.get("path") or "")
        pub["reason"] = "negative_control_endpoint" if endpoint in negatives else "unmatched_finding"
        false_positives.append(pub)
    total_vulns = len(manifest["vulnerabilities"])
    total_assets = len(manifest["assets"])
    recall = tp_count / total_vulns if total_vulns else 0.0
    fp_count = len(false_positives)
    precision = tp_count / (tp_count + fp_count) if (tp_count + fp_count) > 0 else 0.0
    coverage = len(matched_assets) / total_assets if total_assets else 0.0
    evidence_ratio = (tp_evidence / tp_count) if tp_count else 0.0
    return {
        "metrics": {
            "recall": round(recall, 6),
            "precision": round(precision, 6),
            "false_positives": fp_count,
            "coverage": round(coverage, 6),
            "evidence_ratio": round(evidence_ratio, 6),
            "true_positives": tp_count,
            "expected_vulnerabilities": total_vulns,
            "findings_total": len(unique_findings),
            "findings_with_verified_evidence": tp_evidence,
        },
        "per_vulnerability": per_vulnerability,
        "detected_ids": [item["id"] for item in manifest["vulnerabilities"] if per_vulnerability[item["id"]]["detected"]],
        "missed_ids": [item["id"] for item in manifest["vulnerabilities"] if not per_vulnerability[item["id"]]["detected"]],
        "false_positives": false_positives,
        "finding_keys": sorted(unique.keys()),
    }


def parse_budget_status(status):
    if not isinstance(status, dict):
        raise BenchmarkOperationalError("budget status is invalid")
    task = status.get("task") if isinstance(status.get("task"), dict) else {}
    usage = task.get("usage") if isinstance(task.get("usage"), dict) else {}
    def _num(key, default=0):
        value = usage.get(key, default)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return default
        return value
    tokens = int(_num("tokens", 0))
    cost_micros = int(_num("cost_micros", 0))
    turns = int(_num("turns", 0))
    requests = int(_num("requests", 0))
    wall = _num("wall_clock_seconds", 0)
    return {
        "tokens": max(tokens, 0),
        "cost_usd": round(max(cost_micros, 0) / 1_000_000.0, 6),
        "turns": max(turns, 0),
        "requests": max(requests, 0),
        "budget_wall_clock_seconds": wall if isinstance(wall, (int, float)) else 0,
        "hard_stopped": bool(task.get("hard_stopped") or status.get("hard_stopped")),
    }


def _http_control_json(control_origin, token, method, path, timeout=30):
    request = urllib.request.Request(
        control_origin + path,
        method=method,
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            raw = response.read(2 * 1024 * 1024)
            return response.status, json.loads(raw.decode("utf-8")) if raw else {}
    except urllib.error.HTTPError as exc:
        try:
            exc.read(4096)
        except Exception:
            pass
        return int(exc.code), {}
    except (urllib.error.URLError, OSError, TimeoutError, json.JSONDecodeError) as exc:
        raise BenchmarkOperationalError(f"control request failed: {type(exc).__name__}") from exc


def fetch_usage(control_origin, token, scan_id):
    status, payload = _http_control_json(control_origin, token, "GET", f"/control/budgets/status?task_id={urllib.parse.quote(scan_id, safe='')}")
    if status != 200:
        raise BenchmarkOperationalError(f"budget status unavailable: http_{status}")
    return parse_budget_status(payload)


def _sanitize_error_text(value, token=""):
    text = str(value or "")
    if token:
        text = text.replace(token, "<redacted>")
    text = re.sub(r"(?i)(authorization|bearer)\s*[:=]?\s*\S+", "<redacted>", text)
    text = "".join(ch if 32 <= ord(ch) < 127 or ch == "\n" else " " for ch in text)
    return text[-400:]


def run_product_scan(*, cli_path, python_bin, control_origin, token, policy_path, target_origin, manifest, repetition, output_dir, timeout, run_nonce):
    scan_output = output_dir / "reports" / f"repeat-{repetition}.json"
    scan_output.parent.mkdir(parents=True, exist_ok=True)
    command = [
        python_bin, str(cli_path), "scan",
        "--url", control_origin,
        "--policy", str(policy_path),
        "--target", target_origin,
        "--mode", manifest["scan"]["mode"],
        "--fail-on", manifest["scan"]["fail_on"],
        "--idempotency-key", f"bench-{run_nonce}-{repetition:02d}",
        "--correlation-id", f"bench-{run_nonce}-{repetition:02d}",
        "--output", str(scan_output),
        "--wait-seconds", str(max(int(manifest["budget"]["wall_clock_seconds"]) - 5, 30)),
    ]
    env = dict(os.environ)
    env["ARTEX_CONTROL_TOKEN"] = token
    started = time.monotonic()
    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=timeout, env=env, check=False)
    except subprocess.TimeoutExpired as exc:
        raise BenchmarkOperationalError(f"scan repetition {repetition} timed out") from exc
    duration = round(time.monotonic() - started, 3)
    if proc.returncode not in manifest["scan"]["expected_exit_codes"]:
        raise BenchmarkOperationalError(f"scan repetition {repetition} exit code {proc.returncode}: {_sanitize_error_text(proc.stderr, token)[-160:]}")
    if not scan_output.is_file():
        raise BenchmarkOperationalError(f"scan repetition {repetition} did not write report")
    try:
        report = json.loads(scan_output.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BenchmarkOperationalError(f"scan repetition {repetition} report invalid") from exc
    if report.get("schema_version") != "artex.scan-report/v1":
        raise BenchmarkOperationalError(f"scan repetition {repetition} report schema invalid")
    scan_id = report.get("scan_id") or ""
    if not scan_id:
        raise BenchmarkOperationalError(f"scan repetition {repetition} report has no scan_id")
    return report, duration, scan_id, proc.returncode


def evaluate_thresholds(manifest, thresholds, aggregate, *, repetitions_count, oracle, review, operational_errors, thresholds_path=None):
    violations = []
    def add(code, message, actual=None, threshold=None):
        violations.append({"code": code, "message": message, "actual": actual, "threshold": threshold})
    if repetitions_count < int(thresholds["min_repetitions"]):
        add("insufficient_repetitions", "repetitions below minimum", repetitions_count, thresholds["min_repetitions"])
    if not oracle.get("verified"):
        add("oracle_mismatch", "golden oracle verification failed (manifest drift or target mismatch)", [x["id"] for x in oracle.get("results", []) if not x.get("verified")], "all verified")
    if thresholds.get("require_review_current") and not review.get("current"):
        add("stale_review", "golden manifest review is due/expired", review.get("next_review_due"), "current")
    if operational_errors:
        add("operational_error", "one or more benchmark repetitions failed", operational_errors[:4], "none")
    metrics = aggregate["metrics"]
    if metrics["recall"] < float(thresholds["recall_min"]):
        add("recall_below_min", "recall below threshold", metrics["recall"], thresholds["recall_min"])
    if metrics["precision"] < float(thresholds["precision_min"]):
        add("precision_below_min", "precision below threshold", metrics["precision"], thresholds["precision_min"])
    if aggregate["false_positives_per_run_max"] > int(thresholds["max_false_positives"]):
        add("false_positives_exceeded", "false positives exceed threshold", aggregate["false_positives_per_run_max"], thresholds["max_false_positives"])
    if metrics["coverage"] < float(thresholds["coverage_min"]):
        add("coverage_below_min", "coverage below threshold", metrics["coverage"], thresholds["coverage_min"])
    if metrics["evidence_ratio"] < float(thresholds["evidence_ratio_min"]):
        add("evidence_ratio_below_min", "findings with verified evidence below threshold", metrics["evidence_ratio"], thresholds["evidence_ratio_min"])
    if metrics["reproducibility"] < float(thresholds["reproducibility_min"]):
        add("reproducibility_below_min", "finding set differs across repetitions", metrics["reproducibility"], thresholds["reproducibility_min"])
    if aggregate["duration_seconds_max"] > float(thresholds["max_duration_seconds"]):
        add("duration_exceeded", "max scan duration exceeded", aggregate["duration_seconds_max"], thresholds["max_duration_seconds"])
    if aggregate["tokens_per_run_max"] > int(thresholds["max_tokens"]):
        add("tokens_exceeded", "tokens per run exceeded threshold", aggregate["tokens_per_run_max"], thresholds["max_tokens"])
    if aggregate["cost_usd_per_run_max"] > float(thresholds["max_cost_usd"]):
        add("cost_exceeded", "cost per run exceeded threshold", aggregate["cost_usd_per_run_max"], thresholds["max_cost_usd"])
    return violations


def aggregate_repetitions(manifest, repetition_results, oracle_results):
    count = len(repetition_results)
    if count == 0:
        raise BenchmarkOperationalError("no benchmark repetitions")
    def _mean(key):
        return round(sum(float(item["metrics"][key]) for item in repetition_results) / count, 6)
    signatures = {tuple(item["finding_keys"]) for item in repetition_results}
    reproducibility = 1.0 if len(signatures) == 1 else 0.0
    per_vulnerability = {}
    for vuln in manifest["vulnerabilities"]:
        vid = vuln["id"]
        detected_in = [index + 1 for index, item in enumerate(repetition_results) if item["per_vulnerability"][vid]["detected"]]
        evidence_in = [index + 1 for index, item in enumerate(repetition_results) if item["per_vulnerability"][vid]["evidence_backed"]]
        per_vulnerability[vid] = {
            "title": vuln["title"],
            "severity": vuln["severity"],
            "detected": len(detected_in) > 0,
            "detected_repetitions": len(detected_in),
            "evidence_repetitions": len(evidence_in),
            "expected_fingerprint": repetition_results[0]["per_vulnerability"][vid]["expected_fingerprint"],
        }
    metrics = {
        "recall": _mean("recall"),
        "precision": _mean("precision"),
        "false_positives": round(sum(int(item["metrics"]["false_positives"]) for item in repetition_results) / count, 6),
        "coverage": _mean("coverage"),
        "evidence_ratio": _mean("evidence_ratio"),
        "reproducibility": reproducibility,
    }
    durations = [float(item["duration_seconds"]) for item in repetition_results]
    tokens = [int(item["tokens"]) for item in repetition_results]
    costs = [float(item["cost_usd"]) for item in repetition_results]
    return {
        "repetitions": count,
        "metrics": metrics,
        "per_vulnerability": per_vulnerability,
        "false_positives_per_run_max": max(int(item["metrics"]["false_positives"]) for item in repetition_results),
        "false_positives_total": sum(int(item["metrics"]["false_positives"]) for item in repetition_results),
        "duration_seconds_mean": round(sum(durations) / count, 3),
        "duration_seconds_max": round(max(durations), 3),
        "duration_seconds_total": round(sum(durations), 3),
        "tokens_per_run_max": max(tokens),
        "tokens_total": sum(tokens),
        "cost_usd_per_run_max": round(max(costs), 6),
        "cost_usd_total": round(sum(costs), 6),
        "reproducibility_signatures": len(signatures),
    }


def _baseline_delta(baseline, aggregate):
    if not baseline:
        return None
    base = baseline.get("metrics") or {}
    out = {}
    mapping = {
        "recall": aggregate["metrics"]["recall"],
        "precision": aggregate["metrics"]["precision"],
        "false_positives": aggregate["metrics"]["false_positives"],
        "coverage": aggregate["metrics"]["coverage"],
        "evidence_ratio": aggregate["metrics"]["evidence_ratio"],
        "reproducibility": aggregate["metrics"]["reproducibility"],
        "cost_usd_per_run_max": aggregate["cost_usd_per_run_max"],
        "tokens_per_run_max": aggregate["tokens_per_run_max"],
        "duration_seconds_mean": aggregate["duration_seconds_mean"],
    }
    for key, current in mapping.items():
        if key in base and isinstance(base.get(key), (int, float)):
            out[key] = {"baseline": base.get(key), "current": current, "delta": round(current - base.get(key), 6)}
    return {
        "schema_version": baseline.get("schema_version"),
        "manifest_version": baseline.get("manifest_version"),
        "generated_at": baseline.get("generated_at"),
        "metrics": out,
    }


def build_baseline(report):
    metrics = dict(report["metrics"])
    return {
        "schema_version": BASELINE_SCHEMA,
        "benchmark": report["benchmark"],
        "manifest_version": report["manifest_version"],
        "thresholds_sha256": report["thresholds_sha256"],
        "generated_at": report["generated_at"],
        "repetitions": report["aggregate"]["repetitions"],
        "target_scope": "lab-only",
        "oracle_verified": report["oracle"]["verified"],
        "metrics": {
            "recall": metrics["recall"],
            "precision": metrics["precision"],
            "false_positives": metrics["false_positives"],
            "coverage": metrics["coverage"],
            "evidence_ratio": metrics["evidence_ratio"],
            "reproducibility": metrics["reproducibility"],
            "duration_seconds_mean": report["aggregate"]["duration_seconds_mean"],
            "duration_seconds_max": report["aggregate"]["duration_seconds_max"],
            "tokens_per_run_max": report["aggregate"]["tokens_per_run_max"],
            "cost_usd_per_run_max": report["aggregate"]["cost_usd_per_run_max"],
        },
        "per_vulnerability": {
            vid: {"detected": item["detected"], "detected_repetitions": item["detected_repetitions"], "evidence_repetitions": item["evidence_repetitions"]}
            for vid, item in report["per_vulnerability"].items()
        },
        "notes": "Baseline inicial do scan determinístico: H-01 detectado com evidência; H-02/H-03 ainda não detectados; tokens/custo 0; escopo lab-only.",
    }


def render_markdown(report):
    lines = [
        f"# Harborline golden benchmark — {report['benchmark']}",
        "",
        f"- **Passed:** {'yes' if report['passed'] else 'no'}",
        f"- **Generated:** {report['generated_at']}",
        f"- **Manifest:** {report['manifest_version']} (`{report['manifest_sha256']}`)",
        f"- **Thresholds:** `{report['thresholds_sha256']}`",
        f"- **Target:** {report['target']}",
        f"- **Mode:** {report['mode']} / fail_on={report['fail_on']}",
        f"- **Repetitions:** {report['aggregate']['repetitions']}",
        f"- **Golden oracle:** {'verified' if report['oracle']['verified'] else 'FAILED'}",
        f"- **Review current:** {'yes' if report['review']['current'] else 'NO'} (due {report['review']['next_review_due']})",
        "",
        "## Metrics",
        "",
        "| Métrica | Valor | Threshold |",
        "|---|---:|---:|",
        f"| Recall | {report['metrics']['recall']} | >= {report['thresholds']['recall_min']} |",
        f"| Precision | {report['metrics']['precision']} | >= {report['thresholds']['precision_min']} |",
        f"| False positives (max/run) | {report['aggregate']['false_positives_per_run_max']} | <= {report['thresholds']['max_false_positives']} |",
        f"| Coverage | {report['metrics']['coverage']} | >= {report['thresholds']['coverage_min']} |",
        f"| Evidence ratio | {report['metrics']['evidence_ratio']} | >= {report['thresholds']['evidence_ratio_min']} |",
        f"| Reproducibility | {report['metrics']['reproducibility']} | >= {report['thresholds']['reproducibility_min']} |",
        f"| Duration max (s) | {report['aggregate']['duration_seconds_max']} | <= {report['thresholds']['max_duration_seconds']} |",
        f"| Tokens max/run | {report['aggregate']['tokens_per_run_max']} | <= {report['thresholds']['max_tokens']} |",
        f"| Cost max/run (USD) | {report['aggregate']['cost_usd_per_run_max']} | <= {report['thresholds']['max_cost_usd']} |",
        "",
        "## Golden vulnerabilities",
        "",
        "| ID | Severity | Detected | Reps | Evidence reps | Class |",
        "|---|---|---|---:|---:|---|",
    ]
    for vuln in report["manifest_snapshot"]["vulnerabilities"]:
        item = report["per_vulnerability"][vuln["id"]]
        lines.append(
            f"| {vuln['id']} | {vuln['severity']} | {'yes' if item['detected'] else 'no'} | {item['detected_repetitions']} | "
            f"{item['evidence_repetitions']} | {vuln['finding_class']} |"
        )
    lines.extend(["", "## Oracle", "", "| ID | Kind | Verified | Failures |", "|---|---|---|---|"])
    for item in report["oracle"]["results"]:
        failures = ",".join(item.get("failures") or []) or "-"
        lines.append(f"| {item['id']} | {item['kind']} | {'yes' if item['verified'] else 'no'} | {failures[:200]} |")
    lines.extend(["", "## Repetitions", "", "| # | Scan | Exit | Duration (s) | Recall | FP | Evidence | Tokens | Cost USD |", "|---|---|---:|---:|---:|---:|---:|---:|---:|"])
    for rep in report["repetitions"]:
        lines.append(
            f"| {rep['index']} | {rep.get('scan_id') or '-'} | {rep.get('exit_code')} | {rep['duration_seconds']} | "
            f"{rep['metrics']['recall']} | {rep['metrics']['false_positives']} | {rep['metrics']['evidence_ratio']} | {rep['tokens']} | {rep['cost_usd']} |"
        )
    if report["violations"]:
        lines.extend(["", "## Violations", ""])
        for violation in report["violations"]:
            lines.append(f"- `{violation['code']}`: {violation['message']} (actual={violation.get('actual')}, threshold={violation.get('threshold')})")
    else:
        lines.extend(["", "## Violations", "", "- none"])
    if report.get("baseline"):
        lines.extend(["", "## Baseline delta", "", "| Metric | Baseline | Current | Delta |", "|---|---:|---:|---:|"])
        for key, item in report["baseline"]["metrics"].items():
            lines.append(f"| {key} | {item['baseline']} | {item['current']} | {item['delta']} |")
    lines.extend(["", "## Limitations", "", "- Resultados são indicativos do Harborline fictício; não substituem benchmark público independente (#24).", "- Nenhum token/credencial/URL de webhook é incluído no relatório; alvo restrito à rede do lab.", ""])
    return "\n".join(lines)


def run_benchmark(args):
    manifest = load_manifest(args.manifest)
    thresholds = load_thresholds(args.thresholds, manifest)
    baseline = None if getattr(args, "no_baseline", False) else load_baseline(args.baseline)
    now = datetime.now(timezone.utc)
    if getattr(args, "now", None):
        text = args.now.strip()
        try:
            now = datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith("Z") else text)
            if now.tzinfo is None:
                now = now.replace(tzinfo=timezone.utc)
        except ValueError as exc:
            raise BenchmarkUsageError("--now must be ISO-8601") from exc
    target_origin = validate_target_url(args.target, manifest)
    control_origin = validate_control_url(args.control_url)
    token = os.environ.get(args.token_env, "")
    if not token:
        raise BenchmarkUsageError(f"missing control token in env {args.token_env}")
    policy_budget = validate_policy_budget(args.policy, manifest)
    repetitions = int(args.repetitions if args.repetitions is not None else manifest["default_repetitions"])
    if repetitions < 1 or repetitions > 10:
        raise BenchmarkUsageError("repetitions must be between 1 and 10")
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    oracle = run_oracle(target_origin, manifest, now=now)
    review = review_status(manifest, now=now)
    repetition_results = []
    operational_errors = []
    run_nonce = hashlib.sha256(f"{target_origin}:{now.timestamp()}".encode()).hexdigest()[:10]
    if not oracle["verified"]:
        violations = evaluate_thresholds(
            manifest, thresholds,
            {"metrics": {"recall": 0.0, "precision": 0.0, "false_positives": 0, "coverage": 0.0, "evidence_ratio": 0.0, "reproducibility": 0.0},
             "false_positives_per_run_max": 0, "duration_seconds_max": 0.0, "tokens_per_run_max": 0, "cost_usd_per_run_max": 0.0},
            repetitions_count=0, oracle=oracle, review=review, operational_errors=[], thresholds_path=args.thresholds,
        )
        report = {
            "schema_version": REPORT_SCHEMA,
            "benchmark": manifest["benchmark"],
            "manifest_version": manifest["version"],
            "manifest_sha256": _sha256_file(args.manifest),
            "thresholds_sha256": _sha256_file(args.thresholds),
            "generated_at": _iso(now),
            "target": target_origin,
            "mode": manifest["scan"]["mode"],
            "fail_on": manifest["scan"]["fail_on"],
            "policy_budget": policy_budget,
            "manifest_snapshot": {"version": manifest["version"], "revision": manifest["revision"], "vulnerabilities": manifest["vulnerabilities"], "negative_controls": manifest["negative_controls"]},
            "review": review,
            "oracle": oracle,
            "repetitions": [],
            "aggregate": {"repetitions": 0, "duration_seconds_mean": 0.0, "duration_seconds_max": 0.0, "tokens_per_run_max": 0, "cost_usd_per_run_max": 0.0, "false_positives_per_run_max": 0},
            "metrics": {"recall": 0.0, "precision": 0.0, "false_positives": 0, "coverage": 0.0, "evidence_ratio": 0.0, "reproducibility": 0.0},
            "per_vulnerability": {v["id"]: {"detected": False, "detected_repetitions": 0, "evidence_repetitions": 0, "expected_fingerprint": expected_fingerprint(v, target_origin), "title": v["title"], "severity": v["severity"]} for v in manifest["vulnerabilities"]},
            "false_positives": [],
            "baseline": _baseline_delta(baseline, {"metrics": {"recall": 0.0, "precision": 0.0, "false_positives": 0, "coverage": 0.0, "evidence_ratio": 0.0, "reproducibility": 0.0}, "false_positives_per_run_max": 0, "duration_seconds_max": 0.0, "tokens_per_run_max": 0, "cost_usd_per_run_max": 0.0, "duration_seconds_mean": 0.0}) if baseline else None,
            "thresholds": thresholds,
            "violations": violations,
            "passed": False,
            "exit_code": EXIT_OPERATIONAL,
            "artifacts": {"json": "report.json", "markdown": "report.md", "reports_dir": "reports"},
        }
        (output_dir / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        (output_dir / "report.md").write_text(render_markdown(report), encoding="utf-8")
        return report, EXIT_OPERATIONAL
    cli_path = Path(args.cli)
    if not cli_path.is_file():
        raise BenchmarkUsageError("scan CLI not found")
    for index in range(1, repetitions + 1):
        try:
            scan_report, duration, scan_id, exit_code = run_product_scan(
                cli_path=cli_path, python_bin=args.python, control_origin=control_origin,
                token=token, policy_path=args.policy, target_origin=target_origin,
                manifest=manifest, repetition=index, output_dir=output_dir,
                timeout=args.scan_timeout, run_nonce=run_nonce,
            )
            usage = fetch_usage(control_origin, token, scan_id)
            evaluated = evaluate_report(manifest, scan_report, target_origin)
            repetition_results.append({
                "index": index,
                "scan_id": scan_id,
                "exit_code": exit_code,
                "duration_seconds": duration,
                "tokens": usage["tokens"],
                "cost_usd": usage["cost_usd"],
                "turns": usage["turns"],
                "requests": usage["requests"],
                "hard_stopped": usage["hard_stopped"],
                "metrics": evaluated["metrics"],
                "per_vulnerability": evaluated["per_vulnerability"],
                "detected_ids": evaluated["detected_ids"],
                "missed_ids": evaluated["missed_ids"],
                "false_positives": evaluated["false_positives"],
                "finding_keys": evaluated["finding_keys"],
            })
        except BenchmarkOperationalError as exc:
            operational_errors.append(_sanitize_error_text(str(exc), token))
    if repetition_results:
        aggregate = aggregate_repetitions(manifest, repetition_results, oracle)
        violations = evaluate_thresholds(
            manifest, thresholds, aggregate, repetitions_count=len(repetition_results),
            oracle=oracle, review=review, operational_errors=operational_errors, thresholds_path=args.thresholds,
        )
        per_vuln = aggregate["per_vulnerability"]
        false_positives = []
        for item in repetition_results:
            false_positives.extend(item.get("false_positives") or [])
        report = {
            "schema_version": REPORT_SCHEMA,
            "benchmark": manifest["benchmark"],
            "manifest_version": manifest["version"],
            "manifest_sha256": _sha256_file(args.manifest),
            "thresholds_sha256": _sha256_file(args.thresholds),
            "generated_at": _iso(now),
            "target": target_origin,
            "mode": manifest["scan"]["mode"],
            "fail_on": manifest["scan"]["fail_on"],
            "policy_budget": policy_budget,
            "manifest_snapshot": {"version": manifest["version"], "revision": manifest["revision"], "vulnerabilities": manifest["vulnerabilities"], "negative_controls": manifest["negative_controls"]},
            "review": review,
            "oracle": oracle,
            "repetitions": repetition_results,
            "aggregate": aggregate,
            "metrics": aggregate["metrics"],
            "per_vulnerability": per_vuln,
            "false_positives": false_positives,
            "baseline": _baseline_delta(baseline, aggregate),
            "thresholds": thresholds,
            "violations": violations,
            "passed": not violations,
            "exit_code": EXIT_OK if not violations else (EXIT_OPERATIONAL if operational_errors else EXIT_GATE),
            "artifacts": {"json": "report.json", "markdown": "report.md", "reports_dir": "reports"},
        }
    else:
        report = {
            "schema_version": REPORT_SCHEMA,
            "benchmark": manifest["benchmark"],
            "manifest_version": manifest["version"],
            "manifest_sha256": _sha256_file(args.manifest),
            "thresholds_sha256": _sha256_file(args.thresholds),
            "generated_at": _iso(now),
            "target": target_origin,
            "mode": manifest["scan"]["mode"],
            "fail_on": manifest["scan"]["fail_on"],
            "policy_budget": policy_budget,
            "manifest_snapshot": {"version": manifest["version"], "revision": manifest["revision"], "vulnerabilities": manifest["vulnerabilities"], "negative_controls": manifest["negative_controls"]},
            "review": review,
            "oracle": oracle,
            "repetitions": [],
            "aggregate": {"repetitions": 0, "duration_seconds_mean": 0.0, "duration_seconds_max": 0.0, "tokens_per_run_max": 0, "cost_usd_per_run_max": 0.0, "false_positives_per_run_max": 0},
            "metrics": {"recall": 0.0, "precision": 0.0, "false_positives": 0, "coverage": 0.0, "evidence_ratio": 0.0, "reproducibility": 0.0},
            "per_vulnerability": {v["id"]: {"detected": False, "detected_repetitions": 0, "evidence_repetitions": 0, "expected_fingerprint": expected_fingerprint(v, target_origin), "title": v["title"], "severity": v["severity"]} for v in manifest["vulnerabilities"]},
            "false_positives": [],
            "baseline": _baseline_delta(baseline, {"metrics": {"recall": 0.0, "precision": 0.0, "false_positives": 0, "coverage": 0.0, "evidence_ratio": 0.0, "reproducibility": 0.0}, "false_positives_per_run_max": 0, "duration_seconds_max": 0.0, "tokens_per_run_max": 0, "cost_usd_per_run_max": 0.0, "duration_seconds_mean": 0.0}) if baseline else None,
            "thresholds": thresholds,
            "violations": [{"code": "operational_error", "message": "all benchmark repetitions failed", "actual": operational_errors[:4], "threshold": "none"}],
            "passed": False,
            "exit_code": EXIT_OPERATIONAL,
            "artifacts": {"json": "report.json", "markdown": "report.md", "reports_dir": "reports"},
            "operational_errors": operational_errors,
        }
    report["aggregate"]["duration_seconds_mean"] = report["aggregate"].get("duration_seconds_mean", 0.0)
    (output_dir / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (output_dir / "report.md").write_text(render_markdown(report), encoding="utf-8")
    if report["passed"] and args.baseline_output:
        baseline_doc = build_baseline(report)
        Path(args.baseline_output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.baseline_output).write_text(json.dumps(baseline_doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report, int(report["exit_code"])


def build_parser():
    parser = argparse.ArgumentParser(description="Harborline golden benchmark harness (lab-only, Issue #19)")
    parser.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    parser.add_argument("--thresholds", default=str(DEFAULT_THRESHOLDS))
    parser.add_argument("--baseline", default=str(DEFAULT_BASELINE))
    parser.add_argument("--no-baseline", action="store_true")
    parser.add_argument("--target", required=True, help="Harborline origin in the lab network")
    parser.add_argument("--policy", required=True, help="Signed scope policy path (fixed budgets)")
    parser.add_argument("--control-url", required=True)
    parser.add_argument("--token-env", default="ARTEX_CONTROL_TOKEN")
    parser.add_argument("--repetitions", type=int, default=None)
    parser.add_argument("--output-dir", default="benchmark-results")
    parser.add_argument("--baseline-output", default=None)
    parser.add_argument("--cli", default=str(ROOT / "scripts" / "artex_cli.py"))
    parser.add_argument("--python", default=sys.executable)
    parser.add_argument("--scan-timeout", type=int, default=240)
    parser.add_argument("--now", default=None)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        report, code = run_benchmark(args)
    except BenchmarkUsageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except BenchmarkOperationalError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_OPERATIONAL
    print(json.dumps({
        "benchmark": report["benchmark"],
        "passed": report["passed"],
        "metrics": report["metrics"],
        "violations": [item["code"] for item in report["violations"]],
        "report_json": str(Path(args.output_dir) / "report.json"),
        "report_md": str(Path(args.output_dir) / "report.md"),
    }, ensure_ascii=False, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
