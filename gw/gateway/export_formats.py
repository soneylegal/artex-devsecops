import hashlib
import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from gateway import evidence_bundle, finding_lifecycle, risk_taxonomy

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA_PATH = Path(__file__).resolve().parents[2] / "schemas" / "sarif-2.1.0.schema.json"
OCSF_PROFILE_SCHEMA_PATH = Path(__file__).resolve().parents[2] / "schemas" / "ocsf-1.10-artex-profile.schema.json"
OCSF_VERSION = "1.10.0"
OCSF_PROFILE_SCHEMA = "artex.ocsf-profile/v1"
TOOL_NAME = "ARTEX"
TOOL_VERSION = "1.0.0"
SARIF_FINGERPRINT_SCHEMA = "artex.sarif-fingerprint/v1"
OCSF_PROFILE_ID = "api_activity"
OCSF_CLASS_UID = 6003
OCSF_CLASS_NAME = "API Activity"
OCSF_CATEGORY_UID = 6
OCSF_CATEGORY_NAME = "Application Activity"
OCSF_PROFILES = ["security_control"]
OCSF_PRODUCT = {"name": "ARTEX", "vendor_name": "ARTEX", "version": TOOL_VERSION}
OCSF_ACTIVITIES = {1: "Create", 2: "Read", 3: "Update", 4: "Delete", 5: "List"}
OCSF_EVENT_TYPES = (
    "egress_decision",
    "approval_decision",
    "control_plane_decision",
    "auth_event",
    "token_event",
    "budget_event",
)
SEVERITY_LEVEL = {"info": "note", "low": "warning", "medium": "warning", "high": "error", "critical": "error"}
SEVERITY_SECURITY = {"info": "0.0", "low": "3.0", "medium": "6.0", "high": "8.0", "critical": "9.5"}
SEVERITY_OCSF = {
    "info": (1, "Informational"),
    "low": (2, "Low"),
    "medium": (3, "Medium"),
    "high": (4, "High"),
    "critical": (5, "Critical"),
}
RULE_CATALOG = {
    "artex/health-disclosure": {
        "id": "artex/health-disclosure",
        "name": "HealthDisclosure",
        "shortDescription": {"text": "Unauthenticated health endpoint discloses service information"},
        "fullDescription": {"text": "A black-box probe found an unauthenticated health endpoint returning service metadata."},
        "defaultConfiguration": {"level": "warning"},
        "helpUri": "https://github.com/soneylegal/artex-devsecops/blob/main/docs/design/exports-sarif-ocsf.md",
        "properties": {"security-severity": "3.0", "tags": ["security", "information-disclosure", "black-box"]},
        "path": "/api/health",
        "method": "GET",
    },
    "artex/admin-exposure": {
        "id": "artex/admin-exposure",
        "name": "AdminExposure",
        "shortDescription": {"text": "Administrative console accessible without authentication"},
        "fullDescription": {"text": "A black-box probe found an administrative console reachable without authentication."},
        "defaultConfiguration": {"level": "error"},
        "helpUri": "https://github.com/soneylegal/artex-devsecops/blob/main/docs/design/exports-sarif-ocsf.md",
        "properties": {"security-severity": "9.5", "tags": ["security", "authentication", "black-box"]},
        "path": "/admin",
        "method": "GET",
    },
    "artex/finding": {
        "id": "artex/finding",
        "name": "Finding",
        "shortDescription": {"text": "ARTEX finding"},
        "fullDescription": {"text": "A finding exported from the ARTEX evidence store; severity is mapped in result properties."},
        "defaultConfiguration": {"level": "note"},
        "helpUri": "https://github.com/soneylegal/artex-devsecops/blob/main/docs/design/exports-sarif-ocsf.md",
        "properties": {"security-severity": "0.0", "tags": ["security", "black-box"]},
    },
}
TITLE_RULE_MAP = {
    "unauthenticated health endpoint discloses service information": "artex/health-disclosure",
    "administrative console accessible without authentication": "artex/admin-exposure",
}
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX64_ANY_RE = re.compile(r"^[0-9a-f]{64}$")


class ExportError(Exception):
    pass


def _load_schema(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ExportError(f"export schema unavailable: {path.name}") from exc


_SARIF_SCHEMA = None
_OCSF_SCHEMA = None


def _jsonschema():
    try:
        import jsonschema
    except ImportError as exc:
        raise ExportError("jsonschema dependency is required for export validation") from exc
    return jsonschema


def _sarif_validator():
    global _SARIF_SCHEMA
    if _SARIF_SCHEMA is None:
        _SARIF_SCHEMA = _load_schema(SARIF_SCHEMA_PATH)
    jsonschema = _jsonschema()
    cls = jsonschema.validators.validator_for(_SARIF_SCHEMA)
    return cls(_SARIF_SCHEMA)


def _ocsf_validator():
    global _OCSF_SCHEMA
    if _OCSF_SCHEMA is None:
        _OCSF_SCHEMA = _load_schema(OCSF_PROFILE_SCHEMA_PATH)
    return _jsonschema().Draft202012Validator(_OCSF_SCHEMA)


def validate_sarif(document):
    jsonschema = _jsonschema()
    try:
        _sarif_validator().validate(document)
    except jsonschema.ValidationError as exc:
        path = "/".join(str(part) for part in exc.absolute_path) or "<root>"
        raise ExportError(f"SARIF schema validation failed at {path}: {exc.message[:200]}") from exc
    return True


def validate_ocsf_event(event):
    jsonschema = _jsonschema()
    try:
        _ocsf_validator().validate(event)
    except jsonschema.ValidationError as exc:
        path = "/".join(str(part) for part in exc.absolute_path) or "<root>"
        raise ExportError(f"OCSF schema validation failed at {path}: {exc.message[:200]}") from exc
    return True


def _clean(value, limit):
    if value is None:
        return ""
    text = str(value)
    cleaned, _ = evidence_bundle.redact_text(text)
    cleaned = "".join(ch if ch == "\t" or ord(ch) >= 32 else " " for ch in cleaned).strip()
    if len(cleaned) > limit:
        cleaned = cleaned[: max(limit - 12, 0)] + " [truncated]"
    return cleaned


def _safe_target(value):
    if not isinstance(value, str) or not value:
        return ""
    try:
        from urllib.parse import urlsplit
        parsed = urlsplit(value)
    except ValueError:
        return ""
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return ""
    host = parsed.hostname.lower().rstrip(".")
    port = parsed.port
    netloc = f"[{host}]" if ":" in host else host
    if port and port != (443 if parsed.scheme == "https" else 80):
        netloc = f"{netloc}:{port}"
    return f"{parsed.scheme}://{netloc}"


def _normalize_title(title):
    text = _clean(title, 512).lower()
    return re.sub(r"\s+", " ", text).strip()


def _rule_id_for(finding):
    if isinstance(finding, dict):
        explicit = finding.get("rule_id") or finding.get("check")
        if isinstance(explicit, str) and explicit:
            if explicit in RULE_CATALOG:
                return explicit
            if explicit == "health_disclosure":
                return "artex/health-disclosure"
            if explicit == "admin_exposure":
                return "artex/admin-exposure"
            if re.fullmatch(r"[a-z0-9][a-z0-9._/-]{0,127}", explicit):
                return explicit
        title = _normalize_title(finding.get("title", ""))
        if title in TITLE_RULE_MAP:
            return TITLE_RULE_MAP[title]
    return "artex/finding"


def _rule_for(rule_id):
    if rule_id in RULE_CATALOG:
        return RULE_CATALOG[rule_id]
    return {
        "id": rule_id,
        "name": re.sub(r"[^A-Za-z0-9]", "", rule_id.title()) or "Finding",
        "shortDescription": {"text": f"ARTEX finding rule {rule_id}"},
        "fullDescription": {"text": "Finding exported from ARTEX; see result properties for severity and evidence metadata."},
        "defaultConfiguration": {"level": "note"},
        "helpUri": RULE_CATALOG["artex/finding"]["helpUri"],
        "properties": {"security-severity": "0.0", "tags": ["security", "black-box"]},
    }


def stable_fingerprint(finding, *, rule_id=None, target_origin="", path="", method=""):
    rule = rule_id or _rule_id_for(finding)
    target = _safe_target(target_origin)
    path_clean = _clean(path, 512)
    method_clean = _clean(method, 32).upper()
    title_norm = _normalize_title(finding.get("title", ""))
    basis = {
        "schema": SARIF_FINGERPRINT_SCHEMA,
        "rule_id": rule,
        "target_origin": target,
        "path": path_clean,
        "method": method_clean,
        "title": title_norm,
    }
    if not target and not path_clean:
        basis["finding_fingerprint"] = finding.get("fingerprint") or ""
        basis["project"] = finding.get("project") or ""
    return hashlib.sha256(json.dumps(basis, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _safe_source_location(finding):
    loc = finding.get("source_location") if isinstance(finding.get("source_location"), dict) else None
    file_value = None
    line = column = None
    if loc:
        file_value = loc.get("file") or loc.get("path")
        line = loc.get("startLine") or loc.get("line")
        column = loc.get("startColumn") or loc.get("column")
    else:
        file_value = finding.get("file") or finding.get("source_file")
        line = finding.get("line") or finding.get("startLine")
        column = finding.get("column") or finding.get("startColumn")
    if not isinstance(file_value, str) or not file_value:
        return None
    normalized = file_value.replace("\\", "/").strip()
    if normalized.startswith("/") or normalized.startswith("~") or "\x00" in normalized or ":" in normalized.split("/", 1)[0]:
        return None
    parts = [part for part in normalized.split("/") if part not in ("", ".")]
    if not parts or any(part == ".." for part in parts):
        return None
    normalized = "/".join(parts)
    if not re.fullmatch(r"[A-Za-z0-9._/@+-]{1,512}", normalized):
        return None
    physical = {"artifactLocation": {"uri": normalized}}
    if isinstance(line, int) and not isinstance(line, bool) and 1 <= line <= 10000000:
        region = {"startLine": line}
        if isinstance(column, int) and not isinstance(column, bool) and 1 <= column <= 1000000:
            region["startColumn"] = column
        physical["region"] = region
    return {"physicalLocation": physical}


def _locations_for(finding, *, rule_id, target_origin, path, method):
    physical = _safe_source_location(finding)
    if physical is not None:
        return [physical]
    target = _safe_target(target_origin)
    path_clean = _clean(path, 1024)
    if not path_clean.startswith("/") and path_clean:
        path_clean = "/" + path_clean
    if target and path_clean:
        resource = target + path_clean
    elif target:
        resource = target
    else:
        finding_id = _clean(finding.get("id", ""), 64)
        resource = f"artex:finding:{finding_id or rule_id}"
    return [{
        "logicalLocations": [{
            "name": _clean(finding.get("title") or rule_id, 256),
            "kind": "resource",
            "fullyQualifiedName": _clean(resource, 1024),
        }]
    }]


def _sarif_result(finding, *, index, rule_id, target_origin="", scan_id="", task_id=""):
    severities = ("info", "low", "medium", "high", "critical")
    severity = finding.get("severity") if finding.get("severity") in severities else "info"
    rule_meta = RULE_CATALOG.get(rule_id, {})
    path = finding.get("path") or rule_meta.get("path") or ""
    method = finding.get("method") or rule_meta.get("method") or ""
    title = _clean(finding.get("title", "ARTEX finding"), 512)
    description = _clean(finding.get("description", ""), 3500)
    message_text = title if not description or description == title else f"{title}\n\n{description}"
    legacy_fingerprint = stable_fingerprint(finding, rule_id=rule_id, target_origin=target_origin, path=path, method=method)
    canonical_fp = finding.get("canonical_fingerprint")
    if not finding_lifecycle.valid_fingerprint(canonical_fp):
        canonical_fp = finding_lifecycle.canonical_fingerprint(
            finding,
            target_origin=target_origin,
            finding_class=rule_id,
            endpoint=path,
            method=method,
            parameter=finding.get("parameter") or "",
            asset=finding.get("asset") or "",
        )
    evidence_links = []
    for item in (finding.get("evidence") or [])[:64]:
        if isinstance(item, dict):
            link = item.get("links") if isinstance(item.get("links"), dict) else {}
            target = link.get("self") or item.get("self") or item.get("path")
            if isinstance(target, str) and target.startswith("/control/"):
                evidence_links.append(target[:512])
    links = finding.get("links") if isinstance(finding.get("links"), dict) else {}
    if isinstance(links.get("self"), str) and links["self"].startswith("/control/"):
        evidence_links.append(links["self"][:512])
    evidence_links = sorted(set(evidence_links))
    proof = finding.get("proof_strength") if isinstance(finding.get("proof_strength"), dict) else risk_taxonomy.proof_strength(
        evidence=finding.get("evidence") if isinstance(finding.get("evidence"), list) else None,
        evidence_count=finding.get("evidence_count", 0),
        verified_evidence_count=finding.get("verified_evidence_count", 0),
        verification_status=finding.get("verification_status", "unverified"),
    )
    remediation = finding.get("remediation") if isinstance(finding.get("remediation"), dict) else risk_taxonomy.remediation_summary(finding)
    mapping = risk_taxonomy.mapping_for_finding({**finding, "finding_class": finding.get("finding_class") or rule_id})
    properties = {
        "security-severity": SEVERITY_SECURITY[severity],
        "tags": ["security", "black-box"] if rule_id != "artex/finding" else ["security", "black-box", severity],
        "artex": {
            "severity": severity,
            "status": _clean(finding.get("status") or finding.get("effective_status") or "open", 32),
            "verification_status": _clean(finding.get("verification_status", "unverified"), 32),
            "proof_strength": proof,
            "remediation": remediation,
            "risk_mapping": mapping,
            "finding_fingerprint": _clean(finding.get("fingerprint", ""), 128),
            "canonical_fingerprint": canonical_fp,
            "fingerprint_version": finding_lifecycle.FINGERPRINT_VERSION,
            "rule_id": _clean(rule_id, 128),
            "target": _safe_target(target_origin),
            "path": _clean(path, 512),
            "method": _clean(method, 32).upper(),
            "finding_id": _clean(finding.get("id", ""), 64),
            "task_id": _clean(finding.get("task_id") or task_id or "", 128),
            "scan_id": _clean(scan_id or "", 128),
            "evidence_links": evidence_links,
        },
    }
    return {
        "ruleId": _clean(rule_id, 256),
        "ruleIndex": index,
        "level": SEVERITY_LEVEL[severity],
        "message": {"text": message_text[:4096]},
        "locations": _locations_for(finding, rule_id=rule_id, target_origin=target_origin, path=path, method=method),
        "partialFingerprints": {
            "artexFindingFingerprint/v1": legacy_fingerprint,
            "artexFindingFingerprint/v2": canonical_fp,
        },
        "properties": properties,
    }


def _sarif_document(findings, *, context_id, task_id=None, project=None, target_origin="", scan_id=None, execution_successful=True, end_time=None):
    if not isinstance(findings, list):
        raise ExportError("findings must be a list")
    used_rules = {}
    normalized = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        rule_id = _rule_id_for(finding)
        used_rules[rule_id] = _rule_for(rule_id)
        normalized.append((finding, rule_id))
    rule_ids = sorted(used_rules)
    rule_index = {rule_id: index for index, rule_id in enumerate(rule_ids)}
    results = []
    for finding, rule_id in normalized:
        item = _sarif_result(finding, index=rule_index[rule_id], rule_id=rule_id, target_origin=target_origin, scan_id=scan_id or "", task_id=task_id or "")
        results.append(item)
    results.sort(key=lambda item: (
        item["ruleId"],
        item["partialFingerprints"]["artexFindingFingerprint/v2"],
        item["partialFingerprints"]["artexFindingFingerprint/v1"],
        item["properties"]["artex"].get("finding_id", ""),
    ))
    rules = []
    for rule_id in rule_ids:
        meta = used_rules[rule_id]
        rule_doc = {
            "id": meta["id"],
            "name": meta["name"],
            "shortDescription": {"text": meta["shortDescription"]["text"]},
            "fullDescription": {"text": meta["fullDescription"]["text"]},
            "defaultConfiguration": {"level": meta["defaultConfiguration"]["level"]},
            "helpUri": meta["helpUri"],
            "properties": {
                "security-severity": meta["properties"]["security-severity"],
                "tags": list(meta["properties"]["tags"]),
            },
        }
        rules.append(rule_doc)
    run = {
        "tool": {
            "driver": {
                "name": TOOL_NAME,
                "version": TOOL_VERSION,
                "semanticVersion": TOOL_VERSION,
                "informationUri": "https://github.com/soneylegal/artex-devsecops",
                "rules": rules,
            }
        },
        "automationDetails": {"id": _clean(context_id, 128)},
        "invocations": [{"executionSuccessful": bool(execution_successful)}],
        "results": results,
        "properties": {
            "artex": {
                "task_id": _clean(task_id or "", 128),
                "project": _clean(project or "", 64),
                "scan_id": _clean(scan_id or "", 128),
                "target": _safe_target(target_origin),
            }
        },
    }
    if end_time and isinstance(end_time, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}T[0-9:.+-]+Z?", end_time):
        run["invocations"][0]["endTimeUtc"] = end_time
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": SARIF_VERSION,
        "runs": [run],
    }
    validate_sarif(document)
    return document


def sarif_from_report(report, *, findings_details=None):
    if not isinstance(report, dict):
        raise ExportError("scan report must be an object")
    findings = report.get("findings") or []
    if findings_details:
        detail_by_id = {str(item.get("id")): item for item in findings_details if isinstance(item, dict)}
        merged = []
        for finding in findings:
            base = dict(finding)
            detail = detail_by_id.get(str(finding.get("id")), {})
            for key in ("description", "evidence", "source_location", "file", "line", "column"):
                if key in detail and key not in base:
                    base[key] = detail[key]
            merged.append(base)
        findings = merged
    scan_id = report.get("scan_id") or ""
    task_id = report.get("task_id") or ""
    project = report.get("project") or ""
    target = report.get("target_url") or ""
    context_id = f"artex/scan/{_clean(scan_id, 64)}" if scan_id else f"artex/evidence/{_clean(task_id or project or 'findings', 64)}"
    return _sarif_document(
        findings,
        context_id=context_id,
        task_id=task_id,
        project=project,
        target_origin=target,
        scan_id=scan_id,
        execution_successful=report.get("status") == "completed",
        end_time=report.get("finished_at"),
    )


def sarif_from_findings(findings, *, task_id=None, project=None, target_url=None):
    context_id = f"artex/evidence/{_clean(task_id or project or 'findings', 64)}"
    return _sarif_document(
        findings,
        context_id=context_id,
        task_id=task_id,
        project=project,
        target_origin=target_url or "",
        scan_id=None,
        execution_successful=True,
    )


def _epoch_ms(ts):
    if not isinstance(ts, str) or not ts:
        raise ExportError("audit event timestamp is missing")
    try:
        text = ts[:-1] + "+00:00" if ts.endswith("Z") else ts
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            raise ValueError("timezone required")
        return int(parsed.astimezone(timezone.utc).timestamp() * 1000)
    except ValueError as exc:
        raise ExportError("audit event timestamp is invalid") from exc


def _activity_for(event):
    et = event.get("event_type", "")
    method = (_clean(event.get("method", ""), 32)).upper()
    protocol = _clean(event.get("protocol", ""), 32).lower()
    action = _clean(event.get("action", ""), 64).lower()
    if et == "egress_decision":
        if method in ("GET", "HEAD", "OPTIONS"):
            return 2
        if method == "POST":
            return 1
        if method in ("PUT", "PATCH"):
            return 3
        if method == "DELETE":
            return 4
        if method:
            return 5
        if protocol in ("https-connect", "socks5", "http", "https"):
            return 2
        return 2
    if et == "token_event":
        if action.endswith(".create"):
            return 1
        if action.endswith(".revoke"):
            return 4
        return 3
    if et == "auth_event":
        if action in ("login", "setup"):
            return 1
        return 3
    if et == "approval_decision":
        return 3
    if et == "budget_event":
        return 3
    if et == "control_plane_decision":
        if any(word in action for word in ("create", "register")):
            return 1
        if any(word in action for word in ("delete", "revoke", "gc")):
            return 4
        if action in ("audit.query", "audit.verify", "audit.export", "control.me") or action.endswith((".list", ".get", ".query", ".evaluate", ".report")):
            return 2
        return 3
    return 3


def _service_for(event_type):
    return {
        "egress_decision": "artex.egress",
        "approval_decision": "artex.control",
        "control_plane_decision": "artex.control",
        "auth_event": "artex.auth",
        "token_event": "artex.tokens",
        "budget_event": "artex.budgets",
    }.get(event_type, "artex.audit")


def _valid_ip(value):
    if not isinstance(value, str) or not value:
        return ""
    try:
        ipaddress.ip_address(value.strip())
        return value.strip()
    except ValueError:
        return ""


def _clean_path(value):
    if not isinstance(value, str) or not value:
        return ""
    text = value.split("#", 1)[0].split("?", 1)[0]
    text = _clean(text, 1024)
    if not text:
        return ""
    if not text.startswith("/"):
        text = "/" + text
    return text


def ocsf_from_event(event, *, source="ledger"):
    if not isinstance(event, dict):
        raise ExportError("audit event must be an object")
    et = event.get("event_type")
    if et not in OCSF_EVENT_TYPES:
        raise ExportError("unsupported audit event_type for OCSF")
    if source not in ("control", "egress", "ledger", "audit"):
        source = "ledger"
    decision = event.get("decision")
    if decision not in ("allow", "deny", "error"):
        raise ExportError("audit event decision is invalid")
    seq = event.get("seq")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
        raise ExportError("audit event seq is invalid")
    event_hash = event.get("event_hash")
    prev_hash = event.get("prev_hash")
    if not isinstance(event_hash, str) or not _HEX64_RE.match(event_hash):
        raise ExportError("audit event_hash is invalid")
    if not isinstance(prev_hash, str) or not _HEX64_RE.match(prev_hash):
        raise ExportError("audit prev_hash is invalid")
    activity_id = _activity_for(event)
    activity_name = OCSF_ACTIVITIES[activity_id]
    severity_id = 4 if decision == "error" else (3 if decision == "deny" else 1)
    severity = {1: "Informational", 3: "Medium", 4: "High"}[severity_id]
    status_id = 1 if decision == "allow" else 2
    status = "Success" if status_id == 1 else "Failure"
    action_id = 1 if decision == "allow" else (2 if decision == "deny" else 3)
    action = {1: "Allowed", 2: "Denied", 3: "Observed"}[action_id]
    disposition_id = 1 if decision == "allow" else (2 if decision == "deny" else 0)
    disposition = {0: "Unknown", 1: "Allowed", 2: "Blocked"}[disposition_id]
    service = _service_for(et)
    actor_name = _clean(event.get("actor") or event.get("principal") or "anonymous", 255) or "anonymous"
    operation = _clean(event.get("action") or et, 128) or et
    reason = _clean(event.get("reason", ""), 512)
    src_endpoint = {}
    client_ip = _valid_ip(event.get("client_ip"))
    if client_ip:
        src_endpoint["ip"] = client_ip
    else:
        src_endpoint["svc_name"] = service
    event_body = {
        "class_uid": OCSF_CLASS_UID,
        "class_name": OCSF_CLASS_NAME,
        "category_uid": OCSF_CATEGORY_UID,
        "category_name": OCSF_CATEGORY_NAME,
        "activity_id": activity_id,
        "activity_name": activity_name,
        "type_uid": OCSF_CLASS_UID * 100 + activity_id,
        "type_name": f"{OCSF_CLASS_NAME}: {activity_name}",
        "time": _epoch_ms(event.get("ts")),
        "metadata": {
            "version": OCSF_VERSION,
            "product": dict(OCSF_PRODUCT),
            "profiles": list(OCSF_PROFILES),
            "log_name": "artex.audit/v1",
            "log_source": source,
            "correlation_uid": event_hash,
            "sequence": seq,
        },
        "severity_id": severity_id,
        "severity": severity,
        "status_id": status_id,
        "status": status,
        "status_detail": reason,
        "action_id": action_id,
        "action": action,
        "disposition_id": disposition_id,
        "disposition": disposition,
        "is_alert": decision in ("deny", "error"),
        "actor": {"user": {"name": actor_name}},
        "api": {"operation": operation, "service": service, "version": "v1"},
        "src_endpoint": src_endpoint,
        "unmapped": {
            "artex": {
                "profile_schema": OCSF_PROFILE_SCHEMA,
                "ledger_schema": "artex.audit/v1",
                "event_type": et,
                "ledger_id": _clean(event.get("ledger_id", ""), 255),
                "task_id": _clean(event.get("task_id", ""), 255),
                "seq": seq,
                "event_hash": event_hash,
                "prev_hash": prev_hash,
                "decision": decision,
            }
        },
    }
    host = _clean(event.get("host", ""), 255)
    resolved_ip = _valid_ip(event.get("resolved_ip"))
    port = event.get("port") if isinstance(event.get("port"), int) and not isinstance(event.get("port"), bool) and 0 <= event.get("port") <= 65535 else None
    dst_endpoint = {}
    if resolved_ip:
        dst_endpoint["ip"] = resolved_ip
    if host:
        if _valid_ip(host):
            dst_endpoint["ip"] = host
        else:
            dst_endpoint["hostname"] = host
    if port:
        dst_endpoint["port"] = port
    if dst_endpoint:
        event_body["dst_endpoint"] = dst_endpoint
    method = _clean(event.get("method", ""), 32).upper()
    path = _clean_path(event.get("path", ""))
    protocol = _clean(event.get("protocol", ""), 32).lower()
    if method or path or host:
        http_request = {}
        if method and re.fullmatch(r"[A-Z][A-Z0-9-]{0,31}", method):
            http_request["http_method"] = method
        url = {}
        if host:
            url["hostname"] = host
        if port:
            url["port"] = port
        if path:
            url["path"] = path
        if protocol in ("http", "https"):
            url["scheme"] = protocol
        if url:
            http_request["url"] = url
        if http_request:
            event_body["http_request"] = http_request
    http_status = event.get("http_status")
    if isinstance(http_status, int) and not isinstance(http_status, bool) and 100 <= http_status <= 599:
        event_body["http_response"] = {"code": http_status}
    for key, limit in (("policy_digest", 128), ("action_hash", 128)):
        value = _clean(event.get(key, ""), limit)
        if value and re.fullmatch(r"[A-Za-z0-9._:/-]+", value):
            event_body["unmapped"]["artex"][key] = value
    validate_ocsf_event(event_body)
    return event_body


def ocsf_from_events(events, *, source="ledger"):
    if not isinstance(events, list):
        raise ExportError("events must be a list")
    return [ocsf_from_event(event, source=source) for event in events]


def render_ocsf_jsonl(events, *, source="ledger"):
    rendered = ocsf_from_events(events, source=source)
    return "".join(json.dumps(event, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n" for event in rendered)


def render_sarif_json(document):
    try:
        validate_sarif(document)
    except ExportError:
        raise
    return json.dumps(document, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
