import hashlib
import json
import logging
import os
import re
import time
import urllib.parse
from datetime import datetime, timedelta, timezone

from gateway import notification_security, notification_store

log = logging.getLogger("gateway.notification_service")

EVENT_LABELS = {
    "finding.created": "Novo achado",
    "finding.critical": "Achado crítico novo",
    "finding.status_changed": "Mudança de status do achado",
    "finding.risk_accepted": "Risco aceito",
    "finding.risk_expiring": "Risco aceito expirando",
    "finding.risk_expired": "Risco aceito expirado",
    "finding.sla_breached": "SLA de achado excedido",
    "issue.sync": "Sincronização de issue",
}
DEFAULT_EVENTS = list(notification_store.EVENT_TYPES)
DEFAULT_SLA_DAYS = {"critical": 1, "high": 3, "medium": 7, "low": 14, "info": 30}
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
PROJECT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._/-]{0,49}$")
GITHUB_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
GITLAB_PROJECT_RE = re.compile(r"^[0-9]+$|^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*$")


def _iso(value):
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    return value


def _parse_iso(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _canonical_json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _finding_snapshot(finding):
    finding = finding if isinstance(finding, dict) else {}
    risk = finding.get("risk_acceptance") if isinstance(finding.get("risk_acceptance"), dict) else None
    risk_clean = None
    if risk:
        risk_clean = {
            "owner": str(risk.get("owner") or "")[:128],
            "justification": str(risk.get("justification") or "")[:2048],
            "compensation": str(risk.get("compensation") or "")[:2048],
            "expires_at": risk.get("expires_at"),
            "accepted_by": str(risk.get("accepted_by") or "")[:128],
            "accepted_at": risk.get("accepted_at"),
            "active": bool(risk.get("active")),
            "expired": bool(risk.get("expired")),
        }
    return {
        "id": str(finding.get("id", "")),
        "canonical_fingerprint": str(finding.get("canonical_fingerprint") or "")[:80],
        "fingerprint_version": str(finding.get("fingerprint_version") or "")[:64],
        "title": str(finding.get("title") or "")[:512],
        "severity": str(finding.get("severity") or "info")[:16],
        "status": str(finding.get("status") or "open")[:32],
        "effective_status": str(finding.get("effective_status") or finding.get("status") or "open")[:32],
        "verification_status": str(finding.get("verification_status") or "unverified")[:32],
        "project": finding.get("project"),
        "finding_class": str(finding.get("finding_class") or "")[:128],
        "endpoint": str(finding.get("endpoint") or "")[:512],
        "method": str(finding.get("method") or "")[:16],
        "version": int(finding.get("version") or 1),
        "reopened_count": int(finding.get("reopened_count") or 0),
        "created_at": finding.get("created_at"),
        "updated_at": finding.get("updated_at"),
        "risk_acceptance": risk_clean,
    }


def _sanitize_details(details):
    cleaned = {}
    if not isinstance(details, dict):
        return cleaned
    for key, value in details.items():
        key_s = re.sub(r"[^A-Za-z0-9_.-]", "", str(key))[:64]
        if not key_s:
            continue
        if isinstance(value, (bool, int, float)) or value is None:
            cleaned[key_s] = value
        elif isinstance(value, str):
            cleaned[key_s] = value[:512]
        elif isinstance(value, list) and len(value) <= 32:
            cleaned[key_s] = [str(item)[:256] for item in value]
    return cleaned


def _event_label(event_type):
    return EVENT_LABELS.get(event_type, event_type)


def _render_lines(event_type, payload, escaper):
    finding = payload.get("finding") or {}
    label = escaper(_event_label(event_type), 120)
    lines = [
        f"ARTEX — {label}",
        f"Finding #{escaper(finding.get('id', ''), 64)} [{escaper(finding.get('severity', 'info'), 32)}] "
        f"status={escaper(finding.get('effective_status') or finding.get('status') or 'open', 32)}",
        f"Title: {escaper(finding.get('title', ''), 300)}",
        f"Fingerprint: {escaper(finding.get('canonical_fingerprint', ''), 96)}",
    ]
    if finding.get("finding_class") or finding.get("endpoint"):
        lines.append(
            f"Resource: {escaper(finding.get('method') or 'GET', 16)} {escaper(finding.get('endpoint', ''), 256)} "
            f"class={escaper(finding.get('finding_class', ''), 96)}"
        )
    if finding.get("project"):
        lines.append(f"Project: {escaper(finding.get('project', ''), 64)}")
    if payload.get("from_status") or payload.get("to_status"):
        lines.append(
            f"Status transition: {escaper(payload.get('from_status') or '', 32)} -> {escaper(payload.get('to_status') or '', 32)}"
        )
    risk = finding.get("risk_acceptance")
    if isinstance(risk, dict):
        lines.append(
            f"Risk accepted: owner={escaper(risk.get('owner', ''), 128)} expires={escaper(risk.get('expires_at') or '', 64)} "
            f"active={bool(risk.get('active'))} expired={bool(risk.get('expired'))}"
        )
    details = payload.get("details") if isinstance(payload.get("details"), dict) else {}
    for key in ("reason", "outcome", "age_days", "sla_days"):
        if key in details and details[key] not in (None, ""):
            lines.append(f"{escaper(key, 32)}: {escaper(details[key], 128)}")
    lines.append("Evidence: consulte o finding no control plane (sem corpo bruto/segredos).")
    return lines


def render_markdown(event_type, payload):
    return "\n".join(_render_lines(event_type, payload, notification_security.escape_markdown))


def render_slack(event_type, payload):
    lines = _render_lines(event_type, payload, notification_security.escape_slack)
    return "\n".join(lines)


def render_email_body(event_type, payload):
    return "\n".join(_render_lines(event_type, payload, notification_security.escape_markdown))


def render_teams_html(event_type, payload):
    lines = _render_lines(event_type, payload, notification_security.escape_html)
    return "<br>".join(lines)


def _delivery_finding(payload):
    finding = dict(payload.get("finding") or {})
    escaped = {}
    for key, value in finding.items():
        if isinstance(value, str):
            escaped[key] = notification_security.escape_markdown(value, 512)
        elif isinstance(value, dict):
            escaped[key] = {
                k: notification_security.escape_markdown(v, 512) if isinstance(v, str) else v
                for k, v in value.items()
            }
        else:
            escaped[key] = value
    return escaped


class NotificationService:
    def __init__(self, *, store, evidence_store=None, box=None, env=None, now_fn=None, max_attempts=None, retry_base=None):
        self.store = store
        self.evidence_store = evidence_store
        self.env = dict(os.environ) if env is None else dict(env)
        self.box = box or notification_security.SecretBox(env=self.env)
        self.now_fn = now_fn or (lambda: datetime.now(timezone.utc))
        self.max_attempts = int(max_attempts if max_attempts is not None else self.env.get("ARTEX_CONTROL_NOTIFY_MAX_ATTEMPTS", "8"))
        self.retry_base = float(retry_base if retry_base is not None else self.env.get("ARTEX_CONTROL_NOTIFY_RETRY_BASE", "5"))
        self.sla_days = dict(DEFAULT_SLA_DAYS)
        for sev in list(self.sla_days):
            raw = self.env.get(f"ARTEX_CONTROL_SLA_{sev.upper()}_DAYS")
            if raw:
                try:
                    self.sla_days[sev] = max(1, int(raw))
                except ValueError:
                    pass
        raw_window = self.env.get("ARTEX_CONTROL_RISK_EXPIRY_WINDOW_DAYS", "3")
        try:
            self.risk_expiry_window_days = max(1, int(raw_window))
        except ValueError:
            self.risk_expiry_window_days = 3

    def _aad(self, kind, record_id):
        return f"artex-notify/v1:{kind}:{record_id}"

    def _validate_events(self, events):
        if events is None:
            return list(DEFAULT_EVENTS)
        if not isinstance(events, list) or not events or len(events) > 32:
            raise notification_store.ValidationError("events must be a non-empty list up to 32 entries")
        cleaned = []
        for item in events:
            if not isinstance(item, str) or item not in notification_store.EVENT_TYPES:
                raise notification_store.ValidationError("invalid notification event")
            if item not in cleaned:
                cleaned.append(item)
        return cleaned

    def _validate_project_filter(self, value):
        if value is None or value == "":
            return None
        if not isinstance(value, str) or not PROJECT_RE.match(value.strip()):
            raise notification_store.ValidationError("invalid project_filter")
        return value.strip()

    def _validate_rate(self, value):
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 600:
            raise notification_store.ValidationError("rate_limit_per_minute must be between 1 and 600")
        return value

    def _validate_name(self, value):
        if not isinstance(value, str) or not NAME_RE.match(value.strip()):
            raise notification_store.ValidationError("invalid name")
        return value.strip()

    def validate_channel_config(self, kind, config):
        if not isinstance(config, dict):
            raise notification_store.ValidationError("config must be an object")
        config = {str(k): v for k, v in config.items()}
        timeout = config.get("timeout_seconds", 10)
        if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 60:
            raise notification_store.ValidationError("timeout_seconds must be between 1 and 60")
        if kind in ("webhook", "slack", "teams"):
            try:
                url = notification_security.validate_outbound_url(config.get("url"), env=self.env, field="url")
            except notification_security.NotificationSecurityError as exc:
                raise notification_store.ValidationError(str(exc)) from exc
            secret = config.get("signing_secret") or ""
            if secret and (not isinstance(secret, str) or len(secret) > 512):
                raise notification_store.ValidationError("signing_secret must be a string up to 512 characters")
            return {"url": url, "signing_secret": secret, "timeout_seconds": timeout}
        if kind == "email":
            try:
                cfg = notification_security.validate_smtp_config(config)
            except notification_security.NotificationSecurityError as exc:
                raise notification_store.ValidationError(str(exc)) from exc
            cfg["timeout_seconds"] = timeout
            return cfg
        raise notification_store.ValidationError("invalid channel kind")

    def create_channel(self, payload, *, actor="system"):
        if not isinstance(payload, dict):
            raise notification_store.ValidationError("channel payload must be an object")
        kind = payload.get("kind")
        if kind not in notification_store.CHANNEL_KINDS:
            raise notification_store.ValidationError("kind must be webhook, slack, teams or email")
        name = self._validate_name(payload.get("name"))
        config = self.validate_channel_config(kind, payload.get("config"))
        events = self._validate_events(payload.get("events"))
        project_filter = self._validate_project_filter(payload.get("project_filter"))
        rate = self._validate_rate(payload.get("rate_limit_per_minute", 30))
        channel_id = "nch-" + hashlib.sha256(f"{name}:{kind}:{self.now_fn().timestamp()}".encode()).hexdigest()[:12]
        encrypted = self.box.encrypt_json(config, aad=self._aad("channel", channel_id))
        doc = self.store.create_channel(
            channel_id=channel_id, name=name, kind=kind, config_encrypted=encrypted,
            enabled=bool(payload.get("enabled", True)), events=events, project_filter=project_filter,
            rate_limit_per_minute=rate, actor=actor,
        )
        doc["config_masked"] = notification_security.mask_config(kind, config)
        return doc

    def list_channels(self):
        result = []
        for record in self.store.list_channel_records():
            doc = dict(record)
            doc.pop("config_encrypted", None)
            try:
                config = self.box.decrypt_json(record["config_encrypted"], aad=self._aad("channel", record["id"]))
                doc["config_masked"] = notification_security.mask_config(record["kind"], config)
            except Exception:
                doc["config_masked"] = {"masked": True}
            result.append(doc)
        return result

    def set_channel_enabled(self, channel_id, enabled):
        doc = self.store.set_channel_enabled(channel_id, enabled)
        doc.pop("config_encrypted", None)
        return doc

    def validate_integration_config(self, provider, config):
        if not isinstance(config, dict):
            raise notification_store.ValidationError("config must be an object")
        config = {str(k): v for k, v in config.items()}
        token = config.get("token")
        if not isinstance(token, str) or not token.strip() or len(token) > 4096 or "\n" in token or "\r" in token:
            raise notification_store.ValidationError("integration token is required")
        labels = config.get("labels") or []
        if not isinstance(labels, list) or len(labels) > 20 or not all(isinstance(item, str) and LABEL_RE.match(item) for item in labels):
            raise notification_store.ValidationError("labels must be a list of safe label names up to 20")
        timeout = config.get("timeout_seconds", 10)
        if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 60:
            raise notification_store.ValidationError("timeout_seconds must be between 1 and 60")
        return {"token": token.strip(), "labels": list(labels), "timeout_seconds": timeout, "issue_type": config.get("issue_type", "issue")}

    def validate_integration_targets(self, provider, base_url, repository):
        try:
            normalized = notification_security.validate_outbound_url(base_url, env=self.env, field="base_url")
        except notification_security.NotificationSecurityError as exc:
            raise notification_store.ValidationError(str(exc)) from exc
        if not isinstance(repository, str) or not repository.strip() or len(repository) > 200:
            raise notification_store.ValidationError("repository is required")
        repo = repository.strip()
        if provider == "github":
            if not GITHUB_REPO_RE.match(repo) or ".." in repo.split("/"):
                raise notification_store.ValidationError("github repository must be owner/repo")
        elif provider == "gitlab":
            if not GITLAB_PROJECT_RE.match(repo) or ".." in repo.split("/"):
                raise notification_store.ValidationError("gitlab repository/project is invalid")
        else:
            raise notification_store.ValidationError("provider must be github or gitlab")
        return normalized.rstrip("/"), repo

    def create_integration(self, payload, *, actor="system"):
        if not isinstance(payload, dict):
            raise notification_store.ValidationError("integration payload must be an object")
        provider = payload.get("provider")
        if provider not in notification_store.INTEGRATION_PROVIDERS:
            raise notification_store.ValidationError("provider must be github or gitlab")
        name = self._validate_name(payload.get("name"))
        base_url, repository = self.validate_integration_targets(provider, payload.get("base_url"), payload.get("repository"))
        config = self.validate_integration_config(provider, payload.get("config"))
        events = self._validate_events(payload.get("events"))
        project_filter = self._validate_project_filter(payload.get("project_filter"))
        rate = self._validate_rate(payload.get("rate_limit_per_minute", 30))
        close_on_fixed = bool(payload.get("close_on_fixed", True))
        integration_id = "nit-" + hashlib.sha256(f"{name}:{provider}:{self.now_fn().timestamp()}".encode()).hexdigest()[:12]
        encrypted = self.box.encrypt_json(config, aad=self._aad("integration", integration_id))
        doc = self.store.create_integration(
            integration_id=integration_id, name=name, provider=provider, base_url=base_url,
            repository=repository, config_encrypted=encrypted, enabled=bool(payload.get("enabled", True)),
            events=events, project_filter=project_filter, close_on_fixed=close_on_fixed,
            rate_limit_per_minute=rate, actor=actor,
        )
        doc["config_masked"] = notification_security.mask_integration_config(provider, config)
        return doc

    def list_integrations(self):
        result = []
        for record in self.store.list_integration_records():
            doc = dict(record)
            doc.pop("config_encrypted", None)
            try:
                config = self.box.decrypt_json(record["config_encrypted"], aad=self._aad("integration", record["id"]))
                doc["config_masked"] = notification_security.mask_integration_config(record["provider"], config)
            except Exception:
                doc["config_masked"] = {"masked": True}
            result.append(doc)
        return result

    def set_integration_enabled(self, integration_id, enabled):
        doc = self.store.set_integration_enabled(integration_id, enabled)
        doc.pop("config_encrypted", None)
        return doc

    def _event_id(self, event_type, finding, *, dedup_suffix="", details=None, occurred_at=None):
        snapshot = _finding_snapshot(finding)
        basis = {
            "schema": "artex.notify-event/v1",
            "event_type": event_type,
            "finding_id": snapshot["id"],
            "canonical_fingerprint": snapshot["canonical_fingerprint"],
            "suffix": dedup_suffix,
            "details": _sanitize_details(details),
            "occurred_at": occurred_at,
        }
        return "evt-" + hashlib.sha256(_canonical_json(basis).encode("utf-8")).hexdigest()[:32]

    def _project_matches(self, target, finding):
        project_filter = target.get("project_filter")
        if not project_filter:
            return True
        return (finding.get("project") or "") == project_filter

    def _events_match(self, target, event_type):
        events = target.get("events") or []
        return event_type in events or "*" in events

    def emit_event(self, event_type, finding, *, from_status=None, to_status=None, details=None, occurred_at=None, actor="system", dedup_suffix=""):
        if event_type not in notification_store.EVENT_TYPES:
            raise notification_store.ValidationError("invalid notification event type")
        now = self.now_fn()
        occurred = occurred_at or _iso(now)
        finding = finding if isinstance(finding, dict) else {}
        payload = {
            "schema_version": "artex.notify-event/v1",
            "event_type": event_type,
            "event_id": self._event_id(event_type, finding, dedup_suffix=dedup_suffix, details=details, occurred_at=occurred),
            "occurred_at": occurred,
            "actor": str(actor or "system")[:128],
            "finding": _finding_snapshot(finding),
            "from_status": from_status,
            "to_status": to_status,
            "details": _sanitize_details(details),
        }
        counts = {"channels": 0, "integrations": 0, "outbox": 0, "deduplicated": 0}
        for channel in self.store.list_enabled_channels():
            if not self._events_match(channel, event_type) or not self._project_matches(channel, finding):
                continue
            dedup_key = f"channel:{channel['id']}:{payload['event_id']}"
            row = self.store.enqueue(
                kind="channel", target_id=channel["id"], event_id=payload["event_id"],
                dedup_key=dedup_key, event_type=event_type,
                finding_id=finding.get("id") if str(finding.get("id", "")).isdigit() else None,
                payload=payload, max_attempts=self.max_attempts, now=now,
            )
            counts["channels"] += 1
            counts["outbox"] += 1
            if not row.get("created"):
                counts["deduplicated"] += 1
        for integration in self.store.list_enabled_integrations():
            if not self._events_match(integration, event_type) or not self._project_matches(integration, finding):
                continue
            dedup_key = f"issue:{integration['id']}:{payload['event_id']}"
            row = self.store.enqueue(
                kind="issue", target_id=integration["id"], event_id=payload["event_id"],
                dedup_key=dedup_key, event_type=event_type,
                finding_id=finding.get("id") if str(finding.get("id", "")).isdigit() else None,
                payload=payload, max_attempts=self.max_attempts, now=now,
            )
            counts["integrations"] += 1
            counts["outbox"] += 1
            if not row.get("created"):
                counts["deduplicated"] += 1
        return counts

    def emit_event_safe(self, event_type, finding, **kwargs):
        try:
            return self.emit_event(event_type, finding, **kwargs)
        except Exception as exc:
            log.warning("notification enqueue failed: %s", type(exc).__name__)
            return {"channels": 0, "integrations": 0, "outbox": 0, "deduplicated": 0, "error": type(exc).__name__}

    def _channel_delivery(self, channel, payload):
        config = self.box.decrypt_json(channel["config_encrypted"], aad=self._aad("channel", channel["id"]))
        kind = channel["kind"]
        event_type = payload["event_type"]
        timeout = int(config.get("timeout_seconds") or 10)
        secret = config.get("signing_secret") or ""
        if kind == "webhook":
            details = payload.get("details") if isinstance(payload.get("details"), dict) else {}
            safe_details = {
                str(key): notification_security.escape_markdown(value, 512) if isinstance(value, str) else value
                for key, value in details.items()
            }
            body = {
                "schema_version": "artex.notify-event/v1",
                "event_id": payload["event_id"],
                "event_type": event_type,
                "occurred_at": payload["occurred_at"],
                "message": render_markdown(event_type, payload),
                "finding": _delivery_finding(payload),
                "from_status": notification_security.escape_markdown(payload.get("from_status") or "", 32) or None,
                "to_status": notification_security.escape_markdown(payload.get("to_status") or "", 32) or None,
                "details": safe_details,
            }
            raw = _canonical_json(body).encode("utf-8")
            headers = {"User-Agent": "ARTEX-notify/1", "X-Artex-Event": event_type, "X-Artex-Event-Id": payload["event_id"]}
            if secret:
                headers["X-Artex-Signature"] = notification_security.sign_payload(secret, raw)
            notification_security.safe_http_json(config["url"], raw_body=raw, headers=headers, timeout=timeout, env=self.env)
            return
        if kind == "slack":
            text = render_slack(event_type, payload)
            raw = _canonical_json({"text": text}).encode("utf-8")
            headers = {"User-Agent": "ARTEX-notify/1", "X-Artex-Event": event_type}
            if secret:
                headers["X-Artex-Signature"] = notification_security.sign_payload(secret, raw)
            notification_security.safe_http_json(config["url"], raw_body=raw, headers=headers, timeout=timeout, env=self.env)
            return
        if kind == "teams":
            card = {
                "@type": "MessageCard",
                "@context": "https://schema.org/extensions",
                "summary": notification_security.sanitize_header(f"ARTEX — {_event_label(event_type)}", 120),
                "title": f"ARTEX — {_event_label(event_type)}",
                "text": render_teams_html(event_type, payload),
            }
            raw = _canonical_json(card).encode("utf-8")
            headers = {"User-Agent": "ARTEX-notify/1", "X-Artex-Event": event_type}
            if secret:
                headers["X-Artex-Signature"] = notification_security.sign_payload(secret, raw)
            notification_security.safe_http_json(config["url"], raw_body=raw, headers=headers, timeout=timeout, env=self.env)
            return
        if kind == "email":
            finding = payload.get("finding") or {}
            subject = notification_security.sanitize_header(
                f"[ARTEX] {_event_label(event_type)} - finding #{finding.get('id', '')} ({finding.get('severity', 'info')})", 200
            )
            notification_security.send_email(config, subject, render_email_body(event_type, payload), timeout=timeout)
            return
        raise notification_security.NotificationTransportError("notify_unknown_channel_kind")

    def _issue_draft(self, payload, integration_id):
        finding = payload.get("finding") or {}
        fp = finding.get("canonical_fingerprint") or ""
        marker = f"<!-- artex-finding:{fp} integration:{integration_id} -->"
        escaped_title = notification_security.escape_markdown(finding.get("title", "Finding"), 180)
        escaped_severity = notification_security.escape_markdown(finding.get("severity", "info"), 32)
        title = notification_security.sanitize_header(f"[ARTEX][{escaped_severity}] {escaped_title}", 220)
        body = render_markdown(payload.get("event_type", "issue.sync"), payload)
        body += f"\n\n---\nARTEX finding: `{finding.get('id', '')}` · fingerprint: `{fp}`\n\n{marker}\n"
        return title, body, marker

    def _github_request(self, base_url, repository, token, method, path, payload=None, timeout=10):
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "ARTEX-notify/1",
        }
        url = f"{base_url}/repos/{repository}{path}"
        status, _, raw = notification_security.safe_http_json(url, method=method, payload=payload, headers=headers, timeout=timeout, env=self.env)
        try:
            parsed = json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            parsed = {}
        return status, parsed

    def _gitlab_request(self, base_url, repository, token, method, path, payload=None, timeout=10):
        headers = {"PRIVATE-TOKEN": token, "Accept": "application/json", "User-Agent": "ARTEX-notify/1"}
        project = urllib.parse.quote(repository, safe="")
        url = f"{base_url}/projects/{project}{path}"
        status, _, raw = notification_security.safe_http_json(url, method=method, payload=payload, headers=headers, timeout=timeout, env=self.env)
        try:
            parsed = json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            parsed = {}
        return status, parsed

    def _normalize_issue_state(self, provider, value):
        text = str(value or "").lower()
        if provider == "gitlab" and text == "opened":
            return "open"
        return "closed" if text == "closed" else "open"

    def _issue_create_or_update(self, integration, config, payload, title, body, marker, desired_state):
        provider = integration["provider"]
        base_url = integration["base_url"]
        repo = integration["repository"]
        token = config["token"]
        labels = list(config.get("labels") or [])
        timeout = int(config.get("timeout_seconds") or 10)
        existing_link = self.store.get_link_for_finding(payload["finding"]["id"], integration["id"])
        external_id = existing_link["external_id"] if existing_link else None
        current_state = existing_link["state"] if existing_link else None
        issue_url = existing_link["issue_url"] if existing_link else ""
        if not external_id:
            if provider == "github":
                status, listed = self._github_request(base_url, repo, token, "GET", "/issues?state=all&per_page=100", timeout=timeout)
                if status != 200 or not isinstance(listed, list):
                    raise notification_security.NotificationTransportError("notify_issue_search_failed")
                for item in listed:
                    if isinstance(item, dict) and marker in str(item.get("body") or ""):
                        external_id = str(item.get("number"))
                        issue_url = str(item.get("html_url") or "")
                        current_state = self._normalize_issue_state(provider, item.get("state"))
                        break
            else:
                query = urllib.parse.urlencode({"state": "all", "search": f"artex-finding:{payload['finding']['canonical_fingerprint']}", "per_page": 100})
                status, listed = self._gitlab_request(base_url, repo, token, "GET", f"/issues?{query}", timeout=timeout)
                if status != 200 or not isinstance(listed, list):
                    raise notification_security.NotificationTransportError("notify_issue_search_failed")
                for item in listed:
                    if isinstance(item, dict) and marker in str(item.get("description") or ""):
                        external_id = str(item.get("iid"))
                        issue_url = str(item.get("web_url") or "")
                        current_state = self._normalize_issue_state(provider, item.get("state"))
                        break
        if not external_id:
            if provider == "github":
                issue_payload = {"title": title, "body": body}
                if labels:
                    issue_payload["labels"] = labels
                status, created = self._github_request(base_url, repo, token, "POST", "/issues", payload=issue_payload, timeout=timeout)
                if status not in (200, 201) or not isinstance(created, dict) or created.get("number") is None:
                    raise notification_security.NotificationTransportError("notify_issue_create_failed")
                external_id = str(created.get("number"))
                issue_url = str(created.get("html_url") or "")
                current_state = self._normalize_issue_state(provider, created.get("state"))
            else:
                issue_payload = {"title": title, "description": body}
                if labels:
                    issue_payload["labels"] = ",".join(labels)
                status, created = self._gitlab_request(base_url, repo, token, "POST", "/issues", payload=issue_payload, timeout=timeout)
                if status not in (200, 201) or not isinstance(created, dict) or created.get("iid") is None:
                    raise notification_security.NotificationTransportError("notify_issue_create_failed")
                external_id = str(created.get("iid"))
                issue_url = str(created.get("web_url") or "")
                current_state = self._normalize_issue_state(provider, created.get("state"))
        else:
            if provider == "github":
                issue_payload = {"title": title, "body": body, "state": desired_state}
                if labels:
                    issue_payload["labels"] = labels
                status, updated = self._github_request(base_url, repo, token, "PATCH", f"/issues/{urllib.parse.quote(external_id)}", payload=issue_payload, timeout=timeout)
                if status not in (200, 201) or not isinstance(updated, dict):
                    raise notification_security.NotificationTransportError("notify_issue_update_failed")
                external_id = str(updated.get("number") or external_id)
                issue_url = str(updated.get("html_url") or issue_url)
                current_state = self._normalize_issue_state(provider, updated.get("state") or desired_state)
            else:
                issue_payload = {"title": title, "description": body}
                if labels:
                    issue_payload["labels"] = ",".join(labels)
                if current_state != desired_state:
                    issue_payload["state_event"] = "close" if desired_state == "closed" else "reopen"
                status, updated = self._gitlab_request(base_url, repo, token, "PUT", f"/issues/{urllib.parse.quote(external_id)}", payload=issue_payload, timeout=timeout)
                if status not in (200, 201) or not isinstance(updated, dict):
                    raise notification_security.NotificationTransportError("notify_issue_update_failed")
                external_id = str(updated.get("iid") or external_id)
                issue_url = str(updated.get("web_url") or issue_url)
                current_state = self._normalize_issue_state(provider, updated.get("state") or desired_state)
        link = self.store.upsert_link(
            finding_id=payload["finding"]["id"], integration_id=integration["id"], provider=provider,
            external_id=external_id, issue_url=issue_url or f"issue:{external_id}", state=current_state or desired_state, now=self.now_fn(),
        )
        return link

    def _issue_delivery(self, integration, payload):
        config = self.box.decrypt_json(integration["config_encrypted"], aad=self._aad("integration", integration["id"]))
        title, body, marker = self._issue_draft(payload, integration["id"])
        status = (payload.get("finding") or {}).get("effective_status") or (payload.get("finding") or {}).get("status") or "open"
        desired_state = "closed" if status == "fixed" and integration.get("close_on_fixed") else "open"
        return self._issue_create_or_update(integration, config, payload, title, body, marker, desired_state)

    def refresh_link(self, link_id):
        link = self.store.get_link(link_id)
        integration = self.store.get_integration_record(link["integration_id"])
        config = self.box.decrypt_json(integration["config_encrypted"], aad=self._aad("integration", integration["id"]))
        token = config["token"]
        timeout = int(config.get("timeout_seconds") or 10)
        if integration["provider"] == "github":
            status, issue = self._github_request(integration["base_url"], integration["repository"], token, "GET", f"/issues/{urllib.parse.quote(link['external_id'])}", timeout=timeout)
        else:
            status, issue = self._gitlab_request(integration["base_url"], integration["repository"], token, "GET", f"/issues/{urllib.parse.quote(link['external_id'])}", timeout=timeout)
        if status != 200 or not isinstance(issue, dict):
            raise notification_security.NotificationTransportError("notify_issue_refresh_failed")
        state = self._normalize_issue_state(integration["provider"], issue.get("state"))
        url = issue.get("html_url") if integration["provider"] == "github" else issue.get("web_url")
        return self.store.update_link_state(link["id"], state=state, issue_url=url or link["issue_url"], last_synced_at=self.now_fn())

    def links_for_finding(self, finding_id):
        return self.store.list_links(finding_id=finding_id)

    def sync_findings(self, payload, *, actor="system"):
        if not isinstance(payload, dict):
            raise notification_store.ValidationError("sync payload must be an object")
        finding_id = payload.get("finding_id")
        project = payload.get("project")
        findings = []
        if finding_id is not None:
            if self.evidence_store is None:
                raise notification_store.ValidationError("evidence store unavailable")
            findings = [self.evidence_store.get_finding(finding_id)]
        else:
            if self.evidence_store is None:
                raise notification_store.ValidationError("evidence store unavailable")
            if project is not None and (not isinstance(project, str) or not PROJECT_RE.match(project)):
                raise notification_store.ValidationError("invalid project")
            findings = self.evidence_store.list_findings(project=project)
        integrations = self.store.list_enabled_integrations()
        counts = {"findings": 0, "integrations": 0, "outbox": 0, "deduplicated": 0}
        now = self.now_fn()
        for finding in findings:
            snapshot = _finding_snapshot(finding)
            event_id = "evt-" + hashlib.sha256(_canonical_json({
                "schema": "artex.notify-sync/v1", "finding_id": snapshot["id"],
                "version": snapshot["version"], "status": snapshot["effective_status"],
                "fingerprint": snapshot["canonical_fingerprint"],
            }).encode("utf-8")).hexdigest()[:32]
            payload_doc = {
                "schema_version": "artex.notify-event/v1",
                "event_type": "issue.sync",
                "event_id": event_id,
                "occurred_at": _iso(now),
                "actor": str(actor or "system")[:128],
                "finding": snapshot,
                "from_status": None,
                "to_status": snapshot["status"],
                "details": {"sync": True},
            }
            matched = False
            for integration in integrations:
                if not self._project_matches(integration, snapshot):
                    continue
                row = self.store.enqueue(
                    kind="issue", target_id=integration["id"], event_id=event_id,
                    dedup_key=f"issue:{integration['id']}:{event_id}", event_type="issue.sync",
                    finding_id=snapshot["id"] if snapshot["id"].isdigit() else None,
                    payload=payload_doc, max_attempts=self.max_attempts, now=now,
                )
                matched = True
                counts["integrations"] += 1
                counts["outbox"] += 1
                if not row.get("created"):
                    counts["deduplicated"] += 1
            if matched:
                counts["findings"] += 1
        return counts

    def sweep(self, *, project=None):
        if self.evidence_store is None:
            raise notification_store.ValidationError("evidence store unavailable")
        findings = self.evidence_store.list_findings(project=project)
        now = self.now_fn()
        counts = {"findings": len(findings), "sla": 0, "risk_expiring": 0, "risk_expired": 0, "outbox": 0}
        for finding in findings:
            status = finding.get("effective_status") or finding.get("status") or "open"
            severity = finding.get("severity") or "info"
            if status in ("open", "confirmed") and severity in self.sla_days:
                created = _parse_iso(finding.get("first_seen_at") or finding.get("created_at"))
                if created is not None:
                    age_days = (now - created).total_seconds() / 86400.0
                    threshold = self.sla_days[severity]
                    if age_days >= threshold:
                        result = self.emit_event_safe(
                            "finding.sla_breached", finding,
                            details={"age_days": round(age_days, 1), "sla_days": threshold, "severity": severity},
                            occurred_at=_iso(now),
                            dedup_suffix=f"sla:{severity}:{int(finding.get('reopened_count') or 0)}",
                        )
                        if result.get("channels") or result.get("integrations"):
                            counts["sla"] += 1
                            counts["outbox"] += int(result.get("outbox") or 0)
            risk = finding.get("risk_acceptance")
            if isinstance(risk, dict) and risk.get("expires_at"):
                expires = _parse_iso(risk.get("expires_at"))
                if expires is not None:
                    if expires <= now:
                        result = self.emit_event_safe(
                            "finding.risk_expired", finding,
                            details={"expires_at": risk.get("expires_at"), "owner": risk.get("owner")},
                            occurred_at=_iso(now), dedup_suffix=f"expired:{risk.get('expires_at')}",
                        )
                        if result.get("channels") or result.get("integrations"):
                            counts["risk_expired"] += 1
                            counts["outbox"] += int(result.get("outbox") or 0)
                    elif expires <= now + timedelta(days=self.risk_expiry_window_days) and risk.get("active"):
                        result = self.emit_event_safe(
                            "finding.risk_expiring", finding,
                            details={"expires_at": risk.get("expires_at"), "owner": risk.get("owner")},
                            occurred_at=_iso(now), dedup_suffix=f"expiring:{risk.get('expires_at')}",
                        )
                        if result.get("channels") or result.get("integrations"):
                            counts["risk_expiring"] += 1
                            counts["outbox"] += int(result.get("outbox") or 0)
        return counts

    def _retry_delay(self, attempts):
        base = max(float(self.retry_base), 0.0)
        return min(base * (2 ** max(int(attempts), 0)), 3600.0)

    def _dispatch_one(self, row, now):
        if row["kind"] == "channel":
            channel = self.store.get_channel_record(row["target_id"])
            if not channel["enabled"]:
                return {"outcome": "skipped", "attempts": row["attempts"], "error": "channel_disabled"}
            limit = int(channel["rate_limit_per_minute"])
            if self.store.recent_deliveries(row["target_id"], kind="channel", window_seconds=60, now=now) >= limit:
                self.store.defer(row["id"], next_attempt_at=now + timedelta(seconds=60), reason="rate_limited", now=now)
                return {"outcome": "deferred", "attempts": row["attempts"], "error": "rate_limited"}
            self._channel_delivery(channel, row["payload"])
            self.store.mark_delivered(row["id"], now=now)
            return {"outcome": "delivered", "attempts": row["attempts"] + 1, "error": ""}
        integration = self.store.get_integration_record(row["target_id"])
        if not integration["enabled"]:
            return {"outcome": "skipped", "attempts": row["attempts"], "error": "integration_disabled"}
        limit = int(integration["rate_limit_per_minute"])
        if self.store.recent_deliveries(row["target_id"], kind="issue", window_seconds=60, now=now) >= limit:
            self.store.defer(row["id"], next_attempt_at=now + timedelta(minutes=1), reason="rate_limited", now=now)
            return {"outcome": "deferred", "attempts": row["attempts"], "error": "rate_limited"}
        self._issue_delivery(integration, row["payload"])
        self.store.mark_delivered(row["id"], now=now)
        return {"outcome": "delivered", "attempts": row["attempts"] + 1, "error": ""}

    def dispatch_pending(self, *, limit=20):
        now = self.now_fn()
        rows = self.store.claim_due(limit=max(1, min(int(limit), 100)), lease_seconds=60, now=now)
        summary = {"claimed": len(rows), "delivered": 0, "failed": 0, "deferred": 0, "skipped": 0, "dead_letter": 0, "items": []}
        for row in rows:
            item = {"id": row["id"], "kind": row["kind"], "target_id": row["target_id"], "event_type": row["event_type"]}
            try:
                result = self._dispatch_one(row, now)
                item.update(result)
                if result["outcome"] == "delivered":
                    summary["delivered"] += 1
                elif result["outcome"] == "deferred":
                    summary["deferred"] += 1
                else:
                    # disabled target is intentionally skipped and closed as delivered to avoid
                    # replaying forever; the event is retained in the outbox for audit/retry policy changes.
                    self.store.mark_delivered(row["id"], now=now)
                    summary["skipped"] += 1
            except Exception as exc:
                reason = exc.reason if isinstance(exc, notification_security.NotificationTransportError) else type(exc).__name__
                if isinstance(exc, notification_security.NotificationSecurityError):
                    reason = "notify_config_invalid"
                attempts_before = int(row["attempts"])
                dead = attempts_before + 1 >= int(row["max_attempts"])
                delay = self._retry_delay(attempts_before)
                updated = self.store.mark_failed(
                    row["id"], error=reason, next_attempt_at=now + timedelta(seconds=delay),
                    dead_letter=dead, now=now,
                )
                item.update({
                    "outcome": "dead_letter" if dead else "failed",
                    "attempts": updated["attempts"],
                    "error": reason,
                    "next_attempt_at": updated["next_attempt_at"],
                })
                if dead:
                    summary["dead_letter"] += 1
                else:
                    summary["failed"] += 1
            summary["items"].append(item)
        return summary

    def run_once(self):
        sweep_result = self.sweep()
        dispatch_result = self.dispatch_pending()
        return {"sweep": sweep_result, "dispatch": dispatch_result}

    def retry_outbox(self, outbox_id):
        return self.store.reset_outbox(outbox_id, now=self.now_fn())
