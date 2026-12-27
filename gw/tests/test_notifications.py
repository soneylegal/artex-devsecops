import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "gw"))
sys.path.insert(0, str(ROOT / "scripts"))
from gateway import notification_security, notification_service, notification_store
from gw.tests.test_scan_service import FakeEvidenceStore, FakeScanStore, _now, signed_policy
from gateway import scan_service


class FakeNotifyStore:
    def __init__(self):
        self.channels = []
        self.integrations = []
        self.outbox = []
        self.links = []
        self.next_outbox = 1
        self.next_link = 1

    def create_channel(self, **kwargs):
        doc = dict(kwargs)
        doc["id"] = kwargs.get("channel_id") or kwargs.get("id")
        doc.update({"created_at": "2026-12-23T00:00:00Z", "updated_at": "2026-12-23T00:00:00Z"})
        self.channels.append(doc)
        return dict(doc)

    def list_channel_records(self):
        return [dict(c) for c in self.channels]

    def list_channels(self):
        return [dict(c) for c in self.channels]

    def get_channel_record(self, channel_id):
        for channel in self.channels:
            if channel["id"] == channel_id:
                return dict(channel)
        raise notification_store.NotFoundError("channel not found")

    def set_channel_enabled(self, channel_id, enabled):
        channel = self.get_channel_record(channel_id)
        for item in self.channels:
            if item["id"] == channel_id:
                item["enabled"] = bool(enabled)
                return dict(item)
        raise notification_store.NotFoundError("channel not found")

    def list_enabled_channels(self):
        return [dict(c) for c in self.channels if c.get("enabled")]

    def create_integration(self, **kwargs):
        doc = dict(kwargs)
        doc["id"] = kwargs.get("integration_id") or kwargs.get("id")
        doc.update({"created_at": "2026-12-23T00:00:00Z", "updated_at": "2026-12-23T00:00:00Z"})
        self.integrations.append(doc)
        return dict(doc)

    def list_integration_records(self):
        return [dict(i) for i in self.integrations]

    def list_enabled_integrations(self):
        return [dict(i) for i in self.integrations if i.get("enabled")]

    def get_integration_record(self, integration_id):
        for integration in self.integrations:
            if integration["id"] == integration_id:
                return dict(integration)
        raise notification_store.NotFoundError("integration not found")

    def set_integration_enabled(self, integration_id, enabled):
        for item in self.integrations:
            if item["id"] == integration_id:
                item["enabled"] = bool(enabled)
                return dict(item)
        raise notification_store.NotFoundError("integration not found")

    def enqueue(self, **kwargs):
        for row in self.outbox:
            if row["dedup_key"] == kwargs["dedup_key"]:
                out = dict(row)
                out["created"] = False
                return out
        row = {
            "id": str(self.next_outbox),
            "kind": kwargs["kind"],
            "target_id": kwargs["target_id"],
            "event_id": kwargs["event_id"],
            "dedup_key": kwargs["dedup_key"],
            "event_type": kwargs["event_type"],
            "finding_id": str(kwargs.get("finding_id")) if kwargs.get("finding_id") is not None else None,
            "payload": kwargs["payload"],
            "status": "pending",
            "attempts": 0,
            "max_attempts": int(kwargs.get("max_attempts", 8)),
            "next_attempt_at": kwargs.get("now") or datetime.now(timezone.utc),
            "lease_until": None,
            "last_error": "",
            "created_at": kwargs.get("now") or datetime.now(timezone.utc),
            "updated_at": kwargs.get("now") or datetime.now(timezone.utc),
            "delivered_at": None,
        }
        self.next_outbox += 1
        self.outbox.append(row)
        out = dict(row)
        out["created"] = True
        return out

    def _out_doc(self, row):
        result = dict(row)
        for key in ("next_attempt_at", "created_at", "updated_at", "delivered_at", "lease_until"):
            value = result.get(key)
            if isinstance(value, datetime):
                result[key] = notification_service._iso(value)
        result.pop("dedup_key", None)
        result.pop("lease_until", None)
        return result

    def claim_due(self, *, limit=20, lease_seconds=60, now=None):
        now = now or datetime.now(timezone.utc)
        claimed = []
        for row in sorted(self.outbox, key=lambda r: (r["next_attempt_at"], int(r["id"]))):
            if len(claimed) >= limit:
                break
            if row["status"] != "pending" or row["next_attempt_at"] > now:
                continue
            if row.get("lease_until") and row["lease_until"] > now:
                continue
            row["lease_until"] = now + timedelta(seconds=lease_seconds)
            claimed.append(self._out_doc(row))
        return claimed

    def recent_deliveries(self, target_id, *, kind, window_seconds=60, now=None):
        now = now or datetime.now(timezone.utc)
        count = 0
        for row in self.outbox:
            if row["kind"] == kind and row["target_id"] == target_id and row["status"] == "delivered" and row["delivered_at"]:
                if row["delivered_at"] >= now - timedelta(seconds=window_seconds):
                    count += 1
        return count

    def mark_delivered(self, outbox_id, *, now=None):
        now = now or datetime.now(timezone.utc)
        for row in self.outbox:
            if row["id"] == str(outbox_id):
                row.update({"status": "delivered", "attempts": row["attempts"] + 1, "last_error": "", "lease_until": None, "delivered_at": now, "next_attempt_at": now, "updated_at": now})
                return self._out_doc(row)
        raise notification_store.NotFoundError("outbox event not found")

    def mark_failed(self, outbox_id, *, error, next_attempt_at, dead_letter=False, now=None):
        now = now or datetime.now(timezone.utc)
        for row in self.outbox:
            if row["id"] == str(outbox_id):
                row.update({"status": "dead_letter" if dead_letter else "pending", "attempts": row["attempts"] + 1, "last_error": error, "next_attempt_at": next_attempt_at, "lease_until": None, "updated_at": now})
                return self._out_doc(row)
        raise notification_store.NotFoundError("outbox event not found")

    def defer(self, outbox_id, *, next_attempt_at, reason="rate_limited", now=None):
        now = now or datetime.now(timezone.utc)
        for row in self.outbox:
            if row["id"] == str(outbox_id):
                row.update({"last_error": reason, "next_attempt_at": next_attempt_at, "lease_until": None, "updated_at": now})
                return self._out_doc(row)
        raise notification_store.NotFoundError("outbox event not found")

    def list_outbox(self, *, status=None, kind=None, target_id=None, limit=100):
        rows = [self._out_doc(r) for r in self.outbox if (not status or r["status"] == status) and (not kind or r["kind"] == kind) and (not target_id or r["target_id"] == target_id)]
        return list(reversed(rows[-limit:]))

    def reset_outbox(self, outbox_id, *, now=None):
        now = now or datetime.now(timezone.utc)
        for row in self.outbox:
            if row["id"] == str(outbox_id):
                if row["status"] == "delivered":
                    raise notification_store.ConflictError("delivered outbox event cannot be retried")
                row.update({"status": "pending", "attempts": 0, "next_attempt_at": now, "lease_until": None, "last_error": "", "updated_at": now})
                return self._out_doc(row)
        raise notification_store.NotFoundError("outbox event not found")

    def list_links(self, *, finding_id=None, integration_id=None):
        result = []
        for link in self.links:
            if finding_id is not None and link["finding_id"] != str(finding_id):
                continue
            if integration_id is not None and link["integration_id"] != integration_id:
                continue
            result.append(dict(link))
        return result

    def get_link(self, link_id):
        for link in self.links:
            if link["id"] == str(link_id):
                return dict(link)
        raise notification_store.NotFoundError("issue link not found")

    def get_link_for_finding(self, finding_id, integration_id):
        for link in self.links:
            if link["finding_id"] == str(finding_id) and link["integration_id"] == integration_id:
                return dict(link)
        return None

    def upsert_link(self, *, finding_id, integration_id, provider, external_id, issue_url, state="open", now=None):
        for link in self.links:
            if link["finding_id"] == str(finding_id) and link["integration_id"] == integration_id:
                link.update({"provider": provider, "external_id": str(external_id), "issue_url": issue_url, "state": state, "last_synced_at": notification_service._iso(now), "updated_at": notification_service._iso(now)})
                return dict(link)
        link = {
            "id": str(self.next_link), "finding_id": str(finding_id), "integration_id": integration_id,
            "integration_name": next((i["name"] for i in self.integrations if i["id"] == integration_id), ""),
            "provider": provider, "external_id": str(external_id), "issue_url": issue_url,
            "state": state, "last_synced_at": notification_service._iso(now),
            "created_at": notification_service._iso(now), "updated_at": notification_service._iso(now),
        }
        self.next_link += 1
        self.links.append(link)
        return dict(link)

    def update_link_state(self, link_id, *, state, issue_url=None, last_synced_at=None):
        for link in self.links:
            if link["id"] == str(link_id):
                link.update({"state": state, "issue_url": issue_url or link["issue_url"], "last_synced_at": notification_service._iso(last_synced_at), "updated_at": notification_service._iso(last_synced_at)})
                return dict(link)
        raise notification_store.NotFoundError("issue link not found")


class FakeIssueApi:
    def __init__(self):
        self.github = []
        self.gitlab = []
        self.calls = []
        self.token_seen = {"github": [], "gitlab": []}

    def github_request(self, base_url, repository, token, method, path, payload=None, timeout=10):
        self.calls.append(("github", method, path, payload))
        self.token_seen["github"].append(bool(token))
        if method == "GET" and path.startswith("/issues?"):
            return 200, [dict(i) for i in self.github]
        if method == "GET" and path.startswith("/issues/"):
            number = path.rsplit("/", 1)[1]
            for issue in self.github:
                if str(issue["number"]) == number:
                    return 200, dict(issue)
            return 404, {}
        if method == "POST" and path == "/issues":
            number = len(self.github) + 1
            issue = {
                "number": number, "id": number, "title": payload["title"], "body": payload["body"],
                "labels": payload.get("labels", []), "state": "open",
                "html_url": f"https://github.example/{repository}/issues/{number}",
            }
            self.github.append(issue)
            return 201, dict(issue)
        if method == "PATCH" and path.startswith("/issues/"):
            number = path.rsplit("/", 1)[1]
            for issue in self.github:
                if str(issue["number"]) == number:
                    issue.update({"title": payload.get("title", issue["title"]), "body": payload.get("body", issue["body"]), "state": payload.get("state", issue["state"])})
                    if "labels" in payload:
                        issue["labels"] = payload["labels"]
                    return 200, dict(issue)
            return 404, {}
        return 500, {}

    def gitlab_request(self, base_url, repository, token, method, path, payload=None, timeout=10):
        self.calls.append(("gitlab", method, path, payload))
        self.token_seen["gitlab"].append(bool(token))
        if method == "GET" and path.startswith("/issues?"):
            return 200, [dict(i) for i in self.gitlab]
        if method == "GET" and path.startswith("/issues/"):
            iid = path.rsplit("/", 1)[1]
            for issue in self.gitlab:
                if str(issue["iid"]) == iid:
                    return 200, dict(issue)
            return 404, {}
        if method == "POST" and path == "/issues":
            iid = len(self.gitlab) + 1
            issue = {
                "iid": iid, "title": payload["title"], "description": payload["description"],
                "labels": payload.get("labels", ""), "state": "opened",
                "web_url": f"https://gitlab.example/{repository}/-/issues/{iid}",
            }
            self.gitlab.append(issue)
            return 201, dict(issue)
        if method == "PUT" and path.startswith("/issues/"):
            iid = path.rsplit("/", 1)[1]
            for issue in self.gitlab:
                if str(issue["iid"]) == iid:
                    issue.update({"title": payload.get("title", issue["title"]), "description": payload.get("description", issue["description"])})
                    if "labels" in payload:
                        issue["labels"] = payload["labels"]
                    event = payload.get("state_event")
                    if event == "close":
                        issue["state"] = "closed"
                    elif event == "reopen":
                        issue["state"] = "opened"
                    return 200, dict(issue)
            return 404, {}
        return 500, {}


NOW = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)


def _finding(**overrides):
    finding = {
        "id": "10", "title": "Health endpoint exposes metadata", "severity": "high",
        "status": "open", "effective_status": "open", "verification_status": "verified",
        "canonical_fingerprint": "sha256:" + "a" * 64, "fingerprint_version": "artex.finding-fingerprint/v1",
        "project": "proj", "finding_class": "artex/health-disclosure", "endpoint": "/api/health",
        "method": "GET", "version": 2, "reopened_count": 0,
        "created_at": "2026-12-23T10:00:00Z", "updated_at": "2026-12-23T11:00:00Z",
        "risk_acceptance": None,
    }
    finding.update(overrides)
    return finding


class NotificationSecurityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="artex-notify-sec-"))
        self.env = {"ARTEX_CONTROL_NOTIFY_KEY_FILE": str(self.tmp / "notify.key")}

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_secret_box_encrypts_at_rest_masks_and_rejects_wrong_aad(self):
        box = notification_security.SecretBox(env=self.env)
        secret_url = "https://hooks.example.test/services/T000/B000/SECRET-URL-TOKEN"
        token = "ghp_SECRET_ISSUE_TOKEN_123456"
        enc = box.encrypt_json({"url": secret_url, "signing_secret": "SIGN-SECRET"}, aad="artex-notify/v1:channel:nch-1")
        self.assertTrue(enc.startswith("enc:v1:"))
        self.assertNotIn(secret_url, enc)
        self.assertNotIn("SIGN-SECRET", enc)
        self.assertEqual(box.decrypt_json(enc, aad="artex-notify/v1:channel:nch-1")["url"], secret_url)
        with self.assertRaises(notification_security.NotificationSecurityError):
            box.decrypt_json(enc, aad="artex-notify/v1:channel:other")
        key_path = Path(self.env["ARTEX_CONTROL_NOTIFY_KEY_FILE"])
        self.assertEqual(key_path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(len(key_path.read_bytes()), 32)
        enc2 = box.encrypt_json({"token": token}, aad="artex-notify/v1:integration:nit-1")
        self.assertNotIn(token, enc2)
        self.assertEqual(box.decrypt_json(enc2, aad="artex-notify/v1:integration:nit-1")["token"], token)
        masked = notification_security.mask_config("webhook", {"url": secret_url, "signing_secret": "SIGN-SECRET"})
        self.assertEqual(masked["url"], "https://***")
        self.assertEqual(masked["signing_secret"], "***")
        self.assertNotIn("SECRET-URL-TOKEN", json.dumps(masked))
        integ_mask = notification_security.mask_integration_config("github", {"token": token, "base_url": "https://api.github.com", "labels": ["security"]})
        self.assertEqual(integ_mask["token"], "***")
        self.assertNotIn(token, json.dumps(integ_mask))
        email_mask = notification_security.mask_config("email", {"host": "smtp.example.test", "port": 587, "security": "starttls", "from": "alice@example.test", "to": ["bob@example.test"], "username": "alice", "password": "SMTP-SECRET"})
        self.assertNotIn("SMTP-SECRET", json.dumps(email_mask))
        self.assertNotIn("alice@example.test", json.dumps(email_mask))
        self.assertEqual(email_mask["password"], "***")

    def test_escaping_blocks_markdown_html_slack_and_header_injection(self):
        payload = " [click](https://evil.example/x) <script>alert(1)</script> @channel @here *bold* `code` \r\nBcc: evil@example.test "
        md = notification_security.escape_markdown(payload)
        self.assertNotIn("](https://evil.example", md)
        self.assertNotIn("<script>", md)
        self.assertNotIn("@channel", md)
        self.assertIn("@\u200bchannel", md)
        html_value = notification_security.escape_html(payload)
        self.assertNotIn("<script>", html_value)
        self.assertIn("&lt;script&gt;", html_value)
        slack_value = notification_security.escape_slack(payload)
        self.assertNotIn("<script>", slack_value)
        self.assertNotIn("@channel", slack_value)
        subject = notification_security.sanitize_header("Subject\r\nBcc: evil@example.test" + "x" * 400, 200)
        self.assertNotIn("\n", subject)
        self.assertNotIn("\r", subject)
        self.assertLessEqual(len(subject), 200)

    def test_outbound_url_blocks_unsafe_defaults_and_allows_local_only_when_explicit(self):
        with self.assertRaises(notification_security.NotificationSecurityError):
            notification_security.validate_outbound_url("http://127.0.0.1:9999/hook", env={})
        with self.assertRaises(notification_security.NotificationSecurityError):
            notification_security.validate_outbound_url("https://127.0.0.1:9999/hook", env={})
        with self.assertRaises(notification_security.NotificationSecurityError):
            notification_security.validate_outbound_url("https://169.254.169.254/latest/meta-data", env={"ARTEX_CONTROL_NOTIFY_ALLOW_LOCAL": "1"})
        with self.assertRaises(notification_security.NotificationSecurityError):
            notification_security.validate_outbound_url("http://user:pass@127.0.0.1/hook", env={"ARTEX_CONTROL_NOTIFY_ALLOW_HTTP": "1", "ARTEX_CONTROL_NOTIFY_ALLOW_LOCAL": "1"})
        env = {"ARTEX_CONTROL_NOTIFY_ALLOW_HTTP": "1", "ARTEX_CONTROL_NOTIFY_ALLOW_LOCAL": "1"}
        self.assertEqual(notification_security.validate_outbound_url("http://127.0.0.1:9999/hook?token=x", env=env), "http://127.0.0.1:9999/hook?token=x")
        with self.assertRaises(notification_security.NotificationSecurityError):
            notification_security.validate_outbound_url("ftp://127.0.0.1/x", env=env)
        with self.assertRaises(notification_security.NotificationSecurityError):
            notification_security.validate_outbound_url("http://127.0.0.1/x#frag", env=env)

    def test_render_payloads_escape_and_never_contain_webhook_url_or_signing_secret(self):
        store = FakeNotifyStore()
        env = {"ARTEX_CONTROL_NOTIFY_KEY_FILE": str(self.tmp / "notify.key"), "ARTEX_CONTROL_NOTIFY_ALLOW_HTTP": "1", "ARTEX_CONTROL_NOTIFY_ALLOW_LOCAL": "1"}
        svc = notification_service.NotificationService(store=store, env=env, now_fn=lambda: NOW)
        raw_url = "http://127.0.0.1:9999/hook/SECRET-WEBHOOK-TOKEN"
        channel = svc.create_channel({
            "name": "webhook-test", "kind": "webhook", "config": {"url": raw_url, "signing_secret": "SIGN-SECRET"}, "events": ["finding.critical"],
        }, actor="admin")
        self.assertEqual(channel["config_masked"]["url"], "http://***")
        self.assertNotIn(raw_url, json.dumps(channel))
        self.assertNotIn("SIGN-SECRET", json.dumps(channel))
        stored = store.channels[0]["config_encrypted"]
        self.assertTrue(stored.startswith("enc:v1:"))
        self.assertNotIn(raw_url, stored)
        svc.list_channels()
        listing = svc.list_channels()
        self.assertNotIn(raw_url, json.dumps(listing))
        self.assertNotIn("SIGN-SECRET", json.dumps(listing))
        injection = "[click](https://evil.example) <script>alert(1)</script> @channel"
        finding = _finding(title=injection)
        payload = {
            "schema_version": "artex.notify-event/v1", "event_type": "finding.critical",
            "event_id": "evt-1", "occurred_at": "2026-12-23T12:00:00Z", "actor": "admin",
            "finding": notification_service._finding_snapshot(finding), "from_status": None,
            "to_status": None, "details": {"reason": injection},
        }
        calls = []
        def fake_http(url, **kwargs):
            calls.append((url, kwargs))
            return 200, {}, b"ok"
        channel_record = store.get_channel_record(channel["id"])
        with mock.patch.object(notification_security, "safe_http_json", side_effect=fake_http):
            svc._channel_delivery(channel_record, payload)
        self.assertEqual(len(calls), 1)
        sent_url, kwargs = calls[0]
        self.assertEqual(sent_url, raw_url)
        raw_body = kwargs["raw_body"].decode("utf-8")
        self.assertIn("X-Artex-Signature", kwargs["headers"])
        self.assertNotIn(raw_url, raw_body)
        self.assertNotIn("SIGN-SECRET", raw_body)
        self.assertNotIn("<script>", raw_body)
        self.assertNotIn("](https://evil.example", raw_body)
        self.assertNotIn("@channel", raw_body)
        self.assertIn("script", raw_body)
        # Slack/Teams/email templates also escape and omit secrets
        slack_channel = dict(channel_record, id="nch-slack", kind="slack", config_encrypted=svc.box.encrypt_json({"url": raw_url, "signing_secret": "SIGN-SECRET", "timeout_seconds": 10}, aad=svc._aad("channel", "nch-slack")))
        calls.clear()
        with mock.patch.object(notification_security, "safe_http_json", side_effect=fake_http):
            svc._channel_delivery(slack_channel, payload)
        slack_body = calls[0][1]["raw_body"].decode("utf-8")
        self.assertNotIn("<script>", slack_body)
        self.assertNotIn("@channel", slack_body)
        self.assertNotIn(raw_url, slack_body)
        teams_channel = dict(channel_record, id="nch-teams", kind="teams", config_encrypted=svc.box.encrypt_json({"url": raw_url, "timeout_seconds": 10}, aad=svc._aad("channel", "nch-teams")))
        calls.clear()
        with mock.patch.object(notification_security, "safe_http_json", side_effect=fake_http):
            svc._channel_delivery(teams_channel, payload)
        teams_body = calls[0][1]["raw_body"].decode("utf-8")
        self.assertNotIn("<script>", teams_body)
        self.assertNotIn("@channel", teams_body)
        email_channel = {
            "id": "nch-email", "kind": "email",
            "config_encrypted": svc.box.encrypt_json({
                "host": "smtp.example.test", "port": 587, "security": "starttls",
                "from": "alice@example.test", "to": ["bob@example.test"],
                "username": "alice", "password": "SMTP-SECRET", "timeout_seconds": 10,
            }, aad=svc._aad("channel", "nch-email")),
        }
        email_calls = []
        with mock.patch.object(notification_security, "send_email", side_effect=lambda cfg, subject, body, timeout=None: email_calls.append((cfg, subject, body)) or True):
            svc._channel_delivery(email_channel, payload)
        self.assertEqual(len(email_calls), 1)
        cfg, subject, body = email_calls[0]
        self.assertEqual(cfg["password"], "SMTP-SECRET")
        self.assertNotIn("\n", subject)
        self.assertNotIn("<script>", body)
        self.assertNotIn("@channel", body)
        self.assertNotIn("SMTP-SECRET", body)


class NotificationOutboxTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="artex-notify-outbox-"))
        self.env = {"ARTEX_CONTROL_NOTIFY_KEY_FILE": str(self.tmp / "notify.key"), "ARTEX_CONTROL_NOTIFY_ALLOW_HTTP": "1", "ARTEX_CONTROL_NOTIFY_ALLOW_LOCAL": "1", "ARTEX_CONTROL_NOTIFY_RETRY_BASE": "5"}
        self.now = NOW
        self.store = FakeNotifyStore()
        self.svc = notification_service.NotificationService(store=self.store, env=self.env, now_fn=lambda: self.now, retry_base=5, max_attempts=2)
        self.channel = self.svc.create_channel({
            "name": "retry-hook", "kind": "webhook",
            "config": {"url": "http://127.0.0.1:9999/hook", "timeout_seconds": 5},
            "events": ["finding.critical"], "rate_limit_per_minute": 30,
        }, actor="admin")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_retry_network_failure_keeps_event_and_resend_does_not_duplicate(self):
        finding = _finding()
        first = self.svc.emit_event("finding.critical", finding)
        second = self.svc.emit_event("finding.critical", finding)
        self.assertEqual(first["outbox"], 1)
        self.assertEqual(second["deduplicated"], 1)
        self.assertEqual(len(self.store.outbox), 1)
        calls = []
        def flaky(url, **kwargs):
            calls.append(kwargs)
            if len(calls) == 1:
                raise notification_security.NotificationTransportError("notify_http_500")
            return 200, {}, b"ok"
        with mock.patch.object(notification_security, "safe_http_json", side_effect=flaky):
            result = self.svc.dispatch_pending()
        self.assertEqual((result["failed"], result["delivered"]), (1, 0))
        row = self.store.outbox[0]
        self.assertEqual(row["status"], "pending")
        self.assertEqual(row["attempts"], 1)
        self.assertEqual(row["last_error"], "notify_http_500")
        self.assertEqual(row["next_attempt_at"], NOW + timedelta(seconds=5))
        self.now = NOW + timedelta(seconds=6)
        with mock.patch.object(notification_security, "safe_http_json", side_effect=flaky):
            result2 = self.svc.dispatch_pending()
        self.assertEqual((result2["failed"], result2["delivered"]), (0, 1))
        self.assertEqual(len(self.store.outbox), 1)
        self.assertEqual(self.store.outbox[0]["status"], "delivered")
        self.assertEqual(self.store.outbox[0]["attempts"], 2)
        self.assertEqual(len(calls), 2)

    def test_dead_letter_and_manual_retry(self):
        self.svc.emit_event("finding.critical", _finding())
        with mock.patch.object(notification_security, "safe_http_json", side_effect=notification_security.NotificationTransportError("notify_network_error")):
            self.svc.dispatch_pending()
        self.now = NOW + timedelta(seconds=20)
        with mock.patch.object(notification_security, "safe_http_json", side_effect=notification_security.NotificationTransportError("notify_network_error")):
            result = self.svc.dispatch_pending()
        self.assertEqual(result["dead_letter"], 1)
        self.assertEqual(self.store.outbox[0]["status"], "dead_letter")
        self.assertEqual(self.store.outbox[0]["attempts"], 2)
        dead_id = self.store.outbox[0]["id"]
        reset = self.svc.retry_outbox(dead_id)
        self.assertEqual(reset["status"], "pending")
        self.assertEqual(reset["attempts"], 0)
        with mock.patch.object(notification_security, "safe_http_json", return_value=(200, {}, b"ok")):
            result = self.svc.dispatch_pending()
        self.assertEqual(result["delivered"], 1)
        self.assertEqual(self.store.outbox[0]["attempts"], 1)

    def test_rate_limit_defers_without_losing_event(self):
        finding = _finding()
        self.svc.emit_event("finding.critical", finding, details={"n": 1}, dedup_suffix="1")
        self.svc.emit_event("finding.critical", finding, details={"n": 2}, dedup_suffix="2")
        self.assertEqual(len(self.store.outbox), 2)
        for channel in self.store.channels:
            channel["rate_limit_per_minute"] = 1
        sent = []
        def ok(url, **kwargs):
            sent.append(kwargs)
            return 200, {}, b"ok"
        with mock.patch.object(notification_security, "safe_http_json", side_effect=ok):
            result = self.svc.dispatch_pending(limit=2)
        self.assertEqual(result["delivered"], 1)
        self.assertEqual(result["deferred"], 1)
        self.assertEqual(len(sent), 1)
        statuses = sorted(row["status"] for row in self.store.outbox)
        self.assertEqual(statuses, ["delivered", "pending"])
        deferred = [row for row in self.store.outbox if row["status"] == "pending"][0]
        self.assertEqual(deferred["last_error"], "rate_limited")
        self.assertEqual(deferred["attempts"], 0)
        self.now = NOW + timedelta(seconds=61)
        with mock.patch.object(notification_security, "safe_http_json", side_effect=ok):
            result2 = self.svc.dispatch_pending(limit=2)
        self.assertEqual(result2["delivered"], 1)
        self.assertEqual(len(self.store.outbox), 2)


class IssueSyncTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="artex-notify-issue-"))
        self.env = {"ARTEX_CONTROL_NOTIFY_KEY_FILE": str(self.tmp / "notify.key"), "ARTEX_CONTROL_NOTIFY_ALLOW_HTTP": "1", "ARTEX_CONTROL_NOTIFY_ALLOW_LOCAL": "1"}
        self.now = NOW
        self.store = FakeNotifyStore()
        class Evidence:
            def __init__(self):
                self.finding = None
            def get_finding(self, finding_id):
                if self.finding is None or str(self.finding["id"]) != str(finding_id):
                    raise KeyError(finding_id)
                return dict(self.finding)
            def list_findings(self, *, project=None, task_id=None):
                return [dict(self.finding)] if self.finding else []
        self.evidence = Evidence()
        self.svc = notification_service.NotificationService(store=self.store, evidence_store=self.evidence, env=self.env, now_fn=lambda: self.now, retry_base=5, max_attempts=3)
        self.api = FakeIssueApi()
        self.patches = [
            mock.patch.object(self.svc, "_github_request", side_effect=self.api.github_request),
            mock.patch.object(self.svc, "_gitlab_request", side_effect=self.api.gitlab_request),
        ]
        for item in self.patches:
            item.start()

    def tearDown(self):
        for item in self.patches:
            item.stop()
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _integration(self, provider="github", close_on_fixed=True, name=None):
        base = "http://127.0.0.1:9999/github" if provider == "github" else "http://127.0.0.1:9999/gitlab"
        return self.svc.create_integration({
            "name": name or f"{provider}-sync", "provider": provider, "base_url": base,
            "repository": "owner/repo" if provider == "github" else "group/project",
            "config": {"token": f"{provider}-SECRET-TOKEN", "labels": ["security"]},
            "events": ["finding.created", "finding.critical", "finding.status_changed", "finding.risk_accepted"],
            "close_on_fixed": close_on_fixed,
        }, actor="admin")

    def test_github_create_idempotent_update_close_reopen_and_refresh(self):
        integration = self._integration("github", True)
        self.assertNotIn("github-SECRET-TOKEN", json.dumps(integration))
        self.assertEqual(integration["config_masked"]["token"], "***")
        self.assertNotIn("github-SECRET-TOKEN", self.store.integrations[0]["config_encrypted"])
        injection = "[click](https://evil.example) <script>alert(1)</script> @channel"
        finding = _finding(title=injection)
        self.svc.emit_event("finding.critical", finding)
        self.svc.emit_event("finding.critical", finding)
        self.assertEqual(len(self.store.outbox), 1)
        first = self.svc.dispatch_pending()
        self.assertEqual(first["delivered"], 1)
        self.assertEqual(len(self.api.github), 1)
        issue = self.api.github[0]
        self.assertIn("<!-- artex-finding:sha256:" + "a" * 64 + " integration:" + integration["id"] + " -->", issue["body"])
        self.assertNotIn("<script>", issue["body"])
        self.assertNotIn("](https://evil.example", issue["body"])
        self.assertNotIn("@channel", issue["body"])
        self.assertNotIn("github-SECRET-TOKEN", json.dumps(issue))
        self.assertNotIn("<script>", issue["title"])
        self.assertNotIn("@channel", issue["title"])
        self.assertTrue(all(self.api.token_seen["github"]))
        link = self.store.links[0]
        self.assertEqual(link["state"], "open")
        self.assertEqual(finding["canonical_fingerprint"], "sha256:" + "a" * 64)
        # resend/sync same finding does not duplicate issue
        self.evidence.finding = finding
        self.svc.sync_findings({"finding_id": finding["id"]})
        self.svc.dispatch_pending()
        self.assertEqual(len(self.api.github), 1)
        # update to fixed closes the linked issue
        fixed = _finding(status="fixed", effective_status="fixed", version=3)
        self.svc.emit_event("finding.status_changed", fixed, from_status="open", to_status="fixed", dedup_suffix="v3:fixed")
        self.svc.dispatch_pending()
        self.assertEqual(len(self.api.github), 1)
        self.assertEqual(self.api.github[0]["state"], "closed")
        # reopen reflects in issue
        reopened = _finding(status="open", effective_status="open", version=4, reopened_count=1)
        self.svc.emit_event("finding.status_changed", reopened, from_status="fixed", to_status="open", dedup_suffix="v4:open")
        self.svc.dispatch_pending()
        self.assertEqual(self.api.github[0]["state"], "open")
        # refresh external close updates link but does not close finding
        self.api.github[0]["state"] = "closed"
        refreshed = self.svc.refresh_link(link["id"])
        self.assertEqual(refreshed["state"], "closed")
        self.assertEqual(reopened["status"], "open")
        self.assertNotIn("github-SECRET-TOKEN", json.dumps(refreshed))

    def test_marker_search_prevents_duplicate_after_link_failure(self):
        integration = self._integration("github", True)
        finding = _finding()
        marker = f"<!-- artex-finding:{finding['canonical_fingerprint']} integration:{integration['id']} -->"
        self.api.github.append({
            "number": 42, "id": 42, "title": "[ARTEX][high] existing", "body": "already created\n" + marker,
            "labels": [], "state": "open", "html_url": "https://github.example/owner/repo/issues/42",
        })
        self.svc.emit_event("finding.created", finding)
        result = self.svc.dispatch_pending()
        self.assertEqual(result["delivered"], 1)
        creates = [call for call in self.api.calls if call[1] == "POST"]
        self.assertEqual(len(creates), 0)
        self.assertEqual(len(self.api.github), 1)
        self.assertEqual(self.store.links[0]["external_id"], "42")
        self.assertEqual(self.store.links[0]["state"], "open")

    def test_close_on_fixed_false_keeps_issue_open(self):
        self._integration("github", False, name="github-no-close")
        fixed = _finding(status="fixed", effective_status="fixed", version=3)
        self.svc.emit_event("finding.critical", fixed)
        self.svc.dispatch_pending()
        self.assertEqual(len(self.api.github), 1)
        self.assertEqual(self.api.github[0]["state"], "open")

    def test_gitlab_create_update_close_reopen_and_no_token_leak(self):
        integration = self._integration("gitlab", True, name="gitlab-sync")
        self.assertNotIn("gitlab-SECRET-TOKEN", json.dumps(integration))
        finding = _finding()
        self.svc.emit_event("finding.created", finding)
        self.svc.dispatch_pending()
        self.assertEqual(len(self.api.gitlab), 1)
        issue = self.api.gitlab[0]
        self.assertEqual(issue["state"], "opened")
        self.assertIn("<!-- artex-finding:" + finding["canonical_fingerprint"] + " integration:" + integration["id"] + " -->", issue["description"])
        self.assertNotIn("gitlab-SECRET-TOKEN", json.dumps(issue))
        self.assertTrue(all(self.api.token_seen["gitlab"]))
        fixed = _finding(status="fixed", effective_status="fixed", version=3)
        self.svc.emit_event("finding.status_changed", fixed, from_status="open", to_status="fixed", dedup_suffix="v3:fixed")
        self.svc.dispatch_pending()
        self.assertEqual(len(self.api.gitlab), 1)
        self.assertEqual(self.api.gitlab[0]["state"], "closed")
        reopened = _finding(status="open", effective_status="open", version=4, reopened_count=1)
        self.svc.emit_event("finding.status_changed", reopened, from_status="fixed", to_status="open", dedup_suffix="v4:open")
        self.svc.dispatch_pending()
        self.assertEqual(len(self.api.gitlab), 1)
        self.assertEqual(self.api.gitlab[0]["state"], "opened")
        self.evidence.finding = reopened
        self.svc.sync_findings({"finding_id": finding["id"]})
        self.svc.dispatch_pending()
        self.assertEqual(len(self.api.gitlab), 1)


class NotificationEventsAndSweepTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="artex-notify-events-"))
        self.env = {"ARTEX_CONTROL_NOTIFY_KEY_FILE": str(self.tmp / "notify.key"), "ARTEX_CONTROL_NOTIFY_ALLOW_HTTP": "1", "ARTEX_CONTROL_NOTIFY_ALLOW_LOCAL": "1"}
        self.now = NOW
        self.store = FakeNotifyStore()
        self.finding_events = []
        class FakeEvidence:
            def __init__(self, findings):
                self.findings = findings
            def list_findings(self, *, project=None, task_id=None):
                return [dict(f) for f in self.findings if project is None or f.get("project") == project]
            def get_finding(self, finding_id):
                for f in self.findings:
                    if str(f["id"]) == str(finding_id):
                        return dict(f)
                raise KeyError(finding_id)
        self.evidence = FakeEvidence([])
        self.svc = notification_service.NotificationService(store=self.store, evidence_store=self.evidence, env=self.env, now_fn=lambda: self.now, retry_base=5, max_attempts=3)
        for kind in ("webhook",):
            self.svc.create_channel({
                "name": f"all-{kind}", "kind": kind,
                "config": {"url": "http://127.0.0.1:9999/hook", "timeout_seconds": 5},
                "events": list(notification_store.EVENT_TYPES), "rate_limit_per_minute": 30,
            }, actor="admin")
        import shutil
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))

    def test_sweep_emits_sla_and_risk_events_idempotently(self):
        old = NOW - timedelta(days=2)
        findings = [
            _finding(id="20", severity="critical", status="open", effective_status="open", created_at=notification_service._iso(old), first_seen_at=notification_service._iso(old)),
            _finding(id="21", severity="high", status="risk_accepted", effective_status="risk_accepted", risk_acceptance={"owner": "sec", "justification": "janela", "expires_at": notification_service._iso(NOW + timedelta(days=2)), "active": True, "expired": False}),
            _finding(id="22", severity="low", status="open", effective_status="open", risk_acceptance={"owner": "sec", "justification": "old", "expires_at": notification_service._iso(NOW - timedelta(days=1)), "active": False, "expired": True}),
        ]
        self.evidence.findings = findings
        first = self.svc.sweep()
        types = {row["event_type"] for row in self.store.outbox}
        self.assertIn("finding.sla_breached", types)
        self.assertIn("finding.risk_expiring", types)
        self.assertIn("finding.risk_expired", types)
        count = len(self.store.outbox)
        second = self.svc.sweep()
        self.assertEqual(len(self.store.outbox), count)
        self.assertEqual(second["outbox"], 3)  # duplicates reported, no extra rows
        self.assertEqual(len(self.store.outbox), count)

    def test_scan_emits_created_and_critical_events_without_duplicates(self):
        signed, trusted, _ = signed_policy(paths=("/api/health", "/admin"))
        store = FakeScanStore()
        evidence = FakeEvidenceStore()
        service = scan_service.ScanService(
            store=store, evidence_store=evidence, egress_root=self.tmp / "egress",
            runner_proxy_url="http://127.0.0.1:1", runner_token="rt",
            trusted_keys_env={"ARTEX_CONTROL_POLICY_TRUSTED_KEYS": json.dumps(trusted)},
            now_fn=_now, notifier=self.svc,
        )
        def runner(method, path, body=None, timeout=None):
            if method == "DELETE":
                return 200, {"deleted": True}
            if "admin" in body["argv"][-1]:
                return 200, {"exit_code": 0, "stdout": "HTTP/1.1 200 OK\n\nBroker administration", "stderr": ""}
            return 200, {"exit_code": 0, "stdout": "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"service\":\"harborline\"}", "stderr": ""}
        payload = {"policy": signed, "target": "http://192.0.2.10:13000", "mode": "deep", "fail_on": "low"}
        with mock.patch.object(service, "_runner_request", side_effect=runner):
            first = service.create_scan(payload, principal={"name": "ci"}, idempotency_key="idem-notify-0001")
            second = service.create_scan(payload, principal={"name": "ci"}, idempotency_key="idem-notify-0002")
        types = [row["event_type"] for row in self.store.outbox if row["kind"] == "channel"]
        self.assertIn("finding.created", types)
        self.assertIn("finding.critical", types)
        self.assertEqual(types.count("finding.created"), 1)
        self.assertEqual(types.count("finding.critical"), 1)
        self.assertEqual(first["summary"]["findings_count"], 2)
        self.assertTrue(all(item["deduplicated"] for item in second["summary"]["findings"]))


class NotificationContractTests(unittest.TestCase):
    def test_docs_openapi_smoke_and_config_contract(self):
        adr = (ROOT / "docs" / "adr" / "0015-notifications-issues.md").read_text(encoding="utf-8")
        design = (ROOT / "docs" / "design" / "notifications-issues.md").read_text(encoding="utf-8")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        roadmap = (ROOT / "docs" / "ROADMAP.md").read_text(encoding="utf-8")
        engine = (ROOT / "docs" / "engine.md").read_text(encoding="utf-8")
        ci = (ROOT / "docs" / "ci.md").read_text(encoding="utf-8")
        threat = (ROOT / "docs" / "security" / "threat-model.md").read_text(encoding="utf-8")
        ci_api = (ROOT / "docs" / "design" / "ci-cli-api.md").read_text(encoding="utf-8")
        env = (ROOT / ".env.example").read_text(encoding="utf-8")
        compose = (ROOT / "docker-compose.engine.yml").read_text(encoding="utf-8")
        smoke = (ROOT / "scripts" / "ci_cli_smoke.py").read_text(encoding="utf-8")
        for marker in ("ADR-0015", "enc:v1:", "AES-256-GCM", "SSRF", "outbox", "close_on_fixed", "marcador", "artex-finding:", "Jira/ServiceNow", "rate limit", "canal"):
            self.assertIn(marker, adr)
        for marker in ("notification_channels", "issue_integrations", "finding_issue_links", "notification_outbox", "enc:v1:", "https://***", "dead_letter", "rate_limited", "control:admin", "issue_links", "não fecha finding", "notify_mock_server.py"):
            self.assertIn(marker, design)
        self.assertIn("0015-notifications-issues.md", readme)
        self.assertIn("notifications-issues.md", readme)
        self.assertIn("[#18] Notificações e sincronização com issues (mínimo) (entregue)", roadmap)
        self.assertIn("#18", engine)
        self.assertIn("ADR-0015", engine)
        self.assertIn("notification_service.py", engine)
        self.assertIn("#18", ci)
        self.assertIn("R-16", threat)
        self.assertIn("AC-16", threat)
        self.assertIn("notifications-issues.md", threat)
        self.assertIn("info.version=1.7.0", ci_api)
        self.assertIn("/control/notify/channels", ci_api)
        self.assertIn("ARTEX_CONTROL_NOTIFY_KEY_FILE", env)
        self.assertIn("ARTEX_CONTROL_NOTIFY_KEY_FILE", compose)
        for marker in ("notify=ok", "outbox=ok", "issues=ok", "notify_mock_server.py"):
            self.assertIn(marker, smoke)


if __name__ == "__main__":
    unittest.main()
