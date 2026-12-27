import contextlib
import io
import json
import os
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from gateway import audit_ledger


class AuditLedgerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.ledger_path = self.dir / "egress.jsonl"
        self.anchor_path = self.dir / "egress.head"
        self.now = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)

    def _writer(self, **kwargs):
        params = {
            "task_id": "task-1",
            "run_id": "run-1",
            "actor": "agent",
            "tool": "curl",
            "now_fn": lambda: self.now,
        }
        params.update(kwargs)
        return audit_ledger.AuditLedger(str(self.ledger_path), **params)

    def _log_example(self, writer, decision="allow", **overrides):
        fields = {
            "host": "127.0.0.1",
            "port": 8080,
            "resolved_ip": "127.0.0.1",
            "protocol": "http",
            "decision": decision,
            "byte_count": 42,
            "method": "get",
            "path": "/api/health",
            "reason": "target-1",
            "policy_digest": "sha256:" + "a" * 64,
            "client_ip": "172.18.0.3",
        }
        fields.update(overrides)
        return writer.log(**fields)

    def _lines(self):
        return self.ledger_path.read_text(encoding="utf-8").splitlines()

    def _verify_copy(self, lines, anchor=True, expected_head=None):
        copy_path = self.dir / "copy.jsonl"
        copy_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        anchor_arg = None
        if anchor:
            anchor_copy = self.dir / "copy.head"
            anchor_copy.write_text(self.anchor_path.read_text(encoding="utf-8"), encoding="utf-8")
            anchor_arg = str(anchor_copy)
        return audit_ledger.verify_ledger(
            str(copy_path), anchor_path=anchor_arg, expected_head=expected_head
        )

    def test_append_verify_anchor_and_required_fields(self):
        writer = self._writer()
        first = self._log_example(writer, path="/api/health?token=supersecret#frag")
        second = self._log_example(writer, decision="deny", host="example.com", port=80, reason="default_deny")
        third = writer.log_approval(
            approval_id="appr-7",
            decision="allow",
            reason="human approved",
            policy_digest="sha256:" + "b" * 64,
        )
        writer.close()
        self.assertEqual(first["seq"], 1)
        self.assertEqual(first["prev_hash"], audit_ledger.GENESIS_HASH)
        self.assertEqual(second["prev_hash"], first["event_hash"])
        self.assertEqual(third["event_type"], audit_ledger.APPROVAL_EVENT)
        self.assertEqual(third["approval_id"], "appr-7")
        self.assertEqual(third["prev_hash"], second["event_hash"])
        self.assertEqual(first["ts"], "2026-12-22T12:00:00.000000Z")
        self.assertTrue(first["ts"].endswith("Z"))
        required = {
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
        }
        self.assertTrue(required.issubset(first))
        self.assertEqual(first["task_id"], "task-1")
        self.assertEqual(first["run_id"], "run-1")
        self.assertEqual(first["actor"], "agent")
        self.assertEqual(first["tool"], "curl")
        self.assertIsNone(first["approval_id"])
        self.assertEqual(first["decision"], "allow")
        self.assertEqual(first["host"], "127.0.0.1")
        self.assertEqual(first["port"], 8080)
        self.assertEqual(first["resolved_ip"], "127.0.0.1")
        self.assertEqual(first["bytes"], 42)
        self.assertEqual(first["method"], "GET")
        self.assertEqual(first["path"], "/api/health")
        self.assertNotIn("supersecret", self.ledger_path.read_text(encoding="utf-8"))

        result = audit_ledger.verify_ledger(str(self.ledger_path))
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(result.events, 3)
        self.assertEqual(result.last_seq, 3)
        self.assertEqual(result.last_hash, third["event_hash"])
        self.assertTrue(result.anchor_used)
        self.assertEqual(result.anchor_path, str(self.anchor_path))
        anchor = audit_ledger.read_anchor(str(self.anchor_path))
        self.assertEqual(anchor["seq"], 3)
        self.assertEqual(anchor["event_hash"], third["event_hash"])
        self.assertEqual(anchor["task_id"], "task-1")
        self.assertEqual(anchor["ledger_id"], "task-1")

        head = f"{result.last_seq}:{result.last_hash}"
        self.assertTrue(
            audit_ledger.verify_ledger(str(self.ledger_path), expected_head=head).ok
        )
        mismatch = audit_ledger.verify_ledger(
            str(self.ledger_path), expected_head=f"{result.last_seq}:{'f' * 64}"
        )
        self.assertFalse(mismatch.ok)
        missing_anchor = audit_ledger.verify_ledger(
            str(self.ledger_path), anchor_path=str(self.dir / "missing.head")
        )
        self.assertFalse(missing_anchor.ok)

    def test_reopen_continues_chain_and_heals_stale_anchor(self):
        writer = self._writer()
        first = self._log_example(writer)
        second = self._log_example(writer, decision="deny")
        writer.close()
        stale = audit_ledger.read_anchor(str(self.anchor_path))
        stale["seq"] = 1
        stale["event_hash"] = first["event_hash"]
        audit_ledger.write_anchor_atomic(str(self.anchor_path), stale)
        writer = self._writer()
        third = self._log_example(writer)
        writer.close()
        self.assertEqual(third["seq"], 3)
        self.assertEqual(third["prev_hash"], second["event_hash"])
        result = audit_ledger.verify_ledger(str(self.ledger_path))
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(result.events, 3)
        self.assertEqual(audit_ledger.read_anchor(str(self.anchor_path))["event_hash"], third["event_hash"])

    def test_tamper_detection_edit_delete_reorder_duplicate_corrupt(self):
        writer = self._writer()
        for index in range(4):
            self._log_example(writer, decision="allow" if index % 2 == 0 else "deny")
        writer.close()
        lines = self._lines()
        baseline = self._verify_copy(lines)
        self.assertTrue(baseline.ok, baseline.errors)

        edited = list(lines)
        event = json.loads(edited[1])
        event["reason"] = "tampered"
        edited[1] = audit_ledger.canonical_json(event)
        self.assertFalse(self._verify_copy(edited).ok)

        edited_hash = list(lines)
        event = json.loads(edited_hash[1])
        event["event_hash"] = "f" * 64
        edited_hash[1] = audit_ledger.canonical_json(event)
        self.assertFalse(self._verify_copy(edited_hash).ok)

        deleted_middle = lines[:1] + lines[2:]
        self.assertFalse(self._verify_copy(deleted_middle).ok)

        deleted_first = lines[1:]
        self.assertFalse(self._verify_copy(deleted_first).ok)

        self.assertFalse(self._verify_copy(lines[:-1]).ok)

        reordered = [lines[0], lines[2], lines[1], lines[3]]
        self.assertFalse(self._verify_copy(reordered).ok)

        duplicated = [lines[0], lines[1], lines[1], lines[2], lines[3]]
        self.assertFalse(self._verify_copy(duplicated).ok)

        corrupt = list(lines)
        corrupt[2] = "{not-json"
        self.assertFalse(self._verify_copy(corrupt).ok)

        blank = list(lines)
        blank.insert(2, "")
        self.assertFalse(self._verify_copy(blank).ok)

        bad_anchor = self.dir / "bad.head"
        bad_anchor.write_text(json.dumps({"seq": 4, "event_hash": "e" * 64}), encoding="utf-8")
        result = audit_ledger.verify_ledger(str(self.ledger_path), anchor_path=str(bad_anchor))
        self.assertFalse(result.ok)

    def test_expected_head_detects_rehashed_rewrite(self):
        writer = self._writer()
        for _ in range(2):
            self._log_example(writer)
        writer.close()
        original = audit_ledger.verify_ledger(str(self.ledger_path))
        lines = self._lines()
        events = [json.loads(line) for line in lines]
        events[1]["reason"] = "rewritten"
        prev = audit_ledger.GENESIS_HASH
        rebuilt = []
        for index, event in enumerate(events, 1):
            event["seq"] = index
            event["prev_hash"] = prev
            event.pop("event_hash", None)
            event["event_hash"] = audit_ledger.compute_event_hash(prev, event)
            prev = event["event_hash"]
            rebuilt.append(audit_ledger.canonical_json(event))
        self.ledger_path.write_text("\n".join(rebuilt) + "\n", encoding="utf-8")
        audit_ledger.write_anchor_atomic(
            str(self.anchor_path),
            {
                "schema_version": audit_ledger.SCHEMA_VERSION,
                "seq": 2,
                "event_hash": prev,
                "task_id": "task-1",
                "ledger_id": "task-1",
            },
        )
        self.assertTrue(audit_ledger.verify_ledger(str(self.ledger_path)).ok)
        mismatch = audit_ledger.verify_ledger(
            str(self.ledger_path), expected_head=f"{original.last_seq}:{original.last_hash}"
        )
        self.assertFalse(mismatch.ok)

    def test_writer_rejects_corrupt_existing_ledger_and_unavailable_paths(self):
        self.ledger_path.write_text("not-json\n", encoding="utf-8")
        with self.assertRaises(audit_ledger.AuditLedgerCorruptError):
            self._writer()

        self.ledger_path.unlink()
        self.anchor_path.write_text(
            json.dumps({"seq": 1, "event_hash": "a" * 64}) + "\n", encoding="utf-8"
        )
        with self.assertRaises(audit_ledger.AuditLedgerCorruptError):
            self._writer()

        self.anchor_path.unlink()
        parent_file = self.dir / "not-a-directory"
        parent_file.write_text("x", encoding="utf-8")
        with self.assertRaises(audit_ledger.AuditLedgerWriteError):
            audit_ledger.AuditLedger(str(parent_file / "egress.jsonl"), "task-1")

    def test_writer_fails_closed_on_runtime_append_error(self):
        writer = self._writer()
        self.assertTrue(writer.healthy)
        with mock.patch.object(audit_ledger.os, "fsync", side_effect=OSError("disk full")):
            with self.assertRaises(audit_ledger.AuditLedgerWriteError):
                self._log_example(writer)
        self.assertFalse(writer.healthy)
        with self.assertRaises(audit_ledger.AuditLedgerWriteError):
            self._log_example(writer)
        writer.close()

    def test_validation_rejects_invalid_or_sensitive_events(self):
        writer = self._writer()
        with self.assertRaises(audit_ledger.AuditLedgerError):
            self._log_example(writer, decision="maybe")
        with self.assertRaises(audit_ledger.AuditLedgerError):
            self._log_example(writer, port=70000)
        with self.assertRaises(audit_ledger.AuditLedgerError):
            self._log_example(writer, byte_count=-1)
        with self.assertRaises(audit_ledger.AuditLedgerError):
            writer.append_event(
                audit_ledger.EGRESS_EVENT,
                {
                    "host": "127.0.0.1",
                    "port": 80,
                    "resolved_ip": "127.0.0.1",
                    "protocol": "http",
                    "decision": "allow",
                    "bytes": 0,
                    "reason": "x",
                    "policy_digest": "",
                    "authorization": "Bearer secret",
                },
            )
        with self.assertRaises(audit_ledger.AuditLedgerError):
            writer.log_approval(approval_id="", decision="allow")
        accepted = self._log_example(writer)
        writer.close()
        self.assertEqual(accepted["seq"], 1)
        self.assertEqual(len(self._lines()), 1)

    def test_approval_event_schema(self):
        writer = self._writer()
        event = writer.log_approval(
            approval_id="appr-1",
            decision="deny",
            reason="risk rejected",
            policy_digest="sha256:" + "c" * 64,
        )
        writer.close()
        self.assertEqual(event["event_type"], audit_ledger.APPROVAL_EVENT)
        self.assertEqual(event["approval_id"], "appr-1")
        self.assertEqual(event["decision"], "deny")
        result = audit_ledger.verify_ledger(str(self.ledger_path))
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(result.events, 1)

    def test_approval_and_control_events_support_action_hash(self):
        writer = audit_ledger.AuditLedger(
            str(self.dir / "control.jsonl"),
            "control-plane",
            ledger_id="control",
            now_fn=lambda: self.now,
        )
        action_hash = "sha256:" + "a" * 64
        approval_event = writer.log_approval(
            approval_id="apr-0123456789abcdef",
            decision="allow",
            reason="human approved",
            policy_digest=action_hash,
            action_hash=action_hash,
            actor="alice",
            tool="control_plane",
        )
        control_event = writer.log_control(
            principal_type="system",
            principal="artex-control-runner",
            action="runner.exec",
            resource="POST /v1/tasks/t1/exec",
            http_status=200,
            decision="allow",
            reason="mutation_requires_approval",
            approval_id="apr-0123456789abcdef",
            action_hash=action_hash,
        )
        writer.log(
            protocol="http",
            decision="deny",
            host="192.0.2.10",
            port=80,
            reason="approval_required",
            action_hash=action_hash,
        )
        writer.close()
        self.assertEqual(approval_event["action_hash"], action_hash)
        self.assertEqual(control_event["action_hash"], action_hash)
        path = self.dir / "control.jsonl"
        result = audit_ledger.verify_ledger(str(path))
        self.assertTrue(result.ok, result.errors)
        exported = audit_ledger.export_events(str(path), fmt="jsonl")
        self.assertGreaterEqual(exported.count(action_hash), 3)
        self.assertTrue(all(json.loads(line).get("action_hash") == action_hash for line in exported.splitlines()))
        bad_event = {key: approval_event[key] for key in audit_ledger.REQUIRED_FIELDS if key in approval_event}
        bad_event["action_hash"] = "not-a-digest"
        errors = audit_ledger.validate_event(bad_event)
        self.assertTrue(any("action_hash" in error for error in errors), errors)

    def test_budget_events_verify_filter_and_redact(self):
        writer = audit_ledger.AuditLedger(
            str(self.dir / "control.jsonl"),
            "control-plane",
            ledger_id="control",
            now_fn=lambda: self.now,
        )
        alert = writer.log_budget(
            scope="task:t1",
            dimension="tokens",
            action="budget.alert",
            decision="allow",
            reason="threshold_80",
            threshold=80,
            used=800,
            limit=1000,
            unit="tokens",
            cycle=1,
            actor="system",
        )
        stop = writer.log_budget(
            scope="project:p1",
            dimension="requests",
            action="budget.stop",
            decision="deny",
            reason="project_budget_exhausted:p1:requests",
            threshold=100,
            used=10,
            limit=10,
            unit="requests",
            cycle=2,
            actor="egress-proxy",
        )
        writer.close()
        self.assertEqual(alert["event_type"], audit_ledger.BUDGET_EVENT)
        self.assertEqual(alert["budget_threshold"], 80)
        self.assertEqual(stop["budget_dimension"], "requests")
        path = self.dir / "control.jsonl"
        self.assertTrue(audit_ledger.verify_ledger(str(path)).ok)
        events = audit_ledger.query_events(str(path), event_type=audit_ledger.BUDGET_EVENT)
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0]["budget_scope"], "task:t1")
        self.assertEqual(events[0]["budget_used"], 800)
        self.assertEqual(events[1]["decision"], "deny")
        exported = audit_ledger.export_events(str(path), fmt="jsonl")
        self.assertIn('"budget_threshold":80', exported)
        with self.assertRaises(audit_ledger.AuditLedgerError):
            writer = audit_ledger.AuditLedger(str(self.dir / "bad-budget.jsonl"), "control-plane")
            try:
                writer.log_budget(
                    scope="task:t1",
                    dimension="invalid",
                    action="budget.alert",
                    decision="allow",
                )
            finally:
                writer.close()

    def test_concurrent_append_keeps_contiguous_chain(self):
        writer = self._writer()
        errors = []
        lock = threading.Lock()

        def worker(index):
            try:
                for attempt in range(5):
                    self._log_example(writer, reason=f"w{index}-{attempt}")
            except Exception as exc:
                with lock:
                    errors.append(exc)

        threads = [threading.Thread(target=worker, args=(index,)) for index in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        writer.close()
        self.assertEqual(errors, [])
        result = audit_ledger.verify_ledger(str(self.ledger_path))
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(result.events, 40)
        self.assertEqual(result.last_seq, 40)
        seqs = [json.loads(line)["seq"] for line in self._lines()]
        self.assertEqual(seqs, list(range(1, 41)))

    def test_redaction_query_export_and_cli(self):
        writer = self._writer()
        self._log_example(writer, path="/api/health?token=supersecret#frag")
        self._log_example(writer, decision="deny", host="example.com", port=80, reason="default_deny")
        writer.close()
        self.assertNotIn("supersecret", self.ledger_path.read_text(encoding="utf-8"))

        redacted = audit_ledger.redact_event(
            {
                "decision": "allow",
                "path": "/x?token=abc#frag",
                "authorization": "Bearer s3cr3t",
                "cookie": "session=abc",
                "task_id": "t",
            }
        )
        self.assertEqual(redacted["path"], "/x")
        self.assertNotIn("authorization", redacted)
        self.assertNotIn("cookie", redacted)
        self.assertNotIn("s3cr3t", json.dumps(redacted))

        allowed = audit_ledger.query_events(str(self.ledger_path), decision="allow")
        self.assertEqual(len(allowed), 1)
        self.assertEqual(allowed[0]["seq"], 1)
        denied = audit_ledger.query_events(str(self.ledger_path), host="example.com")
        self.assertEqual(len(denied), 1)
        self.assertEqual(denied[0]["decision"], "deny")
        after = audit_ledger.query_events(str(self.ledger_path), after_seq=1)
        self.assertEqual([event["seq"] for event in after], [2])
        since = (self.now - timedelta(hours=1)).astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        until = (self.now + timedelta(hours=1)).astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        self.assertEqual(len(audit_ledger.query_events(str(self.ledger_path), since=since, until=until)), 2)
        self.assertEqual(len(audit_ledger.query_events(str(self.ledger_path), since=until)), 0)

        exported_jsonl = audit_ledger.export_events(str(self.ledger_path))
        self.assertEqual(len(exported_jsonl.splitlines()), 2)
        self.assertNotIn("supersecret", exported_jsonl)
        output_path = self.dir / "export.json"
        audit_ledger.export_events(str(self.ledger_path), output=str(output_path), fmt="json")
        exported = json.loads(output_path.read_text(encoding="utf-8"))
        self.assertEqual(len(exported), 2)
        self.assertTrue(all("event_hash" in event for event in exported))

        tampered = self.dir / "tampered.jsonl"
        lines = self._lines()
        lines[0] = lines[0].replace("allow", "deny", 1)
        tampered.write_text("\n".join(lines) + "\n", encoding="utf-8")
        anchor = self.dir / "tampered.head"
        anchor.write_text(self.anchor_path.read_text(encoding="utf-8"), encoding="utf-8")
        with self.assertRaises(audit_ledger.AuditLedgerCorruptError):
            audit_ledger.export_events(str(tampered), anchor_path=str(anchor))

        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = audit_ledger.main(["verify", str(self.ledger_path)])
        self.assertEqual(code, 0)
        self.assertIn("OK events=2", stdout.getvalue())

        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = audit_ledger.main(["verify", str(self.ledger_path), "--json"])
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(stdout.getvalue())["ok"])

        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = audit_ledger.main(
                ["query", str(self.ledger_path), "--decision", "deny", "--format", "json"]
            )
        self.assertEqual(code, 0)
        queried = json.loads(stdout.getvalue())
        self.assertEqual(len(queried), 1)
        self.assertEqual(queried[0]["decision"], "deny")

        cli_output = self.dir / "cli-export.jsonl"
        code = audit_ledger.main(["export", str(self.ledger_path), "--output", str(cli_output)])
        self.assertEqual(code, 0)
        self.assertEqual(len(cli_output.read_text(encoding="utf-8").splitlines()), 2)

        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(io.StringIO()):
            code = audit_ledger.main(["verify", str(tampered), "--anchor", str(anchor)])
        self.assertEqual(code, 1)
        self.assertIn("FAIL", stderr.getvalue())

        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            code = audit_ledger.main(
                ["verify", str(self.ledger_path), "--expected-head", f"99:{'0' * 64}"]
            )
        self.assertEqual(code, 1)

    def test_control_events_verify_filter_and_redact(self):
        writer = audit_ledger.AuditLedger(
            str(self.dir / "control.jsonl"),
            "control-plane",
            ledger_id="control",
            now_fn=lambda: self.now,
        )
        writer.log_control(
            event_type=audit_ledger.TOKEN_EVENT,
            principal_type="service",
            principal="ci-operator",
            role="operator",
            token_id="abc123",
            permission="tasks:read",
            action="token.use",
            resource="GET /api/tasks?token=supersecret#frag",
            http_status=200,
            decision="allow",
            reason="allowed",
        )
        writer.log_control(
            event_type=audit_ledger.CONTROL_DECISION_EVENT,
            principal_type="user",
            principal="ARTEX",
            role="admin",
            action="user.create",
            resource="operator-user",
            http_status=201,
            decision="allow",
            reason="created",
        )
        writer.log_control(
            event_type=audit_ledger.AUTH_EVENT,
            principal_type="anonymous",
            principal="ARTEX",
            action="login",
            resource="/api/auth/login",
            http_status=401,
            decision="deny",
            reason="auth_failed",
        )
        writer.close()
        path = self.dir / "control.jsonl"
        result = audit_ledger.verify_ledger(str(path))
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(result.events, 3)
        allowed = audit_ledger.query_events(str(path), token_id="abc123", event_type=audit_ledger.TOKEN_EVENT)
        self.assertEqual(len(allowed), 1)
        self.assertEqual(allowed[0]["principal_type"], "service")
        self.assertEqual(allowed[0]["role"], "operator")
        self.assertEqual(allowed[0]["permission"], "tasks:read")
        self.assertEqual(allowed[0]["resource"], "GET /api/tasks")
        self.assertEqual(allowed[0]["http_status"], 200)
        self.assertNotIn("supersecret", path.read_text(encoding="utf-8"))
        denied = audit_ledger.query_events(str(path), decision="deny", principal="ARTEX")
        self.assertEqual(len(denied), 1)
        self.assertEqual(denied[0]["action"], "login")
        exported = audit_ledger.export_events(str(path), fmt="jsonl")
        self.assertEqual(len(exported.splitlines()), 3)
        self.assertNotIn("supersecret", exported)
        self.assertEqual(audit_ledger.query_events(str(path), role="admin")[0]["principal"], "ARTEX")
        with self.assertRaises(audit_ledger.AuditLedgerError):
            writer = audit_ledger.AuditLedger(str(self.dir / "bad-control.jsonl"), "control-plane")
            try:
                writer.log_control(
                    event_type="egress_decision",
                    principal_type="service",
                    principal="x",
                    action="a",
                    resource="r",
                    http_status=200,
                    decision="allow",
                )
            finally:
                writer.close()
        bad = audit_ledger.canonical_json(
            {
                "schema_version": audit_ledger.SCHEMA_VERSION,
                "event_type": audit_ledger.TOKEN_EVENT,
                "seq": 1,
                "ts": "2026-12-22T12:00:00Z",
                "ledger_id": "control",
                "task_id": "control-plane",
                "run_id": None,
                "actor": None,
                "tool": None,
                "approval_id": None,
                "prev_hash": audit_ledger.GENESIS_HASH,
                "event_hash": audit_ledger.GENESIS_HASH,
                "policy_digest": "",
                "decision": "allow",
                "host": "",
                "port": 0,
                "resolved_ip": "",
                "protocol": "control",
                "bytes": 0,
                "reason": "x",
            }
        )
        bad_path = self.dir / "bad.jsonl"
        bad_path.write_text(bad + "\n", encoding="utf-8")
        self.assertFalse(audit_ledger.verify_ledger(str(bad_path)).ok)

    def test_empty_ledger_and_anchor_requirements(self):
        self.ledger_path.write_text("", encoding="utf-8")
        result = audit_ledger.verify_ledger(str(self.ledger_path))
        self.assertTrue(result.ok)
        self.assertEqual(result.events, 0)
        self.assertFalse(result.anchor_used)
        required = audit_ledger.verify_ledger(
            str(self.ledger_path), anchor_path=str(self.dir / "absent.head")
        )
        self.assertFalse(required.ok)
        writer = self._writer()
        event = self._log_example(writer)
        writer.close()
        self.assertEqual(event["seq"], 1)
        self.assertFalse(audit_ledger.verify_ledger(str(self.ledger_path), require_anchor=True).ok is False)


if __name__ == "__main__":
    unittest.main()
