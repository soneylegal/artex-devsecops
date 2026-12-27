import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "gw"))
import retention_engine as re_mod  # noqa: E402
from gateway import audit_ledger  # noqa: E402


def set_tree_mtime(path, timestamp):
    path = Path(path)
    for root, dirs, files in os.walk(path, topdown=False):
        for name in files:
            os.utime(os.path.join(root, name), (timestamp, timestamp))
        for name in dirs:
            os.utime(os.path.join(root, name), (timestamp, timestamp))
        os.utime(root, (timestamp, timestamp))


class RetentionEngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="artex-retention-unit-"))
        self.engine_data = self.tmp / "engine-data"
        self.tasks = self.engine_data / "data" / "tasks"
        self.audit = self.engine_data / "data" / "egress-audit"
        self.tasks.mkdir(parents=True)
        self.audit.mkdir(parents=True)
        self.now = datetime(2026, 12, 22, 18, 0, tzinfo=timezone.utc)
        self.old_ts = (self.now - timedelta(days=400)).timestamp()
        self.recent_ts = (self.now - timedelta(days=5)).timestamp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def task_dir(self, name, timestamp, content=b"artifact"):
        path = self.tasks / name
        (path / "nested").mkdir(parents=True)
        (path / "nested" / "file.bin").write_bytes(content)
        set_tree_mtime(path, timestamp)
        return path

    def valid_audit_dir(self, name, timestamp, *, corrupt=False):
        path = self.audit / name
        path.mkdir(parents=True)
        writer = audit_ledger.AuditLedger(str(path / "egress.jsonl"), name)
        writer.log(host="192.0.2.10", port=13000, resolved_ip="192.0.2.10", protocol="http", decision="allow", byte_count=10, method="GET", path="/api/health", reason="target")
        writer.close()
        (path / "policy.yaml").write_text("kind: ScopePolicy\n", encoding="utf-8")
        if corrupt:
            text = (path / "egress.jsonl").read_text(encoding="utf-8").replace('"decision":"allow"', '"decision":"deny"')
            (path / "egress.jsonl").write_text(text, encoding="utf-8")
        set_tree_mtime(path, timestamp)
        return path

    def test_task_candidates_dry_run_apply_active_and_symlink_safe(self):
        old_path = self.task_dir("old-task", self.old_ts, b"1234567890")
        recent_path = self.task_dir("recent-task", self.recent_ts)
        active_path = self.task_dir("active-task", self.old_ts)
        os.symlink("/etc/passwd", self.tasks / "bad-link")
        dry = re_mod.collect_task_candidates(
            self.tasks, 30, now=self.now, active_ids={"active-task"}, use_docker=False,
            apply=False, engine_data_root=self.engine_data,
        )
        self.assertEqual([item["task_id"] for item in dry["eligible"]], ["old-task"])
        self.assertEqual(dry["bytes"], len(b"1234567890"))
        self.assertEqual(dry["skipped_active"], ["active-task"])
        self.assertIn("bad-link", dry["skipped_invalid"])
        self.assertTrue(old_path.exists())
        self.assertEqual(dry["deleted"], [])
        applied = re_mod.collect_task_candidates(
            self.tasks, 30, now=self.now, active_ids={"active-task"}, use_docker=False,
            apply=True, engine_data_root=self.engine_data,
        )
        self.assertEqual(applied["deleted"], ["old-task"])
        self.assertFalse(old_path.exists())
        self.assertTrue(recent_path.exists())
        self.assertTrue(active_path.exists())
        self.assertTrue((self.tasks / "bad-link").is_symlink())

    def test_nested_symlink_marks_task_invalid(self):
        path = self.task_dir("symlink-inside", self.old_ts)
        os.symlink("/etc/passwd", path / "escape")
        result = re_mod.collect_task_candidates(
            self.tasks, 30, now=self.now, active_ids=set(), use_docker=False, apply=False, engine_data_root=self.engine_data,
        )
        self.assertIn("symlink-inside", result["skipped_invalid"])
        self.assertTrue(path.exists())

    def test_audit_ledgers_validated_whole_task_only(self):
        old_valid = self.valid_audit_dir("old-valid", self.old_ts)
        recent_valid = self.valid_audit_dir("recent-valid", self.recent_ts)
        invalid_old = self.valid_audit_dir("old-invalid", self.old_ts, corrupt=True)
        active_old = self.valid_audit_dir("active-audit", self.old_ts)
        (self.audit / "missing-ledger").mkdir()
        set_tree_mtime(self.audit / "missing-ledger", self.old_ts)
        dry = re_mod.purge_audit_ledgers(
            self.audit, 365, now=self.now, active_ids={"active-audit"}, use_docker=False, apply=False, engine_data_root=self.engine_data,
        )
        self.assertEqual([item["task_id"] for item in dry["eligible"]], ["old-valid"])
        self.assertEqual(dry["skipped_recent"], 1)
        self.assertEqual(dry["skipped_active"], ["active-audit"])
        reasons = {item["task_id"]: item["reason"] for item in dry["invalid"]}
        self.assertEqual(reasons["old-invalid"], "ledger_verification_failed")
        self.assertEqual(reasons["missing-ledger"], "missing_or_unsafe_ledger")
        self.assertTrue(old_valid.exists())
        applied = re_mod.purge_audit_ledgers(
            self.audit, 365, now=self.now, active_ids={"active-audit"}, use_docker=False, apply=True, engine_data_root=self.engine_data,
        )
        self.assertEqual(applied["deleted"], ["old-valid"])
        self.assertFalse(old_valid.exists())
        self.assertTrue(recent_valid.exists())
        self.assertTrue(invalid_old.exists())
        self.assertTrue(active_old.exists())

    def test_logs_dry_run_and_apply_use_transactional_sql(self):
        statements = []
        def fake_runner(cmd):
            statements.append(cmd[-1])
            return "7\n"
        dry = re_mod.purge_logs("pg-test", 30, apply=False, runner=fake_runner)
        self.assertEqual(dry["eligible"], 7)
        self.assertEqual(dry["deleted"], 0)
        self.assertIn("SELECT count(*)", statements[-1])
        self.assertNotIn("DELETE FROM", statements[-1])
        applied = re_mod.purge_logs("pg-test", 30, apply=True, runner=fake_runner)
        self.assertEqual(applied["deleted"], 7)
        self.assertIn("DELETE FROM public.server_logs", statements[-1])
        self.assertIn("RETURNING 1", statements[-1])
        self.assertNotIn("authentication", statements[-1].lower())

    def test_retention_report_dry_run_then_apply_without_secrets(self):
        old_task = self.task_dir("old-task", self.old_ts)
        old_audit = self.valid_audit_dir("old-audit", self.old_ts)
        report_dir = self.tmp / "reports"
        with mock.patch.object(re_mod, "_container_task_ids", return_value=set()):
            dry = re_mod.run_retention(
                categories=("tasks", "audit"), apply=False, task_days=30, audit_days=365,
                engine_data_dir=self.engine_data, report_dir=report_dir, use_docker=False, now=self.now,
            )
            self.assertTrue(dry["dry_run"])
            self.assertTrue(old_task.exists())
            self.assertTrue(old_audit.exists())
            report_files = list(report_dir.iterdir())
            self.assertEqual(len(report_files), 1)
            self.assertEqual(stat.S_IMODE(report_files[0].stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(report_dir.stat().st_mode), 0o700)
            text = report_files[0].read_text()
            self.assertNotIn("SECRET", text)
            applied = re_mod.run_retention(
                categories=("tasks", "audit"), apply=True, task_days=30, audit_days=365,
                engine_data_dir=self.engine_data, report_dir=report_dir, use_docker=False, now=self.now,
            )
            self.assertFalse(applied["dry_run"])
            self.assertEqual(applied["categories"]["tasks"]["deleted"], ["old-task"])
            self.assertEqual(applied["categories"]["audit"]["deleted"], ["old-audit"])
            self.assertFalse(old_task.exists())
            self.assertFalse(old_audit.exists())

    def test_run_retention_validates_categories_and_evidence_requirements(self):
        with self.assertRaises(re_mod.RetentionError):
            re_mod.run_retention(categories=("unknown",), engine_data_dir=self.engine_data)
        with self.assertRaises(re_mod.RetentionError):
            re_mod.run_retention(categories=("evidence",), engine_data_dir=self.engine_data)
        with mock.patch.object(re_mod, "gc_evidence", return_value={"findings_deleted": 0, "dry_run": True}) as gc:
            report = re_mod.run_retention(
                categories=("evidence",), apply=False, engine_data_dir=self.engine_data,
                control_url="http://127.0.0.1:8787", token="test-token",
            )
            self.assertEqual(report["categories"]["evidence"]["findings_deleted"], 0)
            gc.assert_called_once()
        with self.assertRaises(re_mod.RetentionError):
            re_mod.purge_logs("pg", 0)
        with self.assertRaises(re_mod.RetentionError):
            re_mod.purge_audit_ledgers(self.audit, 100000)


if __name__ == "__main__":
    unittest.main()
