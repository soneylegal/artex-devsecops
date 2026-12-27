import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from gateway import task_summary


class TaskSummaryUnitTests(unittest.TestCase):
    def _row(self, **overrides):
        now = datetime.now(timezone.utc)
        row = {
            "id": 8, "name": "task", "goal": "goal", "status": "timeout", "paused": False,
            "paused_at": None, "queued": False, "timeout_seconds": 8100,
            "created_at": now - timedelta(hours=2), "completed_at": now - timedelta(minutes=5),
            "deadline_at": now - timedelta(minutes=2), "end_reason": "budget",
        }
        row.update(overrides)
        return row

    def test_tokens_reserve_limit_hit_and_terminal_label(self):
        store = task_summary.TaskSummaryStore()
        limits = {"tokens": 50_000_000, "turns": 2000, "reserve_tokens": 2_500_000, "reserve_turns": 100, "intent_tokens": 0, "intent_turns": 0}
        summary = store._summarize(
            self._row(),
            usage={"input_tokens": 46_752_301, "output_tokens": 897_809, "cache_read_tokens": 44_658_176, "cache_write_tokens": 0, "turns": 992},
            goals={"total": 6, "met": 0},
            findings={"critical": 0, "high": 9, "medium": 3, "low": 1, "info": 0, "_total": 13, "_verified": 0},
            approvals=0,
            capture={"traffic_capture": True, "agent_traffic_binding": True},
            limits=limits,
            now=datetime.now(timezone.utc),
        )
        self.assertEqual(summary["limit_hit"], "tokens_reserve")
        self.assertEqual(summary["status_label"], "encerrada por orçamento (tokens)")
        self.assertEqual(summary["tokens"]["remaining"], 2_349_890)
        self.assertEqual(summary["tokens"]["reserve"], 2_500_000)
        self.assertEqual(summary["goals"], {"total": 6, "met": 0})
        self.assertEqual(summary["findings"]["total"], 13)
        self.assertEqual(summary["findings"]["pending_verification"], 13)

    def test_turns_reserve_and_done_active_cases(self):
        store = task_summary.TaskSummaryStore()
        limits = {"tokens": 1000, "turns": 100, "reserve_tokens": 50, "reserve_turns": 5, "intent_tokens": 0, "intent_turns": 0}
        turns = store._summarize(
            self._row(end_reason="budget", completed_at=datetime.now(timezone.utc)),
            usage={"input_tokens": 100, "output_tokens": 50, "turns": 96},
            goals=None, findings=None, approvals=0,
            capture={"traffic_capture": True, "agent_traffic_binding": True}, limits=limits,
            now=datetime.now(timezone.utc),
        )
        self.assertEqual(turns["limit_hit"], "turns_reserve")
        self.assertEqual(turns["limit_hit"], "turns_reserve")
        self.assertIn("(turns)", turns["status_label"])
        done = store._summarize(
            self._row(status="done", end_reason="", completed_at=datetime.now(timezone.utc)),
            usage={"input_tokens": 10, "output_tokens": 5, "turns": 1},
            goals={"total": 1, "met": 1}, findings=None, approvals=0,
            capture={"traffic_capture": False, "agent_traffic_binding": False}, limits=limits,
            now=datetime.now(timezone.utc),
        )
        self.assertEqual(done["status_label"], "concluída")
        self.assertIn("capture_off", done["warnings"])

    def test_runtime_limits_parse_env(self):
        with mock.patch.dict(os.environ, {"ARTEX_TASK_BUDGET_TOKENS": "50000000", "ARTEX_TASK_BUDGET_TURNS": "2000"}, clear=False):
            limits = task_summary.TaskSummaryStore()._limits_with_reserve()
        self.assertEqual(limits["tokens"], 50_000_000)
        self.assertEqual(limits["turns"], 2000)
        self.assertEqual(limits["reserve_tokens"], 2_500_000)
        self.assertEqual(limits["reserve_turns"], 100)


if __name__ == "__main__":
    unittest.main()
