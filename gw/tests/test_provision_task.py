import importlib.util
import json
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "provision_task.py"


def load_module():
    spec = importlib.util.spec_from_file_location("provision_task", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ProvisionTaskTests(unittest.TestCase):
    def setUp(self):
        self.mod = load_module()

    def test_profiles_and_default_constraints(self):
        self.assertIn("smoke", self.mod.PROFILES)
        self.assertIn("standard", self.mod.PROFILES)
        self.assertIn("deep", self.mod.PROFILES)
        self.assertEqual(self.mod.PROFILES["smoke"]["timeout"], 900)
        self.assertEqual(self.mod.PROFILES["standard"]["timeout"], 5400)
        kinds = {kind for kind, _ in self.mod.PROFILES["standard"]["constraints"]}
        self.assertEqual(kinds, {"allow", "deny"})

    def test_profile_budget_guard(self):
        short = self.mod._check_profile_budget("smoke", {"tokens": 2_000_000, "turns": 100})
        self.assertEqual(short, {"tokens": 0, "turns": 0})
        with self.assertRaises(SystemExit) as ctx:
            self.mod._check_profile_budget("deep", {"tokens": 49_000_000, "turns": 2000})
        self.assertIn("below profile deep minimum", str(ctx.exception))
        self.mod._check_profile_budget("deep", {"tokens": 1, "turns": 1}, allow_low_budget=True)

    def test_task_budget_plan_allocates_profile_and_explicit_reserve(self):
        runtime = {"tokens": 50_000_000, "turns": 2000}
        smoke = self.mod._task_budget_plan("smoke", runtime, 900)
        self.assertEqual(smoke["allocated_tokens"], 2_000_000)
        self.assertEqual(smoke["reserve_tokens"], 100_000)
        self.assertEqual(smoke["hard_limit_tokens"], 1_900_000)
        self.assertEqual(smoke["hard_limit_turns"], 95)
        standard = self.mod._task_budget_plan("standard", runtime, 5400)
        self.assertEqual(standard["hard_limit_tokens"], 19_000_000)
        self.assertEqual(standard["hard_limit_turns"], 475)
        deep = self.mod._task_budget_plan("deep", runtime, 7200)
        self.assertEqual(deep["hard_limit_tokens"], 47_500_000)
        self.assertEqual(deep["hard_limit_turns"], 1900)
        low = self.mod._task_budget_plan("standard", {"tokens": 10_000_000, "turns": 200}, 5400)
        self.assertEqual(low["allocated_tokens"], 10_000_000)
        self.assertEqual(low["reserve_tokens"], 500_000)
        self.assertEqual(low["hard_limit_tokens"], 9_500_000)
        self.assertEqual(low["hard_limit_turns"], 190)

    def test_configure_task_budget_posts_limits(self):
        calls = []
        orig = self.mod._request
        try:
            def fake(base_url, method, path, *, token=None, body=None):
                calls.append((method, path, body, token))
                return {"task_id": body["task_id"], "hard_stopped": False}
            self.mod._request = fake
            plan = self.mod._task_budget_plan("smoke", {"tokens": 50_000_000, "turns": 2000}, 900)
            result = self.mod._configure_task_budget("http://x", "tok", "14", plan)
        finally:
            self.mod._request = orig
        self.assertEqual(result["task_id"], "14")
        method, path, body, token = calls[0]
        self.assertEqual((method, path, token), ("POST", "/control/budgets/limits", "tok"))
        self.assertEqual(body["scope"], "task")
        self.assertEqual(body["task_id"], "14")
        self.assertEqual(body["limits"], {"tokens": 1_900_000, "turns": 95, "wall_clock_seconds": 900})
        self.assertIn("reserve=100000tokens/5turns", body["reason"])

    def test_pause_task_posts_control_action(self):
        calls = []
        orig = self.mod._request
        try:
            def fake(base_url, method, path, *, token=None, body=None):
                calls.append((method, path, token, body))
                return {"id": "15", "paused": True}
            self.mod._request = fake
            result = self.mod._pause_task("http://x", "tok", "15")
        finally:
            self.mod._request = orig
        self.assertTrue(result["paused"])
        self.assertEqual(calls, [("POST", "/api/tasks/15/control", "tok", {"action": "pause"})])

    def test_add_constraints_posts_human_constraints(self):
        calls = []
        orig = self.mod._request
        try:
            def fake(base_url, method, path, *, token=None, body=None):
                calls.append((method, path, body, token))
                return {"id": str(len(calls)), "kind": body["kind"], "text": body["text"]}

            self.mod._request = fake
            added = self.mod._add_constraints("http://x", "tok", "14", [("allow", "a"), ("deny", "d")])
        finally:
            self.mod._request = orig
        self.assertEqual([call[:3] for call in calls], [
            ("POST", "/api/tasks/14/constraints", {"kind": "allow", "text": "a"}),
            ("POST", "/api/tasks/14/constraints", {"kind": "deny", "text": "d"}),
        ])
        self.assertEqual(len(added), 2)
        self.assertEqual(added[0]["origin"] if "origin" in added[0] else "ok", "ok")


if __name__ == "__main__":
    unittest.main()
