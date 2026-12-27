import unittest

from gateway import budget_policy


class BudgetPolicyTests(unittest.TestCase):
    def test_limits_from_payload_parses_integers_and_cost_estimate(self):
        limits = budget_policy.limits_from_payload(
            {"tokens": "1000", "cost_usd": "1.25", "turns": 4, "requests": 10, "wall_clock_seconds": 60}
        )
        self.assertEqual(
            limits,
            {
                "tokens": 1000,
                "cost_micros": 1_250_000,
                "turns": 4,
                "requests": 10,
                "wall_clock_seconds": 60,
            },
        )
        public = budget_policy.limits_to_public(limits)
        self.assertEqual(public["cost_usd"], "1.25")
        self.assertEqual(public["cost_micros"], 1_250_000)
        with self.assertRaises(budget_policy.BudgetPolicyError):
            budget_policy.limits_from_payload({})
        with self.assertRaises(budget_policy.BudgetPolicyError):
            budget_policy.limits_from_payload({"tokens": 0})
        with self.assertRaises(budget_policy.BudgetPolicyError):
            budget_policy.limits_from_payload({"tokens": -1})
        with self.assertRaises(budget_policy.BudgetPolicyError):
            budget_policy.limits_from_payload({"tokens": True})
        with self.assertRaises(budget_policy.BudgetPolicyError):
            budget_policy.limits_from_payload({"cost_usd": -0.1})
        with self.assertRaises(budget_policy.BudgetPolicyError):
            budget_policy.limits_from_payload({"cost_usd": "nan"})
        with self.assertRaises(budget_policy.BudgetPolicyError):
            budget_policy.limits_from_payload({"unknown": 1})
        with self.assertRaises(budget_policy.BudgetPolicyError):
            budget_policy.limits_from_payload({"cost_usd": 1, "cost_micros": 1})
        self.assertIsNone(budget_policy.parse_positive_limit(0, "x"))
        self.assertEqual(budget_policy.parse_positive_limit(5, "x"), 5)
        for bad in (-1, 1.5, True, "abc", 2**63):
            with self.assertRaises(budget_policy.BudgetPolicyError):
                budget_policy.parse_positive_limit(bad, "x")
        for bad in ("abc", "NaN", "-1", True, []):
            with self.assertRaises(budget_policy.BudgetPolicyError):
                budget_policy.parse_cost_micros(bad, "cost_usd")
        self.assertIsNone(budget_policy.parse_cost_micros(0))
        self.assertEqual(budget_policy.parse_cost_micros(0.01), 10_000)
        self.assertEqual(budget_policy.parse_cost_micros("2.5"), 2_500_000)
        self.assertEqual(budget_policy.parse_cost_micros("0.000001"), 1)

    def test_cost_estimate_and_percentages_thresholds(self):
        self.assertEqual(budget_policy.estimate_cost_micros(1_000_000, 0, 0.27, 1.10), 270_000)
        self.assertEqual(budget_policy.estimate_cost_micros(0, 1_000_000, 0.27, 1.10), 1_100_000)
        self.assertEqual(budget_policy.estimate_cost_micros(100, 50, 0, 0), 0)
        self.assertEqual(budget_policy.estimate_cost_micros(-1, 0, 1, 1), 0)
        self.assertEqual(budget_policy.percent_used(0, 100), 0)
        self.assertEqual(budget_policy.percent_used(50, 100), 50)
        self.assertEqual(budget_policy.percent_used(80, 100), 80)
        self.assertEqual(budget_policy.percent_used(101, 100), 101)
        self.assertEqual(budget_policy.crossed_thresholds(0, 100), [])
        self.assertEqual(budget_policy.crossed_thresholds(49, 100), [])
        self.assertEqual(budget_policy.crossed_thresholds(50, 100), [50])
        self.assertEqual(budget_policy.crossed_thresholds(80, 100), [50, 80])
        self.assertEqual(budget_policy.crossed_thresholds(100, 100), [50, 80, 100])
        self.assertEqual(budget_policy.crossed_thresholds(200, 100), [50, 80, 100])
        self.assertTrue(budget_policy.limit_exceeded(11, 10))
        self.assertFalse(budget_policy.limit_exceeded(10, 10))
        self.assertTrue(budget_policy.limit_reached(10, 10))
        self.assertFalse(budget_policy.limit_reached(9, 10))
        self.assertEqual(budget_policy.remaining(4, 10), 6)
        self.assertEqual(budget_policy.remaining(12, 10), 0)
        self.assertIsNone(budget_policy.remaining(12, None))
        self.assertEqual(budget_policy.stop_reason_for("task", "t1", "tokens"), "task_budget_exhausted:t1:tokens")


if __name__ == "__main__":
    unittest.main()
