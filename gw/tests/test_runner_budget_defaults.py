import os
import unittest
from unittest import mock

from gateway import runner_proxy


class RunnerBudgetDefaultTests(unittest.TestCase):
    def test_default_task_budget_has_explicit_five_percent_reserve(self):
        with mock.patch.dict(os.environ, {"ARTEX_TASK_BUDGET_TOKENS": "50000000", "ARTEX_TASK_BUDGET_TURNS": "2000"}, clear=False):
            limits = runner_proxy.default_task_budget_limits()
        self.assertEqual(limits, {"tokens": 47_500_000, "turns": 1900})

    def test_default_task_budget_disabled_when_unset(self):
        with mock.patch.dict(os.environ, {"ARTEX_TASK_BUDGET_TOKENS": "", "ARTEX_TASK_BUDGET_TURNS": ""}, clear=False):
            self.assertIsNone(runner_proxy.default_task_budget_limits())
        with mock.patch.dict(os.environ, {"ARTEX_TASK_BUDGET_TOKENS": "bad", "ARTEX_TASK_BUDGET_TURNS": "8"}, clear=False):
            self.assertIsNone(runner_proxy.default_task_budget_limits())


if __name__ == "__main__":
    unittest.main()
