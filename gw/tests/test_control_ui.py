import unittest

from gateway import control_ui


class ControlUiTests(unittest.TestCase):
    def test_assets_served_from_control_ui_paths(self):
        html = control_ui.asset_for_path("/control/ui/approvals")
        self.assertIsNotNone(html)
        self.assertIn("text/html", html[0])
        self.assertIn("Aprovações do runner", html[1])
        self.assertIn("/control/approvals", html[1])
        self.assertIn("decision", html[1])
        js = control_ui.asset_for_path("/control/ui/widget.js")
        self.assertIsNotNone(js)
        self.assertIn("javascript", js[0])
        self.assertIn("/control/approvals", js[1])
        self.assertIn("task_id", js[1])
        self.assertIsNone(control_ui.asset_for_path("/control/ui/../secret"))
        tasks = control_ui.asset_for_path("/control/ui/tasks")
        self.assertIsNotNone(tasks)
        self.assertIn("ARTEX Control", tasks[1])
        detail = control_ui.asset_for_path("/control/ui/tasks/10")
        self.assertIsNotNone(detail)
        self.assertIn("TASK_ID", detail[1])
        self.assertIsNotNone(control_ui.asset_for_path("/control/ui/tasks/10/findings"))
        nav = control_ui.asset_for_path("/control/ui/nav.js")
        self.assertIsNotNone(nav)
        self.assertIn("ARTEX Control", nav[1])
        self.assertIn("Tarefas", nav[1])
        self.assertIn("data-artex-control-nav-fallback", nav[1])
        self.assertIn("/control/ui/tasks", nav[1])
        self.assertIn("MutationObserver", nav[1])

    def test_inject_widget_is_idempotent_and_before_body(self):
        page = "<html><body><h1>task</h1></body></html>"
        once = control_ui.inject_widget(page)
        self.assertIn("/control/ui/widget.js", once)
        self.assertEqual(once.count("/control/ui/widget.js"), 1)
        self.assertIn('<script src="/control/ui/nav.js?v=1" defer></script>', once)
        self.assertIn('<script src="/control/ui/widget.js?v=3" defer></script></body>', once)
        twice = control_ui.inject_widget(once)
        self.assertEqual(twice, once)
        self.assertTrue(control_ui.inject_widget("<p>fragment</p>").endswith("</script>"))


if __name__ == "__main__":
    unittest.main()
