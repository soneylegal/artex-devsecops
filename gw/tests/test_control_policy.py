import unittest

from gateway import control_policy


class RouteInventoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = control_policy.load_routes()

    def test_inventory_is_pinned_v072_and_fully_classified(self):
        self.assertEqual(self.data["version"], "v0.7.2")
        self.assertEqual(self.data["commit"], "1418228fc374b9df6bcb2fa1dded695571bf7ceb")
        self.assertEqual(self.data["route_count"], 307)
        self.assertEqual(len(self.data["routes"]), 307)
        classified = control_policy.classify_inventory(self.data)
        self.assertEqual(len(classified), 307)
        for key, permission in classified.items():
            self.assertIsNotNone(permission, key)
            self.assertNotEqual(permission, "public" if key[0] not in ("GET", "HEAD", "POST") else "", key)

    def test_route_matching_and_permissions(self):
        self.assertEqual(
            control_policy.permission_for_panel_request("GET", "/api/tasks"),
            ("tasks:read", "/api/tasks"),
        )
        self.assertEqual(
            control_policy.permission_for_panel_request("POST", "/api/tasks"),
            ("tasks:write", "/api/tasks"),
        )
        self.assertEqual(
            control_policy.permission_for_panel_request("HEAD", "/api/tasks"),
            ("tasks:read", "/api/tasks"),
        )
        self.assertEqual(
            control_policy.permission_for_panel_request("GET", "/api/tasks/42"),
            ("tasks:read", "/api/tasks/{id}"),
        )
        self.assertEqual(
            control_policy.permission_for_panel_request("POST", "/api/intercept/pending/7/decide"),
            ("approvals:decide", "/api/intercept/pending/{id}/decide"),
        )
        self.assertEqual(
            control_policy.permission_for_panel_request("GET", "/api/intercept/pending"),
            ("approvals:read", "/api/intercept/pending"),
        )
        self.assertEqual(
            control_policy.permission_for_panel_request("GET", "/api/settings"),
            ("admin:read", "/api/settings"),
        )
        self.assertEqual(
            control_policy.permission_for_panel_request("GET", "/api/logs"),
            ("admin:read", "/api/logs"),
        )
        self.assertEqual(
            control_policy.permission_for_panel_request("POST", "/api/tasks/1/scope"),
            ("approvals:decide", "/api/tasks/{id}/scope"),
        )
        self.assertEqual(
            control_policy.permission_for_panel_request("DELETE", "/api/tasks/1/credentials/2"),
            ("admin:write", "/api/tasks/{id}/credentials/{cid}"),
        )
        self.assertEqual(
            control_policy.permission_for_panel_request("GET", "/api/audit"),
            ("audit:read", "/api/audit"),
        )
        self.assertEqual(
            control_policy.permission_for_panel_request("GET", "/api/skills/demo/files/a/b"),
            ("admin:read", "/api/skills/{name}/files/{file...}"),
        )
        self.assertEqual(
            control_policy.permission_for_panel_request("GET", "/api/unknown/route"),
            (None, None),
        )
        self.assertEqual(
            control_policy.permission_for_panel_request("POST", "/api/auth/login"),
            ("public", "/api/auth/login"),
        )
        self.assertEqual(
            control_policy.permission_for_panel_request("POST", "/api/auth/logout"),
            ("session:self", "/api/auth/logout"),
        )

    def test_role_matrix_and_scopes(self):
        admin = control_policy.role_permissions("admin")
        operator = control_policy.role_permissions("operator")
        approver = control_policy.role_permissions("approver")
        auditor = control_policy.role_permissions("auditor")
        self.assertEqual(admin, control_policy.ALL_PERMISSIONS)
        self.assertIn("tasks:write", operator)
        self.assertIn("approvals:read", operator)
        for permission in ("approvals:decide", "admin:read", "admin:write", "audit:read", "control:admin"):
            self.assertNotIn(permission, operator)
        self.assertIn("approvals:decide", approver)
        self.assertIn("audit:read", approver)
        for permission in ("tasks:write", "admin:read", "admin:write", "control:admin"):
            self.assertNotIn(permission, approver)
        self.assertIn("audit:read", auditor)
        self.assertIn("tasks:read", auditor)
        for permission in ("tasks:write", "approvals:decide", "admin:read", "admin:write", "control:admin"):
            self.assertNotIn(permission, auditor)
        self.assertTrue(control_policy.is_allowed("operator", ["tasks:read"], "tasks:read"))
        self.assertFalse(control_policy.is_allowed("operator", ["tasks:read"], "tasks:write"))
        self.assertFalse(control_policy.is_allowed("operator", ["admin:write"], "admin:write"))
        self.assertTrue(control_policy.is_allowed("admin", ["*"], "control:admin") is False)
        self.assertTrue(control_policy.is_allowed("admin", ["control:admin"], "control:admin"))
        with self.assertRaises(control_policy.PolicyError):
            control_policy.validate_scopes("operator", [])
        with self.assertRaises(control_policy.PolicyError):
            control_policy.validate_scopes("operator", ["approvals:decide"])
        with self.assertRaises(control_policy.PolicyError):
            control_policy.validate_scopes("auditor", ["tasks:write"])
        self.assertEqual(
            control_policy.validate_scopes("operator", ["tasks:write", "tasks:read", "tasks:read"]),
            ["tasks:read", "tasks:write"],
        )
        with self.assertRaises(control_policy.PolicyError):
            control_policy.validate_role("root")

    def test_control_routes_classification(self):
        self.assertEqual(control_policy.classify_control_request("GET", "/control/health"), "public")
        self.assertEqual(control_policy.classify_control_request("GET", "/control/me"), "self:read")
        self.assertEqual(control_policy.classify_control_request("GET", "/control/audit/query"), "audit:read")
        self.assertEqual(control_policy.classify_control_request("GET", "/control/audit/verify"), "audit:read")
        self.assertEqual(control_policy.classify_control_request("POST", "/control/audit/query"), None)
        self.assertEqual(control_policy.classify_control_request("POST", "/control/tokens"), "control:admin")
        self.assertEqual(control_policy.classify_control_request("POST", "/control/tokens/abc/rotate"), "control:admin")
        self.assertEqual(control_policy.classify_control_request("POST", "/control/tokens/abc/revoke"), "control:admin")
        self.assertEqual(control_policy.classify_control_request("POST", "/control/users"), "control:admin")
        self.assertEqual(control_policy.classify_control_request("PUT", "/control/users/alice/role"), "control:admin")
        self.assertEqual(control_policy.classify_control_request("GET", "/control/approvals"), "approvals:read")
        self.assertEqual(control_policy.classify_control_request("POST", "/control/approvals"), "tasks:write")
        self.assertEqual(control_policy.classify_control_request("GET", "/control/approvals/apr-0123456789abcdef"), "approvals:read")
        self.assertEqual(control_policy.classify_control_request("POST", "/control/approvals/apr-0123456789abcdef/decide"), "approvals:decide")
        self.assertEqual(control_policy.classify_control_request("GET", "/control/kill-switch"), "approvals:read")
        self.assertEqual(control_policy.classify_control_request("POST", "/control/kill-switch"), "approvals:decide")
        self.assertEqual(control_policy.classify_control_request("POST", "/control/policy/evaluate"), "approvals:read")
        self.assertEqual(control_policy.classify_control_request("GET", "/control/budgets/status"), "tasks:read")
        self.assertEqual(control_policy.classify_control_request("POST", "/control/budgets/limits"), "control:admin")
        self.assertEqual(control_policy.classify_control_request("POST", "/control/budgets/reset"), "control:admin")
        self.assertEqual(control_policy.classify_control_request("POST", "/control/budgets/reserve"), "control:admin")
        self.assertEqual(control_policy.classify_control_request("POST", "/control/budgets/projects/assign"), "control:admin")
        self.assertEqual(control_policy.classify_control_request("GET", "/control/budgets/limits"), None)
        self.assertEqual(control_policy.classify_control_request("POST", "/control/evidence/executions"), "tasks:write")
        self.assertEqual(control_policy.classify_control_request("POST", "/control/evidence/findings"), "tasks:write")
        self.assertEqual(control_policy.classify_control_request("GET", "/control/evidence/findings"), "tasks:read")
        self.assertEqual(control_policy.classify_control_request("GET", "/control/evidence/findings/1"), "tasks:read")
        self.assertEqual(control_policy.classify_control_request("POST", "/control/evidence/findings/1/evidence"), "tasks:write")
        self.assertEqual(control_policy.classify_control_request("POST", "/control/evidence/findings/1/verify"), "approvals:decide")
        self.assertEqual(control_policy.classify_control_request("GET", "/control/evidence/bundle"), "tasks:read")
        self.assertEqual(control_policy.classify_control_request("POST", "/control/evidence/gc"), "control:admin")
        self.assertEqual(control_policy.classify_control_request("POST", "/control/scans"), "tasks:write")
        self.assertEqual(control_policy.classify_control_request("GET", "/control/scans/scn-0123456789abcdef"), "tasks:read")
        self.assertEqual(control_policy.classify_control_request("GET", "/control/scans/scn-0123456789abcdef/report"), "tasks:read")
        self.assertEqual(control_policy.classify_control_request("GET", "/control/scans/scn-0123456789abcdef/export"), "tasks:read")
        self.assertEqual(control_policy.classify_control_request("GET", "/control/evidence/export"), "tasks:read")
        self.assertEqual(control_policy.classify_control_request("POST", "/control/evidence/export"), None)
        self.assertEqual(control_policy.classify_control_request("DELETE", "/control/scans/scn-0123456789abcdef"), None)
        self.assertEqual(control_policy.classify_control_request("POST", "/control/scans/scn-0123456789abcdef/report"), None)
        self.assertEqual(control_policy.classify_control_request("DELETE", "/control/evidence/findings/1"), None)
        self.assertEqual(control_policy.classify_control_request("DELETE", "/control/approvals/apr-0123456789abcdef"), None)
        self.assertEqual(control_policy.classify_control_request("POST", "/control/gateway/usage"), "tasks:write")
        self.assertEqual(control_policy.classify_control_request("GET", "/control/gateway/usage"), None)
        self.assertEqual(control_policy.classify_control_request("GET", "/control/unknown"), None)

    def test_service_token_format_and_hash(self):
        seen = set()
        for _ in range(10):
            token_id, raw, prefix = control_policy.generate_service_token()
            self.assertIn(token_id, raw)
            self.assertTrue(raw.startswith(control_policy.TOKEN_PREFIX))
            self.assertTrue(raw.startswith(prefix))
            parsed = control_policy.parse_service_token(raw)
            self.assertEqual(parsed[0], token_id)
            self.assertNotIn(token_id, seen)
            seen.add(token_id)
            digest = control_policy.hash_service_token(raw)
            self.assertEqual(len(digest), 64)
            self.assertEqual(digest, control_policy.hash_service_token(raw))
        for invalid in ("", "bearer", "artx_svc_short_secret", "artx_svc_zzzzzzzzzzzzzzzz_" + "x" * 32, "artx_svc_0123456789abcdef_short"):
            self.assertIsNone(control_policy.parse_service_token(invalid))


if __name__ == "__main__":
    unittest.main()
