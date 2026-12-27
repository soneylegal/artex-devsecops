import base64
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest import mock
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "gw"))
sys.path.insert(0, str(ROOT / "scripts"))

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gateway import approval_policy, engagement, scope_policy
import artex_cli
import engagement_cli

NOW = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)


def manifest(**overrides):
    doc = {
        "apiVersion": "artex.engagement/v1",
        "kind": "Engagement",
        "name": "hmg-projeto",
        "project": "projeto-hmg",
        "environment": "staging",
        "domain": "hmg.example.test",
        "ports": [443],
        "methods": ["GET", "HEAD"],
        "deny_paths": ["/admin/*", "/api/private/*"],
        "owner": "soneylegal",
        "approver": "soneylegal",
        "ticket": "HMG-2026-12-24",
        "window_minutes": 10,
        "auto_approve_read_only": True,
    }
    doc.update(overrides)
    return doc


class EngagementTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="artex-engagement-"))

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_manifest_staging_defaults_and_policy_shape(self):
        raw = manifest()
        raw.pop("window_minutes")
        m = engagement.validate_manifest(raw)
        self.assertEqual(m["window_minutes"], engagement.DEFAULT_STAGING_WINDOW_MINUTES)
        self.assertEqual(m["methods"], ["GET", "HEAD"])
        self.assertIn("/logout", m["deny_paths"])
        self.assertIn("/admin/*", m["deny_paths"])
        policy = engagement.build_policy_document(m, now=NOW)
        target = policy["spec"]["targets"][0]
        self.assertEqual(target["type"], "domain")
        self.assertEqual(target["value"], "hmg.example.test")
        self.assertEqual(target["ports"], [443])
        self.assertNotIn("paths", target)
        self.assertNotIn("methods", target)
        self.assertEqual(policy["metadata"]["validFrom"], "2026-12-24T11:59:55Z")
        self.assertEqual(policy["metadata"]["expiresAt"], "2027-01-23T11:59:55Z")
        deny_paths = [item["value"] for item in policy["spec"]["deny"] if item["type"] == "path"]
        self.assertIn("/admin/*", deny_paths)
        self.assertIn("/api/auth/*", deny_paths)
        self.assertTrue(any(item["id"] == "no-mutations" for item in policy["spec"]["deny"]))
        self.assertEqual(policy["spec"]["limits"]["requestsPerSecond"], 1)
        self.assertEqual(policy["spec"]["limits"]["budgets"]["turns"], 1)

    def test_manifest_production_window_and_validation(self):
        m = engagement.validate_manifest(manifest(environment="production", window_minutes=15))
        self.assertEqual(m["window_minutes"], 15)
        production = engagement.validate_manifest(manifest(environment="production"))
        self.assertEqual(production["window_minutes"], engagement.DEFAULT_PRODUCTION_WINDOW_MINUTES)
        for overrides in (
            {"environment": "dev"},
            {"methods": ["POST"]},
            {"domain": "https://hmg.example.test/path"},
            {"ports": [0]},
            {"deny_paths": ["no-slash"]},
            {"owner": ""},
            {"ticket": ""},
            {"window_minutes": 0},
            {"window_minutes": True},
            {"auto_approve_read_only": False},
            {"unknown": 1},
        ):
            with self.assertRaises(engagement.EngagementError, msg=overrides):
                engagement.validate_manifest(manifest(**overrides))

    def test_extra_domains_are_included_in_policy_targets(self):
        m = engagement.validate_manifest(manifest(extra_domains=["api.example.test", "collab-test.example.test"]))
        self.assertEqual(m["extra_domains"], ["api.example.test", "collab-test.example.test"])
        policy = engagement.build_policy_document(m, now=NOW)
        targets = policy["spec"]["targets"]
        self.assertEqual([item["value"] for item in targets], ["hmg.example.test", "api.example.test", "collab-test.example.test"])
        self.assertTrue(all(item["ports"] == [443] for item in targets))
        self.assertEqual([item["id"] for item in targets], ["hmg-projeto-target", "hmg-projeto-target-1", "hmg-projeto-target-2"])
        for value in (["*.example.test"], ["https://api.example.test"], ["hmg.example.test"], ["api.example.test", "api.example.test"], ["a/b"], ["x"] * 11):
            with self.assertRaises(engagement.EngagementError):
                engagement.validate_manifest(manifest(extra_domains=value))

    def test_prepare_signs_policy_writes_read_only_rules_and_no_private_key_in_outputs(self):
        output = self.tmp / "out"
        control = self.tmp / "control"
        summary = engagement.prepare_engagement(
            engagement.validate_manifest(manifest()), output, now=NOW, control_dir=control,
        )
        for name in ("signed-policy.yaml", "trusted_keys.json", "approval-rules.json", "engagement-summary.json"):
            self.assertTrue((output / name).is_file(), name)
        self.assertTrue((control / "approval-rules.json").is_file())
        self.assertEqual(summary["control_env"]["ARTEX_APPROVAL_RULES_FILE"], "/app/control/approval-rules.json")
        trusted = json.loads((output / "trusted_keys.json").read_text())
        self.assertEqual(set(trusted["keys"]), {summary["key_id"]})
        self.assertEqual(len(base64.b64decode(trusted["keys"][summary["key_id"]])), 32)
        private_key_path = output / "keys" / "signing.key"
        self.assertTrue(private_key_path.is_file())
        self.assertEqual(private_key_path.stat().st_mode & 0o777, 0o600)
        private_b64 = base64.b64encode(private_key_path.read_bytes()).decode()
        for path in (output / "signed-policy.yaml", output / "trusted_keys.json", output / "approval-rules.json", output / "engagement-summary.json"):
            content = path.read_text()
            self.assertNotIn("PRIVATE KEY", content)
            self.assertNotIn(private_b64, content)
        pub = Ed25519PrivateKey.from_private_bytes(private_key_path.read_bytes()).public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.assertEqual(base64.b64decode(trusted["keys"][summary["key_id"]]), pub)
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        body = scope_policy.load_policy_file(
            output / "signed-policy.yaml",
            trusted_keys={summary["key_id"]: Ed25519PublicKey.from_public_bytes(pub)},
            require_signature=True, now=NOW,
        )
        self.assertEqual(body["metadata"]["project"], "projeto-hmg")
        self.assertEqual(summary["window_minutes"], 10)

    def test_generated_approval_rules_auto_approve_read_only_and_deny_paths(self):
        m = engagement.validate_manifest(manifest())
        rules_doc = engagement.build_approval_rules(m)
        self.assertEqual(rules_doc["apiVersion"], "artex.approval/v1")
        policy = approval_policy.ApprovalPolicy(rules=rules_doc["rules"])
        get = policy.evaluate_http(host="hmg.example.test", port=443, method="GET", path="/api/items", protocol="https-connect")
        self.assertEqual(get.decision, "allow")
        post = policy.evaluate_http(host="hmg.example.test", port=443, method="POST", path="/api/items", protocol="http")
        self.assertEqual(post.decision, "ask")
        denied = policy.evaluate_http(host="hmg.example.test", port=443, method="GET", path="/api/auth/login", protocol="http")
        self.assertEqual(denied.decision, "deny")
        denied_custom = policy.evaluate_http(host="hmg.example.test", port=443, method="GET", path="/admin/users", protocol="http")
        self.assertEqual(denied_custom.decision, "deny")
        # metadata remains hard-denied
        meta = policy.evaluate_http(host="169.254.169.254", port=80, method="GET", path="/", protocol="http")
        self.assertEqual(meta.decision, "deny")

    def test_reloading_approval_policy_hot_reloads_file_and_keeps_builtin_fallback(self):
        rules_path = self.tmp / "approval-rules.json"
        rules_path.write_text(json.dumps({"apiVersion": "artex.approval/v1", "kind": "ApprovalPolicy", "rules": [
            {"id": "deny-login", "action": "deny", "match": {"type": "http_path_exact", "values": ["/login"]}, "reason": "no login", "risk": "high"},
        ]}), encoding="utf-8")
        policy = approval_policy.ReloadingApprovalPolicy(rules_path)
        self.assertEqual(policy.evaluate_http(host="hmg.example.test", port=443, method="GET", path="/login").decision, "deny")
        self.assertEqual(policy.evaluate_http(host="hmg.example.test", port=443, method="GET", path="/public").decision, "allow")
        rules_path.write_text(json.dumps({"apiVersion": "artex.approval/v1", "kind": "ApprovalPolicy", "rules": [
            {"id": "allow-public", "action": "allow", "match": {"type": "http_path_exact", "values": ["/login"]}, "reason": "ok", "risk": "low"},
        ]}), encoding="utf-8")
        # ensure mtime changes even on coarse filesystems
        os.utime(rules_path, None)
        self.assertEqual(policy.evaluate_http(host="hmg.example.test", port=443, method="GET", path="/login").decision, "allow")
        rules_path.write_text("not-json", encoding="utf-8")
        os.utime(rules_path, None)
        self.assertEqual(policy.evaluate_http(host="hmg.example.test", port=443, method="GET", path="/login").decision, "allow")
        missing = approval_policy.ReloadingApprovalPolicy(self.tmp / "missing.json")
        self.assertEqual(missing.evaluate_http(host="hmg.example.test", port=443, method="GET", path="/").decision, "allow")
        self.assertEqual(missing.evaluate_http(host="hmg.example.test", port=443, method="GET", path="/", protocol="https-connect").decision, "allow")

    def test_cli_run_prepares_installs_in_control_and_executes_scan(self):
        manifest_path = self.tmp / "manifest.yaml"
        manifest_path.write_text(json.dumps(manifest()), encoding="utf-8")
        out = self.tmp / "run-out"
        keys = self.tmp / "run-keys"
        calls = {"cp": [], "artex": []}
        def fake_docker(cmd, **kwargs):
            if cmd[:2] == ["docker", "ps"]:
                return SimpleNamespace(returncode=0, stdout="artex-engine-control-1\n", stderr="")
            if cmd[:2] == ["docker", "cp"]:
                calls["cp"].append(cmd)
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            raise AssertionError(cmd)
        def fake_artex(argv):
            calls["artex"].append(list(argv))
            if argv[0] == "verify":
                print(json.dumps({"outcome": "pass"}))
                return 0
            if argv[0] == "scan":
                print(json.dumps({"scan_id": "scn-0123456789abcdef", "status": "completed", "exit_code": 0, "mode": "discover"}))
                return 0
            raise AssertionError(argv)
        buf = io.StringIO()
        with mock.patch.object(engagement_cli.subprocess, "run", side_effect=fake_docker), mock.patch.object(artex_cli, "main", side_effect=fake_artex), redirect_stdout(buf):
            code = engagement_cli.main([
                "run", "--manifest", str(manifest_path), "--output-dir", str(out), "--key-dir", str(keys),
                "--token", "tok-test", "--url", "http://127.0.0.1:18787", "--mode", "discover",
                "--max-pages", "7", "--max-depth", "1", "--fail-on", "none",
            ])
        self.assertEqual(code, 0)
        result = json.loads(buf.getvalue())
        self.assertEqual(result["target"], "https://hmg.example.test")
        self.assertEqual(result["control_container"], "artex-engine-control-1")
        self.assertEqual(result["scan_exit_code"], 0)
        self.assertEqual(len(calls["cp"]), 2)
        destinations = sorted(cmd[3].split(":", 1)[1] for cmd in calls["cp"])
        self.assertEqual(destinations, ["/app/control/approval-rules.json", "/app/control/trusted_keys.json"])
        verify_call = [argv for argv in calls["artex"] if argv[0] == "verify"][0]
        self.assertEqual(verify_call[verify_call.index("--mode") + 1], "discover")
        scan_call = [argv for argv in calls["artex"] if argv[0] == "scan"][0]
        self.assertEqual(scan_call[scan_call.index("--target") + 1], "https://hmg.example.test")
        self.assertEqual(scan_call[scan_call.index("--mode") + 1], "discover")
        self.assertEqual(scan_call[scan_call.index("--max-pages") + 1], "7")
        self.assertEqual(scan_call[scan_call.index("--max-depth") + 1], "1")
        self.assertEqual(scan_call[scan_call.index("--fail-on") + 1], "none")
        self.assertTrue((out / "signed-policy.yaml").is_file())
        self.assertTrue((out / "trusted_keys.json").is_file())
        self.assertTrue((out / "approval-rules.json").is_file())

    def test_cli_run_rejects_target_mismatch_and_missing_token(self):
        manifest_path = self.tmp / "manifest.yaml"
        manifest_path.write_text(json.dumps(manifest()), encoding="utf-8")
        out = self.tmp / "bad-out"
        self.assertEqual(engagement_cli.main([
            "run", "--manifest", str(manifest_path), "--output-dir", str(out), "--key-dir", str(self.tmp / "bad-keys"),
            "--target", "https://other.example.test", "--token", "tok", "--control-container", "c",
        ]), 1)
        self.assertEqual(engagement_cli.main([
            "run", "--manifest", str(manifest_path), "--output-dir", str(out), "--key-dir", str(self.tmp / "bad-keys2"),
            "--target", "https://hmg.example.test",
        ]), 1)

    def test_cli_prepare_and_validate(self):
        manifest_path = self.tmp / "engagement.yaml"
        manifest_path.write_text(json.dumps(manifest()), encoding="utf-8")
        out = self.tmp / "cli-out"
        control = self.tmp / "cli-control"
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = engagement_cli.main(["prepare", "--manifest", str(manifest_path), "--output-dir", str(out), "--control-dir", str(control)])
        self.assertEqual(code, 0)
        payload = json.loads(buf.getvalue())
        self.assertTrue(payload["auto_approve_read_only"])
        self.assertIn("policy_sha256", payload)
        self.assertTrue((out / "signed-policy.yaml").is_file())
        self.assertTrue((control / "approval-rules.json").is_file())
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(engagement_cli.main(["validate", "--manifest", str(manifest_path)]), 0)
        self.assertTrue(json.loads(buf.getvalue())["valid"])
        manifest_path.write_text(json.dumps(manifest(methods=["DELETE"])), encoding="utf-8")
        self.assertEqual(engagement_cli.main(["validate", "--manifest", str(manifest_path)]), 1)


if __name__ == "__main__":
    unittest.main()
