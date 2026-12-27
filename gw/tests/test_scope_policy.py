import copy
import ipaddress
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gateway import scope_policy

ROOT = Path(__file__).resolve().parents[2]
NOW = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)


def load_example(name: str) -> dict:
    return yaml.safe_load((ROOT / "examples" / name).read_text(encoding="utf-8"))


class SchemaAndExampleTests(unittest.TestCase):
    def test_examples_are_schema_valid_and_loadable(self):
        for name in ("scope-harborline.yaml", "scope-fictional-web.yaml"):
            with self.subTest(example=name):
                doc = load_example(name)
                scope_policy.validate_schema(doc)
                body = scope_policy.verify_policy(
                    doc, require_signature=False, now=NOW, schema_check=False
                )
                self.assertEqual(body["apiVersion"], scope_policy.API_VERSION)
                self.assertEqual(body["spec"]["defaultAction"], "deny")
                self.assertGreaterEqual(len(body["spec"]["approvers"]), 1)

    def test_schema_rejects_invalid_documents_with_path(self):
        base = load_example("scope-harborline.yaml")
        cases = []
        missing_metadata = copy.deepcopy(base)
        del missing_metadata["metadata"]
        cases.append(("metadata", missing_metadata))
        allow_default = copy.deepcopy(base)
        allow_default["spec"]["defaultAction"] = "allow"
        cases.append(("defaultAction", allow_default))
        unknown = copy.deepcopy(base)
        unknown["spec"]["surprise"] = True
        cases.append(("surprise", unknown))
        bad_port = copy.deepcopy(base)
        bad_port["spec"]["targets"][0]["ports"] = [0]
        cases.append(("ports", bad_port))
        missing_methods = copy.deepcopy(base)
        del missing_methods["spec"]["targets"][0]["methods"]
        cases.append(("methods", missing_methods))
        plaintext_credential = copy.deepcopy(base)
        plaintext_credential["spec"]["credentials"] = [
            {"name": "demo", "ref": "password=not-a-reference"}
        ]
        cases.append(("credentials", plaintext_credential))
        for expected, doc in cases:
            with self.subTest(expected=expected):
                with self.assertRaises(scope_policy.SchemaValidationError) as captured:
                    scope_policy.validate_schema(doc)
                self.assertIn(expected, str(captured.exception))


class NormalizationTests(unittest.TestCase):
    def test_hostname_normalization_and_idna(self):
        self.assertEqual(
            scope_policy.normalize_hostname("Portal.Example.Test."),
            "portal.example.test",
        )
        self.assertEqual(
            scope_policy.normalize_hostname("BÜCHER.Example."),
            "xn--bcher-kva.example",
        )
        self.assertEqual(
            scope_policy.normalize_hostname("*.Apps.Example.Test.", wildcard=True),
            "*.apps.example.test",
        )
        for invalid in ("", "*", "foo*.example.test", "192.0.2.10", "bad host.test", "*.192.0.2.10"):
            with self.subTest(invalid=invalid):
                with self.assertRaises(scope_policy.ScopePolicyError):
                    scope_policy.normalize_hostname(invalid, wildcard=True)

    def test_ip_and_cidr_normalization(self):
        self.assertEqual(
            str(scope_policy._normalize_ip("2001:0db8:0000:0000:0000:0000:0000:0001", "x")),
            "2001:db8::1",
        )
        self.assertEqual(
            str(scope_policy._normalize_ip("::ffff:192.0.2.10", "x")),
            "192.0.2.10",
        )
        self.assertEqual(
            str(scope_policy._normalize_cidr("192.0.2.0/24", "x")),
            "192.0.2.0/24",
        )
        with self.assertRaises(scope_policy.ScopePolicyError):
            scope_policy._normalize_cidr("192.0.2.1/24", "x")

    def test_policy_normalization_and_canonical_digest_are_order_independent(self):
        first = load_example("scope-fictional-web.yaml")
        second = copy.deepcopy(first)
        second["spec"]["targets"] = list(reversed(second["spec"]["targets"]))
        second["spec"]["deny"] = list(reversed(second["spec"]["deny"]))
        second["spec"]["forbiddenActions"] = list(reversed(second["spec"]["forbiddenActions"]))
        second["spec"]["approvers"] = list(reversed(second["spec"]["approvers"]))
        for target in second["spec"]["targets"]:
            target["ports"] = list(reversed(target["ports"]))
            if "methods" in target:
                target["methods"] = list(reversed(target["methods"]))
            if "paths" in target:
                target["paths"] = list(reversed(target["paths"]))
        self.assertEqual(
            scope_policy.canonical_policy_bytes(first),
            scope_policy.canonical_policy_bytes(second),
        )
        changed = copy.deepcopy(first)
        changed["spec"]["targets"][0]["ports"][0] += 1000
        self.assertNotEqual(scope_policy.policy_digest(first), scope_policy.policy_digest(changed))
        normalized = scope_policy.normalize_policy(first)
        self.assertIn("portal.example.test", [t["value"] for t in normalized["spec"]["targets"]])

    def test_semantic_validation_errors(self):
        base = load_example("scope-harborline.yaml")
        cases = []
        bad_validity = copy.deepcopy(base)
        bad_validity["metadata"]["validFrom"] = "2026-12-31T00:00:00Z"
        cases.append(bad_validity)
        window_outside = copy.deepcopy(base)
        window_outside["spec"]["window"]["end"] = "2027-01-02T00:00:00Z"
        cases.append(window_outside)
        duplicate_target = copy.deepcopy(base)
        duplicate_target["spec"]["targets"].append(copy.deepcopy(duplicate_target["spec"]["targets"][0]))
        cases.append(duplicate_target)
        bad_wildcard = copy.deepcopy(base)
        bad_wildcard["spec"]["targets"][0] = {
            "id": "bad",
            "type": "wildcard_domain",
            "value": "foo*.example.test",
            "ports": [443],
        }
        cases.append(bad_wildcard)
        traversal = copy.deepcopy(base)
        traversal["spec"]["targets"][0]["paths"] = ["/api/../admin"]
        cases.append(traversal)
        for doc in cases:
            with self.subTest(doc=doc["metadata"]["name"]):
                with self.assertRaises(scope_policy.ScopePolicyError):
                    scope_policy.normalize_policy(doc)

    def test_duplicate_yaml_keys_are_rejected(self):
        raw = "apiVersion: artex.security/v1\napiVersion: artex.security/v1\nkind: ScopePolicy\n"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "dup.yaml"
            path.write_text(raw, encoding="utf-8")
            with self.assertRaises(scope_policy.ScopePolicyError) as captured:
                scope_policy.load_policy_file(path, require_signature=False, check_time=False)
            self.assertIn("duplicate YAML key", str(captured.exception))


class EvaluationTests(unittest.TestCase):
    def test_harborline_allowed_and_default_denied(self):
        doc = load_example("scope-harborline.yaml")
        allowed = scope_policy.evaluate_policy(
            doc, host="192.0.2.10", port=13000, path="/api/health", method="GET"
        )
        self.assertTrue(allowed.allowed)
        self.assertEqual(allowed.target_id, "harborline-api")
        denied_path = scope_policy.evaluate_policy(
            doc, host="192.0.2.10", port=13000, path="/admin", method="GET"
        )
        self.assertFalse(denied_path.allowed)
        self.assertEqual(denied_path.reason, "default_deny")
        denied_port = scope_policy.evaluate_policy(doc, host="192.0.2.10", port=13001)
        self.assertFalse(denied_port.allowed)

    def test_deny_prevails_over_allow(self):
        doc = load_example("scope-fictional-web.yaml")
        doc["spec"]["targets"].append(
            {
                "id": "admin-web",
                "type": "domain",
                "value": "admin.example.test",
                "ports": [443],
                "paths": ["/admin"],
                "methods": ["GET", "POST"],
            }
        )
        doc["spec"]["deny"].extend(
            [
                {"id": "no-admin-post", "type": "path", "value": "/admin", "methods": ["POST"]},
                {"id": "blocked-port", "type": "port", "value": 8080},
            ]
        )
        self.assertTrue(
            scope_policy.evaluate_policy(
                doc, host="admin.example.test", port=443, path="/admin", method="GET"
            ).allowed
        )
        denied_post = scope_policy.evaluate_policy(
            doc, host="admin.example.test", port=443, path="/admin", method="POST"
        )
        self.assertFalse(denied_post.allowed)
        self.assertEqual(denied_post.deny_id, "no-admin-post")
        denied_port = scope_policy.evaluate_policy(
            doc, host="198.51.100.10", port=8080
        )
        self.assertFalse(denied_port.allowed)
        self.assertEqual(denied_port.deny_id, "blocked-port")
        doc["spec"]["targets"].append(
            {
                "id": "internal-app",
                "type": "domain",
                "value": "app.internal.example.test",
                "ports": [443],
            }
        )
        denied_suffix = scope_policy.evaluate_policy(
            doc, host="app.internal.example.test", port=443
        )
        self.assertFalse(denied_suffix.allowed)
        self.assertEqual(denied_suffix.deny_id, "internal-suffix")

    def test_wildcard_path_and_case_normalization(self):
        doc = load_example("scope-fictional-web.yaml")
        allowed = scope_policy.evaluate_policy(
            doc, host="A.APPS.EXAMPLE.TEST.", port=443, path="/api/items?x=1", method="get"
        )
        self.assertTrue(allowed.allowed)
        self.assertEqual(allowed.target_id, "tenant-apps")
        apex = scope_policy.evaluate_policy(doc, host="apps.example.test", port=443, path="/api/items", method="GET")
        self.assertFalse(apex.allowed)
        evil = scope_policy.evaluate_policy(doc, host="evil-apps.example.test", port=443, path="/api/items", method="GET")
        self.assertFalse(evil.allowed)
        portal = scope_policy.evaluate_policy(
            doc, host="PORTAL.EXAMPLE.TEST.", port=443, path="/api/public/status", method="get"
        )
        self.assertTrue(portal.allowed)
        wrong_method = scope_policy.evaluate_policy(
            doc, host="portal.example.test", port=443, path="/login", method="DELETE"
        )
        self.assertFalse(wrong_method.allowed)

    def test_embedded_ipv4_and_hard_denied_metadata(self):
        doc = load_example("scope-harborline.yaml")
        doc["spec"]["targets"].append(
            {"id": "metadata-attempt", "type": "cidr", "value": "169.254.0.0/16", "ports": [13000]}
        )
        added = scope_policy.evaluate_policy(doc, host="169.254.169.254", port=13000)
        self.assertFalse(added.allowed)
        self.assertEqual(added.reason, "hard_deny_special_ip")
        mapped = scope_policy.evaluate_policy(doc, host="::ffff:169.254.169.254", port=13000)
        self.assertFalse(mapped.allowed)
        self.assertEqual(mapped.reason, "hard_deny_special_ip")
        nat64 = scope_policy.evaluate_policy(doc, host="64:ff9b::a9fe:a9fe", port=13000)
        self.assertFalse(nat64.allowed)
        self.assertEqual(nat64.reason, "hard_deny_special_ip")
        loopback = scope_policy.evaluate_policy(doc, host="127.0.0.1", port=13000)
        self.assertFalse(loopback.allowed)
        self.assertEqual(loopback.reason, "hard_deny_special_ip")
        allowed_mapped = scope_policy.evaluate_policy(
            doc, host="::ffff:192.0.2.10", port=13000, path="/api/health", method="GET"
        )
        self.assertTrue(allowed_mapped.allowed)
        self.assertEqual(
            scope_policy.embedded_ipv4("64:ff9b::c000:20a"),
            ipaddress.IPv4Address("192.0.2.10"),
        )
        self.assertTrue(scope_policy.is_hard_denied_ip("fd00:ec2::254"))

    def test_target_with_paths_denies_network_only_evaluation(self):
        doc = load_example("scope-harborline.yaml")
        decision = scope_policy.evaluate_policy(doc, host="192.0.2.10", port=13000)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "default_deny")


    def test_resolved_ips_private_hard_deny_and_deny_rules(self):
        doc = load_example("scope-fictional-web.yaml")
        doc["spec"]["targets"].append(
            {
                "id": "internal-app",
                "type": "domain",
                "value": "corp.example.test",
                "ports": [443],
            }
        )
        public = scope_policy.evaluate_policy(
            doc,
            host="portal.example.test",
            port=443,
            path="/login",
            method="GET",
            resolved_ips=["198.51.100.20"],
        )
        self.assertTrue(public.allowed)
        private_denied = scope_policy.evaluate_policy(
            doc, host="corp.example.test", port=443, resolved_ips=["10.0.0.5"]
        )
        self.assertFalse(private_denied.allowed)
        self.assertEqual(private_denied.reason, "default_deny")
        doc["spec"]["targets"].append(
            {"id": "internal-net", "type": "cidr", "value": "10.0.0.0/24", "ports": [443]}
        )
        private_allowed = scope_policy.evaluate_policy(
            doc, host="corp.example.test", port=443, resolved_ips=["10.0.0.5"]
        )
        self.assertTrue(private_allowed.allowed)
        self.assertEqual(private_allowed.target_id, "internal-app")
        mixed = scope_policy.evaluate_policy(
            doc,
            host="corp.example.test",
            port=443,
            resolved_ips=["10.0.0.5", "203.0.113.5"],
        )
        self.assertFalse(mixed.allowed)
        metadata = scope_policy.evaluate_policy(
            doc,
            host="portal.example.test",
            port=443,
            path="/login",
            method="GET",
            resolved_ips=["169.254.169.254"],
        )
        self.assertFalse(metadata.allowed)
        self.assertEqual(metadata.reason, "hard_deny_special_ip")
        metadata_v6 = scope_policy.evaluate_policy(
            doc,
            host="portal.example.test",
            port=443,
            path="/login",
            method="GET",
            resolved_ips=["64:ff9b::a9fe:a9fe"],
        )
        self.assertFalse(metadata_v6.allowed)
        self.assertEqual(metadata_v6.reason, "hard_deny_special_ip")
        empty = scope_policy.evaluate_policy(
            doc, host="portal.example.test", port=443, resolved_ips=[]
        )
        self.assertFalse(empty.allowed)
        self.assertEqual(empty.reason, "resolve_empty")
        denied_doc = load_example("scope-fictional-web.yaml")
        denied_doc["spec"]["targets"].append(
            {"id": "public-doc", "type": "domain", "value": "public.example.test", "ports": [443]}
        )
        denied_doc["spec"]["deny"].append(
            {"id": "no-doc-net", "type": "cidr", "value": "203.0.113.0/24"}
        )
        denied = scope_policy.evaluate_policy(
            denied_doc, host="public.example.test", port=443, resolved_ips=["203.0.113.5"]
        )
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.deny_id, "no-doc-net")


class SignatureTests(unittest.TestCase):
    def setUp(self):
        self.raw = load_example("scope-harborline.yaml")
        self.private_key = Ed25519PrivateKey.generate()
        self.public_key = self.private_key.public_key()
        self.keys = {"test-key-1": self.public_key}

    def _signed(self):
        return scope_policy.sign_policy(
            self.raw,
            private_key=self.private_key,
            key_id="test-key-1",
            approved_by="tester",
            approved_at="2026-12-22T11:00:00Z",
        )

    def test_sign_and_verify_roundtrip(self):
        signed = self._signed()
        scope_policy.validate_schema(signed)
        body = scope_policy.verify_policy(signed, trusted_keys=self.keys, now=NOW)
        self.assertEqual(body["metadata"]["name"], "harborline-lab-spike")
        self.assertEqual(
            signed["approval"]["digest"],
            scope_policy.policy_digest(self.raw),
        )

    def test_unsigned_policy_requires_signature_when_asked(self):
        with self.assertRaises(scope_policy.SignatureError):
            scope_policy.verify_policy(self.raw, trusted_keys=self.keys, now=NOW)
        body = scope_policy.verify_policy(
            self.raw, trusted_keys=self.keys, now=NOW, require_signature=False
        )
        self.assertEqual(body["metadata"]["name"], "harborline-lab-spike")

    def test_tampering_and_unknown_key_are_rejected(self):
        signed = self._signed()
        tampered = copy.deepcopy(signed)
        tampered["spec"]["targets"][0]["ports"] = [13001]
        with self.assertRaises(scope_policy.SignatureError):
            scope_policy.verify_policy(tampered, trusted_keys=self.keys, now=NOW)
        tampered_approver = copy.deepcopy(signed)
        tampered_approver["approval"]["approvedBy"] = "someone-else"
        with self.assertRaises(scope_policy.SignatureError):
            scope_policy.verify_policy(tampered_approver, trusted_keys=self.keys, now=NOW)
        with self.assertRaises(scope_policy.SignatureError):
            scope_policy.verify_policy(signed, trusted_keys={"other-key": self.public_key}, now=NOW)
        wrong_key = Ed25519PrivateKey.generate().public_key()
        with self.assertRaises(scope_policy.SignatureError):
            scope_policy.verify_policy(signed, trusted_keys={"test-key-1": wrong_key}, now=NOW)

    def test_time_validity_window_and_signed_doc_checks(self):
        signed = self._signed()
        with self.assertRaises(scope_policy.PolicyTimeError):
            scope_policy.verify_policy(
                signed, trusted_keys=self.keys, now=datetime(2026, 12, 22, 19, 0, tzinfo=timezone.utc)
            )
        with self.assertRaises(scope_policy.PolicyTimeError):
            scope_policy.verify_policy(
                signed, trusted_keys=self.keys, now=datetime(2026, 12, 21, 23, 0, tzinfo=timezone.utc)
            )
        with self.assertRaises(scope_policy.PolicyTimeError):
            scope_policy.verify_policy(
                signed, trusted_keys=self.keys, now=datetime(2027, 1, 1, 0, 0, tzinfo=timezone.utc)
            )
        signed_bad_time = copy.deepcopy(signed)
        signed_bad_time["approval"]["approvedAt"] = "not-a-date"
        with self.assertRaises(scope_policy.ScopePolicyError):
            scope_policy.verify_policy(signed_bad_time, trusted_keys=self.keys, now=NOW)

    def test_load_policy_file_with_ephemeral_key(self):
        signed = self._signed()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "signed.yaml"
            path.write_text(yaml.safe_dump(signed, sort_keys=False), encoding="utf-8")
            body = scope_policy.load_policy_file(
                path, trusted_keys=self.keys, require_signature=True, now=NOW
            )
            self.assertEqual(body["spec"]["defaultAction"], "deny")
        self.assertNotIn("BEGIN", yaml.safe_dump(signed))


if __name__ == "__main__":
    unittest.main()
