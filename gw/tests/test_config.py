import ipaddress
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from gateway import config


class EnvHelpersTests(unittest.TestCase):
    def test_env_bool(self):
        with mock.patch.dict(os.environ, {"FLAG": "yes"}):
            self.assertTrue(config._env_bool("FLAG", False))
        with mock.patch.dict(os.environ, {"FLAG": "0"}):
            self.assertFalse(config._env_bool("FLAG", True))
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertTrue(config._env_bool("FLAG", True))

    def test_split_bind(self):
        self.assertEqual(config._split_bind("", 8080), ("0.0.0.0", 8080))
        self.assertEqual(config._split_bind("127.0.0.1:9000", 8080), ("127.0.0.1", 9000))
        self.assertEqual(config._split_bind("localhost", 8080), ("localhost", 8080))


class HostPolicyTests(unittest.TestCase):
    def setUp(self):
        self.patches = [
            mock.patch.object(config, "LAB_CIDR", ipaddress.ip_network("10.66.0.0/24")),
            mock.patch.object(config, "LAB_HOSTS", frozenset({"target", "gw-llm"})),
            mock.patch.object(config, "WEB_PROXY_ALLOW", ("github.com", "nvd.nist.gov")),
            mock.patch.object(config, "WEB_PROXY_ENABLED", True),
        ]
        for patcher in self.patches:
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_lab_hosts_allow_cidr_and_names(self):
        self.assertTrue(config.is_lab_host("10.66.0.20"))
        self.assertTrue(config.is_lab_host("TARGET."))
        self.assertFalse(config.is_lab_host("10.67.0.20"))
        self.assertFalse(config.is_lab_host("target.evil.example"))

    def test_public_allowlist_matches_exact_and_subdomains(self):
        self.assertTrue(config.public_host_allowed("github.com"))
        self.assertTrue(config.public_host_allowed("api.github.com"))
        self.assertTrue(config.public_host_allowed("GitHub.COM."))
        self.assertFalse(config.public_host_allowed("github.com.evil.example"))
        self.assertFalse(config.public_host_allowed("notgithub.com"))
        self.assertFalse(config.public_host_allowed(""))

    def test_host_allowed_decisions(self):
        self.assertEqual(config.host_allowed("10.66.0.20"), (True, "lab"))
        self.assertEqual(config.host_allowed("api.github.com"), (True, "allowlist"))
        self.assertEqual(config.host_allowed("example.com"), (False, "not_allowlisted"))

    def test_disabled_web_proxy_blocks_public_but_not_lab(self):
        with mock.patch.object(config, "WEB_PROXY_ENABLED", False):
            self.assertEqual(config.host_allowed("github.com"), (False, "web_disabled"))
            self.assertEqual(config.host_allowed("10.66.0.20"), (True, "lab"))


class ApiKeyFileTests(unittest.TestCase):
    def test_read_api_key_strips_whitespace(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_file = Path(tmp) / "key"
            key_file.write_text("  unit-test-key-not-real \n", encoding="utf-8")
            with mock.patch.object(config, "DEEPSEEK_API_KEY_FILE", str(key_file)):
                self.assertEqual(config.read_api_key(), "unit-test-key-not-real")

    def test_missing_or_unreadable_key_returns_empty_string(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(config, "DEEPSEEK_API_KEY_FILE", str(Path(tmp) / "missing")):
                self.assertEqual(config.read_api_key(), "")
            with mock.patch.object(config, "DEEPSEEK_API_KEY_FILE", tmp):
                self.assertEqual(config.read_api_key(), "")


if __name__ == "__main__":
    unittest.main()
