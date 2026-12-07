import importlib.util
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[1] / "extscan.py"
spec = importlib.util.spec_from_file_location("extscan", MODULE_PATH)
extscan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(extscan)


class ScopeTests(unittest.TestCase):
    def setUp(self):
        self.cfg = {"domains": ["example.com"], "cidrs": ["192.0.2.0/24"]}

    def test_root_and_subdomain_are_in_scope(self):
        self.assertTrue(extscan.in_scope_host("example.com", self.cfg))
        self.assertTrue(extscan.in_scope_host("api.example.com", self.cfg))

    def test_lookalike_domain_is_out_of_scope(self):
        self.assertFalse(extscan.in_scope_host("notexample.com", self.cfg))
        self.assertFalse(extscan.in_scope_host("example.com.attacker.test", self.cfg))

    def test_cidr_scope(self):
        self.assertTrue(extscan.ip_in_cidrs("192.0.2.10", self.cfg))
        self.assertFalse(extscan.ip_in_cidrs("198.51.100.10", self.cfg))

    def test_local_test_accepts_loopback_literal(self):
        self.assertEqual(extscan.validate_local_test_url("http://127.0.0.1:8000/"), "http://127.0.0.1:8000")

    def test_local_test_rejects_non_loopback(self):
        with self.assertRaises(ValueError):
            extscan.validate_local_test_url("http://192.0.2.10:8000")
        with self.assertRaises(ValueError):
            extscan.validate_local_test_url("https://example.com")

    def test_url_requires_https_and_scope(self):
        self.assertTrue(extscan.url_in_scope("https://api.example.com/v1", self.cfg))
        self.assertFalse(extscan.url_in_scope("http://api.example.com/v1", self.cfg))
        self.assertFalse(extscan.url_in_scope("https://elsewhere.test/v1", self.cfg))


if __name__ == "__main__":
    unittest.main()
