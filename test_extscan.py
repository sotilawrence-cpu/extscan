import unittest
import extscan


class ScopeAndConfigTests(unittest.TestCase):
    def setUp(self):
        self.cfg = extscan.validate_config({
            "domains": ["example.com"],
            "cidrs": ["192.0.2.0/24"],
            "allowed_ports": [80, 443],
            "scan_ports": [80, 443],
            "rate": 10,
            "delay_seconds": 0.1,
            "apis": [],
        })

    def test_domain_boundary(self):
        self.assertTrue(extscan.in_scope_host("api.example.com", self.cfg))
        self.assertTrue(extscan.in_scope_host("example.com", self.cfg))
        self.assertFalse(extscan.in_scope_host("notexample.com", self.cfg))

    def test_url_scope(self):
        self.assertTrue(extscan.in_scope_url("https://api.example.com/v1", self.cfg))
        self.assertFalse(extscan.in_scope_url("https://example.org/v1", self.cfg))
        self.assertFalse(extscan.in_scope_url("javascript://example.com", self.cfg))
        self.assertFalse(extscan.in_scope_url("https://user:pass@example.com/", self.cfg))

    def test_cidr_scope(self):
        self.assertTrue(extscan.ip_in_cidrs("192.0.2.10", self.cfg))
        self.assertFalse(extscan.ip_in_cidrs("198.51.100.10", self.cfg))

    def test_invalid_rate_rejected(self):
        cfg = {"domains": ["example.com"], "rate": 999}
        with self.assertRaises(ValueError):
            extscan.validate_config(cfg)


if __name__ == "__main__":
    unittest.main()
