"""Tests for common/domain.py (contract 7.1). Run: .venv/Scripts/python -m unittest tests.test_domain -v"""
import unittest

from common import domain
from common.domain import normalize_qname, split_qname


class TestDomain(unittest.TestCase):
    def check(self, name, reg, sub):
        s = split_qname(name)
        self.assertEqual((s.registered_domain, s.sub), (reg, sub), name)

    def test_contract_examples(self):
        self.check("mfrggzdfmztwq2lk.exfil-lab.test", "exfil-lab.test", "mfrggzdfmztwq2lk")
        self.check("www.example.com", "example.com", "www")
        self.check("example.com", "example.com", "")
        self.check("4a7f9c21b3e05d88aa10.c2.exfil-lab.test", "exfil-lab.test", "4a7f9c21b3e05d88aa10.c2")

    def test_normalize(self):
        self.assertEqual(normalize_qname("  WWW.Example.COM.  "), "www.example.com")
        self.check("A.B.Example.Co.UK.", "example.co.uk", "a.b")

    def test_multi_label_suffix_and_dataset_domain(self):
        self.check("www.bbc.co.uk", "bbc.co.uk", "www")
        self.check("abc.www.ggy666.tk", "ggy666.tk", "abc.www")

    def test_wildcard_and_exception(self):
        # *.ck and !www.ck in the ICANN section
        self.check("a.b.foo.ck", "b.foo.ck", "a")
        self.check("x.www.ck", "www.ck", "x")

    def test_private_section_not_used(self):
        self.check("user.github.io", "github.io", "user")

    def test_bare_suffix_and_single_label(self):
        self.check("com", "com", "")
        self.check("co.uk", "co.uk", "")
        self.check("localhost", "localhost", "")
        self.check("", "", "")

    def test_unknown_tld_default_rule(self):
        self.check("a.b.example.zzzunknown", "example.zzzunknown", "a.b")

    def test_lab_tld(self):
        self.check("exfil-lab.test", "exfil-lab.test", "")
        self.check("x.y.exfil-lab.test", "exfil-lab.test", "x.y")

    def test_snapshot_hash_pinned(self):
        domain._load_rules.cache_clear()
        with self.assertRaises(RuntimeError):
            domain._load_rules(str(domain.PSL_PATH), "0" * 64)
        domain._load_rules.cache_clear()
        self.assertIn("co.uk", domain._load_rules().exact)


if __name__ == "__main__":
    unittest.main()
