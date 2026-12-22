"""Tests for ml/datasets.py on a tiny synthetic dataset tree built in a temp dir.

No real dataset file is used and no pcap is written outside the temp dir.
Run: .venv/Scripts/python -m unittest tests.test_ml_datasets -v
"""
import json
import tempfile
import unittest
from pathlib import Path

import pandas as pd

from ml import datasets
from tests.test_ml_pcap_reader import pcap_bytes, pcapng_bytes, query_frame


def _w(path: Path, data: bytes):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def make_tree(root: Path):
    q = query_frame
    # tunnel/ (label 1, train_val)
    _w(root / "tunnel/iodine-a.pcap", pcap_bytes([
        q("aaaa1.www.ggy666.tk"),
        q("aaaa1.www.ggy666.tk"),             # duplicate -> dedupe
        q("aaaa1.www.ggy666.tk", qr=1),       # response -> ignored
        q("pool.ntp.org"),                    # non-ggy666 in tunnel capture -> drop
        q("ggy666.tk"),                       # empty sub -> drop
        q(b"ab\xe9cd.www.ggy666.tk"),         # non-ASCII byte, kept
        q("Mixed.WWW.GGY666.TK"),             # normalized by common.domain
    ]))
    _w(root / "tunnel/dnscat2-cname.pcap", pcap_bytes([q("d0c1.www.ggy666.tk"), q("d0c2.www.ggy666.tk")]))
    # split dir of the same capture: must NOT be read (would double count)
    _w(root / "tunnel/dnscat2-cname/dnscat2-cname_00000_x.pcap",
       pcapng_bytes([q("d0c1.www.ggy666.tk"), q("splitonly.www.ggy666.tk")]))
    # excluded duplicate dir
    _w(root / "tunnel/dns2tcp-key/dns2tcp-key_00000_x.pcap", pcapng_bytes([q("k2.auth.www.ggy666.tk")]))
    _w(root / "tunnel/DNS-shell.pcap", pcap_bytes([q("123.www.ggy666.tk")]))
    # normal/ (label 0, train_val): split dir without combined file -> parts read
    _w(root / "normal/normal/normal_00000_x.pcap", pcapng_bytes([
        q("www.example.com"), q("example.com"), q("www.example.com"), q("mail.example.co.uk"),
        q("both.www.ggy666.tk"),
    ]))
    _w(root / "normal/normal/normal_00001_x.pcap", pcapng_bytes([q("www.example.com"), q("cdn.foo.org")]))
    # unkownTunnel/ (label 1, test_unknown)
    _w(root / "unkownTunnel/dns2tcp-key.pcap", pcap_bytes([q("k2.auth.www.ggy666.tk"), q("aaaa1.www.ggy666.tk")]))
    _w(root / "unkownTunnel/ozymandns.pcap", pcap_bytes([q("0-1.id-2.down.sshdns.ggy666.tk")]))
    # crossEndPoint/ (label 1, robustness), Linux SLL
    _w(root / "crossEndPoint/AndIodine-TXT.pcap", pcap_bytes([
        q("x1.www.ggy666.tk", link="sll"), q("www.android.com", link="sll")], linktype=113))
    # wildcard/ (label 0, robustness)
    _w(root / "wildcard/wildcard_00000_x.pcap", pcapng_bytes([q("r3.sn-abc.c.2mdn.net"), q("both.www.ggy666.tk")]))
    _w(root / "README.md", b"readme")


class TestDatasets(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name) / "raw"
        make_tree(cls.root)
        cls.df, cls.manifest = datasets.build_table(cls.root)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def rows(self, folder):
        return self.df[self.df["origin_folder"] == folder]

    def test_columns_and_no_forbidden(self):
        self.assertEqual(list(self.df.columns), datasets.COLUMNS)
        for c in ("qtype", "rcode", "ttl", "dst_ip"):
            self.assertNotIn(c, self.df.columns)
        self.assertEqual(str(self.df["ts_utc"].dt.tz), "UTC")

    def test_source_selection(self):
        read = [s["path"] for s in self.manifest["sources"]]
        self.assertIn("tunnel/dnscat2-cname.pcap", read)
        self.assertFalse(any(p.startswith("tunnel/dnscat2-cname/") for p in read))
        self.assertFalse(any(p.startswith("tunnel/dns2tcp-key") for p in read))
        self.assertIn("normal/normal/normal_00000_x.pcap", read)
        sel = self.manifest["source_selection"]
        self.assertEqual([e["path"] for e in sel["excluded"]], ["tunnel/dns2tcp-key/"])
        self.assertEqual([e["path"] for e in sel["skipped_split_dirs"]], ["tunnel/dnscat2-cname/"])
        self.assertIn("README.md", sel["ignored_paths"])
        self.assertNotIn("splitonly.www.ggy666.tk", set(self.df["qname"]))
        for s in self.manifest["sources"]:
            self.assertEqual(len(s["sha256"]), 64)

    def test_dns2tcp_exclusion(self):
        k = self.df[self.df["qname"] == "k2.auth.www.ggy666.tk"]
        self.assertEqual(k["origin_folder"].tolist(), ["unkownTunnel"])
        self.assertEqual(k["role"].tolist(), ["test_unknown"])

    def test_label_role_tool_family(self):
        exp = {"tunnel": (1, "train_val"), "normal": (0, "train_val"), "unkownTunnel": (1, "test_unknown"),
               "crossEndPoint": (1, "robustness"), "wildcard": (0, "robustness")}
        for folder, (lab, role) in exp.items():
            r = self.rows(folder)
            self.assertGreater(len(r), 0, folder)
            self.assertEqual(set(r["label"]), {lab}, folder)
            self.assertEqual(set(r["role"]), {role}, folder)
        fam = dict(zip(self.df["origin_file"], self.df["tool_family"]))
        self.assertEqual(fam["tunnel/iodine-a.pcap"], "iodine")
        self.assertEqual(fam["tunnel/dnscat2-cname.pcap"], "dnscat2")
        self.assertEqual(fam["tunnel/DNS-shell.pcap"], "DNS-shell")
        self.assertEqual(fam["unkownTunnel/dns2tcp-key.pcap"], "dns2tcp")
        self.assertEqual(fam["unkownTunnel/ozymandns.pcap"], "ozymandns")
        self.assertEqual(fam["crossEndPoint/AndIodine-TXT.pcap"], "AndIodine")
        self.assertTrue(self.df.loc[self.df["label"] == 0, "tool_family"].isna().all())

    def test_unknown_tunnel_capture_name_is_an_error(self):
        with self.assertRaises(ValueError):
            datasets.tool_family_for("tunnel", "newtool")
        self.assertIsNone(datasets.tool_family_for("normal", "anything"))

    def test_drops_non_tunnel_domain_and_empty_sub(self):
        d = self.manifest["drops"]["per_folder"]
        self.assertEqual(d["tunnel"]["non_tunnel_domain_in_tunnel_capture"], 1)   # pool.ntp.org
        self.assertEqual(d["tunnel"]["empty_sub"], 1)                             # ggy666.tk
        self.assertEqual(d["crossEndPoint"]["non_tunnel_domain_in_tunnel_capture"], 1)  # www.android.com
        self.assertEqual(d["normal"]["empty_sub"], 1)                             # example.com
        self.assertNotIn("pool.ntp.org", set(self.df["qname"]))
        self.assertNotIn("example.com", set(self.df["qname"]))
        self.assertFalse((self.df["sub"] == "").any())
        self.assertTrue((self.df.loc[self.df["label"] == 1, "registered_domain"] == "ggy666.tk").all())
        # non-ggy666 names are NOT dropped in label-0 folders
        self.assertIn("mail.example.co.uk", set(self.rows("normal")["qname"]))

    def test_dedupe(self):
        d = self.manifest["drops"]["per_folder"]
        self.assertEqual(d["tunnel"]["duplicate_qname_label_role"], 1)
        self.assertEqual(d["normal"]["duplicate_qname_label_role"], 2)   # www.example.com x3 over two files
        self.assertFalse(self.df.duplicated(["qname", "label", "role"]).any())
        www = self.rows("normal")[self.rows("normal")["qname"] == "www.example.com"]
        self.assertEqual(www["origin_file"].tolist(), ["normal/normal/normal_00000_x.pcap"])  # first kept
        # same qname, same label, different role is NOT a duplicate
        a = self.df[self.df["qname"] == "aaaa1.www.ggy666.tk"]
        self.assertEqual(sorted(a["role"]), ["test_unknown", "train_val"])

    def test_overlap_report(self):
        o = self.manifest["overlaps_after_dedupe"]
        # aaaa1 (train_val+test_unknown); both.www.ggy666.tk (train_val+robustness, label 0 in both)
        self.assertEqual(o["qnames_in_more_than_one_role"], 2)
        self.assertEqual(o["qnames_with_both_labels"], 0)

    def test_normalization_and_non_ascii(self):
        self.assertIn("mixed.www.ggy666.tk", set(self.df["qname"]))
        row = self.df[self.df["qname"] == "abécd.www.ggy666.tk"]
        self.assertEqual(len(row), 1)
        self.assertTrue(bool(row["has_non_ascii"].iloc[0]))
        self.assertEqual(row["sub"].iloc[0], "abécd.www")
        self.assertEqual(int(self.df["has_non_ascii"].sum()), 1)

    def test_row_counts_and_metadata(self):
        r = self.manifest["rows"]
        self.assertEqual(r["total"], len(self.df))
        self.assertEqual(sum(r["per_folder"].values()), len(self.df))
        self.assertEqual(self.manifest["psl"]["version"], datasets.domain.PSL_VERSION)
        self.assertEqual(set(self.rows("crossEndPoint")["source_host"]), {"192.0.2.10"})

    def test_cli_writes_parquet_and_manifest(self):
        out = Path(self.tmp.name) / "processed"
        rc = datasets.main(["build", "--raw", str(self.root), "--out", str(out), "--quiet"])
        self.assertEqual(rc, 0)
        df = pd.read_parquet(out / datasets.OUTPUT_PARQUET)
        m = json.loads((out / datasets.OUTPUT_MANIFEST).read_text(encoding="utf-8"))
        self.assertEqual(len(df), m["output"]["rows"])
        self.assertEqual(list(df.columns), datasets.COLUMNS)
        self.assertEqual(m["output"]["rows"], len(self.df))


if __name__ == "__main__":
    unittest.main()
