"""Tests for sim/exfil_sim.py (stage G-1, offline generator).

Run: .venv/Scripts/python -m unittest tests.test_sim_exfil_sim -v
"""
from __future__ import annotations

import os
import random
import tempfile
import unittest
from pathlib import Path

from sim import exfil_sim as E


class TestZoneRefusal(unittest.TestCase):
    def test_accepts_test_zones(self):
        self.assertEqual(E.validate_zone("exfil-lab.test"), "exfil-lab.test")
        self.assertEqual(E.validate_zone("CDN-Like.TEST"), "cdn-like.test")
        self.assertEqual(E.validate_zone("a.b.exfil-lab.test."), "a.b.exfil-lab.test")

    def test_refuses_non_test(self):
        for bad in ["exfil.test.com", "test", "example.com", "", "   ",
                    "exfil-lab.testing", "exfil-lab.test.."]:
            with self.assertRaises(E.ZoneError, msg=bad):
                E.validate_zone(bad)


class TestEncodingsRoundTrip(unittest.TestCase):
    def test_lossless_roundtrip(self):
        rng = random.Random(7)
        for _ in range(200):
            data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 40)))
            for name in ("base32", "hex", "base36"):
                enc = E.ENCODINGS[name]
                text = enc.encode(data)
                self.assertEqual(enc.decode(text), data, (name, data))

    def test_base36_leading_zeros(self):
        for data in [b"\x00", b"\x00\x00\x05", b"\x00abc", bytes([0, 0, 0])]:
            self.assertEqual(E.dec_base36(E.enc_base36(data)), data)

    def test_charsets_are_dns_safe(self):
        rng = random.Random(3)
        data = bytes(rng.randrange(256) for _ in range(50))
        self.assertTrue(set(E.enc_base32(data)) <= set("abcdefghijklmnopqrstuvwxyz234567"))
        self.assertTrue(set(E.enc_hex(data)) <= set("0123456789abcdef"))
        self.assertTrue(set(E.enc_base36(data)) <= set("0123456789abcdefghijklmnopqrstuvwxyz"))

    def test_padding_removed(self):
        # 'f' -> base32 'MY======' ; stripped+lowercased -> 'my'
        self.assertEqual(E.enc_base32(b"f"), "my")
        self.assertNotIn("=", E.enc_base32(b"foobar"))
        self.assertNotIn("=", E.enc_base64url(b"foobar?"))

    def test_base64url_marked_lossy(self):
        self.assertFalse(E.ENCODINGS["base64url"].lossless)
        self.assertIsNone(E.ENCODINGS["base64url"].decode)


class TestDNSLimits(unittest.TestCase):
    def test_label_validation(self):
        E._validate_label("a")
        E._validate_label("a" * 63)
        for bad in ["", "a" * 64, "-ab", "ab-", "a.b", "AB", "a_b"]:
            with self.assertRaises(E.DNSNameError, msg=bad):
                E._validate_label(bad)

    def test_name_length_limit(self):
        # a name just over 253 must be rejected
        big = ".".join(["a" * 63, "a" * 63, "a" * 63, "a" * 57, "exfil-lab.test"])
        self.assertGreater(len(big), 253)
        with self.assertRaises(E.DNSNameError):
            E.validate_name(big)

    def test_chunk_over_63_refused(self):
        with self.assertRaises(E.DNSNameError):
            E._chunk_string("abc", 64)
        with self.assertRaises(E.DNSNameError):
            E._chunk_string("abc", 0)

    def test_build_name_fails_loudly_when_too_long(self):
        # Force a huge payload into a single-label profile near the limit.
        prof = E.PROFILES_BY_ID["P07_s63_full"]
        with self.assertRaises(E.DNSNameError):
            E._build_name(prof, ["a" * 64], 0, "sess0001", 1, "exfil-lab.test")


class TestReassembly(unittest.TestCase):
    def _roundtrip_profile(self, profile_id, encoding_name, payload):
        prof = E.PROFILES_BY_ID[profile_id]
        enc = E.ENCODINGS[encoding_name]
        rows = list(E.iter_session_rows(prof, enc, "random", payload,
                                        "sess0001", "exfil-lab.test", 42))
        for r in rows:
            E.validate_name(r.qname)  # all emitted names valid
        self.assertEqual(E.reassemble_session(rows), payload,
                         (profile_id, encoding_name, len(payload)))

    def test_reassemble_all_profiles_lossless(self):
        rng = random.Random(11)
        for prof in E.PROFILES:
            for enc_name in ("base32", "hex", "base36"):
                payload = bytes(rng.randrange(256) for _ in range(rng.randint(1, 300)))
                self._roundtrip_profile(prof.profile_id, enc_name, payload)

    def test_reassemble_rejects_lossy(self):
        prof = E.PROFILES_BY_ID["P05_s32_plain"]
        enc = E.ENCODINGS["base64url"]
        rows = list(E.iter_session_rows(prof, enc, "random", b"hello world data",
                                        "sess0001", "exfil-lab.test", 1))
        with self.assertRaises(ValueError):
            E.reassemble_session(rows)


class TestDeterminism(unittest.TestCase):
    def _params(self):
        return E.GenParams(seed=1234, zones=["exfil-lab.test", "cdn-like.test"],
                           profile_ids=[p.profile_id for p in E.PROFILES],
                           encodings=["base32", "hex", "base36"],
                           payload_kinds=list(E.PAYLOAD_KINDS),
                           sessions_per_profile=3, payload_min=16, payload_max=256)

    def test_same_seed_same_rows(self):
        r1, m1 = E.generate(self._params())
        r2, m2 = E.generate(self._params())
        self.assertEqual([vars(r) for r in r1], [vars(r) for r in r2])
        self.assertEqual(m1, m2)

    def test_byte_identical_file(self):
        with tempfile.TemporaryDirectory() as d:
            p1 = Path(d) / "a.jsonl"
            p2 = Path(d) / "b.jsonl"
            rows, _ = E.generate(self._params())
            s1 = E.write_jsonl(rows, p1)
            rows2, _ = E.generate(self._params())
            s2 = E.write_jsonl(rows2, p2)
            self.assertEqual(s1, s2)
            self.assertEqual(p1.read_bytes(), p2.read_bytes())

    def test_different_seed_differs(self):
        a = self._params()
        b = E.GenParams(**{**vars(a), "seed": 9999})
        ra, _ = E.generate(a)
        rb, _ = E.generate(b)
        self.assertNotEqual([vars(r) for r in ra], [vars(r) for r in rb])


class TestOfflineOnly(unittest.TestCase):
    def test_cli_rejects_non_offline_mode(self):
        ap = E.build_arg_parser()
        with self.assertRaises(SystemExit):
            ap.parse_args(["--mode", "online"])

    def test_no_network_imports(self):
        src = Path(E.__file__).read_text(encoding="utf-8")
        for banned in ("import socket", "import dnspython", "import dns",
                       "import requests", "import httpx", "urllib.request"):
            self.assertNotIn(banned, src, banned)

    def test_only_filesender_available(self):
        # The only concrete Sender in this stage writes to a file.
        self.assertTrue(hasattr(E, "FileSender"))
        self.assertFalse(hasattr(E, "NetworkSender"))
        self.assertFalse(hasattr(E, "UdpSender"))

    def test_filesender_writes_file_no_network(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "names.txt"
            s = E.FileSender(p)
            s.send("a.exfil-lab.test")
            s.send("b.exfil-lab.test")
            s.close()
            self.assertEqual(p.read_text().splitlines(),
                             ["a.exfil-lab.test", "b.exfil-lab.test"])


class TestCLI(unittest.TestCase):
    def test_main_writes_outputs(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "gen" / "names.jsonl"
            rc = E.main(["--seed", "5", "--sessions-per-profile", "2",
                         "--out", str(out)])
            self.assertEqual(rc, 0)
            self.assertTrue(out.exists())
            manifest = out.with_suffix(out.suffix + ".manifest.json")
            self.assertTrue(manifest.exists())
            self.assertGreater(len(out.read_text().splitlines()), 0)


if __name__ == "__main__":
    unittest.main()
