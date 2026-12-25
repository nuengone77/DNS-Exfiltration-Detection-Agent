"""O-2: the lab DNS server answers .test zones, logs every query and never forwards.

Run: .venv/Scripts/python -m unittest tests.test_lab_dns -v
"""
import json
import re
import socket
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import yaml

from lab import dns_server
from lab.dns_server import LabDns, Settings, answer, ask, load_settings
from server.config import ROOT, ConfigError

CONFIG = ROOT / "configs" / "lab_dns.yaml"


def query(name=b"\x03abc\x09exfil-lab\x04test\x00", kind=1, group=1, flags=0x0100, count=1):
    return struct.pack("!HHHHHH", 77, flags, count, 0, 0, 0) + name + struct.pack("!HH", kind, group)


class TestSettings(unittest.TestCase):
    def load(self, bind_ip=None, **changes):
        data = {**yaml.safe_load(CONFIG.read_text(encoding="utf-8")), **changes}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "dns.yaml"
            path.write_text(yaml.safe_dump({k: v for k, v in data.items() if v is not None}), encoding="utf-8")
            return load_settings(path, bind_ip)

    def test_file_in_the_repository(self):
        self.assertIn("exfil-lab.test", self.load().zones)
        moved = self.load("10.1.2.3")
        self.assertEqual((moved.bind_ip, moved.answer_ip), ("10.1.2.3", "10.1.2.3"))

    def test_refused(self):
        for changes in ({"bind_ip": "0.0.0.0"}, {"bind_ip": "8.8.8.8"}, {"bind_ip": "::1"}, {"answer_ip": "8.8.8.8"}, {"answer_ip": "x"},
                        {"zones": ["example.com"]}, {"zones": ["test"]}, {"zones": ["a.test.com"]}, {"zones": []}, {"port": 0},
                        {"other_names": "forward"}, {"forwarder": "8.8.8.8"}, {"ttl_s": None}):
            with self.subTest(changes), self.assertRaises(ConfigError):
                self.load(**changes)


class TestAnswer(unittest.TestCase):
    settings = Settings("127.0.0.1", 53, ("exfil-lab.test",), "192.168.56.10", "nxdomain", 60, Path("."))

    def result(self, packet, **changes):
        reply, entry = answer(packet, Settings(**{**self.settings.__dict__, **changes}))
        return reply[3] & 15, struct.unpack_from("!H", reply, 6)[0], entry

    def test_names(self):
        self.assertEqual(self.result(query())[:2], (0, 1))
        self.assertEqual(self.result(query(b"\x09ExFiL-LaB\x04TEST\x00"))[:2], (0, 1))
        for name in (b"\x07example\x03com\x00", b"\x0bmyexfil-lab\x04test\x00", b"\x04test\x00", b"\x00"):
            with self.subTest(name):
                self.assertEqual(self.result(query(name))[:2], (3, 0))
                self.assertEqual(self.result(query(name), other_names="answer_ip")[:2], (0, 1))
        self.assertEqual(self.result(query(kind=16))[:2], (0, 0))  # the name exists, without a TXT record
        self.assertEqual(self.result(query(group=3))[0], 5)

    def test_log_entry_keeps_the_name_as_asked(self):
        self.assertEqual(self.result(query(b"\x03AbC\x09exfil-lab\x04test\x00", kind=16))[2],
                         {"qname": "AbC.exfil-lab.test", "qtype": "TXT", "rcode": "NOERROR", "lab_zone": True})
        entry = self.result(query(b"\x04a.\n\xff\x04test\x00", kind=999))[2]
        self.assertEqual((entry["qname"], entry["qtype"]), (r"a\046\010\255.test", "TYPE999"))

    def test_bad_packets(self):
        full = query()
        for size in range(12, len(full)):
            with self.subTest(size):
                self.assertEqual(self.result(full[:size])[0], 1)
        self.assertEqual(self.result(query(b"\xc0\x0c"))[0], 1)  # pointer to itself
        self.assertEqual(self.result(query(b"\x3f" + b"a" * 63 + (b"\x3f" + b"a" * 63) * 3 + b"\x00"))[0], 1)  # 257 bytes
        longest = (b"\x3f" + b"a" * 63) * 3 + b"\x3d" + b"a" * 61 + b"\x00"
        self.assertEqual(self.result(query(longest))[0], 3)  # 253 characters
        self.assertEqual(self.result(query(count=2))[0], 1)
        self.assertEqual(self.result(query(flags=0x2800))[0], 4)
        self.assertEqual(answer(full[:11], self.settings), (None, None))
        self.assertEqual(answer(query(flags=0x8180), self.settings), (None, None))  # an answer: no loop


class TestRunning(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.server = LabDns(Settings("127.0.0.1", 0, ("exfil-lab.test",), "127.0.0.1", "nxdomain", 60, Path(tmp.name) / "log"))
        self.failure = None
        self.thread = threading.Thread(target=self.serve)
        self.thread.start()
        self.addCleanup(self.stop)

    def serve(self):
        try:
            self.server.run()
        except OSError as e:
            self.failure = e

    def stop(self):
        self.server.stopping = True
        self.thread.join(5)

    def test_every_query_is_logged_once_in_a_burst(self):
        names = [f"n{i}.exfil-lab.test" for i in range(300)]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(5)
            for name in names:
                s.sendto(query(b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0"), ("127.0.0.1", self.server.port))
            for _ in names:
                s.recv(512)
        self.assertEqual(ask("127.0.0.1", "example.com", self.server.port), ("NXDOMAIN", []))
        self.assertEqual(ask("127.0.0.1", "x.exfil-lab.test", self.server.port), ("NOERROR", ["127.0.0.1"]))
        self.stop()
        lines = [json.loads(x) for x in self.server.log_path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual([x["qname"] for x in lines], [*names, "example.com", "x.exfil-lab.test"])
        self.assertEqual(list(lines[0]), ["ts_utc", "src_ip", "qname", "qtype", "rcode", "lab_zone"])
        self.assertRegex(lines[0]["ts_utc"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")

    def test_stops_when_the_log_cannot_be_written(self):
        self.addCleanup(self.server._log.close)
        with mock.patch.object(self.server, "_log", mock.Mock(write=mock.Mock(side_effect=OSError("disk full")))):
            with self.assertRaises(OSError):
                ask("127.0.0.1", "x.exfil-lab.test", self.server.port, timeout=1)
            self.thread.join(5)
        self.assertIsNotNone(self.failure)

    def test_port_in_use(self):
        with self.assertRaisesRegex(ConfigError, "cannot use"):
            LabDns(Settings("127.0.0.1", self.server.port, ("a.test",), "127.0.0.1", "nxdomain", 60, self.server.log_path.parent))


class TestNoForwarding(unittest.TestCase):
    def test_server_code_only_answers(self):
        """The server class has one way to send, to the client. Only ask(), which it never calls, connects."""
        text = Path(dns_server.__file__).read_text(encoding="utf-8")
        server = text[text.index("class LabDns"):text.index("def ask(")]
        self.assertEqual(re.findall(r"\.(?:send\w*|connect\w*)\(.*", server), [".sendto(reply, client)"])
        self.assertNotRegex(server + text[text.index("def main("):], r"getaddrinfo|gethostby|\bask\(|create_connection")


if __name__ == "__main__":
    unittest.main()
