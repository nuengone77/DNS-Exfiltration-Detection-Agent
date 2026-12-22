"""Tests for ml/pcap_reader.py on tiny synthetic captures built here (no real dataset files).

Run: .venv/Scripts/python -m unittest tests.test_ml_pcap_reader -v
The fixture builders below are also imported by tests/test_ml_datasets.py.
"""
import struct
import unittest
from collections import Counter

from ml.pcap_reader import DnsQuery, iter_dns_queries, parse_dns_question

T0 = 1_693_756_800  # 2023-09-03T16:00:00Z, arbitrary


# --------------------------------------------------------------------------- builders


def dns_msg(name, qtype=1, qr=0, txid=0x1234, qdcount=1):
    """DNS message with one question. `name` is str or bytes; labels split on b'.'."""
    if isinstance(name, str):
        name = name.encode("latin-1")
    q = b"".join(bytes([len(lab)]) + lab for lab in name.split(b".") if lab) + b"\x00"
    flags = 0x8180 if qr else 0x0100
    hdr = struct.pack("!HHHHHH", txid, flags, qdcount, 1 if qr else 0, 0, 0)
    body = q + struct.pack("!HH", qtype, 1)
    if qr:  # one A answer using a compression pointer to the question name
        body += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + b"\x01\x02\x03\x04"
    return hdr + body


def udp(payload, sport=50000, dport=53):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def ipv4(l4, src="192.0.2.10", dst="192.0.2.53", proto=17, frag=0):
    tot = 20 + len(l4)
    s = bytes(int(x) for x in src.split("."))
    d = bytes(int(x) for x in dst.split("."))
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, tot, 1, frag, 64, proto, 0, s, d) + l4


def ipv6(l4, src=b"\x20\x01\x0d\xb8" + b"\x00" * 11 + b"\x01", dst=b"\x20\x01\x0d\xb8" + b"\x00" * 11 + b"\x35",
         nh=17):
    return struct.pack("!IHBB", 0x60000000, len(l4), nh, 64) + src + dst + l4


def eth(ip, ethertype=0x0800, vlans=()):
    hdr = b"\x00\x11\x22\x33\x44\x55" + b"\x66\x77\x88\x99\xaa\xbb"
    for tpid, vid in vlans:
        hdr += struct.pack("!HH", tpid, vid)
    return hdr + struct.pack("!H", ethertype) + ip


def sll(ip, ethertype=0x0800):
    return struct.pack("!HHH8sH", 0, 1, 6, b"\x00\x11\x22\x33\x44\x55\x00\x00", ethertype) + ip


def query_frame(name, src="192.0.2.10", qtype=1, qr=0, link="eth"):
    m = dns_msg(name, qtype=qtype, qr=qr)
    l4 = udp(m, 50000, 53) if not qr else udp(m, 53, 50000)
    ip = ipv4(l4, src=src if not qr else "192.0.2.53", dst="192.0.2.53" if not qr else src)
    return sll(ip) if link == "sll" else eth(ip)


def pcap_bytes(frames, linktype=1, t0=T0, big_endian=False, nano=False):
    """frames: list of bytes, or (bytes, ts_sec, ts_frac) tuples."""
    e = ">" if big_endian else "<"
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    out = [struct.pack(e + "IHHiIII", magic, 2, 4, 0, 0, 65535, linktype)]
    for i, f in enumerate(frames):
        data, sec, frac = f if isinstance(f, tuple) else (f, t0 + i, 0)
        out.append(struct.pack(e + "IIII", sec, frac, len(data), len(data)) + data)
    return b"".join(out)


def _pad4(b):
    return b + b"\x00" * (-len(b) % 4)


def _block(btype, body):
    body = _pad4(body)
    n = 12 + len(body)
    return struct.pack("<II", btype, n) + body + struct.pack("<I", n)


def pcapng_bytes(frames, linktype=1, t0=T0, tsresol=None):
    """Little-endian pcapng, one interface. Default resolution: microseconds."""
    shb = _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    opts = b""
    div = 10**6
    if tsresol is not None:
        opts = struct.pack("<HHB", 9, 1, tsresol) + b"\x00\x00\x00" + struct.pack("<HH", 0, 0)
        div = 10**tsresol
    idb = _block(1, struct.pack("<HHI", linktype, 0, 65535) + opts)
    out = [shb, idb]
    for i, f in enumerate(frames):
        data = f
        ticks = (t0 + i) * div
        body = struct.pack("<IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF, len(data), len(data)) + data
        out.append(_block(6, body))
    return b"".join(out)


def queries(buf):
    stats = Counter()
    return list(iter_dns_queries(buf, stats)), stats


# --------------------------------------------------------------------------- tests


class TestPcapReader(unittest.TestCase):
    def test_query_vs_response_pcap(self):
        buf = pcap_bytes([query_frame("a1b2.www.ggy666.tk"),
                          query_frame("a1b2.www.ggy666.tk", qr=1),
                          query_frame("Abc.Example.COM", qtype=16)])
        qs, st = queries(buf)
        self.assertEqual([q.qname for q in qs], [b"a1b2.www.ggy666.tk", b"Abc.Example.COM"])  # raw, case kept
        self.assertEqual(st["dns_queries"], 2)
        self.assertEqual(st["dns_responses"], 1)
        self.assertEqual(st["packets"], 3)
        self.assertEqual(qs[0].src_ip, "192.0.2.10")
        self.assertEqual(qs[1].qtype, 16)
        self.assertEqual(qs[0].ts_ns, T0 * 10**9)
        self.assertEqual(qs[1].ts_ns, (T0 + 2) * 10**9)
        self.assertIsInstance(qs[0], DnsQuery)

    def test_pcapng_ethernet_vlan_and_timestamp(self):
        m = udp(dns_msg("x.example.org"))
        frames = [eth(ipv4(m), vlans=[(0x8100, 10)]),
                  eth(ipv4(m), vlans=[(0x88A8, 20), (0x8100, 30)]),  # QinQ
                  eth(ipv4(m))]
        qs, st = queries(pcapng_bytes(frames))
        self.assertEqual(len(qs), 3, st)
        self.assertTrue(all(q.qname == b"x.example.org" for q in qs))
        self.assertEqual(qs[2].ts_ns, (T0 + 2) * 10**9)

    def test_pcapng_nanosecond_resolution(self):
        qs, _ = queries(pcapng_bytes([query_frame("a.b.example.com")], tsresol=9))
        self.assertEqual(qs[0].ts_ns, T0 * 10**9)

    def test_pcap_big_endian_and_nano(self):
        f = query_frame("q.example.net")
        qs, _ = queries(pcap_bytes([(f, T0, 123_456_789)], big_endian=True, nano=True))
        self.assertEqual(qs[0].ts_ns, T0 * 10**9 + 123_456_789)
        qs, _ = queries(pcap_bytes([(f, T0, 123_456)]))
        self.assertEqual(qs[0].ts_ns, T0 * 10**9 + 123_456_000)

    def test_linux_sll(self):
        qs, st = queries(pcap_bytes([query_frame("p.www.ggy666.tk", src="172.16.1.15", link="sll")], linktype=113))
        self.assertEqual(len(qs), 1, st)
        self.assertEqual(qs[0].src_ip, "172.16.1.15")

    def test_ipv6(self):
        frame = eth(ipv6(udp(dns_msg("v6.example.com", qtype=28))), ethertype=0x86DD)
        qs, st = queries(pcapng_bytes([frame]))
        self.assertEqual(len(qs), 1, st)
        self.assertEqual(qs[0].src_ip, "2001:db8::1")
        self.assertEqual(qs[0].qtype, 28)

    def test_ipv6_hop_by_hop_extension(self):
        hbh = bytes([17, 0]) + b"\x00" * 6  # next header UDP, length 0 => 8 bytes
        frame = eth(ipv6(hbh + udp(dns_msg("ext.example.com")), nh=0), ethertype=0x86DD)
        qs, st = queries(pcap_bytes([frame]))
        self.assertEqual([q.qname for q in qs], [b"ext.example.com"], st)

    def test_truncated_and_garbled_packets_are_skipped_and_counted(self):
        good = query_frame("ok.example.com")
        bad_dns = eth(ipv4(udp(dns_msg("cut.example.com")[:20])))           # DNS cut inside the name
        short_eth = good[:10]                                                # shorter than Ethernet header
        short_ip = eth(b"\x45\x00")                                          # IPv4 header cut
        loop = eth(ipv4(udp(struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c")))  # pointer to itself
        bad_label = eth(ipv4(udp(struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x80abc")))
        nonfrag = eth(ipv4(udp(dns_msg("frag.example.com")), frag=0x0010))  # non-first fragment
        tcp53 = eth(ipv4(struct.pack("!HH", 50000, 53) + b"\x00" * 16, proto=6))
        not53 = eth(ipv4(udp(dns_msg("x.example.com"), 1111, 2222)))
        arp = eth(b"\x00" * 28, ethertype=0x0806)
        frames = [bad_dns, short_eth, short_ip, loop, bad_label, nonfrag, tcp53, not53, arp, good]
        buf = pcap_bytes(frames)
        buf += struct.pack("<IIII", T0, 0, 500, 500) + b"\x00" * 10   # last record truncated (file cut)
        qs, st = queries(buf)
        self.assertEqual([q.qname for q in qs], [b"ok.example.com"])
        self.assertEqual(st["dns_parse_error"], 3)
        self.assertEqual(st["pkt_truncated_l2"], 1)
        self.assertEqual(st["pkt_truncated_l3"], 1)
        self.assertEqual(st["pkt_ip_fragment_nonfirst"], 1)
        self.assertEqual(st["pkt_tcp53_skipped"], 1)
        self.assertEqual(st["pkt_udp_not_port53"], 1)
        self.assertEqual(st["pkt_not_ip"], 1)
        self.assertEqual(st["file_truncated_record"], 1)

    def test_truncated_pcapng_block_and_garbage_file(self):
        buf = pcapng_bytes([query_frame("a.example.com"), query_frame("b.example.com")])
        qs, st = queries(buf[:-10])
        self.assertEqual([q.qname for q in qs], [b"a.example.com"])
        self.assertEqual(st["file_truncated_record"], 1)
        qs, st = queries(b"not a capture file at all")
        self.assertEqual(qs, [])
        self.assertEqual(st["file_unknown_format"], 1)
        qs, st = queries(b"")
        self.assertEqual(qs, [])

    def test_non_ascii_bytes_kept_raw(self):
        name = b"ab\xe9\x01z.www.ggy666.tk"
        qs, _ = queries(pcap_bytes([query_frame(name)]))
        self.assertEqual(qs[0].qname, name)
        self.assertEqual(qs[0].qname.decode("latin-1"), "abé\x01z.www.ggy666.tk")

    def test_compression_pointer_in_question(self):
        # question name = label "abc" + pointer to "example.com" stored after qtype/qclass
        hdr = struct.pack("!HHHHHH", 7, 0x0100, 1, 0, 0, 0)
        rest = struct.pack("!HH", 1, 1)
        ptr = len(hdr) + 4 + 2 + len(rest)  # offset of the target name
        target = b"\x07example\x03com\x00"
        msg = hdr + b"\x03abc" + bytes([0xC0 | (ptr >> 8), ptr & 0xFF]) + rest + target
        self.assertEqual(parse_dns_question(msg)[2], b"abc.example.com")


if __name__ == "__main__":
    unittest.main()
