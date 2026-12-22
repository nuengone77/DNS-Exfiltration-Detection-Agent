"""Minimal stdlib PCAP / PCAPNG reader that yields DNS queries (stage DM-2).

Decided 2026-12-07 (plan_latest section 21): no new dependency, a stdlib `struct`
parser in ml/. Input files are untrusted data: every length is bounds-checked,
bad or truncated packets are skipped and counted, the reader never raises on
packet content.

Supported:
- containers: classic pcap (LE/BE, micro- and nanosecond magic) and pcapng
  (SHB, IDB with if_tsresol / if_tsoffset, EPB, SPB, obsolete PB);
- link types: 1 Ethernet (with 802.1Q / 802.1ad / QinQ VLAN tags), 113 Linux SLL,
  276 Linux SLL2, 0 BSD loopback, 12/101/228/229 raw IP;
- network: IPv4 and IPv6 (hop-by-hop, routing, destination-options and fragment
  extension headers); non-first IP fragments are skipped and counted;
- transport: UDP with source or destination port 53 only. TCP/53 is counted and
  skipped (DM-1: 1,076 packets in the whole dataset, not reassembled).

Output: one `DnsQuery` per DNS message with QR = 0 and at least one question. Only
the FIRST question is used (DM-1: every message in the dataset has qdcount = 1).
The QNAME is returned as raw label bytes joined with b"."; decoding (latin-1) and
normalization happen in ml/datasets.py through common/domain.py.

qtype and src_ip are returned for counting / metadata only. They are forbidden
model inputs (contract 7.2) and ml/datasets.py drops qtype from its output table.
"""

from __future__ import annotations

import ipaddress
import struct
from collections import Counter
from typing import Iterator, NamedTuple

__all__ = ["DnsQuery", "iter_frames", "iter_dns_queries", "parse_dns_question", "DnsParseError"]

_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 10**6),
    b"\xa1\xb2\xc3\xd4": (">", 10**6),
    b"\x4d\x3c\xb2\xa1": ("<", 10**9),
    b"\xa1\xb2\x3c\x4d": (">", 10**9),
}
_PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"

_ETH_VLAN_TYPES = (0x8100, 0x88A8, 0x9100)
_ETH_IPV4 = 0x0800
_ETH_IPV6 = 0x86DD
_IPV6_EXT_HEADERS = (0, 43, 60)  # hop-by-hop, routing, destination options
_IPV6_FRAGMENT = 44

_MAX_POINTER_HOPS = 32


class DnsParseError(ValueError):
    """Raised by parse_dns_question on a malformed DNS message."""


class DnsQuery(NamedTuple):
    qname: bytes          # raw first-question QNAME, labels joined with b"."
    ts_ns: int | None     # capture timestamp, ns since Unix epoch (UTC); None if the block has none
    src_ip: str           # metadata only, never a feature
    qtype: int            # metadata only, never a feature; dropped by ml/datasets.py
    label_has_dot: bool   # a label itself contained the byte 0x2e (ambiguous after joining)


# --------------------------------------------------------------------------- frames


def iter_frames(buf: bytes, stats: Counter) -> Iterator[tuple[int, int | None, bytes]]:
    """Yield (linktype, ts_ns or None, frame_bytes) for every packet record in `buf`.

    A truncated or malformed container stops iteration and is counted in `stats`.
    """
    magic = bytes(buf[:4])
    if magic in _PCAP_MAGICS:
        yield from _iter_pcap(buf, stats)
    elif magic == _PCAPNG_SHB:
        yield from _iter_pcapng(buf, stats)
    else:
        stats["file_unknown_format"] += 1


def _iter_pcap(buf: bytes, stats: Counter) -> Iterator[tuple[int, int | None, bytes]]:
    endian, units = _PCAP_MAGICS[bytes(buf[:4])]
    if len(buf) < 24:
        stats["file_truncated_header"] += 1
        return
    linktype = struct.unpack(endian + "I", buf[20:24])[0] & 0x0FFFFFFF
    rec = struct.Struct(endian + "IIII")
    off = 24
    n = len(buf)
    while off < n:
        if off + 16 > n:
            stats["file_truncated_record"] += 1
            return
        sec, frac, incl, _orig = rec.unpack_from(buf, off)
        off += 16
        if off + incl > n:
            stats["file_truncated_record"] += 1
            return
        ts_ns = sec * 10**9 + frac * (10**9 // units)
        yield linktype, ts_ns, buf[off:off + incl]
        off += incl


def _iter_pcapng(buf: bytes, stats: Counter) -> Iterator[tuple[int, int | None, bytes]]:
    off = 0
    n = len(buf)
    endian = "<"
    ifaces: list[tuple[int, int, int]] = []  # (linktype, ticks per second, offset seconds)
    while off < n:
        if off + 12 > n:
            stats["file_truncated_record"] += 1
            return
        if bytes(buf[off:off + 4]) == _PCAPNG_SHB:
            bom = bytes(buf[off + 8:off + 12])
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                stats["file_bad_pcapng_bom"] += 1
                return
            ifaces = []  # interface ids are per section
        btype, blen = struct.unpack_from(endian + "II", buf, off)
        if blen < 12 or blen % 4 or off + blen > n:
            stats["file_truncated_record"] += 1
            return
        body = buf[off + 8:off + blen - 4]
        off += blen
        try:
            if btype == 1:  # Interface Description Block
                ifaces.append(_parse_idb(body, endian))
            elif btype == 6 or btype == 2:  # Enhanced / obsolete Packet Block
                if btype == 6:
                    iid, th, tl, cap, _orig = struct.unpack_from(endian + "IIIII", body, 0)
                else:
                    iid, _drops, th, tl, cap, _orig = struct.unpack_from(endian + "HHIIII", body, 0)
                if iid >= len(ifaces):
                    stats["pkt_bad_interface_id"] += 1
                    continue
                if 20 + cap > len(body):
                    stats["pkt_truncated_block"] += 1
                    continue
                lt, tps, tsoff = ifaces[iid]
                ticks = (th << 32) | tl
                ts_ns = (ticks * 10**9) // tps + tsoff * 10**9
                yield lt, ts_ns, body[20:20 + cap]
            elif btype == 3:  # Simple Packet Block: no timestamp, interface 0
                if not ifaces:
                    stats["pkt_bad_interface_id"] += 1
                    continue
                stats["pkt_no_timestamp"] += 1
                yield ifaces[0][0], None, body[4:]
            # other block types (NRB, ISB, DSB, custom) carry no packets: ignored
        except struct.error:
            stats["pkt_truncated_block"] += 1


def _parse_idb(body: bytes, endian: str) -> tuple[int, int, int]:
    linktype = struct.unpack_from(endian + "H", body, 0)[0]
    tps = 10**6
    tsoff = 0
    o = 8
    while o + 4 <= len(body):
        code, ln = struct.unpack_from(endian + "HH", body, o)
        if code == 0:
            break
        val = body[o + 4:o + 4 + ln]
        if code == 9 and len(val) >= 1:  # if_tsresol
            r = val[0]
            tps = 2 ** (r & 0x7F) if r & 0x80 else 10 ** r
        elif code == 14 and len(val) >= 8:  # if_tsoffset (seconds)
            tsoff = struct.unpack_from(endian + "q", val, 0)[0]
        o += 4 + ((ln + 3) & ~3)
    return linktype, max(tps, 1), tsoff


# --------------------------------------------------------------------------- L2 / L3 / L4


def _link_to_ip(frame: bytes, linktype: int, stats: Counter) -> tuple[int, int] | None:
    """Return (ethertype, offset of the IP header) or None (counted)."""
    if linktype == 1:  # Ethernet
        if len(frame) < 14:
            stats["pkt_truncated_l2"] += 1
            return None
        et = (frame[12] << 8) | frame[13]
        off = 14
        while et in _ETH_VLAN_TYPES:
            if len(frame) < off + 4:
                stats["pkt_truncated_l2"] += 1
                return None
            et = (frame[off + 2] << 8) | frame[off + 3]
            off += 4
        return et, off
    if linktype == 113:  # Linux cooked capture v1
        if len(frame) < 16:
            stats["pkt_truncated_l2"] += 1
            return None
        et = (frame[14] << 8) | frame[15]
        off = 16
        while et in _ETH_VLAN_TYPES:
            if len(frame) < off + 4:
                stats["pkt_truncated_l2"] += 1
                return None
            et = (frame[off + 2] << 8) | frame[off + 3]
            off += 4
        return et, off
    if linktype == 276:  # Linux cooked capture v2
        if len(frame) < 20:
            stats["pkt_truncated_l2"] += 1
            return None
        return (frame[0] << 8) | frame[1], 20
    if linktype in (12, 101, 228, 229):  # raw IP
        if not frame:
            stats["pkt_truncated_l2"] += 1
            return None
        v = frame[0] >> 4
        return (_ETH_IPV4 if v == 4 else _ETH_IPV6 if v == 6 else -1), 0
    if linktype == 0:  # BSD loopback (host byte order family)
        if len(frame) < 4:
            stats["pkt_truncated_l2"] += 1
            return None
        fam = struct.unpack_from("<I", frame, 0)[0]
        if fam > 0xFFFF:
            fam = struct.unpack_from(">I", frame, 0)[0]
        return (_ETH_IPV4 if fam == 2 else _ETH_IPV6 if fam in (10, 24, 28, 30) else -1), 4
    stats[f"pkt_unsupported_linktype_{linktype}"] += 1
    return None


def _ip_to_udp53(frame: bytes, et: int, off: int, stats: Counter) -> tuple[str, bytes] | None:
    """Return (src_ip, dns_payload) for a UDP/53 packet, else None (counted)."""
    if et == _ETH_IPV4:
        if len(frame) < off + 20 or frame[off] >> 4 != 4:
            stats["pkt_truncated_l3"] += 1
            return None
        ihl = (frame[off] & 0x0F) * 4
        total = (frame[off + 2] << 8) | frame[off + 3]
        if ihl < 20 or total < ihl or len(frame) < off + ihl:
            stats["pkt_truncated_l3"] += 1
            return None
        flags_frag = (frame[off + 6] << 8) | frame[off + 7]
        if flags_frag & 0x1FFF:
            stats["pkt_ip_fragment_nonfirst"] += 1
            return None
        if flags_frag & 0x2000:
            stats["pkt_ip_fragment_first"] += 1  # parsed anyway; DNS parse fails if incomplete
        proto = frame[off + 9]
        src = "%d.%d.%d.%d" % tuple(frame[off + 12:off + 16])
        l4 = frame[off + ihl:min(off + total, len(frame))]
    elif et == _ETH_IPV6:
        if len(frame) < off + 40 or frame[off] >> 4 != 6:
            stats["pkt_truncated_l3"] += 1
            return None
        plen = (frame[off + 4] << 8) | frame[off + 5]
        nh = frame[off + 6]
        src = ipaddress.IPv6Address(bytes(frame[off + 8:off + 24])).compressed
        end = min(off + 40 + plen, len(frame)) if plen else len(frame)
        p = off + 40
        while nh in _IPV6_EXT_HEADERS or nh == _IPV6_FRAGMENT:
            if p + 8 > end:
                stats["pkt_truncated_l3"] += 1
                return None
            if nh == _IPV6_FRAGMENT:
                if ((frame[p + 2] << 8) | frame[p + 3]) >> 3:
                    stats["pkt_ip_fragment_nonfirst"] += 1
                    return None
                stats["pkt_ip_fragment_first"] += 1
                nh, p = frame[p], p + 8
            else:
                nh, p = frame[p], p + (frame[p + 1] + 1) * 8
        proto = nh
        l4 = frame[p:end]
    else:
        stats["pkt_not_ip"] += 1
        return None

    if proto == 6:
        if len(l4) >= 4:
            sp = (l4[0] << 8) | l4[1]
            dp = (l4[2] << 8) | l4[3]
            if sp == 53 or dp == 53:
                stats["pkt_tcp53_skipped"] += 1
                return None
        stats["pkt_not_udp"] += 1
        return None
    if proto != 17:
        stats["pkt_not_udp"] += 1
        return None
    if len(l4) < 8:
        stats["pkt_truncated_l4"] += 1
        return None
    sp = (l4[0] << 8) | l4[1]
    dp = (l4[2] << 8) | l4[3]
    if sp != 53 and dp != 53:
        stats["pkt_udp_not_port53"] += 1
        return None
    ulen = (l4[4] << 8) | l4[5]
    payload = l4[8:ulen] if 8 <= ulen <= len(l4) else l4[8:]
    return src, payload


# --------------------------------------------------------------------------- DNS


def parse_dns_question(msg: bytes) -> tuple[int, int, bytes, int, bool] | None:
    """Parse the DNS header and first question.

    Returns (qr, qdcount, qname_bytes, qtype, label_has_dot), or None when qdcount = 0.
    Raises DnsParseError on a malformed message.
    """
    if len(msg) < 12:
        raise DnsParseError("short header")
    flags = (msg[2] << 8) | msg[3]
    qr = flags >> 15
    qdcount = (msg[4] << 8) | msg[5]
    if qdcount == 0:
        return None
    labels: list[bytes] = []
    off = 12
    end_off = None
    hops = 0
    n = len(msg)
    while True:
        if off >= n:
            raise DnsParseError("name overrun")
        ln = msg[off]
        if ln == 0:
            off += 1
            break
        kind = ln & 0xC0
        if kind == 0xC0:
            if off + 1 >= n:
                raise DnsParseError("pointer overrun")
            if end_off is None:
                end_off = off + 2
            off = ((ln & 0x3F) << 8) | msg[off + 1]
            hops += 1
            if hops > _MAX_POINTER_HOPS:
                raise DnsParseError("pointer loop")
            continue
        if kind:
            raise DnsParseError("reserved label type")
        off += 1
        if off + ln > n:
            raise DnsParseError("label overrun")
        labels.append(bytes(msg[off:off + ln]))
        off += ln
    if end_off is not None:
        off = end_off
    if off + 4 > n:
        raise DnsParseError("short question")
    qtype = (msg[off] << 8) | msg[off + 1]
    has_dot = any(b"." in lab for lab in labels)
    return qr, qdcount, b".".join(labels), qtype, has_dot


def iter_dns_queries(buf: bytes, stats: Counter | None = None) -> Iterator[DnsQuery]:
    """Yield the DNS queries (QR = 0) found in a pcap/pcapng byte buffer.

    `stats` (a Counter) receives counts of packets, queries, responses and every
    skip reason. Packet-level problems never raise.
    """
    if stats is None:
        stats = Counter()
    for linktype, ts_ns, frame in iter_frames(buf, stats):
        stats["packets"] += 1
        try:
            l2 = _link_to_ip(frame, linktype, stats)
            if l2 is None:
                continue
            l3 = _ip_to_udp53(frame, l2[0], l2[1], stats)
            if l3 is None:
                continue
            src, payload = l3
            try:
                q = parse_dns_question(payload)
            except DnsParseError:
                stats["dns_parse_error"] += 1
                continue
            if q is None:
                stats["dns_no_question"] += 1
                continue
            qr, qdcount, qname, qtype, has_dot = q
            if qr:
                stats["dns_responses"] += 1
                continue
            stats["dns_queries"] += 1
            if qdcount > 1:
                stats["dns_query_qdcount_gt1_first_used"] += 1
            if has_dot:
                stats["dns_query_label_has_dot"] += 1
            yield DnsQuery(qname, ts_ns, src, qtype, has_dot)
        except (IndexError, struct.error, ValueError):
            stats["pkt_malformed_other"] += 1
