"""DNS server of the isolated lab (O-2). Runs on Kali, UDP only.

    python -m lab.dns_server --bind-ip 192.168.56.10

It answers the lab's own .test zones from its settings and refuses to know anything else.
IT NEVER FORWARDS: the only packets it sends are answers to the address that asked, and there
is no code here that could ask another server.

Every query is written to a JSONL file before it is answered, as a reference for counting the
events an agent lost (X6). The detection never reads that file.
"""

from __future__ import annotations

import argparse
import contextlib
import ipaddress
import json
import os
import secrets
import socket
import struct
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TextIO

import jsonschema
import yaml

from common.schema import format_utc
from server.config import ROOT, ConfigError, check_bind_ip

NOERROR, FORMERR, NXDOMAIN, NOTIMP, REFUSED = 0, 1, 3, 4, 5
RCODES = {NOERROR: "NOERROR", FORMERR: "FORMERR", NXDOMAIN: "NXDOMAIN", NOTIMP: "NOTIMP", REFUSED: "REFUSED"}
QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 10: "NULL", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV",
          64: "SVCB", 65: "HTTPS", 255: "ANY"}
A, IN = 1, 1

_SETTINGS = {
    "bind_ip": {"type": "string"},
    "port": {"type": "integer", "minimum": 1, "maximum": 65535},
    "zones": {"type": "array", "minItems": 1, "uniqueItems": True,
              "items": {"type": "string", "pattern": r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+test$"}},
    "answer_ip": {"type": "string"},
    "other_names": {"enum": ["nxdomain", "answer_ip"]},
    "ttl_s": {"type": "integer", "minimum": 0, "maximum": 86400},
    "log_dir": {"type": "string", "minLength": 1},
}
_SCHEMA = {"type": "object", "properties": _SETTINGS, "required": list(_SETTINGS), "additionalProperties": False}


@dataclass(frozen=True)
class Settings:
    bind_ip: str
    port: int
    zones: tuple[str, ...]
    answer_ip: str
    other_names: str
    ttl_s: int
    log_dir: Path


def load_settings(path: Path, bind_ip: str | None = None, root: Path = ROOT) -> Settings:
    """`bind_ip` replaces both addresses of the file: the lab server answers with its own address."""
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        raise ConfigError(f"{path} is missing, unreadable or not valid YAML") from None
    if bind_ip is not None and isinstance(raw, dict):
        raw = {**raw, "bind_ip": bind_ip, "answer_ip": bind_ip}
    problem = jsonschema.exceptions.best_match(jsonschema.Draft202012Validator(_SCHEMA).iter_errors(raw))
    if problem:
        where = ".".join(str(p) for p in problem.absolute_path) or "top level"
        raise ConfigError(f"{where}: fails the '{problem.validator}' check")
    check_bind_ip(raw["bind_ip"])
    for name in ("bind_ip", "answer_ip"):
        try:
            private = ipaddress.IPv4Address(raw[name]).is_private
        except ValueError:
            private = False
        if not private:
            raise ConfigError(f"{name}: must be a private IPv4 address")
    return Settings(raw["bind_ip"], raw["port"], tuple(raw["zones"]), raw["answer_ip"], raw["other_names"],
                    raw["ttl_s"], root / raw["log_dir"])


class BadQuery(ValueError):
    pass


def read_question(packet: bytes) -> tuple[str, int, int, int]:
    """(name, type, class, where the question ends). The name is as asked, unusual bytes as \\DDD."""
    labels, at = [], 12
    while True:
        if at >= len(packet):
            raise BadQuery
        size = packet[at]
        if size == 0:
            break
        # 64 and more would be a pointer to elsewhere in the packet, which a question does not need.
        if size > 63 or at + 1 + size > len(packet) or at + 1 + size - 12 > 254:
            raise BadQuery
        labels.append("".join(chr(b) if 33 <= b <= 126 and b not in b".\\" else f"\\{b:03d}" for b in packet[at + 1:at + 1 + size]))
        at += 1 + size
    if at + 5 > len(packet):
        raise BadQuery
    kind, group = struct.unpack_from("!HH", packet, at + 1)
    return ".".join(labels) or ".", kind, group, at + 5


def answer(packet: bytes, settings: Settings) -> tuple[bytes | None, dict[str, Any] | None]:
    """(reply, log entry). Both None for what is not a query, so that two servers cannot loop."""
    if len(packet) < 12:
        return None, None
    number, flags, questions = struct.unpack_from("!HHH", packet)
    if flags & 0x8000:
        return None, None
    name, kind, end, records, ours = None, None, 12, b"", False
    try:
        if flags & 0x7800:
            code = NOTIMP
        elif questions != 1:
            code = FORMERR
        else:
            name, kind, group, end = read_question(packet)
            lower = name.lower()
            ours = any(lower == zone or lower.endswith("." + zone) for zone in settings.zones)
            if group != IN:
                code = REFUSED
            elif ours or settings.other_names == "answer_ip":
                code = NOERROR
                if kind == A:
                    records = struct.pack("!HHHIH", 0xC00C, A, IN, settings.ttl_s, 4) + socket.inet_aton(settings.answer_ip)
            else:
                code = NXDOMAIN
    except BadQuery:
        code = FORMERR
    # Reply, the client's opcode and "recursion desired" bits, authoritative for our zones, and "recursion
    # available": a Windows client expects that of its DNS server. It means only that this is the end of the line.
    head = 0x8000 | flags & 0x7900 | (0x0400 if ours else 0) | 0x0080 | code
    reply = struct.pack("!HHHHHH", number, head, 1 if end > 12 else 0, 1 if records else 0, 0, 0) + packet[12:end] + records
    return reply, {"qname": name, "qtype": None if kind is None else QTYPES.get(kind, f"TYPE{kind}"),
                   "rcode": RCODES[code], "lab_zone": ours}


class LabDns:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.queries = 0
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        with contextlib.suppress(OSError):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)  # a burst must not be lost
        try:
            self.socket.bind((settings.bind_ip, settings.port))
        except OSError as e:
            self.socket.close()
            raise ConfigError(f"cannot use {settings.bind_ip} port {settings.port}: {e.strerror}. See lab/README.md") from None
        self.port = self.socket.getsockname()[1]
        self.socket.settimeout(0.5)
        settings.log_dir.mkdir(parents=True, exist_ok=True)
        started = datetime.now(timezone.utc)
        self.log_path = settings.log_dir / f"dns_{started:%Y%m%dT%H%M%S}_{secrets.token_hex(2)}.jsonl"
        self._log: TextIO = open(self.log_path, "x", encoding="utf-8", newline="\n")
        self.stopping = False

    def run(self) -> None:
        """Until `stopping`. An error while writing the log ends it: a silent gap would spoil the event-loss count."""
        try:
            while not self.stopping:
                try:
                    packet, client = self.socket.recvfrom(4096)
                except TimeoutError:
                    continue
                except ConnectionResetError:  # Windows: an earlier client is gone
                    continue
                reply, entry = answer(packet, self.settings)
                if reply is None:
                    continue
                self._log.write(json.dumps({"ts_utc": format_utc(datetime.now(timezone.utc)), "src_ip": client[0], **entry}) + "\n")
                self._log.flush()
                self.queries += 1
                with contextlib.suppress(OSError):  # the client is gone; its query is counted
                    self.socket.sendto(reply, client)
        finally:
            self.socket.close()
            self._log.close()


def ask(server: str, name: str, port: int = 53, kind: int = A, timeout: float = 2) -> tuple[str, list[str]]:
    """(rcode, IPv4 addresses) from exactly this server. For the isolation check and the tests; the server never calls it."""
    number = secrets.randbelow(65536)
    labels = b"".join(bytes([len(x)]) + x.encode("ascii") for x in name.split("."))
    query = struct.pack("!HHHHHH", number, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack("!HH", kind, IN)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.connect((server, port))
        s.send(query)
        reply = s.recv(4096)
    if len(reply) < len(query) or reply[:2] != query[:2] or reply[12:len(query)] != query[12:]:
        raise OSError("the answer does not belong to the question")
    code, count, at, found = reply[3] & 15, struct.unpack_from("!H", reply, 6)[0], len(query), []
    for _ in range(count):
        # Enough for this server's answers, whose names are always a pointer. Others are skipped as "unknown".
        if at + 12 > len(reply) or reply[at] < 192:
            break
        what, _, _, size = struct.unpack_from("!HHIH", reply, at + 2)
        if what == A and size == 4:
            found.append(socket.inet_ntoa(reply[at + 12:at + 16]))
        at += 12 + size
    return RCODES.get(code, f"RCODE{code}"), found


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m lab.dns_server", description="DNS server of the isolated lab")
    parser.add_argument("--config", type=Path, default=ROOT / "configs" / "lab_dns.yaml")
    parser.add_argument("--bind-ip", help="this machine's lab address; replaces bind_ip and answer_ip of the file")
    args = parser.parse_args(arguments)
    try:
        if os.name == "posix" and os.geteuid() == 0:
            raise ConfigError("do not run this as root: see 'port 53' in lab/README.md")
        server = LabDns(load_settings(args.config, args.bind_ip))
    except (ConfigError, OSError) as e:
        print(f"DNS server not started: {e}", file=sys.stderr)
        return 2
    s = server.settings
    print(f"Lab DNS on {s.bind_ip}:{server.port} for {', '.join(s.zones)}; other names: {s.other_names}\n"
          f"Log: {server.log_path}\nCtrl+C to stop", flush=True)
    try:
        server.run()
    except KeyboardInterrupt:
        pass
    except OSError as e:
        print(f"STOPPED after {server.queries} queries: {e}", file=sys.stderr)
        return 1
    print(f"Stopped after {server.queries} queries")
    return 0


if __name__ == "__main__":
    sys.exit(main())
