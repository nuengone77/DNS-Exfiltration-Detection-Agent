"""Offline DNS exfiltration traffic *name* generator for the lab (stage G-1).

Purpose
-------
Generate DNS query NAMES that plausibly look like data-carrying tunnel traffic,
from SEEDED DUMMY data only, for training/evaluating the project's detector.
DM-5 showed the model leans on label *length*; tools with short/medium labels
(tcp-over-dns, ozymandns, DNS-shell) were missed. This generator deliberately
covers a spread of label-length and name-layout profiles the public training
data lacks. It is NOT designed to evade any detector and does NOT copy any real
tool's exact wire format: it only produces plausible encodings, documented as
coverage.

Scope of THIS stage (G-1): OFFLINE ONLY.
* Writes query names to a file (JSONL). Sends nothing. No sockets, no dnspython.
* A `Sender` protocol is defined so a later stage can add real lab sending, but
  no network sender is implemented here, and the CLI exposes offline mode only.

Hard rules honoured here
------------------------
* Payload is dummy bytes from a seeded RNG only. Never reads files, clipboard,
  environment, system info, keyboard, or screen.
* Zones must end with ``.test``; anything else is refused loudly.
* DNS limits enforced: each label 1..63 chars of [a-z0-9-] (no leading/trailing
  '-'), whole name <= 253 chars. Invalid names raise, never emitted.
* No obfuscation / evasion / persistence / anti-analysis.
* Rate classes are NOT set here (offline). They are left as TODO; the students
  must give the numbers before any sending stage.

Run ``python -m sim.exfil_sim --help`` for the CLI.
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import hashlib
import json
import random
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Iterator, Protocol, runtime_checkable

GENERATOR_VERSION = "G-1.0"

# --- DNS limits (RFC 1035) -------------------------------------------------
MAX_LABEL_LEN = 63
MAX_NAME_LEN = 253  # presentation length without the trailing root dot
LABEL_ALPHABET = set("abcdefghijklmnopqrstuvwxyz0123456789-")


class ZoneError(ValueError):
    """Raised when a zone is not an allowed ``.test`` lab zone."""


class DNSNameError(ValueError):
    """Raised when a generated name/label would violate DNS limits."""


# ===========================================================================
# 1. Zone validation
# ===========================================================================
def validate_zone(zone: str) -> str:
    """Return the normalized zone or raise ZoneError.

    A zone is accepted only if, after lowercasing and stripping one optional
    trailing dot, it is a dotted name whose rightmost label is exactly ``test``
    and every label is a valid DNS label. This rejects tricky cases such as
    ``exfil.test.com`` (TLD is ``com``), ``test`` (no registrable label under
    .test), uppercase variants, and empty input.
    """
    if not isinstance(zone, str) or not zone.strip():
        raise ZoneError("zone must be a non-empty string")
    z = zone.strip().lower()
    if z.endswith("."):
        z = z[:-1]  # strip a single trailing root dot
    if z.endswith("."):
        raise ZoneError(f"zone has an empty trailing label: {zone!r}")
    labels = z.split(".")
    if labels[-1] != "test":
        raise ZoneError(
            f"zone {zone!r} must end with the .test TLD (got TLD {labels[-1]!r})"
        )
    if len(labels) < 2:
        raise ZoneError(
            f"zone {zone!r} must have a registrable label under .test, e.g. exfil-lab.test"
        )
    for lab in labels:
        _validate_label(lab)  # raises DNSNameError on bad label
    return z


# ===========================================================================
# 2. Encodings (each round-trips where lossless; tested in tests/)
# ===========================================================================
def _strip_pad(s: str) -> str:
    return s.rstrip("=")


def enc_base32(data: bytes) -> str:
    """lowercase base32, '=' stripped. Alphabet a-z2-7. Lossless."""
    return _strip_pad(base64.b32encode(data).decode("ascii")).lower()


def dec_base32(text: str) -> bytes:
    up = text.upper()
    pad = (-len(up)) % 8
    return base64.b32decode(up + "=" * pad)


def enc_hex(data: bytes) -> str:
    """lowercase hex. Alphabet 0-9a-f. Lossless."""
    return data.hex()


def dec_hex(text: str) -> bytes:
    return bytes.fromhex(text)


def enc_base64url(data: bytes) -> str:
    """base64url, '=' stripped, then lowercased.

    base64url is case-sensitive but DNS is case-insensitive. We lowercase the
    output so names are valid/stable DNS labels; this is LOSSY (upper/lower are
    merged, '_' survives but mixed-case payloads cannot be recovered). We mark
    this encoding lossy and do NOT include it in reassembly/round-trip checks.
    Char set after lowercasing: a-z 0-9 - _ (base64url uses - and _).
    """
    return _strip_pad(base64.urlsafe_b64encode(data).decode("ascii")).lower()


# base36-style: lowercase alphanumeric only (a-z0-9). Big-endian base conversion.
_B36_ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyz"


def enc_base36(data: bytes) -> str:
    """Lowercase alphanumeric (base36-style) encoding of bytes. Lossless.

    Leading zero bytes are preserved by prefixing one '0' char each (a standard
    trick so the integer conversion does not lose them). Empty input -> "".
    """
    if len(data) == 0:
        return ""
    n_leading = 0
    for b in data:
        if b == 0:
            n_leading += 1
        else:
            break
    num = int.from_bytes(data, "big")
    if num == 0:
        digits = ""
    else:
        chars = []
        while num:
            num, rem = divmod(num, 36)
            chars.append(_B36_ALPHABET[rem])
        digits = "".join(reversed(chars))
    return "0" * n_leading + digits


def dec_base36(text: str) -> bytes:
    if text == "":
        return b""
    n_leading = 0
    for c in text:
        if c == "0":
            n_leading += 1
        else:
            break
    body = text[n_leading:]
    num = 0
    for c in body:
        num = num * 36 + _B36_ALPHABET.index(c)
    if num == 0:
        core = b""
    else:
        length = (num.bit_length() + 7) // 8
        core = num.to_bytes(length, "big")
    return b"\x00" * n_leading + core


@dataclass(frozen=True)
class Encoding:
    name: str
    encode: object  # Callable[[bytes], str]
    decode: object  # Callable[[str], bytes] | None (None if lossy)
    lossless: bool
    charset: str


ENCODINGS: dict[str, Encoding] = {
    "base32": Encoding("base32", enc_base32, dec_base32, True, "a-z2-7"),
    "hex": Encoding("hex", enc_hex, dec_hex, True, "0-9a-f"),
    "base36": Encoding("base36", enc_base36, dec_base36, True, "a-z0-9"),
    "base64url": Encoding("base64url", enc_base64url, None, False, "a-z0-9-_ (lossy: lowercased)"),
}


# ===========================================================================
# 3. Payload kinds (all synthetic, from the seeded RNG only)
# ===========================================================================
def make_payload(rng: random.Random, kind: str, n_bytes: int) -> bytes:
    """Produce n_bytes of synthetic payload. Never touches real data.

    Kinds (documented):
    * ``random``   : uniform random bytes (high entropy; looks like most tunnels)
    * ``text``     : synthetic ASCII "sentence" text from a fixed word list
    * ``csv``      : synthetic CSV-like rows "id,val,flag" with seeded numbers
    * ``json``     : synthetic JSON-ish "{\"k\":n}" records
    Non-random kinds give lower, more structured entropy so encodings do not all
    look uniformly random.
    """
    if n_bytes <= 0:
        return b""
    if kind == "random":
        return bytes(rng.randrange(256) for _ in range(n_bytes))
    if kind == "text":
        words = ["lorem", "ipsum", "dolor", "sit", "amet", "data", "node",
                 "value", "quick", "brown", "fox", "lazy", "dog", "alpha"]
        out = bytearray()
        while len(out) < n_bytes:
            out += (rng.choice(words) + " ").encode("ascii")
        return bytes(out[:n_bytes])
    if kind == "csv":
        out = bytearray()
        i = 0
        while len(out) < n_bytes:
            row = f"{i},{rng.randrange(1000)},{rng.choice(['ok','err'])}\n"
            out += row.encode("ascii")
            i += 1
        return bytes(out[:n_bytes])
    if kind == "json":
        out = bytearray()
        i = 0
        while len(out) < n_bytes:
            rec = '{"k%d":%d}' % (i, rng.randrange(100000))
            out += rec.encode("ascii")
            i += 1
        return bytes(out[:n_bytes])
    raise ValueError(f"unknown payload kind: {kind!r}")


PAYLOAD_KINDS = ("random", "text", "csv", "json")


# ===========================================================================
# 4. DNS label / name helpers
# ===========================================================================
def _validate_label(label: str) -> None:
    if not (1 <= len(label) <= MAX_LABEL_LEN):
        raise DNSNameError(f"label length {len(label)} out of 1..{MAX_LABEL_LEN}: {label!r}")
    if label.startswith("-") or label.endswith("-"):
        raise DNSNameError(f"label must not start/end with '-': {label!r}")
    bad = set(label) - LABEL_ALPHABET
    if bad:
        raise DNSNameError(f"label has illegal chars {sorted(bad)}: {label!r}")


def validate_name(name: str) -> None:
    """Validate a full qname against DNS limits; raise DNSNameError otherwise."""
    if len(name) > MAX_NAME_LEN:
        raise DNSNameError(f"name length {len(name)} > {MAX_NAME_LEN}: {name!r}")
    for lab in name.split("."):
        _validate_label(lab)


def _chunk_string(s: str, size: int) -> list[str]:
    """Split a string into pieces of at most `size` chars (last may be shorter)."""
    if size < 1 or size > MAX_LABEL_LEN:
        raise DNSNameError(f"label size {size} out of 1..{MAX_LABEL_LEN}")
    return [s[i:i + size] for i in range(0, len(s), size)] or [""]


def _fix_hyphen_edges(label: str) -> str:
    """Make a label DNS-safe at the edges without changing its length.

    base64url can produce '-' at a label boundary (illegal). Replace a leading
    or trailing '-' with '0' so the label stays the same length and stays within
    [a-z0-9-]. This is a presentation fix for name validity, not evasion.
    """
    if not label:
        return label
    chars = list(label)
    if chars[0] == "-":
        chars[0] = "0"
    if chars[-1] == "-":
        chars[-1] = "0"
    return "".join(chars)


# ===========================================================================
# 5. Name layout profiles
# ===========================================================================
# Layout tokens. 'data' marks where encoded payload labels go; the others are
# fixed-position metadata labels whose value is known per row.
_META_TOKENS = ("prefix", "seq", "session", "counter")


@dataclass(frozen=True)
class Profile:
    """A documented name-layout profile.

    label_len:  target chars per DATA label (encoded payload split this size).
    n_data_labels: how many data labels per NAME (1..4).
    layout:     an ordered list of SEGMENTS (each becomes one or more DNS labels
                left of the zone). A segment is a list of parts joined by '-'.
                Each part is a meta token ('prefix','seq','session','counter')
                or the special 'data' token. Rules:
                  * a segment that is exactly ['data'] expands to
                    n_data_labels dot-separated data labels;
                  * a segment that mixes 'data' with meta tokens (e.g.
                    ['seq','data']) is one label and requires n_data_labels == 1;
                  * other segments are one fixed meta label.
                This explicit structure makes reassembly unambiguous (no need to
                guess which label is data), which a format string could not do
                because hex/base36 data can be all-digits.
    prefix:     fixed prefix label value (e.g. 'up', 'd') or '' for none.
    """
    profile_id: str
    label_len: int
    n_data_labels: int
    layout: tuple[tuple[str, ...], ...]
    prefix: str = ""
    note: str = ""

    def __post_init__(self) -> None:
        data_segs = [s for s in self.layout if "data" in s]
        if len(data_segs) != 1:
            raise ValueError(f"{self.profile_id}: layout needs exactly one data segment")
        ds = data_segs[0]
        if len(ds) > 1 and self.n_data_labels != 1:
            raise ValueError(
                f"{self.profile_id}: data mixed with meta tokens requires n_data_labels==1"
            )


D = ("data",)

# A modest, documented set covering label length 8..63, 1..4 data labels,
# seq/session/counter in varying positions or omitted, with/without a prefix.
PROFILES: list[Profile] = [
    Profile("P01_s8_seq_sess", 8, 1, (D, ("seq",), ("session",)), "", "short 8-char label, chunk.seq.session"),
    Profile("P02_s12_seq_sess", 12, 1, (D, ("seq",), ("session",)), "", "short 12-char label"),
    Profile("P03_s16_seqdash", 16, 1, (("seq", "data"),), "", "seq-chunk one label, seq in front (dash)"),
    Profile("P04_s24_sess", 24, 1, (D, ("session",)), "", "medium 24-char, session only"),
    Profile("P05_s32_plain", 32, 1, (D,), "", "medium 32-char single data label, no counters"),
    Profile("P06_s48_seq", 48, 1, (D, ("seq",)), "", "long 48-char label with seq"),
    Profile("P07_s63_full", 63, 1, (D, ("seq",), ("session",)), "", "max 63-char label (tunnel-like long)"),
    Profile("P08_s20_pfx_up", 20, 1, (("prefix",), D, ("seq",)), "up", "fixed 'up' prefix, upstream-style"),
    Profile("P09_s20_pfx_d", 20, 1, (("prefix",), D, ("session",)), "d", "fixed 'd' prefix"),
    Profile("P10_s16_2lab", 16, 2, (D, ("counter",)), "", "two 16-char data labels + counter"),
    Profile("P11_s24_2lab_sess", 24, 2, (D, ("session",)), "", "two 24-char data labels + session"),
    Profile("P12_s30_3lab", 30, 3, (D, ("seq",)), "", "three 30-char data labels"),
    Profile("P13_s20_4lab", 20, 4, (D,), "", "four 20-char data labels, no counters"),
    Profile("P14_s10_counter", 10, 1, (D, ("counter",), ("session",)), "", "short 10-char + numeric counter"),
    Profile("P15_s40_seqsess_dash", 40, 1, (("seq", "session", "data"),), "", "seq-session-chunk dash-joined, one label"),
    Profile("P16_s14_pfx_up_2lab", 14, 2, (("prefix",), D, ("seq",)), "up", "prefix + two short labels"),
]

PROFILES_BY_ID: dict[str, Profile] = {p.profile_id: p for p in PROFILES}


# ===========================================================================
# 6. Sender protocol (interface only; no network sender in G-1)
# ===========================================================================
@runtime_checkable
class Sender(Protocol):
    """Interface a later stage can implement to send names to the lab resolver.

    G-1 implements ONLY FileSender (offline). No network Sender exists here.
    """

    def send(self, qname: str) -> None: ...

    def close(self) -> None: ...


# ===========================================================================
# 7. Generation
# ===========================================================================
@dataclass
class GenParams:
    seed: int
    zones: list[str]
    profile_ids: list[str]
    encodings: list[str]
    payload_kinds: list[str]
    sessions_per_profile: int
    payload_min: int
    payload_max: int

    def normalized(self) -> "GenParams":
        zones = [validate_zone(z) for z in self.zones]
        for pid in self.profile_ids:
            if pid not in PROFILES_BY_ID:
                raise ValueError(f"unknown profile_id: {pid!r}")
        for e in self.encodings:
            if e not in ENCODINGS:
                raise ValueError(f"unknown encoding: {e!r}")
        for k in self.payload_kinds:
            if k not in PAYLOAD_KINDS:
                raise ValueError(f"unknown payload kind: {k!r}")
        if self.payload_min < 0 or self.payload_max < self.payload_min:
            raise ValueError("payload size range invalid")
        return dataclasses.replace(self, zones=zones)


@dataclass
class QueryRow:
    qname: str
    zone: str
    profile_id: str
    encoding: str
    session_id: str
    seq: int
    payload_kind: str
    seed: int


def _session_id(rng: random.Random) -> str:
    """8 lowercase alphanumeric chars, DNS-safe, from the seeded RNG."""
    return "".join(rng.choice(_B36_ALPHABET) for _ in range(8))


def _meta_value(token: str, profile: Profile, seq: int, session: str,
                counter: int) -> str:
    if token == "prefix":
        return profile.prefix
    if token == "seq":
        return str(seq)
    if token == "session":
        return session
    if token == "counter":
        return str(counter)
    raise ValueError(f"unknown meta token: {token!r}")


def _build_name(profile: Profile, data_labels: list[str], seq: int,
                session: str, counter: int, zone: str) -> str:
    """Render a profile layout into a full qname and validate it."""
    labels: list[str] = []
    for seg in profile.layout:
        if seg == D:  # pure data segment -> one or more data labels
            labels.extend(_fix_hyphen_edges(l) for l in data_labels)
        elif "data" in seg:  # data dash-joined with meta tokens (one label)
            parts = []
            di = 0
            for tok in seg:
                if tok == "data":
                    parts.append(_fix_hyphen_edges(data_labels[di]))
                    di += 1
                else:
                    parts.append(_meta_value(tok, profile, seq, session, counter))
            labels.append("-".join(parts))
        else:  # fixed meta label
            labels.append("-".join(
                _meta_value(tok, profile, seq, session, counter) for tok in seg))
    name = ".".join(labels + [zone])
    validate_name(name)  # raises if over limit -> fail loudly
    return name


def iter_session_rows(profile: Profile, encoding: Encoding, payload_kind: str,
                      payload: bytes, session: str, zone: str, seed: int
                      ) -> Iterator[QueryRow]:
    """Yield one QueryRow per DNS query for a single session's payload.

    The payload is encoded, split into labels of profile.label_len, and grouped
    n_data_labels per name. seq counts names; counter counts data labels.
    Names that would exceed DNS limits for the chosen profile raise DNSNameError
    (we do not silently shrink): callers pick compatible profiles/params.
    """
    encoded = encoding.encode(payload)
    labels = _chunk_string(encoded, profile.label_len)
    seq = 0
    counter = 0
    group: list[str] = []
    for lab in labels:
        group.append(lab)
        counter += 1
        if len(group) == profile.n_data_labels:
            qname = _build_name(profile, group, seq, session, counter, zone)
            yield QueryRow(qname, zone, profile.profile_id, encoding.name,
                           session, seq, payload_kind, seed)
            seq += 1
            group = []
    if group:  # trailing partial group
        qname = _build_name(profile, group, seq, session, counter, zone)
        yield QueryRow(qname, zone, profile.profile_id, encoding.name,
                       session, seq, payload_kind, seed)


def generate(params: GenParams) -> tuple[list[QueryRow], dict]:
    """Generate all rows deterministically from the seed. Returns (rows, meta).

    Determinism: a single master RNG seeded with params.seed drives every random
    choice in a fixed order, so same seed + params => identical output.
    """
    p = params.normalized()
    rng = random.Random(p.seed)
    rows: list[QueryRow] = []
    counts: dict[str, int] = {}
    for pid in p.profile_ids:
        profile = PROFILES_BY_ID[pid]
        for _ in range(p.sessions_per_profile):
            encoding = ENCODINGS[rng.choice(p.encodings)]
            payload_kind = rng.choice(p.payload_kinds)
            n_bytes = rng.randint(p.payload_min, p.payload_max)
            # Per-session payload RNG derived from master RNG for reproducibility.
            payload_rng = random.Random(rng.getrandbits(63))
            payload = make_payload(payload_rng, payload_kind, n_bytes)
            zone = rng.choice(p.zones)
            session = _session_id(rng)
            srows = list(iter_session_rows(profile, encoding, payload_kind,
                                           payload, session, zone, p.seed))
            rows.extend(srows)
            counts[pid] = counts.get(pid, 0) + len(srows)
    meta = {
        "generator_version": GENERATOR_VERSION,
        "seed": p.seed,
        "zones": p.zones,
        "profile_ids": p.profile_ids,
        "encodings": p.encodings,
        "payload_kinds": p.payload_kinds,
        "sessions_per_profile": p.sessions_per_profile,
        "payload_min": p.payload_min,
        "payload_max": p.payload_max,
        "total_rows": len(rows),
        "rows_per_profile": counts,
    }
    return rows, meta


# ===========================================================================
# 8. Reassembly self-test (proves correctness; not a detection feature)
# ===========================================================================
def reassemble_session(rows: Iterable[QueryRow]) -> bytes:
    """Reconstruct a single session's payload bytes from its generated rows.

    Only works for lossless encodings. Rows are ordered by seq; data labels are
    recovered from each qname by stripping the layout (seq/session/counter/zone
    and prefix). Returns the decoded bytes.
    """
    rows = sorted(rows, key=lambda r: r.seq)
    if not rows:
        return b""
    sessions = {r.session_id for r in rows}
    if len(sessions) != 1:
        raise ValueError("reassemble_session expects rows from one session")
    encs = {r.encoding for r in rows}
    if len(encs) != 1:
        raise ValueError("reassemble_session expects one encoding")
    enc = ENCODINGS[next(iter(encs))]
    if not enc.lossless:
        raise ValueError(f"encoding {enc.name} is lossy; cannot reassemble")
    profile = PROFILES_BY_ID[rows[0].profile_id]
    session = rows[0].session_id
    zone = rows[0].zone
    encoded_parts: list[str] = []
    for r in rows:
        encoded_parts.extend(_data_labels_from_name(r.qname, profile, r.seq,
                                                    session, zone))
    return enc.decode("".join(encoded_parts))


def _data_labels_from_name(qname: str, profile: Profile, seq: int,
                           session: str, zone: str) -> list[str]:
    """Inverse of _build_name: recover the data labels from a qname.

    Uses the profile's explicit layout structure, so it is unambiguous even when
    data labels are all-digit (hex/base36). The number of data labels in a name
    may be fewer than n_data_labels for the trailing partial group, so the pure
    data segment is matched positionally: labels before it and after it are
    fixed-count, and everything between is data.
    """
    if not qname.endswith("." + zone):
        raise ValueError(f"name {qname!r} does not end with zone {zone!r}")
    body = qname[: -(len(zone) + 1)]
    labels = body.split(".")

    # Count fixed single labels before and after the pure-data segment.
    data_idx = next(i for i, s in enumerate(profile.layout) if "data" in s)
    data_seg = profile.layout[data_idx]
    n_before = data_idx  # every earlier segment is one label
    n_after = len(profile.layout) - data_idx - 1

    if len(data_seg) > 1:  # data dash-joined into one label with meta tokens
        label = labels[n_before]
        parts = label.split("-")
        if len(parts) != len(data_seg):
            raise ValueError(f"cannot split {label!r} per layout {data_seg}")
        return [parts[j] for j, tok in enumerate(data_seg) if tok == "data"]

    # Pure data segment: data labels are those between the fixed ends.
    return labels[n_before: len(labels) - n_after]


# ===========================================================================
# 9. Output (JSONL) + manifest
# ===========================================================================
def write_jsonl(rows: list[QueryRow], out_path: Path) -> str:
    """Write one JSON object per line. Returns sha256 hex of the file bytes."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    h = hashlib.sha256()
    with out_path.open("w", encoding="ascii", newline="\n") as fh:
        for r in rows:
            line = json.dumps(dataclasses.asdict(r), sort_keys=True,
                              separators=(",", ":")) + "\n"
            fh.write(line)
            h.update(line.encode("ascii"))
    return h.hexdigest()


def write_manifest(meta: dict, out_path: Path, output_sha256: str,
                   output_file: str) -> None:
    manifest = dict(meta)
    manifest["output_file"] = output_file
    manifest["output_sha256"] = output_sha256
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                        encoding="ascii")


class FileSender:
    """Offline Sender: appends each qname to a text file. No network."""

    def __init__(self, path: Path):
        self._path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = path.open("w", encoding="ascii", newline="\n")

    def send(self, qname: str) -> None:
        self._fh.write(qname + "\n")

    def close(self) -> None:
        self._fh.close()


# ===========================================================================
# 10. CLI (offline is the only mode in this stage)
# ===========================================================================
def _load_yaml_config(path: Path) -> dict:
    try:
        import yaml  # optional; not in the base venv
    except ModuleNotFoundError as exc:  # pragma: no cover - env dependent
        raise SystemExit(
            "PyYAML is not installed; pass zones/params via CLI flags instead of --config"
        ) from exc
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="exfil_sim",
        description="Offline DNS exfiltration NAME generator (lab, dummy data).",
    )
    ap.add_argument("--mode", choices=["offline"], default="offline",
                    help="only 'offline' is available in this stage (G-1)")
    ap.add_argument("--seed", type=int, default=1234)
    ap.add_argument("--zones", nargs="+", default=["exfil-lab.test", "cdn-like.test"],
                    help="lab zones; each MUST end with .test")
    ap.add_argument("--profiles", nargs="+", default=[p.profile_id for p in PROFILES],
                    help="profile ids (default: all)")
    ap.add_argument("--encodings", nargs="+", default=["base32", "hex", "base36"],
                    choices=list(ENCODINGS), help="encodings to mix")
    ap.add_argument("--payload-kinds", nargs="+", default=list(PAYLOAD_KINDS),
                    choices=list(PAYLOAD_KINDS))
    ap.add_argument("--sessions-per-profile", type=int, default=5)
    ap.add_argument("--payload-min", type=int, default=16)
    ap.add_argument("--payload-max", type=int, default=256)
    ap.add_argument("--out", type=Path, default=Path("data/generated/exfil_names.jsonl"))
    ap.add_argument("--manifest", type=Path, default=None,
                    help="manifest path (default: <out>.manifest.json)")
    ap.add_argument("--config", type=Path, default=None,
                    help="optional YAML with the same keys (requires PyYAML)")
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_arg_parser()
    args = ap.parse_args(argv)
    if args.mode != "offline":  # defensive; choices already restricts this
        raise SystemExit("only offline mode is available in stage G-1")

    cfg: dict = {}
    if args.config is not None:
        cfg = _load_yaml_config(args.config)

    params = GenParams(
        seed=cfg.get("seed", args.seed),
        zones=cfg.get("zones", args.zones),
        profile_ids=cfg.get("profiles", args.profiles),
        encodings=cfg.get("encodings", args.encodings),
        payload_kinds=cfg.get("payload_kinds", args.payload_kinds),
        sessions_per_profile=cfg.get("sessions_per_profile", args.sessions_per_profile),
        payload_min=cfg.get("payload_min", args.payload_min),
        payload_max=cfg.get("payload_max", args.payload_max),
    )
    rows, meta = generate(params)
    sha = write_jsonl(rows, args.out)
    manifest_path = args.manifest or args.out.with_suffix(args.out.suffix + ".manifest.json")
    write_manifest(meta, manifest_path, sha, str(args.out))
    print(f"wrote {len(rows)} rows to {args.out}")
    print(f"manifest: {manifest_path}")
    print(f"sha256: {sha}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
