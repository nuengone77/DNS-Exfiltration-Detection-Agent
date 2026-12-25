"""Qname normalization and registered-domain split (contract section 7.1).

Owned by the coordinator. Every role (agent, server, data_model) must use this
module so the same qname gives the same `registered_domain` and `sub` everywhere.

Rules:
1. normalize: strip whitespace, lowercase, drop one trailing dot.
2. registered domain from an OFFLINE Public Suffix List snapshot (pinned by sha256),
   ICANN section only (private entries such as github.io are not used),
   plus the lab rule: a name ending in `.test` has registered domain = last two labels.
3. sub = the part of the qname left of the registered domain, without the joining dot;
   "" when the qname equals its registered domain.

Edge case not covered by the contract text: a name that is itself a public suffix
(e.g. "com", "co.uk") or a single label has no registrable part. Such names get
registered_domain = the name itself and sub = "" (so they are never candidates).

These functions expect one character per byte of the name on the wire, as in the training data. A name from an
agent event is text: pass it through wire_name first (CR-001). A name read from a PCAP has that form already.
"""

from __future__ import annotations

import hashlib
from functools import lru_cache
from pathlib import Path
from typing import NamedTuple

PSL_PATH = Path(__file__).resolve().parent / "data" / "public_suffix_list.dat"
PSL_VERSION = "2026-12-05_15-43-10_UTC"
PSL_COMMIT = "e371ced15b1b762f8665f8c7e966cf57f8eb9819"
PSL_SHA256 = "d38736a108382f765527f122c546dbdae1a684a79ba6db7e0dfcc80c245a3da2"

LAB_TLD = "test"

_ICANN_BEGIN = "// ===BEGIN ICANN DOMAINS==="
_ICANN_END = "// ===END ICANN DOMAINS==="


class SplitName(NamedTuple):
    qname: str
    registered_domain: str
    sub: str


class _Rules(NamedTuple):
    exact: frozenset[str]
    wildcard: frozenset[str]  # "*.ck" stored as "ck"
    exception: frozenset[str]  # "!www.ck" stored as "www.ck"


def _to_ascii(rule: str) -> str:
    try:
        return rule.encode("idna").decode("ascii")
    except UnicodeError:
        return rule  # never matches an ASCII qname; harmless


@lru_cache(maxsize=1)
def _load_rules(path: str = str(PSL_PATH), expected_sha256: str = PSL_SHA256) -> _Rules:
    raw = Path(path).read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != expected_sha256:
        raise RuntimeError(
            f"Public Suffix List snapshot changed: sha256 {digest} != pinned {expected_sha256}. "
            "Update PSL_* constants in common/domain.py only through a coordinator decision."
        )
    exact: set[str] = set()
    wildcard: set[str] = set()
    exception: set[str] = set()
    in_icann = False
    for line in raw.decode("utf-8").splitlines():
        line = line.strip()
        if line == _ICANN_BEGIN:
            in_icann = True
            continue
        if line == _ICANN_END:
            break
        if not in_icann or not line or line.startswith("//"):
            continue
        rule = line.split()[0].lower()
        if rule.startswith("!"):
            exception.add(_to_ascii(rule[1:]))
        elif rule.startswith("*."):
            wildcard.add(_to_ascii(rule[2:]))
        else:
            exact.add(_to_ascii(rule))
    if not exact:
        raise RuntimeError("No ICANN rules found in the Public Suffix List snapshot")
    return _Rules(frozenset(exact), frozenset(wildcard), frozenset(exception))


def wire_name(text: str) -> str:
    """A name from an agent event in the form the model was trained on: one character per byte sent (CR-001).

    Windows sends the UTF-8 bytes of a name, and Sysmon records its text. ASCII names stay as they are. Do not
    apply it twice. The server refuses events with lone surrogates; surrogatepass is for other callers.
    """
    return text.encode("utf-8", "surrogatepass").decode("latin-1")


def normalize_qname(name: str) -> str:
    """Contract 7.1 step 1: strip whitespace, lowercase, drop one trailing dot."""
    name = name.strip().lower()
    if name.endswith("."):
        name = name[:-1]
    return name


def _public_suffix_len(labels: list[str], rules: _Rules) -> int:
    """Number of labels of the longest matching public suffix (default rule '*' = 1)."""
    n = len(labels)
    for i in range(n):
        cand = ".".join(labels[i:])
        if cand in rules.exception:
            return n - i - 1
        if cand in rules.exact:
            return n - i
        if i + 1 < n and ".".join(labels[i + 1:]) in rules.wildcard:
            return n - i
    return 1


def registered_domain(qname: str) -> str:
    """Registered domain of an already-normalized qname (see module docstring for edge cases)."""
    if not qname:
        return ""
    labels = qname.split(".")
    if labels[-1] == LAB_TLD:
        return ".".join(labels[-2:])
    suffix_len = _public_suffix_len(labels, _load_rules())
    if len(labels) <= suffix_len:
        return qname
    return ".".join(labels[-(suffix_len + 1):])


def split_qname(name: str) -> SplitName:
    """Normalize `name` and split it into (qname, registered_domain, sub) per contract 7.1."""
    qname = normalize_qname(name)
    reg = registered_domain(qname)
    if not reg or qname == reg:
        return SplitName(qname, reg, "")
    return SplitName(qname, reg, qname[: -(len(reg) + 1)])
