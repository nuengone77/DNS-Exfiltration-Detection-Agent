"""What one attack session of the lab will ask, decided before anything is sent (G-1, sending).

The same arguments always give the same names. So the sender (sim/lab_send.py, Windows VM) and the check on Kali
(lab/check_sim.py) agree on them without copying a file. The data is dummy data made from the seed.
"""

from __future__ import annotations

import argparse
import random
from dataclasses import dataclass

from sim.exfil_sim import (ENCODINGS, PAYLOAD_KINDS, PROFILES, PROFILES_BY_ID, QueryRow, _session_id, iter_session_rows,
                           make_payload, reassemble_session, validate_zone)

# The zones the lab DNS server answers for (configs/lab_dns.yaml).
ZONES = ("exfil-lab.test", "cdn-like.test", "trusted-zone.test")
# Queries per second, decided by the students (docs/M2_design.md section 5).
RATES = {"fast": 2.0, "medium": 0.2, "slow": 0.02, "low_and_slow": 0.002}
# Kept for the one-time evaluation (docs/M2_design.md section 6).
HELD_OUT = ("P03", "P09", "P12", "P14")
SHORT_IDS = {p.profile_id[:3]: p.profile_id for p in PROFILES}
# base64url needs upper and lower case, which DNS does not keep, so its data could not be put together again.
LAB_ENCODINGS = tuple(name for name, e in ENCODINGS.items() if e.lossless)
MAX_BYTES = 20_000


class PlanError(ValueError):
    pass


@dataclass(frozen=True)
class Plan:
    profile: str  # P01 ... P16
    encoding: str
    payload_kind: str
    n_bytes: int
    seed: int
    zone: str
    split: str
    payload: bytes
    rows: list[QueryRow]

    @property
    def key(self) -> str:
        """Names the content, not the rate: the same names must not be sent twice."""
        return f"{self.profile}_{self.encoding}_{self.payload_kind}_{self.n_bytes}b_seed{self.seed}_{self.zone}"

    @property
    def arguments(self) -> str:
        return (f"--profile {self.profile} --encoding {self.encoding} --payload {self.payload_kind} --bytes {self.n_bytes} "
                f"--seed {self.seed} --zone {self.zone} --split {self.split}")


def make_plan(profile: str, encoding: str, payload_kind: str, n_bytes: int, seed: int, zone: str, split: str) -> Plan:
    if validate_zone(zone) not in ZONES or zone not in ZONES:
        raise PlanError(f"zone: only {', '.join(ZONES)}")
    if profile not in SHORT_IDS or encoding not in LAB_ENCODINGS or payload_kind not in PAYLOAD_KINDS:
        raise PlanError("unknown profile, encoding or payload")
    if (profile in HELD_OUT) != (split == "test"):
        raise PlanError(f"{', '.join(HELD_OUT)} are kept for the one-time evaluation (--split test); all others are --split dev")
    if not 1 <= n_bytes <= MAX_BYTES:
        raise PlanError(f"bytes: 1 to {MAX_BYTES}")
    rng = random.Random(f"{seed}/{profile}/{encoding}/{payload_kind}/{n_bytes}")
    payload = make_payload(rng, payload_kind, n_bytes)
    rows = list(iter_session_rows(PROFILES_BY_ID[SHORT_IDS[profile]], ENCODINGS[encoding], payload_kind, payload,
                                  _session_id(rng), zone, seed))
    # Windows would answer a repeated name from its cache, and the lab server would not see it.
    if len({r.qname for r in rows}) != len(rows):
        raise PlanError("the data gives the same name twice: use another --seed or --payload random")
    return Plan(profile, encoding, payload_kind, n_bytes, seed, zone, split, payload, rows)


def put_together(plan: Plan, names: list[str]) -> bytes | None:
    """The data as a receiver would get it: from the names alone, in the order they arrived. None if that fails."""
    first = plan.rows[0]
    rows = [QueryRow(n, plan.zone, first.profile_id, plan.encoding, first.session_id, i, plan.payload_kind, plan.seed)
            for i, n in enumerate(names)]
    try:
        return reassemble_session(rows)
    except (ValueError, IndexError):  # names are missing
        return None


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--profile", required=True, choices=sorted(SHORT_IDS), help="name layout, see PROFILES in sim/exfil_sim.py")
    parser.add_argument("--encoding", default="base32", choices=LAB_ENCODINGS)
    parser.add_argument("--payload", default="random", choices=PAYLOAD_KINDS, help="kind of dummy data")
    parser.add_argument("--bytes", type=int, default=1000, help=f"how much dummy data, at most {MAX_BYTES}")
    parser.add_argument("--seed", type=int, required=True, help="a new number for every session")
    parser.add_argument("--zone", default=ZONES[0], choices=ZONES)
    parser.add_argument("--split", default="dev", choices=("dev", "test"), help="test: the one-time evaluation only")


def plan_from(args: argparse.Namespace) -> Plan:
    return make_plan(args.profile, args.encoding, args.payload, args.bytes, args.seed, args.zone, args.split)
