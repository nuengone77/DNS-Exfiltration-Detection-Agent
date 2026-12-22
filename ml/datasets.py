"""GraphTunnel / DNS-Tunnel-Datasets loader (stage DM-2).

CLI:
    .venv/Scripts/python -m ml.datasets build --raw data/raw/DNS-Tunnel-Datasets-main --out data/processed

Writes `<out>/graphtunnel_queries.parquet` and `<out>/manifest.json`. Raw files are
only read, never modified. `data/` is gitignored (raw data is never committed, C7).

Decisions applied (plan_latest section 21, decided 2026-12-07, and DM-1 proposal (a)):
- queries only (QR = 0), first question, from UDP/53 (ml/pcap_reader.py);
- each capture is read exactly once. SOURCE SELECTION RULE: inside each top folder,
  every top-level `*.pcap` file is read; a sub-directory is read (all `*.pcap` parts in
  it) ONLY when no combined `<dirname>.pcap` sibling exists. DM-1 showed that combined
  file and parts hold the same queries, so where both exist the COMBINED file is used
  and the split directory is skipped (listed in the manifest, not hashed, not read);
- `tunnel/dns2tcp-key/` is excluded: duplicate of `unkownTunnel/dns2tcp-key.pcap`;
- label 1: tunnel/, unkownTunnel/, crossEndPoint/; label 0: normal/, wildcard/;
- role: train_val = tunnel/ + normal/; test_unknown = unkownTunnel/;
  robustness = crossEndPoint/ + wildcard/. NO train/val/test split here (DM-4);
- in label-1 folders, queries whose registered_domain is not ggy666.tk are dropped;
- rows with an empty `sub` are dropped (contract 7.1 step 4: not a candidate);
- exact duplicates of (qname, label, role) are dropped, first occurrence kept in
  (source file order, packet order).

Normalization and splitting use ONLY common.domain.split_qname (contract 7.1).
QNAME bytes are decoded as latin-1. Non-ASCII handling is pending (CR-001): the
decoded string is kept as split_qname returns it, and `has_non_ascii` flags rows
with any byte outside printable ASCII 0x21-0x7E. Such rows are not dropped or escaped.

Columns written: qname, registered_domain, sub, label, role, origin_folder,
origin_file, capture, tool_family, source_host, ts_utc, has_non_ascii.
qtype, rcode, TTL, sizes and destination IPs are never written. `source_host`
(the source IP) is METADATA ONLY and must never become a model input (contract 7.2).
"""

from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import subprocess
import sys
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path
from typing import NamedTuple

import numpy as np
import pandas as pd

from common import domain
from common.domain import split_qname
from ml.pcap_reader import iter_dns_queries

LOADER_VERSION = "dm2-1"
DATASET_NAME = "GraphTunnel / DNS-Tunnel-Datasets"
TUNNEL_DOMAIN = "ggy666.tk"
OUTPUT_PARQUET = "graphtunnel_queries.parquet"
OUTPUT_MANIFEST = "manifest.json"

# folder -> (label, role)
FOLDERS: dict[str, tuple[int, str]] = {
    "tunnel": (1, "train_val"),
    "normal": (0, "train_val"),
    "unkownTunnel": (1, "test_unknown"),  # sic: the dataset's spelling
    "crossEndPoint": (1, "robustness"),
    "wildcard": (0, "robustness"),
}

# Paths (relative to the raw root, "/" separated) that are never read.
EXCLUDED: dict[str, str] = {
    "tunnel/dns2tcp-key": "duplicate of unkownTunnel/dns2tcp-key.pcap (identical qname set, "
                          "count and time range, DM-1); would leak unknown-tool data into train_val",
}

# (folder, lowercase capture-name prefix, tool_family). First match wins.
# An unmatched capture in a label-1 folder is an error: never guess a family.
TOOL_FAMILY_RULES: list[tuple[str, str, str]] = [
    ("tunnel", "dnscat2", "dnscat2"),
    ("tunnel", "dnspot", "dnspot"),
    ("tunnel", "iodine", "iodine"),
    ("tunnel", "dns-shell", "DNS-shell"),
    ("tunnel", "tuns", "tuns"),
    ("unkownTunnel", "cobalstrike", "cobaltstrike"),
    ("unkownTunnel", "dns2tcp", "dns2tcp"),
    ("unkownTunnel", "ozymandns", "ozymandns"),
    ("unkownTunnel", "tcp-over-dns", "tcp-over-dns"),
    ("crossEndPoint", "andiodine", "AndIodine"),
]

DROP_REASONS: dict[str, str] = {
    "non_tunnel_domain_in_tunnel_capture": f"label-1 folder, registered_domain != {TUNNEL_DOMAIN} "
                                           "(e.g. in-addr.arpa, ntp.org, android.com); dropped, not relabelled",
    "empty_sub": "sub == '' after contract 7.1 split (qname is its own registered domain): not a candidate",
    "duplicate_qname_label_role": "exact duplicate of (qname, label, role); first occurrence kept",
}

COLUMNS = ["qname", "registered_domain", "sub", "label", "role", "origin_folder", "origin_file",
           "capture", "tool_family", "source_host", "ts_utc", "has_non_ascii"]
FORBIDDEN_COLUMNS = {"qtype", "rcode", "ttl", "size", "pkt_len", "resp_size", "dst_ip", "src_port", "dst_port"}

_NAT = np.iinfo(np.int64).min  # numpy/pandas NaT sentinel


class Source(NamedTuple):
    rel_path: str      # relative to raw root, "/" separated
    path: Path
    folder: str
    capture: str       # combined file stem or split-directory name
    label: int
    role: str
    tool_family: str | None


class SourcePlan(NamedTuple):
    sources: list[Source]
    excluded: list[dict]
    skipped_split_dirs: list[dict]
    ignored: list[str]


def tool_family_for(folder: str, capture: str) -> str | None:
    label = FOLDERS[folder][0]
    if label == 0:
        return None
    low = capture.lower()
    for f, prefix, fam in TOOL_FAMILY_RULES:
        if f == folder and low.startswith(prefix):
            return fam
    raise ValueError(f"no tool_family rule for label-1 capture {folder}/{capture}; add one to TOOL_FAMILY_RULES")


def plan_sources(raw_root: Path) -> SourcePlan:
    """Apply the source-selection rule (module docstring). Deterministic order."""
    raw_root = Path(raw_root)
    sources: list[Source] = []
    excluded: list[dict] = []
    skipped: list[dict] = []
    ignored: list[str] = []

    def rel(p: Path) -> str:
        return p.relative_to(raw_root).as_posix()

    for entry in sorted(raw_root.iterdir(), key=lambda p: p.name):
        if entry.name not in FOLDERS:
            ignored.append(rel(entry) + ("/" if entry.is_dir() else ""))
    for folder in FOLDERS:
        fdir = raw_root / folder
        if not fdir.is_dir():
            raise FileNotFoundError(f"expected dataset folder missing: {fdir}")
        label, role = FOLDERS[folder]
        for entry in sorted(fdir.iterdir(), key=lambda p: p.name):
            r = rel(entry)
            if r in EXCLUDED:
                excluded.append({"path": r + ("/" if entry.is_dir() else ""), "reason": EXCLUDED[r]})
                continue
            if entry.is_file():
                if entry.suffix.lower() == ".pcap":
                    cap = entry.stem
                    sources.append(Source(r, entry, folder, cap, label, role, tool_family_for(folder, cap)))
                else:
                    ignored.append(r)
            elif entry.is_dir():
                combined = fdir / (entry.name + ".pcap")
                if combined.is_file():
                    skipped.append({"path": r + "/", "reason": f"split parts of {rel(combined)}; combined file read instead",
                                    "files": sorted(p.name for p in entry.iterdir())})
                    continue
                cap = entry.name
                fam = tool_family_for(folder, cap)
                for part in sorted(entry.iterdir(), key=lambda p: p.name):
                    if part.is_file() and part.suffix.lower() == ".pcap":
                        sources.append(Source(rel(part), part, folder, cap, label, role, fam))
                    else:
                        ignored.append(rel(part) + ("/" if part.is_dir() else ""))
    return SourcePlan(sources, excluded, skipped, ignored)


def _is_non_ascii(s: str) -> bool:
    """True if any char is outside printable ASCII 0x21-0x7E (CR-001 pending)."""
    return any(not ("\x21" <= c <= "\x7e") for c in s)


def _ascii_only_normalize(raw: str) -> str:
    """What contract 7.1 would give if only ASCII were touched (used to measure CR-001 impact)."""
    s = raw.translate(_ASCII_LOWER)
    return s[:-1] if s.endswith(".") else s


_ASCII_LOWER = {c: c + 32 for c in range(ord("A"), ord("Z") + 1)}


def _file_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _git_head(repo: Path) -> str | None:
    try:
        out = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, timeout=10)
        return out.stdout.strip() or None if out.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def build_table(raw_root: Path, log=None) -> tuple[pd.DataFrame, dict]:
    """Read every selected capture once and return (table, manifest dict)."""
    raw_root = Path(raw_root)
    plan = plan_sources(raw_root)
    split = lru_cache(maxsize=1 << 20)(split_qname)

    cols: dict[str, list] = {c: [] for c in COLUMNS if c != "ts_utc"}
    ts_list: list[int] = []
    drops: dict[str, Counter] = defaultdict(Counter)
    reader_totals: Counter = Counter()
    queries_per_folder: Counter = Counter()
    non_ascii_altered: Counter = Counter()
    label_has_dot: Counter = Counter()
    source_entries: list[dict] = []

    for src in plan.sources:
        data = src.path.read_bytes()  # the one and only read of this file
        sha = _file_sha256(data)
        stats: Counter = Counter()
        kept_here = 0
        for q in iter_dns_queries(data, stats):
            queries_per_folder[src.folder] += 1
            raw = q.qname.decode("latin-1")
            if q.label_has_dot:
                label_has_dot[src.folder] += 1
            s = split(raw)
            if src.label == 1 and s.registered_domain != TUNNEL_DOMAIN:
                drops[src.folder]["non_tunnel_domain_in_tunnel_capture"] += 1
                continue
            if s.sub == "":
                drops[src.folder]["empty_sub"] += 1
                continue
            non_ascii = _is_non_ascii(raw)
            if non_ascii and s.qname != _ascii_only_normalize(raw):
                non_ascii_altered[src.folder] += 1
            cols["qname"].append(s.qname)
            cols["registered_domain"].append(s.registered_domain)
            cols["sub"].append(s.sub)
            cols["label"].append(src.label)
            cols["role"].append(src.role)
            cols["origin_folder"].append(src.folder)
            cols["origin_file"].append(src.rel_path)
            cols["capture"].append(src.capture)
            cols["tool_family"].append(src.tool_family)
            cols["source_host"].append(q.src_ip)
            cols["has_non_ascii"].append(non_ascii)
            ts_list.append(_NAT if q.ts_ns is None else q.ts_ns)
            kept_here += 1
        del data
        reader_totals.update(stats)
        source_entries.append({
            "path": src.rel_path, "bytes": src.path.stat().st_size, "sha256": sha,
            "folder": src.folder, "capture": src.capture, "label": src.label, "role": src.role,
            "tool_family": src.tool_family, "reader_stats": dict(sorted(stats.items())),
            "rows_before_dedupe": kept_here,
        })
        if log:
            log(f"{src.rel_path}: queries={stats['dns_queries']} kept={kept_here}")

    df = pd.DataFrame({c: cols[c] for c in cols})
    df["ts_utc"] = pd.to_datetime(np.asarray(ts_list, dtype=np.int64), unit="ns", utc=True)
    df["label"] = df["label"].astype("int8")
    df["has_non_ascii"] = df["has_non_ascii"].astype(bool)
    df = df[COLUMNS]

    # ---- dedupe: exact (qname, label, role); rows are already in source/packet order
    before = df["origin_folder"].value_counts()
    dup_mask = df.duplicated(subset=["qname", "label", "role"], keep="first")
    df = df.loc[~dup_mask].reset_index(drop=True)
    after = df["origin_folder"].value_counts()
    for folder in FOLDERS:
        removed = int(before.get(folder, 0) - after.get(folder, 0))
        drops[folder]["duplicate_qname_label_role"] += removed

    assert not (set(df.columns) & FORBIDDEN_COLUMNS), "forbidden column in output"

    manifest = {
        "dataset": DATASET_NAME,
        "created_utc": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
        "code_version": {
            "loader_version": LOADER_VERSION,
            "git_head": _git_head(Path(__file__).resolve().parent.parent),
            "source_sha256": {
                "ml/datasets.py": _file_sha256(Path(__file__).read_bytes()),
                "ml/pcap_reader.py": _file_sha256((Path(__file__).parent / "pcap_reader.py").read_bytes()),
                "common/domain.py": _file_sha256(Path(domain.__file__).read_bytes()),
            },
            "note": "git_head may not include uncommitted changes; source_sha256 identifies the exact code that ran",
            "python": sys.version.split()[0], "pandas": pd.__version__, "numpy": np.__version__,
        },
        "psl": {"version": domain.PSL_VERSION, "commit": domain.PSL_COMMIT, "sha256": domain.PSL_SHA256,
                "section": "ICANN only, plus .test lab rule"},
        "rules": {
            "unit": "DNS query (QR=0), first question, UDP/53; TCP/53 skipped",
            "qname_decoding": "latin-1; normalization via common.domain.split_qname (contract 7.1)",
            "has_non_ascii": "any char outside printable ASCII 0x21-0x7E in the decoded raw qname; CR-001 pending, rows kept unescaped",
            "source_selection": "per folder: every top-level *.pcap; a sub-directory only if no combined <dir>.pcap exists (combined preferred)",
            "label_role": {f: {"label": lab, "role": role} for f, (lab, role) in FOLDERS.items()},
            "tunnel_domain": TUNNEL_DOMAIN,
            "dedupe_key": ["qname", "label", "role"],
            "splits": "not assigned here (DM-4); group keys: tool_family (label 1), registered_domain (label 0)",
            "metadata_only_columns": ["source_host", "ts_utc", "origin_folder", "origin_file", "capture",
                                      "tool_family", "role", "registered_domain", "has_non_ascii"],
        },
        "source_selection": {
            "read": len(plan.sources),
            "excluded": plan.excluded,
            "skipped_split_dirs": plan.skipped_split_dirs,
            "ignored_paths": plan.ignored,
        },
        "sources": source_entries,
        "reader_totals": dict(sorted(reader_totals.items())),
        "queries_per_folder": dict(queries_per_folder),
        "drops": {
            "reasons": DROP_REASONS,
            "per_folder": {f: dict(drops[f]) for f in FOLDERS},
            "total": dict(sum((drops[f] for f in FOLDERS), Counter())),
        },
        "rows": _row_counts(df),
        "overlaps_after_dedupe": _overlaps(df),
        "non_ascii": {
            "rows_per_folder": {f: int(n) for f, n in df.loc[df["has_non_ascii"], "origin_folder"].value_counts().items()},
            "rows_altered_by_normalize_beyond_ascii": dict(non_ascii_altered),
            "queries_with_dot_inside_a_label": dict(label_has_dot),
        },
    }
    return df, manifest


def _row_counts(df: pd.DataFrame) -> dict:
    def vc(cols) -> dict:
        g = df.groupby(cols, dropna=False, observed=True).size()
        out = {}
        for k, v in g.items():
            key = "|".join("null" if (x is None or (isinstance(x, float) and np.isnan(x))) else str(x)
                           for x in (k if isinstance(k, tuple) else (k,)))
            out[key] = int(v)
        return out

    return {
        "total": int(len(df)),
        "per_label": vc(["label"]),
        "per_role": vc(["role"]),
        "per_role_label": vc(["role", "label"]),
        "per_folder": vc(["origin_folder"]),
        "per_tool_family": vc(["tool_family"]),
        "per_folder_tool_family": vc(["origin_folder", "tool_family"]),
        "distinct_registered_domain_label0": int(df.loc[df["label"] == 0, "registered_domain"].nunique()),
    }


def _overlaps(df: pd.DataFrame) -> dict:
    per_q = df.groupby("qname", observed=True).agg(n_roles=("role", "nunique"), n_labels=("label", "nunique"))
    multi_role = per_q.index[per_q["n_roles"] > 1]
    both = per_q.index[per_q["n_labels"] > 1]
    pair_counts: Counter = Counter()
    if len(multi_role):
        sub = df[df["qname"].isin(multi_role)]
        for _, roles in sub.groupby("qname", observed=True)["role"]:
            pair_counts["+".join(sorted(set(roles)))] += 1
    examples_both = sorted(both[:5].tolist())
    return {
        "qnames_in_more_than_one_role": int(len(multi_role)),
        "qnames_in_more_than_one_role_by_role_set": dict(pair_counts),
        "qnames_with_both_labels": int(len(both)),
        "examples_qnames_with_both_labels": examples_both,
    }


def write_outputs(df: pd.DataFrame, manifest: dict, out_dir: Path) -> tuple[Path, Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    pq = out_dir / OUTPUT_PARQUET
    df.to_parquet(pq, index=False, engine="pyarrow")
    manifest = dict(manifest)
    manifest["output"] = {"parquet": OUTPUT_PARQUET, "sha256": _file_sha256(pq.read_bytes()),
                          "rows": int(len(df)), "columns": list(df.columns)}
    mf = out_dir / OUTPUT_MANIFEST
    mf.write_text(json.dumps(manifest, indent=1, ensure_ascii=True), encoding="utf-8")
    return pq, mf


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m ml.datasets", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="build the query table and manifest from the raw PCAPs")
    b.add_argument("--raw", required=True, type=Path, help="dataset root (read only)")
    b.add_argument("--out", required=True, type=Path, help="output directory (gitignored)")
    b.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)

    if args.cmd == "build":
        log = None if args.quiet else (lambda m: print(m, flush=True))
        df, manifest = build_table(args.raw, log=log)
        pq, mf = write_outputs(df, manifest, args.out)
        if args.quiet:
            return 0
        print(json.dumps({"rows": manifest["rows"], "drops": manifest["drops"]["per_folder"],
                          "overlaps": manifest["overlaps_after_dedupe"], "parquet": str(pq), "manifest": str(mf)},
                         indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
