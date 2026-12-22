"""DM-4c: synthetic positives from the offline lab generator (sim/exfil_sim.py) and the syn split.

DECISIONS 2026-12-21 "Retrain with synthetic positives (DM-4c)":
  - positives = GraphTunnel train families (www rule + data-carrying filter) + generator names
  - synthetic groups = profile_id (tool_family "syn:<profile_id>")
  - held-out profiles (never used for training/selection/thresholds), regenerated with seed 98765:
    P03_s16_seqdash, P09_s20_pfx_d, P12_s30_3lab, P14_s10_counter  -> split "holdout_synthetic"
  - synthetic rows are capped so they do not swamp the GraphTunnel families

Same transforms as every other positive set: ml.split.apply_www_rule (drop_and_strip) then
ml.split.apply_pos_len_filter (len(sub) <= 10 dropped), then dedupe on qname.

Cap (documented choice): total synthetic training rows <= the GraphTunnel train positives of the dc split
(108,868), split equally over the 12 training profiles (floor(cap / 12) each); a profile with fewer rows
keeps all of them (no redistribution). Rows are chosen with a seeded permutation of the qname-sorted
profile rows, so the cap is deterministic. Rows over the cap stay in the file as split
"synthetic_over_cap" (never loaded: ml.train.load_pool only loads train/val).

The benign rows and every non-synthetic row are copied unchanged from split_assignments_dc.parquet.

CLI: .venv/Scripts/python -m ml.synthetic
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
from pathlib import Path

import numpy as np
import pandas as pd

from common.domain import split_qname
from ml.split import (ASSIGN_COLUMNS, POS_LEN_MARK, WWW_MARK, apply_pos_len_filter, apply_www_rule,
                      assignment_sha256)

HOLDOUT_PROFILES = ("P03_s16_seqdash", "P09_s20_pfx_d", "P12_s30_3lab", "P14_s10_counter")
HOLDOUT_SEED = 98765
SYN_SOURCE = "synthetic"
SYN_HOLDOUT_SOURCE = "synthetic_holdout"
SPLIT_HOLDOUT = "holdout_synthetic"
SPLIT_OVER_CAP = "synthetic_over_cap"
SYN_META_COLS = ["profile_id", "encoding", "session_id", "seq", "payload_kind"]
DEFAULT_SAMPLE = Path("data/generated/sample_g1.jsonl")
DEFAULT_HOLDOUT = Path("data/generated/holdout_98765.jsonl")
DEFAULT_DC = Path("data/processed/split_assignments_dc.parquet")
DEFAULT_OUT_SYN = Path("data/processed/split_assignments_syn.parquet")
CAP_SEED = 1234


def file_sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def load_generator_jsonl(path: Path) -> pd.DataFrame:
    """Generator rows -> positive rows with sub / registered_domain from common.domain.split_qname."""
    df = pd.read_json(path, lines=True, dtype={"session_id": str, "seq": int})
    return rows_from_generator(df)


def rows_from_generator(df: pd.DataFrame) -> pd.DataFrame:
    sp = [split_qname(q) for q in df["qname"]]
    out = pd.DataFrame({
        "qname": [s.qname for s in sp],
        "registered_domain": [s.registered_domain for s in sp],
        "sub": [s.sub for s in sp],
        "label": 1,
        "tool_family": "syn:" + df["profile_id"].astype(str),
    })
    for c in SYN_META_COLS:
        out[c] = df[c].to_numpy() if c in df.columns else None
    if not out["registered_domain"].str.endswith(".test").all():
        raise ValueError("generator rows must be under a .test zone")
    return out


def prepare(df: pd.DataFrame, www_rule: str = "drop_and_strip", min_pos_sub_len: int = 10) -> tuple[pd.DataFrame, dict]:
    """Same transforms as the other positives: www rule, data-carrying filter, then dedupe on qname."""
    info = {"rows_in": int(len(df))}
    d, info["www"] = apply_www_rule(df, www_rule)
    d, info["pos_len_filter"] = apply_pos_len_filter(d, min_pos_sub_len)
    before = len(d)
    d = d.drop_duplicates("qname").reset_index(drop=True)
    info["dedupe_rows_removed"] = int(before - len(d))
    info["rows_out"] = int(len(d))
    info["rows_out_by_profile"] = {str(k): int(v) for k, v in d["profile_id"].value_counts().sort_index().items()}
    return d, info


def cap_mask(df: pd.DataFrame, total_cap: int, seed: int = CAP_SEED) -> tuple[np.ndarray, dict]:
    """Deterministic per-profile cap: floor(total_cap / n_profiles) rows per profile (all rows if fewer)."""
    profs = sorted(df["profile_id"].unique())
    per = int(total_cap // max(len(profs), 1))
    keep = np.zeros(len(df), bool)
    counts = {}
    for i, p in enumerate(profs):
        idx = df.index[df["profile_id"] == p].to_numpy()
        idx = idx[np.argsort(df.loc[idx, "qname"].to_numpy(), kind="mergesort")]   # order-independent
        rng = np.random.default_rng(seed + i)
        chosen = idx if len(idx) <= per else idx[rng.permutation(len(idx))[:per]]
        keep[df.index.get_indexer(chosen)] = True
        counts[p] = {"available": int(len(idx)), "kept": int(len(chosen))}
    return keep, {"total_cap": int(total_cap), "per_profile_cap": per, "by_profile": counts,
                  "kept_total": int(keep.sum()), "seed": seed}


def build_syn_assignments(dc: pd.DataFrame, syn: pd.DataFrame, hold: pd.DataFrame,
                          cap_total: int | None = None, seed: int = CAP_SEED) -> tuple[pd.DataFrame, dict]:
    """dc rows unchanged + synthetic train rows (capped) + held-out rows (split holdout_synthetic)."""
    info: dict = {}
    syn = syn[~syn["profile_id"].isin(HOLDOUT_PROFILES)].reset_index(drop=True)
    hold = hold[hold["profile_id"].isin(HOLDOUT_PROFILES)].reset_index(drop=True)
    gt_train_pos = int(((dc["split"] == "train") & (dc["label"] == 1)).sum())
    cap_total = gt_train_pos if cap_total is None else cap_total
    keep, info["cap"] = cap_mask(syn, cap_total, seed)
    info["cap"]["rule"] = "total <= GraphTunnel train positives of the dc split, equal share per training profile"
    # qnames must not collide with anything already in dc, nor between the two synthetic sets
    dc_q = set(dc["qname"])
    clash_syn = syn["qname"].isin(dc_q)
    clash_hold = hold["qname"].isin(dc_q) | hold["qname"].isin(set(syn["qname"]))
    info["qname_clashes_dropped"] = {"synthetic_vs_dc": int(clash_syn.sum()),
                                     "holdout_vs_dc_or_synthetic": int(clash_hold.sum())}
    keep = keep & ~clash_syn.to_numpy()
    syn, keep = syn[~clash_syn].reset_index(drop=True), keep[~clash_syn.to_numpy()]
    hold = hold[~clash_hold].reset_index(drop=True)

    syn = syn.assign(source=SYN_SOURCE, group="syn:" + syn["profile_id"],
                     split=np.where(keep, "train", SPLIT_OVER_CAP), meta_session=None,
                     qname_orig=syn["qname_orig"] if "qname_orig" in syn.columns else syn["qname"])
    hold = hold.assign(source=SYN_HOLDOUT_SOURCE, group="syn_holdout:" + hold["profile_id"],
                       split=SPLIT_HOLDOUT, meta_session=None, qname_orig=hold["qname"])
    base = dc.copy()
    for c in SYN_META_COLS:
        base[c] = None
    cols = ASSIGN_COLUMNS + SYN_META_COLS
    out = pd.concat([base[cols], syn[cols], hold[cols]], ignore_index=True)
    out["seq"] = pd.to_numeric(out["seq"], errors="coerce")
    for c in ("profile_id", "encoding", "session_id", "payload_kind"):
        out[c] = out[c].astype("object")
    check_syn_split(out)
    info["counts"] = {f"{s}|{src}|{l}": int(n) for (s, src, l), n in
                      out.groupby(["split", "source", "label"]).size().items()}
    info["synthetic_train_by_profile"] = {str(k): int(v) for k, v in
                                          out[(out.split == "train") & (out.source == SYN_SOURCE)]
                                          ["profile_id"].value_counts().sort_index().items()}
    info["holdout_by_profile"] = {str(k): int(v) for k, v in
                                  out[out.split == SPLIT_HOLDOUT]["profile_id"].value_counts().sort_index().items()}
    info["assignment_sha256"] = assignment_sha256(out)
    return out, info


def check_syn_split(out: pd.DataFrame) -> None:
    used = out[~out["split"].isin([SPLIT_OVER_CAP, "robustness_excluded_overlap"])]
    q = used.groupby("qname")["split"].nunique()
    if (q > 1).any():
        raise AssertionError(f"{int((q > 1).sum())} qnames in more than one split")
    if used["qname"].duplicated().any():
        raise AssertionError("duplicate qnames")
    pool = used[used["split"].isin(["train", "val", "test", SPLIT_HOLDOUT])]
    g = pool.groupby("group")["split"].nunique()
    if (g > 1).any():
        raise AssertionError(f"groups in more than one split: {list(g[g > 1].index)[:5]}")
    hp = set(out.loc[out["split"] == "train", "profile_id"].dropna()) & set(HOLDOUT_PROFILES)
    if hp:
        raise AssertionError(f"held-out profiles in train: {hp}")


# ----------------------------------------------------------------- DM-4d: strip meta labels
DEFAULT_OUT_SYN2 = Path("data/processed/split_assignments_syn2.parquet")
STRIP_RULE = ("DM-4d (DECISIONS 2026-12-21): synthetic TRAINING names have the generator meta labels removed before "
              "features: seq/session/counter labels are dropped and the seq/session parts of dash-joined labels are "
              "removed; data labels and fixed prefixes ('up', 'd') stay (ml.synthetic.strip_meta mode 'remove'). The "
              "data-carrying filter (len(sub) <= 10 dropped) is re-applied AFTER stripping, then dedupe on the new "
              "qname, then the same cap. qname_orig keeps the original generator name. Held-out profiles are not "
              "stripped and not used.")


def strip_and_refilter(df: pd.DataFrame, min_pos_sub_len: int = 10) -> tuple[pd.DataFrame, dict]:
    """Strip meta labels from synthetic positives, rebuild qname from the stripped sub, re-apply the
    data-carrying filter and dedupe. Returns per-profile counts before / after the filter / after dedupe."""
    if df["profile_id"].isin(HOLDOUT_PROFILES).any():
        raise ValueError("held-out profiles must not be stripped or used here")
    d = df.copy()
    if "qname_orig" not in d.columns:
        d["qname_orig"] = d["qname"]
    rng = random.Random(0)                      # 'remove' mode draws nothing; kept for the signature
    d["sub"] = [strip_meta(sb, pid, "remove", rng) for sb, pid in zip(d["sub"], d["profile_id"])]
    d["qname"] = d["sub"] + "." + d["registered_domain"]
    before = d["profile_id"].value_counts()
    d = d.drop(columns=[POS_LEN_MARK], errors="ignore")
    d, finfo = apply_pos_len_filter(d, min_pos_sub_len)
    after_f = d["profile_id"].value_counts()
    n = len(d)
    d = d.drop_duplicates("qname").reset_index(drop=True)
    after_d = d["profile_id"].value_counts()
    d["meta_stripped"] = True
    per = {str(p): {"before": int(before.get(p, 0)), "after_refilter": int(after_f.get(p, 0)),
                    "after_dedupe": int(after_d.get(p, 0))} for p in sorted(before.index)}
    return d, {"rule": STRIP_RULE, "rows_in": int(len(df)), "dropped_by_refilter": finfo["positive_rows_dropped"],
               "dedupe_removed": int(n - len(d)), "rows_out": int(len(d)), "by_profile": per}


# ----------------------------------------------------------------- probe helper
def _roles(profile_id: str, n_labels: int) -> list:
    """Role of each label of a sub, from the generator's explicit layout."""
    from sim.exfil_sim import PROFILES_BY_ID
    p = PROFILES_BY_ID[profile_id]
    fixed = [seg for seg in p.layout if seg != ("data",)]
    n_data = n_labels - len(fixed) if ("data",) in p.layout else 0
    roles = []
    for seg in p.layout:
        if seg == ("data",):
            roles += ["data"] * n_data
        elif "data" in seg:
            roles.append(("dash", seg))
        else:
            roles.append(("meta", seg))
    if len(roles) != n_labels:
        raise ValueError(f"{profile_id}: cannot map {n_labels} labels to layout")
    return roles


def strip_meta(sub: str, profile_id: str, mode: str, rng: random.Random) -> str:
    """mode 'remove': drop seq/session/counter labels (and their parts of dash labels; the fixed prefix stays);
       mode 'randomize': replace seq/counter by a random 1-4 digit number and session by 8 random base36 chars."""
    labels = sub.split(".")
    out = []
    alphabet = "0123456789abcdefghijklmnopqrstuvwxyz"

    def val(tok):
        if tok in ("seq", "counter"):
            return str(rng.randrange(0, 10 ** rng.randint(1, 4)))
        if tok == "session":
            return "".join(rng.choice(alphabet) for _ in range(8))
        raise ValueError(tok)

    for lab, role in zip(labels, _roles(profile_id, len(labels))):
        if role == "data":
            out.append(lab)
        elif role[0] == "meta":
            seg = role[1]
            if seg == ("prefix",):
                out.append(lab)
            elif mode == "randomize":
                out.append("-".join(val(t) for t in seg))
        else:  # dash label: meta parts then data (no '-' inside meta values)
            seg = role[1]
            n_meta = len(seg) - 1
            parts = lab.split("-", n_meta)
            data = parts[n_meta]
            if mode == "remove":
                out.append(data)
            else:
                out.append("-".join([val(t) for t in seg if t != "data"] + [data]))
    return ".".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", type=Path, default=DEFAULT_SAMPLE)
    ap.add_argument("--holdout", type=Path, default=DEFAULT_HOLDOUT)
    ap.add_argument("--dc", type=Path, default=DEFAULT_DC)
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--strip-meta", action="store_true", help="DM-4d: strip generator meta labels from training names")
    args = ap.parse_args(argv)
    args.out = args.out or (DEFAULT_OUT_SYN2 if args.strip_meta else DEFAULT_OUT_SYN)
    dc = pd.read_parquet(args.dc)
    www = dc[WWW_MARK].iloc[0]
    mpl = int(dc[POS_LEN_MARK].iloc[0])
    syn_raw = load_generator_jsonl(args.sample)
    hold_raw = load_generator_jsonl(args.holdout)
    syn, i_syn = prepare(syn_raw, www, mpl)
    hold, i_hold = prepare(hold_raw, www, mpl)
    i_strip = None
    if args.strip_meta:
        syn = syn[~syn["profile_id"].isin(HOLDOUT_PROFILES)].reset_index(drop=True)
        syn, i_strip = strip_and_refilter(syn, mpl)
    out, info = build_syn_assignments(dc, syn, hold)
    out.to_parquet(args.out, index=False)
    sample_man = json.loads(Path(str(args.sample) + ".manifest.json").read_text(encoding="utf-8"))
    hold_man = json.loads(Path(str(args.holdout) + ".manifest.json").read_text(encoding="utf-8"))
    dc_man = json.loads(Path("data/processed/split_manifest_dc.json").read_text(encoding="utf-8"))
    manifest = {
        "based_on": {"file": str(args.dc).replace("\\", "/"), "sha256": file_sha256(args.dc),
                     "assignment_sha256": dc_man["assignment_sha256"]},
        "www_rule": www, "min_pos_sub_len": mpl,
        "generator": {"script": "sim/exfil_sim.py", "version": sample_man["generator_version"],
                      "script_sha256": file_sha256(Path("sim/exfil_sim.py"))},
        "synthetic_sample": {"file": str(args.sample).replace("\\", "/"), "sha256": file_sha256(args.sample),
                             "manifest_output_sha256": sample_man["output_sha256"], "seed": sample_man["seed"],
                             "params": {k: sample_man[k] for k in ("sessions_per_profile", "payload_min",
                                                                   "payload_max", "encodings", "zones")},
                             "transform": i_syn},
        "strip_meta": i_strip,
        "holdout": {"file": str(args.holdout).replace("\\", "/"), "sha256": file_sha256(args.holdout),
                    "manifest_output_sha256": hold_man["output_sha256"], "seed": hold_man["seed"],
                    "profiles": list(HOLDOUT_PROFILES), "split": SPLIT_HOLDOUT, "transform": i_hold,
                    "note": "never used in DM-4c (training/selection/thresholds); evaluated once later with a new benign set"},
        **info,
    }
    mp = Path(str(args.out).replace("split_assignments", "split_manifest")).with_suffix(".json")
    mp.write_text(json.dumps(manifest, indent=1, default=str), encoding="utf-8")
    print(json.dumps({k: manifest[k] for k in ("cap", "qname_clashes_dropped", "counts", "synthetic_train_by_profile",
                                               "holdout_by_profile", "assignment_sha256")}, indent=1))
    print("transform sample:", json.dumps({k: i_syn[k] for k in ("rows_in", "rows_out", "dedupe_rows_removed")}),
          "pos_len dropped", i_syn["pos_len_filter"]["positive_rows_dropped"])
    print("transform holdout:", json.dumps({k: i_hold[k] for k in ("rows_in", "rows_out", "dedupe_rows_removed")}),
          "pos_len dropped", i_hold["pos_len_filter"]["positive_rows_dropped"])
    print(f"wrote {args.out} and {mp}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
