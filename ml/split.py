"""DM-4 grouped split (DECISIONS 2026-12-07 and 2026-12-14, CR-002).

Pool for training/validation (and the benign test split, which DM-4 never reads for metrics):
- positives  = GraphTunnel tunnel/ (role train_val, label 1; dns2tcp-key already excluded by DM-2)
- negatives  = GraphTunnel normal/ (role train_val, label 0)  +  lab benign (ml/lab_benign.py)

Rules
1. Dedupe BEFORE splitting: one row per qname. A qname present in both benign sources is
   kept once, as source "graphtunnel_benign" (the dataset row), and counted.
2. Positives are grouped by tool family. The tunnel/ families only go to train/val (the
   positive test set is unkownTunnel/, role test_unknown). The validation family is fixed
   by a documented, result-independent rule: the family whose row count is closest to
   15% of all train_val positives. The others are train.
3. Negatives (both sources together) are grouped by registered domain and split 70/15/15
   (train/val/test) with a fixed seed: groups are shuffled, then each group goes to the split
   with the largest remaining deficit, weighted per source, so each source is ~70/15/15 too.
   The same registered domain therefore never appears in two splits, across both sources.
4. Rows outside the pool keep their DM-2 role: test_unknown, robustness. Robustness rows whose
   qname is also in the pool (train/val/test) are moved to "robustness_excluded_overlap", so
   robustness never shares a qname with training.
5. Assertions: no group and no qname in more than one split (pool), no qname shared between
   pool and test_unknown/robustness. Assignment file + sha256 are saved.

CLI: .venv/Scripts/python -m ml.split  -> data/processed/split_assignments.parquet + split_manifest.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

SPLIT_VERSION = "dm4-1"
SEED = 1234
NEG_RATIOS = {"train": 0.70, "val": 0.15, "test": 0.15}
POS_VAL_SHARE = 0.15

SRC_GT_BENIGN = "graphtunnel_benign"
SRC_GT_TUNNEL = "graphtunnel_tunnel"
SRC_LAB_BENIGN = "lab_benign"

DEFAULT_GT = Path("data/processed/graphtunnel_queries.parquet")
DEFAULT_LAB = Path("data/processed/lab_benign_queries.parquet")
DEFAULT_OUT = Path("data/processed/split_assignments.parquet")          # www rule "keep" (DM-4 run 1)
DEFAULT_OUT_WWW = Path("data/processed/split_assignments_www.parquet")  # www rule "drop_and_strip"

# www artifact rule (DECISIONS 2026-12-20): drop benign rows whose sub is exactly 'www';
# strip ONE trailing 'www' label from tunnel (label 1) subs. Same transform for every split/role.
WWW_RULES = ("drop_and_strip", "keep")
DEFAULT_WWW_RULE = "drop_and_strip"
WWW_MARK = "www_rule"

ASSIGN_COLUMNS = ["qname", "qname_orig", "sub", "registered_domain", "label", "source", "tool_family",
                  "group", "split", "meta_session", WWW_MARK, "min_pos_sub_len"]


# Data-carrying positives (DECISIONS 2026-12-21): after the www rule, positive rows whose sub has
# <= MIN_POS_SUB_LEN characters (len(sub), dots included, i.e. feature sub_len) are dropped. Benign untouched.
# 0 = off. Default 10 per DECISIONS (keep positives with len(sub) >= 11).
DEFAULT_MIN_POS_SUB_LEN = 10
POS_LEN_MARK = "min_pos_sub_len"
DEFAULT_OUT_DC = Path("data/processed/split_assignments_dc.parquet")  # drop_and_strip + min_pos_sub_len 10


def assignments_path(www_rule: str, min_pos_sub_len: int = 0) -> Path:
    if www_rule not in WWW_RULES:
        raise ValueError(f"unknown www rule {www_rule!r}; expected one of {WWW_RULES}")
    if min_pos_sub_len < 0:
        raise ValueError("min_pos_sub_len must be >= 0")
    if min_pos_sub_len == 0:
        return DEFAULT_OUT_WWW if www_rule == "drop_and_strip" else DEFAULT_OUT
    if www_rule == "drop_and_strip" and min_pos_sub_len == DEFAULT_MIN_POS_SUB_LEN:
        return DEFAULT_OUT_DC
    return Path(f"data/processed/split_assignments_{www_rule}_pos{min_pos_sub_len}.parquet")


def apply_pos_len_filter(df: pd.DataFrame, min_pos_sub_len: int = DEFAULT_MIN_POS_SUB_LEN) -> tuple[pd.DataFrame, dict]:
    """Drop POSITIVE rows with len(sub) <= min_pos_sub_len (0 = off). Benign rows are never touched.
    Idempotent (a filter). Marks the frame with column min_pos_sub_len."""
    if min_pos_sub_len < 0:
        raise ValueError("min_pos_sub_len must be >= 0")
    d = df.copy()
    info: dict = {"min_pos_sub_len": int(min_pos_sub_len), "rule": "drop label-1 rows with len(sub) <= N; 0 = off"}
    if min_pos_sub_len > 0:
        short = (d["label"] == 1) & (d["sub"].str.len() <= min_pos_sub_len)
        info["positive_rows_dropped"] = int(short.sum())
        if "tool_family" in d.columns:
            info["dropped_by_family"] = {str(k): int(v) for k, v in
                                         d.loc[short, "tool_family"].fillna("?").value_counts().sort_index().items()}
            kept = d.loc[(d["label"] == 1) & ~short, "tool_family"].fillna("?").value_counts().sort_index()
            info["kept_by_family"] = {str(k): int(v) for k, v in kept.items()}
        d = d[~short].copy()
    else:
        info["positive_rows_dropped"] = 0
    d[POS_LEN_MARK] = int(min_pos_sub_len)
    return d, info


def manifest_path(assign_path: Path) -> Path:
    return assign_path.with_name(assign_path.stem.replace("split_assignments", "split_manifest") + ".json")


def apply_www_rule(df: pd.DataFrame, rule: str = DEFAULT_WWW_RULE) -> tuple[pd.DataFrame, dict]:
    """Apply the www artifact rule to a frame with qname, sub, registered_domain, label.

    drop_and_strip:
      - label 0 rows with sub == 'www' are dropped;
      - label 1 rows whose last sub label is 'www' lose exactly that one label
        ('a.b.www' -> 'a.b', 'www.x.www' -> 'www.x'); qname is rebuilt as sub + '.' + registered_domain
        and the original is kept in qname_orig;
      - label 1 rows whose sub becomes empty (sub was exactly 'www') are dropped and counted.
    Idempotent: a frame already marked with this rule (column www_rule) is returned unchanged.
    De-duplication after the transform is the caller's job (see build_assignments).
    """
    if rule not in WWW_RULES:
        raise ValueError(f"unknown www rule {rule!r}")
    d = df.copy()
    if "qname_orig" not in d.columns:
        d["qname_orig"] = d["qname"]
    if WWW_MARK in d.columns and len(d) and (d[WWW_MARK] == rule).all():
        return d, {"rule": rule, "already_applied": True}
    info: dict = {"rule": rule, "rows_in": int(len(d))}
    if rule == "keep":
        d[WWW_MARK] = rule
        return d, info
    neg_www = (d["label"] == 0) & (d["sub"] == "www")
    info["benign_bare_www_dropped"] = int(neg_www.sum())
    d = d[~neg_www].copy()
    pos = d["label"] == 1
    ends = pos & d["sub"].str.endswith(".www")
    bare = pos & (d["sub"] == "www")
    info["positive_dot_www_stripped"] = int(ends.sum())
    info["positive_not_ending_www_unchanged"] = int((pos & ~ends & ~bare).sum())
    d.loc[ends, "sub"] = d.loc[ends, "sub"].str[:-4]
    d.loc[ends, "qname"] = d.loc[ends, "sub"] + "." + d.loc[ends, "registered_domain"]
    info["positive_empty_after_strip_dropped"] = int(bare.sum())
    d = d[~bare].copy()
    d[WWW_MARK] = rule
    info["rows_out"] = int(len(d))
    return d, info


class LeakageError(AssertionError):
    pass


# ----------------------------------------------------------------- core helpers
def choose_val_family(pos_counts: dict[str, int], share: float = POS_VAL_SHARE) -> str:
    """Family whose row count is closest to `share` of all positives (ties -> name order)."""
    total = sum(pos_counts.values())
    target = share * total
    return min(sorted(pos_counts), key=lambda f: abs(pos_counts[f] - target))


def assign_groups(group_source_counts: pd.DataFrame, ratios: dict[str, float], seed: int) -> dict[str, str]:
    """Assign every group (index) to a split.

    group_source_counts: DataFrame index=group, columns=sources, values=row counts.
    Greedy over a seeded shuffle: each group goes to the split maximizing
    sum_s (n_gs / N_s) * (ratio_split - assigned_split_s / N_s).
    """
    names = list(ratios)
    r = np.array([ratios[n] for n in names], dtype=float)
    counts = group_source_counts.to_numpy(dtype=float)
    tot = counts.sum(axis=0)
    tot[tot == 0] = 1.0
    order = np.random.default_rng(seed).permutation(len(counts))
    assigned = np.zeros((len(names), counts.shape[1]))
    out: dict[str, str] = {}
    groups = group_source_counts.index.to_numpy()
    for i in order:
        w = counts[i] / tot                       # share of each source this group carries
        deficit = r[:, None] - assigned / tot      # per split, per source
        k = int(np.argmax((deficit * w).sum(axis=1)))
        assigned[k] += counts[i]
        out[groups[i]] = names[k]
    return out


def assignment_sha256(df: pd.DataFrame) -> str:
    """sha256 over sorted 'qname<TAB>label<TAB>split' lines (order independent)."""
    lines = sorted(f"{q}\t{l}\t{s}" for q, l, s in zip(df["qname"], df["label"], df["split"]))
    h = hashlib.sha256()
    for ln in lines:
        h.update(ln.encode("utf-8", "surrogatepass") + b"\n")
    return h.hexdigest()


def check_no_leakage(df: pd.DataFrame) -> dict:
    """Raise LeakageError if a group or qname crosses splits. Returns a small report."""
    pool = df[df["split"].isin(["train", "val", "test"])]
    g = pool.groupby("group")["split"].nunique()
    bad_g = g[g > 1]
    if len(bad_g):
        raise LeakageError(f"{len(bad_g)} groups in more than one split, e.g. {list(bad_g.index[:5])}")
    used = df[df["split"] != "robustness_excluded_overlap"]  # excluded rows are never used
    q = used.groupby("qname")["split"].nunique()
    bad_q = q[q > 1]
    if len(bad_q):
        raise LeakageError(f"{len(bad_q)} qnames in more than one split, e.g. {list(bad_q.index[:5])}")
    dup = pool["qname"].duplicated().sum()
    if dup:
        raise LeakageError(f"{dup} duplicate qnames inside the pool")
    return {"groups_checked": int(len(g)), "qnames_checked": int(len(q)), "violations": 0}


# ----------------------------------------------------------------- build
def build_assignments(gt: pd.DataFrame, lab: pd.DataFrame, seed: int = SEED,
                      ratios: dict[str, float] | None = None,
                      www_rule: str = DEFAULT_WWW_RULE,
                      min_pos_sub_len: int = 0) -> tuple[pd.DataFrame, dict]:
    ratios = ratios or NEG_RATIOS
    info: dict = {"www_rule": www_rule, "min_pos_sub_len": int(min_pos_sub_len)}
    # www rule, then positive length filter (all roles alike), then dedupe, then split
    gt, info["www_transform_graphtunnel"] = apply_www_rule(gt, www_rule)
    lab, info["www_transform_lab"] = apply_www_rule(lab, www_rule)
    if "role" in gt.columns and min_pos_sub_len > 0:
        short = (gt["label"] == 1) & (gt["sub"].str.len() <= min_pos_sub_len)
        by_role = {str(r): int(n) for r, n in gt.loc[short, "role"].value_counts().sort_index().items()}
    else:
        by_role = {}
    gt, info["pos_len_filter_graphtunnel"] = apply_pos_len_filter(gt, min_pos_sub_len)
    info["pos_len_filter_graphtunnel"]["dropped_by_role"] = by_role
    lab, info["pos_len_filter_lab"] = apply_pos_len_filter(lab, min_pos_sub_len)
    if "role" in gt.columns:
        before = len(gt)
        vc0 = gt["role"].value_counts()
        gt = gt.drop_duplicates(["qname", "label", "role"])
        info["dedupe_after_www_transform_graphtunnel_rows_removed"] = int(before - len(gt))
        info["dedupe_after_www_transform_graphtunnel_by_role"] = {
            str(r): int(vc0[r] - gt["role"].value_counts().get(r, 0)) for r in vc0.index}

    tv = gt[gt["role"] == "train_val"]
    pos = tv[tv["label"] == 1].copy()
    gtn = tv[tv["label"] == 0].copy()
    pos["source"] = SRC_GT_TUNNEL
    gtn["source"] = SRC_GT_BENIGN
    lab["source"] = SRC_LAB_BENIGN
    lab["tool_family"] = None
    for d in (pos, gtn):
        d["meta_session"] = None
    lab = lab[lab["label"] == 0]

    # 1. dedupe before splitting
    info["dedupe"] = {
        "graphtunnel_train_val_duplicate_qnames": int(tv["qname"].duplicated().sum()),
        "lab_duplicate_qnames": int(lab["qname"].duplicated().sum()),
    }
    tv = tv.drop_duplicates("qname")
    lab = lab.drop_duplicates("qname")
    in_both = lab["qname"].isin(set(gtn["qname"]))
    info["dedupe"]["lab_qnames_also_in_graphtunnel_benign_dropped_from_lab"] = int(in_both.sum())
    lab = lab[~in_both]
    clash = set(lab["qname"]) & set(pos["qname"])
    if clash:
        raise LeakageError(f"{len(clash)} lab benign qnames are also tunnel positives")
    lab_tunnel_domain = int((lab["registered_domain"] == "ggy666.tk").sum())
    info["dedupe"]["lab_rows_under_tunnel_domain"] = lab_tunnel_domain

    neg = pd.concat([gtn, lab], ignore_index=True)
    neg["group"] = "dom:" + neg["registered_domain"]
    pos["group"] = "fam:" + pos["tool_family"]

    # 2. positives by family
    pos_counts = pos["tool_family"].value_counts().to_dict()
    val_family = choose_val_family(pos_counts)
    pos["split"] = np.where(pos["tool_family"] == val_family, "val", "train")
    info["positives"] = {"family_rows": {k: int(v) for k, v in sorted(pos_counts.items())},
                         "val_family": val_family,
                         "rule": f"family with row count closest to {POS_VAL_SHARE:.0%} of positives"}

    # 3. negatives by registered domain, both sources together
    gsc = neg.groupby(["group", "source"]).size().unstack(fill_value=0).sort_index()
    gmap = assign_groups(gsc, ratios, seed)
    neg["split"] = neg["group"].map(gmap)
    info["negatives"] = {"groups": int(len(gsc)),
                         "groups_in_both_sources": int((gsc > 0).all(axis=1).sum()) if gsc.shape[1] > 1 else 0,
                         "ratios": ratios, "seed": seed}

    pool = pd.concat([pos, neg], ignore_index=True)

    # 4. outside the pool
    rest = gt[gt["role"].isin(["test_unknown", "robustness"])].copy()
    rest["source"] = np.where(rest["label"] == 1, "graphtunnel_" + rest["role"] + "_tunnel",
                              "graphtunnel_" + rest["role"] + "_benign")
    rest["group"] = np.where(rest["label"] == 1, "fam:" + rest["tool_family"].fillna(""),
                             "dom:" + rest["registered_domain"])
    rest["meta_session"] = None
    rest["split"] = rest["role"]
    pool_q = set(pool["qname"])
    overlap = rest["qname"].isin(pool_q)
    tu_overlap = int((overlap & (rest["role"] == "test_unknown")).sum())
    if tu_overlap:
        raise LeakageError(f"{tu_overlap} test_unknown qnames are in the training pool")
    rb_mask = overlap & (rest["role"] == "robustness")
    rb_lab = rest["qname"].isin(set(lab["qname"])) & (rest["role"] == "robustness")
    rest.loc[rb_mask, "split"] = "robustness_excluded_overlap"
    info["robustness_excluded_overlap"] = {
        "rows": int(rb_mask.sum()),
        "by_label": {str(k): int(v) for k, v in rest[rb_mask]["label"].value_counts().sort_index().items()},
        "overlapping_lab_benign": int(rb_lab.sum()),
        "rule": "robustness qname also in train/val/test pool -> excluded from robustness",
    }
    # registered-domain overlap of robustness benign with the train negatives (reported only)
    train_doms = set(neg.loc[neg["split"] == "train", "registered_domain"])
    rb_b = rest[(rest["split"] == "robustness") & (rest["label"] == 0)]
    info["robustness_benign_regdomain_overlap_with_train"] = {
        "rows": int(rb_b["registered_domain"].isin(train_doms).sum()),
        "domains": int(len(set(rb_b["registered_domain"]) & train_doms)),
        "note": "reported only; robustness wildcard is benign hard-case data used after freezing",
    }

    out = pd.concat([pool, rest], ignore_index=True)[ASSIGN_COLUMNS]
    out["label"] = out["label"].astype("int8")
    info["leakage_check"] = check_no_leakage(out)
    info["counts"] = {
        f"{s}|{src}|{l}": int(n) for (s, src, l), n in
        out.groupby(["split", "source", "label"]).size().items()
    }
    info["assignment_sha256"] = assignment_sha256(out)
    return out, info


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def load_assignments(path: Path = DEFAULT_OUT, expected_sha256: str | None = None) -> pd.DataFrame:
    df = pd.read_parquet(path)
    if expected_sha256 is not None:
        got = assignment_sha256(df)
        if got != expected_sha256:
            raise LeakageError(f"split assignment hash {got} != expected {expected_sha256}")
    return df


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="DM-4 grouped split")
    ap.add_argument("--gt", type=Path, default=DEFAULT_GT)
    ap.add_argument("--lab", type=Path, default=DEFAULT_LAB)
    ap.add_argument("--out", type=Path, default=None, help="default depends on --www-rule")
    ap.add_argument("--seed", type=int, default=SEED)
    ap.add_argument("--www-rule", choices=WWW_RULES, default=DEFAULT_WWW_RULE)
    ap.add_argument("--min-pos-sub-len", type=int, default=DEFAULT_MIN_POS_SUB_LEN,
                    help="drop positives with len(sub) <= N after the www rule; 0 = off (default 10, DECISIONS 2026-12-21)")
    args = ap.parse_args(argv)
    args.out = args.out or assignments_path(args.www_rule, args.min_pos_sub_len)

    gt = pd.read_parquet(args.gt)
    lab = pd.read_parquet(args.lab)
    out, info = build_assignments(gt, lab, seed=args.seed, www_rule=args.www_rule,
                                  min_pos_sub_len=args.min_pos_sub_len)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    out.to_parquet(args.out, index=False)
    here = Path(__file__).resolve().parent.parent
    manifest = {
        "split_version": SPLIT_VERSION,
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "group_key": {"positive": "tool_family", "negative": "registered_domain (both benign sources together)"},
        "inputs": {"graphtunnel": {"path": args.gt.as_posix(), "sha256": _sha256(args.gt)},
                   "lab_benign": {"path": args.lab.as_posix(), "sha256": _sha256(args.lab)}},
        **info,
        "output": {"path": args.out.as_posix(), "sha256_file": _sha256(args.out), "rows": int(len(out))},
        "source_sha256": {"ml/split.py": _sha256(here / "ml/split.py")},
        "versions": {"python": sys.version.split()[0], "pandas": pd.__version__, "numpy": np.__version__},
    }
    man = manifest_path(args.out)
    man.write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    print(json.dumps({k: manifest[k] for k in ("www_rule", "www_transform_graphtunnel", "www_transform_lab",
                                                "min_pos_sub_len", "pos_len_filter_graphtunnel",
                                                "dedupe_after_www_transform_graphtunnel_rows_removed", "positives", "negatives", "dedupe",
                                                "robustness_excluded_overlap",
                                                "robustness_benign_regdomain_overlap_with_train",
                                                "leakage_check", "counts", "assignment_sha256")}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
