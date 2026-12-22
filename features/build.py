"""Turn qnames (agent events or dataset rows) into the contract 7.2 feature table.

One path for everyone: training (ml/), the server (detection/) and replay (eval/)
all go qname -> common.domain.split_qname -> features.lexical.lexical_vector.

Input discipline (contract 7.2 "ห้ามเป็น input ของโมเดล"):
- The only accepted input columns are ALLOWED_INPUT_COLUMNS = ("qname", "sub").
  Anything else (source_host, IPs, qtype, rcode, TTL, sizes, label, process fields,
  agent_id, registered_domain, timestamps, ...) raises ForbiddenInputError, so a
  caller cannot leak extra columns into the feature table by accident.
- Every feature is computed from ONE row only. Nothing is fitted, scaled or
  normalized over rows; scaling for B-LR belongs inside the DM-4 pipeline, on train.

The stdlib functions (features_for_qname, build_feature_rows) need no pandas, so
the agent and the detection library can use them. build_feature_frame and the CLI
import pandas lazily.

CLI (writes data/processed/features.parquet + features_manifest.json):
    .venv/Scripts/python -m features.build
Metadata kept for DM-4 (label, role, ...) is stored with the prefix METADATA_PREFIX
("meta__"). Use feature_matrix(table) to get the model input: it returns exactly
FEATURE_NAMES in order and nothing else.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

from common.domain import normalize_qname, split_qname
from features.lexical import FEATURE_NAMES, FEATURE_SPEC_VERSION, lexical_vector

if TYPE_CHECKING:  # pragma: no cover
    import pandas as pd

ALLOWED_INPUT_COLUMNS: tuple[str, ...] = ("qname", "sub")

# Known forbidden inputs, only to give a clearer error message. The allow-list above
# is what actually decides: ANY column not in it is refused, listed here or not.
FORBIDDEN_INPUT_HINTS: frozenset[str] = frozenset({
    "source_host", "src_ip", "dst_ip", "ip", "client_ip", "server_ip",
    "qtype", "rcode", "status", "ttl", "answer", "answers", "response_size",
    "packet_size", "size", "length", "frame_len", "udp_len",
    "label", "role", "tool_family", "capture", "origin_folder", "origin_file",
    "registered_domain", "has_non_ascii", "ts_utc", "timestamp",
    "agent_id", "event_id", "process", "pid", "guid", "image_path", "name",
})

METADATA_PREFIX = "meta__"
# DM-2 columns copied to the output table (prefixed) so DM-4 can split and label.
# They are NOT features and must never be passed to a model.
METADATA_COLUMNS: tuple[str, ...] = (
    "qname", "sub", "label", "role", "tool_family", "capture",
    "registered_domain", "origin_file", "has_non_ascii",
)

DEFAULT_INPUT = Path("data/processed/graphtunnel_queries.parquet")
DEFAULT_OUTPUT = Path("data/processed/features.parquet")


class ForbiddenInputError(ValueError):
    """Raised when a caller passes anything other than qname/sub to the feature builder."""


def check_input_columns(columns: Iterable[str]) -> list[str]:
    """Return the columns if all are allowed; raise ForbiddenInputError otherwise."""
    cols = [str(c) for c in columns]
    bad = [c for c in cols if c not in ALLOWED_INPUT_COLUMNS]
    if bad:
        known = sorted(c for c in bad if c.lower() in FORBIDDEN_INPUT_HINTS)
        raise ForbiddenInputError(
            f"feature input may only contain {ALLOWED_INPUT_COLUMNS}; refused {bad}"
            + (f" (forbidden model inputs per contract 7.2: {known})" if known else "")
        )
    if not cols:
        raise ForbiddenInputError(f"feature input needs one of {ALLOWED_INPUT_COLUMNS}")
    return cols


def _check_normalized_sub(sub: str) -> None:
    """A `sub` given without its qname must already be in contract 7.1 form."""
    if sub != normalize_qname(sub) or sub.startswith("."):
        raise ValueError(f"sub is not normalized per contract 7.1: {sub!r}")


def resolve_sub(qname: str | None = None, sub: str | None = None) -> str:
    """The contract 7.1 `sub` from a raw qname (preferred) and/or an already-split sub.

    If both are given they must agree, so a stale or hand-edited `sub` column is caught.
    """
    if qname is None and sub is None:
        raise ForbiddenInputError("need qname or sub")
    if qname is None:
        _check_normalized_sub(sub)  # type: ignore[arg-type]
        return sub  # type: ignore[return-value]
    derived = split_qname(qname).sub
    if sub is not None and sub != derived:
        raise ValueError(f"sub {sub!r} does not match split_qname({qname!r}).sub = {derived!r}")
    return derived


def features_for_qname(name: str) -> dict[str, int | float]:
    """Features of one raw qname exactly as an agent event carries it (any case, trailing dot, spaces)."""
    return dict(zip(FEATURE_NAMES, lexical_vector(resolve_sub(qname=name))))


def build_feature_rows(records: Iterable[str | Mapping[str, Any]]) -> list[tuple[int | float, ...]]:
    """Feature tuples for records that are qname strings or dicts with only qname/sub keys."""
    rows = []
    for rec in records:
        if isinstance(rec, str):
            rows.append(lexical_vector(resolve_sub(qname=rec)))
            continue
        check_input_columns(rec.keys())
        rows.append(lexical_vector(resolve_sub(qname=rec.get("qname"), sub=rec.get("sub"))))
    return rows


def build_feature_frame(df: "pd.DataFrame") -> "pd.DataFrame":
    """Feature table (columns = FEATURE_NAMES, same index) for a frame with only qname/sub columns.

    Each unique input value is computed once and mapped back; this is memoization of a
    per-row pure function, not a statistic over rows, so every row's value is identical
    to features_for_qname on that row alone.
    """
    import pandas as pd

    cols = check_input_columns(df.columns)
    if "qname" in cols:
        uniq_q = pd.unique(df["qname"])
        q_to_sub = {q: split_qname(q).sub for q in uniq_q}
        subs = df["qname"].map(q_to_sub)
        if "sub" in cols:
            mismatch = subs != df["sub"]
            if mismatch.any():
                i = mismatch.idxmax()
                raise ValueError(
                    f"{int(mismatch.sum())} rows: sub does not match split_qname(qname).sub, "
                    f"e.g. qname={df.at[i, 'qname']!r} sub={df.at[i, 'sub']!r} expected {subs.at[i]!r}"
                )
    else:
        subs = df["sub"]
        for s in pd.unique(subs):
            _check_normalized_sub(s)

    uniq_s = pd.unique(subs)
    vec = {s: lexical_vector(s) for s in uniq_s}
    out = pd.DataFrame([vec[s] for s in subs], columns=list(FEATURE_NAMES), index=df.index)
    float_cols = {"mean_label_len", "sub_entropy", "digit_ratio", "alpha_ratio", "other_ratio",
                  "hex_ratio", "vowel_ratio", "unique_char_ratio"}
    return out.astype({c: ("float64" if c in float_cols else "int64") for c in FEATURE_NAMES})


def feature_matrix(table: "pd.DataFrame") -> "pd.DataFrame":
    """Exactly the model input columns, in contract order. Metadata columns are never returned."""
    missing = [c for c in FEATURE_NAMES if c not in table.columns]
    if missing:
        raise KeyError(f"feature table is missing {missing}")
    return table[list(FEATURE_NAMES)]


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def main(argv: list[str] | None = None) -> int:
    """Build data/processed/features.parquet from the DM-2 Parquet."""
    import numpy as np
    import pandas as pd
    import pyarrow as pa

    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    ap.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = ap.parse_args(argv)

    t0 = time.perf_counter()
    src = pd.read_parquet(args.input)
    t_read = time.perf_counter() - t0

    t1 = time.perf_counter()
    # Only qname (+ sub, for a consistency check) goes into the builder.
    feats = build_feature_frame(src[["qname", "sub"]])
    t_feat = time.perf_counter() - t1

    meta = src[[c for c in METADATA_COLUMNS if c in src.columns]].add_prefix(METADATA_PREFIX)
    out = pd.concat([feats, meta], axis=1)
    overlap = set(feats.columns) & set(meta.columns)
    assert not overlap, overlap

    table = pa.Table.from_pandas(out, preserve_index=False)
    table = table.replace_schema_metadata({
        **(table.schema.metadata or {}),
        b"feature_spec_version": FEATURE_SPEC_VERSION.encode(),
        b"feature_names": json.dumps(list(FEATURE_NAMES)).encode(),
        b"metadata_prefix": METADATA_PREFIX.encode(),
    })
    args.output.parent.mkdir(parents=True, exist_ok=True)
    import pyarrow.parquet as pq
    pq.write_table(table, args.output)
    t_total = time.perf_counter() - t0

    here = Path(__file__).resolve().parent
    manifest = {
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "feature_spec_version": FEATURE_SPEC_VERSION,
        "feature_names": list(FEATURE_NAMES),
        "metadata_columns": [METADATA_PREFIX + c for c in METADATA_COLUMNS if c in src.columns],
        "input": {"path": args.input.as_posix(), "sha256": _sha256(args.input), "rows": len(src)},
        "output": {"path": args.output.as_posix(), "sha256": _sha256(args.output), "rows": len(out)},
        "rows_by_role_label": {f"{r}/{l}": int(n) for (r, l), n in
                               src.groupby(["role", "label"]).size().items()},
        "unique_subs": int(src["sub"].nunique()),
        "seconds": {"read": round(t_read, 2), "features": round(t_feat, 2), "total": round(t_total, 2)},
        "source_sha256": {p: _sha256(here.parent / p) for p in
                          ("features/lexical.py", "features/build.py", "common/domain.py")},
        "versions": {"python": sys.version.split()[0], "pandas": pd.__version__,
                     "numpy": np.__version__, "pyarrow": pa.__version__},
        "note": "per-row features only; nothing fitted over rows. meta__* columns are not model inputs.",
    }
    man_path = args.output.with_name(args.output.stem + "_manifest.json")
    man_path.write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    print(json.dumps({k: manifest[k] for k in ("input", "output", "rows_by_role_label",
                                                "unique_subs", "seconds")}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
