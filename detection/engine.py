"""Load the pinned model and give per-query verdicts (contract sections 6.1 and 8).

P0 walking skeleton: per-query model (M1) and allowlist only. The M2 window rule
(features/window.py) is not connected yet; the server role does that in V-4/V-5.

A .joblib file is a pickle: loading it can run code. The SHA-256 is therefore checked
first, on the same bytes that are then loaded.
"""

from __future__ import annotations

import hashlib
import io
import json
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import sklearn
import yaml

from common.domain import split_qname
from features import FEATURE_NAMES, FEATURE_SPEC_VERSION
from features.build import build_feature_rows

ENGINE_VERSION = "0.1.0"
TOP_FEATURES = 5


class DetectionConfigError(RuntimeError):
    """The model or its config is not what was pinned. Detection must not start."""


@dataclass(frozen=True)
class Verdict:
    severity: str  # HIGH | MEDIUM | INFO
    registered_domain: str
    p_exfil: float
    allowlisted: bool
    top_features: list[dict[str, Any]]


class Detector:
    def __init__(self, model: Any, model_id: str, t_med: float, t_high: float,
                 allowlist: frozenset[str], scoring: dict[str, str]) -> None:
        self._model = model
        self.model_id = model_id
        self.t_med, self.t_high = t_med, t_high
        self.allowlist = allowlist
        self.scoring = scoring
        self._top = np.argsort(model.feature_importances_)[::-1][:TOP_FEATURES]
        self._positive = list(model.classes_).index(1)

    def judge(self, qnames: Sequence[str]) -> list[Verdict | None]:
        """One verdict per name; None = below t_med, or no subdomain (never scored).

        Only names go in, so process data cannot influence a verdict.
        """
        names = [split_qname(q) for q in qnames]
        candidates = [i for i, n in enumerate(names) if n.sub]
        out: list[Verdict | None] = [None] * len(names)
        if not candidates:
            return out
        rows = np.asarray(build_feature_rows([names[i].qname for i in candidates]), dtype=float)
        scores = self._model.predict_proba(rows)[:, self._positive]
        for i, row, p in zip(candidates, rows, scores):
            if p < self.t_med:
                continue
            domain = names[i].registered_domain
            allowed = domain in self.allowlist
            severity = "INFO" if allowed else "HIGH" if p >= self.t_high else "MEDIUM"
            top = [{"name": FEATURE_NAMES[k], "value": float(row[k])} for k in self._top]
            out[i] = Verdict(severity, domain, float(p), allowed, top)
        return out


def _require(ok: bool, message: str) -> None:
    if not ok:
        raise DetectionConfigError(message)


def load_detector(config_path: Path, root: Path) -> Detector:
    """Paths inside the config are relative to `root`. Raises DetectionConfigError."""
    config_bytes = config_path.read_bytes()
    cfg = yaml.safe_load(config_bytes)
    _require(isinstance(cfg, dict), "detection config is not a mapping")
    missing = {"model_dir", "model_id", "model_sha256", "t_med", "t_high", "allowlist_path"} - cfg.keys()
    _require(not missing, f"detection config lacks {sorted(missing)}")

    model_dir = root / cfg["model_dir"]
    manifest = json.loads((model_dir / "manifest.json").read_text(encoding="utf-8"))
    _require(manifest["model_id"] == cfg["model_id"], "model_id differs from the pinned one")
    _require(manifest["model_sha256"] == cfg["model_sha256"], "manifest hash differs from the pinned one")
    _require(manifest["feature_spec_version"] == FEATURE_SPEC_VERSION, "feature spec version differs")
    _require(tuple(manifest["feature_names"]) == tuple(FEATURE_NAMES), "feature names or order differ")
    _require(manifest["library_versions"]["scikit-learn"] == sklearn.__version__,
             "scikit-learn version differs from the one used for training")
    thresholds = {k: cfg[k] for k in ("t_med", "t_high")}
    _require(manifest["thresholds"] == thresholds, "thresholds differ from the manifest")
    _require(0 < cfg["t_med"] <= cfg["t_high"] <= 1, "thresholds must satisfy 0 < t_med <= t_high <= 1")

    model_bytes = (model_dir / "model.joblib").read_bytes()
    _require(hashlib.sha256(model_bytes).hexdigest() == cfg["model_sha256"],
             "model.joblib differs from the pinned hash")
    model = joblib.load(io.BytesIO(model_bytes))

    allowlist: frozenset[str] = frozenset()
    if cfg["allowlist_path"] is not None:
        lines = (root / cfg["allowlist_path"]).read_text(encoding="utf-8").splitlines()
        allowlist = frozenset(x.strip().lower() for x in lines if x.strip() and not x.startswith("#"))
    return Detector(model, cfg["model_id"], cfg["t_med"], cfg["t_high"], allowlist, {
        "scorer": "rf", "model_id": cfg["model_id"], "model_sha256": cfg["model_sha256"],
        "feature_spec_version": FEATURE_SPEC_VERSION,
        "detection_config_sha256": hashlib.sha256(config_bytes).hexdigest(),
        "engine_version": ENGINE_VERSION,
    })
