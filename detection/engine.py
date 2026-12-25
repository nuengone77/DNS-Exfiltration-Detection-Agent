"""Load the pinned model and give per-query verdicts (contract sections 6.1 and 8).

detection/pipeline.py turns the verdicts into alerts and adds the time-window rule (M2).

A .joblib file is a pickle: loading it can run code. The SHA-256 is therefore checked
first, on the same bytes that are then loaded. On Linux the files must also not be
writable by other accounts.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat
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
from features.window import WindowConfig, WindowTracker

ENGINE_VERSION = "0.3.0"  # 0.3.0: non-ASCII names are judged by their bytes (CR-001)
TOP_FEATURES = 5
_KEYS = {"model_dir", "model_id", "model_sha256", "manifest_sha256", "t_med", "t_high", "allowlist_path",
         "windows_s", "v_min", "f_min", "m2_high_enabled", "max_names_per_window", "max_names_per_agent",
         "incident_gap_s"}


class DetectionConfigError(RuntimeError):
    """The model or its config is not what was pinned. Detection must not start."""


@dataclass(frozen=True)
class Verdict:
    severity: str | None  # HIGH | MEDIUM | INFO; None = below t_med, no alert
    registered_domain: str
    p_exfil: float
    allowlisted: bool
    top_features: list[dict[str, Any]]


class Detector:
    def __init__(self, model: Any, model_id: str, t_med: float, t_high: float,
                 allowlist: frozenset[str], scoring: dict[str, str],
                 window_config: WindowConfig, allowlist_sha256: str | None = None,
                 incident_gap_s: int = 120, info: dict[str, Any] | None = None) -> None:
        self._model = model
        self.model_id = model_id
        self.t_med, self.t_high = t_med, t_high
        self.allowlist = allowlist
        self.scoring = scoring
        self.window_config = window_config
        self.allowlist_sha256 = allowlist_sha256
        self.incident_gap_s = incident_gap_s  # display only (contract section 6.2)
        self.info = info or {}  # GET /api/v1/model
        self._top = np.argsort(model.feature_importances_)[::-1][:TOP_FEATURES]
        self._positive = list(model.classes_).index(1)

    def new_windows(self) -> WindowTracker:
        return WindowTracker(self.window_config, self.allowlist)

    def judge(self, qnames: Sequence[str]) -> list[Verdict | None]:
        """One verdict per name; None = no subdomain, so it is never scored.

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
            domain = names[i].registered_domain
            allowed = domain in self.allowlist
            if p < self.t_med:
                out[i] = Verdict(None, domain, float(p), allowed, [])
                continue
            severity = "INFO" if allowed else "HIGH" if p >= self.t_high else "MEDIUM"
            top = [{"name": FEATURE_NAMES[k], "value": float(row[k])} for k in self._top]
            out[i] = Verdict(severity, domain, float(p), allowed, top)
        return out


def _require(ok: bool, message: str) -> None:
    if not ok:
        raise DetectionConfigError(message)


def _read(path: Path) -> bytes:
    if os.name == "posix":
        for p in (path, path.parent):
            _require(not p.stat().st_mode & (stat.S_IWGRP | stat.S_IWOTH),
                     f"{p.name} can be changed by other accounts (chmod go-w)")
    return path.read_bytes()


def load_detector(config_path: Path, root: Path) -> Detector:
    """Paths inside the config are relative to `root`. Raises DetectionConfigError for any problem."""
    try:
        return _load(config_path, root)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, yaml.YAMLError) as e:
        raise DetectionConfigError(f"detection files are missing or malformed ({type(e).__name__})") from e


def _load(config_path: Path, root: Path) -> Detector:
    config_bytes = _read(config_path)
    cfg = yaml.safe_load(config_bytes)
    _require(isinstance(cfg, dict), "detection config is not a mapping")
    _require(cfg.keys() == _KEYS, f"detection config: missing or unknown settings {sorted(cfg.keys() ^ _KEYS)}")
    _require(isinstance(cfg["m2_high_enabled"], bool), "m2_high_enabled must be true or false")

    model_dir = root / cfg["model_dir"]
    manifest_bytes = _read(model_dir / "manifest.json")
    _require(hashlib.sha256(manifest_bytes).hexdigest() == cfg["manifest_sha256"],
             "manifest.json differs from the pinned hash")
    manifest = json.loads(manifest_bytes)
    _require(manifest["model_id"] == cfg["model_id"], "model_id differs from the pinned one")
    _require(manifest["model_sha256"] == cfg["model_sha256"], "manifest hash differs from the pinned one")
    _require(manifest["feature_spec_version"] == FEATURE_SPEC_VERSION, "feature spec version differs")
    _require(tuple(manifest["feature_names"]) == tuple(FEATURE_NAMES), "feature names or order differ")
    _require(manifest["library_versions"]["scikit-learn"] == sklearn.__version__,
             "scikit-learn version differs from the one used for training")
    thresholds = {k: cfg[k] for k in ("t_med", "t_high")}
    _require(manifest["thresholds"] == thresholds, "thresholds differ from the manifest")
    _require(0 < cfg["t_med"] <= cfg["t_high"] <= 1, "thresholds must satisfy 0 < t_med <= t_high <= 1")

    window_config = WindowConfig(
        t_med=cfg["t_med"], windows_s=tuple(cfg["windows_s"]), v_min=cfg["v_min"], f_min=cfg["f_min"],
        high_enabled=cfg["m2_high_enabled"], max_names_per_window=cfg["max_names_per_window"],
        max_names_per_agent=cfg["max_names_per_agent"])
    gap = cfg["incident_gap_s"]
    _require(type(gap) is int and gap > 0, "incident_gap_s must be a whole number above 0")
    _require(cfg["max_names_per_window"] is not None, "max_names_per_window must be set on a server")

    allowlist, allowlist_sha256 = _load_allowlist(root, cfg["allowlist_path"])

    model_bytes = _read(model_dir / "model.joblib")
    _require(hashlib.sha256(model_bytes).hexdigest() == cfg["model_sha256"],
             "model.joblib differs from the pinned hash")
    try:
        model = joblib.load(io.BytesIO(model_bytes))
    except Exception as e:  # unpickling can raise anything
        raise DetectionConfigError(f"model.joblib cannot be loaded ({type(e).__name__})") from e
    _require(model.n_features_in_ == len(FEATURE_NAMES) and 1 in model.classes_, "the model does not fit the features")
    return Detector(model, cfg["model_id"], cfg["t_med"], cfg["t_high"], allowlist, {
        "scorer": "rf", "model_id": cfg["model_id"], "model_sha256": cfg["model_sha256"],
        "feature_spec_version": FEATURE_SPEC_VERSION,
        "detection_config_sha256": hashlib.sha256(config_bytes).hexdigest(),
        "engine_version": ENGINE_VERSION,
    }, window_config, allowlist_sha256, gap, _describe(manifest))


def _describe(manifest: dict[str, Any]) -> dict[str, Any]:
    """What the dashboard shows about the model, all from the pinned manifest."""
    result = manifest["validation_metrics"]
    return {
        **{k: manifest[k] for k in ("model_id", "model_sha256", "created_utc", "algorithm", "feature_spec_version",
                                    "thresholds")},
        "training_data": [f"{d['name']}: {d['version_or_date']}" for d in manifest["training_data"]],
        "validation": {"pr_auc": result["pr_auc"], **{
            f"{measure}_at_{t}": result[f"at_{t}"][measure]
            for t in ("t_med", "t_high") for measure in ("recall", "fpr", "precision")}},
        # The warnings say how far the validation numbers can be trusted, so they belong next to them.
        "known_limitations": [*manifest["warnings"], *manifest["known_limitations"]],
    }


def _load_allowlist(root: Path, path: str | None) -> tuple[frozenset[str], str | None]:
    if path is None:
        return frozenset(), None
    data = _read(root / path)
    lines = (x.strip().lower() for x in data.decode("utf-8").splitlines())
    domains = frozenset(x for x in lines if x and not x.startswith("#"))
    # www.example.com would never match anything: only registered domains are compared.
    wrong = sum(split_qname(d).registered_domain != d for d in domains)
    _require(not wrong, f"allowlist: {wrong} lines are not registered domains")
    return domains, hashlib.sha256(data).hexdigest()
