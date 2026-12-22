"""Metrics and threshold selection shared by DM-4 (validation) and DM-5 (test).

Convention: a row is predicted positive when score >= threshold.
Candidate thresholds are the distinct score values (plus +inf meaning "flag nothing").

Threshold rules (DECISIONS 2026-12-14, chosen on VALIDATION only):
- t_med  = lowest threshold whose FPR <= 1%
- t_high = lowest threshold whose precision >= 0.95
"""

from __future__ import annotations

import math

import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score


def _arr(y, s):
    y = np.asarray(y).astype(int).ravel()
    s = np.asarray(s, dtype=float).ravel()
    if y.shape != s.shape:
        raise ValueError("y and scores differ in length")
    return y, s


def counts_by_threshold(y, s):
    """Distinct thresholds (ascending) and TP/FP counts for `score >= t` at each."""
    y, s = _arr(y, s)
    order = np.argsort(-s, kind="mergesort")
    s_sorted = s[order]
    y_sorted = y[order]
    tp_cum = np.cumsum(y_sorted)
    fp_cum = np.cumsum(1 - y_sorted)
    # last index of each distinct score in descending order
    last = np.r_[np.nonzero(np.diff(s_sorted))[0], len(s_sorted) - 1]
    thr = s_sorted[last]
    tp = tp_cum[last]
    fp = fp_cum[last]
    # return ascending thresholds
    return thr[::-1], tp[::-1], fp[::-1], int(y.sum()), int((1 - y).sum())


def select_t_med(y, s, max_fpr: float = 0.01) -> float:
    """Lowest threshold with FPR <= max_fpr. +inf if no distinct score qualifies."""
    thr, tp, fp, P, N = counts_by_threshold(y, s)
    if N == 0:
        raise ValueError("no negatives: FPR undefined")
    ok = fp / N <= max_fpr + 1e-12
    return float(thr[np.argmax(ok)]) if ok.any() else math.inf


def select_t_high(y, s, min_precision: float = 0.95) -> float:
    """Lowest threshold with precision >= min_precision. +inf if none qualifies."""
    thr, tp, fp, P, N = counts_by_threshold(y, s)
    prec = tp / np.maximum(tp + fp, 1)
    ok = (tp + fp > 0) & (prec >= min_precision - 1e-12)
    return float(thr[np.argmax(ok)]) if ok.any() else math.inf


def at_threshold(y, s, t: float) -> dict:
    """Confusion counts and rates for `score >= t`."""
    y, s = _arr(y, s)
    pred = s >= t
    tp = int((pred & (y == 1)).sum())
    fp = int((pred & (y == 0)).sum())
    fn = int((~pred & (y == 1)).sum())
    tn = int((~pred & (y == 0)).sum())
    P, N = tp + fn, fp + tn
    prec = tp / (tp + fp) if tp + fp else float("nan")
    rec = tp / P if P else float("nan")
    return {
        "threshold": float(t), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": prec, "recall": rec,
        "fpr": fp / N if N else float("nan"),
        "f1": (2 * prec * rec / (prec + rec)) if tp else 0.0,
    }


def ranking_metrics(y, s) -> dict:
    y, s = _arr(y, s)
    if y.min() == y.max():
        return {"pr_auc": float("nan"), "roc_auc": float("nan"), "n_pos": int(y.sum()), "n_neg": int((1 - y).sum())}
    return {"pr_auc": float(average_precision_score(y, s)), "roc_auc": float(roc_auc_score(y, s)),
            "n_pos": int(y.sum()), "n_neg": int((1 - y).sum())}


def precision_at_prevalence(tpr: float, fpr: float, prior: float) -> float:
    """Hypothetical precision at attack prevalence `prior` (calculation, not a measurement)."""
    den = tpr * prior + fpr * (1 - prior)
    return tpr * prior / den if den else float("nan")


def prior_from_odds(benign_per_attack: float) -> float:
    """Attack prevalence pi for odds 1:n (one attack query per n benign): pi = 1 / (n + 1).
    DECISIONS 2026-12-21 uses 1:100 -> pi = 1/101."""
    if benign_per_attack <= 0:
        raise ValueError("benign_per_attack must be > 0")
    return 1.0 / (benign_per_attack + 1.0)


def select_t_high_prevalence(y, s, prior: float, min_precision: float = 0.95) -> float:
    """Lowest threshold whose precision at assumed prevalence `prior`,
    TPR*pi / (TPR*pi + FPR*(1-pi)), is >= min_precision (TP > 0 required). +inf if none qualifies.
    (DECISIONS 2026-12-21 t_high rule, applied to pooled out-of-fold grouped-CV scores on train.)"""
    thr, tp, fp, P, N = counts_by_threshold(y, s)
    if P == 0 or N == 0:
        raise ValueError("need both classes")
    prec = np.array([precision_at_prevalence(a / P, b / N, prior) for a, b in zip(tp, fp)])
    ok = (tp > 0) & (prec >= min_precision - 1e-12)
    return float(thr[np.argmax(ok)]) if ok.any() else math.inf


def wilson_interval(k: int, n: int, z: float = 1.959963984540054) -> tuple[float, float]:
    """95% Wilson score interval for a proportion k/n (for small-n caveats). (nan, nan) if n == 0."""
    if n == 0:
        return float("nan"), float("nan")
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return max(0.0, c - h), min(1.0, c + h)
