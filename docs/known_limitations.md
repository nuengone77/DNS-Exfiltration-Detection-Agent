# Known limitations of the main model (source text for the thesis)

Model: `models/rf_fs1.0_20261221_dc` (Random Forest, 16 lexical features, one query name at a time), frozen 2026-12-21.
Frozen thresholds: t_med = 0.0589 (MEDIUM), t_high = 0.6306 (HIGH).
Recorded 2026-12-22, after the students decided to stop training with synthetic data and keep this model.

Where the numbers come from:
- "DM-5 test" = the one-time evaluation of the frozen model (docs/reports/DM-5_evaluation_report.md, results/dm5/).
- "CV" = leave-one-tool-family-out cross-validation on the training data. These are models trained without that family,
  not the frozen model itself.

## L1. A new tool that behaves like DNS-shell is not separated at 1% false positives

| condition (CV, DNS-shell left out of training) | DNS-shell recall | benign FPR in that fold |
|---|---|---|
| threshold set for FPR <= 1% on that fold | 0.000 | 0.99% |
| the frozen t_med value (0.0589) | 0.9999 | **2.2%** |

- DNS-shell names score low (median 0.14, maximum 0.15), and more than 1% of the benign names in the fold score higher.
  Catching the family therefore costs more false positives than the 1% target allows.
- The frozen model had DNS-shell in its training data and flags 99.99% of those training rows. That is not evidence of
  generalisation. The limitation is about an **unseen** tool with a similar name pattern.
- HIGH does not fire for DNS-shell when it is left out (CV recall at 0.6306 = 0).

## L2. Tools that use short or medium labels are mostly missed

DM-5 test, tools never seen in training:

| tool | rows | median longest label | recall at t_med | recall at t_high |
|---|---|---|---|---|
| tcp-over-dns | 206,741 | 29 | **0.209** | 0.003 |
| ozymandns | 8,644 | 12 | **0.019** | 0.0005 |
| (for contrast) cobaltstrike | 12,886 | - | 0.983 | 0.980 |

- Cause: the training tunnels have a median longest label of 60 characters, and the model relies on length. Using only
  the 4 length features gives the same CV result as all 16 (0.7497).
- The same pattern appears on names from our own generator: recall at t_med is 0 for 8- and 12-character chunks (P01, P02)
  and 0.001 for 24-character chunks (P04), but 0.973-0.993 for 32, 48 and 63 characters (P05, P06, P07).
- 98.1% of the ozymandns rows are downstream requests. Whether they carry data was not verified, so its recall as an
  exfiltration measure is uncertain.
- Very short control queries (10 characters or fewer) were removed from the positives, so they are outside what was measured.
- An attacker can choose short labels on purpose. This is a real evasion path, not only a dataset gap.

## L3. Random-looking names of legitimate services are flagged (wildcard)

DM-5 robustness set `wildcard`: 125,649 benign names from 201 registered domains, mostly CDN and app services.

| level | benign flagged |
|---|---|
| MEDIUM (t_med) | **50.4%** |
| HIGH (t_high) | 4.4% |

- On ordinary benign test traffic the FPR at t_med is 0.53% (GraphTunnel 0.32%, lab 0.73%), so the problem is specific to
  this kind of name.
- Long random labels on a CDN and long random labels in a tunnel look the same to a per-query lexical model.
- Possible mitigation, **not built or tested**: an allowlist of registered domains (X5). It also hides tunnels that run
  through an allowed domain.
- Aggregation over time per registered domain (M2) is **not** expected to fix this. In an information-only check, about 88%
  of the wildcard windows also passed the proposed M2 rules (docs/M2_design.md, section 4).

## Consequence for alerts

- Precision at an assumed 1 attack query per 100 benign, at t_med: 0.51. At 1 per 10,000: 0.01. These are computed from
  the family-average recall (0.549) and the ordinary benign FPR (0.53%), not measured, and would be worse with
  wildcard-like traffic.
- HIGH is a narrow level. It fires mainly on dnscat2- and cobaltstrike-like names. No HIGH alert does not mean no tunnel.

## What was tried: synthetic training data (negative result)

Names from `sim/exfil_sim.py` were added to training to address L1 and L2. None of the resulting models was adopted.

| CV on the 4 GraphTunnel families | mean recall at FPR 1% | iodine |
|---|---|---|
| main model settings, no synthetic data | 0.750 | 0.999 |
| DM-4d RF, synthetic names without seq/session/counter labels | 0.585 | 0.001 |
| DM-4d LR | 0.512 | 0.0005 |
| DM-4d GBM | 0.500 | 0.0005 |

- DM-4c: the model partly learned the generator's own name layout, and iodine recall fell to 0.
- DM-4d: removing the layout labels fixed that shortcut, but iodine stayed at about 0 in all six models.
- Why iodine collapses is **not known**. It was not isolated by an experiment.
- Reports: docs/reports/DM-4c_synthetic_report.md, docs/reports/DM-4d_strip_meta_report.md.

## Limits of the evidence

- All training tunnels come from one public dataset under one domain. Lab benign comes from one machine and is about 99%
  Edge browser traffic.
- `test_unknown`, `wildcard` and the DM-5 benign test split are spent. Any later model needs new evaluation data. The
  held-out generator profiles P03, P09, P12 and P14 (seed 98765) are still unused.
