# Model card: rf_fs1.0_20261221_dc

Random Forest, one DNS query name at a time (M1). Label 1 = DNS tunnel traffic (tunnel/C2/shell tools), not file exfiltration specifically. Frozen for DM-5 at 2026-12-21T06:43:06+00:00; see manifest 'frozen' and 'test_split_used'.

## WARNINGS
- Validation positives (one family) are separable by a single feature (sub_len, max_label_len, mean_label_len, sub_entropy, unique_char_ratio, sub_num_labels: AUC >= 0.999), so validation is an easy case for a simple length rule; see the grouped-CV numbers for harder families.

## Files
- model.joblib sha256 `564ad4d734dd8426bc9ed06c47ef776210d98b45c48a9989db2b5beb1320184f` (314547 bytes). joblib is pickle: verify the hash before loading.
- scikit-learn 1.10.0 must be used to load it.

## Inputs
The 16 lexical features of contract 7.2 (FEATURE_SPEC_VERSION 1.0), computed from the subdomain only by features/build.py. Not used: qtype, TTL, sizes, IPs, process fields, agent_id, the registered domain.

## Training data
- GraphTunnel / DNS-Tunnel-Datasets: tunnel/ (dnscat2, DNS-shell, iodine, tuns in train; dnspot = validation family) and normal/. Cite the dataset and the GraphTunnel paper (IEEE 10636232); raw data is not redistributed.
- Lab benign: Sysmon Event ID 22 from one Windows lab VM, NAT, no attack code, automated browsing sessions (round 1..15), 2026-12-07..14. Own data.
- Split: positives by tool family, negatives by registered domain (both sources together) 70/15/15, seed 1234, assignment sha256 `e3bfa9afc41b2d5159a792abb2d6aee8f972ba559c46f29ea0eed9fa41e1be86`.
- www rule: `drop_and_strip`: benign rows whose sub is exactly 'www' are dropped and one trailing 'www' label is stripped from GraphTunnel tunnel subs before features, in every split (train/val/test/test_unknown/robustness); stripped rows whose sub becomes empty are dropped; dedupe after the transform.
- Positive filter: min_pos_sub_len = 10 (positives with len(sub) <= N dropped after the www rule, all positive sets; benign untouched; label 1 = data-carrying tunnel queries only, DECISIONS 2026-12-21)

| split | source | label | rows |
|---|---|---|---|
| test | graphtunnel_benign | 0 | 1880 |
| test | lab_benign | 0 | 1905 |
| train | graphtunnel_benign | 0 | 8777 |
| train | graphtunnel_tunnel | 1 | 108868 |
| train | lab_benign | 0 | 8887 |
| val | graphtunnel_benign | 0 | 1881 |
| val | graphtunnel_tunnel | 1 | 26680 |
| val | lab_benign | 0 | 1903 |

## Hyperparameters (grouped CV on train, by mean recall at FPR <= 1%; PR-AUC secondary)
`{'n_estimators': 200, 'max_features': 'sqrt', 'max_depth': 6, 'min_samples_leaf': 20, 'class_weight': 'balanced_subsample'}`, random_state=1234; CV recall@FPR1% 0.7497 +- 0.4329; CV PR-AUC 0.9919 +- 0.0134

Per held-out family (grouped CV on train, per-fold threshold at FPR 1% on that fold's benign): DNS-shell recall 0.0000 / PR-AUC 0.9688, dnscat2 recall 1.0000 / PR-AUC 0.9999, iodine recall 0.9989 / PR-AUC 0.9989, tuns recall 1.0000 / PR-AUC 1.0000

## Thresholds (FROZEN 2026-12-21T06:43:06+00:00)
- t_med = 0.0589 (lowest with FPR <= 1%): recall 1.0000, FPR 0.0098, precision 0.9986
- t_high = 0.6306 (t_high = lowest threshold whose precision >= 0.95 at assumed attack prevalence 1:100 (pi = 1/101; precision = TPR*pi / (TPR*pi + FPR*(1-pi))), computed from pooled out-of-fold leave-one-family-out grouped-CV scores on train; revised rule, DECISIONS 2026-12-21 'Threshold selection rule' (revised) and 'Model for DM-5' (docs/plan_latest.md section 21)). On validation: recall 1.0000, FPR 0.0000, precision 1.0000. On train OOF: recall 0.3955, FPR 0.00017, precision at 1:100 0.9588. (The DM-4 validation-precision rule gave 1.41e-05 < t_med and was replaced.)

Information only (validation design undecided), thresholds from pooled out-of-fold grouped-CV scores on train: t_med_oof = 0.05769, t_high_oof = 1.946e-05, t_high at assumed prevalence 1:100 = 0.6306.

## Validation metrics
- PR-AUC 1.0000, ROC-AUC 1.0000 (validation positives = one unseen tool family, dnspot)
- graphtunnel_benign: n_neg 1881, FPR@t_med 0.0011, ROC-AUC 1.0000
- lab_benign: n_neg 1903, FPR@t_med 0.0184, ROC-AUC 1.0000
- non_www_benign_all_sources: n_neg 3784, FPR@t_med 0.0098, ROC-AUC 1.0000
- graphtunnel_benign_non_www: n_neg 1881, FPR@t_med 0.0011, ROC-AUC 1.0000
- lab_benign_non_www: n_neg 1903, FPR@t_med 0.0184, ROC-AUC 1.0000

## Feature importances (impurity based)
- max_label_len: 0.2799
- mean_label_len: 0.2766
- sub_len: 0.1776
- unique_char_ratio: 0.0888
- alpha_ratio: 0.0795
- sub_entropy: 0.0404
- digit_ratio: 0.0143
- longest_digit_run: 0.0141
- hex_ratio: 0.0124
- charset_base32: 0.0076
- charset_b64url: 0.0036
- other_ratio: 0.0020
- longest_consonant_run: 0.0013
- charset_hex: 0.0012
- sub_num_labels: 0.0007
- vowel_ratio: 0.0001

## Baselines on the same validation set
- B-rule: PR-AUC nan, recall@t_med 1.0000, FPR@t_med 0.0000
- B-LR: PR-AUC 1.0000, recall@t_med 1.0000, FPR@t_med 0.0098
- B-GBM: PR-AUC 1.0000, recall@t_med 1.0000, FPR@t_med 0.0098

## Known limitations
- Positives are 5 tool families in one dataset, all under one registered domain (ggy666.tk); their subs end in the label 'www' (a capture-setup artifact). The drop_and_strip rule removes it for training; models trained with 'keep' learned it as a shortcut (docs/reports/DM-4_training_report.md).
- Validation positives are a single unseen family (dnspot); numbers for other unseen tools may differ (test_unknown is DM-5).
- GraphTunnel benign (normal/) is a domain crawler: ~77% of its usable subs are exactly 'www'.
- Lab benign comes from a single lab machine and is browser-heavy (msedge.exe ~99.6% of unique qnames); Edge built-in DNS/DoH was disabled for the collection, so its names went through the OS resolver.
- CR-001 (non-ASCII bytes in qnames) is still pending; iodine rows with raw bytes were kept unescaped.
- Upper/lower case is removed by contract 7.1 normalization, which discards a cue used by some tunnel tools.
- Class balance in train/val (~75% positives) is unlike real networks; hypothetical precision at low prevalence is a calculation only.
- Per-query model (M1) only; no time-window behaviour.
- Models with suffix _dc were trained on data-carrying positives only (len(sub) > 10 after the www rule): short tunnel control/polling queries (e.g. tuns r1/r2/creset, iodine 8-char polls) are not detected per query by design and are left to window (M2) behaviour (DECISIONS 2026-12-21).
