# Model card: rf_fs1.0_20261214

Random Forest, one DNS query name at a time (M1). Label 1 = DNS tunnel traffic (tunnel/C2/shell tools), not file exfiltration specifically. Validation numbers only; the test split was NOT used.

## WARNINGS
- t_high (1.79e-06) < t_med (0.0872): the DECISIONS rule 'lowest threshold with precision >= 0.95' depends on the validation class balance (26680 pos / 10479 neg) and is reached while FPR = 0.116. HIGH would be wider than MEDIUM. Reported as computed; humans must decide the rule before DM-6.
- Validation positives (one family) are separable by a single feature (sub_len, max_label_len, sub_entropy, sub_num_labels, mean_label_len, longest_consonant_run: AUC >= 0.999), so validation recall is saturated; see the grouped-CV numbers for harder families.

## Files
- model.joblib sha256 `6b146ff62716c05f18e5f1bc518d5b1700e03c1e4f93b6af8d0027ed8e0e9fd9` (937355 bytes). joblib is pickle: verify the hash before loading.
- scikit-learn 1.10.0 must be used to load it.

## Inputs
The 16 lexical features of contract 7.2 (FEATURE_SPEC_VERSION 1.0), computed from the subdomain only by features/build.py. Not used: qtype, TTL, sizes, IPs, process fields, agent_id, the registered domain.

## Training data
- GraphTunnel / DNS-Tunnel-Datasets: tunnel/ (dnscat2, DNS-shell, iodine, tuns in train; dnspot = validation family) and normal/. Cite the dataset and the GraphTunnel paper (IEEE 10636232); raw data is not redistributed.
- Lab benign: Sysmon Event ID 22 from one Windows lab VM, NAT, no attack code, automated browsing sessions (round 1..15), 2026-12-07..14. Own data.
- Split: positives by tool family, negatives by registered domain (both sources together) 70/15/15, seed 1234, assignment sha256 `6a6646b31be0da02875821d715000f5edf17861eca66193d3a0557627655450e`.
- www rule: `keep`.

| split | source | label | rows |
|---|---|---|---|
| test | graphtunnel_benign | 0 | 8338 |
| test | lab_benign | 0 | 2142 |
| train | graphtunnel_benign | 0 | 38906 |
| train | graphtunnel_tunnel | 1 | 152696 |
| train | lab_benign | 0 | 9996 |
| val | graphtunnel_benign | 0 | 8337 |
| val | graphtunnel_tunnel | 1 | 26680 |
| val | lab_benign | 0 | 2142 |

## Hyperparameters (grouped CV on train, by PR-AUC)
`{'n_estimators': 300, 'max_depth': 10, 'min_samples_leaf': 5, 'max_features': 'sqrt', 'class_weight': 'balanced'}`, random_state=1234; CV PR-AUC 0.9841 +- 0.0132

Per held-out family (grouped CV on train): DNS-shell PR-AUC 0.9799, dnscat2 PR-AUC 0.9992, iodine PR-AUC 0.9927, tuns PR-AUC 0.9647

## Thresholds (validation)
- t_med = 0.0872 (lowest with FPR <= 1%): recall 1.0000, FPR 0.0099, precision 0.9961
- t_high = 0.0000 (lowest with precision >= 0.95): recall 1.0000, FPR 0.1160, precision 0.9564

## Validation metrics
- PR-AUC 0.9994, ROC-AUC 0.9997 (validation positives = one unseen tool family, dnspot)
- graphtunnel_benign: n_neg 8337, FPR@t_med 0.0038, ROC-AUC 0.9997
- lab_benign: n_neg 2142, FPR@t_med 0.0336, ROC-AUC 1.0000
- non_www_benign_all_sources: n_neg 3699, FPR@t_med 0.0281, ROC-AUC 0.9992
- graphtunnel_benign_non_www: n_neg 1795, FPR@t_med 0.0178, ROC-AUC 0.9985
- lab_benign_non_www: n_neg 1904, FPR@t_med 0.0378, ROC-AUC 1.0000

## Feature importances (impurity based)
- sub_num_labels: 0.3005
- sub_len: 0.1869
- sub_entropy: 0.0996
- digit_ratio: 0.0897
- longest_digit_run: 0.0839
- max_label_len: 0.0682
- mean_label_len: 0.0397
- longest_consonant_run: 0.0393
- alpha_ratio: 0.0360
- unique_char_ratio: 0.0213
- hex_ratio: 0.0207
- charset_base32: 0.0057
- other_ratio: 0.0042
- vowel_ratio: 0.0031
- charset_b64url: 0.0009
- charset_hex: 0.0000

## Baselines on the same validation set
- B-rule: PR-AUC nan, recall@t_med 1.0000, FPR@t_med 0.0000
- B-LR: PR-AUC 1.0000, recall@t_med 1.0000, FPR@t_med 0.0097
- B-GBM: PR-AUC 1.0000, recall@t_med 1.0000, FPR@t_med 0.0099

## Known limitations
- Positives are 5 tool families in one dataset, all under one registered domain (ggy666.tk) and almost all subs end in the label 'www' (see the www experiment in docs/reports/DM-4_training_report.md).
- Validation positives are a single unseen family (dnspot); numbers for other unseen tools may differ (test_unknown is DM-5).
- GraphTunnel benign (normal/) is a domain crawler: ~77% of its usable subs are exactly 'www'.
- Lab benign comes from a single lab machine and is browser-heavy (msedge.exe ~99.6% of unique qnames); Edge built-in DNS/DoH was disabled for the collection, so its names went through the OS resolver.
- CR-001 (non-ASCII bytes in qnames) is still pending; iodine rows with raw bytes were kept unescaped.
- Upper/lower case is removed by contract 7.1 normalization, which discards a cue used by some tunnel tools.
- Class balance in train/val (~75% positives) is unlike real networks; hypothetical precision at low prevalence is a calculation only.
- Per-query model (M1) only; no time-window behaviour.
