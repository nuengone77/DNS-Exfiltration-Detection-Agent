# Model card: rf_fs1.0_20261220_www

Random Forest, one DNS query name at a time (M1). Label 1 = DNS tunnel traffic (tunnel/C2/shell tools), not file exfiltration specifically. Validation numbers only; the test split was NOT used.

## WARNINGS
- t_high (0.0006) < t_med (0.956): the DECISIONS rule 'lowest threshold with precision >= 0.95' depends on the validation class balance (26680 pos / 3784 neg) and is reached while FPR = 0.102. HIGH would be wider than MEDIUM. Reported as computed; humans must decide the rule before DM-6.
- Validation positives (one family) are separable by a single feature (sub_len, max_label_len, mean_label_len, sub_entropy, unique_char_ratio, sub_num_labels: AUC >= 0.999), so validation is an easy case for a simple length rule; see the grouped-CV numbers for harder families.
- RF validation recall at t_med is only 0.000 (t_med = 0.9557): some benign names score above every validation positive. Do not deploy this model/threshold pair without a human decision.

## Files
- model.joblib sha256 `2e9101b8ecfbbb6d13e1ba41510888bd6165e22432a3bdddde4a7913e64462e0` (2027859 bytes). joblib is pickle: verify the hash before loading.
- scikit-learn 1.10.0 must be used to load it.

## Inputs
The 16 lexical features of contract 7.2 (FEATURE_SPEC_VERSION 1.0), computed from the subdomain only by features/build.py. Not used: qtype, TTL, sizes, IPs, process fields, agent_id, the registered domain.

## Training data
- GraphTunnel / DNS-Tunnel-Datasets: tunnel/ (dnscat2, DNS-shell, iodine, tuns in train; dnspot = validation family) and normal/. Cite the dataset and the GraphTunnel paper (IEEE 10636232); raw data is not redistributed.
- Lab benign: Sysmon Event ID 22 from one Windows lab VM, NAT, no attack code, automated browsing sessions (round 1..15), 2026-12-07..14. Own data.
- Split: positives by tool family, negatives by registered domain (both sources together) 70/15/15, seed 1234, assignment sha256 `ec96959bb61bc0a21900620c59af9d93f1c5a3f161bc4374191cf114d3eec4dd`.
- www rule: `drop_and_strip`: benign rows whose sub is exactly 'www' are dropped and one trailing 'www' label is stripped from GraphTunnel tunnel subs before features, in every split (train/val/test/test_unknown/robustness); stripped rows whose sub becomes empty are dropped; dedupe after the transform.

| split | source | label | rows |
|---|---|---|---|
| test | graphtunnel_benign | 0 | 1880 |
| test | lab_benign | 0 | 1905 |
| train | graphtunnel_benign | 0 | 8777 |
| train | graphtunnel_tunnel | 1 | 152696 |
| train | lab_benign | 0 | 8887 |
| val | graphtunnel_benign | 0 | 1881 |
| val | graphtunnel_tunnel | 1 | 26680 |
| val | lab_benign | 0 | 1903 |

## Hyperparameters (grouped CV on train, by PR-AUC)
`{'n_estimators': 100, 'max_depth': None, 'min_samples_leaf': 1, 'max_features': 'sqrt', 'class_weight': None}`, random_state=1234; CV PR-AUC 0.9391 +- 0.0595

Per held-out family (grouped CV on train): DNS-shell PR-AUC 0.9624, dnscat2 PR-AUC 0.9932, iodine PR-AUC 0.9624, tuns PR-AUC 0.8383

## Thresholds (validation)
- t_med = 0.9557 (lowest with FPR <= 1%): recall 0.0000, FPR 0.0090, precision 0.0000
- t_high = 0.0006 (lowest with precision >= 0.95): recall 1.0000, FPR 0.1023, precision 0.9857

Information only (validation design undecided), thresholds from pooled out-of-fold grouped-CV scores on train: t_med_oof = 0.9465, t_high_oof = 0.0003175, t_high at assumed prevalence 1:100 = inf.

## Validation metrics
- PR-AUC 0.9885, ROC-AUC 0.9739 (validation positives = one unseen tool family, dnspot)
- graphtunnel_benign: n_neg 1881, FPR@t_med 0.0085, ROC-AUC 0.9799
- lab_benign: n_neg 1903, FPR@t_med 0.0095, ROC-AUC 0.9679
- non_www_benign_all_sources: n_neg 3784, FPR@t_med 0.0090, ROC-AUC 0.9739
- graphtunnel_benign_non_www: n_neg 1881, FPR@t_med 0.0085, ROC-AUC 0.9799
- lab_benign_non_www: n_neg 1903, FPR@t_med 0.0095, ROC-AUC 0.9679

## Feature importances (impurity based)
- mean_label_len: 0.2260
- max_label_len: 0.2018
- sub_len: 0.1774
- digit_ratio: 0.0908
- alpha_ratio: 0.0618
- longest_digit_run: 0.0548
- sub_entropy: 0.0539
- hex_ratio: 0.0431
- other_ratio: 0.0278
- unique_char_ratio: 0.0138
- sub_num_labels: 0.0131
- charset_base32: 0.0110
- longest_consonant_run: 0.0089
- vowel_ratio: 0.0067
- charset_b64url: 0.0055
- charset_hex: 0.0035

## Baselines on the same validation set
- B-rule: PR-AUC nan, recall@t_med 1.0000, FPR@t_med 0.0000
- B-LR: PR-AUC 0.9982, recall@t_med 0.9634, FPR@t_med 0.0098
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
