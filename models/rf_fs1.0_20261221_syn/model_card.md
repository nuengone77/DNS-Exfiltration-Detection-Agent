# Model card: rf_fs1.0_20261221_syn

Random Forest, one DNS query name at a time (M1), trained with GraphTunnel tunnel families plus synthetic positives from the offline lab generator (sim/exfil_sim.py). NOT frozen; no test set used.

## WARNINGS
- t_med is taken from pooled out-of-fold benign scores (0.7549); the validation-based value would be 0.235. Validation positives (dnspot) are trivial, and the OOF benign set is ~4.7x larger than the validation benign set.
- NOT frozen for test. The held-out synthetic profiles and a NEW benign set are evaluated later, once.
- Synthetic positives come from a lab generator that does not replicate any real tool; see the artifact checks in docs/reports/DM-4c_synthetic_report.md.

## Files
- model.joblib sha256 `e8b061e1b38e192de040e905b92137aa5dbf99957baabdca6bf9cab13d3fc550` (1664663 bytes). joblib is pickle: verify the hash before loading.
- scikit-learn 1.10.0 must be used to load it.

## Inputs
The 16 lexical features of contract 7.2 (FEATURE_SPEC_VERSION 1.0) from the subdomain only.

## Training data
- GraphTunnel train families: 108868 positives (www rule + data-carrying filter).
- Synthetic: 108033 positives from 12 generator profiles (G-1.0, seed 1234, sample sha256 `10042472283eba68f01df65cb058b45f9c1b6144fc1bb833337a309033604be7`), capped at 9072 per profile.
- Benign: 17664 rows (GraphTunnel benign + lab benign), unchanged from the dc split.
- Held out (never used): P03_s16_seqdash, P09_s20_pfx_d, P12_s30_3lab, P14_s10_counter regenerated with seed 98765 (sha256 `917c519fbcb914b681139bcd90bf2f2cd858560653cfde5982f2d140cd916412`).
- Split assignment sha256 `4c841b57b1cf50c2575720fffa2e3d75a9757934b266a1e0249874e42ffeb5f3`.

## Hyperparameters (LOGO CV over 16 positive groups, mean recall at FPR <= 1%)
`{'n_estimators': 200, 'max_features': 'sqrt', 'max_depth': 10, 'min_samples_leaf': 20, 'class_weight': 'balanced_subsample'}`, random_state=1234; mean 0.7058, worst group syn:P15_s40_seqsess_dash 0.0000, PR-AUC 0.9944

Per held-out group: DNS-shell 1.000, dnscat2 1.000, iodine 0.000, syn:P01_s8_seq_sess 0.708, syn:P02_s12_seq_sess 0.006, syn:P04_s24_sess 0.998, syn:P05_s32_plain 0.997, syn:P06_s48_seq 0.822, syn:P07_s63_full 1.000, syn:P08_s20_pfx_up 0.999, syn:P10_s16_2lab 0.997, syn:P11_s24_2lab_sess 0.998, syn:P13_s20_4lab 0.998, syn:P15_s40_seqsess_dash 0.000, syn:P16_s14_pfx_up_2lab 0.000, tuns 0.770

## Thresholds (not frozen)
- t_med = 0.7549 (FPR <= 1% on pooled OOF benign); validation-based value 0.235.
- t_high = inf (OOF, precision >= 0.95 at 1:100).
- OOF at t_med: recall 0.6098, FPR 0.0100 (GT 0.0068, lab 0.0131).
- Validation (dnspot, continuity) at t_med: recall 1.0000, FPR 0.0000 (GT 0.0000, lab 0.0000).

## Feature importances (impurity based)
- sub_len: 0.2952
- max_label_len: 0.1728
- longest_digit_run: 0.1303
- sub_entropy: 0.1050
- unique_char_ratio: 0.0778
- mean_label_len: 0.0620
- digit_ratio: 0.0548
- sub_num_labels: 0.0291
- alpha_ratio: 0.0245
- other_ratio: 0.0210
- hex_ratio: 0.0072
- charset_base32: 0.0067
- longest_consonant_run: 0.0067
- vowel_ratio: 0.0040
- charset_b64url: 0.0028
- charset_hex: 0.0002

## Known limitations
- Synthetic positives are generator names, not real tools; profiles are a coverage set (label length 8-63, 1-4 data labels).
- Positive groups are 4 GraphTunnel families + 12 synthetic profiles; benign is unchanged from the dc split.
- test, test_unknown and robustness were spent in DM-5; any number on them for this model is information only.
- Per-query model (M1); short control/polling queries (<= 10 chars) are not positives by design.
- Upper/lower case is removed by contract 7.1 normalization.
