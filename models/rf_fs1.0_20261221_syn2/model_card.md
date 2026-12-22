# Model card: rf_fs1.0_20261221_syn2

RF on the 16 contract features; GraphTunnel tunnel families + synthetic generator names with the meta labels stripped (DM-4d). NOT frozen; no test set used.

## Files
- model.joblib sha256 `e9862823f357fd4fffec04e893d82c60703521d1026295adda8513afa421dac6` (3527696 bytes). joblib is pickle: verify before loading.

## Selection
- variant: unweighted; params `{'n_estimators': 200, 'max_features': 'sqrt', 'max_depth': 16, 'min_samples_leaf': 5, 'class_weight': 'balanced_subsample'}`, random_state 1234
- LOGO mean recall at FPR 1%: 0.8141; worst syn:P16_s14_pfx_up_2lab 0.0000
- per group: DNS-shell 1.000, dnscat2 1.000, iodine 0.000, syn:P02_s12_seq_sess 0.292, syn:P04_s24_sess 0.933, syn:P05_s32_plain 0.998, syn:P06_s48_seq 0.999, syn:P07_s63_full 0.998, syn:P08_s20_pfx_up 0.992, syn:P10_s16_2lab 0.999, syn:P11_s24_2lab_sess 0.999, syn:P13_s20_4lab 1.000, syn:P15_s40_seqsess_dash 0.999, syn:P16_s14_pfx_up_2lab 0.000, tuns 1.000
- DM-4-comparable 4-fold GraphTunnel LOGO mean: 0.5849

## Thresholds (not frozen)
- t_med = 0.6563 (pooled OOF benign); validation-based 0.2278
- t_high = inf (DECISIONS rule); max OOF precision at 1:100 0.807 (recall 0.0237)

## Strip rule
- DM-4d (DECISIONS 2026-12-21): synthetic TRAINING names have the generator meta labels removed before features: seq/session/counter labels are dropped and the seq/session parts of dash-joined labels are removed; data labels and fixed prefixes ('up', 'd') stay (ml.synthetic.strip_meta mode 'remove'). The data-carrying filter (len(sub) <= 10 dropped) is re-applied AFTER stripping, then dedupe on the new qname, then the same cap. qname_orig keeps the original generator name. Held-out profiles are not stripped and not used.

## Data
- split assignment sha256 `2ff733349fb44548e35ec069569b9b6dac5101a9b040a3220af0a414fd5b9c64`; generator G-1.0 sample sha256 `10042472283eba68f01df65cb058b45f9c1b6144fc1bb833337a309033604be7`; held out P03_s16_seqdash, P09_s20_pfx_d, P12_s30_3lab, P14_s10_counter (seed 98765, not used)
