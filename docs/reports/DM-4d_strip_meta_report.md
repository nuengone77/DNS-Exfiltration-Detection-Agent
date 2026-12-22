# DM-4d: synthetic training with generator meta labels stripped, weighting, RF vs LR vs GBM

Date: 2026-12-21/22. Role: data_model. Order: coordinator DM-4d (DECISIONS 2026-12-21, docs/plan_latest.md after the DM-4c line).
Scope kept: no freeze, no test split, no sim/ edits, held-out synthetic profiles untouched and unused, older model folders unchanged
(sha256 re-checked: dc 564ad4d7..., syn e8b061e1...).

**Recommendation: DO NOT ADOPT any DM-4d model. Keep the frozen `rf_fs1.0_20261221_dc` as the main model.**
If the humans want to keep one DM-4d family for further work, LR (weighted) is the least bad (see section 9).

All numbers below were computed by `ml/train_syn2.py` (logs: `results/dm4d/grids.log`, `results/dm4d/final.log`;
data: `results/dm4d/dm4d_results.json`, `grid_*.json`, `dm4d_spent_set_info_only.json`, `dm4d_spent_set_lr_gbm_info_only.json`).

## 1. Strip + re-filter (step 1)

Rule (stored in `ml.synthetic.STRIP_RULE` and in the manifest): `strip_meta(sub, profile, "remove")` drops seq/session/counter
labels and the seq/session parts of dash-joined labels, keeps data labels and fixed prefixes (`up`, `d`); qname rebuilt as
`<stripped sub>.<registered domain>`; then the data-carrying filter (len(sub) <= 10 dropped) again; then dedupe on the new qname;
then the same cap (total synthetic <= GraphTunnel train positives 108,868, equal per profile). `qname_orig` keeps the generator name.

Synthetic sample rows (after the DM-4c www rule / filter / dedupe): 352,467 in -> 88,670 dropped by the re-filter -> 12,531 removed by
dedupe -> 251,266.

| profile | before strip | after re-filter | after dedupe | in train (cap) |
|---|---|---|---|---|
| P01_s8_seq_sess | 88,194 | 0 | 0 | 0 (profile gone: 8-char data) |
| P02_s12_seq_sess | 59,704 | 59,539 | 48,932 | 9,897 |
| P04_s24_sess | 31,094 | 31,005 | 30,385 | 9,897 |
| P05_s32_plain | 20,061 | 20,061 | 20,058 | 9,897 |
| P06_s48_seq | 15,568 | 15,553 | 15,551 | 9,897 |
| P07_s63_full | 11,318 | 11,279 | 11,278 | 9,897 |
| P08_s20_pfx_up | 37,175 | 37,146 | 35,995 | 9,897 |
| P10_s16_2lab | 22,058 | 22,027 | 21,962 | 9,897 |
| P11_s24_2lab_sess | 14,416 | 14,381 | 14,380 | 9,897 |
| P13_s20_4lab | 8,241 | 8,241 | 8,240 | 8,240 |
| P15_s40_seqsess_dash | 18,052 | 18,005 | 17,999 | 9,897 |
| P16_s14_pfx_up_2lab | 26,586 | 26,560 | 26,486 | 9,897 |

Cap = 108,868 // 11 = 9,897 per profile; synthetic train total 107,210. Held out (not stripped, not used): P03 42,288, P09 35,920,
P12 8,015, P14 73,240 (seed 98765). Split file `data/processed/split_assignments_syn2.parquet`
(file sha256 2527c064..., assignment sha256 2ff733349fb44548e35ec069569b9b6dac5101a9b040a3220af0a414fd5b9c64).

Consequence: the LOGO has **15 groups, not 16** (P01 disappears after stripping because its data chunk is 8 characters).
Train: 108,868 GraphTunnel positives, 107,210 synthetic, 17,664 benign.

## 2. Weighting (step 2)

Weighted: benign and GraphTunnel positives 1; each synthetic row `0.5 * n_GT_pos / n_syn`, recomputed on the training side of every
fit (full train: 0.50773). Verified total synthetic weight / total GT-positive weight = 0.5000. RF/LGBM get `sample_weight`, the LR
pipeline gets `lr__sample_weight` (scaler fit unweighted). Unweighted: all 1.

## 3. LOGO comparison (step 3): 15 groups, recall at FPR <= 1%, per-fold threshold

Best config per (family, variant), chosen by mean recall (ties -> PR-AUC):

| model | params | mean | worst | GT-4 groups mean | syn mean | mean fold FPR GT / lab |
|---|---|---|---|---|---|---|
| RF unweighted | depth 16, leaf 5, balanced_subsample | **0.8141** | P16 0.000 | 0.7501 | 0.8373 | 0.0072 / 0.0116 |
| RF weighted | depth 16, leaf 5, cw None | 0.8051 | P16 0.000 | 0.7501 | 0.8251 | 0.0067 / 0.0123 |
| LR weighted | C=1, balanced | 0.7862 | P02 0.000 | 0.5894 | 0.8578 | 0.0063 / 0.0124 |
| LR unweighted | C=1, balanced | 0.7781 | P02 0.000 | 0.5798 | 0.8502 | 0.0064 / 0.0122 |
| GBM unweighted | 200 trees, 15 leaves | 0.7422 | DNS-shell 0.000 | 0.5001 | 0.8303 | 0.0073 / 0.0110 |
| GBM weighted | 200 trees, 15 leaves | 0.7363 | DNS-shell 0.000 | 0.5001 | 0.8222 | 0.0072 / 0.0110 |

Per-group recall:

| group | RF unw | RF w | LR w | LR unw | GBM unw | GBM w |
|---|---|---|---|---|---|---|
| DNS-shell | 1.000 | 1.000 | 0.358 | 0.319 | 0.000 | 0.000 |
| dnscat2 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 |
| **iodine** | **0.000** | **0.000** | **0.000** | **0.000** | **0.000** | **0.000** |
| **tuns** | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 |
| P02 | 0.292 | 0.319 | 0.000 | 0.000 | 0.414 | 0.319 |
| P04 | 0.933 | 0.779 | 0.999 | 0.999 | 0.968 | 0.956 |
| P05 | 0.998 | 0.987 | 0.999 | 0.999 | 0.942 | 0.938 |
| P06 | 0.999 | 0.999 | 0.997 | 0.997 | 0.999 | 0.999 |
| P07 | 0.998 | 0.998 | 0.998 | 0.998 | 0.999 | 0.998 |
| P08 | 0.992 | 0.996 | 0.749 | 0.520 | 0.813 | 0.835 |
| P10 | 0.999 | 0.999 | 0.999 | 0.999 | 1.000 | 0.999 |
| P11 | 0.999 | 0.999 | 1.000 | 1.000 | 1.000 | 1.000 |
| P13 | 1.000 | 1.000 | 0.999 | 0.999 | 0.999 | 0.999 |
| P15 | 0.999 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 |
| P16 | 0.000 | 0.000 | 0.696 | 0.841 | 0.000 | 0.000 |

Weighting changes little: it helps LR slightly (+0.008) and hurts RF and GBM slightly. **iodine is 0 for every model and variant.**

DM-4-comparable 4-fold GraphTunnel-only LOGO (synthetic rows always on the training side; the selected config per family):
RF 0.5849 (DNS-shell 0.576, dnscat2 1.0, iodine 0.001, tuns 0.763), LR 0.5118 (0.047 / 1.0 / 0.0 / 1.0), GBM 0.5001 (0 / 1 / 0 / 1).
DM-4 run 3 (dc, no synthetic): 0.7497 (DNS-shell 0, dnscat2 1, iodine 0.9989, tuns 1). **Adding stripped synthetic data still
destroys iodine** (0.999 -> ~0), as in DM-4c.

## 4. Probes (step 4)

(b) Synthetic held-in folds (fold model with the profile held out; recall at the fold threshold) on the profile's names as trained
(stripped), as generated (meta labels present, which is what a deployed detector would see), and with the meta values randomised:

| profile | RF stripped / with-meta / randomised | LR | GBM |
|---|---|---|---|
| P02 | 0.292 / 0.000 / 0.000 | 0 / 0 / 0 | 0.414 / 0.000 / 0.001 |
| P04 | 0.933 / 0.468 / 0.470 | 0.999 / 0.999 / 1.000 | 0.968 / 0.500 / 0.499 |
| P07 | 0.998 / 0.689 / 0.694 | 0.998 / 0.996 / 0.997 | 0.999 / 0.988 / 0.988 |
| P08 | 0.992 / 0.996 / 0.997 | 0.749 / 0.266 / 0.328 | 0.813 / 0.575 / 0.567 |
| P15 | 0.999 / **0.004** / 0.006 | 1.000 / 0.985 / 0.982 | 1.000 / **0.000** / 0.000 |
| P16 | 0 / 0 / 0 | 0.696 / 0.125 / 0.156 | 0 / 0 / 0 |
| others (P05, P06, P10, P11, P13) | >= 0.998 all three | >= 0.989 | >= 0.942 |

The models were trained on stripped names, but deployed traffic keeps the seq/session labels. For the tree models those labels
make the names look benign (RF P15 0.999 -> 0.004, P04 0.93 -> 0.47). Stripping the meta at training time therefore moves the
artifact rather than removing it: the model never learns what a name with meta labels looks like. LR is much more robust here,
except for the prefix profiles P08 and P16.

Benign probe (final model, validation benign 3,784, fraction at or above the t_med OOF threshold):

| model | before | + ".0" | + ".<session8>" | + ".0.<session8>" |
|---|---|---|---|---|
| RF | 0.0011 | 0.0008 | 0.0085 | 0.0011 |
| LR | 0.0074 | 0.0069 | 0.0100 | 0.0069 |
| GBM | 0.0008 | 0.0003 | 0.0063 | 0.0005 |

The DM-4c artifact is gone: DM-4c went 6.4% after appending ".0.<session>"; now it is <= 1%.

(c) Per-source FPR. At the OOF t_med (pooled OOF FPR 1.00%): RF GT 0.90% / lab 1.09%; LR 0.76% / 1.23%; GBM 0.63% / 1.36%.
On validation at the OOF t_med: RF GT 0.00% / lab 0.21%; LR 0.11% / 1.37%; GBM 0.00% / 0.16%. Validation recall is 1.0 for all
(validation tunnels are dnscat2/tuns/iodine-like and easy, as before).

(d) Explanations. RF importances: sub_len 0.259, mean_label_len 0.210, max_label_len 0.205, unique_char_ratio 0.073,
digit_ratio 0.069, longest_digit_run 0.047 (DM-4c: longest_digit_run 0.130, now down). GBM: sub_len 0.126, max_label_len 0.114,
hex_ratio 0.102, mean_label_len 0.100. LR standardised coefficients: charset_b64url -20.1, other_ratio -14.5, sub_len +6.8,
digit_ratio +5.1, sub_entropy +3.3.

## 5. Thresholds (step 5); no fallback chosen

| family | t_med OOF | t_med val | OOF recall at t_med | t_high (DECISIONS rule, OOF, pi=1/101) | max OOF precision at 1:100 |
|---|---|---|---|---|---|
| RF (saved) | 0.6563 | 0.2278 | 0.683 | **inf (unreachable)** | 0.807 at t=0.9995, recall 0.0237, 1 FP |
| LR | 0.8527 | 0.6403 | 0.690 | 0.99976, recall 0.259 (DNS-shell 0, iodine 0, tuns 0.287) | 1.0 at t=0.99977, recall 0.257 |
| GBM | 0.9760 | 0.0796 | 0.694 | 0.99944, recall 0.580 (DNS-shell 0, iodine 0, P02/P08/P16 0) | 1.0 at t=0.99998, recall 0.030 |

The OOF t_med is far above the val-based value for every family (GBM 0.976 vs 0.080), so the threshold depends heavily on which
benign set is used. Precision at 1:100 at t_med OOF is only ~0.41 for every family.

## 6. Saved model (step 7)

`models/rf_fs1.0_20261221_syn2/`: RF unweighted, depth 16, leaf 5, balanced_subsample, random_state 1234, the best mean LOGO
recall overall. model.joblib sha256 e9862823f357fd4fffec04e893d82c60703521d1026295adda8513afa421dac6, 3,527,696 bytes.
Manifest: `test_split_used: false`, `frozen: null`, thresholds t_med 0.6563 / t_high inf, the strip rule and per-profile counts,
the weighting variant, split file and assignment sha256, generator version and sample sha, held-out sha (unused), and the source
file sha256s. A warning records that t_high is unreachable and that the humans decide.

## 7. Spent-set information (step 6): NOT unbiased estimates

These sets were already used in DM-5. The scores were computed after the model and thresholds were saved and did not influence any
choice. Recall at t_med OOF (and at t_high where finite):

| set | RF syn2 | LR syn2 | GBM syn2 | frozen dc (DM-5) |
|---|---|---|---|---|
| cobaltstrike (n 12,886) | **0.041** | 0.983 / 0.980 | 0.855 / 0.000 | 0.983 |
| dns2tcp (n 296) | 0.432 | 0.990 / 0.834 | 0.990 / 0.976 | 0.986 |
| ozymandns (n 8,644) | 0.000 | 0.019 / 0.002 | 0.000 / 0.000 | 0.019 |
| tcp-over-dns (n 206,741) | 0.789 | 0.725 / 0.000 | 0.789 / 0.410 | 0.209 |
| crossEndPoint recall (n 23,847) | **0.359** | 0.997 / 0.755 | 0.169 / 0.156 | 0.999 |
| wildcard FPR (n 125,649) | 0.204 | 0.468 / 0.066 | 0.145 / 0.091 | 0.504 |

RF and GBM lose most of cobaltstrike and crossEndPoint, which the frozen model catches. LR keeps them and gains on tcp-over-dns
(0.21 -> 0.73), but its wildcard FPR stays near 47% and its LOGO recall on iodine is 0.

## 8. Tests (step 8)

New `tests/test_ml_syn2.py` (5 tests):
- strip + re-filter + dedupe with per-profile counts, the 8-char drop, prefix kept, dash meta removed, sub consistent with the
  rebuilt qname;
- held-out profile refused;
- weight ratio 0.5 and unweighted all ones;
- the weighted LR fit reaches the LR step, plus RF/LGBM accept the weights;
- GraphTunnel-only folds keep synthetic rows always in training.

Full suite (`results/dm4d/tests_full_dm4d.txt`): `Ran 127 tests in 1.413s` / `OK`.

## 9. Recommendation

**Do not adopt.** Reasons:
1. iodine LOGO recall is 0 for all 6 models (the frozen dc model: 0.999). The GT-4 comparable mean drops from 0.750 to 0.50–0.58.
2. The best-by-metric model (RF) has t_high unreachable, and RF/GBM are fooled by real meta labels (P15 with-meta 0.004 / 0.000).
   On the spent sets they lose cobaltstrike and crossEndPoint.
3. Weighting at 0.5 changes the means by < 0.01, so it does not solve the domination problem.
4. One profile (P01) vanished and P02/P16 stay hard, so the synthetic coverage is thinner than intended.

Family comparison: RF has the best LOGO mean but is the least robust to meta labels and on the spent sets. LR is the most robust
(the with-meta probe holds, it keeps cobaltstrike, crossEndPoint and dns2tcp, and t_high is reachable at recall 0.26), but it has
iodine 0 and DNS-shell 0.36. If any DM-4d family is pursued, it should be LR, together with fixing why iodine collapses whenever
synthetic data is added. A possible next step is training with meta present but randomised (augmentation) instead of removed;
this is a suggestion only, not run, and the humans decide.

## Not verified / limitations
- The P01 loss is a consequence of the order the coordinator specified (strip, then the <= 10 filter); not tested otherwise.
- The LR/GBM spent-set numbers come from a refit with the same params, seed and weights (deterministic settings; the refit was not
  byte-compared with the final-stage fit, because those models were not saved).
- The t_high finite values for LR/GBM rest on very few OOF negatives above the threshold (FPR 1.1e-4 / 2.8e-4 of 17,664 benign).
- sklearn 1.10 warns that LogisticRegression `C` is deprecated (same results); it is filtered in train_syn2.
