# DM-4 report: training (grouped split, Random Forest, baselines, thresholds, learning curve, source check)

Stage DM-4 only. The benign test split, test_unknown and robustness were NOT used for any metric (`ml/train.py: load_pool` refuses every split except train/val). DM-5 has not been started.

## Headline (read this first)

1. **The validation numbers (PR-AUC 0.9994, recall 1.0 at t_med) are not trustworthy as a measure of detection skill.** The validation positives are one tool family (dnspot), and dnspot is separable by `sub_len` alone: the B-rule `sub_len >= 65` gets recall 1.0 with 0 false positives, and the single-feature ROC-AUC of `sub_len`, `max_label_len` and `sub_entropy` on validation is 1.0. I checked for leakage first and found none (details below). The problem is that this validation family is easy.
2. **On the harder leave-one-family-out folds on train, the model leans on a dataset artifact, the trailing label `.www`.** Every tunnel sub ends in `.www`. Appending `.www` to benign validation names raises the share flagged at t_med from 2.8% to 50.6%. With the artifact removed (bare-`www` benign rows dropped and `.www` stripped from tunnel subs), grouped-CV recall at FPR 1% falls from 0.746 to 0.287. DNS-shell and tuns drop to 0.0.
3. **Learning curve: more benign data of the same kind does not help.** For the artifact-free variant, grouped-CV recall at FPR 1% is 0.239 / 0.281 / 0.287 / 0.287 at 25 / 50 / 75 / 100% of the benign train groups. It is flat between 75% and 100%. For the as-is variant it is 0.669 / 0.706 / 0.714 / 0.746, with a std of 0.04-0.06 between repeats, so the steps are within noise. The limit is the positives (few families, artifacts) and the features, not the amount of benign data.
4. **Lab benign data is needed and is harder than GraphTunnel benign.** A model trained with GraphTunnel benign only gets FPR 8.8% on lab benign validation, at a threshold where its own-source FPR is 1%. With both sources in training, lab FPR at t_med is 3.4%, versus 0.38% for GraphTunnel benign.
5. **The literal t_high rule gives t_high (1.8e-06) far below t_med (0.087).** HIGH would then flag 11.6% of benign validation rows. That happens because validation is 72% positive. I report the value as computed and did not change it. The humans must decide the rule (see "What the humans must check").

## Built

All files are new. Nothing is committed.
- `C:\Coding\DNS-Exfiltration-Detection-Agent\ml\lab_benign.py`: streaming loader for the Sysmon EID 22 XML (iterparse on the binary UTF-16 file, each `<Event>` cleared after reading). Reads only `UtcTime`, `QueryName`, `QueryStatus`, `Image`. `Image` is reduced to the file name (`meta_image_name`, provenance only). It applies the session-window filter [start-5 s, end+30 s], the usable-qname filter and dedupe. CLI writes `data/processed/lab_benign_queries.parquet` and `lab_benign_manifest.json`.
- `C:\Coding\DNS-Exfiltration-Detection-Agent\ml\split.py`: dedupe across sources, then the grouped split. Positives are grouped by tool family. Negatives from both benign sources are grouped together by registered domain, 70/15/15, seed 1234. It removes robustness rows whose qname is in the pool, asserts there is no leakage, and writes `data/processed/split_assignments.parquet` and `split_manifest.json` (including the assignment sha256).
- `C:\Coding\DNS-Exfiltration-Detection-Agent\ml\train.py`: RF grid (32 configs) with grouped CV on train, validation report, thresholds, leakage diagnostics, and the model save (manifest + model card).
- `C:\Coding\DNS-Exfiltration-Detection-Agent\ml\baselines.py`: B-rule, B-LR (StandardScaler inside a Pipeline, so it is fit on train only) and B-GBM (lightgbm). All use the same features, split and CV.
- `C:\Coding\DNS-Exfiltration-Detection-Agent\ml\analysis.py`: www experiment, learning curves (on validation and on the grouped CV folds), source-artifact check. CLI `python -m ml.analysis` runs the CV-fold analyses.
- `C:\Coding\DNS-Exfiltration-Detection-Agent\eval\metrics.py`: the threshold rules, `at_threshold`, ranking metrics, and hypothetical precision at a given prevalence.
- `C:\Coding\DNS-Exfiltration-Detection-Agent\models\rf_fs1.0_20261214\` (`model.joblib`, `manifest.json`, `model_card.md`)
- Tests: `tests\test_ml_lab_benign.py`, `tests\test_ml_split.py`, `tests\test_ml_train.py`, `tests\test_eval_metrics.py`
- Outputs (gitignored): `data/processed/{lab_benign_queries.parquet, lab_benign_manifest.json, split_assignments.parquet, split_manifest.json}` and `results/dm4/{dm4_results_keep.json, dm4_cv_analysis.json, *.log}`

Features come only from `features.build.build_feature_frame(qname)` (DM-3 code, reused). As a cross-check, the recomputed features of all GraphTunnel train/val rows equal `features.parquet` exactly (max abs diff 0.0).

## How to run (from the repo root)
```
.venv/Scripts/python -m ml.lab_benign          # ~11 s
.venv/Scripts/python -m ml.split               # ~7 s
.venv/Scripts/python -m ml.train --date 20261214      # ~13 min: grid, baselines, analyses, model save
.venv/Scripts/python -m ml.analysis            # ~25 min: grouped-CV www variants + 3 learning curves
.venv/Scripts/python -m ml.train --www-rule drop_bare_www_neg   # alternative rule (not run as a saved model)
.venv/Scripts/python -m unittest discover -s tests
```

## Tests actually run with output
Full suite, `.venv/Scripts/python -m unittest discover -s tests` (run after the final code change):
```
..............................................................................
----------------------------------------------------------------------
Ran 78 tests in 0.848s

OK
exit=0
```
The new DM-4 tests, verbose (`-m unittest tests.test_eval_metrics tests.test_ml_split tests.test_ml_lab_benign tests.test_ml_train -v`):
```
test_at_threshold (tests.test_eval_metrics.TestThresholds.test_at_threshold) ... ok
test_none_qualifies (tests.test_eval_metrics.TestThresholds.test_none_qualifies) ... ok
test_precision_at_prevalence (tests.test_eval_metrics.TestThresholds.test_precision_at_prevalence) ... ok
test_t_high_095 (tests.test_eval_metrics.TestThresholds.test_t_high_095) ... ok
test_t_high_is_lowest_not_first_from_top (tests.test_eval_metrics.TestThresholds.test_t_high_is_lowest_not_first_from_top) ... ok
test_t_med_allow_one_fp (tests.test_eval_metrics.TestThresholds.test_t_med_allow_one_fp) ... ok
test_t_med_fpr_1pct (tests.test_eval_metrics.TestThresholds.test_t_med_fpr_1pct) ... ok
test_ties (tests.test_eval_metrics.TestThresholds.test_ties) ... ok
test_check_detects_leak (tests.test_ml_split.TestSplit.test_check_detects_leak) ... ok
test_dedupe_and_robustness_exclusion (tests.test_ml_split.TestSplit.test_dedupe_and_robustness_exclusion) ... ok
test_no_group_or_qname_leakage (tests.test_ml_split.TestSplit.test_no_group_or_qname_leakage) ... ok
test_positive_family_split (tests.test_ml_split.TestSplit.test_positive_family_split) ... ok
test_ratios_roughly_70_15_15 (tests.test_ml_split.TestSplit.test_ratios_roughly_70_15_15) ... ok
test_same_seed_same_hash_other_seed_differs (tests.test_ml_split.TestSplit.test_same_seed_same_hash_other_seed_differs) ... ok
test_sessions (tests.test_ml_lab_benign.TestLabBenign.test_sessions) ... ok
test_stream_and_table (tests.test_ml_lab_benign.TestLabBenign.test_stream_and_table) ... ok
test_cv_folds_grouped (tests.test_ml_train.TestTrain.test_cv_folds_grouped) ... ok
test_forbidden_feature_names (tests.test_ml_train.TestTrain.test_forbidden_feature_names) ... ok
test_load_pool_features_only (tests.test_ml_train.TestTrain.test_load_pool_features_only) ... ok
test_load_pool_refuses_test (tests.test_ml_train.TestTrain.test_load_pool_refuses_test) ... ok
test_rule_baseline (tests.test_ml_train.TestTrain.test_rule_baseline) ... ok
test_same_seed_same_predictions (tests.test_ml_train.TestTrain.test_same_seed_same_predictions) ... ok

----------------------------------------------------------------------
Ran 22 tests in 0.602s

OK
```
During development: the lab fixture test first failed because my fixture had an unescaped `<unknown process>`, and the expected status count was wrong (5 instead of 6). Both were test-fixture mistakes and were fixed. The split's own leakage assertion first failed on the real data, because the robustness rows I had just excluded were still counted. I fixed the check to ignore the excluded rows.

## Results

### Lab benign loader (cross-check with the coordinator)
| count | coordinator | mine |
|---|---|---|
| events total | 164,737 | 164,737 |
| unique usable qnames (all events, no session filter) | 15,814 | 15,814 |
| of which sub != 'www' | 13,619 | 13,619 |
| registered domains | 5,922 | 5,922 |

With the session-window filter: 159,108 events are in sessions and 5,629 are background, excluded. That gives 15,752 unique usable qnames (13,558 non-www, 5,917 registered domains). The difference from 15,814 (62 qnames) is names seen only outside sessions.
- QueryStatus in sessions: 0: 153,308; 1460: 4,865; 9501: 756; 9003: 155; 9002: 24. All are kept.
- Dropped in-session events: empty sub 6,757; no dot 4,229; `.local/.arpa/.lan/.home` 0.
- Non-ASCII rows: 0. Rows under ggy666.tk or `.test`: 0.
- `meta_image_name`: msedge.exe accounts for 15,682 of 15,752 unique qnames (99.6%).
- Session 1's label is garbled in sessions.txt, so it is stored as `session01_unlabeled`.

### Split counts per source (after dedupe)
- 1,472 lab qnames also occur in GraphTunnel benign and are kept once, as GraphTunnel.
- 1,088 registered domains occur in both sources; each lands in one split for both.
- Validation positive family = dnspot. Rule: the family closest to 15% of positives (26,680 of 179,376). The rule is fixed in code and does not depend on results.

| split | GraphTunnel tunnel (1) | GraphTunnel benign (0) | lab benign (0) |
|---|---|---|---|
| train | 152,696 (dnscat2, iodine, tuns, DNS-shell) | 38,906 | 9,996 |
| val | 26,680 (dnspot) | 8,337 | 2,142 |
| test (not used) | 0 (positive test = test_unknown) | 8,338 | 2,142 |
| test_unknown (not used) | 271,821 | | |
| robustness (not used) | 65,895 | 125,649 | |
| robustness_excluded_overlap | 63 | 20 | |

- The 82 train_val/robustness overlaps plus 1 lab/robustness overlap give 83 rows moved out of robustness.
- Leakage check: 55,466 groups and 712,602 qnames checked, 0 violations.
- Split assignment sha256: `6a6646b31be0da02875821d715000f5edf17861eca66193d3a0557627655450e`
- For information: 117 registered domains of robustness wildcard (80,284 rows) also occur among the train negatives.

### RF hyperparameters (grouped CV on train, 4 folds = leave-one-family-out + registered-domain folds)
- Grid: n_estimators {100, 300} x max_depth {None, 10} x min_samples_leaf {1, 5} x max_features {sqrt, 0.5} x class_weight {None, balanced}.
- Best: `n_estimators=300, max_depth=10, min_samples_leaf=5, max_features='sqrt', class_weight='balanced'`, random_state 1234.
- CV PR-AUC 0.9841 +- 0.0132.
- Per held-out family: DNS-shell 0.9799, dnscat2 0.9992, iodine 0.9927, tuns 0.9647.
- Model file is 937,355 bytes.

### RF vs baselines on validation (same features, same split)
| model | selected params | CV PR-AUC (train) | val PR-AUC | val ROC-AUC | t_med | recall@t_med | FPR@t_med | FPR@t_med GT benign | FPR@t_med lab benign | FPR@t_med non-www benign |
|---|---|---|---|---|---|---|---|---|---|---|
| RF | above | 0.9841 +- 0.0132 | 0.9994 | 0.9997 | 0.0872 | 1.000 | 0.0099 | 0.0038 | 0.0336 | 0.0281 |
| B-rule | e >= 0.0 and sub_len >= 65 (both rules) | n/a | n/a | n/a | rule | 1.000 | 0.000 | 0.000 | 0.000 | 0.000 |
| B-LR | C=0.01, class_weight=None | 0.9562 +- 0.0554 | 1.0000 | 1.0000 | 0.9980 | 1.000 | 0.0097 | 0.0006 | 0.0453 | 0.0276 |
| B-GBM | 500 trees, 15 leaves, lr 0.05, cw None | 0.9904 +- 0.0063 | 1.0000 | 1.0000 | 2.7e-05 | 1.000 | 0.0099 | 0.0048 | 0.0299 | 0.0281 |

- The B-rule result shows that the validation family is trivial. The rule's (e, L) are chosen and scored on the same validation set, so it is in-sample.
- B-GBM has a higher grouped-CV PR-AUC than RF (0.990 vs 0.984). RF stays the main model per DECISIONS.

### Thresholds (validation, DECISIONS 2026-12-14 rule, not adjusted)
| | value | recall | FPR | precision |
|---|---|---|---|---|
| t_med (lowest with FPR <= 1%) | 0.08720527540293666 | 1.000 | 0.00992 | 0.9961 |
| t_high (lowest with precision >= 0.95) | 1.7940437746681018e-06 | 1.000 | 0.1160 | 0.9564 |

- Hypothetical precision at t_med from validation TPR/FPR (a calculation, not a measurement): 0.504 at 1:100 prevalence, 0.0100 at 1:10,000.

### www experiment (validation; thresholds re-selected per experiment)
- Bare 'www' share of train negatives: GraphTunnel 76.9%, lab 11.3%. In total 31,050 of 48,902 train negatives and 6,780 of 10,479 val negatives are bare 'www'.
- 100% of positive subs end in `.www`; 17 train negatives do.

| variant | val PR-AUC | t_med | recall@t_med | FPR@t_med | FPR GT benign | FPR lab benign | val negatives |
|---|---|---|---|---|---|---|---|
| E0 keep all (saved model) | 0.9994 | 0.0872 | 1.000 | 0.0099 | 0.0038 | 0.0336 | 10,479 |
| E0b same model, val without bare-www | 0.9994 | 0.2205 | 1.000 | 0.0097 | 0.0072 | 0.0121 | 3,699 |
| E1 drop bare-www negatives (train + val) | 0.9996 | 0.2142 | 1.000 | 0.0097 | 0.0106 | 0.0089 | 3,699 |
| E2 strip `.www` from positive subs | 0.9809 | 0.5156 | 1.000 | 0.0095 | 0.0073 | 0.0182 | 10,479 |

- E1 model on the 6,780 bare-www validation rows it never saw: max score 1.8e-05, 0 flagged. So dropping these rows loses nothing.
- Counterfactual probe on the saved model, benign non-www validation rows with `.www` appended: flagged at t_med goes from 2.8% to 50.6%, and the mean score from 0.010 to 0.220. Stripping `.www` from positives does not change dnspot recall (1.0 to 1.0), because dnspot is long anyway.

Grouped CV on train (harder positives; per-fold oracle threshold at FPR <= 1% on that fold, used only to compare variants):

| variant | CV PR-AUC | recall@FPR1% | DNS-shell | dnscat2 | iodine | tuns | FPR lab | FPR GT | FPR non-www | probe: benign+'.www' flagged |
|---|---|---|---|---|---|---|---|---|---|---|
| keep | 0.9841 | 0.746 | 0.9995 | 1.000 | 0.525 | 0.460 | 0.040 | 0.002 | 0.027 | 0.347 |
| drop bare-www negatives | 0.9808 | 0.322 | 0.134 | 0.668 | 0.487 | 0.000 | 0.016 | 0.003 | 0.010 | 0.204 |
| strip `.www` from positives | 0.8903 | 0.287 | 0.000 | 0.668 | 0.480 | 0.000 | 0.023 | 0.006 | 0.026 | 0.005 |
| drop + strip | 0.9511 | 0.287 | 0.000 | 0.668 | 0.480 | 0.000 | 0.009 | 0.010 | 0.010 | 0.003 |

Reading:
- In "keep", the 1% FPR budget is mostly unused by the easy bare-www rows, so non-www FPR at that point is 2.7%.
- DNS-shell subs are `<digits>.www`. Without the `.www` cue they are not detected at all.

**Recommendation (not applied: humans decide):** use "drop + strip".
- Drop bare-`www` benign rows: they are 63% of benign train rows, trivially easy, and they make FPR look 3x lower than on real names.
- Strip the trailing `.www` label from GraphTunnel tunnel subs before computing features: it is a collection artifact of the dataset (all tools were configured under `www.ggy666.tk`) and is never present in real attacks.

The saved model uses `keep`, the DECISIONS default, so it still has the shortcut. "drop" can be run with `--www-rule drop_bare_www_neg`. "strip" is only implemented as an experiment and would need to be added to the training CLI if adopted.

### Learning curve (benign train groups sampled by registered domain, 3 repeats, seeds fixed, positives fixed)
On validation (saved config, `keep`):
- recall@t_med is 1.000 at every fraction; it is saturated.
- PR-AUC: 0.9995 / 0.9995 / 0.9992 / 0.9994.
- Lab FPR@t_med: 0.034 / 0.032 / 0.033 / 0.034.
- This is uninformative because dnspot is trivial.

On grouped CV (mean over 4 held-out families; mean +- std over repeats):

| fraction of benign train groups | train neg rows | keep: recall@FPR1% | keep: FPR lab | drop+strip: train neg rows | drop+strip: recall@FPR1% | drop+strip: FPR lab | drop+strip: FPR GT |
|---|---|---|---|---|---|---|---|
| 25% | 12,384 | 0.669 +- 0.047 | 0.040 | 4,623 | 0.239 +- 0.080 | 0.010 | 0.010 |
| 50% | 24,479 | 0.706 +- 0.064 | 0.039 | 8,976 | 0.281 +- 0.010 | 0.009 | 0.011 |
| 75% | 36,679 | 0.714 +- 0.040 | 0.039 | 13,405 | 0.287 +- 0.000 | 0.009 | 0.011 |
| 100% | 48,902 | 0.746 | 0.040 | 17,852 | 0.287 | 0.009 | 0.010 |

- Lab-only curve (GraphTunnel benign fixed, keep): recall@FPR1% 0.722 / 0.709 / 0.747 / 0.746; lab FPR 0.039 / 0.039 / 0.040 / 0.040.
- **Has it flattened between 75% and 100%?**
  - drop+strip: yes, it is identical (0.287 vs 0.287).
  - keep: the 75% to 100% step (+0.03) is smaller than the spread between repeats (std 0.04), so no reliable gain.
  - Lab-only: flat.
- Conclusion: more benign rows of the same kind will not raise recall. Recall is limited by positive diversity (4 train families, artifacts) and by what the 16 lexical features can separate. More benign variety (non-browser processes, other machines) may still matter for FPR. That is [ตรวจสอบ] and cannot be shown with this data.

### Source-artifact check
- **(a) Per source:** see the RF row above. Lab benign FPR@t_med is 0.0336 vs 0.0038 for GraphTunnel benign. Lab benign is the harder, more realistic negative set.
- **(b) Source classifier** (RF, train negatives, predict lab vs GraphTunnel, scored on val negatives):

  | rows | ROC-AUC | PR-AUC | top features |
  |---|---|---|---|
  | all benign rows | 0.874 | 0.624 (lab = positive class, base rate 0.20) | unique_char_ratio, sub_entropy, hex_ratio, vowel_ratio, sub_len |
  | without bare-www rows | 0.723 | 0.709 (base rate 0.51) | |

  The two benign sources are partly distinguishable. Much of the separation comes from GraphTunnel's bare-www rows; the rest is a real difference in name style (CDN/ad/API names in lab browsing vs crawler names).
- **(c) Positives vs each source (saved RF, validation):**
  - ROC-AUC vs GraphTunnel benign 0.9997, vs lab benign 0.99997.
  - Transfer, trained on GraphTunnel benign only: lab FPR 0.088 at the threshold where its GraphTunnel FPR is 0.010.
  - Transfer, trained on lab benign only: GraphTunnel FPR 0.0016 at the threshold where its lab FPR is 0.0098.
  - So lab benign covers GraphTunnel benign, but not the other way round.
- **Shortcut risk:**
  - The registered domain is not a feature. Replacing the registered domain of 5,000 validation qnames with `exfil-lab.test` gives identical features (`all_equal: true`).
  - 0 positive subs contain "ggy666".
  - The features are computed from `sub` only, and the forbidden-input check passes on `feature_names`.
  - Two shortcuts remain:
    - the `.www` label inside the tunnel subs, which is a sub-level artifact and therefore visible to the features;
    - the dataset-vs-lab style difference.
  - Because all positives come from GraphTunnel, a model could learn "not lab-like = tunnel". The source classifier's AUC of 0.72-0.87 says this risk is real but partial. Per-source FPR must be reported in DM-5 as well.

### Leakage diagnostics (before believing the near-1.0 validation)
- qname overlap train/val: 0. Group overlap: 0. Registered-domain overlap of negatives: 0.
- Train feature vectors with both labels: 5 (of 113,364 unique vectors).
- Validation rows whose exact feature vector occurs in train: positives 0.0%; negatives 90.1% (non-www negatives 72.0%). Short benign subs such as `api` or `cdn` have identical features under different domains. That is expected and is not a leak, because the domains differ.
- Single-feature validation ROC-AUC (max(a, 1-a)): sub_len 1.0, max_label_len 1.0, sub_entropy 1.0, sub_num_labels 0.9999. This is what makes validation trivial.
- Conclusion: no leakage between splits. The near-1.0 numbers come from an easy validation family plus the `.www` artifact.

### Top feature importances (saved RF, impurity based)
| feature | importance |
|---|---|
| sub_num_labels | 0.3005 |
| sub_len | 0.1869 |
| sub_entropy | 0.0996 |
| digit_ratio | 0.0897 |
| longest_digit_run | 0.0839 |
| max_label_len | 0.0682 |
| mean_label_len | 0.0397 |
| longest_consonant_run | 0.0393 |
| alpha_ratio | 0.0360 |
| unique_char_ratio | 0.0213 |
| (rest) | < 0.021; charset_hex 0.0 |

`sub_num_labels` ranks first, consistent with the `.www` shortcut: every tunnel sub has at least 2 labels (`x.www`), while most benign subs have 1.

### Saved model
- `models/rf_fs1.0_20261214/`
- model.joblib sha256 `6b146ff62716c05f18e5f1bc518d5b1700e03c1e4f93b6af8d0027ed8e0e9fd9` (937,355 bytes)
- The manifest contains: data sources with sha256 and license notes, split hash, class counts per split and source, feature_names, hyperparameters, grid, thresholds, validation metrics, per-family CV, importances, library versions, source-code sha256, `test_split_used: false`, warnings and known limitations.
- Reproducibility: a second, independent run of `ml.train` (`--skip-analysis`, same seed) produced a byte-identical model.joblib (same sha256), the same thresholds and the same hyperparameters. The manifest and card in the folder are from that second run, which adds the `warnings` and per-family CV fields.

## Assumptions
- A qname in both benign sources is kept once, as GraphTunnel. This slightly shrinks lab benign (1,472 common names such as `www.google.com`).
- Session pairing is by file order. Events in the overlapping pad of back-to-back rounds are assigned to the session whose core interval contains them. This only affects the provenance label.
- `.local/.arpa/.lan/.home` is matched as a suffix of the normalized qname, as the coordinator described.
- The validation family rule (closest to 15% of positives) was fixed before any model was trained.
- The B-rule is chosen on validation (per the task), so its validation numbers are in-sample.
- The CV-fold operating point (FPR <= 1% chosen on each held-out fold) is an oracle, used only to compare variants with each other.
- Library versions: Python 3.13.9, scikit-learn 1.10.0, lightgbm 4.7.0, numpy 2.5.5, pandas 3.1.2, scipy 1.18.1, joblib 1.6.0.
- scikit-learn 1.10 prints a FutureWarning that `C` is deprecated in LogisticRegression. The results are the same; the warning is noise in the log.

## Not verified
- How the models behave on unseen tools (test_unknown), the benign test split, wildcard and crossEndPoint: DM-5.
- Whether the lab benign mix (Edge browsing on one VM) represents normal endpoint traffic. Other processes (Teams/Office/Windows Update/dev tools) are almost absent (Edge is 99.6%), although DECISIONS listed them.
- Whether stripping `.www` reflects how the GraphTunnel tools would be configured in a real attack. It is an assumption that the label is a setup artifact.
- CR-001 (non-ASCII): iodine rows with raw bytes are kept unescaped. Lab data has 0 non-ASCII names.
- Model loading on the Kali server (same scikit-learn version, D8) was not tested.

## Contract change requests
None filed by me. Points for the coordinator:
1. Contract section 8 manifest example: `split.group_key` should become `{positive: tool_family, negative: registered_domain}` (CR-002, still not in the contract text).
2. DECISIONS threshold rule: the literal t_high rule gives t_high < t_med on this validation set. The rule needs a decision (options below). This is a DECISIONS change, not a contract change.

## What the humans must check themselves
1. **Decide the www rule** (keep / drop bare-www / drop + strip `.www`). Look at the grouped-CV table: the as-is model detects DNS-shell only through `.www`. If you choose drop+strip, I will need an explicit instruction to add `--strip-dot-www` to the training CLI and retrain (a new model_id).
2. **Decide the t_high rule.** As written it gives 1.8e-06 < t_med. Options:
   (a) precision >= 0.95 computed at an assumed prevalence;
   (b) a stricter FPR target, e.g. 0.1%;
   (c) t_high = max(rule, t_med).
   Do not choose by looking at test results.
3. **Decide whether the validation design is acceptable.** dnspot as the validation family is trivially separable, so t_med is in effect set by benign rows only. An alternative is to choose thresholds with the grouped CV folds on train, or to use a harder validation family. Decide this before DM-5.
4. Check the lab collection: Edge accounts for 99.6% of unique names. Is more varied benign data (other apps, a second machine) needed for FPR claims?
5. Open `data/processed/split_manifest.json` and confirm by eye that no registered domain is in two splits. For example, filter `split_assignments.parquet` for `googlesyndication.com` and check that every row has the same split.
6. Check that `models/rf_fs1.0_20261214/model_card.md` and `manifest.json` contain no raw qnames before any commit. Decide whether the 0.9 MB model.joblib is committed (DECISIONS: "Commit model files to git" is still blank).
7. B-GBM beats RF on grouped CV (0.990 vs 0.984). Be ready to explain why RF is still the main model.

---

# Retrain with www rule (2026-12-20)

DECISIONS 2026-12-20 ("www artifact rule") applies two steps:
- drop benign rows whose sub is exactly `www`;
- strip one trailing `www` label from tunnel subs.

The rule is applied in `ml/split.py: apply_www_rule`, before dedupe and splitting, to **every** role (train/val, the benign test split, test_unknown, robustness). DM-5 therefore sees the same transform. It is the default (`--www-rule drop_and_strip`); `keep` can still be selected for comparison. Grouping, seed, and the validation-family rule are unchanged. The old model `models/rf_fs1.0_20261214/` is untouched (sha256 still `6b146ff6…e9fd9`). The test, test_unknown and robustness splits were not used for any metric.

## Headline
1. **The shortcut is gone.** Appending `.www` to benign validation names now lowers the flagged share at t_med from 0.9% to 0.0% (it was 2.8% to 50.6% before). `sub_num_labels` fell from the top feature (0.300) to 0.013.
2. **Without the shortcut, the RF is weak at low FPR.**
   - Grouped-CV recall at FPR 1% (per-fold oracle threshold): **0.120**, down from 0.746 with `keep`.
   - Per family: DNS-shell 0.0, dnscat2 0.0, iodine 0.480, tuns 0.0.
   - On validation, the RF's recall at the DECISIONS t_med (0.9557) is **0.0**. Every dnspot positive scores 0.60-0.80, while 34 of 3,784 benign validation names score ≥ 0.9557.
3. **Root cause: short tunnel control queries.** After stripping, 43,828 of the train/val positives (24.4%) have sub_len ≤ 10: 51.9% of iodine and 71.9% of tuns. For comparison, 85.6% of GraphTunnel benign and 70.1% of lab benign have sub_len ≤ 10.
   - Before the strip, `.www` made these short positives separable. Now they sit inside the benign region.
   - The RF learns "short single label = tunnel". The benign names above t_med are all single-label, 4-8 characters long (mean sub_len 7.7).
   - The 16 per-query lexical features cannot separate a short tunnel handshake/poll query from a short benign name. This is a labelling question (should data-less control queries count as positives?) for the humans. I did not change the labels.
4. **Benign quantity is still not the bottleneck.** Grouped-CV recall at FPR 1% is 0.118 / 0.120 / 0.120 / 0.120 at 25 / 50 / 75 / 100% of the benign train groups. It is flat between 75% and 100%; the lab-only curve is also flat at 0.120.
5. **B-LR and B-GBM now beat the RF on validation at t_med** (recall 0.963 and 1.000 vs 0.000). However, grouped-CV PR-AUC ranks RF highest (0.939 vs 0.928 and 0.916).
   - PR-AUC is computed with about 90% positives, so it hardly rewards the low-FPR region where the alert thresholds live.
   - The selected RF (`max_depth=None, min_samples_leaf=1`) is the configuration most prone to memorising short names. For comparison, the run-1 analysis variant "drop + strip" with depth 10 / leaf 5 / balanced reached recall 0.287 at FPR 1% on similar (not identical) data.
   - Whether PR-AUC stays the selection metric is a human decision. I did not change it.

## Transform and split (sha256 `ec96959bb61bc0a21900620c59af9d93f1c5a3f161bc4374191cf114d3eec4dd`)
- **GraphTunnel:**
  - 43,044 bare-www benign rows dropped.
  - 508,511 tunnel subs stripped, all roles.
  - 8,644 tunnel rows have no trailing `www` (ozymandns `.sshdns`, in test_unknown) and are unchanged.
  - 0 rows emptied by the strip.
  - 0 duplicates created by the transform (dedupe on qname/label/role after the transform).
- **Lab:** 2,194 bare-www rows dropped. 863 lab qnames that equal a GraphTunnel benign qname are kept once, as GraphTunnel.
- **Leakage check:** 13,096 groups and 667,974 qnames checked, 0 violations. 82 robustness rows overlap the pool and are excluded (63 tunnel, 19 benign).

| split | GraphTunnel tunnel (1) | GraphTunnel benign (0) | lab benign (0) |
|---|---|---|---|
| train | 152,696 | 8,777 | 8,887 |
| val | 26,680 (dnspot) | 1,881 | 1,903 |
| test (not used) | 0 | 1,880 | 1,905 |
| test_unknown (not used) | 271,821 | | |
| robustness (not used) | 65,895 | 125,649 | |

Lab benign is now about half of the benign rows (train: 8,887 lab vs 8,777 GraphTunnel).

## RF hyperparameters (same 32-config grid, grouped CV on train, PR-AUC)
- Best: `n_estimators=100, max_depth=None, min_samples_leaf=1, max_features='sqrt', class_weight=None`, random_state 1234.
- CV PR-AUC 0.9391 +- 0.0595.
- Per family PR-AUC / ROC-AUC: DNS-shell 0.9624 / 0.9418; dnscat2 0.9932 / 0.9613; iodine 0.9624 / 0.7288; tuns 0.8383 / 0.5877.
- Next best: depth 10, leaf 1, balanced (0.9384 +- 0.0503); then 300 trees, depth 10, leaf 1, balanced (0.9364).
- Model file: 2,027,859 bytes.

## Old vs new on validation (thresholds by the literal DECISIONS rule)
| | old `keep` (rf_fs1.0_20261214) | new `drop_and_strip` (rf_fs1.0_20261220_www) |
|---|---|---|
| val rows pos / neg | 26,680 / 10,479 | 26,680 / 3,784 |
| PR-AUC / ROC-AUC | 0.9994 / 0.9997 | 0.9885 / 0.9739 |
| t_med | 0.0872 | 0.9557 |
| recall / FPR / precision at t_med | 1.000 / 0.0099 / 0.9961 | **0.000** / 0.0090 / 0.000 |
| FPR at t_med: GT benign / lab benign | 0.0038 / 0.0336 | 0.0085 / 0.0095 |
| t_high | 1.79e-06 | 6.00e-04 |
| recall / FPR / precision at t_high | 1.000 / 0.1160 / 0.9564 | 1.000 / 0.1023 / 0.9857 |
| ROC-AUC positives vs GT benign / vs lab benign | 0.9997 / 0.99997 | 0.9799 / 0.9679 |

t_high is still below t_med; the warning is in the manifest and card. Hypothetical precision at t_med is 0 (recall 0).

### Baselines (new data, same split)
| model | params | CV PR-AUC | val PR-AUC | t_med | recall@t_med | FPR@t_med | FPR GT | FPR lab |
|---|---|---|---|---|---|---|---|---|
| RF | above | 0.9391 +- 0.0595 | 0.9885 | 0.9557 | 0.000 | 0.0090 | 0.0085 | 0.0095 |
| B-rule | sub_len >= 70 (e = 0.0) | n/a | n/a | rule | 1.000 | 0.000 | 0.000 | 0.000 |
| B-LR | C=0.01, cw None | 0.9278 +- 0.0206 | 0.9982 | 0.9915 | 0.963 | 0.0098 | 0.0016 | 0.0179 |
| B-GBM | 500 trees, 63 leaves, lr 0.05, cw None | 0.9158 +- 0.0645 | 1.0000 | 0.9549 | 1.000 | 0.0098 | 0.0090 | 0.0105 |

The B-rule is still in-sample on validation, and dnspot is still separable by length alone (single-feature validation AUC 1.0 for sub_len, max_label_len, mean_label_len, sub_entropy and unique_char_ratio).

## Grouped CV on train: recall at FPR 1% (per-fold oracle threshold, comparison only)
| | overall | DNS-shell | dnscat2 | iodine | tuns | FPR lab | FPR GT | probe: benign + `.www` flagged |
|---|---|---|---|---|---|---|---|---|
| old `keep` model (run-1 params) | 0.746 | 0.9995 | 1.000 | 0.525 | 0.460 | 0.040 | 0.002 | 0.347 |
| run-1 analysis variant "drop + strip" (run-1 params, run-1 split) | 0.287 | 0.000 | 0.668 | 0.480 | 0.000 | 0.009 | 0.010 | 0.003 |
| **new model config on new split** | **0.120** | 0.000 | 0.000 | 0.480 | 0.000 | 0.007 | 0.012 | 0.002 |

## Thresholds from pooled out-of-fold scores on train (INFORMATION ONLY; DECISIONS unchanged)
- Pooled OOF ranking over the 4 fold models: PR-AUC 0.961, ROC-AUC 0.820.

| rule on OOF scores | threshold | OOF recall (DNS-shell / dnscat2 / iodine / tuns) | OOF FPR (GT / lab) | OOF precision | precision at 1:100 | on validation: recall / FPR (GT / lab) |
|---|---|---|---|---|---|---|
| FPR <= 1% | 0.9465 | 0.000 (0 / 0 / 0 / 0) | 0.0097 (0.0114 / 0.0080) | 0.0 | 0.0 | 0.000 / 0.0116 (0.0117 / 0.0116) |
| precision >= 0.95 | 0.000317 | 0.713 (0.9999 / 1.000 / 0.481 / 0.281) | 0.106 (0.092 / 0.119) | 0.983 | 0.064 | 1.000 / 0.102 (0.085 / 0.119) |
| precision >= 0.95 at assumed prevalence 1:100 | none reaches it (inf) | 0 | 0 | n/a | n/a | 0 / 0 |

So no threshold on this model gives precision ≥ 0.95 at a 1:100 attack prevalence. At FPR 1% it catches nothing pooled over the held-out families.

## Learning curve (new data; benign train groups by registered domain, 3 repeats)
Grouped CV (mean over 4 held-out families):

| fraction | train neg rows | recall@FPR1% | FPR lab | FPR GT | PR-AUC |
|---|---|---|---|---|---|
| 25% | 4,599 | 0.118 +- 0.000 | 0.0056 | 0.0087 | 0.938 |
| 50% | 8,513 | 0.120 +- 0.000 | 0.0079 | 0.0115 | 0.935 |
| 75% | 13,259 | 0.120 +- 0.000 | 0.0075 | 0.0115 | 0.933 |
| 100% | 17,664 | 0.120 | 0.0074 | 0.0116 | 0.939 |

- Lab-only curve (GraphTunnel benign fixed): recall 0.120 at every fraction; lab FPR 0.0085 / 0.0079 / 0.0074 / 0.0074.
- Validation curve: recall at t_med 0.33 +- 0.57 / 0 / 0 / 0. One of three 25% repeats reached about 1.0; the rest are 0. Lab FPR at t_med 0.0093 / 0.0096 / 0.0098 / 0.0095.
- **Flat between 75% and 100%: yes.**

## Source check (new data)
- Source classifier (lab vs GraphTunnel benign, RF on 16 features, val negatives): ROC-AUC 0.723, PR-AUC 0.705 (base rate 0.50). Top features: hex_ratio, sub_entropy, vowel_ratio, longest_consonant_run, unique_char_ratio. This equals the run-1 "without bare-www" result, as expected.
- Transfer:
  - Trained with GraphTunnel benign only: lab FPR 0.0131 at the threshold where GraphTunnel FPR is 0.0096 (recall 0.0001).
  - Trained with lab benign only: GraphTunnel FPR 0.0048 at its own 0.0100 (recall 0.0).
  - The two benign sources now transfer to each other much better than before (8.8% before). Most of the old gap was the bare-www rows.
- Registered domain still not encoded: features are identical after swapping the domain (5,000 rows), and 0 positive subs contain "ggy666".
- Train feature vectors with both labels: 138 of 113,032 (was 5). Short stripped positives now collide with benign names, consistent with the root cause above.

## Top feature importances (new RF)
| feature | new | old |
|---|---|---|
| mean_label_len | 0.226 | 0.040 |
| max_label_len | 0.202 | 0.068 |
| sub_len | 0.177 | 0.187 |
| digit_ratio | 0.091 | 0.090 |
| alpha_ratio | 0.062 | 0.036 |
| longest_digit_run | 0.055 | 0.084 |
| sub_entropy | 0.054 | 0.100 |
| hex_ratio | 0.043 | 0.021 |
| sub_num_labels | 0.013 | 0.301 |

## Saved model
- `models/rf_fs1.0_20261220_www/` (model.joblib, manifest.json, model_card.md).
- model.joblib sha256 `2e9101b8ecfbbb6d13e1ba41510888bd6165e22432a3bdddde4a7913e64462e0`.
- The manifest records the www rule (name, description, DECISIONS reference, transform counts, "inference unchanged") and the OOF thresholds marked information-only. It also carries `test_split_used: false` and three warnings: t_high < t_med; validation family separable by one feature; RF recall at t_med = 0.0.
- Reproducibility: an independent second run (`--skip-analysis`, same seed) produced a byte-identical model.joblib (same sha256). The manifest and card in the folder come from that run.

## Code and tests changed in this retrain
- `ml/split.py`: `apply_www_rule`, `WWW_RULES`, default `drop_and_strip`, separate output `split_assignments_www.parquet` / `split_manifest_www.json` (the run-1 files stay), `qname_orig` and `www_rule` columns.
- `ml/train.py`: `--www-rule` (default `drop_and_strip`); `load_pool` refuses an assignment file whose rule does not match; `oof_thresholds` (information only); www rule and OOF thresholds in the manifest and card; data-driven warnings.
- `ml/analysis.py`: `www_probe` for transformed data; `--www-rule` on the CLI.
- Tests: `tests/test_ml_split.py` adds `TestWwwRule`:
  - bare-www benign dropped;
  - `.www` stripped once, on positives only;
  - benign `api.www` untouched;
  - empty-after-strip dropped and counted;
  - qname rebuilt consistently;
  - idempotent;
  - dedupe after the transform and before the split;
  - `keep` is a no-op.

  `tests/test_ml_train.py` checks that `load_pool` refuses a file with a mismatched rule.

Full suite, `.venv/Scripts/python -m unittest discover -s tests`:
```
..................................................................................
----------------------------------------------------------------------
Ran 82 tests in 0.779s

OK
exit=0
```

## What the humans must decide (new items from this retrain)
1. **Short tunnel control queries.** About 24% of the positives (half of iodine, most of tuns) have sub_len ≤ 10 and are lexically indistinguishable from benign names. Options:
   (a) keep them, accepting near-zero recall at low FPR for some families;
   (b) label only data-carrying queries as positives (for example a documented minimum sub length or a tool-specific rule), which needs a DECISIONS change;
   (c) accept per-query limits and rely on M2/window behaviour (outside M1).
2. **Model-selection metric.** With about 90% positives, PR-AUC picked the deepest RF, which is the worst at low FPR. A metric centred on the operating point (e.g. recall at FPR 1% across held-out families) would choose differently. This is not changed without a decision.
3. **The t_high rule and the validation design** are still open. The OOF table above is information only. No threshold reaches precision ≥ 0.95 at 1:100 prevalence.
4. **Which model goes to DM-5.** Do not deploy `rf_fs1.0_20261220_www` with its current t_med (validation recall 0). B-GBM and B-LR look better at t_med on validation but not on grouped CV PR-AUC. This needs a human decision before DM-5.

# Retrain with data-carrying positives (2026-12-21)

Coordinator request 2026-12-21, DECISIONS lines "Positive label = data-carrying tunnel queries only" and
"Model-selection metric" (docs/plan_latest.md section 21). DM-4 only. Every number below was computed by the code in
this repo. Sources: results/dm4/dm4_results_drop_and_strip_dc10.json, results/dm4/dm4_cv_analysis_drop_and_strip_dc10.json,
data/processed/split_manifest_dc.json, plus the run-1/run-2 files named in the earlier sections. No test, test_unknown
or robustness row was used for a metric. test_unknown and robustness appear only in the filter row counts.

## Headline

- New positive filter: after the www rule, positive rows with len(sub) <= 10 are dropped, the same way in every
  positive set (`--min-pos-sub-len 10`; 0 = off). Benign rows are untouched: the benign counts per split and source are
  identical to the www run. Train positives went from 152,696 to 108,868 and val positives stayed at 26,680.
- Model selection is now by mean recall at FPR <= 1% on leave-one-family-out grouped CV on train, with the threshold
  set per fold on that fold's held-out benign and PR-AUC as the tie-break. The RF grid was widened to 36 configs.
- RF grouped-CV recall at FPR 1%: **0.7497** (DNS-shell 0.000, dnscat2 1.000, iodine 0.9989, tuns 1.000).
  The www run was 0.120 and the keep run 0.746. The keep run reached its number partly through the www shortcut,
  so these two 0.75 values are not like for like.
- On validation at the literal DECISIONS t_med = 0.0589: recall 1.000, FPR 0.0098, precision 0.9986. Per source the FPR
  is GraphTunnel benign 0.0011 and lab benign **0.0184**: lab benign is above 1% on its own.
- **RF vs baselines under the new metric:** RF 0.7497 >= B-GBM 0.7458 >> B-LR 0.4810. The RF/B-GBM gap is
  0.004 and comes from the iodine fold only (0.9989 vs 0.9831). I call that a tie in practice, with RF marginally
  ahead. B-LR is clearly worse. All three get 0 on DNS-shell.
- New saved model: models/rf_fs1.0_20261221_dc/. The two older model folders were not touched.

## 1. Filter counts (data/processed/split_manifest_dc.json; assignment sha256 `e3bfa9afc41b2d5159a792abb2d6aee8f972ba559c46f29ea0eed9fa41e1be86`)

The filter runs after the www transform and before dedupe and the split. Dedupe after both transforms removed 0 rows.

| family (role) | rows after www rule | dropped (len(sub) <= 10) | kept |
|---|---|---|---|
| DNS-shell (train) | 10,931 | 6 | 10,925 |
| dnscat2 (train) | 64,438 | 0 | 64,438 |
| iodine (train) | 58,802 | 30,508 | 28,294 |
| tuns (train) | 18,525 | 13,314 | 5,211 |
| dnspot (val) | 26,680 | 0 | 26,680 |
| dns2tcp (test_unknown) | 43,548 | 43,252 | 296 |
| cobaltstrike (test_unknown) | 12,888 | 2 | 12,886 |
| ozymandns, tcp-over-dns (test_unknown) | 8,644 / 206,741 | 0 / 0 | all |
| AndIodine (robustness) | 65,958 * | 42,111 | 23,847 |

\* 42,048 dropped among the 65,895 non-excluded rows; the other 63 were robustness-overlap rows in the www split.
By role, the filter dropped 43,828 rows from train_val, 43,254 from test_unknown and 42,111 from robustness
(129,193 in total). Lab benign: 0 rows touched.

## 2. Cutoff sanity check (lengths 8-14). Report only: the rule was NOT changed

Lengths near the cutoff, positives after the www rule:
- **iodine / AndIodine**: 30,461 / 42,011 rows of length 8, all starting with `p` (iodine ping/poll), plus a few
  of 6 and 9 (`n...`, `y...`, `o...`, `s...` handshake commands). The first lengths above the cutoff are 11
  (`vaaaaka...`, the iodine version handshake, 8 + 5 rows) and then 15-20. Data rows start with a hex user-id digit
  (`0`, `1`); the earlier length-11-20 examples are data rows with raw bytes.
- **tuns**: everything <= 10 is `r1`, `r2`, ..., `creset` (lengths 2-6). The shortest kept tuns row is **82**
  characters. No `r\d+`-like control query is longer than 10 (0 rows). The cutoff cleanly separates polling from data
  for tuns.
- **DNS-shell**: 6 rows dropped, one numeric label of 8-10 digits only. The kept rows look like
  `<9-digit id>.cmd<...>.<hex>` with a minimum length of 19. The 6 dropped rows probably have no data payload
  [ตรวจสอบ].
- **dnscat2, dnspot, ozymandns, tcp-over-dns**: nothing near the cutoff (minimum length 34 / 103 / 28 / 29).
- **cobaltstrike** (test_unknown): 2 rows dropped (7 and 8 hex characters).
- **dns2tcp** (test_unknown): **43,252 of 43,548 rows are exactly 10 characters** (`gq4aaaa?ba`-like, all distinct,
  apparently a counter inside a fixed header) and are dropped by the boundary `<= 10`. They look like header-only
  (empty-payload) poll/ack packets, so dropping them matches the rule's intent [ตรวจสอบ: not confirmed against the
  dns2tcp protocol]. The consequence for DM-5: dns2tcp shrinks to 296 data-carrying rows (lengths 15-178; 6 of them
  are `=auth` / `=connect` control).

Things the cutoff does not catch (proposals only; I did not change the rule):
1. **iodine control queries longer than 10 are kept as positives**: 139 rows in train iodine (`r` 88, `z` 36, `v` 8,
   `l` 7, lengths 11-239) and 109 in AndIodine. These are handshake, case-check, fragment-size and login commands,
   not data. They are 0.5% of iodine. Possible tightening: drop iodine rows whose first character is not a hex digit
   (tool-specific), or leave them as they are (they are long and tunnel-like anyway).
2. **dns2tcp sits exactly on the boundary** (length 10). If humans consider those rows data-carrying, the cutoff would
   have to be `< 10` (i.e. `--min-pos-sub-len 9`), which would also keep the 14 AndIodine/8 iodine length-9 rows
   (handshake). I do not recommend that change: the rows look like polls.
3. **dns2tcp `=auth` / `=connect`** (6 rows) are control but long. They are negligible.

## 3. Model selection: new metric and widened grid

RF grid (documented in ml/train.py `RF_GRID`): n_estimators 200, max_features sqrt, max_depth {6, 10, 16, None},
min_samples_leaf {1, 5, 20}, class_weight {None, balanced, balanced_subsample} = 36 configs x 4 folds. The grid search
took about 3 minutes; the whole training run took 276 s and the CV analysis 186 s.
B-LR and B-GBM keep their grids (8 configs each) but are now selected with the same metric.

- Selected RF: `{n_estimators 200, max_features sqrt, max_depth 6, min_samples_leaf 20, class_weight balanced_subsample}`,
  CV recall@FPR1% 0.7497 +- 0.4329, CV PR-AUC 0.9919 +- 0.0134.
- The selection metric is flat at the top. Every min_samples_leaf=20 config reaches 0.7497 (per fold 0.0 / 1.0 /
  0.999 / 1.0), so the tie-break on PR-AUC chose among almost-equal configs. The worst config scored 0.6745
  (leaf 5, balanced_subsample). The leaf size matters; depth and class_weight barely do.
- Selecting by PR-AUC would have picked `max_depth 16, min_samples_leaf 5, balanced_subsample` (PR-AUC 0.9937, recall@FPR1% 0.6752).
- The std of 0.43 is the DNS-shell fold (0) against the other three (~1). The mean over 4 folds hides a total miss
  on one family.

## 4. Comparison of the three runs

| | run 1 keep (2026-12-14) | run 2 www (2026-12-20) | run 3 www+dc (2026-12-21) |
|---|---|---|---|
| train pos / neg | 152,696 / 48,902 | 152,696 / 17,664 | 108,868 / 17,664 |
| val pos / neg | 26,680 / 10,479 | 26,680 / 3,784 | 26,680 / 3,784 |
| selection metric | CV PR-AUC | CV PR-AUC | CV recall@FPR1% |
| RF hyperparameters | 300 trees, depth 10, leaf 5, max_features sqrt, balanced | 100 trees, depth None, leaf 1, sqrt, None | 200 trees, depth 6, leaf 20, sqrt, balanced_subsample |
| CV PR-AUC (RF) | 0.9841 | 0.9391 | 0.9919 |
| **CV recall@FPR1% (RF), mean** | 0.746 | 0.120 | **0.7497** |
| DNS-shell | 0.9995 | 0.000 | 0.000 |
| dnscat2 | 1.000 | 0.000 | 1.000 |
| iodine | 0.5245 | 0.4801 | 0.9989 |
| tuns | 0.4602 | 0.000 | 1.000 |
| CV mean FPR GT / lab benign at fold threshold | 0.0021 / 0.0404 | 0.0116 / 0.0074 | 0.0029 / 0.0169 |
| val PR-AUC | 0.9994 | 0.9885 | 1.0000 |
| val t_med | 0.0872 | 0.9557 | 0.0589 |
| val recall / FPR / precision at t_med | 1.000 / 0.0099 / 0.9961 | 0.000 / 0.0090 / 0.000 | 1.000 / 0.0098 / 0.9986 |
| val FPR at t_med, GT benign / lab benign | 0.0038 / 0.0336 | 0.0085 / 0.0095 | 0.0011 / **0.0184** |
| val t_high (precision >= 0.95) | 1.79e-06 (FPR 0.116) | 6.0e-04 (FPR 0.102) | 1.41e-05 (FPR 0.371) |
| top importances | sub_num_labels 0.301, sub_len 0.187, sub_entropy 0.100 | mean_label_len 0.226, max_label_len 0.202, sub_len 0.177 | max_label_len 0.280, mean_label_len 0.277, sub_len 0.178, unique_char_ratio 0.089, alpha_ratio 0.080 |

Notes:
- The run-1 and run-2 recall@FPR1% values come from `cv_variants` (keep / as_loaded) in the earlier analysis files.
  That is the same per-fold procedure as the run-3 selection metric. Run 1's DNS-shell/dnscat2 recall relied on the
  `.www` shortcut (see the www section).
- In run 3, sub_num_labels fell to 0.0007 importance (it was 0.301 in run 1). The model now uses label lengths.
- val t_med in run 3 lets 37 of 3,784 benign through. All are allowed by the rule (FPR 0.98% <= 1%), but the lab
  benign source alone is at 1.84%.

Baselines (same features, same splits, selected by the new metric in run 3):

| | B-LR | B-GBM | B-rule |
|---|---|---|---|
| params (run 3) | C=0.01, class_weight None | 500 trees, 15 leaves, lr 0.05, class_weight None | sub_len >= 70 (entropy >= 0) |
| CV recall@FPR1% (run 3) | 0.4810 (DNS-shell 0.001, dnscat2 0.9225, iodine 0.0007, tuns 1.000) | 0.7458 (0.000, 1.000, 0.9831, 1.000) | n/a (no score; chosen on val) |
| CV PR-AUC (run 3) | 0.9153 | 0.9921 | n/a |
| val recall / FPR at t_med (run 3) | 1.000 / 0.0098 | 1.000 / 0.0098 | 1.000 / 0.000 |
| val FPR at t_med GT / lab (run 3) | 0.0011 / 0.0184 | 0.0037 / 0.0158 | 0 / 0 |
| run 1 / run 2 (PR-AUC selection): CV PR-AUC | 0.9562 / 0.9278 | 0.9904 / 0.9158 | |

CV recall@FPR1% for B-LR / B-GBM in runs 1 and 2 was never computed (those runs selected by PR-AUC and did not store
the per-config recall), so it is not reported.

**Which is better under the new metric:** RF (0.7497) and B-GBM (0.7458) are practically tied, with RF slightly ahead
because of the iodine fold. B-LR (0.4810) is clearly worse: it misses iodine and DNS-shell almost entirely. On validation
all three reach recall 1.000 at FPR <= 1%. B-GBM has a slightly lower lab-benign FPR (0.0158 vs 0.0184) and a higher
GT-benign FPR (0.0037 vs 0.0011). Validation cannot separate them: dnspot is separable by length alone, and the
B-rule `sub_len >= 70` is perfect on it.

## 5. Why DNS-shell is missed (diagnostic on the DNS-shell fold, train only)

On the DNS-shell fold with the selected params, every DNS-shell score is <= 0.148 (median 0.141). The fold threshold
at FPR 1% is 0.516, and 77 of the 4,353 held-out benign rows score above the highest DNS-shell score.
DNS-shell subs are three labels: a 9-digit numeric id, `cmd...`, and a hex chunk. That profile (numeric first label,
moderate label lengths) is not in the other training families, so with DNS-shell held out the model treats it as benign-like.
This is a coverage limit of the training families, not something the filter caused. The keep run caught DNS-shell only
through the `.www` shortcut.

## 6. Thresholds

- DECISIONS rule on validation (literal): t_med = 0.05887 (recall 1.000, FPR 0.0098, precision 0.9986);
  t_high = 1.406e-05 (recall 1.000, FPR **0.371**, precision 0.9500).
  **Warning (in the manifest/model card): t_high < t_med.** The precision >= 0.95 rule is met at FPR 37% because
  validation is 88% positives. HIGH would be wider than MEDIUM, which needs a human decision before DM-6.
  A second warning records that validation is separable by a single feature (sub_len AUC 1.0).
- Pooled out-of-fold thresholds on train (INFORMATION ONLY):
  - t_med_oof = 0.05769: train-OOF recall 0.947, FPR 0.0100 (GT 0.0021, lab 0.0178); per family DNS-shell 0.9999,
    dnscat2 0.911, iodine 0.998, tuns 1.0. On val: recall 1.0, FPR 0.0098.
    The pooled OOF scores rank DNS-shell above the pooled threshold even though its own fold scores it low, because
    the pooled threshold mixes four fold models.
  - t_high_oof = 1.946e-05: OOF recall 0.9998 at FPR 0.319.
  - t_high at assumed prevalence 1:100 = 0.6306: OOF recall 0.395 (dnscat2 0.668, the others 0), FPR 0.00017;
    on val recall 1.0 and FPR 0.0.
- Hypothetical precision at val t_med (a calculation, not a measurement): prior 1:100 gives 0.508; prior 1:10,000 gives 0.010.

## 7. Learning curve (3 repeats per fraction; benign train groups sampled by registered domain)

Validation-based (all values on validation, at a t_med chosen per run):

| benign fraction | all_benign: PR-AUC / recall / FPR GT / FPR lab | lab_only: PR-AUC / recall / FPR GT / FPR lab |
|---|---|---|
| 25% | 1.000 / 1.000 / 0.0002 / 0.0193 | 1.000 / 1.000 / 0.0000 / 0.0194 |
| 50% | 1.000 / 1.000 / 0.0007 / 0.0187 | 1.000 / 1.000 / 0.0002 / 0.0193 |
| 75% | 1.000 / 1.000 / 0.0007 / 0.0187 | 1.000 / 1.000 / 0.0007 / 0.0187 |
| 100% | 1.000 / 1.000 / 0.0011 / 0.0184 | same run |

Grouped-CV-based (train folds, per-fold threshold at FPR 1%):

| benign fraction | all_benign: recall@FPR1% (std) / PR-AUC / FPR GT / FPR lab | lab_only: recall@FPR1% (std) / PR-AUC / FPR GT / FPR lab |
|---|---|---|
| 25% | 0.7497 (0.0000) / 0.9910 / 0.0032 / 0.0165 | 0.7497 (0.0000) / 0.9885 / 0.0022 / 0.0174 |
| 50% | 0.7491 (0.0011) / 0.9911 / 0.0025 / 0.0171 | 0.7440 (0.0026) / 0.9900 / 0.0025 / 0.0171 |
| 75% | 0.7492 (0.0010) / 0.9905 / 0.0029 / 0.0167 | 0.7497 (0.0000) / 0.9918 / 0.0027 / 0.0170 |
| 100% | 0.7497 / 0.9919 / 0.0029 / 0.0169 | same run |

The curve is flat: more benign data of the same kind does not change recall at FPR 1%. The lab-benign FPR stays
at ~1.7-1.9% at every fraction, so collecting more lab benign of the same browsing kind is unlikely to help. The
missing piece is positive-family coverage (DNS-shell).

## 8. Source check and www probe

- A source classifier (GraphTunnel benign vs lab benign, val) gets ROC-AUC 0.723 and PR-AUC 0.705. This is unchanged
  from the www run, as expected: the benign data is the same. The two sources stay partly distinguishable.
- Training with one benign source only: GT-only training gives lab FPR **0.059** at its own t_med; lab-only training
  gives GT FPR 0.000. The lab benign is the harder negative class and is needed in training.
- www probe (val): benign with `.www` appended is flagged at t_med 0.29% (0.98% before); restoring `.www` on positives
  keeps recall at 1.0. On the CV folds, appended `.www` flags 2.8% of held-out benign (iodine fold 9.7%) against
  ~1% before. The shortcut is gone, but appending a label changes length features slightly. 0 val benign rows are bare
  www and 0 val positives end in `.www`.

## 9. Leakage checks (train vs val)

- qname, group and registered-domain overlap between train and val: 0.
- Train feature vectors that carry both labels: **0** (the www run had 138; the short-positive filter removed the overlap).
- 77% of val benign rows share an exact feature vector with some train row; 0% of val positives do.
- Features are unchanged when the registered domain is replaced (5,000 rows checked).

## 10. Saved model

- models/rf_fs1.0_20261221_dc/: model.joblib sha256 `564ad4d734dd8426bc9ed06c47ef776210d98b45c48a9989db2b5beb1320184f`,
  314,547 bytes, plus manifest.json and model_card.md. The manifest records `positive_filter` (min_pos_sub_len 10,
  counts, decision), `hyperparameter_selection` (metric, grid, the alternative pick by PR-AUC), `www_rule`,
  thresholds, OOF thresholds (information only), warnings, and `test_split_used: false`.
- Reproducibility check: refitting the selected config on the same train data gives trees with identical thresholds
  and values. Single-threaded predictions are bit-identical; with n_jobs=-1 the val probabilities differ by at most
  3.3e-16 (thread summation order), and the t_med decisions are identical. I did not re-run the whole pipeline a
  second time for a byte comparison of model.joblib.

## 11. Code and tests changed in this retrain

- ml/split.py: `DEFAULT_MIN_POS_SUB_LEN = 10`, `POS_LEN_MARK`, `DEFAULT_OUT_DC`, `apply_pos_len_filter()`,
  `assignments_path(www_rule, min_pos_sub_len)`, `build_assignments(..., min_pos_sub_len)` (filter after the www
  rule, before dedupe/split, all roles, counts by family and role in the manifest), CLI `--min-pos-sub-len` (default 10).
  The older split files were kept.
- ml/train.py:
  - `fold_recall_at_fpr()`; `grid_search` now records the per-fold threshold, recall and FPR;
  - `pick_best(res, metric)` uses recall_at_fpr1 by default, with PR-AUC as tie-break ('pr_auc' kept for comparison);
  - widened `RF_GRID` (the old grid is kept as `RF_GRID_RUN1_RUN2`);
  - `load_pool(..., min_pos_sub_len)` refuses a file whose mark differs;
  - `--min-pos-sub-len`; model-id suffix `_dc`; results tag `drop_and_strip_dc10`;
  - manifest/card fields for the filter and the selection metric; a new known-limitation line.
- ml/baselines.py: B-LR/B-GBM are selected by the same metric, and their CV recall is stored.
- ml/analysis.py: CLI `--min-pos-sub-len`; output dm4_cv_analysis_drop_and_strip_dc10.json.
- tests:
  - tests/test_ml_split.py `TestPosLenFilter` (4 tests: boundary 10 dropped / 11 kept and positives only; benign
    untouched incl. a 10-char benign; 0 = off and a negative value refused; idempotent; filter after the www strip
    on all roles, benign identical to the off run);
  - tests/test_ml_train.py `test_selection_by_recall_at_fpr1` plus min_pos_sub_len mismatch checks inside
    `test_load_pool_features_only`.
  - Full suite: 87 tests OK (results/dm4/tests_full_dc.txt).

## 12. What the humans must decide (new items from this retrain)

1. Accept or adjust the cutoff in light of section 2. Points to weigh: dns2tcp in test_unknown falls from 43,548 to
   296 rows; 248 iodine/AndIodine handshake rows longer than 10 remain positives.
2. DNS-shell recall is 0 at FPR 1% when it is held out. Decide whether this is accepted as a documented per-query
   limit, or whether training-family coverage should change. That is a data decision; I did not change the split.
3. Lab-benign FPR at t_med is 1.84% on val (1.69% mean on the CV folds), above the 1% overall target, while GT benign
   is ~0.1-0.3%. Decide whether to require FPR <= 1% per source.
4. The t_high rule still gives t_high < t_med (FPR 37%). It must be decided before DM-6.
5. RF vs B-GBM are tied under the new metric; choose which one to carry into DM-5. The RF is saved; B-GBM is not.
