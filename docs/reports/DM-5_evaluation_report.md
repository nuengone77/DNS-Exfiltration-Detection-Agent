# DM-5 evaluation report (2026-12-21)

Role: data_model. Stage: DM-5 only (no DM-6). Model: `models/rf_fs1.0_20261221_dc` (DECISIONS 2026-12-21
"Model for DM-5"). All numbers were computed by the code in this repo, from these files:
- results/dm5/dm5_freeze.json
- results/dm5/dm5_x2_ablation.json
- results/dm5/dm5_test_results.json (sha256 `dcd22049ea3a7276345e2d2ce2ac7aa4fea23a84d87185d549a5359923dbd25d`)
- results/dm5/dm5_dryrun_val.json

The test sets were evaluated **once** (2026-12-21T06:47:05Z to 06:47:37Z). Nothing was tuned after seeing test numbers.

## Headline

- **Frozen thresholds:** t_med = 0.05887 (validation, FPR <= 1%) and t_high = **0.6306** (revised rule: OOF grouped CV,
  precision >= 0.95 at prevalence 1:100, pi = 1/101). The old t_high < t_med problem is gone.
- **Benign test FPR at t_med: 0.53%** (20 / 3,785). GraphTunnel 0.32% (6/1,880), lab 0.73% (14/1,905). At t_high: 0 / 3,785.
- **Unknown tools (test_unknown), recall at t_med / t_high:**

  | tool | recall at t_med | recall at t_high |
  |---|---|---|
  | cobaltstrike | **0.983** | 0.980 |
  | dns2tcp (n = 296 only) | **0.986** | 0.169 |
  | tcp-over-dns | **0.209** | 0.003 |
  | ozymandns | **0.019** | 0.0005 |

  - Row-weighted recall on the combined test (benign test + test_unknown) is 0.246, because tcp-over-dns is 90% of the rows.
  - The family macro recall is 0.549.
- **Ranking is much better than the threshold suggests.** PR-AUC against benign is 0.9994 for tcp-over-dns and 0.93 for
  ozymandns. Most tcp-over-dns scores (median 0.052) sit just below t_med (0.0589) but above 99% of benign test scores
  (0.027). The frozen threshold was set on validation and was **not** moved (no tuning on test).
- **Robustness:**
  - crossEndPoint (AndIodine): recall 0.999 at t_med.
  - **wildcard benign is flagged 50.4% at t_med and 4.4% at t_high.** These are random-looking labels on real CDN/app
    domains, which a per-query lexical model cannot tell from tunnels. Expected mitigation: the allowlist (X5) and
    window behaviour (M2); not done in this stage.
- **X2 (train/val only):** the 4 length features alone reproduce the full model exactly (CV recall@FPR1% 0.7497). They
  are also the reason DNS-shell is missed. Removing them, or using only character composition, catches held-out
  DNS-shell (0.908 / 1.000) but loses iodine/tuns.

## Built

- **ml/freeze.py** (step A):
  - checks the model sha256 before loading;
  - recomputes pooled OOF grouped-CV scores on train and t_high with the revised rule, and re-checks t_med on validation;
  - writes the `frozen` block, `test_split_used: false`, `thresholds_dm4_validation_rule` (history), `thresholds_detail`
    and the updated validation at_t_high, and removes the old t_high < t_med warning;
  - updates model_card.md;
  - keeps copies `manifest_prefreeze_dm4.json` and `model_card_prefreeze_dm4.md`;
  - re-checks the model sha256 after writing.
- **ml/evaluate.py** (step B):
  - Guards, before loading test data. It refuses when:
    - the manifest has no frozen block;
    - the model sha256 differs (checked before unpickling);
    - the thresholds or feature names differ;
    - the split-file sha256 differs;
    - `test_split_used` is true, or `results/dm5/TEST_USED.lock.json` exists.
  - It marks the run `started` before test rows are loaded and `finished` with a timestamp and the results sha256
    afterwards. `--dry-run-on-val` runs the same code on validation without marking anything.
  - Reports: per-family recall with Wilson 95% intervals, per-source benign FPR, combined P/R/F1/confusion matrix,
    PR-AUC/ROC-AUC, precision at assumed prevalence, robustness, examples, feature shift, model size and timing.
- **ml/ablation.py**: X2 feature-group ablation on train/val only.
- **eval/metrics.py**: `prior_from_odds`, `select_t_high_prevalence`, `wilson_interval`.
- **tests/test_ml_evaluate.py**: 7 tests.

## How to run

1. `.venv/Scripts/python -m ml.freeze`. This was already done; it refuses to run again ("already frozen").
2. `.venv/Scripts/python -m ml.ablation` (54 s).
3. `.venv/Scripts/python -m ml.evaluate --dry-run-on-val`. It checks the code path on validation only.
4. `.venv/Scripts/python -m ml.evaluate`. This was already done once (32 s); every further call raises `TestAlreadyUsedError`.

## Tests

The full suite, `.venv/Scripts/python -m unittest discover -s tests -p "test_*.py"` (results/dm5/tests_full_dm5.txt):
```
..............................................................................................
----------------------------------------------------------------------
Ran 94 tests in 0.920s

OK
```
New tests:
- refusal on a model hash mismatch;
- refusal on a threshold change or a split-file change;
- refusal when the model is not frozen;
- refusal of a second test run, both via the manifest flag and via the lock file alone;
- the prevalence formula on hand-computed numbers (TPR 0.9, FPR 0.01: pi = 1/101 gives 0.9/1.9 = 0.47368;
  pi = 1/10001 gives 0.9/100.9);
- `select_t_high_prevalence` on a 10-row hand example (0.8 at pi = 1/101; 0.6 at pi = 0.5 with min precision 0.7;
  inf when no threshold qualifies);
- the Wilson interval (0/296 upper = z^2 / (296 + z^2)).

The real second run was also attempted after the test run. It raised
`TestAlreadyUsedError: test sets already used (manifest test_split_used=True, lock=results\dm5\TEST_USED.lock.json)`.

## Results

### A. Freeze (results/dm5/dm5_freeze.json)

| item | value |
|---|---|
| model.joblib sha256 before / after | `564ad4d7…184f` / `564ad4d7…184f` (unchanged), 314,547 bytes |
| t_med (validation, FPR <= 1%) | 0.0588746; recomputed with code: 0.0588746 (equal) |
| t_high (OOF grouped CV on train, precision >= 0.95 at pi = 1/101) | **0.630574** |
| t_high on train OOF | recall 0.395, FPR 0.00017 (3 / 17,664), precision at 1:100 0.959; per family dnscat2 0.668, DNS-shell 0, iodine 0, tuns 0 |
| t_high on validation | recall 1.000, FPR 0.000 (GT 0, lab 0) |
| split file | data/processed/split_assignments_dc.parquet, file sha256 `dee7c6fa…f164`, assignment sha256 `e3bfa9af…be86` |
| frozen_at | 2026-12-21T06:43:06Z |

Note: on the train OOF scores, t_high only fires for dnscat2-like queries. HIGH is therefore a narrow,
high-confidence level, not a second recall level.

### B. Benign test FPR (per source)

| benign set | n | FPR at t_med (Wilson 95%) | FPR at t_high (Wilson 95%) |
|---|---|---|---|
| all benign test | 3,785 | 0.0053 (0.0034-0.0081), 20 FP | 0.0000 (0-0.0010) |
| GraphTunnel benign | 1,880 | 0.0032 (0.0015-0.0069), 6 FP | 0.0000 (0-0.0020) |
| lab benign | 1,905 | 0.0073 (0.0044-0.0123), 14 FP | 0.0000 (0-0.0020) |

Lab benign is below 1% on test; it was 1.84% on validation (an accepted limitation). Benign test scores have a median
of 0.0 and a 99th percentile of 0.027.

### C. test_unknown per family (tools never seen in training)

| family | n | recall at t_med (Wilson 95%) | recall at t_high (Wilson 95%) | PR-AUC vs benign test | ROC-AUC | score 1% / 10% / 50% |
|---|---|---|---|---|---|---|
| cobaltstrike | 12,886 | 0.9827 (0.980-0.985) | 0.9798 (0.977-0.982) | 0.9995 | 0.9981 | 0.004 / 0.787 / 0.796 |
| dns2tcp | **296** | 0.9865 (0.966-0.995) | 0.1689 (0.131-0.216) | 0.9975 | 0.9997 | 0.049 / 0.341 / 0.410 |
| ozymandns | 8,644 | 0.0193 (0.017-0.022) | 0.0005 (0.0002-0.0012) | 0.9305 | 0.9291 | 0.008 / 0.009 / 0.010 |
| tcp-over-dns | 206,741 | 0.2086 (0.207-0.210) | 0.0027 (0.002-0.003) | 0.9994 | 0.9943 | 0.035 / 0.042 / 0.052 |

Small-n caveat: dns2tcp has only 296 rows after the positive filter (43,252 ten-character rows were dropped as
polls). Its interval is wide and it comes from one capture.

### D. Combined test (benign test + test_unknown)

Rows: 228,567 tunnel / 3,785 benign (98.4% tunnel; nothing like a real network). PR-AUC 0.9997, ROC-AUC 0.9920.

| threshold | precision | recall | F1 | FPR | confusion matrix [[TN, FP], [FN, TP]] | family macro recall |
|---|---|---|---|---|---|---|
| t_med 0.0589 | 0.9996 | 0.2461 | 0.3949 | 0.0053 | [[3765, 20], [172323, 56244]] | 0.5493 |
| t_high 0.6306 | 1.0000 | 0.0579 | 0.1094 | 0.0000 | [[3785, 0], [215339, 13228]] | 0.2880 |

The measured precision above reflects the 98% tunnel share of this test set; it is not a real-network figure.

### E. Precision at assumed prevalence. COMPUTED, NOT MEASURED

Formula: precision = TPR*pi / (TPR*pi + FPR*(1-pi)), with pi = 1/101 for 1:100 and 1/10001 for 1:10,000.
TPR comes from the test_unknown recall and FPR from the benign test (3,785 rows).

| TPR used | threshold | 1:100 (point FPR) | 1:10,000 (point FPR) | 1:100 (FPR = Wilson upper) | 1:10,000 (FPR = Wilson upper) |
|---|---|---|---|---|---|
| combined row recall 0.246 | t_med | 0.318 | 0.0046 | 0.232 | 0.0030 |
| family macro recall 0.549 | t_med | 0.510 | 0.0103 | 0.403 | 0.0067 |
| combined row recall 0.058 | t_high | 1.0 * | 1.0 * | 0.363 | 0.0057 |
| family macro recall 0.288 | t_high | 1.0 * | 1.0 * | 0.740 | 0.0276 |
| cobaltstrike 0.983 | t_med | 0.650 | 0.0183 | 0.547 | 0.0119 |
| cobaltstrike 0.980 | t_high | 1.0 * | 1.0 * | 0.906 | 0.0881 |

\* The point FPR at t_high is 0 / 3,785, so the formula gives 1.0. That is a resolution limit of a 3,785-row benign set,
not evidence of perfect precision; the Wilson-upper columns are the honest bound. At 1:10,000 per query, most alerts
would be false at either threshold. Per-query precision at realistic prevalence is low, which supports window
aggregation (M2) and the allowlist.

### F. Robustness (after freezing; the 19 overlap rows stay excluded and unscored)

| set | n | at t_med | at t_high |
|---|---|---|---|
| crossEndPoint (AndIodine tunnel), recall | 23,847 | 0.9989 | 0.9971 |
| wildcard (benign), FPR | 125,649 | **0.5036** (0.501-0.506) | **0.0441** (0.043-0.045) |
| crossEndPoint vs wildcard | PR-AUC 0.9822, ROC-AUC 0.9971 | precision 0.274, F1 0.429 | precision 0.811, F1 0.895 |

Wildcard profile: median sub length 54, 3-6 labels, 201 registered domains; the top 5 (fbcdn.net, gvt1.com,
facebook.com, dropbox.com, mi.com) hold about 37% of the rows. The first labels are long random alphanumerics. This is
the designed hard case for lexical features. I give no examples here because these are real third-party domain names.

### G. Missed and caught examples (at t_med) and what differs from the training families

Examples are truncated to 32 characters; non-printable bytes are shown as `?`. These are tool-generated strings from
the public dataset, not personal data.

| family | missed (5) | caught (5) |
|---|---|---|
| cobaltstrike (223 missed) | `api.06ce0646e.faec6b2`, `www.1f61b3a53.35eb05e46.faec6b2`, `api.05b86798e.6653aeba`, `www.180.02b126bb4.faec6b2`, `api.140026877.6653aeba` | five `post.<long hex>…` queries |
| dns2tcp (4 missed) | `aaaaalwlaa.=auth`, `i5uaaaaycaaaaaa`, `aaaaakz6aa.=auth`, `gq4aaaaycaaaaaaaaaaaaaaaaa` | five `gq5w…` / `i5u…` base64-like payloads (dns2tcp median sub length 58) |
| ozymandns (8,477 missed) | five `<n>-<n>.id-64840.down.sshdns` | five long base32 labels (`rdulycv322rvlbu7qzc5q6lc4bk54cws…`) |
| tcp-over-dns (163,619 missed) | `ba8lb8c4mpcjhvog2mgxxrgpewezw` (+4 similar, 29 chars) | `ba8lb8c4gtcdokmbd0pjnuosp87cs` (+4 similar, 29 chars) |

Feature shift. For each test_unknown family, the features whose median differs most from the training positives
(z = difference / SD of training positives), and the nearest training family by standardised median profile:

| family | most shifted features: family median vs train-positive median (train-benign median) | nearest training family | why missed (missed vs caught medians) |
|---|---|---|---|
| cobaltstrike | sub_num_labels 6 vs 3 (1); charset_hex 0 vs 1; sub_len 196 vs 93 | dnscat2 (0.85) | missed ones are short beacons/metadata: max_label_len 9 vs 57, 3 labels vs 6 |
| dns2tcp | longest_consonant_run 8 vs 3; alpha_ratio 0.83 vs 0.38; charset_b64url 0 vs 1 | tuns (0.82) | missed ones are short control (`=auth`) and mostly-'a' headers |
| ozymandns | **max_label_len 12 vs 60**; mean_label_len 7.5 vs 46; longest_consonant_run 8 vs 3 | DNS-shell (1.67) | 8,476 of 8,644 rows (98.1%) are `…id-N.down.sshdns` downstream requests with short labels (> 10 chars, so the positive filter kept them); the other 168 are `…up.sshdns` uploads with long base32 labels (missed 8,477 / caught 167) |
| tcp-over-dns | alpha_ratio 0.83 vs 0.38; **max_label_len 29 vs 60**; longest_consonant_run 7 vs 3 | tuns (1.19) | missed and caught look alike (29-char single label, alpha 0.83 vs 0.79); the threshold cuts through the middle of the score distribution |

What kind of tool would be worth adding later (for the students; this is a suggestion, not a decision):
1. **Medium/short-label encoders**: single labels of 20-35 alphanumeric characters (tcp-over-dns-like), plus
   lowercase base36 encodings. The training families are dominated by long (~60-char) hex/base32 labels, and the model
   leans on label length.
2. **Structured multi-label requests with counters** (ozymandns `n-n.id-N.down…`, DNS-shell `<id>.cmd…`): short
   numeric/hyphen labels and fixed keywords. Both are missed for the same reason (length).
3. In general, families whose `max_label_len` is below ~30. A lab generator could produce such traffic with
   controlled label lengths, inside the lab only.

Also note: ozymandns downstream polls are a "control/polling longer than 10 characters" case. The data-carrying rule
(len <= 10) does not remove them, so they count as missed positives here. Whether they should count as data-carrying
is a human decision.

### H. X2 feature-group ablation (train/validation ONLY; test never loaded)

Groups (ours; the contract has none):
- length = sub_len, sub_num_labels, max_label_len, mean_label_len
- randomness = sub_entropy, unique_char_ratio
- char_composition = digit/alpha/other/hex/vowel ratios, longest_digit_run, longest_consonant_run
- charset_flags = charset_hex/base32/b64url

Each variant uses the same params as the frozen model and is retrained on the selected columns. The validation t_med
is chosen per variant.

| variant | n feat | CV recall@FPR1% | DNS-shell / dnscat2 / iodine / tuns | CV PR-AUC | CV FPR GT / lab | val PR-AUC | val recall@t_med | val FPR GT / lab |
|---|---|---|---|---|---|---|---|---|
| all_16 | 16 | 0.7497 | 0.000 / 1.000 / 0.999 / 1.000 | 0.9919 | 0.0029 / 0.0169 | 1.0000 | 1.0000 | 0.0011 / 0.0184 |
| only_length | 4 | 0.7497 | 0.000 / 1.000 / 0.999 / 1.000 | 0.9949 | 0.0015 / 0.0147 | 1.0000 | 1.0000 | 0.0005 / 0.0184 |
| only_randomness | 2 | 0.5398 | 0.651 / 0.770 / 0.010 / 0.729 | 0.9892 | 0.0038 / 0.0155 | 1.0000 | 1.0000 | 0.0005 / 0.0189 |
| only_char_composition | 7 | 0.4246 | 1.000 / 0.691 / 0.007 / 0.000 | 0.9526 | 0.0041 / 0.0151 | 0.9895 | 0.0084 | 0.0053 / 0.0131 |
| only_charset_flags | 3 | 0.0000 | 0.000 / 0.000 / 0.000 / 0.000 | 0.8791 | 0.0038 / 0.0019 | 0.9627 | 0.0000 | 0.0090 / 0.0026 |
| without_length | 12 | 0.4915 | 0.908 / 0.997 / 0.057 / 0.003 | 0.9792 | 0.0040 / 0.0158 | 1.0000 | 1.0000 | 0.0011 / 0.0184 |
| without_randomness | 14 | 0.7497 | 0.000 / 1.000 / 0.999 / 1.000 | 0.9938 | 0.0026 / 0.0151 | 1.0000 | 1.0000 | 0.0011 / 0.0184 |
| without_char_composition | 9 | 0.7497 | 0.000 / 1.000 / 0.999 / 1.000 | 0.9938 | 0.0035 / 0.0162 | 1.0000 | 1.0000 | 0.0005 / 0.0189 |
| without_charset_flags | 13 | 0.7497 | 0.000 / 1.000 / 0.999 / 1.000 | 0.9919 | 0.0026 / 0.0171 | 1.0000 | 1.0000 | 0.0011 / 0.0184 |

Reading: the length group carries the model. The other 12 features add nothing to recall at FPR 1% on these folds.
They do change which families are caught when length is absent: char_composition catches DNS-shell. This matches
the test findings: the unknown tools that are missed are the ones with short or medium labels. No model was changed
because of X2 (X9 skipped as instructed).

### I. Model size and prediction time

- **Model:** model.joblib is 314,547 bytes (RF, 200 trees, depth 6).
- **Hardware:** Intel Core i5-12400F (6 cores / 12 threads; Python reports "Intel64 Family 6 Model 151"), 31.7 GB RAM,
  Windows 11, Python 3.13.9, scikit-learn 1.10.0. Measured on test qnames in this run.

| mode | features (ms/query) | predict (ms/query) | single query end-to-end, median / p95 (ms) |
|---|---|---|---|
| batch of 10,000, n_jobs = -1 (as saved) | 0.024 | 0.005 | 29.8 / 32.7 (300 single queries) |
| batch of 10,000, n_jobs = 1 | 0.025 | 0.007 | 12.0 / 14.9 |

Scoring all 381,848 test/robustness rows took 0.41 s (predict only). For one-query-at-a-time serving, n_jobs = 1 is
2.5x faster than the saved n_jobs = -1 because of thread start-up. This is a note for DM-6/server; I did not change it.

## Assumptions

- "1:100" means odds of one attack query per 100 benign, so pi = 1/101 (as written in DECISIONS). "1:10,000" means
  pi = 1/10001. The DM-4 information value used pi = 0.01; it gives the same t_high (0.6306).
- TPR for the prevalence calculation is reported two ways: row-weighted (dominated by tcp-over-dns) and family macro.
  Neither is "the" real-world TPR.
- Robustness: crossEndPoint = label-1 robustness rows (all AndIodine); wildcard = label-0 robustness rows. Checked
  against origin_folder in graphtunnel_queries.parquet: crossEndPoint has label 1 only and wildcard label 0 only.
- The X2 feature groups are my own grouping (none in contract 7.2).
- The run is marked "used" before test rows are loaded, so a crash would also block a re-run (a human would decide).
- Wilson 95% intervals are used for the small-n caveat.

## Not verified [ตรวจสอบ]

- Whether the ozymandns `down` queries and the cobaltstrike short `api.` / `www.` beacons carry data
  (protocol-level meaning not checked).
- Timing on the Kali VM / server hardware (measured on the host only).
- The OOF fold models use n_jobs = -1. Their scores can differ at the ~1e-16 level between runs; the t_high value
  equals the DM-4 information value, so the effect was nil here.
- The dns2tcp result rests on 296 rows from one capture.

## Contract change requests

None.

## What the humans must check / decide

1. **tcp-over-dns and ozymandns are mostly missed at t_med** (20.9% / 1.9%). Ranking is good for tcp-over-dns
   (PR-AUC 0.9994), so the miss is partly where the validation-chosen threshold sits. The threshold must not be changed
   on the basis of these test numbers; a change needs a new validation design (e.g. thresholds from OOF grouped CV)
   decided first, and a fresh test set.
2. **Wildcard benign is flagged 50% at t_med.** Decide on the allowlist (X5) and the window design (M2) before
   deployment. This is the biggest false-positive risk found.
3. Whether to add training families with short or medium labels (section G). This was the planned decision point
   after DM-5: an extra dataset or a lab generator.
4. Whether ozymandns downstream polls (long but data-free) should count as positives. That would extend the
   data-carrying rule.
5. HIGH (t_high = 0.63) fires mainly on dnscat2/cobaltstrike-like queries (train OOF recall 0.40; dns2tcp 0.17 on test).
   Confirm this narrow meaning of HIGH.
6. For DM-6/server: consider loading the model with n_jobs = 1 for per-query scoring.
