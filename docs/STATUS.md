# Project status

Updated 2026-12-22. This page summarises; the linked reports hold the full numbers.

## 1. Where the project stands

The project detects DNS tunnelling from query names: a Windows agent reads Sysmon Event ID 22, and a server scores each
name with a Random Forest.

| Part | State |
|---|---|
| Dataset, features, training, one-time evaluation | Done. Main model frozen 2026-12-21 |
| Contract (schemas, fixtures) | Done offline; two change requests are not finished (section 9) |
| Server and detection engine | Walking skeleton only, tested with a simulated agent and a toy model |
| Window rule M2 | Module and tests done; not calibrated, not connected to the server |
| Name generator (`sim/exfil_sim.py`) | Offline only: writes names to a file, sends nothing |
| Windows agent, dashboard, lab DNS servers, lab experiments | Not started (the agent has a field-mapping report only) |

**Nothing has been tested end to end on the lab VMs, and the server skeleton is not ready for the lab.**

## 2. Datasets

None of the raw or extracted data is in this repository.

| Data | Used for | Source | Local path |
|---|---|---|---|
| GraphTunnel / DNS-Tunnel-Datasets (131 PCAPs, 845 MB) | tunnel names and part of the benign names | <https://github.com/ggyggy666/DNS-Tunnel-Datasets> | `data/raw/DNS-Tunnel-Datasets-main/` |
| Lab benign (own Sysmon export, 375 MB XML) | the other part of the benign names | Collected by us on the lab VM, 2026-12-07 to 12-14, NAT mode, no attack code running. **No public download** | `data/raw/lab_benign/` |
| Tranco top sites | choosing sites to browse, not training | <https://tranco-list.eu/top-1m.csv.zip> | `data/raw/tranco/` |
| StevenBlack hosts (gambling-porn) | removing unsuitable sites from that list | <https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling-porn/hosts> | `data/raw/blocklists/` |
| Synthetic names (own generator) | retraining experiments, not adopted | `sim/exfil_sim.py`, seeds 1234 and 98765 | `data/generated/` |

- GraphTunnel has no licence file. Its README asks users to cite the dataset and the paper (*GraphTunnel*, IEEE document
  10636232). We do not redistribute it.
- CIC-Bell-DNS-EXF-2021 was checked and **rejected**: its PCAPs are cut at 96 bytes, so long names are truncated.
- SHA-256 of every GraphTunnel file: [DM-1 report](reports/DM-1_dataset_report.md).
- Lab XML used: `benign_20261214_1809.xml`, SHA-256
  `f1bd5ad20d12a5bdf45a9152defd6aa1183126df4602ff22cba0906f32b2ab52`.

## 3. How the data is extracted

Run from the repository root with Python 3.13 and the packages in `requirements-server.txt`:

```
.venv/Scripts/python -m ml.datasets build --raw data/raw/DNS-Tunnel-Datasets-main --out data/processed
.venv/Scripts/python -m ml.lab_benign
.venv/Scripts/python -m features.build
.venv/Scripts/python -m ml.split
```

| Step | Output in `data/processed/` | What it does |
|---|---|---|
| `ml.datasets` | `graphtunnel_queries.parquet`, 698,405 rows | Reads the PCAPs with our own parser; keeps DNS queries over UDP/53, not responses |
| `ml.lab_benign` | `lab_benign_queries.parquet`, 15,752 rows | Reads the Sysmon XML; keeps events inside recorded sessions |
| `features.build` | `features.parquet` | GraphTunnel feature table for inspection |
| `ml.split` | `split_assignments_dc.parquet`, 538,863 rows | Applies the cleaning rules below and assigns the splits |

Cleaning rules:
1. Lowercase each name and split it with the Public Suffix List into registered domain and subdomain (`sub`).
2. Drop names without a subdomain, and duplicate names.
3. Read each capture once. `tunnel/dns2tcp-key/` is excluded because it duplicates a capture in the unknown-tool folder.
4. In tunnel captures, keep only names under the tunnel domain `ggy666.tk`.
5. **www rule:** drop benign rows whose `sub` is exactly `www`, and strip the trailing `www` label from tunnel names.
   It is a capture artifact that the first model learned as a shortcut.
6. **Data-carrying rule:** drop tunnel rows whose `sub` is 10 characters or shorter (control and polling queries).

Rules 5 and 6 apply to training and evaluation data only. The deployed system scores the real name unchanged.

## 4. Features

There are 16 features (`FEATURE_SPEC_VERSION` 1.0), computed from the subdomain only, in `features/lexical.py`.

| Group | Features |
|---|---|
| Length | `sub_len`, `sub_num_labels`, `max_label_len`, `mean_label_len` |
| Randomness | `sub_entropy`, `unique_char_ratio` |
| Character mix | `digit_ratio`, `alpha_ratio`, `other_ratio`, `hex_ratio`, `vowel_ratio` |
| Runs | `longest_digit_run`, `longest_consonant_run` |
| Alphabet flags | `charset_hex`, `charset_base32`, `charset_b64url` |

Not used as inputs: registered domain, query type, TTL, sizes, IP addresses, process fields, agent ID.

The model leans on length: `max_label_len`, `mean_label_len` and `sub_len` carry about 73% of the importance.

## 5. Train / validation / test split

- Tunnel names are grouped by **tool**, because every tunnel capture uses the same registered domain.
- Benign names are grouped by **registered domain**, 70/15/15, seed 1234.
- The leakage check found no name and no group in two splits.
- Assignment SHA-256: `e3bfa9afc41b2d5159a792abb2d6aee8f972ba559c46f29ea0eed9fa41e1be86`.

| Split | Tunnel rows | Benign rows (GraphTunnel + lab) | Tools |
|---|---|---|---|
| Train | 108,868 | 17,664 (8,777 + 8,887) | dnscat2, iodine, tuns, DNS-shell |
| Validation | 26,680 | 3,784 (1,881 + 1,903) | dnspot |
| Benign test | – | 3,785 (1,880 + 1,905) | – |
| Unknown-tool test | 228,567 | – | cobaltstrike, dns2tcp, ozymandns, tcp-over-dns |
| Robustness: crossEndPoint | 23,847 | – | AndIodine |
| Robustness: wildcard | – | 125,649 | – |

**The benign test, unknown-tool test and robustness sets were evaluated once, on 2026-12-21, and are now spent.** A later
model needs new evaluation data. Generator profiles P03, P09, P12 and P14 (seed 98765) are still unused.

## 6. Results of the frozen model

Random Forest: 200 trees, depth 6, minimum leaf 20, `balanced_subsample`.
Thresholds: MEDIUM at 0.0589 and HIGH at 0.6306.

**Cross-validation, leaving one tool out** (recall at 1% false positives): mean 0.750. dnscat2 1.000, tuns 1.000,
iodine 0.999, **DNS-shell 0.000**. LightGBM scored 0.746, practically a tie; logistic regression scored 0.481.

**Validation:** recall 1.000 at 0.98% false positives. This is an easy case: a simple length rule is also perfect on it.

**One-time test:**

| Set | Measure | MEDIUM | HIGH |
|---|---|---|---|
| Ordinary benign names | false positive rate | 0.53% | 0% (0 of 3,785) |
| cobaltstrike | recall | 0.983 | 0.980 |
| dns2tcp (only 296 rows) | recall | 0.986 | 0.169 |
| tcp-over-dns | recall | **0.209** | 0.003 |
| ozymandns | recall | **0.019** | 0.0005 |
| AndIodine (crossEndPoint) | recall | 0.999 | 0.997 |
| Wildcard: random-looking names of real services | false positive rate | **50.4%** | 4.4% |

- Average recall over the four unknown tools at MEDIUM is 0.549.
- With 1 attack query per 100 benign ones, precision at MEDIUM would be about 0.51. This is calculated, not measured.
- Full report: [DM-5](reports/DM-5_evaluation_report.md).

## 7. Model files

Every model folder has a `manifest.json` and a `model_card.md` in the repository. Only the main model's binary is
versioned. The other four binaries exist **only on the training PC**, in the same folder under `models/`.

| File | Bytes | SHA-256 | In git | Role |
|---|---|---|---|---|
| `models/rf_fs1.0_20261221_dc/model.joblib` | 314,547 | `564ad4d734dd8426bc9ed06c47ef776210d98b45c48a9989db2b5beb1320184f` | **yes** | **Main model, frozen** |
| `models/rf_fs1.0_20261214/model.joblib` | 937,355 | `6b146ff62716c05f18e5f1bc518d5b1700e03c1e4f93b6af8d0027ed8e0e9fd9` | no | First run; learned the `www` shortcut |
| `models/rf_fs1.0_20261220_www/model.joblib` | 2,027,859 | `2e9101b8ecfbbb6d13e1ba41510888bd6165e22432a3bdddde4a7913e64462e0` | no | `www` rule only |
| `models/rf_fs1.0_20261221_syn/model.joblib` | 1,664,663 | `e8b061e1b38e192de040e905b92137aa5dbf99957baabdca6bf9cab13d3fc550` | no | Synthetic data; not adopted |
| `models/rf_fs1.0_20261221_syn2/model.joblib` | 3,527,696 | `e9862823f357fd4fffec04e893d82c60703521d1026295adda8513afa421dac6` | no | Synthetic data, layout labels removed; not adopted |

A `.joblib` file is a pickle and can run code when loaded, so check the hash first. `detection/engine.py` does this
against `configs/detection.yaml`. Loading requires scikit-learn 1.10.0.

## 8. Problems found

| Problem | Outcome |
|---|---|
| All tunnel names ended in `www`, and the first model used that as a shortcut | Fixed with the `www` rule and a retrain |
| Short polling queries look like ordinary short names | Removed from the positives; not detected per query |
| An unseen tool that behaves like DNS-shell is missed at 1% false positives | Accepted limitation L1 |
| Tools with short or medium labels are mostly missed; an attacker can choose short labels on purpose | Accepted limitation L2 |
| Random-looking names of legitimate services are flagged | Accepted limitation L3; an allowlist is planned, and M2 is not expected to fix it |
| Synthetic training data dropped iodine recall to about 0 | Models not adopted; cause unknown |
| The original HIGH rule gave a threshold below MEDIUM | Rule revised before the test sets were opened |
| A batch that waits more than 5 minutes can never be delivered | Open: CR-004 |
| Escaped non-ASCII names can exceed the 253-character limit, which is an evasion path | Open: CR-001 |

Evidence limits: all training tunnels come from one dataset under one domain. Lab benign comes from one machine and is
about 99% Edge traffic. Details: [known limitations](known_limitations.md).

## 9. Open work

**Decisions for the students**
- Approve or change [CR-004](contract_change_requests/CR-004-stale-batch-retry.md), before the real agent and server are built.
- Confirm the Sysmon field mapping in the [AG-1 report](reports/AG-1_sysmon_fields.md), and collect more sample events.
- Review the draft `configs/detection.yaml`.

**To build**
- Server: login, heartbeat, audit log, rate limit, scoring timeout, remaining API routes, M2 connection.
- Windows agent, dashboard, lab DNS servers, and the sending mode of the generator.
- Contract text for CR-001 and CR-002.
- Allowlist.

**To measure**
- M2 calibration on new benign data, then lab evaluation. Current values (`v_min` 800, `f_min` 10) are starting guesses.
- One-time evaluation on the unused generator profiles, together with new benign data.
- Running the server on Kali and the agent on the Windows VM.

## 10. Tests

On 2026-12-22, 168 tests in 16 modules passed on the Windows host. The end-to-end tests use a toy model, so they show that
the parts connect, not how well the system detects. Run every module with:

```
.venv/Scripts/python -m unittest discover -s tests -p "test_*.py"
.venv/Scripts/python -m unittest tests.e2e.test_walking_skeleton
```
