# Project status

Updated 2026-12-25. This page summarises; the linked reports hold the full numbers.

## 1. Where the project stands

The project detects DNS tunnelling from query names: a Windows agent reads Sysmon Event ID 22, and a server scores each
name with a Random Forest.

Evidence for the thesis, and every method change with its reason (Thai): [thesis_evidence.md](thesis_evidence.md).

| Part | State |
|---|---|
| Dataset, features, training, one-time evaluation | Done. Main model frozen 2026-12-21 |
| Contract (schemas, fixtures) | Done offline; CR-002 is not finished (section 9) |
| Server: receiving batches, database, heartbeats, detection and scoring, login, dashboard API and audit log (V-1 to V-7) | Done and tested on the Windows host with a simulated agent. Starts from a config file |
| Window rule M2 | Connected to the server, MEDIUM only; **not calibrated** |
| Name generator (`sim/exfil_sim.py`) | Offline: writes names to a file. Sending inside the lab: `sim/lab_send.py` (4 rates, through the Windows DNS client, refuses without isolation), checked with `lab/check_sim.py`. Three dev sessions on the VMs 2026-12-23: all 300 names arrived once at both servers. Recomputed on the host: M1 flagged all 100 names with 32-character labels and none of the 200 with 8-character labels; M2 flagged every session |
| Dashboard | UI-1 to UI-5 done: mock API, login, overview with chart, alert list with filters and paging, alert detail, triage, agents page, model page, return to the login page when the session ends (typed notes are kept in memory), clear empty and error messages. Tested automatically in headless Edge against the real server with made-up data: hostile text stays text, no request leaves the server, pages fit at 1280 and 390 px |
| Lab DNS server, isolation checks | Done (O-2, O-3; guide: `lab/README.md`), checked on both VMs |
| Windows agent | AG-2 done, checked on the VM (20 of 20 names, right programs): collects Sysmon events into local files. AG-3 done (hash chain, size limit); on the VM `--verify` said OK, and found all 20 changed lines after an edit. AG-4 done (sends to the server): on the VMs 49 of 49 events arrived once, including a server outage. AG-5 built (heartbeat every 30 s with counters, CPU and memory), checked on the VMs: shown silent after the agent was stopped, online again after a restart, 170 of 170 events at the server once. Four MEDIUM alerts appeared there without any attack traffic: false alarms on two Windows TPM lookups (known_limitations.md L6) |
| Lab experiments | Planned and approved (`experiment_plan.md`); only 3 dev sessions so far, no measured result |

The server runs on Kali with the frozen model since 2026-12-23
(login and overview page seen in Firefox there). The same day the agent on the Windows VM sent its first 21 events to it:
all arrived once and were scored. With the server switched off, 20 events waited and arrived once after its restart (49 in
total, none missing). Three dev attack sessions with dummy data followed the same day, to try the system, not to measure it.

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
against `configs/detection.yaml`, which also pins the hash of `manifest.json`. Loading requires scikit-learn 1.10.0.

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
| A batch that waits more than 5 minutes could never be delivered | CR-004 approved; done on both sides |
| Escaped non-ASCII names can exceed the 253-character limit, which is an evasion path | CR-001 approved in another form (no escaping), done |

Evidence limits: all training tunnels come from one dataset under one domain. Lab benign comes from one machine and is
about 99% Edge traffic. Details: [known limitations](known_limitations.md).

## 9. Open work

**Decisions for the students**
- Confirm the Sysmon field mapping in the [AG-1 report](reports/AG-1_sysmon_fields.md), and collect more sample events.
- Decide D7 (TLS). Without it, dashboard passwords and session cookies cross the lab network unencrypted.
- Review the draft `configs/detection.yaml`, including the new `manifest_sha256`.
- `docs/security_design.md`, which defines tests S1 to S16, is missing. The V-1 tests follow `docs/04_server.md` instead.

**To build**
- Dashboard: let someone without ML knowledge read an alert page (acceptance check in docs/05_dashboard.md). Optional stage UI-6: alert/incident switch, audit page, CSV.
- Server: store the `chain_head` of every batch, so that a recomputed spool can be found out.
- Behaviour rules and programs that go around the Windows DNS client: [behaviour_and_bypass_plan.md](behaviour_and_bypass_plan.md), approved 2026-12-27. Sysmon settings (`lab/sysmon/set_config.ps1`) and recording of Event ID 1 and 3 are written, not yet tried on the VM; the rules are not built.
- The real lab experiments: [experiment_plan.md](experiment_plan.md), approved 2026-12-23. Next: benign-dev collection (`lab/README.md` section 6), scored with `eval/benign.py` (built and tested, no new data yet).
- Contract text for CR-002.
- Allowlist.

**To measure**
- M2 calibration on new benign data, then lab evaluation. Current values (`v_min` 800, `f_min` 10) are starting guesses.
- One-time evaluation on the unused generator profiles, together with new benign data.
- Running the server on Kali and the agent on the Windows VM.

**How scoring behaves when something is wrong (V-5)**
- Events are saved first and scored by a background thread. A reply to the agent never waits for the model.
- If the model or manifest does not match its pinned hash, the server still starts and saves events, but does not score.
  After the files are fixed and the server is restarted, the saved events are scored.
- If the model fails or takes over 10 s, the log and audit log say `scoring_unavailable`. A failure is retried
  automatically. **A model that hangs forever needs a server restart.** `GET /api/v1/summary` shows it as
  `scoring_available: false`.
- An event that breaks the model is set aside (`event_not_scored`) so it cannot block the others.

**Dashboard accounts (V-6)**
- There is no default account. Create one on the server machine; the command asks for the password:
  `python -m server.accounts add <name> --role analyst` (or `admin`, which can also read the audit log).
- `password`, `remove` and `list` work the same way, also while the server runs.

**Agent tokens and keys (O-4)**
- First agent: `python -m scripts.agents add win-vm-01 --bind-ip <server's lab IP>`. This also makes `configs/server.yaml`.
  Further agents: `add <name>` only. Then restart the server.
- Copy `agent.token` and `agent.key` from `secrets/to_agent/<name>/` to the agent's machine, then run
  `python -m scripts.agents delivered <name>`, which deletes them here. On the agent's machine only the account that runs
  the agent may read them. Both are one line of text: the bearer token, and the HMAC key as 64 hex characters.
- New token and key: stop the agent, `rotate <name>`, restart the server, copy the files, start the agent.
- Remove an agent: `revoke <name>`, restart the server. **Until the restart the old token still works.**
- The script never prints a secret, refuses to write one where git would take it, and limits the files to this account.
  A deleted file may still be recoverable from the disk; if a secret may have leaked, rotate.

**The Windows agent (AG-2 to AG-5)**
- As administrator on the Windows machine: copy `configs/agent.example.yaml` to `configs/agent.yaml`, then `python -m agent`.
  `python -m agent --show 20` prints the last events. It needs only PyYAML (`requirements-agent.txt`).
- Sending: set `server_ip` in `configs/agent.yaml` and put `agent.token` and `agent.key` (see O-4 above) in the agent's
  `secrets/` folder. The agent limits that folder to its own account. `server_ip: ""` = collect only.
- Batches go one at a time and in order. If the server is away, events wait in the spool and are tried again after 1, 2, 4
  ... at most 60 seconds. A restart sends the same batch again with the same number and bytes. `--show N` ends with how
  many events are at the server and how many wait. On the server, `python -m lab.check_server` says if any is missing.
- Whatever the server answers, the agent throws nothing away and keeps trying, also for 401, 403, 409 and 413; the reason
  is in `agent.log`. Only single events that the server refuses inside an accepted batch are counted and not sent again.
- Heartbeat: every `heartbeat_interval_s` (30) the agent reports its counters, spool size, CPU and memory. The server shows
  it as silent after 120 s without one, and writes `agent_silent` and later `agent_back` to the audit log. While the agent
  cannot read the Windows log or its spool is full, it sends none, so that it does not look healthy.
  **It does not notice that Sysmon itself was stopped:** the log can still be read then, but nothing new arrives.
  `cpu_pct`: 100 = one core. It includes the `wevtutil` programs the agent starts; `rss_mb` does not.
- A spool line that was changed is not sent, because the signature would make it look genuine. The server sees a gap.
- **Limit:** without TLS (D7) the agent cannot recognise a false server. One on the lab network could take the events
  and confirm them. Their copies stay in the spool until space is needed.
- Events are in `data/agent/spool-*.jsonl`, readable by this account only. The DNS answer, the user name and the computer
  name are never written.
- After a restart or crash it continues where it stopped, without loss or duplicates. If the Windows log was cleared or
  overwritten before it was read, it says so and adds to `gap_events`. After overwriting that number is an upper limit,
  because other Sysmon entries are numbered too; after clearing nothing tells how many there were, so it adds 1.
- `python -m agent --verify` finds changed, removed or added events (hash chain, AG-3). The agent also checks at every start,
  reports what it finds in `agent.log` and goes on. **Limit:** someone with write access can compute a new chain. That shows
  only against an earlier chain head kept elsewhere. Agents send it with every batch, but **the server does not store it
  yet**, so this is not possible today.
- When `spool_max_bytes` is reached, the oldest files that were sent completely are deleted. Events that were not sent are
  never deleted: the agent stops reading and they wait in the Windows log (1 GB on the lab VM). The spool has room for about
  280,000 unsent events.
- A spool from before AG-3 has no chain and is refused: move the folder `data/agent` away.
- **Reverting the VM to a snapshot also reverts the event numbers.** The server must then start with a new database, or the
  agent with a new name.

**What the audit log holds (V-7)**
- Server starts and stops, with the settings in use, and `config_changed` when a setting, the model, the allowlist or an
  agent's token or key differs from the last start. Secrets appear only as fingerprints.
- Every batch and its result, refused heartbeats, silent agents, sequence gaps, scoring problems, accounts, logins, triage.
- Requests refused before the sender was proven are counted and written once a minute, so a flood cannot fill the
  database. A crash can lose the last minute of these counts.
- Rows cannot be changed through SQL, but **someone who can edit the database file on the server can still change them**.

**Dashboard pages (UI-1 to UI-4)**
- To work on the pages without the server: `.venv/Scripts/python dashboard/mock/server.py`, then open
  <http://127.0.0.1:8100>. The data is made up. `alice` is an admin; any password except `wrong` works.
- The real server serves the same pages from `dashboard/static/` at its own address.

## 10. Tests

The lab DNS server and the Kali isolation check also ran on real Linux (Ubuntu in WSL): FAIL with internet access, PASS in a
network namespace without a way out. On 2026-12-22 the user ran both
checks on the two VMs: FAIL on NAT, PASS (8 of 8 each) on Host-only. Programs that send DNS themselves, such as
`nslookup`, are not seen by Sysmon: L4 in `docs/known_limitations.md`.

On 2026-12-27, 425 of 427 tests in 34 modules passed on the Windows host. Two were skipped: the file
permission checks run on Linux only. The end-to-end tests use a toy model, so they show that
the parts connect, not how well the system detects. Run every module with:

```
.venv/Scripts/python -m unittest discover -s tests -p "test_*.py"
.venv/Scripts/python -m unittest tests.e2e.test_walking_skeleton tests.e2e.test_ingest_security tests.e2e.test_storage_and_agents tests.e2e.test_scoring tests.e2e.test_dashboard_api tests.e2e.test_audit tests.e2e.test_dashboard_browser tests.e2e.test_agent_sender
```

The browser tests need `pip install -r requirements-test.txt` and use the installed Microsoft Edge (on Linux:
`python -m playwright install chromium`); without them they are skipped. To save pictures of every page, set
`DASHBOARD_SCREENSHOTS` to a folder first. The pictures of 2026-12-22 are in `results/ui5/`, which is not in git.

Scoring time with the frozen model on the Windows host, measured on random names (first figures for X6, to be repeated on Kali):

| Names in one group | Model time, median |
|---|---|
| 1 | 26 ms |
| 100 | 28 ms |
| 500 | 46 ms |

With 100,000 stored alerts, the summary query took 0.15 s and the other dashboard queries under 0.05 s.

The agent and server programs together, on the Windows host (2026-12-23): 20,000 recorded events that waited in the spool
arrived and were scored in 23.5 s, including a server outage of about 4 s. Every event arrived once, unchanged and in order.

Scoring and saving 20,000 stored events took 2.9 s. Restoring the M2 windows from them after a restart took 2.5 s.
