# M2 design: detection over time windows

Status: design accepted 2026-12-22. Step (a), `features/window.py` with offline tests, is built. Since V-5 it is
connected to the server (`detection/pipeline.py`), MEDIUM only. It has not been evaluated on new data. `v_min` and `f_min` are starting proposals, not calibrated or frozen.

## 1. What M2 is for, and what it is not for

M2 looks at all names one machine asks under one registered domain in a period, instead of one name at a time (M1).

| limitation (docs/known_limitations.md) | does M2 help? | evidence so far |
|---|---|---|
| L2 short/medium-label tools | **likely yes** | volume does not depend on label length |
| L1 unseen DNS-shell-like tools | likely yes | same reason |
| L3 wildcard benign | **no, it can make it worse** | about 88% of wildcard windows pass the proposed rules (section 4) |
| slow exfiltration | only above a floor | section 5 |

L3 still needs the allowlist (X5) and stays a limitation for domains that are not on it.

## 2. A fixed rule, not a second trained model

Reasons:
- The public dataset has one tunnel domain and tool speeds set by its testbed. A model trained on it would learn the
  testbed. This is why DECISIONS (DM-1) chose M1.
- A rule with two numbers can be calibrated on benign data only, explained in one sentence, and turned into a clear
  statement of what is missed.

M1 stays unchanged: same frozen model, same t_med and t_high.

### Signals, per (agent_id, registered_domain, window)

| signal | definition | catches |
|---|---|---|
| `V` | sum of `sub_len` over **distinct** subs | data volume, whatever the label length |
| `F` | number of distinct names with M1 score >= t_med | many tunnel-looking names |

Distinct subs are used so that a heartbeat repeating one name (B7) does not add up. Empty subs are ignored.

### Windows

- Two sizes: 600 s and 3600 s. Non-overlapping, aligned to the epoch (contract 7.2), using event time.
- Both signals only grow inside a window, so the alert is raised as soon as the limit is crossed. There is no need to wait
  for the window to close.
- Known cost: a burst that straddles a boundary is split between two windows.

### Verdict

| condition | level |
|---|---|
| `V >= v_min` | MEDIUM |
| `V >= v_min` and `F >= f_min` | HIGH |
| either of the above, domain on the allowlist | INFO (stored, not alerted) |

- Starting proposal: `v_min = 800` characters and `f_min = 10`, for both window sizes.
- At most one alert per key, window and level. It lists up to 5 example names and the source processes.
- Short-label tools reach MEDIUM only, because M1 does not flag their names.
- HIGH here is **not** shown to have 95% precision. Wildcard-like traffic also reaches it.
- Until the lab evaluation is done, HIGH is reported as MEDIUM (`high_enabled = False`). The rule level is still recorded,
  so the evaluation can measure it.

## 3. Benign measurement behind the starting values

Lab benign, 16 browsing sessions, 18.7 hours. Test-split domains were left out. M1 scores are out-of-fold for the training
domains. Script: `scripts/m2_probe_benign.py`.

| per domain and window | 600 s | 3600 s |
|---|---|---|
| windows | 22,275 | 13,126 |
| V: 99% / 99.9% / maximum | 112 / 211 / **536** | 158 / 357 / **596** |
| F: 99.9% / maximum | 2 / **7** | 4 / **8** |
| windows with V >= 400, per hour | 0.16 | 0.48 |
| windows with V >= 800 | 0 | 0 |

For comparison, M1 alone flags about 16 events per hour in the same data.

**Correction 2026-12-23.** The table leaves out the domains of the test split. `eval/benign.py` repeats it exactly for the
other domains (22,275 and 13,126 windows, maxima 536 and 596). With **all** domains of the same recordings, V >= 800 occurs
in 7 windows and V >= 400 in 29, in 18.7 hours. All 7 are the advertising domain `googlesyndication.com` in the 3600 s
window, up to V = 1021. So the starting value 800 is over the budget of 1 false alert per 8 hours on this data. The value
is not changed because of this; the rule in section 6 sets it from new recordings.

Read this with care:
- The values were chosen after looking at this data, so 0 false alerts is not an estimate of the real rate.
- Even taken at face value, 0 in 18.7 hours only bounds the rate below about 0.16 per hour (95%), or about 4 per day of
  continuous browsing.
- The sessions visit many sites once for 8 seconds, almost all in Edge. Long use of one service, video, Teams, updates and
  developer tools would give larger V on one domain and are not represented.

## 4. Check on already-spent sets (information only)

The starting values were fixed before this check and were not changed after it. Script:
`scripts/m2_probe_spent_info_only.py`.

| set | 600 s windows with V >= 800 | also F >= 10 |
|---|---|---|
| wildcard (**benign**) | **89.5%** | **87.9%** |
| tcp-over-dns | 100% | 100% |
| ozymandns | 100% | 100% |
| dns2tcp | 96.2% | 96.2% |
| cobaltstrike | 91.7% | 75.0% |

- `wildcard` has about 125,000 distinct names from one host in about 1 hour, across 207 domains. That is far denser than
  the lab browsing, so it may not represent one user's machine. It still shows that volume does not separate such
  services from tunnels.
- The tunnel sets run at full speed with few windows (5 to 41 per tool). They say **nothing** about slow exfiltration.

## 5. What M2 will miss by design

- With `v_min = 800`, one domain can carry just under 800 characters per window unnoticed: about 500 bytes with base32 or
  400 bytes with hex. The 3600 s window therefore leaves up to about 500 bytes per hour, or 12 KB per day, per domain.
- Spreading data over many registered domains multiplies that amount.
- Tunnels through an allowlisted domain end up as INFO (scenario A3).

Expected results by rate, calculated and not measured. Data labels only; the rates are a proposal for A4:

| rate class (proposed) | queries/s | 8-char chunks | 24-char chunks | 48-char chunks |
|---|---|---|---|---|
| fast | 2 | caught, ~50 s | caught, ~17 s | caught, ~8 s |
| medium | 0.2 | caught, ~8 min | caught, ~3 min | caught, ~1.5 min |
| slow | 0.02 | **missed** (576 per hour) | caught, ~28 min | caught, ~14 min |
| low_and_slow | 0.002 | **missed** | **missed** | **missed** (346 per hour) |

Times assume the transfer starts at the beginning of a window and is long enough to reach the limit.

Note 2026-12-23: V counts the whole subdomain, so sequence and session labels add to it. In the first lab session with
8-character chunks (P01, about 20 characters per name with those labels) V reached 800 at name 41, not at name 100. For
such layouts the table is too pessimistic; "missed" there holds for names that carry data labels only.

## 6. Data needed

| set | content | use |
|---|---|---|
| benign-dev | new lab sessions: long use of a few sites, video, Office/Teams, Windows Update, pip/git | set `v_min`, `f_min` |
| benign-test | the same kinds, on other days | once, after freezing |
| attack-dev | generator, training profiles, 4 rates | check the code and the table in section 5 |
| attack-test | held-out profiles P03, P09, P12, P14, 4 rates | once, after freezing |

- Calibration rule (to be agreed **before** collecting): the smallest `v_min` from 400, 800, 1600, 3200 with at most
  1 false alert per 8 hours on benign-dev, without the allowlist. The same rule sets `f_min` from 5, 10, 20.
- What counts as one false alert: every alert M2 emits. One noisy domain can therefore count several times (up to 6 for
  the 600 s windows and 1 for the 3600 s window in an hour). This is the strict reading, fixed before collecting.
- Benign collection: NAT, no generator running, no personal accounts. Attack sessions: Host-only, `.test` zones, dummy
  data, and the pre-experiment checklist first.
- Attack sessions are sent with `sim/lab_send.py` (first session on the VMs 2026-12-23), see lab/README.md section 5.

## 7. Evaluation

- Compare: M1 only, M2 only, M1 or M2. Each with the allowlist on and off (X5).
- Report: sessions detected per tool profile and rate (with intervals), time to alert, false alerts per hour per benign
  scenario B1-B7, and bytes sent before the alert.
- Report wildcard-like benign separately. Do not average it away.

## 8. Implementation notes

- `features/window.py`: a pure function over events, shared by offline evaluation and the server.
- State per open window: the set of distinct subs, with a cap per window and per agent so that a flood cannot exhaust
  memory. The per-window cap cannot change the verdict. The per-agent cap can: a machine that queries very many names
  pushes out its own oldest windows, slow ones first. This is counted in `evicted_windows` and must be shown, not ignored.
- Late events are placed by event time. Re-sent events cannot count twice, because V and F count distinct names.
- State expires by the server's clock, never by event time. Otherwise one far-future timestamp could blind detection.
- State is in memory. After a restart the server rebuilds it from events received in the last 2 hours (at most 200,000).
  The database keeps one alert per agent, domain, window and severity, so a rebuild does not repeat alerts.
- The agent must run with `forward_mode: all`. The pre-filter drops subs shorter than 6 characters, which hides very short
  chunks from `V`.
- Tests (`tests/test_features_window.py`): hand-computed windows, boundary split, duplicates, late events, allowlist, caps,
  forged clock, and a comparison with a brute-force count in random order. On the benign data of section 3 the module
  gives the same V and F as the probe script in all 35,401 windows.

Order of work: (a) window.py and tests, offline; (b) benign-dev collection and calibration; (c) freeze;
(d) lab sending and the one-time evaluation.

## 9. Contract changes needed (CR-003, approved 2026-12-22)

1. Section 7.2: add `V` (sum over distinct subs; the current `sum_sub_len` does not say distinct) and `F`.
2. Section 9: two window sizes in place of one `window_s` (default 60), plus `v_min` and `f_min`.
3. Section 6.1: a window alert, which has no single `event_id` or `qname`.

## 10. Decisions (accepted by the students, 2026-12-22)

1. A fixed rule, not a trained window model.
2. M2 reports MEDIUM only until the lab evaluation is done.
3. False-alert budget: at most 1 per 8 hours.
4. The four rates in section 5 are the A4 rate classes: 2, 0.2, 0.02 and 0.002 queries/s.
