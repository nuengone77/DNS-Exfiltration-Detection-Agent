# G-1 generator report (2026-12-21)

Stage G-1 of `docs/03_agent.md` (role: agent), OFFLINE form only. Built the lab
DNS query-**name** generator `sim/exfil_sim.py` from seeded DUMMY data. It writes
names to a file and sends nothing. A later stage adds real lab sending.

Why this stage exists: DM-5 (`docs/reports/DM-5_evaluation_report.md`) found the
model leans on label **length** (the 4 length features alone reproduce the full
model). Tools with short/medium labels (tcp-over-dns ~29 chars, ozymandns
`n-n.id-N.down` short labels, DNS-shell) were missed. G-1 deliberately covers a
spread of label-length and name-layout profiles the public training data lacks.
It does NOT copy any real tool's wire format and is NOT tuned to evade a
detector.

## Built
- `sim/exfil_sim.py` — offline generator. Components:
  - Zone validation: accepts only names whose TLD is exactly `test` and that
    have a registrable label (`exfil-lab.test`); refuses `exfil.test.com`,
    `test`, `example.com`, uppercase, empty, trailing-dot-empty, `.testing`.
  - Encodings `base32`, `hex`, `base36` (lossless, round-trip tested) and
    `base64url` (lossy: lowercased for DNS, so excluded from reassembly; flagged
    `lossless=False`, `decode=None`). All strip `=` padding; all DNS-safe charset.
  - Payload kinds (all synthetic, seeded RNG only): `random`, `text`, `csv`,
    `json` — so encodings are not all uniformly random. Never reads files,
    clipboard, env, system info, keyboard, or screen.
  - 16 name-layout profiles (table below), each with a stable `profile_id`,
    expressed as an explicit structured layout (not a format string) so
    reassembly is unambiguous even when data labels are all-digit (hex/base36).
  - DNS limits enforced: label 1..63 of `[a-z0-9-]`, no leading/trailing `-`,
    whole name <= 253. Over-limit names raise `DNSNameError` (never emitted).
  - `Sender` protocol (interface) + `FileSender` (offline, file only). No
    network Sender exists in this stage; CLI `--mode` accepts only `offline`.
  - Output: JSONL, one row per query with `qname, zone, profile_id, encoding,
    session_id, seq, payload_kind, seed`; plus a run manifest (`*.manifest.json`)
    with params, seed, counts, generator version, and sha256 of the output.
  - `reassemble_session()` self-test: rebuilds payload bytes from one session's
    names for lossless encodings (proves correctness; not a detection feature).
- `tests/test_sim_exfil_sim.py` — 21 tests.

## How to run
From the repo root (Windows host), using the project venv:
```
.venv/Scripts/python -m sim.exfil_sim --seed 1234 --sessions-per-profile 200 \
    --payload-min 16 --payload-max 4096 --encodings base32 hex base36 \
    --out data/generated/sample_g1.jsonl
```
Defaults: zones `exfil-lab.test cdn-like.test`, all 16 profiles, encodings
`base32 hex base36`, 5 sessions/profile. A YAML `--config` is supported but
optional (PyYAML is not in the venv; CLI flags cover everything). Output goes
under `data/generated/` which is gitignored.

## Tests actually run with output
`.venv/Scripts/python -m unittest discover -s tests` (full repo suite):
```
Ran 115 tests in 2.468s
OK
```
(One argparse `error: argument --mode: invalid choice: 'online'` line in the
output is expected — `TestOfflineOnly.test_cli_rejects_non_offline_mode`
asserts the CLI refuses any non-offline mode.)

Sim suite alone, `.venv/Scripts/python -m unittest tests.test_sim_exfil_sim -v`:
```
Ran 21 tests in 0.130s
OK
```
Coverage: zone refusals; DNS label/name limits incl. chunk > 63 and name > 253;
padding removal; round-trip per lossless encoding (200 random payloads each);
base36 leading-zero preservation; base64url marked lossy; reassembly across all
16 profiles x 3 lossless encodings; reassembly rejects lossy; seeded
determinism (same rows + byte-identical file via sha256) and different seed
differs; offline-only (no network imports in source, only `FileSender`, CLI
rejects non-offline, `FileSender` writes a file); CLI writes output + manifest.

Sample run actually executed (seed 1234, 200 sessions/profile, payload 16–4096 B,
encodings base32/hex/base36):
- 518,158 rows written to `data/generated/sample_g1.jsonl`
  (sha256 `10042472283eba68f01df65cb058b45f9c1b6144fc1bb833337a309033604be7`).
- `git check-ignore -v data/generated/sample_g1.jsonl` ->
  `.gitignore:4:data/*` (confirmed ignored; nothing committed).
- All 518,158 names valid; max name length 110 (<=253); 0 invalid.
- Rows by encoding: hex 209,384 / base32 156,067 / base36 152,707.
- Max data-label length distribution (the point of G-1): mass at short/medium
  sizes — 8:88k, 10:76k, 12:60k, 14:27k, 16:67k, 20:81k, 24:45k, 30:8k, 32:20k,
  40:18k, 48:15k, 63:11k, plus a thin tail of 1–7 char partial final chunks.
  This covers the <~30-char range DM-5 reported missing, up through the 63-char
  tunnel-like range.

## Profiles table
label_len = target chars per data label; n = data labels per name; layout left
of the zone (`seq`=per-name counter, `session`=8-char id, `counter`=per-label
counter, `up`/`d`=fixed prefix). One example name per profile (from the sample,
dummy data only).

| profile_id | label_len | n | layout (left of zone) | prefix | example |
|---|---|---|---|---|---|
| P01_s8_seq_sess | 8 | 1 | data.seq.session | – | `d75fdbb5.0.56mf111m.exfil-lab.test` |
| P02_s12_seq_sess | 12 | 1 | data.seq.session | – | `uei9722qvieg.0.fjr1pfu0.cdn-like.test` |
| P03_s16_seqdash | 16 | 1 | seq-data | – | `0-fzk6xpc9wh8wj5lt.cdn-like.test` |
| P04_s24_sess | 24 | 1 | data.session | – | `0ogyjhr68rhu7az.fcpvzpkq.cdn-like.test` |
| P05_s32_plain | 32 | 1 | data | – | `h2id41bc1ph70jan7hzg58iifkp4ffof.cdn-like.test` |
| P06_s48_seq | 48 | 1 | data.seq | – | `gewdknrufrsxe4qk…amzm.?.cdn-like.test` |
| P07_s63_full | 63 | 1 | data.seq.session | – | 63-char label + `.seq.session.zone` |
| P08_s20_pfx_up | 20 | 1 | prefix.data.seq | up | `up.4cquwmjixinofk82q5lz.0.cdn-like.test` |
| P09_s20_pfx_d | 20 | 1 | prefix.data.session | d | `d.6c6f72656d20616c7068.nwtm3pk7.cdn-like.test` |
| P10_s16_2lab | 16 | 2 | data.data.counter | – | `eb343e4b0bb7cd9b.c084ac48b5a07f8b.2.exfil-lab.test` |
| P11_s24_2lab_sess | 24 | 2 | data.data.session | – | `ebxg6zdf….ebsg63dp….<sess>.cdn-like.test` |
| P12_s30_3lab | 30 | 3 | data.data.data.seq | – | three 30-char labels + `.seq.zone` |
| P13_s20_4lab | 20 | 4 | data.data.data.data | – | four 20-char labels + zone |
| P14_s10_counter | 10 | 1 | data.counter.session | – | `736974206c.1.lg7hk0wn.exfil-lab.test` |
| P15_s40_seqsess_dash | 40 | 1 | seq-session-data | – | `0-a7hujytx-302c35392c…` |
| P16_s14_pfx_up_2lab | 14 | 2 | prefix.data.data.seq | up | `up.390nmooygc04sj.3uwl4quqlzboi1.0.cdn-like.test` |

## Assumptions
- base64url lowercasing is acceptable as a documented lossy encoding (DNS is
  case-insensitive); it is included for charset coverage only and never
  reassembled. Matches contract 7.2 feature 16's own note about dropped case.
- Zone rule "TLD must be exactly `test` and there must be a registrable label"
  matches the lab convention in `docs/01_contract.md` 7.1 (`x.test` treated as a
  TLD so registered domain = last two labels).
- Profiles are a plausibility/coverage set, not replicas of named tools. The
  `seq`/`session`/`counter`/prefix choices are generic and documented.
- Default zones `exfil-lab.test`, `cdn-like.test` so the registered domain is
  not a single constant (several zones allowed per the task).
- Output format chosen = JSONL (one object per line), easier to stream and
  append than CSV; the user asked for a CSV to train on — see "humans must
  check" for converting it.

## Not verified [ตรวจสอบ]
- Nothing here was run on the Windows lab VM, against a resolver, or with
  Sysmon. This stage sends no DNS and opens no socket by design.
- Whether these specific label-length profiles actually raise detector recall on
  the missed families is NOT tested here — that is DM-6/retrain + a fresh
  evaluation set (per the 2026-12-21 decision that `test_unknown` is spent). G-1
  only produces the names.
- The 518k-row sample is one seed/param choice, not a prescribed training set.

## Contract change requests
- None. G-1 touched only `sim/` (plus `tests/` and this report). Output rows use
  generator-local field names, not the contract event/batch schema; no
  contract field was added or changed.

## What the humans must check themselves
1. Rate classes (fast/medium/slow/low_and_slow) are intentionally NOT set — the
   generator has no `rate_qps` here. Give the numeric rates before any sending
   stage (G-2/AG sending). The contract/plan require asking you first.
2. If you want a **CSV** to train on (you said you would train it yourself):
   confirm the columns you want. The current output is JSONL at
   `data/generated/sample_g1.jsonl` with fields `qname, zone, profile_id,
   encoding, session_id, seq, payload_kind, seed`. I can add a `--format csv`
   option or a tiny converter in `sim/` in a follow-up — say the word and the
   exact columns/label convention (e.g. a `label=tunnel` column).
3. These are generator **names only**. Feeding them to the model means running
   them through the shared `features/` + `common/domain.py` (data_model's code),
   which is out of this role's folders. Decide how to join them with benign rows
   and what split they belong to (lab data is training-benign-only today; these
   synthetic positives are a new decision).
4. Confirm the profile set is adequate coverage (16 profiles, label lengths
   8–63) or ask for more/other layouts before a large generation.
5. Generated data stays out of git (`data/*`); do not commit
   `data/generated/`.

STOP after G-1. Not starting G-2, G-3, AG-2, or any sending.
