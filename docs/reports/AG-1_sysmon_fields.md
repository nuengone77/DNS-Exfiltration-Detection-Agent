<!-- AG-1 report from dns-endpoint-agent, verified by the coordinator on 2026-12-07 (repo untouched; field list and QueryName/UtcTime values re-read from the sample). Mapping CONFIRMED by the students on 2026-12-23. -->

> **Added by the coordinator, 2026-12-23**, from 164,737 real events of the lab VM (benign_20261214_1809.xml). It settles
> several points marked UNVERIFIED below.
> - Every event has the same 9 Data fields and event version 5. There is no query type.
> - QueryStatus: 0 (158,876), 1460 timeout (4,888), 9501 no records of that type (756), 9003 name does not exist (158),
>   and a few others.
> - `<unknown process>`: 16 events. The GUID is then all zeros, while the PID and sometimes the user are set. The agent
>   sends `process: null`, as the contract says.
> - Names: 675 end in a dot, 39 contain upper case, 4,293 have no dot at all, none has a character outside `A-Za-z0-9._-`.
>   Longest: 110 characters. Paths below `C:\Users\` always carried the account name of the User field.
> - TimeCreated is later than UtcTime by 1.4 s (median), 2.9 s (99%) and 9,730 s at most. The cause of the largest was not
>   looked into. Busiest second: 89 events.
> - Unusual names, one run of `python -m lab.check_agent --odd` on the VM, 2026-12-23, asked with Resolve-DnsName: Thai
>   text and accents arrive as the characters themselves; upper case, a final dot, a space and an underscore stay; the
>   control character U+0001 arrived as `_`. Not checked: what these names looked like on the wire, and names whose raw
>   bytes are not valid text.

# AG-1 report: Sysmon Event ID 22 field inventory and mapping to the contract

Stage AG-1 only. This is a report: I wrote no project code. I did not change any repo file (`git status` is the same as at session start) and I am not starting AG-2.

## Built
Nothing in the repo. There is one scratch script, outside the repo, that I used for the checks:
`C:\Users\<USER>\AppData\Local\Temp\claude\s\843882364269\scratchpad\ag1_inspect.py`

### 1. Fields that exist in the 3 samples
All 3 events have the same set of fields. The file starts with a UTF-8 BOM (`ef bb bf`), is 3536 bytes, and holds 3 `<Event>` documents with no root element, separated by CRLF. The events are newest-first (EventRecordID 5563, 5562, 5561), which is the order `Get-WinEvent` uses by default. User name, host name and IPs are redacted below.

**System section**, in document order:
| Element | Example |
|---|---|
| Provider @Name, @Guid | `Microsoft-Windows-Sysmon`, `{5770385f-c22a-43e0-bf4c-06f5698ffbd9}` |
| EventID | `22` |
| Version | `5` |
| Level | `4` |
| Task | `22` |
| Opcode | `0` |
| Keywords | `0x8000000000000000` |
| TimeCreated @SystemTime | `2026-12-07T04:32:58.2795647Z` |
| EventRecordID | `5563` |
| Correlation | empty element |
| Execution @ProcessID, @ThreadID | `4420`, `12720`. These belong to the process that wrote the log entry. All 3 events have the same value, and it is not the process that made the query (ProcessId 9380). |
| Channel | `Microsoft-Windows-Sysmon/Operational` |
| Computer | `<HOST>` |
| Security @UserID | `S-1-5-18` |

**EventData `<Data Name=...>`**, in document order:
| Name | Example |
|---|---|
| RuleName | `-` |
| UtcTime | `2026-12-07 04:32:56.313` |
| ProcessGuid | `{XXXXXXXX-36f0-6b16-500a-000000000800}` (first group redacted) |
| ProcessId | `9380` |
| QueryName | `storage.live.com` |
| QueryStatus | `0` (all 3 events) |
| QueryResults | `type: 5 <cname>;type: 5 <cname>;::ffff:<IPv4>;` |
| Image | `C:\Users\<USER>\AppData\Local\Microsoft\OneDrive\OneDrive.exe` |
| User | `<HOST>\<USER>` |

The samples have no Data field for query type, response size, TTL, file hash, command line or parent process. The `type: 5` inside QueryResults is a record type in the answer list. It is not the query type of the question, and it must not be used as qtype.

### 2. Mapping to the contract event (docs/01_contract.md section 1)
| Contract field | Source | Status |
|---|---|---|
| schema_version | constant `"2.0"` | set by the agent |
| event_id | agent makes a uuid4 | set by the agent. Sysmon has no such field. EventRecordID is a per-log counter, useful for the AG-2 bookmark but not part of the contract. |
| agent_id | agent config | set by the agent |
| seq | agent state file | set by the agent |
| ts_utc | `UtcTime`, rewritten as `YYYY-MM-DDTHH:MM:SS.mmmZ` | VERIFIED (format seen, see 6) |
| source | constant `"sysmon_eid22"` | set by the agent |
| dns.qname | `QueryName`, sent as seen | VERIFIED for plain ASCII lower-case names only (see 4 and 5) |
| dns.qtype | none | UNVERIFIED / absent. Set to `null`. The samples back the contract's assumption that Event 22 has no qtype. |
| dns.status | `QueryStatus`, kept as a string (`"0"`) | VERIFIED for `0` only. What non-zero values look like (for example NXDOMAIN) is UNVERIFIED. |
| (response size) | none | UNVERIFIED / absent. The contract and the plan already forbid using it. |
| process | built from the Data fields below | VERIFIED for a normal long-running process. `<unknown process>`, which the contract says should give `null`, does not appear in the samples: UNVERIFIED. |
| process.pid | `ProcessId` → int | VERIFIED |
| process.guid | `ProcessGuid`, kept as-is with the braces | VERIFIED |
| process.image_path | `Image`, after the `C:\Users\<USER>\` substitution | VERIFIED. Whether paths can arrive in different letter case, so the substitution must ignore case, is UNVERIFIED. |
| process.name | basename of `Image` (`OneDrive.exe`) | derived by the agent. There is no separate field for it. |
| process.sha256 | none in Event 22 | `null` (only set if F2.5 is turned on) |
| pf | computed by the agent | not from Sysmon |

The agent must not use `Execution/@ProcessID` for process info: it is the logging process (4420), not the process that made the query (9380).

### 3. Fields to drop when collecting (before spool and before sending)
- **QueryResults**: forbidden. Contract section 1 forbids `QueryResults` (the DNS answer), real user names, command line and file contents, citing C1 and C2. docs/03_agent.md section 5 (C1, C2, F1.7) also says not to send `QueryResults`. It holds resolved IPs and CNAMEs.
- **User** (`<HOST>\<USER>`): forbidden. The contract forbids "ชื่อผู้ใช้จริง" (real user name).
- **The user name inside `Image`**: must be replaced with `C:\Users\<USER>\` (contract section 1, `[กำหนด]`).
- **Not in the contract, so drop under F1.7 (collect the least)**: Computer (host name), Security/@UserID, Execution ProcessID/ThreadID, RuleName, Provider, Version, Level, Task, Opcode, Keywords, Correlation, Channel and TimeCreated. EventRecordID may be kept locally as a bookmark only (AG-2), never sent.

### 4. What QueryName looks like
- 3 of 3 have no trailing dot, are all lower case, and are pure ASCII.
- The samples cannot show whether Sysmon keeps upper case or a trailing dot. The lab test in 5 covers both.
- `common.domain.split_qname` results (the real output is under "Tests actually run"):
  - `storage.live.com` → qname `storage.live.com`, registered_domain `live.com`, sub `storage`
  - `skydrivesync.policies.live.net` → qname `skydrivesync.policies.live.net`, registered_domain `live.net`, sub `skydrivesync.policies`
  - `self.events.data.microsoft.com` → qname `self.events.data.microsoft.com`, registered_domain `microsoft.com`, sub `self.events.data`

### 5. Non-ASCII (CR-001)
These 3 samples cannot answer CR-001: every name in them is plain ASCII.

Proposed lab test, to be run on the lab Windows VM only, and only after the devops isolation check PASSes. It sends a handful of single A queries for `.test` names through the VM's own resolver, which must be the lab DNS server. There is no tunnelling and no data encoding, and `.test` is a reserved name that does not resolve publicly. Most of these names will get NXDOMAIN, which also gives us a sample of a non-zero QueryStatus.

```powershell
# CR-001 probe. Lab VM only, after isolation PASS. Fill in both values.
$LabResolver = '<LAB_DNS_IP>'          # the lab DNS server IP
$Zone        = 'exfil-lab.test'         # the lab zone; must end in .test
if ($Zone -notmatch '\.test$') { throw 'Zone must end in .test - stop' }
$active = (Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object ServerAddresses).ServerAddresses
if ($active -notcontains $LabResolver) { throw "VM resolver is not the lab resolver ($($active -join ',')) - stop" }
$start = Get-Date
$s = Get-Date -Format 'HHmmss'
$names = @(
  "ascii-$s.cr001.$Zone",
  "UPPER-$s.cr001.$Zone",                                   # does Sysmon keep the case?
  "dot-$s.cr001.$Zone.",                                    # does Sysmon keep a trailing dot?
  ("th-$s-" + [string][char]0x0E17 + [char]0x0E14 + [char]0x0E2A + [char]0x0E2D + [char]0x0E1A + ".cr001.$Zone"),  # Thai text
  ("lat-$s-caf" + [char]0x00E9 + ".cr001.$Zone"),           # e-acute (U+00E9)
  ("xn--caf-dma.idn-$s.cr001.$Zone"),                       # punycode label
  ("ctl-$s-a" + [char]0x0001 + "b.cr001.$Zone")             # control byte
)
foreach ($n in $names) {
  try { Resolve-DnsName -Name $n -Type A -DnsOnly -QuickTimeout -ErrorAction Stop | Out-Null; "sent ok : $n" }
  catch { "sent/err: $n -> $($_.Exception.Message)" }
}
Start-Sleep -Seconds 5
$ev = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=22; StartTime=$start} |
      Where-Object { $_.Message -match 'cr001' }
$ev | ForEach-Object { $_.ToXml() } | Out-File -Encoding utf8 .\data\raw\lab_benign\sysmon_cr001.xml
$ev | ForEach-Object {
  $x = [xml]$_.ToXml()
  $q  = ($x.Event.EventData.Data | Where-Object Name -eq 'QueryName').'#text'
  $st = ($x.Event.EventData.Data | Where-Object Name -eq 'QueryStatus').'#text'
  '{0} | status={1} | {2}' -f $q, $st, (($q.ToCharArray() | ForEach-Object { '{0:X4}' -f [int]$_ }) -join ' ')
}
```

Run it from the repo root so the XML lands in the gitignored `data/` folder. Then compare three things for each name:
- whether a query was actually sent, or Resolve-DnsName refused the name on the client side (if so, no Event 22 should appear);
- the code points Sysmon shows;
- the bytes the lab DNS server logged on the wire (devops reference log).

That three-way comparison is what CR-001 needs before its final wording. Note that `Out-File -Encoding utf8` on PowerShell 5.1 writes a BOM, the same as the current sample.

### 6. Timestamps
- **UtcTime** looks like `YYYY-MM-DD HH:MM:SS.fff`. It has a space separator, no time-zone marker and millisecond precision; the name and the values say UTC. Mapping to the contract: `ts_utc` = `UtcTime` parsed as UTC, written as `2026-12-07T04:32:56.313Z`. That fits the contract's "ISO-8601 UTC ending in Z with ms", using the event's own time (N5).
- **TimeCreated/@SystemTime** has 100 ns precision (7 decimal places) and ends in `Z`.
- **Measured difference (TimeCreated − UtcTime)**: +1.967 s, +1.978 s and +1.399 s. TimeCreated is always later. My reading is that the log entry is written 1.4–2.0 s after the time Sysmon puts in UtcTime. I have not checked why. The contract asks for the event's time, so UtcTime is the right source for `ts_utc`.
- **VM clock skew**: both timestamps come from the same VM clock, so these samples cannot show whether the VM clock is off from real time or from the lab server. With VMware time sync disabled, skew can affect AU7 (`replay_window_s` 300, which checks `ts_sent_utc` against the server clock) and session matching. The humans need to measure it (see the last section).

### 7. Process fields
- **ProcessId** → `process.pid` (int).
- **ProcessGuid** → `process.guid` (string with braces). This is the main identifier, so a reused PID does not mix two processes up.
- **Image** → `process.image_path` (after the user substitution), and its basename → `process.name`.

All three come straight from the event at the time it is collected. Nothing is looked up later by PID, which follows plan STEP 3 and the AG-2 rule. All 3 samples come from the same OneDrive process. The `<unknown process>` case, which the contract maps to `process: null`, is not in the samples, so the exact form Sysmon uses for it (Image value, GUID, PID) is UNVERIFIED. The contract also says process info is for display only and is never used as a model feature.

## How to run
I ran this from the repo root. It writes nothing into the repo:
`.venv/Scripts/python -I "C:/Users/<USER>/AppData/Local/Temp/claude/s/843882364269/scratchpad/ag1_inspect.py" data/raw/lab_benign/sysmon_sample.xml "C:/Coding/DNS-Exfiltration-Detection-Agent"`

## Tests actually run with output
The output below is trimmed: the System and Data name lists repeated the same for all 3 events.
```
bom: True bytes: 3536 newlines: 3 CR: 3
events: 3
System children: ['Provider', 'EventID', 'Version', 'Level', 'Task', 'Opcode', 'Keywords', 'TimeCreated', 'EventRecordID', 'Correlation', 'Execution', 'Channel', 'Computer', 'Security']
Data names: ['RuleName', 'UtcTime', 'ProcessGuid', 'ProcessId', 'QueryName', 'QueryStatus', 'QueryResults', 'Image', 'User']
UtcTime: 2026-12-07 04:32:56.313 SystemTime: 2026-12-07T04:32:58.2795647Z delta(TimeCreated-UtcTime) s: 1.966564
QueryName repr: 'storage.live.com' trailing dot: False has upper: False ascii: True
split_qname: SplitName(qname='storage.live.com', registered_domain='live.com', sub='storage')
ts_utc candidate: 2026-12-07T04:32:56.313Z
QueryStatus: '0' RuleName: '-' PID: 9380 Execution: {'ProcessID': '4420', 'ThreadID': '12720'} RecordID: 5563
UtcTime: 2026-12-07 04:32:51.519 SystemTime: 2026-12-07T04:32:53.4969119Z delta(TimeCreated-UtcTime) s: 1.977911
QueryName repr: 'skydrivesync.policies.live.net' trailing dot: False has upper: False ascii: True
split_qname: SplitName(qname='skydrivesync.policies.live.net', registered_domain='live.net', sub='skydrivesync.policies')
ts_utc candidate: 2026-12-07T04:32:51.519Z
QueryStatus: '0' RuleName: '-' PID: 9380 Execution: {'ProcessID': '4420', 'ThreadID': '12720'} RecordID: 5562
UtcTime: 2026-12-07 04:32:49.441 SystemTime: 2026-12-07T04:32:50.8398964Z delta(TimeCreated-UtcTime) s: 1.398896
QueryName repr: 'self.events.data.microsoft.com' trailing dot: False has upper: False ascii: True
split_qname: SplitName(qname='self.events.data.microsoft.com', registered_domain='microsoft.com', sub='self.events.data')
ts_utc candidate: 2026-12-07T04:32:49.441Z
QueryStatus: '0' RuleName: '-' PID: 9380 Execution: {'ProcessID': '4420', 'ThreadID': '12720'} RecordID: 5561
```
I also ran `git check-ignore -v data/raw/lab_benign/sysmon_sample.xml`, which printed `.gitignore:4:data/*` (rc=0), so the sample is ignored by git.

## Assumptions
- The Sysmon version (15.x) and the config (`<DnsQuery onmatch="exclude" />`) are as the coordinator stated. I did not see them in the file; Event `Version` = 5 is the event-schema version, not the Sysmon binary version.
- These samples are representative of Event 22 on this VM. They are only 3 events from a single process (OneDrive).

## Not verified
- What non-zero `QueryStatus` values look like.
- The `<unknown process>` form.
- Upper case, trailing dot and non-ASCII handling in QueryName.
- Whether `C:\Users\` can appear in a different letter case.
- Absolute clock skew of the VM.
- The cause of the 1.4–2.0 s gap between UtcTime and TimeCreated.
- **Possible AG-2 problem**: whether `nslookup` queries produce Event 22 at all. nslookup may use its own resolver code rather than the Windows DNS Client that Sysmon Event 22 is based on. I am not sure of this, but if it is true, the AG-2 acceptance test ("run `nslookup` 20 names") would show 0 events. Please check before AG-2.
- Reading gaps: `docs/security_design.md`, which the role prompt references, does not exist in the repo. `CLAUDE.md` also does not exist. I read docs/03_agent.md and contract section 1 in full, and only grepped docs/plan_latest.md and contract sections 2–4.

## Contract change requests
None new. Inputs for the existing CR-001 and the contract owner:
1. CR-001 is still open and waits on the lab test in 5.
2. Suggestion for the contract text: state that `ts_utc` comes from Sysmon `UtcTime`, not TimeCreated, and that `process.name` = basename of `Image`.

## What the humans must check themselves
1. Confirm or correct the mapping table in 2 before AG-2.
2. docs/03_agent.md section 3 asks for at least 5 real samples, including nslookup, a browser, Python and a short-lived process. We have 3 from one process. Please export more, and watch for `<unknown process>` and a non-zero QueryStatus.
3. Run the CR-001 PowerShell above, after isolation PASS. Check that `$LabResolver` and `$Zone` are lab values, and compare its output with the lab DNS server log.
4. Check whether `nslookup <name>.test` creates Event 22 at all. Compare it with `Resolve-DnsName`.
5. Measure the VM clock against the lab server, for example with `Get-Date -AsUTC` (PowerShell 7) or `(Get-Date).ToUniversalTime()` on both machines at the same moment, or by comparing one probe query's Sysmon UtcTime with the lab DNS log. Then decide whether to turn time sync or NTP to the lab server back on, because of the AU7 replay window.
6. Note: the sample shows the real Windows user name and host name. Nothing from it went into the repo, but keep `data/` out of git (it is ignored now) and out of any screenshot in the report.
