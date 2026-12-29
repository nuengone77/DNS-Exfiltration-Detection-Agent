# Lab: DNS server and isolation check

Two VMs on VMnet1 (Host-only): Kali runs the DNS server and the detection server, Windows runs Sysmon and the agent.
The addresses below are examples; use those of your VMnet1. How the VMs are made: [docs/lab_setup.md](../docs/lab_setup.md).

| File | Where it runs | What it does |
|---|---|---|
| `dns_server.py` | Kali | Answers the `.test` zones in `configs/lab_dns.yaml`, logs every query, never forwards |
| `check_isolation.py` | Kali | PASS/FAIL: no way out to the internet |
| `check_isolation.ps1` | Windows VM | The same for the Windows VM |
| `check_agent.py` | Windows VM | Does the agent record every lookup once? |
| `check_server.py` | Kali | Did every event reach the server once? |
| `check_sim.py` | Kali | Did an attack session of `sim/lab_send.py` arrive completely? |
| `benign/` | Windows VM | Normal browsing for training data. **NAT mode only, never mixed with the rest** |

## 1. Prepare while still on NAT

Install the requirements on Kali (`requirements-lab.txt` in a virtual environment) and copy the project there.
Then run `chmod -R go-w .` in it: the server refuses a model or settings file that other accounts can change, and files
copied from Windows often are. Copy `check_isolation.ps1` to the Windows VM.
After the switch nothing can be downloaded, and shared folders must be off.

## 2. Switch both VMs to Host-only

1. Shut the VM down. VM Settings → Network Adapter → Custom: VMnet1 (Host-only). Start it.
2. Kali (`eth0` may have another name, see `ip link`; the first line is needed only once):

   ```bash
   sudo nmcli con add type ethernet ifname eth0 con-name lab-hostonly ipv4.method manual ipv4.addresses 192.168.56.10/24 ipv6.method link-local
   sudo nmcli con up lab-hostonly
   ```

3. Windows, PowerShell as administrator (see `Get-NetAdapter` for the name). No default gateway:

   ```powershell
   New-NetIPAddress -InterfaceAlias "Ethernet0" -IPAddress 192.168.56.20 -PrefixLength 24
   Set-DnsClientServerAddress -InterfaceAlias "Ethernet0" -ServerAddresses 192.168.56.10
   ```

Back to NAT: change the adapter, then on Kali `sudo nmcli con up "<the old connection>"`, and on Windows
`Remove-NetIPAddress -InterfaceAlias "Ethernet0" -IPAddress 192.168.56.20`,
`Set-NetIPInterface -InterfaceAlias "Ethernet0" -Dhcp Enabled` and
`Set-DnsClientServerAddress -InterfaceAlias "Ethernet0" -ResetServerAddresses`.

## 3. Start the DNS server (Kali)

**Port 53.** Linux keeps ports below 1024 for root, and the server refuses to run as root. Open port 53 to normal
accounts until the next restart of the VM:

```bash
sudo sysctl net.ipv4.ip_unprivileged_port_start=53
python -m lab.dns_server --bind-ip 192.168.56.10
```

"Address already in use": `sudo ss -lunp 'sport = :53'` shows by what.

Try it on Windows: `nslookup hello.exfil-lab.test` answers 192.168.56.10, `nslookup example.com` says "Non-existent
domain". Both appear in the newest file in `data/lab/dns/`. For `nslookup` Sysmon writes no Event ID 22, because it does
not use the Windows DNS client (seen on the VM, 2026-12-22); use `Resolve-DnsName` to test Sysmon and the agent.

- One line per query: `ts_utc, src_ip, qname, qtype, rcode, lab_zone`. Unusual bytes in a name are written `\DDD`.
- The file is a reference for counting lost events (X6), **never an input of the detection**. It is not one to one with
  Sysmon: Windows asks for A and AAAA, repeats a question without an answer, and answers from its cache without asking.
- `other_names: answer_ip` lets every other name resolve to the lab, so that apps get further before they fail.
- UDP only. Every answer fits in one packet, so nothing needs TCP.

## 4. Check the isolation before EVERY attack scenario

Kali, with the DNS server running:

```bash
python -m lab.check_isolation --lab-ip 192.168.56.10
```

Windows:

```powershell
powershell -ExecutionPolicy Bypass -File check_isolation.ps1 -LabIp 192.168.56.20 -DnsIp 192.168.56.10 -SaveTo isolation.json
```

**One FAIL on either side: do not start the scenario.** Do it once on NAT too: it must FAIL there, which shows that the
check notices. Kali saves its result in `results/isolation/`; keep it with the results of the experiment.

What the scripts cannot see, so check it by hand: both adapters say VMnet1 in the VM settings; the host shares no
internet connection (ICS) with VMnet1 and does not bridge it; copy/paste and drag and drop are off (Guest Isolation).

## 5. Send one attack session

Only after section 4 passed on both sides, with the DNS server, the detection server and the agent running.
On the Windows VM, in the project folder:

```powershell
python -m sim.lab_send --profile P05 --seed 1 --rate fast --plan
python -m sim.lab_send --profile P05 --seed 1 --rate fast
```

The first line only shows how many names and how long. The second runs `check_isolation.ps1` itself and refuses to send if
it fails; the Kali side it cannot check. At the end it prints the command for Kali (`python -m lab.check_sim ...`), which
must say PASS: every name arrived once, and the dummy data can be put together from the DNS log.

- Rates (queries per second): fast 2, medium 0.2, slow 0.02, low_and_slow 0.002. The time between names varies by 20%.
  Keep the host awake during slow sessions: a pause makes the real rate lower.
- Every session needs a new `--seed`; the same names are refused a second time. Sessions to the same zone share a window
  of up to an hour in the M2 rule, so leave an hour between them or use another zone if M2 is to be measured.
- P03, P09, P12 and P14 are kept for the one-time evaluation and need `--split test`. Do not use them before.
- base64url is left out: DNS does not keep upper and lower case, so the data could not be recovered.
- Results stay on the Windows VM: `data/sessions.yaml` (one record per session, also for stopped ones) and `data/sim/`
  (every name with its time, and the isolation result). Copy them out before reverting a snapshot.
- The isolation check itself asks for `isolation-check.exfil-lab.test` shortly before the session starts.

## 6. Record ordinary use (benign-dev and benign-test)

What and how long: [docs/experiment_plan.md](../docs/experiment_plan.md) section 3. Windows VM only; Kali stays off.

0. Once, before the snapshot: `powershell -ExecutionPolicy Bypass -File set_config.ps1` (from `lab/sysmon/`), as administrator.
   It makes Sysmon record Event ID 1 and 3 too, tries them, and saves `C:\Tools\sysmon\sample.xml`. All 4 lines must say PASS.
1. Stop the agent, shut Windows down and take the snapshot `before-benign`. **Return to it after the recordings**: the
   agent continues where it stopped, so on the recorded system it would send all of this to the lab server.
2. Network adapter to NAT, back to automatic addresses (section 2, last paragraph), and copy `benign/record.ps1` to the VM.
3. Restart Windows. In PowerShell as administrator, within 30 minutes:
   `powershell -ExecutionPolicy Bypass -File record.ps1 -Start -Set dev`
4. Use the VM as planned. Do not suspend it, use no personal accounts, start nothing from `sim`, `lab` or `agent`.
5. `powershell -ExecutionPolicy Bypass -File record.ps1 -Stop -Set dev`, then shut down. A day may have several recordings.
6. After the last one, copy `C:\Tools\benign_dev` to `data/raw/benign_dev` on the host and run there:
   `python -m eval.benign choose --folder data/raw/benign_dev`

For the second set use `-Set test` on other days, and `python -m eval.benign measure --folder data/raw/benign_test`. It runs once.
