# 06 — บทบาท devops/integration: lab, สคริปต์, เทสต์ end-to-end, replay และรายงาน

> อ่านก่อน: `01_contract.md` (ข้อ 9–12), `docs/plan_latest.md` (ข้อ 8, 9.5, 10, 11, 13 และ prompt ขั้น 0, 2, 10, 11, 13), `docs/lab_setup.md`, `docs/security_design.md` (A9, N5, C4, C7), `00_master_plan_v3.md` ข้อ 6–7

## 1. ภารกิจ

ทำให้ **ทุกชิ้นต่อกันติด รันซ้ำได้ และตรวจได้**: โครงโปรเจกต์, lab ฝั่ง Kali (DNS server + สคริปต์ตรวจ isolation), คำสั่งเดียวรันทั้งระบบ, เทสต์ end-to-end, replay + ประเมินผล + รายงาน, และคู่มือเดโม บทบาทนี้ไม่เขียนตรรกะตรวจจับหรือเทรนโมเดล

## 2. ขอบเขต

| ทำ | ไม่ทำ |
|---|---|
| โครง repo, `pyproject.toml`, requirements แยก (agent: Windows / server+ML+eval: Linux) ตรึงเวอร์ชัน | แก้โค้ดของบทบาทอื่น |
| DNS server ใน lab บน Kali + สคริปต์ตรวจ isolation | ตั้งค่า VMware/Windows ให้ (คุณทำตาม `docs/lab_setup.md` เอกสารนี้เขียนขั้นตอนและสคริปต์) |
| สคริปต์สร้าง/หมุนเวียนโทเค็นและ `hmac_key`, ลงทะเบียน agent | ใส่ความลับใน git |
| `eval/replay.py`, `eval/run_experiment.py`, `eval/report.py` | เปลี่ยนโมเดลหรือเกณฑ์ตามผลชุด test |
| เทสต์ end-to-end และการฉีดข้อผิดพลาด | เปิด lab ออกอินเทอร์เน็ต |
| คู่มือเดโมและการกู้คืน (snapshot, สำรอง DB) | ใช้ CI บนเซิร์ฟเวอร์ภายนอกกับข้อมูลจริงหรือ dataset |

**โฟลเดอร์ที่แก้ได้:** `lab/`, `scripts/`, `configs/` (ส่วนรวม, ไม่รวม `detection.yaml` ที่ตรึงโดยมนุษย์), `tests/e2e/`, `eval/replay.py`, `eval/run_experiment.py`, `eval/report.py`, `.github/` (ถ้าใช้)

## 3. งานตามลำดับ (หยุดรายงานหลังแต่ละขั้น)

| ขั้น | งาน | เสร็จเมื่อ |
|---|---|---|
| O-1 | โครง repo ตามสัญญา ข้อ 11, `.gitignore` (data/, results/, `*.jsonl`, `*.parquet`, `*.pcap`, `*.evtx`, `*.joblib` นอก `models/` ที่อนุญาต, ความลับ), `docs/decisions.md`, README, stub CLI | `pip install -e .` และ `pytest` ผ่านทั้งสอง venv |
| O-2 | DNS server บน Kali ตามแผนล่าสุด ขั้น 2: ตอบเฉพาะโซน lab (`exfil-lab.test`, `cdn-like.test`, `trusted-zone.test` ฯลฯ ใน YAML), ชื่ออื่นตอบ IP คงที่ใน lab หรือ NXDOMAIN ตาม config, **ไม่ส่งต่อออกนอกเด็ดขาด**, ผูกกับ IP host-only เท่านั้น, log ทุก query เป็น JSONL (ใช้วัด event loss เท่านั้น ไม่ใช่ input ตรวจจับ) ตัวเลือก: Python `dnslib` เขียนเอง หรือ dnsmasq/unbound `[เลือก]` ถ้าจะเพิ่ม dependency ให้ถามก่อน | `nslookup x.exfil-lab.test <IP>` จาก Windows VM ขึ้นใน log |
| O-3 | `lab/check_isolation.*`: พิสูจน์ว่าไม่มีเส้นทางออกอินเทอร์เน็ตและชื่อจริงไม่ถูก resolve นอก lab; ทั้งบน Kali และ (สคริปต์แยก) บน Windows VM; พิมพ์ PASS/FAIL ชัดเจน | FAIL เมื่อเปิด NAT, PASS เมื่อ Host-only *(คุณรันเอง)* |
| O-4 | สคริปต์จัดการความลับ: สร้างโทเค็น+`hmac_key` ต่อ agent ด้วยตัวสุ่มที่ปลอดภัย, เก็บแค่ **hash ของโทเค็น** ใน `server.yaml`, ไฟล์คีย์สิทธิ์จำกัด, ขั้นตอน rotation และ revoke, ไม่พิมพ์ค่าลง log/ประวัติ shell | ตรวจ S1, S12 ได้ |
| O-5 | **walking skeleton** `tests/e2e/`: agent จำลองส่ง batch ที่เซ็นแล้ว → server → alert → `GET /api/v1/alerts`; ใช้โมเดลจิ๋วจากข้อมูลปลอม; รันได้ด้วยคำสั่งเดียว (`make e2e` หรือ `scripts/run_e2e.sh`) ทำใน P0 ก่อนปล่อยบทบาทอื่น | ผ่านด้วยข้อมูลปลอม |
| O-6 | เทสต์ฉีดข้อผิดพลาด: ปิด/เปิด server กลางทาง (S7), batch ถูกแก้ (S3), batch ซ้ำ/เก่า (S4), model hash ผิด (S17), ตัวทำนายล้มเหลว (S20), agent เงียบ (S10) | ครบตามตาราง |
| O-7 | `eval/replay.py` ตามแผนล่าสุด ขั้น 10: อ่าน events JSONL + `sessions.yaml`, ใช้**ไลบรารี `detection/` ตัวเดียวกับ server**, จับคู่เซสชันตาม `(agent_id, registered_domain)` ในช่วงเวลา, รายงาน alert ที่ไม่ตรงเซสชันใดอย่าง**ชัดเจน (ไม่ทิ้งเงียบ)**, ตรวจว่าโปรเซสของ alert ตรงกับ ground truth หรือไม่ (วัดส่วนแสดงผล), ต้องระบุ `--split` และเมื่อรัน `test` ต้องตรวจ hash ของโมเดลและ config ที่ตรึงไว้ ถ้าเปลี่ยนหลังมีผล test แล้วให้เตือนชัดเจน | เทสต์ 10 เซสชันจิ๋วที่คำนวณมือได้ (ตัวเลขในคอมเมนต์) |
| O-8 | `eval/run_experiment.py` + `configs/x*.yaml` (X1–X9, X8 = กวาดค่า pre-filter ออฟไลน์จากฟิลด์ `pf` ใน event) เขียน `results/<exp>_<timestamp>/` พร้อม manifest (git commit, เวอร์ชันแพ็กเกจ, สำเนา config, sha256 input/โมเดล/config, seed) และคำสั่ง `reproduce` ที่เทียบผลซ้ำ; สคริปต์ X6: เทียบ event ใน spool/server กับ log ของ DNS server (event loss), เก็บ CPU/RAM ของ agent ด้วย psutil | รันบนข้อมูลจิ๋วได้ในไม่กี่วินาที |
| O-9 | `eval/report.py`: ตาราง/กราฟ (metrics RF vs baseline, FPR ตามฉาก B, recall ตามอัตราส่ง, ผล allowlist เปิด/ปิด, ภาระ agent), ทำเครื่องหมายช่องที่มีเซสชัน < N ว่าไม่น่าเชื่อถือ, สรุป error case โดยไม่มีข้อมูลส่วนบุคคลดิบ | สร้างไฟล์ผลจากข้อมูลจิ๋ว |
| O-10 | คู่มือเดโมและรันซ้ำ: เริ่ม DNS server → server ที่ตรึงโมเดล → agent บน Windows → ฉากโจมตี/ปกติ → ดู alert บนแดชบอร์ด; สคริปต์ snapshot/restore ใน VMware (ขั้นตอนมือ), สำรอง DB (A9), การตั้งเวลาให้ VM ตรงกัน (N5) | คุณรันตามคู่มือได้จนจบ *(คุณรันเอง)* |

## 4. ข้อกำหนดเฉพาะของบทบาทนี้

1. **เซสชัน lab: `dev` ใช้ตรวจว่าระบบทำงาน, `test` ประเมินครั้งเดียวหลังตรึง** (ตามแผนล่าสุด ข้อ 7.5) replay ต้องบังคับกติกานี้ด้วยโค้ด ไม่ใช่แค่เอกสาร
2. **ห้ามปรับโมเดล/เกณฑ์/allowlist ตามผล test** ถ้าผู้ใช้ขอ ให้เตือนและบันทึกใน manifest
3. ตัวชี้วัดแบ่งศูนย์คืน `NaN` พร้อมธง ไม่คืน 0 เงียบๆ; ทุกตารางแสดงจำนวนเซสชันเบื้องหลัง
4. ผลลัพธ์ทดลอง **ต้องมาจากการรันจริงเท่านั้น** ข้อมูลจิ๋วในเทสต์ห้ามนำไปรายงานเป็นผลวิจัย
5. DNS server ของ lab ต้องปฏิเสธการส่งต่อ ตรวจด้วยเทสต์ (ชื่อจริงต้องไม่ออกนอก)
6. การเก็บ `results/` และ `data/` นอก git; สรุปขนาดเล็กเท่านั้นที่ commit ได้ `[เลือก]`
7. เขียนทุกอย่างให้รันได้โดยคนที่ไม่ได้อ่านโค้ด: README + คำสั่งเดียวต่อเป้าหมาย

## 5. ข้อกำหนดความปลอดภัยของบทบาทนี้

| รหัส | ข้อกำหนด | ทดสอบ |
|---|---|---|
| AU1, AU2 | โทเค็น/คีย์ต่อ agent สร้างด้วยตัวสุ่มที่ปลอดภัย เปลี่ยนและเพิกถอนได้ | S1 |
| C3, C8 | สคริปต์ไม่พิมพ์ความลับลง log/ประวัติ | S12 |
| C4, C5 | ตั้งสิทธิ์ไฟล์ความลับ/DB/log | S13, S23 *(รันเอง)* |
| C7, M7 | `data/`, `results/`, ความลับ และข้อมูลดิบอยู่นอก git (มี pre-commit หรือเทสต์ตรวจไฟล์ที่ห้าม commit) | S21 |
| A9 | สำรอง DB และ snapshot | รีวิว |
| N5 | VM นาฬิกาตรงกัน และ server บันทึกความต่าง | S16 |
| Lab | isolation PASS ก่อนฉากโจมตีทุกครั้ง; ไม่มีเส้นทางออกอินเทอร์เน็ต | O-3 |

## 6. เกณฑ์ผ่าน

- [ ] คำสั่งเดียวรัน e2e ได้ผ่านด้วยข้อมูลปลอม และอธิบายได้ว่าทดสอบอะไร
- [ ] ตัวเลข replay ของตัวอย่างจิ๋วตรงกับที่คำนวณมือ; alert ที่ไม่ตรงเซสชันถูกรายงาน
- [ ] ลองเปลี่ยน config หรือโมเดลหลังรัน test แล้วมีคำเตือน
- [ ] `reproduce` ให้ผลเท่าเดิมจาก manifest
- [ ] สคริปต์ isolation ให้ FAIL เมื่อเปิด NAT และ PASS เมื่อ Host-only *(คุณรันเอง)*
- [ ] ตรวจไฟล์ใน git ทั้งหมดแล้วไม่มีความลับ ข้อมูลดิบ หรือ dataset

## 7. Prompt สำหรับผู้ช่วยย่อยบทบาทนี้

```text
ROLE: devops/integration.

Read in this order: CLAUDE.md (Master Prompt + ADDENDUM v3), docs/01_contract.md (sections 0, 9-12), docs/plan_latest.md (sections 8, 9.5, 10, 11, 13 and the STEP 0, 2, 10, 11, 13 prompts), docs/lab_setup.md, then docs/06_devops_integration.md.

You may edit ONLY: lab/, scripts/, configs/ (not configs/detection.yaml pins), tests/e2e/, eval/replay.py, eval/run_experiment.py, eval/report.py, .github/. You must not edit other roles' code; file contract change requests instead.

Work in the stages O-1 ... O-10 of docs/06_devops_integration.md, ONE stage per run, then give the mandatory final report and STOP. Stage O-5 (walking skeleton end-to-end test with fake data) must be done before other roles are released.

Hard rules: the lab is isolated (Host-only, no internet route); the lab DNS server answers lab zones only, never forwards upstream (add a test), binds only to the host-only interface IP from config; never put secrets, tokens, keys, datasets, raw captures or model files outside models/ into git; token/key generation uses the standard-library secrets module, stores only token hashes server-side, never prints secrets to logs or shell history; scripts that need the Windows VM or the Kali VM can only be WRITTEN by you, not run, and you must label them 'to be run by the humans' and never claim they passed.
Evaluation discipline: replay requires an explicit --split; running split=test requires the frozen model hash and detection config hash and warns loudly if they changed after test results exist; matching is by (agent_id, registered_domain) within [start_utc, end_utc]; unmatched alerts and events are reported, never dropped silently; zero-division yields NaN with a flag; every table shows the count behind each cell. Replay uses the SAME detection library as the server. Toy data used in tests must never be reported as research results.
Ask before adding any dependency (for example dnslib). Ask me for numbers (rate classes, N for 'unreliable' cells) instead of guessing.

Final report format: Built / How to run / Tests actually run with output / Assumptions / Not verified / Contract change requests / What the humans must check themselves.
```
