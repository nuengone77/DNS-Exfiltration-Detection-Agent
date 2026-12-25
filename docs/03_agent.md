# 03 — บทบาท agent: Endpoint agent บน Windows และตัวสร้างทราฟฟิกใน lab

> อ่านก่อน: `01_contract.md` (ข้อ 1–4, 9, 10), `docs/plan_latest.md` (ข้อ 6, 8, 9.2–9.5 และ prompt ขั้น 3, 3b, 9), `docs/security_design.md` (ข้อ 4, 6), `00_master_plan_v3.md` ข้อ 7

## 1. ภารกิจ

สร้างโปรแกรม Python บน Windows ที่**จดว่า "โปรเซสไหนถามชื่ออะไร เมื่อไร"** เก็บลง spool อย่างทนทาน แล้วส่งให้ server อย่างปลอดภัย โดย **agent ไม่ตัดสินเองว่าอะไรคือการโจมตี** (ข้อยกเว้นเดียวคือ pre-filter แบบหลวมตามสัญญา ข้อ 2 ถ้าเปิดใช้) และสร้าง**ตัวสร้างทราฟฟิกใน lab** พร้อม ground truth

> "agent" ในโปรเจกต์นี้คือ endpoint agent ไม่ใช่ AI agent

## 2. ขอบเขตตามระดับฟีเจอร์ (รหัสจาก `docs/security_design.md`)

| ระดับ | ทำ | หมายเหตุ |
|---|---|---|
| 1 (ต้องมี) | F1.1 เก็บ DNS+โปรเซส · F1.2 spool + bookmark · F1.3 batch/retry/ไม่ซ้ำ · F1.4 config · F1.5 ตัวนับ/log · F1.6 โหมดเก็บอย่างเดียว · F1.7 เก็บน้อยที่สุด | แกนของงาน |
| 2 (ควรมี) | F2.1 heartbeat · F2.2 รายงาน CPU/RAM · F2.3 จำกัด spool · F2.4 โทเค็น/HMAC · F2.5 sha256 ไฟล์โปรเซส (ถ้าเปิด) · F2.6 ลายเซ็น/โปรเซสแม่ (`[ตรวจสอบ]` ว่าทำได้) · F2.7 **pre-filter** (เดิมคือ edge filter ที่ปิดไว้) | F2.7 `[รอตัดสินใจ D2]` |
| 3 (ถ้ามีเวลา) | F3.3 รันเป็น Windows service · F3.4 TLS · F3.1/F3.2/F3.5 เฉพาะที่ตกลงกับอาจารย์ `[รออาจารย์ยืนยัน]` | |
| **ไม่ทำ** | ปิดโปรเซส, บล็อกโดเมน, แยกเครื่อง, อ่านไฟล์/คีย์บอร์ด/หน้าจอ, หลบ antivirus, อัปเดตตัวเอง, DoH/DoT | ระดับ 4–5 และนอกขอบเขต |

**โฟลเดอร์ที่แก้ได้:** `agent/`, `sim/`

## 3. สิ่งที่ต้องมีก่อนเริ่ม (ทำโดยคุณ ไม่ใช่ผู้ช่วย)

1. Windows VM ที่ใช้**บัญชีแล็บแยกต่างหาก** (ไม่ใช่บัญชีส่วนตัว) พร้อม VMware Tools, Python, Sysmon, snapshot ที่สะอาด (ตาม `docs/lab_setup.md`)
2. Sysmon ติดตั้งพร้อมไฟล์ตั้งค่าที่เปิดการบันทึก DNS query (Event ID 22) `[ตรวจสอบ: ไฟล์ตั้งค่าและเวอร์ชัน]`
3. **ตัวอย่าง Event ID 22 จริงอย่างน้อย 5 รายการ** ส่งออกจาก VM เป็น XML (รวมกรณีโปรเซสสั้นๆ เช่น `nslookup`, เบราว์เซอร์ และ Python) ผู้ช่วยต้องอ่านตัวอย่างจริงก่อนเขียนโค้ด ห้ามเดาฟิลด์
4. ที่ผมจำได้ Event 22 ไม่มี qtype และอาจให้ `<unknown process>` กับโปรเซสอายุสั้น และเบราว์เซอร์อาจถามชื่อล่วงหน้า (prefetch) จึงมี query ที่ผู้ใช้ไม่ได้พิมพ์ `[ตรวจสอบกับตัวอย่างจริง]`

## 4. งานตามลำดับ (หยุดรายงานหลังแต่ละขั้น)

| ขั้น | งาน | เสร็จเมื่อ |
|---|---|---|
| AG-1 | อ่านตัวอย่าง XML จริง รายงานฟิลด์ที่มีอยู่จริงและตารางจับคู่กับ event ในสัญญา ข้อ 1 (ทำเครื่องหมาย UNVERIFIED ที่ไม่มี) | คุณยืนยันตารางจับคู่ |
| AG-2 | collector: อ่าน event ใหม่เกือบเรียลไทม์, bookmark (รีสตาร์ทไม่หาย/ไม่ซ้ำ), normalize ตามสัญญา, จับข้อมูลโปรเซสจาก event ตอนนั้น (ไม่ค้นจาก PID ภายหลัง), โหมด collect-only | `python -m lab.check_agent` ใน VM ได้ PASS (20 ชื่อ จำนวนและโปรเซสตรงกัน ไม่ใช้ `nslookup` เพราะ Sysmon ไม่บันทึก) |
| AG-3 | spool JSONL หมุนตามขนาด + ห่วงโซ่แฮช (I4) + ขนาดสูงสุดและพฤติกรรมเมื่อเต็ม (A2: เมื่อเต็มให้ทิ้งของ**เก่าที่ส่งแล้วก่อน** แล้วค่อยบันทึกช่องว่างพร้อมนับ `gap_events` ห้ามทิ้งเงียบ; ที่ทำจริง 2026-12-23: ของที่ยังไม่ส่ง**ไม่ถูกทิ้ง** agent หยุดอ่านและ event รออยู่ใน log ของ Windows จะนับช่องว่างเมื่อ log นั้นถูกเขียนทับเท่านั้น) | เทสต์แก้บรรทัดแล้วตรวจพบ (S9), เทสต์ spool เต็ม (S8) |
| AG-4 | sender: batch ตามสัญญา ข้อ 3, `Authorization` + `X-Signature` (HMAC ของ raw body), `batch_seq`, ส่งทีละ batch, backoff+jitter, idempotent, 4xx ทั้ง batch: บันทึกสาเหตุครั้งเดียวแล้วลองใหม่ห่างกันไม่เกิน 60 วินาที **ไม่ทิ้ง event** (แก้ 2026-12-23: เดิมให้นับเป็น rejected แล้วข้ามไป แต่ 4xx แบบนี้เกิดจากการตั้งค่า ถ้าข้ามจะเสีย event ทั้งหมดที่ค้าง) event ที่ server ปฏิเสธทีละตัวใน batch ที่รับแล้ว นับว่า rejected และไม่ส่งซ้ำ (ยกเว้น 400 `stale_timestamp`: เซ็นใหม่ด้วยเวลาใหม่แล้วส่ง `events` ชุดเดิม ตามสัญญา ข้อ 3, CR-004), ไม่บล็อก collector | เทสต์กับ server จำลอง: ปิดแล้วเปิด ไม่มี event หายหรือซ้ำ (S7) |
| AG-5 | heartbeat (สัญญา ข้อ 4), ตัวนับ, วัด CPU/RAM ของตัวเอง, config hash ใน batch/heartbeat | server จำลองเห็น heartbeat ครบ |
| AG-6 | pre-filter PF1–PF3 และโหมด `all`/`prefilter` ตามสัญญา ข้อ 2 (ทำเฉพาะเมื่อ D2 ตกลงหรือคุณสั่ง) | เทสต์ครบทุกกฎ, โหมด `all` ใส่ `pf` ถูกต้อง |
| G-1 | `sim/exfil_sim.py` ตามแผนล่าสุดขั้น 9: ข้อมูลจำลองจาก seed, เข้ารหัส base32/hex/base64url (ตัด `=` และ lowercase), แบ่ง chunk, ส่ง `<chunk>.<seq>.<session>.<zone>` ไปยัง lab; label ≤ 63, name ≤ 253 | เทสต์ chunk/ข้อจำกัด/ผลซ้ำได้ |
| G-2 | สคริปต์ฉากปกติ B3, B4, B5, B7 และเช็กลิสต์มือสำหรับ B1, B2, B6 | รันได้ใน VM |
| G-3 | `sim/session_writer.py` เขียน `data/sessions.yaml` (เพิ่มอย่างเดียว ไม่เขียนทับ) และ self-test ประกอบข้อมูลกลับจาก log ของ lab server | ข้อมูลที่ประกอบกลับตรงกับที่ส่ง |
| AG-7 | (เสริม) Windows service + restart อัตโนมัติ (A8) | `[เลือก]` |

## 5. ข้อกำหนดความปลอดภัยของบทบาทนี้

| รหัส | ข้อกำหนด | ทดสอบ |
|---|---|---|
| C1, C2, F1.7 | ส่งเฉพาะฟิลด์ในสัญญา ไม่ส่ง `QueryResults` ไม่ส่งชื่อผู้ใช้จริง (แทน `C:\Users\<USER>\`) | S12 |
| C3, C8 | โทเค็น/คีย์ไม่อยู่ใน log และไม่ปรากฏใน URL | S12 |
| C4 | config/spool/โทเค็น จำกัดสิทธิ์ให้บัญชีที่รัน agent (ตั้งด้วย ACL ของ Windows `[ตรวจสอบ วิธีตั้งสิทธิ์]`) | S13 (รันเอง) |
| AU1, AU2 | โทเค็นและ `hmac_key` เฉพาะ agent, เก็บในไฟล์ที่จำกัดสิทธิ์, เปลี่ยนได้ (rotation) | S1 |
| I3, AU7 | HMAC ครอบ raw body ที่มี `ts_sent_utc` และ `batch_seq` | S3, S4 |
| I4 | spool hash chain | S9 |
| I5 | บันทึก hash ของ config ตอนเริ่ม | S16 |
| I6 | `seq` เพิ่มทีละ 1 เก็บใน state file ให้เลขเฉพาะ event ที่จะส่ง (CR-005) | S4, S7 |
| A1 | ส่วนเก็บแยกจากส่วนส่ง server ล่มแล้วการเก็บไม่หยุด | S7 |
| A3, A4 | backoff+jitter; งบ CPU/RAM `[กำหนดค่าเป้าหมาย]` แล้ววัดจริง | S15 (รันเอง) |
| T14 | agent ไม่ใช้ทรัพยากรจนกระทบผู้ใช้ (ตั้งเพดานการอ่าน event ต่อวินาที) | S15 |
| I9 | ไม่มีการตอบโต้ใดๆ | รีวิว |

## 6. ข้อกำหนดของตัวสร้างทราฟฟิก (ห้ามผ่อน)

1. ปฏิเสธโซนที่ไม่ลงท้าย `.test` และ resolver ที่อยู่นอกซับเน็ต lab ใน config พร้อมข้อความชัดเจน (มีเทสต์)
2. ส่งเฉพาะข้อมูลจำลองที่สร้างจาก seed ไม่อ่านไฟล์ คลิปบอร์ด คีย์บอร์ด หน้าจอ ข้อมูลระบบ
3. **ไม่มี**การพรางตัว หลบ antivirus/EDR ซ่อนโปรเซส persistence anti-analysis หรือตัวอย่างที่สร้างเพื่อหลอกโมเดล ถ้า antivirus ใน VM ลบหรือบล็อก ให้หยุดและบอกคุณ (ปรึกษาอาจารย์)
4. ค่าอัตราส่ง fast/medium/slow/low_and_slow: **ถามคุณเป็นตัวเลขก่อน** ห้ามเดา
5. ก่อนรันฉากโจมตีทุกครั้ง ต้องมีผล isolation PASS (สคริปต์ของ devops) ผู้ช่วยตรวจเงื่อนไขนี้ไม่ได้เองจากคลาวด์ จึงต้องเตือนเป็นข้อความในเอกสารเดโม

## 7. เกณฑ์ผ่าน

- [ ] ตัวอย่าง XML จริงถูกใช้เป็น fixture และตารางจับคู่ที่คุณยืนยันแล้ว
- [ ] รัน `Resolve-DnsName` 20 ชื่อที่ไม่ซ้ำกัน (ไม่ใช้ `nslookup` เพราะ Sysmon ไม่บันทึก ดู L4 ใน `docs/known_limitations.md`): จำนวน/ชื่อ/โปรเซสใน spool ตรงกับความจริง
- [ ] ปิด server กลางทาง แล้วเปิดใหม่: ไม่มี event หายหรือซ้ำ (S7)
- [ ] แก้บรรทัดใน spool: ตรวจพบ (S9)
- [ ] server จำลองปฏิเสธ batch ที่แก้เนื้อหาหลังเซ็น (S3) และ batch เก่า (S4)
- [ ] log ทุกไฟล์ไม่มีโทเค็น/คีย์ (S12)
- [ ] วัด CPU/RAM จริงบน VM ขณะรับ query ต่อวินาทีหลายระดับ (S15) *(คุณรันเอง)*
- [ ] ตัวสร้างทราฟฟิกปฏิเสธโดเมนนอก `.test`
- [ ] ข้อมูลที่ประกอบกลับจาก log ของ lab ตรงกับที่ส่ง

## 8. Prompt สำหรับผู้ช่วยย่อยบทบาทนี้

```text
ROLE: agent.

Read in this order: CLAUDE.md (Master Prompt + ADDENDUM v3), docs/01_contract.md (sections 0-4, 9-11), docs/plan_latest.md (sections 6, 8, 9.2-9.5 and the STEP 3, 3b, 9 prompts), docs/security_design.md (sections 4 and 6), then docs/03_agent.md.

You may edit ONLY: agent/ and sim/. Contract changes go through docs/contract_change_requests/.

Work in the stages AG-1 ... AG-7 and G-1 ... G-3 of docs/03_agent.md, ONE stage per run, then give the mandatory final report and STOP.

Stage AG-1 is mandatory first: I will paste REAL Sysmon Event ID 22 XML samples. Read them, list exactly which fields exist, and give a field mapping to the contract event. Mark anything the samples do not show as UNVERIFIED (qtype, status, etc.). Never invent Sysmon fields or Windows API behavior. Wait for my confirmation before AG-2.

You run in a cloud Linux workspace and cannot run Sysmon or Windows APIs. Write the Windows-specific reader behind a small interface so the rest of the agent is testable on Linux with fixture XML and a fake reader. Clearly list what must be run by the humans on the Windows VM and do NOT claim those tests passed.

Hard rules: collect only the fields in the contract (never QueryResults, usernames, files, keystrokes, screens); apply the C:\Users\<USER>\ substitution; the agent never decides what is an attack except the optional pre-filter rules in contract section 2 (and never uses an allowlist); no process hiding, evasion, antivirus tricks, persistence, active response, or self-update; simulators only talk to .test zones and resolvers inside the configured lab subnet and must refuse otherwise (with tests); ask me for the numeric rate classes before choosing them; token and HMAC key come from a restricted file, never from config values in git, and never appear in logs; spool lines carry a hash chain; send one batch at a time with strictly increasing batch_seq and retry the SAME bytes; never drop events silently (count gaps).

Final report format: Built / How to run / Tests actually run with output / Assumptions / Not verified / Contract change requests / What the humans must check themselves.
```
