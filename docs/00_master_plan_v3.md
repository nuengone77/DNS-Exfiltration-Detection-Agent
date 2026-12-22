# 00 — แผนหลัก v3: ชุดไฟล์แบ่งบทบาทสำหรับสร้างระบบตรวจจับ DNS Exfiltration

> **ไฟล์นี้ทำอะไร:** เป็นสารบัญและกติกากลางของชุดไฟล์ `00`–`07` ใช้คู่กับ **แผนฉบับล่าสุด** (`dns_exfil_agent_plan_and_ai_prompts.md` ฉบับ ML: Random Forest, โปรเซสใช้แสดงผลเท่านั้น, เทรนจาก dataset) ซึ่งในโปรเจกต์ให้วางไว้ที่ `docs/plan_latest.md`
> **ไฟล์นี้ไม่เขียนแผนวิจัยซ้ำ** เนื้อหาวิจัย (RQ, ฉาก A/B, การทดลอง X1–X7, 16 สัปดาห์) ใช้ตามแผนล่าสุด ไฟล์ชุดนี้เพิ่มเฉพาะส่วนที่ขาดและการแบ่งงาน
> **เครื่องหมาย:** `[กำหนด]` ตกลงกับอาจารย์ / `[เลือก]` ทีมตัดสินใจ / `[ตรวจสอบ]` ต้องดูของจริงก่อน / `[รอตัดสินใจ Dn]` ข้อ 4

## 1. ลำดับความสำคัญเมื่อเอกสารขัดกัน

1. `01_contract.md` (รูปแบบข้อมูล, API, feature spec, ไฟล์โมเดล)
2. ไฟล์บทบาทของตัวเอง (`02`–`07`)
3. `docs/plan_latest.md` (แผนวิจัย, ฉากทดสอบ, การทดลอง, Master Prompt)
4. เอกสารเดิมที่ย้ายมาเป็นข้อมูลอ้างอิง: `docs/security_design.md` (= `agent_security_design_five_pillars.md`), `docs/lab_setup.md` (= `lab_setup_guide_vmware_kali_windows.md`), `docs/primer.md` (= `client_server_primer_for_agent_project.md`)

ถ้าพบข้อขัดกัน ให้เขียน `docs/contract_change_requests/` อย่าเลือกเอง

## 2. ที่อาจารย์ต้องการ และชุดไฟล์นี้ตอบอย่างไร

| ที่อาจารย์บอก | ตอบใน | หมายเหตุ |
|---|---|---|
| AI ขนาดเล็กเทรนจาก dataset ทราฟฟิก; ถามว่าใช้โมเดลอะไร | `02_data_and_model.md` | Random Forest หลัก; Logistic Regression, Gradient Boosting เป็นตัวเทียบ; กฎ entropy+ความยาวเป็น baseline |
| เครื่องพนักงานมี agent ส่งเหตุการณ์ที่น่าสงสัยไป server หลัก | `03_agent.md` + สัญญาข้อ 2 | agent ไม่ตัดสินเอง; pre-filter เป็นตัวเลือก `[รอตัดสินใจ D2]` |
| server หลักมี AI ตรวจ | `04_server.md` | ใช้โค้ด feature ชุดเดียวกับตอนเทรน ตรวจ hash โมเดลก่อนเริ่ม |
| แดชบอร์ดสำหรับฝ่าย security | `05_dashboard.md` | แผนล่าสุดมีแค่ "หน้าแสดงผลอย่างง่าย" จึงยกเป็นของต้องส่งมอบ `[รอตัดสินใจ D6]` |
| ออกแบบความปลอดภัยตามห้าเสา | `07_security_review.md` + `docs/security_design.md` | แผนล่าสุดไม่ได้ผนวกส่วนนี้ ผมผนวกกลับเข้าสัญญา (HMAC, seq, hash chain, audit log) |
| ออกแบบทั้งระบบก่อนแล้วสร้างทีเดียว | `01_contract.md` + ข้อ 6 | สร้างสัญญาและชุดทดสอบก่อน แล้วปล่อยบทบาทไปทำพร้อมกัน |

## 3. สิ่งที่เพิ่มหรือเปลี่ยนจากแผนล่าสุด (ต้องรู้)

| # | เรื่อง | แผนล่าสุด | ชุดนี้ | เหตุผล |
|---|---|---|---|---|
| 1 | ความปลอดภัยห้าเสา | ไม่มี (มีแค่ token + retry) | ผนวก: HMAC ต่อ batch, `seq`/`batch_seq`, spool hash chain, audit log, ล็อกอินแดชบอร์ด, ชุดทดสอบ S1–S16 | อาจารย์ขอให้ออกแบบตามห้าเสา |
| 2 | ภัยเฉพาะของ ML | มีแค่ตรวจ hash โมเดลตอนเริ่ม | เพิ่ม M1–M9 และ S17–S24 (`07`) | โมเดลเป็นสินทรัพย์ใหม่ที่ถูกโจมตีได้ |
| 3 | แดชบอร์ด | ขั้น 12 หน้าตารางอย่างง่าย | ของต้องส่งมอบ + API ชัดเจน + จัดกลุ่มเป็น incident | อาจารย์ขอ |
| 4 | pre-filter ที่ agent | ตัวเลือก `none`/`drop allowlisted` | `all`/`prefilter` + บันทึก `pf` ใน event เพื่อวัดผลเสียต่อ recall และ **ห้ามใช้ allowlist ตัดที่ agent** | อาจารย์พูดว่า "ส่งเฉพาะที่น่าสงสัย"; allowlist ที่ agent เป็นช่องหลบ |
| 5 | feature | รายการ F1 กว้างๆ | สเปก 16 ตัวจาก subdomain เท่านั้น + ค่าตัวอย่างที่ตรวจมือแล้ว | กันโมเดลจำชื่อโดเมนของ dataset และกัน train/serve skew |
| 6 | การทดลอง | X1–X7 | เพิ่ม X8 (pre-filter กวาดค่า) และ X9 (ข้าม dataset, เสริม `[เลือก]`) | ตอบข้อ 4 และข้อจำกัดของ dataset เดียว |
| 7 | วิธีทำงาน | ขั้นตอน 0–14 สำหรับ AI ตัวเดียว | แบ่งเป็น 6 บทบาท รันแบบ A ได้ (ข้อ 6) | คำขอล่าสุดของคุณ |

**สิ่งที่คงตามแผนล่าสุด:** Random Forest เป็นโมเดลหลัก, โปรเซสแสดงผลเท่านั้น (D1), ไม่ใช้ข้อมูล lab เทรน (lab เป็นชุดทดสอบการย้ายโมเดล X3), แบ่ง train/val/test ตามกลุ่มและใช้ test ครั้งเดียว, allowlist เป็น post-filter, ไม่มี LLM, ไม่มีการตอบโต้อัตโนมัติ, ไม่มีการหลบเลี่ยง

> การไม่เทรนด้วยข้อมูล lab ทำให้คุณไม่ต้องสร้างข้อมูลโจมตีหลายเครื่องมือเพื่อใช้เทรน lab จึงเป็นแค่ตัวจำลองของเราเองกับฉากปกติ ซึ่งลดภาระด้าน security ที่คุณกังวล

## 4. ทะเบียนการตัดสินใจ

| รหัส | เรื่อง | ค่าเริ่มต้นที่ใช้ตอนนี้ | ใครตัดสิน | สถานะ |
|---|---|---|---|---|
| D1 | โปรเซสเข้าโมเดล/กฎหรือไม่ | ไม่ (แสดงผล + tag ช่วยอ่าน) | อาจารย์ (คุณกำลังไปถาม) | รอ |
| D2 | pre-filter ที่ agent | รองรับสองโหมด ค่าเริ่มต้น `all` | อาจารย์/ทีม | รอ |
| D3 | กฎ baseline | เก็บ B-rule, B-LR, B-GBM ตามแผนล่าสุด | ทีม | ตกลงตามแผนล่าสุด |
| D4 | M2 (โมเดลต่อหน้าต่างเวลา) | ทำหลัง M1 ถ้า dataset มีเวลา+เครื่องต้นทาง | ทีม หลังดู dataset | รอผล prompt ขั้น 5 |
| D5 | ข้อมูลที่ใช้เทรน | dataset สาธารณะอย่างเดียว | อาจารย์ | ตามแผนล่าสุด |
| D6 | ขั้นต่ำของแดชบอร์ด | ตามข้อ 3 ของ `05_dashboard.md` | อาจารย์ | รอ |
| D7 | HMAC อย่างเดียว หรือ + TLS | HMAC | ทีม | รอ |
| D8 | ที่เทรนโมเดล | เครื่องโฮสต์ (RAM 32 GB) แล้วคัดลอกไฟล์เข้า Kali | ทีม | `[ตรวจสอบ]` |
| D9 | รูปแบบไฟล์โมเดล | joblib + hash | ทีม | รอ |

**คำถามที่แนะนำให้ถามอาจารย์** (ครั้งเดียวจบ): (1) ใช้ข้อมูลโปรเซสตัดสินได้ไหม หรือแสดงผลอย่างเดียวก็พอ (2) agent ต้องกรองก่อนส่งจริงไหม หรือส่งทุก event ได้ (3) แดชบอร์ดขั้นต่ำต้องมีอะไร (4) ใช้ dataset ตัวไหน และเพิ่ม dataset อื่นเพื่อเทียบได้ไหม

## 5. บทบาทและไฟล์

| ไฟล์ | บทบาท | ขั้นตอนในแผนล่าสุด | โฟลเดอร์ |
|---|---|---|---|
| `02_data_and_model.md` | ตรวจ dataset, feature, เทรน, ประเมิน | 5, 6, 7, 10 (ส่วน dataset), 11 | `features/ ml/ models/ eval/` |
| `03_agent.md` | agent บน Windows + ตัวสร้างทราฟฟิก | 3, 3b, 9 | `agent/ sim/` |
| `04_server.md` | รับข้อมูล, ตรวจจับ, audit | 4, 8 | `server/ detection/` |
| `05_dashboard.md` | หน้าจอฝ่าย security | 12 (ยกระดับ) | `dashboard/` |
| `06_devops_integration.md` | lab, สคริปต์, เทสต์ end-to-end, replay/รายงาน | 0, 2, 10 (ส่วน replay), 13 | `lab/ scripts/ configs/ tests/e2e/` |
| `07_security_review.md` | ตรวจอิสระ + ชุดทดสอบความปลอดภัย | 24 + ห้าเสา | `reviews/` |
| (ผู้ประสานงาน) | สัญญา, รวมงาน, อนุมัติ CR | 1 | `common/ contract/ docs/` |

## 6. วิธีรันแบบ A (ผมคุมในเซสชัน คุณสั่งเมื่อพร้อม)

### 6.1 หลักการ
- ผู้ประสานงาน (ตัวหลัก = ผมในเซสชัน หรือคุณ) เรียกผู้ช่วยย่อยที่ละบทบาทหรือขนานกัน
- **ผู้ช่วยย่อยแต่ละตัวเริ่มโดยไม่รู้บริบท** จึงต้องได้ prompt ครบ: ข้อกำหนดกลางข้อ 7 + prompt ในไฟล์บทบาท + path ของ `01_contract.md` และ `docs/plan_latest.md`
- ผู้ช่วยย่อยคุยกันเองไม่ได้ ส่งงานต่อกันผ่านไฟล์ในโฟลเดอร์ที่เป็นเจ้าของและผ่านผู้ประสานงานเท่านั้น
- ผมจะเรียกผู้ช่วยย่อยก็ต่อเมื่อคุณสั่งในแต่ละรอบ ไม่เริ่มเอง
- ต้นทุน: ใช้โทเค็นมากกว่าทำทีละงาน (งานวิจัยของ Anthropic รายงานว่า multi-agent ใช้ประมาณ 15 เท่าของแชต) จึงรันตามรอบข้อ 6.3 ไม่เปิดทุกบทบาทพร้อมกัน
- **ข้อจำกัดของสภาพแวดล้อม:** โค้ดถูกเขียนและทดสอบด้วยข้อมูลปลอมในพื้นที่ทำงานคลาวด์ ส่วนที่ต้องใช้ Windows VM จริง (Sysmon), Kali VM, การวัด CPU/RAM ของ agent, ชุดทดสอบ S13 ต้องรันบนเครื่องคุณ ผมจะระบุเป็น "ต้องรันเอง" และไม่รายงานว่าผ่านถ้ายังไม่ได้รัน

### 6.2 การเตรียมก่อนปล่อยบทบาท (ผู้ประสานงาน ทำครั้งเดียว)
1. สร้าง git repo, วางโครงโฟลเดอร์ตามสัญญา ข้อ 11 แล้ววางไฟล์ในโฟลเดอร์ `docs/` ตามชื่อนี้ (ไฟล์บทบาทอ้างชื่อเหล่านี้):
   `00_master_plan_v3.md` … `07_security_review.md` ใช้ชื่อเดิม; `dns_exfil_agent_plan_and_ai_prompts.md` (ฉบับล่าสุดที่คุณส่งมา) → `plan_latest.md`; `agent_security_design_five_pillars.md` → `security_design.md`; `lab_setup_guide_vmware_kali_windows.md` → `lab_setup.md`; `client_server_primer_for_agent_project.md` → `primer.md`
2. วาง Master Prompt จากแผนล่าสุด ข้อ 20 เป็น `CLAUDE.md` แล้วเติมข้อ 21 (DECISIONS) และ **ภาคผนวกข้อ 7 ด้านล่าง**
3. เขียนสัญญาให้เป็นไฟล์ที่ใช้งานได้: JSON Schema, fixtures, `feature_golden.json`, เทสต์ walking skeleton (สัญญา ข้อ 12)
4. ตั้งค่าสิทธิ์: ผู้ช่วยแต่ละตัวถูกสั่งให้แก้เฉพาะโฟลเดอร์ของตน (ตรวจด้วยการดู diff ก่อนรวม)

### 6.3 รอบการทำงานและเกณฑ์ผ่าน

| รอบ | ทำอะไร | บทบาทที่เรียก | เกณฑ์ผ่านก่อนไปรอบถัดไป |
|---|---|---|---|
| P0 | สัญญา + ชุดทดสอบกลาง | ผู้ประสานงาน | schema ตรวจ fixture ผ่าน; walking skeleton รันได้ด้วยข้อมูลปลอม |
| P1 | ตรวจ dataset และเขียน loader (ขั้น 5) | data_model | รายงานโครงสร้าง dataset ที่คุณเปิดเทียบเองแล้ว; **ตัดสินใจ D4 และกลุ่มแบ่งข้อมูล** |
| P2 (ขนาน) | feature + เทรน / agent collector + sender / server ingestion | data_model, agent, server | เทสต์ของแต่ละบทบาทผ่าน; `feature_golden` ผ่านทั้ง `ml/` และ `detection/` |
| P3 | ต่อ server กับโมเดล + แดชบอร์ด + lab | server, dashboard, devops | e2e: agent ปลอมส่ง → alert ขึ้นแดชบอร์ด; โมเดลที่ hash ไม่ตรงทำให้ server ไม่เริ่ม |
| P4 | ตัวสร้างทราฟฟิกและฉากทดสอบ, replay | agent (sim), devops | เซสชัน dev ประเมินได้; ตัวสร้างปฏิเสธโดเมนนอก `.test` |
| P5 | ตรึงโมเดล+config แล้วรัน X1–X9 | data_model, devops | manifest ครบ; hash ตรงกับที่ตรึง |
| P6 | ตรวจอิสระ + S1–S24 | security_review | รายงานไม่มีข้อบกพร่องระดับสูงค้าง |

**ผู้ประสานงานต้องทำทุกรอบ:** อ่านรายงานของผู้ช่วยย่อย, ดู diff ว่าแก้นอกโฟลเดอร์ตัวเองหรือไม่, รันชุดทดสอบเอง (ไม่เชื่อรายงานว่า "ผ่านแล้ว"), แล้วค่อยรวม

### 6.4 รูปแบบรายงานที่ผู้ช่วยย่อยต้องส่งกลับ (บังคับ)
สิ่งที่สร้าง; วิธีรัน; เทสต์ที่รันจริงและผลจริง (วางผลลัพธ์); ข้อสันนิษฐานที่ใช้; ที่ยังไม่ได้ตรวจ (`[ตรวจสอบ]`); คำขอเปลี่ยนสัญญา (ถ้ามี); สิ่งที่คุณต้องตรวจเอง

### 6.5 แบบ B (ถ้าคุณกับเพื่อนอยากเปิดหลายเซสชันเอง)
ใช้ไฟล์บทบาทเดียวกัน ให้แต่ละเซสชันรับหนึ่งบทบาทบน branch ของตัวเอง ข้อ 6.2 และเกณฑ์ผ่านข้อ 6.3 ใช้เหมือนกัน รายละเอียดการตั้งค่าของเครื่องมือ (background agents, agent teams) ผมยังไม่ได้อ่านเอกสารทั้งหมดและจะตรวจก่อนเขียนขั้นตอน

## 7. ภาคผนวก Master Prompt (ต่อท้ายข้อ 20 ของแผนล่าสุด และใส่ในทุก prompt ของบทบาท)

```text
# ADDENDUM v3 (applies to every role)

## Security (five pillars, requirement IDs from docs/security_design.md)
- Agent -> server: per-agent bearer token + HMAC-SHA256 over the raw body (X-Signature), strictly increasing batch_seq, ts_sent_utc inside the signed body, constant-time comparison, body size limit, rate limit (AU1, AU6, AU7, I3, I6, A5). Never log tokens/keys/bodies (C3, C8).
- Spool lines carry a hash chain (I4). Server keeps an append-only audit log (N1, N6).
- Server uses parameterized SQL only and escapes every attacker-controlled string (qname, process name/path) on output (I8). Dashboard requires login and is bound to the lab interface only (AU3, C9). No CDN or external resources: the lab has no internet, vendor any JS/CSS locally.
- The model file is an asset: verify SHA-256 against configs/detection.yaml BEFORE loading; refuse to start on mismatch (M1). Never load model files from writable-by-others locations. No automatic retraining from production events or analyst labels (M3).

## Scope reminders
- Process information is display-only (never a model input or a verdict input) unless the contract says otherwise (D1).
- Allowlist is applied only on the server as a post-filter. Never at the agent.
- Only use features in contract section 7.2. Never compute features outside features/.
- You may edit ONLY your role's folders (contract section 11). Need a contract change? Write docs/contract_change_requests/CR-*.md and stop.
- Mark anything unverified as [ตรวจสอบ]/UNVERIFIED. Never invent Sysmon fields, dataset columns, or library behavior. Never report a test as passed unless you ran it and can paste the output.
- Lab only: Host-only network, .test names only, dummy data only, no evasion, no active response, no raw data or secrets in git.

## Final report format (mandatory)
Built / How to run / Tests actually run with output / Assumptions / Not verified / Contract change requests / What the humans must check themselves.
```

## 8. แผนเวลา

ใช้ตาราง 16 สัปดาห์ของแผนล่าสุด ข้อ 13 เป็นหลัก โดยเพิ่มสิ่งเหล่านี้:

| ช่วง | เพิ่ม |
|---|---|
| สัปดาห์ 1–2 | ถามอาจารย์ตามข้อ 4; ทำ P0 (สัญญา + ชุดทดสอบกลาง); เปิดดู dataset จริง (P1) |
| สัปดาห์ 3–6 | P2 ขนาน; ทำ prototype Sysmon Event 22 ให้ได้สัปดาห์ 3 (ความเสี่ยงสูงสุดของ agent) |
| สัปดาห์ 7–8 | P3: ต่อครบ + แดชบอร์ดรุ่นแรก |
| สัปดาห์ 9–10 | ตรึงโมเดล+เกณฑ์; X1–X2; **จุดตัดสินใจสัปดาห์ 10** (ลำดับตัด: X7 → X9 → M2 → แดชบอร์ดส่วนเสริม (incident, audit view) **ห้ามตัด** การแบ่งข้อมูลแบบกลุ่ม, กรณีหลอก, X3, ความปลอดภัยขั้นต่ำ S1–S12 และแดชบอร์ดพื้นฐาน) |
| สัปดาห์ 11–13 | P4–P5: ฉากใน lab, X3–X8; P6: S1–S24 และแก้ข้อบกพร่อง |
| สัปดาห์ 14–16 | ตามแผนล่าสุด (เดโม, เล่ม, ซ้อม) |

**ความเสี่ยงที่เพิ่มจากการแบ่งบทบาท:** รูปแบบข้อมูลคลาดเคลื่อนระหว่างบทบาท (บรรเทา: สัญญา + เทสต์ golden + e2e), ผู้ช่วยแต่ละตัวทำเกินขอบเขต (บรรเทา: ตรวจ diff), ผลที่รายงานว่าผ่านโดยไม่ได้รัน (บรรเทา: ต้องวางผลลัพธ์จริง), ทีมสองคนไม่เข้าใจโค้ดที่ AI เขียน (บรรเทา: ตามแผนล่าสุด ข้อ 19 ข้อ 6 ทั้งสองคนต้องอธิบายโค้ดแกนหลักและ Random Forest ได้โดยไม่เปิด AI)
