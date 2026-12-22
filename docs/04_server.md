# 04 — บทบาท server: รับข้อมูล, ตรวจจับด้วยโมเดล, audit

> อ่านก่อน: `01_contract.md` (ข้อ 3–8, 10, 11), `docs/plan_latest.md` (ข้อ 5, 7.3–7.4, 8.4 และ prompt ขั้น 4, 8), `docs/security_design.md` (ข้อ 4, 6), `00_master_plan_v3.md` ข้อ 7

## 1. ภารกิจ

สร้าง server (FastAPI + SQLite) บน Kali VM ที่ **รับ event จาก agent อย่างปลอดภัย, ให้โมเดลที่ตรึงแล้วตัดสิน, เก็บ alert พร้อมหลักฐานและข้อมูลโปรเซส, และเปิด API ให้แดชบอร์ด** โดยการตรวจจับต้องเป็นไลบรารีล้วนที่ replay ใช้ซ้ำได้ ผลที่ประเมินจึงเท่ากับที่ server ทำจริง

## 2. ขอบเขต

| ทำ | ไม่ทำ |
|---|---|
| ingestion `POST /v1/events`, `POST /v1/heartbeat` | เทรนหรือปรับโมเดล (เป็นของ data_model) |
| ตรวจ token, HMAC, `agent_id`, `seq`/`batch_seq`, ขนาด, อัตรา, schema | คำนวณ feature เอง (ต้อง import จาก `features/`) |
| กัน event ซ้ำ, ตรวจช่องว่าง `seq`, บันทึกนาฬิกาเพี้ยน | ตอบโต้อัตโนมัติ |
| `detection/`: โหลดโมเดลหลังตรวจ hash, ทำนาย, allowlist post-filter, ระดับ HIGH/MEDIUM/INFO, คำอธิบาย | ส่ง alert ออกนอก lab |
| ตาราง `events`, `alerts`, `agents`, `audit_log` (append-only) | เรียกบริการภายนอก |
| API ของแดชบอร์ด (สัญญา ข้อ 5) และ login | เรนเดอร์หน้าเว็บ (เป็นของ dashboard) |
| ตรวจ agent เงียบ (A7) | |

**โฟลเดอร์ที่แก้ได้:** `server/`, `detection/`

## 3. งานตามลำดับ (หยุดรายงานหลังแต่ละขั้น)

| ขั้น | งาน | เสร็จเมื่อ |
|---|---|---|
| V-1 | ingestion: ตรวจ Authorization + `X-Signature` **บน raw body ก่อน parse JSON** ด้วย `hmac.compare_digest`; ตรวจ `agent_id` ตรงโทเค็นและลงทะเบียนแล้ว; replay window; `batch_seq` ตามสัญญา; ขนาด body และ rate limit; ตอบตามรหัสในสัญญา ข้อ 3 | S1–S6 ผ่านด้วยเทสต์อัตโนมัติ |
| V-2 | ฐานข้อมูล SQLite: events (event_id ไม่ซ้ำ), batches, agents, alerts, audit_log; query แบบมีพารามิเตอร์เท่านั้น; derive `registered_domain` ด้วย `common/domain.py` ตอนรับ; เก็บข้อมูลดิบก่อนวิเคราะห์ (A6) | ส่ง batch เดิมสองครั้งไม่มีแถวซ้ำ (S4); ข้อความอันตรายใน qname ถูกเก็บเป็นข้อความธรรมดา (S11) |
| V-3 | heartbeat และสถานะ agent: เงียบเมื่อไม่มี heartbeat เกิน `agent_silent_after_s`; ช่องว่าง `seq`; บันทึกนาฬิกาเพี้ยน (N5) | S10 ผ่าน |
| V-4 | `detection/`: โหลด `configs/detection.yaml` → ตรวจ sha256 ของ `model.joblib` และ manifest **ก่อนโหลด** → ถ้าไม่ตรงให้ server **ไม่เริ่มตรวจจับ**และเขียน audit; ทำนาย p; allowlist post-filter; ระดับ HIGH/MEDIUM/INFO ตามแผนล่าสุด ข้อ 7.3; คำอธิบาย: p, top-5 feature ตามความสำคัญของโมเดล, allowlist, `scoring` ครบตามสัญญา ข้อ 6.1 | wrong hash ⇒ ไม่เริ่ม (S17); ข้อมูลโปรเซสอยู่ใน alert แต่ไม่อยู่ใน feature vector |
| V-5 | ต่อ ingestion → detection → alerts; ถ้าโมเดลทำนายล้มเหลวหรือช้า **ต้องเก็บ event ต่อได้** และเขียน alert/สถานะ `scoring_unavailable` (A6, S20); วัดเวลาทำนายต่อ batch (X6) | ทดสอบฉีดข้อผิดพลาดในตัวทำนาย |
| V-6 | API ของแดชบอร์ดตามสัญญา ข้อ 5 + login (ไม่มีรหัสเริ่มต้น, hash รหัสผ่าน, session cookie), triage, summary, agents, model, incidents (ถ้า `[เลือก]`), audit (admin) | S14 ผ่าน; ส่งออก JSON ตรงกับ schema |
| V-7 | audit log append-only ครอบคลุม: การรับ/ปฏิเสธ batch, login, triage, การโหลด/ปฏิเสธโมเดล, การเปลี่ยน config/allowlist (hash เปลี่ยน) | S16 ผ่าน |

## 4. การตัดสินใจเชิงออกแบบที่กำหนดไว้แล้ว

1. **ไลบรารีตรวจจับล้วน:** `detection/` โหลดโมเดลครั้งเดียวตอนเริ่ม ทำนายแบบ deterministic ไม่มี I/O ระหว่างทำนาย (แผนล่าสุด ข้อ 5)
2. **ข้อมูลโปรเซสเดินผ่านถึง alert แต่ไม่เข้าโมเดล** เมื่อ `process` เป็น `null` ให้ alert แสดงว่าไม่ทราบโปรเซส ห้ามเดา
3. **tags ของโปรเซส** (`user_writable_path`, `first_seen`) เป็นข้อมูลช่วยอ่านเท่านั้น ไม่กระทบ `severity` `[D1]`
4. **allowlist** ทำที่ server เท่านั้น ผลคือ INFO ไม่ใช่การทิ้ง event และต้องมีแถวเก็บไว้เสมอ
5. event ที่ `sub = ""` ไม่ถูกส่งเข้าโมเดล (ไม่ใช่ candidate) แต่ถูกเก็บ
6. คู่ `(model_id, model_sha256, feature_spec_version, detection_config_sha256, engine_version)` อยู่ในทุก alert (I7, N2)
7. ไม่ส่งข้อความผิดพลาดภายใน (stack trace) ออกไปให้ client

## 5. ข้อกำหนดความปลอดภัยของบทบาทนี้

| รหัส | ข้อกำหนด | ทดสอบ |
|---|---|---|
| AU1, AU5, AU6 | โทเค็นต่อ agent, รับเฉพาะ agent ที่ลงทะเบียน, `agent_id` ต้องตรงโทเค็น | S1, S2 |
| I3 | HMAC บน raw body ด้วยการเทียบที่ไม่รั่วเวลา | S3 |
| AU7, I2, I6 | replay window, `batch_seq`, `event_id` ซ้ำ, ตรวจช่องว่าง `seq` | S4 |
| A5 | จำกัดขนาดและอัตรา ตอบ `/v1/health` ได้ระหว่างถูกถล่ม | S5, S6 |
| A6 | เก็บดิบก่อนวิเคราะห์ ตัวทำนายพังไม่ทำให้รับข้อมูลไม่ได้ | S20 |
| A7 | agent เงียบ → แจ้งเตือน | S10 |
| I8 | SQL แบบมีพารามิเตอร์; ข้อมูลที่ผู้โจมตีควบคุมได้ถูก escape ก่อนส่งออกหน้าเว็บ (ฝั่ง server ส่งเป็น JSON ที่ปลอดภัย; ฝั่งแดชบอร์ดต้อง escape ตอนแสดง) | S11 |
| C3, C8 | ไม่เขียนโทเค็น/คีย์/body เต็มลง log | S12 |
| C5, C9 | สิทธิ์ไฟล์ DB/log; ผูกกับ IP ของอินเทอร์เฟซ lab เท่านั้น (ไม่ใช่ `0.0.0.0`) | S13, S14 |
| AU3 | แดชบอร์ดต้องล็อกอิน | S14 |
| N1, N2, N6 | audit log + หลักฐานการตัดสิน + การเปลี่ยน config | S16 |
| M1 | ตรวจ hash โมเดลก่อนโหลด | S17, S18 |
| M2 | ทุก alert มีข้อมูลโมเดลครบ | S22 |
| M9 | ตัวทำนายมี timeout และไม่บล็อกรับข้อมูล | S20 |

## 6. เกณฑ์ผ่าน

- [ ] ชุดทดสอบ S1–S6, S10, S11, S14, S16, S17, S18, S20, S22 ผ่านด้วยเทสต์อัตโนมัติและวางผลลัพธ์จริง
- [ ] ส่ง event ที่ชื่อดูเข้ารหัสและชื่อปกติ: alert มี p, ค่า feature, โปรเซสถูกต้อง, ข้อมูลโมเดล
- [ ] แก้ไฟล์โมเดลหนึ่งไบต์ ⇒ server ไม่เริ่มตรวจจับและมี audit
- [ ] ฟังก์ชันตรวจจับให้ผลเท่ากันเมื่อเรียกจาก server และจาก replay (เทสต์เดียวกัน)
- [ ] ไม่พบโทเค็น/คีย์ใน log ทั้งหมด
- [ ] วัดเวลาทำนายต่อ event และต่อ batch จริง (เก็บไว้ใน X6)

## 7. Prompt สำหรับผู้ช่วยย่อยบทบาทนี้

```text
ROLE: server.

Read in this order: CLAUDE.md (Master Prompt + ADDENDUM v3), docs/01_contract.md (sections 0, 3-8, 10, 11), docs/plan_latest.md (sections 5, 7.3-7.4, 8.4 and the STEP 4 and STEP 8 prompts), docs/security_design.md (sections 4 and 6), then docs/04_server.md.

You may edit ONLY: server/ and detection/. Contract changes go through docs/contract_change_requests/.

Work in the stages V-1 ... V-7 of docs/04_server.md, ONE stage per run, then give the mandatory final report and STOP.

Hard rules: verify HMAC over the RAW request body BEFORE JSON parsing, using constant-time comparison; per-agent token and key; agent_id must match the token; strict batch_seq / replay-window / duplicate handling exactly as in contract section 3; parameterized SQL only; never log tokens, keys, passwords or full bodies; bind to the lab interface IP from config (never 0.0.0.0); dashboard endpoints require login (no default password; hash passwords with a standard library routine); error responses never leak internals.
Detection: import features from features/ (never reimplement); verify SHA-256 of model.joblib and manifest against configs/detection.yaml BEFORE loading, and refuse to start detection on mismatch (write an audit entry); never load a model from a location writable by others; prediction is a pure function with no I/O and a timeout; if prediction fails, keep ingesting and mark scoring_unavailable. Process fields appear in alerts for display only and NEVER reach the feature vector or the severity. Allowlist is a server-side post-filter producing INFO, never a deletion. No automatic retraining or learning from analyst triage.
You run in a cloud Linux workspace; use a tiny toy model trained on fake data for tests and say so. Do not claim results about real model quality. If a requirement is unclear, ask; do not guess.

Final report format: Built / How to run / Tests actually run with output / Assumptions / Not verified / Contract change requests / What the humans must check themselves.
```
